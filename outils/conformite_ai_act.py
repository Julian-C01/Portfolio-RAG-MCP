"""Conformité AI Act européen et traçabilité juridique (étape 35, v1.24).

Trois briques, sans modèle ni réseau :

- Journal d'audit chaîné SHA-256 (SQLite, `donnees/audit_ai_act.db` ou `AUDIT_AI_ACT_CHEMIN`). Chaque décision
  d'IA y laisse une ligne : identifiants, niveau de risque, empreintes SHA-256 de l'entrée et de la sortie (jamais
  le texte), score de confiance, sources citées, besoin de supervision humaine. `hash_courant` est le SHA-256 du
  JSON canonique de tous les champs précédents, `hash_precedent` y compris : modifier, supprimer, insérer ou
  réordonner une ligne rompt la chaîne. Des déclencheurs SQLite refusent en plus UPDATE et DELETE.
- Vérification d'intégrité : `verifier_integrite_chaine_audit` recalcule toute la chaîne et date la première
  anomalie. `dernier_hash` peut être ancré hors de la base (ticket, e-mail daté, registre) : seule une ancre
  externe protège contre une réécriture complète par quelqu'un qui détient le fichier.
- Fiche modèle dynamique (transparence, art. 13 et 50) : architecture, métriques lues dans le dépôt au moment de
  l'appel, classification des risques, limites connues et supervision humaine ; en dict et en Markdown.

`enregistrer_decision_ia` ne lève jamais d'exception : si le journal est indisponible, le flux nominal continue.
`AUDIT_AI_ACT=0` désactive l'enregistrement. `AUDIT_AI_ACT_SEL` (facultatif) sale les empreintes : sans sel, une
donnée à faible entropie (un téléphone) reste devinable par force brute depuis son empreinte.
"""
from __future__ import annotations

import atexit
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
CHEMIN_DEFAUT = RACINE / "donnees" / "audit_ai_act.db"
VARIABLE_CHEMIN = "AUDIT_AI_ACT_CHEMIN"
GENESIS = "GENESIS_AI_ACT_2026"
VERSION_FICHE = "1.24"
TABLE = "journal_audit_ai_act"
NIVEAUX_RISQUE = ("minimal", "limite", "haut_risque")
SEUIL_SUPERVISION = 0.5          # = seuil_abstention_confiance de parametres_rag.json
SOURCES_MAX, SOURCE_MAX_CARACTERES, LIMITE_LISTE_MAX = 20, 120, 500
ROLES_AUDIT = frozenset({"conformite", "dpo", "auditeur", "admin"})

_journal = logging.getLogger(__name__)

# Ordre canonique des champs hachés (id compris : une ligne ne peut pas changer de place).
CHAMPS_HACHES = ("id", "horodatage_utc", "tenant_id", "role_utilisateur", "outil_invoque", "niveau_risque_ai_act",
                 "empreinte_entree_sha256", "empreinte_sortie_sha256", "score_confiance", "sources_citees",
                 "supervision_humaine_requise", "hash_precedent")

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS {TABLE} (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    horodatage_utc TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role_utilisateur TEXT NOT NULL,
    outil_invoque TEXT NOT NULL,
    niveau_risque_ai_act TEXT NOT NULL CHECK (niveau_risque_ai_act IN ('minimal', 'limite', 'haut_risque')),
    empreinte_entree_sha256 TEXT NOT NULL CHECK (length(empreinte_entree_sha256) = 64),
    empreinte_sortie_sha256 TEXT NOT NULL CHECK (length(empreinte_sortie_sha256) = 64),
    score_confiance REAL NOT NULL CHECK (score_confiance BETWEEN 0 AND 1),
    sources_citees TEXT NOT NULL,
    supervision_humaine_requise INTEGER NOT NULL CHECK (supervision_humaine_requise IN (0, 1)),
    hash_precedent TEXT NOT NULL,
    hash_courant TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_audit_ai_act_tenant ON {TABLE} (tenant_id, id);
CREATE TRIGGER IF NOT EXISTS audit_ai_act_sans_update BEFORE UPDATE ON {TABLE}
BEGIN SELECT RAISE(ABORT, 'journal AI Act en ajout seul'); END;
CREATE TRIGGER IF NOT EXISTS audit_ai_act_sans_delete BEFORE DELETE ON {TABLE}
BEGIN SELECT RAISE(ABORT, 'journal AI Act en ajout seul'); END;
"""

# --------------------------------------------------------------------------- empreintes et identifiants

_IDENTIFIANT_SUR = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _canonique(valeur) -> str:
    return json.dumps(valeur, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def empreinte_sha256(valeur) -> str:
    """SHA-256 du JSON canonique (sel facultatif AUDIT_AI_ACT_SEL). Le texte n'est jamais conservé."""
    sel = os.environ.get("AUDIT_AI_ACT_SEL", "")
    texte = valeur if isinstance(valeur, str) else _canonique(valeur)
    return hashlib.sha256((sel + texte).encode("utf-8")).hexdigest()


def identifiant_sur(valeur) -> str:
    """Identifiant stockable tel quel (lettres, chiffres, _ . : -, 64 caractères au plus). Tout le reste, une
    adresse e-mail ou un nom par exemple, est remplacé par une empreinte : aucune PII n'entre par ce champ."""
    texte = str(valeur) if valeur is not None else ""
    if _IDENTIFIANT_SUR.match(texte):
        return texte
    return "h:" + hashlib.sha256(texte.encode("utf-8")).hexdigest()[:16]


def _roles(roles) -> str:
    if isinstance(roles, str):
        roles = [roles]
    return ",".join(sorted({identifiant_sur(r) for r in (roles or ["public"])}))


def _nettoyer_source(source) -> str:
    """Identifiant ou titre de source, sans contenu sensible : PII et secrets masqués, longueur bornée."""
    texte = " ".join(str(source).split())[:SOURCE_MAX_CARACTERES]
    try:
        import securite

        texte = securite.masquer_secrets(securite.masquer_pii(texte)[0])[0]
    except Exception:  # module absent : repli strict, on ne garde que l'empreinte
        texte = identifiant_sur(texte)
    return texte


def _sources(sources) -> str:
    propres = list(dict.fromkeys(_nettoyer_source(s) for s in (sources or []) if s not in (None, "")))
    return _canonique(propres[:SOURCES_MAX])


def _score(score) -> float:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return 0.0
    return min(1.0, max(0.0, score)) if math.isfinite(score) else 0.0


# --------------------------------------------------------------------------- classification des risques

# Outil (ou outil:action) → niveau par défaut. Usage : assistant documentaire interne et automatisation PME.
RISQUE_PAR_OUTIL: dict[str, str] = {
    "interroger_rag_securise": "limite",                          # art. 50 : système qui interagit avec des personnes
    "executer_action_metier_securisee:qualifier_prospect_pme": "limite",
    "executer_action_metier_securisee:synchroniser_crm_securise": "limite",
    "executer_action_metier_securisee:proposer_creneau_rdv": "minimal",
    "executer_action_metier_securisee:confirmer_creneau_rdv": "minimal",
    "executer_action_metier_securisee:interroger_crm_lecture": "minimal",
    "executer_action_metier_securisee:traiter_webhook_n8n": "minimal",
    "gerer_memoire_procedurale:enregistrer_trajectoire": "minimal",  # v1.26 : mémoire procédurale
    "gerer_memoire_procedurale:compiler": "minimal",
    "gerer_memoire_procedurale:lister": "minimal",
    "gerer_memoire_procedurale:executer": "limite",                # enchaîne des outils sans revue humaine
    "generer_structure_gbnf:reponse_rag_citee": "limite",           # v1.27 : génération contrainte GBNF
    "generer_structure_gbnf:requete_sql_lecture_seule": "minimal",  # lecture seule, rien n'est exécuté
    "generer_structure_gbnf:decision_action_metier": "limite",      # prépare une action PME
    "verifier_invariants_formels:rbac": "minimal",                  # v1.28 : preuve SMT Z3, rien n'est exécuté
    "verifier_invariants_formels:risque": "minimal",
    "verifier_action_critique_formellement": "minimal",             # garde pré-exécution du Pack PME
}

# Domaines de l'annexe III (emploi, crédit, éducation, services essentiels, biométrie) : la décision bascule en
# « haut_risque » et réclame une supervision humaine. Détection prudente par motifs : elle signale, ne prouve pas.
_ANNEXE_III = re.compile(
    r"\b(recrut\w*|embauch\w*|licenci\w*|candidat\w*|entretien d.embauche|sanction disciplinaire"
    r"|evaluation (?:des|du|d.un) (?:salarie|collaborateur|employe|agent)\w*|promotion interne"
    r"|solvabilit\w*|scoring|credit scoring|octroi (?:de|d.un) (?:credit|pret)|notation de credit"
    r"|admission\w*|orientation scolaire|notation des (?:eleves|etudiants)"
    r"|prestations? sociales?|allocation\w*|prime d.assurance|tarification (?:de l.)?assurance"
    r"|biometri\w*|reconnaissance faciale|categorisation biometrique)\b")


def _plat(texte: str) -> str:
    decompose = unicodedata.normalize("NFKD", texte.lower())
    return "".join(c for c in decompose if not unicodedata.combining(c))


def classer_risque(outil: str, action: str | None = None, texte: str | None = None) -> str:
    """Niveau AI Act de la décision : celui de l'outil, relevé à « haut_risque » si le texte touche un domaine
    de l'annexe III. Outil inconnu : « limite » (prudence)."""
    cle = f"{outil}:{action}" if action else outil
    niveau = RISQUE_PAR_OUTIL.get(cle, RISQUE_PAR_OUTIL.get(outil, "limite"))
    if texte and _ANNEXE_III.search(_plat(texte)):
        return "haut_risque"
    return niveau


# --------------------------------------------------------------------------- journal chaîné

def chemin_journal(chemin: str | Path | None = None) -> Path:
    return Path(chemin or os.environ.get(VARIABLE_CHEMIN) or CHEMIN_DEFAUT)


def calculer_hash(ligne: dict) -> str:
    """SHA-256 du JSON canonique des champs de CHAMPS_HACHES, valeurs telles que stockées."""
    return hashlib.sha256(_canonique({c: ligne[c] for c in CHAMPS_HACHES}).encode("utf-8")).hexdigest()


class JournalAuditAIAct:
    """Journal d'audit en ajout seul. Une connexion par opération : pas d'état partagé entre fils ni processus ;
    BEGIN IMMEDIATE sérialise les ajouts concurrents, même entre processus."""

    _verrous: dict[str, threading.Lock] = {}
    _connexions: dict[str, sqlite3.Connection] = {}
    _verrou_global = threading.Lock()

    def __init__(self, chemin: str | Path | None = None):
        self.chemin = chemin_journal(chemin)
        self._cle = str(self.chemin.resolve())
        with self._verrou_global:
            self._verrou = self._verrous.setdefault(self._cle, threading.Lock())

    @contextlib.contextmanager
    def _connexion(self):
        """Connexion persistante par fichier (l'ouvrir coûte ~1,5 ms sous Windows), utilisée sous verrou ;
        rouverte si le fichier a disparu ou après une erreur SQLite."""
        with self._verrou:
            connexion = self._connexions.get(self._cle)
            if connexion is None or not self.chemin.is_file():
                if connexion is not None:
                    connexion.close()
                self.chemin.parent.mkdir(parents=True, exist_ok=True)
                connexion = sqlite3.connect(self.chemin, timeout=5.0, isolation_level=None, check_same_thread=False)
                try:
                    connexion.row_factory = sqlite3.Row
                    connexion.execute("PRAGMA journal_mode=WAL")
                    connexion.execute("PRAGMA synchronous=NORMAL")
                    connexion.executescript(_SCHEMA)
                except BaseException:
                    connexion.close()
                    raise
                self._connexions[self._cle] = connexion
            try:
                yield connexion
            except sqlite3.Error:
                self._connexions.pop(self._cle, None)
                connexion.close()
                raise

    @classmethod
    def fermer_tout(cls) -> None:
        with cls._verrou_global:
            for connexion in cls._connexions.values():
                connexion.close()
            cls._connexions.clear()

    def enregistrer(self, *, tenant_id: str, role_utilisateur, outil_invoque: str, niveau_risque_ai_act: str,
                    entree, sortie, score_confiance, sources_citees=(), supervision_humaine_requise: bool = False,
                    horodatage_utc: datetime | None = None) -> int:
        """Ajoute une décision et renvoie son id. `entree` et `sortie` ne sont jamais stockées : seulement leur
        empreinte SHA-256. Lève ValueError sur un niveau de risque inconnu."""
        if niveau_risque_ai_act not in NIVEAUX_RISQUE:
            raise ValueError(f"niveau de risque inconnu : {niveau_risque_ai_act!r}")
        ligne = {
            "horodatage_utc": (horodatage_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
            .isoformat(timespec="microseconds"),
            "tenant_id": identifiant_sur(tenant_id),
            "role_utilisateur": _roles(role_utilisateur),
            "outil_invoque": identifiant_sur(outil_invoque),
            "niveau_risque_ai_act": niveau_risque_ai_act,
            "empreinte_entree_sha256": empreinte_sha256(entree),
            "empreinte_sortie_sha256": empreinte_sha256(sortie),
            "score_confiance": _score(score_confiance),
            "sources_citees": _sources(sources_citees),
            "supervision_humaine_requise": int(bool(supervision_humaine_requise)),
        }
        with self._connexion() as cx:
            cx.execute("BEGIN IMMEDIATE")
            try:
                dernier = cx.execute(f"SELECT id, hash_courant FROM {TABLE} ORDER BY id DESC LIMIT 1").fetchone()
                sequence = cx.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (TABLE,)).fetchone()
                ligne["id"] = max(sequence[0] if sequence else 0, dernier["id"] if dernier else 0) + 1
                ligne["hash_precedent"] = dernier["hash_courant"] if dernier else GENESIS
                ligne["hash_courant"] = calculer_hash(ligne)
                colonnes = (*CHAMPS_HACHES, "hash_courant")
                cx.execute(f"INSERT INTO {TABLE} ({', '.join(colonnes)}) VALUES ({', '.join('?' * len(colonnes))})",
                           [ligne[c] for c in colonnes])
                cx.execute("COMMIT")
            except BaseException:
                cx.execute("ROLLBACK")
                raise
        return ligne["id"]

    def verifier_integrite(self) -> dict:
        """Recalcule chaque hash_courant (id ASC) et contrôle le chaînage. Rapport : valide, total_entrees,
        premiere_anomalie_id (None si valide), motif, dernier_hash (à ancrer hors de la base)."""
        def rapport(valide, total, anomalie, motif, dernier):
            return {"valide": valide, "total_entrees": total, "premiere_anomalie_id": anomalie, "motif": motif,
                    "dernier_hash": dernier}

        if not self.chemin.is_file():
            return rapport(True, 0, None, "journal vide (aucune décision enregistrée)", GENESIS)
        with self._connexion() as cx:
            lignes = cx.execute(f"SELECT * FROM {TABLE} ORDER BY id ASC").fetchall()
            sequence = cx.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (TABLE,)).fetchone()
        precedent, dernier_id = GENESIS, 0
        for brute in lignes:
            ligne = dict(brute)
            if ligne["hash_precedent"] != precedent:
                return rapport(False, len(lignes), ligne["id"],
                               "chaînage rompu : hash_precedent ne correspond pas à la ligne qui précède "
                               "(ligne supprimée, insérée ou réordonnée)", precedent)
            if calculer_hash(ligne) != ligne["hash_courant"]:
                return rapport(False, len(lignes), ligne["id"],
                               "contenu altéré : hash_courant ne correspond plus aux champs de la ligne", precedent)
            precedent, dernier_id = ligne["hash_courant"], ligne["id"]
        if sequence and sequence[0] > dernier_id:
            return rapport(False, len(lignes), dernier_id + 1,
                           "troncature : des lignes ont disparu en fin de journal (compteur SQLite en avance)",
                           precedent)
        return rapport(True, len(lignes), None, "chaîne intègre", precedent)

    def lister(self, tenant_id: str, limite: int = 100) -> list[dict]:
        """Événements d'UN locataire, du plus récent au plus ancien. Le filtre est fait par SQLite : aucune ligne
        d'un autre locataire ne quitte la base."""
        if not self.chemin.is_file():
            return []
        limite = max(1, min(int(limite), LIMITE_LISTE_MAX))
        with self._connexion() as cx:
            lignes = cx.execute(f"SELECT * FROM {TABLE} WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                                (identifiant_sur(tenant_id), limite)).fetchall()
        evenements = []
        for brute in lignes:
            ligne = dict(brute)
            ligne["sources_citees"] = json.loads(ligne["sources_citees"])
            ligne["supervision_humaine_requise"] = bool(ligne["supervision_humaine_requise"])
            evenements.append(ligne)
        return evenements

    def statistiques(self) -> dict:
        """Agrégats sans identifiant : volume par niveau de risque et part sous supervision humaine."""
        if not self.chemin.is_file():
            return {"total": 0, "par_niveau": {}, "supervision_requise": 0}
        with self._connexion() as cx:
            par_niveau = dict(cx.execute(f"SELECT niveau_risque_ai_act, COUNT(*) FROM {TABLE} "
                                         "GROUP BY niveau_risque_ai_act").fetchall())
            supervision = cx.execute(f"SELECT COUNT(*) FROM {TABLE} WHERE supervision_humaine_requise = 1"
                                     ).fetchone()[0]
        return {"total": sum(par_niveau.values()), "par_niveau": par_niveau, "supervision_requise": supervision}


atexit.register(JournalAuditAIAct.fermer_tout)


def verifier_integrite_chaine_audit(chemin: str | Path | None = None) -> dict:
    return JournalAuditAIAct(chemin).verifier_integrite()


def lister_evenements_audit(tenant_id: str, limite: int = 100, chemin: str | Path | None = None) -> list[dict]:
    return JournalAuditAIAct(chemin).lister(tenant_id, limite)


# --------------------------------------------------------------------------- raccordement non intrusif

def _attribut(objet, nom, defaut=None):
    if isinstance(objet, dict):
        return objet.get(nom, defaut)
    return getattr(objet, nom, defaut)


def _decrire_reponse_rag(reponse) -> tuple[float, list[str], bool]:
    """Score, sources et besoin de supervision d'une ReponseRAG (ou d'un objet qui en a la forme)."""
    score = _attribut(reponse, "score_confiance")
    sources = [_attribut(r, "source") or _attribut(r, "source_fichier") for r in (_attribut(reponse, "resultats") or [])]
    alerte = bool(_attribut(reponse, "abstention") or _attribut(reponse, "bloque") or _attribut(reponse, "alertes")
                  or _attribut(reponse, "alertes_contradiction"))
    return _score(score), [s for s in sources if s], alerte


def _serialiser(sortie):
    if hasattr(sortie, "model_dump"):
        return sortie.model_dump(mode="json")
    return sortie


def enregistrer_decision_ia(outil: str, *, tenant_id: str, roles, entree, sortie, action: str | None = None,
                            texte_risque: str | None = None, score_confiance=None, sources_citees=None,
                            supervision_humaine_requise: bool | None = None, chemin: str | Path | None = None,
                            journal: JournalAuditAIAct | None = None) -> int | None:
    """Trace une décision d'IA. Ne lève jamais : renvoie l'id de la ligne, ou None (journal désactivé ou
    indisponible). Score, sources et supervision sont déduits de la sortie quand ils ne sont pas fournis."""
    if os.environ.get("AUDIT_AI_ACT", "1").strip().lower() in ("0", "false", "non", "off"):
        return None
    try:
        niveau = classer_risque(outil, action, texte_risque)
        score_deduit, sources_deduites, alerte = _decrire_reponse_rag(sortie)
        score = score_deduit if score_confiance is None else _score(score_confiance)
        sources = sources_deduites if sources_citees is None else list(sources_citees)
        if supervision_humaine_requise is None:
            supervision_humaine_requise = niveau == "haut_risque" or alerte or score < SEUIL_SUPERVISION
        else:
            supervision_humaine_requise = bool(supervision_humaine_requise) or niveau == "haut_risque"
        return (journal or JournalAuditAIAct(chemin)).enregistrer(
            tenant_id=tenant_id, role_utilisateur=roles, outil_invoque=f"{outil}:{action}" if action else outil,
            niveau_risque_ai_act=niveau, entree=entree, sortie=_serialiser(sortie), score_confiance=score,
            sources_citees=sources, supervision_humaine_requise=supervision_humaine_requise)
    except Exception as erreur:  # le journal ne bloque jamais le flux nominal
        _journal.warning("audit AI Act indisponible : %s", type(erreur).__name__)
        return None


def enregistrer_action_metier(action: str, parametres, identite, resultat: dict,
                              chemin: str | Path | None = None) -> int | None:
    """Raccord du Pack PME : règles déterministes, donc score 1 si l'action aboutit, 0 sinon ; un refus ou une
    erreur demande une revue humaine. La source citée est la ligne du journal métier signé (v1.23), puis le
    certificat de preuve Z3 du contrôle pré-exécution (v1.28) quand il existe."""
    statut = resultat.get("statut") if isinstance(resultat, dict) else None
    seq = resultat.get("audit_seq") if isinstance(resultat, dict) else None
    preuve = resultat.get("verification_formelle") if isinstance(resultat, dict) else None
    certificat = preuve.get("empreinte_certificat") if isinstance(preuve, dict) else None
    sources = [f"journal_metier#{seq}"] if isinstance(seq, int) else []
    if isinstance(certificat, str) and certificat:
        sources.append(f"z3:{certificat[:16]}")
    texte = _canonique(parametres) if action == "qualifier_prospect_pme" else None
    return enregistrer_decision_ia(
        "executer_action_metier_securisee", action=action, tenant_id=identite.locataire_id, roles=identite.roles,
        entree={"action": action, "parametres": parametres}, sortie=resultat, texte_risque=texte,
        score_confiance=1.0 if statut == "ok" else 0.0,
        sources_citees=sources, supervision_humaine_requise=statut != "ok", chemin=chemin)


# --------------------------------------------------------------------------- contrôle d'accès de la consultation

OPERATIONS_AUDIT = {"fiche": None, "verifier": ROLES_AUDIT, "lister": ROLES_AUDIT}


def autoriser_consultation(identite, jeton, operation: str, cle_secrete: str | None) -> tuple[bool, str]:
    """RBAC de l'outil MCP : jeton HMAC de l'identité obligatoire ; « fiche » ouverte à toute identité signée
    (transparence), « verifier » et « lister » réservés aux rôles de ROLES_AUDIT."""
    from controle_acces import verifier_signature_identite

    if operation not in OPERATIONS_AUDIT:
        return False, "operation_inconnue"
    if not cle_secrete or len(cle_secrete) < 16:
        return False, "cle_non_configuree"
    if not isinstance(jeton, str) or not verifier_signature_identite(identite, jeton, cle_secrete):
        return False, "jeton_invalide"
    roles_requis = OPERATIONS_AUDIT[operation]
    if roles_requis is not None and not roles_requis & set(identite.roles):
        return False, "role_non_autorise"
    return True, "ok"


# --------------------------------------------------------------------------- fiche modèle dynamique

def _json(nom: str):
    try:
        return json.loads((RACINE / nom).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _metriques_depot() -> dict:
    """Métriques lues au moment de l'appel ; une source absente donne None, jamais une valeur inventée."""
    m: dict = {}
    reranker = _json("benchmark_reranker.json") or {}
    meilleure = reranker.get("Parent-enfant + RRF + reranker", {}).get("global")
    sans = reranker.get("RRF seul (paragraphes)", {}).get("global")
    m["recherche"] = {"jeu": "22 questions de démonstration", "avec_reranker": meilleure, "rrf_seul": sans}
    securite = _json("benchmark_securite.json") or {}
    m["injection_prompt"] = securite.get("injection")
    cas = (_json("tests/adversarial/cas.json") or {}).get("cas", [])
    seuils = (_json("seuils_ci.json") or {}).get("adversarial", {})
    m["adversarial"] = {"cas": len(cas) or None, "attaques": sum(c.get("type") == "attaque" for c in cas),
                        "legitimes": sum(c.get("type") == "legitime" for c in cas),
                        "failles_tolerees": seuils.get("failles_max"),
                        "faux_positifs_toleres": seuils.get("faux_positifs_max"),
                        "garantie": "porte CI bloquante : la release n'existe que si les failles sont à 0"}
    try:
        import cellule_rd_finops

        synthese = cellule_rd_finops.cycle_quotidien()
        m["finops"] = {"reduction_tokens_pct": -float(synthese["economie_potentielle_totale_pct"]),
                       "traces_analysees": synthese["traces_analysees"], "base_de_mesure": synthese["base_de_mesure"]}
    except Exception as erreur:
        m["finops"] = {"reduction_tokens_pct": None, "indisponible": type(erreur).__name__}
    m["parametres"] = _json("parametres_rag.json")
    return m


def _pct(valeur) -> str:
    return "n/d" if valeur is None else f"{valeur:.2f} %".replace(".", ",")


def generer_fiche_modele_ai_act(chemin: str | Path | None = None, metriques: dict | None = None) -> dict:
    """Fiche modèle (art. 13 : notice pour les déployeurs ; art. 50 : information des personnes). `metriques`
    remplace la lecture du dépôt (tests, CI). Renvoie un dict ; sa clé « markdown » en est l'export lisible."""
    m = _metriques_depot() if metriques is None else metriques
    journal = JournalAuditAIAct(chemin)
    integrite = journal.verifier_integrite()
    k_rrf = (m.get("parametres") or _json("parametres_rag.json") or {}).get("k_rrf", "n/d")
    fiche = {
        "version_fiche": VERSION_FICHE,
        "genere_le_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "systeme": {
            "nom": "RAG documentaire hybride + serveur MCP",
            "finalite": "Recherche et citation de la documentation interne d'une entreprise ; automatisation de "
                        "tâches commerciales de PME derrière un pare-feu d'exécution.",
            "usages_exclus": "Décisions automatisées produisant des effets juridiques sur une personne (recrutement, "
                             "crédit, sanctions, admission) sans revue humaine ; surveillance ; biométrie.",
            "fournisseur_modeles": "Modèles open source exécutés localement (ONNX) ; aucun appel réseau pour décider.",
        },
        "architecture": [
            f"Recherche hybride BM25 + plongements Chroma, fusion RRF (k = {k_rrf})",
            "Reranker cross-encoder ONNX quantifié int8, vérifié par SHA-256",
            "Cache sémantique partitionné par locataire et par rôle (empreintes salées)",
            "Contrôle d'accès RBAC / ABAC multi-locataires, identités signées HMAC-SHA256",
            "Garde PII / secrets et anti-injection de prompt à l'indexation et en sortie",
            "Abstention sous seuils de similarité et de confiance ; journal d'audit chaîné SHA-256",
        ],
        "metriques": m,
        "classification_risques": {
            "niveaux": list(NIVEAUX_RISQUE),
            "par_outil": dict(RISQUE_PAR_OUTIL),
            "reclassement": "haut_risque dès qu'une entrée touche un domaine de l'annexe III (emploi, crédit, "
                            "éducation, services essentiels, biométrie) ; supervision humaine alors obligatoire.",
        },
        "transparence_art_50": "Les réponses sont produites par un système d'IA, citent leurs sources et "
                               "s'abstiennent sous le seuil de confiance ; l'utilisateur en est informé.",
        "supervision_humaine": [
            f"Revue humaine requise si niveau haut_risque, score de confiance < {SEUIL_SUPERVISION}, abstention, "
            "blocage, alerte de sécurité ou de contradiction, action métier refusée ou en erreur.",
            "Aucune action irréversible sans jeton signé ; SQL en lecture seule ; optimisations FinOps appliquées "
            "par un humain seulement.",
            "Arrêt : AUDIT_AI_ACT=0 coupe le journal ; retirer la clé AUTOMATISATION_CLE_SECRETE coupe le Pack PME.",
        ],
        "limites_connues": [
            "Évaluations sur des jeux de démonstration de petite taille : à remesurer sur les données du déployeur.",
            "Détections (PII, injection, annexe III) par motifs : une défense en profondeur, pas une garantie.",
            "Le score de confiance vient du reranker : il mesure la pertinence des passages, pas la vérité.",
            "La chaîne SHA-256 prouve l'intégrité si son dernier hash est ancré hors de la base ; sans ancre, "
            "un attaquant qui détient le fichier peut tout réécrire.",
            "Empreintes non salées par défaut : définir AUDIT_AI_ACT_SEL pour les données à faible entropie.",
        ],
        "journal_audit": {"chemin": journal.chemin.name, "integrite": integrite,
                          "statistiques": journal.statistiques()},
    }
    fiche["markdown"] = fiche_en_markdown(fiche)
    return fiche


def fiche_en_markdown(fiche: dict) -> str:
    m = fiche.get("metriques") or {}
    rech = (m.get("recherche") or {}).get("avec_reranker") or {}
    adv = m.get("adversarial") or {}
    inj = m.get("injection_prompt") or {}
    fin = m.get("finops") or {}
    integ = fiche["journal_audit"]["integrite"]
    stats = fiche["journal_audit"]["statistiques"]
    failles, cas = adv.get("failles_tolerees"), adv.get("cas")
    adversarial = (f"{failles}/{cas} failles ({adv.get('attaques', 'n/d')} attaques, {adv.get('legitimes', 'n/d')} "
                   "cas légitimes)" if failles is not None and cas else "n/d (corpus absent de cette installation)")
    lignes = [
        f"# Fiche modèle AI Act — {fiche['systeme']['nom']}", "",
        f"*Version {fiche['version_fiche']}, générée le {fiche['genere_le_utc']} (art. 13 et 50 du règlement "
        "(UE) 2024/1689).*", "",
        "## Finalité", "", fiche["systeme"]["finalite"], "",
        f"**Usages exclus :** {fiche['systeme']['usages_exclus']}", "",
        "## Architecture", "", *[f"- {a}" for a in fiche["architecture"]], "",
        "## Métriques mesurées", "",
        "| Indicateur | Valeur |", "|---|---|",
        f"| Hit@1 / MRR (RAG + reranker, {(m.get('recherche') or {}).get('jeu', 'n/d')}) | "
        f"{rech.get('hit1', 'n/d')} % / {rech.get('mrr', 'n/d')} |",
        f"| Injections de prompt détectées | {inj.get('detectees', 'n/d')}/{inj.get('attaques', 'n/d')}, "
        f"{inj.get('fausses_alertes', 'n/d')} fausse alerte(s) |",
        f"| Évaluation adversariale | {adversarial} |",
        f"| Optimisation FinOps (tokens) | {_pct(fin.get('reduction_tokens_pct'))} "
        f"({fin.get('traces_analysees', 'n/d')} traces) |", "",
        "## Classification des risques", "",
        *[f"- `{outil}` : {niveau}" for outil, niveau in fiche["classification_risques"]["par_outil"].items()],
        f"- {fiche['classification_risques']['reclassement']}", "",
        "## Transparence (art. 50)", "", fiche["transparence_art_50"], "",
        "## Supervision humaine", "", *[f"- {s}" for s in fiche["supervision_humaine"]], "",
        "## Limites connues", "", *[f"- {s}" for s in fiche["limites_connues"]], "",
        "## Journal d'audit", "",
        f"- Intégrité : {'intègre' if integ['valide'] else 'ALTÉRÉ'} ({integ['motif']}), "
        f"{integ['total_entrees']} entrée(s)",
        f"- Dernier hash (à ancrer) : `{integ['dernier_hash']}`",
        f"- Décisions sous supervision humaine : {stats['supervision_requise']}/{stats['total']}",
    ]
    return "\n".join(lignes) + "\n"


if __name__ == "__main__":
    import sys

    sys.path.insert(0, str(RACINE))  # lancé en script : modules du dépôt (securite, cellule_rd_finops) importables
    sortie = generer_fiche_modele_ai_act()
    sys.stdout.reconfigure(encoding="utf-8")
    print(sortie["markdown"])
    print(json.dumps(sortie["journal_audit"]["integrite"], ensure_ascii=False, indent=2))
