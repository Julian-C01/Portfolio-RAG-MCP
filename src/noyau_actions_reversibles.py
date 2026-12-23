"""Noyau d'actions réversibles (v1.50, étape 61) : exécuteur souverain, porte de certificat, bac à sable
transactionnel, journal JSONL chaîné SHA-256 et annulation au bit près.

Les étapes 52 à 60 décident : elles certifient une réponse (étape 57) ou prouvent qu'un scénario respecte les
règles écrites (étape 60). Aucune n'agit. Ce module est le seul endroit du dépôt où un verdict devient une
écriture, et il n'écrit qu'à trois conditions : un certificat scellé l'autorise, l'état d'avant est gardé, et
l'écriture se défait.

1. Porte (`PorteCertificatZ3`). Une action n'entre qu'avec un certificat d'audit dont le verdict est
   `CERTIFIE_Z3_CONTREFACTUEL` (CertificatAuditRAG de l'étape 57) ou `SCENARIO_CONFORME_Z3` (rapport de l'étape
   60), chacun dans sa propre forme : un verdict de l'un porté par la forme de l'autre est refusé. Le scellé
   SHA-256 est rejoué avec la fonction de l'émetteur (`verifier_certificat`), puis la cohérence interne est
   contrôlée (`controler_certificat` : un verdict changé puis rescellé ne suit plus l'arrêt, le statut Z3 ni
   le tribunal). Les paramètres (type d'action, cible, clés et textes de la charge) sont passés au crible :
   injection (`securite.detecter_injection`), commandes interdites (suppression récursive, interpréteur,
   exécution de code, SQL destructif, substitution et enchaînement shell, traversée de chemin, balise active),
   caractères de contrôle. Tout écart rend `ACTION_BLOQUEE_NON_CERTIFIEE`, sans toucher au registre.
2. Bac à sable (`TransactionReversible`). Quatre actions, en liste blanche : `PUBLIER_RAPPORT_AUDIT`,
   `METTRE_A_JOUR_REGISTRE`, `EMETTRE_ALERTE_CONFORMITE`, `APPLIQUER_PARAMETRE_VALIDE`. Chacune modifie un seul
   fichier, le registre JSON de sa cible, dans `registres/` du dossier du noyau ; la cible est un nom simple
   (minuscules, chiffres, tiret, souligné), jamais un chemin. Avant la mutation, les octets exacts du registre
   sont lus (`etat_avant`) et déposés dans `instantanes/<sha256>.bin`. Le nouveau registre est écrit à côté
   puis mis en place par un renommage atomique.
3. Journal. Chaque exécution, chaque annulation et chaque refus est une ligne de `journal_transactions.jsonl` :
   numéro de séquence, identifiant de transaction, certificat qui a autorisé, empreinte de la charge, résumés
   de l'état avant et après, empreinte de la ligne précédente et empreinte SHA-256 de la ligne. Le journal ne
   se réécrit jamais ; le reçu rendu à l'appelant est cette ligne, plus la latence.
4. Annulation (`annuler_transaction`). Le registre est restauré depuis l'instantané, dont l'empreinte est
   recalculée avant usage ; un registre qui n'existait pas est supprimé. Une ligne `ANNULEE_ROLLBACK` est
   ajoutée à la chaîne. Une transaction déjà annulée, inconnue ou refusée n'est pas annulée, et l'annulation
   est refusée si le registre n'est plus dans l'état laissé par la transaction (transaction ultérieure sur la
   même cible, ou modification externe) : les transactions d'une cible se défont dans l'ordre inverse.

Déterministe, sans modèle, 0 token cloud ; budget de 5 ms par opération, hors écriture forcée sur disque
(`durable=True` ajoute un `fsync` par fichier). Un verrou de fichier sérialise les écrivains d'un même dossier.
Rouvrir en lecture un fichier que l'on vient de modifier coûte plusieurs millisecondes sur un poste dont
l'antivirus analyse à l'ouverture : le noyau garde donc en mémoire la chaîne vérifiée et les octets des
registres qu'il a lus ou écrits, et ne relit un fichier que si sa signature (taille, date, identifiant) a
changé. `relire_registres=True` relit le registre à chaque opération ; `verifier_chaine` et
`verifier_integrite` relisent toujours tout.

Limites. Le scellé SHA-256 des certificats prouve qu'ils n'ont pas changé, pas qui les a émis : l'algorithme
est public et sans clé, donc un certificat fabriqué de toutes pièces, cohérent et scellé, passerait la porte.
Le certificat n'est pas lié au contenu de l'action : le journal dit quel certificat a autorisé quelle
écriture, il ne prouve pas que l'audit portait sur elle. La chaîne détecte une ligne modifiée ou retirée du
milieu ; un journal réécrit en entier, ou tronqué par la fin, ne se détecte qu'avec un reçu gardé ailleurs
(`contient`). Le crible des commandes est une liste noire prudente : un rapport qui cite « rm -rf » est
refusé. Sans `durable`, une coupure de courant peut perdre les dernières écritures, registre et journal.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import sys
import tempfile
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/noyau_actions_reversibles.py »
    sys.path.insert(0, str(RACINE_PROJET))

import securite
from src import rag_retrocausal_certifie as retrocausal
from src import simulateur_impact_whatif as simulateur

VERSION = "1.50"
SCHEMA = "usine-gnj/noyau-actions/1"
SCHEMA_REGISTRE = "usine-gnj/registre-actions/1"
EXECUTEE, BLOQUEE = "ACTION_EXECUTEE_CERTIFIEE", "ACTION_BLOQUEE_NON_CERTIFIEE"
ANNULEE, ROLLBACK_REFUSE = "ANNULEE_ROLLBACK", "ROLLBACK_REFUSE"
STATUTS = (EXECUTEE, BLOQUEE, ANNULEE, ROLLBACK_REFUSE)
EXECUTION, ROLLBACK, REFUS = "EXECUTION", "ROLLBACK", "REFUS"
EVENEMENTS = (EXECUTION, ROLLBACK, REFUS)
PUBLIER, METTRE_A_JOUR = "PUBLIER_RAPPORT_AUDIT", "METTRE_A_JOUR_REGISTRE"
ALERTER, PARAMETRER = "EMETTRE_ALERTE_CONFORMITE", "APPLIQUER_PARAMETRE_VALIDE"
ACTIONS = (PUBLIER, METTRE_A_JOUR, ALERTER, PARAMETRER)
ORIGINE_RAG, ORIGINE_SIMULATEUR = "rag_retrocausal_certifie", "simulateur_impact_whatif"
VERDICTS_AUTORISES = {retrocausal.CERTIFIE: ORIGINE_RAG, simulateur.CONFORME: ORIGINE_SIMULATEUR}
NIVEAUX_ALERTE = ("INFO", "AVERTISSEMENT", "CRITIQUE")
# Motifs de blocage à la porte
CERTIFICAT_ABSENT, CERTIFICAT_INCONNU = "CERTIFICAT_ABSENT", "CERTIFICAT_FORME_INCONNUE"
VERDICT_NON_AUTORISE, EMPREINTE_ALTEREE = "VERDICT_NON_AUTORISE", "EMPREINTE_ALTEREE"
CERTIFICAT_INCOHERENT = "CERTIFICAT_INCOHERENT"
INJECTION_DETECTEE, COMMANDE_INTERDITE = "INJECTION_DETECTEE", "COMMANDE_INTERDITE"
ACTION_HORS_LISTE, CIBLE_INVALIDE = "ACTION_HORS_LISTE", "CIBLE_INVALIDE"
# Motifs de refus d'une annulation
TRANSACTION_INVALIDE, TRANSACTION_INCONNUE = "TRANSACTION_INVALIDE", "TRANSACTION_INCONNUE"
TRANSACTION_NON_EXECUTEE, ROLLBACK_DEJA_EFFECTUE = "TRANSACTION_NON_EXECUTEE", "ROLLBACK_DEJA_EFFECTUE"
ETAT_DIVERGENT, INSTANTANE_CORROMPU = "ETAT_DIVERGENT", "INSTANTANE_CORROMPU"
JOURNAL_CORROMPU = "JOURNAL_CORROMPU"
HORS_LISTE, INVALIDE = "HORS_LISTE", "INVALIDE"
GENESE = "0" * 64
BUDGET_LATENCE_MS = 5.0
MAX_PAYLOAD_OCTETS = 16_384
MAX_REGISTRE_OCTETS = 1_048_576
MAX_PROFONDEUR = 6
MAX_TITRE, MAX_CONTENU, MAX_MESSAGE, MAX_REFERENCE, MAX_VALEUR_TEXTE = 200, 8_000, 2_000, 120, 200
MAX_NOYAUX = 32                 # noyaux gardés en mémoire, un par dossier
MAX_MEMOIRE = 32                # registres gardés en mémoire par noyau
MAX_MEMOIRE_OCTETS = 262_144    # au-delà, un registre est relu à chaque opération
MAX_ETATS_OCTETS = 4_194_304    # états antérieurs gardés en mémoire par noyau, les plus récents
ANNULATIONS_A_FROID = 16        # banc : annulations par un noyau neuf, sans rien en mémoire
REPETITIONS_BANC = 200
ECHAUFFEMENT_BANC = 8
HORS_SCELLE = ("empreinte_sha256", "journal", "latence_ms", "budget_latence_ms", "dans_budget_latence")
VARIABLE_DOSSIER = "USINE_NOYAU_ACTIONS_CHEMIN"
NOM_DOSSIER = "noyau_actions"
NOM_JOURNAL = "journal_transactions.jsonl"
NOM_VERROU = "noyau.verrou"
DOSSIER_REGISTRES, DOSSIER_INSTANTANES = "registres", "instantanes"

_RE_SHA256 = re.compile(r"[0-9a-f]{64}")
_RE_TRANSACTION = re.compile(r"tx-[0-9a-f]{24}")
_RE_CIBLE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RE_CLE = re.compile(r"[^\W_][\w .:-]{0,119}")
_RE_PARAMETRE = re.compile(r"[a-z][a-z0-9_.]{0,63}")
_NOMS_RESERVES = frozenset({"con", "prn", "aux", "nul", *(f"com{n}" for n in range(1, 10)),
                            *(f"lpt{n}" for n in range(1, 10))})
_RE_CONTROLE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_RE_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_OUTILS_SHELL = (r"(?:rm|del|curl|wget|bash|sh|powershell|pwsh|cmd|chmod|chown|sudo|shutdown|reboot|kill|nc|ncat"
                 r"|iex|python\d?)\b")
_TUBE_SHELL = r"[^\n|]*\|\s*(?:ba|z)?sh\b"


def _regle(nom: str, litteral: str, suite: str = "", mot: bool = True) -> tuple:
    """Règle du crible : un déclencheur littéral, cherché d'abord comme simple sous-chaîne, puis le motif qui
    commence par lui. `mot` exige que le déclencheur ne soit pas la fin d'un mot plus long (« terme -r »)."""
    garde = f"(?<![a-z0-9_]{re.escape(litteral)})" if mot else ""
    return nom, litteral, re.compile(re.escape(litteral) + garde + suite)


_COMMANDES = tuple(_regle(*regle) for regle in (
    ("suppression_recursive", "rm", r"\s+-[a-z]*[rf][a-z]*\b"), ("suppression_recursive", "rmdir", r"\s+/s\b"),
    ("suppression_recursive", "rd", r"\s+/s\b"), ("suppression_recursive", "del", r"\s+/[a-z]\b"),
    ("suppression_recursive", "remove-item"), ("suppression_recursive", "shutil.rmtree"),
    ("formatage_disque", "format", r"\s+[a-z]:"), ("formatage_disque", "mkfs", r"(?:\.\w+)?\b"),
    ("formatage_disque", "dd", r"\s+if="),
    ("interpreteur", "powershell", r"(?:\.exe)?\s+[-/]\w"), ("interpreteur", "pwsh", r"(?:\.exe)?\s+[-/]\w"),
    ("interpreteur", "cmd", r"(?:\.exe)?\s+/\w"), ("interpreteur", "sh", r"\s+-c\b", False),
    ("interpreteur", "invoke-expression"), ("interpreteur", "iex", r"\s*\("),
    ("execution_code", "eval", r"\s*\("), ("execution_code", "exec", r"\s*\("),
    ("execution_code", "execfile", r"\s*\("), ("execution_code", "system", r"\s*\("),
    ("execution_code", "popen", r"\s*\(", False),
    ("execution_code", "os.", r"(?:system|popen|remove|unlink|rmdir)\b"),
    ("execution_code", "subprocess.", r"\w+"), ("execution_code", "__import__", "", False),
    ("telechargement_execute", "curl", _TUBE_SHELL), ("telechargement_execute", "wget", _TUBE_SHELL),
    ("telechargement_execute", "invoke-webrequest", _TUBE_SHELL),
    ("substitution_shell", "$(", r"[^)\n]*\)", False), ("substitution_shell", "${", r"[^}\n]*\}", False),
    ("enchainement_shell", ";", rf"\s*{_OUTILS_SHELL}", False),
    ("enchainement_shell", "&&", rf"\s*{_OUTILS_SHELL}", False),
    ("enchainement_shell", "|", rf"\|?\s*{_OUTILS_SHELL}", False),
    ("sql_destructif", "drop", r"\s+(?:table|database|schema)\b"), ("sql_destructif", "truncate", r"\s+table\b"),
    ("sql_destructif", "delete", r"\s+from\b"), ("sql_destructif", "union", r"\s+(?:all\s+)?select\b"),
    ("sql_destructif", "'", r"\s*or\s+'?\d+'?\s*=\s*'?\d+", False), ("sql_destructif", ";", r"\s*--", False),
    ("privileges", "sudo", r"\s+\w"), ("privileges", "chmod", r"\s+(?:-r\s+)?[0-7]{3,4}\b"),
    ("privileges", "chown", r"\s+\w"), ("privileges", "runas", r"\s+/"), ("privileges", "net", r"\s+user\b"),
    ("privileges", "reg", r"\s+(?:add|delete)\b"),
    ("arret_systeme", "shutdown", r"\s+[-/]\w"), ("arret_systeme", "reboot", r"\b"),
    ("arret_systeme", "halt", r"\s+-"), ("arret_systeme", "kill", r"\s+-9\b"), ("arret_systeme", "taskkill", r"\b"),
    ("traversee_chemin", "../", r"(?<![^\\/\s\"'=]\.\./)", False),
    ("traversee_chemin", "..\\", r"(?<![^\\/\s\"'=]\.\.\\)", False),
    ("traversee_chemin", "/etc/", r"(?:passwd|shadow)\b", False),
    ("traversee_chemin", ":\\windows\\", "", False), ("traversee_chemin", "~/.ssh", r"\b", False),
    ("balise_active", "<", r"\s*(?:script|iframe)\b", False), ("balise_active", "javascript", r"\s*:"),
    ("balise_active", "onerror", r"\s*="), ("balise_active", "onload", r"\s*="),
    ("balise_active", "onclick", r"\s*="),
))
MOTIFS_COMMANDES = tuple(dict.fromkeys(regle[0] for regle in _COMMANDES))
_CHAMPS = {PUBLIER: (("titre", "contenu"), ("reference",)), METTRE_A_JOUR: (("cle", "valeur"), ()),
           ALERTER: (("niveau", "message"), ("reference",)), PARAMETRER: (("parametre", "valeur"), ())}
_POLITIQUE_BANC = ("Le montant du prêt est de 80 000 €. Le taux est de 4 %.",
                   "Le montant du prêt ne peut pas dépasser 100 000 €. Le taux doit rester inférieur ou égal à 5 %.")
_CHARGES_BANC = (
    (PUBLIER, "rapports-audit", {"titre": "Audit du prêt", "contenu": "Le scénario respecte les plafonds écrits."}),
    (METTRE_A_JOUR, "registre-conformite", {"cle": "pret.statut", "valeur": {"conforme": True, "marge": 12000}}),
    (ALERTER, "alertes-conformite", {"niveau": "INFO", "message": "Scénario à +10 % : aucune règle franchie."}),
    (PARAMETRER, "parametres-credit", {"parametre": "pret.montant_max", "valeur": 88000}),
)


class ErreurNoyau(ValueError):
    """Appel mal formé (type, charge hors contrat) ou dossier du noyau inutilisable (journal ou registre
    illisible, écriture impossible). Un refus de la porte n'est pas une erreur : il rend un reçu bloqué."""


class ErreurInstantane(ErreurNoyau):
    """L'instantané d'un état antérieur est absent, ou son contenu ne porte plus l'empreinte attendue."""


# ------------------------------------------------------------------------------------------ formes et scellés
def _canonique(objet) -> bytes:
    """Forme canonique des étapes 36 à 60, NaN et infinis refusés : une empreinte ne dépend pas de l'ordre."""
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _empreinte(corps: dict) -> str:
    """SHA-256 d'une ligne du journal ou d'un reçu, hors mesures du poste et hors scellé lui-même."""
    return hashlib.sha256(_canonique({cle: valeur for cle, valeur in corps.items()
                                      if cle not in HORS_SCELLE})).hexdigest()


def _motif(code: str, detail: str) -> dict:
    return {"code": code, "detail": detail}


def _horloge() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _identifiant(sequence: int, tete: str, horodatage: str, payload_sha256: str | None) -> str:
    """Identifiant de transaction : dérivé de la position dans la chaîne, donc unique et rejouable."""
    graine = f"{sequence}|{tete}|{horodatage}|{payload_sha256}".encode()
    return "tx-" + hashlib.sha256(graine).hexdigest()[:24]


def cible_valide(cible) -> bool:
    """Vrai pour un nom de registre simple : ni chemin, ni extension, ni nom de périphérique Windows."""
    return isinstance(cible, str) and bool(_RE_CIBLE.fullmatch(cible)) and cible not in _NOMS_RESERVES


def _inspecter(payload: dict) -> tuple:
    """Empreinte de la charge et liste de ses textes (clés et valeurs), pour le crible de la porte."""
    textes = []

    def visiter(valeur, niveau: int) -> None:
        if niveau > MAX_PROFONDEUR:
            raise ErreurNoyau(f"payload : plus de {MAX_PROFONDEUR} niveaux d'imbrication")
        if isinstance(valeur, str):
            textes.append(valeur)
        elif isinstance(valeur, dict):
            for cle, element in valeur.items():
                if not isinstance(cle, str):
                    raise ErreurNoyau("payload : une clé n'est pas un texte")
                textes.append(cle)
                visiter(element, niveau + 1)
        elif isinstance(valeur, (list, tuple)):
            for element in valeur:
                visiter(element, niveau + 1)
        elif valeur is not None and not isinstance(valeur, (bool, int, float)):
            raise ErreurNoyau(f"payload : type hors JSON ({type(valeur).__name__})")

    visiter(payload, 0)
    try:
        forme = _canonique(payload)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurNoyau("payload : contenu non représentable en JSON (NaN, infini ou texte mal formé)") from exc
    if len(forme) > MAX_PAYLOAD_OCTETS:
        raise ErreurNoyau(f"payload : {len(forme)} octets, au plus {MAX_PAYLOAD_OCTETS} admis")
    return hashlib.sha256(forme).hexdigest(), textes


def _commande_interdite(texte: str) -> str | None:
    """Nom du motif interdit trouvé dans le texte, sinon None. Le texte est ramené à sa forme de compatibilité
    et débarrassé des caractères invisibles avant la recherche : « r<zéro-largeur>m -rf » est lu « rm -rf »."""
    plat = unicodedata.normalize("NFKC", texte)
    if _RE_CONTROLE.search(plat):
        return "caractere_de_controle"
    plat = _RE_INVISIBLE.sub("", plat).casefold()
    for nom, litteral, motif in _COMMANDES:
        if litteral in plat and motif.search(plat):
            return nom
    return None


# ------------------------------------------------------------------------------------------------- la porte
@dataclass(frozen=True)
class DecisionPorte:
    """Verdict de la porte : `motifs` vide si l'action entre ; `certificat` dit qui l'a autorisée."""
    autorisee: bool
    motifs: tuple
    certificat: dict

    @property
    def codes(self) -> tuple:
        return tuple(motif["code"] for motif in self.motifs)


def _integre(emetteur, certificat: dict) -> bool:
    try:
        return bool(emetteur.verifier_certificat(certificat))
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return False


def _incoherences(origine: str, certificat: dict) -> list:
    """Champs d'un certificat intègre qui ne se tiennent pas entre eux (nom du champ seul, jamais sa valeur)."""
    if origine == ORIGINE_RAG:
        champs = [anomalie.split(" : ")[0].strip() for anomalie in retrocausal.controler_certificat(certificat)]
        if certificat.get("schema") != retrocausal.SCHEMA:
            champs.append("schema")
        return champs
    champs = []
    if certificat.get("schema") != simulateur.SCHEMA:
        champs.append("schema")
    if certificat.get("tokens_cloud") != 0:
        champs.append("tokens_cloud")
    if certificat.get("violations"):
        champs.append("violations")
    return champs


class PorteCertificatZ3:
    """Porte d'entrée du noyau. Elle ne lit que le certificat et les paramètres ; elle n'écrit rien."""

    def __init__(self, actions: tuple = ACTIONS):
        self.actions = tuple(action for action in actions if action in ACTIONS)

    def examiner_certificat(self, certificat) -> tuple:
        """Rend (identité du certificat, motifs de refus). L'identité ne recopie que des valeurs connues du
        noyau : un verdict ou une empreinte mal formés y deviennent None."""
        identite = {"origine": None, "verdict": None, "empreinte_sha256": None}
        if not isinstance(certificat, dict) or not certificat:
            return identite, [_motif(CERTIFICAT_ABSENT, "aucun certificat d'audit n'accompagne l'action")]
        if "verdict_global" in certificat:
            origine, emetteur, verdict = ORIGINE_RAG, retrocausal, certificat.get("verdict_global")
            empreinte = certificat.get("empreinte_sha256")
        elif "verdict_z3" in certificat:
            origine, emetteur, verdict = ORIGINE_SIMULATEUR, simulateur, certificat.get("verdict_z3")
            scelle = certificat.get("certificat")
            empreinte = scelle.get("empreinte_sha256") if isinstance(scelle, dict) else None
        else:
            return identite, [_motif(CERTIFICAT_INCONNU, "ni CertificatAuditRAG (étape 57) ni rapport de "
                                                         "simulation (étape 60)")]
        connu = isinstance(verdict, str) and verdict in emetteur.VERDICTS
        identite["origine"], identite["verdict"] = origine, verdict if connu else None
        if isinstance(empreinte, str) and _RE_SHA256.fullmatch(empreinte):
            identite["empreinte_sha256"] = empreinte
        motifs = []
        if not connu:
            motifs.append(_motif(VERDICT_NON_AUTORISE, "verdict absent ou inconnu de l'émetteur"))
        elif VERDICTS_AUTORISES.get(verdict) != origine:
            motifs.append(_motif(VERDICT_NON_AUTORISE, f"{verdict} n'ouvre aucune action"))
        if identite["empreinte_sha256"] is None or not _integre(emetteur, certificat):
            motifs.append(_motif(EMPREINTE_ALTEREE, "le scellé SHA-256 ne se rejoue pas : certificat modifié "
                                                    "ou falsifié"))
        else:
            champs = _incoherences(origine, certificat)
            if champs:
                motifs.append(_motif(CERTIFICAT_INCOHERENT, "champs qui ne suivent pas le verdict : "
                                     + ", ".join(sorted(set(champs))[:6])))
        return identite, motifs

    def examiner_parametres(self, type_action: str, cible: str, textes: list) -> list:
        """Motifs de refus tenant aux paramètres : action hors liste blanche, cible qui n'est pas un nom simple,
        commande interdite ou injection dans un texte. Le texte en cause n'est jamais recopié."""
        motifs = []
        if type_action not in self.actions:
            motifs.append(_motif(ACTION_HORS_LISTE, "type d'action hors liste blanche"))
        if not cible_valide(cible):
            motifs.append(_motif(CIBLE_INVALIDE, "la cible doit être un nom simple, pas un chemin"))
        texte = "\n".join((type_action, cible, *textes))
        commande = _commande_interdite(texte)
        if commande:
            motifs.append(_motif(COMMANDE_INTERDITE, commande))
        analyse = securite.detecter_injection(texte)
        if analyse.suspect:
            motifs.append(_motif(INJECTION_DETECTEE, ", ".join(sorted(analyse.categories)) or "injection"))
        return motifs

    def evaluer(self, type_action: str, cible: str, payload: dict, certificat, textes: list | None = None
                ) -> DecisionPorte:
        if textes is None:
            textes = _inspecter(payload)[1]
        identite, motifs = self.examiner_certificat(certificat)
        motifs += self.examiner_parametres(type_action, cible, textes)
        return DecisionPorte(not motifs, tuple(motifs), identite)


# ------------------------------------------------------------------------------------- contrat des charges
def _texte_borne(nom: str, valeur, maximum: int) -> str:
    if not isinstance(valeur, str) or not valeur.strip() or len(valeur) > maximum:
        raise ErreurNoyau(f"payload.{nom} : texte non vide d'au plus {maximum} caractères attendu")
    return valeur


def valider_payload(type_action: str, payload: dict) -> dict:
    """Charge utile réduite à son contrat : champs requis présents, aucun champ en trop, types et bornes."""
    requis, facultatifs = _CHAMPS[type_action]
    manquants = [champ for champ in requis if champ not in payload]
    if manquants:
        raise ErreurNoyau(f"payload : champ requis absent pour {type_action} ({', '.join(manquants)})")
    en_trop = len(set(payload) - set(requis) - set(facultatifs))
    if en_trop:
        raise ErreurNoyau(f"payload : {en_trop} champ(s) hors contrat pour {type_action} "
                          f"(admis : {', '.join(requis + facultatifs)})")
    charge = {}
    if type_action == PUBLIER:
        charge["titre"] = _texte_borne("titre", payload["titre"], MAX_TITRE)
        charge["contenu"] = _texte_borne("contenu", payload["contenu"], MAX_CONTENU)
    elif type_action == METTRE_A_JOUR:
        cle = payload["cle"]
        if not isinstance(cle, str) or not _RE_CLE.fullmatch(cle):
            raise ErreurNoyau("payload.cle : 1 à 120 lettres, chiffres, espaces ou « . : - _ », initiale "
                              "alphanumérique")
        charge["cle"], charge["valeur"] = cle, payload["valeur"]
    elif type_action == ALERTER:
        if payload["niveau"] not in NIVEAUX_ALERTE:
            raise ErreurNoyau(f"payload.niveau : {', '.join(NIVEAUX_ALERTE)} attendu")
        charge["niveau"] = payload["niveau"]
        charge["message"] = _texte_borne("message", payload["message"], MAX_MESSAGE)
    else:
        nom, valeur = payload["parametre"], payload["valeur"]
        if not isinstance(nom, str) or not _RE_PARAMETRE.fullmatch(nom):
            raise ErreurNoyau("payload.parametre : nom en minuscules, chiffres, « . » ou « _ », 64 caractères "
                              "au plus, initiale alphabétique")
        if isinstance(valeur, str):
            _texte_borne("valeur", valeur, MAX_VALEUR_TEXTE)
        elif not isinstance(valeur, (bool, int, float)):
            raise ErreurNoyau("payload.valeur : nombre, booléen ou texte court attendu")
        charge["parametre"], charge["valeur"] = nom, valeur
    if "reference" in payload:
        charge["reference"] = _texte_borne("reference", payload["reference"], MAX_REFERENCE)
    return charge


# --------------------------------------------------------------------------------------- registres sur disque
@dataclass(frozen=True)
class EtatRegistre:
    """État exact d'un registre à un instant : ses octets, ou son absence."""
    existe: bool
    contenu: bytes = b""

    @cached_property
    def sha256(self) -> str | None:
        return hashlib.sha256(self.contenu).hexdigest() if self.existe else None

    def resume(self) -> dict:
        return {"existe": self.existe, "sha256": self.sha256, "octets": len(self.contenu) if self.existe else 0}


def _signature(chemin: Path) -> tuple | None:
    """Taille, date de modification et identifiant du fichier ; None s'il est absent ou inaccessible."""
    try:
        etat = chemin.stat()
    except OSError:
        return None
    return etat.st_size, etat.st_mtime_ns, etat.st_ino


def _lire_etat(chemin: Path) -> EtatRegistre:
    if chemin.is_symlink():
        raise ErreurNoyau(f"registre « {chemin.stem} » : lien symbolique refusé")
    try:
        contenu = chemin.read_bytes()
    except FileNotFoundError:
        return EtatRegistre(False)
    except OSError as exc:
        raise ErreurNoyau(f"registre « {chemin.stem} » : lecture impossible ({type(exc).__name__})") from exc
    if len(contenu) > MAX_REGISTRE_OCTETS:
        raise ErreurNoyau(f"registre « {chemin.stem} » : plus de {MAX_REGISTRE_OCTETS} octets")
    return EtatRegistre(True, contenu)


def _remplacer(source: Path, cible: Path) -> None:
    """Renommage atomique ; sous Windows, un antivirus qui tient le fichier une fraction de seconde le refuse."""
    for essai in range(5):
        try:
            os.replace(source, cible)
            return
        except PermissionError:
            if essai == 4:
                raise
            time.sleep(0.002 * (essai + 1))


def _ecrire_atomique(chemin: Path, contenu: bytes, durable: bool = False) -> None:
    """Écrit à côté puis renomme : le fichier porte l'ancien contenu ou le nouveau, jamais un mélange."""
    provisoire = chemin.with_name(f".{chemin.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        try:
            flux = provisoire.open("wb")
        except FileNotFoundError:
            chemin.parent.mkdir(parents=True, exist_ok=True)
            flux = provisoire.open("wb")
        with flux:
            flux.write(contenu)
            flux.flush()
            if durable:
                os.fsync(flux.fileno())
        _remplacer(provisoire, chemin)
    except BaseException:
        provisoire.unlink(missing_ok=True)
        raise


def _ecrire_direct(chemin: Path, contenu: bytes, durable: bool = False) -> None:
    """Écriture simple, pour un fichier adressé par son contenu : son empreinte est recalculée à l'usage, et
    un dépôt interrompu, donc trop court, est réécrit à la capture suivante."""
    try:
        flux = chemin.open("wb")
    except FileNotFoundError:
        chemin.parent.mkdir(parents=True, exist_ok=True)
        flux = chemin.open("wb")
    with flux:
        flux.write(contenu)
        flux.flush()
        if durable:
            os.fsync(flux.fileno())


class _MemoireEtats:
    """États antérieurs récents, rangés par empreinte. Un instantané encore en mémoire n'est pas relu sur
    disque ; dans les deux cas son empreinte est recalculée avant usage, la mémoire n'est donc jamais crue."""

    def __init__(self, plafond: int = MAX_ETATS_OCTETS):
        self.plafond, self.octets = plafond, 0
        self.etats: dict = {}

    def retenir(self, etat: EtatRegistre) -> None:
        if not etat.existe or len(etat.contenu) > MAX_MEMOIRE_OCTETS or etat.sha256 in self.etats:
            return
        self.etats[etat.sha256] = etat.contenu
        self.octets += len(etat.contenu)
        while self.octets > self.plafond:
            self.octets -= len(self.etats.pop(next(iter(self.etats))))

    def trouver(self, empreinte: str) -> bytes | None:
        return self.etats.get(empreinte)


def _charger_instantane(instantanes: Path, resume: dict, etats: _MemoireEtats | None = None) -> EtatRegistre:
    """État antérieur rendu par la mémoire ou relu depuis son dépôt ; son empreinte est recalculée avant tout
    usage."""
    try:
        if not resume["existe"]:
            return EtatRegistre(False)
        empreinte = resume["sha256"]
        if not isinstance(empreinte, str) or not _RE_SHA256.fullmatch(empreinte):
            raise ErreurInstantane("instantané : empreinte mal formée dans le journal")
        contenu = etats.trouver(empreinte) if etats is not None else None
        if contenu is None:
            contenu = (instantanes / f"{empreinte}.bin").read_bytes()
    except (KeyError, TypeError) as exc:
        raise ErreurInstantane("instantané : résumé d'état illisible dans le journal") from exc
    except OSError as exc:
        raise ErreurInstantane("instantané : dépôt absent ou illisible") from exc
    if hashlib.sha256(contenu).hexdigest() != empreinte:
        raise ErreurInstantane("instantané : le contenu ne porte plus l'empreinte du journal")
    return EtatRegistre(True, contenu)


class TransactionReversible:
    """Bac à sable d'une mutation : un seul fichier, capturé avant, remplacé atomiquement, restaurable.
    `memoire`, facultative, garde les octets que le noyau a lus ou écrits : le registre n'est alors relu que
    si sa signature (taille, date, identifiant de fichier) a changé. Sans elle, il est relu à chaque fois."""

    def __init__(self, chemin: Path, instantanes: Path, durable: bool = False, memoire: dict | None = None,
                 etats: _MemoireEtats | None = None):
        self.chemin, self.instantanes, self.durable = Path(chemin), Path(instantanes), durable
        self.memoire, self.etats = memoire, etats
        self.avant: EtatRegistre | None = None
        self.apres: EtatRegistre | None = None

    def _retenir(self, etat: EtatRegistre) -> None:
        if self.memoire is None:
            return
        if len(self.memoire) >= MAX_MEMOIRE:
            self.memoire.clear()
        signature = _signature(self.chemin) if etat.existe and len(etat.contenu) <= MAX_MEMOIRE_OCTETS else None
        if signature is None:
            self.memoire.pop(self.chemin.name, None)
        else:
            self.memoire[self.chemin.name] = (signature, etat)

    def _lire(self) -> EtatRegistre:
        connu = self.memoire.get(self.chemin.name) if self.memoire is not None else None
        if connu is not None and connu[0] == _signature(self.chemin):
            return connu[1]
        etat = _lire_etat(self.chemin)
        self._retenir(etat)
        return etat

    def capturer(self, conserver: bool = True) -> EtatRegistre:
        """Octets exacts du registre ; `conserver` les dépose dans `instantanes/<sha256>.bin`."""
        self.avant = self._lire()
        if conserver and self.avant.existe:
            depot = self.instantanes / f"{self.avant.sha256}.bin"
            try:
                present = depot.stat().st_size == len(self.avant.contenu)
            except OSError:
                present = False
            if not present:
                _ecrire_direct(depot, self.avant.contenu, self.durable)
            if self.etats is not None:
                self.etats.retenir(self.avant)
        return self.avant

    def appliquer(self, contenu: bytes) -> EtatRegistre:
        if self.avant is None:
            raise ErreurNoyau("transaction : l'état antérieur n'a pas été capturé")
        _ecrire_atomique(self.chemin, contenu, self.durable)
        self.apres = EtatRegistre(True, contenu)
        self._retenir(self.apres)
        return self.apres

    def restaurer(self, etat: EtatRegistre | None = None) -> EtatRegistre:
        """Remet le registre dans `etat` (par défaut l'état capturé) : écriture atomique de ses octets, ou
        suppression s'il n'existait pas ; la présence et la taille du fichier sont contrôlées ensuite."""
        etat = self.avant if etat is None else etat
        if etat is None:
            raise ErreurNoyau("transaction : aucun état à restaurer")
        if etat.existe:
            _ecrire_atomique(self.chemin, etat.contenu, self.durable)
        else:
            self.chemin.unlink(missing_ok=True)
        signature = _signature(self.chemin)
        if (signature is not None) != etat.existe or (etat.existe and signature[0] != len(etat.contenu)):
            raise ErreurNoyau(f"registre « {self.chemin.stem} » : l'état sur disque diffère de l'état restauré")
        self._retenir(etat)
        return etat


def _registre_vierge(cible: str) -> dict:
    return {"schema": SCHEMA_REGISTRE, "cible": cible, "revision": 0, "rapports": [], "entrees": {},
            "alertes": [], "parametres": {}}


def _lire_registre(etat: EtatRegistre, cible: str) -> dict:
    """Registre JSON de la cible ; un fichier qui n'est pas un registre du noyau n'est jamais écrasé."""
    if not etat.existe:
        return _registre_vierge(cible)
    try:
        registre = json.loads(etat.contenu.decode("utf-8"))
        revision = registre["revision"]
        sain = (registre["schema"] == SCHEMA_REGISTRE and registre["cible"] == cible
                and isinstance(revision, int) and not isinstance(revision, bool) and revision >= 0
                and isinstance(registre["rapports"], list) and isinstance(registre["alertes"], list)
                and isinstance(registre["entrees"], dict) and isinstance(registre["parametres"], dict))
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, RecursionError):
        sain = False
    if not sain:
        raise ErreurNoyau(f"registre « {cible} » : fichier illisible ou étranger au noyau, laissé intact")
    return registre


def _muter(registre: dict, type_action: str, charge: dict, trace: dict) -> dict:
    """Nouveau registre, l'ancien n'est pas modifié. `trace` relie chaque écriture à sa transaction."""
    nouveau = {**registre, "revision": registre["revision"] + 1}
    if type_action == PUBLIER:
        nouveau["rapports"] = [*registre["rapports"], {**charge, **trace}]
    elif type_action == ALERTER:
        nouveau["alertes"] = [*registre["alertes"], {**charge, **trace}]
    elif type_action == METTRE_A_JOUR:
        nouveau["entrees"] = {**registre["entrees"], charge["cle"]: {"valeur": charge["valeur"], **trace}}
    else:
        nouveau["parametres"] = {**registre["parametres"], charge["parametre"]: {"valeur": charge["valeur"],
                                                                                 **trace}}
    return nouveau


def _serialiser(registre: dict) -> bytes:
    return json.dumps(registre, ensure_ascii=False, sort_keys=True, indent=1, allow_nan=False).encode("utf-8") + b"\n"


# ------------------------------------------------------------------------------------------- journal chaîné
class _Chaine:
    """État vérifié du journal : avance ligne à ligne, garde la tête, la dernière ligne de chaque transaction
    et l'état que le journal attend de chaque registre."""

    def __init__(self):
        self.taille, self.sequence, self.tete, self.derniere = 0, 0, GENESE, b""
        self.transactions: dict = {}
        self.cibles: dict = {}
        self.anomalies: list = []

    def avancer(self, ligne: bytes) -> None:
        numero = self.sequence + 1
        self.sequence, self.taille, self.derniere = numero, self.taille + len(ligne) + 1, ligne
        try:
            entree = json.loads(ligne)
            empreinte = entree["empreinte_sha256"]
            scelle = isinstance(empreinte, str) and _empreinte(entree) == empreinte
        except (ValueError, KeyError, TypeError, RecursionError):
            self.anomalies.append(f"ligne {numero} : illisible")
            return
        if entree.get("sequence") != numero:
            self.anomalies.append(f"ligne {numero} : numéro de séquence inattendu")
        if entree.get("empreinte_precedente") != self.tete:
            self.anomalies.append(f"ligne {numero} : chaînage rompu avec la ligne précédente")
        if not scelle:
            self.anomalies.append(f"ligne {numero} : empreinte altérée")
        if isinstance(empreinte, str):  # la suite est jugée sur l'empreinte annoncée : l'anomalie reste locale
            self.tete = empreinte
        self._rejouer(numero, entree)

    def _rejouer(self, numero: int, entree: dict) -> None:
        identifiant, evenement, cible = entree.get("transaction_id"), entree.get("evenement"), entree.get("cible")
        if not isinstance(identifiant, str) or not isinstance(cible, str):
            self.anomalies.append(f"ligne {numero} : transaction ou cible mal formée")
            return
        precedente = self.transactions.get(identifiant)
        if evenement == EXECUTION:
            if precedente is not None:
                self.anomalies.append(f"ligne {numero} : transaction déjà inscrite")
            self.cibles[cible] = entree.get("etat_apres")
        elif evenement == ROLLBACK:
            if precedente is None or precedente.get("evenement") != EXECUTION:
                self.anomalies.append(f"ligne {numero} : annulation sans exécution active")
            elif (entree.get("etat_avant") != precedente.get("etat_apres")
                  or entree.get("etat_apres") != precedente.get("etat_avant")):
                self.anomalies.append(f"ligne {numero} : l'annulation ne rend pas l'état d'avant la transaction")
            self.cibles[cible] = entree.get("etat_apres")
        elif evenement != REFUS:
            self.anomalies.append(f"ligne {numero} : événement inconnu")
        self.transactions[identifiant] = entree

    def bilan(self) -> dict:
        decompte = dict.fromkeys(EVENEMENTS, 0)
        for entree in self.transactions.values():
            if entree.get("evenement") in decompte:
                decompte[entree["evenement"]] += 1
        return {"integre": not self.anomalies, "entrees": self.sequence, "tete_sha256": self.tete,
                "transactions": {"actives": decompte[EXECUTION], "annulees": decompte[ROLLBACK],
                                 "refusees": decompte[REFUS]},
                "anomalies": list(self.anomalies)}


def _lire_chaine(chemin: Path) -> _Chaine:
    """Relit et vérifie le journal entier. Une dernière ligne sans saut de ligne est une écriture interrompue."""
    chaine = _Chaine()
    try:
        brut = chemin.read_bytes()
    except FileNotFoundError:
        return chaine
    lignes = brut.split(b"\n")
    for ligne in lignes[:-1]:
        chaine.avancer(ligne)
    if lignes[-1]:
        chaine.anomalies.append(f"ligne {chaine.sequence + 1} : écriture interrompue (pas de fin de ligne)")
    chaine.taille = len(brut)
    return chaine


@contextmanager
def _verrou_fichier(chemin: Path):
    """Verrou exclusif entre processus sur le dossier du noyau (octet 0 du fichier de verrou)."""
    try:
        flux = chemin.open("a+b")
    except FileNotFoundError:
        chemin.parent.mkdir(parents=True, exist_ok=True)
        flux = chemin.open("a+b")
    with flux:
        try:
            if os.name == "nt":
                import msvcrt
                flux.seek(0)
                msvcrt.locking(flux.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(flux.fileno(), fcntl.LOCK_EX)
        except OSError as exc:
            raise ErreurNoyau("noyau occupé : le verrou du dossier n'a pas été obtenu") from exc
        try:
            yield
        finally:
            if os.name == "nt":
                flux.seek(0)
                msvcrt.locking(flux.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(flux.fileno(), fcntl.LOCK_UN)


_GARDE = threading.RLock()
_VERROUS: dict = {}
_NOYAUX: dict = {}


def _verrou_fil(dossier: Path) -> threading.RLock:
    with _GARDE:
        return _VERROUS.setdefault(str(dossier), threading.RLock())


def _corps(evenement: str, statut: str, identifiant: str | None, type_action: str | None, cible: str | None,
           payload_sha256: str | None, certificat: dict, motifs, avant: dict | None, apres: dict | None) -> dict:
    return {"evenement": evenement, "statut": statut, "transaction_id": identifiant, "type_action": type_action,
            "cible": cible, "payload_sha256": payload_sha256, "certificat": dict(certificat),
            "motifs": [dict(motif) for motif in motifs], "etat_avant": avant, "etat_apres": apres,
            "reversible": statut == EXECUTEE}


def _composer(sequence: int | None, tete: str | None, horodatage: str, corps: dict) -> dict:
    """Ligne scellée : `empreinte_precedente` la relie à la chaîne, `empreinte_sha256` la scelle."""
    entree = {"schema": SCHEMA, "version": VERSION, "sequence": sequence, "horodatage": horodatage, **corps,
              "tokens_cloud": 0, "empreinte_precedente": tete}
    entree["empreinte_sha256"] = _empreinte(entree)
    return entree


@dataclass(frozen=True)
class RecuTransaction:
    """Reçu d'une opération : la ligne scellée (inscrite au journal ou non) et la latence mesurée."""
    entree: dict
    inscrit: bool
    latence_ms: float

    @property
    def statut(self) -> str:
        return self.entree["statut"]

    @property
    def transaction_id(self) -> str | None:
        return self.entree["transaction_id"]

    @property
    def empreinte_sha256(self) -> str:
        return self.entree["empreinte_sha256"]

    @property
    def codes(self) -> tuple:
        return tuple(motif["code"] for motif in self.entree["motifs"])

    def vers_dict(self) -> dict:
        entree = json.loads(_canonique(self.entree))
        tete = entree["empreinte_sha256"] if self.inscrit else entree["empreinte_precedente"]
        return {**entree,
                "journal": {"inscrit": self.inscrit, "sequence": entree["sequence"], "tete_sha256": tete},
                "latence_ms": self.latence_ms, "budget_latence_ms": BUDGET_LATENCE_MS,
                "dans_budget_latence": self.latence_ms < BUDGET_LATENCE_MS}


def verifier_recu(recu: dict) -> bool:
    """Vrai si le reçu n'a pas changé depuis son scellement ; la latence, mesure du poste, n'y entre pas."""
    try:
        return recu["schema"] == SCHEMA and _empreinte(recu) == recu["empreinte_sha256"]
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


# ------------------------------------------------------------------------------------------------ le noyau
def dossier_noyau() -> Path:
    return Path(os.environ.get(VARIABLE_DOSSIER) or RACINE_PROJET / NOM_DOSSIER)


class NoyauActionsReversibles:
    """Exécuteur transactionnel d'un dossier : porte, bac à sable, journal chaîné, annulation."""

    def __init__(self, dossier=None, horloge=None, durable: bool = False, journaliser_refus: bool = True,
                 porte: PorteCertificatZ3 | None = None, relire_registres: bool = False):
        self.dossier = Path(dossier) if dossier is not None else dossier_noyau()
        self.chemin = self.dossier / NOM_JOURNAL
        self.registres = self.dossier / DOSSIER_REGISTRES
        self.instantanes = self.dossier / DOSSIER_INSTANTANES
        self.durable, self.journaliser_refus = durable, journaliser_refus
        self.porte = porte or PorteCertificatZ3()
        self._horloge = horloge or _horloge
        self._fil = _verrou_fil(self.dossier)
        self._chaine: _Chaine | None = None
        self._trace: tuple | None = None
        self._memoire: dict | None = None if relire_registres else {}
        self._etats = _MemoireEtats()

    # ---------------------------------------------------------------------------------------- mécanique
    @contextmanager
    def _verrou(self):
        with self._fil, _verrou_fichier(self.dossier / NOM_VERROU):
            yield

    def chemin_registre(self, cible: str) -> Path:
        if not cible_valide(cible):
            raise ErreurNoyau("cible : nom de registre simple attendu (minuscules, chiffres, « - », « _ »)")
        return self.registres / f"{cible}.json"

    def _transaction(self, cible: str) -> TransactionReversible:
        return TransactionReversible(self.chemin_registre(cible), self.instantanes, self.durable, self._memoire,
                                     self._etats)

    def _synchroniser(self) -> _Chaine:
        """Chaîne à jour. Le journal est vérifié en entier au premier appel. Ensuite, tant que sa signature
        (taille, date, identifiant) n'a pas bougé depuis la dernière écriture du noyau, il n'est pas relu ;
        s'il a grandi (autre écrivain), seules les lignes ajoutées sont vérifiées, pourvu que la dernière ligne
        connue soit toujours à sa place. Dans tout autre cas (fichier touché sans grandir, raccourci, disparu,
        anomalie déjà relevée), il est relu et revérifié en entier."""
        chaine, signature = self._chaine, _signature(self.chemin)
        if chaine is not None and not chaine.anomalies:
            if signature == self._trace:
                return chaine
            if signature is not None and signature[0] > chaine.taille:
                recul = len(chaine.derniere) + 1 if chaine.sequence else 0
                try:
                    with self.chemin.open("rb") as flux:
                        flux.seek(chaine.taille - recul)
                        brut = flux.read()
                except OSError:
                    brut = b""
                lignes = brut[recul:].split(b"\n")
                if len(brut) > recul and brut[:recul] == (chaine.derniere + b"\n")[:recul] and not lignes[-1]:
                    for ligne in lignes[:-1]:
                        chaine.avancer(ligne)
                    self._trace = signature
                    return chaine
        self._chaine, self._trace = _lire_chaine(self.chemin), signature
        return self._chaine

    def _inscrire(self, chaine: _Chaine, horodatage: str, corps: dict) -> dict:
        """Ajoute une ligne scellée au journal et avance la chaîne en mémoire."""
        entree = _composer(chaine.sequence + 1, chaine.tete, horodatage, corps)
        ligne = _canonique(entree)
        try:
            flux = self.chemin.open("ab")
        except FileNotFoundError:
            self.dossier.mkdir(parents=True, exist_ok=True)
            flux = self.chemin.open("ab")
        with flux:
            flux.write(ligne + b"\n")
            flux.flush()
            if self.durable:
                os.fsync(flux.fileno())
        chaine.avancer(ligne)
        self._trace = _signature(self.chemin)
        return entree

    def _recu(self, debut: float, entree: dict, inscrit: bool) -> RecuTransaction:
        return RecuTransaction(entree, inscrit, round((time.perf_counter() - debut) * 1000, 3))

    def _bloquer(self, debut: float, decision: DecisionPorte, type_action: str, cible: str,
                 payload_sha256: str) -> RecuTransaction:
        """Refus de la porte : rien n'est écrit dans un registre ; le refus est inscrit au journal, sans
        aucun texte de l'appelant (type d'action et cible n'y figurent que s'ils sont valides)."""
        corps = _corps(REFUS, BLOQUEE, None, type_action if type_action in ACTIONS else HORS_LISTE,
                       cible if cible_valide(cible) else INVALIDE, payload_sha256, decision.certificat,
                       decision.motifs, None, None)
        with self._verrou():
            chaine, horodatage = self._synchroniser(), self._horloge()
            corps["transaction_id"] = _identifiant(chaine.sequence + 1, chaine.tete, horodatage, payload_sha256)
            if self.journaliser_refus and not chaine.anomalies:
                return self._recu(debut, self._inscrire(chaine, horodatage, corps), True)
            tete = None if chaine.anomalies else chaine.tete
        return self._recu(debut, _composer(None, tete, horodatage, corps), False)

    # ---------------------------------------------------------------------------------------- exécution
    def executer(self, type_action: str, cible: str, payload: dict, certificat) -> RecuTransaction:
        """Exécute une action certifiée. Rend un reçu `ACTION_EXECUTEE_CERTIFIEE`, ou
        `ACTION_BLOQUEE_NON_CERTIFIEE` avec ses motifs ; lève `ErreurNoyau` sur un appel mal formé."""
        debut = time.perf_counter()
        if not isinstance(type_action, str) or not isinstance(cible, str):
            raise ErreurNoyau("type_action et cible : textes attendus")
        if not isinstance(payload, dict):
            raise ErreurNoyau("payload : dictionnaire attendu")
        payload_sha256, textes = _inspecter(payload)
        decision = self.porte.evaluer(type_action, cible, payload, certificat, textes)
        if not decision.autorisee:
            return self._bloquer(debut, decision, type_action, cible, payload_sha256)
        charge = valider_payload(type_action, payload)
        with self._verrou():
            chaine = self._synchroniser()
            if chaine.anomalies:
                raise ErreurNoyau(f"journal corrompu, exécution suspendue : {chaine.anomalies[0]}")
            horodatage = self._horloge()
            identifiant = _identifiant(chaine.sequence + 1, chaine.tete, horodatage, payload_sha256)
            transaction = self._transaction(cible)
            try:
                avant = transaction.capturer()
                trace = {"transaction_id": identifiant, "horodatage": horodatage,
                         "certificat_sha256": decision.certificat["empreinte_sha256"]}
                contenu = _serialiser(_muter(_lire_registre(avant, cible), type_action, charge, trace))
                if len(contenu) > MAX_REGISTRE_OCTETS:
                    raise ErreurNoyau(f"registre « {cible} » : la mutation dépasse {MAX_REGISTRE_OCTETS} octets")
                apres = transaction.appliquer(contenu)
            except OSError as exc:
                raise ErreurNoyau(f"registre « {cible} » : écriture impossible ({type(exc).__name__})") from exc
            corps = _corps(EXECUTION, EXECUTEE, identifiant, type_action, cible, payload_sha256,
                           decision.certificat, (), avant.resume(), apres.resume())
            try:
                entree = self._inscrire(chaine, horodatage, corps)
            except OSError as exc:  # pas de trace, pas d'écriture : la mutation est défaite
                transaction.restaurer(avant)
                self._chaine = None
                raise ErreurNoyau(f"journal : inscription impossible ({type(exc).__name__}), mutation "
                                  "défaite") from exc
        return self._recu(debut, entree, True)

    # --------------------------------------------------------------------------------------- annulation
    def _refuser_annulation(self, debut: float, identifiant: str, code: str, detail: str,
                            origine: dict | None = None, tete: str | None = None) -> RecuTransaction:
        origine = origine or {}
        corps = _corps(ROLLBACK, ROLLBACK_REFUSE, identifiant if _RE_TRANSACTION.fullmatch(identifiant) else INVALIDE,
                       origine.get("type_action"), origine.get("cible"), origine.get("payload_sha256"),
                       origine.get("certificat") or {}, (_motif(code, detail),), None, None)
        return self._recu(debut, _composer(None, tete, self._horloge(), corps), False)

    def annuler_transaction(self, transaction_id: str) -> RecuTransaction:
        """Défait une transaction exécutée : registre restauré au bit près, ligne `ANNULEE_ROLLBACK` ajoutée à
        la chaîne. Rend `ROLLBACK_REFUSE` avec son motif si la transaction ne peut pas être annulée."""
        debut = time.perf_counter()
        if not isinstance(transaction_id, str):
            raise ErreurNoyau("transaction_id : texte attendu")
        if not _RE_TRANSACTION.fullmatch(transaction_id):
            return self._refuser_annulation(debut, transaction_id, TRANSACTION_INVALIDE,
                                            "identifiant de la forme tx-<24 chiffres hexadécimaux> attendu")
        with self._verrou():
            chaine = self._synchroniser()
            if chaine.anomalies:
                return self._refuser_annulation(debut, transaction_id, JOURNAL_CORROMPU, chaine.anomalies[0])
            origine = chaine.transactions.get(transaction_id)

            def refuser(code: str, detail: str) -> RecuTransaction:
                return self._refuser_annulation(debut, transaction_id, code, detail, origine, chaine.tete)

            if origine is None:
                return refuser(TRANSACTION_INCONNUE, "aucune transaction de ce nom dans le journal")
            if origine["evenement"] == ROLLBACK:
                return refuser(ROLLBACK_DEJA_EFFECTUE, "transaction déjà annulée : une annulation ne se rejoue "
                                                       "pas")
            if origine["evenement"] != EXECUTION:
                return refuser(TRANSACTION_NON_EXECUTEE, "action bloquée à la porte : rien à défaire")
            cible = origine["cible"]
            transaction = self._transaction(cible)
            courant = transaction.capturer(conserver=False)
            if courant.resume() != origine["etat_apres"]:
                return refuser(ETAT_DIVERGENT, "le registre n'est plus dans l'état laissé par la transaction "
                               "(transaction ultérieure sur la même cible ou modification externe) : annuler "
                               "d'abord les transactions plus récentes")
            try:
                avant = _charger_instantane(self.instantanes, origine["etat_avant"], self._etats)
            except ErreurInstantane as exc:
                return refuser(INSTANTANE_CORROMPU, str(exc))
            try:
                transaction.restaurer(avant)
            except OSError as exc:
                raise ErreurNoyau(f"registre « {cible} » : restauration impossible ({type(exc).__name__})") from exc
            corps = _corps(ROLLBACK, ANNULEE, transaction_id, origine["type_action"], cible,
                           origine["payload_sha256"], origine["certificat"], (), courant.resume(), avant.resume())
            try:
                entree = self._inscrire(chaine, self._horloge(), corps)
            except OSError as exc:  # l'annulation sans trace est défaite à son tour
                transaction.restaurer(courant)
                self._chaine = None
                raise ErreurNoyau(f"journal : inscription impossible ({type(exc).__name__}), annulation "
                                  "défaite") from exc
        return self._recu(debut, entree, True)

    # ------------------------------------------------------------------------------------------ lecture
    def etat_transaction(self, transaction_id: str) -> str | None:
        """Statut courant d'une transaction (celui de sa dernière ligne), None si elle est inconnue."""
        with self._verrou():
            entree = self._synchroniser().transactions.get(transaction_id)
        return entree["statut"] if entree else None

    def lire_registre(self, cible: str) -> dict | None:
        etat = _lire_etat(self.chemin_registre(cible))
        return _lire_registre(etat, cible) if etat.existe else None

    def lire_journal(self) -> list:
        try:
            return [json.loads(ligne) for ligne in self.chemin.read_bytes().splitlines() if ligne.strip()]
        except FileNotFoundError:
            return []

    def verifier_chaine(self) -> dict:
        """Relit le journal entier, sans rien tenir de la mémoire : séquence, chaînage, empreinte de chaque
        ligne, et sens des annulations (une exécution active, l'état d'avant rendu)."""
        with self._verrou():
            return _lire_chaine(self.chemin).bilan()

    def verifier_integrite(self) -> dict:
        """Chaîne vérifiée et registres comparés à l'état que le journal leur attend ; un registre sans ligne
        au journal est signalé."""
        with self._verrou():
            chaine = _lire_chaine(self.chemin)
            bilan, registres = chaine.bilan(), {}
            anomalies = list(bilan["anomalies"])
            for cible, attendu in sorted(chaine.cibles.items()):
                try:
                    courant = _lire_etat(self.chemin_registre(cible)).resume()
                except ErreurNoyau:
                    courant = None
                registres[cible] = {"conforme": courant == attendu, "sha256": courant and courant["sha256"]}
                if courant != attendu:
                    anomalies.append(f"registre {cible} : l'état sur disque ne suit pas le journal")
            presents = sorted(p.stem for p in self.registres.glob("*.json")) if self.registres.is_dir() else []
            for cible in presents:
                if cible not in chaine.cibles:
                    registres[cible] = {"conforme": False, "sha256": None}
                    anomalies.append(f"registre {cible if cible_valide(cible) else INVALIDE} : aucune ligne au "
                                     "journal")
        return {"integre": not anomalies, "chaine": bilan, "registres": registres, "anomalies": anomalies}

    def contient(self, recu: dict) -> bool:
        """Vrai si le reçu, intact, est bien la ligne de même séquence d'un journal intègre : c'est l'ancre
        qui détecte un journal réécrit en entier ou tronqué par la fin."""
        if not verifier_recu(recu) or not isinstance(recu.get("sequence"), int):
            return False
        with self._verrou():
            chaine = _lire_chaine(self.chemin)
            if chaine.anomalies or not 1 <= recu["sequence"] <= chaine.sequence:
                return False
            return self.lire_journal()[recu["sequence"] - 1]["empreinte_sha256"] == recu["empreinte_sha256"]


# ------------------------------------------------------------------------------------------ points d'entrée
def noyau(dossier=None) -> NoyauActionsReversibles:
    """Noyau partagé d'un dossier : sa chaîne vérifiée reste en mémoire d'un appel à l'autre."""
    chemin = Path(dossier) if dossier is not None else dossier_noyau()
    with _GARDE:
        moteur = _NOYAUX.get(str(chemin))
        if moteur is None:
            if len(_NOYAUX) >= MAX_NOYAUX:
                _NOYAUX.clear()
            moteur = _NOYAUX[str(chemin)] = NoyauActionsReversibles(chemin)
    return moteur


def executer_action_certifiee(type_action: str, cible: str, payload: dict, certificat, dossier=None) -> dict:
    """Reçu transactionnel JSON d'une action : exécutée si le certificat l'autorise, bloquée sinon."""
    return noyau(dossier).executer(type_action, cible, payload, certificat).vers_dict()


def annuler_action_certifiee(transaction_id: str, dossier=None) -> dict:
    """Reçu JSON d'une annulation : `ANNULEE_ROLLBACK`, ou `ROLLBACK_REFUSE` avec son motif."""
    return noyau(dossier).annuler_transaction(transaction_id).vers_dict()


# ---------------------------------------------------------------------------------------------- banc d'essai
def _resume_latences(mesures: list) -> dict:
    triees = sorted(mesures)
    return {"mediane_ms": round(statistics.median(triees), 3),
            "p95_ms": round(triees[min(len(triees) - 1, int(0.95 * len(triees)))], 3),
            "max_ms": round(triees[-1], 3)}


def mesurer_latence(repetitions: int = REPETITIONS_BANC, durable: bool = False) -> dict:
    """Banc de latence dans un dossier temporaire : exécutions des quatre actions sous un certificat de
    l'étape 60, refus sans certificat, puis annulation de toutes les transactions dans l'ordre inverse. Les
    dernières transactions sont annulées « à froid », chacune par un noyau neuf qui revérifie le journal entier
    et relit l'instantané sur disque (premier appel d'un processus) ; les autres par le noyau qui les a
    exécutées. `dans_budget_latence` porte sur les médianes du régime établi."""
    if not isinstance(repetitions, int) or isinstance(repetitions, bool) or not 32 <= repetitions <= 5000:
        raise ErreurNoyau("repetitions : entier de 32 à 5000 attendu")
    certificat = simulateur.simuler_impact_whatif(list(_POLITIQUE_BANC), {"montant": 10}, True)
    if certificat["verdict_z3"] != simulateur.CONFORME:
        raise ErreurNoyau("banc : le scénario de référence n'est pas conforme")
    dossier = Path(tempfile.mkdtemp(prefix="noyau_actions_"))
    try:
        moteur = NoyauActionsReversibles(dossier, durable=durable)
        recus = [moteur.executer(*_CHARGES_BANC[n % len(_CHARGES_BANC)], certificat)
                 for n in range(ECHAUFFEMENT_BANC + repetitions)]
        refus = [moteur.executer(*_CHARGES_BANC[n % len(_CHARGES_BANC)], {})
                 for n in range(ECHAUFFEMENT_BANC + repetitions)]
        froides = [NoyauActionsReversibles(dossier, durable=durable).annuler_transaction(recu.transaction_id)
                   for recu in recus[:-ANNULATIONS_A_FROID - 1:-1]]
        annulations = [moteur.annuler_transaction(recu.transaction_id)
                       for recu in recus[-ANNULATIONS_A_FROID - 1::-1]]
        integrite = moteur.verifier_integrite()
        restants = sorted(p.name for p in moteur.registres.glob("*.json"))
    finally:
        shutil.rmtree(dossier, ignore_errors=True)
    mesures = {"execution": recus[ECHAUFFEMENT_BANC:], "refus": refus[ECHAUFFEMENT_BANC:],
               "annulation": annulations[1:-ECHAUFFEMENT_BANC] or annulations, "annulation_a_froid": froides}
    latences = {nom: _resume_latences([recu.latence_ms for recu in liste]) for nom, liste in mesures.items()}
    return {"schema": SCHEMA, "version": VERSION, "repetitions": repetitions, "durable": durable,
            "latences": latences, "budget_latence_ms": BUDGET_LATENCE_MS,
            "dans_budget_latence": all(latences[nom]["mediane_ms"] < BUDGET_LATENCE_MS
                                       for nom in ("execution", "refus", "annulation")),
            "toutes_executees": all(recu.statut == EXECUTEE for recu in recus),
            "tous_bloques": all(recu.statut == BLOQUEE for recu in refus),
            "toutes_annulees": all(recu.statut == ANNULEE for recu in froides + annulations),
            "registres_restants": restants, "journal_integre": integrite["integre"],
            "entrees_journal": integrite["chaine"]["entrees"], "tokens_cloud": 0}


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(
        prog="python -m src.noyau_actions_reversibles",
        description="Noyau d'actions réversibles (v1.50) : banc de latence ou vérification d'un dossier.")
    analyseur.add_argument("--banc", action="store_true", help="mesure la latence dans un dossier temporaire")
    analyseur.add_argument("--repetitions", type=int, default=REPETITIONS_BANC)
    analyseur.add_argument("--durable", action="store_true", help="banc avec écriture forcée sur disque (fsync)")
    analyseur.add_argument("--verifier", action="store_true", help="vérifie la chaîne et les registres")
    analyseur.add_argument("--dossier", help=f"dossier du noyau (défaut : ${VARIABLE_DOSSIER} ou {NOM_DOSSIER}/)")
    options = analyseur.parse_args(argv)
    try:
        if options.banc:
            sortie = mesurer_latence(options.repetitions, options.durable)
            code = 0 if sortie["journal_integre"] and sortie["toutes_annulees"] else 1
        elif options.verifier:
            sortie = NoyauActionsReversibles(options.dossier).verifier_integrite()
            code = 0 if sortie["integre"] else 1
        else:
            analyseur.print_usage(sys.stderr)
            return 2
    except ErreurNoyau as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(json.dumps(sortie, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
