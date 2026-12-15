"""Automatisation d'outils métier sécurisée, Pack PME (étape 34, v1.23).

Démonstrateur : qualifier un prospect, synchroniser un CRM, proposer un rendez-vous, le tout derrière un
pare-feu d'exécution. 100 % déterministe par défaut (aucun LLM, aucun réseau) : les connecteurs tournent en
simulation ; des adaptateurs HTTP en bibliothèque standard existent mais ne partent que vers une liste
fermée d'hôtes HTTPS, avec des jetons lus dans l'environnement.

Le pare-feu (GardienActionMetier) réutilise la couche de sécurité du dépôt :
- identité signée HMAC-SHA256 (controle_acces.signer_identite) + rôle autorisé par action (RBAC) ;
- requêtes SQL en lecture seule, analysées par un lexeur (aucune exécution avant validation) ;
- masquage PII / secrets (securite.py) avant tout journal ou réponse.

Tout est audité dans un journal chaîné et signé. Aucune donnée personnelle n'y entre en clair.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import unicodedata
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode, urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

import securite
from controle_acces import (
    ContexteIdentite,
    signer_identite,
    verifier_signature_identite,
)

journal = logging.getLogger(__name__)

CLE_MIN_CARACTERES = 16
CORPS_WEBHOOK_MAX = 64 * 1024
LIGNES_SQL_MAX = 50
SQL_MAX_CARACTERES = 2000

ROLES_PAR_ACTION: dict[str, frozenset[str]] = {
    "qualifier_prospect_pme": frozenset({"commercial", "admin"}),
    "synchroniser_crm_securise": frozenset({"commercial", "admin"}),
    "proposer_creneau_rdv": frozenset({"commercial", "assistant", "admin"}),
    "confirmer_creneau_rdv": frozenset({"commercial", "assistant", "admin"}),
    "interroger_crm_lecture": frozenset({"analyste", "admin"}),
    "traiter_webhook_n8n": frozenset({"automatisation", "admin"}),
}
ACTIONS = tuple(ROLES_PAR_ACTION)
ROLE_WEBHOOK = "automatisation"
TABLES_LECTURE = frozenset({"contacts"})

# Champs rendus tels quels : identifiants et jetons destinés à l'appelant, pas du texte libre.
CLES_NON_MASQUEES = frozenset({"fiche_id", "jeton_confirmation", "creneau", "expire_le", "transaction_id",
                               "evenement_id", "signature"})


# --------------------------------------------------------------------------- pare-feu : SQL en lecture seule

MOTS_INTERDITS = frozenset(
    ["DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "CREATE", "TRUNCATE", "REPLACE", "MERGE", "GRANT", "REVOKE", "EXEC", "EXECUTE", "CALL", "ATTACH", "DETACH", "PRAGMA", "VACUUM", "INTO", "LOAD", "COPY", "SET", "UNION", "HANDLER", "LOCK", "RENAME", "REINDEX", "ANALYZE"])
FONCTIONS_INTERDITES = frozenset(
    ["SLEEP", "BENCHMARK", "PG_SLEEP", "LOAD_FILE", "XP_CMDSHELL", "RANDOMBLOB", "READFILE", "WRITEFILE", "LOAD_EXTENSION", "DBMS_PIPE"])
SCHEMAS_INTERDITS = frozenset(
    ["INFORMATION_SCHEMA", "SQLITE_MASTER", "SQLITE_SCHEMA", "SQLITE_TEMP_MASTER", "PG_CATALOG", "SYS", "MYSQL"])

_LEXEME = re.compile(
    r"""(?P<blanc>\s+)
      | (?P<chaine>'(?:[^']|'')*')
      | (?P<cite>"[^"]*"|`[^`]*`|\[[^\]]*\])
      | (?P<mot>[A-Za-z_][A-Za-z0-9_$]*)
      | (?P<nombre>\d+(?:\.\d+)?)
      | (?P<op><=|>=|<>|!=|[=<>(),*+/%.-])
      | (?P<autre>.)""", re.VERBOSE | re.DOTALL)
_LITTERAUX = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"|`[^`]*`|\[[^\]]*\]")


class DecisionSql(BaseModel):
    autorise: bool
    motif: str
    tables: list[str] = Field(default_factory=list)


def valider_sql_lecture_seule(sql: object, tables_autorisees: frozenset[str] | None = None) -> DecisionSql:
    """Analyse syntaxique déterministe : une seule instruction SELECT (ou WITH ... SELECT), sans mot
    d'écriture, de DDL, de fonction dangereuse, de commentaire ni de tautologie. Ne lève jamais d'exception."""
    def refus(motif: str) -> DecisionSql:
        return DecisionSql(autorise=False, motif=motif)

    if not isinstance(sql, str) or not sql.strip():
        return refus("requete_vide")
    if len(sql) > SQL_MAX_CARACTERES:
        return refus("requete_trop_longue")
    if any(unicodedata.category(c) in ("Cc", "Cf") and c not in "\t\n\r" for c in sql):
        return refus("caractere_de_controle")
    texte = sql.strip()
    if texte.endswith(";"):
        texte = texte[:-1].rstrip()
    nu = _LITTERAUX.sub(" ", texte)
    if ";" in nu:
        return refus("multi_statements")
    if "--" in nu or "/*" in nu or "*/" in nu or "#" in nu:
        return refus("commentaire_interdit")
    jetons: list[tuple[str, str]] = []
    for m in _LEXEME.finditer(texte):
        genre = m.lastgroup or "autre"
        if genre == "blanc":
            continue
        if genre == "autre":
            return refus("syntaxe_invalide")
        if genre == "cite":
            return refus("identifiant_cite_interdit")
        jetons.append((genre, m.group().upper() if genre == "mot" else m.group()))
    mots = [v for g, v in jetons if g == "mot"]
    if not mots or mots[0] not in ("SELECT", "WITH"):
        return refus("lecture_seule_uniquement")
    interdits = sorted(set(mots) & MOTS_INTERDITS)
    if interdits:
        return refus(f"mot_interdit:{interdits[0].lower()}")
    if set(mots) & FONCTIONS_INTERDITES:
        return refus("fonction_interdite")
    if set(mots) & SCHEMAS_INTERDITS:
        return refus("schema_systeme_interdit")
    for i, (genre, valeur) in enumerate(jetons):
        if genre == "mot" and valeur == "OR" and i + 1 < len(jetons):
            suite = jetons[i + 1:i + 4]
            if suite[0] == ("mot", "TRUE") or (
                    len(suite) == 3 and suite[1] == ("op", "=") and suite[0] == suite[2]
                    and suite[0][0] in ("nombre", "chaine")):
                return refus("tautologie_injection")
    tables = []
    for i, (genre, valeur) in enumerate(jetons[:-1]):
        if genre == "mot" and valeur in ("FROM", "JOIN") and jetons[i + 1][0] == "mot":
            tables.append(jetons[i + 1][1].lower())
    if tables_autorisees is not None:
        if not tables:
            return refus("table_absente")
        if any(t not in tables_autorisees for t in tables):
            return refus("table_non_autorisee")
    return DecisionSql(autorise=True, motif="ok", tables=sorted(set(tables)))


# --------------------------------------------------------------------------- pare-feu : jeton, rôle, masquage

class DecisionAction(BaseModel):
    autorise: bool
    motif: str


class GardienActionMetier:
    """Autorise (jeton HMAC + rôle), valide le SQL et masque les données. Ne lève pas d'exception."""

    def __init__(self, cle_secrete: str | None):
        self._cle = cle_secrete if cle_secrete and len(cle_secrete) >= CLE_MIN_CARACTERES else None

    def sous_cle(self, usage: str) -> bytes:
        """Clé dérivée par usage (audit, idempotence) : une fuite d'un usage n'ouvre pas les autres."""
        if self._cle is None:
            raise ValueError("cle_non_configuree")
        return hmac.new(self._cle.encode("utf-8"), usage.encode("utf-8"), hashlib.sha256).digest()

    def autoriser(self, identite: ContexteIdentite, jeton: object, action: str) -> DecisionAction:
        if self._cle is None:
            return DecisionAction(autorise=False, motif="cle_non_configuree")
        if not isinstance(jeton, str) or not verifier_signature_identite(identite, jeton, self._cle):
            return DecisionAction(autorise=False, motif="jeton_invalide")
        return self.verifier_role(identite.roles, action)

    @staticmethod
    def verifier_role(roles: list[str], action: str) -> DecisionAction:
        autorises = ROLES_PAR_ACTION.get(action)
        if autorises is None:
            return DecisionAction(autorise=False, motif="action_inconnue")
        if not autorises & set(roles):
            return DecisionAction(autorise=False, motif="role_non_autorise")
        return DecisionAction(autorise=True, motif="ok")

    def emettre_jeton(self, identite: ContexteIdentite) -> str:
        """Pour les tests et l'administration : signe une identité avec la clé du gardien."""
        if self._cle is None:
            raise ValueError("cle_non_configuree")
        return signer_identite(identite, self._cle)

    @staticmethod
    def valider_sql(sql: object, tables_autorisees: frozenset[str] | None = TABLES_LECTURE) -> DecisionSql:
        return valider_sql_lecture_seule(sql, tables_autorisees)

    def masquer(self, valeur, _profondeur: int = 0):
        """Masque PII et secrets dans toute structure JSON, sauf les identifiants listés dans CLES_NON_MASQUEES."""
        if _profondeur > 8:
            return "[profondeur_max]"
        if isinstance(valeur, str):
            return securite.masquer_secrets(securite.masquer_pii(valeur)[0])[0]
        if isinstance(valeur, dict):
            return {k: (v if k in CLES_NON_MASQUEES else self.masquer(v, _profondeur + 1))
                    for k, v in valeur.items()}
        if isinstance(valeur, (list, tuple)):
            return [self.masquer(v, _profondeur + 1) for v in valeur]
        return valeur


# --------------------------------------------------------------------------- journal d'audit signé

class JournalAudit:
    """Chaîne d'entrées signées (HMAC-SHA256) : modifier, retirer ou réordonner une entrée casse la chaîne.
    Les données y entrent déjà masquées. Écriture JSONL facultative (chemin)."""

    def __init__(self, gardien: GardienActionMetier, chemin: str | Path | None = None):
        self._gardien = gardien
        self._chemin = Path(chemin) if chemin else None
        self._entrees: list[dict] = []
        self._verrou = threading.Lock()
        if self._chemin and self._chemin.exists():
            for ligne in self._chemin.read_text(encoding="utf-8").splitlines():
                if ligne.strip():
                    self._entrees.append(json.loads(ligne))

    @staticmethod
    def _charge(entree: dict) -> bytes:
        corps = {k: v for k, v in entree.items() if k != "signature"}
        return json.dumps(corps, sort_keys=True, ensure_ascii=False).encode("utf-8")

    def _signer(self, entree: dict) -> str:
        return hmac.new(self._gardien.sous_cle("audit"), self._charge(entree), hashlib.sha256).hexdigest()

    def ajouter(self, action: str, acteur: str, locataire: str, statut: str, details: dict | None = None,
                maintenant: datetime | None = None) -> dict:
        with self._verrou:
            precedent = self._entrees[-1]["signature"] if self._entrees else ""
            entree = {
                "seq": len(self._entrees) + 1,
                "horodatage": (maintenant or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "action": action,
                "acteur": self._gardien.masquer(acteur)[:64],
                "locataire": self._gardien.masquer(locataire)[:64],
                "statut": statut,
                "details": self._gardien.masquer(details or {}),
                "precedent": precedent,
            }
            entree["signature"] = self._signer(entree)
            self._entrees.append(entree)
            if self._chemin:
                self._chemin.parent.mkdir(parents=True, exist_ok=True)
                with self._chemin.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entree, ensure_ascii=False) + "\n")
            return entree

    def verifier(self) -> bool:
        precedent = ""
        for i, entree in enumerate(self._entrees, start=1):
            if entree.get("seq") != i or entree.get("precedent") != precedent:
                return False
            if not hmac.compare_digest(self._signer(entree), str(entree.get("signature", ""))):
                return False
            precedent = entree["signature"]
        return True

    @property
    def entrees(self) -> list[dict]:
        return list(self._entrees)


# --------------------------------------------------------------------------- modèles d'entrée

Maturite = Literal["CHAUD", "TIEDE", "FROID"]
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s.]{2,}$")


class DemandeProspect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    canal: Literal["formulaire", "email"] = "formulaire"
    nom: str | None = Field(default=None, max_length=120)
    entreprise: str | None = Field(default=None, max_length=120)
    email: str | None = Field(default=None, max_length=254)
    telephone: str | None = Field(default=None, max_length=30)
    message: str = Field(min_length=1, max_length=4000)
    budget_eur: int | None = Field(default=None, ge=0, le=10_000_000)

    @field_validator("email")
    @classmethod
    def _email_valide(cls, valeur: str | None) -> str | None:
        if valeur is not None and not _EMAIL.match(valeur):
            raise ValueError("email")
        return valeur


class EvenementWebhook(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evenement_id: str = Field(pattern=r"^[A-Za-z0-9_-]{8,64}$")
    locataire_id: str = Field(default="defaut", pattern=r"^[A-Za-z0-9_-]{1,64}$")
    demande: DemandeProspect


class ParamsCrm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    demande: DemandeProspect


class ParamsRdv(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fiche_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    maturite: Maturite
    duree_min: int = Field(default=30, ge=15, le=120)


class ParamsConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    jeton: str = Field(min_length=8, max_length=128)


class ParamsSql(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sql: str = Field(max_length=SQL_MAX_CARACTERES * 2)


class ParamsWebhook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    corps: str = Field(max_length=CORPS_WEBHOOK_MAX)
    signature: str = Field(max_length=200)


# --------------------------------------------------------------------------- connecteur 1 : qualification

_BESOINS: dict[str, tuple[str, ...]] = {
    "automatisation": ("automatis", "n8n", "zapier", "workflow", "relance", "saisie manuelle", "factur"),
    "assistant_ia": ("chatbot", "assistant", "intelligence artificielle", " ia ", "rag", "documentation interne"),
    "crm": ("crm", "hubspot", "notion", "airtable", "prospect", "pipeline commercial"),
    "site_web": ("site", "vitrine", "e-commerce", "boutique en ligne", "refonte", "referencement"),
}
_URGENCE = ("urgent", "rapidement", "des que possible", "asap", "cette semaine", "sous 15 jours", "au plus vite")
_INTENTION = ("devis", "tarif", "demo", "rendez-vous", "rdv", "etre rappele", "appel", "proposition")
_NEGATIF = ("stage", "emploi", "alternance", "gratuit", "juste curieux", "desabonner", "partenariat seo",
            "backlinks")
_MONTANT = re.compile(r"(\d[\d .]{2,9})\s*(?:€|euros?|eur)\b")
_ACCROCHE = {
    "automatisation": "l'automatisation de vos tâches répétitives",
    "assistant_ia": "votre projet d'assistant sur vos documents",
    "crm": "la structuration de votre suivi commercial",
    "site_web": "votre projet de site web",
    "a_preciser": "votre demande",
}
_SUITE = {
    "CHAUD": "Je vous propose un échange de 30 minutes très prochainement : un créneau vous est transmis.",
    "TIEDE": "Pour cadrer votre besoin, je vous envoie quelques questions, puis nous fixerons un échange.",
    "FROID": "Je vous partage une ressource pour avancer à votre rythme ; revenez vers moi quand le projet se précise.",
}


def _plat(texte: str) -> str:
    """Minuscules sans accents, pour des comparaisons de motifs."""
    decompose = unicodedata.normalize("NFKD", texte)
    return " " + "".join(c for c in decompose if not unicodedata.combining(c)).lower() + " "


class ResultatQualification(BaseModel):
    besoin: str
    score_points: int
    maturite: Maturite
    motifs: list[str]
    injection_detectee: bool
    extrait_masque: str
    reponse_personnalisee: str


def qualifier_prospect_pme(demande: DemandeProspect) -> ResultatQualification:
    """Score de maturité par règles (0 à 9) : CHAUD >= 6, TIEDE >= 3, sinon FROID. La réponse préparée ne
    contient aucune donnée personnelle (le prénom est un champ à fusionner par l'outil d'envoi)."""
    brut = demande.message
    injection = securite.detecter_injection(brut).suspect
    plat = _plat(brut)
    motifs: list[str] = []
    points = 0
    besoin = next((nom for nom, mots in _BESOINS.items() if any(m in plat for m in mots)), "a_preciser")
    if besoin != "a_preciser":
        points, motifs = points + 1, motifs + ["besoin_identifie"]
    if any(m in plat for m in _URGENCE):
        points, motifs = points + 2, motifs + ["urgence"]
    if any(m in plat for m in _INTENTION):
        points, motifs = points + 2, motifs + ["intention_achat"]
    montant = demande.budget_eur
    trouve = _MONTANT.search(brut)
    if montant is None and trouve:
        chiffres = re.sub(r"\D", "", trouve.group(1))
        montant = int(chiffres) if chiffres else None
    if montant is not None and montant >= 1500:
        points, motifs = points + 2, motifs + ["budget_confirme"]
    elif montant is not None and montant >= 300:
        points, motifs = points + 1, motifs + ["budget_modeste"]
    if demande.entreprise:
        points, motifs = points + 1, motifs + ["entreprise_connue"]
    if demande.telephone:
        points, motifs = points + 1, motifs + ["telephone_fourni"]
    if any(m in plat for m in _NEGATIF):
        points, motifs = points - 2, motifs + ["signal_negatif"]
    if injection:
        points, motifs = 0, motifs + ["injection_detectee"]
    points = max(0, min(9, points))
    maturite: Maturite = "CHAUD" if points >= 6 else "TIEDE" if points >= 3 else "FROID"
    extrait = securite.masquer_secrets(securite.masquer_pii(re.sub(r"\s+", " ", brut).strip()[:160])[0])[0]
    reponse = (f"Bonjour [Prénom], merci pour votre message concernant {_ACCROCHE[besoin]}. "
               f"{_SUITE[maturite]} Bien cordialement.")
    return ResultatQualification(besoin=besoin, score_points=points, maturite=maturite, motifs=motifs,
                                 injection_detectee=injection, extrait_masque=extrait,
                                 reponse_personnalisee=reponse)


# --------------------------------------------------------------------------- transport HTTP (stdlib)

HOTES_AUTORISES = frozenset({"api.hubapi.com", "api.notion.com", "api.airtable.com", "api.cal.com",
                             "www.googleapis.com"})
DELAI_HTTP_S = 10
REPONSE_HTTP_MAX = 1_000_000
Transport = Callable[[dict], dict]


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def transport_http_stdlib(requete: dict) -> dict:
    """Appel JSON HTTPS : hôte dans HOTES_AUTORISES, pas de redirection, délai et taille bornés."""
    url = urlparse(requete["url"])
    if url.scheme != "https" or url.hostname not in HOTES_AUTORISES:
        raise ValueError("hote_non_autorise")
    corps = requete.get("corps")
    entetes = {"Content-Type": "application/json", "Accept": "application/json", **requete.get("entetes", {})}
    req = urllib.request.Request(requete["url"], method=requete["methode"], headers=entetes,
                                 data=None if corps is None else json.dumps(corps).encode("utf-8"))
    with urllib.request.build_opener(_SansRedirection).open(req, timeout=DELAI_HTTP_S) as reponse:
        brut = reponse.read(REPONSE_HTTP_MAX + 1)
    if len(brut) > REPONSE_HTTP_MAX:
        raise ValueError("reponse_trop_grande")
    return json.loads(brut) if brut else {}


def _jeton_env(variable: str) -> str:
    valeur = os.environ.get(variable, "")
    if not valeur:
        raise ValueError("jeton_fournisseur_absent")
    return valeur


# --------------------------------------------------------------------------- connecteur 2 : CRM

class CrmSimulation:
    """CRM factice déterministe : créé ou retrouvé selon la clé d'idempotence."""
    fournisseur = "simulation"

    def __init__(self):
        self._vus: set[str] = set()

    def upsert(self, cle: str, fiche: dict) -> dict:
        nouveau = cle not in self._vus
        self._vus.add(cle)
        return {"id": f"sim_{cle[:12]}", "cree": nouveau}


class CrmHttp:
    """Adaptateur HubSpot, Airtable ou Notion. Non éprouvé contre un compte réel : à valider avant usage."""

    def __init__(self, fournisseur: Literal["hubspot", "airtable", "notion"], transport: Transport = transport_http_stdlib):
        self.fournisseur = fournisseur
        self._transport = transport
        self._notion: dict[str, str] = {}

    def upsert(self, cle: str, fiche: dict) -> dict:
        if self.fournisseur == "hubspot":
            rep = self._transport({"methode": "POST", "corps": {"inputs": [{
                "idProperty": "email", "id": fiche["email"], "properties": {
                    "email": fiche["email"], "company": fiche.get("entreprise") or "",
                    "hs_lead_status": fiche["maturite"]}}]},
                "url": "https://api.hubapi.com/crm/v3/objects/contacts/batch/upsert",
                "entetes": {"Authorization": f"Bearer {_jeton_env('HUBSPOT_TOKEN')}"}})
            premier = (rep.get("results") or [{}])[0]
            return {"id": str(premier.get("id", "")), "cree": bool(premier.get("new", False))}
        if self.fournisseur == "airtable":
            url = f"https://api.airtable.com/v0/{_jeton_env('AIRTABLE_BASE_ID')}/{_jeton_env('AIRTABLE_TABLE')}"
            rep = self._transport({"methode": "PATCH", "url": url,
                                   "entetes": {"Authorization": f"Bearer {_jeton_env('AIRTABLE_TOKEN')}"},
                                   "corps": {"performUpsert": {"fieldsToMergeOn": ["Cle"]}, "records": [{
                                       "fields": {"Cle": cle, "Entreprise": fiche.get("entreprise") or "",
                                                  "Email": fiche.get("email") or "", "Maturite": fiche["maturite"]}}]}})
            premier = (rep.get("records") or [{}])[0]
            return {"id": str(premier.get("id", "")), "cree": premier.get("id") in (rep.get("createdRecords") or [])}
        entetes = {"Authorization": f"Bearer {_jeton_env('NOTION_TOKEN')}", "Notion-Version": "2022-06-28"}
        proprietes = {"Cle": {"title": [{"text": {"content": cle}}]}}
        if cle in self._notion:
            self._transport({"methode": "PATCH", "url": f"https://api.notion.com/v1/pages/{self._notion[cle]}",
                             "entetes": entetes, "corps": {"properties": proprietes}})
            return {"id": self._notion[cle], "cree": False}
        rep = self._transport({"methode": "POST", "url": "https://api.notion.com/v1/pages", "entetes": entetes,
                               "corps": {"parent": {"database_id": os.environ.get("NOTION_DATABASE_ID", "")},
                                         "properties": proprietes}})
        self._notion[cle] = str(rep.get("id", ""))
        return {"id": self._notion[cle], "cree": True}


# --------------------------------------------------------------------------- connecteur 3 : agenda

HEURES_SIMULATION = (8, 10, 13, 15)  # UTC


def _iso(instant: datetime) -> str:
    return instant.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class CalendrierSimulation:
    """Jours ouvrés, quatre créneaux par jour (UTC). Déterministe : ne dépend que de la date de départ."""
    fournisseur = "simulation"

    def __init__(self, occupes: tuple[str, ...] = ()):
        self._occupes = set(occupes)

    def creneaux_libres(self, debut: datetime, jours: int) -> list[datetime]:
        libres = []
        for decalage in range(jours + 1):
            jour = (debut + timedelta(days=decalage)).astimezone(UTC).date()
            if jour.weekday() >= 5:
                continue
            for heure in HEURES_SIMULATION:
                c = datetime(jour.year, jour.month, jour.day, heure, tzinfo=UTC)
                if c >= debut and _iso(c) not in self._occupes:
                    libres.append(c)
        return libres


class CalendrierHttp(CalendrierSimulation):
    """Disponibilités Cal.com (créneaux) ou Google Calendar (free/busy). Non éprouvé contre un compte réel."""

    def __init__(self, fournisseur: Literal["calcom", "google"], transport: Transport = transport_http_stdlib):
        super().__init__()
        self.fournisseur = fournisseur
        self._transport = transport

    def creneaux_libres(self, debut: datetime, jours: int) -> list[datetime]:
        fin = debut + timedelta(days=jours)
        if self.fournisseur == "calcom":
            requete = urlencode({"eventTypeId": _jeton_env("CAL_EVENT_TYPE_ID"), "start": _iso(debut), "end": _iso(fin)})
            rep = self._transport({"methode": "GET", "url": f"https://api.cal.com/v2/slots?{requete}", "corps": None,
                                   "entetes": {"Authorization": f"Bearer {_jeton_env('CAL_API_KEY')}",
                                               "cal-api-version": "2024-09-04"}})
            instants = [s.get("start", "") for jour in (rep.get("data") or {}).values() for s in jour]
            return sorted(datetime.fromisoformat(i) for i in instants if i)
        agenda = os.environ.get("GOOGLE_CALENDAR_ID", "primary")
        rep = self._transport({"methode": "POST", "url": "https://www.googleapis.com/calendar/v3/freeBusy",
                               "entetes": {"Authorization": f"Bearer {_jeton_env('GOOGLE_CALENDAR_TOKEN')}"},
                               "corps": {"timeMin": _iso(debut), "timeMax": _iso(fin), "items": [{"id": agenda}]}})
        occupe = [(datetime.fromisoformat(b["start"]),
                   datetime.fromisoformat(b["end"]))
                  for b in ((rep.get("calendars") or {}).get(agenda, {}).get("busy") or [])]
        return [c for c in super().creneaux_libres(debut, jours)
                if not any(d <= c < f for d, f in occupe)]


# --------------------------------------------------------------------------- façade et passerelle webhook

class AutomatisationMetier:
    """Pare-feu + connecteurs + audit + passerelle n8n. `maintenant` et les connecteurs sont injectables."""

    def __init__(self, cle_secrete: str | None, secret_webhook: str | None = None, crm=None, calendrier=None,
                 mycelium=None, chemin_audit: str | Path | None = None,
                 maintenant: Callable[[], datetime] | None = None):
        self.gardien = GardienActionMetier(cle_secrete)
        self.audit = JournalAudit(self.gardien, chemin_audit) if self.gardien._cle else None
        self._secret_webhook = secret_webhook if secret_webhook and len(secret_webhook) >= CLE_MIN_CARACTERES else None
        self._crm = crm or CrmSimulation()
        self._calendrier = calendrier or CalendrierSimulation()
        self._mycelium = mycelium
        self._maintenant = maintenant or (lambda: datetime.now(UTC))
        self._fiches: dict[str, dict[str, dict]] = {}      # locataire -> clé d'idempotence -> fiche
        self._reservations: dict[str, dict] = {}           # empreinte du jeton -> réservation
        self._evenements: dict[tuple[str, str], dict] = {}  # (locataire, évènement) -> résultat
        self._verrou = threading.RLock()

    # -- audit ----------------------------------------------------------------------------------------------
    def _auditer(self, action: str, acteur: str, locataire: str, statut: str, details: dict | None = None) -> int:
        if self.audit is None:
            return 0
        return self.audit.ajouter(action, acteur, locataire, statut, details, self._maintenant())["seq"]

    def _spore(self, bloque: bool, action: str, motif: str) -> None:
        if self._mycelium is None:
            return
        try:
            from mycelium import SporeTelemetrie
            self._mycelium.emettre_spore(SporeTelemetrie(
                organe="securite", metrique="bloque", valeur=1.0 if bloque else 0.0, unite="bool",
                contexte={"action": action, "motif": motif}))
        except Exception as erreur:  # noqa: BLE001 la télémétrie ne doit jamais faire échouer l'action métier
            journal.warning("spore non émise (%s)", type(erreur).__name__)

    # -- connecteur CRM -------------------------------------------------------------------------------------
    def _cle_idempotence(self, locataire: str, demande: DemandeProspect) -> str:
        if demande.email:
            identifiant = demande.email.strip().lower()
        elif demande.telephone:
            identifiant = re.sub(r"\D", "", demande.telephone)
        else:
            raise ValueError("email_ou_telephone_requis")
        return hmac.new(self.gardien.sous_cle("idempotence"), f"{locataire}|{identifiant}".encode(),
                        hashlib.sha256).hexdigest()[:24]

    def synchroniser_crm_securise(self, locataire: str, demande: DemandeProspect,
                                  qualification: ResultatQualification | None = None) -> dict:
        qualif = qualification or qualifier_prospect_pme(demande)
        cle = self._cle_idempotence(locataire, demande)
        fiche = {"entreprise": demande.entreprise, "email": demande.email, "telephone": demande.telephone,
                 "besoin": qualif.besoin, "maturite": qualif.maturite, "score_points": qualif.score_points}
        with self._verrou:
            existante = self._fiches.setdefault(locataire, {}).get(cle)
            if existante is not None and existante["donnees"] == fiche:
                return {"fiche_id": existante["id"], "operation": "inchange", "maturite": qualif.maturite}
            retour = self._crm.upsert(cle, fiche)
            self._fiches[locataire][cle] = {"id": retour["id"], "donnees": fiche}
            operation = "cree" if existante is None and retour.get("cree", True) else "mis_a_jour"
        return {"fiche_id": retour["id"], "operation": operation, "maturite": qualif.maturite}

    def _fiche_connue(self, locataire: str, fiche_id: str) -> bool:
        return any(f["id"] == fiche_id for f in self._fiches.get(locataire, {}).values())

    # -- connecteur agenda ----------------------------------------------------------------------------------
    @staticmethod
    def _empreinte(jeton: str) -> str:
        return hashlib.sha256(jeton.encode("utf-8")).hexdigest()

    def _purger_reservations(self) -> None:
        maintenant = self._maintenant()
        for h in [h for h, r in self._reservations.items() if r["statut"] == "proposee" and r["expire"] <= maintenant]:
            del self._reservations[h]

    def proposer_creneau_rdv(self, locataire: str, fiche_id: str, maturite: str, duree_min: int = 30) -> dict:
        if maturite == "FROID":
            return {"propose": False, "motif": "maturite_froide"}
        if not self._fiche_connue(locataire, fiche_id):
            raise ValueError("fiche_inconnue")
        with self._verrou:
            self._purger_reservations()
            maintenant = self._maintenant()
            delai = timedelta(hours=2) if maturite == "CHAUD" else timedelta(days=2)
            pris = {r["creneau"] for r in self._reservations.values() if r["locataire"] == locataire}
            libres = [c for c in self._calendrier.creneaux_libres(maintenant + delai, 14) if _iso(c) not in pris]
            if not libres:
                return {"propose": False, "motif": "aucun_creneau"}
            jeton = secrets.token_urlsafe(18)
            expire = maintenant + timedelta(hours=24)
            self._reservations[self._empreinte(jeton)] = {
                "locataire": locataire, "creneau": _iso(libres[0]), "expire": expire, "statut": "proposee",
                "fiche_id": fiche_id}
        return {"propose": True, "creneau": _iso(libres[0]), "duree_min": duree_min,
                "fournisseur": self._calendrier.fournisseur, "jeton_confirmation": jeton, "expire_le": _iso(expire)}

    def confirmer_creneau_rdv(self, locataire: str, jeton: str) -> dict:
        with self._verrou:
            self._purger_reservations()
            reservation = self._reservations.get(self._empreinte(jeton))
            if reservation is None or reservation["locataire"] != locataire:
                raise ValueError("jeton_inconnu_ou_expire")
            if reservation["statut"] != "proposee":
                raise ValueError("jeton_deja_utilise")
            reservation["statut"] = "confirmee"
        return {"confirme": True, "creneau": reservation["creneau"]}

    def _liberer(self, jeton: str) -> None:
        with self._verrou:
            self._reservations.pop(self._empreinte(jeton), None)

    # -- lecture SQL ----------------------------------------------------------------------------------------
    def interroger_crm_lecture(self, locataire: str, sql: str) -> dict:
        decision = self.gardien.valider_sql(sql)
        if not decision.autorise:
            raise PermissionError(f"sql_refuse:{decision.motif}")
        base = sqlite3.connect(":memory:")
        try:
            base.execute("CREATE TABLE contacts (id TEXT, entreprise TEXT, email TEXT, besoin TEXT, maturite TEXT, "
                         "score_points INTEGER)")
            with self._verrou:
                lignes = [(f["id"], f["donnees"]["entreprise"], f["donnees"]["email"], f["donnees"]["besoin"],
                           f["donnees"]["maturite"], f["donnees"]["score_points"])
                          for f in self._fiches.get(locataire, {}).values()]
            base.executemany("INSERT INTO contacts VALUES (?,?,?,?,?,?)", lignes)
            autorises = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
            base.set_authorizer(lambda code, *_: sqlite3.SQLITE_OK if code in autorises else sqlite3.SQLITE_DENY)
            compteur = [0]

            def _budget(_=None):
                compteur[0] += 1
                return 1 if compteur[0] > 2000 else 0
            base.set_progress_handler(_budget, 1000)
            curseur = base.execute(sql)
            colonnes = [c[0] for c in curseur.description or []]
            rows = curseur.fetchmany(LIGNES_SQL_MAX)
        except sqlite3.Error as erreur:
            raise ValueError("sql_execution_refusee") from erreur
        finally:
            base.close()
        return {"colonnes": colonnes, "lignes": [list(r) for r in rows], "tronque": len(rows) == LIGNES_SQL_MAX}

    # -- passerelle webhook n8n -----------------------------------------------------------------------------
    def verifier_signature_webhook(self, corps: bytes, signature: object) -> bool:
        if self._secret_webhook is None or not isinstance(signature, str):
            return False
        attendue = hmac.new(self._secret_webhook.encode("utf-8"), corps, hashlib.sha256).hexdigest()
        recue = signature.strip().removeprefix("sha256=").lower()
        return hmac.compare_digest(attendue, recue)

    def signer_webhook(self, corps: bytes) -> str:
        """Côté émetteur (n8n, tests) : valeur de l'en-tête X-Signature-HMAC."""
        if self._secret_webhook is None:
            raise ValueError("secret_webhook_absent")
        return "sha256=" + hmac.new(self._secret_webhook.encode("utf-8"), corps, hashlib.sha256).hexdigest()

    def traiter_webhook_n8n(self, corps: bytes | str, signature: object) -> dict:
        """Vérifie X-Signature-HMAC puis orchestre qualification, CRM et rendez-vous en une transaction
        auditée. Rejouer le même évènement ne crée ni fiche ni réservation de plus."""
        octets = corps.encode("utf-8") if isinstance(corps, str) else bytes(corps)
        if len(octets) > CORPS_WEBHOOK_MAX:
            return self._refus_webhook("corps_trop_grand", "defaut")
        if not self.verifier_signature_webhook(octets, signature):
            return self._refus_webhook("signature_invalide", "defaut")
        try:
            evenement = EvenementWebhook.model_validate_json(octets)
        except ValidationError:
            return self._refus_webhook("charge_invalide", "defaut")
        locataire = evenement.locataire_id
        if not self.gardien.verifier_role([ROLE_WEBHOOK], "traiter_webhook_n8n").autorise:
            return self._refus_webhook("role_non_autorise", locataire)
        with self._verrou:
            deja = self._evenements.get((locataire, evenement.evenement_id))
            if deja is not None:
                self._auditer("traiter_webhook_n8n", "n8n", locataire, "rejoue", {"evenement_id": evenement.evenement_id})
                return {**deja, "rejoue": True}
            resultat = self._transaction(evenement)
            if resultat["statut"] == "ok":
                self._evenements[(locataire, evenement.evenement_id)] = resultat
        return resultat

    def _refus_webhook(self, motif: str, locataire: str) -> dict:
        self._auditer("traiter_webhook_n8n", "n8n", locataire, "refuse", {"motif": motif})
        self._spore(True, "traiter_webhook_n8n", motif)
        return {"statut": "refuse", "action": "traiter_webhook_n8n", "motif": motif}

    def _transaction(self, evenement: EvenementWebhook) -> dict:
        locataire, demande = evenement.locataire_id, evenement.demande
        transaction = secrets.token_hex(8)
        etapes: dict[str, dict] = {}

        def etape(nom: str, statut: str, details: dict) -> None:
            self._auditer(f"webhook.{nom}", "n8n", locataire, statut,
                          {"transaction_id": transaction, "evenement_id": evenement.evenement_id, **details})

        qualif = qualifier_prospect_pme(demande)
        etapes["qualification"] = {"maturite": qualif.maturite, "besoin": qualif.besoin,
                                   "score_points": qualif.score_points, "motifs": qualif.motifs}
        etape("qualification", "ok", etapes["qualification"])
        if qualif.injection_detectee:
            etape("arret", "bloque", {"motif": "injection_detectee"})
            self._spore(True, "traiter_webhook_n8n", "injection_detectee")
            return {"statut": "bloque", "action": "traiter_webhook_n8n", "motif": "injection_detectee",
                    "transaction_id": transaction, "etapes": etapes}
        jeton = None
        try:
            etapes["crm"] = self.synchroniser_crm_securise(locataire, demande, qualif)
            etape("crm", "ok", etapes["crm"])
            etapes["rdv"] = self.proposer_creneau_rdv(locataire, etapes["crm"]["fiche_id"], qualif.maturite)
            jeton = etapes["rdv"].get("jeton_confirmation")
            etape("rdv", "ok", {k: v for k, v in etapes["rdv"].items() if k != "jeton_confirmation"})
        except Exception as erreur:  # noqa: BLE001 toute panne annule la transaction
            if jeton:
                self._liberer(jeton)
            motif = securite.masquer_secrets(securite.masquer_pii(str(erreur))[0])[0][:120]
            etape("echec", "annule", {"motif": motif})
            self._spore(True, "traiter_webhook_n8n", "echec_transaction")
            return {"statut": "erreur", "action": "traiter_webhook_n8n", "motif": "echec_transaction",
                    "transaction_id": transaction, "etapes": etapes}
        etape("cloture", "ok", {"maturite": qualif.maturite})
        self._spore(False, "traiter_webhook_n8n", "ok")
        return {"statut": "ok", "action": "traiter_webhook_n8n", "transaction_id": transaction,
                "reponse_personnalisee": qualif.reponse_personnalisee, "etapes": etapes}

    # -- point d'entrée unique (outil MCP) ------------------------------------------------------------------
    def executer(self, action: str, parametres: dict, identite: ContexteIdentite, jeton: object) -> dict:
        """Autorise (jeton HMAC + rôle), valide les paramètres, exécute, masque et audite. Ne lève pas
        d'exception métier : le statut dit « ok », « refuse » ou « erreur » ; aucune donnée personnelle n'en sort."""
        decision = self.gardien.autoriser(identite, jeton, action)
        locataire = identite.locataire_id
        if not decision.autorise:
            seq = self._auditer(action, identite.id_utilisateur, locataire, "refuse", {"motif": decision.motif})
            self._spore(True, action, decision.motif)
            return {"statut": "refuse", "action": action, "motif": decision.motif, "audit_seq": seq}
        try:
            resultat = self._dispatcher(action, parametres, identite)
            statut, motif = "ok", "ok"
            if action == "traiter_webhook_n8n" and resultat.get("statut") != "ok":
                statut, motif = resultat.get("statut", "erreur"), resultat.get("motif", "echec")
        except ValidationError as erreur:
            champs = sorted({".".join(map(str, e["loc"][:2])) for e in erreur.errors()})
            resultat, statut, motif = {"champs": champs}, "refuse", "parametres_invalides"
        except PermissionError as erreur:
            resultat, statut, motif = {}, "refuse", str(erreur)
        except ValueError as erreur:
            resultat, statut, motif = {}, "erreur", str(erreur)[:80]
        details = {"motif": motif} if statut != "ok" else {"motif": "ok", "resume": _resume(resultat)}
        seq = self._auditer(action, identite.id_utilisateur, locataire, statut, details)
        self._spore(statut == "refuse", action, motif)
        sortie = {"statut": statut, "action": action, "audit_seq": seq}
        if statut == "ok":
            sortie["resultat"] = self.gardien.masquer(resultat)
        else:
            sortie["motif"] = self.gardien.masquer(motif)
            if resultat:
                sortie["resultat"] = resultat
        return sortie

    def _dispatcher(self, action: str, parametres: dict, identite: ContexteIdentite) -> dict:
        locataire = identite.locataire_id
        if action == "qualifier_prospect_pme":
            return qualifier_prospect_pme(DemandeProspect.model_validate(parametres)).model_dump()
        if action == "synchroniser_crm_securise":
            return self.synchroniser_crm_securise(locataire, ParamsCrm.model_validate(parametres).demande)
        if action == "proposer_creneau_rdv":
            p = ParamsRdv.model_validate(parametres)
            return self.proposer_creneau_rdv(locataire, p.fiche_id, p.maturite, p.duree_min)
        if action == "confirmer_creneau_rdv":
            return self.confirmer_creneau_rdv(locataire, ParamsConfirmation.model_validate(parametres).jeton)
        if action == "interroger_crm_lecture":
            return self.interroger_crm_lecture(locataire, ParamsSql.model_validate(parametres).sql)
        p = ParamsWebhook.model_validate(parametres)
        octets = p.corps.encode("utf-8")
        if self.verifier_signature_webhook(octets, p.signature):
            try:
                if EvenementWebhook.model_validate_json(octets).locataire_id != locataire:
                    raise PermissionError("locataire_incoherent")
            except ValidationError:
                pass  # traiter_webhook_n8n rendra le refus « charge_invalide »
        return self.traiter_webhook_n8n(octets, p.signature)


def _resume(resultat: dict) -> dict:
    """Résumé pour l'audit : clés et scalaires courts seulement, jamais de jeton."""
    return {k: v for k, v in resultat.items()
            if k not in ("jeton_confirmation", "lignes", "reponse_personnalisee", "extrait_masque")
            and isinstance(v, (bool, int, float, str)) and len(str(v)) <= 60}


def connecteurs_depuis_env() -> tuple[object | None, object | None]:
    """AUTOMATISATION_CRM (hubspot|airtable|notion) et AUTOMATISATION_AGENDA (calcom|google) ; sinon simulation."""
    crm = os.environ.get("AUTOMATISATION_CRM", "")
    agenda = os.environ.get("AUTOMATISATION_AGENDA", "")
    return (CrmHttp(crm) if crm in ("hubspot", "airtable", "notion") else None,  # type: ignore[arg-type]
            CalendrierHttp(agenda) if agenda in ("calcom", "google") else None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- passerelle HTTP pour n8n

CODES_HTTP = {"signature_invalide": 401, "corps_trop_grand": 413, "charge_invalide": 400}


def code_http(resultat: dict) -> int:
    statut = resultat.get("statut")
    if statut == "ok":
        return 200
    if statut == "refuse":
        return CODES_HTTP.get(resultat.get("motif", ""), 403)
    return 422 if statut == "bloque" else 502


def creer_passerelle(automatisation: AutomatisationMetier, hote: str = "127.0.0.1", port: int = 8788):
    """Serveur HTTP minimal : POST /webhook/n8n, en-tête X-Signature-HMAC. Écoute en local par défaut ;
    rien n'est journalisé par le serveur HTTP (ni adresse, ni corps)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Gestionnaire(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def _repondre(self, code: int, corps: dict) -> None:
            donnees = json.dumps(automatisation.gardien.masquer(corps), ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(donnees)))
            self.end_headers()
            self.wfile.write(donnees)

        def do_POST(self):
            if self.path != "/webhook/n8n":
                return self._repondre(404, {"statut": "refuse", "motif": "route_inconnue"})
            try:
                taille = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                taille = -1
            if taille < 0 or taille > CORPS_WEBHOOK_MAX:
                return self._repondre(413, {"statut": "refuse", "motif": "corps_trop_grand"})
            resultat = automatisation.traiter_webhook_n8n(self.rfile.read(taille),
                                                          self.headers.get("X-Signature-HMAC"))
            return self._repondre(code_http(resultat), resultat)

    return ThreadingHTTPServer((hote, port), Gestionnaire)


if __name__ == "__main__":
    metier = AutomatisationMetier(os.environ.get("AUTOMATISATION_CLE_SECRETE"), os.environ.get("N8N_WEBHOOK_SECRET"),
                                  chemin_audit=os.environ.get("AUDIT_METIER_CHEMIN") or None)
    serveur_http = creer_passerelle(metier, os.environ.get("PASSERELLE_PME_HOTE", "127.0.0.1"),
                                    int(os.environ.get("PASSERELLE_PME_PORT", "8788")))
    serveur_http.serve_forever()
