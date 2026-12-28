"""Observabilité OpenTelemetry et traceur causal de décisions (v1.71, étape 82) : ce qu'une chaîne d'agents a fait,
dans quel ordre, à quel prix, et la preuve que la trace elle-même tient debout.

1. Spans. `with traceur.span(nom, categorie):` ouvre un span ; la pile est une variable de contexte (`contextvars`),
   donc juste entre fils et entre tâches asyncio. Un autre fil ou un autre service reprend la trace par l'en-tête W3C
   `traceparent`. Chaque service garde son fragment ; `assembler` les réunit. Une exception est inscrite et repart
   intacte : statut `ERREUR`, ou `BLOQUE_Z3` si c'est un garde-fou qui a refusé.
2. Hygiène. Tout texte (nom, attribut, événement, message d'exception) est nettoyé à l'inscription : clés, jetons,
   mots de passe, données personnelles. Un attribut dont le nom annonce un secret est masqué quelle que soit sa
   valeur. Les exports nettoient à nouveau : une trace reçue d'ailleurs ne sort pas plus sale.
3. Analyse (`analyser_trace`). Chemin critique : en partant de la fin, on suit à chaque instant le dernier enfant
   terminé (méthode de CRISP, Uber, USENIX ATC 2022) ; ses segments couvrent la latence totale, sans trou ni
   recouvrement. Temps propre : durée moins l'union des enfants. Anomalies : z-score du temps propre contre les autres
   spans de même nom, le span jugé exclu. Sans cette exclusion, un z-score sur n mesures ne dépasse jamais (n-1)/√n :
   sur six spans, aucun seuil à 3 ne se déclencherait.
4. Preuve (`verifier_integrite_trace_z3`). La trace est traduite en SMT-LIB, et Z3 cherche un contre-exemple à quatre
   énoncés : arbre (racine unique, aucun orphelin, aucun cycle), inclusion des enfants dans leur parent, comptes
   justes et sous le plafond, aucun secret restant et une preuve de garde-fou avant tout effet de bord. L'absence de
   cycle est l'existence d'un ordre des spans, que Z3 contrôle ; un cycle est un groupe impossible à ordonner. Une
   trace est un objet fini : un programme ordinaire pourrait faire ces calculs. Ce que Z3 apporte est un énoncé séparé
   du code qui le vérifie, et que `vers_smtlib` donne à rejouer par un autre solveur.
5. Exports : OTLP/JSON, Mermaid (`flowchart` ou `gantt`), SMT-LIB, et un rapport HTML d'un seul fichier.

Comptes. Une feuille comptable est un appel à `consommer`. Au fil de l'eau, chaque span clos ajoute son total à son
parent ; Z3 refait la somme depuis les feuilles et compare. Les coûts sont en picoeuros entiers, comme à l'étape 77.

Limites. La preuve porte sur la trace, pas sur le monde : une action qu'on n'a pas tracée n'y est pas, et l'empreinte
d'un garde-fou dit quel certificat a été présenté, pas qu'il est authentique. Les horloges de deux machines ne sont
pas d'accord à mieux que quelques millisecondes : un fragment distant très court peut paraître déborder de son parent.
Un nombre n'est masqué que sur le nom de son attribut. `tracestate` n'est pas transmis.

Dépendances : la bibliothèque standard, `securite` et `z3-solver` (chargé à la première preuve). Commande :
`python -m src.traceur_decisions_agent --demo`."""

from __future__ import annotations

import argparse
import base64
import bisect
import contextlib
import contextvars
import hashlib
import html
import itertools
import json
import math
import os
import re
import secrets
import statistics
import sys
import tempfile
import threading
import time
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path
from typing import Self

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:
    sys.path.insert(0, str(RACINE_PROJET))

import securite

VERSION, SCHEMA = "1.71", "traceur-decisions/1"
MODES = ("analyser", "verifier", "exporter", "propager")
FORMATS = ("otlp", "mermaid", "gantt", "smtlib", "html")
STATUTS = OK, ERREUR, BLOQUE_Z3 = "OK", "ERREUR", "BLOQUE_Z3"
VERDICTS = PROUVE, REFUTE, INDECIS = "PROUVE", "REFUTE", "INDECIS"
INVARIANTS = ARBRE, TEMPS, COMPTES, AUDIT = (
    "TOPOLOGIE_DAG",
    "MONOTONIE_TEMPORELLE",
    "CONSERVATION_FINOPS",
    "NON_FUITE_ET_AUDIT",
)
CATEGORIES = ("MISSION", "PLANIFICATEUR", "ROUTEUR", "TRIBUNAL", "BAC_A_SABLE", "PREUVE_Z3", "ACTION")
MAX_SPANS, MAX_ATTRIBUTS, MAX_EVENEMENTS, MAX_FEUILLES, MAX_TEXTE, MAX_NOM = 10_000, 64, 128, 256, 1_000, 128
SEUIL_Z, MIN_REFERENCE, BUDGET_SPAN_MS, DELAI_Z3_MS = 3.0, 8, 0.5, 20_000
MASQUE, VARIABLE_DOSSIER = "[MASQUE]", "USINE_TRACES_DOSSIER"
_BORNE = 2**63
_ANCRE_NS = time.time_ns() - time.perf_counter_ns()  # une seule par processus : deux traceurs y ont la même heure
_RE_TRACEPARENT = re.compile(r"([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?", re.DOTALL)
_RE_TRACE, _RE_SPAN, _RE_SHA256 = (re.compile(f"(?!0+$)[0-9a-f]{{{n}}}") for n in (32, 16, 64))
_RE_ANODIN = re.compile(r"[A-Za-z_.]{1,19}")  # trop court et trop pauvre pour porter un secret connu
_RE_SENSIBLE = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|passphrase|mdp|mot_de_passe|secrets?|api_?keys?|cles?_api|cles?_privees?|"
    r"private_keys?|authorization|credentials?|cookies?|nir|iban|cvv|cvc)(?:_|$)|(?:^|_)(?:token|jeton)$"
)


class ErreurTraceur(ValueError):
    """Usage, en-tête ou trace incorrects."""


class BlocageZ3(Exception):
    """À lever par un garde-fou qui refuse une action : le span porte alors `BLOQUE_Z3`, pas `ERREUR`."""


def _exiger(condition, detail: str) -> None:
    if not condition:
        raise ErreurTraceur(detail)


def _canonique(objet) -> str:
    try:
        return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise ErreurTraceur("valeurs JSON attendues") from None


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8", "surrogatepass")).hexdigest()


def _maintenant_ns() -> int:
    return _ANCRE_NS + time.perf_counter_ns()


# ----------------------------------------------------------------------------------------------------------- hygiène
def _cle_sensible(nom: str) -> bool:
    """`apiKey`, `X-Api-Key` et `clé_api` sont le même nom."""
    if not nom.isascii():
        nom = unicodedata.normalize("NFKD", nom).encode("ascii", "ignore").decode()
    nom = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", nom)
    return bool(_RE_SENSIBLE.search(re.sub(r"[^a-z0-9]+", "_", nom.lower())))


def _luhn(numero: str) -> bool:
    """Un numéro de carte satisfait la clé de Luhn ; un autre nombre de seize chiffres, une fois sur dix."""
    chiffres = [int(c) for c in numero if c.isdigit()][::-1]
    return (sum(chiffres[::2]) + sum(sum(divmod(2 * c, 10)) for c in chiffres[1::2])) % 10 == 0


def _melange(cle: str) -> bool:
    """« xsk-ant-... » : une clé mélange chiffres et lettres, « risk-assessment-of-the-plan » non."""
    return min(sum(map(genre, cle)) for genre in (str.isdigit, str.isalpha)) >= 4


def _base64(texte: str) -> bool:
    """« Basic dXNlcjpwYXNz... » porte un mot de passe, « basic understanding » non."""
    bloc = texte.split()[-1]
    return any(map(str.isdigit, bloc)) or min(sum(map(str.isupper, bloc)), sum(map(str.islower, bloc))) >= 2


def _passe(texte: str) -> str:
    """Chaque détecteur lit le texte d'origine et rend des zones, masquées ensemble : deux secrets collés l'un à
    l'autre ne se cachent pas l'un l'autre."""
    zones = [*securite._zones_secrets(texte, bloc_entier=True)[1], *securite._zones_pii(texte)[1]]
    for motif, jeton, juger in _MOTIFS:
        zones += [(*lu.span(1), jeton) for lu in motif.finditer(texte) if juger is None or juger(lu[1])]
    return securite._remplacer_zones(texte, zones) if zones else texte


_MOTIFS = (  # ce que `securite` laisse passer, par prudence ou hors début de mot : (motif, jeton, juge)
    (re.compile(r"(eyJ[\w-]{8,}(?:\.[\w-]{8,}){2,})"), "[JETON]", None),
    (re.compile(r"(?i)(?=((?:basic|bearer)\s+[a-z0-9._~+/-]{12,}={0,2}))"), "[JETON]", _base64),
    (re.compile(r"(?<=://)([^\s/@:]{1,200}:[^\s/@]{1,200})(?=@)"), "[IDENTIFIANTS]", None),
    (re.compile(r"(?<=[A-Za-z0-9])(sk-[\w-]{20,})"), "[CLE_API]", _melange),
    (re.compile(r"(?<![\d.])([2-6]\d{3}(?:\d{12}|(?: \d{4}){3}|(?:-\d{4}){3}))(?![\d.])"), "[CARTE]", _luhn),
    (
        re.compile(
            r"(?i)(?:password|passwd|pwd|mdp|mot[ _]de[ _]passe|api_?key|secret_?key|(?:access|auth)_?token)[\"']?"
            r"[ \t]{0,3}[:=][ \t]{0,3}[\"']?(?!\[)([^\s\"',;&)\]}]{4,128})"
        ),
        "[MOT_DE_PASSE]",
        None,
    ),
)


def assainir_texte(texte: str, maximum: int = MAX_TEXTE) -> tuple:
    """(texte propre, vrai si quelque chose a été masqué). Repasser dessus ne change plus rien."""
    if len(texte) <= maximum and _RE_ANODIN.fullmatch(texte):
        return texte, False
    coupe = len(texte) > 2 * maximum
    if coupe:  # le dernier mot est peut-être un secret coupé en deux : il part avec la suite
        texte = texte[: 2 * maximum].rpartition(" ")[0]
    masque = False
    for _ in range(4):
        propre = _passe(texte)
        if propre == texte:
            break
        texte, masque = propre, True
    else:
        return MASQUE, True
    texte = texte[:-64] if coupe else texte
    if coupe or len(texte) > maximum:
        texte, encore = assainir_texte(texte[: maximum - 1] + "…", maximum)
        return texte, masque or encore
    return texte, masque


class _Filtre:
    """Nettoie des valeurs et compte celles qu'il a masquées. `reste` borne le travail, même sur une liste
    cyclique."""

    __slots__ = ("masques", "reste")

    def __init__(self):
        self.masques, self.reste = 0, MAX_FEUILLES

    def texte(self, texte, maximum: int = MAX_TEXTE) -> str:
        propre, masque = assainir_texte(str.__str__(texte), maximum)
        self.masques += masque
        return propre

    def valeur(self, valeur, nom: str = "", profondeur: int = 0):
        genre = type(valeur)
        if valeur is None or genre is bool:
            return valeur
        if nom and _cle_sensible(nom):
            self.masques += not (genre is str and valeur == MASQUE)
            return MASQUE
        if isinstance(valeur, str):
            return self.texte(valeur)
        if genre is int:
            return valeur if -_BORNE <= valeur < _BORNE else self.texte(str(valeur)) if abs(valeur) < 10**99 else "…"
        if genre is float:
            return valeur if math.isfinite(valeur) else str(valeur)
        if isinstance(valeur, (bytes, bytearray)):
            return f"[{len(valeur)} octets]"
        self.reste -= 1
        if isinstance(valeur, (Mapping, list, tuple, set, frozenset)) and (self.reste < 0 or profondeur > 5):
            return "[…]"
        if isinstance(valeur, Mapping):
            return self.attributs(valeur, profondeur + 1)
        if isinstance(valeur, (list, tuple, set, frozenset)):
            trop = max(0, len(valeur) - MAX_ATTRIBUTS)
            gardees = itertools.islice(valeur, MAX_ATTRIBUTS - bool(trop))
            return [self.valeur(v, "", profondeur + 1) for v in gardees] + [f"… {trop + 1} de plus"] * bool(trop)
        try:
            return self.texte(str(valeur))
        except Exception:  # noqa: BLE001 - un objet qui ne sait pas s'écrire ne doit pas faire tomber l'agent
            return f"[{genre.__name__}]"

    def attributs(self, bruts: Mapping, profondeur: int = 0) -> dict:
        propres, trop = {}, max(0, len(bruts) - MAX_ATTRIBUTS)
        for nom, valeur in itertools.islice(bruts.items(), MAX_ATTRIBUTS - bool(trop)):
            self.poser(propres, nom, valeur, profondeur)
        return {**propres, "…": f"{trop + 1} de plus"} if trop else propres

    def poser(self, propres: dict, nom, valeur, profondeur: int = 0) -> None:
        cle = self.texte(nom if isinstance(nom, str) else str(nom), MAX_NOM)
        if cle != nom and cle in propres:  # deux adresses masquées de la même façon
            cle = f"{cle}#{len(propres)}"
        propres[cle] = self.valeur(valeur, f"{nom} {cle}", profondeur)  # « [CLE_API] » est aussi un nom sensible


def assainir(valeur, nom: str = "") -> tuple:
    """(valeur propre et transmissible en JSON, nombre de valeurs masquées)."""
    filtre = _Filtre()
    return filtre.valeur(valeur, nom), filtre.masques


# --------------------------------------------------------------------------------------------------- contexte W3C
@dataclass(frozen=True, slots=True)
class ContexteW3C:
    """Ce qu'un service transmet au suivant (W3C Trace Context, en-tête `traceparent`)."""

    trace_id: str
    span_id: str
    drapeaux: int = 1

    @classmethod
    def lire(cls, en_tete) -> ContexteW3C:
        """Règles du W3C : minuscules, identifiants non nuls, version `ff` interdite, rien après une version `00`. Une
        version future se lit comme `00`, sa suite est ignorée."""
        lu = type(en_tete) is str and len(en_tete) <= 512 and _RE_TRACEPARENT.fullmatch(en_tete.strip(" \t"))
        _exiger(
            lu
            and lu[1] != "ff"
            and not (lu[1] == "00" and lu[5])
            and _RE_TRACE.fullmatch(lu[2])
            and _RE_SPAN.fullmatch(lu[3]),
            "traceparent invalide : 00-<32 hexa>-<16 hexa>-<2 hexa> attendu, en minuscules",
        )
        return cls(lu[2], lu[3], int(lu[4], 16))

    @classmethod
    def neuf(cls, parent: ContexteW3C | None = None) -> ContexteW3C:
        """Un enfant du contexte donné, ou une trace neuve. Le traceur garde tout : le bit « échantillonné » est
        mis."""
        if parent:
            return cls(parent.trace_id, os.urandom(8).hex(), parent.drapeaux & 2 | 1)
        return cls(os.urandom(16).hex(), os.urandom(8).hex())

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{self.drapeaux:02x}"


# ------------------------------------------------------------------------------------------------------------- spans
@dataclass(frozen=True, slots=True)
class Span:
    """Un span clos. `tokens_agreges` et `picoeuros_agreges` : lui et tout ce qui est sous lui."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    nom: str
    categorie: str
    debut_ns: int
    fin_ns: int
    statut: str = OK
    message: str = ""
    service: str = "usine-gnj"
    attributs: Mapping = field(default_factory=dict)
    evenements: tuple = ()
    gardes: tuple = ()
    tokens_entree: int = 0
    tokens_sortie: int = 0
    picoeuros: int = 0
    tokens_agreges: int = 0
    picoeuros_agreges: int = 0
    effet_de_bord: bool = False
    effet_ns: int | None = None
    assainis: int = 0
    ecartes: int = 0
    distant: bool = False

    @property
    def tokens(self) -> int:
        return self.tokens_entree + self.tokens_sortie

    @property
    def duree_ns(self) -> int:
        return self.fin_ns - self.debut_ns

    @classmethod
    def lire(cls, brut) -> Span:
        """Un span reçu en JSON. Rien n'est corrigé : un secret ou une date fausse reste, pour que la preuve le
        voie."""
        _exiger(isinstance(brut, Mapping), "span : objet attendu")
        champs = {champ.name for champ in fields(cls)}
        _exiger(set(brut) <= champs, f"span : champ inconnu (admis : {', '.join(sorted(champs))})")
        lu = {"parent_span_id": None, "categorie": "AGENT", **json.loads(_canonique(dict(brut)))}
        for nom, motif in (("trace_id", _RE_TRACE), ("span_id", _RE_SPAN), ("parent_span_id", _RE_SPAN)):
            valeur = lu.get(nom)
            admis = type(valeur) is str and motif.fullmatch(valeur) or nom == "parent_span_id" and valeur is None
            _exiger(admis, f"span : {nom} hexadécimal en minuscules attendu")
        for nom in ("debut_ns", "fin_ns", "tokens_entree", "tokens_sortie", "picoeuros", "tokens_agreges",
                    "picoeuros_agreges", "effet_ns", "assainis", "ecartes"):  # fmt: skip
            valeur = lu.get(nom, None if nom in ("debut_ns", "fin_ns") else 0)
            admis = type(valeur) is int and -_BORNE <= valeur < _BORNE or nom == "effet_ns" and valeur is None
            _exiger(admis, f"span : {nom} entier attendu")
        for nom, maximum in (("nom", MAX_NOM), ("categorie", MAX_NOM), ("service", MAX_NOM), ("message", MAX_TEXTE)):
            valeur = lu.get(nom, None if nom == "nom" else "")
            _exiger(type(valeur) is str and len(valeur) <= maximum, f"span : {nom}, texte de {maximum} au plus")
        _exiger(lu.get("statut", OK) in STATUTS, f"span : statut parmi {', '.join(STATUTS)}")
        _exiger(isinstance(lu.get("attributs", {}), dict), "span : attributs, objet attendu")
        _exiger(
            all(type(lu.get(nom, False)) is bool for nom in ("effet_de_bord", "distant")), "span : booléen attendu"
        )
        formes = {"evenements": {"nom": str, "instant_ns": int, "attributs": dict},
                  "gardes": {"nom": str, "empreinte": str, "verdict": str, "instant_ns": int}}  # fmt: skip
        for nom, forme in formes.items():
            suite = lu.get(nom, [])
            _exiger(
                type(suite) is list
                and len(suite) <= MAX_EVENEMENTS
                and all(
                    type(e) is dict
                    and set(e) == set(forme)
                    and all(type(e[c]) is genre for c, genre in forme.items())
                    for e in suite
                ),
                f"span : {nom}, liste d'objets {{{', '.join(forme)}}} attendue",
            )
            _exiger(
                all(
                    e["verdict"] in VERDICTS and _RE_SHA256.fullmatch(e["empreinte"]) for e in suite if "verdict" in e
                ),
                f"span : garde, empreinte SHA-256 et verdict parmi {', '.join(VERDICTS)}",
            )
            lu[nom] = tuple(suite)
        return cls(**lu)

    def vers_dict(self) -> dict:
        return {**asdict(self), "evenements": list(self.evenements), "gardes": list(self.gardes)}

    def propre(self) -> Span:
        """Le même, nettoyé. Un span de `TraceurDecisions` l'est déjà : il en ressort identique."""
        filtre, attributs, evenements = _Filtre(), {}, []
        for nom, valeur in self.attributs.items():
            filtre.reste = MAX_FEUILLES
            filtre.poser(attributs, nom, valeur)
        for fait in self.evenements:
            filtre.reste = MAX_FEUILLES
            nom = filtre.texte(fait["nom"], MAX_NOM)
            evenements.append({**fait, "nom": nom, "attributs": filtre.attributs(fait["attributs"])})
        return replace(
            self,
            nom=filtre.texte(self.nom, MAX_NOM),
            categorie=filtre.texte(self.categorie, MAX_NOM),
            service=filtre.texte(self.service, MAX_NOM),
            message=filtre.texte(self.message),
            attributs=attributs,
            evenements=tuple(evenements),
            gardes=tuple(
                # Dix chiffres de suite dans une empreinte ne font pas un numéro de téléphone.
                {**g, "nom": filtre.texte(g["nom"], MAX_NOM), "empreinte": g["empreinte"]
                 if _RE_SHA256.fullmatch(g["empreinte"]) else filtre.texte(g["empreinte"], MAX_NOM)}
                for g in self.gardes
            ),
            assainis=self.assainis + filtre.masques,
        )

    def residus(self) -> list:
        """Où le nettoyage changerait encore quelque chose : un secret, ou une valeur trop longue ou trop profonde
        pour avoir été contrôlée. Le lieu est nommé, la valeur n'est jamais rendue."""
        propre = self.propre()
        lieux = [
            nom for nom in ("nom", "categorie", "service", "message") if getattr(self, nom) != getattr(propre, nom)
        ]
        for (avant, valeur), (apres, nette) in zip(self.attributs.items(), propre.attributs.items(), strict=True):
            lieux += [f"attribut {apres}"] if (avant, valeur) != (apres, nette) else []
        for quoi, avant, apres in (
            ("événement", self.evenements, propre.evenements),
            ("garde", self.gardes, propre.gardes),
        ):
            lieux += [f"{quoi} {b['nom']}" for a, b in zip(avant, apres, strict=True) if a != b]
        return lieux


_COURANT: contextvars.ContextVar = contextvars.ContextVar("usine_span_courant", default=None)


def span_courant() -> SpanActif | None:
    """Le span ouvert dans ce fil ou cette tâche, tous traceurs confondus."""
    return _COURANT.get()


class SpanActif:
    """Un span en cours. S'obtient par `with traceur.span(...) as span:` et ne s'ouvre qu'une fois."""

    __slots__ = (
        "_demande", "_entree", "_filtre", "_jeton", "_parent", "_traceur", "attributs", "categorie", "contexte",
        "debut_ns", "distant", "ecartes", "effet_de_bord", "effet_ns", "evenements", "fin_ns", "gardes", "message",
        "nom", "parent_span_id", "picoeuros", "picoeuros_sous", "statut", "tokens_entree", "tokens_sortie",
        "tokens_sous",
    )  # fmt: skip

    def __init__(self, traceur: TraceurDecisions, nom: str, categorie: str, attributs, parent, effet_de_bord: bool):
        self._traceur, self._demande, self._entree, self._filtre = traceur, parent, attributs, _Filtre()
        self.nom, self.categorie = self._filtre.texte(nom, MAX_NOM), self._filtre.texte(categorie, MAX_NOM)
        self.contexte = self.parent_span_id = self._parent = self._jeton = self.effet_ns = self.fin_ns = None
        self.statut, self.message, self.attributs, self.evenements, self.gardes = OK, "", {}, [], []
        self.tokens_entree = self.tokens_sortie = self.picoeuros = self.tokens_sous = self.picoeuros_sous = 0
        self.debut_ns, self.ecartes, self.distant, self.effet_de_bord = 0, 0, False, effet_de_bord

    def __enter__(self) -> Self:
        _exiger(self.contexte is None, "ce span a déjà été ouvert")
        parent = self._demande if self._demande is not None else _COURANT.get()
        refuse = False
        if isinstance(parent, str):
            try:
                parent = ContexteW3C.lire(parent)
            except ErreurTraceur:  # règle du W3C : un en-tête illisible ouvre une trace neuve
                parent, refuse = None, True
        if isinstance(parent, SpanActif):
            self._parent, parent = parent if parent._traceur is self._traceur else None, parent.contexte
        elif parent:
            self._parent = self._traceur._vivants.get(parent.span_id)
        self.contexte, self.parent_span_id = ContexteW3C.neuf(parent), parent and parent.span_id
        self.distant = parent is not None and self._parent is None
        self._traceur._ouvrir(self)
        self._jeton = _COURANT.set(self)
        self.debut_ns = _maintenant_ns()
        if self._entree:
            self.attribuer(self._entree)
            self._entree = None
        if refuse:
            self.evenement("traceparent_refuse")
        return self

    def __exit__(self, genre, exception, _pile) -> bool:
        fin = _maintenant_ns()
        if exception is not None:
            bloque = isinstance(exception, (BlocageZ3, *self._traceur.blocages))
            texte = self._filtre.valeur(exception) or ""
            self.statut, self.message = (
                BLOQUE_Z3 if bloque else ERREUR,
                self._filtre.texte(f"{genre.__name__} : {texte}"),
            )
            self.evenement("exception", {"exception.type": genre.__name__, "exception.message": texte}, _instant=fin)
        self.fin_ns = fin
        with contextlib.suppress(ValueError):  # fermé dans un autre contexte que celui de l'ouverture (générateur)
            _COURANT.reset(self._jeton)
        self._traceur._clore(self)
        return False

    @property
    def traceparent(self) -> str:
        """L'en-tête à remettre au service suivant."""
        self._actif()
        return self.contexte.traceparent

    def _actif(self) -> None:
        _exiger(self.contexte is not None and self.fin_ns is None, "span non ouvert, ou déjà clos")

    def attribuer(self, _objet: Mapping | None = None, **attributs) -> None:
        """Pose des attributs, nettoyés. Au-delà de la limite, ils sont comptés dans `ecartes`, et la preuve le
        dira."""
        self._actif()
        for nom, valeur in {**(_objet or {}), **attributs}.items():
            if len(self.attributs) >= MAX_ATTRIBUTS and nom not in self.attributs:
                self.ecartes += 1
            else:
                self._filtre.reste = MAX_FEUILLES
                self._filtre.poser(self.attributs, nom, valeur)

    def evenement(self, nom: str, attributs: Mapping | None = None, *, _instant: int | None = None) -> int:
        """Inscrit un fait daté, et rend son instant."""
        self._actif()
        instant = _instant or _maintenant_ns()
        if len(self.evenements) >= MAX_EVENEMENTS:
            self.ecartes += 1
            return instant
        self._filtre.reste = MAX_FEUILLES
        self.evenements.append({
            "nom": self._filtre.texte(nom, MAX_NOM),
            "instant_ns": instant,
            "attributs": self._filtre.attributs(attributs or {}),
        })  # fmt: skip
        return instant

    def consommer(self, *, tokens_entree: int = 0, tokens_sortie: int = 0, picoeuros: int = 0) -> None:
        """Une feuille comptable. Des entiers seulement : une somme de flottants ne se prouve pas exacte."""
        self._actif()
        lus = tokens_entree, tokens_sortie, picoeuros
        _exiger(all(type(n) is int and 0 <= n < _BORNE for n in lus), "consommation : entiers positifs attendus")
        with self._traceur._verrou:
            self.tokens_entree += tokens_entree
            self.tokens_sortie += tokens_sortie
            self.picoeuros += picoeuros

    def garde_fou(self, nom: str, preuve, verdict: str = PROUVE) -> str:
        """Inscrit la preuve qui autorise l'action : un certificat (objet JSON) ou son empreinte SHA-256."""
        self._actif()
        _exiger(verdict in VERDICTS, f"verdict parmi {', '.join(VERDICTS)}")
        empreinte = preuve if type(preuve) is str else _sha256(_canonique(preuve)) if preuve else ""
        _exiger(_RE_SHA256.fullmatch(empreinte), "preuve : certificat JSON ou empreinte SHA-256 attendus")
        propre = self._filtre.texte(nom, MAX_NOM)
        garde = {"nom": propre, "empreinte": empreinte, "verdict": verdict, "instant_ns": _maintenant_ns()}
        self.gardes.append(garde)
        return empreinte

    def effet(self, nom: str, attributs: Mapping | None = None) -> None:
        """Date un effet de bord : une preuve qui arrive après lui ne compte pas."""
        instant = self.evenement(nom, attributs)
        self.effet_de_bord, self.effet_ns = True, self.effet_ns or instant

    def bloquer(self, motif: str) -> None:
        """Le garde-fou a dit non, sans exception."""
        self._actif()
        self.statut, self.message = BLOQUE_Z3, self._filtre.texte(motif)

    def _figer(self) -> Span:
        return Span(
            self.contexte.trace_id, self.contexte.span_id, self.parent_span_id, self.nom, self.categorie,
            self.debut_ns, self.fin_ns, self.statut, self.message, self._traceur.service, self.attributs,
            tuple(self.evenements), tuple(self.gardes), self.tokens_entree, self.tokens_sortie, self.picoeuros,
            self.tokens_entree + self.tokens_sortie + self.tokens_sous, self.picoeuros + self.picoeuros_sous,
            self.effet_de_bord, self.effet_ns, self._filtre.masques, self.ecartes, self.distant,
        )  # fmt: skip


class TraceurDecisions:
    """Les spans d'un service, en mémoire. Au-delà de `max_spans`, les traces closes les plus anciennes partent ; une
    trace qui déborde à elle seule est signalée incomplète. `blocages` : exceptions qui valent un refus de
    garde-fou."""

    def __init__(
        self,
        service: str = "usine-gnj",
        *,
        plafond_tokens: int | None = None,
        plafond_picoeuros: int | None = None,
        blocages: Iterable = (),
        max_spans: int = MAX_SPANS,
    ):
        self.service, self.blocages = assainir_texte(service, MAX_NOM)[0], tuple(blocages)
        self.plafonds = {"plafond_tokens": plafond_tokens, "plafond_picoeuros": plafond_picoeuros}
        _exiger(
            all(p is None or type(p) is int and p >= 0 for p in self.plafonds.values()), "plafond : entier positif"
        )
        _exiger(type(max_spans) is int and 0 < max_spans <= MAX_SPANS, f"max_spans : de 1 à {MAX_SPANS}")
        self.max_spans, self._verrou = max_spans, threading.RLock()
        self._traces, self._vivants, self._ouverts = {}, {}, defaultdict(int)
        self._ecartes, self._total = defaultdict(int), 0

    def span(
        self,
        nom: str,
        categorie: str = "AGENT",
        attributs: Mapping | None = None,
        *,
        parent: SpanActif | ContexteW3C | str | None = None,
        effet_de_bord: bool = False,
    ) -> SpanActif:
        """À ouvrir par `with`. `parent` : le span courant par défaut, ou un en-tête `traceparent` reçu."""
        _exiger(
            isinstance(nom, str) and nom.strip() and isinstance(categorie, str), "span : nom et catégorie en texte"
        )
        _exiger(attributs is None or isinstance(attributs, Mapping), "span : attributs, objet attendu")
        admis = parent is None or isinstance(parent, (SpanActif, ContexteW3C, str))
        _exiger(admis, "span : parent, un span, un contexte ou un en-tête traceparent")
        return SpanActif(self, nom, categorie, attributs, parent, effet_de_bord)

    def _ouvrir(self, span: SpanActif) -> None:
        with self._verrou:
            self._vivants[span.contexte.span_id] = span
            self._ouverts[span.contexte.trace_id] += 1
            self._traces.setdefault(span.contexte.trace_id, [])

    def _clore(self, span: SpanActif) -> None:
        trace_id = span.contexte.trace_id
        with self._verrou:
            del self._vivants[span.contexte.span_id]
            self._ouverts[trace_id] -= 1
            clos = span._figer()
            if span._parent is not None:
                span._parent.tokens_sous += clos.tokens_agreges
                span._parent.picoeuros_sous += clos.picoeuros_agreges
            if self._total >= self.max_spans:
                self._evincer(trace_id)
            if self._total >= self.max_spans:
                self._ecartes[trace_id] += 1
            else:
                self._traces[trace_id].append(clos)
                self._total += 1

    def _evincer(self, sauf: str) -> None:
        """La plus ancienne trace close laisse sa place."""
        for trace_id, spans in self._traces.items():
            if trace_id != sauf and not self._ouverts[trace_id]:
                self._total -= len(spans)
                for table in (self._traces, self._ouverts, self._ecartes):
                    table.pop(trace_id, None)
                return

    def trace(self, trace_id: str | None = None) -> Trace:
        """Une trace close, la dernière commencée par défaut."""
        with self._verrou:
            _exiger(self._traces, "aucune trace")
            trace_id = trace_id or next(reversed(self._traces))
            _exiger(trace_id in self._traces, "trace inconnue, ou évincée")
            _exiger(not self._ouverts[trace_id], "des spans de cette trace sont encore ouverts")
            return Trace(tuple(self._traces[trace_id]), **self.plafonds, ecartes=self._ecartes[trace_id])

    def traces(self) -> list:
        """Les traces closes, de la plus ancienne à la plus récente : la référence des z-scores."""
        with self._verrou:
            return [self.trace(nom) for nom, spans in self._traces.items() if spans and not self._ouverts[nom]]


# ------------------------------------------------------------------------------------------------------------ traces
@dataclass(frozen=True)
class Trace:
    """Les spans clos d'une même trace, par ordre de début. Elle peut être fausse : c'est à la preuve de le dire."""

    spans: tuple
    plafond_tokens: int | None = None
    plafond_picoeuros: int | None = None
    ecartes: int = 0

    def __post_init__(self):
        spans = tuple(self.spans)
        _exiger(
            0 < len(spans) <= MAX_SPANS and all(isinstance(s, Span) for s in spans), f"trace : 1 à {MAX_SPANS} spans"
        )
        plafonds = self.plafond_tokens, self.plafond_picoeuros
        _exiger(all(p is None or type(p) is int and 0 <= p for p in plafonds), "plafond : entier positif attendu")
        _exiger(type(self.ecartes) is int and self.ecartes >= 0, "ecartes : entier positif attendu")
        object.__setattr__(self, "spans", tuple(sorted(spans, key=lambda s: (s.debut_ns, -s.fin_ns))))

    @classmethod
    def lire(cls, brut) -> Trace:
        """Une trace reçue en JSON. Un total absent est calculé ; un total déclaré est gardé, et sera vérifié."""
        admis = {champ.name for champ in fields(cls)}
        _exiger(
            isinstance(brut, Mapping) and set(brut) <= admis, f"trace : objet attendu ({', '.join(sorted(admis))})"
        )
        bruts = brut.get("spans")
        _exiger(isinstance(bruts, (list, tuple)) and 0 < len(bruts) <= MAX_SPANS, "trace : liste de spans attendue")
        trace = cls(**{**brut, "spans": tuple(Span.lire(span) for span in bruts)})
        manquants = {
            champ: {b["span_id"] for b in bruts if champ not in b}
            for champ in ("tokens_agreges", "picoeuros_agreges")
        }
        if not any(manquants.values()):
            return trace
        sommes = trace._sommer()
        completer = [
            {
                champ: total
                for (champ, noms), total in zip(manquants.items(), sommes[s.span_id], strict=True)
                if s.span_id in noms
            }
            for s in trace.spans
        ]
        return replace(trace, spans=tuple(replace(s, **c) for s, c in zip(trace.spans, completer, strict=True)))

    def vers_dict(self) -> dict:
        return {**{c.name: getattr(self, c.name) for c in fields(self)}, "spans": [s.vers_dict() for s in self.spans]}

    @cached_property
    def empreinte(self) -> str:
        return _sha256(_canonique(self.vers_dict()))

    @cached_property
    def trace_id(self) -> str:
        return self.spans[0].trace_id

    @cached_property
    def par_id(self) -> dict:
        return {span.span_id: span for span in reversed(self.spans)}

    @cached_property
    def enfants(self) -> dict:
        lus = defaultdict(list)
        for span in self.spans:
            if span.parent_span_id is not None:
                lus[span.parent_span_id].append(span)
        return dict(lus)

    @cached_property
    def parcours(self) -> tuple:
        """(span, profondeur), parents avant enfants. Les orphelins et les cycles viennent à la fin, à la racine."""
        vus, ordre = set(), []
        departs = [s for s in self.spans if s.parent_span_id is None]
        departs += [s for s in self.spans if s.parent_span_id is not None and s.parent_span_id not in self.par_id]
        for depart in (*departs, *self.spans):
            pile = [(depart, 0)]
            while pile:
                span, profondeur = pile.pop()
                if id(span) not in vus:
                    vus.add(id(span))
                    ordre.append((span, profondeur))
                    pile += [(enfant, profondeur + 1) for enfant in reversed(self.enfants.get(span.span_id, ()))]
        return tuple(ordre)

    def _sommer(self) -> dict:
        """{span: (tokens, picoeuros)} refaits depuis les feuilles, enfants avant parents."""
        sommes = {span.span_id: (span.tokens, span.picoeuros) for span in self.spans}
        for span, _ in reversed(self.parcours):
            if parent := sommes.get(span.parent_span_id):
                sommes[span.parent_span_id] = tuple(a + b for a, b in zip(parent, sommes[span.span_id], strict=True))
        return sommes

    def racine(self) -> Span:
        """La racine d'un arbre bien formé, sinon une erreur : une latence ne se calcule pas sur un cycle."""
        racines = [span for span in self.spans if span.parent_span_id is None]
        atteints = sum(1 for _ in self._descendre(racines[0])) if len(racines) == 1 else 0
        _exiger(
            atteints == len(self.spans) == len(self.par_id),
            "topologie invalide : verifier_integrite_trace_z3 dit quels spans sont en cause",
        )
        return racines[0]

    def _descendre(self, depart: Span) -> Iterable:
        pile, vus = [depart], set()
        while pile:
            span = pile.pop()
            if span.span_id not in vus:
                vus.add(span.span_id)
                yield span
                pile += self.enfants.get(span.span_id, ())

    def propre(self) -> Trace:
        """La trace telle qu'elle a le droit de sortir."""
        return replace(self, spans=tuple(span.propre() for span in self.spans))

    # ------------------------------------------------------------------------------------------------------- exports
    def vers_otlp(self) -> dict:
        """OTLP/JSON : identifiants en hexadécimal, entiers de 64 bits en texte, énumérations en nombres."""
        services = defaultdict(list)
        for span in self.propre().spans:
            services[span.service].append(_span_otlp(span))
        portee = {"name": "src.traceur_decisions_agent", "version": VERSION}
        return {
            "resourceSpans": [
                {
                    "resource": {"attributes": _attributs_otlp({"service.name": service})},
                    "scopeSpans": [{"scope": portee, "spans": spans}],
                }
                for service, spans in services.items()
            ]
        }

    def vers_mermaid(self, style: str = "flowchart") -> str:
        """Schéma causal (`flowchart`) ou chronologique (`gantt`, en microsecondes). Chemin critique en traits
        épais."""
        _exiger(style in ("flowchart", "gantt"), "style : flowchart ou gantt")
        propre, critiques = self.propre(), set()
        with contextlib.suppress(ErreurTraceur):
            critiques = set(analyser_trace(propre).chemin)
        return (_gantt if style == "gantt" else _flowchart)(propre, critiques)

    def vers_smtlib(self) -> str:
        """Le problème posé à Z3, à rejouer par n'importe quel solveur SMT : `sat` (un ordre des spans existe), puis
        `unsat` (aucune faute)."""
        return (
            f"{_traduire(self)[0]}\n(check-sat-assuming (ordre temoin arbre))\n(check-sat-assuming (arbre faute))\n"
        )

    def vers_html(self, preuve: PreuveTrace | None = None, reference: Iterable = ()) -> str:
        """Rapport d'un seul fichier, sans ressource externe. La preuve porte sur la trace d'origine, pas sur sa copie
        nettoyée : un secret reçu reste signalé, sans être montré."""
        preuve = preuve or verifier_integrite_trace_z3(self)
        _exiger(preuve.empreinte == self.empreinte, "cette preuve est celle d'une autre trace")
        return _rapport(self.propre(), preuve, reference)


def assembler(*traces: Trace) -> Trace:
    """Réunit les fragments d'une même trace, tenus par des services différents. Ce qu'un fragment a consommé remonte
    à tous les ancêtres de son parent distant, qui ne pouvaient pas le savoir. Les plafonds sont ceux du fragment
    racine."""
    _exiger(traces and len({t.trace_id for t in traces}) == 1, "assembler : fragments d'une même trace attendus")
    spans = {span.span_id: span for trace in traces for span in trace.spans}
    _exiger(len(spans) == sum(len(trace.spans) for trace in traces), "assembler : un span figure dans deux fragments")
    dus = [
        (s, trace.par_id) for trace in traces for s in trace.spans if s.parent_span_id not in (None, *trace.par_id)
    ]
    for tete, _ in dus:
        tokens, picoeuros = tete.tokens_agreges, tete.picoeuros_agreges
        ancetre, vus = spans.get(tete.parent_span_id), set()
        while ancetre is not None and ancetre.span_id not in vus:
            vus.add(ancetre.span_id)
            spans[ancetre.span_id] = replace(
                ancetre,
                tokens_agreges=ancetre.tokens_agreges + tokens,
                picoeuros_agreges=ancetre.picoeuros_agreges + picoeuros,
            )
            ancetre = spans.get(ancetre.parent_span_id)
    tete = next((t for t in traces if any(s.parent_span_id is None for s in t.spans)), traces[0])
    return replace(tete, spans=tuple(spans.values()), ecartes=sum(t.ecartes for t in traces))


# ----------------------------------------------------------------------------------------------------------- analyse
@dataclass(frozen=True)
class AnalyseTrace:
    """`segments` : (span, début, fin) du chemin critique, bout à bout. `propres_ns` : temps propre de chaque span."""

    latence_ns: int
    chemin: tuple
    segments: tuple
    propres_ns: Mapping
    categories: Mapping
    anomalies: tuple
    non_juges: int

    @property
    def contributions_ns(self) -> dict:
        """Ce que chaque span du chemin critique ajoute à la latence. La somme est la latence totale."""
        parts = defaultdict(int)
        for span_id, debut, fin in self.segments:
            parts[span_id] += fin - debut
        return dict(parts)

    def vers_dict(self) -> dict:
        return {
            "latence_ms": self.latence_ns / 1e6,
            "chemin_critique": [
                {"span_id": nom, "contribution_ms": self.contributions_ns.get(nom, 0) / 1e6} for nom in self.chemin
            ],
            "temps_propre_ms": {nom: propre / 1e6 for nom, propre in self.propres_ns.items()},
            "categories": self.categories,
            "anomalies": list(self.anomalies),
            "spans_non_juges": self.non_juges,
        }


def _temps_propres(trace: Trace) -> dict:
    """Durée moins l'union des enfants : deux enfants en parallèle ne sont pas retirés deux fois."""
    propres = {}
    for span in trace.spans:
        couvert, curseur = 0, span.debut_ns
        for enfant in trace.enfants.get(span.span_id, ()):  # par ordre de début
            debut, fin = max(enfant.debut_ns, curseur), min(enfant.fin_ns, span.fin_ns)
            if fin > debut:
                couvert, curseur = couvert + fin - debut, fin
        propres[span.span_id] = span.duree_ns - couvert
    return propres


def _chemin_critique(trace: Trace, racine: Span) -> tuple:
    """(spans, segments), du début à la fin. Un enfant encore en cours au curseur n'a retenu personne : il est
    sauté."""
    segments, chemin = [], {}
    pile = [[racine, racine.fin_ns, None]]
    while pile:
        cadre = pile[-1]
        span, curseur, enfants = cadre
        if enfants is None:
            chemin.setdefault(span.span_id)
            enfants = cadre[2] = sorted(trace.enfants.get(span.span_id, ()), key=lambda s: (s.fin_ns, s.debut_ns))
        while enfants and enfants[-1].fin_ns > curseur:
            enfants.pop()
        dernier = enfants.pop() if enfants else None
        borne = max(dernier.fin_ns, span.debut_ns) if dernier else span.debut_ns
        if curseur > borne:
            segments.append((span.span_id, borne, curseur))
        if dernier is None:
            pile.pop()
        else:
            cadre[1] = max(min(dernier.debut_ns, borne), span.debut_ns)
            pile.append([dernier, borne, None])
    return tuple(chemin), tuple(reversed(segments))


def detecter_anomalies(
    trace: Trace, reference: Iterable = (), *, seuil: float = SEUIL_Z, minimum: int = MIN_REFERENCE
) -> tuple:
    """(anomalies, spans non jugés). Chaque temps propre est comparé aux autres spans de même nom et même catégorie,
    ici et dans `reference`. Moins de `minimum` points de comparaison : pas d'avis. Seules les lenteurs sont
    signalées. L'écart-type a un plancher (1 % de la moyenne, 1 µs) : sans lui, des mesures toutes égales rendraient
    suspecte la moindre variation."""
    autres = [t for t in reference if t.trace_id != trace.trace_id]
    groupes, propres = defaultdict(lambda: [0, 0, 0]), _temps_propres(trace)
    for source, temps in ((trace, propres), *((t, _temps_propres(t)) for t in autres)):
        for span in source.spans:
            groupe, x = groupes[span.categorie, span.nom], temps[span.span_id]
            groupe[0], groupe[1], groupe[2] = groupe[0] + 1, groupe[1] + x, groupe[2] + x * x
    anomalies, non_juges = [], 0
    for span in trace.spans:
        x = propres[span.span_id]
        nombre, somme, carres = groupes[span.categorie, span.nom]
        nombre, somme, carres = nombre - 1, somme - x, carres - x * x  # le span jugé ne se défend pas lui-même
        if nombre < max(minimum, 2):
            non_juges += 1
            continue
        moyenne = somme / nombre
        ecart = math.sqrt((nombre * carres - somme * somme) / (nombre * (nombre - 1)))
        z = (x - moyenne) / max(ecart, 0.01 * moyenne, 1_000)
        if z >= seuil:
            anomalies.append({
                "span_id": span.span_id, "nom": span.nom, "z": round(z, 2), "temps_propre_ms": x / 1e6,
                "moyenne_ms": moyenne / 1e6, "mesures": nombre,
            })  # fmt: skip
    return tuple(anomalies), non_juges


def analyser_trace(trace: Trace, reference: Iterable = (), *, seuil_z: float = SEUIL_Z) -> AnalyseTrace:
    """Chemin critique, temps propres, dépense par catégorie, anomalies. L'arbre doit être bien formé."""
    racine = trace.racine()
    chemin, segments = _chemin_critique(trace, racine)
    propres = _temps_propres(trace)
    categories = {}
    for span in trace.spans:
        ligne = categories.setdefault(span.categorie, dict.fromkeys(("spans", "tokens", "picoeuros", "propre_ns"), 0))
        for nom, valeur in zip(ligne, (1, span.tokens, span.picoeuros, propres[span.span_id]), strict=True):
            ligne[nom] += valeur
    anomalies, non_juges = detecter_anomalies(trace, reference, seuil=seuil_z)
    return AnalyseTrace(racine.duree_ns, chemin, segments, propres, categories, anomalies, non_juges)


# ------------------------------------------------------------------------------------------------------------ preuve
@dataclass(frozen=True)
class PreuveTrace:
    """`contre_exemples` : {invariant, motif, span_ids, details}. `empreinte` : celle de la trace jugée."""

    theoremes: Mapping
    contre_exemples: tuple
    empreinte: str
    duree_ms: float

    @property
    def valide(self) -> bool:
        return all(verdict == PROUVE for verdict in self.theoremes.values())

    def fautifs(self, motif: str) -> list:
        return [nom for cas in self.contre_exemples if cas["motif"] == motif for nom in cas["span_ids"]]

    def vers_dict(self) -> dict:
        return {**asdict(self), "contre_exemples": list(self.contre_exemples), "valide": self.valide}


def _z(valeur: int) -> str:
    return str(valeur) if valeur >= 0 else f"(- {-valeur})"


def _ordonner(parents: Mapping, nombre: int) -> tuple:
    """(rang de chaque span, cycles). Un enfant a un rang plus grand que son parent, sauf sur un cycle, où tous ont
    0."""
    rangs, cycles = {}, []
    for depart in range(nombre):
        chaine, vus, courant = [], {}, depart
        while courant is not None and courant not in rangs and courant not in vus:
            vus[courant] = len(chaine)
            chaine.append(courant)
            courant = parents.get(courant)
        if courant in vus:
            cycle, chaine = chaine[vus[courant] :], chaine[: vus[courant]]
            rangs.update(dict.fromkeys(cycle, 0))
            premier = cycle.index(min(cycle))
            cycles.append(cycle[premier:] + cycle[:premier])
        rang = rangs.get(courant, -1)
        for membre in reversed(chaine):
            rang += 1
            rangs[membre] = rang
    return rangs, sorted(cycles)


def _traduire(trace: Trace) -> tuple:
    """(texte SMT-LIB, fautes, liens, cycles). Chaque faute possible est un booléen (nom, invariant, motif, rang du
    span), défini par une formule sur les valeurs de la trace ; `faute_i` réunit celles de l'invariant i, `faute`
    toutes.

    Ce qui coûterait cher à chercher est proposé ici et contrôlé par le solveur. Le parent d'un span : son identifiant
    est celui du témoin, ou bien il tombe entre deux identifiants voisins, donc nulle part. L'ordre des spans :
    `temoin` fixe les rangs, `e_i` exige celui d'un enfant plus grand que celui de son parent. Les sommes : `arbre`
    pose à la fois les équations et leur solution, unique puisqu'elles vont des feuilles à la racine. Un témoin faux
    rend le problème insoluble, donc `INDECIS`."""
    spans, noms, lignes, fautes = trace.spans, [], [], []
    origine = min(min(s.debut_ns, s.fin_ns) for s in spans)

    def poser(nom: str, formule, sorte: str = "Int") -> None:
        formule = _z(formule) if type(formule) is int else formule
        noms.append((nom, sorte))
        lignes.append(f"(assert (= {nom} {formule}))")

    def craindre(invariant: str, motif: str, rang: int | None, formule: str) -> None:
        fautes.append((f"f{len(fautes)}", invariant, motif, rang))
        poser(fautes[-1][0], formule, "Bool")

    cles = [int(s.span_id, 16) for s in spans]
    tri = sorted(range(len(spans)), key=cles.__getitem__)
    triees = [cles[rang] for rang in tri]
    enfants, parents = defaultdict(list), {}
    for i, span in enumerate(spans):
        poser(f"ID{i}", cles[i])
        poser(f"TR{i}", int(span.trace_id, 16))
        poser(f"PA{i}", -1 if span.parent_span_id is None else int(span.parent_span_id, 16))
        poser(f"D{i}", span.debut_ns - origine)
        poser(f"F{i}", span.fin_ns - origine)
        for nom in ("tokens_entree", "tokens_sortie", "picoeuros", "tokens_agreges", "picoeuros_agreges"):
            poser(f"{nom}{i}", getattr(span, nom))
        noms.append((f"RG{i}", "Int"))
        if i:
            craindre(ARBRE, "TRACE_MELANGEE", i, f"(not (= TR{i} TR0))")
        craindre(TEMPS, "DUREE_NEGATIVE", i, f"(< F{i} D{i})")
        if span.parent_span_id is not None:
            place = bisect.bisect_left(triees, int(span.parent_span_id, 16))
            temoin = tri[min(place, len(tri) - 1)]
            trou = [f"(< ID{tri[place - 1]} PA{i})"] if place else []
            trou += [f"(< PA{i} ID{temoin})"] if place < len(tri) else []
            lignes.append(f"(assert (or (= PA{i} ID{temoin}) (and true {' '.join(trou)})))")
            craindre(ARBRE, "SPAN_ORPHELIN", i, f"(not (= PA{i} ID{temoin}))")
            if place < len(tri) and triees[place] == int(span.parent_span_id, 16):
                parents[i] = temoin
                enfants[temoin].append(i)
                noms.append((f"e{i}", "Bool"))
                lignes.append(f"(assert (=> e{i} (> RG{i} RG{temoin})))")
                craindre(TEMPS, "DEBUT_AVANT_PARENT", i, f"(< D{i} D{temoin})")
                craindre(TEMPS, "FIN_APRES_PARENT", i, f"(> F{i} F{temoin})")
    for a, b in itertools.pairwise(tri):
        lignes.append(f"(assert (<= ID{a} ID{b}))")
        craindre(ARBRE, "IDENTIFIANT_DOUBLE", b, f"(= ID{a} ID{b})")
    racines = "0"
    for i in range(len(spans)):
        craindre(ARBRE, "RACINES_MULTIPLES", i, f"(and (= PA{i} (- 1)) (>= {racines} 1))")
        poser(f"NR{i}", f"(+ {racines} (ite (= PA{i} (- 1)) 1 0))")
        racines = f"NR{i}"
    craindre(ARBRE, "RACINE_ABSENTE", None, f"(= {racines} 0)")
    noms += [("ordre", "Bool"), ("temoin", "Bool"), ("arbre", "Bool")]
    rangs, cycles = _ordonner(parents, len(spans))
    lignes += [f"(assert (=> temoin (= RG{i} {rangs[i]})))" for i in range(len(spans))]
    lignes.append(f"(assert (=> ordre (and true {' '.join(f'e{i}' for i in parents)})))")

    chronologie = sorted(range(len(spans)), key=lambda i: spans[i].fin_ns)
    comptes = (
        ("T", "(+ tokens_entree{0} tokens_sortie{0})", "tokens_agreges", "TOKENS", trace.plafond_tokens),
        ("P", "(+ picoeuros{0} 0)", "picoeuros_agreges", "COUT", trace.plafond_picoeuros),
    )
    for i in range(len(spans)):
        negatif = " ".join(f"(< {nom}{i} 0)" for nom in ("tokens_entree", "tokens_sortie", "picoeuros"))
        craindre(COMPTES, "CONSOMMATION_NEGATIVE", i, f"(or {negatif})")
    for lettre, feuille, agrege, unite, plafond in comptes:
        cumul, sommes = "0", [span.tokens if unite == "TOKENS" else span.picoeuros for span in spans]
        for i in sorted(parents, key=rangs.__getitem__, reverse=True):
            sommes[parents[i]] += sommes[i]
        for i in range(len(spans)):
            sous = " ".join(f"V{lettre}{enfant}" for enfant in enfants[i])
            noms.append((f"V{lettre}{i}", "Int"))
            lignes.append(f"(assert (=> arbre (= V{lettre}{i} (+ {feuille.format(i)} 0 {sous}))))")
            lignes.append(f"(assert (=> arbre (= V{lettre}{i} {_z(sommes[i])})))")
            craindre(COMPTES, f"AGREGAT_{unite}_FAUX", i, f"(not (= {agrege}{i} V{lettre}{i}))")
        for i in chronologie:
            poser(f"C{lettre}{i}", f"(+ {cumul} {feuille.format(i)})")
            if plafond is not None:
                franchi = f"(and (> C{lettre}{i} {plafond}) (<= {cumul} {plafond}))"
                craindre(COMPTES, f"PLAFOND_{unite}_DEPASSE", i, franchi)
            cumul = f"C{lettre}{i}"
        tetes = " ".join(f"{agrege}{i}" for i, span in enumerate(spans) if span.parent_span_id is None)
        craindre(COMPTES, f"TOTAL_{unite}_INCOMPLET", None, f"(not (= (+ 0 0 {tetes}) {cumul}))")

    for i, span in enumerate(spans):
        poser(f"NA{i}", len(span.residus()))
        poser(f"EC{i}", span.ecartes)
        craindre(AUDIT, "ATTRIBUT_NON_ASSAINI", i, f"(> NA{i} 0)")
        craindre(AUDIT, "SPAN_INCOMPLET", i, f"(> EC{i} 0)")
        if span.effet_de_bord and not (span.statut == BLOQUE_Z3 and span.effet_ns is None):
            poser(f"X{i}", (span.fin_ns if span.effet_ns is None else span.effet_ns) - origine)
            gardes = ["false"]
            for rang, garde in enumerate(span.gardes):
                if garde["verdict"] == PROUVE and _RE_SHA256.fullmatch(garde["empreinte"]):
                    poser(f"G{i}_{rang}", garde["instant_ns"] - origine)
                    gardes.append(f"(and (<= D{i} G{i}_{rang}) (<= G{i}_{rang} X{i}))")
            craindre(AUDIT, "EFFET_SANS_GARDE_FOU", i, f"(not (or false {' '.join(gardes)}))")
    poser("PERDUS", trace.ecartes)
    craindre(AUDIT, "SPANS_ECARTES", None, "(> PERDUS 0)")
    for rang, invariant in enumerate(INVARIANTS):
        poser(f"faute_{rang}", f"(or false {' '.join(nom for nom, inv, _, _ in fautes if inv == invariant)})", "Bool")
    poser("faute", f"(or {' '.join(f'faute_{rang}' for rang in range(len(INVARIANTS)))})", "Bool")
    declarations = [f"(declare-const {nom} {sorte})" for nom, sorte in noms]
    return "\n".join(["(set-logic QF_LIA)", *declarations, *lignes]), fautes, parents, cycles


def _details(trace: Trace, motif: str, rang: int | None, lire: Callable) -> str:
    """Le contre-exemple en chiffres. `lire` donne la valeur d'une constante dans le modèle de Z3."""
    span = trace.spans[rang] if rang is not None else None
    if motif in ("DEBUT_AVANT_PARENT", "FIN_APRES_PARENT"):
        parent = trace.par_id[span.parent_span_id]
        if motif == "FIN_APRES_PARENT":
            return f"fin {span.fin_ns - parent.fin_ns} ns après celle du parent {parent.span_id}"
        return f"début {parent.debut_ns - span.debut_ns} ns avant celui du parent {parent.span_id}"
    if motif.startswith(("AGREGAT", "PLAFOND", "TOTAL")):
        lettre, champ = ("T", "tokens") if "TOKENS" in motif else ("P", "picoeuros")
        if motif.startswith("AGREGAT"):
            return f"{champ} : {getattr(span, f'{champ}_agreges')} déclarés, {lire(f'V{lettre}{rang}')} aux feuilles"
        if motif.startswith("PLAFOND"):
            return f"{champ} : cumul {lire(f'C{lettre}{rang}')}, plafond {getattr(trace, f'plafond_{champ}')}"
        return f"{champ} : le total des racines n'est pas la somme des feuilles"
    return {
        "SPAN_ORPHELIN": lambda: f"parent {span.parent_span_id} absent de la trace",
        "DUREE_NEGATIVE": lambda: f"fin {-span.duree_ns} ns avant le début",
        "ATTRIBUT_NON_ASSAINI": lambda: f"à masquer ou à raccourcir : {', '.join(span.residus())}",
        "SPAN_INCOMPLET": lambda: f"{span.ecartes} attributs ou événements écartés",
        "SPANS_ECARTES": lambda: f"{trace.ecartes} spans écartés",
        "EFFET_SANS_GARDE_FOU": lambda: f"{span.nom} : aucune preuve favorable avant l'effet",
        "RACINE_ABSENTE": lambda: "tous les spans ont un parent",
    }.get(motif, lambda: "")()


def verifier_integrite_trace_z3(trace: Trace, *, delai_ms: int = DELAI_Z3_MS) -> PreuveTrace:
    """Cherche un contre-exemple aux quatre énoncés. Un doute de Z3 (`INDECIS`) n'est pas une preuve. Le fragment d'un
    seul service a son parent ailleurs : le réunir d'abord aux autres (`assembler`), sinon il est orphelin.

    Des faits contradictoires prouveraient tout : la première question vérifie qu'ils sont possibles, et qu'un ordre
    des spans existe. Sur un cycle, une somme n'a pas de sens : les comptes restent `INDECIS`."""
    import z3

    depart = time.perf_counter_ns()
    texte, fautes, parents, cycles = _traduire(trace)
    solveur = z3.Solver(ctx=z3.Context())
    solveur.set("timeout", delai_ms)
    solveur.from_string(texte)

    def demander(*hypotheses: str):
        return solveur.check(*(z3.Bool(nom, solveur.ctx) for nom in hypotheses))

    theoremes, cas = dict.fromkeys(INVARIANTS, INDECIS), []
    if cycles:  # chacun est impossible à ordonner, et tout le reste s'ordonne : la liste est exacte
        boucles = {i for cycle in cycles for i in cycle}
        fonde = demander("temoin", *(f"e{i}" for i in parents if i not in boucles)) == z3.sat
        fonde = fonde and all(demander(*(f"e{i}" for i in cycle)) == z3.unsat for cycle in cycles)
        for cycle in cycles if fonde else ():
            cas.append((ARBRE, "CYCLE", [trace.spans[i].span_id for i in cycle], "chacun descend du suivant"))
    else:
        fonde = demander("ordre", "temoin", "arbre") == z3.sat
        if fonde and demander("arbre", "faute") == z3.unsat:
            theoremes, fonde = dict.fromkeys(INVARIANTS, PROUVE), False
    for rang, invariant in enumerate(INVARIANTS if fonde else ()):
        if invariant == COMPTES and cycles:
            continue
        verdict = demander(*([] if cycles else ["arbre"]), f"faute_{rang}")
        theoremes[invariant] = {1: REFUTE, -1: PROUVE}.get(verdict.r, INDECIS)
        if verdict == z3.sat:
            modele = solveur.model()
            for nom, concerne, motif, i in fautes:
                if concerne == invariant and z3.is_true(modele.eval(z3.Bool(nom, solveur.ctx))):
                    details = _details(trace, motif, i, lambda n, m=modele: m.eval(z3.Int(n, solveur.ctx)))
                    racines = [s.span_id for s in trace.spans if s.parent_span_id is None]
                    vises = [trace.spans[i].span_id] if i is not None else racines * motif.startswith("TOTAL")
                    cas.append((invariant, motif, vises, assainir_texte(details)[0]))
    if cycles and fonde:
        theoremes[ARBRE] = REFUTE
    contre_exemples = tuple(
        dict(zip(("invariant", "motif", "span_ids", "details"), ligne, strict=True)) for ligne in cas
    )
    return PreuveTrace(theoremes, contre_exemples, trace.empreinte, (time.perf_counter_ns() - depart) / 1e6)


# ----------------------------------------------------------------------------------------------------- OTLP, Mermaid
def _valeur_otlp(valeur) -> dict:
    if valeur is None:
        return {}
    if type(valeur) is bool:
        return {"boolValue": valeur}
    if type(valeur) is int:
        return {"intValue": str(valeur)}
    if type(valeur) is float:
        return {"doubleValue": valeur}
    if isinstance(valeur, Mapping):
        return {"kvlistValue": {"values": _attributs_otlp(valeur)}}
    if isinstance(valeur, (list, tuple)):
        return {"arrayValue": {"values": [_valeur_otlp(v) for v in valeur]}}
    return {"stringValue": valeur}


def _attributs_otlp(attributs: Mapping) -> list:
    return [{"key": nom, "value": _valeur_otlp(valeur)} for nom, valeur in attributs.items()]


def _span_otlp(span: Span) -> dict:
    """`usine.*` porte ce qu'OpenTelemetry ne nomme pas ; les tokens suivent les conventions `gen_ai.*`."""
    attributs = {
        **span.attributs,
        "usine.categorie": span.categorie,
        "usine.statut": span.statut,
        "usine.tokens_agreges": span.tokens_agreges,
        "usine.picoeuros": span.picoeuros,
        "usine.picoeuros_agreges": span.picoeuros_agreges,
        "usine.effet_de_bord": span.effet_de_bord,
        "usine.attributs_assainis": span.assainis,
        "gen_ai.usage.input_tokens": span.tokens_entree,
        "gen_ai.usage.output_tokens": span.tokens_sortie,
    }
    faits = [
        *((e["instant_ns"], e["nom"], e["attributs"]) for e in span.evenements),
        *((g["instant_ns"], "garde_fou", {c: g[c] for c in ("nom", "empreinte", "verdict")}) for g in span.gardes),
    ]
    return {
        "traceId": span.trace_id,
        "spanId": span.span_id,
        **({"parentSpanId": span.parent_span_id} if span.parent_span_id else {}),
        "flags": 0x101 | 0x200 * span.distant,  # échantillonné ; parent connu ; parent distant
        "name": span.nom,
        "kind": 2 if span.distant else 1,
        "startTimeUnixNano": str(span.debut_ns),
        "endTimeUnixNano": str(span.fin_ns),
        "attributes": _attributs_otlp(attributs),
        "droppedAttributesCount": span.ecartes,
        "events": [
            {"timeUnixNano": str(instant), "name": nom, "attributes": _attributs_otlp(details)}
            for instant, nom, details in sorted(faits, key=lambda fait: fait[0])
        ],
        "status": {"code": 1}
        if span.statut == OK
        else {"code": 2, "message": f"{span.statut} {span.message}".strip()},
    }


def _ms(duree_ns: float, chiffres: int = 3) -> str:
    return f"{duree_ns / 1e6:.{chiffres}f} ms".replace(".", ",")


def _nombre(valeur: int) -> str:
    return f"{valeur:,}".replace(",", " ")


def _euros(picoeuros: int) -> str:
    return f"{picoeuros / 1e12:.6f} €".replace(".", ",") if picoeuros else "0 €"


def _mermaid(texte: str) -> str:
    """Tout signe que Mermaid pourrait interpréter devient un code de caractère."""
    return re.sub(r"[^\w .,+/()=-]", lambda lu: f"#{ord(lu[0])};", texte)


def _flowchart(trace: Trace, critiques: set) -> str:
    noms = {id(span): f"s{i}" for i, span in enumerate(trace.spans)}
    lignes, classes = ["flowchart TD"], defaultdict(list)
    for span in trace.spans:
        cout = f" · {_nombre(span.tokens)} tokens" if span.tokens else ""
        etat = "" if span.statut == OK else f"<br/>{span.statut}"
        titre = f"{_mermaid(span.categorie)}<br/>{_mermaid(span.nom)}<br/>{_ms(span.duree_ns)}{cout}{etat}"
        lignes.append(f'  {noms[id(span)]}["{titre}"]')
        if span.span_id in critiques:
            classes["critique"].append(noms[id(span)])
        if span.statut != OK:
            classes["echec"].append(noms[id(span)])
    for span in trace.spans:
        parent = trace.par_id.get(span.parent_span_id)
        if parent:
            fleche = "==>" if {span.span_id, parent.span_id} <= critiques else "-->"
            lignes.append(f"  {noms[id(parent)]} {fleche} {noms[id(span)]}")
    lignes += [
        "  classDef critique stroke:#fbb315,stroke-width:3px",
        "  classDef echec stroke:#dc3c3d,stroke-width:3px",
    ]
    return "\n".join([*lignes, *(f"  class {','.join(suite)} {classe}" for classe, suite in classes.items())]) + "\n"


def _gantt(trace: Trace, critiques: set) -> str:
    """Mermaid compte en millisecondes : une microseconde y est écrite comme une milliseconde, et l'axe le dit. Le
    numéro devant chaque nom empêche un span nommé « click ... » d'être lu comme une instruction."""

    def sobre(texte: str) -> str:
        return " ".join(re.sub(r"[^\w .()/-]", " ", texte).split()) or "span"

    origine = min(span.debut_ns for span in trace.spans)
    lignes = ["gantt", f"  title Trace {trace.trace_id}", "  dateFormat x", "  axisFormat %Q µs"]
    section = None
    for i, span in enumerate(trace.spans):
        if section != span.categorie:
            section = span.categorie
            lignes.append(f"  section {sobre(section)}")
        debut = (span.debut_ns - origine) // 1_000
        fin = max(debut + 1, (span.fin_ns - origine) // 1_000)
        lignes.append(
            f"  {i + 1} {sobre(span.nom)} :{'crit, ' if span.span_id in critiques else ''}s{i}, {debut}, {fin}"
        )
    return "\n".join(lignes) + "\n"


# ------------------------------------------------------------------------------------------------------ rapport HTML
_TEINTES = ("#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef")
_STYLE = """
:root{color-scheme:dark;--fond:#060b14;--carte:#0b1220;--trait:#1d2a40;--encre:#e8eef7;--douce:#9aa9bf;
--lueur:#5ad1ff;--critique:#fbb315;--bon:#53c556;--mauvais:#ff7b7c}
*{box-sizing:border-box}
body{margin:0;padding:28px 20px 60px;background:var(--fond);color:var(--encre);
font:14px/1.5 system-ui,"Segoe UI",sans-serif;
background-image:linear-gradient(#5ad1ff09 1px,transparent 1px),linear-gradient(90deg,#5ad1ff09 1px,transparent 1px);
background-size:32px 32px}
main{max-width:1180px;margin:auto;display:grid;gap:16px}
h1{font-size:22px;margin:0;font-weight:600}h2{font-size:13px;margin:0 0 12px;color:var(--lueur);font-weight:600}
code{font:12px ui-monospace,Consolas,monospace;color:var(--douce);overflow-wrap:anywhere}
header{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between}
section,.tuile{background:var(--carte);border:1px solid var(--trait);border-radius:10px;padding:16px 18px;min-width:0}
section{border-top-color:#5ad1ff66}
.badge{border:1px solid;border-radius:8px;padding:8px 14px;font-weight:600}
.oui{color:var(--bon)}.non{color:var(--mauvais)}
.tuiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.tuile b{display:block;font-size:22px;font-weight:600;white-space:nowrap}
.tuile span,.note{color:var(--douce);font-size:12px}
.tuile span{display:block}meter{width:100%;height:8px}
.legende{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:12px;color:var(--douce);margin-bottom:10px}
.legende svg{display:inline-block;width:10px;margin-right:6px;vertical-align:-1px}
.legende .fil{display:inline-block;height:3px;width:18px;margin-right:6px;vertical-align:middle;
background:var(--critique)}
svg{display:block;width:100%}svg text{fill:var(--douce);font-size:11px}
.s text{fill:#fff;font-size:12px;pointer-events:none}.s .sombre{fill:#0b0b0b}.s{cursor:pointer;outline:none}
.s .barre{stroke:var(--carte);stroke-width:2}.s:hover .barre{filter:brightness(1.18)}
.s:focus-visible .barre,.s[aria-pressed=true] .barre{stroke:var(--encre)}
.s .court text{visibility:hidden}.fil{fill:var(--critique)}.grille{stroke:var(--trait)}
.outils{display:flex;gap:8px;margin:10px 0 0}
button{font:inherit;color:var(--encre);background:#14203a;border:1px solid var(--trait);border-radius:6px;
padding:4px 12px;cursor:pointer}
button:hover{border-color:var(--lueur)}button:focus-visible{outline:2px solid var(--lueur)}
td button{background:none;border:0;padding:0;text-align:left;
text-decoration:underline;text-decoration-color:var(--trait)}
.defile{overflow-x:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th{color:var(--douce);font-weight:500;font-size:12px;text-align:left}
th,td{padding:6px 12px 6px 0;border-bottom:1px solid var(--trait);vertical-align:top}
.n{text-align:right;white-space:nowrap}
dl{display:grid;grid-template-columns:minmax(110px,max-content) 1fr;gap:4px 18px;margin:0}dt{color:var(--douce)}
dd{margin:0;overflow-wrap:anywhere}
#bulle{position:fixed;pointer-events:none;max-width:320px;background:#0f1a2e;border:1px solid var(--lueur);
border-radius:6px;padding:6px 10px;font-size:12px;white-space:pre-line;z-index:9}[hidden]{display:none!important}
"""
_SCRIPT = """
(() => {
  const svg = document.getElementById("flamme"), total = Number(svg.dataset.total);
  const spans = [...svg.querySelectorAll(".s")], reperes = [...svg.querySelectorAll(".t")];
  const bulle = document.getElementById("bulle"), entier = document.getElementById("entier");
  const zoom = document.getElementById("zoom");
  let choisi = null;
  let vue = [0, 1];
  const cadrer = (a, b) => {
    vue = [a, b];
    const large = Math.max(b - a, 1e-7);
    for (const s of spans) {
      const boite = s.firstElementChild, d = Number(s.dataset.d), f = Number(s.dataset.f);
      const g = Math.max(d, a), h = Math.min(f, b);  // la part visible seulement : le nom reste à l'écran
      const part = Math.max(100 * (h - g) / large, 0.2);
      s.toggleAttribute("hidden", h < g || (h === g && f > d));
      boite.setAttribute("x", 100 * (g - a) / large + "%");
      boite.setAttribute("width", part + "%");
      const texte = boite.querySelector("text").getComputedTextLength();
      boite.classList.toggle("court", texte + 16 > svg.clientWidth * part / 100);
    }
    reperes.forEach((t, i) => {
      const ms = (a + large * i / (reperes.length - 1)) * total;
      t.textContent = ms.toFixed(3).replace(".", ",") + " ms";
    });
    entier.hidden = a === 0 && b === 1;
  };
  const choisir = (i) => {
    choisi = i;
    spans.forEach((s) => s.setAttribute("aria-pressed", s.dataset.i === i));
    document.querySelectorAll(".detail").forEach((d) => { d.hidden = d.id !== "d" + i; });
    zoom.disabled = false;
  };
  const viser = (i) => {
    const s = spans.find((x) => x.dataset.i === i);
    if (s) cadrer(Number(s.dataset.d), Number(s.dataset.f));
  };
  for (const s of spans) {
    s.addEventListener("click", () => choisir(s.dataset.i));
    s.addEventListener("dblclick", () => viser(s.dataset.i));
    s.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choisir(s.dataset.i); }
    });
    s.addEventListener("mousemove", (e) => {
      bulle.textContent = s.getAttribute("aria-label").replaceAll(" ; ", "\\n");
      bulle.hidden = false;
      bulle.style.left = Math.min(e.clientX + 14, innerWidth - bulle.offsetWidth - 8) + "px";
      bulle.style.top = Math.min(e.clientY + 14, innerHeight - bulle.offsetHeight - 8) + "px";
    });
    s.addEventListener("mouseleave", () => { bulle.hidden = true; });
  }
  document.querySelectorAll("td button").forEach((b) => b.addEventListener("click", () => choisir(b.dataset.i)));
  zoom.addEventListener("click", () => viser(choisi));
  entier.addEventListener("click", () => cadrer(0, 1));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") cadrer(0, 1); });
  addEventListener("resize", () => cadrer(...vue));
  cadrer(0, 1);
  choisir("0");
})();
"""


def _lignes_flamme(trace: Trace) -> list:
    """(span, ligne) : sous son parent, à la première ligne libre. Deux spans qui se chevauchent n'ont jamais la
    même."""
    occupees, places, lignes = defaultdict(list), {}, []
    for span, _ in trace.parcours:
        ligne = places.get(span.parent_span_id, -1) + 1
        fin = max(span.fin_ns, span.debut_ns + 1)
        while any(span.debut_ns < f and d < fin for d, f in occupees[ligne]):
            ligne += 1
        occupees[ligne].append((span.debut_ns, fin))
        places.setdefault(span.span_id, ligne)
        lignes.append((span, ligne))
    return lignes


def _rapport(trace: Trace, preuve: PreuveTrace, reference: Iterable) -> str:
    e = html.escape
    try:
        analyse = analyser_trace(trace, reference)
    except ErreurTraceur:
        analyse = None  # arbre faux : le rapport montre les spans et les fautes, sans latence critique
    critiques = analyse.contributions_ns if analyse else {}
    propres = _temps_propres(trace)
    origine, fin = min(s.debut_ns for s in trace.spans), max(s.fin_ns for s in trace.spans)
    etendue = max(fin - origine, 1)
    rangs = {id(span): i for i, span in enumerate(trace.spans)}
    inconnues = [c for c in dict.fromkeys(s.categorie for s in trace.spans) if c not in CATEGORIES]
    libres = [i for i, c in enumerate(CATEGORIES) if all(s.categorie != c for s in trace.spans)]
    teintes = dict(zip(CATEGORIES, _TEINTES, strict=True)) | {
        c: _TEINTES[i] for c, i in zip(sorted(inconnues), libres, strict=False)
    }
    marques = {OK: "", ERREUR: "✕ ", BLOQUE_Z3: "⛔ "}

    def barre(span: Span, ligne: int) -> str:
        debut, bout = ((borne - origine) / etendue for borne in (span.debut_ns, max(span.fin_ns, span.debut_ns)))
        large = max(100 * (bout - debut), 0.2)
        teinte = teintes.get(span.categorie, "#64748b")
        resume = " ; ".join((
            f"{marques[span.statut]}{span.nom}", span.categorie, f"durée {_ms(span.duree_ns)}",
            f"temps propre {_ms(propres[span.span_id])}",
            *([f"chemin critique {_ms(critiques[span.span_id])}"] if span.span_id in critiques else []),
        ))  # fmt: skip
        encre = ' class="sombre"' if teinte == "#d28e05" else ""
        fil = '<rect class="fil" y="25" width="100%" height="3"/>' if span.span_id in critiques else ""
        return (
            f'<g class="s" tabindex="0" role="button" data-i="{rangs[id(span)]}" data-d="{debut:.9f}" '
            f'data-f="{bout:.9f}" aria-label="{e(resume)}"><svg class="{"court" if large < len(span.nom) else ""}" '
            f'x="{100 * debut:.4f}%" y="{24 + 30 * ligne}" width="{large:.4f}%" height="28" overflow="hidden">'
            f'<rect class="barre" width="100%" height="24" rx="4" fill="{teinte}"/>{fil}'
            f'<text x="9" y="16"{encre}>{e(marques[span.statut] + span.nom)}</text></svg></g>'
        )

    flamme = _lignes_flamme(trace)
    hauteur = 30 + 30 * (1 + max(ligne for _, ligne in flamme))
    reperes = "".join(
        f'<line class="grille" x1="{25 * i}%" x2="{25 * i}%" y1="18" y2="{hauteur}"/>'
        f'<text class="t" x="{25 * i}%" y="12" '
        f'text-anchor="{("start", "middle", "middle", "middle", "end")[i]}">{_ms(etendue * i / 4)}</text>'
        for i in range(5)
    )
    presentes = dict.fromkeys(span.categorie for span in trace.spans)
    legende = "".join(
        f'<span><svg width="10" height="10" display="inline"><rect width="10" height="10" rx="3" '
        f'fill="{teintes.get(c, "#64748b")}"/></svg> {e(c)}</span>'
        for c in presentes
    )

    def tuile(titre: str, valeur: str, note: str = "", part: float | None = None) -> str:
        jauge = f'<meter min="0" max="1" high="0.85" optimum="0" value="{min(part, 1):.4f}"></meter>' if part else ""
        return f'<div class="tuile"><span>{e(titre)}</span><b>{e(valeur)}</b>{jauge}<span>{e(note)}</span></div>'

    def budget(depense: int, plafond: int | None, ecrire: Callable) -> tuple:
        if plafond is None:
            return "sans plafond déclaré", None
        etat = ", dépassé" if depense > plafond else ""
        return f"plafond {ecrire(plafond)}{etat}", depense / plafond if plafond else float(depense > 0)

    tokens, picoeuros = sum(s.tokens for s in trace.spans), sum(s.picoeuros for s in trace.spans)
    effets = [s for s in trace.spans if s.effet_de_bord]
    tuiles = "".join((
        tuile("Latence de bout en bout", _ms(analyse.latence_ns if analyse else etendue),
              f"{len(critiques)} spans sur le chemin critique"),
        tuile("Spans", _nombre(len(trace.spans)), f"{sum(s.statut != OK for s in trace.spans)} en échec ou bloqués"),
        tuile("Tokens", _nombre(tokens), *budget(tokens, trace.plafond_tokens, _nombre)),
        tuile("Coût", _euros(picoeuros), *budget(picoeuros, trace.plafond_picoeuros, _euros)),
        tuile("Valeurs masquées", _nombre(sum(s.assainis for s in trace.spans)), "secrets et données personnelles"),
        tuile("Effets de bord", _nombre(len(effets)), f"{sum(bool(s.gardes) for s in effets)} avec garde-fou"),
    ))  # fmt: skip
    signes = {PROUVE: '<span class="oui">✓ prouvé</span>', REFUTE: '<span class="non">✕ réfuté</span>'}
    enonces = {
        ARBRE: "Racine unique, aucun orphelin, aucun cycle",
        TEMPS: "Chaque enfant commence et finit dans son parent",
        COMPTES: "Tokens et coûts égaux à la somme des feuilles, sous le plafond",
        AUDIT: "Aucun secret restant, une preuve avant tout effet de bord",
    }
    theoremes = "".join(
        f"<tr><td>{enonces[nom]}</td><td>{signes.get(verdict, '? indécis')}</td></tr>"
        for nom, verdict in preuve.theoremes.items()
    )
    fautes = "".join(
        f'<tr><td class="non">{e(c["motif"])}</td><td><code>{e(", ".join(c["span_ids"])) or "—"}</code></td>'
        f"<td>{e(c['details'])}</td></tr>"
        for c in preuve.contre_exemples[:200]
    )
    fautes = fautes and (
        '<h2>Contre-exemples</h2><div class="defile"><table>'
        "<tr><th>Motif</th><th>Spans en cause</th><th>Détail</th></tr>"
        f"{fautes}</table></div>"
    )
    suspects = {a["span_id"]: f" (z = {a['z']})" for a in analyse.anomalies} if analyse else {}
    tableau = "".join(
        f'<tr><td>{"&nbsp;" * 3 * min(niveau, 12)}<button data-i="{rangs[id(s)]}">{e(s.nom)}</button></td>'
        f"<td>{e(s.categorie)}</td>"
        f'<td>{marques[s.statut]}{s.statut}</td><td class="n">{_ms(s.duree_ns)}</td>'
        f'<td class="n">{_ms(propres[s.span_id])}{suspects.get(s.span_id, "")}</td>'
        f'<td class="n">{_ms(critiques[s.span_id]) if s.span_id in critiques else "—"}</td>'
        f'<td class="n">{_nombre(s.tokens)}</td><td class="n">{_euros(s.picoeuros)}</td></tr>'
        for s, niveau in trace.parcours
    )

    def fiche(span: Span) -> str:
        lignes = [
            ("Identifiant", span.span_id),
            ("Parent", span.parent_span_id or "aucun"),
            ("Service", span.service),
        ]
        lignes += [("Message", span.message)] if span.message else []
        lignes += [(nom, v if type(v) is str else _canonique(v)) for nom, v in span.attributs.items()]
        lignes += [
            (
                f"+ {_ms(ev['instant_ns'] - span.debut_ns)}",
                f"{ev['nom']} {_canonique(ev['attributs'])}".removesuffix(" {}"),
            )
            for ev in span.evenements
        ]
        lignes += [(f"Garde-fou {g['verdict']}", f"{g['nom']}, SHA-256 {g['empreinte']}") for g in span.gardes]
        corps = "".join(f"<dt>{e(nom)}</dt><dd>{e(valeur)}</dd>" for nom, valeur in lignes)
        i = rangs[id(span)]
        return f'<div class="detail" id="d{i}"{" hidden" if i else ""}><h2>{e(span.nom)}</h2><dl>{corps}</dl></div>'

    empreintes = [
        f"'sha256-{base64.b64encode(hashlib.sha256(t.encode()).digest()).decode()}'" for t in (_SCRIPT, _STYLE)
    ]
    instant = datetime.fromtimestamp(origine / 1e9, UTC).strftime("%Y-%m-%d %H:%M:%S UTC") if 0 <= origine else "?"
    badge = "✓ Trace prouvée par Z3 : 4 invariants sur 4" if preuve.valide else "✕ Trace non certifiée"
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src {empreintes[0]}; \
style-src {empreintes[1]}; base-uri 'none'; form-action 'none'">
<title>Trace {trace.trace_id}</title><style>{_STYLE}</style></head><body><main>
<header><div><h1>{e(trace.parcours[0][0].nom)}</h1><code>{trace.trace_id}</code>
<span class="note">{instant}</span></div>
<div class="badge {"oui" if preuve.valide else "non"}">{badge}</div></header>
<div class="tuiles">{tuiles}</div>
<section><h2>Déroulé et chemin critique</h2>
<div class="legende">{legende}<span><i class="fil"></i>chemin critique</span></div>
<svg id="flamme" height="{hauteur}" data-total="{etendue / 1e6}" role="group"
aria-label="Spans dans le temps">{reperes}
{"".join(barre(span, ligne) for span, ligne in flamme)}</svg>
<div class="outils"><button id="zoom">Zoomer sur le span choisi</button>
<button id="entier" hidden>Vue entière</button></div>
</section>
<section aria-live="polite">{"".join(map(fiche, trace.spans))}</section>
<section><h2>Preuve</h2><table>{theoremes}</table>
<p class="note">Vérifiée en {_ms(preuve.duree_ms * 1e6, 1)}. Trace SHA-256 : <code>{preuve.empreinte}</code></p>
{fautes}</section>
<section><h2>Tous les spans</h2><div class="defile"><table><tr><th>Span</th><th>Catégorie</th><th>Statut</th>
<th class="n">Durée</th><th class="n">Temps propre</th><th class="n">Chemin critique</th><th class="n">Tokens</th>
<th class="n">Coût</th></tr>{tableau}</table></div></section>
</main><div id="bulle" hidden></div><script>{_SCRIPT}</script></body></html>
"""


def ecrire_rapport(texte: str, chemin) -> Path:
    """Écrit à côté puis remplace : un lecteur ne voit jamais un rapport à moitié écrit."""
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    provisoire = chemin.with_name(f"{chemin.name}.{secrets.token_hex(4)}.tmp")
    try:
        provisoire.write_text(texte, encoding="utf-8", newline="\n")
        os.replace(provisoire, chemin)
    finally:
        provisoire.unlink(missing_ok=True)
    return chemin


# --------------------------------------------------------------------------------------------------------- outil MCP
def tracer_decisions_agent(mode: str = "analyser", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne. Seul l'export `html` écrit, dans `USINE_TRACES_DOSSIER`."""
    from src import graphe_agent_reflexif as ga

    _exiger(mode in MODES, f"mode inconnu : {', '.join(MODES)} attendu")
    trace_admise = ("spans", "plafond_tokens", "plafond_picoeuros", "ecartes")
    admis = {
        "propager": ("traceparent",),
        "verifier": trace_admise,
        "analyser": (*trace_admise, "reference"),
        "exporter": (*trace_admise, "format"),
    }[mode]
    contenu = ga._objet(json.loads(ga._charge(contenu_json or {}, "contenu_json")), admis, "contenu_json")
    if mode == "propager":
        recu = ContexteW3C.lire(contenu["traceparent"]) if contenu.get("traceparent") else None
        neuf = ContexteW3C.neuf(recu)
        parent = recu.span_id if recu else None
        return _canonique({**asdict(neuf), "parent_span_id": parent, "traceparent": neuf.traceparent})
    trace = Trace.lire({nom: contenu[nom] for nom in trace_admise if nom in contenu})
    if mode == "exporter":
        forme = contenu.get("format", "mermaid")
        _exiger(forme in FORMATS, f"format parmi {', '.join(FORMATS)}")
        if forme == "html":
            dossier = Path(os.environ.get(VARIABLE_DOSSIER) or Path.home() / ".usine-gnj" / "traces")
            preuve = verifier_integrite_trace_z3(trace)
            texte = trace.vers_html(preuve)
            chemin = ecrire_rapport(texte, dossier / f"{trace.trace_id}.html")
            return _canonique({"chemin": str(chemin), "sha256": _sha256(texte), "valide": preuve.valide})
        exporter = {"otlp": trace.vers_otlp, "mermaid": trace.vers_mermaid, "smtlib": trace.vers_smtlib}
        rendu = exporter[forme]() if forme in exporter else trace.vers_mermaid("gantt")
        return _canonique({"format": forme, "contenu": rendu})
    preuve = verifier_integrite_trace_z3(trace).vers_dict()
    if mode == "verifier":
        return _canonique(preuve)
    reference = contenu.get("reference", [])
    _exiger(type(reference) is list and len(reference) <= 100, "reference : liste de 100 traces au plus")
    analyse = analyser_trace(trace.propre(), [Trace.lire(t).propre() for t in reference]).vers_dict()
    return _canonique({"valide": preuve["valide"], "theoremes": preuve["theoremes"], **analyse})


# ----------------------------------------------------------------------------------------------------- démonstration
def mesurer_surcout(iterations: int = 2_000) -> dict:
    """Coût d'un span complet, en millisecondes : ouverture, quatre attributs, un événement, une consommation,
    clôture."""
    traceur, durees = TraceurDecisions("banc"), []
    with traceur.span("banc", "MISSION"):
        for i in range(iterations + 20):
            attributs = {
                "modele": "qwen2.5-coder-7b",
                "tour": i,
                "score": 0.93,
                "motif": "contrainte de budget tenue",
            }
            depart = time.perf_counter_ns()
            with traceur.span("etape", "ROUTEUR", attributs) as span:
                span.evenement("choix", {"route": "locale"})
                span.consommer(tokens_entree=120, tokens_sortie=30)
            durees.append((time.perf_counter_ns() - depart) / 1e6)
    durees = sorted(durees[20:])
    p95 = durees[math.ceil(0.95 * len(durees)) - 1]
    return {"spans": len(durees), "p50_ms": round(statistics.median(durees), 4), "p95_ms": round(p95, 4)}


def _mission_demo(temporaire: Path) -> Trace:
    """Une mission, deux services. Le tribunal, le bac à sable et Z3 sont ceux du dépôt ; les deux appels de modèle
    sont simulés par une attente et des tokens déclarés."""
    from src import bac_sable_outils_agent as bs
    from src import tribunal_agents_deliberatifs as td

    perimetre = temporaire / "perimetre"
    perimetre.mkdir()
    plan, _ = bs._exemple(perimetre)
    cle = secrets.token_bytes(32)
    bac = bs.BacSableOutils(perimetre, cle, bs.Politique(budget_centimes=10), dossier=temporaire / "transactions")
    dossier = td._demonstration()["corrigee"][0]
    agent = TraceurDecisions("agent", plafond_tokens=5_000, plafond_picoeuros=30_000_000_000)
    surete = TraceurDecisions("surete", blocages=(bs.Refus,))

    def service_surete(traceparent: str) -> None:
        with surete.span("Débattre de la décision", "TRIBUNAL", parent=traceparent) as debat:
            deliberation = td.TribunalDeliberatif(cle).deliberer(dossier)
            debat.attribuer(tours=len(deliberation.tours), statut=deliberation.statut)
            with surete.span("Appliquer le plan", "BAC_A_SABLE", effet_de_bord=True) as action:
                with surete.span("Prouver l'impact", "PREUVE_Z3") as preuve:
                    simulation = bac.simuler(plan)
                    preuve.attribuer(statut=simulation.statut, theoremes=len(simulation.preuve.theoremes))
                action.garde_fou("impact certifié", simulation.certificat)
                action.effet("application", {"operations": len(simulation.operations)})
                recu = bac.appliquer(plan, simulation.certificat)
                action.consommer(picoeuros=20_000_000_000)
                action.evenement("annulation", {"statut": bac.annuler(recu["transaction"]).get("statut", "")})

    demandeur, cle_api = {"demandeur": "camille.martin@" + "exemple.fr"}, {"api_key": "sk-" + "demo0123456789abcdef"}
    with (
        agent.span("Relever le seuil d'alerte", "MISSION", demandeur),
        agent.span("Planifier", "PLANIFICATEUR", {"modele": "simulé", **cle_api}) as planificateur,
    ):
        time.sleep(0.012)
        planificateur.consommer(tokens_entree=1_850, tokens_sortie=420, picoeuros=4_600_000_000)
        with agent.span("Choisir la route", "ROUTEUR") as routeur:
            time.sleep(0.003)
            routeur.consommer(tokens_entree=310, tokens_sortie=25, picoeuros=590_000_000)
            routeur.evenement("appel", {"en_tete": "Authorization: Bearer " + "abcdef0123456789abcdef"})
            fil = threading.Thread(target=service_surete, args=(routeur.traceparent,))
            fil.start()
            fil.join()
    return assembler(agent.trace(), surete.trace())


def _sabotages(trace: Trace) -> dict:
    """{nom: (trace faussée, motif attendu, spans attendus)}."""
    s = trace.spans

    def fausser(rang: int, **champs) -> Trace:
        return replace(trace, spans=tuple(replace(x, **champs) if x is s[rang] else x for x in s))

    ids = [x.span_id for x in s]
    return {
        "cycle injecté": (fausser(2, parent_span_id=ids[4]), "CYCLE", [ids[2], ids[4], ids[3]]),
        "span orphelin": (fausser(3, parent_span_id="f" * 16), "SPAN_ORPHELIN", [ids[3]]),
        "enfant qui déborde": (fausser(4, fin_ns=s[3].fin_ns + 1), "FIN_APRES_PARENT", [ids[4]]),
        "tokens escamotés": (fausser(1, tokens_agreges=s[1].tokens_agreges - 1), "AGREGAT_TOKENS_FAUX", [ids[1]]),
        "plafond dépassé": (replace(trace, plafond_tokens=2_604), "PLAFOND_TOKENS_DEPASSE", [ids[1]]),
        "secret réintroduit": (
            fausser(2, attributs={"note": "mdp" + "=Azerty-2026!"}),
            "ATTRIBUT_NON_ASSAINI",
            [ids[2]],
        ),
        "garde-fou retiré": (fausser(4, gardes=()), "EFFET_SANS_GARDE_FOU", [ids[4]]),
    }


def executer_demonstration(iterations: int = 2_000) -> dict:
    """Une mission réelle de six spans imbriqués, sa preuve, ses exports, sept sabotages, et le coût d'un span."""
    _exiger(type(iterations) is int and 0 < iterations <= MAX_SPANS - 100, "iterations : de 1 à 9 900")
    with tempfile.TemporaryDirectory(prefix="traceur-") as temporaire:
        trace = _mission_demo(Path(temporaire))
    verifier_integrite_trace_z3(trace)  # charge Z3 : ne compte pas
    preuve, analyse = verifier_integrite_trace_z3(trace), analyser_trace(trace)
    sabotages = {}
    for nom, (faussee, motif, attendus) in _sabotages(trace).items():
        rendu = verifier_integrite_trace_z3(faussee)
        sabotages[nom] = {
            "motif": motif,
            "span_ids": rendu.fautifs(motif),
            "detecte": not rendu.valide and rendu.fautifs(motif) == attendus,
        }
    exports = {
        "otlp": json.dumps(trace.vers_otlp(), ensure_ascii=False),
        "mermaid": trace.vers_mermaid(),
        "gantt": trace.vers_mermaid("gantt"),
        "smtlib": trace.vers_smtlib(),
        "html": trace.vers_html(preuve),
    }
    fuites = [
        nom for nom, t in exports.items() for s in ("demo0123456789", "abcdef0123456789", "camille.martin") if s in t
    ]
    surcout = mesurer_surcout(iterations)
    return {
        "trace": trace,
        "preuve": preuve,
        "analyse": analyse,
        "sabotages": sabotages,
        "exports": exports,
        "surcout": surcout,
        "conforme": preuve.valide
        and len(trace.spans) == 6
        and sum(analyse.contributions_ns.values()) == analyse.latence_ns
        and all(s["detecte"] for s in sabotages.values())
        and not fuites
        and surcout["p50_ms"] < BUDGET_SPAN_MS,
    }


def _tableau(demo: dict) -> str:
    trace, preuve, analyse = demo["trace"], demo["preuve"], demo["analyse"]
    lignes = [f"Trace {trace.trace_id}", ""]
    lignes.append(f"{'Span':<40}{'Statut':<8}{'Durée':>12}{'Propre':>12}{'Critique':>12}{'Tokens':>8}{'Coût':>14}")
    for span, niveau in trace.parcours:
        lignes.append(
            f"{'  ' * niveau + span.nom:<40}{span.statut:<8}{_ms(span.duree_ns):>12}"
            f"{_ms(analyse.propres_ns[span.span_id]):>12}{_ms(analyse.contributions_ns.get(span.span_id, 0)):>12}"
            f"{_nombre(span.tokens):>8}{_euros(span.picoeuros):>14}"
        )
    masquees = sum(span.assainis for span in trace.spans)
    lignes += [
        "",
        f"Latence {_ms(analyse.latence_ns)}, {masquees} valeurs masquées, preuve Z3 en {preuve.duree_ms:.1f} ms",
    ]
    lignes += [f"  {nom:<24}{verdict}" for nom, verdict in preuve.theoremes.items()]
    lignes += ["", "Sabotages"]
    lignes += [
        f"  {nom:<24}{cas['motif']:<26}{'spans exacts' if cas['detecte'] else 'MANQUÉ'}"
        for nom, cas in demo["sabotages"].items()
    ]
    tailles = ", ".join(f"{nom} {_nombre(len(texte.encode()))} o" for nom, texte in demo["exports"].items())
    s = demo["surcout"]
    lignes += ["", f"Exports : {tailles}"]
    lignes += [
        f"Coût d'un span : P50 {s['p50_ms']} ms, P95 {s['p95_ms']} ms, {s['spans']} mesures, budget {BUDGET_SPAN_MS}"
    ]
    return "\n".join([*lignes, "", demo["exports"]["mermaid"], f"Conforme : {'oui' if demo['conforme'] else 'NON'}"])


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Traceur causal de décisions d'agents, OpenTelemetry et Z3 (v1.71)."
    )
    analyseur.add_argument(
        "--demo", action="store_true", required=True, help="mission réelle, preuve, sabotages, coût"
    )
    analyseur.add_argument("--iterations", type=int, default=2_000, help="spans du banc")
    analyseur.add_argument("--rapport", type=Path, help="écrit aussi le rapport HTML à ce chemin")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        demo = executer_demonstration(options.iterations)
        if options.rapport:
            ecrire_rapport(demo["exports"]["html"], options.rapport)
    except (ErreurTraceur, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(_tableau(demo))
    return 0 if demo["conforme"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
