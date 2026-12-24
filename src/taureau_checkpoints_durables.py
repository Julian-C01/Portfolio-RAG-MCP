"""Taureau crétois (v1.57, étape 68) — Travail VII des 12 Travaux d'Hercule : points de reprise durables et signés
pour une exécution longue, avec preuve qu'une reprise ne saute aucune étape et ne rejoue aucun effet.

Une ingestion de deux heures coupée à la quatre-vingtième minute repart de zéro, ou repart d'un état à moitié écrit ;
pire, elle renvoie un courrier déjà parti. Ce module inscrit chaque étape finie sur le disque, vérifie ce qu'il relit,
et reprend à l'étape suivante. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et
`z3-solver`.

Ce qui est sur le disque
------------------------
Un dossier par exécution (`$USINE_TAUREAU_CHEMIN`, sinon `checkpoints_taureau/`). Chaque fait y est en deux
exemplaires :
- `jalon-000042.json` : l'état complet après l'étape 42, écrit à côté puis mis en place d'un geste (`os.replace`).
- `journal.jsonl` : une ligne par étape finie, avec ce qu'elle a apporté à l'état ; synchronisée (`fsync`) à chaque
  étape, elle fait foi après une coupure de courant.
- `departs.jsonl` : le départ de chaque étape à effet unique, inscrit ici et dans le journal avant l'effet.
Chaque pièce porte l'empreinte de la précédente (`hash_precedent`), la sienne (`hash_courant`, SHA-256) et une
signature HMAC-SHA-256 dont la clé est hors du dossier. L'empreinte révèle un accident, la signature un faux.

Trois sortes d'étapes, à déclarer (le module ne devine pas)
-----------------------------------------------------------
- `AUCUN` : calcul pur. Interrompue avant son jalon, elle est refaite.
- `IDEMPOTENT` : l'effet accepte une clé (`contexte.cle_idempotence`, la même à chaque essai) ; la refaire ne double
  rien.
- `UNIQUE` : ne doit jamais avoir lieu deux fois. Interrompue entre son départ et son jalon, elle est incertaine : la
  reprise s'arrête et demande un constat (`constater`), elle ne la relance pas.

Reprise
-------
1. Tout est relu et contrôlé. Une pièce abîmée, falsifiée, déplacée ou périmée est écartée en quarantaine.
2. L'état repart du dernier jalon sain, complété par les apports du journal. Une étape acquise n'est pas refaite tant
   qu'un des deux exemplaires est sain. Si les deux sont perdus, un calcul pur est refait ; un effet unique bloque.
3. Z3 cherche une faute dans la reprise proposée : indice qui recule, maillon rompu, étape sautée, effet unique
   rejoué, état qui n'est pas celui annoncé. Le même contrôle est refait en Python ; un désaccord bloque.
4. Les exemplaires manquants sont refaits, puis l'exécution continue.
Le protocole d'écriture lui-même est prouvé une fois par processus, pour un arrêt ou un dégât à n'importe quel moment.

Limites
-------
- Entre un effet extérieur et son inscription, aucun programme ne peut être sûr : le doute est rendu, pas tranché.
- Qui efface ensemble les derniers jalons et la fin des deux journaux laisse un passé cohérent : seul `tete_attendue`,
  l'empreinte gardée ailleurs par l'appelant, le révèle.
- La signature protège de la falsification, pas de la lecture : l'état est en clair sur le disque.
- Le code des fonctions n'est pas dans l'empreinte du plan : changer `version` quand une étape change de sens.
- `fsync` demande au disque d'écrire ; un disque qui ment sur ce point échappe au module.

Banc : `python src/taureau_checkpoints_durables.py --banc` ; pannes simulées : `--simulation`.
"""
from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, Self

import z3

RACINE_PROJET = Path(__file__).resolve().parents[1]
VERSION = "1.57"
SCHEMA = "usine-gnj/taureau/1"
GENESE = "0" * 64

AUCUN, IDEMPOTENT, UNIQUE = EFFETS = ("AUCUN", "IDEMPOTENT", "UNIQUE")
JALON, DEPART, ABANDON, OUVERTURE = "JALON", "DEPART", "ABANDON", "OUVERTURE"
EXECUTEE, CONSTATEE, DECLAREE = "EXECUTEE", "CONSTATEE", "DECLAREE"
NOM_ORIGINE = "(origine)"
JOURNAL, DEPARTS, VERROU, QUARANTAINE = "journal.jsonl", "departs.jsonl", "verrou", "quarantaine"

REPRISE_CERTIFIEE_Z3, REPRISE_SOUS_RESERVE_Z3 = "REPRISE_CERTIFIEE_Z3", "REPRISE_SOUS_RESERVE_Z3"
REPRISE_BLOQUEE_Z3 = "REPRISE_BLOQUEE_Z3"
EFFET_INCERTAIN, JOURNAUX_PERDUS, ETAT_PERDU = "EFFET_INCERTAIN", "JOURNAUX_PERDUS", "ETAT_PERDU"
ETAT_DIVERGENT, JALONS_CONTRADICTOIRES = "ETAT_DIVERGENT", "JALONS_CONTRADICTOIRES"
CHAINAGE_ROMPU, RETOUR_ARRIERE = "CHAINAGE_ROMPU", "RETOUR_ARRIERE"
PREUVE_INDETERMINEE, DIVERGENCE_PREUVE = "PREUVE_INDETERMINEE", "DIVERGENCE_PREUVE"
SAT, UNSAT, INDETERMINE = "SAT", "UNSAT", "INDETERMINE"
PROTOCOLE_CERTIFIE_Z3, PROTOCOLE_REFUTE_Z3 = "PROTOCOLE_CERTIFIE_Z3", "PROTOCOLE_REFUTE_Z3"

TERMINEE, EN_ECHEC, BLOQUEE = "TERMINEE", "EN_ECHEC", "BLOQUEE"
JALON_INSCRIT, JALON_DEJA_ACQUIS = "JALON_INSCRIT", "JALON_DEJA_ACQUIS"
DEPART_INSCRIT, DEPART_NON_REQUIS, ABANDON_INSCRIT = "DEPART_INSCRIT", "DEPART_NON_REQUIS", "ABANDON_INSCRIT"
JALONS_INTEGRES, ALTERATION_DETECTEE = "JALONS_INTEGRES", "ALTERATION_DETECTEE"

ALTERATION, INTERRUPTION = "ALTERATION", "INTERRUPTION"
ILLISIBLE, NON_CANONIQUE, EMPREINTE_FAUSSE = "ILLISIBLE", "NON_CANONIQUE", "EMPREINTE_FAUSSE"
SIGNATURE_FAUSSE, CLE_DIFFERENTE, MAUVAISE_EXECUTION = "SIGNATURE_FAUSSE", "CLE_DIFFERENTE", "MAUVAISE_EXECUTION"
MAL_PLACE, MANQUANT, LIGNE_ABSENTE, PERIME = "MAL_PLACE", "MANQUANT", "LIGNE_ABSENTE", "PERIME"
LIGNE_INACHEVEE, JOURNAL_EN_RETARD = "LIGNE_INACHEVEE", "JOURNAL_EN_RETARD"

# Moments où un arrêt peut tomber, dans l'ordre d'écriture ; `sonde(index, moment)` y est appelée.
MOMENTS = ("autorisee", "depart_journal", "depart_double", "effet", "jalon_provisoire", "jalon_fichier",
           "jalon_journal")
MODES = ("etat", "creation", "depart", "jalon", "abandon", "verification", "reprise", "simulation")
OPTIONS = {"etat": {"max_details"}, "creation": {"conserver"}, "depart": {"tete_attendue"},
           "jalon": {"tete_attendue"}, "abandon": {"raison", "tete_attendue"}, "verification": {"tete_attendue"},
           "reprise": {"inclure_etat", "tete_attendue"}, "simulation": {"etapes"}}

MAX_ETAPES = 10_000
MAX_NOM = 120
MAX_ETAT = 16_000_000                # caractères de l'état sérialisé
MAX_ETAT_RENDU = 20_000              # au-delà, l'outil MCP rend les clés de l'état et non l'état
MAX_RAISON = 500
CONSERVER = 32                       # jalons complets gardés ; les plus anciens restent dans le journal
ATTENTE_VERROU_S = 2.0
DELAI_Z3_MS = 2_000
BUDGET_MS = 2.0
VARIABLE_DOSSIER = "USINE_TAUREAU_CHEMIN"
VARIABLE_CLE = "USINE_TAUREAU_CLE"
VARIABLE_CLE_CHEMIN = "USINE_TAUREAU_CLE_CHEMIN"

_RE_EXECUTION = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,78}[a-z0-9_-])?\Z")
_RESERVES_WINDOWS = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?\Z")
_RE_JALON = re.compile(r"jalon-(\d{6})\.json\Z")

QUE_FAIRE = {
    EFFET_INCERTAIN: "l'étape est partie et rien ne dit si son effet a eu lieu : le vérifier au dehors, puis `jalon` "
                     "avec son résultat s'il a eu lieu, `abandon` sinon ; ne pas la relancer avant",
    JOURNAUX_PERDUS: "les deux journaux sont illisibles et le plan contient encore un effet unique : vérifier que "
                     "rien n'a été fait après le dernier jalon, puis `abandon` de l'étape suivante (ou `jalon` si "
                     "elle seule l'a été)",
    ETAT_PERDU: "l'état d'une étape à ne pas rejouer n'existe plus dans aucun exemplaire : restaurer une sauvegarde "
                "du dossier, ou ouvrir une autre exécution à partir du dernier état sain",
    ETAT_DIVERGENT: "l'état relu n'est pas celui que son jalon annonce : restaurer une sauvegarde du dossier",
    JALONS_CONTRADICTOIRES: "deux jalons authentiques se disputent le même rang : retirer celui qui a été remis à la "
                            "main",
    CHAINAGE_ROMPU: "un jalon authentique ne suit pas le précédent : le dossier mêle deux passés, restaurer une "
                    "sauvegarde",
    RETOUR_ARRIERE: "la tête attendue n'est plus dans la chaîne : le dossier a été ramené en arrière, restaurer une "
                    "sauvegarde plus récente",
    PREUVE_INDETERMINEE: "Z3 n'a pas conclu à temps : relancer la reprise",
    DIVERGENCE_PREUVE: "Z3 et le contrôle en Python ne concluent pas pareil : ne pas reprendre, signaler le défaut",
}


class ErreurTaureau(ValueError):
    """Entrée refusée ou usage interdit."""


class ExecutionInconnue(ErreurTaureau):
    """Aucune exécution de ce nom."""


class ExecutionExistante(ErreurTaureau):
    """Une exécution de ce nom existe déjà : elle se reprend, elle ne se recrée pas."""


class ExecutionOccupee(ErreurTaureau):
    """Un autre programme tient cette exécution."""


class PlanDifferent(ErreurTaureau):
    """Les étapes données ne sont pas celles de l'exécution enregistrée."""


class JalonDivergent(ErreurTaureau):
    """L'étape est déjà acquise, avec un autre résultat."""


class RepriseBloquee(ErreurTaureau):
    """La reprise n'est pas prouvée sûre ; `reprise` dit pourquoi."""

    def __init__(self, reprise: dict):
        self.reprise = reprise
        super().__init__(f"{reprise['motif']} : {reprise['que_faire']}")


class EffetNonCommis(Exception):
    """À lever par une étape qui échoue avant tout effet : son départ est annulé, elle pourra être relancée."""


class PanneSimulee(BaseException):
    """Arrêt brutal simulé : rien ne la rattrape, rien n'est rangé derrière elle."""


class _Alteration(Exception):
    def __init__(self, motif: str):
        self.motif = motif
        super().__init__(motif)


class _EffetAbsent:
    def __repr__(self) -> str:
        return "EFFET_ABSENT"


EFFET_ABSENT = _EffetAbsent()        # réponse de `constater` : vérification faite, l'effet n'a pas eu lieu


# ------------------------------------------------------------------------------------------------------ utilitaires
def _canonique(objet) -> str:
    try:
        return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurTaureau(f"valeur non transmissible en JSON ({exc})"[:300]) from exc


def _octets(texte: str) -> bytes:
    return texte.encode("utf-8", "surrogatepass")


def _sha256(texte: str) -> str:
    return hashlib.sha256(_octets(texte)).hexdigest()


def _egal(recu, attendu: str) -> bool:
    return isinstance(recu, str) and hmac.compare_digest(_octets(recu), attendu.encode())


def _cles_en_texte(objet) -> bool:
    if isinstance(objet, dict):
        return all(isinstance(cle, str) and _cles_en_texte(valeur) for cle, valeur in objet.items())
    return all(map(_cles_en_texte, objet)) if isinstance(objet, (list, tuple)) else True


def _normaliser(objet, quoi: str) -> tuple[dict, str]:
    """Objet JSON tel qu'il sera relu, et son texte canonique : l'exécution d'origine et la reprise voient la même
    chose (un tuple devient une liste tout de suite, une clé qui n'est pas un texte est refusée)."""
    if not isinstance(objet, dict):
        raise ErreurTaureau(f"{quoi} : objet JSON attendu, reçu {type(objet).__name__}")
    texte = _canonique(objet)
    if len(texte) > MAX_ETAT:
        raise ErreurTaureau(f"{quoi} : {MAX_ETAT} caractères au plus, {len(texte)} reçus")
    relu = json.loads(texte)
    if relu != objet and not _cles_en_texte(objet):
        raise ErreurTaureau(f"{quoi} : clés en texte attendues")
    return relu, texte


def _maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _insister(geste: Callable, essais: int = 6):
    """Sous Windows, un antivirus ou un lecteur peut tenir un fichier un instant : on réessaie."""
    for essai in range(essais):
        try:
            return geste()
        except PermissionError:
            if essai == essais - 1:
                raise
            time.sleep(0.01 * 2 ** essai)


def _lire_octets(chemin: Path) -> bytes:
    try:
        return _insister(chemin.read_bytes)
    except FileNotFoundError:
        raise
    except PermissionError as exc:                       # fichier tenu, et non abîmé : ne surtout pas l'écarter
        raise ErreurTaureau(f"{chemin.name} est tenu par un autre programme") from exc
    except OSError as exc:
        raise _Alteration(ILLISIBLE) from exc


def _synchroniser_dossier(dossier: Path) -> None:
    """Sous POSIX, un renommage n'est durable qu'une fois le dossier synchronisé ; Windows n'a pas cet appel."""
    if os.name != "nt":
        descripteur = os.open(dossier, os.O_RDONLY)
        try:
            os.fsync(descripteur)
        finally:
            os.close(descripteur)


def _ecrire(chemin: Path, contenu: bytes, durable: bool) -> None:
    with open(chemin, "wb") as flux:
        flux.write(contenu)
        flux.flush()
        if durable:
            os.fsync(flux.fileno())


def _remplacer(provisoire: Path, chemin: Path, durable: bool) -> None:
    _insister(lambda: os.replace(provisoire, chemin))
    if durable:
        _synchroniser_dossier(chemin.parent)


def _ecrire_atomique(chemin: Path, contenu: bytes, durable: bool) -> None:
    provisoire = chemin.with_name(chemin.name + ".tmp")
    _ecrire(provisoire, contenu, durable)
    _remplacer(provisoire, chemin, durable)


def _nom_execution(nom) -> str:
    if not isinstance(nom, str) or not _RE_EXECUTION.match(nom) or _RESERVES_WINDOWS.match(nom):
        raise ErreurTaureau("execution : 1 à 80 caractères parmi a-z, 0-9, « . », « _ », « - », sans point final ni "
                            "nom réservé par Windows")
    return nom


def dossier_par_defaut() -> Path:
    return Path(os.environ.get(VARIABLE_DOSSIER) or RACINE_PROJET / "checkpoints_taureau")


def chemin_cle() -> Path:
    return Path(os.environ.get(VARIABLE_CLE_CHEMIN) or Path.home() / ".usine-gnj" / "taureau.cle")


def charger_cle(creer: bool = False) -> bytes:
    """Clé de signature, hors du dossier des jalons. Elle n'est créée qu'avec une exécution : une clé neuve à la
    reprise ferait passer tous les jalons pour des faux."""
    brut = os.environ.get(VARIABLE_CLE)
    chemin = chemin_cle()
    if not brut and creer and not chemin.exists():
        chemin.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError), os.fdopen(
                os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as flux:
            flux.write(secrets.token_hex(32) + "\n")
            flux.flush()
            os.fsync(flux.fileno())
    for _ in range(50):                                  # un autre programme est peut-être en train de l'écrire
        if brut:
            break
        try:
            brut = chemin.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise ErreurTaureau(f"clé de signature absente ({VARIABLE_CLE} ou {VARIABLE_CLE_CHEMIN}) : sans elle, "
                                "aucun jalon n'est vérifiable") from None
        except (OSError, ValueError) as exc:
            raise ErreurTaureau(f"clé de signature illisible ({type(exc).__name__})") from exc
        if not brut:
            time.sleep(0.01)
    try:
        cle = bytes.fromhex(brut)
    except ValueError:
        raise ErreurTaureau("clé de signature illisible : hexadécimal attendu") from None
    if len(cle) < 32:
        raise ErreurTaureau("clé de signature trop courte : 32 octets au moins")
    return cle


class Signataire:
    """Signatures HMAC-SHA-256, une clé dérivée par usage."""

    def __init__(self, cle: bytes):
        self._pieces, self._rangs = (self._deriver(cle, usage) for usage in ("piece", "rang"))
        self.identite = self._deriver(cle, "identite").hex()[:16]

    @staticmethod
    def _deriver(cle: bytes, usage: str) -> bytes:
        return hmac.new(cle, f"{SCHEMA}|{usage}".encode(), hashlib.sha256).digest()

    def piece(self, empreinte: str) -> str:
        return hmac.new(self._pieces, empreinte.encode(), hashlib.sha256).hexdigest()

    def rang(self, journal: str, rang: int, empreinte: str) -> str:
        return hmac.new(self._rangs, f"{journal}|{rang}|{empreinte}".encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------------------------------------------ étapes
@dataclass(frozen=True)
class Etape:
    """`fonction(etat, contexte)` reçoit une copie de l'état et rend ce qu'elle y ajoute (un dictionnaire, ou None).
    `constater(etat, contexte)`, facultatif, vérifie au dehors si l'effet a eu lieu : il rend l'apport s'il a eu lieu,
    `EFFET_ABSENT` s'il n'a pas eu lieu, None s'il ne sait pas."""
    nom: str
    effet: str
    fonction: Callable | None = None
    parametres: dict = field(default_factory=dict)
    version: str = ""
    constater: Callable | None = None

    def __post_init__(self):
        if not isinstance(self.nom, str) or not 0 < len(self.nom) <= MAX_NOM or not self.nom.isprintable():
            raise ErreurTaureau(f"etape.nom : 1 à {MAX_NOM} caractères imprimables")
        if self.effet not in EFFETS:
            raise ErreurTaureau(f"étape {self.nom} : `effet` à déclarer, AUCUN (calcul à refaire sans dommage), "
                                "IDEMPOTENT (clé acceptée par le système visé) ou UNIQUE (jamais deux fois)")
        if not isinstance(self.version, str) or len(self.version) > MAX_NOM:
            raise ErreurTaureau(f"étape {self.nom} : version en texte, {MAX_NOM} caractères au plus")
        object.__setattr__(self, "parametres", _normaliser(self.parametres, f"étape {self.nom}, parametres")[0])

    def fiche(self) -> dict:
        return {"nom": self.nom, "effet": self.effet, "parametres": self.parametres, "version": self.version}


def lire_etapes(brut) -> list[Etape]:
    if not isinstance(brut, (list, tuple)) or not 0 < len(brut) <= MAX_ETAPES:
        raise ErreurTaureau(f"etapes : liste de 1 à {MAX_ETAPES} étapes attendue")
    etapes = []
    for rang, element in enumerate(brut, 1):
        if not isinstance(element, Etape):
            if not isinstance(element, dict) or not {"nom", "effet"} <= set(element):
                raise ErreurTaureau(f"étape {rang} : objet avec `nom` et `effet` attendu (AUCUN, IDEMPOTENT ou "
                                    "UNIQUE)")
            if inconnus := set(element) - {"nom", "effet", "parametres", "version"}:
                raise ErreurTaureau(f"étape {rang} : champ inconnu {', '.join(sorted(map(str, inconnus)))}")
            element = Etape(**element)
        etapes.append(element)
    if doubles := [nom for nom, fois in Counter(e.nom for e in etapes).items() if fois > 1]:
        raise ErreurTaureau(f"deux étapes portent le même nom : {doubles[0]}")
    return etapes


def empreinte_plan(etapes: list[Etape]) -> str:
    return _sha256(_canonique([etape.fiche() for etape in etapes]))


class Contexte(NamedTuple):
    execution: str
    index: int
    total: int
    nom: str
    cle_idempotence: str
    parametres: dict


def cle_idempotence(execution: str, plan_sha256: str, index: int, nom: str) -> str:
    """La même à chaque essai, et même si le dossier est perdu puis recréé sous le même nom."""
    return _sha256(f"{SCHEMA}|{execution}|{plan_sha256}|{index}|{nom}")[:32]


# ------------------------------------------------------------------------------------------------------------ pièces
class Piece(NamedTuple):
    entete: dict
    apport: str                      # texte canonique
    empreinte: str
    signature: str

    @property
    def index(self) -> int:
        return self.entete["index"]

    @property
    def genre(self) -> str:
        return self.entete["genre"]

    @property
    def rang_depart(self) -> int:
        """Ordre des départs et abandons d'une même étape : impair, elle est partie ; pair, elle est à refaire."""
        return 2 * self.entete["tentative"] - (self.genre == DEPART)


def _composer(entete: dict, apport: str, signataire: Signataire) -> Piece:
    entete = {**entete, "schema": SCHEMA, "cle": signataire.identite, "apport_sha256": _sha256(apport)}
    empreinte = _sha256(_canonique(entete))
    return Piece(entete, apport, empreinte, signataire.piece(empreinte))


def _texte_piece(piece: Piece, etat: str | None = None) -> str:
    milieu = "" if etat is None else f'"etat":{etat},'
    return (f'{{"apport":{piece.apport},"entete":{_canonique(piece.entete)},{milieu}'
            f'"hash_courant":"{piece.empreinte}","signature":"{piece.signature}"}}')


def _texte_ligne(piece: Piece, journal: str, rang: int, signataire: Signataire) -> str:
    return (f'{{"piece":{_texte_piece(piece)},"rang":{rang},'
            f'"sceau":"{signataire.rang(journal, rang, piece.empreinte)}"}}\n')


def _analyser(octets: bytes):
    try:
        return json.loads(octets.decode("utf-8", "surrogatepass"))
    except (ValueError, RecursionError):
        raise _Alteration(ILLISIBLE) from None


def _controler_piece(objet, avec_etat: bool, execution: str, signataire: Signataire) -> tuple[Piece, str | None]:
    """Vérifie structure, empreintes, clé, signature et appartenance ; lève `_Alteration` au premier écart."""
    cles = {"apport", "entete", "hash_courant", "signature"} | ({"etat"} if avec_etat else set())
    if not isinstance(objet, dict) or set(objet) != cles or not isinstance(objet["entete"], dict):
        raise _Alteration(ILLISIBLE)
    entete = objet["entete"]
    try:
        apport, etat = _canonique(objet["apport"]), _canonique(objet["etat"]) if avec_etat else None
        empreinte = _sha256(_canonique(entete))
    except ErreurTaureau:
        raise _Alteration(ILLISIBLE) from None
    if (objet["hash_courant"] != empreinte or entete.get("apport_sha256") != _sha256(apport)
            or (avec_etat and entete.get("etat_sha256") != _sha256(etat))):
        raise _Alteration(EMPREINTE_FAUSSE)
    if entete.get("cle") != signataire.identite:
        raise _Alteration(CLE_DIFFERENTE)
    signature = signataire.piece(empreinte)
    if not _egal(objet["signature"], signature):
        raise _Alteration(SIGNATURE_FAUSSE)
    if (entete.get("schema"), entete.get("execution")) != (SCHEMA, execution):
        raise _Alteration(MAUVAISE_EXECUTION)
    return Piece(entete, apport, empreinte, signature), etat


def _lire_jalon(chemin: Path, index: int, execution: str, signataire: Signataire) -> tuple[Piece, str]:
    octets = _lire_octets(chemin)
    piece, etat = _controler_piece(_analyser(octets), True, execution, signataire)
    if _octets(_texte_piece(piece, etat) + "\n") != octets:
        raise _Alteration(NON_CANONIQUE)
    if (piece.genre, piece.index) != (JALON, index):
        raise _Alteration(MAL_PLACE)
    return piece, etat


@dataclass
class _Journal:
    """Un journal relu. `fiable` : présent, sans ligne abîmée, absente ni inachevée. Une ligne authentique compte même
    dans un journal qui ne l'est pas."""
    nom: str
    pieces: list = field(default_factory=list)
    fiable: bool = True
    anomalies: list = field(default_factory=list)

    def noter(self, motif: str, nature: str = ALTERATION, ligne: int | None = None) -> None:
        self.fiable = False
        self.anomalies.append({"fichier": self.nom, "motif": motif, "nature": nature, "ligne": ligne})


def _photographier(dossier: Path) -> tuple[dict, list]:
    """Octets des deux journaux, puis noms des fichiers, au plus près les uns des autres et dans l'ordre inverse de
    l'écrivain : lu pendant une exécution, chaque exemplaire est au moins aussi avancé que le précédent."""
    octets = {}
    for nom in (DEPARTS, JOURNAL):
        try:
            octets[nom] = _lire_octets(dossier / nom)
        except FileNotFoundError:
            octets[nom] = b""
        except _Alteration:
            octets[nom] = None
    return octets, sorted(os.listdir(dossier))


def _lire_journal(nom: str, octets: bytes | None, execution: str, signataire: Signataire) -> _Journal:
    journal = _Journal(nom)
    if octets is None:
        journal.noter(ILLISIBLE)
        return journal
    lignes = octets.split(b"\n")
    queue = lignes.pop()
    if not lignes and not queue:
        journal.noter(MANQUANT)
    for rang, ligne in enumerate([*lignes, queue] if queue else lignes):
        terminee = rang < len(lignes)
        try:
            objet = _analyser(ligne)
            if not isinstance(objet, dict) or set(objet) != {"piece", "rang", "sceau"}:
                raise _Alteration(ILLISIBLE)
            piece, _ = _controler_piece(objet["piece"], False, execution, signataire)
            if type(objet["rang"]) is not int or not _egal(
                    objet["sceau"], signataire.rang(nom, objet["rang"], piece.empreinte)):
                raise _Alteration(SIGNATURE_FAUSSE)
            if _octets(_texte_ligne(piece, nom, objet["rang"], signataire)) != ligne + b"\n":
                raise _Alteration(NON_CANONIQUE)
        except _Alteration as exc:
            if terminee:
                journal.noter(exc.motif, ligne=rang + 1)
        else:
            journal.pieces.append(piece)
            if objet["rang"] != rang:
                journal.noter(MAL_PLACE, ligne=rang + 1)
        if not terminee:
            journal.noter(LIGNE_INACHEVEE, INTERRUPTION, rang + 1)
    return journal


# ------------------------------------------------------------------------------------------------------------ examen
@dataclass
class Examen:
    """Ce que le disque prouve, sans rien y changer."""
    execution: str
    etapes: list
    plan_sha256: str
    naissance: str
    conserver: int
    pieces: dict                     # indice -> jalon retenu
    doublons: list                   # jalons authentiques qui contredisent un jalon retenu
    etats: dict                      # indice -> état complet lu dans un fichier sain
    departs: list                    # départs et abandons authentiques, tous journaux confondus
    atteste: int                     # dernière étape dont une pièce signée prouve qu'elle est acquise
    sain: int                        # dernière étape dont l'état peut être refait
    etat: str
    ouvert: int                      # étape partie et ni jalonnée ni abandonnée, sinon 0
    tentative: int
    journaux_fiables: bool           # un des deux journaux au moins dit tout ce qui est parti
    anomalies: list
    lacunes: list                    # indices perdus dans les deux exemplaires, mais attestés par un suivant
    reconstructibles: set
    a_refaire: list                  # jalons à refaire à partir du journal
    abimes: list                     # fichiers de jalon à écarter
    journaux_a_refaire: list
    provisoires: list
    surplus: list
    etat_initial_sha256: str | None
    ancre: bool = True

    @property
    def total(self) -> int:
        return len(self.etapes)

    @property
    def uniques(self) -> list:
        return [rang for rang, etape in enumerate(self.etapes, 1) if etape.effet == UNIQUE]

    @property
    def tete(self) -> str:
        return self.pieces[self.sain].empreinte if self.sain in self.pieces else ""

    @property
    def etat_annonce(self) -> str:
        return self.pieces[self.sain].entete["etat_sha256"] if self.sain in self.pieces else ""

    def maillons(self) -> list:
        pieces = [*self.pieces.values(), *self.doublons]
        return sorted((p.index, p.empreinte, p.entete["hash_precedent"]) for p in pieces)


def _comparer_plans(etapes: list, sha256: str, enregistrees: list | None) -> None:
    if empreinte_plan(etapes) == sha256:
        return
    detail = "le plan enregistré n'est plus lisible"
    if enregistrees is not None:
        detail = f"{len(etapes)} étapes données, {len(enregistrees)} enregistrées"
        for rang, (donnee, enregistree) in enumerate(zip(etapes, enregistrees, strict=False), 1):
            if donnee.fiche() != enregistree.fiche():
                detail = f"l'étape {rang} est « {donnee.nom} » ({donnee.effet}), enregistrée « {enregistree.nom} » " \
                         f"({enregistree.effet}), ou ses paramètres ou sa version ont changé"
                break
    raise PlanDifferent(f"ce n'est pas le plan de cette exécution : {detail} ; prendre un autre nom d'exécution")


def _retenir(jalons: list, noter: Callable) -> tuple[dict, list, set]:
    """Un jalon par indice. Après un repli, les jalons refaits portent une génération plus haute : un ancien remis en
    place est reconnu comme périmé."""
    par_indice = defaultdict(dict)
    for piece in jalons:
        par_indice[piece.index][piece.empreinte] = piece
    retenus, doublons, perimes, generation = {}, [], set(), -1
    for index in sorted(par_indice):
        candidats = par_indice[index].values()
        generation = max(generation, *(piece.entete["generation"] for piece in candidats))
        actuels = [piece for piece in candidats if piece.entete["generation"] == generation]
        for piece in candidats:
            if piece.entete["generation"] < generation:
                perimes.add(piece.empreinte)
                noter(f"jalon-{index:06d}.json", PERIME, index)
        if actuels:
            retenus[index] = actuels[0]
            doublons += actuels[1:]
    return retenus, doublons, perimes


def examiner(dossier: Path, execution: str, signataire: Signataire, etapes: list | None = None, complet: bool = True,
             tete_attendue: str | None = None) -> Examen:
    """Relit une exécution sans rien écrire. `complet` à faux : les deux journaux en entier et le dernier jalon ; au
    moindre écart, tout est relu."""
    anomalies = []

    def noter(fichier: str, motif: str, index: int | None = None, nature: str = ALTERATION) -> None:
        anomalies.append({"fichier": fichier, "motif": motif, "nature": nature, "index": index})

    def tout_relire() -> Examen:
        return examiner(dossier, execution, signataire, etapes, True, tete_attendue)

    bruts, noms = _photographier(dossier)
    journal, departs = (_lire_journal(nom, bruts[nom], execution, signataire) for nom in (JOURNAL, DEPARTS))
    presents = {int(m[1]): nom for nom in noms if (m := _RE_JALON.match(nom))}
    if not complet and not (journal.fiable and departs.fiable and presents):
        return tout_relire()
    lus, abimes = {}, []
    for index in sorted(presents) if complet else [max(presents)]:
        try:
            lus[index] = _lire_jalon(dossier / presents[index], index, execution, signataire)
        except FileNotFoundError:                        # retiré entre-temps par l'exécution en cours
            continue
        except _Alteration as exc:
            noter(presents[index], exc.motif, index)
            abimes.append(index)

    # Une seule naissance par exécution : les pièces d'une homonyme, effacée puis recréée, sont écartées.
    toutes = [*journal.pieces, *departs.pieces, *(piece for piece, _ in lus.values())]
    if not toutes:
        if not complet:
            return tout_relire()
        vus = {a["motif"] for a in (*journal.anomalies, *departs.anomalies, *anomalies)}
        if CLE_DIFFERENTE in vus:
            raise ErreurTaureau(f"{execution} : ces jalons sont signés d'une autre clé ({VARIABLE_CLE_CHEMIN})")
        raise ErreurTaureau(f"{execution} : aucun jalon authentique ne reste ; rien ne dit ce qui a été fait, "
                            "restaurer une sauvegarde du dossier")
    naissance = Counter(piece.entete["naissance"] for piece in toutes).most_common(1)[0][0]
    for source in (journal, departs):
        if any(piece.entete["naissance"] != naissance for piece in source.pieces):
            source.pieces = [piece for piece in source.pieces if piece.entete["naissance"] == naissance]
            source.noter(MAUVAISE_EXECUTION)
    for index in [i for i, (piece, _) in lus.items() if piece.entete["naissance"] != naissance]:
        noter(presents[index], MAUVAISE_EXECUTION, index)
        abimes.append(index)
        del lus[index]

    lignes = [piece for piece in journal.pieces if piece.genre == JALON]
    pieces, doublons, perimes = _retenir([*lignes, *(piece for piece, _ in lus.values())], noter)
    for index in [i for i, (piece, _) in lus.items() if piece.empreinte in perimes]:
        abimes.append(index)
        del lus[index]

    # Plan et état initial : dans l'origine, sinon donnés par l'appelant.
    origine = json.loads(pieces[0].apport) if 0 in pieces else None
    reference = next(p for p in (*journal.pieces, *departs.pieces, *(q for q, _ in lus.values()))
                     if p.entete["naissance"] == naissance).entete
    enregistrees = [Etape(**fiche) for fiche in origine["etapes"]] if origine else None
    if etapes is not None:
        _comparer_plans(etapes, reference["plan_sha256"], enregistrees)
    elif enregistrees is None:
        if not complet:
            return tout_relire()
        raise ErreurTaureau(f"{execution} : le plan n'est plus lisible dans aucun exemplaire ; redonner les étapes")
    etapes = etapes if etapes is not None else enregistrees
    etats = {index: etat for index, (piece, etat) in lus.items()}
    if origine:
        etats.setdefault(0, _canonique(origine["etat"]))

    # Une pièce signée d'indice i prouve que tout ce qui précède i est acquis : l'écrivain ne va pas plus vite.
    mouvements = {piece.empreinte: piece for source in (journal, departs) for piece in source.pieces
                  if piece.genre in (DEPART, ABANDON)}
    atteste = max([*pieces, *(piece.index - 1 for piece in mouvements.values())], default=0)
    reconstructibles, possible = set(), False
    for index in range(atteste + 1):
        possible = index in etats or (possible and index in pieces)
        if possible:
            reconstructibles.add(index)
    sain, etat = max(reconstructibles, default=-1), "{}"
    if sain >= 0:
        base = max(index for index in etats if index <= sain)
        etat = etats[base]
        if base < sain:
            courant = json.loads(etat)
            for index in range(base + 1, sain + 1):
                courant.update(json.loads(pieces[index].apport))
            etat = _canonique(courant)
    suite = [piece for piece in mouvements.values() if piece.index == atteste + 1]
    dernier = max(suite, key=lambda piece: piece.rang_depart, default=None)

    # Ce que chaque exemplaire aurait dû contenir.
    a_ecrire = []
    absents = sorted(set(pieces) - {piece.index for piece in lignes})
    if absents and journal.fiable:
        en_retard = absents[0] > max((piece.index for piece in lignes), default=-1)
        noter(JOURNAL, JOURNAL_EN_RETARD if en_retard else LIGNE_ABSENTE, absents[0],
              INTERRUPTION if en_retard else ALTERATION)
    connus = {source.nom: {p.empreinte for p in source.pieces if p.genre in (DEPART, ABANDON)}
              for source in (journal, departs)}
    for source in (journal, departs):
        oublies = [piece for piece in mouvements.values() if piece.empreinte not in connus[source.nom]]
        if oublies and source.fiable:
            entre_deux = source is departs and len(oublies) == 1 and oublies[0].index == atteste + 1
            noter(source.nom, JOURNAL_EN_RETARD if entre_deux else LIGNE_ABSENTE, oublies[0].index,
                  INTERRUPTION if entre_deux else ALTERATION)
        vieux = any(piece.empreinte in perimes for piece in source.pieces)
        if not source.fiable or oublies or vieux or (source is journal and absents):
            a_ecrire.append(source.nom)
    plancher = pieces[max(pieces)].entete["plancher"] if pieces else 0
    attendus = {0, *range(max(plancher, 1), max(pieces, default=0) + 1)}
    for index in sorted(attendus - set(presents)):
        if index in pieces:
            noter(f"jalon-{index:06d}.json", MANQUANT, index)
    lisibles = set(lus) if complet else set(presents) - set(abimes)
    a_refaire = sorted((attendus - lisibles) & reconstructibles & set(pieces))
    lacunes = [index for index in range(atteste + 1) if index not in pieces]
    anomalies = [*journal.anomalies, *departs.anomalies, *anomalies]
    if not complet and (anomalies or lacunes or doublons or max(pieces, default=-1) not in lus):
        return tout_relire()
    tetes = {piece.empreinte for piece in pieces.values()}
    return Examen(
        execution=execution, etapes=etapes, plan_sha256=reference["plan_sha256"], naissance=naissance,
        conserver=origine["conserver"] if origine else CONSERVER, pieces=pieces, doublons=doublons, etats=etats,
        departs=sorted(mouvements.values(), key=lambda piece: (piece.index, piece.rang_depart)), atteste=atteste,
        sain=sain, etat=etat, ouvert=atteste + 1 if dernier and dernier.genre == DEPART else 0,
        tentative=dernier.entete["tentative"] if dernier else 0, journaux_fiables=journal.fiable or departs.fiable,
        anomalies=anomalies, lacunes=lacunes, reconstructibles=reconstructibles, a_refaire=a_refaire,
        abimes=sorted(set(abimes)), journaux_a_refaire=a_ecrire, provisoires=[n for n in noms if n.endswith(".tmp")],
        surplus=[index for index in presents if 0 < index < plancher],
        etat_initial_sha256=_sha256(_canonique(origine["etat"])) if origine else None,
        ancre=tete_attendue is None or tete_attendue in tetes)


def decider(examen: Examen) -> str | None:
    """None : la reprise à l'étape `sain + 1` est sûre. Sinon, pourquoi elle ne l'est pas."""
    reprise = examen.sain + 1
    chaine = examen.maillons()
    if examen.doublons:
        return JALONS_CONTRADICTOIRES
    if any(b[0] == a[0] + 1 and b[2] != a[1] for a, b in itertools.pairwise(chaine)) or (
            chaine and chaine[0][0] == 0 and chaine[0][2] != GENESE):
        return CHAINAGE_ROMPU
    if not examen.ancre:
        return RETOUR_ARRIERE
    if examen.sain < 0:
        return ETAT_PERDU
    if _sha256(examen.etat) != examen.etat_annonce:
        return ETAT_DIVERGENT
    perdues = range(reprise, examen.atteste + 1)
    if perdues and (examen.ouvert or any(u in perdues for u in examen.uniques)):
        return ETAT_PERDU
    if examen.ouvert:
        return EFFET_INCERTAIN
    if not examen.journaux_fiables and any(u >= reprise for u in examen.uniques):
        return JOURNAUX_PERDUS
    return None


# ----------------------------------------------------------------------------------------------- preuve d'une reprise
_LOCAL = threading.local()
THEOREMES = ("MONOTONIE", "CHAINAGE", "SANS_SAUT", "SANS_REJEU", "ETAT_EXACT", "ANCRAGE")


def _chercher(solveur) -> str:
    return {1: SAT, -1: UNSAT}.get(solveur.check().r, INDETERMINE)


class _SessionZ3:
    """Contexte, solveur et termes d'un fil. Les faits, trois par jalon, passent par l'interface C de Z3, bien moins
    chère que l'interface Python ; chaque résultat est enveloppé avant l'appel suivant, qui le libérerait."""

    def __init__(self):
        self.ctx = z3.Context()
        self.ref, self.sorte = self.ctx.ref(), z3.IntSort(self.ctx)
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.a, self.r, self.o, self.n, self.t, self.lu, self.annonce, self.ancre = (
            z3.Int(nom, self.ctx) for nom in ("atteste", "reprise", "ouvert", "total", "t", "lu", "annonce", "ancre"))
        self.fiables = z3.Bool("journaux_fiables", self.ctx)
        self.indices, self.empreintes, self.precedents, self.reculs, self.ruptures = [], [], [], [], []

    def egal(self, variable, valeur: int):
        constante = z3.IntNumRef(z3.Z3_mk_int64(self.ref, valeur, self.sorte.ast), self.ctx)
        return z3.BoolRef(z3.Z3_mk_eq(self.ref, variable.ast, constante.ast), self.ctx)

    def nary(self, fabrique, termes: list):
        if not termes:
            return z3.BoolVal(fabrique is z3.Z3_mk_and, self.ctx)
        return z3.BoolRef(fabrique(self.ref, len(termes), (z3.Ast * len(termes))(*[t.ast for t in termes])), self.ctx)

    def agrandir(self, nombre: int) -> None:
        for j in range(len(self.indices), nombre):
            for liste, nom in ((self.indices, "i"), (self.empreintes, "h"), (self.precedents, "p")):
                liste.append(z3.Int(f"{nom}{j}", self.ctx))
            if j:
                avant, ici = self.indices[j - 1], self.indices[j]
                self.reculs.append(ici <= avant)
                self.ruptures.append(z3.And(ici == avant + 1, self.precedents[j] != self.empreintes[j - 1]))


def _session() -> _SessionZ3:
    session = getattr(_LOCAL, "session", None)
    if session is None:
        session = _LOCAL.session = _SessionZ3()
    if session.solveur.num_scopes():                     # portée laissée ouverte par une preuve interrompue
        session.solveur.pop(session.solveur.num_scopes())
    return session


def _controle_python(maillons: list, atteste: int, reprise: int, ouvert: int, fiables: bool, total: int,
                     uniques: list, lu: str, annonce: str, attendue: str | None) -> set:
    """Les mêmes théorèmes, sans Z3 : l'ensemble de ceux qui sont faux."""
    paires = list(itertools.pairwise(maillons))
    fautes = {
        "MONOTONIE": any(b[0] <= a[0] for a, b in paires) or not 1 <= reprise <= total + 1
                     or (bool(maillons) and maillons[-1][0] > atteste),
        "CHAINAGE": any(b[0] == a[0] + 1 and b[2] != a[1] for a, b in paires)
                    or (bool(maillons) and maillons[0][0] == 0 and maillons[0][2] != GENESE),
        "SANS_SAUT": reprise - 1 > max(atteste, 0),
        "SANS_REJEU": any(reprise <= u <= total and (u <= atteste or u == ouvert or not fiables) for u in uniques),
        "ETAT_EXACT": lu != annonce,
        "ANCRAGE": attendue is not None and all(m[1] != attendue for m in maillons),
    }
    return {nom for nom, faux in fautes.items() if faux}


def prouver_reprise(maillons: list, atteste: int, reprise: int, ouvert: int, fiables: bool, total: int, uniques: list,
                    lu: str, annonce: str, attendue: str | None = None) -> dict:
    """Z3 cherche une faute dans la reprise à l'étape `reprise`. `t` est une étape quelconque : la preuve vaut pour
    toutes. `maillons` : triplets (indice, hash_courant, hash_precedent) dans l'ordre."""
    session, numeros = _session(), {GENESE: 0}
    solveur, egal, t = session.solveur, session.egal, session.t

    def numero(empreinte: str) -> int:                   # deux empreintes égales, et elles seules, ont le même numéro
        return numeros.setdefault(empreinte, len(numeros))

    m = len(maillons)
    session.agrandir(m)
    faits = [egal(session.a, atteste), egal(session.r, reprise), egal(session.o, ouvert), egal(session.n, total),
             egal(session.lu, numero(lu)), egal(session.annonce, numero(annonce)),
             session.fiables if fiables else z3.Not(session.fiables)]
    for j, (index, empreinte, precedent) in enumerate(maillons):
        faits += (egal(session.indices[j], index), egal(session.empreintes[j], numero(empreinte)),
                  egal(session.precedents[j], numero(precedent)))
    ou = functools.partial(session.nary, z3.Z3_mk_or)
    fautes = {
        "MONOTONIE": ou([*session.reculs[:max(0, m - 1)], session.r < 1, session.r > session.n + 1,
                         *([session.indices[m - 1] > session.a] if m else [])]),
        "CHAINAGE": ou([*session.ruptures[:max(0, m - 1)],
                        *([z3.And(session.indices[0] == 0, session.precedents[0] != 0)] if m else [])]),
        "SANS_SAUT": z3.And(t >= 1, t < session.r, t > session.a),
        "SANS_REJEU": z3.And(t >= session.r, t <= session.n, ou([egal(t, u) for u in uniques]),
                             z3.Or(t <= session.a, t == session.o, z3.Not(session.fiables))),
        "ETAT_EXACT": session.lu != session.annonce,
    }
    if attendue is not None:
        faits.append(egal(session.ancre, numero(attendue)))
        fautes["ANCRAGE"] = session.nary(z3.Z3_mk_and, [session.ancre != h for h in session.empreintes[:m]])
    verdicts, contre_exemples = dict.fromkeys(fautes, INDETERMINE), []
    solveur.push()
    try:
        solveur.add(session.nary(z3.Z3_mk_and, faits))
        coherents = solveur.check() == z3.sat            # sans quoi la preuve serait vide de sens
        if coherents:
            solveur.push()
            solveur.add(ou(list(fautes.values())))
            global_ = _chercher(solveur)
            solveur.pop()
            if global_ == UNSAT:
                verdicts = dict.fromkeys(fautes, UNSAT)
            else:
                for nom, faute in fautes.items():
                    solveur.push()
                    solveur.add(faute)
                    verdicts[nom] = _chercher(solveur)
                    if verdicts[nom] == SAT:
                        contre_exemples.append({"theoreme": nom})
                    while verdicts[nom] == SAT and nom.startswith("SANS_"):      # la première étape en faute
                        contre_exemples[-1]["etape"] = solveur.model().eval(t, model_completion=True).as_long()
                        solveur.add(t < contre_exemples[-1]["etape"])
                        if _chercher(solveur) != SAT:
                            break
                    solveur.pop()
    finally:
        solveur.pop(solveur.num_scopes())
    refutes = {nom for nom, verdict in verdicts.items() if verdict == SAT}
    python = _controle_python(maillons, atteste, reprise, ouvert, fiables, total, uniques, lu, annonce, attendue)
    if INDETERMINE in verdicts.values():
        statut = PREUVE_INDETERMINEE
    else:
        statut = DIVERGENCE_PREUVE if refutes != python else REPRISE_BLOQUEE_Z3 if refutes else REPRISE_CERTIFIEE_Z3
    return {"statut": statut, "theoremes": verdicts, "contre_exemples": contre_exemples, "faits_coherents": coherents,
            "jalons": m}


# ---------------------------------------------------------------------------------------------- preuve du protocole
GARDES = ("DEPART_AVANT_EFFET", "DEUX_EXEMPLAIRES", "DOUTE_BLOQUE", "REPARATION_HORS_DOUTE", "CONSTAT_TRACE")


@functools.lru_cache(maxsize=16)
def prouver_protocole(sans: frozenset = frozenset()) -> dict:
    """Prouve l'ordre des écritures d'une étape à effet unique, par récurrence sur les événements : quels que soient
    les arrêts, dégâts et réparations, et à quelque moment qu'ils tombent, l'effet a lieu une fois au plus et une
    étape tenue pour acquise a bien eu lieu. `sans` retire des gardes, pour montrer que chacune est nécessaire.

    Variables : `rj`, `rd` rang du dernier départ (impair) ou abandon (pair) écrit dans le journal et dans le second
    journal ; `mj`, `md`, `mf` journal, second journal, fichier de jalon abîmés ; `xj`, `xd` ce qu'on lit encore d'un
    journal abîmé ; `vj`, `vf` jalon écrit dans le journal, dans le fichier ; `effets` nombre de fois où l'effet a eu
    lieu ; `phase` où en est l'écrivain (0 : arrêté)."""
    if inconnues := set(sans) - set(GARDES):
        raise ErreurTaureau(f"garde inconnue : {', '.join(sorted(inconnues))}")
    ctx = z3.Context()
    entiers, booleens = ("phase", "n", "rj", "rd", "xj", "xd", "effets"), ("vj", "vf", "lj", "mj", "md", "mf")

    def etat(marque: str) -> SimpleNamespace:
        return SimpleNamespace(**{nom: z3.Int(nom + marque, ctx) for nom in entiers},
                               **{nom: z3.Bool(nom + marque, ctx) for nom in booleens})

    a, b = etat(""), etat("'")
    et, ou, non, si = z3.And, z3.Or, z3.Not, z3.If

    def garde(nom: str, terme):
        return z3.BoolVal(True, ctx) if nom in sans else terme

    def reste(*sauf) -> list:
        return [getattr(b, nom) == getattr(a, nom) for nom in entiers + booleens if nom not in sauf]

    def lu_journal(s):
        return si(s.mj, s.xj, s.rj)

    def lu_second(s):
        return si(s.md, s.xd, s.rd)

    def rang(s):
        return si(lu_journal(s) >= lu_second(s), lu_journal(s), lu_second(s))

    def valide(s):
        return ou(et(s.vj, ou(non(s.mj), s.lj)), et(s.vf, non(s.mf)))

    def impair(x):
        return x % 2 == 1

    def doute(s):
        return et(s.mj, s.md)

    def autorisee(s):
        return et(s.phase == 0, non(valide(s)), non(impair(rang(s))), garde("DOUTE_BLOQUE", non(doute(s))))

    def invariant(s):
        parti = z3.And([s.phase != p for p in (4, 5, 6, 7)])
        return et(
            s.phase >= 0, s.phase <= 9, s.phase != 8, s.effets >= 0, s.effets <= 1, s.rj >= 0, s.rd >= 0,
            z3.Implies(s.mj, et(s.xj >= 0, s.xj <= s.rj)), z3.Implies(s.md, et(s.xd >= 0, s.xd <= s.rd)),
            z3.Implies(ou(s.vj, s.vf), s.effets == 1),
            ou(parti, s.effets == 1), z3.Implies(ou([s.phase == p for p in (1, 2, 3, 9)]), s.effets == 0),
            z3.Implies(ou([s.phase == p for p in (1, 2, 3, 7)]), et(impair(s.n), s.n >= 1)),
            z3.Implies(ou([s.phase == p for p in (2, 3, 7)]), s.rj == s.n), z3.Implies(s.phase == 3, s.rd == s.n),
            z3.Implies(s.phase == 9, s.n >= 0),
            # Effet fait : tout journal intact dit que l'étape est partie, et ce qu'on lit de l'autre ne dément pas.
            z3.Implies(et(s.effets == 1, non(s.mj)), et(impair(s.rj), s.rj >= lu_second(s))),
            z3.Implies(et(s.effets == 1, non(s.md)), et(impair(s.rd), s.rd >= lu_journal(s))))

    effet_permis = ou(a.phase == 3, *([a.phase == 2] if "DEUX_EXEMPLAIRES" in sans else []),
                      *([a.phase == 1] if "DEPART_AVANT_EFFET" in sans else []), z3.BoolVal(False, ctx))
    hors_doute = garde("REPARATION_HORS_DOUTE", non(doute(a)))
    pair_suivant = si(impair(rang(a)), rang(a) + 1, rang(a) + 2)
    impair_suivant = si(impair(rang(a)), rang(a) + 2, rang(a) + 1)
    if "CONSTAT_TRACE" in sans:
        constat_journal = [b.phase == 4, b.rj == 0, b.rd == 0, non(b.mj), non(b.md), non(b.vj),
                           *reste("phase", "rj", "rd", "mj", "md", "vj", "xj", "xd")]
    else:
        constat_journal = [b.phase == 7, b.n == impair_suivant, b.rj == b.n, non(b.mj), non(b.vj),
                           *reste("phase", "n", "rj", "mj", "vj", "xj")]
    evenements = {
        "AUTORISER": [autorisee(a), b.phase == 1, b.n == rang(a) + 1, *reste("phase", "n")],
        "DEPART_JOURNAL": [a.phase == 1, b.phase == 2, b.rj == a.n, b.xj >= 0, b.xj <= a.n,
                           *reste("phase", "rj", "xj")],
        "DEPART_DOUBLE": [a.phase == 2, b.phase == 3, b.rd == a.n, b.xd >= 0, b.xd <= a.n,
                          *reste("phase", "rd", "xd")],
        "EFFET": [effet_permis, b.phase == 4, b.effets == a.effets + 1, *reste("phase", "effets")],
        "JALON_FICHIER": [a.phase == 4, b.phase == 5, b.vf, non(b.mf), *reste("phase", "vf", "mf")],
        "JALON_JOURNAL": [a.phase == 5, b.phase == 6, b.vj, *reste("phase", "vj", "lj")],
        "ARRET": [b.phase == 0, *reste("phase", "n")],
        "DEGAT": [z3.Implies(a.mj, b.mj), z3.Implies(a.md, b.md), z3.Implies(a.mf, b.mf),
                  z3.Implies(b.mj, et(b.xj >= 0, b.xj <= lu_journal(a))),
                  z3.Implies(b.md, et(b.xd >= 0, b.xd <= lu_second(a))), *reste("mj", "md", "mf", "xj", "xd", "lj")],
        "REPARER_JOURNAL": [a.phase == 0, hors_doute, b.rj == rang(a), b.vj == valide(a), non(b.mj),
                            *reste("rj", "vj", "mj", "xj")],
        "REPARER_DEPARTS": [a.phase == 0, hors_doute, b.rd == rang(a), non(b.md), *reste("rd", "md", "xd")],
        "REPARER_FICHIER": [a.phase == 0, hors_doute, b.vf == valide(a), non(b.mf), *reste("vf", "mf")],
        # L'appelant a vérifié au dehors : l'effet n'a pas eu lieu (abandon), ou il a eu lieu (constat).
        "ABANDON_JOURNAL": [a.phase == 0, non(valide(a)), ou(impair(rang(a)), doute(a)), a.effets == 0, b.phase == 9,
                            b.n == pair_suivant, b.rj == b.n, non(b.mj), non(b.vj),
                            *reste("phase", "n", "rj", "mj", "vj", "xj")],
        "ABANDON_DOUBLE": [a.phase == 9, b.phase == 0, b.rd == a.n, non(b.md), *reste("phase", "rd", "md", "xd")],
        "CONSTAT": [a.phase == 0, non(valide(a)), impair(rang(a)), non(doute(a)), a.effets == 1, b.phase == 4,
                    *reste("phase")],
        "CONSTAT_JOURNAL": [a.phase == 0, non(valide(a)), doute(a), a.effets == 1, *constat_journal],
        "CONSTAT_DOUBLE": [a.phase == 7, b.phase == 4, b.rd == a.n, non(b.md), *reste("phase", "rd", "md", "xd")],
    }
    if "CONSTAT_TRACE" in sans:
        del evenements["CONSTAT_DOUBLE"]
    depart = [a.phase == 0, a.effets == 0, a.rj == 0, a.rd == 0, *(non(getattr(a, nom)) for nom in booleens)]
    intact = [non(a.mj), non(a.md), non(a.mf)]
    recherches = {
        "ORIGINE": (depart, [non(invariant(a))]),
        **{f"CONSERVATION/{nom}": ([invariant(a), *termes], [non(invariant(b))])
           for nom, termes in evenements.items()},
        "PAS_DE_DOUBLE_EFFET": ([invariant(a), a.effets == 1], [autorisee(a)]),
        "ACQUIS_REEL": ([invariant(a), valide(a)], [a.effets != 1]),
        "UN_EXEMPLAIRE_SUFFIT": ([invariant(a), a.vj, a.vf, non(et(a.mj, a.mf))], [non(valide(a))]),
        "REPRISE_SEULE": ([invariant(a), *intact, a.phase == 0, a.rj == a.rd, non(impair(a.rj)), non(a.vj),
                           non(a.vf)], [non(autorisee(a))]),
    }
    solveur, theoremes, defauts = z3.SimpleSolver(ctx=ctx), {}, []
    solveur.set("timeout", 5_000)
    for nom, (hypotheses, faute) in recherches.items():
        solveur.push()
        solveur.add(*hypotheses)
        possible = solveur.check() == z3.sat             # des hypothèses contradictoires ne prouvent rien
        solveur.add(*faute)
        theoremes[nom] = _chercher(solveur) if possible else INDETERMINE
        solveur.pop()
        if theoremes[nom] != UNSAT:
            defauts.append(nom)
    return {"statut": PROTOCOLE_REFUTE_Z3 if defauts else PROTOCOLE_CERTIFIE_Z3, "theoremes": theoremes,
            "refutes": defauts, "gardes_retirees": sorted(sans)}


# ----------------------------------------------------------------------------------------------- exécution durable
class _VerrouFichier:
    """Un seul écrivain à la fois, tous processus confondus ; le système le rend si le programme meurt."""

    def __init__(self, chemin: Path):
        self.flux = open(chemin, "a+b")                  # noqa: SIM115 : tenu ouvert tant que l'exécution l'est

    def prendre(self) -> bool:
        try:
            if os.name == "nt":
                import msvcrt
                self.flux.seek(0)
                msvcrt.locking(self.flux.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.flux.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def rendre(self) -> None:
        if os.name == "nt":                              # Windows rend un verrou à la fermeture, mais sans dire quand
            import msvcrt
            with contextlib.suppress(OSError):
                self.flux.seek(0)
                msvcrt.locking(self.flux.fileno(), msvcrt.LK_UNLCK, 1)
        self.flux.close()


def _dossier_execution(execution: str, dossier) -> Path:
    chemin = (Path(dossier) if dossier is not None else dossier_par_defaut()) / _nom_execution(execution)
    if not chemin.is_dir():
        raise ExecutionInconnue(f"aucune exécution « {execution} »")
    return chemin


def _signataire(cle: bytes | None, creer: bool = False) -> Signataire:
    return Signataire(cle if cle is not None else charger_cle(creer))


def creer_execution(execution: str, etapes: list, etat: dict | None = None, *, dossier=None, cle: bytes | None = None,
                    durable: bool = True, conserver: int = CONSERVER, horloge: Callable = _maintenant) -> str:
    """Inscrit le plan et l'état initial, d'un seul geste : un dossier d'exécution existe en entier ou pas du tout.
    Rend l'empreinte de tête."""
    etapes, racine = lire_etapes(etapes), Path(dossier) if dossier is not None else dossier_par_defaut()
    chemin = racine / _nom_execution(execution)
    if type(conserver) is not int or not 1 <= conserver <= MAX_ETAPES:
        raise ErreurTaureau(f"conserver : entier de 1 à {MAX_ETAPES}")
    deja = f"l'exécution « {execution} » existe déjà : la reprendre, ou prendre un autre nom"
    if chemin.exists():
        raise ExecutionExistante(deja)
    initial, texte = _normaliser(etat if etat is not None else {}, "etat")
    signataire = _signataire(cle, creer=True)
    commun = {"execution": execution, "naissance": secrets.token_hex(8), "plan_sha256": empreinte_plan(etapes),
              "total": len(etapes), "index": 0, "nom": NOM_ORIGINE, "generation": 0, "hash_precedent": GENESE,
              "horodatage": horloge()}
    origine = _composer(
        {**commun, "genre": JALON, "effet": AUCUN, "origine": DECLAREE, "plancher": 0, "cle_idempotence": "",
         "etat_sha256": _sha256(texte)},
        _canonique({"etapes": [e.fiche() for e in etapes], "etat": initial, "conserver": conserver}), signataire)
    ouverture = _composer({**commun, "genre": OUVERTURE, "tentative": 0}, "{}", signataire)
    racine.mkdir(parents=True, exist_ok=True)
    chantier = racine / f".creation-{secrets.token_hex(6)}"
    chantier.mkdir()
    try:
        for nom, contenu in ((JOURNAL, _texte_ligne(origine, JOURNAL, 0, signataire)),
                             (DEPARTS, _texte_ligne(ouverture, DEPARTS, 0, signataire)),
                             ("jalon-000000.json", _texte_piece(origine, texte) + "\n"), (VERROU, "")):
            _ecrire(chantier / nom, _octets(contenu), durable)
        if durable:
            _synchroniser_dossier(chantier)

        def poser() -> None:
            if chemin.exists():                          # créée entre-temps par un autre programme
                raise ExecutionExistante(deja)
            os.rename(chantier, chemin)

        try:
            _insister(poser)
        except OSError as exc:
            if chemin.exists():
                raise ExecutionExistante(deja) from exc
            raise
    except Exception:
        shutil.rmtree(chantier, ignore_errors=True)
        raise
    if durable:
        _synchroniser_dossier(racine)
    return origine.empreinte


class ExecutionDurable:
    """Une exécution ouverte, tenue par un verrou. À l'ouverture : examen, réparation, preuve Z3 ; `reprise` en garde
    le compte rendu. Ensuite, `derouler` enchaîne les étapes, ou l'appelant les mène avec `departir`, `jalonner` et
    `abandonner`."""

    def __init__(self, execution: str, etapes: list | None = None, *, dossier=None, cle: bytes | None = None,
                 durable: bool = True, attente_s: float = ATTENTE_VERROU_S, tete_attendue: str | None = None,
                 complet: bool = True, sonde: Callable | None = None, horloge: Callable = _maintenant):
        self.dossier = _dossier_execution(execution, dossier)
        self.execution, self.durable, self.horloge, self._sonde = execution, durable, horloge, sonde
        self._signataire, self._garde = _signataire(cle), threading.RLock()
        self._flux, self._rangs, self._rompue = {}, {}, None
        self._verrou, limite = _VerrouFichier(self.dossier / VERROU), time.monotonic() + attente_s
        while not self._verrou.prendre():
            if time.monotonic() >= limite:
                self._verrou.rendre()
                raise ExecutionOccupee(f"l'exécution « {execution} » est tenue par un autre programme")
            time.sleep(0.01)
        try:
            self._charger(lire_etapes(etapes) if etapes is not None else None, complet, tete_attendue)
        except BaseException:
            self.fermer()
            raise

    # ------------------------------------------------------------------------------------------ ouverture
    def _charger(self, etapes: list | None, complet: bool, tete_attendue: str | None) -> None:
        if prouver_protocole()["statut"] != PROTOCOLE_CERTIFIE_Z3:
            raise ErreurTaureau("le protocole d'écriture n'est pas prouvé sur ce poste : aucune reprise")
        anomalies, reparations = None, []
        self._generation_plancher = 0
        for passe in range(4):
            examen = examiner(self.dossier, self.execution, self._signataire, etapes, complet or passe > 0,
                              tete_attendue)
            motif = decider(examen)
            anomalies = examen.anomalies if anomalies is None else anomalies
            a_faire = (examen.abimes or examen.a_refaire or examen.journaux_a_refaire
                       or examen.sain < examen.atteste)
            # Dans le doute, ne rien réécrire : des journaux remis à neuf feraient croire que rien n'est parti.
            if not a_faire or motif not in (None, EFFET_INCERTAIN) or (motif and not examen.journaux_fiables):
                break
            reparations += self._reparer(examen)
        else:
            raise ErreurTaureau(f"{self.execution} : les réparations ne tiennent pas, le dossier change pendant la "
                                "reprise")
        for nom in examen.provisoires:
            with contextlib.suppress(OSError):
                (self.dossier / nom).unlink()
                reparations.append({"action": "PROVISOIRE_RETIRE", "fichier": nom})
        for index in examen.surplus:
            self._elaguer(index)
        self.etapes, self.total, self.examen, self.motif = examen.etapes, examen.total, examen, motif
        self.index, self._etat_texte, self._etat = examen.sain, examen.etat, json.loads(examen.etat)
        self.tete, self._parti, self._tentative = examen.tete, bool(examen.ouvert), examen.tentative
        self._acquis = {index: piece.entete["apport_sha256"] for index, piece in examen.pieces.items()}
        self._rang_de = {etape.nom: rang for rang, etape in enumerate(self.etapes, 1)}
        self._generation = max([self._generation_plancher, *(p.entete["generation"] for p in examen.pieces.values())])
        preuve = prouver_reprise(examen.maillons(), examen.atteste, examen.sain + 1, examen.ouvert,
                                 examen.journaux_fiables, examen.total, examen.uniques, _sha256(examen.etat),
                                 examen.etat_annonce, tete_attendue)
        self.reprise = self._rapporter(examen, preuve, anomalies, reparations)
        self.motif = self.reprise["motif"]

    def _rapporter(self, examen: Examen, preuve: dict, anomalies: list, reparations: list) -> dict:
        motif = self.motif
        if preuve["statut"] in (PREUVE_INDETERMINEE, DIVERGENCE_PREUVE):
            motif = preuve["statut"]
        elif (motif is None) != (preuve["statut"] == REPRISE_CERTIFIEE_Z3):
            motif = DIVERGENCE_PREUVE
        statut = REPRISE_BLOQUEE_Z3 if motif else REPRISE_SOUS_RESERVE_Z3 if examen.lacunes else REPRISE_CERTIFIEE_Z3
        repli = next((r for r in reparations if r["action"] == "REPLI"), None)
        certificat = {
            "schema": SCHEMA, "version": VERSION, "execution": self.execution, "naissance": examen.naissance,
            "plan_sha256": examen.plan_sha256, "etapes": examen.total, "statut": statut, "motif": motif,
            "derniere_etape_attestee": examen.atteste, "dernier_jalon_sain": examen.sain,
            "tete": examen.tete, "etat_sha256": _sha256(examen.etat), "lacunes": examen.lacunes,
            "alterations": sum(a["nature"] == ALTERATION for a in anomalies),
            "a_recalculer": repli["a_recalculer"] if repli else [], "preuve_z3": preuve,
            "protocole_z3": prouver_protocole()["statut"]}
        certificat["empreinte_sha256"] = _sha256(_canonique(certificat))
        return {"statut": statut, "motif": motif, "que_faire": QUE_FAIRE.get(motif), "execution": self.execution,
                "acquises": examen.sain, "total": examen.total,
                "terminee": motif is None and examen.sain == examen.total, "prochaine": self.prochaine(),
                "anomalies": anomalies, "reparations": reparations, "certificat": certificat}

    def _ecarter(self, nom: str, copier: bool = False) -> None:
        """Met une pièce en quarantaine : rien de ce qui a été écarté n'est détruit."""
        quarantaine, source = self.dossier / QUARANTAINE, self.dossier / nom
        quarantaine.mkdir(exist_ok=True)
        cible = quarantaine / f"{datetime.now(UTC):%Y%m%dT%H%M%S%f}-{secrets.token_hex(3)}-{nom}"
        with contextlib.suppress(FileNotFoundError):
            _insister(lambda: shutil.copyfile(source, cible) if copier else os.replace(source, cible))

    def _reparer(self, examen: Examen) -> list:
        """Remet les deux exemplaires d'accord avec ce que l'examen a prouvé. Chaque geste est atomique et le tout
        peut être interrompu : la reprise suivante refait le même examen."""
        actions = []
        for index in examen.abimes:
            self._ecarter(f"jalon-{index:06d}.json")
            actions.append({"action": "JALON_ECARTE", "index": index})
        journaux = list(examen.journaux_a_refaire)
        if examen.sain < examen.atteste:                 # état perdu en double, et rien d'unique après : on recalcule
            perdus = range(examen.sain + 1, examen.atteste + 1)
            for index in perdus:
                self._ecarter(f"jalon-{index:06d}.json")
            self._generation_plancher = 1 + max(
                piece.entete["generation"] for piece in (*examen.pieces.values(), *examen.departs))
            journaux = [JOURNAL, DEPARTS]
            actions.append({"action": "REPLI", "index": examen.sain,
                            "a_recalculer": [examen.etapes[index - 1].nom for index in perdus]})
        courant = None
        for index in range(min(examen.a_refaire, default=0), examen.sain + 1) if examen.a_refaire else ():
            if index in examen.etats:
                courant = json.loads(examen.etats[index])
            elif index not in examen.reconstructibles:
                courant = None
            else:
                if courant is None:                      # premier indice : partir du jalon sain qui le précède
                    base = max(i for i in examen.etats if i < index)
                    courant = json.loads(examen.etats[base])
                    for rang in range(base + 1, index):
                        courant.update(json.loads(examen.pieces[rang].apport))
                courant.update(json.loads(examen.pieces[index].apport))
            if index in examen.a_refaire:
                texte, piece = _canonique(courant), examen.pieces[index]
                if _sha256(texte) != piece.entete["etat_sha256"]:
                    raise ErreurTaureau(f"{self.execution} : l'état refait de l'étape {index} n'est pas l'annoncé")
                _ecrire_atomique(self.dossier / f"jalon-{index:06d}.json", _octets(_texte_piece(piece, texte) + "\n"),
                                 self.durable)
                actions.append({"action": "JALON_REFAIT", "index": index})
        for nom in journaux:
            self._refaire_journal(nom, examen)
            actions.append({"action": "JOURNAL_REFAIT", "fichier": nom})
        return actions

    def _refaire_journal(self, nom: str, examen: Examen, ajout: Piece | None = None) -> None:
        mouvements = [piece for piece in examen.departs if piece.index <= examen.sain + 1]
        if examen.sain < examen.atteste:
            mouvements = [piece for piece in mouvements if piece.index <= examen.sain]
        mouvements += [ajout] if ajout else []
        if nom == JOURNAL:
            jalons = [piece for index, piece in examen.pieces.items() if index <= examen.sain]
            pieces = sorted([*mouvements, *jalons],
                            key=lambda p: (p.index, p.genre == JALON, p.rang_depart if p.genre != JALON else 0))
        else:
            entete = {"execution": self.execution, "naissance": examen.naissance, "plan_sha256": examen.plan_sha256,
                      "total": examen.total, "index": 0, "nom": NOM_ORIGINE, "generation": 0,
                      "hash_precedent": GENESE, "horodatage": self.horloge(), "genre": OUVERTURE, "tentative": 0}
            pieces = [_composer(entete, "{}", self._signataire), *mouvements]
        self._fermer_flux(nom)
        self._ecarter(nom, copier=True)
        contenu = "".join(_texte_ligne(piece, nom, rang, self._signataire) for rang, piece in enumerate(pieces))
        _ecrire_atomique(self.dossier / nom, _octets(contenu), self.durable)
        self._rangs[nom] = len(pieces)

    # ------------------------------------------------------------------------------------------- écriture
    def _point(self, moment: str) -> None:
        if self._sonde is not None:
            self._sonde(self.index + 1, moment)

    @contextlib.contextmanager
    def _ecriture(self):
        """Une écriture interrompue laisse le disque dans un état que seule une réouverture sait lire."""
        try:
            yield
        except BaseException as exc:
            self._rompue = f"écriture interrompue ({type(exc).__name__})"
            raise

    def _exiger_ouverte(self) -> None:
        if self._rompue:
            raise ErreurTaureau(f"exécution « {self.execution} » à rouvrir : {self._rompue}")

    def _ajouter(self, nom: str, piece: Piece, durable: bool) -> None:
        if nom not in self._flux:
            chemin = self.dossier / nom
            if nom not in self._rangs:
                self._rangs[nom] = _lire_octets(chemin).count(b"\n")
            self._flux[nom] = _insister(functools.partial(open, chemin, "ab", buffering=0))      # clos par `fermer`
        ligne = _octets(_texte_ligne(piece, nom, self._rangs[nom], self._signataire))
        if self._flux[nom].write(ligne) != len(ligne):
            raise OSError("disque plein : ligne de journal inachevée")
        if durable:
            os.fsync(self._flux[nom].fileno())
        self._rangs[nom] += 1

    def _entete(self, genre: str, index: int) -> dict:
        return {"execution": self.execution, "naissance": self.examen.naissance,
                "plan_sha256": self.examen.plan_sha256, "total": self.total, "genre": genre,
                "index": index, "nom": self.etapes[index - 1].nom,
                "generation": self._generation, "hash_precedent": self.tete, "horodatage": self.horloge()}

    def _elaguer(self, index: int) -> None:
        with contextlib.suppress(OSError):               # tenu par un lecteur : la prochaine ouverture le retirera
            (self.dossier / f"jalon-{index:06d}.json").unlink()

    def _exiger_suivante(self, nom: str) -> int:
        """Rang de l'étape `nom`, qui doit être la prochaine et pouvoir être menée."""
        self._exiger_ouverte()
        rang = self._rang_de.get(nom)
        if rang is None:
            raise ErreurTaureau(f"aucune étape « {nom} » dans le plan")
        if rang > self.index + 1:
            raise ErreurTaureau(f"étape attendue : « {self.etapes[self.index].nom} » (rang {self.index + 1}), et non "
                                f"« {nom} »")
        return rang

    @property
    def _doute_levable(self) -> bool:
        """L'appelant peut trancher : seul manque de savoir si la prochaine étape a eu lieu."""
        return self.motif in (EFFET_INCERTAIN, JOURNAUX_PERDUS)

    def _tracer(self, genre: str, index: int, **champs) -> None:
        """Inscrit un départ ou un abandon dans les deux journaux, l'un après l'autre, avant tout effet."""
        piece = _composer({**self._entete(genre, index), "tentative": self._tentative, **champs}, "{}",
                          self._signataire)
        refaire = self.motif is not None and not self.examen.journaux_fiables
        with self._ecriture():
            for nom, moment in ((JOURNAL, "depart_journal"), (DEPARTS, "depart_double")):
                if refaire:
                    self._refaire_journal(nom, self.examen, piece)
                else:
                    self._ajouter(nom, piece, self.durable)
                if genre == DEPART:
                    self._point(moment)

    def departir(self, nom: str) -> dict:
        """À appeler avant un effet unique. Au retour, le départ est sur le disque en deux exemplaires."""
        with self._garde:
            rang = self._exiger_suivante(nom)
            if rang <= self.index:
                raise ErreurTaureau(f"étape « {nom} » déjà acquise : ne pas la relancer")
            if self._parti or self.motif is not None:
                raise RepriseBloquee(self.reprise if self.motif else {
                    "motif": EFFET_INCERTAIN, "que_faire": QUE_FAIRE[EFFET_INCERTAIN]})
            reponse = {"statut": DEPART_NON_REQUIS, "etape": nom, "index": rang, "tete": self.tete,
                       "cle_idempotence": self.contexte(rang).cle_idempotence}
            if self.etapes[rang - 1].effet == UNIQUE:
                self._tentative += 1
                self._tracer(DEPART, rang)
                self._parti = True
                reponse |= {"statut": DEPART_INSCRIT, "tentative": self._tentative}
            return reponse

    def abandonner(self, nom: str, raison: str = "") -> dict:
        """L'étape est partie, et l'appelant a vérifié que son effet n'a pas eu lieu : elle redevient à faire."""
        with self._garde:
            rang = self._exiger_suivante(nom)
            if not isinstance(raison, str) or len(raison) > MAX_RAISON:
                raise ErreurTaureau(f"raison : texte de {MAX_RAISON} caractères au plus")
            if rang <= self.index:
                raise ErreurTaureau(f"étape « {nom} » déjà acquise : elle ne s'abandonne pas")
            if self.motif is not None and not self._doute_levable:
                raise RepriseBloquee(self.reprise)
            if not self._parti and self.motif is None:
                raise ErreurTaureau(f"étape « {nom} » : aucun départ inscrit, rien à abandonner")
            self._tentative += not self._parti
            self._tracer(ABANDON, rang, raison=raison)
            self._parti, self.motif = False, None
            return {"statut": ABANDON_INSCRIT, "etape": nom, "index": rang, "tentative": self._tentative,
                    "tete": self.tete}

    def jalonner(self, nom: str, apport: dict | None = None, origine: str = DECLAREE) -> dict:
        """Inscrit l'étape comme acquise et ajoute `apport` à l'état. Rejouée avec le même apport, ne fait rien."""
        with self._garde:
            rang = self._exiger_suivante(nom)
            ajout, texte_apport = _normaliser(apport if apport is not None else {}, f"étape {nom}, résultat")
            if rang <= self.index:
                if self._acquis.get(rang) != _sha256(texte_apport):
                    raise JalonDivergent(f"étape « {nom} » déjà acquise avec un autre résultat : le premier fait foi")
                return self._recu(JALON_DEJA_ACQUIS, rang)
            if self.motif is not None and not self._doute_levable:
                raise RepriseBloquee(self.reprise)
            etape = self.etapes[rang - 1]
            douteux = self.motif is not None and not self.examen.journaux_fiables
            if etape.effet == UNIQUE and not self._parti and not douteux:
                raise ErreurTaureau(f"étape « {nom} » à effet unique : inscrire son départ avant d'agir")
            nouvel_etat = {**self._etat, **ajout}
            texte = _canonique(nouvel_etat)
            if len(texte) > MAX_ETAT:
                raise ErreurTaureau(f"état : {MAX_ETAT} caractères au plus, {len(texte)} après « {nom} » ; garder "
                                    "les données dans des fichiers et leurs chemins dans l'état")
            if douteux:                                  # l'appelant répond du passé : les journaux repartent de là
                self._tentative += 1
                if etape.effet == UNIQUE:
                    self._tracer(DEPART, rang)
                else:
                    with self._ecriture():
                        for journal in (JOURNAL, DEPARTS):
                            self._refaire_journal(journal, self.examen)
            conserver = self.examen.conserver
            piece = _composer(
                {**self._entete(JALON, rang), "effet": etape.effet, "origine": origine, "etat_sha256": _sha256(texte),
                 "plancher": max(0, rang - conserver + 1), "cle_idempotence": self.contexte(rang).cle_idempotence},
                texte_apport, self._signataire)
            with self._ecriture():
                chemin = self.dossier / f"jalon-{rang:06d}.json"
                provisoire = chemin.with_name(chemin.name + ".tmp")
                # Le jalon en place, l'étape est acquise, même si le programme meurt ici. La ligne synchronisée la
                # rend sûre aussi contre une coupure de courant : le fichier, lui, n'est synchronisé que de loin en
                # loin (un renommage n'est pas synchronisable sous Windows), et se refait à partir du journal.
                espace = self.durable and rang % max(1, conserver // 2) == 0
                _ecrire(provisoire, _octets(_texte_piece(piece, texte) + "\n"), espace)
                self._point("jalon_provisoire")
                _remplacer(provisoire, chemin, espace)
                self._point("jalon_fichier")
                self._ajouter(JOURNAL, piece, self.durable)
                self._point("jalon_journal")
            if rang - conserver > 0:
                self._elaguer(rang - conserver)
            self.index, self.tete, self._etat, self._etat_texte = rang, piece.empreinte, nouvel_etat, texte
            self._acquis[rang] = piece.entete["apport_sha256"]
            self._parti, self._tentative, self.motif = False, 0, None
            return self._recu(JALON_INSCRIT, rang)

    def _recu(self, statut: str, rang: int) -> dict:
        return {"statut": statut, "etape": self.etapes[rang - 1].nom, "index": rang, "total": self.total,
                "tete": self.tete, "etat_sha256": _sha256(self._etat_texte), "terminee": self.index == self.total,
                "prochaine": self.prochaine()}

    # ------------------------------------------------------------------------------------------- lecture
    @property
    def etat(self) -> dict:
        """Copie de l'état après la dernière étape acquise."""
        return json.loads(self._etat_texte)

    def contexte(self, rang: int) -> Contexte:
        etape = self.etapes[rang - 1]
        cle = cle_idempotence(self.execution, self.examen.plan_sha256, rang, etape.nom)
        return Contexte(self.execution, rang, self.total, etape.nom, cle, json.loads(_canonique(etape.parametres)))

    def prochaine(self) -> dict | None:
        if not 0 <= self.index < self.total:
            return None
        etape, contexte = self.etapes[self.index], self.contexte(self.index + 1)
        return {"index": contexte.index, **etape.fiche(), "cle_idempotence": contexte.cle_idempotence}

    # ---------------------------------------------------------------------------------------- déroulement
    def derouler(self, etapes: list) -> dict:
        """Mène les étapes restantes dans l'ordre. S'arrête à la première erreur, ou à un doute que `constater` ne
        lève pas. Rend un bilan ; ne lève que pour un usage interdit ou un arrêt demandé (Ctrl-C)."""
        etapes = lire_etapes(etapes)
        _comparer_plans(etapes, self.examen.plan_sha256, self.etapes)
        if sans := next((e.nom for e in etapes[max(0, self.index):] if e.fonction is None), None):
            raise ErreurTaureau(f"étape « {sans} » : aucune fonction à exécuter")
        acquises = [etape.nom for etape in etapes[:max(0, self.index)]]
        executees, constatees, erreur = [], [], None

        def bilan(statut: str) -> dict:
            incertaine = self._parti or self.motif is not None
            return {"statut": statut, "execution": self.execution, "acquises_avant": acquises, "executees": executees,
                    "constatees": constatees, "arret": self.prochaine(), "effet_incertain": incertaine,
                    "erreur": erreur, "etat": self.etat, "tete": self.tete, "reprise": self.reprise}

        while self.index < self.total:
            etape = etapes[self.index]
            try:
                if self.motif is not None:
                    constat = None
                    if self._doute_levable and etape.constater is not None:
                        constat = etape.constater(self.etat, self.contexte(self.index + 1))
                    if constat is None:
                        return bilan(BLOQUEE)
                    if constat is EFFET_ABSENT:
                        self.abandonner(etape.nom, "constat : l'effet n'a pas eu lieu")
                    else:
                        self.jalonner(etape.nom, constat, CONSTATEE)
                        constatees.append(etape.nom)
                    continue
                self._point("autorisee")
                self.departir(etape.nom)
                apport = etape.fonction(self.etat, self.contexte(self.index + 1))
                self._point("effet")
                self.jalonner(etape.nom, apport, EXECUTEE)
                executees.append(etape.nom)
            except EffetNonCommis as exc:
                erreur = {"etape": etape.nom, "type": type(exc).__name__, "message": str(exc)[:MAX_RAISON]}
                if self._parti:
                    self.abandonner(etape.nom, erreur["message"])
                return bilan(EN_ECHEC)
            except Exception as exc:  # noqa: BLE001 : l'étape est un code quelconque, son erreur va dans le bilan
                erreur = {"etape": etape.nom, "type": type(exc).__name__, "message": str(exc)[:MAX_RAISON]}
                return bilan(EN_ECHEC)
        return bilan(BLOQUEE if self.motif is not None else TERMINEE)

    def _fermer_flux(self, nom: str) -> None:
        if flux := self._flux.pop(nom, None):
            flux.close()

    def fermer(self) -> None:
        self._rompue = self._rompue or "fermée"
        for nom in tuple(self._flux):
            self._fermer_flux(nom)
        self._verrou.rendre()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_) -> None:
        self.fermer()


def executer_durable(execution: str, etapes: list, etat: dict | None = None, *, dossier=None,
                     cle: bytes | None = None, durable: bool = True, conserver: int = CONSERVER, **options) -> dict:
    """Crée l'exécution, ou la reprend là où elle s'est arrêtée, et la mène au bout. Relancer le même appel après une
    panne suffit. Rend un bilan : TERMINEE, EN_ECHEC ou BLOQUEE."""
    etapes = lire_etapes(etapes)
    with contextlib.suppress(ExecutionExistante):
        creer_execution(execution, etapes, etat, dossier=dossier, cle=cle, durable=durable, conserver=conserver)
    with ExecutionDurable(execution, etapes, dossier=dossier, cle=cle, durable=durable, **options) as ouverte:
        initial = ouverte.examen.etat_initial_sha256
        if etat is not None and initial is not None and _sha256(_normaliser(etat, "etat")[1]) != initial:
            raise PlanDifferent(f"l'exécution « {execution} » est partie d'un autre état initial : prendre un autre "
                                "nom")
        return ouverte.derouler(etapes)


def verifier_certificat(certificat) -> bool:
    """Le certificat est-il intact et cohérent avec lui-même ?"""
    if not isinstance(certificat, dict):
        return False
    corps = {cle: valeur for cle, valeur in certificat.items() if cle != "empreinte_sha256"}
    try:
        intact = _egal(certificat.get("empreinte_sha256"), _sha256(_canonique(corps)))
        prouve = set(corps["preuve_z3"]["theoremes"].values()) == {UNSAT}
        return intact and (corps["statut"] == REPRISE_BLOQUEE_Z3 or prouve)
    except (ErreurTaureau, KeyError, TypeError, AttributeError):
        return False


def verifier_execution(execution: str, etapes: list | None = None, *, dossier=None, cle: bytes | None = None,
                       tete_attendue: str | None = None) -> dict:
    """Contrôle toutes les pièces sans rien écrire dans les jalons ni les journaux. Pendant une exécution, la lecture
    n'est pas figée : elle est refaite tant qu'un écart peut venir d'une écriture en cours."""
    chemin, signataire = _dossier_execution(execution, dossier), _signataire(cle)
    etapes = lire_etapes(etapes) if etapes is not None else None
    verrou = _VerrouFichier(chemin / VERROU)
    try:
        active = not verrou.prendre()
        for essai in range(5 if active else 1):
            examen = examiner(chemin, execution, signataire, etapes, True, tete_attendue)
            alterations = [a for a in examen.anomalies if a["nature"] == ALTERATION]
            if not alterations:
                break
            time.sleep(0.01 * 2 ** essai if active else 0)
    finally:
        verrou.rendre()
    motif = decider(examen)
    return {"statut": ALTERATION_DETECTEE if alterations or motif in (RETOUR_ARRIERE, CHAINAGE_ROMPU,
                                                                      JALONS_CONTRADICTOIRES, ETAT_DIVERGENT)
            else JALONS_INTEGRES, "execution": execution, "active": active, "acquises": examen.sain,
            "attestees": examen.atteste, "total": examen.total, "tete": examen.tete,
            "etat_sha256": _sha256(examen.etat), "anomalies": examen.anomalies, "lacunes": examen.lacunes,
            "reprise_possible": motif is None, "motif": motif, "que_faire": QUE_FAIRE.get(motif)}


# ----------------------------------------------------------------------------------------------- pannes simulées
def _plan_simulation(nombre: int, exterieur: Counter, cles: set, appels: Counter) -> list:
    """Étapes de synthèse, les trois sortes en alternance ; `exterieur` compte les effets vraiment produits."""
    def fonction(etat: dict, contexte: Contexte) -> dict:
        appels[contexte.index] += 1
        effet = EFFETS[(contexte.index - 1) % 3]
        if effet == UNIQUE or (effet == IDEMPOTENT and contexte.cle_idempotence not in cles):
            cles.add(contexte.cle_idempotence)
            exterieur[contexte.index] += 1
        return resultat(etat, contexte)

    def resultat(etat: dict, contexte: Contexte) -> dict:
        return {"somme": etat["somme"] + contexte.index ** 2,
                f"etape_{contexte.index}": _sha256(str(etat["somme"]))[:12]}

    def constater(etat: dict, contexte: Contexte):
        return resultat(etat, contexte) if exterieur[contexte.index] else EFFET_ABSENT

    return [Etape(f"etape {i}", EFFETS[(i - 1) % 3], fonction, {"rang": i}, "1", constater)
            for i in range(1, nombre + 1)]


def _abimer(dossier: Path, degat: str) -> None:
    """Dégâts d'essai sur le dernier jalon ou sur un journal."""
    nom = {"journal": JOURNAL, "departs": DEPARTS}.get(degat.split("_", 1)[0])
    cible = dossier / nom if nom else max(dossier.glob("jalon-*.json"))
    contenu = bytearray(cible.read_bytes())
    if degat.endswith("octet"):
        contenu[len(contenu) // 2] ^= 1
    elif degat.endswith("coupe"):
        del contenu[len(contenu) * 2 // 3:]
    elif degat.endswith("efface"):
        cible.unlink()
        return
    else:                                                # falsifié : état changé, empreintes refaites sans la clé
        objet = json.loads(contenu)
        objet["etat"]["somme"] = 10 ** 9
        objet["entete"]["etat_sha256"] = _sha256(_canonique(objet["etat"]))
        objet["hash_courant"] = _sha256(_canonique(objet["entete"]))
        contenu = _octets(_canonique(objet) + "\n")
    cible.write_bytes(contenu)


DEGATS = ("jalon_octet", "jalon_coupe", "jalon_efface", "jalon_falsifie", "journal_octet", "journal_coupe",
          "journal_efface", "departs_octet", "departs_coupe", "departs_efface")


def simuler_pannes(nombre: int = 12) -> dict:
    """Coupe une exécution de synthèse à chaque étape et à chaque moment de son écriture, puis abîme un exemplaire
    après chaque étape, dans un dossier temporaire ; compte les effets produits au dehors."""
    if type(nombre) is not int or not 3 <= nombre <= 200:
        raise ErreurTaureau("etapes : entier de 3 à 200")
    depart = time.perf_counter()
    scenarios = [(moment, None) for moment in MOMENTS] + [("autorisee", degat) for degat in DEGATS]
    lignes, arrets, cle = [], 0, secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(prefix="taureau-") as racine:
        temoin = executer_durable("temoin", _plan_simulation(nombre, Counter(), set(), Counter()), {"somme": 0},
                                  dossier=racine, cle=cle, durable=False)
        for rang, (moment, degat) in enumerate(scenarios):
            exterieur, appels, faits, detectes = Counter(), Counter(), set(), 0
            etapes = _plan_simulation(nombre, exterieur, set(), appels)
            tombees, acquis_rejoues = set(), 0

            def sonde(index: int, ici: str, moment=moment, tombees=tombees) -> None:
                if ici == moment and index not in tombees:
                    tombees.add(index)
                    raise PanneSimulee

            while True:
                avant, deja = appels.copy(), set(faits)
                try:
                    bilan = executer_durable(f"s{rang}", etapes, {"somme": 0}, dossier=racine, cle=cle, durable=False,
                                             sonde=sonde)
                except PanneSimulee:
                    bilan = None
                    arrets += 1
                acquis_rejoues += sum(appels[i] > avant[i] for i in deja)
                if bilan is not None:
                    break
                dossier = Path(racine) / f"s{rang}"
                faits = {int(_RE_JALON.match(chemin.name)[1]) for chemin in dossier.glob("jalon-*.json")} - {0}
                if degat:
                    _abimer(dossier, degat)
                    detectes += verifier_execution(f"s{rang}", dossier=racine, cle=cle)["anomalies"] != []
            attendus = {i: 1 for i in range(1, nombre + 1) if (i - 1) % 3}
            lignes.append({"moment": moment, "degat": degat, "arrets": len(tombees), "statut": bilan["statut"],
                           "etat_identique": bilan["etat"] == temoin["etat"],
                           "effets_doubles": sum(fois - 1 for fois in exterieur.values()),
                           "effets_manquants": len(attendus.keys() - exterieur.keys()),
                           "etapes_acquises_rejouees": acquis_rejoues,
                           "calculs_refaits": sum(appels.values()) - nombre,
                           "degats_detectes": detectes if degat else None})
    conforme = all(ligne["statut"] == TERMINEE and ligne["etat_identique"] and not ligne["effets_doubles"]
                   and not ligne["effets_manquants"] and not ligne["etapes_acquises_rejouees"]
                   and ligne["degats_detectes"] in (None, ligne["arrets"]) for ligne in lignes)
    return {"statut": "PANNES_SURMONTEES" if conforme else "DEFAUT_DE_REPRISE", "etapes": nombre, "arrets": arrets,
            "scenarios": lignes, "duree_ms": round((time.perf_counter() - depart) * 1e3, 1)}


# ----------------------------------------------------------------------------------------------------- outil MCP
def _objet_json(brut, quoi: str) -> dict:
    if isinstance(brut, str):
        if not brut.strip():
            return {}
        try:
            brut = json.loads(brut)
        except (ValueError, RecursionError):
            raise ErreurTaureau(f"{quoi} : JSON illisible") from None
    if not isinstance(brut, dict):
        raise ErreurTaureau(f"{quoi} : objet JSON attendu")
    return brut


def _porte_secret(texte: str) -> bool:
    try:
        import securite
    except ImportError:
        return False
    return bool(securite.masquer_secrets(texte)[1])


def _refuser_secret(objet, quoi: str) -> None:
    if _porte_secret(_canonique(objet)):
        raise ErreurTaureau(f"{quoi} : un secret y figure, et l'état est écrit en clair ; n'y mettre que son nom ou "
                            "sa référence dans le coffre")


def _lister(dossier: Path, signataire: Signataire | None) -> list:
    lignes = []
    for chemin in sorted(dossier.iterdir()) if dossier.is_dir() else ():
        if not chemin.is_dir() or not _RE_EXECUTION.match(chemin.name):
            continue
        try:
            examen = examiner(chemin, chemin.name, signataire, complet=False)
            motif = decider(examen)
            lignes.append({"execution": chemin.name, "acquises": examen.sain, "total": examen.total,
                           "terminee": examen.sain == examen.total and motif is None, "motif": motif})
        except (ErreurTaureau, _Alteration, OSError) as exc:
            lignes.append({"execution": chemin.name, "motif": "ILLISIBLE", "detail": str(exc)[:200]})
    return lignes


def _inspecter(execution: str, dossier, signataire: Signataire, details: int) -> dict:
    chemin = _dossier_execution(execution, dossier)
    examen = examiner(chemin, execution, signataire, complet=False)
    motif, lignes = decider(examen), []
    debut = max(0, min(examen.sain - details // 2, examen.total - details))
    for rang, etape in list(enumerate(examen.etapes, 1))[debut:debut + details]:
        piece = examen.pieces.get(rang)
        situation = ("ACQUISE" if rang <= examen.atteste else "INCERTAINE" if rang == examen.ouvert else "A_FAIRE")
        lignes.append({"index": rang, "nom": etape.nom, "effet": etape.effet, "situation": situation}
                      | ({"hash_courant": piece.empreinte, "horodatage": piece.entete["horodatage"],
                          "origine": piece.entete["origine"]} if piece else {}))
    return {"statut": "ETAT_LU", "execution": execution, "acquises": examen.sain, "attestees": examen.atteste,
            "total": examen.total, "terminee": motif is None and examen.sain == examen.total, "motif": motif,
            "que_faire": QUE_FAIRE.get(motif), "tete": examen.tete, "etat_sha256": _sha256(examen.etat),
            "etapes": lignes, "etapes_omises": examen.total - len(lignes)}


def gerer_checkpoint_taureau(mode: str = "etat", execution: str = "", etape: str = "", contenu_json="",
                             options_json="", dossier=None) -> dict:
    """Entrée de l'outil MCP ; voir `src/mcp_usine_gnj.py`."""
    if mode not in MODES:
        raise ErreurTaureau(f"mode : {', '.join(MODES)}")
    options, contenu = _objet_json(options_json, "options_json"), _objet_json(contenu_json, "contenu_json")
    if inconnues := set(options) - OPTIONS[mode]:
        raise ErreurTaureau(f"option inconnue en mode {mode} : {', '.join(sorted(inconnues))}")
    if contenu and mode not in ("creation", "jalon"):
        raise ErreurTaureau(f"contenu_json n'a pas de sens en mode {mode}")
    attendue = options.get("tete_attendue")
    if attendue is not None and not (isinstance(attendue, str) and re.fullmatch(r"[0-9a-f]{64}", attendue)):
        raise ErreurTaureau("tete_attendue : empreinte SHA-256 de 64 caractères attendue")
    if mode == "simulation":
        return simuler_pannes(options.get("etapes", 12))
    if mode == "etat":
        details = options.get("max_details", 50)
        if type(details) is not int or not 1 <= details <= 1_000:
            raise ErreurTaureau("max_details : entier de 1 à 1000")
        if execution:
            return _inspecter(execution, dossier, _signataire(None), details)
        racine = Path(dossier) if dossier is not None else dossier_par_defaut()
        vide = not racine.is_dir() or not any(c.is_dir() and _RE_EXECUTION.match(c.name) for c in racine.iterdir())
        return {"statut": "ETAT_LU", "executions": [] if vide else _lister(racine, _signataire(None))}
    if mode == "creation":
        if inconnus := set(contenu) - {"etapes", "etat"}:
            raise ErreurTaureau(f"contenu_json : champ inconnu {', '.join(sorted(inconnus))} ; `etapes` et `etat` "
                                "attendus")
        _refuser_secret(contenu, "contenu_json")
        etapes = lire_etapes(contenu.get("etapes"))
        tete = creer_execution(execution, etapes, contenu.get("etat"), dossier=dossier,
                               conserver=options.get("conserver", CONSERVER))
        return {"statut": "EXECUTION_CREEE", "execution": execution, "total": len(etapes), "tete": tete,
                "prochaine": {"index": 1, **etapes[0].fiche(), "cle_idempotence": cle_idempotence(
                    execution, empreinte_plan(etapes), 1, etapes[0].nom)}}
    if mode == "verification":
        return verifier_execution(execution, dossier=dossier, tete_attendue=attendue)
    if mode in ("depart", "jalon", "abandon") and not etape:
        raise ErreurTaureau(f"etape : nom de l'étape attendu en mode {mode}")
    if mode == "jalon":
        _refuser_secret(contenu, "contenu_json")
    with ExecutionDurable(execution, dossier=dossier, tete_attendue=attendue, complet=mode == "reprise") as ouverte:
        if mode == "depart":
            return ouverte.departir(etape)
        if mode == "abandon":
            return ouverte.abandonner(etape, options.get("raison", ""))
        if mode == "jalon":
            return ouverte.jalonner(etape, contenu)
        rendu, texte = dict(ouverte.reprise), ouverte._etat_texte
        inclure = options.get("inclure_etat", len(texte) <= MAX_ETAT_RENDU)
        if type(inclure) is not bool:
            raise ErreurTaureau("inclure_etat : booléen attendu")
        if inclure and not _porte_secret(texte):
            return rendu | {"etat": ouverte.etat}
        return rendu | {"etat_omis": "secret détecté" if inclure else f"{len(texte)} caractères",
                        "etat_cles": sorted(ouverte.etat)[:200], "etat_fichier": f"jalon-{ouverte.index:06d}.json"}


# ---------------------------------------------------------------------------------------------------------- banc
def _quantiles(mesures: list) -> dict:
    triees = sorted(mesures)
    return {"mediane_ms": round(triees[len(triees) // 2], 3), "p95_ms": round(triees[int(len(triees) * 0.95)], 3),
            "max_ms": round(triees[-1], 3)}


def _chronometrer(geste: Callable) -> float:
    depart = time.perf_counter()
    geste()
    return (time.perf_counter() - depart) * 1e3


def banc_taureau(nombre: int = 200, dossier=None) -> dict:
    """Coût d'un jalon et d'un départ, puis d'une reprise, sur le disque de ce poste."""
    cle, rendu = secrets.token_bytes(32), {"schema": SCHEMA, "budget_ms": BUDGET_MS, "etapes": nombre}
    rendu["preuve_protocole_ms"] = round(_chronometrer(prouver_protocole), 1)
    with tempfile.TemporaryDirectory(prefix="taureau-", dir=dossier) as racine:
        for durable in (True, False):
            for octets in (1_000, 100_000):
                nom = f"banc-{int(durable)}-{octets}"
                etapes = [Etape(f"e{i}", UNIQUE if i % 2 else AUCUN) for i in range(nombre)]
                creer_execution(nom, etapes, {"donnees": "x" * octets}, dossier=racine, cle=cle, durable=durable)
                jalons, departs = [], []
                with ExecutionDurable(nom, dossier=racine, cle=cle, durable=durable) as ouverte:
                    for rang, etape in enumerate(etapes):
                        if etape.effet == UNIQUE:
                            departs.append(_chronometrer(functools.partial(ouverte.departir, etape.nom)))
                        jalons.append(_chronometrer(functools.partial(ouverte.jalonner, etape.nom, {"rang": rang})))
                cle_banc = f"{'durable' if durable else 'sans_fsync'}_{octets // 1000}ko"
                rendu[cle_banc] = {"jalon": _quantiles(jalons), "depart": _quantiles(departs)}
        ouvrir = functools.partial(ExecutionDurable, dossier=racine, cle=cle)
        court = [Etape(f"e{i}", UNIQUE if i % 2 else AUCUN, lambda etat, contexte: {"rang": contexte.index})
                 for i in range(20)]
        executer_durable("court", court, dossier=racine, cle=cle)
        for quoi, nom, complet in (("reprise", "banc-1-1000", True), ("ouverture_rapide", "banc-1-1000", False),
                                   ("reprise_20", "court", True), ("ouverture_rapide_20", "court", False)):
            mesures, preuves = [], []
            for _ in range(20):
                depart = time.perf_counter()
                with ouvrir(nom, complet=complet) as ouverte:
                    mesures.append((time.perf_counter() - depart) * 1e3)
                    ex = ouverte.examen
                    preuves.append(_chronometrer(functools.partial(
                        prouver_reprise, ex.maillons(), ex.atteste, ex.sain + 1, ex.ouvert, ex.journaux_fiables,
                        ex.total, ex.uniques, _sha256(ex.etat), ex.etat_annonce)))
            rendu[quoi] = _quantiles(mesures)
            rendu[f"{quoi}_preuve_z3"] = _quantiles(preuves)
    rendu["conforme"] = rendu["durable_1ko"]["jalon"]["mediane_ms"] < BUDGET_MS
    return rendu


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Taureau crétois (v1.57) : points de reprise durables, signés et "
                                                    "prouvés par Z3.")
    analyseur.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    analyseur.add_argument("--simulation", action="store_true", help="coupe et abîme une exécution de synthèse")
    analyseur.add_argument("--etapes", type=int, help="nombre d'étapes du banc ou de la simulation")
    analyseur.add_argument("--verifier", metavar="EXECUTION", help="contrôle une exécution sans rien écrire")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc:
            rendu = banc_taureau(options.etapes or 200)
            reussi = rendu["conforme"]
        elif options.simulation:
            rendu = simuler_pannes(options.etapes or 12)
            reussi = rendu["statut"] == "PANNES_SURMONTEES"
        elif options.verifier:
            rendu = verifier_execution(options.verifier)
            reussi = rendu["statut"] == JALONS_INTEGRES
        else:
            rendu, reussi = gerer_checkpoint_taureau("etat"), True
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    except (ErreurTaureau, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
