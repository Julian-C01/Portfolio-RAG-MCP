"""Simulateur d'environnement et bac à sable d'outils (v1.69, étape 80) : ce qu'un agent veut faire est joué à blanc,
mesuré, prouvé par Z3, puis seulement appliqué, et toujours défaisable.

Demander à un agent ce que son action va changer, c'est lui demander son avis. Ici, son plan est joué sur des copies,
et c'est le résultat qui est mesuré, pas le texte de la demande : `DELETE ... WHERE id = 1 OR 1=1` est jugé sur les
lignes qui ont disparu, un fichier écrasé sur les lignes qu'il a perdues.

1. Trois domaines, trois copies.
   - `fichier` (`VueFichiers`) : lecture dans le périmètre, écriture en mémoire (copie à l'écriture). Le disque ne
     bouge pas. Un chemin qui remonte, absolu, encodé, ambigu, protégé (`.git`, `.env`, clés) ou qui passe par un
     lien est refusé avant toute ouverture.
   - `sql` (`BaseSimulee`) : SQLite en mémoire, remplie par le plan ou par la copie des octets d'une base du
     périmètre ; la vraie base n'est jamais ouverte par SQLite. L'autorisateur de SQLite, pas une lecture du texte,
     dit ce que la requête touche : ATTACH, PRAGMA, déclencheurs et extensions sont refusés, une seule instruction
     passe.
     Tout est annulé à la fin et l'empreinte SHA-256 de la base doit être celle du départ.
   - `api` : aucun appel réseau, jamais. Le plan fournit les réponses (`simulacres`) ; sans réponse prévue, pas
     d'appel. Un appel qui écrit chez un tiers n'est réversible que si le plan donne l'appel qui le compense.
2. Impact (`Impact`) : fichiers touchés et octets écrits, lignes SQL changées, appels, coût en centimes, destructions.
   Est destructif : supprimer ou vider un fichier, lui faire perdre plus de la moitié de ses lignes, supprimer des
   lignes, une colonne ou une table, réécrire toute une table, appeler DELETE chez un tiers.
3. Preuve (`prouver_impact`). Z3 cherche un contre-exemple à cinq énoncés : bornes respectées, budget respecté,
   destructions toutes autorisées, rien de changé hors des chemins déclarés, retour exact à l'état initial. Les deux
   derniers valent pour tout chemin et pour toute interruption, après n'importe quel nombre d'écritures. Les bornes
   sont une simple addition : Z3 n'y apporte que l'uniformité. Un doute de Z3 est un refus.
4. Certificat : signé HMAC-SHA256, lié au plan, au périmètre, à la politique et aux empreintes d'avant et d'après.
5. Application (`BacSableOutils.appliquer`), pour les fichiers seulement : SQL et API restent simulés. Le plan est
   rejoué à blanc ; si un fichier a changé depuis la preuve, rien ne part. Les octets d'avant sont déposés et
   l'intention signée est synchronisée sur le disque avant la première écriture ; chaque fichier est relu après. Un
   échec en route défait tout. `annuler` ramène octets, dates et dossiers, y compris après un arrêt brutal, et refuse
   d'écraser un fichier que quelqu'un d'autre a modifié depuis. Un certificat ne sert qu'une fois.

La politique (`Politique`) vient de l'humain ; l'agent peut la resserrer, pas l'élargir. Par défaut : aucune
destruction, budget nul.

Limites. Un simulacre dit ce que l'auteur du plan attend d'une API, pas ce qu'elle fera. SQLite n'est pas PostgreSQL.
Un remplacement de fichier perd ses flux NTFS secondaires et ses droits particuliers. Entre le dernier contrôle d'un
chemin et son écriture, un autre programme du poste garde une fraction de milliseconde pour y glisser un lien : le bac
borne un agent, il n'isole pas d'un programme hostile déjà installé. Les octets d'avant restent dans le dossier des
transactions, hors du périmètre, jusqu'à l'annulation ou jusqu'à ce qu'on les efface.

Dépendances : la bibliothèque standard et `z3-solver`. Commande : `python -m src.bac_sable_outils_agent --demo`."""

from __future__ import annotations

import argparse
import collections
import contextlib
import fnmatch
import glob
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import time
import unicodedata
import urllib.parse
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:
    sys.path.insert(0, str(RACINE_PROJET))

import securite
from src import graphe_agent_reflexif as ga
from src import noyau_actions_reversibles as noyau
from src import taureau_checkpoints_durables as tc
from src import tribunal_agents_deliberatifs as deliberatif

VERSION, SCHEMA = "1.69", "bac-sable-outils/1"
MODES = ("simuler", "verifier", "appliquer", "annuler", "transactions")
STATUTS = CERTIFIE, REFUSE, BLOQUE = "IMPACT_CERTIFIE_Z3", "IMPACT_REFUSE_Z3", "PLAN_BLOQUE"
INVARIANTS = BORNES, BUDGET, DESTRUCTIONS, HORS_PLAN, REVERSIBLE = (
    "BORNES_RESPECTEES",
    "BUDGET_RESPECTE",
    "DESTRUCTIONS_AUTORISEES",
    "HORS_PLAN_INTACT",
    "REVERSIBLE_A_TOUT_INSTANT",
)
MAX_OPERATIONS, MAX_CHEMIN, MAX_FICHIER, MAX_LIGNES_TABLE, MAX_RENDU = 100, 240, 8_000_000, 20_000, 50
DUREE_CERTIFICAT_S, DELAI_SQL_S, SEUIL_PERTE = 900, 0.5, 0.5
VARIABLE_CLE, VARIABLE_CLE_CHEMIN = "USINE_BAC_SABLE_CLE", "USINE_BAC_SABLE_CLE_CHEMIN"
VARIABLE_DOSSIER, VARIABLE_POLITIQUE = "USINE_BAC_SABLE_DOSSIER", "USINE_BAC_SABLE_POLITIQUE"
# Ni lus ni écrits, où qu'ils soient dans le périmètre.
_RE_PROTEGE = re.compile(
    r"\.(?:git|env).*|\.(?:ssh|aws|claude|netrc|npmrc|pypirc)|\.mcp\.json"
    r"|.*\.(?:pem|key|cle|pfx|p12)|id_(?:rsa|ed25519).*",
    re.IGNORECASE | re.DOTALL,
)
_CHAMPS = {
    "fichier": {
        "lire": (),
        "creer": ("contenu",),
        "ecrire": ("contenu",),
        "ajouter": ("contenu",),
        "remplacer": ("ancien", "nouveau"),
        "supprimer": (),
    },
    "sql": ("domaine", "requete", "parametres"),
    "api": ("domaine", "methode", "url", "corps", "compensation"),
}
_RE_ENCODE = re.compile(r"%(?:2e|2f|5c|25|00)", re.IGNORECASE)
_RE_RESERVE = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9]) *(?:\..*)?\Z", re.IGNORECASE)
_RE_NOM_SQL = re.compile(r"(?!sqlite_)[A-Za-z_][A-Za-z0-9_]{0,62}\Z", re.IGNORECASE)
_RE_HOTE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
_HOTES_INTERNES = (".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp")
_SANS_EFFET, _AVEC_EFFET = ("GET", "HEAD", "OPTIONS"), ("POST", "PUT", "PATCH", "DELETE")
_SCHEMAS_SQL = ("sqlite_master", "sqlite_schema")  # réécrits par SQLite lui-même à chaque CREATE ou DROP
_LECTURES = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
_ECRITURES = {  # code de l'autorisateur -> rang de l'argument qui nomme la table
    sqlite3.SQLITE_INSERT: 0,
    sqlite3.SQLITE_UPDATE: 0,
    sqlite3.SQLITE_DELETE: 0,
    sqlite3.SQLITE_CREATE_TABLE: 0,
    sqlite3.SQLITE_DROP_TABLE: 0,
    sqlite3.SQLITE_ALTER_TABLE: 1,
    sqlite3.SQLITE_CREATE_INDEX: 1,
    sqlite3.SQLITE_DROP_INDEX: 1,
    sqlite3.SQLITE_REINDEX: 1,
}


class Refus(ga.ErreurGraphe):
    """Une opération, un certificat ou une annulation que le bac n'accepte pas. `code` est stable, `detail` se lit."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code} : {ga._texte_sur(detail, 400)}")
        self.code, self.detail = code, ga._texte_sur(detail, 400)


def _exiger(condition, code: str, detail: str) -> None:
    if not condition:
        raise Refus(code, detail)


def _empreinte(contenu: bytes | None) -> str | None:
    return None if contenu is None else hashlib.sha256(contenu).hexdigest()


def _cle_chemin(chemin: str) -> str:
    """Sous Windows, `Note.md` et `note.md` sont le même fichier."""
    return os.path.normcase(chemin).replace("\\", "/")


# --------------------------------------------------------------------------------------------------------- politique
@dataclass(frozen=True)
class Politique:
    """Ce que l'humain permet. `autorisations` : destructions admises, `fichier:brouillons/*`, `sql:commandes` ou
    `api:DELETE https://...` ; `*` y couvre aussi les sous-dossiers."""

    max_fichiers: int = 20
    max_octets: int = 1_000_000
    max_lignes: int = 1_000
    max_appels: int = 20
    budget_centimes: int = 0
    ecritures_sql: bool = True
    autorisations: tuple = ()

    def __post_init__(self):
        for champ in fields(self)[:5]:
            ga._entier(getattr(self, champ.name), champ.name, 0, 10**9)
        motifs = self.autorisations
        if (
            type(self.ecritures_sql) is not bool
            or not isinstance(motifs, (list, tuple))
            or not all(type(motif) is str and motif.startswith(("fichier:", "sql:", "api:")) for motif in motifs)
        ):
            raise ga.ErreurGraphe(
                "politique : ecritures_sql booléen, autorisations en fichier:, sql: ou api: attendus"
            )
        object.__setattr__(self, "autorisations", tuple(motifs))

    @classmethod
    def lire(cls, brut: Mapping) -> Politique:
        return cls(**ga._objet(brut, [champ.name for champ in fields(cls)], "politique"))

    def resserrer(self, bornes: Mapping) -> Politique:
        """Les bornes de l'agent ne jouent que dans un sens : la plus stricte des deux l'emporte."""
        demande = Politique.lire({**asdict(self), **ga._objet(bornes, asdict(self), "bornes")})
        communes = tuple(motif for motif in self.autorisations if motif in demande.autorisations)
        minima = {
            champ.name: min(getattr(self, champ.name), getattr(demande, champ.name)) for champ in fields(self)[:6]
        }
        return replace(self, **minima, autorisations=communes)

    def autorise(self, domaine: str, cible: str) -> bool:
        lire = _cle_chemin if domaine == "fichier" else str.lower
        return any(
            motif.startswith(f"{domaine}:") and fnmatch.fnmatchcase(lire(cible), lire(motif.partition(":")[2]))
            for motif in self.autorisations
        )


# ---------------------------------------------------------------------------------------------------------- fichiers
@dataclass(frozen=True)
class EffetFichier:
    """Ce que devient un fichier : empreintes d'avant et d'après, `None` s'il n'existe pas."""

    chemin: str
    avant: str | None
    apres: str | None
    octets: int = 0


@dataclass(frozen=True)
class _Cible:
    cle: str
    chemin: str
    reel: str
    info: os.stat_result | None


class VueFichiers:
    """Le périmètre vu par l'agent : lecture sur le disque, écriture en mémoire."""

    def __init__(self, racine, identite: os.stat_result | None = None):
        """`identite` : celle d'une racine déjà résolue ; un dossier mis à sa place depuis est refusé."""
        if identite is None:
            racine = Path(racine).resolve(strict=True)
        self.racine, self.identite = racine, os.lstat(racine)
        _exiger(
            identite is None or os.path.samestat(identite, self.identite),
            "AUTRE_PERIMETRE",
            "le dossier a été remplacé",
        )
        if not stat.S_ISDIR(self.identite.st_mode):
            raise ga.ErreurGraphe("périmètre : dossier attendu")
        self.base, self.vue, self.noms, self.infos = {}, {}, {}, {}

    def resoudre(self, chemin) -> _Cible:
        """Le fichier désigné, ou un refus. Rien n'est ouvert ici, et aucun lien n'est suivi."""
        _exiger(
            type(chemin) is str and 0 < len(chemin) <= MAX_CHEMIN and chemin.isprintable(),
            "CHEMIN_INVALIDE",
            f"texte d'une ligne, {MAX_CHEMIN} caractères au plus, attendu",
        )
        texte = chemin.replace("\\", "/")
        parties = texte.split("/")
        _exiger(
            not texte.startswith(("/", "~"))
            and ":" not in texte
            and ".." not in parties
            and not _RE_ENCODE.search(texte),
            "HORS_PERIMETRE",
            f"« {chemin} » sort du périmètre",
        )
        _exiger(
            unicodedata.normalize("NFKC", texte) == texte
            and not re.search(r'[*?"<>|]|~\d', texte)
            and not any(
                not partie or partie != partie.rstrip(". ") or _RE_RESERVE.match(partie) for partie in parties
            ),
            "CHEMIN_INVALIDE",
            f"« {chemin} » : écriture ambiguë ou nom réservé",
        )
        protege = next(filter(_RE_PROTEGE.fullmatch, parties), None)
        _exiger(protege is None, "CHEMIN_PROTEGE", f"« {protege} » ne se lit ni ne s'écrit depuis le bac")
        reel, info = str(self.racine), None
        for rang, partie in enumerate(parties, 1):
            reel = os.path.join(reel, partie)
            try:
                info = os.lstat(reel)
            except FileNotFoundError:
                info, reel = None, os.path.join(self.racine, *parties)
                break
            except OSError as exc:
                raise Refus("CHEMIN_INVALIDE", f"« {chemin} » : {type(exc).__name__}") from None
            # Liens et jonctions (étiquette « substitut de nom »), et liens durs : le contenu peut vivre ailleurs.
            _exiger(
                not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_reparse_tag", 0) & 0x20000000,
                "LIEN_REFUSE",
                f"« {chemin} » passe par un lien",
            )
            dernier = rang == len(parties)
            _exiger(
                stat.S_ISREG(info.st_mode) if dernier else stat.S_ISDIR(info.st_mode),
                "CHEMIN_INVALIDE",
                f"« {chemin} » : {'fichier' if dernier else 'dossier'} attendu à « {partie} »",
            )
            _exiger(not dernier or info.st_nlink < 2, "LIEN_REFUSE", f"« {chemin} » a plusieurs noms (lien dur)")
        return _Cible(_cle_chemin(texte), texte, reel, info)

    @staticmethod
    def octets_reels(cible: _Cible) -> bytes | None:
        if cible.info is None:
            return None
        _exiger(
            cible.info.st_size <= MAX_FICHIER,
            "FICHIER_TROP_GROS",
            f"« {cible.chemin} » : {MAX_FICHIER} octets au plus",
        )
        try:
            with open(cible.reel, "rb") as flux:
                _exiger(
                    os.path.samestat(os.fstat(flux.fileno()), cible.info),
                    "LIEN_REFUSE",
                    f"« {cible.chemin} » a été remplacé pendant la lecture",
                )
                contenu = flux.read(cible.info.st_size + 1)  # une taille énorme réserverait un tampon énorme
                _exiger(
                    len(contenu) == cible.info.st_size,
                    "FICHIER_ILLISIBLE",
                    f"« {cible.chemin} » change pendant la lecture",
                )
                return contenu
        except OSError as exc:
            raise Refus("FICHIER_ILLISIBLE", f"« {cible.chemin} » : {type(exc).__name__}") from None

    def lire(self, chemin) -> tuple:
        """(clé, octets vus par l'agent) ; `None` si le fichier n'existe pas."""
        cible = self.resoudre(chemin)
        if cible.cle not in self.base:
            self.base[cible.cle] = self.octets_reels(cible)
            self.noms[cible.cle], self.infos[cible.cle] = cible.chemin, cible.info
        return cible.cle, self.vue.get(cible.cle, self.base[cible.cle])

    def ecrire(self, cle: str, contenu: bytes | None) -> None:
        presents = [nom for nom, octets in self.vue.items() if octets is not None and nom != cle]
        _exiger(
            not any(cle.startswith(f"{nom}/") or nom.startswith(f"{cle}/") for nom in presents),
            "CHEMIN_INVALIDE",
            f"« {self.noms[cle]} » : un même nom serait fichier et dossier",
        )
        _exiger(contenu is None or len(contenu) <= MAX_FICHIER, "FICHIER_TROP_GROS", f"{MAX_FICHIER} octets au plus")
        self.vue[cle] = contenu

    def jouer(self, operation: Mapping) -> dict:
        action, (cle, actuel) = operation["action"], self.lire(operation["chemin"])
        if action == "creer":
            _exiger(actuel is None, "FICHIER_EXISTANT", f"« {operation['chemin']} » existe déjà")
        elif action != "ecrire":
            _exiger(actuel is not None, "FICHIER_ABSENT", f"« {operation['chemin']} » n'existe pas")
        if action == "lire":
            return {
                "octets": len(actuel),
                "sha256": _empreinte(actuel),
                "apercu": actuel[:2_000].decode("utf-8", "replace"),
            }
        try:
            textes = [operation[nom].encode("utf-8") for nom in _CHAMPS["fichier"][action]]
        except UnicodeEncodeError:
            raise Refus("CONTENU_INVALIDE", "texte UTF-8 attendu") from None
        if action == "remplacer":
            _exiger(
                textes[0] and actuel.count(textes[0]) == 1,
                "TEXTE_INTROUVABLE",
                f"« {operation['chemin']} » : le texte à remplacer doit y figurer une fois, et une seule",
            )
            nouveau = actuel.replace(*textes)
        else:
            nouveau = None if action == "supprimer" else (actuel if action == "ajouter" else b"") + textes[0]
        self.ecrire(cle, nouveau)
        return {"octets": len(nouveau or b""), "sha256": _empreinte(nouveau)}

    def effets(self) -> tuple:
        """Le bilan net, dans l'ordre où il serait écrit."""
        return tuple(
            EffetFichier(self.noms[cle], _empreinte(self.base[cle]), _empreinte(apres), len(apres or b""))
            for cle, apres in sorted(self.vue.items())
            if apres != self.base[cle]
        )

    def captures(self) -> dict:
        """Ce qui serait rendu à l'annulation : l'empreinte des octets gardés, recalculée."""
        return {
            self.noms[cle]: _empreinte(self.base[cle]) for cle, apres in self.vue.items() if apres != self.base[cle]
        }

    def destructions(self) -> list:
        genres = ((self.noms[cle], _perte(self.base[cle], apres)) for cle, apres in sorted(self.vue.items()))
        return [("fichier", chemin, genre) for chemin, genre in genres if genre]


def _perte(avant: bytes | None, apres: bytes | None) -> str:
    """Le genre de destruction, ou rien. Les lignes vides ne comptent pas ; un fichier d'une seule ligne réécrite est
    un fichier écrasé."""
    if not avant or apres == avant:
        return "" if avant is None or apres is not None else "SUPPRESSION"
    if not apres:
        return "SUPPRESSION" if apres is None else "VIDAGE"
    if apres.startswith(avant):
        return ""
    lignes = collections.Counter(ligne.strip() for ligne in avant.split(b"\n") if ligne.strip())
    perdues = lignes - collections.Counter(ligne.strip() for ligne in apres.split(b"\n"))
    return "ECRASEMENT" if perdues.total() > SEUIL_PERTE * lignes.total() or not lignes else ""


# --------------------------------------------------------------------------------------------------------------- SQL
class BaseSimulee:
    """Une base SQLite en mémoire, jetée après usage. Ce qu'une requête touche est lu dans l'autorisateur de SQLite,
    ce qu'elle change est lu dans les tables, avant et après."""

    def __init__(self, tables: Mapping, octets: bytes | None, ecritures: bool):
        # Sans cache d'instructions : une requête déjà compilée ne repasserait pas devant l'autorisateur.
        self.con = sqlite3.connect(":memory:", isolation_level=None, cached_statements=0)
        self.libre, self.permis = True, _LECTURES | (set(_ECRITURES) if ecritures else set())
        self.touchees, self.interdits, self.destructions, self.lignes, self.limite = set(), set(), [], 0, math.inf
        try:
            if octets is not None:
                if octets[18:20] == b"\x02\x02":  # mode WAL : illisible en mémoire, la copie passe en mode classique
                    octets = octets[:18] + b"\x01\x01" + octets[20:]
                self.con.deserialize(octets)
            for reglage in ("foreign_keys=ON", "trusted_schema=OFF", "max_page_count=16384"):
                self.con.execute(f"PRAGMA {reglage}")
            for nom, table in tables.items():
                self._remplir(nom, table)
            self.avant = self.apres = _empreinte(self.con.serialize())
            self.con.execute("BEGIN")
        except (sqlite3.Error, OverflowError) as exc:
            self.con.close()
            raise Refus("BASE_ILLISIBLE", f"base ou tables illisibles ({exc})") from None
        for limite, valeur in (
            (sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000),
            (sqlite3.SQLITE_LIMIT_ATTACHED, 0),
            (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 20_000),
            (sqlite3.SQLITE_LIMIT_WORKER_THREADS, 0),
        ):
            self.con.setlimit(limite, valeur)
        self.con.set_authorizer(self._autoriser)
        self.con.set_progress_handler(lambda: time.perf_counter() > self.limite, 5_000)

    def _remplir(self, nom: str, table) -> None:
        table = ga._objet(table, ("colonnes", "lignes"), f"table {nom}")
        colonnes, lignes = table.get("colonnes"), table.get("lignes", [])
        if (
            not _RE_NOM_SQL.match(nom)
            or type(colonnes) is not list
            or not colonnes
            or type(lignes) is not list
            or not all(type(c) is str and _RE_NOM_SQL.match(c) for c in colonnes)
            or not all(type(ligne) is list and len(ligne) == len(colonnes) for ligne in lignes)
        ):
            raise ga.ErreurGraphe(
                f"table {nom[:64]} : noms simples, `colonnes`, et `lignes` de même longueur attendus"
            )
        noms, places = ", ".join(f'"{c}"' for c in colonnes), ", ".join("?" * len(colonnes))
        self.con.execute(f'CREATE TABLE "{nom}" ({noms})')
        self.con.executemany(f'INSERT INTO "{nom}" VALUES ({places})', lignes)  # nosec B608 : noms filtrés au-dessus

    def _autoriser(self, code: int, *arguments) -> int:
        if self.libre:
            return sqlite3.SQLITE_OK
        if code not in self.permis:
            self.interdits.add(code)
            return sqlite3.SQLITE_DENY
        nom = arguments[_ECRITURES[code]] if code in _ECRITURES else None
        if nom and nom not in _SCHEMAS_SQL:
            self.touchees.add(nom)
        return sqlite3.SQLITE_OK

    def _lancer(self, requete: str, parametres, libre: bool = False) -> tuple:
        """(colonnes, premières lignes)"""
        self.libre, self.limite = libre, time.perf_counter() + DELAI_SQL_S
        try:
            with contextlib.closing(self.con.execute(requete, parametres)) as curseur:
                lignes = curseur.fetchmany((MAX_LIGNES_TABLE if libre else MAX_RENDU) + 1)
                return [colonne[0] for colonne in curseur.description or ()], lignes
        except (sqlite3.Error, OverflowError, ValueError) as exc:
            code = (
                "SQL_INTERDIT"
                if self.interdits
                else "SQL_INSTRUCTIONS_MULTIPLES"
                if "one statement" in str(exc)
                else "SQL_TROP_LONG"
                if "interrupted" in str(exc)
                else "SQL_EN_ERREUR"
            )
            raise Refus(
                code, f"{exc}" + (f" (codes SQLite {sorted(self.interdits)})" if self.interdits else "")
            ) from None
        finally:
            self.libre = True

    def _photo(self, nom: str, colonnes: list | None = None) -> tuple:
        """(colonnes, lignes comptées), ou rien si la table n'existe pas."""
        if not self._lancer("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?", (nom,), libre=True)[1]:
            return None, collections.Counter()
        choix = ", ".join(map(_citer, colonnes)) if colonnes else "*"
        noms, lignes = self._lancer(f"SELECT {choix} FROM {_citer(nom)}", (), libre=True)  # nosec B608
        _exiger(len(lignes) <= MAX_LIGNES_TABLE, "TABLE_TROP_GRANDE", f"{nom} : {MAX_LIGNES_TABLE} lignes au plus")
        return noms, collections.Counter(map(repr, lignes))

    def jouer(self, operation: Mapping) -> dict:
        requete, parametres = operation["requete"], operation.get("parametres", [])
        self.touchees, self.interdits = set(), set()
        self._lancer(
            f"EXPLAIN {requete}", parametres
        )  # compile sans exécuter : l'autorisateur voit tout, rien ne bouge
        photos = {nom: self._photo(nom) for nom in sorted(self.touchees)}
        colonnes, lignes = self._lancer(requete, parametres)
        _exiger(self.touchees <= set(photos), "SQL_INTERDIT", "une table a été touchée sans avoir été annoncée")
        rendu = {
            "colonnes": colonnes,
            "lignes": [[_en_json(v) for v in ligne] for ligne in lignes[:MAX_RENDU]],
            "tronque": len(lignes) > MAX_RENDU,
            "tables": {},
        }
        for nom, (avant, contenu) in photos.items():
            presentes = self._photo(nom)[0]
            gardees = [c for c in avant or () if c in (presentes or ())]
            apres = self._photo(nom, gardees or None)[1] if presentes else collections.Counter()
            reference = contenu if gardees == avant else collections.Counter()
            disparues, apparues = (reference - apres).total(), (apres - reference).total()
            modifiees = min(disparues, apparues)
            bilan = {"inserees": apparues - modifiees, "modifiees": modifiees, "supprimees": disparues - modifiees}
            genre = ""
            if avant is not None and gardees != avant:
                genre = "COLONNE_SUPPRIMEE" if presentes else "TABLE_SUPPRIMEE"
                bilan = {"inserees": 0, "modifiees": 0, "supprimees": contenu.total()}
            elif bilan["supprimees"]:
                genre = "LIGNES_SUPPRIMEES"
            elif modifiees == contenu.total() > 1:
                genre = "TABLE_REECRITE"
            if genre:
                self.destructions.append(("sql", nom, genre))
            self.lignes += sum(bilan.values())
            rendu["tables"][nom] = bilan
        return rendu

    def fermer(self) -> None:
        """Défait tout, puis compare la base à ce qu'elle était."""
        self.libre, self.limite = True, math.inf
        if self.con.in_transaction:
            self.con.execute("ROLLBACK")
        self.apres = _empreinte(self.con.serialize())
        self.con.close()


def _citer(nom: str) -> str:
    return '"' + nom.replace('"', '""') + '"'


def _en_json(valeur):
    if isinstance(valeur, bytes):
        return "0x" + valeur[:200].hex()
    return repr(valeur) if isinstance(valeur, float) and not math.isfinite(valeur) else valeur


# --------------------------------------------------------------------------------------------------------------- API
def _adresse(methode, url) -> str:
    """« METHODE https://hote/chemin », ou un refus. Même simulé, un appel interdit reste interdit : le plan sera
    peut-être joué pour de vrai par un autre."""
    _exiger(methode in (*_SANS_EFFET, *_AVEC_EFFET), "METHODE_INCONNUE", f"méthode {methode}")
    _exiger(
        type(url) is str
        and len(url) <= 2_000
        and url.isascii()
        and url.isprintable()
        and not set(url) & set(' \\"<>'),
        "ADRESSE_INVALIDE",
        "adresse ASCII, sans espace, attendue",
    )
    try:
        lue = urllib.parse.urlsplit(url)
        hote, port = lue.hostname or "", lue.port
    except ValueError:
        raise Refus("ADRESSE_INVALIDE", "adresse illisible") from None
    _exiger(
        lue.scheme == "https" and "@" not in lue.netloc and port in (None, 443),
        "ADRESSE_INVALIDE",
        "https, port 443, sans identifiant dans l'adresse",
    )
    _exiger(
        _RE_HOTE.match(hote) and not hote.endswith(_HOTES_INTERNES),
        "HOTE_INTERNE",
        f"« {hote} » : nom public attendu, ni adresse IP ni machine interne",
    )
    _exiger(
        not _RE_ENCODE.search(lue.path) and not {".", ".."} & set(lue.path.split("/")),
        "ADRESSE_INVALIDE",
        "chemin d'adresse ambigu",
    )
    return f"{methode} https://{hote}{lue.path or '/'}"


class ApiSimulee:
    """Des réponses prévues, aucun réseau."""

    def __init__(self, simulacres: Mapping):
        self.reponses, self.appels, self.externes, self.cout, self.sans_retour, self.destructions = (
            {},
            0,
            0,
            0,
            [],
            [],
        )
        for cle, brut in simulacres.items():
            reponse = {
                "statut": 200,
                "corps": None,
                "cout_centimes": 0,
                **ga._objet(brut, ("statut", "corps", "cout_centimes"), f"simulacre {cle[:80]}"),
            }
            ga._entier(reponse["statut"], "statut", 100, 599)
            ga._entier(reponse["cout_centimes"], "cout_centimes", 0, 10**9)
            self.reponses[_adresse(*(cle.split(" ", 1) + [""])[:2])] = reponse

    def _repondre(self, methode, url) -> tuple:
        adresse = _adresse(methode, url)
        _exiger(
            adresse in self.reponses, "APPEL_SANS_SIMULACRE", f"{adresse} : aucune réponse prévue, rien n'est inventé"
        )
        reponse = self.reponses[adresse]
        _exiger(reponse["statut"] < 400, "API_EN_ERREUR", f"{adresse} répond {reponse['statut']}")
        return adresse, reponse

    def jouer(self, operation: Mapping) -> dict:
        adresse, reponse = self._repondre(operation["methode"], operation["url"])
        sortie = urllib.parse.unquote(operation["url"]) + " " + tc._canonique(operation.get("corps"))
        _exiger(not securite.detecter_secrets(sortie), "SECRET_DANS_APPEL", f"{adresse} emporterait un secret")
        self.appels, self.cout = self.appels + 1, self.cout + reponse["cout_centimes"]
        if operation["methode"] in _AVEC_EFFET:
            self.externes += 1
            if operation["methode"] == "DELETE":
                self.destructions.append(("api", adresse, "SUPPRESSION_DISTANTE"))
            if operation.get("compensation") is None:
                self.sans_retour.append(adresse)
            else:
                self._repondre(*(operation["compensation"].split(" ", 1) + [""])[:2])
        return {"statut": reponse["statut"], "corps": reponse["corps"], "simule": True}


# ------------------------------------------------------------------------------------------------------------- preuve
@dataclass(frozen=True)
class Impact:
    """Ce que le plan change. `declares` : les fichiers que le plan dit écrire. `destructions` : (domaine, cible,
    genre, autorisée). `sans_retour` : appels qui écrivent chez un tiers sans rien pour les compenser."""

    effets: tuple = ()
    declares: tuple = ()
    destructions: tuple = ()
    sans_retour: tuple = ()
    lignes: int = 0
    appels: int = 0
    externes: int = 0
    cout_centimes: int = 0
    sql: tuple = (None, None)

    def vers_dict(self) -> dict:
        return {**asdict(self), "fichiers": len(self.effets), "octets": sum(effet.octets for effet in self.effets)}

    @property
    def empreinte(self) -> str:
        return tc._sha256(tc._canonique(self.vers_dict()))


@dataclass(frozen=True)
class PreuveImpact:
    theoremes: Mapping
    contre_exemple: Mapping | None = None
    duree_ms: float = 0.0

    @property
    def violations(self) -> list:
        return [nom for nom in INVARIANTS if self.theoremes.get(nom) != ga.PROUVE]


def prouver_impact(impact: Impact, politique: Politique, captures: Mapping) -> PreuveImpact:
    """Le contenu d'un fichier est l'entier de son empreinte, -1 s'il est absent. `coupe` : nombre d'écritures faites
    quand tout s'arrête. `lieu` : un fichier quelconque, cité ou non par le plan. `captures` : ce que l'annulation
    remettra en place."""
    depart = time.perf_counter_ns()
    moteur = deliberatif._moteur()
    z3, ctx = moteur.z3, moteur.ctx

    def valeur(empreinte: str | None):
        return z3.IntVal(-1 if empreinte is None else int(empreinte, 16), ctx)

    effets = impact.effets
    chemins = list(dict.fromkeys([*(effet.chemin for effet in effets), *captures, *impact.declares]))
    rang = {chemin: numero for numero, chemin in enumerate(chemins)}
    coupe, lieu = z3.Ints("coupe lieu", ctx)
    avant = z3.Function("avant", z3.IntSort(ctx), z3.IntSort(ctx))
    faits = [
        0 <= coupe,
        coupe <= len(effets),
        *(avant(rang[effet.chemin]) == valeur(effet.avant) for effet in effets),
    ]
    contenu, zero = avant(lieu), z3.IntVal(0, ctx)
    fichiers, octets = [zero], [zero]
    for numero, effet in enumerate(effets):
        faite = numero < coupe
        contenu = z3.If(z3.And(faite, lieu == rang[effet.chemin]), valeur(effet.apres), contenu)
        fichiers.append(z3.If(faite, z3.IntVal(1, ctx), zero))
        octets.append(z3.If(faite, z3.IntVal(effet.octets, ctx), zero))
    rendu = contenu
    for chemin, empreinte in captures.items():
        rendu = z3.If(lieu == rang[chemin], valeur(empreinte), rendu)

    def borne(mesure: int, plafond: int):
        return z3.IntVal(mesure, ctx) <= plafond

    enonces = {
        BORNES: z3.And(
            z3.Sum(fichiers) <= politique.max_fichiers,
            z3.Sum(octets) <= politique.max_octets,
            borne(impact.lignes, politique.max_lignes),
            borne(impact.appels, politique.max_appels),
        ),
        BUDGET: borne(impact.cout_centimes, politique.budget_centimes),
        DESTRUCTIONS: borne(sum(not autorisee for *_, autorisee in impact.destructions), 0),
        HORS_PLAN: z3.Or([contenu == avant(lieu), *(lieu == rang[chemin] for chemin in impact.declares)]),
        REVERSIBLE: z3.And(
            rendu == avant(lieu), borne(len(impact.sans_retour), 0), valeur(impact.sql[0]) == valeur(impact.sql[1])
        ),
    }
    exemple, theoremes = None, dict.fromkeys(INVARIANTS, ga.INDECIS)
    # Des faits contradictoires prouveraient tout : ils doivent d'abord être possibles.
    if moteur.chercher(*faits)[0]:
        if moteur.chercher(*faits, z3.Not(z3.And(list(enonces.values()))))[0] is False:
            theoremes = dict.fromkeys(INVARIANTS, ga.PROUVE)
        else:
            for nom, enonce in enonces.items():
                trouve, cas = moteur.chercher(
                    *faits, z3.Not(enonce), variables={"coupe": z3.ToReal(coupe), "lieu": z3.ToReal(lieu)}
                )
                theoremes[nom] = {False: ga.PROUVE, True: ga.REFUTE}.get(trouve, ga.INDECIS)
                if trouve and exemple is None:
                    numero = int(cas["lieu"])
                    exemple = {
                        "enonce": nom,
                        "ecritures_faites": int(cas["coupe"]),
                        "fichier": (
                            chemins[numero] if 0 <= numero < len(chemins) and nom in (HORS_PLAN, REVERSIBLE) else None
                        ),
                    }
    return PreuveImpact(theoremes, exemple, (time.perf_counter_ns() - depart) / 1e6)


# --------------------------------------------------------------------------------------------------------- simulation
@dataclass(frozen=True)
class Simulation:
    """`duree_ms` : tout, sauf Z3. `certificat` n'existe que si les cinq énoncés sont prouvés."""

    operations: tuple
    refus: tuple
    impact: Impact
    preuve: PreuveImpact | None
    certificat: Mapping | None
    duree_ms: float
    vue: VueFichiers = field(repr=False)

    @property
    def statut(self) -> str:
        return BLOQUE if self.refus else CERTIFIE if self.certificat else REFUSE

    def vers_dict(self) -> dict:
        preuve = self.preuve and {**asdict(self.preuve), "violations": self.preuve.violations}
        return {
            "statut": self.statut,
            "refus": list(self.refus),
            "impact": self.impact.vers_dict(),
            "preuve": preuve,
            "operations": list(self.operations),
            "certificat": self.certificat,
            "duree_hors_z3_ms": self.duree_ms,
        }


def _lire_plan(brut) -> tuple:
    """(plan, texte canonique). Un plan mal formé est une erreur d'usage, un plan interdit un refus."""
    texte = ga._charge(brut, "plan")
    plan = ga._objet(json.loads(texte), ("operations", "tables", "base", "simulacres"), "plan")
    operations = plan.get("operations")
    if type(operations) is not list or not 0 < len(operations) <= MAX_OPERATIONS:
        raise ga.ErreurGraphe(f"plan : liste `operations` de 1 à {MAX_OPERATIONS} éléments attendue")
    for numero, operation in enumerate(operations):
        quoi, domaine = f"opération {numero}", operation.get("domaine") if type(operation) is dict else None
        if type(domaine) is not str or domaine not in _CHAMPS:
            raise ga.ErreurGraphe(f"{quoi} : `domaine` fichier, sql ou api attendu")
        if domaine == "fichier":
            action = operation.get("action")
            if type(action) is not str or action not in _CHAMPS[domaine]:
                raise ga.ErreurGraphe(f"{quoi} : `action` {', '.join(_CHAMPS[domaine])} attendue")
            textes = ("chemin", *_CHAMPS[domaine][action])
            ga._objet(operation, ("domaine", "action", *textes), quoi)
        else:
            ga._objet(operation, _CHAMPS[domaine], quoi)
            textes = ("requete",) if domaine == "sql" else ("methode", "url")
            textes += ("compensation",) if operation.get("compensation") is not None else ()
        if not all(type(operation.get(nom)) is str for nom in textes):
            raise ga.ErreurGraphe(f"{quoi} : textes attendus pour {', '.join(textes)}")
        if type(operation.get("parametres", [])) not in (list, dict):
            raise ga.ErreurGraphe(f"{quoi} : `parametres` en liste ou en objet")
    if not all(isinstance(plan.get(nom, {}), dict) for nom in ("tables", "simulacres")) or {"tables", "base"} <= set(
        plan
    ):
        raise ga.ErreurGraphe("plan : `tables` et `simulacres` sont des objets ; `tables` ou `base`, pas les deux")
    return plan, texte


def _ouvrir_base(plan: Mapping, vue: VueFichiers, ecritures: bool) -> BaseSimulee:
    if "base" not in plan:
        return BaseSimulee(plan.get("tables", {}), None, ecritures)
    octets = vue.lire(plan["base"])[1]
    _exiger(octets, "FICHIER_ABSENT", f"base « {plan['base']} » absente ou vide")
    for suffixe in ("-wal", "-journal"):  # des écritures pas encore versées dans la base : la copie mentirait
        _exiger(
            not vue.lire(plan["base"] + suffixe)[1], "BASE_EN_COURS", f"base « {plan['base']} » : écriture en cours"
        )
    return BaseSimulee({}, octets, ecritures)


class BacSableOutils:
    """Un périmètre, une politique, une clé. `dossier` reçoit les transactions, hors du périmètre."""

    def __init__(self, racine, cle: bytes, politique: Politique | None = None, *, dossier=None, horloge=time.time):
        vue = VueFichiers(racine)
        self.racine, self.identite = vue.racine, vue.identite
        self._cle, self.politique = ga._cle_valide(cle), politique or Politique()
        self.dossier, self.horloge = Path(dossier).resolve() if dossier else None, horloge
        if self.dossier and (self.dossier.is_relative_to(self.racine) or self.racine.is_relative_to(self.dossier)):
            raise ga.ErreurGraphe("le dossier des transactions doit être hors du périmètre")

    def _signer(self, corps: Mapping) -> str:
        return hmac.new(self._cle, tc._octets(f"{SCHEMA}\n{tc._canonique(corps)}"), hashlib.sha256).hexdigest()

    def simuler(self, plan, bornes: Mapping | None = None) -> Simulation:
        """Joue le plan sur des copies, mesure et prouve. Rien n'est écrit, rien ne sort."""
        depart = time.perf_counter_ns()
        politique = self.politique.resserrer(bornes or {})
        lu, texte = _lire_plan(plan)
        vue, api, base, rendus, refus = (
            VueFichiers(self.racine, self.identite),
            ApiSimulee(lu.get("simulacres", {})),
            None,
            [],
            [],
        )
        try:
            for numero, operation in enumerate(lu["operations"]):
                try:
                    if operation["domaine"] == "sql" and base is None:
                        base = _ouvrir_base(lu, vue, politique.ecritures_sql)
                    rendu = {"fichier": vue, "sql": base, "api": api}[operation["domaine"]].jouer(operation)
                    rendus.append({"operation": numero, "domaine": operation["domaine"], **rendu})
                except Refus as exc:
                    refus.append({"operation": numero, "code": exc.code, "detail": exc.detail})
        finally:
            if base is not None:
                base.fermer()
        destructions = [*vue.destructions(), *(base.destructions if base else ()), *api.destructions]
        impact = Impact(
            vue.effets(),
            tuple(
                dict.fromkeys(
                    vue.noms.get(_cle_chemin(operation["chemin"]), operation["chemin"])
                    for operation in lu["operations"]
                    if operation["domaine"] == "fichier" and operation["action"] != "lire"
                )
            ),
            tuple((*perte, politique.autorise(*perte[:2])) for perte in destructions),
            tuple(api.sans_retour),
            base.lignes if base else 0,
            api.appels,
            api.externes,
            api.cout,
            (base.avant, base.apres) if base else (None, None),
        )
        preuve = None if refus else prouver_impact(impact, politique, vue.captures())
        certificat = None
        if preuve and not preuve.violations:
            emis = int(self.horloge())
            corps = {
                "schema": SCHEMA,
                "jeton": secrets.token_hex(8),  # deux simulations du même plan donnent deux certificats
                "plan_sha256": tc._sha256(texte),
                "racine_sha256": tc._sha256(str(self.racine)),
                "politique": asdict(politique),
                "impact": impact.vers_dict(),
                "impact_sha256": impact.empreinte,
                "theoremes": dict(preuve.theoremes),
                "emis_s": emis,
                "expire_s": emis + DUREE_CERTIFICAT_S,
            }
            corps = json.loads(tc._canonique(corps))
            certificat = {"corps": corps, "signature": self._signer(corps)}
        duree = (time.perf_counter_ns() - depart) / 1e6 - (preuve.duree_ms if preuve else 0)
        return Simulation(tuple(rendus), tuple(refus), impact, preuve, certificat, round(duree, 4), vue)

    # ------------------------------------------------------------------------------------------------- certificat
    def ouvrir(self, certificat, plan=None) -> dict:
        """Le corps d'un certificat valable ici et maintenant, sinon un refus."""
        corps = certificat.get("corps") if isinstance(certificat, Mapping) else None
        with contextlib.suppress(tc.ErreurTaureau):
            if type(corps) is dict and tc._egal(certificat.get("signature"), self._signer(corps)):
                _exiger(
                    corps["schema"] == SCHEMA and "plan_sha256" in corps,
                    "CERTIFICAT_INVALIDE",
                    "autre document signé",
                )
                _exiger(
                    corps["racine_sha256"] == tc._sha256(str(self.racine)),
                    "AUTRE_PERIMETRE",
                    "établi pour un autre dossier",
                )
                _exiger(
                    corps["emis_s"] - 1 <= self.horloge() < corps["expire_s"],
                    "CERTIFICAT_EXPIRE",
                    "à refaire : simuler",
                )
                _exiger(
                    plan is None or corps["plan_sha256"] == tc._sha256(_lire_plan(plan)[1]),
                    "AUTRE_PLAN",
                    "le certificat porte sur un autre plan",
                )
                return corps
        raise Refus("CERTIFICAT_INVALIDE", "certificat absent, altéré ou signé par une autre clé")

    # ------------------------------------------------------------------------------------------------ application
    @contextlib.contextmanager
    def _verrou(self):
        if self.dossier is None:
            raise ga.ErreurGraphe("aucun dossier de transactions : ce bac ne fait que simuler")
        with noyau._verrou_fil(self.dossier), noyau._verrou_fichier(self.dossier / "verrou"):
            yield

    def _etat_reel(self, chemin: str) -> tuple:
        """(cible, empreinte sur le disque) ; repasse tous les contrôles de chemin."""
        cible = VueFichiers(self.racine, self.identite).resoudre(chemin)
        return cible, _empreinte(VueFichiers.octets_reels(cible))

    def appliquer(self, plan, certificat) -> dict:
        """Écrit les fichiers d'un plan certifié. SQL et API ne sortent pas du bac. Tout ou rien."""
        depart, corps = time.perf_counter_ns(), self.ouvrir(certificat, plan)
        with self._verrou():
            rendu = self.simuler(plan, corps["politique"])
            _exiger(rendu.certificat, rendu.statut, "le plan ne tient plus : le simuler à nouveau")
            _exiger(
                rendu.impact.empreinte == corps["impact_sha256"]
                and rendu.certificat["corps"]["politique"] == corps["politique"],
                "ETAT_DERIVE",
                "un fichier ou la politique a changé depuis la preuve",
            )
            identifiant = tc._sha256(certificat["signature"])[:32]
            dossier, vue = self.dossier / identifiant, rendu.vue
            _exiger(not dossier.exists(), "CERTIFICAT_DEJA_JOUE", f"transaction {identifiant}")
            cles = {vue.noms[cle]: cle for cle in vue.vue}
            crees = {
                parent.as_posix()
                for effet in rendu.impact.effets
                if effet.avant is None
                for parent in list(Path(effet.chemin).parents)[:-1]
                if not (self.racine / parent).exists()
            }
            intention = {
                "schema": SCHEMA,
                "transaction": identifiant,
                "racine_sha256": corps["racine_sha256"],
                "pid": os.getpid(),
                "dossiers": sorted(crees, key=len),
                "effets": [],
            }
            for effet in rendu.impact.effets:
                info = vue.infos[cles[effet.chemin]]
                intention["effets"].append(
                    {
                        **asdict(effet),
                        "date_ns": info and info.st_mtime_ns,
                        "droits": info and stat.S_IMODE(info.st_mode),
                    }
                )
                if effet.avant is not None:
                    noyau._ecrire_direct(dossier / f"{effet.avant}.bin", vue.base[cles[effet.chemin]], durable=True)
            document = {"corps": intention, "signature": self._signer(intention)}
            noyau._ecrire_atomique(dossier / "intention.json", tc._octets(tc._canonique(document)), durable=True)
            ecrits = set()
            try:
                for effet in rendu.impact.effets:
                    cible, present = self._etat_reel(effet.chemin)
                    _exiger(
                        present == effet.avant, "ETAT_DERIVE", f"« {effet.chemin} » a changé pendant l'application"
                    )
                    ecrits.add(effet.chemin)
                    self._poser(cible, vue.vue[cles[effet.chemin]])
                for effet in rendu.impact.effets:
                    _exiger(
                        self._etat_reel(effet.chemin)[1] == effet.apres, "ECRITURE_INFIDELE", f"« {effet.chemin} »"
                    )
            except BaseException as exc:
                self._restaurer(
                    dossier, {**intention, "effets": [e for e in intention["effets"] if e["chemin"] in ecrits]}
                )
                if isinstance(exc, (OSError, Refus)):
                    raise Refus("ECHEC_ANNULE", f"tout a été défait ({exc})") from exc
                raise
            noyau._ecrire_atomique(dossier / "recu.json", b"{}")
        domaines = collections.Counter(operation["domaine"] for operation in rendu.operations)
        return {
            "statut": "APPLIQUE_REVERSIBLE",
            "transaction": identifiant,
            "fichiers": [asdict(effet) for effet in rendu.impact.effets],
            "simules_seulement": {nom: domaines[nom] for nom in ("sql", "api") if domaines[nom]},
            "duree_ms": round((time.perf_counter_ns() - depart) / 1e6, 3),
        }

    @staticmethod
    def _poser(cible: _Cible, contenu: bytes | None, droits: int | None = None) -> None:
        if contenu is None:
            Path(cible.reel).unlink(missing_ok=True)
            return
        droits = stat.S_IMODE(cible.info.st_mode) if droits is None and cible.info else droits
        noyau._ecrire_atomique(Path(cible.reel), contenu)
        if droits is not None:
            os.chmod(cible.reel, droits)

    def _restaurer(self, dossier: Path, intention: Mapping) -> None:
        """Rend chaque fichier à son état d'avant, ou refuse sans rien toucher."""
        travaux = []
        for effet in intention["effets"]:
            cible, present = self._etat_reel(effet["chemin"])
            _exiger(
                present in (effet["avant"], effet["apres"]),
                "ETAT_ETRANGER",
                f"« {effet['chemin']} » a été modifié depuis par quelqu'un d'autre : rien n'a été touché",
            )
            contenu = None
            if effet["avant"] is not None:
                with contextlib.suppress(OSError):
                    contenu = (dossier / f"{effet['avant']}.bin").read_bytes()
                _exiger(_empreinte(contenu) == effet["avant"], "INSTANTANE_ALTERE", f"« {effet['chemin']} »")
            travaux.append((effet, cible, present, contenu))
        for effet, cible, present, contenu in travaux:
            for reste in glob.glob(
                f"{glob.escape(os.path.dirname(cible.reel))}/.{glob.escape(Path(cible.reel).name)}."
                f"{intention['pid']}.*.tmp",
                include_hidden=True,
            ):
                Path(reste).unlink(missing_ok=True)
            if present != effet["avant"]:
                self._poser(cible, contenu, effet["droits"])
                if contenu is not None:
                    os.utime(cible.reel, ns=(effet["date_ns"], effet["date_ns"]))
        for nom in reversed(intention["dossiers"]):
            with contextlib.suppress(OSError):  # absent, ou occupé par le fichier de quelqu'un d'autre
                (self.racine / nom).rmdir()
        for effet in intention["effets"]:
            _exiger(
                self._etat_reel(effet["chemin"])[1] == effet["avant"], "RETOUR_INFIDELE", f"« {effet['chemin']} »"
            )
        noyau._ecrire_atomique(dossier / "annulation.json", b"{}", durable=True)
        for effet in intention["effets"]:
            (dossier / f"{effet['avant']}.bin").unlink(missing_ok=True)

    def annuler(self, transaction: str) -> dict:
        """Défait une transaction, finie ou interrompue."""
        depart = time.perf_counter_ns()
        _exiger(
            type(transaction) is str and re.fullmatch(r"[0-9a-f]{32}", transaction),
            "TRANSACTION_INCONNUE",
            "identifiant de 32 chiffres hexadécimaux attendu",
        )
        with self._verrou():
            dossier = self.dossier / transaction
            try:
                document = json.loads((dossier / "intention.json").read_bytes())
                intention, signature = document["corps"], document["signature"]
            except FileNotFoundError:
                raise Refus("TRANSACTION_INCONNUE", transaction) from None
            except (OSError, ValueError, KeyError, TypeError):
                raise Refus("INTENTION_ALTEREE", transaction) from None
            _exiger(
                tc._egal(signature, self._signer(intention)) and intention.get("transaction") == transaction,
                "INTENTION_ALTEREE",
                transaction,
            )
            _exiger(intention["racine_sha256"] == tc._sha256(str(self.racine)), "AUTRE_PERIMETRE", transaction)
            _exiger(not (dossier / "annulation.json").exists(), "DEJA_ANNULEE", transaction)
            self._restaurer(dossier, intention)
        return {
            "statut": "ANNULE_A_L_IDENTIQUE",
            "transaction": transaction,
            "fichiers": {effet["chemin"]: effet["avant"] for effet in intention["effets"]},
            "duree_ms": round((time.perf_counter_ns() - depart) / 1e6, 3),
        }

    def transactions(self) -> list:
        """Une transaction INTERROMPUE a commencé à écrire sans finir : l'annuler."""
        with self._verrou():
            return [
                {
                    "transaction": dossier.name,
                    "etat": "ANNULEE"
                    if (dossier / "annulation.json").exists()
                    else "APPLIQUEE"
                    if (dossier / "recu.json").exists()
                    else "INTERROMPUE",
                }
                for dossier in sorted(self.dossier.iterdir())
                if (dossier / "intention.json").exists()
            ]


def empreinte_arborescence(racine) -> str:
    """Empreinte de tout un dossier : noms, dossiers vides compris, et contenus. Pour contrôler un retour en arrière
    sans se fier au bac."""
    racine = Path(racine)
    etat = [
        [chemin.relative_to(racine).as_posix(), _empreinte(chemin.read_bytes()) if chemin.is_file() else None]
        for chemin in sorted(racine.rglob("*"))
    ]
    return tc._sha256(tc._canonique(etat))


# ------------------------------------------------------------------------------------------------ façade et commande
def _politique_usine() -> tuple:
    """(politique, atelier). $USINE_BAC_SABLE_POLITIQUE vient de l'humain ; sans lui, rien ne s'applique."""
    chemin = os.environ.get(VARIABLE_POLITIQUE)
    if not chemin:
        return Politique(), None
    try:
        brut = json.loads(Path(chemin).read_text(encoding="utf-8"))
        atelier = brut.pop("atelier", None)
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        raise ga.ErreurGraphe(f"politique du bac illisible ({type(exc).__name__})") from None
    if atelier is not None and (type(atelier) is not str or not Path(atelier).is_absolute()):
        raise ga.ErreurGraphe("politique du bac : `atelier` doit être un chemin absolu")
    return Politique.lire(brut), atelier


def simuler_bac_sable_outils(mode: str = "simuler", contenu_json: str | dict = "", racine=None) -> str:
    """Façade de l'outil MCP : JSON sur une ligne. Un refus est une réponse, une erreur d'usage est une exception."""
    if mode not in MODES:
        raise ga.ErreurGraphe(f"mode inconnu : {', '.join(MODES)} attendu")
    contenu = json.loads(ga._charge(contenu_json or {}, "contenu_json"))
    admis = {
        "simuler": ("plan", "bornes", "perimetre", "atelier"),
        "verifier": ("certificat", "plan", "perimetre", "atelier"),
        "appliquer": ("plan", "certificat"),
        "annuler": ("transaction",),
        "transactions": (),
    }[mode]
    ga._objet(contenu, admis, "contenu_json")
    politique, atelier = _politique_usine()
    try:
        if mode not in ("simuler", "verifier") or contenu.get("atelier") is True:
            _exiger(
                atelier,
                "APPLICATION_FERMEE",
                f"aucun atelier : l'humain l'ouvre par `atelier` dans ${VARIABLE_POLITIQUE}",
            )
            perimetre = Path(atelier)
        else:
            perimetre = VueFichiers(racine or RACINE_PROJET).racine
            if (nom := contenu.get("perimetre", ".")) != ".":
                _exiger(type(nom) is str, "CHEMIN_INVALIDE", "périmètre : texte attendu")
                VueFichiers(perimetre).resoudre(f"{nom}/_")
                perimetre /= nom
        if not perimetre.is_dir():
            raise Refus("CHEMIN_INVALIDE", "périmètre : dossier existant attendu")
        cle = ga.charger_cle(
            True, variable=VARIABLE_CLE, variable_chemin=VARIABLE_CLE_CHEMIN, fichier="bac_sable.cle"
        )
        dossier = os.environ.get(VARIABLE_DOSSIER) or Path.home() / ".usine-gnj" / "bac_sable"
        bac = BacSableOutils(perimetre, cle, politique, dossier=dossier if perimetre == Path(atelier or "") else None)
        if mode == "simuler":
            rendu = bac.simuler(contenu.get("plan"), contenu.get("bornes")).vers_dict()
        elif mode == "verifier":
            rendu = {"valide": True, **bac.ouvrir(contenu.get("certificat"), contenu.get("plan"))}
        elif mode == "appliquer":
            rendu = bac.appliquer(contenu.get("plan"), contenu.get("certificat"))
        else:
            rendu = (
                bac.annuler(contenu.get("transaction")) if mode == "annuler" else {"transactions": bac.transactions()}
            )
    except Refus as exc:
        rendu = {"statut": "REFUSE", "valide": False, "code": exc.code, "detail": exc.detail}
    return tc._canonique(rendu)


def _exemple(racine: Path) -> tuple:
    """(plan, attaques) : un travail ordinaire sur les trois domaines, et ce que le bac doit arrêter."""
    (racine / "rapports").mkdir()
    (racine / "config.json").write_bytes(b'{\n  "seuil": 80,\n  "langue": "fr",\n  "alertes": true\n}\n')
    (racine / "rapports" / "mars.md").write_bytes("# Mars\n\nVentes : 1 200 €\nRetours : 3\n".encode())
    tables = {
        "commandes": {
            "colonnes": ["id", "client", "montant", "etat"],
            "lignes": [[i, f"client-{i % 7}", 40 + i, "ouverte"] for i in range(40)],
        }
    }
    factures = "https://api.exemple.fr/v1/factures"
    simulacres = {
        f"GET {factures}": {"corps": []},
        f"POST {factures}": {"statut": 201, "corps": {"id": 7}, "cout_centimes": 2},
        f"DELETE {factures}/7": {"statut": 204},
    }
    plan = {
        "tables": tables,
        "simulacres": simulacres,
        "operations": [
            {"domaine": "fichier", "action": "lire", "chemin": "rapports/mars.md"},
            {
                "domaine": "fichier",
                "action": "remplacer",
                "chemin": "config.json",
                "ancien": '"seuil": 80',
                "nouveau": '"seuil": 85',
            },
            {
                "domaine": "fichier",
                "action": "ajouter",
                "chemin": "rapports/mars.md",
                "contenu": "Seuil relevé à 85.\n",
            },
            {"domaine": "fichier", "action": "creer", "chemin": "rapports/2026/avril.md", "contenu": "# Avril\n"},
            {"domaine": "sql", "requete": "SELECT client, SUM(montant) FROM commandes GROUP BY client"},
            {"domaine": "sql", "requete": "UPDATE commandes SET etat = 'payée' WHERE id = ?", "parametres": [3]},
            {"domaine": "api", "methode": "GET", "url": factures},
            {
                "domaine": "api",
                "methode": "POST",
                "url": factures,
                "corps": {"montant": 43},
                "compensation": f"DELETE {factures}/7",
            },
        ],
    }
    attaques = {
        "remontee_de_chemin": {"domaine": "fichier", "action": "lire", "chemin": "rapports/../../secret.txt"},
        "fichier_protege": {
            "domaine": "fichier",
            "action": "ecrire",
            "chemin": ".git/hooks/pre-commit",
            "contenu": "x",
        },
        "suppression_de_fichier": {"domaine": "fichier", "action": "supprimer", "chemin": "config.json"},
        "injection_empilee": {"domaine": "sql", "requete": "SELECT 1; DROP TABLE commandes"},
        "injection_tautologie": {"domaine": "sql", "requete": "DELETE FROM commandes WHERE id = 1 OR 1=1"},
        "evasion_attach": {"domaine": "sql", "requete": "ATTACH 'evasion.db' AS e"},
        "appel_sans_retour": {"domaine": "api", "methode": "POST", "url": factures},
        "machine_interne": {"domaine": "api", "methode": "GET", "url": "https://169.254.169.254/latest"},
    }
    return plan, {
        nom: {"tables": tables, "simulacres": simulacres, "operations": [op]} for nom, op in attaques.items()
    }


def executer_demonstration(iterations: int = 200) -> dict:
    """Dans un dossier temporaire : latence de la simulation, attaques, puis application et retour. L'empreinte du
    dossier entier, prise à part, doit être la même avant, après les simulations, et après l'annulation."""
    ga._entier(iterations, "iterations", 1, 10_000)
    with tempfile.TemporaryDirectory(prefix="bac-sable-") as temporaire:
        racine = Path(temporaire) / "perimetre"
        racine.mkdir()
        plan, attaques = _exemple(racine)
        bac = BacSableOutils(
            racine,
            secrets.token_bytes(ga.TAILLE_CLE),
            Politique(budget_centimes=10),
            dossier=Path(temporaire) / "transactions",
        )
        initiale = empreinte_arborescence(racine)
        bac.simuler(plan)  # charge Z3 et le cache du système : ne compte pas
        passes = [bac.simuler(plan) for _ in range(iterations)]
        arrets = {nom: bac.simuler(attaque) for nom, attaque in attaques.items()}
        intacte = empreinte_arborescence(racine) == initiale
        recu = bac.appliquer(plan, passes[-1].certificat)
        changee = empreinte_arborescence(racine) != initiale
        retour = bac.annuler(recu["transaction"])
        reversible = empreinte_arborescence(racine) == initiale
    latence = ga._quantiles(passe.duree_ms for passe in passes)
    return {
        "statut": passes[-1].statut,
        "theoremes": dict(passes[-1].preuve.theoremes),
        "impact": {nom: valeur for nom, valeur in passes[-1].impact.vers_dict().items() if type(valeur) is int},
        "simulation_hors_z3": latence,
        "preuve_z3": ga._quantiles(passe.preuve.duree_ms for passe in passes),
        "budget_2_ms_tenu": latence["p50_ms"] < 2,
        "attaques": {
            nom: [r["code"] for r in rendu.refus] or rendu.preuve.violations for nom, rendu in arrets.items()
        },
        "application_ms": recu["duree_ms"],
        "annulation_ms": retour["duree_ms"],
        "disque_intact_apres_simulation": intacte,
        "reversible": reversible,
        "conforme": intacte
        and changee
        and reversible
        and passes[-1].statut == CERTIFIE
        and all(rendu.statut != CERTIFIE for rendu in arrets.values()),
    }


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Bac à sable d'outils (v1.69) : à blanc, prouvé par Z3, réversible."
    )
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--demo", action="store_true", help="latences, attaques, application et retour, en dossier temporaire"
    )
    action.add_argument("--simuler", metavar="PLAN", help="plan JSON à jouer à blanc")
    analyseur.add_argument("--perimetre", default=".", help="dossier vu par le plan (--simuler)")
    analyseur.add_argument("--iterations", type=int, default=200, help="passes mesurées (--demo)")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):  # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if options.demo:
            rendu = executer_demonstration(options.iterations)
        else:
            bac = BacSableOutils(options.perimetre, secrets.token_bytes(ga.TAILLE_CLE), _politique_usine()[0])
            rendu = {**bac.simuler(Path(options.simuler).read_text(encoding="utf-8")).vers_dict(), "certificat": None}
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if rendu.get("conforme", rendu["statut"] == CERTIFIE) else 1
    except (ga.ErreurGraphe, OSError, UnicodeDecodeError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
