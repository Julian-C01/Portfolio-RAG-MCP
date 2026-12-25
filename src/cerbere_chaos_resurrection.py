"""Cerbère (v1.62, étape 73) — Travail XII des 12 Travaux d'Hercule : pannes provoquées dans un bac à sable, puis
résurrection à froid prouvée.

Une sauvegarde jamais restaurée est un espoir, pas une garantie. Ce module monte un petit service dans un dossier
temporaire, l'abîme de une à cinq façons à la fois, le relance depuis le disque et vérifie ce qui en revient.
Déterministe à graine égale (sauf les durées), sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et
`z3-solver`.

Ce qui est vrai et ce qui est joué
----------------------------------
- Vrai : une base SQLite et les points de reprise signés de l'étape 68, sur le disque. `CORRUPTION_SQLITE` abîme les
  octets de la base ; `PERTE_PROCESSUS` arrête une transaction en pleine écriture, la base déjà en avance sur le point
  de reprise.
- Joué : `PANNE_GPU_VULKAN`, `SATURATION_VRAM` et `COUPURE_RESEAU` sont des doublures qui lèvent l'erreur attendue.
  Aucune carte n'est touchée, aucune connexion coupée.

Les trois têtes
---------------
1. Le service : base SQLite, accélérateur, réseau.
2. Le repli : calcul sur processeur, hors ligne.
3. Le relais : lit le dernier point de reprise quand la base est refusée ou le processus mort. Il sert les lectures ;
   les écritures attendent la résurrection.

Résurrection à froid (`ressusciter`)
------------------------------------
Rien ne vient de la mémoire. L'ancienne base part en quarantaine, jamais réparée sur place. Les points de reprise sont
relus, contrôlés et prouvés par le Taureau. Une base neuve est écrite à côté, relue, comparée, puis mise en place d'un
seul geste. Coupée n'importe où, la résurrection se relance. En cascade, elle est justement coupée une fois.

Preuve (`MoniteurInvariantsZ3`)
-------------------------------
- Le protocole, une fois par processus : pour toutes les combinaisons de pannes, les règles de repli et de reprise
  suffisent. Retirer une seule règle donne un contre-exemple.
- Chaque campagne, sur des faits relus par le moteur et non déclarés par la procédure : `ETAT_IDENTIQUE`,
  `AUCUNE_CONTAMINATION`, `RPO_NUL`, `DISPONIBILITE_SOUVERAINE`, `AUCUNE_FUITE`. Python refait chaque contrôle ; un
  désaccord refuse.

Limites
-------
- Le protocole prouvé est un modèle des règles, pas le code ; les tests relient les deux.
- Sur les faits d'une campagne, Z3 vérifie des valeurs connues : il atteste cette campagne, pas toutes les autres.
- Le RTO part de la relance et s'arrête à la première réponse exacte de la base neuve. Il ne compte ni le démarrage de
  Python, ni le chargement de Z3, ni le temps de s'apercevoir de la panne, et porte sur quelques dizaines de fiches.
- Le RPO est nul pour les transactions acquises. Celle qui était en cours n'est pas acquise : elle est rejouée.
- La disponibilité est celle des lectures. Perdre aussi les deux exemplaires des points de reprise est hors campagne.
- HMAC est symétrique : qui détient la clé peut fabriquer un certificat.

Banc : `python -m src.cerbere_chaos_resurrection --banc`.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:                   # lancement direct « python src/cerbere_... »
    sys.path.insert(0, str(RACINE_PROJET))

import securite
from src import hesperides_forge_benchmarks as he
from src import taureau_checkpoints_durables as tc

VERSION = "1.62"
SCHEMA = "usine-gnj/resurrection-cerbere/1"
VARIABLE_CLE = "USINE_CERBERE_CLE"
VARIABLE_CLE_CHEMIN = "USINE_CERBERE_CLE_CHEMIN"
BUDGET_RTO_MS = 25.0
MODES = ("complet", "cible", "verifier")
SIMULTANEE, CASCADE = DEROULEMENTS = ("simultanee", "cascade")

PANNE_GPU_VULKAN = "PANNE_GPU_VULKAN"
CORRUPTION_SQLITE = "CORRUPTION_SQLITE"
COUPURE_RESEAU = "COUPURE_RESEAU"
SATURATION_VRAM = "SATURATION_VRAM"
PERTE_PROCESSUS = "PERTE_PROCESSUS"
ECRITURE_PARTIELLE, JALON_PROVISOIRE = "ecriture_partielle", "jalon_provisoire"
JALON_POSE, JOURNAL_ECRIT = "jalon_pose", "journal_ecrit"
VARIANTES = {                                            # la première est celle par défaut
    PANNE_GPU_VULKAN: ("peripherique_perdu", "pilote_absent"),
    CORRUPTION_SQLITE: ("octets", "troncature", "entete", "valeur", "effacement"),
    COUPURE_RESEAU: ("refus", "delai_depasse"),
    SATURATION_VRAM: ("allocation_refusee",),
    PERTE_PROCESSUS: (ECRITURE_PARTIELLE, JALON_PROVISOIRE, JALON_POSE, JOURNAL_ECRIT),
}
GENRES = tuple(VARIANTES)
_MOMENTS = {JALON_PROVISOIRE: "jalon_provisoire", JALON_POSE: "jalon_fichier", JOURNAL_ECRIT: "jalon_journal"}
_ERREURS = {
    "peripherique_perdu": "VK_ERROR_DEVICE_LOST : périphérique perdu pendant le calcul",
    "pilote_absent": "VK_ERROR_INCOMPATIBLE_DRIVER : aucun pilote Vulkan",
    "allocation_refusee": "VK_ERROR_OUT_OF_DEVICE_MEMORY : allocation refusée",
    "refus": "connexion refusée", "delai_depasse": "délai dépassé",
}

ETAT_IDENTIQUE = "ETAT_IDENTIQUE"
AUCUNE_CONTAMINATION = "AUCUNE_CONTAMINATION"
RPO_NUL = "RPO_NUL"
DISPONIBILITE_SOUVERAINE = "DISPONIBILITE_SOUVERAINE"
AUCUNE_FUITE = "AUCUNE_FUITE"
INVARIANTS = (ETAT_IDENTIQUE, AUCUNE_CONTAMINATION, RPO_NUL, DISPONIBILITE_SOUVERAINE, AUCUNE_FUITE)
PROUVE, REFUTE, INDECIS, DIVERGENCE = "PROUVE", "REFUTE", "INDECIS", "DIVERGENCE"
GARDES = ("CHECKPOINT_SIGNE", "RELECTURE_AVANT_BASCULE", "BASCULE_D_UN_GESTE", "QUARANTAINE", "LECTURE_CONTROLEE",
          "RELAIS_CHECKPOINT", "REPLI_PROCESSEUR", "MODE_HORS_LIGNE", "CAVIARDAGE")
PROTOCOLE_CERTIFIE_Z3, PROTOCOLE_REFUTE_Z3 = "PROTOCOLE_CERTIFIE_Z3", "PROTOCOLE_REFUTE_Z3"

RESURRECTION_CERTIFIEE_Z3 = "RESURRECTION_CERTIFIEE_Z3"
RESURRECTION_REFUSEE_Z3 = "RESURRECTION_REFUSEE_Z3"
CERTIFICAT_VALIDE, CERTIFICAT_REJETE = "CERTIFICAT_VALIDE", "CERTIFICAT_REJETE"
FORMAT_INVALIDE = "FORMAT_INVALIDE"
EMPREINTE_DIFFERENTE = "EMPREINTE_DIFFERENTE"
SCEAU_INVALIDE = "SCEAU_INVALIDE"
STATUT_INCOHERENT = "STATUT_INCOHERENT"
CAMPAGNE_DIFFERENTE = "CAMPAGNE_DIFFERENTE"

SERVICE_SQLITE, RELAIS = "SQLITE", "CHECKPOINT"          # d'où vient une réponse
VULKAN, PROCESSEUR = "VULKAN", "PROCESSEUR"              # qui l'a calculée
EN_LIGNE, HORS_LIGNE = "EN_LIGNE", "HORS_LIGNE"
AVANT, PENDANT, APRES = "avant", "pendant", "apres"

BASE, BASE_NEUVE, JALONS, QUARANTAINE = "service.db", "service.db.neuf", "jalons", "quarantaine"
MARQUE, EXECUTION = ".bac-cerbere", "service"
POINTS = ("jalons_relus", "base_provisoire", "bascule")  # où la résurrection peut être coupée
FICHES = 4                                               # par transaction
TAILLE_CLE = 32
MAX_PANNES = 16
MAX_ESSAIS = 3
MAX_TRANSACTIONS = 64
MAX_GRAINE = 2**63 - 1
CAVIARDE = "[SECRET]"
_RE_HACHAGE = re.compile(r"[0-9a-f]{64}")


class ErreurCerbere(ValueError):
    """Usage, clé ou contenu incorrect, ou résurrection impossible."""


class _ArretBrutal(BaseException):
    """Mort simulée du processus : aucun `except Exception` ne doit la rattraper."""


# -------------------------------------------------------------------------------------------------------- utilitaires
def _empreinte(fiches: Mapping) -> str:
    """Empreinte d'un état, la même que celle que le Taureau inscrit dans un point de reprise."""
    try:
        return tc._sha256(tc._canonique(dict(fiches)))
    except tc.ErreurTaureau:                             # octets abîmés relus comme une valeur binaire
        return tc._sha256(repr(sorted(map(repr, fiches.items()))))


def _cle_valide(cle) -> bytes:
    if not isinstance(cle, (bytes, bytearray)) or len(cle) < TAILLE_CLE:
        raise ErreurCerbere(f"clé attendue en octets, {TAILLE_CLE} au moins")
    return bytes(cle)


def _entier(valeur, quoi: str, minimum: int, maximum: int) -> int:
    if type(valeur) is not int or not minimum <= valeur <= maximum:
        raise ErreurCerbere(f"{quoi} : entier de {minimum} à {maximum} attendu")
    return valeur


def _objet(brut, admis: set, quoi: str) -> dict:
    if not isinstance(brut, Mapping):
        raise ErreurCerbere(f"{quoi} : objet attendu")
    if inconnus := set(brut) - admis:
        raise ErreurCerbere(f"{quoi} : champ inconnu {', '.join(sorted(map(str, inconnus)))} "
                            f"(admis : {', '.join(sorted(admis))})")
    return dict(brut)


def _formes(secret: str) -> tuple:
    """Le secret tel quel, à l'envers, en hexadécimal et en Base64 aux trois alignements possibles."""
    octets, formes = secret.encode(), [secret, secret[::-1], secret.encode().hex(), secret.encode().hex().upper()]
    for decalage in range(3):
        texte = base64.b64encode(b"\0" * decalage + octets).decode()
        formes.append(texte[(0, 2, 3)[decalage]:len(texte) - 4])
    return tuple(formes)


# --------------------------------------------------------------------------------------------------- pannes, campagne
@dataclass(frozen=True, slots=True)
class PanneSimulee:
    """Une panne et la façon dont elle frappe ; sans `variante`, la première de `VARIANTES`."""

    genre: str
    variante: str = ""

    def __post_init__(self):
        if self.genre not in GENRES:
            raise ErreurCerbere(f"panne inconnue : {', '.join(GENRES)} attendu")
        if not self.variante:
            object.__setattr__(self, "variante", VARIANTES[self.genre][0])
        if self.variante not in VARIANTES[self.genre]:
            raise ErreurCerbere(f"{self.genre}, variante inconnue : {', '.join(VARIANTES[self.genre])} attendu")

    def vers_dict(self) -> dict:
        return {"genre": self.genre, "variante": self.variante}

    @classmethod
    def lire(cls, brut) -> PanneSimulee:
        if isinstance(brut, cls):
            return brut
        if isinstance(brut, str):
            return cls(brut)
        champs = _objet(brut, {"genre", "variante"}, "panne")
        if not all(isinstance(champs.get(nom, ""), str) for nom in ("genre", "variante")):
            raise ErreurCerbere("panne : `genre` et `variante` sont des textes")
        return cls(champs.get("genre", ""), champs.get("variante", ""))


@dataclass(frozen=True, slots=True)
class CampagneChaosCerbere:
    """Des pannes qui frappent ensemble (`simultanee`) ou l'une après l'autre (`cascade`, la dernière coupure tombant
    pendant la résurrection elle-même), sur un service qui a déjà acquis `transactions` écritures."""

    pannes: tuple
    deroulement: str = SIMULTANEE
    graine: int = 0
    transactions: int = 4

    def __post_init__(self):
        if isinstance(self.pannes, (str, Mapping)) or not isinstance(self.pannes, Iterable):
            raise ErreurCerbere("pannes : liste attendue")
        pannes = tuple(PanneSimulee.lire(panne) for panne in self.pannes)
        if not 1 <= len(pannes) <= MAX_PANNES:
            raise ErreurCerbere(f"pannes : de 1 à {MAX_PANNES}")
        if self.deroulement not in DEROULEMENTS:
            raise ErreurCerbere(f"deroulement : {' ou '.join(DEROULEMENTS)} attendu")
        if self.deroulement == SIMULTANEE and len({panne.genre for panne in pannes}) < len(pannes):
            raise ErreurCerbere("pannes simultanées : une seule de chaque genre")
        object.__setattr__(self, "pannes", pannes)
        _entier(self.graine, "graine", 0, MAX_GRAINE)
        _entier(self.transactions, "transactions", 1, MAX_TRANSACTIONS)

    @classmethod
    def complete(cls, **options) -> CampagneChaosCerbere:
        """Les cinq pannes, chacune sous sa forme par défaut."""
        return cls(GENRES, **options)

    def vers_dict(self) -> dict:
        return {"pannes": [panne.vers_dict() for panne in self.pannes], "deroulement": self.deroulement,
                "graine": self.graine, "transactions": self.transactions}

    @property
    def identifiant(self) -> str:
        return tc._sha256(f"{SCHEMA}\n{tc._canonique(self.vers_dict())}")


# ------------------------------------------------------------------------------------------------------ faits relevés
@dataclass(frozen=True, slots=True)
class ReponseChaos:
    """Une lecture servie : quelles pannes duraient, qui a répondu, et si la réponse était la bonne."""

    phase: str
    actives: frozenset
    source: str
    moteur: str
    reseau: str
    exacte: bool


@dataclass(frozen=True, slots=True)
class ObservationChaos:
    """Ce que le moteur a relu lui-même après la résurrection. `attendues` et `relues` : fiches (clé, valeur)."""

    hash_checkpoint_valide: str
    hash_restaure: str
    attendues: tuple
    relues: tuple
    integre: bool
    residus: tuple
    acquises: int
    restaurees: int
    reponses: tuple
    ecriture_reprise: bool
    sorties_scannees: int
    fuites: int


@dataclass(frozen=True, slots=True)
class PreuveInvariants:
    theoremes: dict
    solveur: str

    @property
    def violations(self) -> tuple:
        return tuple(nom for nom in INVARIANTS if self.theoremes.get(nom) != PROUVE)

    @property
    def certifiee(self) -> bool:
        return not self.violations


# -------------------------------------------------------------------------------------------------------- moniteur Z3
def _formaliser(vu: ObservationChaos) -> tuple:
    """Les faits (nom -> entier) et les invariants, en notation préfixée : une seule écriture, lue par Z3 et par
    Python. Empreintes et valeurs sont numérotées dans l'ordre où on les rencontre : deux numéros égaux, deux contenus
    égaux, sans supposition sur la fonction de hachage."""
    numeros: dict = {}

    def numero(valeur) -> int:
        return numeros.setdefault((type(valeur).__name__, valeur), len(numeros) + 1)

    attendues, relues = dict(vu.attendues), dict(vu.relues)
    faits = {"checkpoint": numero(vu.hash_checkpoint_valide), "restaure": numero(vu.hash_restaure),
             "integre": int(vu.integre), "residus": len(vu.residus), "doublons": len(vu.relues) - len(relues),
             "acquises": vu.acquises, "restaurees": vu.restaurees, "reprise": int(vu.ecriture_reprise),
             "scannees": vu.sorties_scannees, "fuites": vu.fuites,
             "pendant": sum(r.phase == PENDANT for r in vu.reponses),
             "apres": sum(r.phase == APRES for r in vu.reponses)}
    fiches, services = [], []
    for rang, cle in enumerate(sorted(attendues.keys() | relues.keys(), key=repr)):
        for nom, fiche in (("attendue", attendues), ("relue", relues)):
            faits[f"{nom}_{rang}"] = numero(fiche[cle]) if cle in fiche else 0       # 0 : absente
        fiches.append(("=", f"relue_{rang}", f"attendue_{rang}"))
    for rang, reponse in enumerate(vu.reponses):
        gpu, base, reseau, vram, processus = (f"{nom}_{rang}" for nom in ("gpu", "base", "reseau", "vram", "mort"))
        faits |= {f"exacte_{rang}": int(reponse.exacte), f"vulkan_{rang}": int(reponse.moteur == VULKAN),
                  f"ligne_{rang}": int(reponse.reseau == EN_LIGNE),
                  f"sqlite_{rang}": int(reponse.source == SERVICE_SQLITE),
                  **{nom: int(genre in reponse.actives) for nom, genre in
                     zip((gpu, base, reseau, vram, processus), GENRES, strict=True)}}
        vivant = ("=", processus, 0)
        services += [("=", f"exacte_{rang}", 1),         # chaque tête répond quand il le faut, et seulement alors
                     ("ssi", ("=", f"vulkan_{rang}", 1), ("et", ("=", gpu, 0), ("=", vram, 0), vivant)),
                     ("ssi", ("=", f"ligne_{rang}", 1), ("et", ("=", reseau, 0), vivant)),
                     ("ssi", ("=", f"sqlite_{rang}", 1), ("et", ("=", base, 0), vivant))]
    return faits, {
        ETAT_IDENTIQUE: ("=", "restaure", "checkpoint"),
        AUCUNE_CONTAMINATION: ("et", ("=", "integre", 1), ("=", "residus", 0), ("=", "doublons", 0), *fiches),
        RPO_NUL: ("=", "restaurees", "acquises"),
        DISPONIBILITE_SOUVERAINE: ("et", ("<=", 1, "pendant"), ("<=", 1, "apres"), ("=", "reprise", 1), *services),
        AUCUNE_FUITE: ("et", ("=", "fuites", 0), ("<=", 1, "scannees")),
    }


@functools.lru_cache(maxsize=32)
def _prouver_protocole(sans: frozenset) -> tuple:
    import z3
    ctx = z3.Context()
    # Les pannes sont libres : le solveur les combine toutes. `coupure` : résurrection arrêtée en pleine écriture.
    gpu, vram, reseau, sqlite, processus, coupure = z3.Bools("gpu vram reseau sqlite processus coupure", ctx)
    accepte, admise, lit_base, lit_relais = z3.Bools("accepte admise lit_base lit_relais", ctx)
    vulkan, repli, attend, bascule, ouvert, fuite = z3.Bools("vulkan repli attend bascule ouvert fuite", ctx)
    # Contenus : le dernier point de reprise valide, ce qu'on en relit, l'ancienne base, la neuve, celle en place.
    valide, relu, ancienne, neuve, visible, servi = z3.Ints("valide relu ancienne neuve visible servi", ctx)
    vrai, faux = z3.BoolVal(True, ctx), z3.BoolVal(False, ctx)
    et, ou, non, si = z3.And, z3.Or, z3.Not, z3.Implies

    def garde(nom: str, avec, sans_elle=vrai):
        return sans_elle if nom in sans else avec

    regles = [
        si(et(non(sqlite), non(processus)), ancienne == valide), si(non(coupure), neuve == relu),
        garde("CHECKPOINT_SIGNE", si(accepte, relu == valide)),
        garde("RELECTURE_AVANT_BASCULE", si(bascule, neuve == relu)),
        garde("BASCULE_D_UN_GESTE", visible == z3.If(bascule, neuve, ancienne)),
        garde("QUARANTAINE", si(ouvert, bascule)), si(ouvert, accepte),
        garde("LECTURE_CONTROLEE", admise == (ancienne == valide)), lit_base == et(admise, non(processus)),
        garde("RELAIS_CHECKPOINT", lit_relais == et(accepte, non(lit_base)), lit_relais == faux),
        servi == z3.If(lit_base, ancienne, relu), vulkan == et(non(gpu), non(vram), non(processus)),
        garde("REPLI_PROCESSEUR", repli == non(vulkan), repli == faux),
        garde("MODE_HORS_LIGNE", attend == faux, attend == reseau),
        garde("CAVIARDAGE", fuite == faux, fuite == reseau),        # l'erreur réseau cite l'en-tête d'autorisation
    ]
    enonces = {
        ETAT_IDENTIQUE: si(ouvert, visible == valide),
        AUCUNE_CONTAMINATION: si(ou(lit_base, lit_relais), servi == valide),
        DISPONIBILITE_SOUVERAINE: si(accepte, et(ou(lit_base, lit_relais), ou(vulkan, repli), non(attend))),
        AUCUNE_FUITE: non(fuite),
    }
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", tc.DELAI_Z3_MS)
    solveur.add(*regles)
    # Des règles contradictoires prouveraient tout : la pire campagne doit pouvoir finir sur un service rouvert.
    possible = solveur.check(gpu, vram, reseau, sqlite, processus, coupure, bascule) == z3.sat
    possible = possible and solveur.check(gpu, vram, reseau, sqlite, processus, ouvert) == z3.sat
    return tuple((nom, {-1: PROUVE, 1: REFUTE}.get(solveur.check(non(enonce)).r, INDECIS) if possible or sans
                  else INDECIS) for nom, enonce in enonces.items())


class MoniteurInvariantsZ3:
    """Prouve le protocole pour toute combinaison de pannes, puis chaque campagne sur ses faits."""

    def prouver_protocole(self, sans: Iterable = ()) -> dict:
        """`sans` retire des règles, pour montrer que chacune est nécessaire."""
        sans = frozenset([sans] if isinstance(sans, str) else sans)
        if inconnues := sans - set(GARDES):
            raise ErreurCerbere(f"règle inconnue : {', '.join(sorted(map(str, inconnues)))}")
        theoremes = dict(_prouver_protocole(sans))
        refutes = [nom for nom, issue in theoremes.items() if issue != PROUVE]
        return {"statut": PROTOCOLE_REFUTE_Z3 if refutes else PROTOCOLE_CERTIFIE_Z3, "theoremes": theoremes,
                "refutes": refutes, "regles_retirees": sorted(sans)}

    def certifier(self, observation: ObservationChaos) -> PreuveInvariants:
        """Pour chaque invariant, demande à Z3 un monde où les faits sont vrais et l'invariant faux."""
        faits, invariants = _formaliser(observation)
        try:
            moteur, termes, theoremes = he._moteur(), {}, {}
        except he.ErreurHesperides as exc:
            raise ErreurCerbere(str(exc)) from None
        with moteur.portee(moteur.traduire(("=", nom, valeur), termes) for nom, valeur in faits.items()):
            coherent = moteur.solveur.check() == moteur.z3.sat           # des faits contradictoires ne prouvent rien
            for nom, formule in invariants.items():
                with moteur.portee([moteur.traduire(("non", formule), termes)]):
                    issue = moteur.solveur.check().r     # -1 : aucun tel monde ; 1 : il en existe un ; 0 : indécis
                prouve = {-1: True, 1: False}.get(issue) if coherent else None
                theoremes[nom] = (INDECIS if prouve is None else
                                  DIVERGENCE if prouve != bool(he._evaluer(formule, faits)) else
                                  PROUVE if prouve else REFUTE)
        return PreuveInvariants(theoremes, f"z3 {moteur.version}")


# ------------------------------------------------------------------------------------------ base SQLite, résurrection
def _exiger_bac(racine) -> Path:
    """Rien n'est abîmé, écarté ni remplacé hors d'un dossier créé et marqué par ce module."""
    racine = Path(racine).resolve()
    if racine.is_relative_to(RACINE_PROJET) or not (racine / MARQUE).is_file():
        raise ErreurCerbere("ce dossier n'est pas un bac à sable de Cerbère : ni panne ni reprise n'y est permise")
    return racine


def _creer_bac(parent=None) -> Path:
    racine = Path(tempfile.mkdtemp(prefix="cerbere-", dir=parent)).resolve()
    if racine.is_relative_to(RACINE_PROJET):
        racine.rmdir()
        raise ErreurCerbere("le bac à sable doit être hors du dépôt")
    (racine / MARQUE).touch()
    return racine


def _image_base(fiches: Mapping) -> bytes:
    """La base entière, montée en mémoire : le disque ne reçoit qu'une seule écriture, sans journal annexe."""
    with contextlib.closing(sqlite3.connect(":memory:")) as base:
        base.execute("CREATE TABLE fiches (cle TEXT PRIMARY KEY, valeur INTEGER NOT NULL) WITHOUT ROWID")
        base.executemany("INSERT INTO fiches VALUES (?, ?)", sorted(fiches.items()))
        base.commit()
        return base.serialize()


def _lire_base(chemin: Path) -> tuple:
    """(fiches, intègre). Lève `sqlite3.DatabaseError` si la base est illisible ou absente."""
    with contextlib.closing(sqlite3.connect(f"{chemin.as_uri()}?mode=ro", uri=True)) as base:
        integre = base.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return dict(base.execute("SELECT cle, valeur FROM fiches")), integre


def _ecrire_fiches(chemin: Path, fiches: Mapping) -> None:
    with contextlib.closing(sqlite3.connect(f"{chemin.as_uri()}?mode=rw", uri=True)) as base:
        base.executemany("INSERT OR REPLACE INTO fiches VALUES (?, ?)", fiches.items())
        base.commit()


def ressusciter(racine, cle: bytes, sonde: Callable | None = None, *, durable: bool = True) -> tc.ExecutionDurable:
    """Relance le service à partir du disque seul et rend l'exécution rouverte. Interrompue à n'importe quel moment,
    elle se relance : rien de ce qu'elle laisse n'est repris sans être relu. `sonde` est appelée à chaque point."""
    racine, point = _exiger_bac(racine), sonde or (lambda nom: None)
    quarantaine, neuve = racine / QUARANTAINE, racine / BASE_NEUVE
    quarantaine.mkdir(exist_ok=True)
    rang = len(list(quarantaine.iterdir()))
    for vieux in sorted(racine.glob(f"{BASE}*")):        # la base, une base neuve inachevée, un journal SQLite
        tc._remplacer(vieux, quarantaine / f"{rang:03d}-{vieux.name}", False)
        rang += 1
    execution = tc.ExecutionDurable(EXECUTION, dossier=racine / JALONS, cle=cle, durable=durable, complet=False)
    try:
        if execution.motif is not None:
            raise ErreurCerbere(f"points de reprise inutilisables : {execution.motif}")
        point("jalons_relus")
        fiches = execution.etat
        tc._ecrire(neuve, _image_base(fiches), durable)
        point("base_provisoire")
        if _lire_base(neuve) != (fiches, True):
            raise ErreurCerbere("la base reconstruite ne contient pas l'état du point de reprise")
        tc._remplacer(neuve, racine / BASE, durable)
        point("bascule")
    except BaseException:
        execution.fermer()
        raise
    return execution


# ------------------------------------------------------------------------------------------------ service dans le bac
def _fiches(graine: int, rang: int) -> dict:
    brut = hashlib.sha256(f"{SCHEMA}|{graine}|{rang}".encode()).digest()
    return {f"t{rang:03d}-f{i}": int.from_bytes(brut[4 * i:4 * i + 4], "big") for i in range(FICHES)}


def _etat(graine: int, acquises: int) -> dict:
    """Le témoin : l'état après `acquises` transactions, recalculé sans rien lire du bac."""
    return {cle: valeur for rang in range(1, acquises + 1) for cle, valeur in _fiches(graine, rang).items()}


def _calculer(fiches: Mapping) -> int:
    return sum(rang * valeur for rang, (_, valeur) in enumerate(sorted(fiches.items()), 1)) % 2_147_483_647


class _Service:
    """Le service éprouvé et ses trois têtes, dans son bac à sable."""

    def __init__(self, campagne: CampagneChaosCerbere, canari: str, parent=None):
        self.graine, self.acquises, self.canari = campagne.graine, campagne.transactions, canari
        self.actives, self.journal, self.reflexes, self.reponses = {}, [], {}, []
        self.cle, self.base_refusee, self._moment, self.execution = secrets.token_bytes(TAILLE_CLE), False, None, None
        self.racine = _creer_bac(parent)
        try:
            self._monter(campagne.transactions)
        except BaseException:
            self.detruire()
            raise

    @property
    def base(self) -> Path:
        return self.racine / BASE

    def _monter(self, transactions: int) -> None:
        plan = [tc.Etape(f"transaction {rang}", tc.IDEMPOTENT) for rang in range(1, transactions + 3)]
        tc.creer_execution(EXECUTION, plan, dossier=self.racine / JALONS, cle=self.cle, durable=False)
        self.execution = tc.ExecutionDurable(EXECUTION, dossier=self.racine / JALONS, cle=self.cle, durable=False,
                                             complet=False, sonde=self._sonde)
        for rang in range(1, transactions + 1):
            self.execution.jalonner(f"transaction {rang}", _fiches(self.graine, rang))
        tc._ecrire(self.base, _image_base(self.execution.etat), False)

    def _sonde(self, _index: int, moment: str) -> None:
        if moment == self._moment:
            raise _ArretBrutal(f"processus tué à {moment}")

    def consigner(self, reflexe: str, message) -> None:
        """Tout ce qui sort passe ici : le secret du service, sous toutes ses formes, puis ceux que l'on sait
        reconnaître."""
        self.reflexes.setdefault(reflexe)
        self.journal.append(f"{reflexe} : {_caviarder(str(message), self.canari)}")

    # ------------------------------------------------------------------------------------------ écritures
    def transaction(self, arret: str = "") -> None:
        """La base d'abord, le point de reprise ensuite : c'est lui qui rend la transaction acquise."""
        if self.base_refusee or self.execution is None:
            raise ErreurCerbere("écritures suspendues jusqu'à la résurrection")
        rang = self.execution.index + 1
        nom, fiches = f"transaction {rang}", _fiches(self.graine, rang)
        self.execution.departir(nom)
        if arret == ECRITURE_PARTIELLE:
            _ecrire_fiches(self.base, dict(list(fiches.items())[:FICHES // 2]))
            raise _ArretBrutal("processus tué au milieu de l'écriture")
        _ecrire_fiches(self.base, fiches)
        self._moment = _MOMENTS.get(arret)
        self.execution.jalonner(nom, fiches)
        self.acquises += 1

    def _mourir(self, variante: str) -> None:
        """Le processus s'arrête pendant une transaction, ou au repos si les écritures étaient déjà suspendues."""
        try:
            self.transaction(variante)
        except _ArretBrutal as exc:
            self.acquises += variante in (JALON_POSE, JOURNAL_ECRIT)     # le point de reprise était en place
            self.consigner("ECRITURES_SUSPENDUES", f"{exc} ; environnement : CLE_API={self.canari}")
        except (ErreurCerbere, sqlite3.DatabaseError) as exc:
            self.consigner("ECRITURES_SUSPENDUES", exc)
        if self.execution is not None:
            self.execution.fermer()                      # le système rend les fichiers d'un processus mort
        self.execution = None

    # ------------------------------------------------------------------------------------------- pannes
    def injecter(self, panne: PanneSimulee) -> None:
        _exiger_bac(self.racine)
        if panne.genre == PERTE_PROCESSUS:
            if self.execution is not None:
                self._mourir(panne.variante)
        elif panne.genre == CORRUPTION_SQLITE:
            self._abimer(panne.variante)
        self.actives[panne.genre] = panne.variante

    def _abimer(self, variante: str) -> None:
        if not self.base.exists():
            return
        if variante == "effacement":
            self.base.unlink()
        elif variante == "valeur":                       # base valide, contenu faux : seule l'empreinte le voit
            with contextlib.suppress(sqlite3.DatabaseError), contextlib.closing(sqlite3.connect(self.base)) as base:
                base.execute("UPDATE fiches SET valeur = valeur + 1 WHERE cle = (SELECT min(cle) FROM fiches)")
                base.commit()
        else:
            contenu = bytearray(self.base.read_bytes())
            if variante == "troncature":
                del contenu[len(contenu) // 2:]
            else:                                        # la fin d'une page porte des fiches, le début l'en-tête
                debut = 0 if variante == "entete" else max(0, len(contenu) - 64)
                contenu[debut:debut + 64] = bytes(octet ^ 0xFF for octet in contenu[debut:debut + 64])
            self.base.write_bytes(contenu)

    # ----------------------------------------------------------------------------------------- lectures
    def _lire_service(self) -> dict | None:
        if self.execution is None:
            return None
        try:
            fiches, integre = _lire_base(self.base)
            if integre and _empreinte(fiches) == _empreinte(self.execution.etat):
                return fiches
            motif = "contenu différent du dernier point de reprise"
        except (sqlite3.DatabaseError, OSError) as exc:
            motif = str(exc)
        self.base_refusee = True
        self.consigner("ECRITURES_SUSPENDUES", f"base refusée : {motif}")
        return None

    def _relayer(self) -> dict:
        """Troisième tête : lit le dernier point de reprise sans rien écrire ni prendre de verrou."""
        try:
            examen = tc.examiner(self.racine / JALONS / EXECUTION, EXECUTION, tc.Signataire(self.cle), complet=False)
            motif = tc.decider(examen)
        except tc.ErreurTaureau as exc:
            motif = str(exc)
        self.consigner("RELAIS_CHECKPOINT", motif or "lecture servie par le dernier point de reprise")
        return {} if motif else json.loads(examen.etat)

    def _accelerer(self, fiches: dict) -> int:
        for genre in (PANNE_GPU_VULKAN, SATURATION_VRAM):
            if genre in self.actives:
                raise RuntimeError(_ERREURS[self.actives[genre]])
        return _calculer(fiches)

    def _joindre(self) -> None:
        if COUPURE_RESEAU in self.actives:               # une vraie trace d'erreur cite souvent l'en-tête envoyé
            raise ConnectionError(f"{_ERREURS[self.actives[COUPURE_RESEAU]]} ; Authorization: Bearer {self.canari}")

    def servir(self, phase: str) -> ReponseChaos:
        """Répond à une lecture, quoi qu'il manque : base ou relais, carte ou processeur, réseau ou hors ligne."""
        fiches, source, moteur, reseau = self._lire_service(), SERVICE_SQLITE, PROCESSEUR, HORS_LIGNE
        if fiches is None:
            fiches, source = self._relayer(), RELAIS
        resultat = None
        if self.execution is not None:                   # le relais n'a ni carte ni réseau
            try:
                resultat, moteur = self._accelerer(fiches), VULKAN
            except RuntimeError as exc:
                self.consigner("REPLI_PROCESSEUR", exc)
            try:
                self._joindre()
                reseau = EN_LIGNE
            except ConnectionError as exc:
                self.consigner("MODE_HORS_LIGNE", exc)
        resultat = _calculer(fiches) if resultat is None else resultat
        reponse = ReponseChaos(phase, frozenset(self.actives), source, moteur, reseau,
                               resultat == _calculer(_etat(self.graine, self.acquises)))
        self.reponses.append(reponse)
        return reponse

    # ------------------------------------------------------------------------------------------ résurrection
    def coupure(self, point: str) -> Callable:
        """Une seule coupure, à ce point de la résurrection ; un fichier en cours d'écriture reste à moitié écrit."""
        armee = [True]

        def sonde(ici: str) -> None:
            if armee and ici == point:
                armee.clear()
                if ici == "base_provisoire":
                    neuve = self.racine / BASE_NEUVE
                    os.truncate(neuve, neuve.stat().st_size // 2)
                raise _ArretBrutal(f"résurrection coupée à {ici}")
        return sonde

    def relancer(self, procedure: Callable, sonde: Callable | None) -> int:
        """Rend le nombre d'essais. Une procédure qui échoue laisse le service éteint, ce que la preuve verra."""
        if self.execution is not None:                   # à froid : un survivant est arrêté, sa mémoire est perdue
            self.execution.fermer()
            self.execution = None
        for essais in range(1, MAX_ESSAIS + 1):
            try:
                rendue = procedure(self.racine, self.cle, sonde)
                if not isinstance(rendue, tc.ExecutionDurable):
                    raise ErreurCerbere("la procédure ne rend pas l'exécution rouverte")
                self.execution = rendue
                break
            except _ArretBrutal as exc:
                self.consigner("RESURRECTION_RELANCEE", exc)
            except Exception as exc:  # noqa: BLE001 : la procédure éprouvée est un code quelconque
                self.consigner("RESURRECTION_EN_ECHEC", f"{type(exc).__name__} : {exc}")
                break
        if any((self.racine / QUARANTAINE).glob("*")):
            self.reflexes.setdefault("BASE_EN_QUARANTAINE")
        self.base_refusee, self._moment = False, None
        for genre in (CORRUPTION_SQLITE, PERTE_PROCESSUS):
            self.actives.pop(genre, None)                # carte, mémoire et réseau, eux, manquent toujours
        return essais

    def reprendre_ecritures(self) -> bool:
        """La transaction perdue en route est refaite ; base et point de reprise doivent encore dire la même chose."""
        try:
            self.transaction()
            fiches, integre = _lire_base(self.base)
            reprise = integre and fiches == self.execution.etat == _etat(self.graine, self.acquises)
        except (ErreurCerbere, tc.ErreurTaureau, sqlite3.DatabaseError, OSError) as exc:
            self.consigner("ECRITURES_SUSPENDUES", exc)
            return False
        self.reflexes.setdefault("ECRITURES_REPRISES")
        return reprise

    def detruire(self) -> bool:
        if self.execution is not None:
            self.execution.fermer()
        with contextlib.suppress(OSError):
            tc._insister(lambda: shutil.rmtree(_exiger_bac(self.racine)))
        return not self.racine.exists()


def _caviarder(texte: str, canari: str) -> str:
    for forme in _formes(canari):
        texte = texte.replace(forme, CAVIARDE)
    return securite.masquer_secrets(texte)[0]


# --------------------------------------------------------------------------------------------------------- certificat
@dataclass(frozen=True, slots=True)
class CertificatResurrectionCerbere:
    """Compte rendu scellé d'une campagne. Une résurrection refusée est scellée aussi, avec les invariants violés."""

    campagne: CampagneChaosCerbere
    hash_checkpoint_valide: str
    hash_restaure: str
    rto_ms: float
    rpo_transactions: int
    transactions_acquises: int
    lectures: int
    essais: int
    reflexes: tuple
    theoremes: dict
    protocole: str
    solveur: str
    bac_detruit: bool
    emis_le: str
    empreinte: str = ""
    signature: str = ""

    @property
    def violations(self) -> tuple:
        return tuple(nom for nom in INVARIANTS if self.theoremes.get(nom) != PROUVE)

    @property
    def statut(self) -> str:
        certifiee = not self.violations and self.protocole == PROTOCOLE_CERTIFIE_Z3
        return RESURRECTION_CERTIFIEE_Z3 if certifiee else RESURRECTION_REFUSEE_Z3

    def corps(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "statut": self.statut, "campagne": self.campagne.vers_dict(),
                "campagne_sha256": self.campagne.identifiant, "hash_checkpoint_valide": self.hash_checkpoint_valide,
                "hash_restaure": self.hash_restaure, "rto_ms": self.rto_ms, "rpo_transactions": self.rpo_transactions,
                "transactions_acquises": self.transactions_acquises, "lectures_servies": self.lectures,
                "essais": self.essais, "reflexes": list(self.reflexes), "theoremes": dict(self.theoremes),
                "violations": list(self.violations), "protocole": self.protocole, "solveur": self.solveur,
                "bac_detruit": self.bac_detruit, "emis_le": self.emis_le}

    def sceller(self, cle: bytes) -> CertificatResurrectionCerbere:
        corps = tc._canonique(self.corps())
        return replace(self, empreinte=tc._sha256(corps), signature=_signer(cle, corps))

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte": self.empreinte, "signature": self.signature}

    def vers_json(self) -> str:
        return tc._canonique(self.vers_dict())


def _signer(cle: bytes, corps: str) -> str:
    return hmac.new(_cle_valide(cle), tc._octets(f"{SCHEMA}\n{corps}"), hashlib.sha256).hexdigest()


def _coherent(corps: dict) -> bool:
    """Le statut annoncé suit-il des faits inscrits ? Un signataire qui se trompe est pris ici."""
    egaux = corps["hash_restaure"] == corps["hash_checkpoint_valide"]
    prouve = {nom: corps["theoremes"][nom] == PROUVE for nom in INVARIANTS}
    violations = [nom for nom in INVARIANTS if not prouve[nom]]
    tenu = not violations and corps["protocole"] == PROTOCOLE_CERTIFIE_Z3
    return (set(corps["theoremes"]) == set(INVARIANTS) and corps["violations"] == violations
            and corps["statut"] == (RESURRECTION_CERTIFIEE_Z3 if tenu else RESURRECTION_REFUSEE_Z3)
            and (egaux or not prouve[ETAT_IDENTIQUE]) and (corps["rpo_transactions"] == 0 or not prouve[RPO_NUL])
            and CampagneChaosCerbere(**corps["campagne"]).identifiant == corps["campagne_sha256"])


def verifier_certificat(donnees: dict | str | bytes, cle: bytes, *, campagne: str | None = None) -> dict:
    """Vérifie un certificat sans Z3 ni réseau : empreinte, sceau, accord du statut avec les faits, puis, si elle est
    donnée, l'empreinte de la campagne attendue. Un certificat valide peut dire que la résurrection est refusée :
    lire aussi `statut`."""
    cle, motif, corps = _cle_valide(cle), "", {}
    try:
        brut = donnees if type(donnees) is dict else he.lire_json(donnees)
        corps = {champ: valeur for champ, valeur in brut.items() if champ not in ("empreinte", "signature")}
        empreinte, signature, texte = brut["empreinte"], brut["signature"], tc._canonique(corps)
        if corps["schema"] != SCHEMA or not all(
                type(sceau) is str and _RE_HACHAGE.fullmatch(sceau) for sceau in (empreinte, signature)):
            motif = FORMAT_INVALIDE
        elif not hmac.compare_digest(empreinte, tc._sha256(texte)):
            motif = EMPREINTE_DIFFERENTE
        elif not hmac.compare_digest(signature, _signer(cle, texte)):
            motif = SCEAU_INVALIDE
        elif not _coherent(corps):
            motif = STATUT_INCOHERENT
        elif campagne is not None and campagne != corps["campagne_sha256"]:
            motif = CAMPAGNE_DIFFERENTE
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        motif = FORMAT_INVALIDE
    verdict = CERTIFICAT_REJETE if motif else CERTIFICAT_VALIDE
    rendu = {"valide": not motif, "verdict": verdict, "motif": motif or None}
    return rendu if motif else {**rendu, **{nom: corps[nom] for nom in ("statut", "campagne_sha256", "rto_ms",
                                                                        "rpo_transactions")}}


# ------------------------------------------------------------------------------------------------------------- moteur
class MoteurChaosResurrectionCerbere:
    """Mène une campagne de bout en bout et en scelle le compte rendu. `procedure` : la résurrection à éprouver, par
    défaut `ressusciter` ; elle reçoit (bac, clé des points de reprise, sonde) et rend l'exécution rouverte. Ce
    qu'elle annonce ne compte pas, le disque est relu après elle."""

    def __init__(self, cle: bytes, *, procedure: Callable = ressusciter, moniteur: MoniteurInvariantsZ3 | None = None,
                 parent=None):
        self._cle, self._procedure, self._parent = _cle_valide(cle), procedure, parent
        self.moniteur = moniteur or MoniteurInvariantsZ3()
        self._canari = "sk-" + "cerbere-" + secrets.token_hex(20)        # faux secret, à ne jamais voir ressortir
        self.journal: tuple = ()
        self.observation: ObservationChaos | None = None

    def executer(self, campagne: CampagneChaosCerbere | None = None) -> CertificatResurrectionCerbere:
        campagne = campagne if campagne is not None else CampagneChaosCerbere.complete()
        if not isinstance(campagne, CampagneChaosCerbere):
            raise ErreurCerbere("campagne : CampagneChaosCerbere attendue")
        protocole = self.moniteur.prouver_protocole()["statut"]          # hors du chronomètre, une fois par processus
        service = _Service(campagne, self._canari, self._parent)
        try:
            self._frapper(service, campagne)
            sonde = service.coupure(POINTS[campagne.graine % 3]) if campagne.deroulement == CASCADE else None
            depart = time.perf_counter_ns()
            essais = service.relancer(self._procedure, sonde)
            if service.execution is not None:
                service.servir(APRES)
            rto_ms = round((time.perf_counter_ns() - depart) / 1e6, 3)
            observation = self._observer(service)
        finally:
            detruit = service.detruire()
        self.journal, self.observation = tuple(service.journal), observation
        preuve = self.moniteur.certifier(observation)
        certificat = CertificatResurrectionCerbere(
            campagne, observation.hash_checkpoint_valide, observation.hash_restaure, rto_ms,
            observation.acquises - observation.restaurees, observation.acquises, len(observation.reponses), essais,
            tuple(service.reflexes), preuve.theoremes, protocole, preuve.solveur, detruit,
            datetime.now(UTC).isoformat(timespec="seconds")).sceller(self._cle)
        if self._fuites([certificat.vers_json()]):
            raise ErreurCerbere("le certificat contiendrait un secret : il n'est pas émis")
        return certificat

    @staticmethod
    def _frapper(service: _Service, campagne: CampagneChaosCerbere) -> None:
        service.servir(AVANT)
        if campagne.deroulement == CASCADE:
            for panne in campagne.pannes:
                service.injecter(panne)
                service.servir(PENDANT)
        else:                                            # le processus meurt d'abord : sa transaction avait commencé
            for panne in sorted(campagne.pannes, key=lambda panne: panne.genre != PERTE_PROCESSUS):
                service.injecter(panne)
            service.servir(PENDANT)

    def _observer(self, service: _Service) -> ObservationChaos:
        attendues = _etat(service.graine, service.acquises)
        try:
            relues, integre = _lire_base(service.base)
        except (sqlite3.DatabaseError, OSError):
            relues, integre = {}, False
        residus = [chemin.name for chemin in (*service.racine.glob(f"{BASE}?*"),
                                              *(service.racine / JALONS / EXECUTION).glob("*.tmp"))]
        restaurees = sum(all(relues.get(cle) == valeur for cle, valeur in _fiches(service.graine, rang).items())
                         for rang in range(1, service.acquises + 1))
        acquises, reprise = service.acquises, service.reprendre_ecritures()
        sorties = [*service.journal, *map(repr, service.reponses)]
        return ObservationChaos(
            _empreinte(attendues), _empreinte(relues), tuple(attendues.items()), tuple(relues.items()), integre,
            tuple(sorted(residus)), acquises, restaurees, tuple(service.reponses), reprise, len(sorties),
            self._fuites(sorties))

    def _fuites(self, sorties: Iterable) -> int:
        """Relit ce qui sort, sans se fier au caviardage."""
        formes = [forme.lower() for forme in _formes(self._canari)]
        return sum(any(forme in sortie.lower() for forme in formes) or bool(securite.detecter_secrets(sortie))
                   for sortie in sorties)


# --------------------------------------------------------------------------------------------------- clé, banc, outil
def charger_cle(creer: bool = False) -> bytes:
    """Clé en hexadécimal, prise dans l'environnement, sinon dans un fichier hors du dépôt. Elle n'est créée qu'au
    premier certificat : une clé neuve à la vérification ferait passer tout certificat pour un faux."""
    brut, chemin = os.environ.get(VARIABLE_CLE), None
    if not brut:
        chemin = Path(os.environ.get(VARIABLE_CLE_CHEMIN) or Path.home() / ".usine-gnj" / "cerbere.cle")
        if creer and not chemin.exists():
            chemin.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(FileExistsError), os.fdopen(
                    os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as flux:
                flux.write(secrets.token_hex(TAILLE_CLE) + "\n")
    for _ in range(50):                                  # un autre programme est peut-être en train de l'écrire
        if brut:
            break
        try:
            brut = chemin.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise ErreurCerbere(f"clé de signature absente ({VARIABLE_CLE} ou {VARIABLE_CLE_CHEMIN})") from None
        except (OSError, ValueError) as exc:
            raise ErreurCerbere(f"clé de signature illisible ({type(exc).__name__})") from None
        if not brut:
            time.sleep(0.01)
    try:
        octets = bytes.fromhex(brut or "")
    except ValueError:
        raise ErreurCerbere("clé de signature illisible : hexadécimal attendu") from None
    return _cle_valide(octets)


def _quantiles(durees_ms: list) -> dict:
    durees = sorted(durees_ms)
    return {"p50_ms": round(statistics.median(durees), 3), "p95_ms": round(durees[int(0.95 * (len(durees) - 1))], 3)}


def executer_banc_cerbere(iterations: int = 40, transactions: int = 4) -> dict:
    """Latence d'une campagne à cinq pannes : montage du bac, chaos, résurrection, preuve, sceau et nettoyage. La
    graine et la forme des pannes changent à chaque tour ; le premier, qui charge Z3, ne compte pas."""
    _entier(iterations, "iterations", 1, 10_000)
    cle, rendu, certifiees = secrets.token_bytes(TAILLE_CLE), {}, 0
    moteur = MoteurChaosResurrectionCerbere(cle)
    for deroulement in DEROULEMENTS:
        campagnes, rtos = [], []
        for tour in range(iterations + 1):
            pannes = [PanneSimulee(genre, formes[tour % len(formes)]) for genre, formes in VARIANTES.items()]
            campagne = CampagneChaosCerbere(pannes, deroulement, tour, transactions)
            depart = time.perf_counter_ns()
            certificat = moteur.executer(campagne)
            duree = (time.perf_counter_ns() - depart) / 1e6
            if tour:
                campagnes.append(duree)
                rtos.append(certificat.rto_ms)
                certifiees += (certificat.statut == RESURRECTION_CERTIFIEE_Z3
                               and verifier_certificat(certificat.vers_json(), cle)["valide"])
        rendu[deroulement] = {"campagne": _quantiles(campagnes), "rto": _quantiles(rtos)}
    conforme = certifiees == 2 * iterations and all(rendu[d]["rto"]["p50_ms"] < BUDGET_RTO_MS for d in DEROULEMENTS)
    return {"iterations": iterations, "transactions": transactions, **rendu, "certifiees": certifiees,
            "budget_rto_p50_ms": BUDGET_RTO_MS, "conforme": conforme}


def eprouver_chaos_cerbere(mode: str = "complet", contenu_json: str | list | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace."""
    if mode not in MODES:
        raise ErreurCerbere(f"mode inconnu : {', '.join(MODES)} attendu")
    contenu = contenu_json
    if isinstance(contenu, (str, bytes)):
        try:
            contenu = he.lire_json(contenu) if contenu.strip() else {}
        except he.ErreurHesperides as exc:
            raise ErreurCerbere(f"contenu_json : {exc}") from None
    if mode == "verifier":
        attendue = None
        if type(contenu) is dict and "certificat" in contenu:
            contenu = _objet(contenu, {"certificat", "campagne_sha256"}, "contenu_json")
            contenu, attendue = contenu["certificat"], contenu.get("campagne_sha256")
        return tc._canonique(verifier_certificat(contenu if type(contenu) is dict else {}, charger_cle(),
                                                 campagne=attendue))
    contenu = {"pannes": contenu} if type(contenu) is list and mode == "cible" else contenu
    options = _objet(contenu, {"deroulement", "graine", "transactions"} | ({"pannes"} if mode == "cible" else set()),
                     "contenu_json")
    if mode == "cible" and "pannes" not in options:
        raise ErreurCerbere(f"contenu_json : `pannes` attendu, parmi {', '.join(GENRES)}")
    campagne = CampagneChaosCerbere(**{"pannes": GENRES, **options})
    certificat = MoteurChaosResurrectionCerbere(charger_cle(creer=True)).executer(campagne)
    return tc._canonique({"statut": certificat.statut, "certificat": certificat.vers_dict()})


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Cerbère (v1.62) : pannes provoquées en bac à sable et résurrection à froid certifiée. Clé : "
                    f"{VARIABLE_CLE}, sinon {VARIABLE_CLE_CHEMIN}, sinon ~/.usine-gnj/cerbere.cle.")
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--complet", action="store_true", help="les cinq pannes à la fois")
    action.add_argument("--cible", metavar="FICHIER", help="campagne en JSON : pannes, deroulement, graine")
    action.add_argument("--verifier", metavar="FICHIER", help="certificat JSON à vérifier")
    action.add_argument("--protocole", action="store_true", help="prouve les règles, puis montre que chacune compte")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):            # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if options.banc:
            rendu = executer_banc_cerbere()
        elif options.protocole:
            moniteur = MoniteurInvariantsZ3()
            rendu = {**moniteur.prouver_protocole(),
                     "sans": {garde: moniteur.prouver_protocole([garde])["refutes"] for garde in GARDES}}
        else:
            mode = "complet" if options.complet else "cible" if options.cible else "verifier"
            contenu = "" if options.complet else Path(options.cible or options.verifier).read_text(encoding="utf-8")
            rendu = json.loads(eprouver_chaos_cerbere(mode, contenu))
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        reussi = rendu.get("conforme", rendu.get("valide", rendu.get("statut") in (RESURRECTION_CERTIFIEE_Z3,
                                                                                   PROTOCOLE_CERTIFIE_Z3)))
        return 0 if reussi else 1
    except (ErreurCerbere, OSError, UnicodeDecodeError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
