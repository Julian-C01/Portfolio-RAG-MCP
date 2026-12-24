"""Oiseaux du lac Stymphale (v1.56, étape 67) — Travail VI des 12 Travaux d'Hercule : ordonnanceur d'un essaim de
requêtes ou d'agents, avec preuve que les plafonds tiennent et que les tâches critiques avancent toujours.

Quand cinq cents demandes tombent au même instant, les lancer toutes sature la carte graphique, le processeur et le
budget de tokens ; les perdre en silence est pire. Ce module décide, pour chacune, si elle part, si elle attend, si
elle partage l'exécution d'une demande identique déjà en vol, ou quand revenir. Déterministe, sans modèle, 0 token
cloud ; dépendances : la bibliothèque standard et `z3-solver`.

Chaîne d'une demande
--------------------
1. Plafonds. Une demande qui ne tiendrait pas même seule est refusée, avec l'écart exact (REFUSEE, preuve Z3).
2. Coalescence. Même `espace`, même `operation`, mêmes `arguments` qu'une demande en attente ou en cours : elle s'y
   joint (COALESCEE) et recevra le même résultat, sans créneau, sans jeton, sans token. Si elle est plus urgente,
   l'exécution hérite de son niveau. Rien n'est gardé après coup : ce n'est pas un cache.
3. Disjoncteur. Ouvert par des échecs de ressource répétés, il renvoie à plus tard tout ce qui n'est pas critique,
   puis laisse passer une sonde. En surcharge (attente estimée trop longue), il renvoie ANALYSE et ARRIERE_PLAN.
4. File bornée, puis seau à jetons, un de chaque par niveau. Sans jeton, la demande est DIFFEREE avec un rendez-vous :
   le jeton est mis de côté à son nom, et les rendez-vous sont étalés, pour que l'essaim ne revienne pas d'un bloc.
5. Tour d'ordonnancement. Niveaux servis dans l'ordre strict CRITIQUE_TEMPS_REEL, PRODUCTION, ANALYSE, ARRIERE_PLAN,
   premier arrivé premier servi dans un niveau. Une part de chaque ressource est réservée au critique. Une tête de
   file bloquée garde sa place : une demande moins urgente ne passe devant que si elle ne peut pas la retarder
   (remblai). Une demande qui attend trop monte d'un niveau (jamais jusqu'au critique). Une tête critique bloquée fait
   céder les exécutions `preemptible` les moins urgentes, et seulement si cela suffit.

Ce que Z3 prouve
----------------
- La politique, une fois par jeu de limites, pour tous les états possibles : les plafonds sont un invariant de toutes
  les transitions ; une demande critique qui tient dans la réserve part tout de suite si aucune autre critique
  n'occupe la machine ; un remblai ne retarde jamais la tête bloquée ; l'attente d'une critique est bornée par son
  rang ; la tête de PRODUCTION avance dès que le critique tient dans sa réserve, et le vieillissement y mène les
  niveaux inférieurs. Une politique qui ne tient pas est refusée avec un contre-exemple.
- Chaque tour, avant tout lancement : Z3 refait les sommes à partir des exécutions en cours, pas des compteurs, et
  cherche un plafond dépassé ou une tête retardée. Une violation, un doute ou un désaccord avec le même contrôle
  refait en Python : rien ne part.

Limites
-------
- Les besoins (VRAM, cœurs, tokens) sont ceux que l'appelant déclare. Le module les compte, il ne mesure pas la carte.
- Python ne sait pas interrompre un fil. Une exécution qui dépasse son bail rend une erreur à ses appelants, mais
  garde ses ressources tant qu'elle tourne : la preuve suppose que toute exécution se termine dans son bail.
- La borne d'attente du critique exclut la famine, elle ne prédit pas l'attente ; `attente_estimee_ms` est une
  estimation. Un afflux critique continu au-delà de la réserve affame les autres niveaux : c'est la priorité stricte,
  et le seau du critique est là pour la borner.
- Une exécution qui consomme plus de tokens qu'annoncé fait dépasser le budget après coup ; l'écart est compté,
  journalisé, et bloque les lancements suivants qui en demandent.
- État en mémoire, un seul processus : deux serveurs ne partagent pas leurs plafonds.

Banc : `python src/stymphale_ordonnanceur_essaim.py --banc`.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import heapq
import itertools
import json
import math
import os
import random
import statistics
import sys
import threading
import time
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import NamedTuple, Self

import z3

VERSION = "1.56"
SCHEMA = "usine-gnj/stymphale/1"

NIVEAUX = ("CRITIQUE_TEMPS_REEL", "PRODUCTION", "ANALYSE", "ARRIERE_PLAN")
CRITIQUE, PRODUCTION, ANALYSE, ARRIERE_PLAN = range(4)
RESSOURCES = ("creneaux", "vram_mo", "coeurs", "tokens")
CRENEAUX, VRAM, COEURS, TOKENS = range(4)
RANGS = range(4)

ETAT, SIMULATION, VERIFICATION, EXECUTION = "etat", "simulation", "verification", "execution"
MODES = (ETAT, SIMULATION, VERIFICATION, EXECUTION)

ADMISE, COALESCEE, DIFFEREE, REFUSEE = "ADMISE", "COALESCEE", "DIFFEREE", "REFUSEE"
DEBIT, FILE_PLEINE = "DEBIT", "FILE_PLEINE"
DISJONCTEUR_OUVERT, SURCHARGE = "DISJONCTEUR_OUVERT", "SURCHARGE"
SERVIE, ECHOUEE, EXPIREE, ABANDONNEE = "SERVIE", "ECHOUEE", "EXPIREE", "ABANDONNEE"
SUCCES, ECHEC, ERREUR, BAIL_DEPASSE = "SUCCES", "ECHEC", "ERREUR", "BAIL_DEPASSE"
FERME, OUVERT, DEMI_OUVERT = "FERME", "OUVERT", "DEMI_OUVERT"

POLITIQUE_CERTIFIEE_Z3, POLITIQUE_REFUTEE_Z3 = "POLITIQUE_CERTIFIEE_Z3", "POLITIQUE_REFUTEE_Z3"
ALLOCATION_CERTIFIEE_Z3, ALLOCATION_BLOQUEE_Z3 = "ALLOCATION_CERTIFIEE_Z3", "ALLOCATION_BLOQUEE_Z3"
RAFALE_CERTIFIEE_Z3, RAFALE_BLOQUEE_Z3 = "RAFALE_CERTIFIEE_Z3", "RAFALE_BLOQUEE_Z3"
PREUVE_INDETERMINEE, DIVERGENCE_PREUVE = "PREUVE_INDETERMINEE", "DIVERGENCE_PREUVE"
SAT, UNSAT, INDETERMINE = "SAT", "UNSAT", "INDETERMINE"
TOTAL, HORS_CRITIQUE, TETE_RETARDEE = "TOTAL", "HORS_CRITIQUE", "TETE_RETARDEE"

MAX_DEMANDES = 10_000
MAX_LOT = 256
MAX_NOM = 200
MAX_ARGUMENTS = 2_000_000
MAX_JSON = 16_000_000
MAX_BILLETS = 20_000
DELAI_Z3_MS = 250
DELAI_LOT_MS = 60_000
DELAI_LOT_MAX_MS = 600_000
REPRISE_US = 10_000                 # après un tour bloqué, délai avant de réessayer
MAX_TOURS_BLOQUES = 100             # une simulation s'arrête là : la preuve n'aboutira pas
PAS_RETOUR_US = 1_000               # deux rendez-vous d'un même niveau sont espacés d'au moins 1 ms
VALIDITE_BILLET_US = 30_000_000
RETOUR_MAX_US = 600_000_000         # aucun rendez-vous à plus de dix minutes
GENESE = "0" * 64
GRAINE_BANC = 67
BUDGET_MS = 2.0
VARIABLE_LIMITES = "USINE_STYMPHALE_LIMITES"


class ErreurStymphale(ValueError):
    """Entrée refusée ou usage interdit."""


class PolitiqueRefutee(ErreurStymphale):
    """Les limites demandées ne garantissent pas ce que l'ordonnanceur promet ; `preuve` porte le contre-exemple."""

    def __init__(self, preuve: dict):
        self.preuve = preuve
        fautes = [f"{t['nom']} ({t['etape']})" for t in preuve["theoremes"] if t["verdict"] != UNSAT]
        super().__init__(f"politique refusée : {', '.join(fautes)}")


class DemandeRefusee(ErreurStymphale):
    """La demande ne tiendra jamais sous les plafonds."""

    def __init__(self, admission: Admission):
        self.admission = admission
        super().__init__(f"demande {admission.id} refusée : {_dire(admission.depassements)}")


class DemandeDifferee(ErreurStymphale):
    """Pas de place maintenant ; `admission.delai_us` dit quand revenir."""

    def __init__(self, admission: Admission):
        self.admission = admission
        super().__init__(f"demande {admission.id} différée ({admission.cause}) : revenir dans "
                         f"{admission.delai_us / 1e3:.0f} ms")


class DelaiDepasse(TimeoutError):
    """L'appelant n'a pas eu sa réponse à temps."""


class SurchargeRessource(RuntimeError):
    """À lever par une exécution qui manque de ressource (mémoire GPU pleine) : compte pour le disjoncteur."""


class CreneauCede(Exception):
    """À lever par une exécution préemptible quand `contexte.doit_ceder()` : elle sera relancée depuis le début."""


SURCHARGES = (SurchargeRessource, TimeoutError, MemoryError, ConnectionError)


# ------------------------------------------------------------------------------------------------------ utilitaires
def _canonique(objet) -> str:
    try:
        return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurStymphale("valeur non transmissible en JSON") from exc


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8", "surrogatepass")).hexdigest()


def _sans_doublon(paires: list) -> dict:
    objet = dict(paires)
    if len(objet) != len(paires):
        raise ErreurStymphale("clé en double dans un objet JSON")
    return objet


def _analyser_json(brut, quoi: str):
    """Rend l'objet lu ; une chaîne vide ou None rend None."""
    if not isinstance(brut, str):
        return brut
    if not brut.strip():
        return None
    if len(brut) > MAX_JSON:
        raise ErreurStymphale(f"{quoi} : {MAX_JSON} caractères au plus")
    try:
        return json.loads(brut, object_pairs_hook=_sans_doublon)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ErreurStymphale(f"{quoi} : JSON illisible") from exc


def _entier(valeur, champ: str, bas: int, haut: int) -> int:
    if type(valeur) is float and valeur.is_integer():
        valeur = int(valeur)
    if type(valeur) is not int or not bas <= valeur <= haut:
        raise ErreurStymphale(f"{champ} : entier de {bas} à {haut} attendu")
    return valeur


def _booleen(valeur, champ: str) -> bool:
    if type(valeur) is not bool:
        raise ErreurStymphale(f"{champ} : true ou false attendu")
    return valeur


def _nom(valeur, champ: str) -> str:
    if not isinstance(valeur, str) or not valeur.strip() or len(valeur) > MAX_NOM:
        raise ErreurStymphale(f"{champ} : texte de 1 à {MAX_NOM} caractères attendu")
    return valeur


def _niveau(valeur, champ: str = "priorite") -> int:
    if valeur in NIVEAUX:
        return NIVEAUX.index(valeur)
    raise ErreurStymphale(f"{champ} : {', '.join(NIVEAUX)} attendu")


def _objet(brut, quoi: str, connus) -> dict:
    if not isinstance(brut, dict):
        raise ErreurStymphale(f"{quoi} : objet attendu")
    for champ in brut:
        if champ not in connus:
            raise ErreurStymphale(f"{quoi} : champ inconnu '{str(champ)[:60]}'")
    return brut


def _ms(us: int | None) -> float | None:
    return None if us is None else round(us / 1e3, 3)


def _par_ressource(valeurs) -> dict:
    return dict(zip(RESSOURCES, valeurs, strict=True))


def _dire(depassements) -> str:
    return " ; ".join(f"{d['ressource']} {d['demande']} pour {d['plafond']}" for d in depassements)


def _quantiles(mesures: list) -> dict:
    if not mesures:
        return {"p50": None, "p95": None, "max": None}
    triees = sorted(mesures)
    return {"p50": round(statistics.median(triees), 3), "p95": round(triees[math.ceil(0.95 * len(triees)) - 1], 3),
            "max": round(triees[-1], 3)}


# ---------------------------------------------------------------------------------------------- limites et demandes
_BORNES = {
    "concurrence_max": (1, 256), "vram_max_mo": (0, 1 << 24), "coeurs_max": (1, 4_096),
    "budget_tokens_max": (0, 10**10), "fenetre_budget_ms": (1, 86_400_000),
    "reserve_creneaux": (0, 256), "reserve_vram_mo": (0, 1 << 24), "reserve_coeurs": (0, 4_096),
    "reserve_tokens": (0, 10**10), "duree_max_ms": (1, 86_400_000), "vieillissement_ms": (0, 86_400_000),
    "preemptions_max": (0, 100), "echecs_max": (1, 10_000), "repos_ms": (1, 3_600_000),
    "repos_max_ms": (1, 86_400_000), "attente_surcharge_ms": (1, 86_400_000),
}
_RESERVES_DEFAUT = {"reserve_creneaux": ("concurrence_max", 1), "reserve_vram_mo": ("vram_max_mo", 2_048),
                    "reserve_coeurs": ("coeurs_max", 1), "reserve_tokens": ("budget_tokens_max", 20_000)}


@dataclass(frozen=True)
class Limites:
    """Plafonds et politique. Les défauts visent le poste de développement : RX 6700 XT (12 272 Mo, dont 2 Go laissés
    à l'affichage) et 12 processeurs logiques. Une réserve omise vaut son défaut, ou le quart du plafond s'il est
    bas."""
    concurrence_max: int = 8
    vram_max_mo: int = 10_240
    coeurs_max: int = 12
    budget_tokens_max: int = 200_000            # par fenêtre glissante de `fenetre_budget_ms`
    fenetre_budget_ms: int = 60_000
    reserve_creneaux: int | None = None         # part que seul le critique peut occuper
    reserve_vram_mo: int | None = None
    reserve_coeurs: int | None = None
    reserve_tokens: int | None = None
    duree_max_ms: int = 120_000                 # bail d'une exécution
    vieillissement_ms: int = 30_000             # attente au-delà de laquelle on monte d'un niveau ; 0 : jamais, et un
                                                # niveau bas peut alors attendre sans fin derrière la production
    preemptions_max: int = 2                    # cessions qu'une même demande peut subir ; 0 : pas de préemption
    echecs_max: int = 5
    repos_ms: int = 1_000
    repos_max_ms: int = 60_000
    attente_surcharge_ms: int = 60_000
    seaux: tuple = ((256, 128.0), (128, 64.0), (64, 32.0), (32, 16.0))      # (rafale, débit par seconde) par niveau
    files_max: tuple = (1_024, 1_024, 1_024, 1_024)

    def __post_init__(self):
        for champ, (bas, haut) in _BORNES.items():          # les plafonds y précèdent les réserves
            valeur = getattr(self, champ)
            if valeur is None and champ in _RESERVES_DEFAUT:
                plafond, defaut = _RESERVES_DEFAUT[champ]
                valeur = min(defaut, getattr(self, plafond) // 4)
            object.__setattr__(self, champ, _entier(valeur, champ, bas, haut))
        if len(self.seaux) != len(NIVEAUX) or len(self.files_max) != len(NIVEAUX):
            raise ErreurStymphale("seaux et files_max : une valeur par niveau")
        seaux = []
        for nom, (capacite, debit) in zip(NIVEAUX, self.seaux, strict=True):
            seaux.append((_entier(capacite, f"seaux.{nom}.capacite", 1, 1_000_000), debit))
            if type(debit) not in (int, float) or not 1e-3 <= debit <= 1e6:
                raise ErreurStymphale(f"seaux.{nom}.debit_par_s : nombre de 0,001 à 1 000 000 attendu")
        object.__setattr__(self, "seaux", tuple(seaux))
        object.__setattr__(self, "files_max", tuple(_entier(taille, f"files_max.{nom}", 1, 1_000_000)
                                                    for nom, taille in zip(NIVEAUX, self.files_max, strict=True)))

    @property
    def plafonds(self) -> tuple:
        return self.concurrence_max, self.vram_max_mo, self.coeurs_max, self.budget_tokens_max

    @property
    def reserves(self) -> tuple:
        return self.reserve_creneaux, self.reserve_vram_mo, self.reserve_coeurs, self.reserve_tokens

    @property
    def communs(self) -> tuple:
        """Ce que les niveaux non critiques peuvent occuper ensemble."""
        return tuple(p - r for p, r in zip(self.plafonds, self.reserves, strict=True))

    @property
    def liberation_max_us(self) -> int:
        """Temps au bout duquel tout ce qui occupe la machine à un instant donné est rendu, tokens compris."""
        return (self.duree_max_ms + self.fenetre_budget_ms) * 1_000

    @classmethod
    def lire(cls, brut=None) -> Limites:
        brut = _analyser_json(brut, "limites")
        if brut is None:
            return cls()
        champs = dict(_objet(brut, "limites", {f.name for f in fields(cls)}))
        if "seaux" in champs:
            seaux = list(cls.seaux)
            for nom, seau in _objet(champs["seaux"], "seaux", NIVEAUX).items():
                capacite, debit = seaux[_niveau(nom)]
                seau = _objet(seau, f"seaux.{nom}", ("capacite", "debit_par_s"))
                seaux[_niveau(nom)] = (seau.get("capacite", capacite), seau.get("debit_par_s", debit))
            champs["seaux"] = tuple(seaux)
        if "files_max" in champs:
            tailles = champs["files_max"]
            if isinstance(tailles, dict):
                _objet(tailles, "files_max", NIVEAUX)
                champs["files_max"] = tuple(tailles.get(n, d) for n, d in zip(NIVEAUX, cls.files_max, strict=True))
            else:
                champs["files_max"] = (tailles,) * len(NIVEAUX)
        return cls(**champs)

    def vers_dict(self) -> dict:
        rendu = {f.name: getattr(self, f.name) for f in fields(self)}
        rendu["seaux"] = {n: {"capacite": c, "debit_par_s": d} for n, (c, d) in zip(NIVEAUX, self.seaux, strict=True)}
        rendu["files_max"] = dict(zip(NIVEAUX, self.files_max, strict=True))
        return rendu


CHAMPS_SIMULATION = ("arrivee_ms", "duree_reelle_ms", "echec")
CHAMPS = ("id", "priorite", "operation", "arguments", "espace", "coalescible", "vram_mo", "coeurs", "tokens",
          "duree_ms", "preemptible", "attente_max_ms", *CHAMPS_SIMULATION)


@dataclass(frozen=True, slots=True)
class Demande:
    """Une demande lue et vérifiée. `cle` identifie le travail (None : jamais partagé), `besoin` ce qu'il occupe."""
    id: str
    niveau: int
    besoin: tuple
    cle: str | None = None
    operation: str = ""
    arguments: dict | None = None
    duree_us: int = 1_000_000
    preemptible: bool = False
    attente_max_us: int | None = None
    arrivee_us: int = 0
    duree_reelle_us: int = 1_000_000
    echec: bool = False

    @classmethod
    def lire(cls, brut) -> Demande:
        if isinstance(brut, cls):
            return brut
        brut = _objet(brut, "demande", CHAMPS)
        if "id" not in brut or "priorite" not in brut:
            raise ErreurStymphale("demande : id et priorite attendus")
        ident = _nom(brut["id"], "id")

        def entier(champ: str, defaut, haut: int, bas: int = 0):
            valeur = brut.get(champ, defaut)
            return defaut if valeur is None else _entier(valeur, f"{ident}.{champ}", bas, haut)

        operation = _nom(brut["operation"], f"{ident}.operation") if brut.get("operation") is not None else ""
        arguments = brut.get("arguments")
        if arguments is not None and not isinstance(arguments, dict):
            raise ErreurStymphale(f"{ident}.arguments : objet attendu")
        espace = _nom(brut["espace"], f"{ident}.espace") if brut.get("espace") is not None else ""
        cle = None
        if _booleen(brut.get("coalescible", True), f"{ident}.coalescible") and operation:
            forme = _canonique([espace, operation, arguments or {}])
            if len(forme) > MAX_ARGUMENTS:
                raise ErreurStymphale(f"{ident}.arguments : {MAX_ARGUMENTS} caractères au plus")
            cle = _sha256(forme)
        duree = entier("duree_ms", 1_000, 86_400_000, 1)
        patience = entier("attente_max_ms", None, 86_400_000, 1)
        return cls(
            id=ident, niveau=_niveau(brut["priorite"], f"{ident}.priorite"),
            besoin=(1, entier("vram_mo", 0, 1 << 24), entier("coeurs", 1, 4_096), entier("tokens", 0, 10**10)),
            cle=cle, operation=operation, arguments=arguments, duree_us=duree * 1_000,
            preemptible=_booleen(brut.get("preemptible", False), f"{ident}.preemptible"),
            attente_max_us=None if patience is None else patience * 1_000,
            arrivee_us=entier("arrivee_ms", 0, 86_400_000) * 1_000,
            duree_reelle_us=entier("duree_reelle_ms", duree, 86_400_000, 1) * 1_000,
            echec=_booleen(brut.get("echec", False), f"{ident}.echec"))


def lire_demandes(brut, maximum: int = MAX_DEMANDES) -> list:
    brut = _analyser_json(brut, "demandes")
    if isinstance(brut, dict):
        brut = brut.get("demandes") if set(brut) == {"demandes"} else [brut]
    if not isinstance(brut, (list, tuple)) or not brut:
        raise ErreurStymphale("demandes : liste non vide attendue")
    if len(brut) > maximum:
        raise ErreurStymphale(f"demandes : {maximum} au plus")
    demandes, vus = [Demande.lire(d) for d in brut], set()
    for demande in demandes:
        if demande.id in vus:
            raise ErreurStymphale(f"demandes : id en double '{demande.id}'")
        vus.add(demande.id)
    return demandes


# -------------------------------------------------------------------------------------------------------- preuves Z3
class Theoreme(NamedTuple):
    nom: str
    etape: str
    enonce: str
    hypotheses: dict
    conclusion: object


def theoremes(limites: Limites, ctx) -> list:
    """Les propriétés de la politique, sur des quantités entières quelconques. `a` : ce qui occupait la machine quand
    une tête de file s'est bloquée ; `b` : les remblais partis depuis ; `c` et `n` : l'occupation critique et non
    critique. Les hypothèses nommées `garde…` sont les tests que fait l'ordonnanceur avant de lancer, tels qu'il les
    fait : une ressource que la demande ou la tête n'utilise pas n'est pas testée."""
    def vecteur(nom: str) -> list:
        return [z3.Int(f"{nom}_{r}", ctx) for r in RESSOURCES]

    def partout(fabrique, *vecteurs):
        return z3.And(*[fabrique(*termes) for termes in zip(*vecteurs, strict=True)])

    plafonds = [z3.IntVal(v, ctx) for v in limites.plafonds]
    communs = [z3.IntVal(v, ctx) for v in limites.communs]
    reserves = [z3.IntVal(v, ctx) for v in limites.reserves]
    zero = [z3.IntVal(0, ctx)] * 4
    a, b, c, n, d, x, y = (vecteur(nom) for nom in "abcndxy")

    def somme(*vecteurs) -> list:
        return [z3.Sum(*termes) for termes in zip(*vecteurs, strict=True)]

    def positif(*vecteurs):
        return z3.And(*[partout(lambda t: t >= 0, v) for v in vecteurs])

    def tient(v, w, *demandes):
        """v <= w, pour les seules ressources que chacune des `demandes` utilise."""
        return partout(lambda t, u, *ds: z3.Or(t <= u, *[d == 0 for d in ds]), v, w, *demandes)

    def invariant(autres, critique):
        return z3.And(positif(autres, critique), tient(somme(autres, critique), plafonds), tient(autres, communs))

    def moins(v, w) -> list:
        return [t - u for t, u in zip(v, w, strict=True)]

    quotas = "aucun plafond n'est jamais dépassé, et les niveaux non critiques n'entament jamais la réserve"
    remblai = "une demande moins urgente qui passe devant une tête bloquée ne la retarde pas"
    rang, avant, apres = (z3.Int(nom, ctx) for nom in ("rang", "attente_precedente", "attente"))
    delai = limites.liberation_max_us
    return [
        Theoreme("QUOTAS", "machine vide", quotas, {}, invariant(zero, zero)),
        Theoreme("QUOTAS", "lancement critique", quotas,
                 {"invariant": invariant(n, c), "besoin": positif(d), "garde_total": tient(somme(n, c, d), plafonds, d)},
                 invariant(n, somme(c, d))),
        Theoreme("QUOTAS", "autre lancement", quotas,
                 {"invariant": invariant(n, c), "besoin": positif(d), "garde_total": tient(somme(n, c, d), plafonds, d),
                  "garde_reserve": tient(somme(n, d), communs, d)}, invariant(somme(n, d), c)),
        Theoreme("QUOTAS", "libération ou cession", quotas,
                 {"invariant": invariant(n, c), "rendu": z3.And(positif(x, y), tient(x, n), tient(y, c))},
                 invariant(moins(n, x), moins(c, y))),
        Theoreme("QUOTAS", "héritage de priorité", quotas,
                 {"invariant": invariant(n, c), "part": z3.And(positif(x), tient(x, n))},
                 invariant(moins(n, x), somme(c, x))),
        Theoreme("RESERVE_CRITIQUE", "départ immédiat",
                 "une demande critique qui tient dans la réserve part tout de suite si aucune autre critique "
                 "n'occupe la machine",
                 {"invariant": invariant(n, c), "aucune_critique": partout(lambda t: t == 0, c), "besoin": positif(d),
                  "tient_dans_la_reserve": tient(d, reserves)}, tient(somme(n, c, d), plafonds)),
        Theoreme("REMBLAI_SANS_RETARD", "tête bloquée", remblai,
                 {"besoin": positif(d), "admission": tient(d, plafonds)}, tient(somme(zero, d), plafonds)),
        Theoreme("REMBLAI_SANS_RETARD", "nouveau remblai", remblai,
                 {"compte": z3.And(positif(b, d, x), tient(somme(b, d), plafonds, d)),
                  "garde_remblai": tient(somme(b, x, d), plafonds, x, d)}, tient(somme(b, x, d), plafonds, d)),
        Theoreme("PROGRES_CRITIQUE", "libération des occupants",
                 "une tête critique part au plus tard quand tout ce qui la précédait est rendu, quels que soient les "
                 "remblais partis depuis",
                 {"compte": z3.And(positif(a, b, d), tient(somme(b, d), plafonds, d)),
                  "occupants_rendus": partout(lambda t: t == 0, a)}, tient(somme(a, b, d), plafonds, d)),
        Theoreme("ATTENTE_BORNEE", "récurrence sur le rang",
                 "une demande critique de rang k part en (k + 1) fois le temps de libération, au plus",
                 {"rang": rang >= 1, "precedente": z3.And(avant >= 0, avant <= rang * delai),
                  "progres": z3.And(apres >= avant, apres <= avant + delai)}, apres <= (rang + 1) * delai),
        Theoreme("PROGRES_PRODUCTION", "libération des occupants",
                 "une tête de PRODUCTION (où le vieillissement mène les autres) part quand ses occupants sont "
                 "rendus, pourvu qu'aucune critique n'attende et que celles en cours tiennent dans leur réserve",
                 {"compte": z3.And(positif(a, b, c, d), d[CRENEAUX] >= 1, d[COEURS] >= 1,
                                   tient(somme(b, d), communs, d)),
                  "occupants_rendus": partout(lambda t: t == 0, a), "critique_dans_sa_reserve": tient(c, reserves)},
                 z3.And(tient(somme(a, b, c, d), plafonds, d), tient(somme(a, b, d), communs, d))),
    ]


def _demontrer(theoreme: Theoreme, ctx) -> dict:
    """Cherche un contre-exemple. Des hypothèses qui se contredisent prouveraient tout : elles valent réfutation."""
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", 5_000)
    solveur.add(*theoreme.hypotheses.values())
    resultat = {"nom": theoreme.nom, "etape": theoreme.etape, "enonce": theoreme.enonce}
    coherence = solveur.check()
    if coherence != z3.sat:
        return {**resultat, "verdict": INDETERMINE if coherence == z3.unknown else "HYPOTHESES_CONTRADICTOIRES"}
    solveur.add(z3.Not(theoreme.conclusion))
    reponse = solveur.check()
    if reponse == z3.sat:
        modele = solveur.model()
        valeurs = {str(v): modele[v].as_long() for v in modele.decls() if modele[v] is not None}
        return {**resultat, "verdict": SAT, "contre_exemple": {k: valeurs[k] for k in sorted(valeurs) if valeurs[k]}}
    return {**resultat, "verdict": UNSAT if reponse == z3.unsat else INDETERMINE}


@functools.lru_cache(maxsize=64)
def _prouver_politique(limites: Limites) -> str:
    ctx = z3.Context()
    rendus = [_demontrer(theoreme, ctx) for theoreme in theoremes(limites, ctx)]
    verdicts = {rendu["verdict"] for rendu in rendus}
    statut = (POLITIQUE_CERTIFIEE_Z3 if verdicts == {UNSAT} else
              PREUVE_INDETERMINEE if verdicts <= {UNSAT, INDETERMINE} else POLITIQUE_REFUTEE_Z3)
    return json.dumps({"statut": statut, "theoremes": rendus}, ensure_ascii=False)


def prouver_politique(limites: Limites) -> dict:
    """Prouve la politique pour tous les états possibles sous ces limites ; gardé en mémoire par jeu de limites."""
    return json.loads(_prouver_politique(limites))


class PreuveTour(NamedTuple):
    statut: str
    depassements: list
    total: tuple
    autres: tuple


class CertificateurStymphaleZ3:
    """Contrôle un ensemble d'exécutions simultanées. Les termes sont assemblés par l'interface C de Z3, bien moins
    chère que l'interface Python ; chaque résultat est enveloppé avant l'appel suivant, qui le libérerait. Une
    instance ne sert qu'un fil à la fois (l'ordonnanceur la garde sous son verrou)."""

    def __init__(self, limites: Limites):
        self.limites = limites
        self.ctx = z3.Context()
        self.ref = self.ctx.ref()
        self.entiers = z3.IntSort(self.ctx)
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.violations = {}
        self.termes = {nom: [z3.Int(f"{nom}_{r}", self.ctx) for r in RESSOURCES]
                       for nom in ("total", "autres", "partis", "partis_autres",
                                   *(f"{quoi}{k}" for quoi in ("remblai", "tete") for k in RANGS))}

    def _violation(self, tetes: tuple):
        """Un plafond dépassé par une ressource que le tour vient d'engager, ou une tête bloquée que ses remblais
        empêcheraient de partir."""
        if tetes not in self.violations:
            t, clauses = self.termes, []
            for r in RANGS:
                clauses += [z3.And(t["partis"][r] > 0, t["total"][r] > self.limites.plafonds[r]),
                            z3.And(t["partis_autres"][r] > 0, t["autres"][r] > self.limites.communs[r])]
                clauses += [z3.And(t[f"tete{k}"][r] > 0, t[f"remblai{k}"][r] + t[f"tete{k}"][r] >
                                   (self.limites.communs if k else self.limites.plafonds)[r]) for k in tetes]
            self.violations[tetes] = z3.Or(*clauses)
        return self.violations[tetes]

    def _somme(self, valeurs: list):
        termes = [z3.IntNumRef(z3.Z3_mk_int64(self.ref, v, self.entiers.ast), self.ctx) for v in valeurs or (0,)]
        if len(termes) == 1:
            return termes[0]
        return z3.ArithRef(z3.Z3_mk_add(self.ref, len(termes), (z3.Ast * len(termes))(*[t.ast for t in termes])),
                           self.ctx)

    def certifier(self, occupants: list, passes: tuple = (0, 0), tetes: tuple = ()) -> PreuveTour:
        """`occupants` : triplets (besoin, critique, part à ce tour). `passes` : tokens encore comptés d'exécutions
        finies, au total et hors critique. `tetes` : pour chaque tête bloquée qu'un départ de ce tour double,
        (niveau, besoin, besoins des remblais en cours, tokens de remblais finis)."""
        groupes = {"total": [b for b, _, _ in occupants],
                   "autres": [b for b, critique, _ in occupants if not critique],
                   "partis": [b for b, _, part in occupants if part],
                   "partis_autres": [b for b, critique, part in occupants if part and not critique]}
        ajouts = {"total": passes[0], "autres": passes[1]}
        for niveau, besoin, remblais, finis in tetes:
            groupes[f"tete{niveau}"], groupes[f"remblai{niveau}"] = [besoin], remblais
            ajouts[f"remblai{niveau}"] = finis
        faits, sommes = [], {}
        for nom, besoins in groupes.items():
            colonnes = [[b[r] for b in besoins if b[r]] for r in RANGS]
            if ajouts.get(nom):
                colonnes[TOKENS].append(ajouts[nom])
            sommes[nom] = [sum(colonne) for colonne in colonnes]
            for terme, colonne in zip(self.termes[nom], colonnes, strict=True):
                faits.append(z3.BoolRef(z3.Z3_mk_eq(self.ref, terme.ast, self._somme(colonne).ast), self.ctx))
        conjonction = z3.BoolRef(z3.Z3_mk_and(self.ref, len(faits), (z3.Ast * len(faits))(*[f.ast for f in faits])),
                                 self.ctx)
        self.solveur.push()
        try:
            z3.Z3_solver_assert(self.ref, self.solveur.solver, conjonction.ast)
            violation = self._violation(tuple(sorted(t[0] for t in tetes)))
            z3.Z3_solver_assert(self.ref, self.solveur.solver, violation.ast)
            verdict = {1: SAT, -1: UNSAT}.get(z3.Z3_solver_check(self.ref, self.solveur.solver), INDETERMINE)
        finally:
            self.solveur.pop()
        depassements = self._relever(sommes, tetes)
        if verdict == INDETERMINE:
            statut = PREUVE_INDETERMINEE
        elif (verdict == SAT) != bool(depassements):
            statut = DIVERGENCE_PREUVE
        else:
            statut = ALLOCATION_BLOQUEE_Z3 if depassements else ALLOCATION_CERTIFIEE_Z3
        return PreuveTour(statut, depassements, tuple(sommes["total"]), tuple(sommes["autres"]))

    def _relever(self, sommes: dict, tetes) -> list:
        """Le même contrôle, refait en Python, avec l'écart exact."""
        releve = []

        def noter(portee: str, r: int, demande: int, plafond: int) -> None:
            if demande > plafond:
                releve.append({"portee": portee, "ressource": RESSOURCES[r], "demande": demande, "plafond": plafond,
                               "exces": demande - plafond})

        for r in RANGS:
            if sommes["partis"][r]:
                noter(TOTAL, r, sommes["total"][r], self.limites.plafonds[r])
            if sommes["partis_autres"][r]:
                noter(HORS_CRITIQUE, r, sommes["autres"][r], self.limites.communs[r])
            for niveau, besoin, _, _ in tetes:
                if besoin[r]:
                    noter(TETE_RETARDEE, r, sommes[f"remblai{niveau}"][r] + besoin[r],
                          (self.limites.communs if niveau else self.limites.plafonds)[r])
        return releve


def verifier_allocation(demandes, limites: Limites | None = None) -> dict:
    """Ces demandes peuvent-elles tourner toutes en même temps ? Rend le verdict de Z3 et, sinon, chaque plafond
    dépassé avec l'écart exact (HORS_CRITIQUE : les niveaux non critiques entament la réserve du critique)."""
    limites = limites or Limites()
    demandes = lire_demandes(demandes)
    preuve = CertificateurStymphaleZ3(limites).certifier([(d.besoin, d.niveau == CRITIQUE, True) for d in demandes])
    return {"statut": preuve.statut, "demandes": len(demandes), "depassements": preuve.depassements,
            "occupation": _par_ressource(preuve.total), "occupation_hors_critique": _par_ressource(preuve.autres),
            "plafonds": _par_ressource(limites.plafonds), "plafonds_hors_critique": _par_ressource(limites.communs)}


# ----------------------------------------------------------------------------------- contrôle d'admission, surcharge
class SeauJetons:
    """Seau à jetons en temps entier (µs), tenu par une seule date. Un jeton peut être promis à l'avance : `du(t)` dit
    quand le prochain sera libre, `prendre(t)` le retient. Depuis l'origine, jamais plus de `capacite + débit × t`
    jetons dus."""

    def __init__(self, capacite: int, debit_par_s: float):
        self.capacite, self.pas = capacite, math.ceil(1e6 / debit_par_s)
        self.marge, self.theorique = (capacite - 1) * self.pas, 0

    def du(self, t: int) -> int:
        return max(t, max(self.theorique, t) - self.marge)

    def prendre(self, t: int) -> int:
        du = self.du(t)
        self.theorique = max(self.theorique, t) + self.pas
        return du

    def disponibles(self, t: int) -> int:
        return max(0, (t + self.marge - max(self.theorique, t)) // self.pas + 1)


class Disjoncteur:
    """FERME, puis OUVERT après `echecs_max` échecs de ressource d'affilée ; au bout du repos, DEMI_OUVERT laisse
    passer une sonde, dont l'issue referme ou rouvre pour deux fois plus longtemps. Une exécution partie avant
    l'ouverture ne dit rien de l'état présent : elle est ignorée."""

    def __init__(self, limites: Limites):
        self.limites, self.etat = limites, FERME
        self.echecs = self.ouvertures = self.ouvert_us = self.reprise_us = 0
        self.repos_us = limites.repos_ms * 1_000
        self.sonde = None

    def delai(self, t: int) -> int:
        """0 si une demande non critique peut passer, sinon le temps à attendre."""
        if self.etat == OUVERT and t >= self.reprise_us:
            self.etat, self.sonde = DEMI_OUVERT, None
        if self.etat == OUVERT:
            return self.reprise_us - t
        return self.repos_us if self.etat == DEMI_OUVERT and self.sonde is not None else 0

    def noter(self, succes: bool, parti_us: int, t: int) -> bool:
        """Rend vrai si l'état a changé."""
        if self.etat != FERME and parti_us < self.ouvert_us:
            return False
        if succes:
            self.echecs = 0
            if self.etat != DEMI_OUVERT:
                return False
            self.etat, self.sonde, self.repos_us = FERME, None, self.limites.repos_ms * 1_000
            return True
        self.echecs += 1
        if self.etat == OUVERT or (self.etat == FERME and self.echecs < self.limites.echecs_max):
            return False
        if self.etat == DEMI_OUVERT:
            self.repos_us = min(2 * self.repos_us, self.limites.repos_max_ms * 1_000)
        self.etat, self.sonde, self.ouvert_us, self.reprise_us = OUVERT, None, t, t + self.repos_us
        self.ouvertures += 1
        return True


class Billet(NamedTuple):
    rendez_vous_us: int
    expire_us: int
    jeton: bool                     # un jeton du seau est déjà retenu à ce nom


class Admission(NamedTuple):
    id: str
    statut: str
    niveau: int
    delai_us: int = 0               # DIFFEREE : quand revenir
    cause: str | None = None
    attente_estimee_us: int = 0
    meneur: str | None = None       # COALESCEE : la demande dont l'exécution sert aussi celle-ci
    rang: int | None = None         # critique : demandes devant elle
    borne_us: int | None = None     # critique : attente que la preuve exclut de dépasser
    depassements: tuple = ()

    def vers_dict(self) -> dict:
        rendu = {"id": self.id, "statut": self.statut, "niveau": NIVEAUX[self.niveau]}
        if self.statut == DIFFEREE:
            rendu |= {"cause": self.cause, "revenir_dans_ms": _ms(self.delai_us)}
        elif self.statut == REFUSEE:
            rendu["depassements"] = list(self.depassements)
        else:
            rendu["attente_estimee_ms"] = _ms(self.attente_estimee_us)
            if self.meneur is not None:
                rendu["coalescee_avec"] = self.meneur
            if self.borne_us is not None:
                rendu |= {"rang": self.rang, "attente_bornee_ms": _ms(self.borne_us)}
        return rendu


# ------------------------------------------------------------------------------------------------------ ordonnanceur
class Groupe:
    """Un travail et toutes les demandes qui attendent son résultat."""
    __slots__ = ("charge", "entree_us", "execution", "membres", "meneur", "niveau", "preemptions", "sonde")

    def __init__(self, meneur: Demande, niveau: int, t: int, charge=None):
        self.meneur, self.niveau, self.entree_us, self.charge = meneur, niveau, t, charge
        self.membres, self.execution, self.preemptions, self.sonde = {meneur.id: meneur}, None, 0, False


class Reservation:
    """Une tête de file bloquée, et ce que ses remblais occupent : en cours, puis en tokens encore comptés."""
    __slots__ = ("besoin", "finis", "niveau", "remblai")

    def __init__(self, niveau: int, besoin: tuple):
        self.niveau, self.besoin, self.remblai, self.finis = niveau, besoin, [0, 0, 0, 0], 0


class Execution:
    __slots__ = ("cede", "critique", "debut_us", "en_retard", "groupe", "limite_us", "numero", "reservations")

    def __init__(self, numero: int, groupe: Groupe, t: int, bail_us: int, reservations: tuple):
        self.numero, self.groupe, self.debut_us, self.limite_us = numero, groupe, t, t + bail_us
        self.critique, self.reservations = groupe.niveau == CRITIQUE, reservations
        self.cede = self.en_retard = False


class OrdonnanceurStymphale:
    """Le noyau : une machine à états sans horloge ni fil, à qui l'appelant donne l'heure (µs, croissante). Le
    simulateur et l'exécuteur réel partagent donc exactement les mêmes décisions."""

    def __init__(self, limites: Limites | None = None, trace: bool = False):
        self.limites = limites = limites or Limites()
        self.politique = prouver_politique(limites)
        if self.politique["statut"] != POLITIQUE_CERTIFIEE_Z3:
            raise PolitiqueRefutee(self.politique)
        self.plafonds, self.communs = limites.plafonds, limites.communs
        self.certificateur = CertificateurStymphaleZ3(limites)
        self.files = tuple(deque() for _ in NIVEAUX)
        self.travail = [[0, 0, 0, 0] for _ in NIVEAUX]      # en attente, par niveau : part × durée, puis tokens
        self.occupation, self.autres = [0, 0, 0, 0], [0, 0, 0, 0]
        self.reservations = [None] * len(NIVEAUX)
        self.en_cours, self.en_vol, self.vivantes = {}, {}, {}
        self.passes, self.tokens_passes = deque(), [0, 0]   # tokens d'exécutions finies, encore dans la fenêtre
        self.seaux = tuple(SeauJetons(capacite, debit) for capacite, debit in limites.seaux)
        self.disjoncteur, self.surcharge = Disjoncteur(limites), False
        self.billets, self.menage_us, self.retours = {}, 0, [0] * len(NIVEAUX)
        self.a_ceder = []                                   # cessions demandées au dernier tour
        self.compteurs, self.pics = Counter(), [0, 0, 0, 0]
        self.blocage, self.reprise_us = None, None
        self.numero = self.evenements = 0
        self.journal, self.trace = GENESE, [] if trace else None

    # -- journal
    def _noter(self, t: int, evenement: str, *details) -> None:
        ligne = _canonique([self.evenements, t, evenement, *details])
        self.evenements += 1
        self.compteurs[evenement] += 1
        self.journal = _sha256(self.journal + ligne)
        if self.trace is not None:
            self.trace.append((t, evenement, *details))

    # -- estimation et rendez-vous
    def _parts(self, besoin: tuple, niveau: int) -> list:
        """Part de chaque ressource qu'une demande immobilise, en unités de plafond : si une seule tient à la fois,
        elle prend tout, même à 5 200 Mo sur 8 192."""
        plafonds = self.communs if niveau else self.plafonds
        return [plafonds[r] // (plafonds[r] // besoin[r]) if besoin[r] else 0 for r in (CRENEAUX, VRAM, COEURS)]

    def estimer(self, niveau: int, besoin: tuple, t: int) -> int:
        """Attente probable d'une nouvelle demande (µs) : travail devant elle, rapporté à la ressource la plus
        tendue."""
        plafonds = self.communs if niveau else self.plafonds
        devant = [sum(self.travail[n][r] for n in range(niveau + 1)) for r in RANGS]
        for ex in self.en_cours.values():
            reste = max(ex.debut_us + ex.groupe.meneur.duree_us - t, 0)
            for r, part in enumerate(self._parts(ex.groupe.meneur.besoin, CRITIQUE if ex.critique else niveau or 1)):
                devant[r] += part * reste
        attente = max((devant[r] // plafonds[r] for r in (CRENEAUX, VRAM, COEURS) if besoin[r]), default=0)
        manque = self.occupation[TOKENS] + devant[TOKENS] + besoin[TOKENS] - plafonds[TOKENS]
        if besoin[TOKENS] and manque > 0:
            attente = max(attente, manque * self.limites.fenetre_budget_ms * 1_000 // plafonds[TOKENS])
        return attente

    def _differer(self, demande: Demande, t: int, cause: str, base_us: int, jeton: bool = False,
                  exact: bool = False) -> Admission:
        """Donne un rendez-vous. Hors seau, où chaque jeton a sa date, les retours sont étalés au rythme où la machine
        pourrait traiter ces demandes : assez pour ne pas revenir d'un bloc, pas plus."""
        niveau = demande.niveau
        rendez_vous = t + max(base_us, 1)
        if not exact:
            plafonds = self.communs if niveau else self.plafonds
            pas = max(PAS_RETOUR_US, *(part * demande.duree_us // plafonds[r] for r, part
                                       in enumerate(self._parts(demande.besoin, niveau)) if part))
            rendez_vous = self.retours[niveau] = min(max(rendez_vous, self.retours[niveau] + pas), t + RETOUR_MAX_US)
        if len(self.billets) >= MAX_BILLETS and t >= self.menage_us:
            self.billets = {i: b for i, b in self.billets.items() if b.expire_us > t}
            self.menage_us = t + 1_000_000
        if len(self.billets) < MAX_BILLETS or demande.id in self.billets:
            self.billets[demande.id] = Billet(rendez_vous, rendez_vous + VALIDITE_BILLET_US, jeton)
        self._noter(t, DIFFEREE, demande.id, niveau, cause, rendez_vous - t)
        return Admission(demande.id, DIFFEREE, niveau, rendez_vous - t, cause)

    # -- admission
    def soumettre(self, demande: Demande, t: int, charge=None) -> Admission:
        """Décide du sort d'une demande ; `planifier` lance ensuite ce qui peut l'être."""
        niveau, besoin, limites = demande.niveau, demande.besoin, self.limites
        if demande.id in self.vivantes:
            raise ErreurStymphale(f"demande déjà en cours : '{demande.id}'")
        self._avancer(t)
        trop_grande = any(b > p for b, p in zip(besoin, self.communs if niveau else self.plafonds, strict=True))
        if trop_grande or demande.duree_us > limites.duree_max_ms * 1_000:
            return self._refuser(demande, t)
        groupe = self.en_vol.get(demande.cle) if demande.cle is not None else None
        if groupe is not None:
            return self._joindre(groupe, demande, t)
        billet = self.billets.get(demande.id)
        if billet is not None and billet.expire_us <= t:
            del self.billets[demande.id]
            billet = None
        if billet is not None and t < billet.rendez_vous_us:
            return Admission(demande.id, DIFFEREE, niveau, billet.rendez_vous_us - t, "RENDEZ_VOUS")
        jeton = billet is not None and billet.jeton
        if niveau != CRITIQUE:
            delai = self.disjoncteur.delai(t)
            if delai:
                return self._differer(demande, t, DISJONCTEUR_OUVERT, delai, jeton)
            if niveau >= ANALYSE:
                delai = self._delestage(t)
                if delai:
                    return self._differer(demande, t, SURCHARGE, delai, jeton)
        file = self.files[niveau]
        if len(file) >= limites.files_max[niveau]:
            return self._differer(demande, t, FILE_PLEINE, 0, jeton)
        if not jeton:
            seau = self.seaux[niveau]
            du = seau.du(t)
            if du > t:
                if du - t > RETOUR_MAX_US or len(self.billets) >= MAX_BILLETS:
                    return self._differer(demande, t, DEBIT, min(du - t, RETOUR_MAX_US), exact=True)
                return self._differer(demande, t, DEBIT, seau.prendre(t) - t, jeton=True, exact=True)
            seau.prendre(t)
        self.billets.pop(demande.id, None)
        groupe = Groupe(demande, niveau, t, charge)
        if niveau != CRITIQUE and self.disjoncteur.etat == DEMI_OUVERT:
            self.disjoncteur.sonde, groupe.sonde = groupe, True
        devant = any(self.files[n] for n in range(niveau + 1))
        attente = 0 if not devant and self._tient(besoin, niveau) else self.estimer(niveau, besoin, t)
        self.vivantes[demande.id] = groupe
        if demande.cle is not None:
            self.en_vol[demande.cle] = groupe
        rang = self._enfiler(groupe, niveau, t)
        self._noter(t, ADMISE, demande.id, niveau, attente)
        return Admission(demande.id, ADMISE, niveau, attente_estimee_us=attente, **self._borne(niveau, rang))

    def _borne(self, niveau: int, rang: int) -> dict:
        return {} if niveau else {"rang": rang, "borne_us": (rang + 1) * self.limites.liberation_max_us}

    def _refuser(self, demande: Demande, t: int) -> Admission:
        preuve = self.certificateur.certifier([(demande.besoin, demande.niveau == CRITIQUE, True)])
        depassements = list(preuve.depassements)
        if demande.duree_us > self.limites.duree_max_ms * 1_000:
            depassements.append({"portee": "BAIL", "ressource": "duree_ms", "demande": demande.duree_us // 1_000,
                                 "plafond": self.limites.duree_max_ms,
                                 "exces": demande.duree_us // 1_000 - self.limites.duree_max_ms})
        self.billets.pop(demande.id, None)
        self._noter(t, REFUSEE, demande.id, demande.niveau, depassements)
        return Admission(demande.id, REFUSEE, demande.niveau, depassements=tuple(depassements))

    def _joindre(self, groupe: Groupe, demande: Demande, t: int) -> Admission:
        """Partage une exécution. Une demande plus urgente lui donne son niveau : sans cela, une critique attendrait
        derrière tout ce qui double son meneur d'arrière-plan."""
        self.billets.pop(demande.id, None)
        self.vivantes[demande.id], groupe.membres[demande.id] = groupe, demande
        rang, ex = 0, groupe.execution
        if demande.niveau < groupe.niveau:
            ancien = groupe.niveau
            self._noter(t, "HERITEE", groupe.meneur.id, ancien, demande.niveau)
            if ex is None:
                self._defiler(groupe)
                rang = self._enfiler(groupe, demande.niveau, t)
            else:
                groupe.niveau = demande.niveau
                if demande.niveau == CRITIQUE:
                    ex.critique, ex.cede = True, False      # une exécution devenue critique n'a plus à céder
                    for r in RANGS:
                        self.autres[r] -= groupe.meneur.besoin[r]
        elif ex is None and demande.niveau == CRITIQUE:
            rang = self.files[CRITIQUE].index(groupe)
        attente = self.estimer(groupe.niveau, groupe.meneur.besoin, t) if ex is None else 0
        self._noter(t, COALESCEE, demande.id, demande.niveau, groupe.meneur.id)
        return Admission(demande.id, COALESCEE, demande.niveau, attente_estimee_us=attente, meneur=groupe.meneur.id,
                         **self._borne(demande.niveau, rang))

    def _delestage(self, t: int) -> int:
        """Surcharge : s'arme quand l'attente estimée passe le seuil, se désarme à la moitié. Rend le délai ou 0."""
        attente = self.estimer(ARRIERE_PLAN, tuple(min(p, 1) for p in self.communs), t)
        seuil = self.limites.attente_surcharge_ms * 1_000
        if self.surcharge != (attente > (seuil // 2 if self.surcharge else seuil)):
            self.surcharge = not self.surcharge
            self._noter(t, SURCHARGE, self.surcharge, attente)
        return max(attente - seuil // 2, PAS_RETOUR_US) if self.surcharge else 0

    # -- files
    def _peser(self, groupe: Groupe, niveau: int, signe: int) -> None:
        travail, meneur = self.travail[niveau], groupe.meneur
        for r, part in enumerate(self._parts(meneur.besoin, niveau)):
            travail[r] += signe * part * meneur.duree_us
        travail[TOKENS] += signe * meneur.besoin[TOKENS]

    def _enfiler(self, groupe: Groupe, niveau: int, t: int) -> int:
        file = self.files[niveau]
        groupe.niveau, groupe.entree_us = niveau, t
        file.append(groupe)
        self._peser(groupe, niveau, 1)
        return len(file) - 1

    def _defiler(self, groupe: Groupe) -> None:
        file = self.files[groupe.niveau]
        if file[0] is groupe:
            file.popleft()
            self.reservations[groupe.niveau] = None         # la place gardée l'était pour lui
        else:
            file.remove(groupe)
        self._peser(groupe, groupe.niveau, -1)

    def _avancer(self, t: int) -> None:
        """Ce que le temps seul change : tokens sortis de la fenêtre, demandes qui ont trop attendu."""
        while self.passes and self.passes[0][0] <= t:
            _, tokens, critique, reservations = self.passes.popleft()
            self.occupation[TOKENS] -= tokens
            self.tokens_passes[0] -= tokens
            if not critique:
                self.autres[TOKENS] -= tokens
                self.tokens_passes[1] -= tokens
            for reservation in reservations:
                reservation.remblai[TOKENS] -= tokens
                reservation.finis -= tokens
        seuil = self.limites.vieillissement_ms * 1_000
        for niveau in (ANALYSE, ARRIERE_PLAN) if seuil else ():
            file = self.files[niveau]
            while file and t - file[0].entree_us >= seuil:
                groupe = file[0]
                self._defiler(groupe)
                self._enfiler(groupe, niveau - 1, t)
                self._noter(t, "VIEILLIE", groupe.meneur.id, niveau, niveau - 1)

    # -- tour d'ordonnancement
    def _tient(self, besoin: tuple, niveau: int) -> bool:
        """Les gardes que la politique suppose : plafonds, réserve du critique, aucune tête plus urgente retardée."""
        for r in RANGS:
            b = besoin[r]
            if b and (self.occupation[r] + b > self.plafonds[r] or (niveau and self.autres[r] + b > self.communs[r])):
                return False
        for reservation in self.reservations[:niveau]:
            if reservation is not None:
                plafonds = self.communs if reservation.niveau else self.plafonds
                for r in RANGS:
                    if (besoin[r] and reservation.besoin[r]
                            and reservation.remblai[r] + besoin[r] + reservation.besoin[r] > plafonds[r]):
                        return False
        return True

    def _compter(self, ex: Execution, signe: int) -> None:
        besoin = ex.groupe.meneur.besoin
        for r in RANGS:
            self.occupation[r] += signe * besoin[r]
            if not ex.critique:
                self.autres[r] += signe * besoin[r]
            for reservation in ex.reservations:
                reservation.remblai[r] += signe * besoin[r]

    def _lancer(self, groupe: Groupe, niveau: int, t: int) -> Execution:
        self._defiler(groupe)
        self.numero += 1
        ex = Execution(self.numero, groupe, t, self.limites.duree_max_ms * 1_000,
                       tuple(r for r in self.reservations[:niveau] if r is not None))
        groupe.execution = self.en_cours[ex.numero] = ex
        self._compter(ex, 1)
        return ex

    def planifier(self, t: int) -> list:
        """Un tour : rend les exécutions à lancer, sous preuve. Les cessions à demander sont dans `a_ceder`."""
        self._avancer(t)
        self.a_ceder, lancees = [], []
        if self.reprise_us is not None and t >= self.reprise_us:
            self.reprise_us = None
        for niveau, file in enumerate(self.files):
            while file:
                besoin = file[0].meneur.besoin
                if not self._tient(besoin, niveau):
                    if self.reservations[niveau] is None:
                        self.reservations[niveau] = Reservation(niveau, besoin)
                    break
                lancees.append(self._lancer(file[0], niveau, t))
        if lancees and not self._certifier(lancees, t):
            return []
        for ex in lancees:
            self._noter(t, "LANCEE", ex.numero, ex.groupe.meneur.id, ex.groupe.niveau, ex.groupe.meneur.besoin)
        if self.files[CRITIQUE] and self.limites.preemptions_max:
            self._demander_cessions(self.files[CRITIQUE][0].meneur.besoin, t)
        return lancees

    def _certifier(self, lancees: list, t: int) -> bool:
        """Remet à Z3 ce qui tournerait. Au moindre doute, tout le tour est annulé et les compteurs sont refaits à
        partir des exécutions en cours."""
        nouvelles, doublees = {ex.numero for ex in lancees}, {}
        for ex in lancees:
            for reservation in ex.reservations:
                doublees[id(reservation)] = reservation
        tetes = tuple((res.niveau, res.besoin, [ex.groupe.meneur.besoin for ex in self.en_cours.values()
                                                if res in ex.reservations], res.finis) for res in doublees.values())
        preuve = self.certificateur.certifier(
            [(ex.groupe.meneur.besoin, ex.critique, ex.numero in nouvelles) for ex in self.en_cours.values()],
            tuple(self.tokens_passes), tetes)
        conforme = preuve.total == tuple(self.occupation) and preuve.autres == tuple(self.autres)
        if preuve.statut == ALLOCATION_CERTIFIEE_Z3 and conforme:
            self.compteurs["TOUR_CERTIFIE"] += 1
            self.pics = [max(pic, occupe) for pic, occupe in zip(self.pics, preuve.total, strict=True)]
            self.blocage = None
            return True
        statut = preuve.statut if preuve.statut != ALLOCATION_CERTIFIEE_Z3 else DIVERGENCE_PREUVE
        for ex in reversed(lancees):
            del self.en_cours[ex.numero]
            self._compter(ex, -1)
            ex.groupe.execution = None
            self.files[ex.groupe.niveau].appendleft(ex.groupe)
            self._peser(ex.groupe, ex.groupe.niveau, 1)
        restantes = list(self.en_cours.values())
        for r in RANGS:
            passes = self.tokens_passes if r == TOKENS else (0, 0)
            self.occupation[r] = sum(ex.groupe.meneur.besoin[r] for ex in restantes) + passes[0]
            self.autres[r] = sum(ex.groupe.meneur.besoin[r] for ex in restantes if not ex.critique) + passes[1]
            for reservation in filter(None, self.reservations):
                reservation.remblai[r] = (sum(ex.groupe.meneur.besoin[r] for ex in restantes
                                              if reservation in ex.reservations)
                                          + (reservation.finis if r == TOKENS else 0))
        self.blocage = {"statut": statut, "depassements": preuve.depassements, "lancements_annules": len(lancees)}
        self.reprise_us = t + REPRISE_US
        self._noter(t, "TOUR_BLOQUE", statut, preuve.depassements, len(lancees))
        return False

    def _demander_cessions(self, besoin: tuple, t: int) -> None:
        """Choisit les exécutions à interrompre pour une tête critique : les moins urgentes d'abord, puis les plus
        récentes, sans victime inutile. Si toutes ensemble ne suffisent pas, ou s'il manque des tokens (une cession
        n'en rend aucun), personne ne cède."""
        if besoin[TOKENS] and self.occupation[TOKENS] + besoin[TOKENS] > self.plafonds[TOKENS]:
            return
        manque = [self.occupation[r] + besoin[r] - self.plafonds[r] if besoin[r] else 0 for r in (0, 1, 2)]
        candidats = []
        for ex in self.en_cours.values():
            groupe = ex.groupe
            if ex.cede:
                manque = [m - b for m, b in zip(manque, groupe.meneur.besoin, strict=False)]
            elif (groupe.meneur.preemptible and not ex.critique and not ex.en_retard
                  and groupe.preemptions < self.limites.preemptions_max):
                candidats.append(ex)
        choisies = []
        for ex in sorted(candidats, key=lambda e: (-e.groupe.niveau, -e.numero)):
            if max(manque) <= 0:
                break
            if any(m > 0 and b for m, b in zip(manque, ex.groupe.meneur.besoin, strict=False)):
                choisies.append(ex)
                manque = [m - b for m, b in zip(manque, ex.groupe.meneur.besoin, strict=False)]
        if max(manque) > 0:
            return
        for ex in reversed(list(choisies)):
            sans = [m + b for m, b in zip(manque, ex.groupe.meneur.besoin, strict=False)]
            if max(sans) <= 0:
                choisies.remove(ex)
                manque = sans
        for ex in choisies:
            ex.cede = True
            self._noter(t, "CESSION_DEMANDEE", ex.numero, ex.groupe.meneur.id)
        self.a_ceder = choisies

    # -- fin d'une exécution
    def _rendre(self, ex: Execution, t: int, tokens: int | None) -> int:
        """Libère les ressources ; les tokens consommés restent comptés jusqu'à la fin de la fenêtre."""
        prevus = ex.groupe.meneur.besoin[TOKENS]
        consommes = prevus if tokens is None else _entier(tokens, "tokens consommés", 0, 10**10)
        del self.en_cours[ex.numero]
        self._compter(ex, -1)
        ex.groupe.execution = None
        if consommes:
            self.passes.append((t + self.limites.fenetre_budget_ms * 1_000, consommes, ex.critique, ex.reservations))
            self.occupation[TOKENS] += consommes
            self.tokens_passes[0] += consommes
            if not ex.critique:
                self.autres[TOKENS] += consommes
                self.tokens_passes[1] += consommes
            for reservation in ex.reservations:
                reservation.remblai[TOKENS] += consommes
                reservation.finis += consommes
        if consommes > prevus:
            self._noter(t, "DEPASSEMENT_TOKENS", ex.numero, prevus, consommes)
        return consommes

    def _oublier(self, groupe: Groupe) -> list:
        """Détache un travail : une demande identique repart de zéro. Rend les demandes qu'il servait."""
        if groupe.meneur.cle is not None and self.en_vol.get(groupe.meneur.cle) is groupe:
            del self.en_vol[groupe.meneur.cle]
        membres = list(groupe.membres.values())
        for ident in groupe.membres:
            self.vivantes.pop(ident, None)
        groupe.membres = {}
        if self.disjoncteur.sonde is groupe:
            self.disjoncteur.sonde = None
        return membres

    def _juger(self, succes: bool, ex: Execution, t: int) -> None:
        if self.disjoncteur.noter(succes, ex.debut_us, t):
            self._noter(t, "DISJONCTEUR", self.disjoncteur.etat, self.disjoncteur.repos_us)

    def terminer(self, ex: Execution, t: int, issue: str = SUCCES, tokens: int | None = None) -> list:
        """Fin d'une exécution ; rend les demandes servies. ECHEC et BAIL_DEPASSE comptent pour le disjoncteur, ERREUR
        (la demande était mauvaise, pas la machine) non."""
        if self.en_cours.get(ex.numero) is not ex:
            raise ErreurStymphale(f"exécution inconnue ou déjà finie : {ex.numero}")
        self._avancer(t)
        consommes = self._rendre(ex, t, tokens)
        if not ex.en_retard:                                # un bail dépassé a déjà été jugé
            self._juger(issue in (SUCCES, ERREUR), ex, t)
        membres = self._oublier(ex.groupe)
        self._noter(t, "TERMINEE", ex.numero, issue, consommes, len(membres))
        return membres

    def ceder(self, ex: Execution, t: int, tokens: int | None = None) -> None:
        """L'exécution rend son créneau ; son travail reprend la tête de sa file et repartira du début."""
        if self.en_cours.get(ex.numero) is not ex:
            raise ErreurStymphale(f"exécution inconnue ou déjà finie : {ex.numero}")
        if not ex.groupe.membres:
            raise ErreurStymphale(f"exécution {ex.numero} : plus personne n'attend, la terminer")
        self._avancer(t)
        consommes = self._rendre(ex, t, tokens)
        groupe = ex.groupe
        groupe.preemptions += 1
        self.files[groupe.niveau].appendleft(groupe)
        self.reservations[groupe.niveau] = None
        self._peser(groupe, groupe.niveau, 1)
        self._noter(t, "CEDEE", ex.numero, groupe.meneur.id, groupe.preemptions, consommes)

    def depasser_baux(self, t: int) -> list:
        """Exécutions au-delà de leur bail : leurs demandes sont rendues en échec, leurs ressources restent prises."""
        rendus = []
        for ex in self.en_cours.values():
            if not ex.en_retard and t >= ex.limite_us:
                ex.en_retard = True
                self._juger(False, ex, t)
                rendus.append((ex, self._oublier(ex.groupe)))
                self._noter(t, BAIL_DEPASSE, ex.numero, ex.groupe.meneur.id)
        return rendus

    def abandonner(self, ident: str, t: int) -> bool:
        """L'appelant renonce. Le travail en attente disparaît avec sa dernière demande ; en cours, il va au bout."""
        self.billets.pop(ident, None)
        groupe = self.vivantes.pop(ident, None)
        if groupe is None:
            return False
        del groupe.membres[ident]
        if not groupe.membres and groupe.execution is None:
            self._defiler(groupe)
            self._oublier(groupe)
        self._noter(t, ABANDONNEE, ident)
        return True

    # -- observation
    def prochain_reveil(self) -> int | None:
        """Prochain instant où le temps seul peut débloquer une demande en attente."""
        if not any(self.files):
            return None
        instants = [self.passes[0][0]] if self.passes else []
        if self.limites.vieillissement_ms:
            instants += [self.files[n][0].entree_us + self.limites.vieillissement_ms * 1_000
                         for n in (ANALYSE, ARRIERE_PLAN) if self.files[n]]
        if self.reprise_us is not None:
            instants.append(self.reprise_us)
        return min(instants, default=None)

    def etat(self, t: int) -> dict:
        self._avancer(t)
        d = self.disjoncteur
        type_us = [0 if not any(self.files[:n + 1]) and self._tient((1, 0, 1, 0), n)     # un créneau et un cœur
                   else self.estimer(n, (1, 0, 1, 0), t) for n in range(len(NIVEAUX))]
        return {
            "files": {nom: {"en_attente": len(self.files[n]), "file_max": self.limites.files_max[n],
                            "attente_estimee_ms": _ms(type_us[n]),
                            "jetons_disponibles": self.seaux[n].disponibles(t)} for n, nom in enumerate(NIVEAUX)},
            "ressources": {nom: {"occupe": self.occupation[r], "plafond": self.plafonds[r],
                                 "reserve_critique": self.limites.reserves[r], "pic": self.pics[r]}
                           for r, nom in enumerate(RESSOURCES)},
            "en_cours": [{"execution": ex.numero, "operation": ex.groupe.meneur.operation,
                          "niveau": NIVEAUX[ex.groupe.niveau], "demandes": len(ex.groupe.membres),
                          "age_ms": _ms(t - ex.debut_us), "en_retard": ex.en_retard, "cession_demandee": ex.cede}
                         for ex in self.en_cours.values()],
            "disjoncteur": {"etat": d.etat, "echecs_consecutifs": d.echecs, "ouvertures": d.ouvertures,
                            "reprise_dans_ms": _ms(max(d.reprise_us - t, 0)) if d.etat == OUVERT else None,
                            "surcharge": self.surcharge},
            "compteurs": dict(sorted(self.compteurs.items())), "blocage": self.blocage,
            "politique": self.politique["statut"], "journal_sha256": self.journal}


# -------------------------------------------------------------------------------------------------------- simulation
class _Suivi:
    """Ce qu'il advient d'une demande simulée."""
    __slots__ = ("admise_us", "borne_us", "coalescee", "debut_us", "demande", "depassements", "estimee_us", "fin_us",
                 "issue", "reports")

    def __init__(self, demande: Demande):
        self.demande, self.issue, self.reports, self.coalescee = demande, None, 0, None
        self.admise_us = self.debut_us = self.fin_us = self.borne_us = self.estimee_us = None
        self.depassements = ()


FIN, CESSION, ABANDON, ARRIVEE = range(4)       # à un même instant, on libère avant d'admettre


def simuler(demandes, limites: Limites | None = None, delai_cession_ms: int = 5, trace: bool = False) -> tuple:
    """Joue une rafale en temps virtuel : le noyau réel, une horloge simulée. Une demande différée revient à l'heure
    dite. Rend (noyau, suivis, durées de calcul des décisions en ms)."""
    noyau = OrdonnanceurStymphale(limites, trace)
    bail, cession_us = noyau.limites.duree_max_ms * 1_000, delai_cession_ms * 1_000
    suivis, tas, ordre = {}, [], itertools.count()
    mesures = {"admission": [], "tour_certifie": [], "tour_vide": []}

    def prevoir(t: int, genre: int, objet) -> None:
        heapq.heappush(tas, (t, genre, next(ordre), objet))

    for demande in demandes:
        suivis[demande.id] = _Suivi(demande)
        prevoir(demande.arrivee_us, ARRIVEE, demande.id)
        if demande.attente_max_us is not None:
            prevoir(demande.arrivee_us + demande.attente_max_us, ABANDON, demande.id)
    while True:
        reveil = noyau.prochain_reveil()
        if (not tas and reveil is None) or noyau.compteurs["TOUR_BLOQUE"] >= MAX_TOURS_BLOQUES:
            break
        t = min(tas[0][0] if tas else reveil, reveil if reveil is not None else tas[0][0])
        while tas and tas[0][0] == t:
            _, genre, _, objet = heapq.heappop(tas)
            debut = time.perf_counter()
            if genre == ARRIVEE:
                suivi = suivis[objet]
                if suivi.issue is None:
                    admission = noyau.soumettre(suivi.demande, t)
                    mesures["admission"].append((time.perf_counter() - debut) * 1e3)
                    if admission.statut == DIFFEREE:
                        suivi.reports += 1
                        prevoir(t + admission.delai_us, ARRIVEE, objet)
                    elif admission.statut == REFUSEE:
                        suivi.issue, suivi.fin_us, suivi.depassements = REFUSEE, t, admission.depassements
                    else:
                        suivi.admise_us, suivi.borne_us = t, admission.borne_us
                        suivi.coalescee, suivi.estimee_us = admission.meneur, admission.attente_estimee_us
                        if noyau.vivantes[objet].execution is not None:
                            suivi.debut_us = t
            elif genre == ABANDON:
                suivi = suivis[objet]
                if suivi.issue is None and suivi.debut_us is None:
                    noyau.abandonner(objet, t)
                    suivi.issue, suivi.fin_us = ABANDONNEE, t
            elif noyau.en_cours.get(objet.numero) is objet:
                meneur = objet.groupe.meneur
                if genre == FIN:
                    coupee = meneur.duree_reelle_us > bail
                    issue = BAIL_DEPASSE if coupee else ECHEC if meneur.echec else SUCCES
                    for membre in noyau.terminer(objet, t, issue):
                        suivis[membre.id].issue = {SUCCES: SERVIE, ECHEC: ECHOUEE}.get(issue, EXPIREE)
                        suivis[membre.id].fin_us = t
                elif objet.cede:
                    fait = meneur.besoin[TOKENS] * (t - objet.debut_us)
                    noyau.ceder(objet, t, min(meneur.besoin[TOKENS], -(-fait // meneur.duree_reelle_us)))
        debut = time.perf_counter()
        lancees = noyau.planifier(t)
        mesures["tour_certifie" if lancees else "tour_vide"].append((time.perf_counter() - debut) * 1e3)
        for ex in lancees:
            for ident in ex.groupe.membres:
                if suivis[ident].debut_us is None:
                    suivis[ident].debut_us = t
            prevoir(t + min(ex.groupe.meneur.duree_reelle_us, bail), FIN, ex)
        for ex in noyau.a_ceder:
            prevoir(t + cession_us, CESSION, ex)
    return noyau, suivis, mesures


def _sans_controle(demandes: list) -> dict:
    """Occupation maximale si chaque demande était lancée dès son arrivée, sans partage."""
    bornes = []
    for d in demandes:
        bornes += [(d.arrivee_us, 1, d.besoin), (d.arrivee_us + d.duree_reelle_us, 0, d.besoin)]
    occupe, pic = [0, 0, 0], [0, 0, 0]
    for _, debut, besoin in sorted(bornes, key=lambda b: b[:2]):
        for r in (CRENEAUX, VRAM, COEURS):
            occupe[r] += besoin[r] if debut else -besoin[r]
            pic[r] = max(pic[r], occupe[r])
    return {**dict(zip(RESSOURCES[:3], pic, strict=True)), "tokens_au_total": sum(d.besoin[TOKENS] for d in demandes)}


def certificat_valide(certificat) -> bool:
    """Le scellé SHA-256 correspond-il au contenu ?"""
    if not isinstance(certificat, dict) or not isinstance(certificat.get("empreinte_sha256"), str):
        return False
    try:
        corps = {k: v for k, v in certificat.items() if k != "empreinte_sha256"}
        return certificat["empreinte_sha256"] == _sha256(_canonique(corps))
    except ErreurStymphale:
        return False


def bilan_simulation(demandes: list, noyau: OrdonnanceurStymphale, suivis: dict, max_details: int = 0) -> dict:
    limites, compteurs, tous = noyau.limites, noyau.compteurs, list(suivis.values())
    issues = Counter(s.issue for s in tous)
    sans_issue = sum(s.issue is None for s in tous)
    hors_borne = [s.demande.id for s in tous if s.borne_us is not None and s.debut_us is not None
                  and s.debut_us - s.admise_us > s.borne_us]
    par_niveau = {}
    for n, nom in enumerate(NIVEAUX):
        lot = [s for s in tous if s.demande.niveau == n]
        if lot:
            par_niveau[nom] = {
                "demandes": len(lot), "servies": sum(s.issue == SERVIE for s in lot),
                "attente_ms": _quantiles([(s.debut_us - s.demande.arrivee_us) / 1e3 for s in lot
                                          if s.debut_us is not None]),
                "reponse_ms": _quantiles([(s.fin_us - s.demande.arrivee_us) / 1e3 for s in lot if s.issue == SERVIE])}
    certifiee = not (compteurs["TOUR_BLOQUE"] or sans_issue or hors_borne)
    bilan = {"demandes": len(tous), "servies": issues[SERVIE], "refusees": issues[REFUSEE],
             "echouees": issues[ECHOUEE], "expirees": issues[EXPIREE], "abandonnees": issues[ABANDONNEE],
             "sans_issue": sans_issue, "executions": compteurs["LANCEE"], "coalescees": compteurs[COALESCEE],
             "reports": compteurs[DIFFEREE], "cessions": compteurs["CEDEE"], "heritages": compteurs["HERITEE"],
             "vieillies": compteurs["VIEILLIE"], "ouvertures_disjoncteur": noyau.disjoncteur.ouvertures}
    charge, seules = [0, 0, 0], [0, 0, 0]                   # plancher : travail servi, et ce qui ne tient pas à deux
    for d in (s.demande for s in tous if s.issue == SERVIE and s.coalescee is None):
        for r, plafond in enumerate(limites.plafonds[:TOKENS]):
            charge[r] += d.besoin[r] * d.duree_reelle_us
            seules[r] += d.duree_reelle_us * (2 * d.besoin[r] > plafond)
    epargnes = [s for s in tous if s.coalescee is not None and s.issue == SERVIE]
    certificat = {
        "schema": SCHEMA, "version": VERSION, "statut": RAFALE_CERTIFIEE_Z3 if certifiee else RAFALE_BLOQUEE_Z3,
        "limites": limites.vers_dict(), "bilan": bilan,
        "pics": {nom: {"pic": noyau.pics[r], "plafond": limites.plafonds[r]} for r, nom in enumerate(RESSOURCES)},
        "preuve_z3": {"politique": noyau.politique["statut"],
                      "theoremes": list(dict.fromkeys(t["nom"] for t in noyau.politique["theoremes"])),
                      "tours_certifies": compteurs["TOUR_CERTIFIE"], "tours_bloques": compteurs["TOUR_BLOQUE"],
                      "critiques_hors_borne": hors_borne},
        "demandes_sha256": _sha256(_canonique([[d.id, d.niveau, d.besoin, d.cle, d.arrivee_us, d.duree_reelle_us]
                                               for d in demandes])),
        "evenements": noyau.evenements, "journal_sha256": noyau.journal}
    certificat["empreinte_sha256"] = _sha256(_canonique(certificat))
    rendu = {"statut": certificat["statut"], "bilan": bilan, "par_niveau": par_niveau,
             "duree_simulee_ms": _ms(max((s.fin_us for s in tous if s.fin_us is not None), default=0)),
             "duree_plancher_ms": _ms(max(*seules, *(c // max(p, 1) for c, p in
                                                     zip(charge, limites.plafonds, strict=False)))),
             "epargne_par_coalescence": {"executions": len(epargnes),
                                         "tokens": sum(s.demande.besoin[TOKENS] for s in epargnes)},
             "sans_controle": _sans_controle(demandes), "certificat": certificat}
    if issues[REFUSEE]:
        rendu["refus"] = [{"id": s.demande.id, "depassements": list(s.depassements)} for s in tous
                          if s.issue == REFUSEE][:20]
    if max_details:
        rendu["demandes"] = [
            {"id": s.demande.id, "niveau": NIVEAUX[s.demande.niveau], "issue": s.issue, "debut_ms": _ms(s.debut_us),
             "fin_ms": _ms(s.fin_us), "reports": s.reports, "coalescee_avec": s.coalescee}
            for s in tous[:max_details]]
    return rendu


_GENRES = (("recherche", 0, 1, 0, 120), ("reclassement", 900, 2, 0, 250), ("generation", 5_200, 1, 1_500, 900),
           ("synthese", 5_200, 2, 4_000, 1_800), ("vectorisation", 1_400, 1, 0, 400))


def generer_rafale(nombre: int = 500, graine: int = GRAINE_BANC, etalement_ms: int = 0,
                   doublons: float = 0.4) -> list:
    """Rafale de synthèse : `doublons` est la part de demandes tirées de douze recherches partagées. Les besoins sont
    des ordres de grandeur choisis pour le banc, pas des mesures."""
    hasard = random.Random(graine)                          # nosec B311
    rafale = []
    for i in range(nombre):
        niveau = hasard.choices(NIVEAUX, (10, 35, 35, 20))[0]
        partagee = hasard.random() < doublons
        genre, vram, coeurs, tokens, duree = _GENRES[0] if partagee else hasard.choice(_GENRES)
        duree = max(1, round(duree * hasard.uniform(0.6, 1.4)))
        rafale.append({"id": f"d{i:05d}", "priorite": niveau, "operation": genre,
                       "arguments": {"q": f"partagee {hasard.randrange(12)}" if partagee else f"propre {i}"},
                       "vram_mo": vram, "coeurs": coeurs, "tokens": tokens, "duree_ms": duree,
                       "duree_reelle_ms": max(1, round(duree * hasard.uniform(0.7, 1.5))),
                       "arrivee_ms": hasard.randrange(etalement_ms + 1),
                       "preemptible": niveau in NIVEAUX[ANALYSE:] and hasard.random() < 0.5})
    return rafale


# ------------------------------------------------------------------------------------------------- exécution réelle
_LOCAL = threading.local()


class ContexteExecution:
    """Remis à chaque fonction exécutée. Une fonction préemptible interroge `doit_ceder()` et lève `CreneauCede`."""

    def __init__(self, essaim: EssaimStymphale, execution: Execution):
        self._essaim, self._execution = essaim, execution
        self.tokens_max = execution.groupe.meneur.besoin[TOKENS]
        self.tokens_consommes = None                        # à renseigner ; sinon le besoin annoncé est compté

    def doit_ceder(self) -> bool:
        return self._execution.cede or self._execution.en_retard

    def restant_ms(self) -> float:
        return max(0.0, (self._execution.limite_us - self._essaim.maintenant()) / 1e3)


class Livraison(NamedTuple):
    valeur: object
    meneur: str
    execution: int
    debut_us: int
    fin_us: int


class EssaimStymphale:
    """Exécute des fonctions Python sous l'ordonnanceur, dans des fils, à l'heure réelle."""

    def __init__(self, limites: Limites | None = None):
        self.noyau = OrdonnanceurStymphale(limites)
        self.condition = threading.Condition(threading.Lock())
        self.fils = ThreadPoolExecutor(self.noyau.limites.concurrence_max, "stymphale")
        self.origine, self.lots = time.monotonic_ns(), itertools.count(1)
        self.futurs, self.veilleur, self.reveil_us, self.ferme = {}, None, None, False

    def maintenant(self) -> int:
        return (time.monotonic_ns() - self.origine) // 1_000

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_) -> None:
        self.fermer()

    # -- sous verrou
    def _admettre(self, demande: Demande, fonction) -> tuple:
        if self.ferme:
            raise ErreurStymphale("ordonnanceur fermé")
        admission = self.noyau.soumettre(demande, self.maintenant(), fonction)
        if admission.statut not in (ADMISE, COALESCEE):
            return admission, None
        futur = self.futurs[demande.id] = Future()
        futur.set_running_or_notify_cancel()                # on renonce par `abandonner`, pas par `cancel`
        return admission, futur

    def _tour(self) -> None:
        for ex in self.noyau.planifier(self.maintenant()):
            self.fils.submit(self._executer, ex)
        instants = [ex.limite_us for ex in self.noyau.en_cours.values() if not ex.en_retard]
        reveil = self.noyau.prochain_reveil()
        prochain = min(instants if reveil is None else [*instants, reveil], default=None)
        avance = prochain is not None and (self.reveil_us is None or prochain < self.reveil_us)
        self.reveil_us = prochain
        if prochain is not None and self.veilleur is None:
            self.veilleur = threading.Thread(target=self._veiller, name="stymphale-veilleur", daemon=True)
            self.veilleur.start()
        elif avance:
            self.condition.notify_all()

    def _retirer(self, membres: list) -> list:
        return [futur for futur in (self.futurs.pop(m.id, None) for m in membres) if futur is not None]

    # -- fils
    def _veiller(self) -> None:
        """Réveille l'ordonnanceur quand le temps seul change la donne : budget, vieillissement, bail dépassé."""
        while True:
            with self.condition:
                if self.ferme:
                    return
                t = self.maintenant()
                if self.reveil_us is None or t < self.reveil_us:
                    self.condition.wait(None if self.reveil_us is None else (self.reveil_us - t) / 1e6)
                    continue
                retards = [(ex, self._retirer(membres)) for ex, membres in self.noyau.depasser_baux(t)]
                self._tour()
            for ex, futurs in retards:
                for futur in futurs:
                    futur.set_exception(DelaiDepasse(f"exécution {ex.numero} : bail de "
                                                     f"{self.noyau.limites.duree_max_ms} ms dépassé"))

    def _executer(self, ex: Execution) -> None:
        contexte, valeur, erreur, issue = ContexteExecution(self, ex), None, None, SUCCES
        _LOCAL.essaim = self
        try:
            valeur = ex.groupe.charge(contexte)
        except CreneauCede as exc:
            erreur, issue = exc, "CESSION"
        except SURCHARGES as exc:
            erreur, issue = exc, ECHEC
        except BaseException as exc:  # noqa: BLE001 - le créneau est rendu quoi qu'il arrive, l'erreur est remise
            erreur, issue = exc, ERREUR
        finally:
            _LOCAL.essaim = None
        tokens = contexte.tokens_consommes
        if type(tokens) is not int or not 0 <= tokens <= 10**10:
            tokens = None
        with self.condition:
            t = self.maintenant()
            if issue == "CESSION" and ex.groupe.membres and not ex.en_retard and not self.ferme:
                self.noyau.ceder(ex, t, tokens)
                futurs = []
            else:
                futurs = self._retirer(self.noyau.terminer(ex, t, ERREUR if issue == "CESSION" else issue, tokens))
            if not self.ferme:
                self._tour()
        livraison = Livraison(valeur, ex.groupe.meneur.id, ex.numero, ex.debut_us, t)
        for futur in futurs:
            if erreur is None:
                futur.set_result(livraison)
            else:
                futur.set_exception(erreur)

    # -- appelants
    def soumettre(self, demande, fonction) -> tuple:
        """Rend (admission, futur) sans attendre. `fonction` reçoit un ContexteExecution ; le futur rend une
        Livraison ; il vaut None si la demande est différée ou refusée."""
        demande = Demande.lire(demande)
        with self.condition:
            rendu = self._admettre(demande, fonction)
            self._tour()
        return rendu

    def abandonner(self, ident: str) -> bool:
        with self.condition:
            futur = self.futurs.pop(ident, None)
            trouve = self.noyau.abandonner(ident, self.maintenant())
            self._tour()
        if futur is not None:
            futur.set_exception(DelaiDepasse(f"demande {ident} abandonnée"))
        return trouve

    def executer(self, demande, fonction, delai_ms: float | None = None):
        """Exécute et rend la valeur, en revenant à l'heure dite si la demande est différée. Lève DemandeRefusee,
        DemandeDifferee (le rendez-vous tombe après `delai_ms`), DelaiDepasse, ou l'erreur de `fonction`."""
        if getattr(_LOCAL, "essaim", None) is self:
            raise ErreurStymphale("attente imbriquée : une exécution qui attend l'ordonnanceur garderait son créneau")
        demande = Demande.lire(demande)
        limite = math.inf if delai_ms is None else time.monotonic() + delai_ms / 1e3
        while True:
            admission, futur = self.soumettre(demande, fonction)
            if admission.statut == REFUSEE:
                raise DemandeRefusee(admission)
            if futur is not None:
                break
            if time.monotonic() + admission.delai_us / 1e6 > limite:
                self.abandonner(demande.id)
                raise DemandeDifferee(admission)
            time.sleep(admission.delai_us / 1e6)
        wait([futur], None if limite == math.inf else max(0.0, limite - time.monotonic()))
        if not futur.done():
            self.abandonner(demande.id)
        return futur.result().valeur

    def executer_lot(self, demandes: list, operations: dict, delai_ms: int = DELAI_LOT_MS) -> dict:
        """Soumet un lot d'un seul geste, puis attend. `operations` : nom -> fonction appelée avec les arguments."""
        if getattr(_LOCAL, "essaim", None) is self:
            raise ErreurStymphale("attente imbriquée : une exécution qui attend l'ordonnanceur garderait son créneau")
        for d in demandes:
            if d.operation not in operations:
                raise ErreurStymphale(f"{d.id}.operation : {', '.join(sorted(operations)) or 'aucune'} attendu")
        prefixe, depart = f"lot{next(self.lots)}:", self.maintenant()
        limite = depart + delai_ms * 1_000
        internes = {d.id: replace(d, id=prefixe + d.id) for d in demandes}
        lignes, attendus, retours = {}, {}, [(depart, rang, d.id) for rang, d in enumerate(demandes)]

        def fonction(d: Demande):
            return lambda _contexte: operations[d.operation](**(d.arguments or {}))

        def presenter() -> None:
            with self.condition:
                while retours and retours[0][0] <= self.maintenant():
                    _, rang, ident = heapq.heappop(retours)
                    admission, futur = self._admettre(internes[ident], fonction(internes[ident]))
                    lignes[ident] = {**admission.vers_dict(), "id": ident}
                    if futur is not None:
                        attendus[futur] = ident
                    elif admission.statut == DIFFEREE:
                        heapq.heappush(retours, (self.maintenant() + admission.delai_us, rang, ident))
                self._tour()

        def recueillir(futur: Future) -> None:
            ident = attendus.pop(futur)
            ligne = {"id": ident, "niveau": lignes[ident]["niveau"]}
            if futur.exception() is not None:
                erreur = futur.exception()
                ligne |= {"statut": EXPIREE if isinstance(erreur, DelaiDepasse) else ECHOUEE,
                          "erreur": f"{type(erreur).__name__} : {erreur}"}
            else:
                livraison = futur.result()
                ligne |= {"statut": SERVIE, "attente_ms": _ms(max(livraison.debut_us - depart, 0)),
                          "duree_ms": _ms(livraison.fin_us - livraison.debut_us), "execution": livraison.execution}
                meneur = livraison.meneur.removeprefix(prefixe)
                if meneur != ident and meneur in internes:
                    ligne["resultat_de"] = meneur           # le même objet, rendu une seule fois
                else:
                    ligne["resultat"] = livraison.valeur
            lignes[ident] = ligne

        presenter()
        while (attendus or retours) and self.maintenant() < limite:
            reste = (min([limite, *(r[0] for r in retours[:1])]) - self.maintenant()) / 1e6
            if attendus:
                for futur in wait(attendus, max(reste, 0), FIRST_COMPLETED).done:
                    recueillir(futur)
            elif reste > 0:
                time.sleep(reste)
            if retours and retours[0][0] <= self.maintenant():
                presenter()
        for futur, ident in list(attendus.items()):
            self.abandonner(prefixe + ident)
            recueillir(futur)
        for rendez_vous, _, ident in retours:               # encore différée : l'appelant saura quand revenir
            self.abandonner(prefixe + ident)
            lignes[ident]["revenir_dans_ms"] = _ms(max(rendez_vous - self.maintenant(), 0))
        return {"demandes": [lignes[d.id] for d in demandes], "duree_ms": _ms(self.maintenant() - depart)}

    def etat(self) -> dict:
        with self.condition:
            return self.noyau.etat(self.maintenant())

    def fermer(self) -> None:
        """Refuse toute nouvelle demande, rend une erreur à celles qui attendent, laisse finir celles qui tournent."""
        if getattr(_LOCAL, "essaim", None) is self:
            raise ErreurStymphale("une exécution ne peut pas fermer l'ordonnanceur qui la porte")
        with self.condition:
            if self.ferme:
                return
            self.ferme = True
            en_attente = [ident for ident, groupe in self.noyau.vivantes.items() if groupe.execution is None]
            futurs = [self.futurs.pop(ident) for ident in en_attente if ident in self.futurs]
            for ident in en_attente:
                self.noyau.abandonner(ident, self.maintenant())
            self.condition.notify_all()
        for futur in futurs:
            futur.set_exception(ErreurStymphale("ordonnanceur fermé"))
        self.fils.shutdown(wait=True)


_GARDE_PARTAGE = threading.Lock()
_PARTAGE: dict = {}


def essaim_partage() -> EssaimStymphale:
    """L'ordonnanceur du processus. Ses limites viennent de $USINE_STYMPHALE_LIMITES (JSON), jamais d'un appelant."""
    with _GARDE_PARTAGE:
        if "essaim" not in _PARTAGE:
            _PARTAGE["essaim"] = EssaimStymphale(Limites.lire(os.environ.get(VARIABLE_LIMITES)))
        return _PARTAGE["essaim"]


# ------------------------------------------------------------------------------------------------- façade et banc
OPTIONS = {SIMULATION: ("limites", "delai_cession_ms", "max_details", "rafale"), VERIFICATION: ("limites",),
           EXECUTION: ("delai_ms",), ETAT: ()}


def _lire_rafale(brut) -> list:
    brut = _objet(brut, "rafale", ("nombre", "graine", "etalement_ms", "doublons"))
    doublons = brut.get("doublons", 0.4)
    if type(doublons) not in (int, float) or not 0 <= doublons <= 1:
        raise ErreurStymphale("rafale.doublons : nombre de 0 à 1 attendu")
    return generer_rafale(_entier(brut.get("nombre", 500), "rafale.nombre", 1, MAX_DEMANDES),
                          _entier(brut.get("graine", GRAINE_BANC), "rafale.graine", 0, 1 << 62),
                          _entier(brut.get("etalement_ms", 0), "rafale.etalement_ms", 0, 3_600_000), doublons)


def ordonnancer_essaim_stymphale(mode: str = ETAT, demandes=None, options=None, operations: dict | None = None,
                                 essaim: EssaimStymphale | None = None) -> dict:
    """`etat`, `simulation`, `verification` ou `execution`. Voir l'en-tête du module."""
    debut = time.perf_counter()
    if mode not in MODES:
        raise ErreurStymphale(f"mode : {', '.join(MODES)} attendu")
    options = _objet(_analyser_json(options, "options") or {}, f"options ({mode})", OPTIONS[mode])
    demandes = _analyser_json(demandes, "demandes")
    if mode == ETAT:
        if demandes:
            raise ErreurStymphale("etat : aucune demande attendue")
        essaim = essaim or essaim_partage()
        rendu = {"statut": essaim.noyau.politique["statut"], **essaim.etat(),
                 "limites": essaim.noyau.limites.vers_dict(),
                 "theoremes": {t["nom"]: t["enonce"] for t in essaim.noyau.politique["theoremes"]}}
    elif mode == EXECUTION:
        delai = _entier(options.get("delai_ms", DELAI_LOT_MS), "delai_ms", 1, DELAI_LOT_MAX_MS)
        brutes = demandes if isinstance(demandes, list) else [demandes] if isinstance(demandes, dict) else []
        for brute in brutes:
            for champ in (*CHAMPS_SIMULATION, "preemptible", "attente_max_ms"):
                if isinstance(brute, dict) and champ in brute:
                    raise ErreurStymphale(f"execution : champ '{champ}' réservé à la simulation")
        lot = lire_demandes(brutes, MAX_LOT)
        essaim = essaim or essaim_partage()
        rendu = essaim.executer_lot(lot, operations or {}, delai)
        issues = Counter(ligne["statut"] for ligne in rendu["demandes"])
        rendu = {"statut": "LOT_SERVI" if issues[SERVIE] == len(lot) else "LOT_PARTIEL",
                 "bilan": dict(sorted(issues.items())),
                 "executions": len({ligne["execution"] for ligne in rendu["demandes"] if "execution" in ligne}),
                 **rendu}
    else:
        limites = Limites.lire(options.get("limites"))
        if mode == SIMULATION and options.get("rafale") is not None:
            if demandes:
                raise ErreurStymphale("simulation : demandes ou rafale, pas les deux")
            demandes = _lire_rafale(options["rafale"])
        lues = lire_demandes(demandes)
        if mode == VERIFICATION:
            rendu = verifier_allocation(lues, limites)
        else:
            cession = _entier(options.get("delai_cession_ms", 5), "delai_cession_ms", 0, 3_600_000)
            details = _entier(options.get("max_details", 0), "max_details", 0, 1_000)
            try:
                noyau, suivis, _ = simuler(lues, limites, cession)
                rendu = bilan_simulation(lues, noyau, suivis, details)
            except PolitiqueRefutee as exc:
                rendu = {"statut": exc.preuve["statut"], "limites": limites.vers_dict(),
                         "theoremes": [t for t in exc.preuve["theoremes"] if t["verdict"] != UNSAT]}
    return {"mode": mode, **rendu, "latence_ms": round((time.perf_counter() - debut) * 1e3, 3)}


def banc_stymphale(graine: int = GRAINE_BANC, nombre: int = 500, demandes_reelles: int = 500) -> dict:
    """Rafales simulées (toutes au même instant, puis étalées), et une rafale réelle dans des fils."""
    lignes, conforme = [], True
    for etalement in (0, 2_000):
        demandes = lire_demandes(generer_rafale(nombre, graine, etalement))
        noyau, suivis, mesures = simuler(demandes)
        rendu = bilan_simulation(demandes, noyau, suivis)
        latence = {genre: _quantiles(durees) for genre, durees in mesures.items()}
        conforme &= rendu["statut"] == RAFALE_CERTIFIEE_Z3 and latence["tour_certifie"]["p50"] < BUDGET_MS
        ecarts = [abs(s.estimee_us - (s.debut_us - s.admise_us)) / 1e3 for s in suivis.values()
                  if s.estimee_us and s.debut_us is not None]
        lignes.append({"etalement_ms": etalement, "statut": rendu["statut"], "decision_ms": latence,
                       "erreur_estimation_ms": _quantiles(ecarts), **{
            cle: rendu[cle] for cle in ("bilan", "par_niveau", "duree_simulee_ms", "duree_plancher_ms",
                                        "epargne_par_coalescence", "sans_controle")},
            "pics": rendu["certificat"]["pics"],
            "tours_certifies": rendu["certificat"]["preuve_z3"]["tours_certifies"]})
    appels = Counter()
    garde = threading.Lock()

    def travail(cle: int) -> int:
        with garde:
            appels[cle] += 1
        time.sleep(0.002)
        return cle

    with EssaimStymphale(replace(Limites(), seaux=((10_000, 1e5),) * 4)) as essaim:
        lot = lire_demandes([{"id": f"r{i}", "priorite": NIVEAUX[i % 4], "operation": "travail",
                              "arguments": {"cle": i % 125}, "duree_ms": 2} for i in range(demandes_reelles)])
        rendu = essaim.executer_lot(lot, {"travail": travail})
    servies = sum(ligne["statut"] == SERVIE for ligne in rendu["demandes"])
    conforme &= servies == demandes_reelles
    return {"schema": SCHEMA, "graine": graine, "demandes": nombre, "budget_ms": BUDGET_MS, "rafales": lignes,
            "execution_reelle": {"demandes": demandes_reelles, "servies": servies, "travaux_distincts": len(appels),
                                 "appels": sum(appels.values()), "duree_ms": rendu["duree_ms"]}, "conforme": conforme}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Oiseaux du lac Stymphale (v1.56) : ordonnancement d'un essaim, "
                                                    "plafonds et progression prouvés par Z3.")
    analyseur.add_argument("--banc", action="store_true", help="rejoue les rafales du banc")
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    analyseur.add_argument("--nombre", type=int, default=500)
    analyseur.add_argument("--fichier", help="demandes en JSON à simuler")
    analyseur.add_argument("--mode", choices=(SIMULATION, VERIFICATION), default=SIMULATION)
    analyseur.add_argument("--options", default="", help="options en JSON")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc:
            rendu = banc_stymphale(options.graine, options.nombre)
            reussi = rendu["conforme"]
        else:
            demandes = Path(options.fichier).read_text(encoding="utf-8") if options.fichier else None
            reglages = options.options
            if demandes is None and options.mode == SIMULATION and not reglages:
                reglages = {"rafale": {"nombre": options.nombre, "graine": options.graine}}
            rendu = ordonnancer_essaim_stymphale(options.mode, demandes, reglages)
            reussi = rendu["statut"] in (RAFALE_CERTIFIEE_Z3, ALLOCATION_CERTIFIEE_Z3)
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    except (ErreurStymphale, OSError, UnicodeDecodeError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
