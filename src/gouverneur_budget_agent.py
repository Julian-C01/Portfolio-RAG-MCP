"""Gouverneur budgétaire d'agents (v1.66, étape 77) : réserver avant, régulariser après, basculer sur le GPU local.

Un tableau de coûts dit le lendemain ce qui a été dépensé. Ce gouverneur décide avant : aucun appel ne part sans une
réservation à son coût maximal, et Z3 prouve que ce maximum tient sous le plafond. Passé un seuil, les appels vont au
modèle local (llama-server Vulkan sur la RX 6700 XT, 0,00 €). Dépendances : la bibliothèque standard et `z3-solver`.

Compte (`BudgetSession`)
------------------------
- Trois dimensions, par session et par agent : euros, tokens (entrée, cache, sortie), temps de calcul du GPU local.
- Les montants sont des entiers, en picoeuros : le prix d'un token y est exact, aucune somme ne dérive.
- `reserver_budget` bloque le pire cas ; `valider_depense` le remplace par la dépense réelle ; `annuler_reservation`
  le rend si l'appel n'est pas parti. Le tout sous un verrou : deux agents ne peuvent pas prendre la même place.
- Un appel dont on ignore le coût réel est compté au prix fort.

Routage
-------
1. Engagé (dépensé + réservé) sous 85 % du plafond en euros : le modèle demandé. Dès 75 %, le mode passe à ALERTE.
2. À partir de 85 %, ou si l'appel cloud ne tient plus sous le plafond : Qwen2.5-Coder-7B-Instruct sur 127.0.0.1:8080.
3. Serveur local éteint : l'appel est refusé. Le mode économique ne retourne jamais au cloud.

Preuve (`VerifierPlafondBudgetZ3`)
----------------------------------
- Chaque réservation, avant d'être accordée : Z3 cherche une consommation, dans les bornes déclarées, qui ferait
  passer dépensé + réservé + coût au-dessus d'un plafond. UNSAT, il n'y en a pas, on accorde ; sinon on refuse.
  Python refait le contrôle ; un désaccord ou un doute refusent.
- Le protocole, une fois par processus, pour tout plafond et tout montant : aucune suite de réservations,
  régularisations et annulations ne dépasse le plafond. Retirer une seule règle donne un contre-exemple.

Journal
-------
Une ligne par décision, chaînée SHA-256 et signée HMAC-SHA256, sans texte d'invite ni de réponse. `verifier_journal`
la rejoue sans Z3 et recalcule chaque coût ; avec un `bilan` signé, une fin de journal coupée se voit.

Limites
-------
- La preuve vaut si un appel ne consomme pas plus que ses bornes. L'API tient `max_tokens` ; l'entrée est bornée à un
  token par octet, hypothèse prudente, hors définitions d'outils : fournir alors `entree_max`. Un appel qui dépasse sa
  réservation est compté en entier et signalé ; si le plafond est crevé, plus rien n'est accordé.
- Prix hors taxes, au taux de change donné. Mode rapide, résidence des données et contrats particuliers : passer
  `tarifs`. L'électricité du poste n'est pas comptée dans les 0,00 €.
- Une session vit en mémoire. `BudgetSession.reprendre` la rouvre depuis son journal vérifié.
- Un outil qui appelle un modèle payant sans passer par la session échappe au compte en euros.
- HMAC est symétrique : qui détient la clé peut fabriquer un journal.

Banc : `python -m src.gouverneur_budget_agent --banc`.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import functools
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import threading
import time
import types
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/gouverneur_... »
    sys.path.insert(0, str(RACINE_PROJET))

from src import graphe_agent_reflexif as ga
from src import hesperides_forge_benchmarks as he
from src import taureau_checkpoints_durables as tc

VERSION = "1.66"
SCHEMA = "usine-gnj/gouverneur-budget-agent/1"
VARIABLE_CLE = "USINE_BUDGET_CLE"
VARIABLE_CLE_CHEMIN = "USINE_BUDGET_CLE_CHEMIN"
MODES = ("ouvrir", "reserver", "regulariser", "annuler", "executer", "etat", "prouver", "verifier", "fermer")

DIMENSIONS = ("picoeuros", "jetons", "gpu_ms")
PICO = 10**12  # un euro ; un euro par million de tokens vaut PICO / 10**6
ROUTES = ("cloud", "local", "outil")  # `outil` : aucun modèle appelé, des tokens mais pas d'euros
CLOUD, LOCAL, OUTIL = ROUTES
MODELE_LOCAL = "Qwen2.5-Coder-7B-Instruct"
ETATS = ("NORMAL", "ALERTE", "ECONOMIQUE")
NORMAL, ALERTE, ECONOMIQUE = ETATS
CACHES = ("", "5m", "1h")

INVARIANTS = ("PLAFOND_EUROS", "PLAFOND_JETONS", "PLAFOND_GPU", "BASCULE_SOUVERAINE")
PLAFOND_EUROS, PLAFOND_JETONS, PLAFOND_GPU, BASCULE_SOUVERAINE = INVARIANTS
BUDGET_AUTORISE_Z3, BUDGET_REFUSE_Z3 = "BUDGET_AUTORISE_Z3", "BUDGET_REFUSE_Z3"
MOTIFS = {
    PLAFOND_EUROS: "PLAFOND_EUROS_ATTEINT",
    PLAFOND_JETONS: "PLAFOND_JETONS_ATTEINT",
    PLAFOND_GPU: "PLAFOND_GPU_ATTEINT",
    BASCULE_SOUVERAINE: "CLOUD_INTERDIT_EN_MODE_ECONOMIQUE",
}
GARDES = ("PLAFOND", "BORNE_REELLE", "UNICITE", "BASCULE")
THEOREMES = ("PLAFOND_TENU", "COMPTES_POSITIFS", "DEPENSE_CROISSANTE", "SOUVERAINETE_ACQUISE")

RESERVATION_ACCORDEE, RESERVATION_REFUSEE = "RESERVATION_ACCORDEE", "RESERVATION_REFUSEE"
SEUIL_ECONOMIQUE = "SEUIL_ECONOMIQUE"
SERVEUR_LOCAL_INDISPONIBLE = "SERVEUR_LOCAL_INDISPONIBLE"
JOURNAL_PLEIN, TROP_DE_RESERVATIONS = "JOURNAL_PLEIN", "TROP_DE_RESERVATIONS"
MOTIFS_HORS_PREUVE = (SERVEUR_LOCAL_INDISPONIBLE, JOURNAL_PLEIN, TROP_DE_RESERVATIONS)
APPEL_EXECUTE, APPEL_REFUSE, APPEL_ECHOUE, A_EXECUTER = APPELS = (
    "APPEL_EXECUTE",
    "APPEL_REFUSE",
    "APPEL_ECHOUE",
    "A_EXECUTER_PAR_L_HOTE",
)

LIGNES = ("OUVERTURE", "RESERVATION", "REFUS", "REGULARISATION", "ANNULATION")
OUVERTURE, RESERVATION, REFUS, REGULARISATION, ANNULATION = LIGNES
JOURNAL_VALIDE, JOURNAL_REJETE = "JOURNAL_VALIDE", "JOURNAL_REJETE"
JOURNAL_INCOHERENT, JOURNAL_TRONQUE = "JOURNAL_INCOHERENT", "JOURNAL_TRONQUE"
BILAN_INVALIDE = "BILAN_INVALIDE"

USD_PAR_EURO = "1.0695"  # taux de référence de la BCE du 2026-12-24
PRIX_RECHERCHE_USD = "0.01"  # une recherche web facturée par l'API
TARIFS_USD = {  # USD par million de tokens, relevés le 2026-12-27 sur
    # platform.claude.com/docs/en/about-claude/pricing : entrée, sortie, cache écrit 5 min, cache écrit 1 h, cache lu
    "claude-fable-5-2": ("8", "40", "10", "16", "0.20"),
    "claude-opus-5-6": ("4", "20", "5", "8", "0.20"),
    "claude-opus-5-5": ("4", "20", "5", "8", "0.20"),
    "claude-sonnet-5-6": ("2", "10", "2.50", "4", "0.10"),
    "claude-sonnet-5-5": ("2", "10", "2.50", "4", "0.10"),
    "claude-haiku-5-5": ("0.10", "0.50", "0.125", "0.20", "0.01"),
}
TARIFS_LONGS_USD = {  # au-delà de tant de tokens d'invite, tout l'appel renchérit
    "claude-haiku-5-5": (100_000, ("0.50", "2.50", "0.625", "1", "0.05")),
}
PLAFOND_JETONS_DEFAUT, PLAFOND_GPU_DEFAUT = 1_000_000, 3_600_000
MAX_EUROS, MAX_TARIF_EUROS = 10**6, 1_000  # au-delà, les entiers de 64 bits de Z3 ne suffiraient plus
MAX_JETONS, MAX_GPU_MS, MAX_RECHERCHES = 10**9, 10**10, 10**4
MAX_ENTIER = 2**62
MAX_OUVERTES, MAX_LIGNES, MAX_SESSIONS = 256, 20_000, 32
SORTIE_DEFAUT, ENTREE_DEFAUT = 1_024, 4_096
MARGE_INVITE, MARGE_MESSAGE = 64, 16  # tokens de gabarit, en plus d'un token par octet
MARGE_GPU_MS = 2_000  # au-delà du délai donné au serveur local
BUDGET_MS = 5.0  # réserver puis régulariser, preuve comprise
_RE_NOM = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}")
_RE_MODELE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/@\-]{0,79}")


class ErreurBudget(ga.ErreurGraphe):
    """Usage, clé ou contenu incorrect. Un budget insuffisant rend RESERVATION_REFUSEE, pas une erreur."""


# -------------------------------------------------------------------------------------------------------- utilitaires
def _entier(valeur, quoi: str, minimum: int, maximum: int) -> int:
    if type(valeur) is not int or not minimum <= valeur <= maximum:
        raise ErreurBudget(f"{quoi} : entier de {minimum} à {maximum} attendu")
    return valeur


def _nom(valeur, quoi: str, motif: re.Pattern = _RE_NOM) -> str:
    if type(valeur) is not str or not motif.fullmatch(valeur):
        raise ErreurBudget(f"{quoi} : nom court attendu (lettres, chiffres, « _ », « - » ou « . »)")
    return valeur


def _objet(brut, admis: Iterable, quoi: str) -> dict:
    try:
        return ga._objet(brut, admis, quoi)
    except ga.ErreurGraphe as exc:
        raise ErreurBudget(str(exc)) from None


def _nombre(valeur, quoi: str, minimum, maximum) -> Fraction:
    """Un nombre décimal, lu sans passer par la virgule flottante : 0.1 vaut un dixième."""
    try:
        if type(valeur) not in (int, float, str, Decimal) or len(str(valeur)) > 40:
            raise InvalidOperation
        lu = Decimal(str(valeur))
        if not lu.is_finite() or (lu and abs(lu.adjusted()) > 20):
            raise InvalidOperation
    except InvalidOperation:
        raise ErreurBudget(f"{quoi} : nombre décimal attendu") from None
    if not minimum <= (exact := Fraction(lu)) <= maximum:
        raise ErreurBudget(f"{quoi} : de {minimum} à {maximum} attendu")
    return exact


def euros(picoeuros: int) -> str:
    """Montant exact, en euros : « 0.0123 »."""
    signe, reste = "-" * (picoeuros < 0), abs(picoeuros)
    decimales = f"{reste % PICO:012d}".rstrip("0")
    return f"{signe}{reste // PICO}{'.' + decimales if decimales else ''}"


def _dimensions(triplet: Iterable) -> dict:
    return dict(zip(DIMENSIONS, triplet, strict=True))


def _montants(triplet: tuple) -> dict:
    return {"euros": euros(triplet[0]), "jetons": triplet[1], "gpu_ms": triplet[2]}


def _somme(a: tuple, b: tuple, signe: int = 1) -> tuple:
    return tuple(x + signe * y for x, y in zip(a, b, strict=True))


def lire_messages(messages) -> list:
    """Une invite, ou une liste de messages {role, content} au texte simple."""
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    if (
        not isinstance(messages, (list, tuple))
        or not messages
        or not all(
            isinstance(m, Mapping) and set(m) == {"role", "content"} and all(type(v) is str for v in m.values())
            for m in messages
        )
    ):
        raise ErreurBudget("messages : une invite, ou une liste de {role, content} en texte, attendue")
    return [dict(m) for m in messages]


def borne_entree(messages) -> int:
    """Tokens que l'invite ne dépasse pas : un token couvre au moins un octet, plus le gabarit de conversation."""
    return MARGE_INVITE + sum(
        len(tc._octets(m["role"] + m["content"])) + MARGE_MESSAGE for m in lire_messages(messages)
    )


# ------------------------------------------------------------------------------------------------- tarifs et réglages
@dataclass(frozen=True)
class Tarif:
    """Prix d'un token, en picoeuros, arrondis au-dessus. `long` remplace tout au-delà de `seuil_long` tokens
    d'invite."""

    entree: int
    sortie: int
    cache_5m: int
    cache_1h: int
    cache_lu: int
    seuil_long: int = 0
    long: Tarif | None = None

    def __post_init__(self):
        for champ in ("entree", "sortie", "cache_5m", "cache_1h", "cache_lu"):
            _entier(getattr(self, champ), f"tarif {champ}", 0, MAX_TARIF_EUROS * PICO // 10**6)
        if not self.cache_lu <= self.entree <= self.cache_5m <= self.cache_1h:
            raise ErreurBudget("tarif : cache lu <= entrée <= cache écrit 5 min <= cache écrit 1 h attendu")
        if self.long is not None and (
            _entier(self.seuil_long, "seuil_long", 1, MAX_JETONS)
            and (
                self.long.long
                or any(getattr(self.long, c) < getattr(self, c) for c in ("entree", "sortie", "cache_lu"))
            )
        ):
            raise ErreurBudget("tarif long : un seul palier, jamais moins cher que le premier")

    @classmethod
    def depuis(
        cls, prix: Iterable, euros_par_unite: Fraction, seuil_long: int = 0, long: Tarif | None = None
    ) -> Tarif:
        """Depuis des prix par million de tokens, dans une monnaie qui vaut `euros_par_unite`."""
        maximum = MAX_TARIF_EUROS / euros_par_unite
        return cls(
            *(math.ceil(_nombre(p, "tarif", 0, maximum) * euros_par_unite * PICO / 10**6) for p in prix),
            seuil_long,
            long,
        )

    @classmethod
    def lire(cls, brut: Mapping) -> Tarif:
        valeurs = _objet(brut, [champ.name for champ in fields(cls)], "tarif")
        return cls(**{**valeurs, "long": cls.lire(valeurs["long"]) if valeurs.get("long") else None})

    def pour(self, invite: int) -> Tarif:
        return self.long if self.long is not None and invite > self.seuil_long else self


def grille_tarifaire(usd_par_euro=USD_PAR_EURO) -> dict:
    """Prix publics par modèle, convertis en picoeuros par token."""
    taux = 1 / _nombre(usd_par_euro, "usd_par_euro", Fraction(1, 10), 10)
    longs = {modele: (seuil, Tarif.depuis(prix, taux)) for modele, (seuil, prix) in TARIFS_LONGS_USD.items()}
    return {modele: Tarif.depuis(prix, taux, *longs.get(modele, ())) for modele, prix in TARIFS_USD.items()}


@dataclass(frozen=True)
class ReglagesBudget:
    """Plafonds, seuils (en dix-millièmes) et prix d'une session, figés à l'ouverture. Passer par `creer`."""

    plafonds: tuple
    alerte: int
    economique: int
    grille: Mapping
    recherche: int

    def __post_init__(self):
        plafonds = tuple(self.plafonds)
        if len(plafonds) != len(DIMENSIONS):
            raise ErreurBudget("plafonds : euros, tokens et temps de GPU attendus")
        for valeur, quoi, maximum in zip(
            plafonds, DIMENSIONS, (MAX_EUROS * PICO, MAX_JETONS, MAX_GPU_MS), strict=True
        ):
            _entier(valeur, f"plafond {quoi}", 0, maximum)
        _entier(self.economique, "seuil_economique", 0, 10_000)
        _entier(self.alerte, "seuil_alerte", 0, self.economique)
        _entier(self.recherche, "prix d'une recherche", 0, PICO)
        object.__setattr__(self, "plafonds", plafonds)
        object.__setattr__(self, "grille", types.MappingProxyType(dict(self.grille)))

    @classmethod
    def creer(
        cls,
        plafond_euros,
        plafond_jetons: int = PLAFOND_JETONS_DEFAUT,
        plafond_gpu_ms: int = PLAFOND_GPU_DEFAUT,
        seuil_alerte="0.75",
        seuil_economique="0.85",
        usd_par_euro=USD_PAR_EURO,
        tarifs: Mapping | None = None,
    ) -> ReglagesBudget:
        """`tarifs` ajoute ou remplace des modèles, en euros par million de tokens : {"modele": {"entree", "sortie"}},
        et si besoin `cache_5m`, `cache_1h`, `cache_lu`. Sans eux, le cache est compté au prix fort."""
        grille = grille_tarifaire(usd_par_euro)
        if not isinstance(tarifs or {}, Mapping):
            raise ErreurBudget("tarifs : objet attendu, un modèle par clé")
        for modele, brut in (tarifs or {}).items():
            prix = _objet(brut, ("entree", "sortie", "cache_5m", "cache_1h", "cache_lu"), f"tarif de {modele}")
            if not {"entree", "sortie"} <= set(prix):
                raise ErreurBudget(f"tarif de {modele} : `entree` et `sortie` attendus")
            if _nom(modele, "modele", _RE_MODELE).lower() in ("local", MODELE_LOCAL.lower()):
                raise ErreurBudget("tarifs : le modèle local reste à 0,00 €")
            lus = {nom: _nombre(valeur, f"tarif de {modele}", 0, MAX_TARIF_EUROS) for nom, valeur in prix.items()}
            double = min(2 * lus["entree"], Fraction(MAX_TARIF_EUROS))
            lus = {
                "cache_lu": lus["entree"],
                "cache_5m": min(double, lus.get("cache_1h", double)),
                "cache_1h": max(double, lus.get("cache_5m", double)),
                **lus,
            }
            grille[modele] = Tarif(**{nom: math.ceil(valeur * PICO / 10**6) for nom, valeur in lus.items()})
        taux = _nombre(usd_par_euro, "usd_par_euro", Fraction(1, 10), 10)
        recherche = math.ceil(Fraction(PRIX_RECHERCHE_USD) * PICO / taux)
        return cls(
            (
                math.floor(_nombre(plafond_euros, "plafond_euros", 0, MAX_EUROS) * PICO),
                plafond_jetons,
                plafond_gpu_ms,
            ),
            int(_nombre(seuil_alerte, "seuil_alerte", 0, 1) * 10_000),
            int(_nombre(seuil_economique, "seuil_economique", 0, 1) * 10_000),
            grille,
            recherche,
        )

    def vers_dict(self) -> dict:
        return {
            "plafonds": _dimensions(self.plafonds),
            "alerte": self.alerte,
            "economique": self.economique,
            "grille": {modele: asdict(tarif) for modele, tarif in self.grille.items()},
            "recherche": self.recherche,
        }

    @classmethod
    def lire(cls, brut: Mapping) -> ReglagesBudget:
        return cls(
            tuple(brut["plafonds"][nom] for nom in DIMENSIONS),
            brut["alerte"],
            brut["economique"],
            {modele: Tarif.lire(tarif) for modele, tarif in brut["grille"].items()},
            brut["recherche"],
        )


@dataclass(frozen=True)
class Engagement:
    """Ce qu'un appel promet de ne pas dépasser. `cache` : durée du cache qu'il écrira, la plus chère faisant foi."""

    agent: str
    modele: str
    route: str
    entree_max: int = 0
    sortie_max: int = 0
    recherches_max: int = 0
    cache: str = ""
    gpu_ms_max: int = 0

    def __post_init__(self):
        _nom(self.agent, "agent")
        _nom(self.modele, "modele", _RE_MODELE)
        if self.route not in ROUTES or self.cache not in CACHES:
            raise ErreurBudget(f"route ({', '.join(ROUTES)}) ou cache (5m, 1h ou rien) inconnu")
        for quoi, maximum in (
            ("entree_max", MAX_JETONS),
            ("sortie_max", MAX_JETONS),
            ("gpu_ms_max", MAX_GPU_MS),
            ("recherches_max", MAX_RECHERCHES),
        ):
            _entier(getattr(self, quoi), quoi, 0, maximum)

    @classmethod
    def lire(cls, brut: Mapping) -> Engagement:
        return cls(**_objet(brut, [champ.name for champ in fields(cls)], "engagement"))

    def plein(self) -> Consommation:
        """La consommation maximale : ce qui est compté quand la vraie est inconnue."""
        entree = {f"cache_{self.cache}" if self.cache else "entree": self.entree_max}
        return Consommation(sortie=self.sortie_max, recherches=self.recherches_max, gpu_ms=self.gpu_ms_max, **entree)


@dataclass(frozen=True)
class Consommation:
    """Ce qu'un appel a réellement consommé. `entree` : hors cache."""

    entree: int = 0
    sortie: int = 0
    cache_5m: int = 0
    cache_1h: int = 0
    cache_lu: int = 0
    recherches: int = 0
    gpu_ms: int = 0

    def __post_init__(self):
        for champ in fields(self):
            _entier(getattr(self, champ.name), champ.name, 0, MAX_GPU_MS if champ.name == "gpu_ms" else MAX_JETONS)
        if self.jetons > MAX_JETONS or self.recherches > MAX_RECHERCHES:
            raise ErreurBudget("consommation hors de toute mesure plausible")

    @property
    def invite(self) -> int:
        return self.entree + self.cache_5m + self.cache_1h + self.cache_lu

    @property
    def jetons(self) -> int:
        return self.invite + self.sortie

    @classmethod
    def lire(cls, usage: Mapping, cache: str = "", gpu_ms: int = 0) -> Consommation:
        """Depuis l'objet `usage` d'une réponse (API Claude ou API compatible OpenAI), ou depuis les champs d'ici.
        Un compte absent ou illisible est une erreur, jamais un zéro."""
        if not isinstance(usage, Mapping):
            raise ErreurBudget("usage : objet attendu")

        def compte(source, nom: str, defaut: int | None = None) -> int:
            valeur = source.get(nom) if isinstance(source, Mapping) else None
            return defaut if valeur is None and defaut is not None else _entier(valeur, f"usage.{nom}", 0, MAX_JETONS)

        if "input_tokens" in usage or "output_tokens" in usage:
            ecrit, detail = compte(usage, "cache_creation_input_tokens", 0), usage.get("cache_creation")
            heure = compte(detail, "ephemeral_1h_input_tokens", 0)
            if heure + compte(detail, "ephemeral_5m_input_tokens", 0) != ecrit:  # détail absent : le tarif réservé
                heure = ecrit if cache == "1h" else 0
            return cls(
                compte(usage, "input_tokens"),
                compte(usage, "output_tokens"),
                ecrit - heure,
                heure,
                compte(usage, "cache_read_input_tokens", 0),
                compte(usage.get("server_tool_use"), "web_search_requests", 0),
                gpu_ms,
            )
        if "prompt_tokens" in usage or "completion_tokens" in usage:
            return cls(compte(usage, "prompt_tokens"), compte(usage, "completion_tokens"), gpu_ms=gpu_ms)
        propres = _objet(usage, [champ.name for champ in fields(cls)], "usage")
        if not {"entree", "sortie"} <= set(propres):
            raise ErreurBudget("usage : `input_tokens` et `output_tokens`, ou `entree` et `sortie`, attendus")
        return cls(**{"gpu_ms": gpu_ms, **propres})


# ---------------------------------------------------------------------------------------------------------- preuve Z3
@dataclass(frozen=True)
class DemandeBudget:
    """Les faits d'une réservation. `prix` : d'un token d'entrée, d'un token de sortie, d'une recherche. `maxima` :
    entrée, sortie, recherches, temps de GPU."""

    depense: tuple
    reserve: tuple
    plafonds: tuple
    economique: int
    prix: tuple
    maxima: tuple

    def __post_init__(self):
        for quoi, taille in (("depense", 3), ("reserve", 3), ("plafonds", 3), ("prix", 3), ("maxima", 4)):
            valeurs = tuple(getattr(self, quoi))
            if len(valeurs) != taille:
                raise ErreurBudget(f"{quoi} : {taille} entiers attendus")
            for valeur in valeurs:
                _entier(valeur, quoi, 0, MAX_ENTIER)
            object.__setattr__(self, quoi, valeurs)
        _entier(self.economique, "economique", 0, 10_000)

    @property
    def estimation(self) -> tuple:
        """Le pire cas, par dimension : euros, tokens, temps de GPU."""
        entree, sortie, recherches, gpu = self.maxima
        return (
            sum(p * n for p, n in zip(self.prix, (entree, sortie, recherches), strict=True)),
            entree + sortie,
            gpu,
        )


@dataclass(frozen=True)
class PreuveBudget:
    """`issue` : réponse de Z3 à « une consommation permise peut-elle dépasser ? ». UNSAT : aucune."""

    demande: DemandeBudget
    issue: str
    theoremes: Mapping
    contre_exemple: Mapping | None
    duree_ms: float

    @property
    def violations(self) -> tuple:
        return tuple(nom for nom, etat in self.theoremes.items() if etat != ga.PROUVE)

    @property
    def autorisee(self) -> bool:
        return self.issue == ga.UNSAT and not self.violations

    @property
    def statut(self) -> str:
        return BUDGET_AUTORISE_Z3 if self.autorisee else BUDGET_REFUSE_Z3

    @property
    def motif(self) -> str:
        if self.autorisee:
            return ""
        nets = self.issue == ga.SAT and all(self.theoremes[nom] == ga.REFUTE for nom in self.violations)
        return MOTIFS[self.violations[0]] if nets and self.violations else ga.PREUVE_INDECISE

    def vers_dict(self) -> dict:
        rendu = {"statut": self.statut, "issue_z3": self.issue, "theoremes": dict(self.theoremes)}
        return {**rendu, "contre_exemple": dict(self.contre_exemple)} if self.contre_exemple else rendu


def _formaliser(demande: DemandeBudget) -> tuple:
    """(monde, règles) dans le langage de l'étape 72. La consommation reste libre entre zéro et ses bornes : la preuve
    vaut pour toutes."""
    libres = ("entree", "sortie", "recherches", "gpu_ms")
    cout = ("+", *(("*", prix, nom) for prix, nom in zip(demande.prix, libres, strict=False)))
    ajouts = {"euros": cout, "jetons": ("+", "entree", "sortie"), "gpu": "gpu_ms"}
    monde = [
        ("=", f"{quoi}_{nom}", valeur)
        for quoi in ("depense", "reserve", "plafonds")
        for nom, valeur in zip(ajouts, getattr(demande, quoi), strict=True)
    ]
    for nom, maximum in zip(libres, demande.maxima, strict=True):
        monde += [("<=", 0, nom), ("<=", nom, maximum)]

    def tenu(nom: str) -> tuple:
        return "<=", ("+", f"depense_{nom}", f"reserve_{nom}", ajouts[nom]), f"plafonds_{nom}"

    seuil_franchi = (
        "<=",
        ("*", demande.economique, "plafonds_euros"),
        ("*", 10_000, ("+", "depense_euros", "reserve_euros")),
    )
    return monde, {
        PLAFOND_EUROS: tenu("euros"),
        PLAFOND_JETONS: tenu("jetons"),
        PLAFOND_GPU: tenu("gpu"),
        BASCULE_SOUVERAINE: ("si", seuil_franchi, ("=", cout, 0)),
    }


def _relire(demande: DemandeBudget) -> dict:
    """Second avis, écrit sans Z3 ni les règles ci-dessus ; `verifier_journal` s'en sert aussi."""
    marges = [
        plafond - depense - reserve - pire
        for plafond, depense, reserve, pire in zip(
            demande.plafonds, demande.depense, demande.reserve, demande.estimation, strict=True
        )
    ]
    engage = demande.depense[0] + demande.reserve[0]
    return {
        **{nom: marge >= 0 for nom, marge in zip(INVARIANTS, marges, strict=False)},
        BASCULE_SOUVERAINE: demande.estimation[0] == 0
        or Fraction(engage, 1) < Fraction(demande.plafonds[0] * demande.economique, 10_000),
    }


@functools.lru_cache(maxsize=32)
def _prouver_protocole(sans: frozenset) -> tuple:
    """Par récurrence sur une opération quelconque, montants et plafond libres."""
    try:
        import z3
    except ImportError:
        raise ErreurBudget("z3-solver est absent : aucune dépense ne peut être autorisée") from None
    ctx = z3.Context()
    depense, reserve, plafond, seuil, maximum, reel, apres, reste, operation = z3.Ints(
        "depense reserve plafond seuil maximum reel apres reste operation", ctx
    )
    ouverte = z3.Bool("ouverte", ctx)
    reserver, regulariser, annuler = operation == 0, operation == 1, operation == 2
    et, si = z3.And, z3.Implies
    regles = [
        0 <= depense,
        0 <= reserve,
        depense + reserve <= plafond,
        0 <= seuil,  # l'état de départ est sain
        0 <= maximum,
        0 <= reel,
        0 <= operation,
        operation <= 2,
        si(ouverte, maximum <= reserve),  # une réservation ouverte est comptée dans le réservé
        si(reserver, et(apres == depense, reste == reserve + maximum)),
        si(regulariser, et(apres == depense + reel, reste == reserve - maximum)),
        si(annuler, et(apres == depense, reste == reserve - maximum)),
    ]
    gardes = {
        "PLAFOND": si(reserver, depense + reserve + maximum <= plafond),
        "BORNE_REELLE": si(regulariser, reel <= maximum),
        "UNICITE": si(z3.Not(reserver, ctx), ouverte),
        "BASCULE": si(et(reserver, seuil <= depense + reserve), maximum == 0),
    }
    enonces = {
        "PLAFOND_TENU": apres + reste <= plafond,
        "COMPTES_POSITIFS": et(0 <= apres, 0 <= reste),
        "DEPENSE_CROISSANTE": depense <= apres,
        "SOUVERAINETE_ACQUISE": si(seuil <= depense, apres + reste <= depense + reserve),
    }
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", tc.DELAI_Z3_MS)
    solveur.add(*regles, *(regle for nom, regle in gardes.items() if nom not in sans))
    # Des règles contradictoires prouveraient tout : chaque opération doit rester possible, avec un montant.
    possible = all(solveur.check(operation == rang, maximum > 0, reel > 0) == z3.sat for rang in range(3))
    return tuple(
        (
            nom,
            {-1: ga.PROUVE, 1: ga.REFUTE}.get(solveur.check(z3.Not(enonce)).r, ga.INDECIS)
            if possible
            else ga.INDECIS,
        )
        for nom, enonce in enonces.items()
    )


class VerifierPlafondBudgetZ3:
    """Le garde-fou formel : le protocole une fois pour tous les montants, puis chaque réservation sur ses faits."""

    def prouver_protocole(self, sans: Iterable = ()) -> dict:
        """`sans` retire des règles, pour montrer que chacune est nécessaire."""
        sans = frozenset([sans] if isinstance(sans, str) else sans)
        if inconnues := sans - set(GARDES):
            raise ErreurBudget(f"règle inconnue : {', '.join(sorted(map(str, inconnues)))}")
        theoremes = dict(_prouver_protocole(sans))
        refutes = [nom for nom, issue in theoremes.items() if issue != ga.PROUVE]
        return {
            "statut": ga.PROTOCOLE_REFUTE_Z3 if refutes else ga.PROTOCOLE_CERTIFIE_Z3,
            "theoremes": theoremes,
            "refutes": refutes,
            "regles_retirees": sorted(sans),
        }

    def verifier(self, demande: DemandeBudget) -> PreuveBudget:
        """Demande à Z3 une consommation permise qui dépasse un plafond, ou qui paie le cloud en mode économique."""
        depart = time.perf_counter_ns()
        monde, regles = _formaliser(demande)
        try:
            moteur, termes = he._moteur(), {}
        except he.ErreurHesperides as exc:
            raise ErreurBudget(str(exc)) from None
        libres = ("entree", "sortie", "recherches", "gpu_ms")

        def refuter(formule) -> tuple:
            with moteur.portee([moteur.traduire(("non", formule), termes)]):
                return moteur.chercher({nom: moteur.traduire(nom, termes) for nom in libres})

        with moteur.portee([moteur.traduire(fait, termes) for fait in monde]):
            coherent = moteur.chercher({})[0]  # des faits contradictoires ne prouvent rien
            trouve = refuter(("et", *regles.values()))[0] if coherent else None
            detail = (
                {nom: (False, None) for nom in regles}
                if trouve is False
                else {nom: refuter(formule) for nom, formule in regles.items()}
                if coherent
                else {nom: (None, None) for nom in regles}
            )
        avis = _relire(demande)
        theoremes = {
            nom: ga.INDECIS
            if refute is None
            else ga.DIVERGENCE
            if refute == avis[nom]
            else ga.REFUTE
            if refute
            else ga.PROUVE
            for nom, (refute, _) in detail.items()
        }
        exemple = next(
            (
                {
                    "regle": nom,
                    **valeurs,
                    "cout_euros": euros(
                        sum(prix * valeurs[libre] for prix, libre in zip(demande.prix, libres, strict=False))
                    ),
                }
                for nom, (refute, valeurs) in detail.items()
                if refute
            ),
            None,
        )
        return PreuveBudget(
            demande,
            {False: ga.UNSAT, True: ga.SAT}.get(trouve, ga.INCONNU),
            types.MappingProxyType(theoremes),
            exemple,
            round((time.perf_counter_ns() - depart) / 1e6, 3),
        )


# ------------------------------------------------------------------------------------------------------------- compte
class _Compte:
    """L'état chiffré d'une session : ce que le journal, rejoué, doit redonner à l'unité près."""

    def __init__(self, reglages: ReglagesBudget):
        self.reglages, self.depense, self.reserve = reglages, (0, 0, 0), (0, 0, 0)
        self.ouvertes, self.agents, self.compteurs = {}, {}, collections.Counter()

    def copie(self) -> _Compte:
        neuf = _Compte(self.reglages)
        neuf.depense, neuf.reserve = self.depense, self.reserve
        neuf.ouvertes, neuf.agents, neuf.compteurs = dict(self.ouvertes), dict(self.agents), self.compteurs.copy()
        return neuf

    def _atteint(self, seuil: int) -> bool:
        return 10_000 * (self.depense[0] + self.reserve[0]) >= seuil * self.reglages.plafonds[0]

    @property
    def mode(self) -> str:
        """Sur l'engagé, dépensé et réservé : une réservation en cours pèse déjà."""
        return (
            ECONOMIQUE
            if self._atteint(self.reglages.economique)
            else ALERTE
            if self._atteint(self.reglages.alerte)
            else NORMAL
        )

    @property
    def tenu(self) -> bool:
        return all(d <= p for d, p in zip(self.depense, self.reglages.plafonds, strict=True))

    def demande(self, engagement: Engagement) -> DemandeBudget:
        prix = (0, 0, 0)
        if engagement.route == CLOUD:
            tarif = self.reglages.grille[engagement.modele].pour(engagement.entree_max)
            entree = {"": tarif.entree, "5m": tarif.cache_5m, "1h": tarif.cache_1h}[engagement.cache]
            prix = (entree, tarif.sortie, self.reglages.recherche)
        return DemandeBudget(
            tuple(min(d, MAX_ENTIER) for d in self.depense),
            self.reserve,
            self.reglages.plafonds,
            self.reglages.economique,
            prix,
            (engagement.entree_max, engagement.sortie_max, engagement.recherches_max, engagement.gpu_ms_max),
        )

    def cout(self, engagement: Engagement, reel: Consommation) -> int:
        """Prix exact d'une consommation, en picoeuros."""
        if engagement.route != CLOUD:
            return 0
        tarif = self.reglages.grille[engagement.modele].pour(reel.invite)
        return (
            sum(
                getattr(tarif, nom) * getattr(reel, nom)
                for nom in ("entree", "sortie", "cache_5m", "cache_1h", "cache_lu")
            )
            + self.reglages.recherche * reel.recherches
        )

    def reserver(self, identifiant: str, engagement: Engagement) -> None:
        self.reserve = _somme(self.reserve, self.demande(engagement).estimation)
        self.ouvertes[identifiant] = engagement
        self.compteurs["reservations"] += 1

    def _fermer(self, identifiant: str) -> tuple:
        if identifiant not in self.ouvertes:
            raise ErreurBudget(f"réservation inconnue, déjà régularisée ou annulée : {identifiant}")
        engagement = self.ouvertes.pop(identifiant)
        libere = self.demande(engagement).estimation
        self.reserve = _somme(self.reserve, libere, -1)
        return engagement, libere

    def annuler(self, identifiant: str) -> tuple:
        engagement, libere = self._fermer(identifiant)
        self.compteurs["annulations"] += 1
        return engagement, libere

    def regulariser(self, identifiant: str, reel: Consommation) -> tuple:
        """(engagement, réservé rendu, dépense réelle, dimensions où elle dépasse sa réservation)."""
        engagement, libere = self._fermer(identifiant)
        vrai = (self.cout(engagement, reel), reel.jetons, reel.gpu_ms)
        self.depense = _somme(self.depense, vrai)
        depassements = tuple(nom for nom, v, r in zip(DIMENSIONS, vrai, libere, strict=True) if v > r)
        self.compteurs.update({"regularisations": 1, "depassements": bool(depassements)})
        self.agents[engagement.agent] = self.agents.get(
            engagement.agent, collections.Counter()
        ) + collections.Counter(
            {
                "appels": 1,
                engagement.route: 1,
                "picoeuros": vrai[0],
                "entree": reel.entree,
                "sortie": reel.sortie,
                "cache_ecrit": reel.cache_5m + reel.cache_1h,
                "cache_lu": reel.cache_lu,
                "recherches": reel.recherches,
                "gpu_ms": reel.gpu_ms,
            }
        )
        return engagement, libere, vrai, depassements

    def cumul(self) -> dict:
        return {"depense": _dimensions(self.depense), "reserve": _dimensions(self.reserve), "mode": self.mode}

    def vers_dict(self) -> dict:
        plafonds = self.reglages.plafonds
        restant = _somme(_somme(plafonds, self.depense, -1), self.reserve, -1)
        champs = ("appels", *ROUTES, "entree", "cache_ecrit", "cache_lu", "sortie", "recherches", "gpu_ms")
        return {
            "mode": self.mode,
            "plafonds": _montants(plafonds),
            "depense": _montants(self.depense),
            "reserve": _montants(self.reserve),
            "restant": _montants(restant),
            "taux": {
                nom: round((d + r) / p, 4) if p else None
                for nom, d, r, p in zip(
                    ("euros", "jetons", "gpu_ms"), self.depense, self.reserve, plafonds, strict=True
                )
            },
            "plafonds_tenus": self.tenu,
            "ouvertes": sorted(self.ouvertes),
            "compteurs": {
                nom: self.compteurs[nom]
                for nom in ("reservations", "refus", "regularisations", "annulations", "bascules", "depassements")
            },
            "agents": {
                nom: {**{champ: c[champ] for champ in champs}, "euros": euros(c["picoeuros"])}
                for nom, c in sorted(self.agents.items())
            },
        }


@dataclass(frozen=True)
class Reservation:
    """La réponse du gouverneur. `engagement` : l'appel permis, sur la route retenue. `bascule` : pourquoi le cloud a
    été écarté, vide sinon."""

    identifiant: str
    statut: str
    motif: str
    engagement: Engagement
    demande: str
    bascule: str
    mode: str
    preuve: PreuveBudget

    @property
    def accordee(self) -> bool:
        return self.statut == RESERVATION_ACCORDEE

    @property
    def route(self) -> str:
        return self.engagement.route

    @property
    def modele(self) -> str:
        return self.engagement.modele

    @property
    def cout_max(self) -> int:
        return self.preuve.demande.estimation[0]

    def vers_dict(self) -> dict:
        return {
            "statut": self.statut,
            "motif": self.motif or None,
            "reservation": self.identifiant or None,
            "route": self.route,
            "modele": self.modele,
            "modele_demande": self.demande,
            "bascule": self.bascule or None,
            "mode": self.mode,
            "entree_max": self.engagement.entree_max,
            "sortie_max": self.engagement.sortie_max,
            "cout_max_euros": euros(self.cout_max),
            "gpu_ms_max": self.engagement.gpu_ms_max,
            "preuve": {**self.preuve.vers_dict(), "duree_ms": self.preuve.duree_ms},
        }


def _identifiant(reservation: Reservation | str) -> str:
    if isinstance(reservation, Reservation):
        if not reservation.accordee:
            raise ErreurBudget("réservation refusée : il n'y a rien à régulariser ni à annuler")
        reservation = reservation.identifiant
    return _nom(reservation, "reservation")


@dataclass(frozen=True)
class Regularisation:
    """La dépense réelle, une fois l'appel fini. `estimee` : usage inconnu, compté au prix fort."""

    identifiant: str
    cout: int
    jetons: int
    gpu_ms: int
    rendu: int
    depassements: tuple
    estimee: bool
    mode: str

    def vers_dict(self) -> dict:
        return {
            "reservation": self.identifiant,
            "cout_euros": euros(self.cout),
            "jetons": self.jetons,
            "gpu_ms": self.gpu_ms,
            "rendu_euros": euros(self.rendu),
            "depassements": ["euros" if nom == "picoeuros" else nom for nom in self.depassements],
            "estimee": self.estimee,
            "mode": self.mode,
        }


@dataclass(frozen=True)
class AppelGouverne:
    """Un appel mené de bout en bout. A_EXECUTER_PAR_L_HOTE : réservé sur le cloud, à lancer puis à régulariser."""

    statut: str
    reservation: Reservation
    texte: str = ""
    regularisation: Regularisation | None = None
    motif: str = ""

    def vers_dict(self) -> dict:
        return {
            "statut": self.statut,
            "motif": self.motif or None,
            "texte": self.texte or None,
            "reservation": self.reservation.vers_dict(),
            "regularisation": self.regularisation.vers_dict() if self.regularisation else None,
        }


# ------------------------------------------------------------------------------------------------------ serveur local
class ServeurLocal:
    """llama-server sur la boucle locale (Vulkan, RX 6700 XT). Toute autre adresse est refusée."""

    def __init__(self, url: str | None = None, transport: Callable | None = None, hors_ligne: bool | None = None):
        from outils import generation_contrainte_gbnf as gbnf

        self.transport = transport or gbnf.transport_http_local
        if hors_ligne is None:
            hors_ligne = os.environ.get(gbnf.VARIABLE_HORS_LIGNE, "").strip().lower() in ("1", "true", "oui", "on")
        self.hors_ligne = hors_ligne
        try:
            self.url = gbnf.url_serveur_local(url)
        except ValueError as exc:
            raise ErreurBudget(str(exc)) from None

    def disponible(self) -> bool:
        if self.hors_ligne:
            return False
        try:
            sante = self.transport("GET", f"{self.url}/health", None, ga.DELAI_SANTE_S)
        except (OSError, ValueError):
            return False
        return isinstance(sante, Mapping) and sante.get("status") == "ok"

    def generer(self, messages: list, sortie_max: int, delai_s: float) -> tuple:
        """(texte, usage, temps de calcul). Le temps vient du serveur ; à défaut, de l'horloge."""
        depart = time.perf_counter_ns()
        reponse = self.transport(
            "POST",
            f"{self.url}/v1/chat/completions",
            {"messages": messages, "temperature": 0, "seed": 0, "max_tokens": sortie_max},
            delai_s,
        )
        ecoule = math.ceil((time.perf_counter_ns() - depart) / 1e6)
        calcul = reponse.get("timings")
        mesures = [calcul.get(nom) if isinstance(calcul, Mapping) else None for nom in ("prompt_ms", "predicted_ms")]
        plausible = all(type(m) in (int, float) and 0 <= m <= ecoule for m in mesures) and sum(mesures) <= ecoule
        return (
            reponse["choices"][0]["message"]["content"],
            reponse.get("usage"),
            math.ceil(sum(mesures)) if plausible else ecoule,
        )


# ------------------------------------------------------------------------------------------------------------ journal
def _signer(cle: bytes, corps: str) -> str:
    return hmac.new(ga._cle_valide(cle), tc._octets(f"{SCHEMA}\n{corps}"), hashlib.sha256).hexdigest()


def _sceller(corps: dict, cle: bytes) -> dict:
    texte = tc._canonique(corps)
    return {**corps, "empreinte": tc._sha256(texte), "signature": _signer(cle, texte)}


def _controler_sceau(scelle: Mapping, cle: bytes) -> tuple:
    """(corps, motif du refus ou rien)."""
    corps = {nom: valeur for nom, valeur in scelle.items() if nom not in ("empreinte", "signature")}
    texte, sceaux = tc._canonique(corps), (scelle["empreinte"], scelle["signature"])
    if corps["schema"] != SCHEMA or not all(type(s) is str and ga._RE_HACHAGE.fullmatch(s) for s in sceaux):
        return corps, ga.FORMAT_INVALIDE
    if not hmac.compare_digest(sceaux[0], tc._sha256(texte)):
        return corps, ga.EMPREINTE_DIFFERENTE
    return corps, "" if hmac.compare_digest(sceaux[1], _signer(cle, texte)) else ga.SCEAU_INVALIDE


def _rejouer_ligne(corps: Mapping, compte: _Compte) -> bool:
    """Applique une ligne au compte, et dit si ce qu'elle annonce est vrai."""
    genre, preuve = corps["type"], corps.get("preuve")
    if genre in (RESERVATION, REFUS):
        engagement = Engagement.lire(corps["engagement"])
        avis = _relire(compte.demande(engagement))
        prouvee = preuve["issue_z3"] == ga.UNSAT and preuve["theoremes"] == dict.fromkeys(INVARIANTS, ga.PROUVE)
        compte.compteurs["bascules"] += bool(corps["bascule"]) and genre == RESERVATION
        if genre == REFUS:
            compte.compteurs["refus"] += 1
            hors_preuve = corps["motif"] in MOTIFS_HORS_PREUVE
            return hors_preuve or (not prouvee and (not all(avis.values()) or corps["motif"] == ga.PREUVE_INDECISE))
        if corps["reservation"] in compte.ouvertes or corps["reservation"] != f"r{corps['rang']}":
            return False
        compte.reserver(corps["reservation"], engagement)
        return prouvee and all(avis.values())
    if genre == ANNULATION:
        return _dimensions(compte.annuler(corps["reservation"])[1]) == corps["rendu"]
    if genre != REGULARISATION:
        return False
    reel = Consommation(**corps["consommation"])
    engagement, rendu, vrai, depassements = compte.regulariser(corps["reservation"], reel)
    return (_dimensions(rendu), _dimensions(vrai), list(depassements)) == (
        corps["rendu"],
        corps["reel"],
        corps["depassements"],
    ) and (not corps["estimee"] or reel == engagement.plein())


def _rejouer(journal, cle: bytes) -> tuple:
    """(lignes, compte, nom de la session, rang de la ligne fautive, motif)."""
    lignes, compte, precedent, session, rang = [], None, "0" * 64, "", 0
    try:
        if isinstance(journal, (str, bytes)):
            texte = journal.decode("utf-8") if isinstance(journal, bytes) else journal
            journal = [ligne for ligne in texte.split("\n") if ligne.strip()]
        for rang, brut in enumerate(journal, 1):
            ligne = dict(brut) if isinstance(brut, Mapping) else he.lire_json(brut)
            corps, motif = _controler_sceau(ligne, cle)
            if motif:
                return lignes, compte, session, rang, motif
            if (corps["rang"], corps["precedent"]) != (rang, precedent) or (rang > 1) != (corps["type"] != OUVERTURE):
                return lignes, compte, session, rang, ga.CHAINE_ROMPUE
            if rang == 1:
                compte, session = _Compte(ReglagesBudget.lire(corps["reglages"])), corps["session"]
                juste = True
            else:
                juste = _rejouer_ligne(corps, compte)
            if not juste or corps["cumul"] != compte.cumul() or corps["session"] != session:
                return lignes, compte, session, rang, JOURNAL_INCOHERENT
            precedent = ligne["empreinte"]
            lignes.append(ligne)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return lignes, compte, session, rang, ga.FORMAT_INVALIDE
    return lignes, compte, session, rang, "" if lignes else ga.FORMAT_INVALIDE


def verifier_journal(journal, cle: bytes, bilan: Mapping | None = None) -> dict:
    """Rejoue un journal (liste de lignes, ou texte JSON Lines) sans Z3 ni réseau : chaîne, signatures, coûts
    recalculés, plafonds tenus à chaque ligne. Avec `bilan`, contrôle que la fin n'a pas été coupée."""
    cle = ga._cle_valide(cle)
    lignes, compte, session, rang, motif = _rejouer(journal, cle)
    if not motif and bilan is not None:
        try:
            corps, faute = _controler_sceau(bilan, cle)
            if faute or corps["type"] != "BILAN" or corps["session"] != session:
                motif = BILAN_INVALIDE
            elif len(lignes) < corps["lignes"]:
                motif = JOURNAL_TRONQUE
            elif lignes[_entier(corps["lignes"], "lignes", 1, len(lignes)) - 1]["empreinte"] != corps["tete"]:
                motif = BILAN_INVALIDE
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            motif = BILAN_INVALIDE
    rendu = {"valide": not motif, "verdict": JOURNAL_REJETE if motif else JOURNAL_VALIDE, "motif": motif or None}
    if motif:
        return {**rendu, "ligne": rang}
    return {
        **rendu,
        "session": session,
        "lignes": len(lignes),
        "tete": lignes[-1]["empreinte"],
        "bilan_controle": bilan is not None,
        "etat": compte.vers_dict(),
    }


# ------------------------------------------------------------------------------------------------------------ session
class BudgetSession:
    """Le budget d'une session, partagé par ses agents et ses fils. `cle` signe le journal."""

    def __init__(
        self, cle: bytes, reglages: ReglagesBudget, nom: str = "session", *, local: ServeurLocal | None = None
    ):
        if not isinstance(reglages, ReglagesBudget):
            raise ErreurBudget("reglages : ReglagesBudget.creer(plafond_euros=...) attendu")
        self._cle, self.reglages, self.nom = ga._cle_valide(cle), reglages, _nom(nom, "session")
        self.local, self.verificateur = local or ServeurLocal(), VerifierPlafondBudgetZ3()
        if self.verificateur.prouver_protocole()["statut"] != ga.PROTOCOLE_CERTIFIE_Z3:
            raise ErreurBudget("protocole non prouvé : aucune dépense ne peut être autorisée")
        self._verrou, self._compte, self._lignes = threading.RLock(), _Compte(reglages), []
        self._inscrire(
            self._compte,
            OUVERTURE,
            reglages=reglages.vers_dict(),
            version=VERSION,
            solveur=f"z3 {he._moteur().version}",
        )

    @classmethod
    def reprendre(
        cls, journal, cle: bytes, bilan: Mapping | None = None, *, local: ServeurLocal | None = None
    ) -> BudgetSession:
        """Rouvre une session depuis son journal. Les réservations restées ouvertes comptent toujours."""
        if not (controle := verifier_journal(journal, cle, bilan))["valide"]:
            raise ErreurBudget(f"journal refusé : {controle['motif']}, ligne {controle['ligne']}")
        lignes, compte, nom, _, _ = _rejouer(journal, cle)
        session = cls(cle, compte.reglages, nom, local=local)
        session._compte, session._lignes = compte, lignes
        return session

    def _inscrire(self, compte: _Compte, genre: str, **champs) -> dict:
        """Ajoute la ligne et adopte le compte : l'un ne va jamais sans l'autre."""
        ligne = _sceller(
            {
                "schema": SCHEMA,
                "type": genre,
                "session": self.nom,
                "rang": len(self._lignes) + 1,
                "horodatage": datetime.now(UTC).isoformat(timespec="milliseconds"),
                **champs,
                "cumul": compte.cumul(),
                "precedent": self._lignes[-1]["empreinte"] if self._lignes else "0" * 64,
            },
            self._cle,
        )
        self._compte = compte
        self._lignes.append(ligne)
        return ligne

    # --- décision
    def _voulu(
        self,
        agent: str,
        modele: str,
        entree_max: int,
        sortie_max: int,
        recherches_max: int,
        cache: str,
        gpu_ms_max: int,
    ) -> Engagement:
        if _nom(modele, "modele", _RE_MODELE).lower() in ("local", MODELE_LOCAL.lower()):
            return Engagement(agent, MODELE_LOCAL, LOCAL, entree_max, sortie_max, gpu_ms_max=gpu_ms_max)
        if modele not in self.reglages.grille:
            raise ErreurBudget(
                f"modèle sans tarif : {modele} (connus : {', '.join(self.reglages.grille)}, "
                "local ; en ajouter avec `tarifs`)"
            )
        return Engagement(agent, modele, CLOUD, entree_max, sortie_max, recherches_max, cache)

    def _decider(self, voulu: Engagement, gpu_ms_max: int, disponible: bool | None) -> tuple | None:
        """(engagement, preuve, bascule, motif du refus), ou rien s'il faut d'abord savoir si le serveur répond."""
        bascule = ""
        if voulu.route == CLOUD:
            if self._compte.mode == ECONOMIQUE:
                bascule = SEUIL_ECONOMIQUE
            else:
                preuve = self.verificateur.verifier(self._compte.demande(voulu))
                if preuve.motif != MOTIFS[PLAFOND_EUROS]:
                    return voulu, preuve, "", preuve.motif
                bascule = preuve.motif
            voulu = Engagement(
                voulu.agent, MODELE_LOCAL, LOCAL, voulu.entree_max, voulu.sortie_max, gpu_ms_max=gpu_ms_max
            )
        if voulu.route == LOCAL and disponible is None:
            return None
        preuve = self.verificateur.verifier(self._compte.demande(voulu))
        eteint = voulu.route == LOCAL and not disponible
        return voulu, preuve, bascule, preuve.motif or (SERVEUR_LOCAL_INDISPONIBLE if eteint else "")

    def _reserver(
        self, voulu: Engagement, gpu_ms_max: int = 0, disponible: bool | None = None, inscrire: bool = True
    ) -> Reservation:
        while True:
            with self._verrou:
                if (decision := self._decider(voulu, gpu_ms_max, disponible)) is not None:
                    engagement, preuve, bascule, motif = decision
                    if not motif and len(self._compte.ouvertes) >= MAX_OUVERTES:
                        motif = TROP_DE_RESERVATIONS
                    if not motif and len(self._lignes) >= MAX_LIGNES:
                        motif = JOURNAL_PLEIN
                    compte, identifiant = self._compte.copie(), f"r{len(self._lignes) + 1}"
                    champs = {
                        "engagement": asdict(engagement),
                        "demande": voulu.modele,
                        "bascule": bascule,
                        "preuve": preuve.vers_dict(),
                    }
                    if motif:
                        compte.compteurs["refus"] += 1
                        if inscrire and len(self._lignes) < MAX_LIGNES:
                            self._inscrire(compte, REFUS, motif=motif, **champs)
                    else:
                        compte.reserver(identifiant, engagement)
                        compte.compteurs["bascules"] += bool(bascule)
                        if inscrire:
                            self._inscrire(compte, RESERVATION, reservation=identifiant, **champs)
                    return Reservation(
                        "" if motif or not inscrire else identifiant,
                        RESERVATION_REFUSEE if motif else RESERVATION_ACCORDEE,
                        motif,
                        engagement,
                        voulu.modele,
                        bascule,
                        compte.mode,
                        preuve,
                    )
            disponible = self.local.disponible()  # hors du verrou : un serveur muet ne fige pas les autres agents

    def reserver_budget(
        self,
        agent: str,
        modele: str,
        entree_max: int,
        sortie_max: int,
        *,
        cache: str = "",
        recherches_max: int = 0,
        gpu_ms_max: int | None = None,
    ) -> Reservation:
        """À appeler avant chaque appel de modèle. Bloque son coût maximal, si Z3 prouve qu'il tient. Suivre la
        `route` et le `modele` rendus : ce sont eux qui sont payés."""
        gpu = int(ga.DELAI_GENERATION_S * 1_000) + MARGE_GPU_MS if gpu_ms_max is None else gpu_ms_max
        _entier(gpu, "gpu_ms_max", 0, MAX_GPU_MS)
        return self._reserver(self._voulu(agent, modele, entree_max, sortie_max, recherches_max, cache, gpu), gpu)

    def simuler(
        self, agent: str, modele: str, entree_max: int, sortie_max: int, *, cache: str = "", recherches_max: int = 0
    ) -> Reservation:
        """La réponse qu'aurait `reserver_budget`, sans rien bloquer ni inscrire."""
        gpu = int(ga.DELAI_GENERATION_S * 1_000) + MARGE_GPU_MS
        return self._reserver(
            self._voulu(agent, modele, entree_max, sortie_max, recherches_max, cache, gpu), gpu, inscrire=False
        )

    def valider_depense(
        self, reservation: Reservation | str, usage: Consommation | Mapping | None = None, *, gpu_ms: int = 0
    ) -> Regularisation:
        """À appeler après : remplace la réservation par la dépense réelle. Sans `usage`, elle est comptée en entier.
        Un `usage` illisible lève une erreur et laisse la réservation ouverte."""
        identifiant = _identifiant(reservation)
        with self._verrou:
            if (engagement := self._compte.ouvertes.get(identifiant)) is None:
                raise ErreurBudget(f"réservation inconnue, déjà régularisée ou annulée : {identifiant}")
            reel = (
                engagement.plein()
                if usage is None
                else usage
                if isinstance(usage, Consommation)
                else Consommation.lire(usage, engagement.cache, gpu_ms)
            )
            compte = self._compte.copie()
            _, rendu, vrai, depassements = compte.regulariser(identifiant, reel)
            self._inscrire(
                compte,
                REGULARISATION,
                reservation=identifiant,
                consommation=asdict(reel),
                estimee=usage is None,
                reel=_dimensions(vrai),
                rendu=_dimensions(rendu),
                depassements=list(depassements),
            )
            return Regularisation(identifiant, *vrai, rendu[0], depassements, usage is None, compte.mode)

    def annuler_reservation(self, reservation: Reservation | str) -> dict:
        """Rend la réservation en entier. À n'appeler que si l'appel n'est pas parti."""
        identifiant = _identifiant(reservation)
        with self._verrou:
            compte = self._compte.copie()
            _, rendu = compte.annuler(identifiant)
            self._inscrire(compte, ANNULATION, reservation=identifiant, rendu=_dimensions(rendu))
            return {"reservation": identifiant, "rendu": _montants(rendu), "mode": compte.mode}

    # --- appel mené de bout en bout
    def executer(
        self,
        agent: str,
        modele: str,
        messages,
        sortie_max: int = SORTIE_DEFAUT,
        *,
        cloud: Callable | None = None,
        cache: str = "",
        recherches_max: int = 0,
        entree_max: int | None = None,
        delai_s: float = ga.DELAI_GENERATION_S,
    ) -> AppelGouverne:
        """Réserve, route, appelle, régularise. `cloud(modele, messages, sortie_max)` rend {"texte", "usage"} ; sans
        lui, un appel qui reste sur le cloud est rendu réservé, à lancer par l'hôte."""
        messages = lire_messages(messages)
        delai_s = float(_nombre(delai_s, "delai_s", Fraction(1, 1000), 3_600))
        reservation = self.reserver_budget(
            agent,
            modele,
            borne_entree(messages) if entree_max is None else entree_max,
            sortie_max,
            cache=cache,
            recherches_max=recherches_max,
            gpu_ms_max=math.ceil(delai_s * 1_000) + MARGE_GPU_MS,
        )
        if not reservation.accordee:
            return AppelGouverne(APPEL_REFUSE, reservation, motif=reservation.motif)
        if reservation.route == CLOUD and cloud is None:
            return AppelGouverne(A_EXECUTER, reservation)
        gpu = 0
        try:
            if reservation.route == CLOUD:
                reponse = cloud(reservation.modele, messages, sortie_max)
                texte, usage = reponse["texte"], reponse.get("usage")
            else:
                texte, usage, gpu = self.local.generer(messages, sortie_max, delai_s)
            if type(texte) is not str:
                raise ErreurBudget("réponse sans texte")
        except Exception as exc:  # noqa: BLE001 - l'appel a pu être facturé avant d'échouer : compté au prix fort
            refusee = isinstance(getattr(exc, "reason", exc), ConnectionRefusedError)
            if refusee:  # rien n'est parti
                self.annuler_reservation(reservation)
            return AppelGouverne(
                APPEL_ECHOUE,
                reservation,
                motif=ga._texte_sur(f"{type(exc).__name__} : {exc}"),
                regularisation=None if refusee else self.valider_depense(reservation),
            )
        try:
            reel = Consommation.lire(usage, cache if reservation.route == CLOUD else "", gpu)
        except ErreurBudget:
            reel = None
        return AppelGouverne(APPEL_EXECUTE, reservation, texte, self.valider_depense(reservation, reel))

    def agent(self, nom: str = "graphe") -> AgentGouverne:
        return AgentGouverne(self, nom)

    # --- lecture
    @property
    def mode(self) -> str:
        with self._verrou:
            return self._compte.mode

    def etat(self) -> dict:
        """Le compte en temps réel : plafonds, dépensé, réservé, restant, mode, détail par agent."""
        with self._verrou:
            compte, lignes = self._compte, self._lignes
            return {"session": self.nom, **compte.vers_dict(), "lignes": len(lignes), "tete": lignes[-1]["empreinte"]}

    def journal(self) -> list:
        with self._verrou:
            return json.loads(tc._canonique(self._lignes))

    def bilan(self) -> dict:
        """L'état signé, avec le nombre de lignes et la tête du journal."""
        with self._verrou:
            etat = self.etat()
            return _sceller(
                {
                    "schema": SCHEMA,
                    "type": "BILAN",
                    "version": VERSION,
                    "session": self.nom,
                    "lignes": etat.pop("lignes"),
                    "tete": etat.pop("tete"),
                    "etat": etat,
                    "emis_le": datetime.now(UTC).isoformat(timespec="seconds"),
                },
                self._cle,
            )


# ------------------------------------------------------------------------------------------- connecteur de l'étape 74
class AgentGouverne:
    """Le budget vu par un agent : ce que `GrapheAgentReflexif(..., budget=...)` consulte avant chaque action et
    chaque appel de son modèle local."""

    def __init__(self, session: BudgetSession, nom: str):
        self.session, self.nom = session, _nom(nom, "agent")

    def ancre(self) -> dict:
        """Où en est le journal : inscrit dans la trace du graphe, il relie l'exécution à ses dépenses."""
        etat = self.session.etat()
        return {
            "session": etat["session"],
            "agent": self.nom,
            "mode": etat["mode"],
            "depense": etat["depense"],
            "lignes": etat["lignes"],
            "tete": etat["tete"],
        }

    def _exiger(self, reservation: Reservation) -> Reservation:
        if not reservation.accordee:
            raise ga.BudgetRefuse(f"budget de la session {self.session.nom} : {reservation.motif}")
        return reservation

    def jouer(self, outil: ga.OutilAgent, arguments: Mapping):
        """Joue un outil sous réservation de son `cout_max`. Un outil bâti par `outil` réserve lui-même."""
        if getattr(outil.fonction, "budget", None) is self.session:
            return outil.fonction(**arguments)
        reservation = self._exiger(
            self.session._reserver(Engagement(self.nom, outil.nom, OUTIL, sortie_max=outil.cout_max))
        )
        annonce = None
        try:
            brut = outil.fonction(**arguments)
            annonce = brut.jetons if isinstance(brut, ga.ResultatOutil) else None
            return brut
        except ga.EchecOutil as exc:
            annonce = exc.jetons
            raise
        finally:
            juste = type(annonce) is int and 0 <= annonce <= MAX_JETONS
            self.session.valider_depense(reservation, Consommation(sortie=annonce) if juste else None)

    def consulter(self, borne: int, appel: Callable) -> ga.Proposition:
        """Appel du modèle local par le graphe : tokens et temps de GPU réservés, puis comptés. Le conseiller ne rend
        qu'un total : il est inscrit en entrée."""
        reservation = self._exiger(
            self.session._reserver(
                Engagement(
                    self.nom, MODELE_LOCAL, LOCAL, borne, gpu_ms_max=int(ga.DELAI_GENERATION_S * 1_000) + MARGE_GPU_MS
                ),
                disponible=True,
            )
        )
        depart, reel = time.perf_counter_ns(), None
        try:
            proposition = appel()
            ecoule = math.ceil((time.perf_counter_ns() - depart) / 1e6)
            reel = Consommation(proposition.jetons, gpu_ms=ecoule if proposition.jetons else 0)
            return proposition
        finally:
            self.session.valider_depense(reservation, reel)

    def outil(
        self,
        nom: str,
        modele: str,
        *,
        cloud: Callable | None = None,
        entree_max: int = ENTREE_DEFAUT,
        sortie_max: int = SORTIE_DEFAUT,
        **reglages,
    ) -> ga.OutilAgent:
        """Un outil de l'étape 74 qui pose une question à un modèle : argument `invite`, rend {texte, modele, route}.
        La bascule sur le GPU local se fait sans que l'agent ait à la demander."""

        def demander(invite: str):
            if (taille := borne_entree(invite)) > entree_max:
                raise ga.EchecOutil(f"invite trop longue : {taille} tokens au plus, {entree_max} permis")
            appel = self.session.executer(self.nom, modele, invite, sortie_max, cloud=cloud)
            if appel.statut == A_EXECUTER:
                self.session.annuler_reservation(appel.reservation)
                raise ga.EchecOutil("aucun fournisseur cloud n'est branché sur cet outil")
            self._exiger(appel.reservation)
            jetons = appel.regularisation.jetons if appel.regularisation else 0
            if appel.statut != APPEL_EXECUTE:
                raise ga.EchecOutil(appel.motif, jetons)
            return ga.ResultatOutil(
                {"texte": appel.texte, "modele": appel.reservation.modele, "route": appel.reservation.route}, jetons
            )

        demander.budget = self.session
        return ga.OutilAgent(nom, demander, **{"champs": ("texte",), "cout_max": entree_max + sortie_max, **reglages})


# ------------------------------------------------------------------------------------------------ démonstration, banc
class _LocalSimule(ServeurLocal):
    """Un serveur local de démonstration : aucune connexion, des mesures fixes."""

    def __init__(self):
        super().__init__(hors_ligne=False, transport=self._repondre)

    @staticmethod
    def _repondre(methode: str, url: str, corps: dict | None, delai: float) -> dict:
        if methode == "GET":
            return {"status": "ok"}
        return {
            "choices": [{"message": {"content": "réponse locale simulée"}}],
            "usage": {"prompt_tokens": 3_000, "completion_tokens": 600},
        }


def _demonstration(appels: int = 30) -> dict:
    """Session simulée : appels identiques à Opus, plafond de 0,50 €. Aucun appel réseau."""
    session = BudgetSession(
        secrets.token_bytes(ga.TAILLE_CLE), ReglagesBudget.creer("0.50"), "demonstration", local=_LocalSimule()
    )
    usage, lignes = {"input_tokens": 3_000, "output_tokens": 900}, []
    for rang in range(1, appels + 1):
        appel = session.executer(
            "redacteur",
            "claude-opus-5-6",
            "Question simulée.",
            1_000,
            entree_max=4_000,
            cloud=lambda modele, messages, sortie_max: {"texte": "simulé", "usage": usage},
        )
        lignes.append(
            {
                "appel": rang,
                "route": appel.reservation.route,
                "bascule": appel.reservation.bascule or None,
                "mode": session.mode,
                "depense_euros": session.etat()["depense"]["euros"],
            }
        )
    sans = session.reglages.grille["claude-opus-5-6"]
    controle = verifier_journal(session.journal(), session._cle, session.bilan())
    return {
        "appels": lignes,
        "etat": session.etat(),
        "journal": controle["verdict"],
        "sans_gouverneur_euros": euros(appels * (3_000 * sans.entree + 900 * sans.sortie)),
    }


def executer_banc_budget(iterations: int = 200) -> dict:
    """Latences sur ce poste, serveur local simulé : la décision seule, sans l'appel du modèle."""
    session = BudgetSession(
        secrets.token_bytes(ga.TAILLE_CLE), ReglagesBudget.creer(MAX_EUROS, MAX_JETONS), "banc", local=_LocalSimule()
    )
    souveraine = BudgetSession(
        secrets.token_bytes(ga.TAILLE_CLE),
        ReglagesBudget.creer(0, MAX_JETONS, MAX_GPU_MS),
        "banc-local",
        local=_LocalSimule(),
    )
    durees = collections.defaultdict(list)

    def chronometrer(nom: str, action: Callable):
        depart = time.perf_counter_ns()
        rendu = action()
        durees[nom].append((time.perf_counter_ns() - depart) / 1e6)
        return rendu

    for _ in range(_entier(iterations, "iterations", 1, 5_000) + 5):
        reservation = chronometrer("reserver", lambda: session.reserver_budget("a", "claude-opus-5-6", 4_000, 1_000))
        durees["preuve"].append(reservation.preuve.duree_ms)
        chronometrer("regulariser", functools.partial(session.valider_depense, reservation, Consommation(3_000, 900)))
        locale = chronometrer(
            "reserver_avec_bascule", lambda: souveraine.reserver_budget("a", "claude-opus-5-6", 400, 100)
        )
        souveraine.valider_depense(locale, Consommation(300, 90, gpu_ms=40))
    chaudes = {nom: ga._quantiles(valeurs[5:]) for nom, valeurs in durees.items()}  # hors chargement de Z3
    journal, depart = session.journal(), time.perf_counter_ns()
    controle = verifier_journal(journal, session._cle)
    return {
        **chaudes,
        "verifier_journal": {"lignes": len(journal), "ms": round((time.perf_counter_ns() - depart) / 1e6, 1)},
        "budget_ms": BUDGET_MS,
        "conforme": controle["valide"]
        and locale.route == LOCAL
        and chaudes["reserver"]["p95_ms"] + chaudes["regulariser"]["p95_ms"] <= BUDGET_MS,
    }


# ------------------------------------------------------------------------------------------------------------- façade
charger_cle = functools.partial(
    ga.charger_cle, variable=VARIABLE_CLE, variable_chemin=VARIABLE_CLE_CHEMIN, fichier="budget.cle"
)
_SESSIONS: dict = {}
_VERROU_SESSIONS = threading.Lock()


def session_usine(nom: str) -> BudgetSession:
    """La session de ce nom, gardée par le serveur tant qu'il tourne."""
    with _VERROU_SESSIONS:
        if _nom(nom, "session") not in _SESSIONS:
            raise ErreurBudget(f"session inconnue : {nom}. L'ouvrir avec le mode `ouvrir` et un `plafond_euros`")
        return _SESSIONS[nom]


def ouvrir_session(nom: str, reglages: ReglagesBudget) -> BudgetSession:
    """Ouvre une session. Un nom pris est refusé : rouvrir remettrait le compteur à zéro."""
    with _VERROU_SESSIONS:
        if _nom(nom, "session") in _SESSIONS:
            raise ErreurBudget(f"session déjà ouverte : {nom}. Son plafond ne change pas ; la fermer d'abord")
        if len(_SESSIONS) >= MAX_SESSIONS:
            raise ErreurBudget(f"{MAX_SESSIONS} sessions au plus : en fermer une avec le mode `fermer`")
        _SESSIONS[nom] = BudgetSession(charger_cle(creer=True), reglages, nom)
        return _SESSIONS[nom]


_APPEL = ("agent", "modele", "entree_max", "sortie_max", "cache", "recherches_max")
_CHAMPS = {
    "ouvrir": (
        "plafond_euros",
        "plafond_jetons",
        "plafond_gpu_ms",
        "seuil_alerte",
        "seuil_economique",
        "usd_par_euro",
        "tarifs",
    ),
    "reserver": (*_APPEL, "gpu_ms_max"),
    "regulariser": ("reservation", "usage", "gpu_ms"),
    "annuler": ("reservation",),
    "executer": ("agent", "modele", "invite", "sortie_max"),
    "etat": ("journal",),
    "prouver": _APPEL,
    "verifier": ("journal", "bilan"),
    "fermer": (),
}


def gouverner_budget_agent(mode: str = "etat", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace."""
    if mode not in MODES:
        raise ErreurBudget(f"mode inconnu : {', '.join(MODES)} attendu")
    contenu = json.loads(ga._charge(contenu_json if contenu_json else {}, "contenu_json"))
    options = _objet(contenu, ("session", *_CHAMPS[mode]), "contenu_json")
    nom = options.pop("session", None)
    if mode == "prouver" and nom is None and not options:
        return tc._canonique(VerifierPlafondBudgetZ3().prouver_protocole())
    if mode == "verifier" and "journal" in options:
        if not isinstance(options["journal"], list) or not isinstance(options.get("bilan", {}), dict):
            raise ErreurBudget("journal : liste de lignes, et bilan : objet, attendus")
        return tc._canonique(verifier_journal(options["journal"], charger_cle(), options.get("bilan")))
    if mode == "ouvrir":
        if "plafond_euros" not in options:
            raise ErreurBudget("contenu_json : `plafond_euros` attendu")
        session = ouvrir_session(nom, ReglagesBudget.creer(**options))
        return tc._canonique({**session.etat(), "modeles": [*session.reglages.grille, MODELE_LOCAL]})
    session = session_usine(nom)
    exiges = {
        "reserver": ("modele", "entree_max", "sortie_max"),
        "prouver": ("modele", "entree_max", "sortie_max"),
        "regulariser": ("reservation",),
        "annuler": ("reservation",),
        "executer": ("modele", "invite"),
    }
    if manquants := [champ for champ in exiges.get(mode, ()) if champ not in options]:
        raise ErreurBudget(f"contenu_json : {', '.join(manquants)} attendu")
    options = {"agent": "hote", **options} if mode in ("reserver", "prouver", "executer") else options
    if mode == "reserver":
        rendu = session.reserver_budget(**options).vers_dict()
    elif mode == "prouver":
        rendu = session.simuler(**options).vers_dict()
    elif mode == "executer":
        if type(invite := options.pop("invite")) is not str:
            raise ErreurBudget("invite : texte attendu")
        rendu = session.executer(messages=invite, **options).vers_dict()
    elif mode == "regulariser":
        rendu = session.valider_depense(
            options["reservation"], options.get("usage"), gpu_ms=options.get("gpu_ms", 0)
        ).vers_dict()
    elif mode == "annuler":
        rendu = session.annuler_reservation(options["reservation"])
    elif mode == "verifier":
        rendu = verifier_journal(session.journal(), charger_cle(), session.bilan())
    elif mode == "fermer":
        with _VERROU_SESSIONS:
            _SESSIONS.pop(nom, None)
        rendu = session.bilan()
    else:
        if type(avec := options.get("journal", False)) is not bool:
            raise ErreurBudget("journal : true ou false attendu")
        rendu = {**session.etat(), **({"journal": session.journal(), "bilan": session.bilan()} if avec else {})}
    return tc._canonique(rendu)


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Gouverneur budgétaire d'agents (v1.66) : réservation prouvée par Z3, bascule sur le GPU local. "
        f"Clé : {VARIABLE_CLE}, sinon {VARIABLE_CLE_CHEMIN}, sinon ~/.usine-gnj/budget.cle."
    )
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--demo", action="store_true", help="session simulée de trente appels, plafond de 0,50 €")
    action.add_argument("--verifier", metavar="FICHIER", help="rejoue un journal JSON Lines")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):  # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        rendu = (
            executer_banc_budget()
            if options.banc
            else _demonstration()
            if options.demo
            else verifier_journal(Path(options.verifier).read_bytes(), charger_cle())
        )
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if rendu.get("conforme", rendu.get("valide", rendu.get("journal") == JOURNAL_VALIDE)) else 1
    except (ga.ErreurGraphe, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
