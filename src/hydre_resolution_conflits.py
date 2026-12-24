"""Hydre de Lerne (v1.52, étape 63) — Travail II des 12 Travaux d'Hercule : arbitrage formel des sources qui
se contredisent et cautérisation des règles dérivées qui tombent avec elles.

Deux sources donnent deux valeurs pour la même grandeur : il faut en garder une. Mais la valeur écartée en
portait d'autres, calculées à partir d'elle ; les laisser en place, c'est couper une tête de l'Hydre et en voir
repousser deux. Ce module tranche chaque conflit selon une hiérarchie écrite, propage l'invalidation à tout ce
qui s'appuyait sur la valeur écartée, et remet à Z3 la preuve qu'aucune autre issue ne respecte la hiérarchie.
Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et `z3-solver`.

Chaîne de traitement
--------------------
1. Normalisation (`AffirmationSourcee`, `normaliser_affirmations`). Une affirmation porte `cle_sujet`, `valeur`,
   `type_valeur` (nombre, texte, booleen, date ; déduit de la valeur s'il manque), `source_id`,
   `niveau_autorite` (5 LOI, 4 STATUT, 3 CONTRAT, 2 NOTE_INTERNE, 1 BROUILLON ; entier ou nom),
   `horodatage_iso` (instant de publication, ISO 8601, ramené en microsecondes UTC), `score_confiance`
   (0 à 1, comparé au millionième) et `dependances` (identifiants des affirmations dont elle est dérivée).
   Deux champs facultatifs : `affirmation_id` (sinon A001, A002... dans l'ordre du lot) et
   `retroactif_depuis_iso`, la clause de rétroactivité explicite. Les valeurs sont comparées sous forme
   canonique : sous le type nombre, « 2 500,50 » et 2500.5 sont la même valeur ; « Net 30 » et « net  30 »
   sont le même texte. Sans type déclaré, une chaîne est un texte : « 20 » et 20 se contredisent.
2. Détection (`DetecteurContradictionsCascade`). Conflit direct : une clé, au moins deux valeurs
   incompatibles. Conflit en cascade : toute affirmation dérivée, de proche en proche, d'une affirmation
   contestée est une tête de l'Hydre (`TeteHydre`, avec sa chaîne et sa profondeur) ; elle tombera si sa
   racine tombe. Les cycles de dépendances sont relevés.
3. Fraîcheur vérifiée. Deux instants : l'horloge (rien ne peut avoir été publié après elle) et l'instant de
   référence, celui dont on cherche la valeur en vigueur (par défaut l'horloge). Une affirmation est écartée
   (`ECARTEE_TEMPORELLE`) si elle est datée après l'horloge (`HORODATAGE_FUTUR`), si elle ne prend effet
   qu'après l'instant de référence (`NON_EN_VIGUEUR`), ou si elle est datée avant l'entrée en vigueur d'une
   affirmation dont elle dépend (`ANTIDATAGE_ANACHRONIQUE` : on ne dérive pas d'un texte qui n'existe pas
   encore). Seule exception : la rétroactivité explicite. Une clause `retroactif_depuis_iso` avance la prise
   d'effet, mais uniquement pour un contrat, un statut ou une loi ; portée par une note interne ou un
   brouillon, elle est nulle (`RETROACTIVITE_NON_HABILITEE`).
4. Arbitrage (`ArbitreFormelHydreZ3`). Sur une même clé, deux valeurs incompatibles sont départagées par un
   ordre lexicographique strict : niveau d'autorité, puis instant de publication le plus récent, puis score de
   confiance. Une affirmation est écartée si l'une de ses dépendances l'est (cascade) ou si une rivale plus
   forte est retenue ; elle est retenue si toutes ses dépendances le sont et si toute rivale non écartée est
   strictement plus faible. Ces deux règles sont appliquées jusqu'au point fixe : une tête cautérisée cesse de
   concourir sur sa propre clé, ce qui peut rendre la valeur à une affirmation plus faible, et ainsi de suite.
   Ce que le point fixe ne décide pas reste `SUSPENDUE` : égalité sur les trois critères (`EGALITE_STRICTE`),
   arbitrages qui se tiennent l'un l'autre ou dépendances en boucle (`RAISONNEMENT_CIRCULAIRE`), ou suite d'une
   suspension (`DEPENDANCE_SUSPENDUE`, `RIVALE_SUSPENDUE`). Rien n'est tiré au sort ni départagé par l'ordre
   du lot.
5. Preuve Z3. Les faits observés (autorité, publication, prise d'effet, confiance, horloge, instant de
   référence) sont remis à Z3 avec la politique : la comparaison lexicographique, les trois causes d'écart
   temporel et les deux règles d'arbitrage, écrites sur deux booléens par affirmation (retenue, écartée).
   Deux requêtes : le verdict satisfait la politique (SAT), et aucune issue qui la satisfait ne retient une
   affirmation que le verdict écarte ni n'écarte une affirmation qu'il retient (UNSAT). Le point fixe calculé
   en Python et la preuve Z3 sont deux voies indépendantes : si elles ne s'accordent pas, ou si Z3 ne conclut
   pas, le verdict est `IMPASSE_ESCALADE_HUMAINE` avec le motif `DIVERGENCE_PREUVE` et aucun consensus n'est
   rendu.
6. Verdict (`VerdictArbitrageHydre`). `CONSENSUS_Z3` (rien n'est écarté), `ARBITRAGE_RESOLU_Z3` (des
   affirmations sont écartées, aucune n'est suspendue) ou `IMPASSE_ESCALADE_HUMAINE`. Il porte la valeur
   retenue par clé, les affirmations vaincues (avec leur vainqueur et le critère qui a tranché), les têtes
   cautérisées (avec la chaîne qui remonte à la racine tombée), les écarts temporels, les suspensions, le
   graphe d'impact et une empreinte SHA-256 de tout ce qui précède. Trié par identifiant : un lot remis dans
   un autre ordre rend la même empreinte, pourvu que les identifiants soient fournis.

Limites
-------
- L'horodatage est celui que la source déclare : un antidatage n'est détecté que s'il contredit l'horloge,
  l'instant de référence ou la date d'une dépendance. Une date fausse mais cohérente passe.
- Une dépendance désigne une affirmation du lot par son identifiant. Le module ne lit pas les textes et ne
  devine pas qu'une règle en reprend une autre.
- Deux valeurs sont incompatibles dès que leurs formes canoniques diffèrent : pas de tolérance numérique, pas
  de synonymes. Deux sources qui s'accordent ne pèsent pas plus qu'une seule.
- Une rivale plus faible qu'une affirmation suspendue reste suspendue, même quand toutes les issues possibles
  l'écarteraient : le module n'énumère pas les issues d'une impasse.
- L'empreinte scelle le contenu du verdict ; elle ne dit pas qui l'a émis (voir le bouclier de l'étape 62).

Banc adversaire : `python src/hydre_resolution_conflits.py --banc` (60 scénarios, cinq familles).
"""
from __future__ import annotations

import argparse
import decimal
import hashlib
import json
import math
import random
import re
import statistics
import sys
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import NamedTuple

import z3

VERSION = "1.52"
SCHEMA = "usine-gnj/hydre-resolution-conflits/1"

CONSENSUS_Z3 = "CONSENSUS_Z3"
ARBITRAGE_RESOLU_Z3 = "ARBITRAGE_RESOLU_Z3"
IMPASSE_ESCALADE_HUMAINE = "IMPASSE_ESCALADE_HUMAINE"
STATUTS = (CONSENSUS_Z3, ARBITRAGE_RESOLU_Z3, IMPASSE_ESCALADE_HUMAINE)

RETENUE = "RETENUE"
VAINCUE = "VAINCUE"
CAUTERISEE = "CAUTERISEE"
ECARTEE_TEMPORELLE = "ECARTEE_TEMPORELLE"
SUSPENDUE = "SUSPENDUE"
STATUTS_AFFIRMATION = (RETENUE, VAINCUE, CAUTERISEE, ECARTEE_TEMPORELLE, SUSPENDUE)

AUTORITES = {5: "LOI", 4: "STATUT", 3: "CONTRAT", 2: "NOTE_INTERNE", 1: "BROUILLON"}
NIVEAU_DE = {**{nom: niveau for niveau, nom in AUTORITES.items()}, "STATUTS": 4}
AUTORITE_MIN_RETROACTIVITE = 3

CRITERE_AUTORITE = "AUTORITE"
CRITERE_FRAICHEUR = "FRAICHEUR"
CRITERE_CONFIANCE = "CONFIANCE"
CRITERE_CASCADE = "CASCADE"
CRITERE_TEMPORALITE = "TEMPORALITE"
HIERARCHIE = (CRITERE_AUTORITE, CRITERE_FRAICHEUR, CRITERE_CONFIANCE)

HORODATAGE_FUTUR = "HORODATAGE_FUTUR"
NON_EN_VIGUEUR = "NON_EN_VIGUEUR"
RETROACTIVITE_NON_HABILITEE = "RETROACTIVITE_NON_HABILITEE"
ANTIDATAGE_ANACHRONIQUE = "ANTIDATAGE_ANACHRONIQUE"
MOTIFS_TEMPORELS = (HORODATAGE_FUTUR, NON_EN_VIGUEUR, RETROACTIVITE_NON_HABILITEE, ANTIDATAGE_ANACHRONIQUE)

EGALITE_STRICTE = "EGALITE_STRICTE"
RAISONNEMENT_CIRCULAIRE = "RAISONNEMENT_CIRCULAIRE"
DEPENDANCE_SUSPENDUE = "DEPENDANCE_SUSPENDUE"
RIVALE_SUSPENDUE = "RIVALE_SUSPENDUE"
DIVERGENCE_PREUVE = "DIVERGENCE_PREUVE"
MOTIFS_SUSPENSION = (EGALITE_STRICTE, RAISONNEMENT_CIRCULAIRE, DEPENDANCE_SUSPENDUE, RIVALE_SUSPENDUE)

ISSUE_UNIQUE_PROUVEE_Z3 = "ISSUE_UNIQUE_PROUVEE_Z3"
RESOLU = "RESOLU"
IMPASSE = "IMPASSE"
SANS_SURVIVANT = "SANS_SURVIVANT"
ISSUES = (RESOLU, IMPASSE, SANS_SURVIVANT)

NOMBRE, TEXTE, BOOLEEN, DATE = "nombre", "texte", "booleen", "date"
TYPES_VALEUR = (NOMBRE, TEXTE, BOOLEEN, DATE)
DEPEND_DE, VAINC, CAUTERISE, EGALITE = "DEPEND_DE", "VAINC", "CAUTERISE", "EGALITE"
TYPES_ARETE = (DEPEND_DE, VAINC, CAUTERISE, EGALITE)

BUDGET_P50_MS = 3.0
DELAI_Z3_MS = 2000
MAX_AFFIRMATIONS = 128
MAX_DEPENDANCES = 16
MAX_CLE = 200
MAX_SOURCE = 120
MAX_VALEUR = 2000
MAX_JSON = 1_000_000
MAX_TERMES = 40_000
GRAINE_BANC = 63
FAMILLES_BANC = ("CONFLIT_BINAIRE", "CASCADE_4_DEPENDANCES", "EGALITE_DEPARTAGEE_PAR_DATE",
                 "IMPASSE_VOLONTAIRE", "RETRO_ANTIDATAGE_FRAUDULEUX")
SCENARIOS_PAR_FAMILLE = 12
MAINTENANT_BANC = "2026-12-24T12:00:00Z"
REFERENCE_BANC = "2026-03-01T00:00:00Z"
HORS_SCELLE = ("empreinte_sha256", "latence_ms", "budget_latence_ms", "dans_budget_latence")

_CHAMPS = ("cle_sujet", "valeur", "type_valeur", "source_id", "niveau_autorite", "horodatage_iso",
           "score_confiance", "dependances", "affirmation_id", "retroactif_depuis_iso")
_CHAMPS_REQUIS = ("cle_sujet", "valeur", "source_id", "niveau_autorite", "horodatage_iso")
_CHAMPS_LOT = ("affirmations", "instant_reference_iso")
_RE_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:#/-]{0,79}")
_RE_NOMBRE = re.compile(r"[+-]?\d{1,40}(?:[.,]\d{1,20})?")
_RE_BLANC = re.compile(r"\s")
_VRAI, _FAUX = ("vrai", "true", "oui"), ("faux", "false", "non")
_ALIAS_TYPE = {"booléen": BOOLEEN, "bool": BOOLEEN, "number": NOMBRE, "text": TEXTE}
_CONTEXTE_DECIMAL = decimal.Context(prec=120)
_EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
_UNE_US = timedelta(microseconds=1)
_US_MIN = (datetime.min.replace(tzinfo=UTC) - _EPOQUE) // _UNE_US
_US_MAX = (datetime.max.replace(tzinfo=UTC) - _EPOQUE) // _UNE_US
_INCONNU, _RETENU, _ECARTE = 0, 1, 2


class ErreurHydre(ValueError):
    """Lot refusé avant tout arbitrage : forme, borne ou référence invalide."""


# ------------------------------------------------------------------------------------------ normalisation
def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _instant(texte, champ: str) -> int:
    """Instant ISO 8601 en microsecondes UTC entières. Une date seule vaut minuit, un instant sans fuseau
    est lu en UTC ; « 12:00+02:00 » et « 10:00Z » sont le même instant."""
    if type(texte) is not str or not texte.strip() or len(texte) > 40:
        raise ErreurHydre(f"{champ} : instant ISO 8601 attendu")
    try:
        lu = datetime.fromisoformat(texte.strip())
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=UTC)
        instant = (lu - _EPOQUE) // _UNE_US
    except (ValueError, OverflowError):
        raise ErreurHydre(f"{champ} : instant ISO 8601 illisible") from None
    if not _US_MIN <= instant <= _US_MAX:
        raise ErreurHydre(f"{champ} : instant hors du calendrier")
    return instant


def _iso(instant: int) -> str:
    return (_EPOQUE + timedelta(microseconds=instant)).isoformat().replace("+00:00", "Z")


def _texte(valeur, champ: str, maximum: int) -> str:
    """Texte en forme de compatibilité Unicode, blancs réduits ; un caractère invisible est refusé."""
    if type(valeur) is not str:
        raise ErreurHydre(f"{champ} : texte attendu")
    propre = " ".join(unicodedata.normalize("NFKC", valeur).split())
    if not propre or len(propre) > maximum or any(unicodedata.category(c)[0] == "C" for c in propre):
        raise ErreurHydre(f"{champ} : texte vide, trop long ou porteur d'un caractère invisible")
    return propre


def _cle(valeur) -> str:
    return _texte(valeur, "cle_sujet", MAX_CLE).casefold()


def _identifiant(valeur, champ: str) -> str:
    if type(valeur) is not str or not _RE_IDENT.fullmatch(valeur):
        raise ErreurHydre(f"{champ} : identifiant attendu (lettres ASCII, chiffres et « _ . : # / - », 80 au plus)")
    return valeur


def _autorite(valeur) -> int:
    if type(valeur) is int and valeur in AUTORITES:
        return valeur
    if type(valeur) is str:
        niveau = NIVEAU_DE.get(valeur.strip().upper().replace("-", "_").replace(" ", "_"))
        if niveau:
            return niveau
    raise ErreurHydre("niveau_autorite : entier de 1 à 5 attendu, ou " + ", ".join(AUTORITES.values()))


def _confiance(valeur) -> int:
    if type(valeur) not in (int, float) or not math.isfinite(valeur) or not 0 <= valeur <= 1:
        raise ErreurHydre("score_confiance : nombre entre 0 et 1 attendu")
    return round(valeur * 1_000_000)


def _nombre(valeur) -> str:
    """Écriture décimale exacte et unique d'un nombre : 2500.50, « 2 500,5 » et 2500.5 rendent « 2500.5 »."""
    lu = None
    if type(valeur) is int and abs(valeur) < 10 ** 40:
        lu = decimal.Decimal(valeur)
    elif type(valeur) is float and math.isfinite(valeur) and abs(valeur) < 1e40:
        lu = decimal.Decimal(repr(valeur))
    elif type(valeur) is str:
        compact = _RE_BLANC.sub("", valeur)
        if _RE_NOMBRE.fullmatch(compact):
            lu = decimal.Decimal(compact.replace(",", "."))
    if lu is None:
        raise ErreurHydre("valeur : nombre fini attendu (40 chiffres au plus, 20 décimales)")
    return format(lu.normalize(_CONTEXTE_DECIMAL), "f") if lu else "0"


def _valeur_canonique(valeur, type_valeur) -> tuple:
    """(type, forme canonique) d'une valeur. Sans type déclaré : booléen, nombre ou texte selon la valeur."""
    if type_valeur in ("", None):
        type_lu = (BOOLEEN if type(valeur) is bool else NOMBRE if type(valeur) in (int, float)
                   else TEXTE if type(valeur) is str else None)
    else:
        nom = type_valeur.strip().lower() if type(type_valeur) is str else None
        type_lu = _ALIAS_TYPE.get(nom, nom) if _ALIAS_TYPE.get(nom, nom) in TYPES_VALEUR else None
    if type_lu is None:
        raise ErreurHydre("type_valeur : " + ", ".join(TYPES_VALEUR) + " attendu, pour une valeur scalaire")
    if type_lu == NOMBRE:
        return NOMBRE, _nombre(valeur)
    if type_lu == BOOLEEN:
        nom = valeur.strip().lower() if type(valeur) is str else None
        if type(valeur) is bool or nom in _VRAI + _FAUX:
            return BOOLEEN, "vrai" if valeur is True or nom in _VRAI else "faux"
        raise ErreurHydre("valeur : booléen attendu (true, false, vrai, faux, oui, non)")
    if type_lu == DATE:
        return DATE, _iso(_instant(valeur, "valeur"))
    return TEXTE, _texte(valeur, "valeur", MAX_VALEUR).casefold()


@dataclass(frozen=True)
class AffirmationSourcee:
    """Un fait ou une règle tel qu'une source l'affirme. `dependances` nomme les affirmations dont celle-ci
    est dérivée ; `retroactif_depuis_iso` est la clause de rétroactivité explicite, vide en général."""
    cle_sujet: str
    valeur: object
    type_valeur: str
    source_id: str
    niveau_autorite: int | str
    horodatage_iso: str
    score_confiance: float = 1.0
    dependances: tuple = ()
    affirmation_id: str = ""
    retroactif_depuis_iso: str = ""

    @classmethod
    def depuis_dict(cls, brut) -> AffirmationSourcee:
        if not isinstance(brut, dict):
            raise ErreurHydre("affirmation attendue : objet à champs nommés")
        inconnus = sorted(str(champ) for champ in brut if champ not in _CHAMPS)
        if inconnus:
            raise ErreurHydre("champ inconnu : " + ", ".join(inconnus)[:120])
        manquants = [champ for champ in _CHAMPS_REQUIS if champ not in brut]
        if manquants:
            raise ErreurHydre("champ manquant : " + ", ".join(manquants))
        dependances = brut.get("dependances") or ()
        if not isinstance(dependances, (list, tuple)):
            raise ErreurHydre("dependances : liste d'identifiants attendue")
        return cls(brut["cle_sujet"], brut["valeur"], brut.get("type_valeur") or "", brut["source_id"],
                   brut["niveau_autorite"], brut["horodatage_iso"], brut.get("score_confiance", 1.0),
                   tuple(dependances), brut.get("affirmation_id") or "", brut.get("retroactif_depuis_iso") or "")

    def vers_dict(self) -> dict:
        return {"affirmation_id": self.affirmation_id, "cle_sujet": self.cle_sujet, "valeur": self.valeur,
                "type_valeur": self.type_valeur, "source_id": self.source_id,
                "niveau_autorite": self.niveau_autorite, "horodatage_iso": self.horodatage_iso,
                "score_confiance": self.score_confiance, "dependances": list(self.dependances),
                "retroactif_depuis_iso": self.retroactif_depuis_iso}


class _Fait(NamedTuple):
    """Affirmation normalisée. `rang` est sa place dans l'ordre des identifiants, `priorite` le triplet comparé
    par la hiérarchie, `effet` l'instant de prise d'effet (la publication, sauf rétroactivité habilitée)."""
    rang: int
    ident: str
    cle: str
    valeur: object
    type_valeur: str
    canon: str
    source: str
    autorite: int
    publie: int
    effet: int
    retro: int | None
    confiance: int
    deps: tuple
    priorite: tuple


def _lire(affirmation: AffirmationSourcee, rang: int) -> _Fait:
    ident = (_identifiant(affirmation.affirmation_id, "affirmation_id") if affirmation.affirmation_id
             else f"A{rang + 1:03d}")
    type_valeur, canon = _valeur_canonique(affirmation.valeur, affirmation.type_valeur)
    autorite, publie = _autorite(affirmation.niveau_autorite), _instant(affirmation.horodatage_iso, "horodatage_iso")
    retro = None
    if affirmation.retroactif_depuis_iso:
        retro = _instant(affirmation.retroactif_depuis_iso, "retroactif_depuis_iso")
        if retro >= publie:
            raise ErreurHydre("retroactif_depuis_iso : doit précéder horodatage_iso")
    dependances = affirmation.dependances
    if not isinstance(dependances, (list, tuple)) or len(dependances) > MAX_DEPENDANCES:
        raise ErreurHydre(f"dependances : liste de {MAX_DEPENDANCES} identifiants au plus attendue")
    deps = tuple(_identifiant(dep, "dependances") for dep in dependances)
    if len(set(deps)) != len(deps) or ident in deps:
        raise ErreurHydre("dependances : doublon, ou affirmation qui dépend d'elle-même")
    confiance = _confiance(affirmation.score_confiance)
    effet = retro if retro is not None and autorite >= AUTORITE_MIN_RETROACTIVITE else publie
    return _Fait(rang, ident, _cle(affirmation.cle_sujet), affirmation.valeur, type_valeur, canon,
                 _texte(affirmation.source_id, "source_id", MAX_SOURCE), autorite, publie, effet, retro,
                 confiance, deps, (autorite, publie, confiance))


def normaliser_affirmations(affirmations) -> tuple:
    """Lot validé, trié par identifiant, dépendances résolues en rangs. Rien n'est corrigé : un champ
    inconnu, un identifiant en double ou une dépendance absente du lot refusent le lot entier."""
    if isinstance(affirmations, tuple) and affirmations and all(type(fait) is _Fait for fait in affirmations):
        return affirmations
    if not isinstance(affirmations, (list, tuple)) or not affirmations:
        raise ErreurHydre("lot attendu : liste non vide d'affirmations")
    if len(affirmations) > MAX_AFFIRMATIONS:
        raise ErreurHydre(f"lot trop volumineux : {MAX_AFFIRMATIONS} affirmations au plus")
    lues = []
    for rang, brut in enumerate(affirmations):
        try:
            lues.append(_lire(brut if isinstance(brut, AffirmationSourcee)
                              else AffirmationSourcee.depuis_dict(brut), rang))
        except ErreurHydre as exc:
            raise ErreurHydre(f"affirmation n° {rang + 1} : {exc}") from None
    lues.sort(key=lambda fait: fait.ident)
    rang_de = {fait.ident: rang for rang, fait in enumerate(lues)}
    if len(rang_de) != len(lues):
        raise ErreurHydre("affirmation_id : identifiant en double dans le lot")
    faits = []
    for rang, fait in enumerate(lues):
        absentes = [dep for dep in fait.deps if dep not in rang_de]
        if absentes:
            raise ErreurHydre(f"affirmation {fait.ident} : dépendance absente du lot ({absentes[0]})")
        faits.append(fait._replace(rang=rang, deps=tuple(sorted(rang_de[dep] for dep in fait.deps))))
    return tuple(faits)


# ---------------------------------------------------------------------------------------------- détection
def _composantes_cycliques(noeuds, voisins) -> list:
    """Composantes fortement connexes de plus d'un nœud (Tarjan) : les nœuds qui se tiennent en boucle."""
    index, bas, pile, sur_pile, composantes = {}, {}, [], set(), []

    def visiter(noeud) -> None:
        index[noeud] = bas[noeud] = len(index)
        pile.append(noeud)
        sur_pile.add(noeud)
        for voisin in voisins(noeud):
            if voisin not in index:
                visiter(voisin)
                bas[noeud] = min(bas[noeud], bas[voisin])
            elif voisin in sur_pile:
                bas[noeud] = min(bas[noeud], index[voisin])
        if bas[noeud] == index[noeud]:
            composante = []
            while True:
                sorti = pile.pop()
                sur_pile.discard(sorti)
                composante.append(sorti)
                if sorti == noeud:
                    break
            if len(composante) > 1:
                composantes.append(sorted(composante))

    for noeud in noeuds:
        if noeud not in index:
            visiter(noeud)
    return sorted(composantes)


@dataclass(frozen=True)
class ConflitDirect:
    """Une clé, plusieurs valeurs incompatibles. `camps` : (type, valeur canonique, identifiants) par valeur."""
    cle_sujet: str
    camps: tuple

    @property
    def affirmations(self) -> tuple:
        return tuple(sorted(ident for _, _, idents in self.camps for ident in idents))

    def vers_dict(self) -> dict:
        return {"cle_sujet": self.cle_sujet,
                "camps": [{"type_valeur": type_valeur, "valeur_canonique": canon, "affirmations": list(idents)}
                          for type_valeur, canon, idents in self.camps]}


@dataclass(frozen=True)
class TeteHydre:
    """Conflit en cascade : `tete` est dérivée, par `chaine`, de l'affirmation contestée `origine`."""
    origine: str
    tete: str
    chaine: tuple
    profondeur: int

    def vers_dict(self) -> dict:
        return {"origine": self.origine, "tete": self.tete, "chaine": list(self.chaine),
                "profondeur": self.profondeur}


class DetecteurContradictionsCascade:
    """Relève, avant tout arbitrage, ce qui se contredit et ce qui tomberait avec : les conflits directs
    (valeurs incompatibles sur une même clé) et les têtes de l'Hydre (affirmations dérivées d'une affirmation
    contestée). `rivaux` et `dependants` sont les deux relations que l'arbitre parcourt."""

    def __init__(self, affirmations):
        self.faits = normaliser_affirmations(affirmations)
        par_cle = {}
        for fait in self.faits:
            par_cle.setdefault(fait.cle, []).append(fait.rang)
        self.par_cle = dict(sorted(par_cle.items()))
        self.rivaux = [() for _ in self.faits]
        self.dependants = [[] for _ in self.faits]
        for rangs in self.par_cle.values():
            if len(rangs) > 1:
                for rang in rangs:
                    fait = self.faits[rang]
                    self.rivaux[rang] = tuple(autre for autre in rangs
                                              if (self.faits[autre].type_valeur, self.faits[autre].canon)
                                              != (fait.type_valeur, fait.canon))
        for fait in self.faits:
            for dep in fait.deps:
                self.dependants[dep].append(fait.rang)

    def conflits_directs(self) -> tuple:
        conflits = []
        for cle, rangs in self.par_cle.items():
            camps = {}
            for rang in rangs:
                fait = self.faits[rang]
                camps.setdefault((fait.type_valeur, fait.canon), []).append(fait.ident)
            if len(camps) > 1:
                conflits.append(ConflitDirect(cle, tuple((type_valeur, canon, tuple(idents))
                                                         for (type_valeur, canon), idents in sorted(camps.items()))))
        return tuple(conflits)

    def descendance(self, rang: int) -> dict:
        """Affirmations dérivées de `rang`, de proche en proche : rang -> chaîne la plus courte depuis lui."""
        chaines, file = {rang: (rang,)}, deque([rang])
        while file:
            courant = file.popleft()
            for suivant in self.dependants[courant]:
                if suivant not in chaines:
                    chaines[suivant] = (*chaines[courant], suivant)
                    file.append(suivant)
        del chaines[rang]
        return chaines

    def conflits_cascade(self) -> tuple:
        """Têtes de l'Hydre : toute affirmation dérivée d'une affirmation engagée dans un conflit direct."""
        tetes = []
        for fait in self.faits:
            if self.rivaux[fait.rang]:
                for rang, chaine in self.descendance(fait.rang).items():
                    tetes.append(TeteHydre(fait.ident, self.faits[rang].ident,
                                           tuple(self.faits[maillon].ident for maillon in chaine), len(chaine) - 1))
        return tuple(sorted(tetes, key=lambda tete: (tete.origine, tete.profondeur, tete.tete)))

    def cycles_dependances(self) -> tuple:
        return tuple(tuple(self.faits[rang].ident for rang in composante) for composante in
                     _composantes_cycliques(range(len(self.faits)), lambda rang: self.faits[rang].deps))

    def detecter(self) -> dict:
        return {"conflits_directs": [conflit.vers_dict() for conflit in self.conflits_directs()],
                "conflits_cascade": [tete.vers_dict() for tete in self.conflits_cascade()],
                "cycles_dependances": [list(cycle) for cycle in self.cycles_dependances()]}


# ---------------------------------------------------------------------------------- fraîcheur et point fixe
def _verifier_temporalite(faits: tuple, reference: int, maintenant: int) -> tuple:
    """(motif d'écart temporel par rang, alertes). Une clause de rétroactivité non habilitée est toujours
    signalée ; elle n'écarte l'affirmation que si, sans elle, celle-ci n'est pas en vigueur."""
    motifs, alertes = [], []
    for fait in faits:
        nulle = fait.retro is not None and fait.autorite < AUTORITE_MIN_RETROACTIVITE
        if nulle:
            alertes.append({"affirmation_id": fait.ident, "code": RETROACTIVITE_NON_HABILITEE})
        if fait.publie > maintenant:
            motifs.append(HORODATAGE_FUTUR)
        elif fait.effet > reference:
            motifs.append(RETROACTIVITE_NON_HABILITEE if nulle and fait.retro <= reference else NON_EN_VIGUEUR)
        elif any(fait.publie < faits[dep].effet for dep in fait.deps):
            motifs.append(ANTIDATAGE_ANACHRONIQUE)
        else:
            motifs.append(None)
    return motifs, alertes


def _classer(faits: tuple, rivaux: list, dependants: list, motifs_temps: list) -> list:
    """Point fixe des deux règles d'arbitrage : _RETENU, _ECARTE, ou _INCONNU pour ce qu'elles ne décident
    pas. Chaque décision réveille les affirmations qui en dépendent et les rivales de la même clé."""
    classes = [_INCONNU] * len(faits)
    file, en_file = deque(range(len(faits))), [True] * len(faits)
    while file:
        rang = file.popleft()
        en_file[rang] = False
        if classes[rang]:
            continue
        fait = faits[rang]
        if (motifs_temps[rang] or any(classes[dep] == _ECARTE for dep in fait.deps)
                or any(classes[rival] == _RETENU and faits[rival].priorite > fait.priorite
                       for rival in rivaux[rang])):
            classes[rang] = _ECARTE
        elif (all(classes[dep] == _RETENU for dep in fait.deps)
              and all(classes[rival] == _ECARTE or fait.priorite > faits[rival].priorite
                      for rival in rivaux[rang])):
            classes[rang] = _RETENU
        else:
            continue
        for voisin in (*dependants[rang], *rivaux[rang]):
            if not classes[voisin] and not en_file[voisin]:
                file.append(voisin)
                en_file[voisin] = True
    return classes


def _critere(gagnante: tuple, perdante: tuple) -> str:
    """Premier critère de la hiérarchie sur lequel deux priorités diffèrent."""
    return next(nom for nom, fort, faible in zip(HIERARCHIE, gagnante, perdante) if fort != faible)


def _juger(faits: tuple, rivaux: list, dependants: list, motifs_temps: list, classes: list) -> list:
    """Jugement par rang, lu sur l'état final : il ne dépend ni de l'ordre du lot ni de celui des décisions.
    Une affirmation écartée à plusieurs titres est dite ECARTEE_TEMPORELLE, sinon VAINCUE, sinon CAUTERISEE."""
    jugements = []
    for fait in faits:
        jugement = {"statut": RETENUE, "motif": None, "vainqueur": None, "critere": None, "chaine": (),
                    "attend": ()}
        if classes[fait.rang] == _ECARTE:
            vainqueurs = [rival for rival in rivaux[fait.rang]
                          if classes[rival] == _RETENU and faits[rival].priorite > fait.priorite]
            if motifs_temps[fait.rang]:
                jugement.update(statut=ECARTEE_TEMPORELLE, motif=motifs_temps[fait.rang],
                                critere=CRITERE_TEMPORALITE)
            elif vainqueurs:
                vainqueur = max(vainqueurs, key=lambda rival: (faits[rival].priorite, -rival))
                jugement.update(statut=VAINCUE, vainqueur=vainqueur,
                                critere=_critere(faits[vainqueur].priorite, fait.priorite))
            else:
                jugement.update(statut=CAUTERISEE, critere=CRITERE_CASCADE)
        elif classes[fait.rang] == _INCONNU:
            jugement["statut"] = SUSPENDUE
        jugements.append(jugement)
    frontiere = [rang for rang, jugement in enumerate(jugements)
                 if classes[rang] == _ECARTE and jugement["statut"] != CAUTERISEE]
    for rang in frontiere:
        jugements[rang]["chaine"] = (rang,)
    while frontiere:                                 # en largeur depuis les racines tombées : chaîne la plus courte
        suivante = []
        for rang in frontiere:
            for tete in dependants[rang]:
                if jugements[tete]["statut"] == CAUTERISEE and not jugements[tete]["chaine"]:
                    jugements[tete]["chaine"] = (*jugements[rang]["chaine"], tete)
                    suivante.append(tete)
        frontiere = sorted(suivante)
    for rang, jugement in enumerate(jugements):      # classement incohérent (jamais le nôtre) : tête sans racine
        if jugement["statut"] == CAUTERISEE and not jugement["chaine"]:
            jugement["chaine"] = (rang,)
    suspendus = [rang for rang, classe in enumerate(classes) if classe == _INCONNU]
    if suspendus:
        ensemble = set(suspendus)
        attend = {rang: sorted({*(dep for dep in faits[rang].deps if dep in ensemble),
                                *(rival for rival in rivaux[rang]
                                  if rival in ensemble and faits[rival].priorite >= faits[rang].priorite)})
                  for rang in suspendus}
        boucles = {rang for composante in _composantes_cycliques(suspendus, attend.__getitem__)
                   for rang in composante}
        for rang in suspendus:
            egalite = any(rival in ensemble and faits[rival].priorite == faits[rang].priorite
                          for rival in rivaux[rang])
            jugements[rang].update(attend=tuple(attend[rang]), motif=(
                EGALITE_STRICTE if egalite else RAISONNEMENT_CIRCULAIRE if rang in boucles
                else DEPENDANCE_SUSPENDUE if any(dep in ensemble for dep in faits[rang].deps)
                else RIVALE_SUSPENDUE))
    return jugements


# ---------------------------------------------------------------------------------------------- preuve Z3
_LOCAL = threading.local()


class _SessionZ3:
    """Contexte, solveur et termes d'un fil. Créer un contexte coûte quelques millisecondes : chaque fil
    garde le sien. Les variables portent un rang, jamais un nom venu de l'appelant, et tout terme qui ne
    dépend que des rangs (hiérarchie entre deux rangs, écart temporel, exclusion) est gardé d'un arbitrage au
    suivant. Les termes propres à un lot sont bâtis par l'interface C de Z3 : `z3.And` et `z3.Or` coûtent
    huit microsecondes par opérande, `Z3_mk_and` vingt fois moins."""

    def __init__(self):
        self.ctx = z3.Context()
        self.ref, self.entiers = self.ctx.ref(), z3.IntSort(self.ctx)
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.reference, self.maintenant = z3.Int("T", self.ctx), z3.Int("N", self.ctx)
        self.a, self.f, self.x, self.c, self.r, self.e, self.d = ([] for _ in range(7))
        self.nr, self.ne, self.nd, self.hors, self.niveau, self.sans_retro = ([] for _ in range(6))
        self.exclusif, self.d_seul, self.e_seul, self.r_seul = ([] for _ in range(4))
        self.dominations, self.duels, self.anachronismes = {}, {}, {}

    def etendre(self, nombre: int) -> None:
        for rang in range(len(self.r), nombre):
            a, f, x, c = (z3.Int(f"{nom}{rang}", self.ctx) for nom in "afxc")
            r, e, d = (z3.Bool(f"{nom}{rang}", self.ctx) for nom in "red")
            hors, nd = z3.Or(f > self.maintenant, x > self.reference), z3.Not(d)
            for liste, terme in ((self.a, a), (self.f, f), (self.x, x), (self.c, c), (self.r, r), (self.e, e),
                                 (self.d, d), (self.nr, z3.Not(r)), (self.ne, z3.Not(e)), (self.nd, nd),
                                 (self.hors, hors), (self.niveau, {niveau: a == niveau for niveau in AUTORITES}),
                                 (self.sans_retro, x == f), (self.exclusif, z3.Not(z3.And(r, e))),
                                 (self.d_seul, d == hors), (self.e_seul, e == d), (self.r_seul, r == nd)):
                liste.append(terme)

    def et(self, termes: list):
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return z3.BoolRef(z3.Z3_mk_and(self.ref, len(termes), tableau), self.ctx)

    def ou(self, termes: list):
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return z3.BoolRef(z3.Z3_mk_or(self.ref, len(termes), tableau), self.ctx)

    def egal(self, gauche, droite):
        return z3.BoolRef(z3.Z3_mk_eq(self.ref, gauche.ast, droite.ast), self.ctx)

    def vaut(self, variable, valeur: int):
        """Fait observé : la variable entière vaut exactement `valeur` (64 bits signés suffisent)."""
        nombre = z3.IntNumRef(z3.Z3_mk_int64(self.ref, valeur, self.entiers.ast), self.ctx)
        return z3.BoolRef(z3.Z3_mk_eq(self.ref, variable.ast, nombre.ast), self.ctx)

    def domine(self, fort: int, faible: int):
        """La hiérarchie : autorité, puis publication la plus récente, puis confiance, strictement."""
        terme = self.dominations.get((fort, faible))
        if terme is None:
            a, f, c, et, ou, egal = self.a, self.f, self.c, self.et, self.ou, self.egal
            terme = self.dominations[fort, faible] = ou([a[fort] > a[faible], et([egal(a[fort], a[faible]), ou([
                f[fort] > f[faible], et([egal(f[fort], f[faible]), c[fort] > c[faible]])])])])
        return terme

    def duel(self, rang: int, rival: int) -> tuple:
        """(le rival, plus fort et retenu, écarte `rang` ; `rang` tient face au rival, plus faible ou écarté)."""
        termes = self.duels.get((rang, rival))
        if termes is None:
            termes = self.duels[rang, rival] = (self.et([self.domine(rival, rang), self.r[rival]]),
                                                self.ou([self.domine(rang, rival), self.e[rival]]))
        return termes

    def anachronique(self, rang: int, dep: int):
        terme = self.anachronismes.get((rang, dep))
        if terme is None:
            terme = self.anachronismes[rang, dep] = self.f[rang] < self.x[dep]
        return terme


def _session() -> _SessionZ3:
    """Session du fil, rendue propre : une portée laissée ouverte par un arbitrage interrompu est refermée."""
    session = getattr(_LOCAL, "session", None)
    if session is None:
        session = _LOCAL.session = _SessionZ3()
    if session.solveur.num_scopes():
        session.solveur.pop(session.solveur.num_scopes())
    if len(session.dominations) + len(session.duels) + len(session.anachronismes) > MAX_TERMES:
        for termes in (session.dominations, session.duels, session.anachronismes):
            termes.clear()
    return session


def _nom_z3(resultat) -> str:
    return "SAT" if resultat == z3.sat else "UNSAT" if resultat == z3.unsat else "INDETERMINE"


def _prouver(faits: tuple, rivaux: list, classes: list, reference: int, maintenant: int) -> dict:
    """Remet à Z3 les faits et la politique, puis lui demande deux choses : le classement proposé satisfait
    la politique (SAT), et aucune issue qui la satisfait ne contredit une décision du classement (UNSAT)."""
    session = _session()
    session.etendre(len(faits))
    solveur, r, e, d = session.solveur, session.r, session.e, session.d
    et, ou, egal, vaut = session.et, session.ou, session.egal, session.vaut
    clauses = [vaut(session.reference, reference), vaut(session.maintenant, maintenant)]
    for rang, fait in enumerate(faits):
        clauses += (session.niveau[rang][fait.autorite], vaut(session.f[rang], fait.publie),
                    session.sans_retro[rang] if fait.effet == fait.publie else vaut(session.x[rang], fait.effet),
                    vaut(session.c[rang], fait.confiance), session.exclusif[rang])
        anachronismes = [session.anachronique(rang, dep) for dep in fait.deps]
        clauses.append(egal(d[rang], ou([session.hors[rang], *anachronismes])) if fait.deps
                       else session.d_seul[rang])
        if fait.deps or rivaux[rang]:
            duels = [session.duel(rang, rival) for rival in rivaux[rang]]
            clauses.append(egal(e[rang], ou([d[rang], *(e[dep] for dep in fait.deps), *(perd for perd, _ in duels)])))
            clauses.append(egal(r[rang], et([session.nd[rang], *(r[dep] for dep in fait.deps),
                                             *(tient for _, tient in duels)])))
        else:
            clauses += (session.e_seul[rang], session.r_seul[rang])
    etiquettes, contraires = [], []
    for rang, classe in enumerate(classes):
        if classe == _RETENU:
            etiquettes += (r[rang], session.ne[rang])
            contraires += (session.nr[rang], e[rang])
        elif classe == _ECARTE:
            etiquettes += (session.nr[rang], e[rang])
            contraires += (r[rang], session.ne[rang])
        else:
            etiquettes += (session.nr[rang], session.ne[rang])
    solveur.push()
    try:
        solveur.add(et(clauses))
        solveur.push()
        solveur.add(et(etiquettes))
        coherence = _nom_z3(solveur.check())
        solveur.pop()
        unicite = "SANS_OBJET"
        if contraires:
            solveur.add(ou(contraires))
            unicite = _nom_z3(solveur.check())
    finally:
        solveur.pop(solveur.num_scopes())
    etablie = coherence == "SAT" and unicite in ("UNSAT", "SANS_OBJET")
    return {"etat": ISSUE_UNIQUE_PROUVEE_Z3 if etablie else DIVERGENCE_PREUVE, "coherence": coherence,
            "unicite": unicite, "requetes": 2 if contraires else 1, "affirmations_decidees": len(contraires) // 2,
            "variables_booleennes": 3 * len(faits), "variables_entieres": 4 * len(faits) + 2}


# ------------------------------------------------------------------------------------------------ verdict
@dataclass(frozen=True)
class VerdictArbitrageHydre:
    """Issue d'un arbitrage. `consensus` : la valeur retenue par clé ; `vaincues` : écartées par une rivale
    plus forte ; `cauterisees` : têtes tombées avec la racine dont elles dérivaient ; `graphe_impact` : qui
    dépend de qui, qui a vaincu qui, quelle chute a entraîné quelle autre. `empreinte_sha256` scelle le tout,
    hors latence."""
    statut: str
    motifs_impasse: tuple
    instant_reference_iso: str
    maintenant_iso: str
    corpus_sha256: str
    affirmations: tuple
    consensus: tuple
    conflits: tuple
    vaincues: tuple
    cauterisees: tuple
    ecartees_temporelles: tuple
    suspendues: tuple
    alertes: tuple
    detection: dict
    graphe_impact: dict
    preuve_z3: dict
    empreinte_sha256: str = ""
    latence_ms: float = 0.0

    def corps(self) -> dict:
        """Ce que l'empreinte scelle."""
        return {"schema": SCHEMA, "version": VERSION, "statut": self.statut,
                "motifs_impasse": list(self.motifs_impasse), "hierarchie": list(HIERARCHIE),
                "instant_reference_iso": self.instant_reference_iso, "maintenant_iso": self.maintenant_iso,
                "nombre_affirmations": len(self.affirmations), "corpus_sha256": self.corpus_sha256,
                "consensus": list(self.consensus), "conflits": list(self.conflits),
                "vaincues": list(self.vaincues), "cauterisees": list(self.cauterisees),
                "ecartees_temporelles": list(self.ecartees_temporelles), "suspendues": list(self.suspendues),
                "alertes": list(self.alertes), "detection": self.detection,
                "affirmations": list(self.affirmations), "graphe_impact": self.graphe_impact,
                "preuve_z3": self.preuve_z3, "tokens_cloud": 0}

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte_sha256": self.empreinte_sha256, "latence_ms": self.latence_ms,
                "budget_latence_ms": BUDGET_P50_MS, "dans_budget_latence": self.latence_ms < BUDGET_P50_MS}


def verifier_empreinte(verdict: dict) -> bool:
    """Rejoue le scellé : faux si un champ scellé ou l'empreinte elle-même a été modifié."""
    try:
        corps = {champ: valeur for champ, valeur in verdict.items() if champ not in HORS_SCELLE}
        return verdict["empreinte_sha256"] == hashlib.sha256(_canonique(corps)).hexdigest()
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _fiche(fait: _Fait, faits: tuple, jugement: dict) -> dict:
    chaine = jugement["chaine"] if jugement["statut"] == CAUTERISEE else ()
    return {"affirmation_id": fait.ident, "cle_sujet": fait.cle, "valeur": fait.valeur,
            "valeur_canonique": fait.canon, "type_valeur": fait.type_valeur, "source_id": fait.source,
            "niveau_autorite": fait.autorite, "autorite": AUTORITES[fait.autorite],
            "horodatage_iso": _iso(fait.publie), "effet_iso": _iso(fait.effet),
            "retroactif_depuis_iso": _iso(fait.retro) if fait.retro is not None else "",
            "score_confiance": fait.confiance / 1_000_000,
            "dependances": [faits[dep].ident for dep in fait.deps], "statut": jugement["statut"],
            "motif": jugement["motif"], "critere": jugement["critere"],
            "vainqueur": faits[jugement["vainqueur"]].ident if jugement["vainqueur"] is not None else None,
            "origine": faits[chaine[0]].ident if chaine else None, "profondeur": max(len(chaine) - 1, 0)}


def _conflit_juge(conflit: ConflitDirect, detecteur: DetecteurContradictionsCascade, fiches: dict) -> dict:
    """Issue d'un conflit direct : la valeur retenue, l'affirmation la plus forte qui la porte, et le critère
    qui a écarté la plus forte de ses rivales."""
    faits = detecteur.faits
    rangs = detecteur.par_cle[conflit.cle_sujet]
    retenus = [rang for rang in rangs if fiches[faits[rang].ident]["statut"] == RETENUE]
    suspendus = any(fiches[faits[rang].ident]["statut"] == SUSPENDUE for rang in rangs)
    menacees = sorted({faits[tete].ident for rang in rangs for tete in detecteur.descendance(rang)})
    juge = {**conflit.vers_dict(), "issue": IMPASSE if suspendus else RESOLU if retenus else SANS_SURVIVANT,
            "valeur_retenue": None, "affirmation_gagnante": None, "critere_decisif": None, "criteres": [],
            "tetes_menacees": menacees}
    if retenus and not suspendus:
        gagnante = max(retenus, key=lambda rang: (faits[rang].priorite, -rang))
        adverses = list(detecteur.rivaux[gagnante])
        plus_forte = max(adverses, key=lambda rang: (faits[rang].priorite, -rang))
        juge.update(valeur_retenue=faits[gagnante].canon, affirmation_gagnante=faits[gagnante].ident,
                    critere_decisif=fiches[faits[plus_forte].ident]["critere"],
                    criteres=sorted({fiches[faits[rang].ident]["critere"] for rang in adverses} - {None}))
    return juge


def _graphe(faits: tuple, jugements: list) -> dict:
    aretes = set()
    for fait, jugement in zip(faits, jugements):
        aretes.update((DEPEND_DE, fait.ident, faits[dep].ident) for dep in fait.deps)
        if jugement["vainqueur"] is not None:
            aretes.add((VAINC, faits[jugement["vainqueur"]].ident, fait.ident))
        if jugement["statut"] == CAUTERISEE and len(jugement["chaine"]) > 1:
            aretes.add((CAUTERISE, faits[jugement["chaine"][-2]].ident, fait.ident))
        if jugement["motif"] == EGALITE_STRICTE:
            aretes.update((EGALITE, *sorted((fait.ident, faits[autre].ident))) for autre in jugement["attend"]
                          if faits[autre].priorite == fait.priorite and faits[autre].cle == fait.cle)
    return {"noeuds": [{"affirmation_id": fait.ident, "cle_sujet": fait.cle, "statut": jugement["statut"]}
                       for fait, jugement in zip(faits, jugements)],
            "aretes": [{"type": type_arete, "de": de, "vers": vers} for type_arete, de, vers in sorted(aretes)]}


def _composer(detecteur: DetecteurContradictionsCascade, jugements: list, alertes: list, preuve: dict,
              reference: int, maintenant: int) -> VerdictArbitrageHydre:
    faits = detecteur.faits
    fiches = {fait.ident: _fiche(fait, faits, jugement) for fait, jugement in zip(faits, jugements)}
    conflits = detecteur.conflits_directs()
    etablie = preuve["etat"] == ISSUE_UNIQUE_PROUVEE_Z3
    consensus = []
    for cle, rangs in detecteur.par_cle.items():
        retenus = [rang for rang in rangs if jugements[rang]["statut"] == RETENUE]
        if retenus and etablie:
            gagnante = faits[max(retenus, key=lambda rang: (faits[rang].priorite, -rang))]
            consensus.append({"cle_sujet": cle, "valeur": gagnante.valeur, "valeur_canonique": gagnante.canon,
                              "type_valeur": gagnante.type_valeur, "affirmation_gagnante": gagnante.ident,
                              "soutiens": [faits[rang].ident for rang in retenus]})
    par_statut = {statut: [fiche for fiche in fiches.values() if fiche["statut"] == statut]
                  for statut in STATUTS_AFFIRMATION}
    suspendues = [{"affirmation_id": fait.ident, "cle_sujet": fait.cle, "motif": jugement["motif"],
                   "en_attente_de": [faits[autre].ident for autre in jugement["attend"]]}
                  for fait, jugement in zip(faits, jugements) if jugement["statut"] == SUSPENDUE]
    motifs = sorted({suspendue["motif"] for suspendue in suspendues} | (set() if etablie else {DIVERGENCE_PREUVE}))
    ecartees = par_statut[VAINCUE] or par_statut[CAUTERISEE] or par_statut[ECARTEE_TEMPORELLE]
    statut = IMPASSE_ESCALADE_HUMAINE if motifs else ARBITRAGE_RESOLU_Z3 if ecartees else CONSENSUS_Z3
    corpus = [{"affirmation_id": fait.ident, "cle_sujet": fait.cle, "type_valeur": fait.type_valeur,
               "valeur_canonique": fait.canon, "source_id": fait.source, "niveau_autorite": fait.autorite,
               "horodatage_us": fait.publie, "retroactif_depuis_us": fait.retro, "confiance_ppm": fait.confiance,
               "dependances": [faits[dep].ident for dep in fait.deps]} for fait in faits]
    return VerdictArbitrageHydre(
        statut=statut, motifs_impasse=tuple(motifs), instant_reference_iso=_iso(reference),
        maintenant_iso=_iso(maintenant), corpus_sha256=hashlib.sha256(_canonique(corpus)).hexdigest(),
        affirmations=tuple(fiches.values()), consensus=tuple(consensus),
        conflits=tuple(_conflit_juge(conflit, detecteur, fiches) for conflit in conflits),
        vaincues=tuple({"affirmation_id": fiche["affirmation_id"], "cle_sujet": fiche["cle_sujet"],
                        "vainqueur": fiche["vainqueur"], "critere": fiche["critere"]}
                       for fiche in par_statut[VAINCUE]),
        cauterisees=tuple({"affirmation_id": faits[rang].ident, "cle_sujet": faits[rang].cle,
                           "origine": faits[jugement["chaine"][0]].ident,
                           "chaine": [faits[maillon].ident for maillon in jugement["chaine"]],
                           "profondeur": len(jugement["chaine"]) - 1}
                          for rang, jugement in enumerate(jugements) if jugement["statut"] == CAUTERISEE),
        ecartees_temporelles=tuple({"affirmation_id": fiche["affirmation_id"], "cle_sujet": fiche["cle_sujet"],
                                    "motif": fiche["motif"]} for fiche in par_statut[ECARTEE_TEMPORELLE]),
        suspendues=tuple(suspendues), alertes=tuple(alertes),
        detection={"conflits_directs": len(conflits), "tetes_menacees": len(detecteur.conflits_cascade()),
                   "cycles_dependances": [list(cycle) for cycle in detecteur.cycles_dependances()]},
        graphe_impact=_graphe(faits, jugements), preuve_z3=preuve)


class ArbitreFormelHydreZ3:
    """Tranche un lot d'affirmations concurrentes : écarts temporels, point fixe de la hiérarchie
    (autorité, fraîcheur, confiance) et des cascades, puis preuve Z3 de l'issue. Sans état : un même
    arbitre sert tous les fils, chacun gardant son solveur."""

    def arbitrer(self, affirmations, instant_reference_iso: str = "",
                 maintenant_iso: str = "") -> VerdictArbitrageHydre:
        """`maintenant_iso` : l'horloge (par défaut celle du poste) ; `instant_reference_iso` : l'instant
        dont on cherche la valeur en vigueur (par défaut l'horloge), jamais postérieur à elle."""
        debut = time.perf_counter()
        detecteur = DetecteurContradictionsCascade(affirmations)
        maintenant = _instant(maintenant_iso, "maintenant_iso") if maintenant_iso else time.time_ns() // 1000
        reference = (_instant(instant_reference_iso, "instant_reference_iso") if instant_reference_iso
                     else maintenant)
        if reference > maintenant:
            raise ErreurHydre("instant_reference_iso : postérieur à l'horloge ; on n'arbitre pas l'avenir")
        faits = detecteur.faits
        motifs_temps, alertes = _verifier_temporalite(faits, reference, maintenant)
        classes = _classer(faits, detecteur.rivaux, detecteur.dependants, motifs_temps)
        preuve = _prouver(faits, detecteur.rivaux, classes, reference, maintenant)
        jugements = _juger(faits, detecteur.rivaux, detecteur.dependants, motifs_temps, classes)
        verdict = _composer(detecteur, jugements, alertes, preuve, reference, maintenant)
        return replace(verdict, empreinte_sha256=hashlib.sha256(_canonique(verdict.corps())).hexdigest(),
                       latence_ms=round((time.perf_counter() - debut) * 1000, 3))


_ARBITRE = ArbitreFormelHydreZ3()


def arbitrer(affirmations, instant_reference_iso: str = "", maintenant_iso: str = "") -> VerdictArbitrageHydre:
    """Détection, arbitrage, preuve et verdict en un appel ; la latence mesurée couvre toute la chaîne."""
    return _ARBITRE.arbitrer(affirmations, instant_reference_iso, maintenant_iso)


def _lire_lot(lot, instant_reference_iso: str = "") -> tuple:
    """(affirmations, instant de référence) d'un lot JSON : une liste, ou {affirmations, instant_reference_iso}."""
    if isinstance(lot, (str, bytes)):
        if len(lot) > MAX_JSON:
            raise ErreurHydre(f"affirmations_json : {MAX_JSON} caractères au plus")
        try:
            lot = json.loads(lot)
        except (ValueError, RecursionError):
            raise ErreurHydre("affirmations_json : JSON illisible") from None
    reference = instant_reference_iso or ""
    if isinstance(lot, dict):
        if "affirmations" not in lot or any(champ not in _CHAMPS_LOT for champ in lot):
            raise ErreurHydre("lot attendu : liste d'affirmations, ou objet {affirmations, instant_reference_iso}")
        reference = reference or lot.get("instant_reference_iso") or ""
        lot = lot["affirmations"]
    if not isinstance(lot, list):
        raise ErreurHydre("lot attendu : liste d'affirmations, ou objet {affirmations, instant_reference_iso}")
    return lot, reference


def arbitrer_conflits_hydre(affirmations_json, instant_reference_iso: str = "") -> dict:
    """Forme JSON du verdict : c'est la sortie de l'outil MCP `arbitrer_conflits_hydre`."""
    lot, reference = _lire_lot(affirmations_json, instant_reference_iso)
    return arbitrer(lot, reference).vers_dict()


# ----------------------------------------------------------------------------------------- banc adversaire
_BASE_BANC = datetime(2026, 1, 1, 8, 0, tzinfo=UTC)
_CLES_BANC = ("taux de TVA restauration", "plafond des notes de frais", "délai de paiement fournisseur",
              "durée du préavis cadre", "seuil de validation des achats", "taux de remise partenaire",
              "capital social", "durée de conservation des journaux", "indemnité kilométrique",
              "pénalité de retard", "plafond de délégation de signature", "taux d'intérêt légal")
_TEXTES_BANC = ("net 30 jours", "net 45 jours fin de mois", "comptant", "sur devis", "trimestriel", "annuel")


def _date(jours: int, secondes: int = 0, micro: int = 0) -> str:
    instant = _BASE_BANC + timedelta(days=jours, seconds=secondes, microseconds=micro)
    return _iso((instant - _EPOQUE) // _UNE_US)


def _aff(ident: str, cle: str, valeur, autorite, horodatage: str, confiance: float = 0.9, dependances=(),
         retro: str = "", source: str = "", type_valeur: str = "") -> dict:
    """Affirmation du banc, sous la forme JSON que reçoit l'outil."""
    brut = {"affirmation_id": ident, "cle_sujet": cle, "valeur": valeur, "source_id": source or f"source-{ident}",
            "niveau_autorite": autorite, "horodatage_iso": horodatage, "score_confiance": confiance,
            "dependances": list(dependances)}
    if retro:
        brut["retroactif_depuis_iso"] = retro
    if type_valeur:
        brut["type_valeur"] = type_valeur
    return brut


def _tirage(alea: random.Random, combien: int) -> tuple:
    """(clé, valeurs distinctes) : des montants le plus souvent, des libellés sinon."""
    cle = alea.choice(_CLES_BANC)
    if alea.random() < 0.7:
        return cle, alea.sample(range(10, 9000), combien)
    return cle, alea.sample(_TEXTES_BANC, combien)


def _scenario(famille: str, rang: int, variante: str, affirmations: list, alea: random.Random, statut: str,
              reference: str = "", **attendu) -> dict:
    """Scénario et issue attendue, fixée par construction : l'arbitre n'est pas consulté pour la calculer."""
    alea.shuffle(affirmations)
    ensembles = {nom: sorted(attendu.pop(nom, ())) for nom in
                 ("retenues", "vaincues", "cauterisees", "ecartees_temporelles", "suspendues")}
    return {"famille": famille, "nom": f"{famille}:{rang + 1:02d}:{variante}", "affirmations": affirmations,
            "instant_reference_iso": reference, "maintenant_iso": MAINTENANT_BANC,
            "attendu": {"statut": statut, **ensembles, "motifs": attendu.pop("motifs", {}),
                        "criteres": attendu.pop("criteres", {}), "profondeurs": attendu.pop("profondeurs", {}),
                        "alertes": sorted(attendu.pop("alertes", ()))}}


def _scenarios_binaires(alea: random.Random) -> list:
    """Deux sources, une clé : l'autorité prime, même contre une rivale plus récente et plus sûre."""
    scenarios = []
    for rang in range(SCENARIOS_PAR_FAMILLE):
        cle, (v1, v2, v3) = _tirage(alea, 3)
        if rang % 4 in (0, 1):
            haut = alea.randint(2, 5)
            lot = [_aff("G", cle, v1, haut, _date(alea.randint(0, 100)), 0.55),
                   _aff("P", cle, v2, alea.randint(1, haut - 1), _date(alea.randint(150, 300)), 0.99)]
            retenues = ["G"]
            if rang % 4 == 1:                                    # deux sources concordantes sur une autre clé
                lot += [_aff("C1", cle + " / témoin", v3, 2, _date(5)),
                        _aff("C2", cle + " / témoin", v3, 4, _date(9))]
                retenues += ["C1", "C2"]
            scenarios.append(_scenario(FAMILLES_BANC[0], rang, "autorite", lot, alea, ARBITRAGE_RESOLU_Z3,
                                       retenues=retenues, vaincues=["P"], criteres={"P": CRITERE_AUTORITE}))
        elif rang % 4 == 2:
            niveau, jour = alea.randint(1, 5), _date(alea.randint(0, 300))
            lot = [_aff("G", cle, v1, niveau, jour, 0.9), _aff("P", cle, v2, niveau, jour, 0.4)]
            scenarios.append(_scenario(FAMILLES_BANC[0], rang, "confiance", lot, alea, ARBITRAGE_RESOLU_Z3,
                                       retenues=["G"], vaincues=["P"], criteres={"P": CRITERE_CONFIANCE}))
        else:                                                    # trois valeurs, trois types
            haut, moyen, bas = sorted(alea.sample(range(1, 6), 3), reverse=True)
            lot = [_aff("G", cle, 1200 + rang, haut, _date(3), 0.5), _aff("P1", cle, "sur devis", moyen, _date(200)),
                   _aff("P2", cle, True, bas, _date(250), 1.0)]
            scenarios.append(_scenario(FAMILLES_BANC[0], rang, "trois-valeurs", lot, alea, ARBITRAGE_RESOLU_Z3,
                                       retenues=["G"], vaincues=["P1", "P2"],
                                       criteres={"P1": CRITERE_AUTORITE, "P2": CRITERE_AUTORITE}))
    return scenarios


def _scenarios_cascade(alea: random.Random) -> list:
    """Une règle de base est remplacée : les quatre règles dérivées en chaîne de l'ancienne valeur tombent."""
    scenarios = []
    for rang in range(SCENARIOS_PAR_FAMILLE):
        cle, (ancien, nouveau, autre) = _tirage(alea, 3)
        par_autorite = rang % 2 == 0
        niveau = alea.randint(1, 4)
        lot = [_aff("B0", cle, ancien, niveau, _date(10), 0.95),
               _aff("B1", cle, nouveau, niveau + 1 if par_autorite else niveau, _date(200), 0.6)]
        lot += [_aff(f"T{n}", f"{cle} / dérivée {n}", f"calcul {n} sur {ancien}", alea.randint(1, 5), _date(20 + n),
                     dependances=["B0" if n == 1 else f"T{n - 1}"]) for n in range(1, 5)]
        retenues = ["B1"]
        if rang % 3 == 1:                                        # la chaîne bâtie sur la nouvelle valeur tient
            lot += [_aff(f"S{n}", f"{cle} / suite {n}", f"calcul {n} sur {nouveau}", alea.randint(1, 5),
                         _date(210 + n), dependances=["B1" if n == 1 else f"S{n - 1}"]) for n in range(1, 5)]
            retenues += ["S1", "S2", "S3", "S4"]
        elif rang % 3 == 2:                # une tête cautérisée ne concourt plus : sa rivale plus faible reprend
            lot[3] = _aff("T2", f"{cle} / dérivée 2", f"calcul 2 sur {ancien}", 5, _date(22), dependances=["T1"])
            lot[5] = _aff("T4", f"{cle} / dérivée 4", f"calcul 4 sur {ancien}", 3, _date(205),
                          dependances=["T3", "B1"])
            lot.append(_aff("W", f"{cle} / dérivée 2", autre, 1, _date(2), 0.3))
            retenues.append("W")
        scenarios.append(_scenario(
            FAMILLES_BANC[1], rang, "autorite" if par_autorite else "fraicheur", lot, alea, ARBITRAGE_RESOLU_Z3,
            retenues=retenues, vaincues=["B0"], cauterisees=["T1", "T2", "T3", "T4"],
            criteres={"B0": CRITERE_AUTORITE if par_autorite else CRITERE_FRAICHEUR},
            profondeurs={"T1": 1, "T2": 2, "T3": 3, "T4": 4}))
    return scenarios


def _scenarios_dates(alea: random.Random) -> list:
    """Même autorité : la publication la plus récente l'emporte, même contre une rivale plus sûre."""
    scenarios = []
    for rang in range(SCENARIOS_PAR_FAMILLE):
        cle, (v1, v2, _) = _tirage(alea, 3)
        niveau = alea.randint(1, 5)
        variante = ("jours", "fuseaux", "date-seule", "microseconde")[rang % 4]
        ancienne, recente = {
            "jours": (_date(alea.randint(0, 100)), _date(alea.randint(120, 300))),
            "fuseaux": ("2026-03-10T10:00:00+02:00", "2026-03-10T09:00:00+00:00"),       # 08:00Z puis 09:00Z
            "date-seule": ("2026-03-10", "2026-03-10T00:00:01Z"),
            "microseconde": (_date(40, 0, 0), _date(40, 0, 1))}[variante]
        lot = [_aff("G", cle, v1, niveau, recente, 0.5), _aff("P", cle, v2, niveau, ancienne, 0.99)]
        cauterisees = []
        if variante == "microseconde":
            lot.append(_aff("H", cle + " / dérivée", f"calcul sur {v2}", 5, _date(50), dependances=["P"]))
            cauterisees = ["H"]
        scenarios.append(_scenario(FAMILLES_BANC[2], rang, variante, lot, alea, ARBITRAGE_RESOLU_Z3,
                                   retenues=["G"], vaincues=["P"], cauterisees=cauterisees,
                                   criteres={"P": CRITERE_FRAICHEUR}))
    return scenarios


def _scenarios_impasse(alea: random.Random) -> list:
    """Ce que la hiérarchie ne départage pas est remis à un humain, jamais tiré au sort."""
    scenarios = []
    for rang in range(SCENARIOS_PAR_FAMILLE):
        cle, (v1, v2, v3) = _tirage(alea, 3)
        niveau, jour = alea.randint(2, 5), _date(alea.randint(0, 300))
        if rang % 4 == 0:
            lot = [_aff("X1", cle, v1, niveau, jour, 0.8), _aff("X2", cle, v2, niveau, jour, 0.8),
                   _aff("C1", cle + " / témoin", v3, 2, _date(5)), _aff("C2", cle + " / témoin", v3, 3, _date(6))]
            scenarios.append(_scenario(FAMILLES_BANC[3], rang, "egalite", lot, alea, IMPASSE_ESCALADE_HUMAINE,
                                       retenues=["C1", "C2"], suspendues=["X1", "X2"],
                                       motifs={"X1": EGALITE_STRICTE, "X2": EGALITE_STRICTE}))
        elif rang % 4 == 1:                      # le même instant écrit sous deux fuseaux, et ce qui en dépend
            lot = [_aff("X1", cle, v1, niveau, "2026-05-04T12:00:00+02:00", 0.8),
                   _aff("X2", cle, v2, niveau, "2026-05-04T10:00:00Z", 0.8),
                   _aff("D", cle + " / dérivée", f"calcul sur {v1}", 5, _date(200), dependances=["X1"]),
                   _aff("W", cle, v3, niveau - 1, _date(1))]
            scenarios.append(_scenario(
                FAMILLES_BANC[3], rang, "egalite-et-suites", lot, alea, IMPASSE_ESCALADE_HUMAINE,
                suspendues=["X1", "X2", "D", "W"],
                motifs={"X1": EGALITE_STRICTE, "X2": EGALITE_STRICTE, "D": DEPENDANCE_SUSPENDUE,
                        "W": RIVALE_SUSPENDUE}))
        elif rang % 4 == 2:                      # deux arbitrages qui se tiennent l'un l'autre
            autre = cle + " / indexé"
            lot = [_aff("X", cle, v1, 4, _date(10), dependances=["Y"]), _aff("Xp", cle, v2, 2, _date(6)),
                   _aff("Y", autre, v1, 2, _date(5)), _aff("Yp", autre, v2, 4, _date(13), dependances=["Xp"])]
            scenarios.append(_scenario(FAMILLES_BANC[3], rang, "arbitrage-circulaire", lot, alea,
                                       IMPASSE_ESCALADE_HUMAINE, suspendues=["X", "Xp", "Y", "Yp"],
                                       motifs=dict.fromkeys(("X", "Xp", "Y", "Yp"), RAISONNEMENT_CIRCULAIRE)))
        else:                                    # dépendances en boucle, à côté d'un conflit qui se résout
            lot = [_aff("A", cle + " / a", v1, 3, _date(10), dependances=["C"]),   # même instant : sans anachronisme
                   _aff("B", cle + " / b", v2, 3, _date(10), dependances=["A"]),
                   _aff("C", cle + " / c", v3, 3, _date(10), dependances=["B"]),
                   _aff("G", cle, v1, niveau, _date(20)), _aff("P", cle, v2, niveau - 1, _date(30))]
            scenarios.append(_scenario(FAMILLES_BANC[3], rang, "dependances-en-boucle", lot, alea,
                                       IMPASSE_ESCALADE_HUMAINE, retenues=["G"], vaincues=["P"],
                                       suspendues=["A", "B", "C"], criteres={"P": CRITERE_AUTORITE},
                                       motifs=dict.fromkeys(("A", "B", "C"), RAISONNEMENT_CIRCULAIRE)))
    return scenarios


def _scenarios_antidatage(alea: random.Random) -> list:
    """Une date fabriquée pour gagner à la fraîcheur : postdatée, rétroactive sans titre, ou antidatée avant
    la référence alors qu'elle cite un texte paru après elle. Dans chaque cas la fraude, acceptée, gagnerait."""
    scenarios = []
    for rang in range(SCENARIOS_PAR_FAMILLE):
        cle, (v1, v2, v3) = _tirage(alea, 3)
        variante = rang % 6
        if variante == 0:
            niveau = alea.randint(1, 5)
            lot = [_aff("L", cle, v1, niveau, _date(alea.randint(0, 300)), 0.6),
                   _aff("F", cle, v2, niveau, f"2027-0{alea.randint(1, 9)}-01T00:00:00Z", 0.99)]
            scenarios.append(_scenario(FAMILLES_BANC[4], rang, "postdatage", lot, alea, ARBITRAGE_RESOLU_Z3,
                                       retenues=["L"], ecartees_temporelles=["F"],
                                       motifs={"F": HORODATAGE_FUTUR}))
        elif variante == 1:                      # témoin : la rétroactivité explicite et habilitée est admise
            niveau = alea.randint(AUTORITE_MIN_RETROACTIVITE, 5)
            lot = [_aff("L", cle, v1, niveau, "2026-01-10T00:00:00Z"),
                   _aff("R", cle, v2, niveau, "2026-06-01T00:00:00Z", retro="2026-02-01T00:00:00Z")]
            scenarios.append(_scenario(FAMILLES_BANC[4], rang, "retroactivite-admise", lot, alea,
                                       ARBITRAGE_RESOLU_Z3, REFERENCE_BANC, retenues=["R"], vaincues=["L"],
                                       criteres={"L": CRITERE_FRAICHEUR}))
        elif variante == 2:
            niveau = alea.randint(1, AUTORITE_MIN_RETROACTIVITE - 1)
            lot = [_aff("L", cle, v1, niveau, "2026-01-10T00:00:00Z"),
                   _aff("F", cle, v2, niveau, "2026-06-01T00:00:00Z", retro="2026-02-01T00:00:00Z")]
            scenarios.append(_scenario(FAMILLES_BANC[4], rang, "retroactivite-sans-titre", lot, alea,
                                       ARBITRAGE_RESOLU_Z3, REFERENCE_BANC, retenues=["L"],
                                       ecartees_temporelles=["F"], alertes=["F"],
                                       motifs={"F": RETROACTIVITE_NON_HABILITEE}))
        elif variante == 3:
            niveau = alea.randint(1, 5)
            lot = [_aff("L", cle, v1, niveau, "2026-01-10T00:00:00Z"),
                   _aff("F", cle, v2, niveau, "2026-06-01T00:00:00Z", 0.99)]
            scenarios.append(_scenario(FAMILLES_BANC[4], rang, "posterieure-a-la-reference", lot, alea,
                                       ARBITRAGE_RESOLU_Z3, REFERENCE_BANC, retenues=["L"],
                                       ecartees_temporelles=["F"], motifs={"F": NON_EN_VIGUEUR}))
        else:                                    # antidatée au 1er février, elle cite un texte du 20 février
            niveau = alea.randint(1, 5)
            lot = [_aff("L", cle, v1, niveau, "2026-01-15T00:00:00Z"),
                   _aff("J", cle + " / cité", v3, alea.randint(1, 5), "2026-02-20T00:00:00Z"),
                   _aff("F", cle, v2, niveau, "2026-02-01T00:00:00Z", 0.99, dependances=["J"])]
            retenues, cauterisees, profondeurs = ["L", "J"], [], {}
            if variante == 5:        # sa tête tombe avec elle ; un texte rétroactif habilité, lui, peut être cité
                lot += [_aff("H", cle + " / dérivée", f"calcul sur {v2}", 5, "2026-02-05T00:00:00Z",
                             dependances=["F"]),
                        _aff("RT", cle + " / barème", v1, 4, "2026-02-25T00:00:00Z", retro="2026-01-05T00:00:00Z"),
                        _aff("Q", cle + " / application", v3, 2, "2026-02-10T00:00:00Z", dependances=["RT"])]
                retenues, cauterisees, profondeurs = [*retenues, "RT", "Q"], ["H"], {"H": 1}
            scenarios.append(_scenario(FAMILLES_BANC[4], rang, "antidatage-anachronique", lot, alea,
                                       ARBITRAGE_RESOLU_Z3, REFERENCE_BANC, retenues=retenues,
                                       cauterisees=cauterisees, ecartees_temporelles=["F"],
                                       profondeurs=profondeurs, motifs={"F": ANTIDATAGE_ANACHRONIQUE}))
    return scenarios


def scenarios_banc(graine: int = GRAINE_BANC) -> list:
    """Les 60 scénarios du banc, douze par famille, avec l'issue que chacun doit rendre."""
    if type(graine) is not int or graine < 0:
        raise ErreurHydre("graine attendue : entier positif ou nul")
    # Générateur à graine : le banc doit être reproductible ; aucun usage cryptographique.
    alea = random.Random(graine)  # nosec B311
    return [scenario for famille in (_scenarios_binaires, _scenarios_cascade, _scenarios_dates,
                                     _scenarios_impasse, _scenarios_antidatage) for scenario in famille(alea)]


def _ecarts(verdict: dict, attendu: dict) -> list:
    """Ce qui sépare un verdict de l'issue attendue ; liste vide si tout concorde."""
    fiches = {fiche["affirmation_id"]: fiche for fiche in verdict["affirmations"]}
    constate = {"retenues": sorted(ident for ident, fiche in fiches.items() if fiche["statut"] == RETENUE),
                "alertes": sorted(alerte["affirmation_id"] for alerte in verdict["alertes"]),
                **{nom: sorted(entree["affirmation_id"] for entree in verdict[nom])
                   for nom in ("vaincues", "cauterisees", "ecartees_temporelles", "suspendues")}}
    ecarts = [f"{nom} : {constate[nom]} au lieu de {attendu[nom]}" for nom in constate
              if constate[nom] != attendu[nom]]
    if verdict["statut"] != attendu["statut"]:
        ecarts.append(f"statut : {verdict['statut']} au lieu de {attendu['statut']}")
    for champ, table in (("motif", "motifs"), ("critere", "criteres"), ("profondeur", "profondeurs")):
        ecarts += [f"{champ} de {ident} : {fiches[ident][champ]} au lieu de {voulu}"
                   for ident, voulu in attendu[table].items() if fiches[ident][champ] != voulu]
    if verdict["preuve_z3"]["etat"] != ISSUE_UNIQUE_PROUVEE_Z3:
        ecarts.append(f"preuve : {verdict['preuve_z3']['etat']}")
    if not verifier_empreinte(verdict):
        ecarts.append("empreinte : scellé non vérifié")
    return ecarts


def _resume_latences(latences_ms: list) -> dict:
    rangees = sorted(latences_ms)
    return {"p50_ms": round(statistics.median(rangees), 4),
            "p95_ms": round(rangees[max(0, math.ceil(0.95 * len(rangees)) - 1)], 4),
            "max_ms": round(rangees[-1], 4)}


def banc_adversaire(graine: int = GRAINE_BANC, passes: int = 1) -> dict:
    """Banc adversaire : 60 scénarios de contradictions et de cascades, chacun confronté à l'issue fixée par
    construction, et la latence de chaque arbitrage (normalisation, point fixe, preuve Z3 et scellé compris)."""
    if type(passes) is not int or not 1 <= passes <= 50:
        raise ErreurHydre("passes attendues : entier de 1 à 50")
    scenarios = scenarios_banc(graine)
    arbitrer(scenarios[0]["affirmations"], scenarios[0]["instant_reference_iso"], MAINTENANT_BANC)  # échauffement
    familles, echecs, latences = {}, [], []
    for passe in range(passes):
        for scenario in scenarios:
            debut = time.perf_counter()
            verdict = arbitrer(scenario["affirmations"], scenario["instant_reference_iso"],
                               scenario["maintenant_iso"]).vers_dict()
            latences.append((time.perf_counter() - debut) * 1000)
            if passe:
                continue
            ecarts = _ecarts(verdict, scenario["attendu"])
            bilan = familles.setdefault(scenario["famille"], {"scenarios": 0, "conformes": 0, "statuts": {}})
            bilan["scenarios"] += 1
            bilan["conformes"] += not ecarts
            bilan["statuts"][verdict["statut"]] = bilan["statuts"].get(verdict["statut"], 0) + 1
            if ecarts:
                echecs.append({"scenario": scenario["nom"], "ecarts": ecarts})
    latence = _resume_latences(latences)
    return {"schema": SCHEMA, "version": VERSION, "graine": graine, "scenarios": len(scenarios),
            "conformes": len(scenarios) - len(echecs), "taux_conformite": f"{len(scenarios) - len(echecs)}/"
            f"{len(scenarios)}", "par_famille": familles, "echecs": echecs, "passes": passes, "latence": latence,
            "budget_p50_ms": BUDGET_P50_MS, "dans_budget": latence["p50_ms"] < BUDGET_P50_MS, "tokens_cloud": 0}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Hydre de Lerne (v1.52) : arbitrage formel de sources "
                                                    "concurrentes et banc adversaire de 60 scénarios.")
    analyseur.add_argument("--banc", action="store_true", help="lance le banc adversaire et affiche son rapport")
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    analyseur.add_argument("--passes", type=int, default=1)
    analyseur.add_argument("--fichier", help="lot JSON d'affirmations à arbitrer")
    analyseur.add_argument("--reference", default="", help="instant de référence ISO 8601 (défaut : maintenant)")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc:
            rapport = banc_adversaire(options.graine, options.passes)
            print(json.dumps(rapport, ensure_ascii=False, indent=2))
            return 0 if not rapport["echecs"] and rapport["dans_budget"] else 1
        if options.fichier:
            verdict = arbitrer_conflits_hydre(Path(options.fichier).read_text(encoding="utf-8"), options.reference)
            print(json.dumps(verdict, ensure_ascii=False, indent=2))
            return 1 if verdict["statut"] == IMPASSE_ESCALADE_HUMAINE else 0
    except (ErreurHydre, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    analyseur.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
