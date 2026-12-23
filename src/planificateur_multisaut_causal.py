"""Moteur de raisonnement multi-sauts causal (étape 59, v1.48) : deuxième étape de la Symphonie N°6.

Une question comme « Quel est le taux de TVA applicable au siège du fournisseur du projet Orion ? » n'a sa réponse
dans aucun passage : un document nomme le fournisseur, un autre son siège, un troisième le taux. Ce module relie
ces documents maillon par maillon, sans modèle, et ne rend une conclusion que si toute la chaîne est sourcée et
que Z3 n'y trouve ni contradiction ni exception.

Chaîne de traitement
--------------------
1. Plan (`PlanMultiSaut`). La requête est lue comme une suite de compléments emboîtés. Son entité nommée la plus
   profonde (la dernière) est l'ancre ; les groupes de mots pleins qui la précèdent sont les jalons, résolus de
   l'ancre vers la question : « fournisseur », puis « siège », puis « TVA applicable », puis « taux ». Le mot qui
   qualifie l'ancre (« projet » Orion) est un jalon facultatif, les nombres de la requête (« 2026 ») sont des
   contraintes que la prémisse finale doit porter. Si la requête nomme plusieurs entités, chacune est essayée
   comme ancre, la plus profonde d'abord.
2. Faits. Chaque passage rend ses phrases ; chaque tableau (Markdown ou grille alignée, lu par l'étape 58) rend
   ses cellules, une par couple (ligne, colonne), avec leurs coordonnées dans le `TableauStructure2D`. Un passage
   certifié de l'étape 58 (« [Tableau T | Ligne: L | Colonne: C] = valeur ») est relu comme une cellule.
3. Recherche (`SautCausal`). Un saut part d'une entité-pont, retient une prémisse qui la nomme et qui porte le
   jalon attendu, et en tire le pont suivant : une autre entité nommée de la phrase, ou la valeur de la cellule.
   Une prémisse peut résoudre plusieurs jalons d'un coup. La recherche est en profondeur, dans un ordre fixe
   (jalons résolus, mots communs, ordre du corpus), bornée par `max_sauts` et par un plafond d'explorations.
   Un pont qui ramène à une entité déjà visitée est un cycle : il est écarté et consigné. Si un maillon manque,
   la recherche s'arrête sur CHAINE_INCOMPLETE_MAILLON_MANQUANT, sans appel à Z3 et sans conclusion.
4. Preuve Z3. La chaîne complète est remise au compilateur de l'étape 55 avec ses riverains : les autres phrases
   du corpus qui nomment le pont d'un saut et portent son jalon, et la phrase dérogatoire qui suit une prémisse
   (« Toutefois, ce taux... »). Un conflit prouvé UNSAT qui touche un saut, ou une exception qui déroge à un
   saut, rend CHAINE_CONTREDITE_Z3 ; une cellule que l'étape 58 a prouvée fausse aussi.
5. Certificat (`ResultatMultiSautCertifie`). Chaque saut porte le SHA-256 de son passage (ou de sa cellule), sa
   provenance exacte et une empreinte chaînée sur le saut précédent ; le résultat entier est scellé SHA-256.

Limites assumées : la lecture est lexicale. Un jalon est reconnu à ses mots (racine, concept de l'étape 52 ou
préfixe commun), une entité à sa majuscule ; « son fournisseur » sans nom, un génitif anglais (« Orion's
supplier ») ou un complément placé après l'ancre (« ... du projet Orion en France ») ne sont pas résolus et
rendent un maillon manquant plutôt qu'une réponse. Une exception qui ne reprend aucun mot de la règle et n'en est
pas la phrase suivante n'est pas vue. Le certificat prouve que la chaîne est continue, sourcée et sans
contradiction entre les propositions extraites, pas que les passages disent vrai.

    python -m src.planificateur_multisaut_causal --requete "..." --passage "..." --passage "..."
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/planificateur_multisaut_causal.py »
    sys.path.insert(0, str(RACINE_PROJET))

from src import compilateur_graphe_preuves as compilateur
from src import memoire_prospective_lacunes as lacunes
from src import parseur_tableaux_z3 as tableaux

VERSION = "1.48"
SCHEMA = "usine-gnj/planificateur-multisaut/1"
CERTIFIEE = "CHAINE_COMPLETE_CERTIFIEE"
MAILLON_MANQUANT = "CHAINE_INCOMPLETE_MAILLON_MANQUANT"
CONTREDITE = "CHAINE_CONTREDITE_Z3"
STATUTS = (CERTIFIEE, MAILLON_MANQUANT, CONTREDITE)
PREMISSE_INTROUVABLE, PONT_ABSENT, CYCLE_DETECTE = "PREMISSE_INTROUVABLE", "PONT_ABSENT", "CYCLE_DETECTE"
MAX_SAUTS_ATTEINT, EXPLORATION_BORNEE = "MAX_SAUTS_ATTEINT", "EXPLORATION_BORNEE"
ARRETS = (PREMISSE_INTROUVABLE, PONT_ABSENT, CYCLE_DETECTE, MAX_SAUTS_ATTEINT, EXPLORATION_BORNEE)
CONTRADICTION, EXCEPTION, ANOMALIE_TABLEAU = "CONTRADICTION", "EXCEPTION", "ANOMALIE_TABLEAU"
NATURES = (CONTRADICTION, EXCEPTION, ANOMALIE_TABLEAU)
NON_EVALUE = "NON_EVALUE"
PONT, CONCLUSION = "PONT", "CONCLUSION"
PHRASE, CELLULE = "phrase", "cellule"
MAX_SAUTS_DEFAUT = 5
MAX_SAUTS_LIMITE = 8
MAX_ANCRES = 3
MAX_EXPLORATIONS = 4000
MAX_CONCURRENTES = 3
MAX_CYCLES = 16
MAX_CYCLES_VUS = 256
MAX_REQUETE = lacunes.MAX_REQUETE
MAX_PASSAGES = lacunes.MAX_PASSAGES
MAX_CARACTERES = lacunes.MAX_CARACTERES
BUDGET_LATENCE_MS = 12.0
HORS_SCELLE = ("certificat", "latence_ms", "budget_latence_ms", "dans_budget_latence")


class ErreurPlanification(ValueError):
    """Requête, passages ou plafond de sauts refusés : rien n'est déduit d'une entrée hors bornes."""


# ------------------------------------------------------------------------------------------------- lecture des mots

PLEIN, VIDE, NOMBRE, COUPE = "PLEIN", "VIDE", "NOMBRE", "COUPE"
_VIDES = lacunes.MOTS_VIDES | lacunes.INTERROGATIFS
_RE_JETON = re.compile(r"[^\W_]+(?:-[^\W_]+)*|[.,;:?!()«»\"“”]")
_RE_CELLULE = re.compile(r"^\[Tableau (?P<tableau>.+?) \| Ligne: (?P<ligne>.+?) \| Colonne: (?P<colonne>.+?)\]"
                         r" = (?P<reste>.*)$")
_RE_VALEUR = re.compile(r"^(?P<valeur>.*?)(?: \((?:ANOMALIE_ARITHMETIQUE_Z3|Total|Sous-total|Solde|Montant|Note)"
                        r"\b.*)?$")
_RE_NUMERIQUE = re.compile(r"^[+\-−–(]?\s*(?:€|\$|£)?\s*\d")
_RE_TABULAIRE = re.compile(r"(?m)^[ \t]*\|.*\|[ \t]*$|\t|\S {2,}\S.*\n.*\S {2,}\S")
_RE_SUITE = re.compile(r"\W*(?:par (?:derogation|exception)|toutefois|cependant|neanmoins|en revanche|sauf|"
                       r"however|nevertheless|nonetheless|except)\b")
_ROLES_LUS = (tableaux.VALEUR, tableaux.TEXTE, tableaux.LIBELLE)


class _Mot(NamedTuple):
    forme: str   # telle qu'écrite, accents compris
    bas: str     # sans diacritiques, en minuscules
    cle: str     # clé de comparaison (concept de l'étape 52 ou racine) ; vide hors mot plein
    genre: str
    propre: bool  # candidat nom propre : majuscule, ni sigle de concept, ni mois, ni unité


_SEPARATEUR = _Mot("", "", "", COUPE, False)


class _Entite(NamedTuple):
    nom: str
    jetons: frozenset


class _Fait(NamedTuple):
    rang: int
    texte: str
    source: str
    sha256: str
    cles: frozenset
    entites: tuple   # entités que le fait nomme : un pont l'atteint par l'une d'elles
    ponts: tuple     # entités vers lesquelles le fait peut conduire
    provenance: dict
    genre: str
    valeur: str | None
    statut: str
    suite: bool      # phrase qui s'ouvre sur un marqueur de dérogation
    passage: int
    phrase: int


class _Pas(NamedTuple):
    fait: _Fait
    pont: _Entite | None
    debut: int
    fin: int
    suivant: _Entite | None


_LOCUTIONS = frozenset(mot for _, mot in lacunes._RE_LOCUTIONS)


def _locution(texte: str, mot: str) -> str:
    """La locution telle qu'écrite (« chiffre d'affaires ») derrière le mot unique qui la remplace."""
    bas = lacunes._normaliser(texte).lower()
    if len(bas) == len(texte):
        for motif, fondu in lacunes._RE_LOCUTIONS:
            trouve = motif.search(bas) if fondu == mot else None
            if trouve:
                return texte[trouve.start():trouve.end()]
    return mot


@lru_cache(maxsize=8192)
def _lire(texte: str) -> tuple:
    """Les mots d'une phrase, d'un libellé ou d'une requête, dans l'ordre : pleins, vides, nombres, ponctuation.
    Les locutions de concept de l'étape 52 (« chiffre d'affaires ») sont fondues en un mot ; un mot composé n'est
    scindé que s'il porte un mot vide (« est-il », pas « Saint-Étienne » ni « X-200 »)."""
    originaux = {}
    for forme in _RE_JETON.findall(texte):
        originaux.setdefault(lacunes._normaliser(forme).lower(), forme)
    mots, apres_nombre = [], False
    for brut in _RE_JETON.findall(lacunes._fondre(texte)):
        if not brut[0].isalnum():
            mots.append(_SEPARATEUR)
            apres_nombre = False
            continue
        parties = brut.split("-") if "-" in brut else (brut,)
        if len(parties) > 1 and not any(partie.lower() in _VIDES for partie in parties):
            parties = (brut,)
        for forme in parties:
            bas = forme.lower()
            if forme.isdigit():
                mots.append(_Mot(forme, bas, bas, NOMBRE, False))
                apres_nombre = True
                continue
            sigle = lacunes._SIGLES.get(forme)
            mot = sigle or bas
            if len(mot) < 2 or mot in _VIDES:
                mots.append(_Mot(forme, bas, "", VIDE, False))
            else:
                propre = (forme[0].isupper() and sigle is None and mot not in lacunes._CONCEPT_DE
                          and mot not in lacunes.NON_PROPRES and not (apres_nombre and len(mot) <= 3))
                ecrit = originaux.get(bas) or (_locution(texte, bas) if bas in _LOCUTIONS else forme)
                mots.append(_Mot(ecrit, bas, compilateur._cle(mot), PLEIN, propre))
            apres_nombre = False
    return tuple(mots)


def _series(mots: tuple, communs: frozenset) -> list:
    """[(début, fin)] des suites de noms propres. Le premier mot d'une phrase porte une majuscule de position :
    il n'est un nom propre que s'il n'est ni une amorce ni un mot écrit en minuscules ailleurs (`communs`)."""
    series, debut, premier = [], None, True
    for rang, mot in enumerate(mots):
        propre = mot.propre
        if propre and premier and (mot.bas in lacunes.AMORCES or lacunes._racine(mot.bas) in communs):
            propre = False
        if mot.genre != COUPE:
            premier = False
        if propre:
            debut = rang if debut is None else debut
        elif debut is not None:
            series.append((debut, rang))
            debut = None
    if debut is not None:
        series.append((debut, len(mots)))
    return series


def _entite(mots: tuple, debut: int, fin: int) -> _Entite:
    return _Entite(" ".join(mot.forme for mot in mots[debut:fin]), frozenset(mot.bas for mot in mots[debut:fin]))


def _entite_libelle(libelle: str) -> _Entite | None:
    """L'entité que désigne un libellé de ligne, de colonne ou une valeur textuelle de cellule : tous ses mots."""
    jetons = frozenset(mot.bas for mot in _lire(libelle) if mot.genre in (PLEIN, NOMBRE))
    return _Entite(libelle.strip(), jetons) if jetons else None


def _cles(mots: tuple) -> frozenset:
    return frozenset(mot.cle for mot in mots if mot.genre in (PLEIN, NOMBRE))


def _lies(a: _Entite, b: _Entite) -> bool:
    """Deux mentions d'une même entité : les mots de l'une sont tous dans l'autre (« Helios », « société
    Helios SA » ; pas « Helios Énergie » et « Helios Transport »)."""
    return a.jetons <= b.jetons or b.jetons <= a.jetons


def _proche(a: str, b: str) -> bool:
    """Deux clés du même mot : égales, ou l'une préfixe de l'autre (« fourni », « fournisseur »). Un nombre ne
    vaut que lui-même."""
    if a == b:
        return True
    if a[:1].isdigit() or b[:1].isdigit():
        return False
    court, long = (a, b) if len(a) <= len(b) else (b, a)
    return long.startswith(court) and (len(court) >= 5 or (len(court) == 4 and len(long) <= 6))


def _mentionne(fait: _Fait, pont: _Entite) -> bool:
    return any(_lies(entite, pont) for entite in fait.entites)


def _empreinte(objet) -> str:
    return hashlib.sha256(lacunes._canonique(objet)).hexdigest()


# -------------------------------------------------------------------------------------------------------- structures

@dataclass(frozen=True)
class JalonPlan:
    """Une relation que la requête demande de résoudre : ses mots, son rôle, et s'il peut être sauté."""

    rang: int
    termes: tuple
    role: str
    facultatif: bool = False
    cles: frozenset = field(default=frozenset(), repr=False, compare=False)

    def vers_dict(self) -> dict:
        return {"rang": self.rang, "termes": list(self.termes), "role": self.role, "facultatif": self.facultatif}


@dataclass(frozen=True)
class PlanMultiSaut:
    """Plan de dépendance : l'ancre, puis les jalons à résoudre dans l'ordre, de l'ancre vers la question."""

    requete: str
    ancre: str | None
    descripteur: tuple
    jalons: tuple
    contraintes: tuple
    max_sauts: int
    entite: _Entite | None = field(default=None, repr=False, compare=False)
    mots: frozenset = field(default=frozenset(), repr=False, compare=False)

    @property
    def sauts_prevus(self) -> int:
        """Nombre de sauts au plus : un par jalon obligatoire, moins si une prémisse en résout plusieurs."""
        return sum(1 for jalon in self.jalons if not jalon.facultatif)

    @property
    def lecture(self) -> str:
        return " → ".join([self.ancre or "∅", *(" ".join(jalon.termes) for jalon in self.jalons)])

    def vers_dict(self) -> dict:
        return {"ancre": self.ancre, "descripteur": list(self.descripteur),
                "jalons": [jalon.vers_dict() for jalon in self.jalons], "contraintes": list(self.contraintes),
                "max_sauts": self.max_sauts, "sauts_prevus": self.sauts_prevus, "lecture": self.lecture}


@dataclass(frozen=True)
class SautCausal:
    """Un maillon prouvé : du pont d'entrée au pont suivant par une prémisse sourcée."""

    rang: int
    pont_entree: str | None
    relation: tuple
    premisse: str
    pont_suivant: str | None
    source: str
    hash_sha256: str
    provenance: dict
    empreinte_maillon: str = ""

    def corps(self) -> dict:
        return {"rang": self.rang, "pont_entree": self.pont_entree, "relation": list(self.relation),
                "premisse": self.premisse, "pont_suivant": self.pont_suivant, "source": self.source,
                "hash_sha256": self.hash_sha256, "provenance": dict(self.provenance)}

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte_maillon": self.empreinte_maillon}


@dataclass(frozen=True)
class ResultatMultiSautCertifie:
    """Résultat scellé : plan, sauts prouvés, statut, conclusion, verdict Z3 et certificat SHA-256."""

    requete: str
    plan: PlanMultiSaut
    sauts: tuple
    statut: str
    conclusion: dict | None
    arret: dict | None
    verification_z3: dict
    chaines_concurrentes: tuple
    cycles_evites: tuple
    corpus: dict
    signature: str = ""
    latence_ms: float = 0.0

    @property
    def certifie(self) -> bool:
        return self.statut == CERTIFIEE

    def corps(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "tokens_cloud": 0, "requete": self.requete,
                "statut": self.statut, "plan": self.plan.vers_dict(),
                "sauts": [saut.vers_dict() for saut in self.sauts], "nombre_sauts": len(self.sauts),
                "conclusion": self.conclusion, "arret": self.arret, "verification_z3": self.verification_z3,
                "chaines_concurrentes": list(self.chaines_concurrentes),
                "cycles_evites": list(self.cycles_evites), "corpus": self.corpus}

    def vers_dict(self) -> dict:
        corps = self.corps()
        return {**corps, "certificat": _certificat(corps), "latence_ms": self.latence_ms,
                "budget_latence_ms": BUDGET_LATENCE_MS, "dans_budget_latence": self.latence_ms <= BUDGET_LATENCE_MS}


def _genese(requete: str) -> str:
    """Empreinte de départ de la chaîne : elle lie les maillons à la requête."""
    return hashlib.sha256(requete.encode("utf-8")).hexdigest()


def _chainer(precedent: str, corps: dict) -> str:
    return _empreinte({"precedent": precedent, **corps})


def _certificat(corps: dict) -> dict:
    scelle = {cle: valeur for cle, valeur in corps.items() if cle not in HORS_SCELLE}
    sauts = corps["sauts"]
    return {"algorithme": "SHA-256", "empreinte_sha256": _empreinte(scelle), "statut": corps["statut"],
            "nombre_sauts": len(sauts),
            "empreinte_chaine": sauts[-1]["empreinte_maillon"] if sauts else _genese(corps["requete"])}


def verifier_certificat(resultat: dict) -> bool:
    """Rejoue le scellé : faux si un champ scellé ou le certificat lui-même a été modifié. La latence, mesure du
    poste, n'est pas scellée."""
    try:
        return resultat["certificat"] == _certificat(resultat)
    except (KeyError, TypeError, ValueError, IndexError):
        return False


# --------------------------------------------------------------------------------------------------------------- plan

def _valider_requete(requete) -> str:
    if not isinstance(requete, str) or not requete.strip():
        raise ErreurPlanification("requete vide : une question est attendue")
    if len(requete) > MAX_REQUETE:
        raise ErreurPlanification(f"requete trop longue : {len(requete)} caractères, {MAX_REQUETE} au plus")
    return requete.strip()


def _valider_sauts(max_sauts) -> int:
    if isinstance(max_sauts, bool) or not isinstance(max_sauts, int) or not 1 <= max_sauts <= MAX_SAUTS_LIMITE:
        raise ErreurPlanification(f"max_sauts : un entier de 1 à {MAX_SAUTS_LIMITE} est attendu")
    return max_sauts


def _plans(requete: str, max_sauts: int) -> tuple:
    """Les plans de la requête, un par ancre possible, la plus profonde d'abord ; sans entité nommée, un seul
    plan sans ancre, dont le premier jalon se cherche dans tout le corpus."""
    mots = _lire(requete)
    groupes, courant, contraintes, premier = [], [], [], True
    for rang, mot in enumerate(mots):
        amorce = premier and mot.bas in lacunes.AMORCES
        if mot.genre != COUPE:
            premier = False
        if mot.genre == NOMBRE:
            if mot.bas not in contraintes:
                contraintes.append(mot.bas)
        elif mot.genre == PLEIN and not amorce:
            courant.append(rang)
        elif courant:
            groupes.append(courant)
            courant = []
    if courant:
        groupes.append(courant)
    if not groupes:
        raise ErreurPlanification("requete sans mot plein : aucune relation à résoudre")

    def plan(entite, propres, descripteur, sequence) -> PlanMultiSaut:
        jalons = tuple(JalonPlan(rang + 1, tuple(mots[r].forme for r in groupe),
                                 CONCLUSION if rang == len(sequence) - 1 else PONT, facultatif,
                                 frozenset(mots[r].cle for r in groupe))
                       for rang, (groupe, facultatif) in enumerate(sequence))
        return PlanMultiSaut(requete, entite.nom if entite else None, tuple(mots[r].forme for r in descripteur),
                             jalons, tuple(contraintes), max_sauts, entite,
                             frozenset(mots[r].bas for g in groupes for r in g if r not in propres))

    plans = []
    for debut, fin in reversed(_series(mots, frozenset())[-MAX_ANCRES:]):
        propres = range(debut, fin)
        hote = next(g for g in groupes if debut in g)
        descripteur = [r for r in hote if r not in propres]
        autres = [g for g in groupes if g is not hote][::-1]
        sequence = ([(descripteur, bool(autres))] if descripteur else []) + [(g, False) for g in autres]
        if sequence:
            plans.append(plan(_entite(mots, debut, fin), propres, descripteur, sequence))
    if not plans:
        if _series(mots, frozenset()):
            raise ErreurPlanification("requete sans relation : elle nomme une entité sans rien en demander")
        plans.append(plan(None, (), (), [(g, False) for g in groupes[::-1]]))
    return tuple(plans)


def planifier(requete: str, max_sauts: int = MAX_SAUTS_DEFAUT) -> PlanMultiSaut:
    """Le plan de dépendance de la requête, lu sur son ancre la plus profonde, sans regarder le corpus."""
    return _plans(_valider_requete(requete), _valider_sauts(max_sauts))[0]


# ------------------------------------------------------------------------------------------------------------- faits

@lru_cache(maxsize=64)
def _analyser_tableaux(texte: str):
    """(analyse de l'étape 58, passages certifiés, cellules incriminées) d'un texte qui porte un tableau, sinon
    None."""
    try:
        analyse = tableaux.ParseurTableauxZ3().analyser(texte)
    except tableaux.ErreurTableau:
        return None
    return (analyse, *_certifies(analyse)) if analyse.tableaux else None


def _certifies(analyse) -> tuple:
    """(passages certifiés par coordonnées, coordonnées des cellules qu'une anomalie arithmétique incrimine).
    Quand l'étape 58 désigne la cellule fautive (CELLULE_UNIQUE), elle seule est incriminée ; sinon le total et
    tous ses postes le sont : aucun n'est sûr tant que l'égalité est fausse."""
    incriminees = set()
    for anomalie in analyse.anomalies:
        cellules = list(anomalie["cellules_incriminees"])
        if anomalie["localisation"] != tableaux.CELLULE_UNIQUE:
            cellules += [(anomalie["ligne"], anomalie["col"]), *anomalie.get("composantes", ())]
        incriminees.update((anomalie["tableau"], ligne, col) for ligne, col in cellules)
    return ({(p["tableau"], p["ligne"], p["col"]): p for p in tableaux.generer_passages_certifies(analyse)},
            frozenset(incriminees))


def _fait_cellule(texte: str, source: str, lignes: list, colonne: str, valeur: str, numerique: bool,
                  statut: str, provenance: dict, passage: int) -> _Fait:
    """Une cellule lue comme un fait : elle nomme sa ligne et sa colonne, et conduit à sa valeur si c'est un
    texte. Son SHA-256 est celui de son passage certifié."""
    libelles = [*lignes, colonne]
    entites = tuple(e for e in map(_entite_libelle, libelles) if e)
    pont = None if numerique else _entite_libelle(valeur)
    return _Fait(-1, texte, source, hashlib.sha256(texte.encode("utf-8")).hexdigest(),
                 frozenset().union(*(_cles(_lire(libelle)) for libelle in libelles)), entites,
                 (pont,) if pont else (), {"type": CELLULE, "passage": passage, **provenance, "statut": statut},
                 CELLULE, valeur, statut, False, passage, -1)


def _cellules_structure(structures, certifies: dict, incriminees: frozenset, passage: int, document_sha256: str,
                        bruts: list) -> None:
    """Les cellules d'un `TableauStructure2D` : la première colonne de libellés nomme la ligne, chaque autre
    cellule renseignée (valeur, texte ou second libellé) est un fait à ses coordonnées (ligne, col). Une cellule
    qu'une anomalie de l'étape 58 incrimine porte le statut de l'anomalie, même si c'est un simple poste."""
    for tableau in structures:
        tete = next((c.col for c in tableau.colonnes if c.nature == tableaux.LIBELLE), 0)
        for ligne in tableau.lignes[tableau.niveaux_entete:]:
            nom = tableau.cellule(ligne.ligne, tete).texte or ligne.libelle
            for cellule in tableau.cellules[ligne.ligne]:
                if cellule.col == tete or cellule.role not in _ROLES_LUS or not cellule.texte:
                    continue
                colonne = tableau.colonnes[cellule.col].libelle
                valeur = cellule.texte
                if cellule.unite and cellule.unite not in valeur:
                    valeur = f"{valeur} {cellule.unite}"
                certifie = certifies.get((tableau.numero, ligne.ligne, cellule.col))
                if certifie:
                    texte, source, statut = certifie["texte"], certifie["source"], certifie["statut"]
                else:
                    texte = f"[Tableau {tableau.nom} | Ligne: {nom} | Colonne: {colonne}] = {valeur}"
                    source, statut = f"tableau:{tableau.nom}#L{ligne.ligne}C{cellule.col}", cellule.role
                if (tableau.numero, ligne.ligne, cellule.col) in incriminees:
                    statut = tableaux.ANOMALIE
                bruts.append(_fait_cellule(
                    texte, source, [nom], colonne, valeur, cellule.valeur_numerique is not None, statut,
                    {"tableau": tableau.nom, "numero": tableau.numero, "ligne": ligne.ligne, "col": cellule.col,
                     "libelle_ligne": nom, "libelle_colonne": colonne, "document_sha256": document_sha256},
                    passage))


def _cellule_ecrite(trouve, texte: str, source: str, passage: int, complement: dict | None = None) -> _Fait:
    """Un passage certifié de l'étape 58 relu à partir de son texte « [Tableau T | Ligne: L | Colonne: C] = v »."""
    reste = trouve["reste"]
    valeur = _RE_VALEUR.match(reste)["valeur"].strip()
    complement = complement or {}
    statut = complement.get("statut") or (tableaux.ANOMALIE if f"({tableaux.ANOMALIE}" in reste
                                          else tableaux.VERIFIE_Z3 if "vérifié Z3" in reste else tableaux.POSTE)
    provenance = {"tableau": trouve["tableau"], "libelle_ligne": trouve["ligne"],
                  "libelle_colonne": trouve["colonne"],
                  **{cle: complement[cle] for cle in ("ligne", "col") if isinstance(complement.get(cle), int)}}
    return _fait_cellule(texte, source, trouve["ligne"].split(" > "), trouve["colonne"], valeur,
                         bool(_RE_NUMERIQUE.match(valeur)), statut, provenance, passage)


def _lire_prose(texte: str, source: str, sha256: str, passage: int, bruts: list) -> None:
    ordre = 0
    for phrase in (brut.strip() for brut in lacunes._RE_PHRASE.split(texte)):
        mots = _lire(phrase) if phrase else ()
        if any(mot.genre == PLEIN for mot in mots):
            suite = bool(_RE_SUITE.match(lacunes._normaliser(phrase).lower()))
            bruts.append((phrase, source, sha256, passage, ordre, suite, mots))
            ordre += 1


def _lire_texte(texte: str, source: str, passage: int, bruts: list) -> None:
    """Un passage en texte : ses cellules certifiées, les cellules de ses tableaux, puis sa prose."""
    sha256 = hashlib.sha256(texte.encode("utf-8")).hexdigest()
    lignes = texte.split("\n")
    prose = []
    for ligne in lignes:
        trouve = _RE_CELLULE.match(ligne.strip())
        if trouve:
            bruts.append(_cellule_ecrite(trouve, ligne.strip(), source, passage))
        else:
            prose.append(ligne)
    lu = _analyser_tableaux(texte) if len(prose) == len(lignes) and _RE_TABULAIRE.search(texte) else None
    if lu:
        analyse, certifies, incriminees = lu
        _cellules_structure(analyse.tableaux, certifies, incriminees, passage, analyse.document_sha256, bruts)
        bornes = [(t.lignes[0].ligne_source, t.lignes[-1].ligne_source) for t in analyse.tableaux]
        prose = [ligne for numero, ligne in enumerate(lignes, 1)
                 if not ligne.lstrip().startswith("#") and not any(d <= numero <= f for d, f in bornes)]
    _lire_prose("\n".join(prose), source, sha256, passage, bruts)


def _lire_corpus(passages, requete: str) -> tuple:
    """(faits dans l'ordre du corpus, synthèse du corpus). Refuse un corpus hors bornes plutôt que de le tronquer."""
    if isinstance(passages, (str, bytes)) or not isinstance(passages, (list, tuple)):
        raise ErreurPlanification("passages : une liste de textes est attendue")
    if len(passages) > MAX_PASSAGES:
        raise ErreurPlanification(f"trop de passages : {len(passages)}, {MAX_PASSAGES} au plus")
    bruts, empreintes, total = [], [], 0
    for rang, passage in enumerate(passages):
        source = f"passage[{rang}]"
        if isinstance(passage, tableaux.AnalyseTableaux):
            _cellules_structure(passage.tableaux, *_certifies(passage), rang, passage.document_sha256, bruts)
            empreintes.append([source, passage.document_sha256])
        elif isinstance(passage, tableaux.TableauStructure2D):
            empreinte = _empreinte(passage.vers_dict())
            _cellules_structure((passage,), {}, frozenset(), rang, empreinte, bruts)
            empreintes.append([source, empreinte])
        else:
            try:
                source, texte = lacunes._lire_passage(passage, rang)
            except lacunes.ErreurLacunes as exc:
                raise ErreurPlanification(str(exc)) from exc
            total += len(texte)
            if total > MAX_CARACTERES:
                raise ErreurPlanification(f"corpus trop volumineux : plus de {MAX_CARACTERES} caractères")
            trouve = _RE_CELLULE.match(texte.strip()) if isinstance(passage, dict) else None
            if trouve and isinstance(passage.get("libelle_ligne"), str):
                bruts.append(_cellule_ecrite(trouve, texte.strip(), source, rang, passage))
            else:
                _lire_texte(texte, source, rang, bruts)
            empreintes.append([source, hashlib.sha256(texte.encode("utf-8")).hexdigest()])
    prose = [brut for brut in bruts if not isinstance(brut, _Fait)]
    communs = frozenset(lacunes._racine(mot.bas) for mots in (_lire(requete), *(brut[-1] for brut in prose))
                        for mot in mots if mot.genre == PLEIN and mot.forme[:1].islower())
    faits = []
    for brut in bruts:
        if isinstance(brut, _Fait):
            faits.append(brut._replace(rang=len(faits)))
            continue
        phrase, source, sha256, passage, ordre, suite, mots = brut
        entites = tuple(_entite(mots, debut, fin) for debut, fin in _series(mots, communs))
        faits.append(_Fait(len(faits), phrase, source, sha256, _cles(mots), entites, entites,
                           {"type": PHRASE, "passage": passage, "phrase": ordre}, PHRASE, None, "", suite,
                           passage, ordre))
    return faits, {"passages": len(passages), "faits": len(faits), "phrases": len(prose),
                   "cellules": len(faits) - len(prose), "sha256": _empreinte(empreintes)}


# --------------------------------------------------------------------------------------------------------- recherche

class _Recherche:
    """Recherche en profondeur des chaînes qui résolvent tous les jalons d'un plan, dans un ordre fixe."""

    def __init__(self, faits: list, plan: PlanMultiSaut):
        self.faits, self.plan, self.jalons = faits, plan, plan.jalons
        self.contraintes = frozenset(plan.contraintes)
        self.completes, self.cycles = [], []
        self.echec, self.profondeur = None, (-1, -1)
        self.explorations, self.bornee = 0, False
        self._touches = {}

    def touches(self, jalon: int, fait: _Fait) -> frozenset:
        """Les mots du fait qui portent le jalon."""
        cle = (jalon, fait.rang)
        if cle not in self._touches:
            self._touches[cle] = frozenset(autre for autre in fait.cles
                                           if any(_proche(terme, autre) for terme in self.jalons[jalon].cles))
        return self._touches[cle]

    def portee(self, fait: _Fait, depart: int) -> tuple | None:
        """(premier jalon résolu, premier jalon obligatoire résolu, jalon suivant le dernier résolu). Le fait doit
        porter le premier jalon obligatoire attendu : un jalon facultatif absent est sauté, un jalon facultatif
        seul ne fait pas un maillon. Il résout ensuite les jalons consécutifs qu'il porte aussi, chacun par un
        mot qui n'a pas déjà servi (« le fournisseur de X » ne résout pas « le fournisseur du fournisseur »), et
        ne conclut que s'il porte toutes les contraintes chiffrées de la requête."""
        total, debut = len(self.jalons), depart
        if debut < total and self.jalons[debut].facultatif and not self.touches(debut, fait):
            debut += 1
        ferme = debut + 1 if debut < total and self.jalons[debut].facultatif else debut
        if ferme >= total or not self.touches(ferme, fait):
            return None
        fin, pris = ferme + 1, set(self.touches(ferme, fait))
        while fin < total and self.touches(fin, fait) - pris:
            pris |= self.touches(fin, fait)
            fin += 1
        if fin == total and not self.contraintes <= fait.cles:
            fin -= 1
        return (debut, ferme, fin) if fin > ferme else None

    def ponts(self, fait: _Fait, pont: _Entite | None) -> list:
        """Entités vers lesquelles le fait conduit : ni le pont d'entrée, ni un mot de la question (« TVA »)."""
        return [entite for entite in fait.ponts
                if not (pont and _lies(entite, pont)) and not entite.jetons <= self.plan.mots]

    def cycles_evites(self, chemin: tuple) -> tuple:
        """Les cycles écartés le long du chemin retenu : ceux des branches abandonnées ne le concernent pas."""
        rangs = tuple(pas.fait.rang for pas in chemin)
        return tuple(cycle for prefixe, cycle in self.cycles if rangs[:len(prefixe)] == prefixe)[:MAX_CYCLES]

    def lancer(self) -> _Recherche:
        ancre = self.plan.entite
        self._explorer(ancre, 0, (), (ancre,) if ancre else (), frozenset())
        return self

    def _arrete(self) -> bool:
        return self.bornee or len(self.completes) > MAX_CONCURRENTES

    def _echouer(self, jalon: int, chemin: tuple, code: str, pont: _Entite | None) -> None:
        if (jalon, len(chemin)) > self.profondeur:
            self.profondeur, self.echec = (jalon, len(chemin)), (jalon, chemin, code, pont)

    def _explorer(self, pont, depart: int, chemin: tuple, visites: tuple, utilises: frozenset) -> None:
        if self._arrete():
            return
        if self.explorations >= MAX_EXPLORATIONS:
            self._echouer(depart, chemin, EXPLORATION_BORNEE, pont)
            self.bornee = True
            return
        self.explorations += 1
        if len(chemin) >= self.plan.max_sauts:
            self._echouer(depart, chemin, MAX_SAUTS_ATTEINT, pont)
            return
        candidats = []
        for fait in self.faits:
            if fait.rang in utilises or (pont is not None and not _mentionne(fait, pont)):
                continue
            portee = self.portee(fait, depart)
            if portee:
                acquis = sum(len(self.touches(jalon, fait)) for jalon in range(portee[0], portee[2]))
                candidats.append((-portee[2], -acquis, fait.rang, portee))
        if not candidats:
            self._echouer(depart, chemin, PREMISSE_INTROUVABLE, pont)
            return
        for _, _, rang, (debut, ferme, fin_max) in sorted(candidats):
            fait = self.faits[rang]
            for fin in range(fin_max, ferme, -1):
                if self._arrete():
                    return
                if fin == len(self.jalons):
                    self.completes.append((*chemin, _Pas(fait, pont, debut, fin, None)))
                    continue
                suivants, libre = self.ponts(fait, pont), False
                for entite in suivants:
                    if any(_lies(entite, visite) for visite in visites):
                        cycle = (tuple(pas.fait.rang for pas in chemin),
                                 {"rang": len(chemin) + 1, "de": pont.nom if pont else None, "vers": entite.nom,
                                  "source": fait.source})
                        if cycle not in self.cycles and len(self.cycles) < MAX_CYCLES_VUS:
                            self.cycles.append(cycle)
                        continue
                    libre = True
                    self._explorer(entite, fin, (*chemin, _Pas(fait, pont, debut, fin, entite)),
                                   (*visites, entite), utilises | {fait.rang})
                if not libre:
                    self._echouer(fin, (*chemin, _Pas(fait, pont, debut, fin, None)),
                                  CYCLE_DETECTE if suivants else PONT_ABSENT, pont)


# ---------------------------------------------------------------------------------------------------------- preuve Z3

def _noms(plan: PlanMultiSaut, chemin: tuple) -> list:
    return [plan.ancre or "∅", *(pas.suivant.nom for pas in chemin if pas.suivant)]


def _maillons(requete: str, plan: PlanMultiSaut, chemin: tuple) -> tuple:
    """Les `SautCausal` d'un chemin, chacun scellé sur le précédent : un maillon retiré, déplacé ou modifié
    casse toutes les empreintes qui le suivent."""
    sauts, precedent = [], _genese(requete)
    for rang, pas in enumerate(chemin, 1):
        saut = SautCausal(rang, pas.pont.nom if pas.pont else None,
                          tuple(" ".join(jalon.termes) for jalon in plan.jalons[pas.debut:pas.fin]),
                          pas.fait.texte, pas.suivant.nom if pas.suivant else None, pas.fait.source,
                          pas.fait.sha256, pas.fait.provenance)
        precedent = _chainer(precedent, saut.corps())
        sauts.append(replace(saut, empreinte_maillon=precedent))
    return tuple(sauts)


def _prouver(requete: str, recherche: _Recherche, chemin: tuple) -> tuple:
    """(vérification Z3, graphe de l'étape 55). La chaîne est compilée avec ses riverains ; tout conflit ou toute
    exception qui touche un saut l'invalide, comme une cellule que l'étape 58 a prouvée fausse."""
    faits = recherche.faits
    en_chaine = {pas.fait.rang for pas in chemin}
    voisins = {(fait.passage, fait.phrase): fait for fait in faits if fait.genre == PHRASE}
    remis, origines, joints = [], {}, set()
    for rang, pas in enumerate(chemin, 1):
        textes, suivant = [pas.fait.texte], voisins.get((pas.fait.passage, pas.fait.phrase + 1))
        while pas.fait.genre == PHRASE and suivant and suivant.suite and suivant.rang not in en_chaine:
            textes.append(suivant.texte)
            joints.add(suivant.rang)
            suivant = voisins.get((suivant.passage, suivant.phrase + 1))
        origines[f"saut:{rang}"] = pas.fait
        remis.append({"texte": " ".join(textes), "source": f"saut:{rang}"})
    riverains = 0
    for fait in faits:
        if fait.rang in en_chaine or fait.rang in joints:
            continue
        if any((pas.pont is None or _mentionne(fait, pas.pont))
               and not (fait.genre == CELLULE and pas.fait.genre == CELLULE)
               and any(recherche.touches(jalon, fait) for jalon in range(pas.debut, pas.fin)) for pas in chemin):
            origines[f"riverain:{fait.rang}"] = fait
            remis.append({"texte": fait.texte, "source": f"riverain:{fait.rang}"})
            riverains += 1
    try:
        graphe = compilateur.compiler(requete, remis)
    except compilateur.ErreurCompilation as exc:
        raise ErreurPlanification(f"preuve Z3 impossible : {exc}") from exc
    noeuds = {noeud.id: noeud for noeud in graphe.noeuds}

    def piece(identifiant: str) -> dict:
        noeud = noeuds[identifiant]
        return {"texte": noeud.extrait, "source": origines[noeud.source].source,
                "hash_sha256": origines[noeud.source].sha256}

    def sauts_touches(identifiants) -> list:
        return sorted({int(noeuds[i].source[5:]) for i in identifiants if noeuds[i].source.startswith("saut:")})

    invalidations, hors_chaine = [], 0
    for conflit in graphe.conflits:
        sauts = sauts_touches(conflit["coeur_minimal"])
        if sauts:
            invalidations.append({"saut": sauts[0], "sauts": sauts, "nature": CONTRADICTION,
                                  "constat": conflit["constat"], "condition": None,
                                  "preuves": [piece(i) for i in conflit["coeur_minimal"]]})
        else:
            hors_chaine += 1
    for exception in graphe.exceptions_resolues:
        paire = (exception["regle"], exception["exception"])
        sauts = sauts_touches(paire)
        if sauts:
            invalidations.append({"saut": sauts[0], "sauts": sauts, "nature": EXCEPTION,
                                  "constat": exception["constat"], "condition": exception["condition"],
                                  "preuves": [piece(i) for i in paire]})
    for rang, pas in enumerate(chemin, 1):
        if pas.fait.statut == tableaux.ANOMALIE:
            invalidations.append({"saut": rang, "sauts": [rang], "nature": ANOMALIE_TABLEAU,
                                  "constat": "cellule engagée dans un total que l'étape 58 a prouvé faux",
                                  "condition": None,
                                  "preuves": [{"texte": pas.fait.texte, "source": pas.fait.source,
                                               "hash_sha256": pas.fait.sha256}]})
    invalidations.sort(key=lambda i: (i["saut"], NATURES.index(i["nature"]), i["constat"]))
    return ({"solveur": "z3", "version": graphe.verification_z3["version"], "verdict": graphe.verdict,
             "propositions": len(graphe.noeuds), "riverains": riverains,
             "exceptions": len(graphe.exceptions_resolues), "conflits_hors_chaine": hors_chaine,
             "invalidations": invalidations, "signature_graphe": graphe.signature}, graphe)


def _conclure(plan: PlanMultiSaut, recherche: _Recherche, chemin: tuple, graphe, concurrentes: list) -> dict:
    """La conclusion déduite : l'énoncé de la dernière prémisse, sa valeur chiffrée ou l'entité qu'elle désigne."""
    dernier = chemin[-1]
    fait, valeur = dernier.fait, dernier.fait.valeur
    if fait.genre == PHRASE:
        noeud = next((n for n in graphe.noeuds if n.source == f"saut:{len(chemin)}" and n.operateur and n.libelle
                      and fait.texte.startswith(n.extrait.rstrip("…. ")[:60])), None)
        if noeud:
            valeur = noeud.libelle if noeud.operateur == "=" else f"{noeud.operateur} {noeud.libelle}"
    visites = [e for e in (plan.entite, *(pas.suivant for pas in chemin)) if e]
    entite = next((e.nom for e in recherche.ponts(fait, dernier.pont)
                   if not any(_lies(e, visite) for visite in visites)), None)
    if fait.genre == CELLULE and fait.ponts:
        entite, valeur = fait.ponts[0].nom, None
    reponse = valeur or entite or fait.texte
    chemin_noms = _noms(plan, chemin)
    return {"enonce": fait.texte, "reponse": reponse, "valeur": valeur, "entite": entite, "chemin": chemin_noms,
            "deduction": f"{' → '.join(chemin_noms)} ⊢ {reponse}", "source": fait.source,
            "hash_sha256": fait.sha256, "unique": not concurrentes}


_MOTIFS = {
    PREMISSE_INTROUVABLE: "aucun passage ne relie {pont} à « {jalon} »",
    PONT_ABSENT: "la prémisse du saut {saut} ne nomme aucune entité vers « {jalon} »",
    CYCLE_DETECTE: "la prémisse du saut {saut} ramène à une entité déjà visitée : « {jalon} » reste sans pont",
    MAX_SAUTS_ATTEINT: "{max_sauts} sauts consommés, « {jalon} » reste à résoudre",
    EXPLORATION_BORNEE: "recherche arrêtée après {explorations} explorations sans chaîne complète",
}


def _arret(plan: PlanMultiSaut, recherche: _Recherche) -> tuple:
    """(chemin établi avant l'arrêt, description de l'arrêt) quand aucune chaîne n'aboutit."""
    if recherche.echec is None:
        jalon, chemin, code, pont = 0, (), EXPLORATION_BORNEE, plan.entite
    else:
        jalon, chemin, code, pont = recherche.echec
        code = EXPLORATION_BORNEE if recherche.bornee else code
    jalon = min(jalon, len(plan.jalons) - 1)
    if plan.jalons[jalon].facultatif and jalon + 1 < len(plan.jalons):
        jalon += 1
    attendu = " ".join(plan.jalons[jalon].termes)
    nom = pont.nom if pont else None
    motif = _MOTIFS[code].format(pont=f"« {nom} »" if nom else "le corpus", jalon=attendu, saut=len(chemin),
                                 max_sauts=plan.max_sauts, explorations=recherche.explorations)
    return chemin, {"code": code, "rang": len(chemin) + 1, "pont": nom, "jalon": attendu, "motif": motif}


# ------------------------------------------------------------------------------------------------------------ moteur

class PlanificateurMultiSautCausal:
    """Moteur déterministe : plan de dépendance, recherche maillon par maillon, preuve Z3 et certificat."""

    def __init__(self, max_sauts: int = MAX_SAUTS_DEFAUT):
        self.max_sauts = _valider_sauts(max_sauts)

    def planifier(self, requete: str) -> PlanMultiSaut:
        return planifier(requete, self.max_sauts)

    def raisonner(self, requete: str, passages) -> ResultatMultiSautCertifie:
        """Résout la requête sur les passages : textes, objets portant « texte », passages certifiés de l'étape 58,
        `AnalyseTableaux` ou `TableauStructure2D`."""
        debut = time.perf_counter()
        requete = _valider_requete(requete)
        plans = _plans(requete, self.max_sauts)
        faits, corpus = _lire_corpus(passages, requete)
        recherche = None
        for plan in plans:
            essai = _Recherche(faits, plan).lancer()
            if essai.completes or essai.bornee:
                recherche = essai
                break
            if recherche is None or essai.profondeur > recherche.profondeur:
                recherche = essai
        plan = recherche.plan
        if not recherche.completes:
            chemin, arret = _arret(plan, recherche)
            resultat = ResultatMultiSautCertifie(
                requete, plan, _maillons(requete, plan, chemin), MAILLON_MANQUANT, None, arret,
                {"solveur": "z3", "verdict": NON_EVALUE, "invalidations": []}, (), recherche.cycles_evites(chemin),
                corpus)
        else:
            chemin = recherche.completes[0]
            concurrentes = [{"chemin": _noms(plan, autre), "enonce": autre[-1].fait.texte,
                             "source": autre[-1].fait.source, "hash_sha256": autre[-1].fait.sha256}
                            for autre in recherche.completes[1:] if autre[-1].fait.rang != chemin[-1].fait.rang]
            verification, graphe = _prouver(requete, recherche, chemin)
            valide = not verification["invalidations"]
            resultat = ResultatMultiSautCertifie(
                requete, plan, _maillons(requete, plan, chemin), CERTIFIEE if valide else CONTREDITE,
                _conclure(plan, recherche, chemin, graphe, concurrentes) if valide else None, None, verification,
                tuple(concurrentes), recherche.cycles_evites(chemin), corpus)
        signature = _certificat(resultat.corps())["empreinte_sha256"]
        return replace(resultat, signature=signature, latence_ms=round((time.perf_counter() - debut) * 1000, 3))


def raisonner(requete: str, passages, max_sauts: int = MAX_SAUTS_DEFAUT) -> ResultatMultiSautCertifie:
    return PlanificateurMultiSautCausal(max_sauts).raisonner(requete, passages)


def planifier_raisonnement_multisaut(requete: str, passages, max_sauts: int = MAX_SAUTS_DEFAUT) -> dict:
    """Forme JSON du résultat : c'est la sortie de l'outil MCP `planifier_raisonnement_multisaut`."""
    return raisonner(requete, passages, max_sauts).vers_dict()


def controler_resultat(resultat: dict, passages=None) -> list:
    """Anomalies d'un résultat : scellé, statut connu, continuité causale (rangs, ponts, empreintes chaînées),
    cohérence du statut avec la conclusion, l'arrêt et les invalidations ; avec `passages`, le certificat doit se
    rejouer à l'identique sur le corpus."""
    try:
        anomalies = [] if verifier_certificat(resultat) else ["certificat : le scellé ne se rejoue pas"]
        statut, sauts, plan = resultat["statut"], resultat["sauts"], resultat["plan"]
        if statut not in STATUTS:
            anomalies.append(f"statut inconnu : {statut}")
        if len(sauts) > plan["max_sauts"]:
            anomalies.append(f"{len(sauts)} sauts pour un plafond de {plan['max_sauts']}")
        precedent, pont = _genese(resultat["requete"]), plan["ancre"]
        for rang, saut in enumerate(sauts, 1):
            corps = {cle: valeur for cle, valeur in saut.items() if cle != "empreinte_maillon"}
            precedent = _chainer(precedent, corps)
            if saut["rang"] != rang:
                anomalies.append(f"saut {rang} : rang {saut['rang']}")
            if saut["pont_entree"] != pont:
                anomalies.append(f"saut {rang} : part de « {saut['pont_entree']} », « {pont} » attendu")
            if saut["empreinte_maillon"] != precedent:
                anomalies.append(f"saut {rang} : empreinte chaînée rompue")
            pont = saut["pont_suivant"]
        invalidations = resultat["verification_z3"]["invalidations"]
        attendus = {CERTIFIEE: (True, False, False), MAILLON_MANQUANT: (False, True, False),
                    CONTREDITE: (False, False, True)}.get(statut)
        constates = (resultat["conclusion"] is not None, resultat["arret"] is not None, bool(invalidations))
        if attendus and attendus != constates:
            anomalies.append(f"statut {statut} incohérent avec la conclusion, l'arrêt ou les invalidations")
        if passages is not None:
            rejoue = planifier_raisonnement_multisaut(resultat["requete"], passages, plan["max_sauts"])
            if rejoue["certificat"] != resultat.get("certificat"):
                anomalies.append("certificat : le résultat ne se rejoue pas sur ces passages")
        return anomalies
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        return [f"résultat illisible : {type(exc).__name__}"]


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description="Moteur de raisonnement multi-sauts causal (étape 59, v1.48).")
    analyseur.add_argument("--requete", required=True, help="question à résoudre")
    analyseur.add_argument("--passage", action="append", default=[], help="passage du corpus (répétable)")
    analyseur.add_argument("--fichier", action="append", default=[], help="document du corpus (répétable)")
    analyseur.add_argument("--max-sauts", type=int, default=MAX_SAUTS_DEFAUT, help="plafond de sauts")
    options = analyseur.parse_args(argv)
    passages = [*options.passage, *({"texte": Path(chemin).read_text(encoding="utf-8"), "source": Path(chemin).name}
                                    for chemin in options.fichier)]
    try:
        resultat = raisonner(options.requete, passages, options.max_sauts)
    except ErreurPlanification as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(json.dumps(resultat.vers_dict(), ensure_ascii=False, indent=2))
    return 0 if resultat.certifie else 1


if __name__ == "__main__":
    sys.exit(main())
