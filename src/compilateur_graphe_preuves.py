"""Compilateur de contexte en graphe de preuves (étape 55, v1.44).

Des passages récupérés ne sont pas encore un contexte : deux documents peuvent donner deux plafonds pour la même
grandeur, une dérogation peut contredire en apparence la règle qu'elle aménage. Ce module compile les passages en
un graphe de preuves vérifié par Z3 avant la génération, sans modèle, en quelques millisecondes.

Chaîne de compilation
---------------------
1. Extraction. Chaque phrase (lecture des étapes 52 et 54) rend ses propositions atomiques, les `NoeudPreuve` :
   entité, prédicat, opérateur (`=`, `<=`, `>=`, `<`, `>`), valeur et unité, période, polarité, condition, et le
   SHA-256 du passage d'origine. Une phrase sans valeur chiffrée rend une proposition logique, affirmée ou niée.
2. Grandeurs. Deux propositions mesurent la même grandeur quand elles ont la même unité, des entités compatibles
   et des clés qui se recouvrent. Une période est un créneau : « 15 % en 2023 » et « 25 % en 2024 » ne se
   rencontrent pas, une proposition sans date vaut pour tous les créneaux de sa grandeur.
3. Conditions. Une clause de portée (« pour les JEI », « en cas de... », « à condition... ») ou un marqueur de
   dérogation (« par dérogation », « toutefois ») fait de la proposition un cas particulier, gardé par sa
   condition. Une exception doit être marquée dans le texte : sans marqueur, deux énoncés proches sont concurrents.
4. Preuve Z3. Chaque grandeur devient des variables réelles par créneau (`x` la valeur, `sup` le plafond, `inf`
   le plancher, liés par `inf <= x <= sup`), chaque proposition logique un booléen, chaque condition une garde
   booléenne. Une règle générale s'efface là où sa grandeur porte un cas particulier (`garde => cas`,
   `non(gardes) => règle`). Le solveur vérifie le monde général puis un monde par condition : SAT rend
   COHERENT_Z3, UNSAT rend CONTRADICTION_Z3 avec le cœur minimal du conflit (`unsat_core`, réduit par retrait).
   La réduction est canonique : le cœur rendu ne dépend pas de celui que Z3 a choisi, le certificat se rejoue.
5. Graphe. Les relations entre propositions d'une même grandeur sont décidées par Z3 : CONTREDIT (conjonction
   insatisfiable), EXCEPTE (insatisfiable sans la condition du cas particulier), IMPLIQUE (conséquence logique),
   PRECISE (compatibles). Les arêtes imposées par la logique fixent un ordre topologique, les arêtes symétriques
   le suivent : le graphe est acyclique par construction, chaque insertion est contrôlée (`ErreurCycle`).
6. Certificat. Nœuds, arêtes, ordre topologique, verdict, conflits, exceptions résolues et contexte épuré (les
   phrases hors de tout conflit, puis les contradictions à signaler) sont scellés SHA-256.

Limites assumées : l'extraction est lexicale. Une phrase qui porte deux valeurs de même unité hors « entre A et B »
est tenue pour ambiguë et ne rend aucune contrainte chiffrée ; une valeur placée dans une clause de condition
qualifie la condition, elle n'est pas affirmée. Le verdict porte sur les propositions extraites : COHERENT_Z3
prouve qu'elles ne se contredisent pas, pas que les passages disent vrai.

    python -m src.compilateur_graphe_preuves --requete "Quel est le plafond ?" --passage "..." --passage "..."
"""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import re
import sys
import threading
import time
from dataclasses import dataclass, replace
from fractions import Fraction
from itertools import combinations, pairwise
from pathlib import Path
from typing import NamedTuple

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/compilateur_graphe_preuves.py »
    sys.path.insert(0, str(RACINE_PROJET))

import z3

from src import memoire_prospective_lacunes as lacunes
from src import tribunal_contrefactuel as tribunal

VERSION = "1.44"
SCHEMA = "usine-gnj/graphe-preuves/1"
IMPLIQUE, EXCEPTE, CONTREDIT, PRECISE = "IMPLIQUE", "EXCEPTE", "CONTREDIT", "PRECISE"
TYPES_ARETES = (IMPLIQUE, EXCEPTE, CONTREDIT, PRECISE)
COHERENT_Z3, CONTRADICTION_Z3 = "COHERENT_Z3", "CONTRADICTION_Z3"
VERDICTS = (COHERENT_Z3, CONTRADICTION_Z3)
AFFIRMATIVE, NEGATIVE = "AFFIRMATIVE", "NEGATIVE"
OPERATEURS = ("=", "<=", ">=", "<", ">")
MONDE_GENERAL = "general"
NUMERIQUE, LOGIQUE = "NUMERIQUE", "LOGIQUE"
MAX_REQUETE = tribunal.MAX_REQUETE
MAX_NOEUDS = 256                # propositions d'un graphe ; au-delà le corpus est refusé, jamais tronqué
MAX_PAIRES = 2000               # paires de propositions d'une même grandeur soumises à Z3
DELAI_Z3_MS = 2000              # au-delà Z3 rend « unknown » : la compilation échoue plutôt que de conclure
TOLERANCE_APPROX = Fraction(1, 20)  # « environ 12 % » admet de 11,4 % à 12,6 %
SEUIL_GRANDEUR = 0.6            # part des clés du plus court énoncé que l'autre doit porter
FENETRE_COMPARATEUR = 64        # caractères lus avant une valeur pour y trouver son comparateur
FENETRE_VERBE = 24              # un verbe support (« fixé à », « atteint ») n'est neutre que juste avant la valeur
PROXIMITE_NEGATION = 24         # « n'est pas de 15 % » : la négation porte sur la valeur qui la suit de près
PROXIMITE_COMPARATEUR = 16      # « ne peut pas dépasser » : la négation retourne le comparateur voisin
MIN_CLES_LOGIQUE = 2            # une phrase d'une seule clé n'est pas une proposition
# Mesures du poste, hors scellé : la latence, et le nombre d'appels au solveur, qui dépend du cœur que Z3 rend
# en premier (le graphe et ses conflits, eux, n'en dépendent pas).
HORS_SCELLE = (*lacunes.HORS_SCELLE, "appels_z3")


class ErreurCompilation(ValueError):
    """Entrée refusée (requête, passages, graphe trop dense) ou preuve que Z3 n'a pas su conclure."""


class ErreurCycle(ErreurCompilation):
    """Arête refusée : elle fermerait un cycle, ou vise un nœud inconnu, ou se boucle sur elle-même."""


def sceller(corps: dict) -> dict:
    """Scelle un graphe : SHA-256 de sa forme JSON canonique, mesures du poste exclues."""
    corps = {cle: valeur for cle, valeur in corps.items() if cle not in HORS_SCELLE}
    empreinte = hashlib.sha256(lacunes._canonique(corps)).hexdigest()
    return {**corps, "signature": {"algorithme": "SHA-256", "empreinte": empreinte}}


def verifier_signature(graphe: dict) -> bool:
    """Vrai si le graphe n'a pas changé depuis son scellement."""
    try:
        return sceller(graphe)["signature"] == graphe["signature"]
    except (KeyError, TypeError, ValueError):
        return False


# ------------------------------------------------------------------------------------------- lecture des phrases

def _cle(mot: str) -> str:
    """Clé de comparaison d'un mot : son concept (étape 52) ou sa racine."""
    return lacunes._CONCEPT_DE.get(mot) or lacunes._racine(mot)


def _cles(mots: str) -> frozenset:
    return frozenset(_cle(mot) for mot in mots.split())


# Noms de borne : ils disent que la valeur est un plafond ou un plancher, ils ne nomment pas la grandeur. Ils ne
# quittent les clés que si l'opérateur de la proposition est bien une borne.
_BORNES_NEUTRES = _cles("plafond plafonds plafonne plafonnee plafonner maximum maximal maximale maximales maximaux "
                        "minimum minimal minimale minimales minimaux plancher planchers ceiling floor cap")
_VERBES_NEUTRES = _cles("fixe fixee fixes fixer etabli etablie etablit atteint atteindre porte portee porter eleve "
                        "elevent compris comprise set reaches amounts stands")
_MODAUX = r"(?:peut|peuvent|pourra|pourront|saurait|sauraient|doit|doivent|devra|devront)"
_COMPARATEURS = (
    ("plafond", (rf"ne {_MODAUX}(?: \w+)? (?:depass\w+|exced\w+|etre superieur\w* a)|plafon\w*|maxim\w*|au plus\b"
                 r"|limit\w+ a\b|dans la limite\b|a concurrence\b|jusqu'a\b|capped at\b|at most\b|no more than\b"
                 r"|up to\b|not (?:to )?exceed\w*|not be (?:greater|more|higher) than\b|ceiling\b")),
    ("plancher", (rf"ne {_MODAUX}(?: \w+)? etre inferieur\w* a|planch\w*|minim\w*|au moins\b|a partir de\b"
                  r"|at least\b|no less than\b|not (?:be )?(?:less|lower) than\b|floor\b")),
    ("superieur", (r"superieur\w* a\b|plus de\b|au[- ]dela\b|depass\w+|exced\w+|above\b|more than\b"
                   r"|greater than\b|exceed\w*")),
    ("inferieur", r"inferieur\w* a\b|moins de\b|en[- ]deca\b|below\b|less than\b|fewer than\b"),
)
_OPERATEUR_DE = {"plafond": "<=", "plancher": ">=", "superieur": ">", "inferieur": "<"}
_RETOURNE = {">": "<=", "<": ">="}   # « ne dépasse pas 15 % » pose un plafond, « pas moins de 5 % » un plancher
_RE_COMPARATEUR = re.compile(r"\b(?:" + "|".join(f"(?P<{nom}>{motif})" for nom, motif in _COMPARATEURS) + ")")
_RE_SUFFIXE = re.compile(r"\W{0,3}(?:(?P<plafond>au plus\b|au maximum\b|maximum\b|max\b|at most\b|or less\b"
                         r"|ou moins\b)|(?P<plancher>au moins\b|au minimum\b|minimum\b|min\b|at least\b|or more\b"
                         r"|ou plus\b))")
_RE_BORNE = re.compile(r"\b(?:(?P<plafond>plafon\w*|maxim\w*)|(?P<plancher>planch\w*|minim\w*))")
_RE_DEROGATION = re.compile(r"\b(?:par (?:derogation|exception)|toutefois|cependant|neanmoins|en revanche|however"
                            r"|nevertheless|nonetheless|by way of (?:derogation|exception))\b")
# Clause de portée. Une subordonnée (« si », « lorsque ») porte son propre verbe : elle court jusqu'à la
# ponctuation. Un groupe prépositionnel (« pour les JEI ») s'arrête aussi au verbe principal : dans « le plafond
# pour la déduction est de 25 % », la valeur est affirmée, elle n'appartient pas à la clause.
_RE_PORTEE = re.compile(r"\b(?:(?P<subordonnee>lorsqu\w*|quand|si|when|if)|pour(?! cent\b)|chez|concernant"
                        r"|s'agissant|en cas de?|for|in case of|regarding)\b")
_RE_FIN_CLAUSE = re.compile(r"[,;:]")
_RE_FIN_GROUPE = re.compile(r"[,;:]|\b(?:est|sont|etait|etaient|sera|seront|reste|restent|atteint|atteignent|is"
                            r"|are|was|were|remains?)\b")
_RE_COUPE = re.compile(r"[,;:]|\b(?:et|and|mais|but|ainsi que|tandis que|while)\b")
_RE_ENTRE = re.compile(r"\b(?:entre|between)\s*$")
_LIAISONS_INTERVALLE = ("et", "and")
_ORDRES = (("inf", "x"), ("x", "sup"), ("inf", "sup"))   # axiomes d'une grandeur : inf <= x <= sup
_SORTE_DE = {"=": "x", "<=": "sup", ">=": "inf"}


class _Atome(NamedTuple):
    """Proposition atomique avant numérotation. `genre` vaut None pour une proposition logique ; `noyau` : les clés
    hors clause de portée ; `portee` : les clés (et valeurs) de la condition ; `sauf` : l'exception que la règle
    déclare elle-même."""
    phrase: tribunal._Phrase
    cles: frozenset
    noyau: frozenset
    portee: frozenset
    sauf: frozenset
    genre: str | None
    operateur: str | None
    valeur: Fraction | None
    libelle: str | None
    approx: bool
    negatif: bool
    derogatoire: bool
    position: int


def _positions(texte: str, cles: frozenset) -> tuple:
    """(position, clé) des mots d'une phrase normalisée qui portent une clé de la lecture du tribunal."""
    positions = []
    for trouve in lacunes._RE_MOT.finditer(texte):
        jeton = trouve.group()
        mot = lacunes._SIGLES.get(jeton) or jeton.lower()
        if len(mot) < 2 or mot in lacunes.MOTS_VIDES:
            continue
        cle = _cle(mot)
        if cle in cles:
            positions.append((trouve.start(), cle))
    return tuple(positions)


def _negations(bas: str) -> tuple:
    """(début, fin, début de la particule) de chaque négation : « n'est pas » finit sur la particule « pas »."""
    empans = []
    for trouve in tribunal._RE_NEGATION.finditer(bas):
        espace = bas.rfind(" ", trouve.start(), trouve.end())
        empans.append((trouve.start(), trouve.end(), espace + 1 if espace >= 0 else trouve.start()))
    return tuple(empans)


def _masquer_particules(bas: str, negations: tuple) -> str:
    """Efface les particules de négation, longueur conservée : dans « n'est plus de 15 % », « plus de » n'est pas
    un comparateur."""
    if not negations:
        return bas
    morceaux, curseur = [], 0
    for _, fin, particule in negations:
        morceaux += [bas[curseur:particule], " " * (fin - particule)]
        curseur = fin
    morceaux.append(bas[curseur:])
    return "".join(morceaux)


def _fin(valeur) -> int:
    return valeur.debut + len(valeur.libelle)


def _operateur(masque: str, negations: tuple, valeur, debut_fenetre: int, seule: bool) -> tuple:
    """(opérateur, polarité négative, empan du comparateur) d'une valeur. Le comparateur est lu juste avant la
    valeur, à défaut juste après (« 15 % au plus »), à défaut, pour l'unique valeur de la phrase, sur un nom de
    borne où qu'il soit. Une négation voisine retourne un comparateur strict (« ne dépasse pas » : plafond) et nie
    les autres énoncés."""
    trouve = None
    for trouve in _RE_COMPARATEUR.finditer(masque, max(debut_fenetre, valeur.debut - FENETRE_COMPARATEUR),
                                           valeur.debut):
        pass
    if trouve is None:
        trouve = _RE_SUFFIXE.match(masque, _fin(valeur)) or (_RE_BORNE.search(masque) if seule else None)
    if trouve is None:
        return "=", any(0 <= valeur.debut - fin <= PROXIMITE_NEGATION for _, fin, _ in negations), (0, 0)
    operateur = _OPERATEUR_DE[trouve.lastgroup]
    if not any(debut <= trouve.end() and trouve.start() - fin <= PROXIMITE_COMPARATEUR
               for debut, fin, _ in negations):
        return operateur, False, trouve.span()
    if operateur in _RETOURNE:
        return _RETOURNE[operateur], False, trouve.span()
    return operateur, True, trouve.span()


def _portee(bas: str, positions: tuple) -> tuple:
    """(clés, empans) des clauses de portée : du marqueur (« pour », « en cas de », « si »...) à la ponctuation,
    ou au verbe principal pour un groupe prépositionnel."""
    cles, empans = set(), []
    for trouve in _RE_PORTEE.finditer(bas):
        fin_clause = _RE_FIN_CLAUSE if trouve.group("subordonnee") else _RE_FIN_GROUPE
        cloture = fin_clause.search(bas, trouve.end())
        fin = cloture.start() if cloture else len(bas)
        empans.append((trouve.start(), fin))
        cles.update(cle for position, cle in positions if trouve.end() <= position < fin)
    return frozenset(cles), tuple(empans)


def _intervalle(bas: str, basse, haute) -> bool:
    """Vrai pour « entre A et B » : deux valeurs consécutives qui bornent la même grandeur."""
    return (bas[_fin(basse):haute.debut].strip() in _LIAISONS_INTERVALLE
            and _RE_ENTRE.search(bas, max(0, basse.debut - 12), basse.debut) is not None)


def _cles_locales(bas: str, positions: tuple, retenues: list) -> dict:
    """Clés propres à chaque unité d'une phrase qui en porte plusieurs (« le plafond est de 15 % et la franchise de
    200 € ») : la phrase est coupée aux virgules et aux coordinations, chaque valeur garde les clés de son segment
    et des segments sans valeur qui le suivent ; ceux qui précèdent la première valeur sont communs."""
    communes, par_genre, courants = set(), {retenue[1]: set() for retenue in retenues}, None
    for debut, fin in pairwise([0, *(coupe.start() for coupe in _RE_COUPE.finditer(bas)), len(bas)]):
        genres = {retenue[1] for retenue in retenues if debut <= retenue[0].debut < fin}
        cles = {cle for position, cle in positions if debut <= position < fin}
        courants = genres or courants
        if courants is None:
            communes |= cles
        else:
            for genre in courants:
                par_genre[genre] |= cles
    return {genre: frozenset(cles | communes) for genre, cles in par_genre.items()}


def _fraction(valeur: float) -> Fraction:
    """Valeur exacte de l'écriture décimale : 0.1 vaut 1/10, pas son approximation binaire."""
    return Fraction(repr(valeur))


def _numeriques(phrase, lecture: tuple, valeurs, cles: frozenset, portee: frozenset, sauf: frozenset,
                derogatoire: bool, segmenter: bool) -> tuple:
    """(atomes chiffrés, valeurs ambiguës) d'une partie de phrase. Une valeur par unité, ou l'intervalle « entre A
    et B » ; deux valeurs de même unité hors intervalle sont ambiguës et ne rendent rien."""
    bas, masque, negations, positions = lecture
    valeurs = sorted(valeurs, key=lambda valeur: valeur.debut)
    par_genre = {}
    for rang, valeur in enumerate(valeurs):
        genre = valeur.genre
        if not genre and rang + 1 < len(valeurs) and valeurs[rang + 1].genre and _intervalle(
                bas, valeur, valeurs[rang + 1]):
            genre = valeurs[rang + 1].genre    # « entre 10 et 15 % » : la borne basse prend l'unité de la haute
        if genre:
            par_genre.setdefault(genre, []).append(valeur)
    retenues, ambigues = [], 0
    for genre in sorted(par_genre):
        groupe = par_genre[genre]
        if len(groupe) == 1:
            retenues.append((groupe[0], genre, None, groupe[0].debut))
        elif len(groupe) == 2 and _intervalle(bas, *groupe):   # les deux bornes partagent les clés de la première
            retenues += [(groupe[0], genre, ">=", groupe[0].debut), (groupe[1], genre, "<=", groupe[0].debut)]
        else:
            ambigues += len(groupe)
    locales = _cles_locales(bas, positions, retenues) if segmenter and len(par_genre) > 1 else {}
    seule = len(retenues) == 1 and sum(1 for valeur in phrase.valeurs if valeur.genre) == 1
    fins = sorted(_fin(valeur) for valeur in phrase.valeurs)
    atomes = []
    for valeur, genre, force, ancre in retenues:
        fenetre = max((fin for fin in fins if fin <= valeur.debut), default=0)
        operateur, negatif, empan = (force, False, (0, 0)) if force else _operateur(masque, negations, valeur,
                                                                                    fenetre, seule)
        neutres = {cle for position, cle in positions   # mots du comparateur et verbe support : hors prédicat
                   if empan[0] <= position < empan[1]
                   or (ancre - FENETRE_VERBE <= position < ancre and cle in _VERBES_NEUTRES)}
        if operateur in ("<=", ">="):
            neutres |= _BORNES_NEUTRES
        base = locales.get(genre, cles)
        propres = (base - neutres) or base
        atomes.append(_Atome(phrase, propres, (propres - portee) or propres, portee, sauf, genre, operateur,
                             _fraction(valeur.valeur), valeur.libelle, valeur.approx, negatif, derogatoire,
                             valeur.debut))
    return atomes, ambigues


def _atomes_phrase(phrase) -> tuple:
    """(atomes, valeurs écartées) d'une phrase lue par le tribunal. Une valeur est écartée quand elle est ambiguë
    ou qu'elle appartient à une clause de condition : elle qualifie alors la condition, la phrase ne l'affirme pas."""
    normalise = lacunes._fondre(phrase.texte)
    bas = normalise.lower()
    positions = _positions(normalise if len(normalise) == len(bas) else bas, phrase.cles)
    negations = _negations(bas)
    lecture = (bas, _masquer_particules(bas, negations), negations, positions)
    derogatoire = phrase.marqueur == tribunal.OPPOSITION or _RE_DEROGATION.search(bas) is not None
    portee, empans = _portee(bas, positions)
    conditionnelles = {valeur for valeur in phrase.valeurs if any(d <= valeur.debut < f for d, f in empans)}
    if phrase.marqueur == "condition":
        portee |= phrase.clause
        conditionnelles.update(phrase.valeurs_clause)
    portee |= {f"#{valeur.valeur:g}{valeur.genre}" for valeur in conditionnelles}
    assertees = tuple(valeur for valeur in phrase.valeurs if valeur not in conditionnelles)
    exception = phrase.marqueur == "exception" and not derogatoire and bool(phrase.clause)
    if exception:    # « R, sauf C » : R est la règle, C l'exception qu'elle déclare, avec sa valeur s'il y en a une
        dans = set(phrase.valeurs_clause)
        principales = (phrase.cles - phrase.clause) or phrase.cles
        parties = ((tuple(valeur for valeur in assertees if valeur not in dans), principales,
                    portee - phrase.clause, phrase.clause),
                   (tuple(valeur for valeur in assertees if valeur in dans), phrase.cles, phrase.clause,
                    frozenset()))
    else:
        parties = ((assertees, phrase.cles, portee, frozenset()),)
    atomes, ecartees = [], len(conditionnelles)
    if phrase.marqueur != "exclusion":   # « le plafond de 15 % ne s'applique pas aux JEI » ne nie pas le plafond
        for valeurs, cles, portee_partie, sauf in parties:
            produits, ambigues = _numeriques(phrase, lecture, valeurs, cles, portee_partie, sauf, derogatoire,
                                             not exception)
            atomes += produits
            ecartees += ambigues
    if not atomes and len(phrase.cles) >= MIN_CLES_LOGIQUE:
        _, cles, portee_partie, sauf = parties[0]
        negatif = phrase.negation or phrase.marqueur == "exclusion"
        atomes.append(_Atome(phrase, cles, (cles - portee_partie) or cles, portee_partie, sauf, None, None, None,
                             None, False, negatif, derogatoire, 0))
    return sorted(atomes, key=lambda atome: (atome.position, atome.operateur or "")), ecartees


# ------------------------------------------------------------------------------------------ grandeurs et conditions

def _recouvre(a: frozenset, b: frozenset) -> bool:
    """Vrai si deux jeux de clés nomment la même grandeur : le plus court est porté à 60 % au moins par l'autre,
    deux clés communes dès qu'il en a deux."""
    petit, communs = min(len(a), len(b)), len(a & b)
    return petit > 0 and communs >= min(2, petit) and communs >= SEUIL_GRANDEUR * petit


def _meme_grandeur(a: _Atome, b: _Atome) -> bool:
    """Même unité (ou deux propositions logiques), entités compatibles (l'une contient l'autre), clés qui se
    recouvrent, clause de portée comprise ou non."""
    if a.genre != b.genre:
        return False
    propres_a, propres_b = a.phrase.propres, b.phrase.propres
    if not (propres_a <= propres_b or propres_b <= propres_a):
        return False
    if a.genre is None:
        return tribunal._paraphrase(a.cles, b.cles) or tribunal._paraphrase(a.noyau, b.noyau)
    return _recouvre(a.cles, b.cles) or _recouvre(a.noyau, b.noyau)


def _origine(atome: _Atome) -> tuple:
    return atome.phrase.rang, atome.phrase.ordre


def _classes(atomes: tuple) -> list:
    """Numéro de grandeur de chaque atome (union-find, numéros dans l'ordre de première apparition). Une
    dérogation chiffrée restée seule (« Toutefois, ce plafond est porté à 25 % ») rejoint la grandeur de même unité
    qui la précède dans son passage."""
    parent = list(range(len(atomes)))

    def racine(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def unir(i: int, j: int) -> None:
        ri, rj = racine(i), racine(j)
        parent[max(ri, rj)] = min(ri, rj)

    index = {}
    for i, atome in enumerate(atomes):
        for j in sorted({j for cle in atome.cles for j in index.get(cle, ())}):
            if racine(i) != racine(j) and _meme_grandeur(atomes[j], atome):
                unir(i, j)
        for cle in atome.cles:
            index.setdefault(cle, []).append(i)
    tailles = {}
    for i in range(len(atomes)):
        tailles[racine(i)] = tailles.get(racine(i), 0) + 1
    for i, atome in enumerate(atomes):
        if atome.derogatoire and atome.genre is not None and tailles[racine(i)] == 1:
            for j in range(i - 1, -1, -1):
                autre = atomes[j]
                if autre.phrase.rang != atome.phrase.rang:
                    break
                if autre.genre == atome.genre and _origine(autre) != _origine(atome):
                    unir(i, j)
                    break
    numeros = {}
    return [numeros.setdefault(racine(i), len(numeros)) for i in range(len(atomes))]


def _gardes(atomes: tuple, classes: list) -> list:
    """Condition de chaque atome : ce que sa clause de portée (ou, pour une dérogation, son énoncé) ajoute aux clés
    communes de sa grandeur. « Le plafond pour la déduction » n'ajoute rien au « plafond de déduction » : pas de
    condition. Un énoncé qui reprend l'exception déclarée par une règle (« sauf C ») reçoit cette condition."""
    membres = {}
    for i, classe in enumerate(classes):
        membres.setdefault(classe, []).append(i)
    gardes = [frozenset()] * len(atomes)
    for indices in membres.values():
        if len(indices) < 2:
            continue
        communes = frozenset.intersection(*(atomes[i].cles for i in indices))
        for i in indices:
            atome = atomes[i]
            gardes[i] = (atome.portee or (atome.cles if atome.derogatoire else frozenset())) - communes
        for i in indices:
            sauf = atomes[i].sauf - communes
            if not sauf:
                continue
            for j in indices:
                if not gardes[j] and _origine(atomes[j]) != _origine(atomes[i]) and sauf <= atomes[j].phrase.cles:
                    gardes[j] = sauf
    return gardes


def _creneaux(atomes: tuple, classes: list) -> list:
    """Créneaux de chaque atome : ses années, sinon le créneau intemporel 0 et toutes les années de sa grandeur."""
    annees = {}
    for atome, classe in zip(atomes, classes, strict=True):
        annees.setdefault(classe, set()).update(atome.phrase.effectives)
    return [tuple(sorted(atome.phrase.effectives)) or (0, *sorted(annees[classe]))
            for atome, classe in zip(atomes, classes, strict=True)]


def _etiquette(garde: frozenset) -> str | None:
    return " ".join(sorted(garde)) or None


class _Analyse(NamedTuple):
    atomes: tuple
    classes: list
    gardes: list
    creneaux: list
    phrases: int
    sans_proposition: int
    valeurs_ecartees: int


def _analyser(phrases: tuple) -> _Analyse:
    atomes, ecartees, muettes = [], 0, 0
    for phrase in phrases:
        produits, rejetees = _atomes_phrase(phrase)
        atomes += produits
        ecartees += rejetees
        muettes += not produits
    if len(atomes) > MAX_NOEUDS:
        raise ErreurCompilation(f"trop de propositions : {len(atomes)}, {MAX_NOEUDS} au plus")
    atomes = tuple(atomes)
    classes = _classes(atomes)
    return _Analyse(atomes, classes, _gardes(atomes, classes), _creneaux(atomes, classes), len(phrases), muettes,
                    ecartees)


# -------------------------------------------------------------------------------------------------- structures

@dataclass(frozen=True)
class NoeudPreuve:
    """Proposition atomique sourcée. `operateur` et `valeur` sont absents d'une proposition logique ; `<=` pose un
    plafond, `>=` un plancher. `hash_sha256` est le SHA-256 du passage d'origine, `extrait` la phrase."""
    id: str
    grandeur: str
    entite: str | None
    predicat: str
    operateur: str | None
    valeur: float | None
    unite: str | None
    libelle: str | None
    approximatif: bool
    periode: tuple
    polarite: str
    condition: str | None
    sauf: str | None
    source: str
    hash_sha256: str
    extrait: str
    pertinence: float = 0.0

    def vers_dict(self) -> dict:
        return {"id": self.id, "grandeur": self.grandeur, "entite": self.entite, "predicat": self.predicat,
                "operateur": self.operateur, "valeur": self.valeur, "unite": self.unite, "libelle": self.libelle,
                "approximatif": self.approximatif, "periode": list(self.periode), "polarite": self.polarite,
                "condition": self.condition, "sauf": self.sauf, "source": self.source,
                "hash_sha256": self.hash_sha256, "extrait": self.extrait, "pertinence": self.pertinence}


@dataclass(frozen=True)
class AretePreuve:
    """Arête typée du graphe : `source` IMPLIQUE, EXCEPTE, CONTREDIT ou PRECISE `cible` ; `preuve` dit ce que Z3 a
    établi pour la poser."""
    source: str
    cible: str
    type: str
    preuve: str

    def vers_dict(self) -> dict:
        return {"source": self.source, "cible": self.cible, "type": self.type, "preuve": self.preuve}


@dataclass(frozen=True)
class GraphePreuvesCertifie:
    """Graphe de preuves scellé. `signature` couvre tout le contenu sauf les mesures du poste : la latence et le
    nombre d'appels au solveur."""
    requete: str
    noeuds: tuple
    aretes: tuple
    ordre_topologique: tuple
    verdict: str
    verification_z3: dict
    conflits: tuple
    exceptions_resolues: tuple
    contexte_epure: dict
    corpus: dict
    statistiques: dict
    signature: str
    appels_z3: int = 0
    latence_ms: float = 0.0

    def corps(self) -> dict:
        """Contenu scellé, en types JSON."""
        return json.loads(json.dumps({
            "schema": SCHEMA, "version": VERSION, "requete": self.requete, "verdict": self.verdict,
            "noeuds": [noeud.vers_dict() for noeud in self.noeuds],
            "aretes": [arete.vers_dict() for arete in self.aretes],
            "ordre_topologique": list(self.ordre_topologique), "verification_z3": self.verification_z3,
            "conflits": list(self.conflits), "exceptions_resolues": list(self.exceptions_resolues),
            "contexte_epure": self.contexte_epure, "corpus": self.corpus, "statistiques": self.statistiques,
            "tokens_cloud": 0}))

    def vers_dict(self) -> dict:
        return {**self.corps(), "signature": {"algorithme": "SHA-256", "empreinte": self.signature},
                "appels_z3": self.appels_z3, "latence_ms": self.latence_ms}


class GrapheAcyclique:
    """Graphe orienté acyclique strict. `ajouter` refuse toute arête qui fermerait un cycle : le graphe est
    acyclique après chaque insertion, pas seulement au contrôle final."""

    def __init__(self, noeuds):
        self._successeurs = {noeud: {} for noeud in noeuds}
        self._rang = {noeud: rang for rang, noeud in enumerate(self._successeurs)}
        self._entrants = dict.fromkeys(self._successeurs, 0)

    def atteint(self, depart: str, arrivee: str) -> bool:
        """Vrai s'il existe un chemin orienté de `depart` à `arrivee` (un nœud s'atteint lui-même)."""
        pile, vus = [depart], {depart}
        while pile:
            noeud = pile.pop()
            if noeud == arrivee:
                return True
            for suivant in self._successeurs[noeud]:
                if suivant not in vus:
                    vus.add(suivant)
                    pile.append(suivant)
        return False

    def ajouter(self, source: str, cible: str, type_arete: str) -> None:
        if type_arete not in TYPES_ARETES:
            raise ErreurCycle(f"arête {source} -> {cible} : type inconnu « {type_arete} »")
        if source not in self._successeurs or cible not in self._successeurs:
            raise ErreurCycle(f"arête {source} -> {cible} : nœud inconnu")
        if source == cible:
            raise ErreurCycle(f"arête {source} -> {cible} : boucle sur un nœud")
        if cible in self._successeurs[source]:
            raise ErreurCycle(f"arête {source} -> {cible} : déjà posée")
        if self._successeurs[cible] and self._entrants[source] and self.atteint(cible, source):
            raise ErreurCycle(f"arête {source} -> {cible} : elle fermerait un cycle")
        self._successeurs[source][cible] = type_arete
        self._entrants[cible] += 1

    def aretes(self) -> list:
        return [(source, cible, type_arete) for source, cibles in self._successeurs.items()
                for cible, type_arete in cibles.items()]

    def ordre_topologique(self) -> tuple:
        """Ordre de Kahn : chaque source avant ses cibles, le nœud le plus récent d'abord à égalité. Sa longueur
        est la preuve d'acyclicité : un cycle laisserait des nœuds hors de l'ordre."""
        entrants = dict(self._entrants)
        tas = [-self._rang[noeud] for noeud, nombre in entrants.items() if not nombre]
        heapq.heapify(tas)
        noms, ordre = list(self._successeurs), []
        while tas:
            noeud = noms[-heapq.heappop(tas)]
            ordre.append(noeud)
            for suivant in self._successeurs[noeud]:
                entrants[suivant] -= 1
                if not entrants[suivant]:
                    heapq.heappush(tas, -self._rang[suivant])
        if len(ordre) != len(noms):
            raise ErreurCycle("cycle détecté : aucun ordre topologique")
        return tuple(ordre)


# ------------------------------------------------------------------------------------------------------ preuve Z3

_LOCAL = threading.local()


def _contexte():
    """Contexte Z3 du fil courant : un contexte ne se partage pas entre fils, en créer un coûte 3 ms."""
    contexte = getattr(_LOCAL, "contexte", None)
    if contexte is None:
        contexte = _LOCAL.contexte = z3.Context()
    return contexte


class _Session:
    """Session Z3 d'une compilation : variables par grandeur et créneau, axiomes, littéraux d'activation des
    nœuds, gardes des conditions, et le compte des appels au solveur."""

    def __init__(self):
        self.ctx = _contexte()
        self.solveur = z3.Solver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.variables, self.formules, self.actifs, self.negations, self.gardes = {}, {}, {}, {}, {}
        self.rationnels = {}
        self.contraintes = self.verifications = 0
        self.brut = z3.Bool("brut", self.ctx)        # vrai : toute proposition vaut, quelle que soit sa condition
        self.hors_brut = z3.Not(self.brut)

    def ajouter(self, contrainte) -> None:
        self.solveur.add(contrainte)
        self.contraintes += 1

    def variable(self, sorte: str, classe: int, creneau: int):
        cle = (sorte, classe, creneau)
        variable = self.variables.get(cle)
        if variable is None:
            nom = f"{sorte}_g{classe + 1}_{creneau}"
            variable = self.variables[cle] = z3.Bool(nom, self.ctx) if sorte == "b" else z3.Real(nom, self.ctx)
            for petite, grande in _ORDRES:
                if sorte in (petite, grande):
                    autre = self.variables.get((grande if sorte == petite else petite, classe, creneau))
                    if autre is not None:
                        self.ajouter(variable <= autre if sorte == petite else autre <= variable)
        return variable

    def _terme(self, atome: _Atome, classe: int, creneau: int):
        if atome.genre is None:
            terme = self.variable("b", classe, creneau)
        elif atome.operateur in _SORTE_DE:
            cible = self.variable(_SORTE_DE[atome.operateur], classe, creneau)
            if atome.approx:
                bornes = sorted((atome.valeur * (1 - TOLERANCE_APPROX), atome.valeur * (1 + TOLERANCE_APPROX)))
                terme = z3.And(cible >= self._rationnel(bornes[0]), cible <= self._rationnel(bornes[1]))
            else:
                terme = cible == self._rationnel(atome.valeur)
        else:
            mesure = self.variable("x", classe, creneau)
            seuil = self._rationnel(atome.valeur)
            terme = mesure > seuil if atome.operateur == ">" else mesure < seuil
        return z3.Not(terme) if atome.negatif else terme

    def _rationnel(self, valeur: Fraction):
        if valeur not in self.rationnels:
            self.rationnels[valeur] = z3.RatVal(valeur.numerator, valeur.denominator, self.ctx)
        return self.rationnels[valeur]

    def garde(self, etiquette: str):
        if etiquette not in self.gardes:
            self.gardes[etiquette] = z3.Bool(f"cond_{len(self.gardes) + 1}", self.ctx)
        return self.gardes[etiquette]

    def declarer(self, noeud: int, atome: _Atome, classe: int, creneaux: tuple, garde: str | None,
                 gardes_classe: tuple) -> None:
        """Pose `actif(noeud) et condition => proposition`. Un cas particulier vaut sous sa garde ; une règle
        générale s'efface sous les gardes des cas particuliers de sa grandeur."""
        termes = [self._terme(atome, classe, creneau) for creneau in creneaux]
        formule = self.formules[noeud] = termes[0] if len(termes) == 1 else z3.And(*termes)
        actif = self.actifs[noeud] = z3.Bool(f"actif_{noeud + 1}", self.ctx)
        if garde:
            actif = z3.And(actif, z3.Or(self.brut, self.garde(garde)))
        elif gardes_classe:
            actif = z3.And(actif, z3.Or(self.brut, z3.Not(z3.Or(*(self.garde(g) for g in gardes_classe)))))
        self.ajouter(z3.Implies(actif, formule))

    def negation(self, noeud: int):
        """Littéral qui pose la négation d'une proposition : sert à prouver une conséquence (A et non B : UNSAT)."""
        if noeud not in self.negations:
            self.negations[noeud] = z3.Bool(f"nie_{noeud + 1}", self.ctx)
            self.ajouter(z3.Implies(self.negations[noeud], z3.Not(self.formules[noeud])))
        return self.negations[noeud]

    def insatisfiable(self, *hypotheses) -> bool:
        resultat = self.solveur.check(*hypotheses)
        self.verifications += 1
        if resultat == z3.unknown:
            raise ErreurCompilation(f"Z3 n'a pas conclu : {self.solveur.reason_unknown()}")
        return resultat == z3.unsat

    def monde(self, etiquette: str | None) -> list:
        """Hypothèses d'un monde : le monde général (aucune condition vraie) ou celui d'une seule condition."""
        return [self.hors_brut, *(garde if nom == etiquette else z3.Not(garde)
                                  for nom, garde in sorted(self.gardes.items()))]

    def coeur_z3(self, actifs: list, monde: list) -> set | None:
        """Nœuds du cœur d'insatisfiabilité rendu par Z3 (`unsat_core`), ou None si les nœuds actifs sont
        satisfiables ensemble dans ce monde. Ce cœur suffit à la contradiction, il n'est ni minimal ni stable."""
        if not self.insatisfiable(*(self.actifs[noeud] for noeud in actifs), *monde):
            return None
        extraits = {litteral.get_id() for litteral in self.solveur.unsat_core()}
        return {noeud for noeud in actifs if self.actifs[noeud].get_id() in extraits}

    def coeur(self, actifs: list, monde: list) -> list | None:
        """Cœur minimal canonique d'un conflit, ou None si les nœuds actifs sont satisfiables ensemble. Les nœuds
        sont retirés dans l'ordre tant que le reste demeure insatisfiable : chaque nœud gardé est nécessaire à
        la contradiction. Le cœur de Z3 guide la réduction sans la décider : un nœud hors du cœur connu se retire
        sans appel (le reste contient encore ce cœur), si bien que le résultat ne dépend pas du cœur que Z3 a
        choisi de rendre."""
        connu = self.coeur_z3(actifs, monde)
        if connu is None:
            return None
        gardes = list(actifs)
        for noeud in actifs:
            if noeud in connu:
                reduit = self.coeur_z3([autre for autre in gardes if autre != noeud], monde)
                if reduit is None:
                    continue                 # sans ce nœud la contradiction disparaît : il reste dans le cœur
                connu = reduit
            gardes.remove(noeud)
        if not gardes:
            raise ErreurCompilation("Z3 : contradiction sans proposition en cause")
        return gardes


class _Preuve(NamedTuple):
    forcees: list           # arêtes dont le sens est imposé : (source, cible, type, preuve)
    libres: list            # arêtes symétriques, à orienter : (a, b, type, preuve)
    coeurs: list            # (monde, nœuds) des cœurs minimaux de conflit
    mondes: list
    equivalents: dict       # représentant -> nœuds de même contrainte, lui compris
    variables: int
    contraintes: int
    verifications: int


def _prouver(analyse: _Analyse) -> _Preuve:
    """Traduit le graphe en contraintes Z3 et rend les relations prouvées. Les nœuds de même grandeur, créneaux,
    contrainte et condition sont équivalents : un seul, leur représentant, est soumis au solveur."""
    atomes, classes, gardes, creneaux = analyse.atomes, analyse.classes, analyse.gardes, analyse.creneaux
    groupes = {}
    for noeud, atome in enumerate(atomes):
        groupes.setdefault((classes[noeud], creneaux[noeud], atome.operateur, atome.valeur, atome.approx,
                            atome.negatif, gardes[noeud]), []).append(noeud)
    equivalents = {groupe[0]: groupe for groupe in groupes.values()}
    representants = sorted(equivalents)
    par_classe, gardes_classe = {}, {}
    for noeud in representants:
        par_classe.setdefault(classes[noeud], []).append(noeud)
        if gardes[noeud]:
            gardes_classe.setdefault(classes[noeud], set()).add(_etiquette(gardes[noeud]))
    paires = [(a, b) for membres in par_classe.values() for a, b in combinations(membres, 2)
              if (gardes[a] == gardes[b] or not gardes[a] or not gardes[b])
              and not set(creneaux[a]).isdisjoint(creneaux[b])]
    if len(paires) > MAX_PAIRES:
        raise ErreurCompilation(f"graphe trop dense : {len(paires)} paires de propositions à confronter, "
                                f"{MAX_PAIRES} au plus")
    session = _Session()
    for noeud in representants:
        session.declarer(noeud, atomes[noeud], classes[noeud], creneaux[noeud], _etiquette(gardes[noeud]),
                         tuple(sorted(gardes_classe.get(classes[noeud], ()))))
    forcees = [(avant, apres, IMPLIQUE, "énoncé équivalent : même grandeur, même contrainte")
               for groupe in equivalents.values() for avant, apres in pairwise(groupe)]
    libres, coeurs, mondes = [], [], []
    for a, b in paires:
        particulier, regle = (a, b) if gardes[a] else (b, a)
        if session.insatisfiable(session.actifs[a], session.actifs[b], session.brut):
            if gardes[a] == gardes[b]:
                libres.append((a, b, CONTREDIT, "z3 unsat : les deux propositions sont incompatibles"))
            else:
                forcees.append((particulier, regle, EXCEPTE, ("z3 unsat sans la condition « "
                                f"{_etiquette(gardes[particulier])} », sat avec elle")))
        elif gardes[a] != gardes[b]:
            forcees.append((particulier, regle, PRECISE, "z3 sat : cas particulier compatible avec la règle"))
        else:
            a_donne_b = session.insatisfiable(session.actifs[a], session.negation(b), session.brut)
            b_donne_a = session.insatisfiable(session.actifs[b], session.negation(a), session.brut)
            if a_donne_b:
                forcees.append((a, b, IMPLIQUE, "z3 : équivalence logique" if b_donne_a
                                else "z3 : conséquence logique (A et non B insatisfiable)"))
            elif b_donne_a:
                forcees.append((b, a, IMPLIQUE, "z3 : conséquence logique (A et non B insatisfiable)"))
            else:
                libres.append((a, b, PRECISE, "z3 sat : contraintes compatibles sur la même grandeur"))
    actifs = {classe: list(membres) for classe, membres in par_classe.items()}
    for etiquette in (None, *sorted(session.gardes)):
        hypotheses, propres = session.monde(etiquette), 0
        # preuve du monde entier, puis, s'il est contradictoire, recherche des cœurs grandeur par grandeur : deux
        # grandeurs ne partagent aucune variable, un cœur minimal tient donc dans une seule
        if session.insatisfiable(*(session.actifs[noeud] for membres in actifs.values() for noeud in membres),
                                 *hypotheses):
            for membres in actifs.values():
                while (coeur := session.coeur(membres, hypotheses)) is not None:
                    coeurs.append((etiquette or MONDE_GENERAL, tuple(coeur)))
                    membres.remove(max(coeur))   # le nœud le plus récent du cœur se retire, la recherche continue
                    propres += 1
            if not propres:
                raise ErreurCompilation("Z3 : monde contradictoire sans grandeur en cause")
        mondes.append({"monde": etiquette or MONDE_GENERAL, "resultat": "unsat" if propres else "sat",
                       "conflits_propres": propres})
    return _Preuve(forcees, libres, coeurs, mondes, equivalents, len(session.variables) + len(session.gardes),
                   session.contraintes, session.verifications)


def _orienter(nombre: int, forcees: list, libres: list) -> list:
    """Oriente les arêtes symétriques (CONTREDIT, PRECISE) le long d'un ordre topologique des arêtes imposées :
    toutes les arêtes suivent alors le même ordre total, aucun cycle n'est possible. À égalité le nœud le plus
    récent passe d'abord : sans contrainte, c'est lui qui contredit ou précise l'ancien."""
    suivants, entrants = {noeud: [] for noeud in range(nombre)}, [0] * nombre
    for source, cible, _, _ in forcees:
        suivants[source].append(cible)
        entrants[cible] += 1
    tas = [-noeud for noeud in range(nombre) if not entrants[noeud]]
    heapq.heapify(tas)
    rang = {}
    while tas:
        noeud = -heapq.heappop(tas)
        rang[noeud] = len(rang)
        for cible in suivants[noeud]:
            entrants[cible] -= 1
            if not entrants[cible]:
                heapq.heappush(tas, -cible)
    if len(rang) != nombre:
        raise ErreurCycle("cycle détecté parmi les arêtes imposées")
    return sorted(forcees + [(a, b, type_arete, preuve) if rang[a] < rang[b] else (b, a, type_arete, preuve)
                             for a, b, type_arete, preuve in libres])


# ---------------------------------------------------------------------------------------------------- compilation

def _enonce(atome: _Atome) -> str:
    """Forme courte d'une proposition, pour le constat d'un conflit."""
    if atome.genre is None:
        return "nié" if atome.negatif else "affirmé"
    approx = "environ " if atome.approx else ""
    return f"{'non ' if atome.negatif else ''}{atome.operateur} {approx}{atome.libelle}"


def _noeuds(analyse: _Analyse, cles_requete: frozenset) -> tuple:
    noeuds = []
    for rang, atome in enumerate(analyse.atomes):
        phrase = atome.phrase
        pertinence = round(len(cles_requete & phrase.cles) / len(cles_requete), 4) if cles_requete else 0.0
        noeuds.append(NoeudPreuve(
            id=f"N{rang + 1}", grandeur=f"G{analyse.classes[rang] + 1}",
            entite=" ".join(sorted(phrase.propres)) or None, predicat=" ".join(sorted(atome.cles)),
            operateur=atome.operateur, valeur=None if atome.valeur is None else float(atome.valeur),
            unite=atome.genre, libelle=atome.libelle, approximatif=atome.approx,
            periode=tuple(sorted(phrase.effectives)), polarite=NEGATIVE if atome.negatif else AFFIRMATIVE,
            condition=_etiquette(analyse.gardes[rang]), sauf=_etiquette(atome.sauf), source=phrase.source,
            hash_sha256=phrase.sha256, extrait=tribunal._extrait(phrase.texte), pertinence=pertinence))
    return tuple(noeuds)


def _conflits(analyse: _Analyse, preuve: _Preuve, noeuds: tuple) -> list:
    """Conflits isolés : les paires incompatibles prouvées par Z3 et les cœurs minimaux des mondes, sans doublon.
    `corroborants` : les nœuds équivalents à un nœud du cœur, donc pris dans le même conflit."""
    ensembles = {}
    for a, b, type_arete, _ in preuve.libres:
        if type_arete == CONTREDIT:
            ensembles[a, b] = _etiquette(analyse.gardes[a]) or MONDE_GENERAL
    for monde, coeur in preuve.coeurs:
        ensembles.setdefault(tuple(sorted(coeur)), monde)
    conflits = []
    for coeur, monde in sorted(ensembles.items()):
        corroborants = sorted(autre for noeud in coeur for autre in preuve.equivalents[noeud][1:])
        impliques = [noeuds[noeud] for noeud in (*coeur, *corroborants)]
        sources = sorted({noeud.source for noeud in impliques})
        conflits.append({
            "id": f"K{len(conflits) + 1}", "monde": monde,
            "type": NUMERIQUE if any(analyse.atomes[noeud].genre for noeud in coeur) else LOGIQUE,
            "coeur_minimal": [noeuds[noeud].id for noeud in coeur],
            "corroborants": [noeuds[noeud].id for noeud in corroborants],
            "constat": " contre ".join(_enonce(analyse.atomes[noeud]) for noeud in coeur),
            "sources": sources, "inter_sources": len(sources) > 1,
            "pertinence": max(noeud.pertinence for noeud in impliques)})
    return conflits


def _contexte_epure(analyse: _Analyse, noeuds: tuple, conflits: list) -> dict:
    """Contexte prêt pour la génération : les phrases dont aucune proposition n'est prise dans un conflit, dans
    l'ordre des sources, puis les contradictions à signaler sans les trancher."""
    litigieux = {identifiant for conflit in conflits
                 for identifiant in (*conflit["coeur_minimal"], *conflit["corroborants"])}
    par_phrase = {}
    for noeud, atome in zip(noeuds, analyse.atomes, strict=True):
        par_phrase.setdefault(_origine(atome), (atome.phrase, []))[1].append(noeud.id)
    propositions = [{"noeuds": identifiants, "source": phrase.source, "hash_sha256": phrase.sha256,
                     "texte": phrase.texte}
                    for phrase, identifiants in par_phrase.values() if litigieux.isdisjoint(identifiants)]
    lignes = [f"[{proposition['source']}] {proposition['texte']}" for proposition in propositions]
    if conflits:
        lignes += ["", ("Contradictions formelles entre propositions (écartées du contexte, à signaler sans les "
                       "trancher) :")]
        lignes += [f"- {conflit['id']} : {conflit['constat']} ({', '.join(conflit['sources'])})"
                   for conflit in conflits]
    return {"propositions": propositions, "ecartees": sorted(litigieux, key=lambda identifiant: int(identifiant[1:])),
            "texte": "\n".join(lignes)}


def _instruire(requete: str, passages) -> tuple:
    """(requête, phrases sources, nombre de passages, empreinte du corpus), ou `ErreurCompilation`."""
    try:
        requete = tribunal._texte("requete", requete, MAX_REQUETE)
        phrases, nombre, empreinte = tribunal._dossier(passages)
    except tribunal.ErreurTribunal as exc:
        raise ErreurCompilation(str(exc)) from exc
    if not nombre:
        raise ErreurCompilation("passages : au moins un passage est attendu")
    return requete, phrases, nombre, empreinte


def extraire_propositions(passages, requete: str | None = None) -> tuple:
    """Les `NoeudPreuve` de passages bruts, de blocs fractals ou d'un découpage de l'étape 53, sans preuve Z3."""
    _, phrases, _, _ = _instruire("extraction" if requete is None else requete, passages)
    cles = frozenset() if requete is None else frozenset().union(*(p.cles for p in tribunal._phrases(requete)))
    return _noeuds(_analyser(phrases), cles)


def compiler(requete: str, passages) -> GraphePreuvesCertifie:
    """Compile des passages en graphe de preuves certifié : propositions sourcées, DAG typé, verdict Z3, conflits
    isolés, exceptions résolues et contexte épuré. `passages` : textes, objets portant « texte », `BlocFractal` ou
    découpage fractal de l'étape 53 (seules ses feuilles sont lues)."""
    debut = time.perf_counter()
    requete, phrases, nombre, empreinte = _instruire(requete, passages)
    analyse = _analyser(phrases)
    cles_requete = frozenset().union(*(phrase.cles for phrase in tribunal._phrases(requete)))
    noeuds = _noeuds(analyse, cles_requete)
    preuve = _prouver(analyse)
    graphe = GrapheAcyclique(noeud.id for noeud in noeuds)
    aretes = []
    for source, cible, type_arete, justification in _orienter(len(noeuds), preuve.forcees, preuve.libres):
        graphe.ajouter(noeuds[source].id, noeuds[cible].id, type_arete)
        aretes.append(AretePreuve(noeuds[source].id, noeuds[cible].id, type_arete, justification))
    conflits = _conflits(analyse, preuve, noeuds)
    exceptions = [{"exception": arete.source, "regle": arete.cible,
                   "condition": noeuds[int(arete.source[1:]) - 1].condition,
                   "constat": " au lieu de ".join(_enonce(analyse.atomes[int(identifiant[1:]) - 1])
                                                  for identifiant in (arete.source, arete.cible))}
                  for arete in aretes if arete.type == EXCEPTE]
    numeriques = sum(1 for atome in analyse.atomes if atome.genre is not None)
    resultat = "unsat" if conflits else "sat"
    certificat = GraphePreuvesCertifie(
        requete=requete, noeuds=noeuds, aretes=tuple(aretes), ordre_topologique=graphe.ordre_topologique(),
        verdict=CONTRADICTION_Z3 if conflits else COHERENT_Z3,
        verification_z3={"solveur": "z3", "version": z3.get_version_string(), "resultat": resultat,
                         "mondes": preuve.mondes, "variables": preuve.variables,
                         "contraintes": preuve.contraintes,
                         "paires_incompatibles": [conflit["coeur_minimal"] for conflit in conflits
                                                  if len(conflit["coeur_minimal"]) == 2]},
        conflits=tuple(conflits), exceptions_resolues=tuple(exceptions),
        contexte_epure=_contexte_epure(analyse, noeuds, conflits),
        corpus={"passages": nombre, "phrases": analyse.phrases, "sha256": empreinte},
        statistiques={"propositions": len(noeuds), "numeriques": numeriques, "logiques": len(noeuds) - numeriques,
                      "grandeurs": len(set(analyse.classes)),
                      "conditions": len({garde for garde in analyse.gardes if garde}),
                      "phrases_sans_proposition": analyse.sans_proposition,
                      "valeurs_ecartees": analyse.valeurs_ecartees,
                      "aretes": {type_arete: sum(1 for arete in aretes if arete.type == type_arete)
                                 for type_arete in TYPES_ARETES}},
        signature="")
    signature = sceller(certificat.corps())["signature"]["empreinte"]
    return replace(certificat, signature=signature, appels_z3=preuve.verifications,
                   latence_ms=round((time.perf_counter() - debut) * 1000, 3))


def compiler_graphe_preuves(requete: str, passages) -> dict:
    """Forme JSON du graphe certifié : c'est la sortie de l'outil MCP `compiler_graphe_preuves`."""
    return compiler(requete, passages).vers_dict()


def controler_graphe(graphe: dict, passages=None) -> list:
    """Anomalies d'un graphe certifié : scellé, nœuds uniques, arêtes typées entre nœuds connus, acyclicité
    reprouvée, ordre topologique respecté, verdict cohérent avec les conflits, contexte épuré sans nœud en conflit.
    Avec `passages`, chaque extrait est relu dans le passage dont il porte l'empreinte et la compilation est
    rejouée : le certificat doit se reproduire à l'identique."""
    anomalies = []
    try:
        if not verifier_signature(graphe):
            anomalies.append("signature : le graphe a changé depuis son scellement")
        identifiants = [noeud["id"] for noeud in graphe["noeuds"]]
        if len(set(identifiants)) != len(identifiants):
            anomalies.append("noeuds : identifiants en double")
        try:
            relu = GrapheAcyclique(identifiants)
            for arete in graphe["aretes"]:
                relu.ajouter(arete["source"], arete["cible"], arete["type"])
            relu.ordre_topologique()
        except ErreurCycle as exc:
            anomalies.append(f"aretes : {exc}")
        place = {identifiant: position for position, identifiant in enumerate(graphe["ordre_topologique"])}
        if sorted(place) != sorted(identifiants) or any(
                place.get(arete["source"], 0) >= place.get(arete["cible"], 0) for arete in graphe["aretes"]):
            anomalies.append("ordre_topologique : il ne range pas chaque source avant sa cible")
        conflits = graphe["conflits"]
        contredit = any(arete["type"] == CONTREDIT for arete in graphe["aretes"])
        attendu = CONTRADICTION_Z3 if conflits else COHERENT_Z3
        if graphe["verdict"] != attendu or (contredit and not conflits) or (
                graphe["verification_z3"]["resultat"] != ("unsat" if conflits else "sat")):
            anomalies.append("verdict : incohérent avec les conflits et les arêtes CONTREDIT")
        litigieux = {identifiant for conflit in conflits
                     for identifiant in (*conflit["coeur_minimal"], *conflit["corroborants"])}
        if not litigieux <= set(identifiants):
            anomalies.append("conflits : nœud inconnu")
        if any(not litigieux.isdisjoint(proposition["noeuds"])
               for proposition in graphe["contexte_epure"]["propositions"]):
            anomalies.append("contexte_epure : une proposition en conflit y figure")
        if passages is not None:
            textes = {}
            for _, texte in (lacunes._lire_passage(p, rang) for rang, p in enumerate(tribunal._feuilles(passages))):
                textes[hashlib.sha256(texte.encode("utf-8")).hexdigest()] = texte
            for noeud in graphe["noeuds"]:
                if noeud["extrait"] not in textes.get(noeud["hash_sha256"], ""):
                    anomalies.append(f"{noeud['id']} : extrait introuvable dans le passage « {noeud['source']} »")
            if compiler(graphe["requete"], passages).signature != graphe["signature"]["empreinte"]:
                anomalies.append("certificat : la compilation des passages ne le reproduit pas")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        anomalies.append(f"graphe illisible : {type(exc).__name__}")
    return anomalies


def main(argv=None) -> int:
    lecteur = argparse.ArgumentParser(prog="python -m src.compilateur_graphe_preuves",
                                      description="Compilateur de contexte en graphe de preuves Z3 (v1.44).")
    lecteur.add_argument("--requete", required=True, help="question posée")
    lecteur.add_argument("--passage", action="append", default=[], help="passage source (répétable)")
    lecteur.add_argument("--document", help="document brut (UTF-8) : découpé fractalement (étape 53), puis lu "
                                            "bloc par bloc")
    lecteur.add_argument("--resume", action="store_true", help="verdict, conflits et contexte épuré seulement")
    lecteur.add_argument("--strict", action="store_true", help="code de sortie 1 si Z3 prouve une contradiction")
    options = lecteur.parse_args(argv)
    try:
        passages = list(options.passage)
        if options.document is not None:
            from src import decoupage_fractal_entropie as fractal
            passages += fractal.decouper(Path(options.document).read_text(encoding="utf-8")).feuilles()
        sortie = compiler_graphe_preuves(options.requete, passages)
    except (OSError, ValueError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    contradiction = sortie["verdict"] == CONTRADICTION_Z3
    if options.resume:
        sortie = {cle: sortie[cle] for cle in ("verdict", "verification_z3", "conflits", "exceptions_resolues",
                                               "contexte_epure", "signature", "appels_z3", "latence_ms")}
    try:  # une console qui ne sait pas écrire « € » rend le caractère échappé plutôt qu'une erreur
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    print(json.dumps(sortie, ensure_ascii=False, indent=2))
    return 1 if options.strict and contradiction else 0


if __name__ == "__main__":
    sys.exit(main())
