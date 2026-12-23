"""Simulateur d'impact et jumeau décisionnel (étape 60, v1.49) : troisième étape de la Symphonie N°6.

Une politique écrite fixe des plafonds, des planchers et des seuils ; un tableau porte les montants du moment.
« Que se passe-t-il si le montant augmente de 20 % ? » ne se lit dans aucun passage : il faut appliquer la
variation, la propager aux grandeurs qui en dépendent, puis confronter chaque grandeur à sa borne. Ce module le
fait sans modèle : il lit les règles chiffrées, bâtit un jumeau paramétrique, applique un scénario et remet à
Z3 la preuve que toutes les bornes tiennent, ou la liste exacte de celles qui cèdent.

Chaîne de traitement
--------------------
1. Lecture (`JumeauDecisionnel`). Chaque phrase rend au plus un énoncé par proposition :
   - une valeur d'état : « Le montant du prêt est de 80 000 € », « Effectif : 45 salariés » ;
   - une borne (`RegleParametrique`) : PLAFOND (« ne peut pas dépasser », « est plafonné à », « au plus », « le
     plafond de... est de »), PLANCHER (« ne peut pas être inférieur à », « au moins », « le minimum de... est
     de »), OBLIGATION (« doit être égal à »), intervalle (« compris entre 30 et 60 jours ») ;
   - un seuil conditionnel : « Si le montant dépasse 50 000 €, le taux ne peut pas dépasser 5 % » ;
   - une formule de propagation : « Les intérêts sont égaux au montant multiplié par le taux », « Le coût est
     la somme du montant et des frais », « commission = 2 % du montant » ;
   - une borne paramétrique : « Le plafond d'exposition est égal à 25 % des fonds propres ».
   Un tableau est lu par l'étape 58 (`TableauStructure2D`) : chaque ligne est une grandeur, une colonne
   « Plafond », « Maximum » ou « Limite » borne par le haut, « Plancher » ou « Minimum » par le bas, les autres
   colonnes chiffrées portent l'état. Les égalités que l'étape 58 relève (total = somme des postes, quantité ×
   prix, solde progressif) deviennent des formules : modifier un poste modifie son total.
2. Scénario (`ScenarioWhatIf`). Chaque `PerturbationParametrique` désigne une grandeur par ses mots et la
   déplace : ABSOLU ajoute l'amplitude à la valeur (dans l'unité de la grandeur), RELATIF_PCT la multiplie par
   (1 + amplitude / 100). Les effets sont propagés dans l'ordre des dépendances, en arithmétique rationnelle
   exacte ; une perturbation portée sur une grandeur dérivée s'applique à sa valeur recalculée.
3. Preuve Z3. Chaque grandeur dont dépend une règle est une variable `z3.Real` : une grandeur de base est fixée
   à sa valeur, une grandeur dérivée à sa formule, une grandeur perturbée dépend de l'amplitude, elle-même
   variable. Z3 rejoue donc la propagation. Deux requêtes jugent un état : la première (SAT) établit que les
   définitions admettent un état ; la seconde (UNSAT) prouve qu'aucun état ne s'écarte des valeurs du calcul
   exact ni du statut attendu d'une seule règle. Sans borne franchie, le verdict est `SCENARIO_CONFORME_Z3` ;
   sinon chacune devient une `VIOLATION_SEUIL_Z3` avec la valeur projetée, la limite, l'écart exact et la
   marge dont la grandeur disposait avant le scénario. L'état initial est jugé de la même façon.
4. Marges et point de rupture. Chaque règle porte sa marge (distance exacte à la limite, et sa part de la
   limite). Pour chaque grandeur perturbée dont une règle dépend, le calcul exact résout l'amplitude qui amène
   la grandeur bornée exactement sur sa limite, les autres perturbations tenues, et Z3 prouve, l'amplitude
   laissée libre, que la grandeur est sur sa limite si et seulement si l'amplitude vaut cette valeur : c'est
   l'amplitude de rupture, rendue seulement si elle existe et si elle est unique.
5. Rapport (`RapportSimulationWhatIf`) : règles extraites, état initial et projeté, contrôles, violations,
   marges, réserves, verdict et certificat. Le tout est scellé SHA-256, hors latence : mêmes passages et même
   scénario, même empreinte.

Conventions : les montants sont ramenés à l'euro (« 80 k€ » vaut 80 000 €). Dans une formule, une grandeur en %
entre pour sa fraction (5 % vaut 0,05) et un résultat dont l'unité est le % est rendu en points de pourcentage.
Une grandeur est désignée par ses mots pleins : « montant » désigne « montant du prêt » si elle est seule à
porter ce mot ; une désignation qui convient à plusieurs grandeurs est refusée.

Limites assumées : la lecture est lexicale. Une règle formulée autrement n'est pas extraite, et une règle dont
la grandeur n'a pas de valeur dans les passages est rendue `NON_EVALUEE` avec son motif : le verdict porte sur les
règles évaluées, `couverture` dit lesquelles. Une condition illisible (« si le client est une PME ») écarte la
règle et laisse une réserve, plutôt que de la généraliser. Un seuil conditionnel n'a pas de point de rupture.
Les formules sont lues sans parenthèses, la multiplication et la division avant l'addition ; le point de
rupture n'est rendu que si la grandeur bornée dépend de l'amplitude de façon affine, et pour les huit premiers
couples (règle, grandeur perturbée) d'un rapport. La preuve établit
que le scénario respecte les bornes écrites, pas que ces bornes sont les bonnes ni que les valeurs sont vraies.

    python -m src.simulateur_impact_whatif --fichier politique.md --perturbation "montant=20" --relatif
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field, replace
from decimal import Decimal
from fractions import Fraction
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

import z3

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/simulateur_impact_whatif.py »
    sys.path.insert(0, str(RACINE_PROJET))

from src import parseur_tableaux_z3 as tableaux

VERSION = "1.49"
SCHEMA = "usine-gnj/simulateur-whatif/1"
CONFORME = "SCENARIO_CONFORME_Z3"
VIOLATION = "VIOLATION_SEUIL_Z3"
INDETERMINE = "INDETERMINE_Z3"
SANS_REGLE = "AUCUNE_REGLE_EVALUABLE"
VERDICTS = (CONFORME, VIOLATION, INDETERMINE, SANS_REGLE)
RESPECTEE, NON_EVALUEE = "RESPECTEE_Z3", "NON_EVALUEE"
STATUTS = (RESPECTEE, VIOLATION, INDETERMINE, NON_EVALUEE)
PLAFOND, PLANCHER, OBLIGATION = "PLAFOND", "PLANCHER", "OBLIGATION"
NATURES = (PLAFOND, PLANCHER, OBLIGATION)
ABSOLU, RELATIF_PCT = "ABSOLU", "RELATIF_PCT"
MODES = (ABSOLU, RELATIF_PCT)
DECLAREE, DERIVEE = "DECLAREE", "DERIVEE"
NATURE_DE = {"<=": PLAFOND, "<": PLAFOND, ">=": PLANCHER, ">": PLANCHER, "=": OBLIGATION}
NOM_NATURE = {PLAFOND: "un plafond", PLANCHER: "un plancher", OBLIGATION: "une obligation"}
OPERATEURS = tuple(NATURE_DE)

BUDGET_LATENCE_MS = 15.0
DELAI_Z3_MS = 250
MAX_PASSAGES = 64
MAX_CARACTERES = 200_000
MAX_PHRASE = 400
MAX_VARIABLES = 256
MAX_REGLES = 128
MAX_PERTURBATIONS = 32
MAX_CLES = 6                    # mots pleins d'une grandeur ; au-delà, le groupe n'est pas un nom de grandeur
MAX_LIBELLE = 80
MAX_RUPTURES = 8                # points de rupture résolus par Z3 dans un rapport
MAX_CONSTANTES = 4096           # constantes rationnelles Z3 gardées par fil
MAX_JUMEAUX = 16                # jumeaux gardés en mémoire : un même corpus sert plusieurs scénarios
HORS_SCELLE = ("certificat", "latence_ms", "budget_latence_ms", "dans_budget_latence")


class ErreurSimulation(ValueError):
    """Entrée refusée : passages hors bornes, scénario mal formé, grandeur inconnue ou ambiguë, état initial
    contradictoire, formules en cycle."""


# ------------------------------------------------------------------------------------------------ lexique
def _table_plate() -> dict:
    table = {ord(c): " " for c in "\u00a0\u202f\u2009\u2007\t"}
    table.update({ord(c): "'" for c in "’‘`"})
    table.update({ord(c): "-" for c in "−–"})
    for code in range(0xC0, 0x180):
        base = unicodedata.normalize("NFD", chr(code))[0]
        if base != chr(code):
            table[code] = base
    return table


_TABLE_PLATE = _table_plate()
_MOTS_VIDES = frozenset({
    "le", "la", "les", "un", "une", "des", "du", "de", "au", "aux", "a", "et", "ou", "en", "dans", "sur", "par",
    "pour", "chez", "avec", "sans", "ce", "cet", "cette", "ces", "son", "sa", "ses", "leur", "leurs", "notre",
    "nos", "votre", "vos", "qui", "que", "qu", "dont", "est", "sont", "ne", "pas", "il", "elle", "ils", "elles",
    "on", "y", "se", "si", "tout", "toute", "tous", "entre", "toutes", "chaque", "actuel", "actuelle", "actuels",
    "actuelles", "actuellement", "courant", "courante", "concernant", "conformement", "selon", "ainsi", "donc",
    "alors", "toutefois", "cependant", "neanmoins", "or", "mais"})
_MOTS_PLAFOND = frozenset({"plafond", "maximum", "maximal", "maximau", "maxi", "max", "limit"})
_MOTS_PLANCHER = frozenset({"plancher", "minimum", "minimal", "minimau", "mini", "min"})
_MOTS_SEUIL = frozenset({"seuil", "born"})
_MOTS_BORNE = _MOTS_PLAFOND | _MOTS_PLANCHER | _MOTS_SEUIL
_RE_MOT = re.compile(r"[a-z0-9]+")
_RE_PHRASE = re.compile(r"(?<=[.;!?])\s+")
_RE_PUCE = re.compile(r"^\s*(?:#+|[-*•>]|\d+[.)])\s+")
_RE_TABULAIRE = re.compile(r"(?m)^[ \t]*\|.*\|[ \t]*$|\t|\S {2,}\S.*\n.*\S {2,}\S")
_RE_ARTICLE_TETE = re.compile(r"^(?:(?:le|la|les|un|une|des|du|de|ce|cet|cette|ces|entre)\s+|[ld]['’])+",
                              re.IGNORECASE)
_RE_MOT_BORNE = re.compile(r"\b(?:plafond|plancher|maximum|minimum|limite|seuil)s?\s+(?:m(?:ax|in)im\w+\s+)?"
                           r"(?:(?:de la|du|des|de)\s+|de l['’]|d['’])|\s+(?:m(?:ax|in)im\w+|maxi?|mini?)\b",
                           re.IGNORECASE)
_RE_NOMBRE = re.compile(
    r"(?<![\w.,])(?P<signe>[+-])?\s?(?P<corps>\d{1,3}(?: \d{3})+(?:,\d+)?|\d+(?:[.,]\d+)?)"
    r"(?:\s?(?P<unite>mds? ?€|milliards? d'euros|m€|millions? d'euros|k€|milliers? d'euros|€|euros?|eur|%"
    r"|pour cent|jours?(?: ouvres| ouvrables| calendaires)?|semaines?|mois|ans?|annees?|heures?|salaries?|etp"
    r"|personnes?|collaborateurs?|employes?|agents?|unites?)(?!\w))?")
_UNITES = (("milliard", "€", 10 ** 9), ("md", "€", 10 ** 9), ("million", "€", 10 ** 6), ("m€", "€", 10 ** 6),
           ("millier", "€", 1000), ("k€", "€", 1000), ("€", "€", 1), ("eur", "€", 1), ("%", "%", 1),
           ("pour cent", "%", 1), ("jour", "jours", 1), ("semaine", "semaines", 1), ("mois", "mois", 1),
           ("an", "ans", 1), ("heure", "heures", 1), ("etp", "ETP", 1), ("salarie", "personnes", 1),
           ("personne", "personnes", 1), ("collaborateur", "personnes", 1), ("employe", "personnes", 1),
           ("agent", "personnes", 1), ("unite", "unités", 1))

_MODAL = r"(?:peut|peuvent|pourra|pourront|doit|doivent|devra|devront|saurait|sauraient)"
_NEG = r"(?:pas|jamais|plus|en aucun cas)"
_ETRE = r"(?:est|sont|reste|restent|restera|demeure|demeurent|sera|seront)"
_TENIR = r"(?:etre|rester|demeurer)"
_SUP, _INF, _EGAL = r"superieure?s?", r"inferieure?s?", r"(?:egale?s?|egaux)"
_ADVERBE = r"(?:actuellement |aujourd'hui |desormais )?"
_SUIVI_D_UN_NOMBRE = r"(?=\s*(?:(?:de|environ)\s+|d')?[+-]?\d)"
_FORMES = (
    ("plafond", (rf"ne {_MODAL}(?: {_NEG})? (?:depasser|exceder|franchir|{_TENIR} {_SUP} a)"
                rf"|n(?:e |')(?:depasse\w*|excede\w*) {_NEG}|{_ETRE} (?:plafonne\w*|limite\w*|borne\w*) a"
                rf"|(?:{_MODAL} {_TENIR}|{_ETRE}) (?:{_INF} ou {_EGAL} a|d'au plus|au plus(?: de| {_EGAL} a)?"
                r"|au maximum(?: de)?)")),
    ("strict_haut", rf"(?:{_MODAL} {_TENIR}|{_ETRE}) (?:strictement )?{_INF} a|ne {_MODAL} {_NEG} atteindre"),
    ("plancher", (rf"ne {_MODAL}(?: {_NEG})? (?:{_TENIR} {_INF} a|descendre (?:sous|en dessous de|en-dessous de"
                 rf"|au-dessous de)|passer sous|tomber sous)"
                 rf"|(?:{_MODAL} {_TENIR}|{_ETRE}) (?:{_SUP} ou {_EGAL} a|d'au moins|au moins(?: de| {_EGAL} a)?"
                 rf"|au minimum(?: de)?)|{_MODAL} atteindre(?: au moins)?")),
    ("strict_bas", rf"(?:{_MODAL} {_TENIR}|{_ETRE}) (?:strictement )?{_SUP} a|{_MODAL} (?:depasser|exceder)"),
    ("obligation", rf"{_MODAL} {_TENIR} (?:{_EGAL} a|fixee?s? a|de|a)"),
    ("etat", (rf"(?:est|sont) {_ADVERBE}(?:{_EGAL} a|fixee?s? a|etablie?s? a|evaluee?s? a|estimee?s? a|de|a)"
             rf"|s'eleve(?:nt)? {_ADVERBE}a|s'etabli(?:t|ssent) a|atteint|atteignent|vaut|valent")),
)
_OPERATEUR_FORME = {"plafond": "<=", "strict_haut": "<", "plancher": ">=", "strict_bas": ">", "obligation": "=",
                    "etat": "", "signe": ""}
_RE_VERBE = re.compile(r"(?:(?<![\w'])(?:" + "|".join(f"(?P<{nom}>{motif})" for nom, motif in _FORMES)
                       + r")|(?P<signe>[:=](?=\s)))" + _SUIVI_D_UN_NOMBRE)
_RE_INTERVALLE = re.compile(rf"(?<![\w'])(?:{_MODAL} {_TENIR}|{_ETRE})(?: comprise?s?| situee?s?)? entre\s+")
_RE_AVANT_NOMBRE = re.compile(r"\s*(?:(?:de|environ)\s+|d')?")
_RE_ET = re.compile(r"\s+et\s+")
_RE_SUFFIXE = re.compile(r"\s*(?:(?P<plafond>au plus|au maximum|maximum|max)|(?P<plancher>au moins|au minimum"
                         r"|minimum|min))\b")
_RE_PORTEE = re.compile(r"\W*(?:pour|chez|concernant)\b")
_RE_RESTRICTION = re.compile(r"\W*(?:sauf|hors|a l'exception|excepte)\b")
_RE_CLAUSE = re.compile(r"\s+(?:et|mais)\s+(?=(?:le|la|les)\s|l')")
_COMPARAISONS = (
    ("ge", (rf"atteint ou depasse|(?:(?:est|sont) )?{_SUP} ou {_EGAL} a|(?:(?:est|sont) )?d'au moins|atteint"
           r"|atteignent")),
    ("gt", rf"depasse(?:nt)?|excede(?:nt)?|franchi\w*|(?:(?:est|sont) )?(?:strictement )?{_SUP} a|de plus de"),
    ("le", (rf"n(?:e |')(?:depasse|excede)(?:nt)? pas|(?:(?:est|sont) )?{_INF} ou {_EGAL} a"
           r"|(?:(?:est|sont) )?d'au plus")),
    ("lt", rf"(?:(?:est|sont) )?(?:strictement )?{_INF} a|(?:passe|descend|tombe)(?:nt)? sous|de moins de"),
    ("eq", rf"(?:est|sont) (?:de|{_EGAL} a)|vaut|valent"),
)
_OPERATEUR_COMPARAISON = {"ge": ">=", "gt": ">", "le": "<=", "lt": "<", "eq": "="}
_RE_COMPARAISON = re.compile(r"(?<![\w'])(?:" + "|".join(f"(?P<{nom}>{motif})" for nom, motif in _COMPARAISONS)
                             + r")" + _SUIVI_D_UN_NOMBRE)
_SI = r"si\s+|lorsque\s+|lorsqu'|quand\s+|des (?:lors )?que\s+|des (?:lors )?qu'"
_RE_SI = re.compile(rf"^(?P<mot>{_SI}|pour\s+)(?P<cond>.+?),\s+(?:alors\s+)?(?P<cons>.+)$")
_RE_SI_FIN = re.compile(rf"^(?P<cons>.+?),?\s+(?P<mot>{_SI})(?P<cond>.+)$")
_RE_FORMULE = re.compile(
    rf"^(?P<cible>[^=:,]{{2,80}}?)\s*(?:=|(?<!\w)(?:est|sont) {_EGAL} (?:a|au|aux)\b"
    r"|(?<!\w)correspond(?:ent)? (?:a|au|aux)\b|(?<!\w)se calcule(?:nt)? comme\b"
    r"|(?<!\w)(?:est|sont) (?P<forme>la somme|le produit|le rapport|le quotient|la difference)\b)\s*(?P<expr>.+)$")
_RE_OPERATEUR = re.compile(
    r"\s*(?:(?P<mul>multiplie\w* par\b|\bfois\b|×|\*|(?<=\s)x(?=\s))"
    r"|(?P<div>divise\w* par\b|rapporte\w* (?:a|au|aux)\b|/|÷)"
    r"|(?P<add>\bplus\b|augmente\w* d[e']|majore\w* d[e']|\+)"
    r"|(?P<sub>\bmoins\b|diminue\w* d[e']|minore\w* d[e']|(?<=\s)-(?=\s)))\s*")
_COUPES_FORME = {"la somme": r"\s*,\s+(?:et\s+)?|\s+et\s+", "le produit": r"\s+par\s+|\s+et\s+",
                 "le rapport": r"\s+sur\s+|\s+par\s+|\s+et\s+", "le quotient": r"\s+sur\s+|\s+par\s+|\s+et\s+",
                 "la difference": r"\s+et\s+"}
_RE_DETERMINANT = re.compile(r"\s*(?:(?:entre|de|du|des|a|au|aux|le|la|les|un|une)\s+|[dl]')*")
_RE_DE = re.compile(r"\s*(?:(?:de la|du|des|de)\s+|de l'|d')")


def _plat(texte: str) -> str:
    """Forme de lecture, de même longueur que le texte : minuscules, sans accents, blancs et apostrophes unifiés.
    Une position trouvée dans la forme plate désigne donc le même caractère dans le texte."""
    plat = texte.translate(_TABLE_PLATE)
    bas = plat.lower()
    return bas if len(bas) == len(texte) else "".join(c.lower() if len(c.lower()) == 1 else c for c in plat)


def _racine(mot: str) -> str:
    """Racine de comparaison : pluriel puis « e » final retirés (« totales », « total » : même mot)."""
    if len(mot) > 3 and mot[-1] in "sx":
        mot = mot[:-1]
    return mot[:-1] if len(mot) > 4 and mot[-1] == "e" else mot


def _racines(plat: str, debut: int = 0, fin: int | None = None) -> list:
    fin = len(plat) if fin is None else fin
    return [_racine(mot) for mot in _RE_MOT.findall(plat, debut, fin) if len(mot) > 1 and mot not in _MOTS_VIDES]


def _cles(texte: str) -> frozenset:
    """Mots pleins d'un nom de grandeur : ce sont eux qui l'identifient."""
    return frozenset(_racines(_plat(texte)))


def _libelle(texte: str) -> str:
    nu = " ".join(texte.split()).strip(" .:;,«»\"'()*_#")
    return _RE_ARTICLE_TETE.sub("", nu)[:MAX_LIBELLE].strip()


def _unite(brute: str) -> tuple:
    """(unité canonique, facteur d'échelle) : « k€ » rend (« € », 1000)."""
    nue = " ".join(brute.split())
    for prefixe, canonique, facteur in _UNITES:
        if nue.startswith(prefixe):
            return canonique, facteur
    return nue, 1


class _Nombre(NamedTuple):
    valeur: Fraction                   # ramenée à l'unité de base : « 80 k€ » vaut 80 000
    unite: str
    fin: int
    facteur: int


def _lire_nombre(plat: str, position: int, fin: int | None = None) -> _Nombre | None:
    """Nombre posé à `position`, avec son unité canonique et son facteur d'échelle."""
    trouve = _RE_NOMBRE.match(plat, position, len(plat) if fin is None else fin)
    if trouve is None:
        return None
    valeur = Fraction(Decimal(trouve["corps"].replace(" ", "").replace(",", ".")))
    unite, facteur = _unite(trouve["unite"] or "")
    return _Nombre((-valeur if trouve["signe"] == "-" else valeur) * facteur, unite, trouve.end(), facteur)


def _fraction(valeur, nom: str) -> Fraction:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not math.isfinite(valeur):
        raise ErreurSimulation(f"{nom} : un nombre fini est attendu")
    return Fraction(Decimal(str(valeur)))


def _num(valeur: Fraction | None):
    """Forme JSON d'une valeur exacte : entier quand elle l'est, flottant sinon."""
    if valeur is None:
        return None
    return int(valeur) if valeur.denominator == 1 else float(valeur)


def _exact(valeur: Fraction | None) -> str | None:
    return None if valeur is None else tableaux._decimal(valeur)


def _ecrit(valeur: Fraction, unite: str = "", signe: bool = False) -> str:
    """Écriture française pour les constats : « 120 000 € », « +7,5 % »."""
    return f"{tableaux._afficher(valeur, signe)} {unite}".strip()


def _compare(valeur: Fraction, operateur: str, limite: Fraction) -> bool:
    if operateur == "<=":
        return valeur <= limite
    if operateur == "<":
        return valeur < limite
    if operateur == ">=":
        return valeur >= limite
    return valeur > limite if operateur == ">" else valeur == limite


def _marge(operateur: str, valeur: Fraction, limite: Fraction) -> Fraction:
    """Distance à la limite, positive tant que la règle tient : ce que la grandeur peut encore perdre ou gagner."""
    if operateur in ("<=", "<"):
        return limite - valeur
    return valeur - limite if operateur in (">=", ">") else -abs(valeur - limite)


# ---------------------------------------------------------------------------------------------- structures
class _Sujet(NamedTuple):
    cles: frozenset                    # mots pleins, sans les mots de borne
    libelle: str
    sens: str                          # « <= », « >= » : le sujet nomme une borne ; « ? » : seuil sans sens ; « »
    entieres: frozenset                # mots pleins, mots de borne compris
    intitule: str


class _Enonce(NamedTuple):
    sujet: _Sujet
    operateur: str                     # « » : valeur d'état
    valeur: Fraction
    unite: str


class _Valeur(NamedTuple):
    cles: frozenset
    libelle: str
    valeur: Fraction
    unite: str
    source: str


class _Condition(NamedTuple):
    cles: frozenset
    libelle: str
    operateur: str
    seuil: Fraction
    unite: str


class _Borne(NamedTuple):
    cles: frozenset
    libelle: str
    operateur: str
    limite: Fraction | None            # None : borne paramétrique, lue dans la grandeur `reference`
    unite: str
    condition: _Condition | None
    reference: frozenset | None
    source: str
    enonce: str


class _Formule(NamedTuple):
    cles: frozenset
    libelle: str
    arbre: tuple                       # ("N", valeur) | ("V", clés, libellé) | ("S", ((signe, terme), ...))
    source: str                        # | ("P", gauche, droite) | ("D", numérateur, dénominateur)
    enonce: str


class _Lecture:
    def __init__(self):
        self.valeurs, self.bornes, self.formules, self.reserves = [], [], [], []

    def reserver(self, code: str, source: str, detail: str) -> None:
        self.reserves.append({"code": code, "source": source, "detail": detail})


@dataclass
class _Variable:
    rang: int
    cles: frozenset
    libelle: str
    unite: str = ""
    declaree: Fraction | None = None
    formule: tuple | None = None       # arbre résolu : les feuilles « V » portent le rang de la grandeur
    source: str = ""


@dataclass(frozen=True)
class ConditionSeuil:
    """Garde d'un seuil conditionnel : la règle ne s'applique que si la grandeur franchit le seuil."""

    variable: str
    operateur: str
    seuil: Fraction
    unite: str
    rang: int | None = field(default=None, repr=False)

    def vers_dict(self) -> dict:
        return {"variable": self.variable, "operateur": self.operateur, "seuil": _num(self.seuil),
                "seuil_exact": _exact(self.seuil), "unite": self.unite}


@dataclass(frozen=True)
class RegleParametrique:
    """Borne chiffrée lue dans un passage ou un tableau : grandeur, comparateur, limite, garde éventuelle."""

    identifiant: str
    nature: str                        # PLAFOND, PLANCHER, OBLIGATION
    variable: str
    operateur: str
    limite: Fraction | None            # None : la limite est la grandeur `limite_parametrique`
    unite: str
    source: str
    enonce: str
    condition: ConditionSeuil | None = None
    limite_parametrique: str = ""
    rang: int | None = field(default=None, repr=False)
    rang_limite: int | None = field(default=None, repr=False)
    motif: str = ""                    # non vide : la règle ne peut pas être évaluée

    def vers_dict(self) -> dict:
        return {"identifiant": self.identifiant, "nature": self.nature, "variable": self.variable,
                "operateur": self.operateur, "limite": _num(self.limite), "limite_exacte": _exact(self.limite),
                "limite_parametrique": self.limite_parametrique or None, "unite": self.unite,
                "conditionnelle": self.condition is not None,
                "condition": self.condition.vers_dict() if self.condition else None, "source": self.source,
                "enonce": self.enonce}


@dataclass(frozen=True)
class PerturbationParametrique:
    """Déplacement d'une grandeur : ABSOLU ajoute l'amplitude, RELATIF_PCT applique un pourcentage."""

    variable: str
    amplitude: float
    mode: str = ABSOLU


@dataclass(frozen=True)
class ScenarioWhatIf:
    """Vecteur de perturbations appliquées ensemble à l'état initial."""

    perturbations: tuple = ()
    nom: str = ""

    @classmethod
    def depuis(cls, perturbations, mode_relatif_pct: bool = False, nom: str = "") -> ScenarioWhatIf:
        """Scénario à partir d'un dictionnaire {grandeur: amplitude}, tout en absolu ou tout en pourcentage."""
        if isinstance(perturbations, ScenarioWhatIf):
            return perturbations
        if not isinstance(perturbations, dict):
            raise ErreurSimulation("perturbations : un dictionnaire {grandeur: amplitude} est attendu")
        if not isinstance(mode_relatif_pct, bool):
            raise ErreurSimulation("mode_relatif_pct : un booléen est attendu")
        mode = RELATIF_PCT if mode_relatif_pct else ABSOLU
        return cls(tuple(PerturbationParametrique(nom_variable, amplitude, mode)
                         for nom_variable, amplitude in perturbations.items()), nom)


# -------------------------------------------------------------------------------------- lecture des phrases
def _sujet(orig: str, plat: str, debut: int, fin: int) -> _Sujet | None:
    """Grandeur nommée avant le verbe. Une incise qui précède est écartée (« Conformément à la politique, »),
    sauf si elle restreint la portée (« Pour les PME, ») : ses mots entrent alors dans le nom de la grandeur."""
    coupe = plat.rfind(", ", debut, fin)
    portee = ""
    if coupe >= 0 and _RE_PORTEE.match(plat, debut, coupe):
        portee = " ".join(orig[debut:coupe].split())
        portee = f" {portee[:1].lower()}{portee[1:]}"
    mots = _racines(plat, debut, fin) if portee or coupe < 0 else _racines(plat, coupe + 2, fin)
    debut = debut if coupe < 0 else coupe + 2
    plafond, plancher = any(m in _MOTS_PLAFOND for m in mots), any(m in _MOTS_PLANCHER for m in mots)
    sens = "?" if plafond and plancher else "<=" if plafond else ">=" if plancher else ""
    if not sens and any(m in _MOTS_SEUIL for m in mots):
        sens = "?"
    cles = frozenset(m for m in mots if m not in _MOTS_BORNE)
    if not cles or len(cles) > MAX_CLES:
        return None
    intitule = (_libelle(orig[debut:fin]) + portee)[:MAX_LIBELLE]
    return _Sujet(cles, _libelle(_RE_MOT_BORNE.sub(" ", intitule)) if sens else intitule, sens, frozenset(mots),
                  intitule)


def _etendre(sujet: _Sujet, orig: str, plat: str, debut: int, fin: int) -> _Sujet:
    """Portée écrite après la valeur (« pour les PME ») : elle entre dans le nom de la grandeur."""
    ajout = frozenset(_racines(plat, debut, fin))
    suite = " ".join(orig[debut:fin].split()).strip(" .,;")
    return _Sujet(sujet.cles | ajout, f"{sujet.libelle} {suite}"[:MAX_LIBELLE].strip(), sujet.sens,
                  sujet.entieres | ajout, f"{sujet.intitule} {suite}"[:MAX_LIBELLE].strip())


def _enonces(orig: str, plat: str, debut: int, fin: int, source: str, lecture: _Lecture) -> list:
    """Énoncés chiffrés d'une proposition : une valeur d'état, une borne, ou les deux bornes d'un intervalle."""
    trouve = _RE_INTERVALLE.search(plat, debut, fin)
    if trouve is not None:
        sujet = _sujet(orig, plat, debut, trouve.start())
        basse = _lire_nombre(plat, trouve.end(), fin)
        liaison = _RE_ET.match(plat, basse.fin, fin) if basse else None
        haute = _lire_nombre(plat, liaison.end(), fin) if liaison else None
        if sujet is None or haute is None:
            return []
        facteur = 1 if basse.unite else haute.facteur         # « entre 30 et 60 k€ » : l'unité vaut pour les deux
        unite = basse.unite or haute.unite
        return [_Enonce(sujet, ">=", basse.valeur * facteur, unite), _Enonce(sujet, "<=", haute.valeur, unite)]
    trouve = _RE_VERBE.search(plat, debut, fin)
    if trouve is None:
        return []
    sujet = _sujet(orig, plat, debut, trouve.start())
    nombre = _lire_nombre(plat, _RE_AVANT_NOMBRE.match(plat, trouve.end(), fin).end(), fin)
    if sujet is None or nombre is None:
        return []
    valeur, unite, suite, _ = nombre
    operateur = _OPERATEUR_FORME[trouve.lastgroup]
    suffixe = _RE_SUFFIXE.match(plat, suite, fin)
    if suffixe is not None:
        suite = suffixe.end()
    if operateur in ("", "="):
        if suffixe is not None:
            operateur = "<=" if suffixe.lastgroup == "plafond" else ">="
        elif sujet.sens == "?":
            return []                                         # « le seuil de... est de 50 » : sens inconnu
        elif sujet.sens:
            operateur = sujet.sens
    if _RE_RESTRICTION.match(plat, suite, fin):
        lecture.reserver("PORTEE_NON_LUE", source, orig)      # « sauf pour... » : la règle n'est pas générale
        return []
    if _RE_PORTEE.match(plat, suite, fin):
        sujet = _etendre(sujet, orig, plat, suite, fin)
    return [_Enonce(sujet, operateur, valeur, unite)]


def _condition(orig: str, plat: str, debut: int, fin: int) -> _Condition | None:
    trouve = _RE_COMPARAISON.search(plat, debut, fin)
    if trouve is None:
        return None
    sujet = _sujet(orig, plat, debut, trouve.start())
    nombre = _lire_nombre(plat, _RE_AVANT_NOMBRE.match(plat, trouve.end(), fin).end(), fin)
    if sujet is None or nombre is None:
        return None
    return _Condition(sujet.cles, sujet.libelle, _OPERATEUR_COMPARAISON[trouve.lastgroup], nombre.valeur,
                      nombre.unite)


def _operande(orig: str, plat: str, debut: int, fin: int):
    """Feuille d'une formule : un nombre, « 2 % du montant », ou une grandeur désignée par ses mots."""
    position = _RE_DETERMINANT.match(plat, debut, fin).end()
    nombre = _lire_nombre(plat, position, fin)
    if nombre is not None:
        valeur, unite, suite, _ = nombre
        constante = ("N", valeur / 100 if unite == "%" else valeur)
        if not plat[suite:fin].strip(" .,;"):
            return constante
        liaison = _RE_DE.match(plat, suite, fin)
        grandeur = _operande(orig, plat, liaison.end(), fin) if liaison else None
        return ("P", constante, grandeur) if grandeur is not None and grandeur[0] == "V" else None
    cles = frozenset(_racines(plat, debut, fin))
    return ("V", cles, _libelle(orig[debut:fin])) if cles and len(cles) <= MAX_CLES else None


def _decouper(plat: str, debut: int, fin: int, motif) -> list:
    """[(début, fin, coupe précédente)] des morceaux que `motif` sépare."""
    morceaux, position, precedente = [], debut, None
    for coupe in motif.finditer(plat, debut, fin):
        morceaux.append((position, coupe.start(), precedente))
        position, precedente = coupe.end(), coupe
    return [*morceaux, (position, fin, precedente)]


def _expression(orig: str, plat: str, debut: int, fin: int, forme: str | None):
    """Arbre d'une formule sans parenthèses : produits et quotients d'abord, sommes ensuite."""
    if forme:
        morceaux = _decouper(plat, debut, fin, re.compile(_COUPES_FORME[forme]))
        feuilles = [_operande(orig, plat, d, f) for d, f, _ in morceaux]
        if None in feuilles or len(feuilles) < 2 or (forme not in ("la somme", "le produit") and len(feuilles) != 2):
            return None
        if forme == "la somme":
            return ("S", tuple((1, feuille) for feuille in feuilles))
        if forme == "la difference":
            return ("S", ((1, feuilles[0]), (-1, feuilles[1])))
        arbre = feuilles[0]
        for feuille in feuilles[1:]:
            arbre = ("P" if forme == "le produit" else "D", arbre, feuille)
        return arbre
    termes, courant, signe = [], None, 1
    for d, f, coupe in _decouper(plat, debut, fin, _RE_OPERATEUR):
        feuille = _operande(orig, plat, d, f)
        if feuille is None:
            return None
        nature = coupe.lastgroup if coupe else None
        if nature in ("mul", "div"):
            courant = ("P" if nature == "mul" else "D", courant, feuille)
            continue
        if courant is not None:
            termes.append((signe, courant))
        courant, signe = feuille, (-1 if nature == "sub" else 1)
    termes.append((signe, courant))
    return termes[0][1] if termes == [(1, courant)] else ("S", tuple(termes))


def _feuilles(arbre: tuple):
    """Feuilles « V » d'un arbre de formule."""
    if arbre[0] == "V":
        yield arbre
    elif arbre[0] == "S":
        for _, terme in arbre[1]:
            yield from _feuilles(terme)
    elif arbre[0] in ("P", "D"):
        yield from _feuilles(arbre[1])
        yield from _feuilles(arbre[2])


def _lire_formule(orig: str, plat: str, source: str, lecture: _Lecture) -> bool:
    trouve = _RE_FORMULE.match(plat)
    if trouve is None:
        return False
    sujet = _sujet(orig, plat, 0, trouve.end("cible"))
    arbre = _expression(orig, plat, trouve.start("expr"), len(plat), trouve["forme"])
    if sujet is None or arbre is None or next(_feuilles(arbre), None) is None:
        return False
    if sujet.sens == "?":
        lecture.reserver("BORNE_SANS_SENS", source, orig)
        return True
    cible = sujet.entieres if sujet.sens else sujet.cles
    lecture.formules.append(_Formule(cible, sujet.intitule, arbre, source, orig))
    if sujet.sens:                                            # « le plafond de X est égal à 25 % de Y »
        lecture.bornes.append(_Borne(sujet.cles, sujet.libelle, sujet.sens, None, "", None, cible, source, orig))
    return True


def _lire_phrase(orig: str, source: str, lecture: _Lecture) -> None:
    plat = _plat(orig)
    garde = _RE_SI.match(plat) or _RE_SI_FIN.match(plat)
    if garde is not None:
        condition = _condition(orig, plat, *garde.span("cond"))
        consequences = _enonces(orig, plat, *garde.span("cons"), source, lecture)
        if condition is not None and consequences:
            for e in consequences:
                lecture.bornes.append(_Borne(e.sujet.cles, e.sujet.libelle, e.operateur or "=", e.valeur, e.unite,
                                             condition, None, source, orig))
            return
        if garde["mot"].strip() != "pour":                    # « pour » sans comparaison : une portée, lue plus bas
            if consequences:
                lecture.reserver("CONDITION_NON_LUE", source, orig)
            return
    if _lire_formule(orig, plat, source, lecture):
        return
    for debut, fin, _ in _decouper(plat, 0, len(plat), _RE_CLAUSE):
        for e in _enonces(orig, plat, debut, fin, source, lecture):
            if e.operateur:
                lecture.bornes.append(_Borne(e.sujet.cles, e.sujet.libelle, e.operateur, e.valeur, e.unite, None,
                                             None, source, orig))
            else:
                lecture.valeurs.append(_Valeur(e.sujet.cles, e.sujet.libelle, e.valeur, e.unite, source))


# -------------------------------------------------------------------------------------- lecture des tableaux
def _sens_colonne(colonne) -> str:
    racines = set(_racines(_plat(colonne.chemin[-1] if colonne.chemin else colonne.libelle)))
    return "<=" if racines & _MOTS_PLAFOND else ">=" if racines & _MOTS_PLANCHER else ""


def _lire_tableau(tableau, origine: str, lecture: _Lecture) -> None:
    """Une ligne, une grandeur : colonnes d'état, colonnes de borne, et les égalités de l'étape 58 en formules."""
    chiffrees = [c for c in tableau.colonnes if c.nature in (tableaux.VALEUR, tableaux.TOTAL, tableaux.SOLDE)]
    sens = {c.col: _sens_colonne(c) for c in chiffrees}
    etats = [c for c in chiffrees if not sens[c.col]]
    lignes = [x for x in tableau.lignes if x.nature not in (tableaux.ENTETE, tableaux.SECTION)]
    homonymes = {}
    for ligne in lignes:
        homonymes.setdefault(_cles(ligne.libelle), []).append(ligne.ligne)
    grandeurs = {}                                            # (ligne, col) -> (clés, libellé)
    for ligne in lignes:
        cles, libelle = _cles(ligne.libelle), _libelle(ligne.libelle)
        if not cles:
            continue
        lieu = f"{origine}, tableau « {tableau.nom} », ligne « {ligne.libelle} »"
        if len(homonymes[cles]) > 1:                          # deux « Sous-total » : le rang les distingue
            cles, libelle = cles | {f"ligne{ligne.ligne}"}, f"{libelle} (ligne {ligne.ligne})"
        for colonne in chiffrees:
            cellule = tableau.cellule(ligne.ligne, colonne.col)
            if cellule.exacte is None:
                continue
            unite, facteur = _unite(_plat(cellule.unite))
            feuille = colonne.chemin[-1] if colonne.chemin else colonne.libelle
            source = f"{lieu}, colonne « {feuille} »"
            if sens[colonne.col]:
                lecture.bornes.append(_Borne(cles, libelle, sens[colonne.col], cellule.exacte * facteur, unite, None,
                                             None, source, f"{ligne.libelle} | {feuille} : {cellule.valeur_brute}"))
                continue
            propres = (cles, libelle) if len(etats) == 1 else (cles | _cles(feuille), f"{libelle} {feuille}")
            grandeurs[ligne.ligne, colonne.col] = propres
            lecture.valeurs.append(_Valeur(*propres, cellule.exacte * facteur, unite, source))
    for contrainte in tableaux.extraire_contraintes(tableau):
        if any(cellule not in grandeurs for cellule in contrainte.cellules()):
            continue
        feuilles = {cellule: ("V", *grandeurs[cellule]) for cellule in contrainte.cellules()}
        if contrainte.facteurs:
            arbre = ("P", feuilles[contrainte.facteurs[0]], feuilles[contrainte.facteurs[1]])
        else:
            arbre = ("S", tuple((coefficient, feuilles[ligne, col]) for ligne, col, coefficient in contrainte.termes))
        lecture.formules.append(_Formule(*grandeurs[contrainte.total], arbre,
                                         f"{origine}, tableau « {tableau.nom} », {contrainte.type}", contrainte.type))


def _lire_texte(passage: str, numero: int, lecture: _Lecture) -> None:
    texte = unicodedata.normalize("NFC", passage)
    exclues = set()
    if _RE_TABULAIRE.search(texte):
        try:
            structures = tableaux.extraire_tableaux(texte)
        except tableaux.ErreurTableau as exc:
            raise ErreurSimulation(f"passage {numero} : {exc}") from exc
        for tableau in structures:
            exclues.update(range(tableau.lignes[0].ligne_source, tableau.lignes[-1].ligne_source + 1))
            _lire_tableau(tableau, f"passage {numero}", lecture)
    paragraphes, courant = [], []
    for rang, ligne in enumerate(texte.splitlines(), 1):
        vide = rang in exclues or not ligne.strip()
        puce = None if vide else _RE_PUCE.match(ligne)
        if (vide or puce) and courant:                        # ligne blanche, tableau, puce, titre : on coupe
            paragraphes.append(" ".join(courant))
            courant = []
        if not vide:
            courant.append(ligne[puce.end():].strip() if puce else ligne.strip())
            if ligne.lstrip().startswith("#"):
                paragraphes.append(courant.pop())
    paragraphes += [" ".join(courant)] if courant else []
    rang = 0
    for paragraphe in paragraphes:
        for phrase in _RE_PHRASE.split(paragraphe):
            phrase = phrase.strip().rstrip(".;!? \t")
            if 4 <= len(phrase) <= MAX_PHRASE:
                rang += 1
                _lire_phrase(phrase, f"passage {numero}, phrase {rang}", lecture)


def _valider_passages(passages) -> tuple:
    if not isinstance(passages, (list, tuple)):
        raise ErreurSimulation("passages : une liste de textes ou de tableaux est attendue")
    if not passages:
        raise ErreurSimulation("passages : au moins un passage est attendu")
    if len(passages) > MAX_PASSAGES:
        raise ErreurSimulation(f"trop de passages : {len(passages)}, {MAX_PASSAGES} au plus")
    total = 0
    for numero, passage in enumerate(passages, 1):
        if isinstance(passage, (tableaux.TableauStructure2D, tableaux.AnalyseTableaux)):
            continue
        if not isinstance(passage, str) or not passage.strip():
            raise ErreurSimulation(f"passage {numero} : un texte non vide ou un tableau de l'étape 58 est attendu")
        total += len(passage)
    if total > MAX_CARACTERES:
        raise ErreurSimulation(f"passages trop volumineux : {total} caractères, {MAX_CARACTERES} au plus")
    return tuple(passages)


def _empreinte_corpus(passages: tuple) -> str:
    formes = [passage if isinstance(passage, str) else
              [t.vers_dict() for t in getattr(passage, "tableaux", (passage,))] for passage in passages]
    return hashlib.sha256(tableaux._canonique(formes)).hexdigest()


def _lire_corpus(passages: tuple) -> _Lecture:
    lecture = _Lecture()
    for numero, passage in enumerate(passages, 1):
        if isinstance(passage, str):
            _lire_texte(passage, numero, lecture)
        else:
            for tableau in getattr(passage, "tableaux", (passage,)):
                _lire_tableau(tableau, f"passage {numero}", lecture)
    return lecture


# -------------------------------------------------------------------------------------------------- jumeau
def _calculer(arbre: tuple, valeurs: list, pourcents: frozenset) -> Fraction | None:
    """Valeur exacte d'une formule ; None si une grandeur manque ou si un dénominateur est nul."""
    nature = arbre[0]
    if nature == "N":
        return arbre[1]
    if nature == "V":
        valeur = valeurs[arbre[1]]
        return valeur / 100 if valeur is not None and arbre[1] in pourcents else valeur
    if nature == "S":
        total = Fraction(0)
        for signe, terme in arbre[1]:
            valeur = _calculer(terme, valeurs, pourcents)
            if valeur is None:
                return None
            total += signe * valeur
        return total
    gauche, droite = _calculer(arbre[1], valeurs, pourcents), _calculer(arbre[2], valeurs, pourcents)
    if gauche is None or droite is None:
        return None
    if nature == "P":
        return gauche * droite
    return gauche / droite if droite else None


class JumeauDecisionnel:
    """Modèle paramétrique lu dans les passages : grandeurs, formules de propagation et règles chiffrées."""

    def __init__(self, passages):
        passages = _valider_passages(passages)
        self.corpus_sha256 = _empreinte_corpus(passages)
        lecture = _lire_corpus(passages)
        self.reserves = lecture.reserves
        self.variables, self._index, self._libelles = [], {}, set()
        for valeur in lecture.valeurs:
            self._declarer(valeur)
        self._formuler(lecture.formules)
        self.ordre = self._ordonner()
        self.regles = self._regler(lecture.bornes)
        self._unites()
        self.regles = tuple(self._unir(regle) for regle in self.regles)
        self.pourcents = frozenset(v.rang for v in self.variables if v.unite == "%")
        self.dependances = self._dependre()
        self.initial = self.evaluer({})
        for variable in self.variables:
            calculee = self.initial[variable.rang]
            if variable.formule is not None and None not in (variable.declaree, calculee) \
                    and variable.declaree != calculee:
                declare, recalcule = _ecrit(variable.declaree, variable.unite), _ecrit(calculee, variable.unite)
                self.reserves.append({"code": "VALEUR_DECLAREE_INCOHERENTE", "source": variable.source,
                                      "detail": f"« {variable.libelle} » : {declare} déclaré, {recalcule} recalculé"})

    # ---- construction
    def _ajouter(self, cles: frozenset, libelle: str, unite: str, declaree, source: str) -> _Variable:
        if len(self.variables) >= MAX_VARIABLES:
            raise ErreurSimulation(f"trop de grandeurs : {MAX_VARIABLES} au plus")
        unique, rang = libelle, 2
        while unique in self._libelles:
            unique, rang = f"{libelle} ({rang})", rang + 1
        self._libelles.add(unique)
        variable = _Variable(len(self.variables), cles, unique, unite, declaree, None, source)
        self.variables.append(variable)
        self._index[cles] = variable.rang
        return variable

    def _declarer(self, valeur: _Valeur) -> None:
        rang = self._index.get(valeur.cles)
        if rang is None:
            self._ajouter(valeur.cles, valeur.libelle, valeur.unite, valeur.valeur, valeur.source)
            return
        connue = self.variables[rang]
        if connue.declaree != valeur.valeur or (connue.unite and valeur.unite and connue.unite != valeur.unite):
            raise ErreurSimulation(
                f"état initial contradictoire : « {connue.libelle} » vaut {_ecrit(connue.declaree, connue.unite)} "
                f"({connue.source}) et {_ecrit(valeur.valeur, valeur.unite)} ({valeur.source})")
        connue.unite = connue.unite or valeur.unite

    def _resoudre(self, cles: frozenset) -> int | None:
        """Rang de la grandeur désignée : ses mots exacts, sinon la seule grandeur qui les porte tous."""
        rang = self._index.get(cles)
        if rang is not None:
            return rang
        candidates = self._porteuses(cles)
        return candidates[0].rang if len(candidates) == 1 else None

    def _porteuses(self, cles: frozenset) -> list:
        """Grandeurs dont le nom porte tous ces mots. « exposition » ne désigne pas « plafond d'exposition »."""
        return [v for v in self.variables if cles and cles < v.cles and not (v.cles - cles) & _MOTS_BORNE]

    def _formuler(self, formules: list) -> None:
        cibles = []
        for formule in formules:
            rang = self._resoudre(formule.cles)
            cibles.append(self._ajouter(formule.cles, formule.libelle, "", None, formule.source).rang
                          if rang is None else rang)
        for formule, rang in zip(formules, cibles):
            variable = self.variables[rang]
            arbre = self._lier(formule.arbre)
            if arbre is None:
                inconnues = [f"« {feuille[2]} »" for feuille in _feuilles(formule.arbre)
                             if self._resoudre(feuille[1]) is None]
                self.reserves.append({"code": "FORMULE_ECARTEE", "source": formule.source,
                                      "detail": f"« {variable.libelle} » : grandeur inconnue ou ambiguë "
                                                f"{', '.join(inconnues)}"})
            elif variable.formule is None:
                variable.formule = arbre
            elif variable.formule != arbre:
                self.reserves.append({"code": "FORMULE_SURNUMERAIRE", "source": formule.source,
                                      "detail": f"« {variable.libelle} » a déjà une formule ; celle-ci est écartée"})

    def _lier(self, arbre: tuple):
        """Arbre résolu (feuilles « V » par rang), ou None si une grandeur de la formule est inconnue."""
        if arbre[0] == "N":
            return arbre
        if arbre[0] == "V":
            rang = self._resoudre(arbre[1])
            return None if rang is None else ("V", rang)
        if arbre[0] == "S":
            termes = tuple((signe, self._lier(terme)) for signe, terme in arbre[1])
            return None if any(terme is None for _, terme in termes) else ("S", termes)
        gauche, droite = self._lier(arbre[1]), self._lier(arbre[2])
        return None if gauche is None or droite is None else (arbre[0], gauche, droite)

    def _accorder(self, rang: int | None, unite: str, libelle: str) -> str:
        """Accorde l'unité d'une limite à celle de sa grandeur ; rend le motif qui empêche d'évaluer la règle."""
        if rang is None:
            return f"aucune valeur pour « {libelle} »"
        variable = self.variables[rang]
        if unite and variable.unite and unite != variable.unite:
            return f"unités incompatibles pour « {variable.libelle} » : {unite} et {variable.unite}"
        variable.unite = variable.unite or unite
        return ""

    def _regler(self, bornes: list) -> tuple:
        regles, vues = [], set()
        for borne in bornes:
            rang = self._resoudre(borne.cles)
            rang_limite = self._resoudre(borne.reference) if borne.reference else None
            garde = borne.condition
            signature = (rang if rang is not None else borne.cles, borne.operateur, borne.limite, borne.unite,
                         rang_limite, garde[:1] + garde[2:] if garde else None)
            if signature in vues:
                continue                                      # même règle relue dans un autre passage
            vues.add(signature)
            if len(regles) >= MAX_REGLES:
                raise ErreurSimulation(f"trop de règles : {MAX_REGLES} au plus")
            motif = self._accorder(rang, borne.unite, borne.libelle)
            if borne.reference and rang_limite is None:
                motif = motif or f"aucune valeur pour la limite de « {borne.libelle} »"
            condition = None
            if garde is not None:
                rang_garde = self._resoudre(garde.cles)
                motif = motif or self._accorder(rang_garde, garde.unite, garde.libelle)
                condition = ConditionSeuil(self.variables[rang_garde].libelle if rang_garde is not None
                                           else garde.libelle, garde.operateur, garde.seuil, garde.unite, rang_garde)
            regles.append(RegleParametrique(
                f"R{len(regles) + 1}", NATURE_DE[borne.operateur],
                self.variables[rang].libelle if rang is not None else borne.libelle, borne.operateur, borne.limite,
                borne.unite, borne.source, borne.enonce, condition,
                self.variables[rang_limite].libelle if rang_limite is not None else "", rang, rang_limite, motif))
        return tuple(regles)

    def _unir(self, regle: RegleParametrique) -> RegleParametrique:
        """Une fois les unités dérivées connues : la règle prend l'unité de sa grandeur, et une limite paramétrique
        d'une autre unité que sa grandeur n'est pas évaluée."""
        if regle.rang is None or regle.motif:
            return regle
        unite = self.variables[regle.rang].unite
        limite = self.variables[regle.rang_limite].unite if regle.rang_limite is not None else ""
        if unite and limite and unite != limite:
            return replace(regle, motif=f"unités incompatibles pour « {regle.variable} » : {limite} et {unite}")
        return replace(regle, unite=regle.unite or unite or limite)

    def _ordonner(self) -> tuple:
        """Ordre de calcul : chaque grandeur après celles dont sa formule dépend. Un cycle est refusé."""
        amont = [sorted({feuille[1] for feuille in _feuilles(v.formule)}) if v.formule else []
                 for v in self.variables]
        aval = [[] for _ in self.variables]
        for rang, sources in enumerate(amont):
            for source in sources:
                aval[source].append(rang)
        attente = [len(sources) for sources in amont]
        file, ordre = deque(rang for rang, reste in enumerate(attente) if not reste), []
        while file:
            rang = file.popleft()
            ordre.append(rang)
            for suivant in aval[rang]:
                attente[suivant] -= 1
                if not attente[suivant]:
                    file.append(suivant)
        if len(ordre) < len(self.variables):
            boucle = [f"« {v.libelle} »" for v in self.variables if attente[v.rang]][:4]
            raise ErreurSimulation(f"formules en cycle : {', '.join(boucle)}")
        self._amont = amont
        return tuple(ordre)

    def _unites(self) -> None:
        """Unité d'une grandeur dérivée que rien ne nomme : celle de ses termes, ou du seul facteur non relatif."""
        for rang in self.ordre:
            variable = self.variables[rang]
            if variable.formule is None or variable.unite or variable.formule[0] == "D":
                continue
            unites = [self.variables[feuille[1]].unite for feuille in _feuilles(variable.formule)]
            if variable.formule[0] == "P":
                unites = [unite for unite in unites if unite != "%"]
            distinctes = {unite for unite in unites if unite}
            variable.unite = distinctes.pop() if len(distinctes) == 1 else ""

    def _dependre(self) -> list:
        dependances = [frozenset()] * len(self.variables)
        for rang in self.ordre:
            dependances[rang] = frozenset({rang}).union(*(dependances[source] for source in self._amont[rang]))
        return dependances

    # ---- calcul
    def evaluer(self, amplitudes: dict) -> list:
        """Valeur exacte de chaque grandeur sous les amplitudes {rang: (amplitude, mode)}, propagée en chaîne."""
        valeurs = [None] * len(self.variables)
        for rang in self.ordre:
            variable = self.variables[rang]
            valeur = variable.declaree
            if variable.formule is not None:
                valeur = _calculer(variable.formule, valeurs, self.pourcents)
                if valeur is not None and variable.unite == "%":
                    valeur *= 100
            if valeur is not None and rang in amplitudes:
                amplitude, mode = amplitudes[rang]
                valeur = valeur + amplitude if mode == ABSOLU else valeur * (1 + amplitude / 100)
            valeurs[rang] = valeur
        return valeurs

    def designer(self, nom: str) -> int:
        """Rang de la grandeur qu'une perturbation désigne ; refus si elle est inconnue ou ambiguë."""
        cles = _cles(nom)
        rang = self._index.get(cles)
        if rang is not None:
            return rang
        candidates = self._porteuses(cles)
        if len(candidates) == 1:
            return candidates[0].rang
        if candidates:
            raise ErreurSimulation(f"perturbation « {nom} » ambiguë : "
                                   + ", ".join(f"« {v.libelle} »" for v in candidates[:6]))
        connues = ", ".join(f"« {v.libelle} »" for v in self.variables[:12]) or "aucune"
        raise ErreurSimulation(f"perturbation « {nom} » : grandeur inconnue (grandeurs lues : {connues})")

    def amplitudes(self, scenario: ScenarioWhatIf) -> dict:
        """{rang: (amplitude exacte, mode)} dans l'ordre des rangs : l'ordre du dictionnaire fourni ne compte pas."""
        if len(scenario.perturbations) > MAX_PERTURBATIONS:
            raise ErreurSimulation(f"trop de perturbations : {MAX_PERTURBATIONS} au plus")
        lues = {}
        for perturbation in scenario.perturbations:
            nom = perturbation.variable
            if not isinstance(nom, str) or not nom.strip() or len(nom) > MAX_LIBELLE:
                raise ErreurSimulation(f"perturbation : un nom de grandeur de 1 à {MAX_LIBELLE} caractères est "
                                       "attendu")
            if perturbation.mode not in MODES:
                raise ErreurSimulation(f"perturbation « {nom} » : mode {perturbation.mode!r} inconnu")
            amplitude = _fraction(perturbation.amplitude, f"perturbation « {nom} »")
            if perturbation.mode == RELATIF_PCT and amplitude < -100:
                raise ErreurSimulation(f"perturbation « {nom} » : une baisse ne peut pas dépasser 100 %")
            rang = self.designer(nom)
            if rang in lues:
                raise ErreurSimulation(f"perturbation « {nom} » : « {self.variables[rang].libelle} » est déjà "
                                       "perturbée dans ce scénario")
            if self.initial[rang] is None:
                raise ErreurSimulation(f"perturbation « {nom} » : « {self.variables[rang].libelle} » n'a pas de "
                                       "valeur initiale")
            lues[rang] = (amplitude, perturbation.mode, nom)
        return {rang: lues[rang] for rang in sorted(lues)}

    def limite(self, regle: RegleParametrique, valeurs: list) -> Fraction | None:
        return regle.limite if regle.rang_limite is None else valeurs[regle.rang_limite]

    def tient(self, regle: RegleParametrique, valeurs: list) -> bool:
        """La règle tient-elle sur ces valeurs ? Une garde inactive la tient pour respectée."""
        garde = regle.condition
        if garde is not None and not _compare(valeurs[garde.rang], garde.operateur, garde.seuil):
            return True
        return _compare(valeurs[regle.rang], regle.operateur, self.limite(regle, valeurs))

    def motif(self, regle: RegleParametrique) -> str:
        """Raison pour laquelle une règle ne peut pas être évaluée, ou « »."""
        if regle.motif:
            return regle.motif
        rangs = [regle.rang, *([regle.rang_limite] if regle.limite is None else []),
                 *([regle.condition.rang] if regle.condition else [])]
        manquante = next((self.variables[rang] for rang in rangs if self.initial[rang] is None), None)
        return f"aucune valeur pour « {manquante.libelle} »" if manquante else ""

    def ecrire(self, arbre: tuple) -> str:
        """Formule lisible : « montant du prêt × taux »."""
        if arbre[0] == "N":
            return _ecrit(arbre[1])
        if arbre[0] == "V":
            return self.variables[arbre[1]].libelle
        if arbre[0] == "S":
            return "".join((" − " if signe < 0 else " + " if rang else "") + self.ecrire(terme)
                           for rang, (signe, terme) in enumerate(arbre[1])).strip()
        return f"{self.ecrire(arbre[1])} {'×' if arbre[0] == 'P' else '÷'} {self.ecrire(arbre[2])}"


# ---------------------------------------------------------------------------------------------- preuve Z3
_LOCAL = threading.local()


def _session() -> tuple:
    """(contexte, solveur, constantes) du fil. Créer puis détruire un solveur coûte plus d'une milliseconde :
    chaque fil garde le sien, et chaque simulation y travaille dans sa propre portée `push`/`pop`."""
    solveur = getattr(_LOCAL, "solveur", None)
    if solveur is None:
        solveur = _LOCAL.solveur = z3.SimpleSolver(ctx=tableaux._contexte())   # cœur SMT incrémental
        solveur.set("timeout", DELAI_Z3_MS)
        _LOCAL.constantes = {}
    if solveur.num_scopes():                               # portée laissée ouverte par une simulation interrompue
        solveur.pop(solveur.num_scopes())
    if len(_LOCAL.constantes) > MAX_CONSTANTES:
        _LOCAL.constantes.clear()
    return solveur.ctx, solveur, _LOCAL.constantes


class _PreuveZ3:
    """Session de preuve : une variable réelle par grandeur dont dépend une règle, une par amplitude. Les
    définitions sont posées une fois, dans la portée de la simulation ; chaque jugement fixe les amplitudes dans
    une portée intérieure. `fermer` rend le solveur du fil dans l'état où il a été pris."""

    def __init__(self, jumeau: JumeauDecisionnel, regles: list, modes: dict):
        self.ctx, self.solveur, self._constantes = _session()
        self.jumeau = jumeau
        self.requetes = 0
        self._cent, self._centieme = self._rationnel(Fraction(100)), self._rationnel(Fraction(1, 100))
        self.solveur.push()
        racines = {rang for regle in regles for rang in (regle.rang, regle.rang_limite,
                                                         regle.condition.rang if regle.condition else None)
                   if rang is not None} | set(modes)
        self.cone = sorted(frozenset().union(*(jumeau.dependances[rang] for rang in racines)))
        self.x = {rang: z3.Real(f"v{rang}", self.ctx) for rang in self.cone}
        self.a = {rang: z3.Real(f"a{rang}", self.ctx) for rang in modes}
        definitions = []
        for rang in self.cone:
            variable = jumeau.variables[rang]
            if variable.formule is None:
                terme = self._rationnel(variable.declaree)
            else:
                terme = self._terme(variable.formule, definitions)
                if variable.unite == "%":
                    terme = terme * self._cent
            if rang in modes:
                terme = (terme + self.a[rang] if modes[rang] == ABSOLU
                         else terme * (self._rationnel(Fraction(1)) + self.a[rang] * self._centieme))
            definitions.append(self.x[rang] == terme)
        self.solveur.add(z3.And(*definitions))
        self.regles = regles
        self.expressions = [self._expression(regle) for regle in regles]
        self._fixees = {}

    def fermer(self) -> None:
        self.solveur.pop(self.solveur.num_scopes())

    def _rationnel(self, valeur: Fraction):
        constante = self._constantes.get(valeur)
        if constante is None:
            constante = self._constantes[valeur] = z3.RealVal(f"{valeur.numerator}/{valeur.denominator}", self.ctx)
        return constante

    def _terme(self, arbre: tuple, definitions: list):
        nature = arbre[0]
        if nature == "N":
            return self._rationnel(arbre[1])
        if nature == "V":
            return self.x[arbre[1]] * self._centieme if arbre[1] in self.jumeau.pourcents else self.x[arbre[1]]
        if nature == "S":
            plus = [self._terme(terme, definitions) for signe, terme in arbre[1] if signe > 0]
            moins = [self._terme(terme, definitions) for signe, terme in arbre[1] if signe < 0]
            somme = z3.Sum(plus) if plus else self._rationnel(Fraction(0))
            return somme - z3.Sum(moins) if moins else somme
        gauche, droite = self._terme(arbre[1], definitions), self._terme(arbre[2], definitions)
        if nature == "P":
            return gauche * droite
        definitions.append(droite != 0)                    # la division par zéro n'a pas de valeur : Z3 l'exclut
        return gauche / droite

    def _borne(self, terme, operateur: str, limite):
        if operateur == "<=":
            return terme <= limite
        if operateur == "<":
            return terme < limite
        if operateur == ">=":
            return terme >= limite
        return terme > limite if operateur == ">" else terme == limite

    def _limite(self, regle: RegleParametrique):
        return self._rationnel(regle.limite) if regle.rang_limite is None else self.x[regle.rang_limite]

    def _expression(self, regle: RegleParametrique):
        borne = self._borne(self.x[regle.rang], regle.operateur, self._limite(regle))
        garde = regle.condition
        if garde is None:
            return borne
        return z3.Implies(self._borne(self.x[garde.rang], garde.operateur, self._rationnel(garde.seuil)), borne)

    def _juger(self):
        self.requetes += 1
        return self.solveur.check()

    def _fixer(self, amplitudes: dict, sauf: int | None = None) -> list:
        """Égalités « amplitude = valeur », bâties une fois et reprises d'un jugement et d'une rupture à l'autre."""
        egalites = []
        for cle in amplitudes.items():
            if cle[0] != sauf:
                if cle not in self._fixees:
                    self._fixees[cle] = self.a[cle[0]] == self._rationnel(cle[1])
                egalites.append(self._fixees[cle])
        return egalites

    def juger(self, amplitudes: dict, attendues: list) -> list | None:
        """Statut de chaque règle sous les amplitudes fixées, ou None si Z3 ne confirme pas le calcul exact
        (`attendues`). Deux requêtes : SAT, les définitions admettent un état ; UNSAT, aucun état ne s'écarte des
        valeurs attendues ni du statut attendu d'une seule règle. L'état est donc unique, et chaque règle prouvée
        respectée ou violée."""
        tenues = [self.jumeau.tient(regle, attendues) for regle in self.regles]
        solveur = self.solveur
        solveur.push()
        try:
            fixees = self._fixer(amplitudes)
            if fixees:
                solveur.add(z3.And(*fixees))
            if self._juger() != z3.sat:
                return None
            constat = [self.x[rang] == self._rationnel(attendues[rang]) for rang in self.cone]
            constat += [e if tenue else z3.Not(e) for e, tenue in zip(self.expressions, tenues)]
            solveur.add(z3.Not(z3.And(*constat)))
            if self._juger() != z3.unsat:
                return None
            return [RESPECTEE if tenue else VIOLATION for tenue in tenues]
        finally:
            solveur.pop()

    def rupture(self, regle: RegleParametrique, cible: int, amplitudes: dict, critique: Fraction) -> bool:
        """Les autres perturbations tenues et l'amplitude de `cible` laissée libre, Z3 prouve-t-il que la grandeur
        bornée est sur sa limite si et seulement si cette amplitude vaut `critique` ? UNSAT de la négation :
        le point de rupture existe et il est unique."""
        solveur = self.solveur
        solveur.push()
        try:
            sur_limite = self.x[regle.rang] == self._limite(regle)
            solveur.add(z3.And(*self._fixer(amplitudes, sauf=cible),
                               sur_limite != (self.a[cible] == self._rationnel(critique))))
            return self._juger() == z3.unsat
        finally:
            solveur.pop()


# ------------------------------------------------------------------------------------------------ rapport
@dataclass(frozen=True)
class RapportSimulationWhatIf:
    """Résultat complet : règles, état initial et projeté, contrôles, violations, marges, verdict et scellé."""

    regles: tuple
    scenario: dict
    variables: tuple
    controles: tuple
    violations: tuple
    verdict: str
    verdict_initial: str
    marges: tuple
    reserves: tuple
    corpus_sha256: str
    requetes_z3: int
    latence_ms: float = 0.0

    @property
    def conforme(self) -> bool:
        return self.verdict == CONFORME

    @property
    def marge_minimale(self) -> dict | None:
        """Règle respectée la plus proche de sa limite, en part de la limite."""
        tenues = [m for m in self.marges if m["statut"] == RESPECTEE and m["nature"] != OBLIGATION]
        return min(tenues, key=lambda m: (m["marge_pct"] is None, m["marge_pct"] or 0.0, m["marge"]), default=None)

    def corps(self) -> dict:
        evaluees = sum(1 for c in self.controles if c["statut"] != NON_EVALUEE)
        return {"schema": SCHEMA, "version": VERSION, "tokens_cloud": 0, "corpus_sha256": self.corpus_sha256,
                "verdict_z3": self.verdict, "verdict_initial_z3": self.verdict_initial, "scenario": self.scenario,
                "regles": [regle.vers_dict() for regle in self.regles],
                "etat_initial": {v["variable"]: v["valeur_initiale"] for v in self.variables},
                "etat_projete": {v["variable"]: v["valeur_projetee"] for v in self.variables},
                "variables": list(self.variables), "controles": list(self.controles),
                "violations": list(self.violations),
                "marges_securite": {"minimale": self.marge_minimale, "par_regle": list(self.marges)},
                "couverture": {"regles_extraites": len(self.regles), "regles_evaluees": evaluees,
                               "regles_non_evaluees": len(self.regles) - evaluees,
                               "toutes_regles_evaluees": bool(self.regles) and evaluees == len(self.regles)},
                "reserves": list(self.reserves),
                "verification_z3": {"solveur": "z3", "version": z3.get_version_string(),
                                    "requetes": self.requetes_z3, "verdict": self.verdict}}

    def vers_dict(self) -> dict:
        corps = self.corps()
        return {**corps, "certificat": _certificat(corps), "latence_ms": self.latence_ms,
                "budget_latence_ms": BUDGET_LATENCE_MS, "dans_budget_latence": self.latence_ms <= BUDGET_LATENCE_MS}


def _certificat(corps: dict) -> dict:
    scelle = {cle: valeur for cle, valeur in corps.items() if cle not in HORS_SCELLE}
    return {"algorithme": "SHA-256", "empreinte_sha256": hashlib.sha256(tableaux._canonique(scelle)).hexdigest(),
            "corpus_sha256": corps["corpus_sha256"],
            "scenario_sha256": hashlib.sha256(tableaux._canonique(corps["scenario"])).hexdigest(),
            "verdict_z3": corps["verdict_z3"], "nombre_regles": len(corps["regles"]),
            "nombre_violations": len(corps["violations"])}


def verifier_certificat(rapport: dict) -> bool:
    """Rejoue le scellé : faux si un champ scellé ou le certificat lui-même a été modifié."""
    try:
        return rapport["certificat"] == _certificat(rapport)
    except (KeyError, TypeError, ValueError):
        return False


def _verdict(statuts: list) -> str:
    return (VIOLATION if VIOLATION in statuts else INDETERMINE if INDETERMINE in statuts
            else CONFORME if RESPECTEE in statuts else SANS_REGLE)


def _part(valeur: Fraction, base: Fraction) -> float | None:
    return round(float(valeur / abs(base) * 100), 6) if base else None


@lru_cache(maxsize=MAX_JUMEAUX)
def _jumeau_connu(passages: tuple) -> JumeauDecisionnel:
    return JumeauDecisionnel(passages)


def _jumeau(passages) -> JumeauDecisionnel:
    """Jumeau d'un corpus. Un corpus de textes déjà lu n'est pas relu : une session d'hypothèses pose plusieurs
    scénarios sur les mêmes passages. Le jumeau n'est jamais modifié après sa construction."""
    if isinstance(passages, (list, tuple)) and passages and all(isinstance(p, str) for p in passages):
        return _jumeau_connu(tuple(passages))
    return JumeauDecisionnel(passages)


class _Mesures(NamedTuple):
    valeur_initiale: Fraction
    valeur: Fraction
    limite: Fraction
    active: bool | None                # garde d'un seuil conditionnel sur l'état projeté ; None sans garde
    marge: Fraction | None             # None si la garde est inactive : la règle ne s'applique pas
    marge_initiale: Fraction | None


class _Simulation:
    """Une simulation : un jumeau, un scénario résolu, l'état initial, l'état projeté et la preuve Z3 en cours."""

    def __init__(self, jumeau: JumeauDecisionnel, lues: dict):
        self.jumeau, self.lues = jumeau, lues
        self.amplitudes = {rang: (amplitude, mode) for rang, (amplitude, mode, _) in lues.items()}
        self.fixees = {rang: amplitude for rang, (amplitude, _) in self.amplitudes.items()}
        self.initial, self.projete = jumeau.initial, jumeau.evaluer(self.amplitudes)
        for variable in jumeau.variables:
            if self.projete[variable.rang] is None and self.initial[variable.rang] is not None:
                raise ErreurSimulation(f"division par zéro dans la formule de « {variable.libelle} » sous ce "
                                       "scénario")
        self.evaluables = [regle for regle in jumeau.regles if not jumeau.motif(regle)]
        self.positions = {regle.identifiant: rang for rang, regle in enumerate(self.evaluables)}
        self.reserves = list(jumeau.reserves)
        self.preuve, self.avant, self.apres = None, None, None
        self.prouvees, self.requetes, self.ruptures = frozenset(), 0, 0

    def prouver(self) -> None:
        """Juge par Z3 l'état initial (amplitudes nulles) puis l'état projeté."""
        if not self.evaluables:
            return
        modes = {rang: mode for rang, (_, mode) in self.amplitudes.items()}
        self.preuve = _PreuveZ3(self.jumeau, self.evaluables, modes)
        self.prouvees = frozenset(self.preuve.x)
        self.avant = self.preuve.juger(dict.fromkeys(self.fixees, Fraction(0)), self.initial)
        self.apres = self.preuve.juger(self.fixees, self.projete) if self.fixees else self.avant

    def fermer(self) -> None:
        if self.preuve is not None:
            self.requetes = self.preuve.requetes
            self.preuve.fermer()

    def mesures(self, regle: RegleParametrique) -> _Mesures:
        jumeau, garde = self.jumeau, regle.condition
        valeur_initiale, valeur = self.initial[regle.rang], self.projete[regle.rang]
        limite = jumeau.limite(regle, self.projete)
        active = None if garde is None else _compare(self.projete[garde.rang], garde.operateur, garde.seuil)
        dormante = garde is not None and not _compare(self.initial[garde.rang], garde.operateur, garde.seuil)
        return _Mesures(valeur_initiale, valeur, limite, active,
                        None if active is False else _marge(regle.operateur, valeur, limite),
                        None if dormante else _marge(regle.operateur, valeur_initiale,
                                                     jumeau.limite(regle, self.initial)))

    def controle(self, regle: RegleParametrique) -> dict:
        """Ligne de contrôle d'une règle : statut prouvé, valeurs, marges et points de rupture."""
        commun = {"regle": regle.identifiant, "nature": regle.nature, "variable": regle.variable,
                  "operateur": regle.operateur, "unite": regle.unite}
        position = self.positions.get(regle.identifiant)
        if position is None:
            return {**commun, "statut": NON_EVALUEE, "motif": self.jumeau.motif(regle)}
        m = self.mesures(regle)
        return {**commun, "statut": self.apres[position] if self.apres else INDETERMINE,
                "statut_initial": self.avant[position] if self.avant else INDETERMINE,
                "limite": _num(m.limite), "limite_exacte": _exact(m.limite),
                "valeur_initiale": _num(m.valeur_initiale), "valeur_projetee": _num(m.valeur),
                "valeur_projetee_exacte": _exact(m.valeur), "condition_active": m.active,
                "marge": _num(m.marge), "marge_exacte": _exact(m.marge),
                "marge_pct": None if m.marge is None else _part(m.marge, m.limite),
                "marge_initiale": _num(m.marge_initiale), "rupture": self._points(regle)}

    def _points(self, regle: RegleParametrique) -> list:
        """Points de rupture d'une règle, un par grandeur perturbée dont elle dépend."""
        points = []
        if not self.apres or regle.condition is not None or regle.operateur == "=":
            return points
        portee = self.jumeau.dependances[regle.rang]
        if regle.rang_limite is not None:
            portee = portee | self.jumeau.dependances[regle.rang_limite]
        for cible in self.amplitudes:
            if cible not in portee:
                continue
            self.ruptures += 1
            if self.ruptures > MAX_RUPTURES:
                if self.ruptures == MAX_RUPTURES + 1:
                    self.reserves.append({"code": "RUPTURE_NON_CALCULEE", "source": regle.identifiant,
                                          "detail": f"seuls les {MAX_RUPTURES} premiers points de rupture sont "
                                                    "calculés"})
                break
            point = self._rupture(regle, cible)
            if point is not None:
                points.append(point)
        return points

    def _rupture(self, regle: RegleParametrique, cible: int) -> dict | None:
        """Amplitude de `cible` qui amène la grandeur bornée exactement sur sa limite, les autres perturbations
        tenues. Le calcul exact la résout par interpolation (la dépendance doit être affine) et la vérifie ; Z3
        prouve qu'elle est la seule. Rien n'est rendu sans l'accord des deux."""
        jumeau = self.jumeau
        amplitude, mode = self.amplitudes[cible]

        def ecart(essai: Fraction) -> tuple:
            valeurs = jumeau.evaluer({**self.amplitudes, cible: (essai, mode)})
            limite = jumeau.limite(regle, valeurs)
            return (None if None in (valeurs[regle.rang], limite) else valeurs[regle.rang] - limite), valeurs

        (depart, _), (voisin, _) = ecart(amplitude), ecart(amplitude + 1)
        if None in (depart, voisin) or voisin == depart:
            return None
        critique = amplitude - depart / (voisin - depart)
        distance, valeurs = ecart(critique)
        if distance != 0 or (mode == RELATIF_PCT and critique < -100) \
                or not self.preuve.rupture(regle, cible, self.fixees, critique):
            return None
        return {"variable": jumeau.variables[cible].libelle, "mode": mode, "amplitude_scenario": _num(amplitude),
                "amplitude_rupture": _num(critique), "amplitude_rupture_exacte": _exact(critique),
                "ecart_avant_rupture": _num(critique - amplitude), "valeur_rupture": _num(valeurs[cible]),
                "limite_admise": regle.operateur in ("<=", ">=")}

    def violation(self, regle: RegleParametrique, controle: dict) -> dict:
        """`VIOLATION_SEUIL_Z3` : valeur projetée, limite, écart exact et marge dont la grandeur disposait."""
        m = self.mesures(regle)
        ecart = m.valeur - m.limite
        return {"code": VIOLATION, **{cle: controle[cle] for cle in ("regle", "nature", "variable", "operateur",
                                                                    "unite", "valeur_initiale", "valeur_projetee",
                                                                    "valeur_projetee_exacte", "limite",
                                                                    "limite_exacte")},
                "ecart": _num(ecart), "ecart_exact": _exact(ecart), "depassement": _num(-m.marge),
                "depassement_pct": _part(-m.marge, m.limite), "marge_avant_rupture": _num(m.marge_initiale),
                "marge_avant_rupture_exacte": _exact(m.marge_initiale),
                "deja_en_violation": controle["statut_initial"] == VIOLATION,
                "condition": regle.condition.vers_dict() if regle.condition else None,
                "rupture": controle["rupture"], "source": regle.source,
                "constat": f"« {regle.variable} » : {_ecrit(m.valeur, regle.unite)} projetés pour "
                           f"{NOM_NATURE[regle.nature]} de {_ecrit(m.limite, regle.unite)} "
                           f"(écart de {_ecrit(ecart, regle.unite, True)})"}

    def variable(self, variable: _Variable) -> dict:
        avant, apres = self.initial[variable.rang], self.projete[variable.rang]
        variation = None if avant is None else apres - avant
        return {"variable": variable.libelle, "unite": variable.unite,
                "origine": DERIVEE if variable.formule is not None else DECLAREE,
                "formule": self.jumeau.ecrire(variable.formule) if variable.formule is not None else None,
                "valeur_initiale": _num(avant), "valeur_projetee": _num(apres),
                "valeur_projetee_exacte": _exact(apres), "variation": _num(variation),
                "variation_pct": None if variation is None else _part(variation, avant),
                "perturbee": variable.rang in self.amplitudes, "prouvee_z3": variable.rang in self.prouvees,
                "source": variable.source}

    def perturbations(self) -> list:
        return [{"variable": self.jumeau.variables[rang].libelle, "designation": nom, "mode": mode,
                 "amplitude": _num(amplitude), "amplitude_exacte": _exact(amplitude),
                 "valeur_initiale": _num(self.initial[rang]), "valeur_projetee": _num(self.projete[rang])}
                for rang, (amplitude, mode, nom) in self.lues.items()]


class SimulateurImpactWhatIf:
    """Lit les passages une fois (`jumeau`), puis simule autant de scénarios que voulu sur le même jumeau."""

    def __init__(self, passages):
        self.jumeau = _jumeau(passages)

    @property
    def regles(self) -> tuple:
        return self.jumeau.regles

    def simuler(self, scenario, mode_relatif_pct: bool = False) -> RapportSimulationWhatIf:
        debut = time.perf_counter()
        jumeau = self.jumeau
        scenario = ScenarioWhatIf.depuis(scenario, mode_relatif_pct)
        passe = _Simulation(jumeau, jumeau.amplitudes(scenario))
        try:
            passe.prouver()
            controles = [passe.controle(regle) for regle in jumeau.regles]
        finally:
            passe.fermer()
        violations = [passe.violation(regle, controle) for regle, controle in zip(jumeau.regles, controles)
                      if controle["statut"] == VIOLATION]
        marges = [{cle: c[cle] for cle in ("regle", "nature", "variable", "unite", "statut", "marge", "marge_exacte",
                                           "marge_pct")}
                  for c in controles if c["statut"] in (RESPECTEE, VIOLATION) and c["marge"] is not None]
        return RapportSimulationWhatIf(
            jumeau.regles, {"nom": scenario.nom, "perturbations": passe.perturbations()},
            tuple(passe.variable(variable) for variable in jumeau.variables), tuple(controles), tuple(violations),
            _verdict([c["statut"] for c in controles]),
            _verdict([c.get("statut_initial", NON_EVALUEE) for c in controles]), tuple(marges),
            tuple(passe.reserves), jumeau.corpus_sha256, passe.requetes,
            round((time.perf_counter() - debut) * 1000, 3))


def extraire_regles(passages) -> tuple:
    """Règles chiffrées (`RegleParametrique`) lues dans des passages ou des tableaux de l'étape 58."""
    return _jumeau(passages).regles


def simuler(passages, perturbations, mode_relatif_pct: bool = False) -> RapportSimulationWhatIf:
    """Lecture, scénario, preuve et rapport en un appel ; la latence mesurée couvre toute la chaîne."""
    debut = time.perf_counter()
    rapport = SimulateurImpactWhatIf(passages).simuler(perturbations, mode_relatif_pct)
    return replace(rapport, latence_ms=round((time.perf_counter() - debut) * 1000, 3))


def simuler_impact_whatif(passages, perturbations, mode_relatif_pct: bool = False) -> dict:
    """Forme JSON du rapport : c'est la sortie de l'outil MCP `simuler_impact_whatif`."""
    return simuler(passages, perturbations, mode_relatif_pct).vers_dict()


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description="Simulateur d'impact et jumeau décisionnel what-if "
                                                    "(étape 60, v1.49).")
    analyseur.add_argument("--fichier", action="append", default=[], help="document à lire (répétable)")
    analyseur.add_argument("--passage", action="append", default=[], help="passage en clair (répétable)")
    analyseur.add_argument("--perturbation", action="append", default=[], metavar="GRANDEUR=AMPLITUDE",
                           help="perturbation à appliquer (répétable)")
    analyseur.add_argument("--relatif", action="store_true", help="amplitudes en pourcentage")
    options = analyseur.parse_args(argv)
    try:
        passages = [Path(chemin).read_text(encoding="utf-8") for chemin in options.fichier] + options.passage
        perturbations = {}
        for ecriture in options.perturbation:
            nom, _, amplitude = ecriture.rpartition("=")
            try:
                perturbations[nom.strip()] = float(amplitude.replace(",", "."))
            except ValueError:
                raise ErreurSimulation(f"perturbation « {ecriture} » : GRANDEUR=AMPLITUDE est attendu") from None
        rapport = simuler(passages or (sys.stdin.read(),), perturbations, options.relatif)
    except (ErreurSimulation, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(json.dumps(rapport.vers_dict(), ensure_ascii=False, indent=2))
    return 1 if rapport.verdict == VIOLATION else 0


if __name__ == "__main__":
    sys.exit(main())
