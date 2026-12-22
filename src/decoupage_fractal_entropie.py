"""Indexation fractale auto-adaptative (v1.42, étape 53) : le grain du découpage suit la densité du texte.

Lancer : python -m src.decoupage_fractal_entropie --fichier doc.md [--sensibilite 0.55] [--requete "..."] [--resume]

Un découpage à taille fixe coupe une règle en deux et noie un chiffre dans dix lignes de récit. Ce moteur découpe
là où le texte l'exige. Tout est déterministe, local et sans modèle : bibliothèque standard seule, 0 token cloud.

1. Segments atomiques (`SegmentAtomique`) : phrases, items de liste, titres, blocs de code, formules, tableaux. Une
   phrase n'est pas coupée sur une abréviation (« art. 5 », « L. 1234-1 »), un décimal, une parenthèse, une
   citation ou une formule en ligne. Une phrase qui s'achève par « : » reste soudée à la liste, à la formule, au
   code ou au tableau qu'elle introduit : c'est une seule règle.
2. Mesure : chaque segment reçoit une densité critique (nombres, dates, symboles logiques et mathématiques, termes
   normatifs et juridiques, combinés en « OU bruité ») et une entropie de 0 à 1 qui y ajoute la part lexicale :
   surprise moyenne de ses mots sous le modèle unigramme du document (information de Shannon normalisée) et
   nouveauté (racines jamais vues plus haut). C'est un score composite borné, pas une entropie au sens strict.
3. Dérive : à chaque frontière, 1 moins le cosinus entre l'ensemble des racines des trois segments qui précèdent
   et celui des trois qui suivent. Une rupture de sujet est retenue sur un maximum local au-dessus du seuil (0,9
   en tête de paragraphe, 0,98 au milieu d'un paragraphe), jamais sur les deux premiers segments d'une section ;
   un titre ouvre toujours une section.
4. Blocs (`BlocFractal`) : le document (niveau 0) porte des sections (niveau 1, entre deux ruptures) ; une section
   porte des blocs larges (récit homogène regroupé jusqu'à `taille_large` caractères) et des blocs fins (un segment
   dense par bloc). Plusieurs segments denses consécutifs forment une zone dense (niveau 2) dont chaque segment est
   un bloc de niveau 3. Chaque bloc porte `parent_id`, `niveau_fractal`, `entropie`, `derive` et `hash_sha256`
   (SHA-256 de `texte[debut:fin]`) : le détail chirurgical garde le lien avec sa section mère.
5. Passerelle (`evaluer_couverture_fractale`) : le document brut est découpé, ses sections sont auditées par la
   mémoire prospective (étape 52) et chaque preuve est rattachée au bloc fin qui la porte. Une rupture de sujet
   borne l'héritage d'année et d'entité de l'étape 52 à la section.

`sensibilite_entropie` va de 0 (aucun bloc fin) à 1 (un bloc par segment) : un segment est dense quand son entropie
atteint `1 - sensibilite_entropie`. Le résultat est scellé SHA-256 au format du Jumeau Adversaire, comme le bilan de
l'étape 52 ; la latence mesurée accompagne le résultat sans entrer dans le scellé.

Limites connues :
- la dérive est lexicale : un changement de sujet qui garde le même vocabulaire n'est pas vu, et deux paragraphes
  d'un même sujet sans mot commun sont séparés ;
- les termes normatifs viennent d'une liste française et anglaise ; une année isolée compte pour une date, y
  compris quand c'est une quantité (« 2000 salariés ») ;
- une règle répartie sur deux phrases indépendantes n'est pas soudée ; un segment n'étant jamais coupé, un bloc
  peut dépasser `taille_large` ;
- les positions `debut` et `fin` sont des indices de caractères du texte reçu, tel quel.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
import unicodedata
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from functools import lru_cache
from itertools import accumulate, pairwise
from pathlib import Path
from typing import NamedTuple

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/decoupage_fractal_entropie.py »
    sys.path.insert(0, str(RACINE_PROJET))

from src import memoire_prospective_lacunes as lacunes

VERSION = "1.42"
SCHEMA = "usine-gnj/decoupage-fractal/1"
SCHEMA_COUVERTURE = "usine-gnj/couverture-fractale/1"
SENSIBILITE_DEFAUT = 0.55
SEUIL_DERIVE = 0.9              # dérive minimale d'une rupture en tête de paragraphe
RIGUEUR_INTERNE = 5             # au milieu d'un paragraphe, l'écart au seuil est divisé d'autant
TAILLE_LARGE = 1500             # caractères d'un bloc large, sauf segment plus long
TAILLE_LARGE_MIN, TAILLE_LARGE_MAX = 200, 20_000
FENETRE = 3                     # segments comparés de part et d'autre d'une frontière
MIN_RACINES = 5                 # racines distinctes par fenêtre pour qu'une dérive soit fiable
MIN_SECTION = 2                 # segments de texte entre deux ruptures de sujet
PLANCHER_JETONS = 10            # un segment très court n'est pas jugé sur trois mots
POIDS_LEXICAL = 0.2             # part de la surprise et de la nouveauté dans l'entropie
MAX_CARACTERES = lacunes.MAX_CARACTERES
TAILLE_CACHE = 65_536           # un texte plus long n'est pas gardé en cache
MAX_FICHES = 50_000             # mots dont la racine et le poids normatif sont gardés en mémoire
HORS_SCELLE = lacunes.HORS_SCELLE

PHRASE, ITEM, ENUMERATION, TITRE, CODE, FORMULE, TABLEAU, MIXTE = (
    "phrase", "item", "enumeration", "titre", "code", "formule", "tableau", "mixte")
DOCUMENT, SECTION, ZONE_DENSE, NARRATIF, ATOME = "document", "section", "zone_dense", "narratif", "atome"
# (poids, saturation) : un signal pèse `poids` quand sa fréquence par mot atteint `saturation`
SIGNAUX = {"nombres": (0.7, 0.20), "dates": (0.5, 0.12), "symboles": (0.9, 0.15), "normatifs": (0.7, 0.18)}
PLANCHERS = {FORMULE: 0.9, CODE: 0.85, TABLEAU: 0.75, ENUMERATION: 0.5}  # denses par nature


class ErreurDecoupage(ValueError):
    """Entrée refusée : le moteur ne tronque ni ne devine."""


_mots = lacunes._mots
ABREVIATIONS = _mots("art al cf ex no p pp vol chap fig env tel mm mme mlle dr pr me st ste vs ca inc ltd co corp "
                     "mr mrs ms jr sr cie ed ref sec min max approx resp op cit ibid nb ndlr av bd tom tél réf éd")
NORMATIFS_FORTS = _mots(
    "doit doivent devra devront devait doive obligatoire obligatoires obligatoirement obligation obligations "
    "interdit interdite interdits interdites interdiction interdictions prohibe prohibee exige exigent exigee "
    "exigible requis requise requises impose imposent tenu tenue tenus sanction sanctions penalite penalites "
    "amende amendes nul nulle nullite conformement nonobstant stipule stipulent resiliation preavis "
    "shall must mandatory prohibited forbidden pursuant hereby liable required")
NORMATIFS_FAIBLES = _mots(
    "article articles alinea decret loi lois arrete ordonnance reglement reglementaire directive clause clauses "
    "contrat contractuel contractuelle delai delais responsabilite garantie droit droits condition conditions "
    "seuil seuils plafond plafonds minimum maximum sauf excepte reserve peine code conforme conformite "
    "law act statute regulation section compliance comply penalty breach liability agreement")
_MOIS = ("janvier|fevrier|mars|avril|mai|juin|juillet|aout|septembre|octobre|novembre|decembre|january|february|"
         "march|april|may|june|july|august|september|october|november|december")
_RE_MOT = re.compile(r"[^\W_]+")
_RE_CHIFFRE = re.compile(r"\d")
_RE_DATE = re.compile(rf"\b(?:\d{{1,2}}[/.-]\d{{1,2}}[/.-]\d{{2,4}}|\d{{4}}-\d{{2}}-\d{{2}}"
                      rf"|(?:\d{{1,2}}(?:er)?\s+)?(?:{_MOIS})\s+(?:19|20)\d{{2}}|\d{{1,2}}(?:er)?\s+(?:{_MOIS})"
                      rf"|(?:19|20)\d{{2}})\b")
_RE_NOMBRE = re.compile(r"\d+(?:[.,]\d+)*")
_RE_SYMBOLE = re.compile(r"[=<>≤≥≠≈±×÷∑∏∫√∞∂∆∇∈∉⊂⊆∪∩∀∃¬∧∨⇒⇔→←↔↦^{}\\|~+α-ω]"
                         r"|(?<=[\w)])(?:\s[*/]\s|\*)(?=[\w(])")
_RE_REFERENCE = re.compile(r"(?:\bart(?:icle)?s?\.?|\bal(?:inea)?s?\.?|§)\s*(?:[lrd]\.?\s?)?\d")
# le refus d'un point juste avant garde le moteur linéaire sur « ...... » ; fermants admis après la ponctuation
_RE_FIN_PHRASE = re.compile(r"(?<![.!?…])[.!?…]+[»”\"')\]]*\s+")
_RE_PROTEGE = re.compile(r"`[^`\n]{0,400}`|\$[^$\n]{1,400}\$|\([^()]{0,600}\)|\[[^\[\]]{0,600}\]"
                         r"|«[^«»]{0,1200}»|“[^“”]{0,1200}”")
_RE_TITRE = re.compile(r" {0,3}#{1,6}[ \t]+\S")
_RE_ITEM = re.compile(r"[ \t]*(?:[-*+•–—]|\d{1,3}[.)]|[a-z]\)|\([A-Za-z0-9]{1,3}\))[ \t]+\S")
_OUVRANTS = "«“\"'([-—–$`*_"
_STRUCTURES = ("```", "~~~", "$$", "\\[", "|")


def _table_pliage() -> dict:
    """Minuscules sans diacritiques, un caractère pour un caractère : les positions restent celles du texte."""
    table = {}
    for code in range(0x00C0, 0x0250):
        base = unicodedata.normalize("NFKD", chr(code))[0]
        if base != chr(code) and base.isascii():
            table[code] = base
    table.update({ord(c): r for c, r in zip("œŒæÆß’‘\u00a0\u202f\u2009", "oOaAs''   ")})
    return table


_PLIAGE = _table_pliage()


def _plier(texte: str) -> str:
    return texte if texte.isascii() else texte.translate(_PLIAGE)


def _abaisser(texte: str) -> str:
    bas = texte.lower()
    if len(bas) != len(texte):  # garde-fou : une minuscule sur deux caractères décalerait les positions
        bas = "".join(c.lower() if len(c.lower()) == 1 else c for c in texte)
    return bas


_FICHES: dict = {}


def _ficher(jeton: str) -> tuple:
    """(poids normatif, racine de comparaison ou None) d'un mot en minuscules ; gardé en mémoire, sans effet sur
    le résultat."""
    plie = _plier(jeton)
    poids = 1.0 if plie in NORMATIFS_FORTS else 0.5 if plie in NORMATIFS_FAIBLES else 0.0
    racine = None
    if len(plie) >= 3 and not plie[0].isdigit() and plie not in lacunes.MOTS_VIDES:
        racine = lacunes._racine(plie)[:6]
    if len(jeton) <= 40:
        if len(_FICHES) >= MAX_FICHES:
            _FICHES.clear()
        _FICHES[jeton] = (poids, racine)
    return poids, racine


# ------------------------------------------------------------------------------------------- segments atomiques

def _borner(texte: str, debut: int, fin: int) -> tuple:
    """Bornes sans blancs de tête ni de queue."""
    brut = texte[debut:fin]
    return debut + len(brut) - len(brut.lstrip()), debut + len(brut.rstrip())


def _phrases(texte: str, debut: int, fin: int, atomes: list) -> None:
    """Phrases d'un paragraphe : jamais de coupe sur une abréviation, une initiale ou à l'intérieur d'une
    parenthèse, d'une citation, d'un code ou d'une formule en ligne."""
    paragraphe = texte[debut:fin]
    longueur, depart, tete, proteges, rang = len(paragraphe), 0, True, None, 0
    for trouve in _RE_FIN_PHRASE.finditer(paragraphe):
        suite, point = trouve.end(), trouve.start()
        if suite >= longueur:
            break
        suivant = paragraphe[suite]
        if not (suivant.isupper() or suivant.isdigit() or suivant in _OUVRANTS):
            continue
        if proteges is None:
            proteges = [zone.span() for zone in _RE_PROTEGE.finditer(paragraphe)]
        while rang < len(proteges) and proteges[rang][1] <= point:
            rang += 1
        if rang < len(proteges) and proteges[rang][0] < point:
            continue
        if paragraphe[point] == "." and paragraphe[point + 1] != ".":
            avant = point
            while avant > 0 and paragraphe[avant - 1].isalpha():
                avant -= 1
            mot = paragraphe[avant:point]
            if mot and (len(mot) == 1 or mot.lower() in ABREVIATIONS):
                continue
        gauche, droite = _borner(texte, debut + depart, debut + suite)
        atomes.append((gauche, droite, PHRASE, tete))
        depart, tete = suite, False
    gauche, droite = _borner(texte, debut + depart, fin)
    if gauche < droite:
        atomes.append((gauche, droite, PHRASE, tete))


def _structure(ligne: str) -> bool:
    return ligne.lstrip().startswith(_STRUCTURES) or bool(_RE_TITRE.match(ligne))


def _atomiser(texte: str) -> list:
    """[(debut, fin, genre, tête de paragraphe)] : les segments que le découpage ne coupe jamais."""
    atomes: list = []
    lignes = texte.splitlines(keepends=True)
    total = len(lignes)
    positions = list(accumulate((len(ligne) for ligne in lignes), initial=0))
    paragraphe, i = -1, 0
    while i < total:
        ligne, debut = lignes[i], positions[i]
        nu = ligne.strip()
        genre, j, departs = None, i + 1, None
        if not nu:
            genre = ""  # ligne blanche : ferme le paragraphe
        elif nu.startswith(("```", "~~~")):
            marque = nu[:3]
            while j < total and not lignes[j].lstrip().startswith(marque):
                j += 1
            genre, j = CODE, min(j + 1, total)  # sans fermeture, le bloc de code va jusqu'à la fin
        elif nu.startswith(("$$", "\\[")):
            fermant = "$$" if nu[0] == "$" else "\\]"
            if fermant not in nu[2:]:  # sans fermeture, la formule s'arrête à la première ligne blanche
                while j < total and lignes[j].strip() and fermant not in lignes[j]:
                    j += 1
                if j < total and lignes[j].strip():
                    j += 1
            genre = FORMULE
        elif nu[0] == "|":
            while j < total and lignes[j].lstrip().startswith("|"):
                j += 1
            genre = TABLEAU
        elif nu[0] == "#" and _RE_TITRE.match(ligne):
            genre = TITRE
        elif _RE_ITEM.match(ligne):
            departs = [i]
            while j < total:
                suivante = lignes[j]
                if not suivante.strip():
                    if j + 1 < total and _RE_ITEM.match(lignes[j + 1]):  # liste aérée
                        j += 1
                        continue
                    break
                if _RE_ITEM.match(suivante):
                    departs.append(j)
                elif _structure(suivante):
                    break
                j += 1
            genre = ENUMERATION
        if genre is None:
            if paragraphe < 0:
                paragraphe = debut
            i += 1
            continue
        if paragraphe >= 0:
            _phrases(texte, paragraphe, debut, atomes)
            paragraphe = -1
        if genre:
            fin = positions[j]
            if genre != TITRE and atomes and atomes[-1][2] == PHRASE and texte[atomes[-1][1] - 1] == ":":
                # « Le preneur doit : » et ce qu'il introduit forment une seule règle
                intro = atomes.pop()
                atomes.append((intro[0], _borner(texte, debut, fin)[1], genre, intro[3]))
            elif departs:
                bornes = [positions[d] for d in departs] + [fin]
                atomes.extend((*_borner(texte, gauche, droite), ITEM, rang == 0)
                              for rang, (gauche, droite) in enumerate(pairwise(bornes)))
            else:
                atomes.append((*_borner(texte, debut, fin), genre, True))
        i = j
    if paragraphe >= 0:
        _phrases(texte, paragraphe, len(texte), atomes)
    return atomes


# ---------------------------------------------------------------------------------------------- mesure et dérive

class SegmentAtomique(NamedTuple):
    """Segment insécable et sa mesure : densité critique, entropie, dérive à sa frontière d'entrée."""
    ordre: int
    debut: int
    fin: int
    genre: str
    tete: bool               # ouvre un paragraphe, une liste ou un bloc
    entropie: float
    densite: float
    derive: float
    derive_fiable: bool      # les deux fenêtres portent assez de racines pour juger
    nouveaute: float
    surprise: float
    nombres: int
    dates: int
    symboles: int
    normatifs: float
    jetons: int


def _ecart(avant: set, apres: set) -> float:
    """1 - cosinus de deux ensembles de racines ; 0 quand l'un des deux est vide (rien à comparer)."""
    if not avant or not apres:
        return 0.0
    return round(1.0 - len(avant & apres) / math.sqrt(len(avant) * len(apres)), 4)


def _mesurer(texte: str) -> tuple:
    """Segments mesurés ; ne dépend que du texte (ni de la sensibilité, ni des seuils)."""
    bruts = _atomiser(texte)
    if not bruts:
        return ()
    bas = _abaisser(texte)
    symboles_a = [trouve.start() for trouve in _RE_SYMBOLE.finditer(bas)]
    fiches = _FICHES
    sacs, comptes, frequences = [], [], {}
    for debut, fin, genre, _ in bruts:
        extrait = bas[debut:fin]
        jetons = _RE_MOT.findall(extrait)
        sac: dict = {}
        normatifs = 0.0
        for jeton in jetons:
            poids, racine = fiches.get(jeton) or _ficher(jeton)
            if poids:
                normatifs += poids
            if racine is not None:
                sac[racine] = sac.get(racine, 0) + 1
        for racine, compte in sac.items():
            frequences[racine] = frequences.get(racine, 0) + compte
        nombres = dates = 0
        if _RE_CHIFFRE.search(extrait):
            extrait = _plier(extrait)
            sans_dates, dates = _RE_DATE.subn(" ", extrait)
            nombres = len(_RE_NOMBRE.findall(sans_dates))
            if genre == ITEM and nombres and extrait[0].isdigit():
                nombres -= 1  # « 1. », « 2) » : le numéro de l'item n'est pas une donnée
            normatifs += len(_RE_REFERENCE.findall(extrait))
        symboles = bisect_left(symboles_a, fin) - bisect_left(symboles_a, debut)
        base = max(len(jetons), PLANCHER_JETONS)
        reste = 1.0
        for (poids, saturation), compte in zip(SIGNAUX.values(), (nombres, dates, symboles, normatifs)):
            if compte:
                reste *= 1.0 - poids * min(1.0, compte / (base * saturation))
        sacs.append(sac)
        comptes.append((max(1.0 - reste, PLANCHERS.get(genre, 0.0)), nombres, dates, symboles, normatifs,
                        len(jetons)))
    total = sum(frequences.values())
    echelle = math.log2(total) if total > 1 else 0.0
    information = {racine: math.log2(total / compte) for racine, compte in frequences.items()} if echelle else {}
    ensembles = [set(sac) for sac in sacs]
    vues: set = set()
    segments = []
    for ordre, ((debut, fin, genre, tete), sac, (densite, nombres, dates, symboles, normatifs, jetons)) in enumerate(
            zip(bruts, sacs, comptes)):
        nouveaute = surprise = 0.0
        if sac:
            nouveaute = len(ensembles[ordre] - vues) / len(sac)
            vues |= ensembles[ordre]
            if echelle:
                surprise = sum(map(information.__getitem__, sac)) / (len(sac) * echelle)
        derive, fiable = 0.0, False
        if ordre:
            avant = set().union(*ensembles[max(0, ordre - FENETRE):ordre])
            apres = set().union(*ensembles[ordre:ordre + FENETRE])
            derive = _ecart(avant, apres)
            fiable = len(avant) >= MIN_RACINES and len(apres) >= MIN_RACINES
        entropie = densite + (1.0 - densite) * POIDS_LEXICAL * (surprise + nouveaute) / 2
        segments.append(SegmentAtomique(ordre, debut, fin, genre, tete, round(entropie, 4), round(densite, 4),
                                        derive, fiable, round(nouveaute, 4), round(surprise, 4), nombres, dates,
                                        symboles, normatifs, jetons))
    return tuple(segments)


_mesurer_en_cache = lru_cache(maxsize=64)(_mesurer)


def _segmenter(texte: str) -> tuple:
    return _mesurer_en_cache(texte) if len(texte) <= TAILLE_CACHE else _mesurer(texte)


def _ruptures(segments: tuple, seuil_derive: float) -> dict:
    """{ordre du segment qui ouvre une section: cause} ; `debut`, `titre` ou `derive`."""
    causes = {0: "debut"}
    total, derniere = len(segments), 0
    for ordre in range(1, total):
        segment = segments[ordre]
        if segment.genre == TITRE:
            if segments[ordre - 1].genre != TITRE:  # un sous-titre collé à son titre reste dans la même section
                causes[ordre] = "titre"
            derniere = ordre + 1  # le titre ne compte pas : la section commence à son premier segment de texte
            continue
        recul = MIN_SECTION if segment.tete else FENETRE  # au milieu d'un paragraphe, une fenêtre entière
        if not segment.derive_fiable or ordre - derniere < recul or total - ordre < MIN_SECTION:
            continue
        seuil = seuil_derive if segment.tete else 1.0 - (1.0 - seuil_derive) / RIGUEUR_INTERNE
        if segment.derive < seuil or segment.derive < segments[ordre - 1].derive:
            continue
        if ordre + 1 < total and segment.derive < segments[ordre + 1].derive and segments[ordre + 1].derive_fiable:
            continue  # la rupture est au maximum local, pas sur sa pente
        causes[ordre] = "derive"
        derniere = ordre
    return causes


# ------------------------------------------------------------------------------------------------------ structures

@dataclass(frozen=True)
class BlocFractal:
    """Bloc de l'arbre fractal. `hash_sha256` est le SHA-256 de `texte`, c'est-à-dire du document entre `debut` et
    `fin` ; `derive` est la dérive mesurée à la frontière d'entrée du bloc."""
    id: str
    parent_id: str | None
    niveau_fractal: int
    nature: str              # document, section, zone_dense, narratif, atome ou titre
    genre: str               # phrase, item, enumeration, titre, code, formule, tableau ou mixte
    debut: int
    fin: int
    segments: int
    entropie: float
    densite: float
    derive: float
    rupture: str | None      # cause de l'ouverture d'une section : debut, titre ou derive
    signaux: dict
    hash_sha256: str
    texte: str
    titre: str | None = None
    enfants: tuple = ()

    @property
    def feuille(self) -> bool:
        return not self.enfants

    def vers_dict(self) -> dict:
        """Forme JSON. Seule une feuille porte son texte : un nœud se relit par `debut`, `fin` et ses enfants."""
        return {"id": self.id, "parent_id": self.parent_id, "niveau_fractal": self.niveau_fractal,
                "nature": self.nature, "genre": self.genre, "debut": self.debut, "fin": self.fin,
                "segments": self.segments, "entropie": self.entropie, "densite": self.densite,
                "derive": self.derive, "rupture": self.rupture, "signaux": dict(self.signaux),
                "hash_sha256": self.hash_sha256, "titre": self.titre, "enfants": list(self.enfants),
                "texte": None if self.enfants else self.texte}

    def vers_passage(self) -> dict:
        """Passage au format de l'étape 52 : la source est l'identifiant du bloc."""
        return {"texte": self.texte, "source": self.id}


@dataclass(frozen=True)
class DecoupageFractal:
    """Arbre fractal scellé d'un document ; `blocs` est en ordre de lecture, un parent avant ses enfants."""
    document: dict
    parametres: dict
    blocs: tuple
    synthese: dict
    signature: str
    latence_ms: float = 0.0

    def feuilles(self) -> tuple:
        return tuple(b for b in self.blocs if not b.enfants)

    def sections(self) -> tuple:
        return tuple(b for b in self.blocs if b.nature == SECTION)

    def corps(self) -> dict:
        """Contenu scellé, en types JSON."""
        return {"schema": SCHEMA, "version": VERSION, "document": dict(self.document),
                "parametres": dict(self.parametres), "blocs": [b.vers_dict() for b in self.blocs],
                "synthese": _copie(self.synthese), "tokens_cloud": 0}

    def vers_dict(self) -> dict:
        return {**self.corps(), "signature": {"algorithme": "SHA-256", "empreinte": self.signature},
                "latence_ms": self.latence_ms}


def _copie(synthese: dict) -> dict:
    return {**synthese, "ruptures": [dict(rupture) for rupture in synthese["ruptures"]]}


sceller = lacunes.sceller
verifier_signature = lacunes.verifier_signature


def _sha(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


class _Cumuls:
    """Sommes cumulées sur les segments : la mesure d'un bloc se lit en temps constant, quel que soit son étendue."""
    __slots__ = ("changements", "dates", "densite", "entropie", "masse", "nombres", "normatifs", "nouveaute",
                 "symboles")

    def __init__(self, segments: tuple):
        poids = [s.fin - s.debut for s in segments]
        self.masse = list(accumulate(poids, initial=0))
        self.entropie = list(accumulate((s.entropie * p for s, p in zip(segments, poids)), initial=0.0))
        self.densite = list(accumulate((s.densite * p for s, p in zip(segments, poids)), initial=0.0))
        self.nouveaute = list(accumulate((s.nouveaute * p for s, p in zip(segments, poids)), initial=0.0))
        self.nombres = list(accumulate((s.nombres for s in segments), initial=0))
        self.dates = list(accumulate((s.dates for s in segments), initial=0))
        self.symboles = list(accumulate((s.symboles for s in segments), initial=0))
        self.normatifs = list(accumulate((s.normatifs for s in segments), initial=0.0))
        self.changements = list(accumulate((a.genre != b.genre for a, b in pairwise(segments)),
                                           initial=0))


def _bloc(texte: str, segments: tuple, cumuls: _Cumuls, premier: int, dernier: int, identifiant: str,
          parent: str | None, niveau: int, nature: str, enfants: tuple = (),
          rupture: str | None = None) -> BlocFractal:
    """Bloc couvrant les segments `premier` à `dernier` exclu ; ses mesures sont pondérées par la longueur."""
    tete = segments[premier]
    debut, fin = tete.debut, segments[dernier - 1].fin
    if dernier - premier == 1:
        entropie, densite, nouveaute, genre = tete.entropie, tete.densite, tete.nouveaute, tete.genre
    else:
        masse = cumuls.masse[dernier] - cumuls.masse[premier]
        entropie = round((cumuls.entropie[dernier] - cumuls.entropie[premier]) / masse, 4)
        densite = round((cumuls.densite[dernier] - cumuls.densite[premier]) / masse, 4)
        nouveaute = round((cumuls.nouveaute[dernier] - cumuls.nouveaute[premier]) / masse, 4)
        genre = tete.genre if cumuls.changements[dernier - 1] == cumuls.changements[premier] else MIXTE
    morceau = texte[debut:fin]
    titre = None
    if nature == SECTION and tete.genre == TITRE:
        titre = texte[tete.debut:tete.fin].strip("# \t")
    signaux = {"nombres": cumuls.nombres[dernier] - cumuls.nombres[premier],
               "dates": cumuls.dates[dernier] - cumuls.dates[premier],
               "symboles": cumuls.symboles[dernier] - cumuls.symboles[premier],
               "normatifs": round(cumuls.normatifs[dernier] - cumuls.normatifs[premier], 1),
               "nouveaute": nouveaute}
    return BlocFractal(id=identifiant, parent_id=parent, niveau_fractal=niveau, nature=nature, genre=genre,
                       debut=debut, fin=fin, segments=dernier - premier, entropie=entropie, densite=densite,
                       derive=tete.derive, rupture=rupture, signaux=signaux, hash_sha256=_sha(morceau),
                       texte=morceau, titre=titre, enfants=tuple(enfants))


def _nombre(nom: str, valeur) -> float:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not 0.0 <= valeur <= 1.0:
        raise ErreurDecoupage(f"{nom} : un nombre entre 0 et 1 est attendu")
    return float(valeur)


def _valider(texte, sensibilite, seuil_derive, taille_large) -> tuple:
    """(empreinte du document, sensibilité, seuil de dérive) ; refuse plutôt que de tronquer."""
    if not isinstance(texte, str):
        raise ErreurDecoupage("texte : une chaîne est attendue")
    if len(texte) > MAX_CARACTERES:
        raise ErreurDecoupage(f"texte trop volumineux : {len(texte)} caractères, {MAX_CARACTERES} au plus")
    if not texte.strip():
        raise ErreurDecoupage("texte vide")
    try:
        empreinte = hashlib.sha256(texte.encode("utf-8")).hexdigest()
    except UnicodeEncodeError as exc:
        raise ErreurDecoupage("texte : caractère non encodable en UTF-8") from exc
    if (isinstance(taille_large, bool) or not isinstance(taille_large, int)
            or not TAILLE_LARGE_MIN <= taille_large <= TAILLE_LARGE_MAX):
        raise ErreurDecoupage(f"taille_large : un entier de {TAILLE_LARGE_MIN} à {TAILLE_LARGE_MAX} est attendu")
    return empreinte, _nombre("sensibilite_entropie", sensibilite), _nombre("seuil_derive", seuil_derive)


# ------------------------------------------------------------------------------------------------------- découpage

def mesurer_segments(texte: str) -> list:
    """Segments atomiques du texte avec leur mesure : entropie, densité critique, signaux, dérive d'entrée."""
    _valider(texte, SENSIBILITE_DEFAUT, SEUIL_DERIVE, TAILLE_LARGE)
    return [{**s._asdict(), "texte": texte[s.debut:s.fin]} for s in _segmenter(texte)]


def detecter_derives(texte: str, seuil_derive: float = SEUIL_DERIVE) -> list:
    """Ruptures de sujet ou de contexte : segment qui ouvre la section, position, dérive mesurée et cause."""
    _, _, seuil = _valider(texte, SENSIBILITE_DEFAUT, seuil_derive, TAILLE_LARGE)
    segments = _segmenter(texte)
    return [{"ordre": ordre, "position": segments[ordre].debut, "derive": segments[ordre].derive, "cause": cause}
            for ordre, cause in _ruptures(segments, seuil).items() if ordre]


def decouper(texte: str, sensibilite_entropie: float = SENSIBILITE_DEFAUT, seuil_derive: float = SEUIL_DERIVE,
             taille_large: int = TAILLE_LARGE) -> DecoupageFractal:
    """Arbre fractal scellé du texte : sections, blocs larges, zones denses et blocs fins."""
    chrono = time.perf_counter()
    empreinte, sensibilite, seuil_rupture = _valider(texte, sensibilite_entropie, seuil_derive, taille_large)
    segments = _segmenter(texte)
    if not segments:
        raise ErreurDecoupage("texte vide")
    seuil = round(1.0 - sensibilite, 4)
    denses = [s.genre != TITRE and s.entropie >= seuil for s in segments]
    causes = _ruptures(segments, seuil_rupture)
    cumuls = _Cumuls(segments)
    limites = [*sorted(causes), len(segments)]
    blocs: list = [None]
    sections = []
    for rang, (ouverture, cloture) in enumerate(pairwise(limites), 1):
        identifiant = f"F.{rang}"
        place = len(blocs)
        blocs.append(None)
        enfants, i = [], ouverture
        while i < cloture:
            fils = f"{identifiant}.{len(enfants) + 1}"
            j = i + 1
            if denses[i]:
                while j < cloture and denses[j]:
                    j += 1
                if j - i == 1:
                    blocs.append(_bloc(texte, segments, cumuls, i, j, fils, identifiant, 2, ATOME))
                else:  # zone dense : un nœud, et un bloc fin par segment
                    atomes = [_bloc(texte, segments, cumuls, k, k + 1, f"{fils}.{k - i + 1}", fils, 3, ATOME)
                              for k in range(i, j)]
                    blocs.append(_bloc(texte, segments, cumuls, i, j, fils, identifiant, 2, ZONE_DENSE,
                                       tuple(a.id for a in atomes)))
                    blocs.extend(atomes)
            else:
                while j < cloture and not denses[j] and segments[j].fin - segments[i].debut <= taille_large:
                    j += 1
                seul_titre = j - i == 1 and segments[i].genre == TITRE
                blocs.append(_bloc(texte, segments, cumuls, i, j, fils, identifiant, 2, TITRE if seul_titre else NARRATIF))
            enfants.append(fils)
            i = j
        blocs[place] = _bloc(texte, segments, cumuls, ouverture, cloture, identifiant, "F", 1, SECTION, tuple(enfants),
                             causes[ouverture])
        sections.append(blocs[place])
    blocs[0] = _bloc(texte, segments, cumuls, 0, len(segments), "F", None, 0, DOCUMENT, tuple(s.id for s in sections))
    feuilles = [b for b in blocs if not b.enfants]
    fins = [b for b in feuilles if b.nature == ATOME]
    larges = [b for b in feuilles if b.nature == NARRATIF]
    synthese = {
        "blocs": len(blocs), "feuilles": len(feuilles), "sections": len(sections),
        "zones_denses": sum(1 for b in blocs if b.nature == ZONE_DENSE), "blocs_fins": len(fins),
        "blocs_larges": len(larges), "niveau_max": max(b.niveau_fractal for b in blocs),
        "ruptures": [{"bloc": s.id, "position": s.debut, "derive": s.derive, "cause": s.rupture}
                     for s in sections[1:]],
        "entropie_moyenne": blocs[0].entropie,
        "taille_moyenne_fine": round(sum(b.fin - b.debut for b in fins) / len(fins), 1) if fins else 0.0,
        "taille_moyenne_large": round(sum(b.fin - b.debut for b in larges) / len(larges), 1) if larges else 0.0}
    decoupage = DecoupageFractal(
        document={"hash_sha256": empreinte, "caracteres": len(texte), "segments": len(segments)},
        parametres={"sensibilite_entropie": sensibilite, "seuil_entropie": seuil, "seuil_derive": seuil_rupture,
                    "taille_large": taille_large},
        blocs=tuple(blocs), synthese=synthese, signature="")
    signature = sceller(decoupage.corps())["signature"]["empreinte"]
    return DecoupageFractal(decoupage.document, decoupage.parametres, decoupage.blocs, synthese, signature,
                            round((time.perf_counter() - chrono) * 1000, 4))


def decouper_fractal(texte: str, sensibilite_entropie: float = SENSIBILITE_DEFAUT,
                     seuil_derive: float = SEUIL_DERIVE, taille_large: int = TAILLE_LARGE) -> dict:
    """Découpage fractal complet en JSON structuré (forme servie par l'outil MCP du même nom)."""
    chrono = time.perf_counter()
    sortie = decouper(texte, sensibilite_entropie, seuil_derive, taille_large).vers_dict()
    sortie["latence_ms"] = round((time.perf_counter() - chrono) * 1000, 4)
    return sortie


def controler_integrite(texte: str, decoupage: dict) -> list:
    """Anomalies d'un découpage face à son document ; liste vide quand tout tient : signature, empreintes,
    filiation, et feuilles qui couvrent le texte sans trou ni recouvrement."""
    anomalies = []
    try:
        if not verifier_signature(decoupage):
            anomalies.append("signature invalide")
        if decoupage["document"]["hash_sha256"] != _sha(texte):
            anomalies.append("le document n'est pas celui du découpage")
        blocs = {b["id"]: b for b in decoupage["blocs"]}
        curseur = 0
        for bloc in decoupage["blocs"]:
            morceau = texte[bloc["debut"]:bloc["fin"]]
            if bloc["hash_sha256"] != _sha(morceau):
                anomalies.append(f"{bloc['id']} : empreinte différente du texte")
            parent = blocs.get(bloc["parent_id"])
            if bloc["parent_id"] is not None and (
                    parent is None or bloc["id"] not in parent["enfants"]
                    or bloc["niveau_fractal"] != parent["niveau_fractal"] + 1
                    or not parent["debut"] <= bloc["debut"] < bloc["fin"] <= parent["fin"]):
                anomalies.append(f"{bloc['id']} : filiation rompue")
            if bloc["enfants"]:
                continue
            if bloc["texte"] != morceau:
                anomalies.append(f"{bloc['id']} : texte différent du document")
            if bloc["debut"] < curseur or texte[curseur:bloc["debut"]].strip():
                anomalies.append(f"{bloc['id']} : trou ou recouvrement avant le bloc")
            curseur = bloc["fin"]
        if texte[curseur:].strip():
            anomalies.append("fin du document non couverte")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        anomalies.append(f"découpage illisible : {type(exc).__name__}")
    return anomalies


# ----------------------------------------------------------------------------------------- passerelle étape 52

def _ancrage(besoin: str, statut: str, source: str | None, extrait: str | None, texte: str, sections: dict,
             feuilles: dict) -> dict:
    """Bloc fin qui porte la phrase rendue par l'étape 52, retrouvée dans sa section."""
    ancre = {"besoin": besoin, "statut": statut, "section": source, "bloc": None}
    section = sections.get(source)
    if section is None or not extrait:
        return ancre
    noyau = extrait[:-1] if len(extrait) == lacunes.MAX_EXTRAIT and extrait.endswith("…") else extrait
    place = texte.find(noyau, section.debut, section.fin)
    if place < 0:
        return ancre
    debuts, blocs = feuilles[source]
    bloc = blocs[max(0, bisect_right(debuts, place) - 1)]
    ancre.update({"bloc": bloc.id, "parent_id": bloc.parent_id, "niveau_fractal": bloc.niveau_fractal,
                  "nature": bloc.nature, "genre": bloc.genre, "entropie": bloc.entropie, "derive": bloc.derive,
                  "debut": bloc.debut, "fin": bloc.fin, "hash_sha256": bloc.hash_sha256})
    return ancre


def evaluer_couverture_fractale(requete: str, texte: str, sensibilite_entropie: float = SENSIBILITE_DEFAUT,
                                seuil_derive: float = SEUIL_DERIVE, taille_large: int = TAILLE_LARGE) -> dict:
    """Audit prospectif (étape 52) d'un document brut découpé fractalement. Les sections servent de passages :
    l'héritage d'année et d'entité ne traverse pas une rupture de sujet. `bilan` est le bilan scellé de l'étape
    52 ; `ancrages` rattache chaque preuve, ou le contexte proche d'une lacune, au bloc fin qui la porte."""
    chrono = time.perf_counter()
    decoupage = decouper(texte, sensibilite_entropie, seuil_derive, taille_large)
    sections = {b.id: b for b in decoupage.blocs if b.nature == SECTION}
    try:
        bilan = lacunes.analyser(requete, [b.vers_passage() for b in sections.values()]).vers_dict()
    except lacunes.ErreurLacunes as exc:
        raise ErreurDecoupage(str(exc)) from exc
    del bilan["latence_ms"]  # mesure du poste : hors du scellé, ici comme à l'étape 52
    feuilles: dict = {identifiant: ([], []) for identifiant in sections}
    for bloc in decoupage.blocs:
        if not bloc.enfants:
            debuts, blocs = feuilles[bloc.id.rsplit(".", bloc.niveau_fractal - 1)[0]]
            debuts.append(bloc.debut)
            blocs.append(bloc)
    ancrages = [_ancrage(p["besoin"], lacunes.COUVERTE, p["source"], p["extrait"], texte, sections, feuilles)
                for p in bilan["preuves_validees"]]
    ancrages += [_ancrage(x["besoin"], x["statut"], x["source_proche"], x["extrait_proche"], texte, sections,
                          feuilles) for x in bilan["lacunes"]]
    ordre = {b["identifiant"]: rang for rang, b in enumerate(bilan["besoins"])}
    ancrages.sort(key=lambda a: ordre.get(a["besoin"], len(ordre)))
    sortie = sceller({
        "schema": SCHEMA_COUVERTURE, "version": VERSION, "requete": bilan["requete"],
        "recommandation": bilan["recommandation"], "taux_couverture": bilan["taux_couverture"],
        "ancrages": ancrages, "bilan": bilan,
        "decoupage": {"document": dict(decoupage.document), "parametres": dict(decoupage.parametres),
                      "synthese": _copie(decoupage.synthese), "empreinte": decoupage.signature},
        "tokens_cloud": 0})
    sortie["latence_ms"] = round((time.perf_counter() - chrono) * 1000, 4)
    return sortie


# -------------------------------------------------------------------------------------------------------------- CLI

def main(argv=None) -> int:
    lecteur = argparse.ArgumentParser(prog="python -m src.decoupage_fractal_entropie",
                                      description="Découpage fractal auto-adaptatif d'un document (v1.42).")
    lecteur.add_argument("--fichier", help="document à découper (UTF-8)")
    lecteur.add_argument("--texte", help="texte à découper, à défaut de fichier")
    lecteur.add_argument("--sensibilite", type=float, default=SENSIBILITE_DEFAUT,
                         help="0 : aucun bloc fin ; 1 : un bloc par segment (défaut : 0.55)")
    lecteur.add_argument("--requete", help="audite le document face à cette requête (passerelle étape 52)")
    lecteur.add_argument("--resume", action="store_true", help="synthèse et signature, sans les blocs")
    options = lecteur.parse_args(argv)
    try:
        if (options.fichier is None) == (options.texte is None):
            raise ErreurDecoupage("--fichier ou --texte : l'un des deux, et un seul")
        texte = options.texte if options.fichier is None else Path(options.fichier).read_text(encoding="utf-8")
        if options.requete is not None:
            sortie = evaluer_couverture_fractale(options.requete, texte, options.sensibilite)
        else:
            sortie = decouper_fractal(texte, options.sensibilite)
            if options.resume:
                del sortie["blocs"]
    except (OSError, ValueError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    try:  # une console qui ne sait pas écrire « € » ou « … » rend le caractère échappé plutôt qu'une erreur
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    print(json.dumps(sortie, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
