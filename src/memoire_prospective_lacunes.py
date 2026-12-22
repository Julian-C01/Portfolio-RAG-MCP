"""Mémoire prospective et détection de lacunes (v1.41, étape 52) : ce que le corpus prouve, ce qu'il ne prouve pas.

Lancer : python -m src.memoire_prospective_lacunes --requete "..." --passage "..." [--passage "..."] [--fichier p.json]
         python -m src.memoire_prospective_lacunes --requete "..." --document rapport.md   (découpage fractal, étape 53)

Avant toute réponse, le moteur confronte la requête aux passages récupérés et rend un bilan scellé. Tout est
déterministe, local et sans modèle : bibliothèque standard seule, 0 token cloud. Mesuré sur le poste de
développement : 0,6 à 0,8 ms pour une requête face à dix passages courts jamais vus, 0,2 à 0,3 ms quand ils sont en
cache ; dix passages denses (430 phrases, 16 000 caractères) demandent 7 ms à la première lecture, 1,7 ms ensuite.

1. Décomposition : la requête est découpée en besoins de preuve atomiques (`BesoinPreuve`). Chaque besoin porte un
   sujet, ses termes, ses entités nommées, sa contrainte temporelle (années), sa contrainte numérique (valeurs
   citées, chiffre ou date exigés) et sa criticité. Les propositions elliptiques héritent l'entité, l'année et
   l'exigence de chiffre de la question qu'elles prolongent (« le CA, le bénéfice et l'effectif d'Acme en 2025 »).
2. Couverture : chaque passage est découpé en phrases. Une phrase prouve un besoin si elle aligne ses termes
   (racine commune, concept commun tel que « ventes » et « chiffre d'affaires », préfixe commun), si l'entité y
   est nommée ou héritée du passage sans autre nom propre intercalé, et si les années et les valeurs demandées y
   figurent. Une phrase sans année hérite de la dernière année citée avant elle dans le même passage.
3. Lacunes (`LacuneDetectee`) : COUVERTE (preuve explicite, avec source et SHA-256 du passage), PARTIELLE
   (contexte proche mais contrainte clé absente : mauvaise année, chiffre manquant, entité non rattachée, sujet
   incomplet) ou ABSENTE (aucune preuve : le verrou anti-hallucination s'arme sur ce besoin).
4. Bilan (`BilanProspectif`) : taux de couverture pondéré par la criticité, preuves validées, lacunes,
   recommandation REPONDRE, REPONDRE_AVEC_RESERVE ou ABSTENTION_LACUNE_CRITIQUE, signature SHA-256 au format du
   Jumeau Adversaire. La latence mesurée accompagne le bilan sans entrer dans le scellé.

Le moteur penche du côté de la réserve. Limites connues :
- l'alignement est lexical : une paraphrase sans racine ni concept commun n'est pas reconnue ;
- les noms propres sont repérés à la majuscule ; un mot inconnu en tête de requête est tenu pour une entité, et un
  autre nom propre entre l'entité et la preuve coupe l'héritage du contexte, sauf complément manifeste (« est à
  Lyon », « en France ») ;
- un nombre sans unité cité dans la requête doit se retrouver tel quel dans la preuve ;
- trois raccourcis peuvent rendre COUVERTE à tort : « chiffre exigé » vérifie qu'un chiffre figure dans la phrase
  alignée, pas qu'il se rapporte au sujet ; l'année et l'entité héritées du passage peuvent ne pas concerner la
  phrase. La preuve dit quand un héritage a joué (`contexte_temporel`, `portee_entite`).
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
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from pathlib import Path

VERSION = "1.41"
SCHEMA = "usine-gnj/lacunes/1"
COUVERTE, PARTIELLE, ABSENTE = "COUVERTE", "PARTIELLE", "ABSENTE"
REPONDRE, REPONDRE_AVEC_RESERVE, ABSTENTION = "REPONDRE", "REPONDRE_AVEC_RESERVE", "ABSTENTION_LACUNE_CRITIQUE"
CRITIQUE, MAJEURE, MINEURE = "CRITIQUE", "MAJEURE", "MINEURE"
TEMPORELLE, NUMERIQUE, ENTITE, SUJET = "TEMPORELLE", "NUMERIQUE", "ENTITE", "SUJET"
POIDS_CRITICITE = {CRITIQUE: 3, MAJEURE: 2, MINEURE: 1}
POIDS_STATUT = {COUVERTE: 1.0, PARTIELLE: 0.5, ABSENTE: 0.0}
SEUIL_COUVERTURE = 0.6          # part pondérée des termes à aligner pour qu'une phrase porte le sujet
SEUIL_PROXIMITE = 0.34          # en dessous, la phrase n'est même pas un contexte proche
ANNEE_MIN, ANNEE_MAX = 1900, 2100
MAX_REQUETE = 4000              # caractères
MAX_BESOINS = 24
MAX_PASSAGES = 256
MAX_CARACTERES = 400_000        # total des passages
MAX_EXTRAIT = 240
TAILLE_CACHE = 8192             # un passage plus long n'est pas gardé en cache
HORS_SCELLE = ("signature", "latence_ms")
CLES_TEXTE = ("texte", "text", "contenu", "content", "page_content", "passage")
CLES_SOURCE = ("source", "id", "identifiant", "origine")


class ErreurLacunes(ValueError):
    """Requête ou passages inexploitables : rien n'est évalué."""


def _mots(liste: str) -> frozenset:
    return frozenset(liste.split())


MOTS_VIDES = _mots(
    "a ai aie aient ait as au aux avec avaient avais avait avez avoir avons ayant c ca car ce ceci cela celle celles "
    "celui ces cet cette ceux chacun chaque chez ci comme comment d dans de des depuis donc dont du elle elles en "
    "encore entre es est et etaient etait etant ete etes etre eu eux fait faire fais faisait font fut il ils j je l "
    "la le les leur leurs lors lorsque lui ma mais me meme memes mes moi mon n ne ni nos notre nous on ont ou par "
    "parmi pas pendant peu peut peuvent plus pour pourquoi qu quand que quel quelle quelles quels qui quoi s sa sans "
    "se sera seront ses si soit sommes son sont sous suis sur t ta te tes toi ton tous tout toute toutes tres tu un "
    "une vers via vos votre vous y lequel laquelle "
    "afin ainsi alors apres aussi avant bien cependant deja desormais durant enfin ensuite environ ici jamais jusqu "
    "jusque moins neanmoins non oui outre plutot pourtant pres puis quelque quelques selon seulement surtout tandis "
    "toujours toutefois "
    "atteint atteinte atteindre atteignent atteignait realise realisee realises realisees realiser represente "
    "representent representait eleve elevent elevait enregistre enregistree enregistrer obtenu obtenue "
    "million millions milliard milliards millier milliers mille euro euros eur dollar dollars usd gbp cent pct "
    "percent md mds mio billion billions "
    "about after all also an and any are at be been before being between both but by can could did do does during "
    "each for from had has have he her here his how i if in into is it its may might more most must my no not of "
    "on or our over per she should since so some such than that the their them then there these they this those "
    "through to under until up very was we were what when where which while who whom whose why will with would "
    "you your")
INTERROGATIFS = _mots("quel quelle quels quelles qui quoi combien comment pourquoi quand lequel laquelle what which "
                      "who whom whose when where why how")
QUANTITATIFS = _mots("quel quelle quels quelles combien what which how")
MOTS_QUAND = _mots("quand when")
MOTS_DATE = _mots("annee date year")
MESURE_VIDE = _mots("combien montant montants nombre pourcentage quantite chiffre chiffres valeur many much amount "
                    "number percentage")
MESURABLES = _mots("prix taux cout part salaire budget marge dette ca benefice effectif")
AMORCES = _mots(
    "donne donnez donner indique indiquez indiquer explique expliquez expliquer resume resumez resumer liste listez "
    "lister cite citez citer compare comparez comparer decris decrivez decrire montre montrez montrer precise "
    "precisez preciser rappelle rappelez rappeler dis dites peux pouvez analyse analysez analyser calcule calculez "
    "calculer trouve trouvez trouver cherche cherchez chercher verifie verifiez verifier confirme confirmez "
    "confirmer detaille detaillez detailler presente presentez presenter estime estimez estimer evalue evaluez "
    "evaluer identifie identifiez identifier determine determinez determiner retrouve retrouvez synthetise "
    "synthetisez bonjour bonsoir salut merci svp existe existent please give tell show list explain describe "
    "compare summarize summarise find check confirm provide detail identify estimate hello hi thanks")
NON_PROPRES = _mots(
    "janvier fevrier mars avril mai juin juillet aout septembre octobre novembre decembre january february march "
    "april may june july august september october november december monday tuesday wednesday thursday friday "
    "saturday sunday md mds eur usd gbp kg km ht ttc")
INDICES_QUANTITE = _mots("environ pres plus moins compte comptait emploie employait totalise soit dont ses ces nos "
                         "quelque about nearly over has had employs")
DETERMINANTS_CARDINAUX = _mots("les des ces top the nos vos ses mes aux")
# Un nom propre introduit ainsi complète la phrase (lieu, attribut) : il ne change pas l'entité dont elle parle.
INTRODUCTEURS_BENINS = _mots("a en au aux in at est sont etait sera is are was were nomme nommee appele appelee "
                             "named called")

# Concepts : mots tenus pour équivalents (« sémantique légère »). Hausse et baisse restent deux concepts distincts.
_CONCEPTS = {
    "ca": "chiffreaffaires revenus revenu recettes ventes revenue revenues sales turnover",
    "benefice": "benefice benefices profit profits resultatnet earnings",
    "effectif": "effectif effectifs salaries salarie employes employe collaborateurs collaborateur employees "
                "employee headcount staff personnel",
    "prix": "prix tarif tarifs cout couts price prices cost costs",
    "hausse": "hausse augmentation croissance progression augmente progresse growth increase rise",
    "baisse": "baisse recul diminution chute decline decrease drop",
    "dirigeant": "dirigeant dirigeante directeur directrice pdg president presidente ceo patron",
    "siege": "siege siegesocial headquarters",
    "marge": "marge marges margin margins",
    "dette": "dette dettes endettement debt",
}
_CONCEPT_DE = {mot: concept for concept, mots in _CONCEPTS.items() for mot in mots.split()}
_SIGLES = {"CA": "chiffreaffaires", "PDG": "pdg", "CEO": "ceo", "DG": "directeur", "HQ": "headquarters"}
# Les locutions ne franchissent jamais un saut de ligne : un passage est lu d'un bloc, une phrase par ligne.
# Chaque motif commence par un préfixe littéral, que le moteur d'expressions cherche d'un trait.
_LOCUTIONS = (("chiffre", r"s?[ \t]+d[' \t][ \t]*affaires", "chiffreaffaires"),
              ("resultat", r"s?[ \t]+nets?", "resultatnet"), ("net", r"[ \t]+income", "resultatnet"),
              ("siege", r"s?[ \t]+socia(?:l|ux)", "siegesocial"), ("head", r"[ \t]+count", "headcount"))
_RE_LOCUTIONS = tuple((re.compile(rf"{tete}(?<![^\W_]{tete}){suite}(?![^\W_])"), mot) for tete, suite, mot in _LOCUTIONS)
_RE_DIACRITIQUES = re.compile(r"[\u0300-\u036f]")
_LIGATURES = (("’", "'"), ("‘", "'"), ("œ", "oe"), ("Œ", "Oe"), ("æ", "ae"), ("Æ", "Ae"), ("ß", "ss"))
_RE_MOT = re.compile(r"[^\W_]+")
_RE_PHRASE = re.compile(r"\s(?:(?<=[.!?;]\s)\s*|(?<=\n)\n*)")  # blanc après ponctuation forte, ou saut de ligne
_RE_CHIFFRE = re.compile(r"\d")
_RE_PHRASE_REQUETE = re.compile(r"[?!\n]+|\.(?=\s|$)")
_RE_COORDINATION = re.compile(r"\s*;\s*|,\s+|\s+(?:et|ou|and|or|puis|ainsi\s+que|as\s+well\s+as)\s+", re.IGNORECASE)
_RE_NOMBRE = re.compile(  # le chiffre d'abord : le moteur saute d'un nombre au suivant
    r"(\d(?<![\w.,]\d)(?:\d{0,2}(?: \d{3})+|\d{0,2}(?:[.,]\d{3}){2,}|\d*))([.,]\d+)?(?![\d/])")
_RE_UNITE = re.compile(
    r"\s?(?:(%|pour cent|percent\b|pct\b)"
    r"|(milliards?|billions?|millions?|milliers?|mille|mds?|mio|m|k)?\s?(?:d'|de )?(€|eur(?:os?)?\b|usd\b|dollars?\b"
    r"|\$|£|gbp\b)"
    r"|(milliards?|billions?|millions?|milliers?|mille)\b)")
_RE_MOT_AVANT = re.compile(r"(?:([^\W\d_]+)\s+)?([^\W\d_]+)['\s]*$")
_RE_MOT_APRES = re.compile(r"\s+([^\W\d_]+)")
_MONNAIES = {"€": "EUR", "e": "EUR", "u": "USD", "d": "USD", "$": "USD", "£": "GBP", "g": "GBP"}


# ------------------------------------------------------------------------------------------------- lecture du texte

def _normaliser(texte: str) -> str:
    """Forme de comparaison : sans diacritiques ni ligatures, espaces insécables ramenés à l'espace, casse gardée."""
    if texte.isascii():
        return texte
    texte = _RE_DIACRITIQUES.sub("", unicodedata.normalize("NFKD", texte))
    for caractere, remplacement in _LIGATURES:
        if caractere in texte:
            texte = texte.replace(caractere, remplacement)
    return texte


@lru_cache(maxsize=16384)
def _racine(mot: str) -> str:
    """Racine légère d'un mot normalisé en minuscules : pluriel, puis une terminaison, sans descendre sous 4 lettres."""
    if len(mot) > 4 and mot.endswith("aux"):
        mot = mot[:-3] + "al"
    elif len(mot) > 4 and mot[-1] in "sx" and not mot.endswith("ss"):
        mot = mot[:-1]
    for suffixe in ("issement", "ement", "ation", "ition", "ant", "ent", "ing", "ee", "er", "ez", "ed", "e"):
        if mot.endswith(suffixe) and len(mot) - len(suffixe) >= 4:
            return mot[:-len(suffixe)]
    return mot


def _locutions_lentes(texte: str) -> str:
    for motif, mot in _RE_LOCUTIONS:
        texte = re.sub(motif.pattern, mot, texte, flags=re.IGNORECASE)
    return texte


def _fondre_locutions(texte: str) -> str:
    """Remplace chaque locution de concept (« chiffre d'affaires ») par son mot unique ; la casse du reste est
    gardée. La recherche se fait sur la copie en minuscules, les positions sont reportées sur le texte."""
    bas = texte.lower()
    if len(bas) != len(texte):  # minuscule de longueur différente : positions non transposables
        return _locutions_lentes(texte)
    trouves = sorted((t.start(), t.end(), mot) for motif, mot in _RE_LOCUTIONS for t in motif.finditer(bas))
    if not trouves:
        return texte
    morceaux, curseur = [], 0
    for debut, fin, mot in trouves:
        if debut >= curseur:  # deux locutions qui se chevauchent : la première l'emporte
            morceaux += [texte[curseur:debut], mot]
            curseur = fin
    return "".join(morceaux) + texte[curseur:]


def _jetons(texte: str) -> list:
    """Jetons d'un texte normalisé, casse gardée ; les locutions de concept deviennent un seul mot."""
    return _RE_MOT.findall(_fondre_locutions(texte))


def _avant(texte: str, debut: int) -> tuple:
    """(mot qui précède le nombre, indice de quantité) ; « plus de 2000 » : l'indice précède la préposition."""
    precedent = _RE_MOT_AVANT.search(texte, max(0, debut - 32), debut)
    if not precedent:
        return None, None
    mot = precedent.group(2)
    return mot, precedent.group(1) if mot in ("de", "d") else mot


def _echelle(mot: str | None) -> float:
    if not mot:
        return 1.0
    for prefixe in ("milliard", "billion", "md"):
        if mot.startswith(prefixe):
            return 1e9
    if mot.startswith("million") or mot in ("mio", "m"):
        return 1e6
    return 1e3  # millier(s), mille, k


def _nombres(texte: str, cardinaux: bool = False) -> tuple:
    """(années, nombres) d'un texte normalisé en minuscules. Un nombre vaut (valeur, genre, écriture) ; le genre est
    « % », une monnaie ou vide. Quatre chiffres entre 1900 et 2100, sans unité ni décimale, sont une année, sauf
    quantité manifeste (« emploie 2000 salariés »). `cardinaux` écarte « les 3 principaux » d'une requête."""
    annees, nombres = [], []
    for trouve in _RE_NOMBRE.finditer(texte):
        entier, decimales = trouve.group(1), trouve.group(2)
        debut, fin = trouve.start(), trouve.end()
        unite = _RE_UNITE.match(texte, fin)
        nu = decimales is None and unite is None
        if nu and len(entier) == 4 and ANNEE_MIN <= int(entier) <= ANNEE_MAX:
            suivant = _RE_MOT_APRES.match(texte, fin)
            if not (suivant and suivant.group(1) not in MOTS_VIDES
                    and _avant(texte, debut)[1] in INDICES_QUANTITE):
                annees.append(int(entier))
                continue
        if nu and cardinaux and _avant(texte, debut)[0] in DETERMINANTS_CARDINAUX:
            continue
        if not entier.isdigit():
            entier = entier.replace(" ", "").replace(".", "").replace(",", "")
        valeur = float(entier + "." + decimales[1:]) if decimales else float(entier)
        genre = ""
        if unite:
            fin = unite.end()
            if unite.group(1):
                genre = "%"
            else:
                valeur *= _echelle(unite.group(2) or unite.group(4))
                if unite.group(3):
                    genre = _MONNAIES[unite.group(3)[0]]
        nombres.append((valeur, genre, texte[debut:fin].strip()))
    return annees, nombres


def _equivalents(valeur: float, genre: str, autre_valeur: float, autre_genre: str) -> bool:
    return math.isclose(valeur, autre_valeur, rel_tol=1e-9) and (not genre or not autre_genre or genre == autre_genre)


class _Segment:
    """Une phrase d'un passage, prête à être comparée."""
    __slots__ = (
        "annees",
        "concepts",
        "effectives",
        "initial",
        "minuscules",
        "mots",
        "nombres",
        "ordre",
        "prefixes",
        "propres",
        "racines",
        "texte",
    )


def _lire_segment(ordre: int, texte: str, normalise: str) -> _Segment:
    """`normalise` : la phrase sans diacritiques, locutions de concept déjà fondues."""
    segment = _Segment()
    annees, nombres = _nombres(normalise.lower()) if _RE_CHIFFRE.search(normalise) else ((), ())
    mots, racines, concepts, propres, minuscules = set(), set(), set(), set(), set()
    initial, apres_nombre, precedent, benin = None, False, "", False
    jetons = _RE_MOT.findall(normalise)
    for rang, jeton in enumerate(jetons):
        if jeton.isdigit():
            apres_nombre, precedent, benin = True, jeton, False
            continue
        sigle = _SIGLES.get(jeton)
        mot = sigle or jeton.lower()
        unite, apres_nombre = apres_nombre and len(mot) <= 3, False
        # « est à Lyon », « est Jean Dupont » : complément, y compris la suite d'un nom composé
        benin = jeton[0].isupper() and (precedent in INTRODUCTEURS_BENINS or benin)
        precedent = mot
        if len(mot) < 2 or mot in MOTS_VIDES:
            continue
        racine = _racine(mot)
        mots.add(mot)
        racines.add(racine)
        concept = _CONCEPT_DE.get(mot)
        if concept:
            concepts.add(concept)
        if not jeton[0].isupper():
            minuscules.add(racine)
        elif (sigle is None and concept is None and not unite and not benin and jeton.isalpha()
              and mot not in NON_PROPRES):
            if rang or jeton.isupper() or (len(jetons) > 1 and jetons[1][0].isupper()
                           and jetons[1].lower() not in MOTS_VIDES):
                propres.add(mot)
            elif mot not in AMORCES:
                initial = racine  # tranché à l'évaluation : nom commun s'il est écrit en minuscules ailleurs
    segment.ordre, segment.texte = ordre, texte
    segment.mots, segment.racines, segment.concepts = mots, racines, concepts
    segment.prefixes = None  # calculés à la première comparaison par préfixe
    segment.annees = segment.effectives = frozenset(annees)
    segment.nombres = tuple(nombres)
    segment.propres, segment.initial, segment.minuscules = propres, initial, minuscules
    return segment


def _fondre(texte: str) -> str:
    return _fondre_locutions(_normaliser(texte))


def _decouper(texte: str) -> tuple:
    phrases = [p for p in (brut.strip() for brut in _RE_PHRASE.split(texte)) if p]
    normalisees = _fondre("\n".join(phrases)).split("\n")  # une seule normalisation pour tout le passage
    if len(normalisees) != len(phrases):  # garde-fou : la normalisation a déplacé un saut de ligne
        normalisees = [_fondre(p) for p in phrases]
    segments, courantes = [], frozenset()
    for phrase, normalisee in zip(phrases, normalisees):
        segment = _lire_segment(len(segments), phrase, normalisee)
        if segment.annees:
            courantes = segment.annees
        else:
            segment.effectives = courantes  # la phrase hérite de la dernière année citée dans le passage
        segments.append(segment)
    return tuple(segments)


_decouper_en_cache = lru_cache(maxsize=512)(_decouper)


def _segmenter(texte: str) -> tuple:
    """Phrases d'un passage ; le découpage d'un passage court est gardé en cache (il ne dépend que de son texte)."""
    return _decouper_en_cache(texte) if len(texte) <= TAILLE_CACHE else _decouper(texte)


# ------------------------------------------------------------------------------------------------------ structures

@dataclass(frozen=True)
class BesoinPreuve:
    """Besoin de preuve atomique tiré de la requête."""
    identifiant: str
    sujet: str
    termes: tuple = ()
    entites: tuple = ()
    contrainte_temporelle: tuple = ()      # années exigées
    contrainte_numerique: tuple = ()       # valeurs citées par la requête, à retrouver dans la preuve
    exige_chiffre: bool = False
    exige_date: bool = False
    criticite: str = MAJEURE


@dataclass(frozen=True)
class PreuveValidee:
    """Preuve explicite d'un besoin : passage source, son SHA-256 et la phrase qui porte la preuve."""
    besoin: str
    sujet: str
    criticite: str
    source: str
    hash: str
    extrait: str
    score: float
    portee_entite: str | None = None       # explicite, heritee ou None (besoin sans entité)
    contexte_temporel: str | None = None   # explicite, herite ou None (besoin sans année)


@dataclass(frozen=True)
class LacuneDetectee:
    """Angle mort : besoin que le corpus ne prouve pas (ABSENTE) ou pas entièrement (PARTIELLE)."""
    besoin: str
    sujet: str
    statut: str
    nature: str
    criticite: str
    motif: str
    consigne: str
    contrainte_manquante: str | None = None
    termes_manquants: tuple = ()
    annees_disponibles: tuple = ()
    horizon_corpus: int | None = None
    source_proche: str | None = None
    hash_proche: str | None = None
    extrait_proche: str | None = None
    score: float = 0.0


@dataclass(frozen=True)
class BilanProspectif:
    """Bilan scellé : ce qui est prouvé, ce qui manque, et la conduite à tenir."""
    requete: str
    besoins: tuple
    taux_couverture: float
    decompte: dict
    preuves_validees: tuple
    lacunes: tuple
    recommandation: str
    verrou_anti_hallucination: dict
    corpus: dict
    signature: str
    latence_ms: float = 0.0

    def corps(self) -> dict:
        """Contenu scellé, en types JSON."""
        return {"schema": SCHEMA, "version": VERSION, "requete": self.requete,
                "besoins": [_natif(b) for b in self.besoins], "taux_couverture": self.taux_couverture,
                "decompte": dict(self.decompte), "preuves_validees": [_natif(p) for p in self.preuves_validees],
                "lacunes": [_natif(x) for x in self.lacunes], "recommandation": self.recommandation,
                "verrou_anti_hallucination": self.verrou_anti_hallucination, "corpus": dict(self.corpus),
                "tokens_cloud": 0}

    def vers_dict(self) -> dict:
        return {**self.corps(), "signature": {"algorithme": "SHA-256", "empreinte": self.signature},
                "latence_ms": self.latence_ms}


def _natif(objet) -> dict:
    return {cle: list(valeur) if isinstance(valeur, tuple) else valeur for cle, valeur in asdict(objet).items()}


def _canonique(objet) -> bytes:
    """Même forme canonique que le Jumeau Adversaire (v1.36) : un bilan se vérifie avec les mêmes outils."""
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sceller(corps: dict) -> dict:
    corps = {cle: valeur for cle, valeur in corps.items() if cle not in HORS_SCELLE}
    empreinte = hashlib.sha256(_canonique(corps)).hexdigest()
    return {**corps, "signature": {"algorithme": "SHA-256", "empreinte": empreinte}}


def verifier_signature(bilan: dict) -> bool:
    """Vrai si le bilan n'a pas changé depuis son scellement ; la latence, mesure du poste, n'est pas scellée."""
    try:
        return sceller(bilan)["signature"] == bilan["signature"]
    except (KeyError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------------------------------- décomposition

class _Clause:
    __slots__ = ("annees", "entites", "exige_chiffre", "exige_date", "interrogative", "nombres", "termes", "texte")


def _lire_clause(texte: str, tete_de_phrase: bool) -> _Clause:
    clause = _Clause()
    normalise = _normaliser(texte)
    annees, nombres = _nombres(normalise.lower(), cardinaux=True)
    termes, entites, courante = [], [], []
    mesure = quantitatif = interrogative = exige_date = False
    dernier_propre = -2
    jetons = _jetons(normalise)
    for rang, jeton in enumerate(jetons):
        if jeton.isdigit():
            continue
        sigle = _SIGLES.get(jeton)
        mot = sigle or jeton.lower()
        if len(mot) < 2:
            continue
        interrogative = interrogative or mot in INTERROGATIFS
        quantitatif = quantitatif or mot in QUANTITATIFS
        exige_date = exige_date or mot in MOTS_QUAND
        if mot in MESURE_VIDE:
            mesure = True
            continue
        if mot in MOTS_VIDES:
            continue
        propre = (sigle is None and jeton[0].isupper() and jeton.isalpha() and mot not in _CONCEPT_DE
                  and mot not in NON_PROPRES)
        if propre and rang == 0 and tete_de_phrase:
            propre = (jeton.isupper() or mot not in AMORCES
                      or (len(jetons) > 1 and jetons[1][0].isupper() and jetons[1].lower() not in MOTS_VIDES))
        if not propre:
            if mot not in termes:
                termes.append(mot)
            continue
        if rang == dernier_propre + 1 and courante:
            courante.append(mot)
        else:
            courante = [mot]
            entites.append(courante)
        dernier_propre = rang
    if quantitatif and any(t in MOTS_DATE for t in termes):
        exige_date, termes = True, [t for t in termes if t not in MOTS_DATE]
    clause.texte = " ".join(texte.split()).strip(" ,;:")
    clause.termes = termes
    clause.entites = list(dict.fromkeys(" ".join(e) for e in entites))
    clause.annees, clause.nombres = list(dict.fromkeys(annees)), list(nombres)
    clause.exige_chiffre = mesure or (quantitatif and any(t in MESURABLES or _CONCEPT_DE.get(t) in MESURABLES
                                                          for t in termes))
    clause.exige_date, clause.interrogative = exige_date, interrogative
    return clause


def _groupes(clauses: list) -> list:
    """Regroupe les propositions d'une phrase : une proposition sans mot interrogatif prolonge la précédente. Une
    proposition sans terme ni entité (« en 2025 », « 2026 ») ne porte que des contraintes, versées à sa voisine."""
    groupes, orphelines = [], []
    for clause in clauses:
        if not (clause.termes or clause.entites):
            cible = groupes[-1][-1] if groupes else None
            if cible is None:
                orphelines.append(clause)
                continue
            cible.annees += [a for a in clause.annees if a not in cible.annees]
            cible.nombres += clause.nombres
            cible.exige_chiffre, cible.exige_date = (cible.exige_chiffre or clause.exige_chiffre,
                                                     cible.exige_date or clause.exige_date)
            continue
        for orpheline in orphelines:
            clause.annees += [a for a in orpheline.annees if a not in clause.annees]
            clause.nombres += orpheline.nombres
            clause.exige_chiffre, clause.exige_date = (clause.exige_chiffre or orpheline.exige_chiffre,
                                                       clause.exige_date or orpheline.exige_date)
        orphelines = []
        if groupes and not clause.interrogative:
            groupes[-1].append(clause)
        else:
            groupes.append([clause])
    return groupes


def decomposer(requete: str) -> tuple:
    """Besoins de preuve atomiques de la requête, dans l'ordre où elle les pose."""
    if not isinstance(requete, str) or not requete.strip():
        raise ErreurLacunes("requête vide : une question en texte est attendue")
    if len(requete) > MAX_REQUETE:
        raise ErreurLacunes(f"requête trop longue : {len(requete)} caractères, {MAX_REQUETE} au plus")
    besoins, vus, contexte_entites = [], set(), []
    for phrase in _RE_PHRASE_REQUETE.split(requete):
        if not phrase.strip():
            continue
        morceaux = [m for m in _RE_COORDINATION.split(phrase) if m and m.strip()]
        clauses = [_lire_clause(m, rang == 0) for rang, m in enumerate(morceaux)]
        for groupe in _groupes(clauses):
            annees = list(dict.fromkeys(a for c in groupe for a in c.annees))
            entites = list(dict.fromkeys(e for c in groupe for e in c.entites))
            chiffre, date = any(c.exige_chiffre for c in groupe), any(c.exige_date for c in groupe)
            if entites:
                contexte_entites = entites
            for rang, clause in enumerate(groupe):
                termes = clause.termes
                if not termes:  # « et de Globex » : même question, autre entité
                    voisines = groupe[:rang][::-1] + groupe[rang + 1:]
                    termes = next((c.termes for c in voisines if c.termes), [])
                cle = (tuple(termes), tuple(clause.entites or entites or contexte_entites),
                       tuple(clause.annees or annees), tuple((v, g) for v, g, _ in clause.nombres), chiffre, date)
                if cle in vus:
                    continue
                vus.add(cle)
                contraint = bool(cle[1] or cle[2] or cle[3] or chiffre or date)
                besoins.append(BesoinPreuve(
                    identifiant=f"B{len(besoins) + 1}", sujet=clause.texte, termes=cle[0], entites=cle[1],
                    contrainte_temporelle=cle[2], contrainte_numerique=tuple(n[2] for n in clause.nombres),
                    exige_chiffre=chiffre, exige_date=date,
                    criticite=CRITIQUE if contraint else MINEURE if besoins else MAJEURE))
    if not besoins:
        raise ErreurLacunes("aucun besoin de preuve identifiable dans la requête")
    if len(besoins) > MAX_BESOINS:
        raise ErreurLacunes(f"requête trop composite : {len(besoins)} besoins de preuve, {MAX_BESOINS} au plus")
    return tuple(besoins)


# ------------------------------------------------------------------------------------------------------- couverture

def _lire_passage(passage, rang: int) -> tuple:
    if isinstance(passage, str):
        return f"passage[{rang}]", passage
    if isinstance(passage, dict):
        texte = next((passage[c] for c in CLES_TEXTE if isinstance(passage.get(c), str)), None)
        meta = passage.get("metadata") if isinstance(passage.get("metadata"), dict) else {}
        source = next((s[c] for s in (passage, meta) for c in CLES_SOURCE if isinstance(s.get(c), (str, int))), None)
        if texte is not None:
            return (str(source) if source is not None else f"passage[{rang}]"), texte
    raise ErreurLacunes(f"passage[{rang}] illisible : texte ou objet portant « texte » attendu")


def _indexer(passages) -> list:
    """[(source, sha256, phrases)] ; refuse un corpus hors bornes plutôt que de le tronquer."""
    if isinstance(passages, (str, bytes)) or not isinstance(passages, (list, tuple)):
        raise ErreurLacunes("passages : une liste de textes est attendue")
    if len(passages) > MAX_PASSAGES:
        raise ErreurLacunes(f"trop de passages : {len(passages)}, {MAX_PASSAGES} au plus")
    lus = [_lire_passage(p, rang) for rang, p in enumerate(passages)]
    total = sum(len(texte) for _, texte in lus)
    if total > MAX_CARACTERES:
        raise ErreurLacunes(f"corpus trop volumineux : {total} caractères, {MAX_CARACTERES} au plus")
    return [(source, hashlib.sha256(texte.encode("utf-8")).hexdigest(), _segmenter(texte)) for source, texte in lus]


def _presence(jeton: str, segment: _Segment) -> bool:
    return jeton in segment.mots or _racine(jeton) in segment.racines


def _prefixes(segment: _Segment) -> set:
    if segment.prefixes is None:
        segment.prefixes = {r[:5] for r in segment.racines if len(r) >= 5}
    return segment.prefixes


def _alignement(termes: list, segment: _Segment) -> tuple:
    """(score de 0 à 1, termes non alignés). Un terme de concept pèse double ; racine commune 1, concept commun
    0,9, préfixe commun d'au moins cinq lettres 0,8."""
    if not termes:
        return 1.0, ()
    total = acquis = 0.0
    manquants = []
    for mot, racine, concept in termes:
        poids = 2.0 if concept else 1.0
        total += poids
        if racine in segment.racines:
            acquis += poids
        elif concept and concept in segment.concepts:
            acquis += poids * 0.9
        elif len(racine) >= 5 and racine[:5] in _prefixes(segment) and any(
                len(r) >= 5 and (r.startswith(racine) or racine.startswith(r)) for r in segment.racines):
            acquis += poids * 0.8
        else:
            manquants.append(mot)
    return acquis / total, tuple(manquants)


def _portees(jetons: tuple, segments: tuple, minuscules: frozenset) -> dict:
    """{ordre de la phrase: portée} pour les phrases rattachées à l'entité : « explicite » si elle y est nommée,
    « heritee » si elle l'a été plus haut dans le passage et qu'aucun autre nom propre n'est apparu depuis."""
    attendus = frozenset(jetons)
    racines = {_racine(j) for j in jetons}
    actifs, sortie = set(), {}
    for segment in segments:
        presents = {j for j in jetons if _presence(j, segment)}
        rival = bool(segment.propres - attendus)
        if len(presents) == len(attendus):
            sortie[segment.ordre] = "explicite"
        else:  # un premier mot à majuscule jamais vu en minuscules est tenu pour un autre nom propre
            rival = rival or (segment.initial is not None and segment.initial not in minuscules
                              and segment.initial not in racines)
            if not rival and len(actifs | presents) == len(attendus):
                sortie[segment.ordre] = "heritee"
        actifs = set() if rival else actifs | presents
    return sortie


def _extrait(texte: str) -> str:
    return texte if len(texte) <= MAX_EXTRAIT else texte[:MAX_EXTRAIT - 1].rstrip() + "…"


def _liste(valeurs) -> str:
    return ", ".join(str(v) for v in valeurs)


def _lacune_absente(besoin: BesoinPreuve, nature: str, motif: str, contrainte: str | None = None) -> LacuneDetectee:
    return LacuneDetectee(besoin=besoin.identifiant, sujet=besoin.sujet, statut=ABSENTE, nature=nature,
                          criticite=besoin.criticite, motif=motif, contrainte_manquante=contrainte,
                          consigne=f"Ne rien affirmer sur « {besoin.sujet} » : aucune preuve dans le corpus.")


def _lacune_partielle(besoin: BesoinPreuve, proche: dict, disponibles: set) -> LacuneDetectee:
    entites, annees = _liste(besoin.entites), tuple(sorted(disponibles))
    horizon = annees[-1] if annees else None
    manquants = ()
    if not proche["attache"]:
        nature, contrainte = ENTITE, entites
        motif = f"contexte proche trouvé, mais non rattaché explicitement à « {entites} »"
        consigne = f"Ne pas attribuer cette preuve à « {entites} » : le rattachement n'est pas explicite."
    elif not proche["aligne"]:
        nature, manquants = SUJET, proche["manquants"]
        contrainte = _liste(manquants)
        motif = f"sujet couvert en partie ; termes sans preuve : {contrainte}"
        consigne = f"Ne répondre que sur ce qui est prouvé ; rien sur : {contrainte}."
    elif proche["annees"]:
        nature, contrainte = TEMPORELLE, _liste(proche["annees"])
        couvre = f"le corpus aligné couvre {_liste(annees)} et s'arrête en {horizon}" if annees else \
            "le corpus aligné ne porte aucune année"
        motif = f"année demandée : {contrainte} ; {couvre}"
        consigne = f"Ne pas extrapoler à {contrainte} : dire jusqu'où va le corpus."
    elif proche["nombres"]:
        nature, contrainte = NUMERIQUE, _liste(proche["nombres"])
        motif = f"valeur demandée absente de la preuve : {contrainte}"
        consigne = f"Ne pas confirmer {contrainte} : le corpus ne porte pas cette valeur."
    elif proche["chiffre"]:
        nature, contrainte = NUMERIQUE, "chiffre"
        motif = "sujet trouvé, mais aucun chiffre ne l'accompagne"
        consigne = "Ne pas avancer de chiffre : le corpus n'en donne pas."
    else:
        nature, contrainte = TEMPORELLE, "date"
        motif = "sujet trouvé, mais aucune date ne l'accompagne"
        consigne = "Ne pas avancer de date : le corpus n'en donne pas."
    return LacuneDetectee(besoin=besoin.identifiant, sujet=besoin.sujet, statut=PARTIELLE, nature=nature,
                          criticite=besoin.criticite, motif=motif, consigne=consigne, contrainte_manquante=contrainte,
                          termes_manquants=manquants, annees_disponibles=annees, horizon_corpus=horizon,
                          source_proche=proche["source"], hash_proche=proche["hash"],
                          extrait_proche=_extrait(proche["segment"].texte), score=round(proche["score"], 4))


def _evaluer(besoin: BesoinPreuve, corpus: list, minuscules: frozenset):
    """PreuveValidee si une phrase prouve le besoin, LacuneDetectee sinon."""
    jetons = tuple(dict.fromkeys(j for e in besoin.entites for j in e.split()))
    inconnus = [j for j in jetons if not any(_presence(j, s) for _, _, segments in corpus for s in segments)]
    if inconnus:
        noms = _liste(e for e in besoin.entites if any(j in e.split() for j in inconnus))
        return _lacune_absente(besoin, ENTITE, f"entité « {noms} » absente du corpus", noms)
    termes = [(m, _racine(m), _CONCEPT_DE.get(m)) for m in besoin.termes]
    cibles = []
    for ecriture in besoin.contrainte_numerique:
        lus = _nombres(_normaliser(str(ecriture)).lower())[1]
        if lus:
            cibles.append((ecriture, lus[0][0], lus[0][1]))
    annees = besoin.contrainte_temporelle
    preuve = proche = None
    disponibles = set()
    for rang, (source, empreinte, segments) in enumerate(corpus):
        portees = _portees(jetons, segments, minuscules) if jetons else None
        for segment in segments:
            score, manquants = _alignement(termes, segment)
            if score < SEUIL_PROXIMITE:
                continue
            portee = portees.get(segment.ordre) if jetons else None
            attache = not jetons or portee is not None
            if not termes and not attache:
                continue
            aligne = score >= SEUIL_COUVERTURE
            annees_absentes = tuple(a for a in annees if a not in segment.effectives)
            nombres_absents = tuple(e for e, v, g in cibles
                                    if not any(_equivalents(v, g, n[0], n[1]) for n in segment.nombres))
            sans_chiffre = besoin.exige_chiffre and not segment.nombres
            sans_date = besoin.exige_date and not segment.annees
            ecarts = len(annees_absentes) + len(nombres_absents) + sans_chiffre + sans_date
            if aligne and attache:
                disponibles.update(segment.effectives)
            if aligne and attache and not ecarts:
                explicite = all(a in segment.annees for a in annees)
                cle = (portee != "heritee", explicite, score, -rang, -segment.ordre)
                if preuve is None or cle > preuve[0]:
                    preuve = (cle, PreuveValidee(
                        besoin=besoin.identifiant, sujet=besoin.sujet, criticite=besoin.criticite, source=source,
                        hash=empreinte, extrait=_extrait(segment.texte), score=round(score, 4), portee_entite=portee,
                        contexte_temporel=("explicite" if explicite else "herite") if annees else None))
            elif preuve is None:
                cle = (attache, aligne, -ecarts, score, max(segment.effectives, default=0), -rang, -segment.ordre)
                if proche is None or cle > proche["cle"]:
                    proche = {"cle": cle, "attache": attache, "aligne": aligne, "annees": annees_absentes,
                              "nombres": nombres_absents, "chiffre": sans_chiffre, "manquants": manquants,
                              "score": score, "source": source, "hash": empreinte, "segment": segment}
    if preuve:
        return preuve[1]
    if proche:
        return _lacune_partielle(besoin, proche, disponibles)
    if not corpus or not any(segments for _, _, segments in corpus):
        return _lacune_absente(besoin, SUJET, "corpus vide : aucun passage à confronter")
    suffixe = f" pour « {_liste(besoin.entites)} »" if besoin.entites else ""
    return _lacune_absente(besoin, SUJET, f"aucune phrase du corpus ne porte ce sujet{suffixe}")


def evaluer_couverture(besoins, passages) -> tuple:
    """(preuves validées, lacunes) : chaque besoin est prouvé par une phrase du corpus ou rendu comme lacune."""
    corpus = _indexer(passages)
    return _confronter(tuple(besoins), corpus)


def _confronter(besoins: tuple, corpus: list) -> tuple:
    minuscules = frozenset().union(*(s.minuscules for _, _, segments in corpus for s in segments),
                                   (_racine(t) for b in besoins for t in b.termes))
    preuves, lacunes = [], []
    for besoin in besoins:
        resultat = _evaluer(besoin, corpus, minuscules)
        (preuves if isinstance(resultat, PreuveValidee) else lacunes).append(resultat)
    return tuple(preuves), tuple(lacunes)


def _recommander(besoins: tuple, lacunes: tuple) -> str:
    if not lacunes:
        return REPONDRE
    absentes = [x for x in lacunes if x.statut == ABSENTE]
    if any(x.criticite == CRITIQUE for x in absentes) or len(absentes) == len(besoins):
        return ABSTENTION
    return REPONDRE_AVEC_RESERVE


def analyser(requete: str, passages) -> BilanProspectif:
    """Bilan prospectif scellé de la requête face aux passages récupérés."""
    debut = time.perf_counter()
    besoins = decomposer(requete)
    corpus = _indexer(passages)
    preuves, lacunes = _confronter(besoins, corpus)
    statuts = {p.besoin: COUVERTE for p in preuves} | {x.besoin: x.statut for x in lacunes}
    poids = sum(POIDS_CRITICITE[b.criticite] for b in besoins)
    acquis = sum(POIDS_CRITICITE[b.criticite] * POIDS_STATUT[statuts[b.identifiant]] for b in besoins)
    absentes = [x for x in lacunes if x.statut == ABSENTE]
    bilan = BilanProspectif(
        requete=requete.strip(), besoins=besoins, taux_couverture=round(acquis / poids, 4),
        decompte={statut: sum(1 for s in statuts.values() if s == statut)
                  for statut in (COUVERTE, PARTIELLE, ABSENTE)},
        preuves_validees=preuves, lacunes=lacunes, recommandation=_recommander(besoins, lacunes),
        verrou_anti_hallucination={"actif": bool(absentes), "besoins_verrouilles": [x.besoin for x in absentes],
                                   "consignes": [x.consigne for x in lacunes]},
        corpus={"passages": len(corpus), "phrases": sum(len(segments) for _, _, segments in corpus),
                "empreinte": hashlib.sha256("\n".join(e for _, e, _ in corpus).encode("ascii")).hexdigest()},
        signature="")
    signature = sceller(bilan.corps())["signature"]["empreinte"]
    return replace(bilan, signature=signature, latence_ms=round((time.perf_counter() - debut) * 1000, 4))


def analyser_lacunes_prospectives(requete: str, passages) -> dict:
    """Bilan prospectif complet en JSON structuré (forme servie par l'outil MCP du même nom)."""
    return analyser(requete, passages).vers_dict()


# -------------------------------------------------------------------------------------------------------------- CLI

def main(argv=None) -> int:
    lecteur = argparse.ArgumentParser(prog="python -m src.memoire_prospective_lacunes",
                                      description="Bilan prospectif d'une requête face à des passages (v1.41).")
    lecteur.add_argument("--requete", required=True)
    lecteur.add_argument("--passage", action="append", default=[], help="texte d'un passage (répétable)")
    lecteur.add_argument("--fichier", help="fichier JSON : liste de textes ou d'objets {texte, source}")
    lecteur.add_argument("--document", help="document brut (UTF-8) : découpé fractalement (étape 53), puis audité "
                                            "section par section, chaque preuve rattachée à son bloc fin")
    options = lecteur.parse_args(argv)
    try:
        if options.document:
            if options.passage or options.fichier:
                raise ErreurLacunes("--document s'emploie sans --passage ni --fichier")
            from src import decoupage_fractal_entropie as fractal
            bilan = fractal.evaluer_couverture_fractale(options.requete,
                                                        Path(options.document).read_text(encoding="utf-8"))
        else:
            passages = list(options.passage)
            if options.fichier:
                charge = json.loads(Path(options.fichier).read_text(encoding="utf-8"))
                if not isinstance(charge, list):
                    raise ErreurLacunes("fichier de passages : une liste JSON est attendue")
                passages += charge
            bilan = analyser_lacunes_prospectives(options.requete, passages)
    except (OSError, ValueError) as exc:  # ErreurLacunes, refus du découpage, JSON ou UTF-8 illisible
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    try:  # une console qui ne sait pas écrire « € » ou « … » rend le caractère échappé plutôt qu'une erreur
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    print(json.dumps(bilan, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
