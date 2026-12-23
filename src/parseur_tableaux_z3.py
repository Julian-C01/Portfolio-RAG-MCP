"""Parseur topologique de tableaux et vérification arithmétique Z3 (étape 58, v1.47) : première étape de la
Symphonie N°6.

Un tableau découpé comme de la prose perd sa géométrie : « 145 000 » n'a plus ni ligne, ni colonne, ni unité, et
plus personne ne vérifie que le total affiché est bien la somme des postes. Ce module lit le document tel qu'il
est posé sur la page, rend chaque tableau comme une grille de cellules à coordonnées, prouve ses totaux par Z3
et sérialise chaque cellule en une phrase autonome qui porte son tableau, sa ligne, sa colonne, sa valeur, son
unité, sa note et le résultat de la preuve.

Chaîne de traitement
--------------------
1. Reconstruction topologique 2D. Deux écritures sont lues : les tableaux Markdown (barres verticales, cadres
   `+---+` compris) et les grilles alignées par des espaces ou des tabulations, dont les colonnes sont retrouvées
   par leurs positions de caractères (deux blancs communs à toutes les lignes séparent deux colonnes). Chaque
   `TableauStructure2D` porte ses en-têtes multi-niveaux (une cellule d'en-tête vide à droite d'un groupe est une
   cellule fusionnée), ses lignes typées (poste, détail « dont », section, sous-total, total, solde), ses
   colonnes typées (libellé, code, valeur, total, solde, texte), ses unités (cellule, en-tête « (k€) », titre)
   et ses notes de bas de page, rattachées à la cellule qui porte la marque : `[1]`, `(1)`, `¹`, `*`, `[^1]`.
2. Contraintes arithmétiques. Une ligne « Sous-total », « Total », « Total général », « Solde » déclare, dans
   chaque colonne où elle porte un nombre, la somme des postes qui la précèdent ; un total qui suit des
   sous-totaux en est la somme, et un total posé juste après un autre total est leur total général. Une colonne
   « Total » déclare la somme des colonnes à sa gauche. Une colonne « Total » ou « Montant » à droite d'une
   quantité et d'un prix unitaire déclare leur produit. Une colonne « Solde » à côté de débits et de crédits
   déclare un solde progressif.
3. Preuve Z3. Chaque cellule engagée est une variable `z3.Real` fixée à sa valeur exacte (rationnelle, jamais
   flottante). Z3 prouve UNSAT la négation de « tous les écarts tiennent dans la tolérance » : tous les totaux
   sont alors prouvés. Sinon chaque contrainte est rejugée seule ; une contrainte violée devient une
   `ANOMALIE_ARITHMETIQUE_Z3` qui porte l'écart exact lu dans le modèle et les coordonnées en cause.
4. Localisation. Pour chaque groupe de contraintes violées qui partagent une cellule, Z3 cherche la cellule dont
   la seule correction rétablit tout le groupe sans rompre aucune autre contrainte. Une seule : c'est la cellule
   falsifiée (`CELLULE_UNIQUE`), rendue avec sa valeur attendue. Plusieurs, dont le total : rien ne les
   départage, le total déclaré est incriminé (`TOTAL_PAR_DEFAUT`). Plusieurs, sans le total, qu'une autre
   contrainte confirme : l'un de ces postes est en cause (`POSTES_AMBIGUS`). Aucune : plusieurs erreurs se
   croisent (`ERREURS_MULTIPLES`).
5. Passages certifiés. `generer_passages_certifies` rend une phrase par cellule renseignée,
   « [Tableau Bilan | Ligne: Actif immobilisé | Colonne: 2026] = 145 000 € (Total vérifié Z3) », que
   `MoteurRAGRetrocausalCertifie` (étape 57) reçoit telle quelle comme document. `selectionner_passages` retient
   les cellules que la requête désigne par leur ligne et leur colonne : c'est l'étape de récupération.

Le résultat est scellé SHA-256, hors latence : un même document rend la même empreinte.

Limites assumées : la lecture est géométrique et lexicale. Un total n'est reconnu qu'à son libellé (Total,
Sous-total, Somme, Cumul, Solde, Net à payer) ; un « Résultat » obtenu par différence n'est pas vérifié, et les
montants sont sommés avec leur signe : une charge à déduire s'écrit négative ou entre parenthèses. Un
pourcentage n'entre pas dans un total en valeur, et une colonne de variation ou de taux n'est pas sommée. Deux
colonnes séparées par un seul blanc ne sont pas distinguées. La preuve porte sur la cohérence interne du
tableau : elle établit que le total affiché est la somme des postes affichés, pas que les postes sont vrais.
Le compilateur de l'étape 55, lexical, tient deux lignes voisines d'un même tableau pour une même grandeur : lui
remettre toutes les cellules d'un tableau lui fait voir des contradictions entre postes. Il faut lui remettre les
passages sélectionnés pour la requête. Une cellule en anomalie garde sa mention dans la phrase ; l'étape 57
certifie que la réponse suit la source, pas que la source est juste.

    python -m src.parseur_tableaux_z3 --fichier bilan.md
    python -m src.parseur_tableaux_z3 --fichier bilan.md --passages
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
from dataclasses import dataclass, field
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import z3

VERSION = "1.47"
SCHEMA = "usine-gnj/parseur-tableaux-z3/1"
PROUVE = "TOTAUX_PROUVES_Z3"
ANOMALIE = "ANOMALIE_ARITHMETIQUE_Z3"
INDETERMINE = "INDETERMINE_Z3"
SANS_TOTAL = "AUCUN_TOTAL_DETECTE"
SANS_TABLEAU = "AUCUN_TABLEAU"
VERDICTS = (PROUVE, ANOMALIE, INDETERMINE, SANS_TOTAL, SANS_TABLEAU)
PROUVE_Z3 = "PROUVE_Z3"                                  # statut d'une contrainte prise seule
TOTAL_LIGNE, TOTAL_COLONNE = "TOTAL_LIGNE", "TOTAL_COLONNE"
PRODUIT_LIGNE, SOLDE_PROGRESSIF = "PRODUIT_LIGNE", "SOLDE_PROGRESSIF"
TYPES_CONTRAINTE = (TOTAL_LIGNE, TOTAL_COLONNE, PRODUIT_LIGNE, SOLDE_PROGRESSIF)
CELLULE_UNIQUE, TOTAL_PAR_DEFAUT = "CELLULE_UNIQUE", "TOTAL_PAR_DEFAUT"
POSTES_AMBIGUS, ERREURS_MULTIPLES = "POSTES_AMBIGUS", "ERREURS_MULTIPLES"
LOCALISATIONS = (CELLULE_UNIQUE, TOTAL_PAR_DEFAUT, POSTES_AMBIGUS, ERREURS_MULTIPLES)
ENTETE, LIBELLE, VALEUR, TEXTE, VIDE, FUSIONNEE = "ENTETE", "LIBELLE", "VALEUR", "TEXTE", "VIDE", "FUSIONNEE"
POSTE, DETAIL, SECTION, SOUS_TOTAL, TOTAL, SOLDE = "POSTE", "DETAIL", "SECTION", "SOUS_TOTAL", "TOTAL", "SOLDE"
CODE = "CODE"
VERIFIE_Z3 = "VERIFIE_Z3"                                # statut d'un passage dont le total est prouvé
TOLERANCE_DEFAUT = 0.01
BUDGET_LATENCE_MS = 10.0
DELAI_Z3_MS = 2000
MAX_CARACTERES = 200_000
MAX_COLONNES = 64
MAX_CELLULES = 20_000
MAX_NIVEAUX_ENTETE = 4
MAX_TITRE = 120
HORS_SCELLE = ("certificat", "latence_ms", "budget_latence_ms")


class ErreurTableau(ValueError):
    """Entrée refusée : document vide, trop volumineux, tolérance invalide."""


# ------------------------------------------------------------------------------------------------- lexique
_ESPACES = str.maketrans({"\u00a0": " ", "\u202f": " ", "\u2009": " ", "\u2007": " "})
_EXPOSANTS = str.maketrans("¹²³⁴⁵⁶⁷⁸⁹⁰", "1234567890")
_VIDES = frozenset({"", "-", "—", "–", "…", "...", ".", "n/a", "na", "nd", "n.d.", "néant", "neant"})
_MOINS = "-−–"
_MONNAIE = r"€|\$|£|¥|EUR|USD|GBP|CHF|euros?|dollars?"
_UNITE = (rf"(?:(?:Mds?|[kKM])?\s?(?:{_MONNAIE})|%|‰|pts?|bps?|kWh|MWh|GWh|kg|km|m²|m2|ETP|heures?|jours?|mois|ans?"
          r"|pcs|pièces?|unités?|[ghjtmu])(?:\s?(?:HT|TTC))?")
_RE_NOMBRE = re.compile(rf"^(?P<s1>[+\-−–])?\s*(?P<pre>€|\$|£|¥|EUR|USD|GBP|CHF)?\s*(?P<s2>[+\-−–])?\s*"
                        rf"(?P<corps>\d[\d .,'’]*?)\s*(?P<unite>{_UNITE})?$")
_RE_GROUPES_ESPACES = re.compile(r"\d{1,3}(?: \d{3})+(?:[.,]\d+)?")
_RE_ANNEE = re.compile(r"^(?:19|20)\d{2}$")
_RE_UNITE_ENTETE = re.compile(rf"\(\s*(?:en\s+)?(?P<u>{_UNITE}|milliers d['’]euros|millions d['’]euros)\s*\)"
                              rf"|\ben\s+(?P<v>(?:Mds?|[kKM])?\s?(?:{_MONNAIE})|milliers d['’]euros"
                              r"|millions d['’]euros)\s*$")
_UNITES_LONGUES = {"milliers d'euros": "k€", "millions d'euros": "M€"}
_UNITES_CANONIQUES = {"eur": "€", "euro": "€", "euros": "€", "usd": "$", "dollar": "$", "dollars": "$"}
_RE_EMPHASE = re.compile(r"^(\*\*|__|`)(.+)\1$")
_RE_MARQUE = re.compile(r"(?:\s*\[\^?(?P<a>[\w*†‡]{1,4})\]|\s*\((?P<b>[\w*†‡]{1,3})\)|(?P<c>[¹²³⁴⁵⁶⁷⁸⁹⁰]{1,3})"
                        r"|\s*(?P<d>\*{1,3}|[†‡]))$")
_RE_NOTE = re.compile(r"^\s*(?:\[\^?(?P<a>[\w*†‡]{1,4})\]\s*:?|\((?P<b>[\w*†‡]{1,3})\)|(?P<c>[¹²³⁴⁵⁶⁷⁸⁹⁰]{1,3})"
                      r"|(?P<d>\*{1,3}|[†‡])(?!\*)|(?:Note|NB)\s*(?P<e>\d{1,3})\s*[:.)\-])"
                      r"\s*[:\-–]?\s*(?P<texte>\S.*)$")
_RE_SEPARATEUR_MD = re.compile(r"^\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?$")
_RE_BARRE = re.compile(r"(?<!\\)\|")
_RE_CHAMPS = re.compile(r"\t+| {2,}")
_RE_PREFIXE_TITRE = re.compile(r"^tableau\s*(?:n°\s*)?\d*\s*[:.\-–—]?\s*", re.IGNORECASE)
_FILET = frozenset(" \t-=_+|:·.")
_RE_DETAIL = re.compile(r"^\(?dont\b")
_RE_SOUS_TOTAL = re.compile(r"^(?:sous[- ]?tota(?:l|ux)|s/total|sub-?total)\b")
_RE_GENERAL = re.compile(r"^(?:total general|grand total|total ttc|montant ttc|net a payer|total a payer"
                         r"|total du bilan|total bilan)\b")
_RE_TOTAL = re.compile(r"^(?:total|totaux|somme|cumul|montant total)\b")
_RE_SOLDE = re.compile(r"^(?:nouveau solde|solde|balance)\b")
_RE_OUVERTURE = re.compile(r"\b(?:initial|precedent|anterieur|ouverture|report|reporte|debut)\b")
_RE_COL_CODE = re.compile(r"^(?:annee|exercice|date|n°|no|num|numero|code|ref|reference|compte|id|identifiant|rang)\b"
                          r"|^#")
_RE_COL_RATIO = re.compile(r"^(?:var|variation|evolution|evol|taux|ratio|croissance|progression)\b")
_RE_COL_PART = re.compile(r"^(?:part|poids|repartition|quote|%)")
_RE_COL_SOLDE = re.compile(r"^soldes?\b")
_RE_COL_DEBIT = re.compile(r"^(?:debits?|sorties?|depenses?|retraits?|paiements?)\b")
_RE_COL_CREDIT = re.compile(r"^(?:credits?|entrees?|recettes?|versements?|depots?|encaissements?)\b")
_RE_COL_MOUVEMENT = re.compile(r"^(?:montant|mouvements?|operations?)\b")
_RE_COL_QUANTITE = re.compile(r"^(?:qte|quantite|qty|quantity|nb|nombre)\b")
_RE_COL_PRIX = re.compile(r"^(?:pu|prix unitaire|prix unit|prix u|unit price|tarif unitaire)\b")
_RE_MOT = re.compile(r"\w{2,}")
_MOTS_VIDES = frozenset({"le", "la", "les", "de", "des", "du", "un", "une", "et", "en", "au", "aux", "est", "sont",
                         "quel", "quelle", "quels", "quelles", "sur", "pour", "par", "dans", "the", "of", "is", "are",
                         "what", "in", "and", "for"})
_RE_COL_PRODUIT = re.compile(r"^(?:total|montant|prix total|sous[- ]?total)\b")


def _cle(texte: str) -> str:
    """Forme de comparaison : minuscules, sans accents, sans ponctuation d'ouverture, blancs réduits."""
    plat = "".join(c for c in unicodedata.normalize("NFKD", texte.lower()) if not unicodedata.combining(c))
    return " ".join(plat.replace(".", "").split()).lstrip("=>→:*-– ")


def _filet(ligne: str) -> bool:
    """Ligne de filets (`-----`, `=====`, `+---+---+`) : elle sépare, elle ne porte aucune cellule."""
    return bool(ligne.strip()) and set(ligne) <= _FILET and any(m in ligne for m in ("---", "===", "___"))


def _unite_canonique(unite: str) -> str:
    nue = re.sub(r"\s?(?:HT|TTC)$", "", unite).strip()
    return _UNITES_CANONIQUES.get(nue.lower(), nue.replace(" ", ""))


def _chiffres(corps: str, convention: dict) -> str | None:
    """Écriture décimale à point d'un nombre saisi à la française ou à l'anglaise, ou None s'il est mal formé."""
    corps = corps.replace("'", "").replace("’", "")
    if " " in corps:
        if not _RE_GROUPES_ESPACES.fullmatch(corps):
            return None
        corps = corps.replace(" ", "")
    points, virgules = corps.count("."), corps.count(",")
    if points and virgules:                                # le dernier séparateur est la décimale
        decimale = "." if corps.rfind(".") > corps.rfind(",") else ","
        milliers = "," if decimale == "." else "."
        entier, _, fraction = corps.rpartition(decimale)
        if decimale in entier or not re.fullmatch(rf"\d{{1,3}}(?:\{milliers}\d{{3}})+", entier):
            return None
        return f"{entier.replace(milliers, '')}.{fraction}"
    separateur = "." if points else "," if virgules else ""
    if not separateur:
        return corps
    groupes = re.fullmatch(rf"\d{{1,3}}(?:\{separateur}\d{{3}})+", corps)
    if corps.count(separateur) > 1:
        return corps.replace(separateur, "") if groupes else None
    if groupes and convention.get(separateur) == "milliers":
        return corps.replace(separateur, "")
    return corps.replace(separateur, ".")


def _nombre(texte: str, convention: dict) -> tuple:
    """(valeur exacte, unité) d'une cellule entièrement numérique, sinon (None, "")."""
    brut = texte.translate(_ESPACES).strip()
    negatif = len(brut) > 2 and brut[0] == "(" and brut[-1] == ")"       # (300) : négatif comptable
    if negatif:
        brut = brut[1:-1].strip()
    trouve = _RE_NOMBRE.match(brut) if len(brut) <= 40 else None
    chiffres = _chiffres(trouve["corps"].strip(), convention) if trouve else None
    if chiffres is None:
        return None, ""
    valeur = Fraction(Decimal(chiffres))
    signe = trouve["s1"] or trouve["s2"] or ""
    if negatif or (signe and signe in _MOINS):
        valeur = -valeur
    return valeur, trouve["unite"] or trouve["pre"] or ""


def _convention(textes) -> dict:
    """Usage du tableau, lu sur les nombres qui portent les deux séparateurs : « 1.234,56 » ou « 1,234.56 »."""
    ensemble = " ".join(textes)
    point = bool(re.search(r"\d\.\d{3},\d", ensemble))
    virgule = bool(re.search(r"\d,\d{3}\.\d", ensemble))
    return {} if point == virgule else {"." if point else ",": "milliers"}


def _decimal(valeur: Fraction) -> str:
    """Écriture exacte : décimale quand elle se termine, fraction sinon (33 pour 3 unités : « 11 »...)."""
    reste = valeur.denominator
    for facteur in (2, 5):
        while reste % facteur == 0:
            reste //= facteur
    if reste != 1:
        return f"{valeur.numerator}/{valeur.denominator}"
    texte = format(Decimal(valeur.numerator) / Decimal(valeur.denominator), "f")
    return texte.rstrip("0").rstrip(".") if "." in texte else texte


def _afficher(valeur: Fraction, signe: bool = False) -> str:
    """Écriture française pour les phrases : « 5 000 », « -12,5 », « +0,02 »."""
    exact = _decimal(valeur)
    if "/" in exact:
        exact = f"{float(valeur):.4f}"
    entier, _, fraction = exact.lstrip("-").partition(".")
    groupes = f"{int(entier):,}".replace(",", " ")
    prefixe = "-" if valeur < 0 else "+" if signe and valeur > 0 else ""
    return f"{prefixe}{groupes}{',' + fraction if fraction else ''}"


def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------------------------- structures
@dataclass(frozen=True)
class CelluleSpatiale:
    """Une cellule à ses coordonnées de grille (ligne et colonne comptées de 0, en-têtes compris)."""

    ligne: int
    col: int
    valeur_brute: str
    valeur_numerique: float | None = None
    unite: str = ""
    note_liee: str = ""
    role: str = TEXTE
    texte: str = ""                    # contenu sans marque de note ni emphase ; hérité si la cellule est fusionnée
    fusion: tuple | None = None        # coordonnées de la cellule d'origine d'une cellule fusionnée
    exacte: Fraction | None = field(default=None, repr=False, compare=False)

    def vers_dict(self) -> dict:
        return {"ligne": self.ligne, "col": self.col, "valeur_brute": self.valeur_brute,
                "valeur_numerique": self.valeur_numerique, "unite": self.unite, "note_liee": self.note_liee,
                "role": self.role, "fusion": list(self.fusion) if self.fusion else None}


@dataclass(frozen=True)
class ColonneTableau:
    col: int
    libelle: str
    chemin: tuple                      # libellés d'en-tête, du niveau le plus haut à la feuille
    nature: str                        # LIBELLE, CODE, VALEUR, TOTAL, SOLDE, TEXTE
    niveau: int | None                 # 0 : sommable ; 1, 2 : sous-total, total ; None : hors de toute somme
    unite: str = ""

    def vers_dict(self) -> dict:
        return {"col": self.col, "libelle": self.libelle, "chemin": list(self.chemin), "nature": self.nature,
                "unite": self.unite}


@dataclass(frozen=True)
class LigneTableau:
    ligne: int
    libelle: str
    nature: str                        # ENTETE, POSTE, DETAIL, SECTION, SOUS_TOTAL, TOTAL, SOLDE
    niveau: int | None                 # 0 : poste ; 1, 2, 3... : sous-total, total, total général ; None : hors somme
    ligne_source: int                  # numéro de la ligne dans le document, compté de 1

    def vers_dict(self) -> dict:
        return {"ligne": self.ligne, "libelle": self.libelle, "nature": self.nature,
                "ligne_source": self.ligne_source}


@dataclass(frozen=True)
class TableauStructure2D:
    """Topologie d'un tableau : grille de cellules, lignes et colonnes typées, en-têtes, notes."""

    numero: int                        # rang du tableau dans le document, compté de 1
    titre: str
    format: str                        # « markdown » ou « grille »
    niveaux_entete: int
    lignes: tuple
    colonnes: tuple
    cellules: tuple                    # cellules[ligne][col]
    notes: tuple                       # ((marque, texte), ...)
    unite: str = ""

    @property
    def nom(self) -> str:
        return self.titre or str(self.numero)

    @property
    def nb_lignes(self) -> int:
        return len(self.lignes)

    @property
    def nb_colonnes(self) -> int:
        return len(self.colonnes)

    def cellule(self, ligne: int, col: int) -> CelluleSpatiale:
        return self.cellules[ligne][col]

    def vers_dict(self) -> dict:
        return {"numero": self.numero, "titre": self.titre, "format": self.format,
                "nb_lignes": self.nb_lignes, "nb_colonnes": self.nb_colonnes,
                "niveaux_entete": self.niveaux_entete, "unite": self.unite,
                "ligne_debut": self.lignes[0].ligne_source, "ligne_fin": self.lignes[-1].ligne_source,
                "colonnes": [c.vers_dict() for c in self.colonnes], "lignes": [x.vers_dict() for x in self.lignes],
                "notes": {marque: texte for marque, texte in self.notes},
                "cellules": [c.vers_dict() for rangee in self.cellules for c in rangee]}


@dataclass(frozen=True)
class ContrainteArithmetique:
    """Égalité déclarée par le tableau : total = somme signée des termes, ou total = produit des facteurs."""

    tableau: int
    type: str
    total: tuple                       # (ligne, col)
    termes: tuple = ()                 # ((ligne, col, coefficient ±1), ...)
    facteurs: tuple = ()               # ((ligne, col), (ligne, col)) pour PRODUIT_LIGNE

    def cellules(self) -> tuple:
        """Cellules engagées, le total déclaré d'abord."""
        return (self.total, *((ligne, col) for ligne, col, _ in self.termes), *self.facteurs)

    def ecart(self, valeur, somme=sum):
        """Total déclaré moins total recalculé. `valeur` rend une fraction ou un terme Z3 : même formule ;
        `somme` additionne une liste (`z3.Sum` bâtit un seul terme là où `sum` en enchaînerait un par poste)."""
        ecart = valeur(self.total)
        for signe in (1, -1):
            termes = [valeur((ligne, col)) for ligne, col, coefficient in self.termes if coefficient == signe]
            if termes:
                ecart = ecart - somme(termes) if signe > 0 else ecart + somme(termes)
        if self.facteurs:
            ecart = ecart - valeur(self.facteurs[0]) * valeur(self.facteurs[1])
        return ecart


# ------------------------------------------------------------------------------------------ lecture du texte
@dataclass(frozen=True)
class _Brut:
    format: str
    rangees: tuple                     # rangées de textes, toutes de même longueur
    sources: tuple                     # numéro de ligne du document, par rangée
    entetes: int                       # rangées d'en-tête annoncées par un séparateur (0 : à deviner)
    formel: bool                       # le séparateur est celui de Markdown : il fait foi


def _champs(ligne: str) -> list:
    return [champ for champ in _RE_CHAMPS.split(ligne.strip()) if champ]


def _blocs(lignes: list):
    """(format, début, fin exclue) de chaque suite de lignes qui peut être un tableau."""
    rang, total = 0, len(lignes)
    while rang < total:
        if "|" in lignes[rang]:
            fin = rang
            while fin < total and ("|" in lignes[fin] or _filet(lignes[fin])):
                fin += 1
            yield "markdown", rang, fin
            rang = fin
        elif lignes[rang].strip():
            fin = rang
            while fin < total and lignes[fin].strip() and "|" not in lignes[fin]:
                fin += 1
            pleines = [k for k in range(rang, fin) if not _filet(lignes[k]) and len(_champs(lignes[k])) >= 2]
            if len(pleines) >= 2:
                yield "grille", pleines[0], pleines[-1] + 1
            rang = fin
        else:
            rang += 1


def _empiler(lignes: list, debut: int, fin: int, decouper) -> tuple:
    """Rangées, sources et rang du premier séparateur rencontré après au moins une rangée."""
    rangees, sources, entetes, formel = [], [], 0, False
    for rang in range(debut, fin):
        ligne = lignes[rang]
        markdown = bool(_RE_SEPARATEUR_MD.match(ligne.strip())) and "-" in ligne
        if markdown or _filet(ligne):
            if rangees and not entetes:
                entetes, formel = len(rangees), markdown
            continue
        rangees.append(decouper(ligne))
        sources.append(rang + 1)
    return rangees, sources, entetes, formel


def _lire_markdown(lignes: list, debut: int, fin: int) -> _Brut | None:
    def decouper(ligne: str) -> list:
        nue = ligne.strip().removeprefix("|")
        nue = nue[:-1] if nue.endswith("|") and not nue.endswith("\\|") else nue
        return [cellule.strip().replace("\\|", "|") for cellule in _RE_BARRE.split(nue)]

    rangees, sources, entetes, formel = _empiler(lignes, debut, fin, decouper)
    largeur = max((len(r) for r in rangees), default=0)
    if len(rangees) < 2 or largeur < 2:
        return None
    return _Brut("markdown", tuple(tuple(r + [""] * (largeur - len(r))) for r in rangees), tuple(sources),
                 entetes, formel)


def _debuts_colonnes(pleines: list) -> list:
    """Position de départ de chaque colonne : deux blancs communs à toutes les lignes pleines séparent."""
    largeur = max(len(ligne) for ligne in pleines)
    occupe = [False] * (largeur + 2)
    for ligne in pleines:
        for position, caractere in enumerate(ligne):
            if caractere != " ":
                occupe[position] = True
    debuts, ouvert, blancs = [], False, 0
    for position, plein in enumerate(occupe):
        if plein:
            if not ouvert:
                debuts.append(position)
            ouvert, blancs = True, 0
        elif ouvert:
            blancs += 1
            ouvert = blancs < 2
    return debuts


def _lire_grille(lignes: list, debut: int, fin: int) -> _Brut | None:
    bloc = [ligne.rstrip() for ligne in lignes[debut:fin]]
    donnees = [ligne for ligne in bloc if not _filet(ligne)]
    if any("\t" in ligne for ligne in donnees):
        def decouper(ligne: str) -> list:
            return [cellule.strip() for cellule in ligne.split("\t")]
    else:
        pleines = [ligne for ligne in donnees if len(_champs(ligne)) >= 2]
        debuts = _debuts_colonnes(pleines)
        bornes = [0, *debuts[1:], None]

        def spatial(ligne: str) -> list:
            return [ligne[bornes[k]:bornes[k + 1]].strip() for k in range(len(debuts))]

        # alignée : aucun champ d'une ligne ne partage sa colonne avec un autre champ de la même ligne
        if len(debuts) >= 2 and all(sum(1 for c in spatial(ligne) if c) >= len(_champs(ligne)) for ligne in pleines):
            def decouper(ligne: str) -> list:
                cellules = spatial(ligne)
                seule = len(_champs(ligne)) < 2 and sum(1 for c in cellules if c) > 1
                return [ligne.strip()] if seule else cellules     # libellé de section qui déborde ses colonnes
        else:
            def decouper(ligne: str) -> list:              # colonnes non alignées : les doubles blancs décident
                return _champs(ligne)
    rangees, sources, entetes, _ = _empiler(bloc, 0, len(bloc), decouper)
    largeur = max(len(r) for r in rangees)
    rangees = [r + [""] * (largeur - len(r)) for r in rangees]
    gardees = [k for k in range(largeur) if any(r[k] for r in rangees)]
    if len(gardees) < 2 or not any(_nombre(c, {})[0] is not None for r in rangees for c in r):
        return None
    return _Brut("grille", tuple(tuple(r[k] for k in gardees) for r in rangees),
                 tuple(debut + s for s in sources), entetes, False)


def _notes(lignes: list, debut: int, fin: int) -> dict:
    """Notes de bas de page définies entre la fin du tableau et le tableau suivant : marque -> texte."""
    notes = {}
    for ligne in lignes[debut:fin]:
        trouve = _RE_NOTE.match(ligne) if "|" not in ligne else None
        if trouve:
            marque = next(trouve[g] for g in "abcde" if trouve[g]).translate(_EXPOSANTS)
            notes.setdefault(marque, trouve["texte"].strip())
    return notes


def _titre(lignes: list, debut: int, plancher: int) -> str:
    """Première ligne non vide au-dessus du tableau (trois lignes au plus), sans dièses ni « Tableau 3 : »."""
    for rang in range(debut - 1, max(plancher, debut - 3) - 1, -1):
        ligne = lignes[rang].strip()
        if not ligne:
            continue
        if len(ligne) > MAX_TITRE or _RE_NOTE.match(ligne) or "|" in ligne or _filet(ligne):
            return ""
        nue = ligne.lstrip("#").strip().strip("*_`").rstrip(":").strip()
        return _RE_PREFIXE_TITRE.sub("", nue).strip().strip("*_`").strip()
    return ""


# ------------------------------------------------------------------------------------------------ topologie
def _nettoyer(brut: str, notes: dict) -> tuple:
    """(texte sans emphase ni marque de note, notes liées) ; seule une marque définie plus bas est retirée."""
    texte = brut.translate(_ESPACES).strip()
    emphase = _RE_EMPHASE.match(texte)
    if emphase:
        texte = emphase[2].strip()
    liees = []
    while True:
        trouve = _RE_MARQUE.search(texte)
        marque = next(trouve[g] for g in "abcd" if trouve[g]).translate(_EXPOSANTS) if trouve else ""
        if not trouve or not trouve.start() or marque not in notes:
            return texte, tuple(reversed(liees))
        liees.append(notes[marque])
        texte = texte[:trouve.start()].rstrip()


def _ressemble_entete(rangee) -> bool:
    pleines = [cellule for cellule in rangee if cellule]
    return bool(pleines) and all(_RE_ANNEE.match(c) or _nombre(c, {})[0] is None for c in pleines)


def _nombre_entetes(brut: _Brut, textes: list) -> int:
    """Le séparateur Markdown fait foi ; un filet de grille est cru si les rangées qu'il coiffe sont des titres."""
    annonce = brut.entetes
    if 1 <= annonce <= MAX_NIVEAUX_ENTETE and annonce < len(textes) and (
            brut.formel or all(_ressemble_entete(r) for r in textes[:annonce])):
        return annonce
    if len(textes) < 2 or not _ressemble_entete(textes[0]):
        return 0
    niveaux = 1
    if "" in textes[0]:                # coin vide ou groupe fusionné : d'autres niveaux peuvent suivre
        while (niveaux < min(MAX_NIVEAUX_ENTETE, len(textes) - 1) and _ressemble_entete(textes[niveaux])
               and any(textes[niveaux][1:])):
            niveaux += 1
    return niveaux


def _unite_entete(libelles) -> str:
    for libelle in libelles:
        trouve = _RE_UNITE_ENTETE.search(libelle)
        if trouve:
            unite = (trouve["u"] or trouve["v"]).replace("’", "'")
            return _UNITES_LONGUES.get(unite, unite)
    return ""


def _chemins(entetes: list, largeur: int, premiere_valeur: int) -> tuple:
    """Chemin d'en-tête de chaque colonne et origine des cellules d'en-tête fusionnées."""
    remplis, fusions = [list(rangee) for rangee in entetes], {}
    for niveau, rangee in enumerate(remplis[:-1]):         # un groupe s'étend sur les cellules vides à sa droite
        for col in range(max(premiere_valeur, 0) + 1, largeur):
            if not rangee[col] and rangee[col - 1]:
                rangee[col] = rangee[col - 1]
                fusions[niveau, col] = fusions.get((niveau, col - 1), (niveau, col - 1))
    chemins = []
    for col in range(largeur):
        chemin = []
        for rangee in remplis:
            if rangee[col] and (not chemin or chemin[-1] != rangee[col]):
                chemin.append(rangee[col])
        chemins.append(tuple(chemin))
    return chemins, fusions


def _nature_ligne(cle: str) -> tuple:
    if _RE_DETAIL.match(cle):
        return DETAIL, None
    if _RE_SOUS_TOTAL.match(cle):
        return SOUS_TOTAL, 1
    if _RE_GENERAL.match(cle):
        return TOTAL, 3
    if _RE_TOTAL.match(cle):
        return TOTAL, 2
    if _RE_SOLDE.match(cle) and not _RE_OUVERTURE.search(cle):
        return SOLDE, 2
    return POSTE, 0


def _compter(corps: list, nombres: list, largeur: int) -> tuple:
    """(cellules numériques, cellules textuelles, rang de la première colonne de valeurs) : les colonnes de tête,
    qui nomment la ligne, vont jusqu'à la première colonne chiffrée qui suit une colonne de texte."""
    numeriques = [sum(1 for rangee in nombres if rangee[col][0] is not None) for col in range(largeur)]
    textuels = [sum(1 for r, rangee in enumerate(corps) if rangee[col] and nombres[r][col][0] is None)
                for col in range(largeur)]
    texte_vu = False
    for col in range(largeur):
        if textuels[col] > numeriques[col]:
            texte_vu = True
        elif texte_vu and numeriques[col]:
            return numeriques, textuels, col
    return numeriques, textuels, largeur if texte_vu else 0


def _colonnes(chemins: list, comptes: tuple, nombres: list, unite_tableau: str) -> list:
    """Type de chaque colonne : libellé ou code en tête, puis valeur, total, solde ou texte."""
    numeriques, textuels, premiere = comptes
    mouvements = any(_RE_COL_DEBIT.match(_cle(c[-1])) or _RE_COL_CREDIT.match(_cle(c[-1])) or
                     _RE_COL_MOUVEMENT.match(_cle(c[-1])) for c in chemins[premiere:] if c)
    colonnes = []
    for col, chemin in enumerate(chemins):
        feuille = _cle(chemin[-1]) if chemin else ""
        pourcents = sum(1 for rangee in nombres if rangee[col][1] == "%")
        if col < premiere:
            nature, niveau = (LIBELLE if textuels[col] > numeriques[col] else CODE), None
        elif textuels[col] > numeriques[col]:
            nature, niveau = TEXTE, None
        elif _RE_COL_CODE.match(feuille):
            nature, niveau = CODE, None
        elif _RE_COL_SOLDE.match(feuille) and mouvements:
            nature, niveau = SOLDE, None
        elif _RE_COL_RATIO.match(feuille) or (2 * pourcents > numeriques[col] and not _RE_COL_PART.match(feuille)):
            nature, niveau = VALEUR, None                  # taux, variations : jamais sommés
        elif _RE_SOUS_TOTAL.match(feuille) or _RE_TOTAL.match(feuille):
            nature, niveau = TOTAL, (1 if _RE_SOUS_TOTAL.match(feuille) else 2)
        else:
            nature, niveau = VALEUR, 0
        unite = _unite_entete(chemin) or (unite_tableau if niveau is not None
                                          and not _RE_COL_QUANTITE.match(feuille) else "")
        colonnes.append(ColonneTableau(col, " > ".join(chemin) or f"Colonne {col + 1}", chemin, nature, niveau,
                                       unite))
    return colonnes



def _lignes_corps(corps: list, nombres: list, colonnes: list, entetes: int, sources: tuple) -> tuple:
    """Lignes typées du corps et origine des libellés hérités d'une cellule fusionnée verticalement."""
    tete = [c.col for c in colonnes if c.nature in (LIBELLE, CODE)]
    lignes, fusions, herites, precedent = [], {}, {}, None
    for rang, rangee in enumerate(corps):
        ligne = entetes + rang
        propres = [rangee[col] for col in tete if rangee[col]]
        parties = []
        for position, col in enumerate(tete):
            if rangee[col]:
                herites[col] = (ligne, rangee[col])
                parties.append(rangee[col])
            elif col in herites and colonnes[col].nature == LIBELLE and any(rangee[c] for c in tete[position + 1:]):
                fusions[ligne, col] = herites[col]         # cellule de groupe fusionnée vers le bas
                parties.append(herites[col][1])
        chiffree = any(nombres[rang][c.col][0] is not None for c in colonnes if c.nature not in (LIBELLE, CODE))
        nature, niveau = next((n for n in map(_nature_ligne, map(_cle, propres)) if n[0] != POSTE), (POSTE, 0))
        if not chiffree:
            nature, niveau = SECTION, None
        elif niveau == 2 and precedent is not None and precedent >= 2:
            niveau = precedent + 1                         # total posé juste après un total : total général
        precedent = niveau if niveau is not None else precedent
        lignes.append(LigneTableau(ligne, " > ".join(parties) or f"Ligne {rang + 1}", nature, niveau, sources[ligne]))
    return lignes, fusions


def _cellules_corps(corps: list, nettoyes: list, nombres: list, colonnes: list, entetes: int, fusions: dict) -> list:
    grille = []
    for rang, rangee in enumerate(corps):
        ligne, cellules = entetes + rang, []
        for col, brut in enumerate(rangee):
            texte, notes = nettoyes[rang][col]
            valeur, unite = nombres[rang][col]
            colonne = colonnes[col]
            if (ligne, col) in fusions:
                origine, herite = fusions[ligne, col]
                cellule = CelluleSpatiale(ligne, col, brut, role=FUSIONNEE, texte=herite, fusion=(origine, col))
            elif colonne.nature in (LIBELLE, CODE):
                cellule = CelluleSpatiale(ligne, col, brut, note_liee=" ; ".join(notes),
                                          role=LIBELLE if texte else VIDE, texte=texte)
            elif valeur is not None:
                cellule = CelluleSpatiale(ligne, col, brut, float(valeur), unite or colonne.unite,
                                          " ; ".join(notes), VALEUR, texte, exacte=valeur)
            else:
                vide = texte.lower() in _VIDES
                cellule = CelluleSpatiale(ligne, col, brut, note_liee=" ; ".join(notes),
                                          role=VIDE if vide else TEXTE, texte="" if vide else texte)
            cellules.append(cellule)
        grille.append(tuple(cellules))
    return grille


def _structurer(brut: _Brut, numero: int, titre: str, notes: dict) -> TableauStructure2D:
    """De la grille de textes à la topologie : en-têtes, colonnes et lignes typées, cellules, notes liées."""
    nettoyes = [[_nettoyer(cellule, notes) for cellule in rangee] for rangee in brut.rangees]
    textes = [[texte for texte, _ in rangee] for rangee in nettoyes]
    entetes = _nombre_entetes(brut, textes)
    corps = textes[entetes:]
    convention = _convention(cellule for rangee in corps for cellule in rangee)
    largeur = len(brut.rangees[0])
    nombres = [[_nombre(cellule, convention) for cellule in rangee] for rangee in corps]
    unite_tableau = _unite_entete([titre])
    comptes = _compter(corps, nombres, largeur)
    chemins, fusions_entete = _chemins(textes[:entetes], largeur, comptes[2]) if entetes else ([()] * largeur, {})
    colonnes = _colonnes(chemins, comptes, nombres, unite_tableau)
    lignes, fusions = _lignes_corps(corps, nombres, colonnes, entetes, brut.sources)
    grille = []
    for niveau in range(entetes):
        rangee = []
        for col in range(largeur):
            origine = fusions_entete.get((niveau, col))
            texte = textes[origine[0]][origine[1]] if origine else textes[niveau][col]
            rangee.append(CelluleSpatiale(niveau, col, brut.rangees[niveau][col],
                                          note_liee="" if origine else " ; ".join(nettoyes[niveau][col][1]),
                                          role=FUSIONNEE if origine else ENTETE if texte else VIDE, texte=texte,
                                          fusion=origine))
        grille.append(tuple(rangee))
    grille += _cellules_corps(brut.rangees[entetes:], nettoyes[entetes:], nombres, colonnes, entetes, fusions)
    lignes_entete = [LigneTableau(n, " | ".join(t for t in textes[n] if t), ENTETE, None, brut.sources[n])
                     for n in range(entetes)]
    titre_nu = _RE_UNITE_ENTETE.sub("", titre).strip() if unite_tableau else titre
    return TableauStructure2D(numero, titre_nu, brut.format, entetes, tuple(lignes_entete + lignes),
                              tuple(colonnes), tuple(grille), tuple(sorted(notes.items())), unite_tableau)


def extraire_tableaux(contenu_document: str) -> tuple:
    """Topologie 2D de chaque tableau du document, dans l'ordre de lecture."""
    lignes = contenu_document.splitlines()
    blocs = list(_blocs(lignes))
    tableaux, plancher = [], 0
    for rang, (nature, debut, fin) in enumerate(blocs):
        suivant = blocs[rang + 1][1] if rang + 1 < len(blocs) else len(lignes)
        brut = (_lire_markdown if nature == "markdown" else _lire_grille)(lignes, debut, fin)
        if brut is not None:
            if len(brut.rangees[0]) > MAX_COLONNES or len(brut.rangees) * len(brut.rangees[0]) > MAX_CELLULES:
                raise ErreurTableau(f"tableau trop volumineux (ligne {debut + 1}) : {MAX_COLONNES} colonnes et "
                                    f"{MAX_CELLULES} cellules au plus")
            tableaux.append(_structurer(brut, len(tableaux) + 1, _titre(lignes, debut, plancher),
                                        _notes(lignes, fin, suivant)))
        plancher = fin
    return tuple(tableaux)


# ---------------------------------------------------------------------------------------------- contraintes
def _composantes(niveaux: list, position: int) -> list:
    """Rangs sommés par le total placé en `position` : les postes libres et les totaux de rang inférieur qui le
    précèdent, jusqu'au premier total de rang égal ou supérieur. Un sous-total couvre les postes qu'il résume."""
    niveau, couvert, retenus = niveaux[position], 0, []
    for rang in range(position - 1, -1, -1):
        courant = niveaux[rang]
        if courant is None:
            continue
        if courant >= niveau:
            break
        if courant == 0:
            if not couvert:
                retenus.append(rang)
        elif courant >= couvert:
            retenus.append(rang)
            couvert = courant
    return retenus[::-1]


def _compatible(terme: CelluleSpatiale, total: CelluleSpatiale) -> bool:
    """Un terme entre dans un total de même unité ; un pourcentage n'entre que dans un total en pourcentage."""
    a, b = _unite_canonique(terme.unite), _unite_canonique(total.unite)
    return a == b or (a != "%" and b != "%" and not (a and b))


def _sommes(tableau: TableauStructure2D) -> list:
    """Lignes de total (somme verticale) puis colonnes de total (somme horizontale)."""
    entetes, contraintes = tableau.niveaux_entete, []
    niveaux_lignes = [ligne.niveau for ligne in tableau.lignes]
    niveaux_colonnes = [colonne.niveau for colonne in tableau.colonnes]
    tarifee = any(_RE_COL_PRIX.match(_cle(c.chemin[-1])) for c in tableau.colonnes if c.chemin)
    for ligne in tableau.lignes[entetes:]:
        if ligne.niveau:
            composantes = _composantes(niveaux_lignes, ligne.ligne)
            for colonne in tableau.colonnes:
                total = tableau.cellule(ligne.ligne, colonne.col)
                if colonne.niveau is None or total.exacte is None:
                    continue
                termes = tuple((rang, colonne.col, 1) for rang in composantes
                               if tableau.cellule(rang, colonne.col).exacte is not None
                               and _compatible(tableau.cellule(rang, colonne.col), total))
                if termes:
                    contraintes.append(ContrainteArithmetique(tableau.numero, TOTAL_LIGNE, (ligne.ligne, colonne.col),
                                                              termes))
    for colonne in tableau.colonnes:
        if not colonne.niveau or tarifee:                  # quantité × prix : la colonne Total n'est pas une somme
            continue
        composantes = _composantes(niveaux_colonnes, colonne.col)
        for ligne in tableau.lignes[entetes:]:
            total = tableau.cellule(ligne.ligne, colonne.col)
            if total.exacte is None:
                continue
            termes = tuple((ligne.ligne, col, 1) for col in composantes
                           if tableau.cellule(ligne.ligne, col).exacte is not None
                           and _compatible(tableau.cellule(ligne.ligne, col), total))
            if termes:
                contraintes.append(ContrainteArithmetique(tableau.numero, TOTAL_COLONNE, (ligne.ligne, colonne.col),
                                                          termes))
    return contraintes


def _colonne(tableau: TableauStructure2D, motif, depuis: int = 0) -> int | None:
    return next((c.col for c in tableau.colonnes[depuis:]
                 if c.chemin and c.nature in (VALEUR, TOTAL) and motif.match(_cle(c.chemin[-1]))), None)


def _produits(tableau: TableauStructure2D) -> list:
    """Quantité × prix unitaire = montant, sur chaque poste, si ces trois colonnes sont seules en cause."""
    quantite, prix = _colonne(tableau, _RE_COL_QUANTITE), _colonne(tableau, _RE_COL_PRIX)
    if quantite is None or prix is None:
        return []
    montant = _colonne(tableau, _RE_COL_PRODUIT, max(quantite, prix) + 1)
    intruses = [c.col for c in tableau.colonnes[min(quantite, prix):montant]
                if c.nature in (VALEUR, TOTAL) and c.col not in (quantite, prix)] if montant is not None else []
    if montant is None or intruses:
        return []
    return [ContrainteArithmetique(tableau.numero, PRODUIT_LIGNE, (ligne.ligne, montant),
                                   facteurs=((ligne.ligne, quantite), (ligne.ligne, prix)))
            for ligne in tableau.lignes[tableau.niveaux_entete:]
            if ligne.niveau == 0 and all(tableau.cellule(ligne.ligne, col).exacte is not None
                                         for col in (quantite, prix, montant))]


def _soldes(tableau: TableauStructure2D) -> list:
    """Solde progressif : chaque solde affiché vaut le précédent, plus les crédits, moins les débits."""
    solde = next((c.col for c in tableau.colonnes if c.nature == SOLDE), None)
    if solde is None:
        return []
    signes = {}
    for colonne in tableau.colonnes:
        feuille = _cle(colonne.chemin[-1]) if colonne.chemin else ""
        if colonne.nature == VALEUR and colonne.niveau == 0:
            if _RE_COL_DEBIT.match(feuille):
                signes[colonne.col] = -1
            elif _RE_COL_CREDIT.match(feuille) or _RE_COL_MOUVEMENT.match(feuille):
                signes[colonne.col] = 1
    contraintes, precedent, mouvements = [], None, []
    for ligne in tableau.lignes[tableau.niveaux_entete:]:
        if ligne.niveau == 0:
            mouvements += [(ligne.ligne, col, signe) for col, signe in signes.items()
                           if tableau.cellule(ligne.ligne, col).exacte is not None]
        if tableau.cellule(ligne.ligne, solde).exacte is None:
            continue
        if precedent is not None:
            contraintes.append(ContrainteArithmetique(tableau.numero, SOLDE_PROGRESSIF, (ligne.ligne, solde),
                                                      ((precedent, solde, 1), *mouvements)))
        precedent, mouvements = ligne.ligne, []
    return contraintes


def extraire_contraintes(tableau: TableauStructure2D) -> tuple:
    """Toutes les égalités que le tableau déclare, dans un ordre fixe."""
    return tuple(_sommes(tableau) + _produits(tableau) + _soldes(tableau))


# ---------------------------------------------------------------------------------------------- preuve Z3
_LOCAL = threading.local()


def _contexte():
    """Un contexte Z3 par fil : la création coûte quelques millisecondes, elle n'est payée qu'une fois."""
    contexte = getattr(_LOCAL, "contexte", None)
    if contexte is None:
        contexte = _LOCAL.contexte = z3.Context()
    return contexte


class _PreuveZ3:
    """Session de preuve : une variable réelle par cellule engagée, fixée à sa valeur exacte."""

    def __init__(self, valeurs: dict, tolerance: Fraction):
        self.ctx = _contexte()
        self.valeurs = valeurs                             # (tableau, ligne, col) -> Fraction
        self.tolerance = self._rationnel(tolerance)
        self.plancher = self._rationnel(-tolerance)
        self.requetes = 0
        self._constantes = {}
        self._reparateur = None

    def _rationnel(self, valeur: Fraction):
        return z3.RealVal(f"{valeur.numerator}/{valeur.denominator}", self.ctx)

    def _solveur(self):
        solveur = z3.SimpleSolver(ctx=self.ctx)            # cœur SMT incrémental : pas de tactique à amorcer
        solveur.set("timeout", DELAI_Z3_MS)
        return solveur

    def _juger(self, solveur):
        self.requetes += 1
        return solveur.check()

    def _borne(self, ecart):
        return z3.And(ecart >= self.plancher, ecart <= self.tolerance)

    def _constante(self, cle: tuple):
        if cle not in self._constantes:
            self._constantes[cle] = self._rationnel(self.valeurs[cle])
        return self._constantes[cle]

    def verifier(self, contraintes: tuple) -> list:
        """[(statut, écart exact)] par contrainte. UNSAT de la négation : tous les totaux sont prouvés."""
        variables = {cle: z3.Real(f"t{cle[0]}_l{cle[1]}_c{cle[2]}", self.ctx) for cle in self.valeurs}
        solveur = self._solveur()
        solveur.add(z3.And(*(variable == self._constante(cle) for cle, variable in variables.items())))
        ecarts = [k.ecart(lambda cellule, t=k.tableau: variables[t, *cellule], z3.Sum) for k in contraintes]
        if self._juger(solveur) != z3.sat:                 # délai dépassé : rien n'est prouvé, rien n'est accusé
            return [(INDETERMINE, None)] * len(contraintes)
        modele = solveur.model()
        mesures = [modele.eval(ecart, model_completion=True).as_fraction() for ecart in ecarts]
        bornes = [self._borne(ecart) for ecart in ecarts]
        solveur.push()
        solveur.add(z3.Not(z3.And(*bornes)))
        tout_prouve = self._juger(solveur) == z3.unsat
        solveur.pop()
        if tout_prouve:
            return [(PROUVE_Z3, mesure) for mesure in mesures]
        statuts = []
        for borne, mesure in zip(bornes, mesures):
            solveur.push()
            solveur.add(z3.Not(borne))
            resultat = self._juger(solveur)
            solveur.pop()
            statuts.append((PROUVE_Z3 if resultat == z3.unsat else ANOMALIE if resultat == z3.sat else INDETERMINE,
                            mesure))
        return statuts

    def reparer(self, cle: tuple, exacte: ContrainteArithmetique, autres: list) -> Fraction | None:
        """Valeur de la seule cellule `cle` qui annule l'écart de `exacte` en gardant `autres` dans la tolérance,
        ou None si Z3 prouve qu'il n'en existe pas."""
        libre = z3.Real("valeur_attendue", self.ctx)

        def valeur(cellule):
            courante = (cle[0], *cellule)
            return libre if courante == cle else self._constante(courante)

        if self._reparateur is None:
            self._reparateur = self._solveur()
        solveur = self._reparateur
        solveur.push()
        solveur.add(exacte.ecart(valeur, z3.Sum) == 0, *(self._borne(k.ecart(valeur, z3.Sum)) for k in autres))
        attendue = None
        if self._juger(solveur) == z3.sat:
            attendue = solveur.model().eval(libre, model_completion=True).as_fraction()
        solveur.pop()
        return attendue


def _groupes(violees: list, contraintes: tuple) -> list:
    """Contraintes violées regroupées quand elles partagent une cellule, dans l'ordre des contraintes."""
    groupes = []
    for rang in violees:
        cellules = {(contraintes[rang].tableau, *c) for c in contraintes[rang].cellules()}
        lies = [g for g in groupes if g[1] & cellules]
        for groupe in lies:
            groupes.remove(groupe)
            cellules |= groupe[1]
        groupes.append((sorted([rang, *(r for g in lies for r in g[0])]), cellules))
    return sorted(groupe[0] for groupe in groupes)


def _localiser(violees: list, contraintes: tuple, preuve: _PreuveZ3) -> dict:
    """rang de contrainte -> (localisation, cellules en cause, valeur attendue) par contrainte violée. Une
    requête Z3 par cellule commune au groupe : sa seule correction rétablit-elle toutes ses contraintes ?"""
    par_cellule = {}
    for rang, contrainte in enumerate(contraintes):
        for cellule in contrainte.cellules():
            par_cellule.setdefault((contrainte.tableau, *cellule), []).append(rang)
    verdicts = {}
    for groupe in _groupes(violees, contraintes):
        premiere = contraintes[groupe[0]]
        communes = [(premiere.tableau, *c) for c in premiere.cellules()
                    if all(c in contraintes[rang].cellules() for rang in groupe[1:])]
        total, candidats = (premiere.tableau, *premiere.total), []
        for cle in dict.fromkeys(communes):                # le total d'abord
            valeur = preuve.reparer(cle, premiere, [contraintes[r] for r in par_cellule[cle] if r != groupe[0]])
            if valeur is not None:
                candidats.append((cle, valeur))
                if len(candidats) == 2 and candidats[0][0] == total:
                    break                                  # le total et un poste : rien ne les départagera
        if len(candidats) == 1:
            verdict = (CELLULE_UNIQUE, (candidats[0][0],), candidats[0][1])
        elif not candidats:
            verdict = (ERREURS_MULTIPLES, (), None)
        elif candidats[0][0] == total:
            verdict = (TOTAL_PAR_DEFAUT, (), None)
        else:
            verdict = (POSTES_AMBIGUS, tuple(cle for cle, _ in candidats), None)
        verdicts.update(dict.fromkeys(groupe, verdict))
    return verdicts


# ------------------------------------------------------------------------------------------------- analyse
def _controle(tableau: TableauStructure2D, contrainte: ContrainteArithmetique, statut: str, ecart) -> dict:
    ligne, col = contrainte.total
    declare = tableau.cellule(ligne, col).exacte
    connu = ecart is not None
    return {"tableau": tableau.numero, "type": contrainte.type, "statut": statut, "ligne": ligne, "col": col,
            "libelle_ligne": tableau.lignes[ligne].libelle, "libelle_colonne": tableau.colonnes[col].libelle,
            "total_declare": _decimal(declare), "total_recalcule": _decimal(declare - ecart) if connu else None,
            "ecart": _decimal(ecart) if connu else None, "ecart_valeur": float(ecart) if connu else None,
            "composantes": [list(c) for c in contrainte.cellules()[1:]]}


def _anomalie(tableau: TableauStructure2D, controle: dict, localisation: tuple) -> dict:
    nature, cles, attendue = localisation
    cellules = [[cle[1], cle[2]] for cle in cles] or [[controle["ligne"], controle["col"]]]
    correction = None
    if nature == CELLULE_UNIQUE:
        ligne, col = cellules[0]
        correction = {"ligne": ligne, "col": col, "valeur_declaree": _decimal(tableau.cellule(ligne, col).exacte),
                      "valeur_attendue": _decimal(attendue)}
    lieu = {CELLULE_UNIQUE: f"cellule falsifiée {tuple(cellules[0])}, valeur attendue "
                            f"{correction['valeur_attendue'] if correction else ''}",
            TOTAL_PAR_DEFAUT: "total déclaré incriminé, aucune cellule ne se distingue",
            POSTES_AMBIGUS: "total confirmé par une autre contrainte, l'un des postes "
                            f"{', '.join(str(tuple(c)) for c in cellules)} est en cause",
            ERREURS_MULTIPLES: "plusieurs erreurs se croisent, aucune correction d'une seule cellule ne "
                               "suffit"}[nature]
    return {**controle, "code": ANOMALIE, "titre": tableau.titre, "localisation": nature,
            "cellules_incriminees": cellules, "correction": correction,
            "message": (f"{ANOMALIE} : tableau {tableau.nom}, ligne « {controle['libelle_ligne']} », colonne "
                        f"« {controle['libelle_colonne']} » : total déclaré {controle['total_declare']}, total "
                        f"recalculé {controle['total_recalcule']}, écart {controle['ecart']} ; {lieu}")}


@dataclass(frozen=True)
class AnalyseTableaux:
    """Résultat complet : topologie, contrôles arithmétiques, anomalies, verdict et scellé."""

    tableaux: tuple
    controles: tuple
    anomalies: tuple
    verdict: str
    tolerance_arrondi: float
    document_sha256: str
    requetes_z3: int
    latence_ms: float = 0.0

    def passages(self) -> list:
        return generer_passages_certifies(self)

    def corps(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "tokens_cloud": 0, "document_sha256": self.document_sha256,
                "verdict_arithmetique_z3": self.verdict, "tolerance_arrondi": self.tolerance_arrondi,
                "nombre_tableaux": len(self.tableaux),
                "nombre_cellules": sum(t.nb_lignes * t.nb_colonnes for t in self.tableaux),
                "nombre_controles": len(self.controles), "nombre_anomalies": len(self.anomalies),
                "tableaux": [t.vers_dict() for t in self.tableaux], "controles": list(self.controles),
                "anomalies": list(self.anomalies), "passages": self.passages(),
                "verification_z3": {"solveur": "z3", "version": z3.get_version_string(),
                                    "requetes": self.requetes_z3}}

    def vers_dict(self) -> dict:
        corps = self.corps()
        return {**corps, "certificat": _certificat(corps), "latence_ms": self.latence_ms,
                "budget_latence_ms": BUDGET_LATENCE_MS}


def _certificat(corps: dict) -> dict:
    scelle = {cle: valeur for cle, valeur in corps.items() if cle not in HORS_SCELLE}
    return {"algorithme": "SHA-256", "empreinte_sha256": hashlib.sha256(_canonique(scelle)).hexdigest(),
            "document_sha256": corps["document_sha256"], "verdict_arithmetique_z3": corps["verdict_arithmetique_z3"],
            "nombre_controles": corps["nombre_controles"], "nombre_anomalies": corps["nombre_anomalies"]}


def verifier_certificat(analyse: dict) -> bool:
    """Rejoue le scellé : faux si un champ scellé ou le certificat lui-même a été modifié."""
    try:
        return analyse["certificat"] == _certificat(analyse)
    except (KeyError, TypeError, ValueError):
        return False


def _tolerance(valeur) -> Fraction:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not math.isfinite(valeur) or valeur < 0:
        raise ErreurTableau("tolerance_arrondi : un nombre fini, positif ou nul, est attendu")
    return Fraction(Decimal(str(valeur)))


class ParseurTableauxZ3:
    """Lit les tableaux d'un document, prouve leurs totaux par Z3 et localise les anomalies."""

    def __init__(self, tolerance_arrondi: float = TOLERANCE_DEFAUT):
        self.tolerance = _tolerance(tolerance_arrondi)
        self.tolerance_arrondi = float(tolerance_arrondi)

    def analyser(self, contenu_document: str) -> AnalyseTableaux:
        debut = time.perf_counter()
        if not isinstance(contenu_document, str):
            raise ErreurTableau("contenu_document : un texte est attendu")
        if not contenu_document.strip():
            raise ErreurTableau("contenu_document vide")
        if len(contenu_document) > MAX_CARACTERES:
            raise ErreurTableau(f"document trop volumineux : {len(contenu_document)} caractères, "
                                f"{MAX_CARACTERES} au plus")
        tableaux = extraire_tableaux(contenu_document)
        par_numero = {tableau.numero: tableau for tableau in tableaux}
        contraintes = tuple(k for tableau in tableaux for k in extraire_contraintes(tableau))
        valeurs = {(k.tableau, *c): par_numero[k.tableau].cellule(*c).exacte for k in contraintes
                   for c in k.cellules()}
        controles, anomalies, requetes = [], [], 0
        if contraintes:
            preuve = _PreuveZ3(valeurs, self.tolerance)
            statuts = preuve.verifier(contraintes)
            violees = [rang for rang, (statut, _) in enumerate(statuts) if statut == ANOMALIE]
            lieux = _localiser(violees, contraintes, preuve) if violees else {}
            for rang, (contrainte, (statut, ecart)) in enumerate(zip(contraintes, statuts)):
                controles.append(_controle(par_numero[contrainte.tableau], contrainte, statut, ecart))
                if statut == ANOMALIE:
                    anomalies.append(_anomalie(par_numero[contrainte.tableau], controles[-1], lieux[rang]))
            requetes = preuve.requetes
        natures = {controle["statut"] for controle in controles}
        verdict = (SANS_TABLEAU if not tableaux else SANS_TOTAL if not controles else ANOMALIE if anomalies
                   else INDETERMINE if INDETERMINE in natures else PROUVE)
        return AnalyseTableaux(tableaux, tuple(controles), tuple(anomalies), verdict, self.tolerance_arrondi,
                               hashlib.sha256(contenu_document.encode("utf-8")).hexdigest(), requetes,
                               round((time.perf_counter() - debut) * 1000, 3))


# ------------------------------------------------------------------------------------------------ passages
_MENTIONS = {SOUS_TOTAL: "Sous-total", SOLDE: "Solde", TOTAL: "Total"}


def _mention(tableau: TableauStructure2D, cellule: CelluleSpatiale, controles: list, anomalies: list) -> tuple:
    """(statut du passage, mention entre parenthèses) d'une cellule chiffrée."""
    corrige = next((a["correction"] for a in anomalies if a["correction"]
                    and (a["correction"]["ligne"], a["correction"]["col"]) == (cellule.ligne, cellule.col)), None)
    viole = next((c for c in controles if c["statut"] == ANOMALIE), None)
    if corrige:
        attendue = _afficher(Fraction(corrige["valeur_attendue"]))
        return ANOMALIE, f"{ANOMALIE} : cellule falsifiée, valeur attendue {attendue}"
    if viole:
        return ANOMALIE, (f"{ANOMALIE} : écart de {_afficher(Fraction(viole['ecart']), signe=True)}, total "
                          f"recalculé {_afficher(Fraction(viole['total_recalcule']))}")
    if not controles:
        return POSTE, ""
    if any(c["statut"] == INDETERMINE for c in controles):
        return INDETERMINE, "Total non prouvé : délai Z3 dépassé"
    if all(c["type"] == PRODUIT_LIGNE for c in controles):
        return VERIFIE_Z3, "Montant vérifié Z3 : quantité × prix unitaire"
    nature = tableau.lignes[cellule.ligne].nature
    solde = nature == SOLDE or any(c["type"] == SOLDE_PROGRESSIF for c in controles)
    return VERIFIE_Z3, f"{'Solde' if solde else _MENTIONS.get(nature, 'Total')} vérifié Z3"


def _passages_tableau(tableau: TableauStructure2D, controles: dict, anomalies: list) -> list:
    passages = []
    notes_colonnes = [" ; ".join(tableau.cellule(n, c.col).note_liee for n in range(tableau.niveaux_entete)
                                 if tableau.cellule(n, c.col).note_liee) for c in tableau.colonnes]
    for ligne in tableau.lignes[tableau.niveaux_entete:]:
        notes_ligne = " ; ".join(c.note_liee for c in tableau.cellules[ligne.ligne]
                                 if c.role == LIBELLE and c.note_liee)
        for cellule in tableau.cellules[ligne.ligne]:
            if cellule.role not in (VALEUR, TEXTE):
                continue
            statut, mention = TEXTE, ""
            valeur = cellule.texte
            if cellule.role == VALEUR:
                statut, mention = _mention(tableau, cellule, controles.get((ligne.ligne, cellule.col), []), anomalies)
                if cellule.unite and cellule.unite not in valeur:
                    valeur = f"{valeur} {cellule.unite}"
            suffixes = [mention, f"Note : {cellule.note_liee}" if cellule.note_liee else "",
                        f"Note de ligne : {notes_ligne}" if notes_ligne else "",
                        f"Note de colonne : {notes_colonnes[cellule.col]}" if notes_colonnes[cellule.col] else ""]
            texte = (f"[Tableau {tableau.nom} | Ligne: {ligne.libelle} | Colonne: "
                     f"{tableau.colonnes[cellule.col].libelle}] = {valeur}"
                     + "".join(f" ({suffixe})" for suffixe in suffixes if suffixe))
            passages.append({"texte": texte, "source": f"tableau:{tableau.nom}#L{ligne.ligne}C{cellule.col}",
                             "tableau": tableau.numero, "ligne": ligne.ligne, "col": cellule.col,
                             "libelle_ligne": ligne.libelle,
                             "libelle_colonne": tableau.colonnes[cellule.col].libelle, "statut": statut})
    return passages


def generer_passages_certifies(analyse, tolerance_arrondi: float = TOLERANCE_DEFAUT) -> list:
    """Une phrase autonome par cellule renseignée : « [Tableau T | Ligne: L | Colonne: C] = valeur (mention) ».
    `analyse` : une `AnalyseTableaux` ou le texte du document. Chaque passage est un objet « texte » et
    « source » que `MoteurRAGRetrocausalCertifie.auditer` reçoit tel quel dans `documents`."""
    if not isinstance(analyse, AnalyseTableaux):
        analyse = ParseurTableauxZ3(tolerance_arrondi).analyser(analyse)
    passages = []
    for tableau in analyse.tableaux:
        controles = {}
        for controle in analyse.controles:
            if controle["tableau"] == tableau.numero:
                controles.setdefault((controle["ligne"], controle["col"]), []).append(controle)
        passages += _passages_tableau(tableau, controles,
                                      [a for a in analyse.anomalies if a["tableau"] == tableau.numero])
    return passages


def documents_certifies(analyse, tolerance_arrondi: float = TOLERANCE_DEFAUT) -> list:
    """Un document par tableau, ses passages réunis ligne à ligne : la forme compacte pour l'étape 57, qui
    borne le nombre de documents d'un audit."""
    documents = {}
    for passage in generer_passages_certifies(analyse, tolerance_arrondi):
        documents.setdefault(passage["source"].split("#")[0], []).append(passage["texte"])
    return [{"source": source, "texte": "\n".join(textes)} for source, textes in documents.items()]


def _mots(texte: str) -> set:
    """Mots de comparaison d'un libellé ou d'une requête : sans accents, sans marque du pluriel, sans mots vides."""
    return {mot.rstrip("sx") or mot for mot in _RE_MOT.findall(_cle(texte))} - _MOTS_VIDES


def selectionner_passages(passages: list, requete: str, maximum: int = 4) -> list:
    """Passages que la requête désigne : ceux dont la ligne et la colonne portent le plus de ses mots, puis, à
    égalité, ceux dont les libellés sont le mieux couverts (« Total actif » avant « Sous-total actif circulant »
    pour « le total de l'actif »). Rend les ex æquo du premier rang, `maximum` au plus ; aucun mot commun : []."""
    demandes, notes = _mots(requete), []
    for rang, passage in enumerate(passages):
        libelles = _mots(passage["libelle_ligne"]) | _mots(passage["libelle_colonne"])
        touches = len(libelles & demandes)
        if touches:
            notes.append((-touches, -touches / len(libelles), rang))
    notes.sort()
    return [passages[rang] for touches, couverture, rang in notes if (touches, couverture) == notes[0][:2]][:maximum]


def analyser_tableau_z3(contenu_document: str, tolerance_arrondi: float = TOLERANCE_DEFAUT) -> dict:
    """Forme JSON de l'analyse : c'est la sortie de l'outil MCP `analyser_tableau_z3`."""
    return ParseurTableauxZ3(tolerance_arrondi).analyser(contenu_document).vers_dict()


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description="Parseur topologique de tableaux et vérification "
                                                    "arithmétique Z3 (étape 58, v1.47).")
    analyseur.add_argument("--fichier", help="document à lire (défaut : entrée standard)")
    analyseur.add_argument("--tolerance", type=float, default=TOLERANCE_DEFAUT, help="tolérance d'arrondi")
    analyseur.add_argument("--passages", action="store_true", help="n'affiche que les passages certifiés")
    options = analyseur.parse_args(argv)
    contenu = Path(options.fichier).read_text(encoding="utf-8") if options.fichier else sys.stdin.read()
    try:
        analyse = ParseurTableauxZ3(options.tolerance).analyser(contenu)
    except ErreurTableau as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    if options.passages:
        print("\n".join(passage["texte"] for passage in analyse.passages()))
    else:
        print(json.dumps(analyse.vers_dict(), ensure_ascii=False, indent=2))
    return 1 if analyse.verdict == ANOMALIE else 0


if __name__ == "__main__":
    sys.exit(main())
