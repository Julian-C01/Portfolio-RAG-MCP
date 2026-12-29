"""Indexeur multimodal : tableaux, schémas et OCR structuré, prouvés par Z3 (étape 113).

Trois classes, une par responsabilité :

* ``ParseurDocumentStructure`` ramène un document à des blocs canoniques : tableaux (Markdown, CSV, grilles
  encadrées ou alignées, lignes « libellé : montant »), schémas (Mermaid, ASCII), titres et paragraphes.
* ``ValidateurArithmetiqueZ3`` traduit les tableaux en contraintes exactes et cherche, quand l'une d'elles est
  fausse, la cellule dont la seule correction rétablit toutes les autres.
* ``IndexeurMultimodalSouverain`` indexe blocs et cellules en mémoire, sans réseau ni modèle.

Règles de prudence :

* Le bruit OCR n'est corrigé que là où un nombre ou une date est attendu. Dans le récit, il faut un contexte
  sans équivoque (devise, pourcentage, date valide) ; un code, une référence ou un bloc de code reste intact.
* Une cellule n'est dite PROUVEE que si elle est la seule explication possible. Sinon les suspects sont tous
  listés : sans redondance dans le document, l'arithmétique ne peut pas désigner un coupable.
* ``1.234`` et ``1,234`` sont lus 1234 (séparateur de milliers) et marqués ``ambigu``.
* Un relevé qui porte une colonne « Solde » n'a pas à équilibrer débit et crédit : l'égalité n'y est pas posée.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import date
from decimal import Decimal
from fractions import Fraction
from itertools import combinations

import z3

VERSION = "2.3.0"
MAX_CARACTERES = 1_000_000
MAX_COMBINAISONS = 4_000
MAX_CHIFFRES = 40  # au-delà, ce n'est plus un montant
DELAI_Z3_MS = 2_000

COHERENT, ANOMALIE = "COHERENT_Z3", "ANOMALIE_Z3"
INCOMPLET, SANS_CONTRAINTE = "INCOMPLET_Z3", "SANS_CONTRAINTE"
PROUVEE, PROBABLE = "CELLULE_PROUVEE", "PROBABLE_OCR"
AMBIGUE, MULTIPLE = "AMBIGUE", "ERREURS_MULTIPLES"

SOMME, HT_TVA_TTC, TAUX_TVA = "SOMME_LIGNES", "HT_TVA_TTC", "TAUX_TVA"
SOMME_TVA, PRODUIT, NET = "SOMME_TVA", "PRODUIT_LIGNE", "NET_A_PAYER"
DEBIT_CREDIT, ACTIF_PASSIF = "DEBIT_CREDIT", "ACTIF_PASSIF"


class ErreurDocument(ValueError):
    """Document refusé avant analyse (type ou taille)."""


# --------------------------------------------------------------------------- normalisation et bruit OCR

_ESPACES = str.maketrans(dict.fromkeys("\u00a0\u202f\u2009\u2007", " "))
_CONFUSIONS = str.maketrans("OoQDlIi|!ZzSsBG", "000011111225586")
_CONFUSIONS_RECIT = str.maketrans("OoIlSBZ", "0011582")
_C = "0-9OoIlSBZ"
_MOIS = ("janvier|février|fevrier|mars|avril|mai|juin|juillet|août|aout|septembre|octobre|novembre|"
         "décembre|decembre")
_ENTIER_BRUITE = rf"(?:[{_C}]{{1,3}}(?:[ \u00a0\u202f.,][{_C}]{{3}}){{1,6}}|[{_C}]+)"
_RE_MONTANT_RECIT = re.compile(
    rf"(?<![\w.,/])(?P<e>{_ENTIER_BRUITE})(?P<d> ?[.,][{_C}]{{1,2}})?"
    r"(?P<u>[ \u00a0\u202f]?(?:[kM]?€|EUR\b|euros?\b|\$|£|%))")
_RE_DECIMAL_RECIT = re.compile(r"(?<![\w.,/])\d[\dOo]*,[\dOo]{2}(?![\w,/]|\.\w)")
_RE_DATE_RECIT = re.compile(rf"(?<![\w/.-])([{_C}]{{1,2}})([/.-])([{_C}]{{1,2}})\2([{_C}]{{4}})(?![\w/-]|\.\w)")
_RE_ISO_RECIT = re.compile(rf"(?<![\w/.-])([{_C}]{{4}})-([{_C}]{{2}})-([{_C}]{{2}})(?![\w/-]|\.\w)")
_RE_MOIS_RECIT = re.compile(rf"(?<!\w)([{_C}]{{1,2}})( (?:{_MOIS}) )([{_C}]{{4}})(?!\w)", re.IGNORECASE)
_RE_AN_RECIT = re.compile(rf"(?<!\w)((?i:en|exercice|année|annee|depuis|fin) )([12][{_C}]{{3}})(?!\w)")

_DEVISE = r"k€|M€|€|EUR|euros?|\$|USD|£|GBP|CHF|%"
_RE_UNITE_FIN = re.compile(rf"\s*({_DEVISE})$", re.IGNORECASE)
_RE_UNITE_DEBUT = re.compile(r"^(€|\$|£|EUR|USD|GBP|CHF)\s*", re.IGNORECASE)
_RE_UNITE_MESURE = re.compile(r"^([+-]?\d[\d ]*(?:[.,]\d+)?)\s+(kg|g|h|j|jours?|heures?|mois|ans?|u|pcs?|m|m²|km|kWh)$")
_RE_UNITE_QTE = re.compile(r"^([+-]?\d[\d ]*(?:[.,]\d+)?)\s*([A-Za-zµ²³]+)$")
_RE_STRICT = re.compile(r"\d{1,3}(?: \d{3})+(?:[.,]\d+)?|\d{1,3}(?:\.\d{3})+(?:,\d+)?|\d{1,3}(?:,\d{3})+(?:\.\d+)?"
                        r"|\d{1,3}(?:'\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?")
_UNITES = {"eur": "€", "euro": "€", "euros": "€", "usd": "$", "gbp": "£", "chf": "CHF", "k€": "k€", "m€": "M€"}
_FACTEURS = {"k€": 1000, "M€": 1_000_000}
_VIDES = frozenset({"", "-", "--", "—", "–", "n/a", "na", "nd", "néant", "neant", "..."})


@dataclass(frozen=True, slots=True)
class Correction:
    """Une correction OCR : ce qui était lu, ce qui est retenu, et où."""

    avant: str
    apres: str
    position: int = 0


@dataclass(frozen=True, slots=True)
class Nombre:
    valeur: Decimal
    decimales: int
    unite: str = ""
    corrige: bool = False
    ambigu: bool = False

    @property
    def facteur(self) -> int:
        return _FACTEURS.get(self.unite, 1)


def normaliser(texte: str) -> str:
    """Forme de comparaison : sans accent ni casse ni ponctuation, « T0TAL » relu « total »."""
    plat = "".join(c for c in unicodedata.normalize("NFKD", texte) if not unicodedata.combining(c)).casefold()
    plat = re.sub(r"(?<=[a-z])0(?=[a-z])", "o", plat)
    plat = re.sub(r"(?<=[a-z]{3})1(?![a-z0-9])", "l", plat)
    return re.sub(r"[^a-z0-9%]+", " ", plat).strip()


def analyser_nombre(texte: str, ocr: bool = False, quantite: bool = False) -> Nombre | None:
    """Lit un nombre isolé. ``ocr`` autorise la réparation des confusions ; sans lui, rien n'est deviné."""
    s = texte.translate(_ESPACES).strip().replace("−", "-").replace("–", "-")
    unite = ""
    if trouve := _RE_UNITE_FIN.search(s):
        unite, s = trouve[1], s[:trouve.start()]
    elif trouve := _RE_UNITE_DEBUT.match(s):
        unite, s = trouve[1], s[trouve.end():]
    elif trouve := (_RE_UNITE_QTE if quantite else _RE_UNITE_MESURE).match(s):
        if not (quantite and trouve[2] in ("O", "o", "S", "B")):
            unite, s = trouve[2], trouve[1]
    unite = _UNITES.get(unite.casefold(), unite)
    signe = 1
    s = s.strip()
    if s.startswith("(") and s.endswith(")"):
        signe, s = -1, s[1:-1].strip()
    elif s.startswith("-"):
        signe, s = -1, s[1:].strip()
    elif s.endswith("-"):
        signe, s = -1, s[:-1].strip()
    elif s.startswith("+"):
        s = s[1:].strip()
    if not s or len(s) > MAX_CHIFFRES:
        return None
    corrige = not _RE_STRICT.fullmatch(s)
    if corrige:
        if not ocr or not (any(c.isdigit() for c in s) or re.fullmatch(r"[Oo]\s?[.,]\s?[Oo]{2}", s)):
            return None
        s = re.sub(r"\s*([.,;])\s*", r"\1", s.translate(_CONFUSIONS))
        s = re.sub(r";(?=\d{2}$)", ",", s)
        if not re.fullmatch(r"\d[\d .,']*", s) or not s[-1].isdigit():
            return None
        # Sans partie décimale, deux groupes irréguliers peuvent être deux nombres : on s'abstient.
        if " " in s and not re.search(r"[.,]\d{1,2}$", s) and not _RE_STRICT.fullmatch(s):
            return None
    s = re.sub(r"[ ']", "", s)
    morceaux = re.split(r"[.,]", s)
    separateurs = re.findall(r"[.,]", s)
    ambigu = False
    if not separateurs:
        entier, decimales = s, ""
    else:
        dernier = morceaux[-1]
        milliers = (len(dernier) == 3 and len(set(separateurs)) == 1 and len(morceaux[0]) <= 3
                    and morceaux[0].strip("0") != "")
        if milliers:
            ambigu = len(separateurs) == 1
            groupes, decimales = morceaux, ""
        else:
            groupes, decimales = morceaux[:-1], dernier
        if len(groupes) > 1 and (len(groupes[0]) > 3 or any(len(g) != 3 for g in groupes[1:])):
            return None
        entier = "".join(groupes)
    if not entier.isdecimal() or (decimales and not decimales.isdecimal()):
        return None
    valeur = signe * Decimal(f"{entier}.{decimales}" if decimales else entier)
    return Nombre(valeur, len(decimales), unite, corrige, ambigu)


def analyser_date(texte: str) -> tuple[str, str] | None:
    """(texte réparé, date ISO) pour une date isolée, au format français ou ISO ; None si le calendrier la refuse."""
    s = re.sub(r"\s+", "", texte.translate(_ESPACES).strip().translate(_CONFUSIONS))
    if trouve := re.fullmatch(r"(\d{1,2})([/.-])(\d{1,2})\2(\d{4}|\d{2})", s):
        jour, mois, an = int(trouve[1]), int(trouve[3]), int(trouve[4])
        an += 2000 if len(trouve[4]) == 2 else 0
    elif trouve := re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", s):
        an, mois, jour = int(trouve[1]), int(trouve[2]), int(trouve[3])
    else:
        return None
    try:
        return (s, date(an, mois, jour).isoformat()) if 1900 <= an <= 2100 else None
    except ValueError:
        return None


def _chiffres(texte: str) -> int:
    return sum(c.isdigit() for c in texte)


def nettoyer_recit(texte: str) -> tuple[str, tuple[Correction, ...]]:
    """Répare montants et dates dans un texte courant, sans toucher aux mots, codes ou références."""
    corrections: list[Correction] = []

    def noter(trouve: re.Match, apres: str) -> str:
        if apres != trouve[0]:
            corrections.append(Correction(trouve[0], apres, trouve.start()))
        return apres

    def montant(trouve: re.Match) -> str:
        entier, decimales = trouve["e"], trouve["d"] or ""
        parties = re.split(r"([ \u00a0\u202f.,])", entier)
        groupes = parties[::2]
        # « Il 5OO € » : le mot « Il » ressemble à 11, seul le groupe qui porte un vrai chiffre compte.
        debut = next((i for i, g in enumerate(groupes) if _chiffres(g)), None)
        if debut is None:
            if entier not in ("O", "o") or not _chiffres(decimales):
                return trouve[0]
            debut = 0
        if any(not _chiffres(g) and g.strip("Oo") for g in groupes[debut + 1:]):
            return trouve[0]
        tete, queue = "".join(parties[:2 * debut]), "".join(parties[2 * debut:])
        return noter(trouve, tete + (queue + decimales.lstrip(" ")).translate(_CONFUSIONS_RECIT) + trouve["u"])

    def jour_chiffre(trouve: re.Match) -> str:
        if max(_chiffres(g) for g in trouve.groups() if len(g) == 4) < 2:
            return trouve[0]
        apres = trouve[0].translate(_CONFUSIONS_RECIT)
        return noter(trouve, apres) if analyser_date(apres) else trouve[0]

    def jour_lettre(trouve: re.Match) -> str:
        jour, mois, an = trouve.groups()
        if _chiffres(an) >= 2:
            an = an.translate(_CONFUSIONS_RECIT)
        if _chiffres(jour) and 1 <= int(jour.translate(_CONFUSIONS_RECIT)) <= 31:
            jour = jour.translate(_CONFUSIONS_RECIT)
        return noter(trouve, jour + mois + an)

    def annee(trouve: re.Match) -> str:
        an = trouve[2].translate(_CONFUSIONS_RECIT)
        valable = _chiffres(trouve[2]) >= 2 and 1900 <= int(an) <= 2100
        return noter(trouve, trouve[1] + an) if valable else trouve[0]

    for motif, remplacer in ((_RE_DATE_RECIT, jour_chiffre), (_RE_ISO_RECIT, jour_chiffre),
                             (_RE_MOIS_RECIT, jour_lettre), (_RE_AN_RECIT, annee), (_RE_MONTANT_RECIT, montant),
                             (_RE_DECIMAL_RECIT, lambda t: noter(t, t[0].translate(_CONFUSIONS_RECIT)))):
        texte = motif.sub(remplacer, texte)
    return texte, tuple(corrections)


# --------------------------------------------------------------------------- format canonique


@dataclass(frozen=True, slots=True)
class Cellule:
    """Cellule canonique ; ``ligne`` et ``colonne`` comptent à partir de 1, en-tête exclu."""

    ligne: int
    colonne: int
    brut: str
    texte: str
    nature: str  # vide, texte, code, date, montant, nombre, taux, illisible
    valeur: Decimal | None = None
    decimales: int = 0
    unite: str = ""
    facteur: int = 1
    date_iso: str = ""
    corrigee: bool = False
    ambigu: bool = False

    @property
    def adresse(self) -> str:
        return f"L{self.ligne}C{self.colonne}"


@dataclass(frozen=True, slots=True)
class Tableau:
    identifiant: str
    format: str  # markdown, csv, grille, aligne, cles_valeurs
    entetes: tuple[str, ...]
    roles: tuple[str, ...]
    lignes: tuple[tuple[Cellule, ...], ...]
    ligne_source: int
    section: str = ""
    legende: str = ""
    type: str = "tableau"

    def cellule(self, ligne: int, colonne: int) -> Cellule:
        return self.lignes[ligne - 1][colonne - 1]

    def libelle(self, ligne: int) -> str:
        """Libellé de la ligne : premier texte, ou un « Total » rangé dans une colonne de codes."""
        for c in self.lignes[ligne - 1]:
            if c.nature == "texte" or (c.nature == "code" and _role_ligne(c.texte) != "poste"):
                return c.texte
        return ""

    def en_markdown(self) -> str:
        def rang(valeurs: Iterable[str]) -> str:
            return "| " + " | ".join(v.replace("|", "\\|") for v in valeurs) + " |"
        return "\n".join([rang(self.entetes), rang("---" for _ in self.entetes),
                          *(rang(c.texte for c in ligne) for ligne in self.lignes)])


@dataclass(frozen=True, slots=True)
class Lien:
    source: str
    cible: str
    libelle: str = ""


@dataclass(frozen=True, slots=True)
class Schema:
    identifiant: str
    format: str  # mermaid, ascii
    genre: str
    noeuds: tuple[tuple[str, str], ...]  # (clé, libellé)
    liens: tuple[Lien, ...]  # extrémités exprimées par leur libellé
    texte: str
    ligne_source: int
    section: str = ""
    legende: str = ""
    type: str = "schema"


@dataclass(frozen=True, slots=True)
class Paragraphe:
    identifiant: str
    brut: str
    texte: str
    ligne_source: int
    section: str = ""
    corrections: tuple[Correction, ...] = ()
    type: str = "paragraphe"  # paragraphe, titre, code
    legende: str = ""


Bloc = Tableau | Schema | Paragraphe


@dataclass(frozen=True, slots=True)
class DocumentStructure:
    source: str
    blocs: tuple[Bloc, ...]
    empreinte: str

    @property
    def tableaux(self) -> tuple[Tableau, ...]:
        return tuple(b for b in self.blocs if isinstance(b, Tableau))

    @property
    def schemas(self) -> tuple[Schema, ...]:
        return tuple(b for b in self.blocs if isinstance(b, Schema))

    @property
    def paragraphes(self) -> tuple[Paragraphe, ...]:
        return tuple(b for b in self.blocs if isinstance(b, Paragraphe))


# --------------------------------------------------------------------------- rôles des colonnes et des lignes

_ROLES_COLONNE = tuple((role, re.compile(motif)) for role, motif in (
    ("code", r"^(?:ref|reference|code|compte|numero|num|no|id|identifiant|siret|siren|annee|exercice|piece|facture"
             r"|iban|ligne|rang)$|^(?:n|no|numero|code|ref) (?:de )?[a-z]\w+$"),
    ("date", r"\bdate\b|\becheance\b"),
    ("debit", r"\bdebit"), ("credit", r"\bcredit"), ("solde", r"^solde|^balance"),
    ("remise", r"\bremise\b|\bdiscount\b|\brabais\b"),
    ("taux", r"\btaux\b|% ?(?:de )?tva|\btva (?:en )?%|\bvat (?:rate|%)"),
    ("ratio", r"\bvariation|\bevolution|\becart|\bpart\b|\bratio|\bmoyenne|%"),
    ("qte", r"\bqte|\bquantite|\bqty\b|\bquantity\b|^nombre|^nb\b"),
    ("pu", r"\bp ?u\b|\bunitaire\b|\bunit price\b|^prix$|^price$|^tarif"),
    ("ttc", r"\bttc\b|toutes taxes"), ("ht", r"\bht\b|hors taxe"), ("tva", r"\btva\b|\bt v a\b|\bvat\b"),
    ("montant", r"\bmontant|\btotal|\bamount|\bsomme\b|\bvaleur\b|\bbudget\b|\brealise\b|^(?:exercice )?n(?: 1)?$"
                r"|^(?:exercice )?(?:19|20)\d\d$"),
))
_SOMMABLES = frozenset({"ht", "tva", "ttc", "montant", "debit", "credit", "qte", "nombre"})
_ROLES_LIGNE = tuple((role, re.compile(motif)) for role, motif in (
    ("detail", r"^dont\b|^base (?:ht|tva|taxable|imposable)"),
    ("sous_total", r"^sous tota(?:l|ux)\b|^s total\b|^sub ?total\b"),
    ("net", r"^(?:net|reste|solde|total|montant) (?:a payer|du\b|due\b)|^(?:amount|balance) due\b"),
    ("tva", r"^(?:(?:total|montant)(?: de la| de)? )?(?:tva|t v a|vat)\b"),
    ("ttc", r"^(?:total|montant|net|somme)\b.*\b(?:ttc|toutes taxes)\b|^ttc\b"),
    ("ht", r"^(?:total|montant|net|somme)\b.*\b(?:ht|hors taxes?)\b|^(?:ht|hors taxes?)$"),
    ("general", r"^(?:total general|grand total|total bilan)\b"),
    ("total", r"^(?:total|totaux|somme|cumul)\b"),
))
_RE_REMISE = re.compile(r"^(?:remise|rabais|ristourne|escompte|discount)\b")
_RE_ACOMPTE = re.compile(r"^(?:acompte|avoir|deja (?:regle|verse|paye)|deposit|paid)")
_RE_TAUX = re.compile(r"(\d+(?:[.,]\d+)?)\s*%")


def _role_colonne(entete: str) -> str:
    norme = normaliser(entete)
    if norme == "n" and re.search("[°º]", entete):
        return "code"
    return next((role for role, motif in _ROLES_COLONNE if motif.search(norme)), "")


def _role_ligne(libelle: str) -> str:
    norme = normaliser(libelle)
    return next((role for role, motif in _ROLES_LIGNE if motif.search(norme)), "poste")


# --------------------------------------------------------------------------- parseur

_RE_SEPARATEUR_MD = re.compile(r"^\s*\|?\s*:?[-–—=_]{2,}:?\s*(?:\|\s*:?[-–—=_]{2,}:?\s*)*\|?\s*$")
_RE_LEGENDE = re.compile(r"^\s*[*_]{0,2}(?P<g>figure|fig\.?|sch[ée]ma|diagramme|tableau|table|l[ée]gende)\s*"
                         r"(?:n°\s*)?(?:\d+(?:[.-]\d+)*)?\s*[*_]{0,2}\s*[:—–-]\s*\S", re.IGNORECASE)
_RE_MERMAID = re.compile(r"^\s*(graph|flowchart|sequenceDiagram|stateDiagram(?:-v2)?|classDiagram|erDiagram"
                         r"|gantt|pie)\b(?=\s*$|\s+(?:TD|TB|BT|LR|RL|title|showData)\b)")
_RE_FILET = re.compile(r"^[\s+|=_-]*[-=_]{3,}[\s+|=_-]*$")
_RE_CHAMP = re.compile(r"\S+(?: \S+)*")
_RE_CADRE = re.compile(r"\+[-=]{2,}[-=+]*\+")
_RE_CROCHETS = re.compile(r"\[[^\[\]]+\]\s*(?:<?[-=]+[^\[\]]*[-=]*>|<[-=]+|[→⇒←])\s*\[[^\[\]]+\]")
_RE_FLECHE = re.compile(r"\s*(?:<?[-=]+>|<[-=]+|[→⇒←])\s*")
_CADRES = str.maketrans("┌┐└┘├┤┬┴┼╔╗╚╝╭╮╰╯─━═│┃║▶►→▼↓▲↑◀◄←", "+++++++++++++++++---|||>>>vv^^<<<")
_RE_CLE_VALEUR = re.compile(r"^\s*(?:[-*]\s+)?([^:|]{2,60}?)\s*:\s*(\S[^:]{0,40})$")


def _decouper_barres(ligne: str) -> list[str]:
    s = ligne.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", s)]


def _sans_emphase(texte: str) -> str:
    s = texte.translate(_ESPACES).strip()
    for marque in ("**", "__", "`", "*"):
        if len(s) > 2 * len(marque) and s.startswith(marque) and s.endswith(marque):
            s = s[len(marque):-len(marque)].strip()
    return s


def _chiffre_net(texte: str) -> bool:
    """Vrai si le texte est un nombre sans équivoque : lu tel quel, ou réparé avec une partie décimale."""
    n = analyser_nombre(texte, ocr=True)
    return n is not None and (not n.corrige or n.decimales == 2 or bool(n.unite))


class ParseurDocumentStructure:
    """Découpe un document en blocs canoniques, déterministes et adressables."""

    def analyser(self, texte: str, source: str = "document") -> DocumentStructure:
        if not isinstance(texte, str):
            raise ErreurDocument("le document doit être une chaîne")
        if len(texte) > MAX_CARACTERES:
            raise ErreurDocument(f"document trop long : {len(texte)} caractères, {MAX_CARACTERES} au plus")
        self._lignes = texte.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self._blocs: list[Bloc | tuple[str, str, int, str]] = []  # un tuple = légende à rattacher
        self._source, self._section, self._compteurs = source, "", Counter()
        self._recit: list[str] = []
        self._debut_recit = 0
        i = 0
        while i < len(self._lignes):
            suivant = self._structure(i)
            if suivant > i:
                i = suivant
                continue
            if self._lignes[i].strip():
                if not self._recit:
                    self._debut_recit = i
                self._recit.append(self._lignes[i])
            else:
                self._clore_recit()
            i += 1
        self._clore_recit()
        blocs = tuple(self._rattacher_legendes())
        contenu = json.dumps([_canonique(b) for b in blocs], ensure_ascii=False, sort_keys=True)
        return DocumentStructure(source, blocs, hashlib.sha256(contenu.encode("utf-8", "replace")).hexdigest())

    # -- découpe

    def _structure(self, i: int) -> int:
        """Indice qui suit la structure commençant en ``i`` ; ``i`` lui-même si c'est du récit."""
        ligne = self._lignes[i]
        if not ligne.strip():
            return i
        if cloture := re.match(r"^\s*(`{3,}|~{3,})\s*(\w*)", ligne):
            return self._cloture(i, cloture[1], cloture[2].casefold())
        if titre := re.match(r"^#{1,6}\s+(.+?)\s*#*$", ligne):
            self._clore_recit()
            self._section = nettoyer_recit(titre[1])[0]
            self._paragraphe(titre[1], i, "titre")
            return i + 1
        fin = i + 1
        while fin < len(self._lignes) and self._lignes[fin].strip() and not re.match(r"^\s*(?:`{3}|~{3}|#{1,6}\s)",
                                                                                     self._lignes[fin]):
            fin += 1
        groupe = self._lignes[i:fin]
        if _RE_LEGENDE.match(ligne) and not (len(groupe) > 1 and self._cles_valeurs(groupe)):
            self._clore_recit()
            propre = nettoyer_recit(ligne.strip().strip("*_").strip())[0]
            genre = "tableau" if normaliser(ligne).startswith("tab") else "schema"
            self._blocs.append((genre, propre, i, self._section))
            return i + 1
        if _RE_MERMAID.match(ligne):
            return self._schema_mermaid(groupe, i, fin)
        for essai in (self._grille, self._markdown, self._ascii, self._csv, self._cles_valeurs, self._aligne):
            if resultat := essai(groupe):
                consommees, bloc = resultat
                self._clore_recit()
                if isinstance(bloc, str):
                    self._ajouter_ascii(bloc, i)
                else:
                    self._ajouter_tableau(*bloc, i)
                return i + consommees
        return i

    def _cloture(self, i: int, marque: str, langue: str) -> int:
        fin = i + 1
        while fin < len(self._lignes) and not self._lignes[fin].strip().startswith(marque):
            fin += 1
        corps = self._lignes[i + 1:fin]
        self._clore_recit()
        utiles = [ligne for ligne in corps if ligne.strip()]
        suivant = min(fin + 1, len(self._lignes))
        if not utiles:
            return suivant
        if langue == "mermaid" or (not langue and _RE_MERMAID.match(utiles[0])):
            self._schema_mermaid(corps, i + 1, fin)
            return suivant
        if langue in ("csv", "tsv"):
            separateur = max(";\t,|", key=lambda s: (min(ligne.count(s) for ligne in utiles), -";\t,|".index(s)))
            self._ajouter_tableau("csv", list(csv.reader(utiles, delimiter=separateur)), None, i + 1)
            return suivant
        if langue in ("", "text", "txt", "ascii"):
            for essai in (self._grille, self._markdown):
                if (resultat := essai(utiles)) and resultat[0] == len(utiles):
                    self._ajouter_tableau(*resultat[1], i + 1)
                    return suivant
            plat = [ligne.translate(_CADRES) for ligne in utiles]
            if any(_RE_CADRE.search(p) or _RE_CROCHETS.search(p) or re.search(r"\w\s*[-=]+>\s*\w", p) for p in plat):
                self._ajouter_ascii("\n".join(corps), i + 1)
                return suivant
            if (resultat := self._aligne(utiles)) and resultat[0] == len(utiles):
                self._ajouter_tableau(*resultat[1], i + 1)
                return suivant
        self._paragraphe("\n".join(corps), i + 1, "code")
        return suivant

    @staticmethod
    def _grille(groupe: list[str]):
        """Grille encadrée ``+---+---+`` : au moins deux colonnes, sinon c'est la boîte d'un schéma."""
        plat = [ligne.translate(_CADRES).strip() for ligne in groupe]
        if not _RE_CADRE.fullmatch(plat[0]):
            return None
        n = 0
        while n < len(plat) and plat[n][0] in "+|" and plat[n][-1] in "+|":
            n += 1
        rangees = [_decouper_barres(p) for p in plat[:n] if p.startswith("|")]
        if n < len(plat) or not rangees or len(rangees[0]) < 2 or len({len(r) for r in rangees}) > 1:
            return None
        if any(re.search(r"[-=]>|<[-=]", p) for p in plat[:n]):
            return None
        return n, ("grille", rangees, None)

    @staticmethod
    def _markdown(groupe: list[str]):
        if "|" not in groupe[0]:
            return None
        separe = len(groupe) > 1 and "|" in groupe[1] and bool(_RE_SEPARATEUR_MD.match(groupe[1]))
        n = 0
        while n < len(groupe) and "|" in groupe[n] and (separe or re.match(r"^\s*\|.*\|\s*$", groupe[n])):
            n += 1
        rangees = [_decouper_barres(g) for g in groupe[:n] if not _RE_SEPARATEUR_MD.match(g)]
        if n < 2 or not rangees or len(rangees[0]) < 2 or any(re.search(r"\|\s*[-=]+>", g) for g in groupe[:n]):
            return None
        return n, ("markdown", rangees, True if separe else None)

    @staticmethod
    def _ascii(groupe: list[str]):
        plat = [ligne.translate(_CADRES) for ligne in groupe]
        if not (_RE_CADRE.search(plat[0]) or _RE_CROCHETS.search(plat[0])):
            return None
        n = 1
        while n < len(groupe) and not _RE_LEGENDE.match(groupe[n]) and (
                re.search(r"[|+^]|[-=]{2}|[<>]", plat[n]) or re.fullmatch(r"[\sv]+", plat[n])
                or re.fullmatch(r"\s*\[[^\[\]]+\]\s*", plat[n])):
            n += 1
        return n, "\n".join(groupe[:n])

    @staticmethod
    def _csv(groupe: list[str]):
        for separateur, minimum in ((";", 2), ("\t", 2), (",", 3)):
            attendu, rangees = None, []
            for ligne in groupe:
                try:
                    champs = next(csv.reader([ligne], delimiter=separateur, strict=True))
                except (csv.Error, StopIteration):
                    break
                if len(champs) < 2 or len(champs) != (attendu or len(champs)):
                    break
                # « a, b, c » est une énumération, pas une ligne de fichier.
                if separateur == "," and (len(champs) < 3 or re.search(r",\s", ligne)):
                    break
                attendu = len(champs)
                rangees.append(champs)
            pleines = all(sum(bool(c.strip()) for c in r) >= 2 for r in rangees)
            if len(rangees) >= minimum and pleines and any(_chiffre_net(c) for r in rangees for c in r[1:]):
                return len(rangees), ("csv", rangees, None)
        return None

    @staticmethod
    def _cles_valeurs(groupe: list[str]):
        rangees = []
        for ligne in groupe:
            trouve = _RE_CLE_VALEUR.match(ligne.translate(_ESPACES))
            nombre = analyser_nombre(_sans_emphase(trouve[2]), ocr=True) if trouve else None
            if nombre is None or not (nombre.decimales or nombre.unite):
                break
            rangees.append([trouve[1], trouve[2]])
        return (len(rangees), ("cles_valeurs", rangees, False)) if len(rangees) >= 2 else None

    @staticmethod
    def _aligne(groupe: list[str]):
        rangees: list[list[tuple[int, int, str]]] = []
        n = 0
        for n, ligne in enumerate(groupe):  # noqa: B007 - n sert après la boucle
            if _RE_FILET.match(ligne):
                if not rangees:
                    break
                continue
            plate = re.sub(r"\.{3,}", lambda t: " " * len(t[0]), ligne.translate(_ESPACES).expandtabs(8))
            champs = [(t.start(), t.end(), t[0]) for t in _RE_CHAMP.finditer(plate)]
            if len(champs) < 2:
                suite = groupe[n + 1] if n + 1 < len(groupe) else ""
                if not rangees or len(_RE_CHAMP.findall(suite.translate(_ESPACES))) < 2 or ligne.rstrip()[-1] in ".,":
                    break
            rangees.append(champs)
        else:
            n += 1
        if len(rangees) < 2 or not any(_chiffre_net(c[2]) for r in rangees for c in r[1:]):
            return None
        largeur = max(len(r) for r in rangees)
        repere = next(r for r in rangees if len(r) == largeur)
        sortie = []
        for champs in rangees:
            cases = [""] * largeur
            if len(champs) == largeur:
                cases = [c[2] for c in champs]
            else:
                mini = 0
                for rang, (debut, fin, contenu) in enumerate(champs):
                    # Chaque champ rejoint la colonne la plus proche, sans croiser les suivants.
                    possibles = range(mini, largeur - (len(champs) - rang) + 1)
                    k = min(possibles, key=lambda j: (min(abs(debut - repere[j][0]), abs(fin - repere[j][1]))
                                                      if fin <= repere[j][0] or debut >= repere[j][1] else
                                                      min(abs(debut - repere[j][0]), abs(fin - repere[j][1])) - 1000))
                    cases[k], mini = contenu, k + 1
            sortie.append(cases)
        return n, ("aligne", sortie, None)

    # -- blocs

    def _nommer(self, prefixe: str) -> str:
        self._compteurs[prefixe] += 1
        return f"{self._source}#{prefixe}{self._compteurs[prefixe]}"

    def _paragraphe(self, brut: str, ligne: int, genre: str = "paragraphe") -> None:
        texte, corrections = (brut, ()) if genre == "code" else nettoyer_recit(brut)
        self._blocs.append(Paragraphe(self._nommer("P"), brut, texte, ligne + 1, self._section, corrections, genre))

    def _clore_recit(self) -> None:
        if self._recit:
            self._paragraphe("\n".join(self._recit), self._debut_recit)
            self._recit = []

    def _ajouter_tableau(self, forme: str, rangees: list[list[str]], entete: bool | None, ligne: int) -> None:
        largeur = max(len(r) for r in rangees)
        rangees = [[_sans_emphase(c) for c in r] + [""] * (largeur - len(r)) for r in rangees]
        if entete is None:
            tete = [c for c in rangees[0] if c]
            annees = bool(tete) and all(re.fullmatch(r"(?:19|20)\d\d", c) for c in rangees[0][1:] if c)
            entete = len(rangees) > 1 and (annees or not any(_chiffre_net(c) for c in tete))
            entete = entete and any(_chiffre_net(c) for r in rangees[1:] for c in r)
        entetes = [c or f"colonne {k}" for k, c in enumerate(rangees[0], 1)] if entete else [
            f"colonne {k}" for k in range(1, largeur + 1)]
        corps = rangees[1:] if entete else rangees
        roles = [_role_colonne(e) for e in entetes]
        facteurs = [1000 if re.search(r"k€|\bkeur\b|milliers", e, re.I) else
                    1_000_000 if re.search(r"M€|\bmeur\b|millions", e, re.I) else 1 for e in entetes]
        for k in range(largeur):
            pleins = [r[k] for r in corps if r[k].casefold() not in _VIDES]
            if not roles[k]:
                nets = sum(_chiffre_net(c) for c in pleins)
                roles[k] = "nombre" if pleins and 2 * nets >= len(pleins) else "texte"
        lignes = tuple(tuple(self._cellule(brut, x, y, roles[y - 1], facteurs[y - 1]) for y, brut in enumerate(r, 1))
                       for x, r in enumerate(corps, 1))
        self._blocs.append(Tableau(self._nommer("T"), forme, tuple(entetes), tuple(roles), lignes, ligne + 1,
                                   self._section))

    @staticmethod
    def _cellule(brut: str, x: int, y: int, role: str, facteur: int) -> Cellule:
        if brut.casefold() in _VIDES:
            return Cellule(x, y, brut, brut, "vide")
        if role == "code":
            return Cellule(x, y, brut, brut, "code")
        chiffree = role not in ("texte", "date")
        jour = analyser_date(brut) if not chiffree or re.search(r"[/.-].*[/.-]", brut) else None
        if jour and (role == "date" or jour[0] == brut or _chiffres(brut) >= 4):
            return Cellule(x, y, brut, jour[0], "date", date_iso=jour[1], corrigee=jour[0] != brut)
        nombre = analyser_nombre(brut, ocr=chiffree, quantite=role == "qte") if role != "date" else None
        if nombre:
            if nombre.unite == "%" or role in ("taux", "ratio"):
                nature = "taux"
            elif role in ("qte",) or not (role != "nombre" or nombre.unite or nombre.decimales == 2):
                nature = "nombre"
            else:
                nature = "montant" if chiffree else "nombre"
            texte = brut
            if nombre.corrige:
                texte = f"{nombre.valeur:,f}".replace(",", " ").replace(".", ",")
                texte += f" {nombre.unite}" if nombre.unite else ""
            return Cellule(x, y, brut, texte, nature, nombre.valeur, nombre.decimales, nombre.unite,
                           nombre.facteur if nombre.facteur > 1 else facteur, "", nombre.corrige, nombre.ambigu)
        mots = re.search(r"[^\W\d_]{3,}", brut.translate(_CONFUSIONS))
        if chiffree and not mots and (_chiffres(brut) or re.fullmatch(r"[?#*\s.,]+", brut)):
            return Cellule(x, y, brut, brut, "illisible", facteur=facteur)
        propre, corrections = nettoyer_recit(brut)
        return Cellule(x, y, brut, propre, "texte", corrigee=bool(corrections))

    # -- schémas

    def _schema_mermaid(self, corps: list[str], debut: int, fin: int) -> int:
        self._clore_recit()
        genre, noeuds, liens = _lire_mermaid(corps)
        self._blocs.append(Schema(self._nommer("S"), "mermaid", genre, noeuds, liens, "\n".join(corps).strip("\n"),
                                  debut + 1, self._section))
        return fin

    def _ajouter_ascii(self, texte: str, ligne: int) -> None:
        noeuds, liens = _lire_ascii(texte)
        self._blocs.append(Schema(self._nommer("S"), "ascii", "blocs", noeuds, liens, texte, ligne + 1, self._section))

    def _rattacher_legendes(self) -> list[Bloc]:
        """Rattache chaque légende au bloc voisin, du côté où ce document a l'habitude de les placer."""
        blocs = self._blocs
        avant = {}
        for genre in ("tableau", "schema"):
            premiers = [("l" if isinstance(b, tuple) else "b") for b in blocs
                        if (b[0] if isinstance(b, tuple) else b.type) == genre]
            avant[genre] = bool(premiers) and premiers[0] == "l"
        for i, bloc in enumerate(blocs):
            if not isinstance(bloc, tuple):
                continue
            genre, texte, ligne, section = bloc
            for j in ((i + 1, i - 1) if avant[genre] else (i - 1, i + 1)):
                if 0 <= j < len(blocs) and not isinstance(blocs[j], tuple) and blocs[j].type == genre \
                        and not blocs[j].legende:
                    blocs[j] = replace(blocs[j], legende=texte)
                    blocs[i] = None
                    break
            else:
                blocs[i] = Paragraphe(self._nommer("P"), texte, texte, ligne + 1, section)
        return [b for b in blocs if b is not None]


def _canonique(bloc: Bloc) -> dict:
    """Vue JSON d'un bloc, commune aux trois types."""
    vue = {"type": bloc.type, "identifiant": bloc.identifiant, "ligne_source": bloc.ligne_source,
           "section": bloc.section, "legende": bloc.legende}
    if isinstance(bloc, Tableau):
        vue |= {"format": bloc.format, "entetes": bloc.entetes, "roles": bloc.roles,
                "lignes": [[{"adresse": c.adresse, "brut": c.brut, "texte": c.texte, "nature": c.nature,
                             "valeur": None if c.valeur is None else str(c.valeur), "unite": c.unite}
                            for c in ligne] for ligne in bloc.lignes]}
    elif isinstance(bloc, Schema):
        vue |= {"format": bloc.format, "genre": bloc.genre, "noeuds": bloc.noeuds, "texte": bloc.texte,
                "liens": [(li.source, li.cible, li.libelle) for li in bloc.liens]}
    else:
        vue |= {"brut": bloc.brut, "texte": bloc.texte}
    return vue


# --------------------------------------------------------------------------- lecture des schémas

_RE_NOEUD = re.compile(
    r"\s*(?P<id>\w+(?:[.-]\w+)*)\s*(?:[\[({>]{1,3}\s*\"(?P<q>[^\"]*)\"\s*[\])}]{1,3}|\(\((?P<a>[^()]*)\)\)"
    r"|\[\((?P<b>[^()]*)\)\]|\(\[(?P<c>[^\[\]]*)\]\)|\[\[(?P<d>[^\[\]]*)\]\]|\{\{(?P<e>[^{}]*)\}\}|\[(?P<f>[^\]]*)\]"
    r"|\((?P<g>[^)]*)\)|\{(?P<h>[^}]*)\}|>(?P<i>[^\]]*)\])?(?::::?\w+)?\s*")
_RE_ARC = re.compile(
    r"(?:<?(?:--+[>ox]|==+>|-\.+->)(?=[\s|\w])|--\s*(?P<a>[^\s\->|=.][^|]*?)\s*--+[>ox]?|==\s*(?P<b>[^\s=>|][^|]*?)\s*==+>?"
    r"|-\.\s*(?P<c>[^\s.>|-][^|]*?)\s*\.+->?|--+|==+|-\.+-)(?:\s*\|(?P<d>[^|]*)\|)?")
_RE_MESSAGE = re.compile(r"^\s*([^:]+?)\s*--?(?:>>?|x|\))\s*[+-]?\s*([^:]+?)\s*:\s*(.*)$")


def _lire_mermaid(corps: list[str]) -> tuple[str, tuple[tuple[str, str], ...], tuple[Lien, ...]]:
    lignes = [re.sub(r"%%.*$", "", ligne).strip().rstrip(";") for ligne in corps]
    lignes = [ligne for ligne in lignes if ligne]
    entete = _RE_MERMAID.match(lignes[0]) if lignes else None
    genre = entete[1] if entete else "inconnu"
    noeuds: dict[str, str] = {}
    arcs: list[tuple[str, str, str]] = []
    for ligne in lignes[1:] if entete else lignes:
        if genre == "sequenceDiagram":
            if acteur := re.match(r"^(?:participant|actor)\s+(\S+)(?:\s+as\s+(.+))?$", ligne):
                noeuds[acteur[1]] = acteur[2] or acteur[1]
            elif message := _RE_MESSAGE.match(ligne):
                for cle in message.group(1, 2):
                    noeuds.setdefault(cle, cle)
                arcs.append(message.groups())
        elif genre == "pie":
            if part := re.match(r'^"([^"]+)"\s*:\s*([\d.]+)$', ligne):
                noeuds[part[1]] = f"{part[1]} : {part[2]}"
        elif genre in ("graph", "flowchart") or genre.startswith("stateDiagram"):
            if groupe := re.match(r"^subgraph\s+(\w+)?\s*(?:\[?\"?([^\]\"]+)\"?\]?)?$", ligne):
                cle = groupe[1] or groupe[2] or "groupe"
                noeuds.setdefault(cle, " ".join(g for g in groupe.groups() if g) if not groupe[2] else groupe[2])
            elif not re.match(r"^(?:end|style|classDef|class|click|linkStyle|direction|note)\b", ligne):
                _lire_chaine(ligne, noeuds, arcs)
        elif relation := re.match(r"^(\w+)\s+(?:\S*(?:--|\.\.)\S*)\s+(\w+)(?:\s*:\s*(.*))?$", ligne):
            for cle in relation.group(1, 2):
                noeuds.setdefault(cle, cle)
            arcs.append((relation[1], relation[2], (relation[3] or "").strip('"')))
        elif classe := re.match(r"^(?:class\s+)?(\w+)\s*\{?$", ligne):
            noeuds.setdefault(classe[1], classe[1])
    liens = tuple(Lien(noeuds.get(a, a), noeuds.get(b, b), t.strip().strip('"')) for a, b, t in arcs)
    return genre, tuple(noeuds.items()), liens


def _lire_chaine(ligne: str, noeuds: dict[str, str], arcs: list[tuple[str, str, str]]) -> None:
    """``A[Texte] -->|oui| B & C --> D`` : lit les nœuds et les arcs de gauche à droite."""
    ligne = ligne.replace("[*]", "etoile")
    position, precedents, libelle = 0, [], ""
    while position < len(ligne):
        groupe = []
        while trouve := _RE_NOEUD.match(ligne, position):
            texte = next((trouve[n] for n in "qabcdefghi" if trouve[n] is not None), None)
            cle, position = trouve["id"], trouve.end()
            if texte is not None:
                noeuds[cle] = re.sub(r"<br\s*/?>", " ", texte).strip()
            else:
                noeuds.setdefault(cle, cle)
            groupe.append(cle)
            if not ligne.startswith("&", position):
                break
            position += 1
        if not groupe:
            return
        nouveaux = [(a, b, libelle) for a in precedents for b in groupe]
        arcs.extend(nouveaux)
        if ligne.startswith(":", position):  # diagramme d'états : « A --> B : libellé »
            for k in range(len(arcs) - len(nouveaux), len(arcs)):
                arcs[k] = (*arcs[k][:2], ligne[position + 1:].strip())
            return
        arc = _RE_ARC.match(ligne, position)
        if not arc:
            return
        libelle = next((g for g in arc.groups() if g), "")
        precedents, position = groupe, arc.end()


def _lire_ascii(texte: str) -> tuple[tuple[tuple[str, str], ...], tuple[Lien, ...]]:
    lignes = [ligne.translate(_ESPACES).expandtabs(4).translate(_CADRES) for ligne in texte.split("\n")]
    largeur = max(len(ligne) for ligne in lignes)
    plan = [ligne.ljust(largeur) for ligne in lignes]
    boites: list[tuple[int, int, int, int, str]] = []  # haut, bas, gauche, droite, libellé
    for haut, ligne in enumerate(plan):
        for bord in re.finditer(r"\+[-=+]*[-=]\+", ligne):
            gauche, droite = bord.start(), bord.end() - 1
            if any(b[1] == haut and b[2] == gauche for b in boites):
                continue
            for bas in range(haut + 1, len(plan)):
                if re.fullmatch(r"\+[-=+]*\+", plan[bas][gauche:droite + 1]):
                    dedans = " ".join(plan[y][gauche + 1:droite].strip() for y in range(haut + 1, bas)).strip()
                    if dedans:
                        boites.append((haut, bas, gauche, droite, re.sub(r"\s+", " ", dedans)))
                    break
                if plan[bas][gauche] not in "|+<>" or plan[bas][droite] not in "|+<>":
                    break
    liens: list[Lien] = []

    def relier(a: str, b: str, vers: bool, retour: bool, libelle: str = "") -> None:
        for lien in ([Lien(a, b, libelle)] if vers or not retour else []) + ([Lien(b, a, libelle)] if retour else []):
            if lien not in liens:
                liens.append(lien)

    for haut, bas, gauche, droite, nom in boites:
        for y in range(haut, bas + 1):
            voisines = [b for b in boites if b[0] <= y <= b[1] and b[2] > droite]
            if voisines:
                voisine = min(voisines, key=lambda b: b[2])
                trait = plan[y][droite + 1:voisine[2]].strip()
                if re.fullmatch(r"<?[-=]+(?:[^-=<>]+[-=]+)?>?", trait):
                    relier(nom, voisine[4], trait.endswith(">"), trait.startswith("<"), trait.strip("<>-= "))
        for x in range(gauche, droite + 1):
            y, vus = bas + 1, ""
            while y < len(plan) and plan[y][x] in "|v^V":
                vus += plan[y][x]
                y += 1
            dessous = next((b for b in boites if b[0] == y and b[2] <= x <= b[3]), None)
            if vus and dessous:
                relier(nom, dessous[4], "v" in vus.casefold(), "^" in vus)
    noms = [b[4] for b in boites]
    if not boites:
        for ligne in plan:
            fleches = list(_RE_FLECHE.finditer(ligne))
            if not fleches:
                continue
            bornes = [0, *(p for f in fleches for p in f.span()), len(ligne)]
            etapes = [ligne[a:b].strip().strip("[]()").strip() for a, b in zip(bornes[::2], bornes[1::2], strict=True)]
            for a, b, fleche in zip(etapes, etapes[1:], fleches, strict=False):
                # « [A] --HTTP--> [B] » : le libellé de la flèche suit le crochet fermant de A.
                a, _, libelle = a.partition("]")
                if a and b:
                    b = b.partition("]")[0].strip()
                    relier(a.strip(), b, ">" in fleche[0], "<" in fleche[0], libelle.strip(" -="))
                    noms += [a.strip(), b]
    uniques = list(dict.fromkeys(noms))
    return tuple((f"N{k}", nom) for k, nom in enumerate(uniques, 1)), tuple(liens)


# --------------------------------------------------------------------------- validation arithmétique

Ref = tuple[str, int, int]  # tableau, ligne, colonne


@dataclass(frozen=True, slots=True)
class Contrainte:
    """``somme(coef x cellule) + coef x a x b`` doit valoir zéro, à la tolérance près."""

    type: str
    description: str
    termes: tuple[tuple[Fraction, Ref], ...]
    produit: tuple[Fraction, Ref, Ref] | None = None
    tolerance: Fraction = Fraction(0)

    @property
    def refs(self) -> tuple[Ref, ...]:
        return tuple(dict.fromkeys([r for _, r in self.termes] + list(self.produit[1:] if self.produit else ())))


@dataclass(frozen=True, slots=True)
class Suspect:
    tableau: str
    adresse: str
    ligne: str
    colonne: str
    lu: Decimal | None
    attendu: Decimal | None

    @property
    def ecart(self) -> Decimal | None:
        return None if self.lu is None or self.attendu is None else self.lu - self.attendu


@dataclass(frozen=True, slots=True)
class Anomalie:
    """``cellule`` n'est renseignée que si elle est prouvée ou nettement la plus plausible."""

    localisation: str
    cellule: Suspect | None
    suspects: tuple[Suspect, ...]
    contraintes: tuple[str, ...]
    types: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RapportValidation:
    verdict: str
    contraintes: tuple[tuple[str, str, bool], ...]  # type, description, respectée
    anomalies: tuple[Anomalie, ...] = ()
    deductions: tuple[Suspect, ...] = ()  # cellules illisibles dont la valeur est imposée
    non_couvertes: tuple[str, ...] = ()  # montants qu'aucune contrainte ne vérifie
    empreinte: str = field(default="")


def _fraction(texte: str) -> Fraction:
    return Fraction(texte.replace(",", "."))


class ValidateurArithmetiqueZ3:
    """Prouve les égalités comptables d'un ou plusieurs tableaux et localise la cellule fautive."""

    def __init__(self, tolerance: Decimal | str = "0", max_erreurs: int = 2) -> None:
        self.tolerance = Fraction(Decimal(tolerance))
        if self.tolerance < 0 or max_erreurs < 1:
            raise ValueError("tolerance >= 0 et max_erreurs >= 1 attendus")
        self.max_erreurs = max_erreurs

    def valider(self, tableaux: Tableau | DocumentStructure | Sequence[Tableau]) -> RapportValidation:
        if isinstance(tableaux, DocumentStructure):
            tableaux = tableaux.tableaux
        elif isinstance(tableaux, Tableau):
            tableaux = (tableaux,)
        self._tables = {t.identifiant: t for t in tableaux}
        self._valeurs: dict[Ref, Fraction] = {}
        self._libres: set[Ref] = set()
        for t in tableaux:
            for c in (c for ligne in t.lignes for c in ligne):
                ref = (t.identifiant, c.ligne, c.colonne)
                if c.nature == "illisible":
                    self._libres.add(ref)
                elif c.valeur is not None:
                    self._valeurs[ref] = Fraction(c.valeur) * c.facteur
        contraintes = [c for t in tableaux for c in self._contraintes(t)] + self._contraintes_croisees(tableaux)
        self._ctx = z3.Context()
        try:
            return self._juger(contraintes)
        finally:
            del self._ctx

    # -- construction des contraintes

    def _lisible(self, ref: Ref) -> bool:
        if ref in self._libres:
            return True
        return ref in self._valeurs and self._cellule(ref).nature != "taux"

    def _cellule(self, ref: Ref) -> Cellule:
        return self._tables[ref[0]].cellule(ref[1], ref[2])

    def _egal(self, genre: str, resultat: Ref, operandes: Sequence[tuple[Fraction | int, Ref]],
              arrondi: Fraction = Fraction(0), produit=None) -> Contrainte:
        nom = f"{self._tables[resultat[0]].libelle(resultat[1]) or 'ligne ' + str(resultat[1])}"
        colonne = self._tables[resultat[0]].entetes[resultat[2] - 1]
        termes = ((Fraction(1), resultat), *((-Fraction(k), r) for k, r in operandes))
        return Contrainte(genre, f"{genre} : {nom} / {colonne} ({resultat[0]} L{resultat[1]}C{resultat[2]})", termes,
                          produit, self.tolerance + arrondi)

    def _demi_unite(self, ref: Ref) -> Fraction:
        """Arrondi permis sur un résultat de multiplication : une demi-unité du dernier chiffre affiché."""
        c = self._cellule(ref)
        return Fraction(c.facteur, 2 * 10 ** c.decimales) if ref in self._valeurs else Fraction(c.facteur, 200)

    @staticmethod
    def _roles_lignes(t: Tableau) -> list[str]:
        roles = [_role_ligne(t.libelle(i)) for i in range(1, len(t.lignes) + 1)]
        if {"debit", "credit"} <= set(t.roles):  # « TVA déductible » est ici un compte, pas un pied de facture
            return [r if r in ("total", "general", "sous_total", "detail") else "poste" for r in roles]
        if "ttc" not in roles and "net" in roles:
            roles[max(i for i, r in enumerate(roles) if r == "net")] = "ttc"
        cumuls = ("ht", "total", "sous_total", "general")
        if "tva" in roles:
            premiere = roles.index("tva")
            if "ttc" not in roles:
                derniere = max(i for i, r in enumerate(roles) if r == "tva")
                suivant = next((i for i in range(derniere + 1, len(roles)) if roles[i] in ("total", "general")), None)
                if suivant is not None and any(r in cumuls for r in roles[:premiere]):
                    roles[suivant] = "ttc"
                else:
                    roles = ["poste" if r == "tva" else r for r in roles]
            if "ttc" in roles and "ht" not in roles:
                source = [i for i in range(roles.index("ttc")) if roles[i] in cumuls and i < premiere]
                if source:
                    roles[source[-1]] = "ht"
        bases = [i for i, r in enumerate(roles) if r == "ht"]
        for i in bases[:-1]:
            roles[i] = "sous_total"
        for i in [i for i, r in enumerate(roles) if r == "ttc"][1:]:
            roles[i] = "detail"
        return roles

    def _contraintes(self, t: Tableau) -> list[Contrainte]:
        roles = self._roles_lignes(t)
        n = len(t.lignes)
        sortie: list[Contrainte] = []

        def ref(ligne: int, colonne: int) -> Ref:
            return (t.identifiant, ligne + 1, colonne + 1)

        def seule(role: str) -> int | None:
            return t.roles.index(role) if t.roles.count(role) == 1 else None

        sommables = [k for k, r in enumerate(t.roles) if r in _SOMMABLES]
        for k in sommables:
            sortie += self._sommes(t, roles, k, ref)
            sortie += self._pied(t, roles, k, ref)

        ht, tva, ttc, taux = seule("ht"), seule("tva"), seule("ttc"), seule("taux")
        for i in range(n):
            if roles[i] == "detail":
                continue
            if None not in (ht, tva, ttc) and all(self._lisible(ref(i, k)) for k in (ht, tva, ttc)):
                sortie.append(self._egal(HT_TVA_TTC, ref(i, ttc), [(1, ref(i, ht)), (1, ref(i, tva))]))
            if None not in (ht, tva, taux) and self._lisible(ref(i, ht)) and self._lisible(ref(i, tva)) \
                    and ref(i, taux) in self._valeurs:
                c = self._cellule(ref(i, taux))
                echelle = Fraction(1) if not c.unite and 0 < c.valeur < 1 else Fraction(1, 100)
                sortie.append(self._egal(TAUX_TVA, ref(i, tva), [], self._demi_unite(ref(i, tva)),
                                         (-echelle, ref(i, ht), ref(i, taux))))
        qte, pu = seule("qte"), seule("pu")
        if None not in (qte, pu) and "remise" not in t.roles:
            cible = ttc if "ttc" in normaliser(t.entetes[pu]) else ht if ht is not None else seule("montant")
            for i in range(n) if cible is not None else ():
                if roles[i] == "poste" and all(self._lisible(ref(i, k)) for k in (qte, pu, cible)):
                    sortie.append(self._egal(PRODUIT, ref(i, cible), [], self._demi_unite(ref(i, cible)),
                                             (Fraction(-1), ref(i, qte), ref(i, pu))))
        return sortie + self._equilibres(t, roles, ref)

    def _sommes(self, t: Tableau, roles: list[str], k: int, ref) -> list[Contrainte]:
        sortie: list[Contrainte] = []
        courant: list[tuple[int, Ref]] = []
        sous: list[tuple[int, Ref]] = []
        tous: list[tuple[int, Ref]] = []
        section: list[tuple[int, Ref]] = []
        bloque = apres_ht = False
        ht_present = any(r == "ht" and self._lisible(ref(i, k)) for i, r in enumerate(roles))
        for i, role in enumerate(roles):
            r, norme = ref(i, k), normaliser(t.libelle(i + 1))
            if not any(c.valeur is not None or c.nature == "illisible" for c in t.lignes[i]):
                section = []  # intertitre
                continue
            if role == "poste" and _RE_REMISE.match(norme) and r in self._valeurs and not self._lisible(r):
                bloque = True  # remise en pourcentage : assiette inconnue, on n'affirme rien
            if not self._lisible(r) or role in ("detail", "net"):
                continue
            if role == "poste":
                if not apres_ht:
                    inverse = _RE_REMISE.match(norme) and self._valeurs.get(r, 0) > 0
                    courant.append((-1 if inverse else 1, r))
                continue
            if role in ("tva", "ttc") and (t.roles[k] != role or ht_present):
                continue
            if role == "ht" and t.roles[k] in ("tva", "ttc"):
                continue
            if role == "sous_total":
                operandes = courant
            elif role == "general":
                operandes = tous + sous + courant
            else:
                operandes = sous + courant
                if not operandes and len(section) >= 2:
                    operandes = [s for s in section if not ("passif" in norme and re.search(
                        r"\bactif\b", normaliser(t.libelle(s[1][1]))))]
                    tous = [s for s in tous if s not in operandes]
                    section = [s for s in section if s not in operandes]
            if operandes and not bloque:
                sortie.append(self._egal(SOMME, r, operandes))
            courant = []
            if role == "sous_total":
                sous.append((1, r))
                continue
            bloque, sous = False, []
            apres_ht = apres_ht or role == "ht"
            tous = [(1, r)] if role == "general" else [*tous, (1, r)]
            section.append((1, r))
        return sortie

    def _pied(self, t: Tableau, roles: list[str], k: int, ref) -> list[Contrainte]:
        """HT + TVA == TTC, taux de TVA et net à payer, lus dans les lignes du bas de la facture."""
        if "ttc" not in roles:
            return []
        i_ttc = roles.index("ttc")
        i_ht = next((i for i, r in enumerate(roles) if r == "ht"), None)
        taxes = [i for i, r in enumerate(roles) if r == "tva" and i < i_ttc]
        sortie: list[Contrainte] = []
        if not self._lisible(ref(i_ttc, k)):
            return []
        if i_ht is not None and i_ht < i_ttc and taxes and all(self._lisible(ref(i, k)) for i in [i_ht, *taxes]):
            if len(taxes) > 1 and normaliser(t.libelle(taxes[-1] + 1)).startswith("total"):
                sortie.append(self._egal(SOMME_TVA, ref(taxes[-1], k), [(1, ref(i, k)) for i in taxes[:-1]]))
                taxes = taxes[-1:]
            entre = [i for i in range(i_ht + 1, i_ttc) if roles[i] == "poste" and self._lisible(ref(i, k))]
            sortie.append(self._egal(HT_TVA_TTC, ref(i_ttc, k), [(1, ref(i, k)) for i in [i_ht, *taxes, *entre]]))
            taux = _RE_TAUX.search(t.libelle(taxes[0] + 1))
            if len(sortie) == 1 and len(taxes) == 1 and not entre and taux:
                # La TVA peut être arrondie ligne à ligne : une demi-unité de marge par ligne facturée.
                postes = max(1, sum(r == "poste" for r in roles[:i_ht]))
                sortie.append(self._egal(TAUX_TVA, ref(taxes[0], k), [(_fraction(taux[1]) / 100, ref(i_ht, k))],
                                         postes * self._demi_unite(ref(taxes[0], k))))
        i_net = next((i for i in range(i_ttc + 1, len(roles)) if roles[i] == "net" and self._lisible(ref(i, k))), None)
        if i_net is not None:
            operandes = [(1, ref(i_ttc, k))]
            for i in range(i_ttc + 1, i_net):
                r = ref(i, k)
                if roles[i] == "poste" and self._lisible(r):
                    deduit = _RE_ACOMPTE.match(normaliser(t.libelle(i + 1))) and self._valeurs.get(r, 0) > 0
                    operandes.append((-1 if deduit else 1, r))
            sortie.append(self._egal(NET, ref(i_net, k), operandes))
        return sortie

    def _equilibres(self, t: Tableau, roles: list[str], ref) -> list[Contrainte]:
        sortie: list[Contrainte] = []
        totaux = [i for i, r in enumerate(roles) if r in ("total", "general")]
        debits = [k for k, r in enumerate(t.roles) if r == "debit"]
        credits_ = [k for k, r in enumerate(t.roles) if r == "credit"]
        if "solde" not in t.roles:
            for d, c in zip(debits, credits_, strict=False):
                if totaux:
                    i = totaux[-1]
                    if self._lisible(ref(i, d)) and self._lisible(ref(i, c)):
                        sortie.append(self._egal(DEBIT_CREDIT, ref(i, c), [(1, ref(i, d))]))
                    continue
                postes = [i for i, r in enumerate(roles) if r == "poste"]
                gauche = [ref(i, d) for i in postes if self._lisible(ref(i, d))]
                droite = [ref(i, c) for i in postes if self._lisible(ref(i, c))]
                if gauche and droite:
                    termes = tuple((Fraction(1), r) for r in gauche) + tuple((Fraction(-1), r) for r in droite)
                    sortie.append(Contrainte(DEBIT_CREDIT, f"{DEBIT_CREDIT} : somme des débits et des crédits "
                                             f"({t.identifiant})", termes, None, self.tolerance))
        normes = [normaliser(t.libelle(i + 1)) for i in range(len(roles))]
        actif = [i for i in totaux if re.fullmatch(r"total (?:general )?(?:de l )?actif", normes[i])]
        passif = [i for i in totaux if re.fullmatch(r"total (?:general )?(?:du )?passif(?: et capitaux propres)?",
                                                    normes[i])]
        if len(actif) == len(passif) == 1:
            for k in (k for k, r in enumerate(t.roles) if r in ("montant", "nombre")):
                if self._lisible(ref(actif[0], k)) and self._lisible(ref(passif[0], k)):
                    sortie.append(self._egal(ACTIF_PASSIF, ref(passif[0], k), [(1, ref(actif[0], k))]))
        entetes = [normaliser(e) for e in t.entetes]
        if "actif" in entetes and "passif" in entetes and totaux:  # bilan présenté côte à côte
            chiffres = [k for k, r in enumerate(t.roles) if r in ("montant", "nombre")]
            a, p = entetes.index("actif"), entetes.index("passif")
            gauche = next((k for k in chiffres if a < k and (a > p or k < p)), None)
            droite = next((k for k in chiffres if p < k and (p > a or k < a)), None)
            i = totaux[-1]
            if None not in (gauche, droite) and self._lisible(ref(i, gauche)) and self._lisible(ref(i, droite)):
                sortie.append(self._egal(ACTIF_PASSIF, ref(i, droite), [(1, ref(i, gauche))]))
        return sortie

    def _contraintes_croisees(self, tableaux: Sequence[Tableau]) -> list[Contrainte]:
        """Lignes de facture dans un tableau, totaux dans le bloc suivant : la somme doit s'y retrouver."""
        sortie = []
        for a, b in zip(tableaux, tableaux[1:], strict=False):
            roles_a, roles_b = self._roles_lignes(a), self._roles_lignes(b)
            if set(roles_a) - {"poste", "detail"} or "ht" not in roles_b or "ttc" not in roles_b:
                continue
            i = roles_b.index("ht")
            if "poste" in roles_b[:i] or "sous_total" in roles_b[:i]:
                continue
            role = "ht" if a.roles.count("ht") == 1 else "montant" if {"qte", "pu"} <= set(a.roles) else None
            if role is None or a.roles.count(role) != 1:
                continue
            k = a.roles.index(role) + 1
            totaux = [(b.identifiant, i + 1, y) for y in range(1, len(b.entetes) + 1)
                      if self._lisible((b.identifiant, i + 1, y))]
            postes = [(1, (a.identifiant, x, k)) for x in range(1, len(a.lignes) + 1)
                      if roles_a[x - 1] == "poste" and self._lisible((a.identifiant, x, k))]
            if len(totaux) == 1 and postes:
                sortie.append(self._egal(SOMME, totaux[0], postes))
        return sortie

    # -- preuve

    def _reel(self, valeur: Fraction):
        return z3.RealVal(f"{valeur.numerator}/{valeur.denominator}", self._ctx)

    def _solveur(self) -> z3.Solver:
        solveur = z3.Solver(ctx=self._ctx)
        solveur.set("timeout", DELAI_Z3_MS)
        return solveur

    def _variable(self, ref: Ref):
        return z3.Real("|".join(map(str, ref)), self._ctx)

    def _formule(self, contrainte: Contrainte, inconnues: set[Ref], valeurs: dict[Ref, Fraction] | None = None):
        """Encadrement de la contrainte ; les cellules hors ``inconnues`` sont remplacées par leur valeur exacte."""
        connues = self._valeurs if valeurs is None else valeurs
        constante, morceaux = Fraction(0), []
        for coef, ref in contrainte.termes:
            if ref in inconnues:
                morceaux.append(self._reel(coef) * self._variable(ref))
            else:
                constante += coef * connues[ref]
        if contrainte.produit:
            coef, a, b = contrainte.produit
            facteurs = []
            for ref in (a, b):
                if ref in inconnues:
                    facteurs.append(self._variable(ref))
                else:
                    coef *= connues[ref]
            if facteurs:
                terme = self._reel(coef) * facteurs[0]
                morceaux.append(terme * facteurs[1] if len(facteurs) == 2 else terme)
            else:
                constante += coef
        total = z3.Sum([self._reel(constante), *morceaux])
        borne = self._reel(contrainte.tolerance)
        return z3.And(total <= borne, total >= -borne)

    def _prouver(self, contrainte: Contrainte) -> z3.CheckSatResult:
        """Chaque cellule est une variable fixée à sa lecture ; un facteur du produit reste constant (linéaire)."""
        inconnues = set(contrainte.refs) - ({contrainte.produit[2]} - self._libres if contrainte.produit else set())
        solveur = self._solveur()
        solveur.add(self._formule(contrainte, inconnues))
        solveur.add(*(self._variable(r) == self._reel(self._valeurs[r]) for r in inconnues - self._libres))
        return solveur.check()

    def _juger(self, contraintes: list[Contrainte]) -> RapportValidation:
        etats = [self._prouver(c) for c in contraintes]
        violees = {i for i, e in enumerate(etats) if e == z3.unsat}
        indecis = any(e == z3.unknown for e in etats)
        libres = {r for c in contraintes for r in c.refs if r in self._libres}
        deductions: list[Suspect] = []
        liees = [i for i, c in enumerate(contraintes) if libres & set(c.refs) and i not in violees]
        if liees:
            solveur = self._solveur()
            for i in liees:
                solveur.assert_and_track(self._formule(contraintes[i], libres), z3.Bool(f"c{i}", self._ctx))
            etat = solveur.check()
            if etat == z3.unsat:  # chacune est possible, pas toutes ensemble
                violees |= {int(str(b)[1:]) for b in solveur.unsat_core()}
            elif etat == z3.sat:
                deductions = self._deduire(solveur, sorted(libres))
            else:
                indecis = True
        anomalies = self._localiser(contraintes, violees)
        couvertes = {r for c in contraintes for r in c.refs}
        non_couvertes = tuple(f"{r[0]} {self._cellule(r).adresse}" for r in sorted(self._valeurs)
                              if r not in couvertes and self._cellule(r).nature == "montant")
        if anomalies:
            verdict = ANOMALIE
        elif indecis or libres:
            verdict = INCOMPLET
        else:
            verdict = COHERENT if contraintes else (INCOMPLET if self._libres else SANS_CONTRAINTE)
        lignes = tuple((c.type, c.description, i not in violees and etats[i] == z3.sat)
                       for i, c in enumerate(contraintes))
        sceau = hashlib.sha256(repr((verdict, lignes, anomalies, deductions, non_couvertes)).encode()).hexdigest()
        return RapportValidation(verdict, lignes, tuple(anomalies), tuple(deductions), non_couvertes, sceau)

    def _deduire(self, solveur: z3.Solver, libres: list[Ref]) -> list[Suspect]:
        """Valeur d'une cellule illisible, retenue seulement si toute autre valeur est contradictoire."""
        modele, sortie = solveur.model(), []
        for ref in libres:
            valeur = modele.eval(self._variable(ref), model_completion=True)
            if not z3.is_rational_value(valeur):
                continue
            solveur.push()
            solveur.add(self._variable(ref) != valeur)
            unique = solveur.check() == z3.unsat
            solveur.pop()
            if unique:
                exacte = Fraction(valeur.numerator_as_long(), valeur.denominator_as_long())
                sortie.append(self._suspect(ref, exacte))
        return sortie

    def _suspect(self, ref: Ref, attendu: Fraction | None) -> Suspect:
        t, c = self._tables[ref[0]], self._cellule(ref)
        exact = None
        if attendu is not None:
            ramene = attendu / c.facteur
            exact = Decimal(ramene.numerator) / Decimal(ramene.denominator)
            exact = exact.quantize(Decimal(1).scaleb(-max(c.decimales, 2 if exact % 1 else 0)))
        return Suspect(ref[0], c.adresse, t.libelle(ref[1]), t.entetes[ref[2] - 1], c.valeur, exact)

    def _localiser(self, contraintes: list[Contrainte], violees: set[int]) -> list[Anomalie]:
        restantes, anomalies = sorted(violees), []
        while restantes:
            groupe, refs = [restantes.pop(0)], set()
            while True:  # contraintes fausses reliées par une cellule commune
                refs = {r for i in groupe for r in contraintes[i].refs}
                voisines = [i for i in restantes if refs & set(contraintes[i].refs)]
                if not voisines:
                    break
                groupe += voisines
                restantes = [i for i in restantes if i not in voisines]
            anomalies += self._expliquer(contraintes, sorted(groupe), sorted(refs - self._libres))
        return anomalies

    def _expliquer(self, contraintes: list[Contrainte], groupe: list[int], refs: list[Ref]) -> list[Anomalie]:
        descriptions = tuple(contraintes[i].description for i in groupe)
        types = tuple(dict.fromkeys(contraintes[i].type for i in groupe))
        ensembles = [set(contraintes[i].refs) for i in groupe]
        for taille in range(1, self.max_erreurs + 1):
            if math.comb(len(refs), taille) > MAX_COMBINAISONS * 10:
                break
            essais = [e for e in combinations(refs, taille) if all(s & set(e) for s in ensembles)]
            if len(essais) > MAX_COMBINAISONS:
                break
            solutions = [(e, v) for e in essais if (v := self._corriger(contraintes, e)) is not None]
            if not solutions:
                continue
            notes = sorted((sum(self._vraisemblance(r, v[r]) for r in e), k) for k, (e, v) in enumerate(solutions))
            localisation, retenue = AMBIGUE, None
            if len(solutions) == 1:
                localisation, retenue = PROUVEE, solutions[0]
            elif notes[0][0] <= 0.5 * taille and notes[1][0] >= notes[0][0] + 1:
                localisation, retenue = PROBABLE, solutions[notes[0][1]]
            suspects = tuple(dict.fromkeys(self._suspect(r, solutions[k][1][r]) for _, k in notes
                                           for r in solutions[k][0]))
            if retenue is None:
                return [Anomalie(AMBIGUE, None, suspects, descriptions, types)]
            return [Anomalie(localisation, self._suspect(r, retenue[1][r]),
                             suspects if localisation == PROBABLE else (self._suspect(r, retenue[1][r]),),
                             tuple(contraintes[i].description for i in groupe if r in contraintes[i].refs),
                             tuple(dict.fromkeys(contraintes[i].type for i in groupe if r in contraintes[i].refs)))
                    for r in retenue[0]]
        return [Anomalie(MULTIPLE, None, tuple(self._suspect(r, None) for r in refs), descriptions, types)]

    def _corriger(self, contraintes: list[Contrainte], essai: tuple[Ref, ...]) -> dict[Ref, Fraction] | None:
        """Valeurs qui, pour ces seules cellules, rétablissent toutes les contraintes ; None si c'est impossible."""
        inconnues = set(essai) | self._libres
        concernees = [c for c in contraintes if inconnues & set(c.refs)]
        if len(essai) > 1 and any(c.produit and set(c.produit[1:]) <= set(essai) for c in concernees):
            return None  # deux facteurs libres d'un même produit : toujours soluble, donc sans valeur de preuve
        solveur = self._solveur()
        solveur.add(*(self._formule(c, inconnues) for c in concernees))
        if solveur.check() != z3.sat:
            return None
        valeurs = {}
        for ref in essai:  # la solution affichable la plus proche du modèle, si elle existe
            brute = solveur.model().eval(self._variable(ref), model_completion=True)
            if not z3.is_rational_value(brute):
                return None
            exacte = Fraction(brute.numerator_as_long(), brute.denominator_as_long())
            c = self._cellule(ref)
            pas = Fraction(c.facteur, 10 ** max(c.decimales, 2 if c.nature == "montant" else 0))
            retenue = exacte
            for candidate in dict.fromkeys((round(exacte / pas) * pas, math.floor(exacte / pas) * pas,
                                            math.ceil(exacte / pas) * pas)):
                solveur.push()
                solveur.add(self._variable(ref) == self._reel(candidate))
                possible = solveur.check() == z3.sat
                solveur.pop()
                if possible:
                    retenue = candidate
                    break
            solveur.add(self._variable(ref) == self._reel(retenue))
            if solveur.check() != z3.sat:
                return None
            valeurs[ref] = retenue
        return valeurs

    def _vraisemblance(self, ref: Ref, attendu: Fraction) -> float:
        """Distance de lecture entre la valeur lue et l'attendue ; 0,5 pour une confusion OCR courante."""
        c = self._cellule(ref)
        pas = 10 ** max(c.decimales, 2 if c.nature == "montant" else 0)
        lu, vise = self._valeurs[ref] / c.facteur * pas, attendu / c.facteur * pas
        note = (3.0 if lu * vise < 0 else 0.0) + (0.0 if vise.denominator == 1 else 3.0)
        a, b = str(abs(int(lu))), str(abs(int(vise)))
        rang = [float(j) for j in range(len(b) + 1)]
        for i, x in enumerate(a, 1):
            ancien, rang = rang, [float(i)]
            for j, y in enumerate(b, 1):
                cout = 0.0 if x == y else 0.5 if frozenset((x, y)) in _CHIFFRES_PROCHES else 1.0
                rang.append(min(ancien[j] + 1, rang[-1] + 1, ancien[j - 1] + cout))
        return note + rang[-1]


_CHIFFRES_PROCHES = frozenset(map(frozenset, ("08", "06", "09", "17", "14", "27", "35", "38", "49", "56", "68", "89")))


# --------------------------------------------------------------------------- index et recherche

_VIDES_RECHERCHE = frozenset("le la les l un une des du de d et ou a au aux en dans sur par pour est the of and"
                              .split())
# Répétitions bornées : sans elles, un long texte hostile coûte un temps quadratique.
_RE_NOMBRE_TEXTE = re.compile(r"(?<![\w.,/-])(-?(?:\d{1,3}(?:[ \u00a0\u202f]\d{3}){1,6}|\d+)(?:[.,]\d+)?"
                              rf"\s?(?:{_DEVISE}))(?!\w)")
_RE_NOMBRE_REQUETE = re.compile(r"(?<![\w.,/-])\d{1,3}(?:[ \u00a0\u202f]\d{3}){1,6}(?:[.,]\d+)?(?![\w/])"
                                r"|(?<![\w.,/-])\d+(?:[.,]\d+)?(?![\w/-])")
_RE_IDENTIFIANT = re.compile(r"\b(?=[A-Z0-9/-]{0,60}\d)[A-Z]{2,20}[A-Z0-9]{0,20}(?:[-/][A-Z0-9]{1,20}){1,6}\b"
                             r"|\b[\w.+-]{1,64}@[\w-]{1,64}\.[\w.]{1,64}\b")
_RE_NOM_PROPRE = re.compile(r"\b[A-ZÀ-Ý][\w'’-]+(?: (?:de |du |des |d['’])?[A-ZÀ-Ý][\w'’-]*)*")


@dataclass(frozen=True, slots=True)
class Resultat:
    type: str  # tableau, cellule, schema, paragraphe, titre, code
    score: float
    source: str
    bloc: str
    texte: str
    valeur: Decimal | None
    metadonnees: dict


@dataclass(slots=True)
class _Entree:
    type: str
    source: str
    bloc: str
    texte: str
    entites: tuple[str, ...]  # normalisées
    valeurs: tuple[Decimal, ...]
    metadonnees: dict
    valeur: Decimal | None = None
    termes: Counter = field(default_factory=Counter)
    trigrammes: frozenset = frozenset()


def _termes(texte: str) -> list[str]:
    mots = [m for m in normaliser(texte).split() if m not in _VIDES_RECHERCHE]
    mots = [m[:-1] if len(m) > 3 and m[-1] in "sx" and not m.isdigit() else m for m in mots]
    nombres = (analyser_nombre(t[0]) for t in _RE_NOMBRE_REQUETE.finditer(texte))
    return mots + [_jeton(n.valeur) for n in nombres if n]


def _jeton(valeur: Decimal) -> str:
    """Terme commun à « 1 200 », « 1200,00 » et « 1.200,00 »."""
    return f"n:{Fraction(valeur)}"


def _trigrammes(texte: str) -> frozenset[str]:
    return frozenset(f"  {m} "[i:i + 3] for m in normaliser(texte).split() if m not in _VIDES_RECHERCHE
                     for i in range(len(m) + 1))


class IndexeurMultimodalSouverain:
    """Index en mémoire, local et déterministe, des blocs et des cellules d'un corpus."""

    def __init__(self, parseur: ParseurDocumentStructure | None = None,
                 validateur: ValidateurArithmetiqueZ3 | None = None) -> None:
        self._parseur = parseur or ParseurDocumentStructure()
        self._validateur = validateur or ValidateurArithmetiqueZ3()
        self._entrees: dict[str, list[_Entree]] = {}
        self.documents: dict[str, DocumentStructure] = {}
        self.rapports: dict[str, RapportValidation] = {}

    def indexer(self, texte: str, source: str) -> RapportValidation:
        """Analyse, valide et indexe un document ; une même source remplace sa version précédente."""
        document = self._parseur.analyser(texte, source)
        rapport = self._validateur.valider(document)
        anomalies: dict[tuple[str, str], str] = {}
        for anomalie in rapport.anomalies:
            for suspect in (anomalie.cellule,) if anomalie.cellule else anomalie.suspects:
                anomalies[(suspect.tableau, suspect.adresse)] = anomalie.localisation
        entrees: list[_Entree] = []
        for bloc in document.blocs:
            commun = {"section": bloc.section, "legende": bloc.legende, "ligne_source": bloc.ligne_source}
            if isinstance(bloc, Tableau):
                entrees += self._entrees_tableau(bloc, source, commun, rapport.verdict, anomalies)
            elif isinstance(bloc, Schema):
                libelles = [libelle for _, libelle in bloc.noeuds]
                fleches = [f"{li.source} -> {li.cible}" + (f" ({li.libelle})" if li.libelle else "")
                           for li in bloc.liens]
                entrees.append(_Entree("schema", source, bloc.identifiant,
                                       "\n".join(filter(None, [bloc.legende, *(fleches or libelles or [bloc.texte])])),
                                       tuple(map(normaliser, libelles)), (),
                                       commun | {"format": bloc.format, "genre": bloc.genre, "noeuds": libelles}))
            else:
                montants = [n for t in _RE_NOMBRE_TEXTE.finditer(bloc.texte) if (n := analyser_nombre(t[1]))]
                noms = _RE_IDENTIFIANT.findall(bloc.texte) + _RE_NOM_PROPRE.findall(bloc.texte)
                entrees.append(_Entree(bloc.type, source, bloc.identifiant, bloc.texte,
                                       tuple(dict.fromkeys(map(normaliser, noms))),
                                       tuple(n.valeur * n.facteur for n in montants),
                                       commun | {"corrections_ocr": len(bloc.corrections)}))
        for entree in entrees:
            contexte = f"{entree.texte}\n{entree.metadonnees['legende']}\n{entree.metadonnees['section']}"
            entree.termes = Counter(_termes(contexte))
            entree.trigrammes = _trigrammes(contexte)
            if entree.valeur is not None:
                entree.termes[_jeton(entree.valeur)] = 1
        self._entrees[source] = entrees
        self.documents[source], self.rapports[source] = document, rapport
        return rapport

    @staticmethod
    def _entrees_tableau(t: Tableau, source: str, commun: dict, verdict: str, anomalies: dict) -> list[_Entree]:
        etiquettes = [t.libelle(i) for i in range(1, len(t.lignes) + 1)]
        base = commun | {"format": t.format, "validation": verdict}
        sortie = [_Entree("tableau", source, t.identifiant, "\n".join(filter(None, [t.legende, t.en_markdown()])),
                          tuple(normaliser(e) for e in etiquettes if e), (),
                          base | {"colonnes": list(t.entetes), "lignes": len(t.lignes),
                                  "anomalies": sorted(a for bloc, a in anomalies if bloc == t.identifiant)})]
        for etiquette, ligne in zip(etiquettes, t.lignes, strict=True):
            entites = tuple(dict.fromkeys(normaliser(c.texte) for c in ligne if c.nature in ("texte", "code")))
            for c in ligne:
                if c.nature == "vide":
                    continue
                entete = t.entetes[c.colonne - 1]
                texte = f"{etiquette} | {entete} : {c.texte}" if c.texte != etiquette else f"{entete} : {c.texte}"
                valeur = None if c.valeur is None else c.valeur * c.facteur
                sortie.append(_Entree(
                    "cellule", source, t.identifiant, texte, entites, () if valeur is None else (valeur,),
                    base | {"adresse": c.adresse, "ligne": etiquette, "colonne": entete, "nature": c.nature,
                            "role": t.roles[c.colonne - 1], "unite": c.unite, "date": c.date_iso, "brut": c.brut,
                            "corrigee_ocr": c.corrigee, "anomalie": anomalies.get((t.identifiant, c.adresse), "")},
                    valeur))
        return sortie

    def retirer(self, source: str) -> bool:
        self.documents.pop(source, None)
        self.rapports.pop(source, None)
        return self._entrees.pop(source, None) is not None

    def rechercher(self, requete: str = "", *, colonne: str | None = None, entite: str | None = None,
                   minimum: Decimal | int | str | None = None, maximum: Decimal | int | str | None = None,
                   types: Iterable[str] | None = None, source: str | None = None, k: int = 10) -> list[Resultat]:
        """Filtres structurels exacts, puis classement BM25 et trigrammes (les fautes de lecture restent trouvables).

        ``colonne`` et ``entite`` se comparent mot à mot ; une colonne de nom identique l'emporte dans son tableau.
        Les bornes sont incluses et portent sur la valeur en unités (12 k€ vaut 12000).
        """
        if k < 1:
            raise ValueError("k >= 1 attendu")
        bas = None if minimum is None else Decimal(str(minimum))
        haut = None if maximum is None else Decimal(str(maximum))
        genres = None if types is None else frozenset(types)
        candidates = [e for nom, entrees in self._entrees.items() if source in (None, nom) for e in entrees
                      if genres is None or e.type in genres]
        if colonne is not None:
            candidates = self._par_colonne(candidates, colonne)
        if entite is not None:
            mots = set(normaliser(entite).split())
            candidates = [e for e in candidates if mots and any(mots <= set(n.split()) for n in e.entites)]
        if bas is not None or haut is not None:
            candidates = [e for e in candidates if any((bas is None or v >= bas) and (haut is None or v <= haut)
                                                       for v in e.valeurs)]
        notes = self._noter(requete, candidates) if requete.strip() else [1.0] * len(candidates)
        classes = sorted(((n, i) for i, n in enumerate(notes) if n > 0), key=lambda x: (-x[0], x[1]))
        return [Resultat(e.type, round(n, 6), e.source, e.bloc, e.texte, e.valeur, dict(e.metadonnees))
                for n, i in classes[:k] for e in (candidates[i],)]

    @staticmethod
    def _par_colonne(entrees: list[_Entree], colonne: str) -> list[_Entree]:
        vise = normaliser(colonne)
        cellules = [(e, normaliser(e.metadonnees["colonne"])) for e in entrees if e.type == "cellule"]
        exactes = {e.bloc for e, nom in cellules if nom == vise}
        mots = set(vise.split())
        return [e for e, nom in cellules if mots and (nom == vise if e.bloc in exactes else mots <= set(nom.split()))]

    @staticmethod
    def _noter(requete: str, entrees: list[_Entree]) -> list[float]:
        termes, grammes = set(_termes(requete)), _trigrammes(requete)
        if not entrees:
            return []
        moyenne = sum(e.termes.total() for e in entrees) / len(entrees) or 1.0
        idf = {}
        for terme in termes:
            df = sum(terme in e.termes for e in entrees)
            idf[terme] = math.log(1 + (len(entrees) - df + 0.5) / (df + 0.5))
        bm25 = [sum(idf[t] * e.termes[t] * 2.2 / (e.termes[t] + 1.2 * (0.25 + 0.75 * e.termes.total() / moyenne))
                    for t in sorted(termes) if t in e.termes) for e in entrees]
        sommet = max(bm25) or 1.0
        proches = [len(grammes & e.trigrammes) / len(grammes) if grammes else 0.0 for e in entrees]
        return [b / sommet + 0.4 * p if b > 0 or p >= 0.5 else 0.0 for b, p in zip(bm25, proches, strict=True)]
