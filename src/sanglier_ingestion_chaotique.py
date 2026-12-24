"""Sanglier d'Érymanthe (v1.54, étape 65) — Travail IV des 12 Travaux d'Hercule : remise en ordre d'un texte
dégradé (encodage cassé, erreurs d'OCR, colonnes mêlées) et preuve qu'aucun montant n'a changé en chemin.

Un texte sorti d'un scanner ou d'un mauvais export arrive en désordre. Le réparer à la légère est pire que de le
laisser : un « 1O 5OO,OO € » mal relu devient 500 €, et personne ne le voit. Ce module ne corrige que ce que le
contexte impose, journalise chaque substitution, relit les montants deux fois (sur le texte brut, puis sur le
texte réparé) et remet le bilan à Z3. S'il reste un doute, il le dit et ne certifie pas.
Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et `z3-solver`.

Chaîne de traitement
--------------------
1. Encodage (`NormaliseurEncodageEtBruit.reparer_encodage`). UTF-8 relu en cp1252 ou en Latin-1 : chaque suite
   qui forme un caractère UTF-8 valide et plausible est redécodée, trois passes au plus (mojibake double).
   Octets cp1252 lus en Latin-1 (« \\x80 » pour « € »), espaces insécables, tirets typographiques, caractères
   invisibles et de contrôle ; forme NFC. Le signe moins U+2212 reste un signe, un tiret cadratin n'en devient
   jamais un.
2. Nombres (`ReparateurOCRContextuel.reparer_nombres`). O -> 0, l et I -> 1, seulement dans un jeton que son
   contexte désigne comme un montant, un pourcentage, une date valide, une suite de groupes (téléphone, SIRET)
   ou un nombre qui commence par un vrai chiffre. « 10l », « O2 », « Il 500 € » ne sont pas touchés.
3. En-têtes et pieds de page (`retirer_entetes_pieds`). Une ligne est retirée si elle revient au même bord d'au
   moins 60 % des pages, avec les mêmes nombres ou un numéro qui suit la page. Une ligne qui porte un montant
   n'est jamais retirée.
4. Colonnes (`ReconstructeurColonnesChaotiques`). Un couloir vertical vide, commun à trois lignes ou plus, sépare
   des colonnes. Elles ne sont remises bout à bout que si chacune se lit comme de la prose (phrases qui se
   poursuivent d'une ligne à l'autre) ; un tableau reste tel quel, ses lignes portent le lien libellé-montant.
5. Césures (`recoller_cesures`). « trait-⏎ement » -> « traitement ». Le trait d'union est gardé quand il est
   lexical (« sous-⏎traitant », « peut-⏎être », « Saint-⏎Denis ») ou attesté ailleurs dans le document.
6. Mots (`reparer_mots`). 0 -> O (ou o) entre deux lettres d'un mot par ailleurs purement alphabétique.
7. Certificat (`CertificateurIntegriteZ3`). Trois bilans sont remis à Z3 : chaque montant lu sur le brut se
   retrouve autant de fois dans le texte réparé ; chaque chiffre du brut se retrouve dans le texte réparé ou
   dans une ligne retirée, au journal des substitutions près (une correction non journalisée fait donc échouer
   la preuve) ; les totaux de contrôle de l'appelant (somme, nombre de montants, liste) sont tenus. Z3 cherche
   une violation : UNSAT rend `INGESTION_CERTIFIEE_Z3`. Toute violation, tout chiffre suivi d'une devise qui n'a
   pas pu être lu, toute lecture ambiguë que les totaux ne tranchent pas, tout désaccord entre Z3 et le calcul
   refait en Python rend `ALERTE_DERIVE_NUMERIQUE_Z3`. Une lecture ambiguë est levée quand Z3 prouve qu'aucune
   autre combinaison de lectures ne tient la somme attendue.

Limites
-------
- Le certificat dit que la réparation n'a changé aucun montant. Un chiffre déjà faux dans le texte reçu (3 lu 8)
  n'est visible que par un total de contrôle ; deux erreurs qui se compensent, que par `montants_attendus`.
- Seules les confusions O/0 et l, I/1 sont corrigées. Les autres (S/5, B/8, Z/2) rendent le montant illisible
  (« 1 2S0,00 € ») ou ambigu (« 1S 500,00 € ») : il est signalé, pas deviné. Après un mot de classement (« Lot B
  500,00 € »), une lettre est lue comme un repère.
- Le lecteur du brut et le réparateur partagent la grammaire des montants et la règle du premier groupe ; le
  bilan des chiffres et les totaux de contrôle n'en dépendent pas.
- Des parenthèses comptables ne valent pas un signe moins. « 1.234 € » se lit 1234, « 1,234 € » se lit 1,234.
- Un premier groupe entièrement devenu un mot (liste `_MOTS`) se lit comme ce mot : « sol 500,00 € » pour
  « 501 500,00 € ». Une désignation courte collée au prix (« Modélisation 3D 500,00 € ») donne une alerte : 500 ou
  30 500 € sont deux lectures possibles, et un total de contrôle tranche.
- Sans devise, un nombre n'est un montant que par ses deux décimales. S'il a perdu sa virgule, ou tous ses chiffres
  (« B,Iz »), il n'est ni lu ni signalé.
- Sans dictionnaire, une césure se décide par le document, puis par une liste de composés français.
- Un titre de tableau répété en haut de chaque page est retiré comme un en-tête. Toute ligne retirée est rendue
  dans `reparations.lignes_retirees`.
- Deux colonnes sans couloir vide, ou alternées ligne à ligne, ne sont pas détectées.
- L'empreinte scelle le contenu du certificat ; elle ne dit pas qui l'a émis (voir le bouclier de l'étape 62).

Banc : `python src/sanglier_ingestion_chaotique.py --banc` (80 documents corrompus, cinq familles).
"""
from __future__ import annotations

import argparse
import bisect
import contextlib
import decimal
import functools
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
from collections import Counter
from dataclasses import dataclass, fields
from datetime import date
from itertools import pairwise, zip_longest
from pathlib import Path
from typing import NamedTuple

import z3

VERSION = "1.54"
SCHEMA = "usine-gnj/sanglier-ingestion-chaotique/1"

INGESTION_CERTIFIEE_Z3 = "INGESTION_CERTIFIEE_Z3"
ALERTE_DERIVE_NUMERIQUE_Z3 = "ALERTE_DERIVE_NUMERIQUE_Z3"
STATUTS = (INGESTION_CERTIFIEE_Z3, ALERTE_DERIVE_NUMERIQUE_Z3)

MONTANTS_CONSERVES = "MONTANTS_CONSERVES"
CHIFFRES_CONSERVES = "CHIFFRES_CONSERVES"
SOMME_ATTENDUE = "SOMME_ATTENDUE"
CARDINAL_ATTENDU = "CARDINAL_ATTENDU"
MONTANTS_ATTENDUS = "MONTANTS_ATTENDUS"
INVARIANTS = (MONTANTS_CONSERVES, CHIFFRES_CONSERVES, SOMME_ATTENDUE, CARDINAL_ATTENDU, MONTANTS_ATTENDUS)

MONTANT_ILLISIBLE = "MONTANT_ILLISIBLE"
LECTURE_AMBIGUE = "LECTURE_AMBIGUE"
INVARIANT_INAPPLICABLE = "INVARIANT_INAPPLICABLE"
DIVERGENCE_PREUVE = "DIVERGENCE_PREUVE"
MOTIFS = (*INVARIANTS, MONTANT_ILLISIBLE, LECTURE_AMBIGUE, INVARIANT_INAPPLICABLE, DIVERGENCE_PREUVE)

SAT, UNSAT, INDETERMINE = "SAT", "UNSAT", "INDETERMINE"
PROUVES, REFUTES, INDETERMINES = "INVARIANTS_PROUVES_Z3", "INVARIANTS_REFUTES_Z3", "PREUVE_INDETERMINEE"

MONTANT, POURCENTAGE, DATE, SUITE, NOMBRE, MOT = "MONTANT", "POURCENTAGE", "DATE", "SUITE", "NOMBRE", "MOT"
CONTEXTES = (MONTANT, POURCENTAGE, DATE, SUITE, NOMBRE, MOT)
REORDONNE, TABLEAU, PROSE_INCERTAINE = "REORDONNE", "TABLEAU", "PROSE_INCERTAINE"
SANS_DEVISE = "SANS_DEVISE"

BUDGET_P50_MS = 2.0
DELAI_Z3_MS = 2_000
MAX_TEXTE = 400_000
BITS_PAR_CHIFFRE = 22
MAX_REGLES = 100_000
MAX_ATTENDUS = 2_000
MAX_DETAILS = 400
MAX_CHIFFRES = 15
MAX_TERMES_Z3 = 40_000
PASSES_MOJIBAKE = 3
LIGNES_MIN_COLONNES = 3
PROFONDEUR_BANDEAU = 4
MICRO = 10**6
GRAINE_BANC = 65
FAMILLES_BANC = ("MOJIBAKE", "CESURES_ET_PAGES", "OCR_NUMERIQUE", "COLONNES", "PIEGES_MONTANTS")
DOCUMENTS_PAR_FAMILLE = 16
HORS_SCELLE = ("empreinte_sha256", "latence_ms", "duree_ms")


class ErreurSanglier(ValueError):
    """Entrée refusée : texte absent ou démesuré, règles illisibles ou contradictoires."""


def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256(donnees: str | bytes) -> str:
    octets = donnees if isinstance(donnees, bytes) else donnees.encode("utf-8", "surrogatepass")
    return hashlib.sha256(octets).hexdigest()


# ------------------------------------------------------------------------------------ caractères et encodage
_CP1252 = {octet: bytes([octet]).decode("cp1252") for octet in range(0x80, 0xA0)
           if octet not in (0x81, 0x8D, 0x8F, 0x90, 0x9D)}
_OCTET = {**{chr(octet): octet for octet in range(0x80, 0x100)}, **{c: octet for octet, c in _CP1252.items()}}
_SUITE = "".join(c for c, octet in _OCTET.items() if octet < 0xC0)
_LONGUEURS = {**dict.fromkeys("\u00c2\u00c3\u00c4\u00c5\u00c6\u00cb\u00cc", 2), "\u00e2": 3, "\u00ef": 3,
              "\u00f0": 4}
_RE_MOJIBAKE = re.compile(f"[{''.join(_LONGUEURS)}][{_SUITE}]{{1,3}}")
_RE_APRES_NOMBRE = re.compile("[0-9][ \u00a0]?\\Z")
_RE_SAUTS = re.compile("\r\n?|[\x0b\u2028\u2029]")
_RE_SAUT = re.compile("\n")
_RE_SURROGAT = re.compile("[\ud800-\udfff]")
_RE_C1 = re.compile("[\x80-\x9f]")
_RE_ESPACES = re.compile("[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")
_RE_INVISIBLES = re.compile("[\x00-\x08\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_RE_TRAIT_CONDITIONNEL = re.compile(r"(?<=[^\W\d_])\u00ad(?=[ \t]*\n[ \t]*[^\W\d_]| {2}|\t)")
_RE_A_CIRCONFLEXE = re.compile("(?:Ã‚|Â)+ ")
_RE_A_GRAVE = re.compile(r"Ã (?=[ .,;:!?)\]\n]|$)")
_RE_MOINS_UNAIRE = re.compile("(?<![0-9)%€] )(?<![0-9)%€])\u2212 ?(?=[0-9]|[OlI][0-9OolI]*[ ,.][0-9O])")
_RE_CADRATIN = re.compile("[\u2014\u2015](?<!\\w.)(?=[0-9])")
_RE_TIRETS = re.compile("[\u2010-\u2015\u2043\u2212\ufe58\ufe63\uff0d]")


def _plausible(code: int, avant: str) -> bool:
    """Un décodage n'est retenu que s'il rend un caractère d'un document latin. `avant` : les deux caractères qui
    précèdent. « 5 Å » suivi d'une espace insécable est une longueur, pas un « Š ». Les accents combinants sont ceux
    de l'UTF-8 décomposé (macOS). « ƒ », « ˆ » et « ˜ » sont des octets de cp1252 relus une fois de plus."""
    if 0x140 <= code <= 0x17F:
        return not _RE_APRES_NOMBRE.search(avant)
    if code == 0x192:
        return avant[-1:] in ("\u0192", "\u201e", "\x83", "\x84")
    return (code < 0x140 or 0x2000 <= code <= 0x27BF or 0xFB00 <= code <= 0xFB06 or code >= 0x1F000
            or code in (0x2C6, 0x2DC, 0x300, 0x301, 0x302, 0x303, 0x308, 0x30A, 0x30C, 0x327, 0xFEFF, 0xFFFD))


def _decoder(m: re.Match) -> str:
    suite = m.group()
    longueur = _LONGUEURS[suite[0]]
    if len(suite) < longueur:
        return suite
    try:
        caractere = bytes([_OCTET[c] for c in suite[:longueur]]).decode("utf-8")
    except UnicodeDecodeError:
        return suite
    avant = m.string[max(0, m.start() - 2):m.start()]
    return caractere + suite[longueur:] if _plausible(ord(caractere), avant) else suite


def _tirets(texte: str) -> tuple:
    """(texte, nombre de tirets ramenés à « - »), sans changer le signe d'un nombre : U+2212 devant un nombre s'y
    colle (c'est un signe), un tiret cadratin en est écarté (c'est une ponctuation)."""
    moins = 0
    if "\u2212" in texte:
        texte, moins = _RE_MOINS_UNAIRE.subn("-", texte)
    texte, cadratins = _RE_CADRATIN.subn("- ", texte)
    texte, autres = _RE_TIRETS.subn("-", texte)
    return texte, moins + cadratins + autres


# ------------------------------------------------------------------------------------ grammaire des montants
_C = "0-9OolI"
_PLI = str.maketrans("OolI", "0011")
_DEVISES = {"€": "EUR", "EUR": "EUR", "EURO": "EUR", "EUROS": "EUR", "$": "USD", "USD": "USD", "£": "GBP",
            "GBP": "GBP", "CHF": "CHF"}
_MULTIPLES = {"": 1, "k": 10**3, "K": 10**3, "M": 10**6, "Md": 10**9}
_DEV = r"(?:(?:k|K|Md|M)?(?:€|\$|£|(?:EUR|USD|GBP|CHF|[Ee]uros?|EUROS?)(?![^\W\d_])))"
_DEV_APRES = (r"(?P<mult>k|K|Md|M)?(?P<dev>€|\$|£|(?:EUR|USD|GBP|CHF|[Ee]uros?|EUROS?)(?![^\W\d_]))")


def _motif_montant(c: str) -> re.Pattern:
    """Un nombre écrit à la française, à l'anglaise ou à la suisse, avec ou sans devise ; `c` est la classe des
    caractères admis comme chiffres."""
    zero = "[0Oo]" if "O" in c else "0"
    return re.compile(
        rf"(?<![^\W_])(?<![?\ufffd])(?<![0-9][.,/'’])(?P<signe0>-(?=[€$£]))?"
        rf"(?:(?P<pre>[€$£]|(?:EUR|USD|GBP|CHF)(?=[ 0-9+-])) ?)?"
        rf"(?P<signe>[-+](?=[{c}]))?"
        rf"(?P<ent>[{c}]{{1,3}}(?: [{c}]{{3}}){{1,6}}|(?!{zero}\.)[{c}]{{1,3}}(?:\.[{c}]{{3}}){{1,6}}(?!\.?[0-9])"
        rf"|[{c}]{{1,3}}(?:['’][{c}]{{3}}){{1,6}}|[{c}]{{1,3}}(?:,[{c}]{{3}}){{1,6}}(?=\.[{c}]{{2}}(?![^\W_]))"
        rf"|[{c}]+)"
        rf"(?P<dec>[.,][{c}]{{1,6}})?(?: {{0,2}}{_DEV_APRES}|(?![^\W_]|[.,/'’]?[0-9]))")


_RE_STRICT, _RE_BRUT = _motif_montant("0-9"), _motif_montant(_C)
_RE_POURCENT = re.compile(r" ?%")
_RE_UNITE = re.compile(
    r" ?(?:[%‰°]|(?:[kcmd]?m[²³23]?|[kmc]?g|[cmh]?l|L|t|h|min|s|[kMG]?Wh?|[kM]?[VA]|Hz|pts?|points?|jours?|j|ans?"
    r"|mois|fois|millions?|milliards?|milliers?|unités?|pièces?|heures?|tonnes?)(?![^\W_]))")
_RE_CHIFFRE = re.compile("[0-9]")
_RE_CONFUSION = re.compile("[OolI]")
_RE_GROUPES = re.compile(rf"[{_C}]+")
_RE_ANNONCE = re.compile(
    r"(?:[:=(] ?|  |\t|(?<![^\W_])[-+]|(?<![^\W_])(?i:de|à|soit|est|vaut|total|montant|somme|solde|prix|ht|ttc"
    r"|tva|pour|payer|verser) )\Z")
_RE_LITRE = re.compile(r"(?:[0-9]|(?<![^\W_])(?:au|par|le|du)|/) ?\Z")
_RE_CLASSEUR = re.compile(
    r"(?<![^\W_])(?i:titre|annexe|tranche|cat[ée]gorie|classe|lot|phase|niveau|article|groupe|type|zone|partie|livre|"
    r"chapitre|section|volume|tome|[ée]tape|r[ée]gime|palier|coll[èe]ge|bloc|option|formule|appendice|tableau|"
    r"figure|plan|b[âa]timent|taille|choix|variante|version|appartement|hall|porte|poste|produit|mod[èe]le|s[ée]rie|"
    r"contrat|classement|indice|vitamine)s? \Z")
_CONFUSIONS = "SsBZzGgQDqb"
_PLI_LARGE = str.maketrans("OolI" + _CONFUSIONS, "0011" + "55822690096")
_X = f"{_C}{_CONFUSIONS}?\ufffd"
_RE_PARASITE = re.compile(f"[{_CONFUSIONS}?\ufffd]")
_RE_QUEUE = re.compile(rf"(?<![^\W_])(?:[{_X}]+|[^\W_]*[0-9][\w?\ufffd]*)\Z")
_RE_SEPARATEUR = re.compile("[ .,'’]")
_ELISIONS = ("l", "d", "L", "D")
_UNITES = ("Go", "GO", "Gb", "GB", "go")
_MOTS = ("bob", "bol", "dol", "dos", "lob", "os", "sol", "zoo")  # mots faits de lettres prises pour des chiffres
_SANS_LETTRE = r"(?![^\W\d_])"
_RE_ANCRE = re.compile(  # ce qui annonce un montant : une devise, ou deux décimales
    rf"€|\$|£|EUR(?:OS?)?{_SANS_LETTRE}|USD{_SANS_LETTRE}|GBP{_SANS_LETTRE}|CHF{_SANS_LETTRE}|Euros?{_SANS_LETTRE}"
    rf"|euros?{_SANS_LETTRE}|\.[{_X}]{{2}}(?![^\W_])|,[{_X}]{{2}}(?![^\W_])")
_RE_AVANT_ANCRE = re.compile(
    rf"(?<![^\W_])(?P<ent>[{_X}]{{1,3}}(?:[ .,'’][{_X}]{{3}}){{1,6}}|[{_X}]+)(?P<dec>[.,][{_X}]{{1,2}})?"
    r" {0,2}(?:k|K|Md|M)?\Z")
_RE_CHIFFRE_AVANT = re.compile(r"\S*[0-9] {0,2}(?:k|K|Md|M)?\Z")
_RE_APRES_ANCRE = re.compile(rf" ?[-+]?(?P<ent>[{_X}]+(?:[ ,.'’][{_X}]{{3}}){{0,6}})(?:[.,][{_X}]{{1,2}})?(?![^\W_])")
_RE_TETE_ABIMEE = re.compile(rf"(?<![^\W_])(-?)([{_X}]{{1,3}}) \Z")
_RE_GROUPE_AVANT = re.compile(rf"(?<![^\W_])[{_X}]{{1,3}} \Z")
_RE_PUCE_PERDUE = re.compile("^\ufffd ", re.MULTILINE)
_RE_PERDU = re.compile(  # un caractère perdu contre un chiffre, ou à la place d'une devise ; « n° » abîmé est admis
    "[0-9][^\\s\ufffd]{0,12}\ufffd|[0-9] {1,2}\ufffd(?![^\\W\\d_])|(?<![nN])\ufffd[^\\s\ufffd]{0,12}[0-9]")
# Ce qui peut être le premier groupe d'un nombre coupé en deux, après un mot ou un « : ».
_TETE = rf"(?:(?<=[^\W\d_] )|(?<=[:=(] ))([0-9][{_C}]{{0,2}}|[lI]O{{1,2}}|l)"
_RE_NOMBRE_COUPE = re.compile(rf"[{_C}]\n[0-9]{{3}}")
_RE_VIRGULE_ISOLEE = re.compile(rf"(?<=[0-9]), ([0-9]{{2}}) {{0,2}}{_DEV_APRES}")
_RE_ENTIER_AVANT = re.compile(r"(?<![\w.,/])(?:[0-9]{1,3}(?: [0-9]{3}){1,6}|[0-9]{1,21})\Z")
_RE_COUPURE = re.compile(
    rf"{_TETE}\n([0-9]{{3}}(?: [0-9]{{3}}){{0,5}})(?:,([0-9]{{2}}))? {{0,2}}{_DEV_APRES}")
_RE_DOUBLE_ESPACE = re.compile(
    rf"{_TETE}  ([{_C}]{{3}}(?: [{_C}]{{3}}){{0,5}})(?:,([{_C}]{{2}}))? {{0,2}}{_DEV_APRES}")
_LONGUEUR_DEMESUREE = 25  # sept groupes : au-delà, la suite serait lue comme un autre nombre


class _Lecture(NamedTuple):
    micro: int
    devise: str
    debut: int
    fin: int


class _Doute(NamedTuple):
    """Deux lectures possibles d'un même endroit, en millionièmes ; `retenue` est celle du texte réparé."""
    motif: str
    jeton: str
    devise: str
    retenue: int
    alternative: int


def _numeroter(texte: str):
    """Fonction qui rend le numéro de ligne d'une position."""
    sauts = [m.start() for m in _RE_SAUT.finditer(texte)]
    return lambda position: bisect.bisect_left(sauts, position) + 1


def _ecrire(micro: int) -> str:
    """Millionièmes -> écriture décimale exacte, deux décimales au moins."""
    entier, reste = divmod(abs(micro), MICRO)
    decimales = f"{reste:06d}".rstrip("0").ljust(2, "0")
    return f"{'-' if micro < 0 else ''}{entier}.{decimales}"


def _micro(entier: str, decimales: str, signe: str = "", multiple: int = 1) -> int | None:
    if len(entier) > MAX_CHIFFRES:
        return None
    valeur = int(entier + decimales.ljust(6, "0")) * multiple
    return -valeur if signe == "-" else valeur


def _nature(m: re.Match, texte: str) -> tuple | None:
    """(devise, multiplicateur) d'un montant. Sans devise, deux décimales exactement et pas d'unité derrière ;
    avec un point décimal, au moins un millier (« 4.12 » est un numéro d'article)."""
    if m["dev"]:
        return _DEVISES[m["dev"].upper()], _MULTIPLES[m["mult"] or ""]
    if m["pre"]:
        return _DEVISES[m["pre"]], 1
    decimales = m["dec"]
    if not decimales or len(decimales) != 3 or (decimales[0] == "." and len(m["ent"]) < 4):
        return None
    return None if _RE_UNITE.match(texte, m.end()) else ("", 1)


def _examiner(entier: str, decimales: str, avant: str) -> tuple:
    """(rang du premier groupe qui appartient au nombre, lecture ambiguë ?) ; rang -1 : ce n'est pas un nombre.
    Un premier groupe sans vrai chiffre peut être un mot (« Il »), un chiffre romain, un litre ou une puce."""
    premier = _RE_GROUPES.match(entier).group()
    if _RE_CHIFFRE.search(premier):
        return 0, False
    seul = len(premier) == len(entier)
    separateur = "" if seul else entier[len(premier)]
    if separateur in ("'", "’") and premier == "l":  # « l'530.89 » : une élision, ou 1'530.89 à la suisse
        return 1, True
    if (seul and decimales) or (not seul and separateur != " "):  # « O,5O », « l.5OO,OO »
        return 0, False
    if premier[0] in "lI" and "O" in premier and "o" not in premier:  # « lO », « IOO »
        return 0, False
    if seul:
        if set(premier) == {"O"} or (premier in ("l", "I") and _RE_ANNONCE.search(avant)):
            return 0, False
        return -1, False
    if set(premier) == {"l"}:  # « 5 l 500,00 € » : cinq litres, ou une quantité puis 1 500
        return (1, True) if _RE_LITRE.search(avant) else (0, False)
    if premier == "I" and _RE_ANNONCE.search(avant):
        return 0, False
    if set(premier) <= {"O", "o"}:  # une puce, ou un zéro en tête : la valeur est la même
        return 1, False
    return 1, not _RE_CLASSEUR.search(avant)


def _fragment(texte: str, debut: int) -> bool:
    """Le nombre qui commence en `debut` est-il la queue d'un autre, abîmé (« 51B,31 € », « 1 234 ,50 € ») ? Un mot
    entier avant le séparateur (« env.500 € », « Loyer,500 € ») ou une élision (« l'500 ») ne comptent pas."""
    separateur = texte[debut - 1:debut]
    if not separateur or separateur not in ".,/'’":
        return False
    if separateur == "," and texte[max(0, debut - 2):debut - 1] == " ":
        return True
    queue = _RE_QUEUE.search(texte, max(0, debut - 24), debut - 1)
    return bool(queue) and not (separateur in "'’" and queue.group() in _ELISIONS)


def lire_strict(texte: str) -> list:
    """Montants d'un texte propre : des chiffres, et rien d'autre."""
    lectures = []
    for m in _RE_STRICT.finditer(texte):
        nature = _nature(m, texte)
        if nature is None or _fragment(texte, m.start()):
            continue
        entier = "".join(c for c in m["ent"] if c in "0123456789")
        micro = _micro(entier, (m["dec"] or "")[1:], m["signe"] or m["signe0"] or "", nature[1])
        if micro is not None:
            lectures.append(_Lecture(micro, nature[0], m.start(), m.end()))
    return lectures


def _mal_lire(texte: str, latin1: bool) -> str:
    return "".join(chr(o) if latin1 else _CP1252.get(o, chr(o)) for o in texte.encode("utf-8"))


def _formes_corrompues() -> dict:
    """Toutes les écritures corrompues (jusqu'à trois niveaux, cp1252 ou Latin-1) des caractères dont dépend la
    lecture d'un montant. Table bâtie en encodant : le lecteur du brut n'emprunte pas le décodeur du réparateur."""
    cibles = {**dict.fromkeys("\u00a0\u202f\u2009\u2007\u2002\u2003", " "), **dict.fromkeys("‐‑‒–", "-"),
              **dict.fromkeys("\u00ad\u200b\u200c\u200d\u200e\u200f\u2060\ufeff", ""),
              **{c: c for c in "€£\u2212\u2014’²³°éè\ufffd"}}
    formes = {"\x80": "€", "\x96": "-", "\x97": "\u2014", "\x92": "’"}
    for origine, cible in cibles.items():
        niveau = {origine}
        for _ in range(PASSES_MOJIBAKE + 1):
            formes.update(dict.fromkeys(niveau, cible))
            niveau = {_mal_lire(forme, latin1) for forme in niveau for latin1 in (False, True)}
    return formes


_FORMES = _formes_corrompues()
_LONGUEUR_FORME = max(map(len, _FORMES))
_RE_NON_ASCII = re.compile("[^\x00-\x7f]{1,64}")


@functools.lru_cache(maxsize=4096)
def _traduire(suite: str) -> str:
    sortie, i = [], 0
    while i < len(suite):
        for longueur in range(min(_LONGUEUR_FORME, len(suite) - i), 0, -1):
            forme = _FORMES.get(suite[i:i + longueur])
            if forme is not None:
                sortie.append(forme)
                i += longueur
                break
        else:
            sortie.append(suite[i])
            i += 1
    return "".join(sortie)


def lire_brut(texte: str) -> tuple:
    """(montants, lectures ambiguës, jetons illisibles, avertissements) lus sur le texte tel qu'il est arrivé."""
    vue = _RE_NON_ASCII.sub(lambda m: _traduire(m.group()), texte)
    if "Â " in vue:
        vue = _RE_A_CIRCONFLEXE.sub(" ", vue)
    vue = _tirets(_RE_INVISIBLES.sub("", vue))[0]
    lectures, doutes, zones, expliquees, fin_demesuree = [], [], [], set(), -2
    for m in _RE_BRUT.finditer(vue):
        queue = m.start() == fin_demesuree + 1
        if len(m["ent"]) >= _LONGUEUR_DEMESUREE:
            fin_demesuree = m.end()
        nature = _nature(m, vue)
        if nature is None or not (m["dev"] or m["pre"] or _RE_CHIFFRE.search(m.group())):
            continue
        entier, decimales = m["ent"], (m["dec"] or "")[1:].translate(_PLI)
        rang, ambigu = _examiner(entier, decimales, vue[max(0, m.start("ent") - 24):m.start("ent")])
        if rang < 0:
            continue
        groupes = [g.translate(_PLI) for g in _RE_GROUPES.findall(entier)]
        signe = m["signe"] or m["signe0"] or ""
        micro = _micro("".join(groupes[rang:]), decimales, signe, nature[1])
        expliquees.update((m.end(), m.end("dec"), m.start("pre")))
        tronque = len(groupes) - rang > 1 and groupes[rang][0] == "0"  # « 073 551,79 € » : son début manque
        if micro is None or queue or tronque or _fragment(vue, m.start()):
            zones.append((max(vue.rfind(" ", 0, m.start()), vue.rfind("\n", 0, m.start())) + 1, m.end()))
            continue
        lectures.append(_Lecture(micro, nature[0], m.start(), m.end()))
        if ambigu:
            alternative = _micro("".join(groupes), decimales, signe, nature[1])
            doutes.append(_Doute("GROUPE_DE_TETE", m.group(), nature[0], micro,
                                 micro if alternative is None else alternative))
        elif vue[m.start() - 1:m.start()] == " " and _RE_GROUPES.match(entier).end() == 3:
            _douter_de_la_tete(vue, m, decimales, doutes, zones)
    _chercher_les_illisibles(vue, expliquees, zones)
    if ", " in vue:
        for m in _RE_VIRGULE_ISOLEE.finditer(vue):
            entier = _RE_ENTIER_AVANT.search(vue, max(0, m.start() - 28), m.start())
            if entier:
                doutes.append(_douter("VIRGULE_ISOLEE", f"{entier.group()}{m.group()}", m, m[1], "",
                                      entier.group(), m[1]))
    if "  " in vue:
        doutes += [_douter("DOUBLE_ESPACE", m.group(), m, m[2], m[3], m[1] + m[2], m[3])
                   for m in _RE_DOUBLE_ESPACE.finditer(vue)]
    perdus = vue.count("\ufffd")
    if perdus:
        zones += [m.span() for m in _RE_PERDU.finditer(vue)]
    avertissements = [f"{perdus} caractère(s) perdu(s) avant réception (U+FFFD)"] if perdus else []
    return lectures, doutes, _extraire(vue, zones), avertissements


def _extraire(vue: str, zones: list) -> list:
    """Textes des zones, celles qui se chevauchent réunies."""
    reunies = []
    for debut, fin in sorted(zones):
        if reunies and debut < reunies[-1][1]:
            reunies[-1][1] = max(fin, reunies[-1][1])
        else:
            reunies.append([debut, fin])
    return [vue[debut:fin].strip()[-80:] for debut, fin in reunies]


def _nomme(tete: str, avant: str) -> bool:
    """« sol », « Lot B », « 10 Go », « Q1 » : devant un montant, ces caractères nomment-ils quelque chose, ou
    sont-ils un groupe de chiffres mal lu ? Un nombre ne commence pas par un zéro : ni « Q1 » ni « DSI » n'en sont."""
    if tete[0] in "0OoQD":
        return True
    if _RE_CHIFFRE.search(tete):
        return False
    if tete in _UNITES and _RE_CHIFFRE.search(avant[-2:]):
        return True
    return (tete.lower() in _MOTS and not tete.isupper()) or (
        bool(_RE_CLASSEUR.search(avant)) and not _RE_ANNONCE.search(avant))


def _douter_de_la_tete(vue: str, m: re.Match, decimales: str, doutes: list, zones: list) -> None:
    """Ce qui précède un montant en est-il le premier groupe, abîmé ? « 1S 500,00 € » vaut 500 après un repère, ou
    15 500 mal lu : c'est un doute, comme « S 500,00 € », sauf si ces caractères nomment quelque chose. Un caractère
    perdu à cette place rend le montant illisible, sauf si c'est la puce d'une liste."""
    tete = _RE_TETE_ABIMEE.search(vue, max(0, m.start() - 8), m.start())
    if not tete or tete[2] == "?" or not _RE_PARASITE.search(tete[2]):
        return
    avant = vue[max(0, tete.start() - 24):tete.start()]
    plus_haut = _RE_GROUPE_AVANT.search(avant) if len(tete[2]) == 3 else None
    if plus_haut:  # « 1 S00 000,00 € »
        zones.append((tete.start() - len(plus_haut.group()), m.end()))
    elif "\ufffd" in tete[2] or "?" in tete[2]:
        if tete[2] != "\ufffd" or avant[-1:] not in ("", "\n") or len(_RE_PUCE_PERDUE.findall(vue)) < 2:
            zones.append((tete.start(), m.end()))
    elif not _nomme(tete[2], avant):
        suite = "".join(_RE_GROUPES.findall(m["ent"]))
        doutes.append(_douter("CONFUSION_POSSIBLE", vue[tete.start():m.end()], m, suite, decimales, tete[2] + suite,
                              decimales, tete[1]))


def _chercher_les_illisibles(vue: str, expliquees: set, zones: list) -> None:
    """Toute devise et toutes décimales qu'aucun montant lu n'explique, quand ce qui les précède a l'allure d'un
    nombre : « 1 2S0,00 € », « SOO € », « TTC500 € », « 12.05.2024 € »."""
    for m in _RE_ANCRE.finditer(vue):
        debut, fin = m.span()
        devise = vue[debut] not in ".,"
        if fin in expliquees or (devise and debut in expliquees):
            continue
        borne = debut if devise else fin
        colle = _RE_CHIFFRE_AVANT.search(vue, max(0, borne - 40), borne) if devise else None
        jeton = _RE_AVANT_ANCRE.search(vue, max(0, borne - 40), borne)
        if jeton and _nombre_abime(jeton, devise):
            zones.append((jeton.start(), fin))
        elif colle:
            zones.append((colle.start(), fin))
        elif devise:
            suivant = _RE_APRES_ANCRE.match(vue, fin)
            if suivant and _RE_PARASITE.search(suivant["ent"]) and _RE_CHIFFRE.search(suivant["ent"]):
                zones.append((debut, suivant.end()))


def _nombre_abime(m: re.Match, devise: bool) -> bool:
    """Un parasite tient-il la place d'un chiffre ? Avec une devise, il suffit d'un chiffre, de décimales, de
    plusieurs groupes ou de capitales (« SOO € »). Sans devise, il faut des décimales à virgule et un vrai chiffre :
    « logs.gz » et « B1.50 » sont des noms."""
    decimales, chiffre = m["dec"] or "", _RE_CHIFFRE.search(m.group())
    if not _RE_PARASITE.search(m.group()):
        return False
    if not devise:
        return bool(chiffre) and len(decimales) == 3 and (decimales[0] == "," or len(m["ent"]) > 3)
    groupes = _RE_SEPARATEUR.split(m["ent"])
    return (bool(chiffre) or len(decimales) == 3 or len(groupes) > 1 or "\ufffd" in groupes[0]
            or (len(groupes[0]) > 1 and groupes[0].isupper()))


def _douter(motif: str, jeton: str, m: re.Match, entier: str, decimales: str, autre: str, autres_decimales: str,
            signe: str = "") -> _Doute:
    devise, multiple = (_DEVISES[m["dev"].upper()], _MULTIPLES[m["mult"] or ""]) if m["dev"] else ("", 1)

    def lire(chiffres: str, suite: str, signe: str = "") -> int:
        nombre = chiffres.replace(" ", "").translate(_PLI_LARGE)[-MAX_CHIFFRES:]
        return _micro(nombre, (suite or "").translate(_PLI_LARGE), signe, multiple)

    return _Doute(motif, jeton.replace("\n", "⏎"), devise, lire(entier, decimales),
                  lire(autre, autres_decimales, signe))


def _compter(texte: str) -> list:
    """Nombre d'occurrences de chaque chiffre, de 0 à 9. Ce décompte ne dépend d'aucune grammaire."""
    return [texte.count(chiffre) for chiffre in "0123456789"]


def _ranger(decompte: list) -> int:
    """Dix décomptes dans un seul entier, un par tranche de 22 bits. Une somme ou une différence de quatre décomptes
    reste sous 2^21 (400 000 caractères au plus) : rien ne déborde d'une tranche sur l'autre, et l'égalité des entiers
    vaut les dix égalités."""
    return sum(nombre << (BITS_PAR_CHIFFRE * rang) for rang, nombre in enumerate(decompte))


# ------------------------------------------------------------------------------------ normaliseur
_RE_FOLIO = re.compile(r"(?i:(?:[-|] ?)?(?:page|p\.|folio) ?(?P<a>[0-9]{1,4})(?: ?(?:/|sur|de) ?(?P<b>[0-9]{1,4}))?"
                       r"(?: ?[-|])?|(?P<c>[0-9]{1,4}) ?(?:/|sur) ?(?P<d>[0-9]{1,4})|- ?(?P<e>[0-9]{1,4}) ?-)")
_RE_NOMBRES = re.compile("[0-9]+")
_RE_AVANT_FOLIO = re.compile(r"(?i:(?<![^\W_])(?:pages?|p\.|folio)(?: n°)? ?|(?:^|\s)[-|·•] ?| {2,}|\t|^)\Z")
_RE_APRES_FOLIO = re.compile(r" ?(?:/|sur|de) ?[0-9]| [-|·•]| {2,}|\t|[-|·•]?\Z")
_RE_FIN_CESURE = re.compile(r"-[ \t]*\n")
_RE_CESURE = re.compile(r"(?<![^\W\d_])([^\W\d_]+)-[ \t]*\n[ \t]*(?=([^\W\d_]+))")
_RE_MOTS = re.compile(r"[^\W\d_]+(?:-[^\W\d_]+)*")
_LIAISONS = frozenset(("en", "de", "à", "a", "du", "des", "la", "le", "les", "sur", "sous", "au", "aux", "et", "t",
                       "d", "l"))
_RE_TRAIT_LEXICAL = re.compile(
    r"saint-(?![es])|saintes?-(?!t)|"
    r"sous-(?!cri|tra(?:ire|its?$|ction)|tir)|non-(?!obstant|ante|chal|agén)|avant-(?!ag)|quasi-(?!ment)"
    r"|(?:vice|demi|arrière|e)-|après-(?:vente|midi|demain|coup|guerre)|(?:micro|auto)-entrep"
    r"|(?:plus|moins)-(?:values?|perçus?|disant)|mieux-disant|quotes?-parts?|procès-verb|comptes?-(?:rendu|titre)"
    r"|mots?-cl(?:é|ef)|savoir-(?:faire|être)|libre-(?:service|échange)|état-major|main-d$|chef-(?:lieu|d$)"
    r"|grand-(?:livre|chose|père|mère)|porte-(?:monnaie|parole|clés?|documents?)$|bien-(?:être|fondé)"
    r"|hors-(?:bilan|série|taxes?|sujet)$|court-circuit|rendez-vous$|peut-être$"
    r"|ci-(?:dess|après|avant|contre|joint|annex|inclus|devant)|là-(?:bas|haut)$"
    r"|(?:au|là|par|en)-(?:del[àa]$|dess|devant$|dedans$|dehors$)"
    r"|(?:celui|celle|ceux|celles)-(?:ci|là)$|(?:lui|elles?|eux|soi|moi|toi|nous|vous)-mêmes?$|quelques-un"
    r"|(?:vingt|trente|quarante|cinquante|soixante|quatre|dix|cent)-(?:une?|deux|trois|quatre|cinq|six|sept|huit|neuf"
    r"|dix|onze|douze|treize|quatorze|quinze|seize|vingts?)$"
    r"|(?:a|ont|est|sont|était|soit|doit|doivent|peut|peuvent|fait|faut|veut|vient|prend|serait|pourrait|devrait"
    r"|aurait)-(?:ils?|elles?|on|ce)$|[^\W\d_]+ez-vous$|[^\W\d_]+ons-nous$")


def _se_poursuit(avant: str, apres: str) -> bool:
    """La phrase commencée sur la ligne `avant` continue-t-elle sur la ligne `apres` ?"""
    if avant[-1] == "-":
        return len(avant) > 1 and avant[-2].isalpha() and apres[0].isalpha()
    if avant[-1] in ".;:!?":
        return False
    return apres[0].islower() or avant[-1] == "," or (apres[0].isdigit() and avant[-1].islower())


def _jointure(avant: str, apres: str) -> str:
    return "\n" if _se_poursuit(avant.rsplit("\n", 1)[-1], apres.split("\n", 1)[0]) else "\n\n"


class NormaliseurEncodageEtBruit:
    """Encodage, espaces, tirets, caractères invisibles, bandeaux de page et césures."""

    def reparer_encodage(self, texte: str) -> tuple:
        """(texte, compte des réparations par nature)."""
        compte = dict.fromkeys(("mojibake", "cp1252", "espaces", "tirets", "invisibles"), 0)
        texte = _RE_SURROGAT.sub("\ufffd", _RE_SAUTS.sub("\n", texte))
        for _ in range(PASSES_MOJIBAKE):
            avant = len(texte)
            repare = _RE_MOJIBAKE.sub(_decoder, texte)
            if repare == texte:
                break
            compte["mojibake"] += avant - len(repare)
            texte = repare
        if compte["mojibake"]:  # mauvais décodage attesté : l'espace insécable de « à » a pu être normalisée avant
            texte, a_grave = _RE_A_GRAVE.subn("à", texte)
            texte, a_circonflexe = _RE_A_CIRCONFLEXE.subn(" ", texte)
            compte["mojibake"] += a_grave + a_circonflexe + texte.count("Ã ")
            texte = texte.replace("Ã ", "à ")
        if not unicodedata.is_normalized("NFC", texte):
            texte = unicodedata.normalize("NFC", texte)
        texte, compte["cp1252"] = _RE_C1.subn(lambda m: _CP1252.get(ord(m.group()), ""), texte)
        texte, compte["espaces"] = _RE_ESPACES.subn(" ", texte)
        texte, invisibles = _RE_INVISIBLES.subn("", texte)
        texte, compte["tirets"] = _tirets(texte)
        if "\u00ad" in texte:  # trait d'union conditionnel : une césure en fin de ligne, rien ailleurs
            invisibles += texte.count("\u00ad")
            texte = _RE_TRAIT_CONDITIONNEL.sub("-", texte).replace("\u00ad", "")
        compte["invisibles"] = invisibles
        return "\n".join([ligne.rstrip(" \t") for ligne in texte.split("\n")]), compte

    @staticmethod
    def _paginer(texte: str) -> list:
        """Pages séparées par un saut de page, sinon par des folios qui se suivent (« Page 1/3 », « Page 2/3 »)."""
        if "\f" in texte:
            return [page for page in texte.split("\f") if page.strip()]
        lignes = texte.split("\n")
        folios = []
        for rang, ligne in enumerate(lignes):
            nue = ligne.strip()
            m = _RE_FOLIO.fullmatch(nue) if 0 < len(nue) <= 24 and nue[-1] in "0123456789-|" else None
            if m:
                folios.append((rang, int(m["a"] or m["c"] or m["e"]), m["b"] or m["d"]))
        if len(folios) < 2 or any(b[1] != a[1] + 1 or b[2] != a[2] for a, b in pairwise(folios)):
            return [texte]
        bornes = [0, *(rang + 1 for rang, _, _ in folios), len(lignes)]
        pages = ["\n".join(lignes[debut:fin]) for debut, fin in pairwise(bornes)]
        return [page for page in pages if page.strip()]

    def retirer_entetes_pieds(self, texte: str) -> tuple:
        """(texte, lignes retirées, lignes répétées mais gardées parce qu'elles portent un montant, texte retiré)."""
        pages = self._paginer(texte)
        if len(pages) < 2:
            return (pages[0] if "\f" in texte and pages else texte), [], [], ""
        lignes = [page.split("\n") for page in pages]
        otees, retirees, gardees = [set() for _ in pages], [], []
        bords = [[False, False] for _ in pages]
        quorum = max(2, math.ceil(0.6 * len(pages)))
        for bas in (False, True):
            curseurs = [iter([r for r in (range(len(ls) - 1, -1, -1) if bas else range(len(ls))) if ls[r].strip()])
                        for ls in lignes]
            courants = [next(curseur, None) for curseur in curseurs]
            for _ in range(PROFONDEUR_BANDEAU):
                formes = {}
                for page, rang in enumerate(courants):
                    if rang is not None and rang not in otees[page]:
                        forme = _RE_NOMBRES.sub("#", " ".join(lignes[page][rang].split()).casefold())
                        formes.setdefault(forme, []).append(page)
                concernees = max(formes.values(), key=len, default=[])
                if len(concernees) < quorum or not self._memes_nombres(lignes, courants, concernees):
                    break
                modele = lignes[concernees[0]][courants[concernees[0]]].strip()
                porte_montant = bool(lire_strict(modele))
                (gardees if porte_montant else retirees).append(
                    {"ligne": modele[:200], "zone": "BAS" if bas else "HAUT", "pages": len(concernees)})
                for page in concernees:
                    if porte_montant:
                        bords[page][bas] = True
                    else:
                        otees[page].add(courants[page])
                    courants[page] = next(curseurs[page], None)
        corps = ["\n".join([ligne for rang, ligne in enumerate(ls) if rang not in ote]).strip("\n")
                 for ls, ote in zip(lignes, otees, strict=True)]
        retire = "\n".join(lignes[page][rang] for page, ote in enumerate(otees) for rang in sorted(ote))
        pleins = [(corps[page], bords[page]) for page in range(len(pages)) if corps[page].strip()]
        morceaux = [pleins[0][0]] if pleins else [""]
        for (avant, bord_avant), (apres, bord_apres) in pairwise(pleins):
            morceaux.append("\n\n" if bord_avant[1] or bord_apres[0] else _jointure(avant, apres))
            morceaux.append(apres)
        return "".join(morceaux), retirees, gardees, retire

    @staticmethod
    def _memes_nombres(lignes: list, courants: list, pages: list) -> bool:
        """Chaque nombre du bandeau est constant, ou c'est un numéro de page : il avance d'un par page et il en a la
        place (« Page 2 », « 2/7 », « - 2 - »). « Article 1 » puis « Article 2 » en tête de page sont du texte."""
        rangees = [list(_RE_NOMBRES.finditer(lignes[page][courants[page]])) for page in pages]
        for nombres in zip(*rangees, strict=True):
            valeurs = [int(m.group()[:18]) for m in nombres]
            if len(set(valeurs)) == 1:
                continue
            if len({valeur - page for valeur, page in zip(valeurs, pages, strict=True)}) != 1:
                return False
            ligne, debut, fin = nombres[0].string.rstrip(), nombres[0].start(), nombres[0].end()
            if not (_RE_AVANT_FOLIO.search(ligne[:debut].lstrip()) and _RE_APRES_FOLIO.match(ligne, fin)):
                return False
        return True

    def recoller_cesures(self, texte: str) -> tuple:
        """(texte, nombre de mots recollés, nombre de traits d'union lexicaux gardés)."""
        if not _RE_FIN_CESURE.search(texte):
            return texte, 0, 0
        mots = set(_RE_MOTS.findall(texte.lower()))
        recolles = gardes = 0

        def recoller(m: re.Match) -> str:
            nonlocal recolles, gardes
            avant, apres = texte[m.start() - 1:m.start()], texte[m.end(2):m.end(2) + 1]
            if self._trait_garde(m[1], m[2], avant, apres, mots):
                gardes += 1
                return m[1] + "-"
            recolles += 1
            return m[1]

        return _RE_CESURE.sub(recoller, texte), recolles, gardes

    @staticmethod
    def _trait_garde(gauche: str, droite: str, avant: str, apres: str, mots: set) -> bool:
        """Le trait d'union appartient-il au mot ? Le document tranche d'abord, puis la casse, puis la liste."""
        g, d = gauche.lower(), droite.lower()
        if len(g) > 1 and g + d in mots:
            return False
        if f"{g}-{d}" in mots:
            return True
        if (droite[0].isupper() and not gauche.isupper()) or (
                len(gauche) > 1 and gauche.isupper() and droite.islower()):
            return True  # « Saint-⏎Denis », « TVA-⏎exigible »
        if (avant == "-" and g in _LIAISONS) or (apres == "-" and d in _LIAISONS):
            return True  # « arc-en-⏎ciel », « c'est-⏎à-dire »
        return bool(_RE_TRAIT_LEXICAL.match(f"{g}-{d}"))

    def normaliser(self, texte: str) -> str:
        """Les trois étapes à la suite, pour un texte sur une seule colonne et sans erreur d'OCR."""
        return self.recoller_cesures(self.retirer_entetes_pieds(self.reparer_encodage(texte)[0])[0])[0]


# ------------------------------------------------------------------------------------ réparateur OCR
_MOIS = ("janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout", "septembre", "octobre", "novembre",
         "decembre")
_MOTIF_MOIS = "(?i:janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|septembre|octobre|novembre|d[ée]cembre)"
# Filtre rapide : sans l'un de ces signes, aucune des règles suivantes ne s'applique. Il commence par une classe de
# caractères, que le moteur saute dix fois plus vite qu'une alternative.
_RE_CANDIDAT = re.compile(
    rf"[0-9OolI€$£EUGC](?:(?<=[0-9])(?:[OolI]|[ .,'’/-][OolI]+{_SANS_LETTRE})"
    rf"|(?<=[OolI])(?:[0-9]| {{0,2}}{_DEV}| ?%|(?<![^\W_].)[OolI]*[ .,'’/-][0-9]"
    rf"|(?<!\w.)[OolI]?(?:er)? {_MOTIF_MOIS})"
    rf"|(?:(?<=[€$£])|(?<=E)UR|(?<=U)SD|(?<=G)BP|(?<=C)HF) ?[-+]?[OolI]+{_SANS_LETTRE})")
_RE_DATE = re.compile(
    rf"(?<![\w/.-])([{_C}]{{1,2}})([/.-])([{_C}]{{1,2}})\2([{_C}]{{4}}|[{_C}]{{2}})(?![\w/-]|\.[0-9])")
_RE_DATE_ISO = re.compile(rf"(?<![\w/.-])([{_C}]{{4}})-([{_C}]{{2}})-([{_C}]{{2}})(?![\w-]|\.[0-9])")
_RE_DATE_TEXTE = re.compile(rf"(?<![\w/.,-])([{_C}]{{1,2}})(er)? +({_MOTIF_MOIS})(?: +([{_C}]{{4}}))?(?!\w)")
_RE_SUITE_GROUPES = re.compile(r"(?<![\w.,/'-])[0-9OlI]{2,5}(?: [0-9OlI]{2,5}){2,11}(?!\w|[.,/'][0-9])")
_RE_NOMBRE = re.compile(
    r"(?<![\w.,/'])[0-9][0-9OlI]*(?: [0-9O]{3}(?![0-9OolI]))*(?:[.,][0-9OlI]+)?(?!\w|[.,/'][0-9OlI])")
_RE_ZERO_MOT = re.compile(r"0(?<=[^\W\d_]0)0*[^\W\d_]")
_RE_MOT = re.compile(r"(?<![\w@/\\#=])[^\W\d_]+(?:0+[^\W\d_]+)+(?![\w@/\\=]|\.[^\W\d_])")
_RE_CONTEXTE_CODE = re.compile(
    r"(?i:r[ée]f(?:[ée]rence)?s?|codes?|s[ée]rie|immatricul\w*|plaque|mod[èe]le|bic|iban|swift)[ :.n°#-]*\Z")


class SubstitutionOCR(NamedTuple):
    """Un caractère remplacé. `position` et `ligne` renvoient au texte remis à l'étape (après l'encodage pour les
    nombres, après les césures pour les mots) : sa longueur ne change pas, le journal suffit à la défaire."""
    position: int
    ligne: int
    avant: str
    apres: str
    contexte: str
    jeton: str


class _Carnet:
    """Ce qu'une étape a corrigé et ce qu'elle a laissé, avec le motif."""

    def __init__(self, texte: str):
        self.ligne, self.journal, self.laisses = _numeroter(texte), [], []

    def corriger(self, m: re.Match, debut: int, fin: int, contexte: str, table: dict = _PLI) -> str:
        """Jeton où [debut, fin[ (positions absolues) est passé par `table` ; chaque changement est journalisé."""
        jeton, base = m.group(), m.start()
        extrait = jeton[debut - base:fin - base]
        corrige = extrait.translate(table)
        if corrige == extrait:
            return jeton
        ligne, repere = self.ligne(base), jeton[:80]
        self.journal += [SubstitutionOCR(debut + i, ligne, a, b, contexte, repere)
                         for i, (a, b) in enumerate(zip(extrait, corrige, strict=True)) if a != b]
        return jeton[:debut - base] + corrige + jeton[fin - base:]

    def laisser(self, m: re.Match, motif: str) -> str:
        self.laisses.append({"jeton": m.group()[:80], "ligne": self.ligne(m.start()), "motif": motif})
        return m.group()


class ReparateurOCRContextuel:
    """O -> 0 et l, I -> 1 dans un jeton numérique, 0 -> O dans un mot. Rien d'autre, rien ailleurs."""

    def reparer_nombres(self, texte: str) -> tuple:
        """(texte, journal, jetons laissés avec leur motif)."""
        if not _RE_CANDIDAT.search(texte):
            return texte, [], []
        carnet = _Carnet(texte)
        for motif, regle in ((_RE_DATE, self._date), (_RE_DATE_ISO, self._date), (_RE_DATE_TEXTE, self._date_texte),
                             (_RE_BRUT, self._montant), (_RE_SUITE_GROUPES, self._suite), (_RE_NOMBRE, self._nombre)):
            texte = motif.sub(functools.partial(regle, carnet), texte)
        return texte, carnet.journal, carnet.laisses

    def reparer_mots(self, texte: str) -> tuple:
        if not _RE_ZERO_MOT.search(texte):
            return texte, [], []
        carnet = _Carnet(texte)
        return _RE_MOT.sub(functools.partial(self._mot, carnet), texte), carnet.journal, carnet.laisses

    def reparer(self, texte: str) -> tuple:
        texte, journal, laisses = self.reparer_nombres(texte)
        texte, suite, autres = self.reparer_mots(texte)
        return texte, journal + suite, laisses + autres

    @staticmethod
    def defaire(texte: str, journal: list) -> str:
        """Texte d'avant la réparation, rebâti depuis le journal."""
        caracteres = list(texte)
        for entree in reversed(journal):
            if caracteres[entree.position:entree.position + 1] != [entree.apres]:
                raise ErreurSanglier(f"journal étranger au texte (position {entree.position})")
            caracteres[entree.position] = entree.avant
        return "".join(caracteres)

    def _date(self, carnet: _Carnet, m: re.Match) -> str:
        jeton = m.group()
        if not _RE_CONFUSION.search(jeton) or len(_RE_CHIFFRE.findall(jeton)) < 2:
            return jeton
        morceaux = [int(g.translate(_PLI)) for g in m.groups() if g not in "/.-"]
        annee, mois, jour = morceaux if m.re is _RE_DATE_ISO else reversed(morceaux)
        if not self._date_valide(annee, mois, jour):
            return carnet.laisser(m, "DATE_INVALIDE")
        return carnet.corriger(m, m.start(), m.end(), DATE)

    def _date_texte(self, carnet: _Carnet, m: re.Match) -> str:
        jour, premier, nom, annee = m.groups()
        if not _RE_CONFUSION.search(jour + (annee or "")):
            return m.group()
        if not _RE_CHIFFRE.search(jour) and not annee and not premier:
            return m.group()  # « Il mars » : rien n'impose une date
        rang = _MOIS.index(nom.lower().replace("é", "e").replace("û", "u")) + 1
        valeur = int(jour.translate(_PLI))
        if (premier and valeur != 1) or not self._date_valide(int((annee or "2000").translate(_PLI)), rang, valeur):
            return carnet.laisser(m, "DATE_INVALIDE")
        tete = carnet.corriger(m, m.start(1), m.end(1), DATE)
        if not annee:
            return tete
        queue = carnet.corriger(m, m.start(4), m.end(4), DATE)
        coupe = m.start(4) - m.start()
        return tete[:coupe] + queue[coupe:]

    @staticmethod
    def _date_valide(annee: int, mois: int, jour: int) -> bool:
        annee = annee + 2000 if annee < 100 else annee
        try:
            date(annee, mois, jour)
        except ValueError:
            return False
        return 1900 <= annee <= 2099

    def _montant(self, carnet: _Carnet, m: re.Match) -> str:
        entier, decimales = m["ent"], m["dec"] or ""
        if not _RE_CONFUSION.search(entier + decimales):
            return m.group()
        texte = m.string
        if _fragment(texte, m.start()):  # « SOO,OO € » : le montant est abîmé, il reste tel quel
            return m.group()
        pourcentage = not (m["dev"] or m["pre"]) and bool(_RE_POURCENT.match(texte, m.end()))
        if not pourcentage and (_nature(m, texte) is None or not (
                m["dev"] or m["pre"] or _RE_CHIFFRE.search(entier + decimales))):
            return m.group()
        rang, _ = _examiner(entier, decimales, texte[max(0, m.start("ent") - 24):m.start("ent")])
        if rang < 0:
            return carnet.laisser(m, "PAS_UN_NOMBRE")
        if rang:
            carnet.laisser(m, "GROUPE_DE_TETE")
        groupes = list(_RE_GROUPES.finditer(entier))
        return carnet.corriger(m, m.start("ent") + groupes[min(rang, len(groupes) - 1)].start(),
                           m.end("dec") if decimales else m.end("ent"), POURCENTAGE if pourcentage else MONTANT)

    def _suite(self, carnet: _Carnet, m: re.Match) -> str:
        """Téléphone, SIREN, SIRET, IBAN : des groupes de même longueur (le dernier libre), surtout des chiffres."""
        if not _RE_CONFUSION.search(m.group()):
            return m.group()
        groupes = list(re.finditer(r"\S+", m.group()))
        while groupes and not self._groupe_numerique(groupes[0].group()):
            groupes.pop(0)
        while groupes and not self._groupe_numerique(groupes[-1].group()):
            groupes.pop()
        textes = [g.group() for g in groupes]
        chiffres = sum(len(_RE_CHIFFRE.findall(t)) for t in textes)
        if (len(textes) < 3 or len({len(t) for t in textes[:-1]}) != 1 or not all(map(self._groupe_numerique, textes))
                or 2 * chiffres < sum(map(len, textes)) or (len(textes) < 4 and re.search("[lI]", "".join(textes)))):
            return m.group()
        return carnet.corriger(m, m.start() + groupes[0].start(), m.start() + groupes[-1].end(), SUITE)

    @staticmethod
    def _groupe_numerique(groupe: str) -> bool:
        return bool(_RE_CHIFFRE.search(groupe)) or set(groupe) == {"O"}

    def _nombre(self, carnet: _Carnet, m: re.Match) -> str:
        jeton = m.group()
        if not _RE_CONFUSION.search(jeton):
            return jeton
        if jeton[-1] in "lI":  # « 10l » : dix litres
            return carnet.laisser(m, "UNITE_OU_INDICE")
        if _RE_CONTEXTE_CODE.search(m.string, max(0, m.start() - 24), m.start()):
            return carnet.laisser(m, "CODE_POSSIBLE")
        return carnet.corriger(m, m.start(), m.end(), NOMBRE)

    def _mot(self, carnet: _Carnet, m: re.Match) -> str:
        lettres = m.group().replace("0", "")
        minuscules = lettres.islower()
        if len(lettres) < (2 if minuscules else 3):
            return carnet.laisser(m, "MOT_COURT")
        if not (minuscules or lettres.isupper() or lettres.istitle()):
            return carnet.laisser(m, "CASSE_MELEE")
        if set(lettres.lower()) <= set("abcdef"):
            return carnet.laisser(m, "HEXADECIMAL_POSSIBLE")
        if _RE_CONTEXTE_CODE.search(m.string, max(0, m.start() - 24), m.start()):
            return carnet.laisser(m, "CODE_POSSIBLE")
        table = str.maketrans("0", "O" if lettres.isupper() else "o")
        return carnet.corriger(m, m.start(), m.end(), MOT, table)


# ------------------------------------------------------------------------------------ colonnes
_RE_ECART = re.compile(r"\S(?: {2}|\t)")
_RE_SEGMENT = re.compile(r"\S+(?: \S+)*")
_RE_COULOIR = re.compile("(?<=1)00+(?=1)")
_RE_TROIS_LETTRES = re.compile(r"[^\W\d_]{3}")
_RE_PHRASE = re.compile(  # une ponctuation suivie d'un mot, ou une fin de ligne au milieu d'un groupe de mots
    r"[.,;:!?] |[,-]\Z|(?<![^\W\d_])(?i:de|du|des|la|le|les|un|une|et|ou|à|au|aux|en|par|pour|que|qui|sur|dans|sous"
    r"|son|sa|ses|ce|cette|est|sont|a|ont|ne|se)\Z")


class ReconstructeurColonnesChaotiques:
    """Remet bout à bout des colonnes de prose imprimées côte à côte. Les tableaux ne sont pas touchés."""

    def reconstruire(self, texte: str) -> tuple:
        """(texte, blocs examinés avec la décision prise)."""
        lignes = texte.split("\n")
        if sum(1 for ligne in lignes if _RE_ECART.search(ligne)) < LIGNES_MIN_COLONNES:
            return texte, []
        sortie, blocs, suivante = [], [], 0
        for debut, fin, colonnes in self._regions(lignes):
            decision = self._juger(colonnes)
            blocs.append({"lignes": [debut + 1, fin + 1], "colonnes": len(colonnes), "decision": decision})
            if decision != REORDONNE:
                continue
            sortie += lignes[suivante:debut]
            sortie.append(self._mettre_bout_a_bout(colonnes))
            suivante = fin + 1
        return "\n".join(sortie + lignes[suivante:]), blocs

    def _regions(self, lignes: list):
        """Suites de lignes qui partagent un couloir vide : (première, dernière, colonnes de cellules)."""
        segments = [[] if "\t" in ligne else [m.span() for m in _RE_SEGMENT.finditer(ligne)] for ligne in lignes]
        rang, plancher = 0, 0
        while rang < len(lignes):
            if "\t" in lignes[rang].strip():
                fin = self._bloc_tabule(lignes, rang)
                if fin - rang + 1 >= LIGNES_MIN_COLONNES:
                    cellules = zip(*(ligne.strip("\n").split("\t") for ligne in lignes[rang:fin + 1]), strict=True)
                    colonnes = [[c.strip() for c in colonne] for colonne in cellules]
                    yield rang, fin, [colonne for colonne in colonnes if any(colonne)]
                rang = plancher = fin + 1
                continue
            if len(segments[rang]) < 2:
                rang += 1
                continue
            fin, doubles, couloirs = self._etendre(segments, rang)
            if doubles < LIGNES_MIN_COLONNES:
                rang += 1
                continue
            debut = rang
            while debut > plancher and segments[debut - 1] and segments[debut - 1][0][0] >= couloirs[-1][1]:
                debut -= 1  # la colonne de droite commençait plus haut
            bornes = [0, *(couloir[1] for couloir in couloirs), None]
            yield debut, fin, [[ligne[a:b].strip() for ligne in lignes[debut:fin + 1]] for a, b in pairwise(bornes)]
            rang = plancher = fin + 1

    @staticmethod
    def _bloc_tabule(lignes: list, rang: int) -> int:
        tabulations, fin = lignes[rang].count("\t"), rang
        while fin + 1 < len(lignes) and lignes[fin + 1].count("\t") == tabulations:
            fin += 1
        return fin

    @staticmethod
    def _etendre(segments: list, rang: int) -> tuple:
        """(dernière ligne, nombre de lignes à deux colonnes ou plus, couloirs). L'occupation des lignes est un
        masque de bits : un couloir est une suite de zéros commune à toutes. Une espace seule est occupée."""
        union, couloirs, doubles, fin, vides, suivante = 0, [], 0, rang, 0, rang
        while suivante < len(segments):
            if not segments[suivante]:
                vides += 1
                if vides > 1:
                    break
                suivante += 1
                continue
            masque = union
            for a, b in segments[suivante]:
                masque |= ((1 << (b - a)) - 1) << a
            nouveaux = [m.span() for m in _RE_COULOIR.finditer(bin(masque)[:1:-1])]
            if not nouveaux or (doubles >= LIGNES_MIN_COLONNES and len(nouveaux) < len(couloirs)):
                break
            if vides and len(segments[suivante]) < 2 and segments[suivante][0][0] < nouveaux[0][0]:
                break  # après une ligne vide, une ligne à gauche seulement est la suite du document
            union, couloirs, fin, vides = masque, nouveaux, suivante, 0
            doubles += len(segments[suivante]) >= 2
            suivante += 1
        return fin, doubles, couloirs

    @staticmethod
    def _juger(colonnes: list) -> str:
        suites = transitions = 0
        for cellules in colonnes:
            pleines = [c for c in cellules if c]
            if 3 * sum(1 for c in pleines if not _RE_TROIS_LETTRES.search(c)) >= max(1, len(pleines)):
                return TABLEAU
        for cellules in colonnes:
            pleines = [c for c in cellules if c]
            voisines = [(a, b) for a, b in pairwise(cellules) if a and b]
            continues = sum(_se_poursuit(a, b) for a, b in voisines)
            mots = [c.count(" ") + 1 for c in pleines[:-1]]
            if (not voisines or sum(mots) < 3 * len(mots) or 3 * continues < len(voisines)
                    or not any(map(_RE_PHRASE.search, pleines))):  # un glossaire en minuscules n'est pas de la prose
                return PROSE_INCERTAINE
            suites, transitions = suites + continues, transitions + len(voisines)
        return REORDONNE if len(colonnes) > 1 and 2 * suites >= transitions else PROSE_INCERTAINE

    @staticmethod
    def _mettre_bout_a_bout(colonnes: list) -> str:
        textes = [re.sub(r"\n{3,}", "\n\n", "\n".join(cellules).strip("\n")) for cellules in colonnes]
        sortie = textes[0]
        for avant, apres in pairwise(textes):
            sortie += _jointure(avant, apres) + apres
        return sortie


# ------------------------------------------------------------------------------------ totaux de contrôle
_CHAMPS_REGLES = ("somme_attendue", "cardinal_attendu", "montants_attendus", "tolerance")
_RE_SCALAIRE = re.compile(r"(?P<pre>[€$£]|EUR|USD|GBP|CHF)? ?(?P<n>[-+]?[0-9][0-9 '’.,]*) ?"
                          r"(?P<dev>[€$£]|EUR|USD|GBP|CHF|[Ee]uros?)?")
_CONTEXTE_DECIMAL = decimal.Context(prec=60)


def _scalaire(valeur, champ: str) -> tuple:
    """(millionièmes, devise) d'un nombre des règles. Le point y est décimal : « 1.234 » vaut 1,234."""
    devise = ""
    if isinstance(valeur, str):
        m = _RE_SCALAIRE.fullmatch(_RE_ESPACES.sub(" ", valeur).strip())
        if not m:
            raise ErreurSanglier(f"{champ} : nombre attendu, reçu {valeur[:40]!r}")
        devise = _DEVISES[(m["pre"] or m["dev"]).upper()] if m["pre"] or m["dev"] else ""
        nombre = re.sub("[ '’]", "", m["n"])
        if "," in nombre and "." in nombre:
            milliers = "," if nombre.rfind(",") < nombre.rfind(".") else "."
            nombre = nombre.replace(milliers, "")
        nombre = nombre.replace(",", ".") if nombre.count(",") < 2 else nombre.replace(",", "")
    elif isinstance(valeur, (int, float, decimal.Decimal)) and not isinstance(valeur, bool):
        if isinstance(valeur, int) and abs(valeur) >= 10**MAX_CHIFFRES:
            raise ErreurSanglier(f"{champ} : nombre hors bornes")
        nombre = repr(valeur) if isinstance(valeur, float) else str(valeur)
    else:
        raise ErreurSanglier(f"{champ} : nombre attendu, reçu {type(valeur).__name__}")
    try:
        exact = _CONTEXTE_DECIMAL.create_decimal(nombre)
        if not exact.is_finite() or abs(exact) >= 10**MAX_CHIFFRES:
            raise ErreurSanglier(f"{champ} : nombre hors bornes")
        micro = _CONTEXTE_DECIMAL.multiply(exact, MICRO)
    except decimal.InvalidOperation:
        raise ErreurSanglier(f"{champ} : nombre attendu, reçu {nombre[:40]!r}") from None
    if micro != micro.to_integral_value():
        raise ErreurSanglier(f"{champ} : six décimales au plus")
    return int(micro), devise


def _entier(valeur, champ: str) -> int:
    if type(valeur) is not int or not 0 <= valeur <= 10**6:
        raise ErreurSanglier(f"{champ} : entier de 0 à 1 000 000 attendu")
    return valeur


def _par_devise(valeur, champ: str, lire):
    """Un nombre pour tout le document, ou un objet {devise: nombre}."""
    if not isinstance(valeur, dict):
        return lire(valeur, champ)
    if not valeur:
        raise ErreurSanglier(f"{champ} : objet {{devise: nombre}} non vide attendu")
    sortie = {}
    for cle, nombre in valeur.items():
        devise = cle if cle == SANS_DEVISE else _DEVISES.get(str(cle).strip().upper())
        if devise is None or devise in sortie:
            raise ErreurSanglier(f"{champ} : devise inconnue ou répétée, {str(cle)[:20]!r}")
        sortie[devise] = lire(nombre, f"{champ}.{devise}")
    return sortie


def _sans_doublon(paires: list) -> dict:
    objet = dict(paires)
    if len(objet) != len(paires):
        raise ErreurSanglier("règles : un champ apparaît deux fois")
    return objet


def _constante_refusee(nom: str):
    raise ErreurSanglier(f"règles : {nom} n'est pas un nombre")


@dataclass(frozen=True)
class ReglesInvariants:
    """Totaux de contrôle remis par l'appelant. Sans eux, seule la conservation est prouvée."""
    somme: object = None
    cardinal: object = None
    montants: tuple | None = None
    tolerance: int = 0

    @classmethod
    def depuis_json(cls, brut) -> ReglesInvariants:
        if isinstance(brut, cls):
            return brut
        if brut is None or (isinstance(brut, str) and not brut.strip()):
            return cls()
        if isinstance(brut, str):
            if len(brut) > MAX_REGLES:
                raise ErreurSanglier(f"règles : {MAX_REGLES} caractères au plus")
            try:
                brut = json.loads(brut, parse_float=decimal.Decimal, object_pairs_hook=_sans_doublon,
                                  parse_constant=_constante_refusee)
            except ErreurSanglier:
                raise
            except (ValueError, RecursionError) as exc:
                raise ErreurSanglier(f"règles : JSON illisible ({type(exc).__name__})") from None
        if not isinstance(brut, dict):
            raise ErreurSanglier("règles : objet JSON attendu")
        inconnus = sorted(set(map(str, brut)) - set(_CHAMPS_REGLES))
        if inconnus:
            raise ErreurSanglier(f"règles : champ inconnu {inconnus[0][:40]!r} (admis : {', '.join(_CHAMPS_REGLES)})")
        somme = cardinal = montants = None
        if brut.get("somme_attendue") is not None:
            somme = _par_devise(brut["somme_attendue"], "somme_attendue", _scalaire)
            if isinstance(somme, dict):
                somme = {devise: micro for devise, (micro, _) in somme.items()}
            else:  # « 1 234,50 € » : la somme ne porte que sur les euros
                somme = {somme[1]: somme[0]} if somme[1] else somme[0]
        if brut.get("cardinal_attendu") is not None:
            cardinal = _par_devise(brut["cardinal_attendu"], "cardinal_attendu", _entier)
        if brut.get("montants_attendus") is not None:
            liste = brut["montants_attendus"]
            if not isinstance(liste, (list, tuple)) or len(liste) > MAX_ATTENDUS:
                raise ErreurSanglier(f"montants_attendus : liste de {MAX_ATTENDUS} nombres au plus")
            montants = tuple(_scalaire(v, "montants_attendus") for v in liste)
        tolerance = 0 if brut.get("tolerance") is None else _scalaire(brut["tolerance"], "tolerance")[0]
        if tolerance < 0:
            raise ErreurSanglier("tolerance : nombre positif attendu")
        return cls(somme, cardinal, montants, tolerance)

    def vers_dict(self) -> dict:
        def ecrire(valeur, en):
            return {k: en(v) for k, v in sorted(valeur.items())} if isinstance(valeur, dict) else en(valeur)

        sortie = {}
        if self.somme is not None:
            sortie["somme_attendue"] = ecrire(self.somme, _ecrire)
        if self.cardinal is not None:
            sortie["cardinal_attendu"] = ecrire(self.cardinal, int)
        if self.montants is not None:
            sortie["montants_attendus"] = [f"{_ecrire(m)}{' ' + d if d else ''}" for m, d in self.montants]
        if sortie:
            sortie["tolerance"] = _ecrire(self.tolerance)
        return sortie


class _Controle(NamedTuple):
    """Un invariant sous forme linéaire : bas <= somme des coefficients * occurrences <= haut."""
    nom: str
    portee: str
    termes: tuple
    bas: int
    haut: int


# ------------------------------------------------------------------------------------ preuve Z3
_LOCAL = threading.local()


class _SessionZ3:
    """Contexte, solveur et variables d'un fil. Les termes sont bâtis par l'interface C de Z3, vingt fois moins
    chère que l'interface Python ; chaque résultat est enveloppé avant l'appel suivant, qui le libérerait. Les
    termes qui ne dépendent pas du document (conservation, bilan des chiffres) et les faits « variable = valeur »
    sont gardés d'une preuve à l'autre."""

    def __init__(self):
        self.ctx = z3.Context()
        self.ref, self.entiers = self.ctx.ref(), z3.IntSort(self.ctx)
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.variables, self.nombres, self.faits, self.conserves = {}, {}, {}, {}
        brut, journal, repare, retire = map(self.variable, "cjrt")
        self.chiffres = self.egal(self.somme([brut, journal]), self.somme([repare, retire]))

    def variable(self, nom: str):
        terme = self.variables.get(nom)
        if terme is None:
            terme = self.variables[nom] = z3.Int(nom, self.ctx)
        return terme

    def nombre(self, valeur: int):
        terme = self.nombres.get(valeur)
        if terme is None:
            if -2**63 <= valeur < 2**63:
                terme = z3.IntNumRef(z3.Z3_mk_int64(self.ref, valeur, self.entiers.ast), self.ctx)
            else:
                terme = z3.IntVal(valeur, self.ctx)
            self.nombres[valeur] = terme
        return terme

    def vaut(self, nom: str, valeur: int):
        """Fait observé : la variable vaut exactement `valeur`."""
        terme = self.faits.get((nom, valeur))
        if terme is None:
            terme = self.faits[nom, valeur] = self.egal(self.variable(nom), self.nombre(valeur))
        return terme

    def conservation(self, nombre: int):
        """Chacun des `nombre` montants distincts apparaît autant de fois après qu'avant."""
        terme = self.conserves.get(nombre)
        if terme is None:
            terme = self.conserves[nombre] = self.et(
                [self.egal(self.variable(f"a{i}"), self.variable(f"b{i}")) for i in range(nombre)])
        return terme

    @contextlib.contextmanager
    def portee(self):
        z3.Z3_solver_push(self.ref, self.solveur.solver)
        try:
            yield
        finally:
            z3.Z3_solver_pop(self.ref, self.solveur.solver, 1)

    def ajouter(self, terme) -> None:
        z3.Z3_solver_assert(self.ref, self.solveur.solver, terme.ast)

    def verifier(self) -> str:
        return {1: SAT, -1: UNSAT}.get(z3.Z3_solver_check(self.ref, self.solveur.solver), INDETERMINE)

    def _nary(self, fabrique, termes: list, enveloppe):
        if len(termes) == 1:
            return termes[0]
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return enveloppe(fabrique(self.ref, len(termes), tableau), self.ctx)

    def et(self, termes: list):
        return self._nary(z3.Z3_mk_and, termes, z3.BoolRef)

    def somme(self, termes: list):
        return self._nary(z3.Z3_mk_add, termes, z3.ArithRef) if termes else self.nombre(0)

    def fois(self, coefficient: int, terme):
        return terme if coefficient == 1 else self._nary(z3.Z3_mk_mul, [self.nombre(coefficient), terme], z3.ArithRef)

    def egal(self, gauche, droite):
        return z3.BoolRef(z3.Z3_mk_eq(self.ref, gauche.ast, droite.ast), self.ctx)

    def au_plus(self, gauche, droite):
        return z3.BoolRef(z3.Z3_mk_le(self.ref, gauche.ast, droite.ast), self.ctx)

    def non(self, terme):
        return z3.BoolRef(z3.Z3_mk_not(self.ref, terme.ast), self.ctx)

    def entre(self, bas: int, terme, haut: int):
        if bas == haut:
            return self.egal(terme, self.nombre(bas))
        return self.et([self.au_plus(self.nombre(bas), terme), self.au_plus(terme, self.nombre(haut))])


def _session() -> _SessionZ3:
    """Session du fil, rendue propre : une portée laissée ouverte par une preuve interrompue est refermée."""
    session = getattr(_LOCAL, "session", None)
    if session is None or len(session.nombres) + len(session.faits) > MAX_TERMES_Z3:
        session = _LOCAL.session = _SessionZ3()
    if session.solveur.num_scopes():
        session.solveur.pop(session.solveur.num_scopes())
    return session


class CertificateurIntegriteZ3:
    """Prouve que la réparation a conservé les montants et les chiffres, et que les totaux de contrôle tiennent."""

    def controles(self, regles: ReglesInvariants, cles: list) -> tuple:
        """(contrôles linéaires sur les occurrences des montants `cles`, invariants que le document rend
        inapplicables). Une somme unique n'a pas de sens sur deux devises."""
        controles, inapplicables = [], []
        devises = sorted({devise for _, devise in cles if devise})
        for nom, attendu, marge in ((SOMME_ATTENDUE, regles.somme, regles.tolerance),
                                    (CARDINAL_ATTENDU, regles.cardinal, 0)):
            if attendu is None:
                continue
            if nom == SOMME_ATTENDUE and not isinstance(attendu, dict) and len(devises) > 1:
                raison = f"plusieurs devises ({', '.join(devises)}) : donner une somme par devise"
                inapplicables.append({"invariant": nom, "portee": "TOUS", "raison": raison})
                continue
            for portee, valeur in (sorted(attendu.items()) if isinstance(attendu, dict) else (("TOUS", attendu),)):
                termes = tuple((micro if nom == SOMME_ATTENDUE else 1, rang)
                               for rang, (micro, devise) in enumerate(cles)
                               if portee in ("TOUS", devise or SANS_DEVISE))
                controles.append(_Controle(nom, portee, termes, valeur - marge, valeur + marge))
        return controles, inapplicables

    @staticmethod
    def liste_attendue(montants: tuple | None, cles: list) -> list | None:
        """[(montant, rangs des occurrences qui comptent pour lui, nombre attendu)]. Quand la liste ne porte aucune
        devise, seule la valeur compte."""
        if montants is None:
            return None
        avec_devise = any(devise for _, devise in montants)
        nombres, rangs = Counter(montants), {}
        for rang, (micro, devise) in enumerate(cles):
            rangs.setdefault((micro, devise if avec_devise else ""), []).append(rang)
        return [(cle, rangs.get(cle, []), nombres[cle]) for cle in sorted({*nombres, *rangs})]

    def prouver(self, avant: list, apres: list, chiffres: tuple, controles: list, liste: list | None) -> dict:
        """État de la preuve et invariants violés selon Z3. `avant[i]` et `apres[i]` : occurrences du montant i ;
        `chiffres` : quatre décomptes (brut, solde du journal, réparé, lignes retirées)."""
        debut = time.perf_counter()
        s = _session()
        b = [s.variable(f"b{i}") for i in range(len(apres))]
        faits = [s.vaut(f"{nom}{i}", valeur) for nom, valeurs in (("a", avant), ("b", apres))
                 for i, valeur in enumerate(valeurs)]
        faits += [s.vaut(nom, _ranger(decompte)) for nom, decompte in zip("cjrt", chiffres, strict=True)]
        buts = [(MONTANTS_CONSERVES, s.conservation(len(b)))] if b else []
        buts.append((CHIFFRES_CONSERVES, s.chiffres))
        buts += [(f"{c.nom}:{c.portee}", s.entre(c.bas, s.somme([s.fois(k, b[i]) for k, i in c.termes]), c.haut))
                 for c in controles]
        if liste:
            buts.append((MONTANTS_ATTENDUS, s.et([s.egal(s.somme([b[i] for i in rangs]), s.nombre(nombre))
                                                  for _, rangs, nombre in liste])))
        violes = []
        with s.portee():
            s.ajouter(s.et(faits))
            coherence = s.verifier()  # des faits contradictoires prouveraient n'importe quoi
            s.ajouter(s.non(s.et([but for _, but in buts])))
            negation = s.verifier()
        for nom, but in buts if negation == SAT else ():
            with s.portee():
                s.ajouter(s.et([*faits, s.non(but)]))
                if s.verifier() != UNSAT:
                    violes.append(nom)
        etat = {SAT: REFUTES, UNSAT: PROUVES}.get(negation, INDETERMINES) if coherence == SAT else INDETERMINES
        return {"etat": etat, "faits": coherence, "negation": negation, "invariants": [nom for nom, _ in buts],
                "violes": violes, "duree_ms": round((time.perf_counter() - debut) * 1000, 4)}

    def trancher(self, doutes: list, somme: int, bas: int, haut: int) -> dict:
        """Parmi toutes les combinaisons des lectures ambiguës, lesquelles tiennent la somme attendue ? La lecture
        retenue est confirmée si elle la tient et si aucune autre ne la tient."""
        s = _session()
        choix = [s.variable(f"d{i}") for i in range(len(doutes))]
        total = s.somme([s.nombre(somme), *(s.fois(doute.alternative - doute.retenue, x)
                                            for doute, x in zip(doutes, choix, strict=True))])
        suggestion = None
        with s.portee():
            s.ajouter(s.et([s.entre(0, x, 1) for x in choix]))
            s.ajouter(s.entre(bas, total, haut))
            s.ajouter(s.non(s.et([s.vaut(f"d{i}", 0) for i in range(len(doutes))])))
            autre = s.verifier()
            if autre == SAT and not bas <= somme <= haut:
                modele = s.solveur.model()
                retenus = [modele.eval(x, model_completion=True).as_long() for x in choix]
                s.ajouter(s.non(s.et([s.vaut(f"d{i}", valeur) for i, valeur in enumerate(retenus)])))
                if s.verifier() == UNSAT:
                    suggestion = [_ecrire(doute.alternative if autrement else doute.retenue)
                                  for doute, autrement in zip(doutes, retenus, strict=True)]
        return {"confirmee": autre == UNSAT and bas <= somme <= haut, "autre_combinaison": autre,
                "lecture_suggeree": suggestion}


# ------------------------------------------------------------------------------------ certificat
@dataclass(frozen=True)
class CertificatSanglier:
    """Ce qui a été prouvé, sur quel texte et sous quels totaux. Scellé par SHA-256, hors durées."""
    statut: str
    motifs: tuple
    brut_sha256: str
    repare_sha256: str
    montants: tuple
    totaux: tuple
    invariants: tuple
    regles: dict
    lectures_ambigues: tuple
    illisibles: tuple
    avertissements: tuple
    chiffres: dict
    substitutions: int
    journal_sha256: str
    preuve_z3: dict
    empreinte_sha256: str = ""

    def vers_dict(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION,
                **{champ.name: _vers_json(getattr(self, champ.name)) for champ in fields(self)}}

    def verifier_integrite(self) -> bool:
        return verifier_certificat(self.vers_dict())


def _vers_json(valeur):
    if isinstance(valeur, (tuple, list)):
        return [_vers_json(v) for v in valeur]
    return dict(valeur) if isinstance(valeur, dict) else valeur


def _empreinte(certificat: dict) -> str:
    contenu = {k: v for k, v in certificat.items() if k not in HORS_SCELLE}
    contenu["preuve_z3"] = {k: v for k, v in contenu["preuve_z3"].items() if k not in HORS_SCELLE}
    return _sha256(_canonique(contenu))


def verifier_certificat(certificat: dict) -> bool:
    """Le contenu d'un certificat relu (JSON) correspond-il à son empreinte ?"""
    try:
        return certificat["empreinte_sha256"] == _empreinte(certificat)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


@dataclass(frozen=True)
class ResultatSanglier:
    texte_repare: str
    certificat: CertificatSanglier
    journal: tuple
    reparations: dict
    latence_ms: float

    @property
    def statut(self) -> str:
        return self.certificat.statut

    def vers_dict(self) -> dict:
        jetons = {}
        for entree in self.journal:
            repere = (entree.contexte, entree.ligne, entree.jeton)
            fiche = jetons.setdefault(repere, {"jeton": entree.jeton, "contexte": entree.contexte,
                                               "ligne": entree.ligne, "changements": []})
            fiche["changements"].append([entree.position, entree.avant, entree.apres])
        return {"schema": SCHEMA, "version": VERSION, "statut": self.statut, "motifs": list(self.certificat.motifs),
                "texte_repare": self.texte_repare, "journal_ocr": list(jetons.values())[:MAX_DETAILS],
                "journal_tronque": max(0, len(jetons) - MAX_DETAILS), "reparations": self.reparations,
                "certificat": self.certificat.vers_dict(), "latence_ms": self.latence_ms, "tokens_cloud": 0}


def _solde_journal(journal: list) -> list:
    """Chiffres écrits moins chiffres effacés par les substitutions, de 0 à 9."""
    solde = [0] * 10
    for entree in journal:
        for caractere, sens in ((entree.apres, 1), (entree.avant, -1)):
            if caractere in "0123456789":
                solde[int(caractere)] += sens
    return solde


def _lister(compteur: Counter) -> list:
    """Montants d'un compteur, en clair, dans l'ordre."""
    return [f"{_ecrire(micro)} {devise}".strip() for micro, devise in sorted(compteur.elements())][:MAX_DETAILS]


def _doutes_de_coupure(repare: str) -> list:
    """« ... de 10⏎500,00 € » : le montant a pu être coupé en fin de ligne. Se lit sur le texte réparé, où les
    lignes d'une même colonne se suivent."""
    if not _RE_NOMBRE_COUPE.search(repare):
        return []
    return [_douter("COUPE_EN_FIN_DE_LIGNE", m.group(), m, m[2], m[3], m[1] + m[2], m[3])
            for m in _RE_COUPURE.finditer(repare)]


def _comparer(avant: Counter, apres: Counter, chiffres: tuple, controles: list, liste: list | None,
              occurrences: list) -> tuple:
    """Les comparaisons confiées à Z3, refaites en Python : (fiches des invariants, noms des violés)."""
    fiches, violes = [], []

    def juger(nom: str, portee: str, respecte: bool, **details) -> None:
        fiches.append({"invariant": nom, "portee": portee, "respecte": respecte, **details})
        if not respecte:
            violes.append(f"{nom}:{portee}" if nom in (SOMME_ATTENDUE, CARDINAL_ATTENDU) else nom)

    perdus, crees = avant - apres, apres - avant
    juger(MONTANTS_CONSERVES, "TOUS", not perdus and not crees, disparus=_lister(perdus), apparus=_lister(crees))
    ecarts = {str(i): r + t - c - j for i, (c, j, r, t) in enumerate(zip(*chiffres, strict=True)) if c + j != r + t}
    juger(CHIFFRES_CONSERVES, "TOUS", not ecarts, ecarts=ecarts)
    for controle in controles:
        obtenu = sum(k * occurrences[i] for k, i in controle.termes)
        attendu, en = (controle.bas + controle.haut) // 2, _ecrire if controle.nom == SOMME_ATTENDUE else int
        juger(controle.nom, controle.portee, controle.bas <= obtenu <= controle.haut, attendu=en(attendu),
              obtenu=en(obtenu), ecart=en(obtenu - attendu))
    if liste is not None:
        obtenus = Counter({cle: sum(occurrences[i] for i in rangs) for cle, rangs, _ in liste})
        attendus = Counter({cle: nombre for cle, _, nombre in liste})
        absents, en_trop = attendus - obtenus, obtenus - attendus
        juger(MONTANTS_ATTENDUS, "TOUS", not absents and not en_trop, absents=_lister(absents),
              en_trop=_lister(en_trop))
    return fiches, violes


def _lever_les_doutes(doutes: list, controles: list, occurrences: list,
                      certificateur: CertificateurIntegriteZ3) -> list:
    """Fiche de chaque lecture ambiguë, avec `levee_par_le_total` : la somme attendue de sa devise la confirme-t-elle,
    et elle seule ?"""
    sommes = {c.portee: c for c in controles if c.nom == SOMME_ATTENDUE}
    fiches, groupes = [], {}
    for rang, doute in enumerate(doutes):
        fiches.append({"motif": doute.motif, "jeton": doute.jeton[:80], "devise": doute.devise or SANS_DEVISE,
                       "lecture_retenue": _ecrire(doute.retenue), "autre_lecture": _ecrire(doute.alternative),
                       "levee_par_le_total": False})
        portee = doute.devise or SANS_DEVISE
        groupes.setdefault(portee if portee in sommes else "TOUS", []).append(rang)
    for portee, rangs in groupes.items():
        controle = sommes.get(portee)
        if controle is None:
            continue
        total = sum(k * occurrences[i] for k, i in controle.termes)
        levee = certificateur.trancher([doutes[rang] for rang in rangs], total, controle.bas, controle.haut)
        for i, rang in enumerate(rangs):
            fiches[rang]["levee_par_le_total"] = levee["confirmee"]
            if levee["lecture_suggeree"]:
                fiches[rang]["lecture_suggeree"] = levee["lecture_suggeree"][i]
    return fiches


def _totaliser(avant: Counter, apres: Counter) -> tuple:
    """Cardinal et somme par devise, avant et après."""
    totaux = {}
    for cote, compteur in (("avant", avant), ("apres", apres)):
        for (micro, devise), nombre in compteur.items():
            total = totaux.setdefault(devise or SANS_DEVISE, {"avant": [0, 0], "apres": [0, 0]})[cote]
            total[0], total[1] = total[0] + nombre, total[1] + micro * nombre
    return tuple({"devise": devise, "cardinal_avant": t["avant"][0], "cardinal_apres": t["apres"][0],
                  "somme_avant": _ecrire(t["avant"][1]), "somme_apres": _ecrire(t["apres"][1])}
                 for devise, t in sorted(totaux.items()))


def _certifier(brut: str, repare: str, retire: str, journal: list, regles: ReglesInvariants) -> CertificatSanglier:
    lus, doutes, illisibles, avertissements = lire_brut(brut)
    relus = lire_strict(repare)
    doutes += _doutes_de_coupure(repare)
    avant, apres = Counter((x.micro, x.devise) for x in lus), Counter((x.micro, x.devise) for x in relus)
    cles = sorted({*avant, *apres})
    occurrences = [apres[cle] for cle in cles]
    chiffres = (_compter(brut), _solde_journal(journal), _compter(repare), _compter(retire))
    certificateur = CertificateurIntegriteZ3()
    controles, inapplicables = certificateur.controles(regles, cles)
    liste = certificateur.liste_attendue(regles.montants, cles)
    preuve = certificateur.prouver([avant[cle] for cle in cles], occurrences, chiffres, controles, liste)
    fiches, violes = _comparer(avant, apres, chiffres, controles, liste, occurrences)
    ambigues = _lever_les_doutes(doutes, controles, occurrences, certificateur) if doutes else []

    motifs = [nom for nom in INVARIANTS if any(viole.split(":")[0] == nom for viole in violes)]
    if illisibles:
        motifs.append(MONTANT_ILLISIBLE)
    if not all(fiche["levee_par_le_total"] for fiche in ambigues):
        motifs.append(LECTURE_AMBIGUE)
    if inapplicables:
        fiches += [{**fiche, "respecte": False} for fiche in inapplicables]
        motifs.append(INVARIANT_INAPPLICABLE)
    if preuve["etat"] == INDETERMINES or sorted(preuve["violes"]) != sorted(violes):
        motifs.append(DIVERGENCE_PREUVE)

    ligne = _numeroter(repare)
    montants = tuple({"valeur": _ecrire(x.micro), "devise": x.devise or SANS_DEVISE, "jeton": repare[x.debut:x.fin],
                      "ligne": ligne(x.debut)} for x in relus)
    certificat = CertificatSanglier(
        statut=ALERTE_DERIVE_NUMERIQUE_Z3 if motifs else INGESTION_CERTIFIEE_Z3, motifs=tuple(motifs),
        brut_sha256=_sha256(brut), repare_sha256=_sha256(repare), montants=montants, totaux=_totaliser(avant, apres),
        invariants=tuple(fiches), regles=regles.vers_dict(), lectures_ambigues=tuple(ambigues[:MAX_DETAILS]),
        illisibles=tuple(illisibles[:MAX_DETAILS]), avertissements=tuple(avertissements),
        chiffres=dict(zip(("brut", "solde_du_journal", "repare", "lignes_retirees"), chiffres, strict=True)),
        substitutions=len(journal), journal_sha256=_sha256(_canonique(journal)), preuve_z3=preuve)
    object.__setattr__(certificat, "empreinte_sha256", _empreinte(certificat.vers_dict()))
    return certificat


def dompter(texte_brut: str, regles=None) -> ResultatSanglier:
    """Répare `texte_brut` et certifie que ses montants n'ont pas changé."""
    debut = time.perf_counter()
    if not isinstance(texte_brut, str) or not texte_brut.strip():
        raise ErreurSanglier("texte_brut : texte non vide attendu")
    if len(texte_brut) > MAX_TEXTE:
        raise ErreurSanglier(f"texte_brut : {MAX_TEXTE} caractères au plus")
    regles = ReglesInvariants.depuis_json(regles)
    normaliseur, reparateur = NormaliseurEncodageEtBruit(), ReparateurOCRContextuel()
    texte, compte = normaliseur.reparer_encodage(texte_brut)
    texte, journal, laisses = reparateur.reparer_nombres(texte)
    texte, retirees, gardees, retire = normaliseur.retirer_entetes_pieds(texte)
    texte, blocs = ReconstructeurColonnesChaotiques().reconstruire(texte)
    texte, recolles, gardes = normaliseur.recoller_cesures(texte)
    texte, journal_mots, autres = reparateur.reparer_mots(texte)
    journal += journal_mots
    certificat = _certifier(texte_brut, texte, retire, journal, regles)
    reparations = {"encodage": compte, "cesures_recollees": recolles, "traits_union_gardes": gardes,
                   "lignes_retirees": retirees, "lignes_repetees_gardees": gardees,
                   "blocs_colonnes": blocs[:MAX_DETAILS], "substitutions_ocr": len(journal),
                   "jetons_laisses": (laisses + autres)[:MAX_DETAILS]}
    duree = round((time.perf_counter() - debut) * 1000, 4)
    return ResultatSanglier(texte, certificat, tuple(journal), reparations, duree)


def dompter_flux_chaotique(texte_brut: str, regles_invariants_json=None) -> dict:
    """Point d'entrée de l'outil MCP."""
    return dompter(texte_brut, regles_invariants_json).vers_dict()


# ------------------------------------------------------------------------------------ banc de chaos documentaire
_M, _D, _P, _N, _FIN = "\ue000", "\ue001", "\ue002", "\ue003", "\ue00f"
_RE_BALISE = re.compile("([\ue000-\ue003])([^\ue00f]*)\ue00f")
_RE_BALISES = re.compile("[\ue000-\ue00f]")
_TITRES = ("CONTRAT DE MAINTENANCE N° 2024-{n}", "CONVENTION DE PRESTATION N° 2025-{n}",
           "BON DE COMMANDE N° 2023-{n}", "PROTOCOLE DE COOPÉRATION N° 2024-{n}",
           "RELEVÉ DE COMPTE FOURNISSEUR N° {n}")
_PHRASES = (
    ("Le prestataire assure la maintenance préventive des équipements et remet un rapport détaillé à l’issue de "
     "chaque intervention."),
    ("Le client règle les factures à trente jours fin de mois, sous réserve de la réception conforme des "
     "livrables attendus."),
    ("Toute modification du périmètre fait l’objet d’un avenant signé par les deux parties avant le début des "
     "travaux concernés."),
    ("Les données personnelles sont hébergées en France et conservées pendant la durée strictement nécessaire à "
     "l’exécution du contrat."),
    ("La sous-traitance d’une partie des prestations reste soumise à l’accord écrit et préalable du donneur "
     "d’ordre."),
    ("Au-delà de cette période, la responsabilité contractuelle du fournisseur ne peut plus être recherchée par "
     "l’acquéreur."),
    ("Le non-respect d’une obligation essentielle autorise la résiliation, nonobstant toute clause contraire des "
     "conditions générales."),
    ("Les représentants dûment habilités des deux sociétés signent le procès-verbal de réception et en conservent "
     "chacun un exemplaire."),
    ("Cette souscription ouvre plusieurs avantages, énumérés ci-dessous, dont le bénéficiaire peut disposer "
     "pendant l’exercice en cours."))
_PHRASES_CHIFFREES = (
    "Le dépôt de garantie s’élève à {m} et sera restitué dans un délai de deux mois après la remise des clés.",
    "La pénalité de retard est fixée à {m} par semaine entamée, sans mise en demeure préalable.",
    "Une provision de {m} est appelée le {d} au titre des charges de copropriété.",
    "Le taux de remise applicable au-delà du seuil annuel est porté à {p} à compter du {d}.",
    "La quote-part du locataire est arrêtée à {m} pour {n} appareils raccordés, soit {p} du total.")
_LIBELLES = ("Maintenance annuelle", "Licence d’exploitation", "Formation des utilisateurs", "Hébergement sécurisé",
             "Audit énergétique", "Frais de déplacement", "Prestation d’accompagnement", "Étude de faisabilité",
             "Contrôle périodique", "Location du matériel")
_CLOTURES = ("Fait en deux exemplaires originaux, dont un pour chaque partie.",
             "Document établi sans rature ni surcharge — hors mentions manuscrites.")


@dataclass(frozen=True)
class DocumentCorrompu:
    """Un document du banc. `attendu` et `montants` viennent de la rédaction, jamais d'une lecture du texte."""
    nom: str
    famille: str
    variante: str
    corrompu: str
    attendu: str
    montants: tuple
    regles: dict | None
    statut_attendu: str


class _Redacteur:
    """Écrit un document d'affaires dont les montants, dates et nombres sont balisés, puis le dégrade."""

    def __init__(self, hasard: random.Random):
        self.h, self.montants = hasard, []

    def nombre(self, longueur: int) -> str:
        return self.h.choice("1123456789") + "".join(self.h.choice("000011123456789") for _ in range(longueur - 1))

    def montant(self, negatif: bool = False, longueur: int = 0) -> str:
        entier = self.nombre(longueur or self.h.choice((3, 4, 4, 5, 5, 6, 7)))
        centimes = self.h.choice(("00", "00", "10", "50", "01", f"{self.h.randrange(100):02d}"))
        self.montants.append((-1 if negatif else 1) * int(entier + centimes) * 10_000)
        return f"{_M}{'-' if negatif else ''}{f'{int(entier):,}'.replace(',', chr(0xA0))},{centimes}\u00a0€{_FIN}"

    def date(self) -> str:
        jour, mois, annee = self.h.randrange(1, 29), self.h.randrange(1, 13), self.h.choice((2010, 2021, 2024, 2025))
        nom = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
               "novembre", "décembre")[mois - 1]
        texte = self.h.choice((f"{jour:02d}/{mois:02d}/{annee}", f"{jour}\u00a0{nom}\u00a0{annee}"))
        return f"{_D}{texte}{_FIN}"

    def phrase(self, modele: str) -> str:
        return modele.format(m=self.montant() if "{m}" in modele else "", d=self.date() if "{d}" in modele else "",
                             p=f"{_P}{self.h.choice(('10', '20', '5,50', '12,10', '101'))}\u00a0%{_FIN}",
                             n=f"{_N}{self.nombre(self.h.choice((2, 3)))}{_FIN}")

    def paragraphe(self, phrases: int) -> str:
        chiffree = self.phrase(self.h.choice(_PHRASES_CHIFFREES))
        lot = [*self.h.sample(_PHRASES, phrases - 1), chiffree]
        self.h.shuffle(lot)
        return " ".join(lot)

    def releve(self) -> list:
        return [f"{libelle} : {self.montant()}" for libelle in self.h.sample(_LIBELLES, self.h.randrange(3, 6))]

    def lignes(self, texte: str, largeur: int, couper: float = 0.0) -> tuple:
        """(lignes imprimées sur `largeur` colonnes, même texte avec ses mots entiers). Un mot long peut être coupé
        n'importe où ; un composé l'est à son trait d'union, qui reste dans le texte d'origine."""
        imprimees, origine, courante = [], "", ""
        for mot in texte.split(" "):
            essai = f"{courante} {mot}" if courante else mot
            if len(_RE_BALISES.sub("", essai)) <= largeur:
                courante = essai
                continue
            place = largeur - len(_RE_BALISES.sub("", courante)) - 2
            trait = mot.find("-") + 1 if mot.replace("-", "").isalpha() else 0
            if courante and 0 < trait <= place + 1 and self.h.random() < couper:
                imprimees.append(f"{courante} {mot[:trait]}")
                origine += f"{courante} {mot[:trait]}"
                courante = mot[trait:]
            elif courante and place >= 3 and mot.isalpha() and len(mot) >= 7 and self.h.random() < couper:
                coupe = min(place, self.h.randrange(3, len(mot) - 2))
                imprimees.append(f"{courante} {mot[:coupe]}-")
                origine += f"{courante} {mot[:coupe]}"
                courante = mot[coupe:]
            else:
                imprimees.append(courante)
                origine += f"{courante}\n"
                courante = mot
        return [*imprimees, courante], origine + courante


def _nu(texte: str) -> str:
    return _RE_BALISES.sub("", texte)


def _propre(texte: str) -> str:
    """Le document tel qu'il doit ressortir : balises ôtées, espaces et tirets ordinaires."""
    return _nu(texte).replace("\u00a0", " ").replace("\u202f", " ").replace("—", "-")


def _salir_ocr(h: random.Random, texte: str, taux: float = 0.6) -> str:
    """0 -> O, 1 -> l ou I dans les jetons balisés, o -> 0 dans les mots. Seuls des dégâts que le contexte permet de
    lire sont produits ; les autres sont dans les pièges et dans les tests."""

    def nombre(m: re.Match) -> str:
        genre, jeton = m[1], m[2]
        sale = "".join(h.choice("OOOo" if genre == _M else "O") if c == "0" and h.random() < taux
                       else h.choice("lI") if c == "1" and h.random() < taux else c for c in jeton)
        tete = _RE_GROUPES.match(sale.lstrip("-"))
        if genre == _M and tete and not _RE_CHIFFRE.search(tete.group()):
            propre = tete.group().replace("o", "O").replace("I", "l")
            sale = sale.replace(tete.group(), propre, 1)
        ambigu = genre == _D and len(_RE_CHIFFRE.findall(sale)) < 3
        ambigu |= genre in (_P, _N) and (not _RE_CHIFFRE.match(sale) or sale[-1] in "lI" or "I" in sale)
        return f"{genre}{jeton if ambigu else sale}{_FIN}"

    def mot(m: re.Match) -> str:
        jeton = m.group()
        places = [i for i in range(1, len(jeton) - 1) if jeton[i] in "oO"]
        if not places or h.random() > taux / 2:
            return jeton
        place = h.choice(places)
        return f"{jeton[:place]}0{jeton[place + 1:]}"

    texte = _RE_BALISE.sub(nombre, texte)
    return "".join(morceau if i % 4 else re.sub(r"(?<![\w-])[^\W\d_]{6,}(?![\w-])", mot, morceau)
                   for i, morceau in enumerate(re.split("([\ue000-\ue003])([^\ue00f]*)(\ue00f)", texte))) \
        if _RE_BALISE.search(texte) else re.sub(r"(?<![\w-])[^\W\d_]{6,}(?![\w-])", mot, texte)


def _salir_encodage(h: random.Random, texte: str, variante: str) -> str:
    if variante == "CP1252_SIMPLE":
        return _mal_lire(texte, False)
    if variante == "LATIN1_SIMPLE":
        return _mal_lire(texte, True)
    if variante == "CP1252_DOUBLE":
        return _mal_lire(_mal_lire(texte, False), False)
    if variante == "LATIN1_DOUBLE":
        return _mal_lire(_mal_lire(texte, True), True)
    if variante == "LIGNES_MELEES":
        return "\n".join(_mal_lire(ligne, False) if i % 2 else ligne for i, ligne in enumerate(texte.split("\n")))
    if variante == "INSECABLES_PERDUES":
        return _mal_lire(texte, False).replace("\u00a0", " ")
    if variante == "CP1252_EN_LATIN1":
        return texte.replace("\u202f", "\u00a0").encode("cp1252").decode("latin-1")
    sale = ""
    for c, suivant in zip(texte, texte[1:] + "\n", strict=True):
        sale += c
        if c not in "\n-" and h.random() < 0.06:  # en fin de ligne, un trait conditionnel dirait une vraie césure
            sale += h.choice("\x00\x07\u200b\u200e\ufeff" + ("" if suivant == "\n" else "\u00ad"))
    return sale


VARIANTES_ENCODAGE = ("CP1252_SIMPLE", "LATIN1_SIMPLE", "CP1252_DOUBLE", "LATIN1_DOUBLE", "LIGNES_MELEES",
                      "INSECABLES_PERDUES", "CP1252_EN_LATIN1", "INVISIBLES")
PIEGES = ("CHIFFRE_ALTERE", "MONTANT_PERDU", "MONTANT_DOUBLE", "SIGNE_PERDU", "ERREURS_COMPENSEES",
          "CHIFFRE_ILLISIBLE", "GROUPE_AMBIGU", "VIRGULE_PERDUE")


def _corps(r: _Redacteur) -> tuple:
    """(titre, paragraphe, relevé, paragraphe, clôture), balisés."""
    return (r.h.choice(_TITRES).format(n=r.h.randrange(202, 990)), r.paragraphe(3), r.releve(), r.paragraphe(2),
            r.h.choice(_CLOTURES))


def _assembler(r: _Redacteur, corps: tuple, couper: float = 0.0, largeur: int = 88) -> tuple:
    """(document imprimé, document d'origine), sur `largeur` colonnes."""
    titre, premier, releve, second, cloture = corps
    (a, a0), (b, b0) = r.lignes(premier, largeur, couper), r.lignes(second, largeur, couper)
    return ("\n\n".join((titre, "\n".join(a), "\n".join(releve), "\n".join(b), cloture)),
            "\n\n".join((titre, a0, "\n".join(releve), b0, cloture)))


def _paginer_banc(h: random.Random, texte: str, sauts: bool) -> str:
    """Coupe le document en pages, entre deux paragraphes ou au milieu d'un mot coupé, et l'encadre de bandeaux."""
    coupes = [m.start() for m in re.finditer(r"(?<=[^\W\d_]-)\n(?=[^\W\d_]{2})", texte)]
    paragraphes = [m.start() for m in re.finditer("\n\n", texte)][1:-1]
    choisies = sorted({h.choice(paragraphes), h.choice(coupes or paragraphes)})
    if len(choisies) == 2 and choisies[1] - choisies[0] < 120:
        choisies.pop()
    bornes = [0, *choisies, len(texte)]
    total, entete = len(bornes) - 1, f"Groupe Orion Services - Dossier {h.randrange(200, 999)}"
    pages = ["\n\n".join((f"{entete}\nDocument confidentiel", texte[a:b].strip("\n"),
                          f"www.orion-services.example\nPage {i}/{total}"))
             for i, (a, b) in enumerate(pairwise(bornes), 1)]
    return ("\f" if sauts else "\n").join(pages)


def _totaux(montants: list) -> dict:
    return {"somme_attendue": _ecrire(sum(montants)), "cardinal_attendu": len(montants)}


def _pieger(r: _Redacteur, corps: tuple, genre: str) -> tuple:
    """(corps altéré, montants réellement écrits sur la page, règles). Les montants de `r` restent les vrais."""
    titre, premier, releve, second, cloture = corps
    h, vrais = r.h, list(r.montants)
    regles, page = _totaux(vrais), list(vrais)
    cible = h.randrange(len(releve))
    rang = next(i for i, m in enumerate(vrais) if _RE_BALISE.search(releve[cible])[2] == _texte_montant(m))

    def recrire(ligne: int, montant: int) -> str:
        return _RE_BALISE.sub(f"{_M}{_texte_montant(montant)}{_FIN}", releve[ligne])

    if genre == "CHIFFRE_ALTERE":
        chiffre = h.choice((3, 5)) * 100 * MICRO
        page[rang] += chiffre
        releve[cible] = recrire(cible, page[rang])
    elif genre == "MONTANT_PERDU":
        del releve[cible], page[rang]
    elif genre == "MONTANT_DOUBLE":
        releve.insert(cible, releve[cible])
        page.append(page[rang])
    elif genre == "SIGNE_PERDU":
        regles = _totaux([-m if i == rang else m for i, m in enumerate(vrais)])
        r.montants[rang] = -r.montants[rang]
    elif genre == "ERREURS_COMPENSEES":
        voisin = (cible + 1) % len(releve)
        autre = next(i for i, m in enumerate(vrais) if _RE_BALISE.search(releve[voisin])[2] == _texte_montant(m))
        page[rang], page[autre] = page[rang] + 90 * MICRO, page[autre] - 90 * MICRO
        releve[cible], releve[voisin] = recrire(cible, page[rang]), recrire(voisin, page[autre])
        regles = {**regles, "montants_attendus": [_ecrire(m) for m in vrais]}
    elif genre == "CHIFFRE_ILLISIBLE":
        libelle, propre = releve[cible].split(" : ")[0], _RE_BALISE.search(releve[cible])[2]
        place = propre.index(",") - 1
        releve[cible] = f"{libelle} : {propre[:place]}{h.choice(('S', 'B', chr(0xFFFD)))}{propre[place + 1:]}"
        regles = None
        del page[rang]
    elif genre == "GROUPE_AMBIGU":
        reste = h.randrange(200, 1000) * MICRO
        r.montants[rang] = 1000 * MICRO + reste
        page[rang] = reste
        releve[cible] = f"{releve[cible].split(' : ')[0]} I\u00a0{_texte_montant(reste)}"
        regles = None if h.random() < 0.5 else _totaux(r.montants)
    else:
        page[rang] = vrais[rang] * 100
        releve[cible] = f"{releve[cible].split(' : ')[0]} : {vrais[rang] // 10_000}\u00a0€"
    return (titre, premier, releve, second, cloture), page, regles


def _texte_montant(micro: int) -> str:
    entier, centimes = divmod(abs(micro) // 10_000, 100)
    return f"{'-' if micro < 0 else ''}{f'{entier:,}'.replace(',', chr(0xA0))},{centimes:02d}\u00a0€"


def _document_banc(graine: int, famille: str, rang: int) -> DocumentCorrompu:
    # Tirage reproductible de documents d'essai, sans rôle de sécurité.
    h = random.Random(f"{graine}:{famille}:{rang}")  # nosec B311
    r = _Redacteur(h)
    corps, statut, regles = _corps(r), INGESTION_CERTIFIEE_Z3, None
    if famille == "MOJIBAKE":
        variante = VARIANTES_ENCODAGE[rang % len(VARIANTES_ENCODAGE)]
        imprime, origine = _assembler(r, corps)
        sale = _salir_encodage(h, _nu(imprime), variante)
    elif famille == "CESURES_ET_PAGES":
        variante = ("SANS_PAGES", "SAUTS_DE_PAGE", "FOLIOS", "SAUTS_ET_OCR")[rang % 4]
        for largeur in (60, 57, 63, 54, 66, 51):  # la première largeur qui coupe un mot en fin de ligne
            imprime, origine = _assembler(r, corps, 0.9, largeur)
            if re.search(r"[^\W\d_]-\n", imprime):
                break
        if variante == "SAUTS_ET_OCR":
            imprime = _salir_ocr(h, imprime)
        sale = _nu(imprime) if variante == "SANS_PAGES" else _paginer_banc(h, _nu(imprime), variante != "FOLIOS")
    elif famille == "OCR_NUMERIQUE":
        variante = ("OCR", "OCR_INTENSE", "OCR_ET_INSECABLES", "OCR_ET_MOJIBAKE")[rang % 4]
        imprime, origine = _assembler(r, corps)
        sale = _nu(_salir_ocr(h, imprime, 1.0 if variante == "OCR_INTENSE" else 0.6))
        if variante == "OCR_ET_MOJIBAKE":
            sale = _mal_lire(sale, False)
        elif variante != "OCR_ET_INSECABLES":
            sale = sale.replace("\u00a0", " ")
    elif famille == "COLONNES":
        variante = ("DEUX_COLONNES", "TROIS_COLONNES", "DEUX_COLONNES_OCR", "COCKTAIL")[rang % 4]
        nombre, largeur = (3, 32) if variante == "TROIS_COLONNES" else (2, h.randrange(38, 47))
        colonnes = [r.lignes(r.paragraphe(3), largeur, 0.6) for _ in range(nombre)]
        gouttiere = h.randrange(3, 8)
        rangees = [(" " * gouttiere).join(c + " " * (largeur - len(_nu(c))) for c in rangee).rstrip()
                   for rangee in zip_longest(*(imprimees for imprimees, _ in colonnes), fillvalue="")]
        titre, _, releve, _, cloture = corps
        r.montants = [m for m in r.montants if m not in _montants_ecartes(corps)]
        imprime = "\n\n".join((titre, "\n".join(rangees), "\n".join(releve), cloture))
        origine = "\n\n".join((titre, *(texte for _, texte in colonnes), "\n".join(releve), cloture))
        sale = _nu(_salir_ocr(h, imprime) if variante in ("DEUX_COLONNES_OCR", "COCKTAIL") else imprime)
        sale = _mal_lire(sale, False) if variante == "COCKTAIL" else sale
    else:
        variante, statut = PIEGES[rang % len(PIEGES)], ALERTE_DERIVE_NUMERIQUE_Z3
        corps, page, regles = _pieger(r, (corps[0], corps[1], list(corps[2]), corps[3], corps[4]), variante)
        imprime, origine = _assembler(r, corps)
        sale = _nu(imprime)
        sale = _mal_lire(sale, False) if rang % 4 == 1 else sale.replace("\u00a0", " ") if rang % 4 == 2 else sale
        return DocumentCorrompu(f"{famille}-{rang:02d}", famille, variante, sale, _propre(origine),
                                tuple(sorted(page)), regles, statut)
    if rang % 2 == 0:
        regles = _totaux(r.montants)
    return DocumentCorrompu(f"{famille}-{rang:02d}", famille, variante, sale, _propre(origine),
                            tuple(sorted(r.montants)), regles, statut)


def _montants_ecartes(corps: tuple) -> set:
    """Montants des deux paragraphes que la mise en colonnes ne reprend pas."""
    ecrits = {m[2] for texte in (corps[1], corps[3]) for m in _RE_BALISE.finditer(texte) if m[1] == _M}
    return {int(re.sub("[^0-9]", "", texte)) * 10_000 for texte in ecrits}


def generer_banc_chaos(graine: int = GRAINE_BANC) -> list:
    """Les 80 documents : cinq familles de seize, tirées d'une graine."""
    if type(graine) is not int or graine < 0:
        raise ErreurSanglier("graine attendue : entier positif")
    return [_document_banc(graine, famille, rang)
            for famille in FAMILLES_BANC for rang in range(DOCUMENTS_PAR_FAMILLE)]


def banc_chaos(graine: int = GRAINE_BANC, passes: int = 1) -> dict:
    """Rejoue le banc : texte rendu contre texte d'origine, statut contre statut attendu, montants certifiés contre
    montants rédigés, latence de bout en bout (réparation, preuve Z3 et scellé compris)."""
    if type(passes) is not int or not 1 <= passes <= 50:
        raise ErreurSanglier("passes attendues : entier de 1 à 50")
    documents = generer_banc_chaos(graine)
    dompter(documents[0].corrompu, documents[0].regles)  # échauffement : contexte Z3 et caches de motifs
    familles = {famille: dict.fromkeys(("documents", "textes_fideles", "statuts_attendus", "montants_exacts"), 0)
                for famille in FAMILLES_BANC}
    ecarts, silencieuses, latences, empreintes = [], 0, [], []
    for passe in range(passes):
        for document in documents:
            debut = time.perf_counter()
            resultat = dompter(document.corrompu, document.regles)
            latences.append((time.perf_counter() - debut) * 1000)
            if passe:
                continue
            lus = tuple(sorted(int(decimal.Decimal(m["valeur"]) * MICRO) for m in resultat.certificat.montants))
            fidele, juste = resultat.texte_repare == document.attendu, resultat.statut == document.statut_attendu
            exacts = lus == document.montants
            certifie = resultat.statut == INGESTION_CERTIFIEE_Z3
            silencieuses += certifie and (not exacts or document.famille == "PIEGES_MONTANTS")
            bilan = familles[document.famille]
            bilan["documents"] += 1
            bilan["textes_fideles"] += fidele
            bilan["statuts_attendus"] += juste
            bilan["montants_exacts"] += exacts
            empreintes.append(resultat.certificat.empreinte_sha256)
            if not (fidele and juste and exacts):
                ecarts.append({"document": document.nom, "variante": document.variante, "texte_fidele": fidele,
                               "montants_exacts": exacts, "statut": resultat.statut,
                               "motifs": list(resultat.certificat.motifs)})
    rangees = sorted(latences)
    latence = {"p50_ms": round(statistics.median(rangees), 4),
               "p95_ms": round(rangees[max(0, math.ceil(0.95 * len(rangees)) - 1)], 4),
               "max_ms": round(rangees[-1], 4)}
    fideles = sum(b["textes_fideles"] for b in familles.values())
    return {"schema": SCHEMA, "version": VERSION, "graine": graine, "documents": len(documents), "passes": passes,
            "textes_fideles": f"{fideles}/{len(documents)}", "alterations_silencieuses": int(silencieuses),
            "alertes_sur_pieges": f"{familles['PIEGES_MONTANTS']['statuts_attendus']}/{DOCUMENTS_PAR_FAMILLE}",
            "par_famille": familles, "ecarts": ecarts, "latence": latence, "budget_p50_ms": BUDGET_P50_MS,
            "dans_budget": latence["p50_ms"] < BUDGET_P50_MS,
            "conforme": not ecarts and not silencieuses and latence["p50_ms"] < BUDGET_P50_MS,
            "empreinte_resultats_sha256": _sha256("\n".join(empreintes)), "tokens_cloud": 0}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Sanglier d'Érymanthe (v1.54) : réparation d'un texte dégradé "
                                                    "et preuve Z3 que ses montants n'ont pas changé.")
    analyseur.add_argument("--banc", action="store_true", help="rejoue le banc de 80 documents corrompus")
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    analyseur.add_argument("--passes", type=int, default=1)
    analyseur.add_argument("--fichier", help="texte à réparer (UTF-8)")
    analyseur.add_argument("--regles", default="", help="totaux de contrôle, en JSON")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc:
            rapport = banc_chaos(options.graine, options.passes)
            print(json.dumps(rapport, ensure_ascii=False, indent=2))
            return 0 if rapport["conforme"] else 1
        if options.fichier:
            resultat = dompter_flux_chaotique(Path(options.fichier).read_text(encoding="utf-8"), options.regles)
            print(json.dumps(resultat, ensure_ascii=False, indent=2))
            return 0 if resultat["statut"] == INGESTION_CERTIFIEE_Z3 else 1
    except (ErreurSanglier, OSError, UnicodeDecodeError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    analyseur.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
