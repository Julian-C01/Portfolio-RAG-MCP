"""Parseur structurel de documents et de sorties d'OCR (étape 132).

Un texte brut devient une suite de blocs typés : titres, paragraphes, listes, champs « libellé : valeur » et tableaux. Le
calcul vient de ``rust_core/src/doc_hyper_parser.rs`` ; sans noyau compilé, le miroir Python de ce fichier rend
exactement le même résultat, plus lentement. Toute règle se change donc des deux côtés.

Entrées : texte (:func:`analyser_texte`), mots avec leurs boîtes venus d'un moteur d'OCR (:func:`analyser_mots`), PDF
(:func:`analyser_pdf`, par PyMuPDF) ou fichier (:func:`analyser_fichier`).

Limites assumées :

* **Aucune image n'est lue.** Une page de PDF sans couche de texte est signalée dans ``pages_sans_texte`` : elle doit
  d'abord passer par un moteur d'OCR.
* Un montant mal lu (``1O,5O``) n'est réparé que s'il en a la forme exacte ; chaque réparation figure dans
  ``corrections``, à relire avant toute écriture comptable.
* Une page de prose sur deux colonnes est lue comme un tableau : l'ordre de lecture n'est pas reconstruit.
* Une césure est toujours refermée : « porte-/monnaie » devient « portemonnaie ».

Banc : ``python -m src.hyper_parseur_documents --banc``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

try:
    import gnj_rust_core
except ImportError:  # noyau non compilé : le miroir Python suffit
    gnj_rust_core = None

RUST_NATIF, PYTHON_MIROIR = "rust_natif", "python_miroir"
TITRE, PARAGRAPHE, LISTE, CHAMP, TABLEAU = "TITRE", "PARAGRAPHE", "LISTE", "CHAMP", "TABLEAU"
TAILLE_MAX = 64 << 20
LARGEUR_MAX = 1000
EXTENSIONS_TEXTE = frozenset({".txt", ".md", ".tsv", ".log"})

Mot = tuple[float, float, float, float, str]


class ErreurDocument(ValueError):
    """Document refusé : trop gros, illisible ou d'un type non pris en charge."""


@dataclass(frozen=True)
class Bloc:
    """Bloc repéré ; pages et lignes comptées à partir de 1. ``cellules`` ne sert qu'aux champs et aux tableaux."""

    genre: str
    page: int
    ligne_debut: int
    ligne_fin: int
    niveau: int
    texte: str
    cellules: tuple[tuple[str, ...], ...] = ()


@dataclass(frozen=True)
class Correction:
    """Montant réparé, à relire."""

    page: int
    ligne: int
    avant: str
    apres: str


@dataclass(frozen=True)
class DocumentStructure:
    """Structure d'un document et trace de ce qui a été changé."""

    blocs: tuple[Bloc, ...]
    corrections: tuple[Correction, ...]
    pages: int
    lignes: int
    moteur: str
    pages_sans_texte: tuple[int, ...] = ()

    @property
    def tableaux(self) -> tuple[Bloc, ...]:
        """Tableaux, dans l'ordre du document."""
        return tuple(b for b in self.blocs if b.genre == TABLEAU)

    @property
    def champs(self) -> tuple[tuple[str, str], ...]:
        """Couples (libellé, valeur). Un libellé répété est rendu autant de fois : rien n'est écrasé."""
        return tuple((b.cellules[0][0], b.cellules[0][1]) for b in self.blocs if b.genre == CHAMP)

    def plan(self) -> tuple[tuple[int, str], ...]:
        """Titres et leur niveau."""
        return tuple((b.niveau, b.texte) for b in self.blocs if b.genre == TITRE)

    def empreinte(self) -> str:
        """SHA-256 de la structure, indépendant du moteur."""
        contenu = asdict(self)
        del contenu["moteur"]
        return hashlib.sha256(json.dumps(contenu, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()

    def en_markdown(self) -> str:
        """Document remis en Markdown, prêt à découper pour un index."""
        morceaux = []
        for bloc in self.blocs:
            if bloc.genre == TITRE:
                morceaux.append(f"{'#' * bloc.niveau} {bloc.texte}")
            elif bloc.genre == LISTE:
                morceaux.append(f"{'  ' * (bloc.niveau - 1)}- {bloc.texte}")
            elif bloc.genre == CHAMP:
                morceaux.append(f"**{bloc.cellules[0][0]}** : {bloc.cellules[0][1]}")
            elif bloc.genre == TABLEAU and bloc.cellules:
                entete, *suite = [" | ".join(c.replace("|", "\\|") for c in rangee) for rangee in bloc.cellules]
                filet = " | ".join("---" for _ in bloc.cellules[0])
                morceaux.append("\n".join(f"| {ligne} |" for ligne in (entete, filet, *suite)))
            else:
                morceaux.append(bloc.texte)
        return "\n\n".join(morceaux)


# ---------------------------------------------------------------------------------------------------------------------
# Miroir Python de doc_hyper_parser.rs
# ---------------------------------------------------------------------------------------------------------------------

_MAJ = "A-Z\u00c0-\u00d6\u00d8-\u00de\u0152\u0178"
_MIN = "a-z\u00df-\u00f6\u00f8-\u00ff\u0153"
_MAJUSCULE, _MINUSCULE, _LETTRE = re.compile(f"[{_MAJ}]"), re.compile(f"[{_MIN}]"), re.compile(f"[{_MAJ}{_MIN}]")
_BLANCS = " \t"
_TRANSPOSITION: dict[int, str | None] = {c: None for c in (*range(0x20), 0x7F, 0xAD, 0x200B, 0x200C, 0x200D, 0x2060,
                                                          0xFEFF)}
_TRANSPOSITION |= {0x09: "\t", 0x0A: "\n", 0x0B: "\n", 0x0D: "\n", 0x85: "\n", 0x2028: "\n", 0x2029: "\n"}
_TRANSPOSITION |= {c: " " for c in (0xA0, *range(0x2000, 0x200B), 0x202F, 0x3000)}
_TRANSPOSITION |= {0xFB00: "ff", 0xFB01: "fi", 0xFB02: "fl", 0xFB03: "ffi", 0xFB04: "ffl"}
_REGLE = re.compile(r"[-=_+|: ]+")
_TRAITS = re.compile("[-=_]")
_CONFUSIONS = str.maketrans("OolISB", "001158")
_JETON = re.compile(r"[^ \t|]+")
_COEUR = re.compile(r"[0-9OolISB]+(?:[.,][0-9OolISB]+)*")
_NUMEROTATION = re.compile(r"([0-9]{1,2}(?:\.[0-9]{1,2})*)\.? ")
_SECTIONS = {"titre": 1, "partie": 1, "chapitre": 1, "annexe": 1, "section": 2, "article": 3}
_NUMERO = re.compile(r"[0-9]{1,4}|[IVXLC]+")
_PUCES = "-*•◦▪·–—"
_ENUMERATION = re.compile(r"(?:[0-9]{1,3}[.)]|[A-Za-z]\))(?=[ \t])")
_GRAND_BLANC = re.compile(" {2,}")


def _compacter(texte: str) -> str:
    return " ".join([mot for mot in texte.replace("\t", " ").split(" ") if mot])


def _est_regle(t: str) -> bool:
    return _REGLE.fullmatch(t) is not None and len(_TRAITS.findall(t)) >= 3


def _reparer_jeton(jeton: str) -> str | None:
    sans_prefixe = jeton.lstrip("(+-€$£")
    coeur = sans_prefixe.rstrip(")€$£%;:*")
    if len(coeur) < 4 or coeur[-3] not in ".," or not _COEUR.fullmatch(coeur):
        return None
    chiffres = sum(c in "0123456789" for c in coeur)
    confusions = sum(c in "OolISB" for c in coeur)
    admis = coeur[0] in "0123456789" or (coeur[-3] == "," and chiffres >= confusions)
    if not confusions or not chiffres or not admis:
        return None
    debut = len(jeton) - len(sans_prefixe)
    return jeton[:debut] + coeur.translate(_CONFUSIONS) + jeton[debut + len(coeur):]


def _reparer_ligne(ligne: str, noter: Callable[[str, str], None]) -> str:
    def remplacer(trouve: re.Match[str]) -> str:
        repare = _reparer_jeton(trouve[0])
        if repare is None:
            return trouve[0]
        noter(trouve[0], repare)
        return repare

    return _JETON.sub(remplacer, ligne)


def _numerotation(t: str) -> int | None:
    trouve = _NUMEROTATION.match(t)
    if not trouve:
        return None
    composants = trouve[1].count(".") + 1
    reste = t[trouve.end():].strip(_BLANCS)
    admis = 2 <= composants <= 5 and _MAJUSCULE.match(reste) and len(_LETTRE.findall(reste)) >= 4
    return composants if admis else None


def _mot_de_section(t: str) -> int | None:
    mot, espace, suite = t.partition(" ")
    niveau = _SECTIONS.get(mot.lower()) if mot.isascii() and espace else None
    if niveau is None:
        return None
    numero, _, reste = suite.strip(_BLANCS).partition(" ")
    if not _NUMERO.fullmatch(numero.rstrip(":.")):
        return None
    reste = reste.strip(_BLANCS)
    return niveau if not reste or _MAJUSCULE.match(reste) or reste[0] in ":-–—." else None


def _capitales(t: str) -> bool:
    lettres = len(_MAJUSCULE.findall(t))
    visibles = len(t) - t.count(" ") - t.count("\t")
    return not _MINUSCULE.search(t) and lettres >= 4 and lettres * 2 >= visibles


def _titre(t: str, isole: bool) -> tuple[int, str] | None:
    if t[0] == "#":
        reste = t.lstrip("#")
        niveau, corps = len(t) - len(reste), _compacter(reste)
        return (niveau, corps) if niveau <= 6 and reste[:1] in (" ", "\t") and corps else None
    if t[-1] in ".;,:" or len(t) > 120:
        return None
    niveau = _numerotation(t) or _mot_de_section(t) or (1 if isole and _capitales(t) else None)
    return (niveau, _compacter(t)) if niveau else None


def _retrait(ligne: str) -> int:
    marge = ligne[:len(ligne) - len(ligne.lstrip(_BLANCS))]
    return len(marge) + 3 * marge.count("\t")


def _element_de_liste(t: str) -> str | None:
    if t[0] in _PUCES:
        corps = _compacter(t[1:])
        return corps if t[1:2] in (" ", "\t") and corps else None
    trouve = _ENUMERATION.match(t)
    return _compacter(t) if trouve and t[trouve.end():].strip(_BLANCS) else None


def _champ(t: str) -> tuple[str, str, bool] | None:
    avant, _, apres = t.partition(":")
    if apres[:1] not in (" ", "\t"):  # une chaîne vide n'est pas dans ce couple
        return None
    libelle, valeur = _compacter(avant), _compacter(apres)
    if not libelle or not (_MAJUSCULE.match(libelle) or libelle[0] in "0123456789") or not _LETTRE.search(libelle):
        return None
    if len(libelle) > 60 or libelle.count(" ") > 5 or ". " in libelle or "|" in libelle:
        return None
    if not valeur or len(valeur) > 200:
        return None
    return libelle, valeur, "  " not in apres.strip(_BLANCS)


def _joindre(texte: str, suite: str) -> str:
    if texte[-1:] == "-" and _MINUSCULE.match(texte[-2:-1]) and _MINUSCULE.match(suite):
        return texte[:-1] + suite
    return f"{texte} {suite}" if texte else suite


def _colonnes(occupation: list[bool]) -> list[tuple[int, int]]:
    sortie: list[tuple[int, int]] = []
    for i, plein in enumerate(occupation):
        if plein:
            if sortie and i - sortie[-1][1] < 2:
                sortie[-1] = (sortie[-1][0], i + 1)
            else:
                sortie.append((i, i + 1))
    return sortie


def _cellules_espacees(t: str) -> list[str] | None:
    return None if any(len(b) < 3 for b in _GRAND_BLANC.findall(t)) else _GRAND_BLANC.split(t)


def _regulariser(lignes: list[list[str]]) -> list[list[str]]:
    largeur = max(map(len, lignes), default=0)
    pleines = [ligne + [""] * (largeur - len(ligne)) for ligne in lignes]
    gardees = [c for c in range(largeur) if any(ligne[c] for ligne in pleines)]
    return [[ligne[c] for c in gardees] for ligne in pleines]


def _tableau_a_barres(lignes: list[str], debut: int) -> tuple[int, list[list[str]]] | None:
    rangees, filet, j = [], False, debut
    while j < len(lignes):
        t = lignes[j].strip(_BLANCS)
        if _est_regle(t):
            filet = True
        elif t.count("|") >= 2:
            rangees.append([_compacter(c) for c in t.removeprefix("|").removesuffix("|").split("|")])
        else:
            break
        j += 1
    return (j, _regulariser(rangees)) if len(rangees) >= 2 or filet else None


def _tableau_a_tabulations(lignes: list[str], debut: int) -> tuple[int, list[list[str]]] | None:
    rangees, j = [], debut
    while j < len(lignes) and "\t" in lignes[j].strip(_BLANCS):
        rangees.append([_compacter(c) for c in lignes[j].split("\t")])
        j += 1
    return (j, _regulariser(rangees)) if len(rangees) >= 2 else None


def _tableau_aligne(lignes: list[str], debut: int) -> tuple[int, list[list[str]] | None]:
    occupation: list[bool] = []
    nombre, champs_seuls, j = 0, True, debut
    rangees: list[str | list[str]] = []  # une rangée décalée garde ses propres coupes
    while j < len(lignes):
        ligne, t = lignes[j], lignes[j].strip(_BLANCS)
        if rangees and _est_regle(t):
            j += 1
            continue
        if "\t" in t or "  " not in t or len(ligne) > LARGEUR_MAX:
            break
        essai = occupation + [False] * (len(ligne) - len(occupation))
        for i, c in enumerate(ligne):
            if c not in _BLANCS:
                essai[i] = True
        total = len(_colonnes(essai))
        if total >= max(nombre, 2):
            occupation, nombre = essai, total
            rangees.append(ligne)
        elif (cellules := _cellules_espacees(t)) is not None and len(cellules) == nombre:
            rangees.append(cellules)
        else:
            break
        champ = _champ(t)
        champs_seuls = champs_seuls and champ is not None and champ[2]
        j += 1
    if len(rangees) < 2:
        return debut + 1, None
    if champs_seuls:
        return j, None
    coupes = _colonnes(occupation)
    return j, _regulariser([r if isinstance(r, list) else [_compacter(r[a:b]) for a, b in coupes] for r in rangees])


def _analyser_page(brut: str, page: int, reparer: bool) -> tuple[list[list[Any]], list[tuple], int]:
    corrections: list[tuple] = []
    lignes = [ligne.rstrip(_BLANCS) for ligne in brut.replace("\r\n", "\n").translate(_TRANSPOSITION).split("\n")]
    if reparer:
        lignes = [_reparer_ligne(ligne, lambda avant, apres, n=n: corrections.append((page, n, avant, apres)))
                  for n, ligne in enumerate(lignes, 1)]
    blocs: list[list[Any]] = []  # [genre, page, début, fin, niveau, texte, cellules]
    paragraphe_ouvert = liste_ouverte = False
    i = sans_alignement = 0
    while i < len(lignes):
        t = lignes[i].strip(_BLANCS)
        if not t:
            paragraphe_ouvert = liste_ouverte = False
            i += 1
            continue
        if _est_regle(t):
            if paragraphe_ouvert and blocs[-1][2] == blocs[-1][3]:
                niveau = 1 if not t.strip("=") else 0 if t.strip("-") else 2
                if niveau:
                    blocs[-1][0], blocs[-1][3], blocs[-1][4] = TITRE, i + 1, niveau
            paragraphe_ouvert = liste_ouverte = False
            i += 1
            continue
        tableau = _tableau_a_barres(lignes, i) if t.count("|") >= 2 else None
        if tableau is None and "\t" in t:
            tableau = _tableau_a_tabulations(lignes, i)
        elif tableau is None and i >= sans_alignement and "  " in t:
            sans_alignement, rangees = _tableau_aligne(lignes, i)
            tableau = None if rangees is None else (sans_alignement, rangees)
        if tableau is not None:
            blocs.append([TABLEAU, page, i + 1, tableau[0], 0, "", tableau[1]])
            paragraphe_ouvert = liste_ouverte = False
            i = tableau[0]
            continue
        neuf: list[Any] | None = None
        if titre := _titre(t, not paragraphe_ouvert):
            neuf = [TITRE, page, i + 1, i + 1, titre[0], titre[1], []]
        elif corps := _element_de_liste(t):
            neuf = [LISTE, page, i + 1, i + 1, min(_retrait(lignes[i]) // 2 + 1, 6), corps, []]
        elif champ := _champ(t):
            neuf = [CHAMP, page, i + 1, i + 1, 0, f"{champ[0]} : {champ[1]}", [[champ[0], champ[1]]]]
        i += 1
        if neuf is not None:
            paragraphe_ouvert, liste_ouverte = False, neuf[0] == LISTE
            blocs.append(neuf)
        elif paragraphe_ouvert or (liste_ouverte and _retrait(lignes[i - 1]) >= 2):
            blocs[-1][5], blocs[-1][3] = _joindre(blocs[-1][5], _compacter(t)), i
        else:
            blocs.append([PARAGRAPHE, page, i, i, 0, _compacter(t), []])
            paragraphe_ouvert, liste_ouverte = True, False
    return blocs, corrections, len(lignes)


def _analyser_python(texte: str, reparer: bool = True) -> tuple[list[tuple], list[tuple], int, int]:
    blocs, corrections, decalage = [], [], 0
    pages = texte.split("\f")
    for numero, brut in enumerate(pages, 1):
        b, c, lignes = _analyser_page(brut, numero, reparer)
        blocs += [(g, p, d + decalage, f + decalage, n, t, cellules) for g, p, d, f, n, t, cellules in b]
        corrections += [(p, ligne + decalage, avant, apres) for p, ligne, avant, apres in c]
        decalage += lignes - 1
    return blocs, corrections, len(pages), decalage + 1


def _mots_python(mots: Sequence[Mot]) -> str:
    if not all(math.isfinite(v) for m in mots for v in m[:4]):
        raise ValueError("coordonnée de mot non finie")
    coupures = str.maketrans("\n\r\f", "   ")
    propres = [(x0, y0, x1, y1, _compacter(t.translate(coupures))) for x0, y0, x1, y1, t in mots if x1 > x0 and y1 > y0]
    propres = [m for m in propres if m[4]]
    if not propres:
        return ""
    hauteurs = sorted(m[3] - m[1] for m in propres)
    largeurs = sorted((m[2] - m[0]) / len(m[4]) for m in propres)
    hauteur = hauteurs[len(hauteurs) // 2]
    gauche, droite = min(m[0] for m in propres), max(m[2] for m in propres)
    pas = max(largeurs[len(largeurs) // 4], (droite - gauche) / 900.0)
    rangees: list[tuple[float, list[int]]] = []
    centres = [(m[1] + m[3]) / 2.0 for m in propres]
    for i in sorted(range(len(propres)), key=centres.__getitem__):
        if rangees and centres[i] - rangees[-1][0] <= 0.6 * hauteur:
            rangees[-1][1].append(i)
        else:
            rangees.append((centres[i], [i]))
    sortie: list[str] = []
    precedente: float | None = None
    for ancre, rangee in rangees:
        if precedente is not None:
            sortie.append("\n\n" if ancre - precedente > 1.8 * hauteur else "\n")
        precedente = ancre
        colonne, bord = 0, -math.inf
        for i in sorted(rangee, key=lambda i: (propres[i][0], i)):
            x0, _, x1, _, mot = propres[i]
            cible = math.floor((x0 - gauche) / pas + 0.5)
            if colonne == 0:
                depart = cible
            elif x0 - bord < 1.5 * pas:
                depart = colonne + 1
            else:
                depart = max(cible, colonne + 2)
            sortie += (" " * (depart - colonne), mot)
            colonne, bord = depart + len(mot), max(bord, x1)
    return "".join(sortie)


# ---------------------------------------------------------------------------------------------------------------------
# Interface
# ---------------------------------------------------------------------------------------------------------------------


def moteur_actif(forcer_python: bool = False) -> str:
    """Moteur qui servira : ``rust_natif`` si le noyau compilé expose le parseur."""
    natif = not forcer_python and all(hasattr(gnj_rust_core, nom) for nom in ("doc_analyser", "doc_mots_en_texte"))
    return RUST_NATIF if natif else PYTHON_MIROIR


def analyser_texte(texte: str, *, reparer: bool = True, forcer_python: bool = False) -> DocumentStructure:
    """Structure d'un texte ; ``\\f`` sépare les pages. ``reparer=False`` laisse les montants mal lus tels quels."""
    if not isinstance(texte, str):
        raise ErreurDocument("le document doit être un texte")
    if len(texte) > TAILLE_MAX:
        raise ErreurDocument(f"document trop gros : {len(texte)} caractères, {TAILLE_MAX} au plus")
    moteur = moteur_actif(forcer_python)
    try:
        if moteur == RUST_NATIF:
            bruts = gnj_rust_core.doc_analyser(texte, reparer)
        else:
            texte.encode("utf-8")  # même refus qu'en Rust
            bruts = _analyser_python(texte, reparer)
    except UnicodeEncodeError as erreur:
        raise ErreurDocument("texte invalide : demi-codet isolé") from erreur
    blocs, corrections, pages, lignes = bruts
    return DocumentStructure(tuple(Bloc(*b[:6], tuple(map(tuple, b[6]))) for b in blocs),
                             tuple(Correction(*c) for c in corrections), pages, lignes, moteur)


def _page_de_mots(mots: Iterable[Sequence[Any]], forcer_python: bool) -> str:
    try:
        propres = [(float(x0), float(y0), float(x1), float(y1), str(t)) for x0, y0, x1, y1, t, *_ in mots]
        if moteur_actif(forcer_python) == RUST_NATIF:
            return gnj_rust_core.doc_mots_en_texte(propres)
        return _mots_python(propres)
    except (TypeError, ValueError) as erreur:
        raise ErreurDocument(f"mots d'OCR invalides : {erreur}") from erreur


def analyser_mots(pages: Iterable[Iterable[Sequence[Any]]], *, reparer: bool = True,
                  forcer_python: bool = False) -> DocumentStructure:
    """Structure de pages de mots (x0, y0, x1, y1, texte), y vers le bas, comme en rendent Tesseract ou PyMuPDF."""
    textes = [_page_de_mots(mots, forcer_python) for mots in pages]
    vides = tuple(n for n, texte in enumerate(textes, 1) if not texte)
    structure = analyser_texte("\n\f".join(textes), reparer=reparer, forcer_python=forcer_python)
    return DocumentStructure(structure.blocs, structure.corrections, structure.pages, structure.lignes,
                             structure.moteur, vides)


def analyser_pdf(source: str | Path | bytes, *, reparer: bool = True, forcer_python: bool = False) -> DocumentStructure:
    """Structure d'un PDF, d'après sa couche de texte. Les pages à passer à l'OCR sont dans ``pages_sans_texte``."""
    try:
        import pymupdf
    except ImportError as erreur:  # pragma: no cover - PyMuPDF est dans requirements.txt
        raise ErreurDocument("PyMuPDF est nécessaire pour lire un PDF") from erreur
    try:
        arguments = {"stream": source, "filetype": "pdf"} if isinstance(source, bytes) else {"filename": str(source)}
        with pymupdf.open(**arguments) as pdf:
            if pdf.needs_pass:
                raise ErreurDocument("PDF protégé par un mot de passe")
            pages = [page.get_text("words") for page in pdf]
    except (RuntimeError, OSError) as erreur:
        raise ErreurDocument(f"PDF illisible : {erreur}") from erreur
    return analyser_mots(pages, reparer=reparer, forcer_python=forcer_python)


def analyser_fichier(chemin: str | Path, *, reparer: bool = True, forcer_python: bool = False) -> DocumentStructure:
    """Structure d'un fichier ``.pdf``, ``.txt``, ``.md``, ``.tsv`` ou ``.log``."""
    chemin = Path(chemin)
    if not chemin.is_file():
        raise ErreurDocument(f"fichier introuvable : {chemin.name}")
    if chemin.stat().st_size > TAILLE_MAX:
        raise ErreurDocument(f"fichier trop gros : {chemin.name}")
    extension = chemin.suffix.lower()
    if extension == ".pdf":
        return analyser_pdf(chemin, reparer=reparer, forcer_python=forcer_python)
    if extension not in EXTENSIONS_TEXTE:
        raise ErreurDocument(f"type non pris en charge : {extension or 'sans extension'}")
    octets = chemin.read_bytes()
    try:
        texte = octets.decode("utf-8-sig")
    except UnicodeDecodeError:
        texte = octets.decode("cp1252", errors="replace")
    return analyser_texte(texte, reparer=reparer, forcer_python=forcer_python)


def document_exemple(pages: int = 1) -> str:
    """Facture fictive telle qu'un OCR la rend, répétée sur ``pages`` pages."""
    page = ("FACTURE DE PRESTATION\n\nFacture n° : F-2026-{n:04d}\nDate : 12/01/2026\nClient :     Atelier Démo\n\n"
            "2.1 Détail des prestations\n\nDésignation            Qté     Prix HT\n"
            "-----------            ---     -------\nMaintenance annuelle     1      9OO,00\n"
            "Déplacement                      45,5O\nFormation de l'équipe    2      300,00\n\n"
            "Le règlement est attendu sous trente jours. Passé ce délai, des péna-\nlités de retard sont dues.\n\n"
            "- virement bancaire\n- prélèvement\n\nTotal HT :    1 245,50 €\nTotal TTC :   1 494,60 €\n")
    return "\f".join(page.format(n=n) for n in range(1, pages + 1))


def mesurer(pages: int = 2_000, repetitions: int = 5) -> dict[str, Any]:
    """Débit des deux moteurs sur le même document, et égalité de leurs résultats."""
    texte = document_exemple(pages)
    durees: dict[str, float] = {}
    empreintes = set()
    for moteur in dict.fromkeys((moteur_actif(), PYTHON_MIROIR)):
        mesures = []
        for _ in range(repetitions if moteur == RUST_NATIF else 1):
            depart = time.perf_counter()
            structure = analyser_texte(texte, forcer_python=moteur == PYTHON_MIROIR)
            mesures.append(time.perf_counter() - depart)
        durees[moteur] = sorted(mesures)[len(mesures) // 2]
        empreintes.add(structure.empreinte())
    return {"pages": pages, "caracteres": len(texte), "blocs": len(structure.blocs),
            "resultats_identiques": len(empreintes) == 1,
            "ms": {m: round(d * 1000, 2) for m, d in durees.items()},
            "pages_par_seconde": {m: round(pages / d) for m, d in durees.items()},
            "acceleration": round(durees[PYTHON_MIROIR] / durees[RUST_NATIF], 1) if RUST_NATIF in durees else None}


def main(arguments: Sequence[str] | None = None) -> int:
    """Ligne de commande : structure d'un fichier en JSON ou en Markdown, ou banc."""
    analyseur = argparse.ArgumentParser(description="Structure d'un document ou d'une sortie d'OCR")
    analyseur.add_argument("fichier", nargs="?")
    analyseur.add_argument("--markdown", action="store_true", help="rendre du Markdown plutôt que du JSON")
    analyseur.add_argument("--banc", action="store_true", help="comparer les deux moteurs")
    options = analyseur.parse_args(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if options.banc:
        print(json.dumps(mesurer(), ensure_ascii=False, indent=2))
        return 0
    if not options.fichier:
        analyseur.error("donner un fichier, ou --banc")
    try:
        structure = analyser_fichier(options.fichier)
    except ErreurDocument as erreur:
        print(f"Refus : {erreur}", file=sys.stderr)
        return 2
    print(structure.en_markdown() if options.markdown
          else json.dumps(asdict(structure), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
