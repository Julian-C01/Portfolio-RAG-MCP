"""Ingestion multi-formats : .md, .txt, .pdf et .docx convertis en un même Markdown propre.

Usage : python extracteur_documents.py data_demo/catalogue_tarifs_et_sla_2026.pdf   (aperçu)

- PDF  : pymupdf4llm (moteur de mise en page PyMuPDF, sans OCR ni PyTorch). Les tableaux sortent
  en Markdown « | ... | », chaque page commence par un marqueur « [Page X] ». En-têtes et pieds
  de page sont retirés deux fois : par le moteur de mise en page, puis par une détection des lignes
  répétées en haut ou en bas de plusieurs pages (« Page 2 / 3 » et « Page 3 / 3 » comptent comme
  la même ligne). Repli sur PyMuPDF seul (texte + find_tables) si pymupdf4llm est absent.
- DOCX : python-docx, dans l'ordre du document. Titre → « # », Titre 1 → « ## », Titre 2 → « ### »
  (le découpage parent-enfant coupe aux « ## ») ; listes → « - » ; tableaux → Markdown, cellules
  fusionnées dédoublonnées. En-têtes et pieds de page Word ne sont pas dans le corps : ignorés.
- MD / TXT : lus tels quels (front matter YAML retiré par l'indexeur).

Partout : espaces multiples réduits, lignes vides en série ramenées à une, gras « ** » retiré des
titres et des cellules (bruit pour BM25), retours à la ligne internes aux cellules (<br>) recollés.

Chaque document extrait porte ses métadonnées : source_fichier, format, et nb_pages (PDF) ou
nb_sections (DOCX). L'indexeur y ajoute, par morceau, la section et la page d'origine."""
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

FORMATS = {".md": "md", ".txt": "txt", ".pdf": "pdf", ".docx": "docx"}
EXTENSIONS = set(FORMATS)
MARQUEUR_PAGE = re.compile(r"^\[Page (\d+)\]$", re.MULTILINE)
LIGNES_BORD = 3          # lignes examinées en haut et en bas de chaque page
PART_REPETITION = 0.5    # une ligne présente au bord d'au moins 50 % des pages (et 2 pages) est du bruit


@dataclass
class DocumentExtrait:
    texte: str                       # Markdown propre
    format: str                      # md, txt, pdf, docx
    meta: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- nettoyage commun
def nettoyer_cellule(texte):
    texte = re.sub(r"\s*<br\s*/?>\s*", " ", texte or "")
    texte = texte.replace("**", "").replace("|", "/").replace("\n", " ")
    return re.sub(r"\s+", " ", texte).strip()


def ligne_tableau(cellules):
    return "| " + " | ".join(cellules) + " |"


def tableau_markdown(lignes):
    """Lignes de cellules → tableau Markdown ; la première ligne sert d'en-tête."""
    lignes = [[nettoyer_cellule(c) for c in l] for l in lignes if any((c or "").strip() for c in l)]
    if not lignes:
        return ""
    n = max(len(l) for l in lignes)
    lignes = [l + [""] * (n - len(l)) for l in lignes]
    return "\n".join([ligne_tableau(lignes[0]), ligne_tableau(["---"] * n), *map(ligne_tableau, lignes[1:])])


def nettoyer_markdown(texte):
    """Bruit courant : espaces multiples, gras parasite, cellules coupées, lignes vides en série."""
    sortie = []
    for ligne in texte.replace("\r\n", "\n").replace("\xa0", " ").split("\n"):
        brute = ligne.strip()
        if brute.startswith("|") and brute.endswith("|"):
            cellules = brute[1:-1].split("|")
            if all(re.fullmatch(r"\s*:?-{3,}:?\s*", c) for c in cellules):
                ligne = ligne_tableau(["---"] * len(cellules))
            else:
                ligne = ligne_tableau([nettoyer_cellule(c) for c in cellules])
        elif brute.startswith("#"):
            ligne = nettoyer_cellule(brute)
        else:
            ligne = re.sub(r"[ \t]{2,}", " ", ligne).rstrip()
        sortie.append(ligne)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(sortie)).strip() + "\n"


def cle_repetition(ligne):
    """« Réf. X - Page 2 / 3 » et « Réf. X - Page 3 / 3 » donnent la même clé."""
    return re.sub(r"\d+", "#", re.sub(r"\s+", " ", ligne.strip().lower()))


def retirer_lignes_repetees(pages):
    """Retire les en-têtes / pieds de page : lignes répétées au bord de nombreuses pages."""
    if len(pages) < 2:
        return pages, []
    bords = []
    for texte in pages:
        lignes = [l for l in texte.split("\n") if l.strip()]
        bords.append({cle_repetition(l) for l in lignes[:LIGNES_BORD] + lignes[-LIGNES_BORD:]})
    compte = Counter(c for b in bords for c in b)
    seuil = max(2, PART_REPETITION * len(pages))
    bruit = {c for c, n in compte.items() if n >= seuil and not c.startswith("|") and not c.startswith("#")}
    nettoyees = []
    for texte, bord in zip(pages, bords):
        nettoyees.append("\n".join(l for l in texte.split("\n")
                                   if not (l.strip() and cle_repetition(l) in bruit & bord)))
    return nettoyees, sorted(bruit)


# --------------------------------------------------------------------------- PDF
def pages_pdf(chemin):
    """[(numéro de page, markdown)] via pymupdf4llm, sinon PyMuPDF seul."""
    try:
        import pymupdf4llm
    except ImportError:
        return pages_pdf_pymupdf(chemin)
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):  # messages d'information du moteur de mise en page
        pages = pymupdf4llm.to_markdown(str(chemin), page_chunks=True, show_progress=False,
                                        use_ocr=False, header=False, footer=False)
    return [(p["metadata"].get("page_number") or i + 1, p["text"]) for i, p in enumerate(pages)]


def pages_pdf_pymupdf(chemin):
    """Repli : texte hors tableaux + tableaux détectés par find_tables, dans l'ordre vertical."""
    import pymupdf
    pages = []
    with pymupdf.open(chemin) as doc:
        for page in doc:
            tableaux = page.find_tables().tables
            zones = [pymupdf.Rect(t.bbox) for t in tableaux]
            blocs = [(b[1], b[4].strip()) for b in page.get_text("blocks")
                     if b[4].strip() and not any(pymupdf.Rect(b[:4]).intersects(z) for z in zones)]
            blocs += [(t.bbox[1], tableau_markdown(t.extract())) for t in tableaux]
            pages.append((page.number + 1, "\n\n".join(t for _, t in sorted(blocs))))
    return pages


def extraire_pdf(chemin):
    pages = pages_pdf(chemin)
    textes, bruit = retirer_lignes_repetees([t for _, t in pages])
    corps = "\n\n".join(f"[Page {n}]\n\n{nettoyer_markdown(t)}" for (n, _), t in zip(pages, textes))
    return DocumentExtrait(nettoyer_markdown(corps), "pdf", {"nb_pages": len(pages), "bruit_retire": len(bruit)})


# --------------------------------------------------------------------------- DOCX
def niveau_titre(paragraphe):
    """Niveau Markdown d'un paragraphe Word stylé en titre (anglais ou français), sinon 0."""
    nom = (paragraphe.style.name or "").lower() if paragraphe.style is not None else ""
    if nom in ("title", "titre"):
        return 1
    m = re.match(r"(heading|titre)\s*(\d)", nom)
    return min(int(m.group(2)) + 1, 6) if m else 0


def lignes_tableau_docx(tableau):
    """Cellules d'un tableau Word ; une cellule fusionnée, répétée par python-docx, n'est gardée qu'une fois."""
    lignes = []
    for rangee in tableau.rows:
        cellules, precedente = [], None
        for cellule in rangee.cells:
            cellules.append("" if cellule._tc is precedente else cellule.text)
            precedente = cellule._tc
        lignes.append(cellules)
    return lignes


def extraire_docx(chemin):
    from docx import Document
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    doc = Document(str(chemin))
    blocs, nb_sections = [], 0
    for element in doc.element.body.iterchildren():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "p":
            p = Paragraph(element, doc)
            texte = re.sub(r"\s+", " ", p.text).strip()
            if not texte:
                continue
            niveau = niveau_titre(p)
            style = (p.style.name or "").lower() if p.style is not None else ""
            if niveau:
                nb_sections += niveau == 2
                blocs.append(f"{'#' * niveau} {texte}")
            elif "list" in style or "liste" in style:
                blocs.append(f"- {texte}")
            else:
                blocs.append(texte)
        elif tag == "tbl":
            blocs.append(tableau_markdown(lignes_tableau_docx(Table(element, doc))))
    texte = "\n\n".join(b for b in blocs if b)
    texte = re.sub(r"(?m)^(- .+)\n\n(?=- )", r"\1\n", texte)  # puces consécutives : une seule liste
    return DocumentExtrait(nettoyer_markdown(texte), "docx", {"nb_sections": nb_sections})


# --------------------------------------------------------------------------- point d'entrée
def extraire(chemin):
    """Document (md, txt, pdf, docx) → DocumentExtrait (Markdown propre + métadonnées)."""
    chemin = Path(chemin)
    fmt = FORMATS.get(chemin.suffix.lower())
    if fmt == "pdf":
        doc = extraire_pdf(chemin)
    elif fmt == "docx":
        doc = extraire_docx(chemin)
    elif fmt in ("md", "txt"):
        doc = DocumentExtrait(chemin.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n"), fmt)
    else:
        raise ValueError(f"format non pris en charge : {chemin.suffix!r} (attendu : {', '.join(sorted(EXTENSIONS))})")
    doc.meta = {"source_fichier": chemin.name, "format": fmt, **doc.meta}
    return doc


def page_initiale(texte, page_courante=""):
    """(page où commence `texte`, dernière page atteinte) d'après les marqueurs « [Page X] »."""
    numeros = MARQUEUR_PAGE.findall(texte)
    if not numeros:
        return page_courante, page_courante
    debut = numeros[0] if texte.lstrip().startswith(f"[Page {numeros[0]}]") or not page_courante else page_courante
    return debut, numeros[-1]


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    for nom in sys.argv[1:]:
        d = extraire(nom)
        print(f"===== {nom}  {d.meta}\n{d.texte}")
