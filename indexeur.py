"""Étape 1 du RAG : indexer les documents (.md, .txt, .pdf, .docx) dans une base ChromaDB locale.

Usage : python indexeur.py                          (chunking parent-enfant, dossier data_demo/)
        python indexeur.py --chunking paragraphes   (ancien découpage, pour comparer)
        DATA_DIR=/chemin/docs python indexeur.py

Lecture : extracteur_documents.py convertit chaque format en Markdown propre (tableaux PDF et Word
en « | ... | », marqueurs « [Page X] » des PDF, en-têtes / pieds de page retirés).

Chunking parent-enfant (défaut) :
- Parents : les sections du document (titres « ## »), redécoupées en blocs de ~TAILLE_PARENT
  caractères si elles sont trop longues. C'est le contexte complet rendu au LLM.
- Enfants : fenêtres de ~TAILLE_ENFANT caractères, coupées entre deux mots, qui se chevauchent
  de CHEVAUCHEMENT caractères. Seuls les enfants sont indexés (plongements + BM25) : un petit
  morceau porte un seul fait, son vecteur et ses mots ne sont pas dilués par le reste de la section.
- Chaque enfant garde dans ses métadonnées le texte de son parent, que la recherche renvoie
  (une seule fois si plusieurs enfants du même parent sont retrouvés).
- Tableaux : un enfant = la ligne d'en-tête + quelques lignes du tableau (≤ TAILLE_ENFANT_TABLEAU). Une cellule
  n'est jamais séparée du nom de sa colonne (« Argent : rétablissement | 8 h »). Un tableau plus
  long que TAILLE_PARENT est réparti sur plusieurs parents, l'en-tête répété dans chacun.
- Métadonnées de chaque morceau : source, format, section, page (PDF : « 2 » ou « 2-3 »).
- Anti-injection (securite.py) : chaque morceau et sa section parente sont analysés avant indexation ;
  un morceau suspect porte alerte_injection=True, motifs_injection, niveau_injection, ou n'est pas
  indexé si INJECTION_INDEXATION=exclure.

Chunking « paragraphes » (version précédente) : découpe aux lignes vides, regroupement des
paragraphes courts jusqu'à TAILLE_MIN caractères.

Dans les deux cas, chaque morceau indexé est préfixé par « [Dossier | Document (| Section)] » :
BM25 et les plongements voient ainsi le titre, même dans un morceau qui ne le répète pas."""
import argparse
import os
import re
import time
from pathlib import Path

import chromadb
from chromadb.config import Settings

import cache_semantique
import graphe_connaissances
import securite
from embeddings import espace_distance, fonction_embedding
from extracteur_documents import EXTENSIONS, extraire, page_initiale

RACINE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", RACINE / "data_demo")).resolve()
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
COLLECTION = os.environ.get("COLLECTION", "documents")
CHUNKING = os.environ.get("CHUNKING", "parent_enfant")
STRATEGIES = ("parent_enfant", "paragraphes")
DOSSIERS_IGNORES = {".git", ".venv", "node_modules", "chroma_db", "__pycache__"}
TAILLE_MIN = 200        # paragraphes : un morceau plus court est collé au paragraphe suivant
TAILLE_PARENT = 1200    # parent-enfant : taille maximale d'une section parente
TAILLE_MIN_PARENT = 150  # une section plus courte (titre seul…) est fusionnée avec la suivante
TAILLE_ENFANT = 280     # taille visée d'un enfant
TAILLE_ENFANT_TABLEAU = 450  # enfant tableau : en-tête + 2 à 3 lignes (une ligne par enfant inonde les candidats)
CHEVAUCHEMENT = 50      # caractères repris d'un enfant au suivant
RELIQUAT_MIN = 80       # une fin de section plus courte est rattachée à l'enfant précédent


def lister_documents(dossier=DATA_DIR):
    """Tous les .md / .txt / .pdf / .docx du dossier, sauf ceux rangés dans un dossier ignoré."""
    for chemin in sorted(dossier.rglob("*")):
        if chemin.suffix.lower() in EXTENSIONS and chemin.is_file():
            if not DOSSIERS_IGNORES.intersection(chemin.relative_to(dossier).parts[:-1]):
                yield chemin


def sans_yaml(texte):
    return re.sub(r"\A---\n.*?\n---\n", "", texte, flags=re.DOTALL)


def lire_date_document(texte):
    """date_document (AAAA-MM-JJ) de l'en-tête YAML, None sinon."""
    entete = re.match(r"---\r?\n(.*?)\r?\n---\r?\n", texte, flags=re.DOTALL)
    trouve = entete and re.search(r"""(?m)^date_document: *["']?(\d{4}-\d{2}-\d{2})""", entete.group(1))
    return trouve.group(1) if trouve else None


def regrouper(paragraphes, taille, minimum=True):
    """Accole des paragraphes. minimum=True : jusqu'à dépasser `taille` ; sinon sans jamais la dépasser."""
    blocs, en_cours = [], ""
    for p in paragraphes:
        if not minimum and en_cours and len(en_cours) + 2 + len(p) > taille:
            blocs.append(en_cours)
            en_cours = ""
        en_cours = f"{en_cours}\n\n{p}" if en_cours else p
        if minimum and len(en_cours) >= taille:
            blocs.append(en_cours)
            en_cours = ""
    if en_cours:
        blocs.append(en_cours)
    return blocs


def decouper(texte):
    """Chunking « paragraphes » : coupe aux lignes vides, regroupe les paragraphes courts."""
    return regrouper([p.strip() for p in re.split(r"\n\s*\n", sans_yaml(texte)) if p.strip()], TAILLE_MIN)


def titre_section(bloc):
    premiere = re.sub(r"\A(\[Page \d+\]\s*)+", "", bloc.lstrip()).split("\n", 1)[0]  # marqueur de page PDF ignoré
    return premiere.lstrip("#").strip() if premiere.startswith("#") else ""


def est_tableau(bloc):
    lignes = bloc.strip().split("\n")
    return len(lignes) >= 3 and all(l.lstrip().startswith("|") for l in lignes)


def decouper_tableau(tableau, taille):
    """Groupes de lignes d'un tableau Markdown, chacun précédé de l'en-tête (au moins une ligne par groupe)."""
    lignes = tableau.strip().split("\n")
    entete, lignes = lignes[:2], lignes[2:]
    groupes, en_cours = [], []
    for ligne in lignes:
        if en_cours and len("\n".join(entete + en_cours + [ligne])) > taille:
            groupes.append(en_cours)
            en_cours = []
        en_cours.append(ligne)
    if en_cours:
        groupes.append(en_cours)
    return ["\n".join(entete + g) for g in groupes]


def segments(texte):
    """Découpe un texte en blocs (texte courant, tableau) : [(est_tableau, bloc)]."""
    blocs, en_cours, mode = [], [], None
    for ligne in texte.split("\n"):
        tableau = ligne.lstrip().startswith("|")
        if mode is not None and tableau != mode and "".join(en_cours).strip():
            blocs.append((mode, "\n".join(en_cours).strip()))
            en_cours = []
        mode = tableau
        en_cours.append(ligne)
    if "".join(en_cours).strip():
        blocs.append((mode, "\n".join(en_cours).strip()))
    return blocs


def decouper_parents(texte):
    """Sections « ## » (le préambule avant le premier « ## » compte comme une section).
    Renvoie [(titre, texte)] ; les sections trop longues sont redécoupées par paragraphes."""
    sections = [s.strip() for s in re.split(r"(?m)^(?=## )", sans_yaml(texte)) if s.strip()]
    fusionnees = []
    for s in sections:
        if fusionnees and len(fusionnees[-1]) < TAILLE_MIN_PARENT:
            fusionnees[-1] = f"{fusionnees[-1]}\n\n{s}"
        else:
            fusionnees.append(s)
    parents = []
    for s in fusionnees:
        sous_titres = re.findall(r"(?m)^## +(.+)$", s)  # préambule fusionné : on garde le titre « ## »
        titre = sous_titres[0].strip() if sous_titres else titre_section(s)
        if len(s) <= TAILLE_PARENT:
            parents.append((titre, s))
            continue
        paragraphes = []
        for p in (p.strip() for p in re.split(r"\n\s*\n", s) if p.strip()):
            longs = est_tableau(p) and len(p) > TAILLE_PARENT
            paragraphes += decouper_tableau(p, TAILLE_PARENT) if longs else [p]
        for bloc in regrouper(paragraphes, TAILLE_PARENT, minimum=False):
            parents.append((titre, bloc))  # un paragraphe seul plus long que TAILLE_PARENT reste entier
    return parents


def decouper_enfants(texte):
    """Fenêtres de ~TAILLE_ENFANT caractères coupées entre deux mots, chevauchement CHEVAUCHEMENT."""
    jetons = [(m.start(), m.end()) for m in re.finditer(r"\S+", texte)]
    enfants, i = [], 0
    while i < len(jetons):
        debut, j = jetons[i][0], i
        while j + 1 < len(jetons) and jetons[j + 1][1] - debut <= TAILLE_ENFANT:
            j += 1
        if j + 1 < len(jetons) and len(texte) - jetons[j + 1][0] < RELIQUAT_MIN:
            j = len(jetons) - 1  # reliquat trop court : on l'absorbe
        fin = jetons[j][1]
        enfants.append(texte[debut:fin])
        if j + 1 >= len(jetons):
            break
        k = j + 1  # recule jusqu'au premier mot situé dans les CHEVAUCHEMENT derniers caractères
        while k - 1 > i and jetons[k - 1][0] >= fin - CHEVAUCHEMENT:
            k -= 1
        i = k
    return enfants


def decouper_enfants_mixtes(texte):
    """Enfants d'un parent : fenêtres glissantes sur le texte courant, ligne(s) + en-tête sur les tableaux."""
    enfants = []
    for tableau, bloc in segments(texte):
        if tableau and est_tableau(bloc):
            enfants += decouper_tableau(bloc, TAILLE_ENFANT_TABLEAU)
        else:
            enfants += decouper_enfants(bloc)
    return enfants


def morceaux_document(texte, entete, strategie):
    """(documents à indexer, métadonnées sans la source) d'un document."""
    if strategie == "paragraphes":
        morceaux = decouper(texte)
        return [entete + "]\n" + m for m in morceaux], [{"morceau": i} for i in range(len(morceaux))]
    documents, metas, page_courante = [], [], ""
    for p, (titre, parent) in enumerate(decouper_parents(texte)):
        suivante = re.search(r"\n*\[Page (\d+)\]\s*\Z", parent)  # marqueur de la page suivante, en fin de section
        if suivante:
            parent = parent[:suivante.start()].strip()
        debut, fin = page_initiale(parent, page_courante)
        page_courante = suivante.group(1) if suivante else fin
        page = debut if debut == fin else f"{debut}-{fin}"
        if not parent:
            continue
        texte_parent = entete + (f" | Page {page}" if page else "") + "]\n" + parent
        prefixe = entete + (f" | Section: {titre}" if titre else "") + (f" | Page {page}" if page else "") + "]\n"
        for enfant in decouper_enfants_mixtes(re.sub(r"(?m)^\[Page \d+\]\n*", "", parent)):  # page déjà dans le préfixe
            metas.append({"morceau": len(documents), "parent": p, "section": titre, "page": page,
                          "texte_parent": texte_parent})
            documents.append(prefixe + enfant)
    return documents, metas


def indexer(strategie=CHUNKING, nom_collection=COLLECTION, verbeux=True, dossier_donnees=None):
    """Réindexation complète et idempotente de DATA_DIR (ou dossier_donnees) dans la collection
    `nom_collection`, puis reconstruction de son graphe de connaissances (étape 17)."""
    racine_donnees = Path(dossier_donnees).resolve() if dossier_donnees else DATA_DIR
    if strategie not in STRATEGIES:
        raise ValueError(f"chunking inconnu : {strategie!r} (attendu : {', '.join(STRATEGIES)})")
    t0 = time.perf_counter()
    client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
    if nom_collection in [c.name for c in client.list_collections()]:
        client.delete_collection(nom_collection)
    collection = client.create_collection(nom_collection, embedding_function=fonction_embedding(),
                                         metadata={**espace_distance(), "chunking": strategie})
    nb_docs = nb_morceaux = nb_suspects = 0
    sections = {}  # (source, section) -> (texte, suspecte) : matière du graphe de connaissances
    dates = {}     # source -> date_document de l'en-tête (date d'effet par défaut, jamais le mtime)
    for chemin in lister_documents(racine_donnees):
        extrait = extraire(chemin)
        texte = extrait.texte
        relatif = chemin.relative_to(racine_donnees).as_posix()
        if date_document := lire_date_document(texte):
            dates[relatif] = date_document
        dossier = chemin.parent.name if chemin.parent != racine_donnees else "racine"
        documents, metas = morceaux_document(texte, f"[Dossier: {dossier} | Document: {chemin.stem}", strategie)
        documents, metas, suspects = securite.marquer_morceaux(documents, metas)
        nb_suspects += suspects
        if suspects and verbeux:
            print(f"     ATTENTION : {suspects} morceau(x) suspect(s) d'injection de prompt "
                  f"({securite.POLITIQUE_INDEXATION}) dans {relatif}")
        if not documents:
            continue
        collection.add(ids=[f"{relatif}#{m['morceau']}" for m in metas], documents=documents,
                       metadatas=[{"source": relatif, "source_fichier": extrait.meta["source_fichier"],
                                   "format": extrait.format, **m} for m in metas])
        for document, m in zip(documents, metas):
            cle = (relatif, m.get("parent", m["morceau"]))
            texte_section, suspecte = sections.get(cle, (m.get("texte_parent", document), False))
            sections[cle] = (texte_section, suspecte or bool(m.get("alerte_injection")))
        nb_docs += 1
        nb_morceaux += len(documents)
        if verbeux:
            parents = len({m.get("parent", m["morceau"]) for m in metas})
            print(f"{len(documents):4d} morceaux, {parents:3d} parents  [{extrait.format:>4}] {relatif}")
    try:
        graphe = graphe_connaissances.construire(((s, n, t, x) for (s, n), (t, x) in sections.items()),
                                                 dates=dates)
        graphe_connaissances.enregistrer(graphe, nom_collection)
        resume_graphe = f"{graphe.number_of_nodes()} nœuds, {graphe.number_of_edges()} arêtes"
    except Exception as erreur:  # le graphe est optionnel : pas de graphe périmé, pas d'indexation en échec
        graphe_connaissances.supprimer(nom_collection)
        resume_graphe = f"non construit ({erreur})"
    # Les réponses en cache ont été calculées sur l'ancien index : on les supprime (tous processus).
    try:
        invalidees = cache_semantique.invalider(nom_collection)
    except Exception as erreur:  # le cache ne doit pas faire échouer l'indexation
        invalidees = f"non invalidé ({erreur})"
    if verbeux:
        print(f"\n{nb_docs} documents, {nb_morceaux} morceaux ({strategie}) indexés dans "
              f"{BASE} / {nom_collection} ({time.perf_counter() - t0:.1f} s) ; cache sémantique : "
              f"{invalidees} entrée(s) invalidée(s) ; anti-injection : {nb_suspects} morceau(x) suspect(s) "
              f"({securite.POLITIQUE_INDEXATION}) ; graphe : {resume_graphe}")
    return nb_docs, nb_morceaux


def main():
    parser = argparse.ArgumentParser(description="Indexe DATA_DIR dans ChromaDB.")
    parser.add_argument("--chunking", choices=STRATEGIES, default=CHUNKING)
    parser.add_argument("--collection", default=COLLECTION)
    args = parser.parse_args()
    indexer(args.chunking, args.collection)


if __name__ == "__main__":
    main()
