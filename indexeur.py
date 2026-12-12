"""Étape 1 du RAG : indexer les documents (.md, .txt) dans une base ChromaDB locale.

Usage : python indexeur.py                          (chunking parent-enfant, dossier data_demo/)
        python indexeur.py --chunking paragraphes   (ancien découpage, pour comparer)
        DATA_DIR=/chemin/docs python indexeur.py

Chunking parent-enfant (défaut) :
- Parents : les sections du document (titres « ## »), redécoupées en blocs de ~TAILLE_PARENT
  caractères si elles sont trop longues. C'est le contexte complet rendu au LLM.
- Enfants : fenêtres de ~TAILLE_ENFANT caractères, coupées entre deux mots, qui se chevauchent
  de CHEVAUCHEMENT caractères. Seuls les enfants sont indexés (plongements + BM25) : un petit
  morceau porte un seul fait, son vecteur et ses mots ne sont pas dilués par le reste de la section.
- Chaque enfant garde dans ses métadonnées le texte de son parent, que la recherche renvoie
  (une seule fois si plusieurs enfants du même parent sont retrouvés).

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

from embeddings import espace_distance, fonction_embedding

RACINE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", RACINE / "data_demo")).resolve()
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
COLLECTION = os.environ.get("COLLECTION", "documents")
CHUNKING = os.environ.get("CHUNKING", "parent_enfant")
STRATEGIES = ("parent_enfant", "paragraphes")
EXTENSIONS = {".md", ".txt"}
DOSSIERS_IGNORES = {".git", ".venv", "node_modules", "chroma_db", "__pycache__"}
TAILLE_MIN = 200        # paragraphes : un morceau plus court est collé au paragraphe suivant
TAILLE_PARENT = 1200    # parent-enfant : taille maximale d'une section parente
TAILLE_MIN_PARENT = 150  # une section plus courte (titre seul…) est fusionnée avec la suivante
TAILLE_ENFANT = 280     # taille visée d'un enfant
CHEVAUCHEMENT = 50      # caractères repris d'un enfant au suivant
RELIQUAT_MIN = 80       # une fin de section plus courte est rattachée à l'enfant précédent


def lister_documents(dossier=DATA_DIR):
    """Tous les .md / .txt du dossier, sauf ceux rangés dans un dossier ignoré."""
    for chemin in sorted(dossier.rglob("*")):
        if chemin.suffix.lower() in EXTENSIONS and chemin.is_file():
            if not DOSSIERS_IGNORES.intersection(chemin.relative_to(dossier).parts[:-1]):
                yield chemin


def sans_yaml(texte):
    return re.sub(r"\A---\n.*?\n---\n", "", texte, flags=re.DOTALL)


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
    premiere = bloc.lstrip().split("\n", 1)[0]
    return premiere.lstrip("#").strip() if premiere.startswith("#") else ""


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
        paragraphes = [p.strip() for p in re.split(r"\n\s*\n", s) if p.strip()]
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


def morceaux_document(texte, entete, strategie):
    """(documents à indexer, métadonnées sans la source) d'un document."""
    if strategie == "paragraphes":
        morceaux = decouper(texte)
        return [entete + "]\n" + m for m in morceaux], [{"morceau": i} for i in range(len(morceaux))]
    documents, metas = [], []
    for p, (titre, parent) in enumerate(decouper_parents(texte)):
        texte_parent = entete + "]\n" + parent
        prefixe = entete + (f" | Section: {titre}" if titre else "") + "]\n"
        for enfant in decouper_enfants(parent):
            metas.append({"morceau": len(documents), "parent": p, "section": titre, "texte_parent": texte_parent})
            documents.append(prefixe + enfant)
    return documents, metas


def indexer(strategie=CHUNKING, nom_collection=COLLECTION, verbeux=True):
    """Réindexation complète et idempotente de DATA_DIR dans la collection `nom_collection`."""
    if strategie not in STRATEGIES:
        raise ValueError(f"chunking inconnu : {strategie!r} (attendu : {', '.join(STRATEGIES)})")
    t0 = time.perf_counter()
    client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
    if nom_collection in [c.name for c in client.list_collections()]:
        client.delete_collection(nom_collection)
    collection = client.create_collection(nom_collection, embedding_function=fonction_embedding(),
                                         metadata={**espace_distance(), "chunking": strategie})
    nb_docs = nb_morceaux = 0
    for chemin in lister_documents():
        texte = chemin.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        relatif = chemin.relative_to(DATA_DIR).as_posix()
        dossier = chemin.parent.name if chemin.parent != DATA_DIR else "racine"
        documents, metas = morceaux_document(texte, f"[Dossier: {dossier} | Document: {chemin.stem}", strategie)
        if not documents:
            continue
        collection.add(ids=[f"{relatif}#{m['morceau']}" for m in metas], documents=documents,
                       metadatas=[{"source": relatif, **m} for m in metas])
        nb_docs += 1
        nb_morceaux += len(documents)
        if verbeux:
            parents = len({m.get("parent", m["morceau"]) for m in metas})
            print(f"{len(documents):4d} morceaux, {parents:3d} parents  {relatif}")
    if verbeux:
        print(f"\n{nb_docs} documents, {nb_morceaux} morceaux ({strategie}) indexés dans "
              f"{BASE} / {nom_collection} ({time.perf_counter() - t0:.1f} s)")
    return nb_docs, nb_morceaux


def main():
    parser = argparse.ArgumentParser(description="Indexe DATA_DIR dans ChromaDB.")
    parser.add_argument("--chunking", choices=STRATEGIES, default=CHUNKING)
    parser.add_argument("--collection", default=COLLECTION)
    args = parser.parse_args()
    indexer(args.chunking, args.collection)


if __name__ == "__main__":
    main()
