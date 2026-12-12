"""Étape 1 du RAG : indexer les documents (.md, .txt) dans une base ChromaDB locale.

Usage : python indexeur.py            (dossier par défaut : data_demo/)
        DATA_DIR=/chemin/docs python indexeur.py

Chunking : propriétés YAML retirées, découpe aux lignes vides, regroupement des
paragraphes trop courts (titres, listes brèves) jusqu'à TAILLE_MIN caractères.
Chaque morceau est préfixé par « [Dossier | Document] » : BM25 et les plongements
voient ainsi le titre du document, même dans un morceau qui ne le répète pas."""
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
EXTENSIONS = {".md", ".txt"}
DOSSIERS_IGNORES = {".git", ".venv", "node_modules", "chroma_db", "__pycache__"}
TAILLE_MIN = 200  # un morceau plus court est collé au paragraphe suivant


def lister_documents(dossier=DATA_DIR):
    """Tous les .md / .txt du dossier, sauf ceux rangés dans un dossier ignoré."""
    for chemin in sorted(dossier.rglob("*")):
        if chemin.suffix.lower() in EXTENSIONS and chemin.is_file():
            if not DOSSIERS_IGNORES.intersection(chemin.relative_to(dossier).parts[:-1]):
                yield chemin


def decouper(texte):
    """Retire les propriétés YAML, coupe aux lignes vides, regroupe les paragraphes courts."""
    texte = re.sub(r"\A---\n.*?\n---\n", "", texte, flags=re.DOTALL)
    paragraphes = [p.strip() for p in re.split(r"\n\s*\n", texte) if p.strip()]
    morceaux, en_cours = [], ""
    for p in paragraphes:
        en_cours = f"{en_cours}\n\n{p}" if en_cours else p
        if len(en_cours) >= TAILLE_MIN:
            morceaux.append(en_cours)
            en_cours = ""
    if en_cours:
        morceaux.append(en_cours)
    return morceaux


def main():
    t0 = time.perf_counter()
    client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
    if COLLECTION in [c.name for c in client.list_collections()]:
        client.delete_collection(COLLECTION)  # réindexation complète, idempotente
    collection = client.create_collection(COLLECTION, embedding_function=fonction_embedding(),
                                         metadata=espace_distance())

    nb_docs = nb_morceaux = 0
    for chemin in lister_documents():
        texte = chemin.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        morceaux = decouper(texte)
        if not morceaux:
            continue
        relatif = chemin.relative_to(DATA_DIR).as_posix()
        dossier = chemin.parent.name if chemin.parent != DATA_DIR else "racine"
        entete = f"[Dossier: {dossier} | Document: {chemin.stem}]\n"
        collection.add(
            ids=[f"{relatif}#{i}" for i in range(len(morceaux))],
            documents=[entete + m for m in morceaux],
            metadatas=[{"source": relatif, "morceau": i} for i in range(len(morceaux))],
        )
        nb_docs += 1
        nb_morceaux += len(morceaux)
        print(f"{len(morceaux):4d}  {relatif}")

    print(f"\n{nb_docs} documents, {nb_morceaux} morceaux indexés dans {BASE} "
          f"({time.perf_counter() - t0:.1f} s)")


if __name__ == "__main__":
    main()
