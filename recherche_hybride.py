"""Étape 2 du RAG : recherche hybride dans la base créée par indexeur.py.

Sémantique (plongements ChromaDB) + mots exacts (BM25), fusionnés par les rangs (RRF),
puis bonus de titre et dédoublonnage par document.

Usage : python recherche_hybride.py "votre question" [nombre] [hybride|semantique|mots]"""
import os
import re
import sys
import unicodedata
from pathlib import Path

import chromadb
from chromadb.config import Settings
from rank_bm25 import BM25Okapi

from embeddings import fonction_embedding

RACINE = Path(__file__).resolve().parent
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
COLLECTION = os.environ.get("COLLECTION", "documents")
POIDS_SEMANTIQUE = 0.50  # poids de chaque liste dans la fusion : les mots exacts pèsent autant que le sens
POIDS_MOTS = 0.50
K_RRF = 60               # constante classique de RRF (Cormack et al., 2009) : amortit l'écart entre rangs
BONUS_TITRE = 0.5        # bonus maximal quand un mot rare de la question figure dans le titre du document
MODES = ("hybride", "semantique", "mots")

MOTS_VIDES = set("""le la les un une des de du d l et ou a au aux en dans sur pour par avec sans
ce cet cette ces se sa son ses leur leurs il elle ils elles on nous vous je tu qui que quoi
est sont ete etre pas ne plus y mais donc car si quel quelle quels quelles combien comment
the of and to in is""".split())

_client = None   # connexion ouverte une seule fois
_embedding = None  # modèle d'embedding chargé une seule fois
_bm25 = None     # (clé de la collection, index BM25, morceaux), refait si la base change
_titres = None   # (clé, {source: mots du titre}, {mot: nb de titres qui le contiennent})


def ouvrir_collection():
    """Reprend la collection à chaque recherche : indexeur.py la recrée à chaque passage."""
    global _client, _embedding
    if _client is None:
        _client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
        _embedding = fonction_embedding()
    return _client.get_collection(COLLECTION, embedding_function=_embedding)


def mots(texte):
    """Mots minuscules sans accents ni mots vides : « télétravail » = « teletravail »."""
    texte = unicodedata.normalize("NFKD", texte.lower())
    texte = "".join(c for c in texte if not unicodedata.combining(c))
    return [m for m in re.findall(r"\w+", texte) if m not in MOTS_VIDES and len(m) > 1]


def index_bm25(collection):
    """Index BM25 de tous les morceaux, construit une fois puis gardé en mémoire."""
    global _bm25
    cle = (collection.id, collection.count())
    if _bm25 is None or _bm25[0] != cle:
        tout = collection.get(include=["documents", "metadatas"])
        morceaux = list(zip(tout["documents"], tout["metadatas"]))
        _bm25 = (cle, BM25Okapi([mots(t) for t, _ in morceaux]), morceaux)
    return _bm25[1], _bm25[2]


def chercher_semantique(collection, question, nombre):
    """Classement par le sens (distance entre plongements)."""
    r = collection.query(query_texts=[question], n_results=min(nombre, collection.count()))
    return [
        {"distance": round(d, 3), "source": m["source"], "morceau": m["morceau"], "extrait": t}
        for d, m, t in zip(r["distances"][0], r["metadatas"][0], r["documents"][0])
    ]


def chercher_mots(collection, question, nombre):
    """Classement par les mots exacts (BM25) : codes, références et noms rares pèsent lourd."""
    bm25, morceaux = index_bm25(collection)
    scores = bm25.get_scores(mots(question))
    ordre = sorted(range(len(morceaux)), key=lambda i: scores[i], reverse=True)
    return [
        {"bm25": round(float(scores[i]), 2), "source": morceaux[i][1]["source"],
         "morceau": morceaux[i][1]["morceau"], "extrait": morceaux[i][0]}
        for i in ordre[:nombre] if scores[i] > 0
    ]


def charger_titres(collection):
    """Mots des titres de tous les documents (+ dossier parent), refaits si la base change."""
    global _titres
    cle = (collection.id, collection.count())
    if _titres is None or _titres[0] != cle:
        sources = {m["source"] for m in collection.get(include=["metadatas"])["metadatas"]}
        mots_titre = {s: set(mots(Path(s).stem.replace("_", " ").replace("-", " ") + " " + Path(s).parent.name))
                      for s in sources}
        freq = {}
        for ms in mots_titre.values():
            for m in ms:
                freq[m] = freq.get(m, 0) + 1
        _titres = (cle, mots_titre, freq)
    return _titres[1], _titres[2]


def bonus_titre(mots_question, source, mots_titre, freq):
    """Multiplicateur de 1 à 1 + BONUS_TITRE : un mot de la question présent dans le titre
    pèse d'autant plus qu'il est rare parmi les titres (IDF simplifié)."""
    poids = sum(1 / freq[m] for m in mots_question & mots_titre.get(source, set()))
    return 1 + BONUS_TITRE * min(1.0, poids)


def un_par_document(resultats, nombre):
    """Garde le meilleur morceau de chaque document (l'ordre d'entrée est conservé)."""
    vus, sortie = set(), []
    for r in resultats:
        if r["source"] not in vus:
            vus.add(r["source"])
            sortie.append(r)
    return sortie[:nombre]


def chercher(question, nombre=5, mode="hybride", par_document=True):
    """Les `nombre` passages les plus pertinents, du meilleur au moins bon.
    mode : "hybride" (défaut), "semantique" ou "mots".
    par_document=True : au plus un passage par document (le meilleur)."""
    if mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    if par_document:
        # On demande plus de morceaux pour qu'il en reste assez après le dédoublonnage.
        return un_par_document(chercher(question, max(30, nombre * 6), mode, par_document=False), nombre)
    collection = ouvrir_collection()
    if mode == "semantique":
        return chercher_semantique(collection, question, nombre)
    if mode == "mots":
        return chercher_mots(collection, question, nombre)

    # Fusion RRF : chaque liste donne poids / (K + rang) à ses morceaux, on additionne.
    candidats = max(20, nombre * 4)
    fusion = {}
    for nom, poids, liste in (("rang_semantique", POIDS_SEMANTIQUE, chercher_semantique(collection, question, candidats)),
                              ("rang_mots_cles", POIDS_MOTS, chercher_mots(collection, question, candidats))):
        for rang, res in enumerate(liste, 1):
            cle = (res["source"], res["morceau"])
            entree = fusion.setdefault(cle, {"score_rrf": 0.0, "rang_semantique": None,
                                             "rang_mots_cles": None, **res})
            entree.update({k: v for k, v in res.items() if k in ("distance", "bm25")})
            entree[nom] = rang
            entree["score_rrf"] += poids / (K_RRF + rang)
    mots_titre, freq = charger_titres(collection)
    mots_question = set(mots(question))
    for e in fusion.values():
        e["score_rrf"] *= bonus_titre(mots_question, e["source"], mots_titre, freq)
    resultats = sorted(fusion.values(), key=lambda e: e["score_rrf"], reverse=True)[:nombre]
    for e in resultats:
        e["score_rrf"] = round(e["score_rrf"], 5)
    return resultats


def main():
    if len(sys.argv) < 2:
        sys.exit('Usage : recherche_hybride.py "votre question" [nombre] [hybride|semantique|mots]')
    question = sys.argv[1]
    nombre = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    mode = sys.argv[3] if len(sys.argv) > 3 else "hybride"
    for i, res in enumerate(chercher(question, nombre, mode), 1):
        extrait = res["extrait"].replace("\n", " ")
        extrait = extrait[:300] + "…" if len(extrait) > 300 else extrait
        if mode == "hybride":
            rs, rm = res["rang_semantique"] or "-", res["rang_mots_cles"] or "-"
            entete = f"[RRF {res['score_rrf']} | sens #{rs} | mots #{rm}]"
        else:
            entete = f"[distance {res['distance']}]" if mode == "semantique" else f"[BM25 {res['bm25']}]"
        print(f"{i}. {entete}  {res['source']}  (morceau {res['morceau']})")
        print(f"   {extrait}\n")


if __name__ == "__main__":
    main()
