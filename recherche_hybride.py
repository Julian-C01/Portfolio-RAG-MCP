"""Étape 2 du RAG : recherche en deux étages dans la base créée par indexeur.py.

Étage 1, rappel (rapide) : sémantique (plongements ChromaDB) + mots exacts (BM25), fusionnés
par les rangs (RRF), avec bonus de titre. Si la base est en chunking parent-enfant, les enfants
retrouvés sont remplacés par leur section parente, une seule fois par parent.
Étage 2, précision (optionnel, utiliser_reranker=True) : les CANDIDATS_RERANK meilleurs passages
de l'étage 1 sont reclassés par un Cross-Encoder ONNX (reranker.py).

Usage : python recherche_hybride.py "votre question" [nombre] [hybride|semantique|mots] [--sans-reranker]
        RERANKER=0 désactive le reranker par défaut (API, serveur MCP)."""
import argparse
import os
import re
import unicodedata
from pathlib import Path

import chromadb
from chromadb.config import Settings
from rank_bm25 import BM25Okapi

from embeddings import fonction_embedding

RACINE = Path(__file__).resolve().parent
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
COLLECTION = os.environ.get("COLLECTION", "documents")
RERANKER_PAR_DEFAUT = os.environ.get("RERANKER", "1").lower() not in ("0", "false", "non", "off")
POIDS_SEMANTIQUE = 0.50  # poids de chaque liste dans la fusion : les mots exacts pèsent autant que le sens
POIDS_MOTS = 0.50
K_RRF = 60               # constante classique de RRF (Cormack et al., 2009) : amortit l'écart entre rangs
BONUS_TITRE = 0.5        # bonus maximal quand un mot rare de la question figure dans le titre du document
CANDIDATS_RERANK = 15    # passages de l'étage 1 soumis au Cross-Encoder
MODES = ("hybride", "semantique", "mots")

MOTS_VIDES = set("""le la les un une des de du d l et ou a au aux en dans sur pour par avec sans
ce cet cette ces se sa son ses leur leurs il elle ils elles on nous vous je tu qui que quoi
est sont ete etre pas ne plus y mais donc car si quel quelle quels quelles combien comment
the of and to in is""".split())

_client = None     # connexion ouverte une seule fois
_embedding = None  # modèle d'embedding chargé une seule fois
_bm25 = {}         # {id de collection: (nb morceaux, index BM25, morceaux)}, refait si la base change
_titres = {}       # {id de collection: (nb morceaux, {source: mots du titre}, {mot: nb de titres})}


def ouvrir_collection(nom=None):
    """Reprend la collection à chaque recherche : indexeur.py la recrée à chaque passage."""
    global _client, _embedding
    if _client is None:
        _client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
        _embedding = fonction_embedding()
    return _client.get_collection(nom or COLLECTION, embedding_function=_embedding)


def est_parent_enfant(collection):
    return (collection.metadata or {}).get("chunking") == "parent_enfant"


def mots(texte):
    """Mots minuscules sans accents ni mots vides : « télétravail » = « teletravail »."""
    texte = unicodedata.normalize("NFKD", texte.lower())
    texte = "".join(c for c in texte if not unicodedata.combining(c))
    return [m for m in re.findall(r"\w+", texte) if m not in MOTS_VIDES and len(m) > 1]


def index_bm25(collection):
    """Index BM25 de tous les morceaux, construit une fois puis gardé en mémoire."""
    cache = _bm25.get(collection.id)
    if cache is None or cache[0] != collection.count():
        tout = collection.get(include=["documents", "metadatas"])
        morceaux = list(zip(tout["documents"], tout["metadatas"]))
        cache = _bm25[collection.id] = (collection.count(), BM25Okapi([mots(t) for t, _ in morceaux]), morceaux)
    return cache[1], cache[2]


def chercher_semantique(collection, question, nombre):
    """Classement par le sens (distance entre plongements)."""
    r = collection.query(query_texts=[question], n_results=min(nombre, collection.count()))
    return [{"distance": round(d, 3), **m, "extrait": t}
            for d, m, t in zip(r["distances"][0], r["metadatas"][0], r["documents"][0])]


def chercher_mots(collection, question, nombre):
    """Classement par les mots exacts (BM25) : codes, références et noms rares pèsent lourd."""
    bm25, morceaux = index_bm25(collection)
    scores = bm25.get_scores(mots(question))
    ordre = sorted(range(len(morceaux)), key=lambda i: scores[i], reverse=True)
    return [{"bm25": round(float(scores[i]), 2), **morceaux[i][1], "extrait": morceaux[i][0]}
            for i in ordre[:nombre] if scores[i] > 0]


def charger_titres(collection):
    """Mots des titres de tous les documents (+ dossier parent), refaits si la base change."""
    cache = _titres.get(collection.id)
    if cache is None or cache[0] != collection.count():
        sources = {m["source"] for m in collection.get(include=["metadatas"])["metadatas"]}
        mots_titre = {s: set(mots(Path(s).stem.replace("_", " ").replace("-", " ") + " " + Path(s).parent.name))
                      for s in sources}
        freq = {}
        for ms in mots_titre.values():
            for m in ms:
                freq[m] = freq.get(m, 0) + 1
        cache = _titres[collection.id] = (collection.count(), mots_titre, freq)
    return cache[1], cache[2]


def bonus_titre(mots_question, source, mots_titre, freq):
    """Multiplicateur de 1 à 1 + BONUS_TITRE : un mot de la question présent dans le titre
    pèse d'autant plus qu'il est rare parmi les titres (IDF simplifié)."""
    poids = sum(1 / freq[m] for m in mots_question & mots_titre.get(source, set()))
    return 1 + BONUS_TITRE * min(1.0, poids)


def fusion_rrf(collection, question, candidats):
    """Fusion RRF : chaque liste donne poids / (K + rang) à ses morceaux, on additionne."""
    fusion = {}
    for nom, poids, liste in (("rang_semantique", POIDS_SEMANTIQUE, chercher_semantique(collection, question, candidats)),
                              ("rang_mots_cles", POIDS_MOTS, chercher_mots(collection, question, candidats))):
        for rang, res in enumerate(liste, 1):
            entree = fusion.setdefault((res["source"], res["morceau"]),
                                       {"score_rrf": 0.0, "rang_semantique": None, "rang_mots_cles": None, **res})
            entree.update({k: v for k, v in res.items() if k in ("distance", "bm25")})
            entree[nom] = rang
            entree["score_rrf"] += poids / (K_RRF + rang)
    mots_titre, freq = charger_titres(collection)
    mots_question = set(mots(question))
    for e in fusion.values():
        e["score_rrf"] = round(e["score_rrf"] * bonus_titre(mots_question, e["source"], mots_titre, freq), 5)
    return sorted(fusion.values(), key=lambda e: e["score_rrf"], reverse=True)


def par_parent(resultats):
    """Remplace chaque enfant par sa section parente, une seule fois par parent (le meilleur
    enfant donne le rang ; son texte reste disponible dans `enfant`)."""
    vus, sortie = set(), []
    for r in resultats:
        cle = (r["source"], r["parent"])
        if cle not in vus:
            vus.add(cle)
            parent = r.pop("texte_parent")
            sortie.append({**r, "enfant": r["extrait"], "extrait": parent})
    return sortie


def un_par_document(resultats, nombre):
    """Garde le meilleur passage de chaque document (l'ordre d'entrée est conservé)."""
    vus, sortie = set(), []
    for r in resultats:
        if r["source"] not in vus:
            vus.add(r["source"])
            sortie.append(r)
    return sortie[:nombre]


def chercher(question, nombre=5, mode="hybride", par_document=True, utiliser_reranker=None, collection=None):
    """Les `nombre` passages les plus pertinents, du meilleur au moins bon.
    mode : étage 1, "hybride" (défaut), "semantique" ou "mots".
    utiliser_reranker : étage 2 Cross-Encoder sur les CANDIDATS_RERANK premiers passages
    (None = variable RERANKER, activé par défaut).
    par_document=True : au plus un passage par document (le meilleur).
    collection : nom de la collection ChromaDB (défaut : variable COLLECTION)."""
    if mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    if utiliser_reranker is None:
        utiliser_reranker = RERANKER_PAR_DEFAUT
    col = ouvrir_collection(collection)
    # Assez de morceaux pour qu'il en reste après les regroupements par parent et par document.
    profondeur = max(60, nombre * 12)
    if mode == "semantique":
        resultats = chercher_semantique(col, question, profondeur)
    elif mode == "mots":
        resultats = chercher_mots(col, question, profondeur)
    else:
        resultats = fusion_rrf(col, question, profondeur)
    if est_parent_enfant(col):
        resultats = par_parent(resultats)
    if utiliser_reranker:
        from reranker import reclasser
        resultats = resultats[:CANDIDATS_RERANK]
        for rang, r in enumerate(resultats, 1):
            r["rang_etage1"] = rang
        resultats = reclasser(question, resultats, nombre=len(resultats))
    return un_par_document(resultats, nombre) if par_document else resultats[:nombre]


def main():
    parser = argparse.ArgumentParser(description="Recherche dans la base ChromaDB.")
    parser.add_argument("question")
    parser.add_argument("nombre", nargs="?", type=int, default=5)
    parser.add_argument("mode", nargs="?", default="hybride", choices=MODES)
    parser.add_argument("--sans-reranker", action="store_true")
    args = parser.parse_args()
    for i, res in enumerate(chercher(args.question, args.nombre, args.mode,
                                     utiliser_reranker=not args.sans_reranker), 1):
        extrait = res["extrait"].replace("\n", " ")
        extrait = extrait[:300] + "…" if len(extrait) > 300 else extrait
        if args.mode == "hybride":
            rs, rm = res["rang_semantique"] or "-", res["rang_mots_cles"] or "-"
            entete = f"[RRF {res['score_rrf']} | sens #{rs} | mots #{rm}]"
        else:
            entete = f"[distance {res['distance']}]" if args.mode == "semantique" else f"[BM25 {res['bm25']}]"
        if "score_rerank" in res:
            entete = f"[rerank {res['score_rerank']} | étage 1 #{res['rang_etage1']}] {entete}"
        section = f"section {res['section']!r}" if res.get("section") else f"morceau {res['morceau']}"
        print(f"{i}. {entete}  {res['source']}  ({section})")
        print(f"   {extrait}\n")


if __name__ == "__main__":
    main()
