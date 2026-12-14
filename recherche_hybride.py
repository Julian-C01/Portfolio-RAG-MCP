"""Étape 2 du RAG : recherche en deux étages dans la base créée par indexeur.py.

Étage 1, rappel (rapide) : sémantique (plongements ChromaDB) + mots exacts (BM25), fusionnés
par les rangs (RRF), avec bonus de titre. Si la base est en chunking parent-enfant, les enfants
retrouvés sont remplacés par leur section parente, une seule fois par parent.
Étage 2, précision (optionnel, utiliser_reranker=True) : les CANDIDATS_RERANK meilleurs passages
de l'étage 1 sont reclassés par un Cross-Encoder ONNX (reranker.py).

Production (API, serveur MCP) : chercher_avec_garde_fous() entoure chercher() du cache sémantique
(cache_semantique.py), de l'abstention contrôlée et d'une trace par requête (observabilite.py).

Usage : python recherche_hybride.py "votre question" [nombre] [hybride|semantique|mots] [--sans-reranker]
        RERANKER=0 désactive le reranker par défaut (API, serveur MCP)."""
import argparse
import math
import os
import re
import time
import unicodedata
from pathlib import Path

import chromadb
import numpy as np
from chromadb.config import Settings
from rank_bm25 import BM25Okapi

import cache_semantique
import controle_acces
import graphe_connaissances
import observabilite
import parametres_rag
from embeddings import fonction_embedding

RACINE = Path(__file__).resolve().parent
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
COLLECTION = os.environ.get("COLLECTION", "documents")
RERANKER_PAR_DEFAUT = os.environ.get("RERANKER", "1").lower() not in ("0", "false", "non", "off")
# Hyperparamètres (v1.11) : parametres_rag.json, voir parametres_rag.py pour les défauts et la validation.
_PARAMETRES = parametres_rag.charger()
POIDS_SEMANTIQUE = _PARAMETRES["poids_semantique"]  # poids de chaque liste dans la fusion (0,5 : à égalité)
POIDS_MOTS = 1 - POIDS_SEMANTIQUE
K_RRF = _PARAMETRES["k_rrf"]  # 60 = constante classique de RRF (Cormack et al., 2009) : amortit l'écart entre rangs
BONUS_TITRE = _PARAMETRES["bonus_titre"]  # bonus maximal quand un mot rare de la question figure dans le titre
CANDIDATS_RERANK = _PARAMETRES["candidats_rerank"]  # passages de l'étage 1 soumis au Cross-Encoder
MODES = ("hybride", "semantique", "mots")
# Abstention contrôlée : refus si AUCUN passage n'est proche de la question (similarité cosinus de
# l'enfant le plus proche) ET si le Cross-Encoder ne juge pas le Top 1 pertinent (sigmoïde de son logit).
# Calibrés sur le jeu de démonstration : 0 refus sur les 22 questions d'évaluation (voir README).
# La variable d'environnement l'emporte sur le fichier de paramètres.
SEUIL_ABSTENTION_SIMILARITE = float(os.environ.get("SEUIL_ABSTENTION_SIMILARITE")
                                   or _PARAMETRES["seuil_abstention_similarite"])
SEUIL_ABSTENTION_CONFIANCE = float(os.environ.get("SEUIL_ABSTENTION_CONFIANCE")
                                   or _PARAMETRES["seuil_abstention_confiance"])
MESSAGE_ABSTENTION = "Aucune source fiable trouvée dans la base documentaire"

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
    global _client
    if _client is None:
        _client = chromadb.PersistentClient(path=str(BASE), settings=Settings(anonymized_telemetry=False))
    return _client.get_collection(nom or COLLECTION, embedding_function=modele_embedding())


def modele_embedding():
    global _embedding
    if _embedding is None:
        _embedding = fonction_embedding()
    return _embedding


def plongement(question):
    """Vecteur normalisé de la question, calculé une fois et partagé par le cache et l'étage 1."""
    v = np.asarray(modele_embedding()([question])[0], dtype=np.float32)
    return v / np.linalg.norm(v)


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


def chercher_semantique(collection, question, nombre, vecteur=None):
    """Classement par le sens (distance entre plongements). vecteur : plongement déjà calculé."""
    requete = {"query_texts": [question]} if vecteur is None else {"query_embeddings": [vecteur.tolist()]}
    r = collection.query(**requete, n_results=min(nombre, collection.count()))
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


def fusion_rrf(collection, question, candidats, vecteur=None):
    """Fusion RRF : chaque liste donne poids / (K + rang) à ses morceaux, on additionne."""
    fusion = {}
    for nom, poids, liste in (("rang_semantique", POIDS_SEMANTIQUE, chercher_semantique(collection, question, candidats, vecteur)),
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


def chercher(question, nombre=5, mode="hybride", par_document=True, utiliser_reranker=None, collection=None,
             vecteur=None, mesures=None, question_reranker=None, identite=None):
    """Les `nombre` passages les plus pertinents, du meilleur au moins bon.
    mode : étage 1, "hybride" (défaut), "semantique" ou "mots".
    utiliser_reranker : étage 2 Cross-Encoder sur les CANDIDATS_RERANK premiers passages
    (None = variable RERANKER, activé par défaut).
    par_document=True : au plus un passage par document (le meilleur).
    collection : nom de la collection ChromaDB (défaut : variable COLLECTION).
    vecteur : plongement de la question déjà calculé (sinon ChromaDB le calcule).
    mesures : dict facultatif, rempli avec latence_etage1_ms, latence_reranker_ms et similarite_max
    (similarité cosinus entre la question et l'enfant le plus proche).
    question_reranker : question jugée par le Cross-Encoder si elle diffère de la requête de l'étage 1
    (agent, étape 16 : une requête reformulée sert à trouver des candidats, le jugement reste porté sur
    la question d'origine, ce qui garde les scores comparables d'une tentative à l'autre).
    identite (v1.21) : passages non autorisés retirés dès l'étage 1, avant le reranking et la similarité
    (None = pas de contrôle d'accès)."""
    if mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    if utiliser_reranker is None:
        utiliser_reranker = RERANKER_PAR_DEFAUT

    def autorises(passages):
        return passages if identite is None else controle_acces.GARDIEN.filtrer_passages(identite, passages)

    t0 = time.perf_counter()
    col = ouvrir_collection(collection)
    # Assez de morceaux pour qu'il en reste après les regroupements par parent et par document.
    profondeur = max(60, nombre * 12)
    if mode == "semantique":
        resultats = chercher_semantique(col, question, profondeur, vecteur)
    elif mode == "mots":
        resultats = chercher_mots(col, question, profondeur)
    else:
        resultats = fusion_rrf(col, question, profondeur, vecteur)
    resultats = autorises(resultats)
    reranker = None
    if utiliser_reranker:
        import reranker
    similarite = None
    if mesures is not None or (reranker and reranker.CASCADE):
        distances = [r["distance"] for r in resultats if r.get("distance") is not None]
        if not distances and col.count():  # mode « mots » : un seul enfant demandé à la recherche sémantique
            distances = [r["distance"] for r in autorises(chercher_semantique(col, question, 1, vecteur))]
        similarite = round(1 - min(distances), 3) if distances else None
        if mesures is not None:
            mesures["similarite_max"] = similarite
    if est_parent_enfant(col):
        resultats = par_parent(resultats)
    t1 = time.perf_counter()
    mode_reranking = None
    if reranker:
        resultats = resultats[:CANDIDATS_RERANK]
        for rang, r in enumerate(resultats, 1):
            r["rang_etage1"] = rang
        # La marge RRF n'a de sens qu'en mode hybride, et pour la question réellement jugée.
        if (reranker.CASCADE and mode == "hybride" and not question_reranker
                and reranker.sortie_anticipee(resultats, similarite, SEUIL_ABSTENTION_SIMILARITE)):
            mode_reranking = "sortie_anticipee"
        else:
            n = reranker.CANDIDATS_CASCADE if reranker.CASCADE else CANDIDATS_RERANK
            # Au-delà de n, les candidats restent à la suite, sans score : le Top demandé garde sa taille.
            resultats = reranker.reclasser(question_reranker or question, resultats[:n], nombre=n) + resultats[n:]
            mode_reranking = reranker.mode_modele()
    if mesures is not None:
        mesures["latence_etage1_ms"] = round((t1 - t0) * 1000, 1)
        mesures["latence_reranker_ms"] = round((time.perf_counter() - t1) * 1000, 1) if utiliser_reranker else None
        mesures["mode_reranking"] = mode_reranking
    return un_par_document(resultats, nombre) if par_document else resultats[:nombre]


def score_confiance(resultats):
    """Confiance du Top 1, de 0 à 1 : sigmoïde du logit du Cross-Encoder (None sans reranker)."""
    if resultats and "score_rerank" in resultats[0]:
        return round(1 / (1 + math.exp(-resultats[0]["score_rerank"])), 4)
    return None


def doit_s_abstenir(resultats, confiance, similarite):
    """Refus si rien n'est trouvé, ou si aucun passage n'est proche de la question ET que le
    Cross-Encoder ne juge pas le Top 1 pertinent. Un seul signal ne suffit pas : les logits du
    Cross-Encoder des questions légitimes descendent jusqu'à -6,4 (reformulations lointaines),
    sous ceux de questions hors sujet ; une question à code (« PRO-27 ») a une similarité faible
    mais un logit élevé. Sans reranker, la similarité décide seule."""
    if not resultats:
        return True
    if similarite is None or similarite >= SEUIL_ABSTENTION_SIMILARITE:
        return False
    return confiance is None or confiance < SEUIL_ABSTENTION_CONFIANCE


def _cache(action, *args):
    """Le cache ne doit jamais faire échouer une recherche (disque en lecture seule, base corrompue)."""
    try:
        return getattr(cache_semantique, action)(*args)
    except Exception as erreur:
        print(f"Cache sémantique ignoré ({action} : {erreur})", flush=True)
        return None


def enrichir_par_graphe(question, resultats, nombre, collection=None, date_reference=None):
    """(résultats, bloc graphe). Le graphe ne doit jamais faire échouer une recherche."""
    try:
        col = ouvrir_collection(collection)
        _, morceaux = index_bm25(col)
        return graphe_connaissances.enrichir(question, resultats, nombre, morceaux, col.name,
                                             date_reference=date_reference)
    except Exception as erreur:
        print(f"Graphe ignoré ({type(erreur).__name__} : {erreur})", flush=True)
        return resultats, {"entites_question": [], "ponts": [], "latence_ms": 0.0}


def etat_temporel(question, collection=None, date_reference=None):
    """(historique, alertes) du graphe de la collection. Comme le graphe, ne fait jamais échouer la recherche."""
    try:
        graphe = graphe_connaissances.charger(ouvrir_collection(collection).name)
        if graphe is None:
            return [], []
        return graphe_connaissances.etat_temporel(graphe, question, date_reference)
    except Exception as erreur:
        print(f"Mémoire temporelle ignorée ({type(erreur).__name__} : {erreur})", flush=True)
        return [], []


def _signature_reranking():
    import reranker
    return reranker.signature()


def _parametres_modifies(avec_reranker):
    """Hyperparamètres effectifs qui changent les résultats mis en cache et diffèrent des défauts.
    Vide aux défauts : la clé du cache reste alors celle d'avant. La marge et le nombre de candidats de
    la cascade sont déjà dans reranker.signature()."""
    d = parametres_rag.DEFAUTS
    valeurs = [("poids_semantique", POIDS_SEMANTIQUE, d["poids_semantique"]),
               ("poids_mots", POIDS_MOTS, 1 - d["poids_semantique"]),
               ("k_rrf", K_RRF, d["k_rrf"]),
               ("bonus_titre", BONUS_TITRE, d["bonus_titre"])]
    if avec_reranker:
        import reranker
        valeurs.append(("candidats_rerank", CANDIDATS_RERANK, d["candidats_rerank"]))
        if reranker.CASCADE:  # le seuil de similarité conditionne la sortie anticipée
            valeurs.append(("seuil_abstention_similarite", SEUIL_ABSTENTION_SIMILARITE,
                            d["seuil_abstention_similarite"]))
    return {nom: valeur for nom, valeur, defaut in valeurs if valeur != defaut}


def chercher_avec_garde_fous(question, nombre=5, mode="hybride", par_document=True, utiliser_reranker=None,
                             collection=None, utiliser_cache=None, origine="python", question_reranker=None,
                             trace_parent=None, graphe=False, date_reference=None, identite=None):
    """Recherche de production : chercher() + cache sémantique + abstention contrôlée + trace.
    Renvoie un dict : trace_id, cache_hit, abstention, message, score_confiance, similarite_max,
    latence_etage1_ms, latence_reranker_ms, latence_totale_ms, resultats (vide si abstention).
    Sur un cache hit, les latences des étages valent None : rien n'a été recalculé.
    utiliser_cache : None = variable CACHE_SEMANTIQUE (activé par défaut).
    question_reranker : voir chercher() ; quand elle diffère de la question, le cache n'est ni lu ni
    écrit (sa clé ne la contient pas). graphe=True (étape 17) : documents ponts du graphe de
    connaissances ajoutés après le cache et après la décision d'abstention, qu'ils ne changent pas
    (clé « graphe » du dict renvoyé). trace_parent : trace de l'agent qui a lancé cette sous-recherche
    (observabilite la compte alors à part, sans double comptage des requêtes).
    identite (v1.21) : None = identité courante (contexte, voir controle_acces) ; sans identité, rien n'est
    filtré. Avec identité, le cache est cloisonné par partition (rôles, locataire, habilitation)."""
    if mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    if question_reranker == question:
        question_reranker = None
    if identite is None:
        identite = controle_acces.identite_courante()
    reranker = RERANKER_PAR_DEFAUT if utiliser_reranker is None else bool(utiliser_reranker)
    avec_cache = (cache_semantique.ACTIF if utiliser_cache is None else bool(utiliser_cache)) and not question_reranker
    filtres = {"collection": collection or COLLECTION, "mode": mode, "nombre": nombre, "reranker": reranker,
               "par_document": par_document, "embedding": os.environ.get("EMBEDDING_MODEL", "multilingue"),
               "reranking": _signature_reranking() if reranker else None}
    modifies = _parametres_modifies(reranker)
    if modifies:
        filtres["parametres"] = modifies
    if identite is not None:
        filtres["partition"] = controle_acces.cle_partition_cache(identite)
    trace = {"trace_id": observabilite.nouveau_trace_id(), "origine": origine, "mode": mode, "nombre": nombre,
             "reranker": reranker, "cache_hit": False, "similarite_cache": None,
             "latence_etage1_ms": None, "latence_reranker_ms": None}
    if trace_parent:
        trace["trace_parent"] = trace_parent
    t0 = time.perf_counter()
    try:
        vecteur = plongement(question)
        trouve = _cache("trouver", vecteur, question, filtres) if avec_cache else None
        if trouve:
            donnees, similarite = trouve
            trace.update(cache_hit=True, similarite_cache=round(similarite, 4))
        else:
            mesures = {}
            resultats = chercher(question, nombre, mode, par_document, reranker, collection, vecteur, mesures,
                                 question_reranker=question_reranker, identite=identite)
            donnees = {"resultats": resultats, "similarite_max": mesures["similarite_max"]}
            trace.update(latence_etage1_ms=mesures["latence_etage1_ms"],
                         latence_reranker_ms=mesures["latence_reranker_ms"],
                         mode_reranking=mesures["mode_reranking"])
            if avec_cache:
                _cache("ajouter", vecteur, question, filtres, donnees)
    except Exception as erreur:
        trace.update(erreur=f"{type(erreur).__name__}: {erreur}",
                     latence_totale_ms=round((time.perf_counter() - t0) * 1000, 2))
        observabilite.enregistrer(trace, question)
        raise
    resultats = donnees["resultats"]
    confiance = score_confiance(resultats)
    abstention = doit_s_abstenir(resultats, confiance, donnees["similarite_max"])
    bloc_graphe = None
    if graphe and not abstention and par_document:
        resultats, bloc_graphe = enrichir_par_graphe(question, resultats, nombre, collection, date_reference)
        trace.update(graphe_ms=bloc_graphe["latence_ms"], graphe_ponts=len(bloc_graphe["ponts"]))
    trace.update(latence_totale_ms=round((time.perf_counter() - t0) * 1000, 2), abstention=abstention,
                 score_confiance=confiance, similarite_max=donnees["similarite_max"],
                 score_rerank_top1=resultats[0].get("score_rerank") if resultats else None,
                 source_top1=resultats[0]["source"] if resultats else None,
                 nb_resultats=0 if abstention else len(resultats))
    observabilite.enregistrer(trace, question)
    return {"trace_id": trace["trace_id"], "cache_hit": trace["cache_hit"], "abstention": abstention,
            "message": MESSAGE_ABSTENTION if abstention else None, "score_confiance": confiance,
            "similarite_max": donnees["similarite_max"],
            **{k: trace[k] for k in ("latence_etage1_ms", "latence_reranker_ms", "latence_totale_ms")},
            "resultats": [] if abstention else resultats, "graphe": bloc_graphe}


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
