"""Tests de l'étape 14 : abstention contrôlée et cache sémantique, sur la base indexée (python indexeur.py).

Lancer : python test_garde_fous.py   (tests + mesures dans benchmark_garde_fous.json ; code de sortie 1 si échec)
         python -m pytest test_garde_fous.py
         docker compose run --rm --entrypoint python eval test_garde_fous.py

Le cache et les traces des tests vont dans un dossier temporaire : rien n'est mélangé à ceux de l'API."""
import json
import os
import statistics
import sys
import tempfile
import time
import traceback
from pathlib import Path

_TEMP = Path(tempfile.mkdtemp(prefix="rag_garde_fous_"))
os.environ["CACHE_DB"] = str(_TEMP / "cache.sqlite")  # avant les imports : lus au chargement des modules
os.environ["TRACES_FICHIER"] = str(_TEMP / "traces.jsonl")
os.environ["CACHE_SEMANTIQUE"] = "1"

import chromadb  # noqa: E402
from chromadb.config import Settings  # noqa: E402

import cache_semantique  # noqa: E402
import indexeur  # noqa: E402
import observabilite  # noqa: E402
from recherche_hybride import (COLLECTION, MESSAGE_ABSTENTION, SEUIL_ABSTENTION_CONFIANCE,  # noqa: E402
                               SEUIL_ABSTENTION_SIMILARITE, chercher_avec_garde_fous, plongement)

RACINE = Path(__file__).resolve().parent
SORTIE = RACINE / "benchmark_garde_fous.json"
FACTEUR_LATENCE = float(os.environ.get("FACTEUR_LATENCE", "1"))  # > 1 sur une machine lente ou partagée (CI : 5)
LIMITE_HIT_MS = 5.0 * FACTEUR_LATENCE

# Hors sujet franc : le moteur doit refuser.
HORS_SUJET = [
    "Quelle est la recette de la tarte tatin ?",
    "Qui a gagné la Coupe du monde de football 2018 ?",
    "Quelle est la capitale de l'Australie ?",
    "Combien de calories dans une banane ?",
    "Comment préparer une pâte à crêpes ?",
    "Comment apprendre la guitare ?",
]
# Mesure complète (rapport, sans assertion) : 20 questions dont la réponse n'est pas dans la base, y compris
# des questions d'entreprise au vocabulaire proche des documents (salaire, séminaire, mutuelle…).
HORS_BASE = HORS_SUJET + [
    "Comment changer la batterie de ma voiture ?",
    "Quel temps fera-t-il demain à Marseille ?",
    "Quel est le cours de l'action Apple aujourd'hui ?",
    "Comment soigner un rhume rapidement ?",
    "Peut-on fumer sur le parking ?",
    "Quelle est la date de la prochaine élection présidentielle ?",
    "Quel est le meilleur film de l'année ?",
    "Combien mesure la tour Eiffel ?",
    "Quel est le menu de la cantine cette semaine ?",
    "Quelle est la mutuelle de l'entreprise ?",
    "Quelle est la politique de l'entreprise sur les animaux de compagnie au bureau ?",
    "Quel est le salaire du directeur général ?",
    "Quand a lieu le séminaire annuel de l'entreprise ?",
    "Comment réserver une salle de réunion ?",
]
QUESTION = "Combien de jours de télétravail par semaine sont autorisés pour un salarié à temps plein ?"
REFORMULATION = "Pour un salarié à temps plein, combien de jours de télétravail par semaine sont autorisés ?"
QUESTION_P1 = "Délai de première réponse pour un ticket P1 avec le support Premium ?"
QUESTION_P2 = "Délai de première réponse pour un ticket P2 avec le support Premium ?"

MESURES = {}  # rempli par les tests, écrit dans benchmark_garde_fous.json


def sans_cache(question, **options):
    return chercher_avec_garde_fous(question, utiliser_cache=False, origine="test", **options)


def similarite(a, b):
    return round(float(plongement(a) @ plongement(b)), 4)


def test_abstention_hors_sujet():
    for question in HORS_SUJET:
        r = sans_cache(question)
        assert r["abstention"] is True, (question, r["score_confiance"], r["similarite_max"])
        assert r["resultats"] == [] and r["message"] == MESSAGE_ABSTENTION


def test_aucune_abstention_sur_le_jeu_d_evaluation():
    """Le garde-fou ne doit refuser aucune des 22 questions dont la réponse est dans la base."""
    questions = json.loads((RACINE / "eval_dataset.json").read_text(encoding="utf-8"))
    signaux = []
    for q in questions:
        r = sans_cache(q["question"])
        signaux.append({"id": q["id"], "abstention": r["abstention"], "confiance": r["score_confiance"],
                        "similarite_max": r["similarite_max"]})
    MESURES["dans_la_base"] = {"questions": len(signaux), "abstentions": sum(s["abstention"] for s in signaux),
                               "similarite_min": min(s["similarite_max"] for s in signaux), "detail": signaux}
    refusees = [s["id"] for s in signaux if s["abstention"]]
    assert not refusees, f"questions légitimes refusées : {refusees}"


def test_cache_reformulation_sous_5_ms():
    cache_semantique.invalider()
    sans_cache("échauffement")  # modèles et index chargés hors chronomètre
    miss = chercher_avec_garde_fous(QUESTION, origine="test")
    hit = chercher_avec_garde_fous(REFORMULATION, origine="test")
    assert miss["cache_hit"] is False and hit["cache_hit"] is True
    assert [r["source"] for r in hit["resultats"]] == [r["source"] for r in miss["resultats"]]
    # Une mesure isolée de quelques millisecondes varie avec la charge de la machine : on teste la médiane
    # de 50 appels reformulés (le 2e appel compris), et l'on rapporte aussi le 2e appel seul.
    latences = [hit["latence_totale_ms"]] + [chercher_avec_garde_fous(REFORMULATION, origine="test")["latence_totale_ms"]
                                             for _ in range(49)]
    p50 = statistics.median(latences)
    MESURES["cache"] = {
        "question": QUESTION, "reformulation": REFORMULATION, "similarite": similarite(QUESTION, REFORMULATION),
        "miss_ms": miss["latence_totale_ms"], "miss_etage1_ms": miss["latence_etage1_ms"],
        "miss_reranker_ms": miss["latence_reranker_ms"], "hit_ms": hit["latence_totale_ms"],
        "hit_p50_ms_sur_50": round(p50, 2), "hit_p95_ms_sur_50": observabilite.centile(latences, 95),
        "hit_max_ms_sur_50": max(latences), "gain_p50": round(miss["latence_totale_ms"] / p50),
    }
    assert p50 < LIMITE_HIT_MS, latences


def test_cache_refuse_un_autre_code():
    """« P1 » et « P2 » dépassent le seuil de similarité : le verrou sur les codes doit refuser le cache."""
    cache_semantique.invalider()
    chercher_avec_garde_fous(QUESTION_P1, origine="test")
    r = chercher_avec_garde_fous(QUESTION_P2, origine="test")
    MESURES["verrou_codes"] = {"question": QUESTION_P1, "variante": QUESTION_P2,
                               "similarite": similarite(QUESTION_P1, QUESTION_P2), "cache_hit": r["cache_hit"]}
    assert r["cache_hit"] is False


def test_cache_respecte_les_filtres():
    cache_semantique.invalider()
    chercher_avec_garde_fous(QUESTION, nombre=5, origine="test")
    assert chercher_avec_garde_fous(QUESTION, nombre=3, origine="test")["cache_hit"] is False
    assert chercher_avec_garde_fous(QUESTION, nombre=5, mode="mots", origine="test")["cache_hit"] is False
    assert chercher_avec_garde_fous(QUESTION, nombre=5, origine="test")["cache_hit"] is True


def test_reindexation_invalide_le_cache():
    """indexeur.indexer() vide le cache de la collection réindexée (ici une collection de test, vide)."""
    collection = "test_invalidation_cache"
    filtres = {"collection": collection, "mode": "hybride", "nombre": 5, "reranker": True,
               "par_document": True, "embedding": "multilingue"}
    vecteur = plongement(QUESTION)
    cache_semantique.ajouter(vecteur, QUESTION, filtres, {"resultats": [], "similarite_max": 1.0})
    assert cache_semantique.trouver(vecteur, QUESTION, filtres) is not None
    lister = indexeur.lister_documents
    indexeur.lister_documents = lambda *a, **k: []  # réindexation à vide : rapide, sans toucher à la collection servie
    try:
        indexeur.indexer(nom_collection=collection, verbeux=False)
    finally:
        indexeur.lister_documents = lister
        client = chromadb.PersistentClient(path=str(indexeur.BASE), settings=Settings(anonymized_telemetry=False))
        if collection in [c.name for c in client.list_collections()]:
            client.delete_collection(collection)
    assert cache_semantique.trouver(vecteur, QUESTION, filtres) is None


def mesurer_hors_base():
    lignes = []
    for question in HORS_BASE:
        r = sans_cache(question)
        lignes.append({"question": question, "abstention": r["abstention"], "confiance": r["score_confiance"],
                       "similarite_max": r["similarite_max"]})
    MESURES["hors_base"] = {"questions": len(lignes), "abstentions": sum(l["abstention"] for l in lignes),
                            "non_refusees": [l["question"] for l in lignes if not l["abstention"]], "detail": lignes}


def mesurer_hits_a_froid(pause_s=0.5):
    """Cas réel : les questions arrivent espacées. Hit après une pause, sur les 22 questions d'évaluation."""
    cache_semantique.invalider()
    questions = [q["question"] for q in json.loads((RACINE / "eval_dataset.json").read_text(encoding="utf-8"))]
    for question in questions:
        chercher_avec_garde_fous(question, origine="test")
    latences = []
    for question in questions:
        time.sleep(pause_s)
        latences.append(chercher_avec_garde_fous(question, origine="test")["latence_totale_ms"])
    MESURES["hits_a_froid"] = {"questions": len(latences), "pause_s": pause_s,
                               "p50_ms": round(statistics.median(latences), 2),
                               "p95_ms": observabilite.centile(latences, 95), "max_ms": max(latences),
                               "au_dessus_de_5_ms": sum(l >= LIMITE_HIT_MS for l in latences)}


def main():
    tests = [test_abstention_hors_sujet, test_aucune_abstention_sur_le_jeu_d_evaluation,
             test_cache_reformulation_sous_5_ms, test_cache_refuse_un_autre_code,
             test_cache_respecte_les_filtres, test_reindexation_invalide_le_cache]
    echecs = 0
    for test in tests:
        t0 = time.perf_counter()
        try:
            test()
            print(f"OK     {test.__name__} ({time.perf_counter() - t0:.1f} s)")
        except Exception:
            echecs += 1
            print(f"ÉCHEC  {test.__name__}\n{traceback.format_exc()}")
    mesurer_hors_base()
    mesurer_hits_a_froid()
    MESURES["seuils"] = {"cache": cache_semantique.SEUIL, "abstention_similarite": SEUIL_ABSTENTION_SIMILARITE,
                         "abstention_confiance": SEUIL_ABSTENTION_CONFIANCE, "collection": COLLECTION}
    SORTIE.write_text(json.dumps(MESURES, ensure_ascii=False, indent=2), encoding="utf-8")
    c, d, h = MESURES.get("cache", {}), MESURES.get("dans_la_base", {}), MESURES["hors_base"]
    print(f"\nCache : miss {c.get('miss_ms')} ms -> 2e appel (hit) {c.get('hit_ms')} ms ; sur 50 hits : "
          f"P50 {c.get('hit_p50_ms_sur_50')} ms (x{c.get('gain_p50')}), P95 {c.get('hit_p95_ms_sur_50')} ms, "
          f"max {c.get('hit_max_ms_sur_50')} ms ; similarité {c.get('similarite')}")
    f = MESURES["hits_a_froid"]
    print(f"Hits après {f['pause_s']} s de pause : P50 {f['p50_ms']} ms, P95 {f['p95_ms']} ms, max {f['max_ms']} ms, "
          f"{f['au_dessus_de_5_ms']}/{f['questions']} à 5 ms ou plus")
    print(f"Abstention : {d.get('abstentions')}/{d.get('questions')} questions légitimes refusées, "
          f"{h['abstentions']}/{h['questions']} questions hors base refusées ; non refusées : {h['non_refusees']}")
    print(f"Mesures : {SORTIE.name} ; {len(tests) - echecs}/{len(tests)} tests réussis")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
