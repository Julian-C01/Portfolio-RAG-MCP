"""Évaluation automatisée du retrieval : Hit@1, Hit@3, MRR (Top 5, niveau document) et latence.

Usage : python eval_rag.py                      (mode hybride, reranker selon RERANKER, activé par défaut)
        python eval_rag.py semantique           (ou : mots ; option --sans-reranker pour l'étage 1 seul)
        python eval_rag.py tous --sans-reranker (compare les 3 modes de l'étage 1, écrit benchmark_resultats.json)
        python eval_rag.py comparatif           (avant / après : chunking et reranker, écrit benchmark_reranker.json)

Le comparatif réindexe le corpus dans deux collections dédiées (paragraphes / parent-enfant),
sans toucher à la collection de production.
Code de sortie 1 si le Hit@3 de la configuration principale passe sous SEUIL_HIT3 : garde-fou CI."""
import argparse
import json
import os
import statistics
import sys
import time
import unicodedata
from pathlib import Path

from recherche_hybride import MODES, RERANKER_PAR_DEFAUT, chercher

RACINE = Path(__file__).resolve().parent
DATASET = Path(os.environ.get("EVAL_DATASET", RACINE / "eval_dataset.json"))
SORTIE = RACINE / "benchmark_resultats.json"
SORTIE_COMPARATIF = RACINE / "benchmark_reranker.json"
TOP = 5
SEUIL_HIT3 = float(os.environ.get("SEUIL_HIT3", "85"))

# Comparatif : (nom, collection, chunking, reranker). La première sert de référence « avant ».
CONFIGURATIONS = (
    ("RRF seul (paragraphes)", "eval_paragraphes", "paragraphes", False),
    ("RRF + reranker (paragraphes)", "eval_paragraphes", "paragraphes", True),
    ("Parent-enfant + RRF", "eval_parent_enfant", "parent_enfant", False),
    ("Parent-enfant + RRF + reranker", "eval_parent_enfant", "parent_enfant", True),
)


def norm(chemin):
    """Chemin comparable : séparateurs unifiés, accents composés (NFC), minuscules."""
    return unicodedata.normalize("NFC", chemin.replace("\\", "/")).strip().lower()


def rang_document(resultats, attendu):
    """Rang (1..TOP) du premier passage issu du document attendu, sinon None."""
    for rang, r in enumerate(resultats, 1):
        if norm(r["source"]) == attendu:
            return rang
    return None


def stats(lignes):
    n = len(lignes)
    return {
        "n": n,
        "hit1": round(100 * sum(1 for l in lignes if l["rang"] == 1) / n, 1),
        "hit3": round(100 * sum(1 for l in lignes if l["rang"] and l["rang"] <= 3) / n, 1),
        "mrr": round(sum(1 / l["rang"] for l in lignes if l["rang"]) / n, 3),
        "ms": round(statistics.mean(l["ms"] for l in lignes), 1),
    }


def evaluer(questions, **options):
    chercher("échauffement", TOP, **options)  # charge la base, les modèles et l'index BM25 hors chronomètre
    lignes = []
    for q in questions:
        t0 = time.perf_counter()
        res = chercher(q["question"], TOP, **options)
        ms = (time.perf_counter() - t0) * 1000
        lignes.append({**q, "rang": rang_document(res, norm(q["document_attendu"])), "ms": ms,
                       "top3": [r["source"] for r in res[:3]]})
    return lignes


def afficher(titre, lignes):
    print(f"\n=== {titre} : Top {TOP} dédoublonné par document, {len(lignes)} questions ===\n")
    print(f"{'Catégorie':<14}{'N':>3}{'Hit@1':>9}{'Hit@3':>9}{'MRR':>8}{'ms moy.':>9}")
    print("-" * 52)
    for cat in sorted({l["categorie"] for l in lignes}):
        s = stats([l for l in lignes if l["categorie"] == cat])
        print(f"{cat:<14}{s['n']:>3}{s['hit1']:>8.1f}%{s['hit3']:>8.1f}%{s['mrr']:>8.3f}{s['ms']:>9.1f}")
    print("-" * 52)
    s = stats(lignes)
    print(f"{'GLOBAL':<14}{s['n']:>3}{s['hit1']:>8.1f}%{s['hit3']:>8.1f}%{s['mrr']:>8.3f}{s['ms']:>9.1f}")
    for l in (l for l in lignes if not l["rang"] or l["rang"] > 1):
        print(f"  - {l['id']} rang {l['rang'] or 'absent'} : {l['question']}")
        print(f"      attendu {l['document_attendu']} | top1 {l['top3'][0] if l['top3'] else '-'}")
    return s


def bilan(lignes, titre):
    return {"global": afficher(titre, lignes),
            "par_categorie": {c: stats([l for l in lignes if l["categorie"] == c])
                              for c in sorted({l["categorie"] for l in lignes})},
            "rangs": {l["id"]: l["rang"] for l in lignes}}


def comparatif(questions):
    from indexeur import indexer
    for collection, chunking in dict.fromkeys((c[1], c[2]) for c in CONFIGURATIONS):
        nb_docs, nb_morceaux = indexer(chunking, collection, verbeux=False)
        print(f"Index {chunking} : {nb_docs} documents, {nb_morceaux} morceaux")
    resultats = {nom: bilan(evaluer(questions, collection=col, utiliser_reranker=rr), nom)
                 for nom, col, _, rr in CONFIGURATIONS}
    print(f"\n=== Synthèse ({len(questions)} questions, Top {TOP}) ===\n")
    print(f"{'Configuration':<34}{'Hit@1':>8}{'Hit@3':>8}{'MRR':>8}{'ms moy.':>9}")
    for nom, r in resultats.items():
        g = r["global"]
        print(f"{nom:<34}{g['hit1']:>7.1f}%{g['hit3']:>7.1f}%{g['mrr']:>8.3f}{g['ms']:>9.1f}")
    SORTIE_COMPARATIF.write_text(json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nRésultats écrits dans {SORTIE_COMPARATIF.name}")
    return resultats[CONFIGURATIONS[-1][0]]["global"]


def main():
    parser = argparse.ArgumentParser(description="Benchmark du retrieval.")
    parser.add_argument("choix", nargs="?", default="hybride", choices=(*MODES, "tous", "comparatif"))
    parser.add_argument("--sans-reranker", action="store_true")
    args = parser.parse_args()
    questions = json.loads(DATASET.read_text(encoding="utf-8"))
    if args.choix == "comparatif":
        principal = comparatif(questions)
    else:
        reranker = RERANKER_PAR_DEFAUT and not args.sans_reranker
        etiquette = "étage 1 + reranker" if reranker else "étage 1 seul"
        modes = MODES if args.choix == "tous" else (args.choix,)
        resultats = {m: bilan(evaluer(questions, mode=m, utiliser_reranker=reranker), f"Mode {m}, {etiquette}")
                     for m in modes}
        if args.choix == "tous":
            SORTIE.write_text(json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"\nRésultats écrits dans {SORTIE.name}")
        principal = resultats.get("hybride", {}).get("global")
    if principal and principal["hit3"] < SEUIL_HIT3:
        print(f"\nALERTE : Hit@3 {principal['hit3']} % < seuil {SEUIL_HIT3} %")
        sys.exit(1)


if __name__ == "__main__":
    main()
