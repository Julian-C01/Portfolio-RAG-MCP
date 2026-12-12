"""Évaluation automatisée du retrieval : Hit@1, Hit@3, MRR (Top 5, niveau document) et latence.

Usage : python eval_rag.py              (mode hybride)
        python eval_rag.py semantique   (ou : mots)
        python eval_rag.py tous         (compare les 3 modes, écrit benchmark_resultats.json)

Code de sortie 1 si le Hit@3 hybride passe sous SEUIL_HIT3 : utilisable comme garde-fou en CI."""
import json
import os
import statistics
import sys
import time
import unicodedata
from pathlib import Path

from recherche_hybride import MODES, chercher

RACINE = Path(__file__).resolve().parent
DATASET = Path(os.environ.get("EVAL_DATASET", RACINE / "eval_dataset.json"))
SORTIE = RACINE / "benchmark_resultats.json"
TOP = 5
SEUIL_HIT3 = float(os.environ.get("SEUIL_HIT3", "85"))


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


def evaluer(mode, questions):
    chercher("échauffement", TOP, mode)  # charge la base, le modèle et l'index BM25 hors chronomètre
    lignes = []
    for q in questions:
        t0 = time.perf_counter()
        res = chercher(q["question"], TOP, mode)
        ms = (time.perf_counter() - t0) * 1000
        lignes.append({**q, "rang": rang_document(res, norm(q["document_attendu"])), "ms": ms,
                       "top3": [r["source"] for r in res[:3]]})
    return lignes


def afficher(mode, lignes):
    print(f"\n=== Mode {mode} : Top {TOP} dédoublonné par document, {len(lignes)} questions ===\n")
    print(f"{'Catégorie':<14}{'N':>3}{'Hit@1':>9}{'Hit@3':>9}{'MRR':>8}{'ms moy.':>9}")
    print("-" * 52)
    for cat in sorted({l["categorie"] for l in lignes}):
        s = stats([l for l in lignes if l["categorie"] == cat])
        print(f"{cat:<14}{s['n']:>3}{s['hit1']:>8.1f}%{s['hit3']:>8.1f}%{s['mrr']:>8.3f}{s['ms']:>9.1f}")
    print("-" * 52)
    s = stats(lignes)
    print(f"{'GLOBAL':<14}{s['n']:>3}{s['hit1']:>8.1f}%{s['hit3']:>8.1f}%{s['mrr']:>8.3f}{s['ms']:>9.1f}")
    echecs = [l for l in lignes if not l["rang"] or l["rang"] > 1]
    for l in echecs:
        print(f"  - {l['id']} rang {l['rang'] or 'absent'} : {l['question']}")
        print(f"      attendu {l['document_attendu']} | top1 {l['top3'][0] if l['top3'] else '-'}")
    return s


def main():
    choix = sys.argv[1] if len(sys.argv) > 1 else "hybride"
    modes = MODES if choix == "tous" else (choix,)
    questions = json.loads(DATASET.read_text(encoding="utf-8"))
    bilan = {}
    for mode in modes:
        lignes = evaluer(mode, questions)
        bilan[mode] = {"global": afficher(mode, lignes),
                       "par_categorie": {c: stats([l for l in lignes if l["categorie"] == c])
                                         for c in sorted({l["categorie"] for l in lignes})}}
    if choix == "tous":
        SORTIE.write_text(json.dumps(bilan, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nRésultats écrits dans {SORTIE.name}")
    hybride = bilan.get("hybride", {}).get("global")
    if hybride and hybride["hit3"] < SEUIL_HIT3:
        print(f"\nALERTE : Hit@3 hybride {hybride['hit3']} % < seuil {SEUIL_HIT3} %")
        sys.exit(1)


if __name__ == "__main__":
    main()
