"""Calibrage de la cascade, sur eval_dataset.json et les questions hors base uniquement (jamais le jeu neuf).

Mesure : (1) coût d'un passage du Cross-Encoder selon la taille des sous-lots triés par longueur,
(2) plus petite marge RRF sans dégradation de Hit@1 / Hit@3, (3) plus petit nombre de candidats sans
dégradation. Usage : .venv/Scripts/python entrainement/calibrer_cascade.py"""
import json
import os
import sys
import time
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
sys.path.insert(0, str(RACINE))
os.environ["CHROMA_DIR"] = str(ICI / "artefacts" / "chroma_eval")
os.environ.pop("MODELE_RERANKER_CHEMIN", None)

import numpy as np  # noqa: E402

import eval_rag  # noqa: E402
import reranker  # noqa: E402
import recherche_hybride as rh  # noqa: E402
from indexeur import indexer  # noqa: E402


def lire(nom):
    return json.loads((RACINE / nom).read_text(encoding="utf-8"))


def etage1(question):
    col = rh.ouvrir_collection("eval_demo")
    fusion = rh.fusion_rrf(col, question, 60)
    similarite = 1 - min(r["distance"] for r in fusion if r.get("distance") is not None)
    return rh.par_parent(fusion)[:rh.CANDIDATS_RERANK], similarite


def rangs(candidats, attendu):
    docs = list(dict.fromkeys(eval_rag.norm(c["source"]) for c in candidats))
    return docs.index(attendu) + 1 if attendu in docs else 99


def degrade(avant, apres):
    return (avant == 1 and apres != 1) or (avant <= 3 and apres > 3)


def main():
    indexer(nom_collection="eval_demo", verbeux=False, dossier_donnees=RACINE / "data_demo")
    base = lire("eval_dataset.json")
    hors = [q if isinstance(q, str) else q["question"] for q in lire("eval_agent.json")["hors_base"]]
    reranker.LOT_RAPIDE = 1  # le calibrage porte sur le profil accéléré
    cas = []
    for q in [*base, *({"question": h} for h in hors)]:
        candidats, similarite = etage1(q["question"])
        cas.append({"q": q["question"], "attendu": eval_rag.norm(q.get("document_attendu", "")), "c": candidats,
                    "sim": similarite, "marge": reranker.marge_rrf(candidats),
                    "scores": reranker.scorer(q["question"], [c["extrait"] for c in candidats])})

    print("== sous-lots (42 questions, 15 candidats)")
    reference = None
    for lot in (16, 8, 4, 2, 1):
        reranker.LOT_RAPIDE = lot
        reranker.scorer(cas[0]["q"], [c["extrait"] for c in cas[0]["c"]])
        t0 = time.perf_counter()
        scores = [reranker.scorer(x["q"], [c["extrait"] for c in x["c"]], trier=lot != 16) for x in cas]
        ms = 1000 * (time.perf_counter() - t0) / len(cas)
        reference = reference or scores
        ecart = max(float(np.max(np.abs(np.array(a) - np.array(b)))) for a, b in zip(reference, scores))
        inversions = sum(int(np.argmax(a) != np.argmax(b)) for a, b in zip(reference, scores))
        print(f"lot {lot:2d} : {ms:6.0f} ms/question, écart de score max {ecart:.3f}, Top 1 différent {inversions}/42")

    def rang_rr(x, n):
        ordre = sorted(range(min(n, len(x["c"]))), key=lambda i: -x["scores"][i]) + list(range(n, len(x["c"])))
        return rangs([x["c"][i] for i in ordre], x["attendu"])

    violations = []
    for x in cas:
        if x["sim"] < rh.SEUIL_ABSTENTION_SIMILARITE:
            continue  # jamais de sortie anticipée : le Cross-Encoder reste juge de l'abstention
        if x["attendu"]:
            mauvais = degrade(rang_rr(x, 15), rangs(x["c"], x["attendu"]))
        else:  # hors base : ne pas transformer un jugement « peu pertinent » en silence
            mauvais = 1 / (1 + np.exp(-max(x["scores"]))) < rh.SEUIL_ABSTENTION_CONFIANCE
        if mauvais:
            violations.append(x["marge"])
    seuil = round(max(violations, default=0.0) + 0.005, 3)
    sorties = [x for x in cas if x["attendu"] and x["marge"] >= seuil and x["sim"] >= rh.SEUIL_ABSTENTION_SIMILARITE]
    print(f"\n== marge RRF : seuil {seuil} (plus haute marge fautive {max(violations, default=0):.4f}) ; "
          f"sorties anticipées {len(sorties)}/22")
    print("marges base (marge, rang hybride, rang reranker) :",
          sorted(((round(x["marge"], 3), rangs(x["c"], x["attendu"]), rang_rr(x, 15)) for x in cas if x["attendu"]),
                 reverse=True))

    print("\n== nombre de candidats")
    retenu = 15
    for n in (12, 10, 8, 6, 5):
        mauvais = 0
        for x in (x for x in cas if x["attendu"]):
            faible = x["sim"] < rh.SEUIL_ABSTENTION_SIMILARITE
            refuse = faible and max(x["scores"][:n]) < 0 <= max(x["scores"])  # logit 0 = confiance 0,5
            mauvais += degrade(rang_rr(x, 15), rang_rr(x, n)) or refuse
        print(f"N = {n:2d} : {mauvais} question(s) dégradée(s)")
        if mauvais:
            break
        retenu = n
    print(f"N retenu : {retenu}")
    (ICI / "calibration_cascade.json").write_text(json.dumps(
        {"seuil_marge": seuil, "candidats": retenu, "sorties_anticipees_base": len(sorties)}, indent=1) + "\n",
        encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
