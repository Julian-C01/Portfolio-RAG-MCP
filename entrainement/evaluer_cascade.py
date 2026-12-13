"""Avant (v1.7) / après (v1.8), levier par levier : latence entrelacée, Hit@1/3, MRR, abstention, puis
eval_rag.py (seuils_ci.json, agent, graphe). Critères d'activation par défaut fixés avant la mesure du jeu neuf :
ni Hit@1 ni Hit@3 en baisse sur les deux jeux, abstention sans régression, seuils_ci tenus.
Usage : .venv/Scripts/python entrainement/evaluer_cascade.py"""
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
ARTEFACTS = ICI / "artefacts"
LORA = RACINE / "modeles_locaux" / "reranker_lora" / "model.onnx"
sys.path[:0] = [str(ICI), str(RACINE)]
os.environ["CHROMA_DIR"] = str(ARTEFACTS / "chroma_eval")
for cle in [c for c in os.environ if c.startswith(("RERANKER", "CASCADE", "MODELE_RERANKER"))]:
    del os.environ[cle]

from evaluer_candidats import centile  # noqa: E402  (réutilisé ; réglages rétablis ci-dessous)
for cle in ("RERANKER_LOT", "RERANKER_CASCADE"):
    os.environ.pop(cle, None)

import eval_rag  # noqa: E402
import reranker  # noqa: E402
from indexeur import indexer  # noqa: E402
from recherche_hybride import chercher, doit_s_abstenir, score_confiance  # noqa: E402

# nom : (lot, cascade, candidats, LoRA)
VARIANTES = {"v1.7 référence": (0, False, 15, False), "1. padding dynamique": (1, False, 15, False),
             "2. + sortie anticipée": (1, True, 15, False), "3. + 6 candidats": (1, True, 6, False)}
if LORA.is_file():
    VARIANTES["4. + escalade LoRA"] = (1, True, 6, True)
REPETITIONS = 3
PORTES = (["hybride"], ["semantique"], ["mots"], ["--strategie", "agent"], ["--graphe"])


def env_lora():
    return {"MODELE_RERANKER_CHEMIN": str(LORA),
            "MODELE_RERANKER_SHA256": LORA.with_name("model.onnx.sha256").read_text(encoding="utf-8").strip()}


def activer(nom, sessions):
    lot, cascade, n, lora = VARIANTES[nom]
    reranker.LOT_RAPIDE, reranker.CASCADE, reranker.CANDIDATS_CASCADE = lot, cascade, n
    reranker._session = sessions[lora]


def charger_sessions():
    sessions = {}
    for lora in {v[3] for v in VARIANTES.values()}:
        os.environ.update(env_lora() if lora else {})
        reranker._session = None
        sessions[lora] = reranker.charger()
        for cle in ("MODELE_RERANKER_CHEMIN", "MODELE_RERANKER_SHA256"):
            os.environ.pop(cle, None)
    return sessions


def mesurer():
    nouveau = json.loads((ICI / "jeu_test_reranker.json").read_text(encoding="utf-8"))["questions"]
    base = [{**q, "corpus": "demo"} for q in json.loads((RACINE / "eval_dataset.json").read_text(encoding="utf-8"))]
    hors = [{"corpus": "demo", "question": q if isinstance(q, str) else q["question"]}
            for q in json.loads((RACINE / "eval_agent.json").read_text(encoding="utf-8"))["hors_base"]]
    jeux = {"neuf": nouveau, "base": base, "hors": hors}
    collections = {"demo": "eval_demo", "graphe": "eval_graphe"}
    indexer(nom_collection="eval_demo", verbeux=False, dossier_donnees=RACINE / "data_demo")
    indexer(nom_collection="eval_graphe", verbeux=False, dossier_donnees=RACINE / "data_graph")
    sessions = charger_sessions()
    for nom in VARIANTES:
        activer(nom, sessions)
        chercher("échauffement", 5, collection="eval_demo", utiliser_reranker=True)
    lignes = {nom: {jeu: [] for jeu in jeux} for nom in VARIANTES}
    latences = {nom: [] for nom in VARIANTES}
    modes = {nom: Counter() for nom in VARIANTES}
    for tour in range(REPETITIONS):
        for jeu, questions in jeux.items():
            for q in questions:
                for nom in VARIANTES:
                    activer(nom, sessions)
                    mesures = {}
                    t0 = time.perf_counter()
                    res = chercher(q["question"], 5, collection=collections[q["corpus"]], utiliser_reranker=True,
                                   mesures=mesures)
                    ms = (time.perf_counter() - t0) * 1000
                    if jeu != "hors":
                        latences[nom].append(ms)
                    if tour == 0:
                        modes[nom][mesures["mode_reranking"]] += 1
                        rang = (eval_rag.rang_document(res, eval_rag.norm(q["document_attendu"]))
                                if jeu != "hors" else None)
                        refus = doit_s_abstenir(res, score_confiance(res), mesures["similarite_max"])
                        lignes[nom][jeu].append({"question": q["question"], "rang": rang, "ms": 0, "refus": refus})
        print(f"passe {tour + 1}/{REPETITIONS} terminée", flush=True)
    return {nom: {"neuf": eval_rag.stats(lignes[nom]["neuf"]), "base": eval_rag.stats(lignes[nom]["base"]),
                  "hors_refusees": sum(l["refus"] for l in lignes[nom]["hors"]),
                  "legitimes_refusees": sum(l["refus"] for j in ("base", "neuf") for l in lignes[nom][j]),
                  "p50_ms": centile(latences[nom], 50), "p95_ms": centile(latences[nom], 95),
                  "modes": dict(modes[nom])}
            for nom in VARIANTES}


def portes(resultats):
    """eval_rag.py sous chaque variante ; les rapports versionnés sont restaurés ensuite."""
    rapports = {p: p.read_bytes() for p in RACINE.glob("benchmark_*.json")}
    try:
        for nom, (lot, cascade, n, lora) in VARIANTES.items():
            env = {**os.environ, "CHROMA_DIR": str(ARTEFACTS / "chroma_gate"), "PYTHONUTF8": "1",
                   "RERANKER_LOT": str(lot), "RERANKER_CASCADE": str(int(cascade)), "CASCADE_CANDIDATS": str(n),
                   **(env_lora() if lora else {})}
            subprocess.run([sys.executable, "indexeur.py"], cwd=RACINE, env=env, check=True, capture_output=True)
            echecs = []
            for arguments in PORTES:
                r = subprocess.run([sys.executable, "eval_rag.py", *arguments], cwd=RACINE, env=env,
                                   capture_output=True, text=True, encoding="utf-8")
                if r.returncode:
                    echecs.append(" ".join(arguments))
                    (ARTEFACTS / f"porte_cascade_{nom[0]}_{arguments[-1].strip('-')}.log").write_text(
                        r.stdout + r.stderr, encoding="utf-8")
            agent = json.loads((RACINE / "benchmark_agent.json").read_text(encoding="utf-8"))["synthese"]
            graphe = json.loads((RACINE / "benchmark_graph.json").read_text(encoding="utf-8"))["transversal"]["test"]
            resultats[nom].update(
                seuils_ci_echecs=echecs, agent_multi_recall5=agent["multi_parties"]["agent"]["recall5"],
                agent_pii_hit1=agent["bruit_pii"]["agent"]["hit1"],
                agent_hors_refusees=agent["hors_base"]["agent"]["refusees"],
                agent_p50_ms=agent["base"]["agent"]["p50_ms"],
                graphe_recall5=graphe["agent + graphe"]["tous"]["recall5"])
            print(f"{nom} : seuils_ci {'OK' if not echecs else 'ÉCHEC ' + str(echecs)}", flush=True)
    finally:
        for chemin, contenu in rapports.items():
            chemin.write_bytes(contenu)


def decider(resultats):
    a = resultats["v1.7 référence"]
    return {nom: all((r[j][m] >= a[j][m] for j in ("neuf", "base") for m in ("hit1", "hit3")))
            and r["hors_refusees"] >= a["hors_refusees"] and r["legitimes_refusees"] <= a["legitimes_refusees"]
            and not r["seuils_ci_echecs"]
            for nom, r in resultats.items() if r is not a}


if __name__ == "__main__":
    resultats = mesurer()
    portes(resultats)
    decisions = decider(resultats)
    (ICI / "resultats_cascade.json").write_text(
        json.dumps({"resultats": resultats, "criteres_tenus": decisions}, ensure_ascii=False, indent=1),
        encoding="utf-8", newline="\n")
    for nom, r in resultats.items():
        n, b = r["neuf"], r["base"]
        print(f"{nom} | P50 {r['p50_ms']} P95 {r['p95_ms']} | neuf {n['hit1']}/{n['hit3']}/{n['mrr']} "
              f"| base {b['hit1']}/{b['hit3']}/{b['mrr']} | hors {r['hors_refusees']}/20 légit. {r['legitimes_refusees']}/85 "
              f"| agent multi R@5 {r['agent_multi_recall5']} pii H@1 {r['agent_pii_hit1']} hors {r['agent_hors_refusees']} "
              f"p50 {r['agent_p50_ms']} | graphe R@5 {r['graphe_recall5']} | {r['modes']}")
    print(json.dumps(decisions, ensure_ascii=False))
