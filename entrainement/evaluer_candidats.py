"""Comparaison des rerankers : jeu neuf, jeu de base, abstention, latence, puis seuils_ci.json.

(A) référence 12 couches, (B) élève 6 couches, (C) LoRA fusionné, (T) témoin : référence réexportée par la
même chaîne int8 (isole l'effet de la quantification). Candidats mesurés dans le venv du moteur, latences
entrelacées question par question. Usage : .venv/Scripts/python entrainement/evaluer_candidats.py"""
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
ARTEFACTS = ICI / "artefacts"
sys.path.insert(0, str(RACINE))
os.environ["CHROMA_DIR"] = str(ARTEFACTS / "chroma_eval")
os.environ.update(RERANKER_LOT="0", RERANKER_CASCADE="0")  # protocole v1.7 du rapport de distillation

import eval_rag  # noqa: E402
import reranker  # noqa: E402
from indexeur import indexer  # noqa: E402
from recherche_hybride import chercher, doit_s_abstenir, score_confiance  # noqa: E402

CANDIDATS = {"A référence 12c": None, "B élève 6c": "eleve_6c", "C LoRA 12c": "lora_12c", "T témoin 12c": "temoin_12c"}
REPETITIONS = 3
PORTES = (["hybride"], ["semantique"], ["mots"], ["--strategie", "agent"], ["--graphe"])


def environnement(dossier):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MODELE_RERANKER")}
    if dossier:
        chemin = ARTEFACTS / dossier / "model.onnx"
        env["MODELE_RERANKER_CHEMIN"] = str(chemin)
        env["MODELE_RERANKER_SHA256"] = chemin.with_name("model.onnx.sha256").read_text(encoding="utf-8").strip()
    return env


def charger_sessions():
    sessions = {}
    for nom, dossier in CANDIDATS.items():
        for cle in ("MODELE_RERANKER_CHEMIN", "MODELE_RERANKER_SHA256"):
            os.environ.pop(cle, None)
        os.environ.update(environnement(dossier))
        reranker._session = None
        sessions[nom] = (reranker.charger(), reranker.chemin_modele().stat().st_size / 1e6)
    return sessions


def centile(valeurs, p):
    return round(statistics.quantiles(valeurs, n=100, method="inclusive")[p - 1], 1)


def mesurer(sessions):
    nouveau = json.loads((ICI / "jeu_test_reranker.json").read_text(encoding="utf-8"))["questions"]
    base = [{**q, "corpus": "demo"} for q in json.loads((RACINE / "eval_dataset.json").read_text(encoding="utf-8"))]
    hors = [{"corpus": "demo", "question": q if isinstance(q, str) else q["question"]}
            for q in json.loads((RACINE / "eval_agent.json").read_text(encoding="utf-8"))["hors_base"]]
    jeux = {"neuf": nouveau, "base": base, "hors": hors}
    collections = {"demo": "eval_demo", "graphe": "eval_graphe"}
    indexer(nom_collection="eval_demo", verbeux=False, dossier_donnees=RACINE / "data_demo")
    indexer(nom_collection="eval_graphe", verbeux=False, dossier_donnees=RACINE / "data_graph")
    for nom, (session, _) in sessions.items():
        reranker._session = session
        chercher("échauffement", 5, collection="eval_demo", utiliser_reranker=True)
    lignes = {nom: {jeu: [] for jeu in jeux} for nom in sessions}
    latences = {nom: [] for nom in sessions}
    for tour in range(REPETITIONS):
        for jeu, questions in jeux.items():
            for q in questions:
                for nom, (session, _) in sessions.items():
                    reranker._session = session
                    mesures = {}
                    t0 = time.perf_counter()
                    res = chercher(q["question"], 5, collection=collections[q["corpus"]], utiliser_reranker=True,
                                   mesures=mesures)
                    latences[nom].append(((time.perf_counter() - t0) * 1000, mesures["latence_reranker_ms"]))
                    if tour == 0:
                        rang = (eval_rag.rang_document(res, eval_rag.norm(q["document_attendu"]))
                                if jeu != "hors" else None)
                        refus = doit_s_abstenir(res, score_confiance(res), mesures["similarite_max"])
                        lignes[nom][jeu].append({"question": q["question"], "rang": rang, "ms": 0, "refus": refus})
        print(f"passe {tour + 1}/{REPETITIONS} terminée", flush=True)
    resultats = {}
    for nom, (_, taille) in sessions.items():
        total, rr = zip(*latences[nom])
        resultats[nom] = {
            "neuf": eval_rag.stats(lignes[nom]["neuf"]), "base": eval_rag.stats(lignes[nom]["base"]),
            "hors_refusees": sum(l["refus"] for l in lignes[nom]["hors"]),
            "legitimes_refusees": sum(l["refus"] for j in ("base", "neuf") for l in lignes[nom][j]),
            "p50_ms": centile(total, 50), "p95_ms": centile(total, 95),
            "reranker_p50_ms": centile(rr, 50), "reranker_p95_ms": centile(rr, 95), "taille_mo": round(taille, 1),
            "erreurs_neuf": [l["question"] for l in lignes[nom]["neuf"] if l["rang"] != 1]}
    return resultats


def portes(resultats):
    """eval_rag.py sous chaque candidat (seuils_ci.json). Les rapports versionnés sont restaurés ensuite."""
    rapports = {p: p.read_bytes() for p in RACINE.glob("benchmark_*.json")}
    try:
        for nom, dossier in CANDIDATS.items():
            if nom.startswith("T"):
                continue
            env = {**environnement(dossier), "CHROMA_DIR": str(ARTEFACTS / "chroma_gate"), "PYTHONUTF8": "1"}
            subprocess.run([sys.executable, "indexeur.py"], cwd=RACINE, env=env, check=True, capture_output=True)
            echecs = []
            for arguments in PORTES:
                r = subprocess.run([sys.executable, "eval_rag.py", *arguments], cwd=RACINE, env=env,
                                   capture_output=True, text=True, encoding="utf-8")
                (ARTEFACTS / f"porte_{dossier or 'reference'}_{arguments[-1].strip('-')}.log").write_text(
                    r.stdout + r.stderr, encoding="utf-8")
                if r.returncode:
                    echecs.append(" ".join(arguments))
            resultats[nom]["seuils_ci_echecs"] = echecs
            print(f"{nom} : seuils_ci {'OK' if not echecs else 'ÉCHEC ' + str(echecs)}", flush=True)
    finally:
        for chemin, contenu in rapports.items():
            chemin.write_bytes(contenu)


def decider(resultats):
    a = resultats["A référence 12c"]
    decisions = {}
    for nom in ("B élève 6c", "C LoRA 12c"):
        c = resultats[nom]
        baisse = 100 * (1 - c["p50_ms"] / a["p50_ms"])
        gain = c["neuf"]["hit1"] - a["neuf"]["hit1"]
        if nom.startswith("B"):
            criteres = {f"latence P50 -{baisse:.0f} % (>= 40 %)": baisse >= 40,
                        "Hit@1 jeu neuf sans baisse": gain >= 0,
                        "Hit@1 jeu de base sans baisse": c["base"]["hit1"] >= a["base"]["hit1"]}
        else:
            criteres = {f"Hit@1 jeu neuf {gain:+.1f} pts (>= +5)": gain >= 5}
        criteres["seuils_ci.json"] = not c["seuils_ci_echecs"]
        criteres["abstention sans régression"] = (c["hors_refusees"] >= a["hors_refusees"]
                                                 and c["legitimes_refusees"] <= a["legitimes_refusees"])
        decisions[nom] = {"adopte": all(criteres.values()), "criteres": criteres}
    return decisions


def tableau(resultats):
    sortie = ["| Modèle | Jeu neuf H@1 / H@3 / MRR | Jeu de base H@1 / H@3 / MRR | P50 / P95 ms | Reranker P50 / P95 ms "
              "| Taille Mo | Hors base refusées | Légitimes refusées | seuils_ci |", "|" + "---|" * 9]
    for nom, r in resultats.items():
        n, b = r["neuf"], r["base"]
        porte = "-" if "seuils_ci_echecs" not in r else ("OK" if not r["seuils_ci_echecs"] else "ÉCHEC")
        sortie.append(f"| {nom} | {n['hit1']} / {n['hit3']} / {n['mrr']} | {b['hit1']} / {b['hit3']} / {b['mrr']} "
                      f"| {r['p50_ms']} / {r['p95_ms']} | {r['reranker_p50_ms']} / {r['reranker_p95_ms']} "
                      f"| {r['taille_mo']} | {r['hors_refusees']}/20 | {r['legitimes_refusees']}/{n['n'] + b['n']} | {porte} |")
    return "\n".join(sortie)


if __name__ == "__main__":
    resultats = mesurer(charger_sessions())
    portes(resultats)
    decisions = decider(resultats)
    (ICI / "resultats_candidats.json").write_text(
        json.dumps({"resultats": resultats, "decisions": decisions}, ensure_ascii=False, indent=1), encoding="utf-8",
        newline="\n")
    print("\n" + tableau(resultats) + "\n")
    print(json.dumps(decisions, ensure_ascii=False, indent=1))
