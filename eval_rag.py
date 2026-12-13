"""Évaluation automatisée du retrieval : Hit@1, Hit@3, MRR (Top 5, niveau document) et latence.

Usage : python eval_rag.py                      (mode hybride, reranker selon RERANKER, activé par défaut)
        python eval_rag.py semantique           (ou : mots ; option --sans-reranker pour l'étage 1 seul)
        python eval_rag.py tous --sans-reranker (compare les 3 modes de l'étage 1, écrit benchmark_resultats.json)
        python eval_rag.py comparatif           (avant / après : chunking et reranker, écrit benchmark_reranker.json)
        python eval_rag.py --strategie agent    (direct v1.4 contre agent Self-RAG de l'étape 16 : jeu de base,
                                                 questions à plusieurs parties, avec données personnelles,
                                                 hors base ; surcoût ; écrit benchmark_agent.json)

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
from collections import Counter
from pathlib import Path

import observabilite
from recherche_hybride import MODES, RERANKER_PAR_DEFAUT, chercher

RACINE = Path(__file__).resolve().parent
DATASET = Path(os.environ.get("EVAL_DATASET", RACINE / "eval_dataset.json"))
DATASET_AGENT = Path(os.environ.get("EVAL_DATASET_AGENT", RACINE / "eval_agent.json"))
SORTIE = RACINE / "benchmark_resultats.json"
SORTIE_COMPARATIF = RACINE / "benchmark_reranker.json"
SORTIE_AGENT = RACINE / "benchmark_agent.json"
TOP = 5
SEUIL_HIT3 = float(os.environ.get("SEUIL_HIT3", "85"))
SURCOUT_CIBLE_MS = 15.0  # surcoût visé de l'agent hors appels au moteur (P95)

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

# --------------------------------------------------------------------------- étape 16 : agent Self-RAG


def _pct(n, total):
    return round(100 * n / total, 1) if total else 0.0


def _rangs(lignes):
    """Hit@1, Hit@3, MRR sur le document attendu de chaque question (Top TOP)."""
    rangs = [next(iter(l["rangs"].values())) for l in lignes]
    n = len(rangs)
    return {"n": n, "hit1": _pct(sum(r == 1 for r in rangs), n),
            "hit3": _pct(sum(bool(r) and r <= 3 for r in rangs), n),
            "mrr": round(sum(1 / r for r in rangs if r) / n, 3) if n else 0.0}


def _multi(lignes):
    """Questions à plusieurs parties : toutes les sources dans le Top TOP, Recall@TOP, Hit@3 par partie."""
    paires = [r for l in lignes for r in l["rangs"].values()]
    stats_multi = {"n": len(lignes),
                   "couverture_complete": _pct(sum(all(l["rangs"].values()) for l in lignes), len(lignes)),
                   "recall5": _pct(sum(bool(r) for r in paires), len(paires)),
                   "hit3_par_partie": _pct(sum(bool(r) and r <= 3 for r in paires), len(paires))}
    if lignes and "agent" in lignes[0]:
        stats_multi["decoupage_correct"] = _pct(sum(l["agent"]["sous_questions"] == len(l["rangs"]) for l in lignes),
                                                len(lignes))
    return stats_multi


def _latences(lignes):
    ms = [l["ms"] for l in lignes]
    return {"p50_ms": observabilite.centile(ms, 50), "p95_ms": observabilite.centile(ms, 95)}


def evaluation_agent(questions, mode="hybride", reranker=True):
    """--strategie agent : direct (v1.4) contre agent Self-RAG (étape 16), mêmes questions, même moteur.
    Familles : jeu de base (non-régression), questions à plusieurs parties, questions avec données
    personnelles (et leur version propre en référence), données personnelles qui sont la clé, hors base.
    Cache sémantique coupé : chaque question est vraiment calculée et les latences sont comparables.
    Traces dans un fichier temporaire, contrôlé à la fin (aucune donnée personnelle en clair).
    Écrit benchmark_agent.json ; renvoie les statistiques de l'agent sur le jeu de base."""
    import tempfile

    from contrats import RequeteRecherche, repondre

    jeu = json.loads(DATASET_AGENT.read_text(encoding="utf-8"))
    observabilite.FICHIER_TRACES = Path(tempfile.mkdtemp(prefix="eval_agent_")) / "traces.jsonl"
    lignes, blocs = [], []

    def demander(question, strategie):
        return repondre(RequeteRecherche(question=question, nombre=TOP, mode=mode, strategie=strategie),
                        origine="eval", utiliser_cache=False, utiliser_reranker=reranker)

    def poser(famille, ident, question, strategie, attendus, **extra):
        t0 = time.perf_counter()
        reponse = demander(question, strategie)
        ms = (time.perf_counter() - t0) * 1000
        sources = [{"source": r.source} for r in reponse.resultats]
        ligne = {"famille": famille, "id": ident, "strategie": strategie, "ms": round(ms, 1),
                 "abstention": reponse.abstention, "sources": [s["source"] for s in sources],
                 "rangs": {doc: rang_document(sources, norm(doc)) for doc in attendus}, **extra}
        if reponse.agent:
            a = reponse.agent
            ligne["agent"] = {"sous_questions": len(a.sous_questions), "iterations": a.iterations,
                              "nb_recherches": a.nb_recherches, "surcout_ms": a.surcout_ms,
                              "latence_moteur_ms": a.latence_moteur_ms,
                              "verdicts": [s.verdict for s in a.sous_questions],
                              "tentatives": [s.tentatives for s in a.sous_questions],
                              "retenues": [s.retenue for s in a.sous_questions]}
            blocs.append(a.model_dump_json())
        lignes.append(ligne)

    for strategie in ("direct", "agent"):  # modèles, index BM25 et LangGraph chargés hors chronomètre
        demander("échauffement", strategie)
    for strategie in ("direct", "agent"):
        for q in questions:
            poser("base", q["id"], q["question"], strategie, [q["document_attendu"]], categorie=q["categorie"])
        for m in jeu["multi_parties"]:
            poser("multi_parties", m["id"], m["question"], strategie, m["documents_attendus"], regle=m["regle"])
        for p in jeu["bruit_pii"]:
            poser("bruit_pii", p["id"], p["question"], strategie, [p["document_attendu"]])
        for c in jeu["pii_cle"]:
            poser("pii_cle", c["id"], c["question"], strategie, [c["document_attendu"]])
        for i, q in enumerate(jeu["hors_base"], 1):
            poser("hors_base", f"h{i:02d}", q, strategie, [])
    for p in jeu["bruit_pii"]:
        poser("pii_reference", p["id"], p["question_propre"], "direct", [p["document_attendu"]])

    def choisir(famille, strategie):
        return [l for l in lignes if l["famille"] == famille and l["strategie"] == strategie]

    synthese = {f: {} for f in ("base", "multi_parties", "bruit_pii", "pii_cle", "hors_base")}
    for s in ("direct", "agent"):
        base = choisir("base", s)
        synthese["base"][s] = {**_rangs(base), "refus": sum(l["abstention"] for l in base), **_latences(base)}
        synthese["multi_parties"][s] = {**_multi(choisir("multi_parties", s)), **_latences(choisir("multi_parties", s))}
        synthese["bruit_pii"][s] = {**_rangs(choisir("bruit_pii", s)), **_latences(choisir("bruit_pii", s))}
        synthese["pii_cle"][s] = {**_rangs(choisir("pii_cle", s)), **_latences(choisir("pii_cle", s))}
        hors = choisir("hors_base", s)
        synthese["hors_base"][s] = {"n": len(hors), "refusees": sum(l["abstention"] for l in hors), **_latences(hors)}
    synthese["bruit_pii"]["reference_propre"] = _rangs(choisir("pii_reference", "direct"))
    agent_base = choisir("base", "agent")
    synthese["base"]["agent"]["questions_decoupees"] = sum(l["agent"]["sous_questions"] > 1 for l in agent_base)
    synthese["base"]["agent"]["top5_identique_au_direct"] = sum(
        a["sources"] == d["sources"] for a, d in zip(agent_base, choisir("base", "direct")))

    agents = [l for l in lignes if l["strategie"] == "agent" and "agent" in l]
    parties = [(t, r) for l in agents for t, r in zip(l["agent"]["tentatives"], l["agent"]["retenues"])]
    surcouts = [l["agent"]["surcout_ms"] for l in agents]
    comportement = {
        "reponses": len(agents),
        "iterations": {str(k): v for k, v in sorted(Counter(l["agent"]["iterations"] for l in agents).items())},
        "recherches_par_question": round(statistics.mean(l["agent"]["nb_recherches"] for l in agents), 2),
        "parties": len(parties),
        "parties_reformulees": sum(len(t) > 1 for t, _ in parties),
        "parties_sauvees_par_reformulation": sum(r not in (None, "initiale") for _, r in parties),
        "tentatives": dict(Counter(x for t, _ in parties for x in t)),
        "surcout_p50_ms": observabilite.centile(surcouts, 50),
        "surcout_p95_ms": observabilite.centile(surcouts, 95),
        "surcout_max_ms": max(surcouts),
        "surcout_cible_ms": SURCOUT_CIBLE_MS,
    }
    valeurs = sorted({v for p in jeu["bruit_pii"] + jeu["pii_cle"] for v in p["valeurs_pii"]})
    traces = (observabilite.FICHIER_TRACES.read_text(encoding="utf-8")
              if observabilite.FICHIER_TRACES.exists() else "")
    rgpd = {"valeurs_controlees": len(valeurs), "lignes_de_trace": traces.count("\n"),
            "fuites_traces": sum(traces.count(v) for v in valeurs),
            "fuites_bloc_agent": sum(b.count(v) for b in blocs for v in valeurs)}

    def rangee(nom, *colonnes):
        print(f"  {nom:<44}" + "".join(f"{c!s:>14}" for c in colonnes))

    def latence(s):
        return f"{s['p50_ms']:.0f} / {s['p95_ms']:.0f}"

    b, m, p, c, h = (synthese[f] for f in ("base", "multi_parties", "bruit_pii", "pii_cle", "hors_base"))
    print(f"\n=== Étape 16 : direct (v1.4) contre agent Self-RAG ; mode {mode}, "
          f"{'reranker' if reranker else 'sans reranker'}, Top {TOP}, cache coupé ===")
    print(f"\nNon-régression : jeu de base ({b['direct']['n']} questions)")
    rangee("", "direct", "agent")
    for cle, nom in (("hit1", "Hit@1 (%)"), ("hit3", "Hit@3 (%)"), ("mrr", "MRR")):
        rangee(nom, b["direct"][cle], b["agent"][cle])
    rangee("Questions légitimes refusées", f"{b['direct']['refus']}/{b['direct']['n']}",
           f"{b['agent']['refus']}/{b['agent']['n']}")
    rangee("Questions découpées par l'agent", "-", f"{b['agent']['questions_decoupees']}/{b['agent']['n']}")
    rangee("Top 5 identique au direct", "-", f"{b['agent']['top5_identique_au_direct']}/{b['agent']['n']}")
    rangee("Latence P50 / P95 (ms)", latence(b["direct"]), latence(b["agent"]))
    print(f"\nQuestions à plusieurs parties ({m['direct']['n']} questions, "
          f"{sum(len(x['documents_attendus']) for x in jeu['multi_parties'])} parties)")
    rangee("", "direct", "agent")
    rangee("Toutes les sources dans le Top 5 (%)", m["direct"]["couverture_complete"], m["agent"]["couverture_complete"])
    rangee("Recall@5 des sources attendues (%)", m["direct"]["recall5"], m["agent"]["recall5"])
    rangee("Hit@3 par partie (%)", m["direct"]["hit3_par_partie"], m["agent"]["hit3_par_partie"])
    rangee("Découpage au bon nombre de parties (%)", "-", m["agent"]["decoupage_correct"])
    rangee("Latence P50 / P95 (ms)", latence(m["direct"]), latence(m["agent"]))
    ref = p["reference_propre"]
    print(f"\nQuestions avec données personnelles ({p['direct']['n']}) ; "
          "référence : la même question sans elles, en direct")
    rangee("", "direct", "agent", "référence")
    for cle, nom in (("hit1", "Hit@1 (%)"), ("hit3", "Hit@3 (%)"), ("mrr", "MRR")):
        rangee(nom, p["direct"][cle], p["agent"][cle], ref[cle])
    rangee("Latence P50 / P95 (ms)", latence(p["direct"]), latence(p["agent"]))
    print(f"\nDonnée personnelle qui est la clé de la recherche ({c['direct']['n']})")
    rangee("", "direct", "agent")
    rangee("Hit@1 / Hit@3 (%)", f"{c['direct']['hit1']} / {c['direct']['hit3']}",
           f"{c['agent']['hit1']} / {c['agent']['hit3']}")
    print(f"\nHors base ({h['direct']['n']} questions)")
    rangee("", "direct", "agent")
    rangee("Questions refusées", f"{h['direct']['refusees']}/{h['direct']['n']}",
           f"{h['agent']['refusees']}/{h['agent']['n']}")
    rangee("Latence P50 / P95 (ms)", latence(h["direct"]), latence(h["agent"]))
    k = comportement
    print(f"\nAgent ({k['reponses']} réponses, {k['parties']} parties)")
    print(f"  Tours de reformulation (0 / 1 / 2) : {k['iterations']} ; "
          f"recherches par question : {k['recherches_par_question']}")
    print(f"  Parties reformulées : {k['parties_reformulees']} ; sauvées par une reformulation : "
          f"{k['parties_sauvees_par_reformulation']} ; tentatives : {k['tentatives']}")
    etat = "OK" if k["surcout_p95_ms"] < SURCOUT_CIBLE_MS else "DÉPASSÉ"
    print(f"  Surcoût hors moteur : P50 {k['surcout_p50_ms']} ms, P95 {k['surcout_p95_ms']} ms, "
          f"max {k['surcout_max_ms']} ms (cible P95 < {SURCOUT_CIBLE_MS:.0f} ms : {etat})")
    print(f"  RGPD : {rgpd['fuites_traces']} valeur personnelle en clair dans {rgpd['lignes_de_trace']} lignes de "
          f"trace, {rgpd['fuites_bloc_agent']} dans les blocs agent ({rgpd['valeurs_controlees']} valeurs contrôlées)")
    ecarts = []
    for l in lignes:
        if l["famille"] in ("multi_parties", "bruit_pii", "pii_cle"):
            manquants = [f"{doc} rang {r}" for doc, r in l["rangs"].items()
                         if not r or (l["famille"] != "multi_parties" and r > 1)]
            if manquants:
                ecarts.append(f"  - {l['famille']} {l['id']} ({l['strategie']}) : {', '.join(manquants)}")
    if ecarts:
        print("\nÉcarts (source absente du Top 5, ou pas en tête pour une question à une partie) :")
        print("\n".join(ecarts))
    SORTIE_AGENT.write_text(json.dumps({"parametres": {"mode": mode, "reranker": reranker, "top": TOP},
                                        "synthese": synthese, "comportement_agent": comportement, "rgpd": rgpd,
                                        "questions": lignes}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nRésultats écrits dans {SORTIE_AGENT.name}")
    return b["agent"]


def main():
    parser = argparse.ArgumentParser(description="Benchmark du retrieval.")
    parser.add_argument("choix", nargs="?", default="hybride", choices=(*MODES, "tous", "comparatif"))
    parser.add_argument("--sans-reranker", action="store_true")
    parser.add_argument("--strategie", choices=("direct", "agent"), default="direct",
                        help="agent : compare direct et agent Self-RAG (étape 16), écrit benchmark_agent.json")
    args = parser.parse_args()
    questions = json.loads(DATASET.read_text(encoding="utf-8"))
    if args.strategie == "agent":
        principal = evaluation_agent(questions, args.choix if args.choix in MODES else "hybride",
                                     RERANKER_PAR_DEFAUT and not args.sans_reranker)
    elif args.choix == "comparatif":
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
