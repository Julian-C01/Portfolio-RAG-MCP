"""Évaluation automatisée du retrieval : Hit@1, Hit@3, MRR (Top 5, niveau document) et latence.

Usage : python eval_rag.py                      (mode hybride, reranker selon RERANKER, activé par défaut)
        python eval_rag.py semantique           (ou : mots ; option --sans-reranker pour l'étage 1 seul)
        python eval_rag.py tous --sans-reranker (compare les 3 modes de l'étage 1, écrit benchmark_resultats.json)
        python eval_rag.py comparatif           (avant / après : chunking et reranker, écrit benchmark_reranker.json)
        python eval_rag.py --graphe             (v1.5 contre GraphRAG sur eval_graph.json + non-régression,
                                                 écrit benchmark_graph.json ; --split reglage pour régler)
        python eval_rag.py --strategie agent    (direct v1.4 contre agent Self-RAG de l'étape 16 : jeu de base,
                                                 questions à plusieurs parties, avec données personnelles,
                                                 hors base ; surcoût ; écrit benchmark_agent.json)

Le comparatif réindexe le corpus dans deux collections dédiées (paragraphes / parent-enfant),
sans toucher à la collection de production.
Porte qualité (garde-fou CI) : code de sortie 1 si une mesure passe sous les planchers de seuils_ci.json
(SEUILS_CI pour un autre fichier) : Hit@1, Hit@3 et MRR de chaque mode évalué ; avec --strategie agent,
Recall@5 multi-parties, données personnelles en clair et abstention ; avec --graphe, Recall@5 transversal
et abstention. SEUIL_HIT3, s'il est défini, remplace le plancher de Hit@3."""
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
SEUILS = Path(os.environ.get("SEUILS_CI") or RACINE / "seuils_ci.json")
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
    return controles_base(charger_seuils(), "hybride", True, resultats[CONFIGURATIONS[-1][0]]["global"])

# --------------------------------------------------------------------------- porte qualité (étape 18)


def charger_seuils():
    return json.loads(SEUILS.read_text(encoding="utf-8"))


def controle(nom, valeur, plancher=None, plafond=None):
    ok = valeur is not None and (plancher is None or valeur >= plancher) and (plafond is None or valeur <= plafond)
    return {"nom": nom, "valeur": valeur, "exige": f">= {plancher}" if plancher is not None else f"<= {plafond}",
            "ok": ok}


def controles_base(seuils, mode, reranker, global_):
    """Planchers Hit@1, Hit@3, MRR du mode évalué. Un mode sans plancher est une erreur, jamais un succès."""
    cle = f"{mode}{'+reranker' if reranker else ''}"
    s = seuils["base"][cle]
    hit3 = float(os.environ.get("SEUIL_HIT3") or s["hit3_min"])
    return [controle(f"{cle} : Hit@1 (%)", global_["hit1"], s["hit1_min"]),
            controle(f"{cle} : Hit@3 (%)", global_["hit3"], hit3),
            controle(f"{cle} : MRR", global_["mrr"], s["mrr_min"])]


def porte_qualite(controles):
    """Affiche les contrôles ; code de sortie 1 si un seul échoue (ou s'il n'y en a aucun)."""
    print(f"\n=== Porte qualité ({SEUILS.name}) ===")
    for c in controles:
        print(f"  {'OK   ' if c['ok'] else 'ÉCHEC'} {c['nom']:<52}{c['valeur']!s:>8}  (exigé {c['exige']})")
    echecs = [c for c in controles if not c["ok"]]
    if echecs or not controles:
        print(f"\nALERTE : {len(echecs)} contrôle(s) sous le plancher" if echecs else "\nALERTE : aucun contrôle")
        sys.exit(1)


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
    seuils = charger_seuils()
    s = seuils["agent"]
    return controles_base(seuils, mode, reranker, b["agent"]) + [
        controle("agent : Recall@5 multi-parties (%)", m["agent"]["recall5"], s["recall5_multi_min"]),
        controle("agent : données personnelles en clair", rgpd["fuites_traces"] + rgpd["fuites_bloc_agent"],
                 plafond=s["fuites_pii_max"]),
        controle("agent : lignes de trace contrôlées", rgpd["lignes_de_trace"], 1),
        controle("agent : questions légitimes refusées", b["agent"]["refus"], plafond=s["refus_legitimes_max"]),
        controle("agent : questions hors base refusées", h["agent"]["refusees"], s["hors_base_refusees_min"])]


# --------------------------------------------------------------------------- étape 17 : GraphRAG

DATASET_GRAPHE = Path(os.environ.get("EVAL_DATASET_GRAPHE", RACINE / "eval_graph.json"))
DOSSIER_GRAPHE = RACINE / "data_graph"
SORTIE_GRAPHE = RACINE / "benchmark_graph.json"
COLLECTION_GRAPHE = "eval_graph"
REPETITIONS_LATENCE = 20


def _mesurer_graphe(questions, avec_graphe, collection, strategie="direct"):
    from contrats import repondre
    lignes = []
    for q in questions:
        r = repondre({"question": q["question"], "nombre": TOP, "graphe": avec_graphe, "strategie": strategie},
                     origine="eval", collection=collection, utiliser_cache=False)
        sources = [s.source for s in r.resultats]
        attendus = q.get("documents_attendus") or [q["document_attendu"]]
        rangs = [sources.index(d) + 1 if d in sources else None for d in attendus]
        lignes.append({**q, "rangs": rangs, "sources": sources, "abstention": r.abstention,
                       "ms": r.latence_totale_ms})
    return lignes


def _resume_graphe(lignes):
    paires = [x for l in lignes for x in l["rangs"]]
    premiers = [l["rangs"][0] for l in lignes]
    return {"n": len(lignes), "complet": sum(all(l["rangs"]) for l in lignes),
            "recall5": _pct(sum(bool(x) for x in paires), len(paires)),
            "hit1": _pct(sum(x == 1 for x in premiers), len(premiers)),
            "hit3": _pct(sum(bool(x) and x <= 3 for x in premiers), len(premiers)),
            "mrr": round(sum(1 / x for x in premiers if x) / len(premiers), 3)}


def evaluation_graphe(base, split=None):
    """v1.5 (graphe désactivé) contre GraphRAG : questions transversales, non-régression, latence."""
    from indexeur import indexer
    from recherche_hybride import enrichir_par_graphe
    observabilite.ACTIVES = False
    donnees = json.loads(DATASET_GRAPHE.read_text(encoding="utf-8"))["questions"]
    indexer(nom_collection=COLLECTION_GRAPHE, verbeux=False, dossier_donnees=DOSSIER_GRAPHE)
    _mesurer_graphe(donnees[:1], True, COLLECTION_GRAPHE)  # modèles et index chargés hors mesures
    splits = [split] if split else ["reglage", "test"]
    sortie = {"transversal": {}}
    print(f"\n=== Questions transversales (Top {TOP}, couverture = tous les documents attendus) ===\n")
    print(f"{'Jeu':<10}{'Sauts':>6}{'Config':>18}{'N':>4}{'Complet':>9}{'Recall@5':>10}{'Hit@1':>8}{'Hit@3':>8}{'MRR':>7}")
    for nom in splits:
        questions = [q for q in donnees if q["split"] == nom]
        for etiquette, avec, strategie in (("v1.5", False, "direct"), ("GraphRAG", True, "direct"),
                                           ("agent v1.5", False, "agent"), ("agent + graphe", True, "agent")):
            lignes = _mesurer_graphe(questions, avec, COLLECTION_GRAPHE, strategie)
            for sauts in (1, 2, None):
                s = _resume_graphe([l for l in lignes if sauts in (None, l["sauts"])])
                sortie["transversal"].setdefault(nom, {}).setdefault(etiquette, {})[sauts or "tous"] = s
                print(f"{nom:<10}{sauts or 'tous':>6}{etiquette:>18}{s['n']:>4}{s['complet']:>6}/{s['n']:<2}"
                      f"{s['recall5']:>9.1f}%{s['hit1']:>7.1f}%{s['hit3']:>7.1f}%{s['mrr']:>7.3f}")
            manques = [l["id"] for l in lignes if not all(l["rangs"])]
            sortie["transversal"][nom][etiquette]["incompletes"] = manques
            if nom == "reglage" or etiquette == "GraphRAG":
                print(f"{'':<16}incomplètes : {', '.join(manques) or 'aucune'}")

    print("\n=== Non-régression : jeu de base eval_dataset.json (data_demo) ===\n")
    avant = _mesurer_graphe(base, False, None)
    apres = _mesurer_graphe(base, True, None)
    memes = sum(a["sources"] == b["sources"] for a, b in zip(avant, apres))
    sortie["non_regression"] = {"v1.5": _resume_graphe(avant), "graphe": _resume_graphe(apres),
                                "top5_identiques": f"{memes}/{len(base)}",
                                "abstentions": [sum(l["abstention"] for l in avant), sum(l["abstention"] for l in apres)]}
    for etiquette in ("v1.5", "graphe"):
        s = sortie["non_regression"][etiquette]
        print(f"{etiquette:<10} Hit@1 {s['hit1']} %  Hit@3 {s['hit3']} %  MRR {s['mrr']}")
    print(f"Top 5 identiques : {memes}/{len(base)} ; refus à tort : {sortie['non_regression']['abstentions']}")

    print("\n=== Latence ajoutée par le graphe (enrichissement complet et traversée seule) ===\n")
    from graphe_connaissances import charger, traverser
    complet, seule = [], []
    graphe = charger(COLLECTION_GRAPHE)
    for q in donnees:
        resultats = chercher(q["question"], TOP, collection=COLLECTION_GRAPHE, utiliser_reranker=False)
        for _ in range(REPETITIONS_LATENCE):
            t0 = time.perf_counter()
            enrichir_par_graphe(q["question"], resultats, TOP, COLLECTION_GRAPHE)
            t1 = time.perf_counter()
            traverser(graphe, q["question"])
            complet.append((t1 - t0) * 1000)
            seule.append((time.perf_counter() - t1) * 1000)
    sortie["latence"] = {nom: {"p50_ms": round(observabilite.centile(v, 50), 2),
                               "p95_ms": round(observabilite.centile(v, 95), 2), "mesures": len(v)}
                         for nom, v in (("enrichissement", complet), ("traversee", seule))}
    for nom, s in sortie["latence"].items():
        print(f"{nom:<16} P50 {s['p50_ms']} ms  P95 {s['p95_ms']} ms  ({s['mesures']} mesures)")
    if not split:
        SORTIE_GRAPHE.write_text(json.dumps(sortie, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nRésultats écrits dans {SORTIE_GRAPHE.name}")
    seuils = charger_seuils()
    s = seuils["graphe"]
    controles = controles_base(seuils, "hybride", RERANKER_PAR_DEFAUT, sortie["non_regression"]["graphe"])
    controles.append(controle("graphe : questions légitimes refusées",
                              sortie["non_regression"]["abstentions"][1], plafond=s["refus_legitimes_max"]))
    if "test" in sortie["transversal"]:  # --split reglage : jeu de réglage seul, pas de plancher
        controles.append(controle("graphe : Recall@5 transversal, jeu de test (%)",
                                  sortie["transversal"]["test"]["GraphRAG"]["tous"]["recall5"], s["recall5_test_min"]))
    return controles


JEUX_TEMPORELS = (("eval_temporal", "eval_temporal.json", "data_temporal"),
                  ("généralisation", "eval_temporal_generalisation.json", "data_temporal_generalisation"))


def _ecarts_temporels(q, reponse, jour):
    """Liste des écarts entre la réponse et la question attendue (vide : réussie). Les sources attendues
    doivent figurer parmi celles renvoyées (des confirmations peuvent s'y ajouter)."""
    historique, alertes = reponse.historique_temporel, reponse.alertes_contradiction
    attendues, statut = set(q["valeurs"]), q["statut"]
    if statut == "SOURCE_PERIMEE":
        retenus = [a for a in alertes if a.type == "source_perimee"]
    elif statut == "HISTORIQUE":
        retenus = [h for h in historique if not (h.valide_depuis and h.valide_depuis.isoformat() > jour)]
    elif statut == "REMPLACE" and "date" not in q:
        retenus = [h for h in historique if h.valeur in attendues]
    else:
        retenus = [h for h in historique if h.en_vigueur]
    valeurs = ({v for a in retenus for v in a.valeurs} if statut == "SOURCE_PERIMEE"
               else {h.valeur for h in retenus})
    sources = {s for h in retenus for s in h.sources}
    ecarts = []
    if valeurs != attendues:
        ecarts.append(f"valeurs {sorted(valeurs)} au lieu de {sorted(attendues)}")
    if statut in ("ACTIF", "REMPLACE", "CONTESTE") and {h.statut for h in retenus} != {statut}:
        ecarts.append(f"statuts {sorted({h.statut for h in retenus})} au lieu de {statut}")
    if statut == "A_VENIR" and not all(h.valide_depuis and h.valide_depuis.isoformat() > jour for h in retenus):
        ecarts.append("valeur attendue à venir")
    manquantes = [s for s in q["sources"] if not any(x.startswith(s) for x in sources)]
    if manquantes:
        ecarts.append(f"sources manquantes {manquantes} (renvoyées : {sorted(sources)})")
    if q["alerte"] != bool(alertes):
        ecarts.append(f"alerte {'manquante' if q['alerte'] else 'en trop : ' + str([a.type for a in alertes])}")
    if statut == "CONTESTE" and not any(a.type == "conflit" for a in alertes):
        ecarts.append("alerte de conflit absente")
    if reponse.abstention:
        ecarts.append("abstention")
    return ecarts


def evaluation_temporelle():
    """État actuel, historique et contradictions : eval_temporal.json et le jeu de généralisation."""
    import graphe_connaissances
    from contrats import repondre
    from indexeur import indexer

    sortie, reussi = {}, True
    for nom, fichier, dossier in JEUX_TEMPORELS:
        donnees = json.loads((RACINE / fichier).read_text(encoding="utf-8"))
        collection = "eval_" + dossier
        indexer(nom_collection=collection, verbeux=False, dossier_donnees=RACINE / dossier)
        jour_avant, graphe_connaissances.DATE_JOUR = graphe_connaissances.DATE_JOUR, donnees["date_reference"]
        try:
            lignes = []
            for q in donnees["questions"]:
                reponse = repondre({"question": q["question"], "temporel": True,
                                    "date_reference": q.get("date", donnees["date_reference"])},
                                   collection=collection, utiliser_cache=False)
                lignes.append({"id": q["id"], "ecarts": _ecarts_temporels(q, reponse, donnees["date_reference"]),
                               "fausse_alerte": bool(reponse.alertes_contradiction) and not q["alerte"]})
        finally:
            graphe_connaissances.DATE_JOUR = jour_avant
        reussies = sum(not l["ecarts"] for l in lignes)
        fausses = sum(l["fausse_alerte"] for l in lignes)
        print(f"\n=== {nom} : {reussies}/{len(lignes)}, fausses alertes : {fausses} ===")
        for l in lignes:
            if l["ecarts"]:
                print(f"  {l['id']} : {' ; '.join(l['ecarts'])}")
        sortie[nom] = {"reussies": reussies, "total": len(lignes), "fausses_alertes": fausses, "lignes": lignes}
        reussi = reussi and reussies == len(lignes) and not fausses
    (RACINE / "benchmark_temporal.json").write_text(json.dumps(sortie, ensure_ascii=False, indent=2),
                                                    encoding="utf-8")
    return 0 if reussi else 1


def main():
    parser = argparse.ArgumentParser(description="Benchmark du retrieval.")
    parser.add_argument("choix", nargs="?", default="hybride", choices=(*MODES, "tous", "comparatif"))
    parser.add_argument("--sans-reranker", action="store_true")
    parser.add_argument("--strategie", choices=("direct", "agent"), default="direct",
                        help="agent : compare direct et agent Self-RAG (étape 16), écrit benchmark_agent.json")
    parser.add_argument("--temporel", action="store_true", help="étape 20 : eval_temporal.json et généralisation")
    parser.add_argument("--graphe", action="store_true",
                        help="v1.5 contre GraphRAG (étape 17), écrit benchmark_graph.json")
    parser.add_argument("--split", choices=("reglage", "test"), help="avec --graphe : un seul jeu, sans écrire")
    args = parser.parse_args()
    questions = json.loads(DATASET.read_text(encoding="utf-8"))
    reranker = RERANKER_PAR_DEFAUT and not args.sans_reranker
    if args.temporel:
        raise SystemExit(evaluation_temporelle())
    if args.graphe:
        controles = evaluation_graphe(questions, args.split)
    elif args.strategie == "agent":
        controles = evaluation_agent(questions, args.choix if args.choix in MODES else "hybride", reranker)
    elif args.choix == "comparatif":
        controles = comparatif(questions)
    else:
        seuils = charger_seuils()
        etiquette = "étage 1 + reranker" if reranker else "étage 1 seul"
        modes = MODES if args.choix == "tous" else (args.choix,)
        resultats = {m: bilan(evaluer(questions, mode=m, utiliser_reranker=reranker), f"Mode {m}, {etiquette}")
                     for m in modes}
        if args.choix == "tous":
            SORTIE.write_text(json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"\nRésultats écrits dans {SORTIE.name}")
        controles = [c for m in modes for c in controles_base(seuils, m, reranker, resultats[m]["global"])]
    porte_qualite(controles)


if __name__ == "__main__":
    main()
