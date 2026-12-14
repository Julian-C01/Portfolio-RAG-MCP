"""Paires (requête, passage) notées par le professeur BAAI/bge-reranker-v2-m3.

Positif : la section parente visée ; négatifs difficiles : les meilleurs BM25 et cosinus du même corpus.
Contrôle anti-fuite contre le jeu de test neuf et les évaluations existantes (fuite.py).
Usage (venv d'entraînement) : .venv-train/Scripts/python -I entrainement/preparer_donnees.py
    [--donnees requetes.txt] [--sortie DOSSIER]"""
import hashlib
import json
import os
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path[:0] = [str(ICI), str(ICI.parent)]
from commun import PROFESSEUR, arguments, instantane, passages_corpus  # noqa: E402

import numpy as np  # noqa: E402
import fuite  # noqa: E402

NEGATIFS = 4  # par méthode (BM25, cosinus)


def lire_requetes(passages, chemin=None):
    """[{requete, corpus, positif (indice du passage ou None si hors sujet), origine}]."""
    requetes, cible = [], None
    for ligne in (chemin or ICI / "requetes_entrainement.txt").read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        if ligne.startswith("@"):
            document, ancre = (x.strip() for x in ligne[1:].split("|"))
            if document == "-":
                cible = None
                continue
            dans = [i for i, p in enumerate(passages) if p["document"] == document]
            trouves = ([i for i in dans if ancre.lower() in passages[i]["titre"].lower()]
                       or [i for i in dans if ancre.lower() in passages[i]["texte"].lower()])
            if not trouves:
                raise SystemExit(f"section introuvable : {document} | {ancre}")
            cible = trouves[0]
            continue
        requetes.append({"requete": ligne, "positif": cible, "origine": "manuelle",
                         "corpus": passages[cible]["corpus"] if cible is not None else "demo"})
    # Gabarits : titre de section et premières cellules des tableaux.
    for i, p in enumerate(passages):
        sujet = p["document"].rsplit(".", 1)[0].replace("_", " ")
        if p["titre"]:
            requetes.append({"requete": f"{p['titre'].lstrip('0123456789. ')} ({sujet})", "positif": i,
                             "corpus": p["corpus"], "origine": "titre"})
        lignes = [l for l in p["texte"].splitlines() if l.startswith("|") and not set(l) <= set("|-: ")]
        for l in lignes[1:4]:
            cellules = [c.strip() for c in l.strip("|").split("|")]
            requetes.append({"requete": f"{lignes[0].strip('|').split('|')[1].strip()} : {cellules[0]}",
                             "positif": i, "corpus": p["corpus"], "origine": "tableau"})
    return requetes


def negatifs(requetes, passages):
    from rank_bm25 import BM25Okapi
    vp = fuite.vecteurs([p["texte"] for p in passages])
    vq = fuite.vecteurs([r["requete"] for r in requetes])
    index = {}
    for corpus in {p["corpus"] for p in passages}:
        ids = [i for i, p in enumerate(passages) if p["corpus"] == corpus]
        index[corpus] = (ids, BM25Okapi([fuite.normaliser(passages[i]["texte"]).split() for i in ids]))
    for r, v in zip(requetes, vq):
        ids, bm25 = index[r["corpus"]]
        lexical = np.argsort(-bm25.get_scores(fuite.normaliser(r["requete"]).split()))
        semantique = np.argsort(-(vp[ids] @ v))
        choisis = []
        for ordre in (lexical, semantique):
            choisis += [ids[k] for k in ordre if ids[k] != r["positif"]][:NEGATIFS]
        r["candidats"] = ([r["positif"]] if r["positif"] is not None else []) + list(dict.fromkeys(choisis))


def noter(paires):
    """Logits du professeur, par lots triés par longueur."""
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.set_num_threads(os.cpu_count() // 2)
    dossier = instantane(PROFESSEUR)
    tokenizer = AutoTokenizer.from_pretrained(dossier)
    modele = AutoModelForSequenceClassification.from_pretrained(dossier).eval()
    ordre = sorted(range(len(paires)), key=lambda i: len(paires[i][0]) + len(paires[i][1]))
    scores = [0.0] * len(paires)
    with torch.inference_mode():
        for d in range(0, len(ordre), 16):
            lot = ordre[d:d + 16]
            entrees = tokenizer([paires[i][0] for i in lot], [paires[i][1] for i in lot], padding=True,
                                truncation=True, max_length=512, return_tensors="pt")
            for i, s in zip(lot, modele(**entrees).logits[:, 0].tolist()):
                scores[i] = s
            if d % 480 == 0:
                print(f"professeur : {d}/{len(ordre)}", flush=True)
    return scores


def main(argv=None):
    args = arguments(argv)
    attendue = (ICI / "EMPREINTE_TEST.txt").read_text(encoding="utf-8").split()[0]
    obtenue = hashlib.sha256((ICI / "jeu_test_reranker.json").read_bytes()).hexdigest()
    if obtenue != attendue:
        raise SystemExit("jeu de test modifié depuis son gel : arrêt")
    passages = passages_corpus()
    requetes = lire_requetes(passages, args.donnees)
    references = [q["question"] for q in fuite.questions_test()] + fuite.questions_evaluation()
    ecartees = {c for c, *_ in fuite.fuites([r["requete"] for r in requetes], references)}
    requetes = [r for r in requetes if r["requete"] not in ecartees]
    vues = set()
    requetes = [r for r in requetes if not (r["requete"] in vues or vues.add(r["requete"]))]
    restantes = fuite.fuites([r["requete"] for r in requetes], references)
    if restantes:
        raise SystemExit(f"fuite résiduelle : {restantes[:3]}")
    print(f"{len(requetes)} requêtes gardées, {len(ecartees)} écartées (trop proches d'une évaluation), 0 fuite")
    negatifs(requetes, passages)
    paires = [(r["requete"], passages[i]["texte"]) for r in requetes for i in r["candidats"]]
    scores = iter(noter(paires))
    sortie = args.sortie or ICI
    sortie.mkdir(parents=True, exist_ok=True)
    with open(sortie / "donnees_entrainement.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in requetes:
            exemple = {"requete": r["requete"], "origine": r["origine"], "candidats": [
                {"passage": passages[i]["texte"], "positif": i == r["positif"], "professeur": round(next(scores), 4)}
                for i in r["candidats"]]}
            f.write(json.dumps(exemple, ensure_ascii=False) + "\n")
    avec = [r for r in requetes if r["positif"] is not None]
    print(f"{len(paires)} paires notées, {len(avec)} requêtes avec positif -> donnees_entrainement.jsonl")


if __name__ == "__main__":
    main()
