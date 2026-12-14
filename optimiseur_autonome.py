"""Étape 22 (v1.11) : optimiseur autonome des hyperparamètres de la recherche, sans aucun appel LLM.

1. Étude Optuna sur eval_optimisation.json (optim_objectif.py).
2. Si le gain est réel, juges aveugles (eval_dataset.json, jeu_test_reranker.json), jamais vus par l'étude.
3. Livraison isolée (optim_livraison.py) : worktree, branche auto-opt/<horodatage>, portes, commit local
   de parametres_rag.json seul, rapport Markdown. Ni main ni le répertoire de travail ne sont modifiés.

Usage (dans .venv-optim, voir requirements-optim.txt) : python optimiseur_autonome.py [--essais 30]
Code de sortie : 0 = branche livrée ou aucun gain ; 1 = gain trouvé mais non livré ; 2 = erreur."""
import argparse
import os
import subprocess
import sys
from pathlib import Path

import optim_livraison
import optim_objectif
import parametres_rag

RACINE = Path(__file__).resolve().parent
JEU_REGLAGE = RACINE / "eval_optimisation.json"
JUGES = [RACINE / "eval_dataset.json", RACINE / "entrainement" / "jeu_test_reranker.json"]
# Variables qui l'emporteraient sur parametres_rag.json là où elles sont définies.
VARIABLES_PRIORITAIRES = ("PARAMETRES_RAG_CHEMIN", "SEUIL_ABSTENTION_SIMILARITE", "SEUIL_ABSTENTION_CONFIANCE",
                          "RERANKER_CASCADE", "CASCADE_SEUIL_MARGE", "CASCADE_CANDIDATS")


def ecarts_avec_la_base(base):
    """Fichiers suivis ou nouveaux qui diffèrent de la base : l'étude les mesure, la branche ne les aura pas."""
    ecarts = []
    for commande in (["diff", "--name-only", base, "--"], ["ls-files", "--others", "--exclude-standard"]):
        r = subprocess.run(["git", "-C", str(RACINE), *commande], capture_output=True, encoding="utf-8",
                           errors="replace", check=False)
        if r.returncode == 0:
            ecarts += r.stdout.splitlines()
    return sorted(f for f in set(ecarts) if f.endswith(".py") or f == "parametres_rag.json")


def lire_arguments(argv=None):
    a = argparse.ArgumentParser(description="Optimiseur autonome du RAG (0 token LLM).")
    a.add_argument("--essais", type=int, default=30, help="essais Optuna, référence comprise (défaut : 30)")
    a.add_argument("--graine", type=int, default=42)
    a.add_argument("--jeu", type=Path, default=JEU_REGLAGE, help="jeu de réglage")
    a.add_argument("--base", default="main", help="branche de départ de auto-opt/…")
    a.add_argument("--dossier-rapports", type=Path, default=None,
                   help="défaut : ../Cerveau2/0 INBOX/Laboratoire-IA")
    a.add_argument("--stockage", default=None, help="URL Optuna, ex. sqlite:///etude.db")
    args = a.parse_args(argv)
    if args.essais < 1:
        a.error("--essais doit valoir au moins 1")
    juges = {j.resolve() for j in JUGES}
    if args.jeu.resolve() in juges:
        a.error("un juge aveugle ne peut pas servir de jeu de réglage")
    return args


def main(argv=None, *, evaluateur=None, optimiser=None, juger=None, livrer=None):
    """Les quatre dépendances sont injectables pour les tests."""
    args = lire_arguments(argv)
    optimiser = optimiser or optim_objectif.optimiser
    juger = juger or optim_objectif.juger
    livrer = livrer or optim_livraison.livrer
    try:
        masques = [v for v in VARIABLES_PRIORITAIRES if os.environ.get(v)]
        if masques:
            print(f"ATTENTION : {', '.join(masques)} défini(es) ; ces variables l'emportent sur "
                  "parametres_rag.json là où elles sont définies.", flush=True)
        ecarts = ecarts_avec_la_base(args.base)
        if ecarts:
            print(f"ATTENTION : {len(ecarts)} fichier(s) diffèrent de « {args.base} » ({', '.join(ecarts[:6])}…) : "
                  "les mesures portent sur le répertoire de travail.", flush=True)
        reference = parametres_rag.charger(RACINE / "parametres_rag.json")
        evaluateur = evaluateur or optim_objectif.evaluateur_reel(args.jeu)
        print(f"Étude : {args.essais} essais sur {args.jeu.name} (graine {args.graine})…", flush=True)
        resultat = optimiser(evaluateur, essais=args.essais, graine=args.graine, reference=reference,
                             stockage=args.stockage)
        print(f"Étude terminée en {resultat.duree_s} s : gain réel = {resultat.gain_reel} ({resultat.motif})",
              flush=True)
        if resultat.gain_reel:
            print("Juges aveugles…", flush=True)
            resultat.juges = juger(resultat.parametres_reference, resultat.meilleurs_parametres, JUGES)
            for j in resultat.juges:
                print(f"  {'OK   ' if j['ok'] else 'ÉCHEC'} {j['nom']}", flush=True)
        livraison = livrer(resultat, depot=RACINE, dossier_rapports=args.dossier_rapports, base=args.base)
    except Exception as erreur:  # noqa: BLE001 : le code de sortie 2 signale toute erreur à l'appelant
        print(f"ERREUR : {type(erreur).__name__} : {erreur}", file=sys.stderr, flush=True)
        return 2
    print(f"{'Branche ' + livraison.branche if livraison.livree else 'Aucune branche'} : {livraison.motif}")
    print(f"Rapport : {livraison.rapport}")
    return 1 if resultat.gain_reel and not livraison.livree else 0


if __name__ == "__main__":
    sys.exit(main())
