"""Ligne de commande du produit : « sante » et « demander "<question>" [--json] »."""
import argparse
import importlib.util
import json
import sys

VERSION = "1.16"
MODULES = ("bus_agents", "agents_decentralises", "recherche_hybride", "securite", "contrats")


def sante() -> dict:
    """Contrôle rapide : modules présents et base lisible. Aucun modèle chargé, aucun réseau."""
    controles = {nom: importlib.util.find_spec(nom) is not None for nom in MODULES}
    try:
        from recherche_hybride import ouvrir_collection

        morceaux = ouvrir_collection().count()
    except Exception:  # noqa: BLE001 - échec isolé, traité ci-dessous
        morceaux = 0
    controles["index"] = morceaux > 0
    return {"statut": "ok" if all(controles.values()) else "degrade", "version": VERSION,
            "morceaux": morceaux, "controles": controles}


def demander(question: str, timeout_s: float, coordinateur=None) -> dict:
    if coordinateur is None:
        from agents_decentralises import CoordinateurDecentralise

        coordinateur = CoordinateurDecentralise()
    return coordinateur.executer(question, timeout_s)


def main(arguments: list[str] | None = None, *, coordinateur=None) -> int:
    analyseur = argparse.ArgumentParser(description="RAG documentaire à agents décentralisés.")
    commandes = analyseur.add_subparsers(dest="commande", required=True)
    commandes.add_parser("sante", help="état du produit (code 1 si dégradé)")
    question = commandes.add_parser("demander", help="poser une question à l'essaim")
    question.add_argument("question")
    question.add_argument("--json", action="store_true", help="sortie JSON complète")
    # Le premier appel charge les modèles ONNX : le délai est plus large que celui de l'API Python.
    question.add_argument("--timeout", type=float, default=60.0, help="secondes (défaut : 60)")
    args = analyseur.parse_args(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if args.commande == "sante":
        etat = sante()
        print(json.dumps(etat, ensure_ascii=False))
        return 0 if etat["statut"] == "ok" else 1
    try:
        resultat = demander(args.question, args.timeout, coordinateur)
    except ValueError as erreur:
        print(erreur, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(resultat, ensure_ascii=False, indent=2))
        return 0
    reponse = resultat["reponse"]
    if reponse["abstention"]:
        print(reponse["message"])
    for rang, passage in enumerate(reponse["resultats"], 1):
        print(f"[{rang}] {passage['source']}\n{passage['extrait']}\n")
    print(f"({resultat['duree_ms']} ms, {resultat['tokens_economises']} jetons économisés)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
