"""Ligne de commande du produit : « sante », « demander "<question>" [--json] »,
« ruche "<question>" [--effort auto] [--json] »,
« sentinelle [--json] », « mycelium [--json] » et « finops-rd [--json] [--sortie DOSSIER] »."""
import argparse
import importlib.util
import json
import sys

VERSION = "1.23"
MODULES = ("bus_agents", "agents_decentralises", "recherche_hybride", "securite", "contrats", "mycelium",
           "ruche_hybride", "sentinelle_jardin",
           "cellule_rd_finops", "controle_acces", "evaluation_rag_production",
           "automatisation_metier_securisee")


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


def demander(question: str, timeout_s: float, coordinateur=None, identite=None) -> dict:
    if coordinateur is None:
        from agents_decentralises import CoordinateurDecentralise
        from mycelium import ReseauMycelium

        coordinateur = CoordinateurDecentralise(mycelium=ReseauMycelium())
    if identite is None:  # sans option d'identité : appel inchangé (rétrocompatibilité)
        return coordinateur.executer(question, timeout_s)
    return coordinateur.executer(question, timeout_s, identite=identite)


def identite_depuis_options(locataire: str | None, roles: str | None, habilitation: int | None):
    """None si aucune option d'accès n'est donnée ; sinon l'identité correspondante (rôles séparés par des virgules)."""
    if locataire is None and roles is None and habilitation is None:
        return None
    from controle_acces import ContexteIdentite

    return ContexteIdentite(id_utilisateur="cli", locataire_id=locataire or "defaut",
                            roles=[r.strip() for r in roles.split(",") if r.strip()] if roles else ["public"],
                            niveau_habilitation=1 if habilitation is None else habilitation)


def ruche(question: str, effort: str, chef=None) -> dict:
    if chef is None:
        from mycelium import ReseauMycelium
        from ruche_hybride import ChefRucheHybride

        chef = ChefRucheHybride(mycelium=ReseauMycelium())
    return chef.executer(question, None if effort == "auto" else effort)


def ronde(garde=None) -> dict:
    if garde is None:
        from sentinelle_jardin import GardeDuJardin

        garde = GardeDuJardin()
    return garde.executer_ronde().model_dump(mode="json")


def etat_mycelium() -> dict:
    from mycelium import ReseauMycelium

    reseau = ReseauMycelium()
    organes = reseau.diagnostiquer()
    return {"organes": [d.model_dump() for d in organes], "plan": reseau.planifier(organes).model_dump()}


def main(arguments: list[str] | None = None, *, coordinateur=None, chef=None, garde=None) -> int:
    analyseur = argparse.ArgumentParser(description="RAG documentaire à agents décentralisés.")
    commandes = analyseur.add_subparsers(dest="commande", required=True)
    commandes.add_parser("sante", help="état du produit (code 1 si dégradé)")
    question = commandes.add_parser("demander", help="poser une question à l'essaim")
    question.add_argument("question")
    question.add_argument("--json", action="store_true", help="sortie JSON complète")
    # Le premier appel charge les modèles ONNX : le délai est plus large que celui de l'API Python.
    question.add_argument("--timeout", type=float, default=60.0, help="secondes (défaut : 60)")
    question.add_argument("--locataire", help="locataire (défaut : defaut)")
    question.add_argument("--roles", help="rôles séparés par des virgules (défaut : public)")
    question.add_argument("--habilitation", type=int, help="niveau d'habilitation (défaut : 1)")
    hybride = commandes.add_parser("ruche", help="poser une question à la ruche à effort adaptatif")
    hybride.add_argument("question")
    hybride.add_argument("--effort", choices=("auto", "low", "medium", "high"), default="auto")
    hybride.add_argument("--json", action="store_true", help="sortie JSON complète")
    sentinelle = commandes.add_parser("sentinelle", help="ronde santé et sécurité (code 2 si alerte)")
    sentinelle.add_argument("--json", action="store_true", help="sortie JSON complète")
    reseau = commandes.add_parser("mycelium", help="santé des organes et plan de nourrissage")
    reseau.add_argument("--json", action="store_true", help="sortie JSON complète")
    finops = commandes.add_parser("finops-rd", help="cycle R&D FinOps (chasse aux tokens)")
    finops.add_argument("--json", action="store_true", help="sortie JSON complète")
    finops.add_argument("--sortie", help="dossier où écrire le compte rendu Markdown")
    args = analyseur.parse_args(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if args.commande == "sante":
        etat = sante()
        print(json.dumps(etat, ensure_ascii=False))
        return 0 if etat["statut"] == "ok" else 1
    if args.commande == "sentinelle":
        rapport = ronde(garde)
        if args.json:
            print(json.dumps(rapport, ensure_ascii=False, indent=2))
        else:
            print(f"{rapport['statut_global']} (score {rapport['score_global']}/100)")
            for a in rapport["alertes"]:
                print(f"[{a['severite']}] {a['categorie']} : {a['message']} -> {a['remediation']}")
        return 2 if rapport["statut_global"] == "alerte" else 0
    if args.commande == "finops-rd":
        from cellule_rd_finops import cycle_quotidien

        rapport = cycle_quotidien(args.sortie)
        if args.json:
            print(json.dumps(rapport, ensure_ascii=False, indent=2))
            return 0
        print(f"{rapport['traces_analysees']} traces, {len(rapport['validees'])} proposition(s) validée(s), "
              f"{len(rapport['rejetees'])} rejetée(s), meilleur gain "
              f"{rapport['economie_potentielle_totale_pct']} % (sur échantillons)")
        return 0
    if args.commande == "mycelium":
        etat = etat_mycelium()
        if args.json:
            print(json.dumps(etat, ensure_ascii=False, indent=2))
            return 0
        for organe in etat["organes"]:
            part = etat["plan"]["budget_alloue"][organe["organe"]]
            print(f"{organe['organe']:<13}{organe['sante']:<10}score {organe['score_sante']:.2f}  "
                  f"budget {part:.0%}  {organe['recommandation_action']}")
        return 0
    try:
        if args.commande == "ruche":
            resultat = ruche(args.question, args.effort, chef)
        else:
            resultat = demander(args.question, args.timeout, coordinateur,
                                identite=identite_depuis_options(args.locataire, args.roles, args.habilitation))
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
    if args.commande == "ruche":
        print(f"({resultat['duree_ms']} ms, effort {resultat['niveau_effort']})")
    else:
        print(f"({resultat['duree_ms']} ms, {resultat['tokens_economises']} jetons économisés)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
