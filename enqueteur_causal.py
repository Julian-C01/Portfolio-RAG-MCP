"""Étape v1.12 : enquêteur causal et générateur d'hypothèses, sans aucun appel LLM (0 token).

À partir de l'instantané d'une optimisation livrée :
- profiler() : ce que chaque question a gagné ou perdu entre la référence et l'optimisé ;
- ablater() : chaque changement est remis seul à sa valeur de référence, puis le jeu est rejoué
  (test des signes exact sur les questions qui basculent) ;
- importance() : indice PED-ANOVA sur les essais faisables (facultatif, demande optuna) ;
- enqueter() : rapport Markdown avec des hypothèses chiffrées et le test qui les réfuterait ;
- exporter_echecs() : échecs persistants en JSON (identifiants et rangs seuls) pour la boucle LoRA.

parametres_rag.json n'est ni lu ni écrit. Import léger : optuna n'est chargé que dans importance()."""
import argparse
import hashlib
import json
import math
import sys
import warnings
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import optim_livraison
import optim_objectif

RACINE = Path(__file__).resolve().parent
JEU_AUTORISE = RACINE / "eval_optimisation.json"
SEUIL_P = 0.05
MIN_BASCULES = 6
MIN_ESSAIS = 10
STATUTS = ("gain", "regression", "echec_persistant", "succes_stable")

REGLAGES_CASCADE = ("marge_sortie_anticipee", "candidats_cascade")
CLES_DETAIL = ("id", "index", "categorie", "repondable", "document_attendu", "rang", "similarite", "abstention",
               "succes")
CLES_INSTANTANE = ("version_instantane", "date", "jeu", "parametres_reference", "parametres_optimises", "questions",
                   "essais", "environnement", "contexte")
# Espace de recherche de optim_objectif : (type, minimum, maximum, échelle logarithmique)
ESPACE = {
    "poids_semantique": (float, 0.2, 0.8, False),
    "k_rrf": (int, 10, 100, True),
    "bonus_titre": (float, 0.0, 1.0, False),
    "candidats_rerank": (int, 6, 20, False),
    "marge_sortie_anticipee": (float, 0.1, 0.6, False),
    "candidats_cascade": (int, 4, 10, False),
    "seuil_abstention_similarite": (float, 0.30, 0.50, False),
    "seuil_abstention_confiance": (float, 0.3, 0.7, False),
}


# --------------------------------------------------------------------------- instantané

def empreinte(chemin) -> str:
    return hashlib.sha256(Path(chemin).read_bytes()).hexdigest()


def _exiger(objet, cles, ou):
    if not isinstance(objet, dict):
        raise ValueError(f"instantané : objet attendu pour {ou}")  # noqa: TRY004 : contrat ValueError
    absentes = [c for c in cles if c not in objet]
    if absentes:
        raise ValueError(f"instantané : clé(s) manquante(s) dans {ou} : {', '.join(absentes)}")


def _liste(objet, ou):
    if not isinstance(objet, list):
        raise ValueError(f"instantané : liste attendue pour {ou}")  # noqa: TRY004 : contrat ValueError
    return objet


def charger_instantane(chemin, *, jeu=JEU_AUTORISE) -> dict:
    """Instantané validé : seul le jeu de réglage, inchangé depuis l'optimisation, est accepté."""
    instantane = json.loads(Path(chemin).read_text(encoding="utf-8"))
    _exiger(instantane, CLES_INSTANTANE, "la racine")
    _exiger(instantane["jeu"], ("nom", "chemin", "sha256"), "jeu")
    if instantane["jeu"]["nom"] != JEU_AUTORISE.name:
        raise ValueError(f"jeu non autorisé : {instantane['jeu']['nom']!r} (seul {JEU_AUTORISE.name} l'est)")
    if instantane["jeu"]["sha256"] != empreinte(jeu):
        raise ValueError("le jeu a changé depuis l'optimisation (sha256 différent)")
    for cle in ("parametres_reference", "parametres_optimises"):
        _exiger(instantane[cle], (), cle)
    for essai in _liste(instantane["essais"], "essais"):
        _exiger(essai, ("numero", "parametres", "score", "faisable"), "essais")
    contenu = json.loads(Path(jeu).read_text(encoding="utf-8"))
    attendus = Counter(q["id"] for q in (contenu["questions"] if isinstance(contenu, dict) else contenu))
    _exiger(instantane["questions"], ("reference", "optimise"), "questions")
    for cote in ("reference", "optimise"):
        details = _liste(instantane["questions"][cote], f"questions.{cote}")
        for detail in details:
            _exiger(detail, CLES_DETAIL, f"questions.{cote}")
        ids = Counter(d["id"] for d in details)
        if ids != attendus or any(n > 1 for n in ids.values()):
            raise ValueError(f"questions.{cote} : les identifiants ne sont pas exactement ceux du jeu, sans doublon")
    return instantane


# --------------------------------------------------------------------------- profil

def statut(succes_reference: bool, succes_optimise: bool) -> str:
    if succes_optimise:
        return "succes_stable" if succes_reference else "gain"
    return "regression" if succes_reference else "echec_persistant"


def profiler(instantane) -> dict:
    optimise = {d["id"]: d for d in instantane["questions"]["optimise"]}
    questions, total, categories = [], dict.fromkeys(STATUTS, 0), {}
    for avant in instantane["questions"]["reference"]:
        apres = optimise[avant["id"]]
        s = statut(avant["succes"], apres["succes"])
        questions.append({"id": avant["id"], "categorie": apres["categorie"], "statut": s,
                          "rang_reference": avant["rang"], "rang_optimise": apres["rang"],
                          "document_attendu": apres["document_attendu"]})
        total[s] += 1
        categories.setdefault(apres["categorie"], dict.fromkeys(STATUTS, 0))[s] += 1
    return {"questions": questions, "total": total, "categories": categories}


# --------------------------------------------------------------------------- ablations

def p_binomial(favorables: int, defavorables: int) -> float:
    """Test des signes exact bilatéral (p = 0,5)."""
    n = favorables + defavorables
    if not n:
        return 1.0
    queue = sum(math.comb(n, i) for i in range(min(favorables, defavorables) + 1))
    return min(1.0, 2 * queue / 2 ** n)


def verdict(favorables, defavorables) -> str:
    p = p_binomial(favorables, defavorables)
    if favorables >= MIN_BASCULES and favorables > defavorables and p < SEUIL_P:
        return "soutenue"
    if not favorables + defavorables or (
            defavorables >= MIN_BASCULES and defavorables > favorables and p < SEUIL_P):
        return "refutee"
    return "indeterminee"


def groupes_ablation(reference, optimise) -> list[dict]:
    """Un groupe par changement. La bascule de cascade emporte ses deux réglages ; cascade désactivée des
    deux côtés, ils sont inertes."""
    modifies = [n for n in optimise if n != "version" and n in reference and reference[n] != optimise[n]]
    bascule = "cascade" in modifies
    active = bool(optimise.get("cascade"))
    groupes = []
    for nom in modifies:
        if nom in REGLAGES_CASCADE and (bascule or not active):
            continue
        noms = [nom]
        if nom == "cascade":
            noms += [n for n in REGLAGES_CASCADE if n in modifies]
        groupes.append({"nom": nom, "parametres": noms,
                        "valeurs": {**optimise, **{n: reference[n] for n in noms}}})
    return groupes


def ablater(instantane, evaluateur) -> list[dict]:
    """favorables : réussies avec l'optimisé, ratées une fois le groupe remis à la référence."""
    optimise = instantane["parametres_optimises"]
    base = {d["id"]: bool(d["succes"]) for d in evaluateur(dict(optimise))}
    ablations = []
    for groupe in groupes_ablation(instantane["parametres_reference"], optimise):
        sans = {d["id"]: bool(d["succes"]) for d in evaluateur(dict(groupe["valeurs"]))}
        if sans.keys() != base.keys():
            raise ValueError(f"ablation {groupe['nom']} : questions différentes d'une évaluation à l'autre")
        favorables = [i for i in base if base[i] and not sans[i]]
        defavorables = [i for i in base if sans[i] and not base[i]]
        ablations.append({"nom": groupe["nom"], "parametres": groupe["parametres"], "favorables": favorables,
                          "defavorables": defavorables, "p": p_binomial(len(favorables), len(defavorables)),
                          "verdict": verdict(len(favorables), len(defavorables))})
    return ablations


def evaluateur_ablation(jeu) -> Callable:
    """Évaluateur réel : il indexe sa propre copie temporaire des corpus."""
    return optim_objectif.evaluateur_reel(jeu).detailler


# --------------------------------------------------------------------------- indice PED-ANOVA

def _etude(optuna, essais):
    """Étude en mémoire. Les réglages de cascade n'existent que dans les essais où elle est active ; les
    paramètres jamais variés sont écartés (PED-ANOVA leur prêterait une importance). Les bornes englobent
    les valeurs observées (la référence peut sortir de l'espace) et sont les mêmes pour tous les essais."""
    bruts = [{n: v for n, v in e["parametres"].items()
              if n == "cascade" or (n in ESPACE and (n not in REGLAGES_CASCADE or e["parametres"].get("cascade")))}
             for e in essais]
    varies = {n for p in bruts for n in p if len({q[n] for q in bruts if n in q}) > 1}
    bruts = [{n: v for n, v in p.items() if n in varies} for p in bruts]
    distributions = {"cascade": optuna.distributions.CategoricalDistribution([False, True])}
    for nom, (genre, bas, haut, log) in ESPACE.items():
        valeurs = [p[nom] for p in bruts if nom in p]
        classe = optuna.distributions.IntDistribution if genre is int else optuna.distributions.FloatDistribution
        distributions[nom] = classe(min([bas, *valeurs]), max([haut, *valeurs]), log=log)
    etude = optuna.create_study(direction="maximize")
    for parametres, essai in zip(bruts, essais):
        etude.add_trial(optuna.trial.create_trial(
            params=parametres, distributions={n: distributions[n] for n in parametres}, value=essai["score"]))
    return etude


def importance(essais) -> dict:
    """Part de chaque paramètre dans l'accès aux meilleurs scores (somme 1). Un indice, pas une preuve."""
    def repli(motif):
        return {"disponible": False, "motif": motif, "valeurs": {}}

    try:
        faisables = [e for e in essais if e["faisable"]]
        if len(faisables) < MIN_ESSAIS:
            return repli(f"{len(faisables)} essai(s) faisable(s), il en faut au moins {MIN_ESSAIS}")
        if len({e["score"] for e in faisables}) < 2:
            return repli("tous les essais faisables ont le même score")
        import optuna

        verbosite = optuna.logging.get_verbosity()
        optuna.logging.set_verbosity(optuna.logging.WARNING)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # API expérimentales, régimes conditionnels peu peuplés
                brutes = optuna.importance.get_param_importances(
                    _etude(optuna, faisables), evaluator=optuna.importance.PedAnovaImportanceEvaluator(),
                    normalize=False)  # normalisé ici : optuna répartit à égalité une importance partout nulle
        finally:
            optuna.logging.set_verbosity(verbosite)
        total = sum(brutes.values())
        if not total > 0:
            return repli("aucun paramètre ne distingue les meilleurs essais")
        return {"disponible": True, "motif": f"PED-ANOVA sur {len(faisables)} essais faisables",
                "valeurs": {nom: float(v / total) for nom, v in brutes.items()}}
    except ImportError:
        return repli("optuna absent")
    except Exception as e:  # noqa: BLE001 : l'indice est facultatif, le rapport doit sortir sans lui
        return repli(f"calcul impossible : {type(e).__name__} : {e}")


# --------------------------------------------------------------------------- hypothèses

def _questions_necessaires(favorables, defavorables, total):
    """Taille d'un jeu qui trancherait si les proportions observées se maintenaient ; None sinon."""
    bascules = favorables + defavorables
    if not bascules or favorables == defavorables:
        return None
    part = max(favorables, defavorables) / bascules
    for m in range(MIN_BASCULES, 1001):
        majorite = math.floor(part * m)
        if majorite > m - majorite and p_binomial(majorite, m - majorite) < SEUIL_P:
            return math.ceil(m * total / bascules)
    return None


def _test_refutation(ablation, total):
    noms = ", ".join(ablation["parametres"])
    f, d = len(ablation["favorables"]), len(ablation["defavorables"])
    protocole = (f"Sur un jeu neuf, jamais utilisé pour le réglage, comparer l'optimisé à l'optimisé avec "
                 f"{noms} remis à la référence.")
    if not f + d:
        return f"{protocole} L'absence d'effet est réfutée dès qu'une question bascule, dans un sens ou l'autre."
    if ablation["verdict"] == "soutenue":
        return (f"{protocole} L'hypothèse est réfutée si, sur au moins {MIN_BASCULES} bascules, les favorables "
                "ne l'emportent pas avec p < 0.05.")
    if ablation["verdict"] == "refutee":
        return (f"{protocole} La réfutation serait renversée par au moins {MIN_BASCULES} bascules majoritairement "
                "favorables avec p < 0.05.")
    besoin = _questions_necessaires(f, d, total)
    taille = (f"Au taux de bascule observé, prévoir environ {besoin} questions." if besoin else
              "Aux proportions observées, aucune taille de jeu raisonnable ne trancherait.")
    return (f"{protocole} Trancher demande au moins {MIN_BASCULES} bascules ; l'hypothèse est réfutée si les "
            f"défavorables égalent ou dépassent les favorables. {taille}")


def generer_hypotheses(ablations, profil) -> list[dict]:
    """Une hypothèse par groupe ablaté : « ce changement aide »."""
    hypotheses, total = [], len(profil["questions"])
    for a in ablations:
        f, d = len(a["favorables"]), len(a["defavorables"])
        touchees = {*a["favorables"], *a["defavorables"]}
        concernees = [q for q in profil["questions"] if q["id"] in touchees]
        enonce = f"Le changement de {', '.join(a['parametres'])} contribue aux succès de l'optimisé : "
        if not touchees:
            enonce += f"le remettre à la référence ne fait basculer aucune des {total} questions."
        else:
            categories = Counter(q["categorie"] for q in concernees)
            principales = ", ".join(f"{c} ({n})" for c, n in
                                    sorted(categories.items(), key=lambda x: (-x[1], str(x[0])))[:3])
            enonce += (f"le remettre à la référence fait perdre {f} question(s) et en fait gagner {d} sur {total} "
                       f"(solde {f - d:+d}, p = {a['p']:.4g}). Catégories touchées : {principales}.")
        hypotheses.append({"enonce": enonce, "parametres": list(a["parametres"]), "verdict": a["verdict"],
                           "p": a["p"], "favorables": f, "defavorables": d,
                           "questions": [q["id"] for q in concernees],
                           "test_refutation": _test_refutation(a, total)})
    return hypotheses


# --------------------------------------------------------------------------- rapport

def rediger(instantane, profil, ablations, hypotheses, indice) -> str:
    tableau = optim_livraison._tableau
    contexte = instantane.get("contexte") or {}
    avant, apres = instantane["parametres_reference"], instantane["parametres_optimises"]
    total = profil["total"]
    lignes = [
        "---", "type: rapport-enquete-causale", f"date: {datetime.now().isoformat(timespec='seconds')}",
        "tags: [laboratoire-ia, rag, enquete-causale]", "---", "", "# Enquête causale", "",
        (f"Jeu : `{instantane['jeu']['nom']}` (sha256 `{instantane['jeu']['sha256'][:12]}`), "
         f"instantané du {instantane['date']}."),
        *(f"{cle} : {contexte[cle]}" for cle in ("branche", "commit", "rapport", "graine") if cle in contexte),
        "",
        *tableau(["Paramètre", "Référence", "Optimisé"],
                 [(n, avant.get(n), apres.get(n)) for n in apres if n != "version" and avant.get(n) != apres[n]]),
        "## Profil par question", "",
        "Succès : document attendu au rang 1 sans abstention ; hors base, abstention.", "",
        *tableau(["Catégorie", *STATUTS],
                 [(c, *(n[s] for s in STATUTS)) for c, n in sorted(profil["categories"].items(), key=str)]
                 + [("total", *(total[s] for s in STATUTS))]),
        *tableau(["Question", "Catégorie", "Statut", "Rang référence", "Rang optimisé", "Document attendu"],
                 [(q["id"], q["categorie"], q["statut"], q["rang_reference"], q["rang_optimise"],
                   q["document_attendu"]) for q in profil["questions"]]),
        "## Ablations", "",
        ("Chaque changement est remis seul à la référence. Favorable : le changement aide la question ; "
         "défavorable : il la dessert."), "",
    ]
    if ablations:
        lignes += tableau(["Groupe", "Favorables", "Défavorables", "p", "Verdict"],
                          [(a["nom"], ", ".join(a["favorables"]) or "aucune",
                            ", ".join(a["defavorables"]) or "aucune", a["p"], a["verdict"]) for a in ablations])
    else:
        lignes += ["Aucun changement actif à ablater.", ""]
    lignes += ["## Hypothèses", ""]
    for i, h in enumerate(hypotheses, 1):
        lignes += [f"### H{i} : {', '.join(h['parametres'])} ({h['verdict']})", "", h["enonce"], "",
                   f"Questions concernées : {', '.join(h['questions']) or 'aucune'}.", "",
                   f"**Test de réfutation :** {h['test_refutation']}", ""]
    if not hypotheses:
        lignes += ["Aucune hypothèse : aucun changement actif.", ""]
    lignes += ["## Indice PED-ANOVA", ""]
    if indice["disponible"]:
        lignes += [f"{indice['motif']}. Indice d'association avec les meilleurs scores, pas une preuve causale.", "",
                   *tableau(["Paramètre", "Importance"],
                            sorted(indice["valeurs"].items(), key=lambda x: (-x[1], x[0])))]
    else:
        lignes += [f"Indisponible : {indice['motif']}.", ""]
    ecart = instantane.get("ecart_rejeu")
    if ecart:
        rejeu = f"- **Écart au rejeu :** l'optimisé rejoué diffère de l'instantané pour {', '.join(ecart)}."
    elif ecart is None:
        rejeu = "- L'optimisé est rejoué pour les ablations : il peut différer de l'instantané (non comparé ici)."
    else:
        rejeu = "- L'optimisé rejoué donne les mêmes succès que l'instantané."
    lignes += [
        "## Limites", "",
        "- Les questions sont celles du jeu de réglage : les effets mesurés sont optimistes.",
        "- Les comparaisons multiples ne sont pas corrigées (un test par groupe, seuil 0.05 chacun).",
        "- L'ablation un à un ignore les interactions entre paramètres.",
        "- Seul le succès est comparé : un gain de rang sous la première place ou de latence n'apparaît pas.",
        rejeu, "",
    ]
    return "\n".join(lignes)


def deposer(texte, dossier, prefixe="enquete-causale", suffixe=".md") -> Path:
    """Écrit le rapport (ou l'export) sans jamais écraser un fichier existant."""
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    nom, i = f"{prefixe}-{datetime.now():%Y%m%d-%H%M%S}", 1
    while True:
        chemin = dossier / f"{nom}{f'-{i}' if i > 1 else ''}{suffixe}"
        try:
            with chemin.open("x", encoding="utf-8", newline="\n") as f:
                f.write(texte)
            return chemin
        except FileExistsError:
            i += 1


# --------------------------------------------------------------------------- échecs persistants

def _nature(detail):
    """(type_erreur, famille) d'un échec de l'optimisé."""
    if not detail["repondable"]:
        return "reponse_hors_base", "hors_base"
    if detail["abstention"]:
        return "abstention_a_tort", "abstention"
    rang = detail["rang"]
    if rang is None:
        return "classement", "absent_du_classement"
    return "classement", "rang_2_3" if rang <= 3 else "rang_au_dela_3"


def exporter_echecs(instantane, profil, dossier) -> Path:
    """Ni question, ni réponse, ni document, ni passage : rien du jeu ne doit nourrir l'entraînement."""
    optimise = {d["id"]: d for d in instantane["questions"]["optimise"]}
    echecs = []
    for q in profil["questions"]:
        if q["statut"] == "echec_persistant":
            type_erreur, famille = _nature(optimise[q["id"]])
            echecs.append({**{c: q[c] for c in ("id", "categorie", "rang_reference", "rang_optimise")},
                           "type_erreur": type_erreur, "famille": famille})
    contenu = {"version": 1, "type": "echecs_persistants", "date": datetime.now().isoformat(timespec="seconds"),
               "jeu": {c: instantane["jeu"][c] for c in ("nom", "sha256")}, "echecs": echecs}
    return deposer(json.dumps(contenu, ensure_ascii=False, indent=2) + "\n", dossier, "echecs", ".json")


# --------------------------------------------------------------------------- point d'entrée

def enqueter(chemin_instantane, *, evaluateur=None, dossier_rapports=None, jeu=JEU_AUTORISE,
             dossier_telemetrie=None) -> Path:
    instantane = charger_instantane(chemin_instantane, jeu=jeu)  # avant tout appel à l'évaluateur
    profil = profiler(instantane)
    evaluateur = evaluateur or evaluateur_ablation(jeu)
    rejeu = []

    def memoriser(parametres):
        details = evaluateur(parametres)
        if not rejeu:  # le premier appel d'ablater est l'optimisé
            rejeu.append(details)
        return details

    ablations = ablater(instantane, memoriser)
    succes = {d["id"]: bool(d["succes"]) for d in instantane["questions"]["optimise"]}
    ecart = sorted(d["id"] for d in rejeu[0] if bool(d["succes"]) != succes.get(d["id"]))
    texte = rediger({**instantane, "ecart_rejeu": ecart}, profil, ablations,
                    generer_hypotheses(ablations, profil), importance(instantane["essais"]))
    rapport = deposer(texte, dossier_rapports or optim_livraison.dossier_rapports_defaut(RACINE))
    if profil["total"]["echec_persistant"]:  # sans échec, rien à transmettre
        exporter_echecs(instantane, profil, dossier_telemetrie or (
            Path(dossier_rapports) / "telemetrie" if dossier_rapports else RACINE / "telemetrie"))
    return rapport


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description="Enquête causale sur une optimisation du RAG (0 token).")
    analyseur.add_argument("instantane", help="instantané JSON écrit par l'optimiseur")
    analyseur.add_argument("--dossier-rapports", help="dossier du rapport Markdown")
    analyseur.add_argument("--dossier-telemetrie", help="dossier des échecs persistants (défaut : telemetrie/)")
    args = analyseur.parse_args(argv)
    try:
        rapport = enqueter(args.instantane, dossier_rapports=args.dossier_rapports,
                           dossier_telemetrie=args.dossier_telemetrie or RACINE / "telemetrie")
    except Exception as e:  # noqa: BLE001 : processus détaché, le motif doit finir dans le journal
        print(f"enquête impossible : {type(e).__name__} : {e} (instantané conservé : {args.instantane})",
              file=sys.stderr)
        return 2
    print(f"rapport d'enquête : {rapport}")
    try:
        Path(args.instantane).unlink()
    except OSError as e:
        print(f"instantané non supprimé : {e}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
