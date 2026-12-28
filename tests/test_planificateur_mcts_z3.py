"""Planificateur HTN, recherche Monte-Carlo et preuve Z3 (v1.73, étape 84) : décomposition, convergence contre une force
brute, arrêts, plafonds, quatre énoncés contre une énumération de tous les ordres, certificat, absence de solveur."""
import asyncio
import concurrent.futures
import dataclasses
import itertools
import json
import math
import os
import random
import statistics
import subprocess
import sys

import pytest

from src import planificateur_mcts_z3 as pm

z3 = pytest.importorskip("z3")
FACTEUR = float(os.environ.get("FACTEUR_LATENCE", "1"))
T, M = pm.TacheAtomique, pm.MethodeHTN
OBJECTIF = (0.4, 0.2, 0.4)


def chercher(domaine, probleme, graine=84, **reglages):
    return pm.PlanificateurMCTSZ3(domaine, graine, **{"seuil_confiance": None, **reglages}).planifier(probleme)


def plan_libre(taches, ordres=(), faits=(), but=(), plafonds=None, recherche=0):
    """Un plan écrit à la main, sans domaine : `ordres` en paires de rangs."""
    etapes = tuple(pm.EtapePlan(str(i), t) for i, t in enumerate(taches))
    probleme = pm.ProblemePlan(["mission"], faits, but, plafonds or pm.Plafonds())
    return pm.GraphePlan(probleme, etapes, tuple((i, j, pm.ORDRE, "") for i, j in ordres), recherche)


@pytest.fixture(scope="module")
def exemple():
    return pm.exemple_livraison()


# ------------------------------------------------------------------------------------------------- décomposition HTN
def test_decomposer_rend_l_arbre_des_possibles_sur_plusieurs_niveaux(exemple):
    arbre = exemple[0].decomposer("livrer_correctif")
    preparer, migrer, _, cloturer = arbre["methodes"][0]["sous_taches"]
    assert [m["nom"] for m in preparer["methodes"]] == ["minimale", "testee", "prudente"]
    assert preparer["methodes"][2]["ordre"] == ((0, 1),) and migrer["methodes"][0]["preconditions"] == ("fenetre",)
    garantir = cloturer["methodes"][0]["sous_taches"][1]
    feuille = garantir["methodes"][1]["sous_taches"][0]
    assert feuille == {"genre": "ATOMIQUE", **dataclasses.asdict(exemple[0].taches["verifier_repli"])}
    assert (preparer["cout_min"], migrer["cout_min"], garantir["cout_min"], arbre["cout_min"]) == (300, 250, 100, 1150)
    assert arbre["confiance_max"] <= migrer["confiance_max"] <= 1 and arbre["realisable"] is True
    with pytest.raises(pm.ErreurPlan, match="tâche inconnue"):
        exemple[0].decomposer("absente")


def test_tache_recursive_marquee_et_tache_sans_fin_signalee():
    domaine = pm.MethodesHTN([T("pas", cout=3)], [
        M("encore", "boucle", ["pas", "boucle"]), M("fini", "boucle"), M("jamais", "puits", ["pas", "puits"])])
    boucle, puits = domaine.decomposer("boucle"), domaine.decomposer("puits")
    assert boucle["methodes"][0]["sous_taches"][1]["recursive"] is True and boucle["cout_min"] == 0
    assert puits["realisable"] is False and puits["cout_min"] is None and "puits" not in domaine.minima
    resultat = chercher(domaine, pm.ProblemePlan(["puits"]))
    assert (resultat.statut, resultat.certificat, resultat.iterations) == (pm.IMPOSSIBLE, None, 0)
    assert pm.planifier_glouton(domaine, pm.ProblemePlan(["puits"]))["issue"] == pm.IMPASSE


def test_arbre_retenu_agrege_faits_cout_latence_et_risque(exemple):
    plan = chercher(*exemple).plan
    racine = plan.arbre()["enfants"][0]
    assert (racine["nom"], racine["methode"]) == ("livrer_correctif", "livraison")
    preparer, migrer, deployer, cloturer = racine["enfants"]
    assert migrer["preconditions"] == ["ancien_schema", "fenetre"] and migrer["retire"] == ["ancien_schema", "fenetre"]
    assert "nouveau_schema" in migrer["postconditions"] and migrer["risque"] == "MODERE" and deployer["risque"] == "ELEVE"
    assert preparer["cout"] == 800 and migrer["latence_ms"] == 20_000
    assert sum(e["cout"] for e in racine["enfants"]) == racine["cout"] == plan.mesures[0] == 2_400
    assert [e["etape"] for e in cloturer["enfants"][:1]] == [plan.etapes.index(plan.etapes[-3]) + 1]


def test_ordre_partiel_garde_seulement_les_ordres_necessaires():
    taches = [T("a", postconditions=["x"], latence_ms=10), T("b", postconditions=["y"], latence_ms=30),
              T("c", ["x", "y"], ["z"], latence_ms=5)]
    domaine = pm.MethodesHTN(taches, [M("m", "but", ["a", "b", "c"], ordre=[(0, 2), (1, 2)]), M("vide", "rien"),
                                      M("m", "suite", ["a", "rien", "b"])])
    plan = chercher(domaine, pm.ProblemePlan(["but"], but=["z"])).plan
    rangs = {e.tache.nom: i for i, e in enumerate(plan.etapes)}
    assert {(i, j) for i, j, genre, _ in plan.liens if genre == pm.ORDRE} == {
        (rangs["a"], rangs["c"]), (rangs["b"], rangs["c"])}
    assert plan.chemin_critique_ms == 35 and plan.mesures[1] == 45
    suite = chercher(domaine, pm.ProblemePlan(["suite"])).plan  # une sous-tâche sans étape transmet l'ordre
    assert [e.tache.nom for e in suite.etapes] == ["a", "b"] and suite.liens == ((0, 1, pm.ORDRE, ""),)
    domaine = pm.MethodesHTN([T("efface", retire=["x"]), T("ecrit", postconditions=["x"]), T("lit", ["x"])],
                             [M("m", "but", ["efface", "ecrit", "lit"], ordre=[(0, 2), (1, 2)])])
    for graine in range(20):  # rien, dans la méthode, ne tient « efface » avant « ecrit » : le graphe l'ajoute
        plan = chercher(domaine, pm.ProblemePlan(["but"]), graine).plan
        assert [e.tache.nom for e in plan.etapes] == ["efface", "ecrit", "lit"] and (0, 1, pm.MENACE, "x") in plan.liens


@pytest.mark.parametrize("fabrique", [
    lambda: M("m", "t", ["a", "b"], ordre=[(0, 1), (1, 0)]),
    lambda: pm.MethodesHTN([T("a")], [M("m", "t", ["absente"])]),
    lambda: pm.MethodesHTN([T("a"), T("a")]),
    lambda: [T("a", risque="NUL"), T("a", cout=-1)],
    lambda: pm.MethodesHTN.lire({"taches": [{"nom": "a", "prix": 1}]}),
], ids=["ordre_cyclique", "sous_tache_inconnue", "doublon", "tache_invalide", "champ_inconnu"])
def test_domaine_mal_forme_refuse(fabrique):
    with pytest.raises(pm.ga.ErreurGraphe):
        fabrique()


# -------------------------------------------------------------------------------------------------- recherche Monte-Carlo
def test_glouton_piege_la_ou_la_recherche_certifie(exemple):
    glouton, resultat = pm.planifier_glouton(*exemple), chercher(*exemple)
    assert glouton["issue"] == pm.IMPASSE and glouton["bloque_sur"] == ["garantir_retour"]
    assert "deployer_direct" in glouton["faites"] and glouton["cout_engage"] == 950  # la production est déjà changée
    assert resultat.statut == pm.CERTIFIE and resultat.optimal and resultat.arret == pm.EPUISE
    assert dict(resultat.certificat.theoremes) == dict.fromkeys(pm.ENONCES, pm.PROUVE)


def test_meme_graine_meme_certificat_et_toute_graine_meme_optimum(exemple):
    premier, second = chercher(*exemple), chercher(*exemple)
    assert premier.certificat.empreinte == second.certificat.empreinte
    assert (premier.iterations, premier.compteurs, premier.blocages) == (
        second.iterations, second.compteurs, second.blocages)
    autres = [chercher(*exemple, graine) for graine in range(30)]
    assert {r.objectif for r in autres} == {premier.objectif} and all(r.optimal for r in autres)
    assert len({r.iterations for r in autres}) > 1  # la graine change bien le chemin


def test_resultat_identique_d_un_processus_a_l_autre():
    code = ("from src import planificateur_mcts_z3 as pm; d, p = pm.exemple_livraison(); "
            "print([pm.PlanificateurMCTSZ3(d, g, seuil_confiance=s).planifier(p).certificat.empreinte "
            "for g in (1, 2) for s in (None, 0.85)])")
    lances = [subprocess.Popen([sys.executable, "-c", code], cwd=pm.RACINE_PROJET, stdout=subprocess.PIPE, text=True,
                               env={**os.environ, "PYTHONHASHSEED": graine}) for graine in ("1", "2")]
    sorties = [lance.communicate(timeout=120)[0] for lance in lances]
    assert sorties[0] == sorties[1] and len(sorties[0]) > 4 * 64


def domaine_au_hasard(graine):
    hasard, faits = random.Random(graine), [f"f{i}" for i in range(6)]

    def tirer(n):
        return hasard.sample(faits, hasard.randint(0, n))

    taches = [T(f"t{i}", tirer(2), tirer(2), tirer(1), hasard.randint(0, 50), hasard.randint(0, 50),
                hasard.choice(list(pm.ECHECS))) for i in range(7)]
    methodes = []
    for c in range(3, -1, -1):
        for m in range(hasard.randint(1, 3)):
            sous = [hasard.choice([t.nom for t in taches] + [f"c{k}" for k in range(c + 1, 4)] * 2)
                    for _ in range(hasard.randint(0, 3))]
            ordre = None if hasard.random() < 0.5 else [
                p for p in itertools.combinations(range(len(sous)), 2) if hasard.random() < 0.4]
            methodes.append(M(f"m{m}", f"c{c}", sous, tirer(1), ordre))
    return pm.MethodesHTN(taches, methodes), pm.ProblemePlan(
        ["c0", "c1"][:hasard.randint(1, 2)], tirer(5), tirer(2),
        pm.Plafonds(hasard.randint(30, 300), hasard.randint(30, 300)))


def meilleur_par_force_brute(domaine, probleme):
    """Tous les plans, sans graine, sans borne et sans le code de la recherche. None : il n'y en a pas."""
    depart = tuple((str(k), nom, frozenset([str(k - 1)] if k else [])) for k, nom in enumerate(probleme.objectifs))
    pile, vus, plafonds, trouves = [(frozenset(probleme.faits), depart, 0, 0, 0)], set(), probleme.plafonds, []
    while pile:
        etat = faits, reseau, cout, latence, risque = pile.pop()
        if etat in vus or cout > plafonds.cout or latence > plafonds.latence_ms:
            continue
        vus.add(etat)
        assert len(vus) < 60_000
        if not reseau and faits.issuperset(probleme.but):
            mesures = cout / plafonds.cout, latence / plafonds.latence_ms, 1 - math.exp(-risque / 1e6)
            trouves.append(sum(p * m for p, m in zip(OBJECTIF, mesures, strict=True)))
        for uid, nom, avant in reseau:
            if avant:
                continue
            if tache := domaine.taches.get(nom):
                if faits.issuperset(tache.preconditions):
                    reste = tuple((u, t, a - {uid}) for u, t, a in reseau if u != uid)
                    c, d, r = tache.mesures
                    pile.append((faits - set(tache.retire) | set(tache.postconditions), reste, cout + c, latence + d,
                                 risque + r))
                continue
            for methode in domaine.methodes[nom]:
                if faits.issuperset(methode.preconditions):
                    n, noms = len(methode.sous_taches), f"{uid}/{methode.nom}."
                    fins = {f"{noms}{k}" for k in range(n) if all(i != k for i, _ in methode.ordre)}
                    sous = tuple((f"{noms}{k}", s, frozenset(f"{noms}{i}" for i, j in methode.ordre if j == k))
                                 for k, s in enumerate(methode.sous_taches))
                    pile.append((faits, sous + tuple(
                        (u, t, a - {uid} | fins if uid in a else a) for u, t, a in reseau if u != uid),
                        cout, latence, risque))
    return min(trouves, default=None)


@pytest.mark.parametrize("graines", [range(225), range(225, 450)], ids=["a", "b"])
def test_optimum_egal_a_la_force_brute(graines):
    trouves = 0
    for graine in graines:
        domaine, probleme = domaine_au_hasard(graine)
        attendu, resultat = meilleur_par_force_brute(domaine, probleme), chercher(domaine, probleme, graine)
        assert resultat.arret == pm.EPUISE, graine
        if attendu is None:
            assert (resultat.statut, resultat.optimal) == (pm.IMPOSSIBLE, False), graine
            continue
        trouves += 1
        assert resultat.statut == pm.CERTIFIE and resultat.optimal, graine
        assert resultat.objectif == pytest.approx(attendu, abs=1e-9), graine
    assert trouves >= 40


def test_etats_voisins_jamais_confondus():
    """Deux états ne se valent que s'ils ont mêmes faits, mêmes tâches, même ordre, et l'un tout au moins aussi bien."""
    suite = [T("c"), T("d")]
    domaine = pm.MethodesHTN([T("a", ["x"]), T("b", postconditions=["x"]), *suite], [
        M("a_puis_b", "but", ["a", "b", "c", "d"], ordre=[(0, 1)]), M("b_puis_a", "but", ["a", "b", "c", "d"], ordre=[(1, 0)])])
    assert all(chercher(domaine, pm.ProblemePlan(["but"]), g).statut == pm.CERTIFIE for g in range(20))
    domaine = pm.MethodesHTN([T("vite", cout=1, risque="CRITIQUE"), T("sur", cout=9), *suite], [
        M("vite", "but", ["vite"]), M("sur", "but", ["sur"]), M("c", "fin", ["c"]), M("d", "fin", ["d"])])
    for graine in range(20):
        prudent = chercher(domaine, pm.ProblemePlan(["but", "fin"]), graine, poids=(0, 0, 1))
        assert prudent.optimal and prudent.plan.etapes[0].tache.nom == "sur"


def test_arret_des_que_le_seuil_de_confiance_est_atteint(exemple):
    resultat, complet = chercher(*exemple, seuil_confiance=0.85), chercher(*exemple)
    assert resultat.arret == pm.CONFIANCE and resultat.statut == pm.CERTIFIE and resultat.optimal is False
    assert resultat.plan.confiance >= 0.85 > complet.plan.confiance and resultat.iterations < complet.iterations
    # le plan sûr coûte plus que l'optimum : la borne ne doit pas l'écarter, quelle que soit la graine
    assert all(chercher(*exemple, g, seuil_confiance=0.85).plan.confiance >= 0.85 for g in range(30))


def test_seuil_inaccessible_le_meilleur_plan_est_rendu_quand_meme(exemple):
    resultat = chercher(*exemple, seuil_confiance=0.99)
    assert (resultat.arret, resultat.statut) == (pm.EPUISE, pm.CERTIFIE) and resultat.plan.confiance < 0.99
    assert resultat.objectif == chercher(*exemple).objectif


def test_iterations_epuisees_aucune_garantie_annoncee(exemple):
    resultat = chercher(*exemple, iterations=1)
    assert (resultat.arret, resultat.iterations, resultat.optimal) == (pm.ITERATIONS, 1, False)
    assert resultat.statut in (pm.CERTIFIE, pm.NON_TROUVE)


def test_aucun_plan_possible_dit_ou_cela_bloque(exemple):
    domaine, probleme = exemple
    sans_fenetre = dataclasses.replace(probleme, faits=("ancien_schema", "depot_propre"))
    resultat = chercher(domaine, sans_fenetre)
    assert resultat.statut == pm.IMPOSSIBLE and resultat.plan is None and resultat.objectif is None
    assert "basculer_base" in resultat.blocages and json.loads(json.dumps(resultat.vers_dict()))["certificat"] is None


def test_recherche_tronquee_ne_conclut_pas():
    domaine = pm.MethodesHTN([T("pas", cout=0), T("fin", ["jamais"])], [
        M("encore", "boucle", ["pas", "boucle", "pas"]), M("fini", "boucle", ["fin"])])
    resultat = chercher(domaine, pm.ProblemePlan(["boucle"]))
    assert resultat.compteurs[pm.TRONQUE] >= 1 and resultat.statut == pm.NON_TROUVE and not resultat.optimal


# ------------------------------------------------------------------------------------------------------ plafonds FinOps
def test_plafonds_de_cout_et_de_latence_tenus_ou_aucun_plan(exemple):
    domaine, probleme = exemple
    vus = set()
    for cout, latence in itertools.product((1_100, 2_399, 2_400, 3_200), (42_999, 43_000, 90_000)):
        resultat = chercher(domaine, dataclasses.replace(probleme, plafonds=pm.Plafonds(cout, latence)))
        vus.add(resultat.statut)
        if resultat.plan:
            assert resultat.plan.mesures[0] <= cout and resultat.plan.mesures[1] <= latence
        else:
            assert resultat.statut == pm.IMPOSSIBLE and resultat.compteurs[pm.HORS_PLAFOND] >= 1
        assert (resultat.plan is not None) == (cout >= 2_400 and latence >= 43_000 or (cout, latence) == (2_399, 90_000))
    assert vus == {pm.CERTIFIE, pm.IMPOSSIBLE}


def test_recherche_payante_s_arrete_a_l_approche_du_plafond(exemple):
    domaine, probleme = exemple
    plafonds = pm.Plafonds(3_200, 90_000, cout_simulation=40)
    resultat = chercher(domaine, dataclasses.replace(probleme, plafonds=plafonds))
    assert resultat.arret == pm.APPROCHE and resultat.depense_recherche == 40 * resultat.iterations > 0
    assert resultat.statut == pm.CERTIFIE and resultat.plan.depense_recherche == resultat.depense_recherche
    total = resultat.plan.mesures[0] + resultat.depense_recherche
    assert total <= 3_200 and total + 40 > 0.95 * 3_200  # le plan reste payable ; une simulation de plus était de trop
    for graine in range(30):  # un plan plus sûr mais plus cher ne passe que si la recherche a laissé de quoi le payer
        plafonds = pm.Plafonds(3_200, 90_000, 25 + 10 * graine, seuil_approche=1)
        tendu = chercher(domaine, dataclasses.replace(probleme, plafonds=plafonds), graine, poids=(0, 0, 1))
        assert tendu.statut in (pm.CERTIFIE, pm.NON_TROUVE), graine
    trop_cher = chercher(domaine, dataclasses.replace(probleme, plafonds=pm.Plafonds(3_200, 90_000, 2_000)))
    assert (trop_cher.arret, trop_cher.iterations, trop_cher.statut) == (pm.APPROCHE, 0, pm.NON_TROUVE)


def test_plafond_lu_dans_une_session_du_gouverneur(exemple):
    from src import gouverneur_budget_agent as gb

    session = gb.BudgetSession(b"k" * 32, gb.ReglagesBudget.creer(1, plafond_jetons=2_500), "plan")
    plafonds = pm.Plafonds.depuis_session(session, latence_ms=90_000)
    assert (plafonds.cout, plafonds.latence_ms) == (2_500, 90_000)
    resultat = chercher(exemple[0], dataclasses.replace(exemple[1], plafonds=plafonds))
    assert resultat.statut == pm.CERTIFIE and resultat.plan.mesures[0] <= 2_500


# ----------------------------------------------------------------------------------------------------------- preuve Z3
def test_cycle_refute_et_nomme():
    certificat = pm.certifier_plan_z3(plan_libre([T("a"), T("b"), T("c"), T("d")], [(0, 1), (1, 2), (2, 1), (2, 3)]))
    assert certificat.statut == pm.REFUSE and certificat.theoremes == {
        pm.SANS_CYCLE: pm.REFUTE, pm.PRECONDITIONS: pm.INDECIS, pm.PLAFONDS: pm.PROUVE, pm.SANS_IMPASSE: pm.REFUTE}
    cycle, impasse = certificat.contre_exemples
    assert sorted(cycle["cycle"]) == ["E2", "E3"]
    assert impasse["faites"] == ["E1"] and impasse["en_attente"] == {"E2": ["E3"], "E3": ["E2"], "E4": ["E3"]}


def test_precondition_fausse_dans_un_seul_ordre_permis():
    """L'ordre a, b, c marche ; rien n'interdit b, a, c, où c n'a plus son fait. Un rejeu simple n'y verrait rien."""
    taches = [T("a", retire=["x"]), T("b", postconditions=["x"]), T("c", ["x"])]
    fragile = pm.certifier_plan_z3(plan_libre(taches, [(0, 2), (1, 2)]))
    assert fragile.theoremes[pm.PRECONDITIONS] == pm.REFUTE and fragile.statut == pm.REFUSE
    exemple = fragile.contre_exemples[0]
    assert (exemple["ordre"], exemple["etape"], exemple["faits_absents"]) == (["E2", "E1"], "E3", ["x"])
    assert pm.certifier_plan_z3(plan_libre(taches, [(0, 1), (1, 2)])).certifie
    but = pm.certifier_plan_z3(plan_libre([T("a", postconditions=["x"])], but=["y"]))
    assert but.contre_exemples[0]["etape"] == "BUT" and but.theoremes[pm.SANS_IMPASSE] == pm.REFUTE


def test_plafond_depasse_refute_recherche_comprise():
    taches = [T("a", cout=60, latence_ms=5), T("b", cout=40, latence_ms=5)]
    juste = plan_libre(taches, plafonds=pm.Plafonds(100, 10))
    assert pm.certifier_plan_z3(juste).certifie
    for plan in (dataclasses.replace(juste, depense_recherche=1), plan_libre(taches, plafonds=pm.Plafonds(100, 9))):
        certificat = pm.certifier_plan_z3(plan)
        assert [n for n, v in certificat.theoremes.items() if v != pm.PROUVE] == [pm.PLAFONDS]
        assert certificat.contre_exemples[0]["cout"] == 100 + plan.depense_recherche


def test_impasse_refutee_par_un_scenario_atteignable():
    """Deux étapes se disputent un verrou que la première prise ne rend pas."""
    taches = [T("a", ["verrou"], ["fait_a"], ["verrou"]), T("b", ["verrou"], ["fait_b"])]
    certificat = pm.certifier_plan_z3(plan_libre(taches, faits=["verrou"], but=["fait_a", "fait_b"]))
    assert certificat.theoremes[pm.SANS_IMPASSE] == pm.REFUTE
    assert certificat.contre_exemples[-1] == {
        "enonce": pm.SANS_IMPASSE, "faites": ["E1"], "en_attente": {"E2": ["verrou"]}}
    assert {pm.simuler_execution(certificat.plan, k)["issue"] for k in range(20)} == {pm.PLAN, pm.IMPASSE}
    assert pm.certifier_plan_z3(plan_libre(taches, [(1, 0)], ["verrou"], ["fait_a", "fait_b"])).certifie


def test_z3_second_verificateur_et_force_brute_d_accord():
    verdicts = {True: pm.PROUVE, False: pm.REFUTE, None: pm.INDECIS}
    refuses = 0
    for graine in range(400):
        hasard, faits = random.Random(graine), ["f0", "f1", "f2"]

        def tirer(n, hasard=hasard, faits=faits):
            return hasard.sample(faits, hasard.randint(0, n))

        n = hasard.randint(1, 4)
        ordres = [(i, j) for i in range(n) for j in range(n) if hasard.random() < (0.45 if i < j else 0.04)]
        plan = plan_libre([T(f"t{i}", tirer(1), tirer(2), tirer(1), hasard.randint(0, 40)) for i in range(n)], ordres,
                          tirer(3), tirer(1), pm.Plafonds(hasard.randint(20, 120)), hasard.randint(0, 20))
        permis = [o for o in itertools.permutations(range(n)) if all(o.index(i) < o.index(j) if i != j else False
                                                                    for i, j in ordres)]

        def bloque(faites, etat, plan=plan, ordres=ordres, n=n):
            pretes = [j for j in range(n) if j not in faites and all(i in faites for i, k in ordres if k == j)
                      and etat.issuperset(plan.etapes[j].tache.preconditions)]
            if not pretes:
                return len(faites) < n or not etat.issuperset(plan.probleme.but)
            return any(bloque(faites | {j}, appliquer(etat, plan.etapes[j].tache)) for j in pretes)

        def reussit(ordre, plan=plan):
            etat = set(plan.probleme.faits)
            for j in ordre:
                if not etat.issuperset(plan.etapes[j].tache.preconditions):
                    return False
                etat = appliquer(etat, plan.etapes[j].tache)
            return etat.issuperset(plan.probleme.but)

        attendu = {pm.SANS_CYCLE: bool(permis), pm.PRECONDITIONS: all(map(reussit, permis)) if permis else None,
                   pm.PLAFONDS: plan.mesures[0] + plan.depense_recherche <= plan.probleme.plafonds.cout,
                   pm.SANS_IMPASSE: not bloque(frozenset(), set(plan.probleme.faits))}
        certificat = pm.certifier_plan_z3(plan)
        assert certificat.theoremes == {nom: verdicts[v] for nom, v in attendu.items()}, graine
        assert pm._Lecture(plan).relire() == attendu, graine
        assert len(certificat.contre_exemples) == list(certificat.theoremes.values()).count(pm.REFUTE), graine
        refuses += not certificat.certifie
    assert 100 < refuses < 390


def appliquer(faits, tache):
    return (set(faits) - set(tache.retire)) | set(tache.postconditions)


def test_texte_smtlib_rejouable_dans_un_solveur_neuf(exemple):
    texte = pm.exporter_smtlib(chercher(*exemple).plan)
    solveur = z3.Solver(ctx=z3.Context())
    solveur.from_string(texte.split("(check-sat-assuming")[0])
    reponses = [str(solveur.check(z3.Bool(f"q_{nom}", solveur.ctx))) for nom in ("ordre", "b", "c", "d")]
    assert reponses == ["sat", "unsat", "unsat", "unsat"] and texte.count("(check-sat-assuming") == 4


def test_doute_ou_desaccord_refuse_le_plan(exemple, monkeypatch):
    plan = chercher(*exemple).plan
    avis = pm._Lecture(plan).relire()
    monkeypatch.setattr(pm._Lecture, "relire", lambda self: {**avis, pm.SANS_IMPASSE: False})
    certificat = pm.certifier_plan_z3(plan)
    assert certificat.theoremes[pm.SANS_IMPASSE] == pm.DIVERGENCE and certificat.statut == pm.REFUSE
    monkeypatch.undo()
    monkeypatch.setattr(pm._Lecture, "temoin", lambda *_: None)  # le modèle de Z3, rejoué, ne montre aucune faute
    assert pm.certifier_plan_z3(plan_libre([T("a", ["x"])])).theoremes[pm.PRECONDITIONS] == pm.DIVERGENCE
    monkeypatch.undo()
    monkeypatch.setattr(pm, "_prouver", lambda *_: ({**dict.fromkeys(pm.ENONCES, pm.PROUVE), pm.PLAFONDS: pm.INDECIS}, []))
    assert pm.certifier_plan_z3(plan).statut == pm.REFUSE


def test_contrat_un_statut_usurpe_ne_sort_pas(exemple, monkeypatch):
    from src.contrats_invariants import ViolationContratErreur

    vrai = chercher(*exemple).certificat
    for faux in ({"theoremes": {**vrai.theoremes, pm.SANS_IMPASSE: pm.REFUTE}}, {"moteur": "python"}, {"theoremes": {}}):
        usurpe = dataclasses.replace(vrai, **faux)
        assert vrai.certifie and usurpe.statut == pm.CERTIFIE and not usurpe.certifie
        monkeypatch.setattr(pm, "certifier_plan_z3", lambda *_, rendu=usurpe: rendu)
        with pytest.raises(ViolationContratErreur, match="certifie_seulement_par_z3"):
            chercher(*exemple)


def test_plan_long_prouve_et_plan_trop_long_refuse():
    def verrous(n):
        """n sections critiques sur un seul verrou : tout l'ordre vient des menaces."""
        etapes = [T(f"{geste}_{i}", [avant], [apres], [avant]) for i in range(n) for geste, avant, apres in (
            ("prendre", "libre", f"tenu_{i}"), ("rendre", f"tenu_{i}", "libre"))]
        domaine = pm.MethodesHTN(etapes)
        return domaine, pm.ProblemePlan([t.nom for t in etapes], ["libre"], ["libre"])

    resultat = chercher(*verrous(20))
    assert resultat.statut == pm.CERTIFIE and len(resultat.plan.etapes) == 40
    sans_menace = tuple(lien for lien in resultat.plan.liens if lien[2] == pm.CAUSE and lien[3] != "libre")
    assert pm.certifier_plan_z3(dataclasses.replace(resultat.plan, liens=sans_menace)).statut == pm.REFUSE
    assert chercher(*verrous(33)).compteurs == {pm.TRONQUE: 1}
    with pytest.raises(pm.ErreurPlan, match="64 étapes"):
        plan_libre([T(f"t{i}") for i in range(65)])


def test_quatre_fils_ensemble_memes_certificats(exemple):
    attendus = [chercher(*exemple, graine).certificat.empreinte for graine in range(16)]
    with concurrent.futures.ThreadPoolExecutor(4) as fils:
        obtenus = list(fils.map(lambda graine: chercher(*exemple, graine).certificat.empreinte, range(16)))
    assert obtenus == attendus


# ---------------------------------------------------------------------------------------------------------- certificat
def test_certificat_relu_et_toute_alteration_vue(exemple):
    domaine, scelle = exemple[0], chercher(*exemple).certificat.vers_dict()
    texte = json.dumps(scelle)
    assert pm.verifier_certificat(texte, domaine) == {
        "valide": True, "certifie": True, "statut": pm.CERTIFIE, "motifs": []}
    assert len(scelle["empreinte"]) == 64 and scelle["plan"]["domaine"] == domaine.empreinte
    for chemin, valeur in [(("statut",), pm.REFUSE), (("smtlib_sha256",), "0" * 64), (("moteur",), "python"),
                           (("theoremes", pm.PLAFONDS), pm.REFUTE), (("plan", "etapes", 0, "tache", "cout"), 1),
                           (("plan", "liens", 0, 2), pm.MENACE), (("plan", "probleme", "plafonds", "cout"), 9_999)]:
        altere = json.loads(texte)
        cible = altere
        for cle in chemin[:-1]:
            cible = cible[cle]
        cible[chemin[-1]] = valeur
        controle = pm.verifier_certificat(altere, domaine)
        assert not controle["valide"] and not controle["certifie"] and "EMPREINTE_DIFFERENTE" in controle["motifs"], chemin
    for champ, valeur, motif in (("theoremes", {**scelle["theoremes"], pm.PLAFONDS: pm.INDECIS}, "PREUVE_DIFFERENTE"),
                                 ("statut", pm.REFUSE, "PREUVE_DIFFERENTE"), ("smtlib_sha256", "0" * 64, "ENONCE_DIFFERENT")):
        rescelle = {**scelle, champ: valeur}  # empreinte recalculée par le faussaire : la preuve refaite le dément
        corps = {nom: v for nom, v in rescelle.items() if nom not in ("empreinte", "duree_ms", "contre_exemples")}
        rescelle["empreinte"] = pm.tc._sha256(pm.tc._canonique(corps))
        assert pm.verifier_certificat(rescelle, domaine)["motifs"] == [motif]
    for brut in ({}, "pas du JSON", {**scelle, "plan": {"etapes": []}}, [1]):
        assert pm.verifier_certificat(brut)["motifs"][0].startswith("FORMAT_INVALIDE")


def test_certificat_refait_sur_un_plan_infidele_au_domaine(exemple):
    """Qui change un coût et recalcule tout obtient un certificat cohérent : seul le domaine le confond."""
    plan = chercher(*exemple).plan
    premiere = plan.etapes[0]
    moins_cher = dataclasses.replace(premiere, tache=dataclasses.replace(premiere.tache, cout=0))
    faux = pm.certifier_plan_z3(dataclasses.replace(plan, etapes=(moins_cher, *plan.etapes[1:]))).vers_dict()
    assert pm.verifier_certificat(faux)["certifie"] is True
    assert pm.verifier_certificat(faux, exemple[0])["motifs"] == ["PLAN_HORS_DOMAINE"]
    domaine = pm.MethodesHTN([T("a", postconditions=["x"]), T("b", ["x"])], [
        M("suite", "but", ["a", "b"]), M("libre", "but", ["a", "b"], ordre=[]), M("si_y", "but", ["a"], ["y"])])
    for objectif, but, decisions, motif in (
            ("but", "x", [("0", "suite"), ("0/suite.1", "")], "précède"),
            ("but", "x", [("0", "libre"), ("0/libre.1", "")], "préconditions absentes"),
            ("but", "x", [("0", "si_y"), ("0/si_y.0", "")], "inapplicable"),
            ("but", "x", [("0", "suite"), ("0/suite.0", "")], "restent à faire"),
            ("a", "z", [("0", "")], "but n'est pas atteint"), ("a", "x", [("0", ""), ("0", "")], "sans objet")):
        with pytest.raises(pm.ErreurPlan, match=motif):
            domaine.rejouer(pm.ProblemePlan([objectif], but=[but]), decisions)


# --------------------------------------------------------------------------------------------------- sans z3-solver
def test_sans_z3_le_plan_est_verifie_mais_jamais_certifie(exemple, monkeypatch):
    avec = chercher(*exemple)
    monkeypatch.setitem(sys.modules, "z3", None)  # `import z3` lève ImportError
    sans = chercher(*exemple)
    assert sans.plan == avec.plan and sans.optimal and sans.statut == pm.SANS_Z3 != pm.CERTIFIE
    assert sans.certificat.moteur == "python" and sans.certificat.certifie is False
    assert pm.verifier_certificat(sans.certificat, exemple[0]) == {
        "valide": True, "certifie": False, "statut": pm.SANS_Z3, "motifs": []}
    assert pm.verifier_certificat(avec.certificat)["motifs"] == ["MOTEUR_DIFFERENT"]  # preuve non refaite : refus
    casse = pm.certifier_plan_z3(plan_libre([T("a"), T("b")], [(0, 1), (1, 0)]))
    assert casse.statut == pm.REFUSE and sorted(casse.contre_exemples[0]["cycle"]) == ["E1", "E2"]


# ------------------------------------------------------------------------------------- exécution, trace, outil, durée
def test_trace_causale_mermaid_et_executions_au_hasard(exemple):
    plan = chercher(*exemple).plan
    trace = {ligne["tache"]: ligne for ligne in plan.trace_causale()}
    assert trace["compiler_artefact"]["faits_exiges"] == {"depot_propre": "DEPART"}
    assert trace["compiler_artefact"]["parce_que"] == ["livrer_correctif par livraison", "preparer par testee"]
    assert trace["signer_livraison"]["faits_exiges"]["retour_possible"] == trace["verifier_repli"]["etape"]
    assert trace["signer_livraison"]["sert_a"] == ["BUT"] and trace["creer_replique"]["avant"] == ["E5 (détruit ancien_schema)"]
    mermaid = plan.vers_mermaid()
    assert mermaid.startswith("flowchart LR\n") and mermaid.count("\n") == 2 + len(plan.etapes) + len(plan.liens)
    executions = [pm.simuler_execution(plan, k) for k in range(200)]
    assert {e["issue"] for e in executions} == {pm.PLAN} and len({tuple(e["ordre"]) for e in executions}) > 1
    assert pm.GraphePlan.lire(json.loads(json.dumps(plan.vers_dict()))) == plan


def test_outil_mcp_de_l_exemple_au_certificat_relu():
    usine = pytest.importorskip("src.mcp_usine_gnj")
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 45
    assert usine.OUTILS[-1] == "planifier_mission_certifiee" not in usine.OPERATIONS_STYMPHALE
    assert pm.VERSION == usine.VERSION == "1.73" and "v1.73" in usine.serveur.instructions
    assert "45 outils" in usine.__doc__ and "planifier_mission_certifiee" in usine.__doc__
    assert "planifier_mission_certifiee" in usine.serveur.instructions
    assert all(f"`{mode}`" in outils["planifier_mission_certifiee"].description for mode in pm.MODES)

    def appeler(mode, contenu):
        return json.loads(usine.planifier_mission_certifiee(mode, contenu))

    contenu = appeler("exemple", {})
    resultat = appeler("planifier", {**contenu, "seuil_confiance": None, "graine": 7})
    assert resultat["statut"] == pm.CERTIFIE and resultat["optimal"] and resultat["cout"] == 2_400
    relu = appeler("verifier", {"certificat": resultat["certificat"], "domaine": contenu["domaine"]})
    assert relu["certifie"] is True
    assert appeler("decomposer", {"domaine": contenu["domaine"], "objectif": "deployer"})["cout_min"] == 200
    refus = [("x", {}), ("planifier", {}), ("planifier", {**contenu, "iterations": 10**9}), ("exemple", {"a": 1}),
             ("planifier", {**contenu, "objectifs": ["absent"]}), ("planifier", {**contenu, "plafonds": {"euros": 1}}),
             ("planifier", {**contenu, "faits": "tout"}), ("planifier", {"domaine": contenu["domaine"]}),
             ("planifier", {**contenu, "poids": [0, 0, 0]}), ("decomposer", {"domaine": contenu["domaine"]})]
    for mode, brut in refus:
        with pytest.raises(usine.ToolError):
            usine.planifier_mission_certifiee(mode, brut)


def test_p50_sous_15_ms_par_planification_preuve_comprise(exemple):
    chercher(*exemple)  # premier contexte Z3
    durees = [chercher(*exemple, graine).duree_ms for graine in range(40)]
    assert statistics.median(durees) < 15 * FACTEUR


def test_demonstration_en_ligne_de_commande(tmp_path, capsys):
    chemin = tmp_path / "plan.mmd"
    assert pm.main(["--repetitions", "3", "--mermaid", str(chemin)]) == 0
    sortie = capsys.readouterr().out
    assert "Glouton : IMPASSE" in sortie and sortie.count("PLAN_CERTIFIE_Z3") == 2 and "impasses : 0" in sortie
    assert "optimal, espace vu en entier" in sortie and "SEUIL_CONFIANCE" in sortie
    assert chemin.read_text(encoding="utf-8").startswith("flowchart LR")
    assert pm.main(["--json", "--repetitions", "1"]) == 0 and json.loads(capsys.readouterr().out)["conforme"] is True
    assert pm.main(["--graine", "-1"]) == 2
