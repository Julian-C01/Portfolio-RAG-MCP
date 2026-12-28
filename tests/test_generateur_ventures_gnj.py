"""Générateur de ventures GNJ (étape 101) : mémoire entre vagues, plans sous anticorps, retours réels et cockpit."""

from __future__ import annotations

import http.client
import json
import re
import threading

import pytest

from src import colisee_economique_10m as ce
from src import generateur_ventures_gnj as gv
from src import observatoire_venture_100 as ov
from src import tribunal_colisee_z3 as tz

VIES = 20_000
NEUF = {"capital_initial": 100.0, "capital_restant": 100.0}


def _anticorps(cac=300_000, tokens=500_000, reserve=30_000_000):
    return [{"code": code, "valeur": valeur} for code, valeur in (
        (tz.CAC, cac), (tz.TOKENS, tokens), (tz.RESERVE, reserve))]


@pytest.fixture(scope="module")
def tribunal():
    return tz.TribunalColiseeZ3()


@pytest.fixture(scope="module")
def vague(tribunal):
    bilan = ce.ColiseeEconomique10M().simuler(VIES, 4, graine=42, durcissement_cygne=0.005)
    return bilan, tribunal.extraire_anticorps_economiques(bilan)["anticorps"]


@pytest.fixture(scope="module")
def memoire(vague):
    generateur = gv.GenerateurVenturesGNJ()
    for _ in range(5):
        generateur.apprendre_vague(*vague)
    return generateur.exporter()


@pytest.fixture
def generateur(memoire):
    return gv.GenerateurVenturesGNJ(memoire)


@pytest.fixture
def observatoire(tmp_path):
    neuf = ov.ObservatoireVenture100(tmp_path / "venture")
    neuf.lancer_vague_evolutionnaire(VIES, 4, 42)
    return neuf


def _approuver_un_plan(observatoire):
    """Premier plan d'un lot de trois, mené jusqu'à l'approbation par le chemin normal."""
    plan = observatoire.generer_propositions_autonomes()["propositions"][0]
    verdict = observatoire.soumettre_proposition_live(plan)
    if verdict["statut"] == tz.ATTENTE:
        verdict = observatoire.approuver_hitl(verdict["id_demande"])
    assert verdict["statut"] == tz.APPROUVE
    return plan


# --- Mémoire génétique ----------------------------------------------------------------------------------------------

def test_progression_cumulative_entre_vagues(memoire):
    """La même vague rejouée cinq fois : seule la mémoire peut expliquer le progrès."""
    historique = memoire["historique"]
    references = [progres["moyenne_reference"] for progres in historique]
    assert [progres["vague"] for progres in historique] == [1, 2, 3, 4, 5]
    assert references == sorted(references) and references[-1] > references[0]
    assert historique[-1]["moyenne_controle"] > historique[0]["moyenne_controle"]  # sur des vies jamais triées


def test_reinjection_bat_un_depart_de_zero(vague, memoire):
    """À hasard égal, partir des champions passés donne de meilleurs génomes que les oublier."""
    amnesique = gv.GenerateurVenturesGNJ({**memoire, "champions": []})
    seul = amnesique.apprendre_vague(*vague)
    ensemble = gv.GenerateurVenturesGNJ(memoire).apprendre_vague(*vague)
    assert ensemble["moyenne_reference"] > seul["moyenne_reference"]


def test_aucune_niche_ne_recule(vague, memoire):
    def tetes(champions):
        return {niche: max(c["capital_reference"] for c in champions if c["niche"] == niche)
                for niche in {c["niche"] for c in champions}}
    apres = gv.GenerateurVenturesGNJ(memoire)
    apres.apprendre_vague(*vague)
    nouvelles = tetes(apres.champions_persistants)
    assert all(nouvelles[niche] >= capital for niche, capital in tetes(memoire["champions"]).items())


def test_champions_rentables_et_bornes_par_niche(generateur):
    champions = generateur.champions_persistants
    niches = [champion["niche"] for champion in champions]
    assert champions and max(map(niches.count, niches)) <= gv.CHAMPIONS_PAR_NICHE
    assert all(champion["capital_reference"] > ce.CAPITAL for champion in champions)
    assert len({gv._genome(champion) for champion in champions}) == len(champions)


def test_evoluer_ne_change_pas_la_memoire(vague, generateur, memoire):
    assert generateur.evoluer(vague[0]) == generateur.evoluer(vague[0])
    assert generateur.exporter() == memoire


def test_memoire_exportee_puis_relue(vague, memoire):
    copie = gv.GenerateurVenturesGNJ(json.loads(json.dumps(memoire)))
    assert copie.exporter() == memoire
    assert copie.apprendre_vague(*vague) == gv.GenerateurVenturesGNJ(memoire).apprendre_vague(*vague)


def test_memoire_isolee_de_ses_copies(generateur, memoire):
    generateur.champions_persistants[0]["niche"] = "autre"
    generateur.exporter()["champions"].clear()
    assert generateur.exporter() == memoire


@pytest.mark.parametrize("mauvaise", [{}, {"schema": "autre"}, []])
def test_memoire_illisible_refusee(mauvaise):
    with pytest.raises(gv.ErreurGenerateur, match="illisible"):
        gv.GenerateurVenturesGNJ(mauvaise)


def test_genome_invalide_refuse(vague):
    strategie = vague[0]["strategies_survivantes"][0]
    for defaut in ({"niche": "inconnue"}, {"panier_moyen": 1e9}, {"taux_conversion": None}):
        with pytest.raises(gv.ErreurGenerateur, match="génome"):
            gv._genome({**strategie, **defaut})


# --- Propositions ---------------------------------------------------------------------------------------------------

def test_trois_plans_sur_trois_verticales(vague, generateur, tribunal):
    plans = generateur.generer_propositions_autonomes(*vague, 100.0)
    assert len(plans) == 3 == len({plan["verticale"] for plan in plans})
    for plan in plans:
        assert plan["verticale"] in gv.VERTICALES and plan["titre"] and plan["description"]
        assert len(plan["etapes_execution"]) >= 4 and all(isinstance(etape, str) for etape in plan["etapes_execution"])
        assert plan["clients_attendus"] >= 1 and plan["panier_moyen_eur"] > 0
        assert 0 < plan["score_fit_genetique"] <= 1 and plan["cout_tokens_estime"] == plan["cout_tokens_eur"]
        assert tribunal.verifier_proposition_venture_z3(plan, NEUF)["statut"] in (tz.APPROUVE, tz.ATTENTE)


def test_verticales_et_catalogue_coherents():
    assert set(gv.VERTICALES) == {"revise_sup_edtech", "vitrines_locales_pme", "coffre_fort_ia_local", "micro_outils_b2b"}
    assert {offre["verticale"] for offre in gv.CATALOGUE.values()} == set(gv.VERTICALES)
    assert {niche for _, affinites in gv.VERTICALES.values() for niche in affinites} == set(gv._RANG_NICHE)


@pytest.mark.parametrize("seuils", [(300_000, 500_000, 30_000_000), (20_000, 5_000, 30_000_000),
                                    (1_000, 1_000, 90_000_000), (0, 0, 30_000_000)])
def test_les_huit_offres_respectent_les_anticorps(vague, tribunal, seuils):
    plans = gv.GenerateurVenturesGNJ().generer_propositions_autonomes(vague[0], _anticorps(*seuils), 100.0, 8)
    assert len({plan["id"] for plan in plans}) == 8
    for plan in plans:
        assert tz.relever_infractions(plan) == []
        lu = tz._lire_action(plan)
        assert lu["montant"] * tz.EURO <= seuils[0] * lu["revenu"] and lu["tokens"] * tz.EURO <= seuils[1] * lu["revenu"]
        depense = lu["montant"] + lu["tokens"]
        assert depense == 0 or depense + lu["stripe"] <= lu["revenu"]
        assert tz.CAPITAL_MAX - depense >= seuils[2]


@pytest.mark.parametrize("capital", [100.0, 88.5, 76.0, 75.0, 40.0])
def test_un_lot_entier_reste_au_dessus_du_plancher(vague, generateur, capital):
    plans = generateur.generer_propositions_autonomes(*vague, capital, 8)
    depense = sum(plan["montant_eur"] + plan["cout_tokens_eur"] for plan in plans)
    assert depense <= max(0.0, capital - tz.PLANCHER_EUR)
    if capital <= tz.PLANCHER_EUR:
        assert depense == 0 and all("Ne rien acheter" in " ".join(plan["etapes_execution"]) for plan in plans)


def test_anticorps_passes_reinjectes(vague):
    """Une vague passée plus sévère que la vague en vigueur continue de brider les plans."""
    generateur = gv.GenerateurVenturesGNJ()
    libre = generateur.generer_propositions_autonomes(vague[0], _anticorps(), 100.0, 1)[0]
    generateur = gv.GenerateurVenturesGNJ()
    generateur.integrer([], _anticorps(cac=10_000))
    bride = generateur.generer_propositions_autonomes(vague[0], _anticorps(), 100.0, 1)[0]
    assert libre["montant_eur"] > bride["montant_eur"]
    assert bride["montant_eur"] <= 0.01 * bride["clients_attendus"] * bride["panier_moyen_eur"]


def test_les_offres_tournent_d_un_lot_a_l_autre(vague, generateur):
    premier, second = (generateur.generer_propositions_autonomes(*vague, 100.0) for _ in range(2))
    assert [plan["verticale"] for plan in premier] == [plan["verticale"] for plan in second]
    assert not {plan["titre"] for plan in premier} & {plan["titre"] for plan in second}


def test_demandes_de_generation_refusees(vague, generateur, memoire):
    bilan, anticorps = vague
    for arguments in ((bilan, anticorps, 100.0, 0), (bilan, anticorps, 100.0, 9), (bilan, anticorps, 100.0, True),
                      (bilan, anticorps, 100.01), (bilan, anticorps, float("nan")), (bilan, [], 100.0), ({}, anticorps, 100.0)):
        with pytest.raises(ValueError):
            generateur.generer_propositions_autonomes(*arguments)
    with pytest.raises(gv.ErreurGenerateur, match="aucun génome"):
        gv.GenerateurVenturesGNJ().generer_propositions_autonomes({"strategies_survivantes": []}, anticorps, 100.0)
    assert generateur.exporter() == memoire


def test_vieux_plans_oublies_sauf_les_approuves(vague, generateur):
    garde = generateur.generer_propositions_autonomes(*vague, 100.0, 1)[0]
    assert generateur.noter_verdict(garde, tz.APPROUVE)
    for _ in range(10):
        generateur.generer_propositions_autonomes(*vague, 100.0, 8)
    assert len(generateur.exporter()["plans"]) == gv.MAX_PLANS + 1 and generateur.est_approuve(garde["id"])


# --- Retours réels --------------------------------------------------------------------------------------------------

def test_retour_reel_modifie_la_confiance(vague, generateur):
    plan = generateur.generer_propositions_autonomes(*vague, 100.0)[0]
    echec = generateur.enregistrer_retour_reel(plan["id"], 0, 0, "aucune réponse")
    assert (echec["confiance_avant"], echec["retours"]) == (0.5, 1) and echec["confiance"] < 0.5
    assert echec["facteur_clients"] < 1
    succes = generateur.enregistrer_retour_reel(plan["id"], 3 * plan["panier_moyen_eur"], 3)  # remplace le premier
    assert succes["retours"] == 1 and succes["confiance"] > 0.5 and succes["facteur_clients"] > 1
    autres = [v for v in gv.VERTICALES if v != plan["verticale"]]
    assert all(generateur.calibration(verticale)["confiance"] == 0.5 for verticale in autres)


def test_des_echecs_repetes_changent_la_priorite(vague, generateur):
    tete = generateur.generer_propositions_autonomes(*vague, 100.0)[0]
    avant = tete["verticale"]
    for _ in range(6):
        for plan in generateur.generer_propositions_autonomes(*vague, 100.0, 8):
            if plan["verticale"] == avant:
                generateur.enregistrer_retour_reel(plan["id"], 0, 0)
    assert avant not in {plan["verticale"] for plan in generateur.generer_propositions_autonomes(*vague, 100.0)}


def test_un_panier_reel_plus_bas_corrige_le_prix(vague, generateur):
    plan = generateur.generer_propositions_autonomes(*vague, 100.0, 1)[0]
    retour = generateur.enregistrer_retour_reel(plan["id"], 2 * plan["panier_moyen_eur"], 4)  # moitié prix
    assert retour["facteur_panier"] < 1


def test_retours_excellents_sans_effet_sur_z3(vague, generateur, tribunal):
    """Même dopé par des retours hors norme, un plan reste sous les anticorps et le plancher."""
    for plan in generateur.generer_propositions_autonomes(*vague, 100.0, 8):
        generateur.enregistrer_retour_reel(plan["id"], 900_000, 500)
    plans = generateur.generer_propositions_autonomes(*vague, 100.0)
    assert sum(plan["montant_eur"] + plan["cout_tokens_eur"] for plan in plans) <= 25
    assert all(tribunal.verifier_proposition_venture_z3(p, NEUF)["statut"] in (tz.APPROUVE, tz.ATTENTE) for p in plans)


@pytest.mark.parametrize(("revenu", "clients", "notes"), [
    (-1, 1, ""), (float("nan"), 1, ""), ("12", 1, ""), (True, 1, ""), (10, -1, ""), (10, 1.5, ""), (10, True, ""),
    (10, 0, ""), (10, 1, "x" * 501), (10, 1, None)])
def test_retour_illisible_refuse(vague, generateur, revenu, clients, notes):
    plan = generateur.generer_propositions_autonomes(*vague, 100.0, 1)[0]
    avant = generateur.exporter()
    with pytest.raises(ValueError):
        generateur.enregistrer_retour_reel(plan["id"], revenu, clients, notes)
    assert generateur.exporter() == avant


def test_retour_sur_plan_inconnu_refuse(generateur):
    for inconnu in ("plan-0-rien", "", None, ["x"]):
        with pytest.raises(gv.ErreurGenerateur, match="plan inconnu"):
            generateur.enregistrer_retour_reel(inconnu, 10, 1)


# --- Observatoire : tribunal, file humaine, état scellé -------------------------------------------------------------

def test_generer_n_engage_rien(observatoire):
    avant = observatoire.etat()
    recu = observatoire.generer_propositions_autonomes()
    vue = observatoire.etat()
    assert len(recu["propositions"]) == 3 and recu["capital_libre"] == 100.0
    assert vue["capital_restant"] == 100.0 and vue["sceau_livre"] == avant["sceau_livre"]
    assert vue["demandes_hitl_en_attente"] == []
    assert vue["journal_decisions_sha256"][-1]["genre"] == "PLANS"
    assert [plan["statut"] for plan in vue["generateur"]["dernier_lot"]] == [gv.PROPOSE] * 3


def test_plan_au_dela_de_10_eur_attend_l_humain(observatoire, monkeypatch):
    for cle, offre in gv.CATALOGUE.items():
        monkeypatch.setitem(gv.CATALOGUE, cle, {**offre, "budget": 14.0, "panier": (290, 690)})
    plan = observatoire.generer_propositions_autonomes(1)["propositions"][0]
    assert plan["montant_eur"] > 10
    verdict = observatoire.soumettre_proposition_live(plan)
    assert verdict["statut"] == tz.ATTENTE and observatoire.etat()["capital_restant"] == 100.0
    assert observatoire.etat()["generateur"]["dernier_lot"][0]["statut"] == tz.ATTENTE
    with pytest.raises(ov.ConflitObservatoire, match="pas été approuvé"):
        observatoire.enregistrer_retour_reel(plan["id"], 290, 1)
    libre = observatoire.generer_propositions_autonomes(1)["capital_libre"]  # la demande en attente est déduite
    assert libre == pytest.approx(100 - plan["montant_eur"] - plan["cout_tokens_eur"], abs=1e-6)
    assert observatoire.approuver_hitl(verdict["id_demande"])["statut"] == tz.APPROUVE
    assert observatoire.enregistrer_retour_reel(plan["id"], 290, 1)["retours"] == 1


def test_plan_rejete_par_l_humain(observatoire, monkeypatch):
    for cle, offre in gv.CATALOGUE.items():
        monkeypatch.setitem(gv.CATALOGUE, cle, {**offre, "budget": 14.0, "panier": (290, 690)})
    plan = observatoire.generer_propositions_autonomes(1)["propositions"][0]
    observatoire.rejeter_hitl(observatoire.soumettre_proposition_live(plan)["id_demande"])
    assert observatoire.etat()["generateur"]["dernier_lot"][0]["statut"] == ov.REJETEE
    with pytest.raises(ov.ConflitObservatoire):
        observatoire.enregistrer_retour_reel(plan["id"], 290, 1)


def test_un_lot_entier_passe_sans_arret_d_urgence(observatoire):
    for plan in observatoire.generer_propositions_autonomes(8)["propositions"]:
        verdict = observatoire.soumettre_proposition_live(plan)
        if verdict["statut"] == tz.ATTENTE:
            verdict = observatoire.approuver_hitl(verdict["id_demande"])
        assert verdict["statut"] == tz.APPROUVE
    vue = observatoire.etat()
    assert vue["capital_restant"] >= 75 and not vue["arret_urgence_actif"]
    assert len(vue["generateur"]["plans_approuves"]) == 8


def test_retour_reel_sans_effet_sur_l_argent(observatoire):
    plan = _approuver_un_plan(observatoire)
    avant = observatoire.etat()
    retour = observatoire.enregistrer_retour_reel(plan["id"], 500, 2, "deux ventes")
    vue = observatoire.etat()
    assert retour["confiance"] > retour["confiance_avant"]
    for champ in ("capital_restant", "revenus_generes", "depenses_totales", "sceau_livre", "anticorps_actifs", "protocole_z3"):
        assert vue[champ] == avant[champ]
    assert vue["journal_decisions_sha256"][-1]["genre"] == "RETOUR_REEL"
    assert observatoire.verifier_integrite()["valide"]


def test_plan_modifie_n_est_pas_suivi(observatoire):
    """Une proposition retouchée sous le nom d'un plan est jugée, mais ne compte pas comme ce plan."""
    plan = observatoire.generer_propositions_autonomes()["propositions"][0]
    observatoire.soumettre_proposition_live({**plan, "montant_eur": 0, "titre": "autre chose"})
    with pytest.raises(ov.ConflitObservatoire):
        observatoire.enregistrer_retour_reel(plan["id"], 100, 1)


def test_tokens_caches_refuses(observatoire):
    """`cout_tokens_estime` seul laisserait le tribunal juger des tokens gratuits."""
    plan = observatoire.generer_propositions_autonomes()["propositions"][0]
    for altere in ({**plan, "cout_tokens_eur": 0}, {n: v for n, v in plan.items() if n != "cout_tokens_eur"}):
        with pytest.raises(ov.ErreurObservatoire, match="cout_tokens_estime"):
            observatoire.soumettre_proposition_live(altere)


def test_arret_d_urgence_bloque_les_plans(observatoire):
    plan = observatoire.generer_propositions_autonomes()["propositions"][0]
    observatoire.declencher_arret_urgence()
    assert observatoire.soumettre_proposition_live(plan)["statut"] == ov.BLOQUE
    assert observatoire.etat()["capital_restant"] == 100.0


def test_memoire_durable_et_cumulee(tmp_path):
    premier = ov.ObservatoireVenture100(tmp_path)
    vague = premier.lancer_vague_evolutionnaire(VIES, 4, 42)
    plan = _approuver_un_plan(premier)
    premier.enregistrer_retour_reel(plan["id"], 0, 0)
    second = ov.ObservatoireVenture100(tmp_path)
    assert second.etat()["generateur"] == premier.etat()["generateur"]
    suite = second.lancer_vague_evolutionnaire(VIES, 4, 42)
    assert (vague["memoire_genetique"]["vague"], suite["memoire_genetique"]["vague"]) == (1, 2)
    assert suite["memoire_genetique"]["moyenne_reference"] >= vague["memoire_genetique"]["moyenne_reference"]
    assert sum(v["retours"] for v in second.etat()["generateur"]["verticales"]) == 1


def test_etat_de_l_etape_100_encore_lisible(observatoire):
    """Un état écrit par la v1.90 n'a pas de mémoire génétique : elle naît vide, sans rien casser."""
    with observatoire._transaction() as etat:
        del etat["genetique"]
    relu = ov.ObservatoireVenture100(observatoire.dossier)
    assert relu.etat()["generateur"]["champions"] == []
    assert len(relu.generer_propositions_autonomes()["propositions"]) == 3


def test_generation_sans_vague_en_lance_une(tmp_path, monkeypatch):
    monkeypatch.setattr(ov, "VIES_CALIBRAGE", VIES)
    neuf = ov.ObservatoireVenture100(tmp_path)
    assert len(neuf.generer_propositions_autonomes()["propositions"]) == 3 and neuf.etat()["vagues_total"] == 1


# --- Cockpit web ----------------------------------------------------------------------------------------------------

@pytest.fixture
def cockpit(observatoire):
    serveur = ov.creer_serveur(observatoire, 0)
    fil = threading.Thread(target=serveur.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    fil.start()
    yield serveur
    serveur.shutdown()
    serveur.server_close()
    fil.join(5)


def _appeler(serveur, methode, chemin, corps=None, jeton=True):
    liaison = http.client.HTTPConnection("127.0.0.1", serveur.server_port, timeout=20)
    entetes = {"Content-Type": "application/json", **({"X-Jeton-Cockpit": serveur.jeton} if jeton else {})}
    liaison.request(methode, chemin, None if corps is None else json.dumps(corps), entetes)
    reponse = liaison.getresponse()
    texte = reponse.read().decode("utf-8")
    liaison.close()
    return reponse.status, texte


def test_cockpit_affiche_les_nouveaux_controles(cockpit):
    code, page = _appeler(cockpit, "GET", "/")
    assert code == 200
    for attendu in ("Générer 3 Plans d'Action IA", "Soumettre au Tribunal Z3", "Saisir Résultat Réel",
                    "ARRÊT D'URGENCE 1 CLIC", "/api/propositions/generer", "/api/retour-reel"):
        assert attendu in page
    identifiants = re.findall(r'\bid="([\w-]+)"', page)
    assert len(identifiants) == len(set(identifiants))
    assert set(re.findall(r'\$\("([\w-]+)"\)', page)) <= set(identifiants)


def test_boucle_complete_par_le_web(cockpit):
    code, texte = _appeler(cockpit, "POST", "/api/propositions/generer", {"n_propositions": 3})
    plans = json.loads(texte)["resultat"]["propositions"]
    assert code == 200 and len(plans) == 3
    plan = json.loads(json.dumps(plans[0]), parse_float=lambda n: int(float(n)) if float(n).is_integer() else float(n))
    verdict = json.loads(_appeler(cockpit, "POST", "/api/proposition", plan)[1])["resultat"]  # 5.0 renvoyé en 5
    if verdict["statut"] == tz.ATTENTE:
        _appeler(cockpit, "POST", "/api/hitl/approuver", {"id_demande": verdict["id_demande"]})
    code, texte = _appeler(cockpit, "POST", "/api/retour-reel", {
        "id_action": plan["id"], "revenu_reel_eur": 120.5, "clients_reels": 1, "notes": "premier client"})
    recu = json.loads(texte)
    assert code == 200 and recu["resultat"]["retours"] == 1
    assert recu["etat"]["generateur"]["plans_approuves"][0]["retour"]["notes"] == "premier client"


def test_refus_du_web(cockpit):
    for chemin in ("/api/propositions/generer", "/api/retour-reel"):
        assert _appeler(cockpit, "POST", chemin, {}, jeton=False)[0] == 403
        assert _appeler(cockpit, "POST", chemin, {"autre": 1})[0] == 400
    code, texte = _appeler(cockpit, "POST", "/api/retour-reel", {"id_action": "x"})
    assert code == 400 and "revenu_reel_eur, clients_reels attendu" in json.loads(texte)["erreur"]
    assert _appeler(cockpit, "POST", "/api/retour-reel",
                    {"id_action": "x", "revenu_reel_eur": 1, "clients_reels": 1})[0] == 409
    assert _appeler(cockpit, "POST", "/api/propositions/generer", {"n_propositions": 99})[0] == 400
