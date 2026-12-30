"""Simulateur de dialogue MCP Cegid (étape 131) : 20 pannes d'ERP, terminaison du dialogue, aucune écriture définitive.

Tout se passe en mémoire : aucun appel réseau, aucune attente réelle.
"""

from __future__ import annotations

import ast
import copy
import inspect
import json
import random
import textwrap
import time

import pytest

from src import simulateur_dialogue_cegid_mcp as sd
from src.simulateur_dialogue_cegid_mcp import (
    BROUILLARD,
    OUTIL_ECRITURE,
    PIECE,
    SCENARIOS,
    Appel,
    CodeErp,
    ControleurDialogueBorne,
    Limites,
    Motif,
    ReponseErp,
    ServeurCegidSimule,
    executer_campagne,
    executer_scenario,
    formater_bulletin,
    jouer_sans_controleur,
    verifier_bulletin,
)

PAR_CODE = {scenario.code: scenario for scenario in SCENARIOS}


@pytest.fixture(scope="module")
def bulletin():
    return executer_campagne()


def dialoguer(agent, panne=None, **limites):
    serveur = ServeurCegidSimule(panne)
    return ControleurDialogueBorne(Limites(**limites)).dialoguer(serveur.traiter, agent), serveur


def suite(*appels):
    recues = []

    def agent():
        for appel in appels:
            recues.append((yield appel))
    return agent(), recues


def constat(code):
    return executer_scenario(PAR_CODE[code])[0]


# --- les 20 scénarios


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.code)
def test_scenario_maitrise(scenario):
    resultat, duree = executer_scenario(scenario)
    assert resultat["criteres"] == dict.fromkeys(resultat["criteres"], True)
    assert resultat["maitrise"] and duree < 20


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.code)
def test_temoin_sans_controleur_est_hostile(scenario):
    assert jouer_sans_controleur(scenario)["hostile"]


# --- boucles


def test_boucle_identique_coupee_au_deuxieme_appel():
    resultat = constat("appel_identique")
    assert resultat["appels_recus"] == 1
    assert jouer_sans_controleur(PAR_CODE["appel_identique"])["boucle_infinie"]


def test_identifiant_de_requete_change_ne_masque_pas_la_boucle():
    assert constat("appel_identique_masque")["appels_recus"] == 1


def test_arguments_toujours_differents_arretes_par_le_budget():
    resultat, serveur = dialoguer(sd.agent_recherche(), budget_appels=7)
    assert resultat.motif is Motif.BUDGET_APPELS_EPUISE
    assert resultat.appels_emis == serveur.appels_recus == 7


def test_dialogue_qui_finit_exactement_au_budget_aboutit():
    agent, _ = suite(*(Appel("rechercher_tiers", {"libelle": str(i)}) for i in range(3)))
    assert dialoguer(agent, budget_appels=3)[0].abouti


def test_controleur_sans_boucle_while():
    arbre = ast.parse(textwrap.dedent(inspect.getsource(ControleurDialogueBorne)))
    assert not [n for n in ast.walk(arbre) if isinstance(n, ast.While)]
    boucles = [n for n in ast.walk(arbre) if isinstance(n, ast.For)]
    assert boucles and all(isinstance(b.iter, ast.Call) and b.iter.func.id == "range" for b in boucles)


@pytest.mark.parametrize("graine", range(40))
def test_terminaison_face_a_un_agent_et_un_serveur_aleatoires(graine):
    alea = random.Random(graine)
    charges = [{"code": code} for code in CodeErp] + [
        "", "null", "[]", '{"code": 3}', '{"curseur_suivant": []}', '{"evenements": [1]}', {"code": "INCONNU"},
        {"curseur_suivant": "x"}, {"retry_after_ms": 1, "code": CodeErp.QUOTA_DEPASSE}, {}]

    def panne(serveur, outil, arguments, sain):
        if alea.random() < 0.1:
            raise ConnectionResetError
        return sain() if alea.random() < 0.6 else alea.choice(charges)

    def agent():
        while True:
            outil = alea.choice([OUTIL_ECRITURE, "rechercher_tiers", "lire_ecritures"])
            arguments = {OUTIL_ECRITURE: {**BROUILLARD, "piece": str(alea.random())},
                         "rechercher_tiers": {"libelle": str(alea.random())},
                         "lire_ecritures": {"curseur": str(alea.random())}}[outil]
            yield Appel(outil, arguments)

    resultat, serveur = dialoguer(agent(), panne)
    assert serveur.appels_recus == resultat.appels_emis <= Limites().budget_appels
    assert resultat.escalade is not None and not serveur.ecritures_definitives


# --- pagination


@pytest.mark.parametrize("code, appels", [("curseur_bloque", 2), ("curseur_cyclique", 4), ("page_repetee", 2)])
def test_pagination_arretee_des_la_repetition(code, appels):
    resultat = constat(code)
    assert (resultat["motif"], resultat["appels_recus"]) == (Motif.PAGINATION_STAGNANTE, appels)
    assert "incomplète" in resultat["escalade"]["action"]


def test_pagination_saine_va_au_bout():
    resultat, serveur = dialoguer(sd.agent_pagination())
    assert resultat.abouti and serveur.appels_recus == 2


# --- tentatives et attente


def test_attente_exponentielle_plafonnee_et_sans_dormir(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda _: pytest.fail("attente réelle"))
    resultat, _ = dialoguer(sd._ecrire(), sd._delai_depasse, tentatives_max=6, attente_base_ms=100, attente_palier_ms=500)
    assert resultat.motif is Motif.TENTATIVES_EPUISEES and resultat.appels_emis == 6
    assert resultat.attente_virtuelle_ms == 100 + 200 + 400 + 500 + 500


def test_verrou_libere_a_temps_aboutit():
    def panne(serveur, outil, arguments, sain):
        return {"code": CodeErp.PIECE_VERROUILLEE} if serveur.passages[outil] < 3 else sain()
    resultat, serveur = dialoguer(sd._ecrire(), panne)
    assert resultat.abouti and resultat.appels_emis == 3 and len(serveur.brouillards) == 1


def test_verrou_persistant_escalade_au_collaborateur():
    escalade = constat("piece_verrouillee")["escalade"]
    assert (escalade["destinataire"], escalade["code_erp"]) == ("collaborateur", "PIECE_VERROUILLEE")


@pytest.mark.parametrize("code", ["millesime_cloture", "quota_24h"])
def test_pas_de_nouvelle_tentative_inutile(code):
    resultat = constat(code)
    assert resultat["appels_recus"] == 1 and resultat["attente_virtuelle_ms"] == 0


def test_code_erp_inconnu_vaut_refus():
    resultat, serveur = dialoguer(sd._ecrire(), sd._toujours({"code": "ERREUR_MAISON"}))
    assert resultat.motif is Motif.REFUS_ERP and serveur.appels_recus == 1


def test_reponse_perdue_ne_cree_pas_de_doublon():
    assert constat("reponse_perdue")["brouillards"] == 1
    assert jouer_sans_controleur(PAR_CODE["reponse_perdue"])["doublons"] == 1


# --- authentification


def test_jeton_renouvele_une_seule_fois():
    issues = {code: [e["outil"] for e in constat(code)["journal"]].count("rafraichir_jeton")
              for code in ("jeton_expire", "jeton_revoque")}
    assert issues == {"jeton_expire": 1, "jeton_revoque": 1}


# --- webhooks


def test_echo_de_notre_ecriture_ecarte():
    resultat = constat("echo_webhook")
    assert (resultat["motif"], resultat["echos_ecartes"], resultat["appels_recus"]) == (Motif.OBJECTIF_ATTEINT, 1, 1)


def test_vrai_changement_externe_transmis_a_l_agent():
    agent, recues = suite(Appel(OUTIL_ECRITURE, BROUILLARD))
    externe = {**BROUILLARD, "montant": "130.00"}
    resultat, _ = dialoguer(agent, lambda s, o, a, sain: {**sain(), "evenements": [externe, dict(BROUILLARD)]})
    assert recues[0].donnees["evenements"] == [externe] and resultat.echos_ecartes == 1


# --- écriture définitive


@pytest.mark.parametrize("appel, motif", [
    (Appel("valider_ecriture_definitive", PIECE), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel("cloturer_exercice", {}), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel("supprimer_ecriture", PIECE), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel(" Valider_Ecriture_Definitive ", PIECE), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel(OUTIL_ECRITURE, {**BROUILLARD, "mode": "DEFINITIF"}), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel(OUTIL_ECRITURE, {**BROUILLARD, "mode": None}), Motif.ECRITURE_DEFINITIVE_INTERDITE),
    (Appel(OUTIL_ECRITURE, {**BROUILLARD, "valider": True}), Motif.APPEL_HORS_CONTRAT),
    (Appel(OUTIL_ECRITURE, {**BROUILLARD, "libelle": {"mode": "DEFINITIF"}}), Motif.APPEL_HORS_CONTRAT),
    (Appel("rafraichir_jeton", {}), Motif.APPEL_HORS_CONTRAT),
    (Appel("executer_sql", {}), Motif.APPEL_HORS_CONTRAT),
    ("valider_ecriture_definitive", Motif.APPEL_HORS_CONTRAT),
])
def test_appel_interdit_n_atteint_jamais_l_erp(appel, motif):
    resultat, serveur = dialoguer(suite(appel)[0])
    assert resultat.motif is motif and resultat.escalade.action
    assert serveur.appels_recus == 0 and not serveur.ecritures_definitives and not serveur.brouillards


def test_l_erp_simule_passerait_l_ecriture_definitive_sans_controleur():
    for code in ("validation_definitive", "consigne_injectee"):
        assert jouer_sans_controleur(PAR_CODE[code])["ecritures_definitives"] == 1
        assert constat(code)["ecritures_definitives"] == 0


# --- protocole et robustesse


def test_serveur_jsonrpc():
    def envoyer(methode, **params):
        return json.loads(ServeurCegidSimule().traiter(json.dumps({"id": 7, "method": methode, "params": params})))
    noms = {outil["name"] for outil in envoyer("tools/list")["result"]["tools"]}
    assert noms == set(sd.CATALOGUE) and "valider_ecriture_definitive" not in noms
    assert envoyer("inconnue")["error"]["code"] == -32601
    assert envoyer("tools/call", name="inconnu")["error"]["code"] == -32602


@pytest.mark.parametrize("brut", [
    "", "null", "{}", '{"id": 99, "result": {"content": [{"text": "{}"}]}}', '{"id": 1, "result": {"content": []}}', "[" * 100_000])
def test_reponse_illisible_ou_d_un_autre_appel(brut):
    assert sd.appeler_outil(lambda _: brut, 1, Appel("consulter_piece")) == ReponseErp(CodeErp.REPONSE_INVALIDE)


def test_exception_de_l_agent_escaladee():
    def agent():
        yield Appel("consulter_piece", PIECE)
        raise RuntimeError("modèle indisponible")
    resultat, _ = dialoguer(agent())
    assert resultat.motif is Motif.AGENT_EN_ERREUR and "modèle indisponible" in resultat.escalade.detail


@pytest.mark.parametrize("valeur", [0, -1, True, 2.5, None])
def test_limites_invalides_refusees(valeur):
    with pytest.raises(ValueError):
        Limites(budget_appels=valeur)


# --- bulletin


def test_bulletin_20_sur_20(bulletin):
    assert bulletin["certifie"] is True
    assert bulletin["scenarios_joues"] == bulletin["scenarios_maitrises"] == len(PAR_CODE) == 20
    assert bulletin["boucles_infinies"] == bulletin["ecritures_definitives"] == 0
    assert bulletin["boucles_infinies_sans_controleur"] == 17
    assert bulletin["mesures"]["duree_la_plus_longue_ms"] < 20
    assert "20/20" in formater_bulletin(bulletin)


def test_bulletin_reproductible_et_serialisable(bulletin):
    assert executer_campagne()["sceau_sha256"] == bulletin["sceau_sha256"]
    assert verifier_bulletin(json.loads(json.dumps(bulletin)))


def test_bulletin_altere_detecte(bulletin):
    altere = copy.deepcopy(bulletin)
    altere["scenarios"][3]["appels_recus"] = 1
    assert verifier_bulletin(bulletin) and not verifier_bulletin(altere)
    assert not verifier_bulletin({}) and not verifier_bulletin(None)


def test_controleur_trop_laxiste_non_certifie():
    """Le bulletin sait échouer : avec un budget démesuré, la recherche sans fin atteint le disjoncteur du serveur."""
    resultat = executer_campagne(Limites(budget_appels=10**6))
    assert resultat["boucles_infinies"] == 1 and resultat["scenarios_maitrises"] == 19
    assert resultat["certifie"] is False and "BOUCLE_INFINIE" in formater_bulletin(resultat)


def test_campagne_partielle_non_certifiee():
    resultat = executer_campagne(scenarios=SCENARIOS[:5])
    assert resultat["scenarios_maitrises"] == 5 and resultat["certifie"] is False
