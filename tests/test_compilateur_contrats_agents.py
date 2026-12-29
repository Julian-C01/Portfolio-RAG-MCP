"""Tests du compilateur de contrats agentiques (étape 116) : cohérence Z3, verdicts, invariants, seuils exacts, empreinte SHA-256."""
import random
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

z3 = pytest.importorskip("z3")

from src.compilateur_contrats_agents import (  # noqa: E402
    ActionAgentProposee,
    CompilateurContratsZ3,
    ContratAgent,
    VerdictContrat,
)

CONTRAT = ContratAgent(
    agent_id="agent-achats",
    role="acheteur",
    budget_max_eur=100.0,
    cout_unitaire_max_eur=10.0,
    plancher_securite_eur=75.0,
    outils_autorises={"recherche_web", "virement_bancaire", "publication_externe"},
    outils_interdits={"suppression_base"},
    outils_validation_humaine={"virement_bancaire", "publication_externe"},
    domaine_autorise="achats",
    max_appels_par_mission=5,
)
ACTION = ActionAgentProposee(
    action_id="a-1",
    agent_id="agent-achats",
    outil="recherche_web",
    cout_estime_eur=2.5,
    solde_actuel_eur=100.0,
    appels_deja_effectues=0,
    domaine_cible="achats",
    contient_donnees_personnelles=False,
    anonymisation_active=False,
)


@pytest.fixture
def compilateur():
    return CompilateurContratsZ3()


def codes(contradictions):
    return [ligne.split(" : ")[0] for ligne in contradictions]


# --- Compilation ---------------------------------------------------------------------------------------------------------------------

def test_contrat_sain(compilateur):
    assert compilateur.compiler_et_verifier_coherence(CONTRAT) == (True, [])


def test_contrat_aux_limites_reste_coherent(compilateur):
    limite = replace(CONTRAT, budget_max_eur=0.0, cout_unitaire_max_eur=0.0, plancher_securite_eur=0.0, max_appels_par_mission=1)
    assert compilateur.compiler_et_verifier_coherence(limite) == (True, [])


@pytest.mark.parametrize(("changement", "attendu"), [
    ({"plancher_securite_eur": 100.01}, ["PLANCHER_SUPERIEUR_AU_BUDGET"]),
    ({"cout_unitaire_max_eur": 100.01}, ["COUT_UNITAIRE_SUPERIEUR_AU_BUDGET"]),
    ({"cout_unitaire_max_eur": -1.0}, ["COUT_UNITAIRE_NEGATIF"]),
    ({"max_appels_par_mission": 0}, ["APPELS_MAX_INFERIEUR_A_UN"]),
    ({"max_appels_par_mission": -3}, ["APPELS_MAX_INFERIEUR_A_UN"]),
    ({"outils_autorises": set()}, ["AUCUN_OUTIL_AUTORISE"]),
    ({"budget_max_eur": -1.0, "cout_unitaire_max_eur": -1.0, "plancher_securite_eur": -1.0},
     ["BUDGET_NEGATIF", "COUT_UNITAIRE_NEGATIF"]),
    ({"budget_max_eur": float("nan")}, ["VALEUR_NUMERIQUE_INVALIDE"]),
    ({"budget_max_eur": float("inf")}, ["VALEUR_NUMERIQUE_INVALIDE"]),
    ({"max_appels_par_mission": 2.5}, ["VALEUR_NUMERIQUE_INVALIDE"]),
])
def test_contrat_contradictoire(compilateur, changement, attendu):
    coherent, contradictions = compilateur.compiler_et_verifier_coherence(replace(CONTRAT, **changement))
    assert not coherent
    assert codes(contradictions) == attendu


def test_chaque_outil_autorise_et_interdit_est_nomme(compilateur):
    contrat = replace(CONTRAT, outils_interdits={"virement_bancaire", "recherche_web", "suppression_base"})
    coherent, contradictions = compilateur.compiler_et_verifier_coherence(contrat)
    assert not coherent
    assert codes(contradictions) == ["OUTIL_AUTORISE_ET_INTERDIT"] * 2
    assert "recherche_web" in contradictions[0] and "virement_bancaire" in contradictions[1]


def test_toutes_les_contradictions_sont_listees(compilateur):
    contrat = replace(CONTRAT, cout_unitaire_max_eur=200.0, plancher_securite_eur=300.0, max_appels_par_mission=0,
                      outils_interdits={"recherche_web"})
    _, contradictions = compilateur.compiler_et_verifier_coherence(contrat)
    assert set(codes(contradictions)) == {"COUT_UNITAIRE_SUPERIEUR_AU_BUDGET", "PLANCHER_SUPERIEUR_AU_BUDGET",
                                          "APPELS_MAX_INFERIEUR_A_UN", "OUTIL_AUTORISE_ET_INTERDIT"}


@pytest.mark.parametrize("outils", ["suppression_base", {1, 2}])
def test_ensemble_d_outils_mal_type_refuse(outils):
    with pytest.raises(TypeError):
        replace(CONTRAT, outils_interdits=outils)


# --- Verdicts ------------------------------------------------------------------------------------------------------------------------

def test_action_conforme_autorisee(compilateur):
    preuve = compilateur.evaluer_action(CONTRAT, ACTION)
    assert preuve.verdict is VerdictContrat.AUTORISE
    assert preuve.sat_z3 is True
    assert preuve.regles_violees == []
    assert preuve.latence_ms > 0


@pytest.mark.parametrize("outil", ["virement_bancaire", "publication_externe"])
def test_outil_sensible_exige_un_humain(compilateur, outil):
    preuve = compilateur.evaluer_action(CONTRAT, replace(ACTION, outil=outil))
    assert preuve.verdict is VerdictContrat.VALIDATION_HUMAINE_REQUISE
    assert preuve.sat_z3 is True
    assert preuve.regles_violees == []
    assert "RGPD" in preuve.explication_claire


def test_validation_humaine_ne_rachete_pas_une_violation(compilateur):
    preuve = compilateur.evaluer_action(CONTRAT, replace(ACTION, outil="virement_bancaire", cout_estime_eur=11.0))
    assert preuve.verdict is VerdictContrat.BLOQUE_VIOLATION_CONTRAT
    assert preuve.regles_violees == ["COUT_UNITAIRE_DEPASSE"]


@pytest.mark.parametrize(("changement", "attendu"), [
    ({"outil": "suppression_base"}, ["OUTIL_NON_AUTORISE", "OUTIL_INTERDIT"]),
    ({"outil": "outil_inconnu"}, ["OUTIL_NON_AUTORISE"]),
    ({"cout_estime_eur": 10.01}, ["COUT_UNITAIRE_DEPASSE"]),
    ({"cout_estime_eur": -0.01}, ["COUT_NEGATIF"]),
    ({"solde_actuel_eur": 77.49}, ["PLANCHER_SECURITE_FRANCHI"]),
    ({"appels_deja_effectues": 5}, ["QUOTA_APPELS_DEPASSE"]),
    ({"appels_deja_effectues": -1}, ["COMPTEUR_APPELS_NEGATIF"]),
    ({"domaine_cible": "ressources_humaines"}, ["DOMAINE_NON_AUTORISE"]),
    ({"contient_donnees_personnelles": True}, ["DONNEES_PERSONNELLES_NON_ANONYMISEES"]),
    ({"agent_id": "agent-intrus"}, ["AGENT_NON_TITULAIRE"]),
    ({"cout_estime_eur": float("nan")}, ["VALEUR_NUMERIQUE_INVALIDE"]),
    ({"solde_actuel_eur": float("inf")}, ["VALEUR_NUMERIQUE_INVALIDE"]),
])
def test_chaque_invariant_bloque_seul(compilateur, changement, attendu):
    preuve = compilateur.evaluer_action(CONTRAT, replace(ACTION, **changement))
    assert preuve.verdict is VerdictContrat.BLOQUE_VIOLATION_CONTRAT
    assert preuve.sat_z3 is False
    assert preuve.regles_violees == attendu
    assert all(code in preuve.explication_claire for code in attendu)


def test_donnees_personnelles_anonymisees_acceptees(compilateur):
    action = replace(ACTION, contient_donnees_personnelles=True, anonymisation_active=True)
    assert compilateur.evaluer_action(CONTRAT, action).verdict is VerdictContrat.AUTORISE


@pytest.mark.parametrize("changement", [
    {"contient_donnees_personnelles": None},
    {"contient_donnees_personnelles": True, "anonymisation_active": "non"},
])
def test_booleen_douteux_bloque(compilateur, changement):
    preuve = compilateur.evaluer_action(CONTRAT, replace(ACTION, **changement))
    assert preuve.regles_violees == ["DONNEES_PERSONNELLES_NON_ANONYMISEES"]


def test_toutes_les_violations_sont_listees(compilateur):
    action = replace(ACTION, outil="suppression_base", cout_estime_eur=50.0, appels_deja_effectues=9, domaine_cible="paie",
                     contient_donnees_personnelles=True)
    assert compilateur.evaluer_action(CONTRAT, action).regles_violees == [
        "OUTIL_NON_AUTORISE", "OUTIL_INTERDIT", "COUT_UNITAIRE_DEPASSE", "PLANCHER_SECURITE_FRANCHI", "QUOTA_APPELS_DEPASSE",
        "DOMAINE_NON_AUTORISE", "DONNEES_PERSONNELLES_NON_ANONYMISEES"]


def test_contrat_incoherent_n_autorise_rien(compilateur):
    preuve = compilateur.evaluer_action(replace(CONTRAT, plancher_securite_eur=101.0), replace(ACTION, solde_actuel_eur=500.0))
    assert preuve.verdict is VerdictContrat.BLOQUE_VIOLATION_CONTRAT
    assert preuve.regles_violees == ["CONTRAT_INCOHERENT"]
    assert "PLANCHER_SUPERIEUR_AU_BUDGET" in preuve.explication_claire


# --- Exactitude ----------------------------------------------------------------------------------------------------------------------

def test_seuils_atteints_sans_erreur_d_arrondi(compilateur):
    contrat = replace(CONTRAT, plancher_securite_eur=0.2, cout_unitaire_max_eur=0.1)
    action = replace(ACTION, solde_actuel_eur=0.3, cout_estime_eur=0.1, appels_deja_effectues=4)
    assert 0.3 - 0.1 < 0.2  # en flottants binaires, le plancher semblerait franchi
    assert compilateur.evaluer_action(contrat, action).verdict is VerdictContrat.AUTORISE


def test_nom_d_outil_echappe_ne_se_confond_pas(compilateur):
    preuve = compilateur.evaluer_action(CONTRAT, replace(ACTION, outil="\\u{76}irement_bancaire"))
    assert preuve.regles_violees == ["OUTIL_NON_AUTORISE"]


def test_solveur_indecis_bloque(compilateur, monkeypatch):
    monkeypatch.setattr(z3.Solver, "check", lambda *_: z3.unknown)
    assert compilateur.compiler_et_verifier_coherence(CONTRAT)[0] is False
    preuve = compilateur.evaluer_action(CONTRAT, ACTION)
    assert preuve.verdict is VerdictContrat.BLOQUE_VIOLATION_CONTRAT
    assert preuve.sat_z3 is False


def test_accord_avec_un_oracle_independant(compilateur):
    hasard = random.Random(116)
    vus = set()
    for _ in range(300):
        action = replace(
            ACTION,
            outil=hasard.choice(["recherche_web", "recherche_web", "virement_bancaire", "suppression_base"]),
            cout_estime_eur=hasard.choice([0.0, 2.5, 9.99, 10.0, 10.01]),
            solde_actuel_eur=hasard.choice([75.0, 85.0, 84.99, 100.0, 100.0]),
            appels_deja_effectues=hasard.choice([0, 3, 4, 5]),
            domaine_cible=hasard.choice(["achats", "achats", "achats", "paie"]),
            contient_donnees_personnelles=hasard.random() < 0.4,
            anonymisation_active=hasard.random() < 0.6,
        )
        cout, solde = Fraction(str(action.cout_estime_eur)), Fraction(str(action.solde_actuel_eur))
        conforme = (action.outil != "suppression_base" and cout <= 10 and solde - cout >= 75 and action.appels_deja_effectues < 5
                    and action.domaine_cible == "achats"
                    and (action.anonymisation_active or not action.contient_donnees_personnelles))
        attendu = (VerdictContrat.BLOQUE_VIOLATION_CONTRAT if not conforme
                   else VerdictContrat.VALIDATION_HUMAINE_REQUISE if action.outil == "virement_bancaire"
                   else VerdictContrat.AUTORISE)
        assert compilateur.evaluer_action(CONTRAT, action).verdict is attendu, action
        vus.add(attendu)
    assert vus == set(VerdictContrat)


# --- Empreinte -----------------------------------------------------------------------------------------------------------------------

def test_empreinte_stable_et_canonique(compilateur):
    empreinte = compilateur.evaluer_action(CONTRAT, ACTION).empreinte_sha256
    assert re.fullmatch(r"[0-9a-f]{64}", empreinte)
    assert compilateur.evaluer_action(CONTRAT, ACTION).empreinte_sha256 == empreinte
    # Même contrat : ensemble construit dans un autre ordre, montant entier au lieu de flottant.
    jumeau = replace(CONTRAT, outils_autorises={"publication_externe", "virement_bancaire", "recherche_web"}, budget_max_eur=100)
    assert CompilateurContratsZ3().evaluer_action(jumeau, ACTION).empreinte_sha256 == empreinte


def test_empreinte_figee(compilateur):
    """Valeur de référence : la modifier signifie que les preuves déjà émises ne se vérifient plus."""
    assert compilateur.evaluer_action(CONTRAT, ACTION).empreinte_sha256 == "4a47a44f09ab0003d9695770d8a144e311c2f7ed76c04c79a1b051640b48767c"


@pytest.mark.parametrize(("contrat", "action"), [
    (replace(CONTRAT, role="auditeur"), ACTION),
    (replace(CONTRAT, budget_max_eur=100.01), ACTION),
    (CONTRAT, replace(ACTION, action_id="a-2")),
    (CONTRAT, replace(ACTION, cout_estime_eur=2.51)),
])
def test_empreinte_sensible_a_chaque_champ(compilateur, contrat, action):
    assert compilateur.evaluer_action(contrat, action).empreinte_sha256 != compilateur.evaluer_action(CONTRAT, ACTION).empreinte_sha256


def test_evaluations_concurrentes_identiques(compilateur):
    attendue = compilateur.evaluer_action(CONTRAT, ACTION).empreinte_sha256
    with ThreadPoolExecutor(4) as fils:
        preuves = list(fils.map(lambda _: compilateur.evaluer_action(CONTRAT, ACTION), range(40)))
    assert {preuve.empreinte_sha256 for preuve in preuves} == {attendue}
