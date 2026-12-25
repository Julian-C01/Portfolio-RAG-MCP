"""Simulateur d'impact et jumeau décisionnel (v1.49, étape 60) : extraction des règles chiffrées, perturbations
absolues et relatives, propagation en chaîne, preuve Z3 de conformité, violations avec écart exact, marges et
amplitude de rupture, tableaux de l'étape 58, certificat SHA-256, latence et outil MCP."""
from __future__ import annotations

import asyncio
import copy
import json
import statistics
import threading
import time
from fractions import Fraction

import pytest
import z3

from src import parseur_tableaux_z3 as ptz
from src import simulateur_impact_whatif as siw

POLITIQUE = [
    "Le montant du prêt est de 80 000 €. Le taux est de 4 %. Les frais sont de 1 500 €.",
    "Le montant du prêt ne peut pas dépasser 100 000 €. Le taux doit rester inférieur ou égal à 5 %.",
    ("Les intérêts sont égaux au montant multiplié par le taux. Le coût total est la somme du montant, des "
    "intérêts et des frais."),
    "Le coût total est plafonné à 110 000 €. Si le montant dépasse 90 000 €, le taux ne peut pas dépasser 3,5 %.",
    ("Les fonds propres s'élèvent à 400 k€. Le plafond d'exposition est égal à 25 % des fonds propres. "
    "L'exposition est égale au montant du prêt."),
    "Le délai de paiement est de 45 jours. Le délai de paiement doit être compris entre 30 et 60 jours.",
]
BUDGET = """## Tableau 1 : Budget (en k€)

| Poste | Budget 2026 | Plancher | Plafond |
|---|---:|---:|---:|
| Études | 40 | | 50 |
| Travaux | 120 | 100 | 150 |
| Total | 160 | | 180 |
"""
ENGAGEMENTS = """## Tableau 1 : Engagements (en k€)

| Ligne | 2025 | 2026 |
|---|---:|---:|
| Crédits | 300 | 320 |
| Garanties | 100 | 90 |
| Total | 400 | 410 |
"""
FACTURE = """Facture

| Désignation | Quantité | Prix unitaire | Montant |
|---|---:|---:|---:|
| Licences | 10 | 120 | 1 200 |
| Support | 5 | 80 | 400 |
| Total | | | 1 600 |

Le total ne peut pas dépasser 2 000 €.
"""
SOUS_TOTAUX = """| Poste | Montant |
|---|---:|
| Loyers | 10 |
| Charges | 20 |
| Sous-total | 30 |
| Salaires | 5 |
| Primes | 5 |
| Sous-total | 10 |
| Total | 40 |
"""
ENDETTEMENT = ("Le taux d'endettement est égal aux charges divisées par les revenus. Les charges sont de 1 050 €. "
               "Les revenus sont de 3 000 €. Le taux d'endettement doit rester inférieur à 35 %.")


def _simuler(passages, perturbations, relatif: bool = False) -> dict:
    sortie = siw.simuler_impact_whatif(passages, perturbations, relatif)
    assert siw.verifier_certificat(sortie)
    assert sortie["verdict_z3"] in siw.VERDICTS and sortie["tokens_cloud"] == 0
    assert json.loads(json.dumps(sortie, ensure_ascii=False)) == sortie
    return sortie


def _controles(sortie: dict) -> dict:
    return {c["regle"]: c for c in sortie["controles"]}


def _regle(passage: str) -> siw.RegleParametrique:
    regles = siw.extraire_regles([passage])
    assert len(regles) == 1, regles
    return regles[0]


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("simuler_impact_whatif", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


# ------------------------------------------------------------------------------------------------ verdicts
def test_scenario_conforme_valide_z3():
    sortie = _simuler(POLITIQUE, {"montant": 10}, relatif=True)
    assert sortie["verdict_z3"] == siw.CONFORME == "SCENARIO_CONFORME_Z3"
    assert sortie["verdict_initial_z3"] == siw.CONFORME and sortie["violations"] == []
    assert [c["statut"] for c in sortie["controles"]] == [siw.RESPECTEE] * 7
    assert sortie["etat_projete"]["montant du prêt"] == 88000 and sortie["etat_initial"]["montant du prêt"] == 80000
    assert sortie["couverture"] == {"regles_extraites": 7, "regles_evaluees": 7, "regles_non_evaluees": 0,
                                    "toutes_regles_evaluees": True}
    assert sortie["verification_z3"]["solveur"] == "z3" and sortie["verification_z3"]["verdict"] == siw.CONFORME
    assert sortie["certificat"]["verdict_z3"] == siw.CONFORME and sortie["certificat"]["nombre_violations"] == 0
    assert siw.simuler(POLITIQUE, {"montant": 10}, True).conforme


def test_audit_de_l_etat_initial_sans_perturbation():
    sortie = _simuler(POLITIQUE, {})
    assert sortie["verdict_z3"] == siw.CONFORME and sortie["etat_initial"] == sortie["etat_projete"]
    assert sortie["scenario"] == {"nom": "", "perturbations": []}
    assert sortie["verification_z3"]["requetes"] == 2       # un témoin SAT, une preuve UNSAT
    assert all(c["rupture"] == [] and c["statut"] == c["statut_initial"] for c in sortie["controles"])


def test_franchissement_de_plafond_detecte_avec_ecart_exact():
    sortie = _simuler(POLITIQUE, {"montant": 25000})
    assert sortie["verdict_z3"] == siw.VIOLATION == "VIOLATION_SEUIL_Z3"
    assert sortie["verdict_initial_z3"] == siw.CONFORME
    violations = {v["regle"]: v for v in sortie["violations"]}
    assert set(violations) == {"R1", "R3", "R4", "R5"}      # plafond, coût total, seuil conditionnel, exposition
    assert violations["R3"]["ecart_exact"] == "700"         # 105 000 + 4 200 d'intérêts + 1 500 de frais
    plafond = violations["R1"]
    assert plafond["code"] == siw.VIOLATION and plafond["nature"] == siw.PLAFOND
    assert (plafond["valeur_initiale"], plafond["valeur_projetee"], plafond["limite"]) == (80000, 105000, 100000)
    assert (plafond["ecart"], plafond["ecart_exact"], plafond["depassement"]) == (5000, "5000", 5000)
    assert plafond["depassement_pct"] == 5.0 and plafond["deja_en_violation"] is False
    assert (plafond["marge_avant_rupture"], plafond["marge_avant_rupture_exacte"]) == (20000, "20000")
    assert plafond["constat"] == ("« montant du prêt » : 105 000 € projetés pour un plafond de 100 000 € "
                                  "(écart de +5 000 €)")
    assert plafond["source"] == "passage 2, phrase 1"
    assert sortie["certificat"]["nombre_violations"] == 4


def test_ecart_exact_en_arithmetique_rationnelle():
    sortie = _simuler(["Le budget est de 99,9 €. Le budget ne peut pas dépasser 110 €."], {"budget": 12.5}, True)
    violation, = sortie["violations"]
    assert violation["valeur_projetee_exacte"] == "112.3875" and violation["ecart_exact"] == "2.3875"
    assert violation["marge_avant_rupture_exacte"] == "10.1"
    assert violation["rupture"][0]["amplitude_rupture_exacte"] == "10100/999"
    assert violation["constat"].endswith("(écart de +2,3875 €)")


def test_variation_relative_plus_20_pour_cent():
    sortie = _simuler([BUDGET], {"Travaux": 20}, relatif=True)
    assert sortie["etat_initial"] == {"Études": 40000, "Travaux": 120000, "Total": 160000}
    assert sortie["etat_projete"] == {"Études": 40000, "Travaux": 144000, "Total": 184000}
    assert sortie["verdict_z3"] == siw.VIOLATION
    violation, = sortie["violations"]
    assert (violation["variable"], violation["ecart"], violation["marge_avant_rupture"]) == ("Total", 4000, 20000)
    perturbation, = sortie["scenario"]["perturbations"]
    assert perturbation == {"variable": "Travaux", "designation": "Travaux", "mode": siw.RELATIF_PCT,
                            "amplitude": 20, "amplitude_exacte": "20", "valeur_initiale": 120000,
                            "valeur_projetee": 144000}


def test_variation_relative_moins_15_pour_cent():
    sortie = _simuler([BUDGET], {"Travaux": -15}, relatif=True)
    assert sortie["verdict_z3"] == siw.CONFORME and sortie["etat_projete"]["Travaux"] == 102000
    assert sortie["etat_projete"]["Total"] == 142000
    plancher = _controles(sortie)["R2"]
    assert (plancher["nature"], plancher["marge"], plancher["marge_pct"]) == (siw.PLANCHER, 2000, 2.0)
    plus_bas = _simuler([BUDGET], {"Travaux": -20}, relatif=True)
    violation, = plus_bas["violations"]
    assert (violation["nature"], violation["valeur_projetee"], violation["limite"]) == (siw.PLANCHER, 96000, 100000)
    assert (violation["ecart"], violation["depassement"]) == (-4000, 4000)
    assert "pour un plancher de 100 000 €" in violation["constat"]


def test_marge_de_securite_avant_seuil():
    sortie = _simuler(POLITIQUE, {"montant": 20}, relatif=True)
    controles = _controles(sortie)
    plafond = controles["R1"]
    assert (plafond["marge"], plafond["marge_exacte"], plafond["marge_pct"]) == (4000, "4000", 4.0)
    assert controles["R1"]["marge_initiale"] == 20000
    assert (controles["R3"]["valeur_projetee"], controles["R3"]["marge"]) == (101340, 8660)
    minimale = sortie["marges_securite"]["minimale"]
    assert (minimale["regle"], minimale["variable"], minimale["marge_pct"]) == ("R1", "montant du prêt", 4.0)
    par_regle = {m["regle"]: m for m in sortie["marges_securite"]["par_regle"]}
    assert par_regle["R4"]["marge"] == -0.5 and par_regle["R4"]["statut"] == siw.VIOLATION
    assert all(m["marge"] >= 0 for m in par_regle.values() if m["statut"] == siw.RESPECTEE)


def test_amplitude_de_rupture_prouvee_par_z3():
    sortie = _simuler(POLITIQUE, {"montant": 20}, relatif=True)
    rupture, = _controles(sortie)["R1"]["rupture"]
    assert rupture == {"variable": "montant du prêt", "mode": siw.RELATIF_PCT, "amplitude_scenario": 20,
                       "amplitude_rupture": 25, "amplitude_rupture_exacte": "25", "ecart_avant_rupture": 5,
                       "valeur_rupture": 100000, "limite_admise": True}
    assert _controles(sortie)["R3"]["rupture"][0]["amplitude_rupture_exacte"] == "6325/208"
    assert _controles(sortie)["R2"]["rupture"] == []         # le taux ne dépend pas du montant
    a_la_limite = _controles(_simuler(POLITIQUE, {"montant": 25}, relatif=True))["R1"]
    assert (a_la_limite["statut"], a_la_limite["marge"]) == (siw.RESPECTEE, 0)
    au_dela = _controles(_simuler(POLITIQUE, {"montant": 25.01}, relatif=True))["R1"]
    assert au_dela["statut"] == siw.VIOLATION


def test_rupture_d_une_violation_et_de_deux_perturbations():
    sortie = _simuler(POLITIQUE, {"montant": 25000, "taux": -1})
    controles = _controles(sortie)
    assert controles["R1"]["rupture"][0]["amplitude_rupture"] == 20000
    assert controles["R1"]["rupture"][0]["ecart_avant_rupture"] == -5000     # il faut retirer 5 000 € au scénario
    assert [r["variable"] for r in controles["R3"]["rupture"]] == ["montant du prêt", "taux"]
    assert [r["amplitude_rupture_exacte"] for r in controles["R3"]["rupture"]] == ["2610000/103", "-2/3"]
    assert controles["R2"]["rupture"][0]["valeur_rupture"] == 5


def test_propagation_en_chaine():
    sortie = _simuler(POLITIQUE, {"montant": 20}, relatif=True)
    variables = {v["variable"]: v for v in sortie["variables"]}
    assert variables["intérêts"]["formule"] == "montant du prêt × taux"
    assert variables["coût total"]["formule"] == "montant du prêt + intérêts + frais"
    assert (variables["intérêts"]["valeur_initiale"], variables["intérêts"]["valeur_projetee"]) == (3200, 3840)
    assert (variables["coût total"]["valeur_initiale"], variables["coût total"]["valeur_projetee"]) == (84700, 101340)
    assert variables["coût total"]["origine"] == siw.DERIVEE and variables["frais"]["origine"] == siw.DECLAREE
    assert variables["montant du prêt"]["perturbee"] and variables["montant du prêt"]["variation_pct"] == 20.0
    assert variables["exposition"]["valeur_projetee"] == 96000 and variables["exposition"]["unite"] == "€"
    assert all(v["prouvee_z3"] for v in sortie["variables"])


def test_perturbation_d_une_grandeur_derivee():
    sortie = _simuler(POLITIQUE, {"coût total": 10}, relatif=True)
    assert sortie["etat_projete"]["coût total"] == 93170 and sortie["etat_projete"]["montant du prêt"] == 80000
    assert sortie["verdict_z3"] == siw.CONFORME
    assert _controles(sortie)["R3"]["rupture"][0]["valeur_rupture"] == 110000


def test_seuil_conditionnel():
    dormant = _controles(_simuler(POLITIQUE, {"montant": 10}, relatif=True))["R4"]
    assert (dormant["statut"], dormant["condition_active"], dormant["marge"]) == (siw.RESPECTEE, False, None)
    sortie = _simuler(POLITIQUE, {"montant": 20}, relatif=True)
    violation, = sortie["violations"]
    assert (violation["regle"], violation["valeur_projetee"], violation["limite"]) == ("R4", 4, 3.5)
    assert violation["ecart"] == 0.5
    assert violation["condition"] == {"variable": "montant du prêt", "operateur": ">", "seuil": 90000,
                                      "seuil_exact": "90000", "unite": "€"}
    assert violation["marge_avant_rupture"] is None and violation["rupture"] == []
    assert _controles(sortie)["R4"]["condition_active"] is True
    corrige = _simuler(POLITIQUE, {"montant": 20000, "taux": -0.5})
    assert corrige["verdict_z3"] == siw.CONFORME and _controles(corrige)["R4"]["marge"] == 0


def test_borne_parametrique():
    regle = siw.extraire_regles(POLITIQUE)[4]
    assert (regle.variable, regle.operateur, regle.limite, regle.limite_parametrique) == (
        "exposition", "<=", None, "plafond d'exposition")
    sortie = _simuler(POLITIQUE, {"fonds propres": -30}, relatif=True)
    violation, = sortie["violations"]
    assert (violation["regle"], violation["valeur_projetee"], violation["limite"], violation["ecart"]) == (
        "R5", 80000, 70000, 10000)
    assert violation["rupture"][0]["amplitude_rupture"] == -20 and violation["rupture"][0]["valeur_rupture"] == 320000
    assert sortie["etat_projete"]["plafond d'exposition"] == 70000
    plancher = _simuler([("Le plancher de fonds propres est égal à 8 % des actifs pondérés. Les actifs pondérés "
                         "sont de 2 000 000 €. Les fonds propres sont de 180 000 €.")], {"actifs": 20}, True)
    assert plancher["verdict_z3"] == siw.VIOLATION and plancher["violations"][0]["limite"] == 192000


def test_intervalle_obligation_et_borne_stricte():
    sortie = _simuler(POLITIQUE, {"délai de paiement": 20})
    violation, = sortie["violations"]
    assert (violation["regle"], violation["valeur_projetee"], violation["limite"], violation["unite"]) == (
        "R7", 65, 60, "jours")
    obligation = _simuler(["Le délai doit être de 30 jours. Le délai est de 30 jours."], {"délai": 2})
    assert obligation["verdict_initial_z3"] == siw.CONFORME and obligation["verdict_z3"] == siw.VIOLATION
    assert obligation["violations"][0]["nature"] == siw.OBLIGATION and obligation["violations"][0]["ecart"] == 2
    assert "pour une obligation de 30 jours" in obligation["violations"][0]["constat"]
    assert obligation["marges_securite"]["minimale"] is None
    strict = _simuler(["L'encours doit être strictement inférieur à 1 000 €. L'encours vaut 999,5 €."],
                      {"encours": 0.5})
    assert strict["verdict_z3"] == siw.VIOLATION and strict["violations"][0]["ecart"] == 0
    assert strict["controles"][0]["rupture"][0]["limite_admise"] is False


def test_etat_initial_deja_en_violation():
    sortie = _simuler([ENDETTEMENT], {})
    assert sortie["verdict_initial_z3"] == sortie["verdict_z3"] == siw.VIOLATION
    violation, = sortie["violations"]
    assert violation["deja_en_violation"] is True and violation["valeur_projetee"] == 35
    assert violation["operateur"] == "<" and violation["unite"] == "%"
    soulage = _simuler([ENDETTEMENT], {"revenus": 10}, relatif=True)
    assert soulage["verdict_initial_z3"] == siw.VIOLATION and soulage["verdict_z3"] == siw.CONFORME
    assert soulage["controles"][0]["valeur_projetee_exacte"] == "350/11"


# ---------------------------------------------------------------------------------------------- extraction
@pytest.mark.parametrize(("phrase", "nature", "operateur", "limite", "unite"), [
    ("Le montant ne peut pas dépasser 100 000 €.", "PLAFOND", "<=", 100000, "€"),
    ("Le montant ne saurait excéder 1,2 M€.", "PLAFOND", "<=", 1200000, "€"),
    ("L'encours n'excède pas 250 k€.", "PLAFOND", "<=", 250000, "€"),
    ("Le délai est plafonné à 60 jours.", "PLAFOND", "<=", 60, "jours"),
    ("Le délai est de 60 jours au plus.", "PLAFOND", "<=", 60, "jours"),
    ("L'effectif maximal est de 50 salariés.", "PLAFOND", "<=", 50, "personnes"),
    ("Plafond d'exposition : 500 000 €.", "PLAFOND", "<=", 500000, "€"),
    ("Le taux doit rester inférieur à 35 %.", "PLAFOND", "<", 35, "%"),
    ("L'effectif ne peut pas être inférieur à 10 personnes.", "PLANCHER", ">=", 10, "personnes"),
    ("La marge doit être d'au moins 50 000 €.", "PLANCHER", ">=", 50000, "€"),
    ("Le ratio doit être supérieur ou égal à 8 %.", "PLANCHER", ">=", 8, "%"),
    ("Le minimum de trésorerie est de 2 millions d'euros.", "PLANCHER", ">=", 2000000, "€"),
    ("Le ratio doit rester supérieur à 8 %.", "PLANCHER", ">", 8, "%"),
    ("Le délai doit être égal à 30 jours.", "OBLIGATION", "=", 30, "jours"),
    ("Conformément à la politique de crédit, le taux ne doit pas être supérieur à 4,5 %.", "PLAFOND", "<=",
     Fraction(9, 2), "%"),
])
def test_extraction_des_formulations(phrase, nature, operateur, limite, unite):
    regle = _regle(phrase)
    assert (regle.nature, regle.operateur, regle.limite, regle.unite) == (nature, operateur, limite, unite)
    assert regle.identifiant == "R1" and regle.enonce == phrase.rstrip(".") and regle.condition is None
    assert regle.source == "passage 1, phrase 1"
    assert regle.vers_dict()["limite_exacte"] == siw._exact(Fraction(limite))


def test_extraction_des_valeurs_unites_et_seuils_conditionnels():
    jumeau = siw.JumeauDecisionnel([
        ("L'effectif actuel s'élève à 45 salariés. Exposition totale : 1,2 M€. Le montant est de 100 € et le taux "
        "est de 3 %."),
        "Pour un montant supérieur à 50 €, le délai ne doit pas excéder 30 jours. Délai = 45 jours.",
        "Le taux ne dépasse pas 5 % lorsque l'effectif est inférieur à 50 salariés."])
    etat = {v.libelle: (v.declaree, v.unite) for v in jumeau.variables}
    assert etat == {"effectif actuel": (45, "personnes"), "Exposition totale": (1200000, "€"), "montant": (100, "€"),
                    "taux": (3, "%"), "Délai": (45, "jours")}
    delai, taux = jumeau.regles
    assert (delai.variable, delai.operateur, delai.limite) == ("Délai", "<=", 30)
    assert (delai.condition.variable, delai.condition.operateur, delai.condition.seuil) == ("montant", ">", 50)
    assert (taux.condition.variable, taux.condition.operateur, taux.condition.seuil) == ("effectif actuel", "<", 50)
    assert delai.vers_dict()["conditionnelle"] and delai.vers_dict()["condition"]["unite"] == "€"


@pytest.mark.parametrize(("phrases", "attendu"), [
    ("La commission = 2 % du montant + 50 €. Le montant est de 1 000 €.", 70),
    (("La marge est la différence entre le chiffre d'affaires et les coûts. Le chiffre d'affaires est de 500 k€. "
     "Les coûts s'élèvent à 420 k€."), 80000),
    ("Le volume est le produit de la longueur par la largeur. La longueur vaut 4. La largeur vaut 2,5.", 10),
    (("Le ratio de levier est le rapport entre la dette et les fonds propres. La dette est de 300 €. Les fonds "
     "propres sont de 120 €."), Fraction(5, 2)),
    ("Le reste correspond au budget moins les dépenses. Le budget est de 90 €. Les dépenses sont de 60,5 €.",
     Fraction(59, 2)),
    ("Le coût = prix × quantité / 2. Le prix est de 12 €. La quantité vaut 5.", 30),
])
def test_formules_de_propagation(phrases, attendu):
    jumeau = siw.JumeauDecisionnel([phrases])
    derivees = [v for v in jumeau.variables if v.formule is not None]
    assert len(derivees) == 1 and jumeau.initial[derivees[0].rang] == attendu and not jumeau.reserves


def test_taux_derive_rendu_en_points_de_pourcentage():
    jumeau = siw.JumeauDecisionnel([ENDETTEMENT])
    taux = jumeau.variables[2]
    assert (taux.libelle, taux.unite, jumeau.ecrire(taux.formule)) == ("taux d'endettement", "%", "charges ÷ revenus")
    assert jumeau.initial[taux.rang] == 35 and jumeau.pourcents == {taux.rang}
    assert jumeau.dependances[taux.rang] == {0, 1, 2} and jumeau.ordre == (0, 1, 2)


def test_paragraphes_puces_et_titres():
    passage = ("Politique de crédit\n\n- Le montant du prêt est de\n  80 000 €.\n- Le montant du prêt ne peut pas "
               "dépasser 100 000 €.\n\n## Taux\nLe taux est de 4 %\net le délai est de 45 jours.\n")
    jumeau = siw.JumeauDecisionnel([passage])
    assert [(v.libelle, v.declaree) for v in jumeau.variables] == [("montant du prêt", 80000), ("taux", 4),
                                                                    ("délai", 45)]
    assert [(r.variable, r.limite, r.source) for r in jumeau.regles] == [
        ("montant du prêt", 100000, "passage 1, phrase 3")]


# ------------------------------------------------------------------------------------------------ tableaux
def test_extraction_depuis_un_tableau_financier_de_l_etape_58():
    regles = siw.extraire_regles([BUDGET])
    assert [(r.variable, r.nature, r.operateur, r.limite, r.unite) for r in regles] == [
        ("Études", "PLAFOND", "<=", 50000, "€"), ("Travaux", "PLANCHER", ">=", 100000, "€"),
        ("Travaux", "PLAFOND", "<=", 150000, "€"), ("Total", "PLAFOND", "<=", 180000, "€")]
    assert regles[3].source == "passage 1, tableau « Budget », ligne « Total », colonne « Plafond »"
    jumeau = siw.JumeauDecisionnel([BUDGET])
    total = jumeau.variables[2]
    assert jumeau.ecrire(total.formule) == "Études + Travaux" and total.declaree == 160000
    structure = ptz.extraire_tableaux(BUDGET)[0]
    assert isinstance(structure, ptz.TableauStructure2D)
    analyse = ptz.ParseurTableauxZ3().analyser(BUDGET)
    for passage in (structure, analyse):                     # objets de l'étape 58 remis tels quels
        rapport = siw.simuler([passage], {"Travaux": 20}, True)
        assert rapport.verdict == siw.VIOLATION and rapport.violations[0]["ecart"] == 4000
        assert [r.vers_dict()["limite"] for r in rapport.regles] == [50000, 100000, 150000, 180000]
    total = _simuler([BUDGET], {"Travaux": 20}, True)["controles"][3]
    assert total["rupture"][0]["amplitude_rupture_exacte"] == "50/3"


def test_tableau_a_plusieurs_colonnes_et_regle_en_prose():
    sortie = _simuler([ENGAGEMENTS, "Le total 2026 ne peut pas dépasser 450 k€."], {"Crédits 2026": 50000})
    assert list(sortie["etat_initial"]) == ["Crédits 2025", "Crédits 2026", "Garanties 2025", "Garanties 2026",
                                            "Total 2025", "Total 2026"]
    assert sortie["etat_projete"]["Total 2026"] == 460000 and sortie["etat_projete"]["Total 2025"] == 400000
    violation, = sortie["violations"]
    assert (violation["variable"], violation["ecart"], violation["source"]) == ("Total 2026", 10000,
                                                                              "passage 2, phrase 1")
    variables = {v["variable"]: v for v in sortie["variables"]}
    assert variables["Total 2026"]["prouvee_z3"] and not variables["Total 2025"]["prouvee_z3"]


def test_tableau_de_facture_quantite_fois_prix():
    sortie = _simuler([FACTURE], {"Licences Quantité": 5})
    assert sortie["etat_projete"]["Licences Montant"] == 1800 and sortie["etat_projete"]["Total Montant"] == 2200
    violation, = sortie["violations"]
    assert (violation["variable"], violation["limite"], violation["ecart"]) == ("Total Montant", 2000, 200)
    assert violation["rupture"][0]["amplitude_rupture_exacte"] == "10/3"
    variables = {v["variable"]: v["formule"] for v in sortie["variables"]}
    assert variables["Licences Montant"] == "Licences Quantité × Licences Prix unitaire"
    assert variables["Total Montant"] == "Licences Montant + Support Montant"


def test_releve_a_solde_progressif():
    releve = ("Relevé de compte\n\n| Date | Libellé | Débit | Crédit | Solde |\n|---|---|---:|---:|---:|\n"
              "| 01/03 | Solde initial | | | 1 000 |\n| 05/03 | Loyer | 600 | | 400 |\n"
              "| 10/03 | Salaire | | 2 000 | 2 400 |\n| 15/03 | Impôts | 900 | | 1 500 |\n\n"
              "Le solde des impôts ne peut pas être inférieur à 1 000 €.\n")
    sortie = _simuler([releve], {"Loyer Débit": 600})       # un loyer doublé décale tous les soldes suivants
    soldes = {nom: valeur for nom, valeur in sortie["etat_projete"].items() if nom.endswith("Solde")}
    assert soldes == {"01/03 > Solde initial Solde": 1000, "05/03 > Loyer Solde": -200,
                      "10/03 > Salaire Solde": 1800, "15/03 > Impôts Solde": 900}
    violation, = sortie["violations"]
    assert (violation["variable"], violation["nature"]) == ("15/03 > Impôts Solde", "PLANCHER")
    assert violation["ecart"] == -100
    assert violation["rupture"][0]["amplitude_rupture"] == 500 and sortie["verdict_initial_z3"] == siw.CONFORME


def test_total_declare_incoherent_signale():
    faux = BUDGET.replace("| Total | 160 |", "| Total | 170 |")
    sortie = _simuler([faux], {})
    assert sortie["etat_initial"]["Total"] == 160000        # la formule fait foi, le total déclaré est signalé
    assert sortie["reserves"] == [{
        "code": "VALEUR_DECLAREE_INCOHERENTE",
        "source": "passage 1, tableau « Budget », ligne « Total », colonne « Budget 2026 »",
        "detail": "« Total » : 170 000 € déclaré, 160 000 € recalculé"}]


def test_lignes_homonymes_d_un_tableau():
    jumeau = siw.JumeauDecisionnel([SOUS_TOTAUX])
    assert [v.libelle for v in jumeau.variables if v.formule] == ["Sous-total (ligne 3)", "Sous-total (ligne 6)",
                                                                 "Total"]
    assert jumeau.ecrire(jumeau.variables[6].formule) == "Sous-total (ligne 3) + Sous-total (ligne 6)"
    with pytest.raises(siw.ErreurSimulation, match="ambiguë : « Sous-total \\(ligne 3\\) », « Sous-total"):
        siw.simuler([SOUS_TOTAUX], {"sous-total": 1})
    assert siw.simuler([SOUS_TOTAUX], {"primes": 5}).corps()["etat_projete"]["Total"] == 45


# ------------------------------------------------------------------------------------- réserves et couverture
def test_regle_sans_valeur_non_evaluee():
    sortie = _simuler(["Le montant est de 5 €. La trésorerie doit être d'au moins 10 €."], {"montant": 1})
    controle, = sortie["controles"]
    assert (controle["statut"], controle["motif"]) == (siw.NON_EVALUEE, "aucune valeur pour « trésorerie »")
    assert sortie["verdict_z3"] == siw.SANS_REGLE == "AUCUNE_REGLE_EVALUABLE"
    assert sortie["couverture"] == {"regles_extraites": 1, "regles_evaluees": 0, "regles_non_evaluees": 1,
                                    "toutes_regles_evaluees": False}
    assert sortie["verification_z3"]["requetes"] == 0 and sortie["marges_securite"]["minimale"] is None
    partielle = _simuler([("Le montant est de 5 €. Le montant ne peut pas dépasser 6 €. La trésorerie doit être "
                          "d'au moins 10 €.")], {"montant": 1})
    assert partielle["verdict_z3"] == siw.CONFORME and partielle["couverture"]["toutes_regles_evaluees"] is False


def test_condition_illisible_et_portee_jamais_generalisees():
    pme = _simuler(["Si le client est une PME, le taux ne peut pas dépasser 3 %. Le taux est de 4 %."], {})
    assert pme["regles"] == [] and pme["verdict_z3"] == siw.SANS_REGLE
    assert pme["reserves"] == [{"code": "CONDITION_NON_LUE", "source": "passage 1, phrase 1",
                                "detail": "Si le client est une PME, le taux ne peut pas dépasser 3 %"}]
    sauf = _simuler(["Le taux ne dépasse pas 3 % sauf pour les filiales. Le taux est de 4 %."], {})
    assert sauf["regles"] == [] and sauf["reserves"][0]["code"] == "PORTEE_NON_LUE"
    portee = _simuler(["Pour les PME, le taux ne peut pas dépasser 3 %. Le taux est de 4 %."], {})
    controle, = portee["controles"]
    assert (controle["variable"], controle["statut"]) == ("taux pour les PME", siw.NON_EVALUEE)
    apres = siw.JumeauDecisionnel(["Le budget est de 10 k€ pour les filiales."])
    assert apres.variables[0].libelle == "budget pour les filiales" and apres.variables[0].declaree == 10000


def test_seuil_sans_sens_et_formule_ecartee():
    jumeau = siw.JumeauDecisionnel([("Le seuil d'alerte de l'exposition est de 400 000 €. La marge est égale au prix "
                                    "moins le coût. Le prix est de 9 €. Le seuil de vigilance est égal à 2 fois "
                                    "le prix.")])
    assert [v.libelle for v in jumeau.variables] == ["prix", "marge"] and jumeau.regles == ()
    assert [r["code"] for r in jumeau.reserves] == ["BORNE_SANS_SENS", "FORMULE_ECARTEE"]
    assert "« coût »" in jumeau.reserves[1]["detail"] and jumeau.initial == [9, None]


def test_unites_incompatibles():
    sortie = _simuler(["Le délai est de 60 jours au plus. Le délai est de 2 mois."], {})
    controle, = sortie["controles"]
    assert controle["statut"] == siw.NON_EVALUEE
    assert controle["motif"] == "unités incompatibles pour « délai » : jours et mois"


def test_regle_relue_et_formule_surnumeraire():
    regle = "Le montant ne peut pas dépasser 100 €."
    jumeau = siw.JumeauDecisionnel([regle, regle, ("Le coût est égal au prix plus 1. Le coût est égal au prix "
                                                  "plus 2. Le prix est de 5 €.")])
    assert len(jumeau.regles) == 1 and jumeau.initial[jumeau.designer("coût")] == 6
    assert [r["code"] for r in jumeau.reserves] == ["FORMULE_SURNUMERAIRE"]


def test_plafond_des_points_de_rupture():
    postes = [f"Poste{chr(65 + rang)}x" for rang in range(10)]
    tableau = ("| Poste | Montant | Plafond |\n|---|---:|---:|\n" + "".join(f"| {p} | 10 | 20 |\n" for p in postes)
               + "| Total | 100 | 150 |\n")
    sortie = _simuler([tableau], dict.fromkeys(postes, 1))
    assert sum(len(c["rupture"]) for c in sortie["controles"]) == siw.MAX_RUPTURES == 8
    assert [r["code"] for r in sortie["reserves"]] == ["RUPTURE_NON_CALCULEE"]
    assert sortie["verdict_z3"] == siw.CONFORME and sortie["etat_projete"]["Total"] == 110


# ------------------------------------------------------------------------------------------------ scénario
def test_scenario_mixte_absolu_et_relatif():
    scenario = siw.ScenarioWhatIf((siw.PerturbationParametrique("montant", 10, siw.RELATIF_PCT),
                                   siw.PerturbationParametrique("frais", 500)), nom="hausse modérée")
    rapport = siw.SimulateurImpactWhatIf(POLITIQUE).simuler(scenario)
    corps = rapport.corps()
    assert corps["scenario"]["nom"] == "hausse modérée"
    assert [(p["variable"], p["mode"], p["valeur_projetee"]) for p in corps["scenario"]["perturbations"]] == [
        ("montant du prêt", "RELATIF_PCT", 88000), ("frais", "ABSOLU", 2000)]
    assert corps["etat_projete"]["coût total"] == 88000 + 3520 + 2000 and rapport.conforme
    assert siw.ScenarioWhatIf.depuis(scenario) is scenario
    assert siw.ScenarioWhatIf.depuis({"a": 1}, True).perturbations == (
        siw.PerturbationParametrique("a", 1, siw.RELATIF_PCT),)


def test_un_jumeau_plusieurs_scenarios():
    simulateur = siw.SimulateurImpactWhatIf(POLITIQUE)
    assert simulateur.regles == siw.extraire_regles(POLITIQUE) and len(simulateur.regles) == 7
    verdicts = [simulateur.simuler({"montant": pct}, True).verdict for pct in (0, 10, 20, 30)]
    assert verdicts == [siw.CONFORME, siw.CONFORME, siw.VIOLATION, siw.VIOLATION]
    assert simulateur.simuler({"montant": 10}, True).vers_dict()["certificat"] == \
        siw.simuler_impact_whatif(POLITIQUE, {"montant": 10}, True)["certificat"]


# ---------------------------------------------------------------------------------------------- certificat
def test_determinisme_du_hash_sha256():
    premier = _simuler(POLITIQUE, {"montant": 25000, "taux": -1})
    second = _simuler(POLITIQUE, {"taux": -1, "montant": 25000})         # l'ordre du dictionnaire ne compte pas
    empreinte = premier["certificat"]["empreinte_sha256"]
    assert empreinte == second["certificat"]["empreinte_sha256"]
    assert len(empreinte) == 64 and int(empreinte, 16) >= 0 and premier["certificat"]["algorithme"] == "SHA-256"
    assert {cle: valeur for cle, valeur in premier.items() if cle not in siw.HORS_SCELLE} == \
        {cle: valeur for cle, valeur in second.items() if cle not in siw.HORS_SCELLE}
    autre = _simuler(POLITIQUE, {"montant": 25001, "taux": -1})
    assert autre["certificat"]["empreinte_sha256"] != empreinte
    assert autre["certificat"]["scenario_sha256"] != premier["certificat"]["scenario_sha256"]
    assert autre["certificat"]["corpus_sha256"] == premier["certificat"]["corpus_sha256"]
    autre_corpus = _simuler([*POLITIQUE, "La durée est de 12 mois."], {"montant": 25000, "taux": -1})
    assert autre_corpus["certificat"]["corpus_sha256"] != premier["certificat"]["corpus_sha256"]


def test_second_fil_meme_certificat():
    attendu = _simuler(POLITIQUE, {"montant": 20}, True)["certificat"]
    obtenus = []
    fil = threading.Thread(target=lambda: obtenus.append(siw.simuler_impact_whatif(POLITIQUE, {"montant": 20}, True)))
    fil.start()
    fil.join()
    assert obtenus[0]["certificat"] == attendu


def test_la_latence_n_est_pas_scellee():
    sortie = _simuler(POLITIQUE, {"montant": 20}, True)
    sortie["latence_ms"], sortie["dans_budget_latence"] = 999.0, False
    assert siw.verifier_certificat(sortie)
    assert sortie["budget_latence_ms"] == siw.BUDGET_LATENCE_MS == 15.0


@pytest.mark.parametrize("alteration", [
    lambda s: s.__setitem__("verdict_z3", siw.CONFORME),
    lambda s: s["violations"].clear(),
    lambda s: s["etat_projete"].__setitem__("montant du prêt", 90000),
    lambda s: s["controles"][0].__setitem__("marge", 99999),
    lambda s: s["regles"][0].__setitem__("limite", 200000),
    lambda s: s["scenario"]["perturbations"][0].__setitem__("amplitude", 5),
    lambda s: s["certificat"].__setitem__("empreinte_sha256", "0" * 64),
    lambda s: s.pop("couverture"),
    lambda s: s.pop("certificat"),
])
def test_toute_alteration_casse_le_certificat(alteration):
    sortie = copy.deepcopy(_simuler(POLITIQUE, {"montant": 20}, True))
    alteration(sortie)
    assert not siw.verifier_certificat(sortie)
    assert not siw.verifier_certificat("rapport") and not siw.verifier_certificat({})


def test_objets_du_rapport():
    rapport = siw.simuler(POLITIQUE, {"montant": 20}, True)
    assert isinstance(rapport, siw.RapportSimulationWhatIf) and not rapport.conforme
    assert all(isinstance(r, siw.RegleParametrique) for r in rapport.regles)
    assert isinstance(rapport.regles[3].condition, siw.ConditionSeuil)
    sortie = rapport.vers_dict()
    assert (sortie["schema"], sortie["version"]) == (siw.SCHEMA, "1.49")
    assert (siw.SCHEMA, siw.VERSION) == ("usine-gnj/simulateur-whatif/1", "1.49")
    assert set(sortie) == {"schema", "version", "tokens_cloud", "corpus_sha256", "verdict_z3", "verdict_initial_z3",
                           "scenario", "regles", "etat_initial", "etat_projete", "variables", "controles",
                           "violations", "marges_securite", "couverture", "reserves", "verification_z3", "certificat",
                           "latence_ms", "budget_latence_ms", "dans_budget_latence"}
    assert rapport.marge_minimale == sortie["marges_securite"]["minimale"]
    assert sortie["verification_z3"]["version"] == z3.get_version_string()
    assert (siw.VERDICTS, siw.STATUTS, siw.NATURES, siw.MODES) == (
        ("SCENARIO_CONFORME_Z3", "VIOLATION_SEUIL_Z3", "INDETERMINE_Z3", "AUCUNE_REGLE_EVALUABLE"),
        ("RESPECTEE_Z3", "VIOLATION_SEUIL_Z3", "INDETERMINE_Z3", "NON_EVALUEE"),
        ("PLAFOND", "PLANCHER", "OBLIGATION"), ("ABSOLU", "RELATIF_PCT"))


# ---------------------------------------------------------------------------------------------- preuve Z3
def test_z3_rejoue_la_propagation_et_refuse_un_calcul_faux():
    jumeau = siw.JumeauDecisionnel(POLITIQUE)
    montant = jumeau.designer("montant")
    preuve = siw._PreuveZ3(jumeau, list(jumeau.regles), {montant: siw.RELATIF_PCT})
    projete = jumeau.evaluer({montant: (Fraction(20), siw.RELATIF_PCT)})
    statuts = preuve.juger({montant: Fraction(20)}, projete)
    assert statuts == [siw.RESPECTEE] * 3 + [siw.VIOLATION] + [siw.RESPECTEE] * 3 and preuve.requetes == 2
    fausse = list(projete)
    fausse[jumeau.designer("coût total")] += 1              # une valeur que Z3 ne retrouve pas : rien n'est prouvé
    assert preuve.juger({montant: Fraction(20)}, fausse) is None
    regle = jumeau.regles[0]
    assert preuve.rupture(regle, montant, {montant: Fraction(20)}, Fraction(25)) is True
    assert preuve.rupture(regle, montant, {montant: Fraction(20)}, Fraction(24)) is False
    assert preuve.cone == list(range(len(jumeau.variables))) and set(preuve.x) == set(preuve.cone)
    assert preuve.solveur.num_scopes() == 1                 # la portée de la simulation, jugements refermés
    preuve.fermer()
    assert preuve.solveur.num_scopes() == 0


def test_le_solveur_du_fil_est_rendu_propre():
    """Une simulation interrompue laisse une portée ouverte : la suivante repart du solveur nu."""
    attendu = _simuler(POLITIQUE, {"montant": 20}, True)["certificat"]
    _, solveur, constantes = siw._session()
    jumeau = siw.JumeauDecisionnel([BUDGET])
    siw._PreuveZ3(jumeau, list(jumeau.regles), {})          # jamais fermée
    assert solveur.num_scopes() == 1
    assert _simuler(POLITIQUE, {"montant": 20}, True)["certificat"] == attendu
    assert solveur.num_scopes() == 0 and siw._session()[1] is solveur and constantes is siw._session()[2]
    with pytest.raises(siw.ErreurSimulation, match="division par zéro"):
        siw.simuler([ENDETTEMENT], {"revenus": -100}, True)
    assert solveur.num_scopes() == 0


def test_indetermine_si_z3_ne_conclut_pas(monkeypatch):
    monkeypatch.setattr(siw._PreuveZ3, "_juger", lambda self: z3.unknown)
    sortie = _simuler(POLITIQUE, {"montant": 20}, True)
    assert sortie["verdict_z3"] == sortie["verdict_initial_z3"] == siw.INDETERMINE == "INDETERMINE_Z3"
    assert {c["statut"] for c in sortie["controles"]} == {siw.INDETERMINE}
    assert sortie["violations"] == [] and all(c["rupture"] == [] for c in sortie["controles"])


def test_rupture_ecartee_si_la_dependance_n_est_pas_affine():
    passages = [("La surface est égale au côté multiplié par le côté. Le côté vaut 3. La surface ne peut pas "
                "dépasser 16.")]
    sortie = _simuler(passages, {"côté": 0.5})
    controle, = sortie["controles"]
    assert (controle["statut"], controle["valeur_projetee"], controle["rupture"]) == (siw.RESPECTEE, 12.25, [])
    assert _simuler(passages, {"côté": 2})["violations"][0]["ecart"] == 9


# ------------------------------------------------------------------------------------------------ latence
def test_un_corpus_deja_lu_n_est_pas_relu():
    siw._jumeau_connu.cache_clear()
    premier, second = siw.SimulateurImpactWhatIf(POLITIQUE), siw.SimulateurImpactWhatIf(list(POLITIQUE))
    assert premier.jumeau is second.jumeau and siw._jumeau_connu.cache_info().hits == 1
    structure = ptz.extraire_tableaux(BUDGET)[0]            # un tableau remis en objet est relu à chaque fois
    assert siw.SimulateurImpactWhatIf([structure]).jumeau is not siw.SimulateurImpactWhatIf([structure]).jumeau
    avant = copy.deepcopy(premier.jumeau.reserves), list(premier.jumeau.initial)
    premier.simuler({"montant": 25000})
    assert (premier.jumeau.reserves, premier.jumeau.initial) == avant


def test_latence_sous_15_ms_sans_cache():
    """Passages relus et jumeau rebâti à chaque appel : la latence tient encore sous le plafond."""
    siw.simuler(POLITIQUE, {"montant": 20}, True)
    mesures = []
    for _ in range(15):
        siw._jumeau_connu.cache_clear()
        debut = time.perf_counter()
        siw.simuler(POLITIQUE, {"montant": 20}, True)
        mesures.append((time.perf_counter() - debut) * 1000)
    assert statistics.median(mesures) < 15.0, mesures


def test_latence_sous_15_ms():
    cas = ((POLITIQUE, {"montant": 20}, True), (POLITIQUE, {"montant": 25000, "taux": -1}, False),
           ([BUDGET], {"Travaux": 20}, True), ([FACTURE], {"Licences Quantité": 5}, False), (POLITIQUE, {}, False))
    for passages, perturbations, relatif in cas:
        siw.simuler(passages, perturbations, relatif)       # premier appel : contexte Z3 du fil
        mesures = []
        for _ in range(15):
            debut = time.perf_counter()
            rapport = siw.simuler(passages, perturbations, relatif)
            mesures.append((time.perf_counter() - debut) * 1000)
        assert statistics.median(mesures) < 15.0, mesures
        assert 0.0 < rapport.latence_ms < 15.0
        assert rapport.vers_dict()["dans_budget_latence"] is True


# ------------------------------------------------------------------------------------------------ refus
@pytest.mark.parametrize(("passages", "perturbations", "relatif", "motif"), [
    ("Le montant est de 5 €.", {}, False, "passages : une liste"),
    ([], {}, False, "au moins un passage"),
    (["x"] * 65, {}, False, "trop de passages"),
    (["Le montant est de 5 €.", 12], {}, False, "passage 2 : un texte non vide"),
    (["   "], {}, False, "passage 1 : un texte non vide"),
    (["x" * 200_001], {}, False, "passages trop volumineux"),
    (POLITIQUE, [("montant", 1)], False, "perturbations : un dictionnaire"),
    (POLITIQUE, {"montant": 1}, "oui", "mode_relatif_pct : un booléen"),
    (POLITIQUE, {"montant": True}, False, "un nombre fini est attendu"),
    (POLITIQUE, {"montant": float("nan")}, False, "un nombre fini est attendu"),
    (POLITIQUE, {"montant": "20"}, False, "un nombre fini est attendu"),
    (POLITIQUE, {"": 1}, False, "un nom de grandeur"),
    (POLITIQUE, {"loyer": 1}, False, "perturbation « loyer » : grandeur inconnue \\(grandeurs lues : « montant du"),
    (POLITIQUE, {"le": 1}, False, "grandeur inconnue"),
    (["Le montant du prêt est de 5 €. Le montant des frais est de 1 €."], {"montant": 1}, False,
     "perturbation « montant » ambiguë : « montant du prêt », « montant des frais »"),
    (POLITIQUE, {"montant": 1, "montant du prêt": 2}, False, "est déjà perturbée"),
    (POLITIQUE, {"montant": -101}, True, "une baisse ne peut pas dépasser 100 %"),
    (["La marge est égale au prix moins le coût."], {"marge": 1}, False, "n'a pas de valeur initiale"),
    (["Le montant est de 80 000 €. Le montant est de 90 000 €."], {}, False,
     "état initial contradictoire : « montant » vaut 80 000 € \\(passage 1, phrase 1\\) et 90 000 €"),
    (["Le stock est égal aux achats plus 1. Les achats sont égaux au stock plus 1."], {}, False,
     "formules en cycle : « stock », « achats »"),
    ([ENDETTEMENT], {"revenus": -100}, True, "division par zéro dans la formule de « taux d'endettement »"),
    (["| A | B |\n|---|---|\n" + "| x | 1 |\n" * 10_001], {}, False, "passage 1 : tableau trop volumineux"),
])
def test_refus_des_entrees_hors_bornes(passages, perturbations, relatif, motif):
    with pytest.raises(siw.ErreurSimulation, match=motif):
        siw.simuler(passages, perturbations, relatif)


def test_refus_d_un_scenario_mal_forme():
    simulateur = siw.SimulateurImpactWhatIf(POLITIQUE)
    with pytest.raises(siw.ErreurSimulation, match="mode 'TRIPLE' inconnu"):
        simulateur.simuler(siw.ScenarioWhatIf((siw.PerturbationParametrique("montant", 1, "TRIPLE"),)))
    trop = siw.ScenarioWhatIf(tuple(siw.PerturbationParametrique("montant", 1) for _ in range(33)))
    with pytest.raises(siw.ErreurSimulation, match="trop de perturbations : 32 au plus"):
        simulateur.simuler(trop)
    with pytest.raises(siw.ErreurSimulation, match="trop de grandeurs : 256 au plus"):
        siw.JumeauDecisionnel([" ".join(f"Le poste numéro {rang} est de {rang} €." for rang in range(100, 400))])
    with pytest.raises(siw.ErreurSimulation, match="trop de règles : 128 au plus"):
        siw.extraire_regles([" ".join(f"Le poste numéro {rang} ne peut pas dépasser {rang} €."
                                      for rang in range(100, 230))])


# ---------------------------------------------------------------------------------------------- utilitaires
def test_utilitaires_de_lecture():
    assert siw._plat("L’Études  dépassé\u00a0– Œ") == "l'etudes  depasse - œ" and len(siw._plat("ÉÈÀ’")) == 4
    assert [siw._racine(m) for m in ("totales", "total", "taux", "delais", "frais", "an")] == [
        "total", "total", "tau", "delai", "frai", "an"]
    assert siw._racines("le montant du pret et les frais") == ["montant", "pret", "frai"]
    assert siw._cles("Le montant du prêt") == siw._cles("montants des prêts") == {"montant", "pret"}
    assert siw._libelle("  Le  montant du prêt : ") == "montant du prêt" and siw._libelle("l'effectif") == "effectif"
    unites = ("k€", "m€", "mds €", "millions d'euros", "%", "jours ouvres", "mois", "etp", "")
    assert [siw._unite(u) for u in unites] == [
        ("€", 1000), ("€", 10 ** 6), ("€", 10 ** 9), ("€", 10 ** 6), ("%", 1), ("jours", 1), ("mois", 1), ("ETP", 1),
        ("", 1)]
    nombre = siw._lire_nombre("vaut 1 250,5 k€ net", 5)
    assert nombre == siw._Nombre(Fraction(1250500), "€", 15, 1000)
    assert siw._lire_nombre("vaut -3.5 %", 5).valeur == Fraction(-7, 2) and siw._lire_nombre("vaut peu", 5) is None
    assert siw._fraction(0.1, "x") == Fraction(1, 10) and siw._fraction(3, "x") == 3
    with pytest.raises(siw.ErreurSimulation, match="x : un nombre fini"):
        siw._fraction(float("inf"), "x")
    assert siw._decouper("a et b et c", 0, 11, siw._RE_ET)[1][:2] == (5, 6)
    arbre = ("S", ((1, ("V", 0)), (-1, ("P", ("N", 2), ("D", ("V", 1), ("V", 2))))))
    assert [feuille[1] for feuille in siw._feuilles(arbre)] == [0, 1, 2]


def test_utilitaires_de_calcul_et_d_ecriture():
    assert (siw._num(Fraction(5)), siw._num(Fraction(1, 4)), siw._num(None)) == (5, 0.25, None)
    assert (siw._exact(Fraction(7, 2)), siw._exact(Fraction(1, 3)), siw._exact(None)) == ("3.5", "1/3", None)
    assert siw._ecrit(Fraction(120000), "€") == "120 000 €" and siw._ecrit(Fraction(15, 2), "%", True) == "+7,5 %"
    assert [siw._compare(Fraction(5), op, Fraction(5)) for op in siw.OPERATEURS] == [True, False, True, False, True]
    assert [siw._marge(op, Fraction(4), Fraction(5)) for op in siw.OPERATEURS] == [1, 1, -1, -1, -1]
    assert (siw._part(Fraction(1), Fraction(-4)), siw._part(Fraction(1), Fraction(0))) == (25.0, None)
    assert [siw._verdict(s) for s in ([], ["NON_EVALUEE"], ["RESPECTEE_Z3"], ["RESPECTEE_Z3", "INDETERMINE_Z3"],
                                      ["INDETERMINE_Z3", "VIOLATION_SEUIL_Z3"])] == [
        siw.SANS_REGLE, siw.SANS_REGLE, siw.CONFORME, siw.INDETERMINE, siw.VIOLATION]
    arbre = ("D", ("S", ((1, ("V", 0)), (-1, ("N", Fraction(1))))), ("V", 1))
    assert siw._calculer(arbre, [Fraction(7), Fraction(50)], frozenset({1})) == 12
    assert siw._calculer(arbre, [Fraction(7), Fraction(0)], frozenset()) is None
    assert siw._calculer(arbre, [None, Fraction(2)], frozenset()) is None
    jumeau = siw.JumeauDecisionnel(POLITIQUE)
    assert jumeau.tient(jumeau.regles[3], jumeau.initial) and jumeau.motif(jumeau.regles[0]) == ""
    assert jumeau.limite(jumeau.regles[4], jumeau.initial) == 100000        # limite paramétrique
    assert jumeau.limite(jumeau.regles[0], jumeau.initial) == 100000
    assert siw._certificat(siw.simuler(POLITIQUE, {}).corps())["nombre_regles"] == 7
    assert len(siw._empreinte_corpus(tuple(POLITIQUE))) == 64 and siw._valider_passages(POLITIQUE) == tuple(POLITIQUE)


def test_cli(tmp_path, capsys):
    fichier = tmp_path / "budget.md"
    fichier.write_text(BUDGET, encoding="utf-8")
    assert siw.main(["--fichier", str(fichier), "--perturbation", "Travaux=20", "--relatif"]) == 1
    sortie = json.loads(capsys.readouterr().out)
    assert sortie["verdict_z3"] == siw.VIOLATION and siw.verifier_certificat(sortie)
    assert siw.main(["--passage", POLITIQUE[0], "--passage", POLITIQUE[1], "--perturbation", "montant=10,5"]) == 0
    assert json.loads(capsys.readouterr().out)["etat_projete"]["montant du prêt"] == 80010.5
    assert siw.main(["--passage", POLITIQUE[0], "--perturbation", "montant"]) == 2
    assert "GRANDEUR=AMPLITUDE" in capsys.readouterr().err
    assert siw.main(["--fichier", str(tmp_path / "absent.md")]) == 2
    assert capsys.readouterr().err.startswith("refus : ")


# ---------------------------------------------------------------------------------------------- outil MCP
def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 34
    assert usine.OUTILS[-15] == "simuler_impact_whatif"
    outil = outils["simuler_impact_whatif"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"passages", "perturbations", "mode_relatif_pct"}
    assert schema["required"] == ["passages", "perturbations"]
    assert schema["properties"]["mode_relatif_pct"]["default"] is False
    assert all(m in outil.description for m in (
        *siw.VERDICTS, *siw.NATURES, siw.RESPECTEE, siw.NON_EVALUEE, "amplitude_rupture", "marge_avant_rupture",
        "ecart_exact", "etat_initial", "etat_projete", "marges_securite", "empreinte_sha256", "SHA-256", "15 ms",
        "0 token", "analyser_tableau_z3"))
    assert siw.VERSION == "1.49" and usine.VERSION == "1.62" and "simuler_impact_whatif" in usine.serveur.instructions
    assert "v1.62" in usine.serveur.instructions and "34 outils" in usine.__doc__


def test_mcp_simulation_conforme_et_violation(usine):
    conforme = _appeler(usine, {"passages": POLITIQUE, "perturbations": {"montant": 10}, "mode_relatif_pct": True})
    assert conforme["verdict_z3"] == siw.CONFORME and siw.verifier_certificat(conforme)
    violation = _appeler(usine, {"passages": [BUDGET], "perturbations": {"Travaux": 20}, "mode_relatif_pct": True})
    assert violation["verdict_z3"] == siw.VIOLATION and violation["violations"][0]["ecart_exact"] == "4000"
    assert violation["certificat"]["empreinte_sha256"] == \
        siw.simuler_impact_whatif([BUDGET], {"Travaux": 20}, True)["certificat"]["empreinte_sha256"]
    absolu = _appeler(usine, {"passages": POLITIQUE, "perturbations": {"montant": 25000}})
    assert absolu["etat_projete"]["montant du prêt"] == 105000 and len(absolu["violations"]) == 4
    direct = usine.simuler_impact_whatif(POLITIQUE, {"montant": 25000})
    assert direct["certificat"] == absolu["certificat"] and direct["tokens_cloud"] == 0


def test_mcp_refus(usine):
    with pytest.raises(usine.ToolError, match="grandeur inconnue"):
        asyncio.run(usine.serveur.call_tool("simuler_impact_whatif",
                                            {"passages": POLITIQUE, "perturbations": {"loyer": 1}}))
    with pytest.raises(usine.ToolError, match="au moins un passage"):
        asyncio.run(usine.serveur.call_tool("simuler_impact_whatif", {"passages": [], "perturbations": {}}))
    with pytest.raises(usine.ToolError, match="une baisse ne peut pas dépasser 100 %"):
        usine.simuler_impact_whatif(POLITIQUE, {"montant": -150}, True)
