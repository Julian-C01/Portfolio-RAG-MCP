"""Compilateur de contexte en graphe de preuves (v1.44, étape 55) : propositions atomiques sourcées, graphe orienté
acyclique typé, preuve Z3 (SAT, UNSAT et cœur minimal), exceptions, périodes, blocs fractals de l'étape 53,
certificat SHA-256, latence et outil MCP."""
import asyncio
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import threading
import time
from fractions import Fraction
from pathlib import Path

import pytest

from src import compilateur_graphe_preuves as cgp
from src import decoupage_fractal_entropie as dfe
from src import tribunal_contrefactuel as tc

RACINE = Path(__file__).resolve().parents[1]
Q = "Quel est le plafond de déduction ?"
P_REGLE = "Le plafond de déduction est fixé à 15 % du revenu imposable."
P_NOTE = "Selon la note interne, le plafond de déduction atteint 25 % du revenu imposable."
P_DEROGATION = "Par dérogation, le plafond de déduction est porté à 25 % pour les jeunes entreprises innovantes."
P_FRANCHISE = "La franchise est de 200 € par sinistre."
P_TAUX = "Le taux appliqué à la déduction est de 12 % du revenu imposable."
P_GARANTIE = "La garantie couvre les dégâts des eaux."
COHERENT = [f"{P_REGLE} {P_FRANCHISE}", f"{P_TAUX} {P_GARANTIE}"]
CONTRADICTOIRE = [P_REGLE, P_NOTE]
EXCEPTION = [P_REGLE, P_DEROGATION]
JEI = "entrepris innovant jeun"
DOCUMENT = ("# Règlement fiscal\n\nLe plafond de déduction est fixé à 15 % du revenu imposable. La franchise est de "
            "200 € par sinistre. Le délai de paiement est de 30 jours.\n\n# Note interne\n\nSelon la note interne, "
            "le plafond de déduction atteint 25 % du revenu imposable. La garantie couvre les dégâts des eaux.\n")


def sans_latence(graphe: dict) -> dict:
    return {cle: valeur for cle, valeur in graphe.items() if cle not in ("latence_ms", "appels_z3")}


def aretes(graphe: dict) -> set:
    return {(arete["source"], arete["type"], arete["cible"]) for arete in graphe["aretes"]}


def mondes(graphe: dict) -> dict:
    return {monde["monde"]: monde["resultat"] for monde in graphe["verification_z3"]["mondes"]}


def ordre_valide(graphe: dict) -> bool:
    place = {identifiant: rang for rang, identifiant in enumerate(graphe["ordre_topologique"])}
    return (sorted(place) == sorted(noeud["id"] for noeud in graphe["noeuds"])
            and all(place[arete["source"]] < place[arete["cible"]] for arete in graphe["aretes"]))


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, outil: str, arguments: dict):
    return asyncio.run(usine.serveur.call_tool(outil, arguments))


def _sortie(resultat) -> dict:
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


# ------------------------------------------------------------------------------------------------ graphe cohérent

def test_dag_coherent_valide_sat_par_z3():
    graphe = cgp.compiler_graphe_preuves(Q, COHERENT)
    assert (graphe["schema"], graphe["version"], graphe["tokens_cloud"]) == (cgp.SCHEMA, "1.44", 0)
    assert graphe["verdict"] == cgp.COHERENT_Z3 and graphe["conflits"] == []
    z3 = graphe["verification_z3"]
    assert z3["solveur"] == "z3" and z3["resultat"] == "sat" and z3["paires_incompatibles"] == []
    assert mondes(graphe) == {cgp.MONDE_GENERAL: "sat"} and graphe["appels_z3"] >= 1 and z3["contraintes"] >= 4
    assert [noeud["id"] for noeud in graphe["noeuds"]] == ["N1", "N2", "N3", "N4"]
    assert aretes(graphe) == {("N3", cgp.PRECISE, "N1")}   # 12 % sous le plafond de 15 % : compatible, prouvé SAT
    assert ordre_valide(graphe) and cgp.controler_graphe(graphe, COHERENT) == []
    assert graphe["statistiques"]["propositions"] == 4 and graphe["statistiques"]["numeriques"] == 3
    assert graphe["statistiques"]["aretes"] == {"IMPLIQUE": 0, "EXCEPTE": 0, "CONTREDIT": 0, "PRECISE": 1}
    contexte = graphe["contexte_epure"]
    assert contexte["ecartees"] == [] and len(contexte["propositions"]) == 4
    assert all(phrase in contexte["texte"] for phrase in (P_REGLE, P_FRANCHISE, P_TAUX, P_GARANTIE))


def test_noeud_preuve_porte_entite_predicat_valeur_periode_polarite_et_hash():
    passage = "En 2024, le groupe Acme plafonne la déduction à 15 % du revenu imposable."
    (noeud,) = cgp.extraire_propositions([{"texte": passage, "source": "rapport-acme"}], Q)
    assert isinstance(noeud, cgp.NoeudPreuve) and noeud.id == "N1" and noeud.grandeur == "G1"
    assert noeud.entite == "acme" and "deduction" in noeud.predicat.split()
    assert (noeud.operateur, noeud.valeur, noeud.unite, noeud.libelle) == ("<=", 15.0, "%", "15 %")
    assert noeud.periode == (2024,) and noeud.polarite == cgp.AFFIRMATIVE and noeud.condition is None
    assert noeud.source == "rapport-acme" and noeud.extrait == passage and 0 < noeud.pertinence <= 1
    assert noeud.hash_sha256 == hashlib.sha256(passage.encode("utf-8")).hexdigest()
    assert set(noeud.vers_dict()) == {
        "id", "grandeur", "entite", "predicat", "operateur", "valeur", "unite", "libelle", "approximatif",
        "periode", "polarite", "condition", "sauf", "source", "hash_sha256", "extrait", "pertinence"}


def test_proposition_logique_sans_valeur_et_phrase_muette():
    affirmee, niee = cgp.extraire_propositions([P_GARANTIE, "La garantie ne couvre pas le vol du véhicule."])
    assert affirmee.operateur is affirmee.valeur is affirmee.unite is None
    assert (affirmee.polarite, niee.polarite) == (cgp.AFFIRMATIVE, cgp.NEGATIVE)
    graphe = cgp.compiler_graphe_preuves(Q, ["Oui. Sommaire.", P_REGLE])
    assert graphe["statistiques"]["phrases_sans_proposition"] >= 1 and len(graphe["noeuds"]) == 1


@pytest.mark.parametrize(("phrase", "operateur", "polarite"), [
    ("La déduction ne dépasse pas 15 % du revenu.", "<=", cgp.AFFIRMATIVE),
    ("La déduction ne peut pas dépasser 15 % du revenu.", "<=", cgp.AFFIRMATIVE),
    ("La déduction ne peut excéder 15 % du revenu.", "<=", cgp.AFFIRMATIVE),
    ("La remise est de 15 % au maximum.", "<=", cgp.AFFIRMATIVE),
    ("Le délai de livraison est plafonné à 15 jours ouvrés.", "<=", cgp.AFFIRMATIVE),
    ("The deduction is capped at 15% of income.", "<=", cgp.AFFIRMATIVE),
    ("The deduction shall not exceed 15% of income.", "<=", cgp.AFFIRMATIVE),
    ("The deduction does not exceed 15% of income.", "<=", cgp.AFFIRMATIVE),
    ("La remise est d'au moins 15 % du prix.", ">=", cgp.AFFIRMATIVE),
    ("Le taux de marge n'est pas inférieur à 15 %.", ">=", cgp.AFFIRMATIVE),
    ("The discount is at least 15% of the price.", ">=", cgp.AFFIRMATIVE),
    ("Le taux de marge est supérieur à 15 %.", ">", cgp.AFFIRMATIVE),
    ("Le taux de marge est inférieur à 15 %.", "<", cgp.AFFIRMATIVE),
    ("Le taux de marge est de 15 %.", "=", cgp.AFFIRMATIVE),
    ("Le taux de TVA n'est pas de 15 %.", "=", cgp.NEGATIVE),
    ("Le taux de TVA n'est plus de 15 %.", "=", cgp.NEGATIVE),   # « plus de » n'est pas ici un comparateur
])
def test_operateur_et_polarite_lus_dans_le_texte(phrase, operateur, polarite):
    (noeud,) = cgp.extraire_propositions([phrase])
    assert (noeud.operateur, noeud.valeur, noeud.polarite) == (operateur, 15.0, polarite)
    assert noeud.operateur in cgp.OPERATEURS
    assert not {"depass", "exced", "inferieur", "superieur", "plafond"} & set(noeud.predicat.split())


def test_utilitaires_de_lecture():
    assert cgp._cle("plafonds") == cgp._cle("plafond") and cgp._cles("plafond plafonds") == {cgp._cle("plafond")}
    assert cgp._fraction(0.1) == Fraction(1, 10) and cgp._fraction(12.4) == Fraction(62, 5)
    assert cgp._recouvre(frozenset("ab"), frozenset("abc")) and not cgp._recouvre(frozenset("ab"), frozenset("ac"))
    assert cgp._recouvre(frozenset("a"), frozenset("ab")) and not cgp._recouvre(frozenset(), frozenset("a"))
    assert cgp._etiquette(frozenset({"jeun", "entrepris"})) == "entrepris jeun" and cgp._etiquette(frozenset()) is None
    bas = "le taux n'est plus de 15 %"
    negations = cgp._negations(bas)
    assert [bas[debut:fin] for debut, fin, _ in negations] == ["n'est plus"]
    masque = cgp._masquer_particules(bas, negations)
    assert len(masque) == len(bas) and "plus" not in masque and cgp._masquer_particules(bas, ()) == bas
    (phrase,) = tc._dossier([P_REGLE])[0]
    (atome,), ecartees = cgp._atomes_phrase(phrase)
    assert ecartees == 0 and cgp._origine(atome) == (0, phrase.ordre) and cgp._enonce(atome) == "<= 15 %"
    assert cgp._fin(phrase.valeurs[0]) == phrase.valeurs[0].debut + len("15 %")


# --------------------------------------------------------------------------------------- contradictions prouvées

def test_contradiction_numerique_15_contre_25_prouvee_unsat():
    graphe = cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE)
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and graphe["verification_z3"]["resultat"] == "unsat"
    assert mondes(graphe) == {cgp.MONDE_GENERAL: "unsat"}
    (conflit,) = graphe["conflits"]
    assert conflit["coeur_minimal"] == ["N1", "N2"] and conflit["corroborants"] == []
    assert conflit["type"] == cgp.NUMERIQUE and conflit["monde"] == cgp.MONDE_GENERAL
    assert conflit["constat"] == "<= 15 % contre <= 25 %" and conflit["inter_sources"] is True
    assert conflit["sources"] == ["passage[0]", "passage[1]"] and conflit["pertinence"] == 1.0
    assert graphe["verification_z3"]["paires_incompatibles"] == [["N1", "N2"]]
    assert aretes(graphe) == {("N2", cgp.CONTREDIT, "N1")} and graphe["exceptions_resolues"] == []
    assert [noeud["valeur"] for noeud in graphe["noeuds"]] == [15.0, 25.0]
    assert {noeud["grandeur"] for noeud in graphe["noeuds"]} == {"G1"}
    assert cgp.controler_graphe(graphe, CONTRADICTOIRE) == []


def test_coeur_minimal_isole_le_seul_conflit():
    passages = [f"{P_REGLE} {P_FRANCHISE}", P_GARANTIE, f"{P_NOTE} Le délai de paiement est de 30 jours."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    (conflit,) = graphe["conflits"]
    litigieux = {noeud["id"]: noeud["extrait"] for noeud in graphe["noeuds"] if noeud["id"] in conflit["coeur_minimal"]}
    assert sorted(litigieux.values()) == sorted([P_REGLE, P_NOTE]) and len(graphe["noeuds"]) == 5
    contexte = graphe["contexte_epure"]
    assert contexte["ecartees"] == conflit["coeur_minimal"]
    assert [p["texte"] for p in contexte["propositions"]] == [P_FRANCHISE, P_GARANTIE,
                                                                 "Le délai de paiement est de 30 jours."]
    assert "Contradictions formelles" in contexte["texte"] and "K1 : <= 15 % contre <= 25 %" in contexte["texte"]
    assert f"] {P_REGLE}" not in contexte["texte"] and f"] {P_NOTE}" not in contexte["texte"]


def test_contradiction_logique_affirmation_contre_negation():
    passages = ["La garantie couvre le vol du véhicule.", "Le vol du véhicule est exclu de la garantie."]
    graphe = cgp.compiler_graphe_preuves("Le vol est-il couvert ?", passages)
    (conflit,) = graphe["conflits"]
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and conflit["type"] == cgp.LOGIQUE
    assert conflit["constat"] == "affirmé contre nié" and aretes(graphe) == {("N2", cgp.CONTREDIT, "N1")}
    assert [noeud["polarite"] for noeud in graphe["noeuds"]] == [cgp.AFFIRMATIVE, cgp.NEGATIVE]


def test_valeur_au_dessus_du_plafond_contredit_par_l_axiome():
    plafond = "La déduction ne peut dépasser 15 % du revenu."
    au_dessus = cgp.compiler_graphe_preuves(Q, [plafond, "La déduction appliquée est de 18 % du revenu."])
    assert au_dessus["verdict"] == cgp.CONTRADICTION_Z3 and au_dessus["conflits"][0]["constat"] == "<= 15 % contre = 18 %"
    en_dessous = cgp.compiler_graphe_preuves(Q, [plafond, "La déduction appliquée est de 12 % du revenu."])
    assert en_dessous["verdict"] == cgp.COHERENT_Z3 and aretes(en_dessous) == {("N2", cgp.PRECISE, "N1")}
    croises = cgp.compiler_graphe_preuves(Q, ["La remise est d'au moins 30 % du prix.",
                                              "La remise est de 20 % du prix au maximum."])
    assert croises["verdict"] == cgp.CONTRADICTION_Z3   # plancher au-dessus du plafond : inf <= sup est violé


def test_negation_d_une_valeur_contredit_son_affirmation():
    graphe = cgp.compiler_graphe_preuves("Quel est le taux ?", ["Le taux de TVA est de 20 %.",
                                                               "Le taux de TVA n'est pas de 20 %."])
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and graphe["conflits"][0]["constat"] == "= 20 % contre non = 20 %"
    autre = cgp.compiler_graphe_preuves("Quel est le taux ?", ["Le taux de TVA est de 20 %.",
                                                              "Le taux de TVA n'est pas de 10 %."])
    assert autre["verdict"] == cgp.COHERENT_Z3 and aretes(autre) == {("N1", cgp.IMPLIQUE, "N2")}


def test_approximation_toleree_a_cinq_pour_cent():
    environ = "Le taux de marge est d'environ 12 %."
    proche = cgp.compiler_graphe_preuves("Quelle marge ?", [environ, "Le taux de marge est de 12,4 %."])
    assert proche["verdict"] == cgp.COHERENT_Z3 and aretes(proche) == {("N2", cgp.IMPLIQUE, "N1")}
    assert proche["noeuds"][0]["approximatif"] is True and proche["noeuds"][1]["valeur"] == 12.4
    loin = cgp.compiler_graphe_preuves("Quelle marge ?", [environ, "Le taux de marge est de 14 %."])
    assert loin["verdict"] == cgp.CONTRADICTION_Z3 and loin["conflits"][0]["constat"] == "= environ 12 % contre = 14 %"


def test_enonces_equivalents_chaines_et_corroborants():
    passages = ["Le plafond de déduction est de 15 %.", "Le plafond de déduction est de 25 %.",
                "Le plafond de déduction est de 15 %."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert aretes(graphe) == {("N1", cgp.IMPLIQUE, "N3"), ("N2", cgp.CONTREDIT, "N1")}
    (conflit,) = graphe["conflits"]
    assert conflit["coeur_minimal"] == ["N1", "N2"] and conflit["corroborants"] == ["N3"]
    assert graphe["contexte_epure"]["ecartees"] == ["N1", "N2", "N3"]
    assert graphe["contexte_epure"]["propositions"] == [] and ordre_valide(graphe)


def test_implication_prouvee_par_z3():
    graphe = cgp.compiler_graphe_preuves("Quelle marge ?", ["Le taux de marge est de 12 %.",
                                                           "Le taux de marge est inférieur à 15 %."])
    assert graphe["verdict"] == cgp.COHERENT_Z3 and aretes(graphe) == {("N1", cgp.IMPLIQUE, "N2")}
    assert "conséquence logique" in graphe["aretes"][0]["preuve"]
    assert graphe["ordre_topologique"] == ["N1", "N2"]


def test_intervalle_entre_a_et_b():
    intervalle = "Le taux de marge est compris entre 10 % et 15 %."
    basse, haute = cgp.extraire_propositions([intervalle])
    assert (basse.operateur, basse.valeur, haute.operateur, haute.valeur) == (">=", 10.0, "<=", 15.0)
    assert basse.predicat == haute.predicat == "marge taux" and basse.grandeur == haute.grandeur
    dedans = cgp.compiler_graphe_preuves("Quelle marge ?", [intervalle, "Le taux de marge est de 12 %."])
    dehors = cgp.compiler_graphe_preuves("Quelle marge ?", [intervalle, "Le taux de marge est de 18 %."])
    assert dedans["verdict"] == cgp.COHERENT_Z3 and dehors["verdict"] == cgp.CONTRADICTION_Z3
    assert dehors["conflits"][0]["coeur_minimal"] == ["N2", "N3"]   # seul le plafond de 15 % est en cause
    unite_unique = cgp.extraire_propositions(["Le taux de marge est compris entre 10 et 15 %."])
    assert [(n.operateur, n.valeur, n.unite) for n in unite_unique] == [(">=", 10.0, "%"), ("<=", 15.0, "%")]


# ------------------------------------------------------------------------------------- exceptions et conditions

def test_exception_valide_resout_le_conflit_apparent():
    graphe = cgp.compiler_graphe_preuves(Q, EXCEPTION)
    assert graphe["verdict"] == cgp.COHERENT_Z3 and graphe["conflits"] == []
    assert mondes(graphe) == {cgp.MONDE_GENERAL: "sat", JEI: "sat"}
    assert aretes(graphe) == {("N2", cgp.EXCEPTE, "N1")}
    assert graphe["exceptions_resolues"] == [{"exception": "N2", "regle": "N1", "condition": JEI,
                                             "constat": "<= 25 % au lieu de <= 15 %"}]
    regle, exception = graphe["noeuds"]
    assert regle["condition"] is None and exception["condition"] == JEI and regle["grandeur"] == exception["grandeur"]
    assert "unsat sans la condition" in graphe["aretes"][0]["preuve"]
    assert graphe["contexte_epure"]["ecartees"] == [] and P_DEROGATION in graphe["contexte_epure"]["texte"]
    assert graphe["statistiques"]["conditions"] == 1 and cgp.controler_graphe(graphe, EXCEPTION) == []
    # sans le marqueur de dérogation ni la clause de portée, les mêmes valeurs se contredisent
    assert cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE)["verdict"] == cgp.CONTRADICTION_Z3


def test_clause_de_portee_sans_marqueur_de_derogation():
    graphe = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction est de 15 %.",
                                             ("Le plafond de déduction est de 25 % pour les jeunes entreprises "
                                             "innovantes.")])
    assert graphe["verdict"] == cgp.COHERENT_Z3 and aretes(graphe) == {("N2", cgp.EXCEPTE, "N1")}
    meme_valeur = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction est de 15 %.",
                                                  ("Le plafond de déduction est de 15 % pour les jeunes "
                                                  "entreprises innovantes.")])
    assert aretes(meme_valeur) == {("N2", cgp.PRECISE, "N1")} and meme_valeur["exceptions_resolues"] == []
    # « pour la déduction » n'ajoute rien au « plafond de déduction » : pas de condition, le conflit demeure ;
    # la clause s'arrête au verbe, la valeur qui le suit est bien affirmée
    sans_condition = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction est de 15 %.",
                                                     "Le plafond pour la déduction est de 25 %."])
    assert sans_condition["verdict"] == cgp.CONTRADICTION_Z3
    en_tete = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction est de 15 %.",
                                              ("Pour les jeunes entreprises innovantes le plafond de déduction "
                                              "est de 25 %.")])
    assert en_tete["verdict"] == cgp.COHERENT_Z3 and aretes(en_tete) == {("N2", cgp.EXCEPTE, "N1")}


def test_derogation_sans_condition_distinctive_reste_une_contradiction():
    graphe = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction est de 15 %.",
                                             "Toutefois, le plafond de déduction est de 25 %."])
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and graphe["noeuds"][1]["condition"] is None
    assert aretes(graphe) == {("N2", cgp.CONTREDIT, "N1")}


def test_deux_exceptions_de_meme_condition_se_contredisent_dans_leur_monde():
    passages = ["Le plafond de déduction est de 15 %.",
                "Le plafond de déduction est de 25 % pour les jeunes entreprises innovantes.",
                "Pour les jeunes entreprises innovantes, le plafond de déduction est de 30 %."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and mondes(graphe) == {cgp.MONDE_GENERAL: "sat", JEI: "unsat"}
    (conflit,) = graphe["conflits"]
    assert conflit["monde"] == JEI and conflit["coeur_minimal"] == ["N2", "N3"]
    assert aretes(graphe) == {("N2", cgp.EXCEPTE, "N1"), ("N3", cgp.EXCEPTE, "N1"), ("N3", cgp.CONTREDIT, "N2")}
    assert graphe["contexte_epure"]["ecartees"] == ["N2", "N3"]   # la règle générale reste dans le contexte
    autres = cgp.compiler_graphe_preuves(Q, [*passages[:2], ("Le plafond de déduction est de 30 % pour les "
                                                             "associations sportives.")])
    assert autres["verdict"] == cgp.COHERENT_Z3 and len(mondes(autres)) == 3   # deux conditions, deux mondes


def test_regle_sauf_et_cas_declare():
    passages = ["Le délai de paiement est de 30 jours, sauf pour les administrations.",
                "Le délai de paiement des administrations est de 60 jours."]
    graphe = cgp.compiler_graphe_preuves("Quel est le délai de paiement ?", passages)
    regle, cas = graphe["noeuds"]
    assert regle["sauf"] == "administr" and regle["condition"] is None and cas["condition"] == "administr"
    assert graphe["verdict"] == cgp.COHERENT_Z3 and aretes(graphe) == {("N2", cgp.EXCEPTE, "N1")}
    sans_sauf = cgp.compiler_graphe_preuves("Quel est le délai de paiement ?", [
        "Le délai de paiement est de 30 jours.", passages[1]])
    assert sans_sauf["verdict"] == cgp.CONTRADICTION_Z3   # l'exception n'est déclarée nulle part


def test_derogation_anaphorique_rattachee_a_la_regle_qui_precede():
    graphe = cgp.compiler_graphe_preuves(Q, [(f"{P_REGLE} Toutefois, ce plafond est porté à 25 % pour les jeunes "
                                             "entreprises innovantes.")])
    assert graphe["verdict"] == cgp.COHERENT_Z3 and aretes(graphe) == {("N2", cgp.EXCEPTE, "N1")}
    assert graphe["noeuds"][0]["grandeur"] == graphe["noeuds"][1]["grandeur"]


def test_valeurs_ambigues_et_conditionnelles_ecartees():
    ambigu = cgp.compiler_graphe_preuves(Q, ["Le plafond de déduction passe de 15 % à 25 %."])
    assert ambigu["statistiques"]["valeurs_ecartees"] == 2 and ambigu["statistiques"]["numeriques"] == 0
    assert ambigu["verdict"] == cgp.COHERENT_Z3 and ambigu["noeuds"][0]["valeur"] is None
    passages = ["Le plafond de déduction est de 15 %.",
                "Si le revenu dépasse 10 000 €, le plafond de déduction est de 25 %.",
                "Le revenu moyen est de 8 000 €."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert [(n["valeur"], n["unite"]) for n in graphe["noeuds"]] == [(15.0, "%"), (25.0, "%"), (8000.0, "EUR")]
    assert "#10000EUR" in graphe["noeuds"][1]["condition"].split()   # le seuil qualifie la condition
    assert graphe["statistiques"]["valeurs_ecartees"] == 1 and graphe["verdict"] == cgp.COHERENT_Z3
    assert aretes(graphe) == {("N2", cgp.EXCEPTE, "N1")}


def test_phrase_a_deux_unites_cles_locales():
    passages = ["Le plafond de déduction est de 15 % et la franchise de 200 € par sinistre.",
                "La franchise est de 300 € par sinistre.", "Le plafond de déduction est de 15 %."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert [n["predicat"] for n in graphe["noeuds"]] == ["deduction", "franchis sinistr", "franchis sinistr",
                                                         "deduction"]
    assert aretes(graphe) == {("N1", cgp.IMPLIQUE, "N4"), ("N3", cgp.CONTREDIT, "N2")}
    assert graphe["conflits"][0]["constat"] == "= 200 € contre = 300 €"
    # la phrase qui porte le conflit sort du contexte entière, plafond compris
    assert [p["texte"] for p in graphe["contexte_epure"]["propositions"]] == [passages[2]]


# ----------------------------------------------------------------------------------------- périodes et entités

def test_periodes_distinctes_ne_se_contredisent_pas():
    passages = ["En 2023, le plafond de déduction était de 15 %.", "En 2024, le plafond de déduction est de 25 %."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert graphe["verdict"] == cgp.COHERENT_Z3 and graphe["aretes"] == []
    assert [n["periode"] for n in graphe["noeuds"]] == [[2023], [2024]]
    assert graphe["noeuds"][0]["grandeur"] == graphe["noeuds"][1]["grandeur"]
    meme_annee = cgp.compiler_graphe_preuves(Q, [*passages, "En 2024, le plafond de déduction est de 30 %."])
    assert meme_annee["verdict"] == cgp.CONTRADICTION_Z3
    assert meme_annee["conflits"][0]["coeur_minimal"] == ["N2", "N3"]


def test_proposition_sans_date_vaut_pour_toutes_les_periodes():
    passages = ["En 2023, le plafond de déduction était de 15 %.", "Le plafond de déduction est de 25 %.",
                "En 2024, le plafond de déduction est de 25 %."]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and graphe["conflits"][0]["coeur_minimal"] == ["N1", "N2"]
    assert aretes(graphe) == {("N2", cgp.CONTREDIT, "N1"), ("N2", cgp.IMPLIQUE, "N3")}


def test_entites_distinctes_ne_se_contredisent_pas():
    graphe = cgp.compiler_graphe_preuves(Q, ["Le groupe Acme applique un plafond de déduction de 15 %.",
                                             "Le groupe Globex applique un plafond de déduction de 25 %."])
    assert graphe["verdict"] == cgp.COHERENT_Z3 and graphe["aretes"] == []
    assert [n["entite"] for n in graphe["noeuds"]] == ["acme", "globex"]
    assert graphe["noeuds"][0]["grandeur"] != graphe["noeuds"][1]["grandeur"]
    meme = cgp.compiler_graphe_preuves(Q, ["Le groupe Acme applique un plafond de déduction de 15 %.",
                                           "Le groupe Acme applique un plafond de déduction de 25 %."])
    assert meme["verdict"] == cgp.CONTRADICTION_Z3


def test_pertinence_face_a_la_requete():
    graphe = cgp.compiler_graphe_preuves(Q, [P_REGLE, P_GARANTIE, P_NOTE])
    pertinences = [noeud["pertinence"] for noeud in graphe["noeuds"]]
    assert pertinences[0] == pertinences[2] == 1.0 and pertinences[1] == 0.0
    assert graphe["conflits"][0]["pertinence"] == 1.0
    hors_sujet = cgp.compiler_graphe_preuves("La garantie couvre-t-elle les dégâts des eaux ?", CONTRADICTOIRE)
    assert hors_sujet["conflits"][0]["pertinence"] == 0.0 and hors_sujet["verdict"] == cgp.CONTRADICTION_Z3


# -------------------------------------------------------------------------------------------------- acyclicité

def test_acyclicite_stricte_du_graphe():
    graphe = cgp.GrapheAcyclique(["A", "B", "C", "D"])
    graphe.ajouter("A", "B", cgp.IMPLIQUE)
    graphe.ajouter("B", "C", cgp.PRECISE)
    assert graphe.atteint("A", "C") and not graphe.atteint("C", "A") and graphe.atteint("D", "D")
    with pytest.raises(cgp.ErreurCycle, match="fermerait un cycle"):
        graphe.ajouter("C", "A", cgp.CONTREDIT)          # cycle de longueur 3
    with pytest.raises(cgp.ErreurCycle, match="fermerait un cycle"):
        graphe.ajouter("B", "A", cgp.EXCEPTE)            # cycle de longueur 2
    with pytest.raises(cgp.ErreurCycle, match="boucle"):
        graphe.ajouter("D", "D", cgp.IMPLIQUE)
    with pytest.raises(cgp.ErreurCycle, match="nœud inconnu"):
        graphe.ajouter("A", "Z", cgp.IMPLIQUE)
    with pytest.raises(cgp.ErreurCycle, match="type inconnu"):
        graphe.ajouter("A", "D", "CAUSE")
    with pytest.raises(cgp.ErreurCycle, match="déjà posée"):
        graphe.ajouter("A", "B", cgp.PRECISE)
    graphe.ajouter("A", "C", cgp.IMPLIQUE)               # un raccourci n'est pas un cycle
    graphe.ajouter("D", "A", cgp.PRECISE)
    assert graphe.aretes() == [("A", "B", cgp.IMPLIQUE), ("A", "C", cgp.IMPLIQUE), ("B", "C", cgp.PRECISE),
                               ("D", "A", cgp.PRECISE)]
    assert graphe.ordre_topologique() == ("D", "A", "B", "C")
    assert issubclass(cgp.ErreurCycle, cgp.ErreurCompilation) and issubclass(cgp.ErreurCompilation, ValueError)
    force = cgp.GrapheAcyclique(["A", "B"])
    force._successeurs["A"]["B"] = force._successeurs["B"]["A"] = cgp.IMPLIQUE   # cycle injecté sans `ajouter`
    force._entrants.update(A=1, B=1)
    with pytest.raises(cgp.ErreurCycle, match="aucun ordre topologique"):
        force.ordre_topologique()


def test_orientation_sans_cycle_quand_la_logique_tourne():
    # 12 % implique « < 15 % », « > 13 % » précise « < 15 % » et contredit 12 % : orientées au fil des identifiants,
    # ces trois arêtes fermeraient un cycle N1 -> N2 -> N3 -> N1
    passages = ["Le taux de marge est de 12 %.", "Le taux de marge est inférieur à 15 %.",
                "Le taux de marge est supérieur à 13 %."]
    graphe = cgp.compiler_graphe_preuves("Quelle marge ?", passages)
    assert aretes(graphe) == {("N1", cgp.IMPLIQUE, "N2"), ("N3", cgp.CONTREDIT, "N1"), ("N3", cgp.PRECISE, "N2")}
    assert graphe["ordre_topologique"] == ["N3", "N1", "N2"] and ordre_valide(graphe)
    assert cgp.controler_graphe(graphe, passages) == []
    orientees = cgp._orienter(3, [(0, 1, cgp.IMPLIQUE, "p")], [(1, 2, cgp.PRECISE, "p"), (0, 2, cgp.CONTREDIT, "p")])
    assert orientees == [(0, 1, cgp.IMPLIQUE, "p"), (2, 0, cgp.CONTREDIT, "p"), (2, 1, cgp.PRECISE, "p")]
    with pytest.raises(cgp.ErreurCycle, match="arêtes imposées"):
        cgp._orienter(2, [(0, 1, cgp.IMPLIQUE, "p"), (1, 0, cgp.IMPLIQUE, "p")], [])


def test_graphes_aleatoires_toujours_acycliques_et_reproductibles():
    hasard = random.Random(55)
    gabarits = ("Le taux de marge est de {v} %.", "Le taux de marge est inférieur à {v} %.",
                "Le taux de marge est supérieur à {v} %.", "Le taux de marge ne dépasse pas {v} %.",
                "Le taux de marge est d'au moins {v} %.", "En {a}, le taux de marge était de {v} %.",
                "Le taux de marge est de {v} % pour les filiales étrangères.",
                "Par dérogation, le taux de marge est porté à {v} % pour les jeunes entreprises innovantes.",
                "Le taux de marge n'est pas de {v} %.", "Le taux de marge est d'environ {v} %.")
    verdicts = set()
    for _ in range(40):
        passages = [hasard.choice(gabarits).format(v=hasard.choice((8, 10, 12, 15, 20)), a=hasard.choice((2023, 2024)))
                    for _ in range(hasard.randint(2, 9))]
        graphe = cgp.compiler_graphe_preuves("Quelle marge ?", passages)
        verdicts.add(graphe["verdict"])
        assert ordre_valide(graphe) and cgp.controler_graphe(graphe, passages) == [], passages
        assert all(arete["type"] in cgp.TYPES_ARETES for arete in graphe["aretes"])
        assert (graphe["verdict"] == cgp.CONTRADICTION_Z3) == bool(graphe["conflits"])
        for conflit in graphe["conflits"]:
            assert len(conflit["coeur_minimal"]) >= 2 and conflit["monde"] in mondes(graphe)
    assert verdicts == set(cgp.VERDICTS)


# ------------------------------------------------------------------------------------------------- session Z3

def test_session_z3_variables_axiomes_et_coeur_minimal():
    session = cgp._Session()
    mesure, plafond = session.variable("x", 0, 0), session.variable("sup", 0, 0)
    assert session.variable("x", 0, 0) is mesure and session.contraintes == 1   # axiome x <= sup posé une fois
    session.ajouter(mesure == session._rationnel(Fraction(18)))
    assert not session.insatisfiable() and session.verifications == 1
    session.ajouter(plafond == session._rationnel(Fraction(15)))
    assert session.insatisfiable() and session.verifications == 2 and session.contraintes == 3
    assert session.garde("jei") is session.garde("jei") and len(session.monde(None)) == 2
    analyse = cgp._analyser(tc._dossier([P_REGLE, P_NOTE, P_FRANCHISE])[0])
    assert analyse.classes == [0, 0, 1] and analyse.gardes == [frozenset()] * 3 and analyse.creneaux == [(0,)] * 3
    preuve = cgp._prouver(analyse)
    assert preuve.coeurs == [(cgp.MONDE_GENERAL, (0, 1))] and preuve.libres[0][:3] == (0, 1, cgp.CONTREDIT)
    assert preuve.equivalents == {0: [0], 1: [1], 2: [2]} and preuve.verifications >= 4
    assert preuve.mondes == [{"monde": cgp.MONDE_GENERAL, "resultat": "unsat", "conflits_propres": 1}]
    session = cgp._Session()
    for noeud, atome in enumerate(analyse.atomes):
        session.declarer(noeud, atome, analyse.classes[noeud], analyse.creneaux[noeud], None, ())
    assert session.coeur_z3([0, 1, 2], session.monde(None)) >= {0, 1}
    assert session.coeur([0, 1, 2], session.monde(None)) == [0, 1]      # la franchise n'est pas dans le cœur
    assert session.coeur([0, 2], session.monde(None)) is None
    assert session.insatisfiable(session.actifs[0], session.negation(0), session.brut)   # A et non A


def test_z3_sans_conclusion_refuse_de_certifier(monkeypatch):
    class SolveurMuet:
        def __init__(self, ctx=None):
            pass

        def set(self, *arguments, **options):
            pass

        def add(self, *contraintes):
            pass

        def check(self, *hypotheses):
            return cgp.z3.unknown

        def reason_unknown(self):
            return "timeout"

    monkeypatch.setattr(cgp.z3, "Solver", SolveurMuet)
    with pytest.raises(cgp.ErreurCompilation, match="Z3 n'a pas conclu : timeout"):
        cgp.compiler(Q, CONTRADICTOIRE)


def test_fils_concurrents_meme_certificat():
    reference = cgp.compiler(Q, CONTRADICTOIRE + EXCEPTION).signature
    signatures, erreurs = [], []

    def travailler():
        try:
            for _ in range(5):
                signatures.append(cgp.compiler(Q, CONTRADICTOIRE + EXCEPTION).signature)
        except Exception as exc:  # noqa: BLE001 - toute erreur d'un fil doit faire échouer le test
            erreurs.append(exc)

    fils = [threading.Thread(target=travailler) for _ in range(4)]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join()
    assert erreurs == [] and signatures == [reference] * 20


# ---------------------------------------------------------------------------------------- blocs fractals (étape 53)

def test_compatibilite_blocs_fractals_etape_53():
    decoupage = dfe.decouper(DOCUMENT)
    feuilles = list(decoupage.feuilles())
    assert all(isinstance(feuille, dfe.BlocFractal) for feuille in feuilles) and len(feuilles) >= 3
    reference = sans_latence(cgp.compiler_graphe_preuves(Q, feuilles))
    for forme in (decoupage, decoupage.vers_dict(), dfe.decouper_fractal(DOCUMENT),
                  [feuille.vers_passage() for feuille in feuilles]):
        assert sans_latence(cgp.compiler_graphe_preuves(Q, forme)) == reference
    blocs = {feuille.id: feuille for feuille in feuilles}
    assert reference["corpus"]["passages"] == len(feuilles) and reference["noeuds"]
    for noeud in reference["noeuds"]:
        bloc = blocs[noeud["source"]]                     # la source d'un nœud est l'identifiant de son bloc
        assert noeud["hash_sha256"] == bloc.hash_sha256 and noeud["extrait"] in bloc.texte
        assert DOCUMENT[bloc.debut:bloc.fin] == bloc.texte
    assert cgp.controler_graphe(reference, decoupage) == []


def test_contradiction_entre_blocs_fractals():
    decoupage = dfe.decouper(DOCUMENT)
    graphe = cgp.compiler_graphe_preuves(Q, decoupage)
    (conflit,) = graphe["conflits"]
    assert graphe["verdict"] == cgp.CONTRADICTION_Z3 and conflit["constat"] == "<= 15 % contre <= 25 %"
    assert conflit["inter_sources"] and set(conflit["sources"]) <= {feuille.id for feuille in decoupage.feuilles()}
    assert "La franchise est de 200 € par sinistre." in graphe["contexte_epure"]["texte"]


def test_passages_objets_et_sources_nommees():
    passages = [{"texte": "Le plafond de déduction est de 15 %.", "source": "code-fiscal"},
                {"content": "Le plafond de déduction est de 25 %.", "metadata": {"source": "note-2024"}}]
    graphe = cgp.compiler_graphe_preuves(Q, passages)
    assert graphe["conflits"][0]["sources"] == ["code-fiscal", "note-2024"]
    assert "(code-fiscal, note-2024)" in graphe["contexte_epure"]["texte"]
    coherent = cgp.compiler_graphe_preuves(Q, passages[:1])
    assert coherent["contexte_epure"]["texte"] == "[code-fiscal] Le plafond de déduction est de 15 %."


# ------------------------------------------------------------------------------------------ certificat SHA-256

def test_determinisme_du_hash_sha256():
    premier, second = cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE), cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE)
    assert sans_latence(premier) == sans_latence(second)
    empreinte = premier["signature"]["empreinte"]
    assert premier["signature"]["algorithme"] == "SHA-256" and len(empreinte) == 64 and int(empreinte, 16) >= 0
    assert cgp.verifier_signature(premier) and cgp.sceller(premier)["signature"] == premier["signature"]
    objet = cgp.compiler(Q, CONTRADICTOIRE)
    assert isinstance(objet, cgp.GraphePreuvesCertifie) and objet.signature == empreinte
    assert "latence_ms" not in objet.corps() and "signature" not in objet.corps()
    assert objet.vers_dict()["latence_ms"] == objet.latence_ms and "appels_z3" not in objet.corps()
    assert cgp.HORS_SCELLE == ("signature", "latence_ms", "appels_z3") and objet.appels_z3 >= 4
    assert cgp.verifier_signature({**premier, "appels_z3": 0, "latence_ms": 99.0})   # mesures hors scellé
    assert not cgp.verifier_signature({**premier, "verdict": cgp.COHERENT_Z3}) and not cgp.verifier_signature({})
    autres = (cgp.compiler(Q, CONTRADICTOIRE[::-1]), cgp.compiler(Q, EXCEPTION),
              cgp.compiler("Quel est le plafond ?", CONTRADICTOIRE), cgp.compiler(Q, [*CONTRADICTOIRE, P_GARANTIE]))
    assert len({empreinte, *(autre.signature for autre in autres)}) == 5
    corpus = hashlib.sha256("\n".join(hashlib.sha256(p.encode("utf-8")).hexdigest()
                                      for p in CONTRADICTOIRE).encode("ascii")).hexdigest()
    assert premier["corpus"] == {"passages": 2, "phrases": 2, "sha256": corpus}


def test_signature_stable_entre_processus():
    code = ("import json, sys\nfrom src import compilateur_graphe_preuves as cgp\n"
            "passages = json.loads(sys.argv[1])\n"
            "print(cgp.compiler(sys.argv[2], passages).signature)\n")
    passages = [*CONTRADICTOIRE, P_DEROGATION, P_FRANCHISE, ("Le plafond de déduction est de 30 % pour les "
                "jeunes entreprises innovantes.")]
    reference = cgp.compiler(Q, passages).signature
    for graine in ("1", "4242"):   # l'ordre d'itération des ensembles change avec la graine de hachage
        environnement = {**os.environ, "PYTHONHASHSEED": graine, "PYTHONIOENCODING": "utf-8"}
        sortie = subprocess.run([sys.executable, "-c", code, json.dumps(passages), Q], cwd=RACINE, text=True,
                                capture_output=True, env=environnement, check=True, timeout=120)
        assert sortie.stdout.strip() == reference


def test_controler_graphe_detecte_les_alterations():
    graphe = cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE)
    assert cgp.controler_graphe(graphe) == [] and cgp.controler_graphe(graphe, CONTRADICTOIRE) == []
    maquille = {**graphe, "verdict": cgp.COHERENT_Z3}
    assert any("signature" in a for a in cgp.controler_graphe(maquille))
    rescelle = cgp.sceller(maquille)                      # resceller ne suffit pas : le verdict reste incohérent
    assert cgp.verifier_signature(rescelle) and any("verdict" in a for a in cgp.controler_graphe(rescelle))
    cyclique = cgp.sceller({**graphe, "aretes": [*graphe["aretes"], {"source": "N1", "cible": "N2",
                                                                    "type": cgp.IMPLIQUE, "preuve": "ajout"}]})
    assert any("fermerait un cycle" in a for a in cgp.controler_graphe(cyclique))
    desordonne = cgp.sceller({**graphe, "ordre_topologique": graphe["ordre_topologique"][::-1]})
    assert any("ordre_topologique" in a for a in cgp.controler_graphe(desordonne))
    fuite = cgp.sceller({**graphe, "contexte_epure": {**graphe["contexte_epure"], "propositions": [
        {"noeuds": ["N1"], "source": "passage[0]", "hash_sha256": "0" * 64, "texte": P_REGLE}]}})
    assert any("contexte_epure" in a for a in cgp.controler_graphe(fuite))
    autres_passages = cgp.controler_graphe(graphe, [P_REGLE, P_GARANTIE])
    assert any("extrait introuvable" in a for a in autres_passages)
    assert any("ne le reproduit pas" in a for a in autres_passages)
    assert cgp.controler_graphe({"noeuds": []}) and cgp.controler_graphe(None)[-1].startswith("graphe illisible")


# ----------------------------------------------------------------------------------------------------- latence

def test_latence_inferieure_a_20_ms():
    for passages in (COHERENT, CONTRADICTOIRE, EXCEPTION):
        cgp.compiler(Q, passages)                         # premier appel du fil : création du contexte Z3
        murales, mesurees = [], []
        for _ in range(30):
            debut = time.perf_counter()
            graphe = cgp.compiler(Q, passages)
            murales.append((time.perf_counter() - debut) * 1000)
            mesurees.append(graphe.latence_ms)
        assert statistics.median(murales) < 20 and statistics.median(mesurees) < 20
        assert all(0 < mesure <= murale + 0.01 for mesure, murale in zip(mesurees, murales, strict=True))
    froides = []
    for _ in range(5):                                    # lecture des phrases sans cache : même borne
        tc._lire_en_cache.cache_clear()
        debut = time.perf_counter()
        cgp.compiler(Q, COHERENT + CONTRADICTOIRE + EXCEPTION)
        froides.append((time.perf_counter() - debut) * 1000)
    assert statistics.median(froides) < 20


# ---------------------------------------------------------------------------------------------------- refus

def test_refus_des_entrees_hors_contrat(monkeypatch):
    with pytest.raises(cgp.ErreurCompilation, match="requete vide"):
        cgp.compiler("  ", CONTRADICTOIRE)
    with pytest.raises(cgp.ErreurCompilation, match="requete : un texte est attendu"):
        cgp.compiler(None, CONTRADICTOIRE)
    with pytest.raises(cgp.ErreurCompilation, match="requete trop longue"):
        cgp.compiler("x" * (cgp.MAX_REQUETE + 1), CONTRADICTOIRE)
    with pytest.raises(cgp.ErreurCompilation, match="au moins un passage"):
        cgp.compiler(Q, [])
    with pytest.raises(cgp.ErreurCompilation, match="une liste de textes"):
        cgp.compiler(Q, P_REGLE)
    with pytest.raises(cgp.ErreurCompilation, match="illisible"):
        cgp.compiler(Q, [P_REGLE, 42])
    with pytest.raises(cgp.ErreurCompilation, match="trop de passages"):
        cgp.compiler(Q, [P_REGLE] * (tc.MAX_PASSAGES + 1))
    monkeypatch.setattr(cgp, "MAX_NOEUDS", 1)
    with pytest.raises(cgp.ErreurCompilation, match="trop de propositions : 2, 1 au plus"):
        cgp.compiler(Q, CONTRADICTOIRE)
    monkeypatch.setattr(cgp, "MAX_NOEUDS", 256)
    monkeypatch.setattr(cgp, "MAX_PAIRES", 0)
    with pytest.raises(cgp.ErreurCompilation, match="graphe trop dense : 1 paires"):
        cgp.compiler(Q, CONTRADICTOIRE)
    assert cgp.compiler(Q, [P_REGLE, P_GARANTIE]).verdict == cgp.COHERENT_Z3   # aucune paire : rien à refuser


# ------------------------------------------------------------------------------------------------------- CLI

def test_cli(tmp_path, capsys):
    arguments = ["--requete", Q, "--passage", P_REGLE, "--passage", P_NOTE]
    assert cgp.main(arguments) == 0
    sortie = json.loads(capsys.readouterr().out)
    assert sortie["verdict"] == cgp.CONTRADICTION_Z3 and cgp.verifier_signature(sortie)
    assert cgp.main([*arguments, "--strict", "--resume"]) == 1
    resume = json.loads(capsys.readouterr().out)
    assert "noeuds" not in resume and resume["conflits"][0]["coeur_minimal"] == ["N1", "N2"]
    assert cgp.main(["--requete", Q, "--passage", P_REGLE, "--passage", P_DEROGATION, "--strict"]) == 0
    capsys.readouterr()
    document = tmp_path / "reglement.md"
    document.write_text(DOCUMENT, encoding="utf-8")
    assert cgp.main(["--requete", Q, "--document", str(document), "--strict"]) == 1
    assert json.loads(capsys.readouterr().out)["corpus"]["passages"] == len(dfe.decouper(DOCUMENT).feuilles())
    assert cgp.main(["--requete", Q]) == 2 and "refus : passages" in capsys.readouterr().err
    assert cgp.main(["--requete", Q, "--document", str(tmp_path / "absent.md")]) == 2
    assert "refus" in capsys.readouterr().err


# ---------------------------------------------------------------------------------------------------------- MCP

def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 24 and usine.OUTILS[-10] == "compiler_graphe_preuves"
    outil = outils["compiler_graphe_preuves"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"requete", "passages"} and schema["required"] == ["requete", "passages"]
    assert schema["properties"]["passages"]["type"] == "array"
    assert all(nom.isascii() for nom in schema["properties"])  # clés admises par tous les clients MCP
    assert all(m in outil.description for m in (
        "AVANT", "noeuds", "aretes", "IMPLIQUE", "EXCEPTE", "CONTREDIT", "PRECISE", "COHERENT_Z3",
        "CONTRADICTION_Z3", "coeur_minimal", "contexte_epure", "SHA-256", "0 token", "ordre_topologique"))
    assert cgp.VERSION == "1.44" and usine.VERSION == "1.52" and "compiler_graphe_preuves" in usine.serveur.instructions
    assert "v1.52" in usine.serveur.instructions and "24 outils" in usine.__doc__


def test_mcp_compile_et_certifie(usine):
    sortie = _sortie(_appeler(usine, "compiler_graphe_preuves", {"requete": Q, "passages": CONTRADICTOIRE}))
    assert sans_latence(sortie) == sans_latence(cgp.compiler_graphe_preuves(Q, CONTRADICTOIRE))
    assert sortie["verdict"] == cgp.CONTRADICTION_Z3 and sortie["conflits"][0]["coeur_minimal"] == ["N1", "N2"]
    assert cgp.verifier_signature(sortie) and cgp.controler_graphe(sortie, CONTRADICTOIRE) == []
    assert sortie["latence_ms"] < 20 and sortie["tokens_cloud"] == 0
    json.dumps(sortie)                                    # JSON structuré, sans objet Python
    coherent = _sortie(_appeler(usine, "compiler_graphe_preuves", {"requete": Q, "passages": EXCEPTION}))
    assert coherent["verdict"] == cgp.COHERENT_Z3 and coherent["exceptions_resolues"][0]["exception"] == "N2"
    assert {(a["source"], a["type"], a["cible"]) for a in coherent["aretes"]} == {("N2", "EXCEPTE", "N1")}
    assert usine.compiler_graphe_preuves(Q, COHERENT)["verdict"] == cgp.COHERENT_Z3


def test_mcp_refus(usine):
    with pytest.raises(usine.ToolError, match="requete vide"):
        _appeler(usine, "compiler_graphe_preuves", {"requete": " ", "passages": CONTRADICTOIRE})
    with pytest.raises(usine.ToolError, match="au moins un passage"):
        _appeler(usine, "compiler_graphe_preuves", {"requete": Q, "passages": []})
    with pytest.raises(usine.ToolError, match="trop de passages"):
        _appeler(usine, "compiler_graphe_preuves", {"requete": Q, "passages": [P_REGLE] * (tc.MAX_PASSAGES + 1)})
    with pytest.raises(usine.ToolError):
        _appeler(usine, "compiler_graphe_preuves", {"requete": Q})
    with pytest.raises(usine.ToolError):
        _appeler(usine, "compiler_graphe_preuves", {"requete": Q, "passages": "texte"})
