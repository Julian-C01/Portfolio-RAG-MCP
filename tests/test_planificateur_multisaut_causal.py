"""Moteur de raisonnement multi-sauts causal (v1.48, étape 59) : plan de dépendance, recherche maillon par maillon,
maillon manquant, cycles, preuve Z3 des exceptions, chaînage texte + tableau de l'étape 58, certificat SHA-256
chaîné, latence et outil MCP."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import statistics
import threading
import time

import pytest

from src import compilateur_graphe_preuves as cgp
from src import parseur_tableaux_z3 as ptz
from src import planificateur_multisaut_causal as pmc

Q_TVA = "Quel est le taux de TVA applicable au siège du fournisseur du projet Orion ?"
Q_CA = "Quel est le chiffre d'affaires 2026 du fournisseur du projet Orion ?"
Q_DIRIGEANT = "Qui dirige la filiale du fournisseur du client du projet Orion ?"
Q_BUDGET = "Quel est le budget total du projet commandé par le client Altair ?"
D1 = "Le projet Orion est fourni par la société Helios."
D2 = "La société Helios a son siège à Lyon."
D3 = "À Lyon, le taux de TVA applicable est de 20 %."
CHAINE_3 = [D1, D2, D3]
CHAINE_4 = ["Le client du projet Orion est le groupe Vega.", "Le fournisseur de Vega est Helios.",
            "La filiale de Helios est Borealis.", "Borealis est dirigée par Claire Martin."]
FOURNISSEURS = """## Tableau 1 : Fournisseurs

| Fournisseur | Siège | Effectif | CA 2026 (M€) |
|---|---|---:|---:|
| Helios | Lyon | 200 | 12 |
| Titan | Lille | 50 | 3 |
| Total | | 250 | 15 |
"""
BUDGETS = """## Tableau 1 : Budgets (en k€)

| Projet | Études | Travaux | Total |
|---|---:|---:|---:|
| Orion | 100 | 200 | 300 |
| Vega | 50 | 70 | 120 |
"""
COMMANDE = "Le client Altair a commandé le projet Orion."
GRILLE = """Fournisseur    Siège    Effectif
Helios         Lyon     200
Titan          Lille    50
"""


def _sha(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def _resoudre(requete: str, passages, max_sauts: int = 5) -> dict:
    """Le résultat en JSON, après contrôle de son scellé, de sa continuité et de son rejeu sur le corpus."""
    sortie = pmc.planifier_raisonnement_multisaut(requete, passages, max_sauts)
    assert pmc.verifier_certificat(sortie) and pmc.controler_resultat(sortie, passages) == []
    assert sortie["statut"] in pmc.STATUTS and sortie["tokens_cloud"] == 0
    assert json.loads(json.dumps(sortie, ensure_ascii=False)) == sortie
    return sortie


def _ponts(sortie: dict) -> list:
    return [(saut["pont_entree"], saut["pont_suivant"]) for saut in sortie["sauts"]]


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("planifier_raisonnement_multisaut", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


# ------------------------------------------------------------------------------------------------ plan
def test_plan_ancre_jalons_et_roles():
    plan = pmc.planifier(Q_TVA)
    assert (plan.ancre, plan.descripteur, plan.contraintes, plan.max_sauts) == ("Orion", ("projet",), (), 5)
    assert [(j.rang, j.termes, j.role, j.facultatif) for j in plan.jalons] == [
        (1, ("projet",), pmc.PONT, True), (2, ("fournisseur",), pmc.PONT, False), (3, ("siège",), pmc.PONT, False),
        (4, ("TVA", "applicable"), pmc.PONT, False), (5, ("taux",), pmc.CONCLUSION, False)]
    assert plan.sauts_prevus == 4
    assert plan.lecture == "Orion → projet → fournisseur → siège → TVA applicable → taux"
    assert plan.vers_dict()["jalons"][1] == {"rang": 2, "termes": ["fournisseur"], "role": "PONT",
                                             "facultatif": False}
    assert pmc.PlanificateurMultiSautCausal(3).planifier(Q_TVA).max_sauts == 3


def test_plan_contraintes_chiffrees_et_locution():
    plan = pmc.planifier(Q_CA)
    assert plan.contraintes == ("2026",) and plan.ancre == "Orion"
    assert [j.termes for j in plan.jalons] == [("projet",), ("fournisseur",), ("chiffre d'affaires",)]
    assert plan.jalons[-1].cles == frozenset({"ca"})  # le concept de l'étape 52, pas les mots de la locution


def test_plan_sans_entite_nommee():
    plan = pmc.planifier("Quel est le délai de préavis ?")
    assert plan.ancre is None and plan.descripteur == () and plan.lecture == "∅ → préavis → délai"
    sortie = _resoudre("Quel est le délai de préavis ?", ["Le délai de préavis est de 30 jours."])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["reponse"] == "30 jours"
    assert _ponts(sortie) == [(None, None)]


def test_plan_relation_portee_par_le_groupe_de_l_ancre():
    plan = pmc.planifier("Qui dirige Helios ?")
    assert (plan.ancre, [(j.termes, j.facultatif) for j in plan.jalons]) == ("Helios", [(("dirige",), False)])
    sortie = _resoudre("Qui dirige Helios ?", ["Helios est dirigée par Claire Martin depuis 2019."])
    assert sortie["conclusion"]["reponse"] == sortie["conclusion"]["entite"] == "Claire Martin"


def test_ancre_en_tete_de_requete():
    """« TVA » est la dernière entité écrite : le plan qui aboutit est celui d'Orion, essayé ensuite."""
    requete = "Pour le projet Orion, quel est le taux de TVA du siège du fournisseur ?"
    assert pmc.planifier(requete).ancre == "TVA"
    sortie = _resoudre(requete, CHAINE_3)
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["plan"]["ancre"] == "Orion"
    assert sortie["conclusion"]["deduction"] == "Orion → Helios → Lyon ⊢ 20 %"


# ------------------------------------------------------------------------------------------------ chaînes certifiées
def test_chaine_trois_documents_certifiee():
    sortie = _resoudre(Q_TVA, CHAINE_3)
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["nombre_sauts"] == 3 and sortie["arret"] is None
    assert _ponts(sortie) == [("Orion", "Helios"), ("Helios", "Lyon"), ("Lyon", None)]
    assert [saut["relation"] for saut in sortie["sauts"]] == [["projet", "fournisseur"], ["siège"],
                                                                 ["TVA applicable", "taux"]]
    assert [saut["premisse"] for saut in sortie["sauts"]] == CHAINE_3
    conclusion = sortie["conclusion"]
    assert (conclusion["reponse"], conclusion["valeur"], conclusion["entite"]) == ("20 %", "20 %", None)
    assert conclusion["chemin"] == ["Orion", "Helios", "Lyon"] and conclusion["enonce"] == D3
    assert conclusion["deduction"] == "Orion → Helios → Lyon ⊢ 20 %" and conclusion["unique"] is True
    z3 = sortie["verification_z3"]
    assert (z3["verdict"], z3["propositions"], z3["riverains"], z3["invalidations"]) == (cgp.COHERENT_Z3, 3, 0, [])
    assert sortie["certificat"]["statut"] == pmc.CERTIFIEE and sortie["certificat"]["nombre_sauts"] == 3


def test_chaine_quatre_documents_certifiee():
    sortie = _resoudre(Q_DIRIGEANT, CHAINE_4)
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["nombre_sauts"] == 4
    assert _ponts(sortie) == [("Orion", "Vega"), ("Vega", "Helios"), ("Helios", "Borealis"), ("Borealis", None)]
    assert sortie["conclusion"]["deduction"] == "Orion → Vega → Helios → Borealis ⊢ Claire Martin"
    assert sortie["conclusion"]["valeur"] is None and sortie["conclusion"]["entite"] == "Claire Martin"


@pytest.mark.parametrize("ordre", [(0, 1, 2), (2, 1, 0), (1, 2, 0), (2, 0, 1)])
def test_la_chaine_ne_depend_pas_de_l_ordre_des_documents(ordre):
    passages = [CHAINE_3[rang] for rang in ordre]
    sortie = _resoudre(Q_TVA, passages)
    assert sortie["statut"] == pmc.CERTIFIEE and [s["premisse"] for s in sortie["sauts"]] == CHAINE_3
    assert [s["source"] for s in sortie["sauts"]] == [f"passage[{ordre.index(rang)}]" for rang in range(3)]


def test_chaine_dans_un_seul_document_et_distracteurs():
    document = ("Le projet Vega est fourni par la société Titan. " + " ".join(CHAINE_3)
                + " La société Titan a son siège à Lille. À Lille, le taux de TVA applicable est de 10 %.")
    sortie = _resoudre(Q_TVA, [document])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["deduction"] == "Orion → Helios → Lyon ⊢ 20 %"
    assert [s["provenance"] for s in sortie["sauts"]] == [
        {"type": "phrase", "passage": 0, "phrase": rang} for rang in (1, 2, 3)]
    assert sortie["chaines_concurrentes"] == [] and sortie["corpus"]["phrases"] == 6


def test_une_premisse_resout_plusieurs_jalons():
    sortie = _resoudre(Q_TVA, ["Le fournisseur du projet Orion, Helios, a son siège à Lyon.", D3])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["nombre_sauts"] == 2
    assert sortie["sauts"][0]["relation"] == ["projet", "fournisseur", "siège"]
    assert sortie["conclusion"]["chemin"] == ["Orion", "Lyon"]


def test_jalon_facultatif_absent_et_requete_anglaise():
    sortie = _resoudre(Q_TVA, ["Orion est fourni par Helios.", D2, D3])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["sauts"][0]["relation"] == ["fournisseur"]
    anglais = _resoudre("What is the VAT rate at the headquarters of the supplier of project Orion?",
                        ["Project Orion is supplied by Helios.", "Helios has its headquarters in Lyon.",
                         "In Lyon, the VAT rate is 20 %."])
    assert anglais["statut"] == pmc.CERTIFIEE and anglais["conclusion"]["deduction"] == "Orion → Helios → Lyon ⊢ 20 %"


# ------------------------------------------------------------------------------------------------ provenance
def test_hash_et_provenance_de_chaque_saut():
    passages = [{"texte": D1, "source": "contrat.pdf"}, {"texte": f"Préambule sans rapport. {D2}", "id": 42}, D3]
    sortie = _resoudre(Q_TVA, passages)
    sauts = sortie["sauts"]
    assert [s["source"] for s in sauts] == ["contrat.pdf", "42", "passage[2]"]
    assert [s["hash_sha256"] for s in sauts] == [_sha(D1), _sha(f"Préambule sans rapport. {D2}"), _sha(D3)]
    assert sauts[1]["provenance"] == {"type": "phrase", "passage": 1, "phrase": 1} and sauts[1]["premisse"] == D2
    assert sortie["conclusion"]["source"] == "passage[2]" and sortie["conclusion"]["hash_sha256"] == _sha(D3)
    assert sortie["corpus"] == {"passages": 3, "faits": 4, "phrases": 4, "cellules": 0,
                                "sha256": pmc._empreinte([["contrat.pdf", _sha(D1)],
                                                          ["42", _sha(f"Préambule sans rapport. {D2}")],
                                                          ["passage[2]", _sha(D3)]])}


def test_empreintes_chainees_sur_la_requete():
    sortie = _resoudre(Q_TVA, CHAINE_3)
    precedent = pmc._genese(Q_TVA)
    assert precedent == _sha(Q_TVA)
    for saut in sortie["sauts"]:
        corps = {cle: valeur for cle, valeur in saut.items() if cle != "empreinte_maillon"}
        precedent = pmc._chainer(precedent, corps)
        assert saut["empreinte_maillon"] == precedent and len(precedent) == 64
    assert sortie["certificat"]["empreinte_chaine"] == precedent
    autre = _resoudre(Q_TVA.replace("Quel", "Quel donc"), CHAINE_3)  # même chaîne, autre requête : autre genèse
    assert [s["premisse"] for s in autre["sauts"]] == CHAINE_3
    assert autre["sauts"][0]["empreinte_maillon"] != sortie["sauts"][0]["empreinte_maillon"]


# ------------------------------------------------------------------------------------------------ maillon manquant
def test_deuxieme_maillon_manquant():
    sortie = _resoudre(Q_TVA, [D1, D3])
    assert sortie["statut"] == pmc.MAILLON_MANQUANT == "CHAINE_INCOMPLETE_MAILLON_MANQUANT"
    assert sortie["arret"] == {"code": pmc.PREMISSE_INTROUVABLE, "rang": 2, "pont": "Helios", "jalon": "siège",
                               "motif": "aucun passage ne relie « Helios » à « siège »"}
    assert sortie["nombre_sauts"] == 1 and _ponts(sortie) == [("Orion", "Helios")]
    assert sortie["conclusion"] is None  # la prémisse finale existe (D3) mais rien n'y mène : pas de conclusion
    assert sortie["verification_z3"] == {"solveur": "z3", "verdict": pmc.NON_EVALUE, "invalidations": []}
    assert sortie["certificat"]["statut"] == pmc.MAILLON_MANQUANT


@pytest.mark.parametrize(("passages", "rang", "pont", "jalon", "sauts"), [
    ([], 1, "Orion", "fournisseur", 0),
    ([D2, D3], 1, "Orion", "fournisseur", 0),
    ([D1, D2], 3, "Lyon", "TVA applicable", 2),
    ([D1, D2, "À Lyon, le taux de chômage est de 7 %."], 3, "Lyon", "TVA applicable", 2),
])
def test_maillon_manquant_a_chaque_rang(passages, rang, pont, jalon, sauts):
    sortie = _resoudre(Q_TVA, passages)
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["nombre_sauts"] == sauts
    assert (sortie["arret"]["code"], sortie["arret"]["rang"], sortie["arret"]["pont"], sortie["arret"]["jalon"]) == (
        pmc.PREMISSE_INTROUVABLE, rang, pont, jalon)
    assert sortie["conclusion"] is None and sortie["verification_z3"]["verdict"] == pmc.NON_EVALUE
    assert sortie["certificat"]["empreinte_chaine"] == (sortie["sauts"][-1]["empreinte_maillon"] if sauts
                                                         else pmc._genese(Q_TVA))


def test_pont_absent():
    sortie = _resoudre(Q_TVA, ["Le projet Orion a un fournisseur étranger.", D2, D3])
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["arret"]["code"] == pmc.PONT_ABSENT
    assert sortie["arret"]["rang"] == 2 and sortie["arret"]["jalon"] == "siège"
    assert _ponts(sortie) == [("Orion", None)] and "saut 1" in sortie["arret"]["motif"]


def test_contrainte_chiffree_absente_du_corpus():
    sortie = _resoudre(Q_CA.replace("2026", "2027"), [D1, FOURNISSEURS])
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["plan"]["contraintes"] == ["2027"]
    assert (sortie["arret"]["rang"], sortie["arret"]["pont"]) == (2, "Helios")


# ------------------------------------------------------------------------------------------------ cycles et bornes
def test_cycle_a_b_a_arrete_la_chaine():
    requete = "Quel est le siège du partenaire du fournisseur du projet Orion ?"
    sortie = _resoudre(requete, [D1, "Le partenaire de Helios est le projet Orion."])
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["arret"]["code"] == pmc.CYCLE_DETECTE
    assert (sortie["arret"]["rang"], sortie["arret"]["pont"], sortie["arret"]["jalon"]) == (3, "Helios", "siège")
    assert sortie["cycles_evites"] == [{"rang": 2, "de": "Helios", "vers": "Orion", "source": "passage[1]"}]
    assert _ponts(sortie) == [("Orion", "Helios"), ("Helios", None)] and sortie["conclusion"] is None


def test_cycle_mutuel_sans_boucle_infinie():
    passages = ["Le fournisseur de Orion est Helios.", "Le fournisseur de Helios est Orion."]
    requete = "Quel est le fournisseur du fournisseur du fournisseur du fournisseur de Orion ?"
    debut = time.perf_counter()
    sortie = _resoudre(requete, passages, 8)
    assert time.perf_counter() - debut < 1.0
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["arret"]["code"] == pmc.CYCLE_DETECTE
    assert sortie["nombre_sauts"] == 2 and sortie["cycles_evites"][0]["vers"] == "Orion"


def test_cycle_contourne_par_un_autre_pont():
    requete = "Quel est le siège du partenaire du fournisseur du projet Orion ?"
    passages = [D1, "Le partenaire de Helios pour le projet Orion est Borealis.", "Borealis a son siège à Nantes."]
    sortie = _resoudre(requete, passages)
    assert sortie["statut"] == pmc.CERTIFIEE
    assert sortie["conclusion"]["deduction"] == "Orion → Helios → Borealis ⊢ Nantes"
    assert sortie["cycles_evites"] == [{"rang": 2, "de": "Helios", "vers": "Orion", "source": "passage[1]"}]


def test_max_sauts_borne_la_chaine():
    sortie = _resoudre(Q_TVA, CHAINE_3, 2)
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["plan"]["max_sauts"] == 2
    assert sortie["arret"] == {"code": pmc.MAX_SAUTS_ATTEINT, "rang": 3, "pont": "Lyon", "jalon": "TVA applicable",
                               "motif": "2 sauts consommés, « TVA applicable » reste à résoudre"}
    assert sortie["nombre_sauts"] == 2
    assert _resoudre(Q_TVA, CHAINE_3, 3)["statut"] == pmc.CERTIFIEE
    assert _resoudre(Q_DIRIGEANT, CHAINE_4, 4)["statut"] == pmc.CERTIFIEE
    assert _resoudre(Q_DIRIGEANT, CHAINE_4, 3)["arret"]["code"] == pmc.MAX_SAUTS_ATTEINT


def test_exploration_bornee(monkeypatch):
    monkeypatch.setattr(pmc, "MAX_EXPLORATIONS", 2)
    sortie = _resoudre(Q_TVA, CHAINE_3)
    assert sortie["statut"] == pmc.MAILLON_MANQUANT and sortie["arret"]["code"] == pmc.EXPLORATION_BORNEE
    assert "2 explorations" in sortie["arret"]["motif"] and sortie["conclusion"] is None


# ------------------------------------------------------------------------------------------------ preuve Z3
def test_negation_contredit_un_maillon_intermediaire():
    contraire = "La société Helios n'a pas son siège à Lyon."
    sortie = _resoudre(Q_TVA, [*CHAINE_3, contraire])
    assert sortie["statut"] == pmc.CONTREDITE == "CHAINE_CONTREDITE_Z3" and sortie["conclusion"] is None
    z3 = sortie["verification_z3"]
    assert z3["verdict"] == cgp.CONTRADICTION_Z3 and z3["riverains"] == 1 and len(z3["signature_graphe"]) == 64
    (invalidation,) = z3["invalidations"]
    assert (invalidation["saut"], invalidation["nature"], invalidation["constat"]) == (
        2, pmc.CONTRADICTION, "affirmé contre nié")
    assert invalidation["preuves"] == [{"texte": D2, "source": "passage[1]", "hash_sha256": _sha(D2)},
                                       {"texte": contraire, "source": "passage[3]", "hash_sha256": _sha(contraire)}]
    assert sortie["nombre_sauts"] == 3 and sortie["arret"] is None  # la chaîne reste lisible, sans conclusion


def test_exception_derogatoire_qui_suit_la_premisse():
    exception = "Toutefois, ce taux est ramené à 5,5 % pour les livres."
    sortie = _resoudre(Q_TVA, [D1, D2, f"{D3} {exception}"])
    assert sortie["statut"] == pmc.CONTREDITE and sortie["verification_z3"]["exceptions"] == 1
    (invalidation,) = sortie["verification_z3"]["invalidations"]
    assert (invalidation["saut"], invalidation["nature"], invalidation["condition"]) == (3, pmc.EXCEPTION, "livr")
    assert invalidation["constat"] == "= 5,5 % au lieu de = 20 %"
    assert [preuve["texte"] for preuve in invalidation["preuves"]] == [D3, exception]


def test_exception_dans_un_autre_document():
    exception = "Par exception, le taux de TVA applicable à Lyon est de 0 % en cas d'exportation."
    sortie = _resoudre(Q_TVA, [exception, *CHAINE_3])
    assert sortie["statut"] == pmc.CONTREDITE
    assert {(i["saut"], i["nature"]) for i in sortie["verification_z3"]["invalidations"]} == {(3, pmc.EXCEPTION)}
    sources = {p["source"] for i in sortie["verification_z3"]["invalidations"] for p in i["preuves"]}
    assert sources == {"passage[0]", "passage[3]"}


def test_contradiction_chiffree_sur_la_conclusion():
    sortie = _resoudre(Q_TVA, [*CHAINE_3, "À Lyon, le taux de TVA applicable est de 10 %."])
    assert sortie["statut"] == pmc.CONTREDITE
    (invalidation,) = sortie["verification_z3"]["invalidations"]
    assert (invalidation["saut"], invalidation["nature"]) == (3, pmc.CONTRADICTION)
    assert invalidation["constat"] in ("= 20 % contre = 10 %", "= 10 % contre = 20 %")


def test_un_passage_sans_rapport_n_invalide_rien():
    bruit = ["La société Titan n'a pas son siège à Lyon.", "À Lille, le taux de TVA applicable est de 10 %.",
             "Le projet Vega est fourni par la société Titan."]
    sortie = _resoudre(Q_TVA, [*bruit, *CHAINE_3])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["verification_z3"]["invalidations"] == []
    assert sortie["conclusion"]["reponse"] == "20 %" and sortie["conclusion"]["unique"] is True


def test_chaines_concurrentes_signalees():
    passages = [*CHAINE_3, "La société Helios a aussi un siège à Lille.",
                "À Lille, le taux de TVA applicable est de 10 %."]
    sortie = _resoudre(Q_TVA, passages)
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["unique"] is False
    assert sortie["chaines_concurrentes"] == [{"chemin": ["Orion", "Helios", "Lille"], "enonce": passages[4],
                                               "source": "passage[4]", "hash_sha256": _sha(passages[4])}]


# ------------------------------------------------------------------------------------------------ texte + tableau
def test_chaine_mixte_texte_tableau_texte():
    sortie = _resoudre(Q_TVA, [D1, FOURNISSEURS, D3])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["deduction"] == "Orion → Helios → Lyon ⊢ 20 %"
    cellule = sortie["sauts"][1]
    assert cellule["premisse"] == "[Tableau Fournisseurs | Ligne: Helios | Colonne: Siège] = Lyon"
    assert cellule["source"] == "tableau:Fournisseurs#L1C1" and cellule["hash_sha256"] == _sha(cellule["premisse"])
    assert cellule["provenance"] == {
        "type": "cellule", "passage": 1, "tableau": "Fournisseurs", "numero": 1, "ligne": 1, "col": 1,
        "libelle_ligne": "Helios", "libelle_colonne": "Siège", "document_sha256": _sha(FOURNISSEURS),
        "statut": ptz.LIBELLE}
    structure = ptz.extraire_tableaux(FOURNISSEURS)[0]
    assert structure.cellule(1, 1).texte == "Lyon" and isinstance(structure, ptz.TableauStructure2D)
    assert sortie["corpus"]["cellules"] == 8 and sortie["corpus"]["phrases"] == 2


def test_chaine_mixte_conclusion_dans_une_cellule_chiffree():
    sortie = _resoudre(Q_CA, [D1, FOURNISSEURS])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["deduction"] == "Orion → Helios ⊢ 12 M€"
    cellule = sortie["sauts"][1]
    assert cellule["premisse"] == "[Tableau Fournisseurs | Ligne: Helios > Lyon | Colonne: CA 2026 (M€)] = 12 M€"
    assert (cellule["provenance"]["ligne"], cellule["provenance"]["col"], cellule["provenance"]["statut"]) == (
        1, 3, ptz.POSTE)
    assert cellule["premisse"] in [p["texte"] for p in ptz.generer_passages_certifies(FOURNISSEURS)]
    effectif = _resoudre("Quel est l'effectif du fournisseur du projet Orion ?", [D1, FOURNISSEURS])
    assert effectif["conclusion"]["reponse"] == "200"


def test_chaine_qui_conclut_sur_un_total_prouve_z3():
    sortie = _resoudre(Q_BUDGET, [COMMANDE, BUDGETS])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["deduction"] == "Altair → Orion ⊢ 300 k€"
    assert sortie["sauts"][1]["provenance"]["statut"] == ptz.VERIFIE_Z3
    assert sortie["sauts"][1]["premisse"].endswith("= 300 k€ (Total vérifié Z3)")


def test_formes_de_tableau_de_l_etape_58():
    analyse = ptz.ParseurTableauxZ3().analyser(FOURNISSEURS)
    certifies = ptz.generer_passages_certifies(analyse)
    for tableau in (FOURNISSEURS, analyse, analyse.tableaux[0]):
        sortie = _resoudre(Q_TVA, [D1, tableau, D3])
        assert sortie["statut"] == pmc.CERTIFIEE and sortie["sauts"][1]["pont_suivant"] == "Lyon"
        assert (sortie["sauts"][1]["provenance"]["ligne"], sortie["sauts"][1]["provenance"]["col"]) == (1, 1)
    for passages in ([D1, analyse], [D1, *certifies], [D1, *(p["texte"] for p in certifies)],
                     [D1, "\n".join(p["texte"] for p in certifies)]):
        sortie = _resoudre(Q_CA, passages)
        assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["reponse"] == "12 M€"
        assert sortie["sauts"][1]["provenance"]["libelle_colonne"] == "CA 2026 (M€)"
    objet = _resoudre(Q_CA, [D1, *certifies])["sauts"][1]
    assert objet["source"] == "tableau:Fournisseurs#L1C3" and (objet["provenance"]["ligne"],
                                                              objet["provenance"]["col"]) == (1, 3)


def test_grille_alignee_par_des_espaces():
    sortie = _resoudre(Q_TVA, [D1, GRILLE, D3])
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["chemin"] == ["Orion", "Helios", "Lyon"]
    assert sortie["sauts"][1]["premisse"] == "[Tableau 1 | Ligne: Helios | Colonne: Siège] = Lyon"


def test_total_faux_du_tableau_invalide_le_saut():
    faux = BUDGETS.replace("300", "350")
    analyse = ptz.ParseurTableauxZ3().analyser(faux)
    assert analyse.verdict == ptz.ANOMALIE
    for passages in ([COMMANDE, faux], [COMMANDE, analyse], [COMMANDE, *ptz.generer_passages_certifies(analyse)]):
        sortie = _resoudre(Q_BUDGET, passages)
        assert sortie["statut"] == pmc.CONTREDITE and sortie["conclusion"] is None
        (invalidation,) = sortie["verification_z3"]["invalidations"]
        assert (invalidation["saut"], invalidation["nature"]) == (2, pmc.ANOMALIE_TABLEAU)
        assert invalidation["preuves"][0]["texte"].startswith("[Tableau Budgets | Ligne: Orion | Colonne: Total]")
    assert _resoudre(Q_BUDGET, [COMMANDE, BUDGETS])["statut"] == pmc.CERTIFIEE


def test_poste_d_un_total_faux_non_localise():
    """Total déclaré 16 pour 12 + 3 : l'étape 58 ne sait pas quelle cellule est fausse, aucun poste n'est sûr."""
    faux = FOURNISSEURS.replace("| 15 |", "| 16 |")
    sortie = _resoudre(Q_CA, [D1, faux])
    assert sortie["statut"] == pmc.CONTREDITE
    assert [(i["saut"], i["nature"]) for i in sortie["verification_z3"]["invalidations"]] == [
        (2, pmc.ANOMALIE_TABLEAU)]
    assert sortie["sauts"][1]["provenance"]["statut"] == ptz.ANOMALIE
    sain = _resoudre("Quel est l'effectif du fournisseur du projet Orion ?", [D1, faux])  # autre colonne, juste
    assert sain["statut"] == pmc.CERTIFIEE and sain["conclusion"]["reponse"] == "200"


def test_cellule_contredite_par_la_prose():
    sortie = _resoudre(Q_CA, [D1, FOURNISSEURS, "Le chiffre d'affaires 2026 de Helios est de 15 M€."])
    assert sortie["statut"] == pmc.CONTREDITE
    (invalidation,) = sortie["verification_z3"]["invalidations"]
    assert (invalidation["saut"], invalidation["nature"]) == (2, pmc.CONTRADICTION)
    assert {p["source"] for p in invalidation["preuves"]} == {"tableau:Fournisseurs#L1C3", "passage[2]"}


# ------------------------------------------------------------------------------------------------ certificat
def test_determinisme_du_hash_sha256():
    empreintes, signatures = set(), set()
    for _ in range(5):
        pmc._lire.cache_clear()
        pmc._analyser_tableaux.cache_clear()
        resultat = pmc.raisonner(Q_TVA, [D1, FOURNISSEURS, D3])
        sortie = resultat.vers_dict()
        empreintes.add(sortie["certificat"]["empreinte_sha256"])
        signatures.add(resultat.signature)
    assert len(empreintes) == 1 and signatures == empreintes and len(next(iter(empreintes))) == 64
    assert resultat.certifie and resultat.latence_ms > 0.0
    autre = pmc.planifier_raisonnement_multisaut(Q_TVA, [D1, FOURNISSEURS, D3.replace("20", "21")])
    assert autre["certificat"]["empreinte_sha256"] not in empreintes
    plafond = pmc.planifier_raisonnement_multisaut(Q_TVA, [D1, FOURNISSEURS, D3], 4)
    assert plafond["certificat"]["empreinte_sha256"] not in empreintes  # le plafond de sauts est scellé
    for statut, passages in ((pmc.MAILLON_MANQUANT, [D1, D3]),
                             (pmc.CONTREDITE, [*CHAINE_3, D3.replace("20", "10")])):
        paire = [pmc.planifier_raisonnement_multisaut(Q_TVA, passages) for _ in range(2)]
        assert paire[0]["statut"] == statut
        assert paire[0]["certificat"] == paire[1]["certificat"]


def test_la_latence_n_est_pas_scellee():
    sortie = _resoudre(Q_TVA, CHAINE_3)
    assert set(pmc.HORS_SCELLE) == {"certificat", "latence_ms", "budget_latence_ms", "dans_budget_latence"}
    modifie = {**sortie, "latence_ms": 999.0, "dans_budget_latence": False}
    assert pmc.verifier_certificat(modifie) and sortie["budget_latence_ms"] == pmc.BUDGET_LATENCE_MS == 12.0


@pytest.mark.parametrize("alteration", [
    lambda s: s["conclusion"].update(reponse="5,5 %"),
    lambda s: s["sauts"][1].update(premisse="La société Helios a son siège à Paris."),
    lambda s: s["sauts"][1].update(hash_sha256="0" * 64),
    lambda s: s["sauts"].pop(1),
    lambda s: s["sauts"].reverse(),
    lambda s: s.update(statut=pmc.CONTREDITE),
    lambda s: s["verification_z3"].update(verdict=cgp.CONTRADICTION_Z3),
    lambda s: s["certificat"].update(empreinte_sha256="f" * 64),
    lambda s: s["plan"].update(max_sauts=8),
])
def test_toute_alteration_casse_le_certificat(alteration):
    sortie = copy.deepcopy(_resoudre(Q_TVA, CHAINE_3))
    alteration(sortie)
    assert not pmc.verifier_certificat(sortie)
    assert "certificat : le scellé ne se rejoue pas" in pmc.controler_resultat(sortie)


def test_controle_de_continuite_causale():
    sortie = copy.deepcopy(_resoudre(Q_TVA, CHAINE_3))
    sortie["sauts"][1]["pont_entree"] = "Titan"
    sortie["sauts"][2]["rang"] = 7
    anomalies = pmc.controler_resultat(sortie)
    assert "saut 2 : part de « Titan », « Helios » attendu" in anomalies and "saut 3 : rang 7" in anomalies
    assert "saut 2 : empreinte chaînée rompue" in anomalies and "saut 3 : empreinte chaînée rompue" in anomalies
    incoherent = copy.deepcopy(_resoudre(Q_TVA, CHAINE_3))
    incoherent["conclusion"] = None
    assert any("incohérent" in anomalie for anomalie in pmc.controler_resultat(incoherent))
    inconnu = {**_resoudre(Q_TVA, CHAINE_3), "statut": "CHAINE_PROBABLE"}
    assert "statut inconnu : CHAINE_PROBABLE" in pmc.controler_resultat(inconnu)
    assert pmc.controler_resultat({"statut": pmc.CERTIFIEE}) == ["résultat illisible : KeyError"]
    assert not pmc.verifier_certificat({}) and not pmc.verifier_certificat({"certificat": {}, "sauts": 3})


def test_le_certificat_ne_se_rejoue_que_sur_son_corpus():
    sortie = _resoudre(Q_TVA, CHAINE_3)
    assert pmc.controler_resultat(sortie, [D1, D2, D3.replace("20", "19")]) == [
        "certificat : le résultat ne se rejoue pas sur ces passages"]
    assert pmc.controler_resultat(sortie, list(reversed(CHAINE_3))) != []  # les sources changent avec l'ordre


# ------------------------------------------------------------------------------------------------ latence
def test_latence_sous_15_ms():
    cas = ((Q_TVA, CHAINE_3), (Q_DIRIGEANT, CHAINE_4), (Q_TVA, [D1, FOURNISSEURS, D3]),
           (Q_TVA, [*CHAINE_3, "La société Helios n'a pas son siège à Lyon."]), (Q_TVA, [D1, D3]))
    for requete, passages in cas:
        pmc.raisonner(requete, passages)  # premier appel : contexte Z3 du fil, caches
        mesures = []
        for _ in range(15):
            debut = time.perf_counter()
            resultat = pmc.raisonner(requete, passages)
            mesures.append((time.perf_counter() - debut) * 1000)
        assert statistics.median(mesures) < 15.0, mesures
        assert 0.0 < resultat.latence_ms < 15.0
        assert resultat.vers_dict()["dans_budget_latence"] is (resultat.latence_ms <= 12.0)


def test_latence_sous_15_ms_sans_cache():
    """Tableau relu et prouvé par l'étape 58 à chaque appel : la latence tient encore sous le plafond."""
    passages = [D1, FOURNISSEURS, D3]
    pmc.raisonner(Q_TVA, passages)
    mesures = []
    for _ in range(15):
        pmc._lire.cache_clear()
        pmc._analyser_tableaux.cache_clear()
        debut = time.perf_counter()
        pmc.raisonner(Q_TVA, passages)
        mesures.append((time.perf_counter() - debut) * 1000)
    assert statistics.median(mesures) < 15.0, mesures


# ------------------------------------------------------------------------------------------------ refus et utilitaires
@pytest.mark.parametrize(("requete", "passages", "max_sauts", "motif"), [
    ("", CHAINE_3, 5, "requete vide"),
    ("   ", CHAINE_3, 5, "requete vide"),
    (None, CHAINE_3, 5, "requete vide"),
    ("x" * 4001, CHAINE_3, 5, "requete trop longue"),
    ("Quel est le ?", CHAINE_3, 5, "requete sans mot plein"),
    ("Orion ?", CHAINE_3, 5, "requete sans relation"),
    (Q_TVA, D1, 5, "passages : une liste"),
    (Q_TVA, [D1, 3], 5, r"passage\[1\] illisible"),
    (Q_TVA, [{"titre": "sans texte"}], 5, r"passage\[0\] illisible"),
    (Q_TVA, [D1] * 257, 5, "trop de passages"),
    (Q_TVA, ["mot " * 100_001], 5, "corpus trop volumineux"),
    (Q_TVA, CHAINE_3, 0, "max_sauts"),
    (Q_TVA, CHAINE_3, 9, "max_sauts"),
    (Q_TVA, CHAINE_3, True, "max_sauts"),
    (Q_TVA, CHAINE_3, 2.5, "max_sauts"),
])
def test_refus_des_entrees_hors_bornes(requete, passages, max_sauts, motif):
    with pytest.raises(pmc.ErreurPlanification, match=motif):
        pmc.planifier_raisonnement_multisaut(requete, passages, max_sauts)


def test_lecture_des_mots_et_des_entites():
    mots = pmc._lire("Le chiffre d'affaires 2026 d'Helios, à Saint-Étienne, est-il de 12 M€ ?")
    pleins = [(m.forme, m.cle, m.propre) for m in mots if m.genre == pmc.PLEIN]
    assert pleins == [("chiffre d'affaires", "ca", False), ("Helios", "helio", True),
                      ("Saint-Étienne", "saint-etienn", True)]
    assert [m.bas for m in mots if m.genre == pmc.NOMBRE] == ["2026", "12"]
    assert [m.forme for m in pmc._lire("Le CA de Mars 2026 atteint 3 Mds") if m.propre] == []  # sigle, mois, unité
    phrase = pmc._lire("Fournisseur historique, Helios livre Jean Dupont.")
    assert [pmc._entite(phrase, d, f).nom for d, f in pmc._series(phrase, frozenset({"fournisseur"}))] == [
        "Helios", "Jean Dupont"]
    assert next(pmc._entite(phrase, d, f).nom for d, f in pmc._series(phrase, frozenset())) == "Fournisseur"
    assert pmc._series(pmc._lire("Indique le siège."), frozenset()) == []
    assert pmc._cles(pmc._lire("CA 2026 (M€)")) == frozenset({"ca", "2026"})


def test_utilitaires_de_comparaison():
    assert pmc._proche("fourni", "fournisseur") and pmc._proche("sieg", "siege") and pmc._proche("taux", "taux")
    assert not pmc._proche("taux", "taxe") and not pmc._proche("plan", "planification")
    assert not pmc._proche("2026", "20261") and pmc._proche("2026", "2026")
    helios, societe = pmc._entite_libelle("Helios"), pmc._entite_libelle("Société Helios SA")
    assert pmc._lies(helios, societe) and pmc._lies(societe, helios)
    assert not pmc._lies(pmc._entite_libelle("Helios Énergie"), pmc._entite_libelle("Helios Transport"))
    assert pmc._entite_libelle(" — ") is None and helios == pmc._Entite("Helios", frozenset({"helios"}))
    faits, corpus = pmc._lire_corpus([D1, FOURNISSEURS], Q_TVA)
    assert pmc._mentionne(faits[0], helios) and not pmc._mentionne(faits[0], pmc._entite_libelle("Titan"))
    assert [f.genre for f in faits] == [pmc.PHRASE] + [pmc.CELLULE] * 8 and corpus["faits"] == 9
    assert pmc._locution("Le Chiffre d'Affaires net", "chiffreaffaires") == "Chiffre d'Affaires"
    assert pmc._empreinte({"b": 1, "a": 2}) == pmc._empreinte({"a": 2, "b": 1}) == _sha('{"a":2,"b":1}')
    assert pmc.STATUTS == (pmc.CERTIFIEE, pmc.MAILLON_MANQUANT, pmc.CONTREDITE)
    assert set(pmc.ARRETS) == {pmc.PREMISSE_INTROUVABLE, pmc.PONT_ABSENT, pmc.CYCLE_DETECTE, pmc.MAX_SAUTS_ATTEINT,
                               pmc.EXPLORATION_BORNEE}
    assert pmc.NATURES == (pmc.CONTRADICTION, pmc.EXCEPTION, pmc.ANOMALIE_TABLEAU)
    assert (pmc.MAX_SAUTS_DEFAUT, pmc.MAX_SAUTS_LIMITE, pmc.VERSION) == (5, 8, "1.48")


def test_recherche_portee_et_ponts():
    plan = pmc.planifier(Q_TVA)
    faits, _ = pmc._lire_corpus([*CHAINE_3, "Le projet Orion avance bien."], Q_TVA)
    recherche = pmc._Recherche(faits, plan)
    assert recherche.touches(1, faits[0]) == frozenset({"fourni"}) and recherche.touches(2, faits[0]) == frozenset()
    assert recherche.portee(faits[0], 0) == (0, 1, 2)  # « projet », facultatif, puis « fournisseur »
    assert recherche.portee(faits[3], 0) is None  # « projet » seul ne fait pas un maillon
    assert recherche.portee(faits[2], 3) == (3, 3, 5) and recherche.portee(faits[2], 2) is None
    assert [entite.nom for entite in recherche.ponts(faits[0], plan.entite)] == ["Helios"]
    assert recherche.ponts(faits[2], pmc._entite_libelle("Lyon")) == []  # « TVA » est un mot de la question
    assert recherche.lancer().completes and recherche.cycles_evites(recherche.completes[0]) == ()
    assert recherche.explorations >= 3 and not recherche.bornee
    repete = pmc._Recherche(*pmc._lire_corpus(["Le fournisseur de Orion est Helios."], "x")[:1],
                            pmc.planifier("Quel est le fournisseur du fournisseur de Orion ?"))
    assert repete.portee(repete.faits[0], 0) == (0, 0, 1)  # un seul mot « fournisseur » : un seul jalon résolu


def test_second_fil_meme_certificat():
    passages = [D1, FOURNISSEURS, D3]
    attendu, obtenus = pmc.raisonner(Q_TVA, passages).signature, []
    fil = threading.Thread(target=lambda: obtenus.append(pmc.raisonner(Q_TVA, passages).signature))
    fil.start()
    fil.join(30)
    assert obtenus == [attendu]


def test_objets_du_resultat():
    resultat = pmc.PlanificateurMultiSautCausal().raisonner(Q_TVA, CHAINE_3)
    assert isinstance(resultat, pmc.ResultatMultiSautCertifie) and isinstance(resultat.plan, pmc.PlanMultiSaut)
    assert all(isinstance(saut, pmc.SautCausal) for saut in resultat.sauts) and resultat.certifie
    assert resultat.sauts[0].vers_dict() == {**resultat.sauts[0].corps(),
                                             "empreinte_maillon": resultat.sauts[0].empreinte_maillon}
    sortie = resultat.vers_dict()
    assert (sortie["schema"], sortie["version"], sortie["requete"]) == (pmc.SCHEMA, "1.48", Q_TVA)
    assert sortie["certificat"]["empreinte_sha256"] == resultat.signature
    assert pmc.raisonner(f"  {Q_TVA}  ", CHAINE_3).signature == resultat.signature  # blancs de bord ignorés
    with pytest.raises(pmc.ErreurPlanification, match="max_sauts"):
        pmc.PlanificateurMultiSautCausal(12)


def test_cli(tmp_path, capsys):
    fichier = tmp_path / "fournisseurs.md"
    fichier.write_text(FOURNISSEURS, encoding="utf-8")
    assert pmc.main(["--requete", Q_TVA, "--passage", D1, "--fichier", str(fichier), "--passage", D3]) == 0
    sortie = json.loads(capsys.readouterr().out)
    assert sortie["statut"] == pmc.CERTIFIEE and sortie["conclusion"]["reponse"] == "20 %"
    assert sortie["sauts"][1]["provenance"]["passage"] == 2 and pmc.verifier_certificat(sortie)
    assert pmc.main(["--requete", Q_TVA, "--passage", D1]) == 1
    assert json.loads(capsys.readouterr().out)["statut"] == pmc.MAILLON_MANQUANT
    assert pmc.main(["--requete", Q_TVA, "--passage", D1, "--max-sauts", "0"]) == 2
    assert "refus : max_sauts" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------------ MCP
def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 30
    assert usine.OUTILS[-12] == "planifier_raisonnement_multisaut"
    outil = outils["planifier_raisonnement_multisaut"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"requete", "passages", "max_sauts"}
    assert schema["required"] == ["requete", "passages"] and schema["properties"]["max_sauts"]["default"] == 5
    assert all(m in outil.description for m in (
        *pmc.STATUTS, *pmc.ARRETS, *pmc.NATURES, "pont_entree", "pont_suivant", "hash_sha256", "provenance",
        "empreinte_maillon", "cycles_evites", "chaines_concurrentes", "empreinte_sha256", "SHA-256", "12 ms",
        "0 token", "analyser_tableau_z3"))
    assert pmc.VERSION == "1.48" and usine.VERSION == "1.58" and "planifier_raisonnement_multisaut" in usine.serveur.instructions
    assert "v1.58" in usine.serveur.instructions and "30 outils" in usine.__doc__


def test_mcp_chaine_mixte_certifiee(usine):
    sortie = _appeler(usine, {"requete": Q_TVA, "passages": [D1, FOURNISSEURS, D3]})
    assert sortie["statut"] == pmc.CERTIFIEE and pmc.verifier_certificat(sortie)
    assert sortie["conclusion"]["deduction"] == "Orion → Helios → Lyon ⊢ 20 %"
    assert sortie["plan"]["lecture"] == "Orion → projet → fournisseur → siège → TVA applicable → taux"
    assert [s["provenance"]["type"] for s in sortie["sauts"]] == ["phrase", "cellule", "phrase"]
    assert sortie["verification_z3"]["verdict"] == cgp.COHERENT_Z3 and sortie["tokens_cloud"] == 0
    assert pmc.controler_resultat(sortie, [D1, FOURNISSEURS, D3]) == []
    direct = usine.planifier_raisonnement_multisaut(Q_TVA, [D1, FOURNISSEURS, D3])
    assert direct["certificat"] == sortie["certificat"] and sortie["latence_ms"] > 0.0


def test_mcp_maillon_manquant_contradiction_et_plafond(usine):
    manquant = _appeler(usine, {"requete": Q_TVA, "passages": [D1, D3]})
    assert manquant["statut"] == pmc.MAILLON_MANQUANT and manquant["arret"]["rang"] == 2
    contredit = _appeler(usine, {"requete": Q_TVA,
                                 "passages": [*CHAINE_3, "La société Helios n'a pas son siège à Lyon."]})
    assert contredit["statut"] == pmc.CONTREDITE and contredit["verification_z3"]["invalidations"][0]["saut"] == 2
    borne = _appeler(usine, {"requete": Q_TVA, "passages": CHAINE_3, "max_sauts": 2})
    assert borne["arret"]["code"] == pmc.MAX_SAUTS_ATTEINT and borne["plan"]["max_sauts"] == 2
    assert all(pmc.verifier_certificat(sortie) for sortie in (manquant, contredit, borne))


def test_mcp_refus(usine):
    with pytest.raises(usine.ToolError, match="requete vide"):
        asyncio.run(usine.serveur.call_tool("planifier_raisonnement_multisaut", {"requete": " ", "passages": [D1]}))
    with pytest.raises(usine.ToolError, match="max_sauts"):
        asyncio.run(usine.serveur.call_tool("planifier_raisonnement_multisaut",
                                            {"requete": Q_TVA, "passages": CHAINE_3, "max_sauts": 20}))
    with pytest.raises(usine.ToolError, match="requete sans relation"):
        usine.planifier_raisonnement_multisaut("Orion ?", CHAINE_3)
