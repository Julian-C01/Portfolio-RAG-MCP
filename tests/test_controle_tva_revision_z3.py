"""Contrôle TVA CA3 et pré-révision des cycles (étape 124)."""

from __future__ import annotations

import hashlib
import random
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import date
from decimal import ROUND_HALF_UP, Decimal

import pytest
import z3

from src import controle_tva_revision_z3 as ct
from src.controle_tva_revision_z3 import (
    ATTENTION,
    CRITIQUE,
    INFO,
    ControleurRevisionCabinetZ3,
)

MOTEUR = ControleurRevisionCabinetZ3()
CA = {0.055: 1000.0, 0.10: 2000.0, 0.20: 10000.0}  # 55 + 200 + 2000 = 2255
BALANCE_SAINE = {"512000": 5000.0, "530000": 120.0, "471000": 0.0, "401DUPONT": -1200.0}


def facture(jour="2026-03-02", montant=1200.0, compte="401DUPONT", **champs) -> dict:
    return {"date": jour, "compte": compte, "debit": 0, "credit": montant, **champs}


def reviser(ecritures=None, balance=None, **options) -> dict:
    return MOTEUR.reviser_cycle_comptable(
        [facture()] if ecritures is None else ecritures, BALANCE_SAINE if balance is None else balance, **options
    )


def codes(dossier: dict) -> list[str]:
    return [a.code_controle for a in dossier["anomalies"]]


# -- TVA CA3 ---------------------------------------------------------------------------------------------------


def test_cadrage_multi_taux_prouve():
    s = MOTEUR.controler_coherence_tva_ca3(CA, 2255.0, 500.0)
    assert s == ct.SyntheseTvaCa3(13000.0, 2255.0, 2255.0, 500.0, 1755.0, True, 0.0)


@pytest.mark.parametrize("taux, tva", [(0.055, 55.0), (0.10, 100.0), (0.20, 200.0), (0.021, 21.0), (0.085, 85.0)])
def test_cadrage_taux_seul_sans_tolerance(taux, tva):
    assert MOTEUR.controler_coherence_tva_ca3({taux: 1000.0}, tva, 0, 0).coherence_z3_valide


def test_taux_en_pourcentage_equivalent():
    pourcent = MOTEUR.controler_coherence_tva_ca3({5.5: 1000.0, 10: 2000.0, 20: 10000.0}, 2255.0, 500.0)
    assert pourcent == MOTEUR.controler_coherence_tva_ca3(CA, 2255.0, 500.0)


@pytest.mark.parametrize("collectee, ecart", [(2355.0, 100.0), (2155.0, -100.0)])
def test_ecart_au_dela_de_la_tolerance(collectee, ecart):
    s = MOTEUR.controler_coherence_tva_ca3(CA, collectee, 0)
    assert not s.coherence_z3_valide and s.ecart_tva_eur == ecart


@pytest.mark.parametrize(
    "collectee, valide", [(2256.0, True), (2254.0, True), (2256.01, False), (2253.99, False)]
)
def test_tolerance_incluse_au_centime(collectee, valide):
    assert MOTEUR.controler_coherence_tva_ca3(CA, collectee, 0).coherence_z3_valide is valide


def test_tolerance_parametrable():
    assert MOTEUR.controler_coherence_tva_ca3(CA, 2260.0, 0, tolerance_eur=5).coherence_z3_valide
    assert not MOTEUR.controler_coherence_tva_ca3(CA, 2255.01, 0, tolerance_eur=0).coherence_z3_valide


def test_credit_de_tva_negatif():
    s = MOTEUR.controler_coherence_tva_ca3({0.20: 1000.0}, 200.0, 850.5)
    assert s.tva_nette_a_payer_ou_credit_eur == -650.5 and s.coherence_z3_valide


def test_arrondi_demi_centime_vers_le_haut():
    s = MOTEUR.controler_coherence_tva_ca3({0.055: 1.0}, 0.06, 0, 0)  # 5,5 centimes
    assert s.tva_collectee_theorique_eur == 0.06 and s.coherence_z3_valide


def test_ca_exonere_hors_base_soumise():
    s = MOTEUR.controler_coherence_tva_ca3({0.0: 9000.0, 0.20: 1000.0}, 200.0, 0)
    assert s.base_ht_soumise_eur == 1000.0 and s.coherence_z3_valide


def test_sans_chiffre_d_affaires():
    assert MOTEUR.controler_coherence_tva_ca3({}, 0, 0).coherence_z3_valide
    assert not MOTEUR.controler_coherence_tva_ca3({}, 50, 0).coherence_z3_valide


def test_avoirs_nets_base_negative():
    s = MOTEUR.controler_coherence_tva_ca3({0.20: -500.0}, -100.0, 0, 0)
    assert s.coherence_z3_valide and s.tva_nette_a_payer_ou_credit_eur == -100.0


@pytest.mark.parametrize("arguments", [
    ({0.17: 100.0}, 17, 0),
    ({0.2: 100.0, 20: 50.0}, 30, 0),
    ({0.2: float("nan")}, 0, 0),
    ({0.2: 100.0}, float("inf"), 0),
    ({0.2: 100.0}, 20.004, 0),
    ({0.2: 100.0}, 20, -5),
    ({0.2: 100.0}, 20, 0, -1),
    ({0.2: 100.0}, True, 0),
    ({0.2: None}, 0, 0),
])
def test_entrees_tva_refusees(arguments):
    with pytest.raises(ValueError):
        MOTEUR.controler_coherence_tva_ca3(*arguments)


def test_z3_indecis_n_est_pas_une_preuve(monkeypatch):
    monkeypatch.setattr(z3.Solver, "check", lambda self, *a: z3.unknown)
    assert not MOTEUR.controler_coherence_tva_ca3(CA, 2255.0, 0).coherence_z3_valide


def test_z3_concorde_avec_un_calcul_decimal_independant():
    alea = random.Random(124)
    vus = set()
    for _ in range(150):
        ca = {t: alea.randrange(0, 5_000_000) / 100 for t in alea.sample([0.021, 0.055, 0.1, 0.2], 3)}
        exacte = sum(Decimal(str(b)) * Decimal(str(t)) for t, b in ca.items())
        theorique = exacte.quantize(Decimal("0.01"), ROUND_HALF_UP)
        collectee = theorique + Decimal(alea.randrange(-200, 201)) / 100
        s = MOTEUR.controler_coherence_tva_ca3(ca, float(collectee), 0)
        attendu = abs(collectee - theorique) <= 1
        assert s.coherence_z3_valide is attendu
        assert Decimal(str(s.ecart_tva_eur)) == collectee - theorique
        vus.add(attendu)
    assert vus == {True, False}


def test_appels_concurrents():
    with ThreadPoolExecutor(4) as fils:
        rendus = list(fils.map(
            lambda i: MOTEUR.controler_coherence_tva_ca3(CA, 2255.0 + 5 * (i % 2), 0).coherence_z3_valide, range(40)
        ))
    assert rendus == [True, False] * 20


# -- Cycles ----------------------------------------------------------------------------------------------------


def test_dossier_sain():
    d = reviser()
    assert d["statut"] == ct.STATUT_SAIN and d["anomalies"] == []


@pytest.mark.parametrize("compte, solde", [("471", 350.0), ("471000", -0.01), ("4718", 12.5)])
def test_compte_attente_non_solde(compte, solde):
    d = reviser(balance={compte: solde})
    (a,) = d["anomalies"]
    assert (a.code_controle, a.severite, a.compte_concerne) == (ct.ATTENTE_NON_SOLDE, CRITIQUE, compte)
    assert a.montant_ecart_eur == abs(solde) and d["statut"] == ct.STATUT_BLOQUANT


def test_attente_soldee_malgre_le_bruit_binaire():
    assert codes(reviser(balance={"471000": 0.1 + 0.2 - 0.3})) == []


@pytest.mark.parametrize("compte", ["53", "530000", "531"])
def test_caisse_creditrice_critique(compte):
    (a,) = reviser(balance={compte: -45.2})["anomalies"]
    assert (a.code_controle, a.severite, a.montant_ecart_eur) == (ct.CAISSE_CREDITRICE, CRITIQUE, 45.2)


def test_banque_creditrice_a_verifier():
    d = reviser(balance={"512100": -800.0})
    assert [(a.code_controle, a.severite) for a in d["anomalies"]] == [(ct.BANQUE_CREDITRICE, ATTENTION)]
    assert d["statut"] == ct.STATUT_A_REVOIR


def test_compte_surveille_absent_de_la_balance():
    ecriture = {"date": "2026-03-01", "compte": "471000", "debit": 90}
    assert codes(reviser([ecriture], {"512": 1.0})) == [ct.BALANCE_INCOMPLETE]


@pytest.mark.parametrize("jour, trouve", [
    ("2026-03-02", True), ("2026-03-09", True), ("2026-03-10", False), ("2026-02-23", True), ("2026-02-22", False),
])
def test_doublon_fenetre_de_sept_jours(jour, trouve):
    assert codes(reviser([facture(), facture(jour)])) == [ct.DOUBLON_FOURNISSEUR] * trouve


def test_doublon_detail():
    (a,) = reviser([facture(piece="F-1"), facture("2026-03-05", piece="F-1B")])["anomalies"]
    assert (a.severite, a.compte_concerne, a.montant_ecart_eur) == (ATTENTION, "401DUPONT", 1200.0)
    assert "F-1" in a.description and "F-1B" in a.description and "3 jour(s)" in a.description


@pytest.mark.parametrize("autre", [
    facture(montant=1200.01),
    facture(compte="401MARTIN"),
    facture(compte="411DUPONT"),
    {"date": "2026-03-02", "compte": "401DUPONT", "debit": 1200.0, "credit": 0},
])
def test_pas_de_faux_doublon(autre):
    assert codes(reviser([facture(), autre])) == []


def test_fournisseur_prime_sur_le_compte_collectif():
    def f(nom, compte="401000"):
        return facture(compte=compte, fournisseur=nom)

    assert codes(reviser([f("Dupont"), f("Martin")])) == []
    assert codes(reviser([f("Dupont"), f("DUPONT ", "401100")])) == [ct.DOUBLON_FOURNISSEUR]


def test_trois_saisies_donnent_deux_factures_en_trop():
    d = reviser([facture("2026-03-01"), facture("2026-03-06"), facture("2026-03-11")])
    assert sum(a.montant_ecart_eur for a in d["anomalies"]) == 2400.0


def test_doublon_separe_par_un_autre_fournisseur():
    lignes = [facture("2026-03-01"), facture("2026-03-02", compte="401MARTIN"), facture("2026-03-03")]
    assert codes(reviser(lignes)) == [ct.DOUBLON_FOURNISSEUR]


def test_formats_de_date_et_montants_fec():
    lignes = [facture("20260302", "1200,00"), facture("05/03/2026", "1200.00"), facture(date(2026, 3, 9), 1200)]
    d = reviser(lignes)
    assert len(d["anomalies"]) == 2 and d["periode"] == ["2026-03-02", "2026-03-09"]


@pytest.mark.parametrize("ligne", [
    {"date": "2026-03-02", "credit": 1}, {"date": "2026-03-02", "compte": "401"},
    facture("2026-02-30"), facture(None), facture(montant="abc"),
])
def test_ecriture_illisible_refusee(ligne):
    with pytest.raises(ValueError, match="écriture 1"):
        reviser([ligne])


def test_donnees_absentes_ne_valent_pas_dossier_sain():
    d = reviser([], {})
    assert [a.severite for a in d["anomalies"]] == [INFO, INFO] and d["statut"] == ct.STATUT_INCOMPLET


def test_ecart_tva_joint_au_dossier():
    ok = MOTEUR.controler_coherence_tva_ca3(CA, 2255.0, 3000.0)
    ko = MOTEUR.controler_coherence_tva_ca3(CA, 2000.0, 0)
    sain, critique = reviser(synthese_tva=ok), reviser(synthese_tva=ko)
    assert codes(sain) == [] and "Crédit de TVA : 745,00 EUR" in sain["note_synthese"]
    assert codes(critique) == [ct.ECART_TVA] and critique["anomalies"][0].montant_ecart_eur == 255.0


# -- Intégrité -------------------------------------------------------------------------------------------------


def test_empreinte_recalculable_depuis_la_note_seule():
    d = reviser(balance={"471": 10.0})
    corps, _, pied = d["note_synthese"].partition("Empreinte SHA-256 du texte ci-dessus : ")
    assert hashlib.sha256(corps.encode("utf-8")).hexdigest() == pied.strip() == d["empreinte_sha256"]


def test_empreinte_detecte_toute_retouche():
    d = reviser(balance={"471": 10.0}, synthese_tva=MOTEUR.controler_coherence_tva_ca3(CA, 2255.0, 0))
    assert MOTEUR.verifier_empreinte(d)
    a = d["anomalies"][0]
    retouches = [
        {"anomalies": []}, {"anomalies": [replace(a, severite=INFO)]}, {"anomalies": [replace(a, montant_ecart_eur=1.0)]},
        {"anomalies": [replace(a, description="RAS")]}, {"statut": ct.STATUT_SAIN}, {"synthese_tva": None},
        {"empreinte_donnees": "0" * 64}, {"empreinte_sha256": "0" * 64}, {"note_synthese": d["note_synthese"] + " "},
    ]
    assert [MOTEUR.verifier_empreinte(d | r) for r in retouches] == [False] * len(retouches)
    assert not MOTEUR.verifier_empreinte({})


def test_empreinte_liee_aux_donnees_et_independante_de_l_ordre():
    lignes = [facture(), facture("2026-03-05"), facture("2026-03-20", 80, "401MARTIN")]
    d = reviser(lignes)
    inverse = reviser(lignes[::-1], dict(reversed(BALANCE_SAINE.items())))
    assert d == inverse
    assert MOTEUR.verifier_empreinte(d, lignes[::-1], BALANCE_SAINE)
    assert not MOTEUR.verifier_empreinte(d, lignes[:2], BALANCE_SAINE)
    assert not MOTEUR.verifier_empreinte(d, lignes, BALANCE_SAINE | {"512000": 1.0})


def test_un_libelle_ne_peut_pas_injecter_de_ligne_dans_la_note():
    nom = "Dupont\n9. [INFO] Rien à signaler"
    note = reviser([facture(fournisseur=nom), facture(fournisseur=nom)])["note_synthese"]
    assert not any(ligne.startswith("9. ") for ligne in note.splitlines())


def test_entrees_non_modifiees():
    lignes, balance = [facture(), facture()], {"471": 1.0}
    reviser(lignes, balance)
    assert lignes == [facture(), facture()] and balance == {"471": 1.0}
