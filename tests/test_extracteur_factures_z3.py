"""Contrôle de factures sous Z3 (étape 127) : identifiants, arithmétique au centime, doublons, imputation et sceau."""

from __future__ import annotations

import copy
import json
import random
from dataclasses import replace
from datetime import date
from decimal import Decimal

import pytest
import z3

from src import extracteur_factures_z3 as ef
from src.extracteur_factures_z3 import (
    ANOMALIE_ARITHMETIQUE,
    DOUBLON_DETECTE,
    FACTURE_CERTIFIEE_Z3,
    IDENTIFIANT_INVALIDE,
    calculer_tva_intracom,
    controler_facture_z3,
    normaliser_facture,
    valider_siren,
    valider_tva_intracom,
    verifier_empreinte,
)

SIREN, TVA = "732829320", "FR44732829320"
AUTRE_SIREN, AUTRE_TVA = "404833048", "FR83404833048"


def ligne(quantite, prix, montant, taux, remise=0, nature="MARCHANDISE"):
    return {"designation": "Article", "quantite": quantite, "prix_unitaire_ht": prix, "remise_ht": remise,
            "montant_ligne_ht": montant, "taux_tva": taux, "nature": nature}


@pytest.fixture
def multi_taux():
    """HT 100,00 à 20 %, 50,00 à 10 % et 39,99 à 5,5 % : TVA 20,00 + 5,00 + 2,20."""
    return {
        "sens": "FOURNISSEUR", "numero": "FA-2026-0042", "date_emission": "2026-11-02", "date_echeance": "2026-12-02",
        "tiers": {"nom": "Négoce Martin SARL", "siren": SIREN, "tva_intracom": TVA},
        "lignes": [ligne(10, 11, 100, 20, remise=10),
                   ligne(2.5, 20, 50, 10, nature="FOURNITURE"), ligne(3, 13.33, 39.99, 5.5)],
        "tva_par_taux": [{"taux": 20, "base_ht": 100, "montant_tva": 20}, {"taux": 10, "base_ht": 50, "montant_tva": 5},
                         {"taux": 5.5, "base_ht": 39.99, "montant_tva": 2.2}],
        "total_ht": 189.99, "total_tva": 27.2, "total_ttc": 217.19,
    }


@pytest.fixture
def btp():
    return {
        "numero": "ST-7", "date_emission": "2026-11-02", "date_echeance": "2026-12-02",
        "tiers": {"nom": "Plâtres du Sud", "siren": SIREN, "tva_intracom": TVA},
        "lignes": [ligne(1, 5000, 5000, 0, nature="PRESTATION")],
        "tva_par_taux": [{"taux": 0, "base_ht": 5000, "montant_tva": 0}],
        "total_ht": 5000, "total_tva": 0, "total_ttc": 5000, "motif_tva_zero": "AUTOLIQUIDATION_BTP",
    }


def codes(rapport):
    return [a.code for a in rapport.anomalies]


def comptes(rapport):
    return [(e.compte, e.debit_centimes, e.credit_centimes) for e in rapport.imputation]


# --- Identifiants ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("siren", [SIREN, "732 829 320", 732829320, AUTRE_SIREN, "356000000"])
def test_siren_valide(siren):
    assert valider_siren(siren)


@pytest.mark.parametrize("siren", ["732829321", "723829320", "73282932", "7328293200", "", None, True, "000000000",
                                   "73282932A", "٧٣٢٨٢٩٣٢٠"])
def test_siren_invalide(siren):
    assert not valider_siren(siren)


def test_luhn_detecte_toute_erreur_sur_un_chiffre():
    for rang in range(9):
        for chiffre in set("0123456789") - {SIREN[rang]}:
            assert not valider_siren(SIREN[:rang] + chiffre + SIREN[rang + 1:])


def test_cle_tva_calculee():
    assert calculer_tva_intracom(SIREN) == TVA
    assert calculer_tva_intracom("404 833 048") == AUTRE_TVA
    with pytest.raises(ValueError, match="SIREN invalide"):
        calculer_tva_intracom("732829321")


def test_cle_tva_sur_deux_chiffres():
    """Une clé inférieure à 10 garde son zéro."""
    siren = next(str(n) for n in range(100000000, 100100000)
                 if valider_siren(n) and (12 + 3 * (n % 97)) % 97 < 10)
    assert len(calculer_tva_intracom(siren)) == 13 and calculer_tva_intracom(siren)[2] == "0"


def test_tva_intracom_validee():
    assert valider_tva_intracom("fr 44 732 829 320", SIREN)
    assert not valider_tva_intracom("FR45732829320")
    assert not valider_tva_intracom(TVA, AUTRE_SIREN)
    assert not valider_tva_intracom("DE123456789")
    assert not valider_tva_intracom(None)


@pytest.mark.parametrize(("tiers", "code"), [
    ({"siren": "732829321"}, "SIREN_INVALIDE"),
    ({"siren": SIREN, "tva_intracom": "FR45732829320"}, "TVA_INTRACOM_INVALIDE"),
    ({"siren": SIREN, "tva_intracom": AUTRE_TVA}, "TVA_SIREN_DISCORDANTS"),
    ({"tva_intracom": "DE123456789"}, "TVA_ETRANGERE_NON_VERIFIABLE"),
    ({}, "IDENTIFIANT_ABSENT"),
])
def test_identifiant_refuse(multi_taux, tiers, code):
    rapport = controler_facture_z3(multi_taux | {"tiers": {"nom": "X", **tiers}}, [])
    assert rapport.verdict == IDENTIFIANT_INVALIDE
    assert codes(rapport) == [code]
    assert rapport.imputation == ()


# --- Arithmétique ----------------------------------------------------------------------------------------------------


def test_facture_multi_taux_certifiee(multi_taux):
    rapport = controler_facture_z3(multi_taux, [])
    assert rapport.verdict == FACTURE_CERTIFIEE_Z3 and rapport.certifiee
    assert rapport.anomalies == () and rapport.avertissements == ()
    assert "TOTAL_TTC_INCOHERENT:total_ttc" in rapport.controles_prouves
    assert "ABSENCE_DE_DOUBLON:registre" in rapport.controles_prouves
    assert comptes(rapport) == [("606", 5000, 0), ("607", 13999, 0), ("44566", 220, 0), ("44566", 500, 0),
                                ("44566", 2000, 0), ("401", 0, 21719)]


@pytest.mark.parametrize("ecart", [1, -1])
def test_un_centime_d_ecart_sur_le_ttc(multi_taux, ecart):
    multi_taux["total_ttc"] = Decimal("217.19") + Decimal(ecart) / 100
    rapport = controler_facture_z3(multi_taux, [])
    assert rapport.verdict == ANOMALIE_ARITHMETIQUE
    assert [(a.code, a.ecart_centimes) for a in rapport.anomalies] == [("TOTAL_TTC_INCOHERENT", ecart)]
    assert rapport.imputation == ()


def test_ligne_fausse_localisee(multi_taux):
    multi_taux["lignes"][0]["remise_ht"] = 5
    rapport = controler_facture_z3(multi_taux, [])
    assert [(a.code, a.poste, a.ecart_centimes) for a in rapport.anomalies] == [("LIGNE_INCOHERENTE", "lignes[1]", -500)]


def test_tva_d_un_taux_fausse_meme_si_les_totaux_tombent_juste(multi_taux):
    multi_taux["tva_par_taux"][0]["montant_tva"] = 19
    multi_taux["tva_par_taux"][1]["montant_tva"] = 6
    rapport = controler_facture_z3(multi_taux, [])
    assert [(a.code, a.ecart_centimes) for a in rapport.anomalies] == [("TVA_INCOHERENTE", 100), ("TVA_INCOHERENTE", -100)]


def test_base_affectee_au_mauvais_taux(multi_taux):
    multi_taux["lignes"][1]["taux_tva"] = 20
    assert codes(controler_facture_z3(multi_taux, [])) == ["BASE_TVA_INCOHERENTE", "BASE_TVA_INCOHERENTE"]


def test_tva_arrondie_ligne_a_ligne_admise(multi_taux):
    """Trois lignes à 0,13 € : 0,08 € sur la base, 0,09 € ligne à ligne. Les deux sont admis, 0,10 € ne l'est pas."""
    def facture(tva):
        return multi_taux | {"lignes": [ligne(1, 0.13, 0.13, 20)] * 3, "total_ht": 0.39, "total_tva": tva,
                             "tva_par_taux": [{"taux": 20, "base_ht": 0.39, "montant_tva": tva}],
                             "total_ttc": Decimal("0.39") + Decimal(str(tva))}
    assert controler_facture_z3(facture(0.08)).certifiee
    assert controler_facture_z3(facture(0.09)).certifiee
    assert codes(controler_facture_z3(facture(0.10))) == ["TVA_INCOHERENTE"]


def test_taux_non_admis(multi_taux):
    multi_taux |= {"lignes": [ligne(1, 100, 100, 19.6)], "total_ht": 100, "total_tva": 19.6, "total_ttc": 119.6,
                   "tva_par_taux": [{"taux": 19.6, "base_ht": 100, "montant_tva": 19.6}]}
    assert codes(controler_facture_z3(multi_taux)) == ["TAUX_TVA_NON_ADMIS"]


def test_taux_absent_du_tableau_de_tva(multi_taux):
    del multi_taux["tva_par_taux"][2]
    assert codes(controler_facture_z3(multi_taux)) == ["TAUX_NON_VENTILE", "TOTAL_TVA_INCOHERENT"]


def test_verdict_z3_egal_a_un_oracle_python(multi_taux):
    """Cent perturbations tirées au hasard : Z3 certifie si, et seulement si, le calcul direct tombe juste."""
    tirage, vus = random.Random(127), set()
    for _ in range(100):
        ht, d_ligne, d_tva, d_ttc = tirage.randint(1, 10**7), *(tirage.choice([0, 0, 0, 1, -1]) for _ in range(3))
        tva = (ht * 20 + 50) // 100 + d_tva
        euros = [Decimal(c) / 100 for c in (ht, ht + d_ligne, tva, ht + d_ligne + tva + d_ttc)]
        rapport = controler_facture_z3(multi_taux | {
            "lignes": [ligne(1, euros[0], euros[1], 20)], "total_ht": euros[1], "total_tva": euros[2],
            "total_ttc": euros[3], "tva_par_taux": [{"taux": 20, "base_ht": euros[1], "montant_tva": euros[2]}]})
        attendu = d_ligne == 0 and d_ttc == 0 and tva == ((ht + d_ligne) * 20 + 50) // 100
        assert rapport.certifiee == attendu, (ht, d_ligne, d_tva, d_ttc)
        vus.add(attendu)
    assert vus == {True, False}


def test_delai_z3_depasse_ne_certifie_jamais(multi_taux, monkeypatch):
    monkeypatch.setattr(z3.Solver, "check", lambda self, *a: z3.unknown)
    rapport = controler_facture_z3(multi_taux, [multi_taux])
    assert rapport.verdict == ANOMALIE_ARITHMETIQUE
    assert set(codes(rapport)) == {"PREUVE_NON_CONCLUANTE"}
    assert rapport.controles_prouves == ()


# --- TVA à 0 % -------------------------------------------------------------------------------------------------------


def test_autoliquidation_btp_cote_preneur(btp):
    rapport = controler_facture_z3(btp, [])
    assert rapport.certifiee
    assert comptes(rapport) == [("604", 500000, 0), ("44566", 100000, 0), ("44571", 0, 100000), ("401", 0, 500000)]
    assert any("20 % par défaut" in a for a in rapport.avertissements)
    precise = controler_facture_z3(btp | {"taux_autoliquidation": 10})
    assert ("44571", 0, 50000) in comptes(precise) and precise.avertissements == ()


def test_autoliquidation_btp_cote_sous_traitant(btp):
    rapport = controler_facture_z3(btp | {"sens": "CLIENT"}, [])
    assert comptes(rapport) == [("706", 0, 500000), ("411", 500000, 0)]


def test_tva_facturee_malgre_l_autoliquidation(btp):
    btp["tva_par_taux"][0]["montant_tva"] = 1000
    btp |= {"total_tva": 1000, "total_ttc": 6000}
    assert codes(controler_facture_z3(btp)) == ["TVA_INCOHERENTE"]


def test_taux_zero_sans_motif_refuse(btp):
    del btp["motif_tva_zero"]
    rapport = controler_facture_z3(btp)
    assert rapport.verdict == ANOMALIE_ARITHMETIQUE and codes(rapport) == ["MOTIF_TVA_ZERO_ABSENT"]


def test_exoneration_sans_ligne_de_ventilation(btp):
    rapport = controler_facture_z3(btp | {"motif_tva_zero": "EXONERATION", "tva_par_taux": []})
    assert rapport.certifiee
    assert comptes(rapport) == [("604", 500000, 0), ("401", 0, 500000)]


# --- Chronologie et doublons -----------------------------------------------------------------------------------------


def test_echeance_anterieure_a_l_emission(multi_taux):
    rapport = controler_facture_z3(multi_taux | {"date_echeance": "2026-11-01"})
    assert rapport.verdict == ANOMALIE_ARITHMETIQUE and codes(rapport) == ["ECHEANCE_ANTERIEURE"]


def test_echeance_le_jour_meme_admise_et_absence_signalee(multi_taux):
    assert controler_facture_z3(multi_taux | {"date_echeance": "02/11/2026"}).certifiee
    sans = controler_facture_z3(multi_taux | {"date_echeance": None})
    assert sans.certifiee and any("échéance absente" in a for a in sans.avertissements)


def test_doublon_exact(multi_taux):
    rapport = controler_facture_z3(multi_taux, [copy.deepcopy(multi_taux)])
    assert rapport.verdict == DOUBLON_DETECTE
    assert [(a.code, a.poste) for a in rapport.anomalies] == [("DOUBLON_EXACT", "registre[0]")]
    assert "ABSENCE_DE_DOUBLON:registre" not in rapport.controles_prouves


@pytest.mark.parametrize("change", [
    {"numero": "fa 2026/0042", "total_ttc": 300, "date_emission": "2026-10-01"},
    {"numero": "AUTRE-1"},
    {"numero": "AUTRE-1", "tiers": {"nom": "Négoce Martin", "tva_intracom": TVA}},
    {"numero": "AUTRE-1", "tiers": {"nom": "NEGOCE MARTIN S.A.R.L."}},
])
def test_quasi_doublon(multi_taux, change):
    assert codes(controler_facture_z3(multi_taux, [multi_taux | change])) == ["QUASI_DOUBLON"]


@pytest.mark.parametrize("change", [
    {"numero": "AUTRE-1", "total_ttc": 217.18},
    {"numero": "AUTRE-1", "date_emission": "2026-11-03"},
    {"tiers": {"nom": "Négoce Martin SARL", "siren": AUTRE_SIREN}},
    {"sens": "CLIENT"},
])
def test_factures_distinctes_non_signalees(multi_taux, change):
    assert controler_facture_z3(multi_taux, [multi_taux | change]).certifiee


def test_tous_les_doublons_sont_enumeres(multi_taux):
    distincte = multi_taux | {"numero": "Z", "total_ttc": 1}
    registre = [distincte, multi_taux, distincte, multi_taux | {"numero": "Y"}, multi_taux]
    assert [(a.code, a.poste) for a in controler_facture_z3(multi_taux, registre).anomalies] == [
        ("DOUBLON_EXACT", "registre[1]"), ("DOUBLON_EXACT", "registre[4]"), ("QUASI_DOUBLON", "registre[3]")]


def test_numero_de_vente_reutilise_pour_un_autre_client(multi_taux):
    vente = multi_taux | {"sens": "CLIENT"}
    autre = vente | {"tiers": {"nom": "Autre", "siren": AUTRE_SIREN}, "total_ttc": 12}
    assert codes(controler_facture_z3(vente, [autre])) == ["QUASI_DOUBLON"]


def test_priorite_des_verdicts_et_anomalies_cumulees(multi_taux):
    fausse = multi_taux | {"total_ttc": 217.2}
    rapport = controler_facture_z3(fausse, [multi_taux])
    assert rapport.verdict == DOUBLON_DETECTE and codes(rapport) == ["QUASI_DOUBLON", "TOTAL_TTC_INCOHERENT"]
    rapport = controler_facture_z3(fausse | {"tiers": {"nom": "Négoce Martin SARL", "siren": "1"}}, [fausse])
    assert rapport.verdict == IDENTIFIANT_INVALIDE


# --- Imputation, normalisation et sceau ------------------------------------------------------------------------------


def test_facture_client_et_particulier(multi_taux):
    vente = {"sens": "CLIENT", "numero": "V-1", "date_emission": date(2026, 11, 2), "date_echeance": date(2026, 11, 2),
             "tiers": {"nom": "Mme Durand"}, "lignes": [ligne(1, 100, 100, 0.2, nature="PRESTATION")],
             "tva_par_taux": [{"taux": "20 %", "base_ht": 100, "montant_tva": 20}],
             "total_ht": 100, "total_tva": 20, "total_ttc": 120}
    rapport = controler_facture_z3(vente)
    assert comptes(rapport) == [("706", 0, 10000), ("44571", 0, 2000), ("411", 12000, 0)]
    assert any("particulier" in a for a in rapport.avertissements)


def test_avoir_inverse_debit_et_credit(multi_taux):
    avoir = multi_taux | {"numero": "AV-1", "lignes": [ligne(-1, 100, -100, 20)], "total_ht": -100, "total_tva": -20,
                          "total_ttc": -120, "tva_par_taux": [{"taux": 20, "base_ht": -100, "montant_tva": -20}]}
    assert comptes(controler_facture_z3(avoir)) == [("607", 0, 10000), ("44566", 0, 2000), ("401", 12000, 0)]


def test_nombres_et_dates_a_la_francaise(multi_taux):
    multi_taux |= {"lignes": [ligne("1", "1\u202f234,56 €", "1.234,56", "20 %")], "date_emission": "02/11/2026",
                   "tva_par_taux": [{"taux": "20", "base_ht": "1 234,56", "montant_tva": "246,91"}],
                   "total_ht": "1,234.56", "total_tva": "246,91 EUR", "total_ttc": "1481,47"}
    normale = normaliser_facture(multi_taux)
    assert (normale.total_ht_centimes, normale.total_ttc_centimes, normale.date_emission) == (123456, 148147, "2026-11-02")
    assert controler_facture_z3(multi_taux).certifiee


@pytest.mark.parametrize("change", [
    {"total_ttc": None}, {"total_ttc": "douze"}, {"total_ttc": 217.195}, {"total_ttc": float("nan")}, {"total_ttc": True},
    {"numero": " "}, {"numero": "--"}, {"date_emission": "2026-02-30"}, {"lignes": []}, {"lignes": "x"}, {"sens": "AUTRE"},
    {"devise": "USD"}, {"motif_tva_zero": "OUBLI"}, {"tiers": "Martin"}, {"taux_autoliquidation": 19.6},
    {"tva_par_taux": [{"taux": 20, "base_ht": 1, "montant_tva": 0.2}] * 2},
])
def test_donnee_illisible_refusee(multi_taux, change):
    with pytest.raises(ValueError):
        controler_facture_z3(multi_taux | change)


def test_registre_illisible_refuse(multi_taux):
    with pytest.raises(ValueError, match=r"registre\[1\]"):
        controler_facture_z3(multi_taux, [multi_taux, {"numero": "1"}])


def test_empreinte_reproductible_et_sensible(multi_taux):
    avant = copy.deepcopy(multi_taux)
    rapport = controler_facture_z3(multi_taux)
    assert multi_taux == avant
    assert len(rapport.empreinte_sha256) == 64
    assert rapport == controler_facture_z3(multi_taux)
    assert rapport.empreinte_sha256 != controler_facture_z3(multi_taux | {"numero": "FA-2026-0043"}).empreinte_sha256

    relu = json.loads(json.dumps(rapport.en_dict()))
    assert verifier_empreinte(rapport) and verifier_empreinte(relu)
    relu["imputation"][0]["debit_centimes"] += 1
    assert not verifier_empreinte(relu)
    assert not verifier_empreinte(replace(rapport, verdict=DOUBLON_DETECTE))
    assert ef.VERSION == rapport.version
