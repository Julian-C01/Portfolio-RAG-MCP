"""IS et contrôle social du dirigeant (étape 128) : tranches prouvées, statuts cohérents, bulletins équilibrés."""

from __future__ import annotations

import random
from concurrent.futures import ThreadPoolExecutor
from decimal import ROUND_HALF_UP, Decimal

import pytest
import z3

from src import simulateur_charge_sociale_z3 as sim
from src.moteur_regles_cabinet_z3 import FormeJuridique, StatutDirigeant
from src.simulateur_charge_sociale_z3 import (
    A_COMPLETER,
    ASSIMILE_SALARIE,
    CERTIFIE,
    REJETE,
    TNS,
    PreuveImpossibleError,
    calculer_is_certifie_z3,
    controler_bulletin_et_statut_z3,
)

PMSS_2026 = 4005
D = Decimal


def pme(resultat, ca=500_000, libere=True, physiques=True):
    return calculer_is_certifie_z3(resultat, ca, libere, physiques)


def bulletin(statut="Président", forme="SAS", brut=3000, cotisations=660, net=2340, **options):
    return controler_bulletin_et_statut_z3(
        statut, forme, brut, PMSS_2026, cotisations_salariales=cotisations, net_avant_impot=net, **options
    )


# --- Impôt sur les sociétés ---------------------------------------------------------------------------------


def test_pme_eligible_sous_le_plafond():
    r = pme(30_000)
    assert r.eligible_taux_reduit and r.certifie_z3 and r.motifs_ineligibilite == ()
    assert (r.tranche_15, r.tranche_25) == (30_000, 0)
    assert (r.is_15, r.is_25, r.is_total, r.resultat_net) == (4_500, 0, 4_500, 25_500)


def test_pme_eligible_au_dessus_du_plafond():
    r = pme(100_000)
    assert (r.tranche_15, r.tranche_25) == (42_500, 57_500)
    assert (r.is_15, r.is_25, r.is_total, r.resultat_net) == (6_375, 14_375, 20_750, 79_250)


@pytest.mark.parametrize(
    ("resultat", "tranche_25", "is_total"),
    [("42499.99", "0", "6375.00"), ("42500", "0", "6375.00"), ("42500.02", "0.02", "6375.01")],
)
def test_bascule_au_centime_autour_du_plafond(resultat, tranche_25, is_total):
    r = pme(resultat)
    assert (r.tranche_25, r.is_total) == (D(tranche_25), D(is_total))


@pytest.mark.parametrize(
    ("champs", "motif"),
    [
        ({"libere": False}, "libéré"),
        ({"physiques": False}, "personnes physiques"),
        ({"ca": 12_000_000}, "chiffre d'affaires"),
    ],
)
def test_non_eligible_25_pct_des_le_premier_euro(champs, motif):
    r = pme(30_000, **champs)
    assert not r.eligible_taux_reduit and r.certifie_z3
    assert len(r.motifs_ineligibilite) == 1 and motif in r.motifs_ineligibilite[0]
    assert (r.tranche_15, r.tranche_25, r.is_15, r.is_total) == (0, 30_000, 0, 7_500)
    assert pme(1, **champs).is_total == D("0.25")


def test_tous_les_motifs_sont_rendus():
    assert len(pme(1000, ca=10_000_001, libere=False, physiques=False).motifs_ineligibilite) == 3


def test_seuil_de_chiffre_d_affaires():
    assert pme(1000, ca="9999999.99").eligible_taux_reduit
    au_seuil = pme(1000, ca=10_000_000)
    assert not au_seuil.eligible_taux_reduit and "n'excédant pas" in au_seuil.avertissements[0]
    assert pme(1000, ca=10_000_001).avertissements == ()


@pytest.mark.parametrize("libere", [True, False])
def test_deficit_sans_impot(libere):
    r = pme(-12_345.67, libere=libere)
    assert (r.base_imposable, r.tranche_15, r.tranche_25, r.is_total) == (0, 0, 0, 0)
    assert r.resultat_net == r.resultat_fiscal == D("-12345.67")


def test_resultat_nul():
    r = pme(0)
    assert (r.is_total, r.resultat_net) == (0, 0) and r.certifie_z3


def test_arrondi_au_centime_le_plus_proche():
    assert pme("0.10").is_total == D("0.02")  # 1,5 centime : le demi-centime compte pour un
    assert pme("0.09").is_total == D("0.01")  # 1,35 centime
    assert pme("0.02", libere=False).is_total == D("0.01")  # 0,5 centime


def test_is_conforme_a_un_calcul_decimal_independant():
    alea = random.Random(128)
    for _ in range(60):
        resultat = D(alea.randint(-5_000_000, 30_000_000)) / 100
        eligible = alea.random() < 0.6
        base = max(resultat, D(0))
        reduit = min(base, D(42_500)) if eligible else D(0)
        attendu = (reduit * D("0.15") + (base - reduit) * D("0.25")).quantize(D("0.01"), ROUND_HALF_UP)
        r = pme(resultat, libere=eligible)
        assert r.is_total == attendu
        assert r.is_total + r.resultat_net == resultat
        assert r.tranche_15 + r.tranche_25 == r.base_imposable


@pytest.mark.parametrize("valeur", ["abc", None, True, float("nan"), float("inf"), "10.005", 10**13])
def test_resultat_illisible_refuse(valeur):
    with pytest.raises(ValueError, match="résultat fiscal"):
        pme(valeur)


def test_conditions_non_booleennes_et_ca_negatif_refuses():
    with pytest.raises(ValueError, match="capital_libere"):
        pme(1000, libere="non")
    with pytest.raises(ValueError, match="detenu_75_pct_physiques"):
        pme(1000, physiques=75)
    with pytest.raises(ValueError, match="négatif"):
        pme(1000, ca=-1)


# --- Preuve -------------------------------------------------------------------------------------------------


def test_un_calcul_fausse_est_arrete_par_z3(monkeypatch):
    monkeypatch.setattr(sim, "_impot", lambda tranche, taux: tranche * taux // 100 + 1)
    with pytest.raises(PreuveImpossibleError, match="ne respecte pas"):
        pme(30_000)


def test_un_resultat_non_unique_n_est_pas_certifie():
    ctx = z3.Context()
    x = z3.Int("x", ctx)
    with pytest.raises(PreuveImpossibleError, match="unique"):
        sim._prouver_unique([x >= 0], {x: 1}, ctx)


def test_appels_paralleles_independants():
    with ThreadPoolExecutor(4) as fils:
        impots = list(fils.map(lambda n: pme(n * 1000).is_total, range(1, 41)))
    assert impots == [n * 150 for n in range(1, 41)]


# --- Statut du dirigeant ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("statut", "forme", "regime"),
    [
        ("Président", "SAS", ASSIMILE_SALARIE),
        ("Directeur général", "S.A.S.", ASSIMILE_SALARIE),
        ("DG", "sas", ASSIMILE_SALARIE),
        ("PRESIDENT", "SASU", ASSIMILE_SALARIE),
        ("Gérant majoritaire", "SARL", TNS),
        ("GERANT_MINORITAIRE", "SARL", ASSIMILE_SALARIE),
        ("gérant égalitaire", "SARL", ASSIMILE_SALARIE),
        ("Gérant associé unique", "EURL", TNS),
        ("Gérant non associé", "EURL", ASSIMILE_SALARIE),
        (StatutDirigeant.TNS_GERANT_MAJORITAIRE, FormeJuridique.SARL, TNS),
    ],
)
def test_regime_social_deduit(statut, forme, regime):
    r = bulletin(statut, forme, cotisations=0, net=3000)
    assert (r.regime_social, r.verdict, r.valide_z3) == (regime, CERTIFIE, True)


@pytest.mark.parametrize(
    ("statut", "forme"),
    [
        ("Président", "SARL"),
        ("Gérant majoritaire", "SAS"),
        ("Gérant minoritaire", "EURL"),
        ("TNS", "SAS"),
    ],
)
def test_statut_incompatible_avec_la_forme(statut, forme):
    r = bulletin(statut, forme)
    assert (r.verdict, r.valide_z3, r.regime_social) == (REJETE, False, None)
    assert len(r.anomalies) == 1 and "impossible" in r.anomalies[0]


@pytest.mark.parametrize(
    ("statut", "forme", "declare"),
    [
        ("Président", "SAS", "TNS"),
        ("Gérant majoritaire", "SARL", "ASSIMILE_SALARIE"),
        ("Gérant minoritaire", "SARL", "TNS"),
        ("Gérant égalitaire", "SARL", "TNS"),
    ],
)
def test_regime_declare_errone_rejete(statut, forme, declare):
    r = bulletin(statut, forme, regime_declare=declare)
    assert r.verdict == REJETE and "exigé" in r.anomalies[0]
    assert bulletin(statut, forme, regime_declare=r.regime_social).verdict == CERTIFIE


def test_regime_donne_a_la_place_de_la_fonction():
    assert bulletin("assimilé salarié", "SAS").verdict == CERTIFIE
    r = bulletin("TNS", "SARL")  # vrai ou faux selon la part au capital : on ne tranche pas
    assert (r.verdict, r.valide_z3) == (A_COMPLETER, False) and "Fonction" in r.avertissements[0]
    assert bulletin("TNS", "SARL", regime_declare="ASSIMILE_SALARIE").verdict == REJETE


def test_cotisations_salariales_d_un_tns_signalees():
    assert "TNS" in bulletin("Gérant majoritaire", "SARL").avertissements[0]
    assert bulletin("Gérant minoritaire", "SARL").avertissements == ()


# --- Tranches et équation du bulletin -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("brut", "tranche_a", "tranche_b"),
    [
        ("0", "0", "0"),
        ("3000", "3000", "0"),
        ("4005", "4005", "0"),
        ("4005.01", "4005", "0.01"),
        ("6500.50", "4005", "2495.50"),
    ],
)
def test_decoupage_tranche_a_tranche_b(brut, tranche_a, tranche_b):
    r = bulletin(brut=brut, cotisations=0, net=brut)
    assert (r.tranche_a, r.tranche_b) == (D(tranche_a), D(tranche_b))
    assert r.verdict == CERTIFIE


def test_bulletin_equilibre_avec_flottants():
    r = bulletin(brut=5000.10, cotisations=1100.20, net=5000.10 - 1100.20)
    assert r.verdict == CERTIFIE and r.net_avant_impot == D("3899.90")


@pytest.mark.parametrize(("net", "ecart"), [("2340.01", "0.01"), ("2339.99", "-0.01"), ("2500", "160.00")])
def test_bulletin_desequilibre_rejete(net, ecart):
    r = bulletin(net=net)
    assert (r.verdict, r.valide_z3) == (REJETE, False)
    assert len(r.anomalies) == 1 and f"écart {ecart})" in r.anomalies[0]


def test_cotisations_superieures_au_brut_rejetees():
    r = bulletin(brut=1000, cotisations=1200, net=-200)
    assert r.verdict == REJETE and len(r.anomalies) == 2


def test_statut_et_equilibre_fautifs_sont_tous_deux_rendus():
    assert len(bulletin("Président", "SARL", net=1).anomalies) == 2


def test_montant_manquant_deduit():
    assert bulletin(net=None).net_avant_impot == 2340
    assert bulletin(cotisations=None).cotisations_salariales == 660
    # Un net supérieur au brut suppose des cotisations négatives.
    assert bulletin(cotisations=None, net=3100).verdict == REJETE


def test_sans_cotisations_ni_net_le_bulletin_reste_a_completer():
    r = controler_bulletin_et_statut_z3("Président", "SAS", 5000, PMSS_2026)
    assert (r.verdict, r.valide_z3, r.net_avant_impot) == (A_COMPLETER, False, None)
    assert (r.regime_social, r.tranche_a, r.tranche_b) == (ASSIMILE_SALARIE, 4005, 995)


def test_entrees_de_bulletin_invalides():
    with pytest.raises(ValueError, match="forme juridique"):
        bulletin(forme="SCI")
    with pytest.raises(ValueError, match="statut de dirigeant"):
        bulletin(statut="Gérant")
    with pytest.raises(ValueError, match="régime déclaré"):
        bulletin(regime_declare="salarié")
    with pytest.raises(ValueError, match="rémunération brute"):
        bulletin(brut=-1)
    with pytest.raises(ValueError, match="strictement positif"):
        controler_bulletin_et_statut_z3("Président", "SAS", 3000, 0)
