"""Simulateur de charge multi-agents (étape 118) : routage, délestage, coupe-circuit, preuve, centiles et empreinte."""

from __future__ import annotations

import json
import random
from dataclasses import replace
from fractions import Fraction

import pytest

from src.simulateur_charge_essaim import (
    KIO,
    OPUS,
    SONNET,
    ErreurSimulation,
    EtatGouverneur,
    GouverneurThermiqueFinOps,
    HypothesesCharge,
    ProfilCharge,
    SimulateurChargeEssaim,
    calculer_empreinte,
    centile,
    main,
    prouver_invariants,
)

NOMINAL, HYBRIDE, DELESTAGE, COUPE = EtatGouverneur
FIXE = HypothesesCharge(dispersion_pct=0)  # toutes les missions identiques : résultats calculables à la main
USD_PAR_EUR = Fraction("1.0695")


def profil(**champs) -> ProfilCharge:
    base = dict(nb_agents=4, missions_par_agent=5, tokens_moyens_entree=2000, tokens_moyens_sortie=500,
                ratio_complexite_haute=0.2, budget_plafond_eur=10.0)
    return ProfilCharge(**{**base, **champs})


def jouer(hypotheses=None, graine=118, **champs):
    p = profil(**champs)
    simulateur = SimulateurChargeEssaim(p, hypotheses, graine)
    r = simulateur.simuler()
    # vérités valables pour toute simulation
    assert r.missions_traitees == r.missions_local_vulkan + r.missions_cloud_api
    assert r.missions_traitees + r.missions_refusees == p.total_missions
    assert 0 <= r.missions_delestees <= r.missions_local_vulkan
    assert 0.0 <= r.cout_total_eur <= p.budget_plafond_eur
    assert r.pic_vram_mo <= p.vram_max_mo
    assert r.invariant_budget_respecte and r.invariant_vram_respecte
    assert 0.0 <= r.economie_vs_tout_cloud_pct <= 100.0
    assert r.latence_p50_ms <= r.latence_p99_ms
    assert len(simulateur.latences_ms) == r.missions_traitees
    return r, simulateur


# ------------------------------------------------------------------------------------------------- charge nominale
def test_charge_nominale_local_first():
    r, _ = jouer()
    assert (r.missions_local_vulkan, r.missions_cloud_api, r.missions_delestees, r.missions_refusees) == (16, 4, 0, 0)
    assert r.etat_final is NOMINAL and r.etats_traverses == (NOMINAL,)


def test_tout_local_coute_zero_et_economise_cent_pour_cent():
    r, _ = jouer(ratio_complexite_haute=0.0)
    assert r.cout_total_eur == 0.0 and r.economie_vs_tout_cloud_pct == 100.0 and r.missions_cloud_api == 0


def test_tout_complexe_en_nominal_egale_le_tout_cloud():
    r, _ = jouer(ratio_complexite_haute=1.0)
    assert r.missions_cloud_api == 20 and r.economie_vs_tout_cloud_pct == 0.0
    assert r.pic_vram_mo == -(-FIXE.socle_kio // KIO)  # seul le modèle chargé occupe la VRAM


def test_cout_cloud_au_tarif_public():
    r, _ = jouer(FIXE, nb_agents=1, missions_par_agent=1, ratio_complexite_haute=1.0)
    attendu = (2000 * 4 + 500 * 20) / Fraction(10**6) / USD_PAR_EUR  # Opus : 4 $ et 20 $ par million
    assert r.cout_total_eur == pytest.approx(float(attendu), rel=1e-6)
    simulateur = SimulateurChargeEssaim(profil())
    assert simulateur.cout(OPUS, 1000, 1000) == pytest.approx(2 * simulateur.cout(SONNET, 1000, 1000), rel=1e-6)


def test_economie_calculee_contre_opus_et_sonnet():
    r, _ = jouer(FIXE)  # 4 Opus payées ; référence : 4 Opus + 16 Sonnet, Sonnet à moitié prix
    assert r.economie_vs_tout_cloud_pct == pytest.approx(100 * (1 - 4 / 12), abs=1e-3)


# ------------------------------------------------------------------------------------------------- latences
def test_debit_local_63_tokens_par_seconde():
    r, _ = jouer(FIXE, nb_agents=1, missions_par_agent=1, tokens_moyens_entree=500, tokens_moyens_sortie=630,
                 ratio_complexite_haute=0.0)
    assert r.latence_p50_ms == r.latence_p99_ms == 11_000.0  # 1 s de lecture + 10 s de génération


def test_le_gpu_est_partage_entre_les_contextes():
    r, _ = jouer(FIXE, nb_agents=4, missions_par_agent=1, tokens_moyens_entree=500, tokens_moyens_sortie=630,
                 ratio_complexite_haute=0.0)
    assert r.latence_p50_ms == pytest.approx(44_000.0)


def test_latence_cloud_exacte():
    r, _ = jouer(FIXE, nb_agents=3, missions_par_agent=2, tokens_moyens_sortie=600, ratio_complexite_haute=1.0)
    assert r.latence_p50_ms == pytest.approx(11_500.0) and r.latence_p99_ms == pytest.approx(11_500.0)


@pytest.mark.parametrize(("n", "p50", "p99"), [(1, 1, 1), (2, 1, 2), (3, 2, 3), (100, 50, 99), (101, 51, 100),
                                               (200, 100, 198), (1000, 500, 990)])
def test_centiles_au_plus_proche_rang(n, p50, p99):
    valeurs = [float(v) for v in range(1, n + 1)]
    random.Random(n).shuffle(valeurs)
    assert (centile(valeurs, 50), centile(valeurs, 99)) == (p50, p99)


def test_centiles_du_resultat_et_cas_limites():
    r, simulateur = jouer(nb_agents=30)
    triees = sorted(simulateur.latences_ms)
    assert (r.latence_p50_ms, r.latence_p99_ms) == (triees[74], triees[148])  # 150 missions : rangs 75 et 149
    assert centile([], 99) == 0.0
    with pytest.raises(ErreurSimulation):
        centile([1.0], 0)


# ------------------------------------------------------------------------------------------------- rafales et VRAM
@pytest.mark.parametrize("agents", [100, 250])
def test_rafale_haute_concurrence(agents):
    r, _ = jouer(nb_agents=agents, budget_plafond_eur=1000.0)
    assert r.missions_traitees == agents * 5 and r.missions_refusees == 0
    assert DELESTAGE in r.etats_traverses and COUPE not in r.etats_traverses


def test_saturation_vram_bascule_en_delestage():
    r, _ = jouer(nb_agents=150, missions_par_agent=2, ratio_complexite_haute=0.0, budget_plafond_eur=1000.0)
    assert r.etats_traverses[:3] == (NOMINAL, HYBRIDE, DELESTAGE)
    assert r.missions_delestees > 0
    assert r.pic_vram_mo > 0.85 * 12288
    assert r.etat_final is NOMINAL  # la rafale passée, la VRAM se libère et le gouverneur revient


def test_petite_vram_file_sans_blocage():
    # le modèle seul occupe déjà plus de 85 % : les missions passent une à une, toutes servies
    socle_mo = -(-FIXE.socle_kio // KIO)
    r, _ = jouer(vram_max_mo=socle_mo + 200, nb_agents=20, missions_par_agent=2, ratio_complexite_haute=0.0)
    assert r.missions_local_vulkan == 40 and r.etat_final is DELESTAGE
    assert r.cout_total_eur == 0.0


def test_sans_gpu_tout_part_au_cloud():
    r, _ = jouer(vram_max_mo=0)
    assert r.pic_vram_mo == 0 and r.missions_local_vulkan == 0 and r.missions_cloud_api == 20


def test_contexte_trop_long_pour_le_local():
    r, _ = jouer(tokens_moyens_entree=60_000, ratio_complexite_haute=0.0)
    assert r.missions_cloud_api == 20


def test_seuils_vram_et_reprise():
    h = HypothesesCharge(modele_local_kio=0, tampon_calcul_kio=0)
    g = GouverneurThermiqueFinOps(1.0, 100, h)
    assert g.allouer(60 * KIO) and g.etat is NOMINAL  # 60 % pile
    assert g.allouer(25 * KIO) and g.etat is HYBRIDE  # 85 % pile
    assert g.allouer(1 * KIO) and g.etat is DELESTAGE  # 86 %
    assert not g.allouer(1 * KIO)  # admissions gelées
    g.liberer(1 * KIO)
    assert g.etat is DELESTAGE  # 85 % : pas encore la reprise
    g.liberer(25 * KIO)
    assert g.etat is NOMINAL and g.pic_vram == 86 * KIO


def test_pression_vram_garde_le_cloud_ouvert_aux_complexes():
    g = GouverneurThermiqueFinOps(1.0, 100, HypothesesCharge(modele_local_kio=0, tampon_calcul_kio=0))
    assert g.modele_cloud(True, True) == OPUS and g.modele_cloud(False, True) is None
    g.allouer(90 * KIO)
    assert g.etat is DELESTAGE
    assert g.modele_cloud(True, True) == SONNET and g.modele_cloud(False, True) is None


# ------------------------------------------------------------------------------------------------- budget
def test_seuils_budget_et_coupe_circuit():
    g = GouverneurThermiqueFinOps(1.0, 12288)
    centime = 10**10
    assert g.reserver(49 * centime) and g.etat is NOMINAL
    assert g.reserver(1 * centime) and g.etat is HYBRIDE and g.modele_cloud(True, True) == SONNET
    assert g.reserver(30 * centime) and g.etat is DELESTAGE and g.modele_cloud(True, True) is None
    assert g.reserver(20 * centime) and g.engage == g.plafond  # le plafond exact est permis
    assert not g.reserver(1) and g.etat is COUPE
    g.regler(20 * centime, 0)
    assert not g.reserver(1) and g.etat is COUPE  # définitif, même si de la place se libère
    assert g.engage == 80 * centime


def test_budget_a_80_pct_ramene_les_complexes_en_local():
    # Opus : 0,0168 € par mission ; 0,20 € laisse passer une dizaine d'appels, sans jamais buter sur le plafond
    r, _ = jouer(FIXE, nb_agents=1, missions_par_agent=60, ratio_complexite_haute=1.0, budget_plafond_eur=0.20)
    assert r.etats_traverses == (NOMINAL, HYBRIDE, DELESTAGE) and r.etat_final is DELESTAGE
    assert r.cout_total_eur >= 0.8 * 0.20
    assert r.missions_delestees == r.missions_local_vulkan == 60 - r.missions_cloud_api > 0


@pytest.mark.parametrize("budget", [0.0, 1e-12, 0.001, 0.01, 0.018])
def test_budget_tres_serre_declenche_le_coupe_circuit(budget):
    r, _ = jouer(nb_agents=50, ratio_complexite_haute=0.5, budget_plafond_eur=budget)
    assert r.etat_final is COUPE and r.cout_total_eur <= budget
    assert r.missions_traitees == 250 and r.missions_delestees > 0


def test_budget_nul_sans_gpu_refuse_tout():
    r, _ = jouer(budget_plafond_eur=0.0, vram_max_mo=0)
    assert (r.missions_traitees, r.missions_refusees, r.etat_final) == (0, 20, COUPE)
    assert (r.latence_p50_ms, r.latence_p99_ms, r.economie_vs_tout_cloud_pct) == (0.0, 0.0, 0.0)


def test_reglement_et_liberation_incoherents_refuses():
    g = GouverneurThermiqueFinOps(1.0, 12288)
    assert g.reserver(100)
    for appel in (lambda: g.regler(100, 101), lambda: g.regler(200, 50), lambda: g.reserver(-1),
                  lambda: g.liberer(1), lambda: g.allouer(-1)):
        with pytest.raises(ErreurSimulation):
            appel()
    assert (g.regle, g.reserve) == (0, 100)


def test_profils_au_hasard_ne_violent_jamais_les_plafonds():
    alea = random.Random(118)
    etats = set()
    for graine in range(150):
        r, _ = jouer(
            HypothesesCharge(dispersion_pct=alea.choice((0, 25, 90))), graine,
            nb_agents=alea.randint(1, 120), missions_par_agent=alea.randint(1, 4),
            tokens_moyens_entree=alea.choice((1, 800, 6000, 30_000)), tokens_moyens_sortie=alea.choice((1, 300, 4000)),
            ratio_complexite_haute=round(alea.random(), 3), budget_plafond_eur=10 ** alea.uniform(-4, 2),
            vram_max_mo=alea.choice((0, 4000, 5000, 8192, 12288)),
        )  # `jouer` contrôle les invariants
        etats.update(r.etats_traverses)
    assert etats == set(EtatGouverneur)


# ------------------------------------------------------------------------------------------------- preuve Z3
def test_invariants_prouves_par_z3():
    verdicts = prouver_invariants()
    assert len(verdicts) == 5 and all(verdicts.values())


def test_la_preuve_tombe_si_une_garde_est_affaiblie():
    sans_budget = prouver_invariants(budget=lambda engage, cout, plafond: engage <= plafond)
    assert [n for n, ok in sans_budget.items() if not ok] == ["BUDGET_RESERVATION"]
    sans_vram = prouver_invariants(vram=lambda occupee, besoin, capacite: occupee + besoin <= capacite + 1)
    assert [n for n, ok in sans_vram.items() if not ok] == ["VRAM_ALLOCATION"]


# ------------------------------------------------------------------------------------------------- missions et empreinte
def test_missions_generees_respectent_moyennes_et_ratio():
    missions = SimulateurChargeEssaim(profil(nb_agents=10, missions_par_agent=10, ratio_complexite_haute=0.3)).generer_missions()
    assert sum(m.complexe for m in missions) == 30
    assert sum(m.entree for m in missions) == 200_000 and sum(m.sortie for m in missions) == 50_000
    assert len({m.sortie for m in missions}) > 10 and all(375 <= m.sortie <= 625 for m in missions)


def test_empreinte_deterministe_et_verifiable():
    a, _ = jouer()
    b, simulateur = jouer()
    assert a == b and simulateur.simuler() == a  # rejouer le même simulateur ne garde aucun reste
    assert len(a.empreinte_sha256) == 64 and int(a.empreinte_sha256, 16) >= 0
    assert calculer_empreinte(profil(), a) == a.empreinte_sha256


def test_empreinte_sensible_a_chaque_element():
    r, _ = jouer()
    variantes = {
        calculer_empreinte(profil(), replace(r, cout_total_eur=r.cout_total_eur + 1e-9)),
        calculer_empreinte(profil(), replace(r, etat_final=COUPE)),
        calculer_empreinte(profil(budget_plafond_eur=11.0), r),
        calculer_empreinte(profil(), r, FIXE),
        calculer_empreinte(profil(), r, graine=119),
    }
    assert len(variantes) == 5 and r.empreinte_sha256 not in variantes


# ------------------------------------------------------------------------------------------------- entrées et commande
@pytest.mark.parametrize("champs", [
    {"nb_agents": 0}, {"nb_agents": True}, {"nb_agents": 2.0}, {"missions_par_agent": -1},
    {"nb_agents": 200_000, "missions_par_agent": 2}, {"tokens_moyens_entree": 0}, {"tokens_moyens_sortie": 0},
    {"ratio_complexite_haute": 1.01}, {"ratio_complexite_haute": float("nan")}, {"budget_plafond_eur": -0.01},
    {"budget_plafond_eur": float("inf")}, {"budget_plafond_eur": "10"}, {"vram_max_mo": -1},
])
def test_profils_invalides_refuses(champs):
    with pytest.raises(ErreurSimulation):
        profil(**champs)


def test_vram_par_defaut_rx_6700_xt():
    assert profil().vram_max_mo == 12288


def test_commande(capsys):
    assert main(["--agents", "3", "--missions", "2"]) == 0
    assert json.loads(capsys.readouterr().out)["missions_traitees"] == 6
    with pytest.raises(SystemExit):
        main(["--ratio", "2"])
