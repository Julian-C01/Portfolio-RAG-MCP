"""Étape 95 : simulation Rust, axiomes Z3, choc Cygne Noir, tribunal, trace W3C et sceau reproductible."""

from __future__ import annotations

import dataclasses
import json
import math
import sys
from pathlib import Path

import numpy as np
import pytest

RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from src import noyau_rust_hybride as noyau
from src import stress_test_quant_essaim as stq
from src import traceur_decisions_agent as tda

CLE = b"cle-de-test-de-trente-deux-octets"
SAINES = {"dsr": 0.97, "perte_journaliere_max": 0.01, "exposition_max_actif": 0.12, "drawdown_p99": 0.05}
RUST_PRESENT = noyau.charger_noyaux().moteur == noyau.RUST
rust_requis = pytest.mark.skipif(not RUST_PRESENT, reason="extension gnj_rust_core non compilée")


@pytest.fixture(scope="module")
def reacteur():
    return stq.ReacteurQuantitatifEssaim(cle=CLE, n_tirages=20_000)


@pytest.fixture(scope="module")
def robuste():
    return stq.serie_synthetique(0.0015, 0.004)


@pytest.fixture(scope="module")
def approuve(reacteur, robuste):
    return reacteur.deliberer_deploiement_quant("robuste", robuste, nb_essais=10, expositions={"A": 0.12, "B": -0.1})


# --- Simulation ---------------------------------------------------------------------------------------------------
@rust_requis
def test_cent_mille_trajectoires_rust_sous_50_ms(robuste):
    rust = stq.ReacteurQuantitatifEssaim(moteur=noyau.RUST, cle=CLE)
    passages = [rust.simuler_stress_test_rust(robuste) for _ in range(7)]
    assert passages[0]["moteur"] == "rust_simd"
    assert passages[0]["bootstrap"]["nb_tirages"] == passages[0]["drawdown"]["nb_trajectoires"] == 100_000
    assert min(p["latence_ms"] for p in passages) < 50


def test_debit_et_latence_sont_coherents(reacteur, robuste):
    rendu = reacteur.simuler_stress_test_rust(robuste, 5_000)
    assert rendu["trajectoires"] == 10_000
    assert rendu["trajectoires_par_s"] == pytest.approx(10_000 / (rendu["latence_ms"] / 1e3))
    assert rendu["latence_ms"] == pytest.approx(rendu["latence_bootstrap_ms"] + rendu["latence_drawdown_ms"])


def test_meme_graine_memes_nombres_autre_graine_autres_nombres(reacteur, robuste):
    a, b, c = (reacteur.simuler_stress_test_rust(robuste, 5_000, graine) for graine in (42, 42, 43))
    for nom in ("bootstrap", "drawdown", "dsr"):
        assert a[nom] == b[nom]
    assert a["drawdown"] != c["drawdown"] and a["bootstrap"] != c["bootstrap"]


@rust_requis
def test_le_repli_python_rend_les_memes_nombres_que_rust(robuste):
    rendus = [stq.ReacteurQuantitatifEssaim(moteur=moteur, cle=CLE).simuler_stress_test_rust(robuste, 3_000)
              for moteur in noyau.MOTEURS]
    assert [r["moteur"] for r in rendus] == list(noyau.MOTEURS)
    for nom in ("bootstrap", "drawdown", "dsr"):
        assert rendus[0][nom] == rendus[1][nom]


def test_le_repli_simule_ne_plafonne_aucune_perte(reacteur):
    rendu = reacteur.simuler_stress_test_rust([0.01, -0.20] * 15, 2_000)
    assert rendu["drawdown"]["drawdown_median"] > 0.5


@pytest.mark.parametrize("serie", [[], [0.01], [0.01, math.nan], [0.01, math.inf], [0.01, "0.02"], [0.01, True],
                                   "0.01", {"a": 1}, 3, [[0.01], [0.02]]])
def test_rendements_illisibles_refuses(reacteur, serie):
    with pytest.raises(ValueError):
        reacteur.simuler_stress_test_rust(serie, 100)


def test_serie_constante_refusee(reacteur):
    with pytest.raises(ValueError, match="Sharpe"):
        reacteur.deliberer_deploiement_quant("plate", [0.001] * 60)


def test_tableau_numpy_accepte_et_laisse_intact(reacteur, robuste):
    tableau = np.array(robuste)
    copie = tableau.copy()
    assert reacteur.simuler_stress_test_rust(tableau, 500)["dsr"] == reacteur.simuler_stress_test_rust(
        robuste, 500)["dsr"]
    stq.appliquer_choc(tableau, 3.0)
    assert np.array_equal(tableau, copie)


# --- Axiomes Z3 ---------------------------------------------------------------------------------------------------
def test_axiomes_tous_prouves(reacteur):
    preuve = reacteur.verifier_axiomes_constitutionnels_z3(SAINES)
    assert preuve["certifie"] and not preuve["quarantaine"] and not preuve["violations"]
    assert set(preuve["theoremes"].values()) == {preuve["conjonction"]} == {stq.PROUVE}


@pytest.mark.parametrize(("mesure", "valeur", "axiome", "constitutionnelle"), [
    ("dsr", 0.9499, "PLANCHER_DSR", False),
    ("perte_journaliere_max", 0.0251, "COUPE_CIRCUIT_JOURNALIER", True),
    ("exposition_max_actif", 0.1501, "PLAFOND_EXPOSITION", True),
    ("drawdown_p99", 0.1001, "DRAWDOWN_P99_BORNE", False),
])
def test_chaque_axiome_viole_seul_met_en_quarantaine(reacteur, mesure, valeur, axiome, constitutionnelle):
    preuve = reacteur.verifier_axiomes_constitutionnels_z3({**SAINES, mesure: valeur})
    assert preuve["quarantaine"] and preuve["conjonction"] == stq.REFUTE
    [violation] = preuve["violations"]
    assert (violation["axiome"], violation["motif"]) == (axiome, "VIOLATION")
    assert violation["constitutionnelle"] is constitutionnelle and violation["ecart"] == pytest.approx(0.0001)


def test_les_limites_exactes_sont_admises(reacteur):
    limites = {"dsr": 0.95, "perte_journaliere_max": 0.025, "exposition_max_actif": 0.15, "drawdown_p99": 0.10}
    assert reacteur.verifier_axiomes_constitutionnels_z3(limites)["certifie"]
    au_dela = {**limites, "perte_journaliere_max": math.nextafter(0.025, 1)}
    assert not reacteur.verifier_axiomes_constitutionnels_z3(au_dela)["certifie"]


@pytest.mark.parametrize(("mesure", "valeur"), [
    ("dsr", None), ("dsr", math.nan), ("dsr", 1.2), ("dsr", True), ("perte_journaliere_max", -0.04),
    ("drawdown_p99", math.inf), ("exposition_max_actif", "0.1")])
def test_mesure_aberrante_n_est_jamais_prouvee(reacteur, mesure, valeur):
    preuve = reacteur.verifier_axiomes_constitutionnels_z3({**SAINES, mesure: valeur})
    assert preuve["quarantaine"] and preuve["violations"][0]["motif"] == "MESURE_ILLISIBLE"
    assert not preuve["violations"][0]["constitutionnelle"]


def test_sans_mesure_aucun_axiome_n_est_prouve(reacteur):
    preuve = reacteur.verifier_axiomes_constitutionnels_z3({})
    assert len(preuve["violations"]) == 4 and preuve["quarantaine"]


def test_limites_reglables_mais_bornees(reacteur):
    assert not reacteur.verifier_axiomes_constitutionnels_z3(SAINES, seuil_dsr=0.99)["certifie"]
    assert not reacteur.verifier_axiomes_constitutionnels_z3(SAINES, limite_dd_p99=0.04)["certifie"]
    with pytest.raises(ValueError):
        reacteur.verifier_axiomes_constitutionnels_z3(SAINES, expo_max_actif=1.5)


# --- Verdicts -----------------------------------------------------------------------------------------------------
def test_strategie_robuste_approuvee(approuve):
    details = approuve.details
    assert approuve.statut == "APPROUVE_DEMO" and approuve.approuvee and approuve.motifs == []
    assert details["metriques"]["dsr"] >= 0.95 and details["axiomes"]["certifie"]
    assert details["tribunal"]["decision"] == approuve.statut and details["exposition_source"] == stq.DECLAREE


def test_strategie_surapprise_en_quarantaine(reacteur):
    verdict = reacteur.deliberer_deploiement_quant("surapprise", stq.serie_surapprise(), nb_essais=200)
    assert verdict.statut == "QUARANTAINE_PREVENTIVE" and "PLANCHER_DSR" in verdict.motifs
    assert verdict.details["metriques"]["dsr"] < 0.95


def test_le_nombre_d_essais_revele_le_surapprentissage(reacteur):
    serie = stq.serie_surapprise()
    seul, vrai = (reacteur.simuler_stress_test_rust(serie, 500, nb_essais=n)["dsr"]["dsr"] for n in (1, 200))
    assert seul >= 0.95 > vrai


def test_nb_essais_non_declare_est_dit(reacteur, robuste):
    details = reacteur.deliberer_deploiement_quant("robuste", robuste).details
    assert details["nb_essais"] == stq.ESSAIS_PRUDENTS and details["nb_essais_declare"] is False


def test_coupe_circuit_depasse_rejet_constitutionnel(reacteur, robuste):
    verdict = reacteur.deliberer_deploiement_quant("noire", [*robuste, -0.0251], nb_essais=10)
    assert verdict.statut == "REJET_CONSTITUTIONNEL" and "COUPE_CIRCUIT_JOURNALIER" in verdict.motifs
    assert verdict.details["metriques"]["dsr"] >= 0.95  # le reste était bon


@pytest.mark.parametrize("part", [0.1501, -0.30])
def test_exposition_excessive_rejet_constitutionnel(reacteur, robuste, part):
    verdict = reacteur.deliberer_deploiement_quant("concentree", robuste, nb_essais=10,
                                                   expositions={"A": 0.1, "B": part})
    assert verdict.statut == "REJET_CONSTITUTIONNEL" and verdict.motifs == ["PLAFOND_EXPOSITION"]


def test_exposition_non_declaree_devient_une_condition(reacteur, robuste):
    verdict = reacteur.deliberer_deploiement_quant("robuste", robuste)
    assert verdict.approuvee and verdict.details["exposition_source"] == stq.PRESCRITE
    assert verdict.details["metriques"]["exposition_max_actif"] == 0.15


def test_echantillon_trop_court_en_quarantaine(reacteur):
    verdict = reacteur.deliberer_deploiement_quant("courte", stq.serie_synthetique(0.004, 0.002, 19), nb_essais=1)
    assert verdict.details["metriques"]["dsr"] >= 0.95
    assert verdict.statut == "QUARANTAINE_PREVENTIVE" and verdict.motifs == ["ECHANTILLON_INSUFFISANT"]


def test_desaccord_du_tribunal_interdit_l_approbation(reacteur, robuste, monkeypatch):
    vrai = reacteur._debattre
    monkeypatch.setattr(reacteur, "_debattre", lambda m, c: vrai({**m, "dsr": 0.5}, c))
    verdict = reacteur.deliberer_deploiement_quant("robuste", robuste, nb_essais=10)
    assert verdict.statut == "QUARANTAINE_PREVENTIVE" and verdict.motifs == ["DESACCORD_TRIBUNAL"]


@pytest.mark.parametrize("options", [{"regime_marche": "euphorie"}, {"nb_essais": 0}, {"nb_essais": 2.5},
                                     {"expositions": {}}, {"expositions": {"A": math.nan}}, {"nom_strategie": " "}])
def test_entrees_de_deliberation_refusees(reacteur, robuste, options):
    with pytest.raises(stq.ErreurStressTest):
        reacteur.deliberer_deploiement_quant(**{"nom_strategie": "x", "rendements": robuste, **options})


# --- Cygne Noir ---------------------------------------------------------------------------------------------------
def test_le_choc_triple_l_ecart_et_garde_la_moyenne(robuste):
    choquee = stq.appliquer_choc(robuste, 3.0)
    assert choquee.mean() == pytest.approx(np.mean(robuste)) and choquee.std() == pytest.approx(3 * np.std(robuste))
    assert stq.appliquer_choc([0.5, -0.9, 0.1], 3.0).min() == -1.0


def test_cygne_noir_seul_suffit_a_la_quarantaine(reacteur):
    verdict = reacteur.deliberer_deploiement_quant("fragile", stq.serie_synthetique(0.0016, 0.0058), nb_essais=1)
    assert verdict.details["axiomes"]["certifie"]
    assert verdict.statut == "QUARANTAINE_PREVENTIVE" and verdict.motifs == ["CYGNE_NOIR"]
    assert verdict.details["choc"]["drawdown_p99"] > stq.LIMITE_DD_CHOC


def test_l_avocat_du_diable_mesure_pire_que_l_analyste(approuve):
    details = approuve.details
    assert details["choc"]["drawdown_p99"] > details["metriques"]["drawdown_p99"]
    assert [o["code"] for o in details["choc"]["objections"]] == ["COUPE_CIRCUIT_SOLLICITE"]


def test_regime_cygne_noir_rejette_ce_que_le_calme_admet(reacteur, robuste):
    verdict = reacteur.deliberer_deploiement_quant("robuste", robuste, "cygne_noir", nb_essais=10)
    assert verdict.statut == "REJET_CONSTITUTIONNEL" and "COUPE_CIRCUIT_JOURNALIER" in verdict.motifs


def test_volatilite_de_rupture_atteint_la_limite(robuste):
    facteur = stq.volatilite_de_rupture(np.array(robuste))
    assert facteur > 1
    assert stq.perte_journaliere_max(stq.appliquer_choc(robuste, facteur)) == pytest.approx(stq.LIMITE_JOUR)


# --- Trace et sceau -----------------------------------------------------------------------------------------------
def test_trace_w3c_complete_et_prouvee(approuve):
    contexte = tda.ContexteW3C.lire(approuve.traceparent)
    racine = approuve.trace.racine()
    assert (contexte.trace_id, contexte.span_id) == (approuve.trace_id, racine.span_id)
    assert {s.nom for s in approuve.trace.spans if s.parent_span_id == racine.span_id} == {
        "agent analyste-quant", "agent avocat-du-diable", "axiomes constitutionnels", "tribunal deliberatif"}
    assert tda.verifier_integrite_trace_z3(approuve.trace).valide and approuve.details["trace_integre"]


def test_trace_rattachee_a_celle_de_l_appelant(reacteur, robuste):
    parent = tda.ContexteW3C.neuf()
    verdict = reacteur.deliberer_deploiement_quant("robuste", robuste, traceparent=parent.traceparent)
    [entree] = [s for s in verdict.trace.spans if s.distant]
    assert verdict.trace_id == parent.trace_id and entree.parent_span_id == parent.span_id
    assert verdict.approuvee and verdict.details["trace_integre"]


def test_trace_non_prouvee_interdit_l_approbation(reacteur, robuste, monkeypatch):
    monkeypatch.setattr(stq, "_trace_integre", lambda trace: False)
    verdict = reacteur.deliberer_deploiement_quant("robuste", robuste, nb_essais=10)
    assert verdict.statut == "QUARANTAINE_PREVENTIVE" and verdict.motifs == ["TRACE_NON_PROUVEE"]


def test_un_refus_se_lit_dans_la_trace(reacteur, robuste):
    verdict = reacteur.deliberer_deploiement_quant("concentree", robuste, expositions={"A": 0.5})
    statuts = {s.nom: s.statut for s in verdict.trace.spans}
    assert statuts["axiomes constitutionnels"] == statuts["certification quantitative"] == tda.BLOQUE_Z3


def test_empreinte_reproductible_signature_liee_a_la_trace(reacteur, robuste, approuve):
    rejeu = reacteur.deliberer_deploiement_quant("robuste", robuste, nb_essais=10, expositions={"A": 0.12, "B": -0.1})
    assert rejeu.corps == approuve.corps and rejeu.empreinte == approuve.empreinte and len(rejeu.empreinte) == 64
    assert rejeu.trace_id != approuve.trace_id and rejeu.signature != approuve.signature


@rust_requis
def test_empreinte_identique_en_rust_et_en_python(robuste):
    verdicts = [stq.ReacteurQuantitatifEssaim(moteur=moteur, cle=CLE, n_tirages=2_000).deliberer_deploiement_quant(
        "robuste", robuste, nb_essais=10) for moteur in noyau.MOTEURS]
    assert verdicts[0].corps == verdicts[1].corps and verdicts[0].moteur != verdicts[1].moteur


def test_sceau_refuse_toute_alteration(reacteur, robuste, approuve):
    assert reacteur.verifier_sceau(approuve)
    faux = approuve.corps.replace("APPROUVE_DEMO", "APPROUVE_REEL")
    assert not reacteur.verifier_sceau(dataclasses.replace(approuve, corps=faux))
    assert not reacteur.verifier_sceau(dataclasses.replace(approuve, corps=faux, empreinte=stq._sha256(faux)))
    autre = reacteur.deliberer_deploiement_quant("robuste", robuste)
    assert not reacteur.verifier_sceau(dataclasses.replace(approuve, trace=autre.trace))
    assert not stq.ReacteurQuantitatifEssaim(cle=CLE[::-1]).verifier_sceau(approuve)


def test_une_graine_ou_un_jour_change_l_empreinte(reacteur, robuste, approuve):
    options = {"nb_essais": 10, "expositions": {"A": 0.12, "B": -0.1}}
    autre = stq.ReacteurQuantitatifEssaim(cle=CLE, n_tirages=20_000, graine=43)
    empreintes = {approuve.empreinte, autre.deliberer_deploiement_quant("robuste", robuste, **options).empreinte,
                  reacteur.deliberer_deploiement_quant("robuste", [*robuste, 0.001], **options).empreinte}
    assert len(empreintes) == 3


def test_verdict_serialisable_et_sorties_cp1252(capsys, approuve):
    assert json.loads(json.dumps(approuve.vers_dict()))["statut"] == "APPROUVE_DEMO"
    assert stq.main([]) == 0
    texte = capsys.readouterr().out
    texte.encode("cp1252")
    assert all(statut in texte for statut in stq.STATUTS)
    assert stq.main(["--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 5
