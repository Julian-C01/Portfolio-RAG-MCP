"""Tests de optim_objectif avec un évaluateur factice : ni modèle, ni ChromaDB, ni réseau.

Lancer : python -m pytest tests/test_optim_objectif.py   (les études sont sautées sans optuna)"""
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import optim_objectif as oo  # noqa: E402

REFERENCE = {"poids_semantique": 0.5, "k_rrf": 60, "bonus_titre": 0.5, "candidats_rerank": 15, "cascade": False,
             "marge_sortie_anticipee": 0.322, "candidats_cascade": 6, "seuil_abstention_similarite": 0.4,
             "seuil_abstention_confiance": 0.5}
REF = oo.Mesures(hit1=80.0, hit3=90.0, mrr=0.85, p50_ms=100.0, hors_base_refusees=12, hors_base_total=15,
                 faux_refus=1, n=30)


def test_score():
    assert oo.score(REF, REF) == pytest.approx(0.6 * 0.85 + 0.4 * 0.8)
    assert oo.score(replace(REF, p50_ms=200.0), REF) == pytest.approx(oo.score(REF, REF) - 0.05)


def test_contraintes():
    assert all(v <= 0 for v in oo.contraintes(REF, REF))
    for degrade in ({"hit1": 70.0}, {"hit3": 80.0}, {"mrr": 0.8}, {"hors_base_refusees": 11}, {"faux_refus": 2}):
        assert sum(v > 0 for v in oo.contraintes(replace(REF, **degrade), REF)) == 1
    assert all(v <= 0 for v in oo.contraintes(replace(REF, p50_ms=900.0), REF))  # la latence n'est pas une porte


@pytest.mark.parametrize("changement", [{"hit1": 80.0 + 100 / 30}, {"mrr": 0.85 + 1 / 60},
                                        {"p50_ms": 80.0}])
def test_gain_reel(changement):
    assert oo.gain_reel(replace(REF, **changement), REF)[0]


@pytest.mark.parametrize("changement", [{}, {"mrr": 0.86}, {"p50_ms": 90.0},
                                        {"hit1": 90.0, "faux_refus": 2},  # gain payé par une contrainte violée
                                        {"faux_refus": 0, "p50_ms": 300.0}])  # score en baisse
def test_pas_de_gain(changement):
    gain, motif = oo.gain_reel(replace(REF, **changement), REF)
    assert not gain and motif


def test_refus_compte_seulement_avec_un_score_meilleur():
    # Refus gagnés à score égal (latence identique) : le score n'augmente pas, pas de gain.
    assert not oo.gain_reel(replace(REF, hors_base_refusees=13), REF)[0]
    assert oo.gain_reel(replace(REF, hors_base_refusees=13, p50_ms=99.0), REF)[0]


def test_cle_de_memorisation():
    seuils = {**REFERENCE, "seuil_abstention_similarite": 0.45, "seuil_abstention_confiance": 0.6,
              "marge_sortie_anticipee": 0.5, "candidats_cascade": 8}
    assert oo._cle_recherche(seuils) == oo._cle_recherche(REFERENCE)  # sans cascade : même classement
    cascade = {**REFERENCE, "cascade": True}
    assert oo._cle_recherche({**cascade, "seuil_abstention_similarite": 0.45}) != oo._cle_recherche(cascade)


def meilleur_si_bm25(p):
    """Factice : moins de poids sémantique améliore le MRR et le Hit@1."""
    if p["poids_semantique"] < 0.45:
        return replace(REF, hit1=90.0, mrr=0.92)
    return REF


def etude(evaluateur, **options):
    pytest.importorskip("optuna")
    return oo.optimiser(evaluateur, reference=REFERENCE, **{"essais": 20, **options})


def test_gain_trouve_et_reference_en_premier():
    r = etude(meilleur_si_bm25)
    assert r.gain_reel and r.meilleurs_parametres["poids_semantique"] < 0.45
    assert r.meilleures_mesures.mrr == 0.92 and r.score_meilleur > r.score_reference
    assert r.historique[0]["parametres"] == REFERENCE and r.historique[0]["faisable"]
    assert r.historique[0]["mesures"] == asdict(REF)
    assert r.essais == len(r.historique) == 20 and 0 < r.essais_faisables <= 20
    assert r.parametres_reference == REFERENCE and r.juges == []
    for h in r.historique:
        assert set(h["parametres"]) == set(REFERENCE)
        if not h["parametres"]["cascade"]:
            assert h["parametres"]["candidats_cascade"] == 6


def test_reproductible():
    a, b = etude(meilleur_si_bm25), etude(meilleur_si_bm25)
    assert a.historique == b.historique and a.meilleurs_parametres == b.meilleurs_parametres
    assert etude(meilleur_si_bm25, graine=7).historique != a.historique


def test_aucun_gain_garde_la_reference():
    r = etude(lambda p: REF)
    assert not r.gain_reel and r.meilleurs_parametres == REFERENCE
    assert r.meilleures_mesures == r.mesures_reference == REF and r.score_meilleur == r.score_reference


def test_contrainte_violee_jamais_retenue():
    def piege(p):  # très bon score, mais un refus hors base perdu
        return replace(REF, hit1=100.0, mrr=1.0, hors_base_refusees=11) if p != REFERENCE else REF

    r = etude(piege)
    assert not r.gain_reel and r.meilleurs_parametres == REFERENCE and r.essais_faisables == 1


def test_latence_chanceuse_rejetee_a_la_remesure():
    vus = set()

    def bruite(p):  # rapide à la première mesure seulement
        cle = repr(p)
        premiere = cle not in vus
        vus.add(cle)
        return replace(REF, p50_ms=50.0) if premiere and p != REFERENCE else REF

    r = etude(bruite, essais=5)
    assert not r.gain_reel and "remesure" in r.motif and r.meilleurs_parametres == REFERENCE
