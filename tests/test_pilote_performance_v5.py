"""Pilote de performance (étape 139) : ajustement, choix du moteur, réserves et sceau du rapport."""

from __future__ import annotations

import copy
import json
import time

import pytest

from src import coffre_post_quantique as coffre
from src import pilote_performance_v5 as pp
from src.pilote_performance_v5 import (
    ATTESTE,
    NON_ATTESTE,
    Banc,
    ErreurPilote,
    JumeauPerformance,
)


def serie(fixe, pente, tailles=(10, 100, 500, 1_000)):
    return {n: fixe + pente * n for n in tailles}


def mesures(**moteurs):
    return {"op": {"famille": "essai", "us": moteurs, "resultats_egaux": True, "absents": []}}


@pytest.fixture
def depot(tmp_path):
    """Dépôt réduit où les huit étapes sont livrées et cochées."""
    for chemin in (c for chemins in pp.PREUVES.values() for c in chemins):
        (tmp_path / chemin).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / chemin).write_bytes(b"a\r\nb\n")
    (tmp_path / "ROADMAP.md").write_text("".join(f"- [x] {n}. Étape\n" for n in pp.PREUVES), encoding="utf-8")
    (tmp_path / "README.md").write_text("https://img.shields.io/badge/roadmap-139%2F139%20-vert", encoding="utf-8")
    return tmp_path


def banc(**options):
    return Banc(**{"nom": "op", "famille": "essai", "tailles": (10, 20, 30), "preparer": range,
                   "moteurs": {"a": sum, "b": lambda r: sum(list(r))}, **options})


@pytest.fixture
def rapport(depot):
    return pp.etablir_rapport([banc()], racine=depot, budget_s=0)


def test_ajustement():
    assert pp.ajuster(serie(5, 2)) == pytest.approx((5, 2))
    assert pp.ajuster({10: 10.0, 1_000: 1.0})[1] == 0.0  # jamais de pente négative
    assert pp.ajuster({10: 1.0, 1_000: 200.0})[0] == 0.0  # ni de part fixe négative
    for points in ({1: 2.0}, {1: 0.0, 2: 1.0}):
        with pytest.raises(ErreurPilote):
            pp.ajuster(points)


def test_choix_du_moteur_et_bascule():
    jumeau = JumeauPerformance(mesures(leger=serie(1, 2), lourd=serie(100, 1)))
    assert (jumeau.choisir("op", 98), jumeau.choisir("op", 101)) == ("leger", "lourd")
    assert jumeau.bascules("op") == {"leger -> lourd": 100}
    assert jumeau.predire("op", "lourd", 50) == pytest.approx(150)
    controle = jumeau.controle["op"]
    assert controle["taille_ecartee"] == 500 and controle["choisi"] == controle["plus_rapide_mesure"] == "lourd"
    assert max(controle["erreur_pct"].values()) == 0.0
    with pytest.raises(ErreurPilote, match="jamais mesurée"):
        jumeau.choisir("inconnue", 1)


def test_la_taille_ecartee_mesure_vraiment_l_erreur():
    faussee = {**serie(5, 2), 500: 2_010.0}
    assert JumeauPerformance(mesures(a=faussee)).controle["op"]["erreur_pct"] == {"a": 50.0}


def test_cap_atteste(rapport):
    assert rapport["verdict"] == ATTESTE and rapport["reserves"] == []
    assert rapport["etapes"]["declarees_par_le_readme"] == "139/139" and len(rapport["etapes"]["empreintes"]) == 12
    assert set(rapport["mesures"]["op"]["us"]) == {"a", "b"}
    pp.verifier_rapport(json.loads(json.dumps(rapport)))
    assert rapport["sceau"] in pp.en_markdown(rapport) and ATTESTE in pp.en_markdown(rapport)


def test_fins_de_ligne_sans_effet_sur_les_empreintes(rapport, depot):
    (depot / "src/forge_mutation_z3.py").write_bytes(b"a\nb\n")
    assert pp._etapes(depot)[0]["empreintes"] == rapport["etapes"]["empreintes"]


@pytest.mark.parametrize(("options", "reserve"), [
    ({"moteurs": {"a": sum, "b": len}}, "pas le même résultat"), ({"moteurs": {"a": sum, "rust": None}}, "moteur rust absent"),
    ({"moteurs": {"rust": None}}, "moteur rust absent"),
    ({"nom": "routage", "tailles": (1, 2, 3), "moteurs": {"a": lambda r: time.sleep(0.002)}}, "cible 50 µs")])
def test_reserves_des_mesures(depot, options, reserve):
    rapport = pp.etablir_rapport([banc(**options)], racine=depot, budget_s=0)
    assert rapport["verdict"] == NON_ATTESTE and any(reserve in r for r in rapport["reserves"])


def test_reserves_des_etapes(depot):
    (depot / "src/essaim_zerocopy.py").unlink()
    (depot / "ROADMAP.md").write_text("- [ ] 139. Étape\n", encoding="utf-8")
    (depot / "README.md").unlink()
    _, reserves = pp._etapes(depot)
    assert "étape 138 : src/essaim_zerocopy.py absent" in reserves and "étape 139 : non cochée dans ROADMAP.md" in reserves
    assert "README : badge absent au lieu de 139/139" in reserves


@pytest.mark.parametrize("badge, reserve", [("139%2F139", False), ("144%2F144", False), ("143%2F144", True), ("138%2F138", True)])
def test_le_cap_reste_atteint_quand_la_feuille_de_route_avance(depot, badge, reserve):
    (depot / "README.md").write_text(f"https://img.shields.io/badge/roadmap-{badge}%20-vert", encoding="utf-8")
    assert any(r.startswith("README : badge") for r in pp._etapes(depot)[1]) is reserve


def test_rapport_altere(rapport):
    for chemin in (("verdict",), ("mesures", "op", "us", "a", "10"), ("etapes", "declarees_par_le_readme")):
        faux = copy.deepcopy(rapport)
        cible = faux
        for cle in chemin[:-1]:
            cible = cible[cle]
        cible[chemin[-1]] = 0
        assert pp._sceau(faux) != rapport["sceau"]
        with pytest.raises(ErreurPilote, match="sceau"):
            pp.verifier_rapport(faux)


def test_signature(rapport):
    try:
        auteur, intrus = coffre.Identite.generer(), coffre.Identite.generer()
    except coffre.ErreurCoffre:
        pytest.skip("aucun moteur post-quantique")
    signe = pp.signer(rapport, auteur)
    pp.verifier_rapport(signe, auteur.publique)
    for faux, signataire in ((signe, intrus.publique), (rapport, auteur.publique), ({**signe, "signature": "zz"}, auteur.publique)):
        with pytest.raises(ErreurPilote, match="signature"):
            pp.verifier_rapport(faux, signataire)


def test_comparaison(rapport):
    lent = copy.deepcopy(rapport)
    lent["mesures"]["op"]["us"]["a"]["10"] *= 2
    assert pp.comparer(rapport, rapport) == [] and pp.comparer(lent, rapport, 3) == []
    (ligne,) = pp.comparer(lent, rapport)
    assert ligne.startswith("op, a, taille 10 : ")
    with pytest.raises(ErreurPilote):
        pp.comparer(rapport, lent)


def test_donnees_rangees_meme_en_cas_de_panne():
    rangees = []
    with pytest.raises(ZeroDivisionError):
        pp.mesurer_banc(banc(moteurs={"a": lambda _: 1 / 0}, ranger=rangees.append), 0)
    assert rangees == [range(10)]


def test_les_vrais_moteurs_sont_d_accord():
    liste = pp.bancs()
    assert {b.famille for b in liste} == {"rust", "post_quantique", "zero_copie", "routeur", "z3", "mcp"}
    for b in liste:
        mesure = pp.mesurer_banc(b._replace(tailles=b.tailles[:1]), 0)
        assert mesure["resultats_egaux"], b.nom


def test_rapport_publie():
    chemin = pp.RACINE / "rapports" / "rapport_performance_v5.json"
    publie = json.loads(chemin.read_text(encoding="utf-8"))
    pp.verifier_rapport(publie)
    assert publie["verdict"] == ATTESTE and publie["version"] == pp.VERSION
