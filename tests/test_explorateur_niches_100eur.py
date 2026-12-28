"""Étape 102 : explorateur de niches vierges, jumeau de marché Rust et règle des 30 EUR prouvée par Z3."""

from __future__ import annotations

import subprocess
import sys
import threading
from decimal import Decimal
from pathlib import Path

import pytest

from src import explorateur_niches_100eur as en

RACINE = Path(__file__).resolve().parent.parent
CONFORME = dict.fromkeys(en.EXIGENCES_LEGALES, True)
rust = pytest.mark.skipif(not en.rust_disponible(), reason="noyau Rust non compilé")


def _idee(**champs) -> dict:
    return {**en.catalogue_niches()[0], "conformite": CONFORME, **champs}


def _deterministe(resultat: dict) -> dict:
    return {nom: v for nom, v in resultat.items() if nom not in ("moteur", "fils", "duree_s", "memoire_estimee_octets")}


@pytest.fixture(scope="module")
def simulation() -> dict:
    return en.simuler_marche()


# --- simulation
@rust
def test_cinq_millions_de_parcours_sous_500_ms():
    durees = [en.simuler_marche(5_000_000, moteur="rust")["duree_s"] for _ in range(3)]
    assert min(durees) < 0.5, durees


@rust
def test_cinq_millions_par_defaut_tous_comptes(simulation):
    assert simulation["parcours"] == sum(b["parcours"] for b in simulation["bras"]) == 5_000_000
    assert simulation["moteur"] == "rust"


def test_douze_bras_six_archetypes_deux_marches(simulation):
    assert {(b["archetype"], b["marche"]) for b in simulation["bras"]} == {(a, m) for a in en.ARCHETYPES for m in en.MARCHES}
    assert len(en.ARCHETYPES) == 6


@rust
def test_plafond_thermique_huit_fils():
    assert en.simuler_marche(100_000, fils=64, moteur="rust")["fils"] <= 8
    assert en._rust.simuler_jumeau_marche(100_000, 1, 64, 10_000, 7_500, 3_000)["fils"] == 8


@rust
def test_memoire_estimee_sous_15_mo(simulation):
    assert 0 < simulation["memoire_estimee_octets"] < en.MEMOIRE_MAX_OCTETS


@rust
@pytest.mark.skipif(sys.platform != "win32", reason="mesure du pic par l'API Windows")
def test_memoire_mesuree_sous_15_mo():
    code = """
import ctypes
from ctypes import wintypes
import gnj_rust_core as g
class C(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("fautes", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in "pic a b c d e f g".split()]
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.GetCurrentProcess.restype = wintypes.HANDLE
k.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(C), wintypes.DWORD]
def pic():
    c = C(cb=ctypes.sizeof(C))
    assert k.K32GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(c), c.cb)
    return c.pic
avant = pic()
g.simuler_jumeau_marche(5_000_000, 102, 8, 10_000, 7_500, 3_000)
print(pic() - avant)
"""
    sortie = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=60)
    assert int(sortie.stdout) < en.MEMOIRE_MAX_OCTETS


@rust
def test_resultat_independant_des_fils():
    empreintes = {en.simuler_marche(200_003, fils=fils, moteur="rust")["empreinte"] for fils in (1, 3, 8)}
    assert len(empreintes) == 1


@rust
@pytest.mark.parametrize("parcours,graine,budget,plancher,tranche", [
    (1, 0, 100, 75, 30), (11, 7, 100, 75, 30), (12_289, 102, 100, 75, 30), (150_001, 2**64 - 1, 100, 75, 30),
    (60_000, 5, 100, 98, 1.5), (60_000, 6, 100, 100, 30), (60_000, 9, 400, 75, 30)])
def test_repli_python_identique_au_noyau_rust(parcours, graine, budget, plancher, tranche):
    commun = {"budget_eur": budget, "plancher_eur": plancher, "tranche_max_eur": tranche}
    r, p = (en.simuler_marche(parcours, graine, moteur=moteur, **commun) for moteur in ("rust", "python"))
    assert _deterministe(r) == _deterministe(p)


def test_repli_python_quand_l_extension_manque(monkeypatch):
    monkeypatch.setattr(en, "_rust", None)
    premier, second = en.simuler_marche(30_000), en.simuler_marche(30_000)
    assert premier["moteur"] == "python" and premier["empreinte"] == second["empreinte"]
    assert premier["memoire_estimee_octets"] < en.MEMOIRE_MAX_OCTETS
    with pytest.raises(en.ErreurExplorateur, match="Rust absent"):
        en.simuler_marche(1_000, moteur="rust")


def test_le_plancher_tient_dans_chaque_parcours(simulation):
    assert min(b["capital_min"] for b in simulation["bras"]) >= en.PLANCHER


def test_shapley_distribue_exactement_la_valeur(simulation):
    for bras, parts in zip(simulation["bras"], simulation["shapley_brut"], strict=True):
        assert sum(parts) == bras["valeur"] * 60 and min(parts) >= 0
    assert set(simulation["attribution_shapley_eur"]) == set(en.CANAUX)


def test_allocation_sous_enveloppe_et_tranche(simulation):
    tranches = [b["tranche_eur"] for b in simulation["bras"]]
    assert max(tranches) <= 30 and all(t == 0 or t >= 1 for t in tranches)
    assert simulation["engage_eur"] == pytest.approx(25) and simulation["reserve_eur"] == pytest.approx(75)


def test_tranche_de_30_eur_respectee_avec_un_gros_budget():
    resultat = en.simuler_marche(60_000, budget_eur=1_000)
    assert max(b["tranche_eur"] for b in resultat["bras"]) == 30
    assert resultat["engage_eur"] + resultat["reserve_eur"] == pytest.approx(1_000)


def test_allouer_cas_limites():
    assert en._allouer([99, 1, 0], 1_000, 3_000) == [1_000, 0, 0]
    assert en._allouer([1, 1, 1], 1_000, 3_000) == [334, 333, 333]
    assert en._allouer([0, 0], 1_000, 3_000) == [0, 0]


@pytest.mark.parametrize("reglages", [
    {"parcours": 0}, {"parcours": 1.5}, {"parcours": True}, {"fils": 0}, {"graine": -1}, {"moteur": "gpu"},
    {"plancher_eur": 101}, {"tranche_max_eur": 30.01}, {"tranche_max_eur": 0}])
def test_reglages_invalides_refuses(reglages):
    with pytest.raises(en.ErreurExplorateur):
        en.simuler_marche(**{"parcours": 1_000, **reglages})


# --- filtre
def test_catalogue_admis_et_sans_doublon():
    idees = en.catalogue_niches()
    assert len({i["id"] for i in idees}) == len({i["titre"] for i in idees}) == len(idees) == 24
    assert all(en.motifs_de_rejet(i) == [] for i in idees)


@pytest.mark.parametrize("valeur", [True, None, 0, "False", ""])
def test_autonomie_non_strictement_false_rejetee(valeur):
    assert en.motifs_de_rejet(_idee(autonomie_humaine_requise=valeur))


def test_drapeau_absent_rejete():
    idee = _idee()
    del idee["autonomie_humaine_requise"]
    assert "intervention humaine requise ou non exclue" in en.motifs_de_rejet(idee)


@pytest.mark.parametrize("taches", [
    [], None, "machine", [{"nom": "appel client", "executant": "humain"}], [{"nom": "livraison"}],
    [{"nom": "paiement", "executant": "machine"}, {"nom": "colis", "executant": "humain"}]])
def test_tache_humaine_cachee_rejetee(taches):
    assert en.motifs_de_rejet(_idee(taches=taches))


@pytest.mark.parametrize("champs", [{"projet_existant": True}, {"projet_existant": None}, {"titre": "Fiches Révise Sup"},
                                    {"titre": "Boutique GNJ"}, {"titre": " "}, {"marche": "DE"}, {"archetype": "conseil"}])
def test_projet_existant_ou_hors_cadre_rejete(champs):
    assert en.motifs_de_rejet(_idee(**champs))


def test_exploration_ecarte_les_idees_humaines_et_classe_les_autres():
    humaine = _idee(id="humaine", autonomie_humaine_requise=True)
    rapport = en.ExplorateurNiches100EUR().explorer([*en.catalogue_niches(), humaine, None], parcours=60_000)
    assert [r["idee"] for r in rapport["rejets"]] == ["humaine", None]
    parts = [n["part_thompson"] for n in rapport["niches"]]
    assert len(parts) == 24 and parts == sorted(parts, reverse=True)


# --- preuve et décision
def test_politique_prouvee_pour_toute_depense():
    preuve = en.prouver_politique()
    assert preuve["prouve"] and len(preuve["theoremes"]) == 4
    assert all(preuve["theoremes"].values()) and all(preuve["temoins"].values())


@pytest.mark.parametrize("retiree,theoreme", [
    ("sans_certitude", "autonomie_exige_certitude_100_pct"), ("sans_plancher", "capital_residuel_au_moins_75_eur"),
    ("sans_tranche", "au_dela_de_30_eur_validation_humaine"), ("sans_loi", "autonomie_100_pct_et_conformite")])
def test_la_preuve_echoue_si_une_regle_est_retiree(monkeypatch, retiree, theoreme):
    z3 = en.z3

    def affaiblie(montant, capital, certitude, autonomie, legal, accord):
        regles = {"sans_plancher": capital - montant >= en.PLANCHER, "sans_loi": z3.And(autonomie, legal)}
        admissible = z3.And(montant > 0, *(r for nom, r in regles.items() if nom != retiree))
        regles = {"sans_tranche": montant <= en.TRANCHE_AUTONOME, "sans_certitude": certitude == 1}
        seule = z3.And(admissible, *(r for nom, r in regles.items() if nom != retiree))
        attente = z3.And(admissible, z3.Not(seule))
        return seule, attente, z3.Or(seule, z3.And(attente, accord))

    monkeypatch.setattr(en, "_politique", affaiblie)
    preuve = en.prouver_politique()
    assert not preuve["prouve"] and not preuve["theoremes"][theoreme]


@pytest.mark.parametrize("montant,capital", [(0.01, 100), (25, 100), (30, 105), (Decimal("29.99"), 200)])
def test_autonomie_jusqu_a_30_eur_sous_certitude_100(montant, capital):
    verdict = en.juger_depense(montant, capital, True, CONFORME)
    assert verdict["statut"] == en.AUTONOME and verdict["certitude_z3"] == 1.0
    assert verdict["capital_residuel_eur"] >= 75
    assert en._centimes(montant) == round(float(montant) * 100)


@pytest.mark.parametrize("montant", [30.01, 31, 125])
def test_au_dela_de_30_eur_validation_humaine(montant):
    verdict = en.juger_depense(montant, 200, True, CONFORME)
    assert verdict["statut"] == en.HUMAINE and verdict["certitude_z3"] == 1.0


@pytest.mark.parametrize("exigence", list(en.EXIGENCES_LEGALES))
def test_certitude_sous_100_bascule_en_validation_humaine(exigence):
    verdict = en.juger_depense(5, 100, True, {**CONFORME, exigence: None})
    assert verdict["statut"] == en.HUMAINE and verdict["certitude_z3"] < 1
    assert verdict["obligations"][exigence] == "INDECISE"


def test_autonomie_inconnue_bascule_en_validation_humaine():
    assert en.juger_depense(5, 100, None, CONFORME)["statut"] == en.HUMAINE


@pytest.mark.parametrize("montant,capital", [(25.01, 100), (30, 100), (30, 104.99), (100, 100), (125.01, 200)])
def test_plancher_75_eur_refuse_meme_une_demande_humaine(montant, capital):
    assert en.juger_depense(montant, capital, True, CONFORME)["statut"] == en.REFUSEE


def test_loi_violee_ou_humain_requis_refuse():
    assert en.juger_depense(5, 100, True, {**CONFORME, "donnees_personnelles": False})["statut"] == en.REFUSEE
    assert en.juger_depense(5, 100, False, CONFORME)["statut"] == en.REFUSEE


@pytest.mark.parametrize("montant", [0, -1, 30.001, float("nan"), float("inf"), True, "5", None, 1e30])
def test_montant_illisible_refuse(montant):
    with pytest.raises(en.ErreurExplorateur):
        en.juger_depense(montant, 200, True, CONFORME)


@pytest.mark.parametrize("conformite", [{"inconnue": True}, {"retractation": 1}, {"retractation": "oui"}, ["retractation"]])
def test_conformite_illisible_refusee(conformite):
    assert en._conformite({"conformite": conformite}) is None
    with pytest.raises(en.ErreurExplorateur):
        en.juger_depense(5, 100, True, conformite)


def test_engager_s_arrete_au_plancher_meme_en_fractionnant():
    explorateur = en.ExplorateurNiches100EUR()
    statuts = [explorateur.engager(_idee(), 5)["statut"] for _ in range(6)]
    assert statuts == [en.AUTONOME] * 5 + [en.REFUSEE] and explorateur.capital_eur == 75


def test_engager_en_parallele_ne_franchit_pas_le_plancher():
    explorateur, statuts = en.ExplorateurNiches100EUR(), []
    fils = [threading.Thread(target=lambda: statuts.append(explorateur.engager(_idee(), 10)["statut"])) for _ in range(4)]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join()
    assert statuts.count(en.AUTONOME) == 2 and explorateur.capital_eur == 80


def test_engager_refuse_une_idee_humaine_et_laisse_le_capital():
    explorateur = en.ExplorateurNiches100EUR()
    for idee in (_idee(autonomie_humaine_requise=True), _idee(conformite={"retractation": "oui"}), None):
        assert explorateur.engager(idee, 5)["statut"] == en.REFUSEE
    assert explorateur.capital_eur == 100


def test_idee_du_catalogue_attend_un_humain_tant_que_la_loi_n_est_pas_verifiee():
    explorateur = en.ExplorateurNiches100EUR()
    assert explorateur.engager(en.catalogue_niches()[0], 5)["statut"] == en.HUMAINE
    assert explorateur.capital_eur == 100


def test_engager_refuse_si_la_politique_n_est_pas_prouvee(monkeypatch):
    monkeypatch.setattr(en, "prouver_politique", lambda: {"prouve": False})
    assert en.ExplorateurNiches100EUR().engager(_idee(), 5)["statut"] == en.REFUSEE


def test_capital_de_depart_sous_le_plancher_refuse():
    with pytest.raises(en.ErreurExplorateur):
        en.ExplorateurNiches100EUR(74.99)


def test_ligne_de_commande_lisible_en_cp1252(capsys):
    assert en.main() == 0
    sortie = capsys.readouterr().out
    sortie.encode("cp1252")
    assert "EUR" in sortie and "prevision" in sortie
