"""Colisée économique (étape 98) : dix millions de vies, plafond matériel, frais, Cygnes Noirs et parité du repli."""

from __future__ import annotations

import os
import subprocess
import sys
import tracemalloc
import types
from pathlib import Path

import pytest

from src import colisee_economique_10m as ce
from src import noyau_rust_hybride as noyau

RACINE = Path(__file__).resolve().parents[1]
try:
    import gnj_rust_core

    RUST_PRESENT = hasattr(gnj_rust_core, ce.FONCTION)
except ImportError:
    RUST_PRESENT = False
rust_requis = pytest.mark.skipif(not RUST_PRESENT, reason="extension gnj_rust_core non compilée")
MOTEURS = [pytest.param(noyau.RUST, marks=rust_requis), noyau.PYTHON]
MATERIEL = {"threads_utilises", "memoire_pic_estimee_mo", "duree_ms", "moteur", "vies_par_seconde"}
CLES = {"vies_simulees", "generations", "taux_survie_pct", "capital_moyen_final", "meilleur_capital",
        "pire_drawdown_pct", "total_frais_stripe", "total_cout_tokens", "strategies_survivantes", "threads_utilises",
        "memoire_pic_estimee_mo", "duree_ms"}

# Mémoire réelle, dans un processus neuf : pic pendant la simulation moins l'occupation juste avant.
SONDE = """
import ctypes, sys
from ctypes import wintypes
from src.colisee_economique_10m import ColiseeEconomique10M
class Compteurs(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("defauts", wintypes.DWORD)] + [
        (nom, ctypes.c_size_t) for nom in ("pic", "courant", "a", "b", "c", "d", "prive", "pic_prive")]
lire = ctypes.WinDLL("psapi").GetProcessMemoryInfo
lire.argtypes = [wintypes.HANDLE, ctypes.POINTER(Compteurs), wintypes.DWORD]
def memoire():
    c = Compteurs(cb=ctypes.sizeof(Compteurs))
    assert lire(wintypes.HANDLE(-1), ctypes.byref(c), c.cb)
    return c
colisee = ColiseeEconomique10M("rust_simd", 64)
avant = memoire()
bilan = colisee.simuler(10_000_000, 20)
apres = memoire()
print(bilan["vies_simulees"], apres.pic - avant.courant, apres.pic_prive - avant.prive)
"""


def simuler(moteur: str, vies: int = 40_000, generations: int = 4, graine: int = 7, **options) -> dict:
    return ce.ColiseeEconomique10M(moteur).simuler(vies, generations, graine=graine, **options)


def logique(bilan: dict) -> dict:
    return {cle: valeur for cle, valeur in bilan.items() if cle not in MATERIEL}


@pytest.fixture(scope="module")
def dix_millions() -> dict:
    return ce.ColiseeEconomique10M(noyau.RUST, max_threads=64).simuler()


# --- Dix millions de vies en Rust -----------------------------------------------------------------------------------


@rust_requis
def test_dix_millions_de_vies_simulees(dix_millions):
    assert dix_millions["vies_simulees"] == 10_000_000
    assert dix_millions["generations"] == len(dix_millions["survie_par_generation_pct"]) == 20
    assert dix_millions["moteur"] == noyau.RUST
    assert 0 < dix_millions["vies_survivantes"] < 10_000_000


@rust_requis
def test_dix_millions_sous_plafond_de_fils_et_de_memoire(dix_millions):
    assert 1 <= dix_millions["threads_utilises"] <= 8
    assert 0 < dix_millions["memoire_pic_estimee_mo"] < 15.0


@rust_requis
def test_dix_millions_frais_stripe_au_bareme(dix_millions):
    attendu = 0.015 * dix_millions["total_chiffre_affaires"] + 0.25 * dix_millions["total_ventes"]
    assert dix_millions["total_frais_stripe"] == pytest.approx(attendu, abs=10.0)


@rust_requis
def test_dix_millions_aucun_euro_cree_ni_perdu(dix_millions):
    b = dix_millions
    attendu = (100.0 * b["vies_simulees"] + b["total_chiffre_affaires"] - b["total_frais_stripe"]
               - b["total_cout_tokens"] - b["total_charges_fixes"])
    assert b["capital_moyen_final"] * b["vies_simulees"] == pytest.approx(attendu, abs=50.0)


@rust_requis
def test_dix_millions_podium_rentable(dix_millions):
    podium = dix_millions["strategies_survivantes"]
    assert len(podium) == 5
    moyens = [s["capital_moyen_rejoue"] for s in podium]
    assert moyens == sorted(moyens, reverse=True)
    assert min(moyens) > 100.0


@rust_requis
def test_dix_millions_des_vies_survivent_aux_cygnes_noirs(dix_millions):
    assert dix_millions["cygnes_noirs"] >= dix_millions["vies_frappees"] > 100_000
    assert 0 < dix_millions["frappees_survivantes"] < dix_millions["vies_frappees"]


@rust_requis
@pytest.mark.skipif(sys.platform != "win32", reason="compteurs de mémoire Windows")
def test_dix_millions_memoire_reelle_sous_15_mo():
    sortie = subprocess.run([sys.executable, "-c", SONDE], cwd=RACINE, capture_output=True, text=True, check=True,
                            timeout=120).stdout.split()
    vies, residente, privee = map(int, sortie)
    assert vies == 10_000_000
    assert residente < 15_000_000
    assert privee < 15_000_000


# --- Plafond de fils ------------------------------------------------------------------------------------------------


@rust_requis
@pytest.mark.parametrize("demandes", [1, 8, 9, 64, 2**40])
def test_noyau_plafonne_lui_meme_les_fils(demandes):
    bilan = gnj_rust_core.simuler_colisee_streaming(5_000, 1, 100.0, demandes, 1)
    assert 1 <= bilan["threads_utilises"] <= min(8, demandes)


@rust_requis
def test_resultat_independant_du_nombre_de_fils():
    un, huit = (ce.ColiseeEconomique10M(noyau.RUST, fils).simuler(300_001, 3) for fils in (1, 8))
    assert un["threads_utilises"] == 1
    assert logique(un) == logique(huit)


def test_orchestrateur_plafonne_les_fils():
    assert ce.ColiseeEconomique10M(noyau.PYTHON, max_threads=10**6).max_threads == 8


# --- Modèle, sur les deux moteurs -----------------------------------------------------------------------------------


@pytest.mark.parametrize("moteur", MOTEURS)
def test_contrat_du_dictionnaire(moteur):
    bilan = simuler(moteur)
    assert bilan.keys() >= CLES
    assert bilan["vies_par_seconde"] == pytest.approx(40_000 / (bilan["duree_ms"] / 1e3))
    assert 0.0 <= bilan["pire_drawdown_pct"] <= 100.0
    assert bilan["memoire_pic_estimee_mo"] < ce.MEMOIRE_MAX_MO


@pytest.mark.parametrize("moteur", MOTEURS)
def test_determinisme_par_graine(moteur):
    assert logique(simuler(moteur)) == logique(simuler(moteur))
    assert logique(simuler(moteur)) != logique(simuler(moteur, graine=8))


@pytest.mark.parametrize("moteur", MOTEURS)
def test_frais_stripe_et_tokens_deduits(moteur):
    b = simuler(moteur)
    assert b["total_ventes"] > 0
    assert b["total_cout_tokens"] > 0
    assert b["total_frais_stripe"] == pytest.approx(
        0.015 * b["total_chiffre_affaires"] + 0.25 * b["total_ventes"], abs=0.1)
    solde = (100.0 * 40_000 + b["total_chiffre_affaires"] - b["total_frais_stripe"] - b["total_cout_tokens"]
             - b["total_charges_fixes"])
    assert b["capital_moyen_final"] * 40_000 == pytest.approx(solde, abs=0.5)


@pytest.mark.parametrize("moteur", MOTEURS)
def test_cygnes_noirs_coutent_sans_tout_tuer(moteur):
    calme = simuler(moteur, generations=1, proba_cygne=0.0)
    agite = simuler(moteur, generations=1, proba_cygne=0.1)
    assert calme["cygnes_noirs"] == calme["vies_frappees"] == 0
    assert agite["taux_survie_pct"] < calme["taux_survie_pct"]
    assert agite["capital_moyen_final"] < calme["capital_moyen_final"]
    assert agite["frappees_survivantes"] > 0


@pytest.mark.parametrize("moteur", MOTEURS)
def test_hybridation_ameliore_la_survie(moteur):
    survie = simuler(moteur, 80_000, 4)["survie_par_generation_pct"]
    assert survie[-1] > survie[0] + 10.0


@pytest.mark.parametrize("moteur", MOTEURS)
def test_capital_insuffisant_sans_dette_ni_strategie(moteur):
    b = simuler(moteur, 2_000, 2, capital_initial=5.0)
    assert (b["vies_survivantes"], b["total_ventes"], b["strategies_survivantes"]) == (0, 0, [])
    assert b["capital_moyen_final"] == b["meilleur_capital"] == 5.0


# --- Repli Python ---------------------------------------------------------------------------------------------------


@rust_requis
@pytest.mark.parametrize(("vies", "generations", "graine", "capital", "proba"), [
    (1, 1, 0, 100.0, 0.015), (7, 3, 1, 100.0, 0.015), (50_001, 1, 2**64 - 1, 100.0, 0.015),
    (120_007, 6, 98, 100.0, 0.015), (30_000, 3, 5, 1e7, 0.5), (30_000, 3, 6, 23.45, 1.0)])
def test_repli_identique_au_noyau_rust(vies, generations, graine, capital, proba):
    rust, python = (simuler(m, vies, generations, graine, capital_initial=capital, proba_cygne=proba)
                    for m in (noyau.RUST, noyau.PYTHON))
    assert logique(rust) == logique(python)


@rust_requis
@pytest.mark.parametrize("vies, generations, graine, pas", [(30_011, 5, 3, 0.02), (20_000, 7, 11, 0.4), (999, 1, 1, 1.0)])
def test_durcissement_identique_sur_les_deux_moteurs(vies, generations, graine, pas):
    rust, python = (simuler(m, vies, generations, graine, durcissement_cygne=pas) for m in (noyau.RUST, noyau.PYTHON))
    assert logique(rust) == logique(python)
    assert (rust["moteur"], python["moteur"]) == (noyau.RUST, noyau.PYTHON)


@pytest.mark.parametrize("moteur", MOTEURS)
def test_durcissement_nul_neutre_et_borne(moteur):
    assert logique(simuler(moteur, durcissement_cygne=0.0)) == logique(simuler(moteur))
    assert simuler(moteur, durcissement_cygne=0.05)["cygnes_noirs"] > simuler(moteur)["cygnes_noirs"]
    assert ce.probabilites_cygne(3, 0.5, 0.3) == [0.5, 0.8, 1.0]
    for pas in (-0.1, 1.1, float("nan")):
        with pytest.raises(ValueError, match="durcissement_cygne"):
            simuler(moteur, durcissement_cygne=pas)


def test_durcissement_par_le_repli_si_extension_anterieure(monkeypatch):
    colisee = ce.ColiseeEconomique10M(noyau.PYTHON)
    monkeypatch.setattr(colisee, "moteur", noyau.RUST)
    monkeypatch.setattr(colisee, "_simuler", lambda *_, **__: pytest.fail("extension sans durcissement appelée"))
    assert colisee.simuler(2_000, 2, durcissement_cygne=0.1)["moteur"] == noyau.PYTHON


def test_repli_un_seul_fil_et_memoire_tenue():
    colisee = ce.ColiseeEconomique10M(noyau.PYTHON)
    colisee.simuler(100, 1)
    tracemalloc.start()
    try:
        bilan = colisee.simuler(60_000, 2)
        pic = tracemalloc.get_traced_memory()[1] / 1e6
    finally:
        tracemalloc.stop()
    assert bilan["threads_utilises"] == 1
    assert pic <= bilan["memoire_pic_estimee_mo"] < ce.MEMOIRE_MAX_MO


def test_repli_si_extension_absente(monkeypatch):
    monkeypatch.delenv(noyau.VARIABLE, raising=False)
    monkeypatch.setitem(sys.modules, "gnj_rust_core", None)
    colisee = ce.ColiseeEconomique10M()
    assert colisee.moteur == noyau.PYTHON
    assert "absente" in colisee.raison
    assert colisee.simuler(1_000, 2)["vies_simulees"] == 1_000
    with pytest.raises(ImportError):
        ce.ColiseeEconomique10M(noyau.RUST)


def test_repli_si_extension_anterieure_au_colisee(monkeypatch):
    monkeypatch.delenv(noyau.VARIABLE, raising=False)
    ancienne = types.SimpleNamespace(**dict.fromkeys(noyau.FONCTIONS, len))
    ancienne.version_rust = lambda: f"{noyau.CONTRAT}.0"
    monkeypatch.setitem(sys.modules, "gnj_rust_core", ancienne)
    colisee = ce.ColiseeEconomique10M()
    assert colisee.moteur == noyau.PYTHON
    assert ce.FONCTION in colisee.raison
    with pytest.raises(ImportError, match="maturin"):
        ce.ColiseeEconomique10M(noyau.RUST)


def test_variable_d_environnement_impose_le_repli(monkeypatch):
    monkeypatch.setenv(noyau.VARIABLE, noyau.PYTHON)
    assert ce.ColiseeEconomique10M().moteur == noyau.PYTHON


# --- Entrées et commande --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("moteur", MOTEURS)
@pytest.mark.parametrize("arguments", [
    {"n_vies": 0}, {"n_vies": ce.VIES_MAX + 1}, {"n_generations": 0}, {"n_vies": 3, "n_generations": 4},
    {"capital_initial": 0.0}, {"capital_initial": float("nan")}, {"capital_initial": 1e8}, {"graine": -1},
    {"graine": 2**64}, {"proba_cygne": 1.1}])
def test_entrees_refusees(moteur, arguments):
    with pytest.raises(ValueError, match=next(iter(reversed(arguments)))):
        ce.ColiseeEconomique10M(moteur).simuler(**{"n_vies": 100, "n_generations": 1, **arguments})


def test_types_et_fils_refuses():
    with pytest.raises(TypeError, match="n_vies"):
        ce.ColiseeEconomique10M(noyau.PYTHON).simuler(1e3)
    with pytest.raises(ValueError, match="max_threads"):
        ce.ColiseeEconomique10M(noyau.PYTHON, max_threads=0)


@rust_requis
def test_noyau_refuse_les_parametres_hors_bornes():
    for arguments in ((0, 1, 100.0, 1, 1), (10, 11, 100.0, 1, 1), (10, 1, -1.0, 1, 1), (10, 1, 100.0, 0, 1)):
        with pytest.raises(ValueError, match="doit"):
            gnj_rust_core.simuler_colisee_streaming(*arguments)


def test_commande_lisible_en_cp1252():
    sortie = subprocess.run(
        [sys.executable, "-m", "src.colisee_economique_10m", "--vies", "20000", "--generations", "2"], cwd=RACINE,
        capture_output=True, check=True, timeout=120, env={**os.environ, "PYTHONIOENCODING": "cp1252:strict"},
    ).stdout.decode("cp1252")
    assert "20 000 vies" in sortie
    assert "vies/seconde" in sortie


def test_commande_refuse_un_mauvais_parametre(capsys):
    with pytest.raises(SystemExit):
        ce.principal(["--vies", "0"])
    assert "n_vies" in capsys.readouterr().err
