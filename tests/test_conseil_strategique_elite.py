"""Etape 105 : MCTS et CRO bayesien Rust, coffre sacre, regles Z3 et verdicts du Grand Conseil."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import threading
import urllib.request
from fractions import Fraction
from math import comb, factorial
from pathlib import Path

import pytest
import z3

from src import conseil_strategique_elite as cs
from src import explorateur_niches_100eur as en
from src import observatoire_venture_100 as ov
from src import validateur_demande_reelle as vd

RACINE = Path(__file__).resolve().parent.parent
rust = pytest.mark.skipif(not cs.rust_disponible(), reason="noyau Rust absent")
MOTEURS = [pytest.param("rust", marks=rust), "python"]
OFFRE = {"prix": 1_900.0, "visiteurs": 25.0, "visiteurs_second": 30.0, "conversion": 0.08, "part_variable": 0.135}
CLE = b"cle-de-test-du-conseil-105"
OUI = {"certitude_z3": 1.0, "demande_reelle_positive": True, "autonomie_humaine_requise": False}
COURT = 40_000


@pytest.fixture(scope="module")
def idee() -> dict:
    niche = next(n for n in en.catalogue_niches() if n["id"] == "micro_outil_saas-2-fr")
    return {**niche, "panier_moyen_eur": 19, "conformite": dict.fromkeys(en.EXIGENCES_LEGALES, True)}


def certifier(idee, inscriptions: int = 160, **options) -> dict:
    mesures = {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": inscriptions, "cout_eur": 0}
    return vd.ValidateurDemandeReelle(**options).evaluer_traction_et_certifier_z3(idee, mesures)


@pytest.fixture(scope="module")
def certificat(idee) -> dict:
    return certifier(idee)


@pytest.fixture(scope="module")
def verdict(idee, certificat) -> dict:
    return cs.GrandConseilStrategique(cle=CLE).deliberer(idee, certificat, mesures_cro=(1_000, 50, 1_000, 80), sequences=COURT)


# --- MCTS
@rust
def test_un_million_de_sequences_sous_200_ms():
    resultats = [cs.simuler_mcts_venture(OFFRE, moteur="rust") for _ in range(5)]
    assert min(r["duree_s"] for r in resultats) < 0.2, [r["duree_s"] for r in resultats]
    assert {r["sequences"] for r in resultats} == {1_000_000}
    assert sum(a["visites"] for a in resultats[0]["actions"].values()) == 1_000_000


@rust
def test_huit_fils_au_plus_et_memoire_estimee():
    for fils in (1, 8, 64):
        resultat = cs.simuler_mcts_venture(OFFRE, sequences=COURT, fils=fils, moteur="rust")
        assert 1 <= resultat["fils"] <= min(fils, 8)
        assert 0 < resultat["memoire_estimee_octets"] < cs.MEMOIRE_MAX_OCTETS
    assert cs._rust.simuler_mcts_venture_rust(1_000, 1, 500, 10_000, 10_000, 7_500, 3_000, 0, tuple(OFFRE.values()))["fils"] == 8


@rust
@pytest.mark.skipif(sys.platform != "win32", reason="mesure du pic par l'API Windows")
def test_memoire_et_fils_mesures_par_le_systeme():
    code = """
import ctypes, threading, time
from ctypes import wintypes
import gnj_rust_core as g
class C(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("fautes", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in "pic a b c d e f g".split()]
class T(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in "taille usage fil processus".split()] + [("base", wintypes.LONG), ("delta", wintypes.LONG), ("drapeaux", wintypes.DWORD)]
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.GetCurrentProcess.restype = k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(C), wintypes.DWORD]
k.Thread32First.argtypes = k.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(T)]
k.CloseHandle.argtypes = [wintypes.HANDLE]
def pic():
    c = C(cb=ctypes.sizeof(C))
    assert k.K32GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(c), c.cb)
    return c.pic
def fils():
    photo, t, n = k.CreateToolhelp32Snapshot(4, 0), T(taille=ctypes.sizeof(T)), 0
    suite = k.Thread32First(photo, ctypes.byref(t))
    while suite:
        n += t.processus == k.GetCurrentProcessId()
        suite = k.Thread32Next(photo, ctypes.byref(t))
    k.CloseHandle(photo)
    return n
offre = (1900.0, 25.0, 30.0, 0.08, 0.135)
avant = pic()
g.simuler_mcts_venture_rust(1_000_000, 105, 64, 10_000, 10_000, 7_500, 3_000, 0, offre)
memoire, base, vus = pic() - avant, fils(), []
calcul = threading.Thread(target=g.simuler_mcts_venture_rust, args=(8_000_000, 105, 64, 10_000, 10_000, 7_500, 3_000, 0, offre))
calcul.start()
while calcul.is_alive():
    vus.append(fils())
print(memoire, max(vus) - base - 1)
"""
    sortie = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=60)
    memoire, fils = map(int, sortie.stdout.split())
    assert memoire < cs.MEMOIRE_MAX_OCTETS
    assert 1 <= fils <= 8


@rust
def test_repli_python_identique_au_bit_pres():
    cas = [(OFFRE, 100, 0, 3_000, 105), (OFFRE, 140, 100, 2_500, 7), (OFFRE, 112.34, 20, 1_500, 2**64 - 1), (OFFRE, 75, 0, 300, 0),
           ({**OFFRE, "prix": 9_900, "conversion": 0.9, "visiteurs": 180}, 78.01, 0, 2_000, 3)]
    for offre, capital, coffre, sequences, graine in cas:
        a, b = (cs.simuler_mcts_venture(offre, capital, coffre, sequences=sequences, graine=graine, moteur=m) for m in ("rust", "python"))
        assert [a[n] for n in ("actions", "meilleure_action", "arbres")] == [b[n] for n in ("actions", "meilleure_action", "arbres")]


@pytest.mark.parametrize("moteur", MOTEURS)
def test_simulation_reproductible_et_sensible_a_la_graine(moteur):
    a, b, c = (cs.simuler_mcts_venture(OFFRE, sequences=2_000, graine=g, moteur=moteur)["actions"] for g in (1, 1, 2))
    assert a == b != c


@pytest.mark.parametrize("moteur", MOTEURS)
def test_actions_interdites_jamais_jouees(moteur):
    au_plancher = cs.simuler_mcts_venture(OFFRE, 75, sequences=1_000, moteur=moteur)
    assert au_plancher["meilleure_action"] == "pause_preventive"
    assert [a["visites"] for a in au_plancher["actions"].values()] == [0, 0, 0, 0, 0, 1_000]
    sans_profit = cs.simuler_mcts_venture(OFFRE, 100, sequences=1_000, moteur=moteur)["actions"]
    assert sans_profit["securiser_profits"]["visites"] == 0 and sans_profit["scaler_acquisition"]["visites"] > 0
    assert cs.simuler_mcts_venture(OFFRE, 140, sequences=1_000, moteur=moteur)["actions"]["securiser_profits"]["visites"] > 0


def test_un_coffre_plein_supprime_la_ruine():
    simulation = cs.simuler_mcts_venture(OFFRE, 140, 100, sequences=5_000)
    assert {a["part_ruine"] for a in simulation["actions"].values()} == {0.0}


def test_offre_sans_visiteur_conseille_la_pause():
    offre = {**OFFRE, "visiteurs": 0, "visiteurs_second": 0, "prix": 0}
    assert cs.simuler_mcts_venture(offre, sequences=20_000)["meilleure_action"] == "pause_preventive"


@pytest.mark.parametrize("erreur", [
    {"sequences": 0}, {"sequences": True}, {"sequences": 10**9}, {"fils": 0}, {"graine": -1}, {"moteur": "gpu"},
    {"capital_eur": 74.99}, {"capital_eur": 100.001}, {"capital_eur": float("nan")}, {"coffre_eur": 101}, {"coffre_eur": -1},
    {"hypotheses": {}}, {"hypotheses": {**OFFRE, "conversion": 1.5}}, {"hypotheses": {**OFFRE, "prix": float("nan")}},
    {"hypotheses": {**OFFRE, "visiteurs": "25"}},
])
def test_simulation_refuse_les_entrees_illisibles(erreur):
    with pytest.raises(cs.ErreurConseil):
        cs.simuler_mcts_venture(**{"hypotheses": OFFRE, "sequences": 10, **erreur})


def test_sans_extension_le_repli_prend_le_relais(monkeypatch):
    monkeypatch.setattr(cs, "_rust", None)
    monkeypatch.setattr(cs, "SEQUENCES_REPLI", 500)
    simulation = cs.simuler_mcts_venture(OFFRE)
    assert (simulation["moteur"], simulation["sequences"]) == ("python", 500)
    assert cs.evaluer_ab_test_bayesien(100, 5, 100, 9)["moteur"] == "python"
    with pytest.raises(cs.ErreurConseil, match="Rust absent"):
        cs.simuler_mcts_venture(OFFRE, moteur="rust")


def test_constantes_communes_aux_deux_moteurs():
    source = (RACINE / "rust_core/src/arbre_decision_venture.rs").read_text(encoding="ascii")  # ASCII strict au passage
    (RACINE / "src/conseil_strategique_elite.py").read_text(encoding="ascii")
    assert ", ".join(f'"{a}"' for a in cs.ACTIONS) in source
    assert "COUTS: [i64; NB_ACTIONS] = [200, 300, 1_000, 500, 100, 0]" in source and cs.COUTS == (200, 300, 1_000, 500, 100, 0)


# --- CRO bayesien
def _exact(a: int, b: int, c: int, d: int) -> Fraction:
    """P(Beta(c, d) > Beta(a, b)) en fractions, par une autre formule : integrale de la densite de Y contre la repartition de X."""
    def beta(x: int, y: int) -> Fraction:
        return Fraction(factorial(x - 1) * factorial(y - 1), factorial(x + y - 1))

    n = a + b - 1
    return sum(comb(n, k) * beta(c + k, d + n - k) for k in range(a, n + 1)) / beta(c, d)


@pytest.mark.parametrize("moteur", MOTEURS)
@pytest.mark.parametrize("mesures", [(0, 0, 0, 0), (10, 1, 12, 4), (120, 9, 130, 17), (300, 3, 80, 40), (50, 50, 50, 0), (400, 30, 390, 31)])
def test_cro_contre_un_calcul_en_fractions(moteur, mesures):
    va, ca, vb, cb = mesures
    aa, ba, ab, bb = 1 + ca, 1 + va - ca, 1 + cb, 1 + vb - cb
    ma, mb = Fraction(aa, aa + ba), Fraction(ab, ab + bb)
    perte_b = ma * (1 - _exact(aa + 1, ba, ab, bb)) - mb * (1 - _exact(aa, ba, ab + 1, bb))
    lu = cs.evaluer_ab_test_bayesien(*mesures, moteur=moteur)
    assert lu["probabilite_superiorite_b"] == pytest.approx(float(_exact(aa, ba, ab, bb)), rel=1e-12)
    assert lu["perte_attendue_si_b"] == pytest.approx(float(perte_b), abs=1e-14)
    assert lu["perte_attendue_si_a"] == pytest.approx(float(perte_b + mb - ma), abs=1e-14)


@rust
def test_cro_identique_dans_les_deux_moteurs():
    for mesures in ((1_000, 50, 1_000, 70), (5_000, 4_000, 900, 3), (1, 1, 2_000, 1_999)):
        a, b = (cs.evaluer_ab_test_bayesien(*mesures, alpha=2, beta=30, moteur=m) for m in ("rust", "python"))
        assert {**a, "moteur": ""} == {**b, "moteur": ""}


@rust
def test_cro_en_microsecondes():
    import timeit

    duree = min(timeit.repeat(lambda: cs._rust.evaluer_ab_test_bayesien_rust(1_000, 50, 1_000, 70), number=200, repeat=20)) / 200
    assert duree < 100e-6


def test_cro_decisions():
    assert cs.evaluer_ab_test_bayesien(1_000, 50, 1_000, 90)["decision"] == "ADOPTER_B"
    assert cs.evaluer_ab_test_bayesien(1_000, 90, 1_000, 50)["decision"] == "GARDER_A"
    assert cs.evaluer_ab_test_bayesien(100, 5, 100, 7)["decision"] == "PROLONGER_TEST"


@pytest.mark.parametrize("mesures", [(10, 11, 10, 1), (-1, 0, 1, 1), (10, 1.0, 10, 1), (10**8, 1, 10, 1), (True, 0, 1, 0)])
def test_cro_refuse_les_mesures_illisibles(mesures):
    with pytest.raises(cs.ErreurConseil):
        cs.evaluer_ab_test_bayesien(*mesures)


# --- regles Z3
def test_regles_prouvees():
    preuve = cs.prouver_regles()
    assert preuve["prouve"] and all(preuve["theoremes"].values()) and all(preuve["temoins"].values())
    assert len(preuve["theoremes"]) == 9


@pytest.mark.parametrize("retiree", list(cs._regle({**cs._symboles(z3.main_ctx())})))
def test_chaque_obligation_est_necessaire(monkeypatch, retiree):
    entiere = cs._regle
    monkeypatch.setattr(cs, "_regle", lambda s: {nom: o for nom, o in entiere(s).items() if nom != retiree})
    preuves, _ = cs._prouver.__wrapped__()
    assert not all(preuves.values())


def test_les_roles_couvrent_chaque_obligation_une_fois():
    defendues = [nom for noms in cs.ROLES.values() for nom in noms]
    assert sorted(defendues) == sorted(cs._regle_conseil(cs._symboles(z3.main_ctx()))) and len(cs.ROLES) == 4


# --- coffre
def test_depenses_certifiees_et_bloquees():
    coffre = cs.GestionnaireCompounding100Eur()
    assert (coffre.capital_eur, coffre.coffre_eur, coffre.engageable_eur) == (100, 0, 25)
    for montant, changement, motif in (
        (25.01, {}, "capital_residuel"), (5, {"certitude_z3": 0.99}, "certitude"), (5, {"certitude_z3": None}, "certitude"),
        (5, {"certitude_z3": 1 - 2**-53}, "certitude"), (5, {"demande_reelle_positive": False}, "demande"),
        (5, {"demande_reelle_positive": None}, "demande"), (5, {"autonomie_humaine_requise": True}, "autonomie"),
        (5, {"autonomie_humaine_requise": None}, "autonomie"), (5, {"reinvestissement": True}, "surplus"),
    ):
        refus = coffre.demander_depense(montant, **{**OUI, **changement})
        assert refus["statut"] == cs.VETO and any(motif in m for m in refus["motifs"]), (montant, changement, refus)
        assert coffre.capital_eur == 100
    assert coffre.demander_depense(25, **OUI)["statut"] == cs.DEPENSE_CERTIFIEE
    assert coffre.capital_eur == 75 and not coffre.arret_urgence
    assert coffre.demander_depense(0.01, **OUI)["statut"] == cs.VETO
    assert coffre.verifier_journal() and len(coffre.journal) == 12


def test_plafond_de_30_eur_meme_avec_un_gros_capital():
    coffre = cs.GestionnaireCompounding100Eur(500)
    refus = coffre.demander_depense(30.01, **OUI)
    assert refus["statut"] == cs.VETO and refus["obligations"]["depense_autonome_au_plus_30_eur"] == "REFUTEE"
    assert coffre.demander_depense(30, **OUI, reinvestissement=True)["statut"] == cs.DEPENSE_CERTIFIEE


def test_le_capital_sacre_s_isole_avec_les_benefices_reels():
    coffre = cs.GestionnaireCompounding100Eur()
    coffre.demander_depense(20, **OUI)
    coffre.encaisser(10.25, 0.25, "pi_1")
    assert (coffre.capital_eur, coffre.coffre_eur, coffre.surplus_net_eur) == (90, 0, 0)  # encaisse, mais pas encore de benefice
    coffre.encaisser(20.5, 0.5, "pi_2")
    assert (coffre.capital_eur, coffre.coffre_eur, coffre.surplus_net_eur) == (110, 85, 10) and not coffre.capital_sacre_isole
    assert coffre.demander_depense(10.01, **OUI, reinvestissement=True)["statut"] == cs.VETO
    coffre.encaisser(30, 0, "pi_3")
    assert (coffre.coffre_eur, coffre.surplus_net_eur, coffre.engageable_eur) == (100, 40, 30) and coffre.capital_sacre_isole
    assert coffre.demander_depense(30, **OUI, reinvestissement=True)["capital_eur"] == 110
    assert coffre.demander_depense(10.01, **OUI)["obligations"]["coffre_sacre_intact"] == "REFUTEE"
    assert coffre.demander_depense(10, **OUI)["capital_eur"] == 100
    assert coffre.engageable_eur == 0 and coffre.coffre_eur == 100 and coffre.verifier_journal()


def test_une_perte_sous_75_eur_arrete_tout_definitivement():
    coffre = cs.GestionnaireCompounding100Eur()
    assert coffre.constater_perte(25, "litige-1")["statut"] == "INSCRIT" and not coffre.arret_urgence
    assert coffre.constater_perte(0.01, "litige-2")["statut"] == "ARRET_URGENCE"
    coffre.encaisser(500, 0, "pi_tardif")
    assert coffre.arret_urgence and coffre.engageable_eur == 0
    refus = coffre.demander_depense(1, **OUI)
    assert refus["statut"] == cs.VETO and coffre.capital_eur == 574.99
    assert cs.GestionnaireCompounding100Eur(74.99).arret_urgence


def test_mouvements_refuses():
    coffre = cs.GestionnaireCompounding100Eur()
    coffre.encaisser(5, 0, "pi_1")
    for appel in (lambda: coffre.encaisser(5, 0, "pi_1"), lambda: coffre.encaisser(5, 6, "pi_2"), lambda: coffre.encaisser(5, 0, " "),
                  lambda: coffre.encaisser(-5, 0, "pi_2"), lambda: coffre.constater_perte(0, "x"), lambda: coffre.constater_perte(1, "pi_1"),
                  lambda: coffre.demander_depense(0, **OUI), lambda: coffre.demander_depense(-3, **OUI),
                  lambda: coffre.demander_depense(1.001, **OUI), lambda: coffre.demander_depense(1, **{**OUI, "certitude_z3": 1.1}),
                  lambda: coffre.demander_depense(1, **{**OUI, "certitude_z3": True}),
                  lambda: coffre.demander_depense(1, **{**OUI, "demande_reelle_positive": 1}), lambda: cs.GestionnaireCompounding100Eur(-1)):
        with pytest.raises(cs.ErreurConseil):
            appel()
    assert coffre.capital_eur == 105 and coffre.verifier_journal()


def test_journal_altere_detecte():
    coffre = cs.GestionnaireCompounding100Eur()
    coffre.encaisser(5, 0, "pi_1")
    coffre._journal[1]["montant_centimes"] = 5_000
    assert not coffre.verifier_journal()


def test_depenses_concurrentes_sans_depassement():
    coffre = cs.GestionnaireCompounding100Eur()
    fils = [threading.Thread(target=coffre.demander_depense, args=(10,), kwargs=OUI) for _ in range(6)]
    for f in fils:
        f.start()
    for f in fils:
        f.join()
    assert coffre.capital_eur == 80 and coffre.verifier_journal()


# --- Grand Conseil
def test_coup_certifie(verdict, idee):
    assert verdict["statut"] == cs.CERTIFIE == "COUP_STRATEGIQUE_CERTIFIE_Z3"
    assert verdict["certitude_z3"] == 1.0 and set(verdict["obligations"].values()) == {"DEMONTREE"}
    assert [a["agent"] for a in verdict["avis"]] == list(cs.ROLES) and {a["avis"] for a in verdict["avis"]} == {"FAVORABLE"}
    assert verdict["coup"] == verdict["simulation"]["meilleure_action"] and 0 < verdict["depense_eur"] <= 25
    assert verdict["cro"]["decision"] == "ADOPTER_B" and verdict["opportunite"] == idee["id"]
    assert len(verdict["empreinte"]) == 64 and cs.verifier_verdict(verdict, CLE) and cs.verifier_verdict(verdict)
    assert cs.verifier_verdict(json.loads(json.dumps(verdict)), CLE)


def test_meme_dossier_meme_sceau(verdict, idee, certificat):
    encore = cs.GrandConseilStrategique(cle=CLE).deliberer(idee, certificat, mesures_cro=(1_000, 50, 1_000, 80), sequences=COURT)
    assert encore["empreinte"] == verdict["empreinte"] and encore["signature"] == verdict["signature"]


@pytest.mark.parametrize("alterer", [
    lambda v: v.update(statut=cs.VETO), lambda v: v.update(coup="scaler_acquisition"), lambda v: v["faits"].update(capital_centimes=20_000),
    lambda v: v.update(empreinte="0" * 64), lambda v: v["avis"][0].update(avis="OPPOSE"), lambda v: v.pop("faits"),
])
def test_verdict_altere_detecte(verdict, alterer):
    copie = copy.deepcopy(verdict)
    alterer(copie)
    assert not cs.verifier_verdict(copie, CLE)


def test_verdict_falsifie_puis_rescelle(verdict):
    copie = copy.deepcopy(verdict)
    copie["faits"]["demande_reelle_positive"] = False
    copie["empreinte"] = cs._sceller(copie)
    assert not cs.verifier_verdict(copie)  # la preuve ne se refait pas
    copie = copy.deepcopy(verdict)
    copie["opportunite"] = "autre"
    copie["empreinte"] = cs._sceller(copie)
    assert not cs.verifier_verdict(copie, CLE)  # la signature n'est plus la bonne
    assert not cs.verifier_verdict(verdict, b"une-autre-cle-de-test")


def _opposants(verdict: dict) -> set:
    return {a["agent"] for a in verdict["avis"] if a["avis"] == "OPPOSE"}


def test_veto_sans_demande_reelle(idee, certificat):
    conseil = cs.GrandConseilStrategique()
    autre = {**idee, "id": "autre-idee"}
    faux = {**certificat, "taux_intention": 0.9}
    for sujet, preuve in ((idee, None), (idee, certifier(idee, 0)), (autre, certificat), (idee, faux)):
        rendu = conseil.deliberer(sujet, preuve, sequences=COURT)
        assert rendu["statut"] == cs.VETO and "Chasseur de Revenus" in _opposants(rendu) and rendu["certitude_z3"] < 1
        assert cs.verifier_verdict(rendu)


def test_certificat_signe_exige_si_une_cle_est_donnee(idee, certificat):
    conseil = cs.GrandConseilStrategique(cle_certificat=CLE)
    assert conseil.deliberer(idee, certificat, sequences=COURT)["statut"] == cs.VETO
    assert conseil.deliberer(idee, certifier(idee, cle=CLE), sequences=COURT)["statut"] == cs.CERTIFIE


@pytest.mark.parametrize(("changement", "opposants"), [
    ({"conformite": dict.fromkeys(en.EXIGENCES_LEGALES)}, {"Juriste RGPD et Ethique", "Juge Z3"}),
    ({"conformite": {**dict.fromkeys(en.EXIGENCES_LEGALES, True), "donnees_personnelles": False}}, {"Juriste RGPD et Ethique", "Juge Z3"}),
    ({"autonomie_humaine_requise": True}, {"Juriste RGPD et Ethique", "Juge Z3"}),
    ({"projet_existant": True}, {"Juriste RGPD et Ethique", "Juge Z3"}),
    ({"note": "ecrire a camille.exemple@exemple.fr"}, {"Juriste RGPD et Ethique", "Juge Z3"}),
])
def test_veto_du_juriste(idee, certificat, changement, opposants):
    rendu = cs.GrandConseilStrategique().deliberer({**idee, **changement}, certificat, sequences=COURT)
    assert rendu["statut"] == cs.VETO and _opposants(rendu) == opposants and cs.verifier_verdict(rendu)


def test_veto_sous_75_eur_sans_simulation(idee, certificat):
    coffre = cs.GestionnaireCompounding100Eur(74.99)
    rendu = cs.GrandConseilStrategique(coffre).deliberer(idee, certificat)
    assert rendu["statut"] == cs.VETO and rendu["arret_urgence"] and rendu["simulation"] is None
    assert rendu["obligations"]["capital_residuel_au_moins_75_eur"] == "REFUTEE" and cs.verifier_verdict(rendu)
    coffre.encaisser(50, 0, "pi_1")
    apres = cs.GrandConseilStrategique(coffre).deliberer(idee, certificat, sequences=COURT)
    assert apres["statut"] == cs.VETO and cs.verifier_verdict(apres)  # l'arret reste definitif


def test_au_plancher_seule_la_pause_est_certifiee(idee):
    rendu = cs.GrandConseilStrategique(cs.GestionnaireCompounding100Eur(75)).deliberer(idee, sequences=1_000)
    assert (rendu["coup"], rendu["depense_eur"], rendu["statut"]) == ("pause_preventive", 0, cs.CERTIFIE)


def test_un_coup_hors_regle_est_bloque_meme_si_la_recherche_le_propose(monkeypatch, idee, certificat):
    simuler = cs.simuler_mcts_venture
    monkeypatch.setattr(cs, "simuler_mcts_venture", lambda *a, **k: {**simuler(*a, **k), "meilleure_action": "scaler_acquisition"})
    rendu = cs.GrandConseilStrategique(cs.GestionnaireCompounding100Eur(80)).deliberer(idee, certificat, sequences=COURT)
    assert rendu["statut"] == cs.VETO and "Controleur FinOps" in _opposants(rendu)
    monkeypatch.setattr(cs, "simuler_mcts_venture", lambda *a, **k: {**simuler(*a, **k), "fils": 9})
    rendu = cs.GrandConseilStrategique().deliberer(idee, certificat, sequences=COURT)
    assert rendu["statut"] == cs.VETO and rendu["obligations"]["gouverneur_thermique_respecte"] == "REFUTEE"


def test_hypotheses_tirees_du_certificat(idee, certificat):
    supposee, mesuree = cs.hypotheses_offre(idee), cs.hypotheses_offre(idee, certificat["taux_intention"])
    assert mesuree["conversion"] == pytest.approx(0.4 / 5) and supposee["conversion"] == 0.012
    assert supposee["prix"] == 1_900 and mesuree["visiteurs"] == pytest.approx(220 / 9)
    with pytest.raises(cs.ErreurConseil):
        cs.hypotheses_offre({"archetype": "inconnu", "marche": "FR"})
    with pytest.raises(cs.ErreurConseil):
        cs.GrandConseilStrategique(cle=b"courte")


def test_utilitaires_de_lecture():
    assert cs._ascii("\u00c9t\u00e9 \u00e0 No\u00ebl") == "Ete a Noel" and cs._centimes(12.34, "x") == 1_234
    with pytest.raises(cs.ErreurConseil, match="attendu"):
        cs._exiger(False, "attendu")
    with pytest.raises(cs.ErreurConseil, match="incomplete"):
        cs._juger({}, True)


# --- observatoire
def test_cycle_strategique_dans_l_observatoire(tmp_path, idee, certificat):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    rendu = observatoire.executer_cycle_strategique(idee, certificat, sequences=COURT)
    assert rendu["statut"] == cs.CERTIFIE and cs.verifier_verdict(rendu, observatoire._cle)
    assert observatoire.executer_cycle_strategique(idee, sequences=COURT)["statut"] == cs.VETO
    vue = observatoire.etat()
    lignes = [ligne for ligne in vue["journal_decisions_sha256"] if ligne["genre"] == "CONSEIL"]
    assert [ligne["statut"] for ligne in lignes] == [cs.CERTIFIE, cs.VETO] and rendu["empreinte"] in lignes[0]["motif"]
    assert vue["capital_restant"] == 100.0 and observatoire.verifier_integrite()["valide"]


def test_cycle_bloque_par_l_arret_d_urgence(tmp_path, idee, certificat):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    observatoire.declencher_arret_urgence("essai")
    rendu = observatoire.executer_cycle_strategique(idee, certificat, sequences=COURT)
    assert (rendu["statut"], rendu["autorise"]) == (ov.BLOQUE, False)


def test_cycle_refuse_si_le_capital_change_pendant_la_recherche(tmp_path, monkeypatch, idee, certificat):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    observatoire.lancer_vague_evolutionnaire(20_000, 2)
    deliberer = cs.GrandConseilStrategique.deliberer

    def pendant(self, *arguments, **options):
        with observatoire._transaction() as etat:
            etat["livre"] = copy.deepcopy(etat["livre"])
            etat["livre"][-1]["capital_restant_micro"] -= 1
        return deliberer(self, *arguments, **options)

    monkeypatch.setattr(cs.GrandConseilStrategique, "deliberer", pendant)
    with pytest.raises(ov.ConflitObservatoire, match="capital"):
        observatoire.executer_cycle_strategique(idee, certificat, sequences=COURT)


def test_le_cockpit_repond_apres_un_cycle(tmp_path, idee, certificat):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    observatoire.executer_cycle_strategique(idee, certificat, sequences=COURT)
    serveur = ov.creer_serveur(observatoire, 0)
    fil = threading.Thread(target=serveur.serve_forever, daemon=True)
    fil.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{serveur.server_address[1]}/", timeout=10) as reponse:
            assert reponse.status == 200 and b"<!DOCTYPE html>" in reponse.read()
    finally:
        serveur.shutdown()
        serveur.server_close()
        fil.join()


def test_demonstration(capsys):
    assert cs.main() == 0
    sortie = capsys.readouterr().out
    assert cs.CERTIFIE in sortie and cs.VETO in sortie and sortie.isascii()
