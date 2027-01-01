"""Forge de mutations (étape 137) : équivalences prouvées, contre-exemples rejoués, code toujours rétabli."""

from __future__ import annotations

import ast
import random
import sys

import pytest
import z3

from src import forge_mutation_z3 as fm
from src.forge_mutation_z3 import (
    EQUIVALENT,
    INDETERMINE,
    SURVIVANT,
    TUE,
    ErreurForge,
    durcir,
    evaluer,
)
from src.parefeu_rgpd_rust import iban_valide, luhn_valide
from src.simulateur_charge_sociale_z3 import _impot

PALIERS = ((100, 3), (10, 2))


def rien():
    """Suite vide : elle ne voit aucun défaut."""


def positif(x):
    if x < 0:
        raise ValueError("négatif")
    return x + 1


def quotients(a, b):
    return a // b, a % b


def paliers(a, b, drapeau):
    """Boucle sur une table, affectations, bornes et conditions composées."""
    total = 0
    for plancher, points in PALIERS:
        if a >= plancher and not drapeau:
            total += points
        elif b in (1, 2):
            total -= 1
    return total + drapeau


def melange(a, b, drapeau):
    """Ternaires, appels, encadrement, et valeur rendue par ``or``."""
    total = max(a, b, -3) if 0 <= a <= 50 else min(a, abs(b))
    return total - drapeau, positif(total) if b != 4 else None, a or b


def compter(n):
    total, i = 0, 0
    while i < n:
        i += 1
        total += i
    return total


def symboles(domaine):
    ((depart, bornes, noms),) = fm._entrees(domaine)
    return depart, bornes, noms


@pytest.mark.parametrize(("regle", "domaine"), [
    (positif, {"x": (-5, 5)}), (quotients, {"a": (-9, 9), "b": (-4, 4)}), (paliers, {"a": (-5, 120), "b": (-5, 5), "drapeau": bool}),
    (melange, {"a": (-60, 60), "b": (-5, 5), "drapeau": bool}),
    *((r, d) for r, _, d in fm.REGLES_DEMO)], ids=lambda v: getattr(v, "__name__", ""))
def test_la_lecture_symbolique_suit_python(regle, domaine):
    """Sur chaque entrée tirée au hasard, un seul chemin est ouvert, et il donne le résultat du vrai code."""
    depart, _, noms = symboles(domaine)
    chemins = fm._Chemins(regle.__globals__).executer(fm._arbre(regle)[0], [], depart)
    alea = random.Random(137)

    def fixer(valeur, entree):
        if isinstance(valeur, tuple):
            return tuple(fixer(v, entree) for v in valeur)
        if not fm._symbolique(valeur):
            return valeur
        fixe = z3.simplify(z3.substitute(valeur, *((s, z3.BoolVal(entree[n]) if z3.is_bool(s) else z3.IntVal(entree[n]))
                                                   for n, s in noms.items())))
        return z3.is_true(fixe) if z3.is_bool(fixe) else fixe.as_long()

    for _ in range(150):
        entree = {n: alea.random() < 0.5 if d is bool else alea.randint(*d) for n, d in domaine.items()}
        ouverts = [(genre, fixer(valeur, entree)) for conditions, genre, valeur in chemins if all(fixer(c, entree) for c in conditions)]
        assert ouverts == [fm._issue(regle, entree)], entree


def test_un_mutant_equivalent_est_prouve():
    garde = [m for m in evaluer(positif, rien, {"x": (0, 50)}).mutants if m.defaut == "garde retirée"]
    assert [(m.statut, m.source) for m in garde] == [(EQUIVALENT, "z3")]
    garde = [m for m in evaluer(positif, rien, {"x": (-1, 50)}).mutants if m.defaut == "garde retirée"]
    assert garde[0].contre_exemple == {"entree": {"x": -1}, "attendu": ("lève", "ValueError"), "obtenu": ("rend", 0)}


@pytest.mark.parametrize("regle", [paliers, melange], ids=lambda r: r.__name__)
def test_une_equivalence_annoncee_tient_a_l_essai(regle):
    """Domaine assez petit pour tout essayer : les mutants dits équivalents sont exactement ceux qu'aucune entrée ne sépare."""
    bilan = evaluer(regle, rien, {"a": (-15, 15), "b": (-5, 5), "drapeau": bool})
    entrees = [{"a": a, "b": b, "drapeau": d} for a in range(-15, 16) for b in range(-5, 6) for d in (False, True)]
    attendus = [fm._issue(regle, e) for e in entrees]
    assert bilan.compte(INDETERMINE) == 0 and bilan.compte(SURVIVANT) > 5 and (regle is paliers or bilan.compte(EQUIVALENT) > 0)
    for mutant, (_, _, arbre) in zip(bilan.mutants, fm._mutants(regle), strict=True):
        code = fm._compiler(arbre, regle)
        assert (mutant.statut == EQUIVALENT) == all(a == fm._issue(regle, e, code) for a, e in zip(attendus, entrees, strict=True))


def test_demonstration_durcie():
    for ligne in fm.demonstration():
        assert ligne["score_avant"] < 75 and ligne["score_apres"] == 100.0
        assert 0 < len(ligne["cas_ajoutes"]) < ligne["mutants"] / 2


def test_hors_portee_de_z3_le_hasard_cherche_et_rien_n_est_dit_equivalent(monkeypatch):
    monkeypatch.setattr(fm, "LIGNES_MAX", 2_000)
    bilan = evaluer(compter, rien, {"n": (0, 20)})
    assert bilan.compte(EQUIVALENT) == 0 and bilan.compte(SURVIVANT) > 3
    assert {m.source for m in bilan.mutants if m.statut == SURVIVANT} == {"hasard"}


def test_une_boucle_sans_fin_compte_comme_detectee(monkeypatch):
    monkeypatch.setattr(fm, "LIGNES_MAX", 5_000)

    def suite():
        assert compter(4) == 10

    sorts = {m.defaut: m.statut for m in evaluer(compter, suite).mutants}
    assert sorts["+ devient -"] == TUE
    _, ajoute = durcir(compter, suite, {"n": (0, 20)})
    assert ajoute.score >= 75


def test_le_code_est_toujours_retabli():
    code, trace = positif.__code__, sys.gettrace()
    evaluer(positif, lambda: positif(3), {"x": (-5, 5)})
    with pytest.raises(KeyboardInterrupt):
        evaluer(positif, iter_interrompu().__next__)
    assert positif.__code__ is code and sys.gettrace() is trace and positif(1) == 2


def iter_interrompu():
    yield None
    raise KeyboardInterrupt


def decoree(x):
    return x


decoree.__wrapped__ = positif


def fermeture(y):
    return lambda x: x + y


@pytest.mark.parametrize(("regle", "suite", "domaine", "message"), [
    (positif, lambda: 1 / 0, None, "échoue déjà sans mutation"), (positif, rien, {"y": (0, 1)}, "chaque paramètre"),
    (len, rien, None, "fonction écrite en Python"), (decoree, rien, None, "sans fermeture ni décorateur"),
    (fermeture(1), rien, None, "sans fermeture")])
def test_refus(regle, suite, domaine, message):
    with pytest.raises(ErreurForge, match=message):
        evaluer(regle, suite, domaine)


def test_parametres_enumeres():
    bilan = evaluer(quotients, rien, {"a": [7, 8], "b": (1, 3)})
    assert bilan.compte(SURVIVANT) == len(bilan.mutants) == 2
    assert all(m.contre_exemple["entree"]["a"] in (7, 8) for m in bilan.mutants)


@pytest.mark.parametrize("source", ["def f(a, b):\n    return 0 < b < a // b", "def f(a, b):\n    return a / b",
                                    "def f(a, b):\n    return [a][0]", "def f(a, b):\n    if a:\n        rien = b\n    return rien"])
def test_ce_que_z3_ne_lit_pas_est_refuse(source):
    depart, _, _ = symboles({"a": (0, 5), "b": (0, 5)})
    with pytest.raises(fm._HorsPortee):
        fm._Chemins(globals()).executer(ast.parse(source).body[0], [], depart)


def test_utilitaires_symboliques():
    x = z3.Int("x")
    assert fm._non(False) is True and z3.is_bool(fm._non(x > 0)) and fm._verite(3) is True
    assert fm._nombre(True) == 1 and fm._egales((1, "a"), (1, "a")) is True and fm._egales(x, "a") is False
    chemins = fm._Chemins({})
    assert chemins._ajouter([], z3.And(x > 0, False)) is None and len(chemins._ajouter([], x > 0)) == 1
    with pytest.raises(fm._HorsPortee):
        fm._nombre("a")


def test_sceau_du_bilan():
    bilan = evaluer(positif, lambda: positif(3), {"x": (-5, 5)})
    assert bilan.en_dict() == bilan.en_dict() and len(bilan.en_dict()["sceau"]) == 64
    assert fm.Bilan("vide", ()).score == 100.0


# -- cas que la forge a trouvés manquants dans les tests du dépôt ---------------------------------------------------------


def suite_luhn():
    assert all(luhn_valide(n) for n in ("18", "91", "59", "26", "42", "75", "732829320"))
    assert not any(luhn_valide(n) for n in ("909", "0000", "", "19", "732829321"))


def suite_iban():
    assert all(iban_valide(i) for i in ("FR04Z", "FR10O", "FR7600", "FR7630006000011234567890189"))
    assert not any(iban_valide(i) for i in ("FR05Z", "FR76", "", "FR04 Z", "FR7630006000011234567890188"))


def suite_impot():
    assert [_impot(t, 1) for t in (49, 50, 149, 150)] == [0, 1, 1, 2] and _impot(1_000, 15) == 150


@pytest.mark.parametrize(("regle", "suite", "toleres"), [
    # « somme > 1 » est équivalent : une somme non nulle et multiple de dix vaut au moins dix.
    (luhn_valide, suite_luhn, {"0 devient 1"}), (iban_valide, suite_iban, set()), (_impot, suite_impot, set())],
    ids=["luhn", "iban", "impot"])
def test_regles_reelles_du_depot(regle, suite, toleres):
    bilan = evaluer(regle, suite)
    assert {m.defaut for m in bilan.mutants if m.statut != TUE} <= toleres
    assert bilan.score >= 90
