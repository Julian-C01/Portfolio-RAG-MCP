"""Synthèse de règles CEGIS (étape 133) : preuve, questions à un oracle, garde-fous, corrections et certificats."""

from __future__ import annotations

import random

import pytest
import z3

from src import synthese_regles_cegis_z3 as sr
from src.synthese_regles_cegis_z3 import (
    Condition,
    ErreurSynthese,
    MoteurReglesCegis,
    Regle,
    booleen,
    categorie,
    entier,
)

MONTANT = entier("montant", 0, 100_000_000)
VARIABLES = (MONTANT, booleen("valide"), categorie("zone", ("FR", "UE", "HORS_UE")))


def blocage(s):
    return z3.And(s["montant"] >= 300_000, z3.Not(s["valide"]))


def cas(montant, valide=False, zone="FR"):
    return {"montant": montant, "valide": valide, "zone": zone}


def moteur(**options):
    return MoteurReglesCegis(VARIABLES, **options)


# -- spécification ------------------------------------------------------------------------------------------------------------


def test_specification_retrouvee_et_prouvee():
    m = moteur()
    resultat = m.apprendre(specification=blocage)
    assert (resultat.statut, str(resultat.regle)) == (sr.PROUVEE_EQUIVALENTE, "montant >= 300000 et non valide")
    assert resultat.acquis and resultat.questions == 0 and resultat.contre_exemples
    assert m.decider(cas(300_000)) and not m.decider(cas(299_999)) and not m.decider(cas(300_000, True))


@pytest.mark.parametrize(("formule", "attendue"), [
    (lambda s: False, "jamais"), (lambda s: z3.Or(s["valide"], z3.Not(s["valide"])), "toujours"),
    (lambda s: s["montant"] == 5, "montant == 5"), (lambda s: s["zone"] != "FR", "zone != FR"),
    (lambda s: z3.And(s["montant"] > 10, s["montant"] < 20), "montant >= 11 et montant <= 19"),
])
def test_formes_de_regle(formule, attendue):
    assert str(moteur().apprendre(specification=formule).regle) == attendue


def test_trou_dans_un_intervalle_sans_avance_pas_a_pas():
    """Un seuil ne doit pas avancer d'une unité par tour : 99 996 tours seraient nécessaires ici."""
    resultat = moteur().apprendre(specification=lambda s: z3.Or(s["montant"] <= 3, s["montant"] >= 100_000))
    assert resultat.statut == sr.PROUVEE_EQUIVALENTE and resultat.iterations < 20


@pytest.mark.parametrize("demo", sr.cas_de_demonstration(), ids=lambda d: d.nom)
def test_politiques_de_demonstration_par_les_deux_voies(demo):
    m = MoteurReglesCegis(demo.variables, invariants=demo.invariants)
    formule = demo.specification(m._espace.symboles)
    prouvee = m.apprendre(specification=demo.specification)
    devinee = m.apprendre(oracle=lambda s: m._espace.evaluer(formule, s))
    assert (prouvee.statut, devinee.statut) == (sr.PROUVEE_EQUIVALENTE, sr.UNIQUE_DANS_LE_GABARIT)
    assert m.difference(prouvee.regle, devinee.regle) is None
    assert devinee.questions < 300


# -- oracle -------------------------------------------------------------------------------------------------------------------


def regle_au_hasard(alea, clauses, conditions):
    """Règle où chaque entier joue dans un seul sens, comme l'exige le gabarit face à un oracle."""
    sens = alea.choice([">=", "<="])
    while True:
        tirees = []
        for _ in range(alea.randint(1, clauses)):
            noms = alea.sample(["montant", "valide", "zone"], alea.randint(1, 3))
            tirees.append(tuple({"montant": Condition("montant", sens, alea.randint(0, 100_000_000)),
                                 "valide": Condition("valide", "==", alea.random() < 0.5),
                                 "zone": Condition("zone", alea.choice(["==", "!="]), alea.choice(["FR", "UE"]))}[n] for n in noms))
        if sum(map(len, tirees)) <= conditions:
            return Regle(tuple(tirees))


@pytest.mark.parametrize("graine", range(12))
def test_regle_cachee_au_hasard_retrouvee_sans_etre_plus_longue(graine):
    alea = random.Random(graine)
    clauses, conditions = alea.choice([(1, 3), (2, 4)])
    cachee = regle_au_hasard(alea, clauses, conditions)
    for source in ("oracle", "specification"):
        m = moteur(clauses_max=clauses, conditions_max=conditions)
        formule = m._espace.formule(cachee)
        resultat = m.apprendre(**{source: cachee.decider if source == "oracle" else lambda s, f=formule: f})
        assert resultat.acquis, (str(cachee), resultat)
        assert m.difference(cachee, resultat.regle) is None, (str(cachee), str(resultat.regle))
        assert resultat.regle.taille <= cachee.taille


def test_regle_rare_non_prise_pour_jamais():
    """Une règle presque toujours fausse ne doit pas passer pour « jamais », ni perdre une de ses conditions."""
    cachee = Regle(((Condition("montant", ">=", 99_999_990), Condition("valide", "==", False), Condition("zone", "==", "UE")),))
    m = moteur(clauses_max=2, conditions_max=4)
    assert m.difference(m.apprendre(oracle=cachee.decider).regle, cachee) is None


def test_oracle_instable_ou_muet():
    with pytest.raises(ErreurSynthese, match="oracle"):
        moteur().apprendre(oracle=lambda s: "oui")
    with pytest.raises(ErreurSynthese, match="pas les deux"):
        moteur().apprendre(oracle=lambda s: True, specification=blocage)


def test_erreur_de_l_oracle_laisse_le_moteur_intact():
    m = moteur()
    m.apprendre([(cas(1), False)])
    avant = m.exemples, m.regle

    def panne(situation):
        raise RuntimeError("expert absent")

    with pytest.raises(RuntimeError):
        m.apprendre([(cas(2), True)], oracle=panne)
    assert (m.exemples, m.regle) == avant


# -- exemples, garde-fous et corrections -----------------------------------------------------------------------------------------


def test_exemples_puis_correction():
    m = moteur()
    premiere = m.apprendre([(cas(500_000), True), (cas(100), False)])
    assert premiere.statut == sr.CONFORME_AUX_EXEMPLES and premiere.regle.taille == 1
    corrigee = m.corriger(cas(500_000, valide=True), False)
    assert corrigee.acquis and len(m.exemples) == 3
    assert all(m.decider(s) == d for s, d in m.exemples)
    ecart = m.difference(premiere.regle, corrigee.regle)
    assert premiere.regle.decider(ecart) != corrigee.regle.decider(ecart)


def test_contradiction_signalee_et_etat_conserve():
    m = moteur()
    m.apprendre([(cas(10), True)])
    regle = m.regle
    resultat = m.corriger(cas(10), False)
    assert (resultat.statut, resultat.regle, resultat.acquis) == (sr.CONTRADICTION, None, False)
    assert "opposées" in resultat.motif
    assert m.regle == regle and len(m.exemples) == 1
    assert m.apprendre([(cas(300_000), False)], specification=blocage).statut == sr.CONTRADICTION


def test_garde_fou_prouve_sur_tout_le_domaine():
    def plafond(s, decision):
        return z3.Implies(s["montant"] > 3_000, z3.Not(decision))

    m = moteur(invariants=[plafond])
    resultat = m.apprendre([(cas(100), True), (cas(2_000), True)])
    assert resultat.statut == sr.CONFORME_AUX_EXEMPLES and resultat.iterations < 10
    assert not any(m.decider(cas(montant, v, z)) for montant in (3_001, 50_000_000) for v in (True, False) for z in ("FR", "UE"))
    assert m.apprendre([(cas(4_000), True)]).statut == sr.CONTRADICTION
    assert m.apprendre(specification=blocage).statut == sr.CONTRADICTION


def test_hors_gabarit_et_budget():
    def quatre_cas(s):
        return z3.Or(*(s["montant"] == n for n in (10, 20, 30, 40)))

    assert moteur(clauses_max=2, conditions_max=3).apprendre(specification=quatre_cas).statut == sr.HORS_GABARIT
    epuise = moteur(budget_s=1e-9).apprendre(specification=blocage)
    assert (epuise.statut, epuise.regle) == (sr.BUDGET_EPUISE, None)


# -- validation, règles et certificats --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("situation", [
    {"montant": 1}, cas(-1), cas(1.5), cas(True), cas(1, 1), cas(1, True, "US"), {**cas(1), "autre": 2},
])
def test_situation_refusee(situation):
    m = moteur()
    with pytest.raises(ErreurSynthese):
        m.apprendre([(situation, True)])
    assert m.exemples == ()


def test_reglages_refuses():
    for variables in ([], [booleen("a"), booleen("a")], [booleen("")]):
        with pytest.raises(ErreurSynthese):
            MoteurReglesCegis(variables)
    for options in ({"clauses_max": 0}, {"clauses_max": 3, "conditions_max": 2}, {"budget_s": 0}, {"budget_s": float("nan")}):
        with pytest.raises(ErreurSynthese):
            moteur(**options)
    for fabrique in (lambda: entier("x", 2, 1), lambda: entier("x", 0, 1.5), lambda: categorie("x", ["a"]),
                     lambda: categorie("x", ["a", "a"])):
        with pytest.raises(ErreurSynthese):
            fabrique()
    with pytest.raises(ErreurSynthese, match="booléenne"):
        moteur().apprendre(specification=lambda s: s["montant"])
    with pytest.raises(ErreurSynthese, match="inconnue"):
        moteur().apprendre(specification=lambda s: s["zone"] == "US")
    with pytest.raises(ErreurSynthese, match="aucune règle"):
        moteur().decider(cas(1))


def test_regle_lisible_et_explicable():
    regle = Regle(((Condition("montant", ">=", 5), Condition("valide", "!=", True)), (Condition("zone", "==", "UE"),)))
    assert str(regle) == "(montant >= 5 et non valide) ou (zone == UE)"
    assert regle.expliquer(cas(1, zone="UE")) == "zone == UE"
    assert regle.expliquer(cas(1)) is None
    assert Regle.depuis_listes(regle.en_listes()) == regle
    assert Regle(((),)).expliquer(cas(1)) == "toujours"


def test_certificat_rejoue_sans_etre_cru():
    m = moteur()
    with pytest.raises(ErreurSynthese):
        m.certificat()
    m.apprendre([(cas(400_000), True)], specification=blocage)
    certificat = m.certificat()
    assert sr.controler_certificat(certificat, specification=blocage) == (True, "équivalence prouvée de nouveau")
    assert sr.controler_certificat(certificat)[0] is False
    assert sr.controler_certificat({**certificat, "motif": "x"})[1] == "sceau faux"
    assert sr.controler_certificat({})[0] is False

    def refaire(**champs):  # un faussaire recalcule aussi le sceau
        contenu = {c: v for c, v in {**certificat, **champs}.items() if c != "sha256"}
        return {**contenu, "sha256": sr._sceau(contenu)}

    faux = refaire(regle=[[["montant", ">=", 299_999], ["valide", "==", False]]])
    assert "s'écarte" in sr.controler_certificat(faux, specification=blocage)[1]
    assert "exemples" in sr.controler_certificat(refaire(regle=[]), specification=blocage)[1]
    m.apprendre()
    assert sr.controler_certificat(m.certificat()) == (True, "sceau et exemples conformes")


def test_resultat_reproductible():
    a, b = (moteur().apprendre(specification=blocage) for _ in range(2))
    assert (a.regle, a.iterations, a.contre_exemples) == (b.regle, b.iterations, b.contre_exemples)


def test_banc():
    bilan = sr.mesurer()
    assert len(bilan) == 3
    assert all(ligne["specification"]["statut"] == sr.PROUVEE_EQUIVALENTE for ligne in bilan)
    assert all(ligne["oracle"]["questions"] == ligne["oracle"]["exemples"] for ligne in bilan)
