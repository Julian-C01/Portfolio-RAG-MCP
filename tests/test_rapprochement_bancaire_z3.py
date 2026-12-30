"""Rapprochement bancaire (étape 123) : lettrage au centime prouvé par Z3, doutes et fraudes à l'IBAN signalés."""

from __future__ import annotations

import random
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import combinations

import pytest
import z3

from src import rapprochement_bancaire_z3 as rb
from src.rapprochement_bancaire_z3 import (
    ALERTE_IBAN,
    EcritureTiers,
    MoteurRapprochementBancaireZ3,
    MouvementBancaire,
)

MOTEUR = MoteurRapprochementBancaireZ3()
IBAN_A = "FR7630006000011234567890189"
IBAN_B = "DE89370400440532013000"


def mvt(mid="M1", montant=1200.0, jour="2026-03-10", libelle="VIR SEPA", iban=None) -> MouvementBancaire:
    return MouvementBancaire(mid, jour, libelle, montant, iban)


def ecr(eid="E1", montant=1200.0, jour="2026-03-01", compte="411001", ref=None, iban=None) -> EcritureTiers:
    return EcritureTiers(eid, compte, jour, ref or f"FA-2026-{eid}", montant, iban)


def lettrer(mouvements, ecritures, **options) -> dict:
    return MOTEUR.rapprocher_et_lettrer(mouvements, ecritures, **options)


def paires(resultat) -> dict[str, list[str]]:
    return {p.mouvement_id: p.ecritures_ids for p in resultat["propositions_lettrees"]}


# -- 1-pour-1 ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("montant", "compte"), [(1200.0, "411001"), (-845.37, "401002")])
def test_un_pour_un_client_et_fournisseur(montant, compte):
    r = lettrer([mvt(montant=montant)], [ecr(montant=montant, compte=compte)])
    (p,) = r["propositions_lettrees"]
    assert (p.code_lettrage, p.mouvement_id, p.ecritures_ids) == ("AA", "M1", ["E1"])
    assert p.montant_total_eur == montant
    assert p.prouve_z3 is True and p.alerte_securite is None
    assert 0.5 < p.score_confiance <= 1.0
    assert r["mouvements_en_suspens"] == r["ecritures_non_lettrees"] == []


@pytest.mark.parametrize("ecart", [0.01, -0.01])
def test_un_centime_d_ecart_rejete(ecart):
    m, e = mvt(montant=1200.0), ecr(montant=1200.0 + ecart)
    assert MOTEUR.prouver_lettrage(m, [e]) is False  # refus de Z3 lui-même
    assert MOTEUR.prouver_lettrage(m, [ecr(montant=1200.0)]) is True
    r = lettrer([m], [e])
    assert r["propositions_lettrees"] == []
    assert r["mouvements_en_suspens"] == [m] and r["ecritures_non_lettrees"] == [e]


def test_signes_opposes_rejetes():
    m, e = mvt(montant=500.0), ecr(montant=-500.0, compte="401002")
    assert MOTEUR.prouver_lettrage(m, [e]) is False
    assert paires(lettrer([m], [e])) == {}


@pytest.mark.parametrize(
    ("jour", "lettre"),
    [("2026-04-15", True), ("2026-04-16", False), ("2026-01-15", True), ("2026-01-14", False)],
)
def test_fenetre_de_45_jours_bornes_incluses(jour, lettre):
    m, e = mvt(jour=jour), ecr(jour="2026-03-01")
    assert MOTEUR.prouver_lettrage(m, [e]) is lettre
    assert bool(paires(lettrer([m], [e]))) is lettre


def test_fenetre_parametrable():
    m, e = mvt(jour="2026-03-10"), ecr(jour="2026-03-01")
    assert paires(lettrer([m], [e], fenetre_jours_max=8)) == {}
    assert paires(lettrer([m], [e], fenetre_jours_max=9)) == {"M1": ["E1"]}
    assert paires(lettrer([m], [replace(e, date_piece="2026-03-10")], fenetre_jours_max=0)) == {"M1": ["E1"]}


def test_bruit_binaire_absorbe():
    assert paires(lettrer([mvt(montant=0.1 + 0.2)], [ecr(montant=0.3)])) == {"M1": ["E1"]}


def test_reference_citee_prime_sur_la_date():
    ecritures = [ecr("E1", jour="2026-03-09", ref="FA-2026-001"), ecr("E2", jour="2026-02-01", ref="FA-2026-002")]
    r = lettrer([mvt(libelle="VIR DUPONT FA2026 002")], ecritures)
    assert paires(r) == {"M1": ["E2"]}
    assert r["propositions_lettrees"][0].score_confiance > 0.5


def test_reference_reconnue_en_entier_seulement():
    ecritures = [ecr("E1", jour="2026-03-09", ref="FA-2026-10"), ecr("E2", jour="2026-02-20", ref="FA-2026-1")]
    assert paires(lettrer([mvt(libelle="REGLT FA-2026-10")], ecritures)) == {"M1": ["E1"]}
    assert paires(lettrer([mvt(libelle="REGLT FA-2026-1")], ecritures)) == {"M1": ["E2"]}


def test_iban_confirme_prime_sur_la_date():
    ecritures = [
        ecr("E1", jour="2026-03-09", compte="411001", iban=IBAN_B),
        ecr("E2", jour="2026-02-01", compte="411002", iban=IBAN_A),
    ]
    (p,) = lettrer([mvt(iban=IBAN_A)], ecritures)["propositions_lettrees"]
    assert p.ecritures_ids == ["E2"] and p.alerte_securite is None and p.score_confiance > 0.5


def test_factures_jumelles_score_plafonne():
    r = lettrer([mvt()], [ecr("E1", compte="411001"), ecr("E2", compte="411002")])
    (p,) = r["propositions_lettrees"]
    assert p.score_confiance <= 0.5
    assert len(r["ecritures_non_lettrees"]) == 1


def test_doute_conserve_sur_les_deux_lettrages_interchangeables():
    r = lettrer([mvt("M1"), mvt("M2")], [ecr("E1", compte="411001"), ecr("E2", compte="411002")])
    assert len(r["propositions_lettrees"]) == 2
    assert all(p.score_confiance <= 0.5 for p in r["propositions_lettrees"])


def test_doute_leve_quand_le_rival_est_lettre_avec_certitude():
    r = lettrer(
        [mvt("M1", libelle="FA-2026-E1"), mvt("M2")],
        [ecr("E1", compte="411001"), ecr("E2", compte="411002")],
    )
    assert paires(r) == {"M1": ["E1"], "M2": ["E2"]}
    assert all(p.score_confiance > 0.5 for p in r["propositions_lettrees"])


def test_paiement_en_double_laisse_un_suspens():
    r = lettrer([mvt("M1", -300.0), mvt("M2", -300.0)], [ecr(montant=-300.0, compte="401002")])
    (p,) = r["propositions_lettrees"]
    assert p.score_confiance <= 0.5
    assert len(r["mouvements_en_suspens"]) == 1


def test_libelle_citant_une_autre_facture_plafonne_le_score():
    ecritures = [ecr("E1", 1200.0), ecr("E2", 5000.0, ref="FA-2026-777")]
    (p,) = lettrer([mvt(libelle="ACOMPTE FA-2026-777")], ecritures)["propositions_lettrees"]
    assert p.ecritures_ids == ["E1"] and p.score_confiance <= 0.5


# -- Règlements groupés --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("montants", "compte"),
    [
        ([100.10, 200.20], "411001"),
        ([100.10, 200.20, 300.33], "411001"),
        ([-19.99, -45.5, -0.01], "401002"),
        ([10.0, 20.5, 40.25, 80.13], "411001"),
    ],
)
def test_reglement_groupe(montants, compte):
    ecritures = [ecr(f"E{i}", x, compte=compte) for i, x in enumerate(montants)]
    total = round(sum(montants), 2)
    r = lettrer([mvt(montant=total)], ecritures)
    (p,) = r["propositions_lettrees"]
    assert sorted(p.ecritures_ids) == [e.ecriture_id for e in ecritures]
    assert p.montant_total_eur == total and p.prouve_z3 and p.score_confiance > 0.5
    assert r["mouvements_en_suspens"] == r["ecritures_non_lettrees"] == []


def test_groupe_a_un_centime_rejete():
    m, ecritures = mvt(montant=300.31), [ecr("E1", 100.10), ecr("E2", 200.20)]
    assert MOTEUR.prouver_lettrage(m, ecritures) is False
    assert paires(lettrer([m], ecritures)) == {}


def test_groupe_limite_a_quatre_factures():
    ecritures = [ecr(f"E{i}", 2.0**i) for i in range(5)]
    assert MOTEUR.prouver_lettrage(mvt(montant=31.0), ecritures) is False
    assert paires(lettrer([mvt(montant=31.0)], ecritures)) == {}


def test_groupe_sur_un_seul_compte():
    m, ecritures = mvt(montant=300.0), [ecr("E1", 100.0, compte="411001"), ecr("E2", 200.0, compte="411002")]
    assert MOTEUR.prouver_lettrage(m, ecritures) is False
    assert paires(lettrer([m], ecritures)) == {}


def test_groupe_hors_fenetre_rejete():
    ecritures = [ecr("E1", 100.0), ecr("E2", 200.0, jour="2025-12-01")]
    assert paires(lettrer([mvt(montant=300.0)], ecritures)) == {}


def test_un_pour_un_passe_avant_le_groupe():
    r = lettrer([mvt(montant=300.0)], [ecr("E1", 100.0), ecr("E2", 200.0), ecr("E3", 300.0)])
    assert paires(r) == {"M1": ["E3"]}


def test_groupe_cite_prime_et_ne_se_fait_pas_voler_ses_factures():
    ecritures = [ecr("E1", 100.0, ref="FA-001"), ecr("E2", 200.0, ref="FA-002")]
    mouvements = [
        mvt("M1", 300.0, jour="2026-03-05"),
        mvt("M2", 300.0, jour="2026-03-20", libelle="FA-001 + FA-002"),
    ]
    r = lettrer(mouvements, ecritures)
    assert paires(r) == {"M2": ["E1", "E2"]}
    assert [m.mouvement_id for m in r["mouvements_en_suspens"]] == ["M1"]


def test_groupes_multiples_score_plafonne():
    ecritures = [ecr("E1", 100.0), ecr("E2", 200.0), ecr("E3", 120.0), ecr("E4", 180.0)]
    (p,) = lettrer([mvt(montant=300.0)], ecritures)["propositions_lettrees"]
    assert len(p.ecritures_ids) == 2 and p.score_confiance <= 0.5


# -- IBAN ----------------------------------------------------------------------------------------------------------


def test_alerte_changement_iban():
    r = lettrer([mvt(montant=-9000.0, iban=IBAN_B)], [ecr(montant=-9000.0, compte="401002", iban=IBAN_A)])
    (p,) = r["propositions_lettrees"]
    assert p.alerte_securite == ALERTE_IBAN == "ALERTE_CHANGEMENT_IBAN_EXPERT_REQUIS"
    assert p.prouve_z3 and p.score_confiance <= 0.3


def test_alerte_iban_meme_si_la_facture_est_citee():
    m = mvt(montant=-9000.0, iban=IBAN_B, libelle="VIR FA-2026-E1")
    (p,) = lettrer([m], [ecr(montant=-9000.0, compte="401002", iban=IBAN_A)])["propositions_lettrees"]
    assert p.alerte_securite == ALERTE_IBAN and p.score_confiance <= 0.3


def test_alerte_iban_sur_une_seule_facture_du_groupe():
    ecritures = [
        ecr("E1", -100.0, compte="401002", iban=IBAN_A),
        ecr("E2", -200.0, compte="401002", iban=IBAN_B),
    ]
    (p,) = lettrer([mvt(montant=-300.0, iban=IBAN_A)], ecritures)["propositions_lettrees"]
    assert p.ecritures_ids == ["E1", "E2"] and p.alerte_securite == ALERTE_IBAN


@pytest.mark.parametrize(
    ("banque", "enregistre"),
    [("fr76 3000 6000 0112 3456 7890 189", IBAN_A), (None, IBAN_A), (IBAN_A, None), ("  ", IBAN_A)],
)
def test_pas_d_alerte_si_iban_identique_ou_absent(banque, enregistre):
    (p,) = lettrer([mvt(iban=banque)], [ecr(iban=enregistre)])["propositions_lettrees"]
    assert p.alerte_securite is None


# -- Suspens et données douteuses ----------------------------------------------------------------------------------


def test_suspens_et_non_lettrees():
    mouvements = [mvt("M1", 1200.0), mvt("M2", -12.5, libelle="FRAIS BANCAIRES")]
    ecritures = [ecr("E1", 1200.0), ecr("E2", 77.0)]
    r = lettrer(mouvements, ecritures)
    assert set(r) == {
        "propositions_lettrees",
        "mouvements_en_suspens",
        "ecritures_non_lettrees",
        "empreinte_audit_sha256",
    }
    assert r["mouvements_en_suspens"] == [mouvements[1]]
    assert r["ecritures_non_lettrees"] == [ecritures[1]]


def test_listes_vides():
    r = lettrer([], [])
    assert r["propositions_lettrees"] == r["mouvements_en_suspens"] == r["ecritures_non_lettrees"] == []


@pytest.mark.parametrize("montant", [0.0, float("nan"), float("inf"), 10.005, 1e15, True, "1200"])
def test_montant_inexploitable_jamais_lettre(montant):
    r = lettrer([mvt(montant=montant)], [ecr(montant=montant)])
    assert r["propositions_lettrees"] == []
    assert len(r["mouvements_en_suspens"]) == len(r["ecritures_non_lettrees"]) == 1


@pytest.mark.parametrize("champs", [{"jour": "2026-02-30"}, {"jour": "01/03/2026"}, {"compte": "606100"}])
def test_ecriture_inexploitable_jamais_lettree(champs):
    assert paires(lettrer([mvt()], [ecr(**champs)])) == {}


def test_identifiants_en_double_refuses():
    with pytest.raises(ValueError, match="mouvement_id en double"):
        lettrer([mvt(), mvt()], [])
    with pytest.raises(ValueError, match="ecriture_id en double"):
        lettrer([], [ecr(), ecr()])


@pytest.mark.parametrize("fenetre", [-1, 1.5, True, None])
def test_fenetre_invalide_refusee(fenetre):
    with pytest.raises(ValueError, match="fenetre_jours_max"):
        lettrer([mvt()], [ecr()], fenetre_jours_max=fenetre)


def test_sans_preuve_z3_pas_de_lettrage(monkeypatch):
    monkeypatch.setattr(z3.Solver, "check", lambda *_: z3.unknown)
    r = lettrer([mvt()], [ecr()])
    assert r["propositions_lettrees"] == [] and len(r["mouvements_en_suspens"]) == 1


# -- Empreintes, codes et invariants -------------------------------------------------------------------------------


def lot(graine: int) -> tuple[list[MouvementBancaire], list[EcritureTiers]]:
    alea = random.Random(graine)
    ecritures = [
        ecr(
            f"E{i:02d}",
            alea.choice([1, -1]) * alea.randint(1, 60) / 4,
            jour=f"2026-0{alea.randint(1, 4)}-{alea.randint(10, 28)}",
            compte=alea.choice(["411001", "411002", "401001"]),
            iban=alea.choice([None, IBAN_A, IBAN_B]),
        )
        for i in range(18)
    ]
    mouvements = [
        mvt(
            f"M{i:02d}",
            alea.choice([1, -1]) * alea.randint(1, 160) / 4,
            jour=f"2026-0{alea.randint(1, 4)}-{alea.randint(10, 28)}",
            libelle=f"VIR FA-2026-E{alea.randint(0, 40):02d}",
            iban=alea.choice([None, IBAN_A, IBAN_B]),
        )
        for i in range(10)
    ]
    return mouvements, ecritures


def test_empreinte_stable_et_independante_de_l_ordre():
    mouvements, ecritures = lot(7)
    reference = lettrer(mouvements, ecritures)
    assert reference["propositions_lettrees"]
    assert re.fullmatch(r"[0-9a-f]{64}", reference["empreinte_audit_sha256"])
    for graine in range(5):
        alea = random.Random(graine)
        melange = lettrer(alea.sample(mouvements, len(mouvements)), alea.sample(ecritures, len(ecritures)))
        assert melange == reference


def test_empreinte_sensible_a_chaque_donnee():
    def audit(m, e, **options):
        r = lettrer([m], [e], **options)
        return r["empreinte_audit_sha256"], r["propositions_lettrees"][0].empreinte_sha256

    m, e = mvt(iban=IBAN_A), ecr(iban=IBAN_A)
    variantes = [
        audit(m, e),
        audit(m, e, fenetre_jours_max=44),
        audit(replace(m, libelle_banque="AUTRE"), e),
        audit(replace(m, iban_tiers=IBAN_B), e),
        audit(m, replace(e, compte_tiers="411009")),
        audit(m, replace(e, reference_facture="FA-9")),
        audit(replace(m, montant_eur=1200.01), replace(e, montant_solde_eur=1200.01)),
    ]
    assert len({a for a, _ in variantes}) == len({p for _, p in variantes}) == len(variantes)


def test_empreinte_golden():
    r = lettrer([mvt(iban=IBAN_A)], [ecr(iban=IBAN_A)])
    assert r["empreinte_audit_sha256"] == "8d5a9bc6d8f1cc438fc8c60a03a583b71f130ce4bf400f7f0045adea24a4becc"


def test_codes_lettrage():
    assert [rb._code_lettrage(i) for i in (0, 1, 25, 26, 675, 676)] == ["AA", "AB", "AZ", "BA", "ZZ", "AAA"]
    mouvements = [mvt(f"M{i:02d}", 10.0 + i) for i in range(28)]
    r = lettrer(mouvements, [ecr(f"E{i:02d}", 10.0 + i) for i in range(28)])
    codes = [p.code_lettrage for p in r["propositions_lettrees"]]
    assert len(set(codes)) == 28 and codes[0] == "AA" and codes[-1] == "BB"


@pytest.mark.parametrize("graine", range(25))
def test_invariants_sur_lots_aleatoires(graine):
    mouvements, ecritures = lot(graine)
    r = lettrer(mouvements, ecritures)
    par_m = {m.mouvement_id: m for m in mouvements}
    par_e = {e.ecriture_id: e for e in ecritures}
    utilisees = [i for p in r["propositions_lettrees"] for i in p.ecritures_ids]
    assert len(utilisees) == len(set(utilisees))
    assert sorted(utilisees + [e.ecriture_id for e in r["ecritures_non_lettrees"]]) == sorted(par_e)
    suspens = [m.mouvement_id for m in r["mouvements_en_suspens"]]
    assert sorted(list(paires(r)) + suspens) == sorted(par_m)
    for p in r["propositions_lettrees"]:
        m, groupe = par_m[p.mouvement_id], [par_e[i] for i in p.ecritures_ids]
        assert sum(e.montant_solde_eur for e in groupe) == m.montant_eur == p.montant_total_eur
        assert MOTEUR.prouver_lettrage(m, groupe)
        diverge = any(m.iban_tiers and e.iban_enregistre and m.iban_tiers != e.iban_enregistre for e in groupe)
        assert (p.alerte_securite == ALERTE_IBAN) is diverge
    # Rien n'est oublié : aucun suspens n'a de solution parmi les écritures restées ouvertes.
    for m in r["mouvements_en_suspens"]:
        for taille in range(1, 5):
            for groupe in combinations(r["ecritures_non_lettrees"], taille):
                if sum(e.montant_solde_eur for e in groupe) == m.montant_eur:
                    assert not MOTEUR.prouver_lettrage(m, list(groupe))


def test_recherche_de_sommes_contre_enumeration():
    alea = random.Random(123)
    for _ in range(300):
        valeurs = [alea.randint(1, 30) for _ in range(alea.randint(2, 9))]
        cible = alea.randint(2, 80)
        attendu = []
        for taille in (2, 3, 4):
            exactes = [c for c in combinations(range(len(valeurs)), taille) if sum(valeurs[i] for i in c) == cible]
            attendu += exactes[:2]
        assert rb._sommes_exactes(cible, valeurs) == attendu


def test_appels_paralleles_identiques():
    lots = [lot(g) for g in range(8)]
    attendu = [lettrer(*x) for x in lots]
    with ThreadPoolExecutor(4) as pool:
        assert list(pool.map(lambda x: lettrer(*x), lots)) == attendu
