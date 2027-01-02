"""Graphe d'actions exactes (étape 141) : remèdes admis, preuves exigées, cinq propriétés prouvées par Z3 et contre-éprouvées."""

from __future__ import annotations

import random
from concurrent.futures import ThreadPoolExecutor

import pytest

from src import graphe_actions_exactes_z3 as ga
from src.graphe_actions_exactes_z3 import (
    BROUILLARD,
    CATALOGUE,
    ECRITURE,
    JUSTIFICATION,
    JUSTIFIE,
    PIECE,
    PROPRIETES,
    PROUVE,
    REFUTE,
    SUPPRESSION,
    VALIDEE,
    ErreurGraphe,
    contre_epreuve,
    exiger,
    nature,
    prouver,
    remede,
    remedes_admissibles,
)

COMPTA = CATALOGUE["comptabilite"]
DOUBLON, ECART, MANQUANTE, ANOMALIE = (
    COMPTA[c] for c in ("DOUBLON", "ECART_RAPPROCHEMENT", "PIECE_MANQUANTE", "ANOMALIE")
)
ETAT = {"etat_ecriture": (BROUILLARD, VALIDEE)}
JUSTIFIER = remede(JUSTIFICATION, "Justifier", preuves=("commentaire",), issue=JUSTIFIE)


def codes(remedes) -> list[str]:
    return [r.code for r in remedes]


# --- Le catalogue ------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("domaine", "code"), [(d, c) for d, natures in CATALOGUE.items() for c in natures])
def test_chaque_nature_du_catalogue_est_prouvee_et_contre_eprouvee(domaine, code):
    n = CATALOGUE[domaine][code]
    preuve = prouver(n)
    assert preuve.verdict == PROUVE and not preuve.contre_exemples
    assert preuve.proprietes == dict.fromkeys(PROPRIETES, PROUVE)
    assert contre_epreuve(n) == dict.fromkeys(PROPRIETES, True)
    assert preuve.contextes == len(list(ga.contextes(n))) and preuve.requetes >= 1


def test_un_doublon_propose_trois_reponses_et_l_etat_de_l_ecriture_tranche():
    assert codes(remedes_admissibles(DOUBLON)) == [SUPPRESSION, ECRITURE, JUSTIFICATION]
    assert codes(remedes_admissibles(DOUBLON, {"etat_ecriture": BROUILLARD})) == [SUPPRESSION, JUSTIFICATION]
    assert codes(remedes_admissibles(DOUBLON, {"etat_ecriture": VALIDEE})) == [ECRITURE, JUSTIFICATION]
    assert [r.libelle for r in DOUBLON.remedes] == [
        "Doublon supprimé en brouillard (Quadra)",
        "Contre-passé (écriture validée)",
        "Justifier / Maintenir en l'état",
    ]


def test_un_doublon_supprime_en_brouillard_ne_demande_aucune_piece():
    r = exiger(DOUBLON, SUPPRESSION, {"ecriture_corrective": "", "piece": "", "commentaire": ""})
    assert r.preuves == frozenset() and r.effet == ga.ANOMALIE_LEVEE
    assert exiger(DOUBLON, SUPPRESSION, ["commentaire"]).code == SUPPRESSION
    with pytest.raises(ErreurGraphe, match="ne laisse pas de piece") as refus:
        exiger(DOUBLON, SUPPRESSION, {"piece": "FA-12"})
    assert refus.value.en_trop == ("piece",) and refus.value.manquantes == ()


def test_une_contre_passation_demande_l_ecriture_et_la_piece():
    assert exiger(DOUBLON, ECRITURE, {"ecriture_corrective": "OD-12", "piece": "AV-3"}).effet == ga.ECRITURE_RETROUVEE
    with pytest.raises(ErreurGraphe, match="piece à fournir") as refus:
        exiger(DOUBLON, ECRITURE, {"ecriture_corrective": "OD-12", "piece": ""})
    assert refus.value.manquantes == ("piece",)
    with pytest.raises(ErreurGraphe, match="ecriture_corrective, piece à fournir"):
        exiger(ANOMALIE, ECRITURE, ())


def test_une_ecriture_validee_ne_se_supprime_pas_et_une_justification_se_commente():
    with pytest.raises(ErreurGraphe, match="n'est pas admis dans ce contexte"):
        exiger(DOUBLON, SUPPRESSION, (), {"etat_ecriture": VALIDEE})
    with pytest.raises(ErreurGraphe, match="commentaire à fournir"):
        exiger(DOUBLON, JUSTIFICATION, {"commentaire": ""})
    with pytest.raises(ErreurGraphe, match="ne laisse pas de piece"):
        exiger(DOUBLON, JUSTIFICATION, ["commentaire", "piece"])
    with pytest.raises(ErreurGraphe, match="remède « EFFACER » inconnu. Admis : SUPPRESSION_BROUILLARD"):
        exiger(DOUBLON, "EFFACER", ())
    with pytest.raises(ErreurGraphe, match="contexte « etat_ecriture = LETTREE » inconnu"):
        remedes_admissibles(DOUBLON, {"etat_ecriture": "LETTREE"})


def test_une_piece_manquante_ne_se_corrige_par_aucune_ecriture():
    assert codes(remedes_admissibles(MANQUANTE)) == [PIECE, JUSTIFICATION]
    assert codes(remedes_admissibles(MANQUANTE, {"piece_obtenue": "NON"})) == [JUSTIFICATION]
    assert exiger(MANQUANTE, PIECE, {"piece": "RELEVE-12"}).effet == ga.CONTROLE_EXECUTE
    for interdit in (ECRITURE, SUPPRESSION):
        with pytest.raises(ErreurGraphe, match="inconnu"):
            exiger(MANQUANTE, interdit, ())
    with pytest.raises(ErreurGraphe, match="ne laisse pas de ecriture_corrective"):
        exiger(MANQUANTE, PIECE, {"piece": "RELEVE-12", "ecriture_corrective": "OD-1"})


def test_un_ecart_de_rapprochement_distingue_doublon_ecriture_absente_et_decalage():
    assert codes(remedes_admissibles(ECART)) == [SUPPRESSION, ECRITURE, ga.ECRITURE_MANQUANTE, JUSTIFICATION]
    assert [r.libelle for r in remedes_admissibles(ECART)] == [
        "Doublon supprimé en brouillard (Quadra)",
        "Contre-passé (écriture validée)",
        "Écriture manquante comptabilisée",
        "Justifier / Maintenir en l'état",
    ]
    assert codes(remedes_admissibles(ECART, {"cause": "DECALAGE"})) == [JUSTIFICATION]
    assert codes(remedes_admissibles(ECART, {"cause": "ECRITURE_ABSENTE"})) == [ga.ECRITURE_MANQUANTE, JUSTIFICATION]
    assert codes(remedes_admissibles(ECART, {"cause": "DOUBLON", "etat_ecriture": VALIDEE})) == [
        ECRITURE,
        JUSTIFICATION,
    ]
    assert codes(remedes_admissibles(ECART, {"cause": "DOUBLON", "etat_ecriture": BROUILLARD})) == [
        SUPPRESSION,
        JUSTIFICATION,
    ]
    assert codes(remedes_admissibles(ANOMALIE)) == [ECRITURE, JUSTIFICATION]


def test_choisir_un_remede_declare_l_etat_de_l_ecriture():
    assert ga.declare(DOUBLON, ga.trouver(DOUBLON, SUPPRESSION)) == {"etat_ecriture": BROUILLARD}
    assert ga.declare(DOUBLON, ga.trouver(DOUBLON, ECRITURE)) == {"etat_ecriture": VALIDEE}
    assert ga.declare(DOUBLON, ga.trouver(DOUBLON, JUSTIFICATION)) == {}
    assert ga.declare(ECART, ga.trouver(ECART, SUPPRESSION)) == {"cause": "DOUBLON", "etat_ecriture": BROUILLARD}
    assert ga.declare(ECART, ga.trouver(ECART, ECRITURE)) == {"cause": "DOUBLON", "etat_ecriture": VALIDEE}
    assert ga.declare(ECART, ga.trouver(ECART, ga.ECRITURE_MANQUANTE)) == {"cause": "ECRITURE_ABSENTE"}
    assert ga.declare(ANOMALIE, ga.trouver(ANOMALIE, ECRITURE)) == {}


# --- Chaque propriété se réfute, avec son contre-exemple ---------------------------------------------------------------------


def _refutee(n, propriete: str) -> dict:
    preuve = prouver(n)
    assert preuve.verdict == REFUTE and preuve.proprietes[propriete] == REFUTE
    assert contre_epreuve(n)[propriete] is False
    return next(e for e in preuve.contre_exemples if e["propriete"] == propriete)


def test_l_ancienne_regle_qui_exige_une_piece_pour_une_suppression_est_refutee():
    """« Corrigé » exigeait écriture corrective et pièce, même pour un doublon supprimé en brouillard : rien ne les laisse."""
    ancienne = nature(
        "DOUBLON",
        "Doublon",
        (
            remede(
                SUPPRESSION,
                "Supprimé en brouillard",
                si=({"etat_ecriture": BROUILLARD},),
                preuves=("ecriture_corrective", "piece"),
                laisse=(),
            ),
            remede(
                ECRITURE, "Contre-passé", si=({"etat_ecriture": VALIDEE},), preuves=("ecriture_corrective", "piece")
            ),
            JUSTIFIER,
        ),
        variables=ETAT,
    )
    echec = _refutee(ancienne, "PREUVES_POSSIBLES")
    assert echec["remede"] == SUPPRESSION and echec["contexte"] == {"etat_ecriture": BROUILLARD}
    assert "exigée, alors que rien ne la laisse ni ne la fournit" in echec["detail"]
    assert [p for p, v in prouver(ancienne).proprietes.items() if v == REFUTE] == ["PREUVES_POSSIBLES"]


def test_couverture_refutee_quand_un_contexte_reste_sans_remede():
    n = nature(
        "N",
        "N",
        (remede(ECRITURE, "Contre-passé", si=({"etat_ecriture": VALIDEE},), preuves=("piece",)),),
        variables=ETAT,
    )
    assert _refutee(n, "COUVERTURE")["contexte"] == {"etat_ecriture": BROUILLARD}


def test_interdit_refute_quand_une_ecriture_validee_peut_etre_supprimee():
    n = nature(
        "N",
        "N",
        (remede(SUPPRESSION, "Supprimé", effet=ga.ANOMALIE_LEVEE), JUSTIFIER),
        variables=ETAT,
        interdits=((SUPPRESSION, {"etat_ecriture": VALIDEE}),),
    )
    echec = _refutee(n, "INTERDITS")
    assert echec["remede"] == SUPPRESSION and echec["contexte"] == {"etat_ecriture": VALIDEE}


def test_exclusivite_refutee_quand_deux_remedes_correctifs_sont_admis_ensemble():
    n = nature(
        "N",
        "N",
        (
            remede(SUPPRESSION, "Supprimé", effet=ga.ANOMALIE_LEVEE),
            remede(ECRITURE, "Contre-passé", si=({"etat_ecriture": VALIDEE},), preuves=("piece",)),
            JUSTIFIER,
        ),
        variables=ETAT,
    )
    echec = _refutee(n, "EXCLUSIVITE")
    assert echec["remede"] == f"{SUPPRESSION}+{ECRITURE}" and echec["contexte"] == {"etat_ecriture": VALIDEE}


def test_trace_refutee_quand_un_remede_ne_laisse_ni_preuve_ni_effet():
    n = nature(
        "N",
        "N",
        (remede(SUPPRESSION, "Supprimé sur parole", si=({"etat_ecriture": BROUILLARD},)), JUSTIFIER),
        variables=ETAT,
    )
    echec = _refutee(n, "TRACE")
    assert echec["remede"] == SUPPRESSION and echec["contexte"] == {"etat_ecriture": BROUILLARD}


def test_une_preuve_fournie_par_le_contexte_n_est_exigible_que_la_ou_elle_existe():
    """La pièce n'existe que si elle a été obtenue : l'exiger sans cette garde est réfuté, avec le contexte où elle manque."""
    n = nature(
        "N",
        "N",
        (remede(PIECE, "Pièce déposée", preuves=("piece",), laisse=()), JUSTIFIER),
        variables={"piece_obtenue": ("OUI", "NON")},
        fournies={"piece": ({"piece_obtenue": "OUI"},)},
    )
    assert _refutee(n, "PREUVES_POSSIBLES")["contexte"] == {"piece_obtenue": "NON"}


def _nature_au_hasard(rng: random.Random, rang: int):
    variables = {f"v{i}": tuple(f"a{j}" for j in range(rng.randint(2, 3))) for i in range(rng.randint(1, 3))}

    def clause() -> dict:
        choisies = rng.sample(sorted(variables), rng.randint(1, len(variables)))
        return {v: rng.sample(variables[v], rng.randint(1, len(variables[v]) - 1)) for v in choisies}

    preuves = ("piece", "ecriture", "commentaire")
    remedes = []
    for i in range(rng.randint(1, 4)):
        exigees = rng.sample(preuves, rng.randint(0, 2))
        remedes.append(
            remede(
                f"R{i}",
                f"Remède {i}",
                si=[clause() for _ in range(rng.randint(0, 2))],
                preuves=exigees,
                laisse=rng.sample(exigees, rng.randint(0, len(exigees))),
                effet=rng.choice((ga.AUCUN, ga.ANOMALIE_LEVEE)),
                issue=rng.choice((ga.CORRIGE, ga.CORRIGE, JUSTIFIE)),
            )
        )
    interdits = [(rng.choice(remedes).code, clause()) for _ in range(rng.randint(0, 2))]
    fournies = {p: [clause() for _ in range(rng.randint(1, 2))] for p in rng.sample(preuves, rng.randint(0, 2))}
    return nature(
        f"HASARD{rang}",
        "Nature tirée au hasard",
        remedes,
        variables=variables,
        interdits=interdits,
        fournies=fournies,
    )


def test_z3_et_l_enumeration_rendent_le_meme_verdict_sur_300_graphes_tires_au_hasard():
    rng, refutees = random.Random(141), dict.fromkeys(PROPRIETES, 0)
    for rang in range(300):
        n = _nature_au_hasard(rng, rang)
        preuve, enumeration = prouver(n), contre_epreuve(n)
        assert {p: v == PROUVE for p, v in preuve.proprietes.items()} == enumeration, ga.definition(n)
        for echec in preuve.contre_exemples:
            assert set(echec["contexte"]) == set(n.variables)
            if echec["propriete"] == "COUVERTURE":
                assert not any(ga._garde(r, echec["contexte"]) for r in n.remedes)
            elif echec["propriete"] in ("INTERDITS", "TRACE", "PREUVES_POSSIBLES"):
                assert ga._garde(ga.trouver(n, echec["remede"]), echec["contexte"])
        for p, tient in enumeration.items():
            refutees[p] += not tient
    assert all(nombre >= 20 for nombre in refutees.values()), refutees  # chaque propriété a bien été mise en défaut


# --- Définitions refusées, sceaux et fils ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("construire", "motif"),
    [
        (lambda: nature("N", "N", ()), "au moins un remède"),
        (lambda: nature("N", "N", (JUSTIFIER, JUSTIFIER)), "codes tous différents"),
        (lambda: nature("N", "N", (JUSTIFIER,), variables={"etat": ()}), "doit avoir des valeurs"),
        (lambda: nature("N", "N", (JUSTIFIER,), variables={"etat": ("A", "A")}), "toutes différentes"),
        (
            lambda: nature("N", "N", (remede("R", "R", si=({"inconnue": "A"},), preuves=("p",)),), variables=ETAT),
            "hors des valeurs déclarées",
        ),
        (
            lambda: nature(
                "N", "N", (remede("R", "R", si=({"etat_ecriture": "LETTREE"},), preuves=("p",)),), variables=ETAT
            ),
            "hors des valeurs",
        ),
        (
            lambda: nature(
                "N", "N", (JUSTIFIER,), variables=ETAT, interdits=(("ABSENT", {"etat_ecriture": VALIDEE}),)
            ),
            "remède inconnu",
        ),
        (lambda: nature("N", "N", (remede("R", "R", preuves=("p",), facultatives=("p",)),)), "mal défini"),
        (lambda: nature("N", "N", (remede("R", "R", preuves=("p",), issue="CLOS"),)), "mal défini"),
        (
            lambda: nature("N", "N", (JUSTIFIER,), variables={f"v{i}": ("a", "b", "c", "d") for i in range(9)}),
            "au-delà des 65536 admis",
        ),
    ],
)
def test_une_definition_incoherente_est_refusee(construire, motif):
    with pytest.raises(ErreurGraphe, match=motif):
        construire()


def test_la_preuve_est_gardee_et_son_empreinte_suit_la_definition():
    assert prouver(DOUBLON) is prouver(DOUBLON)
    autre = DOUBLON._replace(libelle="Écriture en double")
    assert prouver(autre).empreinte != prouver(DOUBLON).empreinte and prouver(autre).verdict == PROUVE
    assert len(prouver(DOUBLON).empreinte) == 64 and ga._sceau({"b": 1, "a": "é"}) == ga._sceau({"a": "é", "b": 1})
    assert ga._tient({"etat_ecriture": frozenset({BROUILLARD})}, {"etat_ecriture": BROUILLARD})
    assert not ga._tient({"etat_ecriture": frozenset({VALIDEE})}, {"etat_ecriture": BROUILLARD})


def test_le_certificat_d_un_domaine_est_scelle_et_verifiable():
    certificat = ga.certifier("comptabilite")
    assert (
        certificat["verdict"] == PROUVE
        and set(certificat["natures"]) == set(COMPTA)
        and certificat["version"] == ga.VERSION
    )
    assert certificat["sceau"] == ga._sceau({k: v for k, v in certificat.items() if k != "sceau"})
    assert ga.certifier("comptabilite")["sceau"] == certificat["sceau"] != ga.certifier("depot")["sceau"]
    fautif = {"N": nature("N", "N", (remede("R", "R"),))}
    assert ga.certifier(fautif)["verdict"] == REFUTE
    with pytest.raises(ErreurGraphe, match="Domaine « paie » inconnu. Connus : comptabilite, depot"):
        ga.certifier("paie")


def test_un_commit_publie_ne_se_reecrit_pas():
    commit = CATALOGUE["depot"]["COMMIT_ERRONE"]
    assert codes(remedes_admissibles(commit, {"etat_commit": "PUBLIE"})) == ["COMMIT_INVERSE", JUSTIFICATION]
    assert codes(remedes_admissibles(commit, {"etat_commit": "LOCAL"})) == ["REECRITURE_LOCALE", JUSTIFICATION]
    with pytest.raises(ErreurGraphe, match="n'est pas admis"):
        exiger(commit, "REECRITURE_LOCALE", (), {"etat_commit": "PUBLIE"})


def test_les_preuves_demandees_par_plusieurs_fils_sont_les_memes():
    natures = [_nature_au_hasard(random.Random(1410 + i), 1000 + i) for i in range(24)]
    with ThreadPoolExecutor(max_workers=4) as fils:
        ensemble = list(fils.map(prouver, natures * 2))
    assert (
        [p.empreinte for p in ensemble[:24]]
        == [p.empreinte for p in ensemble[24:]]
        == [prouver(n).empreinte for n in natures]
    )


def test_la_commande_affiche_le_catalogue_et_ses_preuves(capsys):
    assert ga.main([]) == 0
    sortie = capsys.readouterr().out
    assert "comptabilite : PROUVE_Z3" in sortie and "depot : PROUVE_Z3" in sortie
    assert "Doublon supprimé en brouillard (Quadra) : preuves aucune, effet ANOMALIE_LEVEE" in sortie
    assert "Contre-passé (écriture validée) : preuves ['ecriture_corrective', 'piece']" in sortie
