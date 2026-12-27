"""Écuries d'Augias (v1.55, étape 66) : doublons et quasi-doublons, version gardée, périmés, pollués et orphelines,
protection des connaissances critiques, preuve Z3, rétention, quarantaine réversible, journal chaîné, charge et outil
MCP. Les oracles (recherche naïve, critères de fusion, index refait à froid) sont écrits sans passer par le module."""

from __future__ import annotations

import asyncio
import json
import math
import os
import random
import re
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from src import augias_hygiene_memoire as au

RACINE = Path(__file__).resolve().parents[1]
T = "2026-01-15T12:00:00+00:00"
PHRASE = "Le contrat de maintenance Durand court jusqu'au 31 mars pour 1 200 € par mois"


def _e(ident: str, texte: str = PHRASE, jour: str | None = "2025-06-01", **champs) -> dict:
    return {"id": ident, "texte": texte, **({"horodatage_iso": jour} if jour else {}), **champs}


def _plan(entrees: list, **options) -> au.PlanPurge:
    return au.EcuriesAugias(entrees).planifier(au.Options.lire({"instant_reference_iso": T, **options}))


def _motifs(plan: au.PlanPurge) -> dict:
    return {d.id: (d.motif, d.vers) if d.vers else d.motif for d in plan.decisions}


def _apres(entrees: list, **options) -> tuple:
    ecuries = au.EcuriesAugias(entrees)
    plan = ecuries.planifier(au.Options.lire({"instant_reference_iso": T, **options}))
    ecuries.appliquer(plan)
    return ecuries, plan


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


@pytest.fixture
def depot(tmp_path, monkeypatch):
    monkeypatch.setenv(au.VARIABLE_DOSSIER, str(tmp_path / "memoire"))
    return tmp_path / "memoire"


# ------------------------------------------------------------------------------------------- lecture d'une entrée
@pytest.mark.parametrize(
    ("champs", "message"),
    [
        ({"critiqe": True}, "champ inconnu 'critiqe'"),
        ({"critique": "true"}, "critique : true ou false"),
        ({"critique": 1}, "critique : true ou false"),
        ({"ancre": None}, "ancre : true ou false"),
        ({"type": "Contrainte"}, "type : fait, contrainte"),
        ({"type": "constraint"}, "type : fait, contrainte"),
        ({"horodatage_iso": "hier"}, "horodatage_iso : date ISO"),
        ({"horodatage_iso": 12}, "horodatage_iso : date ISO"),
        ({"expire_le_iso": "2025-13-01"}, "expire_le_iso : date ISO"),
        ({"ttl_jours": -1}, "ttl_jours : nombre"),
        ({"ttl_jours": True}, "ttl_jours : nombre"),
        ({"score_confiance": math.nan}, "score_confiance : nombre"),
        ({"niveau_autorite": 6}, "niveau_autorite : entier"),
        ({"sources": "contrat"}, "sources : liste"),
        ({"sources": [""]}, "sources : chaîne"),
        ({"alias": ["x"]}, "propre alias"),
        ({"meta": []}, "meta : objet"),
        ({"texte": 5}, "texte : chaîne"),
        ({"texte": "a" * 20_001}, "texte : chaîne"),
        ({"espace": " a"}, "espace"),
        ({"meta": {"n": math.inf}}, "non représentable"),
    ],
)
def test_entree_refusee_avec_son_rang(champs, message):
    with pytest.raises(au.ErreurAugias, match=f"entrée 2 : .*{re.escape(message)}"):
        au.lire_base([_e("a"), {**_e("x"), **champs}])


@pytest.mark.parametrize(
    "entrees",
    [[_e("a"), _e("a", "autre")], [_e("a"), _e("b", alias=["a"])], [_e("a", alias=["z"]), _e("b", alias=["z"])]],
)
def test_identifiant_en_double_refuse(entrees):
    with pytest.raises(au.ErreurAugias, match="porté deux fois"):
        au.EcuriesAugias(entrees)


def test_ajout_refuse_en_entier_ou_pas_du_tout():
    ecuries = au.EcuriesAugias([_e("a")])
    avant = ecuries.empreinte()
    for lot in ([_e("b", "neuf"), _e("a")], [_e("b", "neuf"), {"id": "c"}]):
        with pytest.raises(au.ErreurAugias):
            ecuries.ajouter(lot)
    assert ecuries.empreinte() == avant and len(ecuries) == 1 and "b" not in ecuries


def test_json_ambigu_refuse():
    with pytest.raises(au.ErreurAugias, match="deux fois"):
        au.purger_ecuries_augias('[{"id": "a", "texte": "x", "critique": true, "critique": false}]')
    with pytest.raises(au.ErreurAugias, match="NaN"):
        au.purger_ecuries_augias('[{"id": "a", "texte": "x", "score_confiance": NaN}]')
    with pytest.raises(au.ErreurAugias, match="liste d'entrées"):
        au.purger_ecuries_augias({"base": []})


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"horizon": 3}, "'horizon' inconnu"),
        ({"seuil_jaccard": 0.2}, "seuil_jaccard : nombre de 0.6 à 1"),
        ({"top_k": 0}, "top_k : entier"),
        ({"suppressions": "a"}, "suppressions : liste"),
        ({"suppressions": ["absent"]}, "'absent' n'est pas une entrée"),
        ({"requetes_controle": [3]}, "requetes_controle"),
        ({"requetes_controle": [{"requete": "x", "attendus": ["absent"]}]}, "'absent' n'est pas une entrée"),
        ({"fusion_par_inclusion": "non"}, "true ou false"),
        ({"instant_reference_iso": "demain"}, "date ISO"),
        ("[]", "objet"),
    ],
)
def test_options_refusees(options, message):
    with pytest.raises(au.ErreurAugias, match=message):
        au.EcuriesAugias([_e("a")]).planifier(au.Options.lire(options))


# --------------------------------------------------------------------------------------------- doublons
@pytest.mark.parametrize(
    ("texte", "motif"),
    [
        (PHRASE, au.DOUBLON_EXACT),
        (PHRASE.replace("'", "’").replace(" ", "\u00a0 "), au.DOUBLON_EXACT),
        (PHRASE.replace("Durand", "Du\u00adrand"), au.DOUBLON_EXACT),
        (PHRASE.upper().replace("AU", "au"), au.QUASI_DOUBLON),
        (PHRASE + ".", au.QUASI_DOUBLON),
        (PHRASE.replace("Le contrat", "contrat"), au.QUASI_DOUBLON),
        ("Rappel : " + PHRASE, au.QUASI_DOUBLON),
        (f"« {PHRASE} » !", au.QUASI_DOUBLON),
        (f"**{PHRASE}**", au.QUASI_DOUBLON),
    ],
)
def test_doublon_et_quasi_doublon(texte, motif):
    texte = texte.replace("LE ", "Le ")
    assert _motifs(_plan([_e("vieux", texte, "2025-01-01"), _e("neuf")])) == {"vieux": (motif, "neuf")}


def test_accents_oublies():
    assert _motifs(
        _plan(
            [
                _e("a", "La reunion budgetaire est fixee a Besancon", "2025-01-01"),
                _e("b", "La réunion budgétaire est fixée à Besançon"),
            ]
        )
    ) == {"a": (au.QUASI_DOUBLON, "b")}


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("Le taux de TVA applicable est de 10 %", "Le taux de TVA applicable est de 20 %"),
        ("Le seuil est fixé à 10,5 points", "Le seuil est fixé à 105 points"),
        ("La surface vaut 10² mètres", "La surface vaut 102 mètres"),
        ("Puissance installée de 5 MW", "Puissance installée de 5 mW"),
        ("Écart constaté de -5 % sur l'année", "Écart constaté de 5 % sur l'année"),
        ("Écart constaté : − 5 % sur l'année", "Écart constaté : 5 % sur l'année"),
        ("La remise vaut .5 point", "La remise vaut 5 point"),
        ("Le loyer mensuel est de 900 €", "Le loyer mensuel est de 900 $"),
        ("Le client Durand paie toujours à échéance", "Le client Durand ne paie pas toujours à échéance"),
        ("Le client Durand est exonéré de frais", "Le client Durand est exonéré de frais ?"),
        ("Durand rembourse Martin avant la fin du mois", "Martin rembourse Durand avant la fin du mois"),
        ("Virement de Durand à Martin validé hier", "Virement à Durand de Martin validé hier"),
        ("Le client Durand a validé le devis", "Le client Martin a validé le devis"),
        ("La prescription de la créance est acquise", "La proscription de la créance est acquise"),
        ("Le service est écrit en C++ depuis 2019", "Le service est écrit en C# depuis 2019"),
        ("Seuil d'alerte : débit > 40 l/s", "Seuil d'alerte : débit < 40 l/s"),
        ("Calculer 2 * 30 jours de préavis", "Calculer 2 30 jours de préavis"),
        ("Échéance au 2025-03-01 pour le bail", "Échéance au 2025-01-03 pour le bail"),
        ("✅ sauvegarde nocturne du serveur", "❌ sauvegarde nocturne du serveur"),
        ("Le contrat Durand est résilié depuis mai", "Le contrat Durand est presque résilié depuis mai"),
    ],
)
def test_presque_pareils_jamais_fusionnes(a, b):
    for textes in ((a, b), (b, a)):
        plan = _plan([_e("x", textes[0], "2025-01-01"), _e("y", textes[1])])
        assert plan.decisions == () and plan.statut == au.RIEN_A_PURGER


@pytest.mark.parametrize(
    "champs",
    [{"espace": "client-b"}, {"type": "procedure"}, {"cle_sujet": "loyer"}, {"type": "contrainte", "active": False}],
)
def test_portees_etanches(champs):
    assert _plan([_e("a"), _e("b", **champs)]).decisions == ()


def test_deux_episodes_de_dates_differentes_restent():
    appel = "Durand a appelé au sujet de la facture"
    lot = [
        _e("a", appel, "2025-03-03", type="episode"),
        _e("b", appel, "2025-04-07", type="episode"),
        _e("c", appel, "2025-04-07", type="episode"),
    ]
    assert _motifs(_plan(lot)) == {"b": (au.DOUBLON_EXACT, "c")}


def test_la_plus_recente_puis_la_mieux_sourcee_reste():
    lot = [
        _e("neuve", jour="2025-09-01"),
        _e("vieille", jour="2024-09-01", sources=["bail", "avenant"]),
        _e("sans-date", jour=None, sources=["mail"]),
    ]
    for ordre in (lot, lot[::-1], [lot[1], lot[2], lot[0]]):
        ecuries, _ = _apres(ordre)
        (gardee,) = ecuries.entrees()
        assert gardee["id"] == "neuve" and gardee["horodatage_iso"] == "2025-09-01"
        assert sorted(gardee["sources"]) == ["avenant", "bail", "mail"] and set(gardee["alias"]) == {
            "vieille",
            "sans-date",
        }
    memes = [_e("nue"), _e("sourcee", sources=["bail"]), _e("loi", niveau_autorite=5)]
    assert {d.vers for d in _plan(memes).decisions} == {"loi"}
    assert {d.vers for d in _plan(memes[:2][::-1]).decisions} == {"sourcee"}


def test_une_date_future_ne_gagne_pas():
    plan = _plan([_e("futur", jour="2031-01-01"), _e("present", jour="2025-12-01")])
    assert _motifs(plan) == {"futur": (au.DOUBLON_EXACT, "present")}
    assert plan.modifiees["present"].entree["horodatage_iso"] == "2025-12-01"
    assert _plan([_e("futur", jour="2031-01-01")]).signalements == (("futur", au.HORODATAGE_FUTUR),)


def test_la_fusion_garde_l_echeance_la_plus_lointaine():
    ecuries, _ = _apres([_e("a", ttl_jours=400), _e("b", jour="2025-07-01", ttl_jours=250)])
    (gardee,) = ecuries.entrees()
    assert gardee["id"] == "b" and "ttl_jours" not in gardee and gardee["expire_le_iso"].startswith("2026-07-06")
    ecuries, _ = _apres([_e("a"), _e("b", jour="2025-07-01", ttl_jours=250)])
    assert "ttl_jours" not in ecuries.entrees()[0] and "expire_le_iso" not in ecuries.entrees()[0]


def test_entree_repetee_trois_mille_fois():
    ecuries, plan = _apres([_e(f"r{i}", "Battement de cœur du service", jour=None) for i in range(3_000)])
    assert len(ecuries) == 1 and len(plan.decisions) == 2_999 and ecuries.entrees()[0]["id"] == "r2999"
    assert ecuries.lire("r17") is ecuries.entrees()[0]
    assert len(ecuries.entrees()[0]["alias"]) == 2_999


def test_alias_reste_lisible_de_purge_en_purge():
    ecuries, _ = _apres([_e("a", jour="2025-01-01"), _e("b")])
    ecuries.ajouter([_e("c", jour="2025-08-01"), _e("d", "Dérivé du contrat", dependances=["a"])])
    plan = ecuries.planifier(au.Options.lire({"instant_reference_iso": T}))
    ecuries.appliquer(plan)
    assert [e["id"] for e in ecuries.entrees()] == ["c", "d"] and ecuries.lire("a") is ecuries.lire(
        "b"
    ) is ecuries.lire("c")
    with pytest.raises(au.ErreurAugias, match="'a' porté deux fois"):
        ecuries.ajouter([_e("a", "retour")])


# --------------------------------------------------------------------------------------- versions enrichies
COURTE = "Le fournisseur Durand livre les pièces détachées chaque lundi matin"
LONGUE = "Le fournisseur Durand livre les pièces détachées chaque lundi matin à Besançon".replace(
    "Besançon", "l'atelier"
)


def test_version_enrichie_absorbe_l_ancienne_sans_prendre_ses_sources():
    ecuries, plan = _apres(
        [
            _e("a", COURTE, "2025-01-01"),
            _e("b", LONGUE, "2025-05-01", sources=["mail"]),
            _e("a2", COURTE, "2025-02-01"),
        ]
    )
    assert _motifs(plan) == {"a": (au.VERSION_ENRICHIE, "b"), "a2": (au.VERSION_ENRICHIE, "b")}
    assert all(0.75 <= d.similarites["jaccard"] < 1 for d in plan.decisions)
    (gardee,) = ecuries.entrees()
    assert gardee["sources"] == ["mail"] and gardee["alias"] == ["a", "a2"] and gardee["texte"] == LONGUE


def test_la_source_d_une_version_absorbee_n_atteste_pas_la_nouvelle():
    ecuries, _ = _apres([_e("a", COURTE, "2025-01-01", sources=["brouillon"]), _e("b", LONGUE, sources=["mail"])])
    (gardee,) = ecuries.entrees()
    assert gardee["sources"] == ["mail"] and gardee["alias"] == ["a"] and gardee["horodatage_iso"] == "2025-06-01"


@pytest.mark.parametrize(
    ("courte", "longue"),
    [
        ({"jour": "2025-06-01"}, {"jour": "2025-05-01"}),
        ({"jour": "2025-01-01"}, {"jour": None}),
        ({"sources": ["bail"]}, {}),
        ({"niveau_autorite": 4}, {"niveau_autorite": 3}),
        ({}, {"ttl_jours": 900}),
        ({"critique": True}, {}),
        ({"espace": "x"}, {}),
    ],
)
def test_version_enrichie_refusee_si_elle_ne_domine_pas(courte, longue):
    assert _plan([_e("a", COURTE, **courte), _e("b", LONGUE, **longue)]).decisions == ()


@pytest.mark.parametrize("ajout", [" sauf en août", " à 8 h", " chez Lemaire", " ?", " presque", " jamais", " (R2)"])
def test_ajout_porteur_de_sens_interdit_la_fusion(ajout):
    assert _plan([_e("a", COURTE, "2025-01-01"), _e("b", COURTE + ajout)]).decisions == ()


def test_inclusion_reglable_et_sans_derive():
    lot = [_e("a", COURTE, "2025-01-01"), _e("b", LONGUE)]
    assert _plan(lot, fusion_par_inclusion=False).decisions == _plan(lot, seuil_jaccard=0.95).decisions == ()
    mots = COURTE.split()
    chaine = [
        _e(f"v{n}", " ".join(mots + ["puis", "range", "trie", "compte", "signe", "classe"][:n]), f"2025-0{n + 1}-01")
        for n in range(0, 7, 2)
    ]
    plan = _plan(chaine)
    for decision in plan.decisions:  # chaque absorbée ressemble à sa remplaçante
        a, b = (
            set(next(e["texte"] for e in chaine if e["id"] == i).lower().split())
            for i in (decision.id, decision.vers)
        )
        assert a < b and len(a - {"le", "les"}) >= 0.75 * len(b - {"le", "les"})
    assert _motifs(plan) == {"v0": (au.VERSION_ENRICHIE, "v2"), "v4": (au.VERSION_ENRICHIE, "v6")}


# ---------------------------------------------------------------------------------- périmés, pollués, orphelines
def test_echeances():
    lot = [
        _e("ttl", "un", "2025-01-01", ttl_jours=30),
        _e("vivant", "deux", "2025-12-20", ttl_jours=30),
        _e("jour-meme", "trois", expire_le_iso="2026-01-15"),
        _e("veille", "quatre", expire_le_iso="2026-01-14"),
        _e("explicite", "cinq", "2025-01-01", ttl_jours=1, expire_le_iso="2027-01-01"),
        _e("sans-date", "six", None, ttl_jours=1),
    ]
    plan = _plan(lot)
    assert _motifs(plan) == {"ttl": au.PERIME, "veille": au.PERIME}
    assert plan.signalements == (("sans-date", au.TTL_SANS_DATE),)


def test_horizon():
    lot = [
        _e("ancien", "un", "2024-01-01"),
        _e("borne", "deux", "2024-01-01", expire_le_iso="2030-01-01"),
        _e("recent", "trois", "2025-12-01"),
        _e("sans-date", "quatre", None),
    ]
    assert _plan(lot).decisions == () and _motifs(_plan(lot, horizon_jours=365)) == {"ancien": au.PERIME}


@pytest.mark.parametrize(
    ("texte", "motif"),
    [
        ("", au.FRAGMENT_VIDE),
        ("  --- … ", au.FRAGMENT_VIDE),
        ("R\ufffdu\ufffdi\ufffdn du \ufffd3 mars", au.CORROMPU),
        ("a\x00b\x01c\x02d\x03", au.CORROMPU),
        ("\udcffx\udcfe\udcfd", au.CORROMPU),
        ("bla " * 30, au.BRUIT),
        ("a" * 60, au.BRUIT),
        ("#@!%$ &*()_ +{}|: <>?~ ^&*( x", au.BRUIT),
    ],
)
def test_fragments_pollues(texte, motif):
    assert _motifs(_plan([_e("sale", texte), _e("sain")])) == {"sale": motif}


@pytest.mark.parametrize(
    "texte",
    [
        "42",
        "P1",
        "OK",
        "| Poste | Montant |\n|-------------------|-----------------|\n| Loyer | 900 |",
        "https://exemple.fr/a/b?c=d&e=f#g",
        "def f(x): return x[0] + {**a, 'b': 1}['b']",
        "x² + y² = z² ⇒ ∀ε>0, ∃δ>0",
        "0000000000000000000000000000000000000000 est l'empreinte de la première ligne du journal",
        "预算会议定于三月三日举行",
        "اجتماع الميزانية في الثالث من مارس",
        "बजट बैठक तीन मार्च को होगी",
        "0 0 0 0 0 0 0 0 0 0 0 0",
        "• un\n• deux\n• trois",
        "caf\ufffd crème",
        "=" * 60 + "\nTitre du rapport\n" + "=" * 60,
    ],
)
def test_textes_legitimes_gardes(texte):
    assert _plan([_e("a", texte)]).decisions == ()


def test_encodage_abime_signale_pas_retire():
    plan = _plan([_e("m", "RÃ©union du 3 mars"), _e("r", "R\ufffdunion budgétaire du 3 mars")])
    assert plan.decisions == ()
    assert plan.signalements == (("m", au.ENCODAGE_A_REPARER), ("r", au.CARACTERES_ILLISIBLES))


def test_symbole_seul_garde_si_le_sujet_est_nomme():
    assert _motifs(_plan([_e("a", "✅", cle_sujet="sauvegarde"), _e("b", "✅")])) == {"b": au.FRAGMENT_VIDE}


def test_orphelines_en_cascade():
    lot = [
        _e("racine", "un", ttl_jours=1),
        _e("fille", "deux", dependances=["racine"]),
        _e("petite-fille", "trois", dependances=["fille"]),
        _e("sourcee", "quatre", dependances=["racine"], sources=["x"]),
        _e("mixte", "cinq", dependances=["racine", "sourcee"]),
        _e("c1", "six", dependances=["c2"]),
        _e("c2", "sept", dependances=["c1"]),
    ]
    for ordre in (lot, lot[::-1]):
        plan = _plan(ordre)
        assert _motifs(plan) == {"racine": au.PERIME, "fille": au.ORPHELINE, "petite-fille": au.ORPHELINE}
        assert set(plan.signalements) == {("sourcee", au.DEPENDANCE_ABSENTE), ("mixte", au.DEPENDANCE_ABSENTE)}


# --------------------------------------------------------------------------------------------- protection
def test_une_connaissance_protegee_n_est_jamais_elaguee():
    lot = [
        _e("c", "un", ttl_jours=1, critique=True),
        _e("a", "bla " * 30, ancre=True),
        _e("k", "trois", "2024-01-01", type="contrainte"),
        _e("p", "quatre", "2026-01-02", type="preuve"),
        _e("o", "cinq", critique=True, dependances=["absente"]),
        _e("s", "six", ttl_jours=1),
        _e("s2", "sept", ttl_jours=1),
        _e("d", "huit", critique=True, dependances=["s"]),
    ]
    lot[5]["dependances"] = ["s2"]
    plan = _plan(lot, horizon_jours=30)
    assert plan.decisions == () and plan.certificat["protegees"] == {
        "total": 8,
        "CRITIQUE": 4,
        "CONTRAINTE_ACTIVE": 1,
        "PREUVE_RECENTE": 1,
        "SOUTIEN": 2,
    }
    perimees = {(ident, au.PROTEGEE_PERIMEE) for ident in "caokd"} | {
        ("s", au.PROTEGEE_PERIMEE),
        ("s2", au.PROTEGEE_PERIMEE),
    }
    assert set(plan.signalements) == perimees | {("a", au.PROTEGEE_POLLUEE), ("o", au.DEPENDANCE_ABSENTE)}


def test_ce_qui_n_est_plus_actif_ni_recent_n_est_pas_protege():
    lot = [
        _e("inactive", "un", "2024-01-01", type="contrainte", active=False),
        _e("echue", "deux", "2025-01-01", type="contrainte", ttl_jours=5),
        _e("vieille", "trois", "2025-06-01", type="preuve"),
        _e("sans-date", "quatre", None, type="preuve"),
    ]
    plan = _plan(lot, horizon_jours=100)
    assert _motifs(plan) == dict.fromkeys(("inactive", "echue", "vieille"), au.PERIME)
    assert plan.protegees == {"sans-date": au.PREUVE_RECENTE}
    assert "vieille" not in _motifs(_plan(lot, horizon_jours=100, fenetre_preuves_jours=300))


def test_fusion_d_un_fait_critique_a_l_identique_seulement():
    ecuries, plan = _apres([_e("critique", jour="2025-01-01", critique=True), _e("copie", jour="2025-09-01")])
    (gardee,) = ecuries.entrees()  # le texte protégé reste, sa date suit
    assert gardee["id"] == "critique" and gardee["critique"] is True and gardee["horodatage_iso"] == "2025-09-01"
    lot = [
        _e("c1", critique=True),
        _e("c2", PHRASE + ".", critique=True),
        _e("c3", critique=True, ancre=True),
        _e("libre", PHRASE.lower()),
    ]
    ecuries, plan = _apres(lot)
    assert plan.statut == au.PURGE_CERTIFIEE_Z3 and [e["id"] for e in ecuries.entrees()] == ["c2", "c3"]
    assert ecuries.lire("c1")["texte"] == PHRASE and ecuries.lire("c3")["ancre"] is True


# ----------------------------------------------------------------------------------------------- preuve Z3
@pytest.mark.parametrize(
    ("ident", "nature"), [("fait", "critique"), ("regle", "contrainte"), ("trace", "preuve"), ("appui", "soutien")]
)
def test_z3_bloque_la_suppression_d_une_connaissance_protegee(depot, ident, nature):
    lot = [
        _e("fait", "Le plafond légal est de 5 000 €", critique=True, dependances=["appui"]),
        _e("regle", "Aucun paiement sans double signature", type="contrainte"),
        _e("trace", "Relevé bancaire du 10 janvier", "2026-01-10", type="preuve"),
        _e("appui", "Article 12 du statut"),
        _e("libre", "Note sans importance"),
        _e("copie", "Note sans importance", "2025-01-01"),
    ]
    au.magasin().deposer(lot)
    avant = (depot / "base.jsonl").read_bytes()
    options = {"instant_reference_iso": T, "suppressions": ["libre", ident]}
    rendu = au.purger_ecuries_augias(mode="execution", options_json=options)
    assert rendu["statut"] == au.PURGE_BLOQUEE_Z3 and rendu["execute"] is False, nature
    preuve = rendu["certificat"]["preuve_z3"]
    assert preuve["statut"] == au.INVARIANCE_REFUTEE_Z3 and preuve["perdues"] == [ident]
    assert preuve["recherche_de_violation"] == "SAT" and "purge_id" not in rendu
    assert (depot / "base.jsonl").read_bytes() == avant and not (depot / "quarantaine").exists()
    (ligne,) = (depot / "journal.jsonl").read_text("utf-8").splitlines()
    assert json.loads(ligne)["evenement"] == au.PURGE_BLOQUEE_Z3 and json.loads(ligne)["perdues"] == [ident]
    libre = au.purger_ecuries_augias(mode="execution", options_json={**options, "suppressions": ["libre"]})
    assert libre["statut"] == au.PURGE_CERTIFIEE_Z3 and libre["execute"] is True


def test_un_plan_bloque_ne_s_applique_pas():
    ecuries = au.EcuriesAugias([_e("a", critique=True)])
    plan = ecuries.planifier(au.Options.lire({"instant_reference_iso": T, "suppressions": ["a"]}))
    for action in (ecuries.preparer, ecuries.appliquer):
        with pytest.raises(au.ErreurAugias, match="non exécutable"):
            action(plan)
    assert len(ecuries) == 1


COMPTES = {"avant": 3, "apres": 2, "fusionnees": 1, "quarantaine": 0}


@pytest.mark.parametrize(
    ("lu", "comptes", "perdues"),
    [
        ({"a": (True, False, "A"), "b": (False, True, "B")}, COMPTES, None),
        ({"a": (True, False, "A"), "b": (False, False, None)}, COMPTES, ["b"]),
        ({"a": (True, False, "A?"), "b": (False, True, "B")}, COMPTES, ["a"]),
        ({"a": (True, False, "A"), "b": (False, True, "A")}, COMPTES, ["b"]),
        ({"a": (False, False, "A"), "b": (False, False, "B")}, COMPTES, ["a", "b"]),
        ({"a": (True, False, "A"), "b": (True, False, "B")}, {**COMPTES, "quarantaine": 1}, []),
    ],
)
def test_z3_sur_une_base_d_apres_falsifiee(lu, comptes, perdues):
    preuve = au.CertificateurInvarianceZ3().prouver([("a", "A"), ("b", "B")], lu.__getitem__, comptes)
    assert preuve["statut"] == (au.INVARIANCE_CERTIFIEE_Z3 if perdues is None else au.INVARIANCE_REFUTEE_Z3)
    assert preuve["perdues"] == (perdues or []) and preuve["faits_coherents"] is True


def test_z3_retrouve_seul_les_connaissances_perdues():
    h = random.Random(5)
    for nombre in (0, 1, 7, 60, 400, 33):
        etats = {
            str(i): (h.random() < 0.9, h.random() < 0.5, "t" if h.random() < 0.95 else "autre") for i in range(nombre)
        }
        perdues = [i for i, (p, a, t) in etats.items() if not ((p or a) and t == "t")]
        preuve = au.CertificateurInvarianceZ3().prouver([(i, "t") for i in etats], etats.__getitem__, COMPTES)
        assert preuve["perdues"] == perdues, "le modèle de Z3 et le relevé Python doivent désigner les mêmes"
        assert (preuve["statut"] == au.INVARIANCE_CERTIFIEE_Z3) == (not perdues)


@pytest.mark.parametrize(
    ("verdicts", "statut"),
    [
        (["SAT", "UNSAT"], au.DIVERGENCE_PREUVE),
        (["UNSAT"], au.PREUVE_INDETERMINEE),
        (["SAT", "INDETERMINE"], au.PREUVE_INDETERMINEE),
    ],
)
def test_un_doute_sur_la_preuve_bloque(monkeypatch, verdicts, statut):
    suite = iter(verdicts)
    monkeypatch.setattr(au._SessionZ3, "verifier", lambda self, terme: next(suite))
    plan = _plan([_e("a", critique=True)], suppressions=["a"])
    assert plan.certificat["preuve_z3"]["statut"] == statut and plan.statut == au.PURGE_BLOQUEE_Z3


def test_la_preuve_est_refaite_sur_les_octets(monkeypatch, depot):
    au.magasin().deposer([_e("a", "Fait vital", critique=True), _e("b"), _e("c", jour="2025-01-01")])
    avant = (depot / "base.jsonl").read_bytes()
    vraie = au._assembler
    monkeypatch.setattr(
        au, "_assembler", lambda lignes: vraie(ligne.replace("Fait vital", "Fait vita") for ligne in lignes)
    )
    with pytest.raises(au.ErreurAugias, match="ne se prouve pas"):
        au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T})
    assert (depot / "base.jsonl").read_bytes() == avant and not (depot / "quarantaine").exists()


# ---------------------------------------------------------------------------------------------- rétention
def test_requetes_de_controle():
    lot = [
        _e("taux", "Le taux du prêt relais est de 4 %"),
        _e("vieux", "Le taux du prêt relais est de 4 %", "2024-01-01"),
        _e("adresse", "Le siège social est à Nantes"),
        _e("promo", "Remise de printemps sur les vélos", ttl_jours=1),
    ]
    retention = _plan(
        lot,
        requetes_controle=[
            "taux du prêt relais",
            "siège social",
            "remise vélos",
            "girafe",
            {"requete": "prêt relais", "attendus": ["vieux", "taux"]},
        ],
    ).certificat["retention"]
    assert (retention["controlees"], retention["conservees"], retention["taux"]) == (4, 4, 1.0)
    assert retention["reponses_ecartees"] == [{"requete": "remise vélos", "motif": au.PERIME}]
    assert retention["hors_portee"] == 2 and retention["automatiques"] is False


def test_retention_perdue_bloque():
    lot = [_e("a", "Le siège social est à Nantes"), _e("b", "Le parking ferme à 20 h")]
    controle = [{"requete": "siège social", "attendus": ["a"]}]
    plan = _plan(lot, suppressions=["a"], requetes_controle=controle)
    assert plan.statut == au.PURGE_BLOQUEE_RETENTION
    assert plan.certificat["retention"]["perdues"] == [{"requete": "siège social", "attendu": "a"}]
    assert _plan(lot, suppressions=["b"], requetes_controle=controle).statut == au.PURGE_CERTIFIEE_Z3


def _classement_naif(entrees: list, requete: str) -> list:
    """Toutes les suites de mots de la base, notées une à une : aucun index, aucun arrêt anticipé."""
    contenus = {}
    for entree in entrees:
        fiche = au.lire_entree(entree)
        contenus.setdefault((fiche.portee, fiche.suite), []).append(entree["id"])
    mots = set(au.sequence(au.texte_exact(requete)))
    df = {mot: sum(1 for _, suite in contenus if mot in suite) for mot in mots}
    retenus = sorted((n, mot) for mot, n in df.items() if n)[:8]
    notes = []
    for rang, ((_, suite), idents) in enumerate(contenus.items()):
        communs = [math.log(1 + len(contenus) / n) for n, mot in retenus if mot in suite]
        if communs:
            notes.append((-round(sum(communs) / math.sqrt(len(set(suite))), 9), rang, idents))
    return [idents for _, _, idents in sorted(notes)]


def test_recherche_et_rang_contre_un_moteur_naif():
    h = random.Random(3)
    for graine in range(12):
        base = _base_au_hasard(random.Random(graine), 60)
        ecuries = au.EcuriesAugias(base)
        for _ in range(6):
            requete = " ".join(h.sample(_MOTS, h.randint(1, 6)))
            naif = _classement_naif(base, requete)
            assert ecuries.chercher(requete, 5) == [i for idents in naif[:5] for i in idents]
            poids = ecuries._peser(au.sequence(requete))
            for rang, idents in enumerate(naif):
                devant = ecuries._devancent(ecuries._fiches[idents[0]].contenu, poids)
                assert len(devant) == rang


# --------------------------------------------------------------------------------------- bases tirées au hasard
_MOTS = (
    "bail",
    "loyer",
    "relance",
    "client",
    "devis",
    "remise",
    "stock",
    "atelier",
    "livraison",
    "facture",
    "avenant",
    "caution",
    "audit",
    "reprise",
    "contrat",
    "retard",
)


def _base_au_hasard(h: random.Random, taille: int, prefixe: str = "e") -> list:
    """Petit vocabulaire et beaucoup de reprises : doublons, variantes, ajouts, nombres et négations changés."""
    base = []
    for i in range(taille):
        if base and h.random() < 0.6:
            mots = h.choice(base)["texte"].split()
            for _ in range(h.randint(0, 2)):
                geste, place = h.randrange(6), h.randrange(len(mots) + 1)
                if geste < 2:
                    mots.insert(place, h.choice(_MOTS))
                elif geste == 2:
                    mots.insert(place, h.choice(("ne", "sauf", "le", "la", "12", "€")))
                elif geste == 3 and len(mots) > 2:
                    mots.pop(min(place, len(mots) - 1))
                elif geste == 4:
                    mots[min(place, len(mots) - 1)] = h.choice(_MOTS)
                else:
                    mots[0] = mots[0].capitalize()
        else:
            mots = h.sample(_MOTS, h.randint(4, 9)) + h.choice(([], [str(h.randint(1, 30))]))
        entree = {"id": f"{prefixe}{i}", "texte": " ".join(mots)}
        if h.random() < 0.85:
            entree["horodatage_iso"] = f"2025-{h.randint(1, 12):02d}-{h.randint(1, 28):02d}"
        for champ, chance, valeur in (
            ("critique", 0.08, True),
            ("type", 0.15, h.choice(au.TYPES)),
            ("espace", 0.15, "b"),
            ("sources", 0.4, h.sample(["s1", "s2", "s3"], h.randint(1, 3))),
            ("niveau_autorite", 0.2, h.randint(1, 5)),
            ("ttl_jours", 0.2, h.choice((20, 90, 900))),
        ):
            if h.random() < chance:
                entree[champ] = valeur
        if base and h.random() < 0.15:
            entree["dependances"] = [h.choice(base)["id"] if h.random() < 0.8 else "absente"]
        base.append(entree)
    return base


def _dit_tout(courte: tuple, longue: tuple) -> bool:
    """Critères d'inclusion réécrits : sous-suite, ajouts sans nombre ni réserve, trois similarités."""
    place = -1
    for mot in courte:
        if mot not in longue[place + 1 :]:
            return False
        place = longue.index(mot, place + 1)
    restes = list(longue)
    for mot in courte:
        restes.remove(mot)
    if not restes or len(set(courte)) < 4 or any(mot in {"ne", "sauf", "12", "€"} or mot.isdigit() for mot in restes):
        return False
    a, b = set(courte), set(longue)
    ta, tb = ({" ".join(s)[i : i + 3] for i in range(len(" ".join(s)) - 2)} for s in (courte, longue))
    produit = sum(courte.count(mot) * longue.count(mot) for mot in a)
    cosinus = produit / math.sqrt(sum(courte.count(m) ** 2 for m in a) * sum(longue.count(m) ** 2 for m in b))
    return len(a) / len(b) >= 0.75 and len(ta & tb) / len(ta | tb) >= 0.6 and cosinus >= 0.85


@pytest.mark.parametrize("graine", range(40))
def test_invariants_sur_base_au_hasard(graine):
    h = random.Random(graine)
    base = _base_au_hasard(h, h.randint(2, 70))
    ecuries, plan = _apres(base)
    avant, apres = {e["id"]: au.lire_entree(e) for e in base}, {e["id"]: au.lire_entree(e) for e in ecuries.entrees()}
    alias = {nom: fiche for fiche in apres.values() for nom in fiche.alias}
    partis = _motifs(plan)
    assert set(apres) == set(avant) - set(partis) and plan.certificat["entrees"]["apres"] == len(apres)

    proteges = {i for i, e in ((e["id"], e) for e in base) if e.get("critique")}
    proteges |= {i for i, f in avant.items() if f.type == "contrainte" and (f.expire or math.inf) > plan.instant_us}
    for ident in proteges:  # rien de protégé n'est perdu ni réécrit
        assert (apres.get(ident) or alias[ident]).exact == avant[ident].exact
    for ident, motif in partis.items():
        if isinstance(motif, tuple):
            ancien, garde = avant[ident], apres[motif[1]]
            assert ancien.portee == garde.portee and alias[ident] is garde
            assert (garde.date or 0) >= (ancien.date or 0) and garde.durable() >= ancien.durable()
            assert (
                (ancien.suite == garde.suite)
                if motif[0] != au.VERSION_ENRICHIE
                else _dit_tout(ancien.suite, garde.suite)
            )
            assert motif[0] == au.VERSION_ENRICHIE or set(ancien.sources) <= set(garde.sources)
    gardees = list(apres.values())
    for i, a in enumerate(gardees):  # rien de fusionnable n'a été oublié
        for b in gardees[i + 1 :]:
            if a.portee == b.portee and a.suite == b.suite:
                assert {a.id, b.id} <= set(plan.protegees) and a.exact != b.exact
            for r, k in ((a, b), (b, a)):
                if a.portee == b.portee and _dit_tout(r.suite, k.suite) and r.id not in plan.protegees:
                    assert not (
                        (k.date or -1) >= (r.date or -1)
                        and (k.autorite, len(k.sources)) >= (r.autorite, len(r.sources))
                        and k.durable() >= r.durable()
                    ), (r.id, k.id)


@pytest.mark.parametrize("graine", range(25))
def test_index_tenu_a_chaud_egal_a_l_index_refait_a_froid(graine):
    h, options = random.Random(1_000 + graine), au.Options.lire({"instant_reference_iso": T})
    ecuries = au.EcuriesAugias()
    for tour in range(5):
        ecuries.ajouter(_base_au_hasard(h, h.randint(1, 25), f"t{tour}-"))
        froid = au.EcuriesAugias(ecuries.entrees())
        plan, attendu = ecuries.planifier(options), froid.planifier(options)
        assert plan.decisions == attendu.decisions and plan.certificat == attendu.certificat
        assert ecuries.voisins(plan) == froid.voisins(attendu)
        contenu, _, _ = ecuries.preparer(plan) if plan.decisions else (au._assembler(ecuries.lignes()), 0, 0)
        if plan.decisions:
            ecuries.appliquer(plan)
        gains = plan.certificat["gains"]  # octets mesurés, pas déduits
        assert gains["octets_apres"] == len(contenu) == len(au._assembler(ecuries.lignes()))
        assert gains["tokens_estimes_apres"] == sum(au.estimer_tokens(e["texte"]) for e in ecuries.entrees())
        assert (
            plan.certificat["base_apres_sha256"]
            == ecuries.empreinte()
            == au.EcuriesAugias(ecuries.entrees()).empreinte()
        )
        assert ecuries.planifier(options).statut == au.RIEN_A_PURGER, "une base propre le reste"


@pytest.mark.parametrize("graine", range(10))
def test_restauration_au_hasard(depot, graine):
    h, options = random.Random(2_000 + graine), {"instant_reference_iso": T}
    magasin = au.magasin()
    magasin.deposer(_base_au_hasard(h, 60, "a"))
    images, purges = [], []
    for tour in range(3):
        images.append((depot / "base.jsonl").read_bytes())
        rendu = au.purger_ecuries_augias(mode="execution", options_json=options)
        if not rendu["execute"]:
            images.pop()
        else:
            purges.append(rendu["purge_id"])
        if tour < 2:
            magasin.deposer(_base_au_hasard(h, 15, f"b{tour}-"))
    dernier = json.loads((depot / "quarantaine" / f"{purges[-1]}.json").read_bytes())
    assert dernier["certificat"]["base_apres_sha256"] == magasin.ecuries().empreinte()
    assert magasin.restaurer(purges[-1])["identique"] is True and (depot / "base.jsonl").read_bytes() == images[-1]


# ------------------------------------------------------------------------------------------ disque, quarantaine
def test_la_simulation_n_ecrit_rien(depot):
    rendu = au.purger_ecuries_augias([_e("a"), _e("b")], options_json={"instant_reference_iso": T})
    assert rendu["mode"] == "simulation" and rendu["statut"] == au.PURGE_CERTIFIEE_Z3 and rendu["execute"] is False
    assert not depot.exists() and "entrees_nettoyees" not in rendu
    with pytest.raises(au.ErreurAugias, match="aucune base"):
        au.purger_ecuries_augias()
    assert not depot.exists()


def test_execution_puis_restauration_sur_la_base(depot):
    lot = [
        _e("a", jour="2025-01-01"),
        _e("b", sources=["bail"]),
        _e("c", "", None),
        _e("d", "Autre fait", critique=True),
    ]
    depot.mkdir()
    brut = "\n".join(json.dumps(e, indent=None) for e in lot).encode() + b"\n"  # écrit par un autre programme
    (depot / "base.jsonl").write_bytes(brut)
    simule = au.purger_ecuries_augias(options_json={"instant_reference_iso": T})
    options = {"instant_reference_iso": T, "plan_attendu": simule["certificat"]["plan_sha256"]}
    rendu = au.purger_ecuries_augias(mode="execution", options_json=options)
    assert rendu["execute"] and [d["id"] for d in rendu["decisions"]] == ["a", "c"]
    restantes = [json.loads(ligne) for ligne in (depot / "base.jsonl").read_bytes().splitlines()]
    assert [e["id"] for e in restantes] == ["b", "d"] and restantes[0]["alias"] == ["a"]
    assert (depot / "base.jsonl").stat().st_size == rendu["certificat"]["gains"]["octets_apres"]
    assert (
        au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T})["statut"]
        == au.RIEN_A_PURGER
    )
    retour = au.purger_ecuries_augias(mode="restauration", options_json={"purge_id": rendu["purge_id"]})
    assert retour["identique"] is True and retour["restaurees"] == 2 and (depot / "base.jsonl").read_bytes() == brut
    with pytest.raises(au.ErreurAugias, match="déjà restaurée"):
        au.purger_ecuries_augias(mode="restauration", options_json={"purge_id": rendu["purge_id"]})
    bilan = au.controler_journal(depot / "journal.jsonl")
    assert bilan["valide"] and bilan["entrees"] == 2 and bilan["purges"] == {rendu["purge_id"]: au.PURGE_RESTAUREE}


def test_restauration_garde_ce_qui_est_arrive_depuis(depot):
    magasin, options = au.magasin(), {"instant_reference_iso": T}
    magasin.deposer([_e("a", jour="2025-01-01"), _e("b"), _e("c", "Autre fait")])
    premiere = au.purger_ecuries_augias(mode="execution", options_json=options)["purge_id"]
    magasin.deposer([_e("n", "Fait nouveau")])
    rendu = magasin.restaurer(premiere)
    assert rendu["identique"] is False and [e["id"] for e in magasin.ecuries().entrees()] == ["a", "b", "c", "n"]


def test_restauration_dans_l_ordre_inverse(depot):
    magasin, options = au.magasin(), {"instant_reference_iso": T}
    magasin.deposer([_e("a", jour="2025-01-01"), _e("b", jour="2025-02-01")])
    une = au.purger_ecuries_augias(mode="execution", options_json=options)["purge_id"]
    magasin.deposer([_e("c", jour="2025-03-01")])
    deux = au.purger_ecuries_augias(mode="execution", options_json=options)["purge_id"]
    with pytest.raises(au.ErreurAugias, match="'b' a changé depuis la purge"):
        magasin.restaurer(une)
    magasin.restaurer(deux)
    magasin.restaurer(une)
    assert [e["id"] for e in magasin.ecuries().entrees()] == ["a", "b", "c"] and not magasin.ecuries()._alias


def test_restauration_refusee_si_l_entree_gardee_a_ete_retouchee(depot):
    magasin = au.magasin()
    magasin.deposer([_e("a", jour="2025-01-01"), _e("b")])
    purge_id = au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T})["purge_id"]
    retouchee = (depot / "base.jsonl").read_bytes().replace(b"Durand", b"Lemaire")
    (depot / "base.jsonl").write_bytes(retouchee)
    with pytest.raises(au.ErreurAugias, match="'b' a changé depuis la purge"):
        magasin.restaurer(purge_id)
    assert (depot / "base.jsonl").read_bytes() == retouchee
    for ident in ("a", "b"):  # une entrée recréée sous le même nom : refus aussi
        lignes = [json.dumps(_e(ident))]
        with pytest.raises(au.ErreurAugias, match="recréée|a changé"):
            au.reconstituer(lignes, magasin.quarantaine(purge_id))


def test_execution_sur_une_liste(depot):
    lot = [_e("a", jour="2025-01-01"), _e("b"), _e("c", "Fait critique", critique=True)]
    options = {"instant_reference_iso": T}
    rendu = au.purger_ecuries_augias(lot, "execution", options)
    assert [e["id"] for e in rendu["entrees_nettoyees"]] == ["b", "c"] and not (depot / "base.jsonl").exists()
    purge = {"purge_id": rendu["purge_id"]}
    with pytest.raises(au.ErreurAugias, match="la redonner"):
        au.purger_ecuries_augias("", "restauration", purge)
    retour = au.purger_ecuries_augias(rendu["entrees_nettoyees"], "restauration", purge)
    assert retour["identique"] is True and retour["entrees_restaurees"] == lot


@pytest.mark.parametrize(
    "purge_id", ["", "../base", "aug-0123456789abcdef/../../x", "aug-0123456789ABCDEF", "aug-0123456789abcdef\n"]
)
def test_purge_id_hostile(depot, purge_id):
    with pytest.raises(au.ErreurAugias, match="seize chiffres"):
        au.purger_ecuries_augias(mode="restauration", options_json={"purge_id": purge_id})
    with pytest.raises(au.ErreurAugias, match="inconnue"):
        au.purger_ecuries_augias(mode="restauration", options_json={"purge_id": "aug-0123456789abcdef"})


def test_quarantaine_ou_journal_alteres(depot):
    magasin, options = au.magasin(), {"instant_reference_iso": T}
    magasin.deposer([_e("a", jour="2025-01-01"), _e("b")])
    purge_id = au.purger_ecuries_augias(mode="execution", options_json=options)["purge_id"]
    chemin, journal = depot / "quarantaine" / f"{purge_id}.json", depot / "journal.jsonl"
    sain, base = chemin.read_bytes(), (depot / "base.jsonl").read_bytes()
    chemin.write_bytes(sain.replace(b"Durand", b"Martin"))
    with pytest.raises(au.ErreurAugias, match="quarantaine altérée"):
        magasin.restaurer(purge_id)
    chemin.write_bytes(sain)
    journal.write_bytes(journal.read_bytes().replace(b'"avant":2', b'"avant":3'))
    assert au.controler_journal(journal)["valide"] is False
    for action in (lambda: magasin.restaurer(purge_id), lambda: magasin.purger(au.Options.lire(options), None, True)):
        with pytest.raises(au.ErreurAugias, match="journal altéré"):
            action()
    assert (depot / "base.jsonl").read_bytes() == base


def test_plan_different_de_la_simulation_refuse(depot):
    au.magasin().deposer([_e("a", jour="2025-01-01"), _e("b")])
    plan = au.purger_ecuries_augias(options_json={"instant_reference_iso": T})["certificat"]["plan_sha256"]
    au.magasin().deposer([_e("c", jour="2024-01-01")])
    with pytest.raises(au.ErreurAugias, match="plan_attendu"):
        au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T, "plan_attendu": plan})
    assert not (depot / "quarantaine").exists()


def test_base_modifiee_ou_illisible(depot, monkeypatch):
    magasin = au.magasin()
    magasin.deposer([_e("a", jour="2025-01-01"), _e("b")])
    with open(depot / "base.jsonl", "ab") as flux:  # un autre programme ajoute une ligne
        flux.write(json.dumps(_e("c", "Ajout externe")).encode() + b"\n")
    assert len(magasin.ecuries()) == 3
    vraie = au.EcuriesAugias.preparer

    def preparer(self, plan):
        with open(depot / "base.jsonl", "ab") as flux:
            flux.write(json.dumps(_e("d", "Ajout pendant la purge")).encode() + b"\n")
        return vraie(self, plan)

    monkeypatch.setattr(au.EcuriesAugias, "preparer", preparer)
    with pytest.raises(au.ErreurAugias, match="modifiée par un autre programme"):
        au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T})
    assert len(magasin.ecuries()) == 4 and not list((depot / "quarantaine").iterdir())
    with open(depot / "base.jsonl", "ab") as flux:
        flux.write(b'{"id": "e", "tex\n')
    with pytest.raises(au.ErreurAugias, match="base, ligne 5"):
        au.purger_ecuries_augias()


def test_ecriture_interrompue_ne_laisse_pas_de_quarantaine(depot, monkeypatch):
    au.magasin().deposer([_e("a", jour="2025-01-01"), _e("b")])
    avant, vraie = (depot / "base.jsonl").read_bytes(), au._ecrire_atomique

    def ecrire(chemin, contenu):
        if chemin.name == au.NOM_BASE:
            raise OSError("disque plein")
        vraie(chemin, contenu)

    monkeypatch.setattr(au, "_ecrire_atomique", ecrire)
    with pytest.raises(OSError, match="disque plein"):
        au.purger_ecuries_augias(mode="execution", options_json={"instant_reference_iso": T})
    assert (depot / "base.jsonl").read_bytes() == avant and not list((depot / "quarantaine").iterdir())
    assert not (depot / "journal.jsonl").exists() and len(au.magasin().ecuries()) == 2


def test_appels_concurrents(depot):
    au.magasin().deposer(_base_au_hasard(random.Random(9), 120))
    options, barriere = {"instant_reference_iso": T}, threading.Barrier(4)

    def lancer(rang: int) -> bool:
        barriere.wait()
        return au.purger_ecuries_augias(mode="execution" if rang % 2 else "simulation", options_json=options)[
            "execute"
        ]

    with ThreadPoolExecutor(4) as fils:
        assert sum(fils.map(lancer, range(4))) == 1, "une seule exécution trouve quelque chose à retirer"
    assert au.controler_journal(depot / "journal.jsonl")["entrees"] == 1
    assert au.purger_ecuries_augias(options_json=options)["statut"] == au.RIEN_A_PURGER


# --------------------------------------------------------------------------------- certificat, voisins, mesures
def test_certificat_scelle():
    certificat = json.loads(json.dumps(_plan([_e("a", critique=True), _e("b"), _e("c", "", None)]).certificat))
    assert (
        au.verifier_certificat(certificat)
        and certificat["schema"] == au.SCHEMA
        and certificat["version"] == au.VERSION
    )
    for champ, valeur in (("statut", "AUTRE"), ("base_avant_sha256", "0" * 64), ("motifs", {}), ("version", "9")):
        assert not au.verifier_certificat({**certificat, champ: valeur})
    assert not au.verifier_certificat({}) and not au.verifier_certificat(None)
    assert "avertissement" not in certificat and "avertissement" in _plan([_e("a")]).certificat


def test_certificat_identique_d_un_processus_a_l_autre():
    code = (
        "from src import augias_hygiene_memoire as au; b, _, _ = au.generer_banc(3, 400);"
        "e = au.EcuriesAugias(b); p = e.planifier(au.Options.lire({'instant_reference_iso': au.INSTANT_BANC}));"
        "print(p.certificat['empreinte_sha256'], au._sha256(au._canonique(e.voisins(p))))"
    )
    sorties = {
        subprocess.run(
            [sys.executable, "-c", code],
            cwd=RACINE,
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONHASHSEED": graine},
        ).stdout
        for graine in ("0", "1", "77")
    }
    assert len(sorties) == 1


def test_voisins_expliques():
    lot = [
        _e("a", "Le taux du prêt relais Durand est de 4 %"),
        _e("b", "Le taux du prêt relais Durand est de 5 %"),
        _e("c", "La prescription de la créance Lemaire est acquise"),
        _e("d", "La proscription de la créance Lemaire est acquise"),
        _e("e", "Okafor rembourse Castel en juin"),
        _e("f", "Castel rembourse Okafor en juin"),
        _e("g", COURTE),
        _e("h", COURTE + " sauf en août"),
    ]
    ecuries = au.EcuriesAugias(lot)
    couples = {tuple(c["ids"]): (c["motif"], c["difference"]) for c in ecuries.voisins()["couples"]}
    assert couples == {
        ("a", "b"): (au.VALEURS_DIFFERENTES, [["4"], ["5"]]),
        ("c", "d"): (au.MOTS_DIFFERENTS, [["prescription"], ["proscription"]]),
        ("e", "f"): (au.ORDRE_DIFFERENT, [[], []]),
        ("g", "h"): (au.RESERVE_DIFFERENTE, [[], ["aout", "en", "sauf"]]),
    }


def test_voisinage_plafonne_sur_une_base_repetitive():
    voisins = au.EcuriesAugias(
        [_e(f"t{i}", f"Ticket {i} clos par l'équipe du support") for i in range(400)]
    ).voisins()
    assert voisins["plafonnee"] is True and len(voisins["couples"]) == 20 and voisins["total"] <= 400 * 64


def test_estimation_de_tokens_du_projet():
    from src.sonde_ast_rayons_x import estimer_tokens

    assert all(au.estimer_tokens("a" * n) == estimer_tokens("a" * n) for n in range(12))


# ------------------------------------------------------------------------------------------------------- charge
@pytest.mark.parametrize("graine", [66, 67, 68, 69])
def test_banc_a_verite_connue(graine):
    rapport = au.banc_augias(graine, 1_500, passes=20)
    assert (
        rapport["ecarts"] == [] and rapport["toutes_certifiees"] and rapport["retirees"] == rapport["a_retirer"] > 400
    )


def test_charge_cinq_mille_entrees_sous_cinq_millisecondes():
    """Passe d'entretien complète (plan, preuve, rétention, certificat) sur plus de 5 000 entrées vivantes. Une
    machine occupée fausse la mesure : la meilleure de quatre séries compte."""
    p50 = []
    for _ in range(4):
        rapport = au.banc_augias()
        assert rapport["ecarts"] == [] and rapport["toutes_certifiees"]
        assert (
            min(rapport["entrees_vivantes_en_entretien"]) > 5_000
            and rapport["protegees_premiere_purge"]["total"] > 500
        )
        p50.append(rapport["passe_entretien_ms"]["p50"])
        if p50[-1] < au.BUDGET_MS:
            break
    assert min(p50) < au.BUDGET_MS, p50


# --------------------------------------------------------------------------------------------- ligne de commande
def test_ligne_de_commande(tmp_path, capsys):
    base = tmp_path / "base.jsonl"
    base.write_text("".join(json.dumps(e) + "\n" for e in (_e("a", critique=True), _e("b"))), "utf-8")
    options = ["--options", json.dumps({"instant_reference_iso": T})]
    assert au.main(["--fichier", str(base), *options]) == 0
    assert json.loads(capsys.readouterr().out)["statut"] == au.PURGE_CERTIFIEE_Z3
    assert (
        au.main(["--fichier", str(base), "--mode", "execution"]) == 2
        and "simulation seulement" in capsys.readouterr().err
    )
    assert au.main(["--dossier", str(tmp_path), "--mode", "execution", *options]) == 0
    assert len(base.read_text("utf-8").splitlines()) == 1


# ---------------------------------------------------------------------------------------------------- outil MCP
def _appeler(usine, **arguments) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("purger_ecuries_augias", arguments))
    return json.loads(resultat.content[0].text)


def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 38 and usine.OUTILS[-12] == "purger_ecuries_augias"
    outil = outils["purger_ecuries_augias"]
    schema = outil.model_dump(by_alias=True)["inputSchema"]
    assert set(schema["properties"]) == {"entrees_json", "mode", "options_json"} and not schema.get("required")
    assert schema["properties"]["mode"]["default"] == "simulation"
    assert all(mot in outil.description for mot in (*au.MODES, au.PURGE_CERTIFIEE_Z3, au.PURGE_BLOQUEE_Z3))
    assert au.VERSION == "1.55" and usine.VERSION == "1.66" and "v1.66" in usine.serveur.instructions
    assert "38 outils" in usine.__doc__ and "purger_ecuries_augias" in usine.__doc__
    assert "purger_ecuries_augias" in usine.serveur.instructions


def test_mcp_simulation_execution_blocage_restauration(usine, depot):
    lot = [_e("a", jour="2025-01-01"), _e("b"), _e("c", "Fait critique", critique=True)]
    options = {"instant_reference_iso": T}
    simule = _appeler(usine, entrees_json=json.dumps(lot), options_json=json.dumps(options))
    assert simule["mode"] == "simulation" and simule["execute"] is False and not depot.exists()
    bloque = _appeler(usine, entrees_json=lot, mode="execution", options_json={**options, "suppressions": ["c"]})
    assert bloque["statut"] == au.PURGE_BLOQUEE_Z3 and bloque["certificat"]["preuve_z3"]["perdues"] == ["c"]
    assert "entrees_nettoyees" not in bloque
    fait = _appeler(usine, entrees_json={"entrees": lot}, mode="execution", options_json=options)
    assert fait["execute"] and [e["id"] for e in fait["entrees_nettoyees"]] == ["b", "c"]
    assert au.verifier_certificat(fait["certificat"])
    retour = _appeler(
        usine,
        entrees_json=fait["entrees_nettoyees"],
        mode="restauration",
        options_json={"purge_id": fait["purge_id"]},
    )
    assert retour["statut"] == au.PURGE_RESTAUREE and retour["entrees_restaurees"] == lot


def test_mcp_refus_clair(usine, depot):
    for arguments, message in (
        ({}, "aucune base"),
        ({"mode": "purge"}, "simulation, execution, restauration"),
        ({"entrees_json": [{"id": "a"}]}, "entrée 1 : texte"),
        ({"entrees_json": [_e("a", "x\ud800y", critique=True)], "mode": "execution"}, "intransmissible"),
        ({"entrees_json": [], "options_json": {"x": 1}}, "'x' inconnu"),
    ):
        with pytest.raises(usine.ToolError, match=message):
            asyncio.run(usine.serveur.call_tool("purger_ecuries_augias", arguments))
    assert _appeler(usine, entrees_json=[])["statut"] == au.RIEN_A_PURGER
