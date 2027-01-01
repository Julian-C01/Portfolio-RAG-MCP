"""Routeur d'intentions à 0 token (étape 136) : lecture, abstentions, seuils prouvés et durée."""

from __future__ import annotations

import statistics
import time
import unicodedata
from datetime import date
from decimal import Decimal
from itertools import combinations

import pytest

from src import routeur_predictif_zero_token as rt
from src.routeur_predictif_zero_token import (
    ABSTENTION,
    EXACTE,
    PREDITE,
    ErreurRouteur,
    Intention,
    RouteurZeroToken,
)


@pytest.fixture(scope="module")
def routeur():
    instance = RouteurZeroToken()
    instance.certifier()
    return instance


@pytest.mark.parametrize(("demande", "intention", "resultat"), [
    ("Quelle est la TVA de 1 200,50 € à 20 % ?", "tva_sur_ht", Decimal("240.10")),
    ("tva à 5,5% sur 10,10 euros", "tva_sur_ht", Decimal("0.56")),
    ("TVA de -50 € à 20 pour cent", "tva_sur_ht", Decimal("-10.00")),
    ("prix TTC de 100 € HT à 20 %", "ttc_depuis_ht", Decimal("120.00")),
    ("100 € HT à 20 %, combien TTC ?", "ttc_depuis_ht", Decimal("120.00")),
    ("prix hors taxes de 120 € TTC à 20 %", "ht_depuis_ttc", Decimal("100.00")),
    ("montant hors taxe de 100 euros toutes taxes comprises à 5,5 %", "ht_depuis_ttc", Decimal("94.79")),
    ("marge : vente 25,50 achat 10", "marge_commerciale", Decimal("15.50")),
    ("échéance de la facture du 31/01/2027 à 30 jours", "echeance", date(2027, 3, 2)),
    ("échéance à 45 jours après le 1er mars 2027", "echeance", date(2027, 4, 15)),
    ("combien de jours entre le 2027-01-01 et le 31.01.2027 ?", "ecart_en_jours", 30),
    ("vérifie le SIREN 732 829 320", "siren_valide", True),
    ("vérifie le SIREN 732 829 321", "siren_valide", False),
    ("IBAN FR76 3000 6000 0112 3456 7890 189 valide ?", "iban_valide", True),
])
def test_voie_exacte(routeur, demande, intention, resultat):
    reponse = routeur.router(demande)
    assert (reponse.voie, reponse.intention, reponse.resultat, reponse.motif) == (EXACTE, intention, resultat, "")
    assert routeur.router(unicodedata.normalize("NFD", demande)) == reponse  # accents décomposés


@pytest.mark.parametrize("demande", [
    "à 30 jours, quelle échéance pour une facture du 15/01/2027 ?", "732 829 320 est-il un numéro SIREN valide ?"])
def test_voie_predite(routeur, demande):
    reponse = routeur.router(demande)
    assert reponse.voie == PREDITE and reponse.confiance >= routeur.seuil
    assert reponse.resultat in (date(2027, 2, 14), True)


@pytest.mark.parametrize(("demande", "motif"), [
    ("TVA de 1.200 € à 20 %", "illisible"),  # mille deux cents, ou un virgule deux ?
    ("TVA de (50) € à 20 %", "illisible"),
    ("TVA de 1200k à 20 %", "illisible"),
    ("TVA de 100 $ à 20 %", "illisible"),
    ("TVA de 10-20 à 20 %", "illisible"),
    ("TVA du 31/12/26 à 20 %", "illisible"),
    ("TVA de " + "9" * 21 + " € à 20 %", "illisible"),
    ("calcule le montant de la TVA de 100 usd à 20 %", "unité inconnue"),
    ("calcule le double de la TVA de 100 € HT à 20 %", "insuffisante"),
    ("TVA et taxes de 100 € à 20 %", "insuffisante"),
    ("numéro SIREN 732829320 non valide ?", "unité inconnue"),
    ("SIREN 732829320 siren pas numéro valide contrôle", "négation"),
    ("échéance facture à 30 jours", "valeurs manquantes"),
    ("marge 10 25", "valeurs manquantes, en trop ou ambiguës"),
    ("échéance du 31/02/2027 à 30 jours", "valeur refusée"),
    ("échéance du 01/01/2027 à 99999999999 jours", "valeur refusée"),
    ("TVA de 100 € à 120 %", "valeur refusée"),
    ("1 200 € 20 %", "aucun mot"),
    ("", "aucun mot"),
    ("tva " * 200, "caractères"),
])
def test_abstentions(routeur, demande, motif):
    reponse = routeur.router(demande)
    assert reponse.voie == ABSTENTION and motif in reponse.motif and reponse.resultat is None


def test_voie_predite_fermee_sans_certificat():
    assert "non certifiée" in RouteurZeroToken().router("732 829 320 est-il un numéro SIREN valide ?").motif


def test_les_marques_ne_se_contrefont_pas():
    assert rt.lire("TVA N D J ꟼ") == (["tva", "n", "j", "ꟼ"], [])
    assert rt.lire("sous-total, l'an : 3,5 %.") == (["sous", "total", "an", "T"], ["3.5"])
    assert rt._cents(Decimal("0.125")) == Decimal("0.13")


def test_certificat(routeur):
    certificat = routeur.certifier()
    assert certificat == routeur.certifier()
    assert certificat["verdict"] == "PROUVE_Z3" and certificat["erreurs"] == 0
    assert all(routeur.router(d).voie == ABSTENTION or routeur.router(d).intention == a for d, a in rt.EXEMPLES)


def test_un_exemple_faux_releve_le_seuil_ou_refuse():
    demande = "732 829 320 est-il un numéro SIREN valide svp urgent ?"
    instance = RouteurZeroToken()
    instance.certifier([], 300)
    assert instance.router(demande).voie == PREDITE
    certificat = instance.certifier([(demande, None)], 300)
    assert certificat["seuil"] > 300 and instance.router(demande).voie == ABSTENTION
    with pytest.raises(ErreurRouteur, match="comprise comme"):
        instance.certifier([("vérifie le SIREN 732829320", None)])
    assert instance.seuil is None


CATALOGUE_SERRE = [Intention(nom, (tournure,), lambda x: x) for nom, tournure in (
    ("i", "alpha beta {x:nombre}"), ("k", "alpha kappa {x:nombre}"), ("l", "alpha lambda {x:nombre}"),
    ("m", "beta mu {x:nombre}"), ("j", "iota {x:nombre}"))]


def bascules(routeur, demandes, mots):
    """Changements d'intention causés par un mot ajouté, cherchés par essais et non par Z3."""
    trouvees = []
    for demande in demandes:
        avant = routeur.router(demande)
        for mot in mots:
            apres = routeur.router(f"{mot} {demande}")
            if ABSTENTION not in (avant.voie, apres.voie) and avant.intention != apres.intention:
                trouvees.append((demande, mot))
    return trouvees


def test_la_marge_prouvee_resiste_a_tous_les_essais():
    instance = RouteurZeroToken(CATALOGUE_SERRE)
    certificat = instance.certifier([], 300)
    mots = [*instance._poids, "inconnu"]
    demandes = [" ".join((*sac, "5")) for n in range(1, len(mots) + 1) for sac in combinations(mots, n)]
    assert sum(instance.router(d).voie != ABSTENTION for d in demandes) > 5
    assert bascules(instance, demandes, mots) == []
    instance.marge = certificat["marge"] - 1  # la plus petite marge prouvée : un cran de moins, et un mot suffit
    temoin = certificat["contre_exemple_sous_la_marge"]
    (ajoute,) = set(temoin["apres"]) - set(temoin["avant"])
    assert bascules(instance, [" ".join((*temoin["avant"], "5"))], [ajoute])


def test_aucune_bascule_depuis_les_tournures_connues(routeur):
    valeurs = {"N": "12", "D": "1,5", "M": "3 €", "T": "20 %", "J": "01/01/2027", "I": "FR7630006000011234567890189"}
    demandes = [" ".join(valeurs.get(j, j) for j in forme.split()) for forme in list(routeur._table)[::7]]
    assert all(routeur.router(d).voie == EXACTE for d in demandes)
    assert bascules(routeur, demandes, [*routeur._poids, "inconnu"]) == []


@pytest.mark.parametrize(("tournures", "message"), [
    ((("a", "total {x:nombre}"), ("b", "total {x:nombre}")), "deux lectures"),
    ((("a", "total {x:couleur}"),), "type inconnu"),
    ((("a", "total"),), "chaque valeur"),
    ((("a", "total {x:nombre} {x:nombre}"),), "chaque valeur"),
    ((("a", "{x:montant} " * 1 + "[un|deux|trois|quatre|cinq|six|sept|huit|neuf] " * 5),), "plus de"),
])
def test_catalogues_refuses(tournures, message):
    with pytest.raises(ErreurRouteur, match=message):
        RouteurZeroToken([Intention(nom, (t,), lambda x: x) for nom, t in tournures])


def test_mot_qui_change_l_intention_d_une_tournure_connue():
    instance = RouteurZeroToken([Intention("a", ("total {x:nombre}",), int), Intention("b", ("total net {x:nombre}",), int)])
    with pytest.raises(ErreurRouteur, match="si l'on retire « net »"):
        instance.certifier([])


def test_moins_de_50_microsecondes(routeur):
    def mediane(demande):
        durees = []
        for _ in range(300):
            depart = time.perf_counter_ns()
            routeur.router(demande)
            durees.append(time.perf_counter_ns() - depart)
        return statistics.median(durees) / 1000
    for demande in ("quelle est la TVA de 1 200,50 € à 20 % ?", "732 829 320 est-il un numéro SIREN valide ?"):
        assert min(mediane(demande) for _ in range(5)) < 50


def test_banc():
    bilan = rt.mesurer(tours=5)
    assert [v["voie"] for c, v in bilan.items() if " " in c] == [EXACTE, EXACTE, PREDITE, ABSTENTION]
