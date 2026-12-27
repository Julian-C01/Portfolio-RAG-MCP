"""Sanglier d'Érymanthe (v1.54, étape 65) : réparation de l'encodage, des confusions d'OCR, des bandeaux de page,
des colonnes et des césures ; lecture des montants, doutes et montants illisibles, totaux de contrôle, preuve Z3,
certificat SHA-256, banc de 80 documents corrompus, latence et outil MCP."""
from __future__ import annotations

import asyncio
import json
import random
import re
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

import pytest
import z3

from src import sanglier_ingestion_chaotique as sg

RACINE = Path(__file__).resolve().parents[1]
CERTIFIE, ALERTE = sg.INGESTION_CERTIFIEE_Z3, sg.ALERTE_DERIVE_NUMERIQUE_Z3
PHRASE = "L’échéance du 3 août : 1 234,50 € à régler « dès réception » — où ? À Besançon, cœur du réseau… PIÈCE ‘A’"
BANC = sg.generer_banc_chaos()


def _montants(resultat) -> list:
    return [(Decimal(m["valeur"]), m["devise"]) for m in resultat.certificat.montants]


def _violes(resultat) -> list:
    return [fiche for fiche in resultat.certificat.invariants if not fiche["respecte"]]


def _encoder(texte: str) -> str:
    return sg.NormaliseurEncodageEtBruit().reparer_encodage(texte)[0]


def _paginer(texte: str) -> tuple:
    return sg.NormaliseurEncodageEtBruit().retirer_entetes_pieds(texte)


def _recoller(texte: str) -> str:
    return sg.NormaliseurEncodageEtBruit().recoller_cesures(texte)[0]


def _colonnes(texte: str) -> tuple:
    texte, blocs = sg.ReconstructeurColonnesChaotiques().reconstruire(texte)
    return texte, [bloc["decision"] for bloc in blocs]


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


# ------------------------------------------------------------------------------------------ encodage
@pytest.mark.parametrize("niveaux", [(False,), (True,), (False, False), (True, True), (False, True), (False,) * 3])
def test_mojibake_simple_double_et_triple(niveaux):
    sale = PHRASE
    for latin1 in niveaux:
        sale = sg._mal_lire(sale, latin1)
    assert sale != PHRASE and "Ã" in sale
    texte, compte = sg.NormaliseurEncodageEtBruit().reparer_encodage(sale)
    assert texte == PHRASE.replace("—", "-") and compte["mojibake"] > 0
    resultat = sg.dompter(sale)
    assert resultat.statut == CERTIFIE and _montants(resultat) == [(Decimal("1234.50"), "EUR")]


@pytest.mark.parametrize("texte", [
    "LIBERTÉ » et CAFÉ’S", "São Tomé, Łódź, Škoda, naïf, ÇA, œuf, Noël", "LUNEDÌ’ e MARTEDÌ”", "5 Å ; 10 Å",
    "l’été « bleu » coûte 5 €", "Â la carte", "x² + y³ = 10 °C", "日本語 et Ελλάδα", "ligne 1\n\nligne 3\n"])
def test_texte_sain_inchange(texte):
    assert _encoder(texte) == texte


def test_majuscule_accentuee_suivie_d_une_insecable_n_est_pas_decodee():
    assert _encoder("LIBERTÉ\u00a0» et 5 Å\u00a0;") == "LIBERTÉ » et 5 Å ;"


@pytest.mark.parametrize(("sale", "propre"), [
    ("prix\xa0: 500\xa0\x80 \x96 l\x92\x9cuvre\x85", "prix : 500 € - l’œuvre…"),
    ("un\u00a0deux\u202ftrois\u2009quatre\u3000cinq", "un deux trois quatre cinq"),
    ("a\u200bb\ufeffc\x00d\x07e\u202ef", "abcdef"),
    ("fin  \r\nsuite\t\rautre\u2028encore\x0bbas", "fin\nsuite\nautre\nencore\nbas"),
    ("2019\u20132020 ; peut\u2011être ; mot \u2014 mot", "2019-2020 ; peut-être ; mot - mot"),
    ("perdu \ud800 ici", "perdu \ufffd ici"),
    ("Ã€ lâ€™Ã©chÃ©ance, dÃ©jÃ  500 â‚¬", "À l’échéance, déjà 500 €"),
    ("500Ã‚Â € et cafÃƒÂ©", "500 € et café")])
def test_espaces_tirets_invisibles_et_octets_cp1252(sale, propre):
    assert _encoder(sale) == propre


def test_forme_decomposee_recomposee_meme_mal_decodee():
    texte = "Le contrôle a été clôturé à Besançon : 500 €"
    decompose = unicodedata.normalize("NFD", texte)
    assert decompose != texte and _encoder(decompose) == texte
    assert _encoder(sg._mal_lire(decompose, False)) == _encoder(sg._mal_lire(decompose, True)) == texte
    assert sg.dompter(sg._mal_lire(decompose, False)).statut == CERTIFIE


@pytest.mark.parametrize(("sale", "valeur"), [
    ("solde : \u2212500 €", "-500"), ("solde : \u2212 500 €", "-500"), ("solde : -500 €", "-500"),
    ("solde \u2014500 €", "500"), ("solde \u2014 500 €", "500"), ("100 \u2212 50 €", "50"),
    ("entre 100-500 €", "500")])
def test_signe_moins_garde_et_tiret_jamais_pris_pour_un_signe(sale, valeur):
    resultat = sg.dompter(sale)
    assert resultat.statut == CERTIFIE and _montants(resultat) == [(Decimal(valeur), "EUR")]


def test_trait_conditionnel_cesure_en_fin_de_ligne_rien_ailleurs():
    assert sg.dompter("de main\u00ad\ntenance").texte_repare == "de maintenance"
    assert sg.dompter("main\u00adtenance à 5\u00ad00 €\u00ad\nsuite").texte_repare == "maintenance à 500 €\nsuite"


def test_compte_des_reparations_par_nature():
    _, compte = sg.NormaliseurEncodageEtBruit().reparer_encodage("Ã©tÃ©\u00a0: 5\u2013\u200b7 \x80")
    assert compte == {"mojibake": 2, "cp1252": 1, "espaces": 1, "tirets": 1, "invisibles": 1}
    assert not any(sg.NormaliseurEncodageEtBruit().reparer_encodage("été : 5-7 €")[1].values())


# ------------------------------------------------------------------------------------------ bandeaux de page
def test_entetes_et_pieds_repetes_retires_et_rendus():
    page = "Société Orion\nConfidentiel\n\n{}\n\nwww.orion.example\nPage {}/3"
    sale = "\f".join(page.format(corps, i) for i, corps in enumerate(
        ("Le contrat est", "signé par les deux parties.", "Il prend effet demain."), 1))
    texte, retirees, gardees, retire = _paginer(sale)
    assert texte == "Le contrat est\nsigné par les deux parties.\n\nIl prend effet demain."
    assert {(ligne["ligne"], ligne["zone"]) for ligne in retirees} == {
        ("Société Orion", "HAUT"), ("Confidentiel", "HAUT"), ("www.orion.example", "BAS"), ("Page 1/3", "BAS")}
    assert all(ligne["pages"] == 3 for ligne in retirees) and not gardees and retire.count("Page ") == 3
    folios = sale.replace("\f", "\n")
    assert _paginer(folios)[0] == texte and sg.dompter(sale).statut == CERTIFIE


def test_ligne_repetee_qui_porte_un_montant_jamais_retiree():
    sale = "\f".join(f"SARL au capital de 10 000,00 €\nTexte {mot}." for mot in ("un", "deux", "trois"))
    texte, retirees, gardees, _ = _paginer(sale)
    assert texte.count("10 000,00 €") == 3 and not retirees
    assert gardees == [{"ligne": "SARL au capital de 10 000,00 €", "zone": "HAUT", "pages": 3}]
    assert len(sg.dompter(sale).certificat.montants) == 3


@pytest.mark.parametrize("ligne", ["Article {}", "Facture n° 2024-{}", "Service 24-{}", "Report {}00", "{} pièces"])
def test_ligne_numerotee_en_tete_de_page_n_est_pas_un_folio(ligne):
    sale = "\f".join(f"{ligne.format(i)}\nTexte {mot}." for i, mot in enumerate(("un", "deux", "trois"), 1))
    texte, retirees, _, _ = _paginer(sale)
    assert not retirees and all(ligne.format(i) in texte for i in (1, 2, 3))


@pytest.mark.parametrize("ligne", ["Page {}", "{}", "- {} -", "p. {}", "Rapport - {}", "{}/3", "Folio {} sur 3"])
def test_folio_retire_quelle_que_soit_son_ecriture(ligne):
    sale = "\f".join(f"Texte {mot}.\n{ligne.format(i)}" for i, mot in enumerate(("un", "deux", "trois"), 1))
    assert _paginer(sale)[0] == "Texte un.\n\nTexte deux.\n\nTexte trois."


def test_pages_cas_limites():
    assert _paginer("une seule page") == ("une seule page", [], [], "")
    assert _paginer("\fune page\f \f")[0] == "une page"
    assert _paginer("un\fdeux")[0] == "un\ndeux"
    assert _paginer("Page 1\nmot\nPage 7\nmot")[0] == "Page 1\nmot\nPage 7\nmot"    # numéros qui ne se suivent pas
    identiques = "\f".join(["Même texte."] * 3)
    texte, retirees, _, retire = _paginer(identiques)
    assert texte == "" and retirees[0]["pages"] == 3 and retire.count("Même texte.") == 3


def test_mot_coupe_entre_deux_pages():
    sale = "En-tête\nLa main-\nPage 1\f" + "En-tête\ntenance est due.\nPage 2"
    assert sg.dompter(sale).texte_repare == "La maintenance est due."


# ------------------------------------------------------------------------------------------ césures
@pytest.mark.parametrize(("sale", "propre"), [
    ("le trait-\nement du dossier", "le traitement du dossier"), ("trait- \n  ement", "traitement"),
    ("la sous-\ntraitance", "la sous-traitance"), ("la sous-\ncription", "la souscription"),
    ("le non-\nrespect", "le non-respect"), ("non-\nobstant", "nonobstant"), ("peut-\nêtre", "peut-être"),
    ("un avan-\ntage", "un avantage"), ("l'avant-\nprojet", "l'avant-projet"), ("l'avant-\nage", "l'avantage"),
    ("Saint-\nDenis", "Saint-Denis"), ("SAINT-\nDENIS", "SAINT-DENIS"), ("la sainte-\nté", "la sainteté"),
    ("la TVA-\nexigible", "la TVA-exigible"), ("CONTRE-\nPARTIE", "CONTREPARTIE"),
    ("c'est-\nà-dire", "c'est-à-dire"), ("arc-en-\nciel", "arc-en-ciel"), ("vingt-\ndeux", "vingt-deux"),
    ("procès-\nverbal", "procès-verbal"), ("a-t-\nil", "a-t-il"), ("celui-\nci", "celui-ci"),
    ("un porte-\navions et ses porte-avions", "un porte-avions et ses porte-avions"),
    ("le porte-\nfeuille et son portefeuille", "le portefeuille et son portefeuille"),
    ("2023-\n2024", "2023-\n2024"), ("- un\n- deux", "- un\n- deux"), ("fin -\nsuite", "fin -\nsuite")])
def test_cesures(sale, propre):
    assert _recoller(sale) == propre


def test_cesures_comptees():
    assert sg.NormaliseurEncodageEtBruit().recoller_cesures("trait-\nement et sous-\ntraitant") == (
        "traitement et sous-traitant", 1, 1)
    assert sg.NormaliseurEncodageEtBruit().normaliser("Le mÃ©ca-\nnisme\u00a0!") == "Le mécanisme !"


# ------------------------------------------------------------------------------------------ OCR : nombres
@pytest.mark.parametrize(("sale", "propre", "contexte"), [
    ("Montant : 1O 5OO,OO €", "Montant : 10 500,00 €", sg.MONTANT),
    ("Total : l 5OO,OO €", "Total : 1 500,00 €", sg.MONTANT),
    ("Total : l 500,00 €", "Total : 1 500,00 €", sg.MONTANT), ("prix : lO EUR", "prix : 10 EUR", sg.MONTANT),
    ("soit I 5OO,OO € net", "soit 1 500,00 € net", sg.MONTANT), ("O,5O € et l,5O €", "0,50 € et 1,50 €", sg.MONTANT),
    ("1.5OO,OO €", "1.500,00 €", sg.MONTANT), ("CHF 1'5OO.OO", "CHF 1'500.00", sg.MONTANT),
    ("$1,5OO.OO", "$1,500.00", sg.MONTANT), ("-$5OO.OO", "-$500.00", sg.MONTANT), ("lOO €", "100 €", sg.MONTANT),
    ("solde : -1O 5OO,OO €", "solde : -10 500,00 €", sg.MONTANT), ("5OO€ et 5OOk€", "500€ et 500k€", sg.MONTANT),
    ("une somme d'1 5OO €", "une somme d'1 500 €", sg.MONTANT), ("reste O €", "reste 0 €", sg.MONTANT),
    ("1 OOO OOO €", "1 000 000 €", sg.MONTANT), ("total 1OO,OO", "total 100,00", sg.MONTANT),
    ("5O % et l2,5O % et lO %", "50 % et 12,50 % et 10 %", sg.POURCENTAGE),
    ("le 12/O3/2O24", "le 12/03/2024", sg.DATE),
    ("le 3l décembre 2O24", "le 31 décembre 2024", sg.DATE), ("le ler mars 2O24", "le 1er mars 2024", sg.DATE),
    ("Il mars 2024 ; ll mars 2024", "11 mars 2024 ; 11 mars 2024", sg.DATE), ("2O24-12-O1", "2024-12-01", sg.DATE),
    ("Tél. O1 42 68 53 OO", "Tél. 01 42 68 53 00", sg.SUITE),
    ("SIRET 732 829 32O OOO74", "SIRET 732 829 320 00074", sg.SUITE),
    ("facture n° 1O2", "facture n° 102", sg.NOMBRE),
    ("12 OOO unités et 1O,5 m", "12 000 unités et 10,5 m", sg.NOMBRE),
    ("2O24-2O25", "2024-2025", sg.NOMBRE)])
def test_ocr_nombres_repares_dans_leur_contexte(sale, propre, contexte):
    texte, journal, _ = sg.ReparateurOCRContextuel().reparer_nombres(sale)
    assert texte == propre and {entree.contexte for entree in journal} == {contexte}
    assert len(journal) == sum(a != b for a, b in zip(sale, propre, strict=True))
    assert all((sale[e.position], texte[e.position]) == (e.avant, e.apres) for e in journal)
    assert sg.ReparateurOCRContextuel.defaire(texte, journal) == sale
    assert sg.dompter(sale).statut == CERTIFIE and sg.dompter(sale).texte_repare == propre


@pytest.mark.parametrize("texte", [
    "Il est dû", "10l d'huile", "5 l d'eau", "H2O, CO2, O2, A4, B2B, G20", "Il mars au pas", "prix au l €",
    "IO et OI",
    "le 3l/O2/2O24", "1Oh30 et 1OOkm", "1O.O.O.1", "réf. 1O2 et code 5O2", "o 500 €\no 300 €",
    "Louis XIII, Annexe II",
    "zone EURO : 10 €", "en € l'unité : 10 €", "Zone I 500,00 €", "Tranche II 500,00 €", "l'OCDE et l'ONU",
    "O 500,00 €", "OLIO, Iol, lOl", "chapitre 3l"])
def test_ocr_rien_n_est_touche_hors_contexte(texte):
    assert sg.ReparateurOCRContextuel().reparer(texte)[:2] == (texte, [])


@pytest.mark.parametrize(("texte", "motif"), [
    ("le 3l/O2/2O24", "DATE_INVALIDE"), ("10l d'huile", "UNITE_OU_INDICE"), ("réf. 1O2", "CODE_POSSIBLE"),
    ("Il 5OO,OO €", "GROUPE_DE_TETE"), ("prix au l €", "PAS_UN_NOMBRE")])
def test_ocr_jetons_laisses_avec_leur_motif(texte, motif):
    _, _, laisses = sg.ReparateurOCRContextuel().reparer_nombres(f"1OO\n{texte}")
    assert [(entree["motif"], entree["ligne"]) for entree in laisses] == [(motif, 2)]


# ------------------------------------------------------------------------------------------ OCR : mots
@pytest.mark.parametrize(("sale", "propre"), [
    ("C0NTRAT", "CONTRAT"), ("c0ntrat", "contrat"), ("C0ntrat", "Contrat"), ("c00pération", "coopération"),
    ("d'Éc0le", "d'École"), ("pr0t0c0le", "protocole"), ("0rdre", "0rdre"), ("zér0", "zér0")])
def test_ocr_mots(sale, propre):
    texte, journal, _ = sg.ReparateurOCRContextuel().reparer_mots(sale)
    assert texte == propre and sg.ReparateurOCRContextuel.defaire(texte, journal) == sale
    assert all(entree.contexte == sg.MOT and entree.avant == "0" for entree in journal)


@pytest.mark.parametrize(("texte", "motif"), [
    ("N0M", "MOT_COURT"), ("xK0mPq", "CASSE_MELEE"), ("f0ad", "HEXADECIMAL_POSSIBLE"),
    ("réf. ABC0GHT", "CODE_POSSIBLE")])
def test_ocr_mots_laisses(texte, motif):
    rendu, journal, laisses = sg.ReparateurOCRContextuel().reparer_mots(texte)
    assert rendu == texte and not journal and [entree["motif"] for entree in laisses] == [motif]


@pytest.mark.parametrize("texte", [
    "www.c0ntrat.fr", "a@c0ntrat.fr", "c0ntrat.fr", "C:\\d0ssier\\", "id=c0ntrat", "x_c0ntrat"])
def test_ocr_mots_adresses_et_identifiants_intacts(texte):
    assert sg.ReparateurOCRContextuel().reparer_mots(texte)[0] == texte


def test_defaire_refuse_un_journal_etranger():
    _, journal, _ = sg.ReparateurOCRContextuel().reparer("1OO €")
    for texte in ("un autre texte", ""):
        with pytest.raises(sg.ErreurSanglier, match="étranger"):
            sg.ReparateurOCRContextuel.defaire(texte, journal)


# ------------------------------------------------------------------------------------------ colonnes
GAUCHE = ("Le prestataire assure la", "maintenance des équipements", "et remet un rapport après",
          "chaque intervention.")
DROITE = ("Le client règle les factures", "à trente jours, sous réserve", "de la réception conforme des",
          "livrables attendus.")


def _cote_a_cote(*colonnes, ecart: int = 4) -> str:
    largeurs = [max(map(len, colonne)) + ecart for colonne in colonnes]
    return "\n".join("".join(c.ljust(n) for c, n in zip(rangee, largeurs, strict=True)).rstrip()
                     for rangee in zip(*colonnes, strict=True))


@pytest.mark.parametrize("ecart", [2, 3, 9])
def test_deux_colonnes_de_prose_remises_bout_a_bout(ecart):
    texte, decisions = _colonnes(f"TITRE\n\n{_cote_a_cote(GAUCHE, DROITE, ecart=ecart)}\n\nFin.")
    assert decisions == [sg.REORDONNE]
    assert texte == "TITRE\n\n" + "\n".join(GAUCHE) + "\n\n" + "\n".join(DROITE) + "\n\nFin."


def test_trois_colonnes_et_colonne_droite_plus_haute():
    milieu = ("Toute modification fait l’objet", "d’un avenant signé par les", "deux parties avant le début",
              "des travaux.")
    texte, decisions = _colonnes(_cote_a_cote(GAUCHE, milieu, DROITE))
    assert decisions == [sg.REORDONNE] and texte == "\n\n".join("\n".join(c) for c in (GAUCHE, milieu, DROITE))
    decale = _cote_a_cote(("", *GAUCHE), (*DROITE[:-1], "livrables attendus et", "des pièces."))
    assert _colonnes(decale)[0].startswith("\n".join(GAUCHE))


def test_phrase_et_mot_coupes_d_une_colonne_a_l_autre():
    gauche = (*GAUCHE[:3], "chaque interven-")
    droite = ("tion, puis le client règle les", *DROITE[1:])
    assert "chaque intervention, puis le client" in sg.dompter(_cote_a_cote(gauche, droite)).texte_repare


def test_colonnes_separees_par_des_tabulations():
    texte, decisions = _colonnes("\n".join(f"{g}\t{d}" for g, d in zip(GAUCHE, DROITE, strict=True)))
    assert decisions == [sg.REORDONNE] and texte == "\n".join(GAUCHE) + "\n\n" + "\n".join(DROITE)


@pytest.mark.parametrize("tableau", [
    ("Désignation        Quantité   Prix\nLicence annuelle   10         500,00 €\n"
     "Formation          2          1 200,00 €\n"
     "Total              12         1 700,00 €"),
    "Poste\tMontant\nLicence\t500,00 €\nFormation\t200,00 €",
    ("Client :      Société Orion\nAdresse :     12 rue des Lilas\nVille :       Besançon\n"
     "Contact :     Service achats"),
    ("chiffre d'affaires net      montant des ventes hors taxes de l'exercice\n"
     "résultat avant impôt        différence entre produits et charges de l'exercice\n"
     "capacité d'autofinancement  ressources dégagées par l'activité de l'entreprise")])
def test_tableau_formulaire_et_glossaire_intacts(tableau):
    texte, decisions = _colonnes(tableau)
    assert texte == tableau and sg.REORDONNE not in decisions and sg.dompter(tableau).texte_repare == tableau


def test_deux_lignes_ne_font_pas_une_colonne():
    assert _colonnes(_cote_a_cote(GAUCHE[:2], DROITE[:2])) == (_cote_a_cote(GAUCHE[:2], DROITE[:2]), [])


# ------------------------------------------------------------------------------------------ lecture des montants
@pytest.mark.parametrize(("texte", "attendus"), [
    ("1 234,50 €", ["1234.50 EUR"]), ("1234.50 EUR", ["1234.50 EUR"]), ("1.234,50 euros", ["1234.50 EUR"]),
    ("1,234.50 $", ["1234.50 USD"]), ("£12.5", ["12.50 GBP"]), ("CHF 1'234.50", ["1234.50 CHF"]),
    ("1,5 M€ et 20 k€ et 2 Md€", ["1500000.00 EUR", "20000.00 EUR", "2000000000.00 EUR"]),
    ("1.234 €", ["1234.00 EUR"]),
    ("0.125 €", ["0.125 EUR"]), ("1,234 €", ["1.234 EUR"]), ("total 1 234,50", ["1234.50"]),
    ("total 1234.50", ["1234.50"]),
    ("12,50 % et 12,50 kg et 12,50 m²", []), ("article 4.12", []), ("le 12.05.2024", []), ("v1.53.0", []),
    ("3 pages, 12 lots", []), ("(500 €)", ["500.00 EUR"]), ("-500 € et +20 €", ["-500.00 EUR", "20.00 EUR"]),
    ("en 2024 500 €", ["500.00 EUR"]), ("_500 €_ **20 €** |30 €|", ["500.00 EUR", "20.00 EUR", "30.00 EUR"])])
def test_lecture_des_montants(texte, attendus):
    lus = [f"{sg._ecrire(x.micro)} {x.devise}".strip() for x in sg.lire_strict(texte)]
    brut, doutes, illisibles, _ = sg.lire_brut(texte)
    assert lus == attendus
    assert [(x.micro, x.devise) for x in brut] == [(x.micro, x.devise) for x in sg.lire_strict(texte)]
    assert not doutes and not illisibles


def test_lecteur_du_brut_lit_toutes_les_formes_corrompues():
    """Il ne passe pas par le décodeur du réparateur : table inverse, bâtie en encodant."""
    propre = "Total\u00a0: \u22121\u202f234,50\u00a0€ puis 20\u00a0£"
    for niveaux in ((False,), (True,), (False, False), (True, True), (True, False), (False, False, False)):
        sale = propre
        for latin1 in niveaux:
            sale = sg._mal_lire(sale, latin1)
        assert [(x.micro, x.devise) for x in sg.lire_brut(sale)[0]] == [(-1_234_500_000, "EUR"), (20_000_000, "GBP")]


def test_ecriture_exacte_et_micro():
    assert [sg._ecrire(n) for n in (0, 1, -1_500_000, 1_234_560_000)] == ["0.00", "0.000001", "-1.50", "1234.56"]
    assert sg._micro("12", "5") == 12_500_000 and sg._micro("12", "", "-", 1000) == -12_000_000_000
    assert sg._micro("1" * 16, "") is None
    ligne = sg._numeroter("a\nb\nc")
    assert [ligne(i) for i in range(5)] == [1, 1, 2, 2, 3]


# ------------------------------------------------------------------------------------------ illisible et ambigu
@pytest.mark.parametrize("texte", [
    "1 2S0,00 €", "1 S00 000,00 €", "BSS,00 €", "51B,31 €", "1 2\ufffd0,00 €", "9 09\ufffd,00 €", "Z0 €",
    "1 234 ,50 €",
    "1,2,3 €", "TTC500 €", "12.05.2024 €", "total \ufffd 500,00 €", "1234567890123456 €", "1 2S0,00",
    "12 345 678 901 234 567 890 123 €", "12 345 678 901 234 567 890 123,00", "1 SOO €", "l SOO,OO €", "SOO €",
    "5OOB €",
    "$1S0.00", "5S0k€", "1 250,S0", "1? 500,00 €", "soit 1.S00,00 €", "\ufffd 500,00 €", "500 \ufffd",
    "1\ufffd496 105,57 €",
    "39Z'433.39 €", "38,35z,bgD.84 €", "073 551,79 €", "7B3 sBB\ufffdsZ €", "1 SOO 000,00 €"])
def test_montant_illisible_bloque_la_certification(texte):
    resultat = sg.dompter(f"Il reste {texte}")
    assert resultat.statut == ALERTE and sg.MONTANT_ILLISIBLE in resultat.certificat.motifs
    assert resultat.certificat.illisibles and resultat.texte_repare == f"Il reste {texte}"


@pytest.mark.parametrize(("texte", "motif", "retenue", "autre"), [
    ("Il 500,00 € restent", "GROUPE_DE_TETE", "500.00", "11500.00"),
    ("Secteur I 500,00 €", "GROUPE_DE_TETE", "500.00", "1500.00"),
    ("5 l 500,00 €", "GROUPE_DE_TETE", "500.00", "1500.00"),
    ("vaut l'530.89 CHF", "GROUPE_DE_TETE", "530.89", "1530.89"),
    ("vaut S 500,00 €", "CONFUSION_POSSIBLE", "500.00", "5500.00"),
    ("vaut GIz 500,00 €", "CONFUSION_POSSIBLE", "500.00", "612500.00"),
    ("soit 1S 500,00 €", "CONFUSION_POSSIBLE", "500.00", "15500.00"),
    ("soit -B2 500,00 €", "CONFUSION_POSSIBLE", "500.00", "-82500.00"),
    ("vaut 1 234, 50 €", "VIRGULE_ISOLEE", "50.00", "1234.50"),
    ("un prix de 10\n500,00 € net", "COUPE_EN_FIN_DE_LIGNE", "500.00", "10500.00"),
    ("TOTAL : 1O\n5OO,OO €", "COUPE_EN_FIN_DE_LIGNE", "500.00", "10500.00"),
    ("soit 10  500,00 €", "DOUBLE_ESPACE", "500.00", "10500.00")])
def test_lecture_ambigue_signalee_puis_tranchee_par_le_total(texte, motif, retenue, autre):
    resultat = sg.dompter(texte)
    fiche, = resultat.certificat.lectures_ambigues
    assert resultat.statut == ALERTE and resultat.certificat.motifs == (sg.LECTURE_AMBIGUE,)
    assert (fiche["motif"], fiche["lecture_retenue"], fiche["autre_lecture"]) == (motif, retenue, autre)
    leve = sg.dompter(texte, {"somme_attendue": retenue})
    assert leve.statut == CERTIFIE and leve.certificat.lectures_ambigues[0]["levee_par_le_total"]
    contredit = sg.dompter(texte, {"somme_attendue": autre})
    assert contredit.certificat.motifs == (sg.SOMME_ATTENDUE, sg.LECTURE_AMBIGUE)
    assert contredit.certificat.lectures_ambigues[0]["lecture_suggeree"] == autre


@pytest.mark.parametrize("texte", [
    "archive bz2.gz, plan B1.50 et 20 €", "combien ? 500 €", "un bol, 20 €", "T3 750,00 €", "Zone I 500,00 €",
    "Lot B 500,00 €", "Maintenance      10  500,00 €", "\ufffd 500,00 €\n\ufffd 300,00 €",
    "Plan B 1 500,00 €", "Revêtement de sol 500,00 €", "Disque 10 GO 500 €", "Loyer,500 €;Charges,20,50 €",
    "N\ufffd2024 : 500 €",
    "les 12 \ufffdtages : 5 €", "env.500 € par mois", "Chiffre du Q1 500,00 €", "Budget DSI 500,00 €"])
def test_repere_colonne_ou_puce_ne_font_pas_un_doute(texte):
    assert sg.dompter(texte).statut == CERTIFIE


def test_total_ne_leve_pas_un_doute_que_deux_combinaisons_expliquent():
    texte = "Secteur I 500,00 €\nSecteur I 300,00 €"
    assert sg.dompter(texte, {"somme_attendue": 800}).statut == CERTIFIE
    ambigu = sg.dompter(texte, {"somme_attendue": 1800}).certificat    # 1 500 + 300 ou 500 + 1 300
    assert sg.LECTURE_AMBIGUE in ambigu.motifs
    assert not any("lecture_suggeree" in fiche for fiche in ambigu.lectures_ambigues)
    unique = sg.dompter(texte, {"somme_attendue": 2800}).certificat
    assert [fiche["lecture_suggeree"] for fiche in unique.lectures_ambigues] == ["1500.00", "1300.00"]
    large = sg.dompter(texte, {"somme_attendue": 800, "tolerance": 1000}).certificat    # tolérance trop large
    assert large.motifs == (sg.LECTURE_AMBIGUE,)


def test_doute_leve_par_la_somme_de_sa_seule_devise():
    texte = "Secteur I 500,00 € et 20,00 $"
    assert sg.dompter(texte, {"somme_attendue": {"EUR": 500, "USD": 20}}).statut == CERTIFIE
    assert sg.dompter(texte, {"somme_attendue": {"USD": 20}}).certificat.motifs == (sg.LECTURE_AMBIGUE,)


def test_caracteres_perdus_ailleurs_avertissement_sans_blocage():
    resultat = sg.dompter("Le tr\ufffds long contrat : 500,00 €")
    assert resultat.statut == CERTIFIE and "1 caractère(s) perdu(s)" in resultat.certificat.avertissements[0]


# ------------------------------------------------------------------------------------------ totaux de contrôle
RELEVE = "Loyer : 1 2OO,OO €\nCharges : 15O,5O €\nCaution : 2 4OO,OO €"


@pytest.mark.parametrize("regles", [
    None, "", "  ", "{}", {}, '{"somme_attendue": 3750.50}', '{"somme_attendue": "3 750,50 €"}',
    {"somme_attendue": 3750.5}, {"somme_attendue": {"EUR": "3750.50"}, "cardinal_attendu": {"€": 3}},
    {"somme_attendue": 3750, "tolerance": "0,50"},
    {"cardinal_attendu": 3, "montants_attendus": ["2400", 1200, 150.5]},
    {"montants_attendus": ["1 200,00 €", "150,50 EUR", "2.400,00 euros"]}, sg.ReglesInvariants(cardinal=3)])
def test_totaux_tenus(regles):
    resultat = sg.dompter(RELEVE, regles)
    assert resultat.statut == CERTIFIE and not resultat.certificat.motifs and not _violes(resultat)


@pytest.mark.parametrize(("regles", "attendu"), [
    ({"somme_attendue": 3750},
     {"invariant": sg.SOMME_ATTENDUE, "attendu": "3750.00", "obtenu": "3750.50", "ecart": "0.50"}),
    ({"cardinal_attendu": 4}, {"invariant": sg.CARDINAL_ATTENDU, "attendu": 4, "obtenu": 3, "ecart": -1}),
    ({"montants_attendus": [1200, 160.5, 2390]}, {"invariant": sg.MONTANTS_ATTENDUS, "absents": ["160.50", "2390.00"],
                                                  "en_trop": ["150.50", "2400.00"]}),
    ({"montants_attendus": []}, {"invariant": sg.MONTANTS_ATTENDUS, "en_trop": ["150.50", "1200.00", "2400.00"]}),
    ({"montants_attendus": ["1200 $", "150,50 €", "2400 €"]},
     {"absents": ["1200.00 USD"], "en_trop": ["1200.00 EUR"]}),
    ({"somme_attendue": {"USD": 5}}, {"portee": "USD", "obtenu": "0.00", "ecart": "-5.00"})])
def test_totaux_violes_avec_l_ecart_exact(regles, attendu):
    resultat = sg.dompter(RELEVE, regles)
    fiche, = _violes(resultat)
    assert resultat.statut == ALERTE and fiche.items() >= attendu.items()
    assert resultat.certificat.motifs == (fiche["invariant"],) and resultat.certificat.preuve_z3["etat"] == sg.REFUTES


def test_erreurs_compensees_vues_par_la_liste_seule():
    altere = RELEVE.replace("1 2OO,OO", "1 21O,OO").replace("2 4OO,OO", "2 39O,OO")
    assert sg.dompter(altere, {"somme_attendue": 3750.5, "cardinal_attendu": 3}).statut == CERTIFIE
    resultat = sg.dompter(altere, {"somme_attendue": 3750.5, "montants_attendus": [1200, 150.5, 2400]})
    assert resultat.certificat.motifs == (sg.MONTANTS_ATTENDUS,)


def test_somme_unique_sur_plusieurs_devises_inapplicable():
    texte = "100 € et 20 $"
    refuse = sg.dompter(texte, {"somme_attendue": 120})
    assert refuse.certificat.motifs == (sg.INVARIANT_INAPPLICABLE,) and "EUR, USD" in _violes(refuse)[0]["raison"]
    assert sg.dompter(texte, {"somme_attendue": {"EUR": 100, "USD": 20}, "cardinal_attendu": 2}).statut == CERTIFIE
    assert sg.dompter("100 € et 20,00", {"somme_attendue": {"EUR": 100, sg.SANS_DEVISE: 20}}).statut == CERTIFIE


@pytest.mark.parametrize(("regles", "message"), [
    ("{", "JSON illisible"), ("[1]", "objet JSON"), ("3", "objet JSON"), ({"somme": 3}, "champ inconnu 'somme'"),
    ('{"somme_attendue": 1, "somme_attendue": 2}', "deux fois"), ('{"somme_attendue": NaN}', "NaN"),
    ({"somme_attendue": "abc"}, "nombre attendu"), ({"somme_attendue": True}, "bool"),
    ({"somme_attendue": [1]}, "list"),
    ({"somme_attendue": float("inf")}, "hors bornes"), ({"somme_attendue": 10**15}, "hors bornes"),
    ({"somme_attendue": 10**5000}, "hors bornes"), ('{"somme_attendue": ' + "1" * 5000 + "}", "JSON illisible"),
    ({"somme_attendue": "1.1234567"}, "six décimales"), ({"somme_attendue": "1.2.3"}, "nombre attendu"),
    ({"somme_attendue": {}}, "non vide"), ({"somme_attendue": {"XYZ": 1}}, "devise inconnue"),
    ({"somme_attendue": {"EUR": 1, "€": 2}}, "répétée"), ({"cardinal_attendu": 2.5}, "entier"),
    ({"cardinal_attendu": -1}, "entier"),
    ({"cardinal_attendu": True}, "entier"), ({"montants_attendus": 5}, "liste"),
    ({"montants_attendus": [0] * 2001}, "2000"),
    ({"tolerance": -1}, "positif"), ("[" * 60_000, "JSON illisible"), (" " * 100_001 + "{}", "100000")])
def test_regles_refusees(regles, message):
    with pytest.raises(sg.ErreurSanglier, match=message):
        sg.dompter("500 €", regles)


@pytest.mark.parametrize("texte", ["", " \n\t", None, 12, b"500", "a" * (sg.MAX_TEXTE + 1)])
def test_textes_refuses(texte):
    with pytest.raises(sg.ErreurSanglier, match="texte_brut"):
        sg.dompter(texte)


# ------------------------------------------------------------------------------------------ preuve Z3 et certificat
def _reprouver(texte: str, repare: str, retire: str = "", journal: tuple | None = None, regles=None):
    resultat = sg.dompter(texte, regles)
    journal = list(resultat.journal if journal is None else journal)
    return sg._certifier(texte, repare, retire, journal, sg.ReglesInvariants.depuis_json(regles))


def test_toute_modification_d_un_chiffre_du_texte_repare_est_vue():
    """Aucune altération silencieuse : chaque chiffre de chaque montant est changé tour à tour dans le texte rendu."""
    essais = 0
    for document in BANC[::16] + BANC[7::16]:
        resultat = sg.dompter(document.corrompu)
        if resultat.statut != CERTIFIE:
            continue
        texte = resultat.texte_repare
        for lecture in sg.lire_strict(texte):
            for place in range(lecture.debut, lecture.fin):
                if texte[place] in "0123456789":
                    altere = f"{texte[:place]}{(int(texte[place]) + 1) % 10}{texte[place + 1:]}"
                    certificat = _reprouver(document.corrompu, altere)
                    assert certificat.statut == ALERTE and sg.CHIFFRES_CONSERVES in certificat.motifs
                    essais += 1
    assert essais > 150


@pytest.mark.parametrize(("altere", "motifs"), [
    ("Loyer : 1 200,00 €", (sg.MONTANTS_CONSERVES, sg.CHIFFRES_CONSERVES)),    # montant perdu
    ("Loyer : 1 200,00 €\nCharges : 150,50 € 150,50 €", (sg.MONTANTS_CONSERVES, sg.CHIFFRES_CONSERVES)),    # doublé
    ("Loyer : 1 020,00 €\nCharges : 150,50 €", (sg.MONTANTS_CONSERVES,)),                       # chiffres permutés
    ("Loyer : -1 200,00 €\nCharges : 150,50 €", (sg.MONTANTS_CONSERVES,)),                             # signe ajouté
    ("Loyer : 1 200,00 $\nCharges : 150,50 €", (sg.MONTANTS_CONSERVES,)),                             # devise changée
    ("Loyer : 1 200,00 €\nCharges : 150,50 €\nPage 7", (sg.CHIFFRES_CONSERVES,)),              # chiffre hors montant
    ("Loyer : 1 200,00 €\nCharges : 150,50 €", ())])
def test_alterations_du_texte_repare(altere, motifs):
    certificat = _reprouver("Loyer : 1 200,00 €\nCharges : 150,50 €", altere)
    assert certificat.motifs == motifs and (certificat.statut == CERTIFIE) is (not motifs)
    assert certificat.preuve_z3["etat"] == (sg.REFUTES if motifs else sg.PROUVES)


def test_substitution_non_journalisee_fait_echouer_la_preuve():
    sale, propre = "Montant : 1O 5OO,OO €", "Montant : 10 500,00 €"
    journal = sg.dompter(sale).journal
    assert len(journal) == 5 and _reprouver(sale, propre).statut == CERTIFIE
    assert _reprouver(sale, propre, journal=journal[1:]).motifs == (sg.CHIFFRES_CONSERVES,)
    assert _reprouver(sale, propre, journal=()).invariants[1]["ecarts"] == {"0": 5}
    assert sg._solde_journal(journal) == [5, *[0] * 9]


def test_chiffre_d_une_ligne_retiree_compte_et_ligne_oubliee_vue():
    sale = "Rapport\nTexte un.\nPage 1/2\fRapport\nTexte deux.\nPage 2/2"
    resultat = sg.dompter(sale)
    assert resultat.statut == CERTIFIE and resultat.certificat.chiffres["lignes_retirees"][1:3] == [1, 3]
    assert _reprouver(sale, resultat.texte_repare, retire="").motifs == (sg.CHIFFRES_CONSERVES,)


def test_desaccord_entre_z3_et_python_refuse_le_certificat(monkeypatch):
    vrai = sg._comparer
    monkeypatch.setattr(sg, "_comparer", lambda *a: ([{**f, "respecte": True} for f in vrai(*a)[0]], []))
    assert sg.dompter("500 €", {"somme_attendue": 400}).certificat.motifs == (sg.DIVERGENCE_PREUVE,)
    monkeypatch.setattr(sg, "_comparer", vrai)
    monkeypatch.setattr(sg.CertificateurIntegriteZ3, "prouver", lambda *_: {
        "etat": sg.PROUVES, "faits": "SAT", "negation": "UNSAT", "invariants": [], "violes": [], "duree_ms": 0.0})
    menteur = sg.dompter("500 €", {"somme_attendue": 400}).certificat
    assert menteur.motifs == (sg.SOMME_ATTENDUE, sg.DIVERGENCE_PREUVE)


@pytest.mark.parametrize("reponses", [["INDETERMINE", "UNSAT"], ["SAT", "INDETERMINE"], ["UNSAT", "UNSAT"]])
def test_preuve_indeterminee_ou_faits_incoherents_refuses(monkeypatch, reponses):
    suite = iter(reponses)
    monkeypatch.setattr(sg._SessionZ3, "verifier", lambda _self: next(suite))
    resultat = sg.dompter("500 €")
    assert resultat.certificat.preuve_z3["etat"] == sg.INDETERMINES
    assert resultat.statut == ALERTE and resultat.certificat.motifs == (sg.DIVERGENCE_PREUVE,)


def test_session_z3_termes_portees_et_reprise_apres_incident():
    s = sg._session()
    x, y = s.variable("a0"), s.variable("b0")
    assert s.variable("a0") is x and s.nombre(5) is s.nombre(5) and s.vaut("a0", 5) is s.vaut("a0", 5)
    assert s.nombre(10**30).as_long() == 10**30 and s.somme([]).as_long() == 0
    with s.portee():
        s.ajouter(s.et([s.vaut("a0", 5), s.egal(s.somme([x, s.fois(3, y)]), s.nombre(11))]))
        assert s.verifier() == sg.SAT and s.solveur.model()[y].as_long() == 2
        with s.portee():
            s.ajouter(s.non(s.entre(2, y, 2)))
            assert s.verifier() == sg.UNSAT
        assert s.verifier() == sg.SAT
        s.ajouter(s.au_plus(y, s.nombre(1)))
        assert s.verifier() == sg.UNSAT
    assert s.solveur.num_scopes() == 0
    s.solveur.push()
    s.solveur.add(s.non(s.vaut("a0", 5)), s.vaut("a0", 5))    # portée laissée ouverte, contradictoire
    assert sg.dompter("500 €").statut == CERTIFIE and sg._session() is s and s.solveur.num_scopes() == 0


def test_session_z3_bornee(monkeypatch):
    sg.dompter("500 €")
    ancienne = sg._LOCAL.session
    monkeypatch.setattr(sg, "MAX_TERMES_Z3", 1)
    assert sg.dompter("500 €").statut == CERTIFIE and sg._LOCAL.session is not ancienne


def test_certificat_scelle_et_falsifications_vues():
    resultat = sg.dompter(RELEVE, {"somme_attendue": 3750.5})
    certificat = json.loads(json.dumps(resultat.certificat.vers_dict()))
    assert resultat.certificat.verifier_integrite() and sg.verifier_certificat(certificat)
    assert certificat["schema"] == sg.SCHEMA and certificat["version"] == sg.VERSION == "1.54"
    assert certificat["brut_sha256"] == sg._sha256(RELEVE) == sg._sha256(RELEVE.encode())
    assert certificat["repare_sha256"] == sg._sha256(resultat.texte_repare)
    assert certificat["journal_sha256"] == sg._sha256(sg._canonique(list(resultat.journal)))
    assert certificat["totaux"] == [{"devise": "EUR", "cardinal_avant": 3, "cardinal_apres": 3,
                                     "somme_avant": "3750.50", "somme_apres": "3750.50"}]
    assert [m["ligne"] for m in certificat["montants"]] == [1, 2, 3]
    for champ, valeur in (("statut", ALERTE), ("motifs", ["X"]), ("montants", []), ("brut_sha256", "0" * 64),
                          ("substitutions", 0), ("regles", {}), ("version", "9")):
        assert not sg.verifier_certificat({**certificat, champ: valeur}), champ
    preuve = {**certificat["preuve_z3"], "duree_ms": 99.0}
    assert sg.verifier_certificat({**certificat, "preuve_z3": preuve})    # la durée est hors scellé
    assert not sg.verifier_certificat({**certificat, "preuve_z3": {**preuve, "negation": "SAT"}})
    assert not any(map(sg.verifier_certificat, (
        {}, None, [], {"empreinte_sha256": "x"}, {**certificat, "preuve_z3": 3})))


def test_resultat_rendu_par_la_fonction_publique():
    rendu = sg.dompter_flux_chaotique("C0NTRAT : 1O 5OO,OO € le 12/O3/2O24", '{"cardinal_attendu": 1}')
    assert rendu["statut"] == CERTIFIE and rendu["texte_repare"] == "CONTRAT : 10 500,00 € le 12/03/2024"
    assert rendu["tokens_cloud"] == 0 and rendu["latence_ms"] > 0 and rendu["journal_tronque"] == 0
    assert {(j["jeton"], j["contexte"]) for j in rendu["journal_ocr"]} == {
        ("C0NTRAT", sg.MOT), ("1O 5OO,OO €", sg.MONTANT), ("12/O3/2O24", sg.DATE)}
    assert sum(len(j["changements"]) for j in rendu["journal_ocr"]) == rendu["reparations"]["substitutions_ocr"] == 8
    assert sg.verifier_certificat(json.loads(json.dumps(rendu))["certificat"])


@pytest.mark.parametrize(("tete", "avant", "attendu"), [
    ("sol", "Revêtement de ", True), ("Sol", "", True), ("SOL", "", False), ("SOS", "", False), ("sBg", "", False),
    ("B", "Lot ", True), ("B", "Lot : ", False), ("Go", "Disque 10 ", True), ("Go", "Disque ", False),
    ("Q1", "", True), ("DSI", "", True), ("3D", "Modélisation ", False), ("S", "", False), ("S", "Taille ", True)])
def test_nommer_ou_compter(tete, avant, attendu):
    assert sg._nomme(tete, avant) is attendu


def test_designation_collee_au_prix_signalee_puis_levee_par_un_total():
    texte = "Modélisation 3D 500,00 €"
    resultat = sg.dompter(texte)
    assert resultat.statut == ALERTE and resultat.certificat.motifs == ("LECTURE_AMBIGUE",)
    (doute,) = resultat.certificat.lectures_ambigues
    assert (doute["lecture_retenue"], doute["autre_lecture"], doute["devise"]) == ("500.00", "30500.00", "EUR")
    assert sg.dompter(texte, {"somme_attendue": 500}).statut == CERTIFIE
    assert sg.dompter(texte, {"somme_attendue": 30_500}).statut == ALERTE


def test_carnet_corriger_journalise_et_laisser_motive():
    texte = "Loyer\nde 1O5 €"
    carnet, jeton = sg._Carnet(texte), re.search("1O5", texte)
    assert carnet.corriger(jeton, jeton.start(), jeton.end(), sg.MONTANT) == "105"
    assert [(s.position, s.ligne, s.avant, s.apres) for s in carnet.journal] == [(texte.index("O5"), 2, "O", "0")]
    assert carnet.corriger(jeton, jeton.start(), jeton.start() + 1, sg.MONTANT) == "1O5" and len(carnet.journal) == 1
    assert carnet.laisser(jeton, "PAS_UN_NOMBRE") == "1O5"
    assert carnet.laisses == [{"jeton": "1O5", "ligne": 2, "motif": "PAS_UN_NOMBRE"}]


def test_douter_garde_les_deux_lectures():
    m = sg._RE_BRUT.search("500,00 k€")
    doute = sg._douter("CONFUSION_POSSIBLE", "S\n500,00 k€", m, "500", "00", "S500", "00")
    assert (doute.devise, doute.jeton) == ("EUR", "S⏎500,00 k€")
    assert (doute.retenue, doute.alternative) == (500_000 * sg.MICRO, 5_500_000 * sg.MICRO)


def test_decomptes_ranges_dans_un_entier_sans_collision():
    """Z3 le prouve : dix écarts bornés, rangés par tranches de 22 bits, ne s'annulent que s'ils sont tous nuls."""
    assert sg._ranger([3, 0, 2]) == 3 + (2 << 44) and sg._ranger([0] * 10) == 0
    assert sg._ranger([-1, 1]) == (1 << 22) - 1
    borne = 4 * sg.MAX_TEXTE
    assert borne < 1 << (sg.BITS_PAR_CHIFFRE - 1)
    ecarts = z3.Ints(" ".join(f"e{i}" for i in range(10)))
    solveur = z3.Solver()
    solveur.set("timeout", 20_000)
    solveur.add(*(z3.And(-borne <= e, e <= borne) for e in ecarts), z3.Or(*(e != 0 for e in ecarts)))
    solveur.push()
    solveur.add(z3.Sum(*(e * (1 << (sg.BITS_PAR_CHIFFRE * i)) for i, e in enumerate(ecarts))) == 0)
    assert solveur.check() == z3.unsat
    solveur.pop()
    solveur.add(z3.Sum(*(e * (1 << (20 * i)) for i, e in enumerate(ecarts))) == 0)    # tranches trop étroites
    assert solveur.check() == z3.sat


def test_texte_sans_montant_certifie_et_deterministe():
    assert sg.dompter("Aucun montant ici.").statut == CERTIFIE
    empreintes = {sg.dompter(d.corrompu, d.regles).certificat.empreinte_sha256 for d in BANC[:5] for _ in range(3)}
    assert len(empreintes) == 5


# ------------------------------------------------------------------------------------------ textes réels et hostiles
@pytest.mark.parametrize("chemin", sorted(p.name for p in (RACINE / "data_demo").glob("*.md")))
def test_documents_sains_du_depot_rendus_tels_quels(chemin):
    texte = (RACINE / "data_demo" / chemin).read_text(encoding="utf-8")
    resultat = sg.dompter(texte)
    propre = "\n".join(ligne.rstrip() for ligne in sg._RE_ESPACES.sub(" ", sg._tirets(texte)[0]).split("\n"))
    assert resultat.texte_repare == propre and not resultat.journal
    assert not resultat.reparations["lignes_retirees"] and not resultat.certificat.illisibles


HOSTILES = {
    "groupes": "1 000" + " 000" * 4_000, "groupes_o": "O OOO" + " OOO" * 4_000,
    "points": "1.000" + ".000" * 4_000 + ".",
    "apostrophes": "1'000" + "'000" * 4_000 + "x", "contamine": "1 S00" + " 000" * 4_000 + "x",
    "suite": "l5 " * 5_000,
    "chiffres": "1" * 16_000 + "x", "tirets": "-" * 16_000, "mots_coupes": "mot-\n" * 3_000,
    "espaces": " " * 16_000 + "x",
    "colonnes": "mot a    mot b\n" * 1_000, "ligne_large": "a  " * 5_000, "tabulations": "a\t" * 8_000,
    "mojibake": "Ã" * 16_000,
    "montants": "".join(f"{n},50 € " for n in range(1_500)), "ambigus": "Secteur I 500,00 €\n" * 400,
    "zeros": "a0" * 8_000,
    "folios": "".join(f"texte\nPage {n}/9999\n" for n in range(1, 900)), "sauts": "a\f" * 8_000,
    "jeton": "1" + "O" * 16_000 + " €"}


@pytest.mark.parametrize("nom", HOSTILES)
def test_texte_hostile_traite_en_temps_borne(nom):
    debut = time.perf_counter()
    resultat = sg.dompter(HOSTILES[nom])
    assert time.perf_counter() - debut < 5 and sg.DIVERGENCE_PREUVE not in resultat.certificat.motifs
    assert resultat.certificat.verifier_integrite()


DEGATS_LISIBLES = {"0": "Oo", "1": "lI"}
DEGATS = {"0": "OoQD", "1": "lI", "2": "Zz", "5": "Ss", "6": "Gb", "8": "B", "9": "gq"}
CADRES = ("Total : {}", "{}", "soit {} par an", "Loyer {} net", "un prix de {} environ", "Maintenance      {}",
          "Poste\t{}",
          "ligne 1\n{}\nligne 3", "(dont {})", "à {}, puis rien", "Frais :{}", "le solde s’élève à {}.", "« {} »",
          "lot 3 : {}")


def _abimer(hasard: random.Random) -> tuple:
    """(phrase où un montant connu est abîmé, montant, faut-il garantir le résultat ?)"""
    entier, centimes = str(hasard.randrange(1, 10 ** hasard.randrange(1, 10))), f"{hasard.randrange(100):02d}"
    groupes, devise = f"{int(entier):,}", hasard.choice((" €", "€", " EUR", " euros", " $", " k€", ""))
    ecritures = [f"{ecrit},{centimes}" for ecrit in (groupes.replace(",", " "), entier, groupes.replace(",", "."))]
    if devise:
        ecritures += [groupes.replace(",", "'") + "." + centimes, groupes + "." + centimes]
    table, taux = hasard.choice((DEGATS_LISIBLES, DEGATS, DEGATS)), hasard.choice((0.1, 0.3, 0.6, 1.0))
    sale = ""
    for signe in hasard.choice(ecritures):
        if hasard.random() < 0.01:
            sale += "\ufffd"
        else:
            sale += hasard.choice(table[signe]) if signe in table and hasard.random() < taux else signe
    tete = re.split("[ .,']", sale)[0]
    un_mot = tete.lower() in sg._MOTS and not tete.isupper()
    meconnaissable = not devise and (sale[-3] == "\ufffd" or not re.search("[0-9]", sale))
    montant = Decimal(f"{entier}.{centimes}") * (1000 if devise == " k€" else 1)
    return hasard.choice(CADRES).format(sale + devise), montant, not un_mot and not meconnaissable


def test_montant_abime_au_hasard_jamais_faux_en_silence():
    """Le cœur du contrat. Un montant connu est abîmé au hasard, jusqu'à la totalité de ses chiffres : il ressort
    exact et certifié, ou l'alerte est donnée. Hors garantie, comme dit en tête du module : un premier groupe devenu
    un mot, et un nombre sans devise qui a perdu sa virgule ou tous ses chiffres."""
    hasard, exacts, alertes = random.Random(1954), 0, 0
    for _ in range(4_000):
        texte, montant, garanti = _abimer(hasard)
        resultat = sg.dompter(texte)
        if resultat.statut == ALERTE:
            alertes += 1
        elif garanti:
            assert [m[0] for m in _montants(resultat)] == [montant], ascii(texte)
            exacts += 1
    assert exacts > 1_500 and alertes > 1_200


def test_bruit_aleatoire_jamais_certifie_a_tort_ni_plante():
    hasard = random.Random(65)
    alphabet = "0123456789OolI SB€$£%,.-'’/\n\t\f\u00a0ÃÂ©\ufffdaeé"
    for _ in range(300):
        texte = "x" + "".join(hasard.choice(alphabet) for _ in range(hasard.randrange(1, 90)))
        resultat = sg.dompter(texte)
        assert sg.DIVERGENCE_PREUVE not in resultat.certificat.motifs and resultat.certificat.verifier_integrite()
        if resultat.statut == CERTIFIE:
            lus = sorted((x.micro, x.devise) for x in sg.lire_brut(texte)[0])
            assert lus == sorted((x.micro, x.devise) for x in sg.lire_strict(resultat.texte_repare))


@pytest.mark.parametrize("filtre", ["_RE_CANDIDAT", "_RE_ZERO_MOT", "_RE_NOMBRE_COUPE", "_RE_FIN_CESURE"])
def test_filtres_rapides_sans_effet_sur_le_resultat(monkeypatch, filtre):
    """Un filtre évite un travail inutile ; s'il écartait un texte à tort, le résultat changerait sans lui."""
    hasard = random.Random(filtre)
    alphabet = ["0", "O", "o", "l", "I", "1", "5", "S", "B", " ", " ", ",", ".", "'", "-", "/", "\n", "-\n", "€",
                " €", " EUR", "%", "$", "CHF ", "a", "é", "mars", "ler", " 000", " 5OO", ",00", "\ufffd", ": ", "de "]
    textes = [d.corrompu for d in BANC] + [
        "x " + "".join(hasard.choice(alphabet) for _ in range(hasard.randrange(2, 14))) for _ in range(1_500)]
    avec = [sg.dompter(texte).certificat for texte in textes]
    monkeypatch.setattr(sg, filtre, re.compile(""))
    for texte, certificat in zip(textes, avec, strict=True):
        sans = sg.dompter(texte).certificat
        assert (sans.repare_sha256, sans.motifs, sans.montants, sans.journal_sha256) == (
            certificat.repare_sha256, certificat.motifs, certificat.montants, certificat.journal_sha256), ascii(texte)


def test_plusieurs_fils_rendent_les_memes_certificats():
    attendus = [sg.dompter(d.corrompu, d.regles).certificat.empreinte_sha256 for d in BANC]
    sessions = set()

    def traiter(document):
        sessions.add((threading.get_ident(), id(sg._session())))
        return sg.dompter(document.corrompu, document.regles).certificat.empreinte_sha256

    with ThreadPoolExecutor(4) as fils:
        assert list(fils.map(traiter, BANC * 2)) == attendus * 2
    assert len(sessions) == len({fil for fil, _ in sessions})    # une session par fil, jamais partagée


# ------------------------------------------------------------------------------------------ banc de chaos
def test_banc_quatre_vingts_documents_vraiment_corrompus():
    assert len(BANC) == 80 == len({d.nom for d in BANC}) and [d.famille for d in BANC[::16]] == list(sg.FAMILLES_BANC)
    assert all(d.montants and d.corrompu.strip() for d in BANC)
    familles = {f: [d for d in BANC if d.famille == f] for f in sg.FAMILLES_BANC}
    assert all(len(lot) == 16 for lot in familles.values())
    assert {d.variante for d in familles["MOJIBAKE"]} == set(sg.VARIANTES_ENCODAGE)
    assert {d.variante for d in familles["PIEGES_MONTANTS"]} == set(sg.PIEGES)
    assert sum("Ã" in d.corrompu for d in BANC) > 20 and sum("\f" in d.corrompu for d in BANC) == 8
    assert all(re.search(r"\d[Oo]|[lI] ?\d|[Oo]\d", d.corrompu) for d in familles["OCR_NUMERIQUE"])
    assert all(re.search(r"\S {3,}\S", d.corrompu) for d in familles["COLONNES"])
    assert all(re.search(r"[^\W\d_]-\n", d.corrompu) for d in familles["CESURES_ET_PAGES"])
    assert not any(d.corrompu == d.attendu for d in BANC if d.famille != "PIEGES_MONTANTS")
    assert sg.generer_banc_chaos() == BANC != sg.generer_banc_chaos(1)


def test_banc_restauration_fidele_zero_alteration_silencieuse_et_p50_sous_deux_millisecondes():
    for _ in range(8):    # un autre programme peut allonger une mesure, pas la raccourcir : un essai au calme suffit
        banc = sg.banc_chaos(passes=3)
        if banc["dans_budget"]:
            break
    assert banc["textes_fideles"] == "80/80" and banc["alertes_sur_pieges"] == "16/16"
    assert banc["alterations_silencieuses"] == 0 and banc["ecarts"] == [] and banc["documents"] == 80
    assert all(set(bilan.values()) == {16} for bilan in banc["par_famille"].values())
    assert banc["latence"]["p50_ms"] < sg.BUDGET_P50_MS == banc["budget_p50_ms"] == 2.0 and banc["dans_budget"]
    assert banc["latence"]["p50_ms"] <= banc["latence"]["p95_ms"] <= banc["latence"]["max_ms"]
    assert banc["conforme"] and banc["tokens_cloud"] == 0 and banc["schema"] == sg.SCHEMA


@pytest.mark.parametrize("graine", [0, 8, 20, 2024])
def test_banc_conforme_sur_d_autres_graines(graine):
    banc = sg.banc_chaos(graine)
    assert banc["textes_fideles"] == "80/80" and not banc["alterations_silencieuses"] and not banc["ecarts"]


def test_texte_repare_deja_propre_reste_identique():
    for document in BANC:
        texte = sg.dompter(document.corrompu, document.regles).texte_repare
        assert sg.dompter(texte).texte_repare == texte, document.nom


@pytest.mark.parametrize(("cible", "remplacant"), [
    ("_examiner", lambda *_: (0, False)), ("_plausible", lambda *_: False), ("_fragment", lambda *_: False),
    ("_se_poursuit", lambda *_: False), ("_doutes_de_coupure", None)])
def test_banc_et_cas_voient_un_module_abime(monkeypatch, cible, remplacant):
    """Le banc ne passe pas à vide : une règle retirée le fait échouer (la coupure de ligne a ses propres cas)."""
    if remplacant is None:
        monkeypatch.setattr(sg, cible, lambda _: [])
        assert sg.dompter("un prix de 10\n500,00 € net").statut == CERTIFIE
        return
    if cible == "_fragment":
        monkeypatch.setattr(sg, cible, remplacant)
        assert sg.dompter("51B,31 €").texte_repare == "51B,31 €"
        return
    monkeypatch.setattr(sg, cible, remplacant)
    assert not sg.banc_chaos()["conforme"]


def test_banc_arguments_refuses():
    for arguments in ({"graine": -1}, {"graine": "a"}, {"passes": 0}, {"passes": 51}):
        with pytest.raises(sg.ErreurSanglier, match="attendue"):
            sg.banc_chaos(**arguments)


# ------------------------------------------------------------------------------------------ ligne de commande
def test_ligne_de_commande(tmp_path, capsys):
    assert sg.main(["--banc", "--graine", "3"]) in (0, 1)    # 1 : la latence d'une passe unique peut sortir du budget
    assert json.loads(capsys.readouterr().out)["textes_fideles"] == "80/80"
    fichier = tmp_path / "releve.txt"
    fichier.write_text(RELEVE, encoding="utf-8")
    assert sg.main(["--fichier", str(fichier), "--regles", '{"cardinal_attendu": 3}']) == 0
    assert json.loads(capsys.readouterr().out)["statut"] == CERTIFIE
    assert sg.main(["--fichier", str(fichier), "--regles", '{"cardinal_attendu": 2}']) == 1
    assert sg.main(["--fichier", str(tmp_path / "absent.txt")]) == 2
    assert sg.main(["--fichier", str(fichier), "--regles", "{"]) == 2
    fichier.write_bytes(b"\xff\xfe\xfa")
    assert sg.main(["--fichier", str(fichier)]) == 2 and "refus" in capsys.readouterr().err
    assert sg.main([]) == 0 and "--banc" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------ outil MCP
def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("dompter_flux_chaotique", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 39 and usine.OUTILS[-14] == "dompter_flux_chaotique"
    outil = outils["dompter_flux_chaotique"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"texte_brut", "regles_invariants_json"}
    assert schema["required"] == ["texte_brut"]
    assert all(mot in outil.description for mot in (
        *sg.STATUTS, *sg.MOTIFS, *sg._CHAMPS_REGLES, sg.SANS_DEVISE, "journal_ocr", "texte_repare", "certificat",
        "empreinte_sha256", "400 000", "2 ms", "0 token"))
    assert sg.VERSION == "1.54" and usine.VERSION == "1.67" and "v1.67" in usine.serveur.instructions
    assert "39 outils" in usine.__doc__ and "dompter_flux_chaotique" in usine.__doc__
    assert "dompter_flux_chaotique" in usine.serveur.instructions and sg.MAX_TEXTE == 400_000


def test_mcp_texte_dompte_et_alerte(usine):
    rendu = _appeler(usine, {"texte_brut": RELEVE, "regles_invariants_json": '{"somme_attendue": "3 750,50"}'})
    assert rendu["statut"] == CERTIFIE and sg.verifier_certificat(rendu["certificat"])
    assert rendu["texte_repare"] == "Loyer : 1 200,00 €\nCharges : 150,50 €\nCaution : 2 400,00 €"
    assert _appeler(usine, {"texte_brut": RELEVE})["statut"] == CERTIFIE
    alerte = _appeler(usine, {"texte_brut": RELEVE, "regles_invariants_json": {"somme_attendue": 3000}})
    assert alerte["statut"] == ALERTE and alerte["motifs"] == [sg.SOMME_ATTENDUE]
    assert _appeler(usine, {"texte_brut": '{"prix": "5OO €"}'})["texte_repare"] == '{"prix": "500 €"}'


def test_mcp_refus_clair(usine):
    for arguments, message in (({"texte_brut": " "}, "non vide"),
                               ({"texte_brut": "5 €", "regles_invariants_json": {"total": 5}}, "champ inconnu"),
                               ({"texte_brut": "5 €", "regles_invariants_json": "{"}, "JSON illisible")):
        with pytest.raises(usine.ToolError, match=message):
            asyncio.run(usine.serveur.call_tool("dompter_flux_chaotique", arguments))
