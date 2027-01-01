"""Parseur structurel de documents (étape 132) : règles, parité des deux moteurs, PDF et ligne de commande."""

from __future__ import annotations

import json
import random

import pytest

from src import hyper_parseur_documents as hp
from src.hyper_parseur_documents import (
    ErreurDocument,
    analyser_fichier,
    analyser_mots,
    analyser_pdf,
    analyser_texte,
)

NATIF_LIE = hp.moteur_actif() == hp.RUST_NATIF
sans_natif = pytest.mark.skipif(not NATIF_LIE, reason="noyau Rust non compilé")


@pytest.fixture(params=[hp.PYTHON_MIROIR, pytest.param(hp.RUST_NATIF, marks=sans_natif)])
def analyser(request):
    def appel(texte, **options):
        structure = analyser_texte(texte, forcer_python=request.param == hp.PYTHON_MIROIR, **options)
        assert structure.moteur == request.param
        return structure
    return appel


def genres(structure):
    return [b.genre for b in structure.blocs]


@pytest.mark.parametrize(("texte", "niveau"), [
    ("# Bilan", 1), ("### Annexes du bilan", 3), ("2.1 Objet du contrat", 2), ("2.1.3. Durée du préavis", 3),
    ("Article 12 : Durée", 3), ("Section 2", 2), ("CHAPITRE IV", 1), ("CONDITIONS GÉNÉRALES DE VENTE", 1),
    ("Bilan\n=====", 1), ("Bilan\n-----", 2),
])
def test_titres(analyser, texte, niveau):
    structure = analyser(texte)
    assert genres(structure) == [hp.TITRE]
    assert structure.blocs[0].niveau == niveau


@pytest.mark.parametrize("texte", [
    "12.50 EUR", "Article 5 du code prévoit un délai", "#sans espace", "####### sept", "Le bail est signé.", "A4 B5",
    "1.1.1.1.1.1 Trop profond", "Voir https://exemple.fr", "| seul", "a  b",
])
def test_ce_qui_reste_de_la_prose(analyser, texte):
    assert genres(analyser(texte)) == [hp.PARAGRAPHE]


def test_paragraphe_cesure_et_blancs(analyser):
    structure = analyser("Le présent con-\ntrat est   signé\n\nFin")
    assert [b.texte for b in structure.blocs] == ["Le présent contrat est signé", "Fin"]
    assert (structure.blocs[0].ligne_debut, structure.blocs[0].ligne_fin) == (1, 2)


def test_listes_et_retrait(analyser):
    blocs = analyser("- premier\n  suite\n  - second\n1. tiers\na) quart").blocs
    assert [(b.genre, b.niveau, b.texte) for b in blocs] == [
        (hp.LISTE, 1, "premier suite"), (hp.LISTE, 2, "second"), (hp.LISTE, 1, "1. tiers"), (hp.LISTE, 1, "a) quart")]


def test_champs_meme_alignes_et_libelle_repete(analyser):
    structure = analyser("Facture n° : F-1\nTotal HT :     100,00 €\nTotal HT :     120,00 €")
    assert structure.champs == (("Facture n°", "F-1"), ("Total HT", "100,00 €"), ("Total HT", "120,00 €"))


@pytest.mark.parametrize("texte", [
    "| Poste | Montant |\n|---|--:|\n| Loyer | 900,00 |", "Poste\tMontant\nLoyer\t900,00",
    "Poste      Montant\n-----      -------\nLoyer       900,00",
])
def test_tableaux_des_trois_formes(analyser, texte):
    structure = analyser(texte)
    assert structure.tableaux[0].cellules == (("Poste", "Montant"), ("Loyer", "900,00"))
    assert len(structure.blocs) == 1


def test_cellule_absente_et_rangee_decalee(analyser):
    texte = ("Désignation        Qté    Prix\nLivraison                 10,00\n"
             "Prestation longue durée   2   50,00\nCâble               3      5,00")
    assert analyser(texte).tableaux[0].cellules[1:] == (
        ("Livraison", "", "10,00"), ("Prestation longue durée", "2", "50,00"), ("Câble", "3", "5,00"))


def test_montants_repares_et_journalises(analyser):
    structure = analyser("Total\t1O,5O €\nRemise\t(1OO,OO)")
    assert structure.tableaux[0].cellules == (("Total", "10,50 €"), ("Remise", "(100,00)"))
    assert [(c.ligne, c.avant, c.apres) for c in structure.corrections] == [
        (1, "1O,5O", "10,50"), (2, "(1OO,OO)", "(100,00)")]


@pytest.mark.parametrize("jeton", ["BOIS,50", "S1.10", "B12", "FR76", "10,50", "O,OO", "1O,5", "1O,,50", "IBAN", "l0l"])
def test_reparation_prudente(analyser, jeton):
    structure = analyser(f"Lu {jeton} ici")
    assert structure.corrections == ()
    assert jeton in structure.blocs[0].texte


def test_reparation_desactivable(analyser):
    structure = analyser("Total 1O,5O", reparer=False)
    assert (structure.corrections, structure.blocs[0].texte) == ((), "Total 1O,5O")


def test_pages_lignes_et_document_vide(analyser):
    structure = analyser("Un\r\n\r\nDeux\n\fTrois\nQuatre")
    assert [(b.page, b.ligne_debut, b.ligne_fin) for b in structure.blocs] == [(1, 1, 1), (1, 3, 3), (2, 4, 5)]
    assert (structure.pages, structure.lignes) == (2, 5)
    vide = analyser("")
    assert (vide.blocs, vide.pages, vide.lignes) == ((), 1, 1)


def test_caracteres_invisibles_et_ligatures(analyser):
    assert analyser("\ufeffof\ufb01ce\u00a0du\u00ad\u200b jour").blocs[0].texte == "office du jour"


def test_entree_refusee(analyser, monkeypatch):
    with pytest.raises(ErreurDocument, match="demi-codet"):
        analyser("a\ud800")
    with pytest.raises(ErreurDocument, match="texte"):
        analyser(b"octets")
    monkeypatch.setattr(hp, "TAILLE_MAX", 3)
    with pytest.raises(ErreurDocument, match="trop gros"):
        analyser("quatre")


def test_markdown_reanalyse_donne_la_meme_structure(analyser):
    structure = analyser(hp.document_exemple())
    relu = analyser(structure.en_markdown())
    assert relu.plan() == structure.plan()
    assert [t.cellules for t in relu.tableaux] == [t.cellules for t in structure.tableaux]


def test_document_exemple(analyser):
    structure = analyser(hp.document_exemple(2))
    assert genres(structure) == [hp.TITRE, hp.CHAMP, hp.CHAMP, hp.CHAMP, hp.TITRE, hp.TABLEAU, hp.PARAGRAPHE, hp.LISTE,
                                 hp.LISTE, hp.CHAMP, hp.CHAMP] * 2
    assert structure.tableaux[0].cellules[2] == ("Déplacement", "", "45,50")
    assert dict(structure.champs)["Facture n°"] == "F-2026-0002"
    assert [c.apres for c in structure.corrections] == ["900,00", "45,50"] * 2


# -- parité des moteurs -------------------------------------------------------------------------------------------------

MORCEAUX = ["a", "b-", "É", "œ", "Total", "Article", "CHAPITRE", "IV", "12", "1.2", "2.1.3.", "1.", "a)", "1O,5O", "(1OO,OO)",
            "S1.10", "BOIS,50", "#", "-", "•", "---", "===", "+--+", "|", "|", "|---|", ":", ": ", " ", "  ", "   ", "      ",
            "\t", "\n", "\n", "\n", "\n\n", "\r\n", "\r", "\f", "\u00a0", "\u00ad", "\ufb03", "\x00", "\x1c", "\x85", "\u2028",
            "Objet du contrat", "BILAN ACTIF", "mot-", "suite", ".", "€", "😀", "漢字", "İ", "٣", "Qté", "x" * 130]


@sans_natif
def test_parite_rust_python_sur_textes_tires_au_hasard():
    alea = random.Random(132)
    for _ in range(3000):
        texte = "".join(alea.choices(MORCEAUX, k=alea.randrange(1, 60)))
        natif, miroir = analyser_texte(texte), analyser_texte(texte, forcer_python=True)
        assert natif.empreinte() == miroir.empreinte(), repr(texte)


@sans_natif
def test_parite_rust_python_sur_mots_tires_au_hasard():
    alea = random.Random(133)
    for _ in range(500):
        mots = []
        for _ in range(alea.randrange(25)):
            x, y = alea.uniform(-5, 300), alea.choice([0.0, 12.0, 24.5, alea.uniform(0, 200)])
            mots.append((x, y, x + alea.uniform(-1, 60), y + alea.uniform(-0.5, 14), alea.choice(MORCEAUX)))
        assert hp._page_de_mots(mots, False) == hp._page_de_mots(mots, True), mots


@sans_natif
def test_document_parallele_identique_au_miroir():
    texte = hp.document_exemple(300)
    assert len(texte) > 1 << 16  # au-delà, Rust répartit les pages sur plusieurs fils
    assert analyser_texte(texte).empreinte() == analyser_texte(texte, forcer_python=True).empreinte()


# -- mots, PDF et fichiers ------------------------------------------------------------------------------------------------


def mot(x, y, texte):
    return (x, y, x + 6.0 * len(texte), y + 10.0, texte)


@pytest.mark.parametrize("forcer_python", [True, pytest.param(False, marks=sans_natif)])
def test_mots_d_ocr_reposes_en_colonnes(forcer_python):
    page = [mot(200, 12.5, "9OO,00"), mot(0, 0, "Poste"), mot(200, 0, "Montant"), mot(0, 12, "Loyer"), mot(36, 12.2, "mai"),
            mot(0, 50, "Fin")]
    structure = analyser_mots([page, []], forcer_python=forcer_python)
    assert structure.tableaux[0].cellules == (("Poste", "Montant"), ("Loyer mai", "900,00"))
    assert (structure.pages, structure.pages_sans_texte) == (2, (2,))


@pytest.mark.parametrize("mots", [[(0, 0, float("nan"), 1, "x")], [(0, 0, 1)], [("a", 0, 1, 1, "x")], [None]])
def test_mots_invalides(mots):
    with pytest.raises(ErreurDocument, match="invalides"):
        analyser_mots([mots])


@pytest.fixture
def pdf():
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    page = document.new_page()
    for y, gauche, droite in ((140, "Poste", "Montant"), (156, "Loyer de mai", "900,00"), (172, "Assurance", "45,50")):
        page.insert_text((72, y), gauche)
        page.insert_text((320, y), droite)
    page.insert_text((72, 80), "FACTURE DE LOYER")
    document.new_page()
    return document.tobytes()


def test_pdf_et_page_sans_couche_de_texte(pdf, tmp_path):
    chemin = tmp_path / "facture.PDF"
    chemin.write_bytes(pdf)
    structure = analyser_fichier(chemin)
    assert structure.plan() == ((1, "FACTURE DE LOYER"),)
    assert structure.tableaux[0].cellules == (("Poste", "Montant"), ("Loyer de mai", "900,00"), ("Assurance", "45,50"))
    assert structure.pages_sans_texte == (2,)
    assert structure.empreinte() == analyser_pdf(pdf).empreinte()


def test_pdf_illisible_ou_protege(pdf):
    pymupdf = pytest.importorskip("pymupdf")
    with pytest.raises(ErreurDocument, match="illisible"):
        analyser_pdf(b"pas un pdf")
    protege = pymupdf.open(stream=pdf, filetype="pdf").tobytes(encryption=pymupdf.PDF_ENCRYPT_AES_256, user_pw="x" * 8,
                                                              owner_pw="y" * 8)
    with pytest.raises(ErreurDocument, match="mot de passe"):
        analyser_pdf(protege)


def test_fichiers_texte_et_refus(tmp_path):
    (tmp_path / "a.txt").write_bytes("Échéance : 12/01".encode("cp1252"))
    assert analyser_fichier(tmp_path / "a.txt").champs == (("Échéance", "12/01"),)
    (tmp_path / "b.md").write_bytes("\ufeff# Été".encode())
    assert analyser_fichier(tmp_path / "b.md").plan() == ((1, "Été"),)
    (tmp_path / "c.exe").write_bytes(b"MZ")
    with pytest.raises(ErreurDocument, match="non pris en charge"):
        analyser_fichier(tmp_path / "c.exe")
    with pytest.raises(ErreurDocument, match="introuvable"):
        analyser_fichier(tmp_path / "absent.txt")


def test_ligne_de_commande(tmp_path, capsys):
    chemin = tmp_path / "note.txt"
    chemin.write_text("Total : 1O,50", encoding="utf-8")
    assert hp.main([str(chemin)]) == 0
    assert json.loads(capsys.readouterr().out)["corrections"][0]["apres"] == "10,50"
    assert hp.main([str(chemin), "--markdown"]) == 0
    assert capsys.readouterr().out.strip() == "**Total** : 10,50"
    assert hp.main([str(tmp_path / "absent.txt")]) == 2
    with pytest.raises(SystemExit):
        hp.main([])


def test_banc():
    bilan = hp.mesurer(pages=60, repetitions=3)
    assert bilan["resultats_identiques"] is True
    assert bilan["blocs"] == 60 * 11
    if NATIF_LIE:
        assert bilan["acceleration"] > 1


@pytest.mark.parametrize("motif", ["a  b\n", "|\n", "a\tb\n", "Total :  1\n", "-  -\n", "1.1.1.1.1.1 A\n"])
def test_entree_hostile_en_temps_lineaire(motif):
    assert analyser_texte(motif * 20_000).lignes == 20_001


def test_utilitaires_du_miroir():
    assert hp._compacter(" a\t b ") == "a b"
    assert hp._est_regle("|---|") and not hp._est_regle("--")
    assert hp._colonnes([True, False, True, False, False, True]) == [(0, 3), (5, 6)]
    assert hp._regulariser([["a", "", "b"], ["c"]]) == [["a", "b"], ["c", ""]]
