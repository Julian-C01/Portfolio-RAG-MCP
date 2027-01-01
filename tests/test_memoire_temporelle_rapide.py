"""Mémoire hiérarchique et graphe bitemporel (étape 134) : sens, parité des deux moteurs et journal."""

from __future__ import annotations

import random
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest

from src import memoire_temporelle_rapide as mt
from src.memoire_temporelle_rapide import (
    SANS_FIN,
    ErreurMemoire,
    JournalAltere,
    MemoireTemporelleRapide,
)

NATIF_LIE = MemoireTemporelleRapide().moteur == mt.RUST_NATIF
sans_natif = pytest.mark.skipif(not NATIF_LIE, reason="noyau Rust non compilé")


@pytest.fixture(params=[True, pytest.param(False, marks=sans_natif)], ids=["python", "rust"])
def ouvrir(request):
    def appel(**options):
        return MemoireTemporelleRapide(forcer_python=request.param, **options)
    return appel


def objets(faits):
    return [f.objet for f in faits]


# -- faits ----------------------------------------------------------------------------------------------------------------


def test_une_correction_garde_ce_que_l_on_croyait(ouvrir):
    m = ouvrir()
    m.apprendre("GNJ", "gérant", "Alice", debut=0, appris_le=10, exclusif=True)
    assert m.apprendre("GNJ", "gérant", "Bruno", debut=30, appris_le=50, exclusif=True) == 1
    assert objets(m.etat("GNJ", 20)) == ["Alice"]
    assert objets(m.etat("GNJ", 40)) == ["Bruno"]
    assert objets(m.etat("GNJ", 40, connu_le=49)) == ["Alice"]
    assert m.etat("GNJ", 40, connu_le=9) == ()
    assert [f.sujet for f in m.etat("Bruno", 40, entrants=True)] == ["GNJ"]
    versions = m.historique("GNJ", "gérant")
    assert [(f.objet, f.fin, f.revise_le) for f in versions] == [("Alice", None, 50), ("Alice", 30, None), ("Bruno", None, None)]


def test_remplacement_borne_et_relation_non_exclusive(ouvrir):
    m = ouvrir()
    m.apprendre("bail", "loyer", "900", debut=0, fin=100, appris_le=0, exclusif=True)
    m.apprendre("bail", "loyer", "950", debut=40, fin=60, appris_le=1, exclusif=True)
    assert [objets(m.etat("bail", t)) for t in (39, 40, 59, 60, 100)] == [["900"], ["950"], ["950"], ["900"], []]
    for client in ("X", "Y"):
        m.apprendre("GNJ", "client", client, debut=0, appris_le=2)
    assert objets(m.etat("GNJ", 5)) == ["X", "Y"]


def test_retrait(ouvrir):
    m = ouvrir()
    m.apprendre("a", "r", "b", debut=0, appris_le=5)
    assert m.retirer("a", "r", "b", des=20, appris_le=6) == 1
    assert (len(m.etat("a", 19)), len(m.etat("a", 20))) == (1, 0)
    assert m.retirer("a", "r", "inconnu", des=20, appris_le=6) == 0


def test_chemin_respecte_le_temps(ouvrir):
    m = ouvrir()
    for sujet, objet, debut, fin in (("a", "b", 10, 20), ("b", "c", 0, 9), ("b", "d", 30, 40), ("d", "c", 0, 50)):
        m.apprendre(sujet, "r", objet, debut=debut, fin=fin, appris_le=0)
    trajet = m.chemin("a", "c", 0)
    assert (trajet.arrivee, objets(trajet.etapes)) == (30, ["b", "d", "c"])
    assert m.chemin("a", "c", 21) is None
    assert m.chemin("a", "inconnu", 0) is None
    assert m.chemin("a", "a", 3) == mt.Trajet(3, ())


@pytest.mark.parametrize("arguments", [
    {"sujet": " "}, {"relation": ""}, {"objet": 3}, {"fin": 0}, {"debut": 1.5}, {"debut": True}, {"debut": SANS_FIN},
    {"poids": 1.1}, {"poids": float("nan")}, {"appris_le": 4}, {"debut": datetime(2026, 1, 1)},
])
def test_fait_refuse_sans_rien_changer(ouvrir, arguments):
    m = ouvrir()
    m.apprendre("a", "r", "b", debut=0, appris_le=5)
    avant = m.statistiques(), m.empreinte(), m.historique("a")
    with pytest.raises(ErreurMemoire):
        m.apprendre(**{"sujet": "a", "relation": "r", "objet": "c", "debut": 0, "appris_le": 6} | arguments)
    assert (m.statistiques(), m.empreinte(), m.historique("a")) == avant


def test_dates_avec_fuseau():
    assert mt.en_instant(datetime(1970, 1, 2, tzinfo=UTC)) == 86_400
    with pytest.raises(ErreurMemoire, match="fuseau"):
        mt.en_instant(datetime(2026, 1, 1))


# -- souvenirs --------------------------------------------------------------------------------------------------------------


def nourrie(m):
    m.memoriser("loyer", "Le loyer du bail commercial augmente en mai", date=100, theme="immobilier", episode="bail")
    m.memoriser("tva", "La déclaration de TVA CA3 est due le 20", date=200, theme="fiscal", episode="tva")
    m.memoriser("is", "L'acompte d'impôt sur les sociétés est payé", date=300, theme="fiscal", episode="is")
    return m


def test_rappel_lexical_date_et_contexte(ouvrir):
    m = nourrie(ouvrir())
    trouve = m.rappeler("déclaration TVA", 1, instant=400)[0]
    assert (trouve.id, trouve.theme, trouve.episode, trouve.date) == ("tva", "fiscal", "tva", 200)
    assert trouve.texte.startswith("La déclaration")
    assert 0 < trouve.cosinus <= 1 and trouve.score == trouve.cosinus
    assert [s.id for s in m.rappeler("déclaration TVA", 5, instant=150)] == ["loyer"]
    assert m.rappeler("déclaration TVA", 0, instant=400) == []


def test_fraicheur(ouvrir):
    m = ouvrir(dimension=2)
    m.memoriser("vieux", "v", date=0, vecteur=[1.0, 0.0])
    m.memoriser("neuf", "n", date=100, vecteur=[2.0, 0.1])
    assert m.rappeler([1, 0], 1, instant=100)[0].id == "vieux"
    assert m.rappeler([1, 0], 1, instant=100, demi_vie=10, poids_fraicheur=0.5)[0].id == "neuf"


def test_encodeur_fourni_et_refus(ouvrir):
    m = ouvrir(dimension=2, encodeur=lambda texte: [1.0, float(len(texte))])
    m.memoriser("a", "abc", date=0)
    assert m.rappeler("abc", 1, instant=0)[0].cosinus == pytest.approx(1.0)
    for refus in ({"identifiant": "a"}, {"vecteur": [1.0]}, {"vecteur": [0.0, 0.0]}, {"vecteur": [float("nan"), 1.0]},
                  {"vecteur": ["x", 1]}, {"vecteur": [1e39, 1.0]}, {"theme": ""}, {"texte": None}):
        with pytest.raises(ErreurMemoire):
            m.memoriser(**{"identifiant": "b", "texte": "t", "date": 0} | refus)
    for refus in ({"k": -1}, {"largeur": -1}, {"demi_vie": -1}, {"poids_fraicheur": 2.0}):
        with pytest.raises(ErreurMemoire):
            m.rappeler("abc", **{"k": 1, "instant": 0} | refus)
    with pytest.raises(ErreurMemoire, match="dimension"):
        ouvrir(dimension=0)
    assert m.statistiques()["souvenirs"] == 1


def test_texte_sans_mot_refuse(ouvrir):
    with pytest.raises(ErreurMemoire, match="nul"):
        ouvrir().memoriser("x", "...", date=0)


def test_encodeur_lexical_reproductible():
    assert mt.encoder_lexical("Loyer", 16) == mt.encoder_lexical("LOYER", 16)
    assert mt.encoder_lexical("loyer", 16) != mt.encoder_lexical("foyer", 16)


# -- parité -----------------------------------------------------------------------------------------------------------------


@sans_natif
def test_parite_rust_python_operations_tirees_au_hasard():
    """Mêmes réponses et mêmes refus, au bit près, sur des suites d'opérations quelconques."""
    import gnj_rust_core

    alea = random.Random(134)

    def essayer(methode, arguments):
        try:
            return methode(*arguments)
        except (ValueError, OverflowError) as erreur:
            return type(erreur).__name__, str(erreur)

    for _ in range(150):
        dimension = alea.choice([1, 7, 8, 9, 20])
        rust, python = gnj_rust_core.GrapheTemporelRust(dimension), mt._MiroirGraphe(dimension)
        appris = 0
        for _ in range(80):
            appris += alea.choice([0, 0, 1, 3, -1])

            def instant():
                return alea.choice([SANS_FIN, -SANS_FIN, SANS_FIN - 1]) if alea.random() < 0.05 else alea.randrange(40)

            def vecteur(taille=dimension):
                return [alea.gauss(0, alea.choice([1, 1, 1e-20, 1e18])) for _ in range(taille)]

            a, b = alea.choices("ABCDE", k=2)
            nom, arguments = alea.choice([
                ("apprendre", (a, alea.choice("rs"), b, instant(), alea.choice([SANS_FIN, instant()]), appris, 0.7,
                               alea.random() < 0.5)),
                ("retirer", (a, "r", b, instant(), appris)), ("etat", (a, instant(), appris, alea.random() < 0.5)),
                ("historique", (a, alea.choice([None, "r"]))), ("chemin", (a, b, instant(), appris)),
                ("memoriser", (f"s{alea.randrange(40)}", alea.choice("xy"), alea.choice("uv"), instant(), vecteur())),
                ("memoriser", (f"s{alea.randrange(40)}", alea.choice("xy"), alea.choice("uv"), instant(), vecteur())),
                ("oublier", (f"s{alea.randrange(40)}",)), ("place", (f"s{alea.randrange(40)}",)),
                ("rappeler", (vecteur(), alea.randrange(6), alea.randrange(3), instant(), alea.choice([0, 5]), 0.3)),
            ])
            assert essayer(getattr(rust, nom), arguments) == essayer(getattr(python, nom), arguments), (nom, arguments)
            assert rust.effectifs() == python.effectifs()


# -- journal ----------------------------------------------------------------------------------------------------------------


def test_journal_rejoue_a_l_identique(ouvrir, tmp_path):
    journal = tmp_path / "sous" / "memoire.jsonl"
    m = nourrie(ouvrir(journal=journal))
    m.apprendre("GNJ", "gérant", "Alice", debut=0, appris_le=1, exclusif=True)
    m.apprendre("GNJ", "gérant", "Bruno", debut=9, appris_le=2, exclusif=True)
    relue = ouvrir(journal=journal)
    assert relue.empreinte() == m.empreinte()
    assert relue.statistiques() == m.statistiques()
    assert relue.historique("GNJ") == m.historique("GNJ")
    assert relue.rappeler("loyer du bail", 3, instant=400) == m.rappeler("loyer du bail", 3, instant=400)
    relue.retirer("GNJ", "gérant", "Bruno", des=50, appris_le=3)
    assert ouvrir(journal=journal).empreinte() == relue.empreinte() != m.empreinte()


def test_journal_altere_ou_d_une_autre_dimension(ouvrir, tmp_path):
    journal = tmp_path / "m.jsonl"
    nourrie(ouvrir(journal=journal))
    octets = journal.read_bytes()
    with pytest.raises(JournalAltere, match="dimension"):
        ouvrir(journal=journal, dimension=8)
    journal.write_bytes(octets.replace(b"loyer du bail", b"loyer du gage"))
    with pytest.raises(JournalAltere, match="ligne 2"):
        ouvrir(journal=journal)
    lignes = octets.splitlines(keepends=True)
    journal.write_bytes(b"".join(lignes[:2] + lignes[3:]))
    with pytest.raises(JournalAltere, match="ligne 3"):
        ouvrir(journal=journal)
    journal.write_bytes(b"n'importe quoi\n")
    with pytest.raises(JournalAltere, match="illisible"):
        ouvrir(journal=journal)


def test_ecriture_interrompue(ouvrir, tmp_path):
    journal = tmp_path / "m.jsonl"
    nourrie(ouvrir(journal=journal))
    entier = journal.read_bytes()
    journal.write_bytes(entier[:-20])
    m = ouvrir(journal=journal)
    assert m.ligne_ecartee and m.statistiques()["souvenirs"] == 2
    m.memoriser("neuf", "reprise après la coupure", date=1)
    relue = ouvrir(journal=journal)
    assert not relue.ligne_ecartee and relue.statistiques()["souvenirs"] == 3


def test_journal_impossible_a_ecrire(ouvrir, tmp_path, monkeypatch):
    journal = tmp_path / "m.jsonl"
    m = nourrie(ouvrir(journal=journal))

    def disque_plein(descripteur):
        raise OSError("disque plein")

    with monkeypatch.context() as panne:
        panne.setattr(mt.os, "fsync", disque_plein)
        with pytest.raises(ErreurMemoire, match="disque plein"):
            m.memoriser("perdu", "souvenir de trop", date=1)
    with pytest.raises(ErreurMemoire, match="rouvrir"):
        m.memoriser("suivant", "souvenir suivant", date=1)
    relue = ouvrir(journal=journal)
    relue.memoriser("suivant", "souvenir suivant", date=1)
    assert ouvrir(journal=journal).empreinte() == relue.empreinte()


def test_oubli_efface_aussi_le_journal(ouvrir, tmp_path):
    journal = tmp_path / "m.jsonl"
    m = nourrie(ouvrir(journal=journal))
    assert m.oublier("loyer") and not m.oublier("loyer")
    assert "commercial" not in journal.read_text(encoding="utf-8")
    assert all(s.id != "loyer" for s in m.rappeler("loyer du bail commercial", 5, instant=400))
    m.memoriser("loyer", "nouveau texte du loyer", date=5)
    assert ouvrir(journal=journal).statistiques() == m.statistiques()


def test_ecritures_concurrentes(ouvrir, tmp_path):
    m = ouvrir(journal=tmp_path / "m.jsonl")
    with ThreadPoolExecutor(4) as fils:
        list(fils.map(lambda n: m.memoriser(f"s{n}", f"souvenir numéro {n}", date=n), range(40)))
    relue = ouvrir(journal=tmp_path / "m.jsonl")
    assert relue.statistiques()["souvenirs"] == 40
    assert relue.empreinte() == m.empreinte()


def test_banc():
    bilan = mt.mesurer(souvenirs=600, dimension=16, requetes=5)
    for moteur in {mt.PYTHON_MIROIR, mt.RUST_NATIF} & bilan.keys():
        assert bilan[moteur]["exhaustif"]["vecteurs_compares"] == 600
        assert bilan[moteur]["descente"]["vecteurs_compares"] < 600
        assert 0 <= bilan[moteur]["rappel_a_10"] <= 1
    assert bilan.get("resultats_identiques", True) is True


def test_utilitaires_du_miroir():
    import numpy as np

    assert mt._produit(np.arange(10.0), np.ones(10)) == 45.0
    assert mt._meilleurs([(1.0, 2), (3.0, 1), (1.0, 0)], 2) == [(3.0, 1), (1.0, 0)]
    with pytest.raises(ValueError, match="hors bornes"):
        mt._instant(SANS_FIN, "x")
    contenu, sceau = mt._maillon("0" * 64, ["a", 1])
    assert contenu == '["a",1]' and len(sceau) == 64
