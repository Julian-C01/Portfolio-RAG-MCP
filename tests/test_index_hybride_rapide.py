"""Index hybride (étape 114) : cosinus, BM25 et fusion RRF, sur le miroir Python et sur le noyau natif s'il est lié."""

from __future__ import annotations

import math
import random
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import numpy as np
import pytest

from src import index_hybride_rapide as ih
from src.index_hybride_rapide import DocumentHybride, ErreurIndexHybride, MoteurIndexHybride

NATIF_LIE = MoteurIndexHybride().backend_actif == ih.RUST_NATIF


@pytest.fixture(params=[
    ih.PYTHON_MIROIR,
    pytest.param(ih.RUST_NATIF, marks=pytest.mark.skipif(not NATIF_LIE, reason="IndexHybrideRust pas encore lié")),
])
def moteur(request):
    return MoteurIndexHybride(forcer_python=request.param == ih.PYTHON_MIROIR)


def remplir(moteur, *documents):
    moteur.ajouter_documents(DocumentHybride(*document) for document in documents)
    return moteur


def ids(resultats):
    return [r.doc_id for r in resultats]


# Corpus et valeurs de référence repris à l'identique dans rust_core/src/index_hybride_rust.rs.
CORPUS = (
    ("d1", "Le chat noir dort. Le chat rêve.", [1.0, 0.0, 0.5]),
    ("d2", "The black cat sleeps on the sofa", [0.9, 0.1, 0.4]),
    ("d3", "Facture n° 42 : montant dû à l'échéance", [0.0, 1.0, 0.0]),
)
REFERENCE = [
    ("d1", 0.9843740382428657, 2.4232706436380638, 2, 1),
    ("d3", 0.17609018380771022, 0.942281378439213, 3, 2),
    ("d2", 0.9961164909349446, 0.0, 1, 0),
]


# --------------------------------------------------------------------------- termes

@pytest.mark.parametrize(("texte", "termes"), [
    ("L'Élève, ÇA va-t-il ?", ["l", "eleve", "ca", "va", "t", "il"]),
    ("Œuvre Straße don’t re_try 3,5", ["oeuvre", "strasse", "don", "t", "re", "try", "3", "5"]),
    ("e\u0301te\u0301 coo\u00adpération", ["ete", "cooperation"]),
    ("Привет 世界", ["привет", "世界"]),
    (" … !? — ", []),
    ("", []),
])
def test_tokenisation(texte, termes):
    assert ih.tokeniser(texte) == termes


# --------------------------------------------------------------------------- formules

def test_valeurs_de_reference_partagees_avec_rust(moteur):
    resultats = remplir(moteur, *CORPUS).rechercher("chat noir facture", [1.0, 0.2, 0.5])
    assert ids(resultats) == [ligne[0] for ligne in REFERENCE]
    for r, (_, vecteur, bm25, rang_vecteur, rang_bm25) in zip(resultats, REFERENCE, strict=True):
        assert r.score_vecteur == pytest.approx(vecteur, abs=1e-12)
        assert r.score_bm25 == pytest.approx(bm25, abs=1e-12)
        assert (r.rang_vecteur, r.rang_bm25) == (rang_vecteur, rang_bm25)


def test_bm25_suit_la_formule(moteur):
    remplir(moteur, ("a", "chat chat chien", [1.0]), ("b", "chien", [1.0]))
    idf = math.log((2 - 1 + 0.5) / (1 + 0.5) + 1.0)
    attendu = idf * 2 * 2.5 / (2 + 1.5 * (0.25 + 0.75 * 3 / 2))
    assert moteur.rechercher("chat", [1.0])[0].score_bm25 == pytest.approx(attendu, abs=1e-12)
    assert moteur.rechercher("chat CHAT", [1.0])[0].score_bm25 == pytest.approx(2 * attendu, abs=1e-12)


def test_cosinus_ignore_la_norme(moteur):
    remplir(moteur, ("oppose", "", [-3.0, 0.0]), ("aligne", "", [250.0, 0.0]), ("diagonale", "", [0.1, 0.1]))
    resultats = moteur.rechercher("", [2.0, 0.0])
    assert ids(resultats) == ["aligne", "diagonale", "oppose"]
    assert [r.score_vecteur for r in resultats] == pytest.approx([1.0, math.sqrt(0.5), -1.0], abs=1e-12)


def test_parametres_bm25_et_rrf_pris_en_compte():
    documents = (("court", "budget", [1.0]), ("long", "budget " + "mot " * 50, [1.0]))
    sans_longueur = remplir(MoteurIndexHybride(b=0.0, rrf_k=1.0), *documents).rechercher("budget", [1.0])
    assert sans_longueur[0].score_bm25 == sans_longueur[1].score_bm25
    assert sans_longueur[0].score_rrf == 1.0
    avec_longueur = remplir(MoteurIndexHybride(), *documents).rechercher("budget", [1.0])
    assert avec_longueur[0].score_bm25 > avec_longueur[1].score_bm25


# --------------------------------------------------------------------------- recherche hybride

def test_recherche_en_francais_sans_accents(moteur):
    resultats = remplir(moteur, *CORPUS).rechercher("ECHEANCE", [0.0, 0.0, 0.0])
    assert ids(resultats) == ["d3"]


def test_recherche_en_anglais(moteur):
    resultats = remplir(moteur, *CORPUS).rechercher("Sleeping on a black SOFA!", [0.9, 0.1, 0.4], top_k=1)
    assert ids(resultats) == ["d2"]
    assert (resultats[0].rang_vecteur, resultats[0].rang_bm25) == (1, 1)


def test_corpus_bilingue_relie_par_les_vecteurs(moteur):
    resultats = remplir(moteur, *CORPUS).rechercher("chat", [1.0, 0.0, 0.5])
    assert ids(resultats)[:2] == ["d1", "d2"]  # d2 ne contient pas « chat » : seul le vecteur le ramène
    assert resultats[1].rang_bm25 == 0


def test_accord_des_deux_modalites_favorise(moteur):
    remplir(moteur, ("dense", "rien à voir", [1.0, 0.0]), ("deux", "budget annuel", [0.9, 0.1]),
            ("voisin", "autre sujet", [0.5, 0.5]), ("lexical", "budget budget", [0.0, 1.0]))
    resultats = moteur.rechercher("budget", [1.0, 0.0])
    assert resultats[0].doc_id == "deux"
    assert (resultats[0].rang_vecteur, resultats[0].rang_bm25) == (2, 2)  # premier nulle part, premier au total
    assert resultats[0].score_rrf == pytest.approx(2 / 62)


def test_score_rrf_recalculable_depuis_les_rangs(moteur):
    for r in remplir(moteur, *CORPUS).rechercher("chat facture", [0.3, 0.3, 0.3]):
        assert r.score_rrf == sum(1.0 / (60.0 + rang) for rang in (r.rang_vecteur, r.rang_bm25) if rang)


def test_top_k_tronque_sans_changer_l_ordre(moteur):
    remplir(moteur, *CORPUS)
    complet = moteur.rechercher("chat facture", [1.0, 0.2, 0.5])
    assert [moteur.rechercher("chat facture", [1.0, 0.2, 0.5], top_k=k) for k in range(4)] == [
        complet[:k] for k in range(4)]


# --------------------------------------------------------------------------- filtre

def test_filtre_applique_avant_le_classement(moteur):
    remplir(moteur, ("a", "contrat", [1.0, 0.0], {"langue": "fr"}), ("b", "contrat", [0.5, 0.5], {"langue": "en"}),
            ("c", "contrat", [0.0, 1.0], [("langue", "en"), ("type", "bail")]))
    resultats = moteur.rechercher("contrat", [1.0, 0.0], filtre_meta=("langue", "en"))
    assert ids(resultats) == ["b", "c"]
    assert (resultats[0].rang_vecteur, resultats[0].rang_bm25) == (1, 1)
    assert resultats[0].score_bm25 == moteur.rechercher("contrat", [1.0, 0.0])[0].score_bm25  # IDF du corpus entier
    assert ids(moteur.rechercher("contrat", [1.0, 0.0], filtre_meta=("type", "bail"))) == ["c"]


@pytest.mark.parametrize("filtre", [("langue", "de"), ("en", "langue"), ("absente", "en"), ("langue", "EN")])
def test_filtre_sans_correspondance(moteur, filtre):
    remplir(moteur, ("a", "contrat", [1.0], {"langue": "en"}))
    assert moteur.rechercher("contrat", [1.0], filtre_meta=filtre) == []


# --------------------------------------------------------------------------- déterminisme et mises à jour

def test_egalites_departagees_par_identifiant(moteur):
    remplir(moteur, *((doc_id, "même texte", [1.0, 1.0]) for doc_id in ("c", "a", "é", "b", "B")))
    for _ in range(5):
        resultats = moteur.rechercher("texte", [1.0, 0.0])
        assert ids(resultats) == ["B", "a", "b", "c", "é"]
        assert [r.rang_vecteur for r in resultats] == [r.rang_bm25 for r in resultats] == [1, 2, 3, 4, 5]


def test_ordre_d_insertion_sans_effet():
    documents = [(f"doc{i:02d}", f"budget {'annuel ' * (i % 4)}", [float(i % 3), 1.0, float(i % 5)]) for i in range(40)]
    attendu = remplir(MoteurIndexHybride(), *documents).rechercher("budget annuel", [1.0, 1.0, 1.0], top_k=40)
    for graine in range(5):
        melange = random.Random(graine).sample(documents, len(documents))
        assert remplir(MoteurIndexHybride(), *melange).rechercher("budget annuel", [1.0, 1.0, 1.0], top_k=40) == attendu


def test_suppression_equivaut_a_n_avoir_jamais_indexe(moteur):
    remplir(moteur, *CORPUS)
    assert moteur.supprimer_document("d2") is True
    assert moteur.supprimer_document("d2") is False
    remplir(moteur, ("d4", "un chat gris", [0.2, 0.2, 0.2]))
    neuf = remplir(MoteurIndexHybride(forcer_python=moteur.backend_actif == ih.PYTHON_MIROIR),
                   ("d4", "un chat gris", [0.2, 0.2, 0.2]), CORPUS[2], CORPUS[0])
    requete = ("chat facture sofa", [1.0, 0.3, 0.1])
    assert moteur.rechercher(*requete) == neuf.rechercher(*requete)
    assert moteur.exporter_statistiques()["vocabulaire_unique"] == neuf.exporter_statistiques()["vocabulaire_unique"]


def test_index_vide_puis_redimensionne(moteur):
    assert moteur.rechercher("chat", [1.0, 2.0]) == []
    remplir(moteur, ("a", "chat", [1.0, 2.0]))
    assert moteur.supprimer_document("a")
    assert len(moteur) == 0 and moteur.exporter_statistiques()["dimension_vecteurs"] is None
    remplir(moteur, ("a", "chat", [1.0, 2.0, 3.0]))
    assert ids(moteur.rechercher("chat", [1.0, 2.0, 3.0])) == ["a"]


# --------------------------------------------------------------------------- cas limites et refus

def test_requete_sans_terme_connu(moteur):
    resultats = remplir(moteur, *CORPUS).rechercher("zzz inconnu", [0.0, 1.0, 0.0])
    assert resultats[0].doc_id == "d3" and len(resultats) == 3
    assert all(r.score_bm25 == 0.0 and r.rang_bm25 == 0 for r in resultats)


def test_vecteur_nul_absent_du_classement_dense(moteur):
    remplir(moteur, ("nul", "chat", [0.0, 0.0]), ("plein", "chien", [1.0, 0.0]))
    resultats = {r.doc_id: r for r in moteur.rechercher("chat", [1.0, 0.0])}
    assert (resultats["nul"].rang_vecteur, resultats["nul"].score_vecteur) == (0, 0.0)
    assert ids(moteur.rechercher("chat", [0.0, 0.0])) == ["nul"]
    assert moteur.rechercher("zzz", [0.0, 0.0]) == []


@pytest.mark.parametrize(("document", "motif"), [
    (("x", "t", [1.0, 2.0]), "dimension 2 reçue, 3 attendue"),
    (("x", "t", []), "vecteur vide"),
    (("x", "t", [1.0, math.nan, 0.0]), "non fini"),
    (("x", "t", [1.0, 1e39, 0.0]), "non fini"),  # déborde en float32
    (("x", "t", [[1.0, 0.0, 0.0]]), "une seule dimension"),
    (("x", "t", ["a", "b", "c"]), "suite de nombres"),
    (("", "t", [1.0, 0.0, 0.0]), "identifiant"),
    (("d1", "t", [1.0, 0.0, 0.0]), "déjà indexé"),
    (("x", None, [1.0, 0.0, 0.0]), "texte attendu"),
    (("x", "\ud800", [1.0, 0.0, 0.0]), "UTF-8"),
    (("x", "t", [1.0, 0.0, 0.0], {"annee": 2026}), "texte attendu"),
    (("x", "t", [1.0, 0.0, 0.0], "ab"), "métadonnées"),
])
def test_document_refuse_sans_modifier_l_index(moteur, document, motif):
    remplir(moteur, *CORPUS)
    avant = moteur.exporter_statistiques()
    with pytest.raises(ErreurIndexHybride, match=motif):
        moteur.ajouter_document(DocumentHybride(*document))
    assert moteur.exporter_statistiques() == avant


@pytest.mark.parametrize("arguments", [
    ("chat", [1.0]), ("chat", []), ("chat", [math.inf, 0.0, 0.0]), ("chat", [1.0, 0.0, 0.0], -1),
    ("chat", [1.0, 0.0, 0.0], True), ("chat", [1.0, 0.0, 0.0], 2.5), (None, [1.0, 0.0, 0.0]),
    ("chat", [1.0, 0.0, 0.0], 5, ("langue",)), ("chat", [1.0, 0.0, 0.0], 5, "fr"),
])
def test_requete_refusee(moteur, arguments):
    remplir(moteur, *CORPUS)
    with pytest.raises(ErreurIndexHybride):
        moteur.rechercher(*arguments)


@pytest.mark.parametrize("parametres", [
    {"k1": -1.0}, {"k1": math.nan}, {"b": 1.1}, {"rrf_k": -1.0}, {"rrf_k": math.inf}, {"k1": "x"},
])
def test_parametres_refuses(parametres):
    with pytest.raises(ErreurIndexHybride):
        MoteurIndexHybride(**parametres)


# --------------------------------------------------------------------------- moteur actif et statistiques

class _FauxNatif(ih._MiroirPython):
    """Classe qui tient le contrat natif ; ses refus sont des ``ValueError`` simples, comme ceux de PyO3."""

    def ajouter_document(self, *arguments):
        try:
            super().ajouter_document(*arguments)
        except ErreurIndexHybride as erreur:
            raise ValueError(str(erreur)) from None


def test_bascule_sur_le_noyau_natif_des_qu_il_est_expose(monkeypatch):
    monkeypatch.setattr(ih, "gnj_rust_core", SimpleNamespace(IndexHybrideRust=_FauxNatif))
    moteur = remplir(MoteurIndexHybride(), *CORPUS)
    assert moteur.backend_actif == "rust_natif" and moteur.exporter_statistiques()["raison_repli"] is None
    assert ids(moteur.rechercher("chat noir facture", [1.0, 0.2, 0.5])) == ["d1", "d3", "d2"]
    with pytest.raises(ErreurIndexHybride, match="déjà indexé"):
        moteur.ajouter_document(DocumentHybride(*CORPUS[0]))
    assert MoteurIndexHybride(forcer_python=True).backend_actif == "python_miroir"


@pytest.mark.parametrize(("noyau", "raison"), [
    (None, "pas installé"),
    (SimpleNamespace(), "n'expose pas"),
    (SimpleNamespace(IndexHybrideRust=type("Partiel", (), {"rechercher": lambda self: []})), "sans ajouter_document"),
    (SimpleNamespace(IndexHybrideRust=type("Autre", (_FauxNatif,), {"__init__": lambda self: None})), "incompatible"),
])
def test_repli_python_motive(monkeypatch, noyau, raison):
    monkeypatch.setattr(ih, "gnj_rust_core", noyau)
    moteur = remplir(MoteurIndexHybride(), *CORPUS)
    assert moteur.backend_actif == "python_miroir"
    assert raison in moteur.exporter_statistiques()["raison_repli"]
    assert len(moteur.rechercher("chat", [1.0, 0.0, 0.0])) == 3


@pytest.mark.skipif(not NATIF_LIE, reason="IndexHybrideRust pas encore lié")
def test_natif_et_miroir_rendent_les_memes_resultats():
    alea = np.random.default_rng(114)
    mots = "chat noir facture montant échéance black cat invoice amount due".split()
    natif, miroir = MoteurIndexHybride(), MoteurIndexHybride(forcer_python=True)
    for i in range(200):
        document = DocumentHybride(f"doc{i}", " ".join(alea.choice(mots, 12)), alea.normal(size=37))
        natif.ajouter_document(document)
        miroir.ajouter_document(document)
    for _ in range(20):
        requete, vecteur = " ".join(alea.choice(mots, 3)), alea.normal(size=37)
        assert natif.rechercher(requete, vecteur, 200) == miroir.rechercher(requete, vecteur, 200)


def test_statistiques(moteur):
    statistiques = moteur.exporter_statistiques()
    assert statistiques["nombre_documents"] == statistiques["vocabulaire_unique"] == 0
    assert statistiques["latence_derniere_recherche_ms"] is None
    remplir(moteur, ("a", "Chat chat CHIEN", [1.0, 2.0]), ("b", "chien", [2.0, 1.0]))
    moteur.rechercher("chat", [1.0, 0.0])
    statistiques = moteur.exporter_statistiques()
    assert (statistiques["nombre_documents"], statistiques["dimension_vecteurs"],
            statistiques["vocabulaire_unique"]) == (2, 2, 2)
    assert statistiques["latence_derniere_recherche_ms"] > 0.0


def test_acces_concurrents(moteur):
    remplir(moteur, *CORPUS)

    def travailler(i):
        moteur.ajouter_document(DocumentHybride(f"t{i}", "chat", [1.0, 0.0, 0.5]))
        moteur.rechercher("chat", [1.0, 0.0, 0.5])
        return moteur.supprimer_document(f"t{i}")

    with ThreadPoolExecutor(4) as fils:
        assert all(fils.map(travailler, range(60)))
    assert len(moteur) == 3


def test_latence_sur_2000_documents(moteur, record_property, capsys):
    alea = np.random.default_rng(114)
    mots = [f"mot{i}" for i in range(500)]
    vecteurs = alea.normal(size=(2_000, 384))
    remplir(moteur, *((f"doc{i:04d}", " ".join(alea.choice(mots, 40)), v) for i, v in enumerate(vecteurs)))
    latences = []
    for i in range(30):
        debut = time.perf_counter()
        resultats = moteur.rechercher("mot1 mot2 mot3 mot4", vecteurs[i], top_k=10)
        latences.append((time.perf_counter() - debut) * 1_000)
        assert len(resultats) == 10
    mediane, maximum = sorted(latences)[15], max(latences)
    record_property("latence_mediane_ms", mediane)
    with capsys.disabled():
        print(f"\n  [{moteur.backend_actif}] 2 000 documents, 384 dimensions : médiane {mediane:.2f} ms, "
              f"maximum {maximum:.2f} ms")
    assert mediane < 100.0  # garde-fou large : la machine peut être chargée
