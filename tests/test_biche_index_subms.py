"""Biche de Cérynie (v1.53, étape 64) : quantification int8 calibrée, index partitionné à élagage certifié,
cache prédictif, preuve Z3 des bornes, outil MCP et banc de vitesse (2 000 vecteurs, dimension 128)."""
from __future__ import annotations

import asyncio
import dataclasses
import gc
import hashlib
import itertools
import json
import math
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction

import numpy as np
import pytest
import z3

from src import biche_index_subms as bi

CERTIFIEE, REFUTEE, INDETERMINEE = bi.BORNE_RAPPEL_CERTIFIEE_Z3, bi.BORNE_REFUTEE_Z3, bi.PREUVE_INDETERMINEE
LEMMES_PROUVES = dict.fromkeys(bi.LEMMES, bi.PROUVE_Z3)
BASE = [[1.0, 0.0], [0.0, 1.0], [0.6, 0.8]]
TEXTES = [
    {"id": "bail", "texte": "Le bail commercial est conclu pour neuf ans ; le loyer est révisé chaque année."},
    {"id": "tva", "texte": "La TVA collectée sur les ventes est reversée au Trésor, moins la TVA déductible."},
    {"id": "conges", "texte": "Le salarié acquiert deux jours et demi de congés payés par mois de travail."},
    {"id": "amortissement", "texte": "L'amortissement linéaire répartit le coût d'une immobilisation dans le temps."},
    {"id": "preavis", "texte": "Le préavis de démission d'un cadre est de trois mois, sauf accord de l'employeur."},
    {"id": "capital", "texte": "Le capital social d'une SARL est librement fixé par les statuts de la société."},
]


# ---------------------------------------------------------------------------------------------------- outils
@pytest.fixture(scope="module")
def banc():
    """Corpus du banc : 2 000 vecteurs de dimension 128, 100 requêtes, 32 requêtes d'échauffement."""
    return bi.corpus_banc()


@pytest.fixture(scope="module")
def index(banc):
    with bi.IndexElagueurBiche(banc[0]) as ouvert:
        ouvert.prechauffer()
        yield ouvert


@pytest.fixture(scope="module")
def isotrope():
    return bi.corpus_banc(famille=bi.ISOTROPE)


@pytest.fixture(scope="module")
def index_isotrope(isotrope):
    with bi.IndexElagueurBiche(isotrope[0], stockage=bi.MEMOIRE) as ouvert:
        yield ouvert


@pytest.fixture(scope="module")
def quantificateur(banc):
    return bi.QuantificateurInt8Calibre(banc[0])


@pytest.fixture
def index_cache(banc):
    with bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE, cache=bi.CachePredictifSubMs()) as ouvert:
        yield ouvert


@pytest.fixture(scope="module")
def petit_corpus():
    vecteurs, requetes, _ = bi.corpus_banc(240, 48, 6, graine=7)
    documents = [{"id": f"doc-{rang:03d}", "vecteur": vecteur.tolist()} for rang, vecteur in enumerate(vecteurs)]
    return vecteurs, requetes, documents, json.dumps(documents)


@pytest.fixture
def registre():
    bi.fermer_registre()
    yield
    bi.fermer_registre()


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("rechercher_index_biche", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


def _force_brute_independante(corpus, requete, top_k: int) -> tuple:
    """Référence écrite à part : cosinus en float64 sur le corpus d'origine, égalités dans l'ordre du corpus."""
    lignes = np.asarray(corpus, dtype=np.float64)
    lignes = lignes / np.linalg.norm(lignes, axis=1, keepdims=True)
    cible = np.asarray(requete, dtype=np.float64)
    scores = lignes @ (cible / np.linalg.norm(cible))
    return tuple(np.lexsort((np.arange(len(scores)), -scores))[:top_k].tolist()), scores


def _corpus(nombre: int, dimension: int, genre: str, graine: int = 0) -> np.ndarray:
    alea = np.random.default_rng(graine)
    if genre == "doublons":
        base = alea.standard_normal((max(1, nombre // 4), dimension))
        return base[alea.integers(0, len(base), nombre)].astype(np.float32)
    if genre == "amas":
        centres = alea.standard_normal((5, dimension))
        bruit = 0.2 * alea.standard_normal((nombre, dimension))
        return (centres[alea.integers(0, 5, nombre)] + bruit).astype(np.float32)
    return alea.standard_normal((nombre, dimension)).astype(np.float32)


def _bruiter(requete, amplitude: float, graine: int = 1) -> np.ndarray:
    """La requête, déplacée d'un angle d'environ `amplitude` radians dans une direction tirée au hasard."""
    alea = np.random.default_rng(graine)
    bruit = alea.standard_normal(len(requete))
    return np.asarray(requete, dtype=np.float64) + amplitude * bruit / np.linalg.norm(bruit)


def _trace(index, requete, top_k: int = 5) -> bi.TraceElagage:
    return index.rechercher(requete, top_k, cache=False).trace


def _oracle_z3(trace: bi.TraceElagage) -> str:
    """Encodage indépendant de celui du module : un contre-exemple par partition écartée, variables
    disjointes, API Python et solveur par défaut de Z3."""
    retenu = bi._bas(trace.seuil_retenu - trace.garde)
    omega = bi._haut(math.acos(bi._borne(trace.seuil_retenu - 2.0 * trace.garde)))
    cas = []
    if trace.seuil_candidats is not None:
        reel, quantifie = z3.Reals("reel quantifie")
        cas.append(z3.And(quantifie <= bi._haut(trace.seuil_candidats),
                          reel - quantifie <= bi._haut(trace.erreur + trace.garde), reel >= retenu))
    for rang, marge in enumerate(np.asarray(trace.marges, dtype=np.float64).tolist()):
        pivot, calotte, a_requete, a_pivot = z3.Reals(f"P{rang} A{rang} q{rang} c{rang}")
        cas.append(z3.And(pivot - calotte >= bi._bas(marge), a_pivot >= 0, a_pivot <= calotte,
                          pivot <= a_requete + a_pivot, a_requete <= omega))
    if not cas:
        return bi.SANS_OBJET
    solveur = z3.Solver()
    solveur.add(z3.Or(*cas))
    return bi._nom_z3(solveur.check())


# ------------------------------------------------------------------------------------- constantes, utilitaires
def test_version_schema_et_statuts():
    assert bi.VERSION == "1.53" and bi.ETAPE == 64 and bi.SCHEMA == "biche-index-subms/1"
    assert bi.STATUTS == ("BORNE_RAPPEL_CERTIFIEE_Z3", "BORNE_REFUTEE_Z3", "PREUVE_INDETERMINEE")
    assert bi.BUDGET_P50_MS == bi.BUDGET_P95_MS == 0.5 and bi.SEUIL_RAPPEL == 0.98
    assert bi.SEUIL_GAIN_MEMOIRE == 0.70 and issubclass(bi.ErreurBiche, ValueError)
    assert bi.METHODES == ("centroides", "lsh") and bi.ORIGINES == ("INDEX", "CACHE_EXACT", "CACHE_VOISINAGE")


def test_utilitaires_de_validation_et_de_scellement():
    assert bi._entier(3, "n", 1, 5) == 3
    for invalide in (0, 6, True, 2.0, "3", None, np.int64(3)):
        with pytest.raises(bi.ErreurBiche, match="n attendu : entier de 1 à 5"):
            bi._entier(invalide, "n", 1, 5)
    assert (bi._borne(1.5), bi._borne(-2.0), bi._borne(0.25)) == (1.0, -1.0, 0.25)
    assert bi._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()
    with pytest.raises(ValueError, match="JSON"):
        bi._canonique({"x": float("nan")})
    assert bi._sceller({"a": 1, "latence_ms": 3.0}) == bi._sceller({"a": 1, "latence_ms": 99.0, "origine": "X"})
    assert bi._sceller({"a": 1}) != bi._sceller({"a": 2})
    document = {"a": 1, "latence_ms": 3.0}
    document["empreinte_sha256"] = bi._sceller(document)
    assert bi.verifier_empreinte(document) and bi.verifier_empreinte({**document, "latence_ms": 0.1})
    assert not bi.verifier_empreinte({**document, "a": 2}) and not bi.verifier_empreinte([document])
    resume = bi._resume_latences([3.0, 1.0, 2.0, 4.0])
    assert resume == {"p50_ms": 2.5, "p95_ms": 4.0, "max_ms": 4.0, "moyenne_ms": 2.5}
    assert bi._resume_latences([0.2] * 99 + [9.0])["p95_ms"] == 0.2
    assert bi._identifiants(None, 3) == ("D0001", "D0002", "D0003")
    assert bi._identifiants(None, 12345)[-1] == "D12345"
    noms = ("a", "b")
    assert bi._identifiants(noms, 2) is noms and bi._identifiants(np.array(["a", "b"]), 2) == noms


def test_matrice_validee_sans_copie_et_lignes_normalisees():
    matrice = bi._matrice(np.array([[3.0, 4.0], [0.0, 2.0]]))
    assert matrice.dtype == np.float32 and matrice.flags.c_contiguous and bi._matrice(matrice) is matrice
    unites = bi._unitaires(matrice)
    assert unites is not matrice and unites.dtype == np.float32
    assert np.allclose(unites, [[0.6, 0.8], [0.0, 1.0]], atol=1e-7)
    for invalide in ([], [[]], [1.0, 2.0], [[1.0], [1.0, 2.0]], [[float("nan")]], [[1e39]], [["a"]], None, "ab"):
        with pytest.raises(bi.ErreurBiche, match="vecteurs"):
            bi._matrice(invalide)
    with pytest.raises(bi.ErreurBiche, match="corpus : vecteur nul au rang 1"):
        bi._unitaires(bi._matrice([[1.0, 0.0], [0.0, 0.0]]), "corpus")
    with pytest.raises(bi.ErreurBiche, match="composantes au plus"):
        bi._matrice(np.zeros((1, bi.MAX_DIMENSION + 1), dtype=np.float32))


@pytest.mark.parametrize("valeur", [0.0, 1.0, -1.0, math.pi, 0.1, -1 / 3, 1e-13, 0.9999999, 2.0 ** -44, -2.5e-9])
def test_arrondis_diriges_encadrent_strictement(valeur):
    bas, haut = bi._bas(valeur), bi._haut(valeur)
    assert Fraction(bas, bi.UNITE) < Fraction(valeur) < Fraction(haut, bi.UNITE)
    assert isinstance(bas, int) and isinstance(haut, int) and 2 <= haut - bas <= 3
    for illisible in (float("nan"), float("inf")):
        with pytest.raises((ValueError, OverflowError)):
            bi._bas(illisible)


def test_garde_numerique_majore_l_arrondi_des_produits_float32(index, banc):
    """La garde couvre l'écart entre un score calculé en float32 et le produit scalaire réel."""
    garde = bi.garde_numerique(128)
    assert garde == (128 + 16) * 2.0 ** -23 and bi.garde_numerique(1) < garde < bi.garde_numerique(4096) < 1e-3
    corpus = banc[0]
    codes, pas = index._codes, index._echelles
    reconstruits = codes.astype(np.float64) * pas.astype(np.float64)
    pire_complet = pire_quantifie = 0.0
    for requete in banc[1][:25]:
        vecteur = index._requete(requete)
        reel = vecteur.astype(np.float64)
        pire_complet = max(pire_complet, float(np.abs(corpus @ vecteur - corpus.astype(np.float64) @ reel).max()))
        quantifies = np.einsum("ij,j->i", codes, vecteur * pas)
        assert quantifies.dtype == np.float32
        pire_quantifie = max(pire_quantifie, float(np.abs(quantifies - reconstruits @ reel).max()))
    assert 0 < pire_complet < garde / 4 and 0 < pire_quantifie < garde / 4


# ---------------------------------------------------------------------------------------------- quantification
def test_quantificateur_calibration_symetrique_par_dimension(quantificateur, banc):
    corpus = banc[0]
    codes = quantificateur.projeter(corpus)
    assert codes.dtype == np.int8 and codes.shape == corpus.shape == (2000, 128)
    assert codes.min() == -127 and codes.max() == 127                       # jamais -128 : plage symétrique
    assert np.array_equal(np.abs(codes).max(axis=0), np.full(128, 127))     # chaque dimension atteint sa borne
    assert np.array_equal(quantificateur.amplitudes, np.abs(corpus).max(axis=0))
    assert np.allclose(quantificateur.echelles, quantificateur.amplitudes / 127, rtol=1e-6)
    assert np.array_equal(quantificateur.projeter(-corpus), -codes)
    assert quantificateur.dimension == 128 and quantificateur.vecteurs_calibres == 2000


def test_quantificateur_erreur_maximale_bornee(quantificateur, banc):
    corpus = banc[0].astype(np.float64)
    codes = quantificateur.projeter(banc[0])
    pas = quantificateur.echelles.astype(np.float64)
    ecarts = corpus - codes * pas
    assert (np.abs(ecarts) <= pas / 2 * (1 + 1e-9)).all()                   # un demi-pas par composante
    normes = np.linalg.norm(ecarts, axis=1)
    assert normes.max() <= quantificateur.erreur_max <= quantificateur.borne_erreur
    assert quantificateur.erreur_max < normes.max() * 1.0001                # la borne mesurée colle au maximum
    assert quantificateur.borne_erreur == pytest.approx(np.linalg.norm(pas) / 2, rel=1e-5)
    assert quantificateur.erreur_max < 0.75 * quantificateur.borne_erreur   # et serre la borne théorique
    assert np.allclose(quantificateur.erreurs(banc[0]), normes, rtol=1e-12)
    reconstruits = quantificateur.reconstruire(codes)
    assert reconstruits.dtype == np.float32 and np.abs(reconstruits - banc[0]).max() <= pas.max() / 2 * 1.001


def test_borne_d_erreur_couvre_tout_produit_scalaire(index, banc):
    """Cauchy-Schwarz, prémisse de la preuve : |score réel - score quantifié| <= erreur, pour toute requête."""
    complets = np.asarray(index._magasin.vecteurs, dtype=np.float64)
    reconstruits = index._codes.astype(np.float64) * index._echelles.astype(np.float64)
    pire = 0.0
    for requete in banc[1]:
        reel = index._requete(requete).astype(np.float64)
        pire = max(pire, float(np.abs(complets @ reel - reconstruits @ reel).max()))
    assert 0 < pire <= index._erreur
    assert index._erreur == pytest.approx(index.quantificateur.erreur_max, rel=1e-5)


def test_quantificateur_gain_memoire_mesure(quantificateur, banc):
    corpus = banc[0]
    codes = quantificateur.projeter(corpus)
    tenus = codes.nbytes + quantificateur.echelles.nbytes + quantificateur.amplitudes.nbytes
    assert codes.nbytes * 4 == corpus.nbytes == 1_024_000 and tenus == 257_024
    assert quantificateur.gain_memoire() == pytest.approx(1 - tenus / corpus.nbytes)
    assert 0.745 < quantificateur.gain_memoire() < 0.75
    assert quantificateur.gain_memoire(50_000) == pytest.approx(0.75, abs=1e-4)
    bilan = quantificateur.bilan()
    assert bilan["octets_float32"] == 1_024_000 and bilan["octets_int8"] == tenus
    assert bilan["niveaux"] == [-127, 127] and bilan["gain_memoire"] == quantificateur.gain_memoire()
    assert bilan["erreur_max_mesuree"] <= bilan["borne_erreur_theorique"]
    with pytest.raises(bi.ErreurBiche, match="nombre"):
        quantificateur.gain_memoire(0)


def test_quantificateur_dimension_nulle_et_saturation_hors_plage():
    vecteurs = np.array([[0.5, 0.0, -1.0], [-0.3, 0.0, 0.4]], dtype=np.float32)
    quantificateur = bi.QuantificateurInt8Calibre(vecteurs)
    codes = quantificateur.projeter(vecteurs)
    assert codes.tolist() == [[127, 0, -127], [-76, 0, 51]]
    assert quantificateur.amplitudes.tolist() == [0.5, 0.0, 1.0] and quantificateur.echelles[1] == 1.0
    assert quantificateur.projeter([[5.0, 0.0, -9.0]]).tolist() == [[127, 0, -127]]     # saturé, pas débordé
    assert np.array_equal(quantificateur.reconstruire(codes), codes.astype(np.float32) * quantificateur.echelles)
    nul = bi.QuantificateurInt8Calibre([[0.0, 0.0]])
    assert nul.projeter([[0.0, 0.0]]).tolist() == [[0, 0]] and nul.erreur_max <= nul.borne_erreur < 1e-8


@pytest.mark.parametrize("vecteurs", [[], [[]], [1.0, 2.0], [[1.0, float("nan")]], [[float("inf"), 1.0]],
                                      [[1.0], [1.0, 2.0]], "abc", [["a", "b"]], [[1e39, 1.0]]])
def test_quantificateur_refuse_les_matrices_invalides(vecteurs):
    with pytest.raises(bi.ErreurBiche, match="vecteurs"):
        bi.QuantificateurInt8Calibre(vecteurs)


def test_quantificateur_refuse_les_dimensions_et_codes_etrangers(quantificateur):
    with pytest.raises(bi.ErreurBiche, match="dimension 128"):
        quantificateur.projeter([[1.0, 2.0]])
    with pytest.raises(bi.ErreurBiche, match="dimension 128"):
        quantificateur.erreurs(np.zeros((2, 64), dtype=np.float32))
    for codes in (np.zeros((2, 128), dtype=np.int16), np.zeros((2, 64), dtype=np.int8), np.zeros(128, dtype=np.int8)):
        with pytest.raises(bi.ErreurBiche, match="codes attendus"):
            quantificateur.reconstruire(codes)


# -------------------------------------------------------------------------------------------------- partitions
def test_hyperplans_lsh_deterministes_et_rejouables():
    plans = bi.hyperplans_lsh(128, 5)
    assert plans.shape == (5, 128) and plans.dtype == np.float32 and set(np.unique(plans).tolist()) == {-1.0, 1.0}
    assert np.array_equal(plans, bi.hyperplans_lsh(128, 5)) and np.array_equal(bi.hyperplans_lsh(128, 3), plans[:3])
    flux = np.unpackbits(np.frombuffer(hashlib.sha256(b"biche-lsh:0").digest(), dtype=np.uint8))
    assert np.array_equal(plans.ravel()[:256], flux * 2.0 - 1.0)            # flux SHA-256 public
    assert abs(float(plans.mean())) < 0.1
    for dimension, bits in ((0, 4), (8, 0), (8, 17), (8, True)):
        with pytest.raises(bi.ErreurBiche):
            bi.hyperplans_lsh(dimension, bits)


@pytest.mark.parametrize("methode", bi.METHODES)
def test_table_inversee_range_chaque_document_une_fois(banc, methode):
    with bi.IndexElagueurBiche(banc[0], methode=methode, stockage=bi.MEMOIRE) as index:
        table = index.table_inversee()
        rangs = [rang for partition in table.values() for rang in partition]
        assert sorted(rangs) == list(range(2000)) and list(table) == list(range(index.partitions))
        assert index.tailles_partitions == tuple(len(table[partition]) for partition in table)
        assert 1 < index.partitions <= 32 and min(index.tailles_partitions) >= 1 and index.methode == methode
        autre = bi.IndexElagueurBiche(banc[0], methode=methode, stockage=bi.MEMOIRE)
        assert autre.table_inversee() == table and autre.empreinte == index.empreinte      # déterministe
        autre.fermer()


def test_partitions_centroides_suivent_les_themes(index):
    themes = np.arange(index.nombre) % bi.THEMES_BANC
    purs = sum(int(np.bincount(themes[list(rangs)]).max()) for rangs in index.table_inversee().values())
    assert purs / index.nombre > 0.97 and index.partitions == bi._nombre_partitions(2000) == 32
    assert [bi._nombre_partitions(nombre) for nombre in (1, 2, 8, 50_000, 10 ** 9)] == [1, 1, 2, 158, 256]


def test_calottes_contiennent_tous_leurs_membres(index, index_isotrope):
    """Prémisse de la preuve : aucun membre d'une partition n'est plus loin du pivot que le demi-angle."""
    for ouvert in (index, index_isotrope):
        vecteurs = np.asarray(ouvert._magasin.vecteurs, dtype=np.float64)
        vecteurs /= np.linalg.norm(vecteurs, axis=1, keepdims=True)
        pivots = ouvert._centres.astype(np.float64)
        pivots /= np.linalg.norm(pivots, axis=1, keepdims=True)
        for partition, (debut, fin) in enumerate(itertools.pairwise(ouvert._debuts)):
            angles = np.arccos(np.clip(vecteurs[debut:fin] @ pivots[partition], -1.0, 1.0))
            assert angles.max() <= ouvert._alpha[partition] <= math.pi
            assert ouvert._alpha[partition] - angles.max() < 1e-5            # et la calotte est serrée
    assert float(np.degrees(index._alpha.mean())) < 45 < float(np.degrees(index_isotrope._alpha.mean()))


def test_partitionnement_cas_limites():
    identiques = np.tile(np.array([[0.6, 0.8]], dtype=np.float32), (9, 1))
    assert bi._partitionner(identiques, 3, bi.CENTROIDES).tolist() == [0] * 9          # un seul germe distinct
    assert bi._partitionner(identiques, 1, bi.LSH).tolist() == [0] * 9
    opposes = np.array([[1.0, 0.0], [-1.0, 0.0]], dtype=np.float32)
    centres, alpha = bi._calottes(opposes, np.array([0, 2]))                 # somme nulle : le premier sert de pivot
    assert centres.tolist() == [[1.0, 0.0]] and alpha[0] == pytest.approx(math.pi)
    moyennes = bi._directions_moyennes(opposes, np.array([1, 1]), np.eye(2, dtype=np.float32))
    assert np.array_equal(moyennes, np.eye(2, dtype=np.float32))            # partition vide ou sans direction


# ----------------------------------------------------------------------------------------- exactitude de l'index
def test_recherche_identique_a_la_recherche_exhaustive(index, banc):
    for requete in banc[1]:
        reponse = index.rechercher(requete, 5, cache=False)
        assert (reponse.identifiants, reponse.scores, reponse.rangs) == index.recherche_exhaustive(requete, 5)
        assert reponse.identifiants == tuple(f"D{rang + 1:04d}" for rang in reponse.rangs)
        assert list(reponse.scores) == sorted(reponse.scores, reverse=True) and reponse.origine == bi.ORIGINE_INDEX
        assert reponse.certificat is None and reponse.latence_preuve_ms == 0.0 and reponse.latence_ms > 0


def test_recall_a_5_contre_une_force_brute_independante(index, banc):
    """Recall@5 >= 0,98 exigé ; la référence est calculée hors du module, en float64, sur le corpus d'origine."""
    communs = 0
    for requete in banc[1]:
        attendus, scores = _force_brute_independante(banc[0], requete, 5)
        reponse = index.rechercher(requete, 5, cache=False)
        communs += len(set(reponse.rangs) & set(attendus))
        assert reponse.rangs == attendus
        assert np.allclose(reponse.scores, scores[list(attendus)], atol=1e-6)
    assert communs / 500 >= bi.SEUIL_RAPPEL and communs == 500


@pytest.mark.parametrize("genre", ["isotrope", "amas", "doublons"])
@pytest.mark.parametrize(("nombre", "dimension", "top_k", "methode"), [
    (1, 4, 1, "centroides"), (2, 3, 5, "centroides"), (7, 2, 3, "lsh"), (40, 1, 5, "centroides"),
    (64, 8, 10, "lsh"), (300, 16, 5, "centroides"), (300, 16, 7, "lsh"), (500, 64, 100, "centroides")])
def test_exactitude_et_certificat_sur_corpus_varies(nombre, dimension, top_k, methode, genre):
    corpus = _corpus(nombre, dimension, genre, graine=nombre + dimension)
    requetes = [*_corpus(10, dimension, "isotrope", graine=99), *corpus[:3], -corpus[0]]
    with bi.IndexElagueurBiche(corpus, methode=methode, stockage=bi.MEMOIRE) as index:
        for requete in requetes:
            reponse = index.rechercher(requete, top_k, certifier=True)
            assert (reponse.identifiants, reponse.scores, reponse.rangs) == index.recherche_exhaustive(requete, top_k)
            assert len(reponse.rangs) == min(top_k, nombre) == len(set(reponse.rangs))
            assert reponse.certificat["statut"] == CERTIFIEE and bi.verifier_empreinte(reponse.certificat)
            assert reponse.certificat["bornes_validees"] == reponse.certificat["bornes_total"]


def test_doublons_departages_par_l_ordre_du_corpus():
    direction = np.array([0.6, 0.8, 0.0], dtype=np.float32)
    corpus = np.array([[0.0, 0.0, 1.0], direction, [1.0, 0.0, 0.0], direction * 3, direction, [0.0, 1.0, 0.0],
                       direction * 0.5], dtype=np.float32)
    with bi.IndexElagueurBiche(corpus, list("abcdefg"), stockage=bi.MEMOIRE) as index:
        reponse = index.rechercher(direction, 5, certifier=True)
        assert reponse.identifiants == ("b", "d", "e", "g", "f") and reponse.rangs == (1, 3, 4, 6, 5)
        assert len(set(reponse.scores[:4])) == 1 and reponse.scores[0] == pytest.approx(1.0, abs=1e-6)
        assert reponse.certificat["statut"] == CERTIFIEE
        assert index.rechercher(direction, 2).identifiants == ("b", "d")
        assert index.rechercher(direction, 100).rangs == index.recherche_exhaustive(direction, 100)[2]
        assert len(index.rechercher(direction, 100).rangs) == 7


def test_requete_normalisee_quelle_que_soit_son_echelle(index, banc):
    requete = banc[1][3].astype(np.float64)
    attendu = index.rechercher(requete, 5, cache=False)
    for facteur in (1e-200, 1e-30, 7.0, 1e30, 1e200):
        reponse = index.rechercher(requete * facteur, 5, cache=False)
        assert reponse.rangs == attendu.rangs and reponse.scores == pytest.approx(attendu.scores, abs=1e-6)
    assert index.rechercher(requete.tolist(), 5, cache=False).rangs == attendu.rangs
    assert np.linalg.norm(index._requete(requete * 1e200).astype(np.float64)) == pytest.approx(1.0, abs=1e-6)


@pytest.mark.parametrize("requete", [[0.0] * 128, [float("nan")] * 128, [float("inf")] + [0.0] * 127, [1.0] * 127,
                                     "texte", None, [[1.0] * 128]])
def test_requete_sans_direction_ou_mal_formee_refusee(index, requete):
    with pytest.raises(bi.ErreurBiche, match="requête"):
        index.rechercher(requete, 5)
    with pytest.raises(bi.ErreurBiche, match="requête"):
        index.recherche_exhaustive(requete, 5)


@pytest.mark.parametrize(("arguments", "motif"), [
    ({"top_k": 0}, "top_k"), ({"top_k": 101}, "top_k"), ({"top_k": True}, "top_k"), ({"top_k": 2.5}, "top_k"),
    ({"sondes_max": 0}, "sondes_max"), ({"sondes_max": 257}, "sondes_max"), ({"sondes_max": 1.0}, "sondes_max")])
def test_recherche_refuse_les_parametres_invalides(index, banc, arguments, motif):
    with pytest.raises(bi.ErreurBiche, match=motif):
        index.rechercher(banc[1][0], **arguments)


def test_elagage_ecarte_l_essentiel_du_corpus_thematique(index, banc):
    reponses = [index.rechercher(requete, 5, cache=False) for requete in banc[1]]
    assert np.mean([reponse.taux_elagage for reponse in reponses]) > 0.85
    assert np.mean([reponse.taux_elagage_precision for reponse in reponses]) > 0.98
    for reponse in reponses:
        trace = reponse.trace
        assert 5 <= trace.reclasses <= trace.parcourus <= trace.total == 2000
        assert trace.sondees + len(trace.marges) == trace.partitions == index.partitions
        assert reponse.taux_elagage == 1 - trace.parcourus / 2000 and trace.profondeur == 5
        assert reponse.taux_elagage_precision == 1 - trace.reclasses / 2000 and trace.voisinage is None
        assert list(trace.marges) == sorted(trace.marges) and trace.garde == bi.garde_numerique(128)


def test_corpus_sans_structure_reste_exact_sans_rien_ecarter(index_isotrope, isotrope):
    for requete in isotrope[1][:40]:
        reponse = index_isotrope.rechercher(requete, 5, certifier=True, cache=False)
        attendus = index_isotrope.recherche_exhaustive(requete, 5)
        assert (reponse.identifiants, reponse.scores, reponse.rangs) == attendus
        assert reponse.rangs == _force_brute_independante(isotrope[0], requete, 5)[0]
        assert reponse.certificat["statut"] == CERTIFIEE
        assert reponse.taux_elagage < 0.2 and reponse.taux_elagage_precision > 0.9


def test_mode_approche_ne_certifie_que_ce_qui_est_exact(index, banc):
    """`sondes_max` plafonne le balayage : la réponse peut être fausse, le certificat ne l'est jamais."""
    refutees = inexactes = 0
    for requete in banc[1]:
        reponse = index.rechercher(requete, 5, sondes_max=1, certifier=True)
        exacte = index.recherche_exhaustive(requete, 5)[2]
        certificat = reponse.certificat
        assert reponse.origine == bi.ORIGINE_INDEX and reponse.trace.parcourus < 2000
        inexactes += reponse.rangs != exacte
        if certificat["statut"] == CERTIFIEE:
            assert reponse.rangs == exacte
            continue
        refutees += 1
        assert certificat["statut"] == REFUTEE and certificat["z3"] == "SAT"
        assert certificat["motif"] == bi.ELAGAGE_AU_DELA_DE_LA_BORNE and bi.verifier_empreinte(certificat)
        assert [cas["etage"] for cas in certificat["contre_exemples"]] == [bi.ETAGE_PARTITION]
        assert certificat["contre_exemples"][0]["depassement"] > 0 > certificat["marge_triangulaire_rad"]
        assert certificat["bornes_validees"] < certificat["bornes_total"]
    assert 0 < inexactes <= refutees < 100


def test_recherches_concurrentes_identiques_aux_sequentielles(index, banc):
    requetes = list(banc[1])
    attendues = [index.rechercher(requete, 5, cache=False).rangs for requete in requetes]

    def chercher(requete):
        reponse = index.rechercher(requete, 5, certifier=True, cache=False)
        return reponse.rangs, reponse.certificat["statut"]

    with ThreadPoolExecutor(max_workers=4) as fils:
        obtenues = list(fils.map(chercher, requetes * 3))
    assert [rangs for rangs, _ in obtenues] == attendues * 3
    assert {statut for _, statut in obtenues} == {CERTIFIEE}


# ------------------------------------------------------------------------------ cycle de vie, magasin, mémoire
def test_fermeture_supprime_le_magasin_et_refuse_la_suite(banc):
    index = bi.IndexElagueurBiche(banc[0][:200])
    chemin = index.chemin_magasin
    assert chemin.is_file() and chemin.stat().st_size == 200 * 128 * 4 and chemin.suffix == ".f32"
    assert index.verifier_integrite() and index.stockage == bi.DISQUE
    assert index.rechercher(banc[1][0], 3).rangs == index.recherche_exhaustive(banc[1][0], 3)[2]
    index.fermer()
    index.fermer()
    assert not chemin.exists() and not chemin.parent.exists() and index.chemin_magasin is None
    for appel in (lambda: index.rechercher(banc[1][0]), lambda: index.recherche_exhaustive(banc[1][0]),
                  index.verifier_integrite, index.prechauffer, index._ouvert):
        with pytest.raises(bi.ErreurBiche, match="index fermé"):
            appel()
    assert index.memoire()["octets_codes_int8"] == 200 * 128                # le bilan reste lisible


def test_magasin_dans_le_dossier_choisi(tmp_path, banc):
    dossier = tmp_path / "magasin"
    with bi.IndexElagueurBiche(banc[0][:300], dossier=dossier) as index:
        assert list(dossier.glob("*")) == [index.chemin_magasin] and index.chemin_magasin.name.startswith("biche_")
        assert index.rechercher(banc[1][0], 3).rangs == index.recherche_exhaustive(banc[1][0], 3)[2]
    assert dossier.is_dir() and list(dossier.glob("*")) == []               # le dossier remis est gardé, vidé
    fichier = tmp_path / "pas_un_dossier"
    fichier.write_text("x", encoding="utf-8")
    with pytest.raises(bi.ErreurBiche, match="magasin de précision complète inutilisable"):
        bi.IndexElagueurBiche(banc[0][:10], dossier=fichier)


def test_magasin_referme_sans_fuite_meme_abandonne(tmp_path, banc):
    magasin = bi._Magasin(bi._unitaires(banc[0][:20]), bi.DISQUE, tmp_path, "ab" * 32)
    chemin = magasin.chemin
    assert chemin.is_file() and magasin.integre() and magasin.vecteurs.shape == (20, 128)
    assert not magasin.vecteurs.flags.writeable                             # projection en lecture seule
    del magasin
    gc.collect()
    assert not chemin.exists()


def test_verifier_integrite_detecte_un_magasin_altere(banc):
    with bi.IndexElagueurBiche(banc[0][:100], stockage=bi.MEMOIRE) as index:
        assert index.chemin_magasin is None and index.verifier_integrite()
        index._magasin.vecteurs[3, 5] += np.float32(0.25)
        assert not index.verifier_integrite()


def test_memoire_gain_d_au_moins_70_pour_cent(index):
    memoire = index.memoire()
    assert memoire["octets_reference_float32"] == 1_024_000 and memoire["octets_codes_int8"] == 256_000
    assert memoire["octets_precision_ram"] == 0 and memoire["octets_precision_disque"] == 1_024_000
    assert memoire["octets_calibration"] == 2 * 128 * 4 and memoire["stockage"] == bi.DISQUE
    tenus = memoire["octets_codes_int8"] + memoire["octets_calibration"] + memoire["octets_structures"]
    assert memoire["octets_index_ram"] == tenus and memoire["octets_cache"] == 0
    assert memoire["gain_memoire_index"] == 1 - tenus / 1_024_000 >= bi.SEUIL_GAIN_MEMOIRE
    assert 0.74 < memoire["gain_memoire_vecteurs"] < 0.75
    pivots, rangs, tampon = index.partitions * 128 * 4, 2000 * 2, 2000 * 4
    assert pivots + rangs + tampon < memoire["octets_structures"] < pivots + rangs + tampon + 4096


def test_precision_complete_en_ram_annule_le_gain(banc):
    with bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE) as index:
        memoire = index.memoire()
        assert memoire["octets_precision_ram"] == 1_024_000 and memoire["octets_precision_disque"] == 0
        assert memoire["gain_memoire_index"] < 0 < memoire["gain_memoire_vecteurs"]


def test_gain_memoire_mesure_par_tracemalloc(banc, tmp_path):
    """Mesure indépendante du bilan : les octets que la construction de l'index laisse alloués."""
    corpus = banc[0]
    noms = tuple(f"doc-{rang}" for rang in range(len(corpus)))
    deja = tracemalloc.is_tracing()
    gc.collect()
    if not deja:
        tracemalloc.start()
    try:
        avant = tracemalloc.get_traced_memory()[0]
        index = bi.IndexElagueurBiche(corpus, noms, dossier=tmp_path)
        gc.collect()
        tenus = tracemalloc.get_traced_memory()[0] - avant
    finally:
        if not deja:
            tracemalloc.stop()
    try:
        bilan = index.memoire()
        assert 256_000 < tenus <= (1 - bi.SEUIL_GAIN_MEMOIRE) * corpus.nbytes      # gain mesuré >= 70 %
        assert abs(tenus - bilan["octets_index_ram"]) <= 0.03 * bilan["octets_index_ram"]
    finally:
        index.fermer()


def test_empreinte_de_l_index_suit_le_corpus(banc):
    corpus = banc[0][:50]

    def empreinte(vecteurs, noms=None, mode=bi.VECTEUR):
        with bi.IndexElagueurBiche(vecteurs, noms, stockage=bi.MEMOIRE, mode=mode) as index:
            return index.empreinte

    reference = empreinte(corpus)
    assert reference == empreinte(corpus.copy()) == empreinte(corpus.astype(np.float64)) == empreinte(corpus.tolist())
    assert len(reference) == 64 and reference == bi._empreinte_corpus(bi._identifiants(None, 50), corpus, bi.VECTEUR)
    modifie = corpus.copy()
    modifie[7, 3] += np.float32(0.01)
    renommes = tuple(f"x{rang}" for rang in range(50))
    autres = {empreinte(modifie), empreinte(corpus, renommes), empreinte(corpus, mode=bi.TEXTE),
              empreinte(corpus[::-1])}
    assert len(autres | {reference}) == 5


@pytest.mark.parametrize(("arguments", "motif"), [
    ({"methode": "kd-tree"}, "methode attendue"), ({"stockage": "nuage"}, "stockage attendu"),
    ({"mode": "image"}, "mode attendu"), ({"partitions": 0}, "partitions"), ({"partitions": 51}, "partitions"),
    ({"partitions": 2.0}, "partitions"), ({"identifiants": ["a"]}, "identifiants attendus"),
    ({"identifiants": ["a"] * 50}, "en double"), ({"identifiants": "abc"}, "identifiants attendus"),
    ({"identifiants": [""] + [f"d{rang}" for rang in range(49)]}, "identifiant attendu"),
    ({"identifiants": [7] + [f"d{rang}" for rang in range(49)]}, "identifiant attendu"),
    ({"cache": object()}, "cache attendu")])
def test_constructeur_refuse_les_parametres_invalides(banc, arguments, motif):
    with pytest.raises(bi.ErreurBiche, match=motif):
        bi.IndexElagueurBiche(banc[0][:50], **{"stockage": bi.MEMOIRE, **arguments})


def test_constructeur_refuse_un_vecteur_nul_et_ne_laisse_rien(tmp_path, banc):
    corpus = banc[0][:20].copy()
    corpus[11] = 0.0
    with pytest.raises(bi.ErreurBiche, match="vecteur nul au rang 11"):
        bi.IndexElagueurBiche(corpus, dossier=tmp_path)
    lie = bi.CachePredictifSubMs()
    with bi.IndexElagueurBiche(banc[0][:20], dossier=tmp_path, cache=lie):
        with pytest.raises(bi.ErreurBiche, match="cache déjà lié"):
            bi.IndexElagueurBiche(banc[0][:20], dossier=tmp_path / "second", cache=lie)
        assert list((tmp_path / "second").glob("*")) == []                  # le magasin du second est refermé
    assert list(tmp_path.glob("*.f32")) == []


def test_prechauffer_lit_le_magasin_et_prouve_les_lemmes(banc):
    with bi.IndexElagueurBiche(banc[0][:400]) as index:
        assert index.prechauffer(recherches=4) == {"octets_lus": 400 * 128 * 4, "recherches": 4,
                                                   "lemmes": LEMMES_PROUVES}
        assert index.prechauffer(recherches=0)["recherches"] == 0
        with pytest.raises(bi.ErreurBiche, match="recherches"):
            index.prechauffer(recherches=-1)


@pytest.mark.parametrize("partitions", [1, 4, 20, 64])
def test_nombre_de_partitions_impose_reste_exact(banc, partitions):
    with bi.IndexElagueurBiche(banc[0][:600], partitions=partitions, stockage=bi.MEMOIRE) as index:
        assert index.partitions <= partitions and sum(index.tailles_partitions) == 600
        for requete in banc[1][:15]:
            reponse = index.rechercher(requete, 5, certifier=True)
            assert reponse.rangs == index.recherche_exhaustive(requete, 5)[2]
            assert reponse.certificat["statut"] == CERTIFIEE


# ------------------------------------------------------------------------------------------------- preuve Z3
def test_lemmes_prouves_une_fois_pour_toutes():
    verificateur = bi.VerificateurBorneZ3()
    assert verificateur.lemmes() == LEMMES_PROUVES == bi._prouver_lemmes(bi.DELAI_Z3_MS)
    assert verificateur.lemmes() is not verificateur.lemmes()               # copie : l'appelant ne peut l'altérer
    assert bi.LEMMES == ("arrondi_int8", "elagage_quantification", "elagage_triangulaire")
    with pytest.raises(bi.ErreurBiche, match="delai_ms"):
        bi.VerificateurBorneZ3(delai_ms=0)


def test_termes_z3_batis_par_l_interface_c():
    session = bi._SessionZ3(bi.DELAI_Z3_MS)
    petit, grand = session.nombre(3), session.nombre(1 << 70)
    assert petit.as_long() == 3 and grand.as_long() == 1 << 70 and session.nombre(-(1 << 61)).as_long() == -(1 << 61)
    vrai, faux = session.au_plus(petit, grand), session.au_plus(grand, petit)
    for terme, attendu in ((session.et([vrai, vrai]), z3.sat), (session.et([vrai, faux]), z3.unsat),
                           (session.ou([faux, vrai]), z3.sat), (session.ou([faux, faux]), z3.unsat),
                           (session.et([session.au_plus(session.nombre(2), session.marge), *session.triangle,
                                        session.au_plus(session.a_requete, petit)]), z3.sat),
                           (session.et([session.au_plus(session.nombre(4), session.marge), *session.triangle,
                                        session.au_plus(session.a_requete, petit)]), z3.unsat)):
        session.solveur.push()
        session.solveur.add(terme)
        assert session.solveur.check() == attendu
        session.solveur.pop()
    assert bi._nom_z3(z3.sat) == "SAT" and bi._nom_z3(z3.unsat) == "UNSAT" and bi._nom_z3(z3.unknown) == "INDETERMINE"


def test_session_z3_propre_a_chaque_fil_et_portee_refermee():
    verificateur = bi.VerificateurBorneZ3()
    session = verificateur._session()
    assert verificateur._session() is session
    session.solveur.push()
    session.solveur.push()
    assert verificateur._session().solveur.num_scopes() == 0
    with ThreadPoolExecutor(max_workers=1) as fil:
        autre = fil.submit(verificateur._session).result()
    assert autre is not session and autre.ctx is not session.ctx


def test_certificat_complet_scelle_et_lie_a_la_requete(index, banc):
    reponse = index.rechercher(banc[1][0], 5, certifier=True, cache=False)
    certificat, trace = reponse.certificat, reponse.trace
    assert certificat["statut"] == CERTIFIEE and certificat["z3"] == "UNSAT" and certificat["motif"] == ""
    assert certificat["schema"] == bi.SCHEMA and certificat["version"] == "1.53"
    assert certificat["index_sha256"] == index.empreinte
    assert certificat["requete_sha256"] == hashlib.sha256(index._requete(banc[1][0]).tobytes()).hexdigest()
    assert certificat["profondeur_certifiee"] == 5 and certificat["score_dernier_rang"] == reponse.scores[-1]
    assert certificat["partitions_ecartees"] == len(trace.marges) > 0 and trace.seuil_candidats is not None
    assert certificat["bornes_total"] == certificat["bornes_validees"] == len(trace.marges) + 1
    assert certificat["marge_quantification"] > 0 and certificat["marge_triangulaire_rad"] > 0
    assert certificat["contre_exemples"] == [] and certificat["voisinage"] is None
    assert certificat["lemmes"] == LEMMES_PROUVES and certificat["unite"] == "2^-44"
    assert certificat["erreur_quantification"] == trace.erreur == index._erreur
    assert certificat["garde_numerique"] == bi.garde_numerique(128)
    assert bi.verifier_empreinte(certificat) and reponse.latence_preuve_ms > 0
    assert not bi.verifier_empreinte({**certificat, "statut": REFUTEE})
    assert not bi.verifier_empreinte({**certificat, "bornes_validees": 0})
    assert json.loads(json.dumps(certificat)) == certificat
    assert bi.VERIFICATEUR.certifier(trace, index.empreinte) == certificat  # déterministe


def test_coupe_trop_haute_refutee_par_z3(index, banc):
    trace = _trace(index, banc[1][0])
    certificat = bi.VERIFICATEUR.certifier(trace._replace(seuil_candidats=trace.seuil_retenu), index.empreinte)
    assert certificat["statut"] == REFUTEE and certificat["z3"] == "SAT"
    assert certificat["motif"] == bi.ELAGAGE_AU_DELA_DE_LA_BORNE and bi.verifier_empreinte(certificat)
    assert [cas["etage"] for cas in certificat["contre_exemples"]] == [bi.ETAGE_QUANTIFICATION]
    assert certificat["contre_exemples"][0]["depassement"] == pytest.approx(trace.erreur + 2 * trace.garde, rel=1e-6)
    assert certificat["bornes_validees"] == certificat["bornes_total"] - 1 and certificat["marge_quantification"] < 0
    limite = trace.seuil_retenu - trace.erreur - 2 * trace.garde           # la borne est serrée à 1e-9 près
    assert bi.VERIFICATEUR.certifier(trace._replace(seuil_candidats=limite - 1e-9))["statut"] == CERTIFIEE
    assert bi.VERIFICATEUR.certifier(trace._replace(seuil_candidats=limite + 1e-9))["statut"] == REFUTEE
    assert bi.VERIFICATEUR.certifier(trace._replace(erreur=4 * trace.erreur))["statut"] == REFUTEE


def test_marge_triangulaire_insuffisante_refutee_par_z3(index, banc):
    trace = _trace(index, banc[1][0])
    omega = math.acos(trace.seuil_retenu - 2 * trace.garde)
    fautive = trace._replace(marges=np.append(trace.marges, [omega - 1e-9, omega - 0.2]))
    certificat = bi.VERIFICATEUR.certifier(fautive, index.empreinte)
    assert certificat["statut"] == REFUTEE and certificat["z3"] == "SAT"
    assert len(certificat["contre_exemples"]) == 1 and certificat["contre_exemples"][0]["bornes_fautives"] == 2
    assert certificat["contre_exemples"][0]["etage"] == bi.ETAGE_PARTITION
    assert certificat["contre_exemples"][0]["depassement"] == pytest.approx(0.2, abs=1e-9)
    assert certificat["bornes_validees"] == certificat["bornes_total"] - 2
    assert certificat["marge_triangulaire_rad"] == pytest.approx(-0.2, abs=1e-9)
    juste = trace._replace(marges=np.append(trace.marges, omega + 1e-9))
    assert bi.VERIFICATEUR.certifier(juste)["statut"] == CERTIFIEE
    deux = bi.VERIFICATEUR.certifier(fautive._replace(seuil_candidats=trace.seuil_retenu))
    assert [cas["etage"] for cas in deux["contre_exemples"]] == [bi.ETAGE_QUANTIFICATION, bi.ETAGE_PARTITION]
    assert deux["bornes_validees"] == deux["bornes_total"] - 3


def test_rien_d_ecarte_preuve_sans_objet():
    with bi.IndexElagueurBiche(np.eye(3, dtype=np.float32), stockage=bi.MEMOIRE) as index:
        reponse = index.rechercher([1.0, 0.2, 0.1], 3, certifier=True)
        certificat, trace = reponse.certificat, reponse.trace
        assert reponse.rangs == (0, 1, 2) and reponse.taux_elagage == 0.0
        assert trace.seuil_candidats is None and len(trace.marges) == 0
        assert certificat["statut"] == CERTIFIEE and certificat["z3"] == bi.SANS_OBJET
        assert certificat["bornes_total"] == certificat["bornes_validees"] == 0
        assert certificat["marge_quantification"] is None and certificat["marge_triangulaire_rad"] is None


def test_oracle_z3_independant_s_accorde_avec_le_certificat(index, banc):
    for requete in banc[1][:12]:
        trace = _trace(index, requete)
        omega = math.acos(trace.seuil_retenu - 2 * trace.garde)
        variantes = ((trace, "UNSAT", CERTIFIEE),
                     (trace._replace(seuil_candidats=trace.seuil_retenu), "SAT", REFUTEE),
                     (trace._replace(marges=np.append(trace.marges, omega - 1e-6)), "SAT", REFUTEE),
                     (trace._replace(erreur=1.0), "SAT", REFUTEE),
                     (trace._replace(seuil_candidats=None, marges=()), bi.SANS_OBJET, CERTIFIEE))
        for variante, verdict, statut in variantes:
            certificat = bi.VERIFICATEUR.certifier(variante, index.empreinte)
            assert certificat["z3"] == verdict == _oracle_z3(variante) and certificat["statut"] == statut


def test_lemme_non_prouve_rend_la_preuve_indeterminee(monkeypatch, index, banc):
    non_prouve = {**LEMMES_PROUVES, "elagage_triangulaire": bi.NON_PROUVE}
    monkeypatch.setattr(bi, "_prouver_lemmes", lambda delai: non_prouve)
    certificat = bi.VerificateurBorneZ3().certifier(_trace(index, banc[1][0]), index.empreinte)
    assert certificat["statut"] == INDETERMINEE and certificat["motif"] == bi.LEMME_NON_PROUVE
    assert certificat["bornes_validees"] == 0 < certificat["bornes_total"] and bi.verifier_empreinte(certificat)
    assert certificat["lemmes"]["elagage_triangulaire"] == bi.NON_PROUVE


@pytest.mark.parametrize(("verdict_force", "falsifier"), [("SAT", False), ("INDETERMINE", False), ("UNSAT", True),
                                                          ("INDETERMINE", True)])
def test_desaccord_entre_z3_et_python_rend_la_preuve_indeterminee(monkeypatch, index, banc, verdict_force, falsifier):
    """Double verrou : le statut n'est jamais meilleur que le moins favorable de Z3 et du calcul entier."""
    trace = _trace(index, banc[1][0])
    if falsifier:
        trace = trace._replace(seuil_candidats=trace.seuil_retenu)
    monkeypatch.setattr(bi, "_nom_z3", lambda resultat: verdict_force)
    certificat = bi.VerificateurBorneZ3().certifier(trace, index.empreinte)
    assert certificat["statut"] == INDETERMINEE and certificat["motif"] == bi.DIVERGENCE_PREUVE
    assert certificat["z3"] == verdict_force and certificat["bornes_validees"] == 0


@pytest.mark.parametrize("alteration", [{"seuil_retenu": float("nan")}, {"seuil_retenu": None},
                                        {"marges": [float("inf")]}, {"marges": "abc"}, {"erreur": float("nan")},
                                        {"seuil_candidats": float("inf")}, {"voisinage": (0.5,)},
                                        {"requete": "abc"}, {"garde": None}])
def test_certifier_refuse_une_trace_illisible(index, banc, alteration):
    with pytest.raises(bi.ErreurBiche, match="trace illisible"):
        bi.VERIFICATEUR.certifier(_trace(index, banc[1][0])._replace(**alteration))
    with pytest.raises(bi.ErreurBiche, match="trace attendue"):
        bi.VERIFICATEUR.certifier({"seuil_retenu": 0.5})
    assert bi.VERIFICATEUR._session().solveur.num_scopes() == 0


# ------------------------------------------------------------------------------------------------------ cache
def test_cache_cle_sha256_de_la_requete_normalisee(index_cache, banc):
    requete = banc[1][0]
    normalisee = index_cache._requete(requete)
    cle = bi.CachePredictifSubMs.cle(normalisee)
    assert cle == hashlib.sha256(normalisee.tobytes()).digest() and len(cle) == 32
    assert cle == bi.CachePredictifSubMs.cle(index_cache._requete(requete.astype(np.float64) * 8.0))
    reponse = index_cache.rechercher(requete, 5, certifier=True)
    assert reponse.certificat["requete_sha256"] == cle.hex() and cle in index_cache.cache._table


def test_cache_exact_puis_anticipation_de_profondeur(index_cache, banc):
    requete, cache = banc[1][0], index_cache.cache
    premiere = index_cache.rechercher(requete, 5, certifier=True)
    assert premiere.origine == bi.ORIGINE_INDEX and premiere.trace.profondeur == 5 + bi.ANTICIPATION_CACHE
    assert premiere.certificat["profondeur_certifiee"] == 10 and premiere.certificat["statut"] == CERTIFIEE
    seconde = index_cache.rechercher(requete, 5, certifier=True)
    assert seconde.origine == bi.ORIGINE_CACHE_EXACT and seconde.certificat is premiere.certificat
    assert (seconde.identifiants, seconde.scores, seconde.rangs) == premiere[:3]
    for top_k in (1, 8, 10):                                                # plus profond, sans nouvelle recherche
        reponse = index_cache.rechercher(requete, top_k)
        assert reponse.origine == bi.ORIGINE_CACHE_EXACT
        exacte = index_cache.recherche_exhaustive(requete, top_k)
        assert (reponse.identifiants, reponse.scores, reponse.rangs) == exacte
    au_dela = index_cache.rechercher(requete, 11, certifier=True)           # au-delà de la profondeur certifiée
    assert au_dela.origine != bi.ORIGINE_CACHE_EXACT and au_dela.certificat["statut"] == CERTIFIEE
    assert au_dela.rangs == index_cache.recherche_exhaustive(requete, 11)[2]
    stats = cache.stats()
    assert stats["exacts"] == 4 and stats["manques"] + stats["voisinages"] == 2 and stats["entrees"] == 1
    assert stats["octets"] == cache.octets() > cache.capacite * 128 * 4 and stats["capacite"] == bi.CAPACITE_CACHE


def test_cache_voisinage_certifie_par_inegalite_triangulaire(index_cache, banc):
    requete = banc[1][0]
    index_cache.rechercher(requete, 5)
    voisine = _bruiter(requete, 1e-4)
    reponse = index_cache.rechercher(voisine, 5, certifier=True)
    assert reponse.origine == bi.ORIGINE_CACHE_VOISINAGE
    assert (reponse.identifiants, reponse.scores, reponse.rangs) == index_cache.recherche_exhaustive(voisine, 5)
    certificat, trace = reponse.certificat, reponse.trace
    assert certificat["statut"] == CERTIFIEE and certificat["z3"] == "UNSAT" and certificat["bornes_total"] == 1
    angle_exclusion, ecart = trace.voisinage
    assert certificat["voisinage"] == {"angle_exclusion_rad": angle_exclusion, "ecart_requetes_rad": ecart}
    origine, deplacee = (index_cache._requete(vecteur).astype(np.float64) for vecteur in (requete, voisine))
    cosinus = float(origine @ deplacee)
    assert ecart >= math.acos(min(1.0, cosinus)) and ecart == pytest.approx(1e-4, rel=0.01)
    assert angle_exclusion - ecart > math.acos(trace.seuil_retenu - 2 * trace.garde)
    assert trace.parcourus == trace.reclasses < 200 and reponse.taux_elagage > 0.9 and trace.sondees == 0
    refute = bi.VERIFICATEUR.certifier(trace._replace(voisinage=(angle_exclusion, angle_exclusion)))
    assert refute["statut"] == REFUTEE and refute["contre_exemples"][0]["etage"] == bi.ETAGE_VOISINAGE
    assert index_cache.cache.stats()["voisinages"] == 1 and index_cache.cache.stats()["entrees"] == 1


def test_cache_voisinage_ne_sert_pas_ce_qu_il_ne_prouve_pas(banc):
    """Requête assez proche pour être tentée (cosinus >= 0,995), trop loin pour que la borne tienne."""
    cache = bi.CachePredictifSubMs(anticipation=0)
    with bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE, cache=cache) as index:
        for rang, requete in enumerate(banc[1][:20]):
            index.rechercher(requete, 5)
            lointaine = _bruiter(requete, 0.08, graine=rang)
            assert cache.voisine(index._requete(lointaine)) is not None     # la prédiction est bien tentée
            reponse = index.rechercher(lointaine, 5, certifier=True)
            assert reponse.origine == bi.ORIGINE_INDEX and reponse.certificat["statut"] == CERTIFIEE
            assert reponse.rangs == index.recherche_exhaustive(lointaine, 5)[2]
        assert cache.stats()["voisinages"] == 0 and cache.voisine(index._requete(-banc[1][0])) is None


def test_cache_rayon_de_prediction_elargit_le_voisinage(banc):
    sans = bi.CachePredictifSubMs(anticipation=0)
    avec = bi.CachePredictifSubMs(anticipation=0, rayon_prediction=0.2)
    with bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE, cache=sans) as etroit, \
            bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE, cache=avec) as large:
        for rang, requete in enumerate(banc[1][:20]):
            candidats_etroits = etroit.rechercher(requete, 5).trace.reclasses
            premiere = large.rechercher(requete, 5, certifier=True)
            assert premiere.trace.reclasses > candidats_etroits and premiere.certificat["statut"] == CERTIFIEE
            assert premiere.rangs == large.recherche_exhaustive(requete, 5)[2]
            lointaine = _bruiter(requete, 0.08, graine=rang)
            reponse = large.rechercher(lointaine, 5, certifier=True)
            assert reponse.origine == bi.ORIGINE_CACHE_VOISINAGE and reponse.certificat["statut"] == CERTIFIEE
            assert (reponse.identifiants, reponse.scores, reponse.rangs) == large.recherche_exhaustive(lointaine, 5)
        assert avec.stats()["voisinages"] == 20 and avec.stats()["rayon_prediction_rad"] == 0.2


def test_cache_lru_evince_la_requete_la_plus_ancienne(banc):
    cache = bi.CachePredictifSubMs(capacite=2)
    with bi.IndexElagueurBiche(banc[0], stockage=bi.MEMOIRE, cache=cache) as index:
        a, b, c = banc[1][0], banc[1][1], banc[1][2]                        # trois thèmes : pas de voisinage
        origines = [index.rechercher(requete, 5).origine for requete in (a, b, a, c, a, b)]
        assert origines == ["INDEX", "INDEX", "CACHE_EXACT", "INDEX", "CACHE_EXACT", "INDEX"]
        stats = cache.stats()
        assert stats["entrees"] == 2 and stats["evictions"] == 2 and stats["manques"] == 4 and stats["exacts"] == 2
        assert sorted(cle is not None for cle in cache._cles) == [True, True] and cache._libres == []
        cache.vider()
        assert cache.stats()["entrees"] == 0 and sorted(cache._libres) == [0, 1] and not cache._requetes.any()
        assert index.rechercher(a, 5).origine == bi.ORIGINE_INDEX


def test_cache_de_capacite_nulle_ne_garde_rien(banc):
    cache = bi.CachePredictifSubMs(capacite=0)
    with bi.IndexElagueurBiche(banc[0][:500], stockage=bi.MEMOIRE, cache=cache) as index:
        assert [index.rechercher(banc[1][0], 5).origine for _ in range(3)] == ["INDEX"] * 3
        assert cache.stats()["entrees"] == 0 and cache.stats()["manques"] == 3 and cache.octets() == 0


def test_cache_coupe_ou_mode_approche_le_laissent_de_cote(index_cache, banc):
    requete = banc[1][0]
    assert index_cache.rechercher(requete, 5, cache=False).origine == bi.ORIGINE_INDEX
    assert index_cache.rechercher(requete, 5, sondes_max=3).origine == bi.ORIGINE_INDEX
    assert index_cache.cache.stats()["manques"] == 0 and index_cache.cache.stats()["entrees"] == 0
    assert index_cache.rechercher(requete, 5).origine == bi.ORIGINE_INDEX
    assert index_cache.rechercher(requete, 5, cache=False).origine == bi.ORIGINE_INDEX
    assert index_cache.rechercher(requete, 5).origine == bi.ORIGINE_CACHE_EXACT


def test_cache_ne_sert_qu_un_index_et_refuse_ses_parametres(banc):
    cache = bi.CachePredictifSubMs()
    with bi.IndexElagueurBiche(banc[0][:50], stockage=bi.MEMOIRE, cache=cache) as index:
        with pytest.raises(bi.ErreurBiche, match="cache déjà lié"):
            bi.IndexElagueurBiche(banc[0][:50], stockage=bi.MEMOIRE, cache=cache)
        index.attacher_cache(None)
        assert index.cache is None and index.rechercher(banc[1][0], 5).origine == bi.ORIGINE_INDEX
        with pytest.raises(bi.ErreurBiche, match="cache attendu"):
            index.attacher_cache({})
    for arguments in ({"capacite": -1}, {"capacite": 1025}, {"capacite": 2.0}, {"anticipation": -1},
                      {"anticipation": 101}, {"rayon_prediction": -0.1}, {"rayon_prediction": 0.6},
                      {"rayon_prediction": True}, {"rayon_prediction": "0.1"}, {"rayon_prediction": float("nan")}):
        with pytest.raises(bi.ErreurBiche):
            bi.CachePredictifSubMs(**arguments)


def test_cache_toute_reponse_servie_est_celle_de_la_recherche_exhaustive(index_cache, banc):
    """Propriété : requêtes répétées, voisines et lointaines, profondeurs variées, rien ne sort du cache à tort."""
    alea = np.random.default_rng(7)
    origines, precedente = dict.fromkeys(bi.ORIGINES, 0), banc[1][0]
    for tour in range(400):
        tirage = alea.integers(0, 4)
        if tirage == 0:
            requete = banc[1][alea.integers(0, 100)]
        elif tirage == 1:
            requete = precedente
        else:
            requete = _bruiter(precedente, float(alea.choice([1e-6, 1e-4, 3e-3, 0.02])), graine=tour)
        top_k = int(alea.choice([1, 3, 5, 9, 12]))
        reponse = index_cache.rechercher(requete, top_k, certifier=tour % 5 == 0)
        exacte = index_cache.recherche_exhaustive(requete, top_k)
        assert (reponse.identifiants, reponse.scores, reponse.rangs) == exacte
        assert reponse.certificat is None or reponse.certificat["statut"] == CERTIFIEE
        origines[reponse.origine] += 1
        precedente = requete
    assert min(origines.values()) >= 20 and index_cache.cache.stats()["entrees"] <= bi.CAPACITE_CACHE


def test_cache_partage_entre_quatre_fils(index_cache, banc):
    requetes = [banc[1][rang % 10] for rang in range(200)]

    def chercher(requete):
        reponse = index_cache.rechercher(requete, 5, certifier=True)
        return reponse.rangs, reponse.certificat["statut"], reponse.origine

    with ThreadPoolExecutor(max_workers=4) as fils:
        obtenues = list(fils.map(chercher, requetes))
    assert [rangs for rangs, _, _ in obtenues] == [index_cache.recherche_exhaustive(q, 5)[2] for q in requetes]
    assert {statut for _, statut, _ in obtenues} == {CERTIFIEE}
    stats = index_cache.cache.stats()
    assert stats["entrees"] == 10 == stats["manques"] and stats["exacts"] == 190


def test_cache_primitives_lier_inscrire_exacte_confirmer():
    cache = bi.CachePredictifSubMs(capacite=2, anticipation=3)
    cache.lier(4)
    with pytest.raises(bi.ErreurBiche, match="cache déjà lié"):
        cache.lier(4)
    assert cache.profondeur(5, 100) == 8 and cache.profondeur(5, 6) == 6
    requetes = np.eye(4, dtype=np.float32)
    cles = [bi.CachePredictifSubMs.cle(requete) for requete in requetes]

    def entree(profondeur: int) -> bi._Entree:
        trace = bi.TraceElagage(requetes[0], profondeur, 0.5, None, (), 0.01, 1e-5, 1, 1, 4, 4, 4)
        return bi._Entree(np.arange(4), np.arange(4), np.linspace(0.9, 0.5, 4), trace)

    premiere = entree(3)
    cache.inscrire(cles[0], requetes[0], premiere)
    assert cache.exacte(cles[0], 3) is premiere and cache.exacte(cles[0], 4) is None
    assert cache.exacte(cles[1], 1) is None and cache.voisine(requetes[1]) is None
    assert cache.voisine(requetes[0])[0] is premiere and np.array_equal(cache.voisine(requetes[0])[1], requetes[0])
    cache.inscrire(cles[1], requetes[1], entree(3))
    cache.confirmer(premiere)                                               # la première redevient la plus récente
    cache.inscrire(cles[2], requetes[2], entree(3))                         # la deuxième est évincée
    assert list(cache._table) == [cles[0], cles[2]] and cache.stats()["evictions"] == 1
    remplacante = entree(5)
    cache.inscrire(cles[0], requetes[0], remplacante)                       # même clé : même emplacement
    assert remplacante.emplacement == premiere.emplacement and cache.exacte(cles[0], 5) is remplacante
    assert cache.stats()["entrees"] == 2 and cache.stats()["voisinages"] == 1 and cache.stats()["manques"] == 4
    cache._liberer(remplacante.emplacement)
    assert remplacante.emplacement in cache._libres and not cache._requetes[remplacante.emplacement].any()


def test_etages_de_recherche_appeles_directement(index_cache, banc, quantificateur):
    requete = index_cache._requete(banc[1][0])
    reelle = requete.astype(np.float64)
    entree = index_cache._fouiller(requete, reelle, 5, None, 0.0)
    assert isinstance(entree, bi._Entree) and entree.trace.profondeur == 5 and entree.certificat is None
    assert len(entree.lignes) == entree.trace.reclasses and list(entree.scores) == sorted(entree.scores, reverse=True)
    assert np.array_equal(index_cache._ordre[entree.lignes], entree.docs)
    assert np.array_equal(entree.scores, index_cache._exacts(entree.lignes, reelle))
    assert tuple(entree.docs[:5].tolist()) == index_cache.recherche_exhaustive(banc[1][0], 5)[2]
    assert index_cache._predire(index_cache.cache, requete, reelle, 5) is None          # cache vide
    index_cache.rechercher(banc[1][0], 5)
    predite = index_cache._predire(index_cache.cache, requete, reelle, 5)               # même requête : écart nul
    assert predite.trace.voisinage[1] == pytest.approx(1e-9) and predite.docs[:5].tolist() == entree.docs[:5].tolist()
    assert index_cache._predire(index_cache.cache, requete, reelle, 100) is None        # pas assez de candidats
    assert quantificateur._conforme(banc[0]) is banc[0]                                 # déjà conforme : pas de copie


def test_angle_d_exclusion_d_une_trace(index, banc):
    trace = _trace(index, banc[1][0])
    par_coupe = math.acos(trace.seuil_candidats + trace.erreur + 2 * trace.garde)
    assert bi._angle_exclusion(trace) == min(par_coupe, float(trace.marges[0])) > 0
    assert bi._angle_exclusion(trace._replace(seuil_candidats=None, marges=())) == math.pi
    assert bi._angle_exclusion(trace._replace(seuil_candidats=1.0)) == 0.0


# ------------------------------------------------------------------------------------------------------ texte
def test_projection_de_texte_lexicale_et_deterministe():
    bail = bi.projeter_texte("Le bail commercial est conclu pour neuf ans.")
    assert bail.shape == (bi.DIMENSION_TEXTE,) and bail.dtype == np.float64
    assert np.array_equal(bail, bi.projeter_texte("le BAIL commercial, est conclu pour NEUF ans !"))
    assert np.array_equal(bi.projeter_texte("élagage certifié"), bi.projeter_texte("ELAGAGE CERTIFIE"))
    assert np.array_equal(bi.projeter_texte("le cœur"), bi.projeter_texte("coeur"))

    def cosinus(gauche: str, droite: str, dimension: int = bi.DIMENSION_TEXTE) -> float:
        a, b = bi.projeter_texte(gauche, dimension), bi.projeter_texte(droite, dimension)
        return float(a @ b / (np.linalg.norm(a) * np.linalg.norm(b)))

    proche = cosinus("Le bail commercial est conclu pour neuf ans.", "Durée du bail commercial : neuf ans")
    loin = cosinus("Le bail commercial est conclu pour neuf ans.", "La TVA déductible est reversée chaque mois")
    assert proche > 0.5 and proche > loin + 0.3
    assert cosinus("commercial", "commerciaux") > 0.4 > abs(cosinus("commercial", "fiscalité"))    # trigrammes
    assert bi.projeter_texte("bail", 64).shape == (64,) and cosinus("bail", "bail", 64) == pytest.approx(1.0)
    for invalide in ("", "   ...  ", "le la les", 123, None, "x" * (bi.MAX_TEXTE + 1)):
        with pytest.raises(bi.ErreurBiche, match="texte"):
            bi.projeter_texte(invalide)
    with pytest.raises(bi.ErreurBiche, match="dimension"):
        bi.projeter_texte("bail", 4)


# -------------------------------------------------------------------------------------------------- outil MCP
def test_outil_reponse_classee_certifiee_et_scellee(registre, petit_corpus):
    vecteurs, requetes, _, corpus_json = petit_corpus
    reponse = bi.rechercher_index_biche(requetes[0].tolist(), 5, corpus_json)
    assert set(reponse) == {
        "schema", "version", "statut", "resultats", "top_k", "mode_requete", "requete_sha256", "taux_elagage",
        "elagage", "certificat_z3", "index", "origine", "cache", "index_reutilise", "latence_ms",
        "latence_preuve_ms", "latence_indexation_ms", "budget_latence_ms", "dans_budget_latence", "tokens_cloud",
        "empreinte_sha256"}
    attendus, scores = _force_brute_independante(vecteurs, requetes[0], 5)
    assert [resultat["id"] for resultat in reponse["resultats"]] == [f"doc-{rang:03d}" for rang in attendus]
    assert [resultat["rang"] for resultat in reponse["resultats"]] == [1, 2, 3, 4, 5]
    assert [resultat["score"] for resultat in reponse["resultats"]] == pytest.approx(scores[list(attendus)], abs=1e-6)
    assert reponse["schema"] == bi.SCHEMA and reponse["version"] == "1.53" and reponse["statut"] == CERTIFIEE
    assert reponse["top_k"] == 5 and reponse["mode_requete"] == bi.VECTEUR and reponse["tokens_cloud"] == 0
    assert isinstance(reponse["latence_ms"], float) and 0 < reponse["latence_ms"] < 50
    assert reponse["latence_preuve_ms"] > 0 and reponse["latence_indexation_ms"] > 0
    assert reponse["budget_latence_ms"] == 0.5 and reponse["dans_budget_latence"] == (reponse["latence_ms"] < 0.5)
    elagage = reponse["elagage"]
    assert 0.0 <= reponse["taux_elagage"] == round(1 - elagage["vecteurs_parcourus_int8"] / 240, 6) <= 1.0
    assert elagage["vecteurs"] == 240 and 5 <= elagage["candidats_reclasses"] <= elagage["vecteurs_parcourus_int8"]
    assert 1 <= elagage["partitions_sondees"] <= elagage["partitions"] == reponse["index"]["partitions"]
    certificat = reponse["certificat_z3"]
    assert certificat["statut"] == CERTIFIEE and certificat["index_sha256"] == reponse["index"]["index_sha256"]
    assert certificat["requete_sha256"] == reponse["requete_sha256"] and bi.verifier_empreinte(certificat)
    assert reponse["index"]["documents"] == 240 and reponse["index"]["dimension"] == 48
    assert reponse["index"]["mode"] == bi.VECTEUR and reponse["index"]["methode"] == bi.CENTROIDES
    memoire = reponse["index"]["memoire"]
    assert memoire["octets_codes_int8"] == 240 * 48 and "octets_cache" not in memoire
    assert reponse["origine"] == bi.ORIGINE_INDEX and reponse["index_reutilise"] is False
    assert reponse["cache"]["entrees"] == 1 and bi.verifier_empreinte(reponse)
    assert not bi.verifier_empreinte({**reponse, "statut": REFUTEE})
    assert not bi.verifier_empreinte({**reponse, "resultats": reponse["resultats"][::-1]})
    assert bi.verifier_empreinte({**reponse, "latence_ms": 123.0, "origine": "AUTRE"})
    assert json.loads(json.dumps(reponse)) == reponse


def test_outil_reutilise_l_index_par_texte_par_empreinte_et_par_contenu(registre, petit_corpus):
    _, requetes, documents, corpus_json = petit_corpus
    requete = requetes[1].tolist()
    premiere = bi.rechercher_index_biche(requete, 5, corpus_json)
    seconde = bi.rechercher_index_biche(requete, 5, corpus_json)
    assert not premiere["index_reutilise"] and premiere["origine"] == bi.ORIGINE_INDEX
    assert seconde["index_reutilise"] and seconde["latence_indexation_ms"] == 0.0
    assert seconde["origine"] == bi.ORIGINE_CACHE_EXACT and seconde["resultats"] == premiere["resultats"]
    assert seconde["empreinte_sha256"] == premiere["empreinte_sha256"]      # même réponse, même empreinte
    poignee = premiere["index"]["index_sha256"]
    for corpus in (poignee, f"  {poignee}\n", {"index_sha256": poignee}, json.dumps({"index_sha256": poignee}),
                   documents, {"documents": documents}, json.dumps({"documents": documents})):
        suite = bi.rechercher_index_biche(json.dumps(requete), 3, corpus)
        assert suite["index_reutilise"] and suite["index"]["index_sha256"] == poignee
        assert suite["resultats"] == premiere["resultats"][:3] and suite["origine"] == bi.ORIGINE_CACHE_EXACT
    assert len(bi._REGISTRE) == 1 and len(bi._ALIAS) == 2 and bi._index_connu(poignee) is bi._REGISTRE[poignee]
    assert bi._index_connu("0" * 64, alias=True) is None


def test_outil_formes_de_corpus_acceptees(registre, petit_corpus):
    _, requetes, documents, _ = petit_corpus
    nus = [document["vecteur"] for document in documents[:40]]
    reponse = bi.rechercher_index_biche(requetes[0].tolist(), 2, nus)
    assert [resultat["id"][0] for resultat in reponse["resultats"]] == ["D", "D"]
    assert reponse["index"]["documents"] == 40
    sans_id = [{"vecteur": vecteur} for vecteur in nus]
    assert bi.rechercher_index_biche(requetes[0].tolist(), 2, sans_id)["index_reutilise"]       # mêmes identifiants
    entiers = bi.rechercher_index_biche([1, 0], 3, [[1, 0], [0, 1], [3, 4]])
    assert [resultat["id"] for resultat in entiers["resultats"]] == ["D0001", "D0003", "D0002"]
    assert entiers["top_k"] == 3 and entiers["statut"] == CERTIFIEE
    large = bi.rechercher_index_biche([1, 0], 50, [[1, 0], [0, 1], [3, 4]])
    assert len(large["resultats"]) == 3 and large["top_k"] == 50


def test_outil_corpus_de_textes_et_requete_textuelle(registre):
    reponse = bi.rechercher_index_biche("Combien de jours de congés payés par mois ?", 2, TEXTES)
    assert reponse["resultats"][0]["id"] == "conges" and reponse["mode_requete"] == bi.TEXTE
    assert reponse["index"]["mode"] == bi.TEXTE and reponse["index"]["dimension"] == bi.DIMENSION_TEXTE
    assert reponse["statut"] == CERTIFIEE and bi.verifier_empreinte(reponse)
    poignee = reponse["index"]["index_sha256"]
    for question, attendu in (("durée du bail commercial et révision du loyer", "bail"),
                              ("TVA déductible et TVA collectée", "tva"),
                              ("préavis d'un cadre démissionnaire", "preavis"),
                              ("capital social de la SARL", "capital")):
        suite = bi.rechercher_index_biche(question, 1, poignee)
        assert suite["resultats"][0]["id"] == attendu and suite["index_reutilise"]
    nus = bi.rechercher_index_biche("amortissement d'une immobilisation", 1, [texte["texte"] for texte in TEXTES])
    assert nus["resultats"][0]["id"] == "D0004" and nus["index"]["index_sha256"] != poignee
    vecteur = bi.projeter_texte("jours de congés payés").tolist()            # un vecteur reste admis
    assert bi.rechercher_index_biche(vecteur, 1, poignee)["resultats"][0]["id"] == "conges"
    with pytest.raises(bi.ErreurBiche, match="texte sans mot indexable"):
        bi.rechercher_index_biche("le la les", 1, poignee)


@pytest.mark.parametrize(("requete", "top_k", "corpus", "motif"), [
    ([1.0, 0.0], 5, "", "corpus_json attendu"), ([1.0, 0.0], 5, [], "corpus_json attendu"),
    ([1.0, 0.0], 5, None, "corpus_json attendu"), ([1.0, 0.0], 5, 42, "corpus_json attendu"),
    ([1.0, 0.0], 5, "{pas du json", "JSON illisible"), ([1.0, 0.0], 5, "a" * 64, "index inconnu"),
    ([1.0, 0.0], 5, {"index_sha256": "xyz"}, "64 chiffres"), ([1.0, 0.0], 5, {"index_sha256": 7}, "64 chiffres"),
    ([1.0, 0.0], 5, {"documents": BASE, "autre": 1}, "corpus attendu"),
    ([1.0, 0.0], 5, {"corpus": BASE}, "corpus attendu"), ([1.0, 0.0], 5, '"texte"', "corpus attendu"),
    ([1.0, 0.0], 5, {"documents": {}}, "corpus attendu"), ([1.0, 0.0], 5, [[1.0, 0.0], "texte"], "corpus mixte"),
    ([1.0, 0.0], 5, [[1.0, 0.0], [1.0]], "même longueur"), ([1.0, 0.0], 5, [[1.0, 0.0], [0.0, 0.0]], "vecteur nul"),
    ([1.0, 0.0], 5, [[1.0, True]], "liste non vide de nombres"), ([1.0, 0.0], 5, [[]], "liste non vide de nombres"),
    ([1.0, 0.0], 5, [[1.0, float("nan")]], "non finie"), ([1.0, 0.0], 5, "[[1.0, Infinity]]", "non finie"),
    ([1.0, 0.0], 5, [{"id": "a", "vecteur": [1.0, 0.0]}, {"id": "a", "vecteur": [0.0, 1.0]}], "en double"),
    ([1.0, 0.0], 5, [{"id": "a", "vecteur": [1.0, 0.0]}, {"vecteur": [0.0, 1.0]}], "un « id » par document"),
    ([1.0, 0.0], 5, [{"id": 7, "vecteur": [1.0, 0.0]}], "identifiant attendu"),
    ([1.0, 0.0], 5, [{"vecteur": [1.0, 0.0], "texte": "a"}], "document 0 : champs attendus"),
    ([1.0, 0.0], 5, [{"vecteur": [1.0, 0.0], "poids": 2}], "document 0 : champs attendus"),
    ([1.0, 0.0], 5, [[1.0, 0.0], {"id": "a"}], "document 1 : champs attendus"),
    ([1.0, 0.0], 5, [7], "document 0 : vecteur"), ([1.0, 0.0], 5, [{"texte": ""}], "texte attendu"),
    ([1.0, 0.0], 0, BASE, "top_k"), ([1.0, 0.0], 101, BASE, "top_k"), ([1.0, 0.0], True, BASE, "top_k"),
    ([1.0, 0.0], "5", BASE, "top_k"), ([1.0, 0.0], 2.0, BASE, "top_k"),
    ("bail commercial", 5, BASE, "requête textuelle sur un corpus de vecteurs"),
    ([1.0, 0.0, 0.0], 5, BASE, "dimension 2"), ([0.0, 0.0], 5, BASE, "sans direction"),
    ([], 5, BASE, "requête"), ({"vecteur": [1.0, 0.0]}, 5, BASE, "requête attendue"),
    ('[1.0, "a"]', 5, BASE, "requête"), ([1.0, None], 5, BASE, "requête"), (None, 5, BASE, "requête attendue")])
def test_outil_refuse_les_entrees_mal_formees(registre, requete, top_k, corpus, motif):
    with pytest.raises(bi.ErreurBiche, match=motif):
        bi.rechercher_index_biche(requete, top_k, corpus)
    assert all(index.chemin_magasin.is_file() for index in bi._REGISTRE.values()) and len(bi._REGISTRE) <= 1


def test_lecture_des_documents_et_de_la_requete(registre):
    noms, lignes, mode = bi._lire_documents([{"id": "a", "vecteur": [1, 2]}, {"id": "b", "vecteur": [3.5, 4]}])
    assert (noms, lignes, mode) == (["a", "b"], [[1, 2], [3.5, 4]], bi.VECTEUR)
    noms, lignes, mode = bi._lire_documents(["bail commercial", {"texte": "congés payés"}])
    assert noms is None and lignes.shape == (2, bi.DIMENSION_TEXTE) and mode == bi.TEXTE
    assert bi._composantes([1, 2.5], "champ") == [1, 2.5]
    for invalide in ([], "12", [1, "2"], [True], None, [1.0] * (bi.MAX_DIMENSION + 1)):
        with pytest.raises(bi.ErreurBiche, match="champ"):
            bi._composantes(invalide, "champ")
    index, connu, duree = bi._index_du_corpus(BASE)
    assert not connu and duree > 0 and bi._index_du_corpus(BASE)[:2] == (index, True)
    assert bi._lire_requete(" [1, 0] ", index) == ([1, 0], bi.VECTEUR)
    assert bi._lire_requete([0.5, 0.5], index) == ([0.5, 0.5], bi.VECTEUR)
    with pytest.raises(bi.ErreurBiche, match="requête textuelle"):
        bi._lire_requete("[brouillon] bail", index)


def test_registre_garde_quatre_index_et_referme_le_plus_ancien(registre):
    poignees = []
    for rang in range(bi.CAPACITE_REGISTRE + 1):
        corpus = [[1.0, 0.0, float(rang)], [0.0, 1.0, 1.0], [1.0, 1.0, 0.5]]
        poignees.append(bi.rechercher_index_biche([1.0, 0.0, 0.0], 1, json.dumps(corpus))["index"]["index_sha256"])
    assert len(set(poignees)) == 5 and list(bi._REGISTRE) == poignees[1:] and len(bi._ALIAS) == 4
    with pytest.raises(bi.ErreurBiche, match="index inconnu de ce processus"):
        bi.rechercher_index_biche([1.0, 0.0, 0.0], 1, poignees[0])
    bi.rechercher_index_biche([1.0, 0.0, 0.0], 1, poignees[1])              # servi : il redevient le plus récent
    assert list(bi._REGISTRE) == [*poignees[2:], poignees[1]]
    chemins = [index.chemin_magasin for index in bi._REGISTRE.values()]
    assert len(chemins) == 4 and all(chemin.is_file() for chemin in chemins)
    bi.fermer_registre()
    assert not bi._REGISTRE and not bi._ALIAS and not any(chemin.exists() for chemin in chemins)


def test_outil_range_le_magasin_dans_le_dossier_de_l_environnement(registre, monkeypatch, tmp_path):
    monkeypatch.setenv(bi.VARIABLE_DOSSIER, str(tmp_path / "biche"))
    reponse = bi.rechercher_index_biche([1.0, 0.0], 1, BASE)
    fichiers = list((tmp_path / "biche").glob("biche_*.f32"))
    assert len(fichiers) == 1 and fichiers[0].stat().st_size == 3 * 2 * 4
    assert reponse["index"]["memoire"]["octets_precision_disque"] == 24
    bi.fermer_registre()
    assert list((tmp_path / "biche").glob("*")) == []


def test_outil_appels_concurrents_un_seul_index(registre, petit_corpus):
    _, requetes, _, corpus_json = petit_corpus
    requete = requetes[2].tolist()
    with ThreadPoolExecutor(max_workers=4) as fils:
        reponses = list(fils.map(lambda _: bi.rechercher_index_biche(requete, 5, corpus_json), range(12)))
    assert len(bi._REGISTRE) == 1 and {reponse["statut"] for reponse in reponses} == {CERTIFIEE}
    assert len({reponse["empreinte_sha256"] for reponse in reponses}) == 1
    assert len({reponse["index"]["index_sha256"] for reponse in reponses}) == 1


def test_mcp_outil_declare(usine):
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 34 and usine.OUTILS[-10] == "rechercher_index_biche"
    outil = outils["rechercher_index_biche"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"requete_vecteur_ou_texte", "top_k", "corpus_json"}
    assert schema["required"] == ["requete_vecteur_ou_texte", "corpus_json"]
    assert schema["properties"]["top_k"]["default"] == 5
    for mot in ("int8", "Z3", "BORNE_RAPPEL_CERTIFIEE_Z3", "BORNE_REFUTEE_Z3", "PREUVE_INDETERMINEE", "taux_elagage",
                "latence_ms", "index_sha256", "inégalité triangulaire", "0 token cloud", "hachage lexical"):
        assert mot in outil.description
    assert usine.VERSION == "1.62" and bi.VERSION == "1.53" and "v1.62" in usine.serveur.instructions
    assert "34 outils" in usine.__doc__ and "rechercher_index_biche" in usine.__doc__
    assert "rechercher_index_biche" in usine.serveur.instructions


def test_mcp_appel_de_bout_en_bout(usine, registre, petit_corpus):
    vecteurs, requetes, _, corpus_json = petit_corpus
    requete = requetes[0].tolist()
    reponse = _appeler(usine, {"requete_vecteur_ou_texte": requete, "top_k": 5, "corpus_json": corpus_json})
    attendus = _force_brute_independante(vecteurs, requetes[0], 5)[0]
    assert [resultat["id"] for resultat in reponse["resultats"]] == [f"doc-{rang:03d}" for rang in attendus]
    assert reponse["statut"] == CERTIFIEE and reponse["certificat_z3"]["z3"] == "UNSAT"
    assert bi.verifier_empreinte(reponse) and reponse["tokens_cloud"] == 0 and reponse["latence_ms"] > 0
    poignee = reponse["index"]["index_sha256"]
    suite = _appeler(usine, {"requete_vecteur_ou_texte": json.dumps(requete), "corpus_json": poignee})
    assert suite["index_reutilise"] and suite["origine"] == bi.ORIGINE_CACHE_EXACT and suite["top_k"] == 5
    assert suite["resultats"] == reponse["resultats"] and suite["empreinte_sha256"] == reponse["empreinte_sha256"]
    textes = _appeler(usine, {"requete_vecteur_ou_texte": "congés payés par mois", "top_k": 1, "corpus_json": TEXTES})
    assert textes["resultats"][0]["id"] == "conges" and textes["mode_requete"] == bi.TEXTE


def test_mcp_refus_en_tool_error(usine, registre):
    for arguments, motif in (
            ({"requete_vecteur_ou_texte": [1.0, 0.0], "top_k": 5, "corpus_json": "[]"}, "corpus_json attendu"),
            ({"requete_vecteur_ou_texte": [1.0, 0.0], "top_k": 5, "corpus_json": "[[1.0, 0.0], 7]"}, "document 1"),
            ({"requete_vecteur_ou_texte": [1.0, 0.0], "top_k": 0, "corpus_json": BASE}, "top_k"),
            ({"requete_vecteur_ou_texte": "bail", "top_k": 1, "corpus_json": BASE}, "requête textuelle"),
            ({"requete_vecteur_ou_texte": [1.0, 0.0], "top_k": 1, "corpus_json": "b" * 64}, "index inconnu")):
        with pytest.raises(usine.ToolError, match=motif):
            asyncio.run(usine.serveur.call_tool("rechercher_index_biche", arguments))


# ------------------------------------------------------------------------------------------- banc de vitesse
def test_banc_de_vitesse_2000_vecteurs_dimension_128_cent_requetes():
    """Le banc exigé : P50 et P95 strictement sous 0,50 ms sur index préchauffé, Recall@5 >= 0,98 contre la
    recherche exhaustive, gain mémoire >= 70 %, et 100 % des bornes validées par Z3."""
    rapport = bi.banc_vitesse()
    assert (rapport.vecteurs, rapport.dimension, rapport.requetes, rapport.top_k) == (2000, 128, 100, 5)
    latences, resultats = rapport.latences, rapport.resultats
    assert latences["mesures"] == 500 and latences["recherche"]["p50_ms"] < bi.BUDGET_P50_MS == 0.5
    assert latences["recherche"]["p95_ms"] < bi.BUDGET_P95_MS == 0.5
    assert latences["meilleure_passe"]["p95_ms"] <= latences["recherche"]["p95_ms"]
    assert resultats["rappel"] >= bi.SEUIL_RAPPEL and resultats["rappel"] == 1.0
    assert resultats["requetes_identiques"] == 100
    assert resultats["memoire"]["gain_memoire_index"] >= bi.SEUIL_GAIN_MEMOIRE
    assert 0.74 < resultats["memoire"]["gain_memoire_vecteurs"] < 0.75
    bornes = resultats["bornes_z3"]
    assert bornes["validees"] == bornes["total"] > 100 and bornes["statuts"] == {CERTIFIEE: 100}
    assert bornes["requetes_certifiees"] == 100 and resultats["lemmes"] == LEMMES_PROUVES
    assert resultats["elagage"]["taux_elagage"] > 0.85 and resultats["elagage"]["partitions"] == 32
    assert resultats["cache"]["origines"] == {"CACHE_EXACT": 100, "CACHE_VOISINAGE": 100}
    assert resultats["cache"]["reponses_fausses"] == 0
    assert latences["cache_exact"]["p50_ms"] < latences["recherche"]["p50_ms"]
    assert rapport.conforme and rapport.ecarts == () and rapport.tokens_cloud == 0
    assert rapport.famille == bi.THEMATIQUE and rapport.dispersion == bi.DISPERSION_BANC
    assert rapport.schema == bi.SCHEMA and rapport.version == "1.53" and rapport.etape == 64
    assert rapport.seuils == {"budget_p50_ms": 0.5, "budget_p95_ms": 0.5, "rappel_min": 0.98,
                              "gain_memoire_min": 0.70, "bornes_validees_min": 1.0}
    assert rapport.verifier() and json.loads(json.dumps(rapport.vers_dict()))["conforme"] is True


def test_latence_mesuree_de_l_exterieur_sous_la_demi_milliseconde(index, banc):
    """Chronomètre tenu par le test, autour de l'appel entier, et non celui que rend l'index."""
    for requete in banc[2]:
        index.rechercher(requete, 5, cache=False)
    durees, internes = [], []
    ramasse_miettes = gc.isenabled()
    gc.disable()
    try:
        for _ in range(3):
            for requete in banc[1]:
                depart = time.perf_counter_ns()
                reponse = index.rechercher(requete, 5, cache=False)
                durees.append((time.perf_counter_ns() - depart) / 1e6)
                internes.append(reponse.latence_ms)
    finally:
        if ramasse_miettes:
            gc.enable()
    resume = bi._resume_latences(durees)
    assert resume["p50_ms"] < bi.BUDGET_P50_MS and resume["p95_ms"] < bi.BUDGET_P95_MS
    assert all(interne <= externe for interne, externe in zip(internes, durees))
    assert resume["p50_ms"] - bi._resume_latences(internes)["p50_ms"] < 0.02    # le chronomètre interne ne flatte pas


def test_banc_du_cas_defavorable_reste_exact_et_certifie():
    """Corpus sans structure : rien à élaguer, tout est balayé en int8, la réponse reste exacte et prouvée."""
    rapport = bi.banc_vitesse(famille=bi.ISOTROPE, passes=2)
    resultats = rapport.resultats
    assert resultats["rappel"] == 1.0 and resultats["requetes_identiques"] == 100
    assert resultats["elagage"]["taux_elagage"] < 0.05 and resultats["elagage"]["taux_elagage_precision"] > 0.98
    assert resultats["bornes_z3"]["statuts"] == {CERTIFIEE: 100}
    assert resultats["bornes_z3"]["validees"] == resultats["bornes_z3"]["total"] >= 100
    assert resultats["cache"]["reponses_fausses"] == 0 and rapport.dispersion is None
    assert rapport.latences["recherche"]["p50_ms"] < bi.BUDGET_P50_MS and rapport.verifier()
    assert rapport.latences["recherche"]["p50_ms"] > rapport.latences["force_brute_float32"]["p50_ms"]


def test_banc_resultats_reproductibles_et_rapport_scelle():
    premier = bi.banc_vitesse(400, 32, 20, passes=1)
    second = bi.banc_vitesse(400, 32, 20, passes=1)
    assert premier.empreinte_resultats_sha256 == second.empreinte_resultats_sha256
    assert premier.resultats == second.resultats and premier.index_sha256 == second.index_sha256
    assert premier.empreinte_sha256 != second.empreinte_sha256             # les latences diffèrent
    autre = bi.banc_vitesse(400, 32, 20, passes=1, graine=65)
    assert autre.empreinte_resultats_sha256 != premier.empreinte_resultats_sha256
    assert premier.verifier() and bi.verifier_empreinte(premier.vers_dict())
    assert not dataclasses.replace(premier, conforme=not premier.conforme).verifier()
    assert not dataclasses.replace(premier, resultats={**premier.resultats, "rappel": 0.5}).verifier()
    assert not dataclasses.replace(premier, latences={**premier.latences, "indexation_ms": 0.0}).verifier()
    with pytest.raises(dataclasses.FrozenInstanceError):
        premier.conforme = True
    assert premier.ecarts == ("gain mémoire sous le seuil",) and not premier.conforme   # dimension 32 : 6 octets
    assert premier.resultats["rappel"] == 1.0                              # de structure par vecteur pèsent


def test_corpus_du_banc_deterministe_et_norme():
    corpus, requetes, echauffement = bi.corpus_banc(300, 16, 12)
    assert corpus.shape == (300, 16) and requetes.shape == (12, 16) and echauffement.shape == (32, 16)
    assert corpus.dtype == np.float32 and np.allclose(np.linalg.norm(corpus, axis=1), 1.0, atol=1e-6)
    assert np.array_equal(corpus, bi.corpus_banc(300, 16, 12)[0])
    assert not np.array_equal(corpus, bi.corpus_banc(300, 16, 12, graine=1)[0])
    assert not np.array_equal(corpus, bi.corpus_banc(300, 16, 12, famille=bi.ISOTROPE)[0])
    doublons = bi.corpus_banc(60, 16, 4, dispersion=0.0)[0]
    assert len(np.unique(doublons, axis=0)) == bi.THEMES_BANC
    force = bi._force_brute(corpus, requetes[0], 5)
    assert force.tolist() == list(_force_brute_independante(corpus, requetes[0], 5)[0])


@pytest.mark.parametrize(("arguments", "motif"), [
    ({"vecteurs": 0}, "vecteurs"), ({"vecteurs": 50_001}, "vecteurs"), ({"dimension": 1}, "dimension"),
    ({"requetes": 0}, "requetes"), ({"top_k": 0}, "top_k"), ({"passes": 0}, "passes"), ({"passes": 51}, "passes"),
    ({"famille": "fractale"}, "famille attendue"), ({"graine": -1}, "graine"), ({"methode": "arbre"}, "methode"),
    ({"dispersion": -0.5}, "dispersion"), ({"dispersion": float("nan")}, "dispersion"),
    ({"dispersion": True}, "dispersion"), ({"vecteurs": 50_000, "dimension": 4096}, "composantes au plus")])
def test_banc_refuse_les_parametres_invalides(arguments, motif):
    with pytest.raises(bi.ErreurBiche, match=motif):
        bi.banc_vitesse(**arguments)


def test_cli_banc_affiche_un_rapport_conforme(capsys):
    assert bi.main(["--banc", "--vecteurs", "1000", "--requetes", "20", "--passes", "1"]) == 0
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["conforme"] is True and rapport["vecteurs"] == 1000 and bi.verifier_empreinte(rapport)
    assert rapport["resultats"]["bornes_z3"]["statuts"] == {CERTIFIEE: 20}
    assert bi.main(["--banc", "--vecteurs", "300", "--dimension", "16", "--requetes", "5", "--passes", "1",
                    "--famille", "isotrope", "--methode", "lsh", "--top-k", "3", "--graine", "3"]) == 1
    assert json.loads(capsys.readouterr().out)["ecarts"] == ["gain mémoire sous le seuil"]
    assert bi.main([]) == 0 and "--banc" in capsys.readouterr().out
    assert bi.main(["--banc", "--vecteurs", "0"]) == 2
    assert "refus : vecteurs attendu" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        bi.main(["--banc", "--famille", "fractale"])
