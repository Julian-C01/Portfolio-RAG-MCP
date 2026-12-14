"""Tests des hyperparamètres de recherche (v1.11) : rétrocompatibilité, priorités, validation, globales des
modules, clé du cache sémantique. Ni modèle ni réseau.

Lancer : python -m pytest tests/test_parametres_rag.py"""
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

import parametres_rag as prm  # noqa: E402

# Constantes écrites en dur dans le code avant la v1.11 : elles ne doivent pas bouger.
ANCIENNES = {"poids_semantique": 0.5, "k_rrf": 60, "bonus_titre": 0.5, "candidats_rerank": 15, "cascade": False,
             "marge_sortie_anticipee": 0.322, "candidats_cascade": 6, "seuil_abstention_similarite": 0.4,
             "seuil_abstention_confiance": 0.5}
AUTRES = {"poids_semantique": 0.7, "k_rrf": 30, "bonus_titre": 0.2, "candidats_rerank": 12, "cascade": True,
          "marge_sortie_anticipee": 0.25, "candidats_cascade": 4, "seuil_abstention_similarite": 0.35,
          "seuil_abstention_confiance": 0.6}
VARIABLES = ("PARAMETRES_RAG_CHEMIN", "SEUIL_ABSTENTION_SIMILARITE", "SEUIL_ABSTENTION_CONFIANCE",
             "RERANKER_CASCADE", "CASCADE_SEUIL_MARGE", "CASCADE_CANDIDATS")

LIRE_GLOBALES = """
import json, recherche_hybride as rh, reranker as rr
print(json.dumps([rh.POIDS_SEMANTIQUE, rh.POIDS_MOTS, rh.K_RRF, rh.BONUS_TITRE, rh.CANDIDATS_RERANK,
                  rr.CASCADE, rr.SEUIL_MARGE_RRF, rr.CANDIDATS_CASCADE,
                  rh.SEUIL_ABSTENTION_SIMILARITE, rh.SEUIL_ABSTENTION_CONFIANCE]))
"""


def attendu(p):
    return [p["poids_semantique"], 1 - p["poids_semantique"], p["k_rrf"], p["bonus_titre"], p["candidats_rerank"],
            p["cascade"], p["marge_sortie_anticipee"], p["candidats_cascade"], p["seuil_abstention_similarite"],
            p["seuil_abstention_confiance"]]


def globales(**variables):
    """Globales des modules, importés dans un processus neuf avec un environnement contrôlé."""
    env = {c: v for c, v in os.environ.items() if c.upper() not in VARIABLES}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", **variables)
    sortie = subprocess.run([sys.executable, "-c", LIRE_GLOBALES], cwd=RACINE, env=env, capture_output=True,
                            text=True, encoding="utf-8", timeout=120)
    assert sortie.returncode == 0, sortie.stderr
    return json.loads(sortie.stdout.splitlines()[-1])


@pytest.fixture(autouse=True)
def sans_variables(monkeypatch):
    for nom in VARIABLES:
        monkeypatch.delenv(nom, raising=False)


def test_defauts_egaux_aux_anciennes_constantes():
    assert prm.DEFAUTS == ANCIENNES
    assert [type(v) for v in prm.DEFAUTS.values()] == [type(v) for v in ANCIENNES.values()]


def test_fichier_livre_valide_et_canonique(tmp_path):
    livre = prm.charger(prm.FICHIER)
    prm.ecrire(livre, tmp_path / "p.json")
    # read_text normalise les fins de ligne : core.autocrlf peut avoir converti le fichier à l'extraction.
    assert (tmp_path / "p.json").read_text(encoding="utf-8") == prm.FICHIER.read_text(encoding="utf-8")
    assert b"\r" not in (tmp_path / "p.json").read_bytes()
    assert json.loads(prm.FICHIER.read_text(encoding="utf-8"))["version"] == 1


def test_fichier_livre_egal_aux_defauts():
    if prm.charger(prm.FICHIER) != prm.DEFAUTS:  # une livraison de l'optimiseur ne doit pas être bloquée ici
        pytest.skip("parametres_rag.json a été optimisé")
    assert prm.charger() == ANCIENNES


def test_priorite_argument_variable_fichier_defauts(tmp_path, monkeypatch):
    prm.ecrire({"k_rrf": 10}, tmp_path / "env.json")
    prm.ecrire({"k_rrf": 20}, tmp_path / "arg.json")
    prm.ecrire({"k_rrf": 40}, tmp_path / "defaut.json")
    monkeypatch.setattr(prm, "FICHIER", tmp_path / "defaut.json")
    assert prm.charger()["k_rrf"] == 40
    monkeypatch.setenv("PARAMETRES_RAG_CHEMIN", str(tmp_path / "env.json"))
    assert prm.charger()["k_rrf"] == 10
    assert prm.charger(tmp_path / "arg.json")["k_rrf"] == 20
    monkeypatch.delenv("PARAMETRES_RAG_CHEMIN")
    monkeypatch.setattr(prm, "FICHIER", tmp_path / "absent.json")
    assert prm.charger() == prm.DEFAUTS


def test_fichier_partiel_bom_et_absent_designe(tmp_path, monkeypatch):
    (tmp_path / "p.json").write_text('{"bonus_titre": 1}', encoding="utf-8-sig")
    assert prm.charger(tmp_path / "p.json") == {**prm.DEFAUTS, "bonus_titre": 1.0}
    with pytest.raises(FileNotFoundError):
        prm.charger(tmp_path / "absent.json")
    monkeypatch.setenv("PARAMETRES_RAG_CHEMIN", str(tmp_path / "absent.json"))
    with pytest.raises(FileNotFoundError):
        prm.charger()


@pytest.mark.parametrize("invalide", [
    {"inconnu": 1}, {"poids_mots": 0.5}, {"version": 2}, {"version": True},
    {"k_rrf": True}, {"k_rrf": 0}, {"k_rrf": 60.0}, {"k_rrf": "60"}, {"k_rrf": None},
    {"candidats_rerank": 0}, {"candidats_cascade": False}, {"cascade": 1}, {"cascade": "false"},
    {"poids_semantique": True}, {"poids_semantique": 1.01}, {"poids_semantique": math.nan},
    {"bonus_titre": -0.1}, {"bonus_titre": math.inf}, {"marge_sortie_anticipee": -1},
    {"seuil_abstention_similarite": 1.5}, {"seuil_abstention_confiance": math.nan},
])
def test_valeurs_refusees(invalide, tmp_path):
    with pytest.raises(ValueError):
        prm.valider(invalide)
    with pytest.raises(ValueError):
        prm.ecrire(invalide, tmp_path / "p.json")
    assert not (tmp_path / "p.json").exists()


@pytest.mark.parametrize("contenu", ["[]", "{", '{"k_rrf": NaN}'])
def test_fichier_illisible(contenu, tmp_path):
    (tmp_path / "p.json").write_text(contenu, encoding="utf-8")
    with pytest.raises(ValueError):
        prm.charger(tmp_path / "p.json")


def test_globales_des_modules(tmp_path):
    prm.ecrire(prm.DEFAUTS, tmp_path / "defauts.json")
    prm.ecrire(AUTRES, tmp_path / "autres.json")
    assert globales(PARAMETRES_RAG_CHEMIN=str(tmp_path / "defauts.json")) == attendu(ANCIENNES)
    assert globales() == attendu(prm.charger(prm.FICHIER))
    assert globales(PARAMETRES_RAG_CHEMIN=str(tmp_path / "autres.json")) == attendu(AUTRES)
    # La variable individuelle l'emporte sur le fichier ; le reste vient du fichier.
    forcees = {"cascade": False, "marge_sortie_anticipee": 0.1, "candidats_cascade": 9,
               "seuil_abstention_similarite": 0.2, "seuil_abstention_confiance": 0.3}
    assert globales(PARAMETRES_RAG_CHEMIN=str(tmp_path / "autres.json"), RERANKER_CASCADE="0",
                    CASCADE_SEUIL_MARGE="0.1", CASCADE_CANDIDATS="9", SEUIL_ABSTENTION_SIMILARITE="0.2",
                    SEUIL_ABSTENTION_CONFIANCE="0.3") == attendu({**AUTRES, **forcees})


def test_cle_de_cache(monkeypatch):
    import recherche_hybride as rh
    import reranker

    cles = []

    def faux_cache(action, vecteur, question, filtres):
        cles.append(dict(filtres))
        return {"resultats": [], "similarite_max": None}, 1.0  # cache hit : aucune recherche

    monkeypatch.setattr(rh, "plongement", lambda q: None)
    monkeypatch.setattr(rh, "_cache", faux_cache)
    monkeypatch.setattr(rh.observabilite, "enregistrer", lambda *a: None)
    for nom, valeur in (("POIDS_SEMANTIQUE", 0.5), ("POIDS_MOTS", 0.5), ("K_RRF", 60), ("BONUS_TITRE", 0.5),
                        ("CANDIDATS_RERANK", 15), ("SEUIL_ABSTENTION_SIMILARITE", 0.4),
                        ("SEUIL_ABSTENTION_CONFIANCE", 0.5), ("COLLECTION", "documents")):
        monkeypatch.setattr(rh, nom, valeur)
    for nom, valeur in (("CASCADE", False), ("SEUIL_MARGE_RRF", 0.322), ("CANDIDATS_CASCADE", 6),
                        ("LOT_RAPIDE", 0)):
        monkeypatch.setattr(reranker, nom, valeur)
    monkeypatch.delenv("EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("MODELE_RERANKER_CHEMIN", raising=False)

    def cle(avec_reranker=True):
        rh.chercher_avec_garde_fous("q", utiliser_reranker=avec_reranker, utiliser_cache=True)
        return cles[-1]

    # Aux défauts : la clé d'avant la v1.11, plus l'empreinte du modèle (v1.13).
    avant = {"collection": "documents", "mode": "hybride", "nombre": 5, "reranker": True, "par_document": True,
             "embedding": "multilingue", "reranking": f"|{reranker.FICHIERS['model.onnx'][1]}|0|sans-cascade"}
    assert cle() == avant
    assert cle(False) == {**avant, "reranker": False, "reranking": None}
    # Cascade seule : déjà portée par la signature du reranker.
    monkeypatch.setattr(reranker, "CASCADE", True)
    assert cle() == {**avant, "reranking": f"|{reranker.FICHIERS['model.onnx'][1]}|0|0.322|6"}
    monkeypatch.setattr(rh, "SEUIL_ABSTENTION_SIMILARITE", 0.3)
    assert cle()["parametres"] == {"seuil_abstention_similarite": 0.3}
    # Sans cascade, les seuils d'abstention s'appliquent après le cache : clé inchangée.
    monkeypatch.setattr(reranker, "CASCADE", False)
    monkeypatch.setattr(rh, "SEUIL_ABSTENTION_CONFIANCE", 0.9)
    assert cle() == avant
    for nom, valeur, champ in (("K_RRF", 30, "k_rrf"), ("BONUS_TITRE", 0.2, "bonus_titre"),
                               ("POIDS_SEMANTIQUE", 0.7, "poids_semantique"), ("POIDS_MOTS", 0.3, "poids_mots"),
                               ("CANDIDATS_RERANK", 12, "candidats_rerank")):
        with monkeypatch.context() as m:
            m.setattr(rh, nom, valeur)
            assert cle() == {**avant, "parametres": {champ: valeur}}
    assert cle() == avant
