"""Tests de la v1.8 : jeu de test figé, absence de fuite entraînement / test, chargement sûr du reranker.

Sans PyTorch ni modèle spécialisé. Usage : python test_distillation.py (ou pytest)."""
import hashlib
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path.insert(0, str(RACINE / "entrainement"))

import fuite  # noqa: E402
import reranker  # noqa: E402

REFERENCE = reranker.CACHE / "model.onnx"


def _entrainement():
    lignes = (RACINE / "entrainement" / "donnees_entrainement.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(l)["requete"] for l in lignes]


@contextmanager
def _modele_local(chemin, empreinte=None):
    avant = {k: os.environ.pop(k, None) for k in ("MODELE_RERANKER_CHEMIN", "MODELE_RERANKER_SHA256")}
    os.environ["MODELE_RERANKER_CHEMIN"] = str(chemin)
    if empreinte:
        os.environ["MODELE_RERANKER_SHA256"] = empreinte
    try:
        yield
    finally:
        for k, v in avant.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v


def _refuse():
    try:
        reranker.chemin_modele()
    except RuntimeError:
        return True
    return False


def test_empreinte_du_jeu_de_test():
    attendue = (RACINE / "entrainement" / "EMPREINTE_TEST.txt").read_text(encoding="utf-8").split()[0]
    contenu = (RACINE / "entrainement" / "jeu_test_reranker.json").read_bytes()
    assert hashlib.sha256(contenu).hexdigest() == attendue


def test_jeu_de_test_distinct_des_evaluations():
    questions = [q["question"] for q in fuite.questions_test()]
    assert len(questions) >= 60 and len(set(questions)) == len(questions)
    assert fuite.fuites(questions, fuite.questions_evaluation()) == []


def test_aucune_fuite_entrainement():
    references = [q["question"] for q in fuite.questions_test()] + fuite.questions_evaluation()
    requetes = _entrainement()
    assert requetes and fuite.fuites(requetes, references) == []


def test_controle_de_fuite_detecte_un_doublon():
    question = fuite.questions_test()[0]["question"]
    assert fuite.fuites([question.upper() + " !"], [question])


def test_sans_modele_local_la_reference():
    with _modele_local(""):
        assert reranker.chemin_modele() == REFERENCE


def test_modele_local_absent_repli():
    with _modele_local(RACINE / "modeles_locaux" / "inexistant.onnx", "0" * 64):
        assert reranker.chemin_modele() == REFERENCE


def test_modele_local_verifie_ou_refuse():
    with tempfile.TemporaryDirectory() as dossier:
        faux = Path(dossier) / "model.onnx"
        faux.write_bytes(b"pas un modele")
        with _modele_local(faux):
            assert _refuse()  # aucune empreinte attendue
        with _modele_local(faux, "0" * 64):
            assert _refuse()  # empreinte différente
        with _modele_local(faux, hashlib.sha256(b"pas un modele").hexdigest()):
            assert reranker.chemin_modele() == faux


def test_reference_toujours_verifiee():
    reranker.telecharger()
    attendue = reranker.FICHIERS["model.onnx"][1]
    assert hashlib.sha256(REFERENCE.read_bytes()).hexdigest() == attendue


@contextmanager
def _reglages(objet, **valeurs):
    avant = {nom: getattr(objet, nom) for nom in valeurs}
    for nom, valeur in valeurs.items():
        setattr(objet, nom, valeur)
    try:
        yield
    finally:
        for nom, valeur in avant.items():
            setattr(objet, nom, valeur)


PASSAGES = ["Le télétravail est limité à deux jours par semaine.", "Court.",
            "La note de frais se dépose sous soixante jours. " * 20, "Le mot de passe compte quatorze caractères."]


def test_padding_dynamique_ordre_et_scores_independants_du_lot():
    question = "Combien de jours de télétravail ?"
    with _reglages(reranker, LOT_RAPIDE=1, _session=None):
        ensemble = reranker.scorer(question, PASSAGES)
        seuls = [reranker.scorer(question, [p])[0] for p in PASSAGES]
        inverses = reranker.scorer(question, PASSAGES[::-1])
    assert ensemble == seuls == inverses[::-1]  # ordre rendu, et aucun effet des voisins


def test_marge_rrf():
    a, a2, b = ({"source": "a", "score_rrf": 0.02}, {"source": "a", "score_rrf": 0.019},
                {"source": "b", "score_rrf": 0.01})
    assert reranker.marge_rrf([a, a2, b]) == 0.5  # le 2e passage du même document ne compte pas
    assert reranker.marge_rrf([a, a2]) == 1.0 and reranker.marge_rrf([]) == 0.0


def test_sortie_anticipee_jamais_sous_le_seuil_de_similarite():
    net = [{"source": "a", "score_rrf": 0.02}, {"source": "b", "score_rrf": 0.01}]
    ambigu = [{"source": "a", "score_rrf": 0.0200}, {"source": "b", "score_rrf": 0.0199}]
    with _reglages(reranker, SEUIL_MARGE_RRF=0.3):
        assert reranker.sortie_anticipee(net, 0.6, 0.4)
        assert not reranker.sortie_anticipee(net, 0.39, 0.4)
        assert not reranker.sortie_anticipee(net, None, 0.4)
        assert not reranker.sortie_anticipee(ambigu, 0.9, 0.4)


def _chercher(marge_nette, **reglages):
    """chercher() avec un étage 1 et un Cross-Encoder simulés : (résultats, mesures, passages jugés)."""
    import recherche_hybride as rh

    fusion = [{"source": f"d{i}", "morceau": 0, "extrait": f"texte {i}", "distance": 0.3,
               "score_rrf": (0.02 if i == 0 else 0.01 - i / 10000) if marge_nette else 0.02 - i / 10000}
              for i in range(10)]
    juges, mesures = [], {}

    def scorer(question, passages):
        juges.extend(passages)
        return [float(i) for i in range(len(passages))]  # le Cross-Encoder inverse l'ordre

    with _reglages(rh, ouvrir_collection=lambda nom=None: None, est_parent_enfant=lambda col: False,
                   fusion_rrf=lambda *a: [dict(r) for r in fusion]), \
            _reglages(reranker, scorer=scorer, mode_modele=lambda: "cross_encoder_rapide", **reglages):
        resultats = rh.chercher("question", 8, utiliser_reranker=True, mesures=mesures)
    return resultats, mesures, juges


def test_cascade_sortie_anticipee_et_escalade():
    reglages = {"CASCADE": True, "SEUIL_MARGE_RRF": 0.3, "CANDIDATS_CASCADE": 3}
    resultats, mesures, juges = _chercher(True, **reglages)
    assert mesures["mode_reranking"] == "sortie_anticipee" and not juges and resultats[0]["source"] == "d0"
    resultats, mesures, juges = _chercher(False, **reglages)
    assert mesures["mode_reranking"] == "cross_encoder_rapide" and len(juges) == 3
    # 3 jugés puis les autres dans l'ordre de l'étage 1 : le Top demandé garde sa taille.
    assert [r["source"] for r in resultats] == ["d2", "d1", "d0", "d3", "d4", "d5", "d6", "d7"]
    assert "score_rerank" not in resultats[3]


def test_cascade_desactivee_juge_tous_les_candidats():
    _, mesures, juges = _chercher(True, CASCADE=False)
    assert mesures["mode_reranking"] == "cross_encoder_rapide" and len(juges) == 10


if __name__ == "__main__":
    for nom, test in list(globals().items()):
        if nom.startswith("test_"):
            test()
            print(f"OK  {nom}")
