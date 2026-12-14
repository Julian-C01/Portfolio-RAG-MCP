"""Orchestrateur v1.11 : enchaînement étude -> juges -> livraison, sans modèle ni dépôt réel."""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import optim_livraison
import optim_objectif
import optimiseur_autonome as oa
import parametres_rag


def mesures(**kw):
    valeurs = dict(hit1=50.0, hit3=75.0, mrr=0.6, p50_ms=100.0, hors_base_refusees=3, hors_base_total=4,
                   faux_refus=0, n=4)
    return optim_objectif.Mesures(**{**valeurs, **kw})


def resultat(gain):
    ref = parametres_rag.charger(oa.RACINE / "parametres_rag.json")
    return optim_objectif.Resultat(
        parametres_reference=ref, mesures_reference=mesures(), score_reference=0.56,
        meilleurs_parametres={**ref, "k_rrf": 30}, meilleures_mesures=mesures(), score_meilleur=0.6,
        essais=2, essais_faisables=2, gain_reel=gain, motif="test", duree_s=1.0)


def lancer(tmp_path, gain, juges_ok=True, livree=True):
    appels = {"juges": [], "livrer": []}

    def juger(reference, candidat, jeux):
        appels["juges"].append([j.name for j in jeux])
        return [{"nom": j.name, "ok": juges_ok, "reference": {}, "candidat": {}} for j in jeux]

    def livrer(res, **kw):
        appels["livrer"].append((res, kw))
        ok = livree and gain and juges_ok
        return optim_livraison.Livraison("auto-opt/x" if ok else None, "abc" if ok else None,
                                         tmp_path / "r.md", [], ok, "motif")

    code = oa.main(["--essais", "2", "--dossier-rapports", str(tmp_path)], evaluateur=lambda p: mesures(),
                   optimiser=lambda *a, **k: resultat(gain), juger=juger, livrer=livrer)
    return code, appels


def test_sans_gain_pas_de_juges_mais_un_rapport(tmp_path):
    code, appels = lancer(tmp_path, gain=False)
    assert code == 0 and appels["juges"] == [] and len(appels["livrer"]) == 1


def test_gain_juges_puis_livraison(tmp_path):
    code, appels = lancer(tmp_path, gain=True)
    assert code == 0
    assert appels["juges"] == [["eval_dataset.json", "jeu_test_reranker.json"]]
    res, kw = appels["livrer"][0]
    assert len(res.juges) == 2 and kw["depot"] == oa.RACINE and kw["base"] == "main"
    assert kw["dossier_rapports"] == tmp_path


def test_gain_non_livre_code_1(tmp_path):
    assert lancer(tmp_path, gain=True, juges_ok=False)[0] == 1


def test_erreur_code_2(tmp_path):
    def casse(*a, **k):
        raise RuntimeError("moteur indisponible")

    assert oa.main(["--essais", "1"], evaluateur=lambda p: mesures(), optimiser=casse) == 2


@pytest.mark.parametrize("jeu", oa.JUGES)
def test_un_juge_ne_peut_pas_servir_au_reglage(jeu):
    with pytest.raises(SystemExit):
        oa.lire_arguments(["--jeu", str(jeu)])


def test_jeu_de_reglage_disjoint_des_juges():
    import json

    def questions(chemin):
        contenu = json.loads(chemin.read_text(encoding="utf-8"))
        return {q["question"].strip().lower()
                for q in (contenu["questions"] if isinstance(contenu, dict) else contenu)}

    reglage = questions(oa.JEU_REGLAGE)
    assert all(not reglage & questions(j) for j in oa.JUGES)


def test_enchainement_avec_optuna_reel(tmp_path):
    pytest.importorskip("optuna")

    def evaluateur(p):
        return mesures(mrr=0.7 if p["k_rrf"] < 40 else 0.6)

    rapports = []
    code = oa.main(["--essais", "8"], evaluateur=evaluateur,
                   juger=lambda r, c, jeux: [{"nom": "j", "ok": False, "reference": {}, "candidat": {}}],
                   livrer=lambda res, **kw: rapports.append(res) or optim_livraison.Livraison(
                       None, None, tmp_path / "r.md", [], False, "juge"))
    assert rapports[0].essais == 8
    assert code == (1 if rapports[0].gain_reel else 0)


def test_aide_sans_charger_le_moteur():
    code = "import sys, optimiseur_autonome; print('chromadb' in sys.modules)"
    r = subprocess.run([sys.executable, "-c", code], cwd=oa.RACINE, capture_output=True, text=True, check=True)
    assert r.stdout.strip() == "False"
