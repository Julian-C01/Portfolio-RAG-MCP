"""Livraison v1.11 : dépôts git temporaires, portes injectées, exécuteur factice pour ruff et bandit."""

import json
import os
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

import optim_livraison as ol
from optim_livraison import Porte, livrer

PARAMETRES = {"poids_semantique": 0.5, "k_rrf": 60, "cascade": False}


@dataclass(frozen=True)
class Mesures:
    hit1: float = 80.0
    hit3: float = 95.0
    mrr: float = 0.9
    p50_ms: float = 100.0
    hors_base_refusees: int = 14
    hors_base_total: int = 15
    faux_refus: int = 1
    n: int = 33


def resultat(gain=True, juges=None):
    return SimpleNamespace(
        parametres_reference=dict(PARAMETRES), mesures_reference=Mesures(), score_reference=0.86,
        meilleurs_parametres={**PARAMETRES, "k_rrf": 30}, meilleures_mesures=Mesures(hit1=90.0),
        score_meilleur=0.9, essais=10, essais_faisables=4, gain_reel=gain, motif="hit1 en hausse",
        duree_s=12.5, historique=[], juges=juges or [])


def git(depot, *args):
    return subprocess.run(["git", "-C", str(depot), *args], check=True, capture_output=True,
                          encoding="utf-8").stdout.strip()


def creer_depot(racine: Path, parametres=True, identite=True) -> Path:
    depot = racine / "depot"
    depot.mkdir()
    git(depot, "init", "-q", "-b", "main")
    git(depot, "config", "core.autocrlf", "false")
    (depot / "lisez.txt").write_text("base\n", encoding="utf-8")
    if parametres:
        (depot / "parametres_rag.py").write_text("# module\n", encoding="utf-8")
        (depot / "parametres_rag.json").write_text(json.dumps({"version": 1, **PARAMETRES}, indent=2) + "\n",
                                                   encoding="utf-8", newline="\n")
    (depot / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    (depot / "test_fumee_prod.py").write_text("", encoding="utf-8")
    git(depot, "add", ".")
    git(depot, "-c", "user.name=Essai", "-c", "user.email=essai@example.invalid", "commit", "-q", "-m", "base")
    if identite:
        git(depot, "config", "user.name", "Essai")
        git(depot, "config", "user.email", "essai@example.invalid")
    return depot


@pytest.fixture(autouse=True)
def git_isole(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for nom in (*ol.VARIABLES_GIT, "GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"):
        monkeypatch.delenv(nom, raising=False)


@pytest.fixture
def depot(tmp_path):
    return creer_depot(tmp_path)


def porte(ok=True, vus=None, action=None):
    def lancer(worktree):
        if vus is not None:
            vus.append(worktree)
        if action:
            action(worktree)
        return Porte("factice", ok, "détail")

    return [("factice", lancer)]


def etat(depot):
    return (git(depot, "rev-parse", "main"), git(depot, "symbolic-ref", "HEAD"),
            git(depot, "status", "--porcelain"), (depot / "parametres_rag.json").read_bytes())


def verifier_nettoyage(depot, vus=()):
    assert git(depot, "worktree", "list", "--porcelain").count("worktree ") == 1
    assert all(not w.parent.exists() for w in vus)


def branches(depot):
    return git(depot, "branch", "--format=%(refname:short)").splitlines()


@pytest.mark.parametrize("res, motif", [
    (resultat(gain=False), "aucun gain"),
    (resultat(juges=[{"nom": "juge1", "ok": False, "reference": {}, "candidat": {}}]), "juge1"),
])
def test_refus_sans_branche(depot, tmp_path, res, motif):
    vus = []
    livraison = livrer(res, depot=depot, dossier_rapports=tmp_path / "r", portes=porte(vus=vus))
    assert not livraison.livree and livraison.branche is None and livraison.commit is None
    assert motif in livraison.motif and not vus and branches(depot) == ["main"]
    texte = livraison.rapport.read_text(encoding="utf-8")
    assert texte.startswith("---\n") and "non livré" in texte and "Aucune porte exécutée." in texte
    verifier_nettoyage(depot)


def test_gain_livre_sans_toucher_au_repertoire_de_travail(depot, tmp_path):
    (depot / "lisez.txt").write_text("modification en cours\n", encoding="utf-8")
    (depot / "brouillon.txt").write_text("non suivi\n", encoding="utf-8")
    avant, vus = etat(depot), []
    # une porte qui salit le worktree : ces fichiers ne doivent pas être commités
    salir = porte(vus=vus, action=lambda w: (w / "benchmark.json").write_text("{}", encoding="utf-8"))
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=salir)
    assert livraison.livree, livraison.motif
    assert etat(depot) == avant
    assert livraison.branche.startswith("auto-opt/") and livraison.branche in branches(depot)
    assert git(depot, "rev-parse", livraison.branche) == livraison.commit
    assert git(depot, "diff", "--name-only", "main", livraison.branche) == "parametres_rag.json"
    attendu = json.dumps({"version": 1, **PARAMETRES, "k_rrf": 30}, indent=2) + "\n"
    octets = subprocess.run(["git", "-C", str(depot), "show", f"{livraison.commit}:parametres_rag.json"],
                            check=True, capture_output=True).stdout
    assert octets == attendu.encode()
    assert not vus[0].is_relative_to(depot)
    verifier_nettoyage(depot, vus)
    texte = livraison.rapport.read_text(encoding="utf-8")
    assert livraison.commit in texte and "merge --no-ff" in texte and "| k_rrf | 60 | 30 |" in texte


def test_porte_en_echec_supprime_la_branche(depot, tmp_path):
    vus = []
    portes = porte(ok=False, vus=vus) + [("suivante", lambda w: pytest.fail("ne doit pas tourner"))]
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=portes)
    assert not livraison.livree and branches(depot) == ["main"]
    assert [p.ok for p in livraison.portes] == [False, False]
    assert "non exécutée" in livraison.portes[1].detail
    verifier_nettoyage(depot, vus)


def exploser(exception):
    def lancer(_worktree):
        raise exception

    return lancer


def test_exception_dans_une_porte(depot, tmp_path):
    vus = []
    portes = porte(vus=vus) + [("boum", exploser(RuntimeError("panne")))]
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=portes)
    assert not livraison.livree and "boum" in livraison.motif and "panne" in livraison.portes[-1].detail
    assert branches(depot) == ["main"]
    verifier_nettoyage(depot, vus)


def test_ctrl_c_nettoie_et_ecrit_le_rapport(depot, tmp_path):
    vus = []
    portes = porte(vus=vus) + [("stop", exploser(KeyboardInterrupt()))]
    with pytest.raises(KeyboardInterrupt):
        livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=portes)
    assert branches(depot) == ["main"]
    verifier_nettoyage(depot, vus)
    assert "interrompu" in next((tmp_path / "r").glob("*.md")).read_text(encoding="utf-8")


def test_json_modifie_par_une_porte(depot, tmp_path):
    abimer = porte(action=lambda w: (w / "parametres_rag.json").write_text("{}", encoding="utf-8"))
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=abimer)
    assert not livraison.livree and "modifié" in livraison.motif and branches(depot) == ["main"]


def test_liste_de_portes_vide(depot, tmp_path):
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=[])
    assert not livraison.livree and "aucune porte" in livraison.motif and branches(depot) == ["main"]


@pytest.mark.parametrize("options, motif", [({"parametres": False}, "parametres_rag.py"),
                                            ({"identite": False}, "identité git")])
def test_refus_avant_worktree(tmp_path, options, motif):
    depot, vus = creer_depot(tmp_path, **options), []
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r", portes=porte(vus=vus))
    assert not livraison.livree and motif in livraison.motif and not vus
    assert branches(depot) == ["main"] and livraison.rapport.is_file()


def test_dossier_de_rapports_cree_sans_ecrasement(depot, tmp_path):
    premiere = livrer(resultat(gain=False), depot=depot)
    seconde = livrer(resultat(gain=False), depot=depot)
    assert premiere.rapport.parent == tmp_path / "Cerveau2" / "0 INBOX" / "Laboratoire-IA"
    assert premiere.rapport != seconde.rapport and premiere.rapport.is_file() and seconde.rapport.is_file()


# --------------------------------------------------------------------------- ruff et bandit (exécuteur factice)

def executeur(sortie, code=1):
    return lambda commande, cwd, env, delai: (code, sortie, "")


def ruff(tmp_path, *signalements):
    return json.dumps([{"filename": str(tmp_path / f), "code": c} for f, c in signalements])


def test_comparaison_par_fichier_et_regle(tmp_path):
    avant = ol.mesurer_statique("ruff", tmp_path, executeur(ruff(tmp_path, ("a.py", "F401"), ("b.py", None))))
    assert avant == Counter({("a.py", "F401"): 1, ("b.py", "syntaxe"): 1})
    identique = ruff(tmp_path, ("b.py", None), ("a.py", "F401"))
    assert ol.porte_statique("ruff", avant, tmp_path, executeur(identique)).ok
    echange = ruff(tmp_path, ("a.py", "E501"), ("b.py", None))  # même total, règle différente
    refus = ol.porte_statique("ruff", avant, tmp_path, executeur(echange))
    assert not refus.ok and "a.py E501" in refus.detail
    double = ruff(tmp_path, ("a.py", "F401"), ("a.py", "F401"))
    assert not ol.porte_statique("ruff", avant, tmp_path, executeur(double)).ok


def test_bandit(tmp_path):
    sortie = json.dumps({"errors": [], "results": [{"filename": ".\\sous\\a.py" if os.name == "nt"
                                                    else "./sous/a.py", "test_id": "B101"}]})
    compte = ol.mesurer_statique("bandit", tmp_path, executeur(sortie))
    assert compte == Counter({("sous/a.py", "B101"): 1})
    assert ol.porte_statique("bandit", compte, tmp_path, executeur(sortie)).ok
    assert not ol.porte_statique("bandit", Counter(), tmp_path, executeur(sortie)).ok


@pytest.mark.parametrize("outil, sortie, code", [
    ("ruff", "", 1),  # « No module named ruff »
    ("ruff", "pas du json", 0),
    ("ruff", "{}", 0),
    ("ruff", "[]", 2),
    ("bandit", "", 1),
    ("bandit", "[]", 0),
    ("bandit", json.dumps({"errors": [{"filename": "a.py"}], "results": []}), 0),
])
def test_outil_absent_ou_illisible_est_un_echec(tmp_path, outil, sortie, code):
    assert not ol.porte_statique(outil, Counter(), tmp_path, executeur(sortie, code)).ok
    with pytest.raises(RuntimeError):
        ol.mesurer_statique(outil, tmp_path, executeur(sortie, code))
    assert not ol.porte_statique(outil, RuntimeError("avant"), tmp_path, executeur("[]", 0)).ok


# --------------------------------------------------------------------------- portes réelles (processus factices)

def simuler(monkeypatch, codes=None):
    appels = []

    def faux(commande, cwd, env, delai):
        arguments = commande[1:]
        appels.append((arguments, Path(cwd), env, delai,
                       json.loads((Path(cwd) / "parametres_rag.json").read_text(encoding="utf-8"))["k_rrf"]))
        if "ruff" in arguments:
            return 0, "[]", ""
        if "bandit" in arguments:
            return 0, json.dumps({"errors": [], "results": []}), ""
        return (codes or {}).get(arguments[-1], 0), "sortie", ""

    monkeypatch.setattr(ol, "_executer", faux)
    return appels


def test_portes_reelles(depot, tmp_path, monkeypatch):
    for nom in ("PARAMETRES_RAG_CHEMIN", "RERANKER_CASCADE", "CASCADE_CANDIDATS", "SEUILS_CI"):
        monkeypatch.setenv(nom, "x")
    appels = simuler(monkeypatch)
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r")
    assert livraison.livree, livraison.motif
    assert [p.nom for p in livraison.portes] == [
        "ruff", "bandit", "indexation", "pytest test_a.py", "éval hybride", "éval agent", "éval graphe",
        "éval temporelle"]
    # ruff et bandit : mesurés avec l'ancien JSON, puis avec le nouveau
    assert [a[4] for a in appels[:4]] == [60, 60, 30, 30]
    for _args, cwd, env, delai, _k in appels:
        assert env["CHROMA_DIR"] == str(cwd / "chroma_db") and env["PYTHONUTF8"] == "1" and delai > 0
        assert not {"PARAMETRES_RAG_CHEMIN", "RERANKER_CASCADE", "CASCADE_CANDIDATS", "SEUILS_CI"} & set(env)
    assert [a[0] for a in appels[-4:]] == [args for _nom, args in ol.EVALUATIONS]


def test_portes_reelles_evaluation_en_echec(depot, tmp_path, monkeypatch):
    simuler(monkeypatch, codes={"--graphe": 1})
    livraison = livrer(resultat(), depot=depot, dossier_rapports=tmp_path / "r")
    assert not livraison.livree and "éval graphe" in livraison.motif and branches(depot) == ["main"]
    verifier_nettoyage(depot)


def test_delai_depasse(tmp_path):
    import sys
    with pytest.raises(subprocess.TimeoutExpired):
        ol._executer([sys.executable, "-c", "import time; time.sleep(30)"], tmp_path, dict(os.environ), 1)
    assert ol._executer([sys.executable, "-c", "print('ok')"], tmp_path, dict(os.environ), 60)[:2] == (
        0, "ok" + os.linesep)
