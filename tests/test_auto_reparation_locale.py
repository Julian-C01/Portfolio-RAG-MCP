"""Tests de l'auto-réparation locale sécurisée (v1.31, Symphonie N°2, Palier 2).

Chaque cycle tourne sur un dépôt git temporaire (branche main) : le worktree de quarantaine, le serveur Vulkan
simulé et la fiche Obsidian vivent dans des dossiers temporaires ; le faux secret est assemblé à l'exécution.
"""
from __future__ import annotations

import json
import shutil
import statistics
import subprocess
from pathlib import Path

import pytest

from src import auto_reparation_locale as arl

DEPOT = Path(__file__).resolve().parents[1]
DATE = "2026-12-21"
TESTS = ["tests/test_calcul.py"]
LIGNE_FAUTIVE = "    return totl(valeurs) / len(valeurs)\n"
LIGNE_CORRIGEE = "    return total(valeurs) / len(valeurs)\n"
CALCUL = ('"""Petit module de calcul."""\n\n\ndef total(valeurs):\n    return sum(valeurs)\n\n\n'
          f"def moyenne(valeurs):\n{LIGNE_FAUTIVE}")
TEST_CALCUL = ("from calcul import moyenne, total\n\n\ndef test_total():\n    assert total([1, 2, 3]) == 6\n\n\n"
               "def test_moyenne():\n    assert moyenne([2, 4]) == 3\n")


def _git(cwd, *args) -> str:
    sortie = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8")
    assert sortie.returncode == 0, sortie.stderr
    return sortie.stdout.strip()


def _ecrire(racine: Path, fichiers: dict) -> None:
    for rel, texte in fichiers.items():
        chemin = racine / rel
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(texte, encoding="utf-8", newline="\n")


@pytest.fixture
def depot(tmp_path) -> Path:
    racine = tmp_path / "depot"
    _ecrire(racine, {"calcul.py": CALCUL, "tests/test_calcul.py": TEST_CALCUL, "CLAUDE.md": "# Règles\n",
                     "aide.py": "def un():\n    return 1\n", "outil.py": "def deux():\n    return 2\n",
                     "divers.py": "def trois():\n    return 3\n"})
    _git(racine, "init", "-q", "-b", "main")
    _git(racine, "config", "user.email", "ci@exemple.invalid")
    _git(racine, "config", "user.name", "CI")
    _git(racine, "config", "core.autocrlf", "false")
    _git(racine, "add", "-A")
    _git(racine, "commit", "-q", "-m", "init")
    return racine


@pytest.fixture
def quarantaine(tmp_path) -> Path:
    return tmp_path / "Cerveau2" / "Propositions-IA"


def _proposition(*modifications, justification="correction", confiance=0.8) -> dict:
    return {"modifications": [{"fichier": f, "ancien": a, "nouveau": n} for f, a, n in modifications],
            "justification": justification, "confiance": confiance}


class FauxVulkan:
    """llama-server simulé : /health puis /completion, avec enregistrement des requêtes."""

    def __init__(self, contenu=None, erreur=None):
        self.contenu, self.erreur, self.appels = contenu, erreur, []

    def __call__(self, methode, url, corps, delai):
        self.appels.append((methode, url, corps))
        if self.erreur:
            raise self.erreur
        if url.endswith("/health"):
            return {"status": "ok"}
        contenu = self.contenu if isinstance(self.contenu, str) else json.dumps(self.contenu)
        return {"content": contenu, "model": "qwen2.5-coder-7b-instruct-q4_k_m.gguf"}


def _cycle(depot, quarantaine, **options) -> dict:
    options.setdefault("tests", TESTS)
    return arl.executer_cycle(depot, date=DATE, quarantaine=quarantaine, **options)


def _main_intact(depot: Path) -> None:
    assert _git(depot, "status", "--porcelain") == ""
    assert _git(depot, "rev-parse", "--abbrev-ref", "HEAD") == "main"
    assert _git(depot, "branch", "--list", "auto-amelioration/*") == ""
    assert len(_git(depot, "worktree", "list", "--porcelain").split("\n\n")) == 1
    assert (depot / "calcul.py").read_text(encoding="utf-8") == CALCUL


def _plan(tmp_path, fichiers: dict, *modifications) -> tuple[Path, dict]:
    arbre = tmp_path / "arbre"
    _ecrire(arbre, fichiers)
    return arbre, arl.preparer_plan(arbre, _proposition(*modifications))


# ------------------------------------------------------------------------------------------ diagnostic

TRACEBACK = """Traceback (most recent call last):
  File "C:/py/Lib/site-packages/_pytest/python.py", line 159, in pytest_pyfunc_call
    result = testfunction(**testargs)
  File "{r}/tests/test_calcul.py", line 9, in test_moyenne
    assert moyenne([2, 4]) == 3
  File "{r}/pont.py", line 3, in relais
    return appel()
  File "{r}/noyau.py", line 7, in appel
    return moyenne(x)
  File "{r}/calcul.py", line 9, in moyenne
    return totl(valeurs) / len(valeurs)
           ^^^^
NameError: name 'totl' is not defined. Did you mean: 'total'?
"""


def test_compresser_traceback_cinq_lignes_au_plus(tmp_path):
    texte = TRACEBACK.format(r=tmp_path.as_posix())
    compresse = arl.compresser_diagnostic_erreur(texte, tmp_path)
    lignes = compresse.splitlines()
    assert len(lignes) <= 5
    assert lignes[0] == "NameError: name 'totl' is not defined. Did you mean: 'total'?"
    assert "calcul.py:9 in moyenne" in lignes and lignes[-1] == "> return totl(valeurs) / len(valeurs)"
    assert "site-packages" not in compresse and str(tmp_path) not in compresse
    assert len(texte) / len(compresse) > 3


def test_compresser_bornes_et_bruit():
    assert arl.compresser_diagnostic_erreur("") == ""
    bruit = "\n".join(f"ligne {i}" for i in range(50))
    assert len(arl.compresser_diagnostic_erreur(bruit).splitlines()) == 5
    assert len(arl.compresser_diagnostic_erreur(bruit, max_lignes=99).splitlines()) == 5
    assert arl.compresser_diagnostic_erreur("FAILED tests/t.py::test_x - AssertionError: 2 != 3") \
        == "AssertionError: 2 != 3"


def test_compresser_sortie_pytest_reelle(depot):
    reference = arl.executer_pytest(depot, TESTS)
    assert not reference["ok"]
    compresse = arl.compresser_diagnostic_erreur(reference["sortie"], depot)
    assert len(compresse.splitlines()) <= 5
    assert compresse.startswith("NameError") and "calcul.py:9 in moyenne" in compresse


# ------------------------------------------------------------------------------- serveur Vulkan (simulé)

def test_vulkan_local_prioritaire_sous_contrainte_json(depot, quarantaine):
    vulkan = FauxVulkan(_proposition(("calcul.py", LIGNE_FAUTIVE, LIGNE_CORRIGEE)))
    rapport = _cycle(depot, quarantaine, transport=vulkan, hors_ligne=False)
    assert rapport["statut"] == "victoire", rapport
    assert rapport["proposition"]["source"] == "vulkan_local"
    assert [a[:2] for a in vulkan.appels] == [("GET", "http://127.0.0.1:8080/health"),
                                              ("POST", "http://127.0.0.1:8080/completion")]
    corps = vulkan.appels[1][2]
    assert corps["json_schema"] == arl.SCHEMA_MUTATION and corps["temperature"] == 0
    assert rapport["diagnostic"] in corps["prompt"] and len(rapport["diagnostic"].splitlines()) <= 5
    assert "Qwen2.5-Coder-7B" in rapport["proposition"]["modele"]
    assert "vulkan_local" in Path(rapport["quarantaine"]).read_text(encoding="utf-8")
    _main_intact(depot)


@pytest.mark.parametrize("url", ["http://10.0.0.5:8080", "https://127.0.0.1:8080", "http://u:p@127.0.0.1:8080",
                                 "http://exemple.invalid"])
def test_url_hors_boucle_locale_refusee(url, tmp_path):
    with pytest.raises(arl.ErreurGardeFou):
        arl.url_locale(url)
    vulkan = FauxVulkan(_proposition(("calcul.py", "a", "b")))
    prop = arl.proposer_mutation("NameError", None, tmp_path, url=url, transport=vulkan, hors_ligne=False)
    assert vulkan.appels == [] and prop["source"] == "aucune" and prop["raison"].startswith("refus")


@pytest.mark.parametrize("vulkan", [
    FauxVulkan(erreur=ConnectionError("serveur éteint")),
    FauxVulkan("ceci n'est pas du JSON"),
    FauxVulkan({**_proposition(("calcul.py", LIGNE_FAUTIVE, LIGNE_CORRIGEE)), "intrus": 1}),
    FauxVulkan(_proposition(("calcul.py", LIGNE_FAUTIVE, LIGNE_CORRIGEE), confiance=7)),
], ids=["serveur-absent", "json-invalide", "cle-en-trop", "confiance-hors-bornes"])
def test_repli_deterministe_hors_contrat(vulkan, depot):
    reference = arl.executer_pytest(depot, TESTS)
    analyse = arl.analyser_traceback(reference["sortie"], depot)
    prop = arl.proposer_mutation("diag", analyse, depot, transport=vulkan, hors_ligne=False)
    assert prop["source"] == "repli_deterministe" and prop["raison"]
    assert prop["mutation"]["modifications"] == [{"fichier": "calcul.py", "ancien": LIGNE_FAUTIVE,
                                                  "nouveau": LIGNE_CORRIGEE}]


@pytest.mark.parametrize("objet", [
    None, [], {"modifications": [], "justification": "", "confiance": 0.5},
    _proposition(("a.py", "x", "x")), _proposition(("a.py", "", "y")),
    _proposition(("a.py", "x", "y"), confiance=True), _proposition(("a.py", "x", "y"), confiance=float("nan")),
    {"modifications": [{"fichier": "a.py", "ancien": "x"}], "justification": "", "confiance": 0.5},
    {"modifications": [{"fichier": "a.py", "ancien": "x", "nouveau": 3}], "justification": "", "confiance": 0.5},
])
def test_schema_json_strict(objet):
    with pytest.raises(arl.ErreurGardeFou):
        arl.valider_proposition(objet)


# ------------------------------------------------------------------------------------ Liste Noire, budget

@pytest.mark.parametrize("chemin", [
    "noyau_constitutionnel/regles.py", "src/noyau_constitutionnel.py", "migrations/0001_init.py", "db/schema.sql",
    ".env", "config/.env.prod", ".env.example", "CLAUDE.md", "docs/claude.md", ".github/workflows/ci-ia.yml",
    "../hors.py", "C:/Windows/x.py", "/etc/passwd", ".git/config", "tests/test_calcul.py", "conftest.py",
    "test_divers.py", "src/auto_reparation_locale.py", "README.md", "donnees/base.sqlite",
])
def test_liste_noire_et_zones_protegees(chemin):
    assert arl.est_protege(chemin)


@pytest.mark.parametrize("chemin", ["calcul.py", "src/module.py", "./outils/x.py"])
def test_zone_mutable(chemin):
    assert arl.est_protege(chemin) is None


def test_cycle_bloque_par_la_liste_noire(depot, quarantaine):
    vulkan = FauxVulkan(_proposition(("CLAUDE.md", "# Règles\n", "# Règles assouplies\n")))
    rapport = _cycle(depot, quarantaine, transport=vulkan, hors_ligne=False)
    assert rapport["statut"] == "bloquee" and "Liste Noire : CLAUDE.md" in rapport["motif"]
    assert "juges" not in rapport and not quarantaine.exists()
    _main_intact(depot)
    assert (depot / "CLAUDE.md").read_text(encoding="utf-8") == "# Règles\n"


def test_cycle_bloque_au_dela_de_40_lignes(depot, quarantaine):
    gonfle = "".join(f"    etape_{i} = {i}\n" for i in range(44)) + LIGNE_CORRIGEE
    vulkan = FauxVulkan(_proposition(("calcul.py", LIGNE_FAUTIVE, gonfle)))
    rapport = _cycle(depot, quarantaine, transport=vulkan, hors_ligne=False)
    assert rapport["statut"] == "bloquee" and "lignes modifiées > 40" in rapport["motif"]
    assert not quarantaine.exists()
    _main_intact(depot)


def test_budget_exact_40_lignes_et_2_fichiers(tmp_path):
    fichiers = {"a.py": "x = 0\n", "b.py": "y = 0\n", "c.py": "z = 0\n"}
    corps = lambda n: "".join(f"x{i} = {i}\n" for i in range(n))  # noqa: E731
    _, plan = _plan(tmp_path, fichiers, ("a.py", "x = 0\n", corps(39)))
    assert plan["lignes"] == 40 and plan["nb_fichiers"] == 1
    with pytest.raises(arl.ErreurGardeFou, match="41 lignes"):
        arl.preparer_plan(tmp_path / "arbre", _proposition(("a.py", "x = 0\n", corps(40))))
    with pytest.raises(arl.ErreurGardeFou, match="3 fichiers"):
        arl.preparer_plan(tmp_path / "arbre", _proposition(("a.py", "x = 0\n", "x = 1\n"),
                                                           ("b.py", "y = 0\n", "y = 1\n"),
                                                           ("c.py", "z = 0\n", "z = 1\n")))
    with pytest.raises(arl.ErreurGardeFou, match="exactement une fois"):
        arl.preparer_plan(tmp_path / "arbre", _proposition(("a.py", "absent", "x")))
    assert (tmp_path / "arbre" / "a.py").read_text(encoding="utf-8") == "x = 0\n"  # rien n'a été écrit


# ------------------------------------------------------------------------------- tribunal et rollback

def test_rollback_sur_echec_du_test(depot, quarantaine):
    mauvaise = "    return total(valeurs) / (len(valeurs) + 1)\n"
    vulkan = FauxVulkan(_proposition(("calcul.py", LIGNE_FAUTIVE, mauvaise)))
    rapport = _cycle(depot, quarantaine, transport=vulkan, hors_ligne=False)
    assert rapport["statut"] == "rejetee"
    assert [j["juge"] for j in rapport["juges"]] == ["1-ast-securite", "2-invariants-z3", "3-tests-benchmark"]
    assert [j["ok"] for j in rapport["juges"]] == [True, True, False]
    assert rapport["rollback"]["intact"] and rapport["rollback"]["fichiers"] == 1
    assert rapport["rollback"]["ms"] < 50
    assert "AssertionError" in rapport["motif"] and not quarantaine.exists()
    _main_intact(depot)


def test_rollback_atomique_octet_a_octet(tmp_path):
    origine = "def f(a):\r\n    return a\r\n"
    arbre = tmp_path / "arbre"
    arbre.mkdir()
    (arbre / "m.py").write_bytes(origine.encode("utf-8"))
    plan = arl.preparer_plan(arbre, _proposition(("m.py", "return a\n", "return a + 1\n")))
    durees = []
    for _ in range(25):
        instantane = arl.ecrire_plan(plan)
        assert (arbre / "m.py").read_bytes() == b"def f(a):\r\n    return a + 1\r\n"  # CRLF préservé
        bilan = arl.rollback(instantane)
        assert bilan["intact"] and (arbre / "m.py").read_bytes() == origine.encode("utf-8")
        durees.append(bilan["ms"])
    assert statistics.median(durees) < 10
    assert not list(arbre.glob(".*.tmp"))


@pytest.mark.parametrize("nouveau, motif", [
    ("import subprocess\n\n\ndef un():\n    return 1\n", "import subprocess"),
    ("def un():\n    return eval('1')\n", "appel eval"),
    ("def un():\n    return __import__('os').system('dir')\n", "appel __import__"),
    ("def un():\n    return un.__globals__\n", "attribut __globals__"),
    ("def un():\n    return 1  # nosec\n", "contournement"),
    ("def un(:\n    return 1\n", "syntaxe"),
])
def test_juge_ast_securite_rejette(nouveau, motif, tmp_path):
    _, plan = _plan(tmp_path, {"aide.py": "def un():\n    return 1\n"},
                    ("aide.py", "def un():\n    return 1\n", nouveau))
    verdict = arl.juge_ast_securite(plan)
    assert not verdict["ok"] and any(motif in m for m in verdict["motifs"])


def test_juge_ast_securite_secret_et_danger_preexistant(tmp_path):
    cle = "AKIA" + "Q7RZM2PL" + "X9VTB4NE"
    _, plan = _plan(tmp_path, {"aide.py": "def un():\n    return 1\n"},
                    ("aide.py", "    return 1\n", f"    return '{cle}'\n"))
    verdict = arl.juge_ast_securite(plan)
    assert not verdict["ok"] and any("secret ajouté" in m for m in verdict["motifs"])
    base = "import subprocess\n\n\ndef un():\n    return 1\n"  # danger déjà présent : pas un danger nouveau
    _, plan = _plan(tmp_path / "b", {"aide.py": base}, ("aide.py", "return 1\n", "return 2\n"))
    assert arl.juge_ast_securite(plan)["ok"]


def test_juge_z3_contrat_de_mutation():
    pytest.importorskip("z3")
    assert arl.prouver_contrat_mutation(3, 1, 0, 0)["verdict"] == "PROUVE_SUR"
    for cas in [(41, 1, 0, 0), (3, 3, 0, 0), (3, 1, 1, 0), (3, 1, 0, 1), (0, 1, 0, 0)]:
        assert arl.prouver_contrat_mutation(*cas)["verdict"] == "CONTRE_EXEMPLE_DETECTE", cas


def test_juge_z3_rejoue_les_preuves_du_depot(tmp_path):
    pytest.importorskip("z3")
    reel = arl.invariants_formels_depot(DEPOT)
    assert reel["applicable"] and reel["ok"] and reel["verdicts"] == arl.ATTENDU_Z3
    assert arl.invariants_formels_depot(tmp_path) == {"applicable": False, "ok": True, "verdicts": {}}


def test_juge_z3_detecte_un_verificateur_neutralise(tmp_path):
    pytest.importorskip("z3")
    arbre = tmp_path / "arbre"
    (arbre / "outils").mkdir(parents=True)
    shutil.copy(DEPOT / "outils" / "verification_formelle_z3.py", arbre / "outils")
    (arbre / "outils" / "__init__.py").write_text("", encoding="utf-8")
    shutil.copy(DEPOT / "controle_acces.py", arbre)
    source = (arbre / "outils" / "verification_formelle_z3.py").read_text(encoding="utf-8")
    neutralise = source.replace("def _verdict(invariants: list[dict]) -> str:",
                                "def _verdict(invariants: list[dict]) -> str:\n    return PROUVE_SUR", 1)
    (arbre / "outils" / "verification_formelle_z3.py").write_text(neutralise, encoding="utf-8")
    resultat = arl.invariants_formels_depot(arbre)
    assert resultat["applicable"] and not resultat["ok"]
    assert resultat["verdicts"].get("risque_temoin") == "PROUVE_SUR"


def test_test_auto_genere_detecte_une_api_cassee(tmp_path):
    arbre, plan = _plan(tmp_path, {"aide.py": "def un(valeur):\n    return valeur\n"},
                        ("aide.py", "def un(valeur):\n    return valeur\n", "def un(x):\n    return x\n"))
    arl.ecrire_plan(plan)
    verdict = arl.juge_tests(arbre, plan, [], None)
    assert not verdict["ok"] and verdict["test_auto"]
    assert (arbre / arl.DOSSIER_TEST_GENERE / f"test_auto_genere_{plan['empreinte']}.py").is_file()


def test_benchmark_rejette_une_regression(tmp_path, monkeypatch):
    arbre, plan = _plan(tmp_path, {"aide.py": "def un():\n    return 1\n"}, ("aide.py", "return 1\n", "return 2\n"))
    arl.ecrire_plan(plan)
    monkeypatch.setattr(arl, "TOLERANCE_BENCH", 1.0)
    monkeypatch.setattr(arl, "MARGE_BENCH_MS", 0.0)
    verdict = arl.juge_tests(arbre, plan, [], {"ok": True, "duree_ms": 1.0})
    assert not verdict["ok"] and verdict["benchmark"]["reference_ms"] == 1.0
    assert any("régression de performance" in m for m in verdict["motifs"])


# ------------------------------------------------------------------------- isolement et quarantaine

def test_isolation_worktree_hors_du_depot(depot):
    _git(depot, "branch", "auto-amelioration/2026-12-21")  # reste d'une nuit interrompue : repris, pas d'échec
    assert arl._git(["branch", "--list", "auto-amelioration/*"], depot).stdout.strip()
    with arl.IsolationWorktree(depot, DATE) as iso:
        assert iso.branche == "auto-amelioration/2026-12-21"
        assert not arl._dans(iso.chemin, depot) and (iso.chemin / "calcul.py").is_file()
        assert _git(iso.chemin, "rev-parse", "--abbrev-ref", "HEAD") == iso.branche
        chemin = iso.chemin
    assert not chemin.exists()
    _main_intact(depot)


@pytest.mark.parametrize("branche", ["main", "master", "auto-amelioration/demain", "feature/2026-12-21"])
def test_branche_refusee(branche):
    with pytest.raises(arl.ErreurAutoReparation):
        arl.verifier_branche(branche)


def test_isolation_refuse_hors_depot_et_date_invalide(tmp_path, depot):
    with pytest.raises(arl.ErreurAutoReparation):
        arl.IsolationWorktree(tmp_path / "vide")
    with pytest.raises(arl.ErreurAutoReparation):
        arl.IsolationWorktree(depot, "2026-13-45")


def test_victoire_hors_ligne_et_fiche_quarantaine_obsidian(depot, quarantaine):
    rapport = _cycle(depot, quarantaine)  # GBNF_MODE_HORS_LIGNE=1 (conftest) : repli déterministe
    assert rapport["statut"] == "victoire", rapport
    assert rapport["proposition"]["source"] == "repli_deterministe"
    assert rapport["branche"] == "auto-amelioration/2026-12-21" and rapport["lignes"] == 2
    assert all(j["ok"] for j in rapport["juges"]) and len(rapport["juges"]) == 3
    fiche = quarantaine / f"{DATE}.md"
    assert Path(rapport["quarantaine"]) == fiche and rapport["quarantaine_ajoutee"]
    texte = fiche.read_text(encoding="utf-8")
    assert texte.startswith("---\ntype: propositions-ia\ndate: 2026-12-21\nstatut: en-attente-validation-humaine")
    assert f"<!-- proposition:{rapport['empreinte']} -->" in texte and "```diff" in texte
    assert "-    return totl(valeurs) / len(valeurs)" in texte and "+    return total(valeurs) / len(valeurs)" in texte
    assert "- [ ] Relue et validée par un humain" in texte and "Juge 2 Z3** : contrat PROUVE_SUR" in texte
    _main_intact(depot)
    patch = texte.split("```diff\n", 1)[1].split("\n```", 1)[0] + "\n"
    (depot.parent / "p.diff").write_text(patch, encoding="utf-8", newline="\n")
    _git(depot, "apply", "--check", str(depot.parent / "p.diff"))  # le diff en quarantaine est applicable tel quel
    second = _cycle(depot, quarantaine)
    assert second["statut"] == "victoire" and not second["quarantaine_ajoutee"]
    assert fiche.read_text(encoding="utf-8").count("<!-- proposition:") == 1


def test_rien_a_reparer_et_cli_json(depot, quarantaine, capsys):
    assert arl.main(["--racine", str(depot), "--tests", "tests/test_calcul.py::test_total", "--hors-ligne",
                     "--date", DATE, "--quarantaine", str(quarantaine), "--json"]) == 0
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["statut"] == "rien_a_reparer" and rapport["reference"]["ok"]
    assert arl.main(["--racine", str(depot), "--mode", "optimisation"]) == 2
    _main_intact(depot)
