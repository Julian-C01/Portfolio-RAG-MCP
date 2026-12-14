"""Bouclier économie de tokens : modes, budget, chemins refusés, outil MCP, latence."""
import subprocess  # nosec B404
import sys
import time
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

from outils.bouclier_tokens import extraire_contexte_chirurgical as extraire
from outils.bouclier_tokens import main

CODE = ('"""Module."""\n\n\ndef garder(x):\n    """Doc."""\n    return x + 111\n\n\n'
        "def resumer(y):\n" + "    y += 222\n" * 40 + "    return y\n")


@pytest.fixture
def depot(tmp_path):
    (tmp_path / "a.py").write_text(CODE, encoding="utf-8")
    (tmp_path / "long.md").write_text("".join(f"ligne {n}\n" for n in range(1, 1001)), encoding="utf-8")
    return tmp_path


def git(racine, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=racine,  # nosec B603 B607
                   capture_output=True, check=True)


def test_ast_garde_le_symbole_demande_et_compte_l_economie(depot):
    r = extraire(["a.py::garder"], racine=depot)
    assert "return x + 111" in r["texte"] and "222" not in r["texte"]
    assert r["jetons_economises"] == r["jetons_complets"] - r["jetons_fournis"] > 0
    assert extraire(["a.py::absent"], racine=depot)["fichiers"][0]["symbole_introuvable"] == "absent"


def test_tranche(depot):
    r = extraire(["long.md:10-12"], "tranche", racine=depot)
    assert r["texte"].splitlines()[1:] == ["10: ligne 10", "11: ligne 11", "12: ligne 12"]
    assert "80: ligne 80" in extraire(["long.md"], "tranche", racine=depot)["texte"]
    for demande in ("long.md:1-81", "long.md:5-4", "long.md:0-3"):
        with pytest.raises(ValueError, match="tranche"):
            extraire([demande], "tranche", racine=depot)


def test_budget_respecte_et_troncature_en_fin_de_ligne(depot):
    r = extraire(["long.md", "a.py"], max_tokens=200, racine=depot)
    assert r["jetons_fournis"] <= 200 and r["tronque"]
    assert "[tronqué]" in r["texte"] and "### a.py" in r["texte"]
    coupe = r["texte"].split("… [tronqué]")[0].splitlines()[-1]
    assert coupe in (depot / "long.md").read_text(encoding="utf-8").splitlines()


def test_diff_suivi_inchange_et_non_suivi(depot):
    git(depot, "init", "-q")
    git(depot, "add", "a.py", "long.md")
    git(depot, "commit", "-qm", "base")
    (depot / "a.py").write_text(CODE.replace("111", "333"), encoding="utf-8")
    (depot / "neuf.py").write_text("NEUF = 1\n", encoding="utf-8")
    r = extraire(["a.py", "long.md", "neuf.py"], "diff", racine=depot)
    assert "+    return x + 333" in r["texte"]
    assert "aucun changement" in r["texte"] and "neuf.py (non suivi)\nNEUF = 1" in r["texte"]


@pytest.mark.parametrize("chemin", [
    "../dehors.py", "..\\dehors.py", "//serveur/partage/x.py", "\\\\serveur\\partage\\x.py", "", ".",
    ".env", ".env.", ".git/config", "cle.pem", "logs/trace.txt", ".venv/x.py", ".claude/settings.local.json",
    "a.py:flux", "a.py\0", "absent.py",
])
def test_chemins_refuses(depot, chemin):
    (depot.parent / "dehors.py").write_text("SECRET = 1\n", encoding="utf-8")
    for nom in (".env", ".git/config", "cle.pem", "logs/trace.txt", ".venv/x.py", ".claude/settings.local.json"):
        (depot / nom).parent.mkdir(exist_ok=True)
        (depot / nom).write_text("SECRET\n", encoding="utf-8")
    with pytest.raises(ValueError):
        extraire([chemin], racine=depot)


def test_chemin_absolu_hors_depot_mode_et_budget_refuses(depot):
    with pytest.raises(ValueError, match="refusé"):
        extraire([str(DEPOT / "securite.py")], racine=depot)
    for arguments in ((["a.py"], "brut"), (["a.py"], "ast", 10), ([], "ast"), (["a.py"] * 21, "ast")):
        with pytest.raises(ValueError):
            extraire(*arguments, racine=depot)


def test_filtre_applique_avant_la_troncature(depot):
    r = extraire(["long.md"], max_tokens=100, racine=depot, filtre=lambda t: t.replace("ligne", "masque"))
    assert "masque 1\n" in r["texte"] and "ligne" not in r["texte"]


def test_moins_de_50_ms_sur_un_gros_module():
    durees = []
    for _ in range(5):
        t0 = time.perf_counter()
        r = extraire(["securite.py"])
        durees.append(time.perf_counter() - t0)
    assert min(durees) < 0.05 * 5, durees  # marge x5 pour les machines partagées
    assert r["reduction_pct"] > 50


def test_cli(capsys):
    assert main(["compresseur_ast.py::estimer_jetons"]) == 0
    assert "def estimer_jetons" in capsys.readouterr().out
    assert main(["../x.py"]) == 2


def test_outil_mcp_masque_les_secrets_et_refuse_les_chemins(monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from mcp.server.mcpserver.exceptions import ToolError

    vus = {}

    def espion(chemins, mode, max_tokens, *, filtre):
        vus["texte"] = filtre("cle = sk-" + "a1B2" * 12)
        return {"texte": vus["texte"]}

    with pytest.raises(ToolError, match="refusé"):
        serveur_mcp.preparer_contexte_minimal(["../x.py"])
    monkeypatch.setattr("outils.bouclier_tokens.extraire_contexte_chirurgical", espion)
    serveur_mcp.preparer_contexte_minimal(["a.py"])
    assert "a1B2a1B2" not in vus["texte"]
