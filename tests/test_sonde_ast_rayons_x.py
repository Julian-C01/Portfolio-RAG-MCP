"""Tests de la sonde AST « Rayons X » et du pont Obsidian automatique (v1.30, Symphonie N°2, Palier 1).

Dépôts, coffres Obsidian et index SQLite sont créés dans des dossiers temporaires ; les faux secrets sont
assemblés à l'exécution pour qu'aucun ne figure en clair dans ce fichier (le pré-commit le refuserait).
"""
from __future__ import annotations

import json
import os
import shutil
import statistics
import subprocess
import time
from datetime import datetime
from pathlib import Path

import pytest

from src import pont_obsidian_auto as pont
from src import sonde_ast_rayons_x as sonde

RACINE = Path(__file__).resolve().parents[1]
GIT = shutil.which("git")


def _faux(*morceaux: str) -> str:
    return "".join(morceaux)


def _remplissage(prefixe: str, n: int) -> str:
    """Fonctions réalistes qui donnent aux fichiers la taille de ceux d'un vrai dépôt."""
    return "\n\n".join(f"def {prefixe}_{i}(valeurs: list[int], seuil: int = {i}) -> int:\n"
                       f'    """Agrège les valeurs au-dessus du seuil {i}."""\n'
                       f"    total = 0\n    for valeur in valeurs:\n        if valeur > seuil:\n"
                       f"            total += valeur * {i}\n    return total\n" for i in range(n))


NOYAU = '''"""Noyau de démonstration."""
import re


def masquer(texte: str) -> str:
    """Masque les données personnelles."""
    return _nettoyer(texte).replace("@", "[at]")


def _nettoyer(texte):
    return re.sub(r"\\s+", " ", texte)


def jamais_appelee():
    return 42


class Moteur:
    def executer(self, texte):
        return self._etape(masquer(texte))

    def _etape(self, texte):
        return texte.upper()


def long_bloc(x):
''' + "\n".join(f"    x = x + {i}" for i in range(70)) + "\n    return x\n"

FICHIERS = {
    "noyau.py": NOYAU,
    "api.py": "from noyau import masquer\nfrom noyau import Moteur\n\n\ndef route_a(texte):\n    return masquer(texte)\n"
              "\n\ndef route_b(texte):\n    return Moteur().executer(texte)\n",
    **{f"service_{i}.py": f"import noyau\n\n\ndef traiter_{i}(texte):\n    return noyau.masquer(texte)\n\n\n"
                          + _remplissage(f"agregat_{i}", 40) for i in range(5)},
    "tests/test_noyau.py": "from noyau import masquer\n\n\ndef test_masquer():\n    assert masquer('a@b') == 'a[at]b'\n",
    "web/utils.js": "/** Formate une valeur pour l'affichage. */\nexport function formater(valeur) {\n"
                    "  return String(valeur).trim();\n}\n",
    "web/app.js": "import { formater } from './utils.js';\n\nfunction afficher(x) {\n  return formater(x);\n}\n\n"
                  "export const lancer = () => afficher(1);\n",
    "web/modele.ts": "export interface Client { id: number; nom: string }\n\nexport class Depot extends Base {\n"
                     "  charger(id: number): Client {\n    return this.lire(id);\n  }\n  lire(id: number): Client {\n"
                     "    return { id, nom: \"x\" };\n  }\n}\n",
    "schema.sql": "-- Schéma de démonstration\nCREATE TABLE clients (id INTEGER PRIMARY KEY, nom TEXT);\n"
                  "CREATE TABLE commandes (id INTEGER, client_id INTEGER REFERENCES clients(id));\n"
                  "CREATE VIEW vue_clients AS SELECT c.nom FROM clients c JOIN commandes o ON o.client_id = c.id;\n"
                  "CREATE INDEX ix_clients_nom ON clients(nom);\n",
}
NOTES = {
    "Projet Alpha.md": "---\nstatut: en cours\ntags: [demo]\n---\n# Projet Alpha\n\nIntroduction générale.\n\n"
                       "## Sécurité des données\n\nLe masquage des données personnelles suit [[Charte RGPD]] ; "
                       "mot-clé zorglubium.\n",
    "Sous/Charte RGPD.md": "# Charte RGPD\n\nRègles de conservation.\n```\n# pas un titre\n```\n",
}


def _ecrire_arbre(racine: Path, fichiers: dict) -> Path:
    for chemin, contenu in fichiers.items():
        cible = racine / chemin
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_text(contenu, encoding="utf-8")
    passe = time.time() - 60  # hors de la fenêtre « récente » de 2 s : le cache date + taille s'applique
    for fichier in racine.rglob("*"):
        if ".git" not in fichier.relative_to(racine).parts:
            os.utime(fichier, (passe, passe))
    return racine


@pytest.fixture()
def depot(tmp_path):
    _ecrire_arbre(tmp_path / "notes", NOTES)
    return _ecrire_arbre(tmp_path / "depot", FICHIERS)


@pytest.fixture()
def sonde_ouverte(depot, tmp_path):
    with sonde.Sonde(depot, tmp_path / "index.sqlite", tmp_path / "notes") as s:
        s.rafraichir()
        yield s


def _appelants(rayon: dict, niveau: int) -> set:
    return {a["appelant"] for a in rayon["niveaux"][niveau]}


# ------------------------------------------------------------------------------------------------ index

def test_index_multi_langages_et_fts5(sonde_ouverte):
    s = sonde_ouverte
    assert s.fts5 and s.nb_fichiers() == len(FICHIERS) and s.nb_fichiers("note") == len(NOTES)
    types = set(s.cx.execute("SELECT qualifie, type FROM symboles").fetchall())
    assert {("noyau.masquer", "fonction"), ("noyau.Moteur", "classe"), ("noyau.Moteur._etape", "methode"),
            ("web/utils.formater", "fonction"), ("web/app.lancer", "fonction"), ("web/modele.Client", "type"),
            ("web/modele.Depot.charger", "methode"), ("sql:clients", "table"), ("sql:vue_clients", "vue")} <= types
    titres = {t for (t,) in s.cx.execute("SELECT titre FROM memoire WHERE origine='note'")}
    assert "Projet Alpha › Sécurité des données" in titres and "Charte RGPD › pas un titre" not in titres


def test_cache_incremental_sha256_sous_15_ms(sonde_ouverte, depot):
    s = sonde_ouverte
    durees = [s.rafraichir()["duree_ms"] for _ in range(7)]
    assert s.rafraichir()["modifies"] == 0 and statistics.median(durees) < 15, durees
    api = depot / "api.py"
    contenu = api.read_text(encoding="utf-8")
    api.write_text(contenu, encoding="utf-8")  # date neuve, même empreinte SHA-256 : rien à ré-analyser
    assert s.rafraichir()["modifies"] == 0
    api.write_text(contenu + "\n\ndef route_c():\n    return masquer('c')\n", encoding="utf-8")
    assert s.rafraichir()["modifies"] == 1 and s.resoudre_cible("route_c")
    (depot / "web" / "app.js").unlink()
    assert s.rafraichir()["supprimes"] == 1 and not s.resoudre_cible("afficher")
    (depot / "nouveau").mkdir()
    (depot / "nouveau" / "outil.py").write_text("def outil():\n    return 1\n", encoding="utf-8")
    assert s.rafraichir()["modifies"] == 1 and s.resoudre_cible("outil")  # dossier neuf vu malgré le cache


# --------------------------------------------------------------------------------------- rayon d'explosion

def test_rayon_explosion_critique_et_tests(sonde_ouverte):
    s = sonde_ouverte
    rayon = s.rayon_explosion(s.resoudre_cible("noyau.masquer")[0])
    assert rayon["criticite"] == "CRITIQUE" and rayon["directs"] == 7 and rayon["tests"] == ["tests/test_noyau.py"]
    assert {"api.route_a", "service_0.traiter_0", "noyau.Moteur.executer"} <= _appelants(rayon, 0)
    assert "api.route_b" in _appelants(rayon, 1)  # via Moteur.executer
    nettoyer = s.rayon_explosion(s.resoudre_cible("_nettoyer")[0])
    assert nettoyer["directs"] == 1 and nettoyer["criticite"] == "MODERE" and nettoyer["tests"]
    assert s.rayon_explosion(s.resoudre_cible("api.route_a")[0])["criticite"] == "FAIBLE"
    assert _appelants(s.rayon_explosion(s.resoudre_cible("_etape")[0]), 0) == {"noyau.Moteur.executer"}
    assert sonde.criticite(0, 0, 0) == "FAIBLE" and sonde.criticite(5, 5, 1) == "CRITIQUE"


def test_js_ts_sql_relations(sonde_ouverte):
    s = sonde_ouverte
    formater = s.rayon_explosion(s.resoudre_cible("formater")[0])
    assert _appelants(formater, 0) == {"web/app.afficher"} and _appelants(formater, 1) == {"web/app.lancer"}
    assert _appelants(s.rayon_explosion(s.resoudre_cible("web/modele.Depot.lire")[0]), 0) == {"web/modele.Depot.charger"}
    clients = s.rayon_explosion(s.resoudre_cible("sql:clients")[0])
    assert {"sql:commandes", "sql:vue_clients", "sql:ix_clients_nom"} <= _appelants(clients, 0)
    assert s.resoudre_cible("web/utils.js")[0]["doc"] == "Formate une valeur pour l'affichage."


def test_code_mort_et_blocs_longs(sonde_ouverte):
    dette = sonde_ouverte.analyser_dette()
    morts = {e["qualifie"] for e in dette["code_mort"]}
    assert "noyau.jamais_appelee" in morts
    assert not {"noyau.masquer", "noyau.Moteur._etape", "web/utils.formater", "tests.test_noyau.test_masquer"} & morts
    assert any(e["qualifie"] == "noyau.long_bloc" and e["lignes"] > 60 for e in dette["blocs_longs"])
    assert "noyau.masquer" in {e["qualifie"] for e in dette["critiques"]}
    assert not dette["critiques_sans_test"] and not dette["erreurs_syntaxe"]


# ------------------------------------------------------------------------------- sous-graphe et benchmark

def test_sous_graphe_impact_budget(depot, tmp_path):
    index = tmp_path / "sg.sqlite"
    texte = sonde.extraire_sous_graphe_impact(depot, "masquer", chemin_index=index)
    assert texte.startswith("# Rayons X · noyau.masquer [CRITIQUE]")
    assert "def masquer(texte: str) -> str" in texte and "» Masque les données personnelles." in texte
    assert "service_0.py:5 service_0.traiter_0 | return noyau.masquer(texte)" in texte
    assert "- tests/test_noyau.py" in texte and "noyau._nettoyer · def _nettoyer(texte)" in texte
    assert sonde.estimer_tokens(texte) <= 1200
    court = sonde.extraire_sous_graphe_impact(depot, "masquer", budget_tokens_max=80, chemin_index=index)
    assert sonde.estimer_tokens(court) <= 80 and "omise(s), budget 80 tokens" in court
    carte = sonde.extraire_sous_graphe_impact(depot, "noyau.py", chemin_index=index)
    assert carte.startswith("# Rayons X · fichier noyau.py") and "masquer [CRITIQUE]" in carte
    assert "Aucun symbole" in sonde.extraire_sous_graphe_impact(depot, "inexistant_xyz", chemin_index=index)


def test_benchmark_gain_tokens_synthetique(sonde_ouverte):
    mesure = sonde_ouverte.mesurer_gain_tokens("masquer")
    assert mesure["fichiers_lus_en_aveugle"] == 8 and mesure["gain_pct"] > 80, mesure


def test_benchmark_gain_tokens_depot_reel(tmp_path):
    """Les 5 fonctions les plus exposées de ce dépôt : sous-graphe contre lecture des fichiers entiers."""
    with sonde.Sonde(RACINE, tmp_path / "reel.sqlite") as s:
        s.rafraichir(inclure_notes=False)
        mesures = [s.mesurer_gain_tokens(r["symbole"]["qualifie"]) for r in s.classement_rayons(limite=5)]
    assert len(mesures) == 5 and all(m["tokens_sous_graphe"] <= 1200 for m in mesures), mesures
    assert statistics.mean(m["gain_pct"] for m in mesures) > 80, mesures


# --------------------------------------------------------------------------------------- mémoire unifiée

def test_recherche_memoire_unifiee(depot, tmp_path):
    options = {"racine": depot, "dossier_notes": tmp_path / "notes", "chemin_index": tmp_path / "r.sqlite"}
    notes = sonde.rechercher_memoire_unifiee("masquage donnees personnelles", **options)
    assert "1. [note] Projet Alpha.md:9 · Projet Alpha › Sécurité des données" in notes  # accents ignorés
    code = sonde.rechercher_memoire_unifiee("masquer", limite=3, **options)
    assert "1. [code] noyau.py:5 · noyau.masquer" in code and len(code.splitlines()) == 4
    assert "«zorglubium»" in sonde.rechercher_memoire_unifiee("zorglubium", **options)
    assert "Requête vide" in sonde.rechercher_memoire_unifiee("le la de", **options)


def test_recherche_sans_fts5(sonde_ouverte):
    sonde_ouverte.fts5 = False
    assert "1. [code] noyau.py:5 · noyau.masquer" in sonde_ouverte.rechercher("masquer", 3)


def test_cli_complete(depot, tmp_path, capsys):
    base = ["--racine", str(depot), "--index", str(tmp_path / "cli.sqlite"), "--notes", str(tmp_path / "notes")]
    assert sonde.main([*base, "--cible", "masquer", "--benchmark"]) == 0
    sortie = capsys.readouterr().out
    assert "[CRITIQUE]" in sortie and json.loads(sortie.strip().splitlines()[-1])["gain_pct"] > 80
    assert sonde.main([*base, "--recherche", "zorglubium"]) == 0 and "zorglubium" in capsys.readouterr().out
    assert sonde.main([*base, "--dette", "--json"]) == 0
    assert "noyau.jamais_appelee" in {e["qualifie"] for e in json.loads(capsys.readouterr().out)["code_mort"]}
    assert sonde.main([*base, "--dette"]) == 0 and "## Code mort probable" in capsys.readouterr().out
    assert sonde.main(base) == 0 and json.loads(capsys.readouterr().out)["modifies"] == 0


def test_syntaxe_invalide_et_index_corrompu(depot, tmp_path):
    (depot / "casse.py").write_text("def oups(:\n    pass\n", encoding="utf-8")
    index = tmp_path / "corrompu.sqlite"
    index.write_bytes(b"pas une base sqlite " * 64)
    with sonde.Sonde(depot, index) as s:
        s.rafraichir(inclure_notes=False)
        assert [e["chemin"] for e in s.analyser_dette()["erreurs_syntaxe"]] == ["casse.py"]


def test_changement_de_racine_purge(depot, tmp_path):
    index, autre = tmp_path / "partage.sqlite", _ecrire_arbre(tmp_path / "autre", {"seul.py": "def seul():\n    return 1\n"})
    with sonde.Sonde(depot, index) as s:
        s.rafraichir(inclure_notes=False)
    with sonde.Sonde(autre, index) as s:
        s.rafraichir(inclure_notes=False)
        assert s.nb_fichiers() == 1 and s.resoudre_cible("masquer") == []


# ------------------------------------------------------------------------------------- pont : détecteurs

@pytest.mark.parametrize("ligne", [
    _faux("cle = '", "AKIA", "Q4ZT7N2M5K8P3R6W", "'"),
    _faux('ANTHROPIC = "', "sk-ant-", "api03-", "a1B2c3D4e5F6g7H8i9J0kLmN", '"'),
    _faux("jeton = ", "ghp_", "a" * 10, "B7c9D2e4F6g8H1j3K5m7N9p2Q4r6S8t0"),
    _faux("-----BEGIN ", "RSA PRIVATE KEY-----"),
    _faux('DATABASE_URL = "postgres://app:', "Zq7vR2pL9x", '@db.interne:5432/prod"'),
    _faux('api_key = "', "f3Kd9", "Lm2Qx7Rt8Vb4Nz", '"'),
    _faux("cle_google = ", "AIza", "SyD4", "9fK2mQ7rT1vB8nW3cE6hJ0lP5sU4yZ2aX"),
])
def test_detection_secrets(ligne):
    trouves = pont.detecter_secrets(ligne)
    assert trouves and all(len(extrait) <= 7 for _, extrait in trouves)  # jamais le secret en entier


@pytest.mark.parametrize("ligne", [
    'api_key = os.environ["API_KEY"]',
    'password = "changeme-changeme"',
    _faux("cle = '", "AKIA", "IOSFODNN7EXAMPLE", "'"),
    'token = "${GITHUB_TOKEN}"',
    'SECRET_ENV = "MON_SECRET_PROD"',
    'url = "https://user:<mot-de-passe>@hote"',
    _faux('api_key = "', "f3Kd9", "Lm2Qx7Rt8Vb4Nz", '"  # usine: ignore-secret'),
    'nom_de_variable = "valeur ordinaire"',
])
def test_pas_de_faux_positif(ligne):
    assert pont.detecter_secrets(ligne) == []


def test_fichiers_sensibles():
    assert all(map(pont.fichier_sensible, (".env", "conf/prod.pem", "deploy/id_rsa", "cles/credentials.json")))
    assert not any(map(pont.fichier_sensible, (".env.example", ".env.prod.example", "docs/cle.md", "id_rsa.pub")))


def test_analyser_diff():
    diff = "\n".join([
        "diff --git a/mod.py b/mod.py", "index 1..2 100644", "--- a/mod.py", "+++ b/mod.py",
        "@@ -1,3 +1,4 @@", " def f():", "-    return 1", "+    return 2", "++++ pas un en-tête", " # fin",
        "diff --git a/img.png b/img.png", "new file mode 100644", "Binary files /dev/null and b/img.png differ",
        "diff --git a/dossier espace/n.md b/dossier espace/n.md", "new file mode 100644", "--- /dev/null",
        "+++ b/dossier espace/n.md\t", "@@ -0,0 +1 @@", "+note", ""])
    fichiers = pont.analyser_diff(diff)
    assert fichiers["mod.py"]["ajouts"] == [(2, "    return 2"), (3, "+++ pas un en-tête")]
    assert fichiers["mod.py"]["lignes"] == ["def f():", "    return 2", "+++ pas un en-tête", "# fin"]
    assert fichiers["img.png"]["binaire"] and fichiers["dossier espace/n.md"]["ajouts"] == [(1, "note")]


def test_commit_significatif_et_version():
    info = {"sujet": "feat(sonde): rayons X (v1.30)", "corps": "", "parents": ["a"], "fichiers": [("a.py", 3, 0)]}
    assert pont.est_significatif(info) and pont.version_commit(info["sujet"]) == "v1.30"
    assert not pont.est_significatif({**info, "sujet": "docs: coquille"})
    assert not pont.est_significatif({**info, "corps": "[skip journal]"})
    assert not pont.est_significatif({**info, "fichiers": [("Journal-Ingenieur/2026-12-21.md", 90, 0)]})
    assert pont.est_significatif({**info, "sujet": "docs: refonte", "fichiers": [("a.md", 50, 0)]})


# ---------------------------------------------------------------------------------- pont : dépôts réels

NOYAU_GIT = "def calculer(x):\n    return x * 2\n\n\ndef isolee(x):\n    return x + 1\n"


def _git(depot: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_AUTHOR_NAME="Essai", GIT_AUTHOR_EMAIL="essai@example.invalid",
               GIT_COMMITTER_NAME="Essai", GIT_COMMITTER_EMAIL="essai@example.invalid")
    return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args], cwd=depot,
                          env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", check=check)


@pytest.fixture()
def depot_git(tmp_path):
    if GIT is None:
        pytest.skip("git absent")
    racine = _ecrire_arbre(tmp_path / "DepotDemo", {
        "noyau.py": NOYAU_GIT,
        **{f"client_{i}.py": f"from noyau import calculer\n\n\ndef usage_{i}():\n    return calculer({i})\n"
           for i in range(5)}})
    _git(racine, "init", "-q")
    _git(racine, "add", "-A")
    _git(racine, "commit", "-q", "--no-verify", "-m", "init")
    return racine


@pytest.fixture()
def cerveau(tmp_path):
    return _ecrire_arbre(tmp_path / "Cerveau", {
        "Roadmap-Ingenieur-IA.md": "---\nstatut: en cours\n---\n\n# Roadmap\n- [x] Étape 40 (v1.29) : banc.\n"
                                   "- [ ] Étape 41 (v1.30) — Sonde « Rayons X ».\n- [ ] Étape 42 (v1.31) — Auto-réparation.\n",
        "Architecture/00-Index-Ecosysteme-GNJ.md": "---\nstatut: à jour\ndate: 2026-12-20\n---\n\n# Index\n\n## Piliers\n"
                                                   "- [[01-DepotDemo]] : démo, 40 étapes livrées (v1.0 → v1.29).\n\n"
                                                   "## Liens\n- [[Roadmap-Ingenieur-IA]]\n",
        "Architecture/01-DepotDemo.md": "# Dépôt démo\n"})


def _pre_commit(depot: Path, index: Path) -> tuple:
    code, problemes, duree = pont.executer_pre_commit(str(depot), index)
    return code, " | ".join(problemes), duree


def test_pre_commit_bloque_secret_syntaxe_et_critique(depot_git, tmp_path):
    index = tmp_path / "pc.sqlite"
    (depot_git / "config.py").write_text(_faux("CLE = '", "AKIA", "Q4ZT7N2M5K8P3R6W", "'\n"), encoding="utf-8")
    (depot_git / ".env").write_text("A=1\n", encoding="utf-8")
    _git(depot_git, "add", "config.py", ".env")
    code, texte, _ = _pre_commit(depot_git, index)
    assert code == 1 and "config.py:1 : clé AWS" in texte and ".env : fichier sensible" in texte
    assert "Q4ZT7N2M5K8P3R6W" not in texte
    _git(depot_git, "rm", "-q", "--cached", "config.py", ".env")
    (depot_git / "casse.py").write_text("def oups(:\n    pass\n", encoding="utf-8")
    _git(depot_git, "add", "casse.py")
    code, texte, _ = _pre_commit(depot_git, index)
    assert code == 1 and "syntaxe  casse.py:1" in texte
    _git(depot_git, "rm", "-q", "--cached", "casse.py")
    noyau = depot_git / "noyau.py"
    noyau.write_text(NOYAU_GIT.replace("x * 2", "x * 3"), encoding="utf-8")
    _git(depot_git, "add", "noyau.py")
    code, texte, _ = _pre_commit(depot_git, index)
    assert code == 1 and "noyau.calculer est CRITIQUE (5 appelants directs" in texte
    _ecrire_arbre(depot_git, {"tests/test_noyau.py": "from noyau import calculer\n\n\ndef test_calculer():\n"
                                                     "    assert calculer(2) == 6\n"})
    _git(depot_git, "add", "tests/test_noyau.py")
    assert _pre_commit(depot_git, index)[0] == 0


def test_pre_commit_accepte_modif_faible_et_rapide(depot_git, tmp_path):
    index = tmp_path / "pc.sqlite"
    (depot_git / "noyau.py").write_text(NOYAU_GIT.replace("x + 1", "x + 2"), encoding="utf-8")
    _git(depot_git, "add", "noyau.py")
    assert _pre_commit(depot_git, index)[0] == 0  # isolee est FAIBLE
    _git(depot_git, "reset", "-q")
    (depot_git / "NOTES.md").write_text("# Notes\n", encoding="utf-8")
    _git(depot_git, "add", "NOTES.md")
    durees = [_pre_commit(depot_git, index)[2] for _ in range(3)]
    assert min(durees) < 100, durees


def test_hooks_reels_bloquent_puis_journalisent(depot_git, cerveau):
    rapport = pont.installer_hooks([str(depot_git)], cerveau=str(cerveau))[0]
    assert rapport["statut"] == "installé" and rapport["index"]["fichiers"] == 6
    (depot_git / "config.py").write_text(_faux("CLE = '", "AKIA", "Q4ZT7N2M5K8P3R6W", "'\n"), encoding="utf-8")
    _git(depot_git, "add", "config.py")
    refus = _git(depot_git, "commit", "-m", "feat: configuration", check=False)
    assert refus.returncode != 0 and "clé AWS" in refus.stderr
    _git(depot_git, "rm", "-q", "--cached", "config.py")
    (depot_git / "module_neuf.py").write_text("def nouvelle(x):\n    return x\n", encoding="utf-8")
    _git(depot_git, "add", "module_neuf.py")
    commit = _git(depot_git, "commit", "-q", "-m", "feat(sonde): sonde rayons X (v1.30)", check=False)
    assert commit.returncode == 0, commit.stderr
    assert ".usine_index" not in _git(depot_git, "status", "--porcelain").stdout  # index local exclu
    journal = next((cerveau / "Journal-Ingenieur").glob("*.md")).read_text(encoding="utf-8")
    assert "· [[01-DepotDemo|DepotDemo]] · v1.30" in journal and "[[Radar-Dette-Technique]]" in journal
    roadmap = (cerveau / "Roadmap-Ingenieur-IA.md").read_text(encoding="utf-8")
    assert "- [x] Étape 41 (v1.30)" in roadmap and "- [ ] Étape 42 (v1.31)" in roadmap
    index = (cerveau / "Architecture" / "00-Index-Ecosysteme-GNJ.md").read_text(encoding="utf-8")
    assert "41 étapes livrées (v1.0 → v1.30)" in index and "| DepotDemo | v1.30 |" in index
    radar = (cerveau / "Radar-Dette-Technique.md").read_text(encoding="utf-8")
    assert "<!-- radar:DepotDemo:debut -->" in radar and "noyau.calculer" in radar


def test_post_commit_filtre_et_idempotent(depot_git, cerveau):
    (depot_git / "LISEZMOI.md").write_text("coquille\n", encoding="utf-8")
    _git(depot_git, "add", "LISEZMOI.md")
    _git(depot_git, "commit", "-q", "-m", "docs: coquille")
    assert pont.executer_post_commit(str(depot_git), str(cerveau))["statut"] == "ignore"
    (depot_git / "module_neuf.py").write_text("def nouvelle(x):\n    return x\n", encoding="utf-8")
    _git(depot_git, "add", "module_neuf.py")
    _git(depot_git, "commit", "-q", "-m", "feat(sonde): ajout (v1.30)")
    moment = datetime(2026, 12, 21, 14, 32)
    premier = pont.executer_post_commit(str(depot_git), str(cerveau), moment)
    second = pont.executer_post_commit(str(depot_git), str(cerveau), moment)
    assert premier["statut"] == "journalise" and len(premier["roadmap"]) == 1 and second["statut"] == "deja_journalise"
    journal = (cerveau / "Journal-Ingenieur" / "2026-12-21.md").read_text(encoding="utf-8")
    assert journal.count("<!-- commit:") == 1 and "## 14:32 · [[01-DepotDemo|DepotDemo]] · v1.30" in journal
    assert (cerveau / "Roadmap-Ingenieur-IA.md").read_text(encoding="utf-8").count("Validée automatiquement") == 1
    assert (cerveau / "Radar-Dette-Technique.md").read_text(encoding="utf-8").count("radar:DepotDemo:debut") == 1
    index = (cerveau / "Architecture" / "00-Index-Ecosysteme-GNJ.md").read_text(encoding="utf-8")
    assert index.count("| DepotDemo |") == 1 and "date: 2026-12-21" in index


def test_installer_desinstaller_hooks(depot_git, cerveau):
    hooks = depot_git / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit").write_text("#!/bin/sh\necho perso\n", encoding="utf-8")
    options = ["--depots", str(depot_git), "--cerveau", str(cerveau), "--sans-prechauffage"]
    assert pont.main(["--installer-hooks", *options]) == 0 and pont.main(["--installer-hooks", *options]) == 0
    contenu = (hooks / "pre-commit").read_text(encoding="utf-8")
    assert pont.MARQUEUR_HOOK in contenu and contenu.rstrip().endswith("--pre-commit")
    assert (hooks / "pre-commit.avant-usine").read_text(encoding="utf-8") == "#!/bin/sh\necho perso\n"
    assert "--cerveau" in (hooks / "post-commit").read_text(encoding="utf-8")
    exclusions = (depot_git / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert exclusions.count(pont.MOTIF_EXCLUSION) == 1
    assert pont.main(["--desinstaller-hooks", "--depots", str(depot_git)]) == 0
    assert (hooks / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho perso\n"
    assert not (hooks / "post-commit").exists()
    assert pont.main(["--installer-hooks", "--depots", str(depot_git / "absent"), "--sans-prechauffage"]) == 1
