"""Tests du banc d'essai reproductible et de l'article de synthèse (étape 40, v1.29) : exécution reproductible,
schéma du JSON, cohérence des percentiles, hors-ligne strict, CLI, packaging et lien article <-> chiffres mesurés."""
import json
import re
import socket
import sys
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

pytest.importorskip("z3")

import bench_architecture_complete as bench  # noqa: E402

ARTICLE = DEPOT / "docs" / "ARTICLE_SYNTHESE_ARCHITECTURE.md"
RESUME_BENCH = DEPOT / "docs" / "BENCHMARK_REPRODUCTIBLE.md"
CHAMPS_OPERATION = {"n", "succes", "taux_succes", "p50_ms", "p95_ms", "p99_ms", "moyenne_ms", "min_ms", "max_ms",
                    "debit_ops_s", "memoire_pic_python_kio"}
OPERATIONS_ATTENDUES = {
    "garde_fous": {"masquer_pii", "detecter_injection", "pipeline_complet"},
    "cache_semantique": {"trouver_hit", "trouver_miss", "ajouter"},
    "memoire_procedurale": {"executer_skill", "distiller_skill_ast"},
    "gbnf": {"generer_repli_valide_1er_essai", "rejeter_injection_sql"},
    "z3": {"prouver_rbac_unsat", "prouver_risque_20_positions", "contre_exemple_rbac_affaibli",
           "controle_pre_execution", "controle_pre_execution_avec_risque"},
    "audit_ai_act": {"enregistrer_decision", "verifier_chaine_complete"},
}


@pytest.fixture(scope="module")
def rapport():
    return bench.executer_banc(iterations=5)


def _operations(rapport):
    for maillon, ops in rapport["mesures"]["maillons"].items():
        for nom, valeurs in ops.items():
            yield maillon, nom, valeurs


# --------------------------------------------------------------------------- schéma du rapport

def test_schema_du_rapport(rapport):
    assert set(rapport) == {"schema", "version", "banc", "empreinte_deterministe", "deterministe", "mesures"}
    assert (rapport["schema"], rapport["version"], rapport["banc"]) == (1, "1.29", "bench_architecture_complete")
    assert re.fullmatch(r"[0-9a-f]{64}", rapport["empreinte_deterministe"])
    d = rapport["deterministe"]
    assert set(d) == {"iterations", "graine", "tentatives_reseau", "maillons", "controles_ok", "tous_controles_ok"}
    assert set(d["maillons"]) == set(bench.MAILLONS) == set(d["controles_ok"]) == set(OPERATIONS_ATTENDUES)
    m = rapport["mesures"]
    assert set(m) == {"environnement", "duree_totale_s", "rss_pic_cumule_mo", "maillons"}
    assert {"python", "systeme", "machine", "z3", "numpy", "cpu_logiques"} <= set(m["environnement"])
    assert set(m["rss_pic_cumule_mo"]) == set(bench.MAILLONS)
    json.dumps(rapport)  # entièrement sérialisable


def test_chaque_maillon_et_chaque_operation_est_mesure(rapport):
    for maillon, attendues in OPERATIONS_ATTENDUES.items():
        mesurees = rapport["mesures"]["maillons"][maillon]
        assert set(mesurees) == attendues, maillon
        for nom, valeurs in mesurees.items():
            assert set(valeurs) == CHAMPS_OPERATION, (maillon, nom)


def test_percentiles_coherents_et_valeurs_physiques(rapport):
    vues = 0
    for maillon, nom, v in _operations(rapport):
        vues += 1
        assert 0 <= v["min_ms"] <= v["p50_ms"] <= v["p95_ms"] <= v["p99_ms"] <= v["max_ms"], (maillon, nom)
        assert v["min_ms"] <= v["moyenne_ms"] <= v["max_ms"], (maillon, nom)
        assert v["debit_ops_s"] > 0 and v["memoire_pic_python_kio"] >= 0 and v["n"] >= 1
        assert 0 <= v["succes"] <= v["n"] and v["taux_succes"] == round(v["succes"] / v["n"], 4)
    assert vues == sum(len(o) for o in OPERATIONS_ATTENDUES.values())


def test_tous_les_maillons_reussissent(rapport):
    d = rapport["deterministe"]
    assert d["tous_controles_ok"] is True and all(d["controles_ok"].values())
    assert all(v["taux_succes"] == 1.0 for _, _, v in _operations(rapport))
    assert rapport["empreinte_deterministe"] == bench.hashlib.sha256(
        bench._canonique(d).encode("utf-8")).hexdigest()


def test_verdicts_metier_des_maillons(rapport):
    m = rapport["deterministe"]["maillons"]
    assert m["cache_semantique"]["fuites_inter_locataires"] == 0
    assert m["cache_semantique"]["faux_positif_discriminant_numerique"] is False
    assert m["memoire_procedurale"]["appels_llm_pendant_les_rejeux"] == 0
    assert m["gbnf"]["taux_validite_1er_essai"] == 1.0 and m["gbnf"]["reessais"] == 0
    assert m["gbnf"]["injections_sql_rejetees"] == m["gbnf"]["injections_sql_testees"] > 0
    z = m["z3"]
    assert z["rbac_reference"] == {"verdict": "PROUVE_SUR", "smt": ["unsat"] * 3}
    assert z["rbac_affaibli"]["verdict"] == "CONTRE_EXEMPLE_DETECTE"
    assert z["rbac_affaibli"]["invariants_violes"] == ["cloisonnement_multi_locataires"]
    assert z["risque_depassement"]["exposition_exacte"] == "15001/100000"  # rationnel exact, pas un flottant
    a = m["audit_ai_act"]
    assert a["chaine_valide"] and a["falsification_detectee"] and a["suppression_detectee"]


# --------------------------------------------------------------------------- reproductibilité et hors-ligne

def test_bloc_deterministe_identique_d_un_run_a_l_autre(rapport):
    second = bench.executer_banc(iterations=5)
    assert second["empreinte_deterministe"] == rapport["empreinte_deterministe"]
    assert bench._canonique(second["deterministe"]) == bench._canonique(rapport["deterministe"])


def test_l_empreinte_depend_des_parametres(rapport):
    assert bench.executer_banc(iterations=3)["empreinte_deterministe"] != rapport["empreinte_deterministe"]


def test_banc_entierement_hors_ligne(rapport):
    assert rapport["deterministe"]["tentatives_reseau"] == 0
    avant = socket.socket.connect
    with bench.reseau_interdit() as tentatives:
        with pytest.raises(OSError, match="réseau interdit"):
            socket.socket().connect(("127.0.0.1", 9))
        assert tentatives["n"] == 1
    assert socket.socket.connect is avant  # le verrou réseau est toujours levé, même après un banc complet


@pytest.mark.parametrize("valeur", [0, -1, True, 1.5, "10", bench.ITERATIONS_MAX + 1])
def test_iterations_invalides_refusees(valeur):
    with pytest.raises(ValueError, match="iterations"):
        bench.executer_banc(iterations=valeur)


def test_percentile_au_rang_le_plus_proche():
    serie = [float(i) for i in range(1, 101)]
    assert (bench.percentile(serie, 50), bench.percentile(serie, 95), bench.percentile(serie, 99)) == (50.0, 95.0, 99.0)
    assert bench.percentile([7.0], 99) == 7.0 and bench.percentile([], 50) == 0.0
    assert bench.percentile([1.0, 2.0], 50) == 1.0 and bench.percentile([1.0, 2.0], 95) == 2.0


# --------------------------------------------------------------------------- ligne de commande

def test_cli_ecrit_json_deterministe_et_markdown(tmp_path, capsys):
    sortie, resume = tmp_path / "sous" / "rapport.json", tmp_path / "resume.md"
    assert bench.principal(["--iterations", "3", "--sortie", str(sortie), "--markdown", str(resume)]) == 0
    texte = sortie.read_text(encoding="utf-8")
    rapport = json.loads(texte)
    assert texte == bench._canonique(rapport) and "\r" not in texte  # clés triées, indentation fixe, LF
    console = capsys.readouterr().out
    for titre in bench.TITRES.values():
        assert titre in console
    assert "P50 ms" in console and "P95 ms" in console and "P99 ms" in console and "ops/s" in console
    assert rapport["empreinte_deterministe"] in console
    md = resume.read_text(encoding="utf-8")
    assert md.startswith("# Banc d'essai reproductible") and rapport["empreinte_deterministe"] in md
    assert f"python bench_architecture_complete.py --iterations 3" in md
    assert sum(1 for ligne in md.splitlines() if ligne.startswith("| ") and "`" in ligne) == 17


def test_cli_markdown_desactivable_et_parametres_refuses(tmp_path):
    sortie = tmp_path / "r.json"
    assert bench.principal(["--iterations", "1", "--sortie", str(sortie), "--markdown", ""]) == 0
    assert [p.name for p in tmp_path.iterdir()] == ["r.json"]
    with pytest.raises(SystemExit) as sortie_erreur:
        bench.principal(["--iterations", "0", "--sortie", str(tmp_path / "x.json")])
    assert sortie_erreur.value.code == 2 and not (tmp_path / "x.json").exists()


def test_le_banc_ne_laisse_pas_de_dossier_temporaire(tmp_path, monkeypatch):
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    bench.executer_banc(iterations=1)
    assert [p for p in tmp_path.iterdir() if p.name.startswith("bench_v1_29_")] == []


# --------------------------------------------------------------------------- packaging, README et article

def test_packaging_dockerfile_ci_et_readme():
    assert "bench_architecture_complete.py" in (DEPOT / "Dockerfile").read_text(encoding="utf-8")
    ci = (DEPOT / ".github" / "workflows" / "ci-ia.yml").read_text(encoding="utf-8")
    assert "bench_architecture_complete.py --iterations 5" in ci and "tests/test_bench_architecture_complete.py" in ci
    readme = (DEPOT / "README.md").read_text(encoding="utf-8")
    assert "40/40" in readme and "v1.29" in readme
    assert "python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json" in readme


def _article() -> str:
    assert ARTICLE.is_file(), "docs/ARTICLE_SYNTHESE_ARCHITECTURE.md manquant"
    return ARTICLE.read_text(encoding="utf-8")


def test_article_present_structure_et_longueur():
    texte = _article()
    assert texte.startswith("# De la Recherche Vectorielle aux Systèmes Neuro-Symboliques Prouvés")
    assert "Architecture d'un Agent IA Souverain, FinOps et Conforme à l'AI Act" in texte.splitlines()[0]
    assert re.search(r"^## Executive summary", texte, re.M)  # résumé exécutif en anglais
    mots = len(re.findall(r"\w+", re.sub(r"```.*?```", "", texte, flags=re.S)))
    assert 1500 <= mots <= 3000, mots
    for section in ("Méthode", "Limites", "Reproduire"):
        assert re.search(rf"^##+ .*{section}", texte, re.M), section
    assert "python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json" in texte


def test_article_couvre_les_versions_et_les_six_maillons():
    texte = _article()
    for version in ("v1.0", "v1.10", "v1.21", "v1.23", "v1.24", "v1.26", "v1.27", "v1.28", "v1.29"):
        assert version in texte, version
    for ancre in ("RGPD", "cache sémantique", "mémoire procédurale", "GBNF", "Z3", "SHA-256", "AI Act"):
        assert re.search(ancre, texte, re.I), ancre


def test_chiffres_de_l_article_viennent_du_resume_mesure():
    """Les P50 des opérations clés cités dans l'article doivent être ceux du résumé généré par le banc."""
    assert RESUME_BENCH.is_file(), "docs/BENCHMARK_REPRODUCTIBLE.md manquant"
    resume, texte = RESUME_BENCH.read_text(encoding="utf-8"), _article()
    p50 = {}
    for ligne in resume.splitlines():
        cellules = [c.strip() for c in ligne.strip("|").split("|")]
        if len(cellules) == 8 and cellules[1].startswith("`"):
            p50[cellules[1].strip("`")] = cellules[2]
    assert set(p50) == {op for ops in OPERATIONS_ATTENDUES.values() for op in ops}
    empreinte = re.search(r"Empreinte du bloc déterministe : `([0-9a-f]{64})`", resume).group(1)
    assert empreinte in texte and empreinte[:16] in texte
    for operation in ("prouver_rbac_unsat", "controle_pre_execution", "controle_pre_execution_avec_risque",
                      "trouver_hit", "trouver_miss", "executer_skill", "pipeline_complet",
                      "generer_repli_valide_1er_essai", "enregistrer_decision", "verifier_chaine_complete"):
        valeur = p50[operation].replace(".", ",")
        assert valeur in texte or p50[operation] in texte, f"P50 de {operation} ({p50[operation]}) absent de l'article"


def test_resume_markdown_genere_est_complet():
    resume = RESUME_BENCH.read_text(encoding="utf-8")
    assert "Contrôles de correction : **6/6**" in resume and "tentatives réseau : **0**" in resume
    for titre in bench.TITRES.values():
        assert titre in resume
    assert "Lecture honnête" in resume and "synthétiques" in resume
