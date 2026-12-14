"""Garde du Jardin (v1.19) : ronde santé et sécurité. Sans modèle ni réseau."""
import json
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cli_produit
import sentinelle_jardin as sj
from mycelium import ReseauMycelium, SporeTelemetrie


@pytest.fixture
def racine(tmp_path):
    dossier = tmp_path / "projet"
    dossier.mkdir()
    for module in sj.MODULES_CRITIQUES:
        (dossier / f"{module}.py").write_text("x = 1\n", encoding="utf-8")
    return dossier


@pytest.fixture
def logs(tmp_path):
    dossier = tmp_path / "logs"
    dossier.mkdir()
    return dossier


def garde(racine, logs, reseau=None):
    return sj.GardeDuJardin(reseau or ReseauMycelium(False), logs, racine)


def ecrire(logs, *evenements, age=timedelta()):
    instant = (datetime.now(UTC) - age).isoformat()
    with (logs / "traces_rag.jsonl").open("a", encoding="utf-8") as f:
        f.writelines(json.dumps({"horodatage": instant, **e}) + "\n" for e in evenements)


def injection(n):
    return [{"type": "securite", "alertes": [{"type": "injection_requete"}]}] * n


def requetes(total, abstentions):
    return [{"type": "requete", "abstention": i < abstentions} for i in range(total)]


def en_carence(organe="recherche", valeur=1.0):
    reseau = ReseauMycelium(False)
    for _ in range(10):
        reseau.emettre_spore(SporeTelemetrie(organe=organe, metrique="erreur", valeur=valeur))
    return reseau


def test_ronde_nominale_saine(racine, logs):
    rapport = garde(racine, logs).executer_ronde()
    assert (rapport.statut_global, rapport.score_global, rapport.alertes) == ("sain", 100, [])
    assert rapport.metriques_resume["modules_presents"] == 5


def test_module_critique_absent(racine, logs):
    (racine / "securite.py").unlink()
    rapport = garde(racine, logs).executer_ronde()
    assert rapport.statut_global == "alerte"
    assert "securite.py" in rapport.alertes[0].message


def test_carence_mycelium_critique(racine, logs):
    rapport = garde(racine, logs, en_carence()).executer_ronde()
    assert rapport.statut_global == "alerte"
    assert rapport.score_global == 60
    assert rapport.metriques_resume["organes_en_carence"] == 1


def test_vigilance_mycelium_avertissement(racine, logs):
    rapport = garde(racine, logs, en_carence(valeur=0.1)).executer_ronde()
    assert rapport.statut_global == "vigilance"
    assert rapport.alertes[0].severite == "avertissement"


@pytest.mark.parametrize("nombre, statut", [(4, "sain"), (5, "vigilance"), (20, "alerte")])
def test_pic_injections(racine, logs, nombre, statut):
    ecrire(logs, *injection(nombre))
    assert garde(racine, logs).executer_ronde().statut_global == statut


@pytest.mark.parametrize("total, abstentions, statut", [(10, 5, "vigilance"), (10, 4, "sain"), (9, 9, "sain")])
def test_taux_abstention(racine, logs, total, abstentions, statut):
    ecrire(logs, *requetes(total, abstentions))
    assert garde(racine, logs).executer_ronde().statut_global == statut


def test_evenements_anciens_et_lignes_corrompues_ignores(racine, logs):
    ecrire(logs, *injection(50), age=timedelta(days=3))
    with (logs / "traces_rag.jsonl").open("a", encoding="utf-8") as f:
        f.write('pas du json\n[1]\n"texte"\n{"horodatage": 5}\n')
    rapport = garde(racine, logs).executer_ronde()
    assert rapport.statut_global == "sain"
    assert rapport.metriques_resume["alertes_injection_24h"] == 0


def test_fenetre_couvre_gros_journal_et_archives(racine, logs):
    ecrire(logs, *injection(3))
    ecrire(logs, *requetes(6000, 0))  # repousse les alertes à plus de 512 Kio de la fin
    (logs / "traces_rag.jsonl").rename(logs / "traces_rag.jsonl.1")
    ecrire(logs, *injection(2))
    _, mesures = garde(racine, logs).inspecter_journaux_soc()
    assert mesures["alertes_injection_24h"] == 5


def test_lecture_partielle_signalee(racine, logs, monkeypatch):
    monkeypatch.setattr(sj, "LECTURE_MAX", 100)
    ecrire(logs, *requetes(20, 0))
    alertes, _ = garde(racine, logs).inspecter_journaux_soc()
    assert "en partie" in alertes[0].message


def test_stockage_excessif(racine, logs, monkeypatch):
    monkeypatch.setattr(sj, "STOCKAGE_AVERTISSEMENT", 10)
    (logs / "traces_rag.jsonl.1").write_bytes(b"x" * 100)
    alertes, _ = garde(racine, logs).inspecter_journaux_soc()
    assert [a.categorie for a in alertes] == ["stockage"]


def test_dossier_logs_absent(racine, tmp_path):
    rapport = garde(racine, tmp_path / "inexistant").executer_ronde()
    assert rapport.statut_global == "sain"


def test_aucune_fuite_des_journaux(racine, logs):
    secret, courriel = "sk-ant-api03-" + "A1b2C3d4" * 5, "jean.dupont@example.com"
    ecrire(logs, *[{"type": "securite", "alertes": [{"extrait": secret}], "question": courriel,
                    "origine": courriel}] * 25)
    texte = garde(racine, logs).executer_ronde().model_dump_json()
    assert secret not in texte
    assert courriel not in texte


def test_alerte_masque_les_donnees_personnelles():
    alerte = sj.AlerteSentinelle(categorie="securite", severite="info",
                                 message="Fichier jean.dupont@example.com.key", remediation="x")
    assert "jean.dupont@example.com" not in alerte.message


def test_inspection_en_panne_signalee(racine, logs):
    class Casse(ReseauMycelium):
        def calculer_nourrissage_selectif(self):
            raise RuntimeError("jean.dupont@example.com")

    rapport = garde(racine, logs, Casse(False)).executer_ronde()
    assert rapport.statut_global == "vigilance"
    assert "RuntimeError" in rapport.alertes[0].message
    assert "jean.dupont" not in rapport.model_dump_json()


@pytest.mark.skipif(not shutil.which("git"), reason="git absent")
def test_fichiers_sensibles_suivis_ou_non_ignores(racine, logs):
    def git(*arguments):
        subprocess.run(["git", "-C", str(racine), *arguments], check=True, capture_output=True)

    git("init", "-q")
    (racine / ".env").write_text("A=1", encoding="utf-8")
    (racine / ".env.example").write_text("A=", encoding="utf-8")
    git("add", "-f", ".env", ".env.example")
    (racine / "cle.pem").write_text("x", encoding="utf-8")
    alertes = garde(racine, logs)._inspecter_git()
    assert sorted((a.severite, a.message.rsplit(" ", 1)[-1]) for a in alertes) == [
        ("avertissement", "cle.pem"), ("critique", ".env")]


def test_latence_sous_100_ms(racine, logs):
    ecrire(logs, *requetes(2000, 100))
    ronde = garde(racine, logs, en_carence())
    mesures = []
    for _ in range(7):
        debut = time.perf_counter()
        ronde.executer_ronde()
        mesures.append(time.perf_counter() - debut)
    assert sorted(mesures)[3] < 0.1  # médiane : insensible aux à-coups de la machine


@pytest.mark.parametrize("reseau, code", [(None, 0), ("carence", 2)])
def test_cli_code_de_sortie(racine, logs, capsys, reseau, code):
    ronde = garde(racine, logs, en_carence() if reseau else None)
    assert cli_produit.main(["sentinelle", "--json"], garde=ronde) == code
    assert json.loads(capsys.readouterr().out)["statut_global"] == ("alerte" if code else "sain")


def test_cli_texte(racine, logs, capsys):
    assert cli_produit.main(["sentinelle"], garde=garde(racine, logs)) == 0
    assert "sain" in capsys.readouterr().out


def test_outil_mcp(monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    monkeypatch.setattr(serveur_mcp, "_mycelium", ReseauMycelium(False))
    rapport = serveur_mcp.executer_ronde_sentinelle()
    assert rapport["statut_global"] in ("sain", "vigilance", "alerte")
    assert 0 <= rapport["score_global"] <= 100
    json.dumps(rapport)
