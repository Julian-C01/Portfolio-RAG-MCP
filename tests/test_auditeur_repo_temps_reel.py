"""Étape 94 : scan d'un dépôt réel, correctifs certifiés en bac à sable, écriture seulement sur ordre."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from src import auditeur_repo_temps_reel as art
from src import bac_sable_outils_agent as bso
from src import noyau_rust_hybride as noyau
from src import reacteur_souverain_unifie as rsu

CLE = "sk-" + "Zq7xWv2nBt5yLp9kMd3R"
VULNERABLE = '''"""Module d'essai vulnérable."""
from __future__ import annotations

import subprocess

LIMITE = 3


def lire(texte):
    return eval(texte)


def lister():
    return subprocess.run("git status --short", shell=True, check=False)


def ouvrir(chemin):
    try:
        return open(chemin).read()
    except:
        return None


def fermer(flux):
    try:
        flux.close()
    except:
        flux.abandon = True
        raise


class Journal:
    def noter(self, message):
        self.dernier = message

    def _vider(self):
        self.dernier = ""
'''


@pytest.fixture
def depot(tmp_path):
    racine = tmp_path / "depot"
    (racine / "paquet").mkdir(parents=True)
    (racine / "paquet" / "faible.py").write_bytes(VULNERABLE.encode())
    (racine / "paquet" / "sain.py").write_bytes(b"def doubler(x: int) -> int:\n    return 2 * x\n")
    return racine


@pytest.fixture
def auditeur(depot, tmp_path):
    return art.AuditeurRepoTempsReel(depot, chemin_index=tmp_path / "index.sqlite")


FAIBLE = "paquet/faible.py"


def constat(auditeur, regle, rang=0):
    return [c for c in auditeur.scanner_depot().constats if c["regle"] == regle][rang]


def ecrire(depot, texte, nom="cas.py"):
    (depot / nom).write_bytes(texte if isinstance(texte, bytes) else texte.encode())
    return nom


def corriger(auditeur, nom, regle, rang=0):
    """Le correctif d'un constat du fichier, et son texte ; le dépôt ne doit pas avoir bougé."""
    avant = bso.empreinte_arborescence(auditeur.racine)
    vise = [c for c in auditeur.scanner_depot().constats if c["fichier"] == nom and c["regle"] == regle][rang]
    rendu = auditeur.generer_et_certifier_correctif(Path(nom), vise)
    assert bso.empreinte_arborescence(auditeur.racine) == avant and not rendu.transaction
    return rendu


# --- Dépôt réel ---------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def lot_reel(tmp_path_factory):
    auditeur = art.AuditeurRepoTempsReel(RACINE / "src", chemin_index=tmp_path_factory.mktemp("i") / "index.sqlite")
    empreintes = {f["chemin"]: f["sha256"] for f in auditeur.scanner_depot().inventaire}
    return empreintes, auditeur, auditeur.auditer_et_reparer_lot(RACINE / "src")


def test_scan_reel_en_moins_de_deux_secondes():
    auditeur = art.AuditeurRepoTempsReel()
    scans = [auditeur.scanner_depot(RACINE / "src") for _ in range(3)]
    assert min(s.duree_ms for s in scans) < 2_000
    assert {"auditeur_repo_temps_reel.py", "noyau_rust_hybride.py"} <= {f["chemin"] for f in scans[0].inventaire}
    assert scans[0].constats == scans[1].constats and scans[0].empreinte == scans[1].empreinte


def test_lot_reel_lecture_seule_par_defaut(lot_reel):
    empreintes, auditeur, rapport = lot_reel
    assert rapport.mode == "LECTURE_SEULE" and rapport.transactions == []
    assert {f["chemin"]: f["sha256"] for f in auditeur.scanner_depot().inventaire} == empreintes
    assert not (RACINE / "src.transactions").exists() and not (RACINE / "src" / ".usine_index.sqlite").exists()


def test_lot_reel_correctifs_tous_prouves(lot_reel):
    _, _, rapport = lot_reel
    assert rapport.correctifs and not rapport.rejets
    for correctif in rapport.correctifs:
        assert correctif.preuve["enonces"] == dict.fromkeys(art.ENONCES, rsu.PROUVE)
        assert correctif.risque_apres < correctif.risque_avant
        compile(correctif.contenu, correctif.fichier, "exec")
    assert rapport.sante_projetee > rapport.sante_avant == rapport.sante_apres


def test_lot_reel_constats_tries(lot_reel):
    rangs = [art.GRAVITES.index(c["gravite"]) for c in lot_reel[2].constats]
    assert rangs == sorted(rangs) and {"criticite", "sha256", "fichier"} <= set(lot_reel[2].constats[0])


def test_complexite_identique_a_celle_du_reacteur():
    octets = (RACINE / "src/reacteur_souverain_unifie.py").read_bytes()
    attendues = sorted(n for f in ast.walk(ast.parse(octets)) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                       if (n := rsu.complexite(f)) > 5)
    lues = [int(c["detail"].split()[1].rstrip(",")) for c in art.analyser_source(octets, seuil=5)
            if c["regle"] == "COMPLEXITE"]
    assert sorted(lues) == attendues and len(lues) > 20


# --- Détection ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("nom", ["conf.py", "notes.md", "conf.yml"])
def test_secret_detecte_situe_et_jamais_recopie(depot, auditeur, nom):
    ecrire(depot, f'# en-tête accentué\ncle = "{CLE}"\n', nom)
    trouve = constat(auditeur, "SECRET")
    assert (trouve["gravite"], trouve["fichier"], trouve["ligne"], trouve["detail"]) == ("CRITIQUE", nom, 2, "cle_api")
    assert CLE not in json.dumps(auditeur.auditer_et_reparer_lot().vers_dict())


def test_secret_identique_avec_le_repli_python(depot, monkeypatch):
    octets = f'x = "{CLE}"\nmail = "jean.dupont@exemple.fr"\n'.encode()
    attendus = art.analyser_source(octets)
    monkeypatch.setattr(noyau, "nemea_shield", noyau.charger_noyaux(noyau.PYTHON).nemea_shield)
    assert art.analyser_source(octets) == attendus
    assert {c["regle"] for c in attendus} == {"SECRET", "DONNEE_PERSONNELLE"}


@pytest.mark.parametrize(("code", "regle", "gravite"), [
    ("try:\n    x = 1\nexcept:\n    pass\n", "EXCEPT_NU", "ELEVEE"),
    ("try:\n    x = 1\nexcept:\n    x = 2\n    raise\n", "EXCEPT_NU", "FAIBLE"),
    ("import subprocess\nc = 'a'\nsubprocess.run(c, shell=True)\n", "SHELL_TRUE", "CRITIQUE"),
    ("import subprocess\nsubprocess.run('ls', shell=True)\n", "SHELL_TRUE", "ELEVEE"),
    ("x = input()\neval(x)\n", "EVAL", "CRITIQUE"), ("exec('a = 1')\n", "EXEC", "ELEVEE"),
    ("x = input()\nexec(x)  # nosec : essai\n", "EXEC", "FAIBLE"),
    ("import os\nos.system('ls')\n", "APPEL_SYSTEME", "ELEVEE"),
    ("def f(x):\n    return x\n", "RETOUR_NON_TYPE", "FAIBLE"),
    ("def f(x) -> int:\n    return x if " + " and ".join("x" * 16) + " else 0\n", "COMPLEXITE", "MODEREE"),
    ("def f(:\n", "SYNTAXE", "ELEVEE")])
def test_detection(code, regle, gravite):
    assert [(c["regle"], c["gravite"]) for c in art.analyser_source(code.encode())] == [(regle, gravite)]


@pytest.mark.parametrize("code", [
    "try:\n    x = 1\nexcept ValueError:\n    pass\n", "import subprocess\nsubprocess.run(['ls'], shell=False)\n",
    "def f(x: int) -> int:\n    return x\n", "x = 'eval(1) except: shell=True'\n", "modele.eval()\n"])
def test_pas_de_faux_positif(code):
    assert art.analyser_source(code.encode()) == []


def test_exclusions_binaires_et_gros_fichiers(depot, auditeur, monkeypatch):
    (depot / ".venv").mkdir()
    ecrire(depot, "eval(input())\n", ".venv/a.py")
    ecrire(depot, f"CLE={CLE}\n", ".env")
    ecrire(depot, b"\0\1" + CLE.encode(), "image.bin")
    ecrire(depot, "x" * 5_000, "gros.txt")
    monkeypatch.setattr(art, "TAILLE_MAX", 4_000)
    scan = auditeur.scanner_depot()
    assert {f["chemin"] for f in scan.inventaire} == {FAIBLE, "paquet/sain.py", "image.bin"}
    assert scan.ignores == [{"chemin": "gros.txt", "raison": "trop gros"}]
    assert not [c for c in scan.constats if c["regle"] == "SECRET"]
    assert [f["chemin"] for f in auditeur.scanner_depot(depot, ("paquet",)).inventaire if "paquet" in f["chemin"]] == []


def test_inventaire_signe(depot, auditeur):
    scan = auditeur.scanner_depot()
    assert auditeur.verifier_inventaire(scan)["valide"]
    assert not art.AuditeurRepoTempsReel(depot).verifier_inventaire(scan)["signature"]  # autre clé
    (depot / "paquet/sain.py").write_bytes(b"x = 1\n")
    assert auditeur.verifier_inventaire(scan)["modifies"] == ["paquet/sain.py"]
    scan.inventaire[0]["sha256"] = "0" * 64
    assert not auditeur.verifier_inventaire(scan)["signature"]


# --- Anti-hallucination -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("chemin", [
    "paquet/fantome.py", "../depot/../ailleurs.py", "paquet", "paquet/notes.md", ".venv/a.py", "C:/Windows/system.ini"])
def test_fichier_fictif_rejete(depot, auditeur, chemin):
    (depot / ".venv").mkdir()
    ecrire(depot, "eval(input())\n", ".venv/a.py")
    ecrire(depot.parent, "eval(input())\n", "ailleurs.py")
    rendu = auditeur.generer_et_certifier_correctif(Path(chemin), {"regle": "EVAL"})
    assert rendu.statut == art.HALLUCINATION and not rendu.preuve and not rendu.rollback and not rendu.diff


@pytest.mark.parametrize("faux", [
    {"symbole": "lire_vite"}, {"symbole": "Journal.effacer"}, {"ligne": 9_999}, {"regle": "EXEC"},
    {"regle": "REGLE_INVENTEE"}, {"fichier": "paquet/sain.py"}, {"symbole": "fermer"}])
def test_diagnostic_fictif_rejete(auditeur, faux):
    rendu = auditeur.generer_et_certifier_correctif(Path(FAIBLE), {**constat(auditeur, "EVAL"), **faux})
    assert rendu.statut == art.HALLUCINATION and rendu.motif and not rendu.preuve


def test_constat_perime(depot, auditeur):
    vise = constat(auditeur, "EVAL")
    (depot / FAIBLE).write_bytes(VULNERABLE.encode() + b"\nX = 1\n")
    assert auditeur.generer_et_certifier_correctif(Path(FAIBLE), vise).statut == art.PERIME


def test_chemin_absolu_et_diagnostic_minimal(depot, auditeur):
    rendu = auditeur.generer_et_certifier_correctif(depot / FAIBLE, {"regle": "EVAL", "symbole": "lire"})
    assert rendu.certifie and rendu.fichier == FAIBLE


# --- Correctifs ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("regle", "rang", "effet", "attendu"), [
    ("EXCEPT_NU", 0, art.RESTREINT, "    except Exception:\n        return None\n"),
    ("EXCEPT_NU", 1, art.IDENTIQUE, "    except BaseException:\n        flux.abandon = True\n"),
    ("EVAL", 0, art.A_RELIRE, "    return ast.literal_eval(texte)\n"),
    ("SHELL_TRUE", 0, art.A_RELIRE, 'subprocess.run(["git", "status", "--short"], shell=False, check=False)')])
def test_reparation_certifiee(auditeur, regle, rang, effet, attendu):
    rendu = corriger(auditeur, FAIBLE, regle, rang)
    assert rendu.certifie and rendu.effet == effet and attendu in rendu.contenu.decode()
    assert rendu.preuve["statut"] == rsu.PROUVE and set(rendu.preuve["enonces"]) == set(art.ENONCES)
    assert rendu.risque_apres < rendu.risque_avant and rendu.sha256_apres == rsu._sha256(rendu.contenu)
    assert rendu.diff.startswith(f"--- a/{FAIBLE}") and not rendu.rollback


def test_import_ast_apres_les_imports_du_futur(auditeur):
    contenu = corriger(auditeur, FAIBLE, "EVAL").contenu.decode()
    assert "from __future__ import annotations\n\nimport ast\nimport subprocess\n" in contenu
    espace = {}
    exec(compile(contenu, FAIBLE, "exec"), espace)  # noqa: S102
    assert espace["lire"]("[1, 2]") == [1, 2]
    with pytest.raises(ValueError):
        espace["lire"]("__import__('os').getcwd()")


@pytest.mark.parametrize(("avant", "apres"), [
    ("def f(a, b={1: 2}, *, c=lambda x: x):\n    a.x = b\n", "def f(a, b={1: 2}, *, c=lambda x: x) -> None:\n"),
    ("def f(\n    a,  # deux : points\n    b,\n):\n    a.x = b\n", "    b,\n) -> None:\n"),
    ("if 1:\n    é = 'é'; g = 0\n    def f(é='é:é', b=1): print(é)\n", "    def f(é='é:é', b=1) -> None: print(é)\n"),
    ("async def f(a):\n    await a\n", "async def f(a) -> None:\n"),
    ("def f(a):\r\n    a.x = 1\r\n", "def f(a) -> None:\r\n    a.x = 1\r\n"),
    ("\ufeffdef f(a):\n    a.x = 1\n", "\ufeffdef f(a) -> None:\n")])
def test_type_de_retour_ajoute(depot, auditeur, avant, apres):
    rendu = corriger(auditeur, ecrire(depot, avant), "RETOUR_NON_TYPE")
    assert rendu.certifie and rendu.effet == art.IDENTIQUE and apres in rendu.contenu.decode()


@pytest.mark.parametrize(("code", "regle"), [
    ("def f(a):\n    return a\n", "RETOUR_NON_TYPE"), ("def f(a):\n    yield a\n", "RETOUR_NON_TYPE"),
    ("def f(a):\n    raise NotImplementedError\n", "RETOUR_NON_TYPE"),
    ("@outil\ndef f(a):\n    a.x = 1\n", "RETOUR_NON_TYPE"),
    ("Exception = ValueError\ntry:\n    x = 1\nexcept:\n    pass\n", "EXCEPT_NU"),
    ("x = input()\neval(x, {})\n", "EVAL"), ("ast = 3\neval(input())\n", "EVAL"),
    ("def eval(x) -> int:\n    return 1\n\n\neval(input())\n", "EVAL"),
    ("import subprocess\nsubprocess.run('ls | wc', shell=True)\n", "SHELL_TRUE"),
    ("import subprocess\nsubprocess.run('echo a', shell=True)\n", "SHELL_TRUE"),
    ("import subprocess\nsubprocess.run('ls $HOME', shell=True)\n", "SHELL_TRUE"),
    ("import subprocess\nsubprocess.run(input(), shell=True)\n", "SHELL_TRUE"),
    ("exec(input())\n", "EXEC"), ("import os\nos.system('ls')\n", "APPEL_SYSTEME"), (f"c = '{CLE}'\n", "SECRET")])
def test_sans_reecriture_sure_rien_n_est_propose(depot, auditeur, code, regle):
    rendu = corriger(auditeur, ecrire(depot, code), regle)
    assert rendu.statut == art.NON_REPARABLE and rendu.motif and not rendu.diff


def test_eval_dont_le_resultat_est_appele(depot, auditeur):
    rendu = corriger(auditeur, ecrire(depot, "import ast\n\neval(input())(eval(input()))\n"), "EVAL")
    assert rendu.certifie and rendu.contenu.count(b"ast.literal_eval") == 1


# --- Patch d'un tiers et retour en arrière ------------------------------------------------------------------------
def proposer(auditeur, ancien, nouveau, regle="EXCEPT_NU"):
    avant = bso.empreinte_arborescence(auditeur.racine)
    rendu = auditeur.generer_et_certifier_correctif(
        Path(FAIBLE), {**constat(auditeur, regle), "correctif": {"ancien": ancien, "nouveau": nouveau}})
    assert bso.empreinte_arborescence(auditeur.racine) == avant
    return rendu


LISTER = VULNERABLE[VULNERABLE.index("def lister"):VULNERABLE.index("def ouvrir")]
NU = "    except:\n        return None\n"


def test_patch_tiers_valide_a_relire(auditeur):
    rendu = proposer(auditeur, NU, "    except OSError:\n        return None\n")
    assert rendu.certifie and rendu.effet == art.A_RELIRE and art.CIBLE not in rendu.preuve["enonces"]


@pytest.mark.parametrize(("ancien", "nouveau", "enonce", "nom"), [
    (LISTER, "", art.EXPORTS, "lister"), ("def lister():", "def enumerer():", art.EXPORTS, "lister"),
    ("def lire(texte):", "def lire(texte, strict):", art.EXPORTS, "lire"),
    ("LIMITE = 3\n", "_LIMITE = 3\n", art.EXPORTS, "LIMITE"),
    ("    def noter(self, message):", "    def _noter(self, message):", art.EXPORTS, "Journal.noter"),
    (NU, "    except:\n        return 0\n", art.RISQUE, ""),
    (NU, f"    except OSError:\n        return '{CLE}'\n", art.AGGRAVATION, ""),
    (NU, "    except OSError:\n        return exec(chemin)\n", art.AGGRAVATION, ""),
    (NU, "    except OSError\n        return None\n", "syntaxe", "")])
def test_patch_qui_casse_quelque_chose_defait(auditeur, ancien, nouveau, enonce, nom):
    rendu = proposer(auditeur, ancien, nouveau)
    assert rendu.statut == art.REJETE and enonce in rendu.motif and nom in rendu.motif
    assert rendu.rollback == {"effectue": True, "identique": True, "sha256": rendu.sha256_avant}
    assert not rendu.diff and not rendu.contenu and not rendu.signature


@pytest.mark.parametrize(("ancien", "nouveau"), [
    ("    except ErreurFantome:\n", "    pass\n"), (NU, "    except ErreurFantome:\n        return None\n"),
    (NU, "    except OSError:\n        import module_fantome_x\n        return None\n"), ("    except:\n", "    x\n")])
def test_patch_tiers_hallucine(auditeur, ancien, nouveau):
    rendu = proposer(auditeur, ancien, nouveau)
    assert rendu.statut == art.HALLUCINATION and not rendu.rollback


def test_reecriture_qui_deborde_de_la_cible(auditeur, monkeypatch):
    """Si le texte produit et l'arbre prédit divergent, la preuve échoue et la copie est restaurée."""
    original = art.corriger_octets
    monkeypatch.setattr(art, "corriger_octets", lambda *a: (
        original(*a)[0].replace(b"LIMITE = 3", b"LIMITE = 4"), *original(*a)[1:]))
    rendu = corriger(auditeur, FAIBLE, "EXCEPT_NU")
    assert rendu.statut == art.REJETE and rendu.motif == art.CIBLE and rendu.rollback["identique"]


FAITS = {"exports": {"a": True, "b": True}, "avant": {"EVAL": 100, "EXEC": 25}, "apres": {"EXEC": 25},
         "empreintes": [("ab", "ab")], "cible": ("cd", "cd")}


@pytest.mark.parametrize(("ecart", "faux"), [
    ({}, []), ({"exports": {"a": True, "b": False}}, [art.EXPORTS]),
    ({"apres": {"EVAL": 100, "EXEC": 25}}, [art.RISQUE]),
    ({"apres": {"EXEC": 50}}, [art.AGGRAVATION]), ({"apres": {"SECRET": 1}}, [art.AGGRAVATION]),
    ({"empreintes": [("ab", "ac")]}, [art.INTEGRITE]), ({"cible": ("cd", "ce")}, [art.CIBLE])])
def test_preuve_z3_refute_le_seul_enonce_faux(ecart, faux):
    preuve = art.prouver_correctif({**FAITS, **ecart})
    assert [nom for nom, issue in preuve["enonces"].items() if issue != rsu.PROUVE] == faux
    assert (preuve["statut"] == rsu.PROUVE) == (not faux)


def test_type_de_retour_existant_change_rompt_l_export():
    lus = [art.exports_publics(ast.parse(f"def f(x){r}:\n    pass\n")) for r in ("", " -> None", " -> int")]
    assert art.exports_rompus(lus[0], lus[1]) == [] and art.exports_rompus(lus[1], lus[2]) == ["f ->"]
    assert art.exports_rompus(lus[1], lus[0]) == ["f ->"]


# --- Lot ----------------------------------------------------------------------------------------------------------
def test_lot_lecture_seule_par_defaut(depot, auditeur):
    avant = bso.empreinte_arborescence(depot.parent / "depot")
    rapport = auditeur.auditer_et_reparer_lot(depot)
    assert bso.empreinte_arborescence(depot) == avant and rapport.mode == "LECTURE_SEULE"
    assert not rapport.transactions and not depot.with_name("depot.transactions").exists()
    assert {c.effet for c in rapport.correctifs} == {art.RESTREINT, art.A_RELIRE}
    assert rapport.sante_projetee > rapport.sante_avant and rapport.duree_ms > rapport.scan.duree_ms > 0


def test_lot_applique_sans_toucher_a_ce_qui_est_a_relire(depot, auditeur):
    rapport = auditeur.auditer_et_reparer_lot(depot, appliquer_si_prouve=True)
    texte = (depot / FAIBLE).read_text(encoding="utf-8")
    assert "except:" not in texte and "def noter(self, message) -> None:" in texte
    assert "eval(texte)" in texte and "shell=True" in texte  # certifiés, laissés à la relecture
    assert rapport.mode == "REPARATION" and len(rapport.transactions) == 1
    assert rapport.sante_apres == rapport.sante_projetee > rapport.sante_avant
    ecrit = next(c for c in rapport.correctifs if c.transaction)
    assert rsu._sha256((depot / FAIBLE).read_bytes()) == ecrit.sha256_apres
    assert not auditeur.auditer_et_reparer_lot(depot, True).transactions  # plus rien à faire


def test_lot_annulable_au_bit_pres(depot, auditeur):
    avant = bso.empreinte_arborescence(depot)
    rapport = auditeur.auditer_et_reparer_lot(depot, appliquer_si_prouve=True)
    assert bso.empreinte_arborescence(depot) != avant
    auditeur.annuler(rapport.transactions[0])
    assert bso.empreinte_arborescence(depot) == avant


def test_effets_admis_elargis(depot, tmp_path):
    auditeur = art.AuditeurRepoTempsReel(depot, effets_admis=art.EFFETS, chemin_index=tmp_path / "i.sqlite")
    auditeur.auditer_et_reparer_lot(depot, appliquer_si_prouve=True)
    texte = (depot / FAIBLE).read_text(encoding="utf-8")
    assert "ast.literal_eval(texte)" in texte and "shell=False" in texte
    assert {c["regle"] for c in auditeur.scanner_depot().constats} == {"RETOUR_NON_TYPE"}


def test_refus_partiel_garde_le_plus_grand_correctif_qui_passe(depot, auditeur):
    """Deux lignes sur deux à réécrire : le bac y voit une destruction. Un seul des deux `eval` est corrigé."""
    ecrire(depot, "a = eval(input())\nb = eval(input())\n")
    rapport = auditeur.auditer_et_reparer_lot()
    rendu, rejet = (next(c for c in lot if c.fichier == "cas.py") for lot in (rapport.correctifs, rapport.rejets))
    assert rendu.contenu.count(b"literal_eval") == 1 and "DESTRUCTIONS" in rejet.motif and rejet.rollback == {}


def test_deux_eval_un_seul_import(depot, auditeur):
    ecrire(depot, "a = eval(input())\nb = eval(input())\nc = 1\nd = 2\n")
    rendu = next(c for c in auditeur.auditer_et_reparer_lot().correctifs if c.fichier == "cas.py")
    assert rendu.certifie and rendu.contenu.count(b"import ast\n") == 1 and rendu.contenu.count(b"literal_eval") == 2


def test_correctif_forge_ou_perime_jamais_ecrit(depot, auditeur):
    rendu = corriger(auditeur, FAIBLE, "EXCEPT_NU")
    honnete, avant = rendu.contenu, (depot / FAIBLE).read_bytes()
    rendu.contenu = honnete + b"import os\n"
    with pytest.raises(art.ErreurAudit):
        auditeur.appliquer(rendu)
    rendu.sha256_apres = rsu._sha256(rendu.contenu)  # empreinte refaite, signature impossible à refaire
    with pytest.raises(art.ErreurAudit):
        auditeur.appliquer(rendu)
    assert (depot / FAIBLE).read_bytes() == avant
    rendu = corriger(auditeur, FAIBLE, "EXCEPT_NU")
    (depot / FAIBLE).write_bytes(avant + b"\nAUTRE = 1\n")
    with pytest.raises(bso.Refus, match="jugé"):
        auditeur.appliquer(rendu)
    assert (depot / FAIBLE).read_bytes() == avant + b"\nAUTRE = 1\n"


def test_fichier_illisible_n_arrete_pas_le_lot(depot, auditeur):
    ecrire(depot, "def f(:\n", "casse.py")
    ecrire(depot, "def f(a):\n    a.x = '\xe9'\n".encode("latin-1"), "latin.py")
    rapport = auditeur.auditer_et_reparer_lot(depot, appliquer_si_prouve=True)
    assert len(rapport.transactions) == 1
    assert {c["fichier"] for c in rapport.constats if c["regle"] == "SYNTAXE"} == {"casse.py", "latin.py"}


@pytest.mark.parametrize("champs", [{"racine": "/dossier/fantome"}, {"cle": b"court"}, {"seuil_complexite": 0},
                                    {"effets_admis": ("TOUT",)}])
def test_reglages_refuses(champs):
    with pytest.raises(art.ErreurAudit):
        art.AuditeurRepoTempsReel(**champs)


def test_utilitaires_et_bornes():
    with pytest.raises(art.ErreurAudit):
        art._exiger(False, "non")
    assert art._constat("EVAL", art.CRITIQUE, 3)["symbole"] == art.MODULE
    assert art.sante(0, 10) == 100 and art.sante(10, 1_000) == 50 and art.sante(20, 1_000) < 50
    assert art.risque([{"gravite": art.CRITIQUE}, {"gravite": art.FAIBLE}]) == 101


# --- Ligne de commande --------------------------------------------------------------------------------------------
def test_ligne_de_commande_lisible_en_cp1252(depot, capsys):
    ecrire(depot, "def f(a):\n    a.x = '\u2192'\n")
    avant = bso.empreinte_arborescence(depot)
    assert art.main([str(depot)]) == 1  # un `eval` critique
    sortie = capsys.readouterr().out
    sortie.encode("cp1252")
    assert "LECTURE_SEULE" in sortie and "EVAL" in sortie
    assert art.main([str(depot / "paquet"), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["schema"] == art.SCHEMA
    assert bso.empreinte_arborescence(depot) == avant
