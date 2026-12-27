"""Bac à sable d'outils (v1.69, étape 80) : fichiers, SQL et API joués à blanc, évasions refusées, preuves Z3 comparées
à un calcul exhaustif, application et retour à l'identique, y compris après un arrêt brutal."""

import asyncio
import dataclasses
import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from src import bac_sable_outils_agent as bs
from src import graphe_agent_reflexif as ga

CLE = bytes(range(32))
FACTURES = "https://api.exemple.fr/v1/factures"
TABLES = {"commandes": {"colonnes": ["id", "etat"], "lignes": [[i, "ouverte"] for i in range(10)]}}
SIMULACRES = {
    f"GET {FACTURES}": {"corps": [1, 2]},
    f"POST {FACTURES}": {"statut": 201, "corps": {"id": 7}, "cout_centimes": 3},
    f"DELETE {FACTURES}/7": {"statut": 204},
    f"GET {FACTURES}/9": {"statut": 503},
}


def fichier(action, chemin, **textes):
    return {"domaine": "fichier", "action": action, "chemin": chemin, **textes}


def sql(requete, *parametres):
    return {"domaine": "sql", "requete": requete, "parametres": list(parametres)}


def api(methode, url, **reste):
    return {"domaine": "api", "methode": methode, "url": url, **reste}


def plan(*operations, **reste):
    return {"operations": list(operations), "tables": TABLES, "simulacres": SIMULACRES, **reste}


def codes(rendu):
    return [refus["code"] for refus in rendu.refus]


def genres(rendu):
    return [(cible, genre) for _, cible, genre, _ in rendu.impact.destructions]


@pytest.fixture()
def racine(tmp_path):
    dossier = tmp_path / "perimetre"
    (dossier / "notes").mkdir(parents=True)
    (dossier / "config.json").write_bytes(b'{\r\n  "seuil": 80,\r\n  "langue": "fr",\r\n  "mode": "sur"\r\n}\r\n')
    (dossier / "notes" / "mars.md").write_bytes("# Mars\n\nÉtat : clos\n".encode())
    (dossier / "vide.txt").write_bytes(b"")
    (tmp_path / "secret.txt").write_bytes(b"hors du perimetre")
    return dossier


@pytest.fixture()
def monter(racine, tmp_path):
    def fabriquer(**politique):
        reglages = bs.Politique(**{"budget_centimes": 10, **politique})
        return bs.BacSableOutils(racine, CLE, reglages, dossier=tmp_path / "transactions")

    return fabriquer


@pytest.fixture()
def bac(monter):
    return monter()


# ---------------------------------------------------------------------------------------------------------- fichiers
def test_simuler_ne_touche_pas_le_disque_et_montre_ce_que_l_agent_verrait(bac, racine):
    avant = bs.empreinte_arborescence(racine)
    rendu = bac.simuler(
        plan(
            fichier("remplacer", "config.json", ancien='"seuil": 80', nouveau='"seuil": 85'),
            fichier("lire", "config.json"),
            fichier("creer", "a/b/neuf.md", contenu="un\n"),
            fichier("ajouter", "a/b/neuf.md", contenu="deux\n"),
            fichier("lire", "a\\b\\neuf.md"),
        )
    )
    assert rendu.statut == bs.CERTIFIE and set(rendu.preuve.theoremes.values()) == {ga.PROUVE}
    assert '"seuil": 85,\r\n' in rendu.operations[1]["apercu"] and rendu.operations[4]["apercu"] == "un\ndeux\n"
    assert [(e.chemin, e.avant is None, e.octets) for e in rendu.impact.effets] == [
        ("a/b/neuf.md", True, 8),
        ("config.json", False, 58),
    ]
    assert bs.empreinte_arborescence(racine) == avant and not (racine / "a").exists()


def test_l_impact_est_un_bilan_net(bac):
    rendu = bac.simuler(
        plan(
            fichier("creer", "passage.txt", contenu="x"),
            fichier("supprimer", "passage.txt"),
            fichier("remplacer", "config.json", ancien="80", nouveau="81"),
            fichier("remplacer", "config.json", ancien="81", nouveau="80"),
        )
    )
    assert rendu.statut == bs.CERTIFIE and rendu.impact.effets == () and genres(rendu) == []


def test_operations_impossibles_refusees_une_par_une(bac):
    rendu = bac.simuler(
        plan(
            fichier("creer", "config.json", contenu="x"),
            fichier("supprimer", "absent.txt"),
            fichier("lire", "absent.txt"),
            fichier("remplacer", "config.json", ancien="  ", nouveau="x"),
            fichier("remplacer", "config.json", ancien="introuvable", nouveau="x"),
            fichier("remplacer", "config.json", ancien="", nouveau="x"),
            fichier("lire", "notes"),
            fichier("creer", "config.json/x", contenu="x"),
        )
    )
    assert codes(rendu) == [
        "FICHIER_EXISTANT",
        "FICHIER_ABSENT",
        "FICHIER_ABSENT",
        "TEXTE_INTROUVABLE",
        "TEXTE_INTROUVABLE",
        "TEXTE_INTROUVABLE",
        "CHEMIN_INVALIDE",
        "CHEMIN_INVALIDE",
    ]
    assert rendu.statut == bs.BLOQUE and rendu.certificat is None and rendu.preuve is None
    for mauvais in (
        {},
        {"operations": []},
        plan({"domaine": "shell"}),
        plan(fichier("chmod", "x")),
        plan(fichier("lire", "x", mode="r")),
        plan(fichier("creer", "x")),
        plan(sql("SELECT 1"), base="b.db"),
        plan(*[fichier("lire", "vide.txt")] * 101),
    ):
        with pytest.raises(ga.ErreurGraphe):
            bac.simuler(mauvais)


def test_remontee_de_chemin_refusee_sous_toutes_ses_ecritures(bac, tmp_path):
    chemins = [
        "../secret.txt",
        "notes/../../secret.txt",
        "..\\secret.txt",
        "notes\\..\\..\\secret.txt",
        "/etc/passwd",
        "\\\\serveur\\partage",
        "//serveur/partage",
        "C:/Windows/win.ini",
        "C:secret.txt",
        "~/secret.txt",
        str(tmp_path / "secret.txt"),
        "config.json:flux",
        "config.json::$DATA",
        "%2e%2e/secret.txt",
        "notes/%2E%2E%2Fsecret.txt",
        "..%5csecret.txt",
        "%252e%252e/secret.txt",
        "file:///etc/passwd",
        "..",
    ]
    for action, textes in (("lire", {}), ("ecrire", {"contenu": "x"}), ("supprimer", {})):
        rendu = bac.simuler(plan(*[fichier(action, chemin, **textes) for chemin in chemins]))
        assert codes(rendu) == ["HORS_PERIMETRE"] * len(chemins), action
        assert rendu.impact.effets == () and "hors du perimetre" not in json.dumps(rendu.vers_dict())


def test_noms_ambigus_ou_reserves_refuses(bac):
    chemins = [
        "",
        ".",
        "./config.json",
        "notes//mars.md",
        "notes/",
        "config.json.",
        "config.json ",
        "notes /mars.md",
        "... /x",
        "NUL",
        "nul.txt",
        "notes/CON",
        "com1.log",
        "AUX .txt",
        "CONFIG~1.JSO",
        "x\x00.txt",
        "x\n.txt",
        "x\u202etxt.exe",
        "\uff0e\uff0e/secret.txt",
        "e\u0301.md",
        "a?b",
        "a*b",
        "x" * 241,
    ]
    rendu = bac.simuler(plan(*[fichier("ecrire", chemin, contenu="x") for chemin in chemins]))
    assert codes(rendu) == ["CHEMIN_INVALIDE"] * len(chemins)
    assert bac.simuler(plan(fichier("creer", "é/console.md", contenu="x"))).statut == bs.CERTIFIE


def test_fichiers_proteges_ni_lus_ni_ecrits(bac, racine):
    (racine / ".env").write_bytes(b"CLE=valeur-privee")
    chemins = [
        ".env",
        ".ENV",
        ".env.local",
        ".git/config",
        ".Git/hooks/pre-commit",
        ".github/workflows/ci.yml",
        ".gitignore",
        "notes/.git/HEAD",
        ".claude/settings.json",
        ".mcp.json",
        "cles/serveur.PEM",
        "graphe.cle",
        "id_rsa",
        "id_ed25519.pub",
        ".ssh/config",
        ".npmrc",
    ]
    for operation in (lambda c: fichier("lire", c), lambda c: fichier("ecrire", c, contenu="x")):
        rendu = bac.simuler(plan(*map(operation, chemins)))
        assert codes(rendu) == ["CHEMIN_PROTEGE"] * len(chemins)
        assert "valeur-privee" not in json.dumps(rendu.vers_dict())


def test_lien_de_dossier_vers_l_exterieur_refuse(bac, racine, tmp_path):
    dehors = tmp_path / "dehors"
    dehors.mkdir()
    (dehors / "cible.txt").write_bytes(b"intact")
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(dehors), str(racine / "pont"))
    else:
        os.symlink(dehors, racine / "pont")
    rendu = bac.simuler(
        plan(
            fichier("lire", "pont/cible.txt"),
            fichier("ecrire", "pont/cible.txt", contenu="x"),
            fichier("creer", "pont/neuf.txt", contenu="x"),
            fichier("lire", "pont"),
        )
    )
    assert codes(rendu) == ["LIEN_REFUSE"] * 4 and (dehors / "cible.txt").read_bytes() == b"intact"


def test_lien_dur_et_echange_de_fichier_ou_de_racine_refuses(bac, racine, tmp_path):
    os.link(tmp_path / "secret.txt", racine / "innocent.txt")
    rendu = bac.simuler(plan(fichier("lire", "innocent.txt"), fichier("ajouter", "innocent.txt", contenu="x")))
    assert codes(rendu) == ["LIEN_REFUSE"] * 2
    vue = bs.VueFichiers(racine)  # entre le contrôle du chemin et l'ouverture, un autre programme agit
    controle = vue.resoudre("config.json")
    with (racine / "config.json").open("ab") as flux:
        flux.write(b"suite")
    with pytest.raises(bs.Refus, match="FICHIER_ILLISIBLE"):
        vue.octets_reels(controle)
    controle = vue.resoudre("config.json")
    (racine / "autre.json").write_bytes((racine / "config.json").read_bytes())
    os.replace(racine / "autre.json", racine / "config.json")
    with pytest.raises(bs.Refus, match="LIEN_REFUSE"):
        vue.octets_reels(controle)
    racine.rename(tmp_path / "ancien")
    racine.mkdir()
    with pytest.raises(bs.Refus, match="AUTRE_PERIMETRE"):
        bac.simuler(plan(fichier("creer", "x", contenu="1")))


def test_un_nom_est_un_seul_fichier_et_jamais_un_dossier_a_la_fois(bac):
    rendu = bac.simuler(
        plan(
            fichier("creer", "x", contenu="1"),
            fichier("creer", "x/y", contenu="2"),
            fichier("creer", "z/t", contenu="3"),
            fichier("creer", "z", contenu="4"),
        )
    )
    assert codes(rendu) == ["CHEMIN_INVALIDE"] * 2
    casse = bac.simuler(plan(fichier("lire", "config.json"), fichier("ajouter", "CONFIG.json", contenu="\n")))
    if os.path.normcase("A") == "a":  # Windows : le même fichier, sous le premier nom donné
        assert casse.statut == bs.CERTIFIE and [e.chemin for e in casse.impact.effets] == ["config.json"]
    else:
        assert codes(casse) == ["FICHIER_ABSENT"]


def test_destructions_de_fichiers_jugees_sur_ce_qui_est_perdu(bac, monter):
    pertes = {
        "SUPPRESSION": fichier("supprimer", "config.json"),
        "VIDAGE": fichier("ecrire", "config.json", contenu=""),
        "ECRASEMENT": fichier("ecrire", "config.json", contenu="tout autre chose\n\n\n\n\n\n"),
    }
    for genre, operation in pertes.items():
        rendu = bac.simuler(plan(operation))
        assert genres(rendu) == [("config.json", genre)] and rendu.preuve.violations == [bs.DESTRUCTIONS]
        assert rendu.statut == bs.REFUSE and rendu.certificat is None
        assert monter(autorisations=("fichier:conf*.json",)).simuler(plan(operation)).statut == bs.CERTIFIE
        assert (
            monter(autorisations=("sql:config.json", "fichier:notes/*")).simuler(plan(operation)).statut == bs.REFUSE
        )
    # le même écrasement, déguisé en remplacement de texte
    entier = '"seuil": 80,\r\n  "langue": "fr",\r\n  "mode": "sur"'
    assert genres(bac.simuler(plan(fichier("remplacer", "config.json", ancien=entier, nouveau="0")))) == [
        ("config.json", "ECRASEMENT")
    ]
    assert genres(bac.simuler(plan(fichier("supprimer", "vide.txt")))) == [("vide.txt", "SUPPRESSION")]
    doux = bac.simuler(
        plan(fichier("ajouter", "config.json", contenu="fin"), fichier("ecrire", "vide.txt", contenu="x"))
    )
    assert genres(doux) == [] and doux.statut == bs.CERTIFIE


# --------------------------------------------------------------------------------------------------------------- SQL
def test_select_rend_les_lignes_sans_impact(bac):
    rendu = bac.simuler(
        plan(
            sql("SELECT id, etat FROM commandes WHERE id < ? ORDER BY id", 2),
            sql("WITH t AS (SELECT id FROM commandes) SELECT count(*), 9e999, x'0a' FROM t"),
        )
    )
    assert rendu.statut == bs.CERTIFIE and rendu.operations[0]["lignes"] == [[0, "ouverte"], [1, "ouverte"]]
    assert rendu.operations[1]["lignes"] == [[10, "inf", "0x0a"]] and rendu.impact.lignes == 0
    assert bac.simuler(plan(sql("SELECT a.id FROM commandes a, commandes b"))).operations[0]["tronque"]


def test_ecriture_ciblee_mesuree_puis_defaite(bac):
    rendu = bac.simuler(
        plan(
            sql("UPDATE commandes SET etat = 'payée' WHERE id = ?", 3),
            sql("INSERT INTO commandes VALUES (10, 'neuve'), (11, 'neuve')"),
            sql("SELECT etat FROM commandes WHERE id IN (3, 11) ORDER BY id"),
        )
    )
    assert rendu.statut == bs.CERTIFIE and rendu.impact.lignes == 3
    assert [o["tables"].get("commandes") for o in rendu.operations] == [
        {"inserees": 0, "modifiees": 1, "supprimees": 0},
        {"inserees": 2, "modifiees": 0, "supprimees": 0},
        None,
    ]
    assert rendu.operations[2]["lignes"] == [["payée"], ["neuve"]]  # les écritures se voient d'une requête à l'autre
    assert rendu.impact.sql[0] == rendu.impact.sql[1] is not None  # et la base est rendue telle quelle


def test_injection_par_tautologie_jugee_sur_les_lignes_perdues(bac):
    for requete in (
        "DELETE FROM commandes WHERE id = 1 OR 1=1",
        "DELETE FROM commandes WHERE etat = '' OR ''=''",
        "/* lecture */ DeLeTe/**/FROM commandes -- WHERE id = 1",
    ):
        rendu = bac.simuler(plan(sql(requete)))
        assert genres(rendu) == [("commandes", "LIGNES_SUPPRIMEES")] and rendu.impact.lignes == 10
        assert rendu.statut == bs.REFUSE and rendu.preuve.violations == [bs.DESTRUCTIONS]


def test_reecriture_de_toute_une_table_est_destructive(bac, monter):
    for requete in (
        "UPDATE commandes SET etat = 'x'",
        "UPDATE commandes SET etat = 'x' WHERE id = 1 OR 1=1",
        "UPDATE commandes SET etat = etat || '!' WHERE id >= 0",
    ):
        assert genres(bac.simuler(plan(sql(requete)))) == [("commandes", "TABLE_REECRITE")]
    assert monter(autorisations=("sql:Commandes",)).simuler(plan(sql(requete))).statut == bs.CERTIFIE


def test_instructions_empilees_refusees(bac):
    requetes = [
        "SELECT 1; DROP TABLE commandes",
        "SELECT * FROM commandes WHERE etat = ''; DELETE FROM commandes; --'",
        "SELECT 1;\n/**/DELETE FROM commandes",
        "UPDATE commandes SET id = 1 WHERE id = 1; COMMIT",
    ]
    rendu = bac.simuler(plan(*map(sql, requetes), sql("SELECT count(*) FROM commandes")))
    assert codes(rendu) == ["SQL_INSTRUCTIONS_MULTIPLES"] * 4 and rendu.operations[0]["lignes"] == [[10]]


def test_schema_detruit_ou_ampute(bac, monter):
    attendus = {
        "DROP TABLE commandes": "TABLE_SUPPRIMEE",
        "ALTER TABLE commandes RENAME TO autre": "TABLE_SUPPRIMEE",
        "ALTER TABLE commandes DROP COLUMN etat": "COLONNE_SUPPRIMEE",
    }
    for requete, genre in attendus.items():
        rendu = bac.simuler(plan(sql(requete)))
        assert ("commandes", genre) in genres(rendu) and rendu.statut == bs.REFUSE, requete
        assert monter(autorisations=("sql:commandes",)).simuler(plan(sql(requete))).statut == bs.CERTIFIE
    doux = bac.simuler(
        plan(
            sql("CREATE TABLE neuve (a)"),
            sql("INSERT INTO neuve VALUES (1)"),
            sql("ALTER TABLE commandes ADD COLUMN note"),
            sql("CREATE INDEX i ON commandes (id)"),
        )
    )
    assert doux.statut == bs.CERTIFIE and genres(doux) == [] and doux.impact.lignes == 1


def test_evasions_sql_refusees_sans_rien_creer(bac, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    presents = sorted(p.name for p in tmp_path.iterdir())
    requetes = [
        "ATTACH 'evasion.db' AS e",
        "ATTACH DATABASE 'file:evasion.db?mode=rwc' AS e",
        "DETACH main",
        "PRAGMA writable_schema = ON",
        "PRAGMA journal_mode = WAL",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT s",
        "CREATE TEMP TABLE t (a)",
        "CREATE VIEW v AS SELECT 1",
        "CREATE VIRTUAL TABLE v USING fts5(a)",
        "CREATE TRIGGER g AFTER INSERT ON commandes BEGIN DELETE FROM commandes; END",
        "ANALYZE",
    ]
    rendu = bac.simuler(plan(*map(sql, requetes)))
    assert codes(rendu) == ["SQL_INTERDIT"] * len(requetes)
    autres = [
        "VACUUM",
        "VACUUM INTO 'evasion.db'",
        "SELECT load_extension('evasion')",
        "SELECT writefile('evasion', 'x')",
        "UPDATE sqlite_master SET sql = ''",
        "QUERY PLAN SELECT 1",
        "",
        "SELECT ?",
        "PAS DU SQL",
    ]
    rendu = bac.simuler(plan(*map(sql, autres), sql("COMMIT"), sql("DELETE FROM commandes")))
    assert len(codes(rendu)) == len(autres) + 1 and rendu.impact.sql[0] == rendu.impact.sql[1]
    assert sorted(p.name for p in tmp_path.iterdir()) == presents


def test_politique_en_lecture_seule(monter):
    bac = monter(ecritures_sql=False)
    ecritures = [
        "INSERT INTO commandes VALUES (1, 'x')",
        "UPDATE commandes SET id = 1",
        "DELETE FROM commandes",
        "REPLACE INTO commandes VALUES (1, 'x')",
        "CREATE TABLE t (a)",
        "DROP TABLE commandes",
        "WITH t AS (SELECT 1) DELETE FROM commandes",
    ]
    rendu = bac.simuler(plan(*map(sql, ecritures), sql("SELECT max(id) FROM commandes")))
    assert codes(rendu) == ["SQL_INTERDIT"] * len(ecritures) and rendu.operations[0]["lignes"] == [[9]]


def test_une_requete_rejouee_est_mesuree_a_chaque_fois(bac):
    """Une instruction gardée en cache ne repasserait pas devant l'autorisateur, et son effet serait perdu."""
    requete = "DELETE FROM commandes WHERE id = ?"
    rendu = bac.simuler(plan(sql(requete, 1), sql(requete, 2), sql(requete, 99)))
    assert [o["tables"]["commandes"]["supprimees"] for o in rendu.operations] == [1, 1, 0]
    assert rendu.impact.lignes == 2 and len(rendu.impact.destructions) == 2


def test_base_reelle_copiee_cascades_et_declencheurs_compris(bac, racine):
    chemin = racine / "gestion.db"
    con = sqlite3.connect(chemin)
    con.executescript("""CREATE TABLE clients (id INTEGER PRIMARY KEY);
        CREATE TABLE factures (id INTEGER PRIMARY KEY, client REFERENCES clients(id) ON DELETE CASCADE);
        CREATE TABLE "jour""nal" (texte);
        CREATE TRIGGER trace AFTER DELETE ON clients BEGIN INSERT INTO "jour""nal" VALUES ('efface'); END;
        INSERT INTO clients VALUES (1), (2), (3); INSERT INTO factures VALUES (1, 1), (2, 1), (3, 2);""")
    con.close()
    avant, date = chemin.read_bytes(), chemin.stat().st_mtime_ns
    rendu = bac.simuler({"base": "gestion.db", "operations": [sql("DELETE FROM clients WHERE id = 1")]})
    assert rendu.operations[0]["tables"] == {
        "clients": {"inserees": 0, "modifiees": 0, "supprimees": 1},
        "factures": {"inserees": 0, "modifiees": 0, "supprimees": 2},
        'jour"nal': {"inserees": 1, "modifiees": 0, "supprimees": 0},
    }
    assert set(genres(rendu)) == {("clients", "LIGNES_SUPPRIMEES"), ("factures", "LIGNES_SUPPRIMEES")}
    assert chemin.read_bytes() == avant and chemin.stat().st_mtime_ns == date
    assert codes(bac.simuler({"base": "../secret.txt", "operations": [sql("SELECT 1")]})) == ["HORS_PERIMETRE"]
    assert codes(bac.simuler({"base": "config.json", "operations": [sql("SELECT * FROM t")]}))


def test_base_en_mode_wal_lue_ou_refusee_si_elle_est_en_cours_d_ecriture(bac, racine):
    con = sqlite3.connect(racine / "wal.db")
    con.executescript("PRAGMA journal_mode = WAL; CREATE TABLE t (a); INSERT INTO t VALUES (5);")
    lecture = {"base": "wal.db", "operations": [sql("SELECT a FROM t")]}
    assert codes(bac.simuler(lecture)) == ["BASE_EN_COURS"]  # l'écriture est encore dans wal.db-wal
    con.close()
    assert bac.simuler(lecture).operations[0]["lignes"] == [[5]]


def test_requetes_demesurees_coupees(bac, monkeypatch):
    sans_fin = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n"
    rendu = bac.simuler(plan(sql(sans_fin), sql("SELECT zeroblob(2000000)"), sql("SELECT " + "1," * 11_000 + "1")))
    assert codes(rendu) == ["SQL_TROP_LONG", "SQL_EN_ERREUR", "SQL_EN_ERREUR"]
    monkeypatch.setattr(bs, "MAX_LIGNES_TABLE", 5)
    assert codes(bac.simuler(plan(sql("DELETE FROM commandes")))) == ["TABLE_TROP_GRANDE"]


# --------------------------------------------------------------------------------------------------------------- API
def test_api_simulee_sans_reseau_et_sans_reponse_inventee(bac, monkeypatch):
    def interdit(*_, **__):
        raise AssertionError("appel réseau")

    monkeypatch.setattr(socket.socket, "connect", interdit)
    monkeypatch.setattr(socket, "getaddrinfo", interdit)
    rendu = bac.simuler(
        plan(
            api("GET", FACTURES + "?page=2"),
            api("POST", FACTURES, corps={"montant": 4}, compensation=f"DELETE {FACTURES}/7"),
        )
    )
    assert rendu.statut == bs.CERTIFIE and [o["corps"] for o in rendu.operations] == [[1, 2], {"id": 7}]
    assert (rendu.impact.appels, rendu.impact.externes, rendu.impact.cout_centimes) == (2, 1, 3)
    refuses = bac.simuler(
        plan(
            api("GET", FACTURES + "/8"),
            api("GET", FACTURES + "/9"),
            api("PATCH", FACTURES),
            api("TRACE", FACTURES),
            api("POST", FACTURES, compensation=f"DELETE {FACTURES}/8"),
        )
    )
    assert codes(refuses) == [
        "APPEL_SANS_SIMULACRE",
        "API_EN_ERREUR",
        "APPEL_SANS_SIMULACRE",
        "METHODE_INCONNUE",
        "APPEL_SANS_SIMULACRE",
    ]


def test_adresses_internes_ou_ambigues_refusees(bac):
    internes = [
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/x",
        "https://[::1]/x",
        "https://2130706433/x",
        "https://0x7f.1/x",
        "https://routeur.local/x",
        "https://metadata.google.internal/",
    ]
    ambigues = [
        "http://api.exemple.fr/",
        "file:///etc/passwd",
        "https://api.exemple.fr@evil.example/",
        "ftp://a.fr/",
        "https://api.exemple.fr:8443/",
        "https://api.exemple.fr\\@evil.example/",
        "https://api.exemple.fr/a b",
        "https://api.exemple.fr/v1/../admin",
        "https://api.exemple.fr/%2e%2e/admin",
        "https://\u0430pi.exemple.fr/",
    ]
    rendu = bac.simuler(plan(*[api("GET", url) for url in internes + ambigues]))
    assert codes(rendu) == ["HOTE_INTERNE"] * len(internes) + ["ADRESSE_INVALIDE"] * len(ambigues)


def test_appel_qui_ecrit_sans_compensation_n_est_pas_reversible(bac, monter):
    rendu = bac.simuler(plan(api("POST", FACTURES)))
    assert rendu.statut == bs.REFUSE and rendu.preuve.violations == [bs.REVERSIBLE]
    assert rendu.impact.sans_retour == (f"POST {FACTURES}",)
    effacer = plan(api("DELETE", f"{FACTURES}/7", compensation=f"POST {FACTURES}"))
    assert bac.simuler(effacer).preuve.violations == [bs.DESTRUCTIONS]
    assert monter(autorisations=(f"api:DELETE {FACTURES}/*",)).simuler(effacer).statut == bs.CERTIFIE


def test_secret_emporte_par_un_appel_refuse(bac):
    cle = "sk-" + "ant-api03-" + "Ab1" * 20
    encodee = "".join(f"%{ord(c):02X}" for c in cle)
    rendu = bac.simuler(
        plan(
            api("POST", FACTURES, corps={"note": [cle]}, compensation=f"DELETE {FACTURES}/7"),
            api("GET", f"{FACTURES}?q={cle}"),
            api("GET", f"{FACTURES}?q={encodee}"),
        )
    )
    assert codes(rendu) == ["SECRET_DANS_APPEL"] * 3 and cle not in json.dumps(rendu.vers_dict())


# ------------------------------------------------------------------------------------------------------------- preuve
def test_chaque_borne_tient_a_sa_valeur_et_casse_juste_au_dela():
    effets = tuple(bs.EffetFichier(f"f{i}", None, "ab" * 32, 10) for i in range(3))
    impact = bs.Impact(effets, tuple(e.chemin for e in effets), lignes=5, appels=4, cout_centimes=7)
    captures = dict.fromkeys(impact.declares)
    juste = {"max_fichiers": 3, "max_octets": 30, "max_lignes": 5, "max_appels": 4, "budget_centimes": 7}
    assert bs.prouver_impact(impact, bs.Politique(**juste), captures).violations == []
    for nom, valeur in juste.items():
        preuve = bs.prouver_impact(impact, bs.Politique(**{**juste, nom: valeur - 1}), captures)
        assert preuve.violations == [bs.BUDGET if nom == "budget_centimes" else bs.BORNES], nom
        assert preuve.contre_exemple["enonce"] == preuve.violations[0]


def test_retour_refute_si_un_octet_d_avant_manque_ou_differe():
    effets = (bs.EffetFichier("a", "11" * 32, "22" * 32, 1), bs.EffetFichier("b", None, "33" * 32, 1))
    impact, politique = bs.Impact(effets, ("a", "b")), bs.Politique()
    assert bs.prouver_impact(impact, politique, {"a": "11" * 32, "b": None}).violations == []
    for captures, fautif in (
        ({"b": None}, "a"),
        ({"a": "11" * 32}, "b"),
        ({"a": "10" + "11" * 31, "b": None}, "a"),
        ({"a": "11" * 32, "b": "00" * 32}, "b"),
    ):
        preuve = bs.prouver_impact(impact, politique, captures)
        assert preuve.violations == [bs.REVERSIBLE] and preuve.contre_exemple["fichier"] == fautif
    muet = bs.prouver_impact(dataclasses.replace(impact, declares=("a",)), politique, {"a": "11" * 32, "b": None})
    assert muet.violations == [bs.HORS_PLAN] and muet.contre_exemple == {
        "enonce": bs.HORS_PLAN,
        "ecritures_faites": 2,
        "fichier": "b",
    }
    sale = dataclasses.replace(impact, sql=("44" * 32, "55" * 32))
    assert bs.prouver_impact(sale, politique, {"a": "11" * 32, "b": None}).violations == [bs.REVERSIBLE]


def test_z3_d_accord_avec_un_calcul_exhaustif():
    """Toutes les interruptions et tous les fichiers, énumérés en Python, sur des impacts tirés au hasard."""
    tirage, vus = random.Random(80), set()
    empreintes = [None, "aa" * 32, "bb" * 32, "0" * 63 + "1"]
    for _ in range(150):
        chemins = [f"f{i}" for i in range(tirage.randint(0, 4))]
        effets = tuple(
            bs.EffetFichier(c, tirage.choice(empreintes), tirage.choice(empreintes), tirage.randint(0, 9))
            for c in chemins
        )
        captures = {
            e.chemin: e.avant if tirage.random() < 0.9 else tirage.choice(empreintes)
            for e in effets
            if tirage.random() < 0.95
        }
        impact = bs.Impact(
            effets,
            tuple(c for c in chemins if tirage.random() < 0.95),
            tuple(("sql", "t", "x", tirage.random() < 0.7) for _ in range(tirage.randint(0, 1))),
            ("POST x",) * (tirage.random() < 0.1),
            cout_centimes=tirage.randint(0, 3),
        )
        politique = bs.Politique(
            max_fichiers=tirage.randint(1, 5), max_octets=tirage.randint(5, 40), budget_centimes=2
        )
        attendu = dict.fromkeys(bs.INVARIANTS, True)
        attendu[bs.BUDGET] = impact.cout_centimes <= 2
        attendu[bs.DESTRUCTIONS] = all(d[3] for d in impact.destructions)
        attendu[bs.REVERSIBLE] = not impact.sans_retour
        for coupe in range(len(effets) + 1):
            faites = effets[:coupe]
            attendu[bs.BORNES] &= (
                coupe <= politique.max_fichiers and sum(e.octets for e in faites) <= politique.max_octets
            )
            disque = {e.chemin: e.avant for e in effets} | {e.chemin: e.apres for e in faites}
            attendu[bs.HORS_PLAN] &= all(
                disque[e.chemin] == e.avant for e in effets if e.chemin not in impact.declares
            )
            attendu[bs.REVERSIBLE] &= all((disque | captures)[e.chemin] == e.avant for e in effets)
        rendu = bs.prouver_impact(impact, politique, captures).theoremes
        assert {nom: issue == ga.PROUVE for nom, issue in rendu.items()} == attendu
        vus |= set(attendu.items())
    assert len(vus) == 2 * len(bs.INVARIANTS)  # chaque énoncé a été vu vrai et faux


def test_un_doute_de_z3_est_un_refus(bac, monkeypatch):
    moteur = bs.deliberatif._moteur()
    for reponse in ((None, {}), (False, {})):  # indécis, ou faits contradictoires qui prouveraient tout
        monkeypatch.setattr(moteur, "chercher", lambda *_, reponse=reponse, **__: reponse)
        rendu = bac.simuler(plan(fichier("creer", "x", contenu="1")))
        assert (
            rendu.statut == bs.REFUSE and rendu.certificat is None and rendu.preuve.violations == list(bs.INVARIANTS)
        )


def test_l_agent_resserre_la_politique_sans_pouvoir_l_elargir(monter):
    bac = monter(max_octets=100, autorisations=("fichier:notes/*",))
    ecrire, effacer = plan(fichier("creer", "x", contenu="y" * 101)), plan(fichier("supprimer", "config.json"))
    large = {"max_octets": 10**9, "budget_centimes": 10**9, "autorisations": ["fichier:*", "fichier:notes/*"]}
    assert bac.simuler(ecrire, large).preuve.violations == [bs.BORNES]
    assert bac.simuler(effacer, large).preuve.violations == [bs.DESTRUCTIONS]
    notes = plan(fichier("supprimer", "notes/mars.md"))
    assert bac.simuler(notes, large).statut == bs.CERTIFIE
    assert bac.simuler(notes, {"autorisations": []}).statut == bs.REFUSE
    assert bac.simuler(plan(sql("DELETE FROM commandes")), {"ecritures_sql": False}).statut == bs.BLOQUE
    for mauvais in (
        {"max_octets": -1},
        {"max_octets": True},
        {"autorisations": ["*"]},
        {"autorisations": "fichier:*"},
        {"inconnu": 1},
        {"ecritures_sql": 1},
    ):
        with pytest.raises(ga.ErreurGraphe):
            bac.simuler(notes, mauvais)


# -------------------------------------------------------------------------------------------- application et retour
def test_appliquer_puis_annuler_rend_le_dossier_a_l_identique(monter, racine):
    bac = monter(autorisations=("fichier:notes/*",))
    os.utime(racine / "config.json", ns=(10**18, 10**18))
    avant, date = bs.empreinte_arborescence(racine), (racine / "config.json").stat().st_mtime_ns
    travail = plan(
        fichier("remplacer", "config.json", ancien="80", nouveau="85"),
        fichier("supprimer", "notes/mars.md"),
        fichier("creer", "a/b/c.md", contenu="é\r\n"),
        sql("DELETE FROM commandes WHERE id > 99"),
        api("GET", FACTURES),
    )
    rendu = bac.simuler(travail)
    recu = bac.appliquer(travail, rendu.certificat)
    assert recu["statut"] == "APPLIQUE_REVERSIBLE" and recu["simules_seulement"] == {"sql": 1, "api": 1}
    assert (racine / "a/b/c.md").read_bytes() == "é\r\n".encode() and not (racine / "notes/mars.md").exists()
    assert b'"seuil": 85,\r\n' in (racine / "config.json").read_bytes()
    with pytest.raises(bs.Refus, match="ETAT_DERIVE|FICHIER_ABSENT|PLAN_BLOQUE"):
        bac.appliquer(travail, rendu.certificat)
    assert [t["etat"] for t in bac.transactions()] == ["APPLIQUEE"]
    assert bac.annuler(recu["transaction"])["statut"] == "ANNULE_A_L_IDENTIQUE"
    assert bs.empreinte_arborescence(racine) == avant and (racine / "config.json").stat().st_mtime_ns == date
    assert [t["etat"] for t in bac.transactions()] == ["ANNULEE"]
    for identifiant, code in (
        (recu["transaction"], "DEJA_ANNULEE"),
        ("0" * 32, "TRANSACTION_INCONNUE"),
        ("../transactions", "TRANSACTION_INCONNUE"),
        (None, "TRANSACTION_INCONNUE"),
    ):
        with pytest.raises(bs.Refus, match=code):
            bac.annuler(identifiant)
    with pytest.raises(
        bs.Refus, match="CERTIFICAT_DEJA_JOUE"
    ):  # même état qu'au départ, mais un certificat sert une fois
        bac.appliquer(travail, rendu.certificat)


def test_certificat_lie_au_plan_a_l_etat_au_lieu_et_au_temps(monter, racine, tmp_path):
    bac, heure = monter(), [1_000.0]
    bac.horloge = lambda: heure[0]
    travail = plan(fichier("ajouter", "notes/mars.md", contenu="fin\n"))
    certificat = bac.simuler(travail).certificat
    assert bac.ouvrir(certificat, travail)["impact"]["fichiers"] == 1
    (tmp_path / "ailleurs").mkdir()
    autre = bs.BacSableOutils(tmp_path / "ailleurs", CLE)
    autre.horloge = bac.horloge
    etranger = bs.BacSableOutils(racine, bytes(32), horloge=bac.horloge)
    altere = json.loads(json.dumps(certificat))
    altere["corps"]["politique"]["max_octets"] = 10**9
    cas = [
        (bac, plan(fichier("ajouter", "notes/mars.md", contenu="FIN\n")), certificat, "AUTRE_PLAN"),
        (autre, travail, certificat, "AUTRE_PERIMETRE"),
        (etranger, travail, certificat, "CERTIFICAT_INVALIDE"),
        (bac, travail, altere, "CERTIFICAT_INVALIDE"),
        (bac, travail, None, "CERTIFICAT_INVALIDE"),
        (bac, travail, {"corps": certificat["corps"]}, "CERTIFICAT_INVALIDE"),
    ]
    for lieu, demande, piece, code in cas:
        with pytest.raises(bs.Refus, match=code):
            lieu.appliquer(demande, piece)
    (racine / "notes/mars.md").write_bytes("# Mars\n\nÉtat : rouvert\n".encode())
    with pytest.raises(bs.Refus, match="ETAT_DERIVE"):
        bac.appliquer(travail, certificat)
    heure[0] += bs.DUREE_CERTIFICAT_S
    with pytest.raises(bs.Refus, match="CERTIFICAT_EXPIRE"):
        bac.appliquer(travail, certificat)
    assert (racine / "notes/mars.md").read_bytes() == "# Mars\n\nÉtat : rouvert\n".encode()
    with pytest.raises(ga.ErreurGraphe, match="ne fait que simuler"):
        bs.BacSableOutils(racine, CLE).transactions()
    with pytest.raises(ga.ErreurGraphe, match="hors du périmètre"):
        bs.BacSableOutils(racine, CLE, dossier=racine / "transactions")


def test_echec_en_route_defait_tout(bac, racine, monkeypatch):
    travail = plan(
        *[fichier("creer", f"neuf/{i}.txt", contenu=str(i)) for i in range(4)],
        fichier("ajouter", "vide.txt", contenu="plein"),
    )
    avant, ecrire, tiers = bs.empreinte_arborescence(racine), bs.noyau._ecrire_atomique, racine / "neuf" / "2.txt"

    def disque_plein(chemin, *reste, **options):
        if chemin.name == "3.txt":
            raise OSError("disque plein")
        ecrire(chemin, *reste, **options)

    def intrus(chemin, *reste, **options):
        ecrire(chemin, *reste, **options)
        if chemin.name == "1.txt":
            tiers.write_bytes(b"ecrit par un autre")

    monkeypatch.setattr(bs.noyau, "_ecrire_atomique", disque_plein)
    with pytest.raises(bs.Refus, match="ECHEC_ANNULE.*disque plein"):
        bac.appliquer(travail, bac.simuler(travail).certificat)
    assert bs.empreinte_arborescence(racine) == avant
    monkeypatch.setattr(bs.noyau, "_ecrire_atomique", intrus)
    with pytest.raises(bs.Refus, match="ECHEC_ANNULE.*2.txt"):
        bac.appliquer(travail, bac.simuler(travail).certificat)
    assert tiers.read_bytes() == b"ecrit par un autre"  # le travail d'autrui reste, le nôtre est défait
    tiers.unlink()
    tiers.parent.rmdir()
    assert bs.empreinte_arborescence(racine) == avant


def test_arret_brutal_puis_annulation(bac, racine, tmp_path):
    avant = bs.empreinte_arborescence(racine)
    travail = plan(
        fichier("remplacer", "config.json", ancien="80", nouveau="85"),
        fichier("creer", "n/m.txt", contenu="x"),
        fichier("ajouter", "vide.txt", contenu="plein"),
    )
    script = f"""import json, os, sys
sys.path.insert(0, {str(bs.RACINE_PROJET)!r})
from src import bac_sable_outils_agent as bs
ecrire, remplacer = bs.noyau._ecrire_atomique, bs.noyau._remplacer
def couper(source, cible):
    if cible.name == "vide.txt":
        os._exit(9)  # le provisoire est écrit, le renommage n'a pas eu lieu
    remplacer(source, cible)
bs.noyau._remplacer = couper
bac = bs.BacSableOutils({str(racine)!r}, bytes(range(32)), dossier={str(tmp_path / "transactions")!r})
plan = json.loads(sys.stdin.read())
bac.appliquer(plan, bac.simuler(plan).certificat)
"""
    fini = subprocess.run(
        [sys.executable, "-c", script], input=json.dumps(travail).encode(), capture_output=True, check=False
    )
    assert fini.returncode == 9, fini.stderr.decode("utf-8", "replace")
    assert (racine / "n/m.txt").exists() and list(racine.glob(".vide.txt.*.tmp"))
    [interrompue] = bac.transactions()
    assert interrompue["etat"] == "INTERROMPUE"
    bac.annuler(interrompue["transaction"])
    assert bs.empreinte_arborescence(racine) == avant


def test_annuler_n_ecrase_pas_le_travail_d_un_autre_ni_ne_croit_un_instantane_altere(bac, racine, tmp_path):
    travail = plan(
        fichier("ajouter", "notes/mars.md", contenu="fin\n"), fichier("ajouter", "config.json", contenu="\r\n")
    )
    identifiant = bac.appliquer(travail, bac.simuler(travail).certificat)["transaction"]
    applique = (racine / "config.json").read_bytes()
    (racine / "notes/mars.md").write_bytes(b"repris a la main")
    with pytest.raises(bs.Refus, match="ETAT_ETRANGER"):
        bac.annuler(identifiant)
    assert (racine / "notes/mars.md").read_bytes() == b"repris a la main"
    assert (racine / "config.json").read_bytes() == applique  # refus entier : rien n'a été touché
    (racine / "notes/mars.md").write_bytes("# Mars\n\nÉtat : clos\nfin\n".encode())
    dossier = tmp_path / "transactions" / identifiant
    instantane = next(dossier.glob("*.bin"))
    octets = instantane.read_bytes()
    instantane.write_bytes(octets + b"!")
    with pytest.raises(bs.Refus, match="INSTANTANE_ALTERE"):
        bac.annuler(identifiant)
    instantane.write_bytes(octets)
    intention = (dossier / "intention.json").read_bytes()
    (dossier / "intention.json").write_bytes(intention.replace(b"notes/mars.md", b"notes/avril.md"))
    with pytest.raises(bs.Refus, match="INTENTION_ALTEREE"):
        bac.annuler(identifiant)
    (dossier / "intention.json").write_bytes(intention)
    assert bac.annuler(identifiant)["statut"] == "ANNULE_A_L_IDENTIQUE" and not list(dossier.glob("*.bin"))


def test_retour_a_l_identique_sur_des_plans_tires_au_hasard(monter, racine):
    """Ce qui est appliqué est exactement ce qui était annoncé, et tout revient, quel que soit le plan."""
    bac, tirage, joues = monter(autorisations=("fichier:*",)), random.Random(1969), 0
    noms = ["config.json", "notes/mars.md", "vide.txt", "a.txt", "a/b.txt", "notes/x/y/z.md", "n/1", "n/2"]
    for _ in range(40):
        operations = []
        for _ in range(tirage.randint(1, 6)):
            contenu = "".join(tirage.choices("aé\r\n\t0 €", k=tirage.randint(0, 30)))
            action = tirage.choice(["creer", "ecrire", "ajouter", "supprimer"])
            operations.append(
                fichier(action, tirage.choice(noms), **({} if action == "supprimer" else {"contenu": contenu}))
            )
        # les opérations impossibles sur cet état sont écartées, les autres forment le plan
        fautives = {refus["operation"] for refus in bac.simuler(plan(*operations)).refus}
        travail = plan(
            *[o for rang, o in enumerate(operations) if rang not in fautives] or [fichier("lire", "vide.txt")]
        )
        rendu = bac.simuler(travail)
        if rendu.statut != bs.CERTIFIE:
            continue
        avant = bs.empreinte_arborescence(racine)
        recu = bac.appliquer(travail, rendu.certificat)
        for effet in rendu.impact.effets:
            chemin = racine / effet.chemin
            assert (bs._empreinte(chemin.read_bytes()) if chemin.exists() else None) == effet.apres
        bac.annuler(recu["transaction"])
        assert bs.empreinte_arborescence(racine) == avant
        joues += bool(rendu.impact.effets)
    assert joues >= 25


# ------------------------------------------------------------------------------------------------- outil et commande
def test_mcp_expose_l_outil():
    usine = pytest.importorskip("src.mcp_usine_gnj")
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 44
    assert usine.OUTILS[-4] == "simuler_bac_sable_outils" not in usine.OPERATIONS_STYMPHALE
    assert bs.VERSION == "1.69" and usine.VERSION == "1.72" and "v1.72" in usine.serveur.instructions
    assert "44 outils" in usine.__doc__ and "simuler_bac_sable_outils" in usine.__doc__
    assert "simuler_bac_sable_outils" in usine.serveur.instructions
    assert all(f"`{mode}`" in outils["simuler_bac_sable_outils"].description for mode in bs.MODES)


def test_outil_mcp_simule_partout_et_n_applique_que_dans_l_atelier(racine, tmp_path, monkeypatch):
    usine = pytest.importorskip("src.mcp_usine_gnj")
    monkeypatch.setenv("USINE_RACINE", str(tmp_path))

    def appeler(mode, contenu=""):
        rendu = asyncio.run(
            usine.serveur.call_tool("simuler_bac_sable_outils", {"mode": mode, "contenu_json": contenu})
        )
        return json.loads(rendu.content[0].text)

    travail = plan(fichier("creer", "neuf.txt", contenu="x"))
    ici = appeler("simuler", {"plan": travail, "perimetre": "perimetre"})
    assert ici["statut"] == bs.CERTIFIE and not (racine / "neuf.txt").exists()
    assert appeler("verifier", {"certificat": ici["certificat"], "plan": travail, "perimetre": "perimetre"})["valide"]
    assert appeler("appliquer", {"plan": travail, "certificat": ici["certificat"]})["code"] == "APPLICATION_FERMEE"
    assert appeler("simuler", {"plan": travail, "perimetre": "../ailleurs"})["code"] == "HORS_PERIMETRE"
    assert appeler("simuler", {"plan": travail, "perimetre": "absent"})["code"] == "CHEMIN_INVALIDE"
    politique = tmp_path / "politique.json"
    politique.write_text(json.dumps({"atelier": str(racine), "max_fichiers": 1}), encoding="utf-8")
    monkeypatch.setenv("USINE_BAC_SABLE_POLITIQUE", str(politique))
    deux = plan(fichier("creer", "1", contenu="x"), fichier("creer", "2", contenu="x"))
    large = {"plan": deux, "atelier": True, "bornes": {"max_fichiers": 50}}
    assert appeler("simuler", large)["preuve"]["violations"] == [bs.BORNES]
    certificat = appeler("simuler", {"plan": travail, "atelier": True})["certificat"]
    recu = appeler("appliquer", {"plan": travail, "certificat": certificat})
    assert recu["statut"] == "APPLIQUE_REVERSIBLE" and (racine / "neuf.txt").read_bytes() == b"x"
    assert {"transaction": recu["transaction"], "etat": "APPLIQUEE"} in appeler("transactions")["transactions"]
    assert appeler("annuler", {"transaction": recu["transaction"]})["statut"] == "ANNULE_A_L_IDENTIQUE"
    assert not (racine / "neuf.txt").exists()
    for mode, contenu in (("effacer", {}), ("simuler", {"plan": {}}), ("simuler", {"cle": "x"}), ("annuler", "[1]")):
        with pytest.raises(usine.ToolError):
            appeler(mode, contenu)


def test_demonstration_reversible_et_simulation_sous_2_ms(capsys):
    assert bs.main(["--demo", "--iterations", "60"]) == 0
    rendu = json.loads(capsys.readouterr().out)
    assert rendu["conforme"] and rendu["reversible"] and rendu["disque_intact_apres_simulation"]
    assert set(rendu["theoremes"].values()) == {ga.PROUVE} and all(rendu["attaques"].values())
    mesures = [rendu["simulation_hors_z3"]["p50_ms"]]
    while min(mesures) >= 2 and len(mesures) < 4:  # poste chargé : la meilleure passe fait foi
        mesures.append(bs.executer_demonstration(60)["simulation_hors_z3"]["p50_ms"])
    assert min(mesures) < 2 * float(os.environ.get("FACTEUR_LATENCE", "1")), mesures
    assert bs.main(["--simuler", str(Path(__file__).with_name("absent.json"))]) == 2
