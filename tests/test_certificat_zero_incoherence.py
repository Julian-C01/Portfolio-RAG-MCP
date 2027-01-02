"""Certificat zéro incohérence (étape 144) : le tribunal sur tout l'espace de travail, un certificat scellé, sans complaisance."""

from __future__ import annotations

import copy
import json

from src import certificat_zero_incoherence as cz
from src import tribunal_quintuple_universel as tr
from src.certificat_zero_incoherence import Projet

SAIN = {
    "README.md": "# Outil v1.0.0\n\nLancer `python -m outil`.\n",
    "CHANGELOG.md": "## 1.0.0\n",
    "outil.py": "if __name__ == '__main__':\n    print('ok')\n",
}
EPREUVE = """import json, pathlib, sys
pathlib.Path("passages.txt").open("a").write("x")
sys.stdout.write(json.dumps({
    "METIER": {"examens": 53, "constats": []},
    "LIMITES": {"examens": 4, "constats": [["BLOQUANT", "S10", "la suppression en brouillard exige une piece", "suivre le graphe"]]}}))
"""
JOUR = "2027-01-02"


def espace(tmp_path, projets: dict[str, dict[str, str]]):
    for nom, fichiers in projets.items():
        for fichier, contenu in fichiers.items():
            (tmp_path / nom / fichier).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / nom / fichier).write_text(contenu, encoding="utf-8")
    return tmp_path


def trois(tmp_path):
    espace(tmp_path, {"sain": SAIN, "fautif": SAIN | {"README.md": "# Outil v1.1.0\n\nLancer `python -m outil`.\n"}})
    return [Projet("Sain", "sain"), Projet("Fautif", "fautif"), Projet("Parti", "parti")]


# --- Le certificat -----------------------------------------------------------------------------------------------------------


def test_le_certificat_dit_la_mention_de_chaque_projet_sans_arrondir(tmp_path):
    jugements = cz.juger_espace(trois(tmp_path), tmp_path)
    document = cz.certificat(jugements, JOUR)
    assert [(f["projet"], f["mention"], f["unanime"]) for f in document["projets"]] == [
        ("Sain", "5/5 UNANIME", True),
        ("Fautif", "4/5", False),
        ("Parti", cz.ABSENT, False),
    ]
    assert (document["unanimes"], document["total"], document["mention"], document["zero_incoherence"]) == (
        1,
        3,
        "1/3 projets à 5/5 UNANIME",
        False,
    )
    assert (document["certificat"], document["version"], document["date"], document["signature"]) == (
        "zéro incohérence",
        cz.VERSION,
        JOUR,
        None,
    )
    fautif = {p["passe"]: (p["verdict"], p["corrections"]) for p in document["projets"][1]["passes"]}
    assert fautif == dict.fromkeys(tr.PASSES, (tr.ACQUITTE, 0)) | {"METIER": (tr.REJETE, 1)}
    assert (
        all(p["examens"] > 0 for f in document["projets"][:2] for p in f["passes"])
        and document["projets"][2]["passes"] == []
    )
    assert document["projets"][0]["etat"] == {"suivi": False} and len(document["projets"][0]["empreinte"]) == 64
    assert cz.certificat(cz.juger_espace([Projet("Sain", "sain")], tmp_path), JOUR)["zero_incoherence"] is True
    assert cz.certificat([], JOUR)["zero_incoherence"] is False  # rien de jugé : rien de certifié


def test_le_certificat_ne_publie_que_des_comptes(tmp_path):
    jugements = cz.juger_espace(trois(tmp_path), tmp_path)
    publie = json.dumps(cz.certificat(jugements, JOUR), ensure_ascii=False)
    assert (
        "README" not in publie
        and "journal des versions" not in publie
        and str(tmp_path) not in publie
        and tmp_path.name not in publie
    )
    detail = cz.rapport(
        jugements, cz.certificat(jugements, JOUR)
    )  # le détail va dans le rapport, qui reste sur le poste
    assert (
        "le README annonce la version 1.1.0, le journal des versions s'arrête à 1.0.0" in detail
        and "## Parti : ABSENT" in detail
    )
    assert (
        detail.startswith(f"# Certificat zéro incohérence du {JOUR} : 1/3 projets à 5/5 UNANIME\n")
        and "## Fautif : 4/5" in detail
    )


def test_le_sceau_refuse_un_certificat_retouche_et_la_signature_demande_la_cle(tmp_path):
    jugements = cz.juger_espace(trois(tmp_path), tmp_path)
    document = cz.certificat(jugements, JOUR)
    assert (
        cz.verifier(document)
        and len(document["sceau"]) == 64
        and document["sceau"] == cz.certificat(jugements, JOUR)["sceau"]
    )
    assert document["sceau"] != cz.certificat(jugements, "2027-01-03")["sceau"] and cz._sceau(
        {"a": 1, "b": 2}
    ) == cz._sceau({"b": 2, "a": 1})
    retouche = copy.deepcopy(document)
    retouche["projets"][1]["mention"], retouche["projets"][1]["unanime"] = "5/5 UNANIME", True
    assert not cz.verifier(retouche) and not cz.verifier(document | {"unanimes": 3}) and not cz.verifier({})
    signe = cz.certificat(jugements, JOUR, b"cle-du-cabinet")
    assert signe["sceau"] == document["sceau"] and len(signe["signature"]) == 64
    assert cz.verifier(signe, b"cle-du-cabinet") and not cz.verifier(signe) and not cz.verifier(signe, b"autre-cle")
    assert not cz.verifier(signe | {"signature": "0" * 64}, b"cle-du-cabinet")


def test_l_evolution_dit_ce_qui_a_bouge_d_un_certificat_au_suivant(tmp_path):
    projets = trois(tmp_path)
    avant = cz.certificat(cz.juger_espace(projets[:2], tmp_path), JOUR)
    (tmp_path / "fautif" / "README.md").write_text(SAIN["README.md"], encoding="utf-8")
    apres = cz.certificat(cz.juger_espace(projets, tmp_path), JOUR)
    assert cz.evolution(avant, apres) == [
        "Fautif : 4/5 → 5/5 UNANIME (Logique métier REJETE → ACQUITTE)",
        "Parti : nouveau, ABSENT",
    ]
    assert cz.evolution(apres, apres) == [] and cz.evolution({}, avant) == [
        "Sain : nouveau, 5/5 UNANIME",
        "Fautif : nouveau, 4/5",
    ]


# --- Dossiers, épreuve de terrain --------------------------------------------------------------------------------------------


def test_un_projet_se_trouve_par_motif_et_son_epreuve_ne_se_joue_qu_une_fois(tmp_path):
    espace(tmp_path, {"coffre/prive/client/app": SAIN | {"epreuve.py": EPREUVE}})
    projet = Projet(
        "App", "coffre/**/app", ("comptabilite",), None, ("{python}", "epreuve.py"), ("METIER", "LIMITES")
    )
    dossier = cz.dossier(projet, tmp_path)
    assert dossier.racine == tmp_path / "coffre" / "prive" / "client" / "app" and set(dossier.pieces) == {
        "METIER",
        "LIMITES",
    }
    assert (
        cz.dossier(Projet("Parti", "coffre/**/ailleurs"), tmp_path) is None
        and cz.dossier(Projet("Sans épreuve", "coffre"), tmp_path).pieces is None
    )
    ((_, jugement),) = cz.juger_espace([projet], tmp_path)
    verdicts = {v.passe: (v.verdict, v.examens) for v in jugement.verdicts}
    assert (
        verdicts["LIMITES"][0] == tr.REJETE
        and verdicts["METIER"][0] == tr.ACQUITTE
        and verdicts["METIER"][1] >= 53
        and jugement.mention == "4/5"
    )
    assert [c.constat for c in jugement.corrections] == ["la suppression en brouillard exige une piece"]
    assert (dossier.racine / "passages.txt").read_text() == "x"  # deux passes, une seule exécution


def test_une_copie_d_archive_n_est_jamais_jugee_a_la_place_du_projet(tmp_path):
    """« _archives » se trie avant le vrai dossier : le premier trouvé par le motif serait la copie, pas le projet."""
    vieux = SAIN | {"README.md": "# Outil v0.9.0\n\nLancer `python -m outil`.\n"}
    espace(
        tmp_path,
        {
            "prive/client/_archives/appli_avant/appli": vieux,
            "prive/client/sauvegardes/appli": vieux,
            "prive/client/appli": SAIN,
        },
    )
    projet = Projet("Appli", "prive/**/appli")
    vivant = tmp_path / "prive" / "client" / "appli"
    assert cz.trouver(projet, tmp_path) == cz.dossier(projet, tmp_path).racine == vivant
    ((_, jugement),) = cz.juger_espace([projet], tmp_path)
    assert (
        jugement.unanime
    )  # la copie archivée, elle, serait rejetée : son README annonce une autre version que son journal
    assert (
        cz.trouver(Projet("Archive seule", "prive/**/appli_avant"), tmp_path) is None
        and cz.trouver(Projet("Absent", "nulle/part"), tmp_path) is None
    )


def test_une_epreuve_promise_et_absente_fait_rejeter_ses_passes(tmp_path):
    espace(tmp_path, {"app": SAIN})
    ((_, jugement),) = cz.juger_espace(
        [Projet("App", "app", epreuve=("{python}", "epreuve_absente.py"), passes=("METIER", "CONFORMITE"))], tmp_path
    )
    assert {v.passe for v in jugement.verdicts if v.verdict == tr.REJETE} == {
        "METIER",
        "CONFORMITE",
    } and jugement.mention == "3/5"
    assert all(
        c.constat.startswith("examen interrompu : RuntimeError : l'épreuve a rendu le code 2")
        for c in jugement.corrections
    )


def test_les_six_projets_de_l_espace_sont_declares():
    assert [p.nom for p in cz.PROJETS] == [
        "Portfolio-RAG-MCP",
        "Accounting Controller v0.12",
        "QuantLab-Simulateur",
        "Revision-Master-CCA",
        "Cerveau2",
        "Laboratoire (LAB)",
    ]
    assert all(
        p.chemin == p.nom or "*" in p.chemin for p in cz.PROJETS
    )  # un dossier privé se désigne par un motif, pas par son nom
    comptable = cz.PROJETS[1]
    assert comptable.domaines == ("comptabilite",) and comptable.profil.publiques == {
        "/api/connexion",
        "/api/deconnexion",
    }
    assert (
        comptable.epreuve == ("{python}", "epreuve_tribunal.py")
        and set(comptable.passes) <= set(tr.PASSES)
        and cz.FILS_MAX == 4
    )
    assert cz.ESPACE.name and (cz.ESPACE / cz.PROJETS[0].chemin / "src" / "certificat_zero_incoherence.py").is_file()


# --- Commande ----------------------------------------------------------------------------------------------------------------


def test_la_commande_ecrit_le_certificat_le_rapport_et_ce_qui_a_bouge(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cz, "PROJETS", tuple(trois(tmp_path)[:2]))
    monkeypatch.delenv("GNJ_CLE_CERTIFICAT", raising=False)
    sortie, detail = tmp_path / "rendus" / "certificat.json", tmp_path / "rendus" / "rapport.md"
    arguments = ["--espace", str(tmp_path), "--sortie", str(sortie), "--rapport", str(detail)]
    assert cz.main(arguments) == 1
    affiche = capsys.readouterr().out
    assert (
        "1/2 projets à 5/5 UNANIME" in affiche
        and "| Fautif | 4/5 | REJETE (" in affiche
        and "Signature : aucune." in affiche
    )
    document = json.loads(sortie.read_text(encoding="utf-8"))
    assert (
        cz.verifier(document) and document["total"] == 2 and "## Fautif : 4/5" in detail.read_text(encoding="utf-8")
    )
    (tmp_path / "fautif" / "README.md").write_text(SAIN["README.md"], encoding="utf-8")
    monkeypatch.setenv("GNJ_CLE_CERTIFICAT", "cle-du-cabinet")
    assert cz.main(arguments) == 0
    affiche = capsys.readouterr().out
    assert (
        "Depuis le dernier certificat : Fautif : 4/5 → 5/5 UNANIME" in affiche
        and "Signature : HMAC-SHA-256." in affiche
    )
    assert cz.verifier(json.loads(sortie.read_text(encoding="utf-8")), b"cle-du-cabinet")
    assert (
        cz.main(["--espace", str(tmp_path), "--projet", "Sain"]) == 0 and "| Fautif |" not in capsys.readouterr().out
    )
    assert cz._option(["--projet", "A", "--projet", "B", "--espace"], "--projet") == ["A", "B"]
