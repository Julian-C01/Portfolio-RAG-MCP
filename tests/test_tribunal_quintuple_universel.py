"""Tribunal quintuple universel (étape 143) : cinq juges indépendants, un sabotage par passe, et des verdicts sans complaisance."""

from __future__ import annotations

import ast
import json
import subprocess
import sys

import pytest

from src import graphe_actions_exactes_z3 as graphe
from src import tribunal_quintuple_universel as tr
from src.tribunal_quintuple_universel import ACQUITTE, BLOQUANT, REJETE, RESERVE, SANS_OBJET, Dossier, juger

SERVEUR = """from http.server import BaseHTTPRequestHandler

HOTE = "127.0.0.1"


class Gestionnaire(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/etat":
            return self.repondre({})
        return self.send_error(404)


if __name__ == "__main__":
    print(HOTE)
"""
BADGES = "![v](https://img.shields.io/badge/version-v1.2.0-blue) ![r](https://img.shields.io/badge/roadmap-3%2F3%20faites-green)"
SAIN = {
    "README.md": f"# Projet\n\n{BADGES}\n\nLancer `python -m paquet.serveur`, lire `paquet/serveur.py`.\n",
    "CHANGELOG.md": "# Journal\n\n## [1.2.0] — 2027-01-02\n\n## [1.1.0] — 2026-12-01\n",
    "ROADMAP.md": "# Roadmap\n\n- [x] Étapes 1 à 2 : socle\n- [x] 3. Serveur (`paquet/serveur.py`) : v1.2.0\n",
    "paquet/__init__.py": "",
    "paquet/serveur.py": SERVEUR,
    "paquet/index.html": '<script>fetch("/api/etat");</script>\n',
    "donnees.json": '{"a": 1}\n',
}
COMPTA = ("comptabilite",)
GIT = [
    "git",
    "-c",
    "user.name=essai",
    "-c",
    "user.email=essai@exemple.invalid",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "core.hooksPath=.sans-crochets",
]


def projet(tmp_path, changes: dict[str, str | None] | None = None, domaines: tuple[str, ...] = COMPTA, **options):
    for nom, contenu in (SAIN | (changes or {})).items():
        if contenu is not None:
            (tmp_path / nom).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / nom).write_text(contenu, encoding="utf-8")
    return Dossier("Projet", tmp_path, domaines, **options)


def verdicts(jugement) -> dict[str, str]:
    return {v.passe: v.verdict for v in jugement.verdicts}


def constats(verdict, gravite: str = BLOQUANT) -> list[str]:
    return [c.constat for c in verdict.constats if c.gravite == gravite]


def git(racine, *arguments: str) -> str:
    return subprocess.run([*GIT, "-C", str(racine), *arguments], check=True, capture_output=True, text=True).stdout


# --- Projet sain : cinq acquittements ----------------------------------------------------------------------------------------


def test_un_projet_sain_recoit_cinq_acquittements_et_garde_ses_reserves(tmp_path):
    jugement = juger(projet(tmp_path))
    assert (
        verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) and jugement.mention == tr.UNANIME == "5/5 UNANIME"
    )
    assert (
        jugement.unanime
        and jugement.score == 5
        and jugement.corrections == ()
        and dict(jugement.etat) == {"suivi": False}
    )
    assert [c.constat for c in jugement.reserves] == [
        "aucun fichier du dossier n'est suivi par Git : ni historique ni auteur des modifications"
    ]
    assert all(v.examens > 0 and len(v.empreinte) == 64 and v.titre == tr.TITRES[v.passe] for v in jugement.verdicts)
    assert juger(projet(tmp_path)).empreinte == jugement.empreinte and len(jugement.empreinte) == 64
    assert tr._sceau({"b": 1, "a": "é"}) == tr._sceau({"a": "é", "b": 1}) != tr._sceau({"a": "e", "b": 1})


def test_chaque_juge_examine_ce_qui_le_regarde(tmp_path):
    dossier = projet(tmp_path)
    assert tr.examiner_pilotage(tmp_path) == (4, []) and tr.examiner_citations(tmp_path) == (1, [])
    assert tr.examiner_catalogue(COMPTA) == (len(graphe.CATALOGUE["comptabilite"]), [])
    assert tr.examiner_surfaces(tmp_path, None) == (3, [])  # une route, un appel, une commande documentée
    assert tr.examiner_sources(tmp_path) == (7, []) and tr.examiner_synchronisation(tmp_path) == (0, [])
    assert tr.examiner_secrets(tmp_path)[0] == 7 and tr.examiner_expositions(tmp_path) == (2, [])
    assert [tr.JUGES[passe](dossier).passe for passe in tr.PASSES] == list(tr.PASSES)
    assert tr._lire(tmp_path, "donnees.json") == '{"a": 1}\n' and tr._lire(tmp_path, "absent.md") is None


def test_un_projet_sans_document_ni_domaine_laisse_les_juges_sans_objet(tmp_path):
    jugement = juger(Dossier("Vide", tmp_path, ()))
    assert verdicts(jugement) == {
        "METIER": SANS_OBJET,
        "Z3": SANS_OBJET,
        "ECRANS": SANS_OBJET,
        "LIMITES": SANS_OBJET,
        "CONFORMITE": ACQUITTE,
    }
    assert jugement.mention == "1/5" and not jugement.unanime and jugement.corrections == ()
    (tmp_path / "outil.py").write_text("X = 1\n", encoding="utf-8")
    generique = juger(
        Dossier("Sans métier", tmp_path)
    )  # le domaine « depot » ne dit rien du métier : le juge métier reste sans objet
    assert (
        verdicts(generique)["METIER"] == SANS_OBJET
        and verdicts(generique)["Z3"] == ACQUITTE
        and generique.mention == "3/5"
    )


# --- Passe 1 : logique métier ------------------------------------------------------------------------------------------------


def test_le_juge_metier_rejette_une_version_ou_une_feuille_de_route_qui_se_contredit(tmp_path):
    route = "# Roadmap\n\n- [x] Étapes 1 à 2 : socle\n- [x] 2. Doublon\n- [ ] 5. À faire (`paquet/futur.py`)\n- [x] 6. Livré (`paquet/perdu.py`, `paquet/serveur.py`)\n"
    jugement = juger(projet(tmp_path, {"CHANGELOG.md": "## [1.1.0] — 2026-12-01\n", "ROADMAP.md": route}))
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {"METIER": REJETE} and jugement.mention == "4/5"
    assert constats(jugement.verdicts[0]) == [
        "le README annonce 3 étapes sur 3, la feuille de route en compte 5 sur 6",
        "le README annonce la version 1.2.0, le journal des versions s'arrête à 1.1.0",
        "la feuille de route saute les étapes 3 à 4",
        "étapes écrites deux fois : 2",
        "l'étape 6, cochée, cite « paquet/perdu.py », fichier absent",
    ]
    assert (
        jugement.verdicts[0].constats[-1].lieu == "ROADMAP.md:6" and tr._plages([7, 3, 1, 2, 9, 8]) == "1 à 3, 7 à 9"
    )


def test_une_feuille_de_route_peut_commencer_apres_la_premiere_etape(tmp_path):
    badges = BADGES.replace("3%2F3", "88%2F89")
    route = "- [x] Étapes 87 à 88 : noyaux\n- [ ] 89. Suite\n"
    assert tr.examiner_pilotage(projet(tmp_path, {"README.md": f"# P\n{badges}\n", "ROADMAP.md": route}).racine) == (
        3,
        [],
    )
    titre = projet(
        tmp_path,
        {
            "README.md": "# Projet v1.3.0\n",
            "CHANGELOG.md": "## Déploiement\n\n## 1.35.0 — 2026-12-24\n",
            "ROADMAP.md": None,
        },
    )
    (tmp_path / "ROADMAP.md").unlink()
    assert [c[2] for c in tr.examiner_pilotage(titre.racine)[1]] == [
        "le README annonce la version 1.3.0, le journal des versions s'arrête à 1.35.0"
    ]


def test_un_fichier_cite_et_absent_vaut_reserve_un_domaine_inconnu_vaut_rejet(tmp_path):
    lisez = SAIN["README.md"] + "Voir `paquet/absent.py`, `donnees/produit.json` et `github.com/exemple/depot.git`.\n"
    jugement = juger(projet(tmp_path, {"README.md": lisez}, domaines=("comptabilite", "astrologie")))
    assert verdicts(jugement)["METIER"] == verdicts(jugement)["Z3"] == REJETE and jugement.mention == "3/5"
    assert constats(jugement.verdicts[0]) == [
        "domaine « astrologie » inconnu du catalogue d'actions (comptabilite, depot)"
    ]
    assert constats(jugement.verdicts[0], RESERVE) == [
        "« donnees/produit.json » est cité, fichier absent",
        "« paquet/absent.py » est cité, fichier absent",
    ]
    assert constats(jugement.verdicts[1]) == ["aucun graphe à prouver pour le domaine « astrologie »"]


# --- Passe 2 : preuves Z3 ----------------------------------------------------------------------------------------------------


def test_le_juge_z3_rejette_un_graphe_refute_que_la_lecture_metier_laisse_passer(tmp_path, monkeypatch):
    fautive = graphe.nature(
        "N",
        "Nature fautive",
        (graphe.remede("A", "Remède A", preuves=("p",)),),
        variables={"etat": ("X", "Y")},
        interdits=(("A", {"etat": "Y"}),),
    )
    monkeypatch.setitem(graphe.CATALOGUE, "fautif", {"N": fautive})
    jugement = juger(projet(tmp_path, domaines=("fautif",)))
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {
        "Z3": REJETE
    }  # le juge métier lit un remède en tout contexte
    assert constats(jugement.verdicts[1]) == ["INTERDITS réfutée par Z3 : remède A, contexte {'etat': 'Y'}"]


@pytest.mark.parametrize(("domaine", "code"), [(d, c) for d, natures in graphe.CATALOGUE.items() for c in natures])
def test_chaque_nature_sabotee_est_refutee_par_z3_sur_la_propriete_visee(domaine, code):
    mutants = tr.saboter(graphe.CATALOGUE[domaine][code])
    assert (
        len(mutants) >= 3
        and len({p for p, _ in mutants}) == len(mutants)
        and {p for p, _ in mutants} <= set(graphe.PROPRIETES)
    )
    for propriete, mutant in mutants:
        assert (
            graphe.prouver(mutant).proprietes[propriete] == graphe.REFUTE
            and graphe.contre_epreuve(mutant)[propriete] is False
        )


def test_un_prouveur_complaisant_est_demasque_par_les_graphes_sabotes(monkeypatch):
    examens, releves = tr.examiner_preuves(COMPTA)
    assert releves == [] and examens >= 5 * len(graphe.CATALOGUE["comptabilite"])
    tout_prouve = dict.fromkeys(graphe.PROPRIETES, graphe.PROUVE)
    monkeypatch.setattr(
        graphe, "prouver", lambda n: graphe.Preuve(n.code, graphe.PROUVE, tout_prouve, (), 1, 0, "0" * 64)
    )
    _, releves = tr.examiner_preuves(COMPTA)
    assert {r[0] for r in releves} == {BLOQUANT} and len(releves) >= 3 * len(graphe.CATALOGUE["comptabilite"])
    assert all(r[2].startswith("Z3 laisse passer un graphe saboté") for r in releves)


def test_le_graphe_du_depot_est_applique_a_l_etat_reel_et_voit_un_historique_publie_reecrit(tmp_path):
    origine, depot = tmp_path / "origine.git", tmp_path / "depot"
    subprocess.run(["git", "init", "-q", "--bare", str(origine)], check=True, capture_output=True)
    subprocess.run(["git", "clone", "-q", str(origine), str(depot)], check=True, capture_output=True)
    assert tr.examiner_depot(depot) == (0, []) and tr.examiner_depot(tmp_path / "ailleurs") == (
        0,
        [],
    )  # ni commit, ni dépôt
    for numero in (1, 2):
        (depot / "note.txt").write_text(f"version {numero}\n", encoding="utf-8")
        git(depot, "add", "note.txt")
        git(depot, "commit", "-q", "-m", f"note {numero}")
        git(depot, "push", "-q", "-u", "origin", "HEAD")
    etat = tr.etat_git(depot)
    assert (etat["suivi"], etat["modifies"], etat["avance"], etat["retard"], len(etat["tete"])) == (True, 0, 0, 0, 12)
    assert tr.examiner_depot(depot) == (2, []) and tr._git(depot, "rev-parse", "HEAD").strip().startswith(
        etat["tete"]
    )
    git(depot, "commit", "-q", "--amend", "-m", "note 2 réécrite")
    assert tr.etat_git(depot)["avance"] == 1 and tr.examiner_depot(depot) == (
        2,
        [],
    )  # réécrit sur ce poste, pas encore publié
    git(depot, "push", "-q", "--force", "origin", "HEAD")
    examens, releves = tr.examiner_depot(depot)
    assert (
        examens == 3
        and [(r[0], r[1]) for r in releves] == [(RESERVE, "git")]
        and "l'historique publié a été réécrit" in releves[0][2]
    )
    assert tr._git(depot, "commande-inconnue") is None and tr.examiner_tracabilite(depot) == (2, [])


# --- Passe 3 : cohérence inter-écrans ----------------------------------------------------------------------------------------


def test_le_juge_des_ecrans_rejette_un_appel_non_servi_sans_toucher_aux_autres(tmp_path):
    jugement = juger(
        projet(tmp_path, {"paquet/index.html": '<script>fetch("/api/etat"); fetch("/api/absent");</script>\n'})
    )
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {"ECRANS": REJETE}
    assert constats(jugement.verdicts[2]) == ["[ROUTES] l'écran appelle GET /api/absent, que le serveur ne sert pas"]
    assert (
        jugement.verdicts[2].constats[0].lieu == "paquet/index.html:1"
        and jugement.corrections == jugement.verdicts[2].corrections
    )


# --- Passe 4 : cas limites ---------------------------------------------------------------------------------------------------

DOUBLONS = """
TABLE = {"a": 1, "b": 2, "a": 3}
MEME = {"a": 1, "a": 1, 1: "x", "1": "y"}


def calcul():
    return 1


def calcul():
    return 2


class Fiche:
    @property
    def nom(self):
        return self._nom

    @nom.setter
    def nom(self, valeur):
        self._nom = valeur


@route("/a")
def page():
    return "a"


@route("/b")
def page():
    return "b"
"""
TESTS_EN_DOUBLE = "import pytest\n\n\n@pytest.mark.parametrize('x', [1])\ndef test_cas(x):\n    assert x\n\n\ndef test_cas():\n    assert True\n"


def test_le_juge_des_limites_rejette_sources_illisibles_marques_de_fusion_et_definitions_en_double(tmp_path):
    fusion = "\n".join(["debut", "<" * 7 + " HEAD", "a", "=" * 7, "b", ">" * 7 + " branche", "fin"])
    jugement = juger(
        projet(
            tmp_path,
            {
                "paquet/casse.py": "def (:\n    pass\n",
                "donnees.json": "{'a': 1}\n",
                "notes.md": fusion,
                "paquet/doublons.py": DOUBLONS,
                "tests/test_cas.py": TESTS_EN_DOUBLE,
                ".vscode/settings.json": "{ // commentaire admis\n}\n",
            },
        )
    )
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {"LIMITES": REJETE}
    assert [(c.lieu, c.constat.split(" :")[0]) for c in jugement.verdicts[3].corrections] == [
        ("donnees.json", "JSON invalide"),
        ("notes.md", "marque de fusion Git restée dans le fichier"),
        ("paquet/casse.py:1", "le module ne se lit pas"),
        ("paquet/doublons.py:10", "« calcul » est défini deux fois (déjà ligne 6)"),
        ("paquet/doublons.py:2", "clé 'a' écrite deux fois dans le même dictionnaire"),
        ("tests/test_cas.py:9", "« test_cas » est défini deux fois (déjà ligne 5)"),
    ]
    assert [(c.lieu, c.constat) for c in jugement.verdicts[3].reserves] == [
        ("paquet/doublons.py:3", "clé 'a' écrite deux fois dans le même dictionnaire")
    ]
    assert (
        not tr._marque_de_fusion("<" * 7 + " HEAD\nsans suite\n")
        and tr._marque_de_fusion(fusion)
        and tr.doublons(ast.parse("X = {}"), "x.py") == []
    )


# --- Passe 5 : sécurité, conformité, traçabilité -----------------------------------------------------------------------------

EXPOSE = """
import os
import pickle
import subprocess

import requests


def servir(commande, octets, expression):
    subprocess.run(commande, shell=True)
    os.system(commande)
    requests.get("https://exemple.org", verify=False)
    eval(expression)
    eval("1 + 1")
    return pickle.loads(octets), ("0.0.0.0", 8000)
"""


def test_le_juge_de_conformite_rejette_une_cle_en_clair_et_reserve_les_expositions(tmp_path):
    cle = "sk-" + "ant-" + "api03-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    exemple = "sk-" + "ant-" + "x" * 30
    jugement = juger(
        projet(
            tmp_path,
            {
                "config.py": f'CLE = "{cle}"\nEXEMPLE = "{exemple}"\n',
                "paquet/expose.py": EXPOSE,
                "tests/test_expose.py": EXPOSE,
            },
        )
    )
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {"CONFORMITE": REJETE}
    conformite = jugement.verdicts[4]
    assert [(c.lieu, c.constat) for c in conformite.corrections] == [("config.py:1", "clé Anthropic écrite en clair")]
    assert cle not in json.dumps(
        [list(c) for c in conformite.constats], ensure_ascii=False
    )  # le constat ne répète jamais la valeur
    assert sorted(
        (c.lieu, c.constat.split(" :")[0].split(" (")[0]) for c in conformite.reserves if c.lieu != "git"
    ) == [
        ("paquet/expose.py:10", "commande confiée à un shell"),
        ("paquet/expose.py:11", "commande confiée à un shell"),
        ("paquet/expose.py:12", "certificat TLS non vérifié"),
        ("paquet/expose.py:13", "« eval » sur une expression construite"),
        ("paquet/expose.py:15", "adresse « 0.0.0.0 »"),
        ("paquet/expose.py:15", "désérialisation « pickle »"),
    ]
    assert tr._nom(ast.parse("a.b.c()").body[0].value.func) == "c" and tr._nom(None) == ""


def test_dans_un_depot_un_fichier_de_secrets_suivi_est_rejete_et_l_etat_est_ecrit_au_rapport(tmp_path, capsys):
    dossier = projet(
        tmp_path,
        {
            ".env": "JETON=abc\n",
            ".env.example": "JETON=\n",
            ".env.prod.example": "JETON=\n",
            "cles/serveur.pem": "x\n",
        },
        domaines=("depot",),
    )
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
    git(tmp_path, "add", "-A")
    jugement = juger(dossier)
    assert (
        jugement.etat["suivi"]
        and jugement.etat["tete"] == ""
        and jugement.etat["modifies"] == len(SAIN) + 4
        and jugement.etat["avance"] is None
    )
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {"CONFORMITE": REJETE}
    assert [(c.lieu, c.constat) for c in jugement.corrections] == [
        (".env", "fichier de secrets suivi par Git"),
        ("cles/serveur.pem", "fichier de secrets suivi par Git"),
    ]
    assert [c.constat.split(" :")[0] for c in jugement.reserves] == [
        "11 entrées diffèrent du dernier commit (aucun)",
        "la branche n'a pas de branche amont",
    ]
    texte = tr.rapport(jugement)
    assert (
        texte.startswith("## Projet : 4/5\n\nÉtat : commit aucun, 11 entrées modifiées.")
        and "### Corrections exigées" in texte
        and "### Réserves" in texte
    )
    assert (
        "| Sécurité, conformité et traçabilité | REJETE | " in texte
        and "- [CONFORMITE] `.env` : fichier de secrets suivi par Git. Exigence : " in texte
    )
    assert "… et 1 autres réserves." in tr.rapport(jugement, reserves_max=1)
    assert tr.main([str(tmp_path)]) == 1 and "## " + tmp_path.name + " : 4/5" in capsys.readouterr().out


# --- Pièces du dossier, commande ---------------------------------------------------------------------------------------------


def test_une_piece_du_dossier_compte_comme_un_examen_et_peut_faire_rejeter_sa_passe(tmp_path):
    vus = []

    def terrain(dossier):
        vus.append(dossier.nom)
        return 3, [
            (BLOQUANT, "ecran.html:4", "le bouton exige une pièce que le remède ne laisse pas", "suivre le graphe"),
            (RESERVE, "a", "b", "c"),
        ]

    def en_panne(dossier):
        raise RuntimeError("base absente")

    jugement = juger(projet(tmp_path, pieces={"LIMITES": [terrain], "METIER": [en_panne]}))
    assert verdicts(jugement) == dict.fromkeys(tr.PASSES, ACQUITTE) | {
        "LIMITES": REJETE,
        "METIER": REJETE,
    } and vus == ["Projet"]
    assert (
        constats(jugement.verdicts[3]) == ["le bouton exige une pièce que le remède ne laisse pas"]
        and jugement.verdicts[3].examens == 7 + 3
    )
    assert constats(jugement.verdicts[0]) == [
        "examen interrompu : RuntimeError : base absente"
    ]  # un examen qui plante n'acquitte pas
    seul = tr._instruire("ECRANS", Dossier("Seul", tmp_path), [lambda: (0, [])])
    assert (seul.verdict, seul.examens, seul.constats) == (SANS_OBJET, 0, ())


def test_une_epreuve_jouee_par_une_commande_rend_ses_examens_ou_fait_rejeter(tmp_path):
    rendu = json.dumps({"examens": 53, "constats": [[RESERVE, "S10", "doublon à confirmer", "resynchroniser"]]})
    code = f"import pathlib, sys; sys.stdout.write({rendu!r}); pathlib.Path('trace.txt').write_text('ici')"
    dossier = projet(tmp_path)
    assert tr.epreuve([sys.executable, "-c", code])(dossier) == (
        53,
        [(RESERVE, "S10", "doublon à confirmer", "resynchroniser")],
    )
    assert (tmp_path / "trace.txt").read_text() == "ici"  # l'épreuve se joue dans le dossier du projet
    echec = tr.epreuve([sys.executable, "-c", "import sys; sys.stderr.write('dossier illisible'); sys.exit(3)"])
    jugement = juger(dossier._replace(pieces={"LIMITES": [echec]}))
    assert constats(jugement.verdicts[3]) == [
        "examen interrompu : RuntimeError : l'épreuve a rendu le code 3 : dossier illisible"
    ]


def test_la_commande_juge_le_dossier_donne_avec_ses_domaines(tmp_path, capsys):
    projet(tmp_path)
    assert tr.main([str(tmp_path), "--domaine", "comptabilite"]) == 0
    sortie = capsys.readouterr().out
    assert (
        f"## {tmp_path.name} : 5/5 UNANIME" in sortie
        and "État : dossier hors gestion de version." in sortie
        and "### Corrections" not in sortie
    )
    assert (
        tr.main(["--domaine", "astrologie", str(tmp_path)]) == 1
        and "domaine « astrologie » inconnu" in capsys.readouterr().out
    )
