"""Auditeur de surfaces croisées (étape 142) : routes, méthodes, champs, énumérations, permissions, constantes, modules et liens."""

from __future__ import annotations

import json
import subprocess

import pytest

from src import auditeur_surfaces_croisees as au
from src.auditeur_surfaces_croisees import BLOQUANT, RESERVE, Profil, auditer

SERVEUR = """
JUSTIFICATION_MIN = 10
SESSION_S, ESSAIS = 3600, 5
TRAITEMENTS = {"operee": "Corrigé", "non_operee": "Justifié"}
MODES = {"ecriture": "Écriture", "suppression_brouillard": "Supprimé", "piece_rattachee": "Pièce"}


def texte(q, champ):
    return str(q.get(champ, ""))


class Application:
    def __init__(self):
        libres, cabinet, dossier = self._libre, self._cabinet, self._sur_dossier
        self.routes = {
            ("GET", "/api/accueil"): libres(self.accueil), ("POST", "/api/connexion"): libres(self.connexion),
            ("GET", "/api/circuit"): dossier(self.circuit), ("POST", "/api/circuit/traiter"): dossier(self.circuit_traiter),
            ("POST", "/api/clients/creer"): cabinet(self.client_creer),
            ("GET", "/api/journal/verifier"): dossier(lambda e, q, c: e.verifier()), ("GET", "/api/export"): dossier(self.export)}

    @staticmethod
    def _libre(action):
        return action

    def _cabinet(self, action):
        def route(q, jeton):
            return action(q, self.acteur(jeton))
        return route

    def _sur_dossier(self, action):
        def route(q, jeton):
            e = self.ouvrir(texte(q, "dossier"))
            return action(e, q, self.acteur(jeton))
        return route

    def accueil(self, q, jeton):
        return {}

    def connexion(self, q, jeton):
        return self.ouvrir_session(q.get("identifiant"), q.get("code"))

    def circuit(self, e, q, compte):
        return e.vue()

    def circuit_traiter(self, e, q, compte):
        e.traiter(compte, q.get("point"), q.get("traitement"), *(texte(q, c) for c in ("justification", "piece")))
        return self.circuit(e, q, compte)

    def client_creer(self, q, compte):
        return self.base.creer(q["nom"], q.get("siren"))

    def export(self, e, q, compte):
        return e.exporter(**q)
"""
PAGE = """<!doctype html><script>
const JUSTIFICATION_MIN = 10;
async function appel(methode, chemin, donnees) { return fetch(chemin, {method: methode, body: JSON.stringify(donnees)}); }
const post = (c, d) => appel("POST", "/api/" + c, d), get = (c, d) => appel("GET", "/api/" + c, d);
const enregistrer = (chemin, d, texte) => async () => { const r = await post(chemin, typeof d === "function" ? d() : d); return r; };
const DECISION = {operee: ["Corrigé", "ok"], non_operee: ["Justifié", "info"]};
async function ouvrir() { await get("accueil"); await post("connexion", {identifiant: nom.value, code: code.value}); await get("circuit"); }
const traiter = p => post("circuit/traiter", {point: p.id, traitement: b.traitement, justification: b.justification, piece: zone.hidden ? "" : b.piece});
const creer = enregistrer("clients/creer", () => ({nom: nom.value, siren: siren.value}), "Client créé");
const verifier = () => get("journal/verifier");
const lien = "/api/export?dossier=" + dossier;
</script>
"""
PROFIL = Profil(
    ("serveur.py",),
    ("index.html",),
    publiques=frozenset({"/api/connexion"}),
    champs_implicites=frozenset({"dossier"}),
)


def projet(tmp_path, serveur: str = SERVEUR, page: str = PAGE, profil: Profil | None = PROFIL):
    (tmp_path / "serveur.py").write_text(serveur, encoding="utf-8")
    (tmp_path / "index.html").write_text(page, encoding="utf-8")
    return auditer(tmp_path, profil)


def change(texte: str, avant: str, apres: str) -> str:
    assert avant in texte, avant
    return texte.replace(avant, apres)


def ecarts(audit, axe: str, gravite: str = BLOQUANT) -> list[str]:
    return [e.constat for e in audit.ecarts if (e.axe, e.gravite) == (axe, gravite)]


# --- Projet accordé ----------------------------------------------------------------------------------------------------------


def test_un_projet_accorde_ne_releve_aucun_ecart(tmp_path):
    audit = projet(tmp_path)
    assert audit.ecarts == () and audit.bloquants == () and len(audit.routes) == 7 and len(audit.empreinte) == 64
    assert {(r.methode, r.chemin, r.garde, r.action) for r in audit.routes} >= {
        ("GET", "/api/accueil", "_libre", "accueil"),
        ("POST", "/api/circuit/traiter", "_sur_dossier", "circuit_traiter"),
        ("POST", "/api/clients/creer", "_cabinet", "client_creer"),
        ("GET", "/api/journal/verifier", "_sur_dossier", "lambda"),
    }
    appels = {(a.methode, a.chemin): a.champs for a in audit.appels}
    assert appels == {
        ("GET", "/api/accueil"): None,
        ("POST", "/api/connexion"): frozenset({"identifiant", "code"}),
        ("GET", "/api/circuit"): None,
        ("POST", "/api/circuit/traiter"): frozenset({"point", "traitement", "justification", "piece"}),
        ("POST", "/api/clients/creer"): frozenset({"nom", "siren"}),
        ("GET", "/api/journal/verifier"): None,
    }
    assert au.resume(audit)["bloquants"] == dict.fromkeys(au.AXES, 0) and au.resume(audit)["routes"] == 7
    assert dict(audit.mesures) == {"routes": 7, "appels": 6, "imports": 0, "commandes": 0, "liens": 0}


def test_les_lectures_suivent_la_requete_jusque_dans_la_garde_et_la_methode_deleguee():
    lectures = au.lectures_python(SERVEUR)
    assert lectures["circuit_traiter"] == au.Lecture(
        frozenset({"point", "traitement", "justification", "piece"}), True
    )
    assert lectures["_sur_dossier"] == au.Lecture(frozenset({"dossier"}), True) and lectures[
        "_cabinet"
    ] == au.Lecture(frozenset(), True)
    assert (
        lectures["client_creer"] == au.Lecture(frozenset({"nom", "siren"}), True)
        and lectures["texte"].complet is False
    )
    assert lectures["export"] == au.Lecture(
        frozenset(), False
    )  # « **q » : la requête part en entier, rien n'est jugé
    assert "accueil" in lectures and "_libre" not in lectures


# --- Un écart par axe --------------------------------------------------------------------------------------------------------


def test_un_appel_vers_une_adresse_non_servie_est_bloquant(tmp_path):
    audit = projet(tmp_path, page=change(PAGE, 'get("circuit");', 'get("circuit"); await get("circuit/etat");'))
    assert ecarts(audit, "ROUTES") == ["l'écran appelle GET /api/circuit/etat, que le serveur ne sert pas"]
    assert (
        audit.bloquants[0].lieu == "index.html:7"
        and audit.bloquants[0].exigence == "servir cette adresse, ou corriger l'appel"
    )


def test_une_methode_que_la_route_n_admet_pas_est_bloquante(tmp_path):
    audit = projet(tmp_path, page=change(PAGE, 'await get("accueil");', 'await post("accueil", {});'))
    assert (
        ecarts(audit, "METHODES") == ["l'écran appelle /api/accueil en POST, le serveur n'admet que GET"]
        and len(audit.bloquants) == 1
    )


def test_un_champ_envoye_que_l_action_ne_lit_pas_est_bloquant_puis_leve_quand_elle_le_lit(tmp_path):
    page = change(PAGE, "traitement: b.traitement,", "traitement: b.traitement, mode: b.mode,")
    audit = projet(tmp_path, page=page)
    assert ecarts(audit, "CHAMPS") == [
        "POST /api/circuit/traiter : l'écran envoie mode, que l'action « circuit_traiter » ne lit pas"
    ]
    serveur = change(SERVEUR, 'q.get("traitement"), ', 'q.get("traitement"), q.get("mode"), ')
    assert projet(tmp_path, serveur, page).ecarts == ()


def test_un_champ_n_est_pas_juge_quand_la_requete_est_confiee_en_entier(tmp_path):
    page = change(
        PAGE, "const verifier", 'const exporter = () => get("export", {format: "csv", inconnu: 1});\nconst verifier'
    )
    assert projet(tmp_path, page=page).ecarts == ()


def test_un_code_du_serveur_absent_de_la_table_de_l_ecran_est_bloquant(tmp_path):
    serveur = change(SERVEUR, '"non_operee": "Justifié"}', '"non_operee": "Justifié", "declaree": "Déclaré"}')
    audit = projet(tmp_path, serveur)
    assert ecarts(audit, "ENUMERATIONS") == [
        "la table « DECISION » de l'écran ignore declaree, que le serveur admet (TRAITEMENTS, serveur.py:4)"
    ]
    page = change(
        PAGE,
        'non_operee: ["Justifié", "info"]}',
        'non_operee: ["Justifié", "info"], declaree: ["Déclaré", "av"], ancienne: ["?", "ko"]}',
    )
    audit = projet(tmp_path, serveur, page)
    assert audit.bloquants == () and ecarts(audit, "ENUMERATIONS", RESERVE) == [
        "la table « DECISION » de l'écran porte ancienne, absent de TRAITEMENTS (serveur.py:4)"
    ]


def test_une_route_qui_modifie_sans_garde_est_bloquante_sauf_adresse_publique(tmp_path):
    audit = projet(tmp_path, change(SERVEUR, "cabinet(self.client_creer)", "libres(self.client_creer)"))
    assert ecarts(audit, "PERMISSIONS") == ["POST /api/clients/creer modifie des données sans garde (« _libre »)"]
    sans_exception = projet(tmp_path, profil=PROFIL._replace(publiques=frozenset()))
    assert ecarts(sans_exception, "PERMISSIONS") == [
        "POST /api/connexion modifie des données sans garde (« _libre »)"
    ]


def test_une_constante_de_meme_nom_et_de_valeur_differente_est_bloquante(tmp_path):
    audit = projet(
        tmp_path, page=change(PAGE, "const JUSTIFICATION_MIN = 10;", "const justificationMin = 12, ESSAIS = 5;")
    )
    assert ecarts(audit, "CONSTANTES") == ["« justificationMin » vaut 12 à l'écran et 10 au serveur (serveur.py:2)"]
    assert au.constantes_python(SERVEUR) == {"JUSTIFICATION_MIN": (10, 2), "SESSION_S": (3600, 3), "ESSAIS": (5, 3)}


def test_une_route_qu_aucun_ecran_n_appelle_est_une_reserve(tmp_path):
    serveur = change(
        SERVEUR,
        '("POST", "/api/clients/creer")',
        '("POST", "/api/clients/modifier"): cabinet(self.client_creer), ("POST", "/api/clients/creer")',
    )
    audit = projet(tmp_path, serveur)
    assert audit.bloquants == () and ecarts(audit, "ROUTES", RESERVE) == [
        "POST /api/clients/modifier n'est appelée par aucun écran"
    ]


# --- Autres styles de serveur et d'écran -------------------------------------------------------------------------------------

FASTAPI = """
from fastapi import Depends, FastAPI
app = FastAPI()

@app.get("/api/etat")
def etat():
    return {}

@app.post("/api/ordres/{identifiant}")
def ordre(identifiant: str, corps: dict, jeton=Depends(verifier_jeton)):
    return passer(corps["quantite"], corps.get("prix"))

@app.route("/api/purge", methods=["DELETE", "POST"])
def purge():
    return vider()
"""
PAGE_FETCH = """<script>
const etat = await fetch("/api/etat", { cache: "no-store" });
await fetch(`/api/ordres/${id}`, {method: "post", body: JSON.stringify({quantite: 1})});
await fetch("https://exemple.org/api/ailleurs");
</script>"""


def test_les_decorateurs_a_la_fastapi_donnent_routes_methodes_et_gardes(tmp_path):
    audit = projet(tmp_path, FASTAPI, PAGE_FETCH, Profil(("serveur.py",), ("index.html",)))
    assert [(r.methode, r.chemin, r.garde, r.action) for r in audit.routes] == [
        ("GET", "/api/etat", "", "etat"),
        ("POST", "/api/ordres/{}", "verifier_jeton", "ordre"),
        ("DELETE", "/api/purge", "", "purge"),
        ("POST", "/api/purge", "", "purge"),
    ]
    assert [(a.methode, a.chemin) for a in audit.appels] == [("GET", "/api/etat"), ("POST", "/api/ordres/{}")]
    assert ecarts(audit, "PERMISSIONS") == [] and ecarts(
        audit, "PERMISSIONS", RESERVE
    ) == [  # garde introuvable : réserve, pas refus
        "DELETE /api/purge : aucune garde lisible dans la source",
        "POST /api/purge : aucune garde lisible dans la source",
    ]
    assert ecarts(audit, "ROUTES") == [] and len(ecarts(audit, "ROUTES", RESERVE)) == 2


HTTP_SERVER = """
from http.server import BaseHTTPRequestHandler

class Gestionnaire(BaseHTTPRequestHandler):
    def do_GET(self):
        chemin = self.path.split("?")[0]
        if chemin in ("/", "/index.html"):
            return self.page()
        if chemin == "/api/etat":
            return self.json(etat())
        if chemin.startswith("/assets/"):
            return self.fichier(chemin)
        self.send_error(404)
"""


def test_un_gestionnaire_do_get_donne_ses_adresses_et_ses_prefixes(tmp_path):
    page = '<script>fetch("/api/etat"); fetch("/assets/logo.svg"); fetch("/api/" + nom, {cache: "no-store"}); fetch("/api/absent");</script>'
    audit = projet(tmp_path, HTTP_SERVER, page, None)
    assert [(r.methode, r.chemin) for r in audit.routes] == [
        ("GET", "/"),
        ("GET", "/index.html"),
        ("GET", "/api/etat"),
        ("GET", "/assets/*"),
    ]
    assert sorted(a.chemin for a in audit.appels) == ["/api/*", "/api/absent", "/api/etat", "/assets/logo.svg"]
    assert ecarts(audit, "ROUTES") == ["l'écran appelle GET /api/absent, que le serveur ne sert pas"]
    assert audit.profil.serveurs == ("serveur.py",) and audit.profil.ecrans == ("index.html",)


MODULE_A_PAGE = '''
from http.server import BaseHTTPRequestHandler

PAGE = """<script>const r = await fetch("/api/etat"); fetch("/api/ordre", {method: "POST", body: JSON.stringify({sens: 1})});</script>"""


def repondre(chemin):
    if chemin == "/api/etat":
        return etat()
    match chemin:
        case "/api/journal":
            return journal()
    return None


class Gestionnaire(BaseHTTPRequestHandler):
    TABLE = {"/api/sante": sante, "/api/version": version}
    DOSSIERS = {"/usr/bin": 1, "/etc": 2}

    def do_GET(self):
        return repondre(self.path)

    def do_POST(self):
        if not self._autorise():
            return self.refuser()
        if self.path == "/api/ordre":
            return self.ordre()
'''


def test_un_module_qui_porte_sa_page_est_lu_comme_serveur_et_comme_ecran(tmp_path):
    assert {(r.methode, r.chemin, r.garde, r.action) for r in au.routes_python(MODULE_A_PAGE)} == {
        ("*", "/api/etat", "", ""),
        ("*", "/api/journal", "", ""),
        ("*", "/api/sante", "", "sante"),
        ("*", "/api/version", "", "version"),
        ("POST", "/api/ordre", "_autorise", "do_POST"),
    }
    audit = projet(tmp_path, MODULE_A_PAGE, "<p>sans script</p>", None)
    assert audit.profil.serveurs == audit.profil.ecrans == ("serveur.py",) and audit.ecarts == ()
    assert [(a.methode, a.chemin, a.champs) for a in audit.appels] == [
        ("GET", "/api/etat", None),
        ("POST", "/api/ordre", frozenset({"sens"})),
    ]
    sans_garde = change(MODULE_A_PAGE, "        if not self._autorise():\n            return self.refuser()\n", "")
    audit = projet(tmp_path, sans_garde, "<p>sans script</p>", None)
    assert audit.bloquants == () and ecarts(audit, "PERMISSIONS", RESERVE) == [
        "POST /api/ordre : aucune garde lisible dans la source"
    ]


def test_sans_serveur_ou_sans_ecran_lisible_rien_n_est_affirme(tmp_path):
    page = '<script>fetch("/api/etat"); fetch("/api/absent");</script>'
    assert (
        projet(tmp_path, "X = 1\n", page, None).ecarts == ()
    )  # aucun serveur lu : aucun appel n'est dit « non servi »
    audit = projet(
        tmp_path, SERVEUR, "<p>sans script</p>", None
    )  # aucun écran lu : aucune route n'est dite « jamais appelée »
    assert [(e.axe, e.gravite) for e in audit.ecarts] == [
        ("PERMISSIONS", BLOQUANT)
    ] and "/api/connexion" in audit.ecarts[0].constat


def arbre(tmp_path, fichiers: dict[str, str]):
    for nom, contenu in fichiers.items():
        (tmp_path / nom).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / nom).write_text(contenu, encoding="utf-8")
    return tmp_path


def test_un_import_ou_une_commande_qui_vise_un_module_absent_est_bloquant(tmp_path):
    arbre(
        tmp_path,
        {
            "paquet/__init__.py": "from paquet.outils import X\nCONSTANTE = 1\n",
            "paquet/outils.py": "X = 1\n",
            "paquet/coeur.py": "import json\nimport paquet.fantome\nfrom paquet import outils, X, CONSTANTE, perdu\nfrom . import outils as o\nfrom .absent import x\n"
            "try:\n    from paquet import facultatif\nexcept ImportError:\n    facultatif = None\nif __name__ == '__main__':\n    print(X)\n",
            "scripts/lancer.py": "import voisin\nimport bibliotheque_installee\nfrom voisin import y\n",
            "scripts/voisin.py": "y = 1\n",
            "README.md": "Lancer `python -m paquet.coeur`, puis `python -m paquet.outils` et `python -m paquet.nulle_part` ; tests : `python -m pytest -q`.\n",
        },
    )
    audit = auditer(tmp_path)
    assert ecarts(audit, "MODULES") == [
        "la commande « python -m paquet.nulle_part » désigne un module absent",
        "la commande « python -m paquet.outils » ne lance rien : aucun point d'entrée",
        "import de « paquet.fantome », module absent du projet",
        "import de « paquet.perdu », module absent du projet",
        "import de « paquet.absent », module absent du projet",
    ]
    assert (
        dict(audit.mesures) == {"routes": 0, "appels": 0, "imports": 10, "commandes": 3, "liens": 0}
        and len(audit.bloquants) == 5
    )
    fichiers = au.fichiers_du_projet(tmp_path)
    assert au._modules(fichiers) == {
        "paquet",
        "paquet.coeur",
        "paquet.outils",
        "scripts",
        "scripts.lancer",
        "scripts.voisin",
    }
    assert ("scripts/lancer.py:1", "scripts.voisin", True) in au.imports_du_projet(
        tmp_path, fichiers
    )  # le script importe son voisin
    assert [d for _, _, d in au.commandes_documentees(tmp_path, fichiers)].count("") == 1


def test_un_module_present_sous_une_autre_racine_n_est_pas_accuse(tmp_path):
    arbre(
        tmp_path,
        {
            "scripts/a.py": "X = 1\n",
            "projet/scripts/b.py": "Y = 1\n",
            "projet/scripts/c.py": "from scripts.b import Y\nfrom scripts.z import Z\n",
        },
    )
    fichiers = au.fichiers_du_projet(tmp_path)
    assert au.imports_du_projet(tmp_path, fichiers) == [
        ("projet/scripts/c.py:1", "scripts.b", True),
        ("projet/scripts/c.py:2", "scripts.z", False),
    ]


def test_une_page_qui_renvoie_a_un_fichier_absent_est_bloquante(tmp_path):
    arbre(
        tmp_path,
        {
            "site/index.html": '<link href="style.css"><a href="pages/a.html?x=1#haut">A</a><a href="pages/perdue.html">P</a><img src="/images/logo.png">'
            '<a href="https://exemple.org/x">E</a><a href="#ancre">#</a><a href="mailto:a@b.fr">M</a><script src="${base}/x.js"></script>'
            '<img src="/images/absente.png"><a href="../README.md">R</a><a href="Nom%20long.html">N</a><a href="/">accueil</a>',
            "site/style.css": "",
            "site/pages/a.html": '<a href="../index.html">retour</a><a href="b.html">B</a>',
            "site/images/logo.png": "",
            "site/Nom long.html": "",
            "README.md": "",
        },
    )
    audit = auditer(tmp_path)
    assert ecarts(audit, "LIENS") == [
        "la page renvoie à « /images/absente.png », fichier absent",
        "la page renvoie à « pages/perdue.html », fichier absent",
        "la page renvoie à « b.html », fichier absent",
    ]
    assert dict(audit.mesures)["liens"] == 9 and audit.bloquants[0].lieu == "site/index.html:1"
    servie = au.Route(
        "GET", "/images/*", "", "", "serveur.py", 1
    )  # une adresse servie par une route n'est pas un fichier manquant
    assert ("site/index.html:1", "/images/absente.png", True) in au.liens_des_pages(
        tmp_path, au.fichiers_du_projet(tmp_path), [servie]
    )


@pytest.mark.parametrize(
    ("modele", "chemin", "attendu"),
    [
        ("/api/etat", "/api/etat", True),
        ("/api/etat", "/api/etats", False),
        ("/api/ordres/{}", "/api/ordres/12", True),
        ("/api/ordres/{}", "/api/ordres", False),
        ("/assets/*", "/assets/a/b.css", True),
        ("/assets/*", "/api/x", False),
        ("/api/etat", "/api/*", True),
        ("/autre", "/api/*", False),
        ("/api/*", "/api/journal/*", True),
        ("/a/*", "/b/*", False),
    ],
)
def test_une_adresse_en_couvre_une_autre(modele, chemin, attendu):
    assert au._couvre(modele, chemin) is attendu
    assert au._normaliser("/api/x/<int:id>?a=1") == "/api/x/{}" and au._normaliser("?a") == "/"


# --- Lecture des objets JavaScript -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("objet", "cles"),
    [
        ("{a: 1, b: x.y}", ["a", "b"]),
        ("{point, reponse, explication}", ["point", "reponse", "explication"]),
        ("{\"a-b\": 1, 'c': [1, {d: 2}], e: f({g: 3})}", ["a-b", "c", "e"]),
        ("{a: b ? c : d, e: `x${y}z`}", ["a", "e"]),
        ("{...reste, a: 1}", ["a"]),
        ("{a: '}', b: \"{\", c: 'it\\'s'}", ["a", "b", "c"]),
        ("{}", []),
        ("{[cle]: 1, a}", ["a"]),
        ("{fermer() { return 1; }, a: 2}", ["fermer", "a"]),
    ],
)
def test_les_cles_de_premier_niveau_d_un_objet_sont_lues(objet, cles):
    assert au.cles_objet(objet + " suite", 0) == cles


def test_un_objet_non_referme_ou_absent_ne_donne_rien():
    assert (
        au.cles_objet("{a: 1, b: {c: 2}", 0) is None
        and au.cles_objet("x = {a: 1}", 0) is None
        and au.cles_objet("", 3) is None
    )
    assert au.tables_js("const A = {oui: 1, non: 2}, B = {seul: 1}, C = {'Pas un code': 1, autre: 2};") == {
        "A": (["oui", "non"], 1)
    }
    assert au.tables_python(
        "A = {'x': 1}\nB = {'oui': 1, 'non': 2}\nclass K:\n    C: dict = {'a': 1, 'b': 2}\n    D = {1: 'a', 2: 'b'}"
    ) == {"B": (["oui", "non"], 2), "C": (["a", "b"], 4)}
    assert au.aides_js(PAGE) == {"post": ("POST", "/api/"), "get": ("GET", "/api/"), "enregistrer": ("POST", "/api/")}
    assert au.constantes_js("const SEUIL = 12.5, autre = -3;\nlet texte = '4';") == {
        "SEUIL": (12.5, 1),
        "autre": (-3.0, 1),
    }
    assert au._ligne("a\nb\nc", 4) == 3 and au._texte(None) is None and au._nom(None) == ""


# --- Découverte des fichiers, commande ---------------------------------------------------------------------------------------


def test_la_decouverte_ecarte_les_tests_les_caches_et_les_fichiers_trop_gros(tmp_path):
    projet(tmp_path)
    for nom, contenu in (
        ("tests/test_serveur.py", SERVEUR),
        ("test_page.py", SERVEUR),
        ("node_modules/lib/index.js", PAGE),
        ("outil.py", "X = 1\n"),
        ("vendor.min.js", PAGE),
        ("casse.py", "def (:\n    '/api/x'\n"),
        ("gros.js", PAGE + " " * au.TAILLE_MAX),
    ):
        (tmp_path / nom).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / nom).write_text(contenu, encoding="utf-8")
    fichiers = au.fichiers_du_projet(tmp_path)
    assert fichiers == [
        "casse.py",
        "index.html",
        "outil.py",
        "serveur.py",
        "test_page.py",
        "tests/test_serveur.py",
        "vendor.min.js",
    ]
    profil = au.decouvrir(tmp_path)
    assert profil.serveurs == ("serveur.py",) and profil.ecrans == ("index.html",)
    assert au._lire(tmp_path, "outil.py") == "X = 1\n"


def test_dans_un_depot_git_seuls_les_fichiers_suivis_sont_lus(tmp_path):
    projet(tmp_path)
    (tmp_path / "brouillon.py").write_text(SERVEUR, encoding="utf-8")
    for commande in (["init", "-q"], ["add", "serveur.py", "index.html"]):
        subprocess.run(["git", "-C", str(tmp_path), *commande], check=True, capture_output=True)
    assert au.fichiers_du_projet(tmp_path) == ["index.html", "serveur.py"]
    assert au.fichiers_du_projet(tmp_path, (".md",)) == []


def test_la_commande_rend_1_tant_qu_il_reste_un_ecart_bloquant(tmp_path, capsys):
    projet(tmp_path)
    assert au.main([str(tmp_path)]) == 1  # sans profil, la connexion n'est pas déclarée publique
    sortie = capsys.readouterr().out
    assert "BLOQUANT PERMISSIONS" in sortie and "POST /api/connexion modifie des données sans garde" in sortie
    assert json.loads(sortie[: sortie.index("\nBLOQUANT")])["bloquants"]["PERMISSIONS"] == 1
    (tmp_path / "serveur.py").write_text(
        change(SERVEUR, "libres(self.connexion)", "cabinet(self.connexion)"), encoding="utf-8"
    )
    assert au.main([str(tmp_path)]) == 0 and auditer(tmp_path).empreinte != projet(tmp_path).empreinte
