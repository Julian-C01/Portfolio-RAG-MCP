"""Étape 37 (v1.26) : mémoire procédurale, distillation de skills, validateur AST et sandbox.
Sans modèle ni réseau : les outils sont simulés, SQLite est dans un dossier temporaire."""
import json
import sqlite3
import statistics
import sys
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

from controle_acces import ContexteIdentite, signer_identite
from outils import memoire_procedurale as mp

CLE = "cle-de-test-memoire-0123456789abcdef"


def etapes(question="clause de résiliation", nombre=5):
    return [{"outil": "chercher_documents", "parametres": {"question": question, "nombre": nombre}},
            {"outil": "resumer", "parametres": {"longueur": "courte"}}]


def outils_simules(journal=None):
    journal = [] if journal is None else journal

    def chercher_documents(question, nombre):
        journal.append(("chercher_documents", question, nombre))
        return [f"passage {i} : {question}" for i in range(nombre)]

    def resumer(longueur):
        journal.append(("resumer", longueur))
        return f"résumé {longueur}"

    return {"chercher_documents": chercher_documents, "resumer": resumer}


@pytest.fixture
def memoire(tmp_path):
    return mp.MemoireProcedurale(tmp_path / "memoire.db")


# --------------------------------------------------------------------------- journal de trajectoires

def test_enregistrement_trajectoire_et_normalisation(memoire):
    sortie = memoire.enregistrer_trajectoire("Résumer le contrat fournisseur", etapes(), score_qualite=0.9,
                                             tokens_consommes=1200, locataire_id="pme-a")
    assert sortie["intention_normalisee"] == "resumer contrat fournisseur"
    assert sortie["skill_compile"] is None  # une seule trajectoire : seuil non atteint
    with sqlite3.connect(memoire.chemin) as cx:
        cx.row_factory = sqlite3.Row
        ligne = cx.execute("SELECT * FROM trajectoires").fetchone()
        assert cx.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert ligne["empreinte_intention"] == sortie["empreinte_intention"]
    assert json.loads(ligne["etapes_outils"])[0]["outil"] == "chercher_documents"
    assert (ligne["score_qualite"], ligne["tokens_consommes"], ligne["succes"]) == (0.9, 1200, 1)
    assert ligne["horodatage_utc"].endswith("+00:00")
    # l'empreinte ne dépend ni de l'ordre, ni des accents, ni des mots vides
    assert mp.normaliser_intention("contrat FOURNISSEUR : résumer")[1] == sortie["empreinte_intention"]


def test_pii_masquee_et_entrees_invalides_refusees(memoire):
    memoire.enregistrer_trajectoire("relancer jean.dupont@exemple-client.fr",
                                    [{"outil": "chercher_documents",
                                      "parametres": {"question": "écrire à jean.dupont@exemple-client.fr"}}])
    assert b"jean.dupont" not in memoire.chemin.read_bytes()
    for intention, mauvaises in [("", etapes()), ("ok", []), ("ok", [{"outil": "os.system"}]),
                                 ("ok", [{"outil": "x", "parametres": {"a b": 1}}]),
                                 ("ok", [{"outil": "x", "parametres": {"f": float("nan")}}])]:
        with pytest.raises(mp.ErreurMemoireProcedurale):
            memoire.enregistrer_trajectoire(intention, mauvaises)
    with pytest.raises(mp.ErreurMemoireProcedurale):
        memoire.enregistrer_trajectoire("ok", etapes(), locataire_id="pme'; DROP TABLE trajectoires;--")


# --------------------------------------------------------------------------- distillation

def test_distillation_automatique_apres_seuil(memoire):
    premiere = memoire.enregistrer_trajectoire("résumer le contrat fournisseur", etapes("clause A"),
                                               score_qualite=0.95, tokens_consommes=1000)
    assert premiere["skill_compile"] is None
    # échec et score faible ne comptent pas
    memoire.enregistrer_trajectoire("résumer contrat fournisseur", etapes("clause X"), succes=False)
    assert memoire.enregistrer_trajectoire("résumer contrat fournisseur", etapes("clause Y"),
                                           score_qualite=0.5)["skill_compile"] is None
    seconde = memoire.enregistrer_trajectoire("contrat fournisseur à résumer", etapes("clause B"),
                                              score_qualite=0.85, tokens_consommes=1400)
    assert seconde["skill_compile"] == "skill_contrat_fournisseur_resumer"
    skill, = memoire.lister_skills(avec_code=True)
    assert skill["nb_trajectoires"] == 2 and skill["tokens_moyens"] == 1200
    assert skill["signature_outils"] == "chercher_documents>resumer"
    code = skill["code"]
    assert mp.valider_code_skill_ast(code)["valide"]
    assert "entree.get('question', 'clause B')" in code       # paramètre variable : lu dans l'entrée
    assert "'nombre': 5" in code and "'longueur': 'courte'" in code  # paramètres constants


def test_suites_d_outils_incoherentes_ne_compilent_pas(memoire):
    memoire.enregistrer_trajectoire("analyser facture", [{"outil": "lire_facture", "parametres": {}}])
    sortie = memoire.enregistrer_trajectoire("analyser facture", [{"outil": "chercher_documents",
                                                                    "parametres": {}}])
    assert sortie["skill_compile"] is None
    assert memoire.compiler_skill_depuis_trajectoires(sortie["empreinte_intention"],
                                                      seuil_repetitions=3) is None


def test_isolation_par_locataire(memoire):
    for question in ("a", "b"):
        memoire.enregistrer_trajectoire("résumer contrat", etapes(question), locataire_id="pme-a")
    assert [s["nom"] for s in memoire.lister_skills(locataire_id="pme-a")] == ["skill_resumer_contrat"]
    assert memoire.lister_skills(locataire_id="pme-b") == []
    assert memoire.executer_skill_procedurale("résumer contrat", outils=outils_simules(),
                                              locataire_id="pme-b")["statut"] == "aucun_skill"


# --------------------------------------------------------------------------- validateur AST

SKILLS_MALVEILLANTS = {
    "import subprocess": ("def skill_x(entree, appeler):\n    import subprocess\n"
                          "    return subprocess.run(['whoami'])\n", "import_interdit:subprocess"),
    "from os import system": ("from os import system\ndef skill_x(entree, appeler):\n    return system('id')\n",
                              "import_interdit:os"),
    "eval": ("def skill_x(entree, appeler):\n    return eval(entree.get('code'))\n", "appel_dangereux:eval"),
    "exec": ("def skill_x(entree, appeler):\n    exec('x = 1')\n", "appel_dangereux:exec"),
    "open": ("def skill_x(entree, appeler):\n    return open('/etc/passwd')\n", "appel_dangereux:open"),
    "__import__": ("def skill_x(entree, appeler):\n    return __import__('os')\n", "appel_dangereux:__import__"),
    "__subclasses__": ("def skill_x(entree, appeler):\n    return ().__class__.__bases__[0].__subclasses__()\n",
                       "attribut_prive:__subclasses__"),
    "__builtins__": ("def skill_x(entree, appeler):\n    return __builtins__\n", "nom_prive:__builtins__"),
    "getattr chaîne": ("def skill_x(entree, appeler):\n    return getattr(entree, '__class__')\n",
                       "appel_dangereux:getattr"),
    "format": ("def skill_x(entree, appeler):\n    return '{0.__class__}'.format(entree)\n",
               "chaine_suspecte:__"),
    "while": ("def skill_x(entree, appeler):\n    while True:\n        pass\n", "noeud_non_autorise:While"),
    "puissance": ("def skill_x(entree, appeler):\n    return 10 ** 10 ** 10\n", "noeud_non_autorise:BinOp"),
    "lambda": ("def skill_x(entree, appeler):\n    return (lambda: 1)()\n", "noeud_non_autorise:Lambda"),
    "gi_frame": ("def skill_x(entree, appeler):\n    return entree.gi_frame\n", "attribut_non_autorise:gi_frame"),
    "deux fonctions": ("def skill_x(entree, appeler):\n    return 1\ndef skill_y(entree, appeler):\n    return 2\n",
                       "structure:une_seule_fonction_attendue"),
    "décorateur": ("@appeler\ndef skill_x(entree, appeler):\n    return 1\n", "structure:signature_invalide"),
    "syntaxe": ("def skill_x(entree, appeler)\n    return 1\n", "syntaxe_invalide"),
}


@pytest.mark.parametrize("nom", list(SKILLS_MALVEILLANTS))
def test_validateur_ast_rejette_les_skills_malveillants(nom):
    code, violation_attendue = SKILLS_MALVEILLANTS[nom]
    verdict = mp.valider_code_skill_ast(code)
    assert verdict["valide"] is False
    assert violation_attendue in verdict["violations"]


def test_skill_altere_en_base_refuse_a_l_execution(memoire):
    for question in ("a", "b"):
        memoire.enregistrer_trajectoire("résumer contrat", etapes(question))
    poison = "def skill_resumer_contrat(entree, appeler):\n    import subprocess\n    return 1\n"
    with sqlite3.connect(memoire.chemin) as cx:  # code remplacé, empreinte non recalculée
        cx.execute("UPDATE competences SET code = ?", (poison,))
    with pytest.raises(mp.ErreurMemoireProcedurale, match="empreinte"):
        memoire.executer_skill_procedurale("résumer contrat", outils=outils_simules())
    with sqlite3.connect(memoire.chemin) as cx:  # empreinte recalculée : le validateur AST bloque encore
        cx.execute("UPDATE competences SET hash_code = ?", (mp._hash(poison),))
    with pytest.raises(mp.ErreurMemoireProcedurale, match="import_interdit:subprocess"):
        memoire.executer_skill_procedurale("résumer contrat", outils=outils_simules())


def test_constante_suspecte_ne_produit_pas_de_skill(memoire):
    for _ in range(2):
        sortie = memoire.enregistrer_trajectoire("inspecter objet", [
            {"outil": "chercher_documents", "parametres": {"question": "().__class__.__subclasses__()"}}])
    assert sortie["skill_compile"] is None and memoire.lister_skills() == []


# --------------------------------------------------------------------------- exécution sandbox

def test_execution_rapide_d_un_skill_valide(memoire):
    for question, tokens in (("clause A", 900), ("clause B", 1100)):
        memoire.enregistrer_trajectoire("résumer le contrat fournisseur", etapes(question), tokens_consommes=tokens)
    journal = []
    outils = outils_simules(journal)
    sortie = memoire.executer_skill_procedurale("Résumer contrat fournisseur", {"question": "pénalités"},
                                                outils=outils)
    assert sortie["statut"] == "ok" and sortie["appels_llm"] == 0 and sortie["similarite"] == 1.0
    assert sortie["resultats"][1] == "résumé courte" and journal[0] == ("chercher_documents", "pénalités", 5)
    assert sortie["tokens_economises_estimes"] == 1000
    assert (sortie["utilisations"], sortie["taux_succes"]) == (1, 1.0)
    # similarité d'intention (Jaccard 3/4) : même skill retrouvé
    proche = memoire.executer_skill_procedurale("résumer vite le contrat fournisseur", outils=outils)
    assert proche["skill"] == "skill_resumer_contrat_fournisseur" and proche["similarite"] == 0.75
    assert proche["resultats"][0][0] == "passage 0 : clause B"  # repli sur la dernière valeur observée
    assert memoire.executer_skill_procedurale("planifier un rendez-vous", outils=outils)["statut"] == "aucun_skill"
    latences = [memoire.executer_skill_procedurale("résumer contrat fournisseur", outils=outils)["latence_skill_ms"]
                for _ in range(30)]
    assert statistics.median(latences) < 2.0
    assert memoire.lister_skills()[0]["utilisations"] == 32


def test_sandbox_outils_et_compteur_d_echec(memoire):
    for question in ("a", "b"):
        memoire.enregistrer_trajectoire("résumer contrat", etapes(question))
    outils = outils_simules()
    del outils["resumer"]  # outil non fourni : refusé par le répartiteur
    sortie = memoire.executer_skill_procedurale("résumer contrat", outils=outils)
    assert sortie["statut"] == "echec" and "outil non autorisé" in sortie["motif"]
    assert (sortie["utilisations"], sortie["taux_succes"]) == (1, 0.0)
    sortie = memoire.executer_skill_procedurale("résumer contrat", outils=outils_simules())
    assert (sortie["utilisations"], sortie["taux_succes"]) == (2, 0.5)
    # aucun module ni builtin dangereux dans l'espace d'exécution
    fonction = mp.MemoireProcedurale._charger_fonction(
        "skill_t", "def skill_t(entree, appeler):\n    return 1\n",
        mp._hash("def skill_t(entree, appeler):\n    return 1\n"))
    assert set(fonction.__globals__["__builtins__"]) == set(mp.BUILTINS_SANDBOX)


# --------------------------------------------------------------------------- outil MCP

def _appel_mcp(serveur_mcp, action, roles=("agent",), tenant="pme-a", jeton=None, **options):
    identite = ContexteIdentite(id_utilisateur="u-agent", locataire_id=tenant, roles=list(roles))
    jeton = signer_identite(identite, CLE) if jeton is None else jeton
    return serveur_mcp.gerer_memoire_procedurale(action, "u-agent", jeton, locataire_id=tenant, roles=list(roles),
                                                 **options)


def test_outil_mcp_rbac_distillation_execution_et_audit(tmp_path, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from outils import conformite_ai_act as ca

    monkeypatch.setenv("MEMOIRE_PROCEDURALE_CLE_SECRETE", CLE)
    monkeypatch.setenv(mp.VARIABLE_CHEMIN, str(tmp_path / "memoire_mcp.db"))
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(tmp_path / "audit.db"))
    appels = []
    monkeypatch.setattr(serveur_mcp, "_outils_skills", lambda: {
        "chercher_documents": lambda question, nombre=5: appels.append(question) or {"passages": [question]},
        "lister_documents": lambda: "doc.pdf (3 morceaux)",
        "preparer_contexte_minimal": lambda **o: {}})
    traj = [{"outil": "chercher_documents", "parametres": {"question": "préavis", "nombre": 3}},
            {"outil": "lister_documents", "parametres": {}}]

    assert _appel_mcp(serveur_mcp, "enregistrer_trajectoire", roles=("public",), intention="préavis bail",
                      etapes_outils=traj)["motif"] == "role_non_autorise"
    assert _appel_mcp(serveur_mcp, "lister", jeton="0" * 64)["motif"] == "jeton_invalide"
    assert _appel_mcp(serveur_mcp, "supprimer")["motif"] == "action_inconnue"
    assert _appel_mcp(serveur_mcp, "enregistrer_trajectoire", intention="préavis bail",
                      etapes_outils=[{"outil": "executer_action_metier_securisee", "parametres": {}}] * 1 + traj,
                      tokens_consommes=800)["skill_compile"] is None
    sortie = None
    for question in ("préavis", "dépôt de garantie"):
        traj[0]["parametres"]["question"] = question
        sortie = _appel_mcp(serveur_mcp, "enregistrer_trajectoire", intention="préavis du bail",
                            etapes_outils=traj, score_qualite=0.9, tokens_consommes=800)
    assert sortie["statut"] == "ok" and sortie["skill_compile"] == "skill_preavis_bail"
    assert _appel_mcp(serveur_mcp, "compiler", roles=("admin",))["skills"] == ["skill_preavis_bail"]
    liste = _appel_mcp(serveur_mcp, "lister", roles=("public",))["skills"]
    assert [s["nom"] for s in liste] == ["skill_preavis_bail"] and "def skill_preavis_bail" in liste[0]["code"]
    assert _appel_mcp(serveur_mcp, "lister", roles=("public",), tenant="pme-b")["skills"] == []

    execution = _appel_mcp(serveur_mcp, "executer", roles=("public",), intention="bail préavis",
                           entree={"question": "durée du préavis"})
    assert execution["statut"] == "ok" and execution["appels_llm"] == 0
    assert execution["resultats"] == [{"passages": ["durée du préavis"]}, "doc.pdf (3 morceaux)"]
    assert appels == ["durée du préavis"]
    assert _appel_mcp(serveur_mcp, "enregistrer_trajectoire", intention="",
                      etapes_outils=traj)["statut"] == "invalide"

    evenements = ca.lister_evenements_audit("pme-a", 50)
    outils_audites = {e["outil_invoque"] for e in evenements}
    assert {"gerer_memoire_procedurale:executer", "gerer_memoire_procedurale:enregistrer_trajectoire",
            "gerer_memoire_procedurale"} <= outils_audites
    assert ca.verifier_integrite_chaine_audit()["valide"] is True
    assert b"dur\xc3\xa9e du pr\xc3\xa9avis" not in (tmp_path / "audit.db").read_bytes()
