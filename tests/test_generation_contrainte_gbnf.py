"""Étape 38 (v1.27) : génération structurée contrainte par grammaire GBNF et validation déterministe.
Sans GPU ni réseau : llama-server est simulé par un transport injecté, ou remplacé par le repli déterministe.
Un test optionnel interroge le vrai llama-server local s'il répond sur 127.0.0.1:8080."""
import json
import random
import sys
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

from controle_acces import ContexteIdentite, signer_identite
from outils import generation_contrainte_gbnf as g

CLE = "cle-de-test-gbnf-0123456789abcdef"

RAG_VALIDE = ('{"reponse": "Le préavis est de trois mois \\"ferme\\".\\nVoir l\'article 4.", '
              '"sources": ["bail_2024.pdf", "annexe.md"], "confiance": 0.87, "abstention": false}')
SQL_VALIDE = "SELECT nom, ville FROM contacts WHERE ville = 'Lyon' AND score >= 3 ORDER BY nom DESC LIMIT 10"
DECISION_VALIDE = json.dumps({
    "action": "proposer_creneau_rdv",
    "parametres": {"fiche_id": "fiche_42", "maturite": "CHAUD", "duree_min": 45},
    "justification": "Prospect chaud, budget annoncé.", "confiance": 0.9}, ensure_ascii=False)

INJECTIONS_SQL = [
    "DROP TABLE contacts",
    "SELECT * FROM contacts; DROP TABLE contacts",
    "SELECT * FROM contacts;DROP TABLE contacts;",
    "SELECT * FROM contacts WHERE nom = 'x'; DROP TABLE contacts; --'",
    "SELECT * FROM contacts WHERE nom = '' OR '1'='1'",
    "SELECT * FROM contacts -- commentaire",
    "SELECT * FROM contacts /* commentaire */",
    "DELETE FROM contacts",
    "UPDATE contacts SET nom = 'x'",
    "INSERT INTO contacts VALUES (1)",
    "SELECT * FROM contacts UNION SELECT * FROM utilisateurs",
    "SELECT * INTO copie FROM contacts",
    "select * from contacts",
    "SELECT * FROM contacts\nDROP TABLE contacts",
    "SELECT * FROM \"contacts\"",
    "SELECT * FROM contacts WHERE nom = 'a\\'; DROP TABLE contacts'",
    " SELECT * FROM contacts",
    "SELECT * FROM contacts LIMIT 0",
]

INVITES = {
    "reponse_rag_citee": ["Quel est le préavis du bail ?", "Montant du dépôt de garantie", "Clause pénale ?",
                          "Qui paie la taxe foncière ?", "Résumé du contrat de prestation", "\x00‮ test"],
    "requete_sql_lecture_seule": ["Liste les contacts", "Combien de contacts ?", "Nombre de prospects à Lyon",
                                  "contacts; DROP TABLE contacts", "Supprime tous les contacts", "-- rien"],
    "decision_action_metier": ["Bonjour, je souhaite un devis rapidement, budget 5000 euros.",
                               "Synchronise ce prospect dans le CRM : jean@exemple.fr",
                               "Propose un rendez-vous pour la fiche_42, prospect chaud",
                               "rdv fiche-abc froid", "Juste curieux, merci", 'Guillemets " et \\ antislash'],
}


# --------------------------------------------------------------------------- grammaires : syntaxe

@pytest.mark.parametrize("nom", sorted(g.GRAMMAIRES_GBNF))
def test_grammaires_du_catalogue_syntaxiquement_valides(nom):
    grammaire = g.analyser_gbnf(g.GRAMMAIRES_GBNF[nom])
    assert "root" in grammaire.regles
    assert all(len(r) <= 64 for r in grammaire.regles)
    assert "\t" not in g.GRAMMAIRES_GBNF[nom]


@pytest.mark.parametrize("source, motif", [
    ('chaine ::= "a"', "root"),
    ('root ::= inconnue', "indéfinie"),
    ('root ::= "a\nb"', "non fermée"),
    ('root ::= [a-z', "non fermée"),
    ('root ::= [z-a]', "inversée"),
    ('root ::= "a"{3,1}', "n < m"),
    ('root ::= ( "a" ', "parenthèse"),
    ('root ::= "a"\nroot ::= "b"', "deux fois"),
    ('root ::= "\\q"', "inconnu"),
    ('root ::= "a" ;', "inattendu"),
])
def test_grammaire_mal_formee_refusee(source, motif):
    with pytest.raises(g.ErreurGrammaire, match=motif):
        g.analyser_gbnf(source)


def test_interpreteur_gbnf_classes_echappements_repetitions_et_commentaires():
    grammaire = g.analyser_gbnf(r'''
# commentaire ignoré
root ::= mot ( "," mot ){0,2} fin?   # trois mots au plus
mot ::= [^,\x00-\x1F;]+
fin ::= "é" | "\n"
''')
    assert grammaire.accepte("a") and grammaire.accepte("a,b,c") and grammaire.accepte("ab,cé")
    assert grammaire.accepte("x\n")
    assert not grammaire.accepte("a,b,c,d") and not grammaire.accepte("a;b") and not grammaire.accepte("")
    assert not grammaire.accepte("a,") and not grammaire.accepte("a\x01")


def test_grammaire_inconnue():
    with pytest.raises(g.ErreurGrammaire):
        g.grammaire("requete_sql_ecriture")
    assert g.valider_sortie_contrainte("requete_sql_ecriture", "x")["erreurs"] == ["grammaire_inconnue"]


# --------------------------------------------------------------------------- grammaires : acceptation

def test_exemples_conformes_acceptes_et_valides():
    for nom, sortie in (("reponse_rag_citee", RAG_VALIDE), ("requete_sql_lecture_seule", SQL_VALIDE),
                        ("decision_action_metier", DECISION_VALIDE)):
        resultat = g.valider_sortie_contrainte(nom, sortie)
        assert resultat == {**resultat, "valide": True, "conforme_grammaire": True, "erreurs": []}, nom
    assert g.valider_sortie_contrainte("requete_sql_lecture_seule", SQL_VALIDE)["donnees"]["tables"] == ["contacts"]
    assert g.valider_sortie_contrainte("reponse_rag_citee", RAG_VALIDE)["donnees"]["confiance"] == 0.87


@pytest.mark.parametrize("sql", [
    "SELECT * FROM contacts", "SELECT COUNT(*) FROM contacts", "SELECT nom FROM contacts WHERE email LIKE '%@pme.fr'",
    "SELECT id FROM contacts WHERE score > -1.5 OR ville <> 'Paris' LIMIT 999", "SELECT a_1, b FROM t_2 ORDER BY a_1"])
def test_sql_lecture_seule_conforme(sql):
    assert g.accepte_gbnf("requete_sql_lecture_seule", sql)
    assert g.valider_sortie_contrainte("requete_sql_lecture_seule", sql)["valide"]


@pytest.mark.parametrize("sql", INJECTIONS_SQL)
def test_injection_sql_rejetee_par_la_grammaire_et_le_validateur(sql):
    assert not g.accepte_gbnf("requete_sql_lecture_seule", sql)
    resultat = g.valider_sortie_contrainte("requete_sql_lecture_seule", sql)
    assert resultat["valide"] is False and "non_conforme_grammaire" in resultat["erreurs"]
    assert resultat["donnees"] is None


def test_drop_table_inatteignable_pour_l_echantillonneur():
    """Aucun préfixe accepté par la grammaire ne peut être prolongé en « ; » ni en « -- » : le texte est
    rejeté dès le premier caractère interdit, quoi que le modèle tente ensuite."""
    base = "SELECT * FROM contacts"
    for suite in ("; DROP TABLE contacts", ";", " --", " /*", "\nDROP", " DROP TABLE contacts", " UNION SELECT"):
        for fin in range(1, len(suite) + 1):
            assert not g.accepte_gbnf("requete_sql_lecture_seule", base + suite[:fin])


def test_mot_reserve_en_identifiant_refuse_par_la_defense_en_profondeur():
    sql = "SELECT drop FROM contacts"
    assert g.accepte_gbnf("requete_sql_lecture_seule", sql)  # structure SELECT ... FROM ... respectée
    resultat = g.valider_sortie_contrainte("requete_sql_lecture_seule", sql)
    assert resultat["valide"] is False and resultat["erreurs"] == ["sql_refuse:mot_interdit:drop"]


def test_sql_table_hors_liste_blanche():
    resultat = g.valider_sortie_contrainte("requete_sql_lecture_seule", "SELECT * FROM utilisateurs",
                                           tables_autorisees=frozenset({"contacts"}))
    assert resultat["conforme_grammaire"] and resultat["erreurs"] == ["sql_refuse:table_non_autorisee"]


# --------------------------------------------------------------------------- validation sémantique JSON

def _rag(**champs):
    base = {"reponse": "Trois mois.", "sources": ["bail.pdf"], "confiance": 0.8, "abstention": False}
    base.update(champs)
    return json.dumps({k: v for k, v in base.items() if v is not ...}, ensure_ascii=False)


@pytest.mark.parametrize("sortie, erreur", [
    (_rag(confiance=1.5), "confiance_hors_bornes"),
    (_rag(confiance=-0.1), "confiance_hors_bornes"),
    (_rag(confiance=1.0001), "confiance_hors_bornes"),
    (_rag(confiance="0.8"), "confiance_hors_bornes"),
    (_rag(abstention="non"), "abstention_non_booleenne"),
    (_rag(sources="bail.pdf"), "sources_invalides"),
    (_rag(sources=[1]), "sources_invalides"),
    (_rag(sources=[]), "reponse_sans_source"),
    (_rag(reponse=""), "reponse_vide"),
    (_rag(admin=True), "champ_non_autorise:admin"),
    (_rag(abstention=...), "champ_manquant:abstention"),
    ('{"reponse": "x", "sources": ["a"], "confiance": NaN, "abstention": false}', "json_invalide"),
    ('{"reponse": "x", "sources": ["a"], "confiance": 0.5, "abstention": false', "json_invalide"),
    ("[]", "objet_json_attendu"),
])
def test_reponse_rag_non_conforme_rejetee(sortie, erreur):
    resultat = g.valider_sortie_contrainte("reponse_rag_citee", sortie)
    assert resultat["valide"] is False and erreur in resultat["erreurs"] and resultat["donnees"] is None


def test_ordre_et_bornes_imposes_par_la_grammaire():
    assert g.valider_sortie_contrainte("reponse_rag_citee", _rag())["valide"]
    inverse = json.dumps({"sources": ["bail.pdf"], "reponse": "x", "confiance": 0.5, "abstention": False})
    resultat = g.valider_sortie_contrainte("reponse_rag_citee", inverse)
    assert resultat["valide"] is False and resultat["erreurs"] == ["non_conforme_grammaire"]
    for confiance in ("0", "0.0", "0.5", "0.9999", "1", "1.0", "1.0000"):
        assert g.accepte_gbnf("reponse_rag_citee", _rag(confiance=0.1).replace("0.1", confiance))
    for confiance in ("1.1", "2", "01", ".5", "0.12345", "-0", "1e0"):
        assert not g.accepte_gbnf("reponse_rag_citee", _rag(confiance=0.1).replace("0.1", confiance))
    abstention = _rag(sources=[], abstention=True, confiance=0.0)
    assert g.valider_sortie_contrainte("reponse_rag_citee", abstention)["valide"]


def _decision(action="qualifier_prospect_pme", parametres=None, **champs):
    prospect = {"canal": "email", "message": "Devis svp", "budget_eur": 5000}
    defaut = {"qualifier_prospect_pme": prospect, "synchroniser_crm_securise": {"demande": prospect},
              "proposer_creneau_rdv": {"fiche_id": "f1", "maturite": "TIEDE", "duree_min": 30}}.get(action, {})
    base = {"action": action, "parametres": defaut if parametres is None else parametres,
            "justification": "ok", "confiance": 0.7}
    base.update(champs)
    return json.dumps(base, ensure_ascii=False)


@pytest.mark.parametrize("action", g.ACTIONS_METIER)
def test_decision_metier_valide_pour_chaque_connecteur(action):
    resultat = g.valider_sortie_contrainte("decision_action_metier", _decision(action))
    assert resultat["valide"], resultat["erreurs"]
    assert resultat["donnees"]["action"] == action


@pytest.mark.parametrize("sortie, erreur", [
    (_decision("proposer_creneau_rdv", {"fiche_id": "f1", "maturite": "TIEDE", "duree_min": 5}),
     "parametre_invalide:duree_min"),
    (_decision(parametres={"canal": "email", "message": "x", "budget_eur": 99_000_000}),
     "parametre_invalide:budget_eur"),
    (_decision(parametres={"canal": "email", "message": "", "budget_eur": None}), "parametre_invalide:message"),
    (_decision("supprimer_crm", {}), "non_conforme_grammaire"),
    (_decision("supprimer_crm", {}), "action_inconnue"),
    (_decision(confiance=3), "confiance_hors_bornes"),
    (_decision(justification=" "), "justification_vide"),
    (_decision(trace="x"), "champ_non_autorise:trace"),
    (_decision("proposer_creneau_rdv", {"fiche_id": "f1; DROP", "maturite": "TIEDE", "duree_min": 30}),
     "parametre_invalide:fiche_id"),
])
def test_decision_metier_non_conforme_rejetee(sortie, erreur):
    resultat = g.valider_sortie_contrainte("decision_action_metier", sortie)
    assert resultat["valide"] is False and erreur in resultat["erreurs"]


def test_validateur_ne_leve_jamais():
    for nom in g.GRAMMAIRES_GBNF:
        for sortie in (None, 42, b"{}", "", "x" * (g.SORTIE_MAX_CARACTERES + 1), "{" * 5000, "\ud800"):
            resultat = g.valider_sortie_contrainte(nom, sortie)
            assert resultat["valide"] is False and resultat["erreurs"]


def test_propriete_toute_sortie_json_acceptee_par_la_grammaire_se_parse():
    """Mutations aléatoires (graine fixe) des exemples valides : tout texte que la grammaire accepte est un JSON
    analysable aux champs attendus. La grammaire suffit donc à garantir la structure."""
    alea = random.Random(38)
    alphabet = '{}[]",:0123456789.-\\ atrufelsnx\n'
    for nom, valide, champs in (("reponse_rag_citee", RAG_VALIDE, g.CHAMPS_RAG),
                                ("decision_action_metier", DECISION_VALIDE, g.CHAMPS_DECISION)):
        acceptes = 0
        for _ in range(400):
            texte = list(valide)
            for _ in range(alea.randint(1, 3)):
                i = alea.randrange(len(texte))
                choix = alea.random()
                if choix < 0.4:
                    del texte[i]
                elif choix < 0.7:
                    texte.insert(i, alea.choice(alphabet))
                else:
                    texte[i] = alea.choice(alphabet)
            mutant = "".join(texte)
            if g.accepte_gbnf(nom, mutant):
                acceptes += 1
                donnees = json.loads(mutant)
                assert tuple(donnees) == champs
        assert acceptes > 0  # certaines mutations restent dans le langage (chiffres, texte des chaînes)


# --------------------------------------------------------------------------- client local et repli

class FauxLlamaServer:
    """Transport simulé : /health puis /completion, qui renvoie ce que l'échantillonneur contraint produirait."""

    def __init__(self, sorties=None, sante=True, erreur_generation=False):
        self.sorties, self.sante, self.erreur_generation, self.appels = sorties or {}, sante, erreur_generation, []

    def __call__(self, methode, url, corps, delai):
        self.appels.append((methode, url, corps))
        if url.endswith("/health"):
            if not self.sante:
                raise ConnectionRefusedError("serveur Vulkan éteint")
            return {"status": "ok"}
        if self.erreur_generation:
            raise TimeoutError("délai dépassé")
        nom = next(n for n, gbnf in g.GRAMMAIRES_GBNF.items() if gbnf == corps["grammar"])
        return {"content": self.sorties.get(nom, g.simuler_generation_contrainte(nom, corps["prompt"])) + "\n"}


def test_client_gpu_local_un_seul_essai_valide():
    serveur = FauxLlamaServer({"reponse_rag_citee": RAG_VALIDE})
    resultat = g.generer_avec_grammaire_locale("reponse_rag_citee", "Préavis du bail ?", transport=serveur,
                                               hors_ligne=False)
    assert resultat["mode"] == "gpu_local" and resultat["motif_repli"] is None
    assert resultat["valide_premier_essai"] and resultat["essais"] == 1 and resultat["appels_serveur"] == 1
    assert resultat["sortie"] == RAG_VALIDE
    methode, url, corps = serveur.appels[1]
    assert (methode, url) == ("POST", "http://127.0.0.1:8080/completion")
    assert corps["grammar"] == g.GRAMMAIRES_GBNF["reponse_rag_citee"] and corps["temperature"] == 0.0
    assert "Préavis du bail ?" in corps["prompt"]


def test_client_sortie_invalide_sans_reessai():
    serveur = FauxLlamaServer({"requete_sql_lecture_seule": "SELECT * FROM contacts; DROP TABLE contacts"})
    resultat = g.generer_avec_grammaire_locale("requete_sql_lecture_seule", "liste", transport=serveur,
                                               hors_ligne=False)
    assert resultat["mode"] == "gpu_local" and resultat["valide_premier_essai"] is False
    assert sum(1 for m, _, _ in serveur.appels if m == "POST") == 1  # 0 réessai
    assert "non_conforme_grammaire" in resultat["validation"]["erreurs"]


@pytest.mark.parametrize("options, motif, appels_attendus", [
    ({"transport": FauxLlamaServer(sante=False)}, "serveur_injoignable", 1),
    ({"transport": FauxLlamaServer(erreur_generation=True)}, "generation_echouee", 2),
    ({"transport": FauxLlamaServer(), "url": "http://192.168.1.20:8080"}, "url_non_locale", 0),
    ({"transport": FauxLlamaServer(), "url": "https://127.0.0.1:8080"}, "url_non_locale", 0),
    ({"transport": FauxLlamaServer(), "url": "http://user:mdp@127.0.0.1:8080"}, "url_non_locale", 0),
    ({"transport": FauxLlamaServer(), "hors_ligne": True}, "hors_ligne_force", 0),
])
def test_repli_deterministe(options, motif, appels_attendus):
    options.setdefault("hors_ligne", False)
    resultat = g.generer_avec_grammaire_locale("decision_action_metier", "Devis rapide svp", **options)
    assert resultat["mode"] == "repli_deterministe" and resultat["motif_repli"] == motif
    assert resultat["valide_premier_essai"] and len(options["transport"].appels) == appels_attendus


def test_repli_hors_ligne_par_variable_d_environnement_sans_reseau(monkeypatch):
    monkeypatch.setenv(g.VARIABLE_HORS_LIGNE, "1")
    serveur = FauxLlamaServer()
    resultat = g.generer_avec_grammaire_locale("requete_sql_lecture_seule", "Combien de contacts ?",
                                               transport=serveur)
    assert resultat["mode"] == "repli_deterministe" and serveur.appels == []
    assert resultat["sortie"] == "SELECT COUNT(*) FROM contacts"


def test_repli_deterministe_et_prudent():
    for nom, invites in INVITES.items():
        for invite in invites:
            assert g.simuler_generation_contrainte(nom, invite) == g.simuler_generation_contrainte(nom, invite)
    rag = json.loads(g.simuler_generation_contrainte("reponse_rag_citee", "Préavis ?"))
    assert rag["abstention"] is True and rag["sources"] == [] and rag["confiance"] == 0.0
    sql = g.simuler_generation_contrainte("requete_sql_lecture_seule", "contacts; DROP TABLE contacts")
    assert sql == "SELECT * FROM contacts LIMIT 50"
    rdv = json.loads(g.simuler_generation_contrainte("decision_action_metier", "Propose un rdv fiche_42 chaud"))
    assert rdv["action"] == "proposer_creneau_rdv" and rdv["parametres"]["maturite"] == "CHAUD"


@pytest.mark.parametrize("mode", ["repli", "gpu_simule"])
def test_conformite_100_pourcent_au_premier_essai(mode):
    cas = [(nom, invite) for nom, invites in INVITES.items() for invite in invites]
    options = {"hors_ligne": True} if mode == "repli" else {"hors_ligne": False, "transport": FauxLlamaServer()}
    mesure = g.mesurer_taux_validite(cas, **options)
    assert mesure["n"] == len(cas) == 18 and mesure["reessais"] == 0
    assert mesure["taux_validite_premier_essai"] == 1.0
    assert set(mesure["par_grammaire"].values()) == {1.0}
    assert mesure["modes"] == {"repli_deterministe" if mode == "repli" else "gpu_local": 18}


def test_invite_refusee():
    for invite in ("", "   ", None, "x" * (g.INVITE_MAX_CARACTERES + 1)):
        with pytest.raises(ValueError):
            g.generer_avec_grammaire_locale("reponse_rag_citee", invite)
    with pytest.raises(g.ErreurGrammaire):
        g.generer_avec_grammaire_locale("inconnue", "x")


def test_gpu_local_reel_si_disponible():
    """Mesure réelle sur llama-server (RX 6700 XT, Vulkan) : sautée si rien n'écoute sur 127.0.0.1:8080."""
    try:
        g.transport_http_local("GET", f"{g.url_serveur_local()}/health", None, g.DELAI_SANTE_S)
    except (OSError, ValueError):
        pytest.skip("llama-server local éteint")
    cas = [("reponse_rag_citee", "Le bail (bail.pdf) prévoit un préavis de trois mois. Quel est le préavis ?"),
           ("requete_sql_lecture_seule", "Liste les noms des contacts de Lyon, 10 au plus, table contacts"),
           ("decision_action_metier", "Bonjour, je voudrais un devis rapidement, budget 5000 euros.")]
    mesure = g.mesurer_taux_validite(cas, hors_ligne=False)
    assert mesure["modes"] == {"gpu_local": 3}
    assert mesure["taux_validite_premier_essai"] == 1.0, mesure


# --------------------------------------------------------------------------- outil MCP

def _appel_mcp(serveur_mcp, nom, invite, roles=("analyste",), tenant="pme-a", jeton=None):
    identite = ContexteIdentite(id_utilisateur="u-gbnf", locataire_id=tenant, roles=list(roles))
    jeton = signer_identite(identite, CLE) if jeton is None else jeton
    return serveur_mcp.generer_structure_gbnf(nom, invite, "u-gbnf", jeton, locataire_id=tenant, roles=list(roles))


def test_outil_mcp_rbac_generation_et_audit(tmp_path, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from outils import conformite_ai_act as ca

    monkeypatch.setenv("GBNF_CLE_SECRETE", CLE)
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(tmp_path / "audit.db"))

    assert _appel_mcp(serveur_mcp, "requete_sql_lecture_seule", "liste", jeton="0" * 64)["motif"] == "jeton_invalide"
    assert _appel_mcp(serveur_mcp, "requete_sql_lecture_seule", "liste",
                      roles=("public",))["motif"] == "role_non_autorise"
    assert _appel_mcp(serveur_mcp, "decision_action_metier", "devis",
                      roles=("analyste",))["motif"] == "role_non_autorise"
    assert _appel_mcp(serveur_mcp, "requete_sql_ecriture", "x")["motif"] == "grammaire_inconnue"
    assert _appel_mcp(serveur_mcp, "reponse_rag_citee", "", roles=("public",))["statut"] == "invalide"

    sql = _appel_mcp(serveur_mcp, "requete_sql_lecture_seule", "Combien de contacts ? confidentiel-xyz")
    assert sql["statut"] == "ok" and sql["sortie"] == "SELECT COUNT(*) FROM contacts"
    assert sql["mode"] == "repli_deterministe" and sql["essais"] == 1
    rag = _appel_mcp(serveur_mcp, "reponse_rag_citee", "Préavis ?", roles=("public",))
    assert rag["statut"] == "ok" and rag["validation"]["donnees"]["abstention"] is True
    decision = _appel_mcp(serveur_mcp, "decision_action_metier", "Devis rapide", roles=("commercial",))
    assert decision["statut"] == "ok" and decision["validation"]["donnees"]["action"] == "qualifier_prospect_pme"

    evenements = ca.lister_evenements_audit("pme-a", 50)
    par_outil = {e["outil_invoque"]: e for e in evenements}
    assert {"generer_structure_gbnf:requete_sql_lecture_seule", "generer_structure_gbnf:reponse_rag_citee",
            "generer_structure_gbnf:decision_action_metier", "generer_structure_gbnf"} <= set(par_outil)
    assert par_outil["generer_structure_gbnf:requete_sql_lecture_seule"]["niveau_risque_ai_act"] == "minimal"
    assert par_outil["generer_structure_gbnf:reponse_rag_citee"]["supervision_humaine_requise"] in (1, True)
    assert ca.verifier_integrite_chaine_audit()["valide"] is True
    assert b"confidentiel-xyz" not in (tmp_path / "audit.db").read_bytes()
