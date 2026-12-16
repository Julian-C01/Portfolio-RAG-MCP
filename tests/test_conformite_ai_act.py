"""Étape 35 (v1.24) : conformité AI Act, journal d'audit chaîné SHA-256 et fiche modèle dynamique.
Sans modèle ni réseau : la recherche est simulée, SQLite est dans un dossier temporaire."""
import hashlib
import json
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

from controle_acces import ContexteIdentite, signer_identite
from outils import conformite_ai_act as ca

CLE = "cle-de-test-ai-act-0123456789abcdef"
EMAIL = "jean.dupont@exemple-client.fr"
TELEPHONE = "06 12 34 56 78"


@pytest.fixture
def chemin(tmp_path, monkeypatch):
    fichier = tmp_path / "audit.db"
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(fichier))
    monkeypatch.delenv("AUDIT_AI_ACT", raising=False)
    monkeypatch.delenv("AUDIT_AI_ACT_SEL", raising=False)
    return fichier


def decider(journal, tenant="pme-a", score=0.9, roles=("rh",), entree="question", outil="interroger_rag_securise"):
    return journal.enregistrer(tenant_id=tenant, role_utilisateur=list(roles), outil_invoque=outil,
                               niveau_risque_ai_act="limite", entree=entree, sortie={"r": entree},
                               score_confiance=score, sources_citees=["politique_teletravail.md"])


def falsifier(chemin, sql, *params):
    """Attaquant qui détient le fichier : il retire les déclencheurs puis modifie la table."""
    with sqlite3.connect(chemin) as cx:
        cx.execute("DROP TRIGGER audit_ai_act_sans_update")
        cx.execute("DROP TRIGGER audit_ai_act_sans_delete")
        cx.execute(sql, params)
    cx.close()


def octets_bruts(chemin: Path) -> bytes:
    """Base + journal WAL : ce qu'un attaquant lirait sur le disque."""
    return b"".join(p.read_bytes() for p in chemin.parent.glob(chemin.name + "*"))


# --------------------------------------------------------------------------- chaînage SHA-256

def test_chainage_nominal_sur_plusieurs_decisions(chemin):
    journal = ca.JournalAuditAIAct()
    ids = [decider(journal, score=s) for s in (0.91, 0.42, 0.77)]
    assert ids == [1, 2, 3]
    rapport = ca.verifier_integrite_chaine_audit()
    assert rapport == {"valide": True, "total_entrees": 3, "premiere_anomalie_id": None, "motif": "chaîne intègre",
                       "dernier_hash": rapport["dernier_hash"]}
    with sqlite3.connect(chemin) as cx:
        cx.row_factory = sqlite3.Row
        lignes = [dict(r) for r in cx.execute(f"SELECT * FROM {ca.TABLE} ORDER BY id")]
    cx.close()
    assert lignes[0]["hash_precedent"] == ca.GENESIS == "GENESIS_AI_ACT_2026"
    for avant, apres in zip(lignes, lignes[1:]):
        assert apres["hash_precedent"] == avant["hash_courant"]
    for ligne in lignes:
        attendu = hashlib.sha256(json.dumps({c: ligne[c] for c in ca.CHAMPS_HACHES}, sort_keys=True,
                                            ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        assert ligne["hash_courant"] == attendu
        assert len(ligne["empreinte_entree_sha256"]) == len(ligne["empreinte_sortie_sha256"]) == 64
        assert ligne["horodatage_utc"].endswith("+00:00")
    assert rapport["dernier_hash"] == lignes[-1]["hash_courant"]


def test_journal_vide_ou_absent_est_valide(chemin):
    assert ca.verifier_integrite_chaine_audit() == {"valide": True, "total_entrees": 0, "premiere_anomalie_id": None,
                                                    "motif": "journal vide (aucune décision enregistrée)",
                                                    "dernier_hash": ca.GENESIS}
    assert ca.lister_evenements_audit("pme-a") == []


def test_niveau_de_risque_inconnu_refuse(chemin):
    with pytest.raises(ValueError):
        ca.JournalAuditAIAct().enregistrer(tenant_id="a", role_utilisateur=["x"], outil_invoque="o",
                                           niveau_risque_ai_act="inacceptable", entree="e", sortie="s",
                                           score_confiance=1)


def test_declencheurs_refusent_update_et_delete(chemin):
    decider(ca.JournalAuditAIAct())
    with sqlite3.connect(chemin) as cx:
        with pytest.raises(sqlite3.DatabaseError, match="ajout seul"):
            cx.execute(f"UPDATE {ca.TABLE} SET score_confiance = 1.0")
        with pytest.raises(sqlite3.DatabaseError, match="ajout seul"):
            cx.execute(f"DELETE FROM {ca.TABLE}")
    cx.close()
    assert ca.verifier_integrite_chaine_audit()["valide"]


# --------------------------------------------------------------------------- détection des altérations

@pytest.mark.parametrize("colonne, valeur", [("score_confiance", 0.99), ("tenant_id", "pme-b"),
                                             ("supervision_humaine_requise", 1),
                                             ("sources_citees", '["autre.md"]')])
def test_update_direct_detecte(chemin, colonne, valeur):
    journal = ca.JournalAuditAIAct()
    for score in (0.8, 0.3, 0.6, 0.7):
        decider(journal, score=score)
    falsifier(chemin, f"UPDATE {ca.TABLE} SET {colonne} = ? WHERE id = 2", valeur)
    rapport = ca.verifier_integrite_chaine_audit()
    assert not rapport["valide"]
    assert rapport["premiere_anomalie_id"] == 2
    assert rapport["total_entrees"] == 4
    assert "altéré" in rapport["motif"]


def test_update_avec_hash_recalcule_rompt_le_chainage(chemin):
    """L'attaquant recalcule le hash de la ligne modifiée : la ligne suivante ne pointe plus vers elle."""
    journal = ca.JournalAuditAIAct()
    for _ in range(3):
        decider(journal)
    with sqlite3.connect(chemin) as cx:
        cx.row_factory = sqlite3.Row
        ligne = dict(cx.execute(f"SELECT * FROM {ca.TABLE} WHERE id = 2").fetchone())
    cx.close()
    ligne["score_confiance"] = 0.01
    falsifier(chemin, f"UPDATE {ca.TABLE} SET score_confiance = ?, hash_courant = ? WHERE id = 2",
              0.01, ca.calculer_hash(ligne))
    rapport = ca.verifier_integrite_chaine_audit()
    assert (rapport["valide"], rapport["premiere_anomalie_id"]) == (False, 3)
    assert "chaînage rompu" in rapport["motif"]


def test_suppression_ligne_intermediaire_detectee(chemin):
    journal = ca.JournalAuditAIAct()
    for _ in range(5):
        decider(journal)
    falsifier(chemin, f"DELETE FROM {ca.TABLE} WHERE id = 3")
    rapport = ca.verifier_integrite_chaine_audit()
    assert rapport["valide"] is False
    assert rapport["total_entrees"] == 4
    assert rapport["premiere_anomalie_id"] == 4
    assert "chaînage rompu" in rapport["motif"]


def test_suppression_derniere_ligne_detectee(chemin):
    journal = ca.JournalAuditAIAct()
    for _ in range(3):
        decider(journal)
    falsifier(chemin, f"DELETE FROM {ca.TABLE} WHERE id = 3")
    rapport = ca.verifier_integrite_chaine_audit()
    assert (rapport["valide"], rapport["premiere_anomalie_id"]) == (False, 3)
    assert "troncature" in rapport["motif"]


def test_ajouts_concurrents_gardent_une_chaine_valide(chemin):
    journal = ca.JournalAuditAIAct()

    def travailleur(n):
        for i in range(10):
            decider(journal, tenant=f"t{n}", entree=f"{n}-{i}")

    fils = [threading.Thread(target=travailleur, args=(n,)) for n in range(6)]
    for f in fils:
        f.start()
    for f in fils:
        f.join()
    rapport = ca.verifier_integrite_chaine_audit()
    assert rapport["valide"] and rapport["total_entrees"] == 60


# --------------------------------------------------------------------------- isolation multi-locataires

def test_listing_filtre_strictement_par_tenant(chemin):
    journal = ca.JournalAuditAIAct()
    for tenant in ("pme-a", "pme-b", "pme-a", "pme-c", "pme-a"):
        decider(journal, tenant=tenant)
    a = ca.lister_evenements_audit("pme-a")
    assert [e["id"] for e in a] == [5, 3, 1]
    assert {e["tenant_id"] for e in a} == {"pme-a"}
    assert [e["tenant_id"] for e in ca.lister_evenements_audit("pme-b")] == ["pme-b"]
    assert ca.lister_evenements_audit("pme-z") == []
    assert ca.lister_evenements_audit("pme-a", limite=1)[0]["id"] == 5
    assert a[0]["sources_citees"] == ["politique_teletravail.md"]
    assert a[0]["supervision_humaine_requise"] is False


def test_injection_sql_dans_le_tenant_sans_effet(chemin):
    decider(ca.JournalAuditAIAct(), tenant="pme-a")
    assert ca.lister_evenements_audit("x' OR '1'='1") == []


def _appel_mcp(serveur_mcp, operation, tenant="pme-a", roles=("conformite",), jeton=None, **options):
    identite = ContexteIdentite(id_utilisateur="u-audit", locataire_id=tenant, roles=list(roles))
    jeton = signer_identite(identite, CLE) if jeton is None else jeton
    return serveur_mcp.auditer_conformite_ai_act(operation, "u-audit", jeton, locataire_id=tenant,
                                                 roles=list(roles), **options)


def test_outil_mcp_isolation_et_rbac(chemin, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    monkeypatch.setenv("AUDIT_AI_ACT_CLE_SECRETE", CLE)
    journal = ca.JournalAuditAIAct()
    for tenant in ("pme-a", "pme-b", "pme-a"):
        decider(journal, tenant=tenant)

    sortie = _appel_mcp(serveur_mcp, "lister")
    assert sortie["statut"] == "ok" and len(sortie["evenements"]) == 2
    assert {e["tenant_id"] for e in sortie["evenements"]} == {"pme-a"}
    assert {e["tenant_id"] for e in _appel_mcp(serveur_mcp, "lister", tenant="pme-b")["evenements"]} == {"pme-b"}

    # Jeton signé pour pme-a, rejoué en se déclarant pme-b : refusé.
    jeton_a = signer_identite(ContexteIdentite(id_utilisateur="u-audit", locataire_id="pme-a",
                                               roles=["conformite"]), CLE)
    assert _appel_mcp(serveur_mcp, "lister", tenant="pme-b", jeton=jeton_a)["motif"] == "jeton_invalide"
    assert _appel_mcp(serveur_mcp, "lister", roles=("public",))["motif"] == "role_non_autorise"
    assert _appel_mcp(serveur_mcp, "verifier", roles=("commercial",))["motif"] == "role_non_autorise"
    assert _appel_mcp(serveur_mcp, "supprimer")["motif"] == "operation_inconnue"
    assert _appel_mcp(serveur_mcp, "verifier")["integrite"]["valide"] is True

    fiche = _appel_mcp(serveur_mcp, "fiche", roles=("public",))
    assert fiche["statut"] == "ok" and fiche["fiche"]["markdown"].startswith("# Fiche modèle AI Act")

    monkeypatch.delenv("AUDIT_AI_ACT_CLE_SECRETE")
    monkeypatch.delenv("AUTOMATISATION_CLE_SECRETE", raising=False)
    assert _appel_mcp(serveur_mcp, "fiche")["motif"] == "cle_non_configuree"


# --------------------------------------------------------------------------- absence de PII

def test_aucune_pii_brute_en_base(chemin):
    question = f"Je suis {EMAIL}, rappelez-moi au {TELEPHONE} pour le remboursement des frais"
    ident = ca.enregistrer_decision_ia(
        "interroger_rag_securise", tenant_id=EMAIL, roles=[EMAIL, "rh"], entree={"question": question},
        sortie={"reponse": f"Écrire à {EMAIL}"}, texte_risque=question, score_confiance=0.8,
        sources_citees=[f"note de {EMAIL} au {TELEPHONE}.md", "procedure_remboursement_frais.md"])
    assert ident == 1
    brut = octets_bruts(chemin)
    for fragment in (EMAIL, "jean.dupont", "exemple-client", TELEPHONE, "06 12", "0612345678", "rappelez-moi"):
        assert fragment.encode() not in brut, fragment
    evenement = ca.lister_evenements_audit(EMAIL)[0]
    assert evenement["tenant_id"].startswith("h:") and evenement["role_utilisateur"].startswith("h:")
    assert "procedure_remboursement_frais.md" in evenement["sources_citees"]
    assert ca.verifier_integrite_chaine_audit()["valide"]


def test_outil_rag_securise_trace_sans_pii_ni_effet_sur_la_reponse(chemin, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    reponse = {"score_confiance": 0.93, "abstention": False, "resultats": [{"source": "politique_teletravail.md"}]}
    monkeypatch.setattr(serveur_mcp, "repondre", lambda requete, origine="python", **o: reponse)
    question = f"Mon mail est {EMAIL} et mon portable {TELEPHONE} : combien de jours de télétravail ?"
    assert serveur_mcp.interroger_rag_securise(question, locataire_id="pme-a", roles=["rh"]) is reponse
    brut = octets_bruts(chemin)
    assert EMAIL.encode() not in brut and TELEPHONE.encode() not in brut
    (evenement,) = ca.lister_evenements_audit("pme-a")
    assert evenement["outil_invoque"] == "interroger_rag_securise"
    assert evenement["niveau_risque_ai_act"] == "limite"
    assert evenement["score_confiance"] == 0.93
    assert evenement["sources_citees"] == ["politique_teletravail.md"]
    assert evenement["supervision_humaine_requise"] is False
    assert evenement["empreinte_entree_sha256"] == ca.empreinte_sha256({"question": question, "habilitation": 1})


def test_outil_action_metier_trace_la_decision(chemin, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from automatisation_metier_securisee import GardienActionMetier
    from mycelium import ReseauMycelium

    cle = "cle-de-test-automatisation-0123456789"
    monkeypatch.setenv("AUTOMATISATION_CLE_SECRETE", cle)
    for variable in ("AUDIT_METIER_CHEMIN", "AUTOMATISATION_CRM", "AUTOMATISATION_AGENDA"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(serveur_mcp, "_automatisation_metier", None)
    monkeypatch.setattr(serveur_mcp, "_mycelium", ReseauMycelium(chemin=False))
    demande = {"canal": "formulaire", "nom": "Jean Dupont", "entreprise": "Atelier Dupont", "email": EMAIL,
               "telephone": TELEPHONE, "budget_eur": 3000,
               "message": "Nous voulons automatiser nos relances de factures avec n8n, devis urgent svp."}
    ident = ContexteIdentite(id_utilisateur="u-001", locataire_id="pme-a", roles=["commercial"])
    bon = GardienActionMetier(cle).emettre_jeton(ident)
    ok = serveur_mcp.executer_action_metier_securisee("qualifier_prospect_pme", demande, "u-001", bon,
                                                      locataire_id="pme-a", roles=["commercial"])
    refus = serveur_mcp.executer_action_metier_securisee("qualifier_prospect_pme", demande, "u-001", "0" * 64,
                                                         locataire_id="pme-a", roles=["commercial"])
    assert ok["statut"] == "ok" and refus["statut"] == "refuse"
    dernier, premier = ca.lister_evenements_audit("pme-a")
    assert premier["outil_invoque"] == "executer_action_metier_securisee:qualifier_prospect_pme"
    assert (premier["score_confiance"], premier["supervision_humaine_requise"]) == (1.0, False)
    assert premier["sources_citees"][0] == f"journal_metier#{ok['audit_seq']}"
    # v1.28 : le certificat de preuve Z3 du contrôle pré-exécution est cité dans la même ligne
    assert premier["sources_citees"][1] == f"z3:{ok['verification_formelle']['empreinte_certificat'][:16]}"
    assert (dernier["score_confiance"], dernier["supervision_humaine_requise"]) == (0.0, True)
    assert EMAIL.encode() not in octets_bruts(chemin) and TELEPHONE.encode() not in octets_bruts(chemin)


# --------------------------------------------------------------------------- risque, supervision, repli

def test_classification_annexe_iii_et_supervision(chemin):
    assert ca.classer_risque("interroger_rag_securise", texte="Horaires de la cantine ?") == "limite"
    assert ca.classer_risque("interroger_rag_securise", texte="Faut-il licencier ce salarié ?") == "haut_risque"
    assert ca.classer_risque("interroger_rag_securise", texte="Critères de RECRUTEMENT des stagiaires") == \
        "haut_risque"
    assert ca.classer_risque("executer_action_metier_securisee", "interroger_crm_lecture") == "minimal"
    assert ca.classer_risque("outil_inconnu") == "limite"
    ca.enregistrer_decision_ia("interroger_rag_securise", tenant_id="a", roles=["rh"], entree="e",
                               sortie={"score_confiance": 0.99}, texte_risque="Évaluation du salarié X pour sa prime")
    ca.enregistrer_decision_ia("interroger_rag_securise", tenant_id="a", roles=["rh"], entree="e",
                               sortie={"score_confiance": 0.2}, texte_risque="Code wifi ?")
    ca.enregistrer_decision_ia("interroger_rag_securise", tenant_id="a", roles=["rh"], entree="e",
                               sortie={"score_confiance": 0.95, "abstention": False}, texte_risque="Code wifi ?")
    sain, faible, risque = ca.lister_evenements_audit("a")
    assert (risque["niveau_risque_ai_act"], risque["supervision_humaine_requise"]) == ("haut_risque", True)
    assert (faible["niveau_risque_ai_act"], faible["supervision_humaine_requise"]) == ("limite", True)
    assert sain["supervision_humaine_requise"] is False


def test_repli_silencieux_si_journal_indisponible(tmp_path, monkeypatch):
    dossier = tmp_path / "pas_un_fichier.db"
    dossier.mkdir()  # SQLite ne peut pas ouvrir un dossier
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(dossier))
    assert ca.enregistrer_decision_ia("interroger_rag_securise", tenant_id="a", roles=None, entree="e",
                                      sortie=None) is None
    serveur_mcp = pytest.importorskip("serveur_mcp")
    monkeypatch.setattr(serveur_mcp, "repondre", lambda requete, origine="python", **o: "reponse-simulee")
    assert serveur_mcp.interroger_rag_securise("q", locataire_id="A") == "reponse-simulee"


def test_desactivation_par_variable(chemin, monkeypatch):
    monkeypatch.setenv("AUDIT_AI_ACT", "0")
    assert ca.enregistrer_decision_ia("interroger_rag_securise", tenant_id="a", roles=["x"], entree="e",
                                      sortie="s") is None
    assert not chemin.exists()


def test_sel_change_les_empreintes(monkeypatch):
    monkeypatch.delenv("AUDIT_AI_ACT_SEL", raising=False)
    nu = ca.empreinte_sha256(TELEPHONE)
    assert nu == hashlib.sha256(TELEPHONE.encode()).hexdigest()
    monkeypatch.setenv("AUDIT_AI_ACT_SEL", "sel-secret")
    assert ca.empreinte_sha256(TELEPHONE) != nu


# --------------------------------------------------------------------------- fiche modèle dynamique

METRIQUES = {
    "recherche": {"jeu": "22 questions", "avec_reranker": {"hit1": 86.4, "mrr": 0.932}},
    "injection_prompt": {"attaques": 20, "detectees": 20, "fausses_alertes": 0},
    "adversarial": {"cas": 86, "attaques": 63, "legitimes": 23, "failles_tolerees": 0},
    "finops": {"reduction_tokens_pct": -24.43, "traces_analysees": 996},
}


def test_fiche_modele_dict_et_markdown(chemin):
    decider(ca.JournalAuditAIAct())
    fiche = ca.generer_fiche_modele_ai_act(metriques=METRIQUES)
    for cle in ("systeme", "architecture", "metriques", "classification_risques", "transparence_art_50",
                "supervision_humaine", "limites_connues", "journal_audit", "markdown"):
        assert fiche[cle], cle
    assert fiche["version_fiche"] == "1.24"
    assert fiche["journal_audit"]["integrite"]["valide"] is True
    assert fiche["journal_audit"]["statistiques"] == {"total": 1, "par_niveau": {"limite": 1},
                                                      "supervision_requise": 0}
    texte = " ".join(fiche["architecture"])
    for brique in ("BM25", "Chroma", "RRF", "ONNX", "int8", "Cache sémantique", "RBAC", "PII"):
        assert brique in texte, brique
    md = fiche["markdown"]
    for attendu in ("## Supervision humaine", "## Limites connues", "## Classification des risques",
                    "0/86 failles", "-24,43 %", "86.4 %", "20/20", "haut_risque",
                    fiche["journal_audit"]["integrite"]["dernier_hash"]):
        assert attendu in md, attendu
    json.dumps(fiche, ensure_ascii=False)  # sérialisable tel quel (MCP)


def test_fiche_modele_lit_les_metriques_du_depot(chemin, monkeypatch):
    monkeypatch.setenv("TRACES_FICHIER", str(chemin.parent / "traces_absentes.jsonl"))
    fiche = ca.generer_fiche_modele_ai_act()
    m = fiche["metriques"]
    assert m["adversarial"]["cas"] == 86 and m["adversarial"]["failles_tolerees"] == 0
    assert m["recherche"]["avec_reranker"]["hit1"] > m["recherche"]["rrf_seul"]["hit1"]
    assert m["finops"]["traces_analysees"] == 0  # aucune trace : aucun gain inventé
    assert "0/86 failles" in fiche["markdown"]


def test_fiche_signale_un_journal_altere(chemin):
    journal = ca.JournalAuditAIAct()
    decider(journal)
    decider(journal)
    falsifier(chemin, f"UPDATE {ca.TABLE} SET tenant_id = 'pme-z' WHERE id = 1")
    fiche = ca.generer_fiche_modele_ai_act(metriques=METRIQUES)
    assert fiche["journal_audit"]["integrite"]["valide"] is False
    assert "ALTÉRÉ" in fiche["markdown"]
