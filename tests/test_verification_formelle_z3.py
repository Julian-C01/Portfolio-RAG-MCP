"""Tests de la vérification formelle Z3 (étape 39, v1.28) : preuves RBAC multi-locataires, contre-exemples quand
une règle est affaiblie, invariants de risque et de budget, contrôle pré-exécution, latence et outils MCP."""
import itertools
import json
import random
import statistics
import sys
import threading
import time
from pathlib import Path

import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

pytest.importorskip("z3")

from controle_acces import ContexteIdentite, signer_identite  # noqa: E402
from outils import verification_formelle_z3 as vf  # noqa: E402

CLE = "cle-de-test-z3-0123456789abcdef"
REFERENCE = vf.POLITIQUE_RBAC_REFERENCE


def _affaiblie(**regle) -> dict:
    return {"regles": [*REFERENCE["regles"], regle]}


def _ident(roles=("commercial",), tenant="pme-a") -> ContexteIdentite:
    return ContexteIdentite(id_utilisateur="u-z3", locataire_id=tenant, roles=list(roles))


def _invariant(preuve: dict, nom: str) -> dict:
    return next(i for i in preuve["invariants"] if i["nom"] == nom)


# --------------------------------------------------------------------------- évaluation de référence en Python pur

def _acces_py(politique: dict, role: str, sens: str, op: str, meme_tenant: bool) -> bool:
    for regle in politique["regles"]:
        if (role in regle["roles"] and vf.SENSIBILITES.index(sens) <= vf.SENSIBILITES.index(regle["sensibilite_max"])
                and op in regle.get("operations", ["lecture"]) and (meme_tenant or regle.get("inter_locataires"))):
            return True
    return False


def _violations_py(politique: dict) -> set[str]:
    """Énumère tout l'espace fini (les locataires n'importent que par leur égalité)."""
    violees = set()
    for role, sens, op, meme in itertools.product(vf.ROLES, vf.SENSIBILITES, vf.OPERATIONS, (True, False)):
        if not _acces_py(politique, role, sens, op, meme):
            continue
        if not meme:
            violees.add("cloisonnement_multi_locataires")
        if vf.SENSIBILITES.index(sens) > vf.SENSIBILITES.index(vf.HABILITATION_REFERENCE[role]):
            violees.add("absence_elevation_privileges")
        if op == "ecriture" and role not in vf.ROLES_ECRITURE_REFERENCE:
            violees.add("ecriture_reservee")
    return violees


# --------------------------------------------------------------------------- 1. RBAC et cloisonnement

def test_politique_reference_prouvee_par_unsat():
    preuve = vf.prouver_invariant_rbac_z3()
    assert preuve["verdict"] == vf.PROUVE_SUR
    assert [i["resultat_smt"] for i in preuve["invariants"]] == ["unsat", "unsat", "unsat"]
    assert {i["nom"] for i in preuve["invariants"]} == {
        "cloisonnement_multi_locataires", "absence_elevation_privileges", "ecriture_reservee"}
    cert = preuve["certificat"]
    assert cert["methode"] == "refutation_smt" and cert["moteur"].startswith("z3 ")
    assert cert["nature"] == "rbac_multi_locataires" and cert["version"] == "1.28"
    assert len(cert["empreinte_certificat"]) == 64 and len(cert["empreinte_smtlib"]) == 64


def test_aucune_fuite_multi_tenant_meme_pour_admin():
    preuve = vf.prouver_invariant_rbac_z3()
    assert _invariant(preuve, "cloisonnement_multi_locataires")["verdict"] == vf.PROUVE_SUR
    for role in vf.ROLES:  # aucun rôle, même admin sur « public », ne franchit la frontière d'un locataire
        assert not vf.acces_autorise_z3(None, role, "public", "lecture", "pme-a", "pme-b")
        assert vf.acces_autorise_z3(None, role, "public", "lecture", "pme-a", "pme-a")


def test_contre_exemple_si_cloisonnement_relache():
    preuve = vf.prouver_invariant_rbac_z3(_affaiblie(roles=["admin"], sensibilite_max="secret",
                                                     inter_locataires=True))
    assert preuve["verdict"] == vf.CONTRE_EXEMPLE
    inv = _invariant(preuve, "cloisonnement_multi_locataires")
    assert inv["resultat_smt"] == "sat"
    ce = inv["contre_exemple"]
    assert ce["role"] == "admin" and ce["tenant_requete"] != ce["tenant_document"] and ce["acces_accorde"]
    # le contre-exemple est rejoué indépendamment : la politique affaiblie l'autorise vraiment
    assert vf.acces_autorise_z3(_affaiblie(roles=["admin"], sensibilite_max="secret", inter_locataires=True),
                                ce["role"], ce["sensibilite"], ce["operation"], "a", "b")
    # les deux autres invariants restent prouvés : le diagnostic est précis
    assert _invariant(preuve, "absence_elevation_privileges")["verdict"] == vf.PROUVE_SUR
    assert _invariant(preuve, "ecriture_reservee")["verdict"] == vf.PROUVE_SUR


@pytest.mark.parametrize("role,sensibilite", [("invite", "interne"), ("commercial", "secret"),
                                              ("analyste", "secret"), ("auditeur_ai_act", "secret")])
def test_contre_exemple_si_habilitation_elargie(role, sensibilite):
    preuve = vf.prouver_invariant_rbac_z3(_affaiblie(roles=[role], sensibilite_max=sensibilite))
    inv = _invariant(preuve, "absence_elevation_privileges")
    assert preuve["verdict"] == vf.CONTRE_EXEMPLE and inv["resultat_smt"] == "sat"
    ce = inv["contre_exemple"]
    assert ce["role"] == role
    assert vf.SENSIBILITES.index(ce["sensibilite"]) > vf.SENSIBILITES.index(vf.HABILITATION_REFERENCE[role])
    assert ce["tenant_requete"] == ce["tenant_document"]  # le cloisonnement, lui, tient toujours


def test_contre_exemple_si_ecriture_accordee_a_l_auditeur():
    preuve = vf.prouver_invariant_rbac_z3(_affaiblie(roles=["auditeur_ai_act"], sensibilite_max="public",
                                                     operations=["ecriture"]))
    ce = _invariant(preuve, "ecriture_reservee")["contre_exemple"]
    assert ce == {**ce, "role": "auditeur_ai_act", "operation": "ecriture"}
    assert _invariant(preuve, "absence_elevation_privileges")["verdict"] == vf.PROUVE_SUR


def test_politique_vide_est_sure():
    assert vf.prouver_invariant_rbac_z3({"regles": []})["verdict"] == vf.PROUVE_SUR


def test_z3_concorde_avec_enumeration_exhaustive_sur_politiques_aleatoires():
    rng = random.Random(39)
    for _ in range(40):
        regles = [{"roles": rng.sample(vf.ROLES, rng.randint(1, 3)), "sensibilite_max": rng.choice(vf.SENSIBILITES),
                   "operations": rng.choice([["lecture"], ["ecriture"], ["lecture", "ecriture"]]),
                   "inter_locataires": rng.random() < 0.15} for _ in range(rng.randint(0, 4))]
        politique = {"regles": regles}
        preuve = vf.prouver_invariant_rbac_z3(politique)
        violees_z3 = {i["nom"] for i in preuve["invariants"] if i["verdict"] == vf.CONTRE_EXEMPLE}
        assert violees_z3 == _violations_py(politique), politique
        for inv in preuve["invariants"]:
            if inv["verdict"] == vf.CONTRE_EXEMPLE:  # chaque contre-exemple est réellement accordé
                ce = inv["contre_exemple"]
                assert _acces_py(politique, ce["role"], ce["sensibilite"], ce["operation"],
                                 ce["tenant_requete"] == ce["tenant_document"])


@pytest.mark.parametrize("politique", [
    {"regles": [{"roles": ["root"], "sensibilite_max": "public"}]},
    {"regles": [{"roles": ["admin"], "sensibilite_max": "top_secret"}]},
    {"regles": [{"roles": ["admin"], "sensibilite_max": "public", "operations": ["suppression"]}]},
    {"regles": [{"roles": [], "sensibilite_max": "public"}]},
    {"regles": [{"roles": ["admin"], "sensibilite_max": "public", "joker": True}]},
    {"regles": [{"roles": ["admin"], "sensibilite_max": "public"}] * (vf.REGLES_MAX + 1)},
    {"autre": []},
])
def test_politique_invalide_rejetee(politique):
    with pytest.raises(ValueError):
        vf.prouver_invariant_rbac_z3(politique)


def test_certificat_deterministe_et_export_smtlib():
    a, b = vf.prouver_invariant_rbac_z3(), vf.prouver_invariant_rbac_z3(exporter_smtlib=True)
    assert a["certificat"]["empreinte_certificat"] == b["certificat"]["empreinte_certificat"]
    assert len(b["smtlib"]) == 3 and all("declare-fun" in t for t in b["smtlib"])
    autre = vf.prouver_invariant_rbac_z3(_affaiblie(roles=["invite"], sensibilite_max="secret"))
    assert autre["certificat"]["empreinte_certificat"] != a["certificat"]["empreinte_certificat"]


# --------------------------------------------------------------------------- 2. risque et budget FinOps

def _scenario(**surcharges) -> dict:
    base = {
        "capital_eur": 100_000,
        "positions": [{"actif": "AAPL", "panier": "tech_us", "montant_eur": 10_000, "perte_max_pct": 0.05},
                      {"actif": "MSFT", "panier": "tech_us", "montant_eur": 8_000, "perte_max_pct": 0.05},
                      {"actif": "TTE", "panier": "energie", "montant_eur": 12_000, "perte_max_pct": 0.04}],
        "decision": {"actif": "NVDA", "panier": "tech_us", "montant_eur": 5_000, "perte_max_pct": 0.05},
        "glissement_max_pct": 0.01,
        "budget": {"plafond_journalier_eur": 50, "depense_jour_eur": 30, "cout_decision_eur": 5,
                   "marge_incertitude_pct": 0.2},
    }
    for cle, valeur in surcharges.items():
        base[cle] = {**base[cle], **valeur} if isinstance(valeur, dict) else valeur
    return base


def test_scenario_sain_prouve_sur():
    preuve = vf.prouver_invariant_risque_z3(_scenario())
    assert preuve["verdict"] == vf.PROUVE_SUR
    assert all(i["resultat_smt"] == "unsat" for i in preuve["invariants"]) and len(preuve["invariants"]) == 4
    assert preuve["certificat"]["nature"] == "risque_finops"


def test_exposition_individuelle_violee_avec_valeurs_exactes():
    preuve = vf.prouver_invariant_risque_z3(_scenario(decision={"actif": "AAPL", "panier": "autre",
                                                                "montant_eur": 6_000}))
    inv = _invariant(preuve, "exposition_individuelle_max_15pct")
    assert preuve["verdict"] == vf.CONTRE_EXEMPLE and inv["resultat_smt"] == "sat"
    ce = inv["contre_exemple"]
    assert ce["actif"] == "AAPL" and ce["exposition"]["decimal"] > 0.15 and ce["limite"] == 0.15
    m = ce["montant_execute_eur"]["decimal"]
    assert 5_000 < m <= 6_000  # au-delà de 5 000 € exécutés, AAPL dépasse 15 % : valeur exacte rejouable
    assert (10_000 + m) / 100_000 == pytest.approx(ce["exposition"]["decimal"])


def test_panier_correle_viole():
    preuve = vf.prouver_invariant_risque_z3(_scenario(decision={"montant_eur": 9_000}))
    ce = _invariant(preuve, "exposition_panier_correle_max_25pct")["contre_exemple"]
    assert ce["panier"] == "tech_us" and ce["exposition"]["decimal"] > 0.25
    assert _invariant(preuve, "exposition_individuelle_max_15pct")["verdict"] == vf.PROUVE_SUR


def test_kill_switch_perte_strictement_inferieure_a_2_5pct():
    # pertes existantes : 500 + 400 + 480 = 1 380 € ; décision 5 000 € × 22,4 % = 1 120 € ⇒ 2 500 € = 2,5 % : refus
    limite = _scenario(decision={"perte_max_pct": 0.224}, glissement_max_pct=0)
    ce = _invariant(vf.prouver_invariant_risque_z3(limite), "perte_max_engagee_inf_2_5pct")["contre_exemple"]
    assert ce["perte_engagee"]["exact"] == "1/40"  # rationnel exact, aucun arrondi flottant
    juste_dessous = _scenario(decision={"perte_max_pct": 0.2239}, glissement_max_pct=0)
    assert _invariant(vf.prouver_invariant_risque_z3(juste_dessous),
                      "perte_max_engagee_inf_2_5pct")["verdict"] == vf.PROUVE_SUR


def test_glissement_symbolique_du_stop():
    sans = _scenario(decision={"perte_max_pct": 0.2}, glissement_max_pct=0)
    avec = _scenario(decision={"perte_max_pct": 0.2}, glissement_max_pct=0.03)
    assert _invariant(vf.prouver_invariant_risque_z3(sans), "perte_max_engagee_inf_2_5pct")["verdict"] == vf.PROUVE_SUR
    ce = _invariant(vf.prouver_invariant_risque_z3(avec), "perte_max_engagee_inf_2_5pct")["contre_exemple"]
    assert 0.2 < ce["perte_decision_pct"]["decimal"] <= 0.23


def test_plafond_budget_finops():
    depasse = vf.prouver_invariant_risque_z3(_scenario(budget={"depense_jour_eur": 45}))
    ce = _invariant(depasse, "plafond_budget_finops_journalier")["contre_exemple"]
    assert ce["depense_totale_eur"]["decimal"] > 50 and ce["cout_reel_eur"]["decimal"] <= 6
    pile = vf.prouver_invariant_risque_z3(_scenario(budget={"depense_jour_eur": 45, "marge_incertitude_pct": 0}))
    assert _invariant(pile, "plafond_budget_finops_journalier")["verdict"] == vf.PROUVE_SUR  # 45 + 5 = 50 ≤ 50


def test_arithmetique_rationnelle_exacte_aux_bornes():
    # en flottants 0.1 + 0.05 = 0.15000000000000002 > 0.15 ; en rationnels c'est exactement 15 % : autorisé
    assert 0.1 + 0.05 > 0.15
    scenario = {"capital_eur": 1,
                "positions": [{"actif": "X", "panier": "p", "montant_eur": 0.1, "perte_max_pct": 0}],
                "decision": {"actif": "X", "panier": "p", "montant_eur": 0.05, "perte_max_pct": 0},
                "budget": {"plafond_journalier_eur": 1, "depense_jour_eur": 0, "cout_decision_eur": 0}}
    assert vf.prouver_invariant_risque_z3(scenario)["verdict"] == vf.PROUVE_SUR


@pytest.mark.parametrize("mutation", [
    {"capital_eur": 0}, {"capital_eur": float("nan")}, {"capital_eur": float("inf")},
    {"decision": {"montant_eur": -1}}, {"decision": {"perte_max_pct": 1.5}}, {"decision": {"actif": "A; DROP"}},
    {"budget": {"depense_jour_eur": -5}}, {"inconnu": 1},
])
def test_scenario_invalide_rejete(mutation):
    with pytest.raises(ValueError):
        vf.prouver_invariant_risque_z3(_scenario(**mutation))


# --------------------------------------------------------------------------- 3. contrôle pré-exécution

def test_role_formel_et_alias():
    assert vf.role_formel(["public"]) == "invite"
    assert vf.role_formel(["assistant"]) == "commercial"
    assert vf.role_formel(["dpo"]) == "auditeur_ai_act"
    assert vf.role_formel(["inconnu"]) == "invite" and vf.role_formel([]) == "invite"
    assert vf.role_formel(["invite", "admin", "commercial"]) == "admin"


def test_action_autorisee_prouvee_et_tracee(tmp_path):
    from outils import conformite_ai_act as ca

    chemin = tmp_path / "audit.db"
    r = vf.verifier_action_critique_formellement("synchroniser_crm_securise", {"demande": {}}, _ident(),
                                                 chemin_audit=chemin)
    assert r["verdict"] == vf.PROUVE_SUR and isinstance(r["audit_id"], int)
    cert = r["certificat"]
    assert cert["rapport"]["requete"] == {"role_formel": "commercial", "sensibilite": "interne",
                                          "operation": "ecriture", "meme_locataire": True,
                                          "acces_dans_modele": True}
    assert cert["rapport"]["politique"]["verdict"] == vf.PROUVE_SUR
    evts = ca.lister_evenements_audit("pme-a", 10, chemin)
    assert evts[0]["outil_invoque"] == "verifier_action_critique_formellement:synchroniser_crm_securise"
    assert evts[0]["niveau_risque_ai_act"] == "minimal"
    assert f"z3:{cert['empreinte_certificat'][:16]}" in json.dumps(evts[0])
    assert ca.verifier_integrite_chaine_audit(chemin)["valide"] is True


def test_action_hors_habilitation_refusee():
    r = vf.verifier_action_critique_formellement("interroger_crm_lecture", {"sql": "SELECT 1"}, _ident(),
                                                 tracer=False)
    assert r["verdict"] == vf.CONTRE_EXEMPLE
    assert r["certificat"]["rapport"]["requete"]["acces_dans_modele"] is False
    ok = vf.verifier_action_critique_formellement("interroger_crm_lecture", {"sql": "SELECT 1"},
                                                  _ident(("analyste",)), tracer=False)
    assert ok["verdict"] == vf.PROUVE_SUR


def test_ressource_d_un_autre_locataire_refusee():
    r = vf.verifier_action_critique_formellement("proposer_creneau_rdv", {"locataire_id": "pme-b"},
                                                 _ident(("admin",)), tracer=False)
    assert r["verdict"] == vf.CONTRE_EXEMPLE
    assert r["certificat"]["rapport"]["requete"]["meme_locataire"] is False
    webhook = vf.verifier_action_critique_formellement("traiter_webhook_n8n", {"corps": "{}", "signature": "x"},
                                                       _ident(("automatisation",)), tracer=False)
    assert webhook["verdict"] == vf.PROUVE_SUR  # locataire porté par le corps signé HMAC (v1.23)


def test_politique_affaiblie_bloque_meme_une_requete_legitime():
    faible = _affaiblie(roles=["admin"], sensibilite_max="secret", inter_locataires=True)
    r = vf.verifier_action_critique_formellement("qualifier_prospect_pme", {}, _ident(), politique=faible,
                                                 tracer=False)
    assert r["verdict"] == vf.CONTRE_EXEMPLE
    assert r["certificat"]["rapport"]["politique"]["verdict"] == vf.CONTRE_EXEMPLE


def test_scenario_de_risque_attache_a_l_action():
    sain = vf.verifier_action_critique_formellement("qualifier_prospect_pme", {}, _ident(),
                                                    scenario_risque=_scenario(), tracer=False)
    assert sain["verdict"] == vf.PROUVE_SUR
    risque = vf.verifier_action_critique_formellement("qualifier_prospect_pme", {}, _ident(),
                                                      scenario_risque=_scenario(decision={"montant_eur": 9_000}),
                                                      tracer=False)
    assert risque["verdict"] == vf.CONTRE_EXEMPLE
    assert [v["nom"] for v in risque["certificat"]["rapport"]["risque"]["violations"]] == [
        "exposition_panier_correle_max_25pct"]
    invalide = vf.verifier_action_critique_formellement("qualifier_prospect_pme", {}, _ident(),
                                                        scenario_risque={"capital_eur": -1}, tracer=False)
    assert invalide["verdict"] == vf.CONTRE_EXEMPLE and "scénario" in invalide["certificat"]["rapport"]["motif"]


def test_action_hors_perimetre_et_echec_ferme(monkeypatch):
    assert vf.verifier_action_critique_formellement("action_x", {}, _ident(), tracer=False)["verdict"] == \
        vf.NON_APPLICABLE
    monkeypatch.setattr(vf, "Z3_DISPONIBLE", False)
    r = vf.verifier_action_critique_formellement("qualifier_prospect_pme", {}, _ident(), tracer=False)
    assert r["verdict"] == vf.INDETERMINE and r["certificat"]["rapport"]["motif"] == "RuntimeError"


# --------------------------------------------------------------------------- latence et concurrence

def _mediane_ms(fonction, n=25) -> float:
    fonction()  # échauffement : contexte Z3 du fil, preuve de la politique en cache
    mesures = []
    for _ in range(n):
        debut = time.perf_counter()
        fonction()
        mesures.append((time.perf_counter() - debut) * 1000)
    return statistics.median(mesures)


def test_latence_controle_pre_execution_sous_15_ms():
    ident = _ident()
    mediane = _mediane_ms(lambda: vf.verifier_action_critique_formellement(
        "synchroniser_crm_securise", {}, ident, tracer=False))
    assert mediane < vf.BUDGET_LATENCE_MS, mediane
    r = vf.verifier_action_critique_formellement("synchroniser_crm_securise", {}, ident, tracer=False)
    assert "dans_budget_latence" in r["certificat"]


def test_latence_preuves_completes():
    assert _mediane_ms(vf.prouver_invariant_rbac_z3) < 50
    assert _mediane_ms(lambda: vf.prouver_invariant_risque_z3(_scenario())) < 50


def test_preuves_concurrentes_entre_fils():
    resultats, erreurs = [], []

    def travail():
        try:
            for _ in range(5):
                resultats.append(vf.prouver_invariant_rbac_z3()["verdict"])
                resultats.append(vf.prouver_invariant_risque_z3(_scenario())["verdict"])
        except Exception as erreur:  # pragma: no cover - diagnostic
            erreurs.append(erreur)

    fils = [threading.Thread(target=travail) for _ in range(4)]
    for f in fils:
        f.start()
    for f in fils:
        f.join()
    assert not erreurs and resultats == [vf.PROUVE_SUR] * 40


# --------------------------------------------------------------------------- outils MCP

def _appel(serveur_mcp, cible, roles=("auditeur_ai_act",), jeton=None, **kwargs):
    identite = _ident(roles)
    jeton = signer_identite(identite, CLE) if jeton is None else jeton
    return serveur_mcp.verifier_invariants_formels(cible, "u-z3", jeton, locataire_id="pme-a", roles=list(roles),
                                                   **kwargs)


def test_outil_mcp_verifier_invariants_formels(tmp_path, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from outils import conformite_ai_act as ca

    monkeypatch.delenv("VERIFICATION_FORMELLE_CLE_SECRETE", raising=False)
    monkeypatch.delenv("AUTOMATISATION_CLE_SECRETE", raising=False)
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(tmp_path / "audit.db"))
    assert _appel(serveur_mcp, "rbac")["motif"] == "cle_non_configuree"
    monkeypatch.setenv("VERIFICATION_FORMELLE_CLE_SECRETE", CLE)

    assert _appel(serveur_mcp, "rbac", jeton="0" * 64)["motif"] == "jeton_invalide"
    assert _appel(serveur_mcp, "rbac", roles=("commercial",))["motif"] == "role_non_autorise"
    assert _appel(serveur_mcp, "smt_libre")["motif"] == "cible_inconnue"
    assert _appel(serveur_mcp, "risque", scenario={"capital_eur": -1})["statut"] == "invalide"
    with pytest.raises(serveur_mcp.ToolError):
        serveur_mcp.verifier_invariants_formels("rbac", "u-z3", "x", niveau_habilitation=-1)

    ok = _appel(serveur_mcp, "rbac")
    assert ok["statut"] == "ok" and ok["verdict"] == vf.PROUVE_SUR and isinstance(ok["audit_id"], int)
    faible = _appel(serveur_mcp, "rbac", roles=("admin",), exporter_smtlib=True,
                    politique=_affaiblie(roles=["commercial"], sensibilite_max="interne", inter_locataires=True))
    assert faible["verdict"] == vf.CONTRE_EXEMPLE and len(faible["smtlib"]) == 3
    risque = _appel(serveur_mcp, "risque", roles=("analyste",), scenario=_scenario(budget={"depense_jour_eur": 49}))
    assert risque["verdict"] == vf.CONTRE_EXEMPLE
    assert _invariant(risque, "plafond_budget_finops_journalier")["verdict"] == vf.CONTRE_EXEMPLE

    par_outil = {e["outil_invoque"] for e in ca.lister_evenements_audit("pme-a", 50)}
    assert {"verifier_invariants_formels:rbac", "verifier_invariants_formels:risque",
            "verifier_invariants_formels"} <= par_outil
    assert ca.verifier_integrite_chaine_audit()["valide"] is True


DEMANDE = {"canal": "formulaire", "nom": "Jeanne Test", "entreprise": "Atelier Test",
           "email": "jeanne.test@example.org", "budget_eur": 3000,
           "message": "Bonjour, nous voulons automatiser nos relances, c'est urgent : pouvez-vous m'envoyer un devis "
                      "cette semaine ? Budget autour de 3000 euros."}


def test_outil_mcp_action_metier_passe_par_la_preuve(tmp_path, monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    from automatisation_metier_securisee import GardienActionMetier
    from mycelium import ReseauMycelium
    from outils import conformite_ai_act as ca

    monkeypatch.setenv("AUTOMATISATION_CLE_SECRETE", CLE)
    monkeypatch.setenv("N8N_WEBHOOK_SECRET", "secret-webhook-de-test-0123456789")
    for variable in ("AUDIT_METIER_CHEMIN", "AUTOMATISATION_CRM", "AUTOMATISATION_AGENDA"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv(ca.VARIABLE_CHEMIN, str(tmp_path / "audit.db"))
    monkeypatch.setattr(serveur_mcp, "_automatisation_metier", None)
    monkeypatch.setattr(serveur_mcp, "_mycelium", ReseauMycelium(chemin=False))
    jeton = GardienActionMetier(CLE).emettre_jeton(_ident())

    def appel(action, parametres):
        return serveur_mcp.executer_action_metier_securisee(action, parametres, "u-z3", jeton,
                                                            locataire_id="pme-a", roles=["commercial"])

    ok = appel("qualifier_prospect_pme", {**DEMANDE, "scenario_risque": _scenario()})
    assert ok["statut"] == "ok" and ok["verification_formelle"]["verdict"] == vf.PROUVE_SUR

    refus = appel("qualifier_prospect_pme", {**DEMANDE, "scenario_risque": _scenario(decision={"montant_eur": 9_000})})
    assert refus["statut"] == "refuse" and refus["motif"] == "verification_formelle"
    assert refus["verification_formelle"]["risque"]["violations"][0]["nom"] == "exposition_panier_correle_max_25pct"

    hors_modele = appel("interroger_crm_lecture", {"sql": "SELECT nom FROM contacts"})
    assert hors_modele["motif"] == "verification_formelle"
    assert hors_modele["verification_formelle"]["requete"]["acces_dans_modele"] is False

    evenements = ca.lister_evenements_audit("pme-a", 50)  # une ligne par décision, certificat Z3 cité
    assert len(evenements) == 3
    assert {e["outil_invoque"] for e in evenements} == {"executer_action_metier_securisee:qualifier_prospect_pme",
                                                        "executer_action_metier_securisee:interroger_crm_lecture"}
    attendu = f"z3:{ok['verification_formelle']['empreinte_certificat'][:16]}"
    assert any(attendu in e["sources_citees"] for e in evenements)
    assert all(any(s.startswith("z3:") for s in e["sources_citees"]) for e in evenements)
    assert ca.verifier_integrite_chaine_audit()["valide"] is True
    assert b"jeanne.test@example.org" not in (tmp_path / "audit.db").read_bytes()
