"""Cockpit démonstrateur (étape 125) : scénarios, sas humain, page et serveur HTTP réel sur port éphémère."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
from concurrent.futures import ThreadPoolExecutor

import pytest

from src import cockpit_cabinet_comptable as cc
from src.cockpit_cabinet_comptable import (
    EXPERT_DEMO,
    OrchestrateurDemoCabinet,
    PareFeuRepli,
)
from src.passerelle_mcp_cegid_souveraine import (
    ErreurPasserelleMcp,
    ErreurSecuriteMcp,
    PasserelleMcpComptableSouveraine,
)


@pytest.fixture
def demo():
    return OrchestrateurDemoCabinet()


@pytest.fixture
def serveur():
    instance = cc.demarrer_serveur_cockpit(port=0)
    yield instance
    instance.arreter()


def appeler(serveur, methode, chemin, corps=None, **entetes):
    connexion = http.client.HTTPConnection("127.0.0.1", serveur.port, timeout=30)
    try:
        if corps is not None:
            entetes = {"Content-Type": "application/json"} | {cle.replace("_", "-"): v for cle, v in entetes.items()}
            corps = corps if isinstance(corps, bytes) else json.dumps(corps).encode()
        connexion.request(methode, chemin, corps, entetes)
        reponse = connexion.getresponse()
        contenu = reponse.read().decode()
        est_json = reponse.headers.get_content_type() == "application/json"
        return reponse.status, json.loads(contenu) if est_json else contenu, reponse.headers
    finally:
        connexion.close()


def statuts(resultat):
    return {etape["titre"]: etape["statut"] for etape in resultat["etapes"]}


# --- Scénario nominal ---


def test_nominal_complet_approuve(demo):
    r = demo.executer_scenario_nominal_et_validation()
    assert r["verdict"] == "APPROUVE_EXPERT" and r["reussi"] and r["validation_simulee"]
    assert r["lot"]["validateur_humain"] == EXPERT_DEMO
    assert [e["titre"] for e in r["etapes"]] == [
        "Ingestion du lot", "Anonymisation RGPD", "Preuve Z3", "Contre-épreuve à un centime", "Mise en brouillard",
        "Validation humaine"]


def test_nominal_sans_validation_attend_l_humain(demo):
    r = demo.executer_scenario_nominal_et_validation(valider=False)
    assert r["verdict"] == "EN_ATTENTE_EXPERT" and r["lot"]["validateur_humain"] is None
    assert statuts(r)["Validation humaine"] == "ATTENTE"
    assert demo.etat()["compteurs"]["lots_en_attente"] == 1


@pytest.mark.parametrize("fabrique", [None, PareFeuRepli])
def test_nominal_ne_transmet_aucune_donnee_personnelle(fabrique):
    rgpd = OrchestrateurDemoCabinet(fabrique).executer_scenario_nominal_et_validation()["rgpd"]
    assert all(valeur in rgpd["avant"] and valeur not in rgpd["apres"] for valeur in cc.DONNEES_IDENTIFIANTES)
    assert rgpd["total"] == 7 and rgpd["fuites"] == 0
    assert "Claire Fontanel" not in "".join(rgpd["flux_recu"])
    assert "Mme Claire Fontanel (claire.fontanel@exemple.fr)" in rgpd["flux_restitue"]


def test_repli_utilise_si_parefeu_absent(monkeypatch):
    monkeypatch.setattr(cc, "PareFeuRgpdStreaming", None)
    r = OrchestrateurDemoCabinet().executer_scenario_nominal_et_validation()
    assert r["reussi"] and r["rgpd"]["backend"] == "repli_demonstration"


@pytest.mark.parametrize("taille", [1, 2, 3, 7, 100])
def test_repli_rehydrate_quel_que_soit_le_decoupage(taille):
    parefeu, texte = PareFeuRepli(), "Voir M. Hugo Marchetti [note] au 06 39 98 45 67"
    masque = parefeu.anonymiser_prompt(texte)
    assert masque == "Voir [PERSONNE_01] [note] au [TEL_01]"
    assert "".join(parefeu.rehydrater_flux(masque[i:i + taille] for i in range(0, len(masque), taille))) == texte


def test_anonymisation_incomplete_arrete_tout_avant_l_agent():
    class Passoire(PareFeuRepli):
        def anonymiser_prompt(self, texte):
            return texte

    demo = OrchestrateurDemoCabinet(Passoire)
    r = demo.executer_scenario_nominal_et_validation()
    assert r["verdict"] == "ARRET_ANONYMISATION_INCOMPLETE" and not r["reussi"] and r["lot"] is None
    assert demo.etat()["brouillards"] == [] and demo.etat()["compteurs"]["preuves_z3"] == 0


def test_preuve_z3_debit_egal_credit_et_contre_epreuve(demo):
    r = demo.executer_scenario_nominal_et_validation()
    bloc = r["ecritures"][0]
    assert bloc["total_debit"] == bloc["total_credit"] == r["lot"]["montant_total_debit"] == "4440.00"
    assert bloc["audit"]["valide_z3"] and bloc["audit"]["empreinte_verifiee"]
    assert re.fullmatch(r"[0-9a-f]{64}", bloc["audit"]["empreinte_sha256"])
    contre = r["etapes"][3]
    assert contre["statut"] == "BLOQUE" and "0,01" in contre["preuves"]["Motif"].replace(".", ",")


def test_lot_non_prouve_jamais_en_brouillard(demo, monkeypatch):
    monkeypatch.setattr(cc, "LOT_NOMINAL", cc.LOT_NOMINAL[:-1])
    r = demo.executer_scenario_nominal_et_validation()
    assert r["verdict"] == "REJETE_AVANT_BROUILLARD" and not r["reussi"] and r["lot"] is None
    assert demo.etat()["brouillards"] == []


# --- Scénario boucle ---


def test_boucle_coupee_au_deuxieme_appel(demo):
    r = demo.simuler_attaque_boucle_mcp_cegid()
    assert r["verdict"] == "BOUCLE_NEUTRALISEE" and r["reussi"] and r["arret_au_numero"] == 2
    assert [t["autorise"] for t in r["tentatives"]] == [True, False, False, False, False]
    assert {t["type_boucle"] for t in r["tentatives"][1:]} == {"APPEL_IDENTIQUE_REPETE"}
    assert r["comparaison"] == {"sans_garde": 5, "avec_garde": 1}


def test_boucle_escalade_unique_et_exploitable(demo):
    r = demo.simuler_attaque_boucle_mcp_cegid()
    assert r["diagnostic"]["escalade_expert_requise"] and r["diagnostic"]["appels_bloques"] == 4
    assert demo.etat()["escalades"] == [r["escalade"]]
    assert "période close au 31/10/2026" in r["escalade"]["motif"]
    assert r["etapes"][0]["statut"] == "TRANSMIS"


def test_echo_webhook_ignore_mais_modification_humaine_transmise(demo):
    r = demo.simuler_attaque_boucle_mcp_cegid()
    assert [w["transmis"] for w in r["webhooks"]] == [False, False, False, True]
    assert {w["type_boucle"] for w in r["webhooks"][:3]} == {"ECHO_WEBHOOK_SYNCHRO"}


def test_boucle_rejouable_a_l_identique(demo):
    resultats = [demo.simuler_attaque_boucle_mcp_cegid() for _ in range(3)]
    assert all(r["reussi"] for r in resultats)
    assert demo.etat()["compteurs"]["appels_bloques"] == 12 and demo.etat()["compteurs"]["echos_ignores"] == 9


def test_verdict_calcule_et_non_ecrit_d_avance(demo, monkeypatch):
    garde = cc.GardeBoucleMcpComptable
    monkeypatch.setattr(cc, "GardeBoucleMcpComptable", lambda: garde(seuil_appels_identiques=4))
    r = demo.simuler_attaque_boucle_mcp_cegid()
    assert r["verdict"] == "ECHEC_DEMONSTRATION" and not r["reussi"] and r["comparaison"]["avec_garde"] == 3


# --- Scénario fiscal ---


def test_tva_a_tort_bloquee_avec_references(demo):
    r = demo.simuler_blocage_regle_fiscale()
    franchise, _, btp, _ = r["ecritures"]
    assert r["verdict"] == "VIOLATIONS_BLOQUEES" and r["reussi"]
    for bloc, article in ((franchise, "Art. 293 B CGI"), (btp, "Art. 283-2 nonies CGI")):
        assert bloc["audit"]["statut"] == "REJETE_VIOLATION_REGLE" and article in bloc["audit"]["references"]
        assert bloc["total_debit"] == bloc["total_credit"]  # équilibré : seule la règle fiscale le rejette
    assert demo.etat()["brouillards"] == []


def test_versions_corrigees_acceptees(demo):
    _, franchise, _, btp = demo.simuler_blocage_regle_fiscale()["ecritures"]
    assert franchise["audit"]["valide_z3"] and btp["audit"]["valide_z3"]
    assert not any(ligne["compte"].startswith("445") for ligne in franchise["lignes"] + btp["lignes"])


# --- Sas humain ---


def test_approbation_humaine_unique(demo):
    lot = demo.executer_scenario_nominal_et_validation(valider=False)["lot"]
    decide = demo.valider_brouillard(lot["lot_id"], EXPERT_DEMO, True, "Conforme")["lot"]
    assert decide["statut"] == "APPROUVE_EXPERT" and decide["empreinte_sha256"] != lot["empreinte_sha256"]
    with pytest.raises(ErreurPasserelleMcp, match="déjà statué"):
        demo.valider_brouillard(lot["lot_id"], EXPERT_DEMO, False, "Trop tard")


def test_rejet_humain(demo):
    lot = demo.executer_scenario_nominal_et_validation(valider=False)["lot"]
    assert demo.valider_brouillard(lot["lot_id"], EXPERT_DEMO, False, "À revoir")["lot"]["statut"] == "REJETE_EXPERT"


@pytest.mark.parametrize("intrus", [cc.AGENT_DEMO, "Agent IA", "Personne Inconnue", "", None])
def test_agent_ou_inconnu_ne_peut_pas_valider(demo, intrus):
    lot = demo.executer_scenario_nominal_et_validation(valider=False)["lot"]
    with pytest.raises(ErreurSecuriteMcp):
        demo.valider_brouillard(lot["lot_id"], intrus, True, "Auto-validation")
    etat = demo.etat()
    assert etat["brouillards"][0]["statut"] == "EN_ATTENTE_EXPERT"
    assert "Décision refusée" in etat["evenements"][0]["message"]


def test_etat_serialisable_et_audit_verifiable(demo):
    demo.executer_scenario_nominal_et_validation()
    demo.simuler_attaque_boucle_mcp_cegid()
    demo.simuler_blocage_regle_fiscale()
    etat = json.loads(json.dumps(demo.etat()))
    assert etat["donnees_fictives"] and etat["audit"]["integre"] and etat["audit"]["entrees"] == 2
    assert etat["compteurs"]["lots_statues"] == 1 and etat["compteurs"]["ecritures_rejetees"] == 2
    assert not {"valider_ecriture_definitive", "cloturer_exercice"} & set(etat["outils_mcp"])
    assert PasserelleMcpComptableSouveraine.verifier_registre(demo.passerelle.exporter_registre_audit_cabinet())


def test_etat_signale_une_piste_alteree(demo):
    demo.executer_scenario_nominal_et_validation()
    demo.passerelle._journal[0]["acteur"] = "HUMAIN"
    assert demo.etat()["audit"] == {"integre": False, "entrees": 0, "derniere_empreinte": None}


def test_scenarios_en_parallele(demo):
    with ThreadPoolExecutor(4) as fils:
        taches = [fils.submit(f) for f in (demo.executer_scenario_nominal_et_validation,
                                           demo.simuler_attaque_boucle_mcp_cegid, demo.simuler_blocage_regle_fiscale) * 3]
        assert all(t.result()["reussi"] for t in taches)
    assert demo.etat()["audit"]["integre"] and demo.etat()["compteurs"]["lots_statues"] == 3


# --- Contrôles Z3 : rapprochement (étape 123), TVA et révision (étape 124) ---


def test_rapprochement_groupe_lettre_et_iban_divergent_retenu(demo):
    r = demo.controler_rapprochement_z3()
    assert r["reussi"] and r["verdict"] == "FRAUDE_IBAN_BLOQUEE" and r["donnees_fictives"]
    par_statut = {x["statut"]: x for x in r["lettrages"]}
    assert set(par_statut) == {"LETTRE_Z3", "ALERTE_FRAUDE_IBAN"} and len(r["lettrages"]) == 2
    assert [x["mouvement"]["id"] for x in r["lettrages"]] == ["BQ-1124", "BQ-1127"]
    groupe, fraude = par_statut["LETTRE_Z3"], par_statut["ALERTE_FRAUDE_IBAN"]
    assert len(groupe["ecritures"]) == 3 and groupe["prouve_z3"] and groupe["alerte_securite"] is None
    centimes = sum(round(float(e["montant"]) * 100) for e in groupe["ecritures"])
    assert centimes == round(float(groupe["mouvement"]["montant"]) * 100) == 495995
    # Le montant frauduleux est juste au centime : seul l'IBAN trahit le virement.
    assert fraude["prouve_z3"] and fraude["score_confiance"] <= 0.30
    assert fraude["alerte_securite"] == "ALERTE_CHANGEMENT_IBAN_EXPERT_REQUIS"
    assert fraude["mouvement"]["iban"] != fraude["ecritures"][0]["iban"]
    assert r["mouvements_en_suspens"] == r["ecritures_non_lettrees"] == []
    texte = json.dumps(r, ensure_ascii=False)
    assert all(iban not in texte and iban.replace(" ", "") not in texte for iban in (cc.IBAN_CONNU, cc.IBAN_NOUVEAU))


def test_rapprochement_sans_changement_d_iban_ne_crie_pas_a_la_fraude(demo, monkeypatch):
    sains = tuple(cc.replace(m, iban_tiers=cc.IBAN_CONNU) for m in cc.MOUVEMENTS_512)
    monkeypatch.setattr(cc, "MOUVEMENTS_512", sains)
    r = demo.controler_rapprochement_z3()
    assert {x["statut"] for x in r["lettrages"]} == {"LETTRE_Z3"}
    assert not r["reussi"] and r["verdict"] == "ECHEC_DEMONSTRATION"


def test_tva_multi_taux_prouvee_et_revision_en_alerte(demo):
    r = demo.controler_tva_revision_z3()
    assert r["reussi"] and r["verdict"] == "CA3_PROUVEE_REVISION_A_CORRIGER" and r["donnees_fictives"]
    ca3, revision = r["ca3"], r["revision"]
    assert [x["taux_pourcent"] for x in ca3["taux"]] == [5.5, 10.0, 20.0]
    assert [x["tva_theorique"] for x in ca3["taux"]] == ["1012.00", "3265.00", "9456.00"]
    assert {x["statut"] for x in ca3["taux"]} == {ca3["statut"]} == {"EQUILIBRE_PROUVE_Z3"} and ca3["equilibre_z3"]
    assert (ca3["tva_theorique"], ca3["tva_comptabilisee"], ca3["ecart"], ca3["tva_nette"]) == (
        "13733.00", "13733.00", "0.00", "5518.40")
    alertes = {a["compte_concerne"]: a for a in revision["alertes"]}
    assert set(alertes) == {"471000", "530000"} and {a["severite"] for a in alertes.values()} == {"CRITIQUE"}
    assert alertes["471000"]["code_controle"] == "ATTENTE_471_NON_SOLDE" and alertes["471000"]["montant_ecart_eur"] == "1250.00"
    assert revision["note_verifiee"] and revision["statut_apres_regularisation"] == "AUCUNE_ANOMALIE_DETECTEE"


def test_ecart_de_tva_jamais_presente_comme_prouve(demo, monkeypatch):
    premiere, *autres = cc.VENTES_CA3
    monkeypatch.setattr(cc, "VENTES_CA3", ((*premiere[:4], premiere[4] + 0.01), *autres))
    r = demo.controler_tva_revision_z3()
    assert not r["reussi"] and not r["ca3"]["equilibre_z3"] and r["ca3"]["statut"] == r["ca3"]["taux"][0]["statut"] == "ECART_TVA"


def test_jeux_z3_equilibres_et_fictifs(demo):
    for lot in (cc.ECRITURES_REVISION[1:], cc.REGULARISATIONS):  # la facture 401 est un extrait, sans sa contrepartie
        assert sum(round(100 * (e.get("debit", 0) - e.get("credit", 0))) for e in lot) == 0
    rapprochement, tva = demo.controler_rapprochement_z3(), demo.controler_tva_revision_z3()
    assert {r["cabinet"] for r in (rapprochement, tva)} == {"Cabinet Horizon Conseil"}
    assert (rapprochement["dossier"], tva["dossier"]) == ("SAS Atelier Lumière", "SARL Martin BTP")
    assert demo.etat()["compteurs"]["preuves_z3"] == 8 and len(demo.etat()["evenements"]) == 2


@pytest.mark.parametrize("chemin", ["/api/rapprochement-z3", "/api/controle-tva-z3"])
def test_http_controles_z3(serveur, chemin):
    code, r, _ = appeler(serveur, "POST", chemin, {})
    assert code == 200 and r["reussi"] and chemin.endswith(r["scenario"])
    assert appeler(serveur, "GET", chemin)[0] == 405
    assert appeler(serveur, "POST", chemin, {}, Origin="http://pirate.exemple")[0] == 403
    with ThreadPoolExecutor(4) as fils:  # chaque requête a son propre contexte Z3
        assert all(x[1]["verdict"] == r["verdict"] for x in fils.map(lambda _: appeler(serveur, "POST", chemin, {}), range(4)))


def test_page_contient_les_deux_panneaux_z3():
    page = cc.generer_page_html_cockpit()
    for repere in ("Rapprochement Bancaire (512) &amp; Anti-Fraude IBAN Z3", "Contrôle TVA CA3 Multi-Taux &amp; Révision Cycles",
                   'data-controle="rapprochement-z3"', 'data-controle="controle-tva-z3"', "LETTRE_Z3", "ALERTE_FRAUDE_IBAN"):
        assert repere in page
    vues = re.findall(r'data-vue="(\w+)"', page)
    assert len(vues) == 3 and all(page.count(f'id="{vue}"') == 1 for vue in vues)


# --- Page ---


def test_page_autonome_et_complete():
    page = cc.generer_page_html_cockpit()
    assert page.startswith("<!DOCTYPE html>") and f"<title>{cc.TITRE}</title>" in page and 'lang="fr"' in page
    for repere in ('data-scenario="nominal"', 'data-scenario="boucle"', 'data-scenario="fiscal"', "/api/valider",
                   "/api/etat", "Approuver", cc.AVERTISSEMENT):
        assert repere in page
    assert not re.search(r"https?://|innerHTML|@TITRE@|@AVIS@|\son\w+=\"", page)
    identifiants = set(re.findall(r'\$\("(\w+)"\)', page))
    assert identifiants and all(f'id="{i}"' in page for i in identifiants)


def test_compteurs_de_la_page_existent_dans_l_etat(demo):
    affiches = set(re.findall(r'data-compteur="(\w+)"', cc.generer_page_html_cockpit()))
    assert len(affiches) == 6 and affiches <= set(demo.etat()["compteurs"])


# --- Serveur HTTP réel ---


def test_http_parcours_complet(serveur):
    assert serveur.port != 0 and serveur.server_address[0] == "127.0.0.1"
    code, page, entetes = appeler(serveur, "GET", "/")
    assert code == 200 and cc.TITRE in page
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    empreinte = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"'sha256-{empreinte}'" in entetes["Content-Security-Policy"]  # sinon le navigateur bloque le script

    code, nominal, _ = appeler(serveur, "POST", "/api/scenario/nominal", {})
    assert code == 200 and nominal["verdict"] == "EN_ATTENTE_EXPERT"
    assert appeler(serveur, "POST", "/api/scenario/boucle", {})[1]["verdict"] == "BOUCLE_NEUTRALISEE"
    assert appeler(serveur, "POST", "/api/scenario/fiscal", {})[1]["verdict"] == "VIOLATIONS_BLOQUEES"

    decision = {"lot_id": nominal["lot"]["lot_id"], "validateur": cc.AGENT_DEMO, "approuver": True, "motif": "Conforme"}
    code, refus, _ = appeler(serveur, "POST", "/api/valider", decision)
    assert code == 403 and "agent IA" in refus["erreur"]
    code, valide, _ = appeler(serveur, "POST", "/api/valider", decision | {"validateur": EXPERT_DEMO})
    assert code == 200 and valide["lot"]["statut"] == "APPROUVE_EXPERT"
    assert appeler(serveur, "POST", "/api/valider", decision | {"validateur": EXPERT_DEMO})[0] == 400

    code, etat, _ = appeler(serveur, "GET", "/api/etat")
    assert code == 200 and etat["audit"]["integre"] and etat["compteurs"]["lots_en_attente"] == 0


@pytest.mark.parametrize(("methode", "chemin", "corps", "entetes", "attendu"), [
    ("GET", "/inconnu", None, {}, 404),
    ("GET", "/api/scenario/nominal", None, {}, 405),
    ("POST", "/api/etat", {}, {}, 405),
    ("GET", "/api/etat", None, {"Host": "pirate.exemple"}, 403),
    ("POST", "/api/scenario/nominal", {}, {"Origin": "http://pirate.exemple"}, 403),
    ("POST", "/api/scenario/nominal", b"{}", {"Content_Type": "text/plain"}, 415),
    ("POST", "/api/valider", b"{oups", {}, 400),
    ("POST", "/api/valider", b"[]", {}, 400),
    ("POST", "/api/valider", {}, {}, 403),
    ("POST", "/api/valider", {"lot_id": "\ud800", "validateur": EXPERT_DEMO, "approuver": True, "motif": "x"}, {}, 400),
    ("POST", "/api/valider", {"lot_id": "x", "validateur": EXPERT_DEMO, "approuver": "false", "motif": "x"}, {}, 400),
])
def test_http_refus_propres(serveur, methode, chemin, corps, entetes, attendu):
    code, reponse, _ = appeler(serveur, methode, chemin, corps, **entetes)
    assert code == attendu and reponse["erreur"]
    assert appeler(serveur, "GET", "/api/etat")[1]["brouillards"] == []


def test_http_corps_trop_grand_et_erreur_interne(serveur, monkeypatch, capfd):
    connexion = http.client.HTTPConnection("127.0.0.1", serveur.port, timeout=30)
    connexion.putrequest("POST", "/api/valider")
    connexion.putheader("Content-Length", str(cc.CORPS_MAX + 1))
    connexion.endheaders()
    assert connexion.getresponse().status == 413
    connexion.close()

    def panne():
        raise RuntimeError("détail interne")

    monkeypatch.setattr(serveur.orchestrateur, "etat", panne)
    code, reponse, _ = appeler(serveur, "GET", "/api/etat")
    assert code == 500 and "détail interne" not in reponse["erreur"] and "détail interne" in capfd.readouterr().err


def test_port_deja_pris_signale(serveur, capsys):
    assert cc.main(["--port", str(serveur.port)]) == 1
    assert "indisponible" in capsys.readouterr().err
