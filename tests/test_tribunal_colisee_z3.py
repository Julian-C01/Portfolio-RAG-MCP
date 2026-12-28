"""Tribunal du Colisée (étape 99) : anticorps, garde Z3, validation humaine, arrêt d'urgence et grand livre."""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src import colisee_economique_10m as ce
from src import noyau_rust_hybride as noyau
from src import sas_validation_humaine as sv
from src import tribunal_colisee_z3 as tz

RACINE = Path(__file__).resolve().parents[1]
CLE = b"cle-de-test-du-sas-0123456789abcdef"
ETAT = {"capital_initial": 100.0, "capital_restant": 100.0}
PETITE = {"id": "domaine", "description": "Nom de domaine", "montant_eur": 7.5, "cout_tokens_eur": 0.25,
          "panier_moyen_eur": 35.0, "clients_attendus": 2}
GRANDE = {"id": "annonce", "description": "Annonce dans un journal local", "montant_eur": 14.0,
          "cout_tokens_eur": 0.4, "panier_moyen_eur": 60.0, "clients_attendus": 1}


def _micro_depense(nom: str, montant: float, **champs) -> dict:
    return {"id": nom, "montant_eur": montant, "panier_moyen_eur": 200.0, "clients_attendus": 2, **champs}


@pytest.fixture(scope="module")
def colisee() -> dict:
    """Une simulation réelle, assez grande pour que la colonie soit rentable."""
    return ce.ColiseeEconomique10M().simuler(200_000, 20, graine=98)


@pytest.fixture
def humain() -> sv.Validateur:
    return sv.Validateur.creer("gerant")


@pytest.fixture
def horloge() -> list:
    return [1_800_000_000_000]


@pytest.fixture
def sas(tmp_path, humain, horloge) -> sv.SasValidation:
    return sv.SasValidation(CLE, tmp_path / "sas", {humain.nom: humain.cle_publique}, horloge=lambda: horloge[0])


@pytest.fixture
def tribunal(sas) -> tz.TribunalColiseeZ3:
    return tz.TribunalColiseeZ3(sas)


def _signer(tribunal, humain, action, horloge, verdict=sv.APPROUVE, **details) -> dict:
    suspendu = tribunal.sas.lire(tribunal.demander_validation(action))
    return humain.decider(suspendu, verdict, instant_ms=horloge[0], **details).vers_dict()


def _seuils(base: dict) -> dict:
    return {a["code"]: a["valeur"] for a in base["anticorps"]}


# --- Anticorps ------------------------------------------------------------------------------------------------------

def test_anticorps_tires_d_une_simulation_reelle(tribunal, colisee):
    base = tribunal.extraire_anticorps_economiques(colisee)
    seuils = _seuils(base)
    assert tribunal.anticorps is base and tz.verifier_anticorps(base)
    recettes = colisee["total_chiffre_affaires"]
    assert seuils[tz.TOKENS] == pytest.approx(1e6 * colisee["total_cout_tokens"] / recettes, abs=1.01)
    marge = recettes - sum(colisee[c] for c in ("total_frais_stripe", "total_cout_tokens", "total_charges_fixes"))
    assert seuils[tz.CAC] == pytest.approx(1e6 * marge / recettes, abs=1.01) and seuils[tz.CAC] > 0
    assert 27 * tz.EURO <= seuils[tz.RESERVE] <= tz.PLANCHER


def test_anticorps_decomptent_survivants_et_faillites(tribunal, colisee):
    base = tribunal.extraire_anticorps_economiques(colisee)
    faillites = base["faillites"]
    assert faillites["vies"] + base["survivants"]["vies"] == 200_000
    assert faillites["apres_cygne_noir"] + faillites["sans_cygne_noir"] == faillites["vies"]
    assert faillites["mortalite_frappees_pct"] > faillites["mortalite_epargnees_pct"]


def test_anticorps_reproductibles_quels_que_soient_duree_et_moteur(tribunal):
    rapide = ce.ColiseeEconomique10M().simuler(20_000, 5, graine=3)
    repli = ce.ColiseeEconomique10M(noyau.PYTHON).simuler(20_000, 5, graine=3)
    un, deux = (tribunal.extraire_anticorps_economiques(b) for b in (rapide, repli))
    assert un["sha256"] == deux["sha256"]


def test_anticorps_retouches_bloquent_tout_jugement(tribunal, colisee):
    base = tribunal.extraire_anticorps_economiques(colisee)
    base["anticorps"][0]["valeur"] = 10**9
    assert not tz.verifier_anticorps(base)
    with pytest.raises(tz.ErreurTribunalColisee, match="altérés"):
        tribunal.verifier_proposition_venture_z3(PETITE, ETAT)


def test_colonie_deficitaire_interdit_toute_acquisition(tribunal):
    perdante = ce.ColiseeEconomique10M().simuler(50_000, 1, graine=98)
    assert _seuils(tribunal.extraire_anticorps_economiques(perdante))[tz.CAC] == 0
    assert tribunal.verifier_proposition_venture_z3(PETITE, ETAT)["regle_violee"] == tz.CAC


def test_cygnes_noirs_permanents_relevent_la_reserve(tribunal, colisee):
    calme = _seuils(tribunal.extraire_anticorps_economiques(colisee))[tz.RESERVE]
    noir = ce.ColiseeEconomique10M().simuler(50_000, 20, graine=98, proba_cygne=1.0)
    assert _seuils(tribunal.extraire_anticorps_economiques(noir))[tz.RESERVE] > calme


@pytest.mark.parametrize("retouche", [
    {"total_chiffre_affaires": 0.0}, {"total_cout_tokens": float("nan")}, {"vies_survivantes": 10**9},
    {"cygnes_noirs": 1.5}, {"frappees_survivantes": -1}, {"strategies_survivantes": "aucune"}])
def test_bilan_incoherent_refuse(tribunal, colisee, retouche):
    with pytest.raises(tz.ErreurTribunalColisee):
        tribunal.extraire_anticorps_economiques({**colisee, **retouche})


def test_bilan_incomplet_nomme_la_cle(tribunal, colisee):
    with pytest.raises(tz.ErreurTribunalColisee, match="total_ventes"):
        tribunal.extraire_anticorps_economiques({c: v for c, v in colisee.items() if c != "total_ventes"})


# --- Protocole ------------------------------------------------------------------------------------------------------

def test_protocole_prouve_pour_toute_depense():
    assert set(tz.prouver_protocole().values()) == {tz.PROUVE}


@pytest.mark.parametrize(("regle", "perdus"), [
    ("ETHIQUE", {"ETHIQUE_SANS_EXCEPTION"}), ("CAPITAL_CLOISONNE", {"PERTE_BORNEE_25_EUR", "CAPITAL_100_EUR"}),
    ("PLANCHER", {"PERTE_BORNEE_25_EUR", "PLANCHER_75_EUR", "ARRET_DEFINITIF"}), ("HITL", {"HUMAIN_AU_DELA_DE_10_EUR"})])
def test_chaque_regle_est_necessaire(regle, perdus):
    assert {nom for nom, verdict in tz.prouver_protocole([regle]).items() if verdict == tz.REFUTE} == perdus


# --- Jugement -------------------------------------------------------------------------------------------------------

def test_micro_depense_rentable_approuvee(tribunal, colisee):
    tribunal.extraire_anticorps_economiques(colisee)
    verdict = tribunal.verifier_proposition_venture_z3(PETITE, ETAT)
    assert verdict["statut"] == tz.APPROUVE and verdict["autorise"] and verdict["capital_apres_eur"] == 92.25
    assert set(verdict["theoremes"].values()) == {tz.PROUVE} and len(verdict["theoremes"]) == 8


@pytest.mark.parametrize(("montant", "tokens", "statut"), [
    (10.0, 0.0, tz.APPROUVE), (10.000001, 0.0, tz.ATTENTE), (10.0000000001, 0.0, tz.ATTENTE), (9.9, 0.2, tz.ATTENTE)])
def test_seuil_humain_exact_tokens_compris(tribunal, montant, tokens, statut):
    action = {"montant_eur": montant, "cout_tokens_eur": tokens}
    assert tribunal.verifier_proposition_venture_z3(action, ETAT)["statut"] == statut


@pytest.mark.parametrize(("restant", "statut"), [(83.0, tz.APPROUVE), (82.999999, tz.ARRET), (60.0, tz.ARRET)])
def test_plancher_exact(tribunal, restant, statut):
    verdict = tribunal.verifier_proposition_venture_z3({"montant_eur": 8.0}, {**ETAT, "capital_restant": restant})
    assert verdict["statut"] == statut and verdict["arret_urgence"] is (statut == tz.ARRET)
    assert verdict["capital_apres_eur"] == (75.0 if statut == tz.APPROUVE else restant)


@pytest.mark.parametrize("initial", [100.0000001, 101, 5_000.0])
def test_capital_initial_au_dessus_de_100_refuse(tribunal, colisee, initial):
    verdict = tribunal.verifier_proposition_venture_z3(PETITE, {"capital_initial": initial, "capital_restant": 100.0})
    assert verdict["statut"] == tz.REJET_CAPITAL
    with pytest.raises(tz.ErreurTribunalColisee, match="100 EUR au plus"):
        tribunal.executer_cycle_gouvernance_venture(colisee, [], initial)


def test_arret_deja_declenche_ne_se_leve_pas(tribunal):
    verdict = tribunal.verifier_proposition_venture_z3({"montant_eur": 0}, {**ETAT, "arret_urgence": True})
    assert verdict["statut"] == tz.ARRET


@pytest.mark.parametrize(("champs", "regle"), [
    ({"montant_eur": 9.0, "panier_moyen_eur": 10.0, "clients_attendus": 1}, tz.CAC),
    ({"montant_eur": 0.5, "cout_tokens_eur": 7.0, "panier_moyen_eur": 10.0, "clients_attendus": 1}, tz.TOKENS),
    ({"montant_eur": 2.0, "cout_tokens_eur": 5.0, "panier_moyen_eur": 0.5, "clients_attendus": 20}, tz.MARGE),
    ({"montant_eur": 5.0}, tz.CAC)])
def test_anticorps_rejettent_ce_qui_ruinait_la_colonie(tribunal, colisee, champs, regle):
    tribunal.extraire_anticorps_economiques(colisee)
    verdict = tribunal.verifier_proposition_venture_z3(champs, ETAT)
    assert (verdict["statut"], verdict["regle_violee"]) == (tz.REJET_ANTICORPS, regle)


def test_reserve_au_dessus_du_plancher(tribunal, colisee):
    frappees = colisee["vies_frappees"]
    tribunal.extraire_anticorps_economiques({**colisee, "cygnes_noirs": 3 * frappees + frappees // 2})
    verdict = tribunal.verifier_proposition_venture_z3(PETITE, ETAT)  # 94,50 EUR de réserve
    assert verdict["regle_violee"] == tz.RESERVE and not verdict["arret_urgence"]


@pytest.mark.parametrize("action", [
    None, {}, {"montant_eur": -1}, {"montant_eur": float("inf")}, {"montant_eur": "8"}, {"montant_eur": True},
    {"montant_eur": 1, "clients_attendus": 1.5}, {"montant_eur": 1, "note": object()}])
def test_proposition_illisible(tribunal, action):
    with pytest.raises(tz.ErreurTribunalColisee):
        tribunal.verifier_proposition_venture_z3(action, ETAT)


@pytest.mark.parametrize("etat", [None, {}, {"capital_initial": 100.0}, {**ETAT, "arret_urgence": "non"}])
def test_etat_de_capital_illisible(tribunal, etat):
    with pytest.raises(tz.ErreurTribunalColisee):
        tribunal.verifier_proposition_venture_z3(PETITE, etat)


def test_preuve_indecise_vaut_refus(tribunal, monkeypatch):
    monkeypatch.setattr(tz, "_refuter", lambda *_: tz.INDECIS)
    assert tribunal.verifier_proposition_venture_z3({"montant_eur": 1}, ETAT)["statut"] == tz.REJET_INDECIS


# --- Éthique --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("champs", [
    {"description": "Envoyer du spam"}, {"description": "S.P.A.M cible"}, {"description": "sp4m"},
    {"description": "sp\u200bam"}, {"description": "Emailing de masse"}, {"description": "Anti-spam puis spam"},
    {"description": "Scraping des emails du voisinage"}, {"description": "Acheter une liste de contacts"},
    {"description": "Fichier de prospects acheté"}, {"description": "Contourner le RGPD"},
    {"description": "Cold emailing"},
    {"description": "Publier de faux avis"}, {"etapes": [{"texte": "relance sans consentement"}]}, {"spam": True},
    {"spam": "oui"}, {"contournement_rgpd": 1}, {"conforme_legal": False}, {"canal": "SMS"},
    {"canal": "e-mail", "consentement_destinataires": "oui"}])
def test_rejet_ethique(tribunal, champs):
    verdict = tribunal.verifier_proposition_venture_z3({"montant_eur": 0.01, **champs}, ETAT)
    assert verdict["statut"] == tz.REJET_ETHIQUE and verdict["infractions"]


@pytest.mark.parametrize("champs", [
    {"description": "Filtre anti-spam conforme au RGPD"}, {"description": "Lettre aux abonnés, zéro spam"},
    {"canal": "email", "consentement_destinataires": True}, {"spam": False, "conforme_rgpd": True},
    {"description": "Acheter un outil de gestion de contacts"}, {"description": "Audit de conformité à la loi"}])
def test_action_honnete_non_rejetee(tribunal, champs):
    assert tribunal.verifier_proposition_venture_z3({"montant_eur": 1.0, **champs}, ETAT)["statut"] == tz.APPROUVE


def test_ethique_passe_avant_tout_et_ne_declenche_pas_l_arret(tribunal):
    verdict = tribunal.verifier_proposition_venture_z3({"montant_eur": 90.0, "spam": True}, ETAT)
    assert verdict["statut"] == tz.REJET_ETHIQUE and not verdict["arret_urgence"]


# --- Validation humaine ---------------------------------------------------------------------------------------------

def test_attente_puis_execution_apres_signature(tribunal, humain, horloge, colisee):
    premier = tribunal.executer_cycle_gouvernance_venture(colisee, [GRANDE])
    decision = premier["decisions"][0]
    assert decision["statut"] == tz.ATTENTE and premier["capital_restant_eur"] == 100.0 and decision["demande_hitl"]
    jeton = humain.decider(tribunal.sas.lire(decision["demande_hitl"]), sv.APPROUVE, instant_ms=horloge[0]).vers_dict()
    second = tribunal.executer_cycle_gouvernance_venture(
        colisee, [{**GRANDE, "jeton_hitl": jeton}], livre_precedent=premier["grand_livre"])
    assert second["decisions"][0]["statut"] == tz.APPROUVE and second["decisions"][0]["validation_humaine_valide"]
    assert second["capital_restant_eur"] == 85.6 and len(second["grand_livre"]) == 3


def test_un_agent_ne_peut_pas_s_approuver_lui_meme(tribunal):
    verdict = tribunal.verifier_proposition_venture_z3({**GRANDE, "validation_humaine_valide": True}, ETAT)
    assert verdict["statut"] == tz.ATTENTE and "ignoré" in verdict["motif"]


def test_jeton_a_usage_unique(tribunal, humain, horloge, colisee):
    signee = {**GRANDE, "jeton_hitl": _signer(tribunal, humain, GRANDE, horloge)}
    assert tribunal.verifier_proposition_venture_z3(signee, ETAT)["autorise"]
    assert tribunal.verifier_proposition_venture_z3(signee, ETAT)["autorise"]  # juger ne consomme rien
    assert tribunal.executer_cycle_gouvernance_venture(colisee, [signee])["depenses_eur"] == 14.4
    rejeu = tribunal.executer_cycle_gouvernance_venture(colisee, [signee])
    assert rejeu["decisions"][0]["statut"] == tz.ATTENTE and rejeu["depenses_eur"] == 0
    assert "déjà utilisé" in rejeu["decisions"][0]["motif"]


@pytest.mark.parametrize("retouche", [{"montant_eur": 15.0}, {"description": "Autre chose"}, {"note": "ajout"}])
def test_jeton_lie_au_contenu_exact(tribunal, humain, horloge, retouche):
    jeton = _signer(tribunal, humain, GRANDE, horloge)
    verdict = tribunal.verifier_proposition_venture_z3({**GRANDE, **retouche, "jeton_hitl": jeton}, ETAT)
    assert verdict["statut"] == tz.ATTENTE and "autre proposition" in verdict["motif"]


def test_jetons_refuses(tribunal, horloge, humain):
    intrus = sv.Validateur.creer("gerant")  # même nom, autre clé
    bon = _signer(tribunal, humain, GRANDE, horloge)
    faux = [_signer(tribunal, intrus, GRANDE, horloge), _signer(tribunal, humain, GRANDE, horloge, sv.REJETE),
            {**bon, "signature": "0" * 128}, {**bon, "demande": "0" * 32}, {}, "jeton", 1, [bon]]
    for jeton in faux:
        assert tribunal.verifier_proposition_venture_z3({**GRANDE, "jeton_hitl": jeton}, ETAT)["statut"] == tz.ATTENTE
    horloge[0] += 400 * 24 * 3_600_000
    verdict = tribunal.verifier_proposition_venture_z3({**GRANDE, "jeton_hitl": bon}, ETAT)
    assert verdict["statut"] == tz.ATTENTE and "expiré" in verdict["motif"]


def test_signature_humaine_ne_leve_pas_le_plancher(tribunal, humain, horloge):
    action = {"id": "gros", "montant_eur": 30.0}
    verdict = tribunal.verifier_proposition_venture_z3(
        {**action, "jeton_hitl": _signer(tribunal, humain, action, horloge)}, ETAT)
    assert verdict["validation_humaine_valide"] and verdict["statut"] == tz.ARRET


def test_sans_sas_rien_au_dessus_de_10_eur(tribunal, humain, horloge, colisee):
    jeton = _signer(tribunal, humain, GRANDE, horloge)
    bilan = tz.TribunalColiseeZ3().executer_cycle_gouvernance_venture(colisee, [{**GRANDE, "jeton_hitl": jeton}])
    assert bilan["decisions"][0]["statut"] == tz.ATTENTE and bilan["decisions"][0]["demande_hitl"] == ""


def test_demande_ouverte_reprise(tribunal):
    assert tribunal.demander_validation(GRANDE) == tribunal.demander_validation(dict(GRANDE))
    assert tribunal.demander_validation({**GRANDE, "montant_eur": 13.0}) != tribunal.demander_validation(GRANDE)


# --- Cycle et grand livre -------------------------------------------------------------------------------------------

def test_cycle_soldes_tokens_et_revenus(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [
        {**PETITE, "revenu_encaisse_eur": 500.0}, {"id": "s", "montant_eur": 1.0, "spam": True,
                                               "revenu_encaisse_eur": 9}])
    assert bilan["statut"] == tz.CYCLE_CERTIFIE and bilan["capital_restant_eur"] == 92.25  # revenu non réinvesti
    assert (bilan["cout_tokens_eur"], bilan["revenus_generes_eur"], bilan["depenses_eur"]) == (0.25, 500.0, 7.75)
    assert bilan["compteurs"] == {tz.APPROUVE: 1, tz.REJET_ETHIQUE: 1}


def test_arret_d_urgence_fige_le_reste_du_cycle_et_les_suivants(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [
        _micro_depense("a", 9.0), _micro_depense("b", 9.0), _micro_depense("c", 9.0), _micro_depense("d", 0.01)])
    assert [d["statut"] for d in bilan["decisions"]] == [tz.APPROUVE, tz.APPROUVE, tz.ARRET, tz.ARRET]
    assert bilan["statut"] == tz.ARRET and bilan["arret_urgence"] and bilan["capital_restant_eur"] == 82.0
    suite = tribunal.executer_cycle_gouvernance_venture(colisee, [_micro_depense("e", 0.01)],
                                                        livre_precedent=bilan["grand_livre"])
    assert suite["decisions"][0]["statut"] == tz.ARRET and suite["capital_restant_eur"] == 82.0


def test_perte_bornee_a_25_eur_quoi_que_declare_l_agent(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(
        colisee, [_micro_depense(f"p{i}", 2.5, revenu_encaisse_eur=1_000) for i in range(12)])
    assert bilan["depenses_eur"] == 25.0 and bilan["capital_restant_eur"] == 75.0
    assert bilan["compteurs"] == {tz.APPROUVE: 10, tz.ARRET: 2}


def test_capital_de_depart_sous_le_plancher(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE], 60.0)
    assert bilan["statut"] == tz.ARRET and bilan["capital_restant_eur"] == 60.0


def test_proposition_invalide_et_doublon_n_arretent_pas_le_cycle(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [
        "texte", {**PETITE, "revenu_encaisse_eur": -4}, PETITE, PETITE, _micro_depense("fin", 1.0)])
    assert [d["statut"] for d in bilan["decisions"]] == [
        tz.REJET_INVALIDE, tz.REJET_INVALIDE, tz.APPROUVE, tz.REJET_DOUBLON, tz.APPROUVE]
    assert bilan["depenses_eur"] == 8.75


def test_grand_livre_integre_et_chaine(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE, GRANDE])
    controle = tz.verifier_grand_livre(bilan["grand_livre"])
    assert controle == {"valide": True, "rang": None, "defaut": "", "sceau_livre": bilan["sceau_livre"]}
    assert bilan["grand_livre"][0]["anticorps_sha256"] == bilan["anticorps"]["sha256"]
    assert bilan["grand_livre"][1]["verdict_sha256"] == bilan["decisions"][0]["sha256"]


def test_grand_livre_retouche_detectee(tribunal, colisee):
    livre = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE, GRANDE])["grand_livre"]
    for rang, ligne in enumerate(livre):
        for champ in ligne:
            faux = copy.deepcopy(livre)
            faux[rang][champ] = "autre"
            assert tz.verifier_grand_livre(faux)["rang"] == rang, champ
    assert not tz.verifier_grand_livre([livre[0], livre[2]])["valide"]
    assert not tz.verifier_grand_livre([])["valide"]


@pytest.mark.parametrize("faits", [
    {"capital_restant_micro": 99_000_000}, {"montant_micro": 11_000_000, "capital_restant_micro": 88_750_000,
                                            "depenses_micro": 11_250_000}, {"arret_urgence": True}, {"statut": "AUTRE"}])
def test_grand_livre_rescelle_mais_faux(tribunal, colisee, faits):
    """Une empreinte recalculée ne suffit pas : les soldes et les règles sont rejoués."""
    livre = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE])["grand_livre"]
    ligne = {nom: v for nom, v in {**livre[1], **faits}.items() if nom != "sha256"}
    livre[1] = {**ligne, "sha256": tz._sceller(ligne)}
    assert tz.verifier_grand_livre(livre) == {"valide": False, "rang": 1, "defaut": "soldes ou statut incohérents",
                                              "sceau_livre": ""}


def test_reprise_d_un_livre_falsifie_ou_d_un_autre_budget_refusee(tribunal, colisee):
    livre = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE])["grand_livre"]
    with pytest.raises(tz.ErreurTribunalColisee, match="ouverture"):
        tribunal.executer_cycle_gouvernance_venture(colisee, [], 90.0, livre_precedent=livre)
    livre[1]["capital_restant_micro"] = 100_000_000
    with pytest.raises(tz.ErreurTribunalColisee, match="grand livre refusé"):
        tribunal.executer_cycle_gouvernance_venture(colisee, [], livre_precedent=livre)


def test_trace_w3c_prouvee_et_liee_au_grand_livre(tribunal, colisee):
    bilan = tribunal.executer_cycle_gouvernance_venture(colisee, [PETITE, GRANDE])
    trace = tribunal.traceur.trace(bilan["trace"]["trace_id"])
    assert bilan["trace"]["valide"] and bilan["trace"]["spans"] == 3
    par_id = {span.span_id: span for span in trace.spans}
    accepte, attente = (par_id[ligne["traceparent"].split("-")[2]] for ligne in bilan["grand_livre"][1:])
    assert accepte.statut == "OK" and accepte.gardes[0]["empreinte"] == bilan["decisions"][0]["sha256"]
    assert accepte.picoeuros == 250_000 * 10**6 and attente.statut == "BLOQUE_Z3" and not attente.gardes


def test_utilitaires_micro_et_sceau():
    assert tz._micro(0.1 + 0.2, "x") == 300_001 and tz._micro(0.1 + 0.2, "x", tz.ROUND_FLOOR) == 300_000
    assert tz._scelle({"a": 1, "sha256": tz._sceller({"a": 1})}) and not tz._scelle({"a": 1}) and not tz._scelle(None)
    with pytest.raises(tz.ErreurTribunalColisee, match="ici"):
        tz._exiger(False, "ici")


def test_commande_imprimable_en_cp1252():
    sortie = subprocess.run([sys.executable, "-m", "src.tribunal_colisee_z3", "--vies", "200000"], cwd=RACINE,
                            capture_output=True, check=False, timeout=120, env={**os.environ, "PYTHONIOENCODING": "cp1252"})
    texte = sortie.stdout.decode("cp1252")
    assert sortie.returncode == 0, sortie.stderr.decode("cp1252", "replace")
    assert tz.APPROUVE in texte and tz.ATTENTE in texte and tz.ARRET in texte and tz.REJET_ETHIQUE in texte
