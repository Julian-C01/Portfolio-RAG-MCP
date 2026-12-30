"""Garde-boucle MCP comptable (étape 120) : appels répétés, pagination, plafond, idempotence et échos webhook."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from src import garde_boucle_mcp_comptable as gb
from src.garde_boucle_mcp_comptable import GardeBoucleMcpComptable, TypeBoucleDetectee, empreinte_requete

RACINE = Path(__file__).resolve().parents[1]
ECRITURE = {"journal": "VE", "compte": "411000", "montant": 1200.5}


class Horloge:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def horloge():
    return Horloge()


@pytest.fixture
def garde(horloge):
    return GardeBoucleMcpComptable(fenetre_anti_echo_s=60, horloge=horloge)


# --- Appels d'outils ---

def test_mission_nominale_multi_etapes(garde):
    etapes = [("lire_balance", {"exercice": 2026}, None), ("lire_ecritures", {"journal": "VE"}, "p1"),
              ("lire_ecritures", {"journal": "VE"}, "p2"), ("creer_ecriture", ECRITURE, None),
              ("creer_ecriture", ECRITURE | {"montant": 80}, None)]
    decisions = [garde.enregistrer_et_verifier_appel("m", *etape) for etape in etapes]
    assert all(d.autorise and d.type_boucle is TypeBoucleDetectee.AUCUNE for d in decisions)
    assert all(d.compteur_tentatives == 1 and not d.escalade_expert_requise for d in decisions)
    rapport = garde.generer_rapport_diagnostic("m")
    assert (rapport["appels_autorises"], rapport["appels_restants"], rapport["appels_bloques"]) == (5, 7, 0)


def test_blocage_au_deuxieme_appel_identique(garde):
    assert garde.enregistrer_et_verifier_appel("m", "creer_ecriture", ECRITURE).autorise
    decision = garde.enregistrer_et_verifier_appel("m", "creer_ecriture", dict(reversed(ECRITURE.items())))
    assert not decision.autorise and decision.escalade_expert_requise
    assert decision.type_boucle is TypeBoucleDetectee.APPEL_IDENTIQUE_REPETE
    assert decision.compteur_tentatives == 2
    assert "expert-comptable" in decision.action_corrective


def test_appel_identique_reste_bloque_meme_intercale(garde):
    garde.enregistrer_et_verifier_appel("m", "a", {})
    garde.enregistrer_et_verifier_appel("m", "b", {})
    decisions = [garde.enregistrer_et_verifier_appel("m", "a", {}) for _ in range(3)]
    assert [d.compteur_tentatives for d in decisions] == [2, 3, 4]
    assert not any(d.autorise for d in decisions)


def test_seuil_configurable():
    garde = GardeBoucleMcpComptable(seuil_appels_identiques=3)
    assert [garde.enregistrer_et_verifier_appel("m", "a", {}).autorise for _ in range(4)] == [True, True, False, False]


def test_meme_arguments_autre_outil_autorise(garde):
    assert garde.enregistrer_et_verifier_appel("m", "lire_client", {"id": 1}).autorise
    assert garde.enregistrer_et_verifier_appel("m", "lire_fournisseur", {"id": 1}).autorise


# --- Pagination ---

def test_pagination_bloquee_sur_le_meme_curseur(garde):
    assert garde.enregistrer_et_verifier_appel("m", "lire", {"journal": "VE"}, "p1").autorise
    decision = garde.enregistrer_et_verifier_appel("m", "lire", {"journal": "VE"}, "p1")
    assert not decision.autorise and decision.type_boucle is TypeBoucleDetectee.PAGINATION_STAGNANTE
    assert "incomplet" in decision.action_corrective


def test_pagination_progressive_autorisee_depuis_la_premiere_page_sans_curseur(garde):
    curseurs = [None, "p2", "p3", "p4"]
    assert all(garde.enregistrer_et_verifier_appel("m", "lire", {"journal": "VE"}, c).autorise for c in curseurs)


def test_pagination_cyclique_bloquee(garde):
    decisions = [garde.enregistrer_et_verifier_appel("m", "lire", {}, c) for c in ("p1", "p2", "p1")]
    assert [d.type_boucle for d in decisions] == ["AUCUNE", "AUCUNE", "PAGINATION_STAGNANTE"]


def test_meme_curseur_sur_deux_lectures_differentes_autorise(garde):
    assert garde.enregistrer_et_verifier_appel("m", "lire", {"journal": "VE"}, "0").autorise
    assert garde.enregistrer_et_verifier_appel("m", "lire", {"journal": "AC"}, "0").autorise


# --- Plafond et isolation ---

def test_plafond_global_par_defaut(garde):
    decisions = [garde.enregistrer_et_verifier_appel("m", "lire", {"n": n}) for n in range(13)]
    assert all(d.autorise for d in decisions[:12])
    assert decisions[12].type_boucle is TypeBoucleDetectee.PLAFOND_APPELS_MISSION
    assert decisions[12].escalade_expert_requise and not decisions[12].autorise


def test_plafond_coupe_aussi_une_pagination_qui_progresse():
    garde = GardeBoucleMcpComptable(max_appels_mission=3)
    decisions = [garde.enregistrer_et_verifier_appel("m", "lire", {}, f"p{n}") for n in range(5)]
    assert [d.autorise for d in decisions] == [True, True, True, False, False]


def test_appel_bloque_ne_consomme_pas_le_plafond():
    garde = GardeBoucleMcpComptable(max_appels_mission=2)
    for _ in range(5):
        garde.enregistrer_et_verifier_appel("m", "a", {})
    assert garde.enregistrer_et_verifier_appel("m", "b", {}).autorise


def test_isolation_entre_deux_missions():
    garde = GardeBoucleMcpComptable(max_appels_mission=1)
    assert garde.enregistrer_et_verifier_appel("m1", "a", {}, "p1").autorise
    assert not garde.enregistrer_et_verifier_appel("m1", "a", {}, "p1").autorise
    assert not garde.enregistrer_et_verifier_appel("m1", "b", {}).autorise
    assert garde.enregistrer_et_verifier_appel("m2", "a", {}, "p1").autorise
    assert garde.generer_rapport_diagnostic("m2")["appels_bloques"] == 0


def test_boucle_longue_memoire_bornee(garde):
    for n in range(500):
        garde.enregistrer_et_verifier_appel("m", "lire", {"n": n})
    rapport = garde.generer_rapport_diagnostic("m")
    assert rapport["appels_bloques"] == 488
    assert len(rapport["derniers_blocages"]) == gb.MAX_BLOCAGES_DETAILLES
    assert len(garde._missions["m"].tentatives) == 12


def test_appels_simultanes_un_seul_passe(garde):
    with ThreadPoolExecutor(4) as pool:
        decisions = list(pool.map(lambda _: garde.enregistrer_et_verifier_appel("m", "creer", ECRITURE), range(40)))
    assert sum(d.autorise for d in decisions) == 1
    assert sorted(d.compteur_tentatives for d in decisions) == list(range(1, 41))


# --- Idempotence et webhooks ---

def test_echo_webhook_cegid_neutralise_apres_ecriture(garde):
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    decisions = [garde.filtrer_evenement_webhook("FAC-001", "h1") for _ in range(2)]  # livraison « au moins une fois »
    assert all(not d.autorise and d.type_boucle is TypeBoucleDetectee.ECHO_WEBHOOK_SYNCHRO for d in decisions)
    assert [d.compteur_tentatives for d in decisions] == [1, 2]
    assert not decisions[0].escalade_expert_requise and "Ignorer" in decisions[0].action_corrective


@pytest.mark.parametrize(("piece", "contenu"), [("FAC-001", "h2"), ("FAC-002", "h1")])
def test_evenement_externe_transmis(garde, piece, contenu):
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    decision = garde.filtrer_evenement_webhook(piece, contenu)
    assert decision.autorise and decision.type_boucle is TypeBoucleDetectee.AUCUNE


def test_fenetre_anti_echo_expire_puis_se_prolonge(garde, horloge):
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    horloge.t += 59
    assert not garde.filtrer_evenement_webhook("FAC-001", "h1").autorise
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    horloge.t += 59
    assert not garde.filtrer_evenement_webhook("FAC-001", "h1").autorise
    horloge.t += 1
    assert garde.filtrer_evenement_webhook("FAC-001", "h1").autorise
    assert garde._echos_attendus == {}


def test_echos_de_deux_ecritures_rapprochees_tous_neutralises(garde):
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    garde.enregistrer_mutation_sortante("FAC-001", "h2")
    assert not garde.filtrer_evenement_webhook("FAC-001", "h1").autorise
    assert not garde.filtrer_evenement_webhook("FAC-001", "h2").autorise


def test_cle_idempotence_stable_au_rejeu_et_distincte_sinon(garde, horloge):
    cle = garde.enregistrer_mutation_sortante("FAC-001", "h1")
    horloge.t += 3600
    assert garde.enregistrer_mutation_sortante("FAC-001", "h1") == cle and len(cle) == 64
    autres = {garde.enregistrer_mutation_sortante("FAC-002", "h1"), garde.enregistrer_mutation_sortante("FAC-001", "h2")}
    assert len(autres | {cle}) == 3


def test_retour_a_un_ancien_contenu_recoit_une_cle_neuve(garde):
    premiere = garde.enregistrer_mutation_sortante("FAC-001", "h1")
    garde.enregistrer_mutation_sortante("FAC-001", "h2")
    assert garde.enregistrer_mutation_sortante("FAC-001", "h1") != premiere


def test_modification_externe_renouvelle_la_cle_mais_pas_un_echo(garde):
    premiere = garde.enregistrer_mutation_sortante("FAC-001", "h1")
    garde.filtrer_evenement_webhook("FAC-001", "h1")
    assert garde.enregistrer_mutation_sortante("FAC-001", "h1") == premiere
    garde.filtrer_evenement_webhook("FAC-001", "saisie-humaine")
    assert garde.enregistrer_mutation_sortante("FAC-001", "h1") != premiere


# --- Empreintes ---

def test_empreinte_conforme_au_format_canonique():
    attendu = '["creer",{"compte":"411","montant":["nombre","12005e-1"]}]'
    assert empreinte_requete("creer", {"montant": 1200.50, "compte": "411"}) == hashlib.sha256(attendu.encode()).hexdigest()


def test_empreinte_stable_entre_processus():
    code = "from src.garde_boucle_mcp_comptable import empreinte_requete as e; print(e('a', {'x': 1, 'é': [2, None]}))"
    sorties = {subprocess.run([sys.executable, "-c", code], cwd=RACINE, capture_output=True, text=True, check=True,
                              env=os.environ | {"PYTHONHASHSEED": graine}).stdout.strip() for graine in ("1", "2")}
    assert sorties == {empreinte_requete("a", {"é": [2, None], "x": 1})}


@pytest.mark.parametrize(("a", "b"), [
    (100, 100.0), (100, Decimal("100.00")), (0.1, Decimal("0.10")), (0, -0.0), ((1, 2), [1, 2]), ("é", "e\u0301"),
    ({"a": 1, "b": 2}, {"b": 2, "a": 1})])
def test_empreintes_equivalentes(a, b):
    assert empreinte_requete("o", {"v": a}) == empreinte_requete("o", {"v": b})


@pytest.mark.parametrize(("a", "b"), [
    (100, "100"), (1, True), (0, None), (100, 1000), (100, -100), ([1, 2], [2, 1]), (1, ["nombre", "1e0"]),
    (date(2026, 1, 1), "2026-01-01"), (Decimal("1." + "0" * 40 + "1"), 1)])
def test_empreintes_distinctes(a, b):
    assert empreinte_requete("o", {"v": a}) != empreinte_requete("o", {"v": b})


# --- Rapport et entrées ---

def test_rapport_diagnostic_complet(garde):
    for _ in range(2):
        garde.enregistrer_et_verifier_appel("m", "creer_ecriture", ECRITURE)
        garde.enregistrer_et_verifier_appel("m", "lire_balance", {})
        garde.enregistrer_et_verifier_appel("m", "lire_ecritures", {}, "p1")
    garde.enregistrer_mutation_sortante("FAC-001", "h1")
    garde.filtrer_evenement_webhook("FAC-001", "h1")
    rapport = garde.generer_rapport_diagnostic("m")
    assert rapport["boucles_evitees"] == {"APPEL_IDENTIQUE_REPETE": 2, "PAGINATION_STAGNANTE": 1, "PLAFOND_APPELS_MISSION": 0}
    assert (rapport["appels_autorises"], rapport["appels_bloques"], rapport["ecritures_escaladees"]) == (3, 3, 1)
    assert rapport["escalade_expert_requise"] and rapport["echos_webhook_neutralises_toutes_missions"] == 1
    assert [b["outil"] for b in rapport["derniers_blocages"]] == ["creer_ecriture", "lire_balance", "lire_ecritures"]
    assert json.loads(json.dumps(rapport)) == rapport


def test_rapport_mission_inconnue_sans_effet_de_bord(garde):
    rapport = garde.generer_rapport_diagnostic("fantome")
    assert not rapport["mission_connue"] and rapport["appels_bloques"] == 0
    assert garde._missions == {}


@pytest.mark.parametrize(("outil", "attendu"), [
    ("creer_ecriture", True), ("createEntry", True), ("cegid.POST_piece", True), ("Créer-pièce", True),
    ("lire_ecritures", False), ("get_settings", False), ("lister_postes", False)])
def test_reconnaissance_des_ecritures(garde, outil, attendu):
    assert garde._est_ecriture(outil) is attendu


def test_outils_ecriture_explicites():
    garde = GardeBoucleMcpComptable(outils_ecriture=["ODA"])
    assert garde._est_ecriture("ODA") and not garde._est_ecriture("creer_ecriture")


@pytest.mark.parametrize(("appel", "erreur"), [
    (lambda g: g.enregistrer_et_verifier_appel("", "a", {}), ValueError),
    (lambda g: g.enregistrer_et_verifier_appel("m", " ", {}), ValueError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", ["x"]), TypeError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", {1: "x"}), TypeError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", {"x": {1, 2}}), TypeError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", {"x": float("nan")}), ValueError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", {"é": 1, "e\u0301": 2}), ValueError),
    (lambda g: g.enregistrer_et_verifier_appel("m", "a", {}, 3), TypeError),
    (lambda g: g.enregistrer_mutation_sortante("FAC-001", ""), ValueError),
    (lambda g: g.filtrer_evenement_webhook("", "h1"), ValueError)])
def test_entrees_invalides_refusees_sans_trace(garde, appel, erreur):
    with pytest.raises(erreur):
        appel(garde)
    assert garde._missions == {} and garde._pieces == {}


@pytest.mark.parametrize("options", [
    {"max_appels_mission": 0}, {"seuil_appels_identiques": 1}, {"fenetre_anti_echo_s": 0}])
def test_configuration_invalide_refusee(options):
    with pytest.raises(ValueError):
        GardeBoucleMcpComptable(**options)


def test_decision_immuable(garde):
    decision = garde.enregistrer_et_verifier_appel("m", "a", {})
    with pytest.raises(FrozenInstanceError):
        decision.autorise = False
