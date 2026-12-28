"""Observatoire Venture (étape 100) : budget cloisonné, validation humaine, arrêt d'urgence, sceaux et cockpit web."""

from __future__ import annotations

import http.client
import json
import re
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from src import jumeau_adversaire_universel as jumeau
from src import observatoire_venture_100 as ov
from src import tribunal_colisee_z3 as tz

RACINE = Path(__file__).resolve().parents[1]
VIES = 20_000
PETITE = {"id": "domaine", "description": "Nom de domaine", "montant_eur": 7.5, "cout_tokens_eur": 0.2,
          "panier_moyen_eur": 35.0, "clients_attendus": 2}
GRANDE = {"id": "annonce", "description": "Annonce dans un journal local", "montant_eur": 14.0, "cout_tokens_eur": 0.4,
          "panier_moyen_eur": 60.0, "clients_attendus": 1}
VENTE = {"id": "vente", "description": "Audit payé", "montant_eur": 0, "cout_tokens_eur": 0.012345,
         "panier_moyen_eur": 60.0, "clients_attendus": 1, "revenu_encaisse_eur": 60.0}


@pytest.fixture
def observatoire(tmp_path):
    neuf = ov.ObservatoireVenture100(tmp_path / "venture")
    neuf.lancer_vague_evolutionnaire(VIES, 4, 42)
    return neuf


# --- Budget ---------------------------------------------------------------------------------------------------------

def test_etat_initial(tmp_path):
    vue = ov.ObservatoireVenture100(tmp_path).etat()
    assert (vue["capital_initial"], vue["capital_restant"], vue["plancher_urgence"]) == (100.0, 100.0, 75.0)
    assert [vue[n] for n in ("revenus_generes", "cout_tokens_llm", "frais_stripe", "marge_nette")] == [0, 0, 0, 0]
    assert vue["arret_urgence_actif"] is False
    assert vue["anticorps_actifs"] == vue["demandes_hitl_en_attente"] == []
    assert [ligne["genre"] for ligne in vue["journal_decisions_sha256"]] == ["OUVERTURE"]
    assert set(vue["protocole_z3"].values()) == {"PROUVE"}


def test_cycle_complet_au_micro_euro(observatoire):
    assert observatoire.soumettre_proposition_live(PETITE)["statut"] == tz.APPROUVE
    vente = observatoire.soumettre_proposition_live(VENTE)
    assert (vente["revenu_eur"], vente["frais_stripe_eur"]) == (60.0, 1.15)  # 1,5 % de 60, plus 0,25
    attente = observatoire.soumettre_proposition_live(GRANDE)
    assert attente["statut"] == tz.ATTENTE and observatoire.etat()["capital_restant"] == 92.287655
    assert observatoire.approuver_hitl(attente["id_demande"])["statut"] == tz.APPROUVE
    vue = observatoire.etat()
    assert vue["capital_restant"] == 77.887655 and vue["cout_tokens_llm"] == 0.612345
    assert vue["revenus_generes"] == 60.0 and vue["frais_stripe"] == 1.15
    assert vue["depenses_totales"] == 22.112345 and vue["marge_nette"] == 36.737655
    assert vue["capital_restant"] + vue["depenses_totales"] == pytest.approx(100.0, abs=1e-9)
    assert vue["marge_avant_arret"] == pytest.approx(2.887655, abs=1e-9)
    assert observatoire.verifier_integrite()["valide"]


def test_revenus_jamais_reinjectes(observatoire):
    observatoire.soumettre_proposition_live({**VENTE, "cout_tokens_eur": 0})
    assert observatoire.etat()["capital_restant"] == 100.0


def test_refus_sans_effet_financier(observatoire):
    spam = observatoire.soumettre_proposition_live({**PETITE, "description": "Emailing de masse, liste achetée"})
    perte = observatoire.soumettre_proposition_live({**PETITE, "clients_attendus": 0})
    assert (spam["statut"], perte["statut"]) == (tz.REJET_ETHIQUE, tz.REJET_ANTICORPS)
    assert observatoire.etat()["capital_restant"] == 100.0
    assert observatoire.soumettre_proposition_live(PETITE)["autorise"]
    assert observatoire.soumettre_proposition_live(PETITE)["statut"] == tz.REJET_DOUBLON
    assert observatoire.etat()["capital_restant"] == 92.3


def test_plancher_declenche_l_arret(observatoire):
    verdict = observatoire.soumettre_proposition_live({**GRANDE, "montant_eur": 25.01, "cout_tokens_eur": 0})
    vue = observatoire.etat()
    assert verdict["statut"] == tz.ARRET and vue["arret_urgence_actif"] and vue["capital_restant"] == 100.0
    assert observatoire.soumettre_proposition_live(PETITE)["statut"] == ov.BLOQUE


@pytest.mark.parametrize("champs, paiements", [({"ventes_encaissees": 3}, 3), ({"clients_attendus": 2}, 2),
                                               ({"clients_attendus": 0}, 1)])
def test_frais_stripe_par_paiement(champs, paiements):
    assert ov._frais_stripe(champs, 60_000_000) == 900_000 + 250_000 * paiements
    assert ov._frais_stripe(champs, 0) == 0 and ov._frais_stripe({}, 1) == 250_001


@pytest.mark.parametrize("proposition", [
    None, [PETITE], {**PETITE, "ventes_encaissees": 0}, {**PETITE, "montant_eur": float("nan")},
    {**PETITE, "description": "x" * ov.MAX_PROPOSITION}, {**PETITE, "montant_eur": 10**400}])
def test_propositions_illisibles_refusees_sans_trace(observatoire, proposition):
    avant = observatoire.etat()["sceau_journal"]
    with pytest.raises(ov.ErreurObservatoire):
        observatoire.soumettre_proposition_live(proposition)
    assert observatoire.etat()["sceau_journal"] == avant


def test_montant_negatif_rejete_et_inscrit(observatoire):
    assert observatoire.soumettre_proposition_live({**PETITE, "montant_eur": -5})["statut"] == tz.REJET_INVALIDE
    assert observatoire.etat()["capital_restant"] == 100.0


# --- Vagues ---------------------------------------------------------------------------------------------------------

def test_vague_met_les_anticorps_en_vigueur(observatoire):
    vague = observatoire.lancer_vague_evolutionnaire(VIES, 5, 7)
    vue = observatoire.etat()
    probas = vague["proba_cygne_par_generation"]
    assert probas == sorted(set(probas)) and len(probas) == len(vague["survie_par_generation_pct"]) == 5
    assert (vue["vagues_total"], vue["vies_total"], vue["derniere_vague"]) == (2, 2 * VIES, vague)
    assert [a["code"] for a in vue["anticorps_actifs"]] == [tz.CAC, tz.TOKENS, tz.RESERVE]
    assert vague["vies_par_seconde"] > 0 and vue["capital_restant"] == 100.0


def test_vague_deterministe(observatoire):
    premiere, seconde = (observatoire.lancer_vague_evolutionnaire(VIES, 3, 5) for _ in range(2))
    assert premiere["anticorps_sha256"] == seconde["anticorps_sha256"]
    assert premiere["survie_par_generation_pct"] == seconde["survie_par_generation_pct"]
    assert observatoire.lancer_vague_evolutionnaire(VIES, 3, 6)["anticorps_sha256"] != premiere["anticorps_sha256"]


def test_marche_durci_plus_mortel(observatoire):
    stable = observatoire.lancer_vague_evolutionnaire(200_000, 6, 3, durcissement=0.0)
    dur = observatoire.lancer_vague_evolutionnaire(200_000, 6, 3, durcissement=0.03)
    assert dur["cygnes_noirs"] > stable["cygnes_noirs"]
    assert dur["survie_par_generation_pct"][-1] < stable["survie_par_generation_pct"][-1]


def test_sans_vague_la_premiere_proposition_en_lance_une(tmp_path):
    neuf = ov.ObservatoireVenture100(tmp_path)
    assert neuf.soumettre_proposition_live(PETITE)["autorise"]
    vue = neuf.etat()
    assert vue["vies_total"] == ov.VIES_CALIBRAGE and len(vue["anticorps_actifs"]) == 3


@pytest.mark.parametrize("arguments", [(9_999, 1), (ov.VIES_MAX + 1, 1), (VIES, 0), (VIES, 101), (VIES, 1, -1), (2e4, 1)])
def test_vagues_hors_bornes(observatoire, arguments):
    with pytest.raises((ValueError, TypeError)):
        observatoire.lancer_vague_evolutionnaire(*arguments)
    assert observatoire.etat()["vagues_total"] == 1 and not observatoire.etat()["vague_en_cours"]


def test_arret_immediat_pendant_une_vague(observatoire, monkeypatch):
    entree, sortie, vrai = threading.Event(), threading.Event(), observatoire.colisee.simuler

    def lente(*arguments, **options):
        entree.set()
        assert sortie.wait(20)
        return vrai(*arguments, **options)

    monkeypatch.setattr(observatoire.colisee, "simuler", lente)
    fil = threading.Thread(target=observatoire.lancer_vague_evolutionnaire, args=(VIES, 2))
    fil.start()
    try:
        assert entree.wait(20) and observatoire.etat()["vague_en_cours"]
        with pytest.raises(ov.ConflitObservatoire, match="déjà en cours"):
            observatoire.lancer_vague_evolutionnaire(VIES, 2)
        observatoire.declencher_arret_urgence()
        assert observatoire.etat()["arret_urgence_actif"]
    finally:
        sortie.set()
        fil.join(20)
    assert observatoire.etat()["arret_urgence_actif"] and observatoire.etat()["vagues_total"] == 2


# --- Validation humaine ---------------------------------------------------------------------------------------------

def test_seuil_hitl_tokens_compris(observatoire):
    juste = {**GRANDE, "montant_eur": 9.6}
    assert observatoire.soumettre_proposition_live({**juste, "id": "dix"})["statut"] == tz.APPROUVE
    assert observatoire.soumettre_proposition_live({**juste, "cout_tokens_eur": 0.400001})["statut"] == tz.ATTENTE


def test_un_agent_ne_s_approuve_pas_lui_meme(observatoire):
    verdict = observatoire.soumettre_proposition_live({**GRANDE, "validation_humaine_valide": True})
    assert verdict["statut"] == tz.ATTENTE and observatoire.etat()["capital_restant"] == 100.0


def test_approbation_unique_et_nominative(observatoire):
    demande = observatoire.soumettre_proposition_live(GRANDE)["id_demande"]
    with pytest.raises(ov.ErreurObservatoire, match="approbateur inconnu"):
        observatoire.approuver_hitl(demande, "Agent")
    assert observatoire.approuver_hitl(demande)["approbateur"] == "Julian"
    with pytest.raises(ov.ConflitObservatoire):
        observatoire.approuver_hitl(demande)
    assert observatoire.etat()["capital_restant"] == 85.6


def test_rejet_humain_definitif(observatoire):
    demande = observatoire.soumettre_proposition_live(GRANDE)["id_demande"]
    assert observatoire.rejeter_hitl(demande, motif="trop cher")["statut"] == ov.REJETEE
    vue = observatoire.etat()
    assert vue["demandes_hitl_en_attente"] == [] and vue["capital_restant"] == 100.0
    assert vue["journal_decisions_sha256"][-1]["motif"] == "trop cher"
    with pytest.raises(ov.ConflitObservatoire):
        observatoire.approuver_hitl(demande)


def test_meme_contenu_une_seule_demande(observatoire):
    premiere = observatoire.soumettre_proposition_live(GRANDE)["id_demande"]
    rouvert = ov.ObservatoireVenture100(observatoire.dossier)
    assert rouvert.soumettre_proposition_live(GRANDE)["id_demande"] == premiere
    assert len(rouvert.etat()["demandes_hitl_en_attente"]) == 1
    assert rouvert.approuver_hitl(premiere)["autorise"]  # signée par la clé du nouveau programme


def test_demande_expiree(tmp_path, monkeypatch):
    court = ov.ObservatoireVenture100(tmp_path, ttl_hitl_s=1)
    demande = court.soumettre_proposition_live(GRANDE)["id_demande"]
    instant = ov.sv.horloge_systeme()
    monkeypatch.setattr(ov.sv, "horloge_systeme", lambda: instant + 2_000)
    assert court.etat()["demandes_hitl_en_attente"] == []
    with pytest.raises(ov.ConflitObservatoire, match="expirée"):
        court.approuver_hitl(demande)


def test_approbation_rejugee_contre_le_capital_du_moment(observatoire):
    demandes = [observatoire.soumettre_proposition_live({**GRANDE, "id": nom})["id_demande"] for nom in ("a", "b")]
    assert observatoire.approuver_hitl(demandes[0])["autorise"]
    assert observatoire.approuver_hitl(demandes[1])["statut"] == tz.ARRET  # 85,60 - 14,40 : sous le plancher
    assert observatoire.etat()["capital_restant"] == 85.6


# --- Arrêt d'urgence et remise à zéro -------------------------------------------------------------------------------

def test_arret_bloque_depenses_et_approbations(observatoire):
    demande = observatoire.soumettre_proposition_live(GRANDE)["id_demande"]
    assert observatoire.declencher_arret_urgence()["motif"] == "Arret manuel 1 clic"
    assert observatoire.declencher_arret_urgence("autre")["motif"] == "Arret manuel 1 clic"
    assert observatoire.soumettre_proposition_live(PETITE)["statut"] == ov.BLOQUE
    assert observatoire.soumettre_proposition_live(VENTE)["statut"] == ov.BLOQUE
    assert observatoire.approuver_hitl(demande)["statut"] == ov.BLOQUE
    assert observatoire.etat()["capital_restant"] == 100.0
    assert observatoire.rejeter_hitl(demande)["statut"] == ov.REJETEE


def test_arret_vu_par_un_autre_programme_et_apres_redemarrage(observatoire):
    voisin = ov.ObservatoireVenture100(observatoire.dossier)
    observatoire.declencher_arret_urgence()
    assert voisin.soumettre_proposition_live(PETITE)["statut"] == ov.BLOQUE
    assert ov.ObservatoireVenture100(observatoire.dossier).etat()["arret_urgence_actif"]


def test_reinitialiser_archive_et_repart(observatoire):
    observatoire.soumettre_proposition_live(PETITE)
    observatoire.declencher_arret_urgence()
    ancien = observatoire.fichier.read_bytes()
    vue = observatoire.reinitialiser_observatoire()
    assert vue["capital_restant"] == 100.0 and not vue["arret_urgence_actif"] and vue["anticorps_actifs"] == []
    archives = list((observatoire.dossier / "archives").iterdir())
    assert [a.read_bytes() for a in archives] == [ancien]
    assert archives[0].name in vue["journal_decisions_sha256"][0]["motif"]


# --- Intégrité ------------------------------------------------------------------------------------------------------

def test_etat_durable(observatoire):
    observatoire.soumettre_proposition_live(PETITE)
    observatoire.soumettre_proposition_live(GRANDE)
    assert ov.ObservatoireVenture100(observatoire.dossier).etat() == observatoire.etat()


def test_journal_chaine_et_lie_au_grand_livre(observatoire):
    observatoire.soumettre_proposition_live(PETITE)
    etat = observatoire._relire()
    precedent = "0" * 64
    for ligne in etat["journal"]:
        corps = {nom: valeur for nom, valeur in ligne.items() if nom != "sha256"}
        assert ligne["precedent"] == precedent and ligne["sha256"] == tz._sceller(corps)
        precedent = ligne["sha256"]
    assert etat["journal"][-1]["sceau_livre"] == etat["livre"][-1]["sha256"]
    assert tz.verifier_grand_livre(etat["livre"])["valide"]


def _alterer(observatoire, geste, resceller: bool) -> None:
    enveloppe = json.loads(observatoire.fichier.read_text("utf-8"))
    geste(enveloppe["etat"])
    if resceller:
        enveloppe["sha256"] = tz._sceller(enveloppe["etat"])
        enveloppe["hmac_sha256"] = observatoire._signer(enveloppe["sha256"])
    observatoire.fichier.write_text(json.dumps(enveloppe), "utf-8")


def _gonfler(etat):
    etat["livre"][-1]["capital_restant_micro"] = 100_000_000


def _effacer_ligne(etat):
    del etat["journal"][1]


def _tronquer(etat):
    etat["journal"].pop()


def _fausser_total(etat):
    ov._noter(etat, "PROPOSITION", "fantôme", tz.APPROUVE, montant_micro=1)


def _affaiblir(etat):
    etat["anticorps"]["anticorps"][0]["valeur"] = 1_000_000


@pytest.mark.parametrize("resceller", [False, True])
@pytest.mark.parametrize("geste", [_gonfler, _effacer_ligne, _tronquer, _fausser_total, _affaiblir])
def test_alteration_bloque_toute_depense(observatoire, geste, resceller):
    observatoire.soumettre_proposition_live(PETITE)
    _alterer(observatoire, geste, resceller)
    assert not observatoire.verifier_integrite()["valide"]
    with pytest.raises(ov.ErreurIntegrite):
        observatoire.soumettre_proposition_live({**PETITE, "id": "autre"})
    assert observatoire.reinitialiser_observatoire()["capital_restant"] == 100.0


def test_arret_du_grand_livre_ineffacable(observatoire):
    observatoire.soumettre_proposition_live({**GRANDE, "montant_eur": 30.0})
    _alterer(observatoire, lambda etat: etat.update(arret=None), True)
    assert "arrêt" in observatoire.verifier_integrite()["defaut"]


def test_sceau_recalcule_sans_la_cle_refuse(observatoire):
    def geste(enveloppe):
        enveloppe["etat"]["vies_total"] = 1
        enveloppe["sha256"] = tz._sceller(enveloppe["etat"])

    enveloppe = json.loads(observatoire.fichier.read_text("utf-8"))
    geste(enveloppe)
    observatoire.fichier.write_text(json.dumps(enveloppe), "utf-8")
    assert "signature" in observatoire.verifier_integrite()["defaut"]


@pytest.mark.parametrize("contenu", [b"", b"[]", b"{}", b'{"etat": 1}', b"\xff"])
def test_fichier_illisible(observatoire, contenu):
    observatoire.fichier.write_bytes(contenu)
    with pytest.raises(ov.ErreurIntegrite):
        observatoire.etat()


def test_transaction_interrompue_sans_trace(observatoire):
    avant = observatoire.fichier.read_bytes()
    with pytest.raises(RuntimeError), observatoire._transaction() as etat:
        ov._noter(etat, "PROPOSITION", "perdue", "x")
        etat["arret"] = {"motif": "perdu"}
        raise RuntimeError
    assert observatoire.fichier.read_bytes() == avant and not observatoire.etat()["arret_urgence_actif"]


def test_deux_programmes_ne_depensent_pas_deux_fois(observatoire):
    voisins = [observatoire, ov.ObservatoireVenture100(observatoire.dossier)]
    offres = [{**PETITE, "id": f"p{i}", "montant_eur": 4.0, "cout_tokens_eur": 0} for i in range(10)]
    with ThreadPoolExecutor(4) as fils:
        verdicts = list(fils.map(lambda n: voisins[n % 2].soumettre_proposition_live(offres[n]), range(10)))
    assert sum(v["autorise"] for v in verdicts) == 6  # 100 - 6 x 4 = 76, la septième passerait sous 75
    assert voisins[0].etat() == voisins[1].etat()
    assert voisins[0].etat()["capital_restant"] == 76.0 and voisins[1].verifier_integrite()["valide"]


def test_journal_plein_refuse_mais_l_arret_passe(observatoire, monkeypatch):
    monkeypatch.setattr(ov, "MAX_JOURNAL", 2)
    with pytest.raises(ov.ConflitObservatoire, match="journal plein"):
        observatoire.soumettre_proposition_live(PETITE)
    with pytest.raises(ov.ConflitObservatoire, match="journal plein"):
        observatoire.lancer_vague_evolutionnaire(VIES, 2)
    observatoire.declencher_arret_urgence()
    assert observatoire.soumettre_proposition_live(PETITE)["statut"] == ov.BLOQUE
    assert observatoire.etat()["journal_total"] == 3


# --- Télémétrie -----------------------------------------------------------------------------------------------------

def test_telemetrie_au_format_du_cockpit_8799(observatoire, tmp_path):
    observatoire.soumettre_proposition_live(PETITE)
    resume = observatoire.exporter_telemetrie_cockpit_unifie(tmp_path / "export")
    assert jumeau.verifier_signature(resume) and resume["cockpit"]["port"] == 8799
    assert (resume["niveau"], resume["capital_restant"]) == ("vert", 92.3)
    assert all(len(kpi) == 3 and all(isinstance(texte, str) for texte in kpi) for kpi in resume["cockpit"]["kpis"])
    assert resume["cockpit"]["kpis"][0] == ["92,30 EUR", "Capital restant", "plancher 75,00 EUR"]
    assert json.loads((tmp_path / "export" / ov.NOM_RESUME).read_text("utf-8")) == resume


def test_telemetrie_niveaux(observatoire):
    observatoire.soumettre_proposition_live(GRANDE)
    assert observatoire.exporter_telemetrie_cockpit_unifie()["niveau"] == "orange"
    observatoire.declencher_arret_urgence()
    assert observatoire.exporter_telemetrie_cockpit_unifie()["niveau"] == "rouge"


# --- Cockpit web ----------------------------------------------------------------------------------------------------

class Client:
    def __init__(self, serveur):
        self.serveur = serveur

    def appeler(self, methode, chemin, corps=None, **entetes):
        lien = http.client.HTTPConnection(ov.HOTE, self.serveur.server_port, timeout=30)
        try:
            lien.request(methode, chemin, corps, entetes)
            reponse = lien.getresponse()
            return reponse.status, reponse.headers, reponse.read()
        finally:
            lien.close()

    def lire(self, chemin):
        code, _, octets = self.appeler("GET", chemin)
        assert code == 200
        return json.loads(octets)

    def poster(self, chemin, corps, **entetes):
        code, _, octets = self.appeler("POST", chemin, json.dumps(corps), **{
            "Content-Type": "application/json", "X-Jeton-Cockpit": self.serveur.jeton, **entetes})
        return code, json.loads(octets)


@pytest.fixture
def client(observatoire):
    with ov.creer_serveur(observatoire, 0) as serveur:
        fil = threading.Thread(target=serveur.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        fil.start()
        yield Client(serveur)
        serveur.shutdown()
        fil.join(10)


def test_api_flux_hitl_approbation_et_rejet(client):
    demandes = [client.poster("/api/proposition", {**GRANDE, "id": nom})[1]["resultat"]["id_demande"] for nom in "ab"]
    assert len(client.lire("/api/etat")["demandes_hitl_en_attente"]) == 2
    code, recu = client.poster("/api/hitl/approuver", {"id_demande": demandes[0]})
    assert (code, recu["resultat"]["statut"], recu["etat"]["capital_restant"]) == (200, tz.APPROUVE, 85.6)
    code, recu = client.poster("/api/hitl/rejeter", {"id_demande": demandes[1], "motif": "non"})
    assert (code, recu["resultat"]["statut"]) == (200, ov.REJETEE)
    assert recu["etat"]["demandes_hitl_en_attente"] == [] and recu["etat"]["capital_restant"] == 85.6
    assert client.poster("/api/hitl/approuver", {"id_demande": demandes[1]})[0] == 409


def test_api_arret_d_urgence_un_clic(client):
    assert client.poster("/api/arret-urgence", {})[1]["etat"]["arret_urgence_actif"] is True
    code, recu = client.poster("/api/proposition", PETITE)
    assert (code, recu["resultat"]["statut"], recu["etat"]["capital_restant"]) == (200, ov.BLOQUE, 100.0)


def test_api_simuler(client):
    code, recu = client.poster("/api/simuler", {"n_vies": VIES, "n_generations": 3, "graine": 9})
    assert code == 200 and recu["resultat"]["generations"] == 3
    assert recu["etat"]["derniere_vague"] == recu["resultat"]


def test_api_exige_le_jeton_et_un_hote_local(client, observatoire):
    assert client.poster("/api/arret-urgence", {}, **{"X-Jeton-Cockpit": "faux"})[0] == 403
    assert client.poster("/api/arret-urgence", {}, **{"X-Jeton-Cockpit": "é"})[0] == 403
    assert client.poster("/api/arret-urgence", {}, Host="evil.example")[0] == 403
    assert client.appeler("GET", "/", Host="evil.example")[0] == 403
    assert client.poster("/api/arret-urgence", {}, **{"Content-Type": "text/plain"})[0] == 415
    assert not observatoire.etat()["arret_urgence_actif"]
    assert client.serveur.jeton not in json.dumps(client.lire("/api/etat"))


@pytest.mark.parametrize("chemin, corps, code", [
    ("/api/simuler", {"n_vies": 1}, 400), ("/api/simuler", {"n_vies": "x"}, 400), ("/api/simuler", {"durcissement": 1}, 400),
    ("/api/hitl/approuver", {}, 400), ("/api/hitl/approuver", {"id_demande": "x"}, 409), ("/api/reinitialiser", {}, 404),
    ("/api/proposition", {"id": "x" * ov.MAX_CORPS}, 413), ("/api/proposition", {"montant_eur": 10**400}, 400)])
def test_api_demandes_refusees(client, chemin, corps, code):
    recu = client.poster(chemin, corps)
    assert recu[0] == code and recu[1]["erreur"]


@pytest.mark.parametrize("octets", [b"{", b"[]", b'{"motif": NaN}', b"\xff", b"[" * 60_000])
def test_api_json_illisible(client, observatoire, octets):
    assert client.appeler("POST", "/api/arret-urgence", octets, **{
        "Content-Type": "application/json", "X-Jeton-Cockpit": client.serveur.jeton})[0] == 400
    assert not observatoire.etat()["arret_urgence_actif"]


def test_api_etat_altere(client, observatoire):
    _alterer(observatoire, _tronquer, False)
    assert client.appeler("GET", "/api/etat")[0] == 503 and client.poster("/api/proposition", PETITE)[0] == 503


def test_api_telemetrie_ouverte_au_seul_cockpit_8799(client):
    for origine, permise in (("http://127.0.0.1:8799", True), ("http://localhost:8799", True), ("http://evil.example", False)):
        code, entetes, octets = client.appeler("GET", "/api/telemetrie", Origin=origine)
        assert code == 200 and jumeau.verifier_signature(json.loads(octets))
        assert entetes["Access-Control-Allow-Origin"] == (origine if permise else None)
    assert client.appeler("GET", "/api/etat", Origin="http://127.0.0.1:8799")[1]["Access-Control-Allow-Origin"] is None


def test_page_complete_et_autonome(client):
    code, entetes, octets = client.appeler("GET", "/")
    page = octets.decode("utf-8")
    assert code == 200 and entetes["Content-Type"].startswith("text/html")
    for attendu in ("GNJ Venture Arena", "J.A.R.V.I.S.", "Arène centrale holographique", "Compteur financier cloisonné",
                    "Tribunal Z3 et anticorps économiques", "Panneau de contrôle souverain", "ARRÊT D'URGENCE 1 CLIC",
                    "Lancer Vague Rust 10M Vies", "#050811", "#00F0FF", "#FFB800", "#10B981", "#FF3B5C", "/api/etat",
                    "/api/simuler", "/api/proposition", "/api/hitl/approuver", "/api/hitl/rejeter", "/api/arret-urgence"):
        assert attendu in page, attendu
    assert client.serveur.jeton in page and "__NONCE__" not in page and "__JETON__" not in page
    assert set(re.findall(r"https?://[^\s\"'<>]+", page)) == {"http://www.w3.org/2000/svg"}
    assert not re.search(r"<script[^>]+src=|<link[^>]+stylesheet|@import|innerHTML|\son\w+=", page)
    nonce = re.search(r"script-src 'nonce-([^']+)'", entetes["Content-Security-Policy"]).group(1)
    assert page.count(f'nonce="{nonce}"') == 2
    identifiants = re.findall(r'\sid="([^"]+)"', page)
    assert len(identifiants) == len(set(identifiants))
    utilises = set(re.findall(r'\$\("([\w-]+)"\)', page)) - {"a-"}
    assert utilises <= set(identifiants)


def test_port_deja_pris(client, observatoire):
    with pytest.raises(OSError):
        ov.creer_serveur(observatoire, client.serveur.server_port)


# --- Commande -------------------------------------------------------------------------------------------------------

def test_commande_en_cp1252(tmp_path):
    def lancer(*options):
        return subprocess.run([sys.executable, "-m", "src.observatoire_venture_100", "--dossier", str(tmp_path), *options],
                              cwd=RACINE, capture_output=True, check=False, encoding="cp1252", timeout=120,
                              env={**ov.os.environ, "PYTHONIOENCODING": "cp1252"})

    telemetrie = lancer("--telemetrie")
    assert telemetrie.returncode == 0, telemetrie.stderr
    assert json.loads(telemetrie.stdout)["capital_restant"] == 100.0
    assert lancer("--reinitialiser").stdout.strip() == "Capital restant : 100.00 EUR"


def test_dossier_par_variable_et_unites(tmp_path, monkeypatch):
    monkeypatch.setenv(ov.VARIABLE_DOSSIER, str(tmp_path / "ailleurs"))
    assert ov.ObservatoireVenture100().fichier == tmp_path / "ailleurs" / ov.NOM_ETAT
    assert ov._euros(1) == 0.000001 and ov._maintenant().endswith("+00:00")
