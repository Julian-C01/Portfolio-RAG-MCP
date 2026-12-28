"""Bapteme du feu (etape 106) : cascade hors echantillon, duplication FR/EN, bornes Z3, chaine complete et cockpit."""

from __future__ import annotations

import copy
import http.client
import json
import re
import subprocess
import sys
import threading
import time
import tracemalloc
from pathlib import Path

import numpy as np
import pytest

from src import bapteme_feu_100eur as bf
from src import colisee_economique_10m as ce
from src import conseil_strategique_elite as cs
from src import explorateur_niches_100eur as en
from src import forge_actifs_independants as fo
from src import observatoire_venture_100 as ov
from src import tribunal_colisee_z3 as tz
from src import validateur_demande_reelle as vd

RACINE = Path(__file__).resolve().parents[1]
CLE = b"cle-de-test-du-bapteme"
NICHE = "micro_outil_saas-2-fr"
MESURES = {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": 160, "cout_eur": 0}
VENDEUR = {**fo.vendeur_exemple(), "nom": "Atelier de Test"}
FAITS = {"capital_centimes": 10_000, "depense_centimes": 2_500, "fils": 8, "memoire_octets": 5_000_000, "strategies_robustes": 3,
         "sur_apprises_admises": 0, "autonomie_humaine_requise": False, "test_concluant": True, "mesures_reelles": True, "vendeur_reel": True,
         "passeport_pret": True, "conseil_certifie": True}


@pytest.fixture(scope="module")
def cascade():
    return bf.entrainer_cascade_milliardaire_oos(graine=1)


@pytest.fixture(scope="module")
def certifie():
    return bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur=VENDEUR, cle=CLE)


@pytest.fixture(scope="module")
def repetition():
    return bf.executer_bapteme_feu_100eur()


# --- cascade
def test_cascade_trois_paliers_de_plus_en_plus_hostiles(cascade):
    probas = [p["proba_cygne_finale"] for p in cascade["paliers"]]
    assert len(probas) == 3 and probas == sorted(set(probas))
    assert cascade["vies_simulees"] == sum(p["vies_simulees"] for p in cascade["paliers"]) == 1_200_000
    assert cascade["threads_utilises"] <= 8 and cascade["memoire_pic_estimee_mo"] * 1e6 < 15 * 1024 * 1024
    assert cascade["part_sang_neuf"] == 0.15 and all(p["sang_neuf_par_vague"] / p["population"] == 0.15 for p in cascade["paliers"])


def test_cascade_valide_des_strategies_robustes(cascade):
    assert cascade["strategies_validees"]
    for strategie in cascade["strategies_validees"]:
        epreuve = strategie["epreuve"]
        assert epreuve["statut"] == bf.ROBUSTE and epreuve["retention"] >= 0.5 and not epreuve["motifs"]
        for monde in epreuve["mondes"].values():
            assert monde["capital_moyen"] - 3 * monde["erreur_type"] > 100 and monde["survie"] >= 0.5
    assert all(s["epreuve"]["statut"] == bf.SUR_APPRISE for s in cascade["strategies_rejetees"])


def test_cascade_reproductible(cascade):
    def stable(c):
        return {n: v for n, v in c.items() if n not in ("latence_ms", "paliers")}

    assert stable(bf.entrainer_cascade_milliardaire_oos(graine=1)) == stable(cascade)
    assert stable(bf.entrainer_cascade_milliardaire_oos(graine=2)) != stable(cascade)


def test_strategie_choisie_sur_une_vie_chanceuse_rejetee():
    """Le vrai sur-apprentissage : la meilleure de 2 000 strategies au hasard, choisie sur une seule vie."""
    genomes = bf._sang_neuf(2_000, np.random.default_rng(3))
    table = np.array(genomes)
    vie = ce._vivre(ce._flux(ce._clef(3, 0), 0, len(genomes)), table[:, 0].astype(np.int64), list(table.T[1:]), 100.0, 0.015)
    gagnant = int(vie["capital"].argmax())
    niche, conversion, panier, executions, tokens = genomes[gagnant]
    strategie = {"niche": ce._NICHES[int(niche)][0], "taux_conversion": conversion, "panier_moyen": panier, "executions_par_mois": executions,
                 "tokens_par_execution": tokens, "capital_entrainement": float(vie["capital"][gagnant])}
    epreuve = bf.valider_hors_echantillon(strategie)
    assert epreuve["statut"] == bf.SUR_APPRISE and epreuve["retention"] < 0.5


def test_meme_strategie_robuste_ou_sur_apprise_selon_sa_promesse(cascade):
    strategie = cascade["strategies_validees"][0]
    pire = cascade["paliers"][-1]["proba_cygne_finale"]
    assert bf.valider_hors_echantillon(strategie, proba_entrainement=pire)["statut"] == bf.ROBUSTE
    gonflee = {**strategie, "capital_entrainement": 100 + 5 * (strategie["capital_entrainement"] - 100)}
    epreuve = bf.valider_hors_echantillon(gonflee, proba_entrainement=pire)
    assert epreuve["statut"] == bf.SUR_APPRISE and epreuve["motifs"] == ["moins de la moitie du gain annonce"]


def test_gain_annonce_nul_rejete(cascade):
    epreuve = bf.valider_hors_echantillon({**cascade["strategies_validees"][0], "capital_entrainement": 90.0})
    assert epreuve["statut"] == bf.SUR_APPRISE and epreuve["retention"] == 0


@pytest.mark.parametrize("champs", [{"capital_entrainement": None}, {"capital_entrainement": float("nan")}, {"capital_entrainement": True},
                                    {"niche": "inconnue"}, {"taux_conversion": 0.9}])
def test_strategie_illisible(cascade, champs):
    with pytest.raises(ValueError):
        bf.valider_hors_echantillon({**cascade["strategies_validees"][0], **champs})


@pytest.mark.parametrize("champs", [{"mode": "lent"}, {"graine": -1}, {"graine": True}, {"duree_palier_s": 0}, {"duree_palier_s": 61}])
def test_cascade_reglages_refuses(champs):
    with pytest.raises(ValueError):
        bf.entrainer_cascade_milliardaire_oos(**champs)


def test_mode_complet_respecte_la_duree(monkeypatch):
    monkeypatch.setitem(bf.MODES, "complet", (200_000, 8, None))
    bilan = bf.entrainer_cascade_milliardaire_oos("complet", duree_palier_s=0.4)
    for palier in bilan["paliers"]:
        assert palier["vagues"] >= 1 and palier["duree_ms"] < 400 + 2_000  # la derniere vague peut deborder un peu
    assert bilan["strategies_validees"]


def test_memoire_python_de_l_epreuve_sous_15_mo():
    genomes = bf._sang_neuf(40, np.random.default_rng(1))
    bf._eprouver(genomes[:2], 1, 200, 0.05)
    tracemalloc.start()
    bf._eprouver(genomes, 1, bf.VIES_ENTRAINEMENT, 0.05)
    pic = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert pic < bf.MEMOIRE_MAX_OCTETS


def test_genomes_dans_les_bornes_du_colisee():
    hasard = np.random.default_rng(5)
    neufs = bf._sang_neuf(200, hasard)
    for genome in neufs + bf._croiser(neufs, 200, hasard):
        assert all(bas <= g <= haut for g, (bas, haut) in zip(genome[1:], ce._BORNES, strict=True)) and genome[0] in range(8)


# --- duplication
def _actif(niche: str, cle=None, **vendeur):
    idee = {**next(n for n in en.catalogue_niches() if n["id"] == niche), "panier_moyen_eur": 19}
    certificat = vd.ValidateurDemandeReelle(cle=cle).evaluer_traction_et_certifier_z3(idee, MESURES)
    forge = fo.ForgeActifsIndependants(vendeur={**VENDEUR, **vendeur}, cle=cle)
    package = forge.forger_actif_cle_en_main(idee, certificat, idee["marche"].lower())
    return package, forge.auditer_et_certifier_actif_z3(package), certificat


def _ventes(encaisse, frais=0, couts=10):
    return {"encaisse_eur": encaisse, "frais_eur": frais, "couts_eur": couts}


@pytest.mark.parametrize("niche, jumelle", [("micro_outil_saas-2-fr", "micro_outil_saas-2-en"), ("micro_outil_saas-2-en", "micro_outil_saas-2-fr"),
                                            ("pack_actifs_numeriques-1-fr", "pack_actifs_numeriques-1-en"),
                                            ("automatisation_b2b-1-en", "automatisation_b2b-1-fr")])
def test_clone_certifie_au_dessus_de_2(niche, jumelle):
    package, passeport, _ = _actif(niche)
    clone = bf.dupliquer_actif_clonal_fr_en(package, passeport, _ventes(31), certificat_cible=_actif(jumelle)[2],
                                            lien_paiement_cible="https://buy.stripe.com/clone")
    assert (clone["statut"], clone["reste_a_faire"], clone["intervention_humaine_requise"]) == (bf.CLONE_CERTIFIE, [], False)
    copie, langue = clone["package"], jumelle[-2:]
    page = copie["page_vente"]["html"]
    assert (copie["id"], copie["langue"], copie["cout_total_eur"]) == (jumelle, langue, 0)
    assert f'<html lang="{langue}"' in page and "Atelier de Test" in page and page != package["page_vente"]["html"]
    tunnel = copie["tunnel_stripe"]
    assert tunnel["payment_link"]["metadata"]["actif"] == jumelle and tunnel["lien_paiement"] == "https://buy.stripe.com/clone"
    assert tunnel["webhook"]["url"].endswith(f"/{langue}/stripe/webhook") and tunnel["script_livraison"] != package["tunnel_stripe"]["script_livraison"]
    assert fo.verifier_passeport(clone["passeport"], copie)


@pytest.mark.parametrize("ventes, roi", [(_ventes(30), 2.0), (_ventes(29.99), 1.999), (_ventes(31, 1), 2.0), (_ventes(0), -1.0)])
def test_duplication_refusee_a_2_ou_en_dessous(ventes, roi):
    package, passeport, _ = _actif(NICHE)
    clone = bf.dupliquer_actif_clonal_fr_en(package, passeport, ventes)
    assert (clone["statut"], clone["package"], clone["roi_net"]) == (bf.CLONE_REFUSE, None, pytest.approx(roi))


def test_clone_sans_test_sur_son_marche_reste_en_attente():
    package, passeport, certificat = _actif(NICHE)
    clone = bf.dupliquer_actif_clonal_fr_en(package, passeport, _ventes(30.01))
    assert clone["statut"] == bf.CLONE_EN_ATTENTE and len(clone["reste_a_faire"]) == 2 and clone["package"]["langue"] == "en"
    sans_test = bf.dupliquer_actif_clonal_fr_en(package, passeport, _ventes(31), lien_paiement_cible="https://buy.stripe.com/clone")
    assert sans_test["statut"] == bf.CLONE_EN_ATTENTE
    assert sans_test["passeport"]["motifs"] == ["feu_vert_du_test_et_budget_ouvert : refutee"]
    with pytest.raises(ValueError):  # le certificat de l'original ne vaut pas pour l'autre marche
        bf.dupliquer_actif_clonal_fr_en(package, passeport, _ventes(31), certificat_cible=certificat)
    with pytest.raises(ValueError, match="lien propre"):
        bf.dupliquer_actif_clonal_fr_en(package, passeport, _ventes(31), lien_paiement_cible=package["vendeur"]["lien_paiement"])


def test_duplication_exige_un_actif_valide():
    package, passeport, _ = _actif(NICHE)
    modifie = {**package, "titre": "autre"}
    refuse = fo.ForgeActifsIndependants().auditer_et_certifier_actif_z3(package, 80)
    for p, passe in ((modifie, passeport), (package, {**passeport, "statut": fo.REJET}), (package, refuse), (package, None)):
        with pytest.raises(ValueError):
            bf.dupliquer_actif_clonal_fr_en(p, passe, _ventes(100))
    with pytest.raises(ValueError, match="hors catalogue"):
        bf._idee_jumelle({**package, "id": "sur-mesure"}, "en", 19)


@pytest.mark.parametrize("ventes", [{}, None, _ventes(30, 0, 0), _ventes(10, 11), {**_ventes(30), "autre": 1}, _ventes(-1)])
def test_ventes_illisibles(ventes):
    with pytest.raises(ValueError):
        bf.roi_net(ventes)


# --- bornes Z3
def test_regle_prouvee_et_sans_obligation_decorative():
    preuve = bf.prouver_regle()
    assert preuve["prouve"] and all(preuve["theoremes"].values())
    assert sum(nom.startswith("necessaire_") for nom in preuve["temoins"]) == 10


@pytest.mark.parametrize("champs, statut", [
    ({}, bf.CERTIFIE), ({"depense_centimes": 2_501}, bf.REFUSE), ({"capital_centimes": 7_499, "depense_centimes": 0}, bf.REFUSE),
    ({"capital_centimes": 10_500, "depense_centimes": 3_000}, bf.CERTIFIE), ({"capital_centimes": 20_000, "depense_centimes": 3_001}, bf.REFUSE),
    ({"depense_centimes": -1}, bf.REFUSE), ({"autonomie_humaine_requise": True}, bf.REFUSE), ({"test_concluant": False}, bf.REFUSE),
    ({"fils": 9}, bf.REFUSE), ({"memoire_octets": 15 * 1024 * 1024}, bf.REFUSE), ({"strategies_robustes": 0}, bf.REFUSE),
    ({"sur_apprises_admises": 1}, bf.REFUSE), ({"conseil_certifie": False}, bf.REFUSE), ({"passeport_pret": False}, bf.REFUSE),
    ({"mesures_reelles": False}, bf.REPETITION), ({"vendeur_reel": False}, bf.REPETITION),
    ({"mesures_reelles": False, "depense_centimes": 2_501}, bf.REFUSE)])
def test_bornes_de_la_certification(champs, statut):
    verdict = bf._juger({**FAITS, **champs})
    assert verdict["statut"] == statut
    assert (verdict["certitude_z3"] == 1.0) == (statut == bf.CERTIFIE)
    assert verdict["depense_autorisee_eur"] == ({**FAITS, **champs}["depense_centimes"] / 100 if statut == bf.CERTIFIE else 0)


@pytest.mark.parametrize("champs", [{"fils": 8.0}, {"test_concluant": 1}, {"inconnu": 1}])
def test_faits_illisibles(champs):
    with pytest.raises(ValueError):
        bf._juger({**FAITS, **champs})


# --- chaine complete
def test_bapteme_certifie_avec_mesures_et_vendeur(certifie):
    assert certifie["statut"] == bf.CERTIFIE and certifie["certitude_z3"] == 1.0 and not certifie["motifs"]
    assert certifie["niche"] == NICHE and certifie["smoke_test"]["origine"] == "DECLAREES"
    faits = certifie["faits"]
    assert faits["capital_centimes"] - faits["depense_centimes"] >= 7_500 and 0 < faits["depense_centimes"] <= 3_000
    assert faits["autonomie_humaine_requise"] is False and faits["fils"] <= 8 and faits["memoire_octets"] < 15 * 1024 * 1024
    assert certifie["depense_autorisee_eur"] == certifie["depense_projetee_eur"] == faits["depense_centimes"] / 100
    assert [ligne["etape"] for ligne in certifie["grand_livre"]] == ["exploration", "smoke_test", "forge", "cascade", "conseil", "certification"]
    assert certifie["grand_livre"][-1]["capital_projete_centimes"] == 10_000 - faits["depense_centimes"]
    assert certifie["conseil"]["statut"] == cs.CERTIFIE and certifie["actif"]["statut"] == fo.PRET
    assert bf.verifier_certificat_bapteme(certifie, CLE) and not bf.verifier_certificat_bapteme(certifie, b"une-autre-cle-de-test")
    json.dumps({n: v for n, v in certifie.items() if n != "livrables"}).encode("ascii")


def test_sans_mesures_reelles_ce_n_est_qu_une_repetition(repetition):
    assert (repetition["statut"], repetition["depense_autorisee_eur"]) == (bf.REPETITION, 0)
    assert repetition["smoke_test"]["origine"] == "INVENTEES" and repetition["depense_projetee_eur"] > 0
    assert repetition["motifs"] == ["demande_reelle_mesuree : refutee", "vendeur_identifie : refutee"]
    assert repetition["duplication"]["statut"] == bf.ATTENTE_ROI and bf.verifier_certificat_bapteme(repetition)


@pytest.mark.parametrize("vendeur", [None, fo.vendeur_exemple()])
def test_vendeur_fictif_jamais_certifie(vendeur):
    rapport = bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur=vendeur)
    assert rapport["statut"] == bf.REPETITION and rapport["motifs"] == ["vendeur_identifie : refutee"]


def test_vendeur_incomplet_arrete_a_la_forge():
    rapport = bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur={"nom": "Atelier de Test"})
    assert rapport["statut"] == bf.REFUSE and rapport["actif"]["statut"] == fo.REJET and rapport["actif"]["a_completer"]
    assert [ligne["etape"] for ligne in rapport["grand_livre"]] == ["exploration", "smoke_test", "forge", "certification"]


@pytest.mark.parametrize("champs", [{"inscriptions": 0}, {"visiteurs_uniques": 20, "clics_cta": 6, "inscriptions": 3}, {"cout_eur": 5}, {"cout_eur": None}])
def test_demande_non_prouvee_arrete_la_chaine(champs):
    rapport = bf.executer_bapteme_feu_100eur({**MESURES, **champs}, niche=NICHE, vendeur=VENDEUR)
    assert (rapport["statut"], rapport["depense_projetee_eur"], rapport["actif"]) == (bf.REFUSE, 0, None)
    assert rapport["grand_livre"][1]["statut"] != vd.FEU_VERT and bf.verifier_certificat_bapteme(rapport)


def test_capital_sous_75_eur_arret_d_urgence():
    rapport = bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur=VENDEUR, capital_eur=74.99)
    assert (rapport["statut"], rapport["grand_livre"][0]["statut"], rapport["cascade"]) == (bf.REFUSE, bf.ARRET, None)


def test_strategies_toutes_sur_apprises_arretent_la_chaine(monkeypatch):
    monkeypatch.setattr(bf, "RETENTION_MIN", 99.0)
    rapport = bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur=VENDEUR)
    assert (rapport["statut"], rapport["cascade"]["validees"], rapport["conseil"]) == (bf.REFUSE, 0, None)
    assert "strategie_robuste_hors_echantillon : refutee" in rapport["motifs"]


def test_duplication_dans_la_chaine():
    for encaisse, statut in ((31, bf.CLONE_EN_ATTENTE), (30, bf.CLONE_REFUSE)):
        rapport = bf.executer_bapteme_feu_100eur(MESURES, niche=NICHE, vendeur=VENDEUR, resultats_reels=_ventes(encaisse), cle=CLE)
        assert rapport["duplication"]["statut"] == statut and rapport["grand_livre"][-2]["etape"] == "duplication"
        assert rapport["statut"] == bf.CERTIFIE and bf.verifier_certificat_bapteme(rapport, CLE)


def test_alteration_detectee(certifie):
    def depense(r):
        r["depense_autorisee_eur"] = 30.0

    def ligne(r):
        r["grand_livre"][2]["detail"] = "autre"

    def efface(r):
        del r["grand_livre"][3]

    def fait(r):
        r["faits"]["mesures_reelles"] = False

    propre = {n: v for n, v in certifie.items() if n != "livrables"}
    for geste in (depense, ligne, efface, fait):
        copie = copy.deepcopy(propre)
        geste(copie)
        assert not bf.verifier_certificat_bapteme(copie)
        copie["empreinte"] = bf._sceller(copie)  # meme rescelle, le verdict ne se redemontre plus ou la chaine casse
        assert not bf.verifier_certificat_bapteme(copie)
    assert bf.verifier_certificat_bapteme(json.loads(json.dumps(propre)), CLE) and not bf.verifier_certificat_bapteme({})


def test_suivi_recoit_chaque_ligne():
    vues = []
    rapport = bf.executer_bapteme_feu_100eur(suivi=vues.append)
    assert vues == rapport["grand_livre"]


@pytest.mark.parametrize("champs", [{"metriques_smoke": MESURES}, {"niche": "inconnue"}, {"niche": "api_donnees-1-fr"}, {"mode": "x"},
                                    {"capital_eur": 100.01}, {"capital_eur": -1}])
def test_bapteme_reglages_refuses(champs):
    with pytest.raises(ValueError):
        bf.executer_bapteme_feu_100eur(**champs)


def test_module_en_ascii_strict():
    (RACINE / "src" / "bapteme_feu_100eur.py").read_bytes().decode("ascii")


# --- cockpit
class Client:
    def __init__(self, serveur):
        self.serveur = serveur

    def appeler(self, methode, chemin, corps=None, **entetes):
        lien = http.client.HTTPConnection(ov.HOTE, self.serveur.server_port, timeout=60)
        try:
            lien.request(methode, chemin, corps, entetes)
            reponse = lien.getresponse()
            return reponse.status, reponse.read()
        finally:
            lien.close()

    def etat(self):
        return json.loads(self.appeler("GET", "/api/etat")[1])

    def poster(self, corps, chemin="/api/bapteme-feu", **entetes):
        code, octets = self.appeler("POST", chemin, json.dumps(corps), **{
            "Content-Type": "application/json", "X-Jeton-Cockpit": self.serveur.jeton, **entetes})
        return code, json.loads(octets)


@pytest.fixture
def client(tmp_path):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    with ov.creer_serveur(observatoire, 0) as serveur:
        fil = threading.Thread(target=serveur.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        fil.start()
        yield Client(serveur)
        serveur.shutdown()
        fil.join(10)


def test_api_telemetrie_initiale(client):
    console = client.etat()["bapteme_feu"]
    assert (console["coffre_sacre_eur"], console["plafond_autonome_eur"], console["plancher_eur"]) == (100, 30, 75)
    assert (console["en_cours"], console["dernier"], console["vendeur_renseigne"]) == (False, None, False)
    assert {n["marche"] for n in console["niches"]} == {"FR", "EN"}


def test_api_repetition_puis_certification(client, tmp_path):
    code, recu = client.poster({})
    assert (code, recu["resultat"]["statut"]) == (200, bf.REPETITION)
    (tmp_path / ov.NOM_VENDEUR).write_text(json.dumps(VENDEUR), encoding="utf-8")
    code, recu = client.poster({**MESURES, "niche": NICHE})
    rapport, etat = recu["resultat"], recu["etat"]
    assert (code, rapport["statut"]) == (200, bf.CERTIFIE) and "livrables" not in rapport
    assert etat["bapteme_feu"]["dernier"] == rapport and etat["bapteme_feu"]["en_cours"] is False
    assert etat["capital_restant"] == 100.0  # le verdict n'engage rien
    derniere = etat["journal_decisions_sha256"][-1]
    assert (derniere["genre"], derniere["statut"]) == ("BAPTEME_FEU", bf.CERTIFIE) and rapport["empreinte"] in derniere["motif"]
    observatoire = client.serveur.observatoire
    sans_date = {n: v for n, v in rapport.items() if n != "horodatage"}
    assert bf.verifier_certificat_bapteme(sans_date, observatoire._cle) and observatoire.verifier_integrite()["valide"]
    assert ov.ObservatoireVenture100(tmp_path).etat()["bapteme_feu"]["dernier"] == rapport


@pytest.mark.parametrize("corps, code", [({"visiteurs_uniques": 100}, 400), (MESURES, 400), ({"niche": "x"}, 400), ({"mode": "x"}, 400),
                                         ({"vendeur": {}}, 400), ({**MESURES, "niche": NICHE, "inscriptions": 500}, 400), ({"niche": [1]}, 400)])
def test_api_demandes_refusees(client, corps, code):
    recu = client.poster(corps)
    assert recu[0] == code and recu[1]["erreur"]
    assert client.etat()["bapteme_feu"] == {**client.etat()["bapteme_feu"], "en_cours": False, "dernier": None}
    assert client.poster({}, **{"X-Jeton-Cockpit": "faux"})[0] == 403


def test_api_vendeur_illisible(client, tmp_path):
    for texte in ("{", "[]"):
        (tmp_path / ov.NOM_VENDEUR).write_text(texte, encoding="utf-8")
        assert client.poster({})[0] == 400


def test_api_arret_d_urgence_bloque_le_bapteme(client):
    client.poster({}, "/api/arret-urgence")
    code, recu = client.poster({})
    assert (code, recu["resultat"]["statut"], recu["etat"]["bapteme_feu"]["dernier"]) == (200, ov.BLOQUE, None)


def test_grand_livre_visible_en_direct_et_un_seul_bapteme(client, monkeypatch):
    entree, sortie = threading.Event(), threading.Event()
    vraie = bf.entrainer_cascade_milliardaire_oos

    def lente(*a, **k):
        entree.set()
        assert sortie.wait(20)
        return vraie(*a, **k)

    monkeypatch.setattr(bf, "entrainer_cascade_milliardaire_oos", lente)
    recus = []
    fil = threading.Thread(target=lambda: recus.append(client.poster({})))
    fil.start()
    try:
        assert entree.wait(20)
        console = client.etat()["bapteme_feu"]
        assert console["en_cours"] and [x["etape"] for x in console["grand_livre_en_cours"]] == ["exploration", "smoke_test", "forge"]
        assert bf.verifier_grand_livre(console["grand_livre_en_cours"])
        assert client.poster({})[0] == 409 and client.poster({}, "/api/simuler")[0] == 409
        assert client.poster({}, "/api/arret-urgence")[1]["etat"]["arret_urgence_actif"]  # l'arret passe pendant le bapteme
    finally:
        sortie.set()
        fil.join(30)
    assert recus[0][1]["resultat"]["statut"] == ov.BLOQUE and client.etat()["bapteme_feu"]["en_cours"] is False


def test_etat_ecrit_avant_l_etape_106(tmp_path):
    observatoire = ov.ObservatoireVenture100(tmp_path)
    with observatoire._transaction() as etat:
        etat.pop("bapteme", None)
    assert observatoire.etat()["bapteme_feu"]["dernier"] is None
    assert observatoire.etat()["capital_restant"] == tz.CAPITAL_MAX_EUR


def test_page_du_panneau(client):
    page = client.appeler("GET", "/")[1].decode("utf-8")
    for attendu in ("Mode Déploiement Réel 100 EUR", "Coffre Sacré", "Plafond autonome Z3", "Plancher de sécurité", "Smoke-Test 0 EUR",
                    "Grand Conseil MCTS", "Duplication clonale FR", "Exécuter le Baptême du Feu", "Grand livre SHA-256", "/api/bapteme-feu"):
        assert attendu in page, attendu
    connus = set(re.search(r"const VERDICTS = \{(.*?)\};", page, re.DOTALL).group(1).split())
    for statut in (bf.CERTIFIE, bf.REPETITION, bf.REFUSE, bf.ATTENTE_ROI, bf.CLONE_CERTIFIE, bf.CLONE_EN_ATTENTE, bf.CLONE_REFUSE, vd.FEU_VERT,
                   cs.CERTIFIE, cs.VETO):
        assert f"{statut}:" in connus, statut


def test_commande():
    depart = time.perf_counter()
    sortie = subprocess.run([sys.executable, "-m", "src.bapteme_feu_100eur"], cwd=RACINE, capture_output=True, check=False, timeout=120)
    assert sortie.returncode == 0, sortie.stderr
    assert bf.REPETITION in sortie.stdout.decode("ascii") and time.perf_counter() - depart < 60
