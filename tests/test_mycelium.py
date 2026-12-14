"""Bus Mycélium (v1.17) : télémétrie, diagnostic et nourrissage sélectif. Sans modèle ni réseau."""
import json
import sys
import threading
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cli_produit
import mycelium
from agents_decentralises import CoordinateurDecentralise
from bus_agents import BusEvenements, MessageAgent
from mycelium import ORGANES, ReseauMycelium, SporeTelemetrie


def spore(organe="recherche", metrique="erreur", valeur=0.0, **autres):
    return SporeTelemetrie(organe=organe, metrique=metrique, valeur=valeur, **autres)


def emettre(reseau, n, **champs):
    return [reseau.emettre_spore(spore(**champs)) for _ in range(n)]


def retriever(question):
    return {"resultats": [{"source": "a.md", "extrait": "Le délai est de 30 jours."}], "abstention": False}


def diagnostic(reseau, organe):
    return next(d for d in reseau.diagnostiquer() if d.organe == organe)


def test_emission_met_a_jour_la_moyenne_glissante():
    reseau = ReseauMycelium(False)
    reseau.emettre_spore(spore(valeur=10.0))
    reseau.emettre_spore(spore(valeur=20.0))
    assert reseau.moyenne("recherche", "erreur") == pytest.approx(12.0)
    assert len(reseau.spores("recherche")) == 2


@pytest.mark.parametrize("champs", [{"valeur": float("nan")}, {"organe": "inconnu"}, {"metrique": "a b"}])
def test_spore_invalide_refusee(champs):
    with pytest.raises(ValidationError):
        spore(**champs)


def test_contexte_assaini():
    propre = spore(contexte={"mail": "jean.dupont@example.com", "objet": object(), "n": 3}).contexte
    assert "jean.dupont" not in propre["mail"]
    assert "objet" not in propre and propre["n"] == 3


def test_fenetre_bornee():
    reseau = ReseauMycelium(False)
    emettre(reseau, mycelium.FENETRE + 25)
    assert len(reseau.spores("recherche")) == mycelium.FENETRE


def test_persistance_atomique_et_rechargement(tmp_path):
    chemin = tmp_path / "etat.json"
    reseau = ReseauMycelium(chemin, intervalle_ecriture_s=0)
    emettre(reseau, 6, valeur=1.0)
    assert json.loads(chemin.read_text(encoding="utf-8"))["version"] == 1
    assert list(tmp_path.iterdir()) == [chemin]
    relu = ReseauMycelium(chemin)
    assert len(relu.spores("recherche")) == 6
    assert diagnostic(relu, "recherche").sante == "carence"


def test_ecriture_differee_puis_forcee(tmp_path):
    chemin = tmp_path / "etat.json"
    reseau = ReseauMycelium(chemin, intervalle_ecriture_s=60)
    reseau.emettre_spore(spore())
    assert not chemin.exists()
    assert reseau.persister() and chemin.exists()


def test_etat_corrompu_repart_a_vide(tmp_path):
    chemin = tmp_path / "etat.json"
    chemin.write_text("{pas du json", encoding="utf-8")
    assert ReseauMycelium(chemin).spores("recherche") == []


def test_carence_et_vigilance_detectees():
    reseau = ReseauMycelium(False)
    emettre(reseau, 10, valeur=1.0)
    emettre(reseau, 10, organe="synthese", metrique="duree_ms", valeur=200.0)
    assert diagnostic(reseau, "recherche").sante == "carence"
    assert diagnostic(reseau, "synthese").sante == "vigilance"
    assert diagnostic(reseau, "securite").sante == "sain"


def test_trop_peu_de_mesures_ne_condamne_pas():
    reseau = ReseauMycelium(False)
    emettre(reseau, mycelium.MIN_MESURES - 1, valeur=1.0)
    assert diagnostic(reseau, "recherche").sante == "sain"


def test_derive_statistique():
    reseau = ReseauMycelium(False)
    assert not any(emettre(reseau, 30, organe="finops", metrique="tokens_economises", valeur=100.0))
    assert emettre(reseau, 10, organe="finops", metrique="tokens_economises", valeur=10.0)[-1]
    assert diagnostic(reseau, "finops").sante == "vigilance"


def test_incident_isole_sans_derive():
    reseau = ReseauMycelium(False)
    emettre(reseau, 40)
    assert not reseau.emettre_spore(spore(valeur=1.0))


def test_budget_somme_un_et_suit_le_besoin():
    reseau = ReseauMycelium(False)
    emettre(reseau, 10, valeur=1.0)
    emettre(reseau, 10, organe="synthese", metrique="duree_ms", valeur=200.0)
    plan = reseau.calculer_nourrissage_selectif()
    assert sum(plan.budget_alloue.values()) == 1.0
    assert [d.organe for d in plan.priorites] == ["recherche", "synthese"]
    assert plan.budget_alloue["recherche"] > plan.budget_alloue["synthese"] > plan.budget_alloue["finops"] == 0


def test_budget_egal_quand_tout_est_sain():
    plan = ReseauMycelium(False).calculer_nourrissage_selectif()
    assert plan.priorites == []
    assert set(plan.budget_alloue) == set(ORGANES)
    assert sum(plan.budget_alloue.values()) == 1.0


def test_emissions_concurrentes():
    reseau = ReseauMycelium(False)
    fils = [threading.Thread(target=emettre, args=(reseau, 50)) for _ in range(8)]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join()
    assert len(reseau.spores("recherche")) == 400


def test_couplage_passif_avec_le_coordinateur():
    reseau = ReseauMycelium(False)
    resultat = CoordinateurDecentralise(retriever, mycelium=reseau).executer("Quel délai ?")
    assert resultat["reponse"]["resultats"]
    for organe in ORGANES:
        assert reseau.spores(organe), organe
    assert reseau.erreurs_telemetrie == 0


def test_alerte_de_securite_captee():
    bus, reseau = BusEvenements(), ReseauMycelium(False)
    reseau.connecter_bus(bus)
    bus.publier(MessageAgent(id_correlation="c", emetteur="garde", sujet="securite.alerte"))
    assert reseau.moyenne("securite", "alerte") == 1.0


def test_coordinateur_par_defaut_en_memoire_ou_desactive():
    assert CoordinateurDecentralise(retriever).mycelium.chemin is None
    assert CoordinateurDecentralise(retriever, mycelium=False).mycelium is None


def test_disque_en_lecture_seule_ne_bloque_rien(tmp_path):
    obstacle = tmp_path / "fichier"
    obstacle.write_text("x", encoding="utf-8")
    reseau = ReseauMycelium(obstacle / "etat.json", intervalle_ecriture_s=0)
    bus = BusEvenements()
    resultat = CoordinateurDecentralise(retriever, bus=bus, mycelium=reseau).executer("Quel délai ?")
    assert resultat["reponse"]["resultats"]
    assert not bus.erreurs
    assert reseau.erreurs_telemetrie > 0 and not reseau.persister()


def test_message_inattendu_compte_sans_lever():
    bus, reseau = BusEvenements(), ReseauMycelium(False)
    reseau.connecter_bus(bus)
    bus.publier(MessageAgent(id_correlation="c", emetteur="x", sujet="reponse.prete", charge={"trace": 3}))
    assert reseau.erreurs_telemetrie == 1 and not bus.erreurs


def test_cli_mycelium_json(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CHROMA_DIR", str(tmp_path))
    reseau = ReseauMycelium(intervalle_ecriture_s=0)
    emettre(reseau, 10, valeur=1.0)
    assert cli_produit.main(["mycelium", "--json"]) == 0
    sortie = json.loads(capsys.readouterr().out)
    assert [d["organe"] for d in sortie["organes"]] == list(ORGANES)
    assert sortie["plan"]["priorites"][0]["organe"] == "recherche"


def test_cli_mycelium_texte(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CHROMA_DIR", str(tmp_path))
    assert cli_produit.main(["mycelium"]) == 0
    assert "recherche" in capsys.readouterr().out


def test_outil_mcp_sans_donnees_sensibles(monkeypatch):
    import serveur_mcp

    reseau = ReseauMycelium(False)
    emettre(reseau, 10, valeur=1.0, contexte={"note": "marqueur-prive"})
    monkeypatch.setattr(serveur_mcp, "_mycelium", reseau)
    sortie = serveur_mcp.inspecter_sante_mycelium()
    assert set(sortie) == {"organes", "plan"}
    assert "marqueur-prive" not in json.dumps(sortie)


def test_latence_par_spore(tmp_path):
    reseau = ReseauMycelium(tmp_path / "etat.json", intervalle_ecriture_s=60)
    emettre(reseau, mycelium.FENETRE)
    debut = time.perf_counter()
    emettre(reseau, 200)
    assert (time.perf_counter() - debut) / 200 < 0.005
    reseau.persister()
