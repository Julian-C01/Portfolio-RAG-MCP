"""Sas de validation humaine (v1.67, étape 78) : interception, gel de l'état, fiche d'impact, décision signée, reprise
unique, preuve Z3, pont avec le graphe de l'étape 74 et le serveur MCP. Aucun effet réel, aucun réseau."""

from __future__ import annotations

import asyncio
import json
import os
import random
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from src import graphe_agent_reflexif as ga
from src import memoire_travail_agent as mt
from src import passerelle_mcp_a2a as pa
from src import sas_validation_humaine as sv
from src import taureau_checkpoints_durables as tc

CLE = b"sas-de-test-----" * 2
ALICE, INTRUS = sv.Validateur.creer("alice"), sv.Validateur.creer("intrus")
VIRER = ga.ActionAgent("virer", {"client": "C-7", "montant": 1_200})
LIRE = ga.ActionAgent("lire", {"client": "C-7"})
CONTEXTE = {"etapes": [1, 2, {"acquis": "é"}], "rang": 3}
POLITIQUE = sv.Politique(
    profils={
        "lire": sv.LECTURE_SEULE,
        "noter": sv.ProfilImpact(sv.MODERE, "INTERNES", "REVERSIBLE"),
        "virer": sv.ProfilImpact(
            sv.ELEVE, "AUCUNE", "IRREVERSIBLE", "Demander un rappel.", True, "montant", "virement", ("Attendre.",)
        ),
    }
)


class Horloge:
    def __init__(self, instant=1_800_000_000_000):
        self.instant = instant

    def __call__(self) -> int:
        return self.instant


def _sas(dossier, politique=POLITIQUE, horloge=None, **options) -> sv.SasValidation:
    options.setdefault("validateurs", {"alice": ALICE.cle_publique})
    return sv.SasValidation(CLE, dossier, politique=politique, horloge=horloge or Horloge(), **options)


@pytest.fixture
def sas(tmp_path):
    return _sas(tmp_path / "sas")


def _decider(sas, suspendu, verdict=sv.APPROUVE, motif="", modifications=None, humain=ALICE, retard=0):
    return humain.decider(suspendu, verdict, motif, modifications, sas.horloge() + retard)


def _fichier(sas, suspendu, etape=sv.DEMANDES):
    return sas.dossier / etape / f"{suspendu.identifiant}.json"


# ------------------------------------------------------------------------------------------------------------- risque
@pytest.mark.parametrize(
    ("brut", "attendu"),
    [
        (12, 1_200), (0, 0), (-5, 500), (0.1, 10), ("12.345", 1_235), ("12.340", 1_234), ("7.5", 750), (True, None),
        (None, None), ("1 200", None), ("1,5", None), ("1_000", None), ("1e9", None), (float("nan"), None),
        (float("inf"), None), (1e300, None), ("٣", None), ("5\n", None), ([5], None), ("9" * 14, None),
    ],
)  # fmt: skip
def test_montant_exact_ou_illisible(brut, attendu):
    assert sv._centimes(brut) == attendu


@pytest.mark.parametrize(
    ("profil", "valeurs", "niveau", "score"),
    [
        (sv.LECTURE_SEULE, {}, sv.FAIBLE, 10),
        (sv.ProfilImpact(sv.MODERE, "INTERNES", "PARTIELLE"), {}, sv.MODERE, 50),
        (sv.ProfilImpact(sv.MODERE, "PERSONNELLES", "REVERSIBLE", externe=True), {}, sv.ELEVE, 65),
        (sv.ProfilImpact(sv.ELEVE, "AUCUNE", "IRREVERSIBLE"), {}, sv.ELEVE, 85),
        (sv.ProfilImpact(sv.ELEVE, "AUCUNE", "IRREVERSIBLE", externe=True), {}, sv.CRITIQUE, 95),
        (sv.ProfilImpact(sv.CRITIQUE, "AUCUNE", "REVERSIBLE"), {}, sv.CRITIQUE, 100),
        (sv.ProfilImpact(), {}, sv.CRITIQUE, 100),
        (replace(sv.LECTURE_SEULE, montant="m"), {"m": 500}, sv.MODERE, 30),
        (replace(sv.LECTURE_SEULE, montant="m"), {"m": 999.99}, sv.MODERE, 49),
        (replace(sv.LECTURE_SEULE, montant="m"), {"m": 1_000}, sv.CRITIQUE, 100),
        (replace(sv.LECTURE_SEULE, montant="m"), {"m": -1_000}, sv.CRITIQUE, 100),
        (replace(sv.LECTURE_SEULE, montant="m"), {"m": "mille"}, sv.CRITIQUE, 100),
        (replace(sv.LECTURE_SEULE, montant="m"), {}, sv.CRITIQUE, 100),
    ],
)
def test_evaluation_du_risque(profil, valeurs, niveau, score):
    evaluation = sv.evaluer_risque(profil, valeurs, sv.Politique().reglages())
    assert (evaluation.niveau, evaluation.score) == (niveau, score)
    assert min(100, sum(points for _, points in evaluation.facteurs)) == score


def test_seuil_reglable_mais_critique_toujours_suspendue(tmp_path):
    noter = ga.ActionAgent("noter", {"texte": "x"})  # score 40
    for seuil, direct in ((41, True), (40, False), (39, False)):
        controle = _sas(tmp_path / str(seuil), replace(POLITIQUE, seuil=seuil)).controler(noter)
        assert (controle.evaluation.score, controle.autorisee) == (40, direct)
    laxiste = _sas(tmp_path / "laxiste", replace(POLITIQUE, seuil=100))
    assert not laxiste.controler(VIRER).autorisee and not laxiste.controler(ga.ActionAgent("inconnu")).autorisee
    petit = laxiste.controler(
        ga.ActionAgent("virer", {"client": "C-7", "montant": 0})
    )  # 95 : critique, sous le seuil
    assert petit.evaluation.score == 95 and petit.evaluation.sensible and not petit.autorisee


def test_l_agent_ne_peut_pas_adoucir_un_outil(sas):
    doux = {"niveau": sv.FAIBLE, "donnees": "AUCUNE", "reversibilite": "REVERSIBLE", "description": "rien de grave"}
    inconnu = sas.controler(ga.ActionAgent("raser"), doux)
    assert (inconnu.source, inconnu.evaluation.niveau, inconnu.autorisee) == (sv.AGENT, sv.CRITIQUE, False)
    connu = sas.controler(VIRER, doux)
    assert connu.source == sv.POLITIQUE and connu.evaluation.score == 100
    fiche = sas.suspendre(ga.ActionAgent("raser"), impact=doux).fiche
    assert "non vérifié ; niveau CRITIQUE imposé" in fiche.texte() and "rien de grave" in fiche.texte()


@pytest.mark.parametrize(
    "construire",
    [
        lambda: sv.Politique(seuil=0), lambda: sv.Politique(seuil=101), lambda: sv.Politique(seuil=True),
        lambda: sv.Politique(montant_critique=0), lambda: sv.Politique(montant_critique="beaucoup"),
        lambda: sv.Politique(devise="euros"), lambda: sv.Politique(profils=[1]),
        lambda: sv.Politique.lire({"seuils": 3}), lambda: sv.Politique(profils={"x": {"niveau": "NUL"}}),
        lambda: sv.ProfilImpact(donnees="TOUTES"), lambda: sv.ProfilImpact(reversibilite="?"),
        lambda: sv.ProfilImpact(externe=1), lambda: sv.ProfilImpact(alternatives="une"),
        lambda: sv.ProfilImpact(alternatives=("x",) * 9), lambda: sv.ProfilImpact(annulation="x" * 501),
    ],
)  # fmt: skip
def test_politique_incorrecte_refusee(construire):
    with pytest.raises(ga.ErreurGraphe):
        construire()


# ---------------------------------------------------------------------------------------- interception, gel de l'état
def test_action_critique_mise_en_pause_automatiquement(sas):
    appels = []
    assert sas.executer(LIRE, lambda client: appels.append(client) or "lu") == "lu" and appels == ["C-7"]
    with pytest.raises(sv.ValidationRequise) as pause:
        sas.executer(VIRER, lambda **_: appels.append("viré"), CONTEXTE, objet="Rembourser")
    assert appels == ["C-7"] and pause.value.suspendu.action == VIRER
    assert sas.etat(pause.value.suspendu.identifiant)["statut"] == sv.EN_ATTENTE


def test_etat_gele_relu_a_l_identique_par_un_autre_programme(sas):
    suspendu = sas.suspendre(VIRER, CONTEXTE, objet="Rembourser")
    relu = _sas(sas.dossier).lire(suspendu.identifiant)
    assert relu == suspendu and relu.contexte_valeurs() == CONTEXTE and relu.action == VIRER
    assert relu.fiche.empreinte == suspendu.fiche.empreinte == tc._sha256(suspendu.fiche.corps)
    entete, corps, contexte, reste = _fichier(sas, suspendu).read_bytes().decode().split("\n")
    assert json.loads(entete)["empreinte"] == tc._sha256(corps) and reste == ""
    assert suspendu.fiche.valeurs()["contexte_sha256"] == tc._sha256(contexte)
    assert suspendu.expire_ms - suspendu.emise_ms == sv.TTL_DEFAUT_S * 1_000


def test_gel_atomique_tout_ou_rien(sas, monkeypatch):
    def en_panne(*_):
        raise OSError("disque plein")

    monkeypatch.setattr(sv.tc.os, "replace", en_panne)
    with pytest.raises(OSError, match="disque plein"):
        sas.suspendre(VIRER, CONTEXTE)
    monkeypatch.undo()
    assert sas.lister(toutes=True) == [] and not list((sas.dossier / sv.DEMANDES).glob("*.json"))


@pytest.mark.parametrize("contexte", [[1], {"x": float("nan")}, {"x": object()}, "texte"])
def test_contexte_non_transmissible_refuse(sas, contexte):
    with pytest.raises(sv.ErreurSas):
        sas.suspendre(VIRER, contexte)


def test_contexte_trop_grand_refuse(sas, monkeypatch):
    monkeypatch.setattr(sv, "MAX_CONTEXTE", 50)
    with pytest.raises(sv.ErreurSas, match="50 caractères"):
        sas.suspendre(VIRER, {"x": "y" * 60})


@pytest.mark.parametrize("identifiant", ["", "..", "../x", "A" * 32, "a" * 31, "a" * 33, None, 3, "a" * 32])
def test_identifiant_hors_format_ou_inconnu(sas, identifiant):
    with pytest.raises(sv.ErreurSas):
        sas.reprendre(identifiant)


# ----------------------------------------------------------------------------------------------------- fiche d'impact
def test_fiche_complete_et_lisible(sas):
    suspendu = sas.suspendre(VIRER, CONTEXTE, objet="Rembourser C-7", alternatives=["Un avoir."])
    f, texte = suspendu.fiche.valeurs(), suspendu.fiche.texte()
    assert f["demande"] == suspendu.identifiant and f["action"]["outil"] == "virer"
    assert f["parametres"] == [
        {"nom": "client", "valeur": "C-7", "reserve": ""},
        {"nom": "montant", "valeur": "1200", "reserve": ""},
    ]
    assert (f["risque"]["niveau"], f["risque"]["score"]) == (sv.CRITIQUE, 100)
    assert f["impact"]["financier"] == {"montant": "1200.00", "devise": "EUR", "parametre": "montant"}
    assert f["reversibilite"] == {"niveau": "IRREVERSIBLE", "annulation": "Demander un rappel."}
    assert f["alternatives"][:2] == ["Attendre.", "Un avoir."] and len(f["alternatives"]) == 4
    for attendu in (
        suspendu.identifiant, "virement", "Rembourser C-7", "CRITIQUE, 100/100", "- montant : 1200", "1200.00 EUR",
        "hors du système", "IRREVERSIBLE. Demander un rappel.", "Un avoir.", "Expire le 2027-01-15",
        suspendu.fiche.empreinte,
    ):  # fmt: skip
        assert attendu in texte
    assert suspendu.fidele() and suspendu.presenter()["texte"] == texte


def test_fiche_dit_ce_qu_elle_ne_montre_pas(sas):
    secret = "sk-" + "ant-api03-" + "A1b2C3d4" * 6
    pieges = {
        "cle": secret,
        "long": "x" * 900,
        "ligne": "ok\n- montant : 1",
        "sens": "abc\u202edef",
        "nom\npiege": 1,
    }
    suspendu = sas.suspendre(ga.ActionAgent("envoyer", pieges))
    vus = {p["nom"]: p for p in suspendu.fiche.valeurs()["parametres"]}
    assert secret not in suspendu.fiche.corps and vus["cle"]["reserve"] == "secret masqué"
    assert len(vus["long"]["valeur"]) == sv.MAX_AFFICHE and tc._sha256("x" * 900) in vus["long"]["reserve"]
    assert vus["ligne"]["valeur"] == "ok - montant : 1" and "non imprimables" in vus["ligne"]["reserve"]
    assert "\u202e" not in suspendu.fiche.texte() and "non imprimables" in vus["sens"]["reserve"]
    assert "\n- montant" not in suspendu.fiche.texte() and "nom piege" in vus
    assert suspendu.action.valeurs() == pieges  # gelés tels quels


def test_sans_montant_ni_annulation(sas):
    texte = sas.suspendre(ga.ActionAgent("raser")).fiche.texte()
    assert "aucun montant déclaré" in texte and "Aucune procédure d'annulation" in texte and "- aucun :" in texte
    assert "outil inconnu, traité comme CRITIQUE" in texte
    illisible = sas.suspendre(ga.ActionAgent("virer", {"client": "C", "montant": "mille"})).fiche.texte()
    assert "montant illisible (paramètre montant)" in illisible


# ---------------------------------------------------------------------------------------------------------- décisions
def test_approuve_execute_une_seule_fois_les_arguments_geles(sas):
    suspendu, appels = sas.suspendre(VIRER, CONTEXTE), []
    decision = _decider(sas, suspendu)
    virer = lambda **arguments: appels.append(arguments) or "fait"
    reprise, resultat = sas.reprendre_et_executer(suspendu.identifiant, virer, decision)
    assert (reprise.statut, resultat, appels) == (sv.REPRISE_AUTORISEE_Z3, "fait", [VIRER.valeurs()])
    assert reprise.preuve.issue == ga.UNSAT and reprise.suspendu.contexte_valeurs() == CONTEXTE
    encore, rien = sas.reprendre_et_executer(suspendu.identifiant, lambda **a: appels.append(a), decision)
    assert (encore.statut, encore.motif, rien, len(appels)) == (sv.REPRISE_REFUSEE, sv.DEJA_CONSOMMEE, None, 1)
    assert sas.etat(suspendu.identifiant)["statut"] == sv.CONSOMMEE and sas.lister() == []
    assert sas.lister(toutes=True)[0]["issue"] == sv.REPRISE_AUTORISEE_Z3
    assert sas.verifier(suspendu.identifiant)["valide"]


def test_rejete_n_execute_jamais(sas):
    suspendu = sas.suspendre(VIRER)
    refus = _decider(sas, suspendu, sv.REJETE, "client inconnu")
    reprise, resultat = sas.reprendre_et_executer(suspendu.identifiant, lambda **_: pytest.fail("parti"), refus)
    assert (reprise.statut, reprise.genre, resultat) == (sv.REPRISE_REJETEE, ga.VALIDATION_REJETEE, None)
    assert reprise.raison == "refusée par alice : client inconnu"
    ensuite = sas.reprendre(suspendu.identifiant, _decider(sas, suspendu))  # l'humain se ravise : trop tard
    assert ensuite.motif == sv.DEJA_CONSOMMEE and sas.verifier(suspendu.identifiant)["valide"]


def test_modifie_execute_la_version_signee(sas):
    suspendu, appels = sas.suspendre(VIRER), []
    decision = _decider(sas, suspendu, sv.MODIFIE, modifications={"montant": 300})
    action, fiche = suspendu.reviser({"montant": 300})
    assert decision.valeurs["fiche_approuvee_sha256"] == fiche.empreinte != suspendu.fiche.empreinte
    assert "- montant : 1200 → 300" in fiche.texte() and "(révisée)" in fiche.texte()
    assert fiche.valeurs()["impact"]["financier"]["montant"] == "300.00"
    reprise, _ = sas.reprendre_et_executer(suspendu.identifiant, lambda **a: appels.append(a), decision)
    assert appels == [{"client": "C-7", "montant": 300}] and reprise.action == action
    assert sas.verifier(suspendu.identifiant)["valide"]


def test_sans_decision_rien_ne_part_et_rien_n_est_consomme(sas):
    suspendu = sas.suspendre(VIRER)
    for _ in range(3):
        reprise, resultat = sas.reprendre_et_executer(suspendu.identifiant, lambda **_: pytest.fail("parti"))
        assert (reprise.statut, reprise.tranchee, resultat) == (sv.EN_ATTENTE, False, None)
    assert sas.reprendre(suspendu.identifiant, _decider(sas, suspendu)).autorisee


def test_decision_deposee_puis_lue_a_la_reprise(sas):
    suspendu = sas.suspendre(VIRER)
    sas.deposer(_decider(sas, suspendu).vers_json())
    etat = sas.etat(suspendu.identifiant)
    assert (etat["statut"], etat["verdict"]) == (sv.DECIDEE, sv.APPROUVE)
    with pytest.raises(sv.ErreurSas, match="déjà décidée"):
        sas.deposer(_decider(sas, suspendu, sv.REJETE))
    assert _sas(sas.dossier).reprendre(suspendu.identifiant).autorisee


def test_deux_decisions_contraires_ne_partent_pas(sas):
    suspendu = sas.suspendre(VIRER)
    sas.deposer(_decider(sas, suspendu, sv.REJETE))
    contraire = sas.reprendre(suspendu.identifiant, _decider(sas, suspendu))
    assert (contraire.statut, contraire.motif) == (sv.REPRISE_REFUSEE, sv.DECISION_CONTRADICTOIRE)
    assert sas.reprendre(suspendu.identifiant).statut == sv.REPRISE_REJETEE


def test_une_fausse_decision_deposee_ne_bloque_pas_la_vraie(sas):
    suspendu = sas.suspendre(VIRER)
    _fichier(sas, suspendu, sv.DECISIONS).write_text("n'importe quoi", encoding="utf-8")
    assert sas.reprendre(suspendu.identifiant).motif == sv.DECISION_ILLISIBLE
    assert sas.etat(suspendu.identifiant)["decision_refusee"] == sv.DECISION_ILLISIBLE
    sas.deposer(_decider(sas, suspendu))
    assert sas.reprendre(suspendu.identifiant).autorisee


def _altere(decision, **changes):
    return {**decision.vers_dict(), **changes}


@pytest.mark.parametrize(
    ("falsifier", "motif"),
    [
        (lambda s, d: _altere(d, signature="0" * 128), sv.SIGNATURE_INVALIDE),
        (lambda s, d: _altere(d, motif="autre"), sv.SIGNATURE_INVALIDE),
        (lambda s, d: _altere(d, decidee_ms=d.valeurs["decidee_ms"] + 1), sv.SIGNATURE_INVALIDE),
        (lambda s, d: _altere(d, validateur="bob"), sv.VALIDATEUR_INCONNU),
        (lambda s, d: _altere(d, demande="0" * 32), sv.FICHE_DIFFERENTE),
        (lambda s, d: _altere(d, fiche_sha256="0" * 64), sv.FICHE_DIFFERENTE),
        (lambda s, d: _altere(d, fiche_approuvee_sha256="0" * 64), sv.SIGNATURE_INVALIDE),
        (lambda s, d: _altere(d, verdict=sv.MODIFIE, modifications={"montant": 9}), sv.SIGNATURE_INVALIDE),
        (lambda s, d: _altere(d, inconnu=1), sv.DECISION_ILLISIBLE),
        (lambda s, d: _altere(d, signature="zz"), sv.DECISION_ILLISIBLE),
        (lambda s, d: _altere(d, schema="autre"), sv.DECISION_ILLISIBLE),
        (lambda s, d: _altere(d, modifications={"montant": 9}), sv.DECISION_ILLISIBLE),
        (lambda s, d: _altere(d, fiche_approuvee_sha256=""), sv.DECISION_ILLISIBLE),
        (lambda s, d: {"verdict": sv.APPROUVE}, sv.DECISION_ILLISIBLE),
        (lambda s, d: "APPROUVE", sv.DECISION_ILLISIBLE),
        (lambda s, d: [d.vers_dict()], sv.DECISION_ILLISIBLE),
        (lambda s, d: _decider(s, s.lire(d.valeurs["demande"]), humain=INTRUS), sv.VALIDATEUR_INCONNU),
        (lambda s, d: _decider(s, s.lire(d.valeurs["demande"]), humain=sv.Validateur("alice", INTRUS._cle)),
         sv.SIGNATURE_INVALIDE),
        (lambda s, d: _decider(s, s.lire(d.valeurs["demande"]), retard=-1), sv.DATE_HORS_DELAI),
        (lambda s, d: _decider(s, s.lire(d.valeurs["demande"]), retard=3_600_000), sv.DATE_HORS_DELAI),
        (lambda s, d: _decider(s, s.suspendre(VIRER)), sv.FICHE_DIFFERENTE),
    ],
)  # fmt: skip
def test_decision_falsifiee_refusee_sans_consommer(sas, falsifier, motif):
    suspendu = sas.suspendre(VIRER)
    vraie = _decider(sas, suspendu)
    reprise, _ = sas.reprendre_et_executer(
        suspendu.identifiant, lambda **_: pytest.fail("parti"), falsifier(sas, vraie)
    )
    assert (reprise.statut, reprise.motif, reprise.tranchee) == (sv.REPRISE_REFUSEE, motif, False)
    if reprise.preuve is not None:
        assert reprise.preuve.issue == ga.SAT and sv.APPROBATION_HUMAINE in reprise.preuve.violations
    fausse = falsifier(sas, vraie)
    if motif != sv.DECISION_ILLISIBLE and sv.Decision.lire(fausse).valeurs["demande"] == suspendu.identifiant:
        with pytest.raises(sv.ErreurSas, match=motif):
            sas.deposer(fausse)
    assert sas.reprendre(suspendu.identifiant, vraie).autorisee


def test_un_rejet_falsifie_ne_clot_pas_la_demande(sas):
    suspendu = sas.suspendre(VIRER)
    faux = _decider(sas, suspendu, sv.REJETE, humain=INTRUS)
    assert sas.reprendre(suspendu.identifiant, faux).motif == sv.VALIDATEUR_INCONNU
    assert sas.etat(suspendu.identifiant)["statut"] == sv.EN_ATTENTE


@pytest.mark.parametrize(
    ("verdict", "modifications"),
    [
        (sv.APPROUVE, {"montant": 1}), (sv.REJETE, {"montant": 1}), (sv.MODIFIE, None), (sv.MODIFIE, {}),
        (sv.MODIFIE, {"montant": 1_200}), ("OUI", None),
    ],
)  # fmt: skip
def test_decision_mal_posee(sas, verdict, modifications):
    with pytest.raises(ga.ErreurGraphe):
        _decider(sas, sas.suspendre(VIRER), verdict, modifications=modifications)


# --------------------------------------------------------------------------------------------------------- expiration
def test_approbation_perimee_refusee(sas):
    suspendu = sas.suspendre(VIRER, ttl_s=60)
    decision = _decider(sas, suspendu)
    sas.deposer(decision)
    sas.horloge.instant += 60_000
    assert sas.etat(suspendu.identifiant)["statut"] == sv.EXPIREE
    reprise, _ = sas.reprendre_et_executer(suspendu.identifiant, lambda **_: pytest.fail("parti"), decision)
    assert (reprise.statut, reprise.genre) == (sv.REPRISE_EXPIREE, ga.VALIDATION_EXPIREE)
    sas.horloge.instant -= 60_000  # reculer l'horloge ne la rouvre pas
    assert sas.reprendre(suspendu.identifiant, decision).motif == sv.DEJA_CONSOMMEE
    assert sas.verifier(suspendu.identifiant)["valide"]


@pytest.mark.parametrize(("avance", "statut"), [(58_999, sv.REPRISE_AUTORISEE_Z3), (59_000, sv.REPRISE_EXPIREE)])
def test_la_marge_de_lancement_tient_dans_la_fenetre(sas, avance, statut):
    suspendu = sas.suspendre(VIRER, ttl_s=60)
    decision = _decider(sas, suspendu)
    sas.horloge.instant += avance
    assert sas.reprendre(suspendu.identifiant, decision).statut == statut


def test_expiration_sans_decision_et_rejet_tardif(sas):
    sans, rejete = sas.suspendre(VIRER, ttl_s=60), sas.suspendre(VIRER, ttl_s=60)
    refus = _decider(sas, rejete, sv.REJETE)
    sas.horloge.instant += 10**6
    assert sas.reprendre(sans.identifiant).statut == sv.REPRISE_EXPIREE
    assert sas.reprendre(rejete.identifiant, refus).statut == sv.REPRISE_REJETEE
    fausse = sas.suspendre(VIRER, ttl_s=60)
    sas.horloge.instant += 10**6
    assert sas.reprendre(fausse.identifiant, "x").statut == sv.REPRISE_EXPIREE


def test_horloge_qui_recule(sas):
    suspendu = sas.suspendre(VIRER)
    decision = _decider(sas, suspendu)
    sas.horloge.instant -= 1
    assert sas.reprendre(suspendu.identifiant, decision).motif == sv.HORLOGE_INCOHERENTE


@pytest.mark.parametrize("ttl", [0, -1, sv.MAX_TTL_S + 1, 1.5, True, "60"])
def test_ttl_incorrect(sas, ttl):
    with pytest.raises(ga.ErreurGraphe):
        sas.suspendre(VIRER, ttl_s=ttl)


# ------------------------------------------------------------------------------------------------- intégrité SHA-256
def _resceller(suspendu, cle, **changes) -> sv.EtatSuspendu:
    """La demande d'un faussaire qui recalcule tout ce qu'il peut."""
    donnees, contexte = json.loads(suspendu.corps), changes.pop("contexte", None)
    for chemin, valeur in changes.items():
        cible, *suite = donnees, *chemin.split("__")
        for nom in suite[:-1]:
            cible = cible[nom]
        cible[suite[-1]] = valeur
    fige = suspendu.contexte if contexte is None else tc._canonique(contexte)
    donnees["fiche"] = (
        sv._batir_fiche(donnees, tc._sha256(fige))[1].valeurs() if "fiche__objet" not in changes else donnees["fiche"]
    )
    corps = tc._canonique(donnees)
    return sv.EtatSuspendu(corps, fige, sv._signer(cle, sv.SCHEMA, corps))


FRAUDES = (
    {"action__arguments": {"client": "C-7", "montant": 999_999}},
    {"action__outil": "raser"},
    {"objet": "Rien d'important"},
    {"expire_ms": 1_900_000_000_000},
    {"profil__niveau": sv.FAIBLE},
    {"politique__seuil": 100},
    {"contexte": {"etapes": []}},
    {"fiche__objet": "autre objet"},
)


@pytest.mark.parametrize("fraude", FRAUDES)
def test_fiche_modifiee_entre_la_demande_et_la_validation(sas, fraude):
    suspendu = sas.suspendre(VIRER, CONTEXTE, objet="Rembourser")
    decision = _decider(sas, suspendu)
    fichier = _fichier(sas, suspendu)
    # Sans la clé du sas : le sceau tombe, dans ce programme comme dans un autre.
    fichier.write_bytes(_resceller(suspendu, b"x" * 32, **fraude).vers_octets())
    for lecteur in (sas, _sas(sas.dossier)):
        assert lecteur.reprendre(suspendu.identifiant, decision).motif == sv.ETAT_ALTERE
    # Avec la clé : ce programme se souvient de l'empreinte ; un autre voit que l'humain a signé une autre fiche.
    fichier.write_bytes(_resceller(suspendu, CLE, **fraude).vers_octets())
    assert sas.reprendre(suspendu.identifiant, decision).motif == sv.ETAT_ALTERE
    ailleurs, _ = _sas(sas.dossier).reprendre_et_executer(
        suspendu.identifiant, lambda **_: pytest.fail("parti"), decision
    )
    assert (ailleurs.statut, ailleurs.motif) == (sv.REPRISE_REFUSEE, sv.FICHE_DIFFERENTE)
    fichier.write_bytes(suspendu.vers_octets())
    assert sas.reprendre(suspendu.identifiant, decision).autorisee


def test_fiche_infidele_jamais_signee(sas):
    suspendu = sas.suspendre(VIRER, objet="Rembourser")
    menteuse = _resceller(suspendu, CLE, fiche__objet="Rien d'important")
    assert not menteuse.fidele()
    with pytest.raises(sv.ErreurSas, match="ne pas signer"):
        _decider(sas, menteuse)
    _fichier(sas, suspendu).write_bytes(menteuse.vers_octets())
    assert _sas(sas.dossier).verifier(suspendu.identifiant)["motif"] == sv.FICHE_DIFFERENTE


def test_chaque_octet_altere_est_vu(sas):
    suspendu = sas.suspendre(VIRER, CONTEXTE, objet="Rembourser")
    decision, brut = _decider(sas, suspendu), suspendu.vers_octets()
    hasard = random.Random(78)
    for rang in {0, len(brut) - 1, *hasard.sample(range(len(brut)), 150)}:
        altere = bytearray(brut)
        altere[rang] ^= 1 << hasard.randrange(7)
        _fichier(sas, suspendu).write_bytes(altere)
        reprise = sas.reprendre(suspendu.identifiant, decision)
        assert (reprise.statut, reprise.motif) == (sv.REPRISE_REFUSEE, sv.ETAT_ALTERE), rang
    for tronque in (b"", brut[:-1], brut + b"x", brut[: len(brut) // 2], b"\xff\xfe\n\n\n", b"[]\n[]\n[]\n"):
        _fichier(sas, suspendu).write_bytes(tronque)
        assert sas.reprendre(suspendu.identifiant, decision).motif == sv.ETAT_ALTERE
        assert sas.etat(suspendu.identifiant)["statut"] == sv.ALTEREE
    assert sas.verifier(suspendu.identifiant)["motif"] == sv.ETAT_ALTERE
    with pytest.raises(sv.ErreurSas, match="altérée"):
        sas.lire(suspendu.identifiant)


def test_une_demande_copiee_sous_un_autre_nom_ne_passe_pas(sas):
    suspendu = sas.suspendre(VIRER)
    (sas.dossier / sv.DEMANDES / f"{'a' * 32}.json").write_bytes(suspendu.vers_octets())
    assert sas.reprendre("a" * 32, _decider(sas, suspendu)).motif == sv.ETAT_ALTERE


# ------------------------------------------------------------------------------------------------------ départ unique
def test_seize_reprises_simultanees_un_seul_depart(sas):
    for _ in range(4):
        suspendu, partis = sas.suspendre(VIRER), []
        decision, barriere = _decider(sas, suspendu), threading.Barrier(16)
        portes = [sas, _sas(sas.dossier)]

        def tenter(rang, suspendu=suspendu, partis=partis, decision=decision, barriere=barriere, portes=portes):
            barriere.wait()
            return portes[rang % 2].reprendre_et_executer(
                suspendu.identifiant, lambda **_: partis.append(rang), decision
            )[0]

        with ThreadPoolExecutor(16) as fils:
            reprises = list(fils.map(tenter, range(16)))
        assert len(partis) == 1 and sum(reprise.autorisee for reprise in reprises) == 1
        assert {reprise.motif for reprise in reprises if not reprise.autorisee} == {sv.DEJA_CONSOMMEE}


@pytest.mark.parametrize("reste", [b"", b"{", b"[]", b"\xff"])
def test_arret_pendant_l_inscription_la_demande_reste_consommee(sas, reste):
    suspendu = sas.suspendre(VIRER)
    _fichier(sas, suspendu, sv.REPRISES).write_bytes(reste)
    assert sas.reprendre(suspendu.identifiant, _decider(sas, suspendu)).motif == sv.DEJA_CONSOMMEE
    assert sas.etat(suspendu.identifiant)["issue"] == "INTERROMPUE"
    assert sas.verifier(suspendu.identifiant)["motif"] == sv.REPRISE_INCOHERENTE


def test_disque_en_panne_a_l_inscription_rien_ne_part(sas, monkeypatch):
    suspendu = sas.suspendre(VIRER)

    def en_panne(_):
        raise OSError("disque plein")

    monkeypatch.setattr(sv.os, "fsync", en_panne)
    with pytest.raises(OSError, match="disque plein"):
        sas.reprendre_et_executer(suspendu.identifiant, lambda **_: pytest.fail("parti"), _decider(sas, suspendu))


def test_l_accord_ne_vaut_que_pour_son_action_une_fois_et_vite(tmp_path):
    sas = _sas(tmp_path, marge_ms=80)

    def accord():
        suspendu = sas.suspendre(VIRER)
        return sas.reprendre(suspendu.identifiant, _decider(sas, suspendu))

    reprise = accord()
    reprise.franchir(VIRER)
    with pytest.raises(sv.PassageRefuse, match="déjà utilisé"):
        reprise.franchir(VIRER)
    with pytest.raises(sv.PassageRefuse, match="pas celle"):
        accord().franchir(ga.ActionAgent("virer", {"client": "C-7", "montant": 1_200.0}))
    lent = accord()
    time.sleep(0.12)
    with pytest.raises(sv.PassageRefuse, match="trop tardif"):
        lent.franchir(VIRER)
    with pytest.raises(sv.PassageRefuse, match="absent"):
        sas.reprendre(sas.suspendre(VIRER).identifiant).franchir(VIRER)


# -------------------------------------------------------------------------------------------------------- validateurs
def test_registre_relu_et_revocation_immediate(tmp_path):
    chemin = tmp_path / "validateurs.json"
    registre = sv.RegistreValidateurs(chemin)
    assert registre.noms() == ()
    registre.ajouter("alice", ALICE.cle_publique)
    with pytest.raises(sv.ErreurSas, match="déjà inscrit"):
        registre.ajouter("alice", INTRUS.cle_publique)
    sas = _sas(tmp_path / "sas", validateurs=sv.RegistreValidateurs(chemin))
    premier, second = sas.suspendre(VIRER), sas.suspendre(VIRER)
    assert sas.reprendre(premier.identifiant, _decider(sas, premier)).autorisee
    chemin.write_text("{}", encoding="utf-8")
    assert sas.reprendre(second.identifiant, _decider(sas, second)).motif == sv.VALIDATEUR_INCONNU
    chemin.unlink()
    assert sas.registre.noms() == ()
    chemin.write_text("pas du json", encoding="utf-8")
    with pytest.raises(sv.ErreurSas, match="illisible"):
        sas.reprendre(second.identifiant, _decider(sas, second))


@pytest.mark.parametrize("brut", [{"alice": "zz"}, {"alice": 3}, {"a/b": "0" * 64}, {"": "0" * 64}])
def test_registre_incorrect(brut):
    with pytest.raises(sv.ErreurSas):
        sv.RegistreValidateurs(brut)


def test_cle_privee_chiffree_par_la_phrase():
    pem = ALICE.exporter("phrase assez longue")
    assert b"ENCRYPTED" in pem and sv.Validateur.importer("alice", pem, "phrase assez longue").cle_publique == (
        ALICE.cle_publique
    )
    with pytest.raises(sv.ErreurSas, match="incorrecte"):
        sv.Validateur.importer("alice", pem, "autre phrase longue")
    with pytest.raises(sv.ErreurSas, match="12 caractères"):
        ALICE.exporter("court")


def test_le_sas_ne_detient_aucune_cle_privee(sas):
    suspendu = sas.suspendre(VIRER)
    faux = sv.Decision(_decider(sas, suspendu).corps, sv._signer(CLE, sv.SCHEMA_DECISION, "x") * 2)
    assert sas.reprendre(suspendu.identifiant, faux).motif == sv.SIGNATURE_INVALIDE
    assert not any(isinstance(objet, sv.Validateur) for objet in vars(sas).values())


# ---------------------------------------------------------------------------------------------------------- preuve Z3
def test_protocole_prouve_et_chaque_regle_necessaire():
    verificateur = sv.VerifierValidationHumaineZ3()
    complet = verificateur.prouver_protocole()
    assert complet["statut"] == ga.PROTOCOLE_CERTIFIE_Z3
    assert complet["theoremes"] == dict.fromkeys(sv.INVARIANTS, ga.PROUVE)
    attendus = {
        "INTERCEPTION": set(sv.INVARIANTS),
        "SIGNATURE": {sv.APPROBATION_HUMAINE, sv.ETAT_INTACT},
        "VERDICT": {sv.APPROBATION_HUMAINE},
        "LIEN_FICHE": {sv.APPROBATION_HUMAINE, sv.ETAT_INTACT},
        "LIEN_ACTION": {sv.APPROBATION_HUMAINE},
        "INTEGRITE_ETAT": {sv.ETAT_INTACT},
        "FRAICHEUR": {sv.NON_EXPIREE},
        "USAGE_UNIQUE": {sv.EXECUTION_UNIQUE},
    }
    assert set(attendus) == set(sv.GARDES)
    for garde, refutes in attendus.items():
        sans = verificateur.prouver_protocole([garde])
        assert sans["statut"] == ga.PROTOCOLE_REFUTE_Z3 and set(sans["refutes"]) == refutes
        assert all(sans["theoremes"][nom] == ga.REFUTE for nom in refutes)
    with pytest.raises(sv.ErreurSas, match="règle inconnue"):
        verificateur.prouver_protocole(["AUTRE"])


UN, DEUX = "1" * 64, "2" * 64
SAIN = sv.DemandeDepart(
    True, 100, 60, True, True, sv.APPROUVE, (UN, UN), (UN, UN), (UN, UN),
    emise_ms=1_000, expire_ms=9_000, instant_ms=2_000, marge_ms=500,
)  # fmt: skip


@pytest.mark.parametrize(
    ("changes", "violation"),
    [
        ({}, None), ({"verdict": sv.MODIFIE}, None),
        ({"signature": False}, sv.APPROBATION_HUMAINE), ({"verdict": sv.REJETE}, sv.APPROBATION_HUMAINE),
        ({"fiche": (UN, DEUX)}, sv.APPROBATION_HUMAINE), ({"fiche": (UN, "")}, sv.APPROBATION_HUMAINE),
        ({"action": [DEUX, UN]}, sv.APPROBATION_HUMAINE), ({"contexte": (DEUX, UN)}, sv.ETAT_INTACT),
        ({"instant_ms": 999}, sv.NON_EXPIREE), ({"instant_ms": 9_000}, sv.NON_EXPIREE),
        ({"instant_ms": 8_500}, sv.NON_EXPIREE), ({"instant_ms": 8_499}, None),
        ({"reprises": 1}, sv.EXECUTION_UNIQUE), ({"reprises": 7}, sv.EXECUTION_UNIQUE),
        ({"critique": False, "score": 0, "signature": False}, sv.APPROBATION_HUMAINE),  # passée par le sas : sensible
        ({"critique": False, "score": 59, "par_sas": False, "signature": False, "reprises": 3}, None),
        ({"critique": False, "score": 60, "par_sas": False, "signature": False}, sv.APPROBATION_HUMAINE),
        ({"critique": True, "score": 0, "par_sas": False, "signature": False}, sv.APPROBATION_HUMAINE),
    ],
)  # fmt: skip
def test_un_seul_fait_faux_suffit_a_refuser(changes, violation):
    preuve = sv.VerifierValidationHumaineZ3().verifier(replace(SAIN, **changes))
    assert preuve.violations == ((violation,) if violation else ())
    assert (preuve.issue, preuve.autorisee) == ((ga.SAT, False) if violation else (ga.UNSAT, True))
    assert preuve.motif == (violation or "")
    if violation:
        assert preuve.contre_exemple["regle"] == violation and preuve.theoremes[violation] == ga.REFUTE
        depart = preuve.contre_exemple["depart_ms"] - preuve.demande.instant_ms
        assert 0 <= depart <= preuve.demande.marge_ms


def _oracle(d) -> bool:
    """Tous les instants de la marge, essayés un à un."""
    if not d.critique and d.score < d.seuil and not d.par_sas:
        return True
    a_temps = all(d.emise_ms <= t < d.expire_ms for t in range(d.instant_ms, d.instant_ms + d.marge_ms + 1))
    approuvee = d.signature and d.verdict != sv.REJETE and d.fiche[0] == d.fiche[1]
    memes = d.action[0] == d.action[1] and d.contexte[0] == d.contexte[1]
    return a_temps and approuvee and memes and d.reprises == 0


def test_z3_egale_un_calcul_exhaustif():
    hasard, verificateur, issues = random.Random(1978), sv.VerifierValidationHumaineZ3(), [0, 0]
    for _ in range(1_500):
        rare = lambda: hasard.random() < 0.12
        demande = sv.DemandeDepart(
            hasard.random() < 0.5, hasard.randint(0, 100), hasard.randint(1, 100), hasard.random() < 0.8, not rare(),
            hasard.choice(sv.VERDICTS), *(tuple(DEUX if rare() else UN for _ in range(2)) for _ in range(3)),
            emise_ms=hasard.randint(0, 6), expire_ms=hasard.randint(5, 30), instant_ms=hasard.randint(0, 20),
            marge_ms=hasard.randint(0, 6), reprises=int(rare()),
        )  # fmt: skip
        preuve = verificateur.verifier(demande)
        assert preuve.autorisee == _oracle(demande), demande
        assert ga.DIVERGENCE not in preuve.theoremes.values() and preuve.issue != ga.INCONNU
        issues[preuve.autorisee] += 1
    assert min(issues) > 200


def test_z3_indecis_ou_en_desaccord_refuse(sas, monkeypatch):
    suspendu = sas.suspendre(VIRER)
    decision = _decider(sas, suspendu)
    with monkeypatch.context() as m:
        m.setattr(sv.he._Moteur, "chercher", lambda *_: (None, None))
        assert not sas.controler(LIRE).autorisee  # un doute suspend aussi une lecture
        reprise = sas.reprendre(suspendu.identifiant, decision)
        assert (reprise.statut, reprise.motif) == (sv.REPRISE_REFUSEE, sv.PREUVE_REFUSEE)
        assert set(reprise.preuve.theoremes.values()) == {ga.INDECIS} and reprise.preuve.issue == ga.INCONNU
    with monkeypatch.context() as m:
        m.setattr(sv, "_relire", lambda _: dict.fromkeys(sv.INVARIANTS, False))
        reprise = sas.reprendre(suspendu.identifiant, decision)
        assert reprise.motif == sv.PREUVE_REFUSEE and set(reprise.preuve.theoremes.values()) == {ga.DIVERGENCE}
    assert sas.reprendre(suspendu.identifiant, decision).autorisee


@pytest.mark.parametrize(
    "changes",
    [
        {"critique": 1}, {"score": 101}, {"seuil": 0}, {"verdict": "OUI"}, 
        {"fiche": (UN, "x")}, {"action": (UN,)}, {"contexte": UN},
        {"instant_ms": -1},
        {"marge_ms": 1.5}, {"reprises": -1}, {"signature": None},
    ],
)  # fmt: skip
def test_faits_incorrects(changes):
    with pytest.raises(ga.ErreurGraphe):
        replace(SAIN, **changes)


# --------------------------------------------------------------------------------------------------- audit du dossier
def test_chaque_champ_de_la_reprise_est_controle(sas):
    suspendu = sas.suspendre(VIRER, CONTEXTE)
    sas.reprendre(suspendu.identifiant, _decider(sas, suspendu))
    fichier = _fichier(sas, suspendu, sv.REPRISES)
    vraie = json.loads(fichier.read_bytes())
    for champ in vraie:
        fichier.write_text(json.dumps({**vraie, champ: "autre"}), encoding="utf-8")
        assert not sas.verifier(suspendu.identifiant)["valide"], champ
    corps = {nom: valeur for nom, valeur in vraie.items() if nom != "sceau"}
    for changes in (  # rescellées avec la clé : les liens et les règles doivent suffire
        {"statut": sv.REPRISE_REJETEE},
        {"statut": sv.REPRISE_EXPIREE, "decision": None},
        {"statut": "AUTRE"},
        {"decision": None},
        {"decision": {**vraie["decision"], "motif": "autre"}},
        {"action_sha256": DEUX},
        {"instant_ms": suspendu.expire_ms},
        {"theoremes": {**vraie["theoremes"], sv.NON_EXPIREE: ga.INDECIS}},
        {"demande_sha256": DEUX},
    ):
        faux = {**corps, **changes}
        faux["sceau"] = sv._signer(CLE, sv.SCHEMA_REPRISE, tc._canonique(faux))
        fichier.write_text(json.dumps(faux), encoding="utf-8")
        rendu = sas.verifier(suspendu.identifiant)
        assert rendu["valide"] == (changes.get("statut") == sv.REPRISE_EXPIREE), changes
    fichier.write_text(json.dumps(vraie), encoding="utf-8")
    assert sas.verifier(suspendu.identifiant)["verdict"] == sv.DOSSIER_VALIDE


def test_verifier_une_demande_ouverte(sas):
    suspendu = sas.suspendre(VIRER)
    assert sas.verifier(suspendu.identifiant)["statut"] == sv.EN_ATTENTE
    sas.deposer(_decider(sas, suspendu))
    assert sas.verifier(suspendu.identifiant)["statut"] == sv.DECIDEE


# ------------------------------------------------------------------------------------------- pont avec le graphe (74)
class Banque:
    """Quatre outils et le registre de ce qu'ils ont fait."""

    def __init__(self):
        self.faits = []

    def outils(self):
        def lire(client: str):
            self.faits.append(("lire", client))
            return {"solde": 5_000}

        def virer(client: str, montant: int):
            self.faits.append(("virer", client, montant))
            return {"reference": f"VIR-{montant}"}

        def avoir(client: str, montant: int):
            self.faits.append(("avoir", client, montant))
            return {"reference": "AVOIR"}

        def noter(texte: str):
            self.faits.append(("noter", texte))
            return {"note": texte}

        return (
            ga.OutilAgent("lire", lire, champs=("solde",), cout_max=10),
            ga.OutilAgent("virer", virer, champs=("reference",), replis=("avoir",), cout_max=20),
            ga.OutilAgent("avoir", avoir, champs=("reference",), cout_max=5),
            ga.OutilAgent("noter", noter, champs=("note",), cout_max=5),
        )


PROFILS = {**POLITIQUE.profils, "avoir": sv.LECTURE_SEULE}
NOTER = ga.ActionAgent("noter", {"texte": "fait"})
MISSION = ga.MissionAgent("Rembourser C-7", (LIRE, VIRER, NOTER), ("solde", "reference", "note"), {"client": "C-7"})


def _graphe(sas, banque, **options):
    return ga.GrapheAgentReflexif(banque.outils(), CLE, validation=sas, **options)


@pytest.fixture
def caisse(tmp_path):
    return _sas(tmp_path / "sas", sv.Politique(profils=PROFILS))


def test_mission_suspendue_puis_reprise_sans_perte_d_etat(caisse):
    banque, temoin = Banque(), Banque()
    pause = _graphe(caisse, banque).executer(MISSION)
    assert (pause.statut, pause.trace, pause.motif) == (ga.MISSION_SUSPENDUE, None, "")
    assert banque.faits == [("lire", "C-7")] and pause.resultat == {"solde": 5_000}
    fiche = pause.suspension.fiche.valeurs()
    assert fiche["objet"] == "Rembourser C-7" and "Outil de repli : avoir" in fiche["alternatives"]
    # Un autre programme : autre sas, autre graphe, rien en mémoire.
    ailleurs = _graphe(_sas(caisse.dossier, caisse.politique), banque)
    fin = ailleurs.reprendre(pause.suspension.identifiant, _decider(caisse, pause.suspension))
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and fin.reprise.autorisee
    assert banque.faits == [("lire", "C-7"), ("virer", "C-7", 1_200), ("noter", "fait")]
    sans_sas = ga.GrapheAgentReflexif(temoin.outils(), CLE).executer(MISSION)
    assert fin.etat == sans_sas.etat and fin.etat.empreinte == sans_sas.etat.empreinte
    trace = fin.trace.vers_dict()
    assert trace["decision_sha256"] == sans_sas.trace.vers_dict()["decision_sha256"]
    assert ga.verifier_trace(trace, CLE)["valide"] and trace["metriques"]["preuves"]["UNSAT"] == 3
    [validation] = trace["validations"]
    assert (validation["verdict"], validation["validateur"]) == (sv.APPROUVE, "alice")
    assert validation["fiche_sha256"] == pause.suspension.fiche.empreinte


def test_mission_sans_decision_reste_suspendue(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)
    attente = graphe.reprendre(pause.suspension.identifiant)
    assert attente.statut == ga.MISSION_SUSPENDUE and attente.reprise.statut == sv.EN_ATTENTE
    fausse = _decider(caisse, pause.suspension, humain=INTRUS)
    refus = graphe.reprendre(pause.suspension.identifiant, fausse)
    assert (refus.statut, refus.reprise.motif) == (ga.MISSION_SUSPENDUE, sv.VALIDATEUR_INCONNU)
    assert banque.faits == [("lire", "C-7")] and graphe.metriques()["suspensions"] == 1


def test_mission_modifiee_par_l_humain(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)
    decision = _decider(caisse, pause.suspension, sv.MODIFIE, modifications={"montant": 300})
    fin = graphe.reprendre(pause.suspension.identifiant, decision)
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and ("virer", "C-7", 300) in banque.faits and len(banque.faits) == 3
    trace = fin.trace.vers_dict()
    assert ga.verifier_trace(trace, CLE)["valide"]
    corps = {nom: valeur for nom, valeur in trace.items() if nom not in ("empreinte", "signature")}
    for validations in ([], [{**corps["validations"][0], "verdict": sv.APPROUVE}]):  # une action hors du plan se voit
        faux = ga.TraceAgent.sceller({**corps, "validations": validations}, CLE)
        assert ga.verifier_trace(faux.vers_dict(), CLE)["motif"] == ga.TRACE_INCOHERENTE


@pytest.mark.parametrize("cause", [ga.VALIDATION_REJETEE, ga.VALIDATION_EXPIREE])
def test_mission_refusee_l_agent_cherche_un_repli(caisse, cause):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)
    decision = _decider(caisse, pause.suspension, sv.REJETE, "pas de virement")
    if cause == ga.VALIDATION_EXPIREE:
        decision, caisse.horloge.instant = None, pause.suspension.expire_ms
    fin = graphe.reprendre(pause.suspension.identifiant, decision)
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and fin.resultat["reference"] == "AVOIR"
    assert banque.faits[:2] == [("lire", "C-7"), ("avoir", "C-7", 1_200)]
    assert "virer" not in {fait[0] for fait in banque.faits}
    [diagnostic] = fin.etat.diagnostics
    assert diagnostic.genre == cause and (cause == ga.VALIDATION_EXPIREE or "pas de virement" in diagnostic.detail)
    assert ga.verifier_trace(fin.trace.vers_dict(), CLE)["valide"]


def test_une_mission_reprise_deux_fois_ne_repart_pas(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)
    decision = _decider(caisse, pause.suspension)
    graphe.reprendre(pause.suspension.identifiant, decision)
    encore = graphe.reprendre(pause.suspension.identifiant, decision)
    assert encore.reprise.motif == sv.DEJA_CONSOMMEE and len(banque.faits) == 3


def test_deux_validations_dans_une_mission(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    second = ga.ActionAgent("virer", {"client": "C-8", "montant": 2_000})
    premiere = graphe.executer(replace(MISSION, plan=(VIRER, LIRE, second, NOTER)))
    deuxieme = graphe.reprendre(premiere.suspension.identifiant, _decider(caisse, premiere.suspension))
    assert deuxieme.statut == ga.MISSION_SUSPENDUE and deuxieme.suspension.action == second
    assert deuxieme.suspension.identifiant != premiere.suspension.identifiant
    ancienne = graphe.reprendre(deuxieme.suspension.identifiant, _decider(caisse, premiere.suspension))
    assert ancienne.reprise.motif == sv.FICHE_DIFFERENTE  # une approbation ne sert pas deux actions
    fin = graphe.reprendre(deuxieme.suspension.identifiant, _decider(caisse, deuxieme.suspension))
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and len(banque.faits) == 4
    trace = fin.trace.vers_dict()
    assert len(trace["validations"]) == 2 and ga.verifier_trace(trace, CLE)["valide"]


def test_modification_deja_jouee_ou_invalide(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    petit = ga.ActionAgent("virer", {"client": "C-7", "montant": 300})
    mission = replace(MISSION, plan=(petit, VIRER, NOTER))
    pause = graphe.executer(mission)
    pause = graphe.reprendre(pause.suspension.identifiant, _decider(caisse, pause.suspension))
    decision = _decider(caisse, pause.suspension, sv.MODIFIE, modifications={"montant": 300})
    fin = graphe.reprendre(pause.suspension.identifiant, decision)
    assert [fait for fait in banque.faits if fait[0] == "virer"] == [("virer", "C-7", 300)]
    assert "déjà été jouée" in fin.etat.diagnostics[0].detail
    assert ga.verifier_trace(fin.trace.vers_dict(), CLE)["valide"]
    pause = graphe.executer(MISSION)
    decision = _decider(caisse, pause.suspension, sv.MODIFIE, modifications={"montant": "trois cents"})
    fin = graphe.reprendre(pause.suspension.identifiant, decision)
    diagnostics = fin.etat.diagnostics
    assert diagnostics[0].genre == ga.ARGUMENTS_INVALIDES and len(banque.faits) >= 3
    assert not any(fait[0] == "virer" and fait[2] != 300 for fait in banque.faits)


def test_un_accord_aux_arguments_invalides_ne_sert_pas_a_l_action_suivante(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)
    decision = _decider(caisse, pause.suspension, sv.MODIFIE, modifications={"montant": "300"})
    encore = graphe.reprendre(pause.suspension.identifiant, decision)  # « 300 » corrigé en 300 : une autre action
    assert encore.statut == ga.MISSION_SUSPENDUE and encore.suspension.action.valeurs()["montant"] == 300
    assert encore.etat.diagnostics[0].genre == ga.ARGUMENTS_INVALIDES and banque.faits == [("lire", "C-7")]


def test_modification_egale_a_la_suite_du_plan_n_est_jouee_qu_une_fois(caisse):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    petit = ga.ActionAgent("virer", {"client": "C-7", "montant": 300})
    pause = graphe.executer(replace(MISSION, plan=(LIRE, VIRER, petit, NOTER)))
    decision = _decider(caisse, pause.suspension, sv.MODIFIE, modifications={"montant": 300})
    fin = graphe.reprendre(pause.suspension.identifiant, decision)
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and banque.faits.count(("virer", "C-7", 300)) == 1
    assert ga.verifier_trace(fin.trace.vers_dict(), CLE)["valide"]


def test_reprise_impossible_ne_consomme_rien(caisse, sas):
    banque = Banque()
    pause = _graphe(caisse, banque).executer(MISSION)
    decision = _decider(caisse, pause.suspension)
    sans_virement = ga.GrapheAgentReflexif(banque.outils()[:1], CLE, validation=caisse)
    with pytest.raises(ga.ErreurGraphe, match="outil absent"):
        sans_virement.reprendre(pause.suspension.identifiant, decision)
    with pytest.raises(ga.ErreurGraphe, match="pas de sas"):
        ga.GrapheAgentReflexif(banque.outils(), CLE).reprendre(pause.suspension.identifiant, decision)
    libre = caisse.suspendre(VIRER, CONTEXTE)
    with pytest.raises(ga.ErreurGraphe, match="ne suspend pas une mission"):
        _graphe(caisse, banque).reprendre(libre.identifiant, _decider(caisse, libre))
    assert caisse.etat(libre.identifiant)["statut"] == sv.EN_ATTENTE
    assert _graphe(caisse, banque).reprendre(pause.suspension.identifiant, decision).reprise.autorisee


@pytest.mark.parametrize("champ", ["jetons", "iteration", "etat_sha256", "plan", "resultats", "noeud"])
def test_etat_de_mission_altere_refuse(caisse, champ):  # la mission ne reprend pas sur un état faux
    contexte = _graphe(caisse, Banque()).executer(MISSION).suspension.contexte_valeurs()
    assert ga._degeler_etat(contexte["etat"]).empreinte == contexte["etat"]["etat_sha256"]
    faux = {"jetons": 0, "iteration": 1, "etat_sha256": UN, "plan": [], "resultats": [], "noeud": ga.OBSERVER}[champ]
    with pytest.raises(ga.ErreurGraphe, match="illisible"):
        ga._degeler_etat({**contexte["etat"], champ: faux})


def test_mission_forgee_refusee(caisse, usine):
    """Un agent ne fait pas valider une action pour en glisser une autre, ou des résultats inventés."""
    banque = Banque()
    contexte = _graphe(caisse, banque).executer(MISSION).suspension.contexte_valeurs()
    forgee = caisse.suspendre(NOTER, contexte)
    with pytest.raises(ga.ErreurGraphe, match="ne porte pas sur l'action"):
        _graphe(caisse, banque).reprendre(forgee.identifiant, _decider(caisse, forgee))
    with pytest.raises(usine.ToolError, match="seul le graphe"):
        _appeler(usine, "soumettre", {"action": "noter", "contexte": contexte})


def test_gel_impossible_l_action_ne_part_pas(caisse, monkeypatch):
    def en_panne(*_, **__):
        raise OSError("disque plein")

    monkeypatch.setattr(caisse, "suspendre", en_panne)
    banque = Banque()
    fin = _graphe(caisse, banque).executer(MISSION)
    assert fin.etat.diagnostics[0].genre == ga.VALIDATION_IMPOSSIBLE and fin.resultat["reference"] == "AVOIR"
    assert "virer" not in {fait[0] for fait in banque.faits}


def test_accord_trop_lent_l_action_ne_part_pas(caisse, monkeypatch):
    banque = Banque()
    graphe = _graphe(caisse, banque)
    pause = graphe.executer(MISSION)

    def trop_tard(*_):
        raise sv.PassageRefuse("accord périmé")

    monkeypatch.setattr(sv.Reprise, "franchir", trop_tard)
    fin = graphe.reprendre(pause.suspension.identifiant, _decider(caisse, pause.suspension))
    assert fin.etat.diagnostics[0].genre == ga.VALIDATION_EXPIREE and "virer" not in {f[0] for f in banque.faits}


def test_reprise_apres_une_correction(caisse):
    """La suspension survient au deuxième tour : diagnostics, échecs et itérations traversent la pause."""
    banque = Banque()

    def panne(client: str):
        raise ConnectionError("injoignable")

    outils = (ga.OutilAgent("source", panne, champs=("solde",), replis=("lire",), cout_max=3), *banque.outils())
    politique = sv.Politique(profils={**PROFILS, "source": sv.LECTURE_SEULE})
    sas = _sas(caisse.dossier, politique)
    mission = ga.MissionAgent(
        "Lire puis virer", (ga.ActionAgent("source", {"client": "C-7"}),), ("solde", "reference"),
        {"client": "C-7", "montant": 1_200},
    )  # fmt: skip
    graphe = ga.GrapheAgentReflexif(outils, CLE, validation=sas)
    pause = graphe.executer(mission)
    assert pause.statut == ga.MISSION_SUSPENDUE and pause.etat.iteration >= 1 and pause.etat.echecs
    fin = graphe.reprendre(pause.suspension.identifiant, _decider(sas, pause.suspension))
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and fin.etat.iteration == pause.etat.iteration
    assert fin.etat.diagnostics == pause.etat.diagnostics and ga.verifier_trace(fin.trace.vers_dict(), CLE)["valide"]


def test_memoire_inscrite_a_la_fin_seulement(caisse):
    memoire = mt.MemoireTravailAgent(CLE)
    banque = Banque()
    graphe = _graphe(caisse, banque, memoire=memoire)
    pause = graphe.executer(MISSION)
    assert len(memoire) == 0
    graphe.reprendre(pause.suspension.identifiant, _decider(caisse, pause.suspension))
    assert len(memoire) == 6 and "VIR-1200" in str(memoire.etapes)


def test_sans_sas_rien_ne_change():
    banque = Banque()
    fin = ga.GrapheAgentReflexif(banque.outils(), CLE).executer(MISSION)
    trace = fin.trace.vers_dict()
    assert fin.statut == ga.MISSION_CONVERGEE_Z3 and "validations" not in trace and fin.suspension is None


def test_agent_joignable_par_la_passerelle(caisse):
    passerelle = pa.PasserelleMCPA2A(CLE)
    passerelle.enregistrer_graphe("caissier", _graphe(caisse, Banque()), niveau="lecture")
    chef = passerelle.enregistrer_agent("chef", ["caissier/mener_mission"])
    mission = {"objectif": "Rembourser", "plan": [{"outil": "virer", "arguments": VIRER.valeurs()}]}
    rendu = passerelle.envoyer(chef, "caissier", "mener_mission", mission).reponse
    assert rendu["statut"] == ga.MISSION_SUSPENDUE and caisse.etat(rendu["demande"])["statut"] == sv.EN_ATTENTE


# ------------------------------------------------------------------------------------------------------------ latence
def test_reprise_sous_5_ms(tmp_path):
    sas = _sas(tmp_path, sv.Politique(profils=PROFILS), horloge=sv.horloge_systeme)
    banque, sorties = Banque(), []
    outils = banque.outils()
    virer = ga.OutilAgent(
        "virer", lambda client, montant: sorties.append(time.perf_counter_ns()) or {"reference": "V"},
        champs=("reference",),
    )  # fmt: skip
    graphe = ga.GrapheAgentReflexif((outils[0], virer, outils[3]), CLE, validation=sas)
    seules, missions = [], []
    for _ in range(60):
        suspendu = sas.suspendre(VIRER, {"etapes": ["x" * 200] * 100})
        reprise = sas.reprendre(suspendu.identifiant, _decider(sas, suspendu).vers_json())
        assert reprise.autorisee
        seules.append(reprise.duree_ms)
        pause = graphe.executer(MISSION)
        decision = _decider(sas, pause.suspension).vers_json()
        depart = time.perf_counter_ns()
        assert graphe.reprendre(pause.suspension.identifiant, decision).reprise.autorisee
        missions.append((sorties[-1] - depart) / 1e6)
    assert statistics.median(seules) < sv.BUDGET_REPRISE_MS and statistics.median(missions) < sv.BUDGET_REPRISE_MS


# -------------------------------------------------------------------------------------------------------- serveur MCP
@pytest.fixture
def usine(monkeypatch, tmp_path):
    from src import mcp_usine_gnj

    monkeypatch.setenv(sv.VARIABLE_CLE, CLE.hex())
    monkeypatch.setenv(ga.VARIABLE_CLE, CLE.hex())
    monkeypatch.setenv(sv.VARIABLE_DOSSIER, str(tmp_path / "sas"))
    monkeypatch.setenv(sv.VARIABLE_VALIDATEURS, str(tmp_path / "validateurs.json"))
    sv.RegistreValidateurs(tmp_path / "validateurs.json").ajouter("alice", ALICE.cle_publique)
    return mcp_usine_gnj


def _appeler(usine, mode, contenu="", outil="soumettre_validation_humaine") -> dict:
    rendu = asyncio.run(usine.serveur.call_tool(outil, {"mode": mode, "contenu_json": contenu}))
    return json.loads(rendu.content[0].text)


def test_mcp_expose_l_outil(usine):
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 42
    assert usine.OUTILS[-4] == "soumettre_validation_humaine" not in usine.OPERATIONS_STYMPHALE
    assert sv.VERSION == "1.67" and usine.VERSION == "1.70" and "v1.70" in usine.serveur.instructions
    assert "42 outils" in usine.__doc__ and "soumettre_validation_humaine" in usine.__doc__
    assert "soumettre_validation_humaine" in usine.serveur.instructions
    assert all(f"`{mode}`" in outils["soumettre_validation_humaine"].description for mode in sv.MODES)


def test_mcp_cycle_complet(usine):
    action = {"outil": "publier", "arguments": {"texte": "Bonjour"}}
    impact = {"niveau": "FAIBLE", "reversibilite": "IRREVERSIBLE", "externe": True}
    demande = _appeler(usine, "soumettre", {"action": action, "impact": impact, "contexte": CONTEXTE, "objet": "o"})
    assert demande["statut"] == sv.VALIDATION_REQUISE and demande["risque"]["niveau"] == sv.CRITIQUE
    assert demande["preuve"]["issue_z3"] == "SAT" and demande["demande"] in demande["commande_du_validateur"]
    identifiant = demande["demande"]
    assert _appeler(usine, "fiche", {"demande": identifiant})["texte"] == demande["texte"]
    assert _appeler(usine, "lister")["demandes"][0]["demande"] == identifiant
    assert _appeler(usine, "lister")["validateurs"] == ["alice"]
    assert _appeler(usine, "reprendre", {"demande": identifiant})["statut"] == sv.EN_ATTENTE
    sas = sv.sas_usine()
    decision = ALICE.decider(sas.lire(identifiant), sv.APPROUVE)
    rendu = _appeler(usine, "reprendre", {"demande": identifiant, "decision": decision.vers_dict()})
    assert (rendu["statut"], rendu["action"], rendu["contexte"]) == (sv.REPRISE_AUTORISEE_Z3, action, CONTEXTE)
    assert 0 < rendu["a_lancer_sous_ms"] <= sv.MARGE_MS
    assert _appeler(usine, "reprendre", {"demande": identifiant})["motif"] == sv.DEJA_CONSOMMEE
    assert _appeler(usine, "etat", {"demande": identifiant})["statut"] == sv.CONSOMMEE
    assert _appeler(usine, "verifier", {"demande": identifiant})["valide"]
    assert _appeler(usine, "lister", {"toutes": True})["demandes"] and not _appeler(usine, "lister")["demandes"]


def test_mcp_politique_de_l_exploitant(usine, tmp_path, monkeypatch):
    politique = tmp_path / "politique.json"
    profil = {"niveau": "FAIBLE", "donnees": "AUCUNE", "reversibilite": "REVERSIBLE"}
    politique.write_text(json.dumps({"seuil": 30, "profils": {"lire": profil}}), encoding="utf-8")
    monkeypatch.setenv(sv.VARIABLE_POLITIQUE, str(politique))
    assert _appeler(usine, "soumettre", {"action": "lire"})["statut"] == sv.EXECUTION_DIRECTE_Z3
    assert _appeler(usine, "soumettre", {"action": "autre"})["statut"] == sv.VALIDATION_REQUISE
    politique.write_text("{", encoding="utf-8")
    with pytest.raises(usine.ToolError, match="politique"):
        _appeler(usine, "soumettre", {"action": "lire"})


def test_mcp_preuves(usine):
    assert _appeler(usine, "prouver")["statut"] == ga.PROTOCOLE_CERTIFIE_Z3
    assert _appeler(usine, "prouver", {"score": 5, "critique": False})["statut"] == sv.DEPART_AUTORISE_Z3
    assert _appeler(usine, "prouver", {"signature": True})["violations"]


@pytest.mark.parametrize(
    ("mode", "contenu"),
    [
        ("signer", {}), ("approuver", {}), ("soumettre", {}), ("soumettre", {"action": 3}),
        ("soumettre", {"action": "x", "inconnu": 1}), ("soumettre", {"action": "x", "ttl_s": 0}),
        ("soumettre", {"action": "x", "impact": {"danger": 1}}), ("soumettre", {"action": "x", "alternatives": "y"}),
        ("soumettre", {"action": "x", "contexte": [1]}), ("reprendre", {}), ("reprendre", {"demande": "../x"}),
        ("reprendre", {"demande": "a" * 32}), ("etat", {}), ("fiche", {"demande": 3}), ("lister", {"toutes": 1}),
        ("prouver", {"score": 200}), ("verifier", {"demande": "a" * 32}), ("lister", "pas du json"),
    ],
)  # fmt: skip
def test_mcp_refuse_un_usage_incorrect(usine, mode, contenu):
    with pytest.raises(usine.ToolError):
        _appeler(usine, mode, contenu)


def test_mcp_mission_suspendue_puis_reprise(usine):
    plan = [{"outil": "rayons_x", "arguments": {"cible": "src/sas_validation_humaine.py::horloge_systeme"}}]
    mission = {"objectif": "Lire", "plan": plan, "validation": {"critiques": ["rayons_x"]}, "trace": False}
    pause = _appeler(usine, "executer", mission, "executer_agent_reflexif")
    assert pause["statut"] == ga.MISSION_SUSPENDUE and pause["fiche"]["action"]["outil"] == "rayons_x"
    with pytest.raises(usine.ToolError, match="executer_agent_reflexif"):
        _appeler(usine, "reprendre", {"demande": pause["demande"]})
    attente = _appeler(usine, "reprendre", {"demande": pause["demande"]}, "executer_agent_reflexif")
    assert (attente["statut"], attente["reprise"]["statut"]) == (ga.MISSION_SUSPENDUE, sv.EN_ATTENTE)
    sas = sv.sas_usine()
    sas.deposer(ALICE.decider(sas.lire(pause["demande"]), sv.APPROUVE))
    fin = _appeler(usine, "reprendre", {"demande": pause["demande"]}, "executer_agent_reflexif")
    assert fin["statut"] == ga.MISSION_CONVERGEE_Z3 and fin["trace"]["validations"][0]["validateur"] == "alice"
    directe = _appeler(usine, "executer", {**mission, "validation": {}}, "executer_agent_reflexif")
    assert directe["statut"] == ga.MISSION_CONVERGEE_Z3
    prudente = _appeler(usine, "executer", {**mission, "validation": {"seuil": 10}}, "executer_agent_reflexif")
    assert prudente["statut"] == ga.MISSION_SUSPENDUE


@pytest.mark.parametrize(
    ("mode", "contenu"),
    [
        ("reprendre", {}), ("reprendre", {"demande": "a" * 32}), ("reprendre", {"objectif": "x"}),
        ("executer", {"objectif": "x", "validation": {"critiques": ["absent"]}}),
        ("executer", {"objectif": "x", "validation": {"autre": 1}}),
        ("executer", {"objectif": "x", "validation": {"seuil": 0}}),
    ],
)  # fmt: skip
def test_mcp_mission_usage_incorrect(usine, mode, contenu):
    with pytest.raises(usine.ToolError):
        _appeler(usine, mode, contenu, "executer_agent_reflexif")
    libre = _appeler(usine, "soumettre", {"action": "x"})["demande"]
    with pytest.raises(usine.ToolError, match="ne suspend pas une mission"):
        _appeler(usine, "reprendre", {"demande": libre}, "executer_agent_reflexif")


# -------------------------------------------------------------------------------------------------- ligne de commande
PHRASE = "une phrase bien longue"


@pytest.fixture
def poste(monkeypatch, tmp_path):
    monkeypatch.setenv(sv.VARIABLE_CLE, CLE.hex())
    monkeypatch.setenv(sv.VARIABLE_DOSSIER, str(tmp_path / "sas"))
    monkeypatch.setenv(sv.VARIABLE_VALIDATEURS, str(tmp_path / "validateurs.json"))
    return tmp_path


def test_sans_terminal_personne_ne_signe(poste, capsys, monkeypatch):
    suspendu = sv.sas_usine().suspendre(VIRER)
    monkeypatch.setattr(sv.getpass, "getpass", lambda _: pytest.fail("phrase demandée"))
    assert sv.main(["--creer-validateur", "julien"]) == 2
    decider = ["--decider", suspendu.identifiant, "--validateur", "julien", "--verdict", sv.APPROUVE]
    assert sv.main(decider) == 2 and "terminal interactif exigé" in capsys.readouterr().err
    assert sv.sas_usine().etat(suspendu.identifiant)["statut"] == sv.EN_ATTENTE


def test_l_humain_lit_puis_signe_au_clavier(poste, capsys, monkeypatch):
    monkeypatch.setattr(sv, "_phrase", lambda _: PHRASE)
    assert sv.main(["--creer-validateur", "julien"]) == 0 and sv.main(["--creer-validateur", "julien"]) == 2
    assert b"ENCRYPTED" in (poste / "validateur-julien.pem").read_bytes()
    suspendu = sv.sas_usine().suspendre(VIRER, objet="Rembourser")
    capsys.readouterr()
    decider = ["--decider", suspendu.identifiant, "--validateur", "julien", "--verdict", sv.MODIFIE]
    assert sv.main([*decider, "--parametre", "montant=300", "--parametre", "client=C 9", "--motif", "plafond"]) == 0
    sortie = capsys.readouterr()
    assert "- montant : 1200 → 300" in sortie.err and json.loads(sortie.out)["modifications"] == {
        "montant": 300, "client": "C 9",
    }  # fmt: skip
    assert sv.main(["--lister"]) == 0 and sv.DECIDEE in capsys.readouterr().out
    assert sv.main(["--fiche", suspendu.identifiant]) == 0 and "## Impact" in capsys.readouterr().out
    reprise = sv.sas_usine().reprendre(suspendu.identifiant)
    assert reprise.action.valeurs() == {"client": "C 9", "montant": 300}
    assert sv.main(["--verifier", suspendu.identifiant]) == 0
    _fichier(sv.sas_usine(), suspendu, sv.REPRISES).write_text("{}", encoding="utf-8")
    assert sv.main(["--verifier", suspendu.identifiant]) == 1


def test_commande_mal_posee(poste, capsys, monkeypatch):
    monkeypatch.setattr(sv, "_phrase", lambda _: PHRASE)
    suspendu = sv.sas_usine().suspendre(VIRER)
    base = ["--decider", suspendu.identifiant]
    assert sv.main(base) == 2
    assert sv.main([*base, "--validateur", "absent", "--verdict", sv.APPROUVE]) == 2
    assert "--creer-validateur" in capsys.readouterr().err
    assert sv.main([*base, "--validateur", "absent", "--verdict", sv.MODIFIE, "--parametre", "montant"]) == 2
    assert sv.main(["--fiche", "a" * 32]) == 2
    phrases = iter(["une phrase bien longue", "une autre phrase longue"])
    monkeypatch.setattr(sv, "_phrase", lambda _: next(phrases))
    assert sv.main(["--creer-validateur", "julien"]) == 2 and "diffèrent" in capsys.readouterr().err


def test_protocole_et_demonstration(capsys):
    assert sv.main(["--protocole"]) == 0 and '"USAGE_UNIQUE"' in capsys.readouterr().out
    assert sv.main(["--demo"]) == 0
    rendu = json.loads(capsys.readouterr().out)
    assert rendu["conforme"] and rendu["mission"]["virements"] == 1 and rendu["dossier"]["valide"]


def test_banc_conforme():
    rendu = sv.executer_banc_sas(iterations=25)
    assert rendu["conforme"] and rendu["reprise"]["nombre"] == 25 and os.name in ("nt", "posix")
