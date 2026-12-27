"""Gouverneur budgétaire d'agents (v1.66, étape 77) : compte exact par session et par agent, réservation atomique,
bascule sur le GPU local au seuil, plafond prouvé par Z3, journal signé. Aucun appel réseau : serveur local et
fournisseur cloud sont simulés."""

from __future__ import annotations

import asyncio
import collections
import itertools
import json
import random
import threading
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction

import pytest

from src import gouverneur_budget_agent as gb
from src import graphe_agent_reflexif as ga
from src import routeur_finops_juge

CLE = b"budget-de-test-" * 3
OPUS, SONNET, HAIKU = "claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"
UN_EURO = {"unite": {"entree": "1", "sortie": "1"}}  # un token vaut un millionième d'euro : comptes de tête


class Serveur:
    """llama-server simulé : ce qu'il a reçu, ce qu'il répond."""

    def __init__(self, allume=True, usage=None, timings=None, erreur=None):
        self.allume, self.erreur, self.appels, self.sondes = allume, erreur, [], 0
        self.reponse = {
            "choices": [{"message": {"content": "réponse locale"}}],
            "usage": usage or {"prompt_tokens": 40, "completion_tokens": 10},
            "timings": timings,
        }

    def __call__(self, methode, url, corps, delai):
        assert url.startswith("http://127.0.0.1:8080/")
        if methode == "GET":
            self.sondes += 1
            if not self.allume:
                raise urllib.error.URLError(ConnectionRefusedError(10061, "refusée"))
            return {"status": "ok"}
        self.appels.append((corps, delai))
        if self.erreur:
            raise self.erreur
        return self.reponse


def _session(plafond="1", serveur=None, nom="essai", **reglages) -> gb.BudgetSession:
    reglages.setdefault("tarifs", UN_EURO)
    local = gb.ServeurLocal(transport=serveur or Serveur(), hors_ligne=False)
    return gb.BudgetSession(CLE, gb.ReglagesBudget.creer(plafond, **reglages), nom, local=local)


def _depenser(session, jetons, agent="a"):
    """Dépense exactement `jetons` millionièmes d'euro sur le cloud."""
    reservation = session.reserver_budget(agent, "unite", jetons, 0)
    assert reservation.route == gb.CLOUD and reservation.accordee
    return session.valider_depense(reservation, gb.Consommation(jetons))


# ------------------------------------------------------------------------------------------------ utilitaires et tarifs
def test_euros_exact():
    assert [gb.euros(n) for n in (0, 1, gb.PICO, 15 * gb.PICO // 10, -gb.PICO // 4)] == [
        "0",
        "0.000000000001",
        "1",
        "1.5",
        "-0.25",
    ]


def test_utilitaires_refusent_les_valeurs_douteuses():
    assert gb._entier(3, "n", 0, 5) == 3 and gb._nom("agent-1", "agent") == "agent-1"
    assert gb._nombre(0.1, "n", 0, 1) == Fraction(1, 10) == gb._nombre("0.1", "n", 0, 1)
    for valeur in (True, 1.0, "1", None, -1, 6):
        with pytest.raises(gb.ErreurBudget):
            gb._entier(valeur, "n", 0, 5)
    for valeur in ("", "a b", "é", "a\n", "-a", "x" * 65, None, 3):
        with pytest.raises(gb.ErreurBudget):
            gb._nom(valeur, "agent")
    for valeur in ("nan", "inf", "x", True, None, "1e999999", "1e-999999", "9" * 41, -1, 2, [1]):
        with pytest.raises(gb.ErreurBudget):
            gb._nombre(valeur, "n", 0, 1)


def test_dimensions_et_sommes():
    assert gb._dimensions((1, 2, 3)) == {"picoeuros": 1, "jetons": 2, "gpu_ms": 3}
    assert gb._montants((gb.PICO, 2, 3)) == {"euros": "1", "jetons": 2, "gpu_ms": 3}
    assert gb._somme((1, 2, 3), (1, 1, 1)) == (2, 3, 4) and gb._somme((1, 2, 3), (1, 1, 1), -1) == (0, 1, 2)


def test_grille_suit_les_prix_publics_du_routeur():
    """Même prix d'entrée que le routeur FinOps de l'étape 45, et sortie à cinq fois l'entrée."""
    assert set(gb.TARIFS_USD) == set(routeur_finops_juge.PRIX_ENTREE_USD_MTOK)
    for modele, prix in routeur_finops_juge.PRIX_ENTREE_USD_MTOK.items():
        entree, sortie, cinq, heure, lu = map(Fraction, gb.TARIFS_USD[modele])
        assert entree == Fraction(str(prix)) and sortie == 5 * entree
        assert (cinq, heure) == (entree * Fraction(5, 4), 2 * entree) and lu < entree


def test_grille_convertie_en_euros_arrondie_au_dessus():
    taux = Fraction(gb.USD_PAR_EURO)
    for modele, tarif in gb.grille_tarifaire().items():
        for nom, prix in zip(
            ("entree", "sortie", "cache_5m", "cache_1h", "cache_lu"), gb.TARIFS_USD[modele], strict=True
        ):
            exact = Fraction(prix) * 10**6 / taux
            assert exact <= getattr(tarif, nom) < exact + 1


def test_tarif_long_de_haiku():
    tarif = gb.grille_tarifaire()[HAIKU]
    assert tarif.pour(100_000) is tarif and tarif.pour(100_001).entree >= 5 * tarif.entree - 5
    session = _session("100", tarifs=None)
    courte, longue = (session.simuler("a", HAIKU, n, 1_000).cout_max for n in (100_000, 100_001))
    assert 4.9 < longue / courte < 5.1
    reservation = session.reserver_budget("a", HAIKU, 150_000, 0)
    assert session.valider_depense(reservation, gb.Consommation(100_000)).cout == 100_000 * tarif.entree
    reservation = session.reserver_budget("a", HAIKU, 150_000, 0)
    reel = gb.Consommation(1, cache_lu=100_000)  # le cache lu compte dans la longueur de l'invite
    assert session.valider_depense(reservation, reel).cout == tarif.long.entree + 100_000 * tarif.long.cache_lu


@pytest.mark.parametrize(
    "tarifs",
    [
        [],
        ["x"],
        {"m": {"entree": 1}},
        {"m": {"entree": 1, "sortie": 2, "remise": 1}},
        {"m": {"entree": -1, "sortie": 2}},
        {"m": {"entree": 1, "sortie": 2, "cache_lu": 3}},
        {"m": {"entree": 1, "sortie": 2_000}},
        {gb.MODELE_LOCAL: {"entree": 1, "sortie": 2}},
        {"local": {"entree": 1, "sortie": 2}},
        {"m\n": {"entree": 1, "sortie": 2}},
    ],
)
def test_tarifs_refuses(tarifs):
    if not tarifs:
        assert set(gb.ReglagesBudget.creer(1, tarifs={}).grille) == set(gb.TARIFS_USD)
        return
    with pytest.raises(gb.ErreurBudget):
        gb.ReglagesBudget.creer(1, tarifs=tarifs)


def test_tarifs_ajoutes_en_euros():
    grille = gb.ReglagesBudget.creer(
        1, tarifs={"mistral/large": {"entree": "0.5", "sortie": 1.5}, OPUS: UN_EURO["unite"]}
    ).grille
    assert grille["mistral/large"] == gb.Tarif(500_000, 1_500_000, 1_000_000, 1_000_000, 500_000)
    assert grille[OPUS].sortie == 10**6
    precis = {"m": {"entree": 2, "sortie": 4, "cache_1h": 3, "cache_lu": 1}}
    assert gb.ReglagesBudget.creer(1, tarifs=precis).grille["m"] == gb.Tarif(
        2 * 10**6, 4 * 10**6, 3 * 10**6, 3 * 10**6, 10**6
    )


@pytest.mark.parametrize(
    "reglages",
    [
        {"plafond_euros": -1},
        {"plafond_euros": "x"},
        {"plafond_euros": 2 * 10**6},
        {"plafond_euros": 1, "plafond_jetons": 1.5},
        {"plafond_euros": 1, "plafond_gpu_ms": -1},
        {"plafond_euros": 1, "seuil_alerte": "0.9"},
        {"plafond_euros": 1, "seuil_economique": 1.1},
        {"plafond_euros": 1, "usd_par_euro": 0},
    ],
)
def test_reglages_refuses(reglages):
    with pytest.raises(gb.ErreurBudget):
        gb.ReglagesBudget.creer(**reglages)


def test_reglages_aller_retour():
    reglages = gb.ReglagesBudget.creer("12.34", tarifs=UN_EURO)
    assert gb.ReglagesBudget.lire(json.loads(json.dumps(reglages.vers_dict()))) == reglages


# ------------------------------------------------------------------------------------------------------- consommation
def test_usage_de_l_api_claude():
    usage = {
        "input_tokens": 10,
        "output_tokens": 20,
        "cache_read_input_tokens": 30,
        "cache_creation_input_tokens": 50,
        "cache_creation": {"ephemeral_5m_input_tokens": 40, "ephemeral_1h_input_tokens": 10},
        "server_tool_use": {"web_search_requests": 2},
        "service_tier": "standard",
    }
    assert gb.Consommation.lire(usage) == gb.Consommation(10, 20, 40, 10, 30, 2)
    del usage["cache_creation"]
    assert gb.Consommation.lire(usage).cache_5m == 50 and gb.Consommation.lire(usage, "1h").cache_1h == 50
    assert gb.Consommation.lire({"prompt_tokens": 3, "completion_tokens": 4}, gpu_ms=9) == gb.Consommation(
        3, 4, gpu_ms=9
    )
    assert gb.Consommation.lire({"entree": 3, "sortie": 4, "gpu_ms": 2}).gpu_ms == 2


@pytest.mark.parametrize(
    "usage",
    [
        None,
        [],
        {},
        {"input_tokens": 1},
        {"output_tokens": 1},
        {"input_tokens": "1", "output_tokens": 1},
        {"input_tokens": 1, "output_tokens": -1},
        {"input_tokens": 1, "output_tokens": 1.0},
        {"input_tokens": True, "output_tokens": 1},
        {"prompt_tokens": 1},
        {"entree": 1},
        {"sortie": 1},
        {"entree": 1, "sortie": 1, "autre": 1},
        {"entree": 10**9, "sortie": 10**9},
    ],
)
def test_usage_illisible_n_est_jamais_un_zero(usage):
    with pytest.raises(gb.ErreurBudget):
        gb.Consommation.lire(usage)


def test_cout_exact_contre_un_calcul_en_fractions():
    session, tirage = _session("1000", tarifs=None), random.Random(77)
    taux = Fraction(gb.USD_PAR_EURO)
    for _ in range(40):
        modele = tirage.choice([OPUS, SONNET, "claude-fable-5-2"])
        reel = gb.Consommation(*(tirage.randrange(5_000) for _ in range(5)), tirage.randrange(3))
        reservation = session.reserver_budget("a", modele, reel.invite, reel.sortie, cache="1h", recherches_max=3)
        rendu = session.valider_depense(reservation, reel)
        prix = [Fraction(p) for p in gb.TARIFS_USD[modele]]
        attendu = (
            sum(
                p * n
                for p, n in zip(
                    prix, (reel.entree, reel.sortie, reel.cache_5m, reel.cache_1h, reel.cache_lu), strict=True
                )
            )
            / 10**6
            + Fraction(1, 100) * reel.recherches
        ) / taux
        assert attendu <= Fraction(rendu.cout, gb.PICO) <= attendu + Fraction(reel.jetons + 3, gb.PICO)
        assert not rendu.depassements


# ---------------------------------------------------------------------------------------- suivi, réservation, atomicité
def test_reserver_puis_regulariser():
    session = _session("1")
    reservation = session.reserver_budget("redacteur", "unite", 300_000, 200_000)
    assert reservation.accordee and (reservation.route, reservation.modele) == (gb.CLOUD, "unite")
    assert gb.euros(reservation.cout_max) == "0.5" and reservation.preuve.statut == gb.BUDGET_AUTORISE_Z3
    etat = session.etat()
    assert etat["reserve"] == {"euros": "0.5", "jetons": 500_000, "gpu_ms": 0} and etat["depense"]["euros"] == "0"
    assert etat["restant"]["euros"] == "0.5" and etat["taux"]["euros"] == 0.5 and etat["ouvertes"] == ["r2"]
    rendu = session.valider_depense(reservation, {"input_tokens": 100_000, "output_tokens": 20_000})
    assert (gb.euros(rendu.cout), rendu.jetons, gb.euros(rendu.rendu)) == ("0.12", 120_000, "0.5")
    etat = session.etat()
    assert etat["reserve"]["jetons"] == 0 and etat["depense"] == {"euros": "0.12", "jetons": 120_000, "gpu_ms": 0}
    assert etat["ouvertes"] == [] and etat["plafonds_tenus"]


def test_suivi_par_agent():
    session = _session("1")
    _depenser(session, 1_000, "redacteur")
    _depenser(session, 3_000, "critique")
    session.executer("critique", "local", "Bonjour")
    agents = session.etat()["agents"]
    assert agents["redacteur"]["euros"] == "0.001" and agents["redacteur"]["entree"] == 1_000
    assert (agents["critique"]["appels"], agents["critique"]["cloud"], agents["critique"]["local"]) == (2, 1, 1)
    assert agents["critique"]["entree"] == 3_040 and agents["critique"]["sortie"] == 10
    total = sum(Fraction(a["euros"]) for a in agents.values())
    assert total == Fraction(session.etat()["depense"]["euros"])


def test_une_reservation_ne_se_regle_qu_une_fois():
    session = _session()
    premiere, seconde = (session.reserver_budget("a", "unite", 100, 0) for _ in range(2))
    session.valider_depense(premiere, gb.Consommation(50))
    session.annuler_reservation(seconde.identifiant)
    avant = session.etat()
    for reservation in (premiere, seconde, "r99", "r2"):
        for action in (session.valider_depense, session.annuler_reservation):
            with pytest.raises(gb.ErreurBudget, match="inconnue, déjà"):
                action(reservation)
    assert session.etat() == avant and avant["reserve"]["jetons"] == 0 and avant["depense"]["jetons"] == 50


def test_usage_inconnu_compte_au_prix_fort():
    session = _session()
    for cache in gb.CACHES:
        reservation = session.reserver_budget("a", OPUS, 1_000, 500, cache=cache, recherches_max=2)
        rendu = session.valider_depense(reservation)
        assert rendu.estimee and rendu.cout == reservation.cout_max and not rendu.depassements


def test_usage_illisible_laisse_la_reservation_ouverte():
    session = _session()
    reservation = session.reserver_budget("a", "unite", 100, 0)
    with pytest.raises(gb.ErreurBudget):
        session.valider_depense(reservation, {"input_tokens": 1})
    assert session.etat()["ouvertes"] == [reservation.identifiant]


def test_concurrence_aucune_place_vendue_deux_fois():
    """Seize fils se disputent un plafond de cent places : cent accords, pas un de plus."""
    session = _session("0.01", Serveur(allume=False), seuil_alerte=1, seuil_economique=1)
    barriere = threading.Barrier(16)

    def tenter(_):
        barriere.wait()
        return [session.reserver_budget("a", "unite", 100, 0) for _ in range(10)]

    with ThreadPoolExecutor(16) as fils:
        recues = [r for lot in fils.map(tenter, range(16)) for r in lot]
    accordees = [r for r in recues if r.accordee]
    assert len(accordees) == 100 == len({r.identifiant for r in accordees})
    assert session.etat()["reserve"]["euros"] == "0.01" and session.etat()["restant"]["euros"] == "0"
    with ThreadPoolExecutor(16) as fils:
        list(fils.map(lambda r: session.valider_depense(r, gb.Consommation(100)), accordees))
    assert session.etat()["depense"]["euros"] == "0.01" and session.etat()["plafonds_tenus"]
    assert gb.verifier_journal(session.journal(), CLE, session.bilan())["valide"]


def test_reservations_ouvertes_et_journal_bornes(monkeypatch):
    monkeypatch.setattr(gb, "MAX_OUVERTES", 2)
    session = _session()
    ouvertes = [session.reserver_budget("a", "unite", 1, 0) for _ in range(3)]
    assert [r.motif for r in ouvertes] == ["", "", gb.TROP_DE_RESERVATIONS]
    monkeypatch.setattr(gb, "MAX_LIGNES", 4)
    session.annuler_reservation(ouvertes[0])
    assert session.reserver_budget("a", "unite", 1, 0).motif == gb.JOURNAL_PLEIN
    session.valider_depense(ouvertes[1])  # régler reste toujours possible
    assert gb.verifier_journal(session.journal(), CLE)["valide"]


def test_modele_sans_tarif_refuse():
    with pytest.raises(gb.ErreurBudget, match="modèle sans tarif"):
        _session().reserver_budget("a", "gpt-inconnu", 1, 1)


# --------------------------------------------------------------------------------------------- seuils et bascule locale
def test_bascule_automatique_au_seuil_de_85_pour_cent():
    serveur = Serveur(timings={"prompt_ms": 0.0, "predicted_ms": 0.0})
    session = _session("1", serveur)
    vus = []
    for part in (749_999, 1, 99_999, 1):
        _depenser(session, part)
        vus.append(session.mode)
    assert vus == [gb.NORMAL, gb.ALERTE, gb.ALERTE, gb.ECONOMIQUE] and serveur.sondes == 0
    reservation = session.reserver_budget("a", OPUS, 1_000, 100)
    assert (reservation.route, reservation.modele, reservation.bascule) == (
        gb.LOCAL,
        gb.MODELE_LOCAL,
        gb.SEUIL_ECONOMIQUE,
    )
    assert reservation.accordee and reservation.cout_max == 0 and reservation.vers_dict()["modele_demande"] == OPUS
    session.valider_depense(reservation, gb.Consommation(900, 100, gpu_ms=1_500))
    etat = session.etat()
    assert (
        etat["depense"] == {"euros": "0.85", "jetons": 851_000, "gpu_ms": 1_500}
        and etat["compteurs"]["bascules"] == 1
    )


def test_bascule_compte_les_reservations_en_cours():
    session = _session("1")
    ouverte = session.reserver_budget("a", "unite", 850_000, 0)
    assert session.mode == gb.ECONOMIQUE and session.reserver_budget("b", "unite", 1, 0).route == gb.LOCAL
    session.annuler_reservation(ouverte)
    assert session.mode == gb.NORMAL and session.reserver_budget("b", "unite", 1, 0).route == gb.CLOUD


def test_bascule_quand_l_appel_ne_tient_plus_sous_le_plafond():
    session = _session("1", plafond_jetons=2_000_000)
    _depenser(session, 500_000)
    reservation = session.reserver_budget("a", "unite", 500_001, 0)
    assert (reservation.route, reservation.bascule) == (gb.LOCAL, "PLAFOND_EUROS_ATTEINT") and reservation.accordee
    session.annuler_reservation(reservation)
    assert session.reserver_budget("a", "unite", 500_000, 0).route == gb.CLOUD  # l'égalité tient


def test_seuils_configurables():
    session = _session("1", seuil_alerte="0.1", seuil_economique="0.2")
    _depenser(session, 100_000)
    assert session.mode == gb.ALERTE
    _depenser(session, 100_000)
    assert session.reserver_budget("a", "unite", 1, 0).route == gb.LOCAL


def test_plafond_nul_session_entierement_locale():
    session = _session(0)
    assert session.executer("a", OPUS, "Bonjour").reservation.route == gb.LOCAL
    assert session.etat()["depense"]["euros"] == "0" and session.etat()["taux"]["euros"] is None


def test_serveur_local_eteint_l_appel_est_refuse_sans_retour_au_cloud():
    serveur = Serveur(allume=False)
    session = _session("1", serveur)
    _depenser(session, 900_000)
    appel = session.executer("a", "unite", "Bonjour", cloud=lambda *_: pytest.fail("le cloud est interdit"))
    assert (appel.statut, appel.motif) == (gb.APPEL_REFUSE, gb.SERVEUR_LOCAL_INDISPONIBLE) and serveur.sondes == 1
    assert session.etat()["compteurs"]["refus"] == 1 and session.etat()["reserve"]["jetons"] == 0
    serveur.allume = True
    assert session.executer("a", "unite", "Bonjour").statut == gb.APPEL_EXECUTE


@pytest.mark.parametrize("sante", [{"status": "loading model"}, {}, None, [], "ok"])
def test_serveur_local_pas_encore_pret(sante):
    assert not gb.ServeurLocal(transport=lambda *_: sante, hors_ligne=False).disponible()


def test_hors_ligne_et_adresse_distante(monkeypatch):
    monkeypatch.setenv("GBNF_MODE_HORS_LIGNE", "1")
    assert not gb.ServeurLocal(transport=Serveur()).disponible()
    with pytest.raises(gb.ErreurBudget, match="boucle locale"):
        gb.ServeurLocal("http://exemple.org:8080")


def test_modele_local_demande_directement():
    for nom in ("local", gb.MODELE_LOCAL, "qwen2.5-coder-7b-instruct"):
        reservation = _session().reserver_budget("a", nom, 10, 10)
        assert (reservation.route, reservation.modele, reservation.bascule) == (gb.LOCAL, gb.MODELE_LOCAL, "")


def test_plafonds_de_tokens_et_de_gpu():
    session = _session("1", plafond_jetons=1_000, plafond_gpu_ms=100_000)
    assert session.reserver_budget("a", "unite", 1_000, 1).motif == "PLAFOND_JETONS_ATTEINT"
    assert session.reserver_budget("a", "local", 1, 0, gpu_ms_max=100_001).motif == "PLAFOND_GPU_ATTEINT"
    session.valider_depense(session.reserver_budget("a", "local", 1, 0), gb.Consommation(1, gpu_ms=60_000))
    assert session.reserver_budget("a", "local", 1, 0).motif == "PLAFOND_GPU_ATTEINT"
    assert session.reserver_budget("a", "unite", 900, 99).accordee


# --------------------------------------------------------------------------------------------------------- preuve Z3
def test_protocole_prouve_et_chaque_regle_necessaire():
    verificateur = gb.VerifierPlafondBudgetZ3()
    rendu = verificateur.prouver_protocole()
    assert rendu["statut"] == ga.PROTOCOLE_CERTIFIE_Z3 and set(rendu["theoremes"]) == set(gb.THEOREMES)
    refutes = {garde: verificateur.prouver_protocole(garde)["refutes"] for garde in gb.GARDES}
    assert "PLAFOND_TENU" in refutes["PLAFOND"] and "PLAFOND_TENU" in refutes["BORNE_REELLE"]
    assert "COMPTES_POSITIFS" in refutes["UNICITE"] and refutes["BASCULE"] == ["SOUVERAINETE_ACQUISE"]
    with pytest.raises(gb.ErreurBudget):
        verificateur.prouver_protocole(["AUTRE"])


def _demande(**champs) -> gb.DemandeBudget:
    return gb.DemandeBudget(**{
        "depense": (0, 0, 0), "reserve": (0, 0, 0), "plafonds": (1_000, 1_000, 1_000), "economique": 10_000,
        "prix": (1, 2, 5), "maxima": (100, 100, 10, 100), **champs})  # fmt: skip


def test_au_picoeuro_pres():
    verificateur = gb.VerifierPlafondBudgetZ3()
    assert _demande().estimation == (350, 200, 100)
    for dimension, (nom, pire) in enumerate(zip(gb.INVARIANTS, (350, 200, 100), strict=False)):
        depense = [0, 0, 0]
        depense[dimension] = 1_000 - pire
        assert verificateur.verifier(_demande(depense=depense)).autorisee
        for champ in ("depense", "reserve"):
            depense[dimension] = 1_001 - pire
            preuve = verificateur.verifier(_demande(**{champ: depense}))
            assert (preuve.issue, preuve.violations, preuve.motif) == (ga.SAT, (nom,), gb.MOTIFS[nom])
            assert preuve.statut == gb.BUDGET_REFUSE_Z3 and preuve.contre_exemple["regle"] == nom


def test_contre_exemple_depasse_vraiment():
    preuve = gb.VerifierPlafondBudgetZ3().verifier(_demande(depense=(800, 0, 0)))
    trouve = preuve.contre_exemple
    cout = trouve["entree"] + 2 * trouve["sortie"] + 5 * trouve["recherches"]
    assert 800 + cout > 1_000 and trouve["cout_euros"] == gb.euros(cout)
    assert 0 <= trouve["entree"] <= 100 and 0 <= trouve["sortie"] <= 100 and 0 <= trouve["recherches"] <= 10


def test_z3_contre_un_oracle_au_hasard():
    """Deux mille demandes serrées autour des plafonds : Z3 accorde si, et seulement si, le pire cas tient."""
    verificateur, tirage, issues = gb.VerifierPlafondBudgetZ3(), random.Random(177), collections.Counter()
    for _ in range(2_000):
        plafonds = [tirage.randrange(60) for _ in range(3)]
        depense, reserve = ([tirage.randrange(12) for _ in range(3)] for _ in range(2))
        prix, maxima = [tirage.randrange(3) for _ in range(3)], [tirage.randrange(9) for _ in range(4)]
        seuil = tirage.choice((0, 5_000, 8_500, 10_000))
        cout = max(
            prix[0] * e + prix[1] * s + prix[2] * r
            for e in (0, maxima[0])
            for s in (0, maxima[1])
            for r in (0, maxima[2])
        )
        attendu = (
            depense[0] + reserve[0] + cout <= plafonds[0]
            and depense[1] + reserve[1] + maxima[0] + maxima[1] <= plafonds[1]
            and depense[2] + reserve[2] + maxima[3] <= plafonds[2]
            and not (cout and (depense[0] + reserve[0]) * 10_000 >= seuil * plafonds[0])
        )
        preuve = verificateur.verifier(_demande(depense=depense, reserve=reserve, plafonds=plafonds, prix=prix,
                                                maxima=maxima, economique=seuil))  # fmt: skip
        assert preuve.autorisee == attendu and ga.DIVERGENCE not in preuve.theoremes.values()
        issues[preuve.issue] += 1
    assert min(issues[ga.UNSAT], issues[ga.SAT]) > 300


def test_grands_montants_sans_debordement():
    haut = (gb.MAX_EUROS * gb.PICO, gb.MAX_JETONS, gb.MAX_GPU_MS)
    verificateur = gb.VerifierPlafondBudgetZ3()
    assert verificateur.verifier(
        _demande(plafonds=haut, prix=(10**9, 10**9, 0), maxima=(5 * 10**8, 5 * 10**8, 0, 0))
    ).autorisee
    assert not verificateur.verifier(_demande(plafonds=haut, depense=(gb.MAX_ENTIER, 0, 0))).autorisee
    with pytest.raises(gb.ErreurBudget):
        _demande(depense=(gb.MAX_ENTIER + 1, 0, 0))


def test_desaccord_ou_doute_refusent(monkeypatch):
    session = _session()
    vrai = gb._relire
    monkeypatch.setattr(gb, "_relire", lambda d: {**vrai(d), gb.PLAFOND_JETONS: False})
    reservation = session.reserver_budget("a", "unite", 1, 0)
    assert not reservation.accordee and reservation.motif == ga.PREUVE_INDECISE
    assert reservation.preuve.theoremes[gb.PLAFOND_JETONS] == ga.DIVERGENCE
    monkeypatch.setattr(gb, "_relire", vrai)
    moteur = gb.he._moteur()
    monkeypatch.setattr(type(moteur), "chercher", lambda *_: (None, None))
    reservation = session.reserver_budget("a", "unite", 1, 0)
    assert reservation.motif == ga.PREUVE_INDECISE and reservation.preuve.issue == ga.INCONNU
    assert session.etat()["reserve"]["jetons"] == 0
    assert gb.verifier_journal(session.journal(), CLE)["valide"]


def test_zero_depassement_sur_mille_operations_au_hasard():
    """Appels, abandons et concurrence mêlés : la dépense réelle ne passe jamais un plafond."""
    tirage, routes = random.Random(770), collections.Counter()
    for _ in range(25):
        plafond = tirage.randrange(1, 40)
        session = _session(Fraction(plafond, 1_000).__float__(), Serveur(allume=tirage.random() < 0.8),
                           plafond_jetons=tirage.randrange(5_000, 80_000), plafond_gpu_ms=300_000)  # fmt: skip
        ouvertes = []
        for _ in range(40):
            if ouvertes and tirage.random() < 0.5:
                r = ouvertes.pop(tirage.randrange(len(ouvertes)))
                e = r.engagement
                reel = gb.Consommation(tirage.randint(0, e.entree_max), tirage.randint(0, e.sortie_max),
                                       gpu_ms=tirage.randint(0, e.gpu_ms_max))  # fmt: skip
                session.valider_depense(
                    r, tirage.choice((reel, None))
                ) if tirage.random() < 0.8 else session.annuler_reservation(r)
            else:
                r = session.reserver_budget("a", tirage.choice(("unite", OPUS, "local")), tirage.randrange(4_000),
                                            tirage.randrange(1_000))  # fmt: skip
                routes[r.route, r.accordee] += 1
                ouvertes += [r] * r.accordee
            compte = session._compte
            engage = [d + r for d, r in zip(compte.depense, compte.reserve, strict=True)]
            assert all(e <= p for e, p in zip(engage, session.reglages.plafonds, strict=True))
        assert session.etat()["plafonds_tenus"] and session.etat()["compteurs"]["depassements"] == 0
        assert (
            gb.verifier_journal(session.journal(), CLE, session.bilan())["etat"]
            == gb._rejouer(session.journal(), CLE)[1].vers_dict()
        )
    assert all(routes[cas] > 20 for cas in ((gb.CLOUD, True), (gb.LOCAL, True), (gb.LOCAL, False)))


def test_un_appel_qui_ment_est_compte_en_entier_et_signale():
    session = _session("0.001")
    reservation = session.reserver_budget("a", "unite", 100, 100)
    rendu = session.valider_depense(reservation, gb.Consommation(100, 5_000))
    assert rendu.vers_dict()["depassements"] == ["euros", "jetons"]
    etat = session.etat()
    assert (
        etat["depense"]["euros"] == "0.0051" and not etat["plafonds_tenus"] and etat["restant"]["euros"] == "-0.0041"
    )
    assert session.reserver_budget("a", "unite", 1, 0).route == gb.LOCAL
    assert gb.verifier_journal(session.journal(), CLE)["etat"]["plafonds_tenus"] is False


def test_simuler_ne_bloque_rien():
    session = _session()
    avant = session.etat()
    rendu = session.simuler("a", "unite", 1_000, 0)
    assert rendu.accordee and not rendu.identifiant and session.etat() == avant and len(session.journal()) == 1


# ----------------------------------------------------------------------------------------------- appel de bout en bout
def test_executer_sur_le_cloud_puis_en_local():
    serveur = Serveur(timings={"prompt_ms": 0.0, "predicted_ms": 0.0})
    session, recus = _session("0.002", serveur), []

    def cloud(modele, messages, sortie_max):
        recus.append((modele, messages, sortie_max))
        return {"texte": "réponse cloud", "usage": {"input_tokens": 900, "output_tokens": 800}}

    premier = session.executer("a", "unite", "Bonjour", 900, cloud=cloud, entree_max=1_000)
    assert (premier.statut, premier.texte) == (
        gb.APPEL_EXECUTE,
        "réponse cloud",
    ) and premier.reservation.route == gb.CLOUD
    assert recus == [("unite", [{"role": "user", "content": "Bonjour"}], 900)]
    second = session.executer("a", "unite", "Bonjour", 900, cloud=cloud, delai_s=12)
    assert (second.texte, second.reservation.route) == ("réponse locale", gb.LOCAL) and len(recus) == 1
    corps, delai = serveur.appels[0]
    assert (
        corps["max_tokens"] == 900
        and delai == 12
        and second.reservation.engagement.gpu_ms_max == 12_000 + gb.MARGE_GPU_MS
    )
    assert second.regularisation.cout == 0 and second.regularisation.jetons == 50


def test_temps_de_gpu_lu_sur_le_serveur_sinon_a_l_horloge(monkeypatch):
    instants = iter(range(0, 10**12, 500 * 10**6))  # chaque lecture de l'horloge avance de 500 ms
    monkeypatch.setattr(gb.time, "perf_counter_ns", lambda: next(instants))
    for timings, attendu in (
        ({"prompt_ms": 100.2, "predicted_ms": 50.3}, 151),
        ({"prompt_ms": 400, "predicted_ms": 400}, 500),
        ({"prompt_ms": -1, "predicted_ms": 4}, 500),
        (None, 500),
        ("x", 500),
    ):
        local = gb.ServeurLocal(transport=Serveur(timings=timings), hors_ligne=False)
        assert local.generer([], 10, 5)[2] == attendu


def test_appel_en_echec_compte_au_prix_fort_sauf_s_il_n_est_pas_parti():
    session = _session("1")

    def echouer(erreur):
        def cloud(*_):
            raise erreur

        return session.executer("a", "unite", "Bonjour", 100, cloud=cloud, entree_max=100)

    perdu = echouer(TimeoutError("sans réponse"))
    assert perdu.statut == gb.APPEL_ECHOUE and "TimeoutError" in perdu.motif
    assert perdu.regularisation.estimee and perdu.regularisation.jetons == 200
    assert echouer(urllib.error.URLError(ConnectionRefusedError())).regularisation is None
    assert session.etat()["depense"]["jetons"] == 200 and session.etat()["ouvertes"] == []


@pytest.mark.parametrize(
    "reponse",
    [
        None,
        {},
        {"texte": 3, "usage": {}},
        {"texte": "ok"},
        {"texte": "ok", "usage": {"input_tokens": 1}},
        {"texte": "ok", "usage": {"tokens": 1}},
    ],
)
def test_reponse_sans_usage_lisible_comptee_au_prix_fort(reponse):
    session = _session("1")
    appel = session.executer("a", "unite", "Bonjour", 100, cloud=lambda *_: reponse, entree_max=100)
    assert appel.regularisation.estimee and appel.regularisation.jetons == 200 and session.etat()["ouvertes"] == []
    # un usage au format inconnu ne doit pas laisser la place bloquée
    assert appel.statut == (gb.APPEL_EXECUTE if reponse and reponse.get("texte") == "ok" else gb.APPEL_ECHOUE)


def test_sans_fournisseur_cloud_la_reservation_revient_a_l_hote():
    session = _session("1")
    appel = session.executer("a", "unite", "Bonjour")
    assert appel.statut == gb.A_EXECUTER and session.etat()["ouvertes"] == [appel.reservation.identifiant]


def test_borne_d_entree():
    assert gb.borne_entree("é" * 10) == gb.MARGE_INVITE + gb.MARGE_MESSAGE + len("user") + 20
    assert gb.lire_messages("x") == [{"role": "user", "content": "x"}]
    for faux in ("", [], [{"role": "user"}], [{"role": "user", "content": 1}], None):
        if faux == "":
            continue
        with pytest.raises(gb.ErreurBudget):
            gb.lire_messages(faux)


# ------------------------------------------------------------------------------------------------------------ journal
def _journal_type() -> gb.BudgetSession:
    session = _session("0.01", nom="audit")
    session.valider_depense(session.reserver_budget("a", "unite", 6_000, 0), gb.Consommation(5_000))
    session.annuler_reservation(session.reserver_budget("b", "unite", 100, 0))
    session.valider_depense(session.reserver_budget("b", "unite", 100, 100))
    _depenser(session, 3_300)
    session.executer("c", OPUS, "Bonjour")
    session.reserver_budget("c", "local", 10**7, 0)
    return session


def test_journal_chaine_signe_et_rejouable():
    session = _journal_type()
    journal = session.journal()
    types = [ligne["type"] for ligne in journal]
    assert set(types) == set(gb.LIGNES) and types[0] == gb.OUVERTURE
    assert all(b["precedent"] == a["empreinte"] for a, b in itertools.pairwise(journal))
    rendu = gb.verifier_journal(journal, CLE, session.bilan())
    etat = session.etat()
    assert rendu["valide"] and rendu["bilan_controle"] and rendu["lignes"] == len(journal) == etat.pop("lignes")
    assert rendu["tete"] == etat.pop("tete") and {"session": rendu["session"], **rendu["etat"]} == etat
    texte = "\n".join(json.dumps(ligne, ensure_ascii=False) for ligne in journal)
    assert gb.verifier_journal(texte, CLE)["valide"] and gb.verifier_journal(texte.encode(), CLE)["valide"]


def test_journal_ne_garde_ni_invite_ni_reponse():
    session = _session()
    session.executer(
        "a", "unite", "phrase-confidentielle", cloud=lambda *_: {"texte": "reponse-secrete", "usage": None}
    )
    texte = json.dumps(session.journal())
    assert "confidentielle" not in texte and "reponse-secrete" not in texte


def _chemins(objet, prefixe=()):
    if isinstance(objet, dict):
        for nom, valeur in objet.items():
            yield from _chemins(valeur, (*prefixe, nom))
    else:
        yield prefixe


def _alterer(ligne, chemin):
    *parents, dernier = chemin
    for nom in parents:
        ligne = ligne[nom]
    valeur = ligne[dernier]
    ligne[dernier] = (not valeur if type(valeur) is bool else valeur + 1 if type(valeur) is int else
                      f"{valeur}x" if type(valeur) is str else "x")  # fmt: skip


def test_toute_alteration_est_vue():
    session = _journal_type()
    journal = session.journal()
    for rang, ligne in enumerate(journal):
        for chemin in _chemins(ligne):
            copie = json.loads(json.dumps(journal))
            _alterer(copie[rang], chemin)
            rendu = gb.verifier_journal(copie, CLE)
            assert not rendu["valide"] and rendu["ligne"] in (rang + 1, rang + 2), chemin


def test_faux_refait_sans_la_cle_ou_ligne_deplacee():
    session = _journal_type()
    journal = session.journal()
    faux = json.loads(json.dumps(journal))
    corps = {k: v for k, v in faux[2].items() if k not in ("empreinte", "signature")}
    corps["consommation"]["entree"] = 1
    faux[2] = gb._sceller(corps, b"x" * 32)
    assert gb.verifier_journal(faux, CLE)["motif"] == ga.SCEAU_INVALIDE
    assert gb.verifier_journal(journal, b"x" * 32)["motif"] == ga.SCEAU_INVALIDE
    for casse in (journal[1:], journal[:2] + journal[3:], [journal[0], *journal[2:0:-1]], journal[:2] + journal[1:]):
        assert gb.verifier_journal(casse, CLE)["motif"] == ga.CHAINE_ROMPUE
    autre = _session("0.01", nom="autre").journal()
    assert not gb.verifier_journal(autre + journal[1:], CLE)["valide"]
    for illisible in ([], "", "{", [3], None, [{}], b"\xff"):
        assert gb.verifier_journal(illisible, CLE)["motif"] == ga.FORMAT_INVALIDE


def test_empreinte_remplacee_ou_journaux_greffes():
    journal = _journal_type().journal()
    faux = [*journal[:-1], {**journal[-1], "empreinte": "0" * 64}]
    assert gb.verifier_journal(faux, CLE)["motif"] == ga.EMPREINTE_DIFFERENTE
    greffe = journal[:3] + _journal_type().journal()[3:]  # même nom, mêmes rangs, même clé : une autre session
    rendu = gb.verifier_journal(greffe, CLE)
    assert (rendu["motif"], rendu["ligne"]) == (ga.CHAINE_ROMPUE, 4)


def test_preuve_annoncee_mais_plafond_franchi():
    """Un gouverneur saboté qui signe « prouvé » pour tout : le rejeu refait le contrôle et refuse."""
    session = _session("0.001")
    honnete = gb.VerifierPlafondBudgetZ3().verifier(_demande())

    class Sabote:
        def verifier(self, demande):
            return gb.PreuveBudget(demande, honnete.issue, honnete.theoremes, None, 0.0)

    session.verificateur = Sabote()
    assert session.reserver_budget("a", "unite", 1_001, 0).accordee
    rendu = gb.verifier_journal(session.journal(), CLE)
    assert (rendu["motif"], rendu["ligne"]) == (gb.JOURNAL_INCOHERENT, 2)


def _resceller(journal) -> list:
    """Le détenteur de la clé réécrit toute la chaîne : seul le rejeu peut encore le contredire."""
    neuf, precedent = [], "0" * 64
    for ligne in journal:
        corps = {k: v for k, v in ligne.items() if k not in ("empreinte", "signature")}
        neuf.append(gb._sceller({**corps, "precedent": precedent}, CLE))
        precedent = neuf[-1]["empreinte"]
    return neuf


@pytest.mark.parametrize(
    ("genre", "changer"),
    [
        (gb.REGULARISATION, lambda c: c["consommation"].update(entree=1)),
        (gb.REGULARISATION, lambda c: c["reel"].update(picoeuros=1)),
        (gb.REGULARISATION, lambda c: c["rendu"].update(jetons=1)),
        (gb.REGULARISATION, lambda c: c.update(depassements=["gpu_ms"])),
        (gb.REGULARISATION, lambda c: c.update(estimee=True)),
        (gb.RESERVATION, lambda c: c.update(reservation="r99")),
        (gb.RESERVATION, lambda c: c["engagement"].update(entree_max=10**8)),
        (gb.RESERVATION, lambda c: c["preuve"].update(issue_z3="SAT")),
        (gb.RESERVATION, lambda c: c["preuve"]["theoremes"].pop(gb.PLAFOND_GPU)),
        (gb.RESERVATION, lambda c: c["cumul"]["depense"].update(picoeuros=1)),
        (gb.RESERVATION, lambda c: c["cumul"].update(mode=gb.ECONOMIQUE)),
        (gb.ANNULATION, lambda c: c["rendu"].update(jetons=1)),
        (gb.REFUS, lambda c: c["engagement"].update(entree_max=1)),
        (gb.REFUS, lambda c: c.update(type="AUTRE")),
        (gb.REFUS, lambda c: c.update(session="autre")),
    ],
)
def test_rejeu_contredit_un_signataire_qui_triche(genre, changer):
    journal = _journal_type().journal()
    assert gb.verifier_journal(_resceller(journal), CLE)["valide"]
    changer(next(ligne for ligne in journal if ligne["type"] == genre))
    rendu = gb.verifier_journal(_resceller(journal), CLE)
    assert rendu["motif"] == gb.JOURNAL_INCOHERENT


def test_fin_de_journal_coupee_vue_par_le_bilan():
    session = _journal_type()
    journal, bilan = session.journal(), session.bilan()
    assert gb.verifier_journal(journal[:-1], CLE)["valide"]  # seul, un préfixe reste une chaîne juste
    assert gb.verifier_journal(journal[:-1], CLE, bilan)["motif"] == gb.JOURNAL_TRONQUE
    _depenser_local = session.executer("c", "local", "encore")
    assert _depenser_local.statut == gb.APPEL_EXECUTE
    assert gb.verifier_journal(session.journal(), CLE, bilan)["valide"]  # la session a continué depuis
    for faux in ({**bilan, "lignes": 1}, journal[0], {}, _session().bilan()):
        assert gb.verifier_journal(journal, CLE, faux)["motif"] == gb.BILAN_INVALIDE


def test_reprendre_une_session():
    session = _session("0.01", nom="longue")
    _depenser(session, 4_000)
    ouverte = session.reserver_budget("b", "unite", 3_000, 0)
    reprise = gb.BudgetSession.reprendre(session.journal(), CLE, session.bilan(), local=session.local)
    assert reprise.etat() == session.etat() and reprise.reglages == session.reglages
    assert reprise.reserver_budget("b", "unite", 3_001, 0).bascule == "PLAFOND_EUROS_ATTEINT"
    reprise.valider_depense(ouverte.identifiant, gb.Consommation(3_000))
    assert reprise.etat()["depense"]["euros"] == "0.007" and gb.verifier_journal(reprise.journal(), CLE)["valide"]
    with pytest.raises(gb.ErreurBudget, match=gb.JOURNAL_TRONQUE):
        gb.BudgetSession.reprendre(session.journal()[:-1], CLE, session.bilan())


def test_journal_rendu_est_une_copie():
    session = _session()
    session.journal()[0]["session"] = "autre"
    assert gb.verifier_journal(session.journal(), CLE)["valide"]


def test_session_exige_une_cle_et_des_reglages():
    for cle, reglages in ((b"courte", gb.ReglagesBudget.creer(1)), (CLE, {"plafond_euros": 1})):
        with pytest.raises(ga.ErreurGraphe):
            gb.BudgetSession(cle, reglages)


# ---------------------------------------------------------------------------------------- connecteur du graphe (étape 74)
def _graphe(session, *outils, **reglages) -> ga.GrapheAgentReflexif:
    return ga.GrapheAgentReflexif(outils, CLE, budget=session, **reglages)


def _mission(outil, arguments=None, attendus=("montant",)):
    return ga.MissionAgent("Donner le montant", (ga.ActionAgent(outil, arguments or {}),), attendus)


def test_graphe_reserve_et_compte_chaque_action():
    session = _session(plafond_jetons=1_000)
    outil = ga.OutilAgent("lire", lambda: ga.ResultatOutil({"montant": 3}, 120), champs=("montant",), cout_max=400)
    rendu = _graphe(session.agent("lecteur"), outil).executer(_mission("lire"))
    assert rendu.statut == ga.MISSION_CONVERGEE_Z3 and rendu.etat.jetons == 120
    etat, trace = session.etat(), rendu.trace.vers_dict()
    assert etat["agents"]["lecteur"]["sortie"] == 120 and etat["agents"]["lecteur"]["outil"] == 1
    assert etat["depense"] == {"euros": "0", "jetons": 120, "gpu_ms": 0} and etat["ouvertes"] == []
    assert trace["budget"]["tete"] == etat["tete"] and trace["budget"]["agent"] == "lecteur"
    assert ga.verifier_trace(trace, CLE)["valide"]


def test_graphe_action_refusee_n_est_pas_jouee_et_un_repli_est_trouve():
    session, joues = _session(plafond_jetons=500), []

    def jouer(nom):
        return lambda: joues.append(nom) or {"montant": 7}

    cher = ga.OutilAgent("cher", jouer("cher"), champs=("montant",), cout_max=501, replis=("sobre",))
    sobre = ga.OutilAgent("sobre", jouer("sobre"), champs=("montant",), cout_max=500)
    rendu = _graphe(session, cher, sobre).executer(_mission("cher"))
    assert rendu.statut == ga.MISSION_CONVERGEE_Z3 and joues == ["sobre"]
    assert [d.genre for d in rendu.etat.diagnostics] == [ga.BUDGET_REFUSE]
    assert "PLAFOND_JETONS_ATTEINT" in rendu.etat.diagnostics[0].detail
    assert ga.verifier_trace(rendu.trace.vers_dict(), CLE)["valide"] and rendu.etat.jetons == 500


def test_graphe_sans_repli_s_arrete_sans_rien_depenser():
    session = _session(plafond_jetons=10)
    outil = ga.OutilAgent("cher", lambda: pytest.fail("ne doit pas être joué"), cout_max=11)
    rendu = _graphe(session, outil).executer(_mission("cher", attendus=()))
    assert rendu.statut == ga.MISSION_ECHEC_BORNE and session.etat()["depense"]["jetons"] == 0


def test_graphe_echec_d_outil_compte_ce_qu_il_annonce():
    session = _session()

    def rater(annonce):
        def fonction():
            raise ga.EchecOutil("panne", annonce) if annonce is not None else ValueError("panne")

        return fonction

    for nom, annonce, attendu in (("a", 30, 30), ("b", None, 100), ("c", -1, 100)):
        avant = session.etat()["depense"]["jetons"]
        _graphe(session, ga.OutilAgent(nom, rater(annonce), cout_max=100)).executer(_mission(nom, attendus=()))
        assert session.etat()["depense"]["jetons"] - avant == attendu and session.etat()["ouvertes"] == []


def test_outil_gouverne_bascule_sans_que_l_agent_le_demande():
    session = _session("0.01")
    agent = session.agent("redacteur")

    def cloud(modele, messages, sortie_max):
        return {"texte": "cloud", "usage": {"input_tokens": 4_000, "output_tokens": 500}}

    demander = agent.outil("demander", "unite", cloud=cloud, entree_max=4_000, sortie_max=500)
    graphe, routes = _graphe(agent, demander), []
    for rang in range(4):
        rendu = graphe.executer(_mission("demander", {"invite": f"Question {rang}"}, ("texte",)))
        assert rendu.statut == ga.MISSION_CONVERGEE_Z3
        routes.append((rendu.resultat["route"], rendu.resultat["modele"]))
    assert routes == [(gb.CLOUD, "unite")] * 2 + [(gb.LOCAL, gb.MODELE_LOCAL)] * 2
    etat = session.etat()
    assert etat["depense"]["euros"] == "0.009" and etat["agents"]["redacteur"]["appels"] == 4  # pas de double compte
    assert etat["agents"]["redacteur"]["outil"] == 0


def test_outil_gouverne_ses_refus():
    session = _session("0", Serveur(allume=False))
    outil = session.agent("a").outil("demander", "unite", entree_max=200)
    with pytest.raises(ga.BudgetRefuse, match=gb.SERVEUR_LOCAL_INDISPONIBLE):
        outil.fonction("Bonjour")
    with pytest.raises(ga.EchecOutil, match="trop longue"):
        outil.fonction("x" * 200)
    sans_cloud = _session("1")
    with pytest.raises(ga.EchecOutil, match="aucun fournisseur"):
        sans_cloud.agent("a").outil("demander", "unite").fonction("Bonjour")
    assert sans_cloud.etat()["ouvertes"] == []
    en_panne = _session("0", Serveur(erreur=TimeoutError()))
    with pytest.raises(ga.EchecOutil) as refus:
        en_panne.agent("a").outil("demander", "unite", sortie_max=10).fonction("Bonjour")
    assert refus.value.jetons == en_panne.etat()["depense"]["jetons"] > 0


class _Conseiller:
    """Un modèle local simulé pour la réflexion du graphe."""

    source = "vulkan"

    def __init__(self):
        self.appels = 0

    def borne(self, etat, outils):
        return 900

    def proposer(self, etat, outils):
        self.appels += 1
        return ga.Proposition((ga.ActionAgent("bon", {}),), ga.MODELE_LOCAL, 300)


@pytest.mark.parametrize("plafond", [10_000, 800])
def test_reflexion_locale_sous_budget(plafond):
    session, conseiller = _session(plafond_jetons=plafond), _Conseiller()

    def panne():
        raise ga.EchecOutil("panne", 0)

    outils = (
        ga.OutilAgent("casse", panne, replis=("bon",)),
        ga.OutilAgent("bon", lambda: ga.ResultatOutil({"montant": 1})),
    )
    rendu = _graphe(session, *outils, reflexion=ga.LOCAL, conseiller_local=conseiller).executer(_mission("casse"))
    assert rendu.statut == ga.MISSION_CONVERGEE_Z3 and session.etat()["ouvertes"] == []
    source = rendu.etat.diagnostics[0].source
    if plafond == 800:  # le modèle ne peut pas être consulté : les règles gratuites prennent la main
        assert (conseiller.appels, source) == (0, "deterministe") and session.etat()["depense"]["jetons"] == 0
    else:
        assert (conseiller.appels, source) == (1, "vulkan") and session.etat()["agents"]["graphe"]["local"] == 1
        assert session.etat()["depense"]["jetons"] == 300 and session.etat()["depense"]["gpu_ms"] >= 1


def test_graphe_sans_budget_inchange():
    outil = ga.OutilAgent("lire", lambda: {"montant": 3}, champs=("montant",))
    rendu = ga.GrapheAgentReflexif([outil], CLE).executer(_mission("lire"))
    assert "budget" not in rendu.trace.vers_dict() and rendu.statut == ga.MISSION_CONVERGEE_Z3


# --------------------------------------------------------------------------------------------------------- outil MCP
@pytest.fixture
def usine(monkeypatch):
    from src import mcp_usine_gnj

    monkeypatch.setattr(gb, "_SESSIONS", {})
    monkeypatch.setenv("GBNF_MODE_HORS_LIGNE", "1")
    return mcp_usine_gnj


def _appeler(usine, mode, contenu, outil="gouverner_budget_agent") -> dict:
    rendu = asyncio.run(usine.serveur.call_tool(outil, {"mode": mode, "contenu_json": contenu}))
    blocs = getattr(rendu, "content", None) or rendu
    blocs = blocs[0] if isinstance(blocs, tuple) else blocs
    return json.loads(blocs[0].text)


def test_mcp_expose_l_outil(usine):
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 44 and usine.OUTILS[-7] == "gouverner_budget_agent"
    assert gb.VERSION == "1.66" and usine.VERSION == "1.72" and "v1.72" in usine.serveur.instructions
    assert "44 outils" in usine.__doc__ and "gouverner_budget_agent" in usine.__doc__
    assert "gouverner_budget_agent" in usine.serveur.instructions
    assert "gouverner_budget_agent" not in usine.OPERATIONS_STYMPHALE
    assert all(f"`{mode}`" in outils["gouverner_budget_agent"].description for mode in gb.MODES)


def test_mcp_cycle_complet(usine):
    ouverte = _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": "0.10"})
    assert ouverte["mode"] == gb.NORMAL and gb.MODELE_LOCAL in ouverte["modeles"] and OPUS in ouverte["modeles"]
    appel = {"session": "s", "agent": "redacteur", "modele": OPUS, "entree_max": 4_000, "sortie_max": 1_000}
    assert _appeler(usine, "prouver", appel)["reservation"] is None
    accord = _appeler(usine, "reserver", appel)
    assert (accord["statut"], accord["route"], accord["modele"]) == (gb.RESERVATION_ACCORDEE, "cloud", OPUS)
    assert accord["preuve"]["issue_z3"] == "UNSAT" and accord["cout_max_euros"].startswith("0.0336")
    usage = {"input_tokens": 4_000, "output_tokens": 1_000, "service_tier": "standard"}
    reglee = _appeler(usine, "regulariser", {"session": "s", "reservation": accord["reservation"], "usage": usage})
    assert reglee["cout_euros"] == accord["cout_max_euros"] and reglee["depassements"] == []
    annulee = _appeler(usine, "reserver", appel)
    assert (
        _appeler(usine, "annuler", {"session": "s", "reservation": annulee["reservation"]})["rendu"]["jetons"]
        == 5_000
    )
    rendu = _appeler(usine, "executer", {"session": "s", "modele": OPUS, "invite": "Bonjour", "sortie_max": 10})
    assert rendu["statut"] == gb.A_EXECUTER
    refus = _appeler(usine, "reserver", {**appel, "entree_max": 20_000})  # serveur local éteint
    assert (refus["statut"], refus["motif"], refus["bascule"]) == (
        gb.RESERVATION_REFUSEE,
        gb.SERVEUR_LOCAL_INDISPONIBLE,
        "PLAFOND_EUROS_ATTEINT",
    )
    etat = _appeler(usine, "etat", {"session": "s", "journal": True})
    assert etat["agents"]["redacteur"]["appels"] == 1 and len(etat["journal"]) == etat["lignes"]
    ailleurs = _appeler(usine, "verifier", {"journal": etat["journal"], "bilan": etat["bilan"]})
    assert ailleurs["valide"] and _appeler(usine, "verifier", {"session": "s"})["valide"]
    assert _appeler(usine, "fermer", {"session": "s"})["type"] == "BILAN"
    with pytest.raises(usine.ToolError, match="session inconnue"):
        _appeler(usine, "etat", {"session": "s"})


def test_mcp_executer_en_local(usine, monkeypatch):
    local = _session().local
    monkeypatch.setattr(gb, "ServeurLocal", lambda: local)
    _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": 0})
    rendu = _appeler(usine, "executer", {"session": "s", "agent": "a", "modele": OPUS, "invite": "Bonjour"})
    assert (rendu["statut"], rendu["texte"]) == (gb.APPEL_EXECUTE, "réponse locale")
    assert rendu["reservation"]["bascule"] == gb.SEUIL_ECONOMIQUE and rendu["regularisation"]["cout_euros"] == "0"


def test_mcp_un_nom_pris_ne_remet_pas_le_compteur_a_zero(usine, monkeypatch):
    _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": 1})
    with pytest.raises(usine.ToolError, match="déjà ouverte"):
        _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": 100})
    monkeypatch.setattr(gb, "MAX_SESSIONS", 1)
    with pytest.raises(usine.ToolError, match="fermer"):
        _appeler(usine, "ouvrir", {"session": "t", "plafond_euros": 1})


def test_mcp_preuve_du_protocole(usine):
    assert _appeler(usine, "prouver", "")["statut"] == ga.PROTOCOLE_CERTIFIE_Z3


@pytest.mark.parametrize(
    ("mode", "contenu"),
    [
        ("autre", {}),
        ("etat", {}),
        ("etat", {"session": "absente"}),
        ("etat", {"session": "s", "journal": 1}),
        ("ouvrir", {"session": "t"}),
        ("ouvrir", {"plafond_euros": 1}),
        ("ouvrir", {"session": "a/b", "plafond_euros": 1}),
        ("ouvrir", {"session": "t", "plafond_euros": 1, "tarifs": [1]}),
        ("ouvrir", {"session": "t", "plafond_euros": 1, "inconnu": 1}),
        ("reserver", {"session": "s", "modele": OPUS}),
        ("reserver", {"session": "s", "modele": [OPUS], "entree_max": 1, "sortie_max": 1}),
        ("reserver", {"session": "s", "modele": OPUS, "entree_max": -1, "sortie_max": 1}),
        ("reserver", {"session": "s", "modele": OPUS, "entree_max": 1, "sortie_max": 1, "cache": "2h"}),
        ("reserver", {"session": "s", "modele": OPUS, "entree_max": 1, "sortie_max": 1, "agent": None}),
        ("regulariser", {"session": "s"}),
        ("regulariser", {"session": "s", "reservation": ["r2"]}),
        ("regulariser", {"session": "s", "reservation": "r2", "usage": {}}),
        ("annuler", {"session": "s", "reservation": "r2"}),
        ("executer", {"session": "s", "modele": OPUS, "invite": 3}),
        ("verifier", {"journal": "x"}),
        ("verifier", {"journal": [], "bilan": 3}),
        ("fermer", {"session": 3}),
    ],
)
def test_mcp_refuse_un_usage_incorrect(usine, mode, contenu):
    _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": 1})
    with pytest.raises(usine.ToolError):
        _appeler(usine, mode, contenu)


def test_mcp_agent_reflexif_sous_budget(usine):
    _appeler(usine, "ouvrir", {"session": "s", "plafond_euros": 0, "plafond_jetons": 6_000})
    plan = [{"outil": "rayons_x", "arguments": {"cible": "src/gouverneur_budget_agent.py::euros"}}]
    mission = {"objectif": "Lire une fonction", "plan": plan, "budget": "s", "trace": False}
    premiere = _appeler(usine, "executer", mission, "executer_agent_reflexif")
    assert premiere["statut"] == ga.MISSION_CONVERGEE_Z3 and premiere["budget"]["session"] == "s"
    depense = _appeler(usine, "etat", {"session": "s"})["depense"]["jetons"]
    assert depense == premiere["jetons"] == premiere["budget"]["depense"]["jetons"] > 0
    gb.session_usine("s").valider_depense(
        gb.session_usine("s")._reserver(gb.Engagement("x", "x", gb.OUTIL, sortie_max=1_500))
    )
    seconde = _appeler(usine, "executer", mission, "executer_agent_reflexif")
    assert seconde["statut"] == ga.MISSION_ECHEC_BORNE and seconde["diagnostics"][0]["genre"] == ga.BUDGET_REFUSE
    with pytest.raises(usine.ToolError, match="session inconnue"):
        _appeler(usine, "executer", {**mission, "budget": "absente"}, "executer_agent_reflexif")


# -------------------------------------------------------------------------------------------- banc, ligne de commande
def test_banc_conforme():
    rendu = gb.executer_banc_budget(iterations=60)
    assert rendu["conforme"] and rendu["reserver"]["nombre"] == 60


def test_demonstration_tient_le_plafond():
    rendu = gb._demonstration()
    routes = [appel["route"] for appel in rendu["appels"]]
    bascule = routes.index("local")
    assert routes == ["cloud"] * bascule + ["local"] * (30 - bascule) and rendu["journal"] == gb.JOURNAL_VALIDE
    assert Fraction(rendu["etat"]["depense"]["euros"]) <= Fraction(1, 2) < Fraction(rendu["sans_gouverneur_euros"])


def test_ligne_de_commande(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("USINE_BUDGET_CLE", CLE.hex())
    assert gb.main(["--demo"]) == 0 and "SEUIL_ECONOMIQUE" in capsys.readouterr().out
    journal = tmp_path / "journal.jsonl"
    journal.write_text("\n".join(json.dumps(ligne) for ligne in _journal_type().journal()), encoding="utf-8")
    assert gb.main(["--verifier", str(journal)]) == 0
    journal.write_text(journal.read_text(encoding="utf-8").replace('"rang": 2', '"rang": 3'), encoding="utf-8")
    assert gb.main(["--verifier", str(journal)]) == 1
    assert gb.main(["--verifier", str(tmp_path / "absent.jsonl")]) == 2
