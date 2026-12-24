"""Tests de la synthèse neuro-symbolique d'hypothèses (v1.38, étape 49).

Hors ligne et sans GPU : le modèle local est un faux transport, jamais un serveur. Z3 est le vrai solveur. Le verrou
est le vrai Jumeau Adversaire (sous-processus isolé) là où le test porte sur la certification, un faux banc au
verdict choisi ailleurs. Registre et export vivent dans des dossiers temporaires : ni src/hypotheses_certifiees/ ni
Cerveau2 ne sont touchés.
"""
import ast
import asyncio
import hashlib
import json
import math
import random
import statistics
import types
from pathlib import Path

import pytest

from outils.generation_contrainte_gbnf import analyser_gbnf
from src import jumeau_adversaire_universel as jau
from src import synthese_neuro_symbolique as sn

pytest.importorskip("z3")

S = ("bruit", "facteur", "rendement")
VALIDE = "alpha = retard(facteur, 1)\nposition = borner(2 * a, -1, 1)"
SIMPLE = "alpha = retard(facteur, 1)\nposition = a"
BRUIT = "alpha = retard(bruit, 1)\nposition = a"
FUTUR = "alpha = retard(facteur, 0)\nposition = borner(2 * a, -1, 1)"
FRAGILE = "alpha = moy(rendement, 1, 5)\nposition = si(a > 0, 1, si(a < 0, -1, 0))"
ZONE_MORTE = "alpha = retard(facteur, 1)\nposition = si(abs(a) < 0.5, 0, a)"


def crible_factice(score=100, certifie=True, critiques=(), effets=(), sceau=True, erreur=None, cible=None):
    """Faux banc adversaire : rend un rapport scellé au verdict choisi et compte ses appels."""
    def crible(dossier, fichier):
        crible.appels.append(fichier)
        if erreur:
            raise erreur
        rapport = jau.sceller({"cible": {"nom": cible or f"{Path(dossier).name}/{fichier}::executer"},
                               "score": score, "certifie": certifie, "echecs_critiques": list(critiques),
                               "nominal": None, "effets_bloques": list(effets), "graine": jau.GRAINE_DEFAUT,
                               "empreinte_batterie": "factice"})
        return rapport if sceau else {**rapport, "score": 100, "certifie": True}
    crible.appels = []
    return crible


class Transport:
    """Faux llama-server : /health puis /completion, avec le relevé de tout ce qui lui est envoyé."""

    def __init__(self, reponses=(), sante="ok", panne=None):
        self.reponses, self.sante, self.panne, self.appels = list(reponses), sante, panne, []

    def __call__(self, methode, url, corps, delai):
        self.appels.append((methode, url, corps))
        if self.panne:
            raise self.panne
        if url.endswith("/health"):
            return {"status": self.sante}
        return {"content": self.reponses.pop(0) if self.reponses else ""}

    @property
    def invites(self):
        return [corps for methode, _, corps in self.appels if methode == "POST"]


def juger(formule, tmp_path, **options):
    """Une formule au cycle complet, faux banc par défaut : (ligne de l'hypothèse, rapport)."""
    options.setdefault("crible", crible_factice())
    options.setdefault("registre", tmp_path / "registre")
    rapport = sn.synthetiser([formule], exporter=False, **options)
    return rapport["hypotheses"][0], rapport


def series_plantees(n=400, graine=7):
    """Le facteur de la veille explique le rendement du jour ; rien d'autre."""
    rng = random.Random(graine)
    facteur = [round(rng.uniform(-1, 1), 6) for _ in range(n)]
    rendement = [0.0] + [round(0.01 * facteur[t - 1] + 0.005 * rng.gauss(0, 1), 8) for t in range(1, n)]
    return {"rendement": rendement, "facteur": facteur}


@pytest.fixture(scope="module")
def donnees():
    return sn.preparer_donnees()


@pytest.fixture(scope="module")
def cycle(tmp_path_factory):
    """Un cycle réel hors ligne, verrou du Jumeau compris, partagé par les tests qui ne font que le lire."""
    base = tmp_path_factory.mktemp("cycle")
    registre = sn.Registre(base / "registre")
    rapport = sn.synthetiser(candidats=8, hors_ligne=True, registre=registre, dossier_export=base / "coffre")
    return types.SimpleNamespace(base=base, registre=registre, rapport=rapport)


@pytest.fixture
def usine(tmp_path, monkeypatch):
    monkeypatch.setenv("HYPOTHESES_CERTIFIEES_CHEMIN", str(tmp_path / "registre"))
    monkeypatch.setenv("SYSTEME_IMMUNITAIRE_CHEMIN", str(tmp_path / "coffre"))
    return pytest.importorskip("src.mcp_usine_gnj")


# ------------------------------------------------------------------------------------- grammaire et génération

def test_grammaire_gbnf_analysable_et_fermee():
    source = sn.grammaire_gbnf(S)
    regles = analyser_gbnf(source).regles
    assert {"root", "ea", "ep", "acces", "serie", "nombre", "decalage", "fenetre"} <= set(regles)
    assert 'serie ::= "bruit" | "facteur" | "rendement"' in source and source == sn.grammaire_gbnf(reversed(S))
    assert sn.accepte_gbnf(VALIDE, S) and not sn.accepte_gbnf(VALIDE, ("rendement",))
    assert sn.accepte_gbnf("alpha = moy(prix_2, 1, 3)\nposition = a", ("prix_2", "rendement"))


def test_moteur_deterministe_toujours_dans_la_grammaire():
    famille = sn.moteur_deterministe(S)
    assert len(famille) == len(set(famille)) == 96 and famille == sn.moteur_deterministe(S)
    assert sorted(famille) == sorted(sn.moteur_deterministe(S, graine=1)) and famille != sn.moteur_deterministe(S, graine=1)
    for formule in famille:
        hyp = sn.analyser(formule, S)
        assert sn.accepte_gbnf(formule, S) and hyp.formule == formule and hyp.historique >= 1
        code = sn.generer_code(hyp)
        assert isinstance(ast.parse(code), ast.Module) and sn.juger_code(code) == []


def test_grammaire_et_analyseur_d_accord_sur_des_mutations():
    rng, famille = random.Random(49), sn.moteur_deterministe(S)
    alphabet, acceptees, ecarts = "abcdeimnorstux0123456789 ()+-*<>=,._\n", 0, []
    for _ in range(1500):
        f = rng.choice(famille)
        i, c = rng.randrange(len(f)), rng.choice(alphabet)
        mutee = rng.choice((f[:i] + f[i + 1:], f[:i] + c + f[i:], f[:i] + c + f[i + 1:]))
        try:
            sn.analyser(mutee, S)
            arbre = True
        except sn.ErreurSynthese:
            arbre = False
        if sn.accepte_gbnf(mutee, S) != arbre:
            ecarts.append(mutee)
        acceptees += arbre
    assert not ecarts and 20 < acceptees < 1400


@pytest.mark.parametrize("formule", [
    "alpha = retard(facteur, 1)",                                           # pas de règle de décision
    "position = a\nalpha = retard(facteur, 1)",                             # lignes inversées
    "alpha = exp(retard(facteur, 1))\nposition = a",                        # fonction hors langage
    "alpha = retard(cours, 1)\nposition = a",                               # série inconnue
    "alpha = retard(facteur, 1)\nposition = retard(facteur, 1)",            # une série dans la décision
    "alpha = a\nposition = a",                                              # la conviction dans l'alpha
    "alpha = retard(facteur, 1) * retard(facteur, 2)\nposition = a",        # produit de deux séries : non linéaire
    "alpha = retard(facteur, 1) / 2\nposition = a",                         # division
    "alpha = retard(facteur,1)\nposition = a",                              # espacement libre
    "alpha = retard(facteur, 1)\r\nposition = a",                           # fin de ligne CRLF
    "alpha = retard(facteur, 1)\nposition = a\nposition = 2 * a",           # troisième ligne
    "alpha = retard(facteur, 1)\nposition = a ; import os",                 # suite étrangère
    "alpha = __import__('os').system('x')\nposition = a",                   # code Python
    "alpha = 12345 * retard(facteur, 1)\nposition = a",                     # nombre hors format
    "alpha = moy(facteur, 1, 0)\nposition = a",                             # fenêtre vide
    "alpha = moy(facteur, 1, 100)\nposition = a",                           # fenêtre de plus de 99
    "alpha = si(retard(facteur, 1) > 0 et retard(facteur, 2) > 0 ou retard(facteur, 3) > 0, 1, 0)\nposition = a",
    "alpha = " + " + ".join(["retard(facteur, 1)"] * 7) + "\nposition = a",  # sept termes
    "alpha = " + "abs(" * 10 + "retard(facteur, 1)" + ")" * 10 + "\nposition = a",  # imbrication de 10 niveaux
])
def test_phrase_hors_grammaire_refusee(formule):
    with pytest.raises(sn.ErreurSynthese):
        sn.analyser(formule, S)
    if "abs(abs(abs(" not in formule:  # la profondeur est bornée par l'analyseur, la grammaire est hors contexte
        assert not sn.accepte_gbnf(formule, S)


def test_arbre_lectures_et_nom():
    hyp = sn.analyser("alpha = moy(rendement, 1, 5) - moy(rendement, 6, 20) + 0.5 * retard(facteur, 2)\n"
                      "position = si(abs(a) < 0.1, 0, borner(2 * a, -1, 1))", S)
    assert hyp.acces == [("moy", "rendement", 1, 5), ("moy", "rendement", 6, 20), ("retard", "facteur", 2, 1)]
    assert hyp.series == ("facteur", "rendement") and hyp.historique == 25
    assert hyp.nom == f"hyp_{hashlib.sha256(hyp.formule.encode()).hexdigest()[:12]}"
    assert hyp.alpha[0] == "add" and hyp.decision[0] == "si" and hyp.decision[4] == "abs(a) < 0.1"


def test_noms_de_series_controles():
    for refuse in (["si"], ["a"], ["Rendement"], ["prix-2"], [], [f"s{i}" for i in range(9)], [3]):
        with pytest.raises(sn.ErreurSynthese):
            sn.catalogue(refuse)
    assert sn.catalogue({"rendement": [], "prix_2": []}) == ("prix_2", "rendement")


def test_generateur_vulkan_contraint_par_la_grammaire():
    transport = Transport([VALIDE + "\n", SIMPLE])
    generateur = sn.Generateur(S, hors_ligne=False, transport=transport)
    propositions = generateur.proposer(3)
    assert propositions[:2] == [(VALIDE, "vulkan"), (SIMPLE, "vulkan")] and propositions[2][1] == "repli"
    assert all(sn.accepte_gbnf(f, S) for f, _ in propositions) and len({f for f, _ in propositions}) == 3
    premiere, seconde, *relances = transport.invites
    assert premiere["grammar"] == sn.grammaire_gbnf(S) and premiere["temperature"] == 0 and premiere["top_k"] == 1
    assert [(r["temperature"], r["seed"] - premiere["seed"]) for r in relances] == [(0, 0), (0.8, 1), (0.8, 2)]
    assert "aucune" in premiere["prompt"] and VALIDE.replace("\n", " ; ") in seconde["prompt"]
    assert all(url.startswith("http://127.0.0.1:8080/") for _, url, _ in transport.appels)
    assert generateur.bilan() == {"mode": "vulkan", "motif": None, "vulkan": 2, "hors_grammaire": 3, "doublons": 0}


def test_generateur_ecarte_les_sorties_hors_grammaire_et_les_doublons():
    tronquee = "alpha = moy(rendement, 1, 5) - moy(rendement,"
    generateur = sn.Generateur(S, hors_ligne=False, transport=Transport([VALIDE, VALIDE, tronquee, SIMPLE]))
    propositions = generateur.proposer(4)
    assert [voie for _, voie in propositions] == ["vulkan", "vulkan", "repli", "repli"]  # la relance a abouti
    assert all(sn.accepte_gbnf(f, S) for f, _ in propositions) and tronquee not in dict(propositions)
    assert generateur.bilan()["doublons"] == 1 and generateur.bilan()["hors_grammaire"] == 4


def test_generateur_repli_hors_ligne_serveur_arrete_ou_url_distante():
    attendu = [(f, "repli") for f in sn.moteur_deterministe(S)[:5]]
    muet = Transport([VALIDE])
    hors_ligne = sn.Generateur(S, transport=muet)  # GBNF_MODE_HORS_LIGNE=1 pendant les tests
    assert hors_ligne.proposer(5) == attendu and muet.appels == [] and hors_ligne.bilan()["motif"] == "hors ligne"
    distant = sn.Generateur(S, hors_ligne=False, url="http://example.com:8080", transport=muet)
    assert distant.proposer(5) == attendu and muet.appels == [] and "ErreurGardeFou" in distant.bilan()["motif"]
    for transport in (Transport(panne=ConnectionRefusedError("arrêté")), Transport(sante="loading model")):
        arrete = sn.Generateur(S, hors_ligne=False, transport=transport)
        assert arrete.proposer(5) == attendu and arrete.bilan()["mode"] == "repli" and not transport.invites


# ------------------------------------------------------------------------------------- filtre formel Z3

def test_preuve_d_une_hypothese_saine():
    certificat = sn.prouver(sn.analyser(VALIDE, S))
    assert certificat["verdict"] == sn.PROUVE and certificat["motifs"] == [] and certificat["z3"]
    assert [i["nom"] for i in certificat["invariants"]] == [
        "coherence_logique", "anti_look_ahead", "bornes_securite", "coherence_decision", "non_degenerescence"]
    assert all(i["verdict"] == sn.PROUVE for i in certificat["invariants"])
    assert certificat["formule_sha256"] == hashlib.sha256(VALIDE.encode()).hexdigest()


@pytest.mark.parametrize(("formule", "invariant", "fragment"), [
    ("alpha = si(retard(facteur, 1) > 0.5 et retard(facteur, 1) < 0.2, 1, 0)\nposition = a",
     "coherence_logique", "jamais vraie (contradiction)"),
    ("alpha = si(retard(facteur, 1) <= 1, retard(facteur, 1), 0)\nposition = a", "coherence_logique", "toujours vraie"),
    ("alpha = si(retard(facteur, 1) > 0, si(retard(facteur, 1) < -0.1, 1, 0.5), -0.5)\nposition = a",
     "coherence_logique", "retard(facteur, 1) < -0.1"),
    ("alpha = retard(facteur, 1)\nposition = si(a > 2, 1, a)", "coherence_logique", "a > 2"),
    ("alpha = retard(facteur, 1)\nposition = borner(a, 1, -1)", "coherence_logique", "bornes inversées"),
    (FUTUR, "anti_look_ahead", "lit facteur[t]"),
    ("alpha = retard(rendement, -1)\nposition = a", "anti_look_ahead", "lit rendement[t+1]"),
    ("alpha = moy(facteur, 0, 3)\nposition = a", "anti_look_ahead", "moy(facteur, 0, 3) lit facteur[t]"),
    ("alpha = retard(facteur, 1) + 0 * retard(rendement, -2)\nposition = a", "anti_look_ahead", "refusée quand même"),
    ("alpha = retard(facteur, 1)\nposition = 2 * a", "bornes_securite", "hors de [-1, 1]"),
    ("alpha = retard(facteur, 1)\nposition = borner(3 * a, -1.5, 1.5)", "bornes_securite", "hors de [-1, 1]"),
    ("alpha = retard(facteur, 1)\nposition = -1 * a", "coherence_decision", "renverse"),
    ("alpha = retard(facteur, 1)\nposition = borner(a + 0.1, -1, 1)", "coherence_decision", "sans conviction"),
    ("alpha = 0.5\nposition = a", "non_degenerescence", "position constante"),
    ("alpha = 0.05 * retard(facteur, 1)\nposition = si(abs(a) < 0.1, 0, a)", "non_degenerescence", "constante"),
])
def test_z3_refute_une_formule_qui_viole_une_contrainte(formule, invariant, fragment, tmp_path):
    hyp = sn.analyser(formule, S)  # la phrase est bien dans la grammaire : c'est la preuve qui la rejette
    certificat = sn.prouver(hyp)
    fautif = next(i for i in certificat["invariants"] if i["nom"] == invariant)
    assert certificat["verdict"] == sn.REFUTE and fautif["verdict"] == sn.REFUTE and fragment in fautif["detail"]
    crible = crible_factice()
    ligne, rapport = juger(formule, tmp_path, crible=crible)
    assert ligne["statut"] == "rejetee" and ligne["etape"] == "preuve" and "statistiques" not in ligne
    assert any(fragment in m for m in ligne["motifs"]) and rapport["rejets"]["preuve"] == 1
    assert crible.appels == [] and rapport["registre"] == {**rapport["registre"], "certifiees": 0, "essais": 0}
    assert not list((tmp_path / "registre").glob("**/hyp_*.py"))


def test_reel_exact_sans_arrondi_binaire():
    ctx = sn.z3.Context()
    for nombre, fraction in (("0.1", (1, 10)), ("-1.5", (-3, 2)), ("0.0001", (1, 10000)), (1e-05, (1, 100000)),
                             (0.15, (3, 20)), (3, (3, 1)), ("-0", (0, 1))):
        valeur = sn._reel(nombre, ctx)
        assert (valeur.numerator_as_long(), valeur.denominator_as_long()) == fraction
    resultat, _ = sn._resoudre(ctx, sn._reel("0.1", ctx) + sn._reel("0.2", ctx) != sn._reel("0.3", ctx))
    assert resultat == sn.z3.unsat and 0.1 + 0.2 != 0.3  # exact dans le solveur, pas en flottants
    seuil = sn.prouver(sn.analyser("alpha = retard(facteur, 1)\nposition = borner(a + 0.1 + 0.2 - 0.3, -1, 1)", S))
    assert seuil["verdict"] == sn.PROUVE  # un arrondi binaire donnerait une position non nulle sans conviction


def test_contre_exemples_exploitables():
    fuite = sn.prouver(sn.analyser(FUTUR, S))["invariants"][1]["contre_exemple"]
    (monde_a, monde_b), (position_a, position_b) = fuite["futur"]["facteur[t]"], fuite["positions"]
    assert fuite["passe"] == "identique" and monde_a != monde_b and position_a != position_b
    assert position_a == pytest.approx(sn._borner(2 * monde_a, -1, 1)) and position_b == pytest.approx(
        sn._borner(2 * monde_b, -1, 1))
    bornes = sn.prouver(sn.analyser("alpha = retard(facteur, 1)\nposition = 1.5 * a", S))["invariants"][2]
    exemple = bornes["contre_exemple"]
    assert -1 <= exemple["a"] <= 1 < abs(exemple["position"]) and exemple["position"] == pytest.approx(1.5 * exemple["a"])
    neutralisee = sn.prouver(sn.analyser("alpha = retard(facteur, 1) + 0 * retard(rendement, 0)\nposition = a", S))
    assert "contre_exemple" not in neutralisee["invariants"][1] and neutralisee["verdict"] == sn.REFUTE


def test_les_preuves_portent_sur_le_domaine_declare():
    hyp = sn.analyser("alpha = si(retard(facteur, 1) > 2, 1, -1)\nposition = a", S)
    assert sn.prouver(hyp)["verdict"] == sn.REFUTE  # facteur borné à [-1, 1] : la condition ne peut pas être vraie
    assert sn.prouver(hyp, {"facteur": (-5.0, 5.0)})["verdict"] == sn.PROUVE


def test_preuve_en_echec_ferme(monkeypatch, tmp_path):
    hyp = sn.analyser(VALIDE, S)
    with monkeypatch.context() as m:
        m.setattr(sn, "_resoudre", lambda ctx, *contraintes: (sn.z3.unknown, None))  # délai du solveur dépassé
        indecis = sn.prouver(hyp)
        assert indecis["verdict"] == sn.INDETERMINE and len(indecis["motifs"]) == 4
    with monkeypatch.context() as m:
        m.setattr(sn, "Z3_DISPONIBLE", False)
        absent = sn.prouver(hyp)
        assert absent["verdict"] == sn.INDETERMINE and absent["z3"] is None and "z3-solver" in absent["motifs"][0]
        ligne, _ = juger(VALIDE, tmp_path)
        assert ligne["statut"] == "rejetee" and ligne["etape"] == "preuve"
    with monkeypatch.context() as m:
        m.setattr(sn, "_inv_bornes", None)
        m.setattr(sn, "INVARIANTS", (("bornes_securite", lambda *a: 1 / 0),))
        assert sn.prouver(hyp)["invariants"][0]["verdict"] == sn.INDETERMINE


# ------------------------------------------------------------------------------------- filtre statistique (DSR)

def test_dsr_formule_de_reference():
    normale = statistics.NormalDist()
    seul = sn.sharpe_deflate(0.1, 1001)
    assert seul == {"dsr": pytest.approx(normale.cdf(0.1 * math.sqrt(1000) / math.sqrt(1.005)), abs=1e-9),
                    "sharpe_seuil": 0.0, "essais": 1}
    essais = [0.02, -0.03, 0.05, 0.0, 0.1, -0.01, 0.04, 0.03, -0.02, 0.06]
    seuil = statistics.stdev(essais) * ((1 - 0.5772156649) * normale.inv_cdf(0.9)
                                        + 0.5772156649 * normale.inv_cdf(1 - 1 / (10 * math.e)))
    assert sn.sharpe_attendu_max(essais) == pytest.approx(seuil, rel=1e-9) and 0.05 < seuil < 0.08
    deflate = sn.sharpe_deflate(0.1, 1001, essais=essais)
    assert deflate["essais"] == 10 and deflate["sharpe_seuil"] == pytest.approx(seuil, abs=1e-9)
    assert deflate["dsr"] == pytest.approx(normale.cdf((0.1 - seuil) * math.sqrt(1000) / math.sqrt(1.005)), abs=1e-9)
    assert deflate["dsr"] < seul["dsr"]  # plus d'essais : même Sharpe, moins de confiance
    queues = sn.sharpe_deflate(0.1, 1001, asymetrie=-2.0, kurtosis=12.0)
    assert queues["dsr"] < seul["dsr"] < sn.sharpe_deflate(0.1, 4001)["dsr"]
    assert sn.sharpe_deflate(0.0, 1001)["dsr"] == pytest.approx(0.5) and sn.sharpe_deflate(-0.1, 1001)["dsr"] < 0.01
    assert sn.sharpe_deflate(0.3, 1)["dsr"] == 0.0 and sn.sharpe_attendu_max([0.2]) == 0.0


def test_rejet_statistique_si_dsr_sous_le_seuil(tmp_path):
    crible = crible_factice()
    ligne, rapport = juger(BRUIT, tmp_path, crible=crible)
    stats = ligne["statistiques"]
    assert ligne["preuve"]["verdict"] == sn.PROUVE  # la formule est saine : c'est la statistique qui la rejette
    assert ligne["statut"] == "rejetee" and ligne["etape"] == "statistique" and stats["dsr"] < sn.SEUIL_DSR
    assert "DSR" in ligne["motifs"][0] and "0,95" in ligne["motifs"][0] and stats["observations"] == 1999
    assert crible.appels == [] and rapport["registre"]["essais"] == 1 and rapport["certifiees"] == 0
    assert not list((tmp_path / "registre").glob("**/hyp_*.py"))
    assert sn.Registre(tmp_path / "registre").lire()["rejets"][ligne["nom"]]["etape"] == "statistique"


def test_rejeu_aligne_sans_lecture_du_jour(donnees):
    rng = random.Random(3)
    facteur = [rng.choice((-0.5, 0.5)) for _ in range(600)]
    rendement = [0.0] + [0.01 * facteur[t - 1] + 0.002 * rng.gauss(0, 1) for t in range(1, 600)]
    locales = sn.preparer_donnees({"rendement": rendement, "facteur": facteur})
    veille, avant_veille = (sn.evaluer(sn.analyser(f"alpha = retard(facteur, {d})\nposition = a", ("facteur", "rendement")),
                                       locales) for d in (1, 2))
    assert veille["sharpe"] > 1 and abs(avant_veille["sharpe"]) < 0.15
    assert veille["observations"] == 599 and avant_veille["observations"] == 598
    hyp = sn.analyser("alpha = moy(facteur, 3, 10)\nposition = a", S)
    decidees = sn.positions(hyp, donnees)
    assert hyp.historique == 12 and decidees[:12] == [0.0] * 12 and len(decidees) == donnees.observations
    assert decidees[500] == pytest.approx(sum(donnees.series["facteur"][488:498]) / 10, abs=1e-12)


def test_frais_exposition_et_cas_sans_resultat(donnees):
    hyp = sn.analyser(VALIDE, S)
    sans, avec = sn.evaluer(hyp, donnees, frais=0.0), sn.evaluer(hyp, donnees, frais=0.002)
    assert sans["sharpe"] > avec["sharpe"] > 0 and sans["rotation_moyenne"] == avec["rotation_moyenne"] > 0
    assert 0 < sans["exposition_moyenne"] <= 1 and sans["sharpe_annualise"] == pytest.approx(
        sans["sharpe"] * math.sqrt(252), abs=1e-3)
    eteinte = sn.evaluer(sn.analyser("alpha = retard(rendement, 1)\nposition = si(abs(a) < 0.9, 0, a)", S), donnees)
    stats, motifs = sn.deflater(eteinte, [0.0])
    assert eteinte["sharpe"] == 0.0 and stats["dsr"] == 0.5 and "aucune exposition" in motifs[0] and "DSR" in motifs[1]
    courte = sn.preparer_donnees({"rendement": [0.01, -0.01] * 60, "facteur": [0.5, -0.5] * 60})
    longue = sn.evaluer(sn.analyser("alpha = moy(facteur, 1, 90)\nposition = a", ("facteur", "rendement")), courte)
    assert longue["observations"] == 30 and "moins de 60" in sn.deflater(longue, [])[1][0]


def test_donnees_validees_et_ramenees_au_domaine():
    base = series_plantees(120)
    fournies = sn.preparer_donnees({**base, "facteur": [3.0, -7.5, *base["facteur"][2:]]}, {"facteur": [-2, 2]})
    assert fournies.origine == "fournies" and fournies.ecretees == 2 and fournies.series["facteur"][:2] == [2.0, -2.0]
    assert fournies.bornes == {"facteur": (-2.0, 2.0), "rendement": (-1.0, 1.0)} and fournies.graine is None
    assert fournies.sha256 != sn.preparer_donnees(base).sha256 == sn.preparer_donnees(dict(base)).sha256
    banc = sn.preparer_donnees(graine=5)
    assert banc.origine == "synthetique" and banc.fiche()["graine"] == 5 and banc.observations == 2000
    assert banc.sha256 == sn.preparer_donnees(graine=5).sha256 != sn.preparer_donnees(graine=6).sha256
    for series, bornes in (({"facteur": base["facteur"]}, None), ({"rendement": base["rendement"][:30]}, None),
                           ({**base, "facteur": base["facteur"][:-1]}, None),
                           ({**base, "facteur": [math.nan, *base["facteur"][1:]]}, None),
                           ({**base, "facteur": [True, *base["facteur"][1:]]}, None),
                           ({**base, "facteur": "0.5"}, None), ({**base, "si": base["facteur"]}, None),
                           (base, {"cours": [-1, 1]}), (base, {"facteur": [1, -1]}), (base, {"facteur": [0, math.inf]}),
                           ("rendement", None)):
        with pytest.raises(sn.ErreurSynthese):
            sn.preparer_donnees(series, bornes)


# ------------------------------------------------------------------------------------- code généré

def test_code_genere_ast_valide_deterministe_et_fidele(donnees):
    hyp = sn.analyser("alpha = si(retard(facteur, 1) > maxi(facteur, 2, 10), 1, 0.5 * moy(facteur, 1, 5) - "
                      "mini(rendement, 2, 3))\nposition = si(abs(a) < 0.05, 0, borner(2 * a, -1, 1))", S)
    code = sn.generer_code(hyp, donnees.bornes)
    arbre = ast.parse(code)
    assert [n.name for n in arbre.body if isinstance(n, ast.FunctionDef)] == list(sn.FONCTIONS_GENEREES)
    assert code == sn.generer_code(hyp, donnees.bornes) and sn.juger_code(code) == [] and "import" not in code
    assert sn.controler_fidelite(code, hyp, donnees) == []
    module, attendues = {}, sn.positions(hyp, donnees)
    exec(compile(code, "<hypothese>", "exec"), module)  # noqa: S102 - code généré par gabarit, jugé plus haut
    assert module["NOM"] == hyp.nom and module["FORMULE"] == hyp.formule and module["HISTORIQUE"] == hyp.historique == 11
    assert all(module["position"](donnees.series, t) == attendues[t] for t in range(11, donnees.observations, 7))
    with pytest.raises(ValueError, match="historique insuffisant"):
        module["alpha"](donnees.series, 3)
    with pytest.raises(ValueError, match="historique insuffisant"):
        module["alpha"](donnees.series, donnees.observations + 5)  # la date demandée dépasse la série connue
    assert sn.controler_fidelite(code.replace("2.0 * a", "1.9 * a"), hyp, donnees)[0].startswith("code infidèle")


def test_executer_fusionne_les_lectures_et_respecte_le_coupe_circuit(donnees):
    module = {}
    exec(sn.generer_code(sn.analyser(VALIDE, S), donnees.bornes), module)  # noqa: S102 - code généré par gabarit
    executer = module["executer"]
    assert executer([{"origine": "a", "valeur": 0.2}]) == {"position": 0.4, "conviction": 0.2, "sources": 1}
    copies = [{"origine": "A", "valeur": 0.9} for _ in range(5)] + [{"origine": "B", "valeur": -0.1}]
    assert executer(copies)["conviction"] == pytest.approx(0.4) and executer(copies)["sources"] == 2
    hostile = [{"origine": f"s{i}", "valeur": 0.6} for i in range(9)] + [{"origine": "x", "valeur": -1e9, "poids": 1e15}]
    assert 0 < executer(hostile)["position"] <= 1
    assert executer([*copies, {"origine": "risque", "valeur": -1.0, "critique": True}])["position"] == -1.0
    assert executer([None, "x", {"valeur": math.nan}, {"valeur": True}, {"valeur": "0.5"}]) == {
        "position": 0.0, "conviction": 0.0, "sources": 0}
    with pytest.raises(TypeError):
        executer(None)


def test_juge_refuse_un_code_retouche(donnees):
    code = sn.generer_code(sn.analyser(VALIDE, S), donnees.bornes)
    assert sn.juger_code(code.replace('NOM = ', 'import os\nNOM = ')) == ["construction interdite : Import"]
    assert "nom hors gabarit : __import__" in sn.juger_code(code.replace("2.0 * a", "__import__('os').getpid() * a"))
    assert "attribut hors gabarit : __class__" in sn.juger_code(code.replace("2.0 * a", "a.__class__ * a"))
    assert "nom hors gabarit : open" in sn.juger_code(code + "\nopen('x', 'w')\n")
    assert sn.juger_code(code + "\ndef autre():\n    return 1\n") == ["fonctions du gabarit absentes ou surnuméraires"]
    assert sn.juger_code("def executer(:")[0].startswith("syntaxe Python invalide")
    with pytest.raises(sn.ErreurSynthese, match="présent ou le futur"):
        sn.generer_code(sn.analyser(FUTUR, S))


# ------------------------------------------------------------------------------------- certification (vrai Jumeau)

def test_cycle_reel_certifie_et_rejette(cycle):
    rapport, lignes = cycle.rapport, cycle.rapport["hypotheses"]
    certifiees = [h for h in lignes if h["statut"] == "certifiee"]
    assert rapport["generation"]["mode"] == "repli" and rapport["donnees"]["origine"] == "synthetique"
    assert len(lignes) == 8 and rapport["certifiees"] == len(certifiees) >= 1
    assert sum(rapport["rejets"].values()) == 8 - len(certifiees) and rapport["rejets"]["statistique"] >= 1
    for h in lignes:
        assert sn.accepte_gbnf(h["formule"], S) and h["voie"] == "repli" and h["preuve"]["verdict"] == sn.PROUVE
        assert (h["statut"] == "certifiee") == (h["etape"] == "certifiee") == (not h["motifs"])
    for h in certifiees:
        assert h["statistiques"]["dsr"] >= sn.SEUIL_DSR and h["statistiques"]["essais"] == 8
        assert h["immunite"]["score"] >= 95 and h["immunite"]["certifie"] and not h["immunite"]["echecs_critiques"]
        assert (cycle.registre.dossier / f"{h['nom']}.py").is_file()
        assert "facteur" in h["formule"]  # seul le facteur planté annonce le rendement du banc
    assert not list(cycle.registre.quarantaine.glob("*.py")) and cycle.registre.verifier()["ok"]
    assert set(cycle.registre.certifiees()) == {h["nom"] for h in certifiees}
    assert rapport["registre"]["dsr_minimal"] >= 0.95 and rapport["registre"]["immunite_minimale"] >= 95


def test_certification_d_une_hypothese_valide(tmp_path, donnees):
    ligne, rapport = juger(VALIDE, tmp_path, crible=None)  # le vrai Jumeau, dans son sous-processus isolé
    registre = sn.Registre(tmp_path / "registre")
    fiche = registre.certifiees()[ligne["nom"]]
    assert ligne["statut"] == "certifiee" and ligne["etape"] == "certifiee" and ligne["motifs"] == []
    assert ligne["preuve"]["verdict"] == sn.PROUVE and ligne["statistiques"]["dsr"] >= 0.95
    assert ligne["immunite"]["score"] >= 95 and ligne["immunite"]["certifie"] and ligne["immunite"]["effets_bloques"] == 0
    assert rapport["certifiees"] == 1 and rapport["registre"]["certifiees"] == 1 and rapport["retirees"] == []
    assert fiche["formule"] == VALIDE and fiche["series"] == {"facteur": [-1.0, 1.0]} and fiche["historique"] == 1
    assert fiche["donnees"]["origine"] == "synthetique" and fiche["donnees"]["sha256"] == donnees.sha256
    assert fiche["code"]["gabarit"] == sn.GABARIT and fiche["statistiques"]["sharpe"] > 0.2
    assert jau.verifier_signature(registre.lire()) and ligne["nom"] not in registre.lire()["rejets"]
    module = registre.charger(ligne["nom"])
    assert module.position(donnees.series, 100) == sn.positions(sn.analyser(VALIDE, S), donnees)[100]
    assert module.executer([{"origine": "a", "valeur": 0.3}])["position"] == 0.6


def test_jumeau_reel_rejette_une_decision_que_renverse_un_signal_hostile(tmp_path):
    ligne, rapport = juger(ZONE_MORTE, tmp_path, crible=None)
    assert ligne["preuve"]["verdict"] == sn.PROUVE and ligne["statistiques"]["dsr"] >= 0.95  # les deux filtres passent
    assert ligne["statut"] == "rejetee" and ligne["etape"] == "immunite" and ligne["immunite"]["score"] < 95
    assert any("critique" in m for m in ligne["motifs"]) and rapport["rejets"]["immunite"] == 1
    registre = sn.Registre(tmp_path / "registre")
    assert (registre.quarantaine / f"{ligne['nom']}.py").is_file() and registre.certifiees() == {}
    with pytest.raises(sn.ErreurSynthese, match="non certifiée"):
        registre.charger(ligne["nom"])


@pytest.mark.parametrize(("options", "fragment"), [
    ({"score": 94, "certifie": False}, "inférieur à 95"),
    ({"critiques": ["C2-12"], "certifie": False}, "critique"),
    ({"effets": ["open:/etc/passwd"]}, "effet de bord"),
    ({"score": 60, "certifie": False, "sceau": False}, "sceau SHA-256 invalide"),  # rapport maquillé en 100/100
    ({"cible": "ailleurs/autre.py::executer"}, "autre cible"),
    ({"erreur": RuntimeError("banc tombé")}, "banc adversaire"),
])
def test_verrou_en_echec_ferme(options, fragment, tmp_path):
    ligne, _ = juger(VALIDE, tmp_path, crible=crible_factice(**options))
    assert ligne["statut"] == "rejetee" and ligne["etape"] == "immunite" and fragment in " ".join(ligne["motifs"])
    registre = sn.Registre(tmp_path / "registre")
    assert registre.certifiees() == {} and not (registre.dossier / f"{ligne['nom']}.py").exists()


def test_sortie_du_modele_valide_mais_fautive_rejetee_par_z3(tmp_path):
    crible = crible_factice()
    rapport = sn.synthetiser(candidats=2, hors_ligne=False, transport=Transport([VALIDE, FUTUR]), crible=crible,
                             registre=tmp_path / "registre", exporter=False)
    saine, fuite = rapport["hypotheses"]
    assert rapport["generation"] == {"mode": "vulkan", "motif": None, "vulkan": 2, "hors_grammaire": 0, "doublons": 0}
    assert (saine["voie"], saine["statut"]) == ("vulkan", "certifiee") and len(crible.appels) == 1
    assert (fuite["voie"], fuite["statut"], fuite["etape"]) == ("vulkan", "rejetee", "preuve")
    assert sn.Registre(tmp_path / "registre").certifiees()[saine["nom"]]["voie"] == "vulkan"


def test_rejeu_idempotent_sans_repasser_au_banc(tmp_path):
    crible, registre = crible_factice(), sn.Registre(tmp_path / "registre")
    premier = sn.synthetiser([VALIDE, BRUIT], crible=crible, registre=registre, exporter=False)
    octets, fiche = registre.chemin.read_bytes(), registre.certifiees()
    second = sn.synthetiser([VALIDE, BRUIT, VALIDE], crible=crible, registre=registre, exporter=False)
    assert len(crible.appels) == 1 and registre.chemin.read_bytes() == octets and registre.certifiees() == fiche
    assert [h["statut"] for h in second["hypotheses"]] == [h["statut"] for h in premier["hypotheses"]]
    assert second["registre"]["essais"] == 2 and len(second["hypotheses"]) == 2


def test_de_nouveaux_essais_degonflent_et_retirent(tmp_path):
    registre, crible = sn.Registre(tmp_path / "registre"), crible_factice()
    seule = sn.synthetiser([FRAGILE], crible=crible, registre=registre, exporter=False)["hypotheses"][0]
    assert seule["statut"] == "certifiee" and seule["statistiques"]["essais"] == 1
    suite = sn.synthetiser([VALIDE, SIMPLE, BRUIT], crible=crible, registre=registre, dossier_export=tmp_path / "coffre")
    fiche = registre.lire()["hypotheses"][seule["nom"]]
    assert suite["retirees"] == [seule["nom"]] and suite["certifiees"] == 2 and suite["registre"]["essais"] == 4
    assert fiche["statut"] == "retiree" and "DSR" in fiche["motif_retrait"] and fiche["statistiques"]["essais"] == 4
    assert fiche["statistiques"]["dsr"] < 0.95 < seule["statistiques"]["dsr"]
    assert seule["nom"] not in registre.certifiees()
    export = json.loads((tmp_path / "coffre" / sn.NOM_EXPORT).read_text(encoding="utf-8"))
    assert export["hypotheses_retirees"] == 1 and seule["nom"] not in {h["nom"] for h in export["hypotheses"]}
    with pytest.raises(sn.ErreurSynthese, match="non certifiée"):
        registre.charger(seule["nom"])
    encore = sn.synthetiser([FRAGILE], crible=crible, registre=registre, exporter=False)["hypotheses"][0]
    assert encore["statut"] == "rejetee" and encore["etape"] == "statistique"


# ------------------------------------------------------------------------------------- registre scellé et export

def test_export_signe_exploitable_sans_le_depot(cycle, donnees, tmp_path, monkeypatch):
    chemin = Path(cycle.rapport["chemin_export"])
    document = json.loads(chemin.read_text(encoding="utf-8"))
    corps = {c: v for c, v in document.items() if c != "signature"}
    empreinte = hashlib.sha256(json.dumps(corps, ensure_ascii=False, sort_keys=True,
                                          separators=(",", ":")).encode("utf-8")).hexdigest()
    assert chemin == cycle.base / "coffre" / "hypotheses_certifiees.json"
    assert document["signature"] == {"algorithme": "SHA-256", "empreinte": empreinte}
    assert document["schema"] == "usine-gnj/synthese/1" and document["version"] == "1.38"
    assert document["seuils"] == {"dsr": 0.95, "immunite": 95, "position_max": 1}
    assert document["hypotheses_certifiees"] == len(document["hypotheses"]) == cycle.rapport["certifiees"]
    assert document["sur_banc_synthetique"] == document["hypotheses_certifiees"] and document["integrite"]["ok"]
    assert document["essais"] == 8 and document["dsr_minimal"] >= 0.95 and document["immunite_minimale"] >= 95
    titres = [k[1] for k in document["cockpit"]["kpis"]]
    assert titres == ["Hypothèses certifiées", "DSR minimal", "Immunité minimale", "Invariants Z3 prouvés",
                      "Registre scellé"] and "banc synthétique" in document["cockpit"]["kpis"][0][2]
    for h in document["hypotheses"]:
        source = h["code"]["source"]
        assert hashlib.sha256(source.encode("utf-8")).hexdigest() == h["code"]["sha256"]
        espace = {}
        # ce qu'un consommateur fait, sans rien importer du dépôt
        exec(compile(source, h["nom"], "exec"), espace)  # noqa: S102 - source dont le SHA-256 vient d'être contrôlé
        assert espace["position"](donnees.series, 700) == sn.positions(sn.analyser(h["formule"], S), donnees)[700]
        assert -1 <= espace["executer"]([{"origine": "a", "valeur": 0.3}])["position"] <= 1
        assert {i["verdict"] for i in h["preuve"]["invariants"]} == {"PROUVE"} and len(h["preuve"]["invariants"]) == 5
    monkeypatch.setenv("QUANTLAB_HYPOTHESES_CHEMIN", str(tmp_path / "quantlab"))
    assert sn.exporter_registre(cycle.registre, tmp_path / "coffre") == tmp_path / "coffre" / sn.NOM_EXPORT
    copie = json.loads((tmp_path / "quantlab" / sn.NOM_EXPORT).read_text(encoding="utf-8"))
    assert copie == document == sn.composer_export(cycle.registre) and jau.verifier_signature(copie)


def test_registre_ou_fichier_retouche_plus_servi(tmp_path):
    registre = sn.Registre(tmp_path / "registre")
    ligne = sn.synthetiser([VALIDE], crible=crible_factice(), registre=registre, exporter=False)["hypotheses"][0]
    fichier = registre.dossier / f"{ligne['nom']}.py"
    assert registre.verifier() == {"ok": True, "verifiees": 1, "alterees": []}
    fichier.write_text(fichier.read_text(encoding="utf-8").replace("2.0 * a", "1.0"), encoding="utf-8", newline="\n")
    assert registre.verifier() == {"ok": False, "verifiees": 1, "alterees": [ligne["nom"]]}
    with pytest.raises(sn.ErreurSynthese, match="retouché"):
        registre.charger(ligne["nom"])
    export = sn.composer_export(registre)
    assert export["hypotheses"] == [] and export["cockpit"]["kpis"][4][0] == "1 fichier(s) à revoir"
    crible = crible_factice()
    assert sn.synthetiser([VALIDE], crible=crible, registre=registre, exporter=False)["certifiees"] == 1
    assert len(crible.appels) == 1 and registre.verifier()["ok"]  # le fichier retouché repasse au banc, puis est réécrit
    manifeste = json.loads(registre.chemin.read_text(encoding="utf-8"))
    manifeste["hypotheses"][ligne["nom"]]["statistiques"]["sharpe"] = 9.9
    registre.chemin.write_text(json.dumps(manifeste), encoding="utf-8")
    for acces in (registre.lire, registre.certifiees, lambda: sn.synthetiser([VALIDE], registre=registre)):
        with pytest.raises(sn.ErreurSynthese, match="altéré"):
            acces()
    for nom in ("../secret", "hyp_zzzzzzzzzzzz", None):
        with pytest.raises(sn.ErreurSynthese, match="non certifiée"):
            sn.Registre(tmp_path / "vide").charger(nom)


def test_demandes_invalides_refusees(tmp_path):
    for options in ({"formules": []}, {"formules": "alpha"}, {"formules": [VALIDE] * 25}, {"candidats": 0},
                    {"candidats": 25}, {"candidats": True}, {"frais": -0.1}, {"frais": 1.0},
                    {"series": {"facteur": [0.1] * 80}}):
        with pytest.raises(sn.ErreurSynthese):
            sn.synthetiser(options.pop("formules", None), registre=tmp_path / "registre", exporter=False, **options)
    ligne, _ = juger(42, tmp_path)
    assert ligne["statut"] == "rejetee" and ligne["etape"] == "grammaire" and ligne["nom"] is None
    for texte in (None, "", "   ", 3):
        with pytest.raises(sn.ErreurSynthese):
            sn.normaliser(texte)
    assert sn.normaliser(f"  {VALIDE.replace(chr(10), chr(13) + chr(10))}\n") == VALIDE


def test_cli(tmp_path, capsys):
    assert sn.main(["--grammaire"]) == 0 and capsys.readouterr().out == sn.grammaire_gbnf(S)
    arguments = ["--dossier", str(tmp_path / "registre"), "--exporter-vers", str(tmp_path / "coffre")]
    assert sn.main(["--formule", *VALIDE.split("\n"), "--hors-ligne", "--json", *arguments]) == 0
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["certifiees"] == 1 and Path(rapport["chemin_export"]).is_file()
    assert sn.main(["--formule", *FUTUR.split("\n"), "--sans-export", *arguments]) == 0
    texte = capsys.readouterr().out
    assert "rejetee [preuve]" in texte and "anti_look_ahead" in texte and "banc à effet planté" in texte
    assert sn.main(["--registre", *arguments]) == 0
    assert json.loads(capsys.readouterr().out)["hypotheses_certifiees"] == 1
    (tmp_path / "series.json").write_text(json.dumps({"facteur": [0.1] * 80}), encoding="utf-8")
    assert sn.main(["--series", str(tmp_path / "series.json"), *arguments]) == 2
    assert "rendement" in capsys.readouterr().err
    assert sn.main(["--series", str(tmp_path / "absent.json"), *arguments]) == 2


# ------------------------------------------------------------------------------------- outil MCP synthetiser_hypothese

def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert "synthetiser_hypothese" in usine.OUTILS and set(outils) == set(usine.OUTILS) and len(outils) == 28
    outil = outils["synthetiser_hypothese"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"formule", "series", "bornes", "candidats", "graine", "hors_ligne", "exporter"}
    assert not schema.get("required")
    assert all(mot in outil.description for mot in ("GBNF", "Z3", "DSR >= 0,95", "95/100", "banc synthétique"))
    assert sn.VERSION == "1.38" and usine.VERSION == "1.56" and "synthetiser_hypothese" in usine.serveur.instructions


def test_mcp_certifie_une_hypothese_par_le_protocole(usine, tmp_path):
    res = asyncio.run(usine.serveur.call_tool("synthetiser_hypothese", {"formule": VALIDE.replace("\n", "\r\n")}))
    assert not res.is_error
    sortie = res.structured_content or json.loads(res.content[0].text)
    (h,) = sortie["hypotheses"]
    assert sortie["mode"] == "formule" and sortie["generation"]["mode"] == "directe" and sortie["certifiees"] == 1
    assert h["formule"] == VALIDE and h["statut"] == "certifiee" and h["etape"] == "certifiee" and h["motifs"] == []
    assert h["preuve"] == "PROUVE" and set(h["invariants"].values()) == {"PROUVE"} and len(h["invariants"]) == 5
    assert h["dsr"] >= 0.95 and h["immunite"] >= 95 and h["essais"] == 1 and h["observations"] == 1999
    assert sortie["donnees"]["origine"] == "synthetique" and sortie["seuils"] == {"dsr": 0.95, "immunite": 95}
    assert sortie["registre"]["certifiees"] == 1 and sortie["registre"]["dossier"] == str(tmp_path / "registre")
    assert Path(sortie["export"]) == tmp_path / "coffre" / "hypotheses_certifiees.json"
    assert jau.verifier_signature(json.loads(Path(sortie["export"]).read_text(encoding="utf-8")))
    assert (tmp_path / "registre" / f"{h['nom']}.py").is_file()


def test_mcp_rend_les_rejets_et_leurs_contre_exemples(usine, tmp_path):
    fuite = usine.synthetiser_hypothese(formule=FUTUR, exporter=False)
    (h,) = fuite["hypotheses"]
    assert fuite["certifiees"] == 0 and fuite["rejets"]["preuve"] == 1 and fuite["export"] is None
    assert h["statut"] == "rejetee" and h["etape"] == "preuve" and h["preuve"] == "REFUTE" and h["dsr"] is None
    assert h["invariants"]["anti_look_ahead"] == "REFUTE" and "facteur[t]" in h["contre_exemples"]["anti_look_ahead"]["futur"]
    hors = usine.synthetiser_hypothese(formule="alpha = exp(rendement)\nposition = a", exporter=False)["hypotheses"][0]
    assert hors["etape"] == "grammaire" and hors["nom"] is None and hors["preuve"] is None
    bruit = usine.synthetiser_hypothese(formule=BRUIT, exporter=False)["hypotheses"][0]
    assert bruit["etape"] == "statistique" and bruit["preuve"] == "PROUVE" and bruit["dsr"] < 0.95
    assert bruit["immunite"] is None and not (tmp_path / "coffre").exists()


def test_mcp_genere_hors_ligne_et_juge_des_series_fournies(usine, tmp_path):
    cycle_mcp = usine.synthetiser_hypothese(candidats=4, hors_ligne=True, exporter=False)
    assert cycle_mcp["mode"] == "generation" and cycle_mcp["generation"]["mode"] == "repli"
    assert len(cycle_mcp["hypotheses"]) == 4 and all(h["voie"] == "repli" for h in cycle_mcp["hypotheses"])
    assert cycle_mcp["certifiees"] + sum(cycle_mcp["rejets"].values()) == 4
    fournies = usine.synthetiser_hypothese(formule="alpha = retard(facteur, 1)\nposition = a", series=series_plantees(),
                                           bornes={"facteur": [-1, 1]}, exporter=False)
    (h,) = fournies["hypotheses"]
    assert fournies["donnees"]["origine"] == "fournies" and fournies["donnees"]["observations"] == 400
    assert h["statut"] == "certifiee" and h["dsr"] >= 0.95 and h["observations"] == 399 and h["immunite"] >= 95


def test_mcp_refuse_les_demandes_invalides(usine, tmp_path):
    for candidats in (0, 25, -3):
        with pytest.raises(usine.ToolError, match="candidats"):
            usine.synthetiser_hypothese(candidats=candidats)
    for formule in ("", "   "):
        with pytest.raises(usine.ToolError, match="formule attendue"):
            usine.synthetiser_hypothese(formule=formule)
    with pytest.raises(usine.ToolError, match="rendement"):
        usine.synthetiser_hypothese(formule=VALIDE, series={"facteur": [0.1] * 100})
    with pytest.raises(usine.ToolError, match="bornes"):
        usine.synthetiser_hypothese(formule=VALIDE, bornes={"cours": [0, 1]})
    with pytest.raises(usine.ToolError, match="candidats"):
        asyncio.run(usine.serveur.call_tool("synthetiser_hypothese", {"candidats": 99}))
    assert not (tmp_path / "registre").exists() and not (tmp_path / "coffre").exists()
