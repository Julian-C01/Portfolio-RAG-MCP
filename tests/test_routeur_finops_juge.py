"""Routeur FinOps, Juge Qualité Multi-Critères et point d'entrée MCP de l'Usine GNJ (v1.34)."""
import asyncio
import json
from pathlib import Path

import pytest

from src.routeur_finops_juge import (INDEX_PALIER, PALIERS, LivraisonBloquee, benchmark_routage,
                                     complexite_cyclomatique, exiger_livraison, juger_livraison, main,
                                     mesurer_tests, router_cibles)

SECRET = "cle = sk-" + "a1B2" * 12


def _remplissage(prefixe: str, n: int = 30) -> str:
    """Code de production volumineux mais sans lien avec les cibles : ce que la lecture aveugle paie."""
    blocs = []
    for i in range(n):
        corps = "\n".join(f"    valeur_{j} = parametre * {j} + {i}  # calcul intermédiaire {j}" for j in range(10))
        blocs.append(f"def {prefixe}_aide_{i}(parametre):\n    \"\"\"Aide {i}.\"\"\"\n{corps}\n    return valeur_9\n")
    return "\n\n".join(blocs)


def _depot(racine: Path) -> Path:
    fichiers = {
        "noyau.py": "def calculer(x, taux):\n    if x < 0 or taux < 0:\n        raise ValueError(x)\n"
                    "    for _ in range(3):\n        x = x * (1 + taux)\n    return round(x, 2)\n\n\n"
                    + _remplissage("noyau"),
        "service.py": "from noyau import calculer\n\n\ndef traiter(lignes, remise=0):\n    total = 0\n"
                      "    for ligne in lignes:\n        if ligne.get('annulee'):\n            continue\n"
                      "        if remise and ligne['prix'] > 100:\n            total += ligne['prix'] * (1 - remise)\n"
                      "        elif ligne['prix'] > 0:\n            total += ligne['prix']\n"
                      "    return calculer(total, 0.2) if total else 0\n\n\n" + _remplissage("service"),
        "outils.py": "def petit(x):\n    return x + 1\n\n\n" + _remplissage("outils"),
        "tests/test_service.py": "from service import traiter\n\n\ndef test_traiter():\n"
                                 "    assert traiter([{'prix': 10}]) == 17.28\n",
    }
    for i in range(6):
        fichiers[f"module_{i}.py"] = (f"from noyau import calculer\n\n\ndef appel_{i}(v):\n    return calculer(v, 0.0{i})\n\n\n"
                                      + _remplissage(f"module{i}"))
    for i in range(2):
        fichiers[f"facture_{i}.py"] = (f"from service import traiter\n\n\ndef facturer_{i}(lignes):\n"
                                       f"    return traiter(lignes, 0.1)\n\n\n" + _remplissage(f"facture{i}"))
    for rel, texte in fichiers.items():
        (racine / rel).parent.mkdir(parents=True, exist_ok=True)
        (racine / rel).write_text(texte, encoding="utf-8")
    return racine


@pytest.fixture()
def depot(tmp_path, monkeypatch):
    monkeypatch.delenv("USINE_INDEX_CHEMIN", raising=False)
    return _depot(tmp_path / "depot")


CIBLES = ["noyau.py::calculer", "service.py::traiter", "outils.py::petit"]


# ------------------------------------------------------------------------------------ classifieur

def test_complexite_cyclomatique_ast_et_texte():
    source = ("def f(a, b):\n    if a and b:\n        return 1\n    elif a:\n        return 2\n"
              "    for i in range(3):\n        pass\n    return 0\n")
    assert complexite_cyclomatique(source) == 5
    assert complexite_cyclomatique("function g(x) { if (x && y) { return 1 } }") == 3


def test_routage_deterministe_par_blast_radius(depot):
    d = {x.cible: x for x in router_cibles(depot, CIBLES)}
    assert d["outils.py::petit"].palier == "local_vulkan"
    assert d["outils.py::petit"].budget_tokens == PALIERS[0].budget_tokens
    assert d["noyau.py::calculer"].mesures["criticite"] == "CRITIQUE"
    assert d["noyau.py::calculer"].palier == "opus"  # CRITIQUE et aucun test qui l'atteigne directement
    assert any("règle dure" in r for r in d["noyau.py::calculer"].raisons) or d["noyau.py::calculer"].score >= 55
    rangs = [INDEX_PALIER[d[c].palier] for c in ("outils.py::petit", "service.py::traiter", "noyau.py::calculer")]
    assert rangs == sorted(rangs) and rangs[0] < rangs[1] < rangs[2]
    assert d["service.py::traiter"].mesures["nb_tests"] >= 1
    # Déterminisme : mêmes entrées, mêmes décisions
    assert [x.en_dict() for x in router_cibles(depot, CIBLES)] == [d[c].en_dict() for c in CIBLES]


def test_local_indisponible_escalade_vers_haiku(depot):
    (decision,) = router_cibles(depot, ["outils.py::petit"], local_disponible=False)
    assert decision.palier == "haiku" and any("Vulkan" in r for r in decision.raisons)


def test_cible_introuvable_contexte_minimal(depot):
    (decision,) = router_cibles(depot, ["inexistant"])
    assert decision.palier == "local_vulkan" and "cible introuvable" in " ".join(decision.raisons)


# ------------------------------------------------------------------------------------ benchmark

def test_benchmark_bout_en_bout_economie_superieure_a_70_pct(depot):
    r = benchmark_routage(depot, CIBLES)
    assert r["fichiers_lus_en_aveugle"] >= 9  # scénario multi-fichiers : cibles + 8 appelants
    assert r["tokens_routes"] > 0
    assert r["gain_tokens_pct"] > 70, r
    assert r["gain_cout_pct"] >= r["gain_tokens_pct"] - 1  # le routage ne coûte jamais plus que tout-Opus
    assert {d["palier"] for d in r["decisions"]} >= {"local_vulkan", "opus"}


def test_cli_benchmark_json(depot, capsys):
    assert main(["--racine", str(depot), "--benchmark", "--json"] + sum((["--cible", c] for c in CIBLES), [])) == 0
    assert json.loads(capsys.readouterr().out)["gain_tokens_pct"] > 70


# ------------------------------------------------------------------------------------ juge qualité

def test_juge_certifie_une_livraison_saine():
    v = exiger_livraison(tests={"ok": True, "passes": 12, "echecs": 0}, violations=[], textes=["x = 1\n"],
                         tokens_consommes=3000, plafond_tokens=8000)
    assert v.certifie and v.score == 1.0 and all(c["ok"] for c in v.criteres)


@pytest.mark.parametrize("cas, critere", [
    ({"tests": {"ok": False, "passes": 9, "echecs": 1}}, "tests"),
    ({"violations": ["[contrat:borne] f · x"]}, "contrats"),
    ({"textes": [SECRET]}, "secrets"),
    ({"tokens_consommes": 9001}, "budget"),
])
def test_juge_bloque_chaque_critere_eliminatoire(cas, critere):
    params = {"tests": True, "violations": [], "textes": [], "tokens_consommes": 100, "plafond_tokens": 9000} | cas
    v = juger_livraison(**params)
    assert not v.certifie
    assert [c["nom"] for c in v.criteres if not c["ok"]] == [critere]
    with pytest.raises(LivraisonBloquee) as exc:
        exiger_livraison(**params)
    assert exc.value.verdict.certifie is False
    assert "a1B2a1B2" not in str(exc.value)


def test_juge_seuil_score(depot):
    assert not juger_livraison(tests=True, tokens_consommes=0, seuil=1.01).certifie
    tests = mesurer_tests(depot, ["tests/test_service.py"])
    assert tests["ok"] and tests["passes"] == 1 and tests["echecs"] == 0
    assert juger_livraison(tests=tests, tokens_consommes=500).certifie


# ------------------------------------------------------------------------------------ MCP Usine GNJ

@pytest.fixture()
def usine(depot, tmp_path, monkeypatch):
    mcp_usine = pytest.importorskip("src.mcp_usine_gnj")
    notes = tmp_path / "Cerveau2"
    notes.mkdir()
    (notes / "facturation.md").write_text("# Règle de facturation\n\nLa remise s'applique au-delà de 100 €.\n",
                                          encoding="utf-8")
    monkeypatch.setenv("USINE_RACINE", str(depot))
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(notes))
    return mcp_usine


def test_mcp_expose_exactement_les_45_outils(usine):
    noms = {t.name for t in asyncio.run(usine.serveur.list_tools())}
    assert noms == set(usine.OUTILS) == {"contexte_chirurgical", "rayons_x", "chercher_cerveau", "verifier_contrat",
                                         "reparer_local", "tester_immunite", "distiller_competence",
                                         "synthetiser_hypothese", "publier_evenement_federe",
                                         "lire_bus_federe", "lancer_arene_benchmark",
                                         "analyser_lacunes_prospectives", "decouper_fractal",
                                         "juger_contrefactuel", "compiler_graphe_preuves",
                                         "cicatriser_incident_rag", "auditer_rag_retrocausal",
                                         "analyser_tableau_z3", "planifier_raisonnement_multisaut",
                                         "simuler_impact_whatif", "executer_action_certifiee",
                                         "annuler_action_certifiee", "verifier_bouclier_nemea",
                                         "arbitrer_conflits_hydre", "rechercher_index_biche",
                                         "dompter_flux_chaotique", "purger_ecuries_augias",
                                         "ordonnancer_essaim_stymphale", "gerer_checkpoint_taureau",
                                         "confiner_agent_diomede", "sceller_passeport_hippolyte",
                                         "synchroniser_consensus_geryon",
                                         "forger_benchmark_hesperides",
                                         "eprouver_chaos_cerbere",
                                         "executer_agent_reflexif", "router_message_a2a",
                                         "gerer_memoire_travail", "gouverner_budget_agent",
                                         "soumettre_validation_humaine", "deliberer_tribunal_agents",
                                         "simuler_bac_sable_outils", "apprendre_trajectoires",
                                         "tracer_decisions_agent", "executer_arene_agents_autonomes",
                                         "planifier_mission_certifiee"}


def test_mcp_rayons_x_route_et_borne(usine):
    r = usine.rayons_x("noyau.py::calculer")
    assert r["decision"]["palier"] == "opus" and r["tokens"] <= r["budget_tokens"]
    assert "calculer" in r["sous_graphe"]
    petit = usine.rayons_x("outils.py::petit", budget_tokens=200)
    assert petit["decision"]["palier"] == "local_vulkan" and petit["tokens"] <= 200
    for interdit in ("../x.py", "C:/Windows/x.py", "/etc/passwd"):
        with pytest.raises(usine.ToolError, match="refusée"):
            usine.rayons_x(interdit)


def test_mcp_chercher_cerveau(usine):
    r = usine.chercher_cerveau("facturation remise")
    assert "facturation" in r["resultats"].lower()
    with pytest.raises(usine.ToolError):
        usine.chercher_cerveau("  ")


def test_mcp_verifier_contrat_direct_et_protocole(usine):
    regles = {"requis": ["montant", "devise"], "types": {"montant": ["int", "float"], "devise": "str"},
              "bornes": {"montant": [0, 1_000_000]}, "non_vide": ["devise"]}
    assert usine.verifier_contrat({"montant": 120.5, "devise": "EUR"}, regles)["ok"]
    r = usine.verifier_contrat({"montant": -5, "devise": ""}, regles, nom="Facture")
    assert not r["ok"] and {v["regle"] for v in r["violations"]} >= {"montant∈[0, 1000000]", "devise non vide"}
    with pytest.raises(usine.ToolError):
        usine.verifier_contrat({}, {"types": {"x": "complexe"}})
    # Aller-retour par le protocole MCP (sans shell)
    res = asyncio.run(usine.serveur.call_tool("verifier_contrat", {"objet": {"montant": 2e6, "devise": "EUR"},
                                                                    "regles": regles}))
    assert not res.is_error
    structure = res.structured_content or json.loads(res.content[0].text)
    assert structure["ok"] is False and structure["violations"][0]["regle"].startswith("montant")


def test_mcp_reparer_local_diagnostic_sans_ecriture(usine, depot):
    bug = depot / "bug.py"
    bug.write_text("def total(valeurs):\n    somme = 0\n    for v in valeurs:\n        somme += v\n"
                   "    return somem\n", encoding="utf-8")
    trace = (f'Traceback (most recent call last):\n  File "{bug}", line 5, in total\n    return somem\n'
             "NameError: name 'somem' is not defined\n")
    r = usine.reparer_local(trace, hors_ligne=True)
    assert r["diagnostic"].startswith("NameError") and len(r["diagnostic"].splitlines()) <= 5
    assert r["source"] == "repli_deterministe" and "+    return somme" in r["diff"] and r["juge"]["ok"]
    assert "return somem" in bug.read_text(encoding="utf-8")  # rien n'est écrit en mode diagnostic
    with pytest.raises(usine.ToolError):
        usine.reparer_local(trace, mode="inconnu")


def test_mcp_reparer_local_cycle_delegue_au_worktree_isole(usine, monkeypatch):
    appels = {}

    def faux_cycle(arbre, *, tests=None, hors_ligne=None):
        appels.update(arbre=arbre, tests=tests)
        return {"statut": "rien_a_reparer", "branche": "auto-amelioration/2026-12-21", "diagnostic": SECRET,
                "duree_ms": 1.0}
    monkeypatch.setattr("src.auto_reparation_locale.executer_cycle", faux_cycle)
    r = usine.reparer_local("", mode="cycle", tests=["tests/test_service.py"])
    assert r["statut"] == "rien_a_reparer" and appels["tests"] == ["tests/test_service.py"]
    assert "a1B2a1B2" not in r["diagnostic"]
    with pytest.raises(usine.ToolError):
        usine.reparer_local("", mode="cycle", tests=["../hors_depot.py"])
