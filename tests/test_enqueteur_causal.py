"""Enquêteur causal v1.12 : instantané, profil, ablations, hypothèses, rapport et lancement détaché.

Sans modèle, ChromaDB, vrai processus ni écriture hors tmp_path ; optuna n'est exigé que là où
importorskip le dit."""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import enqueteur_causal as ec
import optim_livraison
import optim_objectif
import optimiseur_autonome as oa
import parametres_rag

DEPOT = Path(__file__).resolve().parents[1]
REFERENCE = parametres_rag.charger(DEPOT / "parametres_rag.json")
OPTIMISE = {**REFERENCE, "k_rrf": 30, "bonus_titre": 0.8, "seuil_abstention_confiance": 0.6}
IDS = [f"q{i:02d}" for i in range(1, 9)]
TITRES = ("# Enquête causale", "## Profil par question", "## Ablations", "## Hypothèses", "## Indice PED-ANOVA")


# --------------------------------------------------------------------------- outils

def ecrire_jeu(dossier, ids=IDS, enveloppe=False):
    questions = [{"id": i, "categorie": "code_exact" if n < 4 else "paraphrase", "question": f"Question {i} ?",
                  "document_attendu": "doc.pdf", "corpus": "demo"} for n, i in enumerate(ids)]
    chemin = Path(dossier) / "eval_optimisation.json"
    chemin.write_text(json.dumps({"questions": questions} if enveloppe else questions), encoding="utf-8")
    return chemin


def detail(identifiant, succes, index=0, categorie="code_exact"):
    return {"id": identifiant, "index": index, "categorie": categorie, "repondable": True,
            "document_attendu": "doc.pdf", "rang": 1 if succes else 2, "similarite": 0.8,
            "abstention": False, "succes": succes}


def details(reussies, ids=IDS):
    return [detail(q, q in reussies, n, "code_exact" if n < 4 else "paraphrase") for n, q in enumerate(ids)]


def essais_factices(n=2):
    return [{"numero": i, "parametres": {**REFERENCE, "k_rrf": 10 + 4 * i}, "score": 1 - i / 100,
             "faisable": True} for i in range(n)]


def instantane(jeu, *, reference=REFERENCE, optimise=OPTIMISE, ids=IDS):
    return {"version_instantane": 1, "date": "2026-12-14T10:00:00",
            "jeu": {"nom": "eval_optimisation.json", "chemin": str(jeu), "sha256": ec.empreinte(jeu)},
            "parametres_reference": dict(reference), "parametres_optimises": dict(optimise),
            "questions": {"reference": details(set(ids[6:]), ids), "optimise": details(set(ids), ids)},
            "essais": essais_factices(), "environnement": {}, "contexte": {}}


def deposer_instantane(dossier, contenu):
    chemin = Path(dossier) / "rag_enquete_test.json"
    chemin.write_text(json.dumps(contenu), encoding="utf-8")
    return chemin


class Evaluateur:
    """k_rrf optimisé gagne q01 à q06 ; bonus_titre optimisé fait perdre q07 ; le reste n'agit pas."""

    def __init__(self, ids=IDS):
        self.ids, self.appels = ids, []

    def __call__(self, p):
        self.appels.append(dict(p))
        reussies = set(self.ids[7:])
        if p["k_rrf"] == 30:
            reussies |= set(self.ids[:6])
        if p["bonus_titre"] == REFERENCE["bonus_titre"]:
            reussies.add(self.ids[6])
        return details(reussies, self.ids)


def interdit(*args, **kwargs):
    raise AssertionError("appel interdit")


def sans_optuna(monkeypatch):
    for nom in [m for m in sys.modules if m.startswith("optuna.")]:
        monkeypatch.setitem(sys.modules, nom, None)
    monkeypatch.setitem(sys.modules, "optuna", None)


# --------------------------------------------------------------------------- module et constantes

def test_constantes():
    assert ec.JEU_AUTORISE == ec.RACINE / "eval_optimisation.json" and ec.RACINE == DEPOT
    assert (ec.SEUIL_P, ec.MIN_BASCULES, ec.MIN_ESSAIS) == (0.05, 6, 10)
    assert ec.STATUTS == ("gain", "regression", "echec_persistant", "succes_stable")


def test_imports_de_module_legers():
    arbre = ast.parse((DEPOT / "enqueteur_causal.py").read_text(encoding="utf-8"))
    noms = set()
    for noeud in arbre.body:
        if isinstance(noeud, ast.Import):
            noms |= {a.name.split(".")[0] for a in noeud.names}
        elif isinstance(noeud, ast.ImportFrom):
            noms.add(noeud.module.split(".")[0])
    assert noms <= set(sys.stdlib_module_names) | {"optim_livraison", "optim_objectif"}


def test_empreinte(tmp_path):
    (tmp_path / "f").write_bytes(b"abc")
    assert ec.empreinte(tmp_path / "f") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


# --------------------------------------------------------------------------- validation de l'instantané

@pytest.mark.parametrize("enveloppe", [False, True])
def test_instantane_valide(tmp_path, enveloppe):
    jeu = ecrire_jeu(tmp_path, enveloppe=enveloppe)
    contenu = instantane(jeu)
    assert ec.charger_instantane(deposer_instantane(tmp_path, contenu), jeu=jeu) == contenu


def test_jeu_autorise_par_defaut(tmp_path):
    brut = json.loads(ec.JEU_AUTORISE.read_text(encoding="utf-8"))
    ids = [q["id"] for q in (brut["questions"] if isinstance(brut, dict) else brut)]
    chemin = deposer_instantane(tmp_path, instantane(ec.JEU_AUTORISE, ids=ids))
    assert ec.charger_instantane(chemin)["jeu"]["nom"] == "eval_optimisation.json"


def autre_nom(c):
    c["jeu"]["nom"] = "eval_dataset.json"


def autre_empreinte(c):
    c["jeu"]["sha256"] = "0" * 64


def id_en_trop(c):
    c["questions"]["optimise"].append(detail("intrus", True))


def id_inconnu(c):
    c["questions"]["reference"][0]["id"] = "intrus"


def id_manquant(c):
    c["questions"]["reference"].pop()


def id_en_double(c):
    c["questions"]["optimise"].append(dict(c["questions"]["optimise"][0]))


def id_substitue_par_doublon(c):
    c["questions"]["optimise"][1]["id"] = IDS[0]


ALTERATIONS = [autre_nom, autre_empreinte, id_en_trop, id_inconnu, id_manquant, id_en_double,
               id_substitue_par_doublon]
ALTERATIONS += [lambda c, cle=cle: c.pop(cle)
                for cle in ("jeu", "parametres_reference", "parametres_optimises", "questions", "essais")]


@pytest.mark.parametrize("alterer", ALTERATIONS)
def test_rejet_avant_tout_appel_a_l_evaluateur(tmp_path, alterer):
    jeu = ecrire_jeu(tmp_path)
    contenu = instantane(jeu)
    alterer(contenu)
    chemin = deposer_instantane(tmp_path, contenu)
    with pytest.raises(ValueError):
        ec.charger_instantane(chemin, jeu=jeu)
    evaluateur = Evaluateur()
    with pytest.raises(ValueError):
        ec.enqueter(chemin, evaluateur=evaluateur, dossier_rapports=tmp_path / "rapports", jeu=jeu)
    assert evaluateur.appels == []
    assert not list(tmp_path.glob("rapports/*.md"))


def test_rejet_si_le_jeu_a_change(tmp_path):
    jeu = ecrire_jeu(tmp_path)
    chemin = deposer_instantane(tmp_path, instantane(jeu))
    jeu.write_bytes(jeu.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        ec.enqueter(chemin, evaluateur=interdit, dossier_rapports=tmp_path, jeu=jeu)


def test_rejet_d_un_jeu_etranger_face_au_jeu_par_defaut(tmp_path):
    chemin = deposer_instantane(tmp_path, instantane(ecrire_jeu(tmp_path)))
    with pytest.raises(ValueError):
        ec.enqueter(chemin, evaluateur=interdit, dossier_rapports=tmp_path)


# --------------------------------------------------------------------------- profil

@pytest.mark.parametrize("ref, opt, attendu", [(False, True, "gain"), (True, False, "regression"),
                                               (False, False, "echec_persistant"), (True, True, "succes_stable")])
def test_statut(ref, opt, attendu):
    assert ec.statut(ref, opt) == attendu


def test_profil_et_agregation_par_categorie(tmp_path):
    ids = ["a", "b", "c", "d", "e"]
    categories = ["x", "x", "x", "y", "y"]
    contenu = instantane(ecrire_jeu(tmp_path, ids), ids=ids)
    for cle, succes in (("reference", [False, True, False, True, False]),
                        ("optimise", [True, False, False, True, True])):
        contenu["questions"][cle] = [detail(q, s, n, categories[n]) for n, (q, s) in enumerate(zip(ids, succes))]
    profil = ec.profiler(contenu)
    par_id = {q["id"]: q for q in profil["questions"]}
    assert [par_id[i]["statut"] for i in ids] == ["gain", "regression", "echec_persistant", "succes_stable", "gain"]
    assert par_id["a"] == {"id": "a", "categorie": "x", "statut": "gain", "rang_reference": 2,
                           "rang_optimise": 1, "document_attendu": "doc.pdf"}
    assert profil["total"] == {"gain": 2, "regression": 1, "echec_persistant": 1, "succes_stable": 1}
    assert profil["categories"] == {
        "x": {"gain": 1, "regression": 1, "echec_persistant": 1, "succes_stable": 0},
        "y": {"gain": 1, "regression": 0, "echec_persistant": 0, "succes_stable": 1}}


# --------------------------------------------------------------------------- test des signes

@pytest.mark.parametrize("f, d, p", [(0, 0, 1.0), (6, 0, 0.03125), (0, 6, 0.03125), (5, 0, 0.0625),
                                     (3, 3, 1.0), (1, 0, 1.0), (8, 1, 20 / 512), (7, 1, 18 / 256),
                                     (9, 1, 22 / 1024)])
def test_p_binomial(f, d, p):
    assert ec.p_binomial(f, d) == pytest.approx(p)


@pytest.mark.parametrize("f, d, attendu", [
    (6, 0, "soutenue"), (5, 0, "indeterminee"), (8, 1, "soutenue"), (7, 1, "indeterminee"),
    (6, 6, "indeterminee"), (20, 10, "indeterminee"), (0, 0, "refutee"), (0, 6, "refutee"),
    (0, 5, "indeterminee"), (1, 8, "refutee"), (1, 7, "indeterminee")])
def test_verdict(f, d, attendu):
    assert ec.verdict(f, d) == attendu


# --------------------------------------------------------------------------- ablations

def groupes(reference, optimise):
    return {g["nom"]: g for g in ec.groupes_ablation(reference, optimise)}


def test_un_groupe_par_parametre_modifie():
    g = groupes(REFERENCE, OPTIMISE)
    assert set(g) == {"k_rrf", "bonus_titre", "seuil_abstention_confiance"}
    for nom, groupe in g.items():
        assert groupe["parametres"] == [nom]
        assert groupe["valeurs"] == {**OPTIMISE, nom: REFERENCE[nom]}


def test_groupe_cascade():
    reference = {**REFERENCE, "cascade": False}
    optimise = {**reference, "cascade": True, "marge_sortie_anticipee": 0.2, "candidats_cascade": 8, "k_rrf": 30}
    g = groupes(reference, optimise)
    assert set(g) == {"cascade", "k_rrf"}
    assert sorted(g["cascade"]["parametres"]) == ["candidats_cascade", "cascade", "marge_sortie_anticipee"]
    assert g["cascade"]["valeurs"] == {**reference, "k_rrf": 30}


def test_groupe_cascade_sans_reglage_modifie():
    reference = {**REFERENCE, "cascade": True}
    g = groupes(reference, {**reference, "cascade": False})
    assert list(g) == ["cascade"] and g["cascade"]["parametres"] == ["cascade"]


def test_cascade_active_des_deux_cotes():
    reference = {**REFERENCE, "cascade": True}
    g = groupes(reference, {**reference, "marge_sortie_anticipee": 0.2, "candidats_cascade": 8})
    assert set(g) == {"marge_sortie_anticipee", "candidats_cascade"}


def test_cascade_inactive_reglages_inertes():
    reference = {**REFERENCE, "cascade": False}
    assert ec.groupes_ablation(reference, {**reference, "marge_sortie_anticipee": 0.2,
                                           "candidats_cascade": 8}) == []


def test_ablation_deterministe(tmp_path):
    contenu = instantane(ecrire_jeu(tmp_path))
    contenu["questions"]["optimise"] = details(set())  # la base de comparaison est le rejeu, pas l'instantané
    evaluateur = Evaluateur()
    resultats = ec.ablater(contenu, evaluateur)
    assert evaluateur.appels.count(OPTIMISE) == 1 and len(evaluateur.appels) == 4
    par_nom = {r["nom"]: r for r in resultats}
    k, bonus, seuil = par_nom["k_rrf"], par_nom["bonus_titre"], par_nom["seuil_abstention_confiance"]
    assert k["parametres"] == ["k_rrf"]
    assert sorted(k["favorables"]) == IDS[:6] and k["defavorables"] == []
    assert k["p"] == pytest.approx(0.03125) and k["verdict"] == "soutenue"
    assert bonus["favorables"] == [] and bonus["defavorables"] == ["q07"] and bonus["verdict"] == "indeterminee"
    assert seuil["favorables"] == seuil["defavorables"] == [] and seuil["verdict"] == "refutee"
    assert seuil["p"] == 1.0
    assert ec.ablater(contenu, Evaluateur()) == resultats


def test_evaluateur_ablation_est_le_detail_du_moteur(tmp_path, monkeypatch):
    jeux = []

    def reel(jeu):
        jeux.append(jeu)
        return types.SimpleNamespace(detailler=Evaluateur())

    monkeypatch.setattr(optim_objectif, "evaluateur_reel", reel)
    evaluer = ec.evaluateur_ablation(tmp_path / "eval_optimisation.json")
    assert jeux == [tmp_path / "eval_optimisation.json"]
    assert evaluer(dict(OPTIMISE)) == Evaluateur()(OPTIMISE)


# --------------------------------------------------------------------------- indice PED-ANOVA

def forme_indice(indice):
    assert set(indice) == {"disponible", "motif", "valeurs"}
    return indice["disponible"]


def test_importance_sans_optuna(monkeypatch):
    sans_optuna(monkeypatch)
    indice = ec.importance(essais_factices(20))
    assert forme_indice(indice) is False and indice["motif"] and indice["valeurs"] == {}


@pytest.mark.parametrize("essais", [[], essais_factices(9),
                                    [{**e, "faisable": e["numero"] < 9} for e in essais_factices(20)]])
def test_importance_trop_peu_d_essais_faisables(essais):
    indice = ec.importance(essais)
    assert forme_indice(indice) is False and indice["motif"] and indice["valeurs"] == {}


def test_importance_erreur_repliee():
    pytest.importorskip("optuna")
    casses = [{"numero": i, "parametres": None, "score": 0.5, "faisable": True} for i in range(12)]
    assert forme_indice(ec.importance(casses)) is False


def test_importance_avec_optuna():
    pytest.importorskip("optuna")
    indice = ec.importance(essais_factices(20))
    assert forme_indice(indice) is True, indice["motif"]
    assert "k_rrf" in indice["valeurs"]
    assert not {"marge_sortie_anticipee", "candidats_cascade"} & set(indice["valeurs"])  # cascade inactive


# --------------------------------------------------------------------------- hypothèses, rapport, dépôt

def enquete(tmp_path):
    contenu = instantane(ecrire_jeu(tmp_path))
    profil = ec.profiler(contenu)
    ablations = ec.ablater(contenu, Evaluateur())
    return contenu, profil, ablations, ec.generer_hypotheses(ablations, profil)


def test_une_hypothese_par_groupe(tmp_path):
    _, profil, ablations, hypotheses = enquete(tmp_path)
    assert len(hypotheses) == len(ablations) == 3
    assert hypotheses == ec.generer_hypotheses(ablations, profil)
    cles = {"enonce", "parametres", "verdict", "p", "favorables", "defavorables", "questions", "test_refutation"}
    for h in hypotheses:
        assert cles <= set(h) and h["enonce"] and h["test_refutation"]
    par_nom = {h["parametres"][0]: h for h in hypotheses}
    assert par_nom["k_rrf"]["verdict"] == "soutenue" and set(IDS[:6]) <= set(par_nom["k_rrf"]["questions"])
    assert par_nom["bonus_titre"]["verdict"] == "indeterminee" and "q07" in par_nom["bonus_titre"]["questions"]
    assert par_nom["seuil_abstention_confiance"]["verdict"] == "refutee"


def test_rapport_markdown(tmp_path):
    contenu, profil, ablations, hypotheses = enquete(tmp_path)
    texte = ec.rediger(contenu, profil, ablations, hypotheses,
                       {"disponible": False, "motif": "optuna absent", "valeurs": {}})
    lignes = texte.splitlines()
    assert all(any(ligne.startswith(titre) for ligne in lignes) for titre in TITRES), texte
    minuscules = texte.lower()
    for limite in ("réglage", "optimiste", "comparaisons multiples", "interaction", "rejou"):
        assert limite in minuscules, limite
    assert "optuna absent" in texte and "k_rrf" in texte


def test_deposer_n_ecrase_jamais(tmp_path):
    chemins = [ec.deposer(f"rapport {i}", tmp_path / "labo") for i in range(3)]
    assert len(set(chemins)) == 3
    for i, chemin in enumerate(chemins):
        assert chemin.parent == tmp_path / "labo" and chemin.read_text(encoding="utf-8") == f"rapport {i}"
        assert re.fullmatch(r"enquete-causale-\d{8}-\d{6}(-\d+)?\.md", chemin.name)


@pytest.mark.parametrize("optuna_absent", [False, True])
def test_enquete_de_bout_en_bout(tmp_path, monkeypatch, optuna_absent):
    if optuna_absent:
        sans_optuna(monkeypatch)
    jeu = ecrire_jeu(tmp_path)
    contenu = instantane(jeu)
    contenu["essais"] = essais_factices(12)
    evaluateur = Evaluateur()
    rapport = ec.enqueter(deposer_instantane(tmp_path, contenu), evaluateur=evaluateur,
                          dossier_rapports=tmp_path / "rapports", jeu=jeu)
    assert rapport.parent == tmp_path / "rapports" and evaluateur.appels
    texte = rapport.read_text(encoding="utf-8")
    assert all(titre in texte for titre in TITRES)
    assert "q01" in texte and "soutenue" in texte


def test_dossier_de_rapports_par_defaut(tmp_path, monkeypatch):
    monkeypatch.setattr(ec, "RACINE", tmp_path / "depot")
    jeu = ecrire_jeu(tmp_path)
    rapport = ec.enqueter(deposer_instantane(tmp_path, instantane(jeu)), evaluateur=Evaluateur(), jeu=jeu)
    assert rapport.parent == optim_livraison.dossier_rapports_defaut(tmp_path / "depot")


def test_main_supprime_l_instantane_apres_le_rapport(tmp_path, monkeypatch):
    brut = json.loads(ec.JEU_AUTORISE.read_text(encoding="utf-8"))
    ids = [q["id"] for q in (brut["questions"] if isinstance(brut, dict) else brut)]
    monkeypatch.setattr(optim_objectif, "evaluateur_reel", interdit)
    monkeypatch.setattr(ec, "evaluateur_ablation", lambda jeu: Evaluateur(ids))
    chemin = deposer_instantane(tmp_path, instantane(ec.JEU_AUTORISE, ids=ids))
    assert ec.main([str(chemin), "--dossier-rapports", str(tmp_path / "rapports")]) == 0
    assert not chemin.exists() and len(list((tmp_path / "rapports").glob("*.md"))) == 1


def test_main_echec_code_2_et_instantane_conserve(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(optim_objectif, "evaluateur_reel", interdit)
    monkeypatch.setattr(ec, "evaluateur_ablation", interdit)
    contenu = instantane(ecrire_jeu(tmp_path))
    contenu["jeu"]["nom"] = "eval_dataset.json"
    chemin = deposer_instantane(tmp_path, contenu)
    assert ec.main([str(chemin), "--dossier-rapports", str(tmp_path / "rapports")]) == 2
    assert chemin.exists() and capsys.readouterr().err
    assert not (tmp_path / "rapports").exists()


# --------------------------------------------------------------------------- optim_objectif : détail, instantané

def faux_moteur(monkeypatch):
    """Remplace recherche_hybride, reranker et eval_rag ; renvoie la liste des recherches faites."""
    recherches = []

    def chercher(question, top, *, collection, utiliser_reranker, mesures=None):
        recherches.append(question)
        if mesures is not None:
            mesures["similarite_max"] = 0.1 if question.startswith("hors") else 0.9
        return {"premier": ["doc.pdf"], "second": ["autre.pdf", "doc.pdf"]}.get(question, ["autre.pdf"])

    rh = types.ModuleType("recherche_hybride")
    for nom in ("POIDS_SEMANTIQUE", "POIDS_MOTS", "K_RRF", "BONUS_TITRE", "CANDIDATS_RERANK",
                "SEUIL_ABSTENTION_SIMILARITE", "SEUIL_ABSTENTION_CONFIANCE"):
        setattr(rh, nom, 0)
    rh.chercher = chercher
    rh.score_confiance = lambda resultats: 1.0
    rh.doit_s_abstenir = lambda resultats, confiance, similarite: similarite < 0.5
    reranker = types.ModuleType("reranker")
    reranker.CASCADE, reranker.SEUIL_MARGE_RRF, reranker.CANDIDATS_CASCADE = False, 0.3, 6
    eval_rag = types.ModuleType("eval_rag")
    eval_rag.norm = str.lower
    eval_rag.rang_document = lambda res, attendu: res.index(attendu) + 1 if attendu in res else None
    for module in (rh, reranker, eval_rag):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(optim_objectif, "_preparer", lambda: None)
    return recherches


def test_detailler_sur_le_meme_calcul_que_evaluer(tmp_path, monkeypatch):
    recherches = faux_moteur(monkeypatch)
    jeu = tmp_path / "jeu.json"
    jeu.write_text(json.dumps([
        {"id": nom, "categorie": "c", "question": question, "document_attendu": document}
        for nom, question, document in (("a", "premier", "doc.pdf"), ("b", "second", "doc.pdf"),
                                        ("c", "absent", "doc.pdf"), ("d", "hors base", None),
                                        ("e", "piege", None))]), encoding="utf-8")
    evaluer = optim_objectif.evaluateur_reel(jeu)
    mesures = evaluer(dict(REFERENCE))
    faites = len(recherches)
    lignes = evaluer.detailler(dict(REFERENCE))
    assert len(recherches) == faites
    assert [x["id"] for x in lignes] == list("abcde") and [x["index"] for x in lignes] == [0, 1, 2, 3, 4]
    assert [x["rang"] for x in lignes] == [1, 2, None, None, None]
    assert [x["repondable"] for x in lignes] == [True, True, True, False, False]
    assert [x["abstention"] for x in lignes] == [False, False, False, True, False]
    assert [x["succes"] for x in lignes] == [True, False, False, True, False]
    assert lignes[3] == {"id": "d", "index": 3, "categorie": "c", "repondable": False, "document_attendu": None,
                         "rang": None, "similarite": 0.1, "abstention": True, "succes": True}
    assert mesures.n == 3 and mesures.hors_base_refusees == 1


def mesures(**kw):
    valeurs = {"hit1": 50.0, "hit3": 75.0, "mrr": 0.6, "p50_ms": 100.0, "hors_base_refusees": 3,
               "hors_base_total": 4, "faux_refus": 0, "n": 4}
    return optim_objectif.Mesures(**{**valeurs, **kw})


def resultat(gain=True, avec_details=True):
    return optim_objectif.Resultat(
        parametres_reference=dict(REFERENCE), mesures_reference=mesures(), score_reference=0.56,
        meilleurs_parametres=dict(OPTIMISE), meilleures_mesures=mesures(), score_meilleur=0.6,
        essais=2, essais_faisables=2, gain_reel=gain, motif="test", duree_s=1.0,
        historique=[{**e, "mesures": {}} for e in essais_factices()],
        details={"reference": details(set()), "optimise": details(set(IDS))} if avec_details else {})


def test_resultat_sans_details_par_defaut():
    r = resultat(avec_details=False)
    assert r.details == {}


def test_ecrire_instantane(tmp_path, monkeypatch):
    jeu = ecrire_jeu(tmp_path)
    monkeypatch.setenv("RERANKER_CASCADE", "1")
    monkeypatch.delenv("CASCADE_CANDIDATS", raising=False)
    chemin = optim_objectif.ecrire_instantane(
        resultat(), jeu, variables=("RERANKER_CASCADE", "CASCADE_CANDIDATS"), contexte={"graine": 42},
        chemin=tmp_path / "i.json")
    assert chemin == tmp_path / "i.json"
    contenu = json.loads(chemin.read_text(encoding="utf-8"))
    assert contenu["version_instantane"] == 1 and contenu["date"]
    assert contenu["jeu"] == {"nom": jeu.name, "chemin": str(jeu.resolve()), "sha256": ec.empreinte(jeu)}
    assert contenu["parametres_reference"] == REFERENCE and contenu["parametres_optimises"] == OPTIMISE
    assert contenu["questions"] == resultat().details
    assert contenu["essais"] == essais_factices()
    assert contenu["environnement"] == {"RERANKER_CASCADE": "1"} and contenu["contexte"] == {"graine": 42}
    assert ec.charger_instantane(chemin, jeu=jeu) == contenu


def test_ecrire_instantane_chemin_temporaire(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    chemin = optim_objectif.ecrire_instantane(resultat(), ecrire_jeu(tmp_path))
    assert chemin.parent.resolve() == tmp_path.resolve()
    assert chemin.name.startswith("rag_enquete_") and chemin.suffix == ".json"
    assert json.loads(chemin.read_text(encoding="utf-8"))["contexte"] == {}


def test_ecrire_instantane_sans_details(tmp_path):
    with pytest.raises(ValueError):
        optim_objectif.ecrire_instantane(resultat(avec_details=False), ecrire_jeu(tmp_path),
                                         chemin=tmp_path / "i.json")
    assert not (tmp_path / "i.json").exists()


@pytest.mark.parametrize("avec_detail", [True, False])
def test_optimiser_remplit_les_details_si_gain(avec_detail):
    pytest.importorskip("optuna")

    def evaluer(p):
        return mesures(mrr=0.6 if p == REFERENCE else 0.9, hit1=50.0 if p == REFERENCE else 75.0)

    if avec_detail:
        evaluer.detailler = lambda p: details(set() if p == REFERENCE else set(IDS))
    r = optim_objectif.optimiser(evaluer, essais=3, reference=REFERENCE)
    assert r.gain_reel
    assert r.details == ({"reference": details(set()), "optimise": details(set(IDS))} if avec_detail else {})


def test_optimiser_sans_gain_sans_details():
    pytest.importorskip("optuna")

    def evaluer(p):
        return mesures()

    evaluer.detailler = interdit
    assert optim_objectif.optimiser(evaluer, essais=2, reference=REFERENCE).details == {}


# --------------------------------------------------------------------------- lancement détaché

class Processus:
    pid = 4321

    def wait(self, *a, **k):
        raise AssertionError("l'enquêteur détaché ne doit pas être attendu")

    communicate = wait


def faux_popen(monkeypatch, echecs=0):
    appels = []

    def popen(commande, **kw):
        appels.append((commande, kw))
        if len(appels) <= echecs:
            raise OSError("refusé")
        return Processus()

    monkeypatch.setattr(oa.subprocess, "Popen", popen)
    return appels


@pytest.mark.parametrize("avec_dossier", [False, True])
def test_lancer_enqueteur(tmp_path, monkeypatch, avec_dossier):
    monkeypatch.setattr(oa, "RACINE", tmp_path)
    appels = faux_popen(monkeypatch)
    dossier = tmp_path / "rapports" if avec_dossier else None
    assert isinstance(oa.lancer_enqueteur(tmp_path / "i.json", dossier_rapports=dossier), Processus)
    (commande, kw), = appels
    attendue = [sys.executable, str(tmp_path / "enqueteur_causal.py"), str(tmp_path / "i.json")]
    assert commande == attendue + (["--dossier-rapports", str(dossier)] if avec_dossier else [])
    assert Path(kw["cwd"]) == tmp_path and kw["stdin"] == subprocess.DEVNULL and kw["close_fds"] is True
    assert kw["env"]["PYTHONUTF8"] == "1" and not kw.get("shell")
    journal = Path(kw["stdout"].name)
    assert journal.parent == tmp_path / "logs"
    assert re.fullmatch(r"enqueteur-\d{8}-\d{6}-\d+\.log", journal.name)
    assert kw["stderr"] in (kw["stdout"], subprocess.STDOUT)
    if os.name == "nt":
        assert kw["creationflags"] == (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
                                       | subprocess.CREATE_BREAKAWAY_FROM_JOB)
    else:
        assert kw["start_new_session"] is True


@pytest.mark.skipif(os.name != "nt", reason="drapeaux de création propres à Windows")
def test_lancer_enqueteur_repli_sans_breakaway(tmp_path, monkeypatch):
    monkeypatch.setattr(oa, "RACINE", tmp_path)
    appels = faux_popen(monkeypatch, echecs=1)
    oa.lancer_enqueteur(tmp_path / "i.json")
    assert len(appels) == 2
    assert appels[1][1]["creationflags"] == subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP


# --------------------------------------------------------------------------- enchaînement dans main

def preparer_main(tmp_path, monkeypatch):
    """RACINE et le temporaire redirigés vers tmp_path, sans git."""
    shutil.copy(DEPOT / "parametres_rag.json", tmp_path / "parametres_rag.json")
    monkeypatch.setattr(oa, "RACINE", tmp_path)
    monkeypatch.setattr(oa, "ecarts_avec_la_base", lambda base: [])
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))


def executer_main(tmp_path, *, gain=True, livree=True, avec_details=True, enqueteur=None):
    livraison = optim_livraison.Livraison("auto-opt/x" if livree else None, "abc" if livree else None,
                                          tmp_path / "r.md", [], livree, "motif")
    return oa.main(["--essais", "2", "--graine", "7", "--dossier-rapports", str(tmp_path / "rapports")],
                   evaluateur=lambda p: mesures(), optimiser=lambda *a, **k: resultat(gain, avec_details),
                   juger=lambda r, c, jeux: [], livrer=lambda res, **kw: livraison, enqueteur=enqueteur)


def test_main_transmet_l_instantane_a_l_enqueteur_injecte(tmp_path, monkeypatch):
    preparer_main(tmp_path, monkeypatch)
    monkeypatch.setattr(oa, "lancer_enqueteur", interdit)
    appels = []
    assert executer_main(tmp_path, enqueteur=lambda c, **kw: appels.append((c, kw))) == 0
    (chemin, kw), = appels
    assert kw == {"dossier_rapports": tmp_path / "rapports"}
    contenu = json.loads(Path(chemin).read_text(encoding="utf-8"))
    assert contenu["jeu"]["nom"] == "eval_optimisation.json"
    assert set(contenu["contexte"]) == {"branche", "commit", "rapport", "graine"}
    assert contenu["contexte"] == {"branche": "auto-opt/x", "commit": "abc", "rapport": str(tmp_path / "r.md"),
                                   "graine": 7}


@pytest.mark.parametrize("gain, code", [(True, 1), (False, 0)])
def test_main_sans_livraison_pas_d_enquete(tmp_path, monkeypatch, gain, code):
    preparer_main(tmp_path, monkeypatch)
    monkeypatch.setattr(optim_objectif, "ecrire_instantane", interdit)
    appels = []
    assert executer_main(tmp_path, gain=gain, livree=False,
                         enqueteur=lambda *a, **k: appels.append(a)) == code
    assert appels == []


def test_main_lance_le_processus_par_defaut(tmp_path, monkeypatch):
    preparer_main(tmp_path, monkeypatch)
    appels = faux_popen(monkeypatch)
    assert executer_main(tmp_path) == 0
    (commande, kw), = appels
    assert commande[1] == str(tmp_path / "enqueteur_causal.py") and Path(kw["cwd"]) == tmp_path
    assert Path(commande[2]).is_file()


def test_main_echec_de_lancement_sans_effet_sur_le_code(tmp_path, monkeypatch, capsys):
    preparer_main(tmp_path, monkeypatch)
    appels = faux_popen(monkeypatch, echecs=99)
    assert executer_main(tmp_path) == 0
    assert appels and capsys.readouterr().err


def test_main_echec_de_l_instantane_sans_effet_sur_le_code(tmp_path, monkeypatch, capsys):
    preparer_main(tmp_path, monkeypatch)
    appels = []
    assert executer_main(tmp_path, avec_details=False, enqueteur=lambda *a, **k: appels.append(a)) == 0
    assert appels == [] and capsys.readouterr().err
