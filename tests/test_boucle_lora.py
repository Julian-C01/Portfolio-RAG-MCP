"""Boucle LoRA v1.13 : échecs, paires anti-fuite, manifeste, signature du reranker, porte aveugle, livraison.

Sans torch, entraînement, réseau ni modèle : lanceur et évaluateur simulés, filtre sans embeddings, tout sous
tmp_path."""
import hashlib
import json
import os
import random
import subprocess
import sys
from functools import partial
from pathlib import Path

import numpy as np
import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(DEPOT), str(DEPOT / "entrainement"), str(DEPOT / "tests")]

import fuite
import test_enqueteur_causal as te

import boucle_lora as bl
import enqueteur_causal as ec
import reranker

FILTRE = partial(fuite.filtrer, vectoriser=False)
MODELE = "depot/modele@0123abc"
INTERDITS = ("question", "reponse_attendue", "document_attendu", "passage")
CLES_ECHEC = {"id", "categorie", "rang_reference", "rang_optimise", "type_erreur", "famille"}


def sha(chemin):
    return hashlib.sha256(Path(chemin).read_bytes()).hexdigest()


def ecrire_json(chemin, contenu):
    Path(chemin).write_text(json.dumps(contenu, ensure_ascii=False), encoding="utf-8")
    return Path(chemin)


def questions_de(nom):
    contenu = json.loads((DEPOT / nom).read_text(encoding="utf-8"))
    return [q["question"] for q in (contenu["questions"] if isinstance(contenu, dict) else contenu)]


QUESTIONS_INTERDITES = [q for nom in ("eval_optimisation.json", "eval_dataset.json",
                                      "entrainement/jeu_test_reranker.json") for q in questions_de(nom)]


def test_import_leger():
    lourds = ("torch", "transformers", "peft", "onnx", "onnxruntime", "chromadb")
    code = (f"import sys; sys.path.insert(0, {str(DEPOT)!r}); import boucle_lora; "
            f"sys.exit(','.join(m for m in {lourds!r} if m in sys.modules) or 0)")
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, r.stderr
    assert (bl.TAILLE_MIN_AVEUGLE, bl.GAIN_MIN_HIT1, bl.SEUIL_P, bl.MIN_BASCULES) == (144, 5.0, 0.05, 6)


# --------------------------------------------------------------------------- échecs de l'enquêteur

def echec(famille="rang_2_3", **autres):
    return {"id": "o01", "categorie": "c", "rang_reference": 2, "rang_optimise": 2, "type_erreur": "classement",
            "famille": famille, **autres}


def fichier_echecs(tmp_path, echecs, **racine):
    return ecrire_json(tmp_path / "echecs.json", {
        "version": 1, "type": "echecs_persistants", "date": "2026-12-14T10:00:00",
        "jeu": {"nom": "eval_optimisation.json", "sha256": "0" * 64}, "echecs": echecs, **racine})


def test_lire_familles_compte(tmp_path):
    echecs = [echec(), echec(id="o02"), echec("hors_base", id="o03", type_erreur="reponse_hors_base")]
    familles = bl.lire_familles(fichier_echecs(tmp_path, echecs))
    assert {f: n for f, n in familles.items() if n} == {"rang_2_3": 2, "hors_base": 1}


@pytest.mark.parametrize("champ", INTERDITS)
def test_lire_familles_refuse_les_champs_interdits(tmp_path, champ):
    with pytest.raises(ValueError):
        bl.lire_familles(fichier_echecs(tmp_path, [echec(), echec(id="o02", **{champ: "fuite"})]))


@pytest.mark.parametrize("racine", [{"version": 2}, {"type": "autre"}, {"echecs": {}}, {"echecs": [{"id": "o01"}]},
                                    {"echecs": [echec("inconnue")]}])
def test_lire_familles_refuse_un_schema_faux(tmp_path, racine):
    with pytest.raises(ValueError):
        bl.lire_familles(fichier_echecs(tmp_path, **{"echecs": [], **racine}))


def instantane_en_echec():
    """Cinq échecs persistants, un par famille, et un succès ; textes et documents reconnaissables."""
    cas = [("o01", True, None, False), ("o02", True, 2, False), ("o03", True, 7, False),
           ("o04", True, 1, True), ("o05", False, None, False), ("o06", True, 1, False)]
    details = [{"id": i, "index": n, "categorie": "c", "repondable": repondable,
                "document_attendu": "SECRET.pdf" if repondable else None, "question": "SECRET ?", "rang": rang,
                "similarite": 0.8, "abstention": abstention, "succes": i == "o06"}
               for n, (i, repondable, rang, abstention) in enumerate(cas)]
    return {"jeu": {"nom": "eval_optimisation.json", "chemin": "SECRET", "sha256": "a" * 64},
            "questions": {"reference": details, "optimise": details}}


def test_export_reel_de_l_enqueteur(tmp_path):
    instantane = instantane_en_echec()
    chemin = ec.exporter_echecs(instantane, ec.profiler(instantane), tmp_path / "telemetrie")
    texte = chemin.read_text(encoding="utf-8")
    contenu = json.loads(texte)
    assert chemin.parent == tmp_path / "telemetrie" and chemin.name.startswith("echecs-")
    assert set(contenu) == {"version", "type", "date", "jeu", "echecs"}
    assert contenu["jeu"] == {"nom": "eval_optimisation.json", "sha256": "a" * 64}
    assert all(set(e) == CLES_ECHEC for e in contenu["echecs"]) and "SECRET" not in texte
    assert {e["id"]: (e["type_erreur"], e["famille"]) for e in contenu["echecs"]} == {
        "o01": ("classement", "absent_du_classement"), "o02": ("classement", "rang_2_3"),
        "o03": ("classement", "rang_au_dela_3"), "o04": ("abstention_a_tort", "abstention"),
        "o05": ("reponse_hors_base", "hors_base")}
    assert {f: n for f, n in bl.lire_familles(chemin).items() if n} == dict.fromkeys(
        ("absent_du_classement", "rang_2_3", "rang_au_dela_3", "abstention", "hors_base"), 1)
    second = ec.exporter_echecs(instantane, ec.profiler(instantane), tmp_path / "telemetrie")
    assert second != chemin and chemin.read_text(encoding="utf-8") == texte


@pytest.mark.parametrize("repondable, abstention, rang, attendu", [
    (True, False, 3, ("classement", "rang_2_3")), (True, False, 4, ("classement", "rang_au_dela_3")),
    (True, True, None, ("abstention_a_tort", "abstention")), (False, True, 1, ("reponse_hors_base", "hors_base"))])
def test_familles_aux_limites(repondable, abstention, rang, attendu):
    assert ec._nature({"repondable": repondable, "abstention": abstention, "rang": rang}) == attendu


def avec_echec(jeu, ids=te.IDS):
    contenu = te.instantane(jeu, ids=ids)
    contenu["questions"]["optimise"] = te.details(set(ids[1:]), ids)  # ids[0] rate aussi avec la référence
    return contenu


@pytest.mark.parametrize("options, attendu", [
    (("rapports",), "rapports/telemetrie"), (("rapports", "ailleurs"), "ailleurs"), ((), "racine/telemetrie")],
    ids=["sous-les-rapports", "explicite", "racine"])
def test_dossier_de_telemetrie_d_enqueter(tmp_path, monkeypatch, options, attendu):
    monkeypatch.setattr(ec, "RACINE", tmp_path / "racine")
    jeu = te.ecrire_jeu(tmp_path)
    kw = dict(zip(("dossier_rapports", "dossier_telemetrie"), (tmp_path / d for d in options)))
    rapport = ec.enqueter(te.deposer_instantane(tmp_path, avec_echec(jeu)), evaluateur=te.Evaluateur(), jeu=jeu, **kw)
    export, = tmp_path.rglob("echecs-*.json")
    assert rapport.suffix == ".md" and export.parent == tmp_path / attendu
    assert [e["id"] for e in json.loads(export.read_text(encoding="utf-8"))["echecs"]] == ["q01"]


def test_pas_d_export_sans_echec_persistant(tmp_path):
    jeu = te.ecrire_jeu(tmp_path)
    ec.enqueter(te.deposer_instantane(tmp_path, te.instantane(jeu)), evaluateur=te.Evaluateur(), jeu=jeu,
                dossier_rapports=tmp_path / "rapports", dossier_telemetrie=tmp_path / "telemetrie")
    assert not list(tmp_path.rglob("echecs-*")) and not (tmp_path / "telemetrie").exists()


@pytest.mark.parametrize("option, attendu", [(False, "racine/telemetrie"), (True, "choisi")])
def test_dossier_de_telemetrie_de_main(tmp_path, monkeypatch, option, attendu):
    brut = json.loads(ec.JEU_AUTORISE.read_text(encoding="utf-8"))
    ids = [q["id"] for q in (brut["questions"] if isinstance(brut, dict) else brut)]
    monkeypatch.setattr(ec, "RACINE", tmp_path / "racine")
    monkeypatch.setattr(ec, "evaluateur_ablation", lambda jeu: te.Evaluateur(ids))
    chemin = te.deposer_instantane(tmp_path, avec_echec(ec.JEU_AUTORISE, ids))
    options = ["--dossier-telemetrie", str(tmp_path / "choisi")] if option else []
    assert ec.main([str(chemin), "--dossier-rapports", str(tmp_path / "rapports"), *options]) == 0
    export, = tmp_path.rglob("echecs-*.json")
    assert export.parent == tmp_path / attendu


# --------------------------------------------------------------------------- paires et anti-fuite

REFERENCE_FUITE = "Quel est le plafond de remboursement des repas pendant un déplacement professionnel ?"


@pytest.mark.parametrize("candidat, motif", [
    (REFERENCE_FUITE.upper().replace("É", "E"), "identique"),
    (REFERENCE_FUITE.replace("plafond", "plafnd"), "lexical"),
    ("Pendant un déplacement professionnel, quel est le plafond de remboursement des repas ?", "ngrammes")])
def test_motifs_textuels_de_filtrer(candidat, motif):
    gardees, rejets = FILTRE([candidat, "Zorglub mafu tikova ?"], [REFERENCE_FUITE])
    assert gardees == ["Zorglub mafu tikova ?"]
    (rejete, obtenu, score), = rejets
    assert (rejete, obtenu) == (candidat, motif) and 0.7 < score <= 1.0


@pytest.mark.parametrize("vectoriser", ["callable", None])
def test_motif_cosinus_de_filtrer(monkeypatch, vectoriser):
    def vecteurs(textes):
        return np.array([[1.0, 0.0] if t.startswith(("Quel", "Zorglub")) else [0.0, 1.0] for t in textes])

    monkeypatch.setattr(fuite, "vecteurs", vecteurs)
    candidats = ["Zorglub mafu tikova ?", "Brelan vosu dapi ?"]
    gardees, rejets = fuite.filtrer(candidats, [REFERENCE_FUITE], vectoriser=vecteurs if vectoriser else None)
    assert gardees == candidats[1:] and rejets == [(candidats[0], "cosinus", 1.0)]
    assert FILTRE(candidats, [REFERENCE_FUITE]) == (candidats, [])


def test_references_par_defaut_de_filtrer(monkeypatch):
    monkeypatch.setattr(fuite, "questions_reference", lambda: [REFERENCE_FUITE])
    assert FILTRE([REFERENCE_FUITE])[1][0][1] == "identique"


def test_questions_reference_couvre_tous_les_jeux():
    noms = ("dataset", "optimisation", "graph", "temporal", "temporal_generalisation")
    attendues = {q for nom in noms for q in questions_de(f"eval_{nom}.json")}
    attendues |= set(questions_de("entrainement/jeu_test_reranker.json"))
    agent = json.loads((DEPOT / "eval_agent.json").read_text(encoding="utf-8"))
    attendues |= {q if isinstance(q, str) else q["question"]
                  for famille, liste in agent.items() if famille != "_description" for q in liste}
    assert attendues <= set(fuite.questions_reference())

SUJETS = [
    ("teletravail.md", "Matériel fourni au domicile", "Un écran externe et un casque sont remis après validation."),
    ("frais.md", "Plafonds de restauration", "Le repas du midi est remboursé dans la limite de 19 euros."),
    ("securite.md", "Mots de passe", "Chaque mot de passe compte au moins quatorze caractères distincts."),
    ("achats.md", "Seuils de validation", "Au-delà de 5000 euros, deux devis et la direction sont requis."),
    ("support.md", "Délais de rétablissement", "Un incident bloquant est rétabli sous quatre heures ouvrées."),
    ("rgpd.md", "Conservation des journaux", "Les journaux de connexion sont effacés après douze mois."),
    ("guide.md", "Première semaine", "Le tuteur présente l'équipe puis les accès sont ouverts par la DSI."),
    ("tarifs.md", "Astreinte du week-end", "L'option de fin de semaine est facturée chaque mois en supplément."),
]
PASSAGES = [{"corpus": "demo", "document": d, "titre": t, "texte": f"## {t}\n\n{p} Cette règle concerne tous les "
             "salariés. Une exception demande l'accord écrit du responsable."} for d, t, p in SUJETS]
FAMILLES = {"absent_du_classement": 3, "rang_2_3": 2, "rang_au_dela_3": 1, "abstention": 1, "hors_base": 2}


def generer(passages=PASSAGES, familles=FAMILLES, **kw):
    return bl.generer_paires(familles, passages=passages, **{"filtre": FILTRE, **kw})


def test_paires_inedites_bien_formees_et_deterministes():
    paires = generer()
    assert paires and paires == generer()
    textes = [p["texte"] for p in PASSAGES]
    for paire in paires:
        assert set(paire) == {"requete", "origine", "candidats"} and paire["requete"].strip()
        prefixe, famille = paire["origine"].split(":", 1)
        assert prefixe == "boucle" and famille in FAMILLES
        positifs = [c["positif"] for c in paire["candidats"]]
        assert paire["candidats"] and all(c["professeur"] is None for c in paire["candidats"])
        assert positifs == [famille != "hors_base"] + [False] * (len(positifs) - 1)
        assert all(any(t in c["passage"] or c["passage"] in t for t in textes) for c in paire["candidats"])
    requetes = [p["requete"] for p in paires]
    assert len({fuite.normaliser(r) for r in requetes}) == len(requetes)
    assert FILTRE(requetes)[1] == []
    assert len(generer(n_max=3)) <= 3


def test_aucune_famille_aucune_paire():
    assert generer(familles={}) == []


def test_le_filtre_decide():
    assert generer(filtre=lambda candidats, references: ([], [(c, "lexical", 1.0) for c in candidats])) == []


@pytest.mark.parametrize("nom", ["eval_optimisation.json", "eval_dataset.json", "entrainement/jeu_test_reranker.json"])
def test_toute_question_d_evaluation_est_rejetee(nom):
    questions = questions_de(nom)
    candidats = questions + [q.upper().replace("?", " !") for q in questions]
    gardees, rejets = FILTRE(candidats)
    assert gardees == [] and [r[0] for r in rejets] == candidats
    assert all(len(r) == 3 and r[1] in ("identique", "lexical", "ngrammes") for r in rejets)


def test_un_corpus_empoisonne_ne_fait_pas_fuiter_les_jeux():
    pieges = [{"corpus": "demo", "document": f"piege{i}.md", "titre": q, "texte": f"## {q}\n\n{q} Voir la suite."}
              for i, q in enumerate(QUESTIONS_INTERDITES[::12])]
    requetes = [p["requete"] for p in generer(PASSAGES + pieges)]
    assert requetes
    assert not {fuite.normaliser(r) for r in requetes} & {fuite.normaliser(q) for q in QUESTIONS_INTERDITES}
    assert FILTRE(requetes)[1] == []


# --------------------------------------------------------------------------- candidat et manifeste

def candidat(racine, id_essai="essai-1", requetes=("Requête d'entraînement sur les badges visiteurs",)):
    dossier = bl.creer_dossier_candidat(id_essai, racine=racine)
    donnees = dossier / "donnees.jsonl"
    donnees.write_text("".join(json.dumps({"requete": r, "origine": "boucle:rang_2_3", "candidats": []},
                                          ensure_ascii=False) + "\n" for r in requetes), encoding="utf-8")
    (dossier / "model.onnx").write_bytes(b"faux onnx")
    bl.ecrire_manifeste(dossier, donnees=donnees, modele_base=MODELE, onnx=dossier / "model.onnx")
    return dossier


def test_dossier_candidat_isole(tmp_path):
    dossier = bl.creer_dossier_candidat("essai_A-1", racine=tmp_path)
    assert dossier == tmp_path / "essai_A-1" and dossier.is_dir() and not list(dossier.iterdir())
    with pytest.raises(FileExistsError):
        bl.creer_dossier_candidat("essai_A-1", racine=tmp_path)


@pytest.mark.parametrize("id_essai", ["", ".", "..", "../x", "a/b", "a\\b", "a b", "é", "x\n"])
def test_dossier_candidat_refuse_un_identifiant_douteux(tmp_path, id_essai):
    with pytest.raises(ValueError):
        bl.creer_dossier_candidat(id_essai, racine=tmp_path / "racine")
    assert not (tmp_path / "x").exists()


def test_manifeste_sha256(tmp_path):
    dossier = candidat(tmp_path)
    manifeste = json.loads((dossier / "manifeste.json").read_text(encoding="utf-8"))
    assert manifeste["version"] == 1 and manifeste["id_essai"] == "essai-1" and manifeste["date"]
    assert manifeste["donnees"] == {"fichier": "donnees.jsonl", "sha256": sha(dossier / "donnees.jsonl")}
    assert manifeste["onnx"] == {"fichier": "model.onnx", "sha256": sha(dossier / "model.onnx")}
    assert manifeste["modele_base"] == {"depot": "depot/modele", "revision": "0123abc",
                                        "sha256": hashlib.sha256(MODELE.encode()).hexdigest()}
    assert bl.verifier_manifeste(dossier) == manifeste


@pytest.mark.parametrize("fichier", ["model.onnx", "donnees.jsonl", "manifeste.json"])
@pytest.mark.parametrize("supprimer", [False, True])
def test_alteration_detectee(tmp_path, fichier, supprimer):
    dossier = candidat(tmp_path)
    if supprimer:
        (dossier / fichier).unlink()
    else:
        (dossier / fichier).write_bytes((dossier / fichier).read_bytes()[:-1] + b"X")
    with pytest.raises(ValueError):
        bl.verifier_manifeste(dossier)


@pytest.mark.parametrize("code", [0, 3])
def test_entrainer_avec_un_lanceur_simule(tmp_path, code):
    dossier = bl.creer_dossier_candidat("e", racine=tmp_path)
    donnees = dossier / "donnees.jsonl"
    donnees.write_text("{}\n", encoding="utf-8")
    appels = []

    def lanceur(commande, cwd, env):
        appels.append((commande, cwd, env))
        if not code:
            (dossier / "model.onnx").write_bytes(b"faux onnx")
        return code

    if code:
        with pytest.raises(RuntimeError):
            bl.entrainer(dossier, donnees, lanceur=lanceur)
    else:
        assert bl.entrainer(dossier, donnees, lanceur=lanceur) == dossier / "model.onnx"
    (commande, cwd, env), = appels
    assert "python" in Path(commande[0]).name.lower() and commande[1] == "-I"
    assert Path(commande[2]) == DEPOT / "entrainement" / "finetuner_lora.py"
    assert commande[3::2] == ["--donnees", "--sortie"]
    assert [Path(commande[4]).resolve(), Path(commande[6]).resolve()] == [donnees.resolve(), dossier.resolve()]
    assert Path(cwd).is_dir() and isinstance(env, dict)


def test_entrainer_sans_modele_produit(tmp_path):
    dossier = bl.creer_dossier_candidat("e", racine=tmp_path)
    with pytest.raises(RuntimeError):
        bl.entrainer(dossier, dossier / "donnees.jsonl", lanceur=lambda commande, cwd, env: 0)


# --------------------------------------------------------------------------- signature du reranker

def test_signature_suit_le_contenu_du_modele(tmp_path, monkeypatch):
    modele = tmp_path / "model.onnx"
    monkeypatch.setenv("MODELE_RERANKER_CHEMIN", str(modele))
    modele.write_bytes(b"poids A")
    premiere = reranker.signature()
    assert sha(modele) in premiere and reranker.signature() == premiere
    modele.write_bytes(b"poids B, plus longs")
    assert sha(modele) in reranker.signature() and reranker.signature() != premiere
    avant = modele.stat().st_mtime_ns
    deuxieme = reranker.signature()
    modele.write_bytes(b"poids C, plus longs")  # même taille : seule la date de modification change
    os.utime(modele, ns=(avant + 10**9, avant + 10**9))
    assert reranker.signature() != deuxieme


@pytest.mark.parametrize("chemin", [None, "absent.onnx"])
def test_signature_de_reference_sans_lecture(tmp_path, monkeypatch, chemin):
    def interdit(*args, **kwargs):
        raise AssertionError("aucune lecture ni téléchargement attendus")

    monkeypatch.setattr(reranker, "empreinte_fichier", interdit)
    monkeypatch.setattr(reranker, "telecharger_verifie", interdit)
    if chemin:
        monkeypatch.setenv("MODELE_RERANKER_CHEMIN", str(tmp_path / chemin))
    else:
        monkeypatch.delenv("MODELE_RERANKER_CHEMIN", raising=False)
    assert reranker.FICHIERS["model.onnx"][1] in reranker.signature()


# --------------------------------------------------------------------------- porte aveugle (jeu simulé)

def questions_aveugles(n=144):
    """Pseudo-mots tirés au sort : indépendants de tout jeu du dépôt et des requêtes d'entraînement."""
    tirage = random.Random(1913)
    syllabes = [c + v for c in "bdfgjklmnprstvz" for v in ("a", "e", "i", "o", "u", "ou", "an")]

    def mot():
        return "".join(tirage.choice(syllabes) for _ in range(3))

    return [{"id": f"z{i:03d}", "question": " ".join(mot() for _ in range(6)) + " ?", "document_attendu": "doc.md"}
            for i in range(n)]


class Evaluateur:
    """Référence : rang 1 pour les `justes` premières questions, rang 2 ensuite. Candidat : `gagnees` passent au
    rang 1, `perdues` tombent au rang 2, `sorties` (rang 2) quittent le classement."""

    def __init__(self, gagnees=8, perdues=0, sorties=0, justes=100):
        self.gagnees, self.perdues, self.sorties, self.justes, self.modeles = gagnees, perdues, sorties, justes, []

    def __call__(self, modele, questions):
        self.modeles.append(modele)
        return [self.rang(int(q["id"][1:]), modele is not None) for q in questions]

    def rang(self, i, candidat):
        fin = self.justes + self.gagnees
        if i < self.justes:
            return 2 if candidat and i < self.perdues else 1
        if candidat and i < fin:
            return 1
        return None if candidat and i < fin + self.sorties else 2


@pytest.fixture
def montage(tmp_path):
    dossier = candidat(tmp_path / "candidats")
    jeu = ecrire_json(tmp_path / "aveugle.json", {"questions": questions_aveugles()})
    return dossier, jeu, tmp_path / "journal.jsonl"


def porter(montage, evaluateur=None, **kw):
    dossier, jeu, journal = montage
    arguments = {"jeu": jeu, "sha256": sha(jeu) if jeu.exists() else None, "evaluateur": evaluateur or Evaluateur(),
                 "journal": journal, "filtre": FILTRE, **kw}
    verdict = bl.porte_aveugle(dossier, **arguments)
    assert verdict["verdict"] in ("rejete", "promouvable") and verdict["motif"]
    return verdict["verdict"]


def test_promouvable_sur_un_jeu_independant(montage):
    evaluateur = Evaluateur(gagnees=8)  # +5,56 points, 8 bascules favorables, p = 0,008
    assert porter(montage, evaluateur) == "promouvable"
    assert None in evaluateur.modeles
    assert {Path(m) for m in evaluateur.modeles if m is not None} == {montage[0] / "model.onnx"}
    assert bl.verifier_journal(montage[2])


def test_gain_de_cinq_points_exactement(montage):
    ecrire_json(montage[1], {"questions": questions_aveugles(200)})
    assert porter(montage, Evaluateur(gagnees=10)) == "promouvable"


@pytest.mark.parametrize("cas", [
    {"gagnees": 7},  # +4,86 points pour 144 questions, p = 0,016 : seul le gain manque
    {"gagnees": 20, "perdues": 12},  # +5,56 points mais p > 0,05
    {"gagnees": 10, "sorties": 3},  # Hit@3 dégradé
    {"gagnees": 0},
], ids=["gain", "significativite", "hit3", "nul"])
def test_rejete_juste_sous_les_seuils(montage, cas):
    assert porter(montage, Evaluateur(**cas)) == "rejete"


@pytest.mark.parametrize("arguments", [{"jeu": None, "sha256": None}, {"sha256": None}, {"sha256": "0" * 64}],
                         ids=["sans-jeu", "sans-empreinte", "empreinte-fausse"])
def test_rejet_par_defaut(montage, arguments):
    assert porter(montage, **arguments) == "rejete"


def trop_court(questions):
    questions.pop()


def id_double(questions):
    questions[1]["id"] = questions[0]["id"]


def texte_double(questions):
    questions[1]["question"] = questions[0]["question"]


def fuite_evaluation(questions):
    questions[3]["question"] = questions_de("eval_dataset.json")[0].upper()


def fuite_entrainement(questions):
    questions[3]["question"] = "Requête d'entraînement sur les badges visiteurs"


@pytest.mark.parametrize("alterer", [trop_court, id_double, texte_double, fuite_evaluation, fuite_entrainement])
def test_rejet_d_un_jeu_insuffisant_ou_fuite(montage, alterer):
    questions = questions_aveugles()
    alterer(questions)
    ecrire_json(montage[1], {"questions": questions})
    assert porter(montage) == "rejete"


def test_le_jeu_de_test_du_reranker_n_est_pas_aveugle(montage):
    jeu = DEPOT / "entrainement" / "jeu_test_reranker.json"
    assert porter(montage, jeu=jeu, sha256=sha(jeu)) == "rejete"
    completes = questions_aveugles(81) + json.loads(jeu.read_text(encoding="utf-8"))["questions"]
    ecrire_json(montage[1], {"questions": completes})
    assert len(completes) == 144 and porter(montage) == "rejete"


def test_rejet_si_le_manifeste_est_invalide(montage):
    (montage[0] / "model.onnx").write_bytes(b"modele substitue")
    assert porter(montage) == "rejete"


def test_rejet_si_l_evaluateur_echoue(montage):
    def casse(modele, questions):
        raise RuntimeError("panne")

    assert porter(montage, casse) == "rejete"
    assert porter(montage, lambda modele, questions: [1]) == "rejete"


def lignes(journal):
    return journal.read_text(encoding="utf-8").splitlines()


def test_journal_en_ajout_seul_et_chaine(montage):
    journal = montage[2]
    porter(montage)
    premiere = lignes(journal)
    porter(montage, sha256="0" * 64)
    toutes = lignes(journal)
    assert toutes[:len(premiere)] == premiere and len(toutes) > len(premiere)
    entrees = [json.loads(ligne) for ligne in toutes]
    assert all(e["empreinte"] and "precedent" in e for e in entrees)
    assert [e["precedent"] for e in entrees[1:]] == [e["empreinte"] for e in entrees[:-1]]
    assert bl.verifier_journal(journal)


@pytest.mark.parametrize("alteration", ["modifiee", "retiree", "illisible"])
def test_journal_altere_rejette(montage, alteration):
    journal = montage[2]
    porter(montage)
    porter(montage, sha256="0" * 64)
    contenu = lignes(journal)
    if alteration == "modifiee":
        contenu[0] = json.dumps({**json.loads(contenu[0]), "ajout": "réécrit"})
    elif alteration == "retiree":
        del contenu[0]
    else:
        contenu[0] = "pas du JSON"
    journal.write_text("\n".join(contenu) + "\n", encoding="utf-8")
    assert not bl.verifier_journal(journal)
    assert porter(montage) == "rejete"


# --------------------------------------------------------------------------- livraison

def git(depot, *args):
    return subprocess.run(["git", "-C", str(depot), *args], check=True, capture_output=True,
                          encoding="utf-8").stdout.strip()


@pytest.fixture
def depot(tmp_path, monkeypatch):
    for nom in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR",
                "GIT_NAMESPACE", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.delenv(nom, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    depot, distant = tmp_path / "depot", tmp_path / "distant.git"
    depot.mkdir()
    git(tmp_path, "init", "-q", "--bare", str(distant))
    git(depot, "init", "-q", "-b", "main")
    for cle, valeur in (("user.name", "Essai"), ("user.email", "essai@example.invalid"), ("core.autocrlf", "false")):
        git(depot, "config", cle, valeur)
    (depot / ".gitignore").write_bytes((DEPOT / ".gitignore").read_bytes())
    git(depot, "add", ".")
    git(depot, "commit", "-q", "-m", "base")
    git(depot, "remote", "add", "origin", str(distant))
    return depot


def test_livraison_sans_onnx_ni_push(tmp_path, depot):
    dossier = candidat(depot / "candidats_lora")
    jeu = ecrire_json(tmp_path / "aveugle.json", {"questions": questions_aveugles()})
    verdict = bl.porte_aveugle(dossier, jeu=jeu, sha256=sha(jeu), evaluateur=Evaluateur(), filtre=FILTRE,
                               journal=tmp_path / "journal.jsonl")
    avant = git(depot, "rev-parse", "main")
    r = bl.livrer(dossier, verdict, depot=depot, dossier_rapports=tmp_path / "rapports")
    assert {"branche", "commit", "rapport"} <= set(r)
    assert git(depot, "rev-parse", r["branche"]) == git(depot, "rev-parse", r["commit"])
    assert git(depot, "rev-parse", f"{r['commit']}^") == avant == git(depot, "rev-parse", "main")
    assert sorted(git(depot, "diff", "--name-only", "main", r["commit"]).splitlines()) == [
        "livraisons_lora/essai-1/manifeste.json", "livraisons_lora/essai-1/rapport.md"]
    assert ".onnx" not in git(depot, "ls-tree", "-r", "--name-only", r["commit"])
    livre = json.loads(git(depot, "show", f"{r['commit']}:livraisons_lora/essai-1/manifeste.json"))
    assert livre == bl.verifier_manifeste(dossier)
    assert Path(r["rapport"]).name.endswith(".md")
    assert git(depot, "symbolic-ref", "--short", "HEAD") == "main" and git(depot, "status", "--porcelain") == ""
    assert len(git(depot, "worktree", "list").splitlines()) == 1
    assert git(depot, "ls-remote", "origin") == ""


# --------------------------------------------------------------------------- exclusions Git

@pytest.mark.parametrize("chemin, ignore", [
    ("model.onnx", True), ("a/b/model.onnx", True), ("livraisons_lora/e/model.onnx", True),
    ("candidats_lora/e/manifeste.json", True), ("telemetrie/journal_porte.jsonl", True),
    ("livraisons_lora/e/manifeste.json", False), ("livraisons_lora/e/rapport.md", False)])
def test_gitignore(chemin, ignore):
    r = subprocess.run(["git", "-C", str(DEPOT), "check-ignore", "-q", "--no-index", chemin], capture_output=True, check=False)
    assert r.returncode == (0 if ignore else 1)
