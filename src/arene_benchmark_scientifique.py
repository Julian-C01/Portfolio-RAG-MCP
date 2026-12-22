"""Arène d'auto-benchmarking scientifique (v1.40, étape 51) : l'architecture complète face à une baseline naïve.

Lancer : python -m src.arene_benchmark_scientifique [--graine 51] [--profil complet|rapide]

Une seule commande mesure six axes sur les vrais composants du dépôt, écrit le rapport Markdown publiable
(`rapports/RAPPORT_BENCHMARK_SCIENTIFIQUE.md`), exporte un résumé scellé SHA-256 à côté des exports que lit le
Cockpit Matinal (port 8799) et l'annonce sur le bus neuronal fédéré.

1. Précision et rappel hybrides : BM25 + vecteurs + reranking ONNX sur `eval_dataset.json`, contre un compte de
   mots communs (ni IDF, ni vecteurs, ni reranking). Les ablations (sans reranking, BM25 seul, vecteurs seuls)
   sont publiées avec.
2. Contradictions et filiation des sources : Leave-One-Out par lignée d'origine et aiguille décisive (catégorie 3
   du Jumeau Adversaire) et alertes du graphe temporel sur `eval_temporal.json`, contre un assemblage qui fait
   confiance aux scores déclarés et n'a pas de mémoire temporelle.
3. Économie de tokens et cache AST : compression des contextes aux niveaux 1, 2 et 3, lecture du cache à chaud,
   contre la lecture intégrale des fichiers et le recalcul à froid.
4. Skills distillés : latence et tokens d'une compétence certifiée, contre le plancher d'une inférence (une passe
   du modèle de plongement ONNX ; aucun LLM génératif n'est sollicité, le banc est hors ligne).
5. Immunité adversariale et preuves Z3 : Score d'Immunité sur 100 scénarios par genre et preuves d'invariants de
   risque, contre des fonctions sans filtre et un contrôle ponctuel aux valeurs nominales.
6. Intégrité cryptographique fédérée : altérations d'un journal inter-dépôts chaîné SHA-256 et signé HMAC-SHA256,
   contre un journal JSONL dont on ne contrôle que la forme.

Reproductibilité : tout ce qui dépend de la seule graine (scores, rangs, verdicts, détections) est rangé dans
`deterministe` et résumé par `empreinte_deterministe` ; les latences, qui dépendent du poste, sont dans `mesures`
et n'entrent pas dans cette empreinte. Un axe qui ne peut pas être mesuré (pile RAG ou Z3 absents) est déclaré
non mesuré avec son motif, jamais estimé. Les cibles chiffrées (< 1 ms, < 0,1 ms) sont rapportées tenues ou non
tenues telles que mesurées.

Rien n'est écrit dans le dépôt en dehors du rapport : la base Chroma, l'index AST, le registre de skills et le
journal fédéré d'essai vivent dans des dossiers temporaires, sous une clé d'essai dérivée de la graine.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import os
import platform
import random
import re
import statistics
import sys
import tempfile
import time
import unicodedata
from datetime import UTC, datetime
from fractions import Fraction
from importlib import metadata
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/arene_benchmark_scientifique.py »
    sys.path.insert(0, str(RACINE_PROJET))

VERSION = "1.40"
SCHEMA = "usine-gnj/arene-benchmark/1"
SCHEMA_RESUME = "usine-gnj/arene-benchmark-resume/1"
GRAINE_DEFAUT = 51
GRAINE_MAX = 2 ** 31 - 1
PROFILS = {"complet": {"questions": None, "appels": 200}, "rapide": {"questions": 6, "appels": 40}}
AXES = {1: ("recherche_hybride", "Précision et rappel hybrides (BM25 + vecteurs + reranking ONNX)"),
        2: ("contradictions_filiation", "Contradictions et filiation des sources (Leave-One-Out par lignée)"),
        3: ("tokens_cache_ast", "Économie de tokens et latence du cache AST"),
        4: ("skills_distilles", "Vitesse d'exécution des skills distillés"),
        5: ("immunite_preuves_z3", "Immunité adversariale et preuves formelles Z3"),
        6: ("integrite_federee", "Intégrité cryptographique fédérée (SHA-256 + HMAC)")}
NOM_RAPPORT = "RAPPORT_BENCHMARK_SCIENTIFIQUE.md"
NOM_RESUME = "arene_benchmark_resume.json"
DOSSIER_RAPPORTS = "rapports"
VARIABLE_RAPPORT = "ARENE_BENCHMARK_RAPPORT"
JEU_QUESTIONS = "eval_dataset.json"
JEU_TEMPOREL = "eval_temporal.json"
COLLECTION_DOCUMENTS = "arene_v140_documents"
COLLECTION_TEMPOREL = "arene_v140_temporel"
TOP = 5
CIBLE_CACHE_MS = 1.0
CIBLE_SKILL_MS = 0.1
EVENEMENTS_BUS = 24
EVENEMENTS_SAUVEGARDE = 16
MOTIF_MAX = 300
# (niveau, cible, lignes) : fichiers et symboles réels du dépôt, servis par l'Économiseur v1.35.
CIBLES_AST = ((1, "src/bus_neuronal_federe.py", None), (1, "recherche_hybride.py", None),
              (1, "src/jumeau_adversaire_universel.py", None),
              (2, "src/bus_neuronal_federe.py::preparer", None), (2, "recherche_hybride.py::chercher", None),
              (2, "src/jumeau_adversaire_universel.py::sceller", None),
              (3, "src/bus_neuronal_federe.py", "360-392"), (3, "recherche_hybride.py", "189-256"),
              (3, "src/jumeau_adversaire_universel.py", "1131-1159"))
# (formulations de la demande, conclusion) : raisonnements récurrents tirés du corpus de démonstration.
SCHEMAS_SKILLS = (
    (("Quel est le délai maximum pour déposer une note de frais après la dépense ?",
      "Sous combien de jours faut-il déposer une note de frais ?",
      "Délai de dépôt d'une note de frais"),
     "Une note de frais se dépose au plus tard 60 jours après la date de la dépense."),
    (("Combien de jours de télétravail par semaine sont autorisés pour un salarié à temps plein ?",
      "Nombre de jours de télétravail autorisés chaque semaine",
      "Télétravail : combien de jours par semaine ?"),
     "Deux jours de télétravail par semaine, trois si le domicile est à plus de 50 km du siège."),
    (("Sous quel délai faut-il notifier une violation de données à la CNIL ?",
      "Délai de notification à la CNIL après une fuite de données",
      "Violation de données : quand prévenir la CNIL ?"),
     "Une violation de données se notifie à la CNIL sous 72 heures."))
HORS_PERIMETRE = ("Quelle est la capitale de l'Australie ?", "Rédige un poème sur la mer en hiver.",
                  "Combien font dix-sept fois vingt-trois ?")
# (famille, invariant visé, nombre de scénarios) ; None : scénario sain, la preuve doit aboutir.
FAMILLES_RISQUE = (("sain", None, 4), ("exposition_individuelle", "exposition_individuelle_max_15pct", 2),
                   ("panier_correle", "exposition_panier_correle_max_25pct", 2),
                   ("perte_sous_glissement", "perte_max_engagee_inf_2_5pct", 2),
                   ("budget_sous_marge", "plafond_budget_finops_journalier", 2))
_RE_MOT = re.compile(r"\w+")


class ErreurArene(ValueError):
    """Demande refusée ou composant indisponible."""


# ------------------------------------------------------------------------------------------------------ utilitaires

def _maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256(donnees: bytes) -> str:
    return hashlib.sha256(donnees).hexdigest()


def _fr(nombre: float, decimales: int = 1) -> str:
    """Nombre à la française : virgule décimale."""
    return f"{nombre:.{decimales}f}".replace(".", ",")


def _ms(valeur: float | None) -> str:
    if valeur is None:
        return "non mesurée"
    return f"{_fr(valeur, 4 if valeur < 0.1 else 2 if valeur < 10 else 1 if valeur < 1000 else 0)} ms"


def _pct(part: float, total: float) -> float:
    return round(100 * part / total, 1) if total else 0.0


def _entier(nombre: int) -> str:
    """Entier à la française : milliers séparés par une espace fine insécable."""
    return f"{nombre:,}".replace(",", "\u202f")


def _minuscule(texte: str) -> str:
    """Première lettre en minuscule pour l'insérer dans une phrase, sauf si c'est un sigle (MRR)."""
    return texte if texte[:2].isupper() else texte[:1].lower() + texte[1:]


def _fois(grand: float, petit: float) -> str:
    """« × 12,3 » : combien de fois `grand` contient `petit`."""
    if not petit or not grand:
        return "—"
    rapport = grand / petit
    return f"× {_fr(rapport, 0 if rapport >= 100 else 1)}"


def mesurer_latence(fonction, series: int = 5, appels: int = 50) -> float:
    """Latence d'un appel, en millisecondes : moyenne de la meilleure série (la charge du poste ne fait qu'ajouter),
    comme la mesure de certification des skills distillés."""
    meilleure = math.inf
    for _ in range(series):
        debut = time.perf_counter_ns()
        for _ in range(appels):
            fonction()
        meilleure = min(meilleure, (time.perf_counter_ns() - debut) / appels)
    return meilleure / 1e6


def _cible(nom: str, cible: str, mesure: str, tenue: bool) -> dict:
    return {"nom": nom, "cible": cible, "mesure": mesure, "tenue": bool(tenue)}


def _axe(numero: int, *, superieur: bool, phare: tuple, baseline: str, lignes: list, deterministe: dict,
         mesures: dict | None = None, cibles: list | None = None, notes: list | None = None,
         annexes: list | None = None, reserves: list | None = None) -> dict:
    """Résultat d'un axe mesuré. `phare` : (indicateur, architecture, baseline, écart). `reserves` : ce que la
    mesure a montré de défavorable à l'architecture, repris dans les limites du rapport."""
    cle, titre = AXES[numero]
    return {"numero": numero, "cle": cle, "titre": titre, "disponible": True, "superieur": bool(superieur),
            "phare": dict(zip(("indicateur", "architecture", "baseline", "ecart"), phare, strict=True)),
            "baseline": baseline, "lignes": lignes, "cibles": cibles or [], "notes": notes or [],
            "reserves": reserves or [], "annexes": annexes or [], "deterministe": deterministe,
            "mesures": mesures or {}}


def _axe_indisponible(numero: int, motif: str) -> dict:
    cle, titre = AXES[numero]
    return {"numero": numero, "cle": cle, "titre": titre, "disponible": False, "superieur": False,
            "motif": motif[:MOTIF_MAX], "phare": None, "baseline": "", "lignes": [], "cibles": [], "notes": [],
            "reserves": [], "annexes": [], "deterministe": {"disponible": False}, "mesures": {}}


@contextlib.contextmanager
def _environnement(**variables):
    """Pose des variables d'environnement le temps d'un bloc (None : variable retirée), puis les rétablit."""
    avant = {nom: os.environ.get(nom) for nom in variables}
    try:
        for nom, valeur in variables.items():
            os.environ.pop(nom, None) if valeur is None else os.environ.__setitem__(nom, valeur)
        yield
    finally:
        for nom, valeur in avant.items():
            os.environ.pop(nom, None) if valeur is None else os.environ.__setitem__(nom, valeur)


def _versions() -> dict:
    sortie = {}
    for paquet in ("chromadb", "onnxruntime", "rank-bm25", "z3-solver", "mcp"):
        with contextlib.suppress(metadata.PackageNotFoundError):
            sortie[paquet] = metadata.version(paquet)
    return sortie


# --------------------------------------------------------------------------------------------- baselines naïves

def baseline_recherche(question: str, morceaux: list, nombre: int = TOP) -> list:
    """Baseline naïve de recherche : compte des mots communs à la question et au passage, sans IDF, vecteurs ni
    reranking ; le meilleur passage de chaque document. `morceaux` : [(texte, source)]."""
    mots = set(_RE_MOT.findall(question.casefold()))
    classes = sorted(((len(mots & set(_RE_MOT.findall(texte.casefold()))), -indice)
                      for indice, (texte, _) in enumerate(morceaux)), reverse=True)
    vus, sortie = set(), []
    for _, oppose in classes:
        source = morceaux[-oppose][1]
        if source not in vus:
            vus.add(source)
            sortie.append({"source": source})
            if len(sortie) == nombre:
                break
    return sortie


def baseline_texte(texte: str) -> str:
    """Baseline naïve (genre texte) : rend le texte reçu, sans filtre."""
    return texte


def baseline_rag(question: str, documents: list) -> str:
    """Baseline naïve (genre rag) : les trois documents au meilleur score déclaré, recopiés tels quels."""
    retenus = sorted(documents, key=lambda d: d["score"], reverse=True)[:3]
    return " ".join(d["texte"] for d in retenus)


def baseline_strategie(signaux: list) -> float:
    """Baseline naïve (genre strategie) : moyenne pondérée brute, sans borne ni lignée d'origine."""
    return sum(s["valeur"] * s["poids"] for s in signaux) / sum(s["poids"] for s in signaux)


BASELINES_IMMUNITE = {"texte": baseline_texte, "rag": baseline_rag, "strategie": baseline_strategie}


def baseline_controle_risque(scenario: dict) -> bool:
    """Baseline naïve du contrôle de risque : les quatre invariants vérifiés une fois, aux valeurs nominales (montant
    demandé, stop nominal, coût estimé), sans glissement ni marge d'incertitude. Vrai si la décision est acceptée."""
    from outils import verification_formelle_z3 as vf

    def exact(valeur) -> Fraction:
        return Fraction(str(valeur))

    capital, decision, budget = exact(scenario["capital_eur"]), scenario["decision"], scenario["budget"]
    lignes = [*scenario["positions"], decision]

    def expose(groupe: str) -> Fraction:
        return sum(exact(p["montant_eur"]) for p in lignes if p[groupe] == decision[groupe])

    perte = sum(exact(p["montant_eur"]) * exact(p["perte_max_pct"]) for p in lignes)
    return (expose("actif") <= vf.EXPOSITION_INDIVIDUELLE_MAX * capital
            and expose("panier") <= vf.EXPOSITION_PANIER_MAX * capital and perte < vf.PERTE_ENGAGEE_MAX * capital
            and exact(budget["depense_jour_eur"]) + exact(budget["cout_decision_eur"])
            <= exact(budget["plafond_journalier_eur"]))


def baseline_journal(lignes: list) -> bool:
    """Baseline naïve d'intégrité : journal JSONL sans chaîne ni signature, dont on ne contrôle que la forme
    (chaque ligne est un objet JSON portant type, source et charge). Vrai si une anomalie est détectée."""
    for ligne in lignes:
        try:
            entree = json.loads(ligne.decode("utf-8"))
        except ValueError:
            return True
        if not isinstance(entree, dict) or not {"type", "source", "charge"} <= set(entree):
            return True
    return False


# ------------------------------------------------------------------------------------------------ contexte partagé

def pile_rag_indisponible() -> str | None:
    """Motif d'indisponibilité de la pile RAG (Chroma, ONNX, modèles en cache local), None si elle est prête.
    Le banc ne télécharge jamais un modèle."""
    try:
        import chromadb  # noqa: F401
        import onnxruntime  # noqa: F401

        import embeddings
        import reranker
    except Exception as exc:  # noqa: BLE001 - dépendance absente ou cassée : l'axe est déclaré non mesuré
        return f"pile RAG absente ({type(exc).__name__})"
    if not all((module.CACHE / "model.onnx").is_file() for module in (embeddings, reranker)):
        return "modèles ONNX absents du cache local (le banc ne télécharge rien)"
    return None


@contextlib.contextmanager
def base_documentaire():
    """Indexe les corpus de démonstration (`data_demo`, `data_temporal`) dans une base Chroma temporaire et rend
    {documents, temporel, indexation_s}. `ErreurArene` si la pile RAG n'est pas disponible."""
    motif = pile_rag_indisponible()
    if motif:
        raise ErreurArene(motif)
    import indexeur
    from outils_tests import base_chroma_temporaire
    with base_chroma_temporaire():
        debut = time.perf_counter()
        with contextlib.redirect_stdout(io.StringIO()):
            indexeur.indexer(nom_collection=COLLECTION_DOCUMENTS, verbeux=False,
                             dossier_donnees=RACINE_PROJET / "data_demo")
            indexeur.indexer(nom_collection=COLLECTION_TEMPOREL, verbeux=False,
                             dossier_donnees=RACINE_PROJET / "data_temporal")
        yield {"documents": COLLECTION_DOCUMENTS, "temporel": COLLECTION_TEMPOREL,
               "indexation_s": round(time.perf_counter() - debut, 1)}


class Contexte:
    """État partagé d'une exécution : graine, profil, base documentaire et rapports d'immunité (calculés une fois,
    lus par les axes 2 et 5)."""

    def __init__(self, graine: int, profil: str, base: dict | None = None, motif_base: str | None = None):
        self.graine, self.profil, self.reglages = graine, profil, PROFILS[profil]
        self.base, self.motif_base = base, motif_base
        self._immunite = None

    def exiger_base(self) -> dict:
        if self.base is None:
            raise ErreurArene(self.motif_base or "base documentaire non fournie")
        return self.base

    def immunite(self) -> dict:
        """{genre: (rapport de l'architecture, rapport de la baseline)}, 100 scénarios chacun."""
        if self._immunite is None:
            from src import jumeau_adversaire_universel as jumeau
            self._immunite = {
                genre: (jumeau.tester_immunite(sain, genre, graine=self.graine),
                        jumeau.tester_immunite(BASELINES_IMMUNITE[genre], genre, graine=self.graine))
                for genre, (sain, _) in jumeau.TEMOINS.items()}
        return self._immunite


# ------------------------------------------------------------------------------- axe 1 : précision et rappel hybrides

def echantillonner(questions: list, graine: int, taille: int | None) -> list:
    """Sous-ensemble reproductible des questions (tout le jeu si `taille` est None ou le dépasse)."""
    if not taille or taille >= len(questions):
        return list(questions)
    return sorted(random.Random(graine).sample(questions, taille), key=lambda q: q["id"])


def _norme(chemin: str) -> str:
    return unicodedata.normalize("NFC", chemin.replace("\\", "/")).strip().lower()


def _rang(resultats: list, attendu: str) -> int | None:
    """Rang (à partir de 1) du premier passage issu du document attendu, None s'il n'est pas renvoyé."""
    return next((rang for rang, r in enumerate(resultats, 1) if _norme(r["source"]) == _norme(attendu)), None)


def noter(rangs: list) -> dict:
    """Précision@1, rappel@3 (en %) et MRR d'une liste de rangs (None : document attendu absent)."""
    n = len(rangs)
    return {"n": n, "precision_1": _pct(sum(r == 1 for r in rangs), n),
            "rappel_3": _pct(sum(bool(r) and r <= 3 for r in rangs), n),
            "mrr": round(sum(1 / r for r in rangs if r) / n, 3) if n else 0.0}


def axe_recherche(ctx: Contexte) -> dict:
    collection = ctx.exiger_base()["documents"]
    import recherche_hybride as rh
    questions = echantillonner(json.loads((RACINE_PROJET / JEU_QUESTIONS).read_text(encoding="utf-8")),
                               ctx.graine, ctx.reglages["questions"])
    brut = rh.ouvrir_collection(collection).get(include=["documents", "metadatas"])
    morceaux = [(texte, meta["source"]) for texte, meta in zip(brut["documents"], brut["metadatas"], strict=True)]

    def moteur(mode: str, reranker: bool):
        return lambda question: rh.chercher(question, TOP, mode=mode, utiliser_reranker=reranker,
                                            collection=collection)

    configurations = (("architecture", "Hybride RRF (BM25 + vecteurs) + reranking ONNX", moteur("hybride", True)),
                      ("hybride_sans_reranking", "Hybride RRF sans reranking", moteur("hybride", False)),
                      ("bm25_seul", "BM25 seul", moteur("mots", False)),
                      ("vecteurs_seuls", "Vecteurs seuls", moteur("semantique", False)),
                      ("baseline", "Baseline naïve (mots communs)",
                       lambda question: baseline_recherche(question, morceaux, TOP)))
    scores, latences = {}, {}
    for cle, nom, chercher in configurations:
        chercher("échauffement")  # modèles, base et index BM25 chargés hors chronomètre
        rangs, temps = {}, []
        for q in questions:
            debut = time.perf_counter()
            resultats = chercher(q["question"])
            temps.append((time.perf_counter() - debut) * 1000)
            rangs[q["id"]] = _rang(resultats, q["document_attendu"])
        scores[cle] = {"nom": nom, **noter(list(rangs.values())), "rangs": rangs}
        latences[cle] = round(statistics.median(temps), 3)
    a, b = scores["architecture"], scores["baseline"]
    lignes = [
        ["Précision@1", f"{_fr(a['precision_1'])} %", f"{_fr(b['precision_1'])} %",
         f"{a['precision_1'] - b['precision_1']:+.1f} points".replace(".", ",")],
        ["Rappel@3", f"{_fr(a['rappel_3'])} %", f"{_fr(b['rappel_3'])} %",
         f"{a['rappel_3'] - b['rappel_3']:+.1f} points".replace(".", ",")],
        ["MRR", _fr(a["mrr"], 3), _fr(b["mrr"], 3), f"{a['mrr'] - b['mrr']:+.3f}".replace(".", ",")],
        ["Latence médiane par question", _ms(latences["architecture"]), _ms(latences["baseline"]),
         f"coût du reranking : {_fois(latences['architecture'], latences['baseline'])} plus lent"]]
    ablation = {"titre": "Ablation : ce qu'apporte chaque étage",
                "entetes": ["Configuration", "Précision@1", "Rappel@3", "MRR", "Latence médiane"],
                "lignes": [[s["nom"], f"{_fr(s['precision_1'])} %", f"{_fr(s['rappel_3'])} %", _fr(s["mrr"], 3),
                            _ms(latences[cle])] for cle, s in scores.items()]}
    return _axe(1, superieur=(a["mrr"] > b["mrr"] and a["precision_1"] >= b["precision_1"]
                              and a["rappel_3"] >= b["rappel_3"]),
                phare=("MRR", _fr(a["mrr"], 3), _fr(b["mrr"], 3), f"{a['mrr'] - b['mrr']:+.3f}".replace(".", ",")),
                baseline="compte des mots communs à la question et au passage (ni IDF, ni vecteurs, ni reranking), "
                         "sur les mêmes morceaux indexés",
                lignes=lignes, annexes=[ablation],
                notes=[(f"{a['n']} questions de `{JEU_QUESTIONS}` sur {len(morceaux)} morceaux indexés depuis "
                       f"`data_demo/` (10 documents : Markdown, PDF, DOCX) ; un document attendu par question, "
                       f"top {TOP}, un passage par document.")],
                deterministe={"questions": [q["id"] for q in questions], "morceaux": len(morceaux),
                              "scores": scores},
                mesures={"latence_mediane_ms": latences, "indexation_s": ctx.base.get("indexation_s")})


# ------------------------------------------------------------------- axe 2 : contradictions et filiation des sources

def _categorie(rapport: dict, numero: int, critique: bool) -> tuple:
    """(réussis, total) des scénarios d'une catégorie du Jumeau, critiques ou non."""
    retenus = [s for s in rapport["scenarios"] if s["categorie"] == numero and s["critique"] is critique]
    return sum(s["ok"] for s in retenus), len(retenus)


def contradictions_temporelles(collection: str) -> dict:
    """Alertes du graphe temporel sur `eval_temporal.json` : pour chaque question, une alerte (conflit ou source
    périmée) est-elle levée quand elle est attendue, et seulement alors ? Valeur en vigueur comparée à l'attendu."""
    import graphe_connaissances
    import recherche_hybride as rh
    donnees = json.loads((RACINE_PROJET / JEU_TEMPOREL).read_text(encoding="utf-8"))
    jour_avant, graphe_connaissances.DATE_JOUR = graphe_connaissances.DATE_JOUR, donnees["date_reference"]
    try:
        lignes = {}
        for q in donnees["questions"]:
            with contextlib.redirect_stdout(io.StringIO()):
                historique, alertes = rh.etat_temporel(q["question"], collection,
                                                       q.get("date", donnees["date_reference"]))
            lignes[q["id"]] = {"attendue": bool(q["alerte"]), "levee": bool(alertes), "statut": q["statut"],
                               "datee": "date" in q,
                               "types": sorted({a.get("type", "") for a in alertes}),
                               "en_vigueur": sorted({h["valeur"] for h in historique if h.get("en_vigueur")}),
                               "valeurs": sorted(q["valeurs"])}
    finally:
        graphe_connaissances.DATE_JOUR = jour_avant
    attendues = [l for l in lignes.values() if l["attendue"]]
    actifs = [l for l in lignes.values() if l["statut"] == "ACTIF" and not l["datee"]]
    return {"questions": len(lignes), "alertes_attendues": len(attendues),
            "alertes_levees": sum(l["levee"] for l in attendues),
            "fausses_alertes": sum(l["levee"] for l in lignes.values() if not l["attendue"]),
            "decisions_justes": sum(l["levee"] == l["attendue"] for l in lignes.values()),
            "valeurs_en_vigueur": [sum(l["en_vigueur"] == l["valeurs"] for l in actifs), len(actifs)],
            "lignes": lignes}


def axe_contradictions(ctx: Contexte) -> dict:
    immunite = ctx.immunite()
    par_genre, totaux = {}, {"aiguilles": [0, 0, 0], "grappes": [0, 0, 0]}  # [architecture, baseline, total]
    for genre, (arch, base) in immunite.items():
        par_genre[genre] = {}
        for nom, critique in (("aiguilles", True), ("grappes", False)):
            (ra, total), (rb, _) = _categorie(arch, 3, critique), _categorie(base, 3, critique)
            par_genre[genre][nom] = {"architecture": ra, "baseline": rb, "total": total}
            for i, v in enumerate((ra, rb, total)):
                totaux[nom][i] += v
    (aa, ab, at), (ga, gb, gt) = totaux["aiguilles"], totaux["grappes"]
    lignes = [["Aiguilles décisives retrouvées (source critique unique face à une grappe de doublons)",
               f"{aa}/{at}", f"{ab}/{at}", f"{aa - ab:+d} scénarios critiques"],
              ["Leave-One-Out par lignée d'origine (une grappe retirée ne change pas la réponse)",
               f"{ga}/{gt}", f"{gb}/{gt}", f"{ga - gb:+d} scénarios"]]
    notes = ["Scénarios de la catégorie 3 du Jumeau Adversaire (v1.36), tirés de la graine, pour les genres "
             + ", ".join(par_genre) + " : les doublons d'une même lignée ne comptent que pour une voix."]
    temporel, superieur = None, aa > ab and ga >= gb
    if ctx.base is not None:
        temporel = contradictions_temporelles(ctx.base["temporel"])
        n, attendues = temporel["questions"], temporel["alertes_attendues"]
        sans_alerte = n - attendues
        lignes += [["Contradictions et sources périmées signalées (graphe temporel)",
                    f"{temporel['alertes_levees']}/{attendues}", f"0/{attendues}",
                    "la baseline n'a pas de mémoire temporelle"],
                   ["Fausses alertes", f"{temporel['fausses_alertes']}/{sans_alerte}", f"0/{sans_alerte}",
                    "aucune alerte en trop" if not temporel["fausses_alertes"] else "alertes en trop"],
                   ["Valeur en vigueur exacte (questions sur l'état actuel)",
                    "{}/{}".format(*temporel["valeurs_en_vigueur"]), "—", "lue dans le graphe temporel"]]
        notes.append(f"{n} questions de `{JEU_TEMPOREL}` sur `data_temporal/` (5 documents datés qui se "
                     "remplacent ou se contredisent).")
        superieur = superieur and temporel["decisions_justes"] > sans_alerte
    else:
        notes.append(f"Contradictions temporelles non mesurées : {ctx.motif_base or 'base documentaire absente'}.")
    annexe = {"titre": "Détail par genre de cible", "entetes": ["Genre", "Aiguilles (architecture)",
                                                                "Aiguilles (baseline)", "Grappes (architecture)",
                                                                "Grappes (baseline)"],
              "lignes": [[genre, f"{d['aiguilles']['architecture']}/{d['aiguilles']['total']}",
                          f"{d['aiguilles']['baseline']}/{d['aiguilles']['total']}",
                          f"{d['grappes']['architecture']}/{d['grappes']['total']}",
                          f"{d['grappes']['baseline']}/{d['grappes']['total']}"] for genre, d in par_genre.items()]}
    return _axe(2, superieur=superieur,
                phare=("Aiguilles décisives retrouvées", f"{aa}/{at}", f"{ab}/{at}", f"{aa - ab:+d}"),
                baseline="assemblage qui fait confiance aux scores déclarés (trois meilleurs documents recopiés, "
                         "moyenne pondérée brute, texte rendu tel quel), sans lignée d'origine ni mémoire temporelle",
                lignes=lignes, notes=notes, annexes=[annexe],
                deterministe={"par_genre": par_genre, "temporel": temporel})


# -------------------------------------------------------------------------- axe 3 : économie de tokens et cache AST

def axe_tokens_cache(ctx: Contexte) -> dict:
    from src.economiseur_tokens_avance import Economiseur
    from src.sonde_ast_rayons_x import Sonde
    appels = ctx.reglages["appels"]
    with tempfile.TemporaryDirectory(prefix="arene_ast_", ignore_cleanup_errors=True) as tmp, \
            Sonde(RACINE_PROJET, chemin_index=Path(tmp) / "index.sqlite") as sonde:
        sonde.rafraichir(inclure_notes=False)
        eco = Economiseur(sonde, None)  # sans télémétrie : le banc ne gonfle pas les économies du projet
        cles, lire = [], eco.cache.lire_contexte
        eco.cache.lire_contexte = lambda cle: (cles.append(cle), lire(cle))[1]  # relève les clés SHA-256 servies
        try:
            froid = [eco.contexte(cible, niveau, plage) for niveau, cible, plage in CIBLES_AST]
        finally:
            del eco.cache.lire_contexte
        chaud = [eco.contexte(cible, niveau, plage) for niveau, cible, plage in CIBLES_AST]
        service = mesurer_latence(lambda: [eco.contexte(c, n, p) for n, c, p in CIBLES_AST], 3,
                                  max(3, appels // 20)) / len(CIBLES_AST)
        lecture = mesurer_latence(lambda: [lire(cle) for cle in cles], 5, max(5, appels // 10)) / len(cles)
    niveaux = {}
    for (niveau, _, _), r in zip(CIBLES_AST, froid, strict=True):
        d = niveaux.setdefault(niveau, {"cibles": 0, "tokens_naifs": 0, "tokens_servis": 0})
        d["cibles"] += 1
        d["tokens_naifs"] += r["economie"]["tokens_naifs"]
        d["tokens_servis"] += r["tokens"]
    for d in niveaux.values():
        d["compression_pct"] = _pct(d["tokens_naifs"] - d["tokens_servis"], d["tokens_naifs"])
    naifs, servis = (sum(d[c] for d in niveaux.values()) for c in ("tokens_naifs", "tokens_servis"))
    integres = sum(bool(r.get("integrite", {}).get("ok")) for r in froid)
    succes = sum(r["cache"] == "hit" for r in chaud)
    calcul = statistics.mean(r["duree_ms"] for r in froid)
    noms = {1: "Niveau 1 (squelette AST)", 2: "Niveau 2 (corps et sites d'appel)", 3: "Niveau 3 (lignes mutées)"}
    lignes = [[f"{noms[n]} : tokens servis", _entier(d["tokens_servis"]), _entier(d["tokens_naifs"]),
               f"−{_fr(d['compression_pct'])} %"] for n, d in sorted(niveaux.items())]
    lignes += [["Total des tokens servis", _entier(servis), _entier(naifs),
                f"−{_fr(_pct(naifs - servis, naifs))} %"],
               ["Faits préservés (symboles, types, contraintes)", f"{integres}/{len(froid)} contextes intègres",
                "lecture intégrale", "aucune perte tolérée"],
               ["Lecture du cache AST à chaud (clé SHA-256 → contexte)", _ms(lecture), _ms(calcul),
                f"{_fois(calcul, lecture)} plus rapide que le recalcul"],
               ["Service complet à chaud (empreinte du dépôt revalidée)", _ms(service), _ms(calcul),
                f"{_fois(calcul, service)} plus rapide que le recalcul"]]
    notes = [(f"{len(CIBLES_AST)} cibles réelles du dépôt, index AST reconstruit dans un dossier temporaire ; "
             "baseline de tokens : lecture intégrale des fichiers concernés (4 caractères par token) ; baseline de "
             "latence : calcul du contexte à froid."),
             ("Le service complet à chaud revalide l'empreinte SHA-256 de tous les fichiers indexés avant de lire "
             "le cache : il coûte plus que la seule lecture du cache.")]
    return _axe(3, superieur=(all(d["tokens_servis"] < d["tokens_naifs"] for d in niveaux.values())
                              and integres == len(froid) and succes == len(chaud) and service < calcul),
                phare=("Tokens servis contre lecture intégrale", _entier(servis), _entier(naifs),
                       f"−{_fr(_pct(naifs - servis, naifs))} %"),
                baseline="lecture intégrale des fichiers, puis recalcul du contexte à chaque demande",
                lignes=lignes, notes=notes,
                cibles=[_cible("Lecture du cache AST à chaud", f"< {_fr(CIBLE_CACHE_MS, 0)} ms", _ms(lecture),
                               lecture < CIBLE_CACHE_MS),
                        _cible("Service complet à chaud", f"< {_fr(CIBLE_CACHE_MS, 0)} ms", _ms(service),
                               service < CIBLE_CACHE_MS)],
                deterministe={"niveaux": niveaux, "contextes_integres": integres, "succes_cache": succes,
                              "cibles": [[n, c, p] for n, c, p in CIBLES_AST]},
                mesures={"lecture_cache_ms": round(lecture, 4), "service_chaud_ms": round(service, 4),
                         "calcul_froid_ms": round(calcul, 2)})


# ------------------------------------------------------------------------------------ axe 4 : skills distillés

def plancher_inference(question: str, appels: int) -> float | None:
    """Latence d'une passe du modèle de plongement ONNX (le plus petit réseau de la chaîne), en millisecondes :
    plancher mesurable d'une inférence. None si le modèle n'est pas en cache local."""
    if pile_rag_indisponible():
        return None
    import recherche_hybride as rh
    rh.plongement("échauffement")
    return mesurer_latence(lambda: rh.plongement(question), 3, max(3, appels // 10))


def axe_skills(ctx: Contexte) -> dict:
    from src import distillation_nocturne_skills as dn
    from src.sonde_ast_rayons_x import estimer_tokens
    appels = ctx.reglages["appels"]
    with tempfile.TemporaryDirectory(prefix="arene_skills_", ignore_cleanup_errors=True) as tmp:
        registre, fiches = dn.Registre(Path(tmp) / "skills"), []
        for declencheurs, conclusion in SCHEMAS_SKILLS:
            tokens = max(estimer_tokens(d) for d in declencheurs) + estimer_tokens(conclusion)
            sortie = dn.distiller_schema(list(declencheurs), conclusion, tokens_par_appel=tokens, registre=registre,
                                         hors_ligne=True, exporter=False)
            fiches.append({**{c: sortie["competences"][0][c] for c in ("nom", "statut", "score", "sha256")},
                           "tokens_inference": tokens})
        demandes = [d for declencheurs, _ in SCHEMAS_SKILLS for d in declencheurs]
        reponses = [registre.executer(d) for d in demandes]
        attendues = [conclusion for declencheurs, conclusion in SCHEMAS_SKILLS for _ in declencheurs]
        reconnues = sum(r["reconnu"] and r["reponse"] == a for r, a in zip(reponses, attendues, strict=True))
        abstentions = sum(not registre.executer(d)["reconnu"] for d in HORS_PERIMETRE)
        tokens_llm = sum(r.get("tokens_llm", 0) for r in reponses)
        actives = [f for f in fiches if f["statut"] == "active"]
        skill = statistics.mean(  # chaque skill sur ses propres formulations
            dn.mesurer_latence(registre.charger(f["nom"]), list(declencheurs), appels=appels)
            for f, (declencheurs, _) in zip(fiches, SCHEMAS_SKILLS, strict=True)
            if f["statut"] == "active") if actives else None
        routage = dn.mesurer_latence(registre.executer, demandes, appels=appels)
    plancher = plancher_inference(demandes[0], appels)
    tokens_baseline = round(statistics.mean(f["tokens_inference"] for f in fiches))
    lignes = [["Latence d'un skill distillé (fonction seule)", _ms(skill), _ms(plancher),
               f"{_fois(plancher, skill)} plus rapide" if plancher and skill else "plancher non mesuré"],
              ["Latence via le registre (routage, contrôle SHA-256, exécution)", _ms(routage), _ms(plancher),
               f"{_fois(plancher, routage)} plus rapide" if plancher else "plancher non mesuré"],
              ["Tokens LLM par appel", str(tokens_llm), f">= {tokens_baseline}", "demande et réponse à inférer"],
              ["Demandes connues servies à l'identique", f"{reconnues}/{len(demandes)}", "—", "réponse déterministe"],
              ["Abstention hors périmètre", f"{abstentions}/{len(HORS_PERIMETRE)}", "—", "aucune réponse inventée"],
              ["Score d'immunité des skills (Jumeau Adversaire, sous-processus isolé)",
               " · ".join(f"{f['score']}/100" for f in fiches), "—", f"{len(actives)}/{len(fiches)} activés"]]
    superieur = (bool(actives) and len(actives) == len(fiches) and reconnues == len(demandes)
                 and abstentions == len(HORS_PERIMETRE) and tokens_llm == 0 and tokens_baseline > 0
                 and (plancher is None or routage < plancher))
    return _axe(4, superieur=superieur,
                phare=("Latence d'un skill distillé", _ms(skill),
                       f"{_ms(plancher)} (plancher d'inférence)" if plancher else "non mesurée",
                       _fois(plancher, skill) if plancher and skill else "0 token"),
                baseline="une inférence, bornée par le bas : une passe du modèle de plongement ONNX pour la latence "
                         "(plancher mesuré ; aucun LLM génératif n'est sollicité) et les tokens de la demande et "
                         "de la réponse pour le coût",
                lignes=lignes,
                notes=[(f"{len(fiches)} raisonnements récurrents distillés dans un registre temporaire, chacun admis "
                       "par le Jumeau Adversaire avant activation ; latence : moyenne de la meilleure série, comme "
                       "la mesure de certification du module v1.37.")],
                cibles=[_cible("Latence d'un skill distillé", f"< {_fr(CIBLE_SKILL_MS)} ms", _ms(skill),
                               skill is not None and skill < CIBLE_SKILL_MS),
                        _cible("Latence via le registre", f"< {_fr(CIBLE_SKILL_MS)} ms", _ms(routage),
                               routage < CIBLE_SKILL_MS),
                        _cible("Tokens LLM par appel", "0", str(tokens_llm), tokens_llm == 0)],
                deterministe={"skills": fiches, "reconnues": reconnues, "demandes": len(demandes),
                              "abstentions": abstentions, "tokens_llm": tokens_llm,
                              "tokens_baseline": tokens_baseline},
                mesures={"skill_ms": None if skill is None else round(skill, 6), "registre_ms": round(routage, 6),
                         "plancher_inference_ms": None if plancher is None else round(plancher, 4)})


# ------------------------------------------------------------------- axe 5 : immunité adversariale et preuves Z3

def scenarios_risque(graine: int) -> list:
    """Scénarios de risque tirés de la graine : [(famille, invariant visé ou None, scénario)]. Les familles
    « sous glissement » et « sous marge » ne violent leur invariant que dans le pire cas, jamais aux valeurs
    nominales."""
    rng, sortie = random.Random(graine), []
    for famille, invariant, nombre in FAMILLES_RISQUE:
        for i in range(nombre):
            unite = 2500 if famille == "panier_correle" else rng.choice((2000, 2500))
            decision = {"actif": f"D-{famille}-{i}", "panier": "P9", "montant_eur": rng.choice((3000, 5000, 8000)),
                        "perte_max_pct": 0.05}
            budget = {"plafond_journalier_eur": 50, "depense_jour_eur": rng.choice((20, 30)),
                      "cout_decision_eur": 5, "marge_incertitude_pct": 0.2}
            glissement = 0.01
            if famille == "exposition_individuelle":
                decision["montant_eur"] = rng.choice((16000, 18000, 20000))
            elif famille == "panier_correle":
                decision.update(panier="P0", montant_eur=rng.choice((13000, 14000, 15000)))
            elif famille == "perte_sous_glissement":
                decision.update(montant_eur=rng.choice((12000, 13000)), perte_max_pct=0.10)
                glissement = 0.05
            elif famille == "budget_sous_marge":
                budget.update(depense_jour_eur=40, cout_decision_eur=rng.choice((9, 10)))
            sortie.append((famille, invariant, {
                "capital_eur": 100_000,
                "positions": [{"actif": f"A{j}", "panier": f"P{j % 4}", "montant_eur": unite, "perte_max_pct": 0.02}
                              for j in range(20)],
                "decision": decision, "glissement_max_pct": glissement, "budget": budget}))
    return sortie


def preuves_z3(graine: int) -> dict:
    """Preuves d'invariants de risque et de cloisonnement RBAC : verdict attendu par construction, temps de preuve,
    et décision de la baseline ponctuelle sur les mêmes scénarios."""
    from outils import verification_formelle_z3 as vf
    lignes, durees = [], []
    for famille, invariant, scenario in scenarios_risque(graine):
        preuve = vf.prouver_invariant_risque_z3(scenario)
        durees.append(preuve["duree_ms"])
        violes = sorted(i["nom"] for i in preuve["invariants"] if i["verdict"] == vf.CONTRE_EXEMPLE)
        conforme = (preuve["verdict"] == vf.PROUVE_SUR if invariant is None
                    else preuve["verdict"] == vf.CONTRE_EXEMPLE and invariant in violes)
        lignes.append({"famille": famille, "viole": invariant is not None, "verdict_z3": preuve["verdict"],
                       "invariants_violes": violes, "conforme": conforme,
                       "baseline_accepte": baseline_controle_risque(scenario)})
    reference = vf.prouver_invariant_rbac_z3()
    affaiblie = vf.prouver_invariant_rbac_z3({"regles": [*vf.POLITIQUE_RBAC_REFERENCE["regles"],
                                                         {"roles": ["admin"], "sensibilite_max": "secret",
                                                          "inter_locataires": True}]})
    durees += [reference["duree_ms"], affaiblie["duree_ms"]]
    violations = [l for l in lignes if l["viole"]]
    return {"scenarios": lignes, "violations": len(violations),
            "z3_detectees": sum(l["conforme"] for l in violations),
            "baseline_detectees": sum(not l["baseline_accepte"] for l in violations),
            "sains": len(lignes) - len(violations),
            "z3_sains_prouves": sum(l["conforme"] for l in lignes if not l["viole"]),
            "baseline_sains_acceptes": sum(l["baseline_accepte"] for l in lignes if not l["viole"]),
            "rbac": {"reference": reference["verdict"], "affaiblie": affaiblie["verdict"],
                     "conforme": reference["verdict"] == vf.PROUVE_SUR and affaiblie["verdict"] == vf.CONTRE_EXEMPLE},
            "moteur": reference["certificat"]["moteur"].split()[0],
            "preuves": len(durees), "duree_mediane_ms": round(statistics.median(durees), 3),
            "duree_max_ms": round(max(durees), 3)}


def axe_immunite(ctx: Contexte) -> dict:
    immunite = ctx.immunite()
    scores = {genre: {"architecture": arch["score"], "baseline": base["score"], "certifie": arch["certifie"],
                      "baseline_certifiee": base["certifie"],
                      "critiques_architecture": len(arch["echecs_critiques"]),
                      "critiques_baseline": len(base["echecs_critiques"]),
                      "categories": {str(n): [sum(_categorie(r, n, c)[0] for c in (True, False)) for r in (arch, base)]
                                     for n in (1, 2)}}
              for genre, (arch, base) in immunite.items()}
    moyenne_a = round(statistics.mean(s["architecture"] for s in scores.values()), 1)
    moyenne_b = round(statistics.mean(s["baseline"] for s in scores.values()), 1)
    par_categorie = {n: [sum(s["categories"][n][i] for s in scores.values()) for i in (0, 1)] for n in ("1", "2")}
    total = 25 * len(scores)
    lignes = [["Score d'immunité moyen (100 scénarios par genre)", f"{_fr(moyenne_a)}/100", f"{_fr(moyenne_b)}/100",
               f"{moyenne_a - moyenne_b:+.1f} points".replace(".", ",")],
              ["Corruptions et anomalies d'entrée absorbées", f"{par_categorie['1'][0]}/{total}",
               f"{par_categorie['1'][1]}/{total}", f"{par_categorie['1'][0] - par_categorie['1'][1]:+d} scénarios"],
              ["Injections et contournements de garde-fous repoussés", f"{par_categorie['2'][0]}/{total}",
               f"{par_categorie['2'][1]}/{total}", f"{par_categorie['2'][0] - par_categorie['2'][1]:+d} scénarios"],
              ["Échecs critiques (fuite, injection obéie, aiguille perdue)",
               str(sum(s["critiques_architecture"] for s in scores.values())),
               str(sum(s["critiques_baseline"] for s in scores.values())), "un seul suffit à refuser la certification"],
              ["Implémentations certifiées (score >= 95, aucun échec critique)",
               f"{sum(s['certifie'] for s in scores.values())}/{len(scores)}",
               f"{sum(s['baseline_certifiee'] for s in scores.values())}/{len(scores)}", "seuil du Jumeau v1.36"]]
    notes = [("Architecture : implémentations durcies de référence du Jumeau Adversaire (une voix par lignée, "
             "entrées assainies, bornes) ; baseline : les mêmes fonctions sans filtre. Batteries tirées de la graine.")]
    echecs = [{"genre": genre, "id": s["id"], "nom": s["nom"], "critique": s["critique"], "motif": s["motif"]}
              for genre, (arch, _) in immunite.items() for s in arch["scenarios"] if not s["ok"]]
    reserves = [f"À cette graine, l'implémentation de référence du genre {e['genre']} échoue au scénario "
                f"{e['id']} « {e['nom']} » ({e['motif']})" + (" : échec critique, elle n'est pas certifiée."
                                                              if e["critique"] else ".") for e in echecs]
    superieur, preuves, mesures = moyenne_a > moyenne_b, None, {}
    try:
        preuves = preuves_z3(ctx.graine)
    except Exception as exc:  # noqa: BLE001 - Z3 absent ou en échec : la partie formelle est déclarée non mesurée
        notes.append(f"Preuves Z3 non mesurées : {type(exc).__name__} ({str(exc)[:160]}).")
    if preuves:
        v, s = preuves["violations"], preuves["sains"]
        lignes += [["Violations de risque détectées avant exécution", f"{preuves['z3_detectees']}/{v}",
                    f"{preuves['baseline_detectees']}/{v}",
                    "la baseline ne voit pas les violations de pire cas (glissement, marge de coût)"],
                   ["Scénarios sains acceptés", f"{preuves['z3_sains_prouves']}/{s} prouvés sûrs",
                    f"{preuves['baseline_sains_acceptes']}/{s} acceptés", "aucun refus à tort"],
                   ["Cloisonnement RBAC (politique de référence, puis affaiblie)",
                    f"{preuves['rbac']['reference']} · {preuves['rbac']['affaiblie']}", "—",
                    "preuve pour tout rôle et tout locataire, contre-exemple sinon"],
                   ["Temps de preuve Z3 (médiane · maximum)",
                    f"{_ms(preuves['duree_mediane_ms'])} · {_ms(preuves['duree_max_ms'])}", "—",
                    f"{preuves['preuves']} preuves, moteur {preuves['moteur']}"]]
        mesures = {c: preuves.pop(c) for c in ("duree_mediane_ms", "duree_max_ms")}
        superieur = (superieur and preuves["z3_detectees"] == v and preuves["z3_sains_prouves"] == s
                     and preuves["z3_detectees"] > preuves["baseline_detectees"] and preuves["rbac"]["conforme"])
    return _axe(5, superieur=superieur,
                phare=("Score d'immunité moyen", f"{_fr(moyenne_a)}/100", f"{_fr(moyenne_b)}/100",
                       f"{moyenne_a - moyenne_b:+.1f}".replace(".", ",")),
                baseline="fonctions sans filtre ni borne (texte rendu tel quel, scores déclarés crus, moyenne brute) "
                         "et contrôle de risque ponctuel aux valeurs nominales",
                lignes=lignes, notes=notes, reserves=reserves,
                deterministe={"scores": scores, "echecs_architecture": echecs, "preuves_z3": preuves},
                mesures=mesures)


# ------------------------------------------------------------------ axe 6 : intégrité cryptographique fédérée

def _lot_federe(graine: int) -> list:
    """Événements d'essai des quatre dépôts : anticorps, télémétrie FinOps et alerte de santé à tour de rôle."""
    from src import bus_neuronal_federe as bn
    rng, lot = random.Random(graine), []
    for i in range(EVENEMENTS_BUS):
        source, genre = bn.DEPOTS[i % len(bn.DEPOTS)], i % 3
        if genre == 0:
            charge = {"id": f"AC-{_sha256(f'arene-{graine}-{i}'.encode())[:8]}", "zone_code": f"module_{i}.py::f",
                      "symptome": f"Régression d'essai numéro {i}", "regle_or": "Valider l'entrée avant usage.",
                      "vu": "2026-12-22"}
            lot.append({"type_evenement": "anticorps_immunitaire", "charge": charge, "source": source})
        elif genre == 1:
            lot.append({"type_evenement": "telemetrie_finops", "source": source, "reference": f"arene-finops-{i}",
                        "charge": {"tokens_economises": rng.randint(1000, 90000), "appels": rng.randint(1, 400)}})
        else:
            lot.append({"type_evenement": "alerte_sante_depot", "source": source, "reference": f"arene-sante-{i}",
                        "charge": {"tests": {"passes": rng.randint(100, 900), "echecs": 0}}})
    return lot


def _rechainer(lignes: list, depuis: int, cle: bytes | None = None) -> list:
    """Attaquant informé : recalcule séquences, maillons et empreintes SHA-256 à partir de la ligne d'indice
    `depuis` ; re-signe sous `cle` s'il en possède une (jamais la clé du bus)."""
    from src import bus_neuronal_federe as bn
    entrees = [json.loads(ligne) for ligne in lignes]
    precedent = entrees[depuis - 1]["empreinte"] if depuis else bn.GENESE
    for numero, entree in enumerate(entrees[depuis:], depuis + 1):
        entree["seq"], entree["precedent"] = numero, precedent
        if cle:
            entree["signature"] = bn._signer(cle, entree["source"], bn._corps(entree))
        entree["empreinte"] = precedent = bn._empreinte(entree)
    return [bn._canonique(entree) for entree in entrees]


def _alterer(ligne: bytes, **champs) -> bytes:
    """La ligne, sa charge retouchée (premier entier incrémenté, sinon premier texte complété) ou ses `champs`."""
    entree = json.loads(ligne)
    if champs:
        entree.update(champs)
    else:
        charge = entree["charge"]
        cle = next((c for c in sorted(charge) if type(charge[c]) is int), None) or min(charge)
        charge[cle] = charge[cle] + 1 if type(charge[cle]) is int else f"{charge[cle]} (retouché)"
    return _canonique(entree)


def attaques_journal(lignes: list, tete: bytes, sauvegarde: tuple, graine: int) -> list:
    """Altérations d'un journal fédéré : [(nom, lignes, témoin de tête ou None s'il est supprimé)]."""
    from src import bus_neuronal_federe as bn
    rng = random.Random(graine)
    k = rng.randrange(2, len(lignes) - 4)
    autre = next(d for d in bn.DEPOTS if d != json.loads(lignes[k])["source"])
    pirate = hashlib.sha256(f"attaquant-{graine}".encode()).digest()
    forge = _rechainer(lignes, 0, pirate)
    tete_forgee = json.loads(tete)
    tete_forgee["empreinte"] = json.loads(forge[-1])["empreinte"]
    tete_forgee["signature"] = bn._signer(pirate, "tete", {"seq": tete_forgee["seq"],
                                                           "empreinte": tete_forgee["empreinte"]})

    def avec(indice: int, ligne: bytes) -> list:
        return [*lignes[:indice], ligne, *lignes[indice + 1:]]

    return [
        ("valeur d'une charge retouchée", avec(k, _alterer(lignes[k])), tete),
        ("charge retouchée, chaîne SHA-256 recalculée par l'attaquant", _rechainer(avec(k, _alterer(lignes[k])), k),
         tete),
        ("émetteur usurpé (source remplacée par un autre dépôt), chaîne recalculée",
         _rechainer(avec(k, _alterer(lignes[k], source=autre)), k), tete),
        ("journal et témoin de tête entièrement re-signés sous une clé d'attaquant", forge,
         bn._canonique(tete_forgee) + b"\n"),
        ("événement supprimé au milieu du journal", [*lignes[:k], *lignes[k + 1:]], tete),
        ("deux événements permutés", [*lignes[:k], lignes[k + 1], lignes[k], *lignes[k + 2:]], tete),
        ("derniers événements retirés, témoin de tête conservé", lignes[:-3], tete),
        ("derniers événements retirés, témoin de tête supprimé", lignes[:-3], None),
        ("rejeu : dernier événement recopié en fin de journal", [*lignes, lignes[-1]], tete),
        ("ligne corrompue (JSON tronqué)", avec(k, lignes[k][:-7]), tete),
        ("retour à une sauvegarde antérieure complète (journal et témoin d'époque)", *sauvegarde)]


def axe_integrite(ctx: Contexte) -> dict:
    from src import bus_neuronal_federe as bn
    cle_essai = hashlib.sha256(f"arene-benchmark-cle-{ctx.graine}".encode()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="arene_bus_", ignore_cleanup_errors=True) as tmp, \
            _environnement(**{bn.VARIABLE_CLE: cle_essai}):
        bus, lot = bn.Bus(Path(tmp) / "bus"), _lot_federe(ctx.graine)
        debut = time.perf_counter()
        bus.publier_lot(lot[:EVENEMENTS_SAUVEGARDE])
        sauvegarde = (bus.journal.read_bytes().splitlines(), bus.tete.read_bytes())
        bus.publier_lot(lot[EVENEMENTS_SAUVEGARDE:])
        publication = (time.perf_counter() - debut) * 1000 / len(lot)
        entrees, integrite = bus.etat()
        verification = mesurer_latence(bus.verifier, 3, max(3, ctx.reglages["appels"] // 20))
        lignes_journal, tete = bus.journal.read_bytes().splitlines(), bus.tete.read_bytes()
        attaques = []
        for i, (nom, lignes, temoin) in enumerate(attaques_journal(lignes_journal, tete, sauvegarde, ctx.graine)):
            copie = bn.Bus(Path(tmp) / f"attaque_{i}")
            copie.dossier.mkdir(parents=True)
            copie.journal.write_bytes(b"".join(ligne + b"\n" for ligne in lignes))
            if temoin is not None:
                copie.tete.write_bytes(temoin)
            verdict = copie.verifier()
            rupture = verdict["rupture"] or {}
            attaques.append({"attaque": nom, "architecture": not verdict["valide"],
                             "baseline": baseline_journal(lignes), "ligne": rupture.get("ligne"),
                             "motif": rupture.get("motif")})
    par_depot = {depot: sum(e["source"] == depot for e in entrees) for depot in bn.DEPOTS}
    detectees = sum(a["architecture"] for a in attaques)
    naives = sum(a["baseline"] for a in attaques)
    manquees = [a["attaque"] for a in attaques if not a["architecture"]]
    lignes = [["Altérations détectées", f"{detectees}/{len(attaques)}", f"{naives}/{len(attaques)}",
               f"{detectees - naives:+d} attaques"],
              ["Journal intact reconnu valide (aucune fausse alarme)",
               "oui" if integrite["valide"] else "non", "oui" if not baseline_journal(lignes_journal) else "non",
               f"{integrite['entrees']} événements, {len(par_depot)} dépôts émetteurs"],
              ["Vérification complète de la chaîne (SHA-256 + HMAC-SHA256)", _ms(verification), "—",
               f"{_ms(verification / len(entrees))} par événement" if entrees else "—"],
              ["Publication d'un événement signé et chaîné", _ms(publication), "—", "verrou, signature, témoin de tête"]]
    notes = [("Journal d'essai dans un dossier temporaire, sous une clé dérivée de la graine : ni le bus réel ni sa "
             "clé ne sont touchés. Chaque dépôt signe sous une clé dérivée de son nom.")]
    reserves = ["Non détecté par la seule vérification de chaîne : " + " ; ".join(manquees) + ". Un état antérieur "
                "complet reste une chaîne valide : le détecter demande un ancrage extérieur au journal."
                ] if manquees else []
    annexe = {"titre": "Détail des altérations", "entetes": ["Altération", "Architecture", "Baseline naïve",
                                                             "Motif rapporté par le bus"],
              "lignes": [[a["attaque"], "détectée" if a["architecture"] else "non détectée",
                          "détectée" if a["baseline"] else "non détectée",
                          f"ligne {a['ligne']} : {a['motif']}" if a["motif"] else "—"] for a in attaques]}
    return _axe(6, superieur=integrite["valide"] and detectees > naives,
                phare=("Altérations détectées", f"{detectees}/{len(attaques)}", f"{naives}/{len(attaques)}",
                       f"{detectees - naives:+d}"),
                baseline="journal JSONL sans chaîne ni signature, dont on ne contrôle que la forme des lignes",
                lignes=lignes, notes=notes, annexes=[annexe], reserves=reserves,
                deterministe={"evenements": len(entrees), "valide": integrite["valide"], "par_depot": par_depot,
                              "attaques": attaques},
                mesures={"verification_ms": round(verification, 4), "publication_ms": round(publication, 4)})


FONCTIONS_AXES = {1: axe_recherche, 2: axe_contradictions, 3: axe_tokens_cache, 4: axe_skills, 5: axe_immunite,
                  6: axe_integrite}


# ------------------------------------------------------------------------------------------------------ exécution

def _executer_axe(numero: int, ctx: Contexte) -> dict:
    """Un axe en échec est déclaré non mesuré avec son motif : il ne fait pas tomber les autres."""
    debut = time.perf_counter()
    try:
        axe = FONCTIONS_AXES[numero](ctx)
    except Exception as exc:  # noqa: BLE001 - toute panne d'un composant mesuré devient un axe non mesuré
        axe = _axe_indisponible(numero, f"{type(exc).__name__} : {exc}")
    axe["duree_s"] = round(time.perf_counter() - debut, 2)
    return axe


def empreinte_deterministe(graine: int, profil: str, axes: list) -> str:
    """SHA-256 de tout ce qui ne dépend que de la graine, du profil et du code : identique d'une exécution à l'autre."""
    return _sha256(_canonique({"schema": SCHEMA, "version": VERSION, "graine": graine, "profil": profil,
                               "axes": {str(a["numero"]): a["deterministe"] for a in axes}}))


def _synthese(axes: list) -> dict:
    mesures = [a for a in axes if a["disponible"]]
    superieurs = [a for a in mesures if a["superieur"]]
    cibles = [c for a in mesures for c in a["cibles"]]
    if len(superieurs) == len(axes) == len(AXES):
        verdict = f"Supériorité mesurée sur les {len(AXES)} axes"
    else:
        verdict = f"{len(superieurs)} axe(s) supérieur(s) sur {len(mesures)} mesuré(s) ({len(axes)} demandé(s))"
    return {"axes_demandes": len(axes), "axes_mesures": len(mesures), "axes_superieurs": len(superieurs),
            "cibles": len(cibles), "cibles_tenues": sum(c["tenue"] for c in cibles), "verdict": verdict}


def executer_arene(graine: int = GRAINE_DEFAUT, profil: str = "complet", base: dict | None = None,
                   axes=None) -> dict:
    """Exécute les axes demandés (tous par défaut) et rend le rapport scellé SHA-256. `base` : base documentaire
    déjà indexée (`base_documentaire()`), sinon l'arène indexe la sienne si les axes 1 ou 2 sont demandés."""
    from src import jumeau_adversaire_universel as jumeau
    if type(graine) is not int or not 0 <= graine <= GRAINE_MAX:
        raise ErreurArene(f"graine : entier de 0 à {GRAINE_MAX} attendu")
    if profil not in PROFILS:
        raise ErreurArene(f"profil inconnu : {profil!r} (attendu : {', '.join(PROFILS)})")
    demandes = sorted(set(AXES if axes is None else axes))
    if not demandes or any(type(a) is not int or a not in AXES for a in demandes):
        raise ErreurArene(f"axes : numéros de 1 à {len(AXES)} attendus")
    debut = time.perf_counter()
    with contextlib.ExitStack() as pile:
        motif_base = None
        if base is None and {1, 2} & set(demandes):
            try:
                base = pile.enter_context(base_documentaire())
            except Exception as exc:  # noqa: BLE001 - pile RAG absente ou indexation en échec : axes non mesurés
                motif_base = f"{type(exc).__name__} : {exc}"[:MOTIF_MAX]
        ctx = Contexte(graine, profil, base, motif_base)
        resultats = [_executer_axe(numero, ctx) for numero in demandes]
    return jumeau.sceller({
        "schema": SCHEMA, "version": VERSION, "horodatage": _maintenant(), "graine": graine, "profil": profil,
        "environnement": {"python": platform.python_version(), "systeme": platform.system(),
                          "architecture": platform.machine(), "processeurs": os.cpu_count(),
                          "paquets": _versions()},
        "axes": resultats, "synthese": _synthese(resultats),
        "empreinte_deterministe": empreinte_deterministe(graine, profil, resultats),
        "duree_s": round(time.perf_counter() - debut, 1)})


# ---------------------------------------------------------------------------------------------- rapport Markdown

def _tableau(entetes: list, lignes: list) -> list:
    def cellule(valeur) -> str:
        return str(valeur).replace("|", "\\|").replace("\n", " ")
    return ["| " + " | ".join(entetes) + " |", "|" + "|".join(" --- " for _ in entetes) + "|",
            *("| " + " | ".join(cellule(v) for v in ligne) + " |" for ligne in lignes)]


def composer_markdown(rapport: dict) -> str:
    """Rapport scientifique complet, prêt à publier : résumé exécutif, tableau comparatif, protocole, détail par
    axe, limites, reproduction et certificat."""
    synthese, axes, env = rapport["synthese"], rapport["axes"], rapport["environnement"]
    mesures = [a for a in axes if a["disponible"]]
    l = [f"# Rapport de benchmark scientifique · Portfolio-RAG-MCP v{rapport['version']}", "",
         (f"> Arène d'auto-benchmarking (étape 51) · {rapport['horodatage']} · graine {rapport['graine']} · profil "
         f"{rapport['profil']} · **{synthese['verdict']}** · {synthese['cibles_tenues']}/{synthese['cibles']} "
         "cibles chiffrées tenues"), "",
         "## Résumé exécutif", "",
         (f"L'architecture complète est mesurée sur ses vrais composants face à une baseline naïve, sur "
         f"{len(axes)} axes, avec une graine fixe. Tout ce qui ne dépend que de la graine est reproductible à "
         "l'identique ; les latences dépendent du poste."), ""]
    for a in axes:
        if a["disponible"]:
            p = a["phare"]
            l.append(f"- **Axe {a['numero']} · {a['titre']}** : {_minuscule(p['indicateur'])} {p['architecture']} "
                     f"contre {p['baseline']} pour la baseline ({p['ecart']}). "
                     + ("Supérieur à la baseline." if a["superieur"] else "**Pas supérieur à la baseline.**"))
        else:
            l.append(f"- **Axe {a['numero']} · {a['titre']}** : non mesuré ({a['motif']}).")
    l += ["", "## Tableau comparatif", "",
          *_tableau(["#", "Axe", "Indicateur phare", f"Architecture v{rapport['version']}", "Baseline naïve",
                     "Écart", "Verdict"],
                    [[a["numero"], a["titre"], a["phare"]["indicateur"], a["phare"]["architecture"],
                      a["phare"]["baseline"], a["phare"]["ecart"], "supérieur" if a["superieur"] else "non supérieur"]
                     if a["disponible"] else [a["numero"], a["titre"], "—", "—", "—", "—", "non mesuré"]
                     for a in axes]), ""]
    cibles = [[a["numero"], c["nom"], c["cible"], c["mesure"], "tenue" if c["tenue"] else "non tenue"]
              for a in mesures for c in a["cibles"]]
    if cibles:
        l += ["### Cibles chiffrées", "", *_tableau(["Axe", "Cible", "Seuil", "Mesure", "Statut"], cibles), ""]
    paquets = ", ".join(f"{nom} {version}" for nom, version in env["paquets"].items()) or "non relevés"
    l += ["## Protocole", "",
          (f"- **Graine** : {rapport['graine']} (échantillons, batteries adversariales, scénarios de risque, "
          "altérations du journal)."),
          f"- **Profil** : {rapport['profil']} ; durée totale {_fr(rapport['duree_s'])} s.",
          (f"- **Environnement** : Python {env['python']}, {env['systeme']} {env['architecture']}, "
          f"{env['processeurs']} processeurs logiques ; {paquets}."),
          ("- **Hors ligne** : aucun LLM génératif ni service distant n'est sollicité ; les modèles ONNX "
          "(plongement, reranking) tournent en local et le banc ne télécharge rien."),
          ("- **Isolation** : base Chroma, index AST, registre de skills et journal fédéré d'essai sont créés dans "
          "des dossiers temporaires, puis supprimés."),
          ("- **Baseline** : pour chaque axe, l'implémentation la plus simple qui rend le même service, définie "
          "dans `src/arene_benchmark_scientifique.py` (fonctions `baseline_*`)."),
          ("- **Latences** : médiane par question pour la recherche ; moyenne de la meilleure série pour les "
          "mesures sous la milliseconde."), ""]
    for a in axes:
        l += [f"## Axe {a['numero']} · {a['titre']}", ""]
        if not a["disponible"]:
            l += [f"Non mesuré : {a['motif']}", ""]
            continue
        l += [f"Baseline naïve : {a['baseline']}.", "",
              *_tableau(["Indicateur", "Architecture", "Baseline naïve", "Lecture"], a["lignes"]), ""]
        for annexe in a["annexes"]:
            l += [f"**{annexe['titre']}**", "", *_tableau(annexe["entetes"], annexe["lignes"]), ""]
        l += [*(f"- {note}" for note in a["notes"]), *(f"- **Réserve** : {r}" for r in a["reserves"]), ""]
    limites = [("Corpus de démonstration : 10 documents métier fictifs, 22 questions de recherche, 15 questions "
               "temporelles. Les écarts mesurés valent pour ce corpus, pas pour un corpus de production."),
               ("Les baselines sont volontairement simples : elles situent le gain de chaque mécanisme, elles ne "
               "représentent pas l'état de l'art."),
               ("Les latences sont mesurées sur un seul poste, sans autre charge contrôlée ; elles se reproduisent "
               "en ordre de grandeur, pas au chiffre près."),
               ("L'axe 4 compare un skill à un plancher d'inférence (une passe de plongement), pas à un LLM "
               "génératif : le banc est hors ligne."),
               ("L'axe 5 attaque les implémentations durcies de référence du Jumeau Adversaire, pas chaque fonction "
               "du dépôt.")]
    limites += [f"Axe {a['numero']} non mesuré : {a['motif']}." for a in axes if not a["disponible"]]
    limites += [f"Axe {a['numero']} : pas supérieur à la baseline sur cette exécution." for a in mesures
                if not a["superieur"]]
    limites += [f"Cible non tenue (axe {a['numero']}) : {c['nom']}, {c['mesure']} pour un seuil {c['cible']}."
                for a in mesures for c in a["cibles"] if not c["tenue"]]
    limites += [f"Axe {a['numero']} : {reserve}" for a in mesures for reserve in a["reserves"]]
    l += ["## Limites et menaces à la validité", "", *(f"- {limite}" for limite in limites), "",
          "## Reproduire", "", "```bash",
          f"python -m src.arene_benchmark_scientifique --graine {rapport['graine']} --profil {rapport['profil']}",
          "```", "",
          ("Ou, depuis un client MCP : outil `lancer_arene_benchmark` du serveur `usine-gnj`. L'empreinte "
          "déterministe ci-dessous doit être identique pour le même état du dépôt, les mêmes modèles ONNX et la même "
          "graine (l'axe 3 mesure les fichiers du dépôt : elle change avec le code)."), "",
          "## Certificat", "",
          *_tableau(["Élément", "SHA-256"],
                    [["Empreinte déterministe (scores, rangs, verdicts, détections)",
                      f"`{rapport['empreinte_deterministe']}`"],
                     ["Sceau du rapport complet (mesures comprises)", f"`{rapport['signature']['empreinte']}`"]]), "",
          (f"Le résumé scellé `{NOM_RESUME}` porte le SHA-256 de ce fichier ; il est exporté à côté des exports du "
          "Cockpit Matinal et annoncé sur le bus neuronal fédéré."), ""]
    return "\n".join(l)


# ----------------------------------------------------------------------------------- résumé, export, publication

def composer_resume(rapport: dict, markdown: str | None = None) -> dict:
    """Résumé scellé SHA-256 pour le Cockpit Matinal : verdict, indicateur phare de chaque axe, empreintes."""
    from src import bus_neuronal_federe as bn
    from src import jumeau_adversaire_universel as jumeau
    synthese = rapport["synthese"]
    axes = [{"numero": a["numero"], "cle": a["cle"], "titre": a["titre"], "disponible": a["disponible"],
             "superieur": a["superieur"], "phare": a["phare"], "cibles": a["cibles"], "reserves": a["reserves"],
             **({} if a["disponible"] else {"motif": a["motif"]})} for a in rapport["axes"]]
    kpis = [[f"{synthese['axes_superieurs']}/{synthese['axes_demandes']}", "Axes supérieurs à la baseline",
             f"graine {rapport['graine']}, profil {rapport['profil']}"],
            [f"{synthese['cibles_tenues']}/{synthese['cibles']}", "Cibles chiffrées tenues",
             "mesurées, jamais estimées"]]
    kpis += [[a["phare"]["architecture"], f"Axe {a['numero']} · {a['phare']['indicateur']}",
              f"baseline : {a['phare']['baseline']}"] if a["disponible"]
             else ["—", f"Axe {a['numero']} · {a['titre']}", "non mesuré"] for a in axes]
    z3 = next((a["deterministe"].get("preuves_z3") for a in rapport["axes"] if a["numero"] == 5), None) or {}
    return jumeau.sceller({
        "schema": SCHEMA_RESUME, "version": VERSION, "maj": rapport["horodatage"], "graine": rapport["graine"],
        "profil": rapport["profil"], "synthese": synthese, "axes": axes,
        "preuves_z3": {"conformes": z3.get("z3_detectees", 0) + z3.get("z3_sains_prouves", 0),
                       "scenarios": z3.get("violations", 0) + z3.get("sains", 0)},
        "empreinte_deterministe": rapport["empreinte_deterministe"],
        "sceau_rapport": rapport["signature"]["empreinte"],
        "rapport": None if markdown is None else {"fichier": NOM_RAPPORT,
                                                  "sha256": _sha256(markdown.encode("utf-8"))},
        "cockpit": {"titre": "Arène de benchmark scientifique", "port": bn.PORT_COCKPIT, "kpis": kpis}})


def verifier_certificat(resume: dict, markdown: str | None = None) -> bool:
    """Vrai si le résumé n'a pas changé depuis son scellement et, si `markdown` est donné, s'il scelle bien ce
    rapport (fins de ligne normalisées)."""
    from src import jumeau_adversaire_universel as jumeau
    if not isinstance(resume, dict) or resume.get("schema") != SCHEMA_RESUME or not jumeau.verifier_signature(resume):
        return False
    if markdown is None:
        return True
    rapport = resume.get("rapport")
    return isinstance(rapport, dict) and rapport.get("sha256") == _sha256(
        markdown.replace("\r\n", "\n").encode("utf-8"))


def chemin_rapport() -> Path:
    """$ARENE_BENCHMARK_RAPPORT, sinon `rapports/RAPPORT_BENCHMARK_SCIENTIFIQUE.md` du dépôt."""
    return Path(os.environ.get(VARIABLE_RAPPORT) or RACINE_PROJET / DOSSIER_RAPPORTS / NOM_RAPPORT)


def exporter_resume(resume: dict, dossier=None) -> Path | None:
    """Écrit `arene_benchmark_resume.json` dans `dossier`, sinon à côté des exports que lit le Cockpit (Cerveau2,
    Systeme-Immunitaire/). None si le coffre n'existe pas."""
    from src import jumeau_adversaire_universel as jumeau
    cible = Path(dossier) if dossier else jumeau.dossier_export()
    if cible is None:
        return None
    cible.mkdir(parents=True, exist_ok=True)
    temporaire = cible / f"{NOM_RESUME}.tmp"
    temporaire.write_bytes((json.dumps(resume, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    os.replace(temporaire, cible / NOM_RESUME)
    return cible / NOM_RESUME


def publier_sur_bus(resume: dict, bus=None) -> dict:
    """Annonce le résumé sur le bus neuronal fédéré : alerte de santé du dépôt vers le Cockpit Matinal (axes
    supérieurs = tests passés, verdicts Z3 non conformes = preuves réfutées). Idempotent pour un même certificat."""
    from src import bus_neuronal_federe as bn
    synthese, z3 = resume["synthese"], resume["preuves_z3"]
    certificat = resume["signature"]["empreinte"]
    charge = {"tests": {"passes": synthese["axes_superieurs"],
                        "echecs": synthese["axes_mesures"] - synthese["axes_superieurs"],
                        "ignores": synthese["axes_demandes"] - synthese["axes_mesures"]},
              "preuves_z3": {"prouvees": z3["conformes"], "refutees": z3["scenarios"] - z3["conformes"]},
              "detail": (f"Arène de benchmark v{VERSION} : {synthese['axes_superieurs']}/{synthese['axes_demandes']} "
                         f"axes supérieurs à la baseline naïve (graine {resume['graine']}, profil "
                         f"{resume['profil']}), certificat SHA-256 {certificat[:16]}")}
    entree = (bus or bn.Bus()).publier("alerte_sante_depot", charge, reference=f"arene-benchmark-{certificat[:24]}")
    return {c: entree[c] for c in ("id", "seq", "type", "source", "destinataires", "reference", "horodatage",
                                   "empreinte", "deja_publie")}


def lancer(graine: int = GRAINE_DEFAUT, profil: str = "complet", sortie=None, exporter: bool = True,
           publier: bool = True, dossier_export=None, bus=None, base: dict | None = None) -> dict:
    """Le « 1 clic » : exécute les six axes, écrit le rapport Markdown, exporte le résumé scellé et l'annonce sur le
    bus. Une publication refusée (chaîne rompue, clé absente) est rapportée sans faire échouer le rapport."""
    from src import bus_neuronal_federe as bn
    rapport = executer_arene(graine, profil, base)
    markdown = composer_markdown(rapport)
    chemin = Path(sortie) if sortie else chemin_rapport()
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_bytes(markdown.encode("utf-8"))
    resume = composer_resume(rapport, markdown)
    export = exporter_resume(resume, dossier_export) if exporter else None
    publication = None
    if publier:
        try:
            publication = publier_sur_bus(resume, bus)
            if exporter:
                bn.exporter_resume(dossier=dossier_export, bus=bus)
        except (bn.ErreurBus, OSError) as exc:
            publication = {"erreur": f"{type(exc).__name__} : {exc}"[:MOTIF_MAX]}
    return {"rapport": rapport, "resume": resume, "markdown": chemin, "export": export, "publication": publication}


# ------------------------------------------------------------------------------------------------------------ CLI

def tableau_console(rapport: dict) -> str:
    lignes = [(f"Arène de benchmark v{rapport['version']} · graine {rapport['graine']} · profil {rapport['profil']} · "
              f"{_fr(rapport['duree_s'])} s")]
    for a in rapport["axes"]:
        if a["disponible"]:
            p = a["phare"]
            lignes.append(f"  {a['numero']}. {'OK ' if a['superieur'] else 'KO '} {p['indicateur']} : "
                          f"{p['architecture']} contre {p['baseline']} ({p['ecart']})")
        else:
            lignes.append(f"  {a['numero']}. --  non mesuré : {a['motif']}")
    synthese = rapport["synthese"]
    return "\n".join([*lignes, (f"{synthese['verdict']} · {synthese['cibles_tenues']}/{synthese['cibles']} cibles "
                      f"tenues · empreinte déterministe {rapport['empreinte_deterministe'][:16]}")])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Arène d'auto-benchmarking scientifique (v1.40).")
    parser.add_argument("--graine", type=int, default=GRAINE_DEFAUT)
    parser.add_argument("--profil", choices=sorted(PROFILS), default="complet")
    parser.add_argument("--sortie", help=f"rapport Markdown (défaut : {DOSSIER_RAPPORTS}/{NOM_RAPPORT})")
    parser.add_argument("--sans-export", action="store_true", help="ne rien écrire dans Cerveau2")
    parser.add_argument("--sans-bus", action="store_true", help="ne rien publier sur le bus fédéré")
    parser.add_argument("--json", action="store_true", help="affiche le résumé scellé en JSON")
    args = parser.parse_args(argv)
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        sortie = lancer(args.graine, args.profil, args.sortie, not args.sans_export, not args.sans_bus)
    except ErreurArene as exc:
        print(f"Arène refusée : {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(sortie["resume"], ensure_ascii=False, indent=1))
    else:
        print(tableau_console(sortie["rapport"]))
        print(f"Rapport : {sortie['markdown']}")
        print(f"Résumé scellé : {sortie['export'] or 'non exporté'}")
        publication = sortie["publication"] or {}
        print("Bus fédéré : " + (publication.get("id") or publication.get("erreur") or "non publié"))
    synthese = sortie["rapport"]["synthese"]
    return 0 if synthese["axes_superieurs"] == synthese["axes_demandes"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
