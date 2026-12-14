"""Étape v1.11 : objectif et étude d'optimisation des paramètres du retrieval, sans aucun appel LLM (0 token).

- score / contraintes / gain_reel : ce qu'on maximise, ce qu'il est interdit de dégrader, et ce qui compte
  comme un vrai gain (au moins une question de plus, un refus de mieux, ou 20 % de latence en moins).
- evaluateur_reel(jeu) : mesure un jeu de questions avec le vrai moteur (chercher(), sans cache sémantique ni
  trace), dans une base ChromaDB temporaire : le chroma_db du projet n'est jamais lu ni écrit. Son attribut
  .detailler donne le détail par question, sur le même calcul et la même mémoire de recherche.
- optimiser() : étude Optuna TPE à graine fixe, la configuration de référence en premier essai.
- juger() : jeux aveugles, jamais dans l'objectif, à appeler une seule fois après l'étude.
- ecrire_instantane() : fige en JSON, hors dépôt, ce que l'enquêteur causal (v1.12) analysera après livraison.

Import léger : chromadb, les modèles et optuna ne sont chargés qu'à l'intérieur des fonctions."""
import atexit
import contextlib
import hashlib
import json
import os
import shutil
import statistics
import tempfile
import time
import uuid
import warnings
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

RACINE = Path(__file__).resolve().parent
TOP = 5
PASSES_CONFIRMATION = 3  # passes chronométrées pour confirmer un gain : la médiane par question amortit le bruit
CORPUS = {"demo": "data_demo", "graphe": "data_graph"}
EPSILON = 1e-9

_base = None  # base ChromaDB temporaire du processus, indexée une seule fois


@dataclass(frozen=True)
class Mesures:
    hit1: float              # pourcentages 0..100, sur les questions dans la base
    hit3: float
    mrr: float               # 0..1
    p50_ms: float
    hors_base_refusees: int
    hors_base_total: int
    faux_refus: int          # questions dans la base refusées
    n: int                   # questions dans la base


Evaluateur = Callable[[Mapping[str, Any]], Mesures]  # dict complet des paramètres -> Mesures


@dataclass
class Resultat:
    parametres_reference: dict
    mesures_reference: Mesures
    score_reference: float
    meilleurs_parametres: dict
    meilleures_mesures: Mesures
    score_meilleur: float
    essais: int
    essais_faisables: int
    gain_reel: bool
    motif: str
    duree_s: float
    historique: list[dict] = field(default_factory=list)  # numero, parametres, score, faisable, mesures
    juges: list[dict] = field(default_factory=list)       # nom, ok, reference, candidat
    details: dict = field(default_factory=dict)           # "reference" et "optimise" : détail par question


# --------------------------------------------------------------------------- objectif

def score(m, ref):
    ralentissement = m.p50_ms / ref.p50_ms - 1 if ref.p50_ms > 0 else 0.0
    return 0.6 * m.mrr + 0.4 * m.hit1 / 100 - 0.05 * ralentissement


def contraintes(m, ref):
    """Une valeur par contrainte dure, <= 0 = respectée : Hit@1, Hit@3, MRR, refus hors base, faux refus."""
    return [float(ref.hit1 - m.hit1), float(ref.hit3 - m.hit3), float(ref.mrr - m.mrr),
            float(ref.hors_base_refusees - m.hors_base_refusees), float(m.faux_refus - ref.faux_refus)]


def gain_reel(m, ref):
    """(gain, motif). Un meilleur score ne suffit pas : il faut un progrès d'au moins une question."""
    noms = ("Hit@1", "Hit@3", "MRR", "refus hors base", "faux refus")
    violees = [nom for nom, v in zip(noms, contraintes(m, ref)) if v > EPSILON]
    if violees:
        return False, "contrainte violée : " + ", ".join(violees)
    if score(m, ref) <= score(ref, ref) + EPSILON:
        return False, "score non amélioré"
    gains = []
    if m.n and m.hit1 - ref.hit1 >= 100 / m.n - EPSILON:
        gains.append(f"Hit@1 {ref.hit1:.1f} -> {m.hit1:.1f} %")
    if m.n and m.mrr - ref.mrr >= 1 / (2 * m.n) - EPSILON:
        gains.append(f"MRR {ref.mrr:.3f} -> {m.mrr:.3f}")
    if m.hors_base_refusees > ref.hors_base_refusees:
        gains.append(f"refus hors base {ref.hors_base_refusees} -> {m.hors_base_refusees}")
    if m.faux_refus < ref.faux_refus:
        gains.append(f"faux refus {ref.faux_refus} -> {m.faux_refus}")
    if m.p50_ms <= 0.8 * ref.p50_ms:
        gains.append(f"P50 {ref.p50_ms:.0f} -> {m.p50_ms:.0f} ms")
    if not gains:
        return False, "écart trop faible : aucune question gagnée, ni 20 % de latence"
    return True, " ; ".join(gains)


# --------------------------------------------------------------------------- évaluateur réel

@contextlib.contextmanager
def _environnement(variables):
    """Variables d'environnement lues à l'import des modules du moteur, rétablies ensuite pour que les
    sous-processus lancés plus tard (portes de livraison) n'en héritent pas."""
    avant = {cle: os.environ.get(cle) for cle in variables}
    os.environ.update(variables)
    try:
        yield
    finally:
        for cle, valeur in avant.items():
            if valeur is None:
                os.environ.pop(cle, None)
            else:
                os.environ[cle] = valeur


def _preparer():
    """Indexe les corpus dans une base temporaire et y redirige tous les modules du moteur, y compris
    ceux déjà importés (leurs chemins sont lus à l'import)."""
    global _base
    if _base is not None:
        return
    base = Path(tempfile.mkdtemp(prefix="rag_optim_")).resolve()
    atexit.register(shutil.rmtree, base, True)
    with _environnement({"CHROMA_DIR": str(base), "CACHE_DB": str(base / "cache.sqlite"),
                         "CACHE_SEMANTIQUE": "0", "TRACES": "0"}):
        import cache_semantique
        import graphe_connaissances
        import indexeur
        import observabilite
        import recherche_hybride
    indexeur.BASE = recherche_hybride.BASE = graphe_connaissances.BASE = base
    recherche_hybride._client = None
    recherche_hybride._bm25.clear()
    recherche_hybride._titres.clear()
    cache_semantique.ACTIF = observabilite.ACTIVES = False
    cache_semantique._cache = cache_semantique.CacheSemantique(base / "cache.sqlite")  # l'indexation l'invalide
    for corpus, dossier in CORPUS.items():
        indexeur.indexer(nom_collection=f"optim_{corpus}", verbeux=False, dossier_donnees=RACINE / dossier)
    _base = base


@contextlib.contextmanager
def _appliquer(p):
    """Patche à chaud les globales du moteur, puis les rétablit."""
    import recherche_hybride as rh
    import reranker

    valeurs = [(rh, "POIDS_SEMANTIQUE", p["poids_semantique"]), (rh, "POIDS_MOTS", 1 - p["poids_semantique"]),
               (rh, "K_RRF", p["k_rrf"]), (rh, "BONUS_TITRE", p["bonus_titre"]),
               (rh, "CANDIDATS_RERANK", p["candidats_rerank"]),
               (rh, "SEUIL_ABSTENTION_SIMILARITE", p["seuil_abstention_similarite"]),
               (rh, "SEUIL_ABSTENTION_CONFIANCE", p["seuil_abstention_confiance"]),
               (reranker, "CASCADE", p["cascade"]), (reranker, "SEUIL_MARGE_RRF", p["marge_sortie_anticipee"]),
               (reranker, "CANDIDATS_CASCADE", p["candidats_cascade"])]
    avant = [(module, nom, getattr(module, nom)) for module, nom, _ in valeurs]
    try:
        for module, nom, valeur in valeurs:
            setattr(module, nom, valeur)
        yield
    finally:
        for module, nom, valeur in avant:
            setattr(module, nom, valeur)


def _cle_recherche(p):
    """Paramètres qui changent le classement. Les seuils d'abstention n'agissent qu'après la recherche,
    sauf la similarité en cascade (elle conditionne la sortie anticipée)."""
    cle = (p["poids_semantique"], p["k_rrf"], p["bonus_titre"], p["candidats_rerank"], bool(p["cascade"]))
    if p["cascade"]:
        cle += (p["marge_sortie_anticipee"], p["candidats_cascade"], p["seuil_abstention_similarite"])
    return cle


def evaluateur_reel(chemin_jeu):
    """Évaluateur d'un jeu (liste, ou {"questions": [...]}) sur le vrai moteur. Sans document_attendu, la
    question est hors base. Les recherches sont mémorisées par paramètres de classement, une passe
    chronométrée chacune ; après .confirmer(), la mémoire est vidée et chaque mesure en fait
    PASSES_CONFIRMATION. .detailler(parametres) rend le détail par question."""
    jeu = json.loads(Path(chemin_jeu).read_text(encoding="utf-8"))
    questions = jeu["questions"] if isinstance(jeu, dict) else jeu
    memoire, chaud, passes = {}, False, 1

    def rechercher():
        """([(résultats, similarité)] par question, p50 des questions dans la base)."""
        nonlocal chaud
        from recherche_hybride import chercher

        def une(q, mesures=None):
            return chercher(q["question"], TOP, collection=f"optim_{q.get('corpus', 'demo')}",
                            utiliser_reranker=True, mesures=mesures)

        if not chaud:  # modèles, index et caches du système chargés avant le premier chronomètre
            for q in questions:
                une(q)
            chaud = True
        trouves, durees = [], [[] for _ in questions]
        for tour in range(passes):
            for i, q in enumerate(questions):
                mesures = {}
                t0 = time.perf_counter()
                resultats = une(q, mesures)
                durees[i].append((time.perf_counter() - t0) * 1000)
                if not tour:
                    trouves.append((resultats, mesures["similarite_max"]))
        latences = [statistics.median(d) for d, q in zip(durees, questions) if q.get("document_attendu")]
        return trouves, statistics.median(latences) if latences else 0.0

    def mesurer(parametres):
        """(détail par question, p50) : le chemin de calcul commun à evaluer et detailler."""
        _preparer()
        import eval_rag
        from recherche_hybride import doit_s_abstenir, score_confiance

        with _appliquer(parametres):
            cle = _cle_recherche(parametres)
            if cle not in memoire:
                memoire[cle] = rechercher()
            trouves, p50 = memoire[cle]
            details = []
            for index, (q, (resultats, similarite)) in enumerate(zip(questions, trouves)):
                refus = bool(doit_s_abstenir(resultats, score_confiance(resultats), similarite))
                attendu = q.get("document_attendu")
                rang = eval_rag.rang_document(resultats, eval_rag.norm(attendu)) if attendu else None
                details.append({"id": str(q.get("id", index)), "index": index,
                                "categorie": str(q.get("categorie", "")), "repondable": bool(attendu),
                                "document_attendu": attendu or None, "rang": rang,
                                "similarite": 0.0 if similarite is None else float(similarite),
                                "abstention": refus, "succes": rang == 1 and not refus if attendu else refus})
        return details, p50

    def evaluer(parametres):
        details, p50 = mesurer(parametres)
        rangs = [x["rang"] for x in details if x["repondable"]]
        faux_refus = sum(x["abstention"] for x in details if x["repondable"])
        refusees = sum(x["abstention"] for x in details if not x["repondable"])
        n = len(rangs)
        d = n or 1  # valeurs non arrondies : gain_reel compare à une question près
        return Mesures(hit1=100 * sum(r == 1 for r in rangs) / d,
                       hit3=100 * sum(bool(r) and r <= 3 for r in rangs) / d,
                       mrr=sum(1 / r for r in rangs if r) / d, p50_ms=round(p50, 2),
                       hors_base_refusees=refusees, hors_base_total=len(details) - n, faux_refus=faux_refus, n=n)

    def confirmer():
        nonlocal passes
        passes = PASSES_CONFIRMATION
        memoire.clear()

    evaluer.confirmer = confirmer
    evaluer.detailler = lambda parametres: mesurer(parametres)[0]
    return evaluer


# --------------------------------------------------------------------------- étude

def _proposer(essai, reference):
    """Configuration complète tirée de l'espace de recherche (sans cascade, ses deux réglages gardent
    leur valeur de référence : ils n'ont aucun effet)."""
    def reel(nom, bas, haut):
        return round(essai.suggest_float(nom, bas, haut), 4)

    p = dict(reference)
    p["poids_semantique"] = reel("poids_semantique", 0.2, 0.8)
    p["k_rrf"] = essai.suggest_int("k_rrf", 10, 100, log=True)
    p["bonus_titre"] = reel("bonus_titre", 0.0, 1.0)
    p["candidats_rerank"] = essai.suggest_int("candidats_rerank", 6, 20)
    p["cascade"] = essai.suggest_categorical("cascade", [False, True])
    if p["cascade"]:
        p["marge_sortie_anticipee"] = reel("marge_sortie_anticipee", 0.1, 0.6)
        p["candidats_cascade"] = essai.suggest_int("candidats_cascade", 4, 10)
    p["seuil_abstention_similarite"] = reel("seuil_abstention_similarite", 0.30, 0.50)
    p["seuil_abstention_confiance"] = reel("seuil_abstention_confiance", 0.3, 0.7)
    return p


def optimiser(evaluateur, *, essais, graine=42, reference, stockage=None):
    """Étude TPE de `essais` essais (référence comprise). stockage : URL Optuna facultative.
    Un gain trouvé est remesuré (référence puis candidat, à la suite) et doit tenir : une latence
    chanceuse ne suffit pas. Gain confirmé et évaluateur doté de .detailler : Resultat.details est rempli."""
    import optuna

    if essais < 1:
        raise ValueError("essais doit valoir au moins 1 (la référence)")
    debut = time.perf_counter()
    reference = dict(reference)
    historique, mesurees, ref = [], [], None

    def objectif(essai):
        nonlocal ref
        parametres = _proposer(essai, reference)
        m = evaluateur(dict(parametres))
        ref = ref or m  # le premier essai est la référence
        violations = contraintes(m, ref)
        essai.set_user_attr("contraintes", violations)
        mesurees.append(m)
        historique.append({"numero": essai.number, "parametres": parametres, "score": score(m, ref),
                           "faisable": all(v <= EPSILON for v in violations), "mesures": asdict(m)})
        return historique[-1]["score"]

    verbosite = optuna.logging.get_verbosity()
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    try:
        with warnings.catch_warnings():
            for categorie in (optuna.exceptions.ExperimentalWarning, FutureWarning):  # constraints_func (Optuna >= 5)
                warnings.simplefilter("ignore", categorie)
            sampler = optuna.samplers.TPESampler(seed=graine,
                                                 constraints_func=lambda t: t.user_attrs["contraintes"])
        etude = optuna.create_study(direction="maximize", sampler=sampler, storage=stockage,
                                    study_name=f"rag-{uuid.uuid4().hex[:12]}")
        etude.enqueue_trial(reference)  # les clés hors espace (cascade désactivée) sont ignorées
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Fixed parameter")  # référence hors de l'espace
            etude.optimize(objectif, n_trials=essais, n_jobs=1)
    finally:
        optuna.logging.set_verbosity(verbosite)

    faisables = [h for h in historique if h["faisable"]]  # la référence l'est toujours
    meilleur = max(faisables, key=lambda h: h["score"])  # à égalité : le plus ancien, donc la référence
    parametres, m = meilleur["parametres"], mesurees[meilleur["numero"]]
    gain, motif = gain_reel(m, ref)
    if gain:
        getattr(evaluateur, "confirmer", lambda: None)()
        ref, m = evaluateur(dict(reference)), evaluateur(dict(parametres))
        gain, motif = gain_reel(m, ref)
        if not gain:
            motif = f"gain non confirmé à la remesure ({motif})"
    if not gain:
        parametres, m = reference, ref
    detailler, details = getattr(evaluateur, "detailler", None), {}
    if gain and detailler:  # recherches déjà en mémoire depuis la confirmation
        details = {"reference": detailler(dict(reference)), "optimise": detailler(dict(parametres))}
    return Resultat(parametres_reference=reference, mesures_reference=ref, score_reference=score(ref, ref),
                    meilleurs_parametres=dict(parametres), meilleures_mesures=m, score_meilleur=score(m, ref),
                    essais=len(historique), essais_faisables=len(faisables), gain_reel=gain, motif=motif,
                    duree_s=round(time.perf_counter() - debut, 1), historique=historique, details=details)


def juger(reference, candidat, jeux):
    """Juges aveugles : ok si Hit@1, Hit@3, MRR ne baissent pas et sans faux refus de plus."""
    verdicts = []
    for jeu in jeux:
        evaluer = evaluateur_reel(jeu)
        a, b = evaluer(dict(reference)), evaluer(dict(candidat))
        ok = (b.hit1 >= a.hit1 - EPSILON and b.hit3 >= a.hit3 - EPSILON and b.mrr >= a.mrr - EPSILON
              and b.faux_refus <= a.faux_refus)
        verdicts.append({"nom": Path(jeu).name, "ok": ok, "reference": asdict(a), "candidat": asdict(b)})
    return verdicts


# --------------------------------------------------------------------------- instantané pour l'enquête

def ecrire_instantane(resultat, chemin_jeu, *, variables=(), contexte=None, chemin=None) -> Path:
    """Écrit l'instantané JSON d'un gain (défaut : fichier temporaire rag_enquete_*.json) et rend son chemin.
    ValueError sans détail par question."""
    if not resultat.details:
        raise ValueError("instantané impossible : aucun détail par question")
    jeu = Path(chemin_jeu)
    texte = json.dumps({
        "version_instantane": 1,
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "jeu": {"nom": jeu.name, "chemin": str(jeu.resolve()),
                "sha256": hashlib.sha256(jeu.read_bytes()).hexdigest()},
        "parametres_reference": resultat.parametres_reference,
        "parametres_optimises": resultat.meilleurs_parametres,
        "questions": resultat.details,
        "essais": [{cle: h[cle] for cle in ("numero", "parametres", "score", "faisable")}
                   for h in resultat.historique],
        "environnement": {nom: os.environ[nom] for nom in variables if nom in os.environ},
        "contexte": contexte or {},
    }, ensure_ascii=False, indent=2)
    if chemin is None:
        descripteur, chemin = tempfile.mkstemp(prefix="rag_enquete_", suffix=".json")
        os.close(descripteur)
    chemin = Path(chemin)
    chemin.write_text(texte, encoding="utf-8")
    return chemin
