"""Ruche hybride hiérarchique : un routeur d'effort déterministe choisit la profondeur de traitement.

Les trois niveaux passent par le CoordinateurDecentralise : blocage des injections, filtre temporel,
vérification et synthèse s'appliquent donc toujours. Seule la recherche change :
low = 2 passages, medium = essaim standard, high = 4 micro-workers cloisonnés en parallèle.
100 % local, aucun modèle appelé par le routeur.
"""
import contextvars
import copy
import logging
import re
import threading
import time
import unicodedata
from types import MappingProxyType
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field

import securite
from agents_decentralises import (
    NOMBRE_PASSAGES,
    CoordinateurDecentralise,
    retriever_par_defaut,
)
from contrats import QUESTION_MAX, securiser_resultats
from controle_acces import ContexteIdentite, identite_active
from mycelium import ReseauMycelium, SporeTelemetrie
from outils.bouclier_tokens import compresser_texte, estimer_jetons

NiveauEffort = Literal["low", "medium", "high"]
Perimetre = Literal["lexique", "semantique", "temporel", "verification"]
NIVEAUX: tuple[str, ...] = get_args(NiveauEffort)
BUDGETS: dict[str, int] = {"low": 600, "medium": 1800, "high": 3600}
SEUIL_MEDIUM, SEUIL_HIGH = 2.0, 4.5
PASSAGES_LOW = 2
MAX_WORKERS = 4
journal = logging.getLogger(__name__)

# Cherchés dans la question en minuscules et sans accents.
_COMPARATIFS = re.compile(r"\b(compar\w*|differen\w*|versus|vs|plus \w+ que|moins \w+ que|mieux|par rapport|entre)\b")
_CAUSAUX = re.compile(r"\b(pourquoi|cause\w*|parce que|consequences?|impacts?|entraine\w*|expliqu\w*|provoqu\w*)\b")
_TEMPORELS = re.compile(
    r"\b(quand|avant|apres|depuis|jusqu\w*|evolu\w*|anciens?|anciennes?|actuel\w*|historique|en vigueur|20\d\d)\b")
_VAGUES = re.compile(r"\b(ca|cela|truc|chose|machin|ce dernier|cette derniere)\b|^(il|elle|ils|elles|et)\b")
_COUPURES = re.compile(r"[?;!,]|\.\s|\b(?:et|ou|puis|mais|ainsi que)\b")


class DecisionEffort(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    niveau: NiveauEffort
    score_complexite: float = Field(ge=0.0)
    budget_tokens: int = Field(gt=0)
    raisons: list[str]


class TacheCloisonnee(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id_tache: str = Field(min_length=1, max_length=64)
    perimetre: Perimetre
    requete: str = Field(min_length=1, max_length=QUESTION_MAX)
    cles_autorisees: list[str]
    plafond_tokens: int = Field(ge=1, le=BUDGETS["high"])


class RouteurEffort:
    """Classement lexical de la question : même entrée et même santé, même décision."""

    def __init__(self, mycelium: ReseauMycelium | None = None):
        self.mycelium = mycelium

    def analyser(self, question: str) -> DecisionEffort:
        texte = "".join(c for c in unicodedata.normalize("NFKD", question[:QUESTION_MAX].lower())
                        if not unicodedata.combining(c)).strip()
        mots = len(texte.split())
        score, raisons = 0.0, []

        def ajouter(points: float, raison: str) -> None:
            nonlocal score
            if points > 0:
                score += points
                raisons.append(raison)

        propositions = sum(len(p.split()) >= 2 for p in _COUPURES.split(texte))
        ajouter(propositions - 1, f"{propositions} propositions")
        for motif, poids, nom in ((_COMPARATIFS, 1.5, "comparaison"), (_CAUSAUX, 1.5, "causalité"),
                                  (_TEMPORELS, 1.0, "temporalité")):
            trouves = len(motif.findall(texte))
            ajouter(poids * min(trouves, 2), f"{nom} ({trouves})")
        ajouter(2.0 if mots > 50 else 1.0 if mots > 25 else 0.0, f"question longue ({mots} mots)")
        ajouter(1.0 if mots <= 2 or _VAGUES.search(texte) else 0.0, "formulation ambiguë")

        rang = 2 if score >= SEUIL_HIGH else 1 if score >= SEUIL_MEDIUM else 0
        carences = self._carences()
        if carences:
            rang = min(rang + 1, 2)
            raisons.append(f"carence Mycélium : {', '.join(carences)}")
        niveau = NIVEAUX[rang]
        return DecisionEffort(niveau=niveau, score_complexite=score, budget_tokens=BUDGETS[niveau],
                              raisons=raisons or ["question simple"])

    def _carences(self) -> list[str]:
        if self.mycelium is None:
            return []
        try:
            return [d.organe for d in self.mycelium.diagnostiquer() if d.sante == "carence"]
        except Exception:  # noqa: BLE001 - la télémétrie ne bloque jamais le routage
            return []


def _borner(passages: list[dict], plafond: int) -> list[dict]:
    """Passages (dans l'ordre) dont extrait et enfant tiennent ensemble dans `plafond` jetons."""
    reste, gardes = plafond, []
    for passage in passages:
        if reste <= 0:
            break
        passage = dict(passage)
        for cle in ("extrait", "enfant"):
            if passage.get(cle):
                passage[cle] = compresser_texte(passage[cle], reste) if reste > 0 else ""
                reste -= estimer_jetons(passage[cle]) if passage[cle] else 0
        gardes.append(passage)
    return gardes


def _assainir(passage: dict) -> dict:
    """Secrets et données personnelles masqués ; un passage piégé est neutralisé et marqué, pour que
    AgentVerification l'exclue et le signale."""
    propre = dict(passage)
    for cle in ("extrait", "enfant"):
        if propre.get(cle):
            propre[cle] = securite.masquer_pii(securite.masquer_secrets(str(propre[cle]))[0])[0]
    surs, alertes = securiser_resultats([propre], "neutraliser")
    return {**surs[0], "alerte_injection": True} if alertes else propre


def _interroger(requete: str, vue) -> dict:
    """Traitement par défaut : appelle chaque source visible et réunit les réponses."""
    donnees: dict = {}
    for source in vue.values():
        donnees.update(source(requete))
    return donnees


class MicroWorkerLocal:
    """Exécute une tâche sur la seule partie de la mémoire qu'elle autorise. Ne lève jamais."""

    def __init__(self, traitement=_interroger):
        self.traitement = traitement

    def executer(self, tache: TacheCloisonnee, memoire: dict) -> dict:
        resultat = {"id_tache": tache.id_tache, "perimetre": tache.perimetre, "donnees": {},
                    "jetons": 0, "erreur": None}
        try:
            # Copie : un worker ne peut ni voir les autres clés, ni modifier la mémoire commune.
            vue = {cle: valeur if callable(valeur) else copy.deepcopy(valeur)
                   for cle, valeur in memoire.items() if cle in tache.cles_autorisees}
            donnees = dict(self.traitement(tache.requete, MappingProxyType(vue)))
            if "resultats" in donnees:
                donnees["resultats"] = _borner([_assainir(p) for p in donnees["resultats"]],
                                               tache.plafond_tokens)
                resultat["jetons"] = sum(estimer_jetons(p[c]) for p in donnees["resultats"]
                                         for c in ("extrait", "enfant") if p.get(c))
            resultat["donnees"] = donnees
        except Exception as erreur:  # noqa: BLE001 - l'échec d'un worker reste dans son bac à sable
            resultat["erreur"] = type(erreur).__name__
        return resultat


_amorce = threading.Lock()
_amorcee = False


def sources_par_defaut() -> dict:
    """Sources du fan-out (imports lourds à la demande). Chaque recherche garde son abstention."""

    def recherche(mode: str):
        def source(question: str) -> dict:
            global _amorcee
            from recherche_hybride import chercher_avec_garde_fous

            def lancer():
                return chercher_avec_garde_fous(question, NOMBRE_PASSAGES, mode=mode, origine="ruche")

            if not _amorcee:  # premier chargement des modèles et de la base : un seul fil à la fois
                with _amorce:
                    brut = lancer()
                    _amorcee = True
                    return brut
            return lancer()
        return source

    def temporel(question: str) -> dict:
        from recherche_hybride import etat_temporel

        historique, contradictions = etat_temporel(question)
        return {"historique": historique, "contradictions": contradictions}

    return {"recherche_mots": recherche("mots"), "recherche_semantique": recherche("semantique"),
            "memoire_temporelle": temporel, "recherche_hybride": recherche("hybride")}


# (périmètre, clé autorisée) : une source par micro-worker.
PLAN_FAN_OUT = (("lexique", "recherche_mots"), ("semantique", "recherche_semantique"),
                ("temporel", "memoire_temporelle"), ("verification", "recherche_hybride"))


class ChefRucheHybride:
    def __init__(self, retriever=None, sources: dict | None = None, mycelium=None,
                 worker: MicroWorkerLocal | None = None, timeout_s: float = 60.0):
        """mycelium : None = en mémoire, False = désactivé."""
        self.retriever = retriever or retriever_par_defaut
        self.sources = sources if sources is not None else sources_par_defaut()
        self.mycelium = ReseauMycelium(False) if mycelium is None else mycelium or None
        self.routeur = RouteurEffort(self.mycelium)
        self.worker = worker or MicroWorkerLocal()
        self.timeout_s = timeout_s

    def lancer_workers(self, taches: list[TacheCloisonnee], memoire: dict,
                       timeout_s: float | None = None) -> list[dict]:
        """Au plus MAX_WORKERS à la fois ; un worker trop lent est abandonné, les autres comptent."""
        places = threading.BoundedSemaphore(MAX_WORKERS)
        resultats: list[dict | None] = [None] * len(taches)

        def executer(rang: int, tache: TacheCloisonnee) -> None:
            with places:
                resultats[rang] = self.worker.executer(tache, memoire)

        # Chaque worker hérite du contexte (identité) de l'appelant.
        fils = [threading.Thread(target=contextvars.copy_context().run, args=(executer, i, t), daemon=True)
                for i, t in enumerate(taches)]
        for fil in fils:
            fil.start()
        limite = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        for fil in fils:
            fil.join(max(limite - time.monotonic(), 0))
        return [r or {"id_tache": t.id_tache, "perimetre": t.perimetre, "donnees": {}, "jetons": 0,
                      "erreur": "DelaiDepasse"} for r, t in zip(list(resultats), taches, strict=True)]

    def _fan_out(self, question: str, budget: int, executes: list[dict]) -> dict:
        taches = [TacheCloisonnee(id_tache=f"w{i}-{perimetre}", perimetre=perimetre, requete=question,
                                  cles_autorisees=[cle], plafond_tokens=budget // len(PLAN_FAN_OUT))
                  for i, (perimetre, cle) in enumerate(PLAN_FAN_OUT, 1)]
        # Marge sous le délai du coordinateur : un worker bloqué n'emporte pas la réponse des autres.
        resultats = self.lancer_workers(taches, self.sources, self.timeout_s * 0.9)
        par_perimetre = {}
        for r in resultats:
            executes.append({cle: r[cle] for cle in ("id_tache", "perimetre", "jetons", "erreur")})
            par_perimetre[r["perimetre"]] = r
            self._mesurer("recherche", "erreur", float(bool(r["erreur"])), "ratio")
        arbitre, temps = par_perimetre["verification"], par_perimetre["temporel"]
        # Sans arbitre d'abstention ou sans mémoire temporelle, rien n'est fiable : échec fermé.
        if arbitre["erreur"] or temps["erreur"]:
            raise RuntimeError("vérification impossible")
        reference = arbitre["donnees"]
        passages, vus = [], set()
        if not reference.get("abstention"):
            listes = [par_perimetre[p]["donnees"].get("resultats", []) for p in ("lexique", "semantique")
                      if not par_perimetre[p]["donnees"].get("abstention")]
            listes.insert(0, reference.get("resultats", []))
            # Entrelacement : le premier de chaque source avant le second de la première.
            for rang in range(max(map(len, listes), default=0)):
                for liste in listes:
                    if rang < len(liste):
                        p = liste[rang]
                        empreinte = (p.get("source"), str(p.get("extrait"))[:200])
                        if empreinte not in vus:
                            vus.add(empreinte)
                            passages.append(p)
        return {**reference, **temps["donnees"], "resultats": passages[:NOMBRE_PASSAGES]}

    def _mesurer(self, organe: str, metrique: str, valeur: float, unite: str) -> None:
        if self.mycelium is None:
            return
        try:
            self.mycelium.emettre_spore(SporeTelemetrie(organe=organe, metrique=metrique, valeur=valeur,
                                                        unite=unite))
        except Exception as erreur:  # noqa: BLE001 - la télémétrie ne bloque jamais la ruche
            journal.warning("spore perdue : %s", type(erreur).__name__)

    def executer(self, question: str, effort_force: NiveauEffort | None = None,
                 identite: ContexteIdentite | None = None) -> dict:
        """identite (v1.21) : toute la ruche (coordinateur, workers, sources) ne voit que ce que cette identité
        peut lire. None = pas de contrôle d'accès."""
        with identite_active(identite):
            return self._executer(question, effort_force)

    def _executer(self, question: str, effort_force: NiveauEffort | None = None) -> dict:
        debut = time.perf_counter()
        question = (question or "").strip()
        if not 1 <= len(question) <= QUESTION_MAX:
            raise ValueError(f"question de 1 à {QUESTION_MAX} caractères attendue")
        if effort_force is not None and effort_force not in NIVEAUX:
            raise ValueError(f"effort attendu : {', '.join(NIVEAUX)}")
        decision = self.routeur.analyser(question)
        if effort_force is not None:
            decision = DecisionEffort(niveau=effort_force, score_complexite=decision.score_complexite,
                                      budget_tokens=BUDGETS[effort_force],
                                      raisons=[*decision.raisons, f"effort imposé : {effort_force}"])
        executes: list[dict] = []

        def voie_rapide(q: str) -> dict:
            brut = self.retriever(q)
            brut = brut if isinstance(brut, dict) else {"resultats": list(brut)}
            return {**brut, "resultats": brut.get("resultats", [])[:PASSAGES_LOW]}

        retriever = {"low": voie_rapide, "medium": self.retriever,
                     "high": lambda q: self._fan_out(q, decision.budget_tokens, executes)}[decision.niveau]
        coordinateur = CoordinateurDecentralise(retriever, mycelium=self.mycelium or False)
        essaim = coordinateur.executer(question, self.timeout_s)
        reponse = essaim["reponse"]
        reponse["resultats"] = _borner(reponse["resultats"], decision.budget_tokens)
        executes += [{"id_tache": e["agent"], "perimetre": e["agent"], "jetons": 0, "erreur": e["erreur"]}
                     for e in essaim["trace_agents"]
                     if decision.niveau != "high" or e["agent"] != "recherche"]
        self._mesurer("finops", "niveau_effort", float(NIVEAUX.index(decision.niveau) + 1), "rang")
        return {"reponse": reponse, "niveau_effort": decision.niveau,
                "decision_effort": decision.model_dump(), "workers_executes": executes,
                "duree_ms": round((time.perf_counter() - debut) * 1000, 2)}
