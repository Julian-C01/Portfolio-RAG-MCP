"""Essaim qui se répare en vol : cause remontée, topologie mutée, preuve Z3, puis rejeu ciblé (v1.75, étape 86).

Un agent d'une chaîne tombe : tout relancer coûte cher, et relancer le nœud qui se plaint ne sert à rien quand c'est
une donnée fausse, produite trois nœuds plus haut, qui l'a fait tomber.

1. Détection. Le superviseur lance l'essaim par vagues et juge chaque nœud : CRASH_OUTIL, DEPASSEMENT_BUDGET (refusé
   avant d'être dépensé), LATENCE_HORS_SEUIL (nœud abandonné, il ne peut plus ni dépenser ni appeler un outil),
   VIOLATION_CONTRAT (sortie ou droit), DERIVE_QUALITE (note sous le plancher, ou pertes cumulées d'un agent).
2. Cause racine (`diagnostiquer_cause_racine`). Fonction pure, qui n'exécute aucun agent.
   - AUDIT : le contrôle approfondi d'un ancêtre échoue ; la cause est le nœud corrompu le plus en amont.
   - INTERVENTION : sans audit qui parle, on remplace un suspect à la fois, du symptôme vers l'amont. Celui dont le
     remplacement fait disparaître le symptôme est la cause ; les autres sont disculpés et leur mutation est défaite.
   - COLLECTIF, puis DERNIER_RECOURS (isoler un nœud facultatif), quand aucun remplacement seul ne suffit.
3. Mutation (`muter_topologie_essaim`). BASCULE_SECOURS (autre agent, dont un modèle local Vulkan), DECOUPAGE_TACHE,
   REALLOCATION_BUDGET (budget doublé, plafond global inchangé), ISOLATION_NOEUD (facultatif seulement).
4. Preuve (`certifier_cicatrisation_z3`), avant tout rejeu. Z3 cherche un contre-exemple à sept énoncés : ACYCLIQUE,
   DROITS_INCLUS, PLAFOND_GLOBAL (quels que soient les coûts à venir), REJEU_EXACT (ni un nœud de trop, ni un de
   moins), EFFET_UNIQUE (une action à effet n'est jamais relancée), AGENTS_SAINS, STRUCTURE_PRESERVEE. Un second
   calcul, sans solveur, doit tomber d'accord. Chaque lancement est contrôlé contre le certificat.
5. Rejeu ciblé. Une sortie est rangée sous l'empreinte de son nœud, de son agent et de ses entrées : seuls les nœuds
   dont une entrée a changé repartent.

Limites.
- Une donnée fausse qui passe tous les contrôles n'est pas vue : pas de symptôme, pas de réparation.
- Z3 prouve la topologie et ses plafonds, pas la justesse de ce que rend l'agent de secours.
- INTERVENTION suppose des agents déterministes, ou au moins constants d'un rejeu à l'autre.
- Un fil Python ne se tue pas : un nœud abandonné est coupé de ses outils et de son budget, son calcul finit seul.
- Une dépense que l'agent ne déclare pas (`ContexteAgent.depenser`) n'est pas vue.
- Une vague dure autant que son nœud le plus lent : c'est le prix d'un ordre d'exécution identique à chaque fois.
- L'état vit en mémoire : la reprise après un arrêt du processus relève de l'étape 68.

Commande : `python -m src.cicatrisation_essaim_causal` (`--pannes`, `--graine`, `--json`)."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import random
import re
import statistics
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct du fichier
    sys.path.insert(0, str(RACINE_PROJET))

VERSION, SCHEMA = "1.75", "usine-gnj/cicatrisation-essaim/1"
GENRES = CRASH, BUDGET, QUALITE, CONTRAT, LATENCE = (
    "CRASH_OUTIL", "DEPASSEMENT_BUDGET", "DERIVE_QUALITE", "VIOLATION_CONTRAT", "LATENCE_HORS_SEUIL")
STRATEGIES = BASCULE, DECOUPAGE, REALLOCATION, ISOLATION = (
    "BASCULE_SECOURS", "DECOUPAGE_TACHE", "REALLOCATION_BUDGET", "ISOLATION_NOEUD")
FONDEMENTS = AUDIT, INTERVENTION, COLLECTIF, RECOURS, AUCUN = (
    "AUDIT", "INTERVENTION", "COLLECTIF", "DERNIER_RECOURS", "AUCUN")
ENONCES = ACYCLIQUE, DROITS, PLAFOND, REJEU, EFFET, AGENTS, STRUCTURE = (
    "ACYCLIQUE", "DROITS_INCLUS", "PLAFOND_GLOBAL", "REJEU_EXACT", "EFFET_UNIQUE", "AGENTS_SAINS",
    "STRUCTURE_PRESERVEE")
PROUVE, REFUTE, INDECIS = "PROUVE", "REFUTE", "INDECIS"
VERDICTS = CERTIFIEE, REFUSEE, INDECISE, DIVERGENCE = (
    "TOPOLOGIE_CERTIFIEE_Z3", "TOPOLOGIE_REFUSEE_Z3", "PREUVE_INDECISE", "DIVERGENCE_DE_CALCUL")
STATUTS = TERMINE, CICATRISE, DEGRADE, ESCALADE = "TERMINE", "CICATRISE", "CICATRISE_DEGRADE", "ESCALADE_HUMAINE"
_LOCALES = {BUDGET: (REALLOCATION, DECOUPAGE, BASCULE), LATENCE: (DECOUPAGE, BASCULE)}  # sinon, bascule seule
MISSION, FUSION, PARTS = "mission", "@fusion", 3
MAX_NOEUDS, MAX_BUDGET, DELAI_Z3_MS = 256, 10**12, 2_000
TOLERANCE_NOTE, SEUIL_DERIVE = 0.02, 0.15  # pertes de qualité tolérées, puis cumulées par agent (CUSUM)
_RE_NOM = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}")
_ATELIER = threading.local()  # un contexte Z3 par fil : en créer un coûte 3 ms


class ErreurEssaim(ValueError):
    """Essaim mal décrit, ou lancement que le certificat n'autorise pas."""


class _Interruption(Exception):
    """Arrête l'agent : budget atteint, droit absent ou nœud abandonné."""


def _exiger(condition, detail: str) -> None:
    if not condition:
        raise ErreurEssaim(detail)


def _canonique(objet) -> str:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class AgentEssaim:
    """Un exécutant. `executer(contexte)` rend un objet JSON ; `droits` : ce que l'agent détient au plus."""

    nom: str
    executer: Callable
    droits: frozenset = frozenset()
    local: bool = False


@dataclass(frozen=True)
class NoeudAgentEssaim:
    """Une tâche de l'essaim. `contrat` et `audit` (entrées, sortie) rendent la liste des anomalies : le premier juge
    chaque sortie, le second, plus cher, ne sert qu'au diagnostic. `effet` : action à ne jamais relancer."""

    nom: str
    agent: str
    dependances: tuple = ()
    droits: frozenset = frozenset()
    budget: int = 0
    latence_max_ms: int = 10_000
    secours: tuple = ()
    facultatif: bool = False
    effet: bool = False
    contrat: Callable | None = None
    audit: Callable | None = None
    evaluer: Callable | None = None
    qualite_min: float = 0.0
    qualite_attendue: float | None = None
    decouper: Callable | None = None
    fusionner: Callable | None = None
    origine: str = ""
    part: tuple = ()

    def __post_init__(self):
        for champ, genre in (("dependances", tuple), ("secours", tuple), ("droits", frozenset)):
            _exiger(not isinstance(getattr(self, champ), str), f"{champ} : liste attendue")
            object.__setattr__(self, champ, genre(getattr(self, champ)))
        nom = self.nom.partition("~")[0] if self.part else self.nom
        _exiger(isinstance(nom, str) and _RE_NOM.fullmatch(nom) and nom != MISSION, f"nom de nœud refusé : {nom!r}")
        _exiger(type(self.budget) is int and 0 <= self.budget <= MAX_BUDGET, f"{nom} : budget entier positif")
        _exiger(type(self.latence_max_ms) is int and self.latence_max_ms > 0, f"{nom} : latence entière positive")
        _exiger((self.decouper is None) == (self.fusionner is None), f"{nom} : découper et fusionner vont ensemble")
        _exiger(not (self.effet and (self.decouper or self.facultatif)),
                f"{nom} : un nœud à effet n'est ni découpable ni facultatif")

    @property
    def racine(self) -> str:
        """Le nœud de la mission dont celui-ci provient."""
        return self.origine or self.nom

    @property
    def structure(self) -> tuple:
        """Ce qui, en changeant, rend une sortie périmée."""
        return self.agent, self.budget, self.part, self.dependances

    @property
    def garde_fous(self) -> tuple:
        return self.contrat, self.audit, self.evaluer, self.qualite_min, self.qualite_attendue, self.latence_max_ms


@dataclass(frozen=True)
class TopologieEssaim:
    """Le graphe, immuable. Un cycle est admis ici : c'est au certificat de le refuser."""

    noeuds: tuple

    def __post_init__(self):
        object.__setattr__(self, "noeuds", tuple(self.noeuds))
        _exiger(0 < len(self.noeuds) <= MAX_NOEUDS, f"essaim : de 1 à {MAX_NOEUDS} nœuds")
        _exiger(len(self.par_nom) == len(self.noeuds), "deux nœuds portent le même nom")
        inconnues = {d for n in self.noeuds for d in n.dependances} - set(self.par_nom)
        _exiger(not inconnues, f"dépendances inconnues : {sorted(inconnues)}")

    @cached_property
    def par_nom(self) -> dict:
        return {n.nom: n for n in self.noeuds}

    @cached_property
    def enfants(self) -> dict:
        liens = {n.nom: [] for n in self.noeuds}
        for n in self.noeuds:
            for d in n.dependances:
                liens[d].append(n.nom)
        return liens

    @cached_property
    def ordre(self) -> tuple:
        """Ordre topologique, stable. Les nœuds pris dans un cycle, ou derrière lui, n'y sont pas."""
        reste = {n.nom: len(set(n.dependances)) for n in self.noeuds}
        file, rendu = deque(nom for nom, k in reste.items() if not k), []
        while file:
            rendu.append(nom := file.popleft())
            for enfant in dict.fromkeys(self.enfants[nom]):
                reste[enfant] -= 1
                if not reste[enfant]:
                    file.append(enfant)
        return tuple(rendu)

    def _parcourir(self, departs: Iterable, voisins: Callable) -> tuple:
        vus, file = dict.fromkeys(departs), deque(departs)
        while file:
            for suivant in voisins(file.popleft()):
                if suivant not in vus:
                    vus[suivant] = None
                    file.append(suivant)
        return tuple(vus)

    def ancetres(self, nom: str) -> tuple:
        """Du plus proche au plus lointain, `nom` exclu."""
        return tuple(a for a in self._parcourir([nom], lambda n: self.par_nom[n].dependances) if a != nom)

    def descendants(self, noms: Iterable) -> tuple:
        """`noms` compris."""
        return self._parcourir([n for n in noms if n in self.par_nom], self.enfants.__getitem__)

    def modifier(self, *neufs: NoeudAgentEssaim, retirer: Iterable = ()) -> TopologieEssaim:
        """Remplace les nœuds de même nom, ajoute les autres, retire ceux nommés et les liens vers eux."""
        retirer, table = set(retirer), {**self.par_nom, **{n.nom: n for n in neufs}}
        gardes = [n for n in table.values() if n.nom not in retirer]
        return TopologieEssaim(tuple(
            replace(n, dependances=tuple(d for d in n.dependances if d not in retirer))
            if retirer.intersection(n.dependances) else n for n in gardes))

    @cached_property
    def empreinte(self) -> str:
        """Structure seule : les fonctions n'ont pas d'empreinte stable."""
        return _sha256(_canonique([[n.nom, *map(list, (n.dependances, sorted(n.droits), n.secours, n.part)), n.agent,
                                    n.budget, n.latence_max_ms, n.facultatif, n.effet, n.origine]
                                   for n in sorted(self.noeuds, key=lambda n: n.nom)]))


@dataclass(frozen=True)
class IncidentEssaim:
    """Une panne constatée. `cle` : empreinte du nœud, de son agent et de ses entrées."""

    genre: str
    noeud: str
    agent: str
    detail: str
    cle: str = ""
    detecte_ns: int = 0


@dataclass(frozen=True)
class DiagnosticCausal:
    causes: tuple
    fondement: str
    impactes: tuple  # la cause et tout ce qui en dépend
    sains: tuple  # sorties acquises, conservées


def lire_entrees(noeud: NoeudAgentEssaim, sorties: Mapping) -> dict:
    """Copie neuve des entrées : un agent qui les modifie n'altère pas ce qu'ont rendu les autres."""
    return {d: json.loads(sorties[d]) for d in noeud.dependances or (MISSION,)}


def _sans_parts(entrees: dict) -> dict:
    return {nom: valeur for nom, valeur in entrees.items() if "~" not in nom}


def _auditer(noeud: NoeudAgentEssaim, sorties: Mapping) -> bool | None:
    """Vrai : sortie saine. Faux : corrompue. Rien : ce nœud n'a pas d'audit."""
    if noeud.audit is None:
        return None
    try:
        return not list(noeud.audit(_sans_parts(lire_entrees(noeud, sorties)), json.loads(sorties[noeud.nom])))
    except Exception:  # noqa: BLE001 : une sortie que l'audit ne sait pas lire n'est pas saine
        return False


def diagnostiquer_cause_racine(topologie: TopologieEssaim, sorties: Mapping, incident: IncidentEssaim,
                               ecartes: Iterable = (), remontee: bool = True) -> DiagnosticCausal:
    """La cause à traiter maintenant. `sorties` : JSON des nœuds acquis ; `ecartes` : couples (fondement, causes) dont
    aucun remède n'a fait disparaître le symptôme."""
    ecartes, symptome = set(ecartes), incident.noeud
    amont = [n for n in topologie.ancetres(symptome) if n in sorties] if remontee else []
    verdicts = {n: _auditer(topologie.par_nom[n], sorties) for n in amont}
    corrompus = {n for n, sain in verdicts.items() if sain is False}
    causes, fondement = (), AUCUN
    if corrompus:  # preuve directe : la corruption la plus en amont, les autres peuvent n'en être que la suite
        premiers = [n for n in topologie.ordre if n in corrompus and corrompus.isdisjoint(topologie.ancetres(n))]
        for nom in premiers:
            if not causes and (AUDIT, (nom,)) not in ecartes:
                causes, fondement = (nom,), AUDIT
    else:
        suspects = (symptome, *(n for n in amont if verdicts[n] is None))
        pistes = [(INTERVENTION, (n,)) for n in suspects]
        if len(suspects) > 1:
            pistes.append((COLLECTIF, suspects))
        if topologie.par_nom[symptome].facultatif:
            pistes.append((RECOURS, (symptome,)))
        fondement, causes = next((p for p in pistes if p not in ecartes), (AUCUN, ()))
    touches = set(topologie.descendants(causes))
    acquis = [n for n in topologie.ordre if n in sorties]
    return DiagnosticCausal(causes, fondement, tuple(n for n in topologie.ordre if n in touches),
                            tuple(n for n in acquis if n not in touches))


@dataclass(frozen=True)
class MutationTopologie:
    strategie: str
    cibles: tuple
    detail: str
    topologie: TopologieEssaim
    quarantaine: frozenset  # couples (nœud d'origine, agent) qui ne doivent plus servir


def _reunir(topologie: TopologieEssaim, noeud: NoeudAgentEssaim) -> tuple:
    """Le nœud d'avant son découpage, et les parts à retirer."""
    parts = [topologie.par_nom[d] for d in noeud.dependances if "~" in d]
    if not parts:
        return noeud, ()
    entier = replace(noeud, agent=parts[0].agent, droits=parts[0].droits, budget=sum(p.budget for p in parts),
                     dependances=tuple(d for d in noeud.dependances if "~" not in d))
    return entier, tuple(p.nom for p in parts)


def _bascules(topologie, noms: Iterable, agents: Mapping, quarantaine: frozenset, acquis: Iterable):
    """Une mutation par agent de secours encore admissible ; pour plusieurs nœuds à la fois, le premier de chacun."""
    noms, choix = tuple(noms), []
    for nom in noms:
        entier, parts = _reunir(topologie, topologie.par_nom[nom])
        admis = [a for a in entier.secours if a != entier.agent and (entier.racine, a) not in quarantaine
                 and a in agents and entier.droits <= agents[a].droits]
        if admis:
            choix.append((entier, parts, admis))
    if not choix or len(noms) > 1 and len(choix) < 2:
        return
    for rang in range(len(choix[0][2]) if len(noms) == 1 else 1):
        neufs = [replace(entier, agent=admis[rang]) for entier, _parts, admis in choix]
        exclus = quarantaine | {(entier.racine, entier.agent) for entier, *_ in choix}
        detail = ", ".join(f"{n.nom} : {e.agent} -> {n.agent}" + (" (local)" if agents[n.agent].local else "")
                           for n, (e, *_) in zip(neufs, choix, strict=True))
        if len(noms) == 1:  # agent en défaut sur deux nœuds : ceux qu'il n'a pas encore servis le quittent aussi
            agent = choix[0][0].agent
            recidive = len({racine for racine, a in exclus if a == agent}) > 1
            for autre in topologie.noeuds if recidive else ():
                releve = next((a for a in autre.secours if (autre.racine, a) not in exclus and a in agents
                               and a != agent and autre.droits <= agents[a].droits), None)
                if autre.agent == agent and autre.nom not in {*acquis, *noms} and releve:
                    neufs.append(replace(autre, agent=releve))
                    detail += f", {autre.nom} : {agent} -> {releve} (récidive)"
        yield MutationTopologie(BASCULE, noms, detail, topologie.modifier(
            *neufs, retirer=[p for _, parts, _ in choix for p in parts]), exclus)


def muter_topologie_essaim(topologie: TopologieEssaim, diagnostic: DiagnosticCausal, incident: IncidentEssaim,
                           agents: Mapping, quarantaine: Iterable = (), acquis: Iterable = ()) -> list:
    """Les mutations à essayer, dans l'ordre. Aucune n'est appliquée : chacune attend son certificat."""
    if not diagnostic.causes:
        return []
    quarantaine, nom = frozenset(quarantaine), diagnostic.causes[0]
    noeud, propositions = topologie.par_nom[nom], []
    locale = diagnostic.fondement == INTERVENTION and nom == incident.noeud
    for strategie in _LOCALES.get(incident.genre, (BASCULE,)) if locale else (BASCULE,):
        if strategie == REALLOCATION and noeud.budget:
            detail = f"{nom} : budget {noeud.budget} -> {2 * noeud.budget}, plafond global inchangé"
            propositions.append(MutationTopologie(strategie, (nom,), detail, topologie.modifier(
                replace(noeud, budget=2 * noeud.budget)), quarantaine))
        elif strategie == DECOUPAGE and noeud.decouper and noeud.agent != FUSION:
            parts = [replace(noeud, nom=f"{nom}~{i + 1}", origine=noeud.racine, part=(i, PARTS), contrat=None,
                             budget=noeud.budget // PARTS, audit=None, evaluer=None, decouper=noeud.decouper)
                     for i in range(PARTS)]
            fusion = replace(noeud, agent=FUSION, droits=frozenset(), budget=0,
                             dependances=(*noeud.dependances, *(p.nom for p in parts)))
            propositions.append(MutationTopologie(strategie, (nom,), f"{nom} : {PARTS} parts puis fusion",
                                                  topologie.modifier(fusion, *parts), quarantaine))
        elif strategie == BASCULE and diagnostic.fondement != RECOURS:
            propositions += _bascules(topologie, diagnostic.causes, agents, quarantaine, acquis)
    isolable = noeud.facultatif and all(set(topologie.par_nom[e].dependances) - {nom} for e in topologie.enfants[nom])
    if isolable and diagnostic.fondement in (AUDIT, RECOURS):
        parts = [d for d in noeud.dependances if "~" in d]
        propositions.append(MutationTopologie(ISOLATION, (nom,), f"{nom} : isolé, l'essaim continue sans lui",
                                              topologie.modifier(retirer=[nom, *parts]), quarantaine))
    return propositions


def calculer_rejeu(avant: TopologieEssaim, apres: TopologieEssaim, acquis: Iterable) -> tuple:
    """Les nœuds à lancer après la mutation : modifiés, en aval d'un nœud modifié, ou pas encore acquis."""
    acquis, perimes = set(acquis), set(apres.descendants(_modifies(avant, apres)))
    return tuple(n.nom for n in apres.noeuds if n.nom in perimes or n.nom not in acquis)


def _modifies(avant: TopologieEssaim, apres: TopologieEssaim) -> list:
    return [n.nom for n in apres.noeuds
            if n.nom not in avant.par_nom or avant.par_nom[n.nom].structure != n.structure]


@dataclass(frozen=True)
class CertificatCicatrisation:
    """`smtlib` : les sept questions, à reposer à un autre solveur. `unsat` partout : aucun contre-exemple."""

    statut: str
    enonces: dict
    contre_exemples: dict
    avant: str
    apres: str
    rejeu: tuple
    depense: int
    engage: int
    plafond: int
    smtlib: str = field(repr=False)
    duree_ms: float = field(compare=False)

    @property
    def certifie(self) -> bool:
        return self.statut == CERTIFIEE

    @cached_property
    def empreinte(self) -> str:
        """Empreinte, pas signature : elle ne dit pas qui a produit le certificat."""
        return _sha256(_canonique([SCHEMA, self.statut, self.enonces, self.avant, self.apres, self.rejeu,
                                   self.depense, self.plafond, _sha256(self.smtlib)]))


class _Lecture:
    """Les faits de la mutation, puis les deux calculs indépendants : questions SMT-LIB et vérification directe."""

    def __init__(self, reference, avant, apres, agents, acquis, rejeu, depense, plafond, quarantaine, entames):
        self.apres, self.noeuds, self.depense, self.plafond = apres, apres.noeuds, depense, plafond
        self.acquis, self.rejeu, self.modifies = set(acquis), set(rejeu), set(_modifies(avant, apres))
        self.ids = {n.nom: i for i, n in enumerate(self.noeuds)}
        self.accordes = {(n.nom, d) for n in self.noeuds for d in n.droits}
        admis = {FUSION: frozenset(), **{nom: a.droits for nom, a in agents.items()}}
        self.permis = {(n.nom, d) for n in self.noeuds if n.racine in reference.par_nom
                       for d in reference.par_nom[n.racine].droits & admis.get(n.agent, frozenset())}
        self.confies = {(n.nom, n.agent) for n in self.noeuds if n.nom in self.rejeu}
        self.admis = {(n.nom, a) for n in self.noeuds for a in admis if (n.racine, a) not in set(quarantaine)}
        self.effets = {(n.nom,) for n in self.noeuds if n.racine in set(entames)}
        self.presents, self.requis = self._faits(apres), self._faits(reference, apres)

    @staticmethod
    def _faits(topologie, presente=None) -> set:
        """Nœuds, liens et garde-fous ; avec `presente`, ceux qui restent dus : un facultatif isolé ne l'est plus."""
        dus = {n.nom for n in topologie.noeuds if presente is None or not n.facultatif or n.nom in presente.par_nom}
        noeuds = [n for n in topologie.noeuds if n.nom in dus]
        return ({(n.nom, "présent") for n in noeuds} | {(n.nom, f"lien {d}") for n in noeuds for d in n.dependances
                                                       if d in dus}
                | {(n.nom, "garde-fous", n.garde_fous, n.effet, n.facultatif) for n in noeuds if not n.part})

    def verifier(self) -> dict:
        """Le second calcul, sans solveur."""
        perimes = set(self.apres.descendants(self.modifies))
        attendus = {n.nom for n in self.noeuds if n.nom in perimes or n.nom not in self.acquis}
        engage = sum(n.budget for n in self.noeuds if n.nom in self.rejeu)
        return {ACYCLIQUE: len(self.apres.ordre) == len(self.noeuds), DROITS: self.accordes <= self.permis,
                PLAFOND: self.depense + engage <= self.plafond, REJEU: self.rejeu == attendus,
                EFFET: not any(nom in self.rejeu for nom, in self.effets), AGENTS: self.confies <= self.admis,
                STRUCTURE: self.requis <= self.presents}

    def questions(self) -> dict:
        """Énoncé -> (texte SMT-LIB qui cherche un contre-exemple, façon de le lire)."""
        ids, noeuds = self.ids, self.noeuds

        def ou(termes: Iterable) -> str:
            return f"(or false {' '.join(termes)})"

        def declarer(prefixe: str, sorte: str) -> str:
            return "".join(f"(declare-const {prefixe}{i} {sorte})" for i in range(len(noeuds)))

        def hors(faits: set, admis: set) -> tuple:
            """« Un fait hors de la liste admise. » Chaque fait a son numéro."""
            table = sorted(faits | admis, key=repr)
            rangs = {fait: i for i, fait in enumerate(table)}
            dans = [ou(f"(= f {rangs[fait]})" for fait in sorted(e, key=repr)) for e in (faits, admis)]
            return (f"(declare-const f Int)(assert {dans[0]})(assert (not {dans[1]}))",
                    lambda m: " / ".join(map(str, table[int(m["f"])][:2])))

        def nommer(prefixe: str) -> Callable:
            return lambda m: [n.nom for i, n in enumerate(noeuds) if m.get(f"{prefixe}{i}") == "True"]

        cycle = declarer("c", "Bool") + f"(assert {ou(f'c{i}' for i in range(len(noeuds)))})" + "".join(
            f"(assert (=> c{i} {ou(f'c{ids[d]}' for d in n.dependances)}))" for i, n in enumerate(noeuds))
        lances = [i for i, n in enumerate(noeuds) if n.nom in self.rejeu]
        couts = "".join(f"(declare-const x{i} Int)(assert (<= 0 x{i} {noeuds[i].budget}))" for i in lances)
        depassement = f"(assert (> (+ {self.depense} 0 {' '.join(f'x{i}' for i in lances)}) {self.plafond}))"
        perimes = declarer("p", "Bool") + "".join(
            f"(assert (= p{i} {ou([str(n.nom in self.modifies).lower(), *(f'p{ids[d]}' for d in n.dependances)])}))"
            for i, n in enumerate(noeuds))
        ecarts = ou(f"(not (= {str(n.nom in self.rejeu).lower()} (or p{i} {str(n.nom not in self.acquis).lower()})))"
                    for i, n in enumerate(noeuds))
        return {ACYCLIQUE: (cycle, nommer("c")), DROITS: hors(self.accordes, self.permis),
                PLAFOND: (couts + depassement, lambda m: {noeuds[i].nom: int(m.get(f"x{i}", 0)) for i in lances}),
                REJEU: (f"{perimes}(assert {ecarts})", lambda m: {"perimes": nommer("p")(m)}),
                EFFET: hors(self.effets & {(nom,) for nom in self.rejeu}, set()),
                AGENTS: hors(self.confies, self.admis), STRUCTURE: hors(self.requis, self.presents)}


def _interroger(questions: Mapping) -> tuple:
    try:
        import z3
    except ImportError:
        raise ErreurEssaim("z3-solver est absent : aucune preuve, donc aucun rejeu") from None
    if getattr(_ATELIER, "solveur", None) is None:
        _ATELIER.solveur = z3.SimpleSolver(ctx=z3.Context())
        _ATELIER.solveur.set("timeout", DELAI_Z3_MS)
    solveur, enonces, contre_exemples = _ATELIER.solveur, {}, {}
    for enonce, (texte, lire) in questions.items():
        solveur.push()
        try:
            solveur.add(z3.parse_smt2_string(texte, ctx=solveur.ctx))
            issue = solveur.check()
            enonces[enonce] = PROUVE if issue == z3.unsat else REFUTE if issue == z3.sat else INDECIS
            if issue == z3.sat:
                modele = solveur.model()
                contre_exemples[enonce] = lire({d.name(): str(modele[d]) for d in modele.decls()})
        finally:
            solveur.pop()
    return enonces, contre_exemples


def certifier_cicatrisation_z3(reference: TopologieEssaim, avant: TopologieEssaim, apres: TopologieEssaim,
                               agents: Mapping, *, acquis: Iterable = (), rejeu: Iterable, depense: int, plafond: int,
                               quarantaine: Iterable = (), entames: Iterable = ()) -> CertificatCicatrisation:
    """Prouve la topologie mutée avant son rejeu. `reference` : celle de la mission, qui fixe les droits et les nœuds
    dus ; `avant` : la dernière adoptée ; `entames` : les nœuds à effet déjà lancés une fois."""
    debut = time.perf_counter()
    lecture = _Lecture(reference, avant, apres, agents, acquis, rejeu, depense, plafond, quarantaine, entames)
    questions = lecture.questions()
    enonces, contre_exemples = _interroger(questions)
    direct = lecture.verifier()
    if INDECIS in enonces.values():
        statut = INDECISE
    elif any((enonces[e] == PROUVE) != direct[e] for e in ENONCES if e != REJEU or direct[ACYCLIQUE]):
        statut = DIVERGENCE  # sur un cycle, « périmé » n'a pas de solution unique : l'énoncé REJEU n'est pas comparé
    else:
        statut = CERTIFIEE if set(enonces.values()) == {PROUVE} else REFUSEE
    smtlib = "\n".join(f"; {e}\n(push 1){texte}(check-sat)(pop 1)" for e, (texte, _) in questions.items())
    engage = sum(n.budget for n in apres.noeuds if n.nom in lecture.rejeu)
    return CertificatCicatrisation(statut, enonces, contre_exemples, avant.empreinte, apres.empreinte,
                                   tuple(n.nom for n in apres.noeuds if n.nom in lecture.rejeu), depense, engage,
                                   plafond, smtlib, 1_000 * (time.perf_counter() - debut))


class ContexteAgent:
    """Ce que reçoit un agent : ses entrées, son budget, ses outils. Rien ne passe plus une fois le nœud clos."""

    def __init__(self, noeud: NoeudAgentEssaim, entrees: dict, outils: Mapping):
        self.noeud, self.entrees, self._outils = noeud, entrees, outils
        self.depense, self.faute, self.issue = 0, None, None
        self.arret, self.fini, self._verrou = threading.Event(), threading.Event(), threading.Lock()
        self.debut = time.perf_counter()

    def _refuser(self, genre: str, detail: str) -> None:
        self.faute = self.faute or (genre, detail)
        raise _Interruption(detail)

    def depenser(self, montant: int) -> None:
        """À appeler avant la dépense : au-delà du budget, elle n'a pas lieu."""
        _exiger(type(montant) is int and montant >= 0, "dépense : entier positif")
        with self._verrou:
            if self.arret.is_set():
                raise _Interruption("nœud abandonné")
            if self.depense + montant > self.noeud.budget:
                self._refuser(BUDGET, f"{self.depense} + {montant} demandés pour un budget de {self.noeud.budget}")
            self.depense += montant

    def outil(self, nom: str, *arguments, **options):
        with self._verrou:
            if self.arret.is_set():
                raise _Interruption("nœud abandonné")
            if nom not in self.noeud.droits:
                self._refuser(CONTRAT, f"outil hors droits : {nom}")
        return self._outils[nom](*arguments, **options)

    def attendre(self, secondes: float) -> None:
        """Attente que le superviseur sait interrompre."""
        if self.arret.wait(secondes):
            raise _Interruption("nœud abandonné")

    def _executer(self, travail: Callable) -> None:
        sortie = erreur = None
        try:
            sortie = travail(self)
        except BaseException as exc:  # noqa: BLE001 : un agent qui appelle sys.exit() est un agent en panne
            erreur = exc
        with self._verrou:
            if not self.arret.is_set():
                self.issue = sortie, erreur, 1_000 * (time.perf_counter() - self.debut)
        self.fini.set()

    def lancer(self, travail: Callable) -> None:
        threading.Thread(target=self._executer, args=(travail,), daemon=True, name=self.noeud.nom).start()

    def clore(self) -> tuple | None:
        """Attend la fin ou l'échéance, puis coupe outils et budget. Rien : le nœud n'a pas répondu à temps."""
        self.fini.wait(max(0.0, self.debut + self.noeud.latence_max_ms / 1_000 - time.perf_counter()))
        with self._verrou:
            self.arret.set()
            return self.issue


@dataclass
class SuiviIncident:
    """Un incident et sa suite. `remedes` : (stratégie, causes, fondement, détail) des mutations adoptées."""

    incident: IncidentEssaim
    remedes: list = field(default_factory=list)
    essais: int = 0
    gueri: bool = False
    duree_ms: float = 0.0
    acquis: frozenset = frozenset()
    depuis: int = 0
    certificat: CertificatCicatrisation | None = None

    @property
    def causes(self) -> tuple:
        return tuple(dict.fromkeys(c for _, causes, *_ in self.remedes for c in causes))


@dataclass
class RapportEssaim:
    statut: str
    sorties: dict
    suivis: list
    certificats: list
    executions: list  # (nœud, agent), dans l'ordre
    depense: int
    duree_ms: float
    topologie: TopologieEssaim

    def conserves(self, suivi: SuiviIncident) -> int:
        """Sorties acquises à la détection et jamais recalculées ensuite."""
        return len(suivi.acquis - {nom for nom, _ in self.executions[suivi.depuis:]})


class SuperviseurEssaimCausal:
    """Exécute un essaim et le répare en vol. `plafond` : ce que la mission peut dépenser, réparations comprises ;
    `remontee=False` : ne soigne que le nœud du symptôme, pour comparaison ; `traceur` : étape 82."""

    def __init__(self, topologie: TopologieEssaim, agents: Iterable, plafond: int, *, outils: Mapping | None = None,
                 fils: int = 4, max_essais: int = 32, remontee: bool = True, traceur=None):
        self.topologie, self.agents = topologie, {a.nom: a for a in agents}
        self.plafond, self.outils, self.fils = plafond, dict(outils or {}), fils
        self.max_essais, self.remontee, self.traceur = max_essais, remontee, traceur
        self._derives, self._verrou = Counter(), threading.Lock()
        _exiger(type(plafond) is int and 0 <= plafond <= MAX_BUDGET, "plafond : entier positif")
        _exiger(type(fils) is int and 1 <= fils <= 32, "fils : de 1 à 32")
        inconnus = {a for n in topologie.noeuds for a in (n.agent, *n.secours)} - set(self.agents)
        _exiger(not inconnus and FUSION not in self.agents, f"agents inconnus : {sorted(inconnus)}")

    def executer(self, mission) -> RapportEssaim:
        """Refuse de partir si la topologie de départ n'est pas certifiée."""
        return _Mission(self, _canonique(mission)).mener()

    def deriver(self, noeud: NoeudAgentEssaim, note: float) -> bool:
        """Somme cumulée des pertes de qualité d'un agent, d'une mission à l'autre."""
        if noeud.qualite_attendue is None:
            return False
        perte = noeud.qualite_attendue - TOLERANCE_NOTE - note
        with self._verrou:
            cumul = min(2 * SEUIL_DERIVE, max(0.0, self._derives[noeud.agent] + perte))
            self._derives[noeud.agent] = cumul
        return cumul > SEUIL_DERIVE and perte > 0


class _Mission:
    """L'état d'une exécution : topologie adoptée, journal des sorties, dépense, quarantaine."""

    def __init__(self, superviseur: SuperviseurEssaimCausal, mission: str):
        self.sup, self.mission, self.base = superviseur, mission, superviseur.topologie
        self.journal, self.quarantaine, self.entames = {}, frozenset(), set()
        self.depense, self.essais, self.executions, self.suivis = 0, 0, [], []
        self.certificats, self.autorises = [], frozenset()

    def _cle(self, noeud: NoeudAgentEssaim, sorties: Mapping) -> str:
        return _sha256(_canonique([noeud.nom, *noeud.structure[:3],
                                   [[d, sorties[d]] for d in noeud.dependances or (MISSION,)]]))

    def acquis(self, topologie: TopologieEssaim) -> dict:
        """Les sorties encore valables pour cette topologie, mission comprise."""
        sorties = {MISSION: self.mission}
        for nom in topologie.ordre:
            noeud = topologie.par_nom[nom]
            if all(d in sorties for d in noeud.dependances):
                connue = self.journal.get(self._cle(noeud, sorties))
                if isinstance(connue, str):
                    sorties[nom] = connue
        return sorties

    def _travail(self, noeud: NoeudAgentEssaim) -> Callable:
        if noeud.agent == FUSION:
            return lambda ctx: noeud.fusionner([ctx.entrees[d] for d in noeud.dependances if "~" in d])
        agent = self.sup.agents[noeud.agent].executer
        if not noeud.part:
            return agent

        def partiel(ctx):
            ctx.entrees = noeud.decouper(ctx.entrees, *noeud.part)
            return agent(ctx)
        return partiel

    def _juger(self, noeud: NoeudAgentEssaim, ctx: ContexteAgent, issue: tuple | None, entrees: dict) -> tuple:
        """(sortie, genre, détail) ; genre vide si tout va bien."""
        if ctx.faute:
            return None, *ctx.faute
        if issue is None or issue[2] > noeud.latence_max_ms:
            return None, LATENCE, f"pas de réponse en {noeud.latence_max_ms} ms"
        if issue[1] is not None:
            return None, CRASH, f"{type(issue[1]).__name__} : {issue[1]}"[:200]
        try:
            texte = _canonique(issue[0])
            sortie = json.loads(texte)
            anomalies = [*map(str, noeud.contrat(entrees, sortie))] if noeud.contrat else []
            note = 1.0 if noeud.evaluer is None or anomalies else noeud.evaluer(entrees, sortie)
        except Exception as exc:  # noqa: BLE001 : une sortie que le contrat ne sait pas lire le viole
            return None, CONTRAT, f"sortie illisible : {type(exc).__name__} {exc}"[:200]
        if anomalies:
            return None, CONTRAT, " ; ".join(anomalies)[:200]
        if not note >= noeud.qualite_min:
            return None, QUALITE, f"note {note:.2f} sous le plancher {noeud.qualite_min:.2f}"
        if self.sup.deriver(noeud, note):
            return None, QUALITE, f"pertes cumulées de l'agent {noeud.agent} au-delà de {SEUIL_DERIVE}"
        return texte, "", ""

    def _vague(self, lot: list, autorises: Iterable) -> None:
        """Lance ensemble, attend tout le monde, puis juge dans l'ordre : même suite de décisions à chaque fois."""
        engage = self.depense + sum(noeud.budget for noeud, *_ in lot)
        hors = [n.nom for n, *_ in lot if n.nom not in autorises]
        _exiger(not hors and engage <= self.sup.plafond, f"lancement hors certificat : {hors or engage}")
        partis = []
        for noeud, entrees, cle in lot:
            if noeud.effet:
                self.entames.add(noeud.racine)
            ctx = ContexteAgent(noeud, json.loads(_canonique(entrees)), self.sup.outils)
            ctx.lancer(self._travail(noeud))
            partis.append((noeud, entrees, cle, ctx))
        for noeud, entrees, cle, ctx in partis:
            issue = ctx.clore()
            constat = time.perf_counter_ns()
            self.depense += ctx.depense
            self.executions.append((noeud.nom, noeud.agent))
            texte, genre, detail = self._juger(noeud, ctx, issue, _sans_parts(entrees))
            self.journal[cle] = texte if not genre else IncidentEssaim(genre, noeud.nom, noeud.agent, detail, cle,
                                                                       constat)

    def derouler(self, topologie: TopologieEssaim, cibles: Iterable, autorises: Iterable) -> list:
        """Mène `cibles` à terme en ne lançant que ce qui n'est pas acquis. Rend les incidents de la vague fautive."""
        cibles = [c for c in cibles if c in topologie.par_nom]
        voulus = {*cibles, *(a for c in cibles for a in topologie.ancetres(c))}
        while True:
            sorties, lot, pannes = self.acquis(topologie), [], []
            for nom in topologie.ordre:
                noeud = topologie.par_nom[nom]
                if nom in sorties or nom not in voulus or any(d not in sorties for d in noeud.dependances):
                    continue
                cle = self._cle(noeud, sorties)
                if cle in self.journal:  # déjà tombé dans ces conditions exactes : inutile de payer deux fois
                    pannes.append(self.journal[cle])
                else:
                    lot.append((noeud, lire_entrees(noeud, sorties), cle))
            if pannes or not lot:
                return pannes
            self._vague(lot[:self.sup.fils], autorises)

    def _certifier(self, apres: TopologieEssaim, acquis: Mapping, quarantaine: Iterable) -> CertificatCicatrisation:
        certificat = certifier_cicatrisation_z3(
            self.sup.topologie, self.base, apres, self.sup.agents, acquis=[n for n in acquis if n != MISSION],
            rejeu=calculer_rejeu(self.base, apres, acquis), depense=self.depense, plafond=self.sup.plafond,
            quarantaine=quarantaine, entames=self.entames)
        self.certificats.append(certificat)
        return certificat

    def _soigner(self, suivi: SuiviIncident, diagnostic: DiagnosticCausal, symptome: IncidentEssaim, acquis: Mapping):
        """Vrai : guéri. Un incident : le mal a changé de forme, on repart de lui. Rien : aucun remède."""
        echecs, noeud = set(), symptome.noeud
        for mutation in muter_topologie_essaim(self.base, diagnostic, symptome, self.sup.agents, self.quarantaine,
                                               acquis):
            certificat = self._certifier(mutation.topologie, acquis, mutation.quarantaine | echecs)
            if not certificat.certifie or self.essais >= self.sup.max_essais:
                continue
            self.essais, suivi.essais = self.essais + 1, suivi.essais + 1
            cause, prouvee = diagnostic.causes[0], diagnostic.fondement == AUDIT
            pannes = self.derouler(mutation.topologie, [cause if prouvee else noeud], certificat.rejeu)
            if not pannes and prouvee and cause in mutation.topologie.par_nom and not _auditer(
                    mutation.topologie.par_nom[cause], self.acquis(mutation.topologie)):
                pannes = [replace(symptome, noeud=cause)]
            nouveau = pannes[0] if pannes else None
            progres = nouveau and nouveau.noeud == noeud and nouveau.genre in (CONTRAT, QUALITE) and (
                symptome.genre not in (CONTRAT, QUALITE))  # il rend enfin quelque chose : sa panne à lui est réglée
            if nouveau and not progres:
                if mutation.strategie == BASCULE:
                    neuf = mutation.topologie.par_nom[cause]
                    echecs.add((neuf.racine, neuf.agent))
                continue
            self.base, self.quarantaine = mutation.topologie, mutation.quarantaine | echecs
            self.autorises, suivi.certificat = certificat.rejeu, certificat
            suivi.remedes.append((mutation.strategie, mutation.cibles, diagnostic.fondement, mutation.detail))
            if nouveau is None and prouvee:
                nouveau = next(iter(self.derouler(self.base, [noeud], self.autorises)), None)
            return nouveau or True
        return None

    def cicatriser(self, incident: IncidentEssaim) -> bool:
        acquis = self.acquis(self.base)
        suivi = SuiviIncident(incident, acquis=frozenset(acquis) - {MISSION}, depuis=len(self.executions))
        self.suivis.append(suivi)
        traceur, symptome, ecartes = self.sup.traceur, incident, set()
        with traceur.span("cicatrisation", "AGENT", {"genre": incident.genre, "noeud": incident.noeud}) if traceur \
                else contextlib.nullcontext() as span:
            while not suivi.gueri:
                acquis = self.acquis(self.base)
                diagnostic = diagnostiquer_cause_racine(self.base, acquis, symptome, ecartes, self.sup.remontee)
                if not diagnostic.causes:
                    break
                issue = self._soigner(suivi, diagnostic, symptome, acquis)
                if isinstance(issue, IncidentEssaim):
                    symptome, ecartes = issue, set()
                elif issue:
                    suivi.gueri = True
                else:
                    ecartes.add((diagnostic.fondement, diagnostic.causes))
            suivi.duree_ms = (time.perf_counter_ns() - incident.detecte_ns) / 1e6
            if span is not None:
                span.attribuer(gueri=suivi.gueri, causes=", ".join(suivi.causes), essais=suivi.essais)
        return suivi.gueri

    def mener(self) -> RapportEssaim:
        debut, noms = time.perf_counter(), [n.nom for n in self.base.noeuds]
        depart = self._certifier(self.base, {}, ())
        _exiger(depart.certifie, f"topologie de départ refusée : {depart.contre_exemples or depart.statut}")
        self.autorises, gueri = depart.rejeu, True
        while gueri and (pannes := self.derouler(self.base, noms, self.autorises)):
            for panne in pannes:
                noeud, acquis = self.base.par_nom.get(panne.noeud), self.acquis(self.base)
                present = noeud and all(d in acquis for d in noeud.dependances)
                if gueri and present and self._cle(noeud, acquis) == panne.cle:  # sinon, déjà réglé
                    gueri = self.cicatriser(panne)
        isoles = any(strategie == ISOLATION for s in self.suivis for strategie, *_ in s.remedes)
        statut = ESCALADE if not gueri else DEGRADE if isoles else CICATRISE if self.suivis else TERMINE
        sorties = {nom: json.loads(texte) for nom, texte in self.acquis(self.base).items() if nom != MISSION}
        return RapportEssaim(statut, sorties, self.suivis, self.certificats, self.executions, self.depense,
                             1_000 * (time.perf_counter() - debut), self.base)


def agent_vulkan(nom: str, rediger: Callable, lire: Callable, *, droits: Iterable = (), max_tokens: int = 256,
                 url: str = "http://127.0.0.1:8080", delai_s: float = 60.0) -> AgentEssaim:
    """Agent de secours sur llama-server local, sans coût. `rediger(entrées)` : l'invite ; `lire(texte)` : sortie."""
    from outils import generation_contrainte_gbnf as gbnf
    adresse = gbnf.url_serveur_local(url)

    def executer(ctx: ContexteAgent):
        corps = {"messages": [{"role": "user", "content": rediger(ctx.entrees)}], "temperature": 0, "seed": 86,
                 "max_tokens": max_tokens}
        reponse = gbnf.transport_http_local("POST", f"{adresse.rstrip('/')}/v1/chat/completions", corps, delai_s)
        return lire(reponse["choices"][0]["message"]["content"])
    return AgentEssaim(nom, executer, frozenset(droits), local=True)


# --- Essaim d'exemple : douze nœuds qui calculent pour de bon, sans modèle de langue -------------------------------

REGIONS, POSTES, MOIS = ("nord", "sud", "est", "ouest"), ("achats", "salaires", "loyers"), 6
LIGNES, TARIF = 90, 1_000


def mission_exemple(graine: int = 86) -> dict:
    """Un registre de ventes et de coûts, et le relevé d'une seconde source pour le rapprocher."""
    alea = random.Random(graine)  # nosec B311
    lignes = [[i % MOIS, *(("vente", alea.choice(REGIONS)) if i % 3 else ("cout", alea.choice(POSTES))),
               0 if i % 17 == 16 else alea.randrange(100, 10_000)] for i in range(LIGNES)]
    return {"lignes": lignes, "releve": {nature: sum(x[3] for x in lignes if x[1] == nature)
                                         for nature in ("vente", "cout")}}


def _ventiler(lignes: list, nature: str) -> dict:
    parts = Counter()
    for _, genre, poste, montant in lignes:
        if genre == nature:
            parts[poste] += montant
    return {"detail": dict(parts), "total": sum(parts.values())}


def _mensuel(lignes: list) -> dict:
    return {"mois": {str(m): sum(x[3] for x in lignes if x[0] == m and x[1] == "vente") for m in range(MOIS)}}


TRAVAUX = {
    "collecte": lambda e, ctx: {"lignes": ctx.outil("lire_registre", e[MISSION])},
    "releve": lambda e, ctx: ctx.outil("lire_releve", e[MISSION]),
    "nettoyage": lambda e, _: {"lignes": [x for x in e["collecte"]["lignes"] if x[3] > 0]},
    "ventes": lambda e, _: _ventiler(e["nettoyage"]["lignes"], "vente"),
    "couts": lambda e, _: _ventiler(e["nettoyage"]["lignes"], "cout"),
    "tendance": lambda e, _: _mensuel(e["nettoyage"]["lignes"]),
    "rapprochement": lambda e, _: {"ventes": e["ventes"]["total"], "couts": e["couts"]["total"],
                                   "ecarts": [e["ventes"]["total"] - e["releve"]["vente"],
                                              e["couts"]["total"] - e["releve"]["cout"]]},
    "marge": lambda e, _: {"marge": e["ventes"]["total"] - e["couts"]["total"]},
    "alertes": lambda e, _: {"alertes": [f"{r} sous la moyenne" for r, v in sorted(e["ventes"]["detail"].items())
                                         if v * len(e["ventes"]["detail"]) < e["ventes"]["total"]]},
    "juge": lambda e, _: {"motifs": [f"marge {e['marge']['marge']}", f"ventes {e['rapprochement']['ventes']}",
                                     f"couts {e['rapprochement']['couts']}"],
                          "ecarts": [e["marge"]["marge"] - e["rapprochement"]["ventes"] + e["rapprochement"]["couts"],
                                     sum(e["tendance"]["mois"].values()) - e["rapprochement"]["ventes"]]},
    "rapport": lambda e, _: {"sections": [*e["juge"]["motifs"], *e.get("alertes", {}).get("alertes", []), "fin"],
                             "marge": e["marge"]["marge"]},
    "publication": lambda e, ctx: {"recu": ctx.outil("publier", e["rapport"])},
}
_CHAMPS = {"collecte": {"lignes": list}, "releve": {"vente": int, "cout": int}, "nettoyage": {"lignes": list},
           "ventes": {"detail": dict, "total": int}, "couts": {"detail": dict, "total": int},
           "tendance": {"mois": dict}, "rapprochement": {"ventes": int, "couts": int, "ecarts": list},
           "marge": {"marge": int}, "alertes": {"alertes": list}, "juge": {"motifs": list, "ecarts": list},
           "rapport": {"sections": list, "marge": int}, "publication": {"recu": str}}
_NOTES = {"nettoyage": lambda e, s: len(s["lignes"]) / max(1, sum(x[3] > 0 for x in e["collecte"]["lignes"])),
          "tendance": lambda _, s: len(s["mois"]) / MOIS, "juge": lambda _, s: len(s["motifs"]) / 3,
          "rapport": lambda e, s: len(s["sections"]) / len(TRAVAUX["rapport"](e, None)["sections"])}


def _contrat(nom: str) -> Callable:
    """Champs et types attendus, total égal à la somme du détail, écarts nuls."""
    def juger(_entrees: dict, sortie: dict) -> list:
        fautes = [f"champ {c}" for c, genre in _CHAMPS[nom].items() if type(sortie.get(c)) is not genre]
        if not fautes and "detail" in sortie and sum(sortie["detail"].values()) != sortie["total"]:
            fautes.append("total différent du détail")
        return fautes or ([f"écarts {sortie['ecarts']}"] if any(sortie.get("ecarts", ())) else [])
    return juger


def _recalculer(nom: str) -> Callable:
    return lambda e, s: [] if s == TRAVAUX[nom](e, None) else [f"{nom} : le recalcul diffère"]


def _fusionner(sorties: list) -> dict:
    detail = sum((Counter(s["detail"]) for s in sorties), Counter())
    return {"detail": dict(detail), "total": sum(s["total"] for s in sorties)}


def essaim_exemple(latence_max_ms: int = 150) -> tuple:
    """(topologie, agents, outils). Trois nœuds sur douze ont un audit ; `alertes` est facultatif ; `publication`
    agit sur l'extérieur."""
    liens = {"collecte": (), "releve": (), "nettoyage": ("collecte",), "ventes": ("nettoyage",),
             "couts": ("nettoyage",), "tendance": ("nettoyage",), "rapprochement": ("ventes", "couts", "releve"),
             "marge": ("ventes", "couts"), "alertes": ("ventes",), "juge": ("marge", "rapprochement", "tendance"),
             "rapport": ("juge", "marge", "alertes"), "publication": ("rapport",)}
    droits = {"collecte": {"lire_registre"}, "releve": {"lire_releve"}, "publication": {"publier"}}
    roles = {"collecteur": ("collecte", "releve"), "analyste": ("nettoyage", "ventes", "couts", "tendance"),
             "controleur": ("rapprochement", "marge", "juge"), "redacteur": ("alertes", "rapport", "publication")}
    noeuds = [NoeudAgentEssaim(
        nom, next(r for r, noms in roles.items() if nom in noms), liens[nom], frozenset(droits.get(nom, ())),
        budget=2 * TARIF, latence_max_ms=latence_max_ms if nom != "publication" else 10_000,
        secours=("secours-distant", "secours-vulkan"), facultatif=nom == "alertes", effet=nom == "publication",
        contrat=_contrat(nom), audit=_recalculer(nom) if nom in ("nettoyage", "ventes", "couts") else None,
        evaluer=_NOTES.get(nom), qualite_min=0.9 if nom in _NOTES else 0.0,
        decouper=(lambda e, i, k: {"nettoyage": {"lignes": e["nettoyage"]["lignes"][i::k]}})
        if nom in ("ventes", "couts") else None, fusionner=_fusionner if nom in ("ventes", "couts") else None)
        for nom in liens]

    def agent(nom: str, tarif: int, detenus: Iterable) -> AgentEssaim:
        def executer(ctx: ContexteAgent) -> dict:
            ctx.depenser(tarif // (ctx.noeud.part or (0, 1))[1])
            return TRAVAUX[ctx.noeud.racine](ctx.entrees, ctx)
        return AgentEssaim(nom, executer, frozenset(detenus), local=not tarif)

    tous = set().union(*droits.values())
    agents = [agent(r, TARIF, set().union(*(droits.get(n, set()) for n in noms))) for r, noms in roles.items()]
    agents += [agent("secours-distant", TARIF, tous), agent("secours-vulkan", 0, tous)]
    outils = {"lire_registre": lambda m: m["lignes"], "lire_releve": lambda m: m["releve"],
              "publier": lambda rapport: _sha256(_canonique(rapport))[:16]}
    return TopologieEssaim(tuple(noeuds)), agents, outils


# --- Campagne de pannes --------------------------------------------------------------------------------------------

FAMILLES = (*GENRES, "CORRUPTION_SILENCIEUSE", "DEUX_PANNES", "FACULTATIF_PERDU")
CORRUPTIBLES = ("collecte", "releve", "nettoyage", "ventes", "couts", "tendance", "marge")
CORRUPTION, PERMUTATION = "CORRUPTION", "PERMUTATION"


@dataclass(frozen=True)
class PanneEssaim:
    """`agents` : combien des trois agents du nœud sont en panne, le principal d'abord."""

    genre: str
    noeud: str
    agents: int = 1
    forme: int = 0
    ampleur: int = 777


def _corrompre(nom: str, sortie: dict, ampleur: int) -> dict:
    """Fausse un montant sans qu'aucun champ ne manque : le contrat du nœud reste satisfait."""
    if nom in ("collecte", "nettoyage"):
        ligne = next(x for x in sortie["lignes"] if x[3] > 0)
        ligne[3] += ampleur
    elif nom in ("ventes", "couts"):
        sortie["detail"][min(sortie["detail"])] += ampleur
        sortie["total"] += ampleur
    else:
        cible = sortie["mois"] if nom == "tendance" else sortie
        cible[min(cible)] += ampleur
    return sortie


def _saboter(ctx: ContexteAgent, panne: PanneEssaim, normal: Callable) -> dict:
    if panne.genre == CRASH:
        raise ConnectionError("outil injoignable")
    if panne.genre == LATENCE:  # bloqué, ou lent en proportion des lignes à lire
        lignes = ctx.entrees.get("nettoyage", {}).get("lignes") if panne.forme else None
        ctx.attendre(1.5 * ctx.noeud.latence_max_ms / 1_000 * len(lignes) / LIGNES if lignes else 3_600)
    if panne.genre == BUDGET:  # une rallonge suffit, ou aucune ne suffirait
        ctx.depenser(3 * TARIF)
        while not panne.forme:
            ctx.depenser(TARIF)
    if panne.genre == CONTRAT and panne.forme == 2:
        ctx.outil("supprimer_registre")
    sortie = normal(ctx)
    if panne.genre == CONTRAT:
        champ = min(sortie)
        return {**sortie, champ: None} if panne.forme else {c: v for c, v in sortie.items() if c != champ}
    if panne.genre == QUALITE:
        return {c: v[:len(v) // 2] if isinstance(v, list) and c != "ecarts" else
                dict(list(v.items())[:len(v) // 2]) if isinstance(v, dict) else v for c, v in sortie.items()}
    if panne.genre == PERMUTATION:
        detail, (a, b) = sortie["detail"], sorted(sortie["detail"])[:2]
        detail[a], detail[b] = detail[b], detail[a]
    return _corrompre(ctx.noeud.racine, sortie, panne.ampleur) if panne.genre == CORRUPTION else sortie


def injecter(topologie: TopologieEssaim, agents: Iterable, pannes: Iterable) -> list:
    """Les mêmes agents, en panne sur les nœuds visés."""
    visees = {}
    for panne in pannes:
        noeud = topologie.par_nom[panne.noeud]
        for nom in (noeud.agent, *noeud.secours)[:panne.agents]:
            visees[nom, panne.noeud] = panne

    def envelopper(agent: AgentEssaim) -> AgentEssaim:
        def executer(ctx: ContexteAgent) -> dict:
            panne = visees.get((agent.nom, ctx.noeud.racine))
            return _saboter(ctx, panne, agent.executer) if panne else agent.executer(ctx)
        return replace(agent, executer=executer)
    return [envelopper(a) for a in agents]


def tirer_pannes(famille: str, alea: random.Random) -> tuple:
    noms = [n for n in TRAVAUX if n != "publication"]
    if famille == "FACULTATIF_PERDU":
        return (PanneEssaim(alea.choice((CRASH, CONTRAT)), "alertes", 3),)
    if famille == "DEUX_PANNES":
        deux = alea.sample(noms, 2)
        genres = [alea.choice((CRASH, BUDGET, CONTRAT, *((CORRUPTION,) if n in CORRUPTIBLES else ()))) for n in deux]
        return tuple(PanneEssaim(g, n, 1, alea.randrange(2), alea.randrange(1, 5_000))
                     for g, n in zip(genres, deux, strict=True))
    if famille == "CORRUPTION_SILENCIEUSE":
        return (PanneEssaim(CORRUPTION, alea.choice(CORRUPTIBLES), 1 + (alea.random() < 0.3), 0,
                            alea.randrange(1, 5_000)),)
    cibles = tuple(_NOTES) if famille == QUALITE else noms
    formes = 3 if famille == CONTRAT else 2
    return (PanneEssaim(famille, alea.choice(cibles), 1 + (alea.random() < 0.3), alea.randrange(formes)),)


def _reference(mission: dict, sans_alertes: bool = False) -> dict:
    topologie, agents, outils = essaim_exemple(10_000)
    topologie = topologie.modifier(retirer=["alertes"]) if sans_alertes else topologie
    return SuperviseurEssaimCausal(topologie, agents, 10**9, outils=outils).executer(mission).sorties["publication"]


def eprouver(pannes: Iterable, graine: int, *, plafond: int = 100 * TARIF, latence_max_ms: int = 150,
             remontee: bool = True) -> dict:
    """Une mission en panne, jugée sur ce qu'elle publie : la même chose que sans panne, ou rien."""
    pannes, mission = tuple(pannes), mission_exemple(graine)
    topologie, agents, outils = essaim_exemple(latence_max_ms)
    rapport = SuperviseurEssaimCausal(topologie, injecter(topologie, agents, pannes), plafond, outils=outils,
                                      remontee=remontee).executer(mission)
    publie = rapport.sorties.get("publication")
    juste = publie is not None and publie == _reference(mission, rapport.statut == DEGRADE)
    trouvees = {c for s in rapport.suivis for c in s.causes}
    return {"statut": rapport.statut, "juste": juste, "publie_faux": publie is not None and not juste,
            "detecte": bool(rapport.suivis), "causes_exactes": trouvees == {p.noeud for p in pannes},
            "durees_ms": [s.duree_ms for s in rapport.suivis if s.gueri],
            "strategies": [r[0] for s in rapport.suivis for r in s.remedes], "rapport": rapport,
            "conserves": sum(map(rapport.conserves, rapport.suivis)),
            "acquis": sum(len(s.acquis) for s in rapport.suivis)}


def _resumer(essais: list) -> dict:
    durees = sorted(d for e in essais for d in e["durees_ms"])
    return {"missions": len(essais), "detectees": sum(e["detecte"] for e in essais),
            "gueries": sum(e["detecte"] and e["juste"] for e in essais),
            "degradees": sum(e["statut"] == DEGRADE and e["juste"] for e in essais),
            "escalades": sum(e["statut"] == ESCALADE for e in essais),
            "publies_faux": sum(e["publie_faux"] for e in essais),
            "causes_exactes": sum(e["causes_exactes"] for e in essais),
            "conserves_pct": round(100 * sum(e["conserves"] for e in essais)
                                   / max(1, sum(e["acquis"] for e in essais)), 1),
            "moyenne_ms": round(statistics.fmean(durees), 2) if durees else None,
            "p50_ms": round(statistics.median(durees), 2) if durees else None,
            "p95_ms": round(durees[int(0.95 * (len(durees) - 1))], 2) if durees else None}


def lancer_campagne(par_famille: int = 40, graine: int = 86, latence_max_ms: int = 150) -> dict:
    """Pannes tirées au hasard, chacune avec au moins une issue possible ; à part, celles où il faut renoncer, et
    l'angle mort."""
    alea, familles, tous, strategies = random.Random(graine), {}, [], Counter()  # nosec B311
    tirages = {f: [(tirer_pannes(f, alea), alea.randrange(10**6)) for _ in range(par_famille)] for f in FAMILLES}
    preuves, exemple = [], None
    for famille, tires in tirages.items():
        essais = [eprouver(p, g, latence_max_ms=latence_max_ms) for p, g in tires]
        familles[famille] = _resumer(essais)
        for essai in essais:
            strategies.update(essai["strategies"])
            rapport = essai.pop("rapport")
            preuves += [c.duree_ms for c in rapport.certificats]
            if famille == "CORRUPTION_SILENCIEUSE" and exemple is None and rapport.suivis[0].gueri:
                exemple = rapport.suivis[0]
        tous += essais
    renoncer = [PanneEssaim(CRASH, "marge", 3), PanneEssaim(BUDGET, "juge", 3), PanneEssaim(CRASH, "publication")]
    sans_remede = [eprouver([p], alea.randrange(10**6), latence_max_ms=latence_max_ms)
                   for p in renoncer for _ in range(max(1, par_famille // 8))]
    invisibles = [eprouver([PanneEssaim(PERMUTATION, "ventes")], alea.randrange(10**6), latence_max_ms=latence_max_ms)
                  for _ in range(max(1, par_famille // 4))]
    temoin = [eprouver(p, g, remontee=False, latence_max_ms=latence_max_ms)
              for p, g in tirages["CORRUPTION_SILENCIEUSE"]]
    return {"version": VERSION, "graine": graine, "familles": familles, "total": _resumer(tous),
            "strategies": dict(strategies), "sans_remede": _resumer(sans_remede), "angle_mort": _resumer(invisibles),
            "temoin_sans_remontee": _resumer(temoin), "preuve_p50_ms": round(statistics.median(preuves), 2),
            "exemple": exemple}


def _dire_exemple(suivi: SuiviIncident) -> dict:
    certificat = suivi.certificat
    return {"symptome": f"{suivi.incident.noeud} : {suivi.incident.genre} ({suivi.incident.detail})",
            "causes": suivi.causes, "remedes": [f"{s} ({f}) {d}" for s, _, f, d in suivi.remedes],
            "certificat": {"statut": certificat.statut, "enonces": certificat.enonces, "rejeu": certificat.rejeu,
                           "depense": certificat.depense, "engage": certificat.engage, "plafond": certificat.plafond,
                           "empreinte": certificat.empreinte}}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(prog="python -m src.cicatrisation_essaim_causal",
                                        description="Essaim multi-agents réparé en vol, prouvé par Z3 (v1.75)")
    analyseur.add_argument("--pannes", type=int, default=40, help="missions par famille de pannes")
    analyseur.add_argument("--graine", type=int, default=86)
    analyseur.add_argument("--json", action="store_true")
    options = analyseur.parse_args(arguments)
    if not 1 <= options.pannes <= 1_000:
        analyseur.error("--pannes : de 1 à 1 000")
    sys.stdout.reconfigure(encoding="utf-8")
    r = lancer_campagne(options.pannes, options.graine)
    r["exemple"] = _dire_exemple(r["exemple"]) if r["exemple"] else None
    total, renonce = r["total"], r["sans_remede"]
    r["taux_guerison_pct"] = round(100 * total["gueries"] / total["missions"], 1)
    reussi = (r["taux_guerison_pct"] > 95 and not total["publies_faux"] and not renonce["publies_faux"]
              and renonce["escalades"] == renonce["missions"])
    if options.json:
        print(json.dumps({**r, "reussi": reussi}, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    print(f"{'Famille de pannes':<24}{'guéries':>10}{'cause exacte':>14}{'conservé':>10}{'P50 ms':>9}{'P95 ms':>9}")
    for nom, f in [*r["familles"].items(), ("TOTAL", total)]:
        print(f"{nom:<24}{f['gueries']:>6}/{f['missions']:<3}{f['causes_exactes']:>10}/{f['missions']:<3}"
              f"{f['conserves_pct']:>8} %{f['p50_ms'] or 0:>9}{f['p95_ms'] or 0:>9}")
    print(f"\nGuérison en vol : {r['taux_guerison_pct']} %, dont {total['degradees']} en mode dégradé (nœud "
          f"facultatif isolé). Résultats faux publiés : {total['publies_faux']}")
    print(f"Temps moyen de cicatrisation : {total['moyenne_ms']} ms ; preuve Z3 : {r['preuve_p50_ms']} ms en médiane")
    print("Stratégies adoptées : " + ", ".join(f"{s} {n}" for s, n in sorted(r["strategies"].items())))
    print(f"Sans remontée causale, mêmes corruptions : {r['temoin_sans_remontee']['gueries']} guéries sur "
          f"{r['temoin_sans_remontee']['missions']}")
    print(f"Pannes sans remède : {renonce['escalades']} escalades sur {renonce['missions']}, rien de faux publié")
    print(f"Angle mort (montants permutés, qu'aucun contrôle ne voit) : {r['angle_mort']['publies_faux']} résultats "
          f"faux publiés sur {r['angle_mort']['missions']}")
    if r["exemple"]:
        print("\nUne cicatrisation : " + r["exemple"]["symptome"])
        for remede in r["exemple"]["remedes"]:
            print(f"   {remede}")
        c = r["exemple"]["certificat"]
        print(f"   {c['statut']} : " + ", ".join(f"{n} {v}" for n, v in c["enonces"].items()))
        print(f"   rejeu : {', '.join(c['rejeu'])}\n   dépensé {c['depense']} + engagé {c['engage']} <= plafond "
              f"{c['plafond']} ; empreinte {c['empreinte'][:16]}")
    print("Tout est conforme." if reussi else "ÉCHEC : au moins un résultat n'est pas celui attendu.")
    return 0 if reussi else 1


if __name__ == "__main__":
    raise SystemExit(main())
