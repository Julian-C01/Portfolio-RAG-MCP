"""Planificateur hiérarchique HTN et recherche Monte-Carlo, plan prouvé par Z3 avant exécution (v1.73, étape 84).

Un agent qui choisit chaque fois l'étape la moins chère peut détruire en route ce dont il aura besoin à la fin, et s'en
apercevoir une fois la production modifiée. Ici, le plan est cherché en entier, puis prouvé, avant la première action.

1. Décomposition (`MethodesHTN`). Une tâche composée se réalise par l'une de ses méthodes ; une méthode donne des
   sous-tâches, en suite ou en ordre partiel. Une `TacheAtomique` porte préconditions, postconditions, faits qu'elle
   détruit, coût, latence et niveau de risque. `decomposer` rend l'arbre des possibles, `GraphePlan.arbre` l'arbre
   retenu.
2. Recherche (`PlanificateurMCTSZ3`). Un nœud est un état : faits vrais et tâches restantes. Sélection UCB1,
   expansion, simulation tirée d'une graine, rétropropagation. Un sous-arbre entièrement vu est fermé, un état déjà
   atteint à meilleur prix aussi, de même qu'une branche dont la borne ne bat plus le meilleur plan. Quand la racine
   se ferme, tout a été vu ou écarté à bon droit : le plan est optimal (`optimal`), ou il n'en existe aucun. Un arrêt
   anticipé (seuil de confiance, plafond FinOps approché, itérations) ne donne pas cette garantie, et le dit.
3. Graphe (`GraphePlan`). Du plan trouvé, on ne garde que les ordres nécessaires : ceux des méthodes (`ORDRE`), celui
   qui va d'un producteur à son consommateur (`CAUSE`), celui qui tient un destructeur à l'écart (`MENACE`).
4. Preuve (`certifier_plan_z3`). Z3 cherche un contre-exemple à quatre énoncés, sur TOUS les ordres d'exécution que le
   graphe permet, pas seulement celui de la recherche :
   - ORDRE_SANS_CYCLE : un ordre des étapes existe ;
   - PRECONDITIONS_TENUES : aucun ordre permis ne lance une étape sans ses faits, ni ne finit sans le but ;
   - PLAFONDS_TENUS : tant qu'aucune étape ne dépasse son estimation, coût (recherche comprise) et latence tiennent,
     même en exécutant les étapes une par une ;
   - AUCUNE_IMPASSE : aucun état atteignable où il reste à faire et où rien ne peut partir.
   Un second vérificateur, sans solveur, refait les quatre calculs. Un désaccord (`DIVERGENCE`) refuse le plan.
5. Certificat. SHA-256 du plan, des énoncés et du texte SMT-LIB. `verifier_certificat` recalcule l'empreinte, refait
   la preuve et, si on lui donne le domaine, rejoue chaque décision.

Sans z3-solver, la recherche marche et le second vérificateur juge seul : le statut est PLAN_VERIFIE_SANS_Z3, jamais
« certifié ».

Limites.
- La preuve porte sur le modèle : une postcondition fausse ou un coût sous-estimé donne un plan prouvé et faux.
- La confiance est le produit des probabilités de réussite par niveau de risque (`ECHECS`), des conventions et non des
  mesures. Elle n'entre pas dans la preuve.
- « Optimal » s'entend pour les poids donnés, et dans les bornes de profondeur et de longueur.
- Sur un petit domaine, une recherche exhaustive ferait aussi bien ; Monte-Carlo sert quand elle ne finit pas.
- L'empreinte SHA-256 dit que rien n'a changé, pas qui a émis le certificat.

Commande : `python -m src.planificateur_mcts_z3` (`--graine`, `--repetitions`, `--json`, `--mermaid`)."""

from __future__ import annotations

import argparse
import contextlib
import functools
import json
import math
import random
import re
import statistics
import sys
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct du fichier
    sys.path.insert(0, str(RACINE_PROJET))

from src import graphe_agent_reflexif as ga
from src import taureau_checkpoints_durables as tc
from src.contrats_invariants import contrat_entree_sortie

VERSION, SCHEMA = "1.73", "usine-gnj/planificateur-mcts-z3/1"
MODES = ("planifier", "decomposer", "verifier", "exemple")
ECHECS = {"FAIBLE": 0.01, "MODERE": 0.05, "ELEVE": 0.15, "CRITIQUE": 0.35}  # probabilité d'échec, par convention
_RISQUES = {nom: round(-math.log1p(-p) * 1e6) for nom, p in ECHECS.items()}  # additif : entiers, donc sans arrondi
LIENS = ORDRE, CAUSE, MENACE = "ORDRE", "CAUSE", "MENACE"
ENONCES = SANS_CYCLE, PRECONDITIONS, PLAFONDS, SANS_IMPASSE = (
    "ORDRE_SANS_CYCLE", "PRECONDITIONS_TENUES", "PLAFONDS_TENUS", "AUCUNE_IMPASSE")
VERDICTS = PROUVE, REFUTE, INDECIS, DIVERGENCE = "PROUVE", "REFUTE", "INDECIS", "DIVERGENCE"
STATUTS = CERTIFIE, SANS_Z3, REFUSE, IMPOSSIBLE, NON_TROUVE = (
    "PLAN_CERTIFIE_Z3", "PLAN_VERIFIE_SANS_Z3", "PLAN_REFUSE", "AUCUN_PLAN_POSSIBLE", "AUCUN_PLAN_TROUVE")
ARRETS = EPUISE, CONFIANCE, APPROCHE, ITERATIONS = (
    "ESPACE_EPUISE", "SEUIL_CONFIANCE", "PLAFOND_APPROCHE", "ITERATIONS_EPUISEES")
PLAN, IMPASSE, HORS_PLAFOND, TRONQUE = "PLAN", "IMPASSE", "HORS_PLAFOND", "TRONQUE"
MAX_ETAPES, MAX_PROFONDEUR, MAX_NOEUDS, MAX_DOMAINE, MAX_VALEUR = 64, 24, 5_000, 256, 10**9
MAX_ITERATIONS, MAX_ETATS, DELAI_Z3_MS = 20_000, 20_000, 5_000
_RE_NOM = re.compile(r"\w[\w.:\-]{0,63}")
_ATELIER = threading.local()  # un contexte Z3 par fil : en créer un coûte 3 ms


class ErreurPlan(ga.ErreurGraphe):
    """Domaine, problème ou certificat mal formé."""


def _exiger(condition, detail: str) -> None:
    if not condition:
        raise ErreurPlan(detail)


def _entier(valeur, quoi: str, maximum: int = MAX_VALEUR, minimum: int = 0) -> int:
    _exiger(type(valeur) is int and minimum <= valeur <= maximum, f"{quoi} : entier de {minimum} à {maximum} attendu")
    return valeur


def _noms(brut, quoi: str, trier: bool = True) -> tuple:
    """Des noms, triés et sans doublon (des faits), ou dans l'ordre reçu (des sous-tâches)."""
    _exiger(isinstance(brut, (list, tuple, set, frozenset)) and len(brut) <= MAX_DOMAINE, f"{quoi} : liste attendue")
    _exiger(all(type(nom) is str and _RE_NOM.fullmatch(nom) for nom in brut),
            f"{quoi} : noms de 64 caractères au plus (lettres, chiffres, « _ . : - »)")
    return tuple(sorted(set(brut))) if trier else tuple(brut)


def _lire(classe, brut, quoi: str):
    """Une dataclass depuis un objet JSON ; un champ inconnu ou manquant est refusé."""
    try:
        return classe(**ga._objet(brut, classe.__dataclass_fields__, quoi))
    except TypeError as exc:
        raise ErreurPlan(f"{quoi} : champ manquant ou de type inattendu ({str(exc)[:120]})") from None


def confiance(risque: int) -> float:
    return round(math.exp(-risque / 1e6), 6)


# ------------------------------------------------------------------------------------------------------------ domaine
@dataclass(frozen=True)
class TacheAtomique:
    """Une action : faits exigés, faits rendus vrais, faits détruits. Un fait détruit et rendu vrai reste vrai."""

    nom: str
    preconditions: tuple = ()
    postconditions: tuple = ()
    retire: tuple = ()
    cout: int = 0
    latence_ms: int = 0
    risque: str = "FAIBLE"

    def __post_init__(self):
        poser = functools.partial(object.__setattr__, self)
        _noms([self.nom], "tâche")
        for champ in ("preconditions", "postconditions", "retire"):
            poser(champ, _noms(getattr(self, champ), f"{champ} de {self.nom}"))
        poser("retire", tuple(fait for fait in self.retire if fait not in self.postconditions))
        _entier(self.cout, f"coût de {self.nom}")
        _entier(self.latence_ms, f"latence de {self.nom}")
        _exiger(self.risque in ECHECS, f"risque de {self.nom} : {', '.join(ECHECS)} attendu")

    @property
    def mesures(self) -> tuple:
        return self.cout, self.latence_ms, _RISQUES[self.risque]


@dataclass(frozen=True)
class MethodeHTN:
    """Une façon de réaliser `tache`. `ordre` : paires (avant, après) de rangs ; None, les sous-tâches se suivent."""

    nom: str
    tache: str
    sous_taches: tuple = ()
    preconditions: tuple = ()
    ordre: tuple | None = None

    def __post_init__(self):
        poser = functools.partial(object.__setattr__, self)
        _noms([self.nom, self.tache], "méthode")
        poser("sous_taches", _noms(self.sous_taches, f"sous-tâches de {self.nom}", trier=False))
        poser("preconditions", _noms(self.preconditions, f"préconditions de {self.nom}"))
        n = len(self.sous_taches)
        paires = [(i, i + 1) for i in range(n - 1)] if self.ordre is None else self.ordre
        _exiger(isinstance(paires, (list, tuple)) and all(
            isinstance(p, (list, tuple)) and len(p) == 2 and all(type(i) is int and 0 <= i < n for i in p)
            for p in paires), f"ordre de {self.nom} : paires de rangs de sous-tâches attendues")
        poser("ordre", tuple(sorted({tuple(p) for p in paires})))
        _exiger(_trier(n, self.ordre)[0] is not None, f"ordre de {self.nom} : cycle entre sous-tâches")

    @functools.cached_property
    def structure(self) -> tuple:
        """(prédécesseurs de chaque sous-tâche, rangs sans successeur)."""
        avant = [tuple(i for i, j in self.ordre if j == k) for k in range(len(self.sous_taches))]
        return avant, tuple(k for k in range(len(avant)) if all(i != k for i, _ in self.ordre))


def _trier(n: int, paires: Iterable) -> tuple:
    """(ordre topologique, rien) ou (None, un cycle)."""
    avant, suivants = [set() for _ in range(n)], [set() for _ in range(n)]
    for i, j in paires:
        avant[j].add(i)
        suivants[i].add(j)
    reste, ordre = [len(a) for a in avant], []
    prets = [i for i in range(n) if not reste[i]]
    while prets:
        ordre.append(i := prets.pop())
        for j in suivants[i]:
            reste[j] -= 1
            if not reste[j]:
                prets.append(j)
    if len(ordre) == n:
        return ordre, ()
    i, vus = next(i for i in range(n) if reste[i]), []
    while i not in vus:  # chaque étape restante a un prédécesseur restant : remonter finit par boucler
        vus.append(i)
        i = min(k for k in avant[i] if reste[k])
    return None, tuple(reversed(vus[vus.index(i):]))


class MethodesHTN:
    """Le domaine : tâches atomiques et méthodes. Immuable ; `empreinte` l'identifie dans les certificats."""

    def __init__(self, taches: Iterable, methodes: Iterable = ()):
        taches, methodes = tuple(taches), tuple(methodes)
        _exiger(max(len(taches), len(methodes)) <= MAX_DOMAINE, f"{MAX_DOMAINE} tâches et {MAX_DOMAINE} méthodes au plus")
        self.taches, self.methodes = {t.nom: t for t in taches}, defaultdict(list)
        for methode in methodes:
            self.methodes[methode.tache].append(methode)
        self.methodes = {nom: tuple(liste) for nom, liste in self.methodes.items()}
        _exiger(len(self.taches) == len(taches), "deux tâches atomiques de même nom")
        _exiger(len({(m.tache, m.nom) for m in methodes}) == len(methodes), "deux méthodes de même nom pour une tâche")
        _exiger(not (mixtes := set(self.taches) & set(self.methodes)), f"à la fois atomique et composée : {mixtes}")
        connues = {*self.taches, *self.methodes}
        _exiger(not (vides := {s for m in methodes for s in m.sous_taches} - connues),
                f"sous-tâche inconnue : {', '.join(sorted(vides))}")

    @classmethod
    def lire(cls, brut) -> MethodesHTN:
        brut = ga._objet(brut, ("taches", "methodes"), "domaine")
        listes = [brut.get(nom, []) for nom in ("taches", "methodes")]
        _exiger(all(isinstance(liste, list) for liste in listes), "domaine : listes `taches` et `methodes` attendues")
        return cls([_lire(TacheAtomique, t, "tâche") for t in listes[0]],
                   [_lire(MethodeHTN, m, "méthode") for m in listes[1]])

    def vers_dict(self) -> dict:
        return {"taches": [asdict(self.taches[nom]) for nom in sorted(self.taches)],
                "methodes": [asdict(m) for nom in sorted(self.methodes) for m in self.methodes[nom]]}

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(tc._canonique(self.vers_dict()))

    @functools.cached_property
    def minima(self) -> dict:
        """Par tâche, le moins qu'elle puisse coûter (coût, latence, risque), préconditions oubliées : une borne sûre.
        Absente : aucune décomposition ne finit."""
        bas = {nom: tache.mesures for nom, tache in self.taches.items()}
        change = True
        while change:
            change = False
            for nom, methodes in self.methodes.items():
                sommes = [tuple(map(sum, zip((0, 0, 0), *(bas[s] for s in m.sous_taches), strict=True)))
                          for m in methodes if all(s in bas for s in m.sous_taches)]
                neuf = tuple(map(min, zip(*sommes, strict=True))) if sommes else None
                if neuf and neuf != bas.get(nom):
                    bas[nom], change = neuf, True
        return bas

    def decomposer(self, objectif: str) -> dict:
        """L'arbre des possibles : une tâche composée porte ses méthodes, une méthode ses sous-tâches. Une tâche déjà
        ouverte plus haut est marquée `recursive` et non redéployée."""
        _exiger(objectif in self.taches or objectif in self.methodes, f"tâche inconnue : {objectif}")
        noeuds = 0

        def ouvrir(nom: str, ancetres: tuple) -> dict:
            nonlocal noeuds
            noeuds += 1
            _exiger(noeuds <= MAX_NOEUDS, f"arbre de plus de {MAX_NOEUDS} nœuds")
            if nom in self.taches:
                return {"genre": "ATOMIQUE", **asdict(self.taches[nom])}
            bas = self.minima.get(nom)
            rendu = {"genre": "COMPOSEE", "nom": nom, "realisable": bas is not None,
                     "cout_min": bas and bas[0], "latence_min_ms": bas and bas[1],
                     "confiance_max": bas and confiance(bas[2])}
            if nom in ancetres:
                return {**rendu, "recursive": True}
            return {**rendu, "methodes": [
                {"nom": m.nom, "preconditions": m.preconditions, "ordre": m.ordre,
                 "sous_taches": [ouvrir(s, (*ancetres, nom)) for s in m.sous_taches]} for m in self.methodes[nom]]}

        return ouvrir(objectif, ())

    def rejouer(self, probleme: ProblemePlan, decisions: Iterable, depense_recherche: int = 0) -> GraphePlan:
        """Rejoue une suite de décisions (tâche visée, méthode ou « ») et construit le graphe. Toute entorse au domaine
        est refusée : c'est ce qui permet de contrôler un plan sans refaire la recherche."""
        reseau = {str(k): (nom, {str(k - 1)} if k else set(), ()) for k, nom in enumerate(probleme.objectifs)}
        faits, rangs, etapes = set(probleme.faits), {}, []
        decisions = tuple((str(uid), str(nom)) for uid, nom in decisions)
        for uid, choix in decisions:
            _exiger(uid in reseau and uid not in rangs, f"décision sans objet : {uid}")
            nom, avant, origine = reseau[uid]
            _exiger(avant <= set(rangs), f"{uid} ({nom}) : une tâche qui la précède n'est pas faite")
            if nom in self.taches:
                tache = self.taches[nom]
                _exiger(not choix and faits.issuperset(tache.preconditions), f"{nom} : préconditions absentes")
                faits = (faits - set(tache.retire)) | set(tache.postconditions)
                rangs[uid] = len(etapes)
                etapes.append(EtapePlan(uid, tache, origine))
                continue
            methode = next((m for m in self.methodes.get(nom, ()) if m.nom == choix), None)
            _exiger(methode and faits.issuperset(methode.preconditions), f"{nom} : méthode {choix!r} inapplicable")
            del reseau[uid]
            precedents, derniers = methode.structure
            sous = [f"{uid}/{choix}.{k}" for k in range(len(precedents))]
            for k, fille in enumerate(methode.sous_taches):
                reseau[sous[k]] = (fille, {sous[i] for i in precedents[k]} or set(avant), (*origine, (nom, choix)))
            suite = {sous[k] for k in derniers} or avant
            for autre, (tache, precede, chemin) in reseau.items():
                if uid in precede:
                    reseau[autre] = (tache, (precede - {uid}) | suite, chemin)
        _exiger(len(rangs) == len(reseau), "des tâches restent à faire")
        _exiger(faits.issuperset(probleme.but), "le but n'est pas atteint")
        ordres = {(rangs[p], rangs[uid], ORDRE, "") for uid, (_, avant, _) in reseau.items() for p in avant}
        return GraphePlan(probleme, tuple(etapes), tuple(sorted(ordres | _liens_causaux(probleme, etapes))),
                          depense_recherche, decisions, self.empreinte)


# ------------------------------------------------------------------------------------------------------ problème, plan
@dataclass(frozen=True)
class Plafonds:
    """Ce que recherche et exécution peuvent dépenser. `cout_simulation` : tokens d'une simulation, nul en local ; s'il
    ne l'est pas, la recherche s'arrête quand continuer entamerait `seuil_approche` du plafond."""

    cout: int = 100_000
    latence_ms: int = 3_600_000
    cout_simulation: int = 0
    seuil_approche: float = 0.95

    def __post_init__(self):
        for champ in ("cout", "latence_ms", "cout_simulation"):
            _entier(getattr(self, champ), f"plafonds, {champ}")
        _exiger(type(self.seuil_approche) in (int, float) and 0 < self.seuil_approche <= 1,
                "seuil_approche : nombre de 0 (exclu) à 1 attendu")

    @classmethod
    def depuis_session(cls, session, **autres) -> Plafonds:
        """Le plafond de tokens est ce qui reste à une `BudgetSession` (étape 77), réservations déduites."""
        return cls(cout=min(MAX_VALEUR, max(0, session.etat()["restant"]["jetons"])), **autres)


@dataclass(frozen=True)
class ProblemePlan:
    """Des objectifs à réaliser l'un après l'autre, les faits de départ, et les faits exigés à la fin."""

    objectifs: tuple
    faits: tuple = ()
    but: tuple = ()
    plafonds: Plafonds = field(default_factory=Plafonds)

    def __post_init__(self):
        poser = functools.partial(object.__setattr__, self)
        poser("objectifs", _noms(self.objectifs, "objectifs", trier=False))
        poser("faits", _noms(self.faits, "faits"))
        poser("but", _noms(self.but, "but"))
        if not isinstance(self.plafonds, Plafonds):
            poser("plafonds", _lire(Plafonds, self.plafonds, "plafonds"))


@dataclass(frozen=True)
class EtapePlan:
    """Une tâche atomique à sa place : `origine` est le chemin (tâche, méthode) qui l'a amenée là."""

    uid: str
    tache: TacheAtomique
    origine: tuple = ()


def _liens_causaux(probleme: ProblemePlan, etapes: list) -> set:
    """Qui produit quoi pour qui, et qui doit rester à l'écart, lus sur l'ordre trouvé. Le rang n est le but."""
    liens, n = set(), len(etapes)
    for j, besoins in enumerate([*(e.tache.preconditions for e in etapes), probleme.but]):
        for fait in besoins:
            source = next((i for i in range(j - 1, -1, -1) if fait in etapes[i].tache.postconditions), None)
            if source is not None:
                liens.add((source, j, CAUSE, fait))
            for k, etape in enumerate(etapes):
                if fait in etape.tache.retire and k != j:
                    if k > j:
                        liens.add((j, k, MENACE, fait))
                    elif source is not None and k < source:
                        liens.add((k, source, MENACE, fait))
    return {lien for lien in liens if lien[1] < n or lien[2] == CAUSE}


@dataclass(frozen=True)
class GraphePlan:
    """Étapes et ordres nécessaires. `liens` : (de, vers, genre, fait), par rang ; `vers` = n désigne le but. Un plan
    écrit à la main est admis tel quel, cycle compris : c'est à la preuve de le juger."""

    probleme: ProblemePlan
    etapes: tuple
    liens: tuple = ()
    depense_recherche: int = 0
    decisions: tuple = ()
    domaine: str = ""

    def __post_init__(self):
        n = len(self.etapes)
        _exiger(n <= MAX_ETAPES, f"{MAX_ETAPES} étapes au plus")
        _exiger(len({e.uid for e in self.etapes}) == n, "deux étapes de même identifiant")
        _exiger(all(len(lien) == 4 and lien[2] in LIENS and type(lien[0]) is type(lien[1]) is int
                    and 0 <= lien[0] < n and 0 <= lien[1] < n + (lien[2] == CAUSE) for lien in self.liens),
                "lien : (de, vers, genre, fait) attendu, entre étapes du plan")
        _entier(self.depense_recherche, "dépense de recherche")

    @classmethod
    def lire(cls, brut) -> GraphePlan:
        brut = ga._objet(brut, cls.__dataclass_fields__, "plan")
        try:
            etapes = tuple(EtapePlan(str(e["uid"]), _lire(TacheAtomique, e["tache"], "tâche"),
                                     tuple((str(t), str(m)) for t, m in e["origine"])) for e in brut["etapes"])
            return cls(_lire(ProblemePlan, brut["probleme"], "problème"), etapes, tuple(map(tuple, brut["liens"])),
                       brut["depense_recherche"], tuple((str(u), str(c)) for u, c in brut["decisions"]),
                       str(brut["domaine"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise exc if isinstance(exc, ErreurPlan) else ErreurPlan(f"plan mal formé ({exc})"[:200]) from None

    def vers_dict(self) -> dict:
        return json.loads(tc._canonique(asdict(self)))

    @property
    def mesures(self) -> tuple:
        """Coût, latence une étape après l'autre, risque cumulé."""
        return tuple(map(sum, zip((0, 0, 0), *(e.tache.mesures for e in self.etapes), strict=True)))

    @property
    def confiance(self) -> float:
        return confiance(self.mesures[2])

    @property
    def chemin_critique_ms(self) -> int:
        """Latence si tout ce que le graphe laisse libre part en parallèle. Indicatif : la preuve porte sur la somme."""
        ordre, _ = _trier(len(self.etapes), self._aretes())
        fins = {}
        for j in ordre or ():
            fins[j] = self.etapes[j].tache.latence_ms + max((fins[i] for i, k in self._aretes() if k == j), default=0)
        return max(fins.values(), default=0)

    def _aretes(self) -> list:
        return sorted({(i, j) for i, j, *_ in self.liens if j < len(self.etapes)})

    def arbre(self) -> dict:
        """L'arbre retenu. Chaque tâche composée y porte ce qu'elle demande, ce qu'elle laisse, son coût, sa latence et
        le plus haut risque de ses étapes."""

        def resumer(nom: str, methode: str, rangs: list, profondeur: int) -> dict:
            manque, acquis, perdus, enfants = set(), set(), set(), []
            taches = [self.etapes[i].tache for i in rangs]
            for tache in taches:
                manque |= set(tache.preconditions) - acquis
                acquis = (acquis - set(tache.retire)) | set(tache.postconditions)
                perdus = (perdus | set(tache.retire)) - set(tache.postconditions)
            groupes = defaultdict(list)
            for i in rangs:
                chemin = self.etapes[i].uid.split("/")
                groupes["/".join(chemin[:profondeur + 1])].append(i)
            for groupe in groupes.values():
                etape = self.etapes[groupe[0]]
                if len(etape.origine) > profondeur:
                    enfants.append(resumer(*etape.origine[profondeur], groupe, profondeur + 1))
                else:
                    enfants.append({"genre": "ATOMIQUE", "etape": groupe[0] + 1, **asdict(etape.tache)})
            return {"genre": "COMPOSEE", "nom": nom, "methode": methode, "preconditions": sorted(manque),
                    "postconditions": sorted(acquis), "retire": sorted(perdus), "cout": sum(t.cout for t in taches),
                    "latence_ms": sum(t.latence_ms for t in taches),
                    "risque": max((t.risque for t in taches), key=ECHECS.get, default="FAIBLE"), "enfants": enfants}

        return resumer("MISSION", "", list(range(len(self.etapes))), 0)

    def trace_causale(self) -> list:
        """Pour chaque étape : par quelles méthodes elle est là, d'où vient chaque fait exigé, et ce qui l'attend."""
        trace = []
        for j, etape in enumerate(self.etapes):
            sources = {fait: f"E{i + 1}" for i, k, genre, fait in self.liens if k == j and genre == CAUSE}
            trace.append({
                "etape": f"E{j + 1}", "tache": etape.tache.nom, "parce_que": [f"{t} par {m}" for t, m in etape.origine],
                "faits_exiges": {fait: sources.get(fait, "DEPART") for fait in etape.tache.preconditions},
                "sert_a": sorted({"BUT" if k == len(self.etapes) else f"E{k + 1}"
                                  for i, k, genre, _ in self.liens if i == j and genre == CAUSE}),
                "avant": sorted({f"E{k + 1} (détruit {fait})" for i, k, genre, fait in self.liens
                                 if i == j and genre == MENACE})})
        return trace

    def vers_mermaid(self) -> str:
        lignes = ["flowchart LR"]
        for i, etape in enumerate(self.etapes):
            t = etape.tache
            lignes.append(f'    E{i + 1}["E{i + 1} · {t.nom}<br/>{t.cout} tokens · {t.latence_ms} ms · {t.risque}"]')
        lignes.append(f'    BUT(["{", ".join(self.probleme.but) or "terminé"}"])')
        fleches = {ORDRE: "-->", CAUSE: "==>", MENACE: "-.->"}
        for i, j, genre, fait in self.liens:
            cible = "BUT" if j == len(self.etapes) else f"E{j + 1}"
            lignes.append(f"    E{i + 1} {fleches[genre]}{f'|{fait}|' if fait else ''} {cible}")
        return "\n".join(lignes) + "\n"


def simuler_execution(plan: GraphePlan, graine: int = 0) -> dict:
    """Un exécutant quelconque : à chaque pas, une étape au hasard parmi celles que le graphe et les faits permettent."""
    hasard, n = random.Random(graine), len(plan.etapes)
    faits, faites, avant = set(plan.probleme.faits), [], [set() for _ in range(n)]
    for i, j in plan._aretes():
        avant[j].add(i)
    while pretes := [j for j in range(n) if j not in faites and avant[j] <= set(faites)
                     and faits.issuperset(plan.etapes[j].tache.preconditions)]:
        j = hasard.choice(pretes)
        faites.append(j)
        faits = (faits - set(plan.etapes[j].tache.retire)) | set(plan.etapes[j].tache.postconditions)
    fini = len(faites) == n and faits.issuperset(plan.probleme.but)
    return {"issue": PLAN if fini else IMPASSE, "ordre": [f"E{j + 1}" for j in faites]}


# ------------------------------------------------------------------------------------------------------------- preuve
@dataclass(frozen=True)
class CertificatPlan:
    """Le verdict et ce qui permet de le refaire. L'empreinte couvre plan, énoncés, statut et texte SMT-LIB ; durée et
    contre-exemples, qui peuvent varier d'une exécution à l'autre, restent hors du sceau."""

    statut: str
    theoremes: Mapping
    plan: GraphePlan
    moteur: str
    smtlib_sha256: str
    contre_exemples: tuple = ()
    duree_ms: float = 0.0

    @property
    def certifie(self) -> bool:
        """Relu sur les énoncés, pas seulement sur le statut annoncé."""
        prouves = [nom for nom, verdict in self.theoremes.items() if verdict == PROUVE]
        return self.statut == CERTIFIE and self.moteur == "z3" and sorted(prouves) == sorted(ENONCES)

    @functools.cached_property
    def corps(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "statut": self.statut, "theoremes": dict(self.theoremes),
                "moteur": self.moteur, "smtlib_sha256": self.smtlib_sha256, "plan": self.plan.vers_dict()}

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(tc._canonique(self.corps))

    def vers_dict(self) -> dict:
        return {**self.corps, "empreinte": self.empreinte, "duree_ms": self.duree_ms,
                "contre_exemples": list(self.contre_exemples)}


class _Lecture:
    """Le plan vu par la preuve : arêtes, besoins, et par fait exigé ses producteurs et ses destructeurs."""

    def __init__(self, plan: GraphePlan):
        self.plan, self.n, self.aretes = plan, len(plan.etapes), plan._aretes()
        self.besoins = [(j, fait) for j, e in enumerate(plan.etapes) for fait in e.tache.preconditions]
        self.besoins += [(self.n, fait) for fait in plan.probleme.but]
        self.faits = sorted({fait for _, fait in self.besoins})
        lister = {champ: {fait: [i for i, e in enumerate(plan.etapes) if fait in getattr(e.tache, champ)]
                          for fait in self.faits} for champ in ("postconditions", "retire")}
        self.producteurs, self.destructeurs = lister["postconditions"], lister["retire"]
        self.depart = set(plan.probleme.faits)
        self.ordre, self.cycle = _trier(self.n, self.aretes)

    def relire(self) -> dict:
        """Les quatre énoncés sans solveur. {énoncé: vrai, faux ou None si le calcul n'a pas conclu}.

        Précondition : critère de Chapman (1987), exact sur un plan sans variable. Un fait tient avant j si le départ ou
        une étape toujours antérieure le donne, et si tout destructeur qui peut passer avant j est toujours suivi, avant
        j, d'un producteur."""
        cout, latence, _ = self.plan.mesures
        plafonds = self.plan.probleme.plafonds
        avis = {SANS_CYCLE: self.ordre is not None, PRECONDITIONS: None, SANS_IMPASSE: None,
                PLAFONDS: cout + self.plan.depense_recherche <= plafonds.cout and latence <= plafonds.latence_ms}
        if self.ordre is not None:
            avant = [0] * self.n + [(1 << self.n) - 1]
            directs = defaultdict(list)
            for i, j in self.aretes:
                directs[j].append(i)
            for j in self.ordre:
                for i in directs[j]:
                    avant[j] |= avant[i] | 1 << i
            avis[PRECONDITIONS] = all(self._tient(j, fait, avant) for j, fait in self.besoins)
        avis[SANS_IMPASSE] = True if avis[PRECONDITIONS] else self._explorer()
        return avis

    def _tient(self, j: int, fait: str, avant: list) -> bool:
        sources = [i for i in self.producteurs[fait] if avant[j] >> i & 1]
        return bool(sources or fait in self.depart) and all(
            c == j or avant[c] >> j & 1 or any(avant[w] >> c & 1 for w in sources) for c in self.destructeurs[fait])

    def _explorer(self) -> bool | None:
        """Tous les états atteignables, étapes faites et faits vrais, à concurrence de `MAX_ETATS`."""
        avant = defaultdict(set)
        for i, j in self.aretes:
            avant[j].add(i)
        depart = (frozenset(), frozenset(self.depart))
        vus, file = {depart}, [depart]
        while file:
            faites, faits = file.pop()
            pretes = [j for j in range(self.n) if j not in faites and avant[j] <= faites
                      and faits.issuperset(self.plan.etapes[j].tache.preconditions)]
            if not pretes and (len(faites) < self.n or not faits.issuperset(self.plan.probleme.but)):
                return False
            for j in pretes:
                tache = self.plan.etapes[j].tache
                etat = (faites | {j}, (faits - set(tache.retire)) | set(tache.postconditions))
                if etat not in vus:
                    vus.add(etat)
                    file.append(etat)
            if len(vus) > MAX_ETATS:
                return None
        return True

    def traduire(self) -> str:
        """Le plan en SMT-LIB. r_i : instant de l'étape i ; T : un instant quelconque de l'exécution ; c_i et l_i :
        coût et latence réels, au plus l'estimation. Les questions q_* s'activent une à une."""
        n, etapes, plafonds = self.n, self.plan.etapes, self.plan.probleme.plafonds
        rang = {fait: k for k, fait in enumerate(self.faits)}

        def reunir(operateur: str, termes: list, vide: str) -> str:
            return f"({operateur} {' '.join(termes)})" if termes else vide

        lignes = ["(declare-const T Int)", "(declare-const fin Int)"]
        for i, etape in enumerate(etapes):
            lignes += [f"; E{i + 1} : {etape.tache.nom}", f"(declare-const r{i} Int)", f"(declare-const c{i} Int)",
                       f"(declare-const l{i} Int)", (f"(assert (and (< r{i} fin) (<= 0 c{i} {etape.tache.cout}) "
                                                    f"(<= 0 l{i} {etape.tache.latence_ms})))")]
        lignes += [f"(declare-const q_{nom} Bool)" for nom in ("ordre", "b", "c", "d", "tout")]
        concurrents = set()
        for fait in self.faits:  # vrai à l'instant t : donné avant t, et pas détruit depuis
            producteurs, destructeurs = self.producteurs[fait], self.destructeurs[fait]
            cas = [reunir("and", [f"(not (< r{k} t))" for k in destructeurs], "true")] * (fait in self.depart)
            cas += [f"(and (< r{i} t) {reunir('and', [f'(or (< r{k} r{i}) (not (< r{k} t)))' for k in destructeurs], 'true')})"
                    for i in producteurs]
            lignes.append(f"(define-fun f{rang[fait]} ((t Int)) Bool {reunir('or', cas, 'false')}) ; {fait}")
            lecteurs = [j for j, exige in self.besoins if exige == fait and j < n]
            concurrents |= {(min(k, a), max(k, a)) for k in destructeurs for a in (*producteurs, *lecteurs) if a != k}
            concurrents |= {(min(i, a), max(i, a)) for i in producteurs for a in lecteurs if a != i}
        lignes += [f"(assert (distinct r{a} r{b}))" for a, b in sorted(concurrents)]  # les autres égalités sont neutres
        exiges = defaultdict(list)
        for j, fait in self.besoins:
            exiges[j].append(f"(f{rang[fait]} {{}})")
        avant = defaultdict(list)
        for i, j in self.aretes:
            avant[j].append(i)
        ordre = reunir("and", [f"(< r{i} r{j})" for i, j in self.aretes], "true")
        manque = [f"(not {terme.format(f'r{j}' if j < n else 'fin')})" for j in sorted(exiges) for terme in exiges[j]]
        passe, bloque = [], []
        for j in range(n):
            conditions = [f"(< r{i} r{j})" for i in avant[j]] + [terme.format(f"r{j}") for terme in exiges[j]]
            passe.append(f"(=> (< r{j} T) {reunir('and', conditions, 'true')})")
            obstacles = [f"(not (< r{i} T))" for i in avant[j]] + [f"(not {t.format('T')})" for t in exiges[j]]
            bloque.append(f"(or (< r{j} T) {reunir('or', obstacles, 'false')})")
        inacheve = [f"(not (< r{j} T))" for j in range(n)] + [f"(not {terme.format('T')})" for terme in exiges[n]]
        lignes += [
            f"(define-fun ordre () Bool {ordre})",
            f"(define-fun sans_fait () Bool (and ordre {reunir('or', manque, 'false')}))",
            (f"(define-fun depasse () Bool (or (> (+ {self.plan.depense_recherche} 0 "
             f"{' '.join(f'c{i}' for i in range(n))}) {plafonds.cout}) "
             f"(> (+ 0 0 {' '.join(f'l{i}' for i in range(n))}) {plafonds.latence_ms})))"),
            f"(define-fun impasse () Bool (and {' '.join([*passe, *bloque])} {reunir('or', inacheve, 'false')}))",
            "(assert (=> q_ordre ordre))", "(assert (=> q_b sans_fait))", "(assert (=> q_c depasse))",
            "(assert (=> q_d impasse))", "(assert (=> q_tout (or sans_fait depasse impasse)))"]
        return "\n".join(lignes) + "\n"

    def temoin(self, enonce: str, rangs: list, instant: int) -> dict | None:
        """Le modèle de Z3 rejoué pas à pas. None si le rejeu ne montre pas la faute annoncée."""
        etapes, plan = self.plan.etapes, self.plan
        if enonce == PLAFONDS:
            cout, latence, _ = plan.mesures
            plafonds = plan.probleme.plafonds
            return {"enonce": enonce, "cout": cout + plan.depense_recherche, "plafond_cout": plafonds.cout,
                    "latence_ms": latence, "plafond_latence_ms": plafonds.latence_ms}
        faits, faites, ordre = set(self.depart), [], sorted(range(self.n), key=lambda i: (rangs[i], i))
        for j in ordre:
            if enonce == SANS_IMPASSE and rangs[j] >= instant:
                break
            if enonce == PRECONDITIONS and (absents := sorted(set(etapes[j].tache.preconditions) - faits)):
                return {"enonce": enonce, "ordre": faites, "etape": f"E{j + 1}", "tache": etapes[j].tache.nom,
                        "faits_absents": absents}
            faites.append(f"E{j + 1}")
            faits = (faits - set(etapes[j].tache.retire)) | set(etapes[j].tache.postconditions)
        absents = sorted(set(plan.probleme.but) - faits)
        if enonce == PRECONDITIONS:
            return {"enonce": enonce, "ordre": faites, "etape": "BUT", "faits_absents": absents} if absents else None
        attentes = {}
        for j in (j for j in range(self.n) if f"E{j + 1}" not in faites):
            attentes[f"E{j + 1}"] = [f"E{i + 1}" for i, k in self.aretes if k == j and f"E{i + 1}" not in faites]
            attentes[f"E{j + 1}"] += sorted(set(etapes[j].tache.preconditions) - faits)
        if attentes and all(attentes.values()) or not attentes and absents:
            return {"enonce": enonce, "faites": faites, "en_attente": attentes or {"BUT": absents}}
        return None


def _prouver(lecture: _Lecture, texte: str, delai_ms: int) -> tuple:
    """(énoncés, contre-exemples) par Z3. Trois énoncés se réfutent d'une seule question ; s'il y a une faute, une par
    énoncé. Sans ordre possible, « tous les ordres permis » est vide : la question des préconditions reste ouverte."""
    import z3

    if getattr(_ATELIER, "contexte", None) is None:
        _ATELIER.contexte = z3.Context()
    solveur = z3.SimpleSolver(ctx=_ATELIER.contexte)
    solveur.set("timeout", delai_ms)
    solveur.from_string(texte)

    def demander(nom: str) -> int:
        return solveur.check(z3.Bool(f"q_{nom}", solveur.ctx)).r

    theoremes, cas = dict.fromkeys(ENONCES, INDECIS), []
    ordonnable = demander("ordre")
    theoremes[SANS_CYCLE] = {1: PROUVE, -1: REFUTE}.get(ordonnable, INDECIS)
    if ordonnable == -1:
        cas.append({"enonce": SANS_CYCLE, "cycle": [f"E{i + 1}" for i in lecture.cycle]})
    if ordonnable == 1 and demander("tout") == -1:
        return dict.fromkeys(ENONCES, PROUVE), cas
    for nom, enonce in (("b", PRECONDITIONS), ("c", PLAFONDS), ("d", SANS_IMPASSE)):
        if nom == "b" and ordonnable != 1:
            continue
        reponse = demander(nom)
        theoremes[enonce] = {1: REFUTE, -1: PROUVE}.get(reponse, INDECIS)
        if reponse == 1:
            modele = solveur.model()
            lire = [modele.eval(z3.Int(c, solveur.ctx), model_completion=True).as_long()
                    for c in (*(f"r{i}" for i in range(lecture.n)), "T")]
            temoin = lecture.temoin(enonce, lire[:-1], lire[-1])
            theoremes[enonce] = REFUTE if temoin else DIVERGENCE
            cas += [temoin] if temoin else []
    return theoremes, cas


def certifier_plan_z3(plan: GraphePlan, *, delai_ms: int = DELAI_Z3_MS) -> CertificatPlan:
    """Prouve ou réfute les quatre énoncés, avant toute exécution. Un doute n'est pas une preuve : `INDECIS` refuse."""
    _exiger(isinstance(plan, GraphePlan), "GraphePlan attendu")
    depart, lecture = time.perf_counter_ns(), _Lecture(plan)
    texte, avis, moteur = lecture.traduire(), lecture.relire(), "z3"
    try:
        theoremes, cas = _prouver(lecture, texte, _entier(delai_ms, "délai", 600_000, 1))
    except ImportError:
        moteur, cas = "python", []
        theoremes = {nom: {True: PROUVE, False: REFUTE, None: INDECIS}[avis[nom]] for nom in ENONCES}
        if lecture.cycle:
            cas.append({"enonce": SANS_CYCLE, "cycle": [f"E{i + 1}" for i in lecture.cycle]})
    for nom, verdict in theoremes.items():
        if (verdict, avis[nom]) in ((PROUVE, False), (REFUTE, True)):
            theoremes[nom] = DIVERGENCE
    tenu = all(verdict == PROUVE for verdict in theoremes.values())
    statut = REFUSE if not tenu else CERTIFIE if moteur == "z3" else SANS_Z3
    return CertificatPlan(statut, theoremes, plan, moteur, tc._sha256(texte), tuple(cas),
                          round((time.perf_counter_ns() - depart) / 1e6, 3))


def exporter_smtlib(plan: GraphePlan) -> str:
    """Le texte prouvé, suivi des questions, à rejouer dans un autre solveur. Attendu : sat, puis unsat trois fois."""
    questions = "".join(f"(check-sat-assuming (q_{nom}))\n" for nom in ("ordre", "b", "c", "d"))
    return f"(set-logic QF_LIA)\n{_Lecture(plan).traduire()}{questions}"


def verifier_certificat(certificat: CertificatPlan | Mapping | str, domaine: MethodesHTN | None = None) -> dict:
    """Empreinte recalculée, preuve refaite, et décisions rejouées si `domaine` est donné. Sans lui, un coût ou un effet
    changé avant la signature passe : le plan est cohérent, rien ne dit qu'il est fidèle au domaine."""
    motifs, statut = [], REFUSE
    try:
        brut = certificat.vers_dict() if isinstance(certificat, CertificatPlan) else certificat
        brut = json.loads(brut) if isinstance(brut, str) else dict(brut)
        corps = {nom: brut[nom] for nom in ("schema", "version", "statut", "theoremes", "moteur", "smtlib_sha256", "plan")}
        plan = GraphePlan.lire(corps["plan"])
        if (corps["schema"], tc._sha256(tc._canonique(corps))) != (SCHEMA, brut["empreinte"]):
            motifs.append("EMPREINTE_DIFFERENTE")
        refait = certifier_plan_z3(plan)
        statut = refait.statut
        if refait.moteur != corps["moteur"]:
            motifs.append("MOTEUR_DIFFERENT")
        elif (refait.statut, dict(refait.theoremes)) != (corps["statut"], corps["theoremes"]):
            motifs.append("PREUVE_DIFFERENTE")
        elif refait.smtlib_sha256 != corps["smtlib_sha256"]:
            motifs.append("ENONCE_DIFFERENT")
        if domaine is not None:
            with contextlib.suppress(ErreurPlan):
                if domaine.rejouer(plan.probleme, plan.decisions, plan.depense_recherche) == plan:
                    domaine = None
            motifs += ["PLAN_HORS_DOMAINE"] if domaine is not None else []
    except (KeyError, TypeError, ValueError, tc.ErreurTaureau) as exc:
        motifs.append(f"FORMAT_INVALIDE ({type(exc).__name__})")
    return {"valide": not motifs, "certifie": not motifs and statut == CERTIFIE, "statut": statut, "motifs": motifs}


# ---------------------------------------------------------------------------------------------------------- recherche
RIEN = (True, math.inf)  # pas encore de plan


class _Noeud:
    __slots__ = ("a_essayer", "borne", "enfants", "etat", "ferme", "parent", "pas", "total", "visites")

    def __init__(self, etat, parent, pas, a_essayer, borne):
        self.etat, self.parent, self.pas, self.a_essayer, self.borne = etat, parent, pas, list(a_essayer), borne
        self.enfants, self.visites, self.total, self.ferme = [], 0, 0.0, not a_essayer


class _Recherche:
    """Un problème compilé et l'état d'une recherche.

    Un état est un tuple (faits, réseau, coût, latence, risque, puis les trois minima restants, étapes) : les faits sont
    un masque de bits, le réseau une suite de (identifiant, tâche, identifiants à attendre)."""

    def __init__(self, domaine: MethodesHTN, probleme: ProblemePlan, reglages: PlanificateurMCTSZ3):
        _exiger(not (inconnus := [o for o in probleme.objectifs if o not in domaine.taches and o not in domaine.methodes]),
                f"objectif inconnu : {', '.join(inconnus)}")
        self.domaine, self.probleme, self.reglages = domaine, probleme, reglages
        self.hasard, bits = random.Random(reglages.graine), {}

        def masque(faits: Iterable) -> int:
            total = 0
            for fait in faits:
                total |= bits.setdefault(fait, 1 << len(bits))
            return total

        self.atomes = {nom: (masque(t.preconditions), masque(t.postconditions), ~masque(t.retire), t.mesures)
                       for nom, t in domaine.taches.items()}
        bas = domaine.minima
        self.methodes = {nom: [(m, masque(m.preconditions),
                                tuple(sum(bas[s][k] for s in m.sous_taches) - bas[nom][k] for k in range(3)))
                               for m in methodes if all(s in bas for s in m.sous_taches)]
                         for nom, methodes in domaine.methodes.items()}
        self.but = masque(probleme.but)
        self.plafonds, self.poids = probleme.plafonds, reglages.poids
        self.realisable = all(o in bas for o in probleme.objectifs)
        reseau = tuple((str(k), nom, frozenset([str(k - 1)] if k else ())) for k, nom in enumerate(probleme.objectifs))
        minima = [sum(bas[o][k] for o in probleme.objectifs) for k in range(3)] if self.realisable else [0, 0, 0]
        self.depart = (masque(probleme.faits), reseau, 0, 0, 0, *minima, 0)
        self.minimum = minima[0]
        self.compteurs, self.blocages, self.connus, self.deplies = Counter(), Counter(), {}, {}
        self.seuil = reglages.seuil_confiance or 0
        self.meilleur, self.decisions, self.mesures = RIEN, None, None
        self.iterations = self.depense = 0

    def cout_objectif(self, cout: int, latence: int, risque: int) -> float:
        """Entre 0 et 1, à minimiser : parts pondérées des plafonds et probabilité d'échec."""
        a, b, c = self.poids
        return round(a * cout / max(1, self.plafonds.cout) + b * latence / max(1, self.plafonds.latence_ms)
                     + c * (1 - math.exp(-risque / 1e6)), 12)

    def valeur(self, cout: int, latence: int, risque: int) -> tuple:
        """À minimiser. Un plan qui atteint le seuil de confiance passe avant tout plan qui ne l'atteint pas."""
        return confiance(risque) < self.seuil, self.cout_objectif(cout, latence, risque)

    def borne(self, etat: tuple) -> tuple:
        """Le mieux qu'on puisse espérer d'ici : chaque tâche restante au plus bas sur chaque mesure."""
        return self.valeur(etat[2] + etat[5], etat[3] + etat[6], etat[4] + etat[7])

    def choix(self, etat: tuple) -> list:
        """Ce qui peut être décidé ici : faire une tâche atomique prête (rang, None), ou choisir une méthode."""
        faits, rendu = etat[0], []
        for rang, (_, nom, avant) in enumerate(etat[1]):
            if not avant:
                if atome := self.atomes.get(nom):
                    if not atome[0] & ~faits:
                        rendu.append((rang, None))
                else:
                    rendu += [(rang, m) for m in self.methodes[nom] if not m[1] & ~faits]
        return rendu

    def appliquer(self, etat: tuple, choix: tuple, pas: list) -> tuple | str:
        """L'état suivant, ou la raison de l'abandonner."""
        faits, reseau, cout, latence, risque, bas_c, bas_l, bas_r, etapes = etat
        rang, methode = choix
        uid, nom, _ = reseau[rang]
        if methode is None:
            _, ajoute, garde, (c, d, r) = self.atomes[nom]
            faits, etapes = faits & garde | ajoute, etapes + 1
            cout, latence, risque = cout + c, latence + d, risque + r
            bas_c, bas_l, bas_r = bas_c - c, bas_l - d, bas_r - r
            sous, suite = (), frozenset()
            pas.append((uid, ""))
        else:
            methode, _, (c, d, r) = methode
            bas_c, bas_l, bas_r = bas_c + c, bas_l + d, bas_r + r
            if (uid, methode.nom) not in self.deplies:
                avant, derniers = methode.structure
                noms = [f"{uid}/{methode.nom}.{k}" for k in range(len(avant))]
                self.deplies[uid, methode.nom] = (
                    tuple((noms[k], fille, frozenset(noms[i] for i in avant[k]))
                          for k, fille in enumerate(methode.sous_taches)), frozenset(noms[k] for k in derniers))
            sous, suite = self.deplies[uid, methode.nom]
            pas.append((uid, methode.nom))
        if cout + bas_c + self.depense > self.plafonds.cout or latence + bas_l > self.plafonds.latence_ms:
            return HORS_PLAFOND
        if etapes > MAX_ETAPES or len(reseau) > 4 * MAX_ETAPES or uid.count("/") >= MAX_PROFONDEUR:
            return TRONQUE
        autres = tuple((u, t, (a - {uid}) | suite) if uid in a else (u, t, a) for u, t, a in reseau)
        return (faits, autres[:rang] + sous + autres[rang + 1:], cout, latence, risque, bas_c, bas_l, bas_r, etapes)

    def avancer(self, etat: tuple | str, pas: list) -> tuple:
        """Joue tout ce qui n'a qu'une suite. Rend (état, issue ou None, choix ouverts)."""
        while not isinstance(etat, str):
            if not etat[1]:
                if not self.but & ~etat[0]:
                    return etat, PLAN, ()
                self.blocages["BUT"] += 1
                return etat, IMPASSE, ()
            ouverts = self.choix(etat)
            if len(ouverts) > 1:
                return etat, None, ouverts
            if not ouverts:
                self.blocages.update(nom for _, nom, avant in etat[1] if not avant)
                return etat, IMPASSE, ()
            etat = self.appliquer(etat, ouverts[0], pas)
        return None, etat, ()

    def domine(self, etat: tuple) -> bool:
        """Même suite possible, déjà atteinte sans payer plus : l'autre branche la verra. Sinon, l'état est retenu."""
        rangs = {uid: k for k, (uid, _, _) in enumerate(etat[1])}
        cle = etat[0], tuple((nom, *sorted(rangs[a] for a in avant)) for _, nom, avant in etat[1])
        vus, (c, d, r) = self.connus.setdefault(cle, []), etat[2:5]
        if any(a <= c and b <= d and e <= r for a, b, e in vus):
            return True
        vus.append((c, d, r))
        return False

    def retenir(self, etat: tuple, noeud: _Noeud, pas: list) -> None:
        """Garde ce plan s'il est le meilleur. Son chemin est relu depuis la racine."""
        valeur = self.valeur(*etat[2:5])
        if valeur < self.meilleur:
            morceaux = [pas]
            while noeud is not None:
                morceaux.append(noeud.pas)
                noeud = noeud.parent
            self.meilleur, self.mesures = valeur, etat[2:5]
            self.decisions = tuple(d for morceau in reversed(morceaux) for d in morceau)

    def recompense(self, etat: tuple) -> float:
        """De 0,25 à 1 : un plan valide vaut toujours plus qu'une impasse. Moitié moins sous le seuil de confiance."""
        douteux, cout = self.valeur(*etat[2:5])
        return (0.25 + 0.75 * (1 - cout)) / (1 + douteux)

    def simuler(self, noeud: _Noeud) -> float:
        """Du nœud à une fin, au hasard de la graine."""
        etat, ouverts, pas = noeud.etat, noeud.a_essayer, []
        while True:
            choix = ouverts[int(self.hasard.random() * len(ouverts))]
            etat, issue, ouverts = self.avancer(self.appliquer(etat, choix, pas), pas)
            if issue:
                self.compteurs[issue] += 1
                if issue != PLAN:
                    return 0.0
                self.retenir(etat, noeud, pas)
                return self.recompense(etat)

    @staticmethod
    def fermer(noeud: _Noeud | None) -> None:
        """Un nœud dont tout est vu se ferme, et ses parents avec lui s'ils n'attendaient que lui."""
        while noeud is not None and not noeud.a_essayer and all(e.ferme for e in noeud.enfants):
            noeud.ferme, noeud = True, noeud.parent

    def ucb1(self, noeud: _Noeud) -> _Noeud | None:
        """L'enfant ouvert de plus grande borne de confiance ; None s'ils se sont tous fermés."""
        logarithme, elu, record = math.log(noeud.visites or 1), None, -1.0
        for enfant in noeud.enfants:
            if enfant.ferme:
                continue
            if enfant.borne >= self.meilleur:  # même au mieux, elle ne battra plus le plan retenu
                enfant.ferme = True
                self.compteurs["BORNE"] += 1
                continue
            essais = enfant.visites or 1
            valeur = enfant.total / essais + self.reglages.exploration * math.sqrt(logarithme / essais)
            if valeur > record:
                elu, record = enfant, valeur
        if elu is None:
            self.fermer(noeud)
        return elu

    def iterer(self, racine: _Noeud) -> None:
        """Sélection, expansion, simulation, rétropropagation."""
        noeud = racine
        while not noeud.a_essayer:
            noeud = self.ucb1(noeud)
            if noeud is None:
                return
        choix, pas = noeud.a_essayer.pop(int(self.hasard.random() * len(noeud.a_essayer))), []
        etat, issue, ouverts = self.avancer(self.appliquer(noeud.etat, choix, pas), pas)
        if issue is None:
            ecarte = "BORNE" if self.borne(etat) >= self.meilleur else "DOUBLON" if self.domine(etat) else ""
            if ecarte:  # ni bonne ni mauvaise nouvelle : la branche n'influence pas la moyenne du parent
                self.compteurs[ecarte] += 1
                self.fermer(noeud)
                return
        enfant = _Noeud(etat, noeud, pas, ouverts, self.borne(etat) if etat else RIEN)
        noeud.enfants.append(enfant)
        if issue is None:
            gain = self.simuler(enfant)
        else:
            self.compteurs[issue] += 1
            gain = 0.0
            if issue == PLAN:
                self.retenir(etat, enfant, [])
                gain = self.recompense(etat)
        while enfant is not None:
            enfant.visites, enfant.total, enfant = enfant.visites + 1, enfant.total + gain, enfant.parent
        self.fermer(noeud)

    def chercher(self) -> str:
        """Itère jusqu'à l'une des quatre raisons d'arrêter."""
        if not self.realisable:
            return EPUISE
        pas, reglages, plafonds = [], self.reglages, self.plafonds
        etat, issue, ouverts = self.avancer(self.depart, pas)
        if self.minimum > plafonds.cout or self.depart[6] > plafonds.latence_ms:
            issue, ouverts = HORS_PLAFOND, ()
        racine = _Noeud(etat, None, pas, ouverts, RIEN)
        if issue is not None:
            self.compteurs[issue] += 1
            if issue == PLAN:
                self.retenir(etat, racine, [])
        while not racine.ferme:
            if self.seuil and self.mesures and not self.meilleur[0]:
                return CONFIANCE
            if self.iterations >= reglages.iterations:
                return ITERATIONS
            reserve = self.mesures[0] if self.mesures else self.minimum
            prevu = self.depense + plafonds.cout_simulation + reserve
            if plafonds.cout_simulation and prevu > plafonds.seuil_approche * plafonds.cout:
                return APPROCHE  # chercher encore se paierait sur ce que coûte le plan
            self.iterations += 1
            self.depense += plafonds.cout_simulation
            self.iterer(racine)
        return EPUISE


@dataclass(frozen=True)
class ResultatPlan:
    """`optimal` : l'espace a été vu en entier, aucun plan admis ne fait mieux (atteindre le seuil de confiance, puis
    le coût d'objectif). `blocages` : les tâches sur lesquelles les
    simulations se sont arrêtées, à lire quand aucun plan n'est trouvé."""

    statut: str
    arret: str
    optimal: bool
    objectif: float | None
    iterations: int
    depense_recherche: int
    compteurs: Mapping
    blocages: Mapping
    certificat: CertificatPlan | None = None
    duree_ms: float = 0.0

    @property
    def plan(self) -> GraphePlan | None:
        return self.certificat and self.certificat.plan

    def vers_dict(self) -> dict:
        plan, rendu = self.plan, {nom: getattr(self, nom) for nom in self.__dataclass_fields__ if nom != "certificat"}
        rendu |= {"compteurs": dict(self.compteurs), "blocages": dict(self.blocages), "certificat": None}
        if plan:
            cout, latence, _ = plan.mesures
            rendu |= {"cout": cout, "latence_ms": latence, "chemin_critique_ms": plan.chemin_critique_ms,
                      "confiance": plan.confiance, "etapes": [e.tache.nom for e in plan.etapes],
                      "arbre": plan.arbre(), "trace_causale": plan.trace_causale(),
                      "certificat": self.certificat.vers_dict()}
        return rendu


@dataclass(frozen=True)
class PlanificateurMCTSZ3:
    """La recherche et ses réglages. `seuil_confiance` : préférer un plan qui a cette probabilité de réussir, et s'arrêter
    au premier trouvé ; None, chercher le meilleur coût d'objectif. `exploration` : la constante d'UCB1, basse parce que les gains de deux
    plans valides diffèrent de quelques centièmes ; à 0,7, l'arbre ne fait pas mieux que le hasard. `poids` : coût, latence, risque, ramenés à une somme de 1."""

    domaine: MethodesHTN
    graine: int = 84
    iterations: int = 2_000
    exploration: float = 0.1
    seuil_confiance: float | None = 0.85
    poids: tuple = (0.4, 0.2, 0.4)

    def __post_init__(self):
        _exiger(isinstance(self.domaine, MethodesHTN), "domaine : MethodesHTN attendu")
        _entier(self.graine, "graine", 2**63)
        _entier(self.iterations, "itérations", MAX_ITERATIONS, 1)
        nombres = (self.exploration, 0 if self.seuil_confiance is None else self.seuil_confiance)
        _exiger(all(type(v) in (int, float) and 0 <= v <= m for v, m in zip(nombres, (100, 1), strict=True)),
                "exploration de 0 à 100 et seuil_confiance de 0 à 1 attendus")
        _exiger(isinstance(self.poids, (list, tuple)) and len(self.poids) == 3 and all(
            type(p) in (int, float) and 0 <= p <= 1e6 for p in self.poids) and sum(self.poids) > 0,
            "poids : trois nombres positifs attendus, dont un non nul")
        object.__setattr__(self, "poids", tuple(p / sum(self.poids) for p in self.poids))

    @contrat_entree_sortie(postconditions={
        "certifie_seulement_par_z3": lambda r: r.statut != CERTIFIE or r.certificat.certifie,
        "aucun_plan_sans_verdict": lambda r: (r.certificat is None) == (r.statut in (IMPOSSIBLE, NON_TROUVE))})
    def planifier(self, probleme: ProblemePlan) -> ResultatPlan:
        """Cherche, construit le graphe, prouve. Même graine, même plan, même certificat."""
        depart, recherche = time.perf_counter_ns(), _Recherche(self.domaine, probleme, self)
        arret, certificat = recherche.chercher(), None
        entier = arret == EPUISE and not recherche.compteurs[TRONQUE]
        statut = IMPOSSIBLE if entier else NON_TROUVE
        if recherche.decisions is not None:
            certificat = certifier_plan_z3(self.domaine.rejouer(probleme, recherche.decisions, recherche.depense))
            statut = certificat.statut
        return ResultatPlan(
            statut, arret, entier and certificat is not None, recherche.meilleur[1] if certificat else None,
            recherche.iterations, recherche.depense, dict(sorted(recherche.compteurs.items())),
            dict(recherche.blocages.most_common(5)), certificat, round((time.perf_counter_ns() - depart) / 1e6, 3))


def planifier_glouton(domaine: MethodesHTN, probleme: ProblemePlan) -> dict:
    """Le témoin : la première tâche prête, la méthode qui paraît la moins chère, jamais de retour en arrière. Il agit au
    fur et à mesure : ce qu'il a fait avant de se bloquer est fait."""
    recherche, pas = _Recherche(domaine, probleme, PlanificateurMCTSZ3(domaine)), []
    etat, issue = recherche.depart, None if recherche.realisable else IMPASSE
    while issue is None:
        etat, issue, ouverts = recherche.avancer(etat, pas)
        if issue is None:
            premier = [choix for choix in ouverts if choix[0] == ouverts[0][0]]
            suivant = recherche.appliquer(etat, min(premier, key=lambda c: c[1][2] if c[1] else (0, 0, 0)), pas)
            etat, issue = (etat, suivant) if isinstance(suivant, str) else (suivant, None)
    noms = [_nom_de(domaine, probleme, uid) for uid, methode in pas if not methode]
    cout, latence = (etat[2], etat[3]) if etat else (None, None)
    return {"issue": issue, "faites": noms, "cout_engage": cout, "latence_ms": latence,
            "bloque_sur": sorted(recherche.blocages) if issue == IMPASSE else []}


def _nom_de(domaine: MethodesHTN, probleme: ProblemePlan, uid: str) -> str:
    """Le nom de la tâche que désigne un identifiant « 0/methode.2/autre.0 »."""
    tete, *suite = uid.split("/")
    nom = probleme.objectifs[int(tete)]
    for morceau in suite:
        methode, rang = morceau.rsplit(".", 1)
        nom = next(m for m in domaine.methodes[nom] if m.nom == methode).sous_taches[int(rang)]
    return nom


# ------------------------------------------------------------------------------------------------------ démonstration
def exemple_livraison() -> tuple:
    """Livrer un correctif qui change le schéma d'une base. Le chemin le moins cher migre en place sans sauvegarde ; la
    clôture exige un retour arrière possible et des tests verts, qu'on ne peut plus obtenir une fois en production."""

    def tache(nom, exige, donne, cout, latence_ms, risque="FAIBLE", retire=""):
        return TacheAtomique(nom, exige.split(), donne.split(), retire.split(), cout, latence_ms, risque)

    taches = [
        tache("compiler_artefact", "depot_propre", "artefact", 300, 4_000),
        tache("lancer_tests", "artefact ancien_schema", "tests_verts", 500, 9_000),
        tache("sauvegarder_base", "ancien_schema", "sauvegarde", 400, 12_000),
        tache("migrer_en_place", "ancien_schema fenetre", "nouveau_schema", 250, 6_000, "ELEVE", "ancien_schema fenetre"),
        tache("creer_replique", "ancien_schema", "replique", 450, 10_000),
        tache("migrer_replique", "replique", "replique_migree", 350, 8_000),
        tache("basculer_base", "replique_migree fenetre", "nouveau_schema base_de_repli", 200, 2_000, "MODERE",
              "ancien_schema fenetre"),
        tache("deployer_direct", "artefact nouveau_schema", "en_production", 200, 3_000, "ELEVE"),
        tache("deployer_canari", "artefact nouveau_schema tests_verts", "canari", 300, 5_000),
        tache("observer_canari", "canari", "canari_sain", 250, 15_000),
        tache("generaliser", "canari_sain", "en_production", 150, 3_000),
        tache("controler_sante", "en_production", "sante_ok", 200, 4_000),
        tache("restaurer_a_blanc", "sauvegarde", "retour_possible", 250, 7_000),
        tache("verifier_repli", "base_de_repli", "retour_possible", 100, 2_000),
        tache("signer_livraison", "sante_ok retour_possible tests_verts", "livraison_signee", 100, 1_000)]
    methodes = [
        MethodeHTN("livraison", "livrer_correctif", ("preparer", "migrer_schema", "deployer", "cloturer")),
        MethodeHTN("minimale", "preparer", ("compiler_artefact",)),
        MethodeHTN("testee", "preparer", ("compiler_artefact", "lancer_tests")),
        MethodeHTN("prudente", "preparer", ("compiler_artefact", "lancer_tests", "sauvegarder_base"), (), ((0, 1),)),
        MethodeHTN("en_place", "migrer_schema", ("migrer_en_place",), ("fenetre",)),
        MethodeHTN("par_replique", "migrer_schema", ("creer_replique", "migrer_replique", "basculer_base")),
        MethodeHTN("direct", "deployer", ("deployer_direct",)),
        MethodeHTN("progressif", "deployer", ("deployer_canari", "observer_canari", "generaliser")),
        MethodeHTN("cloture", "cloturer", ("controler_sante", "garantir_retour", "signer_livraison"), (),
                   ((0, 2), (1, 2))),
        MethodeHTN("par_sauvegarde", "garantir_retour", ("restaurer_a_blanc",), ("sauvegarde",)),
        MethodeHTN("par_repli", "garantir_retour", ("verifier_repli",), ("base_de_repli",))]
    probleme = ProblemePlan(("livrer_correctif",), ("ancien_schema", "depot_propre", "fenetre"),
                            ("en_production", "livraison_signee"), Plafonds(3_200, 90_000))
    return MethodesHTN(taches, methodes), probleme


def executer_demonstration(graine: int = 84, repetitions: int = 50, ordres: int = 1_000) -> dict:
    """Glouton contre HTN + MCTS + Z3, sur le même problème ; puis `ordres` exécutions au hasard du plan certifié."""
    domaine, probleme = exemple_livraison()
    glouton = planifier_glouton(domaine, probleme)
    rapide = PlanificateurMCTSZ3(domaine, graine, seuil_confiance=0.85).planifier(probleme)
    meilleur = PlanificateurMCTSZ3(domaine, graine, seuil_confiance=None).planifier(probleme)
    durees = {"rapide": [], "complet": []}
    for tour in range(repetitions):
        for nom, seuil in (("rapide", 0.85), ("complet", None)):
            resultat = PlanificateurMCTSZ3(domaine, graine + tour, seuil_confiance=seuil).planifier(probleme)
            durees[nom].append(resultat.duree_ms)
    impasses = sum(simuler_execution(r.plan, k)["issue"] != PLAN for r in (rapide, meilleur) for k in range(ordres)
                   if r.plan) if rapide.plan and meilleur.plan else None
    certificat = meilleur.certificat
    controle = verifier_certificat(certificat.vers_dict(), domaine) if certificat else {"certifie": False}
    attendu = {CERTIFIE, SANS_Z3} if certificat and certificat.moteur == "python" else {CERTIFIE}
    return {
        "glouton": glouton, "rapide": rapide.vers_dict(), "complet": meilleur.vers_dict(), "controle": controle,
        "ordres_essayes": 2 * ordres, "impasses": impasses,
        "p50_ms": {nom: round(statistics.median(v), 2) for nom, v in durees.items() if v},
        "p95_ms": {nom: round(sorted(v)[int(0.95 * (len(v) - 1))], 2) for nom, v in durees.items() if v},
        "mermaid": meilleur.plan.vers_mermaid() if meilleur.plan else "",
        "conforme": glouton["issue"] == IMPASSE and rapide.statut in attendu and meilleur.statut in attendu
        and meilleur.optimal and impasses == 0 and controle["valide"]}


def _tableau(demo: dict) -> str:
    glouton, rapide, complet = demo["glouton"], demo["rapide"], demo["complet"]
    lignes = ["Livrer un correctif qui change le schéma d'une base", "",
              f"1. Glouton : {glouton['issue']}, bloqué sur {', '.join(glouton['bloque_sur']) or 'rien'}",
              f"   déjà fait, {glouton['cout_engage']} tokens engagés : {' > '.join(glouton['faites'])}"]
    for titre, r in (("2. HTN + MCTS + Z3, premier plan de confiance 0,85", rapide),
                     ("3. HTN + MCTS + Z3, meilleur coût d'objectif", complet)):
        lignes += ["", f"{titre} : {r['statut']}"]
        if r["certificat"]:
            fin = "optimal, espace vu en entier" if r["optimal"] else "optimalité non établie"
            lignes += [f"   {' > '.join(r['etapes'])}",
                       (f"   {r['cout']} tokens, {r['latence_ms'] / 1000:.0f} s à la suite "
                        f"({r['chemin_critique_ms'] / 1000:.0f} s en parallèle), confiance {r['confiance']:.3f}"),
                       f"   arrêt {r['arret']} après {r['iterations']} itérations, {fin}",
                       f"   certificat {r['certificat']['empreinte'][:16]}…, "
                       + ", ".join(f"{nom} {v}" for nom, v in r["certificat"]["theoremes"].items())]
    lignes += ["", f"Exécutions au hasard des ordres permis : {demo['ordres_essayes']}, impasses : {demo['impasses']}",
               f"Certificat relu, preuve refaite, décisions rejouées : {'valide' if demo['controle']['valide'] else 'refusé'}"]
    lignes += [f"Durée ({nom}), recherche et preuve : P50 {demo['p50_ms'][nom]} ms, P95 {demo['p95_ms'][nom]} ms"
               for nom in demo["p50_ms"]]
    return "\n".join(lignes)


# ------------------------------------------------------------------------------------------------- outil MCP, commande
def planifier_mission_certifiee(mode: str = "planifier", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne. N'exécute aucune étape et n'écrit rien."""
    _exiger(mode in MODES, f"mode inconnu : {', '.join(MODES)} attendu")
    probleme, reglages = ("objectifs", "faits", "but", "plafonds"), (
        "graine", "iterations", "exploration", "seuil_confiance", "poids")
    admis = {"planifier": ("domaine", *probleme, *reglages), "decomposer": ("domaine", "objectif"),
             "verifier": ("certificat", "domaine"), "exemple": ()}[mode]
    contenu = ga._objet(json.loads(ga._charge(contenu_json or {}, "contenu_json")), admis, "contenu_json")
    if mode == "exemple":
        domaine, exemple = exemple_livraison()
        return tc._canonique({"domaine": domaine.vers_dict(), **asdict(exemple)})
    domaine = MethodesHTN.lire(contenu["domaine"]) if "domaine" in contenu else None
    if mode == "verifier":
        return tc._canonique(verifier_certificat(contenu.get("certificat", {}), domaine))
    _exiger(domaine is not None, "domaine : {taches, methodes} attendu ; le mode `exemple` en donne un")
    if mode == "decomposer":
        return tc._canonique(domaine.decomposer(str(contenu.get("objectif", ""))))
    planificateur = PlanificateurMCTSZ3(domaine, **{nom: contenu[nom] for nom in reglages if nom in contenu})
    donnees = _lire(ProblemePlan, {nom: contenu[nom] for nom in probleme if nom in contenu}, "problème")
    return tc._canonique(planificateur.planifier(donnees).vers_dict())


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Planificateur HTN et MCTS, plan prouvé par Z3 (v1.73).")
    analyseur.add_argument("--graine", type=int, default=84)
    analyseur.add_argument("--repetitions", type=int, default=50, help="planifications chronométrées")
    analyseur.add_argument("--json", action="store_true", help="résultat complet en JSON")
    analyseur.add_argument("--mermaid", type=Path, help="écrit le graphe du plan optimal à ce chemin")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        demo = executer_demonstration(options.graine, options.repetitions)
        if options.mermaid:
            options.mermaid.write_text(demo["mermaid"], encoding="utf-8")
    except (ErreurPlan, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(tc._canonique(demo) if options.json else _tableau(demo))
    return 0 if demo["conforme"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
