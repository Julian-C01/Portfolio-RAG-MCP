"""Synthèse de règles par contre-exemples, avec Z3 (étape 133).

Le moteur apprend une règle de décision lisible (« bloquer si montant >= 300000 et non valide ») au lieu de la faire
écrire à la main. La boucle CEGIS (*counterexample-guided inductive synthesis*) alterne deux rôles :

1. le **synthétiseur** cherche la règle la plus courte conforme à tout ce qui est connu ;
2. le **vérificateur** cherche une situation où cette règle se trompe. Elle devient un exemple de plus, et l'on recommence.

Quand le vérificateur n'en trouve plus, ce n'est pas un essai réussi : c'est une preuve sur **tout** le domaine déclaré.

Trois sources d'apprentissage, qui peuvent se combiner avec des exemples et des garde-fous (``invariants``) :

* une ``specification`` formelle : la règle rendue lui est prouvée équivalente (``PROUVEE_EQUIVALENTE``) ;
* un ``oracle``, fonction ou expert qui tranche un cas : le moteur ne pose que des questions qui départagent deux règles
  possibles, jusqu'à ce qu'il n'en reste qu'une dans le gabarit (``UNIQUE_DANS_LE_GABARIT``) ;
* des exemples seuls : la règle leur est conforme (``CONFORME_AUX_EXEMPLES``), rien de plus.

Une règle est une disjonction de clauses ; une clause, une conjonction de seuils, de booléens et de catégories.

Limites assumées :

* ``UNIQUE_DANS_LE_GABARIT`` suppose que la vraie règle tient dans le gabarit affiché, et que chaque entier y joue dans un
  seul sens (toujours ``>=``, ou toujours ``<=``). Si l'oracle suit une logique plus riche, comme une exception entre deux
  montants, la règle peut être fausse sur un cas jamais demandé. Une spécification formelle n'a pas cette limite.
* Les montants sont des **entiers** (des centimes) : aucun arrondi flottant.
* Le coût croît vite avec le nombre de clauses. Passé ``budget_s``, le statut est ``BUDGET_EPUISE``, sans règle présentée
  comme prouvée.

Démonstration : ``python -m src.synthese_regles_cegis_z3``.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import z3

PROUVEE_EQUIVALENTE = "PROUVEE_EQUIVALENTE"
UNIQUE_DANS_LE_GABARIT = "UNIQUE_DANS_LE_GABARIT"
CONFORME_AUX_EXEMPLES = "CONFORME_AUX_EXEMPLES"
CONTRADICTION = "CONTRADICTION"
HORS_GABARIT = "HORS_GABARIT"
BUDGET_EPUISE = "BUDGET_EPUISE"
STATUTS_ACQUIS = frozenset({PROUVEE_EQUIVALENTE, UNIQUE_DANS_LE_GABARIT, CONFORME_AUX_EXEMPLES})
ENTIER, BOOLEEN, CATEGORIE = "entier", "booleen", "categorie"

Situation = Mapping[str, Any]
Specification = Callable[[Mapping[str, Any]], z3.BoolRef]
Oracle = Callable[[dict[str, Any]], bool]
Invariant = Callable[[Mapping[str, Any], z3.BoolRef], z3.BoolRef]


class ErreurSynthese(ValueError):
    """Variable, situation ou réglage refusé."""


@dataclass(frozen=True)
class Variable:
    """Donnée d'une situation. Préférer :func:`entier`, :func:`booleen` et :func:`categorie`."""

    nom: str
    genre: str
    minimum: int = 0
    maximum: int = 0
    valeurs: tuple[str, ...] = ()

    def admet(self, valeur: Any) -> bool:
        """Vrai si la valeur est dans le domaine."""
        if self.genre == ENTIER:
            return isinstance(valeur, int) and not isinstance(valeur, bool) and self.minimum <= valeur <= self.maximum
        return isinstance(valeur, bool) if self.genre == BOOLEEN else valeur in self.valeurs


def entier(nom: str, minimum: int, maximum: int) -> Variable:
    """Entier borné ; un montant se compte en centimes."""
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (minimum, maximum)) or minimum > maximum:
        raise ErreurSynthese(f"{nom} : bornes entières croissantes attendues")
    return Variable(nom, ENTIER, minimum, maximum)


def booleen(nom: str) -> Variable:
    """Vrai ou faux."""
    return Variable(nom, BOOLEEN)


def categorie(nom: str, valeurs: Sequence[str]) -> Variable:
    """Valeur prise dans une liste fermée."""
    propres = tuple(valeurs)
    if len(propres) < 2 or len(set(propres)) != len(propres) or not all(isinstance(v, str) for v in propres):
        raise ErreurSynthese(f"{nom} : au moins deux valeurs distinctes attendues")
    return Variable(nom, CATEGORIE, valeurs=propres)


@dataclass(frozen=True, order=True)
class Condition:
    """Test sur une variable : ``>=``, ``<=``, ``==`` ou ``!=``."""

    variable: str
    operateur: str
    valeur: int | bool | str

    def vaut(self, situation: Situation) -> bool:
        """Résultat du test."""
        lue = situation[self.variable]
        if self.operateur == ">=":
            return lue >= self.valeur
        if self.operateur == "<=":
            return lue <= self.valeur
        return (lue == self.valeur) is (self.operateur == "==")

    def __str__(self) -> str:
        if isinstance(self.valeur, bool):
            return self.variable if self.valeur is (self.operateur == "==") else f"non {self.variable}"
        return f"{self.variable} {self.operateur} {self.valeur}"


@dataclass(frozen=True)
class Regle:
    """Vraie si une clause au moins a toutes ses conditions remplies. Sans clause : toujours fausse."""

    clauses: tuple[tuple[Condition, ...], ...]

    def decider(self, situation: Situation) -> bool:
        """Décision pour une situation."""
        return any(all(c.vaut(situation) for c in clause) for clause in self.clauses)

    def expliquer(self, situation: Situation) -> str | None:
        """Première clause remplie, en clair, ou ``None`` si la règle ne s'applique pas."""
        for clause in self.clauses:
            if all(c.vaut(situation) for c in clause):
                return " et ".join(map(str, clause)) or "toujours"
        return None

    @property
    def taille(self) -> int:
        """Nombre de conditions."""
        return sum(map(len, self.clauses))

    def __str__(self) -> str:
        if not self.clauses:
            return "jamais"
        if any(not clause for clause in self.clauses):
            return "toujours"
        textes = [" et ".join(map(str, clause)) for clause in self.clauses]
        return textes[0] if len(textes) == 1 else " ou ".join(f"({t})" for t in textes)

    def en_listes(self) -> list[list[list[Any]]]:
        """Forme sérialisable."""
        return [[[c.variable, c.operateur, c.valeur] for c in clause] for clause in self.clauses]

    @classmethod
    def depuis_listes(cls, clauses: Iterable[Iterable[Sequence[Any]]]) -> Regle:
        """Inverse de :meth:`en_listes`."""
        return cls(tuple(tuple(Condition(*c) for c in clause) for clause in clauses))


@dataclass(frozen=True)
class Resultat:
    """Issue d'un apprentissage. ``regle`` n'est à appliquer que si ``acquis`` est vrai."""

    statut: str
    regle: Regle | None
    motif: str
    gabarit: tuple[int, int]
    iterations: int
    contre_exemples: tuple[dict[str, Any], ...]
    exemples: int
    questions: int
    duree_ms: float

    @property
    def acquis(self) -> bool:
        """Vrai si la règle est établie au sens du statut."""
        return self.statut in STATUTS_ACQUIS


class _CategorieZ3:
    """Catégorie symbolique : se compare à une de ses valeurs, comme un texte."""

    __slots__ = ("_terme", "_variable")
    __hash__ = None

    def __init__(self, terme: z3.ArithRef, variable: Variable) -> None:
        self._terme, self._variable = terme, variable

    def _rang(self, valeur: object) -> int:
        if valeur not in self._variable.valeurs:
            raise ErreurSynthese(f"{self._variable.nom} : valeur inconnue {valeur!r}")
        return self._variable.valeurs.index(valeur)

    def __eq__(self, valeur: object) -> z3.BoolRef:  # type: ignore[override]
        return self._terme == self._rang(valeur)

    def __ne__(self, valeur: object) -> z3.BoolRef:  # type: ignore[override]
        return self._terme != self._rang(valeur)


class _BudgetEpuise(Exception):
    """Z3 n'a pas conclu à temps."""


class _Contradiction(Exception):
    """Deux exigences incompatibles ; le message les nomme."""


class _Espace:
    """Variables, domaine et passage entre situations Python et termes Z3, dans un contexte Z3 à part."""

    def __init__(self, variables: Sequence[Variable], ctx: z3.Context) -> None:
        self.variables, self.ctx = tuple(variables), ctx
        self.termes: dict[str, Any] = {
            v.nom: z3.Bool(f"x!{v.nom}", ctx) if v.genre == BOOLEEN else z3.Int(f"x!{v.nom}", ctx) for v in self.variables}
        self.symboles = {v.nom: _CategorieZ3(self.termes[v.nom], v) if v.genre == CATEGORIE else self.termes[v.nom]
                         for v in self.variables}
        self.decision = z3.Bool("decision", ctx)
        bornes = [z3.BoolVal(True, ctx)]
        for v in self.variables:
            if v.genre != BOOLEEN:
                bas, haut = (v.minimum, v.maximum) if v.genre == ENTIER else (0, len(v.valeurs) - 1)
                bornes += [self.termes[v.nom] >= bas, self.termes[v.nom] <= haut]
        self.domaine = z3.And(bornes)

    def valider(self, situation: Situation) -> dict[str, Any]:
        if set(situation) != {v.nom for v in self.variables}:
            raise ErreurSynthese(f"situation incomplète ou en trop : {sorted(situation)}")
        for v in self.variables:
            if not v.admet(situation[v.nom]):
                raise ErreurSynthese(f"{v.nom} : valeur hors domaine {situation[v.nom]!r}")
        return {v.nom: situation[v.nom] for v in self.variables}

    def _valeur(self, v: Variable, valeur: Any) -> Any:
        if v.genre == BOOLEEN:
            return z3.BoolVal(valeur, self.ctx)
        return z3.IntVal(valeur if v.genre == ENTIER else v.valeurs.index(valeur), self.ctx)

    def substitution(self, situation: Situation) -> list[tuple[Any, Any]]:
        return [(self.termes[v.nom], self._valeur(v, situation[v.nom])) for v in self.variables]

    def evaluer(self, formule: z3.BoolRef, situation: Situation, decision: bool = False) -> bool:
        paires = [*self.substitution(situation), (self.decision, z3.BoolVal(decision, self.ctx))]
        valeur = z3.simplify(z3.substitute(formule, *paires))
        if z3.is_true(valeur) or z3.is_false(valeur):
            return z3.is_true(valeur)
        raise ErreurSynthese("la formule dépend d'autre chose que des variables déclarées")

    def lire(self, modele: z3.ModelRef) -> dict[str, Any]:
        situation = {}
        for v in self.variables:
            valeur = modele.eval(self.termes[v.nom], model_completion=True)
            situation[v.nom] = z3.is_true(valeur) if v.genre == BOOLEEN else valeur.as_long()
            if v.genre == CATEGORIE:
                situation[v.nom] = v.valeurs[situation[v.nom]]
        return situation

    def formule(self, regle: Regle) -> z3.BoolRef:
        genres = {v.nom: v for v in self.variables}
        clauses = []
        for clause in regle.clauses:
            termes = [z3.BoolVal(True, self.ctx)]
            for c in clause:
                terme, valeur = self.termes[c.variable], self._valeur(genres[c.variable], c.valeur)
                termes.append({">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, "==": lambda a, b: a == b,
                               "!=": lambda a, b: a != b}[c.operateur](terme, valeur))
            clauses.append(z3.And(termes))
        return z3.Or([z3.BoolVal(False, self.ctx), *clauses])


class _Gabarit:
    """Règle inconnue d'au plus ``clauses`` clauses : ses seuils et ses choix sont les inconnues de Z3."""

    def __init__(self, espace: _Espace, clauses: int, conditions: int, prefixe: str, sens_unique: bool) -> None:
        self.espace, ctx = espace, espace.ctx
        self.clauses: list[dict[str, Any]] = []
        # Une clause absente ne coûte rien : « au plus n clauses », et non « exactement n ».
        self.presentes = [z3.Bool(f"{prefixe}!{k}!presente", ctx) for k in range(clauses)]
        self.contraintes: list[z3.BoolRef] = [z3.Implies(b, a) for a, b in zip(self.presentes, self.presentes[1:],
                                                                               strict=False)]
        actifs = []
        for k in range(clauses):
            clause: dict[str, Any] = {}
            for v in espace.variables:
                n = f"{prefixe}!{k}!{v.nom}"
                if v.genre == ENTIER:
                    if v.minimum == v.maximum:
                        continue
                    bas_actif, haut_actif = z3.Bool(f"{n}!bas?", ctx), z3.Bool(f"{n}!haut?", ctx)
                    bas, haut = z3.Int(f"{n}!bas", ctx), z3.Int(f"{n}!haut", ctx)
                    # Un seuil que tout le domaine franchit ne dit rien : il est exclu d'office.
                    self.contraintes += [bas > v.minimum, bas <= v.maximum, haut >= v.minimum, haut < v.maximum]
                    if sens_unique:
                        sens = z3.Bool(f"{prefixe}!sens!{v.nom}", ctx)
                        self.contraintes += [z3.Implies(bas_actif, sens), z3.Implies(haut_actif, z3.Not(sens))]
                    clause[v.nom] = (bas_actif, bas, haut_actif, haut)
                    actifs += [bas_actif, haut_actif]
                elif v.genre == BOOLEEN:
                    clause[v.nom] = (z3.Bool(f"{n}?", ctx), z3.Bool(f"{n}!vrai", ctx))
                    actifs.append(clause[v.nom][0])
                else:
                    rang = z3.Int(f"{n}!rang", ctx)
                    clause[v.nom] = (z3.Bool(f"{n}?", ctx), z3.Bool(f"{n}!egal", ctx), rang)
                    self.contraintes += [rang >= 0, rang < len(v.valeurs)]
                    actifs.append(clause[v.nom][0])
            self.clauses.append(clause)
        if actifs:
            self.contraintes.append(z3.PbLe([(a, 1) for a in actifs], conditions))

    def sortie(self, valeurs: Mapping[str, Any]) -> z3.BoolRef:
        """Décision du gabarit pour des valeurs, constantes ou symboliques."""
        clauses = [z3.BoolVal(False, self.espace.ctx)]
        for presente, clause in zip(self.presentes, self.clauses, strict=True):
            termes = [presente]
            for nom, inconnues in clause.items():
                x = valeurs[nom]
                if len(inconnues) == 4:
                    bas_actif, bas, haut_actif, haut = inconnues
                    termes += [z3.Or(z3.Not(bas_actif), x >= bas), z3.Or(z3.Not(haut_actif), x <= haut)]
                elif len(inconnues) == 2:
                    termes.append(z3.Or(z3.Not(inconnues[0]), x == inconnues[1]))
                else:
                    termes.append(z3.Or(z3.Not(inconnues[0]), (x == inconnues[2]) == inconnues[1]))
            clauses.append(z3.And(termes))
        return z3.Or(clauses)

    def lire(self, modele: z3.ModelRef) -> Regle:
        def vrai(terme: Any) -> bool:
            return z3.is_true(modele.eval(terme, model_completion=True))

        def nombre(terme: Any) -> int:
            return modele.eval(terme, model_completion=True).as_long()

        clauses = []
        valeurs = {v.nom: v.valeurs for v in self.espace.variables}
        for presente, clause in zip(self.presentes, self.clauses, strict=True):
            if not vrai(presente):
                continue
            conditions = []
            for nom, i in clause.items():
                if len(i) == 4:
                    bas, haut = nombre(i[1]) if vrai(i[0]) else None, nombre(i[3]) if vrai(i[2]) else None
                    if bas is not None and bas == haut:
                        conditions.append(Condition(nom, "==", bas))
                        continue
                    conditions += [Condition(nom, signe, b) for signe, b in ((">=", bas), ("<=", haut)) if b is not None]
                elif vrai(i[0]) and len(i) == 2:
                    conditions.append(Condition(nom, "==", vrai(i[1])))
                elif vrai(i[0]):
                    conditions.append(Condition(nom, "==" if vrai(i[1]) else "!=", valeurs[nom][nombre(i[2])]))
            clauses.append(tuple(conditions))
        return Regle(tuple(sorted(set(clauses), key=lambda c: [(x.variable, x.operateur, str(x.valeur)) for x in c])))


class _Recherche:
    """Un apprentissage : exigences accumulées et gabarit courant, du plus petit au plus grand."""

    def __init__(self, moteur: MoteurReglesCegis, specification: Specification | None, oracle: Oracle | None) -> None:
        self.moteur, self.espace = moteur, moteur._espace
        self.fin = time.monotonic() + moteur.budget_s
        self.specification = None if specification is None else self._formule(specification(self.espace.symboles))
        self.invariants = [self._formule(i(self.espace.symboles, self.espace.decision)) for i in moteur._invariants]
        self.oracle = oracle
        self.connus: dict[tuple, bool] = {}
        self.exigences: list[Callable[[_Gabarit], z3.BoolRef]] = []
        self.contre_exemples: list[dict[str, Any]] = []
        self.questions = self.iterations = 0
        conditions, clauses = moteur.conditions_max, moteur.clauses_max
        self.tailles = [(0, 0), (1, 0)] + [(k, s) for s in range(1, conditions + 1) for k in range(1, min(s, clauses) + 1)]
        self.solveur: z3.Solver | None = None
        self.gabarit: _Gabarit | None = None

    def _formule(self, formule: Any) -> z3.BoolRef:
        if isinstance(formule, bool):
            return z3.BoolVal(formule, self.espace.ctx)
        if not z3.is_bool(formule):
            raise ErreurSynthese("une spécification ou un invariant doit rendre une formule booléenne Z3")
        return formule

    # -- Z3 -----------------------------------------------------------------------------------------------------------

    def _solveur(self, *contraintes: z3.BoolRef) -> z3.Solver:
        solveur = z3.SimpleSolver(ctx=self.espace.ctx)
        solveur.set("random_seed", 0)
        solveur.add(*contraintes)
        return solveur

    def _modele(self, solveur: z3.Solver) -> z3.ModelRef | None:
        reste = self.fin - time.monotonic()
        if reste <= 0:
            raise _BudgetEpuise
        solveur.set("timeout", max(1, int(reste * 1000)))
        issue = solveur.check()
        if issue == z3.unknown:
            raise _BudgetEpuise
        return solveur.model() if issue == z3.sat else None

    def _chercher(self, *contraintes: z3.BoolRef) -> dict[str, Any] | None:
        modele = self._modele(self._solveur(self.espace.domaine, *contraintes))
        return None if modele is None else self.espace.lire(modele)

    # -- exigences ----------------------------------------------------------------------------------------------------

    def _exiger(self, exigence: Callable[[_Gabarit], z3.BoolRef]) -> None:
        self.exigences.append(exigence)
        if self.solveur is not None:
            self.solveur.add(exigence(self.gabarit))

    def ajouter_exemple(self, situation: dict[str, Any], decision: bool) -> None:
        cle = tuple(situation.values())
        if cle in self.connus:
            if self.connus[cle] != decision:
                raise _Contradiction(f"deux décisions opposées pour {situation}")
            return
        for invariant in self.invariants:
            if not self.espace.evaluer(invariant, situation, decision):
                raise _Contradiction(f"la décision {decision} pour {situation} viole un garde-fou")
        self.connus[cle] = decision
        valeurs = {nom.decl().name()[2:]: valeur for nom, valeur in self.espace.substitution(situation)}
        self._exiger(lambda g: g.sortie(valeurs) == decision)

    def _exiger_invariant(self, invariant: z3.BoolRef, situation: dict[str, Any]) -> None:
        paires = self.espace.substitution(situation)
        valeurs = {terme.decl().name()[2:]: valeur for terme, valeur in paires}
        self._exiger(lambda g: z3.substitute(invariant, *paires, (self.espace.decision, g.sortie(valeurs))))

    def _frontieres(self, predicat: Callable[[dict[str, Any]], bool], situation: dict[str, Any]) -> list[dict[str, Any]]:
        """Pour chaque entier, les deux valeurs voisines entre lesquelles ``predicat`` bascule.

        Sans elles, chaque contre-exemple ne déplacerait un seuil que d'une unité.
        """
        points, ici = [], predicat(situation)
        for v in self.espace.variables:
            if v.genre != ENTIER:
                continue
            for bout in (v.minimum, v.maximum):
                proche, loin = situation[v.nom], bout
                if predicat({**situation, v.nom: loin}) == ici:
                    continue
                while abs(proche - loin) > 1:
                    milieu = (proche + loin) // 2
                    if predicat({**situation, v.nom: milieu}) == ici:
                        proche = milieu
                    else:
                        loin = milieu
                points += [{**situation, v.nom: proche}, {**situation, v.nom: loin}]
        return points

    def _pousser(self, situation: dict[str, Any], a: Regle, b: Regle) -> dict[str, Any]:
        """Déplace la question au coin de la zone où les deux règles s'opposent.

        Une règle où chaque entier joue dans un seul sens change d'avis le long de coins : une réponse y écarte toute une
        famille de rivales, là où un point quelconque n'écarterait qu'un seuil à la fois.
        """
        def opposees(valeur: int, nom: str) -> bool:
            essai = {**situation, nom: valeur}
            return a.decider(essai) != b.decider(essai)

        for v in self.espace.variables:
            if v.genre != ENTIER:
                continue
            bout = next((x for x in (v.maximum, v.minimum) if opposees(x, v.nom)), None)
            if bout is None:
                bout, dehors = situation[v.nom], v.maximum
                while dehors - bout > 1:
                    milieu = (bout + dehors) // 2
                    bout, dehors = (milieu, dehors) if opposees(milieu, v.nom) else (bout, milieu)
            situation = {**situation, v.nom: bout}
        return situation

    def _demander(self, situation: dict[str, Any]) -> bool:
        cle = tuple(situation.values())
        if cle not in self.connus:
            if time.monotonic() >= self.fin:
                raise _BudgetEpuise
            self.questions += 1
            reponse = self.oracle(dict(situation))
            if not isinstance(reponse, bool):
                raise ErreurSynthese("l'oracle doit répondre True ou False")
            self.ajouter_exemple(situation, reponse)
        return self.connus[cle]

    def _trancher(self, situation: dict[str, Any]) -> bool:
        return self.espace.evaluer(self.specification, situation)

    # -- boucle -------------------------------------------------------------------------------------------------------

    def proposer(self) -> Regle | None:
        """Règle la plus courte conforme aux exigences ; ``None`` si le gabarit le plus large ne suffit pas."""
        while self.tailles:
            if self.solveur is None:
                self.gabarit = _Gabarit(self.espace, *self.tailles[0], "p", self.oracle is not None)
                self.solveur = self._solveur(*self.gabarit.contraintes, *(e(self.gabarit) for e in self.exigences))
            modele = self._modele(self.solveur)
            if modele is not None:
                return self.gabarit.lire(modele)
            # Une exigence de plus ne rendra jamais ce gabarit de nouveau possible.
            self.tailles.pop(0)
            self.solveur = None
        return None

    def _refuter_par_invariant(self, regle: Regle) -> bool:
        formule = self.espace.formule(regle)
        for invariant in self.invariants:
            viole = self._chercher(z3.Not(z3.substitute(invariant, (self.espace.decision, formule))))
            if viole is not None:
                self.contre_exemples.append(viole)
                voisins = self._frontieres(lambda s, i=invariant: self.espace.evaluer(i, s, regle.decider(s)), viole)
                for situation in (viole, *voisins):
                    self._exiger_invariant(invariant, situation)
                return True
        return False

    def _refuter_par_specification(self, regle: Regle) -> bool:
        ecart = self._chercher(self.espace.formule(regle) != self.specification)
        if ecart is None:
            return False
        self.contre_exemples.append(ecart)
        # Là où la spécification bascule, puis là où l'erreur de la règle commence et finit.
        bascules = self._frontieres(self._trancher, ecart)
        erreurs = self._frontieres(lambda s: regle.decider(s) != self._trancher(s), ecart)
        for situation in (ecart, *bascules, *erreurs):
            self.ajouter_exemple(situation, self._trancher(situation))
        return True

    def _refuter_par_oracle(self, regle: Regle) -> bool:
        """Cherche une autre règle conforme à tout et une situation qui les départage ; la pose à l'oracle.

        La rivale peut avoir toute la taille permise : sans cela, une règle trop courte passerait pour la seule possible.
        Chaque entier y joue dans un seul sens : une clause « montant == 123456 », ou le trou laissé par « montant <= 5 ou
        montant >= 7 », échapperait à toute série de questions.
        """
        rival = _Gabarit(self.espace, self.moteur.clauses_max, self.moteur.conditions_max, "r", True)
        modele = self._modele(self._solveur(
            self.espace.domaine, *rival.contraintes, *(e(rival) for e in self.exigences),
            rival.sortie(self.espace.termes) != self.espace.formule(regle)))
        if modele is None:
            return False
        question = self._pousser(self.espace.lire(modele), regle, rival.lire(modele))
        if self._demander(question) != regle.decider(question):
            self.contre_exemples.append(question)
        self._frontieres(self._demander, question)
        return True

    def conduire(self) -> tuple[str, Regle | None, str]:
        """Boucle jusqu'à la preuve, la contradiction ou la fin du budget."""
        regle = None
        try:
            if self.specification is not None:
                for invariant in self.invariants:
                    viole = self._chercher(z3.Not(z3.substitute(invariant, (self.espace.decision, self.specification))))
                    if viole is not None:
                        raise _Contradiction(f"la spécification viole un garde-fou pour {viole}")
            for situation, decision in self.moteur._exemples:
                if self.specification is not None and self._trancher(situation) != decision:
                    raise _Contradiction(f"un exemple contredit la spécification : {situation}")
                self.ajouter_exemple(situation, decision)
            while (regle := self.proposer()) is not None:
                self.iterations += 1
                if self._refuter_par_invariant(regle):
                    continue
                if self.specification is not None:
                    if self._refuter_par_specification(regle):
                        continue
                    return PROUVEE_EQUIVALENTE, regle, "aucune situation du domaine ne les distingue"
                if self.oracle is not None:
                    if self._refuter_par_oracle(regle):
                        continue
                    return UNIQUE_DANS_LE_GABARIT, regle, (f"toute règle conforme d'au plus {self.moteur.clauses_max} "
                                                           f"clauses et {self.moteur.conditions_max} conditions, où "
                                                           "chaque entier joue dans un seul sens, décide comme elle")
                return CONFORME_AUX_EXEMPLES, regle, "aucune règle plus courte ne convient ; rien n'est prouvé au-delà"
        except _Contradiction as erreur:
            return CONTRADICTION, None, str(erreur)
        except _BudgetEpuise:
            return BUDGET_EPUISE, None, f"pas de conclusion en {self.moteur.budget_s:g} s"
        return HORS_GABARIT, None, (f"aucune règle d'au plus {self.moteur.clauses_max} clauses et "
                                    f"{self.moteur.conditions_max} conditions ne convient")


class MoteurReglesCegis:
    """Moteur d'apprentissage : il garde ses exemples et sa règle d'un appel à l'autre.

    ``invariants`` : garde-fous (``lambda s, decision: z3.Implies(s["montant"] > 3000, z3.Not(decision))``) prouvés sur
    tout le domaine, quelle que soit la source. ``clauses_max`` et ``conditions_max`` fixent le gabarit : plus il est
    large, plus la conclusion face à un oracle est forte, mais plus il pose de questions et plus la preuve est longue.
    """

    def __init__(self, variables: Sequence[Variable], *, invariants: Sequence[Invariant] = (), clauses_max: int = 3,
                 conditions_max: int = 6, budget_s: float = 30.0) -> None:
        noms = [v.nom for v in variables]
        if not noms or len(set(noms)) != len(noms) or not all(noms):
            raise ErreurSynthese("il faut au moins une variable, et des noms distincts")
        if not 1 <= clauses_max <= conditions_max or not budget_s > 0:
            raise ErreurSynthese("réglages incohérents : clauses, conditions ou budget")
        self.clauses_max, self.conditions_max, self.budget_s = clauses_max, conditions_max, budget_s
        self.variables = tuple(variables)
        self._espace = _Espace(variables, z3.Context())
        self._invariants = tuple(invariants)
        self._exemples: list[tuple[dict[str, Any], bool]] = []
        self._verrou = threading.RLock()  # un contexte Z3 ne sert qu'un fil à la fois
        self.regle: Regle | None = None
        self.resultat: Resultat | None = None

    @property
    def exemples(self) -> tuple[tuple[dict[str, Any], bool], ...]:
        """Exemples donnés par l'utilisateur ; les contre-exemples trouvés par Z3 n'y figurent pas."""
        return tuple((dict(s), d) for s, d in self._exemples)

    def apprendre(self, exemples: Iterable[tuple[Situation, bool]] = (), *, specification: Specification | None = None,
                  oracle: Oracle | None = None) -> Resultat:
        """Ajoute des exemples et cherche la règle. En cas d'échec, exemples et règle d'avant sont conservés."""
        if specification is not None and oracle is not None:
            raise ErreurSynthese("donner une spécification ou un oracle, pas les deux")
        with self._verrou:
            avant = list(self._exemples)
            try:
                for situation, decision in exemples:
                    if not isinstance(decision, bool):
                        raise ErreurSynthese("une décision est True ou False")
                    self._exemples.append((self._espace.valider(situation), decision))
                depart = time.perf_counter()
                recherche = _Recherche(self, specification, oracle)
                statut, regle, motif = recherche.conduire()
            except BaseException:
                self._exemples = avant
                raise
            resultat = Resultat(statut, regle, motif, (self.clauses_max, self.conditions_max), recherche.iterations,
                                tuple(recherche.contre_exemples), len(recherche.connus), recherche.questions,
                                round((time.perf_counter() - depart) * 1000, 2))
            if resultat.acquis:
                self.regle, self.resultat = regle, resultat
            else:
                self._exemples = avant
            return resultat

    def corriger(self, situation: Situation, decision: bool, *, oracle: Oracle | None = None) -> Resultat:
        """Apprend d'une erreur constatée : la correction s'ajoute aux exemples, et tous restent respectés."""
        return self.apprendre([(situation, decision)], oracle=oracle)

    def decider(self, situation: Situation) -> bool:
        """Décision de la règle apprise."""
        if self.regle is None:
            raise ErreurSynthese("aucune règle apprise")
        return self.regle.decider(self._espace.valider(situation))

    def difference(self, a: Regle, b: Regle) -> dict[str, Any] | None:
        """Une situation où deux règles décident autrement ; ``None`` si elles sont prouvées équivalentes."""
        with self._verrou:
            solveur = z3.SimpleSolver(ctx=self._espace.ctx)
            solveur.set("timeout", int(self.budget_s * 1000))
            solveur.add(self._espace.domaine, self._espace.formule(a) != self._espace.formule(b))
            issue = solveur.check()
            if issue == z3.unknown:
                raise ErreurSynthese("Z3 n'a pas conclu dans le budget")
            return self._espace.lire(solveur.model()) if issue == z3.sat else None

    def _contenu(self) -> dict[str, Any]:
        return {"variables": [[v.nom, v.genre, v.minimum, v.maximum, list(v.valeurs)] for v in self.variables],
                "statut": self.resultat.statut, "regle": self.regle.en_listes(), "motif": self.resultat.motif,
                "exemples": [[s, d] for s, d in self._exemples], "garde_fous": len(self._invariants)}

    def certificat(self) -> dict[str, Any]:
        """Règle, exemples et portée, avec leur SHA-256. Le sceau détecte une altération, il ne prouve pas l'auteur."""
        if self.regle is None:
            raise ErreurSynthese("aucune règle apprise")
        contenu = self._contenu()
        return {**contenu, "sha256": _sceau(contenu)}


def _sceau(contenu: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(contenu, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def controler_certificat(certificat: Mapping[str, Any], *, specification: Specification | None = None,
                         budget_s: float = 30.0) -> tuple[bool, str]:
    """Contrôle un certificat sans croire son statut : sceau, exemples rejoués et, si elle est donnée, preuve refaite."""
    contenu = {cle: valeur for cle, valeur in certificat.items() if cle != "sha256"}
    try:
        if _sceau(contenu) != certificat["sha256"]:
            return False, "sceau faux"
        variables = [Variable(n, g, bas, haut, tuple(valeurs)) for n, g, bas, haut, valeurs in contenu["variables"]]
        regle = Regle.depuis_listes(contenu["regle"])
        if any(regle.decider(situation) != decision for situation, decision in contenu["exemples"]):
            return False, "la règle contredit un de ses exemples"
        if specification is None:
            return (False, "spécification requise pour refaire la preuve") if contenu["statut"] == PROUVEE_EQUIVALENTE \
                else (True, "sceau et exemples conformes")
        espace = _Espace(variables, z3.Context())
        solveur = z3.SimpleSolver(ctx=espace.ctx)
        solveur.set("timeout", int(budget_s * 1000))
        solveur.add(espace.domaine, espace.formule(regle) != specification(espace.symboles))
        issue = solveur.check()
    except (KeyError, TypeError, ValueError) as erreur:
        return False, f"certificat illisible : {erreur}"
    if issue == z3.sat:
        return False, f"la règle s'écarte de la spécification pour {espace.lire(solveur.model())}"
    return (True, "équivalence prouvée de nouveau") if issue == z3.unsat else (False, "Z3 n'a pas conclu")


# ---------------------------------------------------------------------------------------------------------------------
# Démonstration
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CasDemo:
    """Politique fictive à retrouver."""

    nom: str
    variables: tuple[Variable, ...]
    specification: Specification
    invariants: tuple[Invariant, ...] = field(default=())


def cas_de_demonstration() -> tuple[CasDemo, ...]:
    """Trois politiques fictives de cabinet, de la plus simple à la plus riche. Montants en centimes."""
    montant = entier("montant", 0, 100_000_000)
    zone = categorie("zone", ("FR", "UE", "HORS_UE"))
    return (
        CasDemo("seuil de double validation", (montant, booleen("valide")),
                lambda s: z3.And(s["montant"] >= 300_000, z3.Not(s["valide"]))),
        CasDemo("relance d'impayé", (montant, entier("retard_jours", 0, 3650), booleen("litige")),
                lambda s: z3.And(s["retard_jours"] > 30, s["montant"] >= 5_000, z3.Not(s["litige"]))),
        CasDemo("virement à bloquer", (montant, booleen("iban_modifie"), zone),
                lambda s: z3.Or(z3.And(s["iban_modifie"], s["montant"] >= 100_000),
                                z3.And(s["zone"] == "HORS_UE", s["montant"] >= 1_000_000)),
                (lambda s, d: z3.Implies(s["montant"] < 1_000, z3.Not(d)),)),
    )


def mesurer() -> list[dict[str, Any]]:
    """Apprend chaque politique par spécification, puis par questions à un oracle qui la cache."""
    bilan = []
    for cas in cas_de_demonstration():
        ligne: dict[str, Any] = {"politique": cas.nom}
        for source in ("specification", "oracle"):
            moteur = MoteurReglesCegis(cas.variables, invariants=cas.invariants)
            espace = moteur._espace
            formule = cas.specification(espace.symboles)
            argument = cas.specification if source == "specification" else lambda s, e=espace, f=formule: e.evaluer(f, s)
            resultat = moteur.apprendre(**{source: argument})
            ligne[source] = {"statut": resultat.statut, "regle": str(resultat.regle), "iterations": resultat.iterations,
                             "exemples": resultat.exemples, "questions": resultat.questions, "ms": resultat.duree_ms}
        bilan.append(ligne)
    return bilan


if __name__ == "__main__":
    print(json.dumps(mesurer(), ensure_ascii=False, indent=2))
