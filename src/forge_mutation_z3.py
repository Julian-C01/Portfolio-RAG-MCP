"""Forge de mutations (étape 137) : mesurer ce qu'une suite de tests laisse passer, et fabriquer les tests qui manquent.

Une règle métier est altérée, un défaut à la fois (borne décalée, signe inversé, garde retirée, constante changée d'une
unité), et la suite de tests est rejouée sur chaque mutant. Pour ceux qu'elle n'a pas vus, Z3 compare la règle et le mutant
sur **tout** le domaine déclaré :

* ``SURVIVANT`` : une entrée les sépare. Elle est rejouée sur le vrai code avant d'être rendue, prête à devenir un test.
* ``EQUIVALENT`` : Z3 prouve qu'aucune entrée ne les sépare. Le mutant sort du calcul.
* ``INDETERMINE`` : ni preuve ni entrée trouvée. Il compte contre la suite, par prudence.

Le score est la part des mutants détectés parmi les non-équivalents.

La règle n'est jamais modifiée sur le disque : son code est remplacé en mémoire le temps d'un essai, puis rétabli. Comme c'est
la même fonction pour tout le processus, les vrais tests du dépôt la voient mutée, mais il ne faut pas l'utiliser ailleurs
pendant ce temps.

Limites assumées : Z3 lit un sous-ensemble de Python (entiers, booléens, constantes, ``if``, ``for`` sur une suite fixe,
appels à d'autres règles du même sous-ensemble). Hors de là, seule la recherche au hasard, dirigée vers les bornes, cherche une
entrée, et aucune équivalence n'est prouvée. Les constantes définies hors de la fonction ne sont pas altérées. Un score de
100 % dit que ces défauts-là sont vus, pas que la règle est juste.

Essai : ``python -m src.forge_mutation_z3 src.parefeu_rgpd_rust:luhn_valide tests/test_parefeu_rgpd_rust.py``, ou sans argument
pour la démonstration.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import copy
import hashlib
import importlib
import inspect
import io
import json
import operator
import random
import sys
import textwrap
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from itertools import product
from types import CodeType, FunctionType
from typing import Any

import z3

TUE, SURVIVANT, EQUIVALENT, INDETERMINE = "TUE", "SURVIVANT", "EQUIVALENT", "INDETERMINE"
CHEMINS_MAX = 2_000
LIGNES_MAX = 200_000  # lignes exécutées par essai : au-delà, le mutant boucle et compte comme détecté
DELAI_Z3_MS = 5_000
ESSAIS_HASARD = 2_000

Domaine = Mapping[str, Any]
_ECHANGES = {
    ast.Lt: (ast.LtE, ast.Gt), ast.LtE: (ast.Lt, ast.Gt), ast.Gt: (ast.GtE, ast.Lt), ast.GtE: (ast.Gt, ast.Lt),
    ast.Eq: (ast.NotEq,), ast.NotEq: (ast.Eq,), ast.In: (ast.NotIn,), ast.NotIn: (ast.In,), ast.Is: (ast.IsNot,), ast.IsNot: (ast.Is,),
    ast.Add: (ast.Sub,), ast.Sub: (ast.Add,), ast.Mult: (ast.Add,), ast.FloorDiv: (ast.Mult,), ast.Div: (ast.Mult,),
    ast.Mod: (ast.FloorDiv,), ast.And: (ast.Or,), ast.Or: (ast.And,)}
_SIGNES = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=", ast.In: "in", ast.NotIn: "not in",
           ast.Is: "is", ast.IsNot: "is not", ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "//", ast.Div: "/",
           ast.Mod: "%", ast.And: "and", ast.Or: "or"}
_COMPARER = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Eq: operator.eq,
             ast.NotEq: operator.ne}


class ErreurForge(ValueError):
    """Règle ou suite qui ne permet pas la mesure."""


class _HorsPortee(Exception):
    """Construction que l'exécution symbolique ne sait pas lire."""


class _Boucle(BaseException):
    """Mutant arrêté : trop de lignes exécutées. Hors de ``Exception`` pour qu'aucune garde de la règle ne l'avale."""


@dataclass(frozen=True)
class Mutant:
    """Défaut injecté et son sort. ``contre_exemple`` : entrée, résultat de la règle, résultat du mutant."""

    ligne: int
    defaut: str
    statut: str
    contre_exemple: dict[str, Any] | None = None
    source: str = ""


@dataclass(frozen=True)
class Bilan:
    """Mesure d'une suite sur une règle."""

    regle: str
    mutants: tuple[Mutant, ...]

    def compte(self, statut: str) -> int:
        return sum(m.statut == statut for m in self.mutants)

    @property
    def score(self) -> float:
        """Part des mutants détectés, en pour cent, équivalents prouvés exclus."""
        utiles = len(self.mutants) - self.compte(EQUIVALENT)
        return round(100 * self.compte(TUE) / utiles, 1) if utiles else 100.0

    def en_dict(self) -> dict[str, Any]:
        """Contenu sérialisable, scellé en SHA-256."""
        contenu = {"regle": self.regle, "score": self.score, "mutants": [asdict(m) for m in self.mutants],
                   **{s.lower(): self.compte(s) for s in (TUE, SURVIVANT, EQUIVALENT, INDETERMINE)}}
        texte = json.dumps(contenu, ensure_ascii=False, sort_keys=True, default=str)
        return {**contenu, "sceau": hashlib.sha256(texte.encode()).hexdigest()}


# -- mutations ------------------------------------------------------------------------------------------------------------


def _arbre(regle: FunctionType) -> tuple[ast.FunctionDef, int]:
    """Définition de la règle, sans décor ni annotation, et décalage de ses numéros de ligne dans le fichier."""
    if not isinstance(regle, FunctionType) or regle.__closure__ or hasattr(regle, "__wrapped__"):
        raise ErreurForge("il faut une fonction écrite en Python, sans fermeture ni décorateur")
    try:
        lignes, debut = inspect.getsourcelines(regle)
        noeud = ast.parse(textwrap.dedent("".join(lignes))).body[0]
    except (OSError, SyntaxError, IndexError) as erreur:
        raise ErreurForge(f"source illisible : {erreur}") from erreur
    if not isinstance(noeud, ast.FunctionDef) or noeud.decorator_list:
        raise ErreurForge("il faut une fonction écrite en Python, sans fermeture ni décorateur")
    if ast.get_docstring(noeud) is not None:
        noeud.body[0] = ast.copy_location(ast.Pass(), noeud.body[0])
    return noeud, debut - 1


def _defauts(noeud: ast.AST) -> Iterator[tuple[str, Callable[[ast.AST], None]]]:
    """Défauts possibles sur un nœud : description, et geste qui l'applique à une copie du nœud."""
    if isinstance(noeud, ast.Compare):
        for rang, signe in enumerate(noeud.ops):
            for autre in _ECHANGES[type(signe)]:
                yield f"{_SIGNES[type(signe)]} devient {_SIGNES[autre]}", lambda n, r=rang, a=autre: n.ops.__setitem__(r, a())
    elif isinstance(noeud, (ast.BinOp, ast.BoolOp, ast.AugAssign)):
        for autre in _ECHANGES.get(type(noeud.op), ()):
            yield f"{_SIGNES[type(noeud.op)]} devient {_SIGNES[autre]}", lambda n, a=autre: setattr(n, "op", a())
    elif isinstance(noeud, ast.UnaryOp) and isinstance(noeud.op, (ast.Not, ast.USub)):
        neutre = ast.Not if isinstance(noeud.op, ast.Not) else ast.UAdd
        def _retirer(n: ast.AST) -> None:
            n.op = neutre()
            if neutre is ast.Not:
                n.operand = ast.copy_location(ast.UnaryOp(ast.Not(), n.operand), n)
        yield "négation retirée" if neutre is ast.Not else "signe moins retiré", _retirer
    elif isinstance(noeud, ast.Constant) and isinstance(noeud.value, bool):
        yield f"{noeud.value} devient {not noeud.value}", lambda n: setattr(n, "value", not n.value)
    elif isinstance(noeud, ast.Constant) and isinstance(noeud.value, int):
        for pas in (1, -1):
            yield f"{noeud.value} devient {noeud.value + pas}", lambda n, p=pas: setattr(n, "value", n.value + p)
    elif isinstance(noeud, ast.Name) and noeud.id in ("min", "max"):
        autre = "max" if noeud.id == "min" else "min"
        yield f"{noeud.id} devient {autre}", lambda n: setattr(n, "id", autre)
    elif isinstance(noeud, ast.If) and all(isinstance(i, ast.Raise) for i in noeud.body):
        yield "garde retirée", lambda n: setattr(n, "body", [ast.copy_location(ast.Pass(), n)])


def _mutants(regle: FunctionType) -> Iterator[tuple[int, str, ast.FunctionDef]]:
    """Ligne dans le fichier, description et arbre de chaque mutant, dans un ordre fixe."""
    origine, decalage = _arbre(regle)
    hors_corps = {id(n) for n in ast.walk(origine.args)} | ({id(n) for n in ast.walk(origine.returns)} if origine.returns else set())
    for rang, noeud in enumerate(list(ast.walk(origine))):
        if id(noeud) in hors_corps:
            continue
        for defaut, appliquer in _defauts(noeud):
            arbre = copy.deepcopy(origine)
            appliquer(next(n for i, n in enumerate(ast.walk(arbre)) if i == rang))
            yield noeud.lineno + decalage, defaut, arbre


def _compiler(arbre: ast.FunctionDef, regle: FunctionType) -> CodeType:
    nu = copy.deepcopy(arbre)
    nu.returns = None
    for argument in ast.walk(nu.args):
        if isinstance(argument, ast.arg):
            argument.annotation = None
    nu.args.defaults, nu.args.kw_defaults = [], [None] * len(nu.args.kwonlyargs)
    espace: dict[str, Any] = {}
    exec(compile(ast.fix_missing_locations(ast.Module([nu], [])), f"<mutant de {regle.__name__}>", "exec"), espace)  # noqa: S102
    return espace[regle.__name__].__code__


@contextlib.contextmanager
def _remplacee(regle: FunctionType, code: CodeType) -> Iterator[None]:
    """Code de la règle remplacé, et borné en nombre de lignes ; rétabli quoi qu'il arrive."""
    origine, ancienne, restantes = regle.__code__, sys.gettrace(), LIGNES_MAX

    def compter(_cadre: Any, evenement: str, _argument: Any) -> Any:
        nonlocal restantes
        restantes -= evenement == "line"
        if restantes < 0:
            raise _Boucle
        return compter

    regle.__code__ = code
    sys.settrace(lambda cadre, *_: compter if cadre.f_code is code else None)
    try:
        yield
    finally:
        sys.settrace(ancienne)
        regle.__code__ = origine


def _issue(regle: FunctionType, entree: Mapping[str, Any], code: CodeType | None = None) -> tuple[str, Any]:
    """Ce que la règle fait d'une entrée : valeur rendue, ou nom de l'exception levée."""
    try:
        with _remplacee(regle, code or regle.__code__):
            return "rend", regle(**entree)
    except _Boucle:
        return "boucle", None
    except Exception as erreur:  # noqa: BLE001 - une règle peut lever n'importe quoi
        return "lève", type(erreur).__name__


# -- exécution symbolique -------------------------------------------------------------------------------------------------


def _symbolique(valeur: Any) -> bool:
    return isinstance(valeur, z3.ExprRef)


def _nombre(valeur: Any) -> Any:
    """Entier, symbolique ou non : un booléen vaut 0 ou 1, comme en Python."""
    if _symbolique(valeur):
        return z3.If(valeur, z3.IntVal(1), z3.IntVal(0)) if z3.is_bool(valeur) else valeur
    if isinstance(valeur, int):
        return int(valeur)
    raise _HorsPortee(f"valeur non entière : {valeur!r}")


def _verite(valeur: Any) -> Any:
    if _symbolique(valeur):
        return valeur if z3.is_bool(valeur) else valeur != 0
    return bool(valeur)


def _egales(a: Any, b: Any) -> Any:
    """Égalité au sens de Python, symbolique s'il le faut."""
    if isinstance(a, tuple) and isinstance(b, tuple):
        return len(a) == len(b) and _et([_egales(x, y) for x, y in zip(a, b, strict=True)])
    if not _symbolique(a) and not _symbolique(b):
        return a == b
    if not all(_symbolique(x) or isinstance(x, int) for x in (a, b)):
        return False
    return _nombre(a) == _nombre(b)


def _et(termes: Sequence[Any]) -> Any:
    if any(not _symbolique(t) and not t for t in termes):
        return False
    restants = [t for t in termes if _symbolique(t)]
    return z3.And(restants) if restants else True


class _Chemins:
    """Parcourt une règle chemin par chemin. Un état est une liste de conditions et les variables locales."""

    def __init__(self, globales: Mapping[str, Any], profondeur: int = 0) -> None:
        self.globales, self.profondeur, self.ouverts, self.affectes = globales, profondeur, 0, set()

    def executer(self, arbre: ast.FunctionDef, conditions: list, locales: dict[str, Any]) -> list[tuple[list, str, Any]]:
        """Conditions et issue (``rend`` ou ``lève``) de chaque chemin."""
        self.affectes = {n.id for n in ast.walk(arbre) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        finis = []
        for etat, issue in self._bloc(arbre.body, conditions, locales):
            finis.append((etat[0], *(issue or ("rend", None))))
        return finis

    def _bloc(self, instructions: Sequence[ast.stmt], conditions: list, locales: dict) -> Iterator[tuple[tuple, Any]]:
        if not instructions:
            yield (conditions, locales), None
            return
        for (suite, variables), issue in self._instruction(instructions[0], conditions, locales):
            if issue is None:
                yield from self._bloc(instructions[1:], suite, variables)
            else:
                yield (suite, variables), issue

    def _instruction(self, i: ast.stmt, conditions: list, locales: dict) -> Iterator[tuple[tuple, Any]]:
        if isinstance(i, ast.Pass):
            yield (conditions, locales), None
        elif isinstance(i, ast.Raise) and i.exc is not None:
            exception = i.exc.func if isinstance(i.exc, ast.Call) else i.exc
            if not isinstance(exception, ast.Name):
                raise _HorsPortee("exception calculée")
            yield (conditions, locales), ("lève", exception.id)
        elif isinstance(i, ast.Return):
            for suite, valeur in self._valeur(i.value or ast.Constant(None), conditions, locales):
                yield (suite, locales), valeur if isinstance(valeur, _Levee) else ("rend", valeur)
        elif isinstance(i, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and getattr(i, "value", None) is not None:
            cible = i.targets[0] if isinstance(i, ast.Assign) and len(i.targets) == 1 else getattr(i, "target", None)
            source = ast.BinOp(cible, i.op, i.value) if isinstance(i, ast.AugAssign) else i.value
            for suite, valeur in self._valeur(source, conditions, locales):
                yield ((suite, locales), valeur) if isinstance(valeur, _Levee) else ((suite, self._lier(cible, valeur, locales)), None)
        elif isinstance(i, ast.If):
            for suite, test in self._valeur(i.test, conditions, locales):
                if isinstance(test, _Levee):
                    yield (suite, locales), test
                    continue
                for branche, corps in ((_verite(test), i.body), (_non(_verite(test)), i.orelse)):
                    if (admis := self._ajouter(suite, branche)) is not None:
                        yield from self._bloc(corps, admis, locales)
        elif isinstance(i, ast.For) and not i.orelse and not any(isinstance(n, (ast.Break, ast.Continue)) for n in ast.walk(i)):
            for suite, elements in self._valeur(i.iter, conditions, locales):
                if isinstance(elements, _Levee):
                    yield (suite, locales), elements
                elif not isinstance(elements, (tuple, list, range, str)) or len(elements) > 64:
                    raise _HorsPortee("boucle sur une suite inconnue ou trop longue")
                else:
                    yield from self._tours(i, list(elements), suite, locales)
        else:
            raise _HorsPortee(type(i).__name__)

    def _tours(self, boucle: ast.For, elements: list, conditions: list, locales: dict) -> Iterator[tuple[tuple, Any]]:
        if not elements:
            yield (conditions, locales), None
            return
        for (suite, variables), issue in self._bloc(boucle.body, conditions, self._lier(boucle.target, elements[0], locales)):
            if issue is None:
                yield from self._tours(boucle, elements[1:], suite, variables)
            else:
                yield (suite, variables), issue

    def _lier(self, cible: Any, valeur: Any, locales: dict) -> dict:
        if isinstance(cible, ast.Name):
            return {**locales, cible.id: valeur}
        if isinstance(cible, ast.Tuple) and isinstance(valeur, (tuple, list)) and len(cible.elts) == len(valeur):
            for nom, element in zip(cible.elts, valeur, strict=True):
                locales = self._lier(nom, element, locales)
            return locales
        raise _HorsPortee("affectation")

    def _ajouter(self, conditions: list, nouvelle: Any) -> list | None:
        """Conditions augmentées, ou ``None`` si la branche est fermée d'avance."""
        if _symbolique(nouvelle):
            nouvelle = z3.simplify(nouvelle)
            nouvelle = True if z3.is_true(nouvelle) else False if z3.is_false(nouvelle) else nouvelle
        if not _symbolique(nouvelle):
            return conditions if nouvelle else None
        self.ouverts += 1
        if self.ouverts > CHEMINS_MAX:
            raise _HorsPortee("trop de chemins")
        return [*conditions, nouvelle]

    def _toutes(self, noeuds: Sequence[ast.expr], conditions: list, locales: dict) -> Iterator[tuple[list, Any]]:
        """Valeurs d'une suite d'expressions, évaluées de gauche à droite ; s'arrête à la première exception."""
        if not noeuds:
            yield conditions, []
            return
        for suite, tete in self._valeur(noeuds[0], conditions, locales):
            if isinstance(tete, _Levee):
                yield suite, tete
                continue
            for fin, reste in self._toutes(noeuds[1:], suite, locales):
                yield fin, reste if isinstance(reste, _Levee) else [tete, *reste]

    def _valeur(self, n: ast.expr, conditions: list, locales: dict) -> Iterator[tuple[list, Any]]:
        if isinstance(n, ast.Constant):
            yield conditions, n.value
        elif isinstance(n, ast.Name):
            if n.id not in locales and (n.id in self.affectes or n.id not in self.globales):
                raise _HorsPortee(f"nom inconnu : {n.id}")
            yield conditions, locales.get(n.id, self.globales.get(n.id))
        elif isinstance(n, (ast.Tuple, ast.List)):
            for suite, valeurs in self._toutes(n.elts, conditions, locales):
                yield suite, valeurs if isinstance(valeurs, _Levee) else tuple(valeurs)
        elif isinstance(n, ast.BoolOp):
            yield from self._court_circuit(n, 0, conditions, locales)
        elif isinstance(n, ast.IfExp):
            for suite, test in self._valeur(n.test, conditions, locales):
                if isinstance(test, _Levee):
                    yield suite, test
                    continue
                for branche, choix in ((_verite(test), n.body), (_non(_verite(test)), n.orelse)):
                    if (admis := self._ajouter(suite, branche)) is not None:
                        yield from self._valeur(choix, admis, locales)
        elif isinstance(n, ast.UnaryOp):
            for suite, valeur in self._valeur(n.operand, conditions, locales):
                if not isinstance(valeur, _Levee):
                    valeur = (_non(_verite(valeur)) if isinstance(n.op, ast.Not) else -_nombre(valeur) if isinstance(n.op, ast.USub)
                              else _nombre(valeur))
                yield suite, valeur
        elif isinstance(n, ast.BinOp):
            for suite, valeurs in self._toutes([n.left, n.right], conditions, locales):
                if isinstance(valeurs, _Levee):
                    yield suite, valeurs
                else:
                    yield from self._calcul(type(n.op), *map(_nombre, valeurs), suite)
        elif isinstance(n, ast.Compare):
            if not all(isinstance(c, (ast.Name, ast.Constant)) for c in n.comparators[1:]):
                raise _HorsPortee("comparaison chaînée : la fin n'est pas toujours évaluée")
            for suite, valeurs in self._toutes([n.left, *n.comparators], conditions, locales):
                yield suite, valeurs if isinstance(valeurs, _Levee) else _et(
                    [self._comparer(type(op), a, b) for op, a, b in zip(n.ops, valeurs, valeurs[1:], strict=False)])
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and not n.keywords:
            for suite, valeurs in self._toutes(n.args, conditions, locales):
                if isinstance(valeurs, _Levee):
                    yield suite, valeurs
                else:
                    yield from self._appel(locales.get(n.func.id, self.globales.get(n.func.id)), n.func.id, valeurs, suite)
        else:
            raise _HorsPortee(type(n).__name__)

    def _court_circuit(self, n: ast.BoolOp, rang: int, conditions: list, locales: dict) -> Iterator[tuple[list, Any]]:
        """``and`` et ``or`` rendent le premier terme décisif, sans évaluer la suite."""
        for suite, valeur in self._valeur(n.values[rang], conditions, locales):
            if isinstance(valeur, _Levee) or rang == len(n.values) - 1:
                yield suite, valeur
                continue
            decisif = _verite(valeur) if isinstance(n.op, ast.Or) else _non(_verite(valeur))
            if (admis := self._ajouter(suite, decisif)) is not None:
                yield admis, valeur
            if (admis := self._ajouter(suite, _non(decisif))) is not None:
                yield from self._court_circuit(n, rang + 1, admis, locales)

    def _calcul(self, op: type, a: Any, b: Any, conditions: list) -> Iterator[tuple[list, Any]]:
        if op in (ast.Add, ast.Sub, ast.Mult):
            yield conditions, {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}[op](a, b)
        elif op in (ast.FloorDiv, ast.Mod):
            if (nul := self._ajouter(conditions, b == 0)) is not None:
                yield nul, _Levee(("lève", "ZeroDivisionError"))
            if (admis := self._ajouter(conditions, b != 0)) is not None:
                if _symbolique(a) or _symbolique(b):  # Python arrondit vers le bas ; Z3 ne le fait que pour un diviseur positif
                    a, b = (z3.IntVal(x) if isinstance(x, int) else x for x in (a, b))
                    quotient = z3.simplify(z3.If(b > 0, a / b, (-a) / (-b)))
                    yield admis, quotient if op is ast.FloorDiv else a - b * quotient
                else:
                    yield admis, a // b if op is ast.FloorDiv else a % b
        else:
            raise _HorsPortee(op.__name__)

    def _comparer(self, op: type, a: Any, b: Any) -> Any:
        if op in (ast.Eq, ast.NotEq):
            return _egales(a, b) if op is ast.Eq else _non(_egales(a, b))
        if op in (ast.In, ast.NotIn) and isinstance(b, (tuple, list, set, frozenset)):
            parmi = [_egales(a, x) for x in b]
            dedans = True if any(not _symbolique(p) and p for p in parmi) else z3.Or([p for p in parmi if _symbolique(p)] or [False])
            return dedans if op is ast.In else _non(dedans)
        if op in (ast.Is, ast.IsNot) and not _symbolique(b) and (b is None or isinstance(b, bool)):
            meme = a is b if not _symbolique(a) else a == b if isinstance(b, bool) and z3.is_bool(a) else False
            return meme if op is ast.Is else _non(meme)
        if op in _COMPARER:
            return _COMPARER[op](_nombre(a), _nombre(b))
        raise _HorsPortee(op.__name__)

    def _appel(self, fonction: Any, nom: str, valeurs: list, conditions: list) -> Iterator[tuple[list, Any]]:
        if fonction is None and nom in ("min", "max") and len(valeurs) > 1:
            retenue = _nombre(valeurs[0])
            for autre in map(_nombre, valeurs[1:]):
                avant = autre < retenue if nom == "min" else autre > retenue
                retenue = z3.If(avant, autre, retenue) if _symbolique(avant) else autre if avant else retenue
            yield conditions, retenue
        elif fonction is None and nom == "abs" and len(valeurs) == 1:
            x = _nombre(valeurs[0])
            yield conditions, z3.If(x < 0, -x, x) if _symbolique(x) else abs(x)
        elif fonction is None and nom in ("range", "len") and not any(map(_symbolique, valeurs)):
            yield conditions, getattr(builtins, nom)(*valeurs)
        elif isinstance(fonction, FunctionType) and self.profondeur < 5:
            try:
                arbre, _ = _arbre(fonction)
                locales = dict(inspect.signature(fonction).bind(*valeurs).arguments)
            except (ErreurForge, TypeError) as erreur:
                raise _HorsPortee(str(erreur)) from erreur
            if len(locales) != len(arbre.args.args):
                raise _HorsPortee("argument par défaut")
            for suite, genre, valeur in _Chemins(fonction.__globals__, self.profondeur + 1).executer(arbre, conditions, locales):
                yield suite, valeur if genre == "rend" else _Levee((genre, valeur))
        else:
            raise _HorsPortee(f"appel à {nom}")


class _Levee(tuple):
    """Issue ``("lève", nom)`` qui remonte à travers les expressions."""


def _non(valeur: Any) -> Any:
    return z3.Not(valeur) if _symbolique(valeur) else not valeur


# -- recherche d'une entrée qui sépare règle et mutant --------------------------------------------------------------------


def _entrees(domaine: Domaine) -> Iterator[tuple[dict[str, Any], list, dict[str, Any]]]:
    """Un départ par combinaison des paramètres énumérés : valeurs, conditions de domaine, symboles à lire dans le modèle."""
    enumeres = {nom: d for nom, d in domaine.items() if d is not bool and not _est_intervalle(d)}
    for choix in product(*enumeres.values()):
        symboles = {nom: z3.Bool(nom) if d is bool else z3.Int(nom) for nom, d in domaine.items() if nom not in enumeres}
        bornes = [z3.And(symboles[nom] >= d[0], symboles[nom] <= d[1]) for nom, d in domaine.items() if _est_intervalle(d)]
        yield {**dict(zip(enumeres, choix, strict=True)), **symboles}, bornes, symboles


def _est_intervalle(d: Any) -> bool:
    return isinstance(d, tuple) and len(d) == 2 and all(type(x) is int for x in d)


def _aplatir(valeur: Any) -> tuple[Any, list]:
    """Forme d'un résultat, comparable telle quelle, et les nombres qu'il contient. Deux formes inégales : résultats différents."""
    if isinstance(valeur, (tuple, list)):
        parties = [_aplatir(v) for v in valeur]
        return tuple(forme for forme, _ in parties), [n for _, nombres in parties for n in nombres]
    if valeur is None or isinstance(valeur, (str, bytes, float)):
        return repr(valeur), []
    return 0, [_nombre(valeur)]


def _separer(regle: FunctionType, origine: ast.FunctionDef, mutant: ast.FunctionDef, domaine: Domaine) -> dict[str, Any] | None:
    """Entrée où la règle et le mutant diffèrent, ou ``None`` si Z3 prouve qu'il n'y en a pas."""
    for depart, bornes, symboles in _entrees(domaine):
        cotes = [[(conditions, *_aplatir((genre, valeur))) for conditions, genre, valeur in
                  _Chemins(regle.__globals__).executer(arbre, [], dict(depart))] for arbre in (origine, mutant)]
        formes = {forme: rang for rang, forme in enumerate(dict.fromkeys(f for cote in cotes for _, f, _ in cote))}
        largeur = max(len(nombres) for cote in cotes for _, _, nombres in cote)
        solveur, resultats = z3.Solver(), []
        solveur.set("timeout", DELAI_Z3_MS)
        solveur.add(*bornes)
        for cote, chemins in zip("ab", cotes, strict=True):  # un résultat par côté, lié au chemin suivi : taille linéaire
            forme_rendue, *cases = resultat = [z3.Int(f"{cote}!{rang}") for rang in range(largeur + 1)]
            solveur.add(z3.Or([z3.And([*conditions, forme_rendue == formes[forme],
                                       *(c == n for c, n in zip(cases, nombres + [0] * largeur, strict=False))])
                               for conditions, forme, nombres in chemins]))
            resultats.append(resultat)
        solveur.add(z3.Or([x != y for x, y in zip(*resultats, strict=True)]))
        verdict = solveur.check()
        if verdict == z3.unknown:
            raise _HorsPortee("Z3 n'a pas conclu")
        if verdict == z3.sat:
            lus = {nom: solveur.model().eval(s, model_completion=True) for nom, s in symboles.items()}
            return {nom: depart[nom] if nom not in lus else z3.is_true(lus[nom]) if z3.is_bool(lus[nom]) else lus[nom].as_long()
                    for nom in domaine}
    return None


def _au_hasard(regle: FunctionType, arbre: ast.FunctionDef, domaine: Domaine, graine: int) -> Iterator[dict[str, Any]]:
    """Entrées tirées près des bornes du domaine et des constantes de la règle, puis au large."""
    alea = random.Random(graine)
    reperes = {n.value + e for n in ast.walk(arbre) if isinstance(n, ast.Constant) and type(n.value) is int for e in (-1, 0, 1)}
    choix = {}
    for nom, d in domaine.items():
        if _est_intervalle(d):
            proches = sorted({x for x in reperes | {d[0], d[0] + 1, d[1] - 1, d[1]} if d[0] <= x <= d[1]})
            choix[nom] = lambda p=proches, d=d: alea.choice(p) if alea.random() < 0.5 else alea.randint(*d)
        else:
            choix[nom] = lambda v=(False, True) if d is bool else tuple(d): alea.choice(v)
    for _ in range(ESSAIS_HASARD):
        yield {nom: tirer() for nom, tirer in choix.items()}


def evaluer(regle: FunctionType, suite: Callable[[], Any], domaine: Domaine | None = None) -> Bilan:
    """Score de ``suite`` sur ``regle``.

    ``suite`` doit lever une exception quand un test échoue. ``domaine`` associe à chaque paramètre un intervalle d'entiers
    ``(min, max)``, ``bool``, ou une liste de valeurs ; sans lui, les mutants non détectés restent indéterminés.
    """
    origine, _ = _arbre(regle)
    if domaine is not None and sorted(domaine) != sorted(inspect.signature(regle).parameters):
        raise ErreurForge("le domaine doit décrire chaque paramètre de la règle, et aucun autre")
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            suite()
        except Exception as erreur:
            raise ErreurForge(f"la suite échoue déjà sans mutation : {type(erreur).__name__}: {erreur}") from erreur
    bilan = []
    for rang, (ligne, defaut, arbre) in enumerate(_mutants(regle)):
        code = _compiler(arbre, regle)
        try:
            with _remplacee(regle, code), contextlib.redirect_stdout(io.StringIO()):
                suite()
        except (Exception, SystemExit, _Boucle):  # noqa: BLE001 - tout échec compte
            bilan.append(Mutant(ligne, defaut, TUE))
            continue
        statut, exemple, origine_exemple = INDETERMINE, None, ""
        if domaine is not None:
            candidats, origine_exemple = iter(()), "z3"
            try:
                trouve = _separer(regle, origine, arbre, domaine)
                statut, candidats = (EQUIVALENT, iter(())) if trouve is None else (INDETERMINE, iter([trouve]))
            except (_HorsPortee, RecursionError):
                candidats, origine_exemple = _au_hasard(regle, origine, domaine, rang), "hasard"
            for entree in candidats:
                attendu, obtenu = _issue(regle, entree), _issue(regle, entree, code)
                if attendu != obtenu:  # seul le vrai code fait foi
                    statut, exemple = SURVIVANT, {"entree": entree, "attendu": attendu, "obtenu": obtenu}
                    break
        bilan.append(Mutant(ligne, defaut, statut, exemple, origine_exemple if statut in (SURVIVANT, EQUIVALENT) else ""))
    return Bilan(f"{regle.__module__}.{regle.__qualname__}", tuple(bilan))


def durcir(regle: FunctionType, suite: Callable[[], Any], domaine: Domaine) -> tuple[list[dict[str, Any]], Bilan]:
    """Cas à ajouter pour que la suite voie tous les défauts séparables, sans cas superflu, et bilan une fois ajoutés.

    Les résultats attendus sont ceux de la règle **actuelle** : à relire avant de les figer, car ils figent aussi ses erreurs.
    """
    cas = [m.contre_exemple for m in evaluer(regle, suite, domaine).mutants if m.contre_exemple]
    uniques = [c for i, c in enumerate(cas) if c["entree"] not in [d["entree"] for d in cas[:i]]]
    codes = [_compiler(arbre, regle) for _, _, arbre in _mutants(regle)]
    vus = [{n for n, code in enumerate(codes) if _issue(regle, c["entree"], code) != c["attendu"]} for c in uniques]
    retenus: list[int] = []
    restants = set().union(*vus) if vus else set()
    while restants:
        meilleur = max(range(len(uniques)), key=lambda i: len(vus[i] & restants))
        retenus.append(meilleur)
        restants -= vus[meilleur]
    ajouts = [{"entree": uniques[i]["entree"], "attendu": uniques[i]["attendu"]} for i in retenus]

    def complete() -> None:
        suite()
        for ajout in ajouts:
            try:
                issue = "rend", regle(**ajout["entree"])
            except Exception as erreur:  # noqa: BLE001 - comme ``_issue``
                issue = "lève", type(erreur).__name__
            if issue != ajout["attendu"]:
                raise AssertionError(ajout)

    return ajouts, evaluer(regle, complete, domaine)


def suite_pytest(*cibles: str) -> Callable[[], None]:
    """Suite faite des vrais tests d'un fichier, rejoués dans ce processus. Ne pas l'appeler depuis un test."""
    import pytest

    def lancer() -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            code = pytest.main(["-x", "-q", "-p", "no:cacheprovider", *cibles])
        if code != 0:
            raise AssertionError(f"pytest rend {int(code)}")
    return lancer


# -- démonstration : trois règles de gestion en centimes ------------------------------------------------------------------

REMISES = ((1_000_000, 5), (500_000, 3), (100_000, 1))


def tva_centimes(ht: int, taux: int) -> int:
    """TVA au centime le plus proche ; ``taux`` en centièmes de pour cent."""
    if taux < 0 or taux > 10_000:
        raise ValueError("taux hors bornes")
    return (ht * taux + 5_000) // 10_000


def remise_centimes(montant: int, client_fidele: bool) -> int:
    """Remise par palier, augmentée d'un point pour un client fidèle dès le premier palier."""
    for plancher, points in REMISES:
        if montant >= plancher:
            return montant * (points + (1 if client_fidele else 0)) // 100
    return 0


def paiement_autorise(montant: int, solde: int, double_signature: bool) -> bool:
    """Un paiement est permis s'il est couvert, et signé deux fois à partir de 3 000 €."""
    if montant <= 0:
        return False
    return montant <= solde and (double_signature or montant < 300_000)


def _suite_tva() -> None:
    assert tva_centimes(10_000, 2_000) == 2_000 and tva_centimes(0, 550) == 0


def _suite_remise() -> None:
    assert remise_centimes(50_000, False) == 0 and remise_centimes(2_000_000, False) == 100_000


def _suite_paiement() -> None:
    assert paiement_autorise(1_000, 5_000, False) and not paiement_autorise(6_000, 5_000, True)


REGLES_DEMO: tuple[tuple[FunctionType, Callable[[], None], Domaine], ...] = (
    (tva_centimes, _suite_tva, {"ht": (0, 100_000_000), "taux": (-100, 10_100)}),
    (remise_centimes, _suite_remise, {"montant": (0, 10_000_000), "client_fidele": bool}),
    (paiement_autorise, _suite_paiement, {"montant": (-1_000, 10_000_000), "solde": (0, 10_000_000), "double_signature": bool}),
)


def demonstration() -> list[dict[str, Any]]:
    """Trois suites trop courtes, mesurées puis complétées."""
    lignes = []
    for regle, suite, domaine in REGLES_DEMO:
        avant = evaluer(regle, suite, domaine)
        ajouts, apres = durcir(regle, suite, domaine)
        lignes.append({"regle": avant.regle, "mutants": len(avant.mutants), "equivalents_prouves": apres.compte(EQUIVALENT),
                       "score_avant": avant.score, "score_apres": apres.score, "cas_ajoutes": ajouts})
    return lignes


def main(arguments: Sequence[str]) -> int:
    """Sans argument, la démonstration ; sinon ``module:fonction`` puis les fichiers de tests à éprouver."""
    sys.stdout.reconfigure(encoding="utf-8")
    if not arguments:
        print(json.dumps(demonstration(), ensure_ascii=False, indent=2))
        return 0
    module, _, fonction = arguments[0].partition(":")
    bilan = evaluer(getattr(importlib.import_module(module), fonction), suite_pytest(*arguments[1:]))
    print(json.dumps(bilan.en_dict(), ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
