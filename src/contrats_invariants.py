"""Contrats d'entrée/sortie et invariants métiers déclaratifs (v1.32) : 0 token LLM, < 1 ms par appel.

Le décorateur `@contrat_entree_sortie(...)` vérifie, avant et après chaque appel, en Python pur et sans
réseau :
- les **types** annotés (classes, unions, `Optional`, génériques réduits à leur origine ; `bool` n'est jamais
  accepté pour un `int`/`float`, `int` l'est pour un `float`, comme le prévoit la PEP 484) ;
- les **bornes** `{"param": (min, max)}` (et `"resultat"`), un `float` NaN ou infini étant une donnée corrompue ;
- les **préconditions** `predicat(a)` où `a` expose les arguments liés (valeurs par défaut comprises) par attribut ;
- les **postconditions** `predicat(resultat)` ou `predicat(resultat, a)` ;
- la **durée** `max_ms`, mesurée au `perf_counter`.

Toute violation produit une `Violation` compacte, journalisée (anneau de 256 lignes + `logging`) et diffusée
aux écouteurs (le système immunitaire v1.33 s'y branche). En mode `strict` (défaut, ou `$CONTRATS_MODE`) elle
lève `ViolationContratErreur` ; en mode `audit` l'appel se poursuit et la violation est seulement consignée.

`VerificateurInvariants` applique les mêmes règles à un objet métier (dataclass, objet ou dict) :
`VerificateurInvariants("Facture").borne("montant", 0, 1e6).type_("devise", str).regle("ttc>=ht", ...)`.
"""
from __future__ import annotations

import functools
import inspect
import logging
import math
import os
import time
import types
import typing
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass

MODE_STRICT, MODE_AUDIT = "strict", "audit"
MODES = (MODE_STRICT, MODE_AUDIT)
TAILLE_JOURNAL = 256
TAILLE_REPR = 60

_journal_log = logging.getLogger("contrats")
_journal: deque = deque(maxlen=TAILLE_JOURNAL)
_ecouteurs: list = []
_mode_global: list = [None]  # None : $CONTRATS_MODE, sinon strict


class ViolationContratErreur(ValueError):
    """Levée en mode strict ; `violation` porte le détail compact."""

    def __init__(self, violation: "Violation"):
        super().__init__(violation.compacte())
        self.violation = violation


@dataclass(frozen=True, slots=True)
class Violation:
    fonction: str   # module.qualname
    fichier: str    # chemin du fichier source (relatif au projet si possible, en /)
    nature: str     # type | borne | precondition | postcondition | invariant | duree
    regle: str      # nom de la règle violée
    detail: str     # valeurs fautives, tronquées
    mode: str
    duree_ms: float = 0.0

    def compacte(self) -> str:
        return f"[contrat:{self.nature}] {self.fonction} · {self.regle} · {self.detail}"

    def en_dict(self) -> dict:
        return {"fonction": self.fonction, "fichier": self.fichier, "nature": self.nature, "regle": self.regle,
                "detail": self.detail, "mode": self.mode, "duree_ms": round(self.duree_ms, 3)}


# --------------------------------------------------------------------------------------------- mode et journal

def mode_courant() -> str:
    mode = _mode_global[0] or os.environ.get("CONTRATS_MODE", MODE_STRICT).strip().lower()
    return mode if mode in MODES else MODE_STRICT


def definir_mode(mode: str | None) -> None:
    """Fixe le mode global (`None` : revient à `$CONTRATS_MODE`, strict par défaut)."""
    if mode is not None and mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    _mode_global[0] = mode


@contextmanager
def mode_contrats(mode: str):
    precedent = _mode_global[0]
    definir_mode(mode)
    try:
        yield
    finally:
        _mode_global[0] = precedent


def journal_violations(limite: int | None = None) -> list:
    lignes = list(_journal)
    return lignes[-limite:] if limite else lignes


def vider_journal() -> None:
    _journal.clear()


def ajouter_ecouteur(fonction) -> None:
    """`fonction(violation)` est appelée à chaque violation (une erreur d'écouteur n'interrompt jamais l'appel)."""
    if fonction not in _ecouteurs:
        _ecouteurs.append(fonction)


def retirer_ecouteur(fonction) -> None:
    if fonction in _ecouteurs:
        _ecouteurs.remove(fonction)


def _signaler(violation: Violation, mode: str) -> None:
    _journal.append(violation.compacte())
    _journal_log.warning("%s", violation.compacte())
    for ecouteur in tuple(_ecouteurs):
        try:
            ecouteur(violation)
        except Exception as exc:  # noqa: BLE001 - l'écouteur ne doit jamais masquer la violation
            _journal_log.error("écouteur de contrat en échec : %s: %s", type(exc).__name__, exc)
    if mode == MODE_STRICT:
        raise ViolationContratErreur(violation)


# --------------------------------------------------------------------------------------------- vérifications

def _court(valeur) -> str:
    try:
        texte = repr(valeur)
    except Exception:  # noqa: BLE001 - un __repr__ défaillant reste une donnée à signaler
        texte = f"<{type(valeur).__name__} sans repr>"
    return texte if len(texte) <= TAILLE_REPR else texte[:TAILLE_REPR - 1] + "…"


def _types_acceptes(annotation) -> tuple | None:
    """Tuple de classes pour `isinstance`, ou None si l'annotation n'est pas vérifiable simplement."""
    if annotation is inspect.Parameter.empty or annotation is typing.Any or isinstance(annotation, (str, typing.TypeVar)):
        return None
    if annotation is None or annotation is type(None):
        return (type(None),)
    origine = typing.get_origin(annotation)
    if origine is typing.Union or (hasattr(types, "UnionType") and origine is types.UnionType):
        classes = []
        for membre in typing.get_args(annotation):
            sous = _types_acceptes(membre)
            if sous is None:
                return None
            classes.extend(sous)
        return tuple(dict.fromkeys(classes))
    if origine is typing.Literal or origine is typing.Annotated:
        return None
    if origine is not None:
        return (origine,) if isinstance(origine, type) else None
    if isinstance(annotation, type):
        return (annotation, int) if annotation is float else (annotation,)
    return None


def _indices_types(fonction) -> dict:
    """Annotations résolues ; une annotation-chaîne irrésoluble (type local) est ignorée, jamais bloquante."""
    try:
        indices = typing.get_type_hints(fonction)
    except Exception:  # noqa: BLE001 - NameError sur un type local, etc.
        indices = {k: v for k, v in getattr(fonction, "__annotations__", {}).items() if not isinstance(v, str)}
    sortie = {}
    for nom, annotation in indices.items():
        classes = _types_acceptes(annotation)
        try:
            if classes is not None:
                isinstance(None, classes)  # TypedDict, Protocol non runtime... : non vérifiables par isinstance
        except TypeError:
            continue
        sortie[nom] = annotation
    return sortie


def _type_valide(valeur, classes: tuple) -> bool:
    if isinstance(valeur, bool) and bool not in classes and object not in classes:
        return False
    return isinstance(valeur, classes)


def _hors_bornes(valeur, borne: tuple) -> str | None:
    """Message d'écart, ou None si la valeur est dans [min, max] (None = côté ouvert)."""
    minimum, maximum = borne
    if isinstance(valeur, float) and not math.isfinite(valeur):
        return f"{_court(valeur)} non fini"
    if isinstance(valeur, (str, bytes, list, tuple, dict, set, frozenset)):
        valeur, quoi = len(valeur), "longueur "
    else:
        quoi = ""
    try:
        if minimum is not None and valeur < minimum:
            return f"{quoi}{_court(valeur)} < {minimum}"
        if maximum is not None and valeur > maximum:
            return f"{quoi}{_court(valeur)} > {maximum}"
    except TypeError:
        return f"{_court(valeur)} non comparable à [{minimum}, {maximum}]"
    return None


def _normaliser_regles(regles, prefixe: str) -> tuple:
    """Accepte un callable, une liste de callables / (nom, callable) ou un dict nom -> callable."""
    if regles is None:
        return ()
    if callable(regles):
        regles = [regles]
    elif isinstance(regles, dict):
        regles = list(regles.items())
    sortie = []
    for i, regle in enumerate(regles):
        nom, predicat = regle if isinstance(regle, tuple) else (getattr(regle, "__name__", ""), regle)
        if not callable(predicat):
            raise TypeError(f"{prefixe} {nom or i} n'est pas appelable")
        if not nom or nom == "<lambda>":
            nom = f"{prefixe}[{i}]"
        sortie.append((nom, predicat))
    return tuple(sortie)


def _arite(predicat) -> int:
    try:
        parametres = inspect.signature(predicat).parameters.values()
    except (TypeError, ValueError):
        return 1
    if any(p.kind is p.VAR_POSITIONAL for p in parametres):
        return 2
    return sum(1 for p in parametres if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD))


class _Arguments:
    """Vue par attribut (et par clé) sur les arguments liés : `a.montant`, `a["montant"]`."""
    __slots__ = ("_valeurs",)

    def __init__(self, valeurs: dict):
        object.__setattr__(self, "_valeurs", valeurs)

    def __getattr__(self, nom):
        try:
            return self._valeurs[nom]
        except KeyError:
            raise AttributeError(nom) from None

    def __getitem__(self, nom):
        return self._valeurs[nom]

    def __repr__(self):
        return ", ".join(f"{k}={_court(v)}" for k, v in self._valeurs.items())


def _fichier_relatif(fonction) -> str:
    try:
        chemin = os.path.abspath(inspect.getsourcefile(fonction) or "")
    except TypeError:
        return ""
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        relatif = os.path.relpath(chemin, racine)
    except ValueError:  # autre lecteur sous Windows
        return chemin.replace("\\", "/")
    return (chemin if relatif.startswith("..") else relatif).replace("\\", "/")


def contrat_entree_sortie(preconditions=None, postconditions=None, max_ms: float | None = None,
                          bornes: dict | None = None, verifier_types: bool = True, mode: str | None = None):
    """Décore une fonction (ou méthode) d'un contrat vérifié à chaque appel ; voir l'en-tête du module."""
    if mode is not None and mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r}")
    if max_ms is not None and max_ms <= 0:
        raise ValueError("max_ms doit être strictement positif")
    pre = _normaliser_regles(preconditions, "precondition")
    post = tuple((nom, p, _arite(p) >= 2) for nom, p in _normaliser_regles(postconditions, "postcondition"))
    bornes = dict(bornes or {})

    def decorer(fonction):
        signature = inspect.signature(fonction)
        inconnus = set(bornes) - set(signature.parameters) - {"resultat"}
        if inconnus:
            raise ValueError(f"bornes sur des paramètres inconnus de {fonction.__qualname__} : {sorted(inconnus)}")
        nom = f"{fonction.__module__}.{fonction.__qualname__}"
        fichier = _fichier_relatif(fonction)
        if verifier_types:
            indices = _indices_types(fonction)
            types_params = tuple((p, c) for p in signature.parameters
                                 if (c := _types_acceptes(indices.get(p, inspect.Parameter.empty))) is not None
                                 and signature.parameters[p].kind not in (inspect.Parameter.VAR_POSITIONAL,
                                                                          inspect.Parameter.VAR_KEYWORD))
            type_retour = _types_acceptes(indices.get("return", inspect.Parameter.empty))
        else:
            types_params, type_retour = (), None
        bornes_params = tuple((p, b) for p, b in bornes.items() if p != "resultat")
        borne_resultat = bornes.get("resultat")

        def violer(nature, regle, detail, duree_ms=0.0):
            m = mode or mode_courant()
            _signaler(Violation(nom, fichier, nature, regle, detail, m, duree_ms), m)

        @functools.wraps(fonction)
        def enveloppe(*args, **kwargs):
            lies = signature.bind(*args, **kwargs)
            lies.apply_defaults()
            valeurs = lies.arguments
            for param, classes in types_params:
                if not _type_valide(valeurs[param], classes):
                    violer("type", f"{param}:{'|'.join(c.__name__ for c in classes)}",
                           f"{param}={_court(valeurs[param])} ({type(valeurs[param]).__name__})")
            for param, borne in bornes_params:
                ecart = _hors_bornes(valeurs[param], borne)
                if ecart:
                    violer("borne", f"{param}∈[{borne[0]}, {borne[1]}]", f"{param} : {ecart}")
            vue = _Arguments(valeurs)
            for regle, predicat in pre:
                if not _evaluer(predicat, (vue,)):
                    violer("precondition", regle, repr(vue)[:2 * TAILLE_REPR])
            debut = time.perf_counter()
            resultat = fonction(*args, **kwargs)
            duree = (time.perf_counter() - debut) * 1000
            if max_ms is not None and duree > max_ms:
                violer("duree", f"max_ms={max_ms}", f"{duree:.3f} ms", duree)
            if type_retour is not None and not _type_valide(resultat, type_retour):
                violer("type", f"resultat:{'|'.join(c.__name__ for c in type_retour)}",
                       f"resultat={_court(resultat)} ({type(resultat).__name__})")
            if borne_resultat is not None:
                ecart = _hors_bornes(resultat, borne_resultat)
                if ecart:
                    violer("borne", f"resultat∈[{borne_resultat[0]}, {borne_resultat[1]}]", f"resultat : {ecart}")
            for regle, predicat, avec_args in post:
                if not _evaluer(predicat, (resultat, vue) if avec_args else (resultat,)):
                    violer("postcondition", regle, f"resultat={_court(resultat)}")
            return resultat

        enveloppe.__contrat__ = {"preconditions": [n for n, _ in pre], "postconditions": [n for n, _, _ in post],
                                 "bornes": bornes, "max_ms": max_ms, "types": verifier_types}
        return enveloppe

    return decorer


def _evaluer(predicat, arguments: tuple) -> bool:
    """Un prédicat qui lève est une violation (la donnée est corrompue), jamais un plantage silencieux."""
    try:
        return bool(predicat(*arguments))
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------------------------------------------ invariants métiers

class VerificateurInvariants:
    """Invariants d'un objet métier (attributs ou clés), vérifiés en une passe."""

    def __init__(self, nom: str, mode: str | None = None):
        if mode is not None and mode not in MODES:
            raise ValueError(f"mode inconnu : {mode!r}")
        self.nom, self.mode, self._regles = nom, mode, []

    @staticmethod
    def _champ(objet, champ):
        if isinstance(objet, dict):
            return objet[champ]
        return getattr(objet, champ)

    def regle(self, nom: str, predicat) -> "VerificateurInvariants":
        self._regles.append((nom, lambda o: (None if _evaluer(predicat, (o,)) else "faux")))
        return self

    def type_(self, champ: str, *classes) -> "VerificateurInvariants":
        attendu = tuple(c for k in classes for c in (_types_acceptes(k) or (k,)))

        def verifier(objet):
            valeur = self._champ(objet, champ)
            return None if _type_valide(valeur, attendu) else f"{_court(valeur)} ({type(valeur).__name__})"
        self._regles.append((f"{champ}:{'|'.join(c.__name__ for c in attendu)}", verifier))
        return self

    def borne(self, champ: str, minimum=None, maximum=None) -> "VerificateurInvariants":
        self._regles.append((f"{champ}∈[{minimum}, {maximum}]",
                             lambda o: _hors_bornes(self._champ(o, champ), (minimum, maximum))))
        return self

    def non_vide(self, champ: str) -> "VerificateurInvariants":
        def verifier(objet):
            valeur = self._champ(objet, champ)
            vide = valeur is None or (hasattr(valeur, "__len__") and len(valeur) == 0) \
                or (isinstance(valeur, str) and not valeur.strip())
            return "vide" if vide else None
        self._regles.append((f"{champ} non vide", verifier))
        return self

    def violations(self, objet) -> list:
        """Liste des `Violation` (vide si l'objet est sain) ; ne journalise ni ne lève."""
        sortie = []
        for nom, verifier in self._regles:
            try:
                ecart = verifier(objet)
            except (KeyError, AttributeError) as exc:
                ecart = f"champ absent {exc}"
            except Exception as exc:  # noqa: BLE001
                ecart = f"{type(exc).__name__}"
            if ecart:
                sortie.append(Violation(self.nom, "", "invariant", nom, f"{nom} : {ecart}"[:2 * TAILLE_REPR],
                                        self.mode or mode_courant()))
        return sortie

    def exiger(self, objet):
        """Journalise chaque violation ; lève à la première en mode strict. Renvoie l'objet s'il passe."""
        for violation in self.violations(objet):
            _signaler(violation, violation.mode)
        return objet
