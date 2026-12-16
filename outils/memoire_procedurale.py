"""Mémoire procédurale et auto-génération de compétences (étape 37, v1.26, ouverture de la Phase 5).

L'agent apprend des séquences d'outils qui ont marché et les rejoue sans appeler de LLM :

- Journal de trajectoires (SQLite WAL, `donnees/memoire_procedurale.db` ou `MEMOIRE_PROCEDURALE_CHEMIN`) : chaque
  exécution garde l'intention normalisée, son empreinte, les étapes d'outils (JSON), le score de qualité, les tokens
  consommés, le succès et l'horodatage UTC. Tout est cloisonné par locataire ; les textes passent par le masquage
  PII de `securite.py` avant d'être écrits.
- Distillateur et compilateur (`compiler_skill_depuis_trajectoires`) : dès que SEUIL_REPETITIONS trajectoires
  réussies (score >= SEUIL_QUALITE) partagent la même empreinte d'intention et la même suite d'outils, il écrit
  une fonction Python pure `skill_<slug>(entree, appeler)`. Un paramètre identique dans toutes les trajectoires
  devient une constante ; un paramètre qui varie est lu dans `entree` (repli : la dernière valeur observée).
  Le code n'est produit que par `repr()` de valeurs JSON et de noms validés : aucun texte ne s'y injecte.
- Validateur AST (`valider_code_skill_ast`) : liste blanche de nœuds, d'appels et d'attributs. Il bloque tout
  import (os, sys, subprocess, socket, shutil, pathlib, ctypes, pickle et les autres), eval, exec, compile, open,
  __import__, getattr..., tout nom ou attribut `__...__`, toute chaîne contenant `__`, les boucles `while`, les
  lambdas, les opérations arithmétiques (pas de `10**10**10` ni de `"a" * 10**9`). Il s'applique avant la
  sauvegarde ET avant chaque chargement, et l'empreinte SHA-256 du code est revérifiée.
- Exécuteur sandbox (`executer_skill_procedurale`) : recherche par similarité d'intention (Jaccard sur les jetons),
  exécution avec des builtins réduits à quelques fonctions pures, sans module importable ; `appeler` n'atteint que
  les outils fournis par l'appelant, au plus MAX_APPELS fois. Zéro appel LLM ; compteur d'utilisation et taux de
  succès mis à jour. Les fonctions compilées sont gardées en cache, clé = empreinte du code.

Limite : la sandbox est une défense en profondeur (AST + builtins + liste d'outils), pas une isolation de processus.
Le code exécuté n'est jamais écrit par un tiers : il sort du compilateur, et la base doit rester hors d'atteinte.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
CHEMIN_DEFAUT = RACINE / "donnees" / "memoire_procedurale.db"
VARIABLE_CHEMIN = "MEMOIRE_PROCEDURALE_CHEMIN"
VERSION = "1.26"

SEUIL_REPETITIONS = 2
SEUIL_QUALITE = 0.8
SEUIL_SIMILARITE = 0.6
MAX_APPELS = 32
MAX_ETAPES = 16
TAILLE_MAX_CODE = 20_000
TAILLE_MAX_VALEUR = 4_000

IMPORTS_INTERDITS = frozenset({"os", "sys", "subprocess", "socket", "shutil", "pathlib", "ctypes", "pickle",
                               "importlib", "builtins", "marshal", "multiprocessing", "threading", "signal",
                               "io", "tempfile", "urllib", "http", "requests", "inspect", "gc"})
APPELS_DANGEREUX = frozenset({"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr",
                              "globals", "locals", "vars", "input", "breakpoint", "help", "memoryview", "type",
                              "object", "super", "classmethod", "staticmethod", "property", "exit", "quit"})
BUILTINS_SANDBOX = {"len": len, "dict": dict, "list": list, "str": str, "int": int, "float": float,
                    "bool": bool, "min": min, "max": max, "sorted": sorted, "isinstance": isinstance,
                    "tuple": tuple, "abs": abs, "round": round, "any": any, "all": all}
APPELS_AUTORISES = frozenset(BUILTINS_SANDBOX) | {"appeler"}
ATTRIBUTS_AUTORISES = frozenset({"get", "append", "items", "keys", "values"})
NOEUDS_AUTORISES = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.Expr, ast.Call,
                    ast.keyword, ast.Name, ast.Load, ast.Store, ast.Constant, ast.Dict, ast.List, ast.Tuple,
                    ast.Attribute, ast.Subscript, ast.Return, ast.If, ast.For, ast.Pass, ast.Compare, ast.Eq,
                    ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp,
                    ast.Not)

_MOTS_VIDES = frozenset("a au aux avec ce ces cet cette d dans de des du en et je j l la le les ma me mes mon "
                        "nos notre par pour qu que qui quoi sa se ses son sur ta te tes ton un une vos votre "
                        "the of to and for".split())
_IDENTIFIANT = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_NOM_SKILL = re.compile(r"^skill_[a-z0-9_]{1,60}$")
_LOCATAIRE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS trajectoires (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    locataire_id TEXT NOT NULL,
    intention_normalisee TEXT NOT NULL,
    empreinte_intention TEXT NOT NULL,
    etapes_outils TEXT NOT NULL,
    signature_outils TEXT NOT NULL,
    score_qualite REAL NOT NULL,
    tokens_consommes INTEGER NOT NULL,
    succes INTEGER NOT NULL,
    horodatage_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traj_empreinte ON trajectoires (locataire_id, empreinte_intention);
CREATE TABLE IF NOT EXISTS competences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    locataire_id TEXT NOT NULL,
    nom TEXT NOT NULL,
    empreinte_intention TEXT NOT NULL,
    intention_normalisee TEXT NOT NULL,
    signature_outils TEXT NOT NULL,
    code TEXT NOT NULL,
    hash_code TEXT NOT NULL,
    nb_trajectoires INTEGER NOT NULL,
    tokens_moyens REAL NOT NULL,
    utilisations INTEGER NOT NULL DEFAULT 0,
    succes INTEGER NOT NULL DEFAULT 0,
    cree_utc TEXT NOT NULL,
    maj_utc TEXT NOT NULL,
    UNIQUE (locataire_id, empreinte_intention)
);
"""


class ErreurMemoireProcedurale(ValueError):
    """Entrée refusée (intention vide, étape invalide, locataire invalide...)."""


# --------------------------------------------------------------------------- normalisation

def _maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _jetons(texte: str) -> list[str]:
    plat = "".join(c for c in unicodedata.normalize("NFKD", str(texte).lower()) if not unicodedata.combining(c))
    vus, jetons = set(), []
    for mot in re.findall(r"[a-z0-9]+", plat):
        if mot not in _MOTS_VIDES and mot not in vus:
            vus.add(mot)
            jetons.append(mot)
    return jetons


def normaliser_intention(intention: str) -> tuple[str, str]:
    """(intention normalisée, empreinte). Minuscules, sans accents ni mots vides, jetons uniques dans l'ordre ;
    l'empreinte ne dépend pas de l'ordre (« contrat résumer » = « résumer le contrat »)."""
    jetons = _jetons(intention)
    if not jetons:
        raise ErreurMemoireProcedurale("intention vide")
    return " ".join(jetons), hashlib.sha256(" ".join(sorted(jetons)).encode("utf-8")).hexdigest()[:24]


def _slug(intention_normalisee: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", intention_normalisee)[:48].strip("_")
    return f"skill_{slug or 'anonyme'}"


def similarite_intention(a: str, b: str) -> float:
    """Jaccard sur les jetons normalisés."""
    ja, jb = set(_jetons(a)), set(_jetons(b))
    return len(ja & jb) / len(ja | jb) if ja and jb else 0.0


def _masquer(texte: str) -> str:
    try:
        import securite
        return securite.masquer_pii(texte)[0]
    except Exception:  # module absent (usage isolé) : texte inchangé
        return texte


def _valeur_sure(valeur, profondeur: int = 0):
    """Valeur JSON bornée (str, nombre fini, bool, None, liste, dict à clés str), chaînes masquées (PII)."""
    if profondeur > 4:
        raise ErreurMemoireProcedurale("paramètre trop imbriqué")
    if valeur is None or isinstance(valeur, bool):
        return valeur
    if isinstance(valeur, int):
        return valeur
    if isinstance(valeur, float):
        if not math.isfinite(valeur):
            raise ErreurMemoireProcedurale("nombre non fini")
        return valeur
    if isinstance(valeur, str):
        if len(valeur) > TAILLE_MAX_VALEUR:
            raise ErreurMemoireProcedurale("paramètre trop long")
        return _masquer(valeur)
    if isinstance(valeur, (list, tuple)):
        return [_valeur_sure(v, profondeur + 1) for v in valeur]
    if isinstance(valeur, dict):
        return {str(k): _valeur_sure(v, profondeur + 1) for k, v in valeur.items()}
    raise ErreurMemoireProcedurale(f"type de paramètre refusé : {type(valeur).__name__}")


def _normaliser_etapes(etapes) -> list[dict]:
    if not isinstance(etapes, (list, tuple)) or not 1 <= len(etapes) <= MAX_ETAPES:
        raise ErreurMemoireProcedurale(f"etapes_outils : liste de 1 à {MAX_ETAPES} étapes attendue")
    propres = []
    for etape in etapes:
        if not isinstance(etape, dict) or not _IDENTIFIANT.match(str(etape.get("outil", ""))):
            raise ErreurMemoireProcedurale("étape invalide : {'outil': identifiant, 'parametres': {...}}")
        parametres = etape.get("parametres") or {}
        if not isinstance(parametres, dict) or not all(_IDENTIFIANT.match(str(k)) for k in parametres):
            raise ErreurMemoireProcedurale("paramètres invalides : dict à clés identifiants attendu")
        propres.append({"outil": etape["outil"], "parametres": {k: _valeur_sure(v) for k, v in parametres.items()}})
    return propres


def _locataire(locataire_id) -> str:
    if not isinstance(locataire_id, str) or not _LOCATAIRE.match(locataire_id):
        raise ErreurMemoireProcedurale("locataire invalide")
    return locataire_id


# --------------------------------------------------------------------------- validation AST

def valider_code_skill_ast(code: str) -> dict:
    """Analyse statique d'un skill. {"valide": bool, "violations": [...], "nom": str | None}. Toutes les
    violations sont relevées (pas seulement la première). Un code valide est un module d'une seule fonction
    `skill_<slug>(entree, appeler)` sans décorateur, faite de nœuds, d'appels et d'attributs en liste blanche."""
    if not isinstance(code, str) or len(code) > TAILLE_MAX_CODE:
        return {"valide": False, "violations": ["taille_code_invalide"], "nom": None}
    try:
        arbre = ast.parse(code, mode="exec")
    except SyntaxError:
        return {"valide": False, "violations": ["syntaxe_invalide"], "nom": None}
    violations: list[str] = []
    for noeud in ast.walk(arbre):
        if isinstance(noeud, (ast.Import, ast.ImportFrom)):
            modules = [a.name for a in noeud.names] if isinstance(noeud, ast.Import) else [noeud.module or "."]
            for module in modules:
                racine = module.split(".")[0]
                violations.append(f"{'import_interdit' if racine in IMPORTS_INTERDITS else 'import_non_autorise'}"
                                  f":{racine}")
            continue
        if isinstance(noeud, ast.Call):
            if isinstance(noeud.func, ast.Name):
                if noeud.func.id in APPELS_DANGEREUX or noeud.func.id.startswith("__"):
                    violations.append(f"appel_dangereux:{noeud.func.id}")
                elif noeud.func.id not in APPELS_AUTORISES:
                    violations.append(f"appel_non_autorise:{noeud.func.id}")
            elif not isinstance(noeud.func, ast.Attribute):
                violations.append("appel_indirect")
        if isinstance(noeud, ast.Attribute):
            if noeud.attr.startswith("_"):
                violations.append(f"attribut_prive:{noeud.attr}")
            elif noeud.attr not in ATTRIBUTS_AUTORISES:
                violations.append(f"attribut_non_autorise:{noeud.attr}")
        if isinstance(noeud, ast.Name) and noeud.id.startswith("__"):
            violations.append(f"nom_prive:{noeud.id}")
        if isinstance(noeud, ast.Constant) and isinstance(noeud.value, (str, bytes)) and (
                "__" in (noeud.value if isinstance(noeud.value, str) else noeud.value.decode("latin-1"))):
            violations.append("chaine_suspecte:__")
        if not isinstance(noeud, NOEUDS_AUTORISES):
            violations.append(f"noeud_non_autorise:{type(noeud).__name__}")
    corps = arbre.body
    fonction = corps[0] if len(corps) == 1 and isinstance(corps[0], ast.FunctionDef) else None
    if fonction is None:
        violations.append("structure:une_seule_fonction_attendue")
    else:
        args = fonction.args
        if (not _NOM_SKILL.match(fonction.name) or fonction.decorator_list or fonction.returns
                or [a.arg for a in args.args] != ["entree", "appeler"] or args.vararg or args.kwarg
                or args.kwonlyargs or args.posonlyargs or args.defaults):
            violations.append("structure:signature_invalide")
        if any(isinstance(n, ast.FunctionDef) for n in ast.walk(fonction) if n is not fonction):
            violations.append("structure:fonction_imbriquee")
    violations = list(dict.fromkeys(violations))
    return {"valide": not violations, "violations": violations, "nom": fonction.name if fonction else None}


# --------------------------------------------------------------------------- compilation

def generer_code_skill(nom: str, intention_normalisee: str, etapes_par_trajectoire: list[list[dict]]) -> str:
    """Code du skill à partir de trajectoires de même suite d'outils (la plus récente en dernier)."""
    lignes = [f"def {nom}(entree, appeler):",
              f"    {repr(f'Compétence distillée de {len(etapes_par_trajectoire)} trajectoires : {intention_normalisee}')}",
              "    resultats = []"]
    for i, etape in enumerate(etapes_par_trajectoire[-1]):
        morceaux = []
        for cle in sorted(etape["parametres"]):
            valeurs = [traj[i]["parametres"].get(cle) for traj in etapes_par_trajectoire]
            constante = all(json.dumps(v, sort_keys=True) == json.dumps(valeurs[0], sort_keys=True) for v in valeurs)
            valeur = repr(etape["parametres"][cle])
            morceaux.append(f"{cle!r}: {valeur}" if constante else f"{cle!r}: entree.get({cle!r}, {valeur})")
        lignes.append(f"    resultats.append(appeler({etape['outil']!r}, {{{', '.join(morceaux)}}}))")
    lignes.append("    return resultats")
    return "\n".join(lignes) + "\n"


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- stockage

class MemoireProcedurale:
    """Journal de trajectoires + registre de compétences. Connexion persistante par fichier, utilisée sous
    verrou ; BEGIN IMMEDIATE sérialise les écritures, même entre processus."""

    _verrous: dict[str, threading.Lock] = {}
    _connexions: dict[str, sqlite3.Connection] = {}
    _verrou_global = threading.Lock()
    _cache_fonctions: dict[str, object] = {}

    def __init__(self, chemin: str | Path | None = None):
        self.chemin = Path(chemin or os.environ.get(VARIABLE_CHEMIN) or CHEMIN_DEFAUT)
        self._cle = str(self.chemin.resolve())
        with self._verrou_global:
            self._verrou = self._verrous.setdefault(self._cle, threading.Lock())

    @contextlib.contextmanager
    def _connexion(self):
        with self._verrou:
            connexion = self._connexions.get(self._cle)
            if connexion is None or not self.chemin.is_file():
                if connexion is not None:
                    connexion.close()
                self.chemin.parent.mkdir(parents=True, exist_ok=True)
                connexion = sqlite3.connect(self.chemin, timeout=5.0, isolation_level=None, check_same_thread=False)
                try:
                    connexion.row_factory = sqlite3.Row
                    connexion.execute("PRAGMA journal_mode=WAL")
                    connexion.execute("PRAGMA synchronous=NORMAL")
                    connexion.executescript(_SCHEMA)
                except BaseException:
                    connexion.close()
                    raise
                self._connexions[self._cle] = connexion
            try:
                yield connexion
            except sqlite3.Error:
                self._connexions.pop(self._cle, None)
                connexion.close()
                raise

    @classmethod
    def fermer_tout(cls) -> None:
        with cls._verrou_global:
            for connexion in cls._connexions.values():
                connexion.close()
            cls._connexions.clear()

    # ----------------------------------------------------------------- trajectoires

    def enregistrer_trajectoire(self, intention: str, etapes_outils, *, score_qualite: float = 1.0,
                                tokens_consommes: int = 0, succes: bool = True, locataire_id: str = "defaut",
                                distiller: bool = True) -> dict:
        """Ajoute une trajectoire ; si elle est réussie et de qualité, tente aussitôt la distillation."""
        locataire_id = _locataire(locataire_id)
        intention_normalisee, empreinte = normaliser_intention(_masquer(str(intention)))
        etapes = _normaliser_etapes(etapes_outils)
        try:
            score = float(score_qualite)
        except (TypeError, ValueError):
            raise ErreurMemoireProcedurale("score_qualite numérique attendu") from None
        if not math.isfinite(score) or not 0.0 <= score <= 1.0:
            raise ErreurMemoireProcedurale("score_qualite entre 0 et 1 attendu")
        tokens = max(0, int(tokens_consommes))
        signature = ">".join(e["outil"] for e in etapes)
        with self._connexion() as cx:
            curseur = cx.execute(
                "INSERT INTO trajectoires (locataire_id, intention_normalisee, empreinte_intention, etapes_outils,"
                " signature_outils, score_qualite, tokens_consommes, succes, horodatage_utc)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (locataire_id, intention_normalisee, empreinte, json.dumps(etapes, ensure_ascii=False), signature,
                 score, tokens, int(bool(succes)), _maintenant()))
            identifiant = curseur.lastrowid
        skill = None
        if distiller and succes and score >= SEUIL_QUALITE:
            skill = self.compiler_skill_depuis_trajectoires(empreinte, locataire_id=locataire_id)
        return {"id": identifiant, "intention_normalisee": intention_normalisee, "empreinte_intention": empreinte,
                "skill_compile": skill["nom"] if skill else None}

    # ----------------------------------------------------------------- distillation

    def compiler_skill_depuis_trajectoires(self, empreinte_intention: str, *, locataire_id: str = "defaut",
                                           seuil_repetitions: int = SEUIL_REPETITIONS,
                                           seuil_qualite: float = SEUIL_QUALITE,
                                           outils_autorises=None) -> dict | None:
        """Compile (ou recompile) le skill d'une intention si une même suite d'outils a réussi au moins
        `seuil_repetitions` fois avec un score >= `seuil_qualite`. None si le seuil n'est pas atteint."""
        locataire_id = _locataire(locataire_id)
        with self._connexion() as cx:
            lignes = cx.execute(
                "SELECT id, intention_normalisee, etapes_outils, signature_outils, tokens_consommes FROM trajectoires"
                " WHERE locataire_id = ? AND empreinte_intention = ? AND succes = 1 AND score_qualite >= ?"
                " ORDER BY id", (locataire_id, empreinte_intention, seuil_qualite)).fetchall()
        groupes: dict[str, list] = {}
        for ligne in lignes:
            groupes.setdefault(ligne["signature_outils"], []).append(ligne)
        if not groupes:
            return None
        signature, groupe = max(groupes.items(), key=lambda kv: (len(kv[1]), kv[1][-1]["id"]))
        if len(groupe) < max(1, seuil_repetitions):
            return None
        etapes = [json.loads(ligne["etapes_outils"]) for ligne in groupe]
        if outils_autorises is not None and not {e["outil"] for e in etapes[-1]} <= set(outils_autorises):
            return None
        intention_normalisee = groupe[-1]["intention_normalisee"]
        nom = _slug(intention_normalisee)
        code = generer_code_skill(nom, intention_normalisee, etapes)
        verdict = valider_code_skill_ast(code)
        if not verdict["valide"]:  # ex. une constante contenant « __ » : pas de skill plutôt qu'un skill douteux
            return None
        tokens_moyens = sum(ligne["tokens_consommes"] for ligne in groupe) / len(groupe)
        maintenant = _maintenant()
        with self._connexion() as cx:
            cx.execute(
                "INSERT INTO competences (locataire_id, nom, empreinte_intention, intention_normalisee,"
                " signature_outils, code, hash_code, nb_trajectoires, tokens_moyens, cree_utc, maj_utc)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (locataire_id, empreinte_intention) DO UPDATE SET nom = excluded.nom,"
                " intention_normalisee = excluded.intention_normalisee, signature_outils = excluded.signature_outils,"
                " code = excluded.code, hash_code = excluded.hash_code, nb_trajectoires = excluded.nb_trajectoires,"
                " tokens_moyens = excluded.tokens_moyens, maj_utc = excluded.maj_utc",
                (locataire_id, nom, empreinte_intention, intention_normalisee, signature, code, _hash(code),
                 len(groupe), tokens_moyens, maintenant, maintenant))
        return {"nom": nom, "empreinte_intention": empreinte_intention, "signature_outils": signature,
                "nb_trajectoires": len(groupe), "code": code, "hash_code": _hash(code)}

    def compiler_tout(self, *, locataire_id: str = "defaut", outils_autorises=None) -> list[dict]:
        """Distille toutes les intentions du locataire qui atteignent le seuil."""
        with self._connexion() as cx:
            empreintes = [r[0] for r in cx.execute(
                "SELECT DISTINCT empreinte_intention FROM trajectoires WHERE locataire_id = ? AND succes = 1",
                (_locataire(locataire_id),))]
        compiles = (self.compiler_skill_depuis_trajectoires(e, locataire_id=locataire_id,
                                                            outils_autorises=outils_autorises) for e in empreintes)
        return [c for c in compiles if c]

    # ----------------------------------------------------------------- registre

    def lister_skills(self, *, locataire_id: str = "defaut", avec_code: bool = False) -> list[dict]:
        with self._connexion() as cx:
            lignes = cx.execute("SELECT * FROM competences WHERE locataire_id = ? ORDER BY utilisations DESC, nom",
                                (_locataire(locataire_id),)).fetchall()
        sortie = []
        for ligne in lignes:
            fiche = {"nom": ligne["nom"], "intention_normalisee": ligne["intention_normalisee"],
                     "signature_outils": ligne["signature_outils"], "nb_trajectoires": ligne["nb_trajectoires"],
                     "tokens_moyens": ligne["tokens_moyens"], "utilisations": ligne["utilisations"],
                     "taux_succes": round(ligne["succes"] / ligne["utilisations"], 4) if ligne["utilisations"] else None,
                     "hash_code": ligne["hash_code"], "maj_utc": ligne["maj_utc"]}
            if avec_code:
                fiche["code"] = ligne["code"]
            sortie.append(fiche)
        return sortie

    def rechercher_skill(self, intention: str, *, locataire_id: str = "defaut",
                         seuil_similarite: float = SEUIL_SIMILARITE) -> tuple[sqlite3.Row | None, float]:
        """Skill le plus proche de l'intention : empreinte exacte d'abord, sinon meilleur Jaccard >= seuil."""
        intention_normalisee, empreinte = normaliser_intention(_masquer(str(intention)))
        with self._connexion() as cx:
            exact = cx.execute("SELECT * FROM competences WHERE locataire_id = ? AND empreinte_intention = ?",
                               (_locataire(locataire_id), empreinte)).fetchone()
            if exact is not None:
                return exact, 1.0
            candidats = cx.execute("SELECT * FROM competences WHERE locataire_id = ?", (locataire_id,)).fetchall()
        meilleur, score = None, 0.0
        for ligne in candidats:
            s = similarite_intention(intention_normalisee, ligne["intention_normalisee"])
            if s > score:
                meilleur, score = ligne, s
        return (meilleur, score) if score >= seuil_similarite else (None, score)

    @classmethod
    def _charger_fonction(cls, nom: str, code: str, hash_code: str):
        """Fonction compilée du skill, après contrôle d'empreinte et revalidation AST (cache par empreinte)."""
        if _hash(code) != hash_code:
            raise ErreurMemoireProcedurale("empreinte du code altérée")
        fonction = cls._cache_fonctions.get(hash_code)
        if fonction is not None:
            return fonction
        verdict = valider_code_skill_ast(code)
        if not verdict["valide"] or verdict["nom"] != nom:
            raise ErreurMemoireProcedurale(f"skill refusé par le validateur AST : {verdict['violations']}")
        espace = {"__builtins__": dict(BUILTINS_SANDBOX)}
        exec(compile(code, f"<{nom}>", "exec"), espace)  # noqa: S102 - code validé par liste blanche AST
        fonction = espace[nom]
        cls._cache_fonctions[hash_code] = fonction
        return fonction

    def executer_skill_procedurale(self, intention: str, entree: dict | None = None, *, outils: dict,
                                   locataire_id: str = "defaut", seuil_similarite: float = SEUIL_SIMILARITE) -> dict:
        """Rejoue le skill le plus proche de l'intention, sans LLM. `outils` : nom -> fonction appelable avec les
        paramètres de l'étape en arguments nommés ; tout autre nom est refusé. Compteurs mis à jour."""
        debut = time.perf_counter()
        locataire_id = _locataire(locataire_id)
        ligne, score = self.rechercher_skill(intention, locataire_id=locataire_id, seuil_similarite=seuil_similarite)
        if ligne is None:
            return {"statut": "aucun_skill", "similarite": round(score, 4), "appels_llm": 0}
        fonction = self._charger_fonction(ligne["nom"], ligne["code"], ligne["hash_code"])
        appels = {"n": 0}

        def appeler(nom_outil, parametres):
            appels["n"] += 1
            if appels["n"] > MAX_APPELS:
                raise ErreurMemoireProcedurale("trop d'appels d'outils")
            if nom_outil not in outils:
                raise ErreurMemoireProcedurale(f"outil non autorisé : {nom_outil}")
            return outils[nom_outil](**dict(parametres))

        entree_copie = json.loads(json.dumps(entree or {}, ensure_ascii=False, default=str))
        if not isinstance(entree_copie, dict):
            raise ErreurMemoireProcedurale("entree : dict attendu")
        debut_skill = time.perf_counter()
        try:
            resultats, statut, motif = fonction(entree_copie, appeler), "ok", None
        except Exception as erreur:
            resultats, statut, motif = None, "echec", f"{type(erreur).__name__}: {erreur}"[:300]
        latence_skill = (time.perf_counter() - debut_skill) * 1000
        with self._connexion() as cx:
            cx.execute("UPDATE competences SET utilisations = utilisations + 1, succes = succes + ? WHERE id = ?",
                       (int(statut == "ok"), ligne["id"]))
            compteurs = cx.execute("SELECT utilisations, succes FROM competences WHERE id = ?",
                                   (ligne["id"],)).fetchone()
        sortie = {"statut": statut, "skill": ligne["nom"], "similarite": round(score, 4), "appels_llm": 0,
                  "appels_outils": appels["n"], "resultats": resultats,
                  "tokens_economises_estimes": int(round(ligne["tokens_moyens"])),
                  "utilisations": compteurs["utilisations"],
                  "taux_succes": round(compteurs["succes"] / compteurs["utilisations"], 4),
                  "latence_skill_ms": round(latence_skill, 4),
                  "latence_totale_ms": round((time.perf_counter() - debut) * 1000, 4)}
        if motif:
            sortie["motif"] = motif
        return sortie


# --------------------------------------------------------------------------- façade fonctionnelle

def enregistrer_trajectoire(intention: str, etapes_outils, *, chemin: str | Path | None = None, **options) -> dict:
    return MemoireProcedurale(chemin).enregistrer_trajectoire(intention, etapes_outils, **options)


def compiler_skill_depuis_trajectoires(empreinte_intention: str, *, chemin: str | Path | None = None,
                                       **options) -> dict | None:
    return MemoireProcedurale(chemin).compiler_skill_depuis_trajectoires(empreinte_intention, **options)


def executer_skill_procedurale(intention: str, entree: dict | None = None, *, outils: dict,
                               chemin: str | Path | None = None, **options) -> dict:
    return MemoireProcedurale(chemin).executer_skill_procedurale(intention, entree, outils=outils, **options)


def lister_skills(*, chemin: str | Path | None = None, **options) -> list[dict]:
    return MemoireProcedurale(chemin).lister_skills(**options)


# --------------------------------------------------------------------------- contrôle d'accès de l'outil MCP

ROLES_APPRENTISSAGE = frozenset({"agent", "admin"})
ACTIONS = {"enregistrer_trajectoire": ROLES_APPRENTISSAGE, "compiler": ROLES_APPRENTISSAGE,
           "lister": None, "executer": None}


def autoriser_action(identite, jeton, action: str, cle_secrete: str | None) -> tuple[bool, str]:
    """RBAC : jeton HMAC de l'identité obligatoire ; « lister » et « executer » ouverts à toute identité signée
    (dans son locataire), « enregistrer_trajectoire » et « compiler » réservés à ROLES_APPRENTISSAGE."""
    from controle_acces import verifier_signature_identite

    if action not in ACTIONS:
        return False, "action_inconnue"
    if not cle_secrete or len(cle_secrete) < 16:
        return False, "cle_non_configuree"
    if not isinstance(jeton, str) or not verifier_signature_identite(identite, jeton, cle_secrete):
        return False, "jeton_invalide"
    roles_requis = ACTIONS[action]
    if roles_requis is not None and not roles_requis & set(identite.roles):
        return False, "role_non_autorise"
    return True, "ok"
