"""Auditeur et réparateur de dépôt réel (v1.83, étape 94) : scanner vite, réparer sous preuve, n'écrire que sur ordre.

    from src.auditeur_repo_temps_reel import AuditeurRepoTempsReel
    auditeur = AuditeurRepoTempsReel()
    scan = auditeur.scanner_depot(Path("src"))                       # inventaire SHA-256 et constats
    correctif = auditeur.generer_et_certifier_correctif(Path("a.py"), scan.constats[0])   # un diff, rien d'écrit
    rapport = auditeur.auditer_et_reparer_lot(Path("src"))           # lecture seule par défaut

Le scan lit chaque fichier une fois : empreinte SHA-256, pare-feu Rust (`nemea_shield`), puis, pour Python, un seul
parcours de l'arbre syntaxique. Un secret trouvé est situé et nommé, jamais recopié.

Un correctif passe, dans l'ordre :
1. Ancrage. Le fichier est dans le dépôt, le symbole est dans le fichier et dans l'index de la sonde AST, l'empreinte
   n'a pas changé, et une nouvelle analyse retrouve le constat. Sinon HALLUCINATION ou PERIME : rien n'est essayé.
2. Bac à sable. Le correctif est posé sur une copie, par une transaction réversible.
3. Relecture. Le code obtenu se lit, et son arbre est celui qu'une seconde réécriture, faite sur l'arbre et non sur le
   texte, avait prédit : rien d'autre n'a bougé.
4. Preuve Z3 (`prouver_correctif`) : exports publics conservés avec leur signature, risque strictement réduit, aucune
   règle aggravée, empreintes concordantes.
Un seul échec, et la copie revient à son empreinte de départ.

Ce que la preuve ne dit pas. Elle ne démontre pas que le programme fait la même chose. Chaque correctif porte donc son
effet :
- IDENTIQUE : `-> None` sur une fonction qui ne rend rien, `except BaseException:` là où l'exception est relancée ;
- RESTREINT : `except Exception:`, qui laisse désormais passer Ctrl-C et `sys.exit()` ;
- A_RELIRE : `ast.literal_eval` au lieu de `eval`, liste d'arguments au lieu de `shell=True`, ou patch fourni par un
  tiers. Le résultat peut changer : certifié et rendu en diff, jamais appliqué par le lot, sauf `effets_admis`.
Secrets, `exec`, `os.system` et fonctions trop complexes sont signalés sans correctif : ils demandent un humain.

Limites.
- L'analyse AST ne couvre que Python. Elle lit des noms, pas des types : `getattr(builtins, "eval")` lui échappe.
- Un appel marqué `# nosec` ou `# noqa` est tenu pour assumé : il reste listé, en gravité FAIBLE.
- Némée ne distingue pas un secret d'un exemple de documentation. Les fichiers `.env` ne sont pas lus.
- Les énoncés Z3 portent sur des valeurs relevées : c'est une conjonction vérifiée, pas une preuve du programme.
- Le bac à sable refuse de réécrire plus de la moitié des lignes d'un fichier : un fichier minuscule n'est donc parfois
  corrigé qu'en partie.
- Annuler une transaction demande la clé de l'auditeur qui l'a faite. La ligne de commande en tire une nouvelle à
  chaque fois : après `--appliquer`, le retour en arrière passe par git.

Commande : `python -m src.auditeur_repo_temps_reel [racine] [--appliquer] [--json]`."""

from __future__ import annotations

import argparse
import ast
import bisect
import contextlib
import difflib
import fnmatch
import gc
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sys
import tempfile
import time
import tokenize
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

import z3

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:
    sys.path.insert(0, str(RACINE_PROJET))

from src import bac_sable_outils_agent as bso
from src import noyau_rust_hybride as noyau
from src import reacteur_souverain_unifie as rsu
from src import sonde_ast_rayons_x as sonde_ast

VERSION, SCHEMA = "1.83", "usine-gnj/auditeur-repo/1"
MOTIFS_EXCLUS = (
    ".git", ".venv*", "venv", "env", "__pycache__", "node_modules", "target", "build", "dist", ".cache", ".idea",
    ".vscode", ".pytest_cache", ".ruff_cache", "modeles_locaux", "chroma_db", "*.transactions", ".env*", "*.pyc",
    "*.pyd", ".usine_index.sqlite*")
GRAVITES = CRITIQUE, ELEVEE, MODEREE, FAIBLE = "CRITIQUE", "ELEVEE", "MODEREE", "FAIBLE"
POIDS = {CRITIQUE: 100, ELEVEE: 25, MODEREE: 5, FAIBLE: 1}
EFFETS = IDENTIQUE, RESTREINT, A_RELIRE = "IDENTIQUE", "RESTREINT", "A_RELIRE"
STATUTS = CERTIFIE, HALLUCINATION, PERIME, NON_REPARABLE, REJETE = (
    "CORRECTIF_CERTIFIE_Z3", "REJET_HALLUCINATION", "REJET_PERIME", "NON_REPARABLE", "REJET_NON_PROUVE")
ENONCES = EXPORTS, RISQUE, AGGRAVATION, INTEGRITE, CIBLE = (
    "EXPORTS_CONSERVES", "RISQUE_REDUIT", "AUCUNE_REGLE_AGGRAVEE", "INTEGRITE_SHA256", "SEULE_LA_CIBLE_CHANGE")
MODULE, SEUIL_COMPLEXITE, TAILLE_MAX, DELAI_Z3_MS = "<module>", 15, 5_000_000, 5_000
_SECRETS = ("cle_", "jeton_", "jwt", "pem", "secret")
_BLOCS = {ast.If: 1, ast.IfExp: 1, ast.For: 1, ast.AsyncFor: 1, ast.While: 1, ast.ExceptHandler: 1, ast.Assert: 1,
          ast.match_case: 1}
_FEUILLES = frozenset({ast.Name, ast.Constant, ast.Load, ast.Store, ast.Del, ast.alias, ast.Pass, ast.Break,
                       ast.Continue, ast.Global, ast.Nonlocal, *ast.operator.__subclasses__(),
                       *ast.unaryop.__subclasses__(), *ast.cmpop.__subclasses__(), *ast.boolop.__subclasses__()})
_FONCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SYSTEME = {("os", "system"), ("os", "popen"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput")}
_LANCEURS = ("run", "call", "check_call", "check_output", "Popen")
# Commande sans guillemet, variable, motif ni enchaînement ; le premier mot ne doit pas être interne au shell.
_COMMANDE_SIMPLE = re.compile(r"[\w./:=@,+-]+(?: [\w./:=@,+-]+)*", re.ASCII)
_INTERNES = frozenset(re.findall(
    r"\w+", "assoc call cd chdir cls copy date del dir echo erase exit export for ftype if md mkdir mklink move path "
    "pause popd prompt pushd rd rem ren rename rmdir set source start time title type ulimit umask ver verify vol"))


class ErreurAudit(ValueError):
    """Demande mal formée : rien n'a été lu ni écrit."""


def _exiger(condition, detail: str) -> None:
    if not condition:
        raise ErreurAudit(detail)


# --- Analyse d'un fichier -----------------------------------------------------------------------------------------
def _constat(regle: str, gravite: str, ligne: int, symbole: str = MODULE, detail: str = "", colonne: int = 0) -> dict:
    return {"regle": regle, "gravite": gravite, "ligne": ligne, "colonne": colonne, "symbole": symbole,
            "detail": detail}


def _constats_nemea(octets: bytes) -> list:
    """Secrets, données personnelles et formules d'injection : où et de quel genre, jamais quoi."""
    trouves = noyau.nemea_shield.scanner_nemea(octets)
    if not trouves:
        return []
    fins = [m.start() for m in re.finditer(rb"\n", octets)]
    rendu = []
    for categorie, debut, _ in trouves:
        secret = categorie.startswith(_SECRETS)
        injection = categorie.startswith("injection")
        rendu.append(_constat("SECRET" if secret else "INJECTION" if injection else "DONNEE_PERSONNELLE",
                              CRITIQUE if secret else FAIBLE if injection else MODEREE,
                              bisect.bisect_left(fins, debut) + 1, detail=categorie))
    return rendu


def _relance(handler: ast.ExceptHandler) -> bool:
    """Le bloc contient un `raise` nu, hors fonction imbriquée."""
    pile = list(handler.body)
    while pile:
        noeud = pile.pop()
        if isinstance(noeud, ast.Raise) and noeud.exc is None:
            return True
        if not isinstance(noeud, (*_FONCTIONS, ast.ClassDef, ast.Lambda)):
            pile += ast.iter_child_nodes(noeud)
    return False


def _appel_risque(noeud: ast.Call) -> tuple | None:
    """(règle, gravité, détail) d'un appel dangereux."""
    fonction, nom = noeud.func, ""
    if isinstance(fonction, ast.Name):
        nom = fonction.id
        if nom in ("eval", "exec"):
            fige = noeud.args and isinstance(noeud.args[0], ast.Constant)
            return nom.upper(), ELEVEE if fige else CRITIQUE, "texte constant" if fige else "texte calculé"
    elif isinstance(fonction, ast.Attribute):
        nom = fonction.attr
        if isinstance(fonction.value, ast.Name) and (fonction.value.id, nom) in _SYSTEME:
            return "APPEL_SYSTEME", ELEVEE, f"{fonction.value.id}.{nom}"
    for motcle in noeud.keywords:
        if motcle.arg == "shell" and isinstance(motcle.value, ast.Constant) and motcle.value.value:
            fige = noeud.args and isinstance(noeud.args[0], ast.Constant)
            return "SHELL_TRUE", ELEVEE if fige else CRITIQUE, "commande constante" if fige else "commande calculée"
    return None


def _constats_ast(arbre: ast.Module, octets: bytes, seuil: int) -> list:
    """Un seul parcours. La complexité d'une fonction compte ses fonctions imbriquées, comme `rsu.complexite`."""
    rendu, lignes = [], None
    noms, parents, poids, fonctions = [MODULE], [0], [0], []  # par portée : nom qualifié, parent, complexité
    pile = [(arbre, 0)]
    while pile:
        noeud, portee = pile.pop()
        genre = type(noeud)
        if genre in _FONCTIONS or genre is ast.ClassDef:
            noms.append(noeud.name if portee == 0 else f"{noms[portee]}.{noeud.name}")
            parents.append(portee)
            poids.append(0)
            portee = len(noms) - 1
            if genre is not ast.ClassDef:
                fonctions.append((portee, noeud))
                if noeud.returns is None:
                    rendu.append(_constat("RETOUR_NON_TYPE", FAIBLE, noeud.lineno, noms[portee], "", noeud.col_offset))
        elif genre in _BLOCS:
            poids[portee] += 1
            if genre is ast.ExceptHandler and noeud.type is None:
                relance = _relance(noeud)
                rendu.append(_constat("EXCEPT_NU", FAIBLE if relance else ELEVEE, noeud.lineno, noms[portee],
                                      "relance l'exception" if relance else "avale Ctrl-C et sys.exit()",
                                      noeud.col_offset))
        elif genre is ast.BoolOp:
            poids[portee] += len(noeud.values) - 1
        elif genre is ast.comprehension:
            poids[portee] += 1 + len(noeud.ifs)
        elif genre is ast.Call and (risque := _appel_risque(noeud)):
            regle, gravite, detail = risque
            lignes = octets.splitlines() if lignes is None else lignes
            marques = b" ".join({lignes[n - 1] for n in (noeud.lineno, noeud.end_lineno) if n <= len(lignes)})
            if re.search(rb"#.*\b(?:nosec|noqa)\b", marques):
                gravite, detail = FAIBLE, f"{detail}, assumé"
            rendu.append(_constat(regle, gravite, noeud.lineno, noms[portee], detail, noeud.col_offset))
        for champ in noeud._fields:
            valeur = getattr(noeud, champ, None)
            if type(valeur) is list:
                pile += [(e, portee) for e in valeur if isinstance(e, ast.AST) and type(e) not in _FEUILLES]
            elif isinstance(valeur, ast.AST) and type(valeur) not in _FEUILLES:
                pile.append((valeur, portee))
    for portee in range(len(noms) - 1, 0, -1):
        poids[parents[portee]] += poids[portee]
    for portee, noeud in fonctions:
        if (total := poids[portee] + 1) > seuil:
            rendu.append(_constat("COMPLEXITE", ELEVEE if total > 3 * seuil else MODEREE, noeud.lineno, noms[portee],
                                  f"complexité {total}, seuil {seuil}", noeud.col_offset))
    return rendu


def analyser_source(octets: bytes, python: bool = True, seuil: int = SEUIL_COMPLEXITE,
                    arbre: ast.Module | None = None) -> list:
    """Les constats d'un fichier, dans l'ordre des lignes. Un fichier Python illisible est un constat, pas une erreur.
    `arbre` : celui de ces octets, s'il est déjà lu."""
    rendu = _constats_nemea(octets)
    if python:
        try:
            rendu += _constats_ast(arbre or ast.parse(octets), octets, seuil)
        except (SyntaxError, ValueError, RecursionError) as exc:
            rendu.append(_constat("SYNTAXE", ELEVEE, getattr(exc, "lineno", 0) or 0, detail=type(exc).__name__))
    return sorted(rendu, key=lambda c: (c["ligne"], c["colonne"], c["regle"]))


def risque(constats: Iterable) -> int:
    return sum(POIDS[c["gravite"]] for c in constats)


def sante(total: int, lignes: int) -> float:
    """De 0 à 100 : 100 sans constat, 50 quand le risque atteint 10 points pour mille lignes."""
    return round(100 / (1 + 100 * total / max(1_000, lignes)), 1)


# --- Rapports -----------------------------------------------------------------------------------------------------
@dataclass
class RapportScan:
    """`inventaire` : chaque fichier lu, sa taille et son empreinte. `empreinte` et `signature` portent sur lui."""

    racine: str
    inventaire: list
    ignores: list
    constats: list
    lignes: int
    moteur: str
    empreinte: str
    signature: str
    duree_ms: float

    @property
    def risque(self) -> int:
        return risque(self.constats)

    @property
    def sante(self) -> float:
        return sante(self.risque, self.lignes)

    def vers_dict(self) -> dict:
        return {**asdict(self), "schema": SCHEMA, "risque": self.risque, "sante": self.sante}


@dataclass
class CorrectifCertifie:
    """Ce que rend un essai, certifié ou non. `diff` n'existe que certifié ; `contenu` est le fichier corrigé."""

    statut: str
    fichier: str
    regles: list = field(default_factory=list)
    symboles: list = field(default_factory=list)
    motif: str = ""
    effet: str = ""
    risque_avant: int = 0
    risque_apres: int = 0
    sha256_avant: str = ""
    sha256_apres: str = ""
    preuve: dict = field(default_factory=dict)
    rollback: dict = field(default_factory=dict)
    diff: str = ""
    transaction: str = ""
    signature: str = ""
    duree_ms: float = 0.0
    contenu: bytes = field(default=b"", repr=False)

    @property
    def certifie(self) -> bool:
        return self.statut == CERTIFIE

    def scelle(self) -> str:
        """Ce que la signature couvre : le fichier, ses deux empreintes, l'effet et la preuve."""
        return rsu._canonique([SCHEMA, self.statut, self.fichier, self.sha256_avant, self.sha256_apres, self.effet,
                               self.preuve.get("empreinte", "")])

    def vers_dict(self) -> dict:
        return {nom: getattr(self, nom) for nom in self.__dataclass_fields__ if nom != "contenu"}


@dataclass
class RapportAudit:
    """`constats` : par gravité, puis par criticité du symbole. `sante_projetee` : si tous les correctifs certifiés que
    le lot peut appliquer l'étaient ; `sante_apres` : ce que relit un second scan."""

    mode: str
    racine: str
    scan: RapportScan
    constats: list
    correctifs: list
    rejets: list
    sante_avant: float
    sante_projetee: float
    sante_apres: float
    duree_ms: float

    @property
    def transactions(self) -> list:
        return [c.transaction for c in self.correctifs if c.transaction]

    def vers_dict(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "mode": self.mode, "racine": self.racine,
                "duree_ms": self.duree_ms, "duree_scan_ms": self.scan.duree_ms, "sante_avant": self.sante_avant,
                "sante_projetee": self.sante_projetee, "sante_apres": self.sante_apres, "constats": self.constats,
                "gravites": dict(Counter(c["gravite"] for c in self.constats)),
                "inventaire": {"fichiers": len(self.scan.inventaire), "empreinte": self.scan.empreinte,
                               "signature": self.scan.signature},
                "correctifs": [c.vers_dict() for c in self.correctifs], "rejets": [c.vers_dict() for c in self.rejets],
                "transactions": self.transactions}


# --- Correctifs : une écriture sur le texte, une autre sur l'arbre --------------------------------------------------
class _SansCorrectif(Exception):
    """Aucune réécriture sûre pour ce constat."""


class _Source:
    """Un fichier lu une fois : octets, arbre, débuts de lignes, et les nœuds visables rangés par position."""

    def __init__(self, octets: bytes) -> None:
        self.octets, self.arbre = octets, ast.parse(octets)
        # Premier octet de chaque ligne, marque UTF-8 exclue, comme les compte l'analyseur de Python.
        self.debuts = [3 if octets.startswith(b"\xef\xbb\xbf") else 0,
                       *(m.end() for m in re.finditer(rb"\r\n|\r|\n", octets))]
        self.noeuds, self.ecrits = {}, set()
        for noeud in ast.walk(self.arbre):
            if isinstance(noeud, (*_FONCTIONS, ast.ExceptHandler, ast.Call)):
                self.noeuds.setdefault((noeud.lineno, noeud.col_offset), []).append(noeud)
            elif isinstance(noeud, ast.Name) and not isinstance(noeud.ctx, ast.Load):
                self.ecrits.add(noeud.id)
            elif isinstance(noeud, ast.arg):
                self.ecrits.add(noeud.arg)

    def viser(self, genres, constat: Mapping) -> ast.AST:
        """Le nœud du constat. `eval(x)(y)` commence au même endroit que `eval(x)` : la règle les départage."""
        trouves = [n for n in self.noeuds.get((constat["ligne"], constat["colonne"]), ()) if isinstance(n, genres)]
        if genres is ast.Call:
            trouves = [n for n in trouves if (_appel_risque(n) or ("",))[0] == constat["regle"]]
        if len(trouves) != 1:
            raise _SansCorrectif("cible ambiguë")
        return trouves[0]

    def bornes(self, noeud: ast.AST) -> tuple:
        return (self.debuts[noeud.lineno - 1] + noeud.col_offset,
                self.debuts[noeud.end_lineno - 1] + noeud.end_col_offset)

    def libre(self, *noms: str) -> bool:
        """Aucun de ces noms intégrés n'est redéfini, où que ce soit dans le fichier."""
        return not (self.ecrits | rsu._definis(self.arbre)) & set(noms)

    def module_importe(self, alias: str) -> str | None:
        """Le module que `alias` désigne par un `import` de premier niveau, s'il n'est jamais redéfini."""
        noms = {a.name for n in self.arbre.body if isinstance(n, ast.Import) for a in n.names
                if (a.asname or a.name) == alias}
        return noms.pop() if len(noms) == 1 and alias not in self.ecrits else None


def _sans_retour(fonction) -> bool:
    """Ne rend jamais de valeur, n'est ni générateur, ni ébauche à redéfinir, ni décorée (un cadre lirait `-> None`)."""
    corps = fonction.body[1:] if ast.get_docstring(fonction, clean=False) is not None else fonction.body
    ebauche = all(isinstance(n, (ast.Pass, ast.Raise)) or
                  (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)) for n in corps)
    pile = list(fonction.body)
    while pile:
        noeud = pile.pop()
        if isinstance(noeud, (ast.Yield, ast.YieldFrom)) or (isinstance(noeud, ast.Return) and noeud.value is not None):
            return False
        if not isinstance(noeud, (*_FONCTIONS, ast.ClassDef, ast.Lambda)):
            pile += ast.iter_child_nodes(noeud)
    return not ebauche and not fonction.decorator_list


def _fin_signature(fonction, source: _Source) -> int:
    """Position du deux-points qui ferme `def f(...)`."""
    debuts, profondeur = source.debuts, 0
    lignes = source.octets[debuts[fonction.lineno - 1]:debuts[fonction.end_lineno - 1]
                           + fonction.end_col_offset].decode("utf-8")
    for jeton in tokenize.generate_tokens(io.StringIO(lignes, newline="").readline):
        if jeton.type == tokenize.OP:
            profondeur += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(jeton.string, 0)
            if jeton.string == ":" and not profondeur:
                rang, colonne = jeton.start
                return debuts[fonction.lineno + rang - 2] + len(jeton.line[:colonne].encode("utf-8"))
    raise _SansCorrectif("signature illisible")


def effet_prevu(constat: Mapping) -> str:
    """L'effet qu'aurait un correctif de ce constat ; vide si la règle n'en a pas, ou si l'appel est assumé."""
    if constat["detail"].endswith("assumé"):
        return ""
    if constat["regle"] == "EXCEPT_NU":
        return IDENTIQUE if constat["gravite"] == FAIBLE else RESTREINT
    return {"RETOUR_NON_TYPE": IDENTIQUE, "EVAL": A_RELIRE, "SHELL_TRUE": A_RELIRE}.get(constat["regle"], "")


def _editer(constat: Mapping, source: _Source) -> list:
    """[(début, fin, octets neufs)]. L'arbre reçoit la même correction, écrite à part : l'appelant compare. Un refus
    survient toujours avant la première retouche de l'arbre."""
    regle, octets, bornes = constat["regle"], source.octets, source.bornes
    if regle == "EXCEPT_NU":
        handler = source.viser(ast.ExceptHandler, constat)
        debut, fin = bornes(handler)
        nom = "BaseException" if _relance(handler) else "Exception"
        lu = re.compile(rb"except[ \t]*:").match(octets, debut, fin)
        if not lu or not source.libre(nom):
            raise _SansCorrectif("bloc `except` illisible, ou nom redéfini")
        handler.type = ast.Name(nom, ast.Load())
        return [(debut, lu.end(), f"except {nom}:".encode())]
    if regle == "RETOUR_NON_TYPE":
        fonction = source.viser(_FONCTIONS, constat)
        if not _sans_retour(fonction):
            raise _SansCorrectif("rend une valeur, est décorée ou n'est qu'une ébauche : type à écrire à la main")
        place = _fin_signature(fonction, source)
        fonction.returns = ast.Constant(None)
        return [(place, place, b" -> None")]
    if regle == "EVAL":
        appel, importe = source.viser(ast.Call, constat), source.module_importe("ast") == "ast"
        if len(appel.args) != 1 or appel.keywords or isinstance(appel.args[0], ast.Starred) or \
                not source.libre("eval") or not (importe or source.libre("ast")):
            raise _SansCorrectif("`eval` avec contexte, ou nom redéfini")
        debut, fin = bornes(appel.func)
        edits = [] if importe else [_importer_ast(source)]
        appel.func = ast.Attribute(ast.Name("ast", ast.Load()), "literal_eval", ast.Load())
        return [*edits, (debut, fin, b"ast.literal_eval")]
    if regle == "SHELL_TRUE":
        appel = source.viser(ast.Call, constat)
        motcle = next(m for m in appel.keywords if m.arg == "shell")
        commande = appel.args[0].value if appel.args and isinstance(appel.args[0], ast.Constant) else None
        lanceur = isinstance(appel.func, ast.Attribute) and isinstance(appel.func.value, ast.Name) and \
            appel.func.attr in _LANCEURS and source.module_importe(appel.func.value.id) == "subprocess"
        if not lanceur or type(commande) is not str or not _COMMANDE_SIMPLE.fullmatch(commande) or \
                commande.split()[0].lower() in _INTERNES:
            raise _SansCorrectif("commande calculée, interne au shell ou à découper à la main")
        mots = commande.split()
        edits = [(*bornes(appel.args[0]), json.dumps(mots).encode()), (*bornes(motcle.value), b"False")]
        appel.args[0], motcle.value = ast.List([ast.Constant(m) for m in mots], ast.Load()), ast.Constant(False)
        return edits
    raise _SansCorrectif("demande une décision humaine")


def _importer_ast(source: _Source) -> tuple:
    """`import ast`, après la documentation et les `from __future__`. Une seule fois par arbre."""
    arbre, rang = source.arbre, 0
    for noeud in arbre.body:
        doc = rang == 0 and isinstance(noeud, ast.Expr) and isinstance(noeud.value, ast.Constant)
        if not doc and not (isinstance(noeud, ast.ImportFrom) and noeud.module == "__future__"):
            break
        rang += 1
    if rang == len(arbre.body):
        raise _SansCorrectif("module sans instruction")
    suivant = arbre.body[rang]
    ligne = min([suivant.lineno, *(d.lineno for d in getattr(suivant, "decorator_list", ()))])
    if rang and arbre.body[rang - 1].end_lineno >= ligne:
        raise _SansCorrectif("deux instructions sur la même ligne")
    arbre.body.insert(rang, ast.Import([ast.alias("ast")]))
    fin, place = b"\r\n" if b"\r\n" in source.octets else b"\n", source.debuts[ligne - 1]
    return place, place, b"import ast" + fin


def corriger_octets(octets: bytes, constats: Iterable, partiel: bool = False) -> tuple:
    """(octets corrigés, arbre prédit, constats corrigés). Les constats sont ceux de `octets`. `partiel` : passer ceux
    qu'aucune réécriture sûre ne corrige, au lieu de refuser."""
    try:
        octets.decode("utf-8")
    except UnicodeDecodeError:
        raise _SansCorrectif("fichier qui n'est pas en UTF-8") from None
    source, edits, corriges = _Source(octets), [], []
    for constat in constats:
        try:
            edits += _editer(constat, source)
            corriges.append(constat)
        except _SansCorrectif:
            if not partiel:
                raise
    if not corriges:
        raise _SansCorrectif("aucune réécriture sûre")
    neuf = octets
    for debut, fin, remplacement in sorted(edits, reverse=True):
        neuf = neuf[:debut] + remplacement + neuf[fin:]
    return neuf, ast.dump(source.arbre), corriges


# --- Preuve -------------------------------------------------------------------------------------------------------
def exports_publics(arbre: ast.Module) -> dict:
    """{nom public: empreinte de son interface}. Fonctions, classes et méthodes publiques avec leurs arguments ; tout
    autre nom par sa seule présence. Le type de retour est rangé à part, sous « nom -> »."""
    rendu = {nom: "nom" for nom in rsu._definis(arbre) if not nom.startswith("_")}
    pile = [("", n) for n in arbre.body]
    while pile:
        prefixe, noeud = pile.pop()
        nom = getattr(noeud, "name", "")
        if isinstance(noeud, _FONCTIONS) and (not nom.startswith("_") or nom.endswith("__")):
            rendu[prefixe + nom] = rsu._sha256(" ".join(
                [type(noeud).__name__, ast.dump(noeud.args), *map(ast.dump, noeud.decorator_list)]))
            rendu[f"{prefixe}{nom} ->"] = ast.dump(noeud.returns) if noeud.returns else ""
        elif isinstance(noeud, ast.ClassDef) and not nom.startswith("_"):
            rendu[prefixe + nom] = rsu._sha256(" ".join(map(ast.dump, (*noeud.bases, *noeud.keywords,
                                                                       *noeud.decorator_list))))
            pile += [(f"{prefixe}{nom}.", n) for n in noeud.body]
        elif isinstance(noeud, (ast.If, ast.Try, ast.With)):
            pile += [(prefixe, n) for n in ast.iter_child_nodes(noeud) if isinstance(n, ast.stmt)]
        elif isinstance(noeud, ast.Assign) and "__all__" in [getattr(c, "id", "") for c in noeud.targets]:
            rendu["__all__"] = ast.dump(noeud.value)
    return rendu


def exports_rompus(avant: Mapping, apres: Mapping) -> list:
    """Noms retirés, ou dont l'interface a changé. Seul ajout permis : un type de retour là où il n'y en avait pas."""
    return sorted(nom for nom, interface in avant.items()
                  if apres.get(nom) != interface and not (nom.endswith(" ->") and not interface and nom in apres))


def prouver_correctif(faits: Mapping) -> dict:
    """Cherche un contre-exemple à cinq énoncés. `faits` : `exports` {nom: conservé}, `avant` et `apres` {règle:
    risque}, `empreintes` [(attendue, relue)], `cible` (arbre prédit, arbre obtenu), ou rien pour un patch tiers."""
    depart, contexte = time.perf_counter_ns(), z3.Context()
    solveur = z3.Solver(ctx=contexte)
    solveur.set("timeout", DELAI_Z3_MS)

    def entier(nom: str, valeur: int):
        variable = z3.Int(nom, contexte)
        solveur.add(variable == z3.IntVal(valeur, contexte))
        return variable

    regles, zero = sorted({*faits["avant"], *faits["apres"]}), z3.IntVal(0, contexte)
    avant = {r: entier(f"avant {r}", faits["avant"].get(r, 0)) for r in regles}
    apres = {r: entier(f"apres {r}", faits["apres"].get(r, 0)) for r in regles}
    conserves = [entier(f"export {nom}", int(bool(garde))) for nom, garde in sorted(faits["exports"].items())]
    paires = [(entier(f"attendue {i}", int(a, 16)), entier(f"relue {i}", int(b, 16)))
              for i, (a, b) in enumerate(faits["empreintes"])]
    violations = {
        EXPORTS: z3.Or([c != 1 for c in conserves] + [z3.BoolVal(False, contexte)]),
        RISQUE: z3.Sum([zero, *apres.values()]) >= z3.Sum([zero, *avant.values()]),
        AGGRAVATION: z3.Or([apres[r] > avant[r] for r in regles] + [z3.BoolVal(False, contexte)]),
        INTEGRITE: z3.Or([a != b for a, b in paires])}
    if faits["cible"]:
        predit, obtenu = (entier(nom, int(e, 16)) for nom, e in zip(("predit", "obtenu"), faits["cible"], strict=True))
        violations[CIBLE] = predit != obtenu
    enonces = dict.fromkeys(violations, rsu.INDECIS)
    if solveur.check() == z3.sat:  # des faits contradictoires prouveraient tout
        for nom, violation in violations.items():
            issue = solveur.check(violation)
            enonces[nom] = rsu.PROUVE if issue == z3.unsat else rsu.REFUTE if issue == z3.sat else rsu.INDECIS
    corps = {"schema": SCHEMA, "enonces": enonces, "faits_sha256": rsu._sha256(rsu._canonique(faits)),
             "exports": len(conserves), "statut": rsu.PROUVE if set(enonces.values()) == {rsu.PROUVE} else rsu.REFUTE}
    return {**corps, "empreinte": rsu._sha256(rsu._canonique(corps)), "duree_ms": rsu._ms(depart)}


@contextlib.contextmanager
def _sans_ramassage():
    """Un arbre syntaxique par fichier, libéré aussitôt : le ramasse-miettes les parcourrait sans rien trouver."""
    actif = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if actif:
            gc.enable()


# --- Auditeur -----------------------------------------------------------------------------------------------------
def lister_fichiers(racine: Path, motifs_exclus: tuple = MOTIFS_EXCLUS) -> list:
    """Chemins relatifs, triés. Un motif vaut pour un nom de fichier ou de dossier, ou pour un chemin entier. Les liens
    ne sont pas suivis."""
    rendu, pile = [], [""]
    while pile:
        dossier = pile.pop()
        with os.scandir(racine / dossier) as entrees:
            for entree in entrees:
                chemin = f"{dossier}{entree.name}"
                if entree.is_symlink() or any(fnmatch.fnmatch(entree.name, m) or fnmatch.fnmatch(chemin, m)
                                              for m in motifs_exclus):
                    continue
                if entree.is_dir(follow_symlinks=False):
                    pile.append(chemin + "/")
                elif entree.is_file(follow_symlinks=False):
                    rendu.append(chemin)
    return sorted(rendu)


class AuditeurRepoTempsReel:
    """`cle` signe inventaires et correctifs. `effets_admis` : ce que le lot a le droit d'appliquer quand on le lui
    demande. `dossier_transactions` : où garder les octets d'avant ; par défaut `<racine>.transactions`, à côté."""

    def __init__(self, racine=RACINE_PROJET, *, cle: bytes | None = None, seuil_complexite: int = SEUIL_COMPLEXITE,
                 effets_admis: tuple = (IDENTIQUE, RESTREINT), dossier_transactions=None, chemin_index=None) -> None:
        self._cle = secrets.token_bytes(32) if cle is None else cle
        _exiger(type(self._cle) is bytes and len(self._cle) >= 32, "cle : 32 octets au moins")
        _exiger(type(seuil_complexite) is int and seuil_complexite >= 1, "seuil_complexite : entier positif")
        _exiger(not isinstance(effets_admis, str) and set(effets_admis) <= set(EFFETS),
                f"effets_admis : parmi {', '.join(EFFETS)}")
        self.seuil, self.effets_admis = seuil_complexite, tuple(effets_admis)
        self._dossier, self._index, self.motifs = dossier_transactions, chemin_index, MOTIFS_EXCLUS
        self.racine = self._racine(racine)

    @staticmethod
    def _racine(racine) -> Path:
        lue = Path(racine).resolve()
        _exiger(lue.is_dir(), f"racine : dossier introuvable, {racine}")
        return lue

    def _signer(self, texte: str) -> str:
        return hmac.new(self._cle, texte.encode("utf-8"), hashlib.sha256).hexdigest()

    @contextlib.contextmanager
    def _sonde(self):
        """La sonde AST, à jour. Son index vit dans le dossier temporaire : le dépôt audité n'est pas touché."""
        index = self._index or Path(tempfile.gettempdir()) / f"auditeur-{rsu._sha256(str(self.racine))[:16]}.sqlite"
        with sonde_ast.Sonde(self.racine, index) as sonde:
            sonde.rafraichir(inclure_notes=False)
            yield sonde

    # Scan
    def scanner_depot(self, racine: Path | None = None, motifs_exclus: tuple = MOTIFS_EXCLUS) -> RapportScan:
        """Lit tout, n'écrit rien. La racine scannée devient celle des correctifs qui suivent."""
        depart = time.perf_counter_ns()
        _exiger(not isinstance(motifs_exclus, str), "motifs_exclus : liste de motifs attendue")
        self.racine, self.motifs = self._racine(racine or self.racine), tuple(motifs_exclus)
        inventaire, ignores, constats, lignes = [], [], [], 0
        with _sans_ramassage():
            for chemin in lister_fichiers(self.racine, self.motifs):
                absolu = self.racine / chemin
                try:
                    if absolu.stat().st_size > TAILLE_MAX:
                        ignores.append({"chemin": chemin, "raison": "trop gros"})
                        continue
                    octets = absolu.read_bytes()
                except OSError as exc:
                    ignores.append({"chemin": chemin, "raison": type(exc).__name__})
                    continue
                empreinte = rsu._sha256(octets)
                inventaire.append({"chemin": chemin, "taille": len(octets), "sha256": empreinte})
                if b"\0" in octets[:8_192]:  # binaire : inventorié, pas analysé
                    continue
                lignes += octets.count(b"\n") + 1
                test = sonde_ast.est_fichier_test(chemin)
                constats += [{"fichier": chemin, **c, "test": test, "sha256": empreinte}
                             for c in analyser_source(octets, chemin.endswith(".py"), self.seuil)]
        constats.sort(key=lambda c: (GRAVITES.index(c["gravite"]), c["test"], c["fichier"], c["ligne"], c["colonne"]))
        racine_sha = rsu._sha256(rsu._canonique(inventaire))
        return RapportScan(str(self.racine), inventaire, ignores, constats, lignes, noyau.MOTEUR_ACTIF, racine_sha,
                           self._signer(racine_sha), rsu._ms(depart))

    def verifier_inventaire(self, scan: RapportScan) -> dict:
        """La signature est la nôtre, et chaque fichier est encore celui qui a été lu."""
        signe = hmac.compare_digest(self._signer(rsu._sha256(rsu._canonique(scan.inventaire))), scan.signature)
        modifies = [f["chemin"] for f in scan.inventaire if not (Path(scan.racine) / f["chemin"]).is_file() or
                    rsu._sha256((Path(scan.racine) / f["chemin"]).read_bytes()) != f["sha256"]]
        return {"signature": signe, "modifies": modifies, "valide": signe and not modifies}

    # Ancrage
    def _situer(self, chemin_fichier) -> tuple:
        """(chemin relatif, octets), ou (chemin tel que reçu, None) s'il ne désigne pas un fichier Python du dépôt."""
        brut = Path(chemin_fichier)
        absolu = (brut if brut.is_absolute() else self.racine / brut).resolve()
        if not absolu.is_relative_to(self.racine) or absolu.suffix != ".py" or not absolu.is_file():
            return str(chemin_fichier), None
        relatif = absolu.relative_to(self.racine)
        exclu = any(fnmatch.fnmatch(p, m) for p in (*relatif.parts, relatif.as_posix()) for m in self.motifs)
        return relatif.as_posix(), None if exclu else absolu.read_bytes()

    def _ancrer(self, chemin: str, octets: bytes, diagnostic: Mapping, sonde: sonde_ast.Sonde) -> tuple:
        """(constat relu dans le fichier, statut de refus, motif)."""
        if diagnostic.get("fichier", chemin) != chemin:
            return None, HALLUCINATION, f"le diagnostic parle de {diagnostic['fichier']}"
        symbole = diagnostic.get("symbole", MODULE)
        try:
            arbre = ast.parse(octets)
        except (SyntaxError, ValueError) as exc:
            return None, NON_REPARABLE, f"fichier illisible : {type(exc).__name__}"
        if symbole != MODULE:
            connus = set()
            pile = [("", n) for n in ast.iter_child_nodes(arbre)]
            while pile:
                prefixe, noeud = pile.pop()
                if isinstance(noeud, (*_FONCTIONS, ast.ClassDef)):
                    prefixe += noeud.name
                    connus.add(prefixe)
                    prefixe += "."
                pile += [(prefixe, n) for n in ast.iter_child_nodes(noeud)]
            if symbole not in connus or not sonde.resoudre_cible(f"{chemin}::{str(symbole).rpartition('.')[2]}"):
                return None, HALLUCINATION, f"symbole inexistant : {symbole}"
        if diagnostic.get("sha256") not in (None, rsu._sha256(octets)):
            return None, PERIME, "le fichier a changé depuis le constat"
        voulus = {nom: diagnostic[nom] for nom in ("regle", "ligne", "colonne", "symbole") if nom in diagnostic}
        lus = [c for c in analyser_source(octets, seuil=self.seuil) if all(c[n] == v for n, v in voulus.items())]
        if not lus:
            return None, HALLUCINATION, f"constat introuvable dans le fichier : {rsu._canonique(voulus)[:200]}"
        return lus[0], "", ""

    # Correctif
    def generer_et_certifier_correctif(self, chemin_fichier: Path, diagnostic: dict) -> CorrectifCertifie:
        """Essaie un correctif sur une copie et rend sa preuve. Le dépôt n'est pas écrit : voir `appliquer`.

        `diagnostic` : un constat du scan, ou au moins {"regle"}. Avec {"correctif": {"ancien", "nouveau"}}, c'est ce
        patch, écrit par un tiers, qui est jugé ; ses noms doivent exister et son effet est toujours A_RELIRE."""
        _exiger(isinstance(diagnostic, Mapping) and type(diagnostic.get("regle")) is str,
                "diagnostic : `regle` attendue")
        propose = diagnostic.get("correctif")
        _exiger(propose is None or (isinstance(propose, Mapping) and set(propose) == {"ancien", "nouveau"} and
                                    all(type(t) is str for t in propose.values()) and propose["ancien"]),
                "correctif : textes `ancien` et `nouveau` attendus")
        depart = time.perf_counter_ns()
        chemin, octets = self._situer(chemin_fichier)
        rendu = CorrectifCertifie(HALLUCINATION, chemin, [diagnostic["regle"]], [diagnostic.get("symbole", MODULE)])
        if octets is None:
            rendu.motif = "fichier Python inexistant dans le dépôt audité"
        else:
            with self._sonde() as sonde:
                constat, rendu.statut, rendu.motif = self._ancrer(chemin, octets, diagnostic, sonde)
            if constat:
                rendu.symboles = [constat["symbole"]]
                self._certifier(rendu, octets, [constat], propose)
        rendu.duree_ms = rsu._ms(depart)
        return rendu

    def _certifier(self, rendu: CorrectifCertifie, octets: bytes, constats: list, propose: Mapping | None = None,
                   partiel: bool = False) -> None:
        """Remplit `rendu`. `constats` ont été relus dans `octets`."""
        rendu.sha256_avant = rsu._sha256(octets)
        try:
            if propose:
                neuf, predit = self._poser_patch(octets, propose), None
                rendu.effet = A_RELIRE
            else:
                neuf, predit, corriges = corriger_octets(octets, constats, partiel)
                rendu.effet = max(map(effet_prevu, corriges), key=EFFETS.index)
                rendu.regles = sorted({c["regle"] for c in corriges})
                rendu.symboles = [c["symbole"] for c in corriges]
        except _SansCorrectif as exc:
            rendu.statut, rendu.motif = NON_REPARABLE, str(exc)
            return
        except LookupError as exc:
            rendu.statut, rendu.motif = HALLUCINATION, str(exc.args[0])
            return
        rendu.statut = REJETE
        with tempfile.TemporaryDirectory(prefix="auditeur-") as temporaire:
            copie = Path(temporaire).resolve() / "copie"
            cible = copie / rendu.fichier
            cible.parent.mkdir(parents=True)
            cible.write_bytes(octets)
            bac = bso.BacSableOutils(copie, self._cle, dossier=copie.with_name("transactions"))
            initiale = bso.empreinte_arborescence(copie)
            try:
                transaction = self._ecrire(bac, rendu.fichier, neuf, rendu.sha256_avant)
            except bso.Refus as exc:
                rendu.motif = f"bac à sable : {exc}"
                return
            try:
                self._juger(rendu, octets, cible.read_bytes(), neuf, predit)
            finally:
                if not rendu.certifie:
                    bac.annuler(transaction)
                    finale = bso.empreinte_arborescence(copie)
                    rendu.rollback = {"effectue": True, "identique": finale == initiale, "sha256": rsu._sha256(
                        cible.read_bytes())}

    def _poser_patch(self, octets: bytes, propose: Mapping) -> bytes:
        """Le patch d'un tiers. LookupError : il s'appuie sur quelque chose qui n'existe pas."""
        fin = b"\r\n" if b"\r\n" in octets else b"\n"
        ancien, nouveau = (propose[n].replace("\r\n", "\n").encode("utf-8").replace(b"\n", fin)
                           for n in ("ancien", "nouveau"))
        if (n := octets.count(ancien)) != 1:
            raise LookupError(f"texte à remplacer trouvé {n} fois, une seule attendue")
        neuf = octets.replace(ancien, nouveau)
        try:
            avant, apres = ast.parse(octets), ast.parse(neuf)
        except (SyntaxError, ValueError):
            return neuf  # refusé plus loin, dans le bac
        connus = {ast.dump(n) for n in avant.body}
        inventes = rsu._noms_inventes([n for n in apres.body if ast.dump(n) not in connus], apres, avant, self.racine)
        if inventes:
            raise LookupError(" ; ".join(inventes))
        return neuf

    @staticmethod
    def _ecrire(bac: bso.BacSableOutils, chemin: str, contenu: bytes, attendue: str) -> str:
        """Une transaction du bac. Refuse si le fichier n'est plus celui qui a été jugé."""
        plan = {"operations": [{"domaine": "fichier", "action": "ecrire", "chemin": chemin,
                                "contenu": contenu.decode("utf-8")}]}
        essai = bac.simuler(plan)
        if essai.statut != bso.CERTIFIE:
            raise bso.Refus(essai.statut, ", ".join(essai.preuve.violations if essai.preuve else
                                                    (r["code"] for r in essai.refus)))
        effet = essai.impact.effets[0]
        if (effet.avant, effet.apres) != (attendue, rsu._sha256(contenu)):
            raise bso.Refus("ETAT_DERIVE", "le fichier n'est plus celui qui a été jugé")
        return bac.appliquer(plan, essai.certificat)["transaction"]

    def _juger(self, rendu: CorrectifCertifie, octets: bytes, relu: bytes, neuf: bytes, predit: str | None) -> None:
        try:
            avant, apres = ast.parse(octets), ast.parse(relu)
        except (SyntaxError, ValueError) as exc:
            rendu.motif = f"le correctif casse la syntaxe : {type(exc).__name__}"
            return
        parts = []
        for lu, arbre in ((octets, avant), (relu, apres)):
            risques = Counter()
            for constat in analyser_source(lu, seuil=self.seuil, arbre=arbre):
                risques[constat["regle"]] += POIDS[constat["gravite"]]
            parts.append(dict(risques))
        rendu.risque_avant, rendu.risque_apres = (sum(p.values()) for p in parts)
        rendu.sha256_apres = rsu._sha256(relu)
        exports = exports_publics(avant)
        rompus = exports_rompus(exports, exports_publics(apres))
        rendu.preuve = prouver_correctif({
            "exports": {nom: nom not in rompus for nom in exports}, "avant": parts[0], "apres": parts[1],
            "empreintes": [(rsu._sha256(neuf), rendu.sha256_apres),
                           (rendu.sha256_avant, rsu._sha256((self.racine / rendu.fichier).read_bytes()))],
            "cible": None if predit is None else (rsu._sha256(predit), rsu._sha256(ast.dump(apres)))})
        # Second contrôle, sans solveur : un désaccord entre les deux refuse.
        direct = not rompus and rendu.risque_apres < rendu.risque_avant and relu == neuf
        if rendu.preuve["statut"] != rsu.PROUVE or not direct:
            rates = [n for n, issue in rendu.preuve["enonces"].items() if issue != rsu.PROUVE]
            rendu.motif = ", ".join(rates) + (f" ({', '.join(rompus)})" if rompus else "")
            return
        textes = (o.decode("utf-8").replace("\r\n", "\n").splitlines(True) for o in (octets, relu))
        rendu.diff = "".join(difflib.unified_diff(*textes, f"a/{rendu.fichier}", f"b/{rendu.fichier}", n=1))
        rendu.statut, rendu.contenu = CERTIFIE, relu
        rendu.signature = self._signer(rendu.scelle())

    # Écriture dans le dépôt
    def _bac_du_depot(self) -> bso.BacSableOutils:
        dossier = Path(self._dossier) if self._dossier else self.racine.with_name(self.racine.name + ".transactions")
        return bso.BacSableOutils(self.racine, self._cle, dossier=dossier)

    def appliquer(self, correctif: CorrectifCertifie) -> str:
        """Écrit un correctif certifié dans le dépôt et rend sa transaction. Le certificat doit être le nôtre, le
        contenu celui qu'il scelle, et le fichier celui qui a été jugé."""
        _exiger(correctif.certifie and hmac.compare_digest(self._signer(correctif.scelle()), correctif.signature)
                and rsu._sha256(correctif.contenu) == correctif.sha256_apres, "correctif non certifié ou altéré")
        correctif.transaction = self._ecrire(self._bac_du_depot(), correctif.fichier, correctif.contenu,
                                             correctif.sha256_avant)
        return correctif.transaction

    def annuler(self, transaction: str) -> dict:
        """Ramène le fichier d'avant, au bit près, sauf si quelqu'un l'a modifié depuis."""
        return self._bac_du_depot().annuler(transaction)

    # Lot
    def auditer_et_reparer_lot(self, racine: Path | None = None, appliquer_si_prouve: bool = False,
                               motifs_exclus: tuple = MOTIFS_EXCLUS) -> RapportAudit:
        """Scanne, certifie un correctif par fichier et par effet, et n'écrit que si `appliquer_si_prouve`."""
        _exiger(type(appliquer_si_prouve) is bool, "appliquer_si_prouve : booléen attendu")
        depart, scan = time.perf_counter_ns(), self.scanner_depot(racine, motifs_exclus)
        correctifs, rejets, gagnes, par_fichier = [], [], 0, {}
        for constat in scan.constats:
            if effet_prevu(constat):
                par_fichier.setdefault(constat["fichier"], []).append(constat)
        autres = tuple(e for e in EFFETS if e not in self.effets_admis)
        with _sans_ramassage():
            for chemin, constats in par_fichier.items():
                for effets in (self.effets_admis, autres):
                    for correctif in self._reparer(chemin, constats, effets):
                        if not correctif.certifie:
                            rejets.append(correctif)
                            continue
                        correctifs.append(correctif)
                        if effets is not self.effets_admis:
                            continue
                        gagnes += correctif.risque_avant - correctif.risque_apres
                        if appliquer_si_prouve:
                            try:
                                self.appliquer(correctif)
                            except bso.Refus as exc:
                                correctif.motif = f"certifié, non écrit : {exc}"
        ecrits = any(c.transaction for c in correctifs)
        apres = self.scanner_depot(self.racine, self.motifs).sante if ecrits else scan.sante
        return RapportAudit("REPARATION" if appliquer_si_prouve else "LECTURE_SEULE", str(self.racine), scan,
                            self._classer(scan.constats), correctifs, rejets, scan.sante,
                            sante(scan.risque - gagnes, scan.lignes), apres, rsu._ms(depart))

    def _reparer(self, chemin: str, constats: list, effets: tuple) -> list:
        """Les constats d'un fichier qui ont un de ces effets, dans un seul correctif. S'il est refusé, le plus grand
        qui passe en les ajoutant un à un, et un rejet motivé pour chacun des autres."""
        octets = (self.racine / chemin).read_bytes()
        if rsu._sha256(octets) != constats[0]["sha256"]:  # déjà corrigé par ce lot, ou changé depuis le scan
            constats = analyser_source(octets, seuil=self.seuil)
        vises = [c for c in constats if effet_prevu(c) in effets]

        def essayer(lot: list) -> CorrectifCertifie:
            debut = time.perf_counter_ns()
            rendu = CorrectifCertifie(REJETE, chemin, sorted({c["regle"] for c in lot}), [c["symbole"] for c in lot])
            self._certifier(rendu, octets, lot, partiel=True)
            rendu.duree_ms = rsu._ms(debut)
            return rendu

        if not vises:
            return []
        ensemble = essayer(vises)
        essais = [ensemble]
        if ensemble.statut == REJETE and len(vises) > 1:
            essais, gardes, retenu = [], [], None
            for constat in vises:
                essai = essayer([*gardes, constat])
                if essai.certifie:
                    gardes.append(constat)
                    retenu = essai
                elif essai.statut == REJETE:
                    essai.regles, essai.symboles = [constat["regle"]], [constat["symbole"]]
                    essais.append(essai)
            essais += [retenu] if retenu else []
        return [e for e in essais if e.statut != NON_REPARABLE]  # rien à réécrire : le constat reste dans la liste

    def _classer(self, constats: list) -> list:
        """Par gravité, puis par criticité du symbole (rayon d'explosion de la sonde). Production avant tests."""
        rangs, connues = sonde_ast.RANG_CRITICITE, {}
        with self._sonde() as sonde:
            for c in constats:
                cle = c["fichier"], c["symbole"]
                if c["symbole"] != MODULE and c["gravite"] != FAIBLE and cle not in connues:
                    lu = sonde.symbole_en(c["fichier"], c["symbole"].rpartition(".")[2], c["ligne"])
                    connues[cle] = sonde.rayon_explosion(lu)["criticite"] if lu else "FAIBLE"
        classes = [{**c, "criticite": connues.get((c["fichier"], c["symbole"]), "FAIBLE")} for c in constats]
        return sorted(classes, key=lambda c: (GRAVITES.index(c["gravite"]), c["test"], -rangs[c["criticite"]],
                                              c["fichier"], c["ligne"], c["colonne"]))


# --- Ligne de commande --------------------------------------------------------------------------------------------
def _afficher(rapport: RapportAudit, limite: int) -> str:
    gravites = Counter(c["gravite"] for c in rapport.constats)
    lignes = [
        (f"{rapport.racine} : {len(rapport.scan.inventaire)} fichiers, {rapport.scan.lignes} lignes, "
         f"moteur {rapport.scan.moteur}"),
        f"scan {rapport.scan.duree_ms:.0f} ms, audit complet {rapport.duree_ms:.0f} ms, mode {rapport.mode}",
        f"santé {rapport.sante_avant} / 100, projetée {rapport.sante_projetee}, après {rapport.sante_apres}",
        "constats : " + ", ".join(f"{g} {gravites[g]}" for g in GRAVITES),
        f"inventaire {rapport.scan.empreinte}"]
    for c in rapport.constats[:limite]:
        lignes.append(f"  {c['gravite']:<8} {c['regle']:<18} {c['fichier']}:{c['ligne']} {c['symbole']} {c['detail']}")
    lignes.append(f"correctifs certifiés : {len(rapport.correctifs)}, rejetés : {len(rapport.rejets)}")
    for c in rapport.correctifs[:limite]:
        etat = f"écrit, transaction {c.transaction}" if c.transaction else c.motif or "proposé"
        lignes.append(f"  {c.fichier} : {len(c.symboles)} x {', '.join(c.regles)}, effet {c.effet}, risque "
                      f"{c.risque_avant} -> {c.risque_apres}, preuve {c.preuve['empreinte'][:16]}, {etat}")
    lignes += [f"  rejet {c.fichier} : {c.statut} {c.motif}" for c in rapport.rejets[:limite]]
    return "\n".join(lignes)


def main(arguments: list | None = None) -> int:
    """Code de sortie 1 s'il reste un constat CRITIQUE hors des tests."""
    analyseur = argparse.ArgumentParser(
        description="Audite un dépôt et certifie des correctifs. Lecture seule par défaut.")
    analyseur.add_argument("racine", nargs="?", default=str(RACINE_PROJET / "src"), help="dossier à auditer")
    analyseur.add_argument("--appliquer", action="store_true", help="écrire les correctifs prouvés et sans surprise")
    analyseur.add_argument("--json", action="store_true", help="rapport complet")
    analyseur.add_argument("--limite", type=int, default=15, help="lignes affichées par liste")
    options = analyseur.parse_args(arguments)
    rapport = AuditeurRepoTempsReel(options.racine).auditer_et_reparer_lot(None, options.appliquer)
    if options.json:
        print(json.dumps(rapport.vers_dict(), indent=2))  # ASCII seul : lisible sur toute console
    else:
        encodage = sys.stdout.encoding or "ascii"
        print(_afficher(rapport, max(0, options.limite)).encode(encodage, "replace").decode(encodage))
    return int(any(c["gravite"] == CRITIQUE and not c["test"] for c in rapport.constats))


if __name__ == "__main__":
    raise SystemExit(main())
