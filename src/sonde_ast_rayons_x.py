"""Sonde AST « Rayons X » (v1.30, Symphonie N°2, Palier 1) : carte de dépendances à 0 token.

Indexe le code (Python par `ast`, JavaScript / TypeScript et SQL par analyse lexicale) et les notes
Markdown de Cerveau2 dans une base SQLite locale (`.usine_index.sqlite`, table virtuelle FTS5). Le
cache est incrémental : taille et date d'abord, empreinte SHA-256 ensuite ; un rafraîchissement sans
changement tient sous 15 ms. Pour un symbole, la sonde calcule le rayon d'explosion (appelants
directs et indirects, criticité FAIBLE / MODERE / CRITIQUE) ; pour un dépôt, le code mort probable et
les blocs de plus de 60 lignes. Le modèle reçoit un sous-graphe d'impact borné en tokens au lieu de
fichiers entiers. Bibliothèque standard uniquement.

    python -m src.sonde_ast_rayons_x --racine . --cible masquer_pii
    python -m src.sonde_ast_rayons_x --recherche "masquage des données personnelles"
    python -m src.sonde_ast_rayons_x --racine . --dette
"""
from __future__ import annotations

import ast
import bisect
import builtins
import hashlib
import json
import math
import os
import posixpath
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

VERSION_SCHEMA = 1
NOM_INDEX = ".usine_index.sqlite"
SEUIL_BLOC_LIGNES = 60
PROFONDEUR_CRITICITE = 3
PROFONDEUR_TESTS = 6  # faute de test à 3 niveaux, un test plus lointain qui exerce le symbole compte
SEUILS_CRITIQUE = (5, 20, 8)  # appelants directs, appelants au total, fichiers touchés (un seul suffit)
SEUILS_MODERE = (2, 5, 3)
TAILLE_MAX_OCTETS = 1_000_000
DELAI_RECENT_NS = 2_000_000_000  # fichier modifié il y a moins de 2 s : toujours ré-haché (date trop grossière)
SEUIL_RELISTE = 64  # dossier inchangé de plus de 64 entrées : on re-date ses fichiers utiles sans le relister
RACINE_PROJET = Path(__file__).resolve().parents[1]

LANGAGES_CODE = {".py": "python", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
                 ".ts": "ts", ".tsx": "ts", ".sql": "sql"}
LANGAGES_NOTES = {".md": "markdown"}
DOSSIERS_EXCLUS = frozenset({"node_modules", "__pycache__", "venv", "env", "dist", "build", "coverage",
                             "site-packages", "chroma_db", "modeles_locaux", "artefacts", "renders",
                             "audio_repliques"})
RANG_CRITICITE = {"FAIBLE": 0, "MODERE": 1, "CRITIQUE": 2}
_ORIGINES_FTS = {"code": ("code", "test"), "note": ("note", "note")}  # les tests sont classés après le code
_TYPES_FONCTION = ("fonction", "methode")
_TYPES_BLOCS = frozenset({"fonction", "methode", "fonction_sql", "vue", "declencheur"})
_TYPES_MORT = frozenset({"fonction", "methode", "classe"})
_POINTS_ENTREE = frozenset({"main", "setUp", "tearDown", "setUpClass", "tearDownClass", "setup", "teardown",
                            "constructor", "render", "default"})
_COLONNES_SYMBOLE = ("chemin", "nom", "qualifie", "type", "debut", "fin", "signature", "doc", "decore",
                     "classe_base", "est_test")
_MOTS_VIDES = frozenset("le la les de des du un une et en au aux pour par sur dans avec est que qui ou "
                        "the of and to in an is for on with".split())
_RE_TEST = re.compile(r"(^|/)(tests?|__tests__|specs?)/|(^|/)(test_[^/]*|conftest\.py)$"
                      r"|_test\.py$|\.(test|spec)\.[jt]sx?$")
_BUILTINS = frozenset(dir(builtins))
_METHODES_COURANTES = frozenset(n for t in (str, list, dict, set, bytes, tuple) for n in dir(t)) | {
    "log", "warn", "error", "info", "debug", "then", "catch", "map", "filter", "forEach", "push", "reduce",
    "some", "every", "includes", "slice", "splice", "toString", "addEventListener", "querySelector",
    "getElementById", "execute", "executemany", "fetchone", "fetchall", "commit", "close"}


# ----------------------------------------------------------------------------------------- utilitaires

def criticite(directs: int, total: int, fichiers: int) -> str:
    """Criticité d'après les appelants de production (tests exclus) : directs, total, fichiers touchés.

    Seuils calés sur ce dépôt (1 034 fonctions) : CRITIQUE ~ 9 % les plus exposées, MODERE ~ 31 %.
    """
    if directs >= SEUILS_CRITIQUE[0] or total >= SEUILS_CRITIQUE[1] or fichiers >= SEUILS_CRITIQUE[2]:
        return "CRITIQUE"
    if directs >= SEUILS_MODERE[0] or total >= SEUILS_MODERE[1] or fichiers >= SEUILS_MODERE[2]:
        return "MODERE"
    return "FAIBLE"


def estimer_tokens(texte: str) -> int:
    """4 caractères par token : la même règle mesure la lecture naïve et le sous-graphe."""
    return math.ceil(len(texte) / 4)


def est_fichier_test(chemin: str) -> bool:
    return bool(_RE_TEST.search(chemin))


def dossier_notes_defaut() -> Path | None:
    """Cerveau2 voisin du dépôt (ANGLE MORT/Cerveau2) ou $CERVEAU2_CHEMIN ; None s'il manque."""
    env = os.environ.get("CERVEAU2_CHEMIN")
    chemin = Path(env) if env else RACINE_PROJET.parent / "Cerveau2"
    return chemin if chemin.is_dir() else None


def chemin_index_defaut(racine) -> Path:
    env = os.environ.get("USINE_INDEX_CHEMIN")
    return Path(env) if env else Path(racine) / NOM_INDEX


def _tronquer(texte: str, n: int = 200) -> str:
    texte = " ".join(texte.split())
    return texte if len(texte) <= n else texte[: n - 1] + "…"


def _mots(nom: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", nom).replace("_", " ").strip()


def _debuts_lignes(texte: str) -> list:
    return [0, *(m.end() for m in re.finditer("\n", texte))]


def _ligne(debuts: list, position: int) -> int:
    return bisect.bisect_right(debuts, position)


def _blanchir(motif, texte: str) -> str:
    """Remplace commentaires et chaînes par des espaces, sauts de ligne gardés (positions stables)."""
    return motif.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), texte)


class _Analyse:
    """Résultat d'analyse d'un fichier de code."""

    def __init__(self):
        self.symboles: list = []  # (nom, qualifie, type, debut, fin, signature, doc, decore, classe_base)
        self.appels: list = []  # (appelant, cible_nom, cible_q, ligne, extrait)
        self.refs: Counter = Counter()
        self.erreur: str | None = None
        self.doc = ""


# ------------------------------------------------------------------------------------------------ Python

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_BLOCS_PY = (ast.If, ast.Try, ast.With, getattr(ast, "TryStar", ast.Try))
_DECORATEURS_BENINS = frozenset({"staticmethod", "classmethod", "property", "cache", "lru_cache",
                                 "cached_property", "wraps", "abstractmethod", "setter", "getter"})
_RE_REF_TEXTE = re.compile(r"[A-Za-z_]\w*(?:[.:][A-Za-z_]\w*)*")


def _module_python(chemin: str) -> str:
    parties = chemin[:-3].split("/")
    if parties[-1] == "__init__" and len(parties) > 1:
        parties.pop()
    return ".".join(parties)


def _imports_python(arbre, module: str, paquet: bool) -> dict:
    """Alias local -> nom qualifié, imports relatifs résolus d'après le chemin du module."""
    alias, base = {}, module.split(".") if paquet else module.split(".")[:-1]
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Import):
            for a in noeud.names:
                tete = a.name.split(".")[0]
                alias.setdefault(a.asname or tete, a.name if a.asname else tete)
        elif isinstance(noeud, ast.ImportFrom):
            prefixe = base[: max(0, len(base) - noeud.level + 1)] if noeud.level else []
            mod = ".".join([*prefixe, *(noeud.module.split(".") if noeud.module else [])])
            for a in noeud.names:
                if a.name != "*":
                    alias.setdefault(a.asname or a.name, f"{mod}.{a.name}" if mod else a.name)
    return alias


def _defs_module(arbre, module: str) -> dict:
    defs, pile = {}, list(arbre.body)
    while pile:
        noeud = pile.pop()
        if isinstance(noeud, _DEFS):
            defs.setdefault(noeud.name, f"{module}.{noeud.name}")
        elif isinstance(noeud, _BLOCS_PY):
            pile.extend([*noeud.body, *getattr(noeud, "orelse", []), *getattr(noeud, "finalbody", []),
                         *(s for h in getattr(noeud, "handlers", []) for s in h.body)])
    return defs


def _nom_decorateur(noeud) -> str:
    noeud = noeud.func if isinstance(noeud, ast.Call) else noeud
    return noeud.attr if isinstance(noeud, ast.Attribute) else getattr(noeud, "id", "")


def _signature_python(noeud) -> str:
    if isinstance(noeud, ast.ClassDef):
        bases = ", ".join(ast.unparse(b) for b in noeud.bases)
        return f"class {noeud.name}({bases})" if bases else f"class {noeud.name}"
    retour = f" -> {ast.unparse(noeud.returns)}" if noeud.returns else ""
    prefixe = "async def" if isinstance(noeud, ast.AsyncFunctionDef) else "def"
    return _tronquer(f"{prefixe} {noeud.name}({ast.unparse(noeud.args)}){retour}", 300)


class _VisiteurPython(ast.NodeVisitor):
    """Symboles, appels résolus (portées locales, imports, self/cls) et références d'un module."""

    def __init__(self, module, lignes, imports, defs_module):
        self.module, self.lignes, self.imports, self.defs_module = module, lignes, imports, defs_module
        self.pile: list = []  # (qualifie, type, noms locaux, la classe a des bases)
        self.res = _Analyse()

    def _definir(self, noeud, type_):
        parent = self.pile[-1] if self.pile else None
        q = f"{parent[0] if parent else self.module}.{noeud.name}"
        dans_classe = bool(parent and parent[1] == "classe")
        if type_ == "fonction" and dans_classe:
            type_ = "methode"
        decore = any(_nom_decorateur(d) not in _DECORATEURS_BENINS for d in noeud.decorator_list)
        doc = (ast.get_docstring(noeud) or "").strip().split("\n")[0][:160]
        self.res.symboles.append((noeud.name, q, type_, noeud.lineno, noeud.end_lineno or noeud.lineno,
                                  _signature_python(noeud), doc, int(decore), int(dans_classe and parent[3])))
        en_tete = [*noeud.decorator_list]
        en_tete += [*noeud.bases, *noeud.keywords] if type_ == "classe" else [noeud.args, noeud.returns]
        for enfant in en_tete:
            if enfant is not None:
                self.visit(enfant)
        locaux = {n.name: f"{q}.{n.name}" for n in noeud.body if isinstance(n, _DEFS)}
        self.pile.append((q, type_, locaux, bool(getattr(noeud, "bases", None))))
        for enfant in noeud.body:
            self.visit(enfant)
        self.pile.pop()

    def visit_FunctionDef(self, noeud):
        self._definir(noeud, "fonction")

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, noeud):
        self._definir(noeud, "classe")

    def visit_Call(self, noeud):
        nom, cible_q, simple = self._resoudre(noeud.func)
        if nom and (cible_q or nom not in (_BUILTINS if simple else _METHODES_COURANTES)):
            if cible_q:
                nom = cible_q.rsplit(".", 1)[-1]
            ligne = noeud.lineno
            extrait = self.lignes[ligne - 1] if ligne <= len(self.lignes) else ""
            self.res.appels.append((self._appelant(), nom, cible_q, ligne, _tronquer(extrait, 140)))
        self.generic_visit(noeud)

    def visit_Name(self, noeud):
        if isinstance(noeud.ctx, ast.Load):
            self.res.refs[noeud.id] += 1

    def visit_Attribute(self, noeud):
        if isinstance(noeud.ctx, ast.Load):
            self.res.refs[noeud.attr] += 1
        self.generic_visit(noeud)

    def visit_Constant(self, noeud):
        valeur = noeud.value
        if isinstance(valeur, str) and len(valeur) <= 200 and _RE_REF_TEXTE.fullmatch(valeur):
            for partie in re.split(r"[.:]", valeur):
                self.res.refs[partie] += 1

    def _resoudre(self, fonction):
        """(nom appelé, nom qualifié résolu ou None, appel simple sans attribut)."""
        parties = []
        while isinstance(fonction, ast.Attribute):
            parties.append(fonction.attr)
            fonction = fonction.value
        if not isinstance(fonction, ast.Name):
            return (parties[0] if parties else None), None, False
        parties.append(fonction.id)
        parties.reverse()
        nom, tete, reste = parties[-1], parties[0], parties[1:]
        if not reste:
            return nom, self._local(tete), True
        if tete in ("self", "cls"):
            classe = self._classe()
            return nom, (f"{classe}.{nom}" if classe and len(reste) == 1 else None), False
        base = self._local(tete)
        return nom, (".".join([base, *reste]) if base else None), False

    def _local(self, nom):
        for q, type_, locaux, _ in reversed(self.pile):
            if type_ != "classe" and nom in locaux:
                return locaux[nom]
        return self.defs_module.get(nom) or self.imports.get(nom)

    def _classe(self):
        return next((q for q, type_, _, _ in reversed(self.pile) if type_ == "classe"), None)

    def _appelant(self):
        return self.pile[-1][0] if self.pile else f"{self.module}.<module>"


def _analyser_python(chemin: str, texte: str) -> _Analyse:
    try:
        arbre = ast.parse(texte.lstrip("\ufeff"), filename=chemin)
    except (SyntaxError, ValueError) as exc:
        res = _Analyse()
        res.erreur = f"SyntaxError ligne {getattr(exc, 'lineno', None) or '?'} : {getattr(exc, 'msg', None) or exc}"
        return res
    module = _module_python(chemin)
    visiteur = _VisiteurPython(module, texte.splitlines(),
                               _imports_python(arbre, module, chemin.endswith("__init__.py")),
                               _defs_module(arbre, module))
    visiteur.visit(arbre)
    visiteur.res.doc = (ast.get_docstring(arbre) or "")[:300]
    return visiteur.res


# --------------------------------------------------------------------------------- JavaScript / TypeScript

_ID_JS = r"[A-Za-z_$][\w$]*"
_RE_BRUIT_JS = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`", re.S)
_DECLARATIONS_JS = (
    (re.compile(rf"^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:async[ \t]+)?function\b[ \t]*\*?[ \t]*({_ID_JS})",
                re.M), "fonction", "bloc"),
    (re.compile(rf"^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+({_ID_JS})[ \t]*(?::[^=\n]+)?=[ \t]*"
                rf"(?:async[ \t]+)?(?:function\b[^(\n]*|\([^)\n]*\)[ \t]*(?::[^=\n]+)?=>|{_ID_JS}[ \t]*=>)",
                re.M), "fonction", "expr"),
    (re.compile(rf"^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:abstract[ \t]+)?class[ \t]+({_ID_JS})", re.M),
     "classe", "bloc"),
    (re.compile(rf"^[ \t]*(?:export[ \t]+)?(?:declare[ \t]+)?(?:interface|enum)[ \t]+({_ID_JS})", re.M),
     "type", "bloc"),
    (re.compile(rf"^[ \t]*(?:export[ \t]+)?(?:declare[ \t]+)?type[ \t]+({_ID_JS})[^=\n]*=", re.M), "type", "expr"),
)
_RE_METHODE_JS = re.compile(rf"^[ \t]*(?:(?:public|private|protected|static|async|readonly|override|get|set)"
                            rf"[ \t]+)*({_ID_JS})[ \t]*\([^)\n]*\)[ \t]*(?::[^{{;\n]+)?\{{", re.M)
_RE_APPEL_JS = re.compile(rf"(?<![\w$.])((?:{_ID_JS}[ \t]*\.[ \t]*)*{_ID_JS})[ \t]*\(")
_RE_IMPORT_JS = re.compile(r"""\bimport\s+(?:type\s+)?(?:[\w$]+\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+([\w$]+))?"""
                           r"""\s*from\s*['"]([^'"]+)['"]""")
_RE_REQUIRE_JS = re.compile(r"""\b(?:const|let|var)\s+(?:\{([^}]*)\}|([\w$]+))\s*=\s*require\(\s*['"]([^'"]+)['"]""")
_RE_ACCOLADES = re.compile(r"[{}]")
_NON_METHODES_JS = frozenset("if for while switch catch function return with else".split())
_MOTS_CLES_JS = _NON_METHODES_JS | frozenset("typeof new do try await yield delete void in of instanceof super "
                                             "import export class const let var".split())
_GLOBAUX_JS = frozenset("require setTimeout setInterval clearTimeout parseInt parseFloat String Number Boolean "
                        "Array Object Promise Date Error fetch alert Symbol Map Set JSON Math console describe "
                        "it test expect".split())


def _accolade(texte: str, ouverture: int) -> int:
    profondeur = 0
    for m in _RE_ACCOLADES.finditer(texte, ouverture):
        profondeur += 1 if m.group() == "{" else -1
        if profondeur == 0:
            return m.start()
    return len(texte) - 1


def _fin_js(texte: str, position: int, mode: str) -> int:
    """Fin d'une déclaration : accolade fermante du corps, `;`, ou fin de ligne pour une expression."""
    profondeur, contenu = 0, False
    for i in range(position, len(texte)):
        c = texte[i]
        if c in "([":
            profondeur += 1
        elif c in ")]":
            profondeur -= 1
        elif profondeur <= 0:
            if c == "{":
                return _accolade(texte, i)
            if c == ";" or (c == "\n" and contenu and mode == "expr"):
                return i
        if not c.isspace():
            contenu = True
    return len(texte) - 1


def _imports_js(chemin: str, texte: str) -> tuple:
    """(noms importés -> module.nom, espaces de noms -> module) ; chemins relatifs résolus."""
    noms, espaces = {}, {}

    def module(spec):
        if not spec.startswith("."):
            return spec
        cible = posixpath.normpath(posixpath.join(posixpath.dirname(chemin), spec))
        return re.sub(r"\.(?:[cm]?js|jsx|tsx?)$", "", cible)

    def lister(liste, separateur):
        for element in (liste or "").split(","):
            nom, _, local = element.strip().removeprefix("type ").partition(separateur)
            if nom.strip():
                yield nom.strip(), (local.strip() or nom.strip())

    for m in _RE_IMPORT_JS.finditer(texte):
        mod = module(m.group(3))
        if m.group(2):
            espaces[m.group(2)] = mod
        noms.update({local: f"{mod}.{nom}" for nom, local in lister(m.group(1), " as ")})
    for m in _RE_REQUIRE_JS.finditer(texte):
        mod = module(m.group(3))
        if m.group(2):
            espaces[m.group(2)] = mod
        noms.update({local: f"{mod}.{nom}" for nom, local in lister(m.group(1), ":")})
    return noms, espaces


def _doc_js(brut: list, debut: int) -> str:
    texte, i = "", debut - 2
    while 0 <= i < len(brut) and debut - i < 8 and brut[i].strip().startswith(("//", "*", "/*")):
        contenu = brut[i].strip().lstrip("/*").rstrip("*/").strip()
        if contenu and not contenu.startswith("@"):
            texte = contenu
        i -= 1
    return _tronquer(texte, 160)


def _declarations_js(propre: str) -> list:
    """[(position du nom, fin, nom, type, classe parente, classe héritée)] ; méthodes cherchées dans les classes."""
    decls = []
    for motif, type_, mode in _DECLARATIONS_JS:
        decls += [(m.start(1), _fin_js(propre, m.end(), mode), m.group(1), type_, None, False)
                  for m in motif.finditer(propre)]
    for position, fin, nom, _, _, _ in [d for d in decls if d[3] == "classe"]:
        ouverture = propre.find("{", position, fin + 1)
        if ouverture < 0:
            continue
        herite = " extends " in propre[position:ouverture]
        for m in _RE_METHODE_JS.finditer(propre, ouverture + 1, fin):
            avant = propre[ouverture:m.start()]
            if m.group(1) not in _NON_METHODES_JS and avant.count("{") - avant.count("}") == 1:
                decls.append((m.start(1), _accolade(propre, m.end() - 1), m.group(1), "methode", nom, herite))
    return decls


def _appels_js(res, propre, brut, debuts, module, portees, locaux, imports, positions_decl):
    noms, espaces = imports
    for m in _RE_APPEL_JS.finditer(propre):
        position, parties = m.start(1), re.sub(r"\s+", "", m.group(1)).split(".")
        nom = parties[-1]
        if position in positions_decl or nom in _MOTS_CLES_JS:
            continue
        if len(parties) == 1:
            cq = locaux.get(nom) or noms.get(nom)
        elif parties[0] == "this":
            classe = next((p[3] for p in portees if p[4] == "classe" and p[1] <= position <= p[2]), None)
            cq = f"{classe}.{nom}" if classe and len(parties) == 2 else None
        else:
            base = espaces.get(parties[0]) or noms.get(parties[0]) or locaux.get(parties[0])
            cq = ".".join([base, *parties[1:]]) if base else None
        if cq:
            nom = cq.rsplit(".", 1)[-1]
        elif nom in _METHODES_COURANTES or (len(parties) == 1 and nom in _GLOBAUX_JS):
            continue
        englobante = next((p for p in portees if p[1] <= position <= p[2]), None)
        ligne = _ligne(debuts, position)
        res.appels.append((englobante[3] if englobante else f"{module}.<module>", nom, cq, ligne,
                           _tronquer(brut[ligne - 1] if ligne <= len(brut) else "", 140)))


def _analyser_js(chemin: str, texte: str) -> _Analyse:
    res, propre = _Analyse(), _blanchir(_RE_BRUIT_JS, texte)
    debuts, brut, module = _debuts_lignes(propre), texte.splitlines(), chemin.rsplit(".", 1)[0]
    decls, portees = _declarations_js(propre), []
    for position, fin, nom, type_, classe, herite in decls:
        q = f"{module}.{classe}.{nom}" if classe else f"{module}.{nom}"
        debut = _ligne(debuts, position)
        signature = brut[debut - 1] if debut <= len(brut) else nom
        res.symboles.append((nom, q, type_, debut, max(debut, _ligne(debuts, fin)), _tronquer(signature, 200),
                             _doc_js(brut, debut), 0, int(herite)))
        portees.append((fin - position, position, fin, q, type_))
    portees.sort()
    locaux = {d[2]: f"{module}.{d[2]}" for d in decls if d[4] is None}
    _appels_js(res, propre, brut, debuts, module, portees, locaux, _imports_js(chemin, texte),
               {d[0] for d in decls})
    compte = Counter(re.findall(_ID_JS, propre))
    for d in decls:
        compte[d[2]] -= 1
    res.refs = Counter({k: v for k, v in compte.items() if v > 0 and k not in _MOTS_CLES_JS})
    return res


# ---------------------------------------------------------------------------------------------------- SQL

_RE_BRUIT_SQL = re.compile(r"--[^\n]*|/\*.*?\*/|'(?:''|[^'])*'", re.S)
_RE_CREATE_SQL = re.compile(r"\bcreate\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|unique|virtual)\s+)*"
                            r"(table|view|materialized\s+view|function|procedure|trigger|index)\s+"
                            r"(?:if\s+not\s+exists\s+)?([\w.\"`\[\]]+)", re.I)
_RE_REF_SQL = re.compile(r"\b(from|join|into|update|references|on)\s+([A-Za-z_\"`\[][\w.\"`\[\]]*)", re.I)
_TYPES_SQL = {"table": "table", "view": "vue", "function": "fonction_sql", "procedure": "fonction_sql",
              "trigger": "declencheur", "index": "index"}
_MOTS_SQL = frozenset("select set values where lateral unnest only conflict delete insert update each row".split())


def _nom_sql(brut: str) -> str:
    return re.sub(r"[\"`\[\]]", "", brut).split(".")[-1].lower()


def _analyser_sql(chemin: str, texte: str) -> _Analyse:
    """Une instruction CREATE = un symbole `sql:nom` ; FROM / JOIN / INTO / UPDATE / REFERENCES = appels."""
    res, propre = _Analyse(), _blanchir(_RE_BRUIT_SQL, texte)
    debuts, brut, module, declares = _debuts_lignes(propre), texte.splitlines(), chemin.rsplit(".", 1)[0], []
    for instruction in re.finditer(r"[^;]+", propre):
        corps = instruction.group()
        if not corps.strip():
            continue
        debut = _ligne(debuts, instruction.start() + len(corps) - len(corps.lstrip()))
        appelant, cree, type_ = f"{module}.<script>", None, None
        m = _RE_CREATE_SQL.search(corps)
        if m:
            cree, type_ = _nom_sql(m.group(2)), _TYPES_SQL[m.group(1).split()[-1].lower()]
            appelant = f"sql:{cree}"
            declares.append(cree)
            res.symboles.append((cree, appelant, type_, debut, _ligne(debuts, instruction.end() - 1),
                                 _tronquer(brut[debut - 1] if debut <= len(brut) else cree, 200), "", 0, 0))
        for r in _RE_REF_SQL.finditer(corps):
            nom = _nom_sql(r.group(2))
            if (r.group(1).lower() == "on" and type_ not in ("index", "declencheur")) or not nom \
                    or nom == cree or nom in _MOTS_SQL:
                continue
            ligne = _ligne(debuts, instruction.start() + r.start(2))
            res.appels.append((appelant, nom, f"sql:{nom}", ligne,
                               _tronquer(brut[ligne - 1] if ligne <= len(brut) else "", 140)))
    compte = Counter(t.lower() for t in re.findall(r"[A-Za-z_]\w*", propre))
    for nom in declares:
        compte[nom] -= 1
    res.refs = Counter({k: v for k, v in compte.items() if v > 0})
    return res


_ANALYSEURS = {"python": _analyser_python, "js": _analyser_js, "ts": _analyser_js, "sql": _analyser_sql}


# ----------------------------------------------------------------------------------------------- Markdown

_RE_TITRE_MD = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")


def _analyser_note(chemin: str, texte: str) -> list:
    """Une entrée FTS par section (titre de note › titre de section, texte, ligne) ; en-tête YAML gardé."""
    nom, lignes = chemin.rsplit("/", 1)[-1][:-3], texte.splitlines()
    debut, entete = 0, ""
    if lignes and lignes[0].strip() == "---":
        fin = next((i for i in range(1, min(len(lignes), 80)) if lignes[i].strip() == "---"), 0)
        if fin:
            entete, debut = " ".join(lignes[1:fin]), fin + 1
    sections, titre, ligne_titre, tampon, cloture = [], nom, debut + 1, [], False

    def ajouter():
        corps = "\n".join(tampon).strip()
        if corps or titre != nom:
            sections.append([nom if titre == nom else f"{nom} › {titre}", corps[:4000], ligne_titre])

    for i in range(debut, len(lignes)):
        if lignes[i].lstrip().startswith(("```", "~~~")):
            cloture = not cloture
        m = None if cloture else _RE_TITRE_MD.match(lignes[i])
        if m:
            ajouter()
            titre, ligne_titre, tampon = m.group(2), i + 1, []
        else:
            tampon.append(lignes[i])
    ajouter()
    if entete:
        sections = sections or [[nom, "", 1]]
        sections[0][1] = f"{entete}\n{sections[0][1]}"
    return [tuple(s) for s in sections]


# --------------------------------------------------------------------------------------- index SQLite

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(cle TEXT PRIMARY KEY, valeur TEXT);
CREATE TABLE IF NOT EXISTS fichiers(origine TEXT, chemin TEXT, langage TEXT, sha256 TEXT, mtime_ns INTEGER,
  taille INTEGER, nb_lignes INTEGER, erreur TEXT, est_test INTEGER, PRIMARY KEY(origine, chemin));
CREATE TABLE IF NOT EXISTS symboles(chemin TEXT, nom TEXT, qualifie TEXT, type TEXT, debut INTEGER, fin INTEGER,
  signature TEXT, doc TEXT, decore INTEGER, classe_base INTEGER, est_test INTEGER);
CREATE TABLE IF NOT EXISTS appels(chemin TEXT, appelant TEXT, cible_nom TEXT, cible_q TEXT, ligne INTEGER,
  extrait TEXT, est_test INTEGER);
CREATE TABLE IF NOT EXISTS refs(chemin TEXT, nom TEXT, nb INTEGER);
CREATE INDEX IF NOT EXISTS ix_sym_nom ON symboles(nom);
CREATE INDEX IF NOT EXISTS ix_sym_qualifie ON symboles(qualifie);
CREATE INDEX IF NOT EXISTS ix_sym_chemin ON symboles(chemin);
CREATE INDEX IF NOT EXISTS ix_app_nom ON appels(cible_nom);
CREATE INDEX IF NOT EXISTS ix_app_appelant ON appels(appelant);
CREATE INDEX IF NOT EXISTS ix_app_chemin ON appels(chemin);
CREATE INDEX IF NOT EXISTS ix_refs_nom ON refs(nom);
CREATE INDEX IF NOT EXISTS ix_refs_chemin ON refs(chemin);
"""
_FTS5 = ("CREATE VIRTUAL TABLE IF NOT EXISTS memoire USING fts5(titre, contenu, origine UNINDEXED, "
         "chemin UNINDEXED, ligne UNINDEXED, tokenize='unicode61 remove_diacritics 2')")
_SANS_FTS5 = "CREATE TABLE IF NOT EXISTS memoire(titre TEXT, contenu TEXT, origine TEXT, chemin TEXT, ligne INTEGER)"


def _creer_schema(cx: sqlite3.Connection) -> None:
    cx.executescript(_SCHEMA)
    try:
        cx.execute(_FTS5)
        fts5 = "1"
    except sqlite3.OperationalError:
        cx.execute(_SANS_FTS5)
        fts5 = "0"
    cx.execute("INSERT OR REPLACE INTO meta VALUES('fts5', ?)", (fts5,))
    cx.execute(f"PRAGMA user_version={VERSION_SCHEMA}")
    cx.commit()


def _ouvrir_index(chemin: Path) -> sqlite3.Connection:
    """Ouvre la base ; un fichier corrompu ou d'un autre schéma est supprimé puis reconstruit (c'est un cache)."""
    chemin.parent.mkdir(parents=True, exist_ok=True)
    for tentative in (1, 2):
        cx = sqlite3.connect(chemin)
        try:
            version = cx.execute("PRAGMA user_version").fetchone()[0]
            if version == VERSION_SCHEMA:
                cx.execute("SELECT 1 FROM fichiers LIMIT 1")
            elif version == 0:
                _creer_schema(cx)
            else:
                raise sqlite3.DatabaseError("schéma obsolète")
            break
        except sqlite3.DatabaseError:
            cx.close()
            if tentative == 2:
                raise
            for suffixe in ("", "-journal", "-wal", "-shm"):
                Path(f"{chemin}{suffixe}").unlink(missing_ok=True)
    cx.execute("PRAGMA synchronous=OFF")
    return cx


def _lister_fichiers(racine: Path, langages: dict, arbo: dict | None = None) -> tuple:
    """(fichiers, arborescence) ; fichiers : chemin relatif POSIX -> (mtime_ns, taille, chemin absolu).

    `arbo` mémorise chaque dossier : [mtime_ns, sous-dossiers, fichiers utiles, nombre d'entrées]. Un dossier
    dont la date (os.stat, jamais la copie de l'entrée parente, parfois périmée sous NTFS) n'a pas bougé n'a
    gagné, perdu ni renommé aucune entrée : il n'est pas relu, seuls ses fichiers utiles sont re-datés. Les
    dossiers de milliers d'images d'un coffre Obsidian ne coûtent plus qu'un appel système.
    """
    arbo, nouvelle, res, base, pile = arbo or {}, {}, {}, str(racine), [""]
    while pile:
        rel = pile.pop()
        absolu = os.path.join(base, rel) if rel else base
        try:
            mtime = os.stat(absolu).st_mtime_ns
        except OSError:
            continue
        connu = arbo.get(rel)
        if connu and connu[0] == mtime and (not connu[2] or connu[3] > SEUIL_RELISTE):
            nouvelle[rel] = connu
            for nom in connu[2]:
                _dater_fichier(res, f"{rel}/{nom}" if rel else nom, os.path.join(absolu, nom))
            pile.extend(f"{rel}/{s}" if rel else s for s in connu[1])
            continue
        nouvelle[rel] = _lister_dossier(absolu, rel, mtime, langages, res, pile)
    return res, nouvelle


def _lister_dossier(absolu: str, rel: str, mtime: int, langages: dict, res: dict, pile: list) -> list:
    sous, utiles, nb = [], [], 0
    try:
        entrees = os.scandir(absolu)
    except OSError:
        return [mtime, sous, utiles, nb]
    with entrees:
        for e in entrees:
            nb += 1
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name[0] != "." and e.name not in DOSSIERS_EXCLUS:
                        sous.append(e.name)
                        pile.append(f"{rel}/{e.name}" if rel else e.name)
                elif os.path.splitext(e.name)[1].lower() in langages and not e.name.endswith(".min.js"):
                    st = e.stat(follow_symlinks=False)
                    if st.st_size <= TAILLE_MAX_OCTETS:
                        utiles.append(e.name)
                        res[f"{rel}/{e.name}" if rel else e.name] = (st.st_mtime_ns, st.st_size, e.path)
            except OSError:
                continue
    return [mtime, sous, utiles, nb]


def _dater_fichier(res: dict, rel: str, absolu: str) -> None:
    try:
        st = os.stat(absolu)
    except OSError:
        return
    if st.st_size <= TAILLE_MAX_OCTETS:
        res[rel] = (st.st_mtime_ns, st.st_size, absolu)


# ----------------------------------------------------------------------------------------------- sonde

class Sonde:
    """Index incrémental + requêtes de graphe (rayon d'explosion, dette, sous-graphe, mémoire unifiée)."""

    def __init__(self, racine, chemin_index=None, dossier_notes=None):
        self.racine = Path(racine).resolve()
        self.notes = Path(dossier_notes).resolve() if dossier_notes else None
        self.chemin_index = Path(chemin_index) if chemin_index else chemin_index_defaut(self.racine)
        self.cx = _ouvrir_index(self.chemin_index)
        self.fts5 = self._meta("fts5") == "1"
        self._reinitialiser_caches()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.fermer()

    def fermer(self) -> None:
        self.cx.close()

    def _reinitialiser_caches(self) -> None:
        self._complet, self._graphe, self._symboles_tous = False, {}, []
        self._par_q, self._nb_defs, self._refs_tests = {}, {}, {}

    def _meta(self, cle: str):
        ligne = self.cx.execute("SELECT valeur FROM meta WHERE cle=?", (cle,)).fetchone()
        return ligne[0] if ligne else None

    # ------------------------------------------------------------------------------------ rafraîchissement

    def rafraichir(self, inclure_notes: bool = True) -> dict:
        """Synchronise l'index avec le disque ; ne ré-analyse que les fichiers dont le SHA-256 a changé."""
        t0 = time.perf_counter()
        stats = {"fichiers": 0, "modifies": 0, "supprimes": 0}
        with self.cx:
            self._synchroniser("code", self.racine, LANGAGES_CODE, stats)
            if inclure_notes and self.notes and self.notes.is_dir():
                self._synchroniser("note", self.notes, LANGAGES_NOTES, stats)
        if stats["modifies"] or stats["supprimes"]:
            self._reinitialiser_caches()
        stats["duree_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return stats

    def _synchroniser(self, origine: str, racine: Path, langages: dict, stats: dict) -> None:
        cle = f"racine_{origine}"
        if self._meta(cle) != str(racine):
            self._purger(origine)
            self.cx.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (cle, str(racine)))
        arbo = json.loads(self._meta(f"arbo_{origine}") or "{}")
        disque, nouvelle = _lister_fichiers(racine, langages, arbo)
        if nouvelle != arbo:
            self.cx.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)",
                            (f"arbo_{origine}", json.dumps(nouvelle, ensure_ascii=False, separators=(",", ":"))))
        connus = {c: (m, t, s) for c, m, t, s in self.cx.execute(
            "SELECT chemin, mtime_ns, taille, sha256 FROM fichiers WHERE origine=?", (origine,))}
        recent = time.time_ns() - DELAI_RECENT_NS
        for chemin, (mtime, taille, absolu) in disque.items():
            connu = connus.get(chemin)
            if connu and connu[0] == mtime and connu[1] == taille and mtime < recent:
                continue
            try:
                donnees = Path(absolu).read_bytes()
            except OSError:
                continue
            sha = hashlib.sha256(donnees).hexdigest()
            if connu and connu[2] == sha:
                if connu[:2] != (mtime, taille):
                    self.cx.execute("UPDATE fichiers SET mtime_ns=?, taille=? WHERE origine=? AND chemin=?",
                                    (mtime, taille, origine, chemin))
                continue
            self._indexer(origine, chemin, langages, donnees, (sha, mtime, taille), connu is not None)
            stats["modifies"] += 1
        for chemin in connus.keys() - disque.keys():
            self._effacer(origine, chemin, avec_fichier=True)
            stats["supprimes"] += 1
        stats["fichiers"] += len(disque)

    def _indexer(self, origine, chemin, langages, donnees, empreinte, existant) -> None:
        if existant:
            self._effacer(origine, chemin)
        texte = donnees.decode("utf-8", errors="replace")
        langage = langages[os.path.splitext(chemin)[1].lower()]
        est_test = int(origine == "code" and est_fichier_test(chemin))
        erreur = None
        if origine == "note":
            self.cx.executemany("INSERT INTO memoire VALUES(?,?,?,?,?)",
                                [(t, c, "note", chemin, n) for t, c, n in _analyser_note(chemin, texte)])
        else:
            erreur = self._indexer_code(chemin, langage, texte, est_test)
        self.cx.execute("INSERT OR REPLACE INTO fichiers VALUES(?,?,?,?,?,?,?,?,?)",
                        (origine, chemin, langage, *empreinte, texte.count("\n") + 1, erreur, est_test))

    def _indexer_code(self, chemin, langage, texte, est_test) -> str | None:
        try:
            res = _ANALYSEURS[langage](chemin, texte)
        except (RecursionError, MemoryError, ValueError) as exc:
            res = _Analyse()
            res.erreur = f"analyse impossible : {type(exc).__name__}"
        cx = self.cx
        cx.executemany("INSERT INTO symboles VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       [(chemin, *s, est_test) for s in res.symboles])
        cx.executemany("INSERT INTO appels VALUES(?,?,?,?,?,?,?)", [(chemin, *a, est_test) for a in res.appels])
        cx.executemany("INSERT INTO refs VALUES(?,?,?)", [(chemin, n, k) for n, k in res.refs.items()])
        appeles = {}
        for appelant, nom, *_ in res.appels:
            appeles.setdefault(appelant, set()).add(nom)
        origine = "test" if est_test else "code"
        lignes = [(f"{q} {_mots(nom)}", f"{sig} {doc} {' '.join(sorted(appeles.get(q, ())))}"[:1500],
                   origine, chemin, debut) for nom, q, _, debut, _, sig, doc, *_ in res.symboles]
        if res.doc:
            lignes.append((chemin, res.doc, origine, chemin, 1))
        cx.executemany("INSERT INTO memoire VALUES(?,?,?,?,?)", lignes)
        return res.erreur

    def _effacer(self, origine, chemin, avec_fichier=False) -> None:
        if origine == "code":
            for table in ("symboles", "appels", "refs"):
                self.cx.execute(f"DELETE FROM {table} WHERE chemin=?", (chemin,))
        self.cx.execute("DELETE FROM memoire WHERE chemin=? AND origine IN (?, ?)", (chemin, *_ORIGINES_FTS[origine]))
        if avec_fichier:
            self.cx.execute("DELETE FROM fichiers WHERE origine=? AND chemin=?", (origine, chemin))

    def _purger(self, origine) -> None:
        if origine == "code":
            for table in ("symboles", "appels", "refs"):
                self.cx.execute(f"DELETE FROM {table}")
        self.cx.execute("DELETE FROM memoire WHERE origine IN (?, ?)", _ORIGINES_FTS[origine])
        self.cx.execute("DELETE FROM fichiers WHERE origine=?", (origine,))
        self.cx.execute("DELETE FROM meta WHERE cle=?", (f"arbo_{origine}",))

    def nb_fichiers(self, origine: str = "code") -> int:
        return self.cx.execute("SELECT COUNT(*) FROM fichiers WHERE origine=?", (origine,)).fetchone()[0]

    # ------------------------------------------------------------------------------------------- graphe

    def _symboles(self, condition: str, params=(), suffixe="ORDER BY est_test, chemin, debut") -> list:
        requete = f"SELECT {', '.join(_COLONNES_SYMBOLE)} FROM symboles WHERE {condition} {suffixe}"
        return [dict(zip(_COLONNES_SYMBOLE, ligne)) for ligne in self.cx.execute(requete, params)]

    def symbole_en(self, chemin: str, nom: str, ligne: int) -> dict | None:
        """Symbole `nom` du fichier le plus proche de `ligne` (lignes du disque et de l index peuvent différer)."""
        lignes = self._symboles("chemin=? AND nom=?", (chemin, nom))
        return min(lignes, key=lambda s: abs(s["debut"] - ligne)) if lignes else None

    def resoudre_cible(self, cible: str) -> list:
        """`nom`, `module.nom`, `chemin::nom` ou chemin de fichier (tous ses symboles)."""
        cible = cible.strip().replace("\\", "/")
        if "::" in cible:
            chemin, nom = cible.split("::", 1)
            return self._symboles("chemin=? AND (nom=? OR qualifie LIKE ? ESCAPE '\\')",
                                  (chemin, nom, "%." + _echapper_like(nom)))
        if self.cx.execute("SELECT 1 FROM fichiers WHERE origine='code' AND chemin=?", (cible,)).fetchone():
            return self._symboles("chemin=? AND type NOT IN ('type', 'index')", (cible,))
        return (self._symboles("qualifie=?", (cible,))
                or self._symboles("qualifie LIKE ? ESCAPE '\\'", ("%." + _echapper_like(cible),))
                or self._symboles("nom=?", (cible,)))

    def charger_graphe(self) -> None:
        """Charge tout le graphe en mémoire (analyse d'un dépôt entier : dette, classement)."""
        if self._complet:
            return
        graphe = {}
        for appelant, chemin, ligne, extrait, est_test, cq, nom in self.cx.execute(
                "SELECT appelant, chemin, ligne, extrait, est_test, cible_q, cible_nom FROM appels "
                "ORDER BY est_test, chemin, ligne"):
            graphe.setdefault(nom, []).append((appelant, chemin, ligne, extrait, est_test, cq))
        self._symboles_tous = self._symboles("1")
        self._par_q = {}
        for s in self._symboles_tous:
            self._par_q.setdefault(s["qualifie"], s)
        self._nb_defs = Counter(s["nom"] for s in self._symboles_tous)
        self._refs_tests = {}
        for nom, chemin in self.cx.execute("SELECT r.nom, r.chemin FROM refs r JOIN fichiers f ON "
                                           "f.origine='code' AND f.chemin=r.chemin WHERE f.est_test=1"):
            self._refs_tests.setdefault(nom, set()).add(chemin)
        self._graphe, self._complet = graphe, True

    def _symbole_q(self, q: str) -> dict | None:
        if q not in self._par_q:
            if self._complet:
                return None
            lignes = self._symboles("qualifie=?", (q,), "ORDER BY est_test LIMIT 1")
            self._par_q[q] = lignes[0] if lignes else None
        return self._par_q[q]

    def _nb_definitions(self, nom: str) -> int:
        if nom not in self._nb_defs:
            if self._complet:
                return 0
            self._nb_defs[nom] = self.cx.execute("SELECT COUNT(*) FROM symboles WHERE nom=?", (nom,)).fetchone()[0]
        return self._nb_defs[nom]

    def _appels_vers(self, nom: str):
        if self._complet:
            return self._graphe.get(nom, ())
        return self.cx.execute("SELECT appelant, chemin, ligne, extrait, est_test, cible_q FROM appels "
                               "WHERE cible_nom=? ORDER BY est_test, chemin, ligne", (nom,)).fetchall()

    def _accepte(self, q: str, cq, unique: bool) -> bool:
        """Un appel vise-t-il le symbole `q` ? Exact, alias de chemin, ou nom unique dans le dépôt."""
        if cq is None or cq == q:
            return cq == q or unique
        if self._symbole_q(cq) is not None:
            return False
        if q.endswith("." + cq):
            return True
        return unique and self._symbole_q(cq.rpartition(".")[0]) is not None

    def _appelants(self, s: dict) -> list:
        q, unique = s["qualifie"], self._nb_definitions(s["nom"]) == 1
        return [a for a in self._appels_vers(s["nom"]) if a[0] != q and self._accepte(q, a[5], unique)]

    def _tests_textuels(self, s: dict) -> set:
        """Fichiers de test qui citent le nom (patch, getattr...) quand ce nom est unique et assez long."""
        nom = s["nom"]
        if len(nom) < 4 or self._nb_definitions(nom) != 1:
            return set()
        if nom not in self._refs_tests:
            if self._complet:
                return set()
            self._refs_tests[nom] = {c for (c,) in self.cx.execute(
                "SELECT r.chemin FROM refs r JOIN fichiers f ON f.origine='code' AND f.chemin=r.chemin "
                "WHERE r.nom=? AND f.est_test=1", (nom,))}
        return self._refs_tests[nom] - {s["chemin"]}

    def _etage(self, frontiere: list, vus: set) -> tuple:
        """Un niveau du parcours inverse : (appelants nouveaux, symboles de production à remonter ensuite)."""
        niveau, suivants = [], []
        for courant in frontiere:
            for appelant, chemin, ligne, extrait, est_test, _ in self._appelants(courant):
                if appelant in vus:
                    continue
                vus.add(appelant)
                niveau.append({"appelant": appelant, "chemin": chemin, "ligne": ligne, "extrait": extrait,
                               "est_test": bool(est_test), "via": courant["qualifie"]})
                parent = None if est_test else self._symbole_q(appelant)
                if parent:
                    suivants.append(parent)
        return niveau, suivants

    def rayon_explosion(self, s: dict, profondeur: int = PROFONDEUR_CRITICITE) -> dict:
        """Appelants par niveau (parcours inverse), criticité et tests qui atteignent le symbole.

        La criticité ne compte que les `profondeur` premiers niveaux ; faute de test à ces niveaux, le parcours
        continue jusqu'à PROFONDEUR_TESTS niveaux pour trouver un test qui exerce le symbole indirectement.
        """
        vus, frontiere, niveaux, lointains = {s["qualifie"]}, [s], [], set()
        textuels = self._tests_textuels(s)
        for etage in range(1, max(1, profondeur, PROFONDEUR_TESTS) + 1):
            if etage > profondeur and (lointains or textuels or any(a["est_test"] for n in niveaux for a in n)):
                break
            niveau, frontiere = self._etage(frontiere, vus)
            if not niveau:
                break
            if etage <= max(1, profondeur):
                niveaux.append(niveau)
            else:
                lointains |= {a["chemin"] for a in niveau if a["est_test"]}
        production = [a for n in niveaux for a in n if not a["est_test"]]
        directs = sum(1 for a in niveaux[0] if not a["est_test"]) if niveaux else 0
        fichiers = sorted({a["chemin"] for a in production})
        tests = sorted({a["chemin"] for n in niveaux for a in n if a["est_test"]} | lointains | textuels)
        return {"symbole": s, "niveaux": niveaux, "directs": directs, "indirects": len(production) - directs,
                "fichiers": fichiers, "tests": tests,
                "criticite": criticite(directs, len(production), len(fichiers))}

    def classement_rayons(self, limite: int | None = None) -> list:
        """Fonctions et méthodes de production, des plus critiques aux moins exposées."""
        self.charger_graphe()
        rayons = [self.rayon_explosion(s) for s in self._symboles_tous
                  if s["type"] in _TYPES_FONCTION and not s["est_test"]]
        rayons.sort(key=lambda r: (-RANG_CRITICITE[r["criticite"]], -r["directs"], -r["indirects"],
                                   r["symbole"]["qualifie"]))
        return rayons[:limite] if limite else rayons

    def analyser_dette(self) -> dict:
        """Code mort probable, blocs > 60 lignes, fonctions CRITIQUE (avec ou sans test), erreurs de syntaxe."""
        self.charger_graphe()
        production = [s for s in self._symboles_tous if not s["est_test"]]
        references = {n for (n,) in self.cx.execute("SELECT DISTINCT nom FROM refs")}
        morts = [s for s in production if s["type"] in _TYPES_MORT and s["nom"] not in references
                 and not _exempte_code_mort(s)]
        longs = sorted((s for s in production if s["type"] in _TYPES_BLOCS
                        and s["fin"] - s["debut"] + 1 > SEUIL_BLOC_LIGNES), key=lambda s: s["debut"] - s["fin"])
        rayons = self.classement_rayons()
        critiques = [r for r in rayons if r["criticite"] == "CRITIQUE"]
        erreurs = self.cx.execute("SELECT chemin, erreur FROM fichiers WHERE origine='code' "
                                  "AND erreur IS NOT NULL ORDER BY chemin").fetchall()
        return {"racine": str(self.racine), "fichiers": self.nb_fichiers(), "symboles": len(production),
                "repartition": dict(Counter(r["criticite"] for r in rayons)),
                "erreurs_syntaxe": [{"chemin": c, "erreur": e} for c, e in erreurs],
                "code_mort": [_resume(s) for s in sorted(morts, key=lambda s: (s["chemin"], s["debut"]))],
                "blocs_longs": [{**_resume(s), "lignes": s["fin"] - s["debut"] + 1} for s in longs],
                "critiques": [_resume_rayon(r) for r in critiques],
                "critiques_sans_test": [_resume_rayon(r) for r in critiques if not r["tests"]]}

    # -------------------------------------------------------------------------------- sous-graphe d'impact

    def sous_graphe(self, cible: str, profondeur: int = 2, budget_tokens_max: int = 1200) -> str:
        """Contexte minimal pour le modèle : signature, rayon, appelants, tests, dépendances, sous budget."""
        symboles, budget = self.resoudre_cible(cible), max(int(budget_tokens_max), 64)
        if not symboles:
            return f"# Rayons X · {cible}\nAucun symbole indexé sous ce nom ({self.nb_fichiers()} fichiers de code)."
        if self.cx.execute("SELECT 1 FROM fichiers WHERE origine='code' AND chemin=?",
                           (cible.strip().replace("\\", "/"),)).fetchone():
            return _borner(self._lignes_carte_fichier(cible, symboles), budget)
        lignes = [f"# {len(symboles)} homonymes « {cible} » : préciser chemin::nom"] if len(symboles) > 1 else []
        for s in symboles[:3]:
            lignes += self._lignes_symbole(s, max(1, int(profondeur)))
        return _borner(lignes, budget)

    def _lignes_symbole(self, s: dict, profondeur: int) -> list:
        r = self.rayon_explosion(s, max(profondeur, PROFONDEUR_CRITICITE))
        lignes = [f"# Rayons X · {s['qualifie']} [{r['criticite']}]",
                  f"{s['chemin']}:{s['debut']}-{s['fin']} · {s['type']} · {s['fin'] - s['debut'] + 1} lignes",
                  s["signature"]]
        if s["doc"]:
            lignes.append(f"» {s['doc']}")
        lignes.append(f"Rayon : {r['directs']} appelant(s) direct(s) · {r['indirects']} indirect(s) · "
                      f"{len(r['fichiers'])} fichier(s) · {len(r['tests'])} fichier(s) de test")
        niveaux = [[a for a in n if not a["est_test"]] for n in r["niveaux"][:profondeur]]
        if niveaux and niveaux[0]:
            lignes.append("## Appelants directs")
            lignes += [_tronquer(f"- {a['chemin']}:{a['ligne']} {a['appelant']} | {a['extrait']}") for a in niveaux[0]]
        if r["tests"]:
            lignes.append("## Tests associés")
            lignes += [f"- {t}" for t in r["tests"]]
        dependances = self._dependances(s)
        if dependances:
            lignes.append("## Dépendances (appelés)")
            lignes += [_tronquer(f"- {d}") for d in dependances]
        for i, niveau in enumerate(niveaux[1:], start=2):
            if niveau:
                lignes.append(f"## Appelants niveau {i}")
                lignes += [_tronquer(f"- {a['chemin']}:{a['ligne']} {a['appelant']} ← {a['via']}") for a in niveau]
        return lignes

    def _dependances(self, s: dict) -> list:
        internes, externes = [], []
        for nom, cq, _ in self.cx.execute("SELECT cible_nom, cible_q, MIN(ligne) AS m FROM appels WHERE appelant=? "
                                          "AND chemin=? GROUP BY cible_nom, cible_q ORDER BY m",
                                          (s["qualifie"], s["chemin"])).fetchall():
            cible = self._symbole_q(cq) if cq else None
            if cible is None and cq is None and self._nb_definitions(nom) == 1:
                cible = self._symboles("nom=?", (nom,))[0]
            if cible:
                internes.append(f"{cible['qualifie']} · {cible['signature']}")
            else:
                externes.append(cq or nom)
        if externes:
            internes = internes[:12] + [_tronquer("externes : " + ", ".join(dict.fromkeys(externes)))]
        return internes

    def _lignes_carte_fichier(self, chemin: str, symboles: list) -> list:
        rayons = sorted((self.rayon_explosion(s) for s in symboles),
                        key=lambda r: (-RANG_CRITICITE[r["criticite"]], -r["directs"], r["symbole"]["debut"]))
        lignes = [f"# Rayons X · fichier {chemin} ({len(symboles)} symboles)"]
        lignes += [_tronquer(f"- L{r['symbole']['debut']} {r['symbole']['nom']} [{r['criticite']}] "
                             f"{r['directs']}d/{r['indirects']}i/{len(r['fichiers'])}f · {r['symbole']['signature']}")
                   for r in rayons]
        return lignes

    def mesurer_gain_tokens(self, cible: str, profondeur: int = 2, budget_tokens_max: int = 1200) -> dict:
        """Lecture aveugle (fichier cible + fichiers des appelants) contre sous-graphe d'impact."""
        texte, symboles = self.sous_graphe(cible, profondeur, budget_tokens_max), self.resoudre_cible(cible)
        fichiers = {s["chemin"] for s in symboles[:3]}
        for s in symboles[:3]:
            rayon = self.rayon_explosion(s, max(1, profondeur))
            fichiers |= {a["chemin"] for n in rayon["niveaux"][:profondeur] for a in n}
        naif = sum(estimer_tokens(self._lire(c)) for c in fichiers)
        compact = estimer_tokens(texte)
        return {"cible": cible, "fichiers_lus_en_aveugle": len(fichiers), "tokens_naifs": naif,
                "tokens_sous_graphe": compact, "gain_pct": round(100 * (1 - compact / naif), 1) if naif else 0.0}

    def _lire(self, chemin: str) -> str:
        try:
            return (self.racine / chemin).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    # ---------------------------------------------------------------------------------- mémoire unifiée

    def rechercher(self, requete: str, limite: int = 5) -> str:
        """Recherche FTS5 (BM25, titres x4, tests x0,5) dans le code et les notes, en une liste compacte."""
        t0 = time.perf_counter()
        termes = [t for t in dict.fromkeys(re.findall(r"\w+", requete.lower()))
                  if len(t) > 1 and t not in _MOTS_VIDES][:12]
        if not termes:
            return f"# Mémoire unifiée · « {requete} »\nRequête vide après filtrage."
        resultats = self._fts(termes, limite) if self.fts5 else self._like(termes, limite)
        lignes = [f"# Mémoire unifiée · « {requete} » · {len(resultats)} résultat(s) · "
                  f"{(time.perf_counter() - t0) * 1000:.1f} ms"]
        for i, (origine, chemin, ligne, titre, extrait) in enumerate(resultats, start=1):
            titre = titre if origine == "note" else titre.split(" ", 1)[0]
            lignes.append(_tronquer(f"{i}. [{origine}] {chemin}:{ligne} · {titre} — {extrait}", 300))
        return "\n".join(lignes if resultats else [*lignes, "Aucun résultat."])

    def _fts(self, termes: list, limite: int) -> list:
        requete = " OR ".join(f'"{t}"*' if len(t) >= 3 else f'"{t}"' for t in termes)
        return self.cx.execute("SELECT origine, chemin, ligne, titre, snippet(memoire, 1, '«', '»', '…', 16) "
                               "FROM memoire WHERE memoire MATCH ? ORDER BY bm25(memoire, 4.0, 1.0) "
                               "* (CASE origine WHEN 'test' THEN 0.5 ELSE 1.0 END) LIMIT ?",
                               (requete, int(limite))).fetchall()

    def _like(self, termes: list, limite: int) -> list:
        score = " + ".join("((titre LIKE ?) * 4 + (contenu LIKE ?))" for _ in termes)
        params = [p for t in termes for p in (f"%{t}%", f"%{t}%")]
        lignes = self.cx.execute(f"SELECT origine, chemin, ligne, titre, substr(contenu, 1, 160), ({score}) AS s "
                                 f"FROM memoire WHERE s > 0 ORDER BY s * (CASE origine WHEN 'test' THEN 0.5 ELSE 1.0 END) DESC LIMIT ?", (*params, int(limite)))
        return [ligne[:5] for ligne in lignes]


def _echapper_like(texte: str) -> str:
    return texte.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _exempte_code_mort(s: dict) -> bool:
    """Méthodes spéciales, tests, points d'entrée, symboles décorés et surcharges possibles : jamais « morts »."""
    nom = s["nom"]
    return ((nom.startswith("__") and nom.endswith("__")) or nom.startswith(("test", "Test"))
            or nom in _POINTS_ENTREE or bool(s["decore"] or s["classe_base"]))


def _resume(s: dict) -> dict:
    return {"chemin": s["chemin"], "ligne": s["debut"], "qualifie": s["qualifie"], "type": s["type"]}


def _resume_rayon(r: dict) -> dict:
    return {**_resume(r["symbole"]), "directs": r["directs"], "indirects": r["indirects"],
            "fichiers": len(r["fichiers"]), "tests": len(r["tests"])}


def _borner(lignes: list, budget: int) -> str:
    """Coupe par priorité décroissante (ordre des lignes) pour tenir le budget, note de coupe comprise."""
    sortie, total, reserve = [], 0, 16
    for i, ligne in enumerate(lignes):
        cout = estimer_tokens(ligne) + 1
        if total + cout > budget - reserve:
            sortie.append(f"… {len(lignes) - i} ligne(s) omise(s), budget {budget} tokens")
            break
        sortie.append(ligne)
        total += cout
    return "\n".join(sortie)


# ------------------------------------------------------------------------------------------- API publique

def sous_graphe_immunise(sonde: Sonde, cible: str, profondeur: int = 2, budget_tokens_max: int = 1200,
                         dossier_anticorps=None) -> str:
    """Sous-graphe suivi des anticorps v1.33 des fichiers visés (un quart du budget au plus, total sous le budget)."""
    budget = max(int(budget_tokens_max), 64)
    try:
        from src.systeme_immunitaire import bloc_injection  # import tardif : le hook pré-commit reste léger
    except ImportError:
        return sonde.sous_graphe(cible, profondeur, budget)
    symboles = sonde.resoudre_cible(cible)[:3]
    chemins = sorted({s["chemin"] for s in symboles} | {cible.strip().replace("\\", "/").partition("::")[0]})
    bloc = bloc_injection(chemins, sorted({s["nom"] for s in symboles}), budget // 4, dossier_anticorps)
    if not bloc:
        return sonde.sous_graphe(cible, profondeur, budget)
    return f"{sonde.sous_graphe(cible, profondeur, budget - estimer_tokens(bloc) - 1)}\n{bloc}"


def extraire_sous_graphe_impact(racine, cible: str, profondeur: int = 2, budget_tokens_max: int = 1200,
                                chemin_index=None, anticorps: bool = True, dossier_anticorps=None) -> str:
    """Sous-graphe d'impact de `cible` dans le dépôt `racine`, borné à `budget_tokens_max` tokens ; les anticorps
    du système immunitaire (v1.33) liés aux fichiers interrogés y sont injectés automatiquement."""
    with Sonde(racine, chemin_index) as sonde:
        sonde.rafraichir(inclure_notes=False)
        if not anticorps:
            return sonde.sous_graphe(cible, profondeur, budget_tokens_max)
        return sous_graphe_immunise(sonde, cible, profondeur, budget_tokens_max, dossier_anticorps)


def rechercher_memoire_unifiee(requete: str, limite: int = 5, racine=None, dossier_notes=None,
                               chemin_index=None) -> str:
    """Recherche unifiée code + notes Cerveau2 (dépôt courant du projet et Cerveau2 voisin par défaut)."""
    racine = racine or os.environ.get("USINE_RACINE") or RACINE_PROJET
    notes = dossier_notes if dossier_notes is not None else dossier_notes_defaut()
    with Sonde(racine, chemin_index, notes) as sonde:
        sonde.rafraichir()
        return sonde.rechercher(requete, limite)


def _rapport_dette(d: dict, limite: int = 10) -> str:
    rep = d["repartition"]
    lignes = [f"# Dette technique · {d['racine']} · {d['fichiers']} fichiers, {d['symboles']} symboles",
              f"Criticité : CRITIQUE {rep.get('CRITIQUE', 0)} · MODERE {rep.get('MODERE', 0)} · "
              f"FAIBLE {rep.get('FAIBLE', 0)} ; erreurs de syntaxe : {len(d['erreurs_syntaxe'])}"]
    sections = (("Erreurs de syntaxe", d["erreurs_syntaxe"], lambda e: f"{e['chemin']} : {e['erreur']}"),
                ("CRITIQUE sans test", d["critiques_sans_test"],
                 lambda e: f"{e['chemin']}:{e['ligne']} {e['qualifie']} ({e['directs']} directs, {e['fichiers']} fichiers)"),
                (f"Blocs > {SEUIL_BLOC_LIGNES} lignes", d["blocs_longs"],
                 lambda e: f"{e['chemin']}:{e['ligne']} {e['qualifie']} ({e['lignes']} lignes)"),
                ("Code mort probable", d["code_mort"], lambda e: f"{e['chemin']}:{e['ligne']} {e['qualifie']}"))
    for titre, elements, format_ in sections:
        if elements:
            lignes += [f"## {titre} ({len(elements)})", *(f"- {format_(e)}" for e in elements[:limite])]
            if len(elements) > limite:
                lignes.append(f"- … {len(elements) - limite} de plus (--json pour la liste complète)")
    return "\n".join(lignes)


def _sortie_utf8() -> None:
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv=None) -> int:
    import argparse  # import tardif : le hook pré-commit charge ce module sans CLI

    parseur = argparse.ArgumentParser(prog="python -m src.sonde_ast_rayons_x",
                                      description="Sonde AST « Rayons X » (v1.30) : rayon d'explosion, "
                                                  "sous-graphe d'impact, dette technique, mémoire unifiée.")
    parseur.add_argument("--racine", default=".", help="dépôt à indexer (défaut : dossier courant)")
    parseur.add_argument("--index", help=f"base SQLite (défaut : <racine>/{NOM_INDEX} ou $USINE_INDEX_CHEMIN)")
    parseur.add_argument("--notes", help="notes Markdown (défaut : Cerveau2 voisin ou $CERVEAU2_CHEMIN)")
    parseur.add_argument("--sans-notes", action="store_true", help="n'indexe pas les notes")
    parseur.add_argument("--cible", help="symbole (nom, module.nom, chemin::nom) ou fichier")
    parseur.add_argument("--profondeur", type=int, default=2)
    parseur.add_argument("--budget", type=int, default=1200, help="budget de tokens du sous-graphe")
    parseur.add_argument("--sans-anticorps", action="store_true", help="n'injecte pas les anticorps (v1.33)")
    parseur.add_argument("--benchmark", action="store_true", help="avec --cible : gain contre la lecture aveugle")
    parseur.add_argument("--recherche", help="requête dans la mémoire unifiée code + notes")
    parseur.add_argument("--limite", type=int, default=5)
    parseur.add_argument("--dette", action="store_true", help="code mort, blocs > 60 lignes, CRITIQUE sans test")
    parseur.add_argument("--json", action="store_true", help="avec --dette : sortie JSON complète")
    args = parseur.parse_args(argv)
    _sortie_utf8()
    notes = None if args.sans_notes else (args.notes or dossier_notes_defaut())
    with Sonde(args.racine, args.index, notes) as sonde:
        stats = sonde.rafraichir(inclure_notes=bool(args.recherche))
        if args.cible:
            print(sonde.sous_graphe(args.cible, args.profondeur, args.budget) if args.sans_anticorps
                  else sous_graphe_immunise(sonde, args.cible, args.profondeur, args.budget))
            if args.benchmark:
                print(json.dumps(sonde.mesurer_gain_tokens(args.cible, args.profondeur, args.budget),
                                 ensure_ascii=False))
        if args.recherche:
            print(sonde.rechercher(args.recherche, args.limite))
        if args.dette:
            dette = sonde.analyser_dette()
            print(json.dumps(dette, ensure_ascii=False, indent=2) if args.json else _rapport_dette(dette))
        if not (args.cible or args.recherche or args.dette):
            print(json.dumps({**stats, "index": str(sonde.chemin_index)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
