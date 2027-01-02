"""Auditeur de surfaces croisées (étape 142) : ce que le serveur sert, ce que les écrans appellent, et ce qui ne s'accorde pas.

Un écran et un serveur dérivent l'un de l'autre sans que rien ne casse : un bouton appelle une adresse renommée, un champ est
envoyé que personne ne lit, une décision admise par le serveur n'a pas de libellé à l'écran, une route qui modifie des données
n'exige pas de session. L'auditeur lit les sources, sans rien exécuter, et rapproche huit axes :

- ROUTES : tout appel d'un écran vise une adresse servie ; une route qu'aucun écran n'appelle est signalée en réserve ;
- METHODES : l'appel emploie une méthode que la route admet ;
- CHAMPS : tout champ envoyé par un écran est lu par l'action qui le reçoit ;
- ENUMERATIONS : une table de l'écran qui reprend les codes d'une table du serveur les reprend tous ;
- PERMISSIONS : une route qui modifie des données passe par une garde, sauf adresse déclarée publique ;
- CONSTANTES : une constante numérique de même nom a la même valeur des deux côtés ;
- MODULES : tout import d'un module du projet et toute commande ``python -m`` du README désignent un fichier qui existe ;
- LIENS : toute page ne renvoie (``href``, ``src``) qu'à des fichiers présents.

    python -m src.auditeur_surfaces_croisees CHEMIN_DU_PROJET     # écarts bloquants et réserves ; code 1 s'il y a un bloquant

Il lit les routes rangées dans un dictionnaire ``("POST", "/api/x"): garde(action)``, les décorateurs à la FastAPI ou Flask,
les adresses comparées à ``chemin`` ou ``path`` dans un module qui porte un ``do_GET`` ; côté écran, ``fetch`` et les fonctions
d'appel que la page définit elle-même, y compris dans une page écrite au sein d'un module Python.

Limites. La lecture est statique : une adresse ou un champ construits à l'exécution valent un joker et ne sont pas jugés. Un
champ n'est dit « jamais lu » que si l'action lit ses entrées par des noms écrits en clair et ne les confie à personne d'autre.
Deux tables ne sont rapprochées que si elles partagent au moins deux codes et la moitié de leurs clés : une ressemblance plus
lointaine n'est pas signalée. Une garde n'est reconnue que par son nom (enveloppe de route, ``Depends``, appel « autorise »,
« jeton », « session »…) : introuvable, elle vaut une réserve, pas un refus. L'auditeur ne lance ni le serveur ni la page.
"""

from __future__ import annotations

import ast
import hashlib
import json
import posixpath
import re
import subprocess  # nosec B404
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import unquote

VERSION = "5.3.0"
BLOQUANT, RESERVE = "BLOQUANT", "RESERVE"
AXES = ("ROUTES", "METHODES", "CHAMPS", "ENUMERATIONS", "PERMISSIONS", "CONSTANTES", "MODULES", "LIENS")
_LIEN = re.compile(r"""\b(?:href|src)\s*=\s*(["'])([^"'<>]+)\1""")
_HORS_PROJET = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//|#)|[${}<>]|\s\+|\+\s", re.IGNORECASE)
NOMS_CHEMIN = frozenset({"chemin", "path", "route", "url", "adresse", "pathname", "uri"})
_GARDE = re.compile(r"autoris|authent|jeton|token|session|permission|droit|acces", re.IGNORECASE)
_COMMANDE = re.compile(r"python(?:3|\.exe)?\s+-m\s+([A-Za-z_][\w.]*)")
METHODES = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")
MUTANTES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
NOMS_REQUETE = frozenset({"q", "donnees", "corps", "payload", "data", "body", "requete", "params"})
IGNORES = frozenset(
    {
        ".git",
        ".venv",
        ".venv-optim",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        "target",
        "dist",
        "build",
    }
)
TAILLE_MAX = 600_000
_CODE = re.compile(r"[a-z][a-z0-9_]*\Z|[A-Z][A-Z0-9_]*\Z")
_FETCH = re.compile(r"""\bfetch\(\s*(?P<q>["'`])(?P<chemin>/[^"'`]*)(?P=q)(?P<suite>[^;]{0,260})""")
_METHODE_JS = re.compile(r"""\bmethod\s*:\s*["'](\w+)["']""")
_AIDE = re.compile(
    r"""(?:\b(?:const|let|var)\s+|,\s*)(\w+)\s*=\s*\((\w+)[^)]*\)\s*=>\s*\w+\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["']([^"']*)["']\s*\+\s*\2\b"""
)
_ALIAS = re.compile(
    r"""(?:\b(?:const|let|var)\s+|,\s*)(\w+)\s*=\s*(?:async\s*)?\((\w+)[^)]*\)\s*=>[^\n]{0,240}?(?<![\w.$])(\w+)\(\s*\2\b"""
)
_TABLE_JS = re.compile(r"""(?:\b(?:const|let|var)\s+|,\s*)(\w+)\s*=\s*\{""")
_CONSTANTE_JS = re.compile(r"""(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_]\w*)\s*=\s*(-?\d+(?:\.\d+)?)(?=\s*[,;\n])""")


class Route(NamedTuple):
    """Adresse servie. ``methode`` vaut « * » quand la source ne la dit pas ; un chemin fini par « * » est un préfixe."""

    methode: str
    chemin: str
    garde: str
    action: str
    fichier: str
    ligne: int


class Appel(NamedTuple):
    """Appel d'un écran. ``champs`` : clés envoyées si elles sont écrites en clair, sinon ``None``."""

    methode: str
    chemin: str
    champs: frozenset[str] | None
    fichier: str
    ligne: int


class Lecture(NamedTuple):
    """Champs qu'une action lit dans sa requête. ``complet`` : elle ne la confie à aucun code que l'auditeur ne lit pas."""

    champs: frozenset[str]
    complet: bool


class Ecart(NamedTuple):
    axe: str
    gravite: str
    lieu: str
    constat: str
    exigence: str


class Profil(NamedTuple):
    """Où lire. ``aides`` : fonctions d'appel de l'écran (nom -> méthode et préfixe), en plus de celles que la page définit."""

    serveurs: tuple[str, ...]
    ecrans: tuple[str, ...]
    aides: Mapping[str, tuple[str, str]] | None = None
    gardes_libres: frozenset[str] = frozenset({"_libre", "libre", "libres"})
    publiques: frozenset[str] = frozenset()
    champs_implicites: frozenset[str] = frozenset()


class Audit(NamedTuple):
    routes: tuple[Route, ...]
    appels: tuple[Appel, ...]
    ecarts: tuple[Ecart, ...]
    profil: Profil
    empreinte: str
    mesures: tuple[tuple[str, int], ...] = ()  # ce qui a été examiné : routes, appels, imports, commandes, liens

    @property
    def bloquants(self) -> tuple[Ecart, ...]:
        return tuple(e for e in self.ecarts if e.gravite == BLOQUANT)


# --- Côté serveur : routes, lectures, tables et constantes -------------------------------------------------------------------


def _texte(noeud: ast.AST | None) -> str | None:
    return noeud.value if isinstance(noeud, ast.Constant) and isinstance(noeud.value, str) else None


def _nom(noeud: ast.AST | None) -> str:
    """Dernier nom d'une expression appelée : ``self._cabinet`` donne « _cabinet », ``dossier`` donne « dossier »."""
    return noeud.attr if isinstance(noeud, ast.Attribute) else noeud.id if isinstance(noeud, ast.Name) else ""


def _normaliser(chemin: str) -> str:
    """Retire la requête, et ramène ``{id}``, ``<int:id>`` et ``${id}`` à un même joker de segment."""
    return re.sub(r"\$?\{[^}]*\}|<[^>]*>", "{}", chemin.split("?", 1)[0]) or "/"


def _alias(arbre: ast.AST) -> dict[str, str]:
    """``libres, dossier = self._libre, self._sur_dossier`` : chaque nom local désigne la garde qu'il abrège."""
    alias: dict[str, str] = {}
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Assign) and len(noeud.targets) == 1:
            cibles, valeurs = noeud.targets[0], noeud.value
            paires = (
                zip(cibles.elts, valeurs.elts, strict=False)
                if isinstance(cibles, ast.Tuple) and isinstance(valeurs, ast.Tuple)
                else [(cibles, valeurs)]
            )
            alias.update(
                {c.id: v.attr for c, v in paires if isinstance(c, ast.Name) and isinstance(v, ast.Attribute)}
            )
    return alias


def routes_python(source: str, fichier: str = "") -> list[Route]:
    """Routes d'un module : dictionnaire de couples, décorateurs, ou adresses comparées dans un gestionnaire ``do_*``."""
    arbre, routes = ast.parse(source), []
    alias = _alias(arbre)

    def ajouter(methode: str, chemin: str, garde: str, action: str, ligne: int) -> None:
        routes.append(Route(methode, _normaliser(chemin), alias.get(garde, garde), action, fichier, ligne))

    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Dict):
            for cle, valeur in zip(noeud.keys, noeud.values, strict=True):
                couple = [_texte(e) for e in cle.elts] if isinstance(cle, ast.Tuple) and len(cle.elts) == 2 else []
                if len(couple) == 2 and couple[0] in METHODES and (couple[1] or "").startswith("/"):
                    appel = valeur if isinstance(valeur, ast.Call) else None
                    cible = appel.args[0] if appel and appel.args else valeur
                    ajouter(
                        couple[0],
                        couple[1],
                        _nom(appel.func) if appel else "",
                        "lambda" if isinstance(cible, ast.Lambda) else _nom(cible),
                        cle.lineno,
                    )
            adresses = [_texte(cle) for cle in noeud.keys]
            if (
                len(adresses) >= 2
                and all(a and a.startswith("/") for a in adresses)
                and not any(isinstance(v, ast.Constant) for v in noeud.values)
            ):  # dictionnaire d'adresses : {"/api/etat": action}
                for cle, valeur in zip(noeud.keys, noeud.values, strict=True):
                    ajouter("*", cle.value, "", _nom(valeur), cle.lineno)
        elif isinstance(noeud, ast.FunctionDef | ast.AsyncFunctionDef):
            for decorateur in noeud.decorator_list:
                verbe = _nom(decorateur.func).upper() if isinstance(decorateur, ast.Call) else ""
                chemin = _texte(decorateur.args[0]) if verbe and decorateur.args else None
                if chemin is None or not chemin.startswith("/") or verbe not in (*METHODES, "ROUTE", "API_ROUTE"):
                    continue
                methodes = [verbe] if verbe in METHODES else ["GET"]
                for motcle in decorateur.keywords:
                    if motcle.arg == "methods" and isinstance(motcle.value, ast.List | ast.Tuple):
                        methodes = [m.upper() for m in map(_texte, motcle.value.elts) if m]
                gardes = [
                    _nom(n.args[0])
                    for n in ast.walk(noeud)
                    if isinstance(n, ast.Call) and _nom(n.func) == "Depends" and n.args
                ]
                for methode in methodes:
                    ajouter(methode, chemin, gardes[0] if gardes else "", noeud.name, noeud.lineno)
    gestionnaires = [
        n
        for n in ast.walk(arbre)
        if isinstance(n, ast.FunctionDef) and n.name.startswith("do_") and n.name[3:] in METHODES
    ]
    dans = {id(x): g for g in gestionnaires for x in ast.walk(g)}
    for n in ast.walk(arbre) if gestionnaires else ():
        chemins: list[tuple[str, bool]] = []
        if isinstance(n, ast.Compare) and any(_nom(t) in NOMS_CHEMIN for t in [n.left, *n.comparators]):
            for terme in [n.left, *n.comparators]:
                elements = terme.elts if isinstance(terme, ast.Tuple | ast.List | ast.Set) else [terme]
                chemins += [(t, False) for t in map(_texte, elements) if t and t.startswith("/")]
        elif (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "startswith"
            and _nom(n.func.value) in NOMS_CHEMIN
            and n.args
            and (_texte(n.args[0]) or "").startswith("/")
        ):
            chemins.append((_texte(n.args[0]), True))
        elif isinstance(n, ast.MatchValue) and (_texte(n.value) or "").startswith("/"):
            chemins.append((_texte(n.value), False))
        gestionnaire = dans.get(id(n))
        garde = (
            next(
                (
                    _nom(x.func)
                    for x in ast.walk(gestionnaire)
                    if isinstance(x, ast.Call) and _GARDE.search(_nom(x.func))
                ),
                "",
            )
            if gestionnaire
            else ""
        )
        for chemin, prefixe in chemins:
            ajouter(
                gestionnaire.name[3:] if gestionnaire else "*",
                chemin + ("*" if prefixe else ""),
                garde,
                gestionnaire.name if gestionnaire else "",
                n.lineno,
            )
    return sorted(set(routes), key=lambda r: (r.fichier, r.ligne, r.methode, r.chemin))


def lectures_python(source: str) -> dict[str, Lecture]:
    """Pour chaque fonction qui reçoit une requête (``q``, ``donnees``, ``body``…), les champs qu'elle y lit.

    Une fonction qui passe sa requête à une méthode de la même classe hérite de ses lectures. Passée ailleurs, ou parcourue
    en entier, la requête n'est plus suivie : la lecture est dite incomplète et aucun champ ne sera jugé « jamais lu »."""
    brutes: dict[str, tuple[set[str], set[str], bool]] = {}

    def analyser(
        fonction: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, nom: str, exterieurs: frozenset[str]
    ) -> None:
        parametres = [a.arg for a in (*fonction.args.posonlyargs, *fonction.args.args, *fonction.args.kwonlyargs)]
        requete = next((p for p in parametres if p in NOMS_REQUETE), None)
        corps = fonction.body if isinstance(fonction.body, list) else [fonction.body]
        for n in (x for bloc in corps for x in ast.walk(bloc)):
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n is not fonction:
                analyser(n, nom if requete is None else n.name, exterieurs | frozenset(parametres))
        if requete is None:
            return
        champs, delegues, complet = brutes.setdefault(nom, (set(), set(), True))
        boucles: dict[str, list[str]] = {}
        for n in (x for bloc in corps for x in ast.walk(bloc)):
            for generateur in getattr(n, "generators", []) + ([n] if isinstance(n, ast.For) else []):
                cible, source_ = generateur.target, generateur.iter
                if (
                    isinstance(cible, ast.Name)
                    and isinstance(source_, ast.Tuple | ast.List)
                    and all(_texte(e) for e in source_.elts)
                ):
                    boucles[cible.id] = [e.value for e in source_.elts]

        def cles(argument: ast.AST) -> list[str] | None:
            if (texte := _texte(argument)) is not None:
                return [texte]
            return boucles.get(argument.id) if isinstance(argument, ast.Name) else None

        utilisations = 0
        for n in (x for bloc in corps for x in ast.walk(bloc)):
            est_requete = (
                [isinstance(a, ast.Name) and a.id == requete for a in getattr(n, "args", [])]
                if isinstance(n, ast.Call)
                else []
            )
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == requete
            ):
                lues = cles(n.args[0]) if n.func.attr == "get" and n.args else None
                champs.update(lues or ())
                complet, utilisations = complet and lues is not None, utilisations + 1
            elif any(est_requete):
                autres = [a for a, r in zip(n.args, est_requete, strict=True) if not r]
                lues = next((c for c in map(cles, autres) if c is not None), None)
                appele = _nom(n.func)
                if lues is not None and len(autres) == 1:
                    champs.update(lues)
                elif (
                    isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name)
                    and n.func.value.id in ("self", "cls")
                ):
                    delegues.add(appele)
                elif not (isinstance(n.func, ast.Name) and appele in exterieurs | frozenset(parametres)):
                    complet = False
                utilisations += sum(est_requete)
            elif isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == requete:
                lues = cles(n.slice)
                champs.update(lues or ())
                complet, utilisations = complet and lues is not None, utilisations + 1
            elif isinstance(n, ast.Compare) and any(
                isinstance(c, ast.Name) and c.id == requete for c in n.comparators
            ):
                champs.update(t for t in [_texte(n.left)] if t)
                utilisations += 1
        total = sum(isinstance(x, ast.Name) and x.id == requete for bloc in corps for x in ast.walk(bloc))
        brutes[nom] = (champs, delegues, complet and total == utilisations)

    for noeud in ast.walk(ast.parse(source)):
        if isinstance(noeud, ast.Module | ast.ClassDef):
            for fonction in noeud.body:
                if isinstance(fonction, ast.FunctionDef | ast.AsyncFunctionDef):
                    analyser(fonction, fonction.name, frozenset())

    def resoudre(nom: str, vus: frozenset[str]) -> Lecture:
        champs, delegues, complet = brutes[nom]
        for delegue in delegues - vus:
            if delegue not in brutes:
                continue  # la méthode ne reçoit pas de requête sous un nom connu : elle n'y lit rien
            suite = resoudre(delegue, vus | {nom})
            champs, complet = champs | suite.champs, complet and suite.complet
        return Lecture(frozenset(champs), complet)

    return {nom: resoudre(nom, frozenset()) for nom in brutes}


def tables_python(source: str) -> dict[str, tuple[list[str], int]]:
    """Dictionnaires de codes écrits en clair au niveau du module ou d'une classe : nom -> (clés, ligne)."""
    tables: dict[str, tuple[list[str], int]] = {}
    for noeud in ast.walk(ast.parse(source)):
        if isinstance(noeud, ast.Module | ast.ClassDef):
            for instruction in noeud.body:
                valeur = getattr(instruction, "value", None)
                cible = (
                    instruction.targets[0]
                    if isinstance(instruction, ast.Assign) and len(instruction.targets) == 1
                    else getattr(instruction, "target", None)
                )
                if isinstance(cible, ast.Name) and isinstance(valeur, ast.Dict) and len(valeur.keys) >= 2:
                    cles = [_texte(k) for k in valeur.keys]
                    if all(k and _CODE.match(k) for k in cles):
                        tables[cible.id] = (cles, instruction.lineno)
    return tables


def constantes_python(source: str) -> dict[str, tuple[float, int]]:
    """Constantes numériques en majuscules du module, affectations groupées comprises : nom -> (valeur, ligne)."""
    constantes: dict[str, tuple[float, int]] = {}
    for instruction in ast.parse(source).body:
        if isinstance(instruction, ast.Assign) and len(instruction.targets) == 1:
            cibles, valeurs = instruction.targets[0], instruction.value
            paires = (
                zip(cibles.elts, valeurs.elts, strict=False)
                if isinstance(cibles, ast.Tuple) and isinstance(valeurs, ast.Tuple)
                else [(cibles, valeurs)]
            )
            for cible, valeur in paires:
                if (
                    isinstance(cible, ast.Name)
                    and cible.id.isupper()
                    and isinstance(valeur, ast.Constant)
                    and type(valeur.value) in (int, float)
                ):
                    constantes[cible.id] = (valeur.value, instruction.lineno)
    return constantes


# --- Côté écran : appels, tables et constantes -------------------------------------------------------------------------------


def _ligne(texte: str, position: int) -> int:
    return texte.count("\n", 0, position) + 1


def cles_objet(texte: str, debut: int) -> list[str] | None:
    """Clés de premier niveau de l'objet JavaScript qui s'ouvre à ``debut`` ; ``None`` si l'accolade ne se referme pas."""
    if debut >= len(texte) or texte[debut] != "{":
        return None
    cles, profondeur, i, attente = [], 0, debut, True
    while i < len(texte):
        c = texte[i]
        if c in "\"'`":
            fin = i + 1
            while fin < len(texte) and texte[fin] != c:
                fin += 2 if texte[fin] == "\\" else 1
            if profondeur == 1 and attente and c != "`" and re.match(r"\s*:", texte[fin + 1 : fin + 12]):
                cles.append(texte[i + 1 : fin])
            i, attente = fin, False
        elif c in "{[(":
            profondeur, attente = profondeur + 1, c == "{" and profondeur == 0
        elif c in "}])":
            profondeur -= 1
            if profondeur == 0:
                return cles
        elif c == "," and profondeur == 1:
            attente = True
        elif profondeur == 1 and attente and (c.isalpha() or c in "_$"):
            mot = re.match(r"[\w$]+", texte[i:]).group()
            if re.match(r"\s*[:,}(]", texte[i + len(mot) : i + len(mot) + 12]):
                cles.append(mot)  # « cle: valeur », propriété abrégée « cle, » ou méthode « cle() »
            i, attente = i + len(mot) - 1, False
        elif not c.isspace():
            attente = False  # étalement « ...x », clé calculée ou valeur : ce qui suit n'est pas une clé
        i += 1
    return None


def aides_js(texte: str) -> dict[str, tuple[str, str]]:
    """Fonctions d'appel que la page définit : ``post = (c, d) => appel("POST", "/api/" + c, d)``, et celles qui les relaient."""
    aides = {nom: (methode, prefixe) for nom, _, methode, prefixe in _AIDE.findall(texte)}
    for _ in range(3):
        for nom, _, relais in _ALIAS.findall(texte):
            if relais in aides and nom not in aides:
                aides[nom] = aides[relais]
    return aides


def appels_js(texte: str, fichier: str = "", aides: Mapping[str, tuple[str, str]] | None = None) -> list[Appel]:
    """Appels d'une page ou d'un script : ``fetch`` vers une adresse du même site, et fonctions d'appel connues."""
    appels = []
    for trouve in _FETCH.finditer(texte):
        methode = _METHODE_JS.search(trouve["suite"])
        dynamique = trouve["suite"].lstrip().startswith("+") and "?" not in trouve["chemin"]
        corps = re.search(r"JSON\.stringify\(\s*(?=\{)", trouve["suite"])
        lus = cles_objet(texte, trouve.start("suite") + corps.end()) if corps else None
        appels.append(
            Appel(
                methode.group(1).upper() if methode else "GET",
                _normaliser(trouve["chemin"]) + ("*" if dynamique else ""),
                frozenset(lus) if lus is not None else None,
                fichier,
                _ligne(texte, trouve.start()),
            )
        )
    for nom, (methode, prefixe) in {**aides_js(texte), **(aides or {})}.items():
        motif = re.compile(
            rf"""(?<![\w.$]){re.escape(nom)}\(\s*(?P<q>["'`])(?P<chemin>[^"'`]*)(?P=q)\s*(?P<suite>[,)+])"""
        )
        for trouve in motif.finditer(texte):
            chemin = trouve["chemin"] if trouve["chemin"].startswith("/") else prefixe + trouve["chemin"]
            champs = None
            if trouve["suite"] == ",":
                objet = re.match(r"\s*(?:\(\s*\)\s*=>\s*\(\s*)?(?=\{)", texte[trouve.end() : trouve.end() + 40])
                lus = cles_objet(texte, trouve.end() + objet.end()) if objet else None
                champs = frozenset(lus) if lus is not None else None
            appels.append(
                Appel(
                    methode,
                    _normaliser(chemin) + ("*" if trouve["suite"] == "+" and "?" not in chemin else ""),
                    champs,
                    fichier,
                    _ligne(texte, trouve.start()),
                )
            )
    return sorted(set(appels), key=lambda a: (a.fichier, a.ligne, a.methode, a.chemin))


def tables_js(texte: str) -> dict[str, tuple[list[str], int]]:
    """Objets de codes déclarés par la page : nom -> (clés, ligne)."""
    tables = {}
    for trouve in _TABLE_JS.finditer(texte):
        cles = cles_objet(texte, trouve.end() - 1)
        if cles and len(cles) >= 2 and all(_CODE.match(k) for k in cles):
            tables[trouve.group(1)] = (cles, _ligne(texte, trouve.start()))
    return tables


def constantes_js(texte: str) -> dict[str, tuple[float, int]]:
    return {
        nom: (float(valeur), _ligne(texte, trouve.start()))
        for trouve in _CONSTANTE_JS.finditer(texte)
        for nom, valeur in [trouve.groups()]
    }


# --- Modules : imports et commandes documentées -----------------------------------------------------------------------------


def _modules(fichiers: Sequence[str]) -> set[str]:
    """Modules et paquets du projet, en notation pointée : « src/a/b.py » donne « src », « src.a » et « src.a.b »."""
    modules: set[str] = set()
    for nom in fichiers:
        if nom.endswith(".py"):
            parties = nom[:-3].split("/")
            parties = parties[:-1] if parties[-1] == "__init__" else parties
            modules.update(".".join(parties[:i]) for i in range(1, len(parties) + 1))
    return modules


def imports_du_projet(racine: Path, fichiers: Sequence[str]) -> list[tuple[str, str, bool]]:
    """Imports qui visent un module du projet : lieu, module visé, trouvé ou non. Un import gardé par ``try`` n'est pas jugé.

    Un module est « du projet » si son premier nom est un dossier ou un fichier de la racine, ou un voisin du fichier qui importe.
    Une cible introuvable à cet endroit mais présente ailleurs dans le projet n'est pas accusée : la racine d'exécution peut différer."""
    connus, modules, constats = set(fichiers), _modules(fichiers), []
    paquets = {m.rsplit(".", 1)[0] for m in modules if "." in m}
    ailleurs = {".".join(m.split(".")[i:]) for m in modules for i in range(m.count(".") + 1)}
    initiaux: dict[str, str | None] = {}

    def fournit(paquet: str, nom: str) -> bool:
        dossier = paquet.replace(".", "/")
        if paquet not in initiaux:
            initiaux[paquet] = _lire(racine, f"{dossier}/__init__.py") if f"{dossier}/__init__.py" in connus else None
        source = initiaux[paquet]
        if f"{paquet}.{nom}" in ailleurs or (
            source is not None and re.search(rf"\b{re.escape(nom)}\b|import \*|__getattr__", source)
        ):
            return True
        return any((racine / dossier).glob(f"{nom}.*")) or (racine / dossier / nom).is_dir()

    for nom in (f for f in fichiers if f.endswith(".py")):
        try:
            arbre = ast.parse(_lire(racine, nom))
        except SyntaxError:
            continue
        gardes = {
            id(x)
            for essai in ast.walk(arbre)
            if isinstance(essai, ast.Try)
            for bloc in essai.body
            for x in ast.walk(bloc)
        }
        paquet = nom.split("/")[:-1]

        def locale(cible: str, paquet: list[str] = paquet) -> str:
            tete = cible.split(".")[0]
            return (
                cible
                if tete in modules
                else ".".join([*paquet, cible])
                if paquet and ".".join([*paquet, tete]) in modules
                else ""
            )

        for n in ast.walk(arbre):
            if id(n) in gardes or not isinstance(n, ast.Import | ast.ImportFrom):
                continue
            lieu = f"{nom}:{n.lineno}"
            if isinstance(n, ast.Import):
                constats += [(lieu, cible, cible in ailleurs) for cible in (locale(a.name) for a in n.names) if cible]
                continue
            if n.level:
                base = paquet[: len(paquet) - n.level + 1]
                cible = (
                    ".".join([*base, *([n.module] if n.module else [])]) if base and ".".join(base) in modules else ""
                )
            else:
                cible = locale(n.module or "")
            if cible and cible in paquets:
                constats += [(lieu, f"{cible}.{a.name}", fournit(cible, a.name)) for a in n.names if a.name != "*"]
            elif cible:
                constats.append((lieu, cible, cible in ailleurs))
    return constats


def commandes_documentees(
    racine: Path, fichiers: Sequence[str], documents: Sequence[str] = ("README.md", "CLAUDE.md")
) -> list[tuple[str, str, str]]:
    """Commandes ``python -m paquet.module`` promises par la documentation : lieu, module, et son défaut éventuel."""
    connus, modules, constats = set(fichiers), _modules(fichiers), []
    for document in documents:
        if not (racine / document).is_file():
            continue
        texte = _lire(racine, document)
        for trouve in _COMMANDE.finditer(texte):
            module = trouve.group(1).rstrip(".")
            if module.split(".")[0] not in modules:
                continue  # outil installé : pytest, pip, venv…
            chemin = module.replace(".", "/")
            source = _lire(racine, chemin + ".py") if chemin + ".py" in connus else None
            lance = chemin + "/__main__.py" in connus or (source is not None and "__main__" in source)
            defaut = (
                ""
                if lance
                else "ne lance rien : aucun point d'entrée"
                if module in modules
                else "désigne un module absent"
            )
            constats.append((f"{document}:{_ligne(texte, trouve.start())}", module, defaut))
    return sorted(set(constats))


def liens_des_pages(
    racine: Path, fichiers: Sequence[str], routes: Sequence[Route] = ()
) -> list[tuple[str, str, bool]]:
    """Renvois locaux des pages HTML (``href``, ``src``) : lieu, cible, présente ou non.

    Une cible écrite depuis la racine du site (« /x ») est cherchée sous la racine du projet, puis sous n'importe lequel de ses dossiers,
    puis parmi les routes servies : la racine du site n'est pas connue. Adresses externes, ancres et modèles ne sont pas jugés."""
    tous, constats = None, []
    for nom in (f for f in fichiers if f.endswith(".html")):
        texte = _lire(racine, nom)
        for trouve in _LIEN.finditer(texte):
            brut = trouve.group(2).strip()
            cible = unquote(re.split(r"[?#]", brut, maxsplit=1)[0])
            if _HORS_PROJET.search(brut) or not cible.strip("/."):
                continue
            if cible.startswith("/"):
                relatif = cible.lstrip("/")
                present = (racine / relatif).exists() or any(_couvre(r.chemin, cible) for r in routes)
                if not present:
                    tous = (
                        tous
                        if tous is not None
                        else {
                            p.relative_to(racine).as_posix() for p in racine.rglob("*") if not IGNORES & set(p.parts)
                        }
                    )
                    present = any(autre.endswith("/" + relatif.rstrip("/")) for autre in tous)
            else:
                present = (racine / posixpath.normpath(posixpath.join(posixpath.dirname(nom), cible))).exists()
            constats.append((f"{nom}:{_ligne(texte, trouve.start())}", cible, present))
    return constats


# --- Rapprochement -----------------------------------------------------------------------------------------------------------


def _couvre(modele: str, chemin: str) -> bool:
    """Une adresse en couvre-t-elle une autre ? « * » final : préfixe ; « {} » : un segment quelconque."""
    if modele.endswith("*") and chemin.endswith("*"):
        return modele[:-1].startswith(chemin[:-1]) or chemin[:-1].startswith(modele[:-1])
    if modele.endswith("*"):
        return chemin.startswith(modele[:-1])
    if chemin.endswith("*"):
        return modele.startswith(chemin[:-1])
    a, b = modele.strip("/").split("/"), chemin.strip("/").split("/")
    return len(a) == len(b) and all(x == y or "{}" in (x, y) for x, y in zip(a, b, strict=True))


def fichiers_du_projet(racine: Path, extensions: Iterable[str] = (".py", ".html", ".js", ".mjs", ".ts")) -> list[str]:
    """Fichiers suivis par Git sous ``racine`` ; à défaut (dossier hors dépôt ou ignoré), parcours du dossier sans ses caches."""
    voulues, racine = tuple(extensions), Path(racine)
    try:
        # Commande fixe, arguments en liste, aucun shell.
        commande = ["git", "-C", str(racine), "ls-files", "-z"]
        sortie = subprocess.run(commande, capture_output=True, check=True, timeout=30).stdout  # nosec B603 B607
        suivis = [nom for nom in sortie.decode("utf-8", "replace").split("\0") if nom.endswith(voulues)]
    except (OSError, subprocess.SubprocessError):
        suivis = []
    if not suivis:
        suivis = [
            p.relative_to(racine).as_posix()
            for p in racine.rglob("*")
            if p.suffix in voulues and p.is_file() and not IGNORES & set(p.relative_to(racine).parts)
        ]
    return sorted(
        nom
        for nom in suivis
        if not IGNORES & set(Path(nom).parts)
        and (racine / nom).is_file()
        and (racine / nom).stat().st_size <= TAILLE_MAX
    )


def _lire(racine: Path, nom: str) -> str:
    return (racine / nom).read_text(encoding="utf-8", errors="replace")


def decouvrir(racine: Path, fichiers: Sequence[str] | None = None) -> Profil:
    """Profil par défaut d'un projet : modules qui déclarent des routes, pages et scripts qui appellent. Les tests sont exclus."""
    serveurs, ecrans = [], []
    for nom in fichiers if fichiers is not None else fichiers_du_projet(racine):
        if re.search(r"(^|/)(tests?|essais)/|(^|/)test_[^/]*\.py$|\.min\.js$", nom):
            continue
        texte = _lire(racine, nom)
        if nom.endswith(".py"):
            try:
                if re.search(r"""["']/[\w/{}<>:.-]*["']""", texte) and routes_python(texte, nom):
                    serveurs.append(nom)
            except SyntaxError:
                continue
        if _FETCH.search(texte) or (not nom.endswith(".py") and aides_js(texte)):
            ecrans.append(nom)
    return Profil(tuple(serveurs), tuple(ecrans))


def auditer(racine: Path, profil: Profil | None = None) -> Audit:
    """Lit serveurs et écrans du profil, rapproche les sept axes et rend les écarts, bloquants d'abord.

    Sans serveur lisible, aucun appel n'est dit « non servi » ; sans écran, aucune route n'est dite « jamais appelée »."""
    racine = Path(racine)
    profil = profil or decouvrir(racine)
    routes: list[Route] = []
    lectures: dict[str, Lecture] = {}
    tables_s: dict[str, tuple[list[str], str]] = {}
    constantes_s: dict[str, tuple[float, str]] = {}
    for nom in profil.serveurs:
        source = _lire(racine, nom)
        routes += routes_python(source, nom)
        lectures |= lectures_python(source)
        tables_s |= {t: (cles, f"{nom}:{ligne}") for t, (cles, ligne) in tables_python(source).items()}
        constantes_s |= {c: (valeur, f"{nom}:{ligne}") for c, (valeur, ligne) in constantes_python(source).items()}
    appels: list[Appel] = []
    pages = {nom: _lire(racine, nom) for nom in profil.ecrans}
    communes = {nom: aide for texte in pages.values() for nom, aide in aides_js(texte).items()} | dict(
        profil.aides or {}
    )
    for nom, texte in pages.items():
        appels += appels_js(texte, nom, communes)
    ecarts: list[Ecart] = []
    tout = "\n".join(pages.values())

    for appel in appels:
        lieu = f"{appel.fichier}:{appel.ligne}"
        servies = [r for r in routes if _couvre(r.chemin, appel.chemin)]
        admises = [r for r in servies if r.methode in (appel.methode, "*")]
        if not routes:
            continue
        if not servies:
            ecarts.append(
                Ecart(
                    "ROUTES",
                    BLOQUANT,
                    lieu,
                    f"l'écran appelle {appel.methode} {appel.chemin}, que le serveur ne sert pas",
                    "servir cette adresse, ou corriger l'appel",
                )
            )
        elif not admises:
            ecarts.append(
                Ecart(
                    "METHODES",
                    BLOQUANT,
                    lieu,
                    f"l'écran appelle {appel.chemin} en {appel.methode}, le serveur n'admet que "
                    + ", ".join(sorted({r.methode for r in servies})),
                    "employer la méthode que la route admet",
                )
            )
        elif appel.champs is not None and len(admises) == 1:
            route = admises[0]
            lues = [lectures[n] for n in (route.action, route.garde) if n in lectures]
            if route.action in lectures and all(lecture.complet for lecture in lues):
                connus = frozenset().union(*(lecture.champs for lecture in lues)) | profil.champs_implicites
                if perdus := sorted(appel.champs - connus):
                    ecarts.append(
                        Ecart(
                            "CHAMPS",
                            BLOQUANT,
                            lieu,
                            f"{appel.methode} {appel.chemin} : l'écran envoie {', '.join(perdus)}, que "
                            f"l'action « {route.action} » ne lit pas",
                            "lire ce champ côté serveur, ou cesser de l'envoyer",
                        )
                    )
    for route in routes:
        lieu = f"{route.fichier}:{route.ligne}"
        relatif = route.chemin.rstrip("*").rsplit("/api/", 1)[-1].strip("/")
        if pages and not any(_couvre(route.chemin, a.chemin) for a in appels) and not (relatif and relatif in tout):
            ecarts.append(
                Ecart(
                    "ROUTES",
                    RESERVE,
                    lieu,
                    f"{route.methode} {route.chemin} n'est appelée par aucun écran",
                    "la relier à un écran, ou dire qui d'autre l'appelle",
                )
            )
        if route.methode in MUTANTES and route.chemin not in profil.publiques and route.garde in profil.gardes_libres:
            ecarts.append(
                Ecart(
                    "PERMISSIONS",
                    BLOQUANT,
                    lieu,
                    f"{route.methode} {route.chemin} modifie des données sans garde (« {route.garde} »)",
                    "la faire passer par une garde de session, ou la déclarer publique",
                )
            )
        elif route.methode in MUTANTES and route.chemin not in profil.publiques and not route.garde:
            ecarts.append(
                Ecart(
                    "PERMISSIONS",
                    RESERVE,
                    lieu,
                    f"{route.methode} {route.chemin} : aucune garde lisible dans la source",
                    "vérifier que l'accès est contrôlé, et nommer la garde",
                )
            )

    for nom, texte in pages.items():
        if nom.endswith(".py"):
            continue  # page écrite dans un module Python : seuls ses appels sont lus
        for table, (cles, ligne) in tables_js(texte).items():
            for table_s, (cles_s, lieu_s) in tables_s.items():
                communs = set(cles) & set(cles_s)
                if len(communs) < 2 or 2 * len(communs) < max(len(cles), len(cles_s)) or set(cles) == set(cles_s):
                    continue
                if absents := sorted(set(cles_s) - set(cles)):
                    ecarts.append(
                        Ecart(
                            "ENUMERATIONS",
                            BLOQUANT,
                            f"{nom}:{ligne}",
                            f"la table « {table} » de l'écran ignore {', '.join(absents)}, "
                            f"que le serveur admet ({table_s}, {lieu_s})",
                            "ajouter ces codes à l'écran, ou lire la table servie",
                        )
                    )
                if inconnus := sorted(set(cles) - set(cles_s)):
                    ecarts.append(
                        Ecart(
                            "ENUMERATIONS",
                            RESERVE,
                            f"{nom}:{ligne}",
                            f"la table « {table} » de l'écran porte {', '.join(inconnus)}, "
                            f"absent de {table_s} ({lieu_s})",
                            "vérifier que le serveur admet ces codes",
                        )
                    )
        normes = {re.sub(r"_", "", c).lower(): (c, valeur, lieu) for c, (valeur, lieu) in constantes_s.items()}
        for constante, (valeur, ligne) in constantes_js(texte).items():
            jumelle = normes.get(re.sub(r"_", "", constante).lower())
            if jumelle and float(jumelle[1]) != valeur:
                ecarts.append(
                    Ecart(
                        "CONSTANTES",
                        BLOQUANT,
                        f"{nom}:{ligne}",
                        f"« {constante} » vaut {valeur:g} à l'écran et {jumelle[1]:g} au serveur ({jumelle[2]})",
                        "ne garder qu'une valeur, servie par le serveur",
                    )
                )
    tous = fichiers_du_projet(racine)
    imports, commandes, liens = (
        imports_du_projet(racine, tous),
        commandes_documentees(racine, tous),
        liens_des_pages(racine, tous, routes),
    )
    ecarts += [
        Ecart(
            "MODULES",
            BLOQUANT,
            lieu,
            f"import de « {cible} », module absent du projet",
            "créer ce module, ou corriger l'import",
        )
        for lieu, cible, trouve in imports
        if not trouve
    ]
    ecarts += [
        Ecart(
            "MODULES",
            BLOQUANT,
            lieu,
            f"la commande « python -m {module} » {defaut}",
            "corriger la documentation, ou donner un point d'entrée",
        )
        for lieu, module, defaut in commandes
        if defaut
    ]
    ecarts += [
        Ecart(
            "LIENS",
            BLOQUANT,
            lieu,
            f"la page renvoie à « {cible} », fichier absent",
            "fournir ce fichier, ou corriger le renvoi",
        )
        for lieu, cible, present in liens
        if not present
    ]
    mesures = (
        ("routes", len(routes)),
        ("appels", len(appels)),
        ("imports", len(imports)),
        ("commandes", len(commandes)),
        ("liens", len(liens)),
    )
    ecarts = sorted(set(ecarts), key=lambda e: (e.gravite != BLOQUANT, AXES.index(e.axe), e.lieu, e.constat))
    corps = {
        "routes": [list(r) for r in routes],
        "appels": [
            [a.methode, a.chemin, sorted(a.champs) if a.champs is not None else None, a.fichier, a.ligne]
            for a in appels
        ],
        "ecarts": [list(e) for e in ecarts],
    }
    return Audit(
        tuple(routes),
        tuple(appels),
        tuple(ecarts),
        profil,
        hashlib.sha256(json.dumps(corps, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
        mesures,
    )


def resume(audit: Audit) -> dict[str, Any]:
    """Comptes par axe et par gravité, pour un rapport."""
    return {
        **dict(audit.mesures),
        "serveurs": list(audit.profil.serveurs),
        "ecrans": list(audit.profil.ecrans),
        "bloquants": {axe: sum(e.axe == axe for e in audit.bloquants) for axe in AXES},
        "reserves": {axe: sum(e.axe == axe and e.gravite == RESERVE for e in audit.ecarts) for axe in AXES},
        "empreinte": audit.empreinte,
    }


def main(arguments: Sequence[str]) -> int:
    """Audite le dossier donné (ou le dossier courant) ; code 1 s'il reste un écart bloquant."""
    sys.stdout.reconfigure(encoding="utf-8")
    audit = auditer(Path(arguments[0]) if arguments else Path.cwd())
    print(json.dumps(resume(audit), ensure_ascii=False, indent=2))
    for ecart in audit.ecarts:
        print(f"{ecart.gravite:8} {ecart.axe:13} {ecart.lieu} : {ecart.constat}. Exigence : {ecart.exigence}.")
    return int(bool(audit.bloquants))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
