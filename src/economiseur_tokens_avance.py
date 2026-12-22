"""Économiseur de tokens avancé (v1.35) : 4 leviers mesurables, 0 token LLM, aucune perte silencieuse.

1. **Compression sémantique multi-niveaux**, du moins cher au plus précis :
   - niveau 1, *squelette AST* d'un fichier : constantes courtes, signatures complètes (types, valeurs par défaut,
     décorateurs) et ancres `# L12-48` ; chaque corps devient `...` et ses contraintes restent visibles
     (`# lève ValueError si x < 0`, `# garde total >= 0`) ; `docs` y ajoute la première ligne des docstrings et
     les imports ;
   - niveau 2, *corps ciblés* : corps complet des symboles visés puis sites d'appel de leur rayon d'explosion
     (Sonde AST v1.30), tests à relancer, dépendances et anticorps (v1.33) ;
   - niveau 3, *lignes mutées* : contexte complet des seuls symboles qui contiennent les lignes modifiées
     (`git diff HEAD` ou plages fournies), lignes mutées marquées `>`, puis leur rayon d'explosion.
   **Intégrité factuelle** : les faits critiques (symboles, types, contraintes) de la source et du contexte servi
   sont extraits par le même extracteur AST puis comparés ; un fait que le squelette ne sait pas représenter est
   réinjecté tel quel, et toute coupe imposée par un budget explicite est signalée (`integrite.ok` à false).
2. **Cache persistant** dans l'index SQLite de la Sonde : la radiographie d'un fichier est indexée par le SHA-256
   de son contenu (fichier inchangé = 0 analyse refaite) ; un contexte composé est indexé par
   SHA-256(requête canonique + empreinte SHA-256 de tous les fichiers de code) : dépôt inchangé = resservi tel quel.
3. **Routage Modèle × Effort** : `routeur_finops_juge.classifier` (score structurel, effort, budget exact).
4. **Télémétrie FinOps** : journal JSONL et résumé JSON par session (tokens économisés, taux de compression,
   coût d'entrée évité) dans `$USINE_TELEMETRIE_CHEMIN`, sinon `telemetrie/` du projet ; le Cockpit Matinal y lit
   des tuiles prêtes à afficher (`cockpit.kpis` : triplets valeur, libellé, détail).

Le taux de compression compare le contexte servi à la lecture aveugle des mêmes fichiers (fichier visé, plus les
fichiers des appelants aux niveaux 2 et 3), avec la règle commune `estimer_tokens` (4 caractères par token). Le coût
évité applique le tarif d'entrée public du modèle recommandé (ou de `$USINE_MODELE_SESSION`), hors cache de prompt.

CLI : python -m src.economiseur_tokens_avance --cible src/x.py[::symbole] [--niveau 1|2|3] [--lignes 10-20,42]
                                             [--budget N] [--docs] [--json]    |    --resume
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from src.routeur_finops_juge import PLAFOND_TOKENS_DEFAUT, classifier, prix_entree
from src.sonde_ast_rayons_x import (
    RANG_CRITICITE,
    Sonde,
    estimer_tokens,
    sous_graphe_immunise,
)

VERSION = "1.35"
RACINE_PROJET = Path(__file__).resolve().parents[1]
VARIANTE = f"{VERSION}-py{sys.version_info[0]}.{sys.version_info[1]}"  # ast.unparse dépend de la version de Python
NATURES = ("symbole", "type", "contrainte")
MODULE = "<module>"
EXTENSIONS_PYTHON = (".py", ".pyi", ".pyw")
LONGUEUR_VALEUR = 80        # affectation plus longue : « NOM = ... » (le nom et le type restent)
LONGUEUR_CONDITION = 120    # condition d'un `raise` ou d'un `assert` reportée dans le squelette
LONGUEUR_DOC = 90
SEUIL_CORPS_LIGNES = 120    # symbole plus long : squelette (classe) ou fenêtres autour des lignes mutées
MARGE_SITE = 2              # lignes gardées de part et d'autre d'un site d'appel
MARGE_MUTATION = 3          # idem autour d'une ligne mutée hors symbole ou dans un symbole très long
MAX_SITES = 12
MAX_SYMBOLES_MUTES = 6      # au-delà, les symboles mutés sont servis sans leur rayon d'explosion
MAX_MANQUANTS = 20
BUDGET_MIN = 64
BUDGET_ANTICORPS = 300
RESERVE_NOTES = 48          # tokens réservés aux lignes « … omis »
PLAFOND_ABSOLU = PLAFOND_TOKENS_DEFAUT
MAX_CONTEXTES, MAX_FICHIERS = 2000, 5000
SCHEMA_RESUME = "usine-gnj/economie-tokens/1"
JOURS_GARDES, SESSIONS_GARDEES = 90, 50
_SESSION_PROCESSUS = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.getpid()}"
_COMPTEURS = ("appels", "tokens_naifs", "tokens_contexte", "tokens_economises", "succes_cache", "integrite_ko")
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_FONCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_BRANCHES = (ast.excepthandler,) + ((ast.match_case,) if hasattr(ast, "match_case") else ())
_RE_CONTRAINTE = re.compile(r"^\s*# ((?:lève|garde) .*\S)\s*$")
_RE_REINJECTE = re.compile(r"^# fait (symbole|type|contrainte) (\S+) : (.*)$")
_RE_PREFIXE = re.compile(r"^(\d+)[|>]")
_RE_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
_RE_PLAGE = re.compile(r"(\d+)(?:-(\d+))?")


# ------------------------------------------------------------------------------------ 1. faits critiques

@dataclass(frozen=True, order=True)
class Fait:
    """Fait critique rattaché à sa lignée d'origine : le symbole propriétaire, `<module>` au niveau du fichier."""
    nature: str   # symbole | type | contrainte
    lignee: str
    valeur: str   # forme canonique (ast.unparse), comparée telle quelle
    ligne: int = field(default=0, compare=False)

    def __str__(self) -> str:
        return f"{self.nature} {self.lignee} : {self.valeur}"


def normaliser(source: str) -> str:
    return source.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")


def _analyser(source: str):
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _court(texte: str, n: int) -> str:
    return texte if len(texte) <= n else texte[:n - 1] + "…"


def _debut(noeud) -> int:
    return min([noeud.lineno] + [d.lineno for d in getattr(noeud, "decorator_list", ())])


def _fin(noeud) -> int:
    return noeud.end_lineno or noeud.lineno


def _enfants(noeud):
    """Instructions directement contenues dans un bloc composé (if, try, with, for, while, match)."""
    for enfant in ast.iter_child_nodes(noeud):
        if isinstance(enfant, ast.stmt):
            yield enfant
        elif isinstance(enfant, _BRANCHES):
            yield from _enfants(enfant)


def _noms_cible(cible) -> list:
    if isinstance(cible, ast.Name):
        return [cible.id]
    if isinstance(cible, (ast.Tuple, ast.List)):
        return [nom for element in cible.elts for nom in _noms_cible(element)]
    return _noms_cible(cible.value) if isinstance(cible, ast.Starred) else []


def _noms_affectes(noeud) -> list:
    """Noms simples liés par une affectation (`A = B = 1`, `A, B = f()`, `A: int = 1`)."""
    cibles = noeud.targets if isinstance(noeud, ast.Assign) else [noeud.target]
    return [nom for cible in cibles for nom in _noms_cible(cible)]


def _valeur_courte(noeud) -> str | None:
    """Texte canonique d'une affectation assez courte pour être gardée telle quelle, sinon None."""
    if _fin(noeud) - noeud.lineno > 8:
        return None
    texte = ast.unparse(noeud)
    return texte if len(texte) <= LONGUEUR_VALEUR else None


def _exception(noeud: ast.Raise) -> str | None:
    """Nom de l'exception levée ; None pour un `raise` nu ou une variable (type inconnu statiquement)."""
    if noeud.exc is None:
        return None
    nom = ast.unparse(noeud.exc.func if isinstance(noeud.exc, ast.Call) else noeud.exc)
    return nom if nom.rsplit(".", 1)[-1][:1].isupper() else None


def _gardes(instructions, sans_assert: bool = False, franchir: bool = True) -> list:
    """[(texte, ligne)] des contraintes d'un corps, dans l'ordre du code : `lève X [si test]` (test du `if` qui
    porte directement le `raise`) et `garde test` pour un `assert`. `franchir=False` s'arrête aux définitions
    imbriquées (niveau module ou classe : chaque symbole porte ses propres contraintes)."""
    trouvees, pile = {}, [(instruction, None) for instruction in instructions]
    while pile:
        noeud, condition = pile.pop()
        texte = None
        if isinstance(noeud, ast.Raise):
            nom = _exception(noeud)
            if nom:
                texte = f"lève {nom}" + (f" si {_court(condition, LONGUEUR_CONDITION)}" if condition else "")
        elif isinstance(noeud, ast.Assert):
            if not sans_assert:
                texte = "garde " + _court(ast.unparse(noeud.test), LONGUEUR_CONDITION)
        elif isinstance(noeud, ast.If):
            test = ast.unparse(noeud.test) if any(isinstance(e, ast.Raise) for e in noeud.body) else None
            pile += [(e, test) for e in noeud.body] + [(e, None) for e in noeud.orelse]
        elif franchir or not isinstance(noeud, _DEFS):
            pile += [(e, None) for e in _enfants(noeud)]
        if texte:
            trouvees[texte] = min(trouvees.get(texte, noeud.lineno), noeud.lineno)
    return sorted(trouvees.items(), key=lambda paire: (paire[1], paire[0]))


def _faits_fonction(n, q: str):
    a = n.args
    positionnels = a.posonlyargs + a.args
    yield Fait("symbole", q, q, n.lineno)
    for arg in [*positionnels, *a.kwonlyargs, *(x for x in (a.vararg, a.kwarg) if x)]:
        if arg.annotation is not None:
            yield Fait("type", q, f"{arg.arg}: {ast.unparse(arg.annotation)}", n.lineno)
    if n.returns is not None:
        yield Fait("type", q, f"-> {ast.unparse(n.returns)}", n.lineno)
    defauts = [*zip(positionnels[len(positionnels) - len(a.defaults):], a.defaults), *zip(a.kwonlyargs, a.kw_defaults)]
    for arg, defaut in defauts:
        if defaut is not None:
            yield Fait("contrainte", q, f"{arg.arg}={ast.unparse(defaut)}", n.lineno)
    for decorateur in n.decorator_list:
        yield Fait("contrainte", q, "@" + ast.unparse(decorateur), decorateur.lineno)
    for texte, ligne in _gardes(n.body, n.name.startswith("test")):
        yield Fait("contrainte", q, texte, ligne)


def _faits_classe(n, q: str):
    yield Fait("symbole", q, q, n.lineno)
    for base in n.bases:
        yield Fait("type", q, f"base {ast.unparse(base)}", n.lineno)
    for mot_cle in n.keywords:
        yield Fait("contrainte", q, ast.unparse(mot_cle), n.lineno)
    for decorateur in n.decorator_list:
        yield Fait("contrainte", q, "@" + ast.unparse(decorateur), decorateur.lineno)
    for texte, ligne in _gardes(n.body, franchir=False):
        yield Fait("contrainte", q, texte, ligne)


def _faits_affectation(n, lignee: str, prefixe: str):
    noms = _noms_affectes(n)
    for nom in noms:
        yield Fait("symbole", lignee, prefixe + nom, n.lineno)
    if noms and isinstance(n, ast.AnnAssign):
        yield Fait("type", lignee, f"{prefixe}{noms[0]}: {ast.unparse(n.annotation)}", n.lineno)
    if noms and n.value is not None:
        texte = _valeur_courte(n)
        if texte is not None:
            yield Fait("contrainte", lignee, texte, n.lineno)


def _faits_arbre(arbre, prefixe: str = "") -> tuple:
    """(faits, portées) d'un module ; portée = [qualifié, genre, début décorateurs compris, ligne du def, fin]."""
    faits, portees = set(), []

    def bloc(noeuds, lignee: str, prefixe: str, dans_classe: bool) -> None:
        for n in noeuds:
            if isinstance(n, _DEFS):
                q, classe = prefixe + n.name, isinstance(n, ast.ClassDef)
                portees.append([q, "classe" if classe else "methode" if dans_classe else "fonction",
                                _debut(n), n.lineno, _fin(n)])
                faits.update(_faits_classe(n, q) if classe else _faits_fonction(n, q))
                if classe:
                    bloc(n.body, q, q + ".", True)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                faits.update(_faits_affectation(n, lignee, prefixe))
            else:
                bloc(list(_enfants(n)), lignee, prefixe, dans_classe)

    racine = prefixe.rstrip(".") or MODULE
    faits.update(Fait("contrainte", racine, texte, ligne) for texte, ligne in _gardes(arbre.body, franchir=False))
    bloc(arbre.body, racine, prefixe, bool(prefixe))
    return faits, portees


def _faits_texte(texte: str, prefixe: str = "") -> set:
    """Faits d'un contexte servi (squelette ou extrait) : AST, contraintes portées par les commentaires
    `# lève …` / `# garde …` et faits réinjectés. Un texte coupé est lu jusqu'à sa dernière instruction
    complète ; un extrait indenté (méthode) est lu sous une enveloppe neutre."""
    lignes, arbre = texte.split("\n"), None
    if next((ligne for ligne in lignes if ligne.strip()), "")[:1] in (" ", "\t"):
        lignes.insert(0, "if True:")  # extrait indenté (méthode) : enveloppe neutre, plus sûre qu'un dedent
    for _ in range(24):
        arbre = _analyser("\n".join(lignes))
        if arbre is not None or not lignes:
            break
        lignes.pop()
    if arbre is None:
        return set()
    faits, portees = _faits_arbre(arbre, prefixe)
    racine = prefixe.rstrip(".") or MODULE
    for numero, ligne in enumerate(lignes, 1):
        contrainte, reinjecte = _RE_CONTRAINTE.match(ligne), _RE_REINJECTE.match(ligne)
        if contrainte:
            hotes = [(fin - ligne_def, q) for q, _, _, ligne_def, fin in portees if ligne_def <= numero <= fin]
            faits.add(Fait("contrainte", min(hotes)[1] if hotes else racine, contrainte.group(1), numero))
        elif reinjecte:
            faits.add(Fait(*reinjecte.groups(), numero))
    return faits


def _rapport(attendus: set, obtenus: set, perimetre: str) -> dict:
    manquants = sorted(attendus - obtenus)
    natures = {n: [sum(f.nature == n for f in attendus) - sum(f.nature == n for f in manquants),
                   sum(f.nature == n for f in attendus)] for n in NATURES}
    return {"ok": not manquants, "perimetre": perimetre, "total": len(attendus),
            "preserves": len(attendus) - len(manquants),
            "taux_pct": round(100 * (1 - len(manquants) / len(attendus)), 2) if attendus else 100.0,
            "par_nature": natures, "manquants": [str(f) for f in manquants[:MAX_MANQUANTS]],
            "lignees_manquantes": sorted({f.lignee for f in manquants})[:MAX_MANQUANTS]}


def _rapport_lignes(total: int, manquantes: list, perimetre: str) -> dict:
    return {"ok": not manquantes, "perimetre": perimetre, "total": total, "preserves": total - len(manquantes),
            "taux_pct": round(100 * (1 - len(manquantes) / total), 2) if total else 100.0, "par_nature": {},
            "manquants": [f"ligne {n}" for n in manquantes[:MAX_MANQUANTS]], "lignees_manquantes": []}


def _fusionner_rapports(rapports: list) -> dict:
    total, preserves = sum(r["total"] for r in rapports), sum(r["preserves"] for r in rapports)
    natures: dict = {}
    for r in rapports:
        for nature, (gardes, attendus) in r["par_nature"].items():
            cumul = natures.setdefault(nature, [0, 0])
            cumul[0], cumul[1] = cumul[0] + gardes, cumul[1] + attendus
    return {"ok": all(r["ok"] for r in rapports),
            "perimetre": "+".join(dict.fromkeys(r["perimetre"] for r in rapports)) or "aucun",
            "total": total, "preserves": preserves,
            "taux_pct": round(100 * preserves / total, 2) if total else 100.0, "par_nature": natures,
            "manquants": [m for r in rapports for m in r["manquants"]][:MAX_MANQUANTS],
            "lignees_manquantes": sorted({x for r in rapports
                                          for x in r.get("lignees_manquantes", ())})[:MAX_MANQUANTS]}


def extraire_faits(source: str, prefixe: str = "") -> set | None:
    """Faits critiques (symboles, types, contraintes) d'une source Python ; None si elle n'est pas analysable."""
    arbre = _analyser(normaliser(source))
    return None if arbre is None else _faits_arbre(arbre, prefixe)[0]


def verifier_integrite(source: str, compresse: str, perimetre: str = "fichier") -> dict:
    """Compare les faits critiques de `source` à ceux du contexte `compresse` : `ok` exige 0 fait manquant."""
    attendus = extraire_faits(source)
    if attendus is None:
        return {"ok": False, "perimetre": perimetre, "total": 0, "preserves": 0, "taux_pct": 0.0,
                "par_nature": {}, "manquants": ["source non analysable"], "lignees_manquantes": []}
    return _rapport(attendus, _faits_texte(compresse), perimetre)


# ------------------------------------------------------------------------------------ 2. niveau 1 : squelette

def _premiere_ligne(noeud) -> str:
    return " ".join((ast.get_docstring(noeud, clean=False) or "").strip().split("\n")[0].split())


def _generiques(noeud) -> str:
    parametres = getattr(noeud, "type_params", None)
    return f"[{', '.join(ast.unparse(p) for p in parametres)}]" if parametres else ""


def _imports(arbre) -> list:
    """Imports du module, y compris sous if/try : `import a, b` regroupés, un `from x import …` par ligne."""
    simples, depuis, pile = [], [], list(reversed(arbre.body))
    while pile:
        n = pile.pop()
        if isinstance(n, ast.Import):
            simples += [ast.unparse(alias) for alias in n.names]
        elif isinstance(n, ast.ImportFrom):
            if n.module != "__future__":
                depuis.append(ast.unparse(n))
        elif not isinstance(n, _DEFS):
            pile += reversed(list(_enfants(n)))
    simples = list(dict.fromkeys(simples))
    return ([f"import {', '.join(simples)}"] if simples else []) + list(dict.fromkeys(depuis))


class _Squelette:
    """Rendu du niveau 1 : Python valide, une ligne par symbole dès que rien ne l'empêche. `complet` ajoute la
    première ligne des docstrings et les imports ; `decalage` recale les ancres d'un extrait dans son fichier."""

    def __init__(self, complet: bool, decalage: int = 0):
        self.complet, self.decalage = complet, decalage

    def _suffixe(self, n) -> str:
        debut, fin = _debut(n) + self.decalage, _fin(n) + self.decalage
        doc = _premiere_ligne(n) if self.complet and isinstance(n, _DEFS) else ""
        return f"# L{debut}" + (f"-{fin}" if fin > debut else "") + (f" · {_court(doc, LONGUEUR_DOC)}" if doc else "")

    def module(self, arbre) -> list:
        lignes = []
        if self.complet:
            doc = _premiere_ligne(arbre)
            lignes += ([f"# {_court(doc, LONGUEUR_DOC)}"] if doc else []) + _imports(arbre)
        lignes += [f"# {texte}" for texte, _ in _gardes(arbre.body, franchir=False)]
        return lignes + self.bloc(arbre.body, "", False)

    def bloc(self, noeuds, retrait: str, conditionnel: bool) -> list:
        lignes = []
        for n in noeuds:
            if isinstance(n, _FONCTIONS):
                lignes += self.fonction(n, retrait)
            elif isinstance(n, ast.ClassDef):
                lignes += self.classe(n, retrait)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                lignes += self.affectation(n, retrait, conditionnel)
            else:  # if, try, with… : les définitions et affectations qu'ils contiennent remontent à plat
                lignes += self.bloc(list(_enfants(n)), retrait, True)
        return lignes

    def fonction(self, n, retrait: str) -> list:
        mot = "async def" if isinstance(n, ast.AsyncFunctionDef) else "def"
        retour = f" -> {ast.unparse(n.returns)}" if n.returns is not None else ""
        entete = f"{retrait}{mot} {n.name}{_generiques(n)}({ast.unparse(n.args)}){retour}:"
        gardes = [f"{retrait}    # {texte}" for texte, _ in _gardes(n.body, n.name.startswith("test"))]
        tete = [f"{retrait}@{ast.unparse(d)}" for d in n.decorator_list]
        if not gardes:
            return tete + [f"{entete} ...  {self._suffixe(n)}"]
        return tete + [f"{entete}  {self._suffixe(n)}"] + gardes + [f"{retrait}    ..."]

    def classe(self, n, retrait: str) -> list:
        heritage = ", ".join(ast.unparse(x) for x in [*n.bases, *n.keywords])
        entete = f"{retrait}class {n.name}{_generiques(n)}" + (f"({heritage})" if heritage else "") + ":"
        interieur = retrait + "    "
        gardes = [f"{interieur}# {texte}" for texte, _ in _gardes(n.body, franchir=False)]
        membres = self.bloc(n.body, interieur, False)
        tete = [f"{retrait}@{ast.unparse(d)}" for d in n.decorator_list]
        if not gardes and not membres:
            return tete + [f"{entete} ...  {self._suffixe(n)}"]
        return tete + [f"{entete}  {self._suffixe(n)}"] + gardes + (membres or [f"{interieur}..."])

    def affectation(self, n, retrait: str, conditionnel: bool) -> list:
        if not _noms_affectes(n):
            return []
        texte = _valeur_courte(n)
        if texte is not None:
            return [f"{retrait}{texte}" + ("  # conditionnel" if conditionnel else "")]
        if isinstance(n, ast.AnnAssign):
            cibles = f"{ast.unparse(n.target)}: {ast.unparse(n.annotation)}"
        else:
            cibles = " = ".join(ast.unparse(c) for c in n.targets)
        return [f"{retrait}{cibles} = ...  {self._suffixe(n)}"]


def _rendre(arbre, faits: set, complet: bool, decalage: int = 0) -> tuple:
    """(texte, rapport d'intégrité) d'un squelette ; un fait qu'il ne porte pas est réinjecté en commentaire."""
    texte = "\n".join(_Squelette(complet, decalage).module(arbre))
    manquants = sorted(faits - _faits_texte(texte))
    if not manquants:
        return texte, _rapport(faits, faits, "fichier")
    texte += "\n# faits réinjectés (non représentables dans le squelette)\n"
    texte += "\n".join(f"# fait {f}" for f in manquants)
    return texte, _rapport(faits, _faits_texte(texte), "fichier")


def squelette(source: str, complet: bool = True, decalage: int = 0) -> str | None:
    """Niveau 1 : squelette Python valide de `source`, intégrité vérifiée ; None si elle n'est pas analysable."""
    arbre = _analyser(normaliser(source))
    return None if arbre is None else _rendre(arbre, _faits_arbre(arbre)[0], complet, decalage)[0]


def radiographier(source: str) -> dict:
    """Radiographie d'un fichier Python : squelettes `noyau` et `complet` vérifiés, table des symboles, tailles.
    Fonction pure de la source : c'est elle que le cache indexe par SHA-256."""
    source = normaliser(source)
    radio = {"analysable": False, "tokens_source": estimer_tokens(source),
             "lignes": source.count("\n") + (0 if source.endswith("\n") or not source else 1)}
    arbre = _analyser(source)
    if arbre is None:
        return radio
    faits, portees = _faits_arbre(arbre)
    for nom, complet in (("noyau", False), ("complet", True)):
        texte, integrite = _rendre(arbre, faits, complet)
        radio[nom] = {"texte": texte, "integrite": integrite}
    return {**radio, "analysable": True, "symboles": portees}


# ------------------------------------------------------------------------------------ 3. lignes et blocs

def _fusionner(plages) -> list:
    fusion: list = []
    for a, b in sorted(plages):
        if fusion and a <= fusion[-1][1] + 1:
            fusion[-1][1] = max(fusion[-1][1], b)
        else:
            fusion.append([a, b])
    return fusion


def analyser_plages(lignes: str) -> list:
    """« 12 », « 10-20 » ou « 10-20,42 » -> plages [début, fin] fusionnées ; ValueError sinon."""
    plages = []
    for morceau in filter(None, re.split(r"[,;\s]+", lignes.strip())):
        m = _RE_PLAGE.fullmatch(morceau)
        a, b = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (0, 0)
        if a < 1 or b < a:
            raise ValueError(f"plage de lignes invalide : {morceau!r} (attendu 12, 10-20 ou 10-20,42)")
        plages.append([a, b])
    return _fusionner(plages)


def lignes_mutees(racine, chemin: str, nb_lignes: int) -> list:
    """Plages des lignes ajoutées ou modifiées de `chemin` par rapport à HEAD (arbre de travail et index) ;
    fichier non suivi : toutes ses lignes ; hors dépôt Git, Git absent ou fichier inchangé : liste vide."""
    def git(*arguments) -> str | None:
        try:
            r = subprocess.run(["git", "--no-optional-locks", "-C", str(racine), *arguments, "--", chemin],
                               capture_output=True, check=False, text=True, encoding="utf-8", errors="replace",
                               timeout=15)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout if r.returncode == 0 else None

    plages = []
    for m in _RE_HUNK.finditer(git("diff", "--no-color", "--no-ext-diff", "-U0", "HEAD") or ""):
        debut, nombre = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
        plages.append([debut, debut + nombre - 1] if nombre else [max(debut, 1), debut + 1])  # suppression pure
    if not plages and (git("status", "--porcelain") or "").startswith("??"):
        plages = [[1, nb_lignes]]
    return _fusionner(plages)


def _extrait(lignes: list, debut: int, fin: int, interet=frozenset()) -> list:
    """Lignes [début, fin] préfixées par leur numéro ; `>` marque une ligne d'intérêt (mutée, site d'appel)."""
    return [f"{n}{'>' if n in interet else '|'}{lignes[n - 1]}"
            for n in range(max(1, debut), min(fin, len(lignes)) + 1)]


def _fenetres(lignes: list, plages, interet) -> list:
    sortie: list = []
    for rang, (a, b) in enumerate(_fusionner(plages)):
        sortie += (["⋮"] if rang else []) + _extrait(lignes, a, b, interet)
    return sortie


@dataclass
class _Bloc:
    lignes: list
    obligatoire: bool = False
    verif: tuple | None = None   # contrôle d'intégrité rejoué sur les lignes réellement servies
    riche: list | None = None    # variante plus complète, servie si le budget le permet
    prioritaire: bool = False    # optionnel, mais compté dans le budget quand il n'est pas imposé


def _cout(lignes) -> int:
    return sum(estimer_tokens(ligne) + 1 for ligne in lignes)


def _assembler(blocs: list, budget: int) -> tuple:
    """(texte, [(bloc obligatoire, lignes servies)], notes). L'indispensable passe d'abord, puis les variantes
    riches demandées, les blocs prioritaires et enfin les blocs optionnels, tant que le budget tient ; rien n'est
    omis sans une ligne qui le dit."""
    disponible = budget - RESERVE_NOTES
    restant = disponible - sum(_cout(b.lignes) for b in blocs if b.obligatoire)
    riches, admis = set(), set()
    for rang, b in enumerate(blocs):
        if b.obligatoire and b.riche is not None and _cout(b.riche) - _cout(b.lignes) <= restant:
            restant -= _cout(b.riche) - _cout(b.lignes)
            riches.add(rang)
    for prioritaire in (True, False):
        for rang, b in enumerate(blocs):
            if not b.obligatoire and b.prioritaire == prioritaire and _cout(b.lignes) <= restant:
                restant -= _cout(b.lignes)
                admis.add(rang)
    lignes, servis, utilise, coupees = [], [], 0, 0
    for rang, b in enumerate(blocs):
        if not b.obligatoire:
            if rang in admis:
                utilise += _cout(b.lignes)
                lignes += b.lignes
            continue
        gardees = b.riche if rang in riches else b.lignes
        if utilise + _cout(gardees) > disponible:  # budget imposé plus petit que l'indispensable : coupe signalée
            gardees, cumul = [], utilise
            for ligne in () if coupees else b.lignes:
                cumul += estimer_tokens(ligne) + 1
                if cumul > disponible:
                    break
                gardees.append(ligne)
            coupees += len(b.lignes) - len(gardees)
        utilise += _cout(gardees)
        lignes += gardees
        servis.append((b, gardees))
    omis = sum(1 for rang, b in enumerate(blocs) if not b.obligatoire and rang not in admis)
    notes = []
    if coupees:
        notes.append(f"… {coupees} ligne(s) indispensable(s) omise(s), budget {budget} tokens : "
                     "cibler un symbole (chemin::nom) ou des lignes")
    if omis:
        notes.append(f"… {omis} bloc(s) optionnel(s) omis, budget {budget} tokens")
    return "\n".join(lignes + notes), servis, notes


def _economie(naifs: int, tokens: int) -> dict:
    return {"tokens_naifs": naifs, "tokens_economises": naifs - tokens if naifs else 0,
            "taux_compression_pct": round(100 * (1 - tokens / naifs), 1) if naifs else 0.0}


def _decision_compacte(d) -> dict:
    """Décision du Routeur sans ses mesures détaillées (elles restent dans `rayons_x` et la CLI du routeur)."""
    return {"palier": d.palier, "modele": d.modele, "effort": d.effort, "effort_api": d.effort_api, "score": d.score,
            "score_structurel": d.score_structurel, "budget_exact": d.budget_exact,
            "motifs": [r for r in [*d.raisons, *d.signaux] if "->" in r or "introuvable" in r]}


# ------------------------------------------------------------------------------------ 4. cache persistant

def cle_requete(requete: dict, empreinte: str) -> str:
    """SHA-256 déterministe de la requête canonique (JSON trié) et de l'empreinte SHA-256 des fichiers."""
    canon = json.dumps(requete, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(f"{VARIANTE}\n{canon}\n{empreinte}".encode()).hexdigest()


class CacheContextes:
    """Deux tables dans l'index SQLite de la Sonde : `eco_fichiers` (radiographie par SHA-256 de contenu) et
    `eco_contextes` (contexte composé par clé de requête). C'est un cache : une erreur SQLite le neutralise sans
    casser l'appel, et l'index peut être supprimé à tout moment."""

    def __init__(self, cx: sqlite3.Connection):
        self.cx = cx
        self.stats = {"fichiers_hit": 0, "fichiers_miss": 0, "contextes_hit": 0, "contextes_miss": 0}
        self._executer("CREATE TABLE IF NOT EXISTS eco_fichiers(sha256 TEXT, variante TEXT, charge TEXT, cree REAL, "
                       "PRIMARY KEY(sha256, variante))")
        self._executer("CREATE TABLE IF NOT EXISTS eco_contextes(cle TEXT PRIMARY KEY, outil TEXT, cible TEXT, "
                       "charge TEXT, cree REAL, lu REAL, lectures INTEGER)")

    def _executer(self, sql: str, params=()) -> list | None:
        try:
            with self.cx:
                return self.cx.execute(sql, params).fetchall()
        except sqlite3.Error:
            return None

    def _lire(self, sql: str, params: tuple, famille: str) -> dict | None:
        lignes = self._executer(sql, params)
        try:
            charge = json.loads(lignes[0][0]) if lignes else None
        except (ValueError, TypeError):
            charge = None
        self.stats[f"{famille}_{'miss' if charge is None else 'hit'}"] += 1
        return charge

    def empreinte_code(self) -> str:
        """SHA-256 de tous les couples (chemin, SHA-256) des fichiers de code indexés : l'état exact du dépôt."""
        h = hashlib.sha256()
        lignes = self._executer("SELECT chemin, sha256 FROM fichiers WHERE origine='code' ORDER BY chemin")
        for chemin, sha in lignes or ():
            h.update(f"{chemin}\0{sha}\n".encode())
        return h.hexdigest()

    def lire_fichier(self, sha: str) -> dict | None:
        return self._lire("SELECT charge FROM eco_fichiers WHERE sha256=? AND variante=?", (sha, VARIANTE), "fichiers")

    def ecrire_fichier(self, sha: str, charge: dict) -> None:
        self._executer("INSERT OR REPLACE INTO eco_fichiers VALUES(?,?,?,?)",
                       (sha, VARIANTE, json.dumps(charge, ensure_ascii=False, separators=(",", ":")), time.time()))

    def lire_contexte(self, cle: str) -> dict | None:
        charge = self._lire("SELECT charge FROM eco_contextes WHERE cle=?", (cle,), "contextes")
        if charge is not None:
            self._executer("UPDATE eco_contextes SET lu=?, lectures=lectures+1 WHERE cle=?", (time.time(), cle))
        return charge

    def ecrire_contexte(self, cle: str, requete: dict, charge: dict) -> None:
        maintenant = time.time()
        self._executer("INSERT OR REPLACE INTO eco_contextes VALUES(?,?,?,?,?,?,0)",
                       (cle, requete["outil"], requete["cible"],
                        json.dumps(charge, ensure_ascii=False, separators=(",", ":")), maintenant, maintenant))
        for table, colonne, maxi in (("eco_contextes", "lu", MAX_CONTEXTES), ("eco_fichiers", "cree", MAX_FICHIERS)):
            compte = self._executer(f"SELECT COUNT(*) FROM {table}")
            if compte and compte[0][0] > maxi * 1.2:  # purge des moins récemment servis
                self._executer(f"DELETE FROM {table} WHERE rowid NOT IN "
                               f"(SELECT rowid FROM {table} ORDER BY {colonne} DESC LIMIT {maxi})")


# ------------------------------------------------------------------------------------ 5. télémétrie FinOps

def dossier_telemetrie() -> Path:
    return Path(os.environ.get("USINE_TELEMETRIE_CHEMIN") or RACINE_PROJET / "telemetrie")


def _agregat() -> dict:
    return {**dict.fromkeys(_COMPTEURS, 0), "cout_evite_usd": 0.0}


def _ajouter(agregat: dict, e: dict) -> None:
    agregat["appels"] += 1
    for compteur in ("tokens_naifs", "tokens_contexte", "tokens_economises"):
        agregat[compteur] += int(e.get(compteur) or 0)
    agregat["succes_cache"] += bool(e.get("cache"))
    agregat["integrite_ko"] += e.get("integrite_ok") is False
    agregat["cout_evite_usd"] = round(agregat["cout_evite_usd"] + float(e.get("cout_evite_usd") or 0), 6)


def _ratios(agregat: dict) -> dict:
    naifs, appels = agregat["tokens_naifs"], agregat["appels"]
    return {**agregat, "taux_compression_pct": round(100 * agregat["tokens_economises"] / naifs, 1) if naifs else 0.0,
            "taux_cache_pct": round(100 * agregat["succes_cache"] / appels, 1) if appels else 0.0}


def _resume_vide() -> dict:
    return {"schema": SCHEMA_RESUME, "version": VERSION, "maj": "", "journal_octets": 0, "cumul": _agregat(),
            "jours": {}, "sessions": {}, "outils": {}}


def _replier(resume: dict, e: dict) -> None:
    session = resume["sessions"].setdefault(str(e.get("session") or "inconnue"),
                                            {**_agregat(), "debut": e.get("horodatage", "")})
    outil = str(e.get("outil") or "inconnu") + (f":N{e['niveau']}" if e.get("niveau") else "")
    jour = resume["jours"].setdefault(str(e.get("jour") or "inconnu"), _agregat())
    for agregat in (resume["cumul"], jour, session, resume["outils"].setdefault(outil, _agregat())):
        _ajouter(agregat, e)
    session["fin"] = e.get("horodatage", "")


def _nombre(valeur, decimales: int = 0) -> str:
    """Nombre à la française : espace fine insécable pour les milliers, virgule décimale."""
    return f"{valeur:,.{decimales}f}".replace(",", "\u202f").replace(".", ",")


def _cockpit(r: dict) -> dict:
    """Tuiles prêtes à afficher par le Cockpit Matinal : triplets [valeur, libellé, détail]."""
    jour, cumul = r["aujourd_hui"], r["cumul"]
    alertes = cumul["integrite_ko"]
    return {"titre": "Économie de tokens", "kpis": [
        [_nombre(jour["tokens_economises"]), "Tokens économisés aujourd'hui",
         f"{jour['appels']} appel(s) · {_nombre(jour['taux_compression_pct'], 1)} % de compression"],
        [f"{_nombre(jour['cout_evite_usd'], 4)} $", "Coût d'entrée évité aujourd'hui",
         f"cumul {_nombre(cumul['cout_evite_usd'], 2)} $ · {_nombre(cumul['tokens_economises'])} tokens"],
        [f"{_nombre(jour['taux_cache_pct'], 1)} %", "Contextes resservis du cache",
         f"{jour['succes_cache']} sur {jour['appels']} appel(s), 0 token recalculé"],
        ["100 %" if not alertes else f"{alertes} alerte(s)", "Intégrité factuelle",
         "symboles, types et contraintes préservés" if not alertes else "contextes coupés par un budget explicite"],
    ]}


def _finaliser(resume: dict, session: str) -> None:
    aujourd_hui = time.strftime("%Y-%m-%d")
    resume["jours"] = dict(sorted(resume["jours"].items())[-JOURS_GARDES:])
    resume["sessions"] = dict(sorted(resume["sessions"].items(),
                                     key=lambda paire: str(paire[1].get("fin", "")))[-SESSIONS_GARDEES:])
    for groupe in (resume["jours"], resume["sessions"], resume["outils"]):
        for cle, agregat in groupe.items():
            groupe[cle] = _ratios(agregat)
    resume.update(version=VERSION, maj=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  cumul=_ratios(resume["cumul"]))
    resume["aujourd_hui"] = {"date": aujourd_hui, **resume["jours"].get(aujourd_hui, _ratios(_agregat()))}
    resume["session_courante"] = {"id": session, **resume["sessions"].get(session, _ratios(_agregat()))}
    resume["cockpit"] = _cockpit(resume)


class Telemetrie:
    """Journal JSONL (source de vérité, ajout seul) et résumé JSON agrégé par session, par jour et par outil.
    Aucun code source n'y est écrit : seulement des chemins de cibles, des compteurs et des durées."""

    def __init__(self, dossier=None, session: str | None = None):
        self.dossier = Path(dossier) if dossier else dossier_telemetrie()
        self.session = session or os.environ.get("USINE_SESSION_ID") or _SESSION_PROCESSUS
        self.journal = self.dossier / "economie_tokens.jsonl"
        self.chemin_resume = self.dossier / "economie_tokens_resume.json"

    def enregistrer(self, evenement: dict) -> dict:
        """Ajoute l'événement au journal (horodaté, rattaché à la session) puis met le résumé à jour."""
        evenement = {"horodatage": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "jour": time.strftime("%Y-%m-%d"), "session": self.session, **evenement}
        self.dossier.mkdir(parents=True, exist_ok=True)
        with open(self.journal, "a", encoding="utf-8", newline="\n") as flux:
            flux.write(json.dumps(evenement, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.resumer()
        return evenement

    def resumer(self) -> dict:
        """Replie dans le résumé les lignes du journal pas encore agrégées (reprise à l'octet près, écriture
        atomique) ; un résumé absent, illisible ou en avance sur le journal est reconstruit depuis le début."""
        resume = self._charger()
        try:
            with open(self.journal, "rb") as flux:
                if flux.seek(0, os.SEEK_END) < resume["journal_octets"]:
                    resume = _resume_vide()
                flux.seek(resume["journal_octets"])
                bloc = flux.read()
        except OSError:
            resume, bloc = _resume_vide(), b""
        complet = bloc[:bloc.rfind(b"\n") + 1]
        for ligne in complet.splitlines():
            try:
                _replier(resume, json.loads(ligne))
            except (ValueError, TypeError, AttributeError, KeyError):
                continue
        resume["journal_octets"] += len(complet)
        _finaliser(resume, self.session)
        self._ecrire(resume)
        return resume

    def _charger(self) -> dict:
        try:
            resume = json.loads(self.chemin_resume.read_text(encoding="utf-8"))
            if (resume["schema"] == SCHEMA_RESUME and isinstance(resume["journal_octets"], int)
                    and all(isinstance(resume[c], dict) for c in ("cumul", "jours", "sessions", "outils"))
                    and all(c in resume["cumul"] for c in (*_COMPTEURS, "cout_evite_usd"))):
                return resume
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return _resume_vide()

    def _ecrire(self, resume: dict) -> None:
        self.dossier.mkdir(parents=True, exist_ok=True)
        provisoire = self.chemin_resume.with_name(f"{self.chemin_resume.name}.{os.getpid()}.tmp")
        provisoire.write_text(json.dumps(resume, ensure_ascii=False, indent=2), encoding="utf-8")
        for essai in range(5):
            try:
                os.replace(provisoire, self.chemin_resume)
                return
            except PermissionError:  # Windows : un lecteur (le Cockpit) tient le fichier au même instant
                time.sleep(0.02 * (essai + 1))
        provisoire.unlink(missing_ok=True)  # résumé inchangé : le prochain appel repliera les mêmes lignes


def _tarif(decision: dict) -> tuple:
    """(modèle tarifé, USD par million de tokens d'entrée) : `$USINE_MODELE_SESSION` s'il est connu, sinon le
    modèle recommandé par le Routeur (0 $ pour le palier local)."""
    session = os.environ.get("USINE_MODELE_SESSION", "")
    if prix_entree(session) > 0:
        return session, prix_entree(session)
    return decision["modele"], prix_entree(decision["palier"])


# ------------------------------------------------------------------------------------ 6. moteur

class Economiseur:
    """Contextes chirurgicaux d'un dépôt indexé par la Sonde : niveaux 1 à 3, cache, intégrité, télémétrie.
    `filtre` (masquage des secrets) s'applique au texte servi, après le contrôle d'intégrité."""

    def __init__(self, sonde: Sonde, telemetrie: Telemetrie | None = None, filtre=None, dossier_anticorps=None):
        self.sonde, self.telemetrie, self.filtre = sonde, telemetrie, filtre
        self.dossier_anticorps = dossier_anticorps
        self.cache = CacheContextes(sonde.cx)
        self._fichiers: dict = {}
        self._radios: dict = {}
        self._faits: dict = {}

    # ---------------------------------------------------------------------------------------- lecture

    def _indexe(self, chemin: str) -> bool:
        return bool(self.sonde.cx.execute("SELECT 1 FROM fichiers WHERE origine='code' AND chemin=?",
                                          (chemin,)).fetchone())

    def _charger(self, chemin: str) -> tuple:
        """(SHA-256, texte, lignes) d'un fichier indexé, lu une seule fois par appel."""
        if chemin not in self._fichiers:
            try:
                donnees = (self.sonde.racine / chemin).read_bytes()
            except OSError:
                donnees = b""
            texte = normaliser(donnees.decode("utf-8", errors="replace"))
            lignes = texte.split("\n")
            if texte.endswith("\n"):
                lignes.pop()
            self._fichiers[chemin] = (hashlib.sha256(donnees).hexdigest(), texte, lignes)
        return self._fichiers[chemin]

    def radiographie(self, chemin: str) -> dict:
        """Radiographie du fichier, resservie du cache tant que le SHA-256 de son contenu ne change pas."""
        if chemin not in self._radios:
            sha, texte, _ = self._charger(chemin)
            radio = self.cache.lire_fichier(sha)
            if radio is None:
                radio = radiographier(texte)
                self.cache.ecrire_fichier(sha, radio)
            self._radios[chemin] = radio
        return self._radios[chemin]

    def _symboles_fichier(self, chemin: str) -> list:
        return self.sonde._symboles("chemin=? AND type NOT IN ('type', 'index')", (chemin,), "ORDER BY debut")

    def _python(self, chemin: str) -> bool:
        """Vrai pour un fichier Python analysable : le seul cas où squelette et faits AST s'appliquent."""
        return chemin.endswith(EXTENSIONS_PYTHON) and self.radiographie(chemin)["analysable"]

    def _table(self, chemin: str) -> list:
        """Portées [qualifié, genre, début, ligne du def, fin] : AST du fichier, à défaut index de la Sonde."""
        if self._python(chemin):
            return self.radiographie(chemin)["symboles"]
        return [[s["nom"], s["type"], s["debut"], s["debut"], s["fin"] or s["debut"]]
                for s in self._symboles_fichier(chemin)]

    def _coherent(self) -> bool:
        """Vrai si chaque fichier lu a encore le SHA-256 de l'index : seul un calcul cohérent est mis en cache."""
        connus = dict(self.sonde.cx.execute("SELECT chemin, sha256 FROM fichiers WHERE origine='code'"))
        return all(connus.get(chemin) == sha for chemin, (sha, _, _) in self._fichiers.items())

    def _empreinte_anticorps(self) -> str:
        try:
            from src.systeme_immunitaire import NOM_JSON, dossier_defaut
            dossier = Path(self.dossier_anticorps) if self.dossier_anticorps else dossier_defaut()
            return hashlib.sha256((dossier / NOM_JSON).read_bytes()).hexdigest()[:16]
        except (ImportError, OSError):
            return ""

    def _anticorps(self, chemins, noms) -> list:
        try:
            from src.systeme_immunitaire import bloc_injection
        except ImportError:
            return []
        bloc = bloc_injection(sorted(chemins), sorted(noms), BUDGET_ANTICORPS, self.dossier_anticorps)
        return [_Bloc(bloc.split("\n"), prioritaire=True)] if bloc else []

    # ---------------------------------------------------------------------------------------- service

    def _servir(self, requete: dict, calcul, debut: float) -> dict:
        """Cache (clé = requête + empreinte du dépôt), coût évité au tarif du jour, télémétrie."""
        cle = cle_requete(requete, self.cache.empreinte_code())
        charge = self.cache.lire_contexte(cle)
        succes = charge is not None
        if not succes:
            charge = calcul()
            if self._coherent():
                self.cache.ecrire_contexte(cle, requete, charge)
        modele, prix = _tarif(charge["decision"])
        evite = round(charge["economie"]["tokens_economises"] * prix / 1e6, 6)
        economie = {**charge["economie"], "cout_evite_usd": evite}
        resultat = {**charge, "economie": economie, "cache": "hit" if succes else "miss",
                    "duree_ms": round((time.perf_counter() - debut) * 1000, 1)}
        if self.telemetrie is not None:
            d = charge["decision"]
            try:
                self.telemetrie.enregistrer({
                    "outil": requete["outil"], "cible": requete["cible"], "niveau": charge.get("niveau", 0),
                    "tokens_naifs": economie["tokens_naifs"], "tokens_contexte": charge["tokens"],
                    "tokens_economises": economie["tokens_economises"],
                    "taux_compression_pct": economie["taux_compression_pct"], "cache": succes,
                    "palier": d["palier"], "modele": d["modele"], "effort": d.get("effort"), "modele_tarif": modele,
                    "prix_entree_usd_mtok": prix, "cout_evite_usd": economie["cout_evite_usd"],
                    "integrite_ok": charge.get("integrite", {}).get("ok"), "duree_ms": resultat["duree_ms"]})
            except OSError:  # dossier de télémétrie inutilisable : l'outil répond quand même
                pass
        return resultat

    def contexte(self, cible: str, niveau: int | None = None, lignes: str | None = None,
                 budget_tokens: int | None = None, profondeur: int | None = None,
                 local_disponible: bool = True, docs: bool = False) -> dict:
        """Contexte minimal de `cible` (fichier, `chemin::symbole` ou symbole). Sans `niveau` : 1 pour un fichier,
        2 pour un symbole ; `lignes` (« 10-20,42 ») impose le niveau 3, qui lit sinon `git diff HEAD`. `docs`
        ajoute au squelette la première ligne des docstrings et les imports (confort, hors faits critiques).
        Sans `budget_tokens`, rien d'indispensable n'est coupé ; avec, il est tenu strictement et toute coupe est
        signalée. Lève ValueError sur un niveau ou des plages invalides."""
        debut = time.perf_counter()
        cible = (cible or "").strip().replace("\\", "/")
        if niveau not in (None, 1, 2, 3):
            raise ValueError("niveau : 1 (squelette), 2 (corps ciblés) ou 3 (lignes mutées)")
        symboles = self.sonde.resoudre_cible(cible)
        fichier = cible if self._indexe(cible) else None
        chemin = fichier or (symboles[0]["chemin"] if symboles else None)
        plages: list = []
        if lignes:
            plages = analyser_plages(lignes)
        elif chemin and niveau == 3:
            plages = lignes_mutees(self.sonde.racine, chemin, len(self._charger(chemin)[2]))
        servi = 3 if plages and chemin else niveau if niveau in (1, 2) else 1 if fichier else 2
        requete = {"outil": "contexte_chirurgical", "cible": cible, "niveau": servi, "plages": plages,
                   "repli": niveau == 3 and servi != 3, "budget": budget_tokens, "profondeur": profondeur,
                   "local": bool(local_disponible), "docs": bool(docs), "anticorps": self._empreinte_anticorps()}
        return self._servir(requete, lambda: self._construire(requete, symboles, fichier, chemin), debut)

    def sous_graphe(self, cible: str, profondeur: int | None = None, budget_tokens: int | None = None,
                    local_disponible: bool = True) -> dict:
        """`rayons_x` : sous-graphe d'impact immunisé et borné (v1.30 à v1.34), désormais resservi du cache quand
        le dépôt n'a pas changé et mesuré contre la lecture aveugle (fichiers visés et fichiers des appelants)."""
        debut = time.perf_counter()
        cible = (cible or "").strip()
        requete = {"outil": "rayons_x", "cible": cible, "profondeur": profondeur, "budget": budget_tokens,
                   "local": bool(local_disponible), "anticorps": self._empreinte_anticorps()}

        def calcul() -> dict:
            decision = classifier(self.sonde, cible, local_disponible)
            p = max(1, min(int(profondeur or decision.profondeur), 4))
            b = max(BUDGET_MIN, min(int(budget_tokens or decision.budget_tokens), PLAFOND_ABSOLU))
            texte = sous_graphe_immunise(self.sonde, cible, p, b, self.dossier_anticorps)
            texte = self.filtre(texte) if self.filtre else texte
            aveugles: set = set()
            for s in self.sonde.resoudre_cible(cible)[:3]:
                aveugles.add(s["chemin"])
                aveugles |= {a["chemin"] for etage in self.sonde.rayon_explosion(s)["niveaux"][:p] for a in etage}
            tokens = estimer_tokens(texte)
            return {"cible": cible, "decision": decision.en_dict(), "profondeur": p, "budget_tokens": b,
                    "tokens": tokens, "sous_graphe": texte, "economie": _economie(self._tokens(aveugles), tokens)}
        return self._servir(requete, calcul, debut)

    def _tokens(self, chemins) -> int:
        return sum(estimer_tokens(self._charger(chemin)[1]) for chemin in sorted(chemins))

    # ---------------------------------------------------------------------------------------- construction

    def _construire(self, requete: dict, symboles: list, fichier, chemin) -> dict:
        cible, niveau = requete["cible"], requete["niveau"]
        decision = classifier(self.sonde, cible, requete["local"])
        p = max(1, min(int(requete["profondeur"] or decision.profondeur), 4))
        aveugles: set = set()
        if not chemin:
            blocs = [_Bloc([f"# Contexte chirurgical · {cible}",
                            f"Aucun symbole indexé sous ce nom ({self.sonde.nb_fichiers()} fichiers de code)."], True)]
        elif niveau == 3:
            blocs = self._niveau3(cible, symboles, fichier, chemin, requete["plages"], p, aveugles)
        elif niveau == 2 and not fichier:
            blocs = self._niveau2(cible, symboles, p, aveugles)
        else:
            chemins = [fichier] if fichier else list(dict.fromkeys(s["chemin"] for s in symboles[:3]))
            blocs = self._niveau1(chemins, niveau == 2, aveugles, requete["docs"])
        if requete["repli"]:
            note = ("# Aucune ligne mutée détectée (git diff HEAD vide ou Git indisponible) : "
                    f"fournir `lignes` pour le niveau 3 ; niveau {niveau} servi")
            blocs.insert(0, _Bloc([note], True))
        if requete["budget"]:
            budget = max(BUDGET_MIN, min(int(requete["budget"]), PLAFOND_ABSOLU))
        else:  # budget exact : jamais moins que l'indispensable et le prioritaire (hors plafond absolu)
            confort = sum(_cout(b.riche) - _cout(b.lignes) for b in blocs if b.riche)  # docs demandées
            socle = sum(_cout(b.lignes) for b in blocs if b.obligatoire or b.prioritaire)
            indispensable = socle + confort + RESERVE_NOTES
            budget = min(PLAFOND_ABSOLU, max(decision.budget_exact, indispensable))
        texte, servis, _ = _assembler(blocs, budget)
        integrite = _fusionner_rapports([r for r in (self._verifier(b, gardees) for b, gardees in servis) if r])
        if self.filtre:  # secrets masqués après le contrôle d'intégrité, jusque dans les faits manquants cités
            texte = self.filtre(texte)
            integrite["manquants"] = [self.filtre(manquant) for manquant in integrite["manquants"]]
        tokens = estimer_tokens(texte)
        return {"cible": cible, "niveau": niveau, "decision": _decision_compacte(decision), "contexte": texte,
                "tokens": tokens, "budget_tokens": budget, "budget_respecte": tokens <= budget,
                "integrite": integrite, "economie": _economie(self._tokens(aveugles), tokens)}

    def _niveau1(self, chemins: list, carte: bool, aveugles: set, docs: bool = False) -> list:
        blocs: list = []
        for chemin in chemins:
            aveugles.add(chemin)
            radio, lignes = self.radiographie(chemin), self._charger(chemin)[2]
            suite = f"{chemin} · {radio['lignes']} lignes"
            if not self._python(chemin):
                index = [f"{s['signature']}  # L{s['debut']}-{s['fin'] or s['debut']}"
                         for s in self._symboles_fichier(chemin)]
                blocs.append(_Bloc([f"## Index des symboles · {suite}"] + (index or [
                    "(fichier non analysable par AST et sans symbole indexé : lecture ciblée par offset/limit)"]),
                    True, ("index", chemin)))
                continue
            noyau, complet = (radio[variante]["texte"].split("\n") for variante in ("noyau", "complet"))
            if radio["tokens_source"] <= _cout(noyau):  # fichier plus court que son squelette : servi tel quel
                blocs.append(_Bloc([f"## Fichier complet · {suite}"] + lignes, True, ("integral", chemin)))
            else:
                entete = f"## Squelette N1 · {suite}"
                riche = [entete] + complet if docs and _cout(complet) < radio["tokens_source"] else None
                blocs.append(_Bloc([entete] + noyau, True, ("squelette", chemin), riche))
            if carte:
                blocs.append(_Bloc(self._carte(chemin), True))
        return blocs + self._anticorps(chemins, ())

    def _carte(self, chemin: str) -> list:
        """Niveau 2 d'un fichier : ses symboles exposés, des plus critiques aux moins appelés."""
        rayons = sorted((self.sonde.rayon_explosion(s) for s in self._symboles_fichier(chemin)),
                        key=lambda r: (-RANG_CRITICITE[r["criticite"]], -r["directs"], r["symbole"]["debut"]))
        exposes = [r for r in rayons if r["criticite"] != "FAIBLE"]
        entete = (f"## Rayon d'explosion · {chemin} · {len(exposes)} symbole(s) exposé(s) sur {len(rayons)} "
                  "(appelants directs/indirects/fichiers/tests)")
        return [entete] + [f"- L{r['symbole']['debut']} {r['symbole']['nom']} [{r['criticite']}] "
                           f"{r['directs']}/{r['indirects']}/{len(r['fichiers'])}/{len(r['tests'])}" for r in exposes]

    def _niveau2(self, cible: str, symboles: list, p: int, aveugles: set) -> list:
        retenus = symboles[:3]
        blocs = ([_Bloc([f"# {len(symboles)} homonymes « {cible} » : préciser chemin::nom"], True)]
                 if len(symboles) > 1 else [])
        for s in retenus:
            blocs += self._blocs_symbole(s, p, aveugles)
        return blocs + self._anticorps({s["chemin"] for s in retenus}, {s["nom"] for s in retenus})

    def _blocs_symbole(self, s: dict, p: int, aveugles: set, mutees=frozenset(), rayon: bool = True) -> list:
        """Corps du symbole (indispensable), sites d'appel directs et tests à relancer (prioritaires au niveau 2),
        puis en option : autres sites, dépendances, appelants indirects."""
        chemin, lignes = s["chemin"], self._charger(s["chemin"])[2]
        aveugles.add(chemin)
        portee = next((x for x in self._table(chemin) if x[3] == s["debut"] and x[0].rsplit(".", 1)[-1] == s["nom"]),
                      None)  # None : symbole que l'AST du fichier ne classe pas (fonction imbriquée, autre langage)
        fin_index = s["fin"] or s["debut"]
        q, genre, debut, ligne_def, fin = portee or [s["nom"], s["type"], s["debut"], s["debut"], fin_index]
        factuel = portee is not None and self._python(chemin)
        r = self.sonde.rayon_explosion(s) if rayon else None
        entete = f"## {q} · {chemin}:{debut}-{fin}"
        if r:
            entete += (f" [{r['criticite']}] {r['directs']} appelant(s) direct(s) · {r['indirects']} indirect(s) · "
                       f"{len(r['fichiers'])} fichier(s) · {len(r['tests'])} fichier(s) de test")
        long = fin - debut + 1 > SEUIL_CORPS_LIGNES
        sous = None
        if long and genre == "classe" and not mutees:
            indente = lignes[debut - 1][:1] in (" ", "\t")  # classe imbriquée : enveloppe neutre, ancres recalées
            sous = squelette(("if True:\n" if indente else "") + "\n".join(lignes[debut - 1:fin]), True,
                             debut - 1 - indente)
        if mutees and long:  # symbole très long : en-tête puis fenêtres autour des lignes mutées
            fenetres = [[debut, ligne_def]] + [[max(debut, n - MARGE_MUTATION), min(fin, n + MARGE_MUTATION)]
                                               for n in mutees]
            corps, verif = _fenetres(lignes, fenetres, mutees), ("lignes", chemin, sorted(mutees))
        elif sous is not None:  # classe très longue : son squelette ; cibler chemin::Classe.methode pour un corps
            corps, verif = sous.split("\n"), ("sous_squelette", chemin, q)
        else:
            corps = _extrait(lignes, debut, fin, mutees)
            verif = ("lignes", chemin, sorted(mutees)) if mutees else \
                ("corps", chemin, q) if factuel else ("lignes", chemin, list(range(debut, fin + 1)))
        blocs = [_Bloc([entete] + corps, True, verif)]
        if not r:
            return blocs
        aveugles |= {a["chemin"] for etage in r["niveaux"][:p] for a in etage}
        directs = [a for a in (r["niveaux"][0] if r["niveaux"] else []) if not a["est_test"]]
        blocs += [_Bloc(self._site(a), prioritaire=not mutees) for a in directs[:MAX_SITES]]
        if len(directs) > MAX_SITES:
            autres = [_court(f"- {a['chemin']}:{a['ligne']} {a['appelant']} | {a['extrait']}", 200)
                      for a in directs[MAX_SITES:]]
            blocs.append(_Bloc([f"### {len(autres)} autre(s) site(s) d'appel"] + autres))
        if r["tests"]:
            reste = f"  (+{len(r['tests']) - 12} autres)" if len(r["tests"]) > 12 else ""
            blocs.append(_Bloc(["### Tests à relancer", "pytest " + " ".join(r["tests"][:12]) + reste],
                               prioritaire=True))
        dependances = self.sonde._dependances(s)
        if dependances:
            blocs.append(_Bloc(["### Dépendances (appelés)"] + [_court(f"- {d}", 200) for d in dependances]))
        for rang, etage in enumerate(r["niveaux"][1:p], start=2):
            production = [a for a in etage if not a["est_test"]]
            if production:
                blocs.append(_Bloc([f"### Appelants niveau {rang}"] + [
                    _court(f"- {a['chemin']}:{a['ligne']} {a['appelant']} ← {a['via']}", 200) for a in production]))
        return blocs

    def _site(self, a: dict) -> list:
        """Site d'appel : l'appelant entier s'il est court, sinon la fenêtre autour de la ligne d'appel (`>`)."""
        lignes = self._charger(a["chemin"])[2]
        hote = self.sonde._symbole_q(a["appelant"])
        bas, haut = 1, len(lignes)
        if hote and hote["chemin"] == a["chemin"]:
            bas, haut = hote["debut"], hote["fin"] or hote["debut"]
        if haut - bas + 1 > 2 * MARGE_SITE + 5:
            bas, haut = max(bas, a["ligne"] - MARGE_SITE), min(haut, a["ligne"] + MARGE_SITE)
        entete = f"### Site d'appel · {a['chemin']}:{a['ligne']} · {a['appelant']}"
        return [entete] + _extrait(lignes, bas, haut, {a["ligne"]})

    def _niveau3(self, cible: str, symboles: list, fichier, chemin: str, plages: list, p: int, aveugles: set) -> list:
        lignes, table = self._charger(chemin)[2], self._table(chemin)
        aveugles.add(chemin)
        if not fichier:  # symbole ciblé : seules les lignes mutées de son étendue comptent
            etendues = [next(((x[2], x[4]) for x in table if x[3] == s["debut"]), (s["debut"], s["fin"] or s["debut"]))
                        for s in symboles[:3] if s["chemin"] == chemin]
            plages = [[max(a, d), min(b, f)] for a, b in plages for d, f in etendues if max(a, d) <= min(b, f)]
        mutees = sorted({n for a, b in plages for n in range(max(1, a), min(b, len(lignes)) + 1)})
        if not mutees:
            note = _Bloc(["# Aucune ligne mutée dans l'étendue de la cible : contexte de base servi"], True)
            base = self._niveau1([chemin], False, aveugles) if fichier else self._niveau2(cible, symboles, p, aveugles)
            return [note] + base
        resume = ", ".join(f"{a}-{b}" if b > a else str(a) for a, b in _fusionner([n, n] for n in mutees))
        blocs = [_Bloc([f"# Contexte chirurgical N3 · {chemin} · {len(mutees)} ligne(s) mutée(s) : {resume}"], True)]
        groupes: dict = {}
        for n in mutees:  # plus petit symbole englobant chaque ligne mutée
            hote = min((x for x in table if x[2] <= n <= x[4]), key=lambda x: x[4] - x[2], default=None)
            groupes.setdefault(tuple(hote) if hote else None, []).append(n)
        noms = set()
        for rang, (hote, numeros) in enumerate(sorted(groupes.items(), key=lambda paire: paire[1][0])):
            if hote is None:
                fenetres = [[n - MARGE_MUTATION, n + MARGE_MUTATION] for n in numeros]
                corps = [f"## Lignes mutées hors symbole · {chemin}"] + _fenetres(lignes, fenetres, set(numeros))
                blocs.append(_Bloc(corps, True, ("lignes", chemin, numeros)))
                continue
            nom = hote[0].rsplit(".", 1)[-1]
            noms.add(nom)
            s = self.sonde.symbole_en(chemin, nom, hote[3])
            pseudo = {"chemin": chemin, "nom": nom, "type": hote[1], "debut": hote[3], "fin": hote[4]}
            avec_rayon = bool(s) and rang < MAX_SYMBOLES_MUTES
            blocs += self._blocs_symbole(s or pseudo, p, aveugles, frozenset(numeros), avec_rayon)
        return blocs + self._anticorps({chemin}, noms)

    # ---------------------------------------------------------------------------------------- intégrité

    def _faits_fichier(self, chemin: str) -> set:
        if chemin not in self._faits:
            self._faits[chemin] = extraire_faits(self._charger(chemin)[1]) or set()
        return self._faits[chemin]

    def _verifier(self, bloc: _Bloc, gardees: list) -> dict | None:
        """Rejoue le contrôle d'intégrité du bloc sur les lignes réellement servies (première ligne = en-tête)."""
        if not bloc.verif:
            return None
        genre, chemin, *reste = bloc.verif
        if genre == "squelette":
            if len(gardees) >= len(bloc.lignes):
                return self.radiographie(chemin)["complet" if gardees is bloc.riche else "noyau"]["integrite"]
            return verifier_integrite(self._charger(chemin)[1], "\n".join(gardees[1:]))
        if genre in ("integral", "index"):
            return _rapport_lignes(len(bloc.lignes) - 1, list(range(max(1, len(gardees)), len(bloc.lignes))),
                                   "fichier" if genre == "integral" else "index")
        if genre == "lignes":  # chaque ligne attendue doit être servie sous son numéro
            servies = {int(m.group(1)) for m in map(_RE_PREFIXE.match, gardees) if m}
            return _rapport_lignes(len(reste[0]), [n for n in reste[0] if n not in servies], "lignes")
        q = reste[0]  # corps ou sous-squelette d'un symbole : faits de sa lignée et de ses membres
        attendus = {f for f in self._faits_fichier(chemin) if f.lignee == q or f.lignee.startswith(q + ".")}
        parent = q.rpartition(".")[0]
        servi = gardees[1:] if genre == "sous_squelette" else [_RE_PREFIXE.sub("", x) for x in gardees[1:]]
        return _rapport(attendus, _faits_texte("\n".join(servi), parent + "." if parent else ""), "symboles")


# ------------------------------------------------------------------------------------ API publique et CLI

def contexte_chirurgical(racine, cible: str, niveau: int | None = None, lignes: str | None = None,
                         budget_tokens: int | None = None, profondeur: int | None = None,
                         local_disponible: bool = True, chemin_index=None, telemetrie: Telemetrie | None = None,
                         docs: bool = False) -> dict:
    """Contexte chirurgical de `cible` dans le dépôt `racine` : index rafraîchi (incrémental SHA-256), cache,
    intégrité vérifiée ; la télémétrie n'est écrite que si `telemetrie` est fournie."""
    with Sonde(racine, chemin_index) as sonde:
        sonde.rafraichir(inclure_notes=False)
        return Economiseur(sonde, telemetrie).contexte(cible, niveau, lignes, budget_tokens, profondeur,
                                                       local_disponible, docs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.economiseur_tokens_avance",
                                     description=__doc__.splitlines()[0])
    parser.add_argument("--racine", default=".")
    parser.add_argument("--index", default=None)
    parser.add_argument("--cible", action="append", default=[], help="fichier ou symbole (répétable)")
    parser.add_argument("--niveau", type=int, choices=(1, 2, 3))
    parser.add_argument("--lignes", help="plages mutées, ex. 10-20,42 (niveau 3 ; défaut : git diff HEAD)")
    parser.add_argument("--budget", type=int, help="budget strict en tokens (défaut : budget exact, sans coupe)")
    parser.add_argument("--docs", action="store_true", help="niveau 1 : première ligne des docstrings et imports")
    parser.add_argument("--resume", action="store_true", help="résumé de télémétrie (Cockpit Matinal)")
    parser.add_argument("--sans-telemetrie", action="store_true")
    parser.add_argument("--json", action="store_true")
    a = parser.parse_args(argv)
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(encoding="utf-8", errors="replace")
    if a.resume or not a.cible:
        print(json.dumps(Telemetrie().resumer(), ensure_ascii=False, indent=2))
        return 0
    telemetrie = None if a.sans_telemetrie else Telemetrie()
    try:
        sorties = [contexte_chirurgical(a.racine, cible, a.niveau, a.lignes, a.budget, chemin_index=a.index,
                                        telemetrie=telemetrie, docs=a.docs) for cible in a.cible]
    except ValueError as exc:
        print(f"erreur : {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(sorties, ensure_ascii=False, indent=2))
        return 0
    for r in sorties:
        e, i, d = r["economie"], r["integrite"], r["decision"]
        print(r["contexte"])
        print(f"--- N{r['niveau']} · {e['tokens_naifs']} -> {r['tokens']} tokens ({e['taux_compression_pct']} %) · "
              f"intégrité {i['preserves']}/{i['total']} · cache {r['cache']} · {d['palier']} × effort "
              f"{d['effort']} · {r['duree_ms']} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
