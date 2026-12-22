"""Routeur FinOps et Juge Qualité Multi-Critères (v1.34, Modèle × Effort v1.35) : 0 token LLM, < 50 ms par cible.

1. **Classifieur déterministe** : pour chaque cible (symbole ou fichier), la Sonde AST (v1.30) mesure la
   complexité cyclomatique, la taille et le Blast Radius (appelants directs et transitifs, fichiers touchés,
   criticité, couverture par les tests). Un score borné choisit le couple (Modèle × Contexte) le moins cher qui
   reste sûr, dans l'ordre Local Vulkan (0 €) -> Haiku -> Sonnet -> Opus ; le contexte (profondeur et budget de
   tokens du sous-graphe d'impact) grandit avec le palier. Règles dures : un symbole CRITIQUE va au moins sur
   Sonnet, un symbole CRITIQUE sans test va sur Opus ; un palier local indisponible escalade vers Haiku.
   **Effort de raisonnement (v1.35)** : un score de complexité structurelle (profondeur d'imbrication AST, nombre
   de fichiers touchés, preuves Z3 ou calcul symbolique, interface complexe, criticité) règle l'effort Faible /
   Moyen / Élevé / Maximum (`output_config.effort` : low, medium, high, max) et remonte le modèle quand l'effort
   l'exige ; `budget_exact` dimensionne le contexte sur la cible mesurée (signatures du fichier, ou corps et sites
   d'appel directs du symbole).
2. **Juge Qualité Multi-Critères** : une livraison n'est certifiée que si les quatre critères éliminatoires
   passent (tests verts, contrats respectés, 0 secret, budget tokens <= plafond) et que le score pondéré atteint
   `SEUIL_CERTIFIE`. `exiger_livraison` lève `LivraisonBloquee` sinon.
3. **Benchmark** : lecture aveugle de tous les fichiers impliqués envoyée à Opus, contre sous-graphes routés.

CLI : python -m src.routeur_finops_juge --cible src/x.py::f [--cible ...] [--benchmark] [--json]
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import textwrap
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from src.sonde_ast_rayons_x import RANG_CRITICITE, Sonde, estimer_tokens, sous_graphe_immunise

VERSION = "1.35"
RACINE_PROJET = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Palier:
    nom: str
    modele: str
    poids_cout: float     # coût relatif par token (Opus = 5) ; le local est gratuit
    profondeur: int       # profondeur du sous-graphe d'impact
    budget_tokens: int    # budget de contexte du sous-graphe
    score_max: float      # borne haute (exclue) du score routé vers ce palier


PALIERS = (
    Palier("local_vulkan", "qwen2.5-coder-7b (llama-server Vulkan, 127.0.0.1)", 0.0, 1, 600, 12.0),
    Palier("haiku", "claude-haiku-5-5", 1.0, 1, 1200, 28.0),
    Palier("sonnet", "claude-sonnet-5-5", 3.0, 2, 2400, 55.0),
    Palier("opus", "claude-opus-5-5", 5.0, 3, 4800, float("inf")),
)
INDEX_PALIER = {p.nom: i for i, p in enumerate(PALIERS)}
PROFONDEUR_AVEUGLE = 2          # lecture aveugle de référence : fichier cible + appelants sur 2 niveaux
SEUIL_CERTIFIE = 0.95
PLAFOND_TOKENS_DEFAUT = 8000
POIDS_CRITERES = {"tests": 0.40, "contrats": 0.25, "secrets": 0.20, "budget": 0.15}
_NOEUDS_BRANCHE = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.Assert,
                   ast.comprehension) +((ast.match_case,) if hasattr(ast, "match_case") else ())
_RE_BRANCHE_TEXTE = re.compile(r"\b(?:if|for|while|case|catch|when)\b|&&|\|\||\?\s")
EFFORTS = ("faible", "moyen", "eleve", "maximum")
EFFORT_API = {"faible": "low", "moyen": "medium", "eleve": "high", "maximum": "max"}  # output_config.effort
SEUILS_EFFORT = (18.0, 40.0, 70.0)       # bornes hautes (exclues) du score structurel : faible, moyen, élevé
SEUIL_UI = 8                              # marqueurs d'interface à partir desquels la cible est une « UI complexe »
SITES_BUDGET, TOKENS_PAR_SITE = 12, 110   # sites d'appel directs comptés dans le budget exact, coût moyen d'un site
MARGE_BUDGET, TOKENS_ENTETES, BUDGET_EXACT_MIN = 1.15, 60, 64
PRIX_ENTREE_USD_MTOK = {                  # tarifs publics d'entrée, USD par million de tokens (relevé du 2026-12-10)
    "claude-fable-5-2": 8.0, "claude-opus-5-6": 4.0, "claude-opus-5-5": 4.0,
    "claude-sonnet-5-6": 2.0, "claude-sonnet-5-5": 2.0, "claude-haiku-5-5": 0.10,
}
BIBLIOTHEQUES_PREUVE = frozenset({"z3", "pysmt", "cvc5", "sympy", "cvxpy"})
BIBLIOTHEQUES_UI = frozenset({"tkinter", "PyQt5", "PyQt6", "PySide2", "PySide6", "gradio", "streamlit", "nicegui",
                              "flet", "kivy", "dash"})
_MODULES_MATH = ("numpy.linalg", "scipy.optimize", "scipy.linalg", "scipy.integrate")
_NOMS_PREUVE_ETOILE = frozenset({"Solver", "Optimize", "Int", "Ints", "Real", "Reals", "Bool", "Bools", "BitVec",
                                 "ForAll", "Exists", "Implies", "prove", "simplify", "symbols", "Symbol"})
_NOEUDS_BLOC = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.AsyncFor, ast.While,
                ast.Try, ast.With, ast.AsyncWith) + tuple(
    getattr(ast, nom) for nom in ("Match", "TryStar") if hasattr(ast, nom))
_RE_IMPORT = re.compile(r"^[ \t]*(?:import[ \t]+[^\n]+|from[ \t]+[\w.]+[ \t]+import[ \t]+(?:\([^)]*\)|[^\n]+))",
                        re.MULTILINE)
_RE_BALISE = re.compile(r"</?(?:div|span|button|input|form|table|svg|canvas|section|nav|header|footer|main|ul|li"
                        r"|label|select|textarea)\b|@media\b|\bdisplay:\s*(?:flex|grid)\b")
_RE_UI_TEXTE = re.compile(_RE_BALISE.pattern + r"|\b(?:querySelector(?:All)?|getElementById|createElement"
                          r"|addEventListener|innerHTML|classList)\b|\buse(?:State|Effect|Ref|Memo|Callback|Reducer"
                          r"|Context)\s*\(|\b(?:className|onClick|onChange)=")
_RE_PREUVES_TEXTE = re.compile(r"\b(?:import|from|require)\b[^\n]*['\"](?:z3-solver|z3|mathjs|nerdamer)['\"]"
                               r"|\b(?:ForAll|Exists|Implies)\s*\(")


class LivraisonBloquee(RuntimeError):
    """Levée par `exiger_livraison` quand le Juge refuse la livraison ; `verdict` porte le détail."""

    def __init__(self, verdict: "VerdictJuge"):
        super().__init__("livraison bloquée : " + "; ".join(c["detail"] for c in verdict.criteres if not c["ok"]))
        self.verdict = verdict


@dataclass
class Decision:
    cible: str
    palier: str
    modele: str
    profondeur: int
    budget_tokens: int
    score: float
    raisons: list = field(default_factory=list)
    mesures: dict = field(default_factory=dict)
    effort: str = "faible"            # v1.35 : faible | moyen | eleve | maximum
    effort_api: str | None = None     # valeur de `output_config.effort` ; None pour le palier local
    score_structurel: float = 0.0
    budget_exact: int = 0             # budget de contexte dimensionné sur la cible (tokens)
    signaux: list = field(default_factory=list)

    def en_dict(self) -> dict:
        return asdict(self)


@dataclass
class VerdictJuge:
    certifie: bool
    score: float
    seuil: float
    criteres: list

    def en_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------------------------ 1. classifieur

def complexite_cyclomatique(source: str) -> int:
    """McCabe : 1 + branches (Python par AST ; JS/SQL ou code non analysable par motifs textuels)."""
    try:
        arbre = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return 1 + len(_RE_BRANCHE_TEXTE.findall(source))
    total = 1
    for noeud in ast.walk(arbre):
        if isinstance(noeud, _NOEUDS_BRANCHE):
            total += 1 + (len(noeud.ifs) if isinstance(noeud, ast.comprehension) else 0)
        elif isinstance(noeud, ast.BoolOp):
            total += len(noeud.values) - 1
    return total


def _analyser_extrait(source: str):
    """AST d'un extrait éventuellement indenté (méthode) ; None s'il n'est pas analysable en Python."""
    try:
        return ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError, RecursionError):
        pass
    try:  # extrait indenté dont une chaîne multiligne touche la marge : enveloppe neutre plutôt que dedent
        return ast.Module(body=ast.parse("if True:\n" + source).body[0].body, type_ignores=[])
    except (SyntaxError, ValueError, RecursionError):
        return None


def profondeur_ast(source: str) -> int:
    """Profondeur maximale d'imbrication des blocs (def, class, if, for, while, try, with, match) ; un `elif` ne
    creuse pas. Code non Python ou non analysable : accolades ou niveaux d'indentation, le plus grand des deux."""
    arbre = _analyser_extrait(source)
    if arbre is None:
        niveau = accolades = 0
        for caractere in source:
            if caractere == "{":
                niveau += 1
                accolades = max(accolades, niveau)
            elif caractere == "}":
                niveau = max(0, niveau - 1)
        retraits = {len(ligne) - len(ligne.lstrip()) for ligne in source.expandtabs(4).splitlines() if ligne.strip()}
        return max(accolades, len(retraits) - 1, 0)
    maxi, pile = 0, [(arbre, 0)]
    while pile:
        noeud, niveau = pile.pop()
        if isinstance(noeud, _NOEUDS_BLOC):
            niveau += 1
            maxi = max(maxi, niveau)
        for enfant in ast.iter_child_nodes(noeud):
            suite_elif = isinstance(noeud, ast.If) and isinstance(enfant, ast.If) and noeud.orelse == [enfant]
            pile.append((enfant, niveau - 1 if suite_elif else niveau))
    return maxi


def _alias_imports(arbre) -> dict:
    """{nom local: module ou module.nom} des imports d'un arbre ; `from m import *` est noté sous la clé `*m`."""
    alias = {}
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Import):
            for a in noeud.names:
                alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(noeud, ast.ImportFrom) and noeud.module and not noeud.level:
            for a in noeud.names:
                alias["*" + noeud.module if a.name == "*" else a.asname or a.name] = f"{noeud.module}.{a.name}"
    return alias


def _alias_fichier(texte: str) -> dict:
    """Imports d'un fichier Python relevés instruction par instruction, sans analyser tout le fichier : ce sont
    les alias visibles depuis un symbole (`np`, `z3`, `Solver`...)."""
    alias = {}
    for instruction in _RE_IMPORT.findall(texte):
        try:
            alias.update(_alias_imports(ast.parse(instruction.strip())))
        except (SyntaxError, ValueError):
            continue
    return alias


def signaux_code(source: str, alias: dict | None = None) -> dict:
    """Signaux structurels d'un extrait de code. `preuves` : bibliothèque de preuve formelle ou de calcul symbolique
    réellement utilisée (Z3, pySMT, cvc5, SymPy, CVXPY) ; `maths` : algèbre linéaire, optimisation ou intégration
    numériques ; `ui` : nombre de marqueurs d'interface (balises et CSS dans les chaînes, bibliothèques graphiques ;
    DOM et hooks React hors Python). `alias` : imports du fichier, visibles depuis l'extrait. Une simple mention
    dans un commentaire ou une docstring ne compte pas."""
    arbre = _analyser_extrait(source)
    if arbre is None:
        return {"preuves": bool(_RE_PREUVES_TEXTE.search(source)), "maths": False,
                "ui": len(_RE_UI_TEXTE.findall(source))}
    alias = {**(alias or {}), **_alias_imports(arbre)}
    etoile = any(cle[0] == "*" and cle[1:].split(".")[0] in BIBLIOTHEQUES_PREUVE for cle in alias)
    preuves = maths = False
    ui = 0
    docstrings = {id(n.body[0].value) for n in ast.walk(arbre)
                  if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body
                  and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Constant) and isinstance(noeud.value, str):
            ui += 0 if id(noeud) in docstrings else len(_RE_BALISE.findall(noeud.value))
        elif isinstance(noeud, ast.Name):
            module = alias.get(noeud.id, "")
            racine = module.split(".")[0]
            preuves = preuves or racine in BIBLIOTHEQUES_PREUVE or (etoile and noeud.id in _NOMS_PREUVE_ETOILE)
            maths = maths or module.startswith(_MODULES_MATH)
            ui += racine in BIBLIOTHEQUES_UI
        elif isinstance(noeud, ast.Attribute) and isinstance(noeud.value, ast.Name):
            maths = maths or f"{alias.get(noeud.value.id, '')}.{noeud.attr}".startswith(_MODULES_MATH)
    return {"preuves": preuves, "maths": maths, "ui": ui}


def mesurer_cible(sonde: Sonde, cible: str) -> dict:
    """Complexité AST, signaux structurels et Blast Radius agrégés sur les symboles résolus (3 au plus, comme le
    sous-graphe ; tous ceux du fichier pour une cible fichier). Chaque fichier n'est lu qu'une fois."""
    symboles = sonde.resoudre_cible(cible)
    fichier_entier = bool(symboles) and len({s["chemin"] for s in symboles}) == 1 \
        and cible.strip().replace("\\", "/") == symboles[0]["chemin"]
    retenus = symboles if fichier_entier else symboles[:3]
    m = {"resolus": len(symboles), "complexite": 0, "lignes": 0, "directs": 0, "appelants": 0, "fichiers": set(),
         "criticite": "FAIBLE", "tests": set(), "fichier_entier": fichier_entier, "profondeur_ast": 0,
         "preuves": False, "maths": False, "ui": 0, "sites": 0, "tokens_cibles": 0, "tokens_signatures": 0}
    textes: dict = {}
    for s in retenus:
        m["tokens_signatures"] += estimer_tokens(s["signature"] or s["nom"]) + 8
        if s["type"] not in ("fonction", "methode", "classe", "fonction_sql", "vue", "declencheur"):
            continue
        if s["chemin"] not in textes:
            texte = sonde._lire(s["chemin"])
            textes[s["chemin"]] = (texte, texte.splitlines(), _alias_fichier(texte))
        _, lignes, alias = textes[s["chemin"]]
        corps = lignes[max(0, int(s["debut"]) - 1):int(s["fin"] or s["debut"])]
        source = "\n".join(corps)
        m["complexite"] = max(m["complexite"], complexite_cyclomatique(source))
        m["profondeur_ast"] = max(m["profondeur_ast"], profondeur_ast(source))
        m["tokens_cibles"] += sum(estimer_tokens(ligne) + 2 for ligne in corps)
        if not fichier_entier:
            signaux = signaux_code(source, alias)
            m["preuves"], m["maths"] = m["preuves"] or signaux["preuves"], m["maths"] or signaux["maths"]
            m["ui"] += signaux["ui"]
        m["lignes"] += max(1, int(s["fin"] or s["debut"]) - int(s["debut"]) + 1)
        rayon = sonde.rayon_explosion(s)
        m["sites"] += sum(not a["est_test"] for a in (rayon["niveaux"][0] if rayon["niveaux"] else ()))
        m["directs"] = max(m["directs"], rayon["directs"])
        m["appelants"] += rayon["directs"] + rayon["indirects"]
        m["fichiers"] |= set(rayon["fichiers"]) | {s["chemin"]}
        m["tests"] |= set(rayon["tests"])
        if RANG_CRITICITE[rayon["criticite"]] > RANG_CRITICITE[m["criticite"]]:
            m["criticite"] = rayon["criticite"]
    if fichier_entier and textes:  # fichier entier : signaux lus sur tout le fichier (gabarits et imports du module)
        m.update(signaux_code(next(iter(textes.values()))[0]))
    m["fichiers"], m["tests"] = sorted(m["fichiers"]), sorted(m["tests"])
    return m


def score_complexite(m: dict) -> tuple[float, list]:
    """Score borné et explicable : chaque terme est plafonné pour qu'aucun ne décide seul (hors règles dures)."""
    termes = {
        "complexite": min(m["complexite"], 30) * 1.5,
        "taille": min(m["lignes"], 200) / 10,
        "appelants_directs": min(m["directs"], 10) * 2.0,
        "appelants_total": min(m["appelants"], 40) * 1.0,
        "fichiers_touches": min(len(m["fichiers"]), 10) * 3.0,
        "criticite": RANG_CRITICITE[m["criticite"]] * 15.0,
        "sans_test": 10.0 if m["criticite"] != "FAIBLE" and not m["tests"] else 0.0,
    }
    raisons = [f"{k}={round(v, 1)}" for k, v in termes.items() if v]
    return round(sum(termes.values()), 1), raisons


def score_structurel(m: dict) -> tuple[float, list]:
    """Score de complexité structurelle, borné et explicable : c'est lui qui règle l'effort de raisonnement."""
    termes = {
        "profondeur_ast": min(m.get("profondeur_ast", 0), 8) * 4.0,
        "complexite": min(m["complexite"], 30) * 1.0,
        "fichiers_touches": min(len(m["fichiers"]), 10) * 2.0,
        "preuves": 30.0 if m.get("preuves") else 0.0,
        "calcul_numerique": 10.0 if m.get("maths") else 0.0,
        "ui_complexe": 15.0 if m.get("ui", 0) >= SEUIL_UI else 0.0,
        "criticite": RANG_CRITICITE[m["criticite"]] * 8.0,
    }
    return round(sum(termes.values()), 1), [f"{k}={round(v, 1)}" for k, v in termes.items() if v]


def budget_exact(m: dict) -> int:
    """Budget de contexte dimensionné sur la cible mesurée, marge comprise : signatures du fichier (squelette de
    niveau 1) ou corps des symboles visés et sites d'appel directs (niveau 2)."""
    if not m.get("resolus"):
        return BUDGET_EXACT_MIN
    besoin = m.get("tokens_signatures", 0) if m.get("fichier_entier") else \
        m.get("tokens_cibles", 0) + min(m.get("sites", 0), SITES_BUDGET) * TOKENS_PAR_SITE
    return max(BUDGET_EXACT_MIN, min(PLAFOND_TOKENS_DEFAUT, round(besoin * MARGE_BUDGET) + TOKENS_ENTETES))


def prix_entree(modele_ou_palier: str) -> float:
    """USD par million de tokens d'entrée d'un modèle (identifiant) ou d'un palier ; 0.0 si local ou inconnu."""
    palier = next((p for p in PALIERS if p.nom == modele_ou_palier), None)
    return PRIX_ENTREE_USD_MTOK.get(palier.modele if palier else modele_ou_palier or "", 0.0)


def router(m: dict, cible: str = "", local_disponible: bool = True) -> Decision:
    """Couple (Modèle × Effort) et contexte les moins chers compatibles avec les scores et les règles dures."""
    score, raisons = score_complexite(m)
    rang = next(i for i, p in enumerate(PALIERS) if score < p.score_max)
    critique = m["criticite"] == "CRITIQUE"
    if critique:
        plancher = INDEX_PALIER["opus"] if not m["tests"] else INDEX_PALIER["sonnet"]
        if rang < plancher:
            rang = plancher
            raisons.append("règle dure : CRITIQUE" + (" sans test -> opus" if not m["tests"] else " -> sonnet"))
    structurel, signaux = score_structurel(m)
    effort = sum(structurel >= seuil for seuil in SEUILS_EFFORT)
    if m.get("preuves"):
        effort, rang = max(effort, 3 if critique else 2), INDEX_PALIER["opus"]
        signaux.append(f"règle dure : preuves Z3 ou calcul symbolique -> opus × effort {EFFORTS[effort]}")
    if m.get("ui", 0) >= SEUIL_UI and (effort < 1 or rang < INDEX_PALIER["sonnet"]):
        effort, rang = max(effort, 1), max(rang, INDEX_PALIER["sonnet"])
        signaux.append("règle dure : interface complexe -> sonnet et effort moyen au moins")
    if critique and not m["tests"] and effort < 2:
        effort = 2
        signaux.append("règle dure : CRITIQUE sans test -> effort eleve")
    plancher = (0, 0, INDEX_PALIER["sonnet"], INDEX_PALIER["opus"])[effort]
    if rang < plancher:
        rang = plancher
        signaux.append(f"règle dure : effort {EFFORTS[effort]} -> {PALIERS[rang].nom}")
    if not m["resolus"]:
        raisons.append("cible introuvable : contexte minimal")
    if rang == INDEX_PALIER["local_vulkan"] and not local_disponible:
        rang = INDEX_PALIER["haiku"]
        raisons.append("serveur Vulkan local indisponible -> haiku")
    p = PALIERS[rang]
    local = p.nom == "local_vulkan"
    effort = 0 if local else effort  # un modèle local n'a pas de réglage d'effort
    mesures = {**m, "nb_fichiers": len(m["fichiers"]), "nb_tests": len(m["tests"])}
    return Decision(cible, p.nom, p.modele, p.profondeur, p.budget_tokens, score, raisons, mesures,
                    EFFORTS[effort], None if local else EFFORT_API[EFFORTS[effort]], structurel, budget_exact(m),
                    signaux)


def classifier(sonde: Sonde, cible: str, local_disponible: bool = True) -> Decision:
    return router(mesurer_cible(sonde, cible), cible, local_disponible)


def router_cibles(racine, cibles, chemin_index=None, local_disponible: bool = True) -> list:
    """Décisions pour plusieurs cibles, index rafraîchi une seule fois (incrémental SHA-256)."""
    with Sonde(racine, chemin_index) as sonde:
        sonde.rafraichir(inclure_notes=False)
        return [classifier(sonde, c, local_disponible) for c in cibles]


def vulkan_local_disponible(url: str | None = None) -> bool:
    """Santé du llama-server local (127.0.0.1 uniquement) ; False au moindre doute."""
    try:
        from src.auto_reparation_locale import DELAI_SANTE_S, _transport_defaut, url_locale
        _transport_defaut("GET", url_locale(url).rstrip("/") + "/health", None, DELAI_SANTE_S)
        return True
    except Exception:  # noqa: BLE001 : absent, refusé, délai -> on escalade
        return False


# ------------------------------------------------------------------------------------ 2. benchmark

def benchmark_routage(racine, cibles, chemin_index=None, local_disponible: bool = True) -> dict:
    """Lecture aveugle (fichiers cibles + appelants, tout vers Opus) contre sous-graphes routés par palier."""
    debut = time.perf_counter()
    with Sonde(racine, chemin_index) as sonde:
        sonde.rafraichir(inclure_notes=False)
        fichiers, decisions, routes, cout_route = set(), [], 0, 0.0
        for cible in cibles:
            for s in sonde.resoudre_cible(cible)[:3]:
                fichiers.add(s["chemin"])
                rayon = sonde.rayon_explosion(s, PROFONDEUR_AVEUGLE)
                fichiers |= {a["chemin"] for n in rayon["niveaux"][:PROFONDEUR_AVEUGLE] for a in n}
            d = classifier(sonde, cible, local_disponible)
            tokens = estimer_tokens(sous_graphe_immunise(sonde, cible, d.profondeur, d.budget_tokens))
            routes += tokens
            cout_route += tokens * PALIERS[INDEX_PALIER[d.palier]].poids_cout
            decisions.append({"cible": cible, "palier": d.palier, "score": d.score, "tokens": tokens})
        naifs = sum(estimer_tokens(sonde._lire(c)) for c in fichiers)
    cout_naif = naifs * PALIERS[INDEX_PALIER["opus"]].poids_cout
    return {"cibles": len(cibles), "fichiers_lus_en_aveugle": len(fichiers), "tokens_naifs": naifs,
            "tokens_routes": routes, "gain_tokens_pct": round(100 * (1 - routes / naifs), 1) if naifs else 0.0,
            "cout_relatif_naif": round(cout_naif, 1), "cout_relatif_route": round(cout_route, 1),
            "gain_cout_pct": round(100 * (1 - cout_route / cout_naif), 1) if cout_naif else 0.0,
            "decisions": decisions, "duree_ms": round((time.perf_counter() - debut) * 1000, 1)}


# ------------------------------------------------------------------------------------ 3. juge qualité

def detecter_secrets_textes(textes) -> list:
    """[(nature, extrait masqué)] des secrets trouvés, ligne à ligne (même détecteur que le Juge 1 v1.31)."""
    from src.pont_obsidian_auto import detecter_secrets
    trouves = []
    for texte in textes or ():
        for ligne in str(texte).splitlines():
            trouves += [(nature, ligne.strip()[:6] + "…") for nature, _ in detecter_secrets(ligne)]
    return trouves


def _critere_tests(tests) -> dict:
    if isinstance(tests, bool) or tests is None:
        ok = bool(tests)
        return {"ok": ok, "score": 1.0 if ok else 0.0, "detail": "tests verts" if ok else "tests rouges ou absents"}
    passes, echecs = int(tests.get("passes", 0)), int(tests.get("echecs", 0))
    total = passes + echecs
    ok = bool(tests.get("ok", echecs == 0)) and echecs == 0 and (total > 0 or "ok" in tests)
    score = passes / total if total else (1.0 if ok else 0.0)
    return {"ok": ok, "score": round(score, 3),
            "detail": f"tests {passes}/{total} verts" if total else str(tests.get("resume", "tests"))[:80]}


def juger_livraison(*, tests, violations=(), textes=(), tokens_consommes: int = 0,
                    plafond_tokens: int = PLAFOND_TOKENS_DEFAUT, seuil: float = SEUIL_CERTIFIE) -> VerdictJuge:
    """Quatre critères éliminatoires pondérés ; certifié si tous passent et score >= seuil."""
    violations, secrets = list(violations or ()), detecter_secrets_textes(textes)
    plafond = max(1, int(plafond_tokens))
    criteres = {
        "tests": _critere_tests(tests),
        "contrats": {"ok": not violations, "score": 1.0 / (1 + len(violations)),
                     "detail": "contrats respectés" if not violations else f"{len(violations)} violation(s) de contrat"},
        "secrets": {"ok": not secrets, "score": 0.0 if secrets else 1.0,
                    "detail": "0 secret" if not secrets else f"{len(secrets)} secret(s) : "
                    + ", ".join(sorted({n for n, _ in secrets}))},
        "budget": {"ok": 0 <= tokens_consommes <= plafond, "score": round(min(1.0, plafond / max(1, tokens_consommes)), 3),
                   "detail": f"{tokens_consommes} tokens <= plafond {plafond}" if tokens_consommes <= plafond
                   else f"budget dépassé : {tokens_consommes} > {plafond} tokens"},
    }
    score = round(sum(POIDS_CRITERES[k] * c["score"] for k, c in criteres.items()), 3)
    liste = [{"nom": k, "poids": POIDS_CRITERES[k], **c} for k, c in criteres.items()]
    return VerdictJuge(all(c["ok"] for c in liste) and score >= seuil, score, seuil, liste)


def exiger_livraison(**kwargs) -> VerdictJuge:
    verdict = juger_livraison(**kwargs)
    if not verdict.certifie:
        raise LivraisonBloquee(verdict)
    return verdict


def mesurer_tests(racine, cibles=()) -> dict:
    """pytest réel (sous-processus isolé de v1.31) résumé en {ok, passes, echecs, resume}."""
    from src.auto_reparation_locale import executer_pytest
    r = executer_pytest(Path(racine), list(cibles))
    compte = {m.group(2): int(m.group(1)) for m in re.finditer(r"(\d+) (passed|failed|error)", r["sortie"])}
    return {"ok": r["ok"], "passes": compte.get("passed", 0),
            "echecs": compte.get("failed", 0) + compte.get("error", 0), "resume": r["resume"]}


# ------------------------------------------------------------------------------------ CLI

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.routeur_finops_juge", description=__doc__.splitlines()[0])
    parser.add_argument("--racine", default=".")
    parser.add_argument("--index", default=None)
    parser.add_argument("--cible", action="append", required=True, help="symbole ou fichier (répétable)")
    parser.add_argument("--benchmark", action="store_true", help="gain contre la lecture aveugle vers Opus")
    parser.add_argument("--sonder-local", action="store_true", help="vérifie le serveur Vulkan local")
    parser.add_argument("--json", action="store_true")
    a = parser.parse_args(argv)
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(encoding="utf-8", errors="replace")
    local = vulkan_local_disponible() if a.sonder_local else True
    if a.benchmark:
        sortie = benchmark_routage(a.racine, a.cible, a.index, local)
    else:
        sortie = [d.en_dict() for d in router_cibles(a.racine, a.cible, a.index, local)]
    if a.json:
        print(json.dumps(sortie, ensure_ascii=False, indent=2, default=str))
    elif a.benchmark:
        print(f"Benchmark routage · {sortie['cibles']} cibles, {sortie['fichiers_lus_en_aveugle']} fichiers aveugles")
        print(f"tokens {sortie['tokens_naifs']} -> {sortie['tokens_routes']} ({sortie['gain_tokens_pct']} %) · "
              f"coût relatif {sortie['cout_relatif_naif']} -> {sortie['cout_relatif_route']} "
              f"({sortie['gain_cout_pct']} %)")
        for d in sortie["decisions"]:
            print(f"  {d['palier']:<13} score {d['score']:>5} · {d['tokens']:>5} tokens · {d['cible']}")
    else:
        for d in sortie:
            print(f"{d['palier']:<13} {d['modele']:<22} effort={d['effort']:<8} p={d['profondeur']} "
                  f"budget={d['budget_tokens']:<5} exact={d['budget_exact']:<5} score={d['score']:<5} "
                  f"structurel={d['score_structurel']:<5} {d['cible']} · {', '.join(d['raisons'] + d['signaux'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
