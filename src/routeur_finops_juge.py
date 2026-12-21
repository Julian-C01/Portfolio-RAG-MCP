"""Routeur FinOps et Juge Qualité Multi-Critères (v1.34) : 0 token LLM pour décider, < 50 ms par cible.

1. **Classifieur déterministe** : pour chaque cible (symbole ou fichier), la Sonde AST (v1.30) mesure la
   complexité cyclomatique, la taille et le Blast Radius (appelants directs et transitifs, fichiers touchés,
   criticité, couverture par les tests). Un score borné choisit le couple (Modèle × Contexte) le moins cher qui
   reste sûr, dans l'ordre Local Vulkan (0 €) -> Haiku -> Sonnet -> Opus ; le contexte (profondeur et budget de
   tokens du sous-graphe d'impact) grandit avec le palier. Règles dures : un symbole CRITIQUE va au moins sur
   Sonnet, un symbole CRITIQUE sans test va sur Opus ; un palier local indisponible escalade vers Haiku.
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

VERSION = "1.34"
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


def _source_symbole(sonde: Sonde, s: dict) -> str:
    lignes = sonde._lire(s["chemin"]).splitlines()
    return "\n".join(lignes[max(0, int(s["debut"]) - 1):int(s["fin"] or s["debut"])])


def mesurer_cible(sonde: Sonde, cible: str) -> dict:
    """Complexité AST et Blast Radius agrégés sur les symboles résolus (3 au plus, comme le sous-graphe)."""
    symboles = sonde.resoudre_cible(cible)
    fichier_entier = bool(symboles) and len({s["chemin"] for s in symboles}) == 1 \
        and cible.strip().replace("\\", "/") == symboles[0]["chemin"]
    retenus = symboles if fichier_entier else symboles[:3]
    m = {"resolus": len(symboles), "complexite": 0, "lignes": 0, "directs": 0, "appelants": 0, "fichiers": set(),
         "criticite": "FAIBLE", "tests": set()}
    for s in retenus:
        if s["type"] not in ("fonction", "methode", "classe", "fonction_sql", "vue", "declencheur"):
            continue
        m["complexite"] = max(m["complexite"], complexite_cyclomatique(_source_symbole(sonde, s)))
        m["lignes"] += max(1, int(s["fin"] or s["debut"]) - int(s["debut"]) + 1)
        rayon = sonde.rayon_explosion(s)
        m["directs"] = max(m["directs"], rayon["directs"])
        m["appelants"] += rayon["directs"] + rayon["indirects"]
        m["fichiers"] |= set(rayon["fichiers"]) | {s["chemin"]}
        m["tests"] |= set(rayon["tests"])
        if RANG_CRITICITE[rayon["criticite"]] > RANG_CRITICITE[m["criticite"]]:
            m["criticite"] = rayon["criticite"]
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


def router(m: dict, cible: str = "", local_disponible: bool = True) -> Decision:
    """Couple (Modèle × Contexte) le moins cher compatible avec le score et les règles dures."""
    score, raisons = score_complexite(m)
    rang = next(i for i, p in enumerate(PALIERS) if score < p.score_max)
    if m["criticite"] == "CRITIQUE":
        plancher = INDEX_PALIER["opus"] if not m["tests"] else INDEX_PALIER["sonnet"]
        if rang < plancher:
            rang = plancher
            raisons.append("règle dure : CRITIQUE" + (" sans test -> opus" if not m["tests"] else " -> sonnet"))
    if not m["resolus"]:
        raisons.append("cible introuvable : contexte minimal")
    if rang == INDEX_PALIER["local_vulkan"] and not local_disponible:
        rang = INDEX_PALIER["haiku"]
        raisons.append("serveur Vulkan local indisponible -> haiku")
    p = PALIERS[rang]
    mesures = {**m, "nb_fichiers": len(m["fichiers"]), "nb_tests": len(m["tests"])}
    return Decision(cible, p.nom, p.modele, p.profondeur, p.budget_tokens, score, raisons, mesures)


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
            print(f"{d['palier']:<13} {d['modele']:<22} p={d['profondeur']} budget={d['budget_tokens']:<5} "
                  f"score={d['score']:<5} {d['cible']} · {', '.join(d['raisons'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
