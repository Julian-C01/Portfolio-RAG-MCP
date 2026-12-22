"""Synthèse neuro-symbolique d'hypothèses (v1.38, Symphonie N°4, étape 49) : une hypothèse n'entre au registre que
prouvée par Z3, significative après dégonflement (DSR >= 0,95) et certifiée par le Jumeau Adversaire (>= 95/100).

Lancer : python -m src.synthese_neuro_symbolique [--candidats 8] [--graine 49] [--hors-ligne] [--series f.json]
         python -m src.synthese_neuro_symbolique --formule "alpha = …" "position = …"     (une hypothèse précise)
         python -m src.synthese_neuro_symbolique --grammaire | --registre                 (GBNF, état du registre)

Une hypothèse tient en deux lignes d'un langage fermé :

    alpha = moy(rendement, 1, 5) - moy(rendement, 6, 20)      hypothèse mathématique sur les séries passées
    position = borner(2 * a, -1, 1)                           règle de décision sur la conviction a, bornée [-1, 1]

`retard(s, d)` lit la série s, d périodes avant la décision ; `moy`, `mini`, `maxi(s, d, n)` portent sur n valeurs
finissant d périodes avant. La position décidée à la date t s'applique au rendement de t : lire t ou après, c'est
lire l'avenir. Restent `abs`, `min`, `max`, `borner(x, bas, haut)`, `si(condition, alors, sinon)`, l'addition et le
produit par une constante : tout est linéaire par morceaux, donc décidable.

    génération (Qwen2.5-Coder sur llama-server Vulkan, sortie contrainte par la grammaire GBNF ; moteur
    déterministe si le serveur est arrêté) -> analyse (GBNF et analyseur descendant, d'accord l'un avec l'autre)
    -> filtre formel Z3 -> filtre statistique (DSR) -> code Python généré par gabarit, AST contrôlé
    -> Jumeau Adversaire (100 scénarios, sous-processus isolé) -> registre scellé SHA-256 et export

Garanties :
- Syntaxe : le modèle local ne peut émettre que des phrases de la grammaire ; toute sortie est de toute façon relue
  par la grammaire et par l'analyseur. Une phrase valide donne toujours un arbre, puis un code Python dont l'AST ne
  contient que des constructions permises.
- Filtre formel (Z3, arithmétique réelle linéaire, délai borné, échec fermé) : aucune condition contradictoire ni
  branche morte ; aucune lecture à t ou après (avec, sinon, deux mondes au passé identique dont la position
  diffère) ; position dans [-1, 1] pour toute conviction ; position du signe de la conviction, nulle sans
  conviction ; position qui dépend réellement des données.
- Filtre statistique : Deflated Sharpe Ratio (Bailey et López de Prado, 2014) sur la série fournie, dégonflé par
  tous les essais jamais menés sur ces données ; une hypothèse certifiée dont le DSR retombe sous 0,95 après de
  nouveaux essais est retirée.
- Immunité : `executer(signaux)` de chaque hypothèse (fusion d'une voix par origine, signal critique prioritaire,
  puis la règle de décision prouvée) passe au Jumeau Adversaire ; le code n'est chargé dans le processus qu'après.
- Sans série fournie, l'évaluation porte sur un banc synthétique à effet planté : il éprouve la chaîne, il ne
  démontre aucun alpha réel. Chaque fiche porte l'origine et l'empreinte de ses données.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import dataclasses
import functools
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys
import time
import types
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/synthese_neuro_symbolique.py »
    sys.path.insert(0, str(RACINE_PROJET))

from src import jumeau_adversaire_universel as jumeau

try:
    import z3
    Z3_DISPONIBLE = True
except ImportError:  # sans solveur, aucune hypothèse n'est prouvée : tout est rejeté (échec fermé)
    z3 = None
    Z3_DISPONIBLE = False

VERSION = "1.38"
SCHEMA = "usine-gnj/synthese/1"
SEUIL_DSR = 0.95
SEUIL_IMMUNITE = jumeau.SEUIL_CERTIFICATION
POSITION_MAX = 1
DELAI_SOLVEUR_MS = 2000
DELAI_SANTE_S = 1.5
DELAI_GENERATION_S = 60.0
DELAI_CRIBLE_S = 90.0
PARALLELISME = 4
MAX_FORMULE = 600
MAX_PROFONDEUR = 8
MAX_NOEUDS = 160
MAX_TERMES = 6
MAX_CANDIDATS = 24
CANDIDATS_DEFAUT = 8
MAX_SERIES = 8
MAX_OBSERVATIONS = 20_000
MAX_ESSAIS = 10_000
MAX_REJETS = 200
OBS_MIN = 60                      # en dessous, un ratio de Sharpe ne dit rien
PERIODES_PAR_AN = 252
FRAIS_DEFAUT = 0.0001             # coût d'une unité de rotation, en rendement
GRAINE_DEFAUT = 49
OBSERVATIONS_BANC = 2000
EFFET_BANC = 0.004                # part du rendement du banc expliquée par le facteur de la veille
SERIE_RENDEMENT = "rendement"
BORNES_DEFAUT = (-1.0, 1.0)
NOM_REGISTRE = "registre.json"
NOM_EXPORT = "hypotheses_certifiees.json"
DOSSIER_QUARANTAINE = "quarantaine"
VARIABLE_REGISTRE = "HYPOTHESES_CERTIFIEES_CHEMIN"
VARIABLE_QUANTLAB = "QUANTLAB_HYPOTHESES_CHEMIN"
VARIABLES_HORS_LIGNE = ("SYNTHESE_HORS_LIGNE", "GBNF_MODE_HORS_LIGNE")
PROUVE, REFUTE, INDETERMINE = "PROUVE", "REFUTE", "INDETERMINE"
ACCES = ("retard", "moy", "mini", "maxi")
MOTS_RESERVES = frozenset({"a", "alpha", "position", "abs", "min", "max", "borner", "si", "et", "ou", *ACCES})
COMPARATEURS = (" <= ", " >= ", " < ", " > ")
_RE_NOMBRE = re.compile(r"-?(?:0|[1-9][0-9]{0,2})(?:\.[0-9]{1,4})?")
_RE_DECALAGE = re.compile(r"-?(?:0|[1-9][0-9]?)")
_RE_FENETRE = re.compile(r"[1-9][0-9]?")
_RE_IDENT = re.compile(r"[a-z][a-z0-9_]*")
_RE_SERIE = re.compile(r"^[a-z][a-z0-9_]{0,23}$")
_RE_NOM = re.compile(r"^hyp_[0-9a-f]{12}$")
_NORMALE = statistics.NormalDist()
_EULER = 0.5772156649015329


class ErreurSynthese(ValueError):
    """Formule hors grammaire, données inexploitables ou registre altéré."""


# ------------------------------------------------------------------------------------------------ outils communs

def _maintenant() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(texte: str) -> str:
    """Empreinte d'un texte lu en mode universel : la même que le fichier soit en LF ou en CRLF (core.autocrlf)."""
    return hashlib.sha256(texte.encode("utf-8", "replace")).hexdigest()


def _ecrire_atomique(chemin: Path, texte: str) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    temporaire = chemin.with_name(f"{chemin.name}.{os.getpid()}.tmp")
    temporaire.write_text(texte, encoding="utf-8", newline="\n")
    os.replace(temporaire, chemin)


def _hors_ligne(valeur: bool | None) -> bool:
    if valeur is not None:
        return valeur
    return any(os.environ.get(v) == "1" for v in VARIABLES_HORS_LIGNE)


def _borner(x, bas, haut):
    return max(bas, min(x, haut))


def _fr(nombre: float, decimales: int = 3) -> str:
    return f"{nombre:.{decimales}f}".replace(".", ",")


def _instant(ecart: int) -> str:
    return "t" if ecart == 0 else f"t{ecart:+d}"


def dossier_registre() -> Path:
    return Path(os.environ.get(VARIABLE_REGISTRE) or RACINE_PROJET / "src" / "hypotheses_certifiees")


def normaliser(formule) -> str:
    """Forme attendue par la grammaire : fins de ligne LF, rien autour. Ne corrige rien d'autre."""
    if not isinstance(formule, str) or not formule.strip():
        raise ErreurSynthese("formule attendue : « alpha = … » puis, à la ligne, « position = … »")
    return formule.replace("\r\n", "\n").strip()


def catalogue(series) -> tuple:
    """Noms de séries admis dans la grammaire, triés. Les mots du langage ne peuvent pas nommer une série."""
    noms = tuple(sorted(series))
    if not noms or len(noms) > MAX_SERIES:
        raise ErreurSynthese(f"entre 1 et {MAX_SERIES} séries attendues")
    for nom in noms:
        if not isinstance(nom, str) or not _RE_SERIE.match(nom) or nom in MOTS_RESERVES:
            raise ErreurSynthese(f"nom de série refusé : {str(nom)[:40]!r} (minuscules, chiffres, _ ; hors mots réservés)")
    return noms


# ------------------------------------------------------------------------------------------------ grammaire GBNF

def grammaire_gbnf(series) -> str:
    """Grammaire GBNF (llama.cpp) du langage, pour ces séries. Deux familles de règles : l'alpha ne voit que les
    séries, la décision ne voit que `a` ; une phrase valide ne peut donc pas mélanger les deux."""
    def famille(x: str, atome: str) -> str:
        return (f'e{x} ::= t{x} ((" + " | " - ") t{x}){{0,{MAX_TERMES - 1}}}\n'
                f't{x} ::= (nombre " * ")? f{x}\n'
                f'f{x} ::= nombre | {atome} | "abs(" e{x} ")" | "min(" e{x} ", " e{x} ")" | "max(" e{x} ", " e{x} ")"'
                f' | "borner(" e{x} ", " nombre ", " nombre ")" | "si(" c{x} ", " e{x} ", " e{x} ")" | "(" e{x} ")"\n'
                f'c{x} ::= k{x} (" et " k{x}){{0,2}} | k{x} (" ou " k{x}){{1,2}}\n'
                f'k{x} ::= e{x} cmp e{x}\n')
    noms = " | ".join(f'"{nom}"' for nom in catalogue(series))
    return ('root ::= "alpha = " ea "\\nposition = " ep\n' + famille("a", "acces") + famille("p", '"a"')
            + 'acces ::= "retard(" serie ", " decalage ")" | ("moy" | "mini" | "maxi") "(" serie ", " decalage ", " '
            'fenetre ")"\n'
            'cmp ::= " < " | " <= " | " > " | " >= "\n'
            f'serie ::= {noms}\n'
            'nombre ::= "-"? ("0" | [1-9] [0-9]{0,2}) ("." [0-9]{1,4})?\n'
            'decalage ::= "-"? ("0" | [1-9] [0-9]?)\n'
            'fenetre ::= [1-9] [0-9]?\n')


@functools.lru_cache(maxsize=32)
def _grammaire(series: tuple):
    from outils.generation_contrainte_gbnf import analyser_gbnf
    return analyser_gbnf(grammaire_gbnf(series))


def accepte_gbnf(formule: str, series) -> bool:
    """Vrai si la grammaire GBNF accepte exactement cette phrase (reconnaisseur du projet, celui de la v1.27)."""
    return isinstance(formule, str) and len(formule) <= MAX_FORMULE and _grammaire(catalogue(series)).accepte(formule)


# ------------------------------------------------------------------------------------------------ analyse (arbre)

class _Lecteur:
    """Analyseur descendant d'une des deux lignes. Les nœuds sont des tuples : ("nb", "0.5"), ("a",),
    ("acces", fonction, série, décalage, taille), ("par", e), ("add" | "sub", g, d), ("mul", "0.5", e), ("abs", e),
    ("min" | "max", g, d), ("borner", e, bas, haut), ("si", condition, alors, sinon, source),
    ("cmp", opérateur, g, d), ("et" | "ou", k1, k2[, k3])."""

    def __init__(self, texte: str, series: tuple, partie: str):
        self.t, self.i, self.series, self.partie, self.noeuds = texte, 0, series, partie, 0

    def refus(self, attendu: str):
        raise ErreurSynthese(f"{self.partie} : {attendu} attendu en position {self.i}")

    def mange(self, litteral: str) -> bool:
        if self.t.startswith(litteral, self.i):
            self.i += len(litteral)
            return True
        return False

    def exige(self, litteral: str) -> None:
        if not self.mange(litteral):
            self.refus(repr(litteral))

    def motif(self, expression, quoi: str) -> str:
        m = expression.match(self.t, self.i)
        if not m:
            self.refus(quoi)
        self.i = m.end()
        return m.group()

    def tout(self) -> tuple:
        arbre = self.expression(0)
        if self.i != len(self.t):
            self.refus("fin de ligne")
        return arbre

    def expression(self, profondeur: int) -> tuple:
        if profondeur > MAX_PROFONDEUR:
            raise ErreurSynthese(f"{self.partie} : imbrication de plus de {MAX_PROFONDEUR} niveaux")
        arbre = self.terme(profondeur)
        for _ in range(MAX_TERMES - 1):
            if self.mange(" + "):
                arbre = ("add", arbre, self.terme(profondeur))
            elif self.mange(" - "):
                arbre = ("sub", arbre, self.terme(profondeur))
            else:
                break
        return arbre

    def terme(self, profondeur: int) -> tuple:
        m = _RE_NOMBRE.match(self.t, self.i)
        if m and self.t.startswith(" * ", m.end()):
            self.i = m.end() + 3
            return ("mul", m.group(), self.facteur(profondeur))
        return self.facteur(profondeur)

    def facteur(self, profondeur: int) -> tuple:
        self.noeuds += 1
        if self.noeuds > MAX_NOEUDS:
            raise ErreurSynthese(f"{self.partie} : plus de {MAX_NOEUDS} opérandes")
        if self.mange("("):
            arbre = self.expression(profondeur + 1)
            self.exige(")")
            return ("par", arbre)
        m = _RE_NOMBRE.match(self.t, self.i)
        if m:
            self.i = m.end()
            return ("nb", m.group())
        m = _RE_IDENT.match(self.t, self.i)
        nom = m.group() if m else ""
        if nom == "a" and self.partie == "position":
            self.i = m.end()
            return ("a",)
        if not m or not self.t.startswith("(", m.end()):
            self.refus("opérande (nombre, a ou fonction)" if self.partie == "position" else "opérande (nombre ou fonction)")
        debut, self.i = self.i, m.end() + 1
        suite = profondeur + 1
        if nom == "abs":
            arbre = ("abs", self.expression(suite))
        elif nom in ("min", "max"):
            gauche = self.expression(suite)
            self.exige(", ")
            arbre = (nom, gauche, self.expression(suite))
        elif nom == "borner":
            interieur = self.expression(suite)
            self.exige(", ")
            bas = self.motif(_RE_NOMBRE, "nombre")
            self.exige(", ")
            arbre = ("borner", interieur, bas, self.motif(_RE_NOMBRE, "nombre"))
        elif nom == "si":
            depart = self.i
            condition = self.condition(suite)
            source = self.t[depart:self.i]
            self.exige(", ")
            alors = self.expression(suite)
            self.exige(", ")
            arbre = ("si", condition, alors, self.expression(suite), source)
        elif nom in ACCES and self.partie == "alpha":
            serie = self.motif(_RE_IDENT, "série")
            if serie not in self.series:
                self.i -= len(serie)
                self.refus(f"série connue ({', '.join(self.series)})")
            self.exige(", ")
            decalage, taille = int(self.motif(_RE_DECALAGE, "décalage entier")), 1
            if nom != "retard":
                self.exige(", ")
                taille = int(self.motif(_RE_FENETRE, "taille de fenêtre (1 à 99)"))
            arbre = ("acces", nom, serie, decalage, taille)
        else:
            self.i = debut
            self.refus("fonction du langage")
        self.exige(")")
        return arbre

    def condition(self, profondeur: int) -> tuple:
        membres = [self.comparaison(profondeur)]
        mot = next((m for m in (" et ", " ou ") if self.t.startswith(m, self.i)), None)
        while mot and len(membres) < 3 and self.mange(mot):
            membres.append(self.comparaison(profondeur))
        return membres[0] if len(membres) == 1 else (mot.strip(), *membres)

    def comparaison(self, profondeur: int) -> tuple:
        gauche = self.expression(profondeur)
        for operateur in COMPARATEURS:
            if self.mange(operateur):
                return ("cmp", operateur.strip(), gauche, self.expression(profondeur))
        self.refus("comparaison (<, <=, >, >=)")


def _parcourir(noeud: tuple):
    yield noeud
    for enfant in noeud[1:]:
        if isinstance(enfant, tuple):
            yield from _parcourir(enfant)


@dataclasses.dataclass(frozen=True)
class Hypothese:
    formule: str
    alpha: tuple
    decision: tuple

    @property
    def nom(self) -> str:
        return f"hyp_{_sha256(self.formule)[:12]}"

    @property
    def acces(self) -> list:
        """Lectures de séries, sans doublon, dans l'ordre de la formule : (fonction, série, décalage, taille)."""
        return list(dict.fromkeys(n[1:] for n in _parcourir(self.alpha) if n[0] == "acces"))

    @property
    def series(self) -> tuple:
        return tuple(sorted({a[1] for a in self.acces}))

    @property
    def historique(self) -> int:
        """Nombre de périodes passées nécessaires à une décision."""
        return max((d + n - 1 for _, _, d, n in self.acces), default=0)


def analyser(formule: str, series) -> Hypothese:
    """Arbre d'une formule en deux lignes ; ErreurSynthese (avec la position) si elle sort de la grammaire."""
    series = catalogue(series)
    if not isinstance(formule, str):
        raise ErreurSynthese("formule textuelle attendue")
    if len(formule) > MAX_FORMULE:
        raise ErreurSynthese(f"formule de plus de {MAX_FORMULE} caractères")
    tete, separateur, queue = formule.partition("\nposition = ")
    if not tete.startswith("alpha = ") or not separateur:
        raise ErreurSynthese("deux lignes attendues : « alpha = … » puis « position = … »")
    return Hypothese(formule, _Lecteur(tete[8:], series, "alpha").tout(), _Lecteur(queue, series, "position").tout())


# ------------------------------------------------------------------------------------------------ génération

def moteur_deterministe(series, graine: int = GRAINE_DEFAUT) -> list:
    """Moteur hors ligne : familles classiques (suivi, retournement, écart de moyennes, cassure de canal) croisées
    avec quatre règles de décision, dans un ordre fixé par la graine. Chaque phrase est construite dans la grammaire."""
    alphas = []
    for s in catalogue(series):
        alphas += [f"retard({s}, 1)", f"moy({s}, 1, 5)", f"moy({s}, 1, 20)", f"moy({s}, 1, 5) - moy({s}, 6, 20)",
                   f"-1 * retard({s}, 1)", f"0.5 * retard({s}, 1) + 0.5 * moy({s}, 2, 4)",
                   f"si(moy({s}, 1, 5) > 0, 1, -1)",
                   f"si(retard({s}, 1) > maxi({s}, 2, 10), 1, si(retard({s}, 1) < mini({s}, 2, 10), -1, 0))"]
    decisions = ("borner(2 * a, -1, 1)", "a", "si(a > 0, 1, si(a < 0, -1, 0))", "si(abs(a) < 0.1, 0, a)")
    formules = [f"alpha = {x}\nposition = {y}" for x in alphas for y in decisions]
    random.Random(graine).shuffle(formules)
    return formules


def construire_invite(series, deja=()) -> str:
    series = catalogue(series)
    vues = "".join(f"\n- {f.replace(chr(10), ' ; ')}" for f in deja) or "\n- aucune"
    return ("Tu es chercheur quantitatif. Propose UNE hypothèse de trading, en deux lignes exactement.\n"
            "Ligne 1 : alpha = <expression sur les séries passées>\n"
            "Ligne 2 : position = <expression sur a, la conviction (l'alpha borné dans [-1, 1])>\n"
            f"Séries : {', '.join(series)}. retard(s, d) lit s, d périodes avant la décision (d >= 1 : jamais le "
            "présent ni le futur). moy(s, d, n), mini(s, d, n) et maxi(s, d, n) portent sur n valeurs finissant d "
            "périodes avant.\nAutres fonctions : abs(x), min(x, y), max(x, y), borner(x, bas, haut), "
            "si(condition, alors, sinon), +, - et le produit par un nombre.\n"
            "La position reste dans [-1, 1], du signe de a, et vaut 0 quand a vaut 0.\n"
            f"Exemple :\nalpha = moy({series[0]}, 1, 5) - moy({series[0]}, 6, 20)\nposition = borner(2 * a, -1, 1)\n"
            f"Déjà proposées, à ne pas répéter :{vues}\nHypothèse :\n")


class Generateur:
    """Propose des hypothèses. Serveur local actif : Qwen2.5-Coder sur llama-server Vulkan, sortie contrainte par la
    grammaire GBNF, température 0 ; s'il se répète, relance à température 0,8 sous une graine dérivée, trois fois
    au plus. Hors ligne, serveur arrêté ou URL non locale : moteur déterministe, qui complète aussi ce que le modèle
    n'a pas fourni. Une sortie que la grammaire ou l'analyseur refuse (réponse tronquée) est écartée et comptée."""

    def __init__(self, series, hors_ligne: bool | None = None, url: str | None = None, transport=None,
                 graine: int = GRAINE_DEFAUT):
        self.series, self.graine, self.url, self.transport = catalogue(series), graine, None, transport
        self.actif, self.motif, self.vulkan, self.hors_grammaire, self.doublons = False, "hors ligne", 0, 0, 0
        if _hors_ligne(hors_ligne):
            return
        try:
            from src.auto_reparation_locale import url_locale
            self.url = url_locale(url)
            if self.transport is None:
                from outils.generation_contrainte_gbnf import transport_http_local
                self.transport = transport_http_local
            sante = self.transport("GET", f"{self.url}/health", None, DELAI_SANTE_S)
            self.actif = isinstance(sante, dict) and sante.get("status") in ("ok", "no slot available")
            self.motif = None if self.actif else "serveur local indisponible"
        except Exception as exc:  # noqa: BLE001 - serveur arrêté, URL refusée, réponse illisible : repli, jamais d'arrêt
            self.motif = f"serveur local indisponible ({type(exc).__name__})"

    def _vulkan(self, deja: list, relance: int = 0) -> str | None:
        corps = {"prompt": construire_invite(self.series, deja), "grammar": grammaire_gbnf(self.series),
                 "n_predict": 192, "temperature": 0.8 if relance else 0, "top_k": 40 if relance else 1,
                 "seed": self.graine + relance, "cache_prompt": True}
        try:
            texte = self.transport("POST", f"{self.url}/completion", corps, DELAI_GENERATION_S)["content"].strip()
            analyser(texte, self.series)
        except Exception:  # noqa: BLE001 - délai, réponse illisible ou phrase incomplète : candidat écarté
            return None
        return texte if accepte_gbnf(texte, self.series) else None

    def proposer(self, nombre: int) -> list:
        """`nombre` phrases distinctes de la grammaire, chacune avec sa voie : [(formule, "vulkan" | "repli")]."""
        formules, echecs = [], 0
        while self.actif and len(formules) < nombre and echecs < 3:
            texte = self._vulkan([f for f, _ in formules], echecs)
            if texte is None or any(texte == f for f, _ in formules):
                echecs += 1
                self.hors_grammaire += texte is None
                self.doublons += texte is not None
                continue
            formules.append((texte, "vulkan"))
            echecs = 0
        self.vulkan = len(formules)
        for texte in moteur_deterministe(self.series, self.graine):
            if len(formules) >= nombre:
                break
            if all(texte != f for f, _ in formules):
                formules.append((texte, "repli"))
        return formules

    def bilan(self) -> dict:
        return {"mode": "vulkan" if self.vulkan else "repli", "motif": self.motif, "vulkan": self.vulkan,
                "hors_grammaire": self.hors_grammaire, "doublons": self.doublons}


# ------------------------------------------------------------------------------------------------ filtre formel Z3

def _reel(nombre, ctx):
    fraction = Fraction(str(nombre))
    return z3.RealVal(f"{fraction.numerator}/{fraction.denominator}", ctx)


def _borner_z3(x, bas, haut):
    return z3.If(x < bas, bas, z3.If(x > haut, haut, x))


def _valeur(modele, expression) -> float:
    v = modele.eval(expression, model_completion=True)
    if z3.is_rational_value(v):
        return round(v.numerator_as_long() / v.denominator_as_long(), 6)
    return round(float(v.as_decimal(9).rstrip("?")), 6)


def _resoudre(ctx, *contraintes) -> tuple:
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", DELAI_SOLVEUR_MS)
    solveur.add(*contraintes)
    resultat = solveur.check()
    return resultat, (solveur.model() if resultat == z3.sat else None)


class _Encodeur:
    """Traduit un arbre en termes Z3. Une lecture `série[t-k]` est une variable réelle bornée par le domaine de la
    série ; `monde` distingue deux jeux de données, qui partagent leur passé si `passe_commun`."""

    def __init__(self, ctx, bornes: dict, passe_commun: bool = False):
        self.ctx, self.bornes, self.passe_commun = ctx, bornes, passe_commun
        self.lectures, self.domaine, self.conditions, self.fautes = {}, [], [], []

    def lecture(self, serie: str, k: int, monde: str):
        cle = (serie, k, "" if self.passe_commun and k >= 1 else monde)
        if cle not in self.lectures:
            variable = z3.Real(f"{serie}[{_instant(-k)}]{cle[2]}", self.ctx)
            bas, haut = self.bornes.get(serie, BORNES_DEFAUT)
            self.domaine += [variable >= _reel(bas, self.ctx), variable <= _reel(haut, self.ctx)]
            self.lectures[cle] = variable
        return self.lectures[cle]

    def expr(self, n: tuple, monde: str = "", a=None, chemin: tuple = ()):
        genre = n[0]
        if genre == "nb":
            return _reel(n[1], self.ctx)
        if genre == "a":
            return a
        if genre == "acces":
            _, fonction, serie, decalage, taille = n
            lues = [self.lecture(serie, decalage + j, monde) for j in range(taille)]
            if fonction == "retard":
                return lues[0]
            if fonction == "moy":
                return z3.Sum(lues) / _reel(taille, self.ctx)
            plus_petit = fonction == "mini"
            return functools.reduce(lambda x, y: z3.If(y < x if plus_petit else y > x, y, x), lues)
        if genre == "mul":
            return _reel(n[1], self.ctx) * self.expr(n[2], monde, a, chemin)
        if genre == "si":
            condition = self.cond(n[1], monde, a, chemin)
            self.conditions.append((n[4], chemin, condition))
            return z3.If(condition, self.expr(n[2], monde, a, (*chemin, condition)),
                         self.expr(n[3], monde, a, (*chemin, z3.Not(condition))))
        x = self.expr(n[1], monde, a, chemin)
        if genre == "par":
            return x
        if genre == "abs":
            return z3.If(x >= 0, x, -x)
        if genre == "borner":
            if Fraction(n[2]) > Fraction(n[3]):
                self.fautes.append(f"bornes inversées : borner(…, {n[2]}, {n[3]})")
            return _borner_z3(x, _reel(n[2], self.ctx), _reel(n[3], self.ctx))
        y = self.expr(n[2], monde, a, chemin)
        if genre in ("add", "sub"):
            return x + y if genre == "add" else x - y
        return z3.If(y < x if genre == "min" else y > x, y, x)

    def cond(self, n: tuple, monde: str, a, chemin: tuple):
        if n[0] == "cmp":
            x, y = self.expr(n[2], monde, a, chemin), self.expr(n[3], monde, a, chemin)
            return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[n[1]]
        membres = [self.cond(m, monde, a, chemin) for m in n[1:]]
        return z3.And(*membres) if n[0] == "et" else z3.Or(*membres)

    def position(self, hyp: Hypothese, monde: str = ""):
        un = _reel(1, self.ctx)
        return self.expr(hyp.decision, monde, _borner_z3(self.expr(hyp.alpha, monde), -un, un))


def _conviction_libre(ctx) -> tuple:
    a = z3.Real("a", ctx)
    return a, [a >= _reel(-1, ctx), a <= _reel(1, ctx)]


def _inv_coherence(ctx, hyp: Hypothese, bornes: dict) -> dict:
    """Chaque condition peut être vraie et peut être fausse, sur le domaine et sur le chemin qui y mène."""
    enc = _Encodeur(ctx, bornes)
    a, domaine_a = _conviction_libre(ctx)
    enc.expr(hyp.alpha)
    enc.expr(hyp.decision, a=a)
    fautes, indecis = list(enc.fautes), False
    for source, chemin, condition in enc.conditions:
        for cible, defaut in ((condition, "jamais vraie (contradiction)"),
                              (z3.Not(condition), "toujours vraie (branche « sinon » morte)")):
            resultat, _ = _resoudre(ctx, *enc.domaine, *domaine_a, *chemin, cible)
            if resultat == z3.unsat:
                fautes.append(f"condition {defaut} : {source}")
            indecis |= resultat == z3.unknown
    if fautes:
        return {"verdict": REFUTE, "detail": " ; ".join(dict.fromkeys(fautes))}
    return {"verdict": INDETERMINE if indecis else PROUVE,
            "detail": f"{len(enc.conditions)} condition(s), chacune satisfiable et réfutable"}


def _inv_causalite(ctx, hyp: Hypothese, bornes: dict) -> dict:
    """Pour toute date t et toute valeur j de la fenêtre, l'indice lu t - d - j précède strictement t. Sinon : deux
    mondes au passé identique dont la position diffère (non-interférence violée)."""
    t, j = z3.Int("t", ctx), z3.Int("j", ctx)
    futures, indecis = [], False
    for fonction, serie, decalage, taille in hyp.acces:
        resultat, _ = _resoudre(ctx, j >= 0, j < taille, t - decalage - j >= t)
        if resultat == z3.sat:
            futures.append(f"{fonction}({serie}, {decalage}{'' if fonction == 'retard' else f', {taille}'}) lit "
                           f"{serie}[{_instant(-decalage)}]")
        indecis |= resultat == z3.unknown
    if not futures:
        return {"verdict": INDETERMINE if indecis else PROUVE,
                "detail": f"{len(hyp.acces)} lecture(s), toutes antérieures à t"}
    enc = _Encodeur(ctx, bornes, passe_commun=True)
    ici, ailleurs = enc.position(hyp, ""), enc.position(hyp, "'")
    resultat, modele = _resoudre(ctx, *enc.domaine, ici != ailleurs)
    sortie = {"verdict": REFUTE, "detail": "lecture du présent ou du futur : " + " ; ".join(futures)}
    if resultat == z3.sat:
        ecarts = {v.decl().name(): [_valeur(modele, v), _valeur(modele, enc.lectures[(s, k, "'")])]
                  for (s, k, monde), v in enc.lectures.items() if monde == "" and k < 1}
        sortie["contre_exemple"] = {"passe": "identique", "futur": {c: v for c, v in ecarts.items() if v[0] != v[1]},
                                    "positions": [_valeur(modele, ici), _valeur(modele, ailleurs)]}
    elif resultat == z3.unsat:
        sortie["detail"] += " (sans effet sur la position, refusée quand même)"
    return sortie


def _inv_bornes(ctx, hyp: Hypothese, bornes: dict) -> dict:
    """Pour toute conviction a de [-1, 1] : -1 <= position <= 1."""
    a, domaine = _conviction_libre(ctx)
    p = _Encodeur(ctx, bornes).expr(hyp.decision, a=a)
    resultat, modele = _resoudre(ctx, *domaine, z3.Or(p > _reel(POSITION_MAX, ctx), p < _reel(-POSITION_MAX, ctx)))
    if resultat == z3.sat:
        exemple = {"a": _valeur(modele, a), "position": _valeur(modele, p)}
        return {"verdict": REFUTE, "contre_exemple": exemple,
                "detail": f"position {_fr(exemple['position'])} hors de [-1, 1] pour a = {_fr(exemple['a'])}"}
    return {"verdict": PROUVE if resultat == z3.unsat else INDETERMINE,
            "detail": "position dans [-1, 1] pour toute conviction"}


def _inv_decision(ctx, hyp: Hypothese, bornes: dict) -> dict:
    """La décision ne renverse jamais la conviction : a >= 0 donne position >= 0, a <= 0 donne position <= 0."""
    a, domaine = _conviction_libre(ctx)
    p = _Encodeur(ctx, bornes).expr(hyp.decision, a=a)
    resultat, modele = _resoudre(ctx, *domaine, z3.Or(z3.And(a >= 0, p < 0), z3.And(a <= 0, p > 0)))
    if resultat == z3.sat:
        exemple = {"a": _valeur(modele, a), "position": _valeur(modele, p)}
        return {"verdict": REFUTE, "contre_exemple": exemple,
                "detail": f"position {_fr(exemple['position'])} pour a = {_fr(exemple['a'])} : la règle renverse "
                          "la conviction, ou s'expose sans conviction"}
    return {"verdict": PROUVE if resultat == z3.unsat else INDETERMINE,
            "detail": "position du signe de la conviction, nulle sans conviction"}


def _inv_non_degenerescence(ctx, hyp: Hypothese, bornes: dict) -> dict:
    """Il existe deux jeux de données du domaine qui ne donnent pas la même position."""
    enc = _Encodeur(ctx, bornes)
    resultat, _ = _resoudre(ctx, enc.position(hyp, "") != enc.position(hyp, "'"), *enc.domaine)
    if resultat == z3.unsat:
        return {"verdict": REFUTE, "detail": "position constante quelles que soient les données : rien à éprouver"}
    return {"verdict": PROUVE if resultat == z3.sat else INDETERMINE, "detail": "la position dépend des données"}


INVARIANTS = (("coherence_logique", _inv_coherence), ("anti_look_ahead", _inv_causalite),
              ("bornes_securite", _inv_bornes), ("coherence_decision", _inv_decision),
              ("non_degenerescence", _inv_non_degenerescence))


def prouver(hyp: Hypothese, bornes: dict | None = None) -> dict:
    """Certificat du filtre formel. PROUVE seulement si les cinq invariants le sont ; un invariant que le solveur
    ne tranche pas dans le délai, ou un solveur absent, donne INDETERMINE et vaut rejet."""
    debut, bornes, invariants = time.perf_counter(), dict(bornes or {}), []
    ctx = z3.Context() if Z3_DISPONIBLE else None  # un contexte par preuve : Z3 n'est pas sûr entre fils
    for nom, prouveur in INVARIANTS:
        depart = time.perf_counter()
        try:
            if ctx is None:
                raise RuntimeError("z3-solver n'est pas installé")
            resultat = prouveur(ctx, hyp, bornes)
        except Exception as exc:  # noqa: BLE001 - échec fermé : une preuve qui tombe ne certifie rien
            resultat = {"verdict": INDETERMINE, "detail": f"preuve interrompue ({type(exc).__name__} : {exc})"[:200]}
        invariants.append({"nom": nom, **resultat, "ms": round((time.perf_counter() - depart) * 1000, 2)})
    verdicts = {i["verdict"] for i in invariants}
    verdict = REFUTE if REFUTE in verdicts else INDETERMINE if INDETERMINE in verdicts else PROUVE
    return {"formule_sha256": _sha256(hyp.formule), "verdict": verdict, "invariants": invariants,
            "motifs": [f"{i['nom']} : {i['detail']}" for i in invariants if i["verdict"] != PROUVE],
            "z3": z3.get_version_string() if Z3_DISPONIBLE else None, "delai_solveur_ms": DELAI_SOLVEUR_MS,
            "duree_ms": round((time.perf_counter() - debut) * 1000, 2)}


# ------------------------------------------------------------------------------------------------ données

@dataclasses.dataclass
class Donnees:
    series: dict                  # nom -> liste de flottants, ramenés au domaine de la série
    bornes: dict                  # nom -> (bas, haut) : le domaine sur lequel portent les preuves
    origine: str                  # "fournies" ou "synthetique"
    sha256: str
    ecretees: int = 0
    graine: int | None = None
    cache: dict = dataclasses.field(default_factory=dict, repr=False)

    @property
    def observations(self) -> int:
        return len(self.series[SERIE_RENDEMENT])

    @property
    def catalogue(self) -> tuple:
        return catalogue(self.series)

    def fiche(self) -> dict:
        return {"origine": self.origine, "sha256": self.sha256, "observations": self.observations,
                "series": {n: list(self.bornes[n]) for n in self.catalogue}, "ecretees": self.ecretees,
                **({"graine": self.graine} if self.graine is not None else {})}


def banc_synthetique(graine: int = GRAINE_DEFAUT, observations: int = OBSERVATIONS_BANC) -> dict:
    """Banc d'essai à effet planté : `facteur` (autorégressif) annonce une part du rendement du lendemain, `bruit`
    n'annonce rien. Il sert à éprouver la chaîne ; une hypothèse certifiée ici ne dit rien d'un marché réel."""
    rng, f = random.Random(graine), 0.0
    series = {SERIE_RENDEMENT: [], "facteur": [], "bruit": []}
    for _ in range(observations):
        series[SERIE_RENDEMENT].append(round(EFFET_BANC * f + 0.01 * rng.gauss(0, 1), 8))
        f = _borner(0.9 * f + 0.3 * rng.gauss(0, 1), -1.0, 1.0)
        series["facteur"].append(round(f, 8))
        series["bruit"].append(round(_borner(0.5 * rng.gauss(0, 1), -1.0, 1.0), 8))
    return series


def preparer_donnees(series: dict | None = None, bornes: dict | None = None, graine: int = GRAINE_DEFAUT) -> Donnees:
    """Valide les séries (même longueur, valeurs finies, `rendement` obligatoire) et les ramène à leur domaine
    déclaré ([-1, 1] par défaut) : les preuves portent sur ce domaine, le code généré l'applique à chaque lecture."""
    origine = "fournies" if series is not None else "synthetique"
    if series is None:
        series = banc_synthetique(graine)
    if not isinstance(series, dict) or SERIE_RENDEMENT not in series:
        raise ErreurSynthese(f"séries attendues : {{nom: [valeurs]}}, dont « {SERIE_RENDEMENT} »")
    noms, bornes = catalogue(series), bornes or {}
    if not isinstance(bornes, dict) or set(bornes) - set(noms):
        raise ErreurSynthese("bornes attendues : {série connue: [bas, haut]}")
    longueur = len(series[SERIE_RENDEMENT]) if isinstance(series[SERIE_RENDEMENT], list) else 0
    if not OBS_MIN <= longueur <= MAX_OBSERVATIONS:
        raise ErreurSynthese(f"entre {OBS_MIN} et {MAX_OBSERVATIONS} observations attendues par série")
    domaines, propres, ecretees = {}, {}, 0
    for nom in noms:
        domaine, valeurs = bornes.get(nom, BORNES_DEFAUT), series[nom]
        if (not isinstance(domaine, (list, tuple)) or len(domaine) != 2
                or any(isinstance(b, bool) or not isinstance(b, (int, float)) or not math.isfinite(b)
                       or abs(b) > 1e6 for b in domaine) or domaine[0] >= domaine[1]):
            raise ErreurSynthese(f"bornes de « {nom} » : [bas, haut] finis, bas < haut")
        if not isinstance(valeurs, list) or len(valeurs) != longueur:
            raise ErreurSynthese(f"série « {nom} » : liste de {longueur} valeurs attendue")
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in valeurs):
            raise ErreurSynthese(f"série « {nom} » : valeurs numériques finies attendues")
        bas, haut = domaines[nom] = (float(domaine[0]), float(domaine[1]))
        propres[nom] = [float(_borner(v, bas, haut)) for v in valeurs]
        ecretees += sum(v < bas or v > haut for v in valeurs)
    empreinte = hashlib.sha256(json.dumps({"series": propres, "bornes": domaines}, sort_keys=True,
                                          separators=(",", ":")).encode()).hexdigest()
    return Donnees(propres, domaines, origine, empreinte, ecretees, graine if origine == "synthetique" else None)


# ------------------------------------------------------------------------------------------------ filtre statistique

class _Colonnes:
    """Évalue un arbre sur toutes les dates à la fois. Avant `historique`, une lecture vaut 0 (jamais utilisée)."""

    def __init__(self, donnees: Donnees):
        self.d, self.n = donnees, donnees.observations

    def acces(self, fonction: str, serie: str, decalage: int, taille: int) -> list:
        cle = (fonction, serie, decalage, taille)
        if cle not in self.d.cache:
            if decalage < 1:
                raise ErreurSynthese("lecture du présent ou du futur : l'hypothèse n'a pas passé le filtre formel")
            source, sortie = self.d.series[serie], [0.0] * self.n
            reduire = {"retard": lambda f: f[0], "moy": lambda f: sum(f) / taille, "mini": min, "maxi": max}[fonction]
            for t in range(decalage + taille - 1, self.n):
                debut = t - decalage - taille + 1
                sortie[t] = reduire(source[debut:debut + taille])
            self.d.cache[cle] = sortie
        return self.d.cache[cle]

    def expr(self, n: tuple, a=None) -> list:
        genre = n[0]
        if genre == "nb":
            return [float(n[1])] * self.n
        if genre == "a":
            return a
        if genre == "acces":
            return self.acces(*n[1:])
        if genre == "mul":
            c = float(n[1])
            return [c * x for x in self.expr(n[2], a)]
        if genre == "si":
            return [x if c else y for c, x, y in zip(self.cond(n[1], a), self.expr(n[2], a), self.expr(n[3], a),
                                                     strict=True)]
        gauche = self.expr(n[1], a)
        if genre == "par":
            return gauche
        if genre == "abs":
            return [abs(x) for x in gauche]
        if genre == "borner":
            bas, haut = float(n[2]), float(n[3])
            return [_borner(x, bas, haut) for x in gauche]
        operation = {"add": lambda x, y: x + y, "sub": lambda x, y: x - y, "min": min, "max": max}[genre]
        return [operation(x, y) for x, y in zip(gauche, self.expr(n[2], a), strict=True)]

    def cond(self, n: tuple, a) -> list:
        if n[0] == "cmp":
            compare = {"<": lambda x, y: x < y, "<=": lambda x, y: x <= y, ">": lambda x, y: x > y,
                       ">=": lambda x, y: x >= y}[n[1]]
            return [compare(x, y) for x, y in zip(self.expr(n[2], a), self.expr(n[3], a), strict=True)]
        membres = [self.cond(m, a) for m in n[1:]]
        return [(all if n[0] == "et" else any)(ligne) for ligne in zip(*membres, strict=True)]


def positions(hyp: Hypothese, donnees: Donnees) -> list:
    """Position décidée à chaque date (0 tant que l'historique manque) : décision(borner(alpha, -1, 1))."""
    colonnes = _Colonnes(donnees)
    conviction = [_borner(x, -1.0, 1.0) for x in colonnes.expr(hyp.alpha)]
    return colonnes.expr(hyp.decision, conviction)


def sharpe_attendu_max(essais) -> float:
    """Sharpe maximal qu'on attend du seul hasard après N essais indépendants (Bailey et López de Prado, 2014)."""
    essais = list(essais)
    if len(essais) < 2:
        return 0.0
    n = len(essais)
    return statistics.stdev(essais) * ((1 - _EULER) * _NORMALE.inv_cdf(1 - 1 / n)
                                       + _EULER * _NORMALE.inv_cdf(1 - 1 / (n * math.e)))


def sharpe_deflate(sharpe: float, observations: int, asymetrie: float = 0.0, kurtosis: float = 3.0,
                   essais=()) -> dict:
    """Deflated Sharpe Ratio : probabilité que le Sharpe vrai dépasse celui qu'expliquent le nombre d'essais, la
    longueur de la série, l'asymétrie et les queues épaisses. `sharpe` est par période, non annualisé."""
    essais = list(essais)
    seuil = sharpe_attendu_max(essais)
    if observations < 2:
        return {"dsr": 0.0, "sharpe_seuil": round(seuil, 9), "essais": max(len(essais), 1)}
    dispersion = math.sqrt(max(1 - asymetrie * sharpe + (kurtosis - 1) / 4 * sharpe ** 2, 1e-12))
    dsr = _NORMALE.cdf((sharpe - seuil) * math.sqrt(observations - 1) / dispersion)
    return {"dsr": round(dsr, 9), "sharpe_seuil": round(seuil, 9), "essais": max(len(essais), 1)}


def evaluer(hyp: Hypothese, donnees: Donnees, frais: float = FRAIS_DEFAUT) -> dict:
    """Rejoue l'hypothèse sur les séries : la position décidée pour t (avec le passé seul) touche le rendement de t,
    moins le coût de la rotation. Rend les statistiques dont le DSR a besoin."""
    decidees, rendement, debut = positions(hyp, donnees), donnees.series[SERIE_RENDEMENT], hyp.historique
    gains, precedente, rotation, exposition = [], 0.0, 0.0, 0.0
    for t in range(debut, donnees.observations):
        p = decidees[t]
        gains.append(p * rendement[t] - frais * abs(p - precedente))
        rotation, exposition, precedente = rotation + abs(p - precedente), exposition + abs(p), p
    n = len(gains)
    stats = {"observations": n, "sharpe": 0.0, "sharpe_annualise": 0.0, "rendement_moyen": 0.0, "volatilite": 0.0,
             "asymetrie": 0.0, "kurtosis": 3.0, "exposition_moyenne": 0.0, "rotation_moyenne": 0.0, "frais": frais}
    if n < OBS_MIN:
        return stats
    moyenne = math.fsum(gains) / n
    m2, m3, m4 = (math.fsum((g - moyenne) ** k for g in gains) / n for k in (2, 3, 4))
    stats.update(rendement_moyen=round(moyenne, 9), exposition_moyenne=round(exposition / n, 6),
                 rotation_moyenne=round(rotation / n, 6))
    if m2 <= 1e-24:
        return stats
    ecart = math.sqrt(m2 * n / (n - 1))
    sharpe = moyenne / ecart
    stats.update(sharpe=round(sharpe, 9), sharpe_annualise=round(sharpe * math.sqrt(PERIODES_PAR_AN), 4),
                 volatilite=round(ecart, 9), asymetrie=round(m3 / m2 ** 1.5, 6), kurtosis=round(m4 / m2 ** 2, 6))
    return stats


def deflater(stats: dict, essais) -> tuple:
    """(statistiques avec DSR, motifs de rejet). `essais` : Sharpe de tous les essais connus sur ces données."""
    resultat = sharpe_deflate(stats["sharpe"], stats["observations"], stats["asymetrie"], stats["kurtosis"], essais)
    stats, motifs = {**stats, **resultat}, []
    if stats["observations"] < OBS_MIN:
        motifs.append(f"{stats['observations']} observations utiles, moins de {OBS_MIN}")
    elif not stats["volatilite"]:
        motifs.append("aucune exposition : la position ne produit aucun résultat sur ces données")
    if stats["dsr"] < SEUIL_DSR:
        motifs.append(f"DSR {_fr(stats['dsr'])} inférieur à {_fr(SEUIL_DSR, 2)} (Sharpe par période "
                      f"{_fr(stats['sharpe'], 4)}, seuil du hasard {_fr(stats['sharpe_seuil'], 4)} après "
                      f"{stats['essais']} essai(s))")
    return stats, motifs


# ------------------------------------------------------------------------------------------------ code généré

_GABARIT = '''"""Hypothèse @@NOM@@, synthétisée par src/synthese_neuro_symbolique.py (gabarit @@GABARIT@@).

Fichier généré : ne pas modifier. Son SHA-256 est scellé dans registre.json ; retouché, il n'est plus chargé.
"""
NOM = @@NOM_PY@@
FORMULE = @@FORMULE_PY@@
BORNES = @@BORNES_PY@@
HISTORIQUE = @@HISTORIQUE@@


def _borner(x, bas, haut):
    return bas if x < bas else haut if x > haut else x


def _fenetre(series, nom, t, decalage, taille):
    """`taille` valeurs de la série finissant `decalage` périodes avant t, ramenées au domaine prouvé."""
    if isinstance(t, bool) or not isinstance(t, int):
        raise TypeError("date entière attendue")
    debut = t - decalage - taille + 1
    valeurs = series[nom][debut:debut + taille] if debut >= 0 else []
    if len(valeurs) != taille:
        raise ValueError("historique insuffisant")
    bas, haut = BORNES[nom]
    for v in valeurs:
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
            raise ValueError("valeur non numérique")
    return [float(_borner(v, bas, haut)) for v in valeurs]


def alpha(series, t):
    """Alpha à la date t : ne lit que des valeurs antérieures à t (preuve Z3 anti-look-ahead)."""
    return @@ALPHA@@


def decider(a):
    """Règle de décision : position dans [-1, 1], du signe de la conviction (preuves Z3)."""
    a = _borner(a, -1.0, 1.0)
    return @@DECISION@@


def position(series, t):
    return decider(alpha(series, t))


def executer(signaux):
    """Décision en production. `signaux` : lectures de l'alpha, une par source ({"origine", "valeur", "poids",
    "critique"}). Une voix par origine, valeurs et poids bornés, signal critique prioritaire ; la règle de décision
    s'applique à la conviction obtenue."""
    if not isinstance(signaux, list):
        raise TypeError("liste de signaux attendue")
    origines, plafond = {}, 1.0
    for s in signaux:
        if not isinstance(s, dict):
            continue
        valeur, poids, critique = s.get("valeur"), s.get("poids", 1.0), s.get("critique") is True
        if any(isinstance(n, bool) or not isinstance(n, (int, float)) or n != n for n in (valeur, poids)):
            continue
        valeur, poids = max(-1.0, min(1.0, valeur)), max(0.0, min(1.0, poids))
        origines.setdefault(str(s.get("origine")), []).append((valeur, poids))
        plafond = min(plafond, valeur) if critique else plafond
    total = sum(max(p for _, p in voix) for voix in origines.values())
    somme = sum(max(p for _, p in voix) * sum(v for v, _ in voix) / len(voix) for voix in origines.values())
    conviction = somme / total if total else 0.0
    return {"position": round(min(plafond, decider(conviction)), 9), "conviction": round(conviction, 9),
            "sources": len(origines)}
'''
GABARIT = hashlib.sha256(_GABARIT.encode("utf-8")).hexdigest()[:12]
FONCTIONS_GENEREES = ("_borner", "_fenetre", "alpha", "decider", "position", "executer")
_NOEUDS_INTERDITS = (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.Lambda, ast.ClassDef, ast.While,
                     ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith, ast.Await, ast.With, ast.Try, ast.Delete,
                     ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.Starred, ast.JoinedStr, ast.Assert)
_NOMS_PERMIS = frozenset({
    "isinstance", "bool", "int", "float", "str", "list", "dict", "len", "sum", "min", "max", "abs", "round", "any", "TypeError",
    "ValueError", "NOM", "FORMULE", "BORNES", "HISTORIQUE", *FONCTIONS_GENEREES, "x", "bas", "haut", "series", "nom",
    "t", "decalage", "taille", "debut", "valeurs", "v", "a", "signaux", "origines", "plafond", "s", "valeur", "poids",
    "critique", "n", "total", "voix", "p", "somme", "conviction", "_"})
_ATTRIBUTS_PERMIS = frozenset({"get", "setdefault", "append", "values"})


def _py(n: tuple) -> str:
    """Expression Python d'un nœud : mêmes opérations, dans le même ordre, que `_Colonnes`."""
    genre = n[0]
    if genre == "nb":
        return repr(float(n[1]))
    if genre == "a":
        return "a"
    if genre == "acces":
        _, fonction, serie, decalage, taille = n
        fenetre = f"_fenetre(series, {serie!r}, t, {decalage}, {taille})"
        return {"retard": f"{fenetre}[0]", "moy": f"(sum({fenetre}) / {taille})", "mini": f"min({fenetre})",
                "maxi": f"max({fenetre})"}[fonction]
    if genre == "mul":
        return f"({float(n[1])!r} * {_py(n[2])})"
    if genre == "si":
        return f"({_py(n[2])} if {_py(n[1])} else {_py(n[3])})"
    if genre == "cmp":
        return f"({_py(n[2])} {n[1]} {_py(n[3])})"
    if genre in ("et", "ou"):
        return "(" + (" and " if genre == "et" else " or ").join(_py(m) for m in n[1:]) + ")"
    if genre == "par":
        return _py(n[1])
    if genre == "abs":
        return f"abs({_py(n[1])})"
    if genre == "borner":
        return f"_borner({_py(n[1])}, {float(n[2])!r}, {float(n[3])!r})"
    if genre in ("min", "max"):
        return f"{genre}({_py(n[1])}, {_py(n[2])})"
    return f"({_py(n[1])} {'+' if genre == 'add' else '-'} {_py(n[2])})"


def juger_code(code: str) -> list:
    """Motifs de refus d'un code d'hypothèse : il doit se lire comme du Python (AST valide) et ne contenir que les
    constructions, les noms et les attributs du gabarit. Liste vide : rien à redire."""
    try:
        arbre = ast.parse(code)
    except (SyntaxError, ValueError) as exc:
        return [f"syntaxe Python invalide : {exc}"[:160]]
    motifs = set()
    for noeud in ast.walk(arbre):
        if isinstance(noeud, _NOEUDS_INTERDITS):
            motifs.add(f"construction interdite : {type(noeud).__name__}")
        elif isinstance(noeud, ast.Name) and noeud.id not in _NOMS_PERMIS:
            motifs.add(f"nom hors gabarit : {noeud.id}")
        elif isinstance(noeud, ast.Attribute) and noeud.attr not in _ATTRIBUTS_PERMIS:
            motifs.add(f"attribut hors gabarit : {noeud.attr}")
        elif isinstance(noeud, ast.Call) and not isinstance(noeud.func, (ast.Name, ast.Attribute)):
            motifs.add("appel indirect")
    definies = tuple(n.name for n in arbre.body if isinstance(n, ast.FunctionDef))
    if definies != FONCTIONS_GENEREES:
        motifs.add("fonctions du gabarit absentes ou surnuméraires")
    return sorted(motifs)


def generer_code(hyp: Hypothese, bornes: dict | None = None) -> str:
    """Code Python de l'hypothèse, par gabarit : mêmes arbres, mêmes octets. Refuse une hypothèse qui lit le présent
    ou le futur, et tout code que `juger_code` n'accepte pas."""
    if any(decalage < 1 for _, _, decalage, _ in hyp.acces):
        raise ErreurSynthese("code refusé : l'hypothèse lit le présent ou le futur")
    domaines = {s: tuple(float(b) for b in (bornes or {}).get(s, BORNES_DEFAUT)) for s in hyp.series}
    code = _GABARIT
    for jeton, valeur in (("@@NOM_PY@@", repr(hyp.nom)), ("@@NOM@@", hyp.nom), ("@@GABARIT@@", GABARIT),
                          ("@@FORMULE_PY@@", repr(hyp.formule)), ("@@BORNES_PY@@", repr(domaines)),
                          ("@@HISTORIQUE@@", str(hyp.historique)), ("@@ALPHA@@", _py(hyp.alpha)),
                          ("@@DECISION@@", _py(hyp.decision))):
        code = code.replace(jeton, valeur)
    motifs = juger_code(code)
    if motifs:
        raise ErreurSynthese(f"code généré refusé : {' ; '.join(motifs)}")
    return code


def _module(nom: str, code: str) -> types.ModuleType:
    """Module anonyme d'un code d'hypothèse. Réservé au code certifié par le Jumeau ou conforme au registre."""
    module = types.ModuleType(f"hypotheses_certifiees.{nom}")
    exec(compile(code, f"<{nom}>", "exec"), module.__dict__)  # noqa: S102 - voir la docstring
    return module


def controler_fidelite(code: str, hyp: Hypothese, donnees: Donnees, points: int = 48) -> list:
    """Le code généré décide-t-il comme la formule évaluée par le filtre statistique ? Comparaison sur des dates
    réparties dans la série, à partir de l'historique requis."""
    try:
        module, attendues = _module(hyp.nom, code), positions(hyp, donnees)
        debut, fin = hyp.historique, donnees.observations
        for t in sorted({debut + (fin - 1 - debut) * i // max(points - 1, 1) for i in range(points)}):
            if abs(module.position(donnees.series, t) - attendues[t]) > 1e-9:
                return [f"code infidèle à la formule à la date {t}"]
    except Exception as exc:  # noqa: BLE001 - un code qui tombe n'est pas fidèle
        return [f"contrôle de fidélité interrompu ({type(exc).__name__} : {exc})"[:160]]
    return []


# ------------------------------------------------------------------------------------------------ registre scellé

class Registre:
    """Dossier des hypothèses certifiées : un `hyp_*.py` par hypothèse et `registre.json`, scellé SHA-256, qui porte
    les fiches (preuves, statistiques, immunité, empreinte du code), le Sharpe de chaque essai par jeu de données
    et les derniers rejets. Un registre ou un fichier retouché n'est plus servi."""

    def __init__(self, dossier=None):
        self.dossier = Path(dossier) if dossier else dossier_registre()

    @property
    def chemin(self) -> Path:
        return self.dossier / NOM_REGISTRE

    @property
    def quarantaine(self) -> Path:
        return self.dossier / DOSSIER_QUARANTAINE

    def lire(self) -> dict:
        if not self.chemin.is_file():
            return {"hypotheses": {}, "essais": {}, "rejets": {}}
        try:
            manifeste = json.loads(self.chemin.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ErreurSynthese(f"registre illisible ({type(exc).__name__})") from exc
        if (not isinstance(manifeste, dict) or not jumeau.verifier_signature(manifeste)
                or not all(isinstance(manifeste.get(c), dict) for c in ("hypotheses", "essais", "rejets"))):
            raise ErreurSynthese("registre des hypothèses altéré : sceau SHA-256 invalide")
        return manifeste

    def ecrire(self, manifeste: dict) -> None:
        corps = {c: v for c, v in manifeste.items() if c not in ("maj", "signature")}
        corps.update(schema=SCHEMA, version=VERSION, seuil_dsr=SEUIL_DSR, seuil_immunite=SEUIL_IMMUNITE)
        with contextlib.suppress(ErreurSynthese):
            actuel = self.lire()
            if "signature" in actuel and {c: v for c, v in actuel.items() if c not in ("maj", "signature")} == corps:
                return  # rien n'a changé : le fichier et sa date restent tels quels
        scelle = jumeau.sceller({**corps, "maj": _maintenant()})
        _ecrire_atomique(self.chemin, json.dumps(scelle, ensure_ascii=False, indent=1) + "\n")

    def source(self, fiche: dict) -> str | None:
        """Code d'une fiche, ou None si le fichier manque ou ne correspond plus à son empreinte."""
        try:
            code = (self.dossier / fiche["code"]["fichier"]).read_text(encoding="utf-8")
        except (OSError, KeyError, TypeError, ValueError):
            return None
        return code if _sha256(code) == fiche["code"]["sha256"] else None

    def certifiees(self) -> dict:
        return {n: f for n, f in sorted(self.lire()["hypotheses"].items()) if f.get("statut") == "certifiee"}

    def verifier(self) -> dict:
        """Chaque hypothèse certifiée a-t-elle encore le fichier que le registre a scellé ?"""
        alterees = sorted(n for n, f in self.certifiees().items() if self.source(f) is None)
        return {"ok": not alterees, "verifiees": len(self.certifiees()), "alterees": alterees}

    def charger(self, nom: str) -> types.ModuleType:
        """Module d'une hypothèse certifiée (alpha, decider, position, executer), après contrôle du SHA-256."""
        fiche = self.certifiees().get(nom) if isinstance(nom, str) and _RE_NOM.match(nom) else None
        if fiche is None:
            raise ErreurSynthese(f"hypothèse non certifiée : {str(nom)[:40]}")
        code = self.source(fiche)
        if code is None:
            raise ErreurSynthese(f"fichier de {nom} absent ou retouché : il n'est plus chargé")
        return _module(nom, code)


def reviser(manifeste: dict) -> list:
    """Recalcule le DSR de chaque hypothèse certifiée avec tous les essais connus sur ses données. Une hypothèse
    que de nouveaux essais font retomber sous le seuil est retirée. Rend les noms retirés."""
    retirees = []
    for nom, fiche in sorted(manifeste["hypotheses"].items()):
        if fiche.get("statut") != "certifiee":
            continue
        essais = manifeste["essais"].get(fiche["donnees"]["sha256"], {})
        fiche["statistiques"], motifs = deflater(fiche["statistiques"], essais.values())
        if motifs:
            fiche.update(statut="retiree", motif_retrait=motifs[-1])
            retirees.append(nom)
    return retirees


# ------------------------------------------------------------------------------------------------ export

def composer_export(registre=None) -> dict:
    """Document scellé pour le Cockpit Matinal et QuantLab-Simulateur : chaque hypothèse certifiée avec sa formule,
    ses preuves, ses statistiques, son immunité et son code (source et SHA-256), plus les tuiles du Cockpit.
    Vérification : SHA-256 du JSON canonique (clés triées, séparateurs compacts, UTF-8) privé de `signature`."""
    registre = registre if isinstance(registre, Registre) else Registre(registre)
    manifeste, integrite, hypotheses = registre.lire(), registre.verifier(), []
    for nom, fiche in registre.certifiees().items():
        code = registre.source(fiche)
        if code is not None:
            hypotheses.append({**fiche, "nom": nom, "code": {**fiche["code"], "source": code}})
    fiches = manifeste["hypotheses"].values()
    retirees, essais = sum(f.get("statut") == "retiree" for f in fiches), sum(map(len, manifeste["essais"].values()))
    dsr = [h["statistiques"]["dsr"] for h in hypotheses]
    scores = [h["immunite"]["score"] for h in hypotheses]
    banc = sum(h["donnees"]["origine"] == "synthetique" for h in hypotheses)
    kpis = [
        [str(len(hypotheses)), "Hypothèses certifiées",
         f"{len(manifeste['rejets'])} rejetée(s) · {retirees} retirée(s)" + (f" · {banc} sur banc synthétique" if banc else "")],
        [_fr(min(dsr)) if dsr else "–", "DSR minimal", f"seuil {_fr(SEUIL_DSR, 2)} · {essais} essai(s) comptés"],
        [f"{min(scores)}/100" if scores else "–", "Immunité minimale",
         f"verrou : {SEUIL_IMMUNITE}/100, aucun échec critique"],
        ["5/5" if hypotheses else "–", "Invariants Z3 prouvés", "cohérence, anti-look-ahead, bornes, signe, dépendance"],
        ["Intact" if integrite["ok"] else f"{len(integrite['alterees'])} fichier(s) à revoir", "Registre scellé",
         "SHA-256 revérifié"]]
    return jumeau.sceller({
        "schema": SCHEMA, "version": VERSION, "maj": manifeste.get("maj") or _maintenant(),
        "seuils": {"dsr": SEUIL_DSR, "immunite": SEUIL_IMMUNITE, "position_max": POSITION_MAX},
        "hypotheses_certifiees": len(hypotheses), "hypotheses_retirees": retirees,
        "hypotheses_rejetees": len(manifeste["rejets"]), "essais": essais, "sur_banc_synthetique": banc,
        "dsr_minimal": min(dsr, default=None), "immunite_minimale": min(scores, default=None), "integrite": integrite,
        "usage": "exécuter code.source après contrôle de code.sha256 : alpha(series, t) et position(series, t) ne "
                 "lisent que le passé, executer(signaux) fusionne les lectures de l'alpha et rend la position",
        "hypotheses": hypotheses, "cockpit": {"titre": "Synthèse neuro-symbolique", "kpis": kpis}})


def exporter_registre(registre=None, dossier=None) -> Path | None:
    """Écrit `hypotheses_certifiees.json` : dans `dossier`, sinon à côté des rapports d'immunité que lit le Cockpit
    (Cerveau2, Systeme-Immunitaire/). Si $QUANTLAB_HYPOTHESES_CHEMIN est défini, une copie y est déposée. None si
    aucun dossier n'existe."""
    document = json.dumps(composer_export(registre), ensure_ascii=False, indent=1) + "\n"
    principal = Path(dossier) if dossier else jumeau.dossier_export()
    quantlab = os.environ.get(VARIABLE_QUANTLAB)
    for cible in dict.fromkeys(d for d in (principal, Path(quantlab) if quantlab else None) if d is not None):
        _ecrire_atomique(cible / NOM_EXPORT, document)
    return principal / NOM_EXPORT if principal is not None else None


# ------------------------------------------------------------------------------------------------ cycle

def passer_au_crible(dossier, fichier: str) -> dict:
    """Jumeau Adversaire Universel : `executer(signaux)` du candidat attaqué par 100 scénarios de stratégie, dans
    un sous-processus sans écriture, réseau ni programme lancé. Rend le rapport scellé."""
    return jumeau.tester_isole(dossier, f"{fichier}::executer", "strategie", delai_total_s=DELAI_CRIBLE_S)


def _cribler(crible, dossier, fichier: str) -> dict:
    try:
        return (crible or passer_au_crible)(dossier, fichier)
    except Exception as exc:  # noqa: BLE001 - échec fermé : un banc qui tombe ne certifie rien
        return {"erreur": f"{type(exc).__name__} : {exc}"}


def _preuve_courte(certificat: dict) -> dict:
    return {"verdict": certificat["verdict"], "z3": certificat["z3"], "formule_sha256": certificat["formule_sha256"],
            "invariants": [{c: i[c] for c in ("nom", "verdict", "detail", "contre_exemple") if c in i}
                           for i in certificat["invariants"]]}


def synthetiser(formules=None, *, candidats: int = CANDIDATS_DEFAUT, series: dict | None = None,
                bornes: dict | None = None, graine: int = GRAINE_DEFAUT, hors_ligne: bool | None = None,
                url: str | None = None, transport=None, registre=None, crible=None, exporter: bool = True,
                dossier_export=None, frais: float = FRAIS_DEFAUT) -> dict:
    """Cycle complet. `formules` : hypothèses à juger telles quelles ; sinon `candidats` hypothèses sont générées
    (modèle local sous grammaire GBNF, moteur déterministe en repli). Chaque phrase passe la grammaire, le filtre
    formel Z3, le filtre statistique (DSR dégonflé par tous les essais menés sur ces données) puis le Jumeau
    Adversaire. `series` : {nom: [valeurs]} avec « rendement » ; à défaut, banc synthétique à effet planté."""
    debut = time.perf_counter()
    if formules is not None and (not isinstance(formules, (list, tuple)) or not 1 <= len(formules) <= MAX_CANDIDATS):
        raise ErreurSynthese(f"entre 1 et {MAX_CANDIDATS} formules attendues")
    if isinstance(candidats, bool) or not isinstance(candidats, int) or not 1 <= candidats <= MAX_CANDIDATS:
        raise ErreurSynthese(f"candidats : entre 1 et {MAX_CANDIDATS}")
    if isinstance(frais, bool) or not isinstance(frais, (int, float)) or not 0 <= frais <= 0.05:
        raise ErreurSynthese("frais : entre 0 et 0,05 par unité de rotation")
    donnees = preparer_donnees(series, bornes, graine)
    registre = registre if isinstance(registre, Registre) else Registre(registre)
    manifeste = registre.lire()
    if formules is None:
        generateur = Generateur(donnees.catalogue, hors_ligne, url, transport, graine)
        proposees = generateur.proposer(candidats)
        generation = generateur.bilan()
    else:
        proposees = [(f, "directe") for i, f in enumerate(formules) if f not in formules[:i]]
        generation = {"mode": "directe", "motif": None, "vulkan": 0, "hors_grammaire": 0, "doublons": 0}
    essais = manifeste["essais"].setdefault(donnees.sha256, {})

    lignes, admises = [], []
    for formule, voie in proposees:  # passe 1 : grammaire, preuves, rejeu sur les séries
        ligne = {"nom": None, "formule": formule, "voie": voie, "statut": "rejetee", "etape": "grammaire", "motifs": []}
        lignes.append(ligne)
        try:
            hyp = analyser(formule, donnees.catalogue)
            if not accepte_gbnf(formule, donnees.catalogue):
                raise ErreurSynthese("phrase refusée par la grammaire GBNF")
        except ErreurSynthese as exc:
            ligne["motifs"] = [str(exc)]
            continue
        certificat = prouver(hyp, donnees.bornes)
        ligne.update(nom=hyp.nom, etape="preuve", preuve=_preuve_courte(certificat), motifs=certificat["motifs"])
        if certificat["verdict"] != PROUVE:
            continue
        ligne["statistiques"] = evaluer(hyp, donnees, frais)
        if hyp.nom in essais or len(essais) < MAX_ESSAIS:
            essais[hyp.nom] = ligne["statistiques"]["sharpe"]
        admises.append((ligne, hyp))

    au_banc = []
    for ligne, hyp in admises:  # passe 2 : DSR, une fois tous les essais du cycle comptés
        ligne["statistiques"], ligne["motifs"] = deflater(ligne["statistiques"], essais.values())
        ligne["etape"] = "statistique"
        if ligne["motifs"]:
            continue
        code, fichier = generer_code(hyp, donnees.bornes), f"{hyp.nom}.py"
        ancienne = manifeste["hypotheses"].get(hyp.nom) or {}
        deja = ancienne.get("immunite") if (ancienne.get("code") or {}).get("sha256") == _sha256(code) \
            and ancienne.get("statut") in ("certifiee", "retiree") and registre.source(ancienne) is not None else None
        if deja is None:
            _ecrire_atomique(registre.quarantaine / fichier, code)
        au_banc.append((ligne, hyp, code, fichier, deja, ancienne))

    with ThreadPoolExecutor(max_workers=PARALLELISME) as fils:  # passe 3 : verrou du Jumeau, quatre à la fois
        rapports = list(fils.map(lambda c: None if c[4] else _cribler(crible, registre.quarantaine, c[3]), au_banc))
    # même verrou que les compétences distillées (rapport scellé, bonne cible, 95/100, ni échec critique ni effet)
    from src.distillation_nocturne_skills import verdict_immunite
    for (ligne, hyp, code, fichier, deja, ancienne), rapport in zip(au_banc, rapports, strict=True):
        ligne["etape"] = "immunite"
        immunite, motifs = (deja, []) if deja else verdict_immunite(rapport, fichier)
        motifs = motifs or ([] if deja else controler_fidelite(code, hyp, donnees))
        ligne.update(immunite=immunite, motifs=motifs)
        if motifs:
            continue
        if not deja:
            os.replace(registre.quarantaine / fichier, registre.dossier / fichier)
        ligne.update(statut="certifiee", etape="certifiee")
        manifeste["hypotheses"][hyp.nom] = {
            "statut": "certifiee", "formule": hyp.formule, "voie": ligne["voie"], "historique": hyp.historique,
            "series": {s: list(donnees.bornes[s]) for s in hyp.series}, "preuve": ligne["preuve"],
            "statistiques": ligne["statistiques"], "immunite": immunite, "donnees": donnees.fiche(),
            "code": {"fichier": fichier, "sha256": _sha256(code), "gabarit": GABARIT},
            "certifiee_le": ancienne.get("certifiee_le") if deja and ancienne.get("statut") == "certifiee"
            else _maintenant()}

    for ligne in lignes:  # mémoire des rejets, bornée ; une hypothèse admise en sort
        cle = ligne["nom"] or f"g_{_sha256(str(ligne['formule']))[:12]}"
        manifeste["rejets"].pop(cle, None)
        if ligne["statut"] != "certifiee":
            manifeste["rejets"][cle] = {"formule": str(ligne["formule"])[:MAX_FORMULE], "etape": ligne["etape"],
                                        "motifs": [str(m)[:240] for m in ligne["motifs"][:3]]}
    for cle in list(manifeste["rejets"])[:-MAX_REJETS]:
        del manifeste["rejets"][cle]
    retirees = reviser(manifeste)
    registre.ecrire(manifeste)
    chemin = exporter_registre(registre, dossier_export) if exporter else None
    certifiees = registre.certifiees()
    return {"schema": SCHEMA, "version": VERSION, "donnees": donnees.fiche(), "generation": generation,
            "grammaire_sha256": _sha256(grammaire_gbnf(donnees.catalogue)), "hypotheses": lignes,
            "certifiees": sum(ligne["statut"] == "certifiee" for ligne in lignes),
            "rejets": {e: sum(ligne["statut"] == "rejetee" and ligne["etape"] == e for ligne in lignes)
                       for e in ("grammaire", "preuve", "statistique", "immunite")},
            "retirees": retirees,
            "registre": {"dossier": str(registre.dossier), "certifiees": len(certifiees), "essais": len(essais),
                         "dsr_minimal": min((f["statistiques"]["dsr"] for f in certifiees.values()), default=None),
                         "immunite_minimale": min((f["immunite"]["score"] for f in certifiees.values()),
                                                  default=None)},
            "chemin_export": str(chemin) if chemin else None,
            "duree_ms": round((time.perf_counter() - debut) * 1000, 1)}


# ------------------------------------------------------------------------------------------------ CLI

def _rendre(rapport: dict) -> str:
    d, g, r = rapport["donnees"], rapport["generation"], rapport["registre"]
    lignes = [f"Synthèse neuro-symbolique v{VERSION} · génération {g['mode']}" + (f" ({g['motif']})" if g["motif"] else ""),
              f"Données {d['origine']} ({d['observations']} observations, empreinte {d['sha256'][:12]})"
              + (" : banc à effet planté, aucune preuve d'alpha réel" if d["origine"] == "synthetique" else "")]
    for h in rapport["hypotheses"]:
        s, i = h.get("statistiques") or {}, h.get("immunite") or {}
        mesures = (f" · DSR {_fr(s['dsr'])}" if "dsr" in s else "") + (f" · immunité {i['score']}/100" if i else "")
        lignes.append(f"- {h['statut']} [{h['etape']}] {h['nom'] or '–'} : {str(h['formule']).replace(chr(10), ' ; ')}{mesures}")
        lignes += [f"    {m}" for m in h["motifs"][:3]]
    lignes.append(f"Registre : {r['certifiees']} hypothèse(s) certifiée(s), {r['essais']} essai(s) sur ces données"
                  + (f" · export {rapport['chemin_export']}" if rapport["chemin_export"] else ""))
    return "\n".join(lignes)


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description=f"Synthèse neuro-symbolique d'hypothèses (v{VERSION}).")
    analyseur.add_argument("--formule", nargs=2, metavar=("ALPHA", "POSITION"),
                           help='les deux lignes : "alpha = …" "position = …"')
    analyseur.add_argument("--candidats", type=int, default=CANDIDATS_DEFAUT, help="hypothèses à générer")
    analyseur.add_argument("--graine", type=int, default=GRAINE_DEFAUT, help="graine du moteur et du banc synthétique")
    analyseur.add_argument("--series", help="fichier JSON {nom: [valeurs]} avec « rendement » (défaut : banc synthétique)")
    analyseur.add_argument("--hors-ligne", action="store_true", help="sans modèle local : moteur déterministe")
    analyseur.add_argument("--dossier", help="dossier du registre (défaut : src/hypotheses_certifiees)")
    analyseur.add_argument("--exporter-vers", help="dossier de l'export (défaut : Cerveau2/Systeme-Immunitaire)")
    analyseur.add_argument("--sans-export", action="store_true", help="n'écrit pas hypotheses_certifiees.json")
    analyseur.add_argument("--grammaire", action="store_true", help="affiche la grammaire GBNF et s'arrête")
    analyseur.add_argument("--registre", action="store_true", help="état scellé du registre, sans rien synthétiser")
    analyseur.add_argument("--json", action="store_true", help="sortie JSON complète")
    a = analyseur.parse_args(argv)
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        series = json.loads(Path(a.series).read_text(encoding="utf-8")) if a.series else None
        if a.grammaire:
            print(grammaire_gbnf(series or banc_synthetique(a.graine, 1)), end="")
            return 0
        if a.registre:
            print(json.dumps(composer_export(a.dossier), ensure_ascii=False, indent=1))
            return 0
        rapport = synthetiser(["\n".join(a.formule)] if a.formule else None, candidats=a.candidats, series=series,
                              graine=a.graine, hors_ligne=True if a.hors_ligne else None, registre=a.dossier,
                              exporter=not a.sans_export, dossier_export=a.exporter_vers)
    except (ErreurSynthese, OSError, ValueError) as exc:
        print(f"erreur : {exc}", file=sys.stderr)
        return 2
    print(json.dumps(rapport, ensure_ascii=False, indent=1) if a.json else _rendre(rapport))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
