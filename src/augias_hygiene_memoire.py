"""Écuries d'Augias (v1.55, étape 66) — Travail V des 12 Travaux d'Hercule : nettoyage d'une base de connaissances
ou d'une mémoire épisodique, avec preuve qu'aucune connaissance critique n'est perdue.

Une mémoire qui grossit se remplit de redites, de faits expirés et de fragments illisibles. Les nettoyer à la légère
est pire que de les laisser : « le taux est de 10 % » et « le taux est de 20 % » se ressemblent à 90 %, et fondre
l'un dans l'autre efface un fait sans que personne le voie. Ce module ne retire que ce qu'il sait justifier, met à
part tout ce qu'il retire, et fait vérifier par Z3 que chaque connaissance protégée est encore lisible après coup.
Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et `z3-solver`.

Une entrée
----------
`id` et `texte`, puis, facultatifs : `type` (fait, contrainte, preuve, episode, procedure, note), `espace` (client,
projet), `cle_sujet`, `horodatage_iso`, `expire_le_iso` ou `ttl_jours`, `sources`, `niveau_autorite` (1 à 5),
`score_confiance` (0 à 1), `critique`, `ancre`, `active` (contrainte en vigueur, vrai par défaut), `dependances`,
`alias` (identifiants absorbés) et `meta` (libre). Un champ inconnu est refusé : « critiqe » retirerait sa protection
à une entrée sans rien dire.

Chaîne de traitement
--------------------
1. Protection. Sont protégés : les faits `critique` ou `ancre`, les contraintes actives, les preuves de moins de
   trente jours (ou sans date) et, de proche en proche, tout ce dont ils dépendent.
2. Élagage. PERIME (date d'expiration ou horizon dépassé), CORROMPU, BRUIT, FRAGMENT_VIDE, ORPHELINE (tout ce dont
   elle dérivait a disparu et elle ne cite aucune source). Une entrée protégée n'est jamais élaguée : elle est
   signalée.
3. Fusion, à l'intérieur d'un même espace, d'un même type et d'une même clé de sujet (et, pour un épisode, d'un même
   horodatage : le même événement deux jours différents fait deux épisodes) :
   - DOUBLON_EXACT : même texte, à la typographie près ;
   - QUASI_DOUBLON : même suite de mots, à la casse, aux accents, à la ponctuation et aux articles près ;
   - VERSION_ENRICHIE : tous les mots de l'une se retrouvent dans l'autre, dans l'ordre, et les similarités (Jaccard
     sur les mots, Jaccard sur les trigrammes, cosinus) passent leurs seuils. Les mots ajoutés ne portent ni nombre,
     ni symbole, ni nom propre, ni négation ou réserve ; la version gardée est au moins aussi récente (deux entrées
     sans date se valent), aussi bien sourcée et aussi durable.
   Un nombre, une unité, une négation ou un ordre de mots différents interdisent donc la fusion. La plus récente est
   gardée, puis la mieux sourcée ; à contenu égal, elle reçoit les sources des autres. Elle porte en `alias` les
   identifiants absorbés, qui restent lisibles. Une entrée protégée n'est absorbée que par un texte exactement égal.
4. Rétention. Des requêtes de contrôle (celles de l'appelant, sinon tirées des connaissances protégées) sont posées
   avant et après : la réponse d'avant doit rester parmi les premières.
5. Preuve (`CertificateurInvarianceZ3`). Z3 cherche une connaissance protégée qui ne serait plus lisible, sous son
   nom ou par alias, avec exactement le même texte, et un écart dans le décompte des entrées. UNSAT rend
   PURGE_CERTIFIEE_Z3 ; sinon PURGE_BLOQUEE_Z3 nomme les connaissances perdues et rien n'est touché.
6. Exécution. La base nettoyée est relue depuis ses octets et la preuve refaite dessus ; les entrées retirées vont
   en quarantaine, la base est remplacée d'un seul geste, le journal chaîné SHA-256 est complété. `restauration`
   défait une purge. Le module ne détruit jamais une quarantaine.

Limites
-------
- Pas de sens, seulement des mots : une paraphrase ou une faute de frappe n'est pas fusionnée. Elle est rendue parmi
  les `voisins`, à relire, avec les mots qui diffèrent (« prescription » et « proscription » en font partie).
- Une version enrichie remplace l'ancienne sur la foi de ses mots : un ajout anodin qui changerait le sens sans
  figurer parmi les réserves connues (`_RESERVES`) passe. La quarantaine garde l'ancienne ; `fusion_par_inclusion`
  à faux désactive cette fusion.
- La fusion garde le `meta` de l'entrée gardée ; celui des autres reste en quarantaine.
- La protection vaut ce que valent les champs : un fait important que rien ne marque `critique` n'est pas protégé.
- Les octets libérés sont mesurés ; les tokens sont estimés par la règle du projet (quatre caractères par token).
- Z3 raisonne sur des faits relevés en Python (lisible, même texte). Il prouve qu'aucune violation n'en découle, pas
  que le relevé est juste ; à l'exécution, le relevé est refait sur les octets à écrire.
- Le journal et les quarantaines sont scellés SHA-256, sans clé : ils montrent une altération, pas son auteur.

Banc : `python src/augias_hygiene_memoire.py --banc`.
"""
from __future__ import annotations

import argparse
import bisect
import contextlib
import functools
import hashlib
import heapq
import itertools
import json
import math
import os
import random
import re
import statistics
import sys
import threading
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from operator import attrgetter, itemgetter
from pathlib import Path
from typing import NamedTuple

import z3

RACINE_PROJET = Path(__file__).resolve().parents[1]
VERSION = "1.55"
SCHEMA = "usine-gnj/augias/1"
SCHEMA_QUARANTAINE = "usine-gnj/augias-quarantaine/1"
SCHEMA_JOURNAL = "usine-gnj/augias-journal/1"

SIMULATION, EXECUTION, RESTAURATION = "simulation", "execution", "restauration"
MODES = (SIMULATION, EXECUTION, RESTAURATION)
PURGE_CERTIFIEE_Z3 = "PURGE_CERTIFIEE_Z3"
PURGE_BLOQUEE_Z3 = "PURGE_BLOQUEE_Z3"
PURGE_BLOQUEE_RETENTION = "PURGE_BLOQUEE_RETENTION"
RIEN_A_PURGER = "RIEN_A_PURGER"
PURGE_RESTAUREE = "PURGE_RESTAUREE"
PURGE_EXECUTEE = "PURGE_EXECUTEE"

DOUBLON_EXACT, QUASI_DOUBLON, VERSION_ENRICHIE = "DOUBLON_EXACT", "QUASI_DOUBLON", "VERSION_ENRICHIE"
PERIME, CORROMPU, BRUIT, FRAGMENT_VIDE = "PERIME", "CORROMPU", "BRUIT", "FRAGMENT_VIDE"
ORPHELINE, DEMANDE = "ORPHELINE", "DEMANDE"
FUSIONS = (DOUBLON_EXACT, QUASI_DOUBLON, VERSION_ENRICHIE)
MOTIFS = (*FUSIONS, PERIME, CORROMPU, BRUIT, FRAGMENT_VIDE, ORPHELINE, DEMANDE)

PROTEGEE_PERIMEE, PROTEGEE_POLLUEE = "PROTEGEE_PERIMEE", "PROTEGEE_POLLUEE"
HORODATAGE_FUTUR, DEPENDANCE_ABSENTE = "HORODATAGE_FUTUR", "DEPENDANCE_ABSENTE"
TTL_SANS_DATE, ENCODAGE_A_REPARER = "TTL_SANS_DATE", "ENCODAGE_A_REPARER"
CARACTERES_ILLISIBLES = "CARACTERES_ILLISIBLES"

CRITIQUE, CONTRAINTE_ACTIVE = "CRITIQUE", "CONTRAINTE_ACTIVE"
PREUVE_RECENTE, SOUTIEN = "PREUVE_RECENTE", "SOUTIEN"
NATURES = (CRITIQUE, CONTRAINTE_ACTIVE, PREUVE_RECENTE, SOUTIEN)

INVARIANCE_CERTIFIEE_Z3 = "INVARIANCE_CERTIFIEE_Z3"
INVARIANCE_REFUTEE_Z3 = "INVARIANCE_REFUTEE_Z3"
PREUVE_INDETERMINEE = "PREUVE_INDETERMINEE"
DIVERGENCE_PREUVE = "DIVERGENCE_PREUVE"
SAT, UNSAT, INDETERMINE = "SAT", "UNSAT", "INDETERMINE"

VALEURS_DIFFERENTES, RESERVE_DIFFERENTE = "VALEURS_DIFFERENTES", "RESERVE_DIFFERENTE"
ORDRE_DIFFERENT, MOTS_DIFFERENTS, VERSION_NON_RETENUE = "ORDRE_DIFFERENT", "MOTS_DIFFERENTS", "VERSION_NON_RETENUE"

TYPES = ("fait", "contrainte", "preuve", "episode", "procedure", "note")
CHAMPS = frozenset({"id", "texte", "type", "espace", "cle_sujet", "horodatage_iso", "expire_le_iso", "ttl_jours",
                    "sources", "niveau_autorite", "score_confiance", "critique", "ancre", "active", "dependances",
                    "alias", "meta"})
MAX_ENTREES = 50_000
MAX_TEXTE = 20_000
MAX_NOM = 200
MAX_LISTE = MAX_ENTREES       # une entrée répétée mille fois laisse mille alias
MAX_JSON = 64_000_000
MAX_REQUETES = 256
MAX_MOTS_REQUETE = 8
MIN_MOTS_INCLUSION = 4
PLANCHER_JACCARD, PLANCHER_TRIGRAMMES, PLANCHER_COSINUS = 0.6, 0.5, 0.7   # en deçà, un couple n'est pas retenu
SEUIL_JACCARD, SEUIL_TRIGRAMMES, SEUIL_COSINUS = 0.75, 0.6, 0.85
SEUIL_VOISINAGE = 0.6
MAX_VOISINS_EXAMINES = 64
FENETRE_PREUVES_JOURS = 30
TOP_K = 5
CONTROLES_AUTOMATIQUES = 8
DETAILS_DEFAUT = 50
DELAI_Z3_MS = 10_000
US_PAR_JOUR = 86_400_000_000
TOLERANCE_FUTUR_US = 300_000_000
SANS_DATE = 1 << 62          # une preuve sans date se range après les autres : rien ne dit qu'elle est ancienne
GENESE = "0" * 64
GRAINE_BANC = 66
INSTANT_BANC = "2026-01-15T12:00:00+00:00"
BUDGET_MS = 5.0
VARIABLE_DOSSIER = "USINE_AUGIAS_CHEMIN"
NOM_BASE, NOM_JOURNAL, NOM_QUARANTAINE, NOM_VERROU = "base.jsonl", "journal.jsonl", "quarantaine", "verrou"

_EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECONDE = timedelta(microseconds=1)
_RE_PURGE = re.compile(r"aug-[0-9a-f]{16}")
_RE_ALNUM = re.compile(r"[^\W_]")
_RE_ILLISIBLE = re.compile("[\ufffd\ufffe\uffff\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff]")
_RE_MOJIBAKE = re.compile("Ã[\u0080-\u00bf\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u2013-\u203a€]|â€"
                          "|Â[\u00a0-\u00bf]")
_RE_REPETE = re.compile(r"([^\w\s])\1+")
_RE_SUITE = re.compile(r"([^\W_])\1{9,}")

# Typographie : ce qui ne change pas la lecture. Les insécables tombent avec `split`.
_TYPO = {0x2018: "'", 0x2019: "'", 0x201B: "'", 0x02BC: "'", 0x201C: '"', 0x201D: '"', 0x2026: "...", 0x2212: "-",
         **dict.fromkeys(range(0x2010, 0x2016), "-"),
         **dict.fromkeys((0xAD, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2065)))}
_RE_TYPO = re.compile("[" + "".join(map(chr, _TYPO)) + "]")
_RE_PREFIXE = re.compile(r"(?:pour rappel|pour mémoire|rappel|nota bene|nota|n\.b\.|nb|fyi|reminder)\s*:\s*",
                         re.IGNORECASE)
_RE_MOINS = re.compile(r"(?<![\w)%€$£])-\s*(?=\d)")
_RE_FOIS = re.compile(r"(?<=\d)\s*\*\s*(?=\d)|(?<=\w)\*(?=\w)")
_RE_JETON = re.compile(r"\d+(?:[.,:/-]\d+)+|(?<![\w.,])[.,]\d+|[^\W\d_]+'(?=\w)|\w+|[^\w\s]")
_RE_ACCENT = re.compile("(?<=[a-z])[\u0300\u0301\u0302\u0308\u0327]+")
_RE_NOM = re.compile(r"(?:(?<=[\w,;)] )|(?<=['-]))[A-ZÀ-ÖØ-Þ]\w*")
_NEUTRES = frozenset(".,;:!\"'«»`•·*-")
_ARTICLES = frozenset({"le", "la", "les", "Le", "La", "Les", "the", "The", "l'", "L'"})
_ELISIONS = {"n'": "ne", "d'": "de", "qu'": "que", "s'": "se", "j'": "je", "c'": "ce", "m'": "me", "t'": "te"}
_RESERVES = frozenset(re.findall(r"\w+", (
    "ne pas plus non sans sauf ni jamais aucun aucune hors excepte exceptee hormis sinon si uniquement seulement "
    "presque quasi quasiment partiellement partiel partielle peut peuvent pourrait pourraient devrait devraient "
    "projet provisoire provisoirement annule annulee abroge abrogee suspendu suspendue refuse refusee interdit "
    "interdite faux fausse errone erronee erreur avant apres jusque jusqu jusqua moins ancien ancienne ex contre "
    "contrairement rarement parfois eventuel eventuelle eventuellement autrefois impossible incomplet fin cesse "
    "arrete not no never without except unless if only almost may might could cancelled until before after former "
    "false partly nothing none")))


class ErreurAugias(ValueError):
    """Base, options ou quarantaine refusées ; rien n'a été modifié."""


# ------------------------------------------------------------------------------------------------ utilitaires
def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _sha256(donnees: str | bytes) -> str:
    return hashlib.sha256(donnees.encode() if isinstance(donnees, str) else donnees).hexdigest()


def _ligne(entree: dict) -> str:
    """Une entrée sur une ligne JSON, en clair ; en échappements si elle porte un demi-codet UTF-16 isolé."""
    try:
        ligne = json.dumps(entree, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        ligne.encode()
    except UnicodeEncodeError:
        ligne = json.dumps(entree, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurAugias(f"entrée non représentable en JSON : {exc}") from None
    return ligne


def estimer_tokens(texte: str) -> int:
    """Quatre caractères par token, comme partout dans le projet."""
    return -(-len(texte) // 4)


def _sans_doublon(paires: list) -> dict:
    objet = dict(paires)
    if len(objet) != len(paires):
        raise ErreurAugias("un champ apparaît deux fois dans le même objet JSON")
    return objet


def _constante_refusee(nom: str):
    raise ErreurAugias(f"{nom} n'est pas un nombre JSON")


def _analyser_json(texte: str | bytes, quoi: str):
    if len(texte) > MAX_JSON:
        raise ErreurAugias(f"{quoi} : {MAX_JSON} caractères au plus")
    try:
        return json.loads(texte, object_pairs_hook=_sans_doublon, parse_constant=_constante_refusee)
    except ErreurAugias as exc:
        raise ErreurAugias(f"{quoi} : {exc}") from None
    except (ValueError, RecursionError) as exc:
        raise ErreurAugias(f"{quoi} : JSON illisible ({exc})") from None


@functools.lru_cache(maxsize=65_536)
def _microsecondes(valeur: str) -> int:
    instant = datetime.fromisoformat(valeur)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    return (instant - _EPOQUE) // _MICROSECONDE


def _instant(valeur, champ: str, fin_de_jour: bool = False) -> int:
    """Microsecondes depuis 1970, UTC à défaut de fuseau. Une échéance donnée au jour court jusqu'à la fin du jour."""
    if not isinstance(valeur, str):
        raise ErreurAugias(f"{champ} : date ISO 8601 attendue")
    try:
        instant = _microsecondes(valeur)
    except (ValueError, OverflowError):
        raise ErreurAugias(f"{champ} : date ISO 8601 attendue, reçu {valeur[:40]!r}") from None
    return instant + US_PAR_JOUR if fin_de_jour and len(valeur) == 10 else instant


def _iso(us: int) -> str:
    return (_EPOQUE + timedelta(microseconds=us)).isoformat()


# ------------------------------------------------------------------------------------------- lecture d'un texte
def texte_exact(texte: str) -> str:
    """Le texte à la typographie près : apostrophes, tirets, espaces et caractères invisibles. Ni NFKC ni casse :
    « 10² » n'est pas « 102 », « mW » n'est pas « MW »."""
    if not texte.isascii():
        texte = unicodedata.normalize("NFC", texte)
        if _RE_TYPO.search(texte):
            texte = texte.translate(_TYPO)
    return " ".join(texte.split())


@functools.lru_cache(maxsize=262_144)
def _norme(jeton: str) -> str:
    """Forme comparable d'un jeton, vide s'il ne porte pas de sens (article, ponctuation)."""
    if jeton in _NEUTRES or jeton in _ARTICLES:
        return ""
    if any(map(str.isdigit, jeton)):
        return jeton                                    # nombre, date, référence : comparés tels quels
    forme = jeton.casefold()
    if not forme.isascii():
        forme = unicodedata.normalize("NFD", forme.replace("œ", "oe").replace("æ", "ae"))
        forme = unicodedata.normalize("NFC", _RE_ACCENT.sub("", forme))
    return _ELISIONS.get(forme) or forme.rstrip("'") or forme


def sequence(exact: str) -> tuple:
    """Suite des mots porteurs de sens, dans l'ordre. L'unité qui suit un nombre garde sa casse."""
    prefixe = _RE_PREFIXE.match(exact)
    if prefixe:
        exact = exact[prefixe.end():]
    if "-" in exact:
        exact = _RE_MOINS.sub("\u2212", exact)
    if "*" in exact:
        exact = _RE_FOIS.sub("\u00d7", exact)
    suite, apres_nombre = [], False
    for jeton in _RE_JETON.findall(exact):
        forme = _norme(jeton)
        if forme:
            if apres_nombre and len(jeton) <= 3 and forme.isalpha():
                forme = jeton if forme != jeton else forme
            suite.append(forme)
            apres_nombre = forme[-1].isdigit()
    return tuple(suite)


def _noms_propres(exact: str) -> frozenset:
    """Mots à majuscule ailleurs qu'en tête de phrase."""
    return frozenset(map(_norme, _RE_NOM.findall(exact)))


def _trigrammes(suite: tuple) -> set:
    texte = " ".join(suite)
    return {texte[i:i + 3] for i in range(max(1, len(texte) - 2))}


def similarites(a: tuple, b: tuple) -> dict:
    """Jaccard sur les mots, Jaccard sur les trigrammes de caractères et cosinus des fréquences de mots."""
    mots_a, mots_b, tri_a, tri_b = set(a), set(b), _trigrammes(a), _trigrammes(b)
    freq_a, freq_b = Counter(a), Counter(b)
    produit = sum(n * freq_b[mot] for mot, n in freq_a.items())
    norme = math.sqrt(sum(n * n for n in freq_a.values()) * sum(n * n for n in freq_b.values()))
    return {"jaccard": round(len(mots_a & mots_b) / max(1, len(mots_a | mots_b)), 4),
            "trigrammes": round(len(tri_a & tri_b) / max(1, len(tri_a | tri_b)), 4),
            "cosinus": round(produit / norme, 4) if norme else 0.0}


def _enrichit(courte: tuple, longue: tuple) -> tuple | None:
    """(similarités, mots ajoutés) si `longue` dit tout ce que dit `courte`, dans l'ordre, sans ajouter ni nombre, ni
    symbole, ni réserve. Les noms propres se jugent sur le texte des entrées, au moment du plan."""
    reste = iter(longue)
    if not all(mot in reste for mot in courte):
        return None
    ajouts = frozenset(Counter(longue) - Counter(courte))
    if any(mot in _RESERVES or not mot.isalpha() for mot in ajouts):
        return None
    mesures = similarites(courte, longue)
    if (mesures["jaccard"] < PLANCHER_JACCARD or mesures["trigrammes"] < PLANCHER_TRIGRAMMES
            or mesures["cosinus"] < PLANCHER_COSINUS):
        return None
    return mesures, ajouts


def examiner_texte(texte: str, suite: tuple, nommee: bool = False) -> tuple:
    """(motif de retrait ou None, signalement ou None). `nommee` : l'entrée a une clé de sujet, « ✅ » lui suffit."""
    if not _RE_ALNUM.search(texte) and not (nommee and texte.strip()):
        return FRAGMENT_VIDE, None
    alerte = None
    if not texte.isascii():
        illisibles = len(_RE_ILLISIBLE.findall(texte))
        if illisibles:
            visibles = len("".join(texte.split()))
            if (illisibles >= 3 and illisibles >= 0.05 * visibles) or illisibles > 0.5 * visibles:
                return CORROMPU, None
            alerte = CARACTERES_ILLISIBLES
        elif _RE_MOJIBAKE.search(texte):
            alerte = ENCODAGE_A_REPARER
    elif not texte.isprintable():
        illisibles = len(_RE_ILLISIBLE.findall(texte))
        if illisibles:
            if illisibles >= 3 and illisibles >= 0.05 * len(texte):
                return CORROMPU, None
            alerte = CARACTERES_ILLISIBLES
    if len(suite) >= 10:
        mots = [mot for mot in suite if mot.isalpha()]
        if len(mots) >= 10 and len(set(mots)) <= 0.2 * len(mots):
            return BRUIT, None
    if len(texte) >= 20:
        utiles = sum(map(str.isalnum, texte))
        if utiles < 0.4 * len(texte):
            serre = "".join(_RE_REPETE.sub(r"\1", texte).split())       # une ligne de tirets compte pour un signe
            if len(serre) >= 20 and utiles < 0.4 * len(serre):
                return BRUIT, None
        long = sum(len(m[0]) for m in _RE_SUITE.finditer(texte))
        if long and long >= 0.8 * utiles:
            return BRUIT, None
    return None, alerte


# ----------------------------------------------------------------------------------------------- une entrée lue
class Fiche:
    """Une entrée validée et ce qu'on en a tiré. `num` est son rang d'arrivée, `ligne` sa forme écrite."""
    __slots__ = ("alerte", "alias", "autorite", "confiance", "contenu", "critique", "date", "deps", "empreinte",
                 "entree", "exact", "expire", "id", "ligne", "num", "pollution", "portee", "sources", "suite",
                 "tokens", "type")

    def durable(self) -> float:
        return math.inf if self.expire is None else self.expire


def _noms(entree: dict, champ: str) -> tuple:
    valeur = entree.get(champ)
    if valeur is None:
        return ()
    if not isinstance(valeur, list) or len(valeur) > MAX_LISTE:
        raise ErreurAugias(f"{champ} : liste de {MAX_LISTE} chaînes au plus attendue")
    for nom in valeur:
        _nom(nom, champ)
    return tuple(dict.fromkeys(valeur))


def _nom(valeur, champ: str) -> str:
    if (not isinstance(valeur, str) or not 0 < len(valeur) <= MAX_NOM or not valeur.isprintable()
            or valeur != valeur.strip()):
        raise ErreurAugias(f"{champ} : chaîne de 1 à {MAX_NOM} caractères attendue, sans espace au bord")
    return valeur


def _booleen(entree: dict, champ: str, defaut: bool = False) -> bool:
    valeur = entree.get(champ, defaut)
    if valeur is not True and valeur is not False:
        raise ErreurAugias(f"{champ} : true ou false attendu")
    return valeur


def _nombre(valeur, champ: str, bas: float, haut: float) -> float:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not bas <= valeur <= haut:
        raise ErreurAugias(f"{champ} : nombre de {bas:g} à {haut:g} attendu")
    return valeur


def lire_entree(entree, ligne: str | None = None) -> Fiche:
    """Valide une entrée. Tout ce qui pourrait lui ôter sa protection en silence est refusé."""
    if not isinstance(entree, dict):
        raise ErreurAugias("objet attendu")
    if not entree.keys() <= CHAMPS:
        raise ErreurAugias(f"champ inconnu {min(map(str, entree.keys() - CHAMPS))!r} (le libre va dans `meta`)")
    fiche = Fiche()
    fiche.id = _nom(entree.get("id"), "id")
    texte = entree.get("texte")
    if not isinstance(texte, str) or len(texte) > MAX_TEXTE:
        raise ErreurAugias(f"texte : chaîne de {MAX_TEXTE} caractères au plus attendue")
    fiche.type = entree.get("type", "fait")
    if fiche.type not in TYPES:
        raise ErreurAugias(f"type : {', '.join(TYPES)} attendu")
    espace = _nom(entree["espace"], "espace") if entree.get("espace") else ""
    sujet = _nom(entree["cle_sujet"], "cle_sujet") if entree.get("cle_sujet") else ""
    fiche.critique = _booleen(entree, "critique") or _booleen(entree, "ancre")
    active = _booleen(entree, "active", True)
    fiche.sources, fiche.deps, fiche.alias = (_noms(entree, champ) for champ in ("sources", "dependances", "alias"))
    if fiche.id in fiche.alias:
        raise ErreurAugias("alias : une entrée ne peut pas être son propre alias")
    autorite, confiance = entree.get("niveau_autorite"), entree.get("score_confiance")
    if autorite is not None and (type(autorite) is not int or not 1 <= autorite <= 5):
        raise ErreurAugias("niveau_autorite : entier de 1 à 5 attendu")
    fiche.autorite = autorite or 0
    fiche.confiance = 1.0 if confiance is None else _nombre(confiance, "score_confiance", 0, 1)
    if entree.get("meta") is not None and not isinstance(entree["meta"], dict):
        raise ErreurAugias("meta : objet attendu")
    fiche.alerte = None
    date, expire, ttl = entree.get("horodatage_iso"), entree.get("expire_le_iso"), entree.get("ttl_jours")
    fiche.date = None if date is None else _instant(date, "horodatage_iso")
    fiche.expire = None if expire is None else _instant(expire, "expire_le_iso", fin_de_jour=True)
    if ttl is not None:
        duree = _nombre(ttl, "ttl_jours", 0, 365_000)
        if expire is None and fiche.date is not None:
            fiche.expire = fiche.date + round(duree * US_PAR_JOUR)
        elif expire is None:
            fiche.alerte = TTL_SANS_DATE
    fiche.entree, fiche.ligne = entree, _ligne(entree) if ligne is None else ligne
    fiche.empreinte = hashlib.sha256(fiche.ligne.encode()).digest()
    fiche.exact = texte_exact(texte)
    fiche.suite = sequence(fiche.exact) or (fiche.exact,)
    evenement = fiche.date if fiche.type == "episode" else None     # le même fait deux jours de suite : deux épisodes
    fiche.portee = (espace, fiche.type, sujet, active, evenement)
    fiche.tokens = estimer_tokens(texte)
    fiche.pollution, alerte = examiner_texte(texte, fiche.suite, bool(sujet))
    fiche.alerte = fiche.alerte or alerte
    fiche.contenu, fiche.num = None, 0
    return fiche


def lire_base(entrees) -> list:
    """Fiches d'une liste d'entrées ; la première erreur refuse la liste entière, avec son rang."""
    if isinstance(entrees, dict) and entrees.keys() == {"entrees"}:
        entrees = entrees["entrees"]
    if not isinstance(entrees, (list, tuple)):
        raise ErreurAugias("base : liste d'entrées attendue")
    if len(entrees) > MAX_ENTREES:
        raise ErreurAugias(f"base : {MAX_ENTREES} entrées au plus")
    fiches = []
    for rang, entree in enumerate(entrees, 1):
        try:
            fiches.append(lire_entree(entree))
        except ErreurAugias as exc:
            raise ErreurAugias(f"entrée {rang} : {exc}") from None
    return fiches


def lire_lignes(contenu: bytes) -> tuple:
    """(fiches, vrai si le fichier est déjà sous la forme « une ligne, un saut ») d'une base JSONL."""
    fiches = []
    for rang, brute in enumerate(contenu.split(b"\n"), 1):
        brute = brute.strip()
        if brute:
            try:
                ligne = brute.decode()
                fiches.append(lire_entree(_analyser_json(ligne, "JSON"), ligne))
            except (ErreurAugias, UnicodeDecodeError) as exc:
                raise ErreurAugias(f"base, ligne {rang} : {exc}") from None
    if len(fiches) > MAX_ENTREES:
        raise ErreurAugias(f"base : {MAX_ENTREES} entrées au plus")
    return fiches, contenu == _assembler(fiche.ligne for fiche in fiches)


def _assembler(lignes) -> bytes:
    return "".join(f"{ligne}\n" for ligne in lignes).encode()


# ---------------------------------------------------------------------------------------------------- options
def _maintenant() -> int:
    return (datetime.now(UTC) - _EPOQUE) // _MICROSECONDE


@dataclass(frozen=True)
class Options:
    """Réglages d'une passe. Tous facultatifs ; un nom inconnu est refusé."""
    instant_us: int = field(default_factory=_maintenant)
    horizon_jours: float | None = None
    fenetre_preuves_jours: float = FENETRE_PREUVES_JOURS
    seuil_jaccard: float = SEUIL_JACCARD
    seuil_trigrammes: float = SEUIL_TRIGRAMMES
    seuil_cosinus: float = SEUIL_COSINUS
    fusion_par_inclusion: bool = True
    suppressions: tuple = ()
    requetes_controle: tuple | None = None
    top_k: int = TOP_K
    signaler_voisins: bool = True
    max_details: int = DETAILS_DEFAUT
    plan_attendu: str = ""
    purge_id: str = ""

    @classmethod
    def lire(cls, brut=None) -> Options:
        if isinstance(brut, str):
            brut = _analyser_json(brut, "options") if brut.strip() else {}
        brut = {} if brut is None else brut
        if not isinstance(brut, dict):
            raise ErreurAugias("options : objet attendu")
        connus = {"instant_reference_iso", *cls.__dataclass_fields__} - {"instant_us"}
        if brut.keys() - connus:
            raise ErreurAugias(f"options : {min(map(str, brut.keys() - connus))!r} inconnu")
        lus = {}
        for nom, valeur in brut.items():
            if valeur is None:
                continue
            if nom == "instant_reference_iso":
                lus["instant_us"] = _instant(valeur, nom)
            elif nom in ("horizon_jours", "fenetre_preuves_jours"):
                lus[nom] = _nombre(valeur, nom, 0, 365_000)
            elif nom.startswith("seuil_"):
                plancher = {"seuil_jaccard": PLANCHER_JACCARD, "seuil_trigrammes": PLANCHER_TRIGRAMMES,
                            "seuil_cosinus": PLANCHER_COSINUS}[nom]
                lus[nom] = _nombre(valeur, nom, plancher, 1)
            elif nom in ("fusion_par_inclusion", "signaler_voisins"):
                lus[nom] = _booleen(brut, nom)
            elif nom == "suppressions":
                lus[nom] = _noms(brut, nom)
            elif nom == "requetes_controle":
                lus[nom] = cls._requetes(valeur)
            elif nom in ("top_k", "max_details"):
                if type(valeur) is not int or not 1 <= valeur <= (100 if nom == "top_k" else MAX_ENTREES):
                    raise ErreurAugias(f"{nom} : entier de 1 à {100 if nom == 'top_k' else MAX_ENTREES} attendu")
                lus[nom] = valeur
            elif not isinstance(valeur, str):
                raise ErreurAugias(f"{nom} : chaîne attendue")
            else:
                lus[nom] = valeur
        return cls(**lus)

    @staticmethod
    def _requetes(valeur) -> tuple:
        if not isinstance(valeur, list) or len(valeur) > MAX_REQUETES:
            raise ErreurAugias(f"requetes_controle : liste de {MAX_REQUETES} requêtes au plus attendue")
        requetes = []
        for brute in valeur:
            brute = {"requete": brute} if isinstance(brute, str) else brute
            if (not isinstance(brute, dict) or not brute.keys() <= {"requete", "attendus"}
                    or not isinstance(brute.get("requete"), str) or len(brute["requete"]) > MAX_TEXTE):
                raise ErreurAugias("requetes_controle : texte, ou objet {requete, attendus}, attendu")
            requetes.append((brute["requete"], _noms(brute, "attendus")))
        return tuple(requetes)


# --------------------------------------------------------------------------------------------------- preuve Z3
_LOCAL = threading.local()


class _SessionZ3:
    """Contexte, solveur et termes d'un fil. Les termes sont assemblés par l'interface C de Z3, bien moins chère que
    l'interface Python ; chaque résultat est enveloppé avant l'appel suivant, qui le libérerait."""

    def __init__(self):
        self.ctx = z3.Context()
        self.ref = self.ctx.ref()
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.vrais, self.faux, self.lisibles = ([], [], []), ([], [], []), []
        self.comptes = {nom: z3.Int(nom, self.ctx) for nom in ("avant", "apres", "fusionnees", "quarantaine")}
        c = self.comptes
        self.bilan = c["avant"] == c["apres"] + c["fusionnees"] + c["quarantaine"]
        self.violations = {}

    def _nary(self, fabrique, termes: list):
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return z3.BoolRef(fabrique(self.ref, len(termes), tableau), self.ctx)

    def et(self, termes: list):
        return self._nary(z3.Z3_mk_and, termes)

    def non(self, terme):
        return z3.BoolRef(z3.Z3_mk_not(self.ref, terme.ast), self.ctx)

    def agrandir(self, nombre: int) -> None:
        """Pour chaque connaissance : `p` elle est présente sous son nom, `a` un alias y mène, `t` le texte lu est le
        même. Elle est lisible si (p ou a) et t."""
        for i in range(len(self.lisibles), nombre):
            trio = [z3.Bool(f"{nom}{i}", self.ctx) for nom in "pat"]
            for rang, terme in enumerate(trio):
                self.vrais[rang].append(terme)
                self.faux[rang].append(self.non(terme))
            self.lisibles.append(self.et([self._nary(z3.Z3_mk_or, trio[:2]), trio[2]]))

    def violation(self, nombre: int):
        """Une des `nombre` connaissances n'est plus lisible, ou une entrée a disparu du décompte."""
        terme = self.violations.get(nombre)
        if terme is None:
            if len(self.violations) >= 16:
                self.violations.clear()
            terme = self.violations[nombre] = self.non(self.et([*self.lisibles[:nombre], self.bilan]))
        return terme

    def verifier(self, terme) -> str:
        z3.Z3_solver_assert(self.ref, self.solveur.solver, terme.ast)
        return {1: SAT, -1: UNSAT}.get(z3.Z3_solver_check(self.ref, self.solveur.solver), INDETERMINE)


def _session() -> _SessionZ3:
    """Session du fil ; une portée laissée ouverte par une preuve interrompue est refermée."""
    session = getattr(_LOCAL, "session", None)
    if session is None:
        session = _LOCAL.session = _SessionZ3()
    if session.solveur.num_scopes():
        session.solveur.pop(session.solveur.num_scopes())
    return session


class CertificateurInvarianceZ3:
    """Prouve que chaque connaissance protégée est encore lisible, mot pour mot, dans la base d'après."""

    def prouver(self, connaissances: list, lire, comptes: dict) -> dict:
        """`connaissances` : couples (identifiant, texte exact d'avant). `lire(identifiant)` interroge la base d'après
        et rend (présente sous son nom, trouvée par alias, texte exact lu). `comptes` : avant, apres, fusionnees,
        quarantaine. Z3 cherche une violation ; le même contrôle est refait en Python, tout désaccord est un refus."""
        nombre, session = len(connaissances), _session()
        session.agrandir(nombre)
        (pv, av, tv), (pf, af, tf) = session.vrais, session.faux
        faits, perdues = [], []
        for i, (ident, attendu) in enumerate(connaissances):
            presente, par_alias, lu = lire(ident)
            fidele = lu == attendu
            if presente:                                    # l'alias reste libre : la preuve vaut dans les deux cas
                faits += (pv[i], tv[i] if fidele else tf[i])
            else:
                faits += (pf[i], av[i] if par_alias else af[i], tv[i] if fidele else tf[i])
            if not (fidele and (presente or par_alias)):
                perdues.append(ident)
        faits += [session.comptes[nom] == comptes[nom] for nom in session.comptes]
        equilibre = comptes["avant"] == comptes["apres"] + comptes["fusionnees"] + comptes["quarantaine"]
        session.solveur.push()
        try:
            coherents = session.verifier(session.et(faits)) == SAT      # sans quoi la preuve serait vide de sens
            verdict = session.verifier(session.violation(nombre)) if coherents else INDETERMINE
            refutees = []
            if verdict == SAT:
                modele = session.solveur.model()
                refutees = [connaissances[i][0] for i in range(nombre)
                            if z3.is_false(modele.eval(session.lisibles[i], model_completion=True))]
        finally:
            session.solveur.pop()
        if verdict == INDETERMINE:
            statut = PREUVE_INDETERMINEE
        elif (verdict == UNSAT) != (not perdues and equilibre) or refutees != (perdues if verdict == SAT else []):
            statut = DIVERGENCE_PREUVE
        else:
            statut = INVARIANCE_CERTIFIEE_Z3 if verdict == UNSAT else INVARIANCE_REFUTEE_Z3
        return {"statut": statut, "recherche_de_violation": verdict, "faits_coherents": coherents,
                "connaissances": nombre, "perdues": perdues, "decompte": dict(comptes),
                "decompte_equilibre": equilibre}


# ------------------------------------------------------------------------------------------------ index vivant
class _Contenu:
    """Ce que disent une ou plusieurs entrées : même portée, même suite de mots. `sur` : contenus plus complets."""
    __slots__ = ("fiches", "mots", "num", "pivot", "portee", "sous", "suite", "sur")

    def __init__(self, portee: int, suite: tuple, num: int):
        self.portee, self.suite, self.num = portee, suite, num
        self.mots, self.fiches, self.sur, self.sous, self.pivot = frozenset(suite), {}, {}, set(), None


class Decision(NamedTuple):
    id: str
    motif: str
    vers: str | None = None
    similarites: dict | None = None

    def vers_dict(self) -> dict:
        return {cle: valeur for cle, valeur in self._asdict().items() if valeur is not None}


@dataclass(frozen=True)
class PlanPurge:
    """Ce qu'une passe retirerait, la preuve qui va avec et la version de l'index sur laquelle elle vaut."""
    statut: str
    decisions: tuple
    modifiees: dict
    protegees: dict
    signalements: tuple
    certificat: dict
    generation: int
    instant_us: int

    @property
    def empreinte(self) -> str:
        return self.certificat["plan_sha256"]


class EcuriesAugias:
    """Index d'hygiène d'une base : doublons, versions, échéances et protections sont tenus à jour à chaque ajout, si
    bien qu'une passe ne relit que ce qui est concerné."""

    def __init__(self, entrees=()):
        self._fiches, self._empreintes, self._alias, self._contenus, self._portees = {}, {}, {}, {}, {}
        self._par_mot, self._par_portee, self._pivots = {}, {}, {}
        self._critiques, self._contraintes, self._pollues, self._alertes, self._derivees = {}, {}, {}, {}, {}
        self._dates, self._echeances, self._preuves = [], [], []
        self._multiples, self._inclus = {}, {}
        self._octets = self._tokens = self._suivant = self.generation = 0
        deja_lues = isinstance(entrees, list) and entrees and isinstance(entrees[0], Fiche)
        self._ajouter(entrees if deja_lues else lire_base(entrees))

    # ---------------------------------------------------------------------------------------- lecture
    def __len__(self) -> int:
        return len(self._fiches)

    def __contains__(self, ident) -> bool:
        return ident in self._fiches or ident in self._alias

    def entrees(self) -> list:
        return [fiche.entree for fiche in self._fiches.values()]

    def lignes(self) -> list:
        return [fiche.ligne for fiche in self._fiches.values()]

    def lire(self, ident: str) -> dict | None:
        """L'entrée, sous son nom ou sous un alias."""
        fiche = self._fiches.get(ident) or self._fiches.get(self._alias.get(ident))
        return fiche and fiche.entree

    def empreinte(self) -> str:
        return _sha256(b"".join(self._empreintes.values()))

    def _peser(self, mots) -> list:
        """[(mot, poids)] des mots connus d'une requête, du plus rare au plus courant, huit au plus."""
        connus = sorted((len(self._par_mot[mot]), mot) for mot in set(mots) if mot in self._par_mot)
        return [(mot, math.log1p(len(self._contenus) / frequence)) for frequence, mot in connus[:MAX_MOTS_REQUETE]]

    @staticmethod
    def _noter(contenu: _Contenu, poids: list) -> float:
        """Fréquence inverse des mots communs, ramenée à la longueur du contenu."""
        mots = contenu.mots
        return sum([valeur for mot, valeur in poids if mot in mots]) / math.sqrt(len(mots))

    def _classer(self, poids: list, top_k: int) -> list:
        """Les `top_k` contenus les plus pertinents ; à note égale, le plus ancien dans la base."""
        candidats = set().union(*(self._par_mot[mot] for mot, _ in poids))
        return heapq.nsmallest(top_k, candidats, key=lambda c: (-self._noter(c, poids), c.num))

    def _devancent(self, cible: _Contenu, poids: list) -> list | None:
        """Contenus classés avant `cible`, ou None si elle ne partage aucun mot avec la requête. Résultat exact : la
        lecture s'arrête quand un contenu qui n'a aucun des mots déjà lus ne peut plus atteindre la note de `cible`
        (m mots restants lui donnent au mieux la somme des m plus lourds, sur racine de m)."""
        note, candidats = self._noter(cible, poids), set()
        if not note:
            return None
        for rang, (mot, _) in enumerate(poids, 1):
            candidats |= self._par_mot[mot]
            borne = somme = 0.0
            for nombre, (_, valeur) in enumerate(poids[rang:], 1):
                somme += valeur
                borne = max(borne, somme / math.sqrt(nombre))
            if borne * (1 + 1e-9) < note:
                break
        devant = []
        for contenu in candidats:
            autre = self._noter(contenu, poids)
            if autre > note or (autre == note and contenu.num < cible.num):
                devant.append(contenu)
        return devant

    def chercher(self, requete: str, top_k: int = TOP_K) -> list:
        """Identifiants des entrées qui répondent le mieux à une requête, par mots communs."""
        poids = self._peser(sequence(texte_exact(requete)))
        return [ident for contenu in self._classer(poids, top_k) for ident in contenu.fiches]

    # ------------------------------------------------------------------------------------ mise à jour
    def ajouter(self, entrees) -> int:
        """Ajoute une liste d'entrées, en entier ou pas du tout."""
        fiches = lire_base(entrees)
        self._ajouter(fiches)
        return len(fiches)

    def _ajouter(self, fiches: list) -> None:
        noms = Counter(nom for fiche in fiches for nom in (fiche.id, *fiche.alias))
        for nom, fois in noms.items():
            if fois > 1 or nom in self._fiches or nom in self._alias:
                raise ErreurAugias(f"identifiant {nom!r} porté deux fois (entrée ou alias)")
        if len(self._fiches) + len(fiches) > MAX_ENTREES:
            raise ErreurAugias(f"base : {MAX_ENTREES} entrées au plus")
        neufs, connus = [], bool(self._contenus)
        for fiche in fiches:
            fiche.num, self._suivant = self._suivant, self._suivant + 1
            self._fiches[fiche.id], self._empreintes[fiche.id] = fiche, fiche.empreinte
            contenu = self._ranger(fiche)
            if contenu is not None:
                neufs.append(contenu)
            self._inscrire(fiche)
        for liste in (self._dates, self._echeances, self._preuves):
            liste.sort()                                             # presque trié : le tri ne coûte qu'un parcours
        for contenu in neufs:
            contenu.pivot = min(contenu.mots, key=lambda mot: (len(self._par_mot[mot]), mot))
            self._pivots.setdefault((contenu.portee, contenu.pivot), set()).add(contenu)
        nouveaux = set(neufs) if connus else ()
        for contenu in neufs:
            self._relier(contenu, nouveaux)
        self.generation += 1

    def _ranger(self, fiche: Fiche) -> _Contenu | None:
        """Rattache une fiche à son contenu ; rend celui-ci s'il vient d'être créé."""
        portee = self._portees.setdefault(fiche.portee, len(self._portees))
        cle = portee, fiche.suite
        contenu, neuf = self._contenus.get(cle), None
        if contenu is None:
            neuf = contenu = self._contenus[cle] = _Contenu(portee, fiche.suite, fiche.num)
            for mot in contenu.mots:
                self._par_mot.setdefault(mot, set()).add(contenu)
                self._par_portee.setdefault((portee, mot), set()).add(contenu)
        contenu.fiches[fiche.id] = fiche
        fiche.contenu = contenu
        if len(contenu.fiches) == 2:
            self._multiples[contenu] = None
        return neuf

    def _inscrire(self, fiche: Fiche) -> None:
        ident = fiche.id
        for nom in fiche.alias:
            self._alias[nom] = ident
        if fiche.critique:
            self._critiques[ident] = None
        if fiche.type == "contrainte" and fiche.portee[3]:
            self._contraintes[ident] = None
        if fiche.type == "preuve":
            self._preuves.append((SANS_DATE if fiche.date is None else fiche.date, ident))
        if fiche.date is not None:
            self._dates.append((fiche.date, ident))
        if fiche.expire is not None:
            self._echeances.append((fiche.expire, ident))
        if fiche.pollution:
            self._pollues[ident] = fiche.pollution
        if fiche.alerte:
            self._alertes[ident] = fiche.alerte
        if fiche.deps:
            self._derivees[ident] = fiche
        self._octets += len(fiche.ligne.encode()) + 1
        self._tokens += fiche.tokens

    def _relier(self, contenu: _Contenu, nouveaux) -> None:
        """Couples (contenu, version plus complète) du même espace, sans rien manquer : le plus complet porte tous les
        mots de l'autre, donc figure à chacun de ses mots."""
        mots, portee = contenu.mots, contenu.portee
        if len(mots) >= MIN_MOTS_INCLUSION:
            listes = sorted((self._par_portee[portee, mot] for mot in mots), key=len)
            if len(listes[0]) > 1:                                  # sinon, un de ses mots n'est qu'à lui
                for autre in listes[0].intersection(*listes[1:]):
                    if autre is not contenu:
                        self._lier(contenu, autre)
        if nouveaux:                                                 # les nouveaux se cherchent eux-mêmes
            for mot in mots:
                for autre in self._pivots.get((portee, mot), ()):
                    if autre not in nouveaux and MIN_MOTS_INCLUSION <= len(autre.mots) and autre.mots <= mots:
                        self._lier(autre, contenu)

    def _lier(self, courte: _Contenu, longue: _Contenu) -> None:
        if len(courte.suite) < len(longue.suite) and len(courte.mots) >= PLANCHER_JACCARD * len(longue.mots):
            lien = _enrichit(courte.suite, longue.suite)
            if lien:
                courte.sur[longue] = lien
                longue.sous.add(courte)
                self._inclus[courte] = None

    def _desinscrire(self, fiche: Fiche) -> None:
        """Défait `_inscrire`. Les listes datées doivent être triées."""
        ident = fiche.id
        for nom in fiche.alias:
            del self._alias[nom]
        for registre in (self._critiques, self._contraintes, self._pollues, self._alertes, self._derivees):
            registre.pop(ident, None)
        for liste, valeur in ((self._dates, fiche.date), (self._echeances, fiche.expire),
                              (self._preuves, (SANS_DATE if fiche.date is None else fiche.date)
                               if fiche.type == "preuve" else None)):
            if valeur is not None:
                del liste[bisect.bisect_left(liste, (valeur, ident))]
        self._octets -= len(fiche.ligne.encode()) + 1
        self._tokens -= fiche.tokens

    def _detacher(self, fiche: Fiche) -> None:
        """Défait `_ranger` ; un contenu que plus personne ne porte quitte l'index."""
        contenu = fiche.contenu
        del contenu.fiches[fiche.id]
        if contenu.fiches:
            contenu.num = next(iter(contenu.fiches.values())).num
        if len(contenu.fiches) == 1:
            del self._multiples[contenu]
        elif not contenu.fiches:
            del self._contenus[contenu.portee, contenu.suite]
            for mot in contenu.mots:
                for registre, cle in ((self._par_mot, mot), (self._par_portee, (contenu.portee, mot))):
                    registre[cle].discard(contenu)
                    if not registre[cle]:
                        del registre[cle]
            self._pivots[contenu.portee, contenu.pivot].discard(contenu)
            for longue in contenu.sur:
                longue.sous.discard(contenu)
            for courte in contenu.sous:
                del courte.sur[contenu]
                if not courte.sur:
                    del self._inclus[courte]
            self._inclus.pop(contenu, None)

    # ------------------------------------------------------------------------------------------- plan
    def _porteur(self, ident: str) -> str | None:
        return ident if ident in self._fiches else self._alias.get(ident)

    def _proteger(self, instant: int, fenetre: int) -> dict:
        """{identifiant: nature} de tout ce qu'une purge n'a pas le droit de perdre."""
        fiches = self._fiches
        natures = dict.fromkeys(self._critiques, CRITIQUE)
        depuis = bisect.bisect_left(self._preuves, instant - fenetre, key=itemgetter(0))
        for idents, nature in ((self._contraintes, CONTRAINTE_ACTIVE),
                               ([ident for _, ident in self._preuves[depuis:]], PREUVE_RECENTE)):
            for ident in idents:
                expire = fiches[ident].expire
                if expire is None or expire > instant:
                    natures.setdefault(ident, nature)
        pile = [ident for ident in self._derivees if ident in natures]
        while pile:
            for dep in fiches[pile.pop()].deps:
                porteur = self._porteur(dep)
                if porteur is not None and porteur not in natures:
                    natures[porteur] = SOUTIEN
                    if fiches[porteur].deps:
                        pile.append(porteur)
        return natures

    def _elaguer(self, options: Options, protegees: dict) -> tuple:
        """({identifiant: motif}, signalements) : demandes, périmés, pollués, puis orphelines de proche en proche."""
        instant, retraits, signalements = options.instant_us, {}, []
        for ident in options.suppressions:
            if ident not in self._fiches:
                raise ErreurAugias(f"suppressions : {ident!r} n'est pas une entrée de la base")
            retraits[ident] = DEMANDE                               # même protégée : c'est à la preuve de refuser

        def retirer(ident: str, motif: str, signalement: str) -> None:
            if ident in protegees:
                signalements.append((ident, signalement))
            else:
                retraits.setdefault(ident, motif)

        fin = bisect.bisect_right(self._echeances, instant, key=itemgetter(0))
        for _, ident in self._echeances[:fin]:
            retirer(ident, PERIME, PROTEGEE_PERIMEE)
        if options.horizon_jours is not None:
            limite = instant - round(options.horizon_jours * US_PAR_JOUR)
            for _, ident in self._dates[:bisect.bisect_left(self._dates, limite, key=itemgetter(0))]:
                if self._fiches[ident].expire is None:              # une échéance explicite l'emporte sur l'horizon
                    retirer(ident, PERIME, PROTEGEE_PERIMEE)
        for ident, motif in self._pollues.items():
            retirer(ident, motif, PROTEGEE_POLLUEE)
        futurs = bisect.bisect_right(self._dates, instant + TOLERANCE_FUTUR_US, key=itemgetter(0))
        signalements += [(ident, HORODATAGE_FUTUR) for _, ident in self._dates[futurs:]]
        signalements += self._alertes.items()

        absentes, change = {}, bool(self._derivees)
        while change:
            change = False
            for ident, fiche in self._derivees.items():
                if ident in retraits:
                    continue
                manquantes = 0
                for dep in fiche.deps:
                    porteur = self._porteur(dep)
                    manquantes += porteur is None or porteur in retraits
                if manquantes == len(fiche.deps) and not fiche.sources and ident not in protegees:
                    retraits[ident], change = ORPHELINE, True
                elif manquantes:
                    absentes[ident] = None
        signalements += [(ident, DEPENDANCE_ABSENTE) for ident in absentes]
        return retraits, [(ident, motif) for ident, motif in signalements if ident not in retraits]

    def _rang(self, fiche: Fiche, instant: int) -> tuple:
        """Ordre de préférence : la plus récente, puis la mieux sourcée, puis la dernière arrivée. Une date future ne
        vaut pas une date."""
        date = fiche.date if fiche.date is not None and fiche.date <= instant + TOLERANCE_FUTUR_US else -math.inf
        return date, fiche.autorite, len(fiche.sources), fiche.confiance, fiche.num

    def _grouper(self, options: Options, protegees: dict, retraits: dict) -> tuple:
        """Fusions à contenu égal : ({représentante: [absorbées]}, décisions)."""
        egales, decisions, rang = {}, {}, functools.partial(self._rang, instant=options.instant_us)
        for contenu in self._multiples:
            vivantes = [fiche for ident, fiche in contenu.fiches.items() if ident not in retraits]
            if len(vivantes) < 2:
                continue
            gardees = {}                                            # un texte protégé garde sa propre représentante
            for fiche in vivantes:
                if fiche.id in protegees:
                    rivale = gardees.get(fiche.exact)
                    if rivale is None or rang(fiche) > rang(rivale):
                        gardees[fiche.exact] = fiche
            principale = max(gardees.values() if gardees else vivantes, key=rang)
            for fiche in vivantes:
                cible = gardees.get(fiche.exact, principale)
                if fiche is not cible and (fiche.id not in protegees or fiche.exact == cible.exact):
                    motif = DOUBLON_EXACT if fiche.exact == cible.exact else QUASI_DOUBLON
                    decisions[fiche.id] = Decision(fiche.id, motif, cible.id)
                    egales.setdefault(cible.id, []).append(fiche)
        return egales, decisions

    def _enrichir(self, options: Options, protegees: dict, retraits: dict, egales: dict, decisions: dict) -> dict:
        """Fusions par inclusion : {représentante: [identifiants absorbés]}. Chaque version est comparée directement à
        celle qui la remplace : pas de dérive de proche en proche."""
        rang, profils = functools.partial(self._rang, instant=options.instant_us), {}

        def profil(contenu: _Contenu):
            """(rang de fraîcheur et de source, durée, représentante, toutes) d'un contenu encore vivant."""
            if contenu not in profils:
                vivantes = [f for f in contenu.fiches.values() if f.id not in retraits]
                if not vivantes:
                    profils[contenu] = None
                else:
                    tete = max((f for f in vivantes if f.id not in decisions), key=rang)
                    sources = {source for f in vivantes for source in f.sources}
                    profils[contenu] = ((max(rang(f)[0] for f in vivantes), max(f.autorite for f in vivantes),
                                         len(sources)), max(f.durable() for f in vivantes), tete, vivantes)
            return profils[contenu]

        candidates = [c for c in self._inclus if profil(c)]
        candidates.sort(key=lambda c: (*profil(c)[0], len(c.suite), c.num), reverse=True)
        enrichies, absorbees = {}, set()
        for courte in candidates:
            (date, *sourcage), duree, _, vivantes = profil(courte)
            if any(f.id in protegees for f in vivantes):
                continue
            choix = []
            for longue, (mesures, ajouts) in courte.sur.items():
                autre = profil(longue)
                if (autre and longue not in absorbees and autre[0][0] >= date and list(autre[0][1:]) >= sourcage
                        and autre[1] >= duree and mesures["jaccard"] >= options.seuil_jaccard
                        and mesures["trigrammes"] >= options.seuil_trigrammes
                        and mesures["cosinus"] >= options.seuil_cosinus
                        and not any(ajouts & _noms_propres(f.exact) for f in autre[3])):
                    choix.append(((*autre[0], mesures["jaccard"], longue.num), autre[2], mesures))
            if choix:
                _, cible, mesures = max(choix, key=itemgetter(0))
                absorbees.add(courte)
                for fiche in vivantes:
                    egales.pop(fiche.id, None)
                    decisions[fiche.id] = Decision(fiche.id, VERSION_ENRICHIE, cible.id, mesures)
                    enrichies.setdefault(cible.id, []).append(fiche)
        return enrichies

    def _fondre(self, garde: Fiche, egales: list, enrichies: list, retraits: dict, futures: set) -> Fiche:
        """L'entrée gardée, avec ce que les autres savaient de plus. À contenu égal elle reçoit sources, autorité,
        confiance, protections, dépendances, date la plus récente et échéance la plus lointaine ; d'une version moins
        complète, elle ne reçoit que l'alias : ses sources n'attestent pas les mots ajoutés."""
        entree, absorbees = dict(garde.entree), sorted([*egales, *enrichies], key=lambda f: f.num)
        alias = dict.fromkeys([*garde.alias, *(nom for f in absorbees for nom in (f.id, *f.alias))])
        if egales:
            groupe = [garde, *sorted(egales, key=lambda f: f.num)]
            entree["sources"] = list(dict.fromkeys(s for f in groupe for s in f.sources))
            deps = dict.fromkeys(dep for f in groupe for dep in f.deps)
            entree["dependances"] = [
                dep for dep in deps if dep not in alias and (porteur := self._porteur(dep)) != garde.id
                and (dep in garde.deps or (porteur is not None and porteur not in retraits))]
            entree["niveau_autorite"] = max(f.autorite for f in groupe) or None
            if any("score_confiance" in f.entree for f in groupe):
                entree["score_confiance"] = max(f.confiance for f in groupe)
            for champ in ("critique", "ancre"):
                entree[champ] = any(f.entree.get(champ) for f in groupe)
            fraiche = max(groupe, key=lambda f: -math.inf if f.date is None or f.id in futures else f.date)
            durable = max(groupe, key=Fiche.durable)
            if durable.durable() > garde.durable():
                for champ in ("expire_le_iso", "ttl_jours"):
                    entree.pop(champ, None)
                if durable.expire is not None:
                    entree["expire_le_iso"] = _iso(durable.expire)
            elif garde.expire is not None and fraiche is not garde:
                entree.pop("ttl_jours", None)                       # le délai courait depuis l'ancienne date
                entree["expire_le_iso"] = _iso(garde.expire)
            if fraiche.date is not None:
                entree["horodatage_iso"] = fraiche.entree["horodatage_iso"]
            for champ in ("sources", "dependances", "niveau_autorite", "critique", "ancre"):
                if not entree[champ] and champ not in garde.entree:
                    del entree[champ]
        entree["alias"] = list(alias)
        fiche = lire_entree(entree)
        fiche.num, fiche.contenu = garde.num, garde.contenu
        return fiche

    def _lecteur(self, retraits: dict, modifiees: dict):
        """Lecture de la base d'après, telle que le plan la laisserait."""
        alias = {nom: ident for ident, fiche in modifiees.items() for nom in fiche.alias}

        def lire(ident: str) -> tuple:
            if ident not in retraits:
                fiche = modifiees.get(ident) or self._fiches.get(ident)
                if fiche is not None:
                    return True, False, fiche.exact
            porteur = alias.get(ident) or self._alias.get(ident)
            if porteur is None or porteur in retraits:
                return False, False, None
            return False, True, (modifiees.get(porteur) or self._fiches[porteur]).exact
        return lire

    def planifier(self, options: Options | None = None) -> PlanPurge:
        """Calcule une purge et la fait prouver, sans rien changer."""
        options = options or Options()
        protegees = self._proteger(options.instant_us, round(options.fenetre_preuves_jours * US_PAR_JOUR))
        retraits, signalements = self._elaguer(options, protegees)
        egales, fusions = self._grouper(options, protegees, retraits)
        enrichies = {}
        if options.fusion_par_inclusion and self._inclus:
            enrichies = self._enrichir(options, protegees, retraits, egales, fusions)
        futures = {ident for ident, motif in signalements if motif == HORODATAGE_FUTUR}
        modifiees = {ident: self._fondre(self._fiches[ident], egales.get(ident, []), enrichies.get(ident, []),
                                         retraits, futures) for ident in {**egales, **enrichies}}
        decisions = [Decision(ident, motif) for ident, motif in retraits.items()] + list(fusions.values())
        decisions.sort(key=lambda d: self._fiches[d.id].num)
        partis = {decision.id: decision for decision in decisions}
        signalements = sorted({(i, m) for i, m in signalements if i not in partis},
                              key=lambda s: (self._fiches[s[0]].num, s[1]))
        lire, apres = self._lecteur(partis, modifiees), dict(self._empreintes)
        for ident in partis:
            del apres[ident]
        apres.update((ident, fiche.empreinte) for ident, fiche in modifiees.items())
        preuve = self._prouver(protegees, lire, partis, len(apres))
        retention = self._controler(options, protegees, partis, lire)
        certificat = self._certificat(options, protegees, decisions, modifiees, apres, preuve, retention)
        return PlanPurge(certificat["statut"], tuple(decisions), modifiees, protegees, tuple(signalements),
                         certificat, self.generation, options.instant_us)

    def _prouver(self, protegees: dict, lire, partis: dict, restantes: int) -> dict:
        fusionnees = sum(1 for ident in partis if lire(ident)[1])
        comptes = {"avant": len(self._fiches), "apres": restantes, "fusionnees": fusionnees,
                   "quarantaine": sum(1 for decision in partis.values() if decision.vers is None)}
        connaissances = [(ident, self._fiches[ident].exact) for ident in protegees]
        return CertificateurInvarianceZ3().prouver(connaissances, lire, comptes)

    # -------------------------------------------------------------------------------------- rétention
    def _controler(self, options: Options, protegees: dict, partis: dict, lire) -> dict:
        """Pose les requêtes de contrôle avant et après. Une réponse absente des `top_k` premières avant la purge
        n'est pas comptée ; une réponse périmée ou polluée qui disparaît est rapportée à part."""
        automatiques = options.requetes_controle is None
        if automatiques:
            menaces = [ident for ident in protegees if ident in partis][:CONTROLES_AUTOMATIQUES]
            autres, pas = list(protegees), max(1, len(protegees) // CONTROLES_AUTOMATIQUES)
            choisies = dict.fromkeys([*menaces, *autres[::pas]][:CONTROLES_AUTOMATIQUES])
            requetes = [(self._fiches[ident].contenu.suite, (ident,), ident) for ident in choisies]
        else:
            requetes = [(sequence(texte_exact(texte)), attendus, texte[:80])
                        for texte, attendus in options.requetes_controle]
        k = options.top_k

        def reste(contenu: _Contenu) -> bool:
            return any(ident not in partis for ident in contenu.fiches)

        def servi(ident: str) -> bool:
            """Une entrée retirée n'est servie que si une autre l'a absorbée."""
            return ident not in partis or partis[ident].vers is not None

        controlees = conservees = hors_portee = 0
        perdues, ecartees = [], []
        for mots, attendus, nom in requetes:
            poids = self._peser(mots)
            if not attendus:
                premieres = self._classer(poids, k)
                if premieres and not any(map(servi, premieres[0].fiches)):
                    ecartees.append({"requete": nom, "motif": partis[next(iter(premieres[0].fiches))].motif})
                attendus = [ident for contenu in premieres for ident in contenu.fiches if servi(ident)][:1]
                hors_portee += not attendus
            for ident in attendus:
                porteur = self._porteur(ident)
                if porteur is None:
                    raise ErreurAugias(f"requetes_controle : {ident!r} n'est pas une entrée de la base")
                contenu = self._fiches[porteur].contenu
                devant = self._devancent(contenu, poids)
                if devant is None or len(devant) >= k:
                    hors_portee += 1
                    continue
                controlees += 1
                cible = partis[porteur].vers if porteur in partis else porteur
                if cible is not None and any(lire(ident)[:2]):
                    if self._fiches[cible].contenu is not contenu:
                        devant = self._devancent(self._fiches[cible].contenu, poids)
                    if devant is not None and (len(devant) < k or sum(map(reste, devant)) < k):
                        conservees += 1
                        continue
                perdues.append({"requete": nom, "attendu": ident})
        return {"requetes": len(requetes), "automatiques": automatiques, "top_k": k, "controlees": controlees,
                "conservees": conservees, "taux": round(conservees / controlees, 4) if controlees else None,
                "hors_portee": hors_portee, "perdues": perdues, "reponses_ecartees": ecartees}

    # ------------------------------------------------------------------------------------- certificat
    def _certificat(self, options: Options, protegees: dict, decisions: list, modifiees: dict, apres: dict,
                    preuve: dict, retention: dict) -> dict:
        octets, tokens = self._octets, self._tokens
        for decision in decisions:
            octets -= len(self._fiches[decision.id].ligne.encode()) + 1
            tokens -= self._fiches[decision.id].tokens
        for ident, fiche in modifiees.items():
            octets += len(fiche.ligne.encode()) - len(self._fiches[ident].ligne.encode())
        if preuve["statut"] != INVARIANCE_CERTIFIEE_Z3:
            statut = PURGE_BLOQUEE_Z3
        elif retention["perdues"]:
            statut = PURGE_BLOQUEE_RETENTION
        else:
            statut = PURGE_CERTIFIEE_Z3 if decisions else RIEN_A_PURGER
        motifs, natures = Counter(d.motif for d in decisions), Counter(protegees.values())
        avant_sha256 = self.empreinte()
        plan = [avant_sha256, [list(d[:3]) for d in decisions], {i: f.empreinte.hex() for i, f in modifiees.items()}]
        certificat = {
            "schema": SCHEMA, "version": VERSION, "statut": statut, "instant_reference_iso": _iso(options.instant_us),
            "base_avant_sha256": avant_sha256, "base_apres_sha256": _sha256(b"".join(apres.values())),
            "plan_sha256": _sha256(_canonique(plan)),
            "entrees": {"avant": len(self._fiches), "apres": len(apres), "retirees": len(decisions),
                        "fusionnees": sum(1 for d in decisions if d.vers), "modifiees": len(modifiees)},
            "motifs": {motif: motifs[motif] for motif in MOTIFS if motifs[motif]},
            "protegees": {"total": len(protegees), **{n: natures[n] for n in NATURES if natures[n]}},
            "preuve_z3": preuve, "retention": retention,
            "gains": {"octets_avant": self._octets, "octets_apres": octets, "octets_liberes": self._octets - octets,
                      "tokens_estimes_avant": self._tokens, "tokens_estimes_apres": tokens,
                      "tokens_estimes_liberes": self._tokens - tokens,
                      "part_liberee": round(1 - tokens / self._tokens, 4) if self._tokens else 0.0}}
        if not protegees:
            certificat["avertissement"] = "aucune connaissance critique, active ou récente : rien n'est protégé"
        return {**certificat, "empreinte_sha256": _sha256(_canonique(certificat))}

    # -------------------------------------------------------------------------------------- exécution
    def preparer(self, plan: PlanPurge) -> tuple:
        """(octets de la base nettoyée, retirées, modifiées) d'un plan certifié. Les octets sont relus comme le ferait
        un autre programme et la preuve est refaite sur ce qu'on y lit. L'index n'est pas touché."""
        if plan.statut != PURGE_CERTIFIEE_Z3:
            raise ErreurAugias(f"plan non exécutable : {plan.statut}")
        if plan.generation != self.generation:
            raise ErreurAugias("la base a changé depuis ce plan : refaire une simulation")
        partis = {decision.id: decision for decision in plan.decisions}
        contenu = _assembler(plan.modifiees.get(ident, fiche).ligne for ident, fiche in self._fiches.items()
                             if ident not in partis)
        relues, alias = {}, {}
        for ligne in contenu.split(b"\n")[:-1]:
            entree = json.loads(ligne)
            relues[entree["id"]] = texte_exact(entree["texte"])
            alias.update(dict.fromkeys(entree.get("alias") or (), entree["id"]))

        def lire(ident: str) -> tuple:
            if ident in relues:
                return True, False, relues[ident]
            return False, ident in alias, relues.get(alias.get(ident))

        preuve = self._prouver(plan.protegees, lire, partis, len(relues))
        if preuve["statut"] != INVARIANCE_CERTIFIEE_Z3:
            raise ErreurAugias(f"purge annulée, la base relue ne se prouve pas : {preuve['statut']}")
        rangs = {ident: rang for rang, ident in enumerate(self._fiches)}
        retirees = [{"rang": rangs[d.id], "motif": d.motif, "vers": d.vers, "ligne": self._fiches[d.id].ligne}
                    for d in plan.decisions]
        modifiees = [{"id": ident, "avant": self._fiches[ident].ligne, "apres_sha256": fiche.empreinte.hex()}
                     for ident, fiche in plan.modifiees.items()]
        return contenu, retirees, modifiees

    def appliquer(self, plan: PlanPurge) -> None:
        """Met l'index dans l'état d'après. À appeler une fois la quarantaine et la base écrites."""
        if plan.statut != PURGE_CERTIFIEE_Z3 or plan.generation != self.generation:
            raise ErreurAugias("plan non exécutable sur cette base")
        retirees = [self._fiches.pop(decision.id) for decision in plan.decisions]
        for fiche in (*retirees, *(self._fiches[ident] for ident in plan.modifiees)):
            self._desinscrire(fiche)                        # tout retirer avant d'ajouter : les listes restent
        for fiche in retirees:                              # triées, et un alias peut changer de porteur
            self._detacher(fiche)
            del self._empreintes[fiche.id]
        for ident, fiche in plan.modifiees.items():
            self._fiches[ident] = fiche.contenu.fiches[ident] = fiche    # même texte, même contenu, même place
            self._empreintes[ident] = fiche.empreinte
            self._inscrire(fiche)
        for liste in (self._dates, self._echeances, self._preuves):
            liste.sort()
        self.generation += 1

    # --------------------------------------------------------------------------------------- voisins
    def voisins(self, plan: PlanPurge | None = None, maximum: int = 20) -> dict:
        """Entrées qui se ressemblent (Jaccard des mots >= 0,6) et que la purge garde toutes les deux, avec la raison.
        Deux valeurs pour une même phrase sont l'affaire de l'étape 63 (`arbitrer_conflits_hydre`). La recherche est
        plafonnée à 64 candidats par contenu ; `plafonnee` le dit."""
        partis = {decision.id for decision in plan.decisions} if plan else set()
        vus, couples, plafonnee = {}, [], False
        for contenu in sorted(self._contenus.values(), key=attrgetter("num")):
            tete = next((ident for ident in contenu.fiches if ident not in partis), None)
            if tete is None or len(contenu.mots) < 3:
                continue
            mots = sorted(contenu.mots, key=lambda mot: (len(self._par_mot[mot]), mot))
            prefixe = mots[:len(mots) - math.ceil(SEUIL_VOISINAGE * len(mots)) + 1]     # filtre sans perte
            candidats = {}
            for mot in prefixe:
                for autre in vus.setdefault((contenu.portee, mot), []):
                    candidats[autre] = None
                    if len(candidats) >= MAX_VOISINS_EXAMINES:
                        plafonnee = True
                        break
                vus[contenu.portee, mot].append(contenu)
            for autre in candidats:
                communs = len(contenu.mots & autre.mots)
                jaccard = communs / (len(contenu.mots) + len(autre.mots) - communs)
                if jaccard >= SEUIL_VOISINAGE:
                    motif, difference = self._comparer(autre, contenu)
                    voisin = next(ident for ident in autre.fiches if ident not in partis)
                    couples.append({"ids": [voisin, tete], "motif": motif, "jaccard": round(jaccard, 4),
                                    "difference": difference})
        ordre = (VALEURS_DIFFERENTES, RESERVE_DIFFERENTE, ORDRE_DIFFERENT, MOTS_DIFFERENTS, VERSION_NON_RETENUE)
        couples.sort(key=lambda c: (-c["jaccard"], ordre.index(c["motif"]), c["ids"]))
        return {"total": len(couples), "plafonnee": plafonnee,
                "motifs": dict(sorted(Counter(c["motif"] for c in couples).items())), "couples": couples[:maximum]}

    @staticmethod
    def _comparer(a: _Contenu, b: _Contenu) -> tuple:
        compte_a, compte_b = Counter(a.suite), Counter(b.suite)
        perdus, gagnes = sorted(compte_a - compte_b), sorted(compte_b - compte_a)
        ecart = perdus + gagnes
        if not ecart:
            motif = ORDRE_DIFFERENT
        elif any(not mot.isalpha() for mot in ecart):
            motif = VALEURS_DIFFERENTES
        elif any(mot in _RESERVES for mot in ecart):
            motif = RESERVE_DIFFERENTE
        else:
            motif = MOTS_DIFFERENTS if perdus and gagnes else VERSION_NON_RETENUE
        return motif, [perdus[:6], gagnes[:6]]


# ------------------------------------------------------------------------------------------ certificat, disque
def verifier_certificat(certificat) -> bool:
    """Le contenu d'un certificat relu (JSON) correspond-il à son empreinte ?"""
    try:
        contenu = {cle: valeur for cle, valeur in certificat.items() if cle != "empreinte_sha256"}
        return certificat["empreinte_sha256"] == _sha256(_canonique(contenu))
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def reconstituer(lignes: list, quarantaine: dict) -> list:
    """Lignes d'avant la purge, à partir de celles d'aujourd'hui. Ce qui a été ajouté depuis est gardé. Refuse si une
    entrée fusionnée a changé entre-temps : la défaire effacerait ce changement."""
    lignes = list(lignes)
    rangs = {_analyser_json(ligne, "base")["id"]: rang for rang, ligne in enumerate(lignes)}
    for modifiee in quarantaine["modifiees"]:
        rang = rangs.get(modifiee["id"])
        if rang is None or _sha256(lignes[rang]) != modifiee["apres_sha256"]:
            raise ErreurAugias(f"restauration impossible : {modifiee['id']!r} a changé depuis la purge ; défaire "
                               "d'abord ce qui l'a modifiée (une purge plus récente, par exemple)")
        lignes[rang] = modifiee["avant"]
    for retiree in quarantaine["retirees"]:
        ident = _analyser_json(retiree["ligne"], "quarantaine")["id"]
        if ident in rangs:
            raise ErreurAugias(f"restauration impossible : {ident!r} a été recréée depuis la purge")
        lignes.insert(retiree["rang"], retiree["ligne"])
    return lignes


def dossier_par_defaut() -> Path:
    return Path(os.environ.get(VARIABLE_DOSSIER) or RACINE_PROJET / "memoire_augias")


def _ecrire_atomique(chemin: Path, contenu: bytes) -> None:
    """Écrit à côté, puis remplace. Sous Windows, un antivirus peut tenir le fichier un instant : on réessaie."""
    chemin.parent.mkdir(parents=True, exist_ok=True)
    provisoire = chemin.with_name(f"{chemin.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(provisoire, "wb") as flux:
            flux.write(contenu)
            flux.flush()
            os.fsync(flux.fileno())
        for essai in range(6):
            try:
                os.replace(provisoire, chemin)
                break
            except PermissionError:
                if essai == 5:
                    raise
                time.sleep(0.02 * 2 ** essai)
    finally:
        provisoire.unlink(missing_ok=True)


def controler_journal(chemin) -> dict:
    """Rejoue la chaîne SHA-256 d'un journal, sans lever : `valide`, `entrees`, `tete`, `anomalie`, et le dernier état
    de chaque purge."""
    chemin, tete, etats, rang = Path(chemin), GENESE, {}, 0
    lignes = chemin.read_bytes().split(b"\n") if chemin.is_file() else []
    for rang, ligne in enumerate([ligne for ligne in lignes if ligne], 1):
        try:
            entree = json.loads(ligne)
            corps = {cle: valeur for cle, valeur in entree.items() if cle != "empreinte"}
            if (entree["rang"], entree["precedent"], entree["empreinte"]) != (rang, tete, _sha256(_canonique(corps))):
                raise ValueError("maillon rompu")
            tete = entree["empreinte"]
            if entree["evenement"] in (PURGE_EXECUTEE, PURGE_RESTAUREE):
                etats[entree["purge_id"]] = entree["evenement"]
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return {"valide": False, "entrees": rang - 1, "tete": tete, "anomalie": f"ligne {rang} : {exc}",
                    "purges": etats}
    return {"valide": True, "entrees": rang, "tete": tete, "anomalie": None, "purges": etats}


class MagasinAugias:
    """Dossier local d'une mémoire : `base.jsonl`, `quarantaine/<purge>.json` et `journal.jsonl`."""

    def __init__(self, dossier: Path | str | None = None):
        self.dossier = Path(dossier) if dossier is not None else dossier_par_defaut()
        self.base, self.journal = self.dossier / NOM_BASE, self.dossier / NOM_JOURNAL
        self.garde = threading.RLock()
        self._ecuries, self._vu, self._normal = None, None, True

    @contextlib.contextmanager
    def _verrou(self):
        """Un seul écrivain à la fois, tous processus confondus ; le système le rend si le programme s'arrête."""
        self.dossier.mkdir(parents=True, exist_ok=True)
        with self.garde, open(self.dossier / NOM_VERROU, "a+b") as flux:
            flux.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(flux.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(flux.fileno(), fcntl.LOCK_EX)
            except OSError as exc:
                raise ErreurAugias(f"mémoire occupée par un autre programme : {self.dossier}") from exc
            try:
                yield
            finally:
                if os.name == "nt":
                    flux.seek(0)
                    msvcrt.locking(flux.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(flux.fileno(), fcntl.LOCK_UN)

    def _etat(self) -> tuple | None:
        try:
            etat = self.base.stat()
        except FileNotFoundError:
            return None
        return etat.st_size, etat.st_mtime_ns, etat.st_ino

    def ecuries(self) -> EcuriesAugias:
        """Index de la base sur disque, gardé tant que le fichier ne change pas."""
        with self.garde:
            etat = self._etat()
            if etat is None:
                raise ErreurAugias(f"aucune base : donner `entrees_json`, ou déposer {NOM_BASE} dans {self.dossier}")
            if self._ecuries is None or etat != self._vu:
                fiches, self._normal = lire_lignes(self.base.read_bytes())
                self._ecuries, self._vu = EcuriesAugias(fiches), etat
            return self._ecuries

    def deposer(self, entrees) -> int:
        """Ajoute des entrées à la base (créée au besoin), en entier ou pas du tout."""
        fiches = lire_base(entrees)
        with self._verrou():
            ecuries = self.ecuries() if self.base.exists() else EcuriesAugias()
            ecuries._ajouter(fiches)
            _ecrire_atomique(self.base, _assembler(ecuries.lignes()))
            self._ecuries, self._vu, self._normal = ecuries, self._etat(), True
        return len(fiches)

    def _inscrire(self, evenement: str, purge_id: str, **details) -> str:
        bilan = controler_journal(self.journal)
        if not bilan["valide"]:
            raise ErreurAugias(f"journal altéré ({bilan['anomalie']}) : aucune écriture avant contrôle")
        entree = {"schema": SCHEMA_JOURNAL, "rang": bilan["entrees"] + 1, "evenement": evenement,
                  "purge_id": purge_id, "horodatage_iso": _iso(_maintenant()), **details, "precedent": bilan["tete"]}
        entree["empreinte"] = _sha256(_canonique(entree))
        with open(self.journal, "ab") as flux:
            flux.write(_canonique(entree) + b"\n")
        return entree["empreinte"]

    def purger(self, options: Options, entrees=None, executer: bool = False) -> tuple:
        """(index, plan, purge) : `purge` vaut None tant que rien n'a été exécuté. Avec `entrees`, la base est la
        liste donnée et `base.jsonl` n'est ni lue ni écrite ; seuls quarantaine et journal vont sur le disque."""
        if not executer:
            ecuries = EcuriesAugias(entrees) if entrees is not None else self.ecuries()
            return ecuries, ecuries.planifier(options), None
        with self._verrou():
            bilan = controler_journal(self.journal)
            if not bilan["valide"]:
                raise ErreurAugias(f"journal altéré ({bilan['anomalie']}) : aucune purge avant contrôle")
            ecuries = EcuriesAugias(entrees) if entrees is not None else self.ecuries()
            plan = ecuries.planifier(options)
            if options.plan_attendu and options.plan_attendu != plan.empreinte:
                raise ErreurAugias("le plan n'est plus celui de `plan_attendu` : refaire une simulation")
            certificat = plan.certificat
            if plan.statut == RIEN_A_PURGER:
                return ecuries, plan, None
            if plan.statut != PURGE_CERTIFIEE_Z3:
                self._inscrire(plan.statut, "", certificat_sha256=certificat["empreinte_sha256"],
                               perdues=certificat["preuve_z3"]["perdues"][:DETAILS_DEFAUT])
                return ecuries, plan, None
            contenu, retirees, modifiees = ecuries.preparer(plan)
            purge_id = "aug-" + _sha256(f"{certificat['empreinte_sha256']}:{bilan['tete']}")[:16]
            quarantaine = {"schema": SCHEMA_QUARANTAINE, "purge_id": purge_id, "horodatage_iso": _iso(_maintenant()),
                           "origine": "BASE" if entrees is None else "LISTE", "certificat": certificat,
                           "fichier_avant_sha256": _sha256(_assembler(ecuries.lignes())) if self._normal else None,
                           "retirees": retirees, "modifiees": modifiees}
            quarantaine["empreinte_sha256"] = _sha256(_canonique(quarantaine))
            _ecrire_atomique(self._chemin_quarantaine(purge_id), _canonique(quarantaine) + b"\n")
            if entrees is None:
                try:
                    if self._etat() != self._vu:
                        raise ErreurAugias("la base a été modifiée par un autre programme : rien n'a été retiré")
                    _ecrire_atomique(self.base, contenu)
                except (ErreurAugias, OSError):
                    self._chemin_quarantaine(purge_id).unlink(missing_ok=True)      # rien n'est parti : rien à garder
                    raise
            ecuries.appliquer(plan)
            if entrees is None:
                self._vu, self._normal = self._etat(), True
            self._inscrire(PURGE_EXECUTEE, purge_id, origine=quarantaine["origine"], entrees=certificat["entrees"],
                           base_avant_sha256=certificat["base_avant_sha256"],
                           base_apres_sha256=certificat["base_apres_sha256"],
                           certificat_sha256=certificat["empreinte_sha256"],
                           quarantaine_sha256=quarantaine["empreinte_sha256"])
            return ecuries, plan, {"purge_id": purge_id, "quarantaine": str(self._chemin_quarantaine(purge_id))}

    def _chemin_quarantaine(self, purge_id: str) -> Path:
        if not _RE_PURGE.fullmatch(purge_id):
            raise ErreurAugias("purge_id : « aug- » suivi de seize chiffres hexadécimaux attendu")
        return self.dossier / NOM_QUARANTAINE / f"{purge_id}.json"

    def quarantaine(self, purge_id: str) -> dict:
        """Contenu vérifié d'une quarantaine."""
        chemin = self._chemin_quarantaine(purge_id)
        if not chemin.is_file():
            raise ErreurAugias(f"quarantaine inconnue : {purge_id}")
        quarantaine = _analyser_json(chemin.read_bytes(), "quarantaine")
        if not verifier_certificat(quarantaine) or quarantaine.get("purge_id") != purge_id:
            raise ErreurAugias(f"quarantaine altérée : {purge_id}")
        return quarantaine

    def restaurer(self, purge_id: str, entrees=None) -> dict:
        """Défait une purge. Sur une base inchangée depuis, le fichier revient à l'octet près (`identique`)."""
        with self._verrou():
            quarantaine = self.quarantaine(purge_id)
            bilan = controler_journal(self.journal)
            if not bilan["valide"]:
                raise ErreurAugias(f"journal altéré ({bilan['anomalie']}) : aucune restauration avant contrôle")
            if bilan["purges"].get(purge_id) == PURGE_RESTAUREE:
                raise ErreurAugias(f"purge déjà restaurée : {purge_id}")
            if (quarantaine["origine"] == "LISTE") != (entrees is not None):
                raise ErreurAugias("cette purge portait sur une liste : la redonner dans `entrees_json`"
                                   if entrees is None else
                                   "cette purge porte sur la base locale : ne pas donner `entrees_json`")
            actuelles = (EcuriesAugias(entrees) if entrees is not None else self.ecuries()).lignes()
            lignes = reconstituer(actuelles, quarantaine)
            fiches, _ = lire_lignes(_assembler(lignes))
            ecuries = EcuriesAugias(fiches)
            identique = ecuries.empreinte() == quarantaine["certificat"]["base_avant_sha256"]
            if entrees is None:
                _ecrire_atomique(self.base, _assembler(lignes))
                self._ecuries, self._vu, self._normal = ecuries, self._etat(), True
                identique = identique and _sha256(_assembler(lignes)) == quarantaine["fichier_avant_sha256"]
            self._inscrire(PURGE_RESTAUREE, purge_id, identique=identique, base_apres_sha256=ecuries.empreinte())
        return {"purge_id": purge_id, "restaurees": len(quarantaine["retirees"]), "identique": identique,
                "entrees": len(ecuries), "ecuries": ecuries}


_MAGASINS: dict = {}
_GARDE_MAGASINS = threading.Lock()


def magasin(dossier=None) -> MagasinAugias:
    """Magasin du dossier (gardé d'un appel à l'autre, index compris)."""
    chemin = Path(dossier) if dossier is not None else dossier_par_defaut()
    with _GARDE_MAGASINS:
        return _MAGASINS.setdefault(chemin.absolute(), MagasinAugias(chemin))


# ------------------------------------------------------------------------------------------------- outil MCP
def _transmissibles(entrees: list) -> list:
    for entree in entrees:
        try:
            json.dumps(entree, ensure_ascii=False).encode()
        except UnicodeEncodeError:
            raise ErreurAugias(f"entrée {entree['id']!r} : demi-codet UTF-16 isolé, texte intransmissible") from None
    return entrees


def purger_ecuries_augias(entrees_json=None, mode: str = SIMULATION, options_json=None, dossier=None) -> dict:
    """Nettoie une mémoire. `simulation` (défaut) n'écrit rien ; `execution` n'agit que sous certificat Z3 ;
    `restauration` défait la purge `options.purge_id`. Voir l'en-tête du module."""
    debut = time.perf_counter()
    if mode not in MODES:
        raise ErreurAugias(f"mode : {', '.join(MODES)} attendu")
    options, depot = Options.lire(options_json), magasin(dossier)
    if isinstance(entrees_json, str):
        entrees_json = _analyser_json(entrees_json, "entrees_json") if entrees_json.strip() else None
    if mode == RESTAURATION:
        rendu = depot.restaurer(options.purge_id, entrees_json)
        ecuries = rendu.pop("ecuries")
        reponse = {"mode": mode, "statut": PURGE_RESTAUREE, **rendu}
        if entrees_json is not None:
            reponse["entrees_restaurees"] = _transmissibles(ecuries.entrees())
        return {**reponse, "latence_ms": round((time.perf_counter() - debut) * 1e3, 3)}
    if mode == EXECUTION and entrees_json is not None:
        _transmissibles([fiche.entree for fiche in lire_base(entrees_json) if not fiche.pollution])
    with depot.garde:                                       # l'index est partagé entre les appels
        ecuries, plan, purge = depot.purger(options, entrees_json, mode == EXECUTION)
        limite, certificat = options.max_details, plan.certificat
        reponse = {"mode": mode, "statut": plan.statut, "execute": purge is not None,
                   "source": "BASE" if entrees_json is None else "LISTE",
                   "decisions": [decision.vers_dict() for decision in plan.decisions[:limite]],
                   "decisions_total": len(plan.decisions),
                   "signalements": [{"id": ident, "motif": motif} for ident, motif in plan.signalements[:limite]],
                   "signalements_total": len(plan.signalements), "certificat": certificat}
        if options.signaler_voisins:
            reponse["voisins"] = ecuries.voisins(None if purge else plan)
        if purge:
            reponse.update(purge)
            if entrees_json is not None:
                reponse["entrees_nettoyees"] = _transmissibles(ecuries.entrees())
    return {**reponse, "latence_ms": round((time.perf_counter() - debut) * 1e3, 3)}


# ----------------------------------------------------------------------------------------------------- banc
_FONCTIONS = ("fournisseur", "client", "prestataire", "locataire", "partenaire", "salarié", "bailleur", "courtier")
_NOMS = ("Durand", "Lemaire", "Okafor", "Nguyen", "Castel", "Moreau", "Haddad", "Schmitt", "Pereira", "Lindqvist",
         "Bianchi", "Kowalski", "Traoré", "Garnier", "Delorme", "Yilmaz", "Rousseau", "Achour", "Vasseur", "Tanaka")
_ACTIONS = ("a signé", "conteste", "règle", "demande", "transmet", "valide", "archive", "renouvelle", "négocie",
            "prépare")
_OBJETS = ("contrat de maintenance", "bail commercial", "devis de rénovation", "relevé de charges",
           "plan de formation", "accord de confidentialité", "rapport d'audit", "calendrier de livraison",
           "registre des traitements",
           "dossier de subvention", "cahier des charges", "avenant tarifaire")
_LIEUX = ("Besançon", "Lyon", "Nantes", "Dakar", "Lille", "Turin", "Liège", "Rabat", "Genève", "Québec", "Brest",
          "Metz")
_BRUITS = ("--- ... ---", "«  »", "test " * 14, "a" * 40, "#@!%$ &*()_ +{}|: <>?~ ^&*( x")


def generer_banc(graine: int = GRAINE_BANC, entrees: int = 7_000, instant: str = INSTANT_BANC) -> tuple:
    """(entrées, {identifiant: motif attendu ou None s'il doit rester}, rangs où commence un cas). Près de trois
    entrées sur dix sont à retirer ; les pièges ressemblent à des doublons et n'en sont pas."""
    # Tirage reproductible d'un banc d'essai : aucun usage de sécurité.
    h = random.Random(graine)  # nosec B311
    t = _microsecondes(instant)
    base, verite, debuts, vus = [], {}, [], set()

    def poser(texte: str, attendu: str | None = None, jours: float = 200, **champs) -> str:
        ident = f"m{len(base):05d}"
        base.append({"id": ident, "texte": texte, "horodatage_iso": _iso(t - round(jours * US_PAR_JOUR)), **champs})
        verite[ident] = attendu
        return ident

    def phrase() -> tuple:
        while True:
            cle = tuple(map(h.choice, (_FONCTIONS, _NOMS, _ACTIONS, _OBJETS, _LIEUX))) + (h.randrange(100, 9_999),)
            if cle not in vus:
                vus.add(cle)
                return cle

    def ecrire(cle: tuple, fin: str = "") -> str:
        return f"Le {cle[0]} {cle[1]} {cle[2]} le {cle[3]} à {cle[4]} pour {cle[5]} €{fin}."

    while len(base) < entrees:
        debuts.append(len(base))
        cle, tirage, jours = phrase(), h.random(), h.uniform(60, 700)
        texte, sources = ecrire(cle), [f"doc-{h.randrange(900)}"]
        if tirage < 0.45:
            poser(texte, None, jours, sources=sources)
        elif tirage < 0.53:                                         # copies : la plus récente reste
            poser(texte, DOUBLON_EXACT, jours + 30, sources=sources)
            poser(texte, None, jours)
        elif tirage < 0.60:
            sans_accent = texte.translate(str.maketrans("éèàç", "eeac"))
            variante = h.choice((texte.capitalize(), f"Rappel : {texte}", sans_accent, texte.replace(".", " !")))
            poser(variante, QUASI_DOUBLON, jours + 30)
            poser(texte, None, jours, sources=sources)
        elif tirage < 0.65:
            poser(texte, VERSION_ENRICHIE, jours + 30)
            ajout = h.choice((" payables comptant", " toutes taxes comprises", " selon barème"))
            poser(ecrire(cle, ajout), None, jours, sources=sources)
        elif tirage < 0.72:
            poser(texte, PERIME, jours, ttl_jours=round(h.uniform(1, 50), 1), sources=sources)
        elif tirage < 0.75:
            poser("".join(c if h.random() > 0.3 else "\ufffd" for c in texte), CORROMPU, jours)
        elif tirage < 0.77:
            poser(h.choice(_BRUITS), "POLLUE", jours)
        elif tirage < 0.79:
            poser(texte, ORPHELINE, jours, dependances=[f"disparue-{len(base)}"])
        elif tirage < 0.89:                                         # critiques, contraintes et preuves : intouchables
            champs = h.choice(({"critique": True, "ttl_jours": 1}, {"ancre": True}, {"type": "contrainte"},
                               {"type": "preuve", "horodatage_iso": _iso(t - US_PAR_JOUR * h.randrange(1, 29))}))
            poser(texte, None, jours, **champs)
        elif tirage < 0.91:                                 # doublon exact d'un fait critique : fusion permise
            poser(texte, DOUBLON_EXACT, jours + 5, critique=True)
            poser(texte, None, jours, critique=True)
        elif tirage < 0.92:                                         # périmée, mais un fait critique en dépend
            poser(texte, None, jours, ttl_jours=1)
            poser(ecrire(phrase()), None, jours, critique=True, dependances=[base[-1]["id"]])
        else:                                                       # pièges : presque pareils, pas la même chose
            poser(texte, None, jours + 30)
            piege = h.randrange(5)
            if piege == 0:
                poser(texte.replace(f"{cle[5]} €", f"{cle[5] + 1} €"), None, jours)
            elif piege == 1:
                poser(texte.replace(f" {cle[2]} ", f" ne {cle[2]} pas "), None, jours)
            elif piege == 2:
                poser(texte.replace("€", "$"), None, jours)
            elif piege == 3:
                poser(texte, None, jours, espace="autre-client")
            else:
                poser(ecrire(cle, " sauf accord contraire"), None, jours)
    return base, verite, debuts


def _quantiles(mesures: list) -> dict:
    tri = sorted(mesures)
    return {"p50": round(statistics.median(tri), 3), "p95": round(tri[min(len(tri) - 1, int(0.95 * len(tri)))], 3),
            "max": round(tri[-1], 3)}


def banc_augias(graine: int = GRAINE_BANC, entrees: int = 7_000, passes: int = 60, arrivees: int = 20) -> dict:
    """Banc à vérité connue. Mesure à part le chargement à froid, la première purge (toute la saleté d'un coup) et la
    passe d'entretien : une vingtaine d'entrées nouvelles, puis plan, preuve, rétention et certificat sur la base
    entière. Un cas (une entrée et celle qui en dépend) n'est jamais coupé entre deux passes."""
    options = Options.lire({"instant_reference_iso": INSTANT_BANC})
    base, verite, debuts = generer_banc(graine, entrees + passes * arrivees)
    bornes = [debuts[bisect.bisect_left(debuts, entrees + rang * arrivees)] for rang in range(passes)] + [len(base)]
    debut = time.perf_counter()
    ecuries = EcuriesAugias(base[:bornes[0]])
    froid, premieres = (time.perf_counter() - debut) * 1e3, []
    for _ in range(9):
        debut = time.perf_counter()
        plan = ecuries.planifier(options)
        premieres.append((time.perf_counter() - debut) * 1e3)
    premiere, retires = plan.certificat, {decision.id: decision.motif for decision in plan.decisions}
    certifiees = plan.statut == PURGE_CERTIFIEE_Z3
    ecuries.preparer(plan)
    ecuries.appliquer(plan)
    vivantes, ajouts, entretiens, executions = [len(ecuries)], [], [], []
    for bas, haut in itertools.pairwise(bornes):
        debut = time.perf_counter()
        ecuries.ajouter(base[bas:haut])
        milieu = time.perf_counter()
        plan = ecuries.planifier(options)
        fin = time.perf_counter()
        ajouts.append((milieu - debut) * 1e3 / (haut - bas))
        entretiens.append((fin - milieu) * 1e3)
        if plan.statut == PURGE_CERTIFIEE_Z3:
            retires.update({decision.id: decision.motif for decision in plan.decisions})
            ecuries.preparer(plan)
            ecuries.appliquer(plan)
            executions.append((time.perf_counter() - fin) * 1e3)
        certifiees = certifiees and plan.statut in (PURGE_CERTIFIEE_Z3, RIEN_A_PURGER)
        certifiees = certifiees and plan.certificat["retention"]["taux"] == 1
    vivantes.append(len(ecuries))
    ecarts = [ident for ident, attendu in verite.items() if (attendu is None) != (ident not in retires)
              or (attendu not in (None, "POLLUE") and retires[ident] != attendu)]
    entretien = _quantiles(entretiens)
    return {"graine": graine, "entrees_chargees": bornes[0], "entrees_vivantes_en_entretien": vivantes,
            "arrivees": len(base) - bornes[0], "a_retirer": sum(1 for attendu in verite.values() if attendu),
            "retirees": len(retires), "ecarts": ecarts[:20], "toutes_certifiees": certifiees,
            "gains_premiere_purge": premiere["gains"], "protegees_premiere_purge": premiere["protegees"],
            "chargement_a_froid_ms": round(froid, 1), "ajout_par_entree_ms": _quantiles(ajouts),
            "premiere_purge_plan_ms": _quantiles(premieres), "passe_entretien_ms": entretien,
            "execution_en_memoire_ms": _quantiles(executions or [0.0]), "budget_ms": BUDGET_MS,
            "conforme": not ecarts and certifiees and entretien["p50"] < BUDGET_MS}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Écuries d'Augias (v1.55) : nettoyage d'une mémoire, avec preuve "
                                                    "Z3 qu'aucune connaissance critique n'est perdue.")
    analyseur.add_argument("--banc", action="store_true", help="rejoue le banc à vérité connue")
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    analyseur.add_argument("--entrees", type=int, default=7_000)
    analyseur.add_argument("--mode", choices=MODES, default=SIMULATION)
    analyseur.add_argument("--fichier", help="base JSONL à examiner, en simulation seulement")
    analyseur.add_argument("--dossier", help=f"dossier de la mémoire (${VARIABLE_DOSSIER}, sinon memoire_augias/)")
    analyseur.add_argument("--options", default="", help="options en JSON")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc:
            rapport = banc_augias(options.graine, options.entrees)
            print(json.dumps(rapport, ensure_ascii=False, indent=2))
            return 0 if rapport["conforme"] else 1
        entrees = None
        if options.fichier:
            if options.mode != SIMULATION:
                raise ErreurAugias("--fichier : simulation seulement ; pour agir, déposer la base dans --dossier")
            entrees = [fiche.entree for fiche in lire_lignes(Path(options.fichier).read_bytes())[0]]
        rendu = purger_ecuries_augias(entrees, options.mode, options.options, options.dossier)
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if rendu["statut"] in (PURGE_CERTIFIEE_Z3, RIEN_A_PURGER, PURGE_RESTAUREE) else 1
    except (ErreurAugias, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
