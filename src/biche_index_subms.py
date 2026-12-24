"""Biche de Cérynie (v1.53, étape 64) — Travail III des 12 Travaux d'Hercule : index vectoriel en int8, élagué
par partitions, qui rend en moins d'une demi-milliseconde la réponse exacte de la recherche exhaustive.

La biche aux sabots d'airain court plus vite qu'une flèche ; Héraclès la poursuit un an et la ramène vivante.
Aller vite ne vaut rien si l'on abîme ce qu'on rapporte : un index approché gagne son temps en perdant des
voisins, et ne dit pas lesquels. Celui-ci écarte la plus grande part du corpus sans la lire, et prouve à
chaque requête qu'aucun vecteur écarté ne pouvait entrer dans les k premiers.
Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard, `numpy` et `z3-solver`.

Chaîne de traitement
--------------------
1. Quantification (`QuantificateurInt8Calibre`). Calibration symétrique par dimension : le pas vaut
   max |x| / 127, le code est l'arrondi au plus proche de x / pas, dans [-127, 127]. Un octet par composante au
   lieu de quatre. L'erreur est bornée de deux façons : en théorie par la moitié de la norme des pas, et par
   mesure, en float64, sur chaque vecteur calibré ; c'est le maximum mesuré qui sert de marge.
2. Partitions (`IndexElagueurBiche`). Les vecteurs sont ramenés à la norme 1 (le score est un cosinus), puis
   rangés par partition : centroïdes rapides (germes les plus éloignés les uns des autres, puis quelques tours
   de Lloyd) ou signatures LSH tirées d'hyperplans de Rademacher déterministes. Chaque partition garde un pivot
   (sa direction moyenne) et le demi-angle de la calotte qui contient tous ses membres. La table inversée est
   l'ordre de rangement : une partition est une tranche contiguë des codes.
3. Recherche à deux étages. La partition la plus prometteuse est balayée en int8 ; le k-ième score quantifié
   donne un seuil, et toute partition que ce seuil ne permet pas d'écarter est balayée à son tour. Les
   vecteurs dont le score quantifié reste à portée du seuil sont reclassés en précision complète (float32
   rangé sur disque, produit en float64), les autres ne sont jamais lus.
4. Marges. Une partition n'est écartée que si l'inégalité triangulaire des angles l'interdit d'atteindre le
   seuil : angle(requête, membre) >= angle(requête, pivot) - demi-angle de la calotte. Un vecteur balayé n'est
   écarté que si son score quantifié est sous le k-ième de deux fois la borne d'erreur de quantification.
   Chaque comparaison porte en plus une garde numérique qui majore l'arrondi des produits float32.
5. Preuve (`VerificateurBorneZ3`). Les faits d'une recherche (seuils, marges, erreur, garde) sont ramenés en
   entiers par arrondi dirigé et remis à Z3, qui cherche un contre-exemple : un vecteur écarté dont le score
   réel atteindrait le dernier score retenu. UNSAT rend `BORNE_RAPPEL_CERTIFIEE_Z3` : les k résultats sont
   ceux de la recherche exhaustive. SAT rend `BORNE_REFUTEE_Z3` (élagage plus hardi que la borne, résultat
   approché). Les mêmes comparaisons sont refaites en Python sur les mêmes entiers : tout désaccord, ou un Z3
   qui ne conclut pas, rend `PREUVE_INDETERMINEE`. Trois lemmes sont prouvés une fois pour toutes valeurs
   réelles : l'arrondi ne sature pas, et les deux règles d'élagage sont sûres.
6. Cache (`CachePredictifSubMs`). LRU dont la clé est le SHA-256 de la requête normalisée. Il anticipe deux
   demandes : la même requête avec plus de résultats (la profondeur certifiée dépasse le top_k demandé), et
   une requête voisine d'une requête déjà servie. Pour celle-ci, les candidats gardés sont rescorés en
   précision complète, et la réponse n'est rendue que si l'inégalité triangulaire prouve qu'aucun vecteur
   hors de ces candidats ne peut passer ; sinon l'index est interrogé.
7. Rapport (`RapportVitesseBiche`, `banc_vitesse`, `python src/biche_index_subms.py --banc`). Latences P50 et
   P95, rappel contre la recherche exhaustive, gain mémoire, taux d'élagage et bornes validées par Z3, scellés
   SHA-256.

Limites
-------
- La preuve porte sur des réels. Les axiomes sont l'inégalité triangulaire des angles sur la sphère et
  l'inégalité de Cauchy-Schwarz ; Z3 ne les démontre pas, il vérifie que les marges appliquées s'en déduisent.
  L'arithmétique flottante n'est pas modélisée : elle est couverte par une garde, (d + 16) · 2^-23, qui majore
  l'arrondi d'un produit scalaire float32 de d termes dans le modèle standard.
- L'index gagne la mémoire et la preuve, pas le temps : à 2 000 vecteurs, la force brute float32 par BLAS,
  toute en RAM, répond en 0,03 ms contre 0,08 ms ; les deux se rejoignent vers 10 000 vecteurs.
- Sur un corpus sans structure, aucune partition ne peut être écartée : le balayage int8 parcourt tout. La
  réponse reste exacte et la latence suit la taille (0,2 ms à 2 000 vecteurs, 1,4 ms à 20 000).
- Le partitionnement `lsh` se passe d'apprentissage, mais des demi-espaces tirés au hasard ne font pas des
  partitions serrées : sur le banc, leurs calottes approchent 90° et la preuve n'en écarte aucune. Il reste
  exact ; c'est `centroides` qui élague.
- Le gain mémoire suppose la précision complète sur disque (`stockage="disque"`). Ses pages lues restent dans
  le cache du système, qui peut les reprendre. Gardée en RAM (`stockage="memoire"`), elle annule le gain.
- Le magasin sur disque est scellé à l'écriture, pas relu à chaque requête : `verifier_integrite` le rejoue.
- La projection de texte est un hachage lexical (mots et trigrammes), pas un modèle sémantique.
"""
from __future__ import annotations

import argparse
import atexit
import contextlib
import gc
import hashlib
import itertools
import json
import math
import mmap
import os
import re
import shutil
import statistics
import sys
import tempfile
import threading
import time
import unicodedata
import zlib
from collections import OrderedDict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import NamedTuple, Self

import numpy as np
import z3

VERSION = "1.53"
ETAPE = 64
SCHEMA = "biche-index-subms/1"

BORNE_RAPPEL_CERTIFIEE_Z3 = "BORNE_RAPPEL_CERTIFIEE_Z3"
BORNE_REFUTEE_Z3 = "BORNE_REFUTEE_Z3"
PREUVE_INDETERMINEE = "PREUVE_INDETERMINEE"
STATUTS = (BORNE_RAPPEL_CERTIFIEE_Z3, BORNE_REFUTEE_Z3, PREUVE_INDETERMINEE)
ELAGAGE_AU_DELA_DE_LA_BORNE = "ELAGAGE_AU_DELA_DE_LA_BORNE"
DIVERGENCE_PREUVE = "DIVERGENCE_PREUVE"
LEMME_NON_PROUVE = "LEMME_NON_PROUVE"
MOTIFS = (ELAGAGE_AU_DELA_DE_LA_BORNE, DIVERGENCE_PREUVE, LEMME_NON_PROUVE)
PROUVE_Z3, NON_PROUVE, SANS_OBJET = "PROUVE_Z3", "NON_PROUVE", "SANS_OBJET"
LEMMES = ("arrondi_int8", "elagage_quantification", "elagage_triangulaire")
ORIGINE_INDEX, ORIGINE_CACHE_EXACT, ORIGINE_CACHE_VOISINAGE = "INDEX", "CACHE_EXACT", "CACHE_VOISINAGE"
ORIGINES = (ORIGINE_INDEX, ORIGINE_CACHE_EXACT, ORIGINE_CACHE_VOISINAGE)
ETAGE_QUANTIFICATION, ETAGE_PARTITION, ETAGE_VOISINAGE = "QUANTIFICATION", "PARTITION", "VOISINAGE"
CENTROIDES, LSH = "centroides", "lsh"
METHODES = (CENTROIDES, LSH)
DISQUE, MEMOIRE = "disque", "memoire"
STOCKAGES = (DISQUE, MEMOIRE)
VECTEUR, TEXTE = "vecteur", "texte"
MODES = (VECTEUR, TEXTE)
THEMATIQUE, ISOTROPE = "thematique", "isotrope"
FAMILLES_BANC = (THEMATIQUE, ISOTROPE)

BUDGET_P50_MS = 0.5
BUDGET_P95_MS = 0.5
SEUIL_RAPPEL = 0.98
SEUIL_GAIN_MEMOIRE = 0.70
NIVEAUX_INT8 = 127
UNITE = 1 << 44
DELAI_Z3_MS = 2000
ITERATIONS_LLOYD = 8
MAX_PARTITIONS = 256
LOT_LIGNES = 4096
MAX_DOCUMENTS = 50_000
MAX_DIMENSION = 4096
MAX_ELEMENTS = 16_000_000
MAX_TOP_K = 100
MAX_IDENTIFIANT = 128
MAX_TEXTE = 20_000
MAX_JSON = 48_000_000
DIMENSION_TEXTE = 256
POIDS_TRIGRAMME = 0.5
CAPACITE_CACHE = 64
MAX_CAPACITE_CACHE = 1024
ANTICIPATION_CACHE = 5
MAX_RAYON_PREDICTION = 0.5
SEUIL_VOISINAGE = 0.995
CAPACITE_REGISTRE = 4
CAPACITE_ALIAS = 64
VARIABLE_DOSSIER = "USINE_BICHE_CHEMIN"
GRAINE_BANC = 64
THEMES_BANC = 20
DISPERSION_BANC = 0.6
ECHAUFFEMENT_BANC = 32
BRUIT_VOISINAGE_BANC = 1e-4
HORS_SCELLE = ("empreinte_sha256", "latence_ms", "latence_preuve_ms", "latence_indexation_ms", "budget_latence_ms",
               "dans_budget_latence", "origine", "cache", "index_reutilise")

_CHAMPS_DOCUMENT = frozenset(("id", "vecteur", "texte"))
_CHAMPS_CORPUS = frozenset(("documents", "index_sha256"))
_RE_EMPREINTE = re.compile(r"[0-9a-f]{64}")
_RE_MOT = re.compile(r"[a-z0-9]+")
_MOTS_VIDES = frozenset(("a", "an", "and", "au", "aux", "ce", "ces", "dans", "de", "des", "du", "en", "est", "et",
                         "for", "il", "in", "is", "la", "le", "les", "of", "on", "or", "ou", "par", "pour", "que",
                         "qui", "sont", "sur", "the", "to", "un", "une"))
_NUMEROS = itertools.count(1)


class ErreurBiche(ValueError):
    """Corpus, requête ou paramètre refusé avant toute recherche."""


# ------------------------------------------------------------------------------------------------ utilitaires
def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _sceller(document: dict) -> str:
    """SHA-256 du document sous forme canonique, hors latences et hors champs qui tiennent à l'état du cache."""
    return hashlib.sha256(_canonique({cle: valeur for cle, valeur in document.items()
                                      if cle not in HORS_SCELLE})).hexdigest()


def verifier_empreinte(document) -> bool:
    """Vrai si `empreinte_sha256` est bien le SHA-256 du document (réponse, certificat ou rapport)."""
    return isinstance(document, dict) and document.get("empreinte_sha256") == _sceller(document)


def _entier(valeur, champ: str, minimum: int, maximum: int) -> int:
    if type(valeur) is not int or not minimum <= valeur <= maximum:
        raise ErreurBiche(f"{champ} attendu : entier de {minimum} à {maximum}")
    return valeur


def _borne(valeur: float) -> float:
    """Ramène un cosinus dans [-1, 1] avant `acos`."""
    return min(1.0, max(-1.0, valeur))


def garde_numerique(dimension: int) -> float:
    """Majorant de l'écart entre un score calculé en float32 et le produit scalaire réel qu'il représente,
    pour des vecteurs de norme 1 à `dimension` composantes. Le modèle standard d'arrondi borne l'erreur d'un
    produit scalaire de d termes par (d + 1) · 2^-24, quel que soit l'ordre des sommes ; la garde vaut le
    double, plus seize unités pour l'écart de norme des vecteurs rangés en float32."""
    return (dimension + 16) * 2.0 ** -23


def _matrice(vecteurs, champ: str = "vecteurs") -> np.ndarray:
    """Matrice float32 (n, d) contiguë, finie et dans les bornes du module ; sans copie si elle l'est déjà."""
    try:
        with np.errstate(over="ignore", invalid="ignore"):
            matrice = np.asarray(vecteurs, dtype=np.float32, order="C")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ErreurBiche(f"{champ} : matrice de nombres attendue, lignes de même longueur") from exc
    if matrice.ndim != 2 or 0 in matrice.shape:
        raise ErreurBiche(f"{champ} : matrice à deux dimensions non vide attendue")
    lignes, colonnes = matrice.shape
    if lignes > MAX_DOCUMENTS or colonnes > MAX_DIMENSION or lignes * colonnes > MAX_ELEMENTS:
        raise ErreurBiche(f"{champ} : {MAX_DOCUMENTS} vecteurs, {MAX_DIMENSION} dimensions et {MAX_ELEMENTS} "
                          "composantes au plus")
    if not np.isfinite(matrice).all():
        raise ErreurBiche(f"{champ} : composante non finie (NaN, infini ou hors de la plage float32)")
    return matrice


def _unitaires(matrice: np.ndarray, champ: str = "vecteurs") -> np.ndarray:
    """Lignes ramenées à la norme 1, calculée en float64 et rangée en float32."""
    sortie = np.empty(matrice.shape, dtype=np.float32)
    for debut in range(0, len(matrice), LOT_LIGNES):
        bloc = matrice[debut:debut + LOT_LIGNES].astype(np.float64)
        normes = np.sqrt(np.einsum("ij,ij->i", bloc, bloc))
        if not (normes > 0.0).all():
            raise ErreurBiche(f"{champ} : vecteur nul au rang {debut + int(np.argmin(normes))}, sans direction")
        sortie[debut:debut + LOT_LIGNES] = bloc / normes[:, None]
    return sortie


def _identifiants(identifiants, nombre: int) -> tuple:
    if identifiants is None:
        largeur = max(4, len(str(nombre)))
        return tuple(f"D{rang:0{largeur}d}" for rang in range(1, nombre + 1))
    if isinstance(identifiants, (str, bytes)) or not hasattr(identifiants, "__len__") or len(identifiants) != nombre:
        raise ErreurBiche(f"identifiants attendus : {nombre} chaînes, une par vecteur")
    noms = tuple(identifiants)
    for nom in noms:
        if not isinstance(nom, str) or not nom.strip() or len(nom) > MAX_IDENTIFIANT:
            raise ErreurBiche(f"identifiant attendu : chaîne non vide de {MAX_IDENTIFIANT} caractères au plus")
    if len(set(noms)) != nombre:
        raise ErreurBiche("identifiants en double")
    return noms


def _empreinte_corpus(identifiants: tuple, matrice: np.ndarray, mode: str) -> str:
    """SHA-256 du corpus tel qu'il est remis : identifiants, puis vecteurs convertis en float32 petit-boutiste."""
    condense = hashlib.sha256(f"{SCHEMA}|{mode}|{matrice.shape[0]}|{matrice.shape[1]}|".encode())
    condense.update(_canonique(list(identifiants)))
    condense.update(np.ascontiguousarray(matrice, dtype="<f4").tobytes())
    return condense.hexdigest()


def _resume_latences(latences_ms) -> dict:
    rangees = sorted(latences_ms)
    return {"p50_ms": round(statistics.median(rangees), 4),
            "p95_ms": round(rangees[max(0, math.ceil(0.95 * len(rangees)) - 1)], 4),
            "max_ms": round(rangees[-1], 4), "moyenne_ms": round(statistics.fmean(rangees), 4)}


# ---------------------------------------------------------------------------------------------- quantification
class QuantificateurInt8Calibre:
    """Calibration min/max symétrique par dimension et projection float -> int8 dans [-127, 127].

    Le pas d'une dimension vaut max |x| / 127 sur les vecteurs calibrés ; le code est l'arrondi au plus proche
    de x / pas. Pour tout vecteur de la plage calibrée, chaque composante est rendue à un demi-pas près, donc
    le vecteur à `borne_erreur` près (la moitié de la norme des pas). `erreur_max` est le plus grand écart
    réellement mesuré, en float64, sur les vecteurs de calibration : toujours sous la borne, et plus serré."""

    def __init__(self, vecteurs):
        matrice = _matrice(vecteurs)
        self.vecteurs_calibres, self.dimension = matrice.shape
        self.amplitudes = np.abs(matrice).max(axis=0)
        pas = (self.amplitudes.astype(np.float64) / NIVEAUX_INT8).astype(np.float32)
        utiles = pas > 0.0
        pas[~utiles] = 1.0                      # dimension partout nulle : code 0, erreur nulle
        self.echelles = pas
        demi_pas = np.where(utiles, pas, 0.0).astype(np.float64) / 2.0
        self.borne_erreur = float(np.sqrt(np.sum(demi_pas * demi_pas))) * (1.0 + 1e-6) + 1e-9
        self.erreur_max = float(self.erreurs(matrice).max()) * (1.0 + 1e-9) + 1e-12
        if self.erreur_max > self.borne_erreur:
            raise ErreurBiche("invariant rompu : erreur de quantification mesurée au-delà de la borne")

    def _conforme(self, vecteurs) -> np.ndarray:
        matrice = _matrice(vecteurs)
        if matrice.shape[1] != self.dimension:
            raise ErreurBiche(f"vecteurs de dimension {self.dimension} attendus")
        return matrice

    def projeter(self, vecteurs) -> np.ndarray:
        """Codes int8 : arrondi au plus proche de x / pas, saturé à ±127 hors de la plage calibrée."""
        matrice = self._conforme(vecteurs)
        codes = np.empty(matrice.shape, dtype=np.int8)
        pas = self.echelles.astype(np.float64)
        for debut in range(0, len(matrice), LOT_LIGNES):
            quotient = np.rint(matrice[debut:debut + LOT_LIGNES].astype(np.float64) / pas)
            codes[debut:debut + LOT_LIGNES] = np.clip(quotient, -NIVEAUX_INT8, NIVEAUX_INT8)
        return codes

    def reconstruire(self, codes) -> np.ndarray:
        """Vecteurs float32 rendus par les codes : code × pas."""
        codes = np.asarray(codes)
        if codes.dtype != np.int8 or codes.ndim != 2 or codes.shape[1] != self.dimension:
            raise ErreurBiche(f"codes attendus : matrice int8 de {self.dimension} colonnes")
        return codes.astype(np.float32) * self.echelles

    def erreurs(self, vecteurs) -> np.ndarray:
        """Norme de l'écart entre chaque vecteur et sa reconstruction, calculée en float64."""
        matrice = self._conforme(vecteurs)
        codes, pas = self.projeter(matrice), self.echelles.astype(np.float64)
        ecarts = np.empty(len(matrice), dtype=np.float64)
        for debut in range(0, len(matrice), LOT_LIGNES):
            fin = debut + LOT_LIGNES
            delta = matrice[debut:fin].astype(np.float64) - codes[debut:fin].astype(np.float64) * pas
            ecarts[debut:fin] = np.sqrt(np.einsum("ij,ij->i", delta, delta))
        return ecarts

    def gain_memoire(self, nombre: int | None = None) -> float:
        """Part de RAM épargnée sur `nombre` vecteurs : codes int8, amplitudes et pas float32 que garde le
        quantificateur, contre la matrice float32."""
        nombre = self.vecteurs_calibres if nombre is None else _entier(nombre, "nombre", 1, MAX_DOCUMENTS)
        return 1.0 - (nombre + 8) / (4 * nombre)

    def bilan(self) -> dict:
        nombre, dimension = self.vecteurs_calibres, self.dimension
        return {"vecteurs": nombre, "dimension": dimension, "niveaux": [-NIVEAUX_INT8, NIVEAUX_INT8],
                "octets_float32": 4 * nombre * dimension, "octets_int8": (nombre + 8) * dimension,
                "gain_memoire": self.gain_memoire(), "erreur_max_mesuree": self.erreur_max,
                "borne_erreur_theorique": self.borne_erreur}


# -------------------------------------------------------------------------------------------------- partitions
def hyperplans_lsh(dimension: int, bits: int) -> np.ndarray:
    """`bits` hyperplans de Rademacher (composantes ±1) tirés du flux SHA-256 « biche-lsh:<bloc> » : les
    mêmes sur tout poste, sans générateur aléatoire."""
    _entier(dimension, "dimension", 1, MAX_DIMENSION)
    _entier(bits, "bits", 1, 16)
    besoin = bits * dimension
    flux = b"".join(hashlib.sha256(b"biche-lsh:%d" % bloc).digest() for bloc in range(-(-besoin // 256)))
    plans = np.unpackbits(np.frombuffer(flux, dtype=np.uint8))[:besoin].reshape(bits, dimension)
    return plans.astype(np.float32) * 2.0 - 1.0


def _nombre_partitions(nombre: int) -> int:
    return max(1, min(MAX_PARTITIONS, nombre, round(math.sqrt(nombre / 2))))


def _directions_moyennes(matrice: np.ndarray, affectation: np.ndarray, centres: np.ndarray) -> np.ndarray:
    """Direction moyenne des membres de chaque partition ; une partition vide garde son centre."""
    rangement = np.argsort(affectation, kind="stable")
    presentes, debuts = np.unique(affectation[rangement], return_index=True)
    sommes = np.add.reduceat(matrice[rangement], debuts, axis=0).astype(np.float64)
    normes = np.sqrt(np.einsum("ij,ij->i", sommes, sommes))
    tenues = normes > 1e-6
    nouveaux = centres.copy()
    nouveaux[presentes[tenues]] = sommes[tenues] / normes[tenues, None]
    return nouveaux


def _partitionner(matrice: np.ndarray, nombre: int, methode: str) -> np.ndarray:
    """Numéro de partition de chaque vecteur. `centroides` : germes pris au plus loin les uns des autres
    (le premier est le vecteur le plus central), puis tours de Lloyd sur la sphère. `lsh` : signature de
    signes sur des hyperplans déterministes, une partition par signature présente."""
    if nombre == 1:
        return np.zeros(len(matrice), dtype=np.int64)
    if methode == LSH:
        bits = max(1, round(math.log2(nombre)))
        signes = (matrice @ hyperplans_lsh(matrice.shape[1], bits).T) > 0.0
        return signes @ (1 << np.arange(bits, dtype=np.int64))
    centre = matrice.sum(axis=0, dtype=np.float64).astype(np.float32)
    germes = [int(np.argmax(matrice @ centre))]
    proximite = matrice @ matrice[germes[0]]
    while len(germes) < nombre:
        suivant = int(np.argmin(proximite))
        if proximite[suivant] >= 1.0 - 1e-6:        # plus aucun vecteur distinct des germes
            break
        germes.append(suivant)
        np.maximum(proximite, matrice @ matrice[suivant], out=proximite)
    centres = matrice[germes].copy()
    affectation = np.argmax(matrice @ centres.T, axis=1)
    for _ in range(ITERATIONS_LLOYD):
        centres = _directions_moyennes(matrice, affectation, centres)
        suivante = np.argmax(matrice @ centres.T, axis=1)
        if np.array_equal(suivante, affectation):
            break
        affectation = suivante
    return affectation


def _calottes(matrice: np.ndarray, debuts: np.ndarray) -> tuple:
    """Pivot de chaque partition (direction moyenne, rangée en float32) et demi-angle majoré de sa calotte :
    le plus grand angle entre le pivot tel qu'il est rangé et un membre, calculé en float64."""
    departs = debuts[:-1]
    sommes = np.add.reduceat(matrice, departs, axis=0).astype(np.float64)
    normes = np.sqrt(np.einsum("ij,ij->i", sommes, sommes))
    faibles = normes < 1e-6                         # membres qui s'annulent : le premier sert de pivot
    sommes[faibles], normes[faibles] = matrice[departs[faibles]], 1.0
    centres = (sommes / normes[:, None]).astype(np.float32)
    pivots = centres.astype(np.float64)
    pivots /= np.sqrt(np.einsum("ij,ij->i", pivots, pivots))[:, None]
    partition = np.repeat(np.arange(len(departs)), np.diff(debuts))
    cosinus = np.empty(len(matrice), dtype=np.float64)
    for debut in range(0, len(matrice), LOT_LIGNES):
        fin = debut + LOT_LIGNES
        bloc = matrice[debut:fin].astype(np.float64)
        normes_bloc = np.sqrt(np.einsum("ij,ij->i", bloc, bloc))
        cosinus[debut:fin] = np.einsum("ij,ij->i", bloc, pivots[partition[debut:fin]]) / normes_bloc
    plus_loin = np.minimum.reduceat(cosinus, departs)
    alpha = np.arccos(np.clip(plus_loin - 1e-12, -1.0, 1.0)) + 1e-12
    return centres, np.minimum(alpha, math.pi)


# --------------------------------------------------------------------------------------- précision complète
class _Magasin:
    """Vecteurs de précision complète (float32), rangés par partition. Sur disque, le fichier est projeté en
    mémoire en lecture seule : seules les pages des candidats reclassés sont lues. En mémoire, la matrice
    reste en RAM et le gain de l'index s'annule."""

    def __init__(self, matrice: np.ndarray, stockage: str, dossier, empreinte: str):
        self.stockage, self.octets = stockage, matrice.nbytes
        self.sha256 = hashlib.sha256(matrice.tobytes()).hexdigest()
        self.chemin = self._carte = self._temporaire = None
        self.vecteurs = matrice
        if stockage == MEMOIRE:
            return
        try:
            if dossier is None:
                base = self._temporaire = Path(tempfile.mkdtemp(prefix="biche_"))
            else:
                base = Path(dossier)
                base.mkdir(parents=True, exist_ok=True)
            self.chemin = base / f"biche_{empreinte[:16]}_{os.getpid()}_{next(_NUMEROS)}.f32"
            with open(self.chemin, "wb") as flux:
                flux.write(matrice.tobytes())
            with open(self.chemin, "rb") as flux:   # la projection garde son propre descripteur
                self._carte = mmap.mmap(flux.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError) as exc:
            self.fermer()
            raise ErreurBiche(f"magasin de précision complète inutilisable : {exc}") from exc
        self.vecteurs = np.frombuffer(self._carte, dtype=np.float32).reshape(matrice.shape)

    def integre(self) -> bool:
        """Vrai si les vecteurs lus aujourd'hui sont ceux qui ont été scellés à l'écriture."""
        return self.vecteurs is not None and hashlib.sha256(self.vecteurs.tobytes()).hexdigest() == self.sha256

    def fermer(self) -> None:
        self.vecteurs = None
        carte, self._carte = self._carte, None
        if carte is not None:
            with contextlib.suppress(BufferError, OSError, ValueError):
                carte.close()
        if self.chemin is not None:
            with contextlib.suppress(OSError):
                os.unlink(self.chemin)
        if self._temporaire is not None:
            shutil.rmtree(self._temporaire, ignore_errors=True)

    def __del__(self):
        with contextlib.suppress(Exception):
            self.fermer()


# ------------------------------------------------------------------------------------------------------ trace
class TraceElagage(NamedTuple):
    """Faits d'une recherche, tels que la preuve les reçoit. `marges` : marge angulaire (radians) de chaque
    partition qui n'a pas été balayée, soit l'angle minoré entre la requête et son pivot, moins le demi-angle
    de sa calotte. `seuil_candidats` : score quantifié sous lequel un vecteur balayé a été écarté (None si
    aucun ne l'a été). `voisinage` : pour une réponse prédite par le cache, l'angle sous lequel aucun vecteur
    hors des candidats ne se trouve autour de la requête d'origine, et l'écart entre les deux requêtes."""
    requete: np.ndarray
    profondeur: int
    seuil_retenu: float
    seuil_candidats: float | None
    marges: object
    erreur: float
    garde: float
    partitions: int
    sondees: int
    parcourus: int
    reclasses: int
    total: int
    voisinage: tuple | None = None


class ResultatBiche(NamedTuple):
    """Réponse d'une recherche : identifiants et scores (cosinus) classés, rangs d'origine dans le corpus,
    latence de la recherche seule, origine (index ou cache), trace et, s'il a été demandé, certificat Z3."""
    identifiants: tuple
    scores: tuple
    rangs: tuple
    latence_ms: float
    origine: str
    trace: TraceElagage
    certificat: dict | None = None
    latence_preuve_ms: float = 0.0

    @property
    def taux_elagage(self) -> float:
        """Part du corpus jamais lue, ni en int8 ni en précision complète."""
        return 1.0 - self.trace.parcourus / self.trace.total

    @property
    def taux_elagage_precision(self) -> float:
        """Part du corpus qui n'a pas été reclassée en précision complète."""
        return 1.0 - self.trace.reclasses / self.trace.total


class _Entree:
    """Candidats reclassés d'une requête, triés par score exact décroissant, et de quoi les resservir."""
    __slots__ = ("angle", "certificat", "docs", "emplacement", "lignes", "scores", "trace")

    def __init__(self, lignes, docs, scores, trace: TraceElagage):
        self.lignes, self.docs, self.scores, self.trace = lignes, docs, scores, trace
        self.certificat, self.angle, self.emplacement = None, math.pi, -1


def _angle_exclusion(trace: TraceElagage) -> float:
    """Angle (radians) en deçà duquel aucun vecteur écarté ne se trouve autour de la requête."""
    angle = math.pi
    if trace.seuil_candidats is not None:
        angle = math.acos(_borne(trace.seuil_candidats + trace.erreur + 2.0 * trace.garde))
    if len(trace.marges):
        angle = min(angle, float(trace.marges[0]))
    return angle


# ------------------------------------------------------------------------------------------------------ cache
class CachePredictifSubMs:
    """Cache LRU des réponses d'un index, clé SHA-256 de la requête normalisée (float32).

    Prédictif à deux titres. Profondeur : une recherche certifie `anticipation` rangs de plus que demandé, si
    bien que la même requête avec un top_k plus grand est servie sans recherche. Voisinage : une requête
    proche d'une requête gardée est rescorée contre ses candidats, et servie si l'inégalité triangulaire
    exclut tout autre vecteur ; `rayon_prediction` (radians) élargit ce voisinage au prix de candidats en
    plus à chaque recherche. Une prédiction qui ne se prouve pas n'est jamais servie."""

    def __init__(self, capacite: int = CAPACITE_CACHE, anticipation: int = ANTICIPATION_CACHE,
                 rayon_prediction: float = 0.0):
        self.capacite = _entier(capacite, "capacite", 0, MAX_CAPACITE_CACHE)
        self.anticipation = _entier(anticipation, "anticipation", 0, MAX_TOP_K)
        if (isinstance(rayon_prediction, bool) or not isinstance(rayon_prediction, (int, float))
                or not 0.0 <= rayon_prediction <= MAX_RAYON_PREDICTION):
            raise ErreurBiche(f"rayon_prediction attendu : radians, de 0 à {MAX_RAYON_PREDICTION}")
        self.rayon_prediction = float(rayon_prediction)
        self._table: OrderedDict = OrderedDict()
        self._requetes = None
        self._cles, self._libres = [], []
        self.exacts = self.voisinages = self.manques = self.evictions = 0

    def lier(self, dimension: int) -> None:
        """Réserve la mémoire des requêtes gardées. Un cache sert un seul index."""
        if self._requetes is not None:
            raise ErreurBiche("cache déjà lié à un index : un cache par index")
        self._requetes = np.zeros((self.capacite, dimension), dtype=np.float32)
        self._cles, self._libres = [None] * self.capacite, list(range(self.capacite - 1, -1, -1))

    @staticmethod
    def cle(requete: np.ndarray) -> bytes:
        """Empreinte SHA-256 de la requête normalisée : deux requêtes de même direction ont la même clé."""
        return hashlib.sha256(requete.tobytes()).digest()

    def profondeur(self, top_k: int, total: int) -> int:
        return min(total, top_k + self.anticipation)

    def exacte(self, cle: bytes, top_k: int) -> _Entree | None:
        """Entrée de cette requête, si elle certifie au moins `top_k` rangs."""
        entree = self._table.get(cle)
        if entree is None or entree.trace.profondeur < top_k:
            return None
        self._table.move_to_end(cle)
        self.exacts += 1
        return entree

    def voisine(self, requete: np.ndarray) -> tuple | None:
        """(entrée, requête gardée) la plus proche de `requete`, si leur cosinus atteint SEUIL_VOISINAGE."""
        if not self._table:
            return None
        similitudes = self._requetes @ requete
        meilleure = int(np.argmax(similitudes))
        if similitudes[meilleure] < SEUIL_VOISINAGE or self._cles[meilleure] is None:
            return None
        return self._table[self._cles[meilleure]], self._requetes[meilleure]

    def confirmer(self, entree: _Entree) -> None:
        """Une prédiction par voisinage vient d'être prouvée : l'entrée d'origine redevient la plus récente."""
        self._table.move_to_end(self._cles[entree.emplacement])
        self.voisinages += 1

    def inscrire(self, cle: bytes, requete: np.ndarray, entree: _Entree) -> None:
        self.manques += 1
        if not self.capacite:
            return
        ancienne = self._table.pop(cle, None)
        if ancienne is not None:
            entree.emplacement = ancienne.emplacement
        else:
            if not self._libres:
                _, evincee = self._table.popitem(last=False)
                self._liberer(evincee.emplacement)
                self.evictions += 1
            entree.emplacement = self._libres.pop()
        self._requetes[entree.emplacement] = requete
        self._cles[entree.emplacement] = cle
        self._table[cle] = entree

    def _liberer(self, emplacement: int) -> None:
        self._requetes[emplacement] = 0.0
        self._cles[emplacement] = None
        self._libres.append(emplacement)

    def vider(self) -> None:
        for entree in self._table.values():
            self._liberer(entree.emplacement)
        self._table.clear()

    def octets(self) -> int:
        """RAM tenue par le cache : requêtes gardées et tableaux des candidats (hors objets Python)."""
        tableaux = sum(entree.lignes.nbytes + entree.docs.nbytes + entree.scores.nbytes
                       for entree in self._table.values())
        return tableaux + (0 if self._requetes is None else self._requetes.nbytes)

    def stats(self) -> dict:
        return {"capacite": self.capacite, "entrees": len(self._table), "anticipation": self.anticipation,
                "rayon_prediction_rad": self.rayon_prediction, "exacts": self.exacts,
                "voisinages": self.voisinages, "manques": self.manques, "evictions": self.evictions,
                "octets": self.octets()}


# ----------------------------------------------------------------------------------------------------- preuve
def _bas(valeur: float) -> int:
    """Minorant entier de `valeur` en unités de 2^-44, une unité de marge comprise."""
    return math.floor(valeur * UNITE) - 1


def _haut(valeur: float) -> int:
    """Majorant entier de `valeur` en unités de 2^-44, une unité de marge comprise."""
    return math.ceil(valeur * UNITE) + 1


def _nom_z3(resultat) -> str:
    return "SAT" if resultat == z3.sat else "UNSAT" if resultat == z3.unsat else "INDETERMINE"


def _prouver_lemmes(delai_ms: int) -> dict:
    """Les trois lemmes, prouvés par réfutation pour toutes valeurs réelles : la négation de chacun est
    remise à Z3, qui doit la trouver insatisfaisable.
    - arrondi_int8 : un quotient de [-127, 127] s'arrondit à un entier de [-127, 127] ; pas de saturation.
    - elagage_quantification : si un score quantifié sous le seuil, augmenté de la borne d'erreur et de la
      garde, reste sous le dernier score retenu, le score réel aussi.
    - elagage_triangulaire : si l'angle au pivot moins le demi-angle de la calotte dépasse l'angle du seuil,
      l'inégalité triangulaire interdit à tout membre de la calotte d'atteindre ce seuil."""
    ctx = z3.Context()
    quotient, coupe, erreur, garde, retenu, quantifie, reel, pivot, calotte, a_requete, a_pivot, marge, omega = (
        z3.Real(nom, ctx) for nom in ("y", "Tc", "e", "g", "Th", "hx", "sx", "P", "A", "aq", "ac", "M", "Om"))
    code = z3.Int("c", ctx)
    negations = {
        "arrondi_int8": (quotient >= -NIVEAUX_INT8, quotient <= NIVEAUX_INT8, 2 * (quotient - code) <= 1,
                         2 * (quotient - code) >= -1, z3.Or(code > NIVEAUX_INT8, code < -NIVEAUX_INT8)),
        "elagage_quantification": (erreur >= 0, garde >= 0, quantifie <= coupe, reel - quantifie <= erreur + garde,
                                   coupe + erreur + garde < retenu, reel >= retenu),
        "elagage_triangulaire": (a_pivot >= 0, a_pivot <= calotte, pivot <= a_requete + a_pivot,
                                 marge <= pivot - calotte, marge > omega, a_requete <= omega)}
    etats = {}
    for nom in LEMMES:
        solveur = z3.SimpleSolver(ctx=ctx)
        solveur.set("timeout", delai_ms)
        solveur.add(*negations[nom])
        etats[nom] = PROUVE_Z3 if solveur.check() == z3.unsat else NON_PROUVE
    return etats


class _SessionZ3:
    """Contexte, solveur et termes d'un fil. Créer un contexte coûte quelques millisecondes : chaque fil garde
    le sien. Les variables sont celles du contre-exemple cherché : `sx` et `hx`, score réel et score quantifié
    d'un vecteur balayé puis écarté ; `aq` et `ac`, angles d'un vecteur d'une partition écartée à la requête
    et à son pivot ; `P` et `A`, angle au pivot et demi-angle de cette partition. Les faits d'une requête sont
    des entiers, bâtis par l'interface C de Z3 (`z3.And` coûte huit microsecondes par opérande)."""

    def __init__(self, delai_ms: int):
        self.ctx = z3.Context()
        self.ref, self.reels = self.ctx.ref(), z3.RealSort(self.ctx)
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", delai_ms)
        a_requete, a_pivot, pivot, calotte, reel, quantifie = (
            z3.Real(nom, self.ctx) for nom in ("aq", "ac", "P", "A", "sx", "hx"))
        self.a_requete, self.reel, self.quantifie = a_requete, reel, quantifie
        self.marge, self.ecart = pivot - calotte, reel - quantifie
        self.triangle = (a_pivot >= 0, a_pivot <= calotte, pivot <= a_requete + a_pivot)

    def nombre(self, valeur: int):
        if not -(1 << 62) < valeur < (1 << 62):
            return z3.RealVal(valeur, self.ctx)
        return z3.RatNumRef(z3.Z3_mk_int64(self.ref, valeur, self.reels.ast), self.ctx)

    def et(self, termes: list):
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return z3.BoolRef(z3.Z3_mk_and(self.ref, len(termes), tableau), self.ctx)

    def ou(self, termes: list):
        tableau = (z3.Ast * len(termes))(*[terme.ast for terme in termes])
        return z3.BoolRef(z3.Z3_mk_or(self.ref, len(termes), tableau), self.ctx)

    def au_plus(self, gauche, droite):
        """gauche <= droite."""
        return z3.BoolRef(z3.Z3_mk_le(self.ref, gauche.ast, droite.ast), self.ctx)


class VerificateurBorneZ3:
    """Preuve formelle qu'une recherche n'a rien écarté à tort.

    `certifier` reçoit la trace d'une recherche et rend un certificat scellé SHA-256. Z3 cherche un
    contre-exemple réel : un vecteur balayé puis écarté dont le score réel atteindrait le dernier score retenu
    alors que son score quantifié est sous le seuil et que l'écart entre les deux tient dans la borne de
    quantification ; ou un vecteur d'une partition écartée qui respecterait l'inégalité triangulaire et
    atteindrait pourtant ce score. Chaque partition écartée entre dans la preuve par sa marge. UNSAT rend
    `BORNE_RAPPEL_CERTIFIEE_Z3`. Les mêmes comparaisons sont refaites en Python sur les mêmes entiers : le
    statut n'est jamais meilleur que le moins favorable des deux."""

    def __init__(self, delai_ms: int = DELAI_Z3_MS):
        self._delai = _entier(delai_ms, "delai_ms", 1, 600_000)
        self._local, self._verrou, self._lemmes = threading.local(), threading.Lock(), None

    def _session(self) -> _SessionZ3:
        session = getattr(self._local, "session", None)
        if session is None:
            session = self._local.session = _SessionZ3(self._delai)
        if session.solveur.num_scopes():            # portée laissée ouverte par une preuve interrompue
            session.solveur.pop(session.solveur.num_scopes())
        return session

    def lemmes(self) -> dict:
        """État des trois lemmes (`PROUVE_Z3` ou `NON_PROUVE`), prouvés une fois par vérificateur."""
        with self._verrou:
            if self._lemmes is None:
                self._lemmes = _prouver_lemmes(self._delai)
            return dict(self._lemmes)

    def certifier(self, trace: TraceElagage, index_sha256: str = "") -> dict:
        """Certificat de la recherche décrite par `trace`."""
        lemmes = self.lemmes()
        if not isinstance(trace, TraceElagage):
            raise ErreurBiche("trace attendue : TraceElagage")
        try:
            requete_sha256 = hashlib.sha256(np.asarray(trace.requete, dtype=np.float32).tobytes()).hexdigest()
            retenu = _bas(trace.seuil_retenu - trace.garde)
            omega = _haut(math.acos(_borne(trace.seuil_retenu - 2.0 * trace.garde)))
            coupe = tolerance = None
            if trace.seuil_candidats is not None:
                coupe, tolerance = _haut(trace.seuil_candidats), _haut(trace.erreur + trace.garde)
            if trace.voisinage is None:
                etage = ETAGE_PARTITION
                marges = [_bas(marge) for marge in np.asarray(trace.marges, dtype=np.float64).tolist()]
            else:
                etage = ETAGE_VOISINAGE
                marges = [_bas(trace.voisinage[0]) - _haut(trace.voisinage[1])]
        except (ArithmeticError, LookupError, TypeError, ValueError) as exc:
            raise ErreurBiche("trace illisible : requête, seuils, marges, erreur et garde finis attendus") from exc
        balayage_tenu = coupe is None or coupe + tolerance < retenu
        fautives = [marge for marge in marges if marge <= omega]
        attendu = balayage_tenu and not fautives
        session = self._session()
        cas = []
        if coupe is not None:
            cas.append(session.et([session.au_plus(session.quantifie, session.nombre(coupe)),
                                   session.au_plus(session.ecart, session.nombre(tolerance)),
                                   session.au_plus(session.nombre(retenu), session.reel)]))
        if marges:
            plancher = session.nombre(min(marges))
            cas.append(session.et([session.au_plus(plancher, session.marge), *session.triangle,
                                   session.au_plus(session.a_requete, session.nombre(omega))]))
            cas.append(z3.Not(session.et([session.au_plus(plancher, session.nombre(marge)) for marge in marges])))
        verdict = SANS_OBJET
        if cas:
            session.solveur.push()
            try:
                session.solveur.add(session.ou(cas))
                verdict = _nom_z3(session.solveur.check())
            finally:
                session.solveur.pop()
        if any(etat != PROUVE_Z3 for etat in lemmes.values()):
            statut, motif = PREUVE_INDETERMINEE, LEMME_NON_PROUVE
        elif attendu and verdict in ("UNSAT", SANS_OBJET):
            statut, motif = BORNE_RAPPEL_CERTIFIEE_Z3, ""
        elif not attendu and verdict == "SAT":
            statut, motif = BORNE_REFUTEE_Z3, ELAGAGE_AU_DELA_DE_LA_BORNE
        else:
            statut, motif = PREUVE_INDETERMINEE, DIVERGENCE_PREUVE
        total = len(marges) + (coupe is not None)
        contre_exemples = []
        if not balayage_tenu:
            contre_exemples.append({"etage": ETAGE_QUANTIFICATION, "bornes_fautives": 1,
                                    "depassement": (coupe + tolerance - retenu) / UNITE})
        if fautives:
            contre_exemples.append({"etage": etage, "bornes_fautives": len(fautives),
                                    "depassement": (omega - min(fautives)) / UNITE})
        certificat = {
            "schema": SCHEMA, "version": VERSION, "statut": statut, "z3": verdict, "motif": motif,
            "index_sha256": index_sha256, "requete_sha256": requete_sha256,
            "profondeur_certifiee": trace.profondeur, "score_dernier_rang": trace.seuil_retenu,
            "erreur_quantification": trace.erreur, "garde_numerique": trace.garde,
            "bornes_total": total,
            "bornes_validees": 0 if statut == PREUVE_INDETERMINEE else total - len(fautives) - (not balayage_tenu),
            "partitions_ecartees": len(marges) if etage == ETAGE_PARTITION else 0,
            "marge_quantification": None if coupe is None else (retenu - coupe - tolerance) / UNITE,
            "marge_triangulaire_rad": (min(marges) - omega) / UNITE if marges else None,
            "voisinage": None if trace.voisinage is None else {
                "angle_exclusion_rad": trace.voisinage[0], "ecart_requetes_rad": trace.voisinage[1]},
            "contre_exemples": contre_exemples, "lemmes": lemmes, "unite": "2^-44"}
        certificat["empreinte_sha256"] = _sceller(certificat)
        return certificat


VERIFICATEUR = VerificateurBorneZ3()


# ------------------------------------------------------------------------------------------------------ index
class IndexElagueurBiche:
    """Index partitionné, quantifié en int8, reclassé en précision complète.

    `vecteurs` : matrice (n, d) ; chaque ligne est ramenée à la norme 1, le score d'un document est son
    cosinus avec la requête. `partitions` : nombre visé (par défaut la racine de n / 2) ; `methode` :
    `centroides` ou `lsh`. `stockage` : `disque` (précision complète dans un fichier projeté en mémoire, sous
    `dossier` ou dans un dossier temporaire supprimé à la fermeture) ou `memoire`. `cache` : un
    `CachePredictifSubMs` propre à cet index, ou rien. Refermer l'index par `fermer()` ou par `with`."""

    def __init__(self, vecteurs, identifiants=None, *, partitions: int | None = None, methode: str = CENTROIDES,
                 stockage: str = DISQUE, dossier=None, cache: CachePredictifSubMs | None = None,
                 mode: str = VECTEUR, verificateur: VerificateurBorneZ3 | None = None):
        if methode not in METHODES:
            raise ErreurBiche(f"methode attendue : {' ou '.join(METHODES)}")
        if stockage not in STOCKAGES:
            raise ErreurBiche(f"stockage attendu : {' ou '.join(STOCKAGES)}")
        if mode not in MODES:
            raise ErreurBiche(f"mode attendu : {' ou '.join(MODES)}")
        brute = _matrice(vecteurs)
        self.nombre, self.dimension = brute.shape
        self.identifiants = _identifiants(identifiants, self.nombre)
        self.mode, self.methode, self.stockage = mode, methode, stockage
        self.empreinte = _empreinte_corpus(self.identifiants, brute, mode)
        matrice = _unitaires(brute)
        voulues = (_nombre_partitions(self.nombre) if partitions is None
                   else _entier(partitions, "partitions", 1, min(self.nombre, MAX_PARTITIONS)))
        affectation = _partitionner(matrice, voulues, methode)
        rangement = np.argsort(affectation, kind="stable")
        matrice = matrice[rangement]
        debuts = np.append(np.unique(affectation[rangement], return_index=True)[1], self.nombre)
        self.partitions = len(debuts) - 1
        self._debuts = debuts.tolist()              # table inversée : la partition p tient les lignes d[p] à d[p+1]
        self._ordre = rangement.astype(np.uint16 if self.nombre <= 65_536 else np.uint32)
        self._centres, self._alpha = _calottes(matrice, debuts)
        self.quantificateur = QuantificateurInt8Calibre(matrice)
        self._codes = self.quantificateur.projeter(matrice)
        self._echelles = self.quantificateur.echelles
        self._garde = garde_numerique(self.dimension)
        self._erreur = self.quantificateur.erreur_max * (1.0 + 1e-6)
        self._tampon = np.empty(self.nombre, dtype=np.float32)
        self._verrou = threading.Lock()
        self.verificateur = VERIFICATEUR if verificateur is None else verificateur
        self.cache = None
        self._magasin = _Magasin(matrice, stockage, dossier, self.empreinte)
        try:
            self.attacher_cache(cache)
        except ErreurBiche:
            self.fermer()
            raise

    # -- cycle de vie
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exception) -> None:
        self.fermer()

    def fermer(self) -> None:
        """Libère la précision complète ; sur disque, supprime le fichier. Sans effet la seconde fois."""
        with self._verrou:
            magasin, self._magasin = self._magasin, None
        if magasin is not None:
            magasin.fermer()

    def attacher_cache(self, cache: CachePredictifSubMs | None) -> None:
        """Donne un cache à l'index (ou le lui retire). Un cache ne sert qu'un index."""
        if cache is not None:
            if not isinstance(cache, CachePredictifSubMs):
                raise ErreurBiche("cache attendu : CachePredictifSubMs")
            cache.lier(self.dimension)
        with self._verrou:
            self.cache = cache

    def _ouvert(self) -> np.ndarray:
        if self._magasin is None:
            raise ErreurBiche("index fermé")
        return self._magasin.vecteurs

    @property
    def chemin_magasin(self) -> Path | None:
        """Fichier de précision complète, ou None s'il est en RAM ou si l'index est fermé."""
        return None if self._magasin is None else self._magasin.chemin

    @property
    def tailles_partitions(self) -> tuple:
        return tuple(fin - debut for debut, fin in itertools.pairwise(self._debuts))

    def table_inversee(self) -> dict:
        """Table inversée : pour chaque partition, les rangs d'origine de ses documents, dans l'ordre rangé."""
        return {partition: tuple(self._ordre[debut:fin].tolist())
                for partition, (debut, fin) in enumerate(itertools.pairwise(self._debuts))}

    def verifier_integrite(self) -> bool:
        """Relit le magasin de précision complète et le compare au scellé SHA-256 posé à l'écriture."""
        with self._verrou:
            self._ouvert()
            return self._magasin.integre()

    def memoire(self) -> dict:
        """Octets tenus en RAM par l'index, et gain contre la matrice float32 que demande la force brute.
        `gain_memoire_vecteurs` ne compte que les codes et leur calibration ; `gain_memoire_index` compte tout
        ce que l'index garde : pivots, calottes, table inversée, tampon de balayage, et la précision complète
        si elle est en RAM. Les identifiants, communs aux deux, ne sont pas comptés ; le cache l'est à part."""
        reference = 4 * self.nombre * self.dimension
        codes = self._codes.nbytes
        pas = self._echelles.nbytes + self.quantificateur.amplitudes.nbytes
        table = sys.getsizeof(self._debuts) + sum(sys.getsizeof(debut) for debut in self._debuts)
        structures = (self._centres.nbytes + self._alpha.nbytes + self._ordre.nbytes + self._tampon.nbytes
                      + table)
        en_ram = reference if self.stockage == MEMOIRE else 0
        return {"stockage": self.stockage, "octets_reference_float32": reference, "octets_codes_int8": codes,
                "octets_calibration": pas, "octets_structures": structures,
                "octets_precision_ram": en_ram, "octets_precision_disque": reference - en_ram,
                "octets_index_ram": codes + pas + structures + en_ram,
                "octets_cache": 0 if self.cache is None else self.cache.octets(),
                "gain_memoire_vecteurs": 1.0 - (codes + pas) / reference,
                "gain_memoire_index": 1.0 - (codes + pas + structures + en_ram) / reference}

    def prechauffer(self, recherches: int = 8) -> dict:
        """Lit une fois la précision complète (ses pages entrent dans le cache du système), exerce les deux
        étages sur quelques vecteurs du corpus et prouve les lemmes : la première requête ne paie plus ces
        mises en route."""
        _entier(recherches, "recherches", 0, 1000)
        with self._verrou:
            vecteurs = self._ouvert()
            for debut in range(0, self.nombre, LOT_LIGNES):
                float(vecteurs[debut:debut + LOT_LIGNES].sum(dtype=np.float64))
            amorces = np.array(vecteurs[::max(1, self.nombre // max(1, recherches))][:recherches])
        for amorce in amorces:
            self.rechercher(amorce, min(5, self.nombre), cache=False)
        for amorce in amorces[:1]:
            self.rechercher(amorce, min(5, self.nombre), certifier=True, cache=False)
        return {"octets_lus": 4 * self.nombre * self.dimension, "recherches": len(amorces),
                "lemmes": self.verificateur.lemmes()}

    # -- recherche
    def _requete(self, requete) -> np.ndarray:
        """Requête ramenée à la norme 1 et rangée en float32 : c'est elle que l'on score."""
        try:
            vecteur = np.asarray(requete, dtype=np.float64)
        except (TypeError, ValueError) as exc:
            raise ErreurBiche("requête attendue : vecteur de nombres") from exc
        if vecteur.shape != (self.dimension,):
            raise ErreurBiche(f"requête attendue : vecteur de dimension {self.dimension}")
        with np.errstate(over="ignore", invalid="ignore"):
            carre = float(vecteur @ vecteur)
        if not 0.0 < carre < math.inf:              # nul, non fini, ou hors d'échelle : on remet à l'échelle
            etendue = float(np.abs(vecteur).max())
            if not 0.0 < etendue < math.inf:
                raise ErreurBiche("requête sans direction : vecteur nul ou composante non finie")
            vecteur = vecteur / etendue
            carre = float(vecteur @ vecteur)
        return (vecteur / math.sqrt(carre)).astype(np.float32)

    def _exacts(self, lignes: np.ndarray, requete64: np.ndarray) -> np.ndarray:
        """Scores de précision complète : vecteurs float32 du magasin, produit et somme par paires en float64.
        Une ligne reçoit le même score, au bit près, qu'elle soit scorée seule ou avec tout le corpus."""
        return np.multiply(self._magasin.vecteurs[lignes], requete64).sum(axis=1)

    def _fouiller(self, requete: np.ndarray, requete64: np.ndarray, profondeur: int, sondes_max: int | None,
                  rayon: float) -> _Entree:
        """Les deux étages, verrou tenu. Rend les candidats reclassés, triés, et la trace de l'élagage."""
        garde, erreur = self._garde, self._erreur
        codes, bornes, tampon, somme = self._codes, self._debuts, self._tampon, np.einsum
        poids = requete * self._echelles
        angles = np.arccos(np.minimum((self._centres @ requete).astype(np.float64) + garde, 1.0))
        marges = angles - self._alpha
        ordre = np.argsort(marges, kind="stable")
        triees, rangs = marges[ordre], ordre.tolist()
        segments, position, sondees = [], 0, 0
        while position < profondeur:                # partitions les plus prometteuses : de quoi fixer un seuil
            debut, fin = bornes[rangs[sondees]], bornes[rangs[sondees] + 1]
            sondees += 1
            somme("ij,j->i", codes[debut:fin], poids, out=tampon[position:position + fin - debut])
            segments.append((position, debut))
            position += fin - debut
        seuil = float(np.partition(tampon[:position], position - profondeur)[position - profondeur])
        omega = math.acos(_borne(seuil - erreur - 5.0 * garde)) + rayon
        cible = max(sondees, int(np.searchsorted(triees, omega, side="right")))
        if sondes_max is not None:
            cible = max(sondees, min(cible, sondes_max))
        if cible > sondees:                         # partitions que le seuil n'écarte pas, par tranches contiguës
            reste = sorted(rangs[sondees:cible])
            premiere = derniere = reste[0]
            for partition in (*reste[1:], -1):
                if partition == derniere + 1:
                    derniere = partition
                    continue
                debut, fin = bornes[premiere], bornes[derniere + 1]
                somme("ij,j->i", codes[debut:fin], poids, out=tampon[position:position + fin - debut])
                segments.append((position, debut))
                position += fin - debut
                premiere = derniere = partition
            sondees = cible
            seuil = float(np.partition(tampon[:position], position - profondeur)[position - profondeur])
        if rayon:
            libre = math.acos(_borne(seuil - erreur - 3.0 * garde)) + rayon
            coupe = np.float32(math.cos(min(math.pi, libre)) - erreur - 2.0 * garde)
        else:
            coupe = np.float32(seuil - 2.0 * erreur - 5.0 * garde)
        positions = np.flatnonzero(tampon[:position] >= coupe)
        if len(segments) == 1:
            lignes = positions + segments[0][1]
        else:
            departs, premieres = np.array(segments).T
            lignes = positions + (premieres - departs)[np.searchsorted(departs, positions, side="right") - 1]
        exacts, docs = self._exacts(lignes, requete64), self._ordre[lignes]
        tri = np.lexsort((docs, -exacts))
        exacts = exacts[tri]
        trace = TraceElagage(requete, profondeur, float(exacts[profondeur - 1]),
                             float(coupe) if len(positions) < position else None, triees[sondees:], erreur, garde,
                             self.partitions, sondees, position, len(positions), self.nombre)
        return _Entree(lignes[tri], docs[tri], exacts, trace)

    def _predire(self, memoire: CachePredictifSubMs, requete: np.ndarray, requete64: np.ndarray,
                 top_k: int) -> _Entree | None:
        """Réponse tirée des candidats d'une requête voisine, si l'inégalité triangulaire la prouve exacte :
        tout vecteur hors de ces candidats est à plus de `angle` de la requête d'origine, donc à plus de
        `angle - écart` de celle-ci."""
        voisine = memoire.voisine(requete)
        if voisine is None:
            return None
        source, gardee = voisine
        if len(source.lignes) < top_k:
            return None
        difference = requete64 - gardee
        corde = math.sqrt(float(difference @ difference))
        ecart = 2.0 * math.asin(min(1.0, corde / 2.0)) * (1.0 + 1e-6) + 1e-9
        if source.angle - ecart <= 0.0:
            return None
        exacts = self._exacts(source.lignes, requete64)
        tri = np.lexsort((source.docs, -exacts))
        exacts = exacts[tri]
        seuil = float(exacts[top_k - 1])
        if source.angle - ecart - 1e-9 <= math.acos(_borne(seuil - 2.0 * self._garde)):
            return None
        memoire.confirmer(source)
        trace = TraceElagage(requete, top_k, seuil, None, (), self._erreur, self._garde, self.partitions, 0,
                             len(exacts), len(exacts), self.nombre, (source.angle, ecart))
        return _Entree(source.lignes[tri], source.docs[tri], exacts, trace)

    def rechercher(self, requete, top_k: int = 5, *, sondes_max: int | None = None, certifier: bool = False,
                   cache: bool = True) -> ResultatBiche:
        """Les `top_k` documents de plus grand cosinus avec `requete`, à égalité dans l'ordre du corpus.

        Sans `sondes_max`, l'élagage ne dépasse jamais ce que les bornes permettent : la réponse est celle de
        `recherche_exhaustive`. `sondes_max` plafonne le nombre de partitions balayées ; la réponse peut alors
        être approchée, le cache est laissé de côté et le certificat le dit (`BORNE_REFUTEE_Z3`).
        `certifier` joint le certificat Z3 ; sa durée est comptée à part, dans `latence_preuve_ms`.
        `latence_ms` couvre la normalisation de la requête, le cache, les deux étages et le classement."""
        debut = time.perf_counter_ns()
        _entier(top_k, "top_k", 1, MAX_TOP_K)
        if sondes_max is not None:
            _entier(sondes_max, "sondes_max", 1, MAX_PARTITIONS)
        vecteur = self._requete(requete)
        top_k = min(top_k, self.nombre)
        with self._verrou:
            self._ouvert()
            memoire = self.cache if cache and sondes_max is None else None
            vecteur64 = vecteur.astype(np.float64)
            entree, origine = None, ORIGINE_INDEX
            if memoire is not None:
                cle = memoire.cle(vecteur)
                entree = memoire.exacte(cle, top_k)
                if entree is not None:
                    origine = ORIGINE_CACHE_EXACT
                else:
                    entree = self._predire(memoire, vecteur, vecteur64, top_k)
                    if entree is not None:
                        origine = ORIGINE_CACHE_VOISINAGE
            if entree is None:
                if memoire is None:
                    entree = self._fouiller(vecteur, vecteur64, top_k, sondes_max, 0.0)
                else:
                    entree = self._fouiller(vecteur, vecteur64, memoire.profondeur(top_k, self.nombre), None,
                                            memoire.rayon_prediction)
                    entree.angle = _angle_exclusion(entree.trace)
                    memoire.inscrire(cle, vecteur, entree)
        rangs = tuple(entree.docs[:top_k].tolist())
        noms = self.identifiants
        resultat = ResultatBiche(tuple([noms[rang] for rang in rangs]), tuple(entree.scores[:top_k].tolist()), rangs,
                                 (time.perf_counter_ns() - debut) / 1e6, origine, entree.trace, entree.certificat)
        if not certifier:
            return resultat
        debut = time.perf_counter_ns()
        if entree.certificat is None:
            entree.certificat = self.verificateur.certifier(entree.trace, self.empreinte)
        return resultat._replace(certificat=entree.certificat,
                                 latence_preuve_ms=(time.perf_counter_ns() - debut) / 1e6)

    def recherche_exhaustive(self, requete, top_k: int = 5) -> tuple:
        """La référence : (identifiants, scores, rangs) des `top_k` meilleurs, tous les vecteurs étant scorés
        en précision complète, sans index. Même arithmétique que le reclassement, mêmes égalités."""
        _entier(top_k, "top_k", 1, MAX_TOP_K)
        vecteur64 = self._requete(requete).astype(np.float64)
        with self._verrou:
            self._ouvert()
            scores = np.empty(self.nombre, dtype=np.float64)
            for debut in range(0, self.nombre, LOT_LIGNES):
                lignes = np.arange(debut, min(debut + LOT_LIGNES, self.nombre))
                scores[debut:debut + LOT_LIGNES] = self._exacts(lignes, vecteur64)
            tri = np.lexsort((self._ordre, -scores))[:top_k]
            rangs = tuple(self._ordre[tri].tolist())
        return tuple(self.identifiants[rang] for rang in rangs), tuple(scores[tri].tolist()), rangs


# ------------------------------------------------------------------------------------------------------ texte
def projeter_texte(texte: str, dimension: int = DIMENSION_TEXTE) -> np.ndarray:
    """Projection lexicale d'un texte par hachage signé (CRC-32) : chaque mot, minuscule et sans accent, hors
    mots vides, vote dans une case ; ses trigrammes de caractères votent pour moitié. Deux textes qui partagent
    des mots ou des racines ont un cosinus élevé. Ce n'est pas un modèle sémantique : un synonyme ne vote pas."""
    if not isinstance(texte, str) or not 0 < len(texte) <= MAX_TEXTE:
        raise ErreurBiche(f"texte attendu : chaîne non vide de {MAX_TEXTE} caractères au plus")
    _entier(dimension, "dimension", 8, MAX_DIMENSION)
    brut = unicodedata.normalize("NFKD", texte.lower().replace("œ", "oe").replace("æ", "ae"))
    plat = "".join(caractere for caractere in brut if not unicodedata.combining(caractere))
    cases, condense = [0.0] * dimension, zlib.crc32
    for mot in _RE_MOT.findall(plat):
        if mot in _MOTS_VIDES:
            continue
        empreinte = condense(mot.encode())
        cases[empreinte % dimension] += 1.0 if empreinte & 0x80000000 else -1.0
        balise = f"^{mot}$"
        for debut in range(len(balise) - 2):
            empreinte = condense(balise[debut:debut + 3].encode())
            cases[empreinte % dimension] += POIDS_TRIGRAMME if empreinte & 0x80000000 else -POIDS_TRIGRAMME
    vecteur = np.asarray(cases, dtype=np.float64)
    if not vecteur.any():
        raise ErreurBiche("texte sans mot indexable")
    return vecteur


# ------------------------------------------------------------------------------------------------------- banc
@dataclass(frozen=True)
class RapportVitesseBiche:
    """Rapport signé du banc de vitesse. `resultats` (rappel, élagage, mémoire, bornes Z3, cache) ne dépend
    que du corpus et du code : `empreinte_resultats_sha256` est la même d'une exécution à l'autre sur un même
    poste. `latences` dépend de la machine ; `empreinte_sha256` scelle le rapport entier."""
    schema: str
    version: str
    etape: int
    famille: str
    dispersion: float | None
    graine: int
    vecteurs: int
    dimension: int
    requetes: int
    top_k: int
    passes: int
    methode: str
    index_sha256: str
    resultats: dict
    latences: dict
    seuils: dict
    ecarts: tuple
    conforme: bool
    tokens_cloud: int
    empreinte_resultats_sha256: str
    empreinte_sha256: str

    def vers_dict(self) -> dict:
        return {**asdict(self), "ecarts": list(self.ecarts)}

    def verifier(self) -> bool:
        """Vrai si les deux empreintes sont bien celles du contenu."""
        return (verifier_empreinte(self.vers_dict())
                and self.empreinte_resultats_sha256 == hashlib.sha256(_canonique(self.resultats)).hexdigest())


def corpus_banc(vecteurs: int = 2000, dimension: int = 128, requetes: int = 100, famille: str = THEMATIQUE,
                graine: int = GRAINE_BANC, dispersion: float = DISPERSION_BANC) -> tuple:
    """(corpus, requêtes, requêtes d'échauffement) en float32, de norme 1, tirés d'une graine.
    `thematique` : THEMES_BANC axes ; un vecteur est son axe plus un bruit de norme `dispersion`, comme des
    passages qui traitent d'un même sujet. `isotrope` : directions uniformes, sans aucune structure, le pire
    cas pour l'élagage. Les requêtes suivent la même loi que le corpus et sont tirées à part."""
    _entier(vecteurs, "vecteurs", 1, MAX_DOCUMENTS)
    _entier(dimension, "dimension", 2, MAX_DIMENSION)
    _entier(requetes, "requetes", 1, 1000)
    _entier(graine, "graine", 0, 2 ** 32 - 1)
    if vecteurs * dimension > MAX_ELEMENTS:
        raise ErreurBiche(f"corpus du banc : {MAX_ELEMENTS} composantes au plus")
    if famille not in FAMILLES_BANC:
        raise ErreurBiche(f"famille attendue : {' ou '.join(FAMILLES_BANC)}")
    if isinstance(dispersion, bool) or not isinstance(dispersion, (int, float)) or not 0.0 <= dispersion <= 10.0:
        raise ErreurBiche("dispersion attendue : nombre de 0 à 10")
    alea = np.random.Generator(np.random.PCG64(graine))

    def directions(nombre: int) -> np.ndarray:
        return _unitaires(alea.standard_normal((nombre, dimension)).astype(np.float32))

    axes = directions(THEMES_BANC)

    def tirer(nombre: int) -> np.ndarray:
        if famille == ISOTROPE:
            return directions(nombre)
        return _unitaires(axes[np.arange(nombre) % THEMES_BANC] + np.float32(dispersion) * directions(nombre))

    return tirer(vecteurs), tirer(requetes), tirer(ECHAUFFEMENT_BANC)


def _force_brute(corpus: np.ndarray, requete: np.ndarray, top_k: int) -> np.ndarray:
    """Recherche exhaustive float32 en RAM, par BLAS : le point de comparaison de vitesse."""
    scores = corpus @ requete
    meilleurs = np.argpartition(scores, len(scores) - top_k)[len(scores) - top_k:]
    return meilleurs[np.argsort(-scores[meilleurs], kind="stable")]


def banc_vitesse(vecteurs: int = 2000, dimension: int = 128, requetes: int = 100, top_k: int = 5,
                 famille: str = THEMATIQUE, graine: int = GRAINE_BANC, passes: int = 5, methode: str = CENTROIDES,
                 dossier=None, dispersion: float = DISPERSION_BANC) -> RapportVitesseBiche:
    """Banc de vitesse sur index préchauffé : `requetes` requêtes tirées à part, cache coupé, `passes` passes,
    ramasse-miettes suspendu pendant les mesures. `latences.recherche` résume toutes les mesures, une par
    requête et par passe : c'est elle qui est jugée. `latences.meilleure_passe` garde la meilleure mesure de
    chaque requête, son coût sans le bruit du poste. Le rappel est mesuré contre `recherche_exhaustive`,
    chaque trace est remise à Z3, puis le cache est éprouvé : mêmes requêtes rejouées, et requêtes bruitées."""
    _entier(passes, "passes", 1, 50)
    _entier(top_k, "top_k", 1, MAX_TOP_K)
    corpus, questions, echauffement = corpus_banc(vecteurs, dimension, requetes, famille, graine, dispersion)
    attendus = min(top_k, vecteurs)
    debut = time.perf_counter_ns()
    index = IndexElagueurBiche(corpus, methode=methode, dossier=dossier)
    indexation_ms = (time.perf_counter_ns() - debut) / 1e6
    try:
        index.prechauffer()
        for question in echauffement:
            index.rechercher(question, top_k, cache=False)
            _force_brute(corpus, question, attendus)
        references = [index.recherche_exhaustive(question, top_k) for question in questions]
        mesures, brutes, reponses = [[] for _ in questions], [], []
        ramasse_miettes = gc.isenabled()
        gc.disable()
        try:
            for passe in range(passes):
                for rang, question in enumerate(questions):
                    reponse = index.rechercher(question, top_k, cache=False)
                    mesures[rang].append(reponse.latence_ms)
                    if not passe:
                        reponses.append(reponse)
                for question in questions:
                    depart = time.perf_counter_ns()
                    _force_brute(corpus, question, attendus)
                    brutes.append((time.perf_counter_ns() - depart) / 1e6)
        finally:
            if ramasse_miettes:
                gc.enable()
        rappel = statistics.fmean(len(set(reponse.rangs) & set(reference[2])) / attendus
                                  for reponse, reference in zip(reponses, references))
        identiques = sum(reponse.rangs == reference[2] and reponse.scores == reference[1]
                         for reponse, reference in zip(reponses, references))
        statuts, bornes, validees, preuves = {}, 0, 0, []
        for reponse in reponses:
            depart = time.perf_counter_ns()
            certificat = index.verificateur.certifier(reponse.trace, index.empreinte)
            preuves.append((time.perf_counter_ns() - depart) / 1e6)
            statuts[certificat["statut"]] = statuts.get(certificat["statut"], 0) + 1
            bornes += certificat["bornes_total"]
            validees += certificat["bornes_validees"]
        memoire = index.memoire()
        cache = _banc_cache(index, questions, top_k, graine)
        elagage = {
            "partitions": index.partitions, "methode": methode,
            "partitions_sondees_moyenne": round(statistics.fmean(r.trace.sondees for r in reponses), 3),
            "vecteurs_parcourus_moyenne": round(statistics.fmean(r.trace.parcourus for r in reponses), 3),
            "candidats_reclasses_moyenne": round(statistics.fmean(r.trace.reclasses for r in reponses), 3),
            "taux_elagage": round(statistics.fmean(r.taux_elagage for r in reponses), 6),
            "taux_elagage_precision": round(statistics.fmean(r.taux_elagage_precision for r in reponses), 6)}
        resultats = {"rappel": rappel, "requetes_identiques": identiques, "elagage": elagage,
                     "memoire": memoire, "quantification": index.quantificateur.bilan(),
                     "bornes_z3": {"total": bornes, "validees": validees, "statuts": statuts,
                                   "requetes_certifiees": statuts.get(BORNE_RAPPEL_CERTIFIEE_Z3, 0)},
                     "lemmes": index.verificateur.lemmes(), "cache": cache["resultats"]}
        latences = {"recherche": _resume_latences([mesure for serie in mesures for mesure in serie]),
                    "meilleure_passe": _resume_latences([min(serie) for serie in mesures]),
                    "force_brute_float32": _resume_latences(brutes), "preuve_z3": _resume_latences(preuves),
                    "indexation_ms": round(indexation_ms, 3), "mesures": passes * len(questions),
                    **cache["latences"]}
        empreinte_index = index.empreinte
    finally:
        index.fermer()
    seuils = {"budget_p50_ms": BUDGET_P50_MS, "budget_p95_ms": BUDGET_P95_MS, "rappel_min": SEUIL_RAPPEL,
              "gain_memoire_min": SEUIL_GAIN_MEMOIRE, "bornes_validees_min": 1.0}
    ecarts = []
    if not latences["recherche"]["p50_ms"] < BUDGET_P50_MS:
        ecarts.append("latence P50 hors budget")
    if not latences["recherche"]["p95_ms"] < BUDGET_P95_MS:
        ecarts.append("latence P95 hors budget")
    if rappel < SEUIL_RAPPEL:
        ecarts.append("rappel sous le seuil")
    if memoire["gain_memoire_index"] < SEUIL_GAIN_MEMOIRE:
        ecarts.append("gain mémoire sous le seuil")
    if validees != bornes or statuts != {BORNE_RAPPEL_CERTIFIEE_Z3: len(reponses)}:
        ecarts.append("borne non validée par Z3")
    if cache["resultats"]["reponses_fausses"]:
        ecarts.append("réponse de cache différente de la recherche exhaustive")
    corps = {"schema": SCHEMA, "version": VERSION, "etape": ETAPE, "famille": famille,
             "dispersion": float(dispersion) if famille == THEMATIQUE else None, "graine": graine,
             "vecteurs": vecteurs, "dimension": dimension, "requetes": requetes, "top_k": top_k, "passes": passes,
             "methode": methode, "index_sha256": empreinte_index, "resultats": resultats, "latences": latences,
             "seuils": seuils, "ecarts": ecarts, "conforme": not ecarts, "tokens_cloud": 0,
             "empreinte_resultats_sha256": hashlib.sha256(_canonique(resultats)).hexdigest()}
    return RapportVitesseBiche(**{**corps, "ecarts": tuple(ecarts)}, empreinte_sha256=_sceller(corps))


def _banc_cache(index: IndexElagueurBiche, questions: np.ndarray, top_k: int, graine: int) -> dict:
    """Épreuve du cache : chaque requête est posée (manque), reposée (clé exacte), puis reposée bruitée
    (voisinage). Toute réponse servie par le cache est ensuite comparée à la recherche exhaustive, une fois
    le lot chronométré : intercalée, la vérification viderait les caches du processeur entre deux mesures."""
    index.attacher_cache(CachePredictifSubMs(capacite=min(MAX_CAPACITE_CACHE, len(questions))))
    alea = np.random.Generator(np.random.PCG64(graine + 1))
    bruitees = questions + np.float32(BRUIT_VOISINAGE_BANC) * _unitaires(
        alea.standard_normal(questions.shape).astype(np.float32))
    exactes, voisines, origines, fausses = [], [], {}, 0
    for question in questions:
        index.rechercher(question, top_k)
    for serie, lot in ((exactes, questions), (voisines, bruitees)):
        reponses = [index.rechercher(question, top_k) for question in lot]
        for question, reponse in zip(lot, reponses):
            origines[reponse.origine] = origines.get(reponse.origine, 0) + 1
            if reponse.origine != ORIGINE_INDEX:
                serie.append(reponse.latence_ms)
                fausses += reponse.rangs != index.recherche_exhaustive(question, top_k)[2]
    stats = index.cache.stats()
    index.attacher_cache(None)
    return {"resultats": {"origines": origines, "reponses_fausses": fausses, "octets": stats["octets"],
                          "bruit_voisinage": BRUIT_VOISINAGE_BANC, "entrees": stats["entrees"]},
            "latences": {"cache_exact": _resume_latences(exactes) if exactes else None,
                         "cache_voisinage": _resume_latences(voisines) if voisines else None}}


# -------------------------------------------------------------------------------------------------- outil MCP
_REGISTRE: OrderedDict = OrderedDict()
_ALIAS: dict = {}
_VERROU_REGISTRE = threading.Lock()


def fermer_registre() -> None:
    """Referme les index gardés par l'outil MCP et supprime leurs fichiers."""
    with _VERROU_REGISTRE:
        ouverts = list(_REGISTRE.values())
        _REGISTRE.clear()
        _ALIAS.clear()
    for index in ouverts:
        index.fermer()


atexit.register(fermer_registre)


def _composantes(valeurs, champ: str) -> list:
    if not isinstance(valeurs, list) or not valeurs:
        raise ErreurBiche(f"{champ} : liste non vide de nombres attendue")
    if len(valeurs) > MAX_DIMENSION:
        raise ErreurBiche(f"{champ} : {MAX_DIMENSION} composantes au plus")
    for valeur in valeurs:
        if type(valeur) not in (int, float):
            raise ErreurBiche(f"{champ} : liste non vide de nombres attendue")
    return valeurs


def _lire_documents(documents) -> tuple:
    """(identifiants ou None, lignes, mode). Un document est {id?, vecteur} ou {id?, texte}, ou directement un
    vecteur ou un texte ; un corpus ne mêle pas les deux."""
    if not isinstance(documents, list) or not documents:
        raise ErreurBiche("corpus attendu : liste non vide de documents")
    if len(documents) > MAX_DOCUMENTS:
        raise ErreurBiche(f"corpus : {MAX_DOCUMENTS} documents au plus")
    noms, vecteurs, textes = [], [], []
    for rang, document in enumerate(documents):
        contenu = document
        if isinstance(document, dict):
            if set(document) - _CHAMPS_DOCUMENT or ("vecteur" in document) == ("texte" in document):
                raise ErreurBiche(f"document {rang} : champs attendus « id » et « vecteur » ou « texte »")
            contenu = document["vecteur"] if "vecteur" in document else document["texte"]
            if "id" in document:
                noms.append(document["id"])
        if isinstance(contenu, str):
            textes.append(projeter_texte(contenu))
        elif isinstance(contenu, list):
            vecteurs.append(_composantes(contenu, f"document {rang}"))
        else:
            raise ErreurBiche(f"document {rang} : vecteur (liste de nombres) ou texte attendu")
    if vecteurs and textes:
        raise ErreurBiche("corpus mixte : des vecteurs partout ou des textes partout")
    if noms and len(noms) != len(documents):
        raise ErreurBiche("identifiants : un « id » par document, ou aucun")
    return (noms or None), (np.stack(textes) if textes else vecteurs), (TEXTE if textes else VECTEUR)


def _index_connu(empreinte: str, alias: bool = False) -> IndexElagueurBiche | None:
    """Index gardé sous cette empreinte ; avec `alias`, sous celle d'un texte JSON déjà remis, ou rien."""
    with _VERROU_REGISTRE:
        cle = _ALIAS.get(empreinte) if alias else empreinte
        index = _REGISTRE.get(cle)
        if index is not None:
            _REGISTRE.move_to_end(cle)
        elif not alias:
            raise ErreurBiche("index inconnu de ce processus : remettre le corpus (documents)")
        return index


def _index_du_corpus(corpus_json) -> tuple:
    """(index, déjà connu, durée d'indexation en ms). Le corpus est une liste de documents, un objet
    {documents}, ou l'empreinte `index_sha256` d'un corpus déjà indexé par ce processus. Le registre garde
    CAPACITE_REGISTRE index préchauffés ; le plus anciennement servi est refermé quand un autre arrive."""
    debut = time.perf_counter_ns()
    lot, brut = corpus_json, None
    if isinstance(corpus_json, str):
        if _RE_EMPREINTE.fullmatch(corpus_json.strip()):
            return _index_connu(corpus_json.strip()), True, 0.0
        if len(corpus_json) > MAX_JSON:
            raise ErreurBiche(f"corpus_json : {MAX_JSON} caractères au plus")
        brut = hashlib.sha256(corpus_json.encode("utf-8", "surrogatepass")).hexdigest()
        index = _index_connu(brut, alias=True)
        if index is not None:
            return index, True, 0.0
        try:
            lot = json.loads(corpus_json)
        except (ValueError, RecursionError) as exc:
            raise ErreurBiche("corpus_json : JSON illisible") from exc
    if isinstance(lot, dict):
        if len(lot) != 1 or set(lot) - _CHAMPS_CORPUS:
            raise ErreurBiche("corpus attendu : liste de documents, {documents} ou {index_sha256}")
        if "index_sha256" in lot:
            empreinte = lot["index_sha256"]
            if not isinstance(empreinte, str) or not _RE_EMPREINTE.fullmatch(empreinte):
                raise ErreurBiche("index_sha256 attendu : 64 chiffres hexadécimaux")
            return _index_connu(empreinte), True, 0.0
        lot = lot["documents"]
    noms, lignes, mode = _lire_documents(lot)
    matrice = _matrice(lignes, "corpus")
    empreinte = _empreinte_corpus(_identifiants(noms, len(matrice)), matrice, mode)
    with _VERROU_REGISTRE:
        index = _REGISTRE.get(empreinte)
        if index is not None:
            _REGISTRE.move_to_end(empreinte)
            if brut is not None:
                _ALIAS[brut] = empreinte
            return index, True, 0.0
    neuf = IndexElagueurBiche(matrice, noms, mode=mode, dossier=os.environ.get(VARIABLE_DOSSIER) or None,
                              cache=CachePredictifSubMs())
    try:
        neuf.prechauffer()
    except BaseException:
        neuf.fermer()
        raise
    a_fermer = []
    with _VERROU_REGISTRE:
        index = _REGISTRE.setdefault(empreinte, neuf)
        if index is not neuf:                       # un autre fil a indexé ce corpus entre-temps
            a_fermer.append(neuf)
        while len(_REGISTRE) > CAPACITE_REGISTRE:
            a_fermer.append(_REGISTRE.popitem(last=False)[1])
        if brut is not None:
            _ALIAS[brut] = empreinte
        for alias in [alias for alias, cible in _ALIAS.items() if cible not in _REGISTRE]:
            del _ALIAS[alias]
        while len(_ALIAS) > CAPACITE_ALIAS:
            del _ALIAS[next(iter(_ALIAS))]
    for ancien in a_fermer:
        ancien.fermer()
    return index, False, (time.perf_counter_ns() - debut) / 1e6


def _lire_requete(requete, index: IndexElagueurBiche) -> tuple:
    """(vecteur, mode). Une chaîne qui se lit comme une liste JSON est un vecteur ; toute autre est un texte."""
    if isinstance(requete, str):
        texte = requete.strip()
        if len(texte) > MAX_JSON:
            raise ErreurBiche(f"requête : {MAX_JSON} caractères au plus")
        vecteur = None
        if texte.startswith("["):
            with contextlib.suppress(ValueError, RecursionError):
                vecteur = json.loads(texte)
        if not isinstance(vecteur, list):
            if index.mode != TEXTE:
                raise ErreurBiche("requête textuelle sur un corpus de vecteurs : remettre un vecteur de "
                                  f"dimension {index.dimension}")
            return projeter_texte(texte, index.dimension), TEXTE
        requete = vecteur
    if isinstance(requete, list):
        return _composantes(requete, "requête"), VECTEUR
    raise ErreurBiche("requête attendue : vecteur (liste de nombres) ou texte")


def rechercher_index_biche(requete_vecteur_ou_texte, top_k: int = 5, corpus_json="") -> dict:
    """Point d'entrée de l'outil MCP : indexe le corpus s'il ne l'est pas déjà, cherche, prouve, scelle.

    `corpus_json` : liste de documents {id?, vecteur} ou {id?, texte} (ou de vecteurs, ou de textes), en JSON
    ou déjà décodée ; ou l'empreinte `index_sha256` rendue par un appel précédent, qui évite de renvoyer le
    corpus. `requete_vecteur_ou_texte` : vecteur (liste ou JSON) ou, sur un corpus de textes, texte.
    L'empreinte de la réponse couvre tout sauf les latences et l'état du cache. Une requête servie par
    voisinage porte une autre trace, donc une autre empreinte, pour les mêmes résultats."""
    _entier(top_k, "top_k", 1, MAX_TOP_K)
    if not isinstance(corpus_json, (str, list, dict)) or not corpus_json:
        raise ErreurBiche("corpus_json attendu : liste de documents, {documents} ou index_sha256")
    index, connu, indexation_ms = _index_du_corpus(corpus_json)
    debut = time.perf_counter_ns()
    vecteur, mode_requete = _lire_requete(requete_vecteur_ou_texte, index)
    lecture_ms = (time.perf_counter_ns() - debut) / 1e6 if mode_requete == TEXTE else 0.0
    resultat = index.rechercher(vecteur, top_k, certifier=True)
    trace, certificat = resultat.trace, resultat.certificat
    latence_ms = round(resultat.latence_ms + lecture_ms, 4)
    reponse = {
        "schema": SCHEMA, "version": VERSION, "statut": certificat["statut"],
        "resultats": [{"rang": rang, "id": nom, "score": score}
                      for rang, (nom, score) in enumerate(zip(resultat.identifiants, resultat.scores), 1)],
        "top_k": top_k, "mode_requete": mode_requete, "requete_sha256": certificat["requete_sha256"],
        "taux_elagage": round(resultat.taux_elagage, 6),
        "elagage": {"vecteurs": trace.total, "vecteurs_parcourus_int8": trace.parcourus,
                    "candidats_reclasses": trace.reclasses, "partitions": trace.partitions,
                    "partitions_sondees": trace.sondees,
                    "taux_elagage_precision": round(resultat.taux_elagage_precision, 6)},
        "certificat_z3": certificat,
        "index": {"index_sha256": index.empreinte, "mode": index.mode, "documents": index.nombre,
                  "dimension": index.dimension, "partitions": index.partitions, "methode": index.methode,
                  "memoire": index.memoire()},
        "origine": resultat.origine, "cache": index.cache.stats(), "index_reutilise": connu,
        "latence_ms": latence_ms, "latence_preuve_ms": round(resultat.latence_preuve_ms, 4),
        "latence_indexation_ms": round(indexation_ms, 3), "budget_latence_ms": BUDGET_P95_MS,
        "dans_budget_latence": latence_ms < BUDGET_P95_MS, "tokens_cloud": 0}
    reponse["index"]["memoire"].pop("octets_cache")
    reponse["empreinte_sha256"] = _sceller(reponse)
    return reponse


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Biche de Cérynie (v1.53) : index vectoriel int8 élagué, "
                                                    "certifié par Z3, et son banc de vitesse.")
    analyseur.add_argument("--banc", action="store_true", help="lance le banc de vitesse et affiche son rapport")
    analyseur.add_argument("--famille", default=THEMATIQUE, choices=FAMILLES_BANC)
    analyseur.add_argument("--methode", default=CENTROIDES, choices=METHODES)
    analyseur.add_argument("--vecteurs", type=int, default=2000)
    analyseur.add_argument("--dimension", type=int, default=128)
    analyseur.add_argument("--requetes", type=int, default=100)
    analyseur.add_argument("--top-k", type=int, default=5)
    analyseur.add_argument("--passes", type=int, default=5)
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    analyseur.add_argument("--dispersion", type=float, default=DISPERSION_BANC)
    options = analyseur.parse_args(arguments)
    if not options.banc:
        analyseur.print_help()
        return 0
    try:
        rapport = banc_vitesse(options.vecteurs, options.dimension, options.requetes, options.top_k,
                               options.famille, options.graine, options.passes, options.methode,
                               dispersion=options.dispersion)
    except ErreurBiche as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2
    print(json.dumps(rapport.vers_dict(), ensure_ascii=False, indent=2))
    return 0 if rapport.conforme else 1


if __name__ == "__main__":
    sys.exit(main())
