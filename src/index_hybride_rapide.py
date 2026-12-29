"""Index hybride en mémoire : similarité cosinus, BM25 et fusion par rang réciproque (étape 114).

``MoteurIndexHybride`` s'appuie sur ``gnj_rust_core.IndexHybrideRust`` si le noyau l'expose, sinon sur un miroir Python
de ``rust_core/src/index_hybride_rust.rs`` : mêmes formules, même ordre des additions, même départage. Toute retouche
d'un calcul se fait des deux côtés. Rien ne sort du poste.

Conventions :

* Un rang commence à 1. Le rang 0 signifie « absent de ce classement » et n'apporte rien à la fusion : c'est le cas d'un
  document sans aucun terme de la requête (BM25), ou d'un vecteur nul (le cosinus n'y est pas défini).
* Un document absent des deux classements n'est pas rendu.
* Le filtre s'applique avant le classement ; l'IDF et la longueur moyenne restent ceux du corpus entier.
* Un terme répété dans la requête compte autant de fois qu'il y figure.
* Seul écart connu avec Rust : 75 caractères ajoutés à Unicode après la version de Python 3.12 (15.0), que le miroir
  prend pour des séparateurs ou ne met pas en minuscules. Aucun ne sert en français ni en anglais.

Contrat attendu de la classe native (liaison à écrire dans ``rust_core/src/pont.rs``) :

* ``IndexHybrideRust(k1, b, rrf_k)`` ;
* ``ajouter_document(doc_id, texte, vecteur, metadonnees)``, avec un vecteur ``numpy`` float32 contigu et une liste de
  paires (clé, valeur) ; ``ValueError`` si le document est refusé ;
* ``supprimer_document(doc_id) -> bool`` ;
* ``rechercher(requete, vecteur, top_k, filtre)``, avec ``filtre`` à ``None`` ou (clé, valeur), qui rend des tuples
  (doc_id, score_rrf, score_vecteur, score_bm25, rang_vecteur, rang_bm25) ;
* ``nombre_documents() -> int``, ``dimension() -> int | None``, ``taille_vocabulaire() -> int``.

Une classe native qui ne tient pas ce contrat est écartée, et ``exporter_statistiques()["raison_repli"]`` dit pourquoi.
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from src.noyau_rust_hybride import _alphanumerique

try:
    import gnj_rust_core
except ImportError:  # noyau non compilé : le miroir Python suffit
    gnj_rust_core = None

K1_DEFAUT, B_DEFAUT, RRF_K_DEFAUT = 1.5, 0.75, 60.0
K1_MAX = 1_000.0
RUST_NATIF, PYTHON_MIROIR = "rust_natif", "python_miroir"
_VOIES = 8  # voies d'accumulation du produit scalaire, comme en Rust
_METHODES_NATIVES = ("ajouter_document", "supprimer_document", "rechercher", "nombre_documents", "dimension",
                     "taille_vocabulaire")


class ErreurIndexHybride(ValueError):
    """Document, requête ou paramètre refusé ; l'index reste inchangé."""


@dataclass(frozen=True)
class DocumentHybride:
    """Document à indexer ; ``metadonnees`` est un dictionnaire ou une suite de paires (clé, valeur) de textes."""

    doc_id: str
    texte: str
    vecteur: Sequence[float] | np.ndarray
    metadonnees: Mapping[str, str] | Iterable[tuple[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class ResultatRechercheHybride:
    """Document retrouvé ; un rang 0 signifie « absent de ce classement »."""

    doc_id: str
    score_rrf: float
    score_vecteur: float
    score_bm25: float
    rang_vecteur: int
    rang_bm25: int


# --------------------------------------------------------------------------- termes

_REPLIS = {
    "a": "àáâãäåāăą", "c": "çćĉċč", "d": "ďđ", "e": "èéêëēĕėęě", "g": "ĝğġģ", "h": "ĥħ", "i": "ìíîïĩīĭįı", "j": "ĵ",
    "k": "ķ", "l": "ĺļľŀł", "n": "ñńņň", "o": "òóôõöøōŏő", "r": "ŕŗř", "s": "śŝşšșſ", "t": "ţťŧț", "u": "ùúûüũūŭůűų",
    "w": "ŵ", "y": "ýÿŷ", "z": "źżž", "ae": "æ", "oe": "œ", "ss": "ß", "ff": "ﬀ", "fi": "ﬁ", "fl": "ﬂ", "ffi": "ﬃ",
    "ffl": "ﬄ",
}
_SANS_ACCENT = {lettre: repli for repli, lettres in _REPLIS.items() for lettre in lettres}


class _TableTermes(dict):
    """Table de ``str.translate``, remplie au fil des caractères rencontrés : une espace pour tout séparateur."""

    def __missing__(self, code: int) -> str:
        morceaux = []
        for caractere in chr(code).lower():
            if "\u0300" <= caractere <= "\u036f" or caractere == "\u00ad":
                continue  # diacritique combinant, trait d'union conditionnel : le mot n'est pas coupé
            repli = _SANS_ACCENT.get(caractere)
            morceaux.append(repli or (caractere if _alphanumerique(caractere) else " "))
        self[code] = "".join(morceaux)
        return self[code]


_TABLE = _TableTermes()


def tokeniser(texte: str) -> list[str]:
    """Suites de lettres et de chiffres, en minuscules et sans accent (« Élève » et « eleve » se valent)."""
    return texte.translate(_TABLE).split()


# --------------------------------------------------------------------------- miroir Python

def _somme_voies(voies: np.ndarray) -> Any:
    somme = 0.0
    for voie in voies:  # même ordre d'addition qu'en Rust
        somme = somme + voie
    return somme


def _en_blocs(vecteur: np.ndarray) -> np.ndarray:
    """Vecteur en float64, complété par des zéros, de forme (blocs, voies)."""
    blocs = np.zeros((-(-len(vecteur) // _VOIES), _VOIES))
    blocs.reshape(-1)[:len(vecteur)] = vecteur
    return blocs


def _norme(blocs: np.ndarray) -> float:
    voies = np.zeros(_VOIES)
    for bloc in blocs:
        voies += bloc * bloc
    return math.sqrt(_somme_voies(voies))


def _rangs(scores: np.ndarray, admis: np.ndarray, ordre_ids: np.ndarray) -> np.ndarray:
    """Rang de chaque case (0 si elle n'est pas admise) : score décroissant, puis identifiant croissant."""
    rangs = np.zeros(len(scores), dtype=np.int64)
    cases = np.flatnonzero(admis)
    cases = cases[np.lexsort((ordre_ids[cases], -scores[cases]))]
    rangs[cases] = np.arange(1, len(cases) + 1)
    return rangs


class _MiroirPython:
    """Réplique de ``IndexHybrideRust`` ; les vecteurs y sont rangés par colonnes pour cumuler toutes les cases à la fois."""

    def __init__(self, k1: float, b: float, rrf_k: float) -> None:
        self._k1, self._b, self._rrf_k = k1, b, rrf_k
        self._vider()

    def _vider(self) -> None:
        self._dimension = 0
        self._positions: dict[str, int] = {}
        self._documents: list[tuple[str, str, frozenset[tuple[str, str]]] | None] = []
        self._libres: list[int] = []
        self._inverse: dict[str, dict[int, int]] = {}
        self._longueur_totale = 0
        self._matrice = np.zeros((0, _VOIES, 0), dtype=np.float32)
        self._normes = np.zeros(0)
        self._longueurs = np.zeros(0)
        self._ordre_ids: np.ndarray | None = None

    def nombre_documents(self) -> int:
        return len(self._positions)

    def dimension(self) -> int | None:
        return self._dimension or None

    def taille_vocabulaire(self) -> int:
        return len(self._inverse)

    def _verifier_dimension(self, vecteur: np.ndarray) -> None:
        if self._dimension and len(vecteur) != self._dimension:
            raise ErreurIndexHybride(f"dimension {len(vecteur)} reçue, {self._dimension} attendue")

    def _nouvelle_case(self) -> int:
        if self._libres:
            return self._libres.pop()
        case = len(self._documents)
        self._documents.append(None)
        if case == len(self._normes):
            ajout = max(16, case)
            self._matrice = np.pad(self._matrice, ((0, 0), (0, 0), (0, ajout)))
            self._normes = np.pad(self._normes, (0, ajout))
            self._longueurs = np.pad(self._longueurs, (0, ajout))
        return case

    def ajouter_document(self, doc_id: str, texte: str, vecteur: np.ndarray, metadonnees: list[tuple[str, str]]) -> None:
        self._verifier_dimension(vecteur)
        if doc_id in self._positions:
            raise ErreurIndexHybride(f"document déjà indexé : {doc_id} (le supprimer d'abord)")
        blocs = _en_blocs(vecteur)
        if not self._dimension:
            self._dimension = len(vecteur)
            self._matrice = np.zeros((len(blocs), _VOIES, 0), dtype=np.float32)
        case = self._nouvelle_case()
        self._matrice[:, :, case] = blocs
        self._normes[case] = _norme(blocs)
        termes = tokeniser(texte)
        for terme, frequence in Counter(termes).items():
            self._inverse.setdefault(terme, {})[case] = frequence
        self._longueurs[case] = len(termes)
        self._longueur_totale += len(termes)
        self._positions[doc_id] = case
        self._documents[case] = (doc_id, texte, frozenset(metadonnees))
        self._ordre_ids = None

    def supprimer_document(self, doc_id: str) -> bool:
        case = self._positions.pop(doc_id, None)
        if case is None:
            return False
        if not self._positions:
            self._vider()
            return True
        termes = tokeniser(self._documents[case][1])
        for terme in set(termes):
            del self._inverse[terme][case]
            if not self._inverse[terme]:
                del self._inverse[terme]
        self._longueur_totale -= len(termes)
        self._documents[case] = None
        self._libres.append(case)
        self._ordre_ids = None
        return True

    def _scores_bm25(self, requete: str) -> np.ndarray:
        nombre = len(self._positions)
        scores = np.zeros(len(self._documents))
        longueur_moyenne = self._longueur_totale / nombre
        for terme, occurrences in Counter(tokeniser(requete)).items():
            liste = self._inverse.get(terme)
            if not liste:
                continue
            df = len(liste)
            idf = math.log((nombre - df + 0.5) / (df + 0.5) + 1.0)
            cases = np.fromiter(liste.keys(), dtype=np.int64, count=df)
            tf = np.fromiter(liste.values(), dtype=np.float64, count=df)
            norme = (1.0 - self._b) + self._b * (self._longueurs[cases] / longueur_moyenne)
            saturation = (tf * (self._k1 + 1.0)) / (tf + self._k1 * norme)
            scores[cases] += occurrences * (idf * saturation)
        return scores

    def _scores_vecteur(self, vecteur: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Cosinus de chaque case, et cases où il est défini."""
        nombre = len(self._documents)
        blocs = _en_blocs(vecteur)
        normes = self._normes[:nombre] * _norme(blocs)
        definis = normes > 0.0
        voies = np.zeros((_VOIES, nombre))
        for colonnes, bloc in zip(self._matrice, blocs, strict=True):
            voies += colonnes[:, :nombre] * bloc[:, None]
        cosinus = np.divide(_somme_voies(voies), normes, out=np.zeros(nombre), where=definis)
        return np.clip(cosinus, -1.0, 1.0), definis

    def _ordre_identifiants(self) -> np.ndarray:
        if self._ordre_ids is None:
            self._ordre_ids = np.zeros(len(self._documents), dtype=np.int64)
            for rang, doc_id in enumerate(sorted(self._positions)):
                self._ordre_ids[self._positions[doc_id]] = rang
        return self._ordre_ids

    def _apports(self, rangs: np.ndarray) -> np.ndarray:
        presents = rangs > 0
        return np.divide(1.0, self._rrf_k + rangs, out=np.zeros(len(rangs)), where=presents)

    def rechercher(self, requete: str, vecteur: np.ndarray, top_k: int,
                   filtre: tuple[str, str] | None) -> list[tuple[str, float, float, float, int, int]]:
        self._verifier_dimension(vecteur)
        if top_k == 0 or not self._positions:
            return []
        retenus = np.fromiter((d is not None and (filtre is None or filtre in d[2]) for d in self._documents),
                              dtype=bool, count=len(self._documents))
        ordre_ids = self._ordre_identifiants()
        lexical = self._scores_bm25(requete)
        dense, definis = self._scores_vecteur(vecteur)
        rangs_dense = _rangs(dense, retenus & definis, ordre_ids)
        rangs_lexical = _rangs(lexical, retenus & (lexical > 0.0), ordre_ids)
        fusion = self._apports(rangs_dense) + self._apports(rangs_lexical)
        classes = np.flatnonzero((rangs_dense > 0) | (rangs_lexical > 0))
        classes = classes[np.lexsort((ordre_ids[classes], -fusion[classes]))][:top_k]
        return [(self._documents[c][0], float(fusion[c]), float(dense[c]), float(lexical[c]), int(rangs_dense[c]),
                 int(rangs_lexical[c])) for c in classes]


# --------------------------------------------------------------------------- façade

def _texte(valeur: object, nom: str) -> str:
    if not isinstance(valeur, str):
        raise ErreurIndexHybride(f"{nom} : texte attendu")
    try:
        valeur.encode("utf-8")
    except UnicodeEncodeError as erreur:
        raise ErreurIndexHybride(f"{nom} : texte non représentable en UTF-8") from erreur
    return valeur


def _paire(valeur: object, nom: str) -> tuple[str, str]:
    if not isinstance(valeur, (tuple, list)) or len(valeur) != 2:
        raise ErreurIndexHybride(f"{nom} : paire (clé, valeur) attendue")
    return _texte(valeur[0], nom), _texte(valeur[1], nom)


def _metadonnees(valeur: object) -> list[tuple[str, str]]:
    if not isinstance(valeur, Iterable) or isinstance(valeur, (str, bytes)):
        raise ErreurIndexHybride("métadonnées : dictionnaire ou paires attendus")
    return [_paire(paire, "métadonnée") for paire in (valeur.items() if isinstance(valeur, Mapping) else valeur)]


def _vecteur(valeur: object) -> np.ndarray:
    try:
        with np.errstate(over="ignore", invalid="ignore"):
            vecteur = np.array(valeur, dtype=np.float64).astype(np.float32)
    except (TypeError, ValueError) as erreur:
        raise ErreurIndexHybride("vecteur : suite de nombres attendue") from erreur
    if vecteur.ndim != 1:
        raise ErreurIndexHybride("vecteur : une seule dimension attendue")
    if not len(vecteur):
        raise ErreurIndexHybride("vecteur vide")
    if not np.isfinite(vecteur).all():
        raise ErreurIndexHybride("vecteur non fini (NaN ou infini)")
    return vecteur


def _parametres(k1: float, b: float, rrf_k: float) -> tuple[float, float, float]:
    try:
        k1, b, rrf_k = float(k1), float(b), float(rrf_k)
    except (TypeError, ValueError, OverflowError) as erreur:
        raise ErreurIndexHybride("k1, b et rrf_k : nombres attendus") from erreur
    if not 0.0 <= k1 <= K1_MAX:
        raise ErreurIndexHybride("k1 attendu entre 0 et 1000")
    if not 0.0 <= b <= 1.0:
        raise ErreurIndexHybride("b attendu entre 0 et 1")
    if not (math.isfinite(rrf_k) and rrf_k >= 0.0):
        raise ErreurIndexHybride("rrf_k attendu fini, positif ou nul")
    return k1, b, rrf_k


def _ouvrir_natif(parametres: tuple[float, float, float]) -> tuple[Any, str | None]:
    """Index natif, ou ``None`` et la raison du repli."""
    if gnj_rust_core is None:
        return None, "gnj_rust_core n'est pas installé"
    classe = getattr(gnj_rust_core, "IndexHybrideRust", None)
    if classe is None:
        return None, "gnj_rust_core n'expose pas IndexHybrideRust"
    manquantes = [nom for nom in _METHODES_NATIVES if not callable(getattr(classe, nom, None))]
    if manquantes:
        return None, f"IndexHybrideRust sans {', '.join(manquantes)}"
    try:
        return classe(*parametres), None
    except TypeError as erreur:
        return None, f"constructeur d'IndexHybrideRust incompatible : {erreur}"


class MoteurIndexHybride:
    """Recherche hybride en mémoire, utilisable depuis plusieurs fils (un verrou par moteur).

    ``backend_actif`` vaut ``rust_natif`` ou ``python_miroir`` ; ``forcer_python`` écarte le noyau natif.
    """

    def __init__(self, k1: float = K1_DEFAUT, b: float = B_DEFAUT, rrf_k: float = RRF_K_DEFAUT, *,
                 forcer_python: bool = False) -> None:
        parametres = _parametres(k1, b, rrf_k)
        natif, self._raison_repli = (None, "miroir Python demandé") if forcer_python else _ouvrir_natif(parametres)
        self._index = _MiroirPython(*parametres) if natif is None else natif
        self.backend_actif = PYTHON_MIROIR if natif is None else RUST_NATIF
        self._verrou = threading.Lock()
        self._latence_ms: float | None = None

    def __len__(self) -> int:
        with self._verrou:
            return self._index.nombre_documents()

    def ajouter_document(self, document: DocumentHybride) -> None:
        """Ajoute un document ; le premier fixe la dimension des vecteurs."""
        doc_id = _texte(document.doc_id, "doc_id")
        if not doc_id:
            raise ErreurIndexHybride("identifiant de document vide")
        arguments = (doc_id, _texte(document.texte, "texte"), _vecteur(document.vecteur),
                     _metadonnees(document.metadonnees))
        with self._verrou:
            self._appeler(self._index.ajouter_document, *arguments)

    def ajouter_documents(self, documents: Iterable[DocumentHybride]) -> int:
        """Ajoute des documents un à un et rend leur nombre ; un refus interrompt la suite, sans défaire les précédents."""
        nombre = 0
        for document in documents:
            self.ajouter_document(document)
            nombre += 1
        return nombre

    def supprimer_document(self, doc_id: str) -> bool:
        """Retire un document ; ``False`` s'il n'est pas indexé."""
        doc_id = _texte(doc_id, "doc_id")
        with self._verrou:
            return self._index.supprimer_document(doc_id)

    def rechercher(self, requete: str, vecteur_requete: Sequence[float] | np.ndarray, top_k: int = 10,
                   filtre_meta: tuple[str, str] | None = None) -> list[ResultatRechercheHybride]:
        """Les ``top_k`` meilleurs documents, par score RRF décroissant puis identifiant croissant."""
        debut = time.perf_counter()
        if isinstance(top_k, bool) or not isinstance(top_k, (int, np.integer)) or top_k < 0:
            raise ErreurIndexHybride("top_k : entier positif ou nul attendu")
        arguments = (_texte(requete, "requête"), _vecteur(vecteur_requete), int(top_k),
                     None if filtre_meta is None else _paire(filtre_meta, "filtre"))
        with self._verrou:
            lignes = self._appeler(self._index.rechercher, *arguments)
            resultats = [ResultatRechercheHybride(*ligne) for ligne in lignes]
            self._latence_ms = (time.perf_counter() - debut) * 1_000.0
        return resultats

    def exporter_statistiques(self) -> dict[str, Any]:
        """État de l'index ; la latence, en ms, est celle de la dernière recherche aboutie (``None`` avant la première)."""
        with self._verrou:
            return {
                "backend_actif": self.backend_actif,
                "raison_repli": self._raison_repli,
                "nombre_documents": self._index.nombre_documents(),
                "dimension_vecteurs": self._index.dimension(),
                "vocabulaire_unique": self._index.taille_vocabulaire(),
                "latence_derniere_recherche_ms": self._latence_ms,
            }

    @staticmethod
    def _appeler(methode: Any, *arguments: Any) -> Any:
        try:
            return methode(*arguments)
        except ErreurIndexHybride:
            raise
        except ValueError as erreur:  # refus du noyau natif
            raise ErreurIndexHybride(str(erreur)) from erreur
