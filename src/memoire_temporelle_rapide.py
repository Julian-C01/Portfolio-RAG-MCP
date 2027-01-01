"""Mémoire hiérarchique et graphe de faits datés (étape 134).

Deux structures dans une même mémoire, calculées par ``rust_core/src/graphe_temporel_rust.rs`` ou, sans noyau compilé, par
le miroir Python de ce fichier, aux résultats identiques au bit près :

* **Faits bitemporels.** Chaque fait dit quand il est vrai et quand la mémoire l'a su. Une correction n'efface rien :
  ``etat(..., connu_le=...)`` rend ce que l'on croyait à une date passée, utile pour justifier une décision.
* **Souvenirs.** Rangés par thème et par épisode, ils sont rappelés en descendant les branches les plus proches.

Un **journal** facultatif (JSONL, maillons chaînés en SHA-256) rend la mémoire durable : à l'ouverture, il est vérifié
maillon par maillon puis rejoué. Il détecte une altération, mais ne prouve pas l'auteur : qui détient le fichier peut le
réécrire en entier. Pour cela, le sceller avec l'étape 135.

Limites assumées :

* L'encodeur fourni par défaut compare des **mots et des trigrammes**, pas le sens : « voiture » et « automobile » y sont
  étrangers. Pour un rappel sémantique, passer ``encodeur`` (un modèle d'embedding local, par exemple).
* Avec ``largeur`` non nulle, le rappel est approché : il peut manquer un souvenir rangé dans un thème éloigné.
* Un seul processus écrit le journal à la fois ; aucun verrou ne l'impose.

Banc : ``python -m src.memoire_temporelle_rapide``.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import math
import os
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

try:
    import gnj_rust_core
except ImportError:  # noyau non compilé : le miroir Python suffit
    gnj_rust_core = None

RUST_NATIF, PYTHON_MIROIR = "rust_natif", "python_miroir"
SANS_FIN = 1 << 53
DIMENSION_MAX = 4096
DIMENSION_DEFAUT = 256
LARGEUR_DEFAUT = 4
_VOIES = 8
_ORIGINE = "0" * 64
_MOT = re.compile(r"\w+")

Instant = int | datetime
Encodeur = Callable[[str], Sequence[float]]


class ErreurMemoire(ValueError):
    """Opération refusée ; la mémoire reste inchangée."""


class JournalAltere(ErreurMemoire):
    """Le journal ne correspond plus à ce qui a été écrit."""


@dataclass(frozen=True)
class Fait:
    """Fait daté. ``fin`` et ``revise_le`` valent ``None`` tant que le fait dure ou n'est pas corrigé."""

    sujet: str
    relation: str
    objet: str
    debut: int
    fin: int | None
    appris_le: int
    revise_le: int | None
    poids: float


@dataclass(frozen=True)
class Trajet:
    """Suite de faits menant d'une entité à une autre, et instant d'arrivée."""

    arrivee: int
    etapes: tuple[Fait, ...]


@dataclass(frozen=True)
class Souvenir:
    """Souvenir retrouvé ; ``texte`` est vide si le souvenir a été donné sous forme de vecteur seul."""

    id: str
    texte: str
    theme: str
    episode: str
    date: int
    score: float
    cosinus: float


# ---------------------------------------------------------------------------------------------------------------------
# Miroir Python de graphe_temporel_rust.rs
# ---------------------------------------------------------------------------------------------------------------------


def _produits(matrice: np.ndarray, vecteur: np.ndarray) -> np.ndarray:
    """Produit de chaque ligne par ``vecteur``, sur huit voies réunies dans l'ordre, comme en Rust."""
    lignes, dimension = matrice.shape
    voies = np.zeros((lignes, _VOIES))
    for debut in range(0, dimension, _VOIES):
        bloc = matrice[:, debut:debut + _VOIES] * vecteur[debut:debut + _VOIES]
        voies[:, :bloc.shape[1]] += bloc
    total = np.zeros(lignes)
    for voie in range(_VOIES):
        total += voies[:, voie]
    return total


def _produit(a: np.ndarray, b: np.ndarray) -> float:
    return float(_produits(a[None, :], b)[0])


def _instant(valeur: int, nom: str) -> None:
    if not -SANS_FIN < valeur < SANS_FIN:
        raise ValueError(f"{nom} : instant hors bornes")


def _meilleurs(notes: list[tuple[float, int]], nombre: int) -> list[tuple[float, int]]:
    return sorted(notes, key=lambda note: (-note[0], note[1]))[:nombre]


class _Groupe:
    """Thème ou épisode, résumé par la somme de ses souvenirs."""

    __slots__ = ("enfants", "nom", "norme", "somme")

    def __init__(self, nom: str, dimension: int) -> None:
        self.nom, self.somme, self.norme, self.enfants = nom, np.zeros(dimension), 0.0, []

    def ajouter(self, vecteur: np.ndarray) -> None:
        self.somme += vecteur
        self.norme = math.sqrt(_produit(self.somme, self.somme))

    def vider(self) -> None:
        self.somme[:] = 0.0
        self.norme = 0.0


class _MiroirGraphe:
    """Mêmes méthodes, mêmes résultats et mêmes refus que ``gnj_rust_core.GrapheTemporelRust``."""

    def __init__(self, dimension: int) -> None:
        if not 1 <= dimension <= DIMENSION_MAX:
            raise ValueError(f"la dimension doit être entre 1 et {DIMENSION_MAX}")
        self._dimension = dimension
        self._faits: list[list[Any]] = []  # [sujet, relation, objet, début, fin, appris, révisé, poids]
        self._sortants: dict[str, list[int]] = {}
        self._entrants: dict[str, list[int]] = {}
        self._rangs: dict[str, int] = {}  # ordre d'arrivée des entités : départage des chemins
        self._derniere = -SANS_FIN
        self._themes: list[_Groupe] = []
        self._episodes: list[_Groupe] = []
        self._souvenirs: list[tuple[str, int, np.ndarray] | None] = []
        self._places: dict[str, tuple[int, int, int]] = {}
        self._numeros_themes: dict[str, int] = {}
        self._numeros_episodes: dict[tuple[int, str], int] = {}

    def _inscrire(self, fait: list[Any]) -> None:
        self._sortants[fait[0]].append(len(self._faits))
        self._entrants[fait[2]].append(len(self._faits))
        self._faits.append(fait)

    def _avancer(self, appris: int) -> None:
        _instant(appris, "appris")
        if appris < self._derniere:
            raise ValueError("appris : la mémoire a déjà avancé au-delà de cet instant")
        self._derniere = appris

    def _reviser(self, sujet: str, relation: str, objet: str | None, debut: int, fin: int, appris: int) -> int:
        touches = [n for n in self._sortants.get(sujet, ())
                   if (f := self._faits[n])[6] == SANS_FIN and f[3] < fin and debut < f[4]
                   and f[1] == relation and objet in (None, f[2])]
        for n in touches:
            ancien = list(self._faits[n])
            self._faits[n][6] = appris
            if ancien[3] < debut:
                self._inscrire([*ancien[:4], debut, appris, SANS_FIN, ancien[7]])
            if fin < ancien[4]:
                self._inscrire([*ancien[:3], fin, ancien[4], appris, SANS_FIN, ancien[7]])
        return len(touches)

    def apprendre(self, sujet: str, relation: str, objet: str, debut: int, fin: int, appris: int, poids: float,
                  exclusif: bool) -> int:
        _instant(debut, "debut")
        if fin != SANS_FIN:
            _instant(fin, "fin")
        if fin <= debut:
            raise ValueError("fin : elle doit suivre le début")
        if not 0.0 <= poids <= 1.0:
            raise ValueError("poids : il doit être entre 0 et 1")
        if not (sujet and relation and objet):
            raise ValueError("sujet, relation et objet sont obligatoires")
        self._avancer(appris)
        for entite in (sujet, objet):
            self._rangs.setdefault(entite, len(self._rangs))
            self._sortants.setdefault(entite, [])
            self._entrants.setdefault(entite, [])
        revises = self._reviser(sujet, relation, None if exclusif else objet, debut, fin, appris)
        self._inscrire([sujet, relation, objet, debut, fin, appris, SANS_FIN, poids])
        return revises

    def retirer(self, sujet: str, relation: str, objet: str, des: int, appris: int) -> int:
        _instant(des, "des")
        self._avancer(appris)
        return self._reviser(sujet, relation, objet, des, SANS_FIN, appris)

    def etat(self, entite: str, valide: int, connu: int, entrants: bool) -> list[tuple]:
        liens = self._entrants if entrants else self._sortants
        return [tuple(f) for n in liens.get(entite, ())
                if (f := self._faits[n])[5] <= connu < f[6] and f[3] <= valide < f[4]]

    def historique(self, entite: str, relation: str | None = None) -> list[tuple]:
        return [tuple(f) for n in self._sortants.get(entite, ())
                if relation in (None, (f := self._faits[n])[1])]

    def chemin(self, source: str, cible: str, depart: int, connu: int) -> tuple[int, list[tuple]] | None:
        if source not in self._rangs or cible not in self._rangs:
            return None
        arrivees: dict[str, tuple[int, int, int | None]] = {source: (depart, 0, None)}
        file = [(depart, 0, self._rangs[source], source)]
        while file:
            heure, sauts, _, noeud = heapq.heappop(file)
            if (heure, sauts) != arrivees[noeud][:2]:
                continue
            if noeud == cible:
                break
            for n in self._sortants[noeud]:
                _, _, objet, debut, fin, appris, revise, _ = self._faits[n]
                arrivee = max(heure, debut)
                if not appris <= connu < revise or arrivee >= fin:
                    continue
                if objet not in arrivees or (arrivee, sauts + 1) < arrivees[objet][:2]:
                    arrivees[objet] = (arrivee, sauts + 1, n)
                    heapq.heappush(file, (arrivee, sauts + 1, self._rangs[objet], objet))
        if cible not in arrivees:
            return None
        etapes, noeud = [], cible
        while (n := arrivees[noeud][2]) is not None:
            etapes.append(tuple(self._faits[n]))
            noeud = self._faits[n][0]
        return arrivees[cible][0], etapes[::-1]

    def _normaliser(self, vecteur: Sequence[float]) -> np.ndarray:
        if len(vecteur) != self._dimension:
            raise ValueError(f"vecteur de dimension {len(vecteur)}, {self._dimension} attendue")
        brut = np.asarray(vecteur, dtype=np.float32).astype(np.float64)
        with np.errstate(all="ignore"):
            norme = math.sqrt(carre) if math.isfinite(carre := _produit(brut, brut)) else math.inf
        if not math.isfinite(norme) or norme == 0.0:
            raise ValueError("vecteur nul ou non fini")
        return (brut / norme).astype(np.float32).astype(np.float64)

    def memoriser(self, id: str, theme: str, episode: str, date: int, vecteur: Sequence[float]) -> None:
        _instant(date, "date")
        if not (id and theme and episode):
            raise ValueError("identifiant, thème et épisode sont obligatoires")
        if id in self._places:
            raise ValueError(f"souvenir déjà présent : {id}")
        propre = self._normaliser(vecteur)
        t = self._numeros_themes.setdefault(theme, len(self._themes))
        if t == len(self._themes):
            self._themes.append(_Groupe(theme, self._dimension))
        e = self._numeros_episodes.setdefault((t, episode), len(self._episodes))
        if e == len(self._episodes):
            self._episodes.append(_Groupe(episode, self._dimension))
            self._themes[t].enfants.append(e)
        s = len(self._souvenirs)
        self._themes[t].ajouter(propre)
        self._episodes[e].ajouter(propre)
        self._episodes[e].enfants.append(s)
        self._places[id] = (t, e, s)
        self._souvenirs.append((id, date, propre))

    def oublier(self, id: str) -> bool:
        place = self._places.pop(id, None)
        if place is None:
            return False
        t, e, s = place
        self._souvenirs[s] = None
        episode, theme = self._episodes[e], self._themes[t]
        episode.enfants.remove(s)
        episode.vider()
        for n in episode.enfants:
            episode.ajouter(self._souvenirs[n][2])
        theme.vider()
        for n in theme.enfants:
            theme.ajouter(self._episodes[n].somme)
        return True

    def rappeler(self, requete: Sequence[float], k: int, largeur: int, instant: int, demi_vie: int,
                 poids_fraicheur: float) -> tuple[list[tuple[str, float, float, int]], int]:
        _instant(instant, "instant")
        if demi_vie < 0 or not 0.0 <= poids_fraicheur <= 1.0:
            raise ValueError("fraîcheur : demi-vie négative ou poids hors de [0, 1]")
        propre = self._normaliser(requete)
        compares = 0

        def trier(groupes: list[_Groupe], candidats: list[int]) -> list[int]:
            nonlocal compares
            if largeur == 0:
                return candidats
            compares += len(candidats)
            notes = [(_produit(propre, g.somme) / g.norme if (g := groupes[n]).norme else -math.inf, n)
                     for n in candidats]
            return [n for _, n in _meilleurs(notes, largeur)]

        feuilles = [n for t in trier(self._themes, list(range(len(self._themes))))
                    for e in trier(self._episodes, self._themes[t].enfants) for n in self._episodes[e].enfants]
        feuilles = [n for n in feuilles if self._souvenirs[n][1] <= instant]
        if not feuilles:
            return [], compares
        cosinus = _produits(np.stack([self._souvenirs[n][2] for n in feuilles]), propre).tolist()
        notes, par_numero = [], dict(zip(feuilles, cosinus, strict=True))
        for n, proximite in par_numero.items():
            facteur = 1.0
            if demi_vie:
                part = 1.0 / (1.0 + float(instant - self._souvenirs[n][1]) / float(demi_vie))
                facteur = (1.0 - poids_fraicheur) + poids_fraicheur * part
            notes.append((proximite * facteur, n))
        rappels = [(self._souvenirs[n][0], score, par_numero[n], self._souvenirs[n][1])
                   for score, n in _meilleurs(notes, k)]
        return rappels, compares + len(feuilles)

    def effectifs(self) -> tuple[int, int, int, int, int]:
        return (len(self._rangs), len(self._faits), sum(g.norme > 0 for g in self._themes),
                sum(g.norme > 0 for g in self._episodes), len(self._places))

    def place(self, id: str) -> tuple[str, str] | None:
        if id not in self._places:
            return None
        t, e, _ = self._places[id]
        return self._themes[t].nom, self._episodes[e].nom


# ---------------------------------------------------------------------------------------------------------------------
# Interface
# ---------------------------------------------------------------------------------------------------------------------


def encoder_lexical(texte: str, dimension: int = DIMENSION_DEFAUT) -> list[float]:
    """Vecteur lexical reproductible : mots (poids 2) et trigrammes hachés. Compare des formes, pas des sens."""
    vecteur = [0.0] * dimension
    for mot in _MOT.findall(texte.casefold()):
        entoure = f"^{mot}$"
        traits = [(f"m:{mot}", 2.0), *((f"t:{entoure[i:i + 3]}", 1.0) for i in range(len(entoure) - 2))]
        for trait, poids in traits:
            tirage = int.from_bytes(hashlib.blake2b(trait.encode("utf-8", "replace"), digest_size=8).digest(), "big")
            vecteur[(tirage >> 1) % dimension] += poids if tirage & 1 else -poids
    return vecteur


def en_instant(valeur: Instant, nom: str = "instant") -> int:
    """Secondes depuis 1970. Un ``datetime`` sans fuseau est refusé : il désignerait plusieurs instants."""
    if isinstance(valeur, datetime):
        if valeur.tzinfo is None:
            raise ErreurMemoire(f"{nom} : date sans fuseau horaire")
        return math.floor(valeur.timestamp())
    if isinstance(valeur, bool) or not isinstance(valeur, int):
        raise ErreurMemoire(f"{nom} : entier (secondes) ou datetime attendu")
    if not -SANS_FIN < valeur < SANS_FIN:
        raise ErreurMemoire(f"{nom} : instant hors bornes")
    return valeur


def _maillon(precedent: str, operation: list[Any]) -> tuple[str, str]:
    contenu = json.dumps(operation, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return contenu, hashlib.sha256(f"{precedent}\n{contenu}".encode()).hexdigest()


class MemoireTemporelleRapide:
    """Mémoire d'agent : faits datés et souvenirs hiérarchisés, avec journal facultatif. Sûre entre fils."""

    def __init__(self, *, encodeur: Encodeur | None = None, dimension: int = DIMENSION_DEFAUT,
                 journal: str | Path | None = None, forcer_python: bool = False) -> None:
        natif = None if forcer_python else getattr(gnj_rust_core, "GrapheTemporelRust", None)
        self.moteur = RUST_NATIF if natif else PYTHON_MIROIR
        self._fabrique = natif or _MiroirGraphe
        self._encodeur = encodeur or (lambda texte: encoder_lexical(texte, dimension))
        self._dimension = dimension
        self._verrou = threading.RLock()
        self._textes: dict[str, str] = {}
        self._tete = _ORIGINE
        self._maillons = 0
        self._journal = Path(journal) if journal is not None else None
        self.ligne_ecartee = False
        self._en_panne = False
        try:
            self._graphe = self._fabrique(dimension)
        except (ValueError, OverflowError) as erreur:
            raise ErreurMemoire(str(erreur)) from erreur
        if self._journal is not None and self._journal.exists():
            self._rejouer()

    # -- journal ------------------------------------------------------------------------------------------------------

    def _lire_journal(self) -> list[list[Any]]:
        """Opérations du journal, après contrôle de chaque maillon. Une dernière ligne coupée net est écartée."""
        octets = self._journal.read_bytes()
        entier, _, reste = octets.rpartition(b"\n")
        self.ligne_ecartee = bool(reste)
        operations, tete = [], _ORIGINE
        for numero, ligne in enumerate(entier.split(b"\n") if entier else [], 1):
            try:
                sceau, contenu = ligne.decode("utf-8").split(" ", 1)
                operation = json.loads(contenu)
            except ValueError as erreur:
                raise JournalAltere(f"journal illisible à la ligne {numero}") from erreur
            if hashlib.sha256(f"{tete}\n{contenu}".encode()).hexdigest() != sceau:
                raise JournalAltere(f"journal altéré à la ligne {numero}")
            tete = sceau
            operations.append(operation)
        self._tete, self._maillons = tete, len(operations)
        if reste:  # écriture interrompue : on repart du dernier maillon complet
            self._remplacer_journal(entier + b"\n" if entier else b"")
        return operations

    def _rejouer(self) -> None:
        for numero, operation in enumerate(self._lire_journal(), 1):
            try:
                if operation[:2] == ["dimension", self._dimension] and numero == 1:
                    continue
                if numero == 1:
                    raise ValueError("dimension différente de celle du journal")
                self._appliquer(operation)
            except (ValueError, TypeError, IndexError, KeyError, OverflowError) as erreur:
                raise JournalAltere(f"journal incompatible à la ligne {numero} : {erreur}") from erreur

    def _remplacer_journal(self, octets: bytes) -> None:
        provisoire = self._journal.with_name(self._journal.name + ".tmp")
        with provisoire.open("wb") as fichier:
            fichier.write(octets)
            fichier.flush()
            os.fsync(fichier.fileno())
        os.replace(provisoire, self._journal)

    def _ecrire(self, operation: list[Any]) -> None:
        lignes = []
        for a_ecrire in ([["dimension", self._dimension]] if not self._maillons else []) + [operation]:
            contenu, self._tete = _maillon(self._tete, a_ecrire)
            self._maillons += 1
            lignes.append(f"{self._tete} {contenu}\n")
        if self._journal is not None:
            self._journal.parent.mkdir(parents=True, exist_ok=True)
            with self._journal.open("ab") as fichier:
                fichier.write("".join(lignes).encode("utf-8"))
                fichier.flush()
                os.fsync(fichier.fileno())

    def _appliquer(self, operation: list[Any]) -> Any:
        nom, *arguments = operation
        if nom == "souvenir":
            identifiant, theme, episode, date, texte, vecteur = arguments
            self._graphe.memoriser(identifiant, theme, episode, date, vecteur)
            self._textes[identifiant] = texte
            return None
        if nom not in ("apprendre", "retirer"):
            raise ValueError(f"opération inconnue : {nom}")
        return getattr(self._graphe, nom)(*arguments)

    def _executer(self, operation: list[Any]) -> Any:
        try:
            with self._verrou:
                if self._en_panne:
                    raise ErreurMemoire("journal en échec : rouvrir la mémoire avant d'écrire")
                resultat = self._appliquer(operation)
                self._ecrire(operation)
                return resultat
        except ErreurMemoire:
            raise
        except OSError as erreur:
            # La mémoire vive a une opération d'avance sur le disque : plus aucune écriture jusqu'à la réouverture.
            self._en_panne = True
            raise ErreurMemoire(f"journal non écrit, opération perdue à la réouverture : {erreur}") from erreur
        except (ValueError, TypeError, OverflowError) as erreur:
            raise ErreurMemoire(str(erreur)) from erreur

    # -- faits --------------------------------------------------------------------------------------------------------

    def apprendre(self, sujet: str, relation: str, objet: str, *, debut: Instant, fin: Instant | None = None,
                  appris_le: Instant | None = None, poids: float = 1.0, exclusif: bool = False) -> int:
        """Apprend un fait vrai de ``debut`` (compris) à ``fin`` (exclue). Rend le nombre de faits révisés.

        ``exclusif=True`` : sur cette période, il remplace les autres objets de la même relation (un seul gérant, un
        seul loyer). ``appris_le`` vaut l'heure courante par défaut et ne peut pas reculer.
        """
        for nom, valeur in (("sujet", sujet), ("relation", relation), ("objet", objet)):
            if not isinstance(valeur, str) or not valeur.strip():
                raise ErreurMemoire(f"{nom} : texte non vide attendu")
        return self._executer(["apprendre", sujet, relation, objet, en_instant(debut, "debut"),
                               SANS_FIN if fin is None else en_instant(fin, "fin"), self._maintenant(appris_le),
                               float(poids), bool(exclusif)])

    def retirer(self, sujet: str, relation: str, objet: str, *, des: Instant, appris_le: Instant | None = None) -> int:
        """Note qu'un fait cesse d'être vrai à partir de ``des``. Rend le nombre de faits révisés (0 : inconnu)."""
        return self._executer(["retirer", sujet, relation, objet, en_instant(des, "des"), self._maintenant(appris_le)])

    @staticmethod
    def _maintenant(valeur: Instant | None) -> int:
        return math.floor(time.time()) if valeur is None else en_instant(valeur, "appris_le")

    @staticmethod
    def _fait(brut: tuple) -> Fait:
        sujet, relation, objet, debut, fin, appris, revise, poids = brut
        return Fait(sujet, relation, objet, debut, None if fin == SANS_FIN else fin, appris,
                    None if revise == SANS_FIN else revise, poids)

    def etat(self, entite: str, valide_le: Instant, *, connu_le: Instant | None = None,
             entrants: bool = False) -> tuple[Fait, ...]:
        """Faits vrais à ``valide_le``, selon ce que la mémoire savait à ``connu_le`` (par défaut, aujourd'hui)."""
        connu = SANS_FIN - 1 if connu_le is None else en_instant(connu_le, "connu_le")
        with self._verrou:
            return tuple(map(self._fait, self._graphe.etat(entite, en_instant(valide_le, "valide_le"), connu, entrants)))

    def historique(self, entite: str, relation: str | None = None) -> tuple[Fait, ...]:
        """Toutes les versions des faits d'une entité, corrigées ou non."""
        with self._verrou:
            return tuple(map(self._fait, self._graphe.historique(entite, relation)))

    def chemin(self, source: str, cible: str, depart: Instant, *, connu_le: Instant | None = None) -> Trajet | None:
        """Suite de faits qui atteint ``cible`` le plus tôt, chacun pris pendant qu'il est vrai."""
        connu = SANS_FIN - 1 if connu_le is None else en_instant(connu_le, "connu_le")
        with self._verrou:
            trouve = self._graphe.chemin(source, cible, en_instant(depart, "depart"), connu)
        return None if trouve is None else Trajet(trouve[0], tuple(map(self._fait, trouve[1])))

    # -- souvenirs ----------------------------------------------------------------------------------------------------

    def _vecteur(self, contenu: str | Sequence[float] | np.ndarray) -> list[float]:
        vecteur = self._encodeur(contenu) if isinstance(contenu, str) else contenu
        try:
            # Le journal doit relire la valeur exacte que le moteur a reçue.
            with np.errstate(over="ignore"):
                return np.asarray(vecteur, dtype=np.float32).reshape(-1).tolist()
        except (TypeError, ValueError) as erreur:
            raise ErreurMemoire("vecteur : suite de nombres attendue") from erreur

    def memoriser(self, identifiant: str, texte: str, *, date: Instant, theme: str = "general",
                  episode: str = "courant", vecteur: Sequence[float] | np.ndarray | None = None) -> None:
        """Range un souvenir. Un texte sans aucun mot est refusé, faute de quoi le comparer."""
        if not all(isinstance(v, str) for v in (identifiant, texte, theme, episode)):
            raise ErreurMemoire("identifiant, texte, thème et épisode doivent être des textes")
        self._executer(["souvenir", identifiant, theme, episode, en_instant(date, "date"), texte,
                        self._vecteur(texte if vecteur is None else vecteur)])

    def oublier(self, identifiant: str) -> bool:
        """Efface un souvenir, de la mémoire comme du journal, qui est réécrit et rechaîné. Les faits restent."""
        with self._verrou:
            if identifiant not in self._textes:
                return False
            if self._journal is not None:
                operations = self._lire_journal()
                gardees = [o for o in operations if o[:2] != ["souvenir", identifiant]]
                tete, lignes = _ORIGINE, []
                for operation in gardees:
                    contenu, tete = _maillon(tete, operation)
                    lignes.append(f"{tete} {contenu}\n")
                self._remplacer_journal("".join(lignes).encode("utf-8"))
                self._tete, self._maillons = tete, len(gardees)
            del self._textes[identifiant]
            return self._graphe.oublier(identifiant)

    def rappeler(self, requete: str | Sequence[float] | np.ndarray, k: int = 5, *, largeur: int = LARGEUR_DEFAUT,
                 instant: Instant | None = None, demi_vie: int = 0, poids_fraicheur: float = 0.3) -> list[Souvenir]:
        """Souvenirs les plus proches, au plus tard à ``instant``. ``largeur=0`` compare tout ; ``demi_vie`` en secondes."""
        return self._rappeler(requete, k, largeur, instant, demi_vie, poids_fraicheur)[0]

    def _rappeler(self, requete: Any, k: int, largeur: int, instant: Instant | None, demi_vie: int,
                  poids_fraicheur: float) -> tuple[list[Souvenir], int]:
        if min(k, largeur) < 0:
            raise ErreurMemoire("k et largeur ne peuvent pas être négatifs")
        vecteur, moment = self._vecteur(requete), self._maintenant(instant)
        try:
            with self._verrou:
                bruts, compares = self._graphe.rappeler(vecteur, k, largeur, moment, demi_vie, float(poids_fraicheur))
                return [Souvenir(i, self._textes[i], *self._graphe.place(i), date, score, cosinus)
                        for i, score, cosinus, date in bruts], compares
        except (ValueError, TypeError, OverflowError) as erreur:
            raise ErreurMemoire(str(erreur)) from erreur

    # -- bilan --------------------------------------------------------------------------------------------------------

    def empreinte(self) -> str:
        """Sceau du dernier maillon : deux mémoires nourries à l'identique ont la même empreinte."""
        return self._tete

    def statistiques(self) -> dict[str, Any]:
        """Effectifs et moteur."""
        with self._verrou:
            noms = ("entites", "versions_de_faits", "themes", "episodes", "souvenirs")
            return {"moteur": self.moteur, "dimension": self._dimension, "maillons": self._maillons,
                    **dict(zip(noms, self._graphe.effectifs(), strict=True))}


def mesurer(souvenirs: int = 20_000, dimension: int = 128, requetes: int = 40) -> dict[str, Any]:
    """Latence du rappel et part des réponses exhaustives retrouvées, sur des thèmes tirés au hasard (graine fixe)."""
    alea = np.random.default_rng(132)
    themes, episodes = 20, 25
    centres = alea.normal(size=(themes, dimension))
    sous_centres = centres[:, None, :] + 0.6 * alea.normal(size=(themes, episodes, dimension))
    bilan: dict[str, Any] = {"souvenirs": souvenirs, "dimension": dimension}
    numeros = [(n % themes, (n // themes) % episodes) for n in range(souvenirs)]
    vecteurs = [(sous_centres[t, e] + 0.5 * alea.normal(size=dimension)).tolist() for t, e in numeros]
    questions = [(sous_centres[q % themes, q % episodes] + 0.5 * alea.normal(size=dimension)).tolist()
                 for q in range(requetes)]
    reponses = {}
    for moteur, forcer, nombre in ((RUST_NATIF, False, requetes), (PYTHON_MIROIR, True, 5)):
        fabrique = _MiroirGraphe if forcer else getattr(gnj_rust_core, "GrapheTemporelRust", None)
        if fabrique is None:
            continue
        graphe = fabrique(dimension)
        for n, ((t, e), vecteur) in enumerate(zip(numeros, vecteurs, strict=True)):
            graphe.memoriser(f"s{n}", f"t{t}", f"e{e}", n, vecteur)
        mesures: dict[str, Any] = {}
        for nom, largeur in (("descente", LARGEUR_DEFAUT), ("exhaustif", 0)):
            durees, sorties = [], []
            for question in questions[:nombre]:
                depart = time.perf_counter()
                sorties.append(graphe.rappeler(question, 10, largeur, souvenirs, 0, 0.0))
                durees.append(time.perf_counter() - depart)
            reponses[moteur, nom] = sorties
            mesures[nom] = {"mediane_ms": round(sorted(durees)[len(durees) // 2] * 1000, 3),
                            "vecteurs_compares": sorties[0][1]}
        communs = [len({r[0] for r in a[0]} & {r[0] for r in b[0]}) / 10
                   for a, b in zip(reponses[moteur, "descente"], reponses[moteur, "exhaustif"], strict=True)]
        mesures["rappel_a_10"] = round(sum(communs) / len(communs), 3)
        bilan[moteur] = mesures
    if RUST_NATIF in bilan:
        bilan["resultats_identiques"] = all(reponses[RUST_NATIF, nom][:5] == reponses[PYTHON_MIROIR, nom]
                                            for nom in ("descente", "exhaustif"))
    return bilan


if __name__ == "__main__":
    print(datetime.now(UTC).isoformat(timespec="seconds"))
    print(json.dumps(mesurer(), ensure_ascii=False, indent=2))
