"""Essaim d'agents reliés par un bus binaire (étape 138) : des colonnes de nombres, partagées sans copie ni JSON.

Un **lot** est un bloc d'octets : un en-tête de 64 octets, un descripteur de 64 octets par colonne, puis les colonnes, chacune
alignée sur 64 octets. L'agent qui reçoit un lot en lit les colonnes comme des tableaux numpy posés sur la mémoire du bus,
en lecture seule : dix abonnés lisent les mêmes octets, et aucun ne peut les modifier.

Le bus est ``rust_core/src/bus_zerocopy_rust.rs`` ou, sans noyau compilé, le miroir Python de ce fichier, aux mêmes règles :
files bornées, mémoire plafonnée, producteur qui attend puis reçoit un refus, livraison à tous les abonnés ou à aucun.

``EssaimZeroCopie`` fait tourner un graphe d'agents sans cycle, un fil par agent. La fin se propage de la source aux sorties, et
la première erreur arrête tout l'essaim au lieu de le laisser attendre.

Limites assumées :

* Les agents vivent dans **un seul processus**. Entre processus, il faudrait une mémoire partagée, que ce bus n'offre pas.
* Entre fils Python, passer un objet par une file standard ne copie rien non plus. Le bus apporte l'immuabilité, le plafond
  de mémoire et un format lisible par Rust ; le gain de vitesse annoncé se compare à un échange en JSON.
* Le calcul d'un agent reste soumis au verrou de Python, sauf dans numpy ou en Rust.

Banc : ``python -m src.essaim_zerocopy``.
"""

from __future__ import annotations

import json
import re
import statistics
import struct
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from graphlib import CycleError, TopologicalSorter
from typing import Any, NamedTuple

import numpy as np

try:
    import gnj_rust_core
except ImportError:  # noyau non compilé : le miroir Python suffit
    gnj_rust_core = None

RUST_NATIF, PYTHON_MIROIR = "rust_natif", "python_miroir"
MAGIE = b"GNJZC1\x00\x01"
ALIGNEMENT = 64
COLONNES_MAX = 256
AGENTS_MAX = 16
PROFONDEUR = 16
MEMOIRE_MAX = 64 << 20
DELAI = 30.0
_ENTETE = struct.Struct("<8sIIQ40x")
_COLONNE = struct.Struct("<32s8sQQq")  # nom, type, position, lignes, largeur (-1 : colonne simple)
_TYPE = re.compile(r"\|b1|\|[iu]1|<[iu][248]|<f[48]|\|S[1-9]\d{0,3}")

Colonnes = dict[str, np.ndarray]
Gabarit = Mapping[str, tuple[str, tuple[int, ...]]]  # nom : type numpy et forme


class ErreurLot(ValueError):
    """Octets qui ne forment pas un lot, ou colonnes que le format ne sait pas porter."""


class ErreurEssaim(RuntimeError):
    """Un agent, ou la source, a échoué ; la cause est l'exception d'origine."""


class Recu(NamedTuple):
    """Lot reçu. ``lot`` peut être republié tel quel sur un autre sujet, sans copie."""

    numero: int
    sujet: str
    colonnes: Colonnes
    lot: Any


# -- miroir Python de bus_zerocopy_rust.rs --------------------------------------------------------------------------------


class _Octets(bytearray):
    """Zone d'un lot ; sa mémoire est rendue au bus quand la dernière vue disparaît."""

    rendre: Callable[[], None]

    def __del__(self) -> None:
        self.rendre()


class _LotMiroir:
    def __init__(self, taille: int, rendre: Callable[[], None]) -> None:
        # Un octet de trop, retiré au scellement : Python le refuse tant qu'une vue est ouverte.
        self._octets, self._taille, self.scelle = _Octets(taille + 1), taille, False
        self._octets.rendre = rendre

    def __len__(self) -> int:
        return self._taille

    def vue(self) -> memoryview:
        vue = memoryview(self._octets)
        return vue.toreadonly() if self.scelle else vue[:self._taille]

    def sceller(self) -> None:
        if not self.scelle:
            try:
                del self._octets[self._taille:]
            except BufferError:
                raise BufferError("une vue en écriture est encore ouverte sur ce lot") from None
            self.scelle = True


class _MiroirBus:
    def __init__(self, profondeur: int, memoire_max: int) -> None:
        self._profondeur, self._plafond, self._occupee = profondeur, memoire_max, 0
        self._signal = threading.Condition()  # verrou réentrant : un lot peut mourir pendant qu'on le tient
        self._files: dict[int, tuple[frozenset[str], deque]] = {}
        self._clos: set[str] = set()
        self._abonnes = self._publies = self._livres = self._octets = 0
        self._ferme = False

    def _ouvert(self) -> None:
        if self._ferme:
            raise BrokenPipeError("bus fermé")

    def abonner(self, sujets: Sequence[str]) -> int:
        with self._signal:
            self._ouvert()
            if not sujets:
                raise ValueError("abonné inconnu ou sans sujet")
            self._abonnes += 1
            self._files[self._abonnes] = (frozenset(sujets), deque())
            return self._abonnes

    def desabonner(self, abonne: int) -> bool:
        with self._signal:
            retiree = self._files.pop(abonne, None)
            self._signal.notify_all()
        return retiree is not None

    def reserver(self, taille: int, delai_ms: int) -> _LotMiroir:
        if not 0 < taille <= self._plafond:
            raise ValueError("taille de lot nulle ou supérieure à la mémoire du bus")

        def rendre() -> None:
            with self._signal:
                self._occupee -= taille
                self._signal.notify_all()

        with self._signal:
            if not self._signal.wait_for(lambda: self._occupee + taille <= self._plafond, delai_ms / 1000):
                raise TimeoutError("mémoire du bus pleine")
            self._occupee += taille
        return _LotMiroir(taille, rendre)

    def publier(self, sujet: str, lot: _LotMiroir, delai_ms: int) -> tuple[int, int]:
        def pret() -> bool:
            self._ouvert()
            if sujet in self._clos:
                raise ValueError("sujet clos")
            lot.sceller()
            return all(len(file) < self._profondeur for sujets, file in self._files.values() if sujet in sujets)

        with self._signal:
            if not self._signal.wait_for(pret, delai_ms / 1000):
                raise TimeoutError("file d'un abonné pleine")
            self._publies += 1
            self._octets += len(lot)
            concernees = [file for sujets, file in self._files.values() if sujet in sujets]
            for file in concernees:
                file.append((self._publies, sujet, lot))
            self._signal.notify_all()
            return self._publies, len(concernees)

    def recevoir(self, abonne: int, delai_ms: int) -> tuple[int, str, _LotMiroir | None] | None:
        def issue() -> tuple | None:
            self._ouvert()
            if abonne not in self._files:
                raise ValueError("abonné inconnu ou sans sujet")
            sujets, file = self._files[abonne]
            return file.popleft() if file else (0, "", None) if sujets <= self._clos else None

        with self._signal:
            recu = self._signal.wait_for(issue, delai_ms / 1000)
            if recu and recu[2] is not None:
                self._livres += 1
                self._signal.notify_all()
            return recu

    def clore(self, sujet: str) -> None:
        with self._signal:
            self._clos.add(sujet)
            self._signal.notify_all()

    def fermer(self) -> None:
        with self._signal:
            self._ferme = True
            self._files.clear()
            self._signal.notify_all()

    def compteurs(self) -> tuple[int, int, int, int, int]:
        with self._signal:
            return self._publies, self._livres, self._octets, self._occupee, len(self._files)


# -- format d'un lot --------------------------------------------------------------------------------------------------------


def _disposer(gabarit: Gabarit) -> tuple[bytes, int]:
    """En-tête et taille totale d'un lot dont on connaît les types et les formes."""
    if not 0 < len(gabarit) <= COLONNES_MAX:
        raise ErreurLot(f"un lot porte de 1 à {COLONNES_MAX} colonnes")
    position = ALIGNEMENT * (1 + len(gabarit))
    descripteurs = []
    for nom, (genre, forme) in gabarit.items():
        code, octets = np.dtype(genre).str, nom.encode()
        if not 0 < len(octets) <= 32 or "\x00" in nom:
            raise ErreurLot(f"nom de colonne vide ou de plus de 32 octets : {nom!r}")
        if not _TYPE.fullmatch(code):
            raise ErreurLot(f"type non porté pour {nom} : {code} (texte : le passer en octets par np.char.encode)")
        if len(forme) not in (1, 2) or min(forme) < 0:
            raise ErreurLot(f"{nom} doit avoir une ou deux dimensions")
        descripteurs.append(_COLONNE.pack(octets, code.encode(), position, forme[0], forme[1] if len(forme) == 2 else -1))
        taille = np.dtype(genre).itemsize * int(np.prod(forme, dtype=object))
        position += -(-taille // ALIGNEMENT) * ALIGNEMENT
    return _ENTETE.pack(MAGIE, len(gabarit), 0, position) + b"".join(descripteurs), position


def lire_lot(vue: memoryview) -> Colonnes:
    """Colonnes d'un lot, posées sur ses octets. Chaque position est vérifiée avant d'être suivie."""
    if len(vue) < ALIGNEMENT:
        raise ErreurLot("lot trop court")
    magie, nombre, _, total = _ENTETE.unpack_from(vue)
    debut = ALIGNEMENT * (1 + nombre)
    if magie != MAGIE or total != len(vue) or not 0 < nombre <= COLONNES_MAX or debut > total:
        raise ErreurLot("en-tête de lot invalide")
    colonnes: Colonnes = {}
    for octets, genre, position, lignes, largeur in _COLONNE.iter_unpack(vue[ALIGNEMENT:debut]):
        try:
            nom, code = octets.rstrip(b"\x00").decode(), genre.rstrip(b"\x00").decode("ascii")
        except UnicodeDecodeError as erreur:
            raise ErreurLot("nom ou type de colonne illisible") from erreur
        if not nom or nom in colonnes or not _TYPE.fullmatch(code) or largeur < -1:
            raise ErreurLot(f"descripteur de colonne invalide : {nom!r}")
        forme = (lignes,) if largeur == -1 else (lignes, largeur)
        nombre_valeurs = lignes if largeur == -1 else lignes * largeur
        fin = position + nombre_valeurs * np.dtype(code).itemsize
        if position % ALIGNEMENT or position < debut or fin > total or max(forme) > total:
            raise ErreurLot(f"colonne {nom} hors du lot")
        colonnes[nom] = np.frombuffer(vue, code, nombre_valeurs, position).reshape(forme)
    return colonnes


# -- bus et essaim ----------------------------------------------------------------------------------------------------------


class BusZeroCopie:
    """Bus de lots, sur le noyau Rust ou son miroir. Les délais sont en secondes ; un délai dépassé lève ``TimeoutError``."""

    def __init__(self, *, profondeur: int = PROFONDEUR, memoire_max: int = MEMOIRE_MAX, forcer_python: bool = False) -> None:
        if profondeur < 1 or memoire_max < 1:
            raise ValueError("profondeur et memoire_max doivent valoir au moins 1")
        natif = None if forcer_python else getattr(gnj_rust_core, "BusZeroCopieRust", None)
        self.moteur = RUST_NATIF if natif else PYTHON_MIROIR
        self._bus = (natif or _MiroirBus)(profondeur, memoire_max)

    def abonner(self, *sujets: str) -> int:
        """Numéro d'un nouvel abonné ; il recevra les lots publiés à partir de maintenant."""
        return self._bus.abonner(list(sujets))

    def reserver(self, gabarit: Gabarit, delai: float = DELAI) -> tuple[Any, Colonnes]:
        """Lot vierge et ses colonnes à remplir sur place. Lâcher ces tableaux (``del``) avant de publier le lot."""
        entete, total = _disposer(gabarit)
        lot = self._bus.reserver(total, int(delai * 1000))
        vue = lot.vue()
        vue[:len(entete)] = entete
        return lot, lire_lot(vue)

    def publier(self, sujet: str, lot: Any, delai: float = DELAI) -> tuple[int, int]:
        """Fige le lot et le livre à tous les abonnés du sujet, ou à aucun. Rend son numéro et le nombre de destinataires."""
        return self._bus.publier(sujet, lot, int(delai * 1000))

    def emettre(self, sujet: str, colonnes: Mapping[str, Any], delai: float = DELAI) -> tuple[int, int]:
        """Recopie des colonnes existantes dans un lot, une seule fois, et le publie."""
        tableaux = {nom: np.asarray(valeurs) for nom, valeurs in colonnes.items()}
        lot, places = self.reserver({nom: (t.dtype.str, t.shape) for nom, t in tableaux.items()}, delai)
        for nom, tableau in tableaux.items():
            places[nom][...] = tableau
        places.clear()
        return self.publier(sujet, lot, delai)

    def recevoir(self, abonne: int, delai: float = DELAI) -> Recu | None:
        """Lot suivant, ou ``None`` si tous les sujets de l'abonné sont clos et sa file vide."""
        recu = self._bus.recevoir(abonne, int(delai * 1000))
        if recu is None:
            raise TimeoutError("aucun lot reçu dans le délai")
        numero, sujet, lot = recu
        return None if lot is None else Recu(numero, sujet, lire_lot(lot.vue()), lot)

    def ecouter(self, abonne: int, delai: float = DELAI) -> Iterator[Recu]:
        """Tous les lots de l'abonné, jusqu'à la clôture de ses sujets."""
        while (recu := self.recevoir(abonne, delai)) is not None:
            yield recu

    def desabonner(self, abonne: int) -> bool:
        return self._bus.desabonner(abonne)

    def clore(self, sujet: str) -> None:
        """Annonce la fin d'un sujet ; les lots déjà publiés restent à lire."""
        self._bus.clore(sujet)

    def fermer(self) -> None:
        """Arrêt immédiat : les attentes lèvent ``BrokenPipeError`` et les lots non lus sont abandonnés."""
        self._bus.fermer()

    def compteurs(self) -> dict[str, int]:
        """Lots publiés et livrés, octets publiés, octets en mémoire, abonnés."""
        return dict(zip(("publies", "livres", "octets", "memoire", "abonnes"), self._bus.compteurs(), strict=True))


class Agent(NamedTuple):
    """Traite les lots de ses ``entrees`` un par un, dans l'ordre. Ce que rend ``traiter``, sauf ``None``, part sur ``sortie``."""

    nom: str
    entrees: tuple[str, ...]
    traiter: Callable[[Colonnes], Mapping[str, Any] | None]
    sortie: str | None = None


class EssaimZeroCopie:
    """Graphe d'agents sans cycle, exécuté en flux sur un bus neuf à chaque appel."""

    def __init__(self, agents: Iterable[Agent], **reglages: Any) -> None:
        self.agents, self._reglages = tuple(agents), reglages
        self.derniers_compteurs: dict[str, int] = {}
        noms = [agent.nom for agent in self.agents]
        if not 0 < len(noms) <= AGENTS_MAX or len(set(noms)) != len(noms) or not all(a.entrees for a in self.agents):
            raise ValueError(f"il faut de 1 à {AGENTS_MAX} agents, de noms distincts, avec au moins une entrée chacun")
        graphe: dict[str, set[str]] = {}
        for agent in self.agents:
            if agent.sortie is not None:
                graphe.setdefault(agent.sortie, set()).update(agent.entrees)
        try:
            TopologicalSorter(graphe).prepare()
        except CycleError as erreur:
            raise ValueError(f"cycle entre sujets : {' -> '.join(erreur.args[1])}") from erreur

    def executer(self, sujet: str, lots: Iterable[Mapping[str, Any]], sorties: Sequence[str],
                 delai: float = DELAI) -> Iterator[Recu]:
        """Publie ``lots`` sur ``sujet`` et rend au fil de l'eau ce qui arrive sur ``sorties``, jusqu'à épuisement."""
        producteurs = Counter(a.sortie for a in self.agents if a.sortie is not None)
        producteurs[sujet] += 1
        orphelins = {e for a in self.agents for e in a.entrees}.union(sorties) - set(producteurs)
        if orphelins or not sorties:
            raise ValueError(f"sujets que personne ne publie : {sorted(orphelins)}" if orphelins else "aucune sortie demandée")
        bus = BusZeroCopie(**self._reglages)
        abonnements = {a.nom: bus.abonner(*a.entrees) for a in self.agents}
        recolte = bus.abonner(*sorties)
        pannes: list[tuple[str, BaseException]] = []
        verrou = threading.Lock()

        def finir(nom: str, sortie: str | None, travail: Callable[[], None]) -> None:
            try:
                travail()
            except BaseException as erreur:  # noqa: BLE001 - toute panne arrête l'essaim : sans cela, les autres attendraient en vain
                with verrou:
                    pannes.append((nom, erreur))
                bus.fermer()
                return
            if sortie is not None:
                with verrou:
                    producteurs[sortie] -= 1
                    dernier = not producteurs[sortie]
                if dernier:
                    bus.clore(sortie)

        def alimenter() -> None:
            for lot in lots:
                bus.emettre(sujet, lot, delai)

        def servir(agent: Agent) -> None:
            for recu in bus.ecouter(abonnements[agent.nom], delai):
                produit = agent.traiter(recu.colonnes)
                if produit is not None and agent.sortie is not None:
                    bus.emettre(agent.sortie, produit, delai)

        fils = [threading.Thread(target=finir, args=("source", sujet, alimenter), daemon=True)]
        fils += [threading.Thread(target=finir, args=(a.nom, a.sortie, lambda a=a: servir(a)), daemon=True) for a in self.agents]
        for fil in fils:
            fil.start()
        complet = False
        try:
            yield from bus.ecouter(recolte, delai)
            complet = True
        except (BrokenPipeError, TimeoutError):
            if not pannes:
                raise
        finally:
            self.derniers_compteurs = bus.compteurs()
            if complet:
                for fil in fils:  # les agents sans sortie peuvent finir après la récolte
                    fil.join(delai)
            bus.fermer()
            for fil in fils:
                fil.join(delai)
        if pannes:
            raise ErreurEssaim(f"{pannes[0][0]} : {pannes[0][1]}") from pannes[0][1]


def mesurer(lignes: int = 50_000, tours: int = 40) -> dict[str, Any]:
    """Durée d'un échange d'un lot de quatre colonnes, de la publication à la lecture, face au même échange en JSON."""
    alea = np.random.default_rng(138)
    colonnes = {"compte": alea.integers(0, 999_999, lignes), "debit": alea.integers(0, 10**9, lignes),
                "credit": alea.integers(0, 10**9, lignes), "taux": alea.random(lignes)}

    def par_json() -> float:
        texte = json.dumps({nom: valeurs.tolist() for nom, valeurs in colonnes.items()})
        return float(sum(np.asarray(valeurs)[-1] for valeurs in json.loads(texte).values()))

    def par_bus(bus: BusZeroCopie, abonne: int) -> float:
        bus.emettre("lot", colonnes)
        recu = bus.recevoir(abonne)
        return float(sum(valeurs[-1] for valeurs in recu.colonnes.values()))

    gestes: dict[str, tuple[Callable[[], float], int]] = {"json": (par_json, max(3, tours // 8))}
    for moteur in (RUST_NATIF, PYTHON_MIROIR):
        bus = BusZeroCopie(forcer_python=moteur == PYTHON_MIROIR)
        if bus.moteur == moteur:
            abonne = bus.abonner("lot")
            gestes[moteur] = (lambda b=bus, a=abonne: par_bus(b, a), tours)
    bilan: dict[str, Any] = {"lignes": lignes, "octets": sum(v.nbytes for v in colonnes.values()), "ms": {}}
    temoins = set()
    for nom, (geste, nombre) in gestes.items():
        durees = []
        for _ in range(nombre):
            depart = time.perf_counter()
            temoins.add(geste())
            durees.append(time.perf_counter() - depart)
        bilan["ms"][nom] = round(statistics.median(durees) * 1000, 3)
    bilan["resultats_identiques"] = len(temoins) == 1
    return bilan


if __name__ == "__main__":
    print(json.dumps(mesurer(), ensure_ascii=False, indent=2))
