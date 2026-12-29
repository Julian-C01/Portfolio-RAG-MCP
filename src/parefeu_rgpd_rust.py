"""Pare-feu RGPD (étape 115) : masquer les données personnelles d'un prompt, puis les remettre dans la réponse en flux.

    from src.parefeu_rgpd_rust import PareFeuRgpdStreaming
    parefeu = PareFeuRgpdStreaming()
    prompt = parefeu.anonymiser_prompt("Relance Mme Martin à claire@exemple.fr")   # "Relance [PERSONNE_01] à [EMAIL_01]"
    for morceau in parefeu.rehydrater_flux(evenements_sse):                        # jetons coupés compris
        print(morceau, end="")
    parefeu.obtenir_rapport_conformite()                                           # aucun texte en clair

Moteurs. `rust_natif` si l'extension `gnj_rust_core` expose `CoffreAnonymisationRust` (`rust_core/src/rgpd_stream_rust.rs`),
sinon `python_miroir` : le même automate, fonction par fonction, avec les mêmes classes de caractères.

Limites.
- Des données pseudonymisées restent des données personnelles (RGPD, art. 4(5)) : le coffre garde les valeurs en clair, en
  mémoire, le temps de la session. Le statut du rapport décrit le procédé ; il ne vaut ni certification ni avis juridique.
- `anonymiser_prompt` attend un texte entier : appelé morceau par morceau, il manquerait une donnée coupée en deux.
- Une personne n'est reconnue que derrière un titre civil (`M.`, `Mme`, `Mlle`, `Dr`, `Me`), avec deux noms au plus.
- Un SIRET collé, une adresse postale ou une date de naissance ne sont pas reconnus.
- Un demi-caractère UTF-16 isolé lève `UnicodeEncodeError`, avec les deux moteurs."""

from __future__ import annotations

import hashlib
import importlib
import json
import secrets
import threading
from collections.abc import Callable, Iterable, Iterator
from typing import Any

STATUT = "CONFORME_RGPD_ART_25"
PORTEE = "Pseudonymisation réversible (RGPD, art. 4(5) et 25) ; ne vaut pas certification."
CLASSE_RUST = "CoffreAnonymisationRust"
PREFIXES = {"EMAIL": "EMAIL", "IBAN": "IBAN", "TELEPHONE": "TEL", "NIR": "NIR", "SIREN": "SIREN", "PERSONNE": "PERSONNE"}
CATEGORIES = tuple(PREFIXES)

_TETES = tuple(f"[{prefixe}_" for prefixe in PREFIXES.values())
_CHIFFRES_JETON_MAX = 10
_PORTEE_MARQUEUR = 64
_LONGUEURS_IBAN = {
    "AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18,
    "FR": 27, "GB": 22, "GI": 23, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
    "VA": 22}
_MOTIFS_NATIONAUX = ((10,), (2, 2, 2, 2, 2), (4, 3, 3), (4, 2, 2, 2), (2, 8), (2, 4, 4), (2, 3, 3, 2), (4, 6), (3, 3, 4))
_MOTIFS_INTERNATIONAUX = ((9,), (1, 2, 2, 2, 2), (3, 3, 3), (3, 2, 2, 2), (1, 8), (1, 4, 4), (1, 3, 3, 2), (3, 6))
_TITRES = (("Mlle", False), ("Mme", False), ("Dr", False), ("Me", False), ("M", True))
_PARTICULES = frozenset(("de", "du", "des", "la", "le", "les", "von", "van", "der", "den", "ben", "el", "al"))

_CHIFFRES = frozenset("0123456789")
_NON_NUL = frozenset("123456789")
_MAJ = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_MIN = frozenset("abcdefghijklmnopqrstuvwxyz")
_ASCII = _MAJ | _MIN
_ALNUM = _ASCII | _CHIFFRES
_ESPACES = frozenset(" \t\u00a0\u2009\u202f")
_TIRETS = frozenset("-\u2010\u2011\u2013")
_SEPARATEURS = _ESPACES | _TIRETS | frozenset("./")
_SEPARATEURS_IBAN = _ESPACES | _TIRETS
_APOSTROPHES = frozenset("'\u2019")
_NON_LETTRES = ((0xD7, 0xD7), (0xF7, 0xF7), (0x2000, 0x2BFF), (0x3000, 0x303F), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
                (0xFF00, 0xFF0F), (0xFFF0, 0x1FFFF))


# --- Classes de caractères (mêmes plages que le Rust, sans les tables Unicode de Python) ---------------------------------

def _lettre(c: str) -> bool:
    if c in _ASCII:
        return True
    code = ord(c)
    return code >= 0xC0 and not any(bas <= code <= haut for bas, haut in _NON_LETTRES)


def _majuscule(c: str) -> bool:
    if c in _MAJ:
        return True
    code = ord(c)
    if 0xC0 <= code <= 0xD6 or 0xD8 <= code <= 0xDE or code == 0x178:
        return True
    if 0x100 <= code <= 0x137 or 0x14A <= code <= 0x177:
        return code % 2 == 0
    return (0x139 <= code <= 0x148 or 0x179 <= code <= 0x17E) and code % 2 == 1


def _mot(c: str) -> bool:
    return c in _CHIFFRES or _lettre(c)


def _locale(c: str) -> bool:
    return c in "._%+-" or _mot(c)


def _maj_ascii(texte: str) -> str:
    return "".join(chr(ord(c) - 32) if c in _MIN else c for c in texte)


def _min_ascii(texte: str) -> str:
    return "".join(chr(ord(c) + 32) if c in _MAJ else c for c in texte)


# --- Clés de contrôle et jetons -----------------------------------------------------------------------------------------

def luhn_valide(chiffres: str) -> bool:
    """Clé de Luhn d'une suite de chiffres. Une suite vide ou toute à zéro est refusée."""
    somme = 0
    for rang, c in enumerate(reversed(chiffres)):
        valeur = int(c) * (1 + rang % 2)
        somme += valeur - 9 if valeur > 9 else valeur
    return somme > 0 and somme % 10 == 0


def iban_valide(compact: str) -> bool:
    """Clé modulo 97 d'un IBAN sans séparateur (ISO 13616)."""
    if len(compact) < 5 or any(c not in _ALNUM for c in compact):
        return False
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


def _debut_de_jeton(texte: str) -> bool:
    """Vrai si `texte` est un jeton complet ou le début possible d'un jeton."""
    for tete in _TETES:
        if not texte.startswith(tete):
            if texte and tete.startswith(texte):
                return True
            continue
        suite = texte[len(tete):]
        chiffres = suite.removesuffix("]")
        if (len(chiffres) <= _CHIFFRES_JETON_MAX and all(c in _CHIFFRES for c in chiffres)
                and (len(chiffres) == len(suite) or len(chiffres) >= 2)):
            return True
    return False


def _jeton_litteral(t: str, i: int) -> str | None:
    for j in range(i + 1, len(t) + 1):
        if not _debut_de_jeton(t[i:j]):
            return None
        if t[j - 1] == "]":
            return t[i:j]
    return None


# --- Automate de détection ----------------------------------------------------------------------------------------------

class _Analyseur:
    """Analyse d'un texte. Au-delà de la fin, `car` rend `"\\0"`, qui n'appartient à aucune classe."""

    def __init__(self, t: str) -> None:
        self.t = t
        self.course: tuple[int, int, int | None] = (0, 0, None)

    def car(self, i: int) -> str:
        return self.t[i] if i < len(self.t) else "\0"

    def chiffre(self, i: int) -> bool:
        return self.car(i) in _CHIFFRES

    def bord_gauche(self, i: int) -> bool:
        return i == 0 or not _mot(self.t[i - 1])

    def decimale(self, i: int) -> bool:
        return i >= 2 and self.t[i - 1] == "." and self.t[i - 2] in _CHIFFRES

    def sauter(self, i: int, classe: Callable[[str], bool], maximum: int) -> int:
        j = i
        while j < i + maximum and classe(self.car(j)):
            j += 1
        return j

    def groupes(self, i: int, motif: tuple[int, ...], classe: Callable[[str], bool], maximum: int) -> int | None:
        j = i
        for rang, taille in enumerate(motif):
            if rang:
                suite = self.sauter(j, classe, maximum)
                if suite == j:
                    return None
                j = suite
            for _ in range(taille):
                if not self.chiffre(j):
                    return None
                j += 1
        return None if self.chiffre(j) else j

    def premier_motif(self, i: int, motifs: tuple[tuple[int, ...], ...]) -> int | None:
        for motif in motifs:
            fin = self.groupes(i, motif, _SEPARATEURS.__contains__, 3)
            if fin is not None:
                return fin
        return None

    def detecter(self, i: int) -> tuple[str, int] | None:
        c = self.t[i]
        fin = self.email(i)
        if fin is not None:
            return "EMAIL", fin
        if c in _ASCII:
            essais = (("IBAN", self.iban), ("PERSONNE", self.personne))
        elif c in _CHIFFRES or c in "+(":
            essais = (("NIR", self.nir), ("TELEPHONE", self.telephone), ("SIREN", self.siren))
        else:
            return None
        for categorie, essai in essais:
            fin = essai(i)
            if fin is not None:
                return categorie, fin
        return None

    def email(self, i: int) -> int | None:
        c = self.car(i)
        if c != "_" and not _mot(c):
            return None
        # Tous les départs d'une même suite ont la même réponse : elle n'est cherchée qu'une fois.
        if not self.course[0] <= i < self.course[1]:
            fin = i
            while _locale(self.car(fin)):
                fin += 1
            self.course = (i, fin, self.domaine(fin + 1) if self.car(fin) == "@" else None)
        return self.course[2]

    def domaine(self, debut: int) -> int | None:
        j, rang, fin = debut, 0, None
        while True:
            depart = j
            while self.car(j) == "-" or _mot(self.car(j)):
                j += 1
            if j == depart:
                return fin
            if rang:
                lettres = depart
                while _lettre(self.car(lettres)):
                    lettres += 1
                if self.t.startswith("xn--", depart) and j > depart + 4:
                    fin = j
                elif lettres >= depart + 2:
                    fin = lettres
            if self.car(j) != ".":
                return fin
            j += 1
            rang += 1

    def iban(self, i: int) -> int | None:
        if not self.bord_gauche(i) or self.car(i + 1) not in _ASCII:
            return None
        cle = self.sauter(i + 2, _SEPARATEURS_IBAN.__contains__, 1)
        if not self.chiffre(cle) or not self.chiffre(cle + 1):
            return None
        longueur = _LONGUEURS_IBAN.get(_maj_ascii(self.t[i:i + 2]))
        fin = self.iban_exact(i, longueur) if longueur else None
        return fin if fin is not None else self.iban_groupe(i, longueur is not None)

    def iban_exact(self, i: int, voulue: int) -> int | None:
        compact, j = "", i
        while len(compact) < voulue:
            if compact:
                j = self.sauter(j, _SEPARATEURS_IBAN.__contains__, 1)
            if self.car(j) not in _ALNUM:
                return None
            compact += self.t[j]
            j += 1
        chiffres = sum(c in _CHIFFRES for c in compact)
        plausible = chiffres * 2 >= voulue and not any(c in _MIN for c in compact)
        return j if not _mot(self.car(j)) and (plausible or iban_valide(compact)) else None

    def iban_groupe(self, i: int, connu: bool) -> int | None:
        compact, j, fin = "", i, None
        while True:
            k = j
            while k < j + 35 and (self.car(k) in _MAJ or self.chiffre(k)):
                k += 1
            bloc = self.t[j:k]
            mot = len(compact) not in (0, 4) and not any(c in _CHIFFRES for c in bloc)
            if not bloc or mot or _mot(self.car(k)) or len(compact) + len(bloc) > 34:
                return fin
            compact += bloc
            chiffres = sum(c in _CHIFFRES for c in compact)
            if len(compact) >= 15 and chiffres * 2 >= len(compact) and (connu or iban_valide(compact)):
                fin = k
            if self.car(k) not in _SEPARATEURS_IBAN:
                return fin
            j = k + 1

    def nir(self, i: int) -> int | None:
        if self.car(i) not in "12" or not self.bord_gauche(i):
            return None
        for taille in (15, 13):
            j = i
            for rang in range(taille):
                if rang in (1, 3, 5, 7, 10, 13):
                    j = self.sauter(j, _SEPARATEURS.__contains__, 1)
                corse = rang == 6 and self.car(j) in "ABab" and self.car(j - 1) == "2"
                if not self.chiffre(j) and not corse:
                    break
                j += 1
            else:
                if not self.chiffre(j) and not (j - i == taille and self.decimale(i)):
                    return j
        return None

    def telephone(self, i: int) -> int | None:
        if self.t.startswith("+33", i):
            return self.international(i + 3)
        if self.t.startswith("(+33)", i):
            return self.international(i + 5)
        if self.car(i) != "0" or not self.bord_gauche(i):
            return None
        if self.t.startswith("0033", i):
            fin = self.international(i + 4)
            if fin is not None:
                return fin
        if self.car(i + 1) not in _NON_NUL:
            return None
        fin = self.premier_motif(i, _MOTIFS_NATIONAUX)
        return None if fin is None or (fin - i == 10 and self.decimale(i)) else fin

    def international(self, i: int) -> int | None:
        j = self.sauter(i, _SEPARATEURS.__contains__, 3)
        if self.t.startswith("(0)", j):
            j = self.sauter(j + 3, _SEPARATEURS.__contains__, 3)
        elif self.car(j) == "0":
            j = self.sauter(j + 1, _SEPARATEURS.__contains__, 3)
        return self.premier_motif(j, _MOTIFS_INTERNATIONAUX) if self.car(j) in _NON_NUL else None

    def siren(self, i: int) -> int | None:
        if not self.chiffre(i) or not self.bord_gauche(i):
            return None
        fin = self.groupes(i, (9,), _SEPARATEURS.__contains__, 1)
        if fin is None:
            fin = self.groupes(i, (3, 3, 3), _SEPARATEURS.__contains__, 1)
        if fin is None or not luhn_valide("".join(c for c in self.t[i:fin] if c in _CHIFFRES)):
            return None
        espaces = sum(c in _ESPACES for c in self.t[i:fin]) == 2
        return fin if self.marqueur(i) or (espaces and not self.montant(i, fin)) else None

    def marqueur(self, i: int) -> bool:
        for j in range(i - 1, max(0, i - _PORTEE_MARQUEUR) - 1, -1):
            if self.t[j] == "\n" or self.t[j] in _CHIFFRES:
                return False
            for mot in ("SIREN", "RCS"):
                if (_maj_ascii(self.t[j:j + len(mot)]) == mot and self.bord_gauche(j)
                        and not _mot(self.car(j + len(mot)))):
                    return True
        return False

    def montant(self, i: int, fin: int) -> bool:
        if i >= 2 and self.t[i - 1] in _ESPACES and self.t[i - 2] in _CHIFFRES:
            j = i - 1
            while j > 0 and i - j <= 4 and self.t[j - 1] in _CHIFFRES:
                j -= 1
            if i - 1 - j <= 3 and self.bord_gauche(j):
                return True
        if self.car(fin) in _ESPACES and self.groupes(fin + 1, (3,), _ESPACES.__contains__, 1) is not None:
            return True
        j = self.sauter(fin, _ESPACES.__contains__, 2)
        return self.car(j) in "\u20ac$\u00a3%" or _maj_ascii(self.t[j:j + 3]) in ("EUR", "USD", "CHF")

    def titre(self, i: int) -> int | None:
        if self.car(i) not in "MD" or not self.bord_gauche(i):
            return None
        for titre, point_obligatoire in _TITRES:
            if not self.t.startswith(titre, i):
                continue
            apres = i + len(titre)
            point = self.car(apres) == "."
            j = apres + point
            fin = self.sauter(j, _ESPACES.__contains__, 3)
            if point or (not point_obligatoire and fin > j):
                return fin
        return None

    def personne(self, i: int) -> int | None:
        debut = self.titre(i)
        fin = self.nom(debut) if debut is not None else None
        if fin is None:
            return None
        suite = self.sauter(fin, _ESPACES.__contains__, 3)
        if suite == fin or self.titre(suite) is not None:
            return fin
        second = self.nom(suite)
        return fin if second is None else second

    def nom(self, i: int) -> int | None:
        j, particules = i, 0
        for _ in range(4):
            suite = self.particule(j, particules == 0)
            if suite is not None:
                particules += 1
            else:
                suite = self.initiale(j)
                if suite is None:
                    break
            j = suite
        fin = self.mot_nom(j, particules > 0) if j > i else None
        return fin if fin is not None else self.mot_nom(i, False)

    def particule(self, i: int, premiere: bool) -> int | None:
        fin = self.sauter(i, _lettre, 4)
        if _min_ascii(self.t[i:fin]) not in _PARTICULES or (premiere and self.t[i] == "l"):
            return None
        suite = self.sauter(fin, _ESPACES.__contains__, 3)
        return suite if suite > fin and _lettre(self.car(suite)) else None

    def initiale(self, i: int) -> int | None:
        if not _majuscule(self.car(i)) or self.car(i + 1) != ".":
            return None
        suite = i + 3 if self.car(i + 2) in _TIRETS else self.sauter(i + 2, _ESPACES.__contains__, 3)
        return suite if _lettre(self.car(suite)) else None

    def mot_nom(self, i: int, apres_particule: bool) -> int | None:
        c = self.car(i)
        elision = (c == "d" or (apres_particule and c == "l")) and self.car(i + 1) in _APOSTROPHES
        j = i + 2 if elision else i
        if not _majuscule(self.car(j)) or self.email(i) is not None:
            return None
        while True:
            segment = j
            while _lettre(self.car(j)):
                j += 1
            lien, suivant = self.car(j), self.car(j + 1)
            compose = lien in _TIRETS and _lettre(suivant)
            elide = lien in _APOSTROPHES and (_majuscule(suivant) or (_lettre(suivant) and j == segment + 1))
            if not compose and not elide:
                return None if self.chiffre(j) or lien == "@" else j
            j += 1


# --- Coffre miroir ------------------------------------------------------------------------------------------------------

class CoffreAnonymisationPython:
    """Miroir de `CoffreAnonymisationRust` : mêmes méthodes, mêmes sorties."""

    def __init__(self) -> None:
        self._jetons: dict[tuple[str, str], str] = {}
        self._valeurs: dict[str, str] = {}
        self._journal: list[tuple[str, str]] = []
        self._compteurs = dict.fromkeys(CATEGORIES, 0)
        self._reserves: set[str] = set()
        self._tampon = ""

    def anonymiser_texte(self, texte: str) -> str:
        texte.encode("utf-8")  # même refus que le Rust pour un demi-caractère isolé
        i = texte.find("[")
        while i >= 0:
            jeton = _jeton_litteral(texte, i)
            if jeton is not None and jeton not in self._valeurs:
                self._reserves.add(jeton)
            i = texte.find("[", i + 1)
        analyseur, sortie, i = _Analyseur(texte), [], 0
        while i < len(texte):
            trouve = analyseur.detecter(i)
            if trouve is None:
                sortie.append(texte[i])
                i += 1
            else:
                sortie.append(self._jeton(trouve[0], texte[i:trouve[1]]))
                i = trouve[1]
        return "".join(sortie)

    def _jeton(self, categorie: str, valeur: str) -> str:
        jeton = self._jetons.get((categorie, valeur))
        while jeton is None:
            self._compteurs[categorie] += 1
            candidat = f"[{PREFIXES[categorie]}_{self._compteurs[categorie]:02d}]"
            if candidat not in self._reserves:
                jeton = self._jetons[categorie, valeur] = candidat
                self._valeurs[jeton] = valeur
                self._journal.append((jeton, categorie))
        return jeton

    def rehydrater_fragment(self, tampon: str, chunk: str) -> tuple[str, str]:
        """Rend (texte réhydraté, nouveau tampon)."""
        chunk.encode("utf-8")
        sortie = []
        for c in chunk:
            if tampon:
                if _debut_de_jeton(tampon + c):
                    tampon += c
                    if c == "]":
                        sortie.append(self._valeurs.get(tampon, tampon))
                        tampon = ""
                    continue
                sortie.append(tampon)
                tampon = ""
            if c == "[":
                tampon = c
            else:
                sortie.append(c)
        return "".join(sortie), tampon

    def rehydrater_chunk(self, chunk: str) -> str:
        sortie, self._tampon = self.rehydrater_fragment(self._tampon, chunk)
        return sortie

    def rehydrater_texte(self, texte: str) -> str:
        return "".join(self.rehydrater_fragment("", texte))

    def vider_tampon(self) -> str:
        reste, self._tampon = self._tampon, ""
        return reste

    def journal_audit(self) -> list[tuple[str, str]]:
        return list(self._journal)


def _classe_rust() -> type | None:
    try:
        return getattr(importlib.import_module("gnj_rust_core"), CLASSE_RUST, None)
    except ImportError:
        return None


class PareFeuRgpdStreaming:
    """Une session de pseudonymisation : les jetons n'ont de sens que pour l'objet qui les a produits.

    `moteur` : `auto` (Rust s'il est compilé, sinon Python), `rust_natif` ou `python_miroir`."""

    def __init__(self, moteur: str = "auto") -> None:
        if moteur not in ("auto", "rust_natif", "python_miroir"):
            raise ValueError("moteur attendu : auto, rust_natif ou python_miroir")
        classe = None if moteur == "python_miroir" else _classe_rust()
        if classe is None and moteur == "rust_natif":
            raise RuntimeError(f"extension gnj_rust_core sans {CLASSE_RUST} : la recompiler (maturin develop --release)")
        self.backend = "python_miroir" if classe is None else "rust_natif"
        self._coffre: Any = (classe or CoffreAnonymisationPython)()
        self._verrou = threading.Lock()
        self._session = secrets.token_hex(16)

    def anonymiser_prompt(self, texte: str) -> str:
        """Remplace chaque donnée personnelle par son jeton. Le texte doit être entier."""
        with self._verrou:
            return self._coffre.anonymiser_texte(texte)

    def rehydrater_flux(self, chunks: Iterable[str]) -> Iterator[str]:
        """Remet les valeurs dans un flux, quel que soit son découpage. Chaque flux a son tampon : ils peuvent se croiser."""
        tampon = ""
        for chunk in chunks:
            with self._verrou:
                sortie, tampon = self._coffre.rehydrater_fragment(tampon, chunk)
            if sortie:
                yield sortie
        if tampon:
            yield tampon

    def rehydrater_texte(self, texte: str) -> str:
        """Remet les valeurs dans un texte entier."""
        with self._verrou:
            return self._coffre.rehydrater_texte(texte)

    def obtenir_rapport_conformite(self) -> dict[str, Any]:
        """Compteurs de valeurs distinctes, jetons attribués et empreinte de session, sans aucune valeur.

        L'empreinte porte sur l'identifiant aléatoire de la session et sur le journal, jamais sur les valeurs : le hachage
        d'un numéro de téléphone se retrouve par essais successifs."""
        with self._verrou:
            journal = self._coffre.journal_audit()
        compteurs = dict.fromkeys(CATEGORIES, 0)
        for _, categorie in journal:
            compteurs[categorie] += 1
        scelle = json.dumps([self._session, journal], separators=(",", ":"))
        return {
            "statut": STATUT,
            "portee": PORTEE,
            "backend": self.backend,
            "session": self._session,
            "compteurs": compteurs,
            "total": len(journal),
            "journal": [{"jeton": jeton, "categorie": categorie} for jeton, categorie in journal],
            "empreinte_sha256": hashlib.sha256(scelle.encode()).hexdigest(),
        }
