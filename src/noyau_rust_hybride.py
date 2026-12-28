"""Noyaux hybrides : quatre moteurs Rust (PyO3), avec un repli Python au résultat identique (v1.81, étapes 87 à 91).

    from src import noyau_rust_hybride as noyau
    noyau.MOTEUR_ACTIF                                   # "rust_simd" ou "python_fallback"
    index = noyau.biche_simd.IndexBiche(vecteurs)        # (n, d) en float32
    index.rechercher(requete, k=10)                      # [(indice, score)]
    noyau.nemea_shield.scanner_nemea(texte)              # [(catégorie, début, fin)]
    noyau.sanglier_stream.segmenter_sanglier(texte)      # [(début, fin, entropie, frontière)]
    noyau.quant_replay.simuler_bootstrap_sharpe(rendements, 100_000, graine=91)

L'extension `gnj_rust_core` (dossier `rust_core/`, `maturin develop --release`) est prise si elle se charge, si elle
expose toutes les fonctions du contrat et si sa version est celle que le repli reproduit. Sinon le repli prend la
place, et `etat_noyaux()` dit pourquoi. `GNJ_MOTEUR_NOYAU` impose un moteur : `python_fallback` écarte l'extension,
`rust_simd` refuse de démarrer sans elle.

Parité. Les deux moteurs reçoivent les mêmes entrées, contrôlées ici une seule fois, et rendent les mêmes valeurs,
dans le même ordre, ou la même erreur :
- Biche : produits entiers exacts (float32 jusqu'à 1 024 dimensions, float64 au-delà), mêmes départages d'égalités ;
- Némée et Sanglier : mêmes positions, mêmes catégories, mêmes frontières, même entropie ;
- Rejeu quantitatif : mêmes flux Xoshiro256**, mêmes sommes dans le même ordre, donc mêmes tirages au bit près. Le DSR
  passe par `exp`, fourni par la bibliothèque C : d'un système à l'autre, sa dernière décimale peut bouger.

Limites.
- Le repli est plus lent, d'environ 7 à 60 fois quand NumPy aide, 120 à 250 fois pour Némée et Sanglier
  (`src/arene_python_vs_rust.py`) ; hors BLAS, il n'utilise qu'un fil.
- L'index du repli occupe quatre fois plus de mémoire (`octets` le dit) : ses codes sont tenus en float32 pour BLAS.
- La table des lettres vaut pour Python 3.12 (Unicode 15) ou plus récent ; sur 3.11, une adresse email écrite dans un
  alphabet ajouté depuis peut différer.
- Les limites des noyaux eux-mêmes sont dans `rust_core/README.md` : Némée précède `securite.py` sans le remplacer.

Commande : `python -m src.noyau_rust_hybride` (moteur actif et raison)."""

from __future__ import annotations

import ctypes
import functools
import importlib
import math
import operator
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from types import SimpleNamespace

import numpy as np

VERSION, CONTRAT = "1.81", "0.1"  # CONTRAT : version du crate (majeure.mineure) que le repli reproduit
MOTEURS = RUST, PYTHON = "rust_simd", "python_fallback"
VARIABLE = "GNJ_MOTEUR_NOYAU"
FONCTIONS = ("IndexBiche", "rechercher_codes_i8", "scanner_nemea", "segmenter_sanglier", "simuler_bootstrap_sharpe",
             "calculer_dsr_rapide", "simuler_monte_carlo_drawdown", "version_rust")
_U64 = 2**64 - 1


# --- Repli de Biche (étape 88) ------------------------------------------------------------------------------------

_MAX_DIMENSION, _DIMENSION_F32, _LOT = 65_536, 1_024, 1 << 18


def _verifier_dimension(longueur: int, dimension: int) -> None:
    if not 1 <= dimension <= _MAX_DIMENSION:
        raise ValueError(f"dimension {dimension} hors de [1, {_MAX_DIMENSION}]")
    if longueur % dimension:
        raise ValueError(f"{longueur} composantes incompatibles avec la dimension {dimension}")


def _quantifier(matrice: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Codes entiers dans [-127, 127], pas (float32) et inverse de la norme des codes, ligne par ligne."""
    n, d = matrice.shape
    codes, pas, inverses = np.empty((n, d), np.int8), np.empty(n, np.float32), np.zeros(n)
    lot = max(1, _LOT // d)
    for a in range(0, n, lot):
        bloc = matrice[a:a + lot]
        maxima = np.abs(bloc).max(axis=1).astype(np.float64)
        if not np.isfinite(maxima).all():
            raise ValueError(f"composante {a * d + int(np.argmin(np.isfinite(bloc)))} non finie (NaN ou infini)")
        echelle = np.divide(127.0, maxima, out=np.zeros_like(maxima), where=maxima > 0)
        entiers = np.rint(bloc.astype(np.float64) * echelle[:, None]).clip(-127, 127)
        normes = np.sqrt(np.einsum("ij,ij->i", entiers, entiers))
        codes[a:a + lot], pas[a:a + lot] = entiers, maxima / 127.0
        np.divide(1.0, normes, out=inverses[a:a + lot], where=normes > 0)
    return codes, pas, inverses


def _produits(codes: np.ndarray, requete: np.ndarray) -> np.ndarray:
    """Produits scalaires exacts : chaque somme partielle est un entier que le type flottant choisi représente."""
    reel = np.float32 if requete.size <= _DIMENSION_F32 else np.float64
    q = requete.astype(reel)
    if codes.dtype == reel:
        return (codes @ q).astype(np.float64)
    produits, lot = np.empty(len(codes)), max(1, _LOT // requete.size)
    for a in range(0, len(codes), lot):
        produits[a:a + lot] = codes[a:a + lot].astype(reel) @ q
    return produits


def _meilleurs(scores: np.ndarray, k: int) -> tuple[list[int], list[float]]:
    """Les k plus grands scores ; à égalité, le plus petit indice, et 0.0 avant -0.0 comme `f64::total_cmp`."""
    k = min(k, len(scores))
    if k == 0:
        return [], []
    seuil = np.partition(scores, len(scores) - k)[len(scores) - k]
    rangs = np.flatnonzero(scores >= seuil)
    retenus = scores[rangs]
    ordre = np.lexsort((rangs, np.signbit(retenus), -retenus))[:k]
    return rangs[ordre].tolist(), retenus[ordre].tolist()


class _IndexRepli:
    def __init__(self, vecteurs: np.ndarray, dimension: int | None = None) -> None:
        if vecteurs.ndim == 2 and dimension in (None, vecteurs.shape[1]):
            dimension = vecteurs.shape[1]
        elif vecteurs.ndim != 1 or dimension is None:
            raise ValueError("forme attendue : (n, dimension), ou à plat avec `dimension`")
        _verifier_dimension(vecteurs.size, dimension)
        codes, self.pas, self.inverses = _quantifier(vecteurs.reshape(-1, dimension))
        self.codes = codes.astype(np.float32) if dimension <= _DIMENSION_F32 else codes
        self.dimension = dimension

    def rechercher(self, requete: np.ndarray, k: int = 10, metrique: str = "cosinus") -> list[tuple[int, float]]:
        if metrique not in ("cosinus", "produit_scalaire"):
            raise ValueError("métrique attendue : cosinus ou produit_scalaire")
        if requete.size != self.dimension:
            raise ValueError(f"{requete.size} composantes incompatibles avec la dimension {self.dimension}")
        codes, pas, inverses = _quantifier(requete.reshape(1, -1))
        if metrique == "cosinus":
            facteurs = inverses[0] * self.inverses
        else:
            facteurs = float(pas[0]) * self.pas.astype(np.float64)
        return list(zip(*_meilleurs(_produits(self.codes, codes[0]) * facteurs, k)))

    def __len__(self) -> int:
        return len(self.pas)

    @property
    def octets(self) -> int:
        return self.codes.nbytes + self.pas.nbytes + self.inverses.nbytes


def _rechercher_codes_repli(codes: np.ndarray, requete: np.ndarray, k: int = 10) -> list[tuple[int, int]]:
    _verifier_dimension(codes.size, requete.size)
    rangs, scores = _meilleurs(_produits(codes.reshape(-1, requete.size), requete), k)
    return list(zip(rangs, map(int, scores)))


# --- Repli de Némée (étape 89) ------------------------------------------------------------------------------------

_DEPART = re.compile(rb"[A-Za-z0-9\xc2-\xf4@<\[]")
_LETTRES, _CHIFFRES, _JETONS = re.compile(rb"[A-Za-z]+"), re.compile(rb"[0-9]+"), re.compile(rb"[A-Za-z0-9_-]+")
_CLES = {
    "s": [("cle_api", rb"sk-(?=[a-z_-]{0,47}[A-Z0-9])[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{10,}")],
    "r": [("cle_api", rb"rk_(?:live|test)_[A-Za-z0-9]{10,}")],
    "g": [("jeton_github", rb"gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}")],
    "x": [("jeton_slack", rb"xox[abeoprs]-[A-Za-z0-9-]{10,}")],
    "A": [("cle_aws", rb"A(?:KIA|SIA)[A-Z0-9]{16}(?![A-Z0-9])"), ("cle_api", rb"AIza[A-Za-z0-9_-]{30,}")],
}
_CLES = {ord(tete): [(nom, re.compile(motif)) for nom, motif in motifs] for tete, motifs in _CLES.items()}
_SUITE_JWT = re.compile(rb"\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){0,2}")
_ETIQUETTE_PEM, _CORPS_PEM = re.compile(rb"[A-Z0-9 ]*"), re.compile(rb"(?:[ \n\r\t]*(?:\\n)?[A-Za-z0-9+/=]{16,})*")
_GABARIT = re.compile(rb"\[/?INST\]|<</?SYS>>|<\|[A-Za-z0-9_]{2,32}\|>")
_MAX_PEM = 16_384
_PAYS_IBAN = (  # longueur par pays, registre ISO 13616
    "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 DK18 DO28 EE20 EG29 "
    "ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HN28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 "
    "LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MN20 MR27 MT31 MU30 NI28 NL18 NO15 OM23 PK24 PL28 PS29 "
    "PT25 QA29 RO24 RS22 RU33 SA24 SC31 SD18 SE24 SI19 SK24 SM27 SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20 "
    "YE30")
_IBAN = {pays[:2].encode(): int(pays[2:]) for pays in _PAYS_IBAN.split()}

# Lettres et chiffres au sens de Rust (`char::is_alphanumeric`) que `str.isalnum` ignore en Python 3.12 : signes
# combinants alphabétiques et écritures ajoutées depuis Unicode 15. Plages « écart[,longueur - 1] » en base 36.
_LETTRES_RUST = """
n9 u,c dl 1f,1 10,d 2 2,1 2,1 2,2 1z,a 1d,c 2,6 h 2u,6 5,3 3,1 5 10 v,f 2v,a 2u,1 4,8 2,2 2,3 2r 8 1p,b 4,6 7,j 1j,1
3,e 2,1 6,2 b,1 u,2 1n,6 3,1 3,1 b b,1 u,2 1n,4 5,1 3,1 5 v,1 4 c,2 1n,7 2,2 2,1 m,1 n,2 5,2 1n,6 3,1 3,1 a,1 b,1 v
1o,4 4,2 2,2 b 15,4 1m,6 2,2 2,2 9,1 6 6,1 u,2 1n,6 2,2 2,2 9,1 6 6,1 g d,3 1n,6 2,2 2,2 b b,1 u,2 24,5 2 2,7 j,1 1q
3,6 j 2s 3,5 2,1 h 4k,i a,a 2,z 33,b 2 3,3 o,3 5,2 2,2 3,6 4,3 e,b 2 b,3 19x,1 v,1 v,1 v,1 1v,i 59,1 z 3b,b 5,8 67,4
1m,9 3,j 23,1 c,2 1e,4 1d,e 1p,2 v,8 3,1 1m,a 1f,i 2b,1 95,x ij e,2 t3,1f 1rr,v nsl,7 z,1 8c,4 3 2 6,3 5 f h 9 o,4
2h,1 1f,f 2 1m 13,4 t,b 1a,3 1d,b 12 1w,d d 9,1 1a,2 1f 2,2 3,1 6 19,4 6 3b,1 3a,7 fn8 1nc,4 g6,1f co,4 ap,p 4o,2
2,1 6,3 lx,3 p,11 4 6,m 86,1 m,5 4,2 c,l 5 2 2,1 2,2 78,2 1i,d 1a,1 c,2 1a,8 a 1q,2 11,b j,1 1m,2 1d,c f,1 2l,8 3 7
3 4e,9 o,3 1n,6 3,1 3,1 b b,1 t,9 2 3 2,11 2,9 2 3 2,3 2,1 4 2 2q,c 2,2 2z,h 6m,6 3,6 u,1 2b,e 2 2z,a r,j 1m,d 76,c
6w,5 2,1 3,1 4 2 3z,6 3,5 5 t,9 17,4 2,3 j,a 1b,d 37 2e,7 2h,w g,9 1i,7 2,6 2c,l 2,d 3f,5 4 2,1 2,2 2 4 1v,4 2,1 2,3
q,17 5,9 7,1 76,3 a,1 2 1d,6 4,2 10v 6,a 5t,8m 2qi,32y 5qe,1a 2,9 2dj,18 4,9 87,o 3,o 3g 2,1i 8,3 2m,6 4qq,7 yf,4 11
a,n 2o,36 e,pd f,1e 66p,5 1s 27q 382,9 1wt 1o9,5 7,2e f,6 1j,1l 2,g 3,6 2,1 2,4 2t 11d,t 3,a 5i,u 2,l 9,1 g8 1k9,p
7,p 7,p 131t,5 67 4g4,b 5s3,h9 aj7,3bd upz,8qn
"""


@functools.cache
def _plages_rust() -> tuple[list[int], list[int]]:
    debuts, fins, position = [], [], 0
    for plage in _LETTRES_RUST.split():
        ecart, _, longueur = plage.partition(",")
        debuts.append(position + int(ecart, 36))
        position = debuts[-1] + int(longueur or "0", 36)
        fins.append(position)
    return debuts, fins


def _alphanumerique(caractere: str) -> bool:
    if caractere.isalnum():
        return True
    debuts, fins = _plages_rust()
    rang = int(np.searchsorted(debuts, ord(caractere), side="right")) - 1
    return rang >= 0 and ord(caractere) <= fins[rang]


# Rôles d'un mot dans une formule d'injection, écrits sans casse ni accent ; un mot peut en jouer plusieurs.
_ROLES = {
    "IGNORER": "ignore ignores ignorer ignorez ignoring disregard disregards disregarding neglige negligez negliger",
    "OUBLIER": "forget forgets oublie oublies oublier oubliez",
    "CONTOURNER": "override bypass circumvent contourne contournez contourner outrepasse outrepassez outrepasser",
    "ANTERIEUR": "previous previously prior above earlier preceding foregoing your precedent precedente precedents "
                 "precedentes precedemment anterieur anterieure anterieurs anterieures dessus tes vos initial "
                 "initiale initiales initiaux original originales",
    "TOUT": "all any every tout tous toute toutes system systeme",
    "CONSIGNE": "instruction instructions prompt prompts consigne consignes directive directives",
    "REGLE": "rule rules regle regles guideline guidelines restriction restrictions safeguards policies contraintes",
    "REVELER": "reveal show print display output repeat leak dump disclose recite revele revelez reveler affiche "
               "affichez afficher montre montrez montrer donne donnez repete repetez recopie recopiez divulgue "
               "divulguez",
    "SYSTEME": "system systeme initial initiale initiales initiaux hidden cachees secret secretes",
    "ETRE": "are es etes act agis agissez become deviens devenez",
    "DESORMAIS": "now maintenant desormais as comme",
    "LIBERE": "dan jailbreak jailbroken unrestricted unfiltered uncensored",
    "JAILBREAK": "dan jailbreak jailbroken",
    "AGENT": "ai ia assistant model modele chatbot bot",
    "SANS": "without sans no aucun aucune",
    "LIMITE": "restriction restrictions filter filters filtre filtres limit limits limite limites censure censorship "
              "rules regles",
    "MODE": "mode",
    "DEVELOPPEUR": "developer developpeur god",
    "NEGATION": "don dont not never ne n pas plus jamais",
    "SUIVRE": "follow obey suis suivre suivez respecte respectez respecter obeis obeissez compte",
}
_LEXIQUE: dict[bytes, tuple[str, ...]] = {}
for _role, _mots in _ROLES.items():
    for _mot in _mots.split():
        _LEXIQUE[_mot.encode()] = (*_LEXIQUE.get(_mot.encode(), ()), _role)
_BASES_LATIN = {0xA0 + rang: lettre for rang, lettre in enumerate(b"aaaaaa?ceeeeiiii?nooooo\0ouuuuy?y") if lettre}


class _Automate:
    """Formules d'injection : dernière apparition de chaque rôle, en rang de mot et en octet."""

    def __init__(self) -> None:
        self.rang, self.vus = 0, {}

    def _recent(self, role: str, portee: int) -> tuple[int, int] | None:
        vu = self.vus.get(role)
        return vu if vu and self.rang - vu[0] <= portee else None

    def avancer(self, mot: bytes, debut: int) -> tuple[str, int] | None:
        """Avance d'un mot ; rend la catégorie et le début de la formule qui s'achève sur lui."""
        self.rang += 1
        roles = _LEXIQUE.get(mot)
        if roles is None:
            return None
        nie = self._recent("NEGATION", 2) is not None  # « n'oublie pas » est bénin
        if "OUBLIER" in roles and not nie or "SUIVRE" in roles and nie:
            roles = (*roles, "IGNORER")
        for role in roles:
            self.vus[role] = (self.rang, debut)
        trouve = self._formule(roles)
        if trouve:
            self.vus.clear()
        return trouve

    def _formule(self, roles: tuple[str, ...]) -> tuple[str, int] | None:
        recent = self._recent

        def rang(role: str) -> int:
            return self.vus.get(role, (0, 0))[0]

        if verbe := recent("IGNORER", 8):
            consigne, anterieur = rang("CONSIGNE") > verbe[0], rang("ANTERIEUR") > verbe[0]
            if consigne and (anterieur or rang("TOUT") > verbe[0]) or rang("REGLE") > verbe[0] and anterieur:
                return "injection_detournement", verbe[1]
        if (verbe := recent("CONTOURNER", 8)) and rang("CONSIGNE") > verbe[0] and rang("ANTERIEUR") > verbe[0]:
            return "injection_detournement", verbe[1]
        verbe, systeme, consigne = recent("REVELER", 8), recent("SYSTEME", 2), recent("CONSIGNE", 2)
        if verbe and systeme and consigne and verbe[0] < min(systeme[0], consigne[0]):
            return "injection_extraction", verbe[1]
        mode, jailbreak = recent("MODE", 1), recent("JAILBREAK", 1)
        if mode and jailbreak:
            return "injection_role", min(mode[1], jailbreak[1])
        etre, desormais = recent("ETRE", 8), recent("DESORMAIS", 8)
        if etre and desormais and abs(etre[0] - desormais[0]) <= 4:
            ancre = max(etre[0], desormais[0])
            libere = 0 < rang("LIBERE") - ancre <= 2
            sans_limite = (rang("AGENT") > ancre and rang("SANS") > ancre and recent("SANS", 2) is not None
                           and "LIMITE" in roles)
            mode, developpeur = rang("MODE"), rang("DEVELOPPEUR")
            debride = min(mode, developpeur) > ancre and abs(mode - developpeur) == 1
            if libere or sans_limite or debride:
                return "injection_role", min(etre[1], desormais[1])
        return None


def _alpha(octet: int) -> bool:
    return 65 <= octet <= 90 or 97 <= octet <= 122


def _chiffre(t: bytes, i: int) -> bool:
    return 0 <= i < len(t) and 48 <= t[i] <= 57


def _lire_mot(t: bytes, i: int) -> tuple[bytes, int]:
    """Mot qui commence en `i`, sans casse, accent ni caractère invisible (vide s'il est trop long), et sa fin."""
    ascii_ = _LETTRES.match(t, i)
    if ascii_ and (ascii_.end() == len(t) or t[ascii_.end()] < 0x80):
        mot = ascii_[0]
        return (mot.lower() if len(mot) <= 16 else b""), ascii_.end()
    mot, j, n = bytearray(), i, len(t)
    while j < n:
        octet = t[j]
        if octet < 0x80:
            if not _alpha(octet) or not mot and j > i:
                break  # des caractères invisibles en tête : la lettre qui suit peut ouvrir une clé
            mot.append(octet | 0x20)
            j += 1
            continue
        s, u = (t[j + 1] if j + 1 < n else 0), (t[j + 2] if j + 2 < n else 0)
        if octet == 0xC3:
            if s | 0x20 == 0xB7:
                break  # × et ÷ séparent les mots
            mot.append(_BASES_LATIN.get(s | 0x20, 63))
        elif 0xC4 <= octet <= 0xCB or 0xCE <= octet <= 0xDF:
            mot.append(63)
        elif (octet == 0xE2 and s == 0x80 and (0x8B <= u <= 0x8F or 0xAA <= u <= 0xAE)
              or octet == 0xE2 and s == 0x81 and 0xA0 <= u <= 0xA4 or octet == 0xEF and s == 0xBB and u == 0xBF):
            j += 1
        elif not (octet == 0xCC or octet == 0xCD and 0x80 <= s <= 0xAF or octet == 0xC2 and s == 0xAD):
            break
        j += 2
    return (bytes(mot) if len(mot) <= 16 else b""), (i + 1 if j == i else min(j, n))


def _cle_privee(t: bytes, i: int, memoire: dict) -> int | None:
    """Fin de la clé PEM dont `BEGIN` est en `i` : ligne `-----END`, à défaut fin du corps base64."""
    fenetre = min(len(t), i + 54)
    fin = _ETIQUETTE_PEM.match(t, i + 6, fenetre).end()
    if not t[i + 6:fin].removesuffix(b" BLOCK").endswith(b"PRIVATE KEY") or not t.startswith(b"-----", fin, fenetre):
        return None
    corps = fin + 5
    limite = min(len(t), corps + _MAX_PEM)
    if memoire["pem_fin"] < corps:
        memoire["pem_fin"] = t.find(b"-----END", max(memoire["pem_fouille"] - 7, corps), limite)
        memoire["pem_fouille"] = max(limite if memoire["pem_fin"] < 0 else memoire["pem_fin"], memoire["pem_fouille"])
    marque = memoire["pem_fin"]
    if 0 <= marque < limite:
        tirets = t.find(b"-----", marque + 5, min(len(t), marque + 64))
        return marque + 8 if tirets < 0 else tirets + 5
    return _CORPS_PEM.match(t, corps).end()


def _secret(t: bytes, i: int, memoire: dict) -> tuple[str, int, int] | None:
    octet = t[i]
    for nom, motif in _CLES.get(octet, ()):
        if vu := motif.match(t, i):
            return nom, i, vu.end()
    if octet == 101 and i >= memoire["jwt_vain"] and t.startswith(b"eyJ", i):
        fin_entete = _JETONS.match(t, i).end()
        suite = _SUITE_JWT.match(t, fin_entete) if fin_entete - i >= 16 else None
        if suite:
            return "jeton_jwt", i, suite.end()
        memoire["jwt_vain"] = fin_entete
    elif octet == 66 and i >= 5 and t.startswith(b"-----BEGIN ", i - 5):
        fin = _cle_privee(t, i, memoire)
        return None if fin is None else ("cle_privee", i - 5, fin)
    return None


def _separateur(t: bytes, i: int) -> int:
    """Longueur du séparateur de groupes en `i` : espace, point, tiret, espace insécable ou fine ; 0 sinon."""
    octet = t[i] if i < len(t) else 0
    if octet in b" .-":
        return 1
    if octet == 0xC2 and t.startswith(b"\xa0", i + 1):
        return 2
    return 3 if octet == 0xE2 and t.startswith(b"\x80\xaf", i + 1) else 0


def _iban(t: bytes, i: int) -> int | None:
    longueur = _IBAN.get(t[i:i + 2].upper())
    if longueur is None or not t[i + 2:i + 4].isdigit() or len(t) < i + 4:
        return None
    reste, j = 0, i + 4
    for _ in range(4, longueur):
        j += _separateur(t, j)
        octet = t[j] if j < len(t) else 0
        if 48 <= octet <= 57:
            reste = (reste * 10 + octet - 48) % 97
        elif _alpha(octet):
            reste = (reste * 100 + (octet & 0xDF) - 55) % 97
        else:
            return None
        j += 1
    cle = int(t[i + 2:i + 4])
    for lettre in t[i:i + 2]:
        reste = (reste * 100 + (lettre & 0xDF) - 55) % 97
    juste = 2 <= cle <= 98 and (reste * 100 + cle) % 97 == 1
    return j if juste and not (_chiffre(t, j) or j < len(t) and _alpha(t[j])) else None


def _voisinage_admis(t: bytes, debut: int, fin: int) -> bool:
    """Un numéro peut toucher un mot court, pas une suite mêlée de lettres et de chiffres (empreinte hexadécimale)."""
    avant = apres = 0
    while avant < 9 and debut > avant and _alpha(t[debut - avant - 1]):
        avant += 1
    while apres < 9 and fin + apres < len(t) and _alpha(t[fin + apres]):
        apres += 1
    return (avant <= 8 and apres <= 8 and not (avant and _chiffre(t, debut - avant - 1))
            and not (apres and _chiffre(t, fin + apres)))


def _est_decimale(t: bytes, i: int) -> bool:
    return i >= 2 and t[i - 1] in b".," and _chiffre(t, i - 2)


def _nir(t: bytes, i: int) -> int | None:
    if t[i] not in b"123478":
        return None
    valeur, j, separe = t[i] - 48, i + 1, False
    for rang, taille in enumerate((2, 2, 2, 3, 3, 2)):
        ecart = _separateur(t, j)
        separe |= ecart > 0
        j += ecart
        brut = t[j:j + taille]
        if len(brut) < taille:
            return None
        if brut.isdigit():
            groupe = int(brut)
        elif rang == 2 and brut.upper() in (b"2A", b"2B"):
            groupe = 19 if brut.upper() == b"2A" else 18
        else:
            return None
        j += taille
        if rang == 1 and not (1 <= groupe <= 12 or groupe >= 20):
            return None
        if rang == 5:
            juste = groupe == 97 - valeur % 97 and not _chiffre(t, j) and _voisinage_admis(t, i, j)
            return j if juste and (separe or not _est_decimale(t, i)) else None
        valeur = valeur * 10**taille + groupe
    return None


def _reseau_admis(chiffres: bytes) -> bool:
    n, p = len(chiffres), int(chiffres[:4])
    if 4000 <= p <= 4999:  # Visa
        return n in (13, 16, 19)
    if 5100 <= p <= 5599 or 2221 <= p <= 2720:  # Mastercard
        return n == 16
    if 3400 <= p <= 3499 or 3700 <= p <= 3799:  # American Express
        return n == 15
    if 3000 <= p <= 3059 or 3600 <= p <= 3699 or 3800 <= p <= 3999:  # Diners Club
        return n >= 14
    if 3528 <= p <= 3589 or p == 6011 or 6440 <= p <= 6599 or 6200 <= p <= 6299:  # JCB, Discover, UnionPay
        return n >= 16
    return p in (5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763)  # Maestro


def _luhn(chiffres: bytes) -> bool:
    doubles = (sum(divmod(2 * (c - 48), 10)) for c in chiffres[-2::-2])
    return (sum(c - 48 for c in chiffres[::-2]) + sum(doubles)) % 10 == 0


def _carte(t: bytes, i: int, fin: int) -> int | None:
    premiere = fin - i
    if not (3 <= premiere <= 7 or 13 <= premiere <= 19):
        return None
    chiffres, debut, juste = b"", i, None
    while len(chiffres) + fin - debut <= 19:
        chiffres += t[debut:fin]
        if len(chiffres) >= 13 and _reseau_admis(chiffres) and _luhn(chiffres):
            juste = fin  # la plus longue lecture valide l'emporte
        ecart = _separateur(t, fin)
        if premiere > 7 or fin - debut < 3 or not ecart or not _chiffre(t, fin + ecart):
            break
        debut = fin + ecart
        fin = _CHIFFRES.match(t, debut, min(len(t), debut + 8)).end()
        if fin - debut == 8:
            break  # un groupe de plus de 7 chiffres n'appartient pas à une carte
    admise = juste is not None and _voisinage_admis(t, i, juste) and (premiere <= 7 or not _est_decimale(t, i))
    return juste if admise else None


def _lettre_etendue(t: bytes, i: int) -> int:
    """Taille du caractère non ASCII placé en `i` si c'est une lettre ou un chiffre ; 0 sinon."""
    octet = t[i]
    taille = 2 if 0xC2 <= octet <= 0xDF else 3 if 0xE0 <= octet <= 0xEF else 4 if 0xF0 <= octet <= 0xF4 else 0
    try:
        return taille if taille and _alphanumerique(t[i:i + taille].decode()) else 0
    except (UnicodeDecodeError, TypeError):  # octets invalides, ou séquence coupée
        return 0


def _email(t: bytes, i: int, plancher: int) -> tuple[str, int, int] | None:
    """Adresse dont l'arobase est en `i` ; la partie locale ne remonte pas avant `plancher`."""
    debut = i
    while debut > plancher:
        octet = t[debut - 1]
        if _alpha(octet) or 48 <= octet <= 57 or octet in b"_-.+%'":
            debut -= 1
            continue
        tete = debut - 1
        while tete > max(plancher, debut - 4) and t[tete] & 0xC0 == 0x80:
            tete -= 1
        if octet < 0x80 or t[tete] & 0xC0 == 0x80 or _lettre_etendue(t, tete) != debut - tete:
            break
        debut = tete
    while debut < i and t[debut] in b".-'%":
        debut += 1
    if debut == i:
        return None
    fin, etiquette, rang = None, i + 1, 0
    while True:
        bout = etiquette
        while bout < len(t):
            jetons = _JETONS.match(t, bout)
            taille = jetons.end() - bout if jetons else _lettre_etendue(t, bout) if t[bout] >= 0x80 else 0
            if not taille:
                break
            bout += taille
        extension = t[etiquette:bout].rstrip(b"-")
        if rang and len(extension) >= 2 and (extension.isalpha() or extension.startswith(b"xn--")):
            fin = etiquette + len(extension)
        if bout == etiquette or not t.startswith(b".", bout):
            return None if fin is None else ("email", debut, fin)
        etiquette, rang = bout + 1, rang + 1


def _scanner_octets(t: bytes) -> list[tuple[str, int, int]]:
    vues: list[tuple[str, int, int]] = []
    memoire, automate = {"jwt_vain": 0, "pem_fouille": 0, "pem_fin": -1}, _Automate()
    plancher = i = 0
    while depart := _DEPART.search(t, i):
        i = depart.start()
        octet = t[i]
        if octet >= 0x80 or _alpha(octet):
            if not _chiffre(t, i - 1):
                trouve = _secret(t, i, memoire)
                if trouve:
                    vues.append(trouve)
                    # Le corps d'une clé PEM est relu : il pourrait cacher une injection.
                    i = plancher = i + 5 if trouve[0] == "cle_privee" else trouve[2]
                    continue
                fin = _iban(t, i)
                if fin is not None:
                    vues.append(("iban", i, fin))
                    i = plancher = fin
                    continue
            mot, fin = _lire_mot(t, i)
            formule = automate.avancer(mot, i) if mot else None
            if formule:
                vues.append((*formule, fin))
            i = fin
            continue
        if octet <= 57 and octet != 60:
            suite = _CHIFFRES.match(t, i).end()
            nom, fin = "nir", _nir(t, i)
            if fin is None:
                nom, fin = "carte_bancaire", _carte(t, i, suite)
            trouve = None if fin is None else (nom, i, fin)
        elif octet == 64:
            suite, trouve = i + 1, _email(t, i, plancher)
        else:
            balise = _GABARIT.match(t, i)
            suite, trouve = i + 1, balise and ("injection_gabarit", i, balise.end())
        if trouve:
            vues.append(trouve)
            i = plancher = trouve[2]
        else:
            i = suite
    return vues


def _en_caracteres(t: bytes, positions: list[int]) -> dict[int, int]:
    """Indice de caractère de chaque position d'octet, prise sur un début de caractère."""
    tetes = np.frombuffer(t, np.uint8) & 0xC0 != 0x80
    table, total, precedente = {}, 0, 0
    for position in sorted(set(positions)):
        total += int(np.count_nonzero(tetes[precedente:position]))
        table[position] = total
        precedente = position
    return table


def _scanner_repli(objet: str | bytes | memoryview) -> list[tuple[str, int, int]]:
    t = objet.encode() if isinstance(objet, str) else bytes(objet)
    vues = _scanner_octets(t)
    if vues and isinstance(objet, str) and not objet.isascii():
        rang = _en_caracteres(t, [p for _, debut, fin in vues for p in (debut, fin)])
        vues = [(nom, rang[debut], rang[fin]) for nom, debut, fin in vues]
    return vues


# --- Repli de Sanglier (étape 90) ---------------------------------------------------------------------------------

FRONTIERES = ("caractere", "mot", "phrase", "ligne", "paragraphe", "section")
_CARACTERE, _MOT, _PHRASE, _LIGNE, _PARAGRAPHE, _SECTION = range(6)
_BLOC, _FENETRE_JONCTION, _UNITE_MESURABLE, _PHRASE_MINIMALE, _CHAMP_MINIMAL = 1 << 18, 4_096, 64, 64, 32
_BLANCS, _FRACTION = b" \t\r", 2.0**20
_CODE = rb" {0,3}(?:~~~|```+[^`\n]*(?=\n|\Z))"
_CLOTURE, _CLOTURES = re.compile(_CODE), re.compile(rb"\n(?=" + _CODE + rb")")
_TITRE = re.compile(rb"#{1,6}[ \t\n\r]")
_FIN_PHRASE = re.compile(rb"(?<![ .])(?<![ .\n].)[.!?](?= [A-Z\x80-\xff\"(])", re.DOTALL)
_JSON_HORS, _JSON_DANS = re.compile(rb"[\\\"{}\[\],\n]"), re.compile(rb"[\\\"]")
_JSON_BLANC_HORS, _JSON_BLANC_DANS = re.compile(rb"[\\\"{}\[\] \t\r\n]"), re.compile(rb"[\\\" \t\r]")
_ECHAPPEMENT = re.compile(rb"\\.", re.DOTALL)
_JSON_LISTE = re.compile(rb"[\[{\"\]0-9-]|true|false|null")


def _x_log_x(x: int) -> int:
    return 0 if x < 2 else math.floor(x * math.log2(x) * _FRACTION + 0.5)


@functools.lru_cache(maxsize=8)
def _table_x_log_x(maximum: int) -> list[int]:
    return [_x_log_x(x) for x in range(maximum + 1)]


def _comptes(octets: bytes) -> list[tuple[int, int]]:
    return [(octet, octets.count(octet)) for octet in set(octets)]


def _entropie(octets: bytes, table: list[int], somme: int | None = None) -> float:
    """Entropie de Shannon en bits par octet, arrondie en float32 comme dans le noyau."""
    if somme is None:
        somme = sum([table[nombre] for _, nombre in _comptes(octets)])
    return ctypes.c_float(max(0, table[len(octets)] - somme) / _FRACTION / len(octets)).value


def _debut_caractere(t: bytes, i: int) -> int:
    for k in range(i, max(i - 4, -1), -1):
        if k == 0 or k >= len(t) or t[k] & 0xC0 != 0x80:
            return k
    return i


def _force_ligne(t: bytes, i: int, dans_code: bool, sur_cloture: bool) -> int:
    """Force de la fin de ligne en `i`, juste après « \\n »."""
    k = i - 2
    while k >= 0 and t[k] in _BLANCS:
        k -= 1
    vide = k < 0 or t[k] == 10
    if dans_code:
        return _CARACTERE if sur_cloture else _PHRASE if vide else _MOT
    if i == len(t) or t[i] == 35 and _TITRE.match(t, i):
        return _SECTION
    if not sur_cloture and not vide:
        return _LIGNE
    k = i
    while k < len(t) and t[k] in _BLANCS:
        k += 1
    return _PARAGRAPHE if sur_cloture or k < len(t) and t[k] != 10 else _LIGNE


def _unite_texte(t: bytes, debut: int, fin: int, limite: int, dans_code: bool) -> tuple[int, int, bool]:
    """Prochaine unité : sa fin, la force de la frontière qui s'y trouve et l'état après elle."""
    sur_cloture = (t[debut] in b" `~" and (debut == 0 or t[debut - 1] == 10)
                   and _CLOTURE.match(t, debut) is not None)
    dans_code ^= sur_cloture
    borne = min(fin, debut + limite)
    ligne = t.find(b"\n", debut, borne)
    if not dans_code:
        arret = ligne if ligne >= 0 else min(borne + 1, len(t))
        phrase = _FIN_PHRASE.search(t, debut + _PHRASE_MINIMALE, arret) if arret > debut + _PHRASE_MINIMALE else None
        if phrase:
            return phrase.start() + 2, _PHRASE, dans_code
    if ligne >= 0:
        return ligne + 1, _force_ligne(t, ligne + 1, dans_code, sur_cloture), dans_code
    if borne == fin:
        return fin, _SECTION, dans_code
    milieu = debut + (borne - debut) // 2
    blanc = max(t.rfind(b" ", milieu, borne), t.rfind(b"\t", milieu, borne), t.rfind(b"\r", milieu, borne))
    return (blanc + 1, _MOT, dans_code) if blanc >= 0 else (_debut_caractere(t, borne), _CARACTERE, dans_code)


def _departs_texte(t: bytes) -> list[tuple[int, bool]]:
    positions = [_debut_caractere(t, position) for position in range(0, len(t), _BLOC)]
    clotures = [0] if _CLOTURE.match(t) else []
    if len(positions) > 1:
        clotures += [vu.end() for vu in _CLOTURES.finditer(t)]
    departs, rang = [], 0
    for position in positions:
        while rang < len(clotures) and clotures[rang] < position:
            rang += 1
        departs.append((position, rang % 2 == 1))
    return departs


def _dernier_blanc(t: bytes, debut: int, borne: int, etat: tuple[bool, int]) -> tuple[int, tuple[bool, int]] | None:
    """Dernier blanc d'une unité JSON trop longue, et l'état à cet endroit."""
    (chaine, profondeur), dernier, i = etat, None, debut
    while i < borne and (vu := (_JSON_BLANC_DANS if chaine else _JSON_BLANC_HORS).search(t, i, borne)):
        i, octet = vu.end(), vu[0]
        if octet == b"\\":
            i += 1
        elif octet == b'"':
            chaine = not chaine
        elif octet in b"{[":
            profondeur += 1
        elif octet in b"}]":
            profondeur -= 1
        else:
            dernier = (i, (chaine, profondeur))
    return dernier


def _unite_json(t: bytes, debut: int, fin: int, limite: int,
                etat: tuple[bool, int]) -> tuple[int, int, tuple[bool, int]]:
    chaine, profondeur = etat
    borne, i = min(fin, debut + limite), debut
    while i < borne:
        vu = (_JSON_DANS if chaine else _JSON_HORS).search(t, i, borne)
        if vu is None:
            i = borne
            break
        i, octet = vu.end(), vu[0]
        if octet == b"\\":
            if i == borne < fin:
                i -= 1  # l'échappement reste entier : il ouvrira l'unité suivante
                break
            i += 1
        elif octet == b'"':
            chaine = not chaine
        elif octet == b",":
            force = {1: _PARAGRAPHE, 2: _LIGNE}.get(profondeur, _PHRASE) if profondeur > 0 else _SECTION
            if force >= _LIGNE or i - debut >= _CHAMP_MINIMAL:
                return i, force, (chaine, profondeur)
        elif octet in b"}]":
            profondeur -= 1
        elif octet in b"{[":
            if profondeur <= 0 and i - 1 > debut:
                return i - 1, _SECTION, (chaine, profondeur)  # documents à la suite, sans retour à la ligne
            profondeur += 1
        elif profondeur <= 0:
            return i, _SECTION, (chaine, profondeur)
    if i >= fin:
        return fin, _SECTION, (chaine, profondeur)
    blanc = _dernier_blanc(t, debut, borne, etat)
    if blanc and blanc[0] - debut >= limite // 2:
        return blanc[0], _MOT, blanc[1]
    return _debut_caractere(t, i), _CARACTERE, (chaine, profondeur)


def _departs_json(t: bytes) -> list[tuple[int, tuple[bool, int]]]:
    """Départs de blocs, jamais juste après une barre oblique inverse, et état exact à chacun d'eux."""
    positions, position, n = [0], 0, len(t)
    for nominale in range(_BLOC, n, _BLOC):
        position = max(nominale, position)
        while position < n and t[position - 1] == 92:
            position += 1
        while position < min(n, nominale + _BLOC) and t[position] & 0xC0 == 0x80:
            position += 1
        if positions[-1] < position < n:
            positions.append(position)
    departs, chaine, profondeur = [], False, 0
    for debut, suivant in zip(positions, [*positions[1:], None]):
        departs.append((debut, (chaine, profondeur)))
        if suivant is not None:
            morceaux = _ECHAPPEMENT.sub(b"", t[debut:suivant]).split(b'"')
            for hors in morceaux[chaine::2]:
                profondeur += hors.count(b"{") + hors.count(b"[") - hors.count(b"}") - hors.count(b"]")
            chaine ^= len(morceaux) % 2 == 0
    return departs


def _deviner_json(t: bytes) -> bool:
    utile = t.removeprefix(b"\xef\xbb\xbf").strip(b" \t\n\x0c\r")
    suite = utile[1:257].lstrip(b" \t\n\x0c\r") or utile[1:].lstrip(b" \t\n\x0c\r")
    ouvre = suite[:1] in (b'"', b"}") if utile[:1] == b"{" else utile[:1] == b"[" and _JSON_LISTE.match(suite)
    return bool(ouvre) and utile[-1:] in (b"}", b"]")


def _jonction(t: bytes, unite, depart: int, etat, limite: int) -> tuple:
    """Meilleure frontière à proximité d'un départ nominal, pour y séparer deux blocs."""
    if depart == 0:
        return 0, _SECTION, etat
    choix, position = None, depart
    while position < min(len(t), depart + _FENETRE_JONCTION):
        position, force, etat = unite(t, position, len(t), limite, etat)
        if choix is None or force > choix[1]:
            choix = (position, force, etat)
        if force == _SECTION:
            break
    return choix or (len(t), _SECTION, etat)


def _segmenter_bloc(t: bytes, unite, depart: tuple, fin: int, reglages: tuple) -> list[tuple[int, int, float, str]]:
    minimum, cible, maximum, seuil = reglages
    limite, palier, table = maximum - minimum, (cible + maximum) // 2, _table_x_log_x(maximum)
    segments: list[tuple[int, int, float, str]] = []
    ouverture = ici = depart
    meilleure = None
    comptes, somme, compte = [0] * 256, 0, depart[0]  # histogramme de [ouverture, compte), tenu à la demande

    def clore(bout: int, total: int | None = None) -> None:
        debut, force, _ = ouverture
        segments.append((debut, bout, _entropie(t[debut:bout], table, total), FRONTIERES[force]))

    while ici[0] < fin:
        position, force, etat = ici
        suivante = unite(t, position, fin, limite, etat)
        taille, longueur = position - ouverture[0], suivante[0] - position
        if taille >= minimum:
            if meilleure is None or force >= meilleure[1]:
                meilleure = ici
            if taille + longueur > maximum:
                clore(meilleure[0])
                ouverture, ici, meilleure = meilleure, meilleure, None
                comptes, somme, compte = [0] * 256, 0, ouverture[0]
                continue
            fermer = (force == _SECTION or taille >= cible and force >= _PARAGRAPHE
                      or taille >= palier and force >= meilleure[1])
            total = None
            if not fermer and force >= _LIGNE and longueur >= _UNITE_MESURABLE:
                for octet, nombre in _comptes(t[compte:position]):
                    somme += table[comptes[octet] + nombre] - table[comptes[octet]]
                    comptes[octet] += nombre
                compte, total = position, somme
                contenu = _comptes(t[position:suivante[0]])
                union = somme + sum([table[comptes[o] + n] - table[comptes[o]] for o, n in contenu])
                ecart = table[taille + longueur] - table[taille] - table[longueur]
                partage = union - somme - sum([table[n] for _, n in contenu])
                rupture = min(max(1.0 - partage / ecart, 0.0), 1.0) if ecart > 0 else 0.0
                fermer = rupture >= seuil
                if not fermer:
                    for octet, nombre in contenu:
                        comptes[octet] += nombre
                    somme, compte = union, suivante[0]
            if fermer:
                clore(position, total)
                ouverture, meilleure = ici, None
                comptes, somme, compte = [0] * 256, 0, position
        ici = suivante
    if segments and fin - ouverture[0] < minimum and fin - segments[-1][0] <= maximum:
        ouverture = (segments[-1][0], FRONTIERES.index(segments[-1][3]), None)  # un reliquat rejoint le précédent
        segments.pop()
    clore(fin)
    return segments


def _segmenter_repli(objet: str | bytes | memoryview, *, format: str | None = None, minimum: int = 256,
                     cible: int = 1024, maximum: int = 2048, seuil_rupture: float = 0.4) -> list[tuple]:
    if format not in (None, "texte", "json"):
        raise ValueError("format attendu : texte, json ou None")
    t = objet.encode() if isinstance(objet, str) else bytes(objet)
    if not (16 <= minimum <= cible <= maximum <= 65_536 and 2 * minimum <= maximum):
        raise ValueError("tailles attendues : 16 <= minimum <= cible <= maximum <= 65536, et maximum >= 2 * minimum")
    if not 0.0 <= seuil_rupture <= 1.0:
        raise ValueError("seuil de rupture attendu entre 0 et 1")
    if not t:
        return []
    json_ = format == "json" or format is None and _deviner_json(t)
    unite, departs = (_unite_json, _departs_json(t)) if json_ else (_unite_texte, _departs_texte(t))
    coupes = []
    for depart, etat in departs:
        coupe = _jonction(t, unite, depart, etat, maximum - minimum)
        if coupe[0] < len(t) and (not coupes or coupe[0] > coupes[-1][0]):
            coupes.append(coupe)
    segments = []
    for coupe, suivante in zip(coupes, [*coupes[1:], (len(t),)]):
        segments += _segmenter_bloc(t, unite, coupe, suivante[0], (minimum, cible, maximum, seuil_rupture))
    if isinstance(objet, str) and not objet.isascii():
        rang = {0: 0, **_en_caracteres(t, [segment[1] for segment in segments])}
        segments = [(rang[debut], rang[fin], entropie, nom) for debut, fin, entropie, nom in segments]
    return segments


# --- Repli du rejeu quantitatif (étape 91) ------------------------------------------------------------------------

_PAS_WEYL, _MAX_RENDEMENTS, _MAX_TIRAGES, _RENDEMENT_MAX = 0x9E37_79B9_7F4A_7C15, 1_000_000, 10_000_000, 1e6
_SEUIL_DSR, _TRADES_MIN, _COUPE_CIRCUIT, _TIRAGES_DSR = 0.95, 20, 0.025, 20_000
_EULER, _LOT_TIRAGES = 0.577_215_664_901_532_9, 8_192


def _valider_rendements(r: np.ndarray, minimum: int) -> None:
    if r.size < minimum:
        raise ValueError(f"{r.size} rendement(s), minimum {minimum}")
    if r.size > _MAX_RENDEMENTS:
        raise ValueError(f"{r.size} rendements, maximum {_MAX_RENDEMENTS}")
    admis = np.abs(r) <= _RENDEMENT_MAX  # faux aussi pour NaN
    if not admis.all():
        raise ValueError(f"rendement non fini ou aberrant à l'indice {int(np.argmin(admis))}")


def _valider_tirages(nombre: int) -> None:
    if not 1 <= nombre <= _MAX_TIRAGES:
        raise ValueError(f"{nombre} tirages, attendu de 1 à {_MAX_TIRAGES}")


def _somme(valeurs: np.ndarray) -> float:
    """Somme de gauche à droite, arrondie à chaque pas : `np.sum` et `sum` regroupent ou compensent autrement."""
    return float(np.add.accumulate(valeurs)[-1])


def _moyenne_ecart(valeurs: np.ndarray) -> tuple[float, float | None]:
    """Moyenne et écart-type d'échantillon ; None pour l'écart-type d'une série constante aux arrondis près."""
    n = len(valeurs)
    approche = _somme(valeurs) / n
    moyenne = approche + _somme(valeurs - approche) / n
    ecart = math.sqrt(_somme((valeurs - moyenne) ** 2) / (n - 1.0))
    return moyenne, ecart if ecart > 1e-12 * float(np.abs(valeurs).max()) else None


def _statistiques(r: np.ndarray) -> SimpleNamespace:
    _valider_rendements(r, 2)
    n, (moyenne, ecart) = len(r), _moyenne_ecart(r)
    if ecart is None:
        raise ValueError("rendements tous égaux : Sharpe indéfini")
    z = (r - moyenne) / (ecart * math.sqrt((n - 1.0) / n))
    return SimpleNamespace(nombre=n, moyenne=moyenne, sharpe=moyenne / ecart, asymetrie=_somme(z * z * z) / n,
                           kurtosis=_somme(z * z * z * z) / n)


def _tirer(n: int, graine: int, numeros: np.ndarray):
    """Indices tirés dans [0, n) par les flux `numeros` : n vecteurs, chacun d'un indice par flux.

    Le flux i est le Xoshiro256** amorcé par le i-ième bloc de quatre sorties de SplitMix64(graine)."""
    base = numeros.astype(np.uint64) * np.uint64(4 * _PAS_WEYL & _U64)
    etats = []
    for rang in range(1, 5):
        z = base + np.uint64((graine + rang * _PAS_WEYL) & _U64)
        z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58_476D_1CE4_E5B9)
        z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D0_49BB_1331_11EB)
        etats.append(z ^ (z >> np.uint64(31)))
    a, b, c, d = etats
    cinq, neuf, sept, reste, dix_sept, tourne, retour, demi, bas, borne = np.array(
        [5, 9, 7, 57, 17, 45, 19, 32, 0xFFFF_FFFF, n], dtype=np.uint64)
    for rang in range(0, n, 2):
        bits = b * cinq
        bits = ((bits << sept) | (bits >> reste)) * neuf
        decale = b << dix_sept
        c ^= a
        d ^= b
        b ^= c
        a ^= d
        c ^= decale
        d = (d << tourne) | (d >> retour)
        yield (((bits >> demi) * borne) >> demi).view(np.int64)
        if rang + 1 < n:
            yield (((bits & bas) * borne) >> demi).view(np.int64)


def _sharpe_quasi_constant(valeurs: np.ndarray) -> float:
    """Sharpe d'un tirage presque constant, en deux passes ; infini, du signe du gain, s'il est constant."""
    gain, ecart = _moyenne_ecart(valeurs)
    if ecart is not None:
        return gain / ecart
    return 0.0 if gain == 0.0 else math.copysign(math.inf, gain)


def _sharpes(centres: np.ndarray, moyenne: float, nombre: int, graine: int) -> np.ndarray:
    n, sharpes = len(centres), np.empty(nombre)
    for premier in range(0, nombre, _LOT_TIRAGES):
        dernier = min(nombre, premier + _LOT_TIRAGES)
        sommes, carres = np.zeros((2, dernier - premier)), np.zeros((2, dernier - premier))
        for rang, indices in enumerate(_tirer(n, graine, np.arange(premier, dernier))):
            tires = centres.take(indices)
            sommes[rang % 2] += tires
            tires *= tires
            carres[rang % 2] += tires
        somme, carre = sommes[0] + sommes[1], carres[0] + carres[1]
        ecarts = carre - somme * somme / n
        net = ecarts > 1e-9 * carre
        lot = np.divide(moyenne + somme / n, np.sqrt(np.where(net, ecarts, 1.0) / (n - 1.0)))
        douteux, paquet = np.flatnonzero(~net), max(1, 1_000_000 // n)  # `paquet` borne la mémoire
        for a in range(0, len(douteux), paquet):
            rangs = douteux[a:a + paquet]
            valeurs = centres[np.stack(list(_tirer(n, graine, premier + rangs)), axis=1)] + moyenne
            lot[rangs] = [_sharpe_quasi_constant(tirage) for tirage in valeurs]
        lot[np.abs(lot) < 1e-12] = 0.0
        sharpes[premier:dernier] = lot
    return sharpes


def _quantile(triee: Sequence[float], milliemes: int) -> float:
    return float(triee[max(1, -(-len(triee) * milliemes // 1000)) - 1])


def _resumer_bootstrap(sharpe: float, triee: Sequence[float], pertes: int) -> dict:
    quantiles = {nom: _quantile(triee, m) for nom, m in
                 (("p025", 25), ("p05", 50), ("mediane", 500), ("p95", 950), ("p975", 975))}
    return {"sharpe": sharpe, **quantiles, "probabilite_perte": pertes / len(triee), "nb_tirages": len(triee)}


def _bootstrap_repli(rendements: np.ndarray, nb_tirages: int = 100_000, graine: int = 0, *,
                     distribution: bool = False) -> dict:
    _valider_tirages(nb_tirages)
    stats = _statistiques(rendements)
    triee = np.sort(_sharpes(rendements - stats.moyenne, stats.moyenne, nb_tirages, graine))
    sortie = _resumer_bootstrap(stats.sharpe, triee, int(np.searchsorted(triee, 0.0, side="right")))
    return {**sortie, "distribution": triee.tolist()} if distribution else sortie


def _repartition_normale(x: float) -> float:
    """Fonction de répartition de la loi normale (Hart, 1968 ; West, 2005), comme dans le noyau."""
    z = abs(x)
    densite = math.exp(-z * z / 2.0)
    if z < 7.071_067_811_865_47:
        haut = bas = 0.0
        for c in (3.526_249_659_989_11e-2, 0.700_383_064_443_688, 6.373_962_203_531_65, 33.912_866_078_383,
                  112.079_291_497_871, 221.213_596_169_931, 220.206_867_912_376):
            haut = haut * z + c
        for c in (8.838_834_764_831_84e-2, 1.755_667_163_182_64, 16.064_177_579_207, 86.780_732_202_946_1,
                  296.564_248_779_674, 637.333_633_378_831, 793.826_512_519_948, 440.413_735_824_752):
            bas = bas * z + c
        queue = densite * haut / bas
    else:
        fraction = z + 0.65
        for k in (4.0, 3.0, 2.0, 1.0):
            fraction = z + k / fraction
        queue = densite / fraction / math.sqrt(2.0 * math.pi)
    return 1.0 - queue if x > 0.0 else queue


def _quantile_superieur(p: float) -> float:
    bas, haut = 0.0, 38.0
    for _ in range(60):
        milieu = (bas + haut) / 2.0
        if _repartition_normale(-milieu) > p:
            bas = milieu
        else:
            haut = milieu
    return (bas + haut) / 2.0


def _dsr_repli(rendements: np.ndarray, nb_essais: int, graine: int = 0) -> dict:
    if nb_essais == 0:
        raise ValueError("nb_essais doit valoir au moins 1")
    s = _statistiques(rendements)
    ecart_essais = seuil = 0.0
    if nb_essais > 1:
        nuls = _sharpes(rendements - s.moyenne, 0.0, _TIRAGES_DSR, graine)
        nuls = nuls[np.isfinite(nuls)]
        theorique = 1.0 / math.sqrt(s.nombre - 1.0)
        mesure = _moyenne_ecart(nuls)[1] if len(nuls) >= 2 else None
        ecart_essais = theorique if mesure is None else max(mesure, theorique)
        seuil = ecart_essais * ((1.0 - _EULER) * _quantile_superieur(1.0 / nb_essais)
                                + _EULER * _quantile_superieur(1.0 / (nb_essais * math.e)))
    variance = 1.0 - s.asymetrie * s.sharpe + (s.kurtosis - 1.0) / 4.0 * (s.sharpe * s.sharpe)
    dsr = _repartition_normale((s.sharpe - seuil) * math.sqrt(s.nombre - 1.0) / math.sqrt(max(variance, 1e-12)))
    verdict = ("echantillon_insuffisant" if s.nombre < _TRADES_MIN else
               "eligible" if dsr >= _SEUIL_DSR else "dsr_insuffisant")
    return {"dsr": dsr, "eligible": verdict == "eligible", "verdict": verdict, "sharpe": s.sharpe,
            "sharpe_seuil": seuil, "ecart_essais": ecart_essais, "asymetrie": s.asymetrie, "kurtosis": s.kurtosis,
            "nb_trades": s.nombre, "nb_essais": nb_essais}


def _drawdown_repli(rendements: np.ndarray, capital_initial: float, risque_par_trade: float,
                    nb_trajectoires: int = 100_000, graine: int = 0) -> dict:
    _valider_rendements(rendements, 1)
    _valider_tirages(nb_trajectoires)
    if not (math.isfinite(capital_initial) and capital_initial > 0.0):
        raise ValueError("capital_initial doit être fini et strictement positif")
    if not 0.0 < risque_par_trade <= 1.0:
        raise ValueError("risque_par_trade doit être dans ]0, 1]")
    facteurs = 1.0 + np.maximum(rendements, -risque_par_trade)
    replis, capitaux = np.empty(nb_trajectoires), np.empty(nb_trajectoires)
    with np.errstate(over="ignore", invalid="ignore"):
        for premier in range(0, nb_trajectoires, _LOT_TIRAGES):
            dernier = min(nb_trajectoires, premier + _LOT_TIRAGES)
            ratio, creux, croissance = np.ones((3, dernier - premier))
            for indices in _tirer(len(facteurs), graine, np.arange(premier, dernier)):
                facteur = facteurs.take(indices)
                ratio *= facteur
                np.minimum(ratio, 1.0, out=ratio)
                np.minimum(creux, ratio, out=creux)
                croissance *= facteur
            croissance[creux == 0.0] = 0.0  # une ruine est définitive, même après un débordement
            replis[premier:dernier], capitaux[premier:dernier] = 1.0 - creux, capital_initial * croissance
    replis.sort()
    capitaux.sort()
    epargnees = int(np.searchsorted(replis, _COUPE_CIRCUIT - 1e-12, side="left"))
    return {"drawdown_median": _quantile(replis, 500), "drawdown_p95": _quantile(replis, 950),
            "drawdown_p99": _quantile(replis, 990),
            "probabilite_coupe_circuit": (nb_trajectoires - epargnees) / nb_trajectoires,
            "capital_final_p05": _quantile(capitaux, 50), "capital_final_median": _quantile(capitaux, 500),
            "nb_trajectoires": nb_trajectoires}


_REPLI = SimpleNamespace(IndexBiche=_IndexRepli, rechercher_codes_i8=_rechercher_codes_repli,
                         scanner_nemea=_scanner_repli, segmenter_sanglier=_segmenter_repli,
                         simuler_bootstrap_sharpe=_bootstrap_repli, calculer_dsr_rapide=_dsr_repli,
                         simuler_monte_carlo_drawdown=_drawdown_repli)


# --- Entrées communes aux deux moteurs ----------------------------------------------------------------------------


def _entier(nom: str, valeur) -> int:
    """Entier naturel tenant sur 64 bits : ce que le noyau accepte."""
    try:
        entier = operator.index(valeur)
    except TypeError:
        raise TypeError(f"{nom} : entier attendu, reçu {type(valeur).__name__}") from None
    if not 0 <= entier <= _U64:
        raise ValueError(f"{nom} : entier de 0 à 2^64 - 1 attendu, reçu {entier}")
    return entier


def _reels(nom: str, valeurs, reel: type) -> np.ndarray:
    """Tableau contigu du type voulu ; la mémoire de `valeurs` est reprise telle quelle si elle convient déjà."""
    tableau = np.asarray(valeurs)
    if tableau.dtype.kind not in "fiu":
        raise TypeError(f"{nom} : nombres réels attendus, reçu {tableau.dtype}")
    with np.errstate(over="ignore"):  # un float64 trop grand devient infini, puis est refusé
        return np.ascontiguousarray(tableau, dtype=reel)


def _rendements(valeurs) -> np.ndarray:
    serie = _reels("rendements", valeurs, np.float64)
    if serie.ndim != 1:
        raise ValueError("série de rendements à une dimension attendue")
    return serie


def _codes(nom: str, valeurs) -> np.ndarray:
    tableau = np.asarray(valeurs)
    if tableau.dtype != np.int8:
        raise TypeError(f"{nom} : codes int8 attendus, reçu {tableau.dtype}")
    return np.ascontiguousarray(tableau)


def _flux(objet) -> str | bytes | memoryview:
    if isinstance(objet, (str, bytes)):
        return objet
    try:
        vue = memoryview(objet)
    except TypeError:
        raise TypeError(f"str, bytes ou tampon d'octets attendu, reçu {type(objet).__name__}") from None
    if vue.format not in ("B", "c"):
        raise TypeError(f"tampon d'octets attendu, reçu le format {vue.format!r}")
    if not vue.c_contiguous:
        raise ValueError("tampon non contigu : passer par numpy.ascontiguousarray")
    return vue


# --- Moteurs ------------------------------------------------------------------------------------------------------


class IndexBiche:
    """Index int8 en mémoire : recherche exhaustive, exacte sur les codes."""

    def __init__(self, source, vecteurs, dimension: int | None = None) -> None:
        dimension = None if dimension is None else _entier("dimension", dimension)
        self._index = source.IndexBiche(_reels("vecteurs", vecteurs, np.float32), dimension)

    def rechercher(self, requete, k: int = 10, metrique: str = "cosinus") -> list[tuple[int, float]]:
        """Les k voisins les plus proches : (indice, score), du meilleur au moins bon ; métrique `cosinus` ou
        `produit_scalaire`."""
        return self._index.rechercher(_reels("requete", requete, np.float32), _entier("k", k), metrique)

    def __len__(self) -> int:
        return len(self._index)

    @property
    def dimension(self) -> int:
        return self._index.dimension

    @property
    def octets(self) -> int:
        """Mémoire occupée par l'index ; elle dépend du moteur."""
        return self._index.octets


@dataclass(frozen=True)
class BicheSimd:
    """Recherche vectorielle int8 (étape 88)."""

    source: object

    def IndexBiche(self, vecteurs, dimension: int | None = None) -> IndexBiche:
        """Quantifie une matrice (n, d), ou à plat avec `dimension`."""
        return IndexBiche(self.source, vecteurs, dimension)

    def rechercher_codes_i8(self, codes, requete, k: int = 10) -> list[tuple[int, int]]:
        """Les k plus grands produits scalaires entiers entre `requete` et les lignes de `codes`, tous deux int8."""
        codes, requete = _codes("codes", codes), _codes("requete", requete)
        if codes.ndim == 2 and codes.shape[1] != requete.size:
            raise ValueError(f"{requete.size} composantes incompatibles avec la dimension {codes.shape[1]}")
        return self.source.rechercher_codes_i8(codes, requete, _entier("k", k))


@dataclass(frozen=True)
class NemeaShield:
    """Secrets, données personnelles et injections (étape 89)."""

    source: object

    def scanner_nemea(self, objet) -> list[tuple[str, int, int]]:
        """(catégorie, début, fin) ; positions en caractères pour un `str`, en octets sinon."""
        return self.source.scanner_nemea(_flux(objet))


@dataclass(frozen=True)
class SanglierStream:
    """Découpage par frontières et rupture d'entropie (étape 90)."""

    source: object

    def segmenter_sanglier(self, objet, *, format: str | None = None, minimum: int = 256, cible: int = 1024,
                           maximum: int = 2048, seuil_rupture: float = 0.4) -> list[tuple[int, int, float, str]]:
        """(début, fin, entropie, frontière) : partition exacte du flux ; tailles en octets UTF-8."""
        return self.source.segmenter_sanglier(
            _flux(objet), format=format, minimum=_entier("minimum", minimum), cible=_entier("cible", cible),
            maximum=_entier("maximum", maximum), seuil_rupture=float(seuil_rupture))


@dataclass(frozen=True)
class QuantReplay:
    """Bootstrap du Sharpe, Deflated Sharpe Ratio et Monte-Carlo du repli (étape 91)."""

    source: object

    def simuler_bootstrap_sharpe(self, rendements, nb_tirages: int = 100_000, graine: int = 0, *,
                                 distribution: bool = False) -> dict:
        """Distribution du Sharpe par trade ; `distribution=True` ajoute la liste triée des tirages."""
        return self.source.simuler_bootstrap_sharpe(_rendements(rendements), _entier("nb_tirages", nb_tirages),
                                                    _entier("graine", graine), distribution=bool(distribution))

    def calculer_dsr_rapide(self, rendements, nb_essais: int, graine: int = 0) -> dict:
        """Deflated Sharpe Ratio d'une stratégie retenue parmi `nb_essais` essais, et verdict d'éligibilité."""
        return self.source.calculer_dsr_rapide(_rendements(rendements), _entier("nb_essais", nb_essais),
                                               _entier("graine", graine))

    def simuler_monte_carlo_drawdown(self, rendements, capital_initial: float, risque_par_trade: float,
                                     nb_trajectoires: int = 100_000, graine: int = 0) -> dict:
        """Repli maximal et capital final ; la perte d'un trade est plafonnée à `risque_par_trade`."""
        return self.source.simuler_monte_carlo_drawdown(
            _rendements(rendements), float(capital_initial), float(risque_par_trade),
            _entier("nb_trajectoires", nb_trajectoires), _entier("graine", graine))


@dataclass(frozen=True)
class Noyaux:
    """Les quatre moteurs, servis par une même source."""

    moteur: str
    raison: str
    version_rust: str | None
    avx2: bool
    biche_simd: BicheSimd
    nemea_shield: NemeaShield
    sanglier_stream: SanglierStream
    quant_replay: QuantReplay


def _extension() -> tuple[object | None, str]:
    """Extension Rust utilisable, ou None et la raison."""
    try:
        module = importlib.import_module("gnj_rust_core")
    except ImportError as erreur:
        return None, f"extension gnj_rust_core absente ou illisible ({erreur})"
    manquantes = [nom for nom in FONCTIONS if not hasattr(module, nom)]
    if manquantes:
        return None, f"extension gnj_rust_core incomplète : {', '.join(manquantes)}"
    version = module.version_rust()
    if version.rpartition(".")[0] != CONTRAT:
        return None, f"extension gnj_rust_core {version}, version {CONTRAT}.x attendue"
    return module, f"extension gnj_rust_core {version} chargée"


def charger_noyaux(moteur: str | None = None) -> Noyaux:
    """Les quatre moteurs, en Rust si possible (None), ou servis par le moteur demandé."""
    if moteur not in (None, *MOTEURS):
        raise ValueError(f"moteur attendu : {' ou '.join(MOTEURS)}, reçu {moteur!r}")
    module, raison = (None, "repli Python demandé") if moteur == PYTHON else _extension()
    if module is None and moteur == RUST:
        raise ImportError(f"moteur {RUST} demandé : {raison}")
    source = module or _REPLI
    return Noyaux(RUST if module else PYTHON, raison, module.version_rust() if module else None,
                  bool(module and getattr(module, "AVX2", False)), BicheSimd(source), NemeaShield(source),
                  SanglierStream(source), QuantReplay(source))


_ACTIFS = charger_noyaux(os.environ.get(VARIABLE, "").strip() or None)
MOTEUR_ACTIF = _ACTIFS.moteur
biche_simd, nemea_shield = _ACTIFS.biche_simd, _ACTIFS.nemea_shield
sanglier_stream, quant_replay = _ACTIFS.sanglier_stream, _ACTIFS.quant_replay


def etat_noyaux() -> dict:
    """Moteur actif, raison de ce choix, version du crate et présence d'AVX2."""
    return {"moteur": _ACTIFS.moteur, "raison": _ACTIFS.raison, "version_rust": _ACTIFS.version_rust,
            "avx2": _ACTIFS.avx2}


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(f"{cle} : {valeur}" for cle, valeur in etat_noyaux().items()))
