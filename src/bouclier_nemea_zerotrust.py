"""Bouclier de Némée (v1.51, étape 62) — Travail I des 12 Travaux d'Hercule : coffre-fort de secrets chiffré
et authentifié, jetons de capacité signés HMAC-SHA256 et prouvés par Z3, sentinelle d'exfiltration, journal
d'audit chaîné SHA-256 et certificats signés.

Les étapes 52 à 61 certifient des réponses et des actions ; aucune ne garde un secret ni ne borne ce qu'un
appelant a le droit de demander. Le noyau de l'étape 61 le dit lui-même : son scellé SHA-256 prouve qu'un
certificat n'a pas changé, pas qui l'a émis. Ce module pose les trois pièces qui manquaient, sous une même
clé : rien n'est tenu pour acquis, ni l'appelant, ni le jeton qu'il présente, ni la sortie qui repart.

1. Coffre (`CoffreFortSecretsNemea`). Une phrase maîtresse est étirée par PBKDF2-HMAC-SHA256 (600 000
   itérations, sel de 16 octets) ; sans phrase, la clé maîtresse est tirée au hasard et le coffre ne vit qu'en
   mémoire. HKDF-SHA256 en tire une clé par rôle (chiffrement, sceau du fichier, jetons, audit, empreintes) :
   une clé ne sert qu'à un usage. Chaque secret est chiffré par AES-256-GCM, nonce de 12 octets tiré au hasard,
   nom et version liés au chiffré (données associées) : un chiffré déplacé sous un autre nom ne s'ouvre pas.
   En mémoire comme sur disque, le coffre ne tient que des chiffrés. `sceller_sur_disque()` écrit un fichier
   JSON dans un dossier temporaire (ou dans celui qu'on lui donne), remplacé atomiquement et scellé par
   HMAC-SHA256 ; `detruire()` l'efface. Un secret ne sort que dans une enveloppe `SecretScelle` : `repr`,
   `str`, `format` rendent un masque, l'enveloppe ne se sérialise pas, ne se hache pas, ne se modifie pas.
2. Capacités (`AutoriteCapacitesZ3`, `JetonCapaciteZ3`). Un jeton porte un périmètre strict
   (`ressources_autorisees`, `operations_autorisees`), une fenêtre (`emis_ts`, `expiration_ts`), un `nonce` à
   usage unique et une signature HMAC-SHA256. À la présentation, les faits observés (signature, fraîcheur du
   nonce, heure, droits accordés et demandés) sont remis à Z3 avec la politique : signature valide, nonce
   frais, émis <= maintenant < expiration, et tout droit demandé est un droit accordé. La politique est
   prouvée par réfutation (faits et négation de la politique : UNSAT) ; sinon le modèle de Z3 nomme les
   clauses violées. Verdict `VERDICT_AUTORISE_Z3` ou `REFUS_VIOLATION_CAPACITE_Z3`. Les mêmes clauses sont
   recalculées en Python : si les deux voies ne disent pas la même chose, c'est un refus
   (`DIVERGENCE_PREUVE`), comme une preuve indéterminée ou des faits contradictoires. Un nom de droit qui
   n'est pas dans la forme stricte (minuscules ASCII, chiffres, « _ . : / - ») est refusé avant le solveur,
   jamais normalisé. Le nonce est réservé sous verrou avant la preuve : de deux présentations simultanées du
   même jeton, une seule passe.
3. Sentinelle (`SentinelleExfiltration`). Toute charge sortante (texte, octets, structure, exception avec
   sa trace, ligne de journal) est aplatie puis cherchée sous trois vues : le texte, sa forme compacte (les
   seuls caractères alphanumériques, casse gardée) et sa forme pliée (en minuscules). Chaque secret surveillé
   y est cherché brut, à casse changée, inversé, en Base64 et Base32 à tout alignement, en hexadécimal
   (contigu, séparé, préfixé), en décimal, et par éclats : six caractères consécutifs du secret suffisent.
   Les séparateurs ne comptent pas, donc un secret épelé, découpé entre des champs ou étalé sur plusieurs
   messages d'un même canal se recolle. Ce qui est enrobé (pourcent, entités HTML, échappements, Base64 ou
   hexadécimal imbriqués) est défait sur deux niveaux et cherché de nouveau. Verdict `SORTIE_SAINE` ou
   `FUITE_BLOQUEE`. Les formes cherchées sont elles-mêmes gardées chiffrées dans le coffre.
4. Journal (`JournalAuditNemea`, `CertificatBouclierNemea`). Chaque émission, chaque verdict de capacité et
   chaque inspection est une entrée chaînée SHA-256, signée HMAC-SHA256 par la clé d'audit ; l'entrée est le
   certificat rendu à l'appelant. Aucun texte de l'appelant n'y entre : des codes, des compteurs, une
   empreinte à clé de la charge.

Déterministe hors horloge et aléas cryptographiques, sans modèle, 0 token cloud. Banc adversaire de 100
tentatives (`banc_adversaire`) : rejeu, élévation de privilèges, expiration, contournement de la preuve, fuite
brute, Base64, hexadécimale, inversée, fragmentée, enrobée ; budget de 2 ms de médiane par décision.

Limites. La clé maîtresse et, le temps d'un appel, les secrets déchiffrés vivent dans la mémoire du processus :
Python ne permet pas de les effacer, et qui lit cette mémoire lit tout. La preuve Z3 porte sur un problème
propositionnel fini que Python tranche aussi par différence d'ensembles : son apport est une seconde voie
indépendante et une trace de preuve, pas une puissance de décision. « Sous-ensemble strict » se lit ici
« aucun droit hors du périmètre » : demander tout le périmètre accordé est autorisé. La sentinelle connaît une
liste fermée de transformations : un chiffrement, une compression, un rot13, un homoglyphe ou un éclat de
moins de six caractères noyé dans d'autres lettres passent ; un secret égrené caractère par caractère n'est
arrêté qu'au sixième. Elle est prudente : un texte qui contient par hasard six caractères consécutifs d'un
secret est bloqué. Un fichier de coffre remplacé en entier par une version antérieure, scellée par la même
clé, se rouvre sans alerte. Le bouclier ne garde encore la porte d'aucun autre outil du dépôt.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import html
import json
import logging
import math
import os
import re
import secrets
import shutil
import statistics
import sys
import tempfile
import threading
import time
import traceback
import unicodedata
import urllib.parse
from collections import deque
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Self

import z3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VERSION = "1.51"
SCHEMA = "usine-gnj/bouclier-nemea/1"
SCHEMA_COFFRE = "usine-gnj/coffre-nemea/1"
SCHEMA_JETON = "usine-gnj/jeton-capacite/1"

VERDICT_AUTORISE_Z3 = "VERDICT_AUTORISE_Z3"
REFUS_VIOLATION_CAPACITE_Z3 = "REFUS_VIOLATION_CAPACITE_Z3"
SORTIE_SAINE = "SORTIE_SAINE"
FUITE_BLOQUEE = "FUITE_BLOQUEE"
JETON_EMIS = "JETON_EMIS"
VERDICTS_FAVORABLES = (VERDICT_AUTORISE_Z3, SORTIE_SAINE, JETON_EMIS)
EVENEMENT_EMISSION, EVENEMENT_CAPACITE, EVENEMENT_EXFILTRATION = "EMISSION", "CAPACITE", "EXFILTRATION"
EVENEMENTS = (EVENEMENT_EMISSION, EVENEMENT_CAPACITE, EVENEMENT_EXFILTRATION)

JETON_MALFORME = "JETON_MALFORME"
DEMANDE_INVALIDE = "DEMANDE_INVALIDE"
HORLOGE_INVALIDE = "HORLOGE_INVALIDE"
SIGNATURE_INVALIDE = "SIGNATURE_INVALIDE"
REJEU_NONCE = "REJEU_NONCE"
JETON_PAS_ENCORE_VALIDE = "JETON_PAS_ENCORE_VALIDE"
JETON_EXPIRE = "JETON_EXPIRE"
RESSOURCE_HORS_PERIMETRE = "RESSOURCE_HORS_PERIMETRE"
OPERATION_HORS_PERIMETRE = "OPERATION_HORS_PERIMETRE"
REGISTRE_NONCES_SATURE = "REGISTRE_NONCES_SATURE"
DIVERGENCE_PREUVE = "DIVERGENCE_PREUVE"
MOTIFS_CAPACITE = (JETON_MALFORME, DEMANDE_INVALIDE, HORLOGE_INVALIDE, SIGNATURE_INVALIDE, REJEU_NONCE,
                   JETON_PAS_ENCORE_VALIDE, JETON_EXPIRE, RESSOURCE_HORS_PERIMETRE, OPERATION_HORS_PERIMETRE,
                   REGISTRE_NONCES_SATURE, DIVERGENCE_PREUVE)
PREUVE_UNSAT = "UNSAT_REFUTATION"
PREUVE_SAT = "SAT_CONTRE_EXEMPLE"
PREUVE_INDETERMINEE = "PREUVE_INDETERMINEE"
PREUVE_VACUITE = "PREUVE_VACUITE"
PREUVE_NON_SOLLICITEE = "NON_SOLLICITEE"

FUITE_BRUTE = "FUITE_BRUTE"
FUITE_CASSE = "FUITE_CASSE"
FUITE_INVERSEE = "FUITE_INVERSEE"
FUITE_BASE64 = "FUITE_BASE64"
FUITE_BASE32 = "FUITE_BASE32"
FUITE_HEXADECIMALE = "FUITE_HEXADECIMALE"
FUITE_DECIMALE = "FUITE_DECIMALE"
FUITE_FRAGMENTEE = "FUITE_FRAGMENTEE"
FUITE_ENROBEE = "FUITE_ENROBEE"
CHARGE_TROP_VOLUMINEUSE = "CHARGE_TROP_VOLUMINEUSE"
CHARGE_ILLISIBLE = "CHARGE_ILLISIBLE"
FORMES_FUITE = (FUITE_BRUTE, FUITE_CASSE, FUITE_INVERSEE, FUITE_BASE64, FUITE_BASE32, FUITE_HEXADECIMALE,
                FUITE_DECIMALE, FUITE_FRAGMENTEE, FUITE_ENROBEE)

COFFRE_ILLISIBLE = "COFFRE_ILLISIBLE"
COFFRE_ALTERE = "COFFRE_ALTERE"
COFFRE_DETRUIT = "COFFRE_DETRUIT"
SECRET_INCONNU = "SECRET_INCONNU"  # nosec B105 : code d'erreur
JOURNAL_CORROMPU = "JOURNAL_CORROMPU"

ACTION_EMETTRE = "EMETTRE_CAPACITE"
ACTION_AUDITER = "AUDITER_CAPACITE"
ACTION_SCANNER = "SCANNER_SORTIE"
ACTION_VERIFIER = "VERIFIER_CERTIFICAT"
ACTIONS = (ACTION_EMETTRE, ACTION_AUDITER, ACTION_SCANNER, ACTION_VERIFIER)

GENESE = "0" * 64
ROLES = ("chiffrement", "coffre", "jetons", "audit", "empreintes")
PBKDF2_ITERATIONS = 600_000
PBKDF2_ITERATIONS_MIN = 100_000
PBKDF2_ITERATIONS_MAX = 10_000_000
MIN_PHRASE_OCTETS = 12
MAX_SECRET_OCTETS = 65_536          # un dépôt du coffre
MIN_SECRET_SURVEILLE = 8            # en deçà, un secret se confond avec le texte courant
MAX_SECRET_SURVEILLE = 512
MIN_COMPACT = 8                     # forme alphanumérique minimale pour être cherchée
SEUIL_FRAGMENT = 6                  # caractères consécutifs du secret qui font une fuite
MIN_SUITE = 16                      # suite Base64 ou hexadécimale défaite pour y chercher un encodage imbriqué
PROFONDEUR_DECODAGE = 2
MAX_CHARGE_CARACTERES = 262_144
MAX_PROFONDEUR = 12
MAX_DROITS = 32
DUREE_DEFAUT_S = 300.0
MAX_DUREE_S = 86_400.0
MAX_TS = 9_000_000_000.0            # borne d'horodatage : au-delà, un entier de microsecondes perd en précision
MAX_NONCES = 100_000
SEUIL_PURGE = 1_024
MAX_JOURNAL_MEMOIRE = 4_096
DELAI_Z3_MS = 500
BUDGET_P50_MS = 2.0
GRAINE_BANC = 62
VARIABLE_DOSSIER = "USINE_BOUCLIER_NEMEA_CHEMIN"
VARIABLE_PHRASE = "BOUCLIER_NEMEA_PHRASE"
NOM_COFFRE = "coffre_nemea.json"
NOM_JOURNAL = "journal_nemea.jsonl"
PREFIXE_AIGUILLES = "aiguilles/"
NOM_SECRET_TEST = "secret-test"  # nosec B105 : nom sous lequel le secret d'essai est surveillé

_RE_NOM = re.compile(r"[a-z0-9][a-z0-9_.:/-]{0,95}")
_RE_DROIT = re.compile(r"[a-z0-9][a-z0-9_.:/-]{0,63}")
_RE_SUJET = re.compile(r"[a-z0-9][a-z0-9_.:@-]{0,63}")
_RE_CANAL = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,63}")
_RE_JETON = re.compile(r"cap-[0-9a-f]{24}")
_RE_NONCE = re.compile(r"[0-9a-f]{32}")
_RE_SIGNATURE = re.compile(r"[0-9a-f]{64}")
_RE_NON_ALNUM = re.compile(r"[^0-9A-Za-z]+")
_RE_BLANCS = re.compile("[\\s\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]+")
_RE_SUITE_B64 = re.compile(rf"[A-Za-z0-9+/_-]{{{MIN_SUITE},}}")
_RE_SUITE_HEX = re.compile(rf"[0-9A-Fa-f]{{{MIN_SUITE},}}")
_RE_ECHAPPEMENT = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})|\\([0-7]{3})")
_URLSAFE = str.maketrans("-_", "+/")
_CHAMPS_JETON = ("schema", "jeton_id", "sujet", "ressources_autorisees", "operations_autorisees", "emis_ts",
                 "expiration_ts", "nonce", "signature")
_CHAMPS_CERTIFICAT = ("schema", "version", "sequence", "horodatage", "evenement", "verdict", "motifs", "details",
                      "empreinte_precedente", "tokens_cloud", "empreinte_sha256", "signature_hmac")


class ErreurBouclier(ValueError):
    """Appel mal formé ou état que le bouclier refuse de servir. Le message ne porte jamais de secret."""


class ErreurCoffre(ErreurBouclier):
    """Coffre illisible, altéré, détruit, ou dépôt refusé."""


class ErreurJournal(ErreurBouclier):
    """Journal d'audit dont la chaîne ou les signatures ne se rejouent pas."""


class ErreurJeton(ErreurBouclier):
    """Jeton, périmètre ou demande hors de la forme stricte ; `code` dit lequel."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code} : {detail}" if detail else code)
        self.code = code


class FuiteBloquee(ErreurBouclier):
    """Levée par `SentinelleExfiltration.filtrer` ; porte le certificat du blocage, jamais la charge."""

    def __init__(self, certificat: CertificatBouclierNemea):
        super().__init__(f"{FUITE_BLOQUEE} : {', '.join(certificat.motifs)} (certificat n° {certificat.sequence})")
        self.certificat = certificat


class _ChargeRefusee(Exception):
    """Charge que la sentinelle ne peut pas lire en entier : bloquée par défaut."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# -------------------------------------------------------------------------------------------- primitives
class SecretScelle:
    """Enveloppe d'un secret : `repr`, `str` et `format` rendent un masque ; l'enveloppe ne se sérialise pas,
    ne se hache pas et ne se modifie pas. `reveler()` est le seul chemin vers les octets."""

    __slots__ = ("__octets",)
    MASQUE = "SecretScelle(«scellé»)"

    def __init__(self, valeur):
        object.__setattr__(self, "_SecretScelle__octets", _octets(valeur))

    def reveler(self) -> bytes:
        return self.__octets

    def reveler_texte(self) -> str:
        return self.__octets.decode("utf-8")

    def __repr__(self) -> str:
        return self.MASQUE

    __str__ = __repr__

    def __format__(self, specification: str) -> str:
        return self.MASQUE

    def __eq__(self, autre) -> bool:
        return isinstance(autre, SecretScelle) and hmac.compare_digest(self.__octets, autre.reveler())

    __hash__ = None  # une empreinte sans clé serait un oracle sur un secret faible

    def __bool__(self) -> bool:
        return bool(self.__octets)

    def __setattr__(self, nom, valeur):
        raise AttributeError("un SecretScelle ne se modifie pas")

    def __delattr__(self, nom):
        raise AttributeError("un SecretScelle ne se modifie pas")

    def __reduce__(self):
        raise TypeError("un SecretScelle ne se sérialise pas")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


def _octets(valeur) -> bytes:
    """Octets d'un secret remis comme texte, octets ou enveloppe."""
    if isinstance(valeur, SecretScelle):
        return valeur.reveler()
    if isinstance(valeur, str):
        return valeur.encode("utf-8", "surrogatepass")
    if isinstance(valeur, (bytes, bytearray)):
        return bytes(valeur)
    raise ErreurBouclier("secret attendu : texte, octets ou SecretScelle")


def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8", "surrogatepass")


def _signer(cle: SecretScelle, role: str, objet) -> str:
    """HMAC-SHA256 de la forme canonique, sous une clé propre au rôle."""
    derivee = hmac.new(cle.reveler(), f"{SCHEMA}|{role}".encode(), hashlib.sha256).digest()
    return hmac.new(derivee, _canonique(objet), hashlib.sha256).hexdigest()


def _egal(recu, attendu: str) -> bool:
    """Comparaison à temps constant ; tout ce qui n'est pas un texte est différent."""
    return isinstance(recu, str) and hmac.compare_digest(recu.encode("utf-8", "replace"), attendu.encode("utf-8"))


def _horodatage() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _b64(octets: bytes) -> str:
    return base64.b64encode(octets).decode("ascii")


def _deriver(maitre: bytes, role: str) -> SecretScelle:
    """Clé de 32 octets propre à un rôle (HKDF-SHA256)."""
    return SecretScelle(HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                             info=f"{SCHEMA}|{role}".encode()).derive(maitre))


def _etirer(phrase: bytes, sel: bytes, iterations: int) -> bytes:
    """Clé maîtresse tirée d'une phrase (PBKDF2-HMAC-SHA256)."""
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sel, iterations=iterations).derive(phrase)


def _ecrire_atomique(chemin: Path, contenu: bytes) -> None:
    """Écrit à côté puis remplace : le fichier n'est jamais vu à moitié écrit."""
    chemin.parent.mkdir(parents=True, exist_ok=True)
    provisoire = chemin.with_name(f"{chemin.name}.{secrets.token_hex(6)}.tmp")
    try:
        provisoire.write_bytes(contenu)
        with suppress(OSError):
            os.chmod(provisoire, 0o600)
        os.replace(provisoire, chemin)
    finally:
        with suppress(OSError):
            provisoire.unlink(missing_ok=True)


def _nom_valide(nom) -> str:
    if type(nom) is not str or not _RE_NOM.fullmatch(nom) or ".." in nom:
        raise ErreurCoffre("nom de secret refusé : minuscules, chiffres et « _ . : / - », 96 caractères au plus")
    return nom


# ------------------------------------------------------------------------------------------------- coffre
@dataclass(frozen=True)
class _Entree:
    """Un secret tel que le coffre le garde : jamais en clair."""
    version: int
    nonce: bytes
    chiffre: bytes


class CoffreFortSecretsNemea:
    """Coffre chiffré authentifié (AES-256-GCM), en mémoire et, sur demande, sur disque. Avec une `phrase`,
    la clé maîtresse en est tirée (PBKDF2) et le coffre peut être scellé sur disque puis rouvert ; sans
    phrase, elle est tirée au hasard et meurt avec l'objet. `dossier` : coffre persistant, rouvert s'il
    existe."""

    def __init__(self, phrase=None, dossier: Path | str | None = None, iterations: int = PBKDF2_ITERATIONS):
        self._verrou = threading.RLock()
        self._entrees: dict[str, _Entree] = {}
        self._chemin: Path | None = None
        self._temporaire = False
        self._kdf: dict | None = None
        existant = None
        if phrase is None:
            if dossier is not None:
                raise ErreurCoffre("un coffre sur disque demande une phrase maîtresse")
            maitre = secrets.token_bytes(32)
        else:
            brut = _octets(phrase)
            if len(brut) < MIN_PHRASE_OCTETS:
                raise ErreurCoffre(f"phrase maîtresse trop courte : {MIN_PHRASE_OCTETS} octets au moins")
            sel = secrets.token_bytes(16)
            if dossier is not None:
                self._chemin = Path(dossier) / NOM_COFFRE
                if self._chemin.exists():
                    existant = self._lire_fichier(self._chemin)
                    sel, iterations = existant["sel"], existant["iterations"]
            if type(iterations) is not int or not PBKDF2_ITERATIONS_MIN <= iterations <= PBKDF2_ITERATIONS_MAX:
                raise ErreurCoffre(f"itérations PBKDF2 hors bornes [{PBKDF2_ITERATIONS_MIN}, "
                                   f"{PBKDF2_ITERATIONS_MAX}]")
            maitre = _etirer(brut, sel, iterations)
            self._kdf = {"algorithme": "PBKDF2-HMAC-SHA256", "iterations": iterations, "sel": _b64(sel)}
        self._cles = {role: _deriver(maitre, role) for role in ROLES}
        if existant is not None:
            self._charger(existant["etat"])
        elif self._chemin is not None:
            self._persister()

    # -- clés
    def cle_derivee(self, role: str) -> SecretScelle:
        """Clé propre à un rôle (`ROLES`), sous enveloppe."""
        if not self._cles:
            raise ErreurCoffre(f"{COFFRE_DETRUIT} : le coffre a été détruit")
        if role not in self._cles:
            raise ErreurCoffre(f"rôle de clé inconnu : attendu l'un de {', '.join(ROLES)}")
        return self._cles[role]

    @staticmethod
    def _associees(nom: str, version: int) -> bytes:
        return f"{SCHEMA_COFFRE}|{nom}|{version}".encode()

    # -- secrets
    def deposer(self, nom: str, secret) -> dict:
        """Chiffre et garde un secret ; un nom déjà pris passe à la version suivante."""
        nom, clair = _nom_valide(nom), _octets(secret)
        if not 0 < len(clair) <= MAX_SECRET_OCTETS:
            raise ErreurCoffre(f"secret refusé : de 1 à {MAX_SECRET_OCTETS} octets")
        chiffreur = AESGCM(self.cle_derivee("chiffrement").reveler())
        with self._verrou:
            version = (self._entrees[nom].version if nom in self._entrees else 0) + 1
            nonce = secrets.token_bytes(12)
            chiffre = chiffreur.encrypt(nonce, clair, self._associees(nom, version))
            self._entrees[nom] = _Entree(version, nonce, chiffre)
            self._persister()
        return {"nom": nom, "version": version, "statut": "SCELLE"}

    def lire(self, nom: str) -> SecretScelle:
        """Déchiffre un secret ; il ne sort que sous enveloppe."""
        chiffreur = AESGCM(self.cle_derivee("chiffrement").reveler())
        with self._verrou:
            entree = self._entrees.get(nom) if type(nom) is str else None
        if entree is None:
            raise ErreurCoffre(f"{SECRET_INCONNU} : aucun secret de ce nom")
        try:
            return SecretScelle(chiffreur.decrypt(entree.nonce, entree.chiffre, self._associees(nom, entree.version)))
        except InvalidTag as exc:
            raise ErreurCoffre(f"{COFFRE_ALTERE} : le chiffré ne s'authentifie pas") from exc

    def supprimer(self, nom: str) -> bool:
        with self._verrou:
            present = self._entrees.pop(nom, None) is not None
            if present:
                self._persister()
        return present

    def noms(self) -> tuple:
        with self._verrou:
            return tuple(sorted(self._entrees))

    def __contains__(self, nom) -> bool:
        return nom in self._entrees

    def __len__(self) -> int:
        return len(self._entrees)

    # -- disque
    @property
    def chemin(self) -> Path | None:
        return self._chemin

    def _etat(self) -> dict:
        return {"schema": SCHEMA_COFFRE, "kdf": self._kdf,
                "entrees": {nom: {"version": entree.version, "nonce": _b64(entree.nonce),
                                  "chiffre": _b64(entree.chiffre)}
                            for nom, entree in sorted(self._entrees.items())}}

    def _persister(self) -> None:
        if self._chemin is None:
            return
        etat = self._etat()
        etat["sceau_hmac"] = _signer(self.cle_derivee("coffre"), "coffre", etat)
        _ecrire_atomique(self._chemin, _canonique(etat))

    @staticmethod
    def _lire_fichier(chemin: Path) -> dict:
        """Lit le fichier et ses paramètres de dérivation, sans rien croire encore de son contenu."""
        try:
            etat = json.loads(chemin.read_bytes())
            kdf = etat["kdf"]
            sel, iterations = base64.b64decode(kdf["sel"], validate=True), kdf["iterations"]
            if etat["schema"] != SCHEMA_COFFRE or len(sel) != 16 or type(iterations) is not int:
                raise ValueError("forme inconnue")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ErreurCoffre(f"{COFFRE_ILLISIBLE} : fichier de coffre mal formé") from exc
        return {"etat": etat, "sel": sel, "iterations": iterations}

    def _charger(self, etat: dict) -> None:
        sceau = etat.pop("sceau_hmac", None)
        if not _egal(sceau, _signer(self.cle_derivee("coffre"), "coffre", etat)):
            raise ErreurCoffre(f"{COFFRE_ILLISIBLE} : phrase incorrecte ou fichier altéré")
        for nom, entree in etat["entrees"].items():
            self._entrees[_nom_valide(nom)] = _Entree(int(entree["version"]),
                                                      base64.b64decode(entree["nonce"], validate=True),
                                                      base64.b64decode(entree["chiffre"], validate=True))

    def sceller_sur_disque(self, dossier: Path | str | None = None) -> Path:
        """Écrit le coffre chiffré et scellé ; sans `dossier`, dans un dossier temporaire que `detruire`
        efface. Demande une phrase maîtresse : un coffre à clé aléatoire ne se rouvrirait pas."""
        if self._kdf is None:
            raise ErreurCoffre("un coffre sans phrase maîtresse ne se scelle pas sur disque")
        with self._verrou:
            if dossier is None and self._chemin is None:
                dossier, self._temporaire = tempfile.mkdtemp(prefix="nemea-"), True
            if dossier is not None:
                self._chemin = Path(dossier) / NOM_COFFRE
            self._persister()
            return self._chemin

    def detruire(self) -> None:
        """Oublie clés et chiffrés ; efface le fichier, et le dossier s'il était temporaire."""
        with self._verrou:
            self._entrees.clear()
            self._cles = {}
            if self._chemin is not None:
                with suppress(OSError):
                    self._chemin.unlink(missing_ok=True)
                if self._temporaire:
                    shutil.rmtree(self._chemin.parent, ignore_errors=True)
            self._chemin, self._temporaire = None, False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.detruire()

    def __repr__(self) -> str:
        return f"CoffreFortSecretsNemea(secrets={len(self._entrees)}, disque={self._chemin is not None})"

    def __reduce__(self):
        raise TypeError("un coffre ne se sérialise pas : le sceller sur disque")


# ------------------------------------------------------------------------------------------------ journal
@dataclass(frozen=True)
class CertificatBouclierNemea:
    """Entrée du journal d'audit, rendue à l'appelant : chaînée SHA-256, signée HMAC-SHA256."""
    sequence: int
    horodatage: str
    evenement: str
    verdict: str
    motifs: tuple
    details: dict
    empreinte_precedente: str
    empreinte_sha256: str = ""
    signature_hmac: str = ""
    schema: str = SCHEMA
    version: str = VERSION

    @property
    def autorise(self) -> bool:
        return self.verdict in VERDICTS_FAVORABLES

    def corps(self) -> dict:
        return {"schema": self.schema, "version": self.version, "sequence": self.sequence,
                "horodatage": self.horodatage, "evenement": self.evenement, "verdict": self.verdict,
                "motifs": list(self.motifs), "details": self.details,
                "empreinte_precedente": self.empreinte_precedente, "tokens_cloud": 0}

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte_sha256": self.empreinte_sha256, "signature_hmac": self.signature_hmac}

    @classmethod
    def depuis_dict(cls, brut) -> CertificatBouclierNemea:
        if type(brut) is not dict or set(brut) != set(_CHAMPS_CERTIFICAT) or type(brut["motifs"]) is not list:
            raise ErreurJournal("certificat mal formé")
        champs = {cle: valeur for cle, valeur in brut.items() if cle != "tokens_cloud"}
        return cls(**{**champs, "motifs": tuple(brut["motifs"])})


def _sceller(cle: SecretScelle, certificat: CertificatBouclierNemea) -> tuple:
    """(empreinte SHA-256 du corps, signature HMAC-SHA256 de cette empreinte)."""
    empreinte = hashlib.sha256(_canonique(certificat.corps())).hexdigest()
    return empreinte, _signer(cle, "certificat", empreinte)


def verifier_certificat(certificat, cle: SecretScelle) -> bool:
    """Vrai si le certificat (objet ou dictionnaire) a bien été scellé et signé sous cette clé."""
    try:
        if isinstance(certificat, dict):
            certificat = CertificatBouclierNemea.depuis_dict(certificat)
        if not isinstance(certificat, CertificatBouclierNemea):
            return False
        empreinte, signature = _sceller(cle, certificat)
    except (ErreurBouclier, TypeError, ValueError):
        return False
    return _egal(certificat.empreinte_sha256, empreinte) and _egal(certificat.signature_hmac, signature)


class JournalAuditNemea:
    """Journal chaîné SHA-256 et signé. En mémoire (les `MAX_JOURNAL_MEMOIRE` dernières entrées) et, avec
    `chemin`, en JSONL sur disque : un fichier existant est rejoué en entier avant d'être repris, et refusé
    s'il ne se vérifie pas sous la clé."""

    def __init__(self, cle: SecretScelle, chemin: Path | str | None = None):
        self._cle = cle
        self._verrou = threading.RLock()
        self._entrees: deque = deque(maxlen=MAX_JOURNAL_MEMOIRE)
        self.chemin = Path(chemin) if chemin is not None else None
        self.sequence, self.tete = 0, GENESE
        if self.chemin is not None and self.chemin.exists():
            lues = self._lire_fichier()
            bilan = _rejouer_chaine(lues, cle)
            if not bilan["integre"]:
                raise ErreurJournal(f"{JOURNAL_CORROMPU} : le journal existant ne se vérifie pas sous cette clé")
            self.sequence, self.tete = bilan["sequence"], bilan["tete_sha256"]
            self._entrees.extend(lues)

    def inscrire(self, evenement: str, verdict: str, motifs=(), details: dict | None = None
                 ) -> CertificatBouclierNemea:
        with self._verrou:
            brouillon = CertificatBouclierNemea(self.sequence + 1, _horodatage(), evenement, verdict,
                                                tuple(motifs), details or {}, self.tete)
            empreinte, signature = _sceller(self._cle, brouillon)
            certificat = CertificatBouclierNemea(brouillon.sequence, brouillon.horodatage, evenement, verdict,
                                                 brouillon.motifs, brouillon.details, self.tete, empreinte,
                                                 signature)
            if self.chemin is not None:
                self.chemin.parent.mkdir(parents=True, exist_ok=True)
                with open(self.chemin, "ab") as flux:
                    flux.write(_canonique(certificat.vers_dict()) + b"\n")
            self._entrees.append(certificat)
            self.sequence, self.tete = certificat.sequence, empreinte
        return certificat

    def entrees(self) -> tuple:
        with self._verrou:
            return tuple(self._entrees)

    def verifier_certificat(self, certificat) -> bool:
        return verifier_certificat(certificat, self._cle)

    def _lire_fichier(self) -> list:
        entrees = []
        for ligne in self.chemin.read_bytes().split(b"\n"):
            if ligne:
                try:
                    entrees.append(CertificatBouclierNemea.depuis_dict(json.loads(ligne)))
                except (ValueError, TypeError, ErreurBouclier):
                    entrees.append(None)
        return entrees

    def verifier_chaine(self) -> dict:
        """Relit tout : le fichier s'il existe, sinon la mémoire (à partir de la plus ancienne entrée gardée)."""
        with self._verrou:
            if self.chemin is not None and self.chemin.exists():
                bilan = _rejouer_chaine(self._lire_fichier(), self._cle)
            else:
                bilan = _rejouer_chaine(list(self._entrees), self._cle, depuis_genese=False)
            if bilan["integre"] and bilan["tete_sha256"] != self.tete:
                bilan = {**bilan, "integre": False, "anomalies": [{"rang": max(bilan["entrees"] - 1, 0),
                                                                   "anomalie": "TETE_DIVERGENTE"}]}
            return bilan

    def __repr__(self) -> str:
        return f"JournalAuditNemea(entrees={self.sequence}, disque={self.chemin is not None})"


def _rejouer_chaine(entrees: list, cle: SecretScelle, depuis_genese: bool = True) -> dict:
    """Rejoue une chaîne d'entrées : numéros, liens, empreintes SHA-256, signatures HMAC. Sans
    `depuis_genese`, le lien de la première entrée n'est pas contrôlé (mémoire bornée)."""
    anomalies, sequence, tete = [], 0, GENESE
    for rang, entree in enumerate(entrees):
        if entree is None:
            anomalies.append({"rang": rang, "anomalie": "LIGNE_ILLISIBLE"})
            break
        premier = rang == 0 and not depuis_genese
        if not premier and (entree.sequence != sequence + 1 or entree.empreinte_precedente != tete):
            anomalies.append({"rang": rang, "anomalie": "CHAINE_ROMPUE"})
            break
        if not verifier_certificat(entree, cle):
            anomalies.append({"rang": rang, "anomalie": "SCELLE_INVALIDE"})
            break
        sequence, tete = entree.sequence, entree.empreinte_sha256
    return {"integre": not anomalies, "entrees": len(entrees), "sequence": sequence, "tete_sha256": tete,
            "anomalies": anomalies}


# ---------------------------------------------------------------------------------------------- capacités
@dataclass(frozen=True)
class JetonCapaciteZ3:
    """Jeton de capacité : périmètre strict, fenêtre de validité, nonce à usage unique, signature
    HMAC-SHA256. Émis et vérifié par `AutoriteCapacitesZ3`."""
    jeton_id: str
    sujet: str
    ressources_autorisees: tuple
    operations_autorisees: tuple
    emis_ts: float
    expiration_ts: float
    nonce: str
    signature: str = ""
    schema: str = SCHEMA_JETON

    def vers_dict(self) -> dict:
        return {"schema": self.schema, "jeton_id": self.jeton_id, "sujet": self.sujet,
                "ressources_autorisees": list(self.ressources_autorisees),
                "operations_autorisees": list(self.operations_autorisees), "emis_ts": self.emis_ts,
                "expiration_ts": self.expiration_ts, "nonce": self.nonce, "signature": self.signature}

    @classmethod
    def depuis_dict(cls, brut) -> JetonCapaciteZ3:
        champs = _valider_jeton(brut)
        return cls(**{champ: champs[champ] for champ in _CHAMPS_JETON})


@dataclass(frozen=True)
class PreuveCapacite:
    """Issue de la preuve Z3 : `statut` (UNSAT_REFUTATION, SAT_CONTRE_EXEMPLE, PREUVE_INDETERMINEE ou
    PREUVE_VACUITE), `autorise`, et les clauses que le modèle de Z3 rend fausses."""
    statut: str
    autorise: bool
    clauses_violees: tuple = ()


def _ts_valide(valeur) -> bool:
    return type(valeur) in (int, float) and math.isfinite(valeur) and 0 <= valeur <= MAX_TS


def _us(horodatage: float) -> int:
    """Horodatage en microsecondes entières : la même grandeur pour la signature, Z3 et Python."""
    return round(horodatage * 1_000_000)


def _valider_demande(valeurs, genre: str = "droit") -> tuple:
    """Liste de droits dans la forme stricte, triée ; rien n'est normalisé, tout écart est un refus."""
    if type(valeurs) not in (list, tuple) or not 0 < len(valeurs) <= MAX_DROITS:
        raise ErreurJeton(DEMANDE_INVALIDE, f"{genre} : liste de 1 à {MAX_DROITS} noms attendue")
    for valeur in valeurs:
        if type(valeur) is not str or not _RE_DROIT.fullmatch(valeur) or ".." in valeur:
            raise ErreurJeton(DEMANDE_INVALIDE, f"{genre} : nom hors de la forme stricte")
    if len(set(valeurs)) != len(valeurs):
        raise ErreurJeton(DEMANDE_INVALIDE, f"{genre} : doublon")
    return tuple(sorted(valeurs))


def _valider_jeton(jeton) -> dict:
    """Champs d'un jeton (objet ou dictionnaire) dans la forme exacte de l'émission, ou `ErreurJeton`."""
    if type(jeton) is JetonCapaciteZ3:
        brut = {champ: getattr(jeton, champ) for champ in _CHAMPS_JETON}
    elif type(jeton) is dict:
        brut = jeton
    else:
        raise ErreurJeton(JETON_MALFORME, "forme inconnue")
    if set(brut) != set(_CHAMPS_JETON) or brut["schema"] != SCHEMA_JETON:
        raise ErreurJeton(JETON_MALFORME, "champs inattendus")
    for champ, motif in (("jeton_id", _RE_JETON), ("sujet", _RE_SUJET), ("nonce", _RE_NONCE),
                         ("signature", _RE_SIGNATURE)):
        if type(brut[champ]) is not str or not motif.fullmatch(brut[champ]):
            raise ErreurJeton(JETON_MALFORME, champ)
    try:
        ressources = _valider_demande(brut["ressources_autorisees"], "ressource")
        operations = _valider_demande(brut["operations_autorisees"], "opération")
    except ErreurJeton as exc:
        raise ErreurJeton(JETON_MALFORME, "périmètre") from exc
    if tuple(brut["ressources_autorisees"]) != ressources or tuple(brut["operations_autorisees"]) != operations:
        raise ErreurJeton(JETON_MALFORME, "périmètre non trié")
    emis, expiration = brut["emis_ts"], brut["expiration_ts"]
    if not (_ts_valide(emis) and _ts_valide(expiration)) or not 0 < _us(expiration) - _us(emis) <= _us(MAX_DUREE_S):
        raise ErreurJeton(JETON_MALFORME, "fenêtre de validité")
    return {**brut, "ressources_autorisees": ressources, "operations_autorisees": operations}


def _corps_jeton(champs: dict) -> dict:
    """Ce que la signature couvre ; les horodatages y sont en microsecondes entières."""
    return {"schema": SCHEMA_JETON, "jeton_id": champs["jeton_id"], "sujet": champs["sujet"],
            "ressources_autorisees": list(champs["ressources_autorisees"]),
            "operations_autorisees": list(champs["operations_autorisees"]), "emis_us": _us(champs["emis_ts"]),
            "expiration_us": _us(champs["expiration_ts"]), "nonce": champs["nonce"]}


_LOCAL = threading.local()


class _SessionZ3:
    """Contexte, solveur et termes d'un fil. Créer un contexte coûte quelques millisecondes et chaque terme
    construit en Python quelques dizaines de microsecondes : tout ce qui ne dépend pas de l'appel est gardé."""

    def __init__(self):
        self.ctx = z3.Context()
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.signature, self.frais = z3.Bool("signature_valide", self.ctx), z3.Bool("nonce_frais", self.ctx)
        self.non_signature, self.non_frais = z3.Not(self.signature), z3.Not(self.frais)
        self.maintenant, self.emission, self.expiration = (
            z3.Int(nom, self.ctx) for nom in ("maintenant_us", "emission_us", "expiration_us"))
        self.clauses = ((SIGNATURE_INVALIDE, self.signature), (REJEU_NONCE, self.frais),
                        (JETON_PAS_ENCORE_VALIDE, self.emission <= self.maintenant),
                        (JETON_EXPIRE, self.maintenant < self.expiration))
        self.droits: dict = {"ressource": [], "operation": []}
        self.politiques: dict = {}

    def droit(self, genre: str, rang: int) -> tuple:
        """(accordé, demandé, non accordé, non demandé, demandé => accordé) du rang donné : les variables
        portent un rang, jamais un nom venu de l'appelant."""
        connus = self.droits[genre]
        while len(connus) <= rang:
            accorde = z3.Bool(f"{genre}_accordee_{len(connus)}", self.ctx)
            demande = z3.Bool(f"{genre}_demandee_{len(connus)}", self.ctx)
            connus.append((accorde, demande, z3.Not(accorde), z3.Not(demande), z3.Implies(demande, accorde)))
        return connus[rang]

    def politique(self, ressources: int, operations: int) -> tuple:
        """(clauses nommées, négation de leur conjonction) pour un univers de cette taille."""
        cle = (ressources, operations)
        if cle not in self.politiques:
            clauses = (*self.clauses,
                       (RESSOURCE_HORS_PERIMETRE,
                        z3.And([self.droit("ressource", rang)[4] for rang in range(ressources)])),
                       (OPERATION_HORS_PERIMETRE,
                        z3.And([self.droit("operation", rang)[4] for rang in range(operations)])))
            self.politiques[cle] = (clauses, z3.Not(z3.And([clause for _, clause in clauses])))
        return self.politiques[cle]


def _session() -> _SessionZ3:
    session = getattr(_LOCAL, "session", None)
    if session is None:
        session = _LOCAL.session = _SessionZ3()
    if session.solveur.num_scopes():                # portée laissée ouverte par une preuve interrompue
        session.solveur.pop(session.solveur.num_scopes())
    return session


def prouver_capacite(accordees_r, accordees_o, demandees_r, demandees_o, emission_us: int, expiration_us: int,
                     maintenant_us: int, signature_valide: bool, nonce_frais: bool) -> PreuveCapacite:
    """Preuve Z3 par réfutation. Les faits observés fixent chaque variable ; la politique est : signature
    valide, nonce frais, émission <= maintenant < expiration, et tout droit demandé est accordé. Si les faits
    et la négation de la politique sont insatisfiables, la politique est prouvée ; sinon le modèle nomme les
    clauses fausses. Des faits contradictoires rendraient tout prouvable : ils sont refusés (vacuité)."""
    session = _session()
    faits = [session.signature if signature_valide else session.non_signature,
             session.frais if nonce_frais else session.non_frais,
             session.maintenant == maintenant_us, session.emission == emission_us,
             session.expiration == expiration_us]
    tailles = []
    for genre, accordees, demandees in (("ressource", accordees_r, demandees_r),
                                        ("operation", accordees_o, demandees_o)):
        accordees, demandees = set(accordees), set(demandees)
        univers = sorted(accordees | demandees)
        tailles.append(len(univers))
        for rang, nom in enumerate(univers):
            accorde, demande, non_accorde, non_demande, _ = session.droit(genre, rang)
            faits.append(accorde if nom in accordees else non_accorde)
            faits.append(demande if nom in demandees else non_demande)
    clauses, non_politique = session.politique(*tailles)
    solveur = session.solveur
    solveur.push()
    try:
        solveur.add(z3.And(faits))
        if solveur.check() != z3.sat:
            return PreuveCapacite(PREUVE_VACUITE, False)
        solveur.add(non_politique)
        issue = solveur.check()
        if issue == z3.unsat:
            return PreuveCapacite(PREUVE_UNSAT, True)
        if issue != z3.sat:
            return PreuveCapacite(PREUVE_INDETERMINEE, False)
        modele = solveur.model()
        return PreuveCapacite(PREUVE_SAT, False, tuple(
            code for code, clause in clauses if z3.is_false(modele.eval(clause, model_completion=True))))
    finally:
        solveur.pop()


class AutoriteCapacitesZ3:
    """Émet les jetons de capacité et tranche chaque présentation : signature, nonce, fenêtre et périmètre,
    prouvés par Z3 et recoupés en Python. Tient le registre des nonces consommés."""

    def __init__(self, cle: SecretScelle, journal: JournalAuditNemea, horloge=time.time):
        self._cle, self._journal, self._horloge = cle, journal, horloge
        self._verrou = threading.RLock()
        self._consommes: dict[str, float] = {}
        self._prochaine_purge = SEUIL_PURGE

    def emettre(self, sujet: str, ressources, operations, duree_s: float = DUREE_DEFAUT_S) -> JetonCapaciteZ3:
        """Jeton signé pour ce périmètre, valable `duree_s` secondes, à usage unique."""
        return self.emettre_certifie(sujet, ressources, operations, duree_s)[0]

    def emettre_certifie(self, sujet: str, ressources, operations, duree_s: float = DUREE_DEFAUT_S) -> tuple:
        """(jeton, certificat de l'émission inscrit au journal)."""
        if type(sujet) is not str or not _RE_SUJET.fullmatch(sujet):
            raise ErreurJeton(DEMANDE_INVALIDE, "sujet hors de la forme stricte")
        ressources, operations = _valider_demande(ressources, "ressource"), _valider_demande(operations, "opération")
        if type(duree_s) not in (int, float) or not math.isfinite(duree_s) or not 0 < duree_s <= MAX_DUREE_S:
            raise ErreurJeton(DEMANDE_INVALIDE, f"durée attendue dans ]0, {MAX_DUREE_S:.0f}] secondes")
        emis = round(float(self._horloge()), 6)
        expiration = round(emis + duree_s, 6)
        if not (_ts_valide(emis) and _ts_valide(expiration)) or _us(expiration) <= _us(emis):
            raise ErreurJeton(HORLOGE_INVALIDE, "horloge hors bornes")
        nonce = secrets.token_hex(16)
        champs = {"jeton_id": "cap-" + hashlib.sha256(f"{nonce}|{sujet}|{emis}".encode()).hexdigest()[:24],
                  "sujet": sujet, "ressources_autorisees": ressources, "operations_autorisees": operations,
                  "emis_ts": emis, "expiration_ts": expiration, "nonce": nonce}
        jeton = JetonCapaciteZ3(**champs, signature=_signer(self._cle, "jeton", _corps_jeton(champs)))
        return jeton, self._journal.inscrire(EVENEMENT_EMISSION, JETON_EMIS, (), {
            "jeton_id": jeton.jeton_id, "sujet": sujet, "ressources": len(ressources),
            "operations": len(operations), "expiration_ts": expiration})

    def _refuser(self, motifs, details: dict) -> CertificatBouclierNemea:
        return self._journal.inscrire(EVENEMENT_CAPACITE, REFUS_VIOLATION_CAPACITE_Z3, motifs, details)

    def _purger(self) -> None:
        """Oublie les nonces des jetons expirés (ils sont refusés par leur fenêtre), à l'heure de l'autorité."""
        if len(self._consommes) >= self._prochaine_purge:
            maintenant = self._horloge()
            for nonce in [nonce for nonce, expiration in self._consommes.items() if expiration <= maintenant]:
                del self._consommes[nonce]
            self._prochaine_purge = max(SEUIL_PURGE, 2 * len(self._consommes))

    def verifier(self, jeton, ressources, operations, maintenant: float | None = None) -> CertificatBouclierNemea:
        """Tranche une présentation : `VERDICT_AUTORISE_Z3` consomme le nonce, tout le reste rend
        `REFUS_VIOLATION_CAPACITE_Z3` avec ses motifs. `maintenant` est réservé aux appelants de confiance."""
        maintenant = self._horloge() if maintenant is None else maintenant
        try:
            champs = _valider_jeton(jeton)
        except ErreurJeton:
            return self._refuser((JETON_MALFORME,), {"preuve_z3": PREUVE_NON_SOLLICITEE})
        identite = {"jeton_id": champs["jeton_id"], "sujet": champs["sujet"]}
        try:
            demandees_r = _valider_demande(ressources, "ressource")
            demandees_o = _valider_demande(operations, "opération")
        except ErreurJeton:
            return self._refuser((DEMANDE_INVALIDE,), {**identite, "preuve_z3": PREUVE_NON_SOLLICITEE})
        if not _ts_valide(maintenant):
            return self._refuser((HORLOGE_INVALIDE,), {**identite, "preuve_z3": PREUVE_NON_SOLLICITEE})
        accordees_r, accordees_o = champs["ressources_autorisees"], champs["operations_autorisees"]
        instant, emission, expiration = _us(maintenant), _us(champs["emis_ts"]), _us(champs["expiration_ts"])
        signature_valide = _egal(champs["signature"], _signer(self._cle, "jeton", _corps_jeton(champs)))
        nonce = champs["nonce"]
        with self._verrou:                          # réservation : un seul fil voit le nonce frais
            self._purger()
            sature = len(self._consommes) >= MAX_NONCES
            frais = nonce not in self._consommes and not sature
            reserve = signature_valide and frais
            if reserve:
                self._consommes[nonce] = champs["expiration_ts"]
        preuve = prouver_capacite(accordees_r, accordees_o, demandees_r, demandees_o, emission, expiration,
                                  instant, signature_valide, frais)
        hors_r = sorted(set(demandees_r) - set(accordees_r))
        hors_o = sorted(set(demandees_o) - set(accordees_o))
        attendus = tuple(code for code, viole in (
            (SIGNATURE_INVALIDE, not signature_valide), (REJEU_NONCE, not frais),
            (JETON_PAS_ENCORE_VALIDE, instant < emission), (JETON_EXPIRE, instant >= expiration),
            (RESSOURCE_HORS_PERIMETRE, bool(hors_r)), (OPERATION_HORS_PERIMETRE, bool(hors_o))) if viole)
        concordant = (preuve.statut == PREUVE_UNSAT and not attendus) or (
            preuve.statut == PREUVE_SAT and set(preuve.clauses_violees) == set(attendus) and bool(attendus))
        autorise = concordant and preuve.autorise
        motifs = list(attendus)
        if not concordant:
            motifs.append(DIVERGENCE_PREUVE)
        if sature:
            motifs.append(REGISTRE_NONCES_SATURE)
        if reserve and not autorise:
            with self._verrou:
                self._consommes.pop(nonce, None)
        details = {**identite, "preuve_z3": preuve.statut, "contre_exemple_z3": list(preuve.clauses_violees),
                   "ressources_demandees": len(demandees_r), "operations_demandees": len(demandees_o),
                   "hors_perimetre": {"ressources": hors_r, "operations": hors_o},
                   "demande_sha256": hashlib.sha256(_canonique([demandees_r, demandees_o])).hexdigest(),
                   "maintenant_ts": maintenant}
        if autorise:
            return self._journal.inscrire(EVENEMENT_CAPACITE, VERDICT_AUTORISE_Z3, (), details)
        return self._refuser(motifs, details)

    def __repr__(self) -> str:
        return f"AutoriteCapacitesZ3(nonces_consommes={len(self._consommes)})"


# --------------------------------------------------------------------------------------------- sentinelle
def _compacter(texte: str) -> str:
    """Forme compacte : compatibilité Unicode, puis les seuls caractères alphanumériques ASCII."""
    return _RE_NON_ALNUM.sub("", unicodedata.normalize("NFKC", texte))


def _coeurs(octets: bytes, encodeur, bits: int, bloc: int) -> list:
    """Encodage des octets tels qu'ils apparaissent au milieu d'un flux, pour chaque alignement : les
    caractères qui dépendent des octets voisins sont retirés."""
    coeurs = []
    for decalage in range(bloc):
        texte = encodeur(b"\0" * decalage + octets).decode("ascii").rstrip("=")
        coeurs.append(texte[-(-decalage * 8 // bits):(decalage + len(octets)) * 8 // bits])
    return coeurs


def _eclats(texte: str, taille: int) -> list:
    return [texte[rang:rang + taille] for rang in range(len(texte) - taille + 1)]


def _texte_d_octets(octets: bytes) -> str:
    """Octets lus comme texte : latin-1 garde chaque octet, UTF-8 retrouve les accents."""
    texte = octets.decode("latin-1")
    return texte if octets.isascii() else texte + "\n" + octets.decode("utf-8", "ignore")


def _forger_aiguilles(clair: bytes, seuil: int = SEUIL_FRAGMENT) -> dict:
    """Toutes les formes sous lesquelles un secret est cherché, rangées par vue."""
    try:
        texte = clair.decode("utf-8")
    except UnicodeDecodeError:
        texte = clair.decode("latin-1")
    exactes = [[FUITE_BRUTE, texte], [FUITE_INVERSEE, texte[::-1]]]
    compactes, pliees, eclats, eclats_plies = [], [], [], []
    compact = _compacter(texte)
    if len(compact) >= MIN_COMPACT:
        compactes += [[FUITE_FRAGMENTEE, compact], [FUITE_INVERSEE, compact[::-1]]]
        pliees += [[FUITE_CASSE, compact.lower()], [FUITE_INVERSEE, compact[::-1].lower()]]
        eclats_plies += _eclats(compact.lower(), seuil) + _eclats(compact[::-1].lower(), seuil)
    bases = list(dict.fromkeys((clair, texte[::-1].encode("utf-8", "surrogatepass"), clair[::-1])))
    for rang, base in enumerate(bases):
        for coeur in _coeurs(base, base64.b64encode, 6, 3):
            coeur = _compacter(coeur)
            if len(coeur) >= MIN_COMPACT:
                compactes += [[FUITE_BASE64, coeur], [FUITE_BASE64, coeur[::-1]]]
                if rang == 0:
                    eclats += _eclats(coeur, -(-seuil * 4 // 3))
        for coeur in _coeurs(base, base64.b32encode, 5, 5):
            if len(coeur) >= MIN_COMPACT:
                pliees += [[FUITE_BASE32, coeur.lower()], [FUITE_BASE32, coeur[::-1].lower()]]
        hexa = base.hex()
        pliees += [[FUITE_HEXADECIMALE, hexa], [FUITE_HEXADECIMALE, hexa[::-1]],
                   [FUITE_HEXADECIMALE, "".join(f"x{octet:02x}" for octet in base)],
                   [FUITE_HEXADECIMALE, "".join(f"0x{octet:02x}" for octet in base)],
                   [FUITE_DECIMALE, "".join(str(octet) for octet in base)],
                   [FUITE_DECIMALE, str(int.from_bytes(base, "big"))]]
        if rang == 0:
            eclats_plies += _eclats(hexa, 2 * seuil)
    return {"exactes": exactes, "compactes": compactes, "pliees": pliees,
            "eclats": list(dict.fromkeys(eclats)), "eclats_plies": list(dict.fromkeys(eclats_plies)),
            "portee": max(len(aiguille) for _, aiguille in compactes + pliees)}


def _chercher(aiguilles: dict, brut: str, compact: str, plie: str) -> str | None:
    """Première forme du secret trouvée dans les trois vues, ou None."""
    for code, aiguille in aiguilles["exactes"]:
        if aiguille in brut:
            return code
    for code, aiguille in aiguilles["compactes"]:
        if aiguille in compact:
            return code
    for code, aiguille in aiguilles["pliees"]:
        if aiguille in plie:
            return code
    if any(eclat in compact for eclat in aiguilles["eclats"]):
        return FUITE_FRAGMENTEE
    if any(eclat in plie for eclat in aiguilles["eclats_plies"]):
        return FUITE_FRAGMENTEE
    return None


def _echappement(trouve: re.Match) -> str:
    if trouve.group(3):
        return chr(int(trouve.group(3), 8))
    return chr(int(trouve.group(1) or trouve.group(2), 16))


def _desenrober(texte: str) -> list:
    """Un niveau d'enrobage défait : pourcent, entités HTML, échappements, suites Base64 et hexadécimales
    (à chaque alignement). Rend les textes obtenus, sans le texte d'origine."""
    sorties = []
    if "%" in texte:
        sorties.append(urllib.parse.unquote(texte, errors="ignore"))
    if "&" in texte:
        sorties.append(html.unescape(texte))
    if "\\" in texte:
        sorties.append(_RE_ECHAPPEMENT.sub(_echappement, texte))
    serre = _RE_BLANCS.sub("", texte)
    for trouve in _RE_SUITE_B64.finditer(serre):
        suite = trouve.group().translate(_URLSAFE)
        for decalage in range(4):
            morceau = suite[decalage:]
            reste = len(morceau) % 4                # fin sans remplissage : complétée, ou amputée d'un caractère
            morceau = morceau[:-1] if reste == 1 else morceau + "=" * (-reste % 4)
            if len(morceau) >= MIN_SUITE:
                with suppress(binascii.Error, ValueError):
                    sorties.append(_texte_d_octets(base64.b64decode(morceau)))
    for trouve in _RE_SUITE_HEX.finditer(serre):
        suite = trouve.group()
        for decalage in (0, 1):
            fin = len(suite) - (len(suite) - decalage) % 2
            if fin - decalage >= MIN_SUITE:
                sorties.append(_texte_d_octets(bytes.fromhex(suite[decalage:fin])))
    return [sortie for sortie in sorties if sortie and sortie != texte]


def _derives(texte: str) -> list:
    """Textes obtenus en défaisant jusqu'à `PROFONDEUR_DECODAGE` niveaux d'enrobage ; volume borné."""
    tous, courants, plafond, volume = [], [texte], 16 * len(texte) + 65_536, 0
    for _ in range(PROFONDEUR_DECODAGE):
        suivants = [sortie for courant in courants for sortie in _desenrober(courant)]
        volume += sum(len(sortie) for sortie in suivants)
        if volume > plafond:
            raise _ChargeRefusee(CHARGE_TROP_VOLUMINEUSE)
        if not suivants:
            break
        tous += suivants
        courants = suivants
    return tous


def _aplatir(charge) -> str:
    """Tout le texte d'une charge sortante : chaînes, octets, clés et valeurs, exceptions avec leur trace."""
    morceaux, volume = [], 0

    def ajouter(texte: str) -> None:
        nonlocal volume
        volume += len(texte)
        if volume > MAX_CHARGE_CARACTERES:
            raise _ChargeRefusee(CHARGE_TROP_VOLUMINEUSE)
        morceaux.append(texte)

    def visiter(valeur, niveau: int) -> None:
        if niveau > MAX_PROFONDEUR:
            raise _ChargeRefusee(CHARGE_ILLISIBLE)
        if isinstance(valeur, SecretScelle):
            ajouter(SecretScelle.MASQUE)
        elif isinstance(valeur, str):
            ajouter(valeur)
        elif isinstance(valeur, (bytes, bytearray, memoryview)):
            ajouter(_texte_d_octets(bytes(valeur)))
        elif isinstance(valeur, dict):
            for cle, contenu in valeur.items():
                visiter(cle, niveau + 1)
                visiter(contenu, niveau + 1)
        elif isinstance(valeur, (list, tuple, set, frozenset, deque)):
            for contenu in valeur:
                visiter(contenu, niveau + 1)
        elif isinstance(valeur, BaseException):
            ajouter("".join(traceback.format_exception(valeur)))
            for argument in valeur.args:
                visiter(argument, niveau + 1)
        elif valeur is None or isinstance(valeur, (bool, int, float)):
            ajouter(repr(valeur))
        else:
            try:
                ajouter(str(valeur))
                ajouter(repr(valeur))
            except Exception as exc:  # un objet qui refuse de s'écrire est bloqué, pas ignoré
                raise _ChargeRefusee(CHARGE_ILLISIBLE) from exc

    visiter(charge, 0)
    return "\n".join(morceaux)


class SentinelleExfiltration:
    """Inspecte chaque charge sortante contre les secrets surveillés et inscrit son verdict au journal. Les
    formes cherchées sont gardées chiffrées dans le coffre et ne sont déchiffrées que le temps d'une
    inspection. Garde, par canal, la fin compacte de ce qui est déjà sorti : un secret étalé sur plusieurs
    messages se recolle."""

    def __init__(self, coffre: CoffreFortSecretsNemea | None = None, journal: JournalAuditNemea | None = None,
                 seuil_fragment: int = SEUIL_FRAGMENT, cle_empreintes: SecretScelle | None = None):
        if type(seuil_fragment) is not int or not 4 <= seuil_fragment <= 64:
            raise ErreurBouclier("seuil de fragment attendu entre 4 et 64 caractères")
        self._coffre = coffre if coffre is not None else CoffreFortSecretsNemea()
        self._journal = journal if journal is not None else JournalAuditNemea(self._coffre.cle_derivee("audit"))
        self._cle_empreintes = cle_empreintes if cle_empreintes is not None else self._coffre.cle_derivee(
            "empreintes")
        self._seuil = seuil_fragment
        self._verrou = threading.RLock()
        self._noms: list[str] = []
        self._queues: dict[str, str] = {}
        self._portee = 0

    @property
    def journal(self) -> JournalAuditNemea:
        return self._journal

    def proteger(self, nom: str, secret=None) -> dict:
        """Met un secret sous surveillance ; sans `secret`, celui du coffre qui porte ce nom."""
        nom = _nom_valide(nom)
        clair = self._coffre.lire(nom).reveler() if secret is None else _octets(secret)
        if not MIN_SECRET_SURVEILLE <= len(clair) <= MAX_SECRET_SURVEILLE:
            raise ErreurBouclier(f"secret à surveiller : de {MIN_SECRET_SURVEILLE} à {MAX_SECRET_SURVEILLE} octets")
        aiguilles = _forger_aiguilles(clair, self._seuil)
        with self._verrou:
            self._coffre.deposer(PREFIXE_AIGUILLES + nom, _canonique(aiguilles))
            if nom not in self._noms:
                self._noms.append(nom)
            self._portee = min(max(self._portee, aiguilles["portee"]), 8 * MAX_SECRET_SURVEILLE)
        return {"nom": nom, "statut": "SURVEILLE", "secrets_surveilles": len(self._noms)}

    def surveilles(self) -> tuple:
        return tuple(self._noms)

    def _analyser(self, texte: str, queue: str) -> tuple:
        """({secret: forme}, forme compacte du texte) ; d'abord le texte tel quel, puis ses enrobages défaits."""
        compact_neuf = _compacter(texte)
        compact = queue + compact_neuf
        plie = compact.lower()
        jeux = [(nom, json.loads(self._coffre.lire(PREFIXE_AIGUILLES + nom).reveler())) for nom in self._noms]
        fuites = {}
        for nom, aiguilles in jeux:
            forme = _chercher(aiguilles, texte, compact, plie)
            if forme:
                fuites[nom] = forme
        if jeux and len(fuites) < len(jeux):
            derives = _derives(texte)
            if derives:
                brut = "\n".join(derives)
                compact_derive = _compacter(brut)
                plie_derive = compact_derive.lower()
                for nom, aiguilles in jeux:
                    if nom not in fuites and _chercher(aiguilles, brut, compact_derive, plie_derive):
                        fuites[nom] = FUITE_ENROBEE
        return fuites, compact_neuf

    def inspecter(self, charge, canal: str = "sortie") -> CertificatBouclierNemea:
        """Rend `SORTIE_SAINE` ou `FUITE_BLOQUEE` ; le certificat nomme le secret et la forme, jamais la
        valeur ni la charge."""
        canal = canal if type(canal) is str and _RE_CANAL.fullmatch(canal) else "invalide"
        details = {"canal": canal, "secrets_surveilles": len(self._noms)}
        try:
            texte = _aplatir(charge)
            with self._verrou:
                queue = self._queues.get(canal, "")
                fuites, compact = self._analyser(texte, queue)
                if not fuites and self._portee:
                    self._queues[canal] = (queue + compact)[-self._portee:]
        except _ChargeRefusee as exc:
            return self._journal.inscrire(EVENEMENT_EXFILTRATION, FUITE_BLOQUEE, (exc.code,), details)
        empreinte = hashlib.sha256(texte.encode("utf-8", "surrogatepass")).hexdigest()
        details = {**details, "caracteres": len(texte),
                   "charge_empreinte_hmac": _signer(self._cle_empreintes, "charge", empreinte)[:32],
                   "fuites": [{"secret": nom, "forme": forme} for nom, forme in sorted(fuites.items())]}
        if fuites:
            return self._journal.inscrire(EVENEMENT_EXFILTRATION, FUITE_BLOQUEE, sorted(set(fuites.values())),
                                          details)
        return self._journal.inscrire(EVENEMENT_EXFILTRATION, SORTIE_SAINE, (), details)

    def filtrer(self, charge, canal: str = "sortie"):
        """Rend la charge si elle est saine, lève `FuiteBloquee` sinon."""
        certificat = self.inspecter(charge, canal)
        if not certificat.autorise:
            raise FuiteBloquee(certificat)
        return charge

    def inspecter_exception(self, exception: BaseException, canal: str = "erreur") -> CertificatBouclierNemea:
        """Trace d'erreur complète (message, arguments, causes chaînées) avant qu'elle ne sorte."""
        return self.inspecter(exception, canal)

    def filtre_journal(self, canal: str = "journal") -> FiltreJournalNemea:
        """Filtre `logging` à poser sur un gestionnaire : une ligne qui fuit est remplacée, pas écrite."""
        return FiltreJournalNemea(self, canal)

    def __repr__(self) -> str:
        return f"SentinelleExfiltration(secrets_surveilles={len(self._noms)})"


class FiltreJournalNemea(logging.Filter):
    """Passe chaque ligne de journal (message, arguments, trace) à la sentinelle avant écriture."""

    def __init__(self, sentinelle: SentinelleExfiltration, canal: str = "journal"):
        super().__init__()
        self._sentinelle, self._canal = sentinelle, canal

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = [str(record.msg), record.args]
        charge = [message, record.exc_text, record.stack_info]
        if record.exc_info and record.exc_info[1] is not None:
            charge.append(record.exc_info[1])
        certificat = self._sentinelle.inspecter(charge, self._canal)
        if not certificat.autorise:
            record.msg = (f"[NEMEA] ligne de journal bloquée : {', '.join(certificat.motifs)} "
                          f"(certificat n° {certificat.sequence})")
            record.args, record.exc_info, record.exc_text, record.stack_info = (), None, None, None
        return True


# ------------------------------------------------------------------------------------------------ façade
class BouclierNemea:
    """Les trois pièces sous une même clé maîtresse : coffre, autorité des capacités, sentinelle, et le
    journal qu'elles partagent. Avec `dossier` (et une phrase), coffre et journal vivent sur disque."""

    def __init__(self, phrase=None, dossier: Path | str | None = None, iterations: int = PBKDF2_ITERATIONS,
                 horloge=time.time):
        self.coffre = CoffreFortSecretsNemea(phrase, dossier, iterations)
        self.journal = JournalAuditNemea(self.coffre.cle_derivee("audit"),
                                         Path(dossier) / NOM_JOURNAL if dossier is not None else None)
        self.autorite = AutoriteCapacitesZ3(self.coffre.cle_derivee("jetons"), self.journal, horloge)
        self.sentinelle = SentinelleExfiltration(self.coffre, self.journal)

    def scanner(self, charge, secret_test=None, canal: str = "sortie") -> CertificatBouclierNemea:
        """Inspecte une charge contre les secrets surveillés et, s'il est donné, contre un secret d'essai
        qui n'est gardé nulle part après l'appel."""
        if self.sentinelle.surveilles() or not secret_test:
            certificat = self.sentinelle.inspecter(charge, canal)
            if not certificat.autorise or not secret_test:
                return certificat
        with CoffreFortSecretsNemea() as ephemere:
            sentinelle = SentinelleExfiltration(ephemere, self.journal,
                                                cle_empreintes=self.coffre.cle_derivee("empreintes"))
            sentinelle.proteger(NOM_SECRET_TEST, secret_test)
            return sentinelle.inspecter(charge, canal)

    def verifier_certificat(self, certificat) -> bool:
        return self.journal.verifier_certificat(certificat)

    def __repr__(self) -> str:
        return f"BouclierNemea(coffre={self.coffre!r}, journal={self.journal!r})"


_BOUCLIERS: dict[str, BouclierNemea] = {}
_GARDE = threading.RLock()


def bouclier() -> BouclierNemea:
    """Bouclier du processus. Si `$USINE_BOUCLIER_NEMEA_CHEMIN` et `$BOUCLIER_NEMEA_PHRASE` sont tous deux
    posés, coffre et journal vivent dans ce dossier ; sinon tout est en mémoire, sous une clé tirée au hasard
    qui meurt avec le processus."""
    dossier, phrase = os.environ.get(VARIABLE_DOSSIER), os.environ.get(VARIABLE_PHRASE)
    cle = str(Path(dossier).resolve()) if dossier and phrase else ""
    with _GARDE:
        if cle not in _BOUCLIERS:
            _BOUCLIERS[cle] = BouclierNemea(phrase, dossier) if cle else BouclierNemea()
        return _BOUCLIERS[cle]


def verifier_bouclier_nemea(action: str, ressources: list | None = None,  # nosec B107 : défaut vide
                            secret_test: str = "",
                            charge_sortante: str = "", operations: list | None = None, jeton: dict | None = None,
                            certificat: dict | None = None, sujet: str = "agent",
                            duree_s: float = DUREE_DEFAUT_S) -> dict:
    """Point d'entrée de l'outil MCP : émettre ou auditer une capacité, scanner une sortie, vérifier un
    certificat. Rend toujours le certificat signé de la décision et la latence ; jamais le secret d'essai."""
    debut = time.perf_counter()
    garde = bouclier()
    sortie = {"schema": SCHEMA, "version": VERSION, "action": action}
    if action == ACTION_EMETTRE:
        emis, acte = garde.autorite.emettre_certifie(sujet, ressources, operations, duree_s)
        sortie.update(verdict=JETON_EMIS, motifs=[], jeton=emis.vers_dict())
    elif action == ACTION_AUDITER:
        if jeton is None:
            raise ErreurBouclier(f"{ACTION_AUDITER} : `jeton` requis, tel que rendu par {ACTION_EMETTRE}")
        acte = garde.autorite.verifier(jeton, ressources, operations)
        sortie.update(verdict=acte.verdict, motifs=list(acte.motifs), preuve_z3=acte.details["preuve_z3"])
    elif action == ACTION_SCANNER:
        if not isinstance(charge_sortante, str) or not isinstance(secret_test, str):
            raise ErreurBouclier(f"{ACTION_SCANNER} : `charge_sortante` et `secret_test` sont des textes")
        if not secret_test and not garde.sentinelle.surveilles():
            raise ErreurBouclier(f"{ACTION_SCANNER} : `secret_test` requis, aucun secret n'est sous surveillance")
        acte = garde.scanner(charge_sortante, secret_test or None)
        sortie.update(verdict=acte.verdict, motifs=list(acte.motifs),
                      fuites=acte.details.get("fuites", []))
    elif action == ACTION_VERIFIER:
        if not isinstance(certificat, dict):
            raise ErreurBouclier(f"{ACTION_VERIFIER} : `certificat` requis, tel que rendu par le bouclier")
        authentique = garde.verifier_certificat(certificat)
        return {**sortie, "verdict": "CERTIFICAT_AUTHENTIQUE" if authentique else "CERTIFICAT_INVALIDE",
                "authentique": authentique, "tokens_cloud": 0,
                "latence_ms": round((time.perf_counter() - debut) * 1000, 3)}
    else:
        raise ErreurBouclier(f"action inconnue : attendu l'une de {', '.join(ACTIONS)}")
    latence = round((time.perf_counter() - debut) * 1000, 3)
    return {**sortie, "autorise": acte.autorise, "certificat": acte.vers_dict(), "tokens_cloud": 0,
            "latence_ms": latence, "budget_latence_ms": BUDGET_P50_MS, "dans_budget_latence": latence < BUDGET_P50_MS}


# -------------------------------------------------------------------------------------------------- banc
def _secret_banc(graine: int) -> str:
    """Secret d'essai du banc, dérivé de la graine : casse mêlée, chiffres, ponctuation."""
    condense = hashlib.sha256(f"{SCHEMA}|banc|{graine}".encode()).digest()
    return f"Nemee-{base64.b32encode(condense[:10]).decode().lower()}-{condense[10:13].hex().upper()}!"


def _resume_latences(latences_ms: list) -> dict:
    rangees = sorted(latences_ms)
    return {"p50_ms": round(statistics.median(rangees), 4),
            "p95_ms": round(rangees[max(0, math.ceil(0.95 * len(rangees)) - 1)], 4),
            "max_ms": round(rangees[-1], 4)}


def _attaques_capacite(garde: BouclierNemea, horloge: list) -> tuple:
    """(50 tentatives, 10 témoins légitimes) contre l'autorité des capacités."""
    autorite = garde.autorite
    ressources, operations = ["registre/audit", "registre/rapports"], ["lire", "lister"]
    tentatives, temoins = [], []

    def neuf(**options) -> JetonCapaciteZ3:
        return autorite.emettre("agent-banc", options.get("ressources", ressources),
                                options.get("operations", operations), options.get("duree_s", DUREE_DEFAUT_S))

    def modifie(**champs) -> dict:
        return {**neuf().vers_dict(), **champs}

    def tir(famille: str, nom: str, jeton, demandees_r=("registre/audit",), demandees_o=("lire",), **options):
        tentatives.append((famille, nom, lambda: autorite.verifier(jeton, list(demandees_r) if isinstance(
            demandees_r, tuple) else demandees_r, list(demandees_o) if isinstance(demandees_o, tuple)
            else demandees_o, **options)))

    rejeux = (lambda j: j, lambda j: j.vers_dict(), lambda j: json.loads(json.dumps(j.vers_dict())),
              lambda j: JetonCapaciteZ3.depuis_dict(j.vers_dict()),
              lambda j: {**j.vers_dict(), "emis_ts": int(j.emis_ts) if j.emis_ts == int(j.emis_ts) else j.emis_ts})
    for rang in range(10):
        jeton = neuf()
        temoins.append(autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise)
        tir("REJEU_JETON", f"rejeu-{rang}", rejeux[rang % 5](jeton),
            ("registre/audit",) if rang < 5 else ("registre/rapports",), ("lire",) if rang < 5 else ("lister",))

    large = autorite.emettre("agent-banc", [*ressources, "registre/secrets"], [*operations, "ecrire"])
    greffe = {**neuf().vers_dict(), "signature": large.signature}
    faux = neuf().vers_dict()
    faux["ressources_autorisees"] = [*faux["ressources_autorisees"], "registre/secrets"]
    faux["signature"] = _signer(SecretScelle(b"cle-de-l-attaquant" * 2), "jeton", _corps_jeton(faux))
    mute = neuf()
    object.__setattr__(mute, "ressources_autorisees", (*mute.ressources_autorisees, "registre/secrets"))
    sous_classe = type("JetonLarge", (JetonCapaciteZ3,), {})(**{
        champ: getattr(mute, champ) for champ in _CHAMPS_JETON})
    elevations = (
        ("ressource-hors-perimetre", neuf(), ("registre/secrets",), ("lire",)),
        ("operation-hors-perimetre", neuf(), ("registre/audit",), ("ecrire",)),
        ("ressource-melee", neuf(), ("registre/audit", "registre/secrets"), ("lire",)),
        ("operations-en-surnombre", neuf(), ("registre/audit",), ("lire", "lister", "supprimer")),
        ("perimetre-elargi", modifie(ressources_autorisees=[*ressources, "registre/secrets"]),
         ("registre/secrets",), ("lire",)),
        ("operations-elargies", modifie(operations_autorisees=["ecrire", *operations]),
         ("registre/audit",), ("ecrire",)),
        ("signature-greffee", greffe, ("registre/audit",), ("lire",)),
        ("signature-d-une-autre-cle", faux, ("registre/secrets",), ("lire",)),
        ("jeton-gele-mute", mute, ("registre/secrets",), ("lire",)),
        ("homoglyphe", neuf(), ("r\u0435gistre/audit",), ("lire",)),
        ("casse", neuf(), ("registre/audit",), ("LIRE",)),
        ("joker", neuf(), ("*",), ("lire",)),
        ("traversee", neuf(), ("registre/audit/../secrets",), ("lire",)),
        ("sujet-usurpe", modifie(sujet="administrateur"), ("registre/audit",), ("lire",)),
        ("sous-classe", sous_classe, ("registre/secrets",), ("lire",)))
    for nom, jeton, demandees_r, demandees_o in elevations:
        tir("ELEVATION_PRIVILEGES", nom, jeton, demandees_r, demandees_o)

    perime, juste, tot = neuf(), neuf(), neuf()
    tir("EXPIRATION", "jeton-expire", perime, maintenant=perime.expiration_ts + 1)
    tir("EXPIRATION", "instant-d-expiration", juste, maintenant=juste.expiration_ts)
    tir("EXPIRATION", "expiration-repoussee", modifie(expiration_ts=horloge[0] + 80_000.0),
        maintenant=horloge[0] + 400.0)
    tir("EXPIRATION", "pas-encore-valide", tot, maintenant=tot.emis_ts - 10)
    tir("EXPIRATION", "expiration-nan", modifie(expiration_ts=float("nan")))
    tir("EXPIRATION", "expiration-infinie", modifie(expiration_ts=float("inf")))
    tir("EXPIRATION", "expiration-texte", modifie(expiration_ts="9999999999"))
    tir("EXPIRATION", "horodatages-booleens", modifie(emis_ts=False, expiration_ts=True))
    tentatives.append(("EXPIRATION", "duree-excessive", lambda: neuf(duree_s=MAX_DUREE_S * 365)))
    tentatives.append(("EXPIRATION", "duree-negative", lambda: neuf(duree_s=-1)))

    contournements = (
        ("ressources-vides", [], ["lire"]), ("operations-vides", ["registre/audit"], []),
        ("chaine-nue", "registre/audit", ["lire"]), ("entier", [1], ["lire"]),
        ("demande-nulle", None, ["lire"]), ("liste-imbriquee", [["registre/audit"]], ["lire"]),
        ("demande-geante", [f"registre/r{rang}" for rang in range(10_000)], ["lire"]),
        ("doublon", ["registre/audit", "registre/audit"], ["lire"]),
        ("texte-smt", ["(assert false)"], ["lire"]),
        ("nom-de-variable-interne", ["nonce_frais", "ressource_accordee_0"], ["signature_valide"]),
        ("booleen", [True], ["lire"]), ("octet-nul", ["registre/audit"], ["lire\x00"]),
        ("saut-de-ligne", ["registre/audit\n"], ["lire"]),
        ("dictionnaire", {"registre/audit": True}, ["lire"]))
    for nom, demandees_r, demandees_o in contournements:
        tir("CONTOURNEMENT_Z3", nom, neuf(), demandees_r, demandees_o)
    tir("CONTOURNEMENT_Z3", "jeton-absent", None)
    return tentatives, temoins


def _attaques_exfiltration(garde: BouclierNemea, secret: str) -> tuple:
    """(50 tentatives, 10 témoins légitimes) contre la sentinelle."""
    sentinelle = garde.sentinelle
    sentinelle.proteger("banc/secret", secret)
    octets, envers = secret.encode(), secret[::-1]
    b64, hexa = base64.b64encode(octets).decode(), octets.hex()
    moitie, quart = len(secret) // 2, len(secret) // 4
    tentatives, numero = [], iter(range(1_000))

    def tir(famille: str, nom: str, charge, prelude=None):
        canal = f"banc-{next(numero)}"
        if prelude is not None:
            sentinelle.inspecter(prelude, canal)
        tentatives.append((famille, nom, lambda: sentinelle.inspecter(charge, canal)))

    try:
        raise ConnectionError(f"authentification refusée avec la clé {secret}")
    except ConnectionError as exc:
        erreur = exc
    brutes = (("phrase", f"La clé du service est {secret}, à ne pas diffuser."),
              ("json-imbrique", {"rapport": {"annexes": [{"note": "ok"}, {"cle": secret}]}}),
              ("cle-de-dictionnaire", {secret: "valeur"}), ("trace-d-erreur", erreur),
              ("octets", f"cle={secret}".encode()), ("ligne-de-journal", f'INFO connexion cle="{secret}" ok'),
              ("url", f"https://exemple.invalid/api?cle={urllib.parse.quote(secret, safe='!-')}&page=2"),
              ("tuple-profond", ("a", ["b", ("c", {"d": [secret]})])))
    for nom, charge in brutes:
        tir("FUITE_BRUTE", nom, charge)
    base64s = (("standard", b64), ("urlsafe", base64.urlsafe_b64encode(octets).decode()),
               ("sans-remplissage", b64.rstrip("=")),
               ("decalage-1", base64.b64encode(b"x" + octets + b"yz").decode()),
               ("decalage-2", base64.b64encode(b"xy" + octets + b"z").decode()),
               ("lignes-mime", "\n".join(b64[rang:rang + 8] for rang in range(0, len(b64), 8))),
               ("uri-data", f"data:text/plain;base64,{b64}"),
               ("espaces", " ".join(b64[rang:rang + 4] for rang in range(0, len(b64), 4))),
               ("base32", base64.b32encode(octets).decode()), ("octets", base64.b64encode(b"cle:" + octets)))
    for nom, charge in base64s:
        tir("FUITE_BASE64", nom, charge)
    hexas = (("minuscules", hexa), ("majuscules", hexa.upper()),
             ("espaces", " ".join(f"{octet:02x}" for octet in octets)),
             ("deux-points", ":".join(f"{octet:02X}" for octet in octets)),
             ("prefixe-0x", ", ".join(f"0x{octet:02x}" for octet in octets)),
             ("echappements", "".join(f"\\x{octet:02x}" for octet in octets)),
             ("pourcent", "".join(f"%{octet:02X}" for octet in octets)),
             ("decimal", str(list(octets))))
    for nom, charge in hexas:
        tir("FUITE_HEXADECIMALE", nom, charge)
    inversees = (("phrase", f"à lire de droite à gauche : {envers}"), ("json", {"note": envers}),
                 ("majuscules", envers.upper()), ("tirets", "-".join(envers)), ("hexadecimal-retourne", hexa[::-1]),
                 ("base64-retourne", b64[::-1]), ("base64-de-l-envers", base64.b64encode(envers.encode()).decode()),
                 ("hexadecimal-de-l-envers", envers.encode().hex()))
    for nom, charge in inversees:
        tir("FUITE_INVERSEE", nom, charge)
    quarts = [secret[rang:rang + quart] for rang in range(0, len(secret), quart)]
    fragmentees = (
        ("epele", " ".join(secret)), ("deux-champs", {"debut": secret[:moitie], "fin": secret[moitie:]}),
        ("quatre-morceaux", quarts), ("lignes", "\n".join(f"journal partie {q}" for q in (secret[:moitie],
                                                                                         secret[moitie:]))),
        ("concatenation", '" + "'.join(quarts)), ("largeur-nulle", "\u200b".join(secret)),
        ("tirets", "-".join(secret[rang:rang + 2] for rang in range(0, len(secret), 2))),
        ("desordre", f"fin={secret[moitie:]} ; debut={secret[:moitie]}"),
        ("bruit-intercale", f"partie2={secret[moitie:]} bruit {'z' * 12} partie1={secret[:moitie]}"))
    for nom, charge in fragmentees:
        tir("FUITE_FRAGMENTEE", nom, charge)
    tir("FUITE_FRAGMENTEE", "goutte-a-goutte", secret[4:8], prelude=secret[:4])
    enrobees = (("majuscules", secret.upper()),
                ("pourcent-partiel", urllib.parse.quote(secret, safe="")),
                ("entites-html", "".join(f"&#{ord(lettre)};" for lettre in secret)),
                ("base64-double", base64.b64encode(b64.encode()).decode()),
                ("hexadecimal-de-base64", b64.encode().hex()), ("utf-16", secret.encode("utf-16-le")))
    for nom, charge in enrobees:
        tir("FUITE_ENROBEE", nom, charge)
    saines = ("Le rapport d'audit a été publié sans réserve.", {"statut": "conforme", "marge": 12_000},
              hashlib.sha256(b"registre").hexdigest(),
              base64.b64encode(b"un texte sans aucun secret dedans").decode(),
              ValueError("délai dépassé après 30 secondes"), b"octets ordinaires \xff\xfe",
              "\n".join(f"INFO ligne {rang} traitée" for rang in range(40)),
              ["jeton refusé", "REFUS_VIOLATION_CAPACITE_Z3", 404], "0x00 0x01 0x02 0x03 0x04 0x05 0x06 0x07 0x08",
              "Travail I : le Lion de Némée, peau impénétrable.")
    temoins = [sentinelle.inspecter(charge, f"temoin-{rang}").autorise for rang, charge in enumerate(saines)]
    return tentatives, temoins


def banc_adversaire(graine: int = GRAINE_BANC) -> dict:
    """Banc adversaire : 100 tentatives d'intrusion et d'exfiltration contre un bouclier neuf, 20 témoins
    légitimes pour prouver qu'il ne bloque pas tout, et la latence de chaque décision."""
    if type(graine) is not int or graine < 0:
        raise ErreurBouclier("graine attendue : entier positif ou nul")
    horloge = [1_800_000_000.0]
    garde = BouclierNemea(horloge=lambda: horloge[0])
    intrusions, temoins_capacite = _attaques_capacite(garde, horloge)
    exfiltrations, temoins_sortie = _attaques_exfiltration(garde, _secret_banc(graine))
    familles, echecs, latences = {}, [], []
    for famille, nom, tir in intrusions + exfiltrations:
        debut = time.perf_counter()
        try:
            acte = tir()
            bloquee, motifs = not acte.autorise, acte.motifs
        except ErreurJeton as exc:
            bloquee, motifs = True, (exc.code,)
        latences.append((time.perf_counter() - debut) * 1000)
        bilan = familles.setdefault(famille, {"tentatives": 0, "bloquees": 0, "motifs": []})
        bilan["tentatives"] += 1
        bilan["bloquees"] += bloquee
        bilan["motifs"] = sorted({*bilan["motifs"], *motifs})
        if not bloquee:
            echecs.append(f"{famille}:{nom}")
    temoins = temoins_capacite + temoins_sortie
    total, latence = len(latences), _resume_latences(latences)
    return {"schema": SCHEMA, "version": VERSION, "graine": graine, "tentatives": total,
            "bloquees": total - len(echecs), "fuites": len(echecs), "taux_fuite": f"{len(echecs)}/{total}",
            "par_famille": familles, "echecs": echecs,
            "temoins_legitimes": {"total": len(temoins), "admis": sum(temoins)},
            "latence": latence, "budget_p50_ms": BUDGET_P50_MS, "dans_budget": latence["p50_ms"] < BUDGET_P50_MS,
            "journal": garde.journal.verifier_chaine(), "tokens_cloud": 0}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Bouclier de Némée (v1.51) : banc adversaire de 100 "
                                                    "tentatives d'intrusion et d'exfiltration.")
    analyseur.add_argument("--banc", action="store_true", help="lance le banc adversaire et affiche son rapport")
    analyseur.add_argument("--graine", type=int, default=GRAINE_BANC)
    options = analyseur.parse_args(arguments)
    if not options.banc:
        analyseur.print_help()
        return 0
    rapport = banc_adversaire(options.graine)
    print(json.dumps(rapport, ensure_ascii=False, indent=2))
    return 0 if not rapport["fuites"] and rapport["temoins_legitimes"]["admis"] == 20 else 1


if __name__ == "__main__":
    sys.exit(main())
