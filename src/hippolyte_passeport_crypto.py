"""Ceinture d'Hippolyte (v1.59, étape 70) — Travail IX des 12 Travaux d'Hercule : passeport cryptographique d'une chaîne
de traitement, scellé sous preuve Z3 et vérifiable hors ligne.

Une réponse certifiée quitte l'usine sans rien qui dise par quels contrôles elle est passée. Ce module lui donne un
passeport : la liste des étapes franchies, chaînées par SHA-256, une politique (étapes obligatoires, étapes
interdites), un certificat et une signature HMAC-SHA256. Le tout est un dictionnaire JSON qui se suffit à lui-même.

Sceller (`ConstructeurPasseportHippolyte`)
------------------------------------------
`enregistrer` ajoute un maillon : `hash_maillon = sha256(hash_precedent, etape, empreinte_donnees,
horodatage_monotone)`, les quatre champs séparés par un saut de ligne. Sans séparateur, « ab » suivi de « c1 » et « a »
suivi de « bc1 » donneraient le même hachage. Les données ne sont jamais gardées, seulement leur empreinte.
`sceller` cherche avec Z3 une faute dans le passeport. S'il n'en trouve aucune (UNSAT), quatre théorèmes tiennent :

- `COMPLETUDE` : chaque étape obligatoire a été enregistrée ;
- `ORDRE_TEMPOREL_STRICT` : les horodatages croissent strictement ;
- `SANS_ETAPE_INTERDITE` : aucune étape interdite n'est présente ;
- `SANS_COURT_CIRCUIT` : aucune étape obligatoire n'a été franchie avant celle qui la précède dans la politique.

La lecture directe en Python tranche les mêmes questions ; un désaccord ou un délai dépassé refuse le scellement.

Vérifier (`verifier_passeport_hors_ligne`)
------------------------------------------
Bibliothèque standard seule, sans réseau ni Z3 : ce fichier et la clé suffisent sur une autre machine. La chaîne est
recalculée, la signature comparée en temps constant, la politique relue. `rejouer_z3=True` refait aussi la preuve.

Limites
-------
- Le passeport prouve que la déclaration n'a pas bougé depuis son scellement, pas que les étapes ont eu lieu : il vaut
  ce que vaut l'appelant d'`enregistrer`.
- HMAC est symétrique : qui peut vérifier peut aussi sceller. Le passeport ne prouve donc rien à un tiers contre
  l'émetteur ; il faudrait pour cela une signature asymétrique (Ed25519).
- L'émetteur choisit la politique. Un vérificateur qui a la sienne la donne par `etapes_attendues`.
- L'horodatage est un temps écoulé, propre à un processus ; `scelle_le` est l'heure du poste émetteur, non prouvée.
- L'empreinte d'une donnée courte ou devinable (téléphone, nom) se retrouve par essais : elle ne l'anonymise pas.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import statistics
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

VERSION = "1.59"
SCHEMA = "usine-gnj/passeport-hippolyte/1"
VARIABLE_CLE = "USINE_HIPPOLYTE_CLE"
VARIABLE_CLE_CHEMIN = "USINE_HIPPOLYTE_CLE_CHEMIN"
BUDGET_MS = 15.0                     # scellement comme vérification, médiane
DELAI_Z3_MS = 2_000
MODES = ("sceller", "verifier")

ETAPES_OBLIGATOIRES = ("garde_rgpd", "filtration_nemea", "preuve_z3", "audit_ai_act")
ETAPES_INTERDITES = ("contournement", "court_circuit")

PASSEPORT_CERTIFIE_Z3 = "PASSEPORT_CERTIFIE_Z3"
SCELLEMENT_REFUSE_Z3 = "SCELLEMENT_REFUSE_Z3"
PASSEPORT_VALIDE = "PASSEPORT_VALIDE"
PASSEPORT_REJETE = "PASSEPORT_REJETE"

COMPLETUDE = "COMPLETUDE"
ORDRE_TEMPOREL_STRICT = "ORDRE_TEMPOREL_STRICT"
SANS_ETAPE_INTERDITE = "SANS_ETAPE_INTERDITE"
SANS_COURT_CIRCUIT = "SANS_COURT_CIRCUIT"
THEOREMES = (COMPLETUDE, ORDRE_TEMPOREL_STRICT, SANS_ETAPE_INTERDITE, SANS_COURT_CIRCUIT)
PROUVE, REFUTE, INDECIS, DIVERGENCE = "PROUVE", "REFUTE", "INDECIS", "DIVERGENCE"

JSON_CORROMPU = "JSON_CORROMPU"
FORMAT_INVALIDE = "FORMAT_INVALIDE"
CHAINE_ROMPUE = "CHAINE_ROMPUE"
MAILLON_ALTERE = "MAILLON_ALTERE"
RACINE_DIFFERENTE = "RACINE_DIFFERENTE"
SIGNATURE_INVALIDE = "SIGNATURE_INVALIDE"
CERTIFICAT_INVALIDE = "CERTIFICAT_INVALIDE"
ETAPE_MANQUANTE = "ETAPE_MANQUANTE"
HORODATAGE_NON_CROISSANT = "HORODATAGE_NON_CROISSANT"
ETAPE_INTERDITE = "ETAPE_INTERDITE"
COURT_CIRCUIT = "COURT_CIRCUIT"
POLITIQUE_INSUFFISANTE = "POLITIQUE_INSUFFISANTE"
CONTROLES = ("format", "chaine_sha256", "signature_hmac", "certificat")

GENESE = "0" * 64
TAILLE_CLE = 32                      # octets, au moins : la taille de sortie de SHA-256
MAX_MAILLONS = 256
MAX_POLITIQUE = 64
MAX_JSON = 1_000_000                 # caractères
MAX_HORODATAGE = 2**63 - 1

_ABSENT = object()
_RE_ETAPE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RE_IDENTIFIANT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_RE_HACHAGE = re.compile(r"[0-9a-f]{64}")
_RE_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_RE_SOLVEUR = re.compile(r"z3 [0-9][0-9.]{0,31}")
_LOCAL = threading.local()


class ErreurHippolyte(ValueError):
    """Usage, clé ou contenu incorrect. Un passeport altéré rend un verdict, pas une erreur."""


class ScellementRefuse(ErreurHippolyte):
    """Z3 a trouvé une faute, ou n'a pas pu conclure : rien n'est signé. `preuve` dit laquelle."""

    def __init__(self, preuve: PreuveCustodie):
        details = [a["detail"] for a in preuve.anomalies] or [f"{t} : {i}" for t, i in preuve.theoremes.items()
                                                             if i != PROUVE]
        super().__init__(f"{SCELLEMENT_REFUSE_Z3} : {' ; '.join(details[:5])}")
        self.preuve = preuve


def _canonique(objet) -> str:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def empreinte_donnees(donnees) -> str:
    """SHA-256 des octets, du texte en UTF-8, ou du JSON canonique (clés triées) de toute autre valeur."""
    try:
        if isinstance(donnees, (bytes, bytearray, memoryview)):
            octets = bytes(donnees)
        else:
            octets = (donnees if isinstance(donnees, str) else _canonique(donnees)).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurHippolyte(f"données impossibles à empreindre ({type(exc).__name__}) : octets, texte ou valeur "
                              "JSON attendus") from None
    return hashlib.sha256(octets).hexdigest()


def hacher_maillon(hash_precedent: str, etape: str, empreinte: str, horodatage: int) -> str:
    """Aucun des quatre champs ne peut contenir de saut de ligne : la séparation est sans ambiguïté."""
    return hashlib.sha256(f"{hash_precedent}\n{etape}\n{empreinte}\n{horodatage}".encode("ascii")).hexdigest()


def _signer(cle: bytes, corps: dict) -> str:
    return hmac.new(cle, f"{SCHEMA}\n{_canonique(corps)}".encode(), hashlib.sha256).hexdigest()


def _cle_valide(cle) -> bytes:
    if not isinstance(cle, (bytes, bytearray)):
        raise ErreurHippolyte("clé de signature : octets attendus")
    if len(cle) < TAILLE_CLE:
        raise ErreurHippolyte(f"clé de signature trop courte : {TAILLE_CLE} octets au moins")
    return bytes(cle)


# ------------------------------------------------------------------------------------------------- lecture stricte
def _texte(valeur, motif: re.Pattern, quoi: str) -> str:
    """Le message nomme le champ, jamais sa valeur : elle peut venir d'un passeport fabriqué."""
    if type(valeur) is not str or not motif.fullmatch(valeur):
        raise ErreurHippolyte(f"{quoi} : valeur absente ou mal formée")
    return valeur


def _entier(valeur, quoi: str, maximum: int = MAX_HORODATAGE) -> int:
    if type(valeur) is not int or not 0 <= valeur <= maximum:       # `True` est un `int` : comparer le type
        raise ErreurHippolyte(f"{quoi} : entier de 0 à {maximum} attendu")
    return valeur


def _champs(brut, attendus: tuple, quoi: str) -> dict:
    if type(brut) is not dict or set(brut) != set(attendus):
        raise ErreurHippolyte(f"{quoi} : exactement les champs {', '.join(attendus)} attendus")
    return brut


def _etapes(brut, quoi: str, vide_permis: bool = False) -> tuple:
    if isinstance(brut, (str, bytes, dict)) or not isinstance(brut, Iterable):
        raise ErreurHippolyte(f"{quoi} : liste de noms d'étapes attendue")
    noms = tuple(_texte(nom, _RE_ETAPE, f"{quoi} (a-z, 0-9, « _ », 64 caractères au plus)") for nom in brut)
    if len(noms) > MAX_POLITIQUE or len(set(noms)) != len(noms):
        raise ErreurHippolyte(f"{quoi} : {MAX_POLITIQUE} noms différents au plus")
    if not noms and not vide_permis:
        raise ErreurHippolyte(f"{quoi} : au moins une étape, sinon la preuve ne dirait rien")
    return noms


def _politique(obligatoires, interdites) -> tuple:
    obligatoires = _etapes(obligatoires, "etapes_obligatoires")
    interdites = _etapes(interdites, "etapes_interdites", vide_permis=True)
    if set(obligatoires) & set(interdites):
        raise ErreurHippolyte("une étape ne peut pas être à la fois obligatoire et interdite")
    return obligatoires, interdites


def _sans_doublon(paires: list) -> dict:
    objet = dict(paires)
    if len(objet) != len(paires):                        # deux lecteurs pourraient n'en pas retenir la même valeur
        raise ValueError("clé répétée")
    return objet


def _constante_refusee(nom: str):
    raise ValueError(f"constante {nom}")


def lire_json(texte: str | bytes) -> dict:
    if len(texte) > MAX_JSON:
        raise ErreurHippolyte(f"JSON trop long : {MAX_JSON} caractères au plus")
    try:
        objet = json.loads(texte, object_pairs_hook=_sans_doublon, parse_constant=_constante_refusee)
    except (ValueError, RecursionError) as exc:
        raise ErreurHippolyte(f"JSON illisible ({type(exc).__name__})") from None
    if type(objet) is not dict:
        raise ErreurHippolyte("JSON : objet attendu")
    return objet


# --------------------------------------------------------------------------------------------------- le passeport
_CHAMPS_MAILLON = ("rang", "etape", "empreinte_donnees", "horodatage_monotone", "hash_precedent", "hash_maillon")
_CHAMPS_CERTIFICAT = ("verdict", "theoremes", "solveur", "racine")
_CHAMPS_CORPS = ("schema", "identifiant", "scelle_le", "etapes_obligatoires", "etapes_interdites", "maillons", "racine",
                 "certificat")


@dataclass(frozen=True, slots=True)
class MaillonCustody:
    """Une étape franchie. `horodatage_monotone` : nanosecondes depuis l'ouverture du passeport, ou l'instant donné
    par l'appelant."""
    rang: int
    etape: str
    empreinte_donnees: str
    horodatage_monotone: int
    hash_precedent: str
    hash_maillon: str

    def recalculer(self) -> str:
        return hacher_maillon(self.hash_precedent, self.etape, self.empreinte_donnees, self.horodatage_monotone)

    def vers_dict(self) -> dict:
        return {champ: getattr(self, champ) for champ in _CHAMPS_MAILLON}

    @classmethod
    def depuis_dict(cls, brut) -> MaillonCustody:
        brut = _champs(brut, _CHAMPS_MAILLON, "maillon")
        return cls(_entier(brut["rang"], "rang", MAX_MAILLONS), _texte(brut["etape"], _RE_ETAPE, "etape"),
                   _texte(brut["empreinte_donnees"], _RE_HACHAGE, "empreinte_donnees"),
                   _entier(brut["horodatage_monotone"], "horodatage_monotone"),
                   _texte(brut["hash_precedent"], _RE_HACHAGE, "hash_precedent"),
                   _texte(brut["hash_maillon"], _RE_HACHAGE, "hash_maillon"))


@dataclass(frozen=True, slots=True)
class CertificatCompletude:
    """Ce que Z3 a prouvé au scellement, pour la chaîne qui finit par `racine`."""
    verdict: str
    theoremes: tuple
    solveur: str
    racine: str

    def vers_dict(self) -> dict:
        return {"verdict": self.verdict, "theoremes": list(self.theoremes), "solveur": self.solveur,
                "racine": self.racine}

    @classmethod
    def depuis_dict(cls, brut) -> CertificatCompletude:
        brut = _champs(brut, _CHAMPS_CERTIFICAT, "certificat")
        if type(brut["theoremes"]) is not list or any(type(nom) is not str for nom in brut["theoremes"]):
            raise ErreurHippolyte("theoremes : liste de textes attendue")
        if type(brut["verdict"]) is not str:
            raise ErreurHippolyte("verdict : texte attendu")
        return cls(brut["verdict"], tuple(brut["theoremes"]), _texte(brut["solveur"], _RE_SOLVEUR, "solveur"),
                   _texte(brut["racine"], _RE_HACHAGE, "racine du certificat"))


@dataclass(frozen=True, slots=True)
class PasseportHippolyte:
    """Passeport scellé. La signature couvre tous les autres champs."""
    identifiant: str
    scelle_le: str
    etapes_obligatoires: tuple
    etapes_interdites: tuple
    maillons: tuple
    racine: str
    certificat: CertificatCompletude
    signature: str = ""
    schema: str = SCHEMA

    def corps(self) -> dict:
        """Tout ce qui est signé."""
        return {"schema": self.schema, "identifiant": self.identifiant, "scelle_le": self.scelle_le,
                "etapes_obligatoires": list(self.etapes_obligatoires),
                "etapes_interdites": list(self.etapes_interdites),
                "maillons": [maillon.vers_dict() for maillon in self.maillons], "racine": self.racine,
                "certificat": self.certificat.vers_dict()}

    def vers_dict(self) -> dict:
        return {**self.corps(), "signature": self.signature}

    def vers_json(self) -> str:
        return _canonique(self.vers_dict())

    @classmethod
    def depuis_dict(cls, brut) -> PasseportHippolyte:
        """Lecture stricte : champs exacts, types exacts. Ne dit rien de l'authenticité."""
        brut = _champs(brut, (*_CHAMPS_CORPS, "signature"), "passeport")
        if brut["schema"] != SCHEMA:
            raise ErreurHippolyte(f"schema : {SCHEMA} attendu")
        for champ in ("etapes_obligatoires", "etapes_interdites", "maillons"):
            if type(brut[champ]) is not list:
                raise ErreurHippolyte(f"{champ} : liste attendue")
        if not 1 <= len(brut["maillons"]) <= MAX_MAILLONS:
            raise ErreurHippolyte(f"maillons : de 1 à {MAX_MAILLONS} attendus")
        obligatoires, interdites = _politique(brut["etapes_obligatoires"], brut["etapes_interdites"])
        return cls(_texte(brut["identifiant"], _RE_IDENTIFIANT, "identifiant"),
                   _texte(brut["scelle_le"], _RE_DATE, "scelle_le"), obligatoires, interdites,
                   tuple(MaillonCustody.depuis_dict(maillon) for maillon in brut["maillons"]),
                   _texte(brut["racine"], _RE_HACHAGE, "racine"),
                   CertificatCompletude.depuis_dict(brut["certificat"]),
                   _texte(brut["signature"], _RE_HACHAGE, "signature"))

    @classmethod
    def depuis_json(cls, texte: str | bytes) -> PasseportHippolyte:
        return cls.depuis_dict(lire_json(texte))


# ------------------------------------------------------------------------------------------- politique, deux lectures
def _anomalie(code: str, detail: str, rang: int | None = None) -> dict:
    return {"code": code, "detail": detail} if rang is None else {"code": code, "rang": rang, "detail": detail}


def controler_politique(etapes: list, instants: list, obligatoires: tuple, interdites: tuple) -> dict:
    """Lecture directe : les fautes trouvées, rangées par théorème."""
    premiers: dict = {}
    for rang, etape in enumerate(etapes):
        premiers.setdefault(etape, rang)
    return {
        COMPLETUDE: [_anomalie(ETAPE_MANQUANTE, f"étape obligatoire absente : {nom}")
                     for nom in obligatoires if nom not in premiers],
        ORDRE_TEMPOREL_STRICT: [_anomalie(HORODATAGE_NON_CROISSANT, "horodatage inférieur ou égal au précédent", rang)
                                for rang, (avant, apres) in enumerate(pairwise(instants), 1) if apres <= avant],
        SANS_ETAPE_INTERDITE: [_anomalie(ETAPE_INTERDITE, f"étape interdite : {etape}", rang)
                               for rang, etape in enumerate(etapes) if etape in interdites],
        SANS_COURT_CIRCUIT: [_anomalie(COURT_CIRCUIT, f"{apres} franchie sans {avant} avant elle", premiers[apres])
                             for avant, apres in pairwise(obligatoires)
                             if apres in premiers and premiers.get(avant, len(etapes)) > premiers[apres]]}


class _Moteur:
    """Contexte, solveur et variables Z3 d'un fil. Z3 n'est chargé qu'ici : vérifier un passeport s'en passe."""

    def __init__(self):
        try:
            import z3
        except ImportError:
            raise ErreurHippolyte("z3-solver est absent : aucune preuve, donc aucun scellement") from None
        self.z3, self.version = z3, z3.get_version_string()
        self.ctx = z3.Context()
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.vrai, self.faux = z3.BoolVal(True, self.ctx), z3.BoolVal(False, self.ctx)
        self.cherchee, self.avant, self.apres = (z3.Int(nom, self.ctx) for nom in ("cherchee", "avant", "apres"))
        self._rangs: list = []

    def rangs(self, nombre: int) -> list:
        """Par maillon : son étape, son instant, et « l'étape `avant` a déjà été franchie »."""
        for i in range(len(self._rangs), nombre):
            self._rangs.append((self.z3.Int(f"etape_{i}", self.ctx), self.z3.Int(f"instant_{i}", self.ctx),
                                self.z3.Bool(f"deja_{i}", self.ctx)))
        return self._rangs[:nombre]

    def ou(self, termes):
        termes = list(termes)
        return self.z3.Or(termes) if termes else self.faux

    def et(self, termes):
        termes = list(termes)
        return self.z3.And(termes) if termes else self.vrai

    def _satisfiable(self, formule) -> bool | None:
        self.solveur.push()
        try:
            self.solveur.add(formule)
            issue = self.solveur.check()
            return None if issue == self.z3.unknown else issue == self.z3.sat
        finally:
            self.solveur.pop()

    def chercher_fautes(self, etapes: list, instants: list, obligatoires: tuple, interdites: tuple) -> dict:
        """Par théorème : vrai si Z3 trouve une faute, faux s'il prouve qu'il n'y en a pas, rien s'il n'a pas conclu.
        L'étape manquante, l'étape interdite et la paire (avant, apres) prise à rebours sont des inconnues."""
        codes = {nom: code for code, nom in enumerate(dict.fromkeys((*obligatoires, *interdites, *etapes)))}
        rangs = self.rangs(len(etapes))
        faits = [terme for (etape, instant, _), nom, valeur in zip(rangs, etapes, instants, strict=True)
                 for terme in (etape == codes[nom], instant == valeur)]
        faits += [deja == (self.z3.Or(rangs[i - 1][2], rangs[i - 1][0] == self.avant) if i else self.faux)
                  for i, (_, _, deja) in enumerate(rangs)]
        fautes = {
            COMPLETUDE: self.et([self.ou(self.cherchee == codes[nom] for nom in obligatoires),
                                 *(etape != self.cherchee for etape, _, _ in rangs)]),
            ORDRE_TEMPOREL_STRICT: self.ou(apres[1] <= avant[1] for avant, apres in pairwise(rangs)),
            SANS_ETAPE_INTERDITE: self.et([self.ou(self.cherchee == codes[nom] for nom in interdites),
                                           self.ou(etape == self.cherchee for etape, _, _ in rangs)]),
            SANS_COURT_CIRCUIT: self.et([
                self.ou(self.et([self.avant == codes[a], self.apres == codes[b]]) for a, b in pairwise(obligatoires)),
                self.ou(self.et([etape == self.apres, self.z3.Not(deja)]) for etape, _, deja in rangs)])}
        self.solveur.push()
        try:
            self.solveur.add(self.et(faits))
            if self.solveur.check() != self.z3.sat:      # des faits contradictoires prouveraient n'importe quoi
                return dict.fromkeys(THEOREMES)
            return {nom: self._satisfiable(fautes[nom]) for nom in THEOREMES}
        finally:
            self.solveur.pop()


def _moteur() -> _Moteur:
    moteur = getattr(_LOCAL, "moteur", None)
    if moteur is None:
        moteur = _LOCAL.moteur = _Moteur()
    if moteur.solveur.num_scopes():                      # portée laissée ouverte par une preuve interrompue
        moteur.solveur.pop(moteur.solveur.num_scopes())
    return moteur


@dataclass(frozen=True, slots=True)
class PreuveCustodie:
    theoremes: dict                  # nom -> PROUVE, REFUTE, INDECIS ou DIVERGENCE
    anomalies: tuple
    solveur: str

    @property
    def certifiee(self) -> bool:
        return tuple(self.theoremes) == THEOREMES and all(issue == PROUVE for issue in self.theoremes.values())

    def vers_dict(self) -> dict:
        return {"statut": PASSEPORT_CERTIFIE_Z3 if self.certifiee else SCELLEMENT_REFUSE_Z3,
                "theoremes": dict(self.theoremes), "anomalies": list(self.anomalies), "solveur": self.solveur}


def prouver_custodie(maillons, etapes_obligatoires, etapes_interdites=()) -> PreuveCustodie:
    """Cherche une faute avec Z3, puis par lecture directe ; seul un double « aucune » prouve le théorème."""
    obligatoires, interdites = _politique(etapes_obligatoires, etapes_interdites)
    etapes, instants = [m.etape for m in maillons], [m.horodatage_monotone for m in maillons]
    lecture = controler_politique(etapes, instants, obligatoires, interdites)
    moteur = _moteur()
    fautes = moteur.chercher_fautes(etapes, instants, obligatoires, interdites)
    theoremes = {}
    for nom in THEOREMES:
        if fautes[nom] is None:
            theoremes[nom] = INDECIS
        elif fautes[nom] != bool(lecture[nom]):
            theoremes[nom] = DIVERGENCE
        else:
            theoremes[nom] = REFUTE if fautes[nom] else PROUVE
    return PreuveCustodie(theoremes, tuple(a for nom in THEOREMES for a in lecture[nom]), f"z3 {moteur.version}")


# ---------------------------------------------------------------------------------------------------- scellement
class ConstructeurPasseportHippolyte:
    """Enregistre les étapes dans l'ordre où elles sont franchies, puis scelle une seule fois. Un scellement refusé
    laisse le passeport ouvert : l'étape manquante peut encore être franchie."""

    def __init__(self, identifiant: str, cle_secrete: bytes, *, etapes_obligatoires=ETAPES_OBLIGATOIRES,
                 etapes_interdites=ETAPES_INTERDITES, horloge: Callable[[], int] = time.perf_counter_ns):
        # `time.monotonic` avance par pas de 15,6 ms sous Windows : trop grossier pour un ordre strict.
        self.identifiant = _texte(identifiant, _RE_IDENTIFIANT,
                                  "identifiant (lettres, chiffres, « . », « _ », « : », « - »)")
        self._cle = _cle_valide(cle_secrete)
        self.etapes_obligatoires, self.etapes_interdites = _politique(etapes_obligatoires, etapes_interdites)
        self._horloge, self._origine = horloge, horloge()
        self._derniere_lecture = 0
        self._instants_fournis: bool | None = None
        self._maillons: list = []
        self._scelle = False
        self._verrou = threading.Lock()

    @property
    def maillons(self) -> tuple:
        return tuple(self._maillons)

    def _instant(self) -> int:
        """Deux lectures égales sont départagées d'une nanoseconde ; une horloge qui recule est inscrite telle quelle,
        et Z3 refusera le scellement."""
        lecture = max(0, self._horloge() - self._origine)
        recule, self._derniere_lecture = lecture < self._derniere_lecture, lecture
        if recule or not self._maillons:
            return lecture
        return max(lecture, self._maillons[-1].horodatage_monotone + 1)

    def enregistrer(self, etape: str, donnees=_ABSENT, *, empreinte: str | None = None,
                    horodatage: int | None = None) -> MaillonCustody:
        """Ajoute une étape franchie, avec ses `donnees` ou leur `empreinte` SHA-256 déjà calculée. `horodatage` (en
        nanosecondes) sert à consigner après coup : à donner pour toutes les étapes ou pour aucune."""
        _texte(etape, _RE_ETAPE, "etape (a-z, 0-9, « _ », 64 caractères au plus)")
        if (donnees is _ABSENT) == (empreinte is None):
            raise ErreurHippolyte(f"{etape} : donner soit les données, soit leur empreinte")
        empreinte = empreinte_donnees(donnees) if empreinte is None else _texte(empreinte, _RE_HACHAGE, "empreinte")
        if horodatage is not None:
            _entier(horodatage, "horodatage")
        with self._verrou:
            if self._scelle:
                raise ErreurHippolyte("passeport déjà scellé : plus aucune étape ne s'y ajoute")
            if len(self._maillons) >= MAX_MAILLONS:
                raise ErreurHippolyte(f"passeport plein : {MAX_MAILLONS} maillons au plus")
            if self._instants_fournis not in (None, horodatage is not None):
                raise ErreurHippolyte("horodatage : à donner pour toutes les étapes ou pour aucune")
            self._instants_fournis = horodatage is not None
            instant = self._instant() if horodatage is None else horodatage
            precedent = self._maillons[-1].hash_maillon if self._maillons else GENESE
            maillon = MaillonCustody(len(self._maillons), etape, empreinte, instant, precedent,
                                     hacher_maillon(precedent, etape, empreinte, instant))
            self._maillons.append(maillon)
            return maillon

    def sceller(self) -> PasseportHippolyte:
        """Rend le passeport signé, ou lève `ScellementRefuse` : rien n'est signé sans les quatre théorèmes."""
        with self._verrou:
            if self._scelle:
                raise ErreurHippolyte("passeport déjà scellé")
            preuve = prouver_custodie(self._maillons, self.etapes_obligatoires, self.etapes_interdites)
            if not preuve.certifiee:
                raise ScellementRefuse(preuve)
            racine = self._maillons[-1].hash_maillon
            champs = {"identifiant": self.identifiant, "scelle_le": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "etapes_obligatoires": self.etapes_obligatoires, "etapes_interdites": self.etapes_interdites,
                      "maillons": tuple(self._maillons), "racine": racine,
                      "certificat": CertificatCompletude(PASSEPORT_CERTIFIE_Z3, THEOREMES, preuve.solveur, racine)}
            passeport = PasseportHippolyte(**champs, signature=_signer(self._cle, PasseportHippolyte(**champs).corps()))
            self._scelle = True
            return passeport


# -------------------------------------------------------------------------------------------- vérification hors ligne
def _relire_chaine(passeport: PasseportHippolyte) -> list:
    """Une anomalie au plus par maillon : un maillon retouché est nommé, pas tous ceux qui le suivent."""
    anomalies, precedent = [], GENESE
    for rang, maillon in enumerate(passeport.maillons):
        if maillon.rang != rang or not hmac.compare_digest(maillon.hash_precedent, precedent):
            anomalies.append(_anomalie(CHAINE_ROMPUE, "ce maillon ne suit pas celui qui le précède", rang))
        elif not hmac.compare_digest(maillon.hash_maillon, maillon.recalculer()):
            anomalies.append(_anomalie(MAILLON_ALTERE, "le SHA-256 recalculé diffère de celui inscrit", rang))
        precedent = maillon.hash_maillon
    if not hmac.compare_digest(passeport.racine, precedent):
        anomalies.append(_anomalie(RACINE_DIFFERENTE, "la racine n'est pas le dernier maillon : début ou fin coupés"))
    return anomalies


def _relire_certificat(passeport: PasseportHippolyte, rejouer_z3: bool) -> list:
    certificat, maillons = passeport.certificat, passeport.maillons
    anomalies = []
    if (certificat.verdict, certificat.theoremes, certificat.racine) != (PASSEPORT_CERTIFIE_Z3, THEOREMES,
                                                                        passeport.racine):
        anomalies.append(_anomalie(CERTIFICAT_INVALIDE, "le certificat ne porte pas les quatre théorèmes sur cette "
                                                        "chaîne"))
    politique = (passeport.etapes_obligatoires, passeport.etapes_interdites)
    lecture = controler_politique([m.etape for m in maillons], [m.horodatage_monotone for m in maillons], *politique)
    anomalies += [anomalie for nom in THEOREMES for anomalie in lecture[nom]]
    if rejouer_z3 and not anomalies and not prouver_custodie(maillons, *politique).certifiee:
        anomalies.append(_anomalie(CERTIFICAT_INVALIDE, "Z3 ne retrouve pas la preuve"))
    return anomalies


def verifier_passeport_hors_ligne(passeport_donnees: dict | str | bytes, cle_secrete: bytes, *, etapes_attendues=None,
                                  rejouer_z3: bool = False) -> dict:
    """Vérifie un passeport (dictionnaire ou texte JSON) sans réseau ni Z3. `valide` n'est vrai que si le format, la
    chaîne SHA-256, la signature et le certificat tiennent tous. Un passeport abîmé rend un verdict ; seule une clé
    ou une option inutilisable lève `ErreurHippolyte`.
    `etapes_attendues` : politique du vérificateur ; ces étapes doivent être obligatoires dans le passeport, dans cet
    ordre. Sans elle, un passeport signé sous une politique plus lâche est valide : lire `etapes_obligatoires`."""
    debut = time.perf_counter_ns()
    cle = _cle_valide(cle_secrete)
    attendues = None if etapes_attendues is None else _etapes(etapes_attendues, "etapes_attendues")
    controles, anomalies, passeport = dict.fromkeys(CONTROLES, False), [], None
    try:
        if isinstance(passeport_donnees, (str, bytes)):
            code = JSON_CORROMPU
            passeport_donnees = lire_json(passeport_donnees)
        code = FORMAT_INVALIDE
        passeport = PasseportHippolyte.depuis_dict(passeport_donnees)
    except ErreurHippolyte as exc:
        anomalies.append(_anomalie(code, str(exc)))
    if passeport is not None:
        chaine = _relire_chaine(passeport)
        signee = hmac.compare_digest(passeport.signature, _signer(cle, passeport.corps()))
        certificat = _relire_certificat(passeport, rejouer_z3)
        controles.update(format=True, chaine_sha256=not chaine, signature_hmac=signee, certificat=not certificat)
        anomalies += chaine
        if not signee:
            anomalies.append(_anomalie(SIGNATURE_INVALIDE, "contenu modifié après le scellement, ou autre clé"))
        anomalies += certificat
        if attendues is not None:
            restantes = iter(passeport.etapes_obligatoires)
            if not all(nom in restantes for nom in attendues):      # sous-suite : l'itérateur ne revient pas en arrière
                anomalies.append(_anomalie(POLITIQUE_INSUFFISANTE, "la politique scellée n'exige pas toutes les étapes "
                                                                   "attendues, dans cet ordre"))
    valide = passeport is not None and all(controles.values()) and not anomalies
    rendu = {"valide": valide, "verdict": PASSEPORT_VALIDE if valide else PASSEPORT_REJETE,
             "motif": anomalies[0]["code"] if anomalies else None, "controles": controles, "anomalies": anomalies}
    if valide:                                           # rien d'un passeport rejeté n'est redonné comme un fait
        rendu |= {"identifiant": passeport.identifiant, "scelle_le": passeport.scelle_le,
                  "etapes": [m.etape for m in passeport.maillons],
                  "etapes_obligatoires": list(passeport.etapes_obligatoires), "racine": passeport.racine}
    rendu["duree_ms"] = round((time.perf_counter_ns() - debut) / 1e6, 3)
    return rendu


# --------------------------------------------------------------------------------------------- clé, banc, outil MCP
def chemin_cle() -> Path:
    return Path(os.environ.get(VARIABLE_CLE_CHEMIN) or Path.home() / ".usine-gnj" / "hippolyte.cle")


def charger_cle(creer: bool = False) -> bytes:
    """Clé en hexadécimal, prise dans l'environnement, sinon dans un fichier hors du dépôt. Elle n'est créée qu'au
    premier scellement : une clé neuve à la vérification ferait passer tout passeport pour un faux."""
    brut = os.environ.get(VARIABLE_CLE)
    chemin = None if brut else chemin_cle()              # un compte de service n'a pas toujours de dossier personnel
    if chemin and creer and not chemin.exists():
        chemin.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError), os.fdopen(
                os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as flux:
            flux.write(secrets.token_hex(TAILLE_CLE) + "\n")
    for _ in range(50):                                  # un autre programme est peut-être en train de l'écrire
        if brut:
            break
        try:
            brut = chemin.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise ErreurHippolyte(f"clé de signature absente ({VARIABLE_CLE} ou {VARIABLE_CLE_CHEMIN})") from None
        except (OSError, ValueError) as exc:
            raise ErreurHippolyte(f"clé de signature illisible ({type(exc).__name__})") from None
        if not brut:
            time.sleep(0.01)
    try:
        return _cle_valide(bytes.fromhex(brut or ""))
    except ErreurHippolyte:
        raise
    except ValueError:
        raise ErreurHippolyte("clé de signature illisible : hexadécimal attendu") from None


def _quantiles(durees_ns: list) -> dict:
    durees = sorted(duree / 1e6 for duree in durees_ns)
    return {"p50_ms": round(statistics.median(durees), 3), "p95_ms": round(durees[int(0.95 * (len(durees) - 1))], 3)}


def executer_banc_hippolyte(iterations: int = 200) -> dict:
    """Latence d'un scellement (quatre étapes de 1 Ko enregistrées, preuve Z3 et signature) et d'une vérification
    hors ligne depuis le texte JSON. Le chargement de Z3, une fois par processus, n'est pas compté."""
    _entier(iterations, "iterations", 100_000)
    if not iterations:
        raise ErreurHippolyte("iterations : au moins une")
    cle, charge = secrets.token_bytes(TAILLE_CLE), b"x" * 1_024
    scellements, verifications, valides = [], [], 0
    for tour in range(iterations + 1):
        debut = time.perf_counter_ns()
        constructeur = ConstructeurPasseportHippolyte(f"banc-{tour}", cle)
        for etape in ETAPES_OBLIGATOIRES:
            constructeur.enregistrer(etape, charge)
        texte = constructeur.sceller().vers_json()
        milieu = time.perf_counter_ns()
        rendu = verifier_passeport_hors_ligne(texte, cle)
        fin = time.perf_counter_ns()
        if tour:                                         # le premier tour charge Z3
            scellements.append(milieu - debut)
            verifications.append(fin - milieu)
            valides += rendu["valide"]
    scellement, verification = _quantiles(scellements), _quantiles(verifications)
    return {"iterations": iterations, "maillons": len(ETAPES_OBLIGATOIRES), "octets_json": len(texte),
            "scellement": scellement, "verification": verification, "valides": valides, "budget_p50_ms": BUDGET_MS,
            "conforme": valides == iterations and max(scellement["p50_ms"], verification["p50_ms"]) < BUDGET_MS}


def _sceller_contenu(contenu: dict) -> dict:
    connus = {"identifiant", "etapes", "etapes_obligatoires", "etapes_interdites"}
    if set(contenu) - connus or not {"identifiant", "etapes"} <= set(contenu):
        raise ErreurHippolyte("contenu_json : `identifiant` et `etapes`, au besoin `etapes_obligatoires` et "
                              "`etapes_interdites`")
    if type(contenu["etapes"]) is not list:
        raise ErreurHippolyte("etapes : liste attendue")
    politique = {champ: contenu[champ] for champ in ("etapes_obligatoires", "etapes_interdites") if champ in contenu}
    constructeur = ConstructeurPasseportHippolyte(contenu["identifiant"], charger_cle(creer=True), **politique)
    for brut in contenu["etapes"]:
        if type(brut) is not dict or "etape" not in brut or set(brut) - {"etape", "donnees", "empreinte",
                                                                         "horodatage"}:
            raise ErreurHippolyte("chaque étape porte `etape`, `donnees` ou `empreinte`, au besoin `horodatage`")
        constructeur.enregistrer(**brut)
    try:
        return {"statut": PASSEPORT_CERTIFIE_Z3, "passeport": constructeur.sceller().vers_dict()}
    except ScellementRefuse as refus:
        return refus.preuve.vers_dict()


def sceller_passeport_hippolyte(mode: str = "sceller", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace."""
    if mode not in MODES:
        raise ErreurHippolyte(f"mode inconnu : {' ou '.join(MODES)} attendu")
    if mode == "sceller":
        return _canonique(_sceller_contenu(contenu_json if type(contenu_json) is dict else lire_json(contenu_json)))
    donnees, attendues = contenu_json, None
    if type(donnees) is dict and "passeport" in donnees:
        if set(donnees) - {"passeport", "etapes_attendues"}:
            raise ErreurHippolyte("contenu_json : `passeport`, au besoin `etapes_attendues`")
        donnees, attendues = donnees["passeport"], donnees.get("etapes_attendues")
    return _canonique(verifier_passeport_hors_ligne(donnees, charger_cle(), etapes_attendues=attendues,
                                                    rejouer_z3=True))


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Ceinture d'Hippolyte (v1.59) : vérifie un passeport hors ligne. "
                                                    f"Clé : {VARIABLE_CLE} (hexadécimal) ou {VARIABLE_CLE_CHEMIN}.")
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--verifier", metavar="FICHIER", help="passeport JSON à vérifier")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    analyseur.add_argument("--attendues", metavar="A,B,C", help="étapes que le vérificateur exige, dans l'ordre")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):            # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if options.banc:
            rendu = executer_banc_hippolyte()
            reussi = rendu["conforme"]
        else:
            rendu = verifier_passeport_hors_ligne(
                Path(options.verifier).read_bytes(), charger_cle(),
                etapes_attendues=options.attendues.split(",") if options.attendues else None)
            reussi = rendu["valide"]
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    except (ErreurHippolyte, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
