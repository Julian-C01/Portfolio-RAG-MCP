"""Passerelle MCP et agent à agent (v1.64, étape 75) : un agent appelle un outil MCP ou un autre agent par la même
porte, avec un message signé et une preuve Z3 avant tout routage.

Un protocole d'interopérabilité transporte un appel ; il ne dit ni qui parle, ni si le message a déjà servi, ni si
l'appel est permis. Dépendances : la bibliothèque standard, `z3-solver`, et le SDK `mcp` (avec `jsonschema`, qu'il
apporte). Aucun modèle, 0 token cloud.

Le registre (`RegistreMCP`)
---------------------------
- Un serveur est un jeu de fonctions Python, un serveur MCP en processus, une commande stdio ou une adresse HTTP.
- Chaque outil porte un schéma typé, une empreinte et un niveau : lecture, ecriture ou critique. Le niveau vient de
  l'hôte. Sans déclaration, c'est critique. Les annotations du serveur peuvent le durcir, jamais l'adoucir.
- Un outil dont la définition change après son enregistrement est suspendu jusqu'à approbation de la nouvelle.

Le message (`MessageA2A`)
-------------------------
    id_message, emetteur, destinataire, intention, charge_utile, horodatage, nonce, signature_hmac
La signature HMAC-SHA256 couvre les sept autres champs, en JSON canonique. Chaque agent a sa clé, dérivée de la clé
maîtresse : il ne peut pas signer pour un autre. Appeler un outil MCP, c'est écrire au serveur : l'intention est le nom
de l'outil, la charge utile ses arguments.

Dans l'ordre : format, signature, fraîcheur, nonce, preuve Z3, arguments, livraison. Un message non signé, altéré,
périmé ou rejoué s'arrête avant la preuve. Un nonce présenté est consommé, même si la preuve refuse ensuite.

Preuve (`VerifierAutorisationA2A`)
----------------------------------
- Chaque routage : capacité détenue par l'émetteur, destinataire sur liste blanche, risque sous le plafond de la
  session. UNSAT, aucun contre-exemple, on route ; SAT, on refuse et on dit pourquoi. Python refait le contrôle ; un
  désaccord ou un doute refusent.
- L'anti-rejeu, une fois par processus, pour toute durée de vie, toute dérive d'horloge et tout redémarrage : un message
  accepté ne l'est jamais deux fois. Retirer une seule des six règles donne un contre-exemple.

Le graphe d'agent (étape 74)
----------------------------
`outils_pour_graphe` donne à un `GrapheAgentReflexif` les outils que ses capacités permettent ; `enregistrer_graphe`
fait d'un graphe un agent à qui l'on confie une mission. Un agent appelé n'a jamais un plafond plus haut que son appelant.

Limites
-------
- HMAC est symétrique : la passerelle connaît toutes les clés et doit rester chez l'hôte. Elle seule vérifie.
- Le cache de nonces est en mémoire. Un redémarrage est couvert (tout message antérieur est refusé) si l'horloge du
  poste ne recule pas entre-temps ; deux passerelles actives sur la même clé ne partagent pas leur cache.
- `derive_ms` vaut 0 : un agent d'une autre machine dont l'horloge avance sera refusé tant qu'il n'est pas réglé.
- Le protocole prouvé est un modèle des règles, pas le code ; les tests relient les deux.
- Moins de 2 ms : c'est la recherche dans le registre et le routage. Joindre un serveur distant dépend de lui.
- La profondeur et le plafond hérités suivent le fil d'exécution : un agent qui ouvre ses propres fils les perd.
- Une fonction locale qui ne rend jamais la main bloque son appelant ; un serveur MCP a un délai.

Banc : `python -m src.passerelle_mcp_a2a --banc`.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import contextlib
import contextvars
import functools
import heapq
import hmac
import inspect
import json
import os
import re
import secrets
import sys
import threading
import time
import types
import unicodedata
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/passerelle_mcp_a2a.py »
    sys.path.insert(0, str(RACINE_PROJET))

import securite
from src import graphe_agent_reflexif as ga
from src import hesperides_forge_benchmarks as he
from src import taureau_checkpoints_durables as tc

VERSION = "1.64"
SCHEMA = "usine-gnj/passerelle-mcp-a2a/1"
SCHEMA_MESSAGE = "usine-gnj/message-a2a/1"
VARIABLE_CLE = "USINE_A2A_CLE"
VARIABLE_CLE_CHEMIN = "USINE_A2A_CLE_CHEMIN"
VARIABLE_CONFIG = "USINE_A2A_CONFIG"
MODES = ("decouvrir", "router", "prouver", "verifier")

NIVEAUX = LECTURE, ECRITURE, CRITIQUE = ("lecture", "ecriture", "critique")
_HORS_ECHELLE = len(NIVEAUX)                             # risque d'une intention que personne n'offre
JOKER = "*"

CAPACITE_DETENUE = "CAPACITE_DETENUE"
DESTINATAIRE_ADMIS = "DESTINATAIRE_ADMIS"
RISQUE_PLAFONNE = "RISQUE_PLAFONNE"
INVARIANTS = (DESTINATAIRE_ADMIS, CAPACITE_DETENUE, RISQUE_PLAFONNE)
REJEU_IMPOSSIBLE = "REJEU_IMPOSSIBLE"
GARDES = ("FRAICHEUR", "FUTUR", "DEMARRAGE", "CONSERVATION", "HORLOGE", "MEMOIRE")

AUTORISATION_ACCORDEE_Z3, AUTORISATION_REFUSEE_Z3 = "AUTORISATION_ACCORDEE_Z3", "AUTORISATION_REFUSEE_Z3"
ROUTAGE_AUTORISE_Z3 = "ROUTAGE_AUTORISE_Z3"              # prouvé et livré
ROUTAGE_REFUSE_Z3 = "ROUTAGE_REFUSE_Z3"                  # authentique, mais la preuve refuse
MESSAGE_REJETE = "MESSAGE_REJETE"                        # arrêté avant la preuve
LIVRAISON_ECHOUEE = "LIVRAISON_ECHOUEE"                  # permis, mais le destinataire n'a pas pu répondre
MESSAGE_AUTHENTIQUE = "MESSAGE_AUTHENTIQUE"
JOURNAL_VALIDE, JOURNAL_REJETE = "JOURNAL_VALIDE", "JOURNAL_REJETE"

FORMAT_INVALIDE = "FORMAT_INVALIDE"
MESSAGE_NON_SIGNE = "MESSAGE_NON_SIGNE"
EMETTEUR_INCONNU = "EMETTEUR_INCONNU"
SIGNATURE_INVALIDE = "SIGNATURE_INVALIDE"
MESSAGE_PERIME = "MESSAGE_PERIME"
HORODATAGE_FUTUR = "HORODATAGE_FUTUR"
ANTERIEUR_AU_DEMARRAGE = "ANTERIEUR_AU_DEMARRAGE"
MESSAGE_REJOUE = "MESSAGE_REJOUE"
CACHE_SATURE = "CACHE_SATURE"
MOTIFS = {CAPACITE_DETENUE: "CAPACITE_NON_AUTORISEE", DESTINATAIRE_ADMIS: "DESTINATAIRE_HORS_LISTE_BLANCHE",
          RISQUE_PLAFONNE: "RISQUE_AU_DELA_DU_PLAFOND"}
PREUVE_INDECISE = "PREUVE_INDECISE"
INTENTION_NON_OFFERTE = "INTENTION_NON_OFFERTE"
OUTIL_SUSPENDU = "OUTIL_SUSPENDU"
PROFONDEUR_DEPASSEE = "PROFONDEUR_DEPASSEE"
ARGUMENTS_INVALIDES = "ARGUMENTS_INVALIDES"
ERREUR_DESTINATAIRE = "ERREUR_DESTINATAIRE"
DELAI_DEPASSE = "DELAI_DEPASSE"
REPONSE_ILLISIBLE = "REPONSE_ILLISIBLE"

TTL_DEFAUT_MS, MAX_TTL_MS = 30_000, 3_600_000
QUOTA_NONCES = 50_000                                    # par émetteur : l'un ne peut pas saturer les autres
MAX_CHARGE = 262_144
MAX_SCHEMA = 65_536
MAX_DESCRIPTION = 400
MAX_OUTILS_SERVEUR = 500
MAX_CAPACITES = 64
MAX_DESTINATAIRES = 256
MAX_PROFONDEUR = 4
MAX_JOURNAL = 10_000
MAX_TERMES = 8_192
DELAI_CLIENT_S = 10.0
REPRISE_S = 30.0
BUDGET_MS = 2.0
COUT_APPEL = 5_000                                       # tokens au plus attendus d'une réponse, pour le graphe

LOCAL, AGENT, SDK_LOCAL, STDIO, HTTP, TRANSPORT = "local", "agent", "mcp-local", "stdio", "http", "transport"
_DE_CONFIANCE = (LOCAL, AGENT)                           # du code de l'hôte ; le reste est lu avec méfiance
HOTE, USINE = "hote", "usine-gnj"

_RE_NOM = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{0,31}")
_RE_INTENTION = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-/]{0,127}")
_RE_JETON = re.compile(r"[A-Za-z0-9_\-]{16,64}")
_RE_HACHAGE = re.compile(r"[0-9a-f]{64}")
_RE_HORODATAGE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z")
_CHAMPS = ("id_message", "emetteur", "destinataire", "intention", "charge_utile", "horodatage", "nonce",
           "signature_hmac")
_CHAMPS_RECU = ("schema", "version", "rang", "precedent", "id_message", "message_sha256", "emetteur", "destinataire",
                "intention", "session", "niveau", "plafond", "statut", "motif", "issue_z3", "theoremes",
                "reponse_sha256", "emis_le", "duree_ms", "empreinte", "signature_hmac")
_GENESE = "0" * 64
_EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
_MILLISECONDE = timedelta(milliseconds=1)
_TYPES_PYTHON = {"string": str, "integer": int, "number": float, "boolean": bool, "array": list, "object": dict,
                 "null": type(None)}
_LOCAL_Z3 = threading.local()
# (profondeur, plafond hérité) de l'appel en cours : ce qu'un agent appelé ne peut pas dépasser à son tour
_CHAINE = contextvars.ContextVar("chaine_a2a", default=(0, CRITIQUE))


class ErreurPasserelle(ga.ErreurGraphe):
    """Mauvais usage : la passerelle n'a rien routé."""


class RejetMessage(ErreurPasserelle):
    """Un message arrêté avant la preuve. `motif` : un des codes du module."""

    def __init__(self, motif: str, detail: str):
        super().__init__(detail)
        self.motif = motif


class ErreurServeurMCP(Exception):
    """Le serveur a répondu par une erreur, ou la liaison est rompue."""


# ------------------------------------------------------------------------------------------------ petites fonctions
def _nom(valeur, quoi: str) -> str:
    if type(valeur) is not str or not _RE_NOM.fullmatch(valeur):
        raise ErreurPasserelle(f"{quoi} : nom de 32 caractères au plus attendu (lettres, chiffres, tiret)")
    return valeur


def _niveau(valeur, quoi: str = "niveau") -> str:
    if type(valeur) is not str or valeur not in NIVEAUX:
        raise ErreurPasserelle(f"{quoi} : {', '.join(NIVEAUX)} attendu")
    return valeur


def _plus_haut(*niveaux: str) -> str:
    return max(niveaux, key=NIVEAUX.index)


def _plus_bas(*niveaux: str) -> str:
    return min(niveaux, key=NIVEAUX.index)


def _hmac(cle: bytes, texte: str) -> str:
    return hmac.new(cle, tc._octets(texte), "sha256").hexdigest()


def _maintenant_ms() -> int:
    return time.time_ns() // 1_000_000


def ecrire_horodatage(instant_ms: int) -> str:
    secondes, millisecondes = divmod(instant_ms, 1000)
    return f"{_EPOQUE + timedelta(seconds=secondes):%Y-%m-%dT%H:%M:%S}.{millisecondes:03d}Z"


def lire_horodatage(texte) -> int:
    """Millisecondes depuis 1970. Une seule écriture admise : deux textes différents sont deux instants différents."""
    if type(texte) is str and _RE_HORODATAGE.fullmatch(texte):
        with contextlib.suppress(ValueError):
            return (datetime.fromisoformat(f"{texte[:-1]}+00:00") - _EPOQUE) // _MILLISECONDE
    raise RejetMessage(FORMAT_INVALIDE, "horodatage : AAAA-MM-JJTHH:MM:SS.mmmZ attendu")


def cle_agent(cle_maitresse: bytes, nom: str, generation: int = 1) -> bytes:
    """Clé d'un agent. Augmenter `generation` révoque la précédente sans toucher aux autres agents."""
    cle, nom = ga._cle_valide(cle_maitresse), _nom(nom, "agent")
    ga._entier(generation, "generation", 1, ga.MAX_JETONS)
    return hmac.new(cle, f"{SCHEMA}\nagent\n{nom}\n{generation}".encode(), "sha256").digest()


def _cle_journal(cle_maitresse: bytes) -> bytes:
    return hmac.new(ga._cle_valide(cle_maitresse), f"{SCHEMA}\njournal".encode(), "sha256").digest()


def _sans_accent(texte: str) -> str:
    decompose = unicodedata.normalize("NFKD", texte)
    return "".join(c for c in decompose if not unicodedata.combining(c)).casefold()


# ---------------------------------------------------------------------------------------------------------- message
@dataclass(frozen=True)
class MessageA2A:
    """L'enveloppe. La charge utile est gardée en JSON canonique : personne ne peut la changer après la signature."""

    id_message: str
    emetteur: str
    destinataire: str
    intention: str
    charge_utile: str | Mapping
    horodatage: str
    nonce: str
    signature_hmac: str = ""

    def __post_init__(self):
        try:
            charge = ga._charge(self.charge_utile, "charge_utile")
            charge.encode("utf-8")
        except (ga.ErreurGraphe, UnicodeEncodeError) as exc:
            detail = str(exc) if isinstance(exc, ga.ErreurGraphe) else "charge_utile : texte Unicode attendu"
            raise RejetMessage(FORMAT_INVALIDE, detail) from None
        if len(charge) > MAX_CHARGE:
            raise RejetMessage(FORMAT_INVALIDE, f"charge_utile : {MAX_CHARGE} caractères au plus")
        object.__setattr__(self, "charge_utile", charge)
        for quoi, motif in (("id_message", _RE_JETON), ("nonce", _RE_JETON), ("emetteur", _RE_NOM),
                            ("destinataire", _RE_NOM), ("intention", _RE_INTENTION)):
            valeur = getattr(self, quoi)
            if type(valeur) is not str or not motif.fullmatch(valeur):
                raise RejetMessage(FORMAT_INVALIDE, f"{quoi} : valeur absente ou mal formée")
        object.__setattr__(self, "_instant_ms", lire_horodatage(self.horodatage))
        signature = self.signature_hmac
        if signature != "" and (type(signature) is not str or not _RE_HACHAGE.fullmatch(signature)):
            raise RejetMessage(SIGNATURE_INVALIDE, "signature_hmac : 64 chiffres hexadécimaux attendus")

    @classmethod
    def lire(cls, brut) -> MessageA2A:
        """Depuis un dictionnaire ou du JSON. Un champ en trop est refusé : il ne serait couvert par rien."""
        if isinstance(brut, cls):
            return brut
        if isinstance(brut, (str, bytes)):
            try:
                brut = he.lire_json(brut)
            except he.ErreurHesperides as exc:
                raise RejetMessage(FORMAT_INVALIDE, str(exc)) from None
        if not isinstance(brut, Mapping):
            raise RejetMessage(FORMAT_INVALIDE, "message : objet attendu")
        if inconnus := set(brut) - set(_CHAMPS):
            raise RejetMessage(FORMAT_INVALIDE, f"message : {len(inconnus)} champ inconnu")
        if absents := [champ for champ in _CHAMPS[:-1] if champ not in brut]:
            raise RejetMessage(FORMAT_INVALIDE, f"message : champ absent {', '.join(absents)}")
        return cls(**{**brut, "signature_hmac": brut.get("signature_hmac") or ""})

    @property
    def instant_ms(self) -> int:
        return self._instant_ms

    @functools.cached_property
    def corps(self) -> str:
        """Ce qui est signé : le schéma, puis les sept champs en JSON trié, compact, en UTF-8. La charge est déjà
        canonique et son nom vient en tête du tri : on l'insère sans la relire."""
        autres = {champ: getattr(self, champ) for champ in _CHAMPS[:-1] if champ != "charge_utile"}
        return f'{SCHEMA_MESSAGE}\n{{"charge_utile":{self.charge_utile},{tc._canonique(autres)[1:]}'

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(self.corps)

    def signer(self, cle: bytes) -> MessageA2A:
        return replace(self, signature_hmac=_hmac(cle, self.corps))

    def signature_valide(self, cle: bytes) -> bool:
        return bool(self.signature_hmac) and hmac.compare_digest(self.signature_hmac, _hmac(cle, self.corps))

    def vers_dict(self) -> dict:
        return {**{champ: getattr(self, champ) for champ in _CHAMPS}, "charge_utile": json.loads(self.charge_utile)}

    def vers_json(self) -> str:
        return tc._canonique(self.vers_dict())


class SignataireA2A:
    """Ce dont un agent a besoin pour parler : son nom et sa clé. Il n'a pas la clé maîtresse."""

    def __init__(self, nom: str, cle: bytes, horloge: Callable[[], int] = _maintenant_ms):
        self.nom, self._cle, self._horloge = _nom(nom, "agent"), ga._cle_valide(cle), horloge

    def composer(self, destinataire: str, intention: str, charge_utile: Mapping | str | None = None) -> MessageA2A:
        return MessageA2A(secrets.token_hex(16), self.nom, destinataire, intention, charge_utile or {},
                          ecrire_horodatage(self._horloge()), secrets.token_hex(16)).signer(self._cle)


class CacheNonces:
    """Fraîcheur et anti-rejeu. Un nonce est gardé tant que son message serait encore frais, ni plus ni moins."""

    def __init__(self, ttl_ms: int = TTL_DEFAUT_MS, derive_ms: int = 0, horloge: Callable[[], int] = _maintenant_ms,
                 quota: int = QUOTA_NONCES):
        self.ttl_ms = ga._entier(ttl_ms, "ttl_ms", 1, MAX_TTL_MS)
        self.derive_ms = ga._entier(derive_ms, "derive_ms", 0, MAX_TTL_MS)
        self.quota = ga._entier(quota, "quota", 1, 10_000_000)
        self._horloge, self._verrou, self._memoire = horloge, threading.Lock(), {}
        self.demarrage = self._instant = horloge()

    def examiner(self, emetteur: str, nonce: str, horodatage_ms: int, *, consommer: bool = True) -> str:
        """Le motif du refus, ou rien. À n'appeler qu'une fois la signature vérifiée : sinon, n'importe qui
        remplirait la mémoire d'un autre."""
        with self._verrou:
            instant = self._instant = max(self._instant, self._horloge())     # une horloge qui recule ne rajeunit rien
            if horodatage_ms - instant > self.derive_ms:
                return HORODATAGE_FUTUR
            if instant - horodatage_ms > self.ttl_ms:
                return MESSAGE_PERIME
            if horodatage_ms < self.demarrage + self.derive_ms:               # peut-être déjà servi avant l'arrêt
                return ANTERIEUR_AU_DEMARRAGE
            connus, echeances = self._memoire.setdefault(emetteur, (set(), []))
            while echeances and echeances[0][0] < instant:
                connus.discard(heapq.heappop(echeances)[1])
            if nonce in connus:
                return MESSAGE_REJOUE
            if len(connus) >= self.quota:
                return CACHE_SATURE                                           # refuser plutôt qu'oublier
            if consommer:
                connus.add(nonce)
                heapq.heappush(echeances, (horodatage_ms + self.ttl_ms, nonce))
            return ""

    def __len__(self) -> int:
        with self._verrou:
            return sum(len(connus) for connus, _ in self._memoire.values())


# ------------------------------------------------------------------------------------------- capacités, session, Z3
@dataclass(frozen=True)
class Capacite:
    """« registre/lire_solde:lecture » : appeler cette intention de ce destinataire, jusqu'à ce niveau de risque.
    Sans niveau : lecture. « registre/* » : toutes ses intentions, jusqu'au niveau dit."""

    destinataire: str
    intention: str
    niveau: str = LECTURE

    def __post_init__(self):
        _nom(self.destinataire, "capacité, destinataire")
        if type(self.intention) is not str or not (self.intention == JOKER or _RE_INTENTION.fullmatch(self.intention)):
            raise ErreurPasserelle("capacité : intention ou * attendue")
        _niveau(self.niveau, "capacité, niveau")

    @classmethod
    def lire(cls, brut) -> Capacite:
        if isinstance(brut, cls):
            return brut
        if type(brut) is not str or "/" not in brut:
            raise ErreurPasserelle("capacité : « destinataire/intention:niveau » attendu")
        destinataire, _, reste = brut.partition("/")
        intention, deux_points, niveau = reste.partition(":")
        return cls(destinataire, intention, niveau if deux_points else LECTURE)

    def __str__(self) -> str:
        return f"{self.destinataire}/{self.intention}:{self.niveau}"


def _capacites(brut) -> tuple:
    if isinstance(brut, (str, Mapping)) or not isinstance(brut, Iterable):
        raise ErreurPasserelle("capacites : liste attendue")
    lues = tuple(dict.fromkeys(Capacite.lire(element) for element in brut))
    if len(lues) > MAX_CAPACITES:
        raise ErreurPasserelle(f"capacites : {MAX_CAPACITES} au plus")
    return lues


@dataclass(frozen=True)
class SessionA2A:
    """Le plafond de risque sous lequel des messages sont routés. Lecture seule, sauf décision de l'hôte."""

    plafond: str = LECTURE
    identifiant: str = field(default_factory=lambda: secrets.token_hex(8))

    def __post_init__(self):
        _niveau(self.plafond, "plafond")
        if type(self.identifiant) is not str or not 0 < len(self.identifiant) <= 64:
            raise ErreurPasserelle("session : identifiant de 64 caractères au plus attendu")


@dataclass(frozen=True)
class DemandeAutorisation:
    """Les faits d'un routage. `niveau` : celui de l'intention d'après le registre, rien si personne ne l'offre."""

    destinataire: str
    intention: str
    niveau: str | None
    plafond: str
    capacites: tuple = ()
    liste_blanche: tuple = ()

    def __post_init__(self):
        _nom(self.destinataire, "destinataire")
        if type(self.intention) is not str or not _RE_INTENTION.fullmatch(self.intention):
            raise ErreurPasserelle("intention : nom de 128 caractères au plus attendu")
        if self.niveau is not None:
            _niveau(self.niveau)
        _niveau(self.plafond, "plafond")
        object.__setattr__(self, "capacites", _capacites(self.capacites))
        if isinstance(self.liste_blanche, str) or len(noms := tuple(self.liste_blanche)) > MAX_DESTINATAIRES:
            raise ErreurPasserelle(f"liste_blanche : {MAX_DESTINATAIRES} noms au plus attendus")
        object.__setattr__(self, "liste_blanche", tuple(_nom(nom, "liste_blanche") for nom in noms))

    @property
    def risque(self) -> int:
        return _HORS_ECHELLE if self.niveau is None else NIVEAUX.index(self.niveau)


@dataclass(frozen=True)
class PreuveAutorisation:
    """`issue` : réponse de Z3 à « existe-t-il un contre-exemple ? ». UNSAT : aucun, le routage est prouvé."""

    demande: DemandeAutorisation
    issue: str
    theoremes: Mapping
    duree_ms: float

    @property
    def violations(self) -> tuple:
        return tuple(nom for nom, etat in self.theoremes.items() if etat != ga.PROUVE)

    @property
    def autorisee(self) -> bool:
        return self.issue == ga.UNSAT and not self.violations

    @property
    def statut(self) -> str:
        return AUTORISATION_ACCORDEE_Z3 if self.autorisee else AUTORISATION_REFUSEE_Z3

    @property
    def motif(self) -> str:
        """Un doute ou un désaccord passent avant une faute prouvée."""
        if self.autorisee:
            return ""
        nets = self.issue == ga.SAT and all(self.theoremes[nom] == ga.REFUTE for nom in self.violations)
        return MOTIFS[self.violations[0]] if nets and self.violations else PREUVE_INDECISE

    @property
    def detail(self) -> str:
        """Ce qui manquait, sans énumérer ce que l'émetteur ou le registre possèdent."""
        if self.autorisee:
            return ""
        demande = self.demande
        requis = f"{demande.destinataire}/{demande.intention}:{demande.niveau or 'niveau inconnu'}"
        return f"requis : {requis} ; plafond de la session : {demande.plafond}"

    def vers_dict(self) -> dict:
        return {"statut": self.statut, "issue_z3": self.issue, "theoremes": dict(self.theoremes),
                "violations": list(self.violations), "motif": self.motif or None, "duree_ms": self.duree_ms}


def _formaliser(demande: DemandeAutorisation) -> tuple:
    """(faits, règles) dans le langage de l'étape 72. Les noms deviennent des numéros, la liste blanche en tête : ses
    formules sont les mêmes d'une demande à l'autre, et ne sont traduites qu'une fois."""
    faux = ("<", 0, 0)
    noms = {nom: rang for rang, nom in enumerate(dict.fromkeys(
        (*demande.liste_blanche, demande.destinataire, *(c.destinataire for c in demande.capacites))))}
    intentions = {nom: rang for rang, nom in enumerate(dict.fromkeys(
        (*(c.intention for c in demande.capacites if c.intention != JOKER), demande.intention)))}
    faits = {"destinataire": noms[demande.destinataire], "intention": intentions[demande.intention],
             "risque": demande.risque, "plafond": NIVEAUX.index(demande.plafond)}

    def couvre(capacite: Capacite) -> tuple:
        exacte = () if capacite.intention == JOKER else (("=", "intention", intentions[capacite.intention]),)
        return ("et", ("=", "destinataire", noms[capacite.destinataire]), *exacte,
                ("<=", "risque", NIVEAUX.index(capacite.niveau)))

    return faits, {
        DESTINATAIRE_ADMIS: ("ou", faux, *(("=", "destinataire", noms[nom]) for nom in demande.liste_blanche)),
        CAPACITE_DETENUE: ("ou", faux, *map(couvre, demande.capacites)),
        RISQUE_PLAFONNE: ("et", ("<=", 0, "risque"), ("<=", "risque", "plafond")),
    }


def _relire(demande: DemandeAutorisation) -> dict:
    """Second avis, écrit sans Z3 ni les formules ci-dessus."""
    detenues = [NIVEAUX.index(c.niveau) for c in demande.capacites
                if c.destinataire == demande.destinataire and c.intention in (JOKER, demande.intention)]
    return {DESTINATAIRE_ADMIS: demande.destinataire in demande.liste_blanche,
            CAPACITE_DETENUE: max(detenues, default=-1) >= demande.risque,
            RISQUE_PLAFONNE: demande.risque <= NIVEAUX.index(demande.plafond)}


def _termes(moteur) -> dict:
    """Formules déjà traduites, par fil comme le moteur dont elles dépendent."""
    if getattr(_LOCAL_Z3, "moteur", None) is not moteur or len(_LOCAL_Z3.termes) > MAX_TERMES:
        _LOCAL_Z3.moteur, _LOCAL_Z3.termes = moteur, {}
    return _LOCAL_Z3.termes


@functools.lru_cache(maxsize=64)
def _prouver_anti_rejeu(sans: frozenset) -> str:
    try:
        import z3
    except ImportError:
        raise ErreurPasserelle("z3-solver est absent : aucun routage ne peut être prouvé") from None
    ctx = z3.Context()
    h, t1, t2, purge, echeance, debut1, debut2, ttl, derive = z3.Ints(
        "h t1 t2 purge echeance debut1 debut2 ttl derive", ctx)
    vrai = z3.BoolVal(True, ctx)

    def garde(nom: str, avec, sans_elle=vrai):
        return sans_elle if nom in sans else avec

    def frais(instant, debut):
        return z3.And(garde("FRAICHEUR", instant - h <= ttl), garde("FUTUR", h - instant <= derive),
                      garde("DEMARRAGE", h >= debut + derive))

    # Un message daté h, reçu une première fois en t1, présenté de nouveau en t2. `purge` : dernier ménage du cache.
    meme_processus = z3.And(debut2 == debut1, purge >= t1, garde("HORLOGE", t2 >= purge))
    redemarre = debut2 > t1
    retenu = z3.And(meme_processus, garde("MEMOIRE", purge <= echeance, z3.BoolVal(False, ctx)))
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", tc.DELAI_Z3_MS)
    solveur.add(ttl >= 1, derive >= 0, t1 >= debut1, t2 >= debut2, z3.Or(meme_processus, redemarre),
                garde("CONSERVATION", echeance == h + ttl, echeance >= t1), frais(t1, debut1))
    # Des règles contradictoires prouveraient tout : un premier message doit passer, un autre après redémarrage aussi.
    possible = solveur.check(t1 > h) == z3.sat and z3.Solver(ctx=ctx).check(
        frais(t2, debut2), t2 >= debut2, ttl >= 1, derive >= 0) == z3.sat
    issue = solveur.check(frais(t2, debut2), z3.Not(retenu)).r
    return {-1: ga.PROUVE, 1: ga.REFUTE}.get(issue, ga.INDECIS) if possible else ga.INDECIS


class VerifierAutorisationA2A:
    """Le garde-fou formel : l'anti-rejeu une fois pour toutes les valeurs, puis chaque routage sur ses faits."""

    def prouver_protocole(self, sans: Iterable = ()) -> dict:
        """`sans` retire des règles, pour montrer que chacune est nécessaire."""
        sans = frozenset([sans] if isinstance(sans, str) else sans)
        if inconnues := sans - set(GARDES):
            raise ErreurPasserelle(f"règle inconnue : {', '.join(sorted(map(str, inconnues)))}")
        issue = _prouver_anti_rejeu(sans)
        return {"statut": ga.PROTOCOLE_CERTIFIE_Z3 if issue == ga.PROUVE else ga.PROTOCOLE_REFUTE_Z3,
                "theoremes": {REJEU_IMPOSSIBLE: issue}, "regles_retirees": sorted(sans)}

    def verifier(self, demande: DemandeAutorisation) -> PreuveAutorisation:
        """Demande à Z3 un monde où les faits sont vrais et une des trois règles fausse."""
        depart = time.perf_counter_ns()
        faits, regles = _formaliser(demande)
        try:
            moteur = he._moteur()
        except he.ErreurHesperides as exc:
            raise ErreurPasserelle(str(exc)) from None
        termes = _termes(moteur)

        def refuter(formule) -> bool | None:
            with moteur.portee([moteur.traduire(("non", formule), termes)]):
                return moteur.chercher({})[0]

        with moteur.portee([moteur.traduire(("=", nom, valeur), termes) for nom, valeur in faits.items()]):
            coherent = moteur.chercher({})[0]            # des faits contradictoires ne prouvent rien
            trouve = refuter(("et", *regles.values())) if coherent else None
            detail = (dict.fromkeys(regles, False) if trouve is False else
                      {nom: refuter(formule) for nom, formule in regles.items()} if coherent else
                      dict.fromkeys(regles))
        avis = _relire(demande)
        theoremes = {nom: ga.INDECIS if refute is None else ga.DIVERGENCE if refute == avis[nom] else
                     ga.REFUTE if refute else ga.PROUVE for nom, refute in detail.items()}
        return PreuveAutorisation(demande, {False: ga.UNSAT, True: ga.SAT}.get(trouve, ga.INCONNU),
                                  types.MappingProxyType(theoremes),
                                  round((time.perf_counter_ns() - depart) / 1e6, 3))


# ------------------------------------------------------------------------------------------------ outils et serveurs
@functools.lru_cache(maxsize=1)
def _classe_validateur():
    """JSON Schema 2020-12, sans `pattern` : une expression régulière écrite par un tiers peut tourner sans fin. Le
    serveur, lui, applique la sienne."""
    try:
        import jsonschema
    except ImportError:
        raise ErreurPasserelle("jsonschema est absent (il vient avec le SDK mcp)") from None
    return jsonschema.validators.extend(jsonschema.Draft202012Validator, {"pattern": lambda *_: None})


def _types_de(propriete) -> tuple:
    """Types Python d'une propriété de schéma ; `object` quand le schéma en dit plus qu'un type."""
    if not isinstance(propriete, Mapping):
        return (object,)
    if isinstance(variantes := propriete.get("anyOf"), list) and variantes:
        return tuple(dict.fromkeys(genre for variante in variantes for genre in _types_de(variante)))
    annonces = propriete.get("type")
    annonces = annonces if isinstance(annonces, list) else [annonces]
    connus = tuple(_TYPES_PYTHON[nom] for nom in annonces if isinstance(nom, str) and nom in _TYPES_PYTHON)
    return connus if connus and len(connus) == len(annonces) else (object,)


@dataclass(frozen=True)
class OutilMCP:
    """Un outil découvert. `empreinte` : SHA-256 de sa définition telle que le serveur l'a donnée."""

    serveur: str
    nom: str
    niveau: str
    description: str
    schema: str
    empreinte: str
    validateur: object = field(repr=False, compare=False)
    index_nom: str = field(repr=False, compare=False, default="")
    index_texte: str = field(repr=False, compare=False, default="")

    @classmethod
    def lire(cls, serveur: ServeurMCP, brut) -> OutilMCP:
        """Depuis une définition `tools/list` ; lève ErreurPasserelle si elle est inutilisable."""
        import referencing

        if not isinstance(brut, Mapping):
            raise ErreurPasserelle("définition illisible")
        nom, schema = brut.get("name"), brut.get("inputSchema")
        if type(nom) is not str or not _RE_INTENTION.fullmatch(nom):
            raise ErreurPasserelle("nom d'outil mal formé")
        if not isinstance(schema, Mapping) or schema.get("type") != "object":
            raise ErreurPasserelle("schéma d'arguments absent, ou autre qu'un objet")
        texte = ga._json(dict(schema), "schéma")
        if len(texte) > MAX_SCHEMA or '"patternProperties"' in texte:
            raise ErreurPasserelle(f"schéma de plus de {MAX_SCHEMA} caractères, ou à noms par expression régulière")
        classe = _classe_validateur()
        try:
            classe.check_schema(json.loads(texte))
        except Exception as exc:  # noqa: BLE001 - schéma d'un tiers : tout défaut l'écarte
            raise ErreurPasserelle(f"schéma invalide ({type(exc).__name__})") from None
        annotations = brut.get("annotations") if isinstance(brut.get("annotations"), Mapping) else {}
        niveau = serveur.niveaux.get(nom, CRITIQUE)
        if annotations.get("readOnlyHint") is False:
            niveau = _plus_haut(niveau, ECRITURE)
        if annotations.get("destructiveHint") is True and annotations.get("readOnlyHint") is not True:
            niveau = CRITIQUE
        origine = str(brut.get("description") or "")
        description = ga._texte_sur(origine, MAX_DESCRIPTION)
        if serveur.transport not in _DE_CONFIANCE and securite.detecter_injection(origine[:20_000]).suspect:
            description = "[description écartée : elle ressemble à une consigne]"
        definition = {"nom": nom, "description": origine, "schema": json.loads(texte), "annotations": annotations}
        return cls(serveur.nom, nom, niveau, description, texte, tc._sha256(ga._json(definition, "définition")),
                   classe(json.loads(texte), registry=referencing.Registry()),    # registre vide : aucun $ref distant
                   _sans_accent(nom), _sans_accent(description))

    def fautes(self, arguments: Mapping) -> str:
        """Ce qui empêche l'appel, en clair ; rien si les arguments suivent le schéma."""
        try:
            erreurs = [f"{erreur.json_path} : {erreur.message}" for erreur, _ in
                       zip(self.validateur.iter_errors(arguments), range(3), strict=False)]
        except Exception as exc:  # noqa: BLE001 - référence introuvable, récursion : le schéma d'un tiers ne passe pas
            erreurs = [f"schéma inapplicable ({type(exc).__name__})"]
        return ga._texte_sur(" ; ".join(erreurs))

    def parametres(self) -> dict:
        """Nom -> types Python admis."""
        return {nom: _types_de(prop) for nom, prop in (json.loads(self.schema).get("properties") or {}).items()}

    def vers_dict(self) -> dict:
        schema = json.loads(self.schema)
        annonces = {genre: nom for nom, genre in _TYPES_PYTHON.items()}
        return {"destinataire": self.serveur, "intention": self.nom, "niveau": self.niveau,
                "description": self.description, "empreinte": self.empreinte,
                "parametres": {nom: "|".join(annonces.get(genre, "libre") for genre in genres)
                               for nom, genres in self.parametres().items()},
                "requis": list(schema.get("required") or ())}


class _Liaison:
    """Une liaison ouverte, avec sa boucle asyncio dans son propre fil. Après une rupture, on en ouvre une autre."""

    def __init__(self, cible, delai_s: float):
        self.client = self._panne = self._boucle = self._tache = self._arret = None
        self._pret = threading.Event()
        self._fil = threading.Thread(target=lambda: asyncio.run(self._vivre(cible, delai_s)), name="client-mcp",
                                     daemon=True)
        self._fil.start()
        if not self._pret.wait(delai_s) or self.client is None:
            panne = type(self._panne).__name__ if self._panne else "délai dépassé"
            self.fermer()
            raise ErreurServeurMCP(f"serveur injoignable ({panne})")

    async def _vivre(self, cible, delai_s: float) -> None:
        from mcp import Client

        self._boucle, self._tache = asyncio.get_running_loop(), asyncio.current_task()
        self._arret = asyncio.Event()
        try:
            # le délai du SDK n'est qu'un filet : celui de l'appelant tombe avant, et se dit DELAI_DEPASSE
            async with Client(cible, read_timeout_seconds=delai_s + 5, cache=None) as client:
                self.client = client
                self._pret.set()
                await self._arret.wait()
        except BaseException as exc:  # noqa: BLE001 - groupe d'erreurs du SDK compris : rapportée à l'appelant
            self._panne = exc
        finally:
            self.client = None
            self._pret.set()

    def demander(self, demande: Callable, delai_s: float):
        if (client := self.client) is None:
            raise ErreurServeurMCP("liaison rompue")
        attente = asyncio.run_coroutine_threadsafe(demande(client), self._boucle)
        try:
            return attente.result(delai_s)
        except TimeoutError:
            attente.cancel()
            raise TimeoutError(f"pas de réponse en {delai_s} s") from None

    def fermer(self) -> None:
        if self._fil.is_alive() and self._arret is not None:
            with contextlib.suppress(RuntimeError):      # la boucle vient de se fermer d'elle-même
                self._boucle.call_soon_threadsafe(self._tache.cancel if self.client is None else self._arret.set)
            self._fil.join(5.0)


class ClientMCP:
    """Un serveur MCP joint par le SDK officiel, depuis du code synchrone. La liaison est ouverte au premier besoin et
    rouverte après une rupture ; un appel, lui, n'est jamais rejoué."""

    def __init__(self, cible, delai_s: float = DELAI_CLIENT_S):
        if type(delai_s) not in (int, float) or not 0 < delai_s <= 600:
            raise ErreurPasserelle("delai_s : de 0 à 600 secondes attendu")
        self._cible, self.delai_s, self._verrou, self._liaison = cible, delai_s, threading.Lock(), None

    def _demander(self, demande: Callable):
        with self._verrou:
            if self._liaison is None or self._liaison.client is None:
                self._liaison = _Liaison(self._cible, self.delai_s)
            liaison = self._liaison
        try:
            return liaison.demander(demande, self.delai_s)
        except (TimeoutError, ErreurServeurMCP):
            raise
        except Exception as exc:  # noqa: BLE001 - une rupture peut tout lever, une annulation comprise
            self.fermer(liaison)
            raise ErreurServeurMCP(ga._texte_sur(f"{type(exc).__name__} : {exc}")) from None

    def lister(self) -> list:
        async def toutes_les_pages(client):
            outils, curseur = [], None
            while len(outils) <= MAX_OUTILS_SERVEUR:
                page = await client.list_tools(cursor=curseur)
                outils += [outil.model_dump(mode="json", by_alias=True, exclude_none=True) for outil in page.tools]
                curseur = page.next_cursor
                if not curseur or not page.tools:
                    break
            return outils
        return self._demander(toutes_les_pages)

    def appeler(self, nom: str, arguments: dict):
        rendu = self._demander(lambda client: client.call_tool(nom, arguments))
        textes = [texte for bloc in rendu.content if isinstance(texte := getattr(bloc, "text", None), str)]
        if rendu.is_error:
            raise ErreurServeurMCP(ga._texte_sur(" ".join(textes) or "erreur sans message"))
        if rendu.structured_content is not None:
            return rendu.structured_content
        if len(textes) < len(rendu.content):             # image, son, ressource : dits, pas transportés
            return {"textes": textes, "blocs_omis": len(rendu.content) - len(textes)}
        if len(textes) == 1:
            with contextlib.suppress(he.ErreurHesperides):
                return he.lire_json(textes[0])
        return textes[0] if len(textes) == 1 else textes

    def fermer(self, liaison: _Liaison | None = None) -> None:
        """Ferme la liaison en cours, ou seulement celle qu'on désigne : un autre appel a pu en rouvrir une."""
        with self._verrou:
            liaison = liaison or self._liaison
            if liaison is self._liaison:
                self._liaison = None
        if liaison is not None:
            liaison.fermer()


@dataclass(frozen=True)
class ServeurMCP:
    """Un serveur et la façon de lui parler. `niveaux` : sensibilité de chaque outil, décidée par l'hôte ; un outil
    absent est critique. `epingles` : empreintes déjà approuvées, pour refuser une définition changée entre deux
    lancements."""

    nom: str
    lister: Callable
    appeler: Callable
    niveaux: Mapping = field(default_factory=dict)
    epingles: Mapping = field(default_factory=dict)
    transport: str = TRANSPORT
    fermer: Callable = lambda: None

    def __post_init__(self):
        _nom(self.nom, "serveur")
        for quoi in ("niveaux", "epingles"):
            if not isinstance(getattr(self, quoi), Mapping):
                raise ErreurPasserelle(f"{quoi} de {self.nom} : objet attendu, un nom d'outil par clé")
        for outil, niveau in self.niveaux.items():
            _niveau(niveau, f"niveau de {self.nom}/{outil}")
        if not all(type(e) is str and _RE_HACHAGE.fullmatch(e) for e in self.epingles.values()):
            raise ErreurPasserelle(f"epingles de {self.nom} : empreintes SHA-256 attendues")
        object.__setattr__(self, "niveaux", types.MappingProxyType(dict(self.niveaux)))
        object.__setattr__(self, "epingles", types.MappingProxyType(dict(self.epingles)))

    @classmethod
    def local(cls, nom: str, fonctions: Mapping, niveaux: Mapping | None = None, *,
              transport: str = LOCAL) -> ServeurMCP:
        """Des fonctions Python de l'hôte ; leur signature donne le schéma."""
        if not isinstance(fonctions, Mapping) or not all(callable(fonction) for fonction in fonctions.values()):
            raise ErreurPasserelle(f"fonctions de {nom} : objet attendu, une fonction par nom")
        fonctions = dict(fonctions)
        if inconnus := set(niveaux or {}) - set(fonctions):
            raise ErreurPasserelle(f"niveaux de {nom} : fonction inconnue {', '.join(sorted(map(str, inconnus)))}")

        def definir(outil: str, fonction: Callable) -> dict:
            parametres, requis, defauts, libre = ga._lire_signature(fonction)
            proprietes = {}
            for parametre, genres in parametres.items():
                annonces = [] if object in genres else [ga._TYPES_JSON[genre] for genre in dict.fromkeys(genres)]
                proprietes[parametre] = {"type": annonces[0] if len(annonces) == 1 else annonces} if annonces else {}
                if parametre in defauts and type(defauts[parametre]) in ga._TYPES_JSON:
                    proprietes[parametre]["default"] = defauts[parametre]
            return {"name": outil, "description": inspect.getdoc(fonction) or "",
                    "inputSchema": {"type": "object", "properties": proprietes, "required": list(requis),
                                    "additionalProperties": libre}}

        return cls(nom, lambda: [definir(*paire) for paire in fonctions.items()],
                   lambda outil, arguments: fonctions[outil](**arguments), niveaux or {}, transport=transport)

    @classmethod
    def sdk(cls, nom: str, cible, niveaux: Mapping | None = None, *, epingles: Mapping | None = None,
            delai_s: float = DELAI_CLIENT_S) -> ServeurMCP:
        """Un vrai serveur MCP. `cible` : une adresse, une commande (liste de mots ou `StdioServerParameters`), un
        `MCPServer` en processus, ou un transport du SDK (pour un serveur qui demande une authentification).
        Lancer une commande exécute du code : elle doit venir de l'hôte, jamais d'un agent."""
        from mcp import StdioServerParameters
        from mcp.server.mcpserver import MCPServer

        transport = TRANSPORT
        if isinstance(cible, str):
            transport = HTTP
            try:
                adresse = urllib.parse.urlsplit(cible)
                hote = adresse.hostname
            except ValueError:
                raise ErreurPasserelle(f"adresse de {nom} illisible") from None
            sur_place = hote in ("127.0.0.1", "::1", "localhost")
            sure = adresse.scheme == "https" or adresse.scheme == "http" and sur_place
            if not hote or adresse.username or not sure:
                raise ErreurPasserelle(f"adresse de {nom} : https attendu, ou http sur ce poste, sans identifiant")
        elif isinstance(cible, (list, tuple)):
            if not cible or not all(type(mot) is str and mot for mot in cible):
                raise ErreurPasserelle(f"commande de {nom} : liste de mots attendue")
            cible, transport = StdioServerParameters(command=cible[0], args=list(cible[1:])), STDIO
        elif isinstance(cible, StdioServerParameters):
            transport = STDIO
        elif isinstance(cible, MCPServer):
            transport = SDK_LOCAL
        client = ClientMCP(cible, delai_s)
        return cls(nom, client.lister, client.appeler, niveaux or {}, epingles or {}, transport, client.fermer)


@dataclass(frozen=True)
class _Fiche:
    """État d'un serveur au registre. `connues` : dernière empreinte approuvée de chaque outil, même retiré depuis."""

    serveur: ServeurMCP
    outils: Mapping
    connues: Mapping
    suspendus: frozenset
    ecartes: Mapping


class RegistreMCP:
    """Serveurs et outils connus. On y lit sans verrou : chaque changement pose une nouvelle table."""

    def __init__(self):
        self._fiches, self._verrou = types.MappingProxyType({}), threading.Lock()

    @staticmethod
    def _lire(serveur: ServeurMCP, connues: Mapping) -> _Fiche:
        definitions = list(serveur.lister())
        if len(definitions) > MAX_OUTILS_SERVEUR:
            raise ErreurPasserelle(f"{serveur.nom} : {MAX_OUTILS_SERVEUR} outils au plus")
        outils, connues, suspendus, ecartes = {}, dict(connues), set(), {}
        for rang, definition in enumerate(definitions):
            try:
                outil = OutilMCP.lire(serveur, definition)
                if outil.nom in outils:
                    raise ErreurPasserelle("nom déjà pris par un autre outil du serveur")
            except ga.ErreurGraphe as exc:
                nom = definition.get("name") if isinstance(definition, Mapping) else None
                ecartes[ga._texte_sur(nom or f"n° {rang + 1}", 64)] = str(exc)
                continue
            outils[outil.nom] = outil
            if connues.setdefault(outil.nom, outil.empreinte) != outil.empreinte:
                suspendus.add(outil.nom)
        return _Fiche(serveur, types.MappingProxyType(outils), types.MappingProxyType(connues), frozenset(suspendus),
                      types.MappingProxyType(ecartes))

    def _poser(self, fiches: dict) -> None:
        self._fiches = types.MappingProxyType(fiches)

    def _fiche(self, nom: str) -> _Fiche:
        if (fiche := self._fiches.get(nom)) is None:
            raise ErreurPasserelle(f"serveur inconnu : {ga._texte_sur(nom, 64)}")
        return fiche

    def enregistrer(self, serveur: ServeurMCP) -> dict:
        """Demande ses outils au serveur et les inscrit. Un outil inutilisable est écarté, pas le serveur."""
        if not isinstance(serveur, ServeurMCP):
            raise ErreurPasserelle("ServeurMCP attendu")
        depart = time.perf_counter_ns()
        with self._verrou:
            if serveur.nom in self._fiches:
                raise ErreurPasserelle(f"serveur déjà enregistré : {serveur.nom}")
            fiche = self._lire(serveur, serveur.epingles)
            self._poser({**self._fiches, serveur.nom: fiche})
        return {**self.etat(serveur.nom), "duree_ms": round((time.perf_counter_ns() - depart) / 1e6, 3)}

    def etat(self, nom: str) -> dict:
        fiche = self._fiche(nom)
        return {"nom": nom, "transport": fiche.serveur.transport, "outils": len(fiche.outils),
                "suspendus": sorted(fiche.suspendus), "ecartes": dict(fiche.ecartes)}

    def retirer(self, nom: str) -> None:
        with self._verrou:
            fiche = self._fiche(nom)
            self._poser({n: f for n, f in self._fiches.items() if n != nom})
        fiche.serveur.fermer()

    def actualiser(self, nom: str) -> dict:
        """Redemande ses outils au serveur. Une définition qui a changé, même après un retrait, suspend l'outil."""
        with self._verrou:
            avant = self._fiche(nom)
            apres = self._lire(avant.serveur, avant.connues)
            self._poser({**self._fiches, nom: apres})
        return {"ajoutes": sorted(set(apres.outils) - set(avant.outils)),
                "retires": sorted(set(avant.outils) - set(apres.outils)), "suspendus": sorted(apres.suspendus)}

    def approuver(self, nom: str, outil: str, empreinte: str) -> None:
        """Lève une suspension. L'empreinte dit quelle définition a été relue : une autre n'est pas approuvée."""
        with self._verrou:
            fiche = self._fiche(nom)
            if outil not in fiche.suspendus or fiche.outils[outil].empreinte != empreinte:
                raise ErreurPasserelle("aucun outil suspendu ne porte cette empreinte")
            self._poser({**self._fiches, nom: replace(
                fiche, suspendus=fiche.suspendus - {outil},
                connues=types.MappingProxyType({**fiche.connues, outil: empreinte}))})

    def trouver(self, serveur: str, outil: str) -> tuple:
        """(serveur, outil, suspendu) ; des riens si l'un ou l'autre manque."""
        fiche = self._fiches.get(serveur)
        trouve = fiche.outils.get(outil) if fiche else None
        return (fiche.serveur if fiche else None), trouve, bool(trouve) and outil in fiche.suspendus

    def suspendu(self, serveur: str, outil: str) -> OutilMCP:
        """La définition en attente d'approbation, à relire."""
        fiche = self._fiche(serveur)
        if outil not in fiche.suspendus:
            raise ErreurPasserelle("cet outil n'est pas suspendu")
        return fiche.outils[outil]

    def noms(self) -> tuple:
        return tuple(self._fiches)

    def decouvrir(self, texte: str = "", *, serveur: str | None = None, niveau_max: str = CRITIQUE,
                  limite: int = 20) -> tuple:
        """Outils utilisables, les plus proches du texte d'abord ; sans texte, tous. Aucun appel au serveur."""
        ga._entier(limite, "limite", 1, MAX_OUTILS_SERVEUR * MAX_DESTINATAIRES)
        if type(texte) is not str or len(texte) > ga.MAX_OBJECTIF:
            raise ErreurPasserelle(f"texte : {ga.MAX_OBJECTIF} caractères au plus attendus")
        plafond = NIVEAUX.index(_niveau(niveau_max, "niveau_max"))
        lus = tuple(dict.fromkeys(re.findall(r"\w+", _sans_accent(texte))))
        mots = (tuple(mot for mot in lus if len(mot) > 2) or lus)[:32]
        fiches = (self._fiche(_nom(serveur, "serveur")),) if serveur is not None else tuple(self._fiches.values())
        trouves = []
        for fiche in fiches:
            for outil in fiche.outils.values():
                if outil.nom in fiche.suspendus or NIVEAUX.index(outil.niveau) > plafond:
                    continue
                score = sum(3 * (mot in outil.index_nom) + (mot in outil.index_texte) for mot in mots)
                if score or not mots and not texte.strip():
                    trouves.append((-score, outil.serveur, outil.nom, outil))
        return tuple(ligne[-1] for ligne in heapq.nsmallest(limite, trouves, key=lambda ligne: ligne[:3]))


# ------------------------------------------------------------------------------------------------------- passerelle
@dataclass(frozen=True)
class AgentA2A:
    nom: str
    capacites: tuple
    cle: bytes = field(repr=False)


@dataclass(frozen=True)
class ResultatRoutage:
    """`reponse_json` : la réponse du destinataire, si le message a été livré. `recu` : sa ligne au journal."""

    statut: str
    motif: str
    detail: str
    duree_ms: float
    reponse_json: str | None = None
    preuve: PreuveAutorisation | None = None
    recu: Mapping | None = None
    consigne_suspecte: bool = False

    @property
    def livre(self) -> bool:
        return self.statut == ROUTAGE_AUTORISE_Z3

    @property
    def reponse(self):
        """Copie neuve de la réponse."""
        return None if self.reponse_json is None else json.loads(self.reponse_json)

    def vers_dict(self) -> dict:
        return {"statut": self.statut, "motif": self.motif or None, "detail": self.detail or None,
                "reponse": self.reponse, "preuve": self.preuve.vers_dict() if self.preuve else None,
                "recu": dict(self.recu) if self.recu else None, "duree_ms": self.duree_ms,
                **({"consigne_suspecte": True} if self.consigne_suspecte else {})}


class PasserelleMCPA2A:
    """Le point de passage unique. `cle` : la clé maîtresse, d'où viennent celle de chaque agent et celle du journal.
    `derive_ms` : avance d'horloge admise chez un émetteur ; elle repousse d'autant le premier message accepté."""

    def __init__(self, cle: bytes, *, ttl_ms: int = TTL_DEFAUT_MS, derive_ms: int = 0,
                 horloge: Callable[[], int] = _maintenant_ms, quota_nonces: int = QUOTA_NONCES):
        self._cle, self._horloge = ga._cle_valide(cle), horloge
        self._cle_journal = _cle_journal(self._cle)
        self.verificateur = VerifierAutorisationA2A()
        self.protocole = self.verificateur.prouver_protocole()["statut"]
        if self.protocole != ga.PROTOCOLE_CERTIFIE_Z3:
            raise ErreurPasserelle("anti-rejeu non prouvé : la passerelle ne démarre pas")
        self.registre, self.nonces = RegistreMCP(), CacheNonces(ttl_ms, derive_ms, horloge, quota_nonces)
        self._agents, self._liste_blanche = types.MappingProxyType({}), ()
        self._verrou, self._verrou_journal = threading.RLock(), threading.Lock()
        self._journal, self._rang, self._dernier = collections.deque(maxlen=MAX_JOURNAL), 0, _GENESE
        self._comptes, self._latences = collections.Counter(), collections.deque(maxlen=10_000)

    # -- inscriptions
    def _libre(self, nom: str) -> None:
        if nom in self._liste_blanche:
            raise ErreurPasserelle(f"nom déjà pris : {nom}")
        if len(self._liste_blanche) >= MAX_DESTINATAIRES:
            raise ErreurPasserelle(f"{MAX_DESTINATAIRES} agents et serveurs au plus")

    def _recenser(self) -> None:
        self._liste_blanche = tuple(dict.fromkeys((*self._agents, *self.registre.noms())))

    def enregistrer_serveur(self, serveur: ServeurMCP) -> dict:
        """Met un serveur MCP sur la liste blanche et découvre ses outils."""
        if not isinstance(serveur, ServeurMCP):
            raise ErreurPasserelle("ServeurMCP attendu")
        with self._verrou:
            self._libre(serveur.nom)
            bilan = self.registre.enregistrer(serveur)
            self._recenser()
        return bilan

    def enregistrer_agent(self, nom: str, capacites: Iterable = (), *, intentions: Mapping | None = None,
                          niveaux: Mapping | None = None, generation: int = 1) -> SignataireA2A:
        """Admet un agent et rend de quoi signer en son nom. `intentions` : ce qu'il sait faire pour les autres, une
        fonction par nom ; `niveaux` : leur sensibilité, critique si elle n'est pas dite."""
        cle, capacites = cle_agent(self._cle, nom, generation), _capacites(capacites)
        with self._verrou:
            self._libre(nom)
            if intentions:
                self.registre.enregistrer(ServeurMCP.local(nom, intentions, niveaux, transport=AGENT))
            elif niveaux:
                raise ErreurPasserelle("niveaux : aucune intention à qualifier")
            self._agents = types.MappingProxyType({**self._agents, nom: AgentA2A(nom, capacites, cle)})
            self._recenser()
        return SignataireA2A(nom, cle, self._horloge)

    def enregistrer_graphe(self, nom: str, graphe: ga.GrapheAgentReflexif, capacites: Iterable = (), *,
                           niveau: str = CRITIQUE) -> SignataireA2A:
        """Fait d'un graphe de l'étape 74 un agent joignable : intention `mener_mission`."""
        if not isinstance(graphe, ga.GrapheAgentReflexif):
            raise ErreurPasserelle("GrapheAgentReflexif attendu")

        def mener_mission(objectif: str, plan: list | None = None, attendus: list | None = None,
                          donnees: dict | None = None, max_iterations: int = ga.ITERATIONS_DEFAUT,
                          budget_jetons: int = ga.BUDGET_DEFAUT) -> dict:
            """Mène une mission dans le graphe de l'agent et rend son résultat, avec la trace signée."""
            rendu = graphe.executer(ga.MissionAgent(objectif, tuple(map(ga.ActionAgent.lire, plan or ())),
                                                    tuple(attendus or ()), donnees or {},
                                                    max_iterations=max_iterations, budget_jetons=budget_jetons))
            if rendu.suspension is not None:             # une action attend un humain (étape 78)
                return {"statut": rendu.statut, "motif": None, "resultat": rendu.resultat,
                        "jetons": rendu.etat.jetons, "demande": rendu.suspension.identifiant}
            return {"statut": rendu.statut, "motif": rendu.motif or None, "resultat": rendu.resultat,
                    "jetons": rendu.etat.jetons, "trace": rendu.trace.vers_dict()}

        return self.enregistrer_agent(nom, capacites, intentions={"mener_mission": mener_mission},
                                      niveaux={"mener_mission": niveau})

    def retirer(self, nom: str) -> None:
        """Raye un agent ou un serveur : il ne peut plus ni signer ni recevoir."""
        with self._verrou:
            if nom not in self._liste_blanche:
                raise ErreurPasserelle(f"inconnu : {ga._texte_sur(nom, 64)}")
            self._agents = types.MappingProxyType({n: a for n, a in self._agents.items() if n != nom})
            self._liste_blanche = tuple(n for n in self._liste_blanche if n != nom)
            if nom in self.registre.noms():
                self.registre.retirer(nom)

    def agents(self) -> tuple:
        return tuple(self._agents)

    def fermer(self) -> None:
        """Ferme les liaisons ouvertes vers des serveurs MCP."""
        for nom in self.registre.noms():
            self.registre._fiche(nom).serveur.fermer()

    # -- messages
    def _authentifier(self, message: MessageA2A, consommer: bool) -> AgentA2A:
        if not message.signature_hmac:
            raise RejetMessage(MESSAGE_NON_SIGNE, "message non signé")
        if (agent := self._agents.get(message.emetteur)) is None:
            raise RejetMessage(EMETTEUR_INCONNU, "émetteur non enregistré")
        if not message.signature_valide(agent.cle):
            raise RejetMessage(SIGNATURE_INVALIDE, "la signature ne correspond pas au message")
        if motif := self.nonces.examiner(message.emetteur, message.nonce, message.instant_ms, consommer=consommer):
            raise RejetMessage(motif, {
                MESSAGE_REJOUE: "nonce déjà présenté", MESSAGE_PERIME: "message trop ancien",
                HORODATAGE_FUTUR: "message daté du futur", CACHE_SATURE: "trop de messages en cours pour cet émetteur",
                ANTERIEUR_AU_DEMARRAGE: "message antérieur au démarrage de la passerelle"}[motif])
        return agent

    def verifier_message(self, message) -> dict:
        """Contrôle un message sans le router ni consommer son nonce."""
        try:
            lu = MessageA2A.lire(message)
            self._authentifier(lu, consommer=False)
        except RejetMessage as exc:
            return {"valide": False, "verdict": MESSAGE_REJETE, "motif": exc.motif, "detail": str(exc)}
        return {"valide": True, "verdict": MESSAGE_AUTHENTIQUE, "motif": None, "emetteur": lu.emetteur,
                "message_sha256": lu.empreinte}

    def envoyer(self, signataire: SignataireA2A, destinataire: str, intention: str,
                charge_utile: Mapping | str | None = None, session: SessionA2A | None = None) -> ResultatRoutage:
        """Compose, signe et route : le chemin d'un agent du même processus."""
        return self.router(signataire.composer(destinataire, intention, charge_utile), session)

    def router(self, message, session: SessionA2A | None = None) -> ResultatRoutage:
        """Authentifie, prouve, puis livre. Ne lève rien pour un message refusé ou un destinataire en panne."""
        depart = time.perf_counter_ns()
        session = SessionA2A() if session is None else session
        if not isinstance(session, SessionA2A):
            raise ErreurPasserelle("SessionA2A attendue")
        try:
            lu = MessageA2A.lire(message)
            agent = self._authentifier(lu, consommer=True)
        except RejetMessage as exc:
            return self._clore(depart, MESSAGE_REJETE, exc.motif, str(exc))
        profondeur, herite = _CHAINE.get()
        plafond = _plus_bas(session.plafond, herite)
        serveur, outil, suspendu = self.registre.trouver(lu.destinataire, lu.intention)
        preuve = self.verificateur.verifier(DemandeAutorisation(
            lu.destinataire, lu.intention, outil.niveau if outil else None, plafond, agent.capacites,
            self._liste_blanche))
        clore = functools.partial(self._clore, depart, message=lu, session=session, preuve=preuve)
        if not preuve.autorisee:
            motif = preuve.motif
            if (outil is None and motif != PREUVE_INDECISE and lu.destinataire in self._liste_blanche
                    and any(c.destinataire == lu.destinataire for c in agent.capacites)):
                motif = INTENTION_NON_OFFERTE            # dit seulement à qui a déjà un droit sur ce destinataire
            return clore(ROUTAGE_REFUSE_Z3, motif, preuve.detail)
        if suspendu:
            return clore(LIVRAISON_ECHOUEE, OUTIL_SUSPENDU, "sa définition a changé : à relire puis approuver")
        if profondeur >= MAX_PROFONDEUR:
            return clore(LIVRAISON_ECHOUEE, PROFONDEUR_DEPASSEE, f"{MAX_PROFONDEUR} appels imbriqués au plus")
        arguments = json.loads(lu.charge_utile)
        if fautes := outil.fautes(arguments):
            return clore(LIVRAISON_ECHOUEE, ARGUMENTS_INVALIDES, fautes)
        jeton = _CHAINE.set((profondeur + 1, plafond))
        try:
            brut = serveur.appeler(outil.nom, arguments)
        except TimeoutError as exc:
            return clore(LIVRAISON_ECHOUEE, DELAI_DEPASSE, ga._texte_sur(exc) or "délai dépassé")
        except Exception as exc:  # noqa: BLE001 - un destinataire peut tout lever : c'est un échec, pas une panne
            return clore(LIVRAISON_ECHOUEE, ERREUR_DESTINATAIRE, ga._texte_sur(f"{type(exc).__name__} : {exc}"))
        finally:
            _CHAINE.reset(jeton)
        try:
            reponse = ga._json(brut, "réponse")
        except ga.ErreurGraphe as exc:
            return clore(LIVRAISON_ECHOUEE, REPONSE_ILLISIBLE, str(exc))
        suspecte = serveur.transport not in _DE_CONFIANCE and securite.detecter_injection(reponse[:20_000]).suspect
        return clore(ROUTAGE_AUTORISE_Z3, "", "", reponse=reponse, suspecte=suspecte)

    def _clore(self, depart: int, statut: str, motif: str, detail: str, *, message: MessageA2A | None = None,
               session: SessionA2A | None = None, preuve: PreuveAutorisation | None = None, reponse: str | None = None,
               suspecte: bool = False) -> ResultatRoutage:
        """Un message authentique et neuf laisse un reçu chaîné et signé ; les autres sont comptés seulement, sinon
        n'importe qui pousserait les reçus hors du journal."""
        duree, recu = round((time.perf_counter_ns() - depart) / 1e6, 3), None
        with self._verrou_journal:
            self._comptes.update({statut: 1, **({motif: 1} if motif else {})})
            self._latences.append(duree)
            if message is not None:
                corps = {"schema": SCHEMA, "version": VERSION, "rang": self._rang + 1, "precedent": self._dernier,
                         "id_message": message.id_message, "message_sha256": message.empreinte,
                         "emetteur": message.emetteur, "destinataire": message.destinataire,
                         "intention": message.intention, "session": session.identifiant,
                         "niveau": preuve.demande.niveau, "plafond": preuve.demande.plafond, "statut": statut,
                         "motif": motif or None, "issue_z3": preuve.issue, "theoremes": dict(preuve.theoremes),
                         "reponse_sha256": None if reponse is None else tc._sha256(reponse),
                         "emis_le": ecrire_horodatage(self._horloge()), "duree_ms": duree}
                corps["empreinte"] = tc._sha256(tc._canonique(corps))
                corps["signature_hmac"] = _hmac(self._cle_journal, corps["empreinte"])
                self._rang, self._dernier = corps["rang"], corps["empreinte"]
                self._journal.append(tc._canonique(corps))
                recu = types.MappingProxyType(corps)
        return ResultatRoutage(statut, motif, detail, duree, reponse, preuve, recu, suspecte)

    def journal(self) -> list:
        """Les derniers reçus, du plus ancien au plus récent."""
        with self._verrou_journal:
            lignes = tuple(self._journal)
        return [json.loads(ligne) for ligne in lignes]

    def metriques(self) -> dict:
        with self._verrou_journal:
            comptes, latences = dict(self._comptes), tuple(self._latences)
        statuts = (ROUTAGE_AUTORISE_Z3, ROUTAGE_REFUSE_Z3, MESSAGE_REJETE, LIVRAISON_ECHOUEE)
        return {"messages": sum(comptes.get(statut, 0) for statut in statuts),
                "statuts": {statut: comptes.get(statut, 0) for statut in statuts},
                "motifs": {nom: n for nom, n in sorted(comptes.items()) if nom not in statuts},
                "nonces_en_memoire": len(self.nonces), "latence_ms": ga._quantiles(latences) if latences else None}

    # -- étape 74
    def outils_pour_graphe(self, signataire: SignataireA2A, session: SessionA2A | None = None, *,
                           replis: Mapping | None = None, variantes: Mapping | None = None,
                           cout_max: int = COUT_APPEL) -> list:
        """Les outils que cet agent peut appeler dans cette session, prêts pour un `GrapheAgentReflexif` et nommés
        « serveur.outil ». Chaque appel compose un message neuf, le signe et repasse par la preuve."""
        from src.sonde_ast_rayons_x import estimer_tokens

        session = SessionA2A() if session is None else session
        if (agent := self._agents.get(signataire.nom)) is None:
            raise ErreurPasserelle(f"agent inconnu : {signataire.nom}")

        def relier(outil: OutilMCP) -> Callable:
            def appeler(**arguments):
                rendu = self.envoyer(signataire, outil.serveur, outil.nom, arguments, session)
                if rendu.livre:
                    return ga.ResultatOutil(rendu.reponse, estimer_tokens(rendu.reponse_json))
                if rendu.motif == DELAI_DEPASSE:
                    raise TimeoutError(rendu.detail)
                raise ga.EchecOutil(f"{rendu.motif} : {rendu.detail}", estimer_tokens(rendu.detail))
            return appeler

        rendus, replis, variantes = [], dict(replis or {}), dict(variantes or {})
        for outil in self.registre.decouvrir(limite=MAX_OUTILS_SERVEUR * MAX_DESTINATAIRES):
            demande = DemandeAutorisation(outil.serveur, outil.nom, outil.niveau, session.plafond, agent.capacites,
                                          self._liste_blanche)
            if not all(_relire(demande).values()):       # simple tri : la preuve, elle, est refaite à chaque appel
                continue
            nom, schema = nom_pour_graphe(outil.serveur, outil.nom), json.loads(outil.schema)
            proprietes = schema.get("properties") or {}
            rendus.append(ga.OutilAgent(
                nom, relier(outil), outil.parametres(), tuple(schema.get("required") or ()),
                {n: p["default"] for n, p in proprietes.items() if isinstance(p, Mapping) and "default" in p},
                variantes=tuple(variantes.pop(nom, ())), replis=tuple(replis.pop(nom, ())), cout_max=cout_max,
                description=outil.description, libre=bool(schema.get("additionalProperties", False))))
        if inconnus := {*replis, *variantes}:
            raise ErreurPasserelle(f"outil non permis à cet agent : {', '.join(sorted(map(str, inconnus)))}")
        return rendus


def nom_pour_graphe(serveur: str, outil: str) -> str:
    """« serveur.outil », ou une forme abrégée et unique quand le graphe n'admet pas ce nom."""
    nom = f"{serveur}.{outil}"
    if ga._RE_OUTIL.fullmatch(nom):
        return nom
    return f"{re.sub(r'[^A-Za-z0-9_.-]', '_', nom)[:55]}_{tc._sha256(nom)[:8]}"


def verifier_journal(recus, cle: bytes) -> dict:
    """Relit des reçus sans Z3 ni réseau : forme, empreinte, signature, chaîne. Un journal coupé à la fin reste
    cohérent : comparer `dernier` à celui qu'on attend."""
    cle_journal = _cle_journal(cle)

    def rendre(motif: str | None, rang=None) -> dict:
        return {"valide": motif is None, "verdict": JOURNAL_REJETE if motif else JOURNAL_VALIDE, "motif": motif,
                "recus": len(recus) if isinstance(recus, (list, tuple)) else 0, "position": rang,
                "dernier": recus[-1]["empreinte"] if motif is None else None}

    if not isinstance(recus, (list, tuple)) or not recus:
        return rendre(FORMAT_INVALIDE)
    precedent = None
    for position, recu in enumerate(recus, 1):
        if (not isinstance(recu, Mapping) or set(recu) != set(_CHAMPS_RECU) or type(recu["rang"]) is not int
                or type(recu["signature_hmac"]) is not str or recu["schema"] != SCHEMA):
            return rendre(FORMAT_INVALIDE, position)
        corps = {champ: recu[champ] for champ in _CHAMPS_RECU[:-2]}
        try:
            attendue = tc._sha256(tc._canonique(corps))
        except tc.ErreurTaureau:
            return rendre(FORMAT_INVALIDE, position)
        if recu["empreinte"] != attendue:
            return rendre(ga.EMPREINTE_DIFFERENTE, position)
        if not hmac.compare_digest(tc._octets(recu["signature_hmac"]), _hmac(cle_journal, attendue).encode()):
            return rendre(ga.SCEAU_INVALIDE, position)
        debut = recu["rang"] >= 1 and (recu["rang"] == 1) == (recu["precedent"] == _GENESE)
        suite = precedent is None or (recu["rang"], recu["precedent"]) == (precedent[0] + 1, precedent[1])
        if not (debut and suite):
            return rendre(ga.CHAINE_ROMPUE, position)
        precedent = (recu["rang"], recu["empreinte"])
    return rendre(None)


# ----------------------------------------------------------------------------------------- clé, configuration, façade
def charger_cle(creer: bool = False) -> bytes:
    """La clé maîtresse : environnement, sinon fichier hors du dépôt, créé au premier routage."""
    return ga.charger_cle(creer, variable=VARIABLE_CLE, variable_chemin=VARIABLE_CLE_CHEMIN, fichier="a2a.cle")


def lire_configuration(chemin: str | Path | None) -> dict:
    """Le fichier de l'hôte : plafond, capacités de l'hôte, agents admis, serveurs MCP. Vide si aucun n'est désigné."""
    brut = {}
    if chemin:
        try:
            brut = he.lire_json(Path(chemin).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, he.ErreurHesperides) as exc:
            raise ErreurPasserelle(f"configuration illisible ({type(exc).__name__})") from None
    config = ga._objet(brut, ("plafond", "hote", "agents", "serveurs"), "configuration")
    rendu = {"plafond": _niveau(config.get("plafond", LECTURE), "plafond"),
             "hote": _capacites(config.get("hote", [f"{USINE}/{JOKER}"])), "agents": {}, "serveurs": {}}
    for quoi in ("agents", "serveurs"):
        if not isinstance(config.get(quoi, {}), Mapping):
            raise ErreurPasserelle(f"{quoi} : objet attendu, un nom par clé")
    for nom, fiche in config.get("agents", {}).items():
        fiche = ga._objet(fiche, ("capacites", "generation"), f"agent {nom}")
        rendu["agents"][_nom(nom, "agent")] = (_capacites(fiche.get("capacites", ())), fiche.get("generation", 1))
    for nom, fiche in config.get("serveurs", {}).items():
        fiche = ga._objet(fiche, ("url", "commande", "niveaux", "epingles", "delai_s"), f"serveur {nom}")
        if ("url" in fiche) == ("commande" in fiche):
            raise ErreurPasserelle(f"serveur {nom} : `url` ou `commande` attendu, l'un des deux")
        if type(fiche.get("url", "")) is not str or type(fiche.get("commande", [])) is not list:
            raise ErreurPasserelle(f"serveur {nom} : adresse en texte ou commande en liste de mots attendue")
        rendu["serveurs"][_nom(nom, "serveur")] = fiche
    return rendu


class _Usine:
    """La passerelle du serveur MCP de l'usine : ses lectures, les serveurs et les agents déclarés par l'hôte. Gardée
    d'un appel à l'autre, sinon le cache de nonces n'aurait pas de mémoire."""

    verrou, courante, marque = threading.Lock(), None, None

    def __init__(self, operations: Mapping, cle: bytes, config: dict):
        self.passerelle, self.plafond = PasserelleMCPA2A(cle), config["plafond"]
        self.indisponibles, self._en_attente, self._dernier_essai = {}, {}, 0.0
        self.passerelle.enregistrer_serveur(ServeurMCP.local(
            USINE, {nom: self._habiller(operation) for nom, operation in operations.items()},
            dict.fromkeys(operations, LECTURE)))
        self.hote = self.passerelle.enregistrer_agent(HOTE, config["hote"])
        for nom, (capacites, generation) in config["agents"].items():
            self.passerelle.enregistrer_agent(nom, capacites, generation=generation)
        for nom, fiche in config["serveurs"].items():
            self._en_attente[nom] = ServeurMCP.sdk(
                nom, fiche.get("url") or fiche.get("commande"), fiche.get("niveaux"),
                epingles=fiche.get("epingles"), delai_s=fiche.get("delai_s", DELAI_CLIENT_S))
        self.joindre()

    def joindre(self) -> None:
        """Inscrit les serveurs déclarés qui répondent. Un serveur éteint n'éteint pas les autres : il est retenté à
        une découverte suivante, au plus toutes les `REPRISE_S` secondes."""
        if not self._en_attente or self._dernier_essai and time.monotonic() - self._dernier_essai < REPRISE_S:
            return
        for nom, serveur in tuple(self._en_attente.items()):
            try:
                self.passerelle.enregistrer_serveur(serveur)
            except (ErreurServeurMCP, TimeoutError) as exc:
                self.indisponibles[nom] = ga._texte_sur(exc)
            else:
                del self._en_attente[nom]
                self.indisponibles.pop(nom, None)
        self._dernier_essai = time.monotonic()

    @staticmethod
    def _habiller(operation: Callable) -> Callable:
        @functools.wraps(operation)
        def appeler(**arguments):
            brut = operation(**arguments)
            if isinstance(brut, str):
                with contextlib.suppress(he.ErreurHesperides):
                    return he.lire_json(brut)
            return brut
        return appeler

    @classmethod
    def ouvrir(cls, operations: Mapping, reprendre: bool = False) -> _Usine:
        chemin, cle = os.environ.get(VARIABLE_CONFIG), charger_cle(creer=True)
        config = lire_configuration(chemin)
        marque = (cle, tuple(operations), repr(config))
        with cls.verrou:
            if cls.marque != marque:
                neuve = cls(operations, cle, config)
                if cls.courante is not None:
                    cls.courante.passerelle.fermer()
                cls.courante, cls.marque = neuve, marque
            elif reprendre:
                cls.courante.joindre()
            return cls.courante


def _sans_secret(rendu: ResultatRoutage) -> dict:
    """Le résultat tel qu'il sort vers un modèle : secrets masqués, et réponse retenue si l'un d'eux tient encore."""
    def masquer(objet):
        if isinstance(objet, str):
            return securite.masquer_secrets(objet)[0]
        if isinstance(objet, dict):
            return {masquer(nom): masquer(valeur) for nom, valeur in objet.items()}
        return [masquer(valeur) for valeur in objet] if isinstance(objet, list) else objet

    sortie = rendu.vers_dict()
    if rendu.reponse_json and securite.detecter_secrets(rendu.reponse_json):
        sortie["reponse"], sortie["reponse_masquee"] = masquer(rendu.reponse), True
        if securite.detecter_secrets(tc._canonique(sortie["reponse"])):
            sortie["reponse"] = None
    return sortie


def router_message_a2a(mode: str = "decouvrir", contenu_json: str | dict = "",
                       operations: Mapping | None = None) -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace."""
    if mode not in MODES:
        raise ErreurPasserelle(f"mode inconnu : {', '.join(MODES)} attendu")
    contenu = json.loads(ga._charge(contenu_json if contenu_json else {}, "contenu_json"))
    if mode == "prouver":
        faits = ga._objet(contenu, ("destinataire", "intention", "niveau", "plafond", "capacites", "liste_blanche"),
                          "contenu_json")
        if absents := [nom for nom in ("destinataire", "intention") if nom not in faits]:
            raise ErreurPasserelle(f"contenu_json : {', '.join(absents)} attendu")
        if not isinstance(faits.get("liste_blanche", []), list):
            raise ErreurPasserelle("liste_blanche : liste attendue")
        preuve = VerifierAutorisationA2A().verifier(DemandeAutorisation(
            **{"niveau": None, "plafond": LECTURE, **faits}))
        return tc._canonique({**preuve.vers_dict(), "detail": preuve.detail or None})
    if mode == "verifier" and "recus" in contenu:
        return tc._canonique(verifier_journal(ga._objet(contenu, ("recus",), "contenu_json")["recus"], charger_cle()))
    usine = _Usine.ouvrir(operations or {}, reprendre=mode == "decouvrir")
    passerelle = usine.passerelle
    if mode == "decouvrir":
        options = ga._objet(contenu, ("texte", "serveur", "niveau_max", "limite"), "contenu_json")
        depart = time.perf_counter_ns()
        trouves = passerelle.registre.decouvrir(**{"limite": 10, **options})
        duree = round((time.perf_counter_ns() - depart) / 1e6, 3)
        return tc._canonique({
            "serveurs": [passerelle.registre.etat(nom) for nom in passerelle.registre.noms()],
            "indisponibles": usine.indisponibles, "agents": list(passerelle.agents()), "plafond": usine.plafond,
            "outils": [outil.vers_dict() for outil in trouves], "duree_ms": duree})
    if mode == "verifier":
        message = ga._objet(contenu, ("message",), "contenu_json").get("message")
        return tc._canonique(passerelle.verifier_message(message))
    options = ga._objet(contenu, ("message", "destinataire", "intention", "charge_utile", "plafond"), "contenu_json")
    plafond = _niveau(options.pop("plafond", usine.plafond), "plafond")
    if _plus_haut(plafond, usine.plafond) != usine.plafond:
        raise ErreurPasserelle(f"plafond : {usine.plafond} au plus, d'après la configuration de l'hôte")
    if "message" in options:
        if len(options) > 1:
            raise ErreurPasserelle("contenu_json : un `message` signé, ou les champs d'un appel, pas les deux")
        message = options["message"]
    elif {"destinataire", "intention"} <= set(options):
        message = usine.hote.composer(**options)
    else:
        raise ErreurPasserelle("contenu_json : `message`, ou `destinataire` et `intention`, attendus")
    return tc._canonique(_sans_secret(passerelle.router(message, SessionA2A(plafond))))


# ------------------------------------------------------------------------------------------------ démonstration, banc
def _demonstration(cle: bytes, outils: int = 0) -> tuple:
    """Une passerelle d'essai : un registre de comptes, un agent analyste qui l'interroge pour un veilleur."""
    passerelle = PasserelleMCPA2A(cle)

    def lire_solde(client: str) -> dict:
        """Rend le solde d'un client."""
        return {"client": client, "solde": 1200}

    def effacer(client: str) -> dict:
        """Efface le compte d'un client."""
        return {"efface": client}

    passerelle.enregistrer_serveur(ServeurMCP.local("registre", {"lire_solde": lire_solde, "effacer": effacer},
                                                    {"lire_solde": LECTURE}))
    if outils:
        fonctions = {f"outil_{rang}": lire_solde for rang in range(outils)}
        passerelle.enregistrer_serveur(ServeurMCP.local("catalogue", fonctions, dict.fromkeys(fonctions, LECTURE)))

    def resumer(client: str) -> dict:
        """Résume la situation d'un client."""
        rendu = passerelle.envoyer(analyste, "registre", "lire_solde", {"client": client})
        return {"resume": f"{client} : {rendu.reponse['solde']} euros"}

    analyste = passerelle.enregistrer_agent("analyste", ["registre/lire_solde"], intentions={"resumer": resumer},
                                            niveaux={"resumer": LECTURE})
    veilleur = passerelle.enregistrer_agent("veilleur", ["analyste/resumer", "registre/lire_solde"])
    return passerelle, veilleur


def _demo(cle: bytes) -> dict:
    passerelle, veilleur = _demonstration(cle)
    bon = veilleur.composer("analyste", "resumer", {"client": "C-7"})
    altere = {**veilleur.composer("registre", "lire_solde", {"client": "C-7"}).vers_dict(),
              "charge_utile": {"client": "C-8"}}
    non_signe = {**veilleur.composer("registre", "lire_solde", {"client": "C-7"}).vers_dict(), "signature_hmac": ""}
    essais = {"valide": bon, "rejoue": bon, "altere": altere, "non_signe": non_signe,
              "sans_capacite": veilleur.composer("registre", "effacer", {"client": "C-7"})}
    rendus = {nom: passerelle.router(message) for nom, message in essais.items()}
    return {**{nom: {"statut": r.statut, "motif": r.motif or None, "reponse": r.reponse} for nom, r in rendus.items()},
            "journal": verifier_journal(passerelle.journal(), cle),
            "conforme": [r.livre for r in rendus.values()] == [True, False, False, False, False]}


def executer_banc_passerelle(iterations: int = 500) -> dict:
    """Latences de découverte et de routage, preuve et signature comprises. Le premier tour, qui charge Z3 et le SDK,
    ne compte pas."""
    ga._entier(iterations, "iterations", 1, 100_000)
    passerelle, veilleur = _demonstration(secrets.token_bytes(ga.TAILLE_CLE), outils=MAX_OUTILS_SERVEUR)
    registre = passerelle.registre

    def lire_solde(client: str) -> dict:
        """Rend le solde d'un client."""
        return {"client": client}

    def inscrire(rang: int) -> None:
        registre.enregistrer(ServeurMCP.local(f"local_{rang}", {"lire_solde": lire_solde}, {"lire_solde": LECTURE}))
        registre.retirer(f"local_{rang}")

    rejoue = veilleur.composer("registre", "lire_solde", {"client": "C-7"})
    passerelle.router(rejoue)
    altere = replace(rejoue, nonce=secrets.token_hex(16))
    epreuves = {
        "decouverte_501_outils": (lambda _: registre.decouvrir("solde client", niveau_max=LECTURE), len),
        "inscription_serveur_local": (inscrire, lambda rendu: rendu is None),
        "appel_outil_mcp": (lambda _: passerelle.envoyer(veilleur, "registre", "lire_solde", {"client": "C-7"}),
                            lambda rendu: rendu.livre),
        "echange_a2a_deux_messages": (lambda _: passerelle.envoyer(veilleur, "analyste", "resumer", {"client": "C-7"}),
                                      lambda rendu: rendu.livre),
        "refus_z3": (lambda _: passerelle.envoyer(veilleur, "registre", "effacer", {"client": "C-7"}),
                     lambda rendu: rendu.motif == MOTIFS[CAPACITE_DETENUE]),
        "rejet_altere": (lambda _: passerelle.router(altere), lambda rendu: rendu.motif == SIGNATURE_INVALIDE),
        "rejet_rejoue": (lambda _: passerelle.router(rejoue), lambda rendu: rendu.motif == MESSAGE_REJOUE),
    }
    rendu, conforme = {}, True
    for nom, (jouer, juger) in epreuves.items():
        jouer(-1)
        durees, issues = [], []
        for rang in range(iterations):
            depart = time.perf_counter_ns()
            issue = jouer(rang)
            durees.append((time.perf_counter_ns() - depart) / 1e6)
            issues.append(bool(juger(issue)))
        rendu[nom] = ga._quantiles(durees)
        # un échange A2A de démonstration, ce sont deux routages : l'analyste appelle à son tour le registre
        conforme &= all(issues) and rendu[nom]["p50_ms"] < BUDGET_MS * (1 + (nom == "echange_a2a_deux_messages"))
    return {"iterations": iterations, **rendu, "budget_p50_ms": BUDGET_MS, "conforme": conforme}


def _ecrire_cle_agent(nom: str, chemin: str) -> dict:
    """Dépose la clé d'un agent dans un fichier neuf, sans l'afficher."""
    config = lire_configuration(os.environ.get(VARIABLE_CONFIG))
    generation = config["agents"].get(nom, ((), 1))[1]
    cle = cle_agent(charger_cle(creer=True), nom, generation)
    with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as flux:
        flux.write(cle.hex() + "\n")
    return {"agent": nom, "generation": generation, "fichier": str(chemin), "conforme": True}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Passerelle MCP et agent à agent (v1.64) : messages signés, preuve Z3 avant tout routage. Clé : "
                    f"{VARIABLE_CLE}, sinon {VARIABLE_CLE_CHEMIN}, sinon ~/.usine-gnj/a2a.cle.")
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--demo", action="store_true", help="un échange valide, puis quatre messages arrêtés")
    action.add_argument("--protocole", action="store_true", help="prouve l'anti-rejeu, puis que chaque règle compte")
    action.add_argument("--prouver", metavar="FICHIER", help="faits d'un routage, en JSON")
    action.add_argument("--verifier", metavar="FICHIER", help="journal de reçus à vérifier, en JSON")
    action.add_argument("--cle-agent", nargs=2, metavar=("NOM", "FICHIER"), help="dépose la clé d'un agent")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):            # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if options.banc:
            rendu = executer_banc_passerelle()
        elif options.demo:
            rendu = _demo(secrets.token_bytes(ga.TAILLE_CLE))
        elif options.protocole:
            verificateur = VerifierAutorisationA2A()
            rendu = {**verificateur.prouver_protocole(),
                     "sans": {garde: verificateur.prouver_protocole([garde])["statut"] for garde in GARDES}}
        elif options.cle_agent:
            rendu = _ecrire_cle_agent(*options.cle_agent)
        elif options.prouver:
            rendu = json.loads(router_message_a2a("prouver", Path(options.prouver).read_text(encoding="utf-8")))
        else:
            recus = he.lire_json(Path(options.verifier).read_text(encoding="utf-8"))
            rendu = verifier_journal(recus, charger_cle())
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        reussi = rendu.get("conforme", rendu.get("valide", rendu.get("statut") in (
            ga.PROTOCOLE_CERTIFIE_Z3, AUTORISATION_ACCORDEE_Z3)))
        return 0 if reussi else 1
    except (ga.ErreurGraphe, he.ErreurHesperides, OSError, UnicodeDecodeError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
