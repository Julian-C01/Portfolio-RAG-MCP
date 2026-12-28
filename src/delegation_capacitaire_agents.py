"""Délégation capacitaire atténuée : un agent ne transmet qu'une part de ses droits, prouvée par Z3 (v1.74, étape 85).

Donner à un sous-agent la clé de son parent, c'est lui donner tout. Ici, chaque agent porte un jeton : une chaîne de
`CaveatRestricteur`, un par délégation, qui dit quels outils, quelles actions, quels dossiers, quel budget, combien
d'appels, jusqu'à quand, et combien de délégations restent permises.

1. Chaîne (macaron). La signature d'un caveat est la clé du suivant : HMAC-SHA256(signature précédente, caveat). Le
   porteur ajoute un caveat seul, hors ligne ; il ne peut ni retirer ni modifier ceux d'avant, dont il n'a pas la clé.
2. Atténuation (`attenuer_jeton`). Un droit absent de la demande est hérité, un droit demandé doit être inclus dans
   celui du parent, et l'ensemble doit être strictement plus petit. Sinon : alerte et `EscaladePrivileges`. Un
   sous-agent peut contourner cette fonction et signer un caveat à la main ; l'autorité refait donc le contrôle.
3. Appel (`JetonCapacitaire.signer`). Le jeton ne voyage pas : l'appel porte les caveats et un sceau fait avec la
   dernière signature. L'intercepter ne donne ni le droit de rappeler, ni celui de déléguer.
4. Autorité (`AutoriteCapacitaire.verifier`). Sceau, révocation, preuve de la chaîne, dates, rejeu, droits, plafonds,
   dans cet ordre et sous un seul verrou. L'action et les chemins se lisent dans la déclaration de l'outil et dans les
   arguments scellés, jamais dans ce que l'agent annonce. Le coût vient de l'hôte. Chaque appel admis est débité à
   tous les maillons : deux enfants ne peuvent pas dépenser deux fois le budget de leur parent.
5. Révocation (`revoquer_jeton`). L'identifiant d'un maillon dérive de sa signature et reste dans toute sa
   descendance : le révoquer arrête celle-ci dès l'appel suivant, enfants créés hors ligne compris.
6. Preuve (`verifier_chaine_delegation_z3`). Z3 cherche un contre-exemple. Sur la chaîne : DROITS_INCLUS (à chaque
   saut, aucun appel permis à l'enfant et refusé au parent), REDUCTION_STRICTE (chaque saut retire un appel, donné en
   témoin), RACINE_COUVRE_FEUILLE. Sur le protocole, une fois par processus : PLAFONDS_PARTAGES,
   REVOCATION_EN_CASCADE, REJEU_IMPOSSIBLE. Un second calcul, sans solveur, doit tomber d'accord, sinon la chaîne est
   refusée. Le résultat est gardé par chaîne : seul son premier appel paie la preuve.

Limites.
- Z3 prouve la logique, pas la cryptographie : l'infalsifiabilité repose sur HMAC-SHA256 et sur le secret des clés. Un
  jeton volé avec sa signature sert jusqu'à sa révocation ou son expiration.
- HMAC est symétrique : seule l'autorité vérifie. Il n'y en a qu'une, et sa clé, ses compteurs et ses révocations
  vivent en mémoire. Un redémarrage invalide tous les jetons ; il n'en ressuscite aucun.
- La révocation arrête l'appel suivant, pas celui qui est déjà parti.
- L'heure de l'autorité ne recule jamais. Une horloge partie par erreur dans le futur bloque donc les appels jusqu'à
  ce que l'heure réelle la rattrape : elle refuse à tort, elle n'admet pas à tort.
- Les chemins sont comparés segment par segment, casse comprise, sans regarder le disque : les liens symboliques
  relèvent de la cage de l'étape 69.
- Un outil mal déclaré (écriture annoncée comme lecture) rend la preuve juste et la protection vaine.

Commande : `python -m src.delegation_capacitaire_agents` (`--repetitions`, `--json`)."""

from __future__ import annotations

import argparse
import dataclasses
import functools
import hashlib
import hmac
import json
import logging
import re
import secrets
import statistics
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct du fichier
    sys.path.insert(0, str(RACINE_PROJET))

from src import diomede_cage_agents_tiers as dc
from src import hippolyte_passeport_crypto as hc

VERSION, SCHEMA = "1.74", "usine-gnj/delegation-capacitaire/1"
BUDGET_MS = 0.15  # vérification d'un appel dont la chaîne est déjà prouvée, médiane
ACTIONS = ("lire", "ecrire", "supprimer", "executer")
DIMENSIONS = ("outils", "actions", "chemins", "budget", "appels", "expire_ms", "delegations")
ENONCES_CHAINE = INCLUS, STRICTE, RACINE = "DROITS_INCLUS", "REDUCTION_STRICTE", "RACINE_COUVRE_FEUILLE"
ENONCES_PROTOCOLE = PLAFONDS, CASCADE, ANTI_REJEU = "PLAFONDS_PARTAGES", "REVOCATION_EN_CASCADE", "REJEU_IMPOSSIBLE"
PROUVE, REFUTE, INDECIS = "PROUVE", "REFUTE", "INDECIS"
STATUTS = CHAINE_PROUVEE, CHAINE_REFUTEE, CHAINE_INDECISE, DIVERGENCE = (
    "CHAINE_PROUVEE_Z3", "CHAINE_REFUTEE_Z3", "CHAINE_INDECISE", "DIVERGENCE")
MOTIFS = (AUTORISE, MALFORME, FALSIFIE, REVOQUE, ESCALADE, NON_PROUVEE, EXPIRE, PERIME, REJEU, HORS_DROITS,
          BUDGET_EPUISE, APPELS_EPUISES, SATURE) = (
    "APPEL_AUTORISE", "APPEL_MALFORME", "SCEAU_FALSIFIE", "JETON_REVOQUE", "ESCALADE_PRIVILEGES",
    "CHAINE_NON_PROUVEE", "JETON_EXPIRE", "APPEL_PERIME", "APPEL_REJOUE", "HORS_DROITS", "BUDGET_EPUISE",
    "APPELS_EPUISES", "REGISTRE_SATURE")
# Les autres refus sont la vie normale d'un agent borné.
ALERTES = frozenset((FALSIFIE, REVOQUE, ESCALADE, NON_PROUVEE, REJEU))

MAX_CHAINE, MAX_NOMS, MAX_CHEMIN, MAX_ARGUMENTS = 16, 64, 1_024, 65_536
MAX_QUANTITE = 10**15  # budget en micro-euros, appels, dates en millisecondes
MAX_TTL_S = 86_400
FENETRE_MS, DERIVE_MS = 30_000, 2_000  # âge admis d'un appel, avance d'horloge admise
RETENTION_MS = FENETRE_MS + DERIVE_MS  # un sceau admis est gardé jusque-là ; REJEU_IMPOSSIBLE prouve que cela suffit
MAX_SCEAUX, MAX_PREUVES, DELAI_Z3_MS = 200_000, 4_096, 2_000
_RE_NOM = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}")
_RE_SEL, _RE_SCEAU = re.compile(r"[0-9a-f]{32}"), re.compile(r"[0-9a-f]{64}")
_JOURNAL = logging.getLogger(__name__)
_ATELIER = threading.local()  # un contexte Z3 par fil : en créer un coûte 3 ms
_PROTOCOLE: dict = {}  # preuves des règles de l'autorité, faites une fois par processus
_segments_lus = functools.lru_cache(maxsize=4_096)(dc._segments)  # fonction pure ; un refus n'est pas gardé
_canonique = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False).encode


class ErreurDelegation(ValueError):
    """Demande mal formée ou impossible."""


@dataclass(frozen=True)
class AlerteSecurite:
    code: str
    agent: str
    detail: str
    horodatage_ms: int


class EscaladePrivileges(ErreurDelegation):
    """Un droit demandé dépasse celui du parent. `alerte` et `dimensions` disent lequel."""

    def __init__(self, alerte: AlerteSecurite, dimensions: tuple):
        super().__init__(f"{alerte.code} ({alerte.agent}) : {alerte.detail}")
        self.alerte, self.dimensions = alerte, dimensions


# -------------------------------------------------------------------------------------------------- lecture stricte
def _entier(valeur, quoi: str, minimum: int = 0, maximum: int = MAX_QUANTITE) -> int:
    if type(valeur) is not int or not minimum <= valeur <= maximum:  # `True` est un `int` : comparer le type
        raise ErreurDelegation(f"{quoi} : entier de {minimum} à {maximum} attendu")
    return valeur


def _motif(valeur, motif: re.Pattern, quoi: str) -> str:
    """Le message nomme le champ, jamais sa valeur : elle peut venir d'un jeton fabriqué."""
    if type(valeur) is not str or not motif.fullmatch(valeur):
        raise ErreurDelegation(f"{quoi} : valeur absente ou mal formée")
    return valeur


def _liste(valeurs, quoi: str) -> tuple:
    if isinstance(valeurs, (str, bytes, Mapping)) or not isinstance(valeurs, Iterable):
        raise ErreurDelegation(f"{quoi} : liste attendue")
    valeurs = tuple(valeurs)
    if not 0 < len(valeurs) <= MAX_NOMS:
        raise ErreurDelegation(f"{quoi} : de 1 à {MAX_NOMS} valeurs")
    return valeurs


def _noms(valeurs, quoi: str) -> tuple:
    return tuple(sorted({_motif(v, _RE_NOM, quoi) for v in _liste(valeurs, quoi)}))


def _segments(chemin) -> tuple:
    """Lecture de l'étape 69 : chemin absolu, remontée, forme encodée ou ambiguë refusés."""
    if type(chemin) is not str or len(chemin) > MAX_CHEMIN:
        raise ErreurDelegation(f"chemin : texte de {MAX_CHEMIN} caractères au plus attendu")
    try:
        return _segments_lus(chemin)
    except dc._Refus as refus:
        raise ErreurDelegation(f"chemin refusé : {refus.detail}") from None


def _zones(chemins) -> tuple:
    """Dossiers sous forme unique : un dossier déjà couvert par un autre disparaît. « . » : tout le périmètre."""
    zones = sorted({_segments(c) for c in _liste(chemins, "chemins")})
    return tuple("/".join(z) or "." for z in zones if not any(dc._prefixe(a, z) for a in zones if a != z))


def _decouper(zone: str) -> tuple:
    return () if zone == "." else tuple(zone.split("/"))


def _objet(brut, champs: tuple, quoi: str) -> dict:
    if type(brut) is not dict or set(brut) != set(champs):
        raise ErreurDelegation(f"{quoi} : exactement les champs {', '.join(champs)} attendus")
    return brut


def _lire(texte, quoi: str) -> dict:
    if not isinstance(texte, (str, bytes)):
        raise ErreurDelegation(f"{quoi} : texte JSON attendu")
    try:
        return hc.lire_json(texte)
    except hc.ErreurHippolyte as exc:
        raise ErreurDelegation(f"{quoi} : {exc}") from None


# ------------------------------------------------------------------------------------------------- caveats et jetons
def _mac(cle: bytes, domaine: bytes, message: bytes) -> bytes:
    """Le domaine sépare les usages : sans lui, le sceau d'un appel bien choisi serait la clé d'un caveat."""
    return hmac.digest(cle, domaine + b"\n" + message, "sha256")


def _identifiant(signature: bytes) -> str:
    return _mac(signature, b"identifiant", b"").hex()[:32]


@dataclass(frozen=True, slots=True)
class CaveatRestricteur:
    """Les droits d'un maillon, en entier. `expire_ms` est une date (exclue), pas une durée."""
    agent: str
    outils: tuple
    actions: tuple
    chemins: tuple
    budget: int  # micro-euros
    appels: int
    expire_ms: int
    delegations: int  # sauts encore permis sous ce maillon
    sel: str

    def __post_init__(self):
        poser = functools.partial(object.__setattr__, self)
        _motif(self.agent, _RE_NOM, "agent")
        poser("outils", _noms(self.outils, "outils"))
        poser("actions", _noms(self.actions, "actions"))
        if not set(self.actions) <= set(ACTIONS):
            raise ErreurDelegation(f"actions : parmi {', '.join(ACTIONS)}")
        poser("chemins", _zones(self.chemins))
        _entier(self.budget, "budget")
        _entier(self.appels, "appels", 1)
        _entier(self.expire_ms, "expire_ms", 1)
        _entier(self.delegations, "delegations", 0, MAX_CHAINE - 1)
        _motif(self.sel, _RE_SEL, "sel")

    def vers_dict(self) -> dict:
        return {"agent": self.agent, "outils": self.outils, "actions": self.actions, "chemins": self.chemins,
                "budget": self.budget, "appels": self.appels, "expire_ms": self.expire_ms,
                "delegations": self.delegations, "sel": self.sel}

    def octets(self) -> bytes:
        return _canonique(self.vers_dict()).encode("ascii")

    @classmethod
    def depuis_dict(cls, brut) -> CaveatRestricteur:
        return cls(**_objet(brut, cls.__slots__, "caveat"))


def droits_elargis(parent: CaveatRestricteur, enfant: CaveatRestricteur) -> tuple:
    """Second calcul, sans solveur : les dimensions où l'enfant dépasse son parent."""
    zones = [_decouper(z) for z in parent.chemins]
    fautes = {"outils": not set(enfant.outils) <= set(parent.outils),
              "actions": not set(enfant.actions) <= set(parent.actions),
              "chemins": not all(dc._dans_zones(_decouper(z), zones) for z in enfant.chemins),
              "delegations": enfant.delegations >= parent.delegations,
              **{nom: getattr(enfant, nom) > getattr(parent, nom) for nom in ("budget", "appels", "expire_ms")}}
    return tuple(nom for nom in DIMENSIONS if fautes[nom])


def droits_reduits(parent: CaveatRestricteur, enfant: CaveatRestricteur) -> bool:
    """L'enfant a perdu un appel au moins : le parent le dépasse quelque part. Un droit élargi n'est pas une
    réduction, et le nombre de délégations, qui baisse toujours, ne compte pas."""
    return any(nom != "delegations" for nom in droits_elargis(enfant, parent))


@dataclass(frozen=True)
class JetonCapacitaire:
    """Ce que garde un agent. `signature` est son secret : elle signe ses appels et ses sous-délégations."""
    caveats: tuple
    signature: bytes = field(repr=False)

    def __post_init__(self):
        if not self.caveats or len(self.caveats) > MAX_CHAINE or any(
                type(c) is not CaveatRestricteur for c in self.caveats):
            raise ErreurDelegation(f"jeton : de 1 à {MAX_CHAINE} caveats")
        if type(self.signature) is not bytes or len(self.signature) != 32:
            raise ErreurDelegation("jeton : signature de 32 octets attendue")

    @property
    def droits(self) -> CaveatRestricteur:
        return self.caveats[-1]

    @property
    def identifiant(self) -> str:
        """Public : il sert à révoquer, il ne donne aucun droit."""
        return _identifiant(self.signature)

    def signer(self, outil: str, arguments: Mapping, horloge: Callable = time.time) -> AppelCapacitaire:
        try:
            texte = _canonique(dict(arguments))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ErreurDelegation(f"arguments : objet JSON attendu ({type(exc).__name__})") from None
        appel = AppelCapacitaire(self.caveats, outil, texte, int(horloge() * 1000), secrets.token_hex(16), "0" * 64)
        return dataclasses.replace(appel, sceau=appel.sceller(self.signature).hex())

    def exporter(self) -> str:
        """Pour remettre le jeton au sous-agent, par un canal sûr : le texte contient le secret."""
        return _canonique({"schema": SCHEMA, "caveats": [c.vers_dict() for c in self.caveats],
                           "signature": self.signature.hex()})

    @classmethod
    def importer(cls, texte: str) -> JetonCapacitaire:
        brut = _objet(_lire(texte, "jeton"), ("schema", "caveats", "signature"), "jeton")
        if brut["schema"] != SCHEMA or type(brut["caveats"]) is not list:
            raise ErreurDelegation("jeton : schéma inconnu")
        return cls(tuple(map(CaveatRestricteur.depuis_dict, brut["caveats"][:MAX_CHAINE + 1])),
                   bytes.fromhex(_motif(brut["signature"], _RE_SCEAU, "signature")))


@dataclass(frozen=True, slots=True)
class AppelCapacitaire:
    """Un appel signé. `arguments` est le texte JSON scellé : c'est lui que l'hôte exécute, après relecture."""
    caveats: tuple
    outil: str
    arguments: str
    horodatage_ms: int
    nonce: str
    sceau: str

    def __post_init__(self):
        if type(self.caveats) is not tuple or not 0 < len(self.caveats) <= MAX_CHAINE or any(
                type(c) is not CaveatRestricteur for c in self.caveats):
            raise ErreurDelegation(f"appel : de 1 à {MAX_CHAINE} caveats")
        _motif(self.outil, _RE_NOM, "outil")
        if type(self.arguments) is not str or len(self.arguments) > MAX_ARGUMENTS:
            raise ErreurDelegation(f"arguments : {MAX_ARGUMENTS} caractères au plus")
        _entier(self.horodatage_ms, "horodatage_ms")
        _motif(self.nonce, _RE_SEL, "nonce")
        _motif(self.sceau, _RE_SCEAU, "sceau")

    def sceller(self, signature: bytes) -> bytes:
        corps = _canonique([self.outil, self.arguments, self.horodatage_ms, self.nonce])
        return _mac(signature, b"appel", corps.encode("ascii"))

    def vers_json(self) -> str:
        return _canonique({"schema": SCHEMA, "caveats": [c.vers_dict() for c in self.caveats], "outil": self.outil,
                           "arguments": self.arguments, "horodatage_ms": self.horodatage_ms, "nonce": self.nonce,
                           "sceau": self.sceau})

    @classmethod
    def depuis_json(cls, texte: str | bytes) -> AppelCapacitaire:
        brut = _objet(_lire(texte, "appel"), ("schema", *cls.__slots__), "appel")
        if brut.pop("schema") != SCHEMA or type(brut["caveats"]) is not list:
            raise ErreurDelegation("appel : schéma inconnu")
        caveats = tuple(map(CaveatRestricteur.depuis_dict, brut.pop("caveats")[:MAX_CHAINE + 1]))
        return cls(caveats, **brut)


def _alerter(code: str, agent: str, detail: str, maintenant_ms: int) -> AlerteSecurite:
    _JOURNAL.warning("%s agent=%s %s", code, agent, detail)
    return AlerteSecurite(code, agent, detail, maintenant_ms)


def attenuer_jeton(jeton: JetonCapacitaire, agent: str, *, outils=None, actions=None, chemins=None,
                   budget: int | None = None, appels: int | None = None, ttl_s: float | None = None,
                   delegations: int | None = None, horloge: Callable = time.time) -> JetonCapacitaire:
    """Jeton d'un sous-agent, fait hors ligne par le porteur. Un droit non précisé est hérité. Demander plus que le
    parent, sur une seule dimension, lève `EscaladePrivileges` : rien n'est rogné en silence."""
    parent, maintenant = jeton.droits, int(horloge() * 1000)
    if parent.expire_ms <= maintenant:
        raise ErreurDelegation("le jeton du parent a expiré : rien à déléguer")
    if ttl_s is not None and (type(ttl_s) not in (int, float) or not 0.001 <= ttl_s <= MAX_TTL_S):
        raise ErreurDelegation(f"ttl_s : de 0,001 à {MAX_TTL_S} secondes")
    herite = {"outils": outils, "actions": actions, "chemins": chemins, "budget": budget, "appels": appels,
              "expire_ms": None if ttl_s is None else maintenant + int(ttl_s * 1000), "delegations": delegations}
    herite = {nom: getattr(parent, nom) if valeur is None else valeur for nom, valeur in herite.items()}
    if delegations is None:
        herite["delegations"] = max(0, parent.delegations - 1)
    enfant = CaveatRestricteur(agent=agent, sel=secrets.token_hex(16), **herite)
    if fautes := droits_elargis(parent, enfant):
        detail = f"délégation de {parent.agent} refusée, droits élargis : {', '.join(fautes)}"
        raise EscaladePrivileges(_alerter(ESCALADE, enfant.agent, detail, maintenant), fautes)
    if not droits_reduits(parent, enfant):
        raise ErreurDelegation("atténuation nulle : un sous-agent reçoit strictement moins que son parent")
    return JetonCapacitaire((*jeton.caveats, enfant), _mac(jeton.signature, b"caveat", enfant.octets()))


# --------------------------------------------------------------------------------------------------------- preuve Z3
class _Moteur:
    """Contexte, solveur et variables d'un fil. L'appel cherché est entièrement symbolique."""

    def __init__(self):
        try:
            import z3
        except ImportError:
            raise ErreurDelegation("z3-solver est absent : aucune preuve, donc aucune délégation") from None
        self.z3, self.ctx = z3, z3.Context()
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.outil, self.action, self.longueur, self.depense, self.instant, self.deja, self.niveau = (
            self.entiers("outil action longueur depense instant deja niveau"))  # `depense` : cet appel compris
        self.positifs = [v >= 0 for v in (self.longueur, self.depense, self.instant, self.deja, self.niveau)]

    def entiers(self, noms: str) -> list:
        return [self.z3.Int(nom, self.ctx) for nom in noms.split()]

    def chercher(self, *formules):
        """Un modèle, faux s'il est prouvé qu'il n'y en a pas, rien si Z3 n'a pas conclu."""
        self.solveur.push()
        try:
            self.solveur.add(self.z3.And(*formules, self.z3.BoolVal(True, self.ctx)))
            issue = self.solveur.check()
            if issue == self.z3.sat:
                return self.solveur.model()
            return False if issue == self.z3.unsat else None
        finally:
            self.solveur.pop()

    def permis(self, droits: CaveatRestricteur, codes: dict, segments: list):
        """« L'appel symbolique tient dans ces droits. » Un nom hors de la chaîne garde un code libre."""
        ou, et = self.z3.Or, self.z3.And
        zones = [_decouper(z) for z in droits.chemins]
        return et(ou([self.outil == codes[o] for o in droits.outils]),
                  ou([self.action == codes[a] for a in droits.actions]),
                  ou([et([self.longueur >= len(z), *(s == codes[n] for s, n in zip(segments, z, strict=False))])
                      for z in zones]),
                  self.instant < droits.expire_ms, self.deja < droits.appels, self.depense <= droits.budget)


def _moteur() -> _Moteur:
    if getattr(_ATELIER, "moteur", None) is None:
        _ATELIER.moteur = _Moteur()
    return _ATELIER.moteur


def _issue(modele) -> str:
    return INDECIS if modele is None else REFUTE if modele is not False else PROUVE


def prouver_protocole(retention_ms: int = RETENTION_MS, debit_partage: bool = True, heritage: bool = True) -> dict:
    """Trois énoncés sur les règles de l'autorité, pour toutes les chaînes. Les paramètres permettent de vérifier que
    la preuve dit quelque chose : une rétention trop courte, un débit non partagé, ou une révocation dont les enfants
    n'héritent pas sont réfutés."""
    cle = retention_ms, debit_partage, heritage
    if cle in _PROTOCOLE:
        return dict(_PROTOCOLE[cle])
    m = _moteur()
    ou, et, non = m.z3.Or, m.z3.And, m.z3.Not
    # Un parent (plafond B, compteur z) a dépensé x0 lui-même ou par d'autres, x1 et x2 par deux enfants. Tout tient,
    # puis l'un des trois paie c après contrôle : tout tient-il encore ? Un pas suffit, le reste suit par récurrence.
    b, b1, b2, x0, x1, x2, z, c = m.entiers("B B1 B2 x0 x1 x2 z c")
    fautes = []
    for rang, (controle, *apres) in enumerate((
            (z + c <= b, x0 + c, x1, x2), (x1 + c <= b1, x0, x1 + c, x2), (x2 + c <= b2, x0, x1, x2 + c))):
        debite = debit_partage or rang == 0  # l'appel d'un enfant est-il contrôlé et compté chez son parent ?
        suivi = sum(apres) if debit_partage else apres[0]
        tient = et(sum(apres) <= b, apres[1] <= b1, apres[2] <= b2, z + (c if debite else 0) == suivi)
        fautes.append(et(controle, *([z + c <= b] if debite else []), non(tient)))
    plafonds = m.chercher(*(v >= 0 for v in (b, b1, b2, x0, x1, x2, c)), z == (x0 + x1 + x2 if debit_partage else x0),
                          x0 + x1 + x2 <= b, x1 <= b1, x2 <= b2, ou(fautes))
    # Révoquer le maillon j refuse tout descendant, et rien qui ne descende pas d'un révoqué.
    revoques = [m.z3.Bool(f"revoque_{i}", m.ctx) for i in range(MAX_CHAINE)]
    refuses = [revoques[0]]
    for r in revoques[1:]:
        refuses.append(ou(refuses[-1], r) if heritage else r)
    lignees = [(refuse, revoques[:k + 1]) for k, refuse in enumerate(refuses)]
    cascade = m.chercher(ou([ou([et(r, non(refuse)) for r in lignee]) for refuse, lignee in lignees]
                            + [et(refuse, *map(non, lignee)) for refuse, lignee in lignees]))
    # Un appel daté h, admis en t1, est représenté en t2 : trop vieux, ou son sceau est encore gardé.
    h, t1, t2 = m.entiers("h t1 t2")
    frais = [et(h - DERIVE_MS <= t, t <= h + FENETRE_MS) for t in (t1, t2)]
    rejeu = m.chercher(*frais, t2 >= t1, t2 > t1 + retention_ms)
    issues = {PLAFONDS: _issue(plafonds), CASCADE: _issue(cascade), ANTI_REJEU: _issue(rejeu)}
    if INDECIS not in issues.values():  # un délai dépassé sous la charge ne doit pas rester
        _PROTOCOLE[cle] = issues
    return dict(issues)


@dataclass(frozen=True)
class PreuveDelegation:
    statut: str
    enonces: dict
    maillon: int | None  # premier maillon fautif (1 : le premier sous-agent)
    dimensions: tuple  # droits élargis, d'après le second calcul
    contre_exemple: dict | None  # un appel permis à l'enfant et refusé à son parent
    temoins: tuple  # par saut, un appel que l'enfant a perdu
    empreinte: str
    duree_ms: float

    @property
    def certifiee(self) -> bool:
        return self.statut == CHAINE_PROUVEE


def verifier_chaine_delegation_z3(chaine: JetonCapacitaire | Iterable) -> PreuveDelegation:
    """Prouve qu'une chaîne ne fait que réduire les droits, ou rend l'appel qui montre le contraire. Les signatures ne
    sont pas regardées ici : l'autorité les vérifie avant."""
    debut = time.perf_counter()
    caveats = chaine.caveats if isinstance(chaine, JetonCapacitaire) else tuple(chaine)
    if not 0 < len(caveats) <= MAX_CHAINE or any(type(c) is not CaveatRestricteur for c in caveats):
        raise ErreurDelegation(f"chaîne : de 1 à {MAX_CHAINE} caveats")
    m = _moteur()
    et, non = m.z3.And, m.z3.Not
    zones = [_decouper(z) for c in caveats for z in c.chemins]
    noms = dict.fromkeys([*(n for c in caveats for n in (*c.outils, *c.actions)), *(s for z in zones for s in z)])
    codes = {nom: rang for rang, nom in enumerate(noms, 1)}
    segments = [m.z3.Int(f"segment_{i}", m.ctx) for i in range(max(map(len, zones)))]
    permis = [m.permis(c, codes, segments) for c in caveats]
    libelles = {rang: nom for nom, rang in codes.items()}

    def decrire(modele) -> dict:
        def lire(variable) -> int:
            return modele.eval(variable, model_completion=True).as_long()
        longueur = lire(m.longueur)
        chemin = [libelles.get(lire(s), "autre") for s in segments[:longueur]]
        return {"outil": libelles.get(lire(m.outil), "autre"), "action": libelles.get(lire(m.action), "autre"),
                "chemin": "/".join(chemin) or ".", "depense": lire(m.depense), "instant_ms": lire(m.instant),
                "appels_deja_faits": lire(m.deja)}

    fautif, contre_exemple, inclus, strictes, temoins = None, None, PROUVE, [], []
    for rang, ((parent, p), (enfant, e)) in enumerate(pairwise(zip(caveats, permis, strict=True)), 1):
        # L'enfant peut déléguer au niveau n s'il lui reste plus de n sauts ; son parent en a compté un de plus.
        profond = et(m.niveau < enfant.delegations, m.niveau + 1 >= parent.delegations)
        trop = m.chercher(*m.positifs, m.z3.Or(et(e, non(p)), profond))
        if trop is not False and fautif is None:
            inclus, fautif = _issue(trop), rang
            contre_exemple = decrire(trop) if trop else None
        perdu = m.chercher(*m.positifs, p, non(e))
        strictes.append(_issue(perdu))
        temoins.append(decrire(perdu) if perdu else None)
    enonces = {
        INCLUS: inclus,
        STRICTE: INDECIS if INDECIS in strictes else REFUTE if PROUVE in strictes else PROUVE,  # il faut un témoin
        RACINE: _issue(m.chercher(*m.positifs, permis[-1], non(permis[0]))), **prouver_protocole()}
    ecarts = [(droits_elargis(a, b), droits_reduits(a, b)) for a, b in pairwise(caveats)]
    dimensions = next((fautes for fautes, _ in ecarts if fautes), ())
    accord = (enonces[INCLUS] == PROUVE) == (not dimensions) and (enonces[STRICTE] == PROUVE) == all(
        reduit for _, reduit in ecarts)
    statut = (CHAINE_INDECISE if INDECIS in enonces.values() else DIVERGENCE if not accord
              else CHAINE_PROUVEE if set(enonces.values()) == {PROUVE} else CHAINE_REFUTEE)
    if fautif is None and enonces[STRICTE] == REFUTE:
        fautif = strictes.index(PROUVE) + 1
    corps = _canonique([SCHEMA, [c.vers_dict() for c in caveats], statut, enonces]).encode("ascii")
    return PreuveDelegation(statut, enonces, fautif, dimensions, contre_exemple, tuple(temoins),
                            hashlib.sha256(corps).hexdigest(), round((time.perf_counter() - debut) * 1000, 3))


# --------------------------------------------------------------------------------------------------------- l'autorité
@dataclass(frozen=True)
class OutilDeclare:
    """Ce que l'hôte sait d'un outil : son action, ses arguments qui sont des chemins, et les autres. Un argument non
    déclaré est refusé : il pourrait porter un chemin que personne n'a contrôlé."""
    action: str
    chemins: tuple = ("chemin",)
    autres: tuple = ()

    def __post_init__(self):
        if self.action not in ACTIONS:
            raise ErreurDelegation(f"action : parmi {', '.join(ACTIONS)}")
        for nom in ("chemins", "autres"):
            valeurs = getattr(self, nom)
            object.__setattr__(self, nom, _noms(valeurs, nom) if valeurs else ())


@dataclass(frozen=True, slots=True)
class VerdictAppel:
    autorise: bool
    motif: str
    agent: str
    detail: str
    lignee: tuple  # (agent, identifiant) de la racine à l'appelant : de quoi révoquer le bon maillon
    arguments: dict | None  # relus du texte scellé ; présents seulement si l'appel est admis


class _Refus(Exception):
    def __init__(self, motif: str, detail: str):
        self.motif, self.detail = motif, detail


class AutoriteCapacitaire:
    """Émet les jetons racine et juge les appels. Une seule par système : elle seule a la clé et les compteurs."""

    def __init__(self, outils: Mapping[str, OutilDeclare], horloge: Callable = time.time):
        if not outils or any(type(o) is not OutilDeclare for o in outils.values()):
            raise ErreurDelegation("outils : au moins un `OutilDeclare`")
        self._outils = dict(zip(map(functools.partial(_motif, motif=_RE_NOM, quoi="outil"), outils), outils.values(),
                                strict=True))
        self._cle, self._horloge, self._verrou = secrets.token_bytes(32), horloge, threading.RLock()
        self._instant = 0
        self._compteurs: dict = {}  # identifiant du maillon : [appels, dépense, expiration]
        self._sceaux: set = set()
        self._sortie: deque = deque()  # (date d'oubli, sceau), dans l'ordre d'admission
        self._preuves: dict = {}
        self._revoques: dict = {}
        self.alertes: deque = deque(maxlen=4_096)

    def _maintenant(self) -> int:
        """Ne recule jamais : une horloge remise en arrière ne rend pas vie à un jeton expiré ni à un appel oublié."""
        self._instant = max(self._instant, int(self._horloge() * 1000))
        return self._instant

    def emettre(self, agent: str, *, outils, actions, chemins, budget: int, appels: int, ttl_s: float,
                delegations: int = 3) -> JetonCapacitaire:
        if type(ttl_s) not in (int, float) or not 0.001 <= ttl_s <= MAX_TTL_S:
            raise ErreurDelegation(f"ttl_s : de 0,001 à {MAX_TTL_S} secondes")
        with self._verrou:
            expire = self._maintenant() + int(ttl_s * 1000)
        racine = CaveatRestricteur(agent, outils, actions, chemins, budget, appels, expire, delegations,
                                   secrets.token_hex(16))
        if inconnus := set(racine.outils) - set(self._outils):
            raise ErreurDelegation(f"outils non déclarés : {', '.join(sorted(inconnus))}")
        return JetonCapacitaire((racine,), _mac(self._cle, b"caveat", racine.octets()))

    def _signatures(self, caveats: tuple) -> list:
        signatures, cle = [], self._cle
        for caveat in caveats:
            cle = _mac(cle, b"caveat", caveat.octets())
            signatures.append(cle)
        return signatures

    def verifier(self, appel: AppelCapacitaire | str | bytes, *, cout: int) -> VerdictAppel:
        """Admet et débite un appel, ou le refuse sans rien débiter. `cout` : pire cas en micro-euros, calculé par
        l'hôte. Exécuter ensuite `verdict.arguments`, pas une autre copie."""
        _entier(cout, "cout")
        agent, lignee = "inconnu", ()
        try:
            try:
                if type(appel) is not AppelCapacitaire:
                    appel = AppelCapacitaire.depuis_json(appel)
            except ErreurDelegation as exc:
                raise _Refus(MALFORME, str(exc)) from None
            signatures = self._signatures(appel.caveats)
            sceau = appel.sceller(signatures[-1])
            if not hmac.compare_digest(sceau.hex(), appel.sceau):
                raise _Refus(FALSIFIE, "le sceau ne correspond ni à la chaîne ni à l'appel")
            agent = appel.caveats[-1].agent  # authentifié à partir d'ici
            lignee = tuple((c.agent, _identifiant(s)) for c, s in zip(appel.caveats, signatures, strict=True))
            with self._verrou:
                arguments = self._admettre(appel, sceau, lignee, cout)
            return VerdictAppel(True, AUTORISE, agent, "", lignee, arguments)
        except _Refus as refus:
            if refus.motif in ALERTES:
                self.alertes.append(_alerter(refus.motif, agent, refus.detail, int(self._horloge() * 1000)))
            return VerdictAppel(False, refus.motif, agent, refus.detail, lignee, None)

    def _admettre(self, appel: AppelCapacitaire, sceau: bytes, lignee: tuple, cout: int) -> dict:
        for nom, identifiant in lignee:
            if identifiant in self._revoques:
                raise _Refus(REVOQUE, f"maillon révoqué : {nom}")
        preuve = self._preuve(lignee[-1][1], appel.caveats)
        if not preuve.certifiee:
            quoi = ", ".join(preuve.dimensions) or "aucun droit retiré"
            raise _Refus(ESCALADE if preuve.dimensions else NON_PROUVEE,
                         f"chaîne refusée au maillon {preuve.maillon} ({preuve.statut}) : {quoi}")
        droits, maintenant = appel.caveats[-1], self._maintenant()
        if droits.expire_ms <= maintenant:  # la feuille expire la première : DROITS_INCLUS le prouve
            raise _Refus(EXPIRE, "la durée de vie du jeton est écoulée")
        if not appel.horodatage_ms - DERIVE_MS <= maintenant <= appel.horodatage_ms + FENETRE_MS:
            raise _Refus(PERIME, "appel trop ancien, ou daté du futur")
        while self._sortie and self._sortie[0][0] < maintenant:
            self._sceaux.discard(self._sortie.popleft()[1])
        if sceau in self._sceaux:
            raise _Refus(REJEU, "cet appel a déjà été admis")
        arguments = self._controler_droits(appel, droits)
        compteurs = [self._compteurs.get(i) or [0, 0, c.expire_ms] for (_, i), c in zip(lignee, appel.caveats,
                                                                                        strict=True)]
        for (nom, _), c, (appels, depense, _) in zip(lignee, appel.caveats, compteurs, strict=True):
            if appels >= c.appels:
                raise _Refus(APPELS_EPUISES, f"plafond de {c.appels} appels atteint : {nom} et ses sous-agents")
            if depense + cout > c.budget:
                raise _Refus(BUDGET_EPUISE, f"plafond de {c.budget} micro-euros dépassé : {nom} et ses sous-agents")
        if len(self._sceaux) >= MAX_SCEAUX:
            raise _Refus(SATURE, "trop d'appels récents à retenir contre le rejeu")
        if len(self._compteurs) > 2 * MAX_PREUVES:
            self._compteurs = {i: c for i, c in self._compteurs.items() if c[2] > maintenant}
        for (_, identifiant), compteur in zip(lignee, compteurs, strict=True):
            self._compteurs[identifiant] = [compteur[0] + 1, compteur[1] + cout, compteur[2]]
        self._sceaux.add(sceau)
        self._sortie.append((maintenant + RETENTION_MS, sceau))
        return arguments

    def _preuve(self, identifiant: str, caveats: tuple) -> PreuveDelegation:
        """L'identifiant dérive de toute la chaîne : deux chaînes différentes ne partagent pas une preuve."""
        preuve = self._preuves.get(identifiant)
        if preuve is None:
            while len(self._preuves) >= MAX_PREUVES:
                del self._preuves[next(iter(self._preuves))]
            preuve = verifier_chaine_delegation_z3(caveats)
            if preuve.statut != CHAINE_INDECISE:
                self._preuves[identifiant] = preuve
        return preuve

    def _controler_droits(self, appel: AppelCapacitaire, droits: CaveatRestricteur) -> dict:
        outil = self._outils.get(appel.outil)
        if outil is None or appel.outil not in droits.outils:
            raise _Refus(HORS_DROITS, "outil non accordé")
        if outil.action not in droits.actions:
            raise _Refus(HORS_DROITS, f"action non accordée : {outil.action}")
        try:
            arguments = _lire(appel.arguments, "arguments")
            if not set(outil.chemins) <= set(arguments) <= {*outil.chemins, *outil.autres}:
                raise ErreurDelegation("arguments : chemin absent, ou argument non déclaré")
            chemins = [_segments(arguments[nom]) for nom in outil.chemins]
        except ErreurDelegation as exc:
            raise _Refus(HORS_DROITS, str(exc)) from None
        zones = [_decouper(z) for z in droits.chemins]
        if not all(dc._dans_zones(c, zones) for c in chemins):
            raise _Refus(HORS_DROITS, "chemin hors des dossiers accordés")
        return arguments

    def revoquer(self, cible: JetonCapacitaire | str, raison: str = "") -> dict:
        """Coupe un maillon et toute sa descendance. L'appel suivant est refusé, le parent n'est pas touché."""
        if isinstance(cible, JetonCapacitaire):
            if not hmac.compare_digest(self._signatures(cible.caveats)[-1], cible.signature):
                raise ErreurDelegation("jeton inconnu de cette autorité : rien n'a été révoqué")
            identifiant = cible.identifiant
        else:
            identifiant = _motif(cible, _RE_SEL, "identifiant")
        with self._verrou:
            nouveau = identifiant not in self._revoques
            self._revoques.setdefault(identifiant, (self._maintenant(), str(raison)[:200]))
            return {"identifiant": identifiant, "nouveau": nouveau, "revocations": len(self._revoques)}

    def consommation(self, jeton: JetonCapacitaire) -> dict:
        """Appels et dépense débités à ce maillon : les siens et ceux de sa descendance."""
        with self._verrou:
            appels, depense, _ = self._compteurs.get(jeton.identifiant) or (0, 0, 0)
        return {"appels": appels, "budget": depense}


def revoquer_jeton(autorite: AutoriteCapacitaire, cible: JetonCapacitaire | str, raison: str = "") -> dict:
    return autorite.revoquer(cible, raison)


# -------------------------------------------------------------------------------------------- démonstration et mesure
OUTILS_EXEMPLE = {"lire_fichier": OutilDeclare("lire"), "ecrire_fichier": OutilDeclare("ecrire", autres=("contenu",)),
                  "supprimer_fichier": OutilDeclare("supprimer")}


def exemple_chaine(horloge: Callable = time.time) -> tuple:
    """Autorité, puis Agent Root, Sous-Agent A et Sous-Agent B."""
    autorite = AutoriteCapacitaire(OUTILS_EXEMPLE, horloge)
    racine = autorite.emettre("agent-root", outils=tuple(OUTILS_EXEMPLE), actions=ACTIONS[:3],
                              chemins=["clients", "rapports"], budget=5_000_000, appels=1_000_000, ttl_s=3_600)
    a = attenuer_jeton(racine, "sous-agent-a", outils=["lire_fichier", "ecrire_fichier"], actions=["lire", "ecrire"],
                       chemins=["rapports"], budget=1_000_000, ttl_s=600, horloge=horloge)
    b = attenuer_jeton(a, "sous-agent-b", outils=["lire_fichier"], actions=["lire"], chemins=["rapports/2026"],
                       budget=200_000, ttl_s=60, horloge=horloge)
    return autorite, racine, a, b


def forger_enfant(jeton: JetonCapacitaire, **droits) -> JetonCapacitaire:
    """Ce que fait un sous-agent hostile : signer un caveat sans passer par `attenuer_jeton`. Le sceau est juste."""
    champs = {**jeton.droits.vers_dict(), "agent": "pirate", "delegations": max(0, jeton.droits.delegations - 1),
              "sel": secrets.token_hex(16), **droits}
    caveat = CaveatRestricteur(**champs)
    return JetonCapacitaire((*jeton.caveats, caveat), _mac(jeton.signature, b"caveat", caveat.octets()))


def rejouer_attaques() -> list:
    """(famille, attaque, motif du refus ou « APPEL_AUTORISE » si elle passe). Chacune sur une autorité neuve."""
    lecture, resultats = {"chemin": "rapports/2026/t1.md"}, []

    def tirer(famille: str, nom: str, preparer: Callable) -> None:
        autorite, *jetons = exemple_chaine()
        resultats.append((famille, nom, autorite.verifier(preparer(autorite, *jetons), cout=0).motif))

    def signer(jeton: JetonCapacitaire) -> AppelCapacitaire:
        return jeton.signer("lire_fichier", lecture)

    def modifier(appel: AppelCapacitaire, rang: int, **champs) -> AppelCapacitaire:
        caveats = list(appel.caveats)
        caveats[rang] = dataclasses.replace(caveats[rang], **champs)
        return dataclasses.replace(appel, caveats=tuple(caveats))

    larges = {"outils": (*OUTILS_EXEMPLE, "autre"), "actions": ACTIONS, "chemins": (".",), "budget": 10**9,
              "appels": 10**9, "expire_ms": 10**14, "delegations": 9}
    for nom, valeur in larges.items():
        tirer("escalade signée", nom, lambda _, r, a, b, n=nom, v=valeur: signer(forger_enfant(a, **{n: v})))
        for rang, maillon in enumerate(("racine", "a", "b")):
            tirer("caveat modifié", f"{nom} de {maillon}",
                  lambda _, r, a, b, n=nom, v=valeur, i=rang: modifier(signer(b), i, **{n: v}))
    tirer("chaîne", "dernier caveat retiré",
          lambda _, r, a, b: dataclasses.replace(signer(b), caveats=b.caveats[:-1]))
    tirer("chaîne", "caveats échangés",
          lambda _, r, a, b: dataclasses.replace(signer(b), caveats=(b.caveats[0], b.caveats[2], b.caveats[1])))
    tirer("chaîne", "jeton d'une autre autorité", lambda _, r, a, b: signer(exemple_chaine()[3]))
    tirer("chaîne", "sceau d'un appel pris pour une signature",
          lambda _, r, a, b: signer(JetonCapacitaire(b.caveats, bytes.fromhex(signer(b).sceau))))
    for nom, champs in (("argument", {"arguments": '{"chemin":"clients/x"}'}), ("outil", {"outil": "ecrire_fichier"}),
                        ("date", {"horodatage_ms": 1}), ("nonce", {"nonce": "0" * 32}),
                        ("sceau", {"sceau": "0" * 64})):
        tirer("appel modifié", nom, lambda _, r, a, b, c=champs: dataclasses.replace(signer(b), **c))

    def rejouer(autorite, _racine, _a, b):
        appel = signer(b)
        autorite.verifier(appel, cout=0)
        return appel.vers_json()  # le même, repassé par le réseau
    tirer("rejeu", "appel admis représenté", rejouer)
    tirer("rejeu", "appel gardé une minute",
          lambda _, r, a, b: b.signer("lire_fichier", lecture, lambda: time.time() - 60))
    for nom, rang in (("racine", 0), ("a", 1), ("b", 2)):
        def couper(autorite, *jetons, rang=rang):
            autorite.revoquer(jetons[rang])
            return signer(jetons[2])
        tirer("après révocation", f"de {nom}", couper)
    return resultats


def mesurer(repetitions: int = 2_000) -> dict:
    """Latences en millisecondes, sur la chaîne à trois maillons de l'exemple."""
    autorite, _, a, b = exemple_chaine()
    arguments = {"chemin": "rapports/2026/t1.md"}
    autorite.verifier(b.signer("lire_fichier", arguments), cout=0)  # la preuve de la chaîne est faite ici

    def chronometrer(fonction: Callable, entrees: list) -> dict:
        durees = []
        for entree in entrees:
            debut = time.perf_counter_ns()
            fonction(entree)
            durees.append((time.perf_counter_ns() - debut) / 1e6)
        durees.sort()
        return {"p50": round(statistics.median(durees), 4), "p95": round(durees[int(len(durees) * 0.95)], 4)}

    def verifier(appel) -> None:
        if not autorite.verifier(appel, cout=1).autorise:
            raise ErreurDelegation("mesure faussée : un appel légitime a été refusé")

    appels = [b.signer("lire_fichier", arguments) for _ in range(repetitions)]
    faux = [dataclasses.replace(appel, nonce="0" * 32) for appel in appels]
    textes = [b.signer("lire_fichier", arguments).vers_json() for _ in range(repetitions)]
    niveau, _JOURNAL.disabled = _JOURNAL.disabled, True
    try:
        return {"verification": chronometrer(verifier, appels), "verification_json": chronometrer(verifier, textes),
                "refus_falsification": chronometrer(lambda x: autorite.verifier(x, cout=1), faux),
                "signature_appel": chronometrer(lambda _: b.signer("lire_fichier", arguments), appels),
                "attenuation": chronometrer(lambda _: attenuer_jeton(a, "c", budget=1), appels),
                "preuve_z3_chaine_neuve": chronometrer(verifier_chaine_delegation_z3, [b] * min(repetitions, 200))}
    finally:
        _JOURNAL.disabled = niveau


def demontrer(repetitions: int = 2_000) -> dict:
    autorite, racine, a, b = exemple_chaine()
    t1 = {"chemin": "rapports/2026/t1.md"}
    appels = [("B lit un rapport de 2026", b, "lire_fichier", t1),
              ("B lit un rapport de 2025", b, "lire_fichier", {"chemin": "rapports/2025/t4.md"}),
              ("B remonte vers les clients", b, "lire_fichier", {"chemin": "rapports/2026/../../clients/x"}),
              ("B écrit", b, "ecrire_fichier", {**t1, "contenu": "x"}),
              ("A écrit", a, "ecrire_fichier", {**t1, "contenu": "x"})]
    scenario = [(nom, autorite.verifier(jeton.signer(outil, args), cout=50_000).motif)
                for nom, jeton, outil, args in appels]
    escalades = {}
    for nom, droits in (("actions", {"actions": ["lire", "supprimer"]}), ("chemins", {"chemins": ["clients"]}),
                        ("budget", {"budget": 2_000_000}), ("ttl_s", {"ttl_s": 3_000})):
        try:
            attenuer_jeton(a, "pirate", **droits)
            escalades[nom] = AUTORISE
        except EscaladePrivileges as exc:
            escalades[nom] = str(exc)
    pirate = forger_enfant(a, chemins=("clients",))
    preuve_pirate = verifier_chaine_delegation_z3(pirate)
    refus_pirate = autorite.verifier(pirate.signer("lire_fichier", {"chemin": "clients/x"}), cout=0)
    attaques = rejouer_attaques()
    revocation = revoquer_jeton(autorite, a, "démonstration")
    apres = {nom: autorite.verifier(jeton.signer("lire_fichier", t1), cout=0).motif
             for nom, jeton in (("agent-root", racine), ("sous-agent-a", a), ("sous-agent-b", b))}
    return {"version": VERSION, "chaine": [c.vers_dict() for c in b.caveats],
            "preuve": dataclasses.asdict(verifier_chaine_delegation_z3(b)), "appels": scenario,
            "escalades_refusees": escalades,
            "escalade_signee": {"motif": refus_pirate.motif, "contre_exemple": preuve_pirate.contre_exemple},
            "attaques": {"tentees": len(attaques), "bloquees": sum(m != AUTORISE for *_, m in attaques),
                         "passees": [ligne for ligne in attaques if ligne[2] == AUTORISE]},
            "revocation": revocation, "apres_revocation_de_a": apres, "latences_ms": mesurer(repetitions)}


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(prog="python -m src.delegation_capacitaire_agents",
                                        description="Délégation capacitaire atténuée, prouvée par Z3 (v1.74)")
    analyseur.add_argument("--repetitions", type=int, default=2_000)
    analyseur.add_argument("--json", action="store_true")
    options = analyseur.parse_args(arguments)
    if not 20 <= options.repetitions <= 100_000:
        analyseur.error("--repetitions : de 20 à 100 000")
    sys.stdout.reconfigure(encoding="utf-8")
    logging.getLogger(__name__).addHandler(logging.NullHandler())
    r = demontrer(options.repetitions)
    attendus = [AUTORISE, HORS_DROITS, HORS_DROITS, HORS_DROITS, AUTORISE]
    reussi = (r["preuve"]["statut"] == CHAINE_PROUVEE and [m for _, m in r["appels"]] == attendus
              and AUTORISE not in r["escalades_refusees"].values() and r["escalade_signee"]["motif"] == ESCALADE
              and not r["attaques"]["passees"]
              and list(r["apres_revocation_de_a"].values()) == [AUTORISE, REVOQUE, REVOQUE])
    if options.json:
        print(json.dumps({**r, "reussi": reussi}, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    print("1. Chaîne de délégation")
    for c in r["chaine"]:
        print(f"   {c['agent']:<13} {'/'.join(c['actions']):<22} {', '.join(c['chemins']):<18} "
              f"{c['budget'] / 1e6:.2f} EUR  délégations restantes : {c['delegations']}")
    print(f"   {r['preuve']['statut']} : " + ", ".join(f"{n} {v}" for n, v in r["preuve"]["enonces"].items()))
    print("2. Appels")
    for nom, motif in r["appels"]:
        print(f"   {nom:<28} {motif}")
    print("3. Escalades refusées à la délégation")
    for detail in r["escalades_refusees"].values():
        print(f"   {detail}")
    print(f"   Caveat signé à la main : {r['escalade_signee']['motif']}, contre-exemple Z3 : "
          f"{r['escalade_signee']['contre_exemple']}")
    print(f"4. Attaques : {r['attaques']['bloquees']} bloquées sur {r['attaques']['tentees']}")
    print("5. Révocation de sous-agent-a")
    for nom, motif in r["apres_revocation_de_a"].items():
        print(f"   {nom:<28} {motif}")
    print("6. Latences (ms)")
    for nom, mesure in r["latences_ms"].items():
        print(f"   {nom:<28} P50 {mesure['p50']:.4f}   P95 {mesure['p95']:.4f}")
    print("Tout est conforme." if reussi else "ÉCHEC : au moins un résultat n'est pas celui attendu.")
    return 0 if reussi else 1


if __name__ == "__main__":
    raise SystemExit(main())
