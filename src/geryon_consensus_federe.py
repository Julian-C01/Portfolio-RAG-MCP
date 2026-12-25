"""Bœufs de Géryon (v1.60, étape 71) — Travail X des 12 Travaux d'Hercule : consensus fédéré entre plusieurs nœuds,
signé et arbitré par Z3.

Plusieurs programmes de l'écosystème (cockpit, calcul, révision) tiennent chacun leur copie d'un même état. Quand
l'une diverge, il faut dire laquelle fait foi, et ne jamais en certifier deux. Chaque nœud signe un vote ;
l'orchestrateur compte, Z3 prouve le compte, et le résultat part dans un certificat qui se vérifie hors ligne.

Voter (`signer_vote`)
---------------------
Un vote est `(noeud, epoque, empreinte_etat, signature)`. La signature est un HMAC-SHA256 sous la clé du nœud, dérivée
de la clé de la fédération et de son nom : un nœud compromis ne peut pas signer pour un autre. Le nom de la fédération
et l'époque sont signés aussi, pour qu'un vote ne resserve ni ailleurs ni plus tard. Un nœud signe un seul état par
époque : pour changer d'avis après un refus, il attend la suivante.

Compter (`OrchestrateurConsensusGeryon`)
----------------------------------------
L'urne ne garde par nœud et par motif que ce qu'il faut pour juger : elle reste bornée sous un flot de faux votes, et
l'ordre d'arrivée ne change rien au certificat. Le quorum se compte sur tous les nœuds inscrits, même en quarantaine :
sinon, faire exclure des nœuds suffirait à l'abaisser. Il doit être atteint en nombre et en poids, donc aucun poids ne
dispense de la majorité des nœuds. Z3 cherche une faute ; s'il n'en trouve pas (UNSAT), quatre théorèmes tiennent :

- `QUORUM_STRICT` : plus de la moitié des nœuds inscrits, ou le seuil configuré (2/3 au moins) ;
- `SANS_DOUBLE_VOTE` : aucun nœud n'est compté deux fois, ni compté alors qu'il a signé deux états ;
- `SIGNATAIRES_LEGITIMES` : tout vote compté vient d'un nœud inscrit et libre, signature valide, bonne époque ;
- `PROPOSITION_UNIQUE` : aucune autre proposition n'atteint le quorum.

Sans quorum, c'est `AUCUN_QUORUM` que Z3 prouve : le refus est établi lui aussi, et rien n'est signé. La lecture
directe en Python tranche les mêmes questions ; un désaccord ou un délai dépassé vaut refus.

Isoler
------
Un vote fautif est écarté aussitôt, sans gêner les autres. La quarantaine n'est durable que pour une faute que seul le
nœud a pu signer : deux états à la même époque, ou un état contraire au consensus. Une signature fausse ou un vote
périmé n'écartent que ce vote : n'importe qui peut en envoyer au nom d'un nœud honnête, qui serait sinon exclu à sa
place.

Limites
-------
- HMAC est symétrique : qui détient la clé de la fédération peut signer pour tous et fabriquer un certificat. Il ne
  prouve donc rien à un tiers contre l'orchestrateur ; il faudrait des signatures asymétriques (Ed25519).
- Un seul orchestrateur par fédération. Avec deux, un nœud qui signe deux états peut faire certifier les deux.
- Le consensus dit quel état la majorité a signé, pas qu'il est juste. Une majorité de nœuds complices l'emporte.
- La mémoire des époques est un fichier signé : le remplacer par une ancienne version ne se voit pas.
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
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

VERSION = "1.60"
SCHEMA = "usine-gnj/consensus-geryon/1"
SCHEMA_VOTE = "usine-gnj/vote-geryon/1"
SCHEMA_CLE = "usine-gnj/cle-noeud-geryon/1"
SCHEMA_ETAT = "usine-gnj/etat-geryon/1"
VARIABLE_CLE = "USINE_GERYON_CLE"
VARIABLE_CLE_NOEUD = "USINE_GERYON_CLE_NOEUD"
VARIABLE_DOSSIER = "USINE_GERYON_DOSSIER"
BUDGET_MS = 15.0                     # un cycle complet, médiane
DELAI_Z3_MS = 2_000                  # au-delà, Z3 rend « unknown » et rien n'est signé
MODES = ("resoudre", "verifier")

FEDERATION = "usine-gnj"
MAJORITE_STRICTE = "majorite_stricte"

CONSENSUS_CERTIFIE_Z3 = "CONSENSUS_CERTIFIE_Z3"
CONSENSUS_REJETE_Z3 = "CONSENSUS_REJETE_Z3"
CERTIFICAT_VALIDE = "CERTIFICAT_VALIDE"
CERTIFICAT_REJETE = "CERTIFICAT_REJETE"

QUORUM_STRICT = "QUORUM_STRICT"
SANS_DOUBLE_VOTE = "SANS_DOUBLE_VOTE"
SIGNATAIRES_LEGITIMES = "SIGNATAIRES_LEGITIMES"
PROPOSITION_UNIQUE = "PROPOSITION_UNIQUE"
THEOREMES = (QUORUM_STRICT, SANS_DOUBLE_VOTE, SIGNATAIRES_LEGITIMES, PROPOSITION_UNIQUE)
AUCUN_QUORUM = "AUCUN_QUORUM"
PROUVE, REFUTE, INDECIS, DIVERGENCE = "PROUVE", "REFUTE", "INDECIS", "DIVERGENCE"

# Sort d'un vote à son arrivée
VOTE_RECU = "VOTE_RECU"
VOTE_ILLISIBLE = "VOTE_ILLISIBLE"
NOEUD_INCONNU = "NOEUD_INCONNU"
SIGNATURE_INVALIDE = "SIGNATURE_INVALIDE"
EPOQUE_PERIMEE = "EPOQUE_PERIMEE"
EPOQUE_FUTURE = "EPOQUE_FUTURE"
NOEUD_EN_QUARANTAINE = "NOEUD_EN_QUARANTAINE"
DOUBLE_VOTE = "DOUBLE_VOTE"
ETAT_DIVERGENT = "ETAT_DIVERGENT"
CODES_ECART = (VOTE_ILLISIBLE, NOEUD_INCONNU, SIGNATURE_INVALIDE, EPOQUE_PERIMEE, EPOQUE_FUTURE, NOEUD_EN_QUARANTAINE,
               DOUBLE_VOTE, ETAT_DIVERGENT)
IMPUTABLES = (DOUBLE_VOTE, ETAT_DIVERGENT)               # seul le nœud a pu les signer : quarantaine durable

# Motifs de refus d'un cycle, avec DOUBLE_VOTE et EPOQUE_PERIMEE
QUORUM_ABSENT = "QUORUM_ABSENT"
PARTAGE_EGAL = "PARTAGE_EGAL"
PREUVE_NON_ETABLIE = "PREUVE_NON_ETABLIE"
_DETAILS = {
    QUORUM_ABSENT: "aucune proposition ne réunit assez de nœuds",
    PARTAGE_EGAL: "plusieurs propositions en tête à égalité : aucune n'est choisie",
    EPOQUE_PERIMEE: "tous les votes lisibles portent une époque déjà close",
    DOUBLE_VOTE: "le quorum ne serait atteint qu'en comptant un nœud qui a signé deux états",
    PREUVE_NON_ETABLIE: "Z3 et la lecture directe ne s'accordent pas, ou Z3 n'a pas conclu",
}

# Anomalies d'un certificat
JSON_CORROMPU = "JSON_CORROMPU"
FORMAT_INVALIDE = "FORMAT_INVALIDE"
EMPREINTE_DIFFERENTE = "EMPREINTE_DIFFERENTE"
SCEAU_INVALIDE = "SCEAU_INVALIDE"
REGISTRE_DIFFERENT = "REGISTRE_DIFFERENT"
CONTROLES = ("format", "empreinte_sha256", "sceau_hmac", "signatures_noeuds", "quorum")

TAILLE_CLE = 32                      # octets, au moins : la taille de sortie de SHA-256
MIN_NOEUDS = 3                       # en dessous, un nœud fautif ne peut pas être mis en minorité
MAX_NOEUDS = 64
MAX_POIDS = 1_000
MAX_VOTES = 1_024                    # par lot
MAX_INCONNUS = 16                    # noms hors registre gardés par époque ; les votes, eux, sont tous comptés
MAX_JSON = 1_000_000                 # caractères
MAX_EPOQUE = 2**63 - 1

_RE_NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_RE_ROLE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RE_HACHAGE = re.compile(r"[0-9a-f]{64}")
_RE_FRACTION = re.compile(r"([1-9][0-9]{0,2})/([1-9][0-9]{0,2})")
_RE_SOLVEUR = re.compile(r"z3 [0-9][0-9.]{0,31}")
_LOCAL = threading.local()


class ErreurGeryon(ValueError):
    """Usage, clé ou contenu incorrect. Un vote fautif ou un certificat altéré rendent un verdict, pas une erreur."""


class ConsensusRefuse(ErreurGeryon):
    """Aucun quorum, ou preuve non établie : rien n'est signé. `rejet` dit pourquoi, prêt à être rendu en JSON."""

    def __init__(self, rejet: dict):
        super().__init__(f"{CONSENSUS_REJETE_Z3} : {rejet['motif']}, {rejet['detail']}")
        self.rejet = rejet


# ------------------------------------------------------------------------------------------ empreintes et signatures
def _canonique(objet) -> str:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hmac(cle: bytes, *champs) -> str:
    """Aucun champ ne contient de saut de ligne, et le premier dit l'usage : la séparation est sans ambiguïté."""
    return hmac.new(cle, "\n".join(map(str, champs)).encode(), hashlib.sha256).hexdigest()


def empreinte_etat(etat) -> str:
    """SHA-256 des octets, du texte en UTF-8, ou du JSON canonique (clés triées) de toute autre valeur."""
    try:
        if isinstance(etat, (bytes, bytearray, memoryview)):
            octets = bytes(etat)
        else:
            octets = (etat if isinstance(etat, str) else _canonique(etat)).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ErreurGeryon(f"état impossible à empreindre ({type(exc).__name__}) : octets, texte ou valeur JSON "
                           "attendus") from None
    return hashlib.sha256(octets).hexdigest()


def _cle_valide(cle) -> bytes:
    if not isinstance(cle, (bytes, bytearray)):
        raise ErreurGeryon("clé : octets attendus")
    if len(cle) < TAILLE_CLE:
        raise ErreurGeryon(f"clé trop courte : {TAILLE_CLE} octets au moins")
    return bytes(cle)


def deriver_cle_noeud(cle_federation: bytes, noeud: str) -> bytes:
    """La seule clé à confier au nœud : elle ne permet ni de signer pour un autre, ni de sceller un certificat."""
    return bytes.fromhex(_hmac(_cle_valide(cle_federation), SCHEMA_CLE, _texte(noeud, _RE_NOM, "noeud")))


def signer_vote(cle_noeud: bytes, noeud: str, epoque: int, empreinte: str, federation: str = FEDERATION) -> VoteNoeud:
    """À exécuter chez le nœud. `empreinte` : celle de l'état qu'il propose (`empreinte_etat`)."""
    vote = VoteNoeud(noeud, epoque, empreinte, "0" * 64)
    return replace(vote, signature=vote.sceau(_cle_valide(cle_noeud), _texte(federation, _RE_NOM, "federation")))


# ------------------------------------------------------------------------------------------------- lecture stricte
def _texte(valeur, motif: re.Pattern, quoi: str) -> str:
    """Le message nomme le champ, jamais sa valeur : elle peut venir d'un nœud hostile."""
    if type(valeur) is not str or not motif.fullmatch(valeur):
        raise ErreurGeryon(f"{quoi} : valeur absente ou mal formée")
    return valeur


def _entier(valeur, quoi: str, minimum: int = 0, maximum: int = MAX_EPOQUE) -> int:
    if type(valeur) is not int or not minimum <= valeur <= maximum:     # `True` est un `int` : comparer le type
        raise ErreurGeryon(f"{quoi} : entier de {minimum} à {maximum} attendu")
    return valeur


def _champs(brut, attendus: tuple, quoi: str) -> dict:
    if type(brut) is not dict or set(brut) != set(attendus):
        raise ErreurGeryon(f"{quoi} : exactement les champs {', '.join(attendus)} attendus")
    return brut


def _liste(brut, quoi: str, maximum: int) -> list:
    if type(brut) is not list or len(brut) > maximum:
        raise ErreurGeryon(f"{quoi} : liste de {maximum} éléments au plus attendue")
    return brut


def _seuil(valeur) -> tuple | None:
    """Rien pour la majorité stricte, sinon la fraction (numérateur, dénominateur), de 2/3 à 1."""
    if valeur == MAJORITE_STRICTE:
        return None
    lu = _RE_FRACTION.fullmatch(valeur) if type(valeur) is str else None
    numerateur, denominateur = map(int, lu.groups()) if lu else (0, 1)
    if not 2 * denominateur <= 3 * numerateur <= 3 * denominateur:
        raise ErreurGeryon(f"seuil : « {MAJORITE_STRICTE} » ou une fraction de 2/3 à 1 attendus")
    return numerateur, denominateur


def quorum_atteint(voix: int, total: int, seuil: str = MAJORITE_STRICTE) -> bool:
    fraction = _seuil(seuil)
    return 2 * voix > total and (fraction is None or fraction[1] * voix >= fraction[0] * total)


def voix_requises(total: int, seuil: str = MAJORITE_STRICTE) -> int:
    return next(voix for voix in range(total // 2, total + 1) if quorum_atteint(voix, total, seuil))


def _sans_doublon(paires: list) -> dict:
    objet = dict(paires)
    if len(objet) != len(paires):                        # deux lecteurs pourraient n'en pas retenir la même valeur
        raise ValueError("clé répétée")
    return objet


def _constante_refusee(nom: str):
    raise ValueError(f"constante {nom}")


def lire_json(texte: str | bytes) -> dict:
    if len(texte) > MAX_JSON:
        raise ErreurGeryon(f"JSON trop long : {MAX_JSON} caractères au plus")
    try:
        objet = json.loads(texte, object_pairs_hook=_sans_doublon, parse_constant=_constante_refusee)
    except (ValueError, RecursionError) as exc:
        raise ErreurGeryon(f"JSON illisible ({type(exc).__name__})") from None
    if type(objet) is not dict:
        raise ErreurGeryon("JSON : objet attendu")
    return objet


# -------------------------------------------------------------------------------------------------- nœuds et votes
@dataclass(frozen=True, slots=True)
class NoeudFedere:
    """Un nœud autorisé. `role` décrit, sans donner de droit ; `poids` compte en plus du nombre, jamais à sa place."""

    identifiant: str
    role: str = "executant"
    poids: int = 1

    def __post_init__(self):
        _texte(self.identifiant, _RE_NOM, "identifiant du nœud")
        _texte(self.role, _RE_ROLE, "role")
        _entier(self.poids, "poids", 1, MAX_POIDS)

    def vers_dict(self) -> dict:
        return {"identifiant": self.identifiant, "role": self.role, "poids": self.poids}

    @classmethod
    def depuis_dict(cls, brut) -> NoeudFedere:
        return cls(**_champs(brut, ("identifiant", "role", "poids"), "nœud"))


NOEUDS_DEFAUT = (NoeudFedere("cockpit_cerveau2", "cockpit"), NoeudFedere("quantlab_daemon", "calcul"),
                 NoeudFedere("revise_sup_worker", "revision"))


@dataclass(frozen=True, slots=True)
class VoteNoeud:
    noeud: str
    epoque: int
    empreinte_etat: str
    signature: str

    def __post_init__(self):
        _texte(self.noeud, _RE_NOM, "noeud")
        _entier(self.epoque, "epoque", 1)
        _texte(self.empreinte_etat, _RE_HACHAGE, "empreinte_etat")
        _texte(self.signature, _RE_HACHAGE, "signature")

    def sceau(self, cle_noeud: bytes, federation: str) -> str:
        return _hmac(cle_noeud, SCHEMA_VOTE, federation, self.noeud, self.epoque, self.empreinte_etat)

    def vers_dict(self) -> dict:
        return {"noeud": self.noeud, "epoque": self.epoque, "empreinte_etat": self.empreinte_etat,
                "signature": self.signature}

    @classmethod
    def depuis_dict(cls, brut) -> VoteNoeud:
        return cls(**_champs(brut, ("noeud", "epoque", "empreinte_etat", "signature"), "vote"))


@dataclass(frozen=True, slots=True)
class NoeudEcarte:
    identifiant: str
    codes: tuple
    quarantaine: bool                # durable, à lever par l'hôte ; sinon seuls les votes en cause sont écartés

    def vers_dict(self) -> dict:
        return {"noeud": self.identifiant, "codes": list(self.codes), "quarantaine": self.quarantaine}

    @classmethod
    def depuis_dict(cls, brut) -> NoeudEcarte:
        _champs(brut, ("noeud", "codes", "quarantaine"), "nœud écarté")
        codes = tuple(_liste(brut["codes"], "codes", len(CODES_ECART)))
        if type(brut["quarantaine"]) is not bool or not codes or not all(code in CODES_ECART for code in codes):
            raise ErreurGeryon("nœud écarté : codes ou quarantaine mal formés")
        return cls(_texte(brut["noeud"], _RE_NOM, "noeud"), codes, brut["quarantaine"])


def _registre(bruts: Iterable) -> tuple:
    """Nœuds triés par nom : l'ordre d'inscription ne change pas le certificat."""
    if isinstance(bruts, (str, bytes, Mapping)) or not isinstance(bruts, Iterable):
        raise ErreurGeryon("registre : liste de nœuds attendue")
    noeuds = [brut if isinstance(brut, NoeudFedere) else NoeudFedere.depuis_dict(brut) for brut in bruts]
    if len(noeuds) > MAX_NOEUDS or len({n.identifiant for n in noeuds}) != len(noeuds):
        raise ErreurGeryon(f"registre : {MAX_NOEUDS} nœuds différents au plus")
    return tuple(sorted(noeuds, key=lambda n: n.identifiant))


def _registre_complet(bruts: Iterable) -> tuple:
    noeuds = _registre(bruts)
    if len(noeuds) < MIN_NOEUDS:
        raise ErreurGeryon(f"fédération trop petite : {MIN_NOEUDS} nœuds inscrits au moins, sinon un nœud fautif ne "
                           "peut pas être mis en minorité")
    return noeuds


# --------------------------------------------------------------------------------------------- lecture directe et Z3
@dataclass(frozen=True, slots=True)
class Scrutin:
    """Les faits bruts d'un cycle, faux votes compris. `signes[i]` : la signature du vote i a été vérifiée."""

    noeuds: tuple
    epoque: int
    derniere_epoque: int
    seuil: str
    quarantaine: frozenset
    votes: tuple
    signes: tuple


def _anomalie(code: str, detail: str, noeud: str | None = None) -> dict:
    return {"code": code, "detail": detail} if noeud is None else {"code": code, "noeud": noeud, "detail": detail}


def _code_vote(vote: VoteNoeud, signe: bool, inscrits, epoque: int, derniere_epoque: int, quarantaine) -> str:
    """La signature passe avant l'époque : d'un vote non signé, rien n'est à croire."""
    if vote.noeud not in inscrits:
        return NOEUD_INCONNU
    if not signe:
        return SIGNATURE_INVALIDE
    if vote.epoque < epoque or vote.epoque <= derniere_epoque:
        return EPOQUE_PERIMEE
    if vote.epoque > epoque:
        return EPOQUE_FUTURE
    return NOEUD_EN_QUARANTAINE if vote.noeud in quarantaine else VOTE_RECU


def _quorum_de(scrutin: Scrutin, noms) -> bool:
    """En nombre et en poids, sur tous les inscrits."""
    comptes = [n for n in scrutin.noeuds if n.identifiant in noms]
    return (quorum_atteint(len(comptes), len(scrutin.noeuds), scrutin.seuil)
            and quorum_atteint(sum(n.poids for n in comptes), sum(n.poids for n in scrutin.noeuds), scrutin.seuil))


def controler_decision(scrutin: Scrutin, proposition: str | None, retenus) -> dict:
    """Lecture directe : les fautes d'une décision (proposition, rangs des votes comptés), rangées par théorème. Sans
    proposition, la seule question est de savoir si une d'elles atteignait quand même le quorum."""
    inscrits = {n.identifiant for n in scrutin.noeuds}
    codes = [_code_vote(vote, signe, inscrits, scrutin.epoque, scrutin.derniere_epoque, scrutin.quarantaine)
             for vote, signe in zip(scrutin.votes, scrutin.signes, strict=True)]
    etats: dict = {}
    for vote, code in zip(scrutin.votes, codes, strict=True):
        if code == VOTE_RECU:
            etats.setdefault(vote.noeud, set()).add(vote.empreinte_etat)
    camps: dict = {}
    for nom, signes_par_lui in etats.items():
        if len(signes_par_lui) == 1:
            camps.setdefault(*signes_par_lui, set()).add(nom)
    gagnantes = sorted(etat for etat, noms in camps.items() if _quorum_de(scrutin, noms))
    if proposition is None:
        return {AUCUN_QUORUM: [_anomalie(AUCUN_QUORUM, "une proposition atteint le quorum") for _ in gagnantes]}
    comptes = Counter(scrutin.votes[rang].noeud for rang in retenus)
    illegitimes = []
    for rang in sorted(retenus):
        vote, code = scrutin.votes[rang], codes[rang]
        if code == VOTE_RECU and vote.empreinte_etat != proposition:
            code = ETAT_DIVERGENT
        if code != VOTE_RECU:
            illegitimes.append(_anomalie(code, "vote compté à tort", vote.noeud))
    return {
        QUORUM_STRICT: [] if _quorum_de(scrutin, comptes) else [
            _anomalie(QUORUM_ABSENT, f"{len(inscrits & set(comptes))} nœuds comptés sur {len(inscrits)}, "
                                     f"{voix_requises(len(inscrits), scrutin.seuil)} requis, en nombre et en poids")],
        SANS_DOUBLE_VOTE: [_anomalie(DOUBLE_VOTE, "nœud compté deux fois, ou qui a signé deux états", nom)
                           for nom, fois in sorted(comptes.items()) if fois > 1 or len(etats.get(nom, ())) > 1],
        SIGNATAIRES_LEGITIMES: illegitimes,
        PROPOSITION_UNIQUE: [_anomalie(PARTAGE_EGAL, "une autre proposition atteint aussi le quorum")
                             for etat in gagnantes if etat != proposition]}


@dataclass(frozen=True, slots=True)
class _Case:
    """Variables Z3 d'un vote."""

    noeud: object
    epoque: object
    etat: object
    signe: object
    retenu: object
    recevable: object


class _Moteur:
    """Contexte, solveur et variables Z3 d'un fil. Z3 n'est chargé qu'ici : vérifier un certificat s'en passe."""

    def __init__(self):
        try:
            import z3
        except ImportError:
            raise ErreurGeryon("z3-solver est absent : aucune preuve, donc aucun consensus") from None
        self.z3, self.version = z3, z3.get_version_string()
        self.ctx = z3.Context()
        self.solveur = z3.SimpleSolver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.vrai, self.faux = z3.BoolVal(True, self.ctx), z3.BoolVal(False, self.ctx)
        self.zero, self.un = z3.IntVal(0, self.ctx), z3.IntVal(1, self.ctx)
        self.suspect, self.etat = z3.Int("suspect", self.ctx), z3.Int("etat", self.ctx)
        self._cases: list = []

    def cases(self, nombre: int) -> list:
        for i in range(len(self._cases), nombre):
            self._cases.append(_Case(*(self.z3.Int(f"{nom}_{i}", self.ctx) for nom in ("noeud", "epoque", "etat")),
                                     *(self.z3.Bool(f"{nom}_{i}", self.ctx) for nom in ("signe", "retenu",
                                                                                        "recevable"))))
        return self._cases[:nombre]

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

    def _quorum(self, noeuds: list, comptes: list, seuil: str):
        """`comptes` : par nœud inscrit, le terme « il est compté ». En nombre, puis en poids s'ils diffèrent."""
        fraction, clauses = _seuil(seuil), []
        for mesure in dict.fromkeys(((1,) * len(noeuds), tuple(n.poids for n in noeuds))):
            somme = self.z3.Sum([self.z3.If(terme, self.z3.IntVal(valeur, self.ctx), self.zero)
                                 for terme, valeur in zip(comptes, mesure, strict=True)])
            clauses.append(2 * somme > sum(mesure))
            if fraction:
                clauses.append(fraction[1] * somme >= fraction[0] * sum(mesure))
        return self.et(clauses)

    def chercher_fautes(self, scrutin: Scrutin, proposition: str | None, retenus) -> dict:
        """Par théorème : vrai si Z3 trouve une faute, faux s'il prouve qu'il n'y en a pas, rien s'il n'a pas conclu.
        Le nœud `suspect` et la proposition `etat` sont des inconnues : Z3 cherche parmi toutes les valeurs. Les nœuds
        libres sont numérotés d'abord, puis ceux en quarantaine, puis les inconnus : `noeud < libres` dit tout."""
        noeuds = sorted(scrutin.noeuds, key=lambda n: n.identifiant in scrutin.quarantaine)
        codes = {n.identifiant: rang for rang, n in enumerate(noeuds)}
        libres = sum(n.identifiant not in scrutin.quarantaine for n in noeuds)
        etats: dict = {}
        cases, faits, siens = self.cases(len(scrutin.votes)), [], [[] for _ in noeuds]
        for rang, (case, vote, signe) in enumerate(zip(cases, scrutin.votes, scrutin.signes, strict=True)):
            code = codes.setdefault(vote.noeud, len(codes))
            if code < len(noeuds):
                siens[code].append(case)
            faits += [case.noeud == code, case.epoque == vote.epoque,
                      case.etat == etats.setdefault(vote.empreinte_etat, len(etats)),
                      case.signe if signe else self.z3.Not(case.signe),
                      case.retenu if rang in retenus else self.z3.Not(case.retenu),
                      case.recevable == self.et([case.signe, case.epoque == scrutin.epoque,
                                                 case.epoque > scrutin.derniere_epoque, case.noeud < libres])]
        # un nœud appuie `etat` s'il l'a signé et n'a signé que lui ; il ne compte donc jamais deux fois
        appuis = [self.et([self.ou(self.et([c.recevable, c.etat == self.etat]) for c in votes),
                           *(self.ou([self.z3.Not(c.recevable), c.etat == self.etat]) for c in votes)])
                  for votes in siens]
        rival = self._quorum(noeuds, appuis, scrutin.seuil)
        if proposition is None:
            fautes = {AUCUN_QUORUM: rival}
        else:
            voulu = etats.setdefault(proposition, len(etats))
            comptes = [self.ou(c.retenu for c in votes) for votes in siens]
            fautes = {
                QUORUM_STRICT: self.z3.Not(self._quorum(noeuds, comptes, scrutin.seuil)),
                SANS_DOUBLE_VOTE: self.ou([
                    self.z3.Sum([self.zero, *(self.z3.If(self.et([c.retenu, c.noeud == self.suspect]), self.un,
                                                         self.zero) for c in cases)]) > 1,
                    self.et([self.ou(self.et([c.retenu, c.noeud == self.suspect]) for c in cases),
                             self.ou(self.et([c.recevable, c.noeud == self.suspect, c.etat == self.etat])
                                     for c in cases),
                             self.ou(self.et([c.recevable, c.noeud == self.suspect, c.etat != self.etat])
                                     for c in cases)])]),
                SIGNATAIRES_LEGITIMES: self.ou(
                    self.et([c.retenu, self.z3.Not(self.et([c.recevable, c.etat == voulu]))]) for c in cases),
                PROPOSITION_UNIQUE: self.et([self.etat != voulu, rival])}
        self.solveur.push()
        try:
            self.solveur.add(self.et(faits))
            if self.solveur.check() != self.z3.sat:      # des faits contradictoires prouveraient n'importe quoi
                return dict.fromkeys(fautes)
            return {nom: self._satisfiable(faute) for nom, faute in fautes.items()}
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
class PreuveConsensus:
    theoremes: dict                  # nom -> PROUVE, REFUTE, INDECIS ou DIVERGENCE
    anomalies: tuple
    solveur: str

    @property
    def etablie(self) -> bool:
        return tuple(self.theoremes) in (THEOREMES, (AUCUN_QUORUM,)) and all(
            issue == PROUVE for issue in self.theoremes.values())


def prouver_consensus(scrutin: Scrutin, proposition: str | None = None, retenus=()) -> PreuveConsensus:
    """Cherche une faute dans la décision avec Z3, puis par lecture directe ; seul un double « aucune » prouve le
    théorème. Avec une proposition, les quatre `THEOREMES` ; sans, `AUCUN_QUORUM`."""
    retenus = frozenset(retenus)
    lecture = controler_decision(scrutin, proposition, retenus)
    moteur = _moteur()
    fautes = moteur.chercher_fautes(scrutin, proposition, retenus)
    theoremes = {}
    for nom in lecture:
        if fautes[nom] is None:
            theoremes[nom] = INDECIS
        elif fautes[nom] != bool(lecture[nom]):
            theoremes[nom] = DIVERGENCE
        else:
            theoremes[nom] = REFUTE if fautes[nom] else PROUVE
    return PreuveConsensus(theoremes, tuple(a for fautes_lues in lecture.values() for a in fautes_lues),
                           f"z3 {moteur.version}")


# ----------------------------------------------------------------------------------------------------- certificat
_CHAMPS_CORPS = ("schema", "verdict", "federation", "epoque", "seuil", "noeuds", "proposition", "signataires",
                 "rejetes", "usurpes", "absents", "votes_hors_registre", "theoremes", "solveur")


@dataclass(frozen=True, slots=True)
class CertificatConsensusGeryon:
    """`rejetes` : nœuds écartés du compte, inscrits ou non. `usurpes` : signataires au nom desquels de faux votes
    sont aussi arrivés. `absents` : inscrits dont rien n'est arrivé. Aucune heure : les mêmes votes font le même
    certificat."""

    federation: str
    epoque: int
    seuil: str
    noeuds: tuple
    proposition: str
    signataires: tuple               # les votes comptés, avec leur signature
    rejetes: tuple
    usurpes: tuple
    absents: tuple
    votes_hors_registre: int
    solveur: str
    empreinte: str = ""
    signature: str = ""

    def corps(self) -> dict:
        return {"schema": SCHEMA, "verdict": CONSENSUS_CERTIFIE_Z3, "federation": self.federation,
                "epoque": self.epoque, "seuil": self.seuil, "noeuds": [n.vers_dict() for n in self.noeuds],
                "proposition": self.proposition, "signataires": [v.vers_dict() for v in self.signataires],
                "rejetes": [e.vers_dict() for e in self.rejetes], "usurpes": [e.vers_dict() for e in self.usurpes],
                "absents": list(self.absents), "votes_hors_registre": self.votes_hors_registre,
                "theoremes": list(THEOREMES), "solveur": self.solveur}

    def recalculer(self) -> str:
        return empreinte_etat(self.corps())

    def sceller(self, cle_federation: bytes) -> CertificatConsensusGeryon:
        empreinte = self.recalculer()
        return replace(self, empreinte=empreinte, signature=_hmac(cle_federation, SCHEMA, empreinte))

    @property
    def noeuds_signataires(self) -> tuple:
        return tuple(vote.noeud for vote in self.signataires)

    @property
    def noeuds_rejetes(self) -> tuple:
        return tuple(ecart.identifiant for ecart in self.rejetes)

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte": self.empreinte, "signature": self.signature}

    def vers_json(self) -> str:
        return _canonique(self.vers_dict())

    @classmethod
    def depuis_dict(cls, brut) -> CertificatConsensusGeryon:
        _champs(brut, (*_CHAMPS_CORPS, "empreinte", "signature"), "certificat")
        if (brut["schema"], brut["verdict"], brut["theoremes"]) != (SCHEMA, CONSENSUS_CERTIFIE_Z3, list(THEOREMES)):
            raise ErreurGeryon("certificat : schéma, verdict ou théorèmes inattendus")
        _seuil(brut["seuil"])
        plafond = MAX_NOEUDS + MAX_INCONNUS
        noeuds = _registre_complet(_liste(brut["noeuds"], "noeuds", MAX_NOEUDS))
        if [n.vers_dict() for n in noeuds] != brut["noeuds"]:
            raise ErreurGeryon("certificat : nœuds à trier par nom")
        return cls(
            _texte(brut["federation"], _RE_NOM, "federation"), _entier(brut["epoque"], "epoque", 1), brut["seuil"],
            noeuds, _texte(brut["proposition"], _RE_HACHAGE, "proposition"),
            tuple(VoteNoeud.depuis_dict(v) for v in _liste(brut["signataires"], "signataires", MAX_NOEUDS)),
            tuple(NoeudEcarte.depuis_dict(e) for e in _liste(brut["rejetes"], "rejetes", plafond)),
            tuple(NoeudEcarte.depuis_dict(e) for e in _liste(brut["usurpes"], "usurpes", plafond)),
            tuple(_texte(nom, _RE_NOM, "absents") for nom in _liste(brut["absents"], "absents", MAX_NOEUDS)),
            _entier(brut["votes_hors_registre"], "votes_hors_registre"),
            _texte(brut["solveur"], _RE_SOLVEUR, "solveur"), _texte(brut["empreinte"], _RE_HACHAGE, "empreinte"),
            _texte(brut["signature"], _RE_HACHAGE, "signature"))


# --------------------------------------------------------------------------------------------------- orchestrateur
class OrchestrateurConsensusGeryon:
    """Inscrit les nœuds, reçoit les votes de l'époque en cours, rend un certificat ou lève `ConsensusRefuse`.
    Après un certificat, l'époque est close et la suivante s'ouvre. Après un refus, l'urne reste : un vote en retard
    peut encore faire le quorum, et `ouvrir_epoque` passe outre."""

    def __init__(self, cle_federation: bytes, noeuds: Iterable = (), *, federation: str = FEDERATION,
                 seuil: str = MAJORITE_STRICTE, derniere_epoque: int = 0, quarantaine: Mapping | None = None):
        self._cle = _cle_valide(cle_federation)
        self.federation = _texte(federation, _RE_NOM, "federation")
        _seuil(seuil)
        self.seuil = seuil
        self._derniere = _entier(derniere_epoque, "derniere_epoque", 0, MAX_EPOQUE - 1)
        self._epoque = self._derniere + 1
        self._quarantaine = _lire_quarantaine(dict(quarantaine or {}))
        self._verrou = threading.RLock()
        self._noeuds: dict = {}
        self._cles: dict = {}
        self._urne: dict = {}                            # nœud -> sort du vote -> votes témoins
        self._hors_registre = 0
        for noeud in _registre(noeuds):
            self.enregistrer_noeud(noeud)

    @property
    def noeuds(self) -> tuple:
        return _registre(self._noeuds.values())

    @property
    def epoque(self) -> int:
        """L'époque en cours : la seule dont les votes comptent."""
        return self._epoque

    @property
    def derniere_epoque(self) -> int:
        """La dernière certifiée, 0 s'il n'y en a pas."""
        return self._derniere

    @property
    def quarantaine(self) -> dict:
        """Par nœud, la faute et l'époque. Un double vote y entre dès qu'il est reçu."""
        with self._verrou:
            return dict(sorted({**{nom: {"code": DOUBLE_VOTE, "epoque": self._epoque} for nom in self._doubles()},
                                **{nom: dict(faute) for nom, faute in self._quarantaine.items()}}.items()))

    def enregistrer_noeud(self, noeud: NoeudFedere | dict) -> NoeudFedere:
        with self._verrou:
            if self._urne or self._hors_registre:
                raise ErreurGeryon("registre figé : des votes sont déjà reçus pour cette époque")
            noeud = noeud if isinstance(noeud, NoeudFedere) else NoeudFedere.depuis_dict(noeud)
            _registre([*self._noeuds.values(), noeud])   # refuse un doublon ou un nœud de trop
            self._noeuds[noeud.identifiant] = noeud
            self._cles[noeud.identifiant] = deriver_cle_noeud(self._cle, noeud.identifiant)
            return noeud

    def _doubles(self) -> list:
        return [nom for nom, sorts in self._urne.items() if len(sorts.get(VOTE_RECU, ())) > 1]

    def soumettre(self, vote: VoteNoeud | dict) -> dict:
        """Reçoit un vote et dit aussitôt son sort (`code`). Un vote fautif ne lève pas d'erreur : il est écarté."""
        with self._verrou:
            if not isinstance(vote, VoteNoeud):
                try:
                    vote = VoteNoeud.depuis_dict(vote)
                except ErreurGeryon:
                    nom = vote.get("noeud") if type(vote) is dict else None
                    nom = nom if type(nom) is str and nom in self._noeuds else None
                    if nom:
                        self._urne.setdefault(nom, {}).setdefault(VOTE_ILLISIBLE, ())
                    else:
                        self._hors_registre += 1
                    return {"noeud": nom, "code": VOTE_ILLISIBLE, "compte": False}
            nom, cle = vote.noeud, self._cles.get(vote.noeud)
            signe = cle is not None and hmac.compare_digest(vote.signature, vote.sceau(cle, self.federation))
            code = _code_vote(vote, signe, self._noeuds, self._epoque, self._derniere, self._quarantaine)
            # deux votes différents suffisent à prouver un double vote, un seul à prouver toute autre faute : l'urne
            # reste bornée. Le certificat ne dit que les fautes, pas les témoins : l'ordre d'arrivée n'y change rien.
            sorts = self._urne.setdefault(nom, {})
            sorts[code] = tuple(dict.fromkeys((*sorts.get(code, ()), vote)))[:2 if code == VOTE_RECU else 1]
            if code == NOEUD_INCONNU:
                self._hors_registre += 1
                for surplus in sorted(set(self._urne) - set(self._noeuds))[MAX_INCONNUS:]:
                    del self._urne[surplus]
            if len(sorts.get(VOTE_RECU, ())) > 1 and code == VOTE_RECU:
                code = DOUBLE_VOTE
            return {"noeud": nom, "code": code, "compte": code == VOTE_RECU}

    def soumettre_lot(self, votes: Iterable) -> list:
        votes = list(votes)
        if len(votes) > MAX_VOTES:
            raise ErreurGeryon(f"lot trop grand : {MAX_VOTES} votes au plus")
        with self._verrou:
            return [self.soumettre(vote) for vote in votes]

    def _ecarts(self, proposition: str | None) -> tuple:
        """Nœuds rejetés, puis nœuds comptés au nom desquels de faux votes sont aussi arrivés."""
        rejetes, usurpes = [], []
        for nom, sorts in sorted(self._urne.items()):
            recus = sorts.get(VOTE_RECU, ())
            codes = set(sorts) - {VOTE_RECU}
            if len(recus) > 1:
                codes.add(DOUBLE_VOTE)
            elif recus and proposition is not None and recus[0].empreinte_etat != proposition:
                codes.add(ETAT_DIVERGENT)
            if codes:
                valable = len(recus) == 1 and ETAT_DIVERGENT not in codes
                durable = nom in self._quarantaine or bool(codes.intersection(IMPUTABLES))
                (usurpes if valable else rejetes).append(NoeudEcarte(nom, tuple(sorted(codes)), durable))
        return tuple(rejetes), tuple(usurpes)

    def _motif(self, scrutin: Scrutin, camps: dict) -> str:
        doubles = set(self._doubles())
        if any(_quorum_de(scrutin, noms | doubles) for noms in camps.values()) or (
                not camps and _quorum_de(scrutin, doubles)):
            return DOUBLE_VOTE
        poids = {n.identifiant: n.poids for n in scrutin.noeuds}
        forces = sorted(((len(noms), sum(poids[nom] for nom in noms)) for noms in camps.values()), reverse=True)
        if len(forces) > 1 and forces[0] == forces[1]:
            return PARTAGE_EGAL
        perimes = any(EPOQUE_PERIMEE in sorts for sorts in self._urne.values())
        return EPOQUE_PERIMEE if perimes and not camps and not doubles else QUORUM_ABSENT

    def _rejet(self, scrutin: Scrutin, camps: dict, preuve: PreuveConsensus, motif: str) -> dict:
        poids = {n.identifiant: n.poids for n in scrutin.noeuds}
        rejetes, usurpes = self._ecarts(None)
        decompte = [{"proposition": etat, "voix": len(noms), "poids": sum(poids[nom] for nom in noms),
                     "noeuds": sorted(noms)} for etat, noms in camps.items()]
        rejet = {"statut": CONSENSUS_REJETE_Z3, "motif": motif, "detail": _DETAILS[motif],
                 "federation": self.federation, "epoque": self._epoque, "derniere_epoque": self._derniere,
                 "seuil": self.seuil, "noeuds_inscrits": len(poids),
                 "voix_requises": voix_requises(len(poids), self.seuil),
                 "decompte": sorted(decompte, key=lambda d: (-d["voix"], -d["poids"], d["proposition"])),
                 "rejetes": [e.vers_dict() for e in rejetes], "usurpes": [e.vers_dict() for e in usurpes],
                 "absents": sorted(set(poids) - set(self._urne)), "votes_hors_registre": self._hors_registre,
                 "theoremes": dict(preuve.theoremes), "solveur": preuve.solveur}
        return rejet | ({"anomalies": list(preuve.anomalies)} if motif == PREUVE_NON_ETABLIE else {})

    def resoudre(self) -> CertificatConsensusGeryon:
        """Compte, prouve, signe. Un nœud qui contredit le consensus entre en quarantaine, l'époque est close."""
        with self._verrou:
            noeuds = _registre_complet(self._noeuds.values())
            entrees = [(vote, code) for nom in sorted(self._urne) for code in sorted(self._urne[nom])
                       for vote in self._urne[nom][code]]
            scrutin = Scrutin(noeuds, self._epoque, self._derniere, self.seuil, frozenset(self._quarantaine),
                              tuple(vote for vote, _ in entrees),
                              tuple(code not in (NOEUD_INCONNU, SIGNATURE_INVALIDE) for _, code in entrees))
            camps: dict = {}
            for sorts in self._urne.values():
                recus = sorts.get(VOTE_RECU, ())
                if len(recus) == 1:
                    camps.setdefault(recus[0].empreinte_etat, set()).add(recus[0].noeud)
            proposition = next((etat for etat, noms in camps.items() if _quorum_de(scrutin, noms)), None)
            retenus = [rang for rang, (vote, code) in enumerate(entrees)
                       if code == VOTE_RECU and vote.noeud in camps.get(proposition, ())]
            preuve = prouver_consensus(scrutin, proposition, retenus)
            if proposition is None or not preuve.etablie:
                raise ConsensusRefuse(self._rejet(scrutin, camps, preuve, self._motif(scrutin, camps)
                                                  if preuve.etablie else PREUVE_NON_ETABLIE))
            rejetes, usurpes = self._ecarts(proposition)
            certificat = CertificatConsensusGeryon(
                self.federation, self._epoque, self.seuil, noeuds, proposition,
                tuple(scrutin.votes[rang] for rang in retenus), rejetes, usurpes,
                tuple(sorted(set(self._noeuds) - set(self._urne))), self._hors_registre,
                preuve.solveur).sceller(self._cle)
            fautes = {e.identifiant: {"code": ETAT_DIVERGENT, "epoque": self._epoque}
                      for e in rejetes if ETAT_DIVERGENT in e.codes}
            self._quarantaine = {**fautes, **self.quarantaine}
            self._derniere = self._epoque
            self._vider(self._epoque + 1)
            return certificat

    def _vider(self, epoque: int) -> None:
        self._epoque, self._urne, self._hors_registre = epoque, {}, 0

    def ouvrir_epoque(self, epoque: int) -> None:
        """Abandonne l'époque en cours sans la certifier. Un double vote déjà reçu garde sa quarantaine."""
        with self._verrou:
            _entier(epoque, "epoque", 1)
            if epoque <= self._epoque:
                raise ErreurGeryon(f"{EPOQUE_PERIMEE} : l'époque {self._epoque} est ouverte, elles ne reculent pas")
            self._quarantaine = self.quarantaine
            self._vider(epoque)

    def lever_quarantaine(self, noeud: str) -> None:
        """À l'hôte seul, une fois le nœud réparé ou resynchronisé."""
        with self._verrou:
            if noeud in self._doubles():
                raise ErreurGeryon("double vote dans l'époque en cours : ouvrir la suivante d'abord")
            if self._quarantaine.pop(noeud, None) is None:
                raise ErreurGeryon("ce nœud n'est pas en quarantaine")

    def verifier(self, certificat: CertificatConsensusGeryon | dict | str | bytes, *,
                 rejouer_z3: bool = False) -> dict:
        """`verifier_certificat_hors_ligne`, avec la clé et le registre de cette fédération."""
        donnees = certificat.vers_dict() if isinstance(certificat, CertificatConsensusGeryon) else certificat
        return verifier_certificat_hors_ligne(donnees, self._cle, registre_attendu=self.noeuds, rejouer_z3=rejouer_z3)


# -------------------------------------------------------------------------------------------- vérification hors ligne
def verifier_certificat_hors_ligne(certificat_donnees: dict | str | bytes, cle_federation: bytes, *,
                                   registre_attendu: Iterable | None = None, epoque_minimale: int = 1,
                                   rejouer_z3: bool = False) -> dict:
    """Vérifie un certificat (dictionnaire ou texte JSON) sans réseau ni Z3 : empreinte, sceau, puis la signature de
    chaque nœud et le compte, refaits. Un certificat abîmé rend un verdict ; seule une clé ou une option inutilisable
    lève `ErreurGeryon`.
    `registre_attendu` : les nœuds que le vérificateur connaît, avec rôle et poids. `epoque_minimale` : refuse un
    ancien certificat représenté comme neuf ; sans elle, un certificat périmé mais authentique est valide."""
    debut = time.perf_counter_ns()
    cle = _cle_valide(cle_federation)
    attendu = None if registre_attendu is None else _registre(registre_attendu)
    _entier(epoque_minimale, "epoque_minimale", 1)
    controles, anomalies, certificat = dict.fromkeys(CONTROLES, False), [], None
    try:
        code = JSON_CORROMPU
        if isinstance(certificat_donnees, (str, bytes)):
            certificat_donnees = lire_json(certificat_donnees)
        code = FORMAT_INVALIDE
        certificat = CertificatConsensusGeryon.depuis_dict(certificat_donnees)
    except ErreurGeryon as exc:
        anomalies.append(_anomalie(code, str(exc)))
    if certificat is not None:
        intacte = hmac.compare_digest(certificat.empreinte, certificat.recalculer())
        scelle = hmac.compare_digest(certificat.signature, _hmac(cle, SCHEMA, certificat.empreinte))
        votes = certificat.signataires
        signes = tuple(hmac.compare_digest(vote.signature, vote.sceau(deriver_cle_noeud(cle, vote.noeud),
                                                                      certificat.federation)) for vote in votes)
        scrutin = Scrutin(certificat.noeuds, certificat.epoque, certificat.epoque - 1, certificat.seuil, frozenset(),
                          votes, signes)
        lecture = controler_decision(scrutin, certificat.proposition, range(len(votes)))
        controles.update(format=True, empreinte_sha256=intacte, sceau_hmac=scelle,
                         signatures_noeuds=not lecture[SIGNATAIRES_LEGITIMES] and not lecture[SANS_DOUBLE_VOTE],
                         quorum=not lecture[QUORUM_STRICT] and not lecture[PROPOSITION_UNIQUE])
        if not intacte:
            anomalies.append(_anomalie(EMPREINTE_DIFFERENTE, "contenu modifié après le scellement"))
        if not scelle:
            anomalies.append(_anomalie(SCEAU_INVALIDE, "sceau forgé, ou autre clé de fédération"))
        anomalies += [anomalie for nom in THEOREMES for anomalie in lecture[nom]]
        if attendu is not None and attendu != certificat.noeuds:
            anomalies.append(_anomalie(REGISTRE_DIFFERENT, "les nœuds inscrits ne sont pas ceux que le vérificateur "
                                                           "connaît"))
        if certificat.epoque < epoque_minimale:
            anomalies.append(_anomalie(EPOQUE_PERIMEE, "certificat plus ancien que l'époque minimale demandée"))
        if rejouer_z3 and not anomalies and not prouver_consensus(scrutin, certificat.proposition,
                                                                  range(len(votes))).etablie:
            anomalies.append(_anomalie(PREUVE_NON_ETABLIE, "Z3 ne retrouve pas la preuve"))
    valide = certificat is not None and all(controles.values()) and not anomalies
    rendu = {"valide": valide, "verdict": CERTIFICAT_VALIDE if valide else CERTIFICAT_REJETE,
             "motif": anomalies[0]["code"] if anomalies else None, "controles": controles, "anomalies": anomalies}
    if valide:                                           # rien d'un certificat rejeté n'est redonné comme un fait
        rendu |= {"federation": certificat.federation, "epoque": certificat.epoque, "seuil": certificat.seuil,
                  "proposition": certificat.proposition, "signataires": list(certificat.noeuds_signataires),
                  "rejetes": list(certificat.noeuds_rejetes), "noeuds_inscrits": len(certificat.noeuds)}
    rendu["duree_ms"] = round((time.perf_counter_ns() - debut) / 1e6, 3)
    return rendu


# ------------------------------------------------------------------------------------ dossier de l'hôte : clé, état
def dossier_federation() -> Path:
    """`federation.cle`, `noeuds.json` (facultatif) et `etat.json`, hors du dépôt."""
    return Path(os.environ.get(VARIABLE_DOSSIER) or Path.home() / ".usine-gnj" / "geryon")


def _cle_hexadecimale(brut: str) -> bytes:
    try:
        return _cle_valide(bytes.fromhex(brut.strip()))
    except ErreurGeryon:
        raise
    except ValueError:
        raise ErreurGeryon("clé illisible : hexadécimal attendu") from None


def charger_cle(creer: bool = False) -> bytes:
    """Clé de la fédération, prise dans l'environnement, sinon dans le dossier. Elle n'est créée qu'en délivrant la
    clé d'un nœud : une clé neuve au moment de compter ferait passer tous les votes pour des faux."""
    if brut := os.environ.get(VARIABLE_CLE):
        return _cle_hexadecimale(brut)
    chemin = dossier_federation() / "federation.cle"
    if creer and not chemin.exists():
        chemin.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError), os.fdopen(
                os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as flux:
            flux.write(secrets.token_hex(TAILLE_CLE) + "\n")
    for _ in range(50):                                  # un autre programme est peut-être en train de l'écrire
        try:
            brut = chemin.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            raise ErreurGeryon(f"clé de fédération absente ({VARIABLE_CLE}, ou federation.cle dans "
                               f"{VARIABLE_DOSSIER})") from None
        except (OSError, ValueError) as exc:
            raise ErreurGeryon(f"clé de fédération illisible ({type(exc).__name__})") from None
        if brut:
            break
        time.sleep(0.01)
    return _cle_hexadecimale(brut)


def charger_registre() -> dict:
    """Fédération, seuil et nœuds : ceux de `noeuds.json`, sinon les trois nœuds par défaut. Jamais ceux de
    l'appelant, qui n'aurait qu'à raccourcir la liste pour faire le quorum à lui seul."""
    chemin = dossier_federation() / "noeuds.json"
    try:
        brut = _champs(lire_json(chemin.read_bytes()), ("federation", "seuil", "noeuds"), "noeuds.json")
    except FileNotFoundError:
        return {"federation": FEDERATION, "seuil": MAJORITE_STRICTE, "noeuds": NOEUDS_DEFAUT}
    _texte(brut["federation"], _RE_NOM, "federation")
    _seuil(brut["seuil"])
    return {**brut, "noeuds": _registre_complet(brut["noeuds"])}


def _lire_quarantaine(brut) -> dict:
    if type(brut) is not dict:
        raise ErreurGeryon("quarantaine : objet attendu")
    for nom, faute in brut.items():
        _texte(nom, _RE_NOM, "quarantaine")
        if _champs(faute, ("code", "epoque"), "quarantaine")["code"] not in IMPUTABLES:
            raise ErreurGeryon("quarantaine : faute inconnue")
        _entier(faute["epoque"], "quarantaine", 1)
    return {nom: dict(faute) for nom, faute in brut.items()}


@contextlib.contextmanager
def _dossier_verrouille():
    """Verrou exclusif entre processus : deux lots de la même époque ne sont jamais certifiés en parallèle."""
    dossier = dossier_federation()
    dossier.mkdir(parents=True, exist_ok=True)
    with (dossier / "etat.verrou").open("a+b") as flux:
        try:
            if os.name == "nt":
                import msvcrt
                flux.seek(0)
                msvcrt.locking(flux.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(flux.fileno(), fcntl.LOCK_EX)
        except OSError as exc:
            raise ErreurGeryon("fédération occupée : le verrou du dossier n'a pas été obtenu") from exc
        try:
            yield dossier
        finally:
            if os.name == "nt":
                flux.seek(0)
                msvcrt.locking(flux.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(flux.fileno(), fcntl.LOCK_UN)


def _ouvrir_etat(dossier: Path, cle: bytes, registre: dict) -> OrchestrateurConsensusGeryon:
    """Orchestrateur remis où il en était. Un état illisible ou retouché arrête tout : repartir de zéro rouvrirait les
    époques closes."""
    try:
        brut = _champs(lire_json((dossier / "etat.json").read_bytes()),
                       ("federation", "derniere_epoque", "quarantaine", "signature"), "etat.json")
    except FileNotFoundError:
        return OrchestrateurConsensusGeryon(cle, **registre)
    signature = _texte(brut.pop("signature"), _RE_HACHAGE, "etat.json")
    if not hmac.compare_digest(signature, _hmac(cle, SCHEMA_ETAT, _canonique(brut))):
        raise ErreurGeryon("etat.json : signature invalide, contenu retouché ou autre clé")
    if brut["federation"] != registre["federation"]:
        raise ErreurGeryon("etat.json : appartient à une autre fédération")
    return OrchestrateurConsensusGeryon(cle, **registre, derniere_epoque=brut["derniere_epoque"],
                                        quarantaine=brut["quarantaine"])


def _garder_etat(dossier: Path, cle: bytes, orchestrateur: OrchestrateurConsensusGeryon) -> None:
    corps = {"federation": orchestrateur.federation, "derniere_epoque": orchestrateur.derniere_epoque,
             "quarantaine": orchestrateur.quarantaine}
    provisoire = dossier / f"etat.{os.getpid()}.tmp"
    with provisoire.open("w", encoding="utf-8") as flux:
        flux.write(_canonique({**corps, "signature": _hmac(cle, SCHEMA_ETAT, _canonique(corps))}))
        flux.flush()
        os.fsync(flux.fileno())
    os.replace(provisoire, dossier / "etat.json")


# ----------------------------------------------------------------------------------------- banc, outil MCP, commande
def _quantiles(durees_ns: list) -> dict:
    durees = sorted(duree / 1e6 for duree in durees_ns)
    return {"p50_ms": round(statistics.median(durees), 3), "p95_ms": round(durees[int(0.95 * (len(durees) - 1))], 3)}


ATTAQUES = ("etat_falsifie", "signature_corrompue", "double_vote", "epoque_rejouee")


def votes_byzantins(attaque: str, cle_noeud: bytes, noeud: str, epoque: int, sain: str) -> list:
    """Ce qu'envoie un nœud hostile, pour le banc et les tests. `sain` : l'empreinte que proposent les autres."""
    faux = empreinte_etat(f"falsifié : {sain}")
    if attaque == "etat_falsifie":
        return [signer_vote(cle_noeud, noeud, epoque, faux)]
    if attaque == "signature_corrompue":
        return [VoteNoeud(noeud, epoque, sain, "f" * 64)]
    if attaque == "double_vote":
        return [signer_vote(cle_noeud, noeud, epoque, etat) for etat in (sain, faux)]
    if attaque == "epoque_rejouee":
        return [signer_vote(cle_noeud, noeud, epoque - 1, sain)]
    raise ErreurGeryon(f"attaque inconnue : {', '.join(ATTAQUES)}")


def executer_banc_geryon(iterations: int = 200, noeuds: int = 5) -> dict:
    """Latence d'un cycle : votes reçus et vérifiés, quorum compté et prouvé, certificat signé et mis en JSON. Un nœud
    est byzantin à chaque tour, avec chacune des `ATTAQUES` à tour de rôle ; le cycle n'est juste que si lui seul est
    écarté. Le chargement de Z3, une fois par processus, et la signature des votes, faite chez les nœuds, ne comptent
    pas."""
    _entier(iterations, "iterations", 1, 100_000)
    _entier(noeuds, "noeuds", MIN_NOEUDS, MAX_NOEUDS)
    cle = secrets.token_bytes(TAILLE_CLE)
    registre = [NoeudFedere(f"noeud_{rang:02d}") for rang in range(noeuds)]
    noms = [noeud.identifiant for noeud in registre]
    cles = {nom: deriver_cle_noeud(cle, nom) for nom in noms}
    cycles, verifications, justes = [], [], 0
    for tour in range(iterations + 1):
        orchestrateur = OrchestrateurConsensusGeryon(cle, registre, derniere_epoque=tour + 1)
        epoque, sain, hostile = orchestrateur.epoque, empreinte_etat({"tour": tour}), noms[tour % noeuds]
        votes = [signer_vote(cles[nom], nom, epoque, sain) for nom in noms if nom != hostile]
        votes += votes_byzantins(ATTAQUES[tour % len(ATTAQUES)], cles[hostile], hostile, epoque, sain)
        debut = time.perf_counter_ns()
        orchestrateur.soumettre_lot(votes)
        certificat = orchestrateur.resoudre()
        texte = certificat.vers_json()
        milieu = time.perf_counter_ns()
        rendu = verifier_certificat_hors_ligne(texte, cle)
        fin = time.perf_counter_ns()
        if tour:                                         # le premier tour charge Z3
            cycles.append(milieu - debut)
            verifications.append(fin - milieu)
            justes += (rendu["valide"] and certificat.proposition == sain and certificat.noeuds_rejetes == (hostile,)
                       and set(certificat.noeuds_signataires) == set(noms) - {hostile})
    consensus, verification = _quantiles(cycles), _quantiles(verifications)
    return {"iterations": iterations, "noeuds": noeuds, "byzantins": 1, "octets_json": len(texte.encode()),
            "consensus": consensus, "verification": verification, "cycles_justes": justes, "budget_p50_ms": BUDGET_MS,
            "conforme": justes == iterations and max(consensus["p50_ms"], verification["p50_ms"]) < BUDGET_MS}


def _resoudre_lot(contenu: dict) -> dict:
    _champs(contenu, ("epoque", "votes"), "contenu_json")
    epoque, votes = _entier(contenu["epoque"], "epoque", 1), _liste(contenu["votes"], "votes", MAX_VOTES)
    cle, registre = charger_cle(), charger_registre()
    with _dossier_verrouille() as dossier:
        orchestrateur = _ouvrir_etat(dossier, cle, registre)
        avant = orchestrateur.quarantaine
        if epoque > orchestrateur.epoque:                # une époque close reste close : ses votes seront périmés
            orchestrateur.ouvrir_epoque(epoque)
        orchestrateur.soumettre_lot(votes)
        try:
            rendu = {"statut": CONSENSUS_CERTIFIE_Z3, "certificat": orchestrateur.resoudre().vers_dict()}
        except ConsensusRefuse as refus:
            rendu = refus.rejet
        if rendu["statut"] == CONSENSUS_CERTIFIE_Z3 or orchestrateur.quarantaine != avant:
            _garder_etat(dossier, cle, orchestrateur)    # avant de rendre le certificat : l'époque est close
    return rendu


def synchroniser_consensus_geryon(mode: str = "resoudre", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace."""
    if mode not in MODES:
        raise ErreurGeryon(f"mode inconnu : {' ou '.join(MODES)} attendu")
    if mode == "resoudre":
        return _canonique(_resoudre_lot(contenu_json if type(contenu_json) is dict else lire_json(contenu_json)))
    donnees, options = contenu_json, {}
    if type(donnees) is dict and "certificat" in donnees:
        options = {champ: valeur for champ, valeur in donnees.items() if champ != "certificat"}
        if set(options) - {"registre_attendu", "epoque_minimale"}:
            raise ErreurGeryon("contenu_json : `certificat`, au besoin `registre_attendu` et `epoque_minimale`")
        donnees = donnees["certificat"]
    return _canonique(verifier_certificat_hors_ligne(donnees, charger_cle(), **options, rejouer_z3=True))


def _lever(noeud: str) -> dict:
    cle, registre = charger_cle(), charger_registre()
    with _dossier_verrouille() as dossier:
        orchestrateur = _ouvrir_etat(dossier, cle, registre)
        orchestrateur.lever_quarantaine(noeud)
        _garder_etat(dossier, cle, orchestrateur)
        return {"noeud": noeud, "quarantaine": orchestrateur.quarantaine}


def _voter(chemin: str, noeud: str | None, epoque: int | None, federation: str) -> dict:
    brut = os.environ.get(VARIABLE_CLE_NOEUD)
    if not brut or noeud is None or epoque is None:
        raise ErreurGeryon(f"voter demande --noeud, --epoque et la clé du nœud dans {VARIABLE_CLE_NOEUD}")
    return signer_vote(_cle_hexadecimale(brut), noeud, epoque, empreinte_etat(Path(chemin).read_bytes()),
                       federation).vers_dict()


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description=f"Bœufs de Géryon (v1.60) : consensus fédéré signé. Dossier de l'hôte : {VARIABLE_DOSSIER}, "
                    "sinon ~/.usine-gnj/geryon.")
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--cle-noeud", metavar="NOEUD", help="chez l'hôte : affiche la clé à confier à ce nœud")
    action.add_argument("--voter", metavar="FICHIER", help="chez le nœud : signe un vote pour le contenu de ce "
                                                           f"fichier, avec la clé de {VARIABLE_CLE_NOEUD}")
    action.add_argument("--verifier", metavar="FICHIER", help="certificat JSON à vérifier")
    action.add_argument("--lever", metavar="NOEUD", help="chez l'hôte : lève la quarantaine d'un nœud réparé")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    analyseur.add_argument("--noeud", help="avec --voter : le nœud qui vote")
    analyseur.add_argument("--epoque", type=int, help="avec --voter : l'époque ; avec --verifier : la minimale")
    analyseur.add_argument("--federation", default=FEDERATION, help="avec --voter : le nom de la fédération")
    options = analyseur.parse_args(arguments)
    with contextlib.suppress(AttributeError, ValueError):            # du JSON : en UTF-8, quelle que soit la console
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        reussi = True
        if options.cle_noeud:
            inscrits = {n.identifiant for n in charger_registre()["noeuds"]}
            if options.cle_noeud not in inscrits:
                raise ErreurGeryon("nœud hors du registre : l'inscrire d'abord dans noeuds.json")
            print(deriver_cle_noeud(charger_cle(creer=True), options.cle_noeud).hex())
            return 0
        if options.voter:
            rendu = _voter(options.voter, options.noeud, options.epoque, options.federation)
        elif options.lever:
            rendu = _lever(options.lever)
        elif options.banc:
            rendu = executer_banc_geryon()
            reussi = rendu["conforme"]
        else:
            rendu = verifier_certificat_hors_ligne(Path(options.verifier).read_bytes(), charger_cle(),
                                                   epoque_minimale=options.epoque or 1)
            reussi = rendu["valide"]
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if reussi else 1
    except (ErreurGeryon, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
