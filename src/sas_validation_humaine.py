"""Sas de validation humaine (v1.67, étape 78) : une action critique attend un humain, sans rien perdre.

Un agent qui demande « puis-je ? » dans le fil d'une conversation n'attend pas vraiment : rien ne lie la réponse à ce
qui sera exécuté, ni à quand. Ici l'action est gelée avec son contexte, décrite dans une fiche, et ne part que si un
humain a signé cette fiche-là, à temps. Dépendances : la bibliothèque standard, `z3-solver` et `cryptography`.

Déroulé
-------
1. Intercepter. Chaque action est évaluée (niveau déclaré, réversibilité, données, portée, montant). CRITIQUE, ou
   score au seuil : Z3 trouve un contre-exemple à son départ direct, elle est suspendue. Un outil sans profil est
   CRITIQUE.
2. Geler (`EtatSuspendu`). Action, profil, fiche et contexte partent d'un seul geste dans un fichier, haché SHA-256 et
   scellé HMAC-SHA256, avec une date d'expiration.
3. Décrire (`FicheImpact`). Identifiant, action, paramètres, risque et ses facteurs, impact financier et données,
   réversibilité, alternatives. Ce qui est masqué ou coupé à l'affichage est dit sur la fiche.
4. Décider (`Decision`). APPROUVE, REJETE ou MODIFIE, signé Ed25519 par un validateur. Le sas ne détient que les clés
   publiques : ni lui ni l'agent ne peuvent fabriquer une approbation. MODIFIE signe la fiche révisée, pas l'ancienne.
5. Reprendre (`Reprise`). État relu et contrôlé, signature vérifiée, départ prouvé, demande consommée une seule fois.

Preuve (`VerifierValidationHumaineZ3`)
--------------------------------------
- Le protocole, une fois par processus, contre un adversaire qui choisit tout sauf la signature : si une action
  sensible part, un humain a signé une approbation de la fiche qui la décrit, le contexte est celui qui a été gelé, le
  départ tombe avant l'expiration, et c'est le premier. Retirer une seule des huit règles donne un contre-exemple.
- Chaque départ, sur ses faits et pour tout instant de lancement dans la marge. UNSAT, il part ; SAT ou un doute, non.
  Python refait le contrôle ; un désaccord refuse.

Fichiers (`$USINE_SAS_DOSSIER`, sinon ~/.usine-gnj/sas)
-------------------------------------------------------
`demandes/`, `decisions/`, `reprises/` : un fichier par demande et par étape. L'état se lit dans leur présence, il
survit donc à un arrêt du programme. La reprise est créée en mode exclusif : un seul départ, tous programmes
confondus.

Limites
-------
- La preuve suppose Ed25519 infalsifiable, SHA-256 sans collision, et un humain qui lit la fiche.
- Le sas arrête un agent qui agit par ses outils. Un agent qui a un terminal sous le même compte peut effacer une
  reprise, inscrire sa propre clé publique ou contourner le sas : donner alors ces dossiers à un autre compte.
- Un départ au plus : après un arrêt brutal entre la reprise et l'action, la demande est consommée et ne repart pas.
- Les points du score sont une convention, réglable, pas une mesure. Un profil faux donne un score faux.
- Le contexte gelé garde en clair les arguments et les résultats déjà acquis. Rien n'efface les demandes closes.
- L'audit d'un dossier relit le registre du jour : révoquer un validateur rend ses anciens dossiers invérifiables.

Banc : `python -m src.sas_validation_humaine --banc`.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import functools
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import statistics
import sys
import tempfile
import threading
import time
import types
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/sas_... »
    sys.path.insert(0, str(RACINE_PROJET))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import securite
from src import graphe_agent_reflexif as ga
from src import hesperides_forge_benchmarks as he
from src import taureau_checkpoints_durables as tc

VERSION = "1.67"
SCHEMA = "usine-gnj/sas-validation-humaine/1"
SCHEMA_FICHE, SCHEMA_DECISION, SCHEMA_REPRISE = (
    "usine-gnj/fiche-impact/1",
    "usine-gnj/decision-humaine/1",
    "usine-gnj/reprise-validation/1",
)
VARIABLE_CLE, VARIABLE_CLE_CHEMIN = "USINE_SAS_CLE", "USINE_SAS_CLE_CHEMIN"
VARIABLE_DOSSIER, VARIABLE_VALIDATEURS, VARIABLE_POLITIQUE = (
    "USINE_SAS_DOSSIER",
    "USINE_SAS_VALIDATEURS",
    "USINE_SAS_POLITIQUE",
)
MODES = ("soumettre", "lister", "etat", "fiche", "reprendre", "prouver", "verifier")

NIVEAUX = ("FAIBLE", "MODERE", "ELEVE", "CRITIQUE")
FAIBLE, MODERE, ELEVE, CRITIQUE = NIVEAUX
POINTS_NIVEAU = {FAIBLE: 10, MODERE: 35, ELEVE: 60, CRITIQUE: 100}
PALIERS = ((90, CRITIQUE), (60, ELEVE), (30, MODERE), (0, FAIBLE))
DONNEES = {"AUCUNE": 0, "INTERNES": 5, "PERSONNELLES": 20, "INCONNUES": 20}
REVERSIBILITES = {"REVERSIBLE": 0, "PARTIELLE": 10, "IRREVERSIBLE": 25, "INCONNUE": 25}
POINTS_EXTERNE, POINTS_MONTANT = 10, 40
SCORE_MAX = 100
POLITIQUE, AGENT, DEFAUT = ("POLITIQUE", "AGENT", "DEFAUT")  # qui a décrit l'outil

REJETE, APPROUVE, MODIFIE = VERDICTS = ("REJETE", "APPROUVE", "MODIFIE")  # le rang sert à la preuve : 0, refus

INVARIANTS = ("APPROBATION_HUMAINE", "ETAT_INTACT", "NON_EXPIREE", "EXECUTION_UNIQUE")
APPROBATION_HUMAINE, ETAT_INTACT, NON_EXPIREE, EXECUTION_UNIQUE = INVARIANTS
GARDES = (
    "INTERCEPTION",
    "SIGNATURE",
    "VERDICT",
    "LIEN_FICHE",
    "LIEN_ACTION",
    "INTEGRITE_ETAT",
    "FRAICHEUR",
    "USAGE_UNIQUE",
)
DEPART_AUTORISE_Z3, DEPART_REFUSE_Z3 = "DEPART_AUTORISE_Z3", "DEPART_REFUSE_Z3"

EXECUTION_DIRECTE_Z3, VALIDATION_REQUISE = "EXECUTION_DIRECTE_Z3", "VALIDATION_REQUISE"
REPONSES = (
    "EN_ATTENTE",
    "REPRISE_AUTORISEE_Z3",
    "REPRISE_REJETEE",  # l'humain a dit non
    "REPRISE_EXPIREE",  # personne n'a dit oui à temps
    "REPRISE_REFUSEE",  # la décision ou l'état ne tiennent pas : rien n'est consommé
)
EN_ATTENTE, REPRISE_AUTORISEE_Z3, REPRISE_REJETEE, REPRISE_EXPIREE, REPRISE_REFUSEE = REPONSES
DECIDEE, CONSOMMEE, EXPIREE, ALTEREE = "DECIDEE", "CONSOMMEE", "EXPIREE", "ALTEREE"

MOTIFS = (  # d'une reprise ou d'un dossier refusés
    "ETAT_ALTERE",
    "FICHE_DIFFERENTE",
    "DECISION_ILLISIBLE",
    "DECISION_CONTRADICTOIRE",
    "VALIDATEUR_INCONNU",
    "SIGNATURE_INVALIDE",
    "DATE_HORS_DELAI",
    "HORLOGE_INCOHERENTE",
    "DEJA_CONSOMMEE",
    "PREUVE_REFUSEE",
    "REPRISE_INCOHERENTE",
)
(
    ETAT_ALTERE,
    FICHE_DIFFERENTE,
    DECISION_ILLISIBLE,
    DECISION_CONTRADICTOIRE,
    VALIDATEUR_INCONNU,
    SIGNATURE_INVALIDE,
    DATE_HORS_DELAI,
    HORLOGE_INCOHERENTE,
    DEJA_CONSOMMEE,
    PREUVE_REFUSEE,
    REPRISE_INCOHERENTE,
) = MOTIFS
DOSSIER_VALIDE, DOSSIER_REJETE = "DOSSIER_VALIDE", "DOSSIER_REJETE"

SEUIL_DEFAUT = 60
TTL_DEFAUT_S, MAX_TTL_S = 3_600, 30 * 86_400
MARGE_MS = 1_000  # entre la preuve et le lancement ; au-delà, l'accord tombe
BUDGET_REPRISE_MS = 5.0
MAX_AFFICHE = 500
MAX_CONTEXTE = 8_000_000
MAX_LISTE = 200
MIN_PHRASE = 12
DEMANDES, DECISIONS, REPRISES = "demandes", "decisions", "reprises"
_RE_DEMANDE = re.compile(r"[0-9a-f]{32}")
_RE_NOM = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")
_RE_MONTANT = re.compile(r"[+-]?([0-9]{1,13})(?:[.]([0-9]{1,9}))?")
_RE_SIGNATURE = re.compile(r"[0-9a-f]{128}")


class ErreurSas(ga.ErreurGraphe):
    """Usage, clé ou contenu incorrect. Une reprise refusée rend une `Reprise`, pas une erreur."""


class ValidationRequise(ErreurSas):
    """L'action n'est pas partie : elle attend un humain. `suspendu` porte la demande."""

    def __init__(self, suspendu: EtatSuspendu):
        super().__init__(f"validation humaine requise : demande {suspendu.identifiant}")
        self.suspendu = suspendu


class PassageRefuse(ErreurSas):
    """L'accord ne couvre pas ce lancement : autre action, trop tard, ou déjà utilisé."""


# -------------------------------------------------------------------------------------------------------- utilitaires
def _choix(valeur, admis: Iterable, quoi: str) -> str:
    if type(valeur) is not str or valeur not in admis:
        raise ErreurSas(f"{quoi} : {', '.join(admis)} attendu")
    return valeur


def _texte(valeur, quoi: str, maximum: int = MAX_AFFICHE) -> str:
    if type(valeur) is not str or len(valeur) > maximum:
        raise ErreurSas(f"{quoi} : texte de {maximum} caractères au plus attendu")
    return valeur


def _centimes(brut) -> int | None:
    """Montant en centimes, arrondi au-dessus, sans son signe ; rien s'il ne se lit pas exactement."""
    if type(brut) not in (int, float, str) or not (trouve := _RE_MONTANT.fullmatch(str(brut))):
        return None
    decimales = (trouve[2] or "").ljust(2, "0")
    return int(trouve[1]) * 100 + int(decimales[:2]) + any(chiffre != "0" for chiffre in decimales[2:])


def _montant(centimes: int) -> str:
    return f"{centimes // 100}.{centimes % 100:02d}"


def _afficher(valeur) -> tuple:
    """(ce que l'humain voit, ce qu'il ne voit pas). Une ligne, sans secret ni caractère de contrôle : une valeur ne
    peut ni imiter une ligne de la fiche, ni se cacher sans que ce soit dit."""
    brut = valeur if isinstance(valeur, str) else tc._canonique(valeur)
    masque, trouves = securite.masquer_secrets(brut[:20_000])
    net = " ".join("".join(c if c.isprintable() else " " for c in masque).split())
    reserves = []
    if trouves:
        reserves.append("secret masqué")
    if not brut.isprintable():
        reserves.append("caractères non imprimables remplacés")
    if len(net) > MAX_AFFICHE or len(brut) > 20_000:
        reserves.append(f"coupé, {len(brut)} caractères en tout, SHA-256 {tc._sha256(brut)}")
    return net[:MAX_AFFICHE], " ; ".join(reserves)


def _iso(instant_ms: int) -> str:
    return datetime.fromtimestamp(instant_ms / 1000, UTC).isoformat(timespec="seconds")


def horloge_systeme() -> int:
    return time.time_ns() // 1_000_000


def empreinte_action(action: ga.ActionAgent) -> str:
    """Outil et arguments au caractère près : plus strict que `signature`, qui confond 1 et 1.0."""
    return tc._sha256(tc._canonique([action.outil, action.arguments]))


# ------------------------------------------------------------------------------------------------ risque et politique
@dataclass(frozen=True)
class ProfilImpact:
    """Ce qu'on sait d'un outil. `montant` : nom du paramètre qui porte un montant. `annulation` : comment défaire."""

    niveau: str = CRITIQUE
    donnees: str = "INCONNUES"
    reversibilite: str = "INCONNUE"
    annulation: str = ""
    externe: bool = False
    montant: str = ""
    description: str = ""
    alternatives: tuple = ()

    def __post_init__(self):
        _choix(self.niveau, NIVEAUX, "niveau")
        _choix(self.donnees, DONNEES, "donnees")
        _choix(self.reversibilite, REVERSIBILITES, "reversibilite")
        if type(self.externe) is not bool:
            raise ErreurSas("externe : true ou false attendu")
        for quoi in ("annulation", "montant", "description"):
            _texte(getattr(self, quoi), quoi)
        if not isinstance(self.alternatives, (list, tuple)) or len(self.alternatives) > 8:
            raise ErreurSas("alternatives : liste de 8 textes au plus attendue")
        object.__setattr__(self, "alternatives", tuple(_texte(a, "alternatives") for a in self.alternatives))

    @classmethod
    def lire(cls, brut) -> ProfilImpact:
        return brut if isinstance(brut, cls) else cls(**ga._objet(brut, cls.__dataclass_fields__, "impact"))

    def vers_dict(self) -> dict:
        return {**self.__dict__, "alternatives": list(self.alternatives)}


LECTURE_SEULE = ProfilImpact(FAIBLE, "AUCUNE", "REVERSIBLE", "Rien à défaire : l'outil ne fait que lire.")


@dataclass(frozen=True)
class Politique:
    """Qui doit attendre un humain. `seuil` : score à partir duquel une action est suspendue ; une action CRITIQUE
    l'est toujours, quel que soit le seuil. `profils` : ce que l'exploitant sait de chaque outil ; l'agent ne peut pas
    l'adoucir."""

    seuil: int = SEUIL_DEFAUT
    montant_critique: str | int = 1_000
    devise: str = "EUR"
    profils: Mapping = types.MappingProxyType({})

    def __post_init__(self):
        ga._entier(self.seuil, "seuil", 1, SCORE_MAX)
        if not _centimes(self.montant_critique):
            raise ErreurSas("montant_critique : nombre positif attendu")
        if type(self.devise) is not str or not re.fullmatch(r"[A-Z]{3}", self.devise):
            raise ErreurSas("devise : code de trois lettres attendu")
        if not isinstance(self.profils, Mapping):
            raise ErreurSas("profils : objet attendu, un nom d'outil par clé")
        profils = {nom: ProfilImpact.lire(profil) for nom, profil in self.profils.items()}
        object.__setattr__(self, "profils", types.MappingProxyType(profils))

    @classmethod
    def lire(cls, brut) -> Politique:
        return brut if isinstance(brut, cls) else cls(**ga._objet(brut, cls.__dataclass_fields__, "politique"))

    def profil(self, outil: str, declare=None) -> tuple:
        """(profil, source). Un outil inconnu est CRITIQUE ; l'agent peut le décrire, pas baisser son niveau."""
        if outil in self.profils:
            return self.profils[outil], POLITIQUE
        if declare is None:
            return ProfilImpact(), DEFAUT
        return ProfilImpact(**{**ProfilImpact.lire(declare).__dict__, "niveau": CRITIQUE}), AGENT

    def reglages(self) -> dict:
        return {"seuil": self.seuil, "montant_critique": str(self.montant_critique), "devise": self.devise}


@dataclass(frozen=True)
class Evaluation:
    niveau: str
    score: int
    seuil: int
    facteurs: tuple  # (cause, points)
    centimes: int | None = None

    @property
    def sensible(self) -> bool:
        return self.niveau == CRITIQUE or self.score >= self.seuil

    def vers_dict(self) -> dict:
        return {
            "niveau": self.niveau,
            "score": self.score,
            "seuil": self.seuil,
            "facteurs": [{"cause": cause, "points": points} for cause, points in self.facteurs],
        }


def evaluer_risque(profil: ProfilImpact, valeurs: Mapping, reglages: Mapping) -> Evaluation:
    """Score de 0 à 100, somme de facteurs écrits en clair. Un montant illisible ou absent vaut le maximum."""
    facteurs, centimes = [(f"niveau déclaré {profil.niveau}", POINTS_NIVEAU[profil.niveau])], None
    if points := REVERSIBILITES[profil.reversibilite]:
        facteurs.append((f"réversibilité {profil.reversibilite}", points))
    if points := DONNEES[profil.donnees]:
        facteurs.append((f"données {profil.donnees}", points))
    if profil.externe:
        facteurs.append(("effet hors du système", POINTS_EXTERNE))
    if profil.montant:
        critique = _centimes(reglages["montant_critique"])
        if (centimes := _centimes(valeurs.get(profil.montant))) is None:
            facteurs.append((f"montant illisible ou absent ({profil.montant})", SCORE_MAX))
        elif centimes >= critique:
            facteurs.append((f"montant au plafond critique ou au-dessus ({_montant(critique)})", SCORE_MAX))
        elif points := POINTS_MONTANT * centimes // critique:
            facteurs.append(("montant", points))
    score = min(SCORE_MAX, sum(points for _, points in facteurs))
    niveau = next(nom for plancher, nom in PALIERS if score >= plancher)
    return Evaluation(niveau, score, reglages["seuil"], tuple(facteurs), centimes)


# ---------------------------------------------------------------------------------------------------- fiche d'impact
@dataclass(frozen=True)
class FicheImpact:
    """Ce que l'humain lit et signe. `corps` : JSON canonique, dont la signature couvre l'empreinte SHA-256."""

    corps: str

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(self.corps)

    def valeurs(self) -> dict:
        return json.loads(self.corps)

    def texte(self) -> str:
        """La fiche à lire, en Markdown."""
        f = self.valeurs()
        risque, impact = f["risque"], f["impact"]
        financier = impact["financier"]
        source = {
            POLITIQUE: "fixé par l'exploitant",
            AGENT: "décrit par l'agent, non vérifié ; niveau CRITIQUE imposé",
            DEFAUT: "outil inconnu, traité comme CRITIQUE",
        }[f["profil_source"]]
        lignes = [
            f"# Validation humaine demandée : {f['action']['outil']}",
            "",
            f"- Demande : {f['demande']}{' (révisée)' if f['revision'] else ''}",
            f"- Action : {f['action']['outil']}"
            + (f" ({f['action']['description']})" if f["action"]["description"] else ""),
            f"- Objet, déclaré par l'agent et non vérifié : {f['objet'] or 'aucun'}",
            (
                f"- Risque : {risque['niveau']}, {risque['score']}/{SCORE_MAX} (validation dès {risque['seuil']}) ; "
                f"profil {source}"
            ),
            *(f"  - {facteur['cause']} : +{facteur['points']}" for facteur in risque["facteurs"]),
            "",
            "## Paramètres",
            *(
                f"- {p['nom']} : {p['valeur']}" + (f" [{p['reserve']}]" if p["reserve"] else "")
                for p in f["parametres"] or [{"nom": "aucun", "valeur": "", "reserve": ""}]
            ),
        ]
        if f["modifications"]:
            lignes += ["", "## Modifié par le validateur"]
            lignes += [f"- {m['nom']} : {m['avant']} → {m['apres']}" for m in f["modifications"]]
        montant = (
            f"{financier['montant']} {financier['devise']} (paramètre {financier['parametre']})"
            if financier and financier["montant"]
            else f"montant illisible (paramètre {financier['parametre']})"
            if financier
            else "aucun montant déclaré"
        )
        lignes += [
            "",
            "## Impact",
            f"- Financier : {montant}",
            f"- Données : {impact['donnees']}",
            f"- Portée : {'hors du système' if impact['externe'] else 'interne au système'}",
            "",
            "## Réversibilité",
            f"- {f['reversibilite']['niveau']}. "
            + (f["reversibilite"]["annulation"] or "Aucune procédure d'annulation n'est décrite."),
            "",
            "## Alternatives",
            *(f"- {alternative}" for alternative in f["alternatives"]),
            "",
            f"Expire le {_iso(f['expire_ms'])}. Empreinte de la fiche : {self.empreinte}",
        ]
        return "\n".join(lignes)


def _batir_fiche(corps: Mapping, contexte_sha256: str, modifications: Mapping | None = None) -> tuple:
    """(action, fiche). Fonction pure des données gelées : le validateur, le sas et l'auditeur obtiennent la même."""
    arguments = {**corps["action"]["arguments"], **(modifications or {})}
    action = ga.ActionAgent(corps["action"]["outil"], arguments)
    profil = ProfilImpact.lire(corps["profil"])
    evaluation = evaluer_risque(profil, arguments, corps["politique"])
    parametres, changes = [], []
    for nom, valeur in sorted(arguments.items()):
        vu, reserve = _afficher(valeur)
        nom_vu = _afficher(nom)[0][:80]
        parametres.append({"nom": nom_vu, "valeur": vu, "reserve": reserve})
        if nom in (modifications or {}):
            avant = corps["action"]["arguments"].get(nom)
            changes.append({"nom": nom_vu, "avant": "absent" if avant is None else _afficher(avant)[0], "apres": vu})
    fiche = {
        "schema": SCHEMA_FICHE,
        "demande": corps["demande"],
        "revision": int(bool(modifications)),
        "objet": corps["objet"],
        "action": {
            "outil": action.outil,
            "description": _afficher(profil.description)[0],
            "sha256": empreinte_action(action),
        },
        "parametres": parametres,
        "modifications": changes,
        "risque": evaluation.vers_dict(),
        "profil_source": corps["profil_source"],
        "impact": {
            "financier": {
                "montant": None if evaluation.centimes is None else _montant(evaluation.centimes),
                "devise": corps["politique"]["devise"],
                "parametre": profil.montant,
            }
            if profil.montant
            else None,
            "donnees": profil.donnees,
            "externe": profil.externe,
        },
        "reversibilite": {"niveau": profil.reversibilite, "annulation": _afficher(profil.annulation)[0]},
        "alternatives": [
            *(_afficher(alternative)[0] for alternative in (*profil.alternatives, *corps["alternatives"])),
            "Modifier les paramètres (MODIFIE) : la fiche révisée est recalculée avant la signature.",
            "Refuser (REJETE), ou laisser expirer : l'action ne part pas.",
        ],
        "contexte_sha256": contexte_sha256,
        "emise_ms": corps["emise_ms"],
        "expire_ms": corps["expire_ms"],
    }
    return action, FicheImpact(tc._canonique(fiche))


# ------------------------------------------------------------------------------------------------------ état suspendu
def _signer(cle: bytes, schema: str, corps: str) -> str:
    return hmac.new(cle, tc._octets(f"{schema}\n{corps}"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class EtatSuspendu:
    """Une action gelée avec tout ce qu'il faut pour la reprendre. `corps` et `contexte` : JSON canonique."""

    corps: str
    contexte: str
    sceau: str

    @functools.cached_property
    def _donnees(self) -> dict:
        return json.loads(self.corps)

    @property
    def identifiant(self) -> str:
        return self._donnees["demande"]

    @property
    def emise_ms(self) -> int:
        return self._donnees["emise_ms"]

    @property
    def expire_ms(self) -> int:
        return self._donnees["expire_ms"]

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(self.corps)

    @functools.cached_property
    def contexte_sha256(self) -> str:
        return tc._sha256(self.contexte)

    @functools.cached_property
    def action(self) -> ga.ActionAgent:
        return ga.ActionAgent(self._donnees["action"]["outil"], self._donnees["action"]["arguments"])

    @functools.cached_property
    def fiche(self) -> FicheImpact:
        return FicheImpact(tc._canonique(self._donnees["fiche"]))

    def contexte_valeurs(self) -> dict:
        return json.loads(self.contexte)

    def reviser(self, modifications: Mapping | None = None) -> tuple:
        """(action, fiche) recalculées depuis les données gelées, avec les paramètres changés par l'humain."""
        return _batir_fiche(self._donnees, self.contexte_sha256, modifications)

    def fidele(self) -> bool:
        """La fiche décrit bien l'action gelée : à contrôler avant de signer."""
        return self.reviser()[1] == self.fiche

    def intact(self, cle: bytes) -> bool:
        return (
            hmac.compare_digest(_signer(cle, SCHEMA, self.corps), self.sceau)
            and self._donnees["fiche"]["contexte_sha256"] == self.contexte_sha256
        )

    def vers_octets(self) -> bytes:
        entete = tc._canonique({"empreinte": self.empreinte, "sceau": self.sceau})
        return tc._octets(f"{entete}\n{self.corps}\n{self.contexte}\n")

    @classmethod
    def depuis_octets(cls, brut: bytes) -> EtatSuspendu:
        """Lève `ErreurSas` si le fichier n'a pas sa forme, ou si son empreinte ne suit pas."""
        try:
            entete, corps, contexte, reste = brut.decode("utf-8", "surrogatepass").split("\n")
            entete = json.loads(entete)
            suspendu = cls(corps, contexte, entete["sceau"])
            sain = (
                reste == ""
                and type(suspendu.sceau) is str
                and suspendu.sceau.isascii()
                and entete["empreinte"] == suspendu.empreinte
                and type(suspendu._donnees) is dict
            )
        except (ValueError, KeyError, TypeError, RecursionError):
            sain = False
        if not sain:
            raise ErreurSas("demande altérée")
        return suspendu

    def presenter(self) -> dict:
        """Ce qu'un hôte montre à l'humain."""
        return {
            "demande": self.identifiant,
            "fiche": self.fiche.valeurs(),
            "fiche_sha256": self.fiche.empreinte,
            "texte": self.fiche.texte(),
            "expire_le": _iso(self.expire_ms),
            "commande_du_validateur": f"python -m src.sas_validation_humaine --decider {self.identifiant} "
            "--validateur NOM --verdict APPROUVE|REJETE|MODIFIE",
        }


# --------------------------------------------------------------------------------------------- décision et validateur
@dataclass(frozen=True)
class Decision:
    """La réponse signée d'un humain. `fiche_sha256` : la fiche qu'il a lue ; `fiche_approuvee_sha256` : celle qu'il
    accepte de voir exécutée, révisée s'il a modifié, vide s'il a refusé."""

    corps: str
    signature: str

    CHAMPS = (
        "schema",
        "demande",
        "fiche_sha256",
        "fiche_approuvee_sha256",
        "verdict",
        "modifications",
        "motif",
        "validateur",
        "decidee_ms",
    )

    @functools.cached_property
    def valeurs(self) -> Mapping:
        return types.MappingProxyType(json.loads(self.corps))

    @property
    def verdict(self) -> str:
        return self.valeurs["verdict"]

    @functools.cached_property
    def empreinte(self) -> str:
        return tc._sha256(self.corps)

    def vers_dict(self) -> dict:
        return {**self.valeurs, "signature": self.signature}

    def vers_json(self) -> str:
        return tc._canonique(self.vers_dict())

    @classmethod
    def lire(cls, brut) -> Decision:
        if isinstance(brut, cls):
            return brut
        valeurs = json.loads(ga._charge(brut, "decision"))
        signature = valeurs.pop("signature", None)
        if set(valeurs) != set(cls.CHAMPS) or valeurs["schema"] != SCHEMA_DECISION:
            raise ErreurSas("decision : champs attendus absents ou inconnus")
        if type(signature) is not str or not _RE_SIGNATURE.fullmatch(signature):
            raise ErreurSas("decision : signature Ed25519 en hexadécimal attendue")
        _choix(valeurs["verdict"], VERDICTS, "verdict")
        _texte(valeurs["motif"], "motif")
        _nom(valeurs["validateur"])
        ga._entier(valeurs["decidee_ms"], "decidee_ms", 0, 2**53)
        for quoi, vide in (("fiche_sha256", False), ("fiche_approuvee_sha256", valeurs["verdict"] == REJETE)):
            if not ((valeurs[quoi] == "") if vide else _hachage(valeurs[quoi])):
                raise ErreurSas(f"decision : {quoi} incorrect")
        if type(valeurs["modifications"]) is not dict or bool(valeurs["modifications"]) != (
            valeurs["verdict"] == MODIFIE
        ):
            raise ErreurSas("decision : modifications attendues avec MODIFIE, et seulement avec lui")
        return cls(tc._canonique(valeurs), signature)


def _hachage(valeur) -> bool:
    return type(valeur) is str and bool(ga._RE_HACHAGE.fullmatch(valeur))


def _nom(nom) -> str:
    if type(nom) is not str or not _RE_NOM.fullmatch(nom):
        raise ErreurSas("validateur : nom de 40 lettres, chiffres, « _ » ou « - » au plus attendu")
    return nom


def _message(corps: str) -> bytes:
    return tc._octets(f"{SCHEMA_DECISION}\n{corps}")


class Validateur:
    """Un humain et sa clé privée. À tenir hors de portée de l'agent : qui a cet objet peut approuver."""

    def __init__(self, nom: str, cle_privee: Ed25519PrivateKey):
        self.nom, self._cle = _nom(nom), cle_privee

    @classmethod
    def creer(cls, nom: str) -> Validateur:
        return cls(nom, Ed25519PrivateKey.generate())

    @property
    def cle_publique(self) -> str:
        return self._cle.public_key().public_bytes_raw().hex()

    def exporter(self, phrase: str) -> bytes:
        """Clé privée en PEM, chiffrée par la phrase secrète."""
        if type(phrase) is not str or len(phrase) < MIN_PHRASE:
            raise ErreurSas(f"phrase secrète : {MIN_PHRASE} caractères au moins")
        return self._cle.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(phrase.encode("utf-8")),
        )

    @classmethod
    def importer(cls, nom: str, pem: bytes, phrase: str) -> Validateur:
        try:
            cle = serialization.load_pem_private_key(pem, phrase.encode("utf-8"))
        except (ValueError, TypeError):
            raise ErreurSas("clé du validateur illisible, ou phrase secrète incorrecte") from None
        if not isinstance(cle, Ed25519PrivateKey):
            raise ErreurSas("clé du validateur : Ed25519 attendue")
        return cls(nom, cle)

    def decider(
        self,
        suspendu: EtatSuspendu,
        verdict: str,
        motif: str = "",
        modifications: Mapping | None = None,
        instant_ms: int | None = None,
    ) -> Decision:
        """Signe une décision sur la fiche de cette demande. Refuse de signer une fiche qui ne décrit pas l'action."""
        _choix(verdict, VERDICTS, "verdict")
        if bool(modifications) != (verdict == MODIFIE):
            raise ErreurSas("modifications : attendues avec MODIFIE, et seulement avec lui")
        if not suspendu.fidele():
            raise ErreurSas("la fiche ne décrit pas l'action gelée : ne pas signer")
        changes = json.loads(ga._charge(modifications or {}, "modifications"))
        action, approuvee = suspendu.reviser(changes)
        if verdict == MODIFIE and empreinte_action(action) == empreinte_action(suspendu.action):
            raise ErreurSas("modifications : aucun paramètre ne change")
        corps = tc._canonique(
            {
                "schema": SCHEMA_DECISION,
                "demande": suspendu.identifiant,
                "fiche_sha256": suspendu.fiche.empreinte,
                "fiche_approuvee_sha256": "" if verdict == REJETE else approuvee.empreinte,
                "verdict": verdict,
                "modifications": changes,
                "motif": _texte(motif, "motif"),
                "validateur": self.nom,
                "decidee_ms": horloge_systeme() if instant_ms is None else instant_ms,
            }
        )
        return Decision(corps, self._cle.sign(_message(corps)).hex())


class RegistreValidateurs:
    """Clés publiques admises, par nom : un dictionnaire, ou un fichier JSON relu dès qu'il change. Retirer un nom le
    révoque tout de suite."""

    def __init__(self, source: Mapping | str | Path):
        self._chemin = None if isinstance(source, Mapping) else Path(source)
        self._vu, self._cles = None, self._controler(source) if self._chemin is None else {}

    @staticmethod
    def _controler(brut) -> dict:
        if not isinstance(brut, Mapping) or not all(_hachage(cle) for cle in brut.values()):
            raise ErreurSas("validateurs : objet attendu, une clé publique Ed25519 en hexadécimal par nom")
        return {_nom(nom): bytes.fromhex(cle) for nom, cle in brut.items()}

    def _actualiser(self) -> None:
        if self._chemin is None:
            return
        try:
            etat = self._chemin.stat()
            vu = etat.st_mtime_ns, etat.st_size, etat.st_ino
            if vu != self._vu:
                self._cles = self._controler(he.lire_json(tc._insister(self._chemin.read_bytes)))
                self._vu = vu
        except FileNotFoundError:
            self._vu, self._cles = None, {}
        except he.ErreurHesperides:
            raise ErreurSas("validateurs : fichier illisible") from None

    def noms(self) -> tuple:
        self._actualiser()
        return tuple(sorted(self._cles))

    def authentifie(self, decision: Decision) -> str:
        """Rien si la signature est bonne, sinon le motif du refus."""
        self._actualiser()
        if (cle := self._cles.get(decision.valeurs["validateur"])) is None:
            return VALIDATEUR_INCONNU
        try:
            publique = Ed25519PublicKey.from_public_bytes(cle)
            publique.verify(bytes.fromhex(decision.signature), _message(decision.corps))
        except (InvalidSignature, ValueError):
            return SIGNATURE_INVALIDE
        return ""

    def ajouter(self, nom: str, cle_publique: str) -> None:
        """Inscrit une clé publique. Un nom pris est refusé : changer de clé demande de le retirer d'abord."""
        self._actualiser()
        if _nom(nom) in self._cles:
            raise ErreurSas(f"validateur déjà inscrit : {nom}")
        cles = {**{n: c.hex() for n, c in self._cles.items()}, nom: cle_publique}
        self._cles = self._controler(cles)
        if self._chemin is not None:
            self._chemin.parent.mkdir(parents=True, exist_ok=True)
            tc._ecrire_atomique(self._chemin, tc._octets(json.dumps(cles, indent=2, sort_keys=True) + "\n"), True)
            self._vu = None


# ---------------------------------------------------------------------------------------------------------- preuve Z3
@dataclass(frozen=True)
class DemandeDepart:
    """Les faits d'un départ. Les champs vides sont ceux d'une action qui n'est pas passée par le sas."""

    critique: bool
    score: int
    seuil: int
    par_sas: bool = False
    signature: bool = False
    verdict: str = REJETE
    fiche: tuple = ("", "")  # empreintes : présentée, signée
    action: tuple = ("", "")  # à lancer, décrite par la fiche
    contexte: tuple = ("", "")  # repris, décrit par la fiche
    emise_ms: int = 0
    expire_ms: int = 0
    instant_ms: int = 0
    marge_ms: int = MARGE_MS
    reprises: int = 0

    def __post_init__(self):
        for quoi in ("critique", "par_sas", "signature"):
            if type(getattr(self, quoi)) is not bool:
                raise ErreurSas(f"{quoi} : true ou false attendu")
        _choix(self.verdict, VERDICTS, "verdict")
        ga._entier(self.score, "score", 0, SCORE_MAX)
        ga._entier(self.seuil, "seuil", 1, SCORE_MAX)
        for quoi in ("emise_ms", "expire_ms", "instant_ms"):
            ga._entier(getattr(self, quoi), quoi, 0, 2**53)
        ga._entier(self.marge_ms, "marge_ms", 0, 3_600_000)
        ga._entier(self.reprises, "reprises", 0, 10**6)
        for quoi in ("fiche", "action", "contexte"):
            paire = getattr(self, quoi)
            if not isinstance(paire, (list, tuple)) or [e == "" or _hachage(e) for e in paire] != [True, True]:
                raise ErreurSas(f"{quoi} : deux empreintes SHA-256 attendues, ou rien")
            object.__setattr__(self, quoi, tuple(paire))


@dataclass(frozen=True)
class PreuveDepart(ga.PreuveTransition):
    """`issue` : réponse de Z3 à « ce départ peut-il violer une règle ? ». UNSAT : non, il est prouvé."""

    demande: DemandeDepart

    @property
    def statut(self) -> str:
        return DEPART_AUTORISE_Z3 if self.autorisee else DEPART_REFUSE_Z3

    @property
    def motif(self) -> str:
        """Première règle violée ou indécise ; rien si le départ est prouvé."""
        return next(iter(self.violations), "")


def _formaliser(demande: DemandeDepart) -> tuple:
    """(monde, règles) dans le langage de l'étape 72. L'instant du lancement reste libre dans la marge."""
    noms = ("presentee", "signee", "jouee", "decrite", "repris", "fige")
    empreintes = (*demande.fiche, *demande.action, *demande.contexte)
    rangs = {valeur: rang for rang, valeur in enumerate(dict.fromkeys(empreintes))}
    faits = {
        "critique": int(demande.critique),
        "score": demande.score,
        "seuil": demande.seuil,
        "par_sas": int(demande.par_sas),
        "signature": int(demande.signature),
        "verdict": VERDICTS.index(demande.verdict),
        "emise": demande.emise_ms,
        "expire": demande.expire_ms,
        "instant": demande.instant_ms,
        "marge": demande.marge_ms,
        "reprises": demande.reprises,
        **{nom: rangs[valeur] for nom, valeur in zip(noms, empreintes, strict=True)},
    }
    monde = [
        *(("=", nom, valeur) for nom, valeur in faits.items()),
        ("<=", "instant", "depart"),
        ("<=", "depart", ("+", "instant", "marge")),
    ]
    sensible = ("ou", ("=", "critique", 1), ("<=", "seuil", "score"), ("=", "par_sas", 1))
    regles = {
        APPROBATION_HUMAINE: (
            "et",
            ("=", "signature", 1),
            ("<=", 1, "verdict"),
            ("=", "presentee", "signee"),
            ("=", "jouee", "decrite"),
        ),
        ETAT_INTACT: ("=", "repris", "fige"),
        NON_EXPIREE: ("et", ("<=", "emise", "depart"), ("<", "depart", "expire")),
        EXECUTION_UNIQUE: ("=", "reprises", 0),
    }
    return monde, {nom: ("si", sensible, regle) for nom, regle in regles.items()}


def _relire(demande: DemandeDepart) -> dict:
    """Second avis, écrit sans Z3 ni les règles ci-dessus ; `verifier` s'en sert aussi."""
    if not (demande.critique or demande.par_sas or demande.score >= demande.seuil):
        return dict.fromkeys(INVARIANTS, True)
    return {
        APPROBATION_HUMAINE: demande.signature
        and demande.verdict in (APPROUVE, MODIFIE)
        and len(set(demande.fiche)) == len(set(demande.action)) == 1,
        ETAT_INTACT: len(set(demande.contexte)) == 1,
        NON_EXPIREE: demande.emise_ms <= demande.instant_ms < demande.expire_ms - demande.marge_ms,
        EXECUTION_UNIQUE: not demande.reprises,
    }


@functools.lru_cache(maxsize=64)
def _prouver_protocole(sans: frozenset) -> tuple:
    """Un départ quelconque face à un adversaire qui choisit la fiche présentée, l'action, le contexte, la décision et
    l'heure. Deux hypothèses seulement : une signature valide a été faite par l'humain, sur la fiche qu'il a vue ;
    deux contenus différents n'ont pas la même empreinte."""
    try:
        import z3
    except ImportError:
        raise ErreurSas("z3-solver est absent : aucun départ ne peut être prouvé") from None
    ctx = z3.Context()
    entier, booleen = z3.IntSort(ctx), z3.BoolSort(ctx)
    score, seuil, verdict, signee, vue, presentee, jouee = z3.Ints(
        "score seuil verdict signee vue presentee jouee", ctx
    )
    gele, repris, emise, expire, instant, marge, depart, avant = z3.Ints(
        "gele repris emise expire instant marge depart avant", ctx
    )
    critique, part, par_sas, valide = z3.Bools("critique part par_sas valide", ctx)
    empreinte = z3.Function("empreinte", entier, entier)  # d'une fiche, d'un contexte
    action = z3.Function("action", entier, entier)  # décrite par une fiche
    contexte = z3.Function("contexte", entier, entier)  # empreinte de contexte écrite sur une fiche
    a_signe = z3.Function("a_signe", entier, entier, booleen)  # l'humain a signé ce verdict sur cette empreinte
    et, ou, non, si = z3.And, z3.Or, z3.Not, z3.Implies
    passe = et(part, par_sas)
    sensible = ou(critique, score >= seuil)
    monde = [
        0 <= score, score <= SCORE_MAX, 1 <= seuil, seuil <= SCORE_MAX, 0 <= verdict, verdict <= 2,
        0 <= marge, instant <= depart, depart <= instant + marge, 0 <= avant, avant <= 1,
        contexte(vue) == empreinte(gele),  # la fiche remise à l'humain porte l'empreinte du contexte gelé
        si(valide, et(a_signe(verdict, signee), signee == empreinte(vue))),
        *(si(empreinte(x) == empreinte(y), x == y) for x, y in ((vue, presentee), (gele, repris))),
    ]  # fmt: skip
    gardes = {
        "INTERCEPTION": si(et(part, non(par_sas)), non(sensible)),
        "SIGNATURE": si(passe, valide),
        "VERDICT": si(passe, verdict >= 1),
        "LIEN_FICHE": si(passe, empreinte(presentee) == signee),
        "LIEN_ACTION": si(passe, jouee == action(presentee)),
        "INTEGRITE_ETAT": si(passe, empreinte(repris) == contexte(presentee)),
        "FRAICHEUR": si(passe, et(emise <= instant, instant + marge < expire)),
        "USAGE_UNIQUE": si(passe, avant == 0),
    }
    risquee = et(part, sensible)
    enonces = {
        APPROBATION_HUMAINE: si(risquee, et(verdict >= 1, a_signe(verdict, empreinte(vue)), jouee == action(vue))),
        ETAT_INTACT: si(risquee, repris == gele),
        NON_EXPIREE: si(risquee, et(emise <= depart, depart < expire)),
        EXECUTION_UNIQUE: si(risquee, avant + 1 <= 1),
    }
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", tc.DELAI_Z3_MS)
    solveur.add(*monde, *(regle for nom, regle in gardes.items() if nom not in sans))
    # Des règles contradictoires prouveraient tout : une action critique approuvée, une modifiée et une action sans
    # risque doivent pouvoir partir.
    temoins = ((passe, critique, verdict == 1), (passe, critique, verdict == 2), (part, non(par_sas)))
    possible = all(solveur.check(*temoin) == z3.sat for temoin in temoins)
    return tuple(
        (
            nom,
            {-1: ga.PROUVE, 1: ga.REFUTE}.get(solveur.check(non(enonce)).r, ga.INDECIS) if possible else ga.INDECIS,
        )
        for nom, enonce in enonces.items()
    )


class VerifierValidationHumaineZ3:
    """Le contrat formel : le protocole une fois pour toutes, puis chaque départ sur ses faits."""

    def prouver_protocole(self, sans: Iterable = ()) -> dict:
        """`sans` retire des règles, pour montrer que chacune est nécessaire."""
        sans = frozenset([sans] if isinstance(sans, str) else sans)
        if inconnues := sans - set(GARDES):
            raise ErreurSas(f"règle inconnue : {', '.join(sorted(map(str, inconnues)))}")
        theoremes = dict(_prouver_protocole(sans))
        refutes = [nom for nom, issue in theoremes.items() if issue != ga.PROUVE]
        return {
            "statut": ga.PROTOCOLE_REFUTE_Z3 if refutes else ga.PROTOCOLE_CERTIFIE_Z3,
            "theoremes": theoremes,
            "refutes": refutes,
            "regles_retirees": sorted(sans),
        }

    def verifier(self, demande: DemandeDepart) -> PreuveDepart:
        """Demande à Z3 un instant de lancement où une règle est fausse."""
        debut = time.perf_counter_ns()
        monde, regles = _formaliser(demande)
        try:
            moteur, termes = he._moteur(), {}
        except he.ErreurHesperides as exc:
            raise ErreurSas(str(exc)) from None

        def refuter(formule) -> tuple:
            with moteur.portee([moteur.traduire(("non", formule), termes)]):
                return moteur.chercher({"depart": moteur.traduire("depart", termes)})

        with moteur.portee([moteur.traduire(fait, termes) for fait in monde]):
            coherent = moteur.chercher({})[0]  # des faits contradictoires ne prouvent rien
            trouve = refuter(("et", *regles.values()))[0] if coherent else None
            if trouve is False:
                detail = {nom: (False, None) for nom in regles}
            else:
                detail = {nom: refuter(formule) if coherent else (None, None) for nom, formule in regles.items()}
        avis, theoremes, exemple = _relire(demande), {}, None
        for nom, (refute, valeurs) in detail.items():
            if refute is None:
                theoremes[nom] = ga.INDECIS
            elif refute == avis[nom]:
                theoremes[nom] = ga.DIVERGENCE
            else:
                theoremes[nom] = ga.REFUTE if refute else ga.PROUVE
            if refute and exemple is None:
                exemple = {"regle": nom, "depart_ms": valeurs["depart"]}
        return PreuveDepart(
            demande,
            {False: ga.UNSAT, True: ga.SAT}.get(trouve, ga.INCONNU),
            types.MappingProxyType(theoremes),
            exemple,
            round((time.perf_counter_ns() - debut) / 1e6, 3),
        )


# ------------------------------------------------------------------------------------------------------------ reprise
@dataclass(frozen=True)
class Controle:
    """Le jugement d'une action avant tout départ."""

    evaluation: Evaluation
    preuve: PreuveDepart
    source: str

    @property
    def autorisee(self) -> bool:
        return self.preuve.autorisee and not self.evaluation.sensible


class Reprise:
    """La réponse du sas. Autorisée, elle vaut pour une action, une fois, pendant la marge : passer par `franchir`
    juste avant de lancer."""

    def __init__(
        self,
        statut: str,
        suspendu: EtatSuspendu | None,
        depart_ns: int,
        *,
        motif: str = "",
        decision: Decision | None = None,
        action: ga.ActionAgent | None = None,
        preuve: PreuveDepart | None = None,
        empreinte: str = "",
        limite_ns: int = 0,
    ):
        self.statut, self.motif, self.suspendu, self.decision = statut, motif, suspendu, decision
        self.action, self.preuve, self.empreinte = action, preuve, empreinte
        self._limite_ns = limite_ns
        self._verrou, self._libre = threading.Lock(), statut == REPRISE_AUTORISEE_Z3
        self.duree_ms = round((time.perf_counter_ns() - depart_ns) / 1e6, 3)

    @property
    def autorisee(self) -> bool:
        return self.statut == REPRISE_AUTORISEE_Z3

    @property
    def tranchee(self) -> bool:
        """La demande est close : l'agent peut continuer, avec ou sans l'action."""
        return self.statut in (REPRISE_AUTORISEE_Z3, REPRISE_REJETEE, REPRISE_EXPIREE)

    @property
    def genre(self) -> str:
        """Cause d'échec à donner au graphe de l'étape 74, si l'action ne part pas."""
        return {REPRISE_REJETEE: ga.VALIDATION_REJETEE, REPRISE_EXPIREE: ga.VALIDATION_EXPIREE}.get(self.statut, "")

    @property
    def raison(self) -> str:
        """Pourquoi l'action ne part pas, telle que l'agent la lira."""
        if self.statut != REPRISE_REJETEE:
            return "aucune approbation dans le délai"
        auteur, motif = self.decision.valeurs["validateur"], self.decision.valeurs["motif"]
        return ga._texte_sur(f"refusée par {auteur}{' : ' if motif else ''}{motif}")

    def franchir(self, action: ga.ActionAgent) -> None:
        """Consomme l'accord, ou lève `PassageRefuse`."""
        with self._verrou:
            libre, self._libre = self._libre, False
        if not libre:
            raise PassageRefuse("accord absent ou déjà utilisé")
        if empreinte_action(action) != empreinte_action(self.action):
            raise PassageRefuse("l'action à lancer n'est pas celle qui a été approuvée")
        if time.perf_counter_ns() > self._limite_ns:
            raise PassageRefuse("accord périmé : lancement trop tardif")

    def ancre(self) -> dict:
        """Ce que la trace de l'agent garde de cette validation."""
        decision = self.decision.valeurs if self.decision else {}
        return {
            "demande": self.suspendu.identifiant,
            "statut": self.statut,
            "verdict": decision.get("verdict"),
            "validateur": decision.get("validateur"),
            "fiche_sha256": decision.get("fiche_approuvee_sha256") or self.suspendu.fiche.empreinte,
            "decision_sha256": self.decision.empreinte if self.decision else None,
            "reprise_sha256": self.empreinte,
            "action_proposee": self.suspendu.action.signature,
            "action_jouee": self.action.signature if self.action else None,
        }

    def vers_dict(self) -> dict:
        decision = self.decision.valeurs if self.decision else {}
        rendu = {
            "statut": self.statut,
            "motif": self.motif or None,
            "demande": self.suspendu.identifiant if self.suspendu else None,
            "verdict": decision.get("verdict"),
            "validateur": decision.get("validateur"),
            "motif_humain": decision.get("motif") or None,
            "preuve": self.preuve.vers_dict() if self.preuve else None,
            "duree_ms": self.duree_ms,
        }
        if self.autorisee:
            rendu |= {
                "action": {"outil": self.action.outil, "arguments": self.action.valeurs()},
                "action_sha256": empreinte_action(self.action),
                "a_lancer_sous_ms": max(0, (self._limite_ns - time.perf_counter_ns()) // 1_000_000),
                "reprise_sha256": self.empreinte,
            }
        return rendu


# ---------------------------------------------------------------------------------------------------------------- sas
class SasValidation:
    """Le sas. `cle` scelle les demandes. `validateurs` : un `RegistreValidateurs`, ou ses clés publiques par nom.
    Plusieurs programmes peuvent partager un dossier et une clé."""

    def __init__(
        self,
        cle: bytes,
        dossier: str | Path,
        validateurs: RegistreValidateurs | Mapping,
        politique: Politique | None = None,
        *,
        ttl_s: int = TTL_DEFAUT_S,
        marge_ms: int = MARGE_MS,
        horloge: Callable[[], int] = horloge_systeme,
    ):
        self._cle, self.dossier, self.politique = ga._cle_valide(cle), Path(dossier), politique or Politique()
        self.registre = (
            validateurs if isinstance(validateurs, RegistreValidateurs) else RegistreValidateurs(validateurs)
        )
        self.ttl_s = ga._entier(ttl_s, "ttl_s", 1, MAX_TTL_S)
        self.marge_ms = ga._entier(marge_ms, "marge_ms", 1, 60_000)
        self.horloge, self.verificateur = horloge, VerifierValidationHumaineZ3()
        if self.verificateur.prouver_protocole()["statut"] != ga.PROTOCOLE_CERTIFIE_Z3:
            raise ErreurSas("protocole non prouvé : le sas n'ouvre pas")
        for nom in (DEMANDES, DECISIONS, REPRISES):
            (self.dossier / nom).mkdir(parents=True, exist_ok=True)
        self._verrou, self._connues = threading.Lock(), collections.OrderedDict()

    # --- avant le départ
    def controler(self, action: ga.ActionAgent, impact=None) -> Controle:
        """Évalue l'action et demande à Z3 si elle peut partir sans personne. `impact` : ce que l'agent dit d'un outil
        que la politique ne connaît pas."""
        profil, source = self.politique.profil(action.outil, impact)
        evaluation = evaluer_risque(profil, action.valeurs(), self.politique.reglages())
        demande = DemandeDepart(
            evaluation.niveau == CRITIQUE,
            evaluation.score,
            evaluation.seuil,
            instant_ms=self.horloge(),
            marge_ms=self.marge_ms,
        )
        return Controle(evaluation, self.verificateur.verifier(demande), source)

    def suspendre(
        self,
        action: ga.ActionAgent,
        contexte: Mapping | None = None,
        *,
        objet: str = "",
        alternatives: Iterable = (),
        impact=None,
        ttl_s: int | None = None,
    ) -> EtatSuspendu:
        """Gèle l'action et son contexte, et rend la demande. Tout est écrit, ou rien."""
        ttl_s = self.ttl_s if ttl_s is None else ga._entier(ttl_s, "ttl_s", 1, MAX_TTL_S)
        try:
            fige = tc._canonique(dict(contexte or {}))
        except (tc.ErreurTaureau, TypeError, ValueError):
            raise ErreurSas("contexte : objet JSON attendu") from None
        if len(fige) > MAX_CONTEXTE:
            raise ErreurSas(f"contexte : {MAX_CONTEXTE} caractères au plus")
        profil, source = self.politique.profil(action.outil, impact)
        emise = self.horloge()
        corps = {
            "schema": SCHEMA,
            "version": VERSION,
            "demande": secrets.token_hex(16),
            "action": {"outil": action.outil, "arguments": action.valeurs()},
            "profil": profil.vers_dict(),
            "profil_source": source,
            "politique": self.politique.reglages(),
            "objet": _afficher(str(objet))[0],
            "alternatives": [_afficher(str(alternative))[0] for alternative in tuple(alternatives)[:8]],
            "emise_ms": emise,
            "expire_ms": emise + ttl_s * 1_000,
        }
        corps["fiche"] = _batir_fiche(corps, tc._sha256(fige))[1].valeurs()
        texte = tc._canonique(corps)
        suspendu = EtatSuspendu(texte, fige, _signer(self._cle, SCHEMA, texte))
        chemin = self._chemin(DEMANDES, suspendu.identifiant)
        tc._ecrire_atomique(chemin, suspendu.vers_octets(), True)
        # Relire ici contrôle l'écriture, et fait payer maintenant l'analyse de l'antivirus plutôt qu'à la reprise.
        if tc._insister(chemin.read_bytes) != suspendu.vers_octets():
            raise ErreurSas("la demande relue n'est pas celle qui a été écrite")
        with self._verrou:
            self._connues[suspendu.identifiant] = suspendu.empreinte
            while len(self._connues) > 10_000:
                self._connues.popitem(last=False)
        return suspendu

    def executer(self, action: ga.ActionAgent, fonction: Callable, contexte: Mapping | None = None, **details):
        """Lance l'action si elle peut partir seule, sinon la gèle et lève `ValidationRequise`."""
        if self.controler(action, details.get("impact")).autorisee:
            return fonction(**action.valeurs())
        raise ValidationRequise(self.suspendre(action, contexte, **details))

    # --- fichiers
    def _chemin(self, etape: str, identifiant) -> Path:
        if type(identifiant) is not str or not _RE_DEMANDE.fullmatch(identifiant):
            raise ErreurSas("demande : identifiant de 32 chiffres hexadécimaux attendu")
        return self.dossier / etape / f"{identifiant}.json"

    def _charger(self, identifiant: str) -> EtatSuspendu | None:
        """La demande telle qu'elle est sur le disque, ou rien si elle n'est plus celle qui a été gelée."""
        chemin = self._chemin(DEMANDES, identifiant)
        try:
            brut = tc._insister(chemin.read_bytes)
        except FileNotFoundError:
            raise ErreurSas(f"demande inconnue : {identifiant}") from None
        try:
            suspendu = EtatSuspendu.depuis_octets(brut)
            intacte = suspendu.intact(self._cle) and suspendu.identifiant == identifiant
        except (ErreurSas, KeyError, TypeError):
            return None
        connue = self._connues.get(identifiant, suspendu.empreinte)  # rescellée avec la clé, elle se voit ici
        return suspendu if intacte and connue == suspendu.empreinte else None

    def lire(self, identifiant: str) -> EtatSuspendu:
        if (suspendu := self._charger(identifiant)) is None:
            raise ErreurSas(f"demande altérée : {identifiant}")
        return suspendu

    def _reprise_lue(self, identifiant: str) -> dict | None:
        try:
            brut = tc._insister(self._chemin(REPRISES, identifiant).read_bytes)
        except FileNotFoundError:
            return None
        try:
            lue = json.loads(brut)
            return lue if isinstance(lue, dict) else {}
        except (ValueError, RecursionError):
            return {}  # créée, jamais finie : consommée quand même

    # --- décision
    def _examiner(self, suspendu: EtatSuspendu, brut) -> tuple:
        """(décision, défaut ou rien). Une décision illisible n'est pas une décision."""
        try:
            decision = Decision.lire(brut)
        except ga.ErreurGraphe:
            return None, DECISION_ILLISIBLE
        valeurs = decision.valeurs
        if (valeurs["demande"], valeurs["fiche_sha256"]) != (suspendu.identifiant, suspendu.fiche.empreinte):
            return decision, FICHE_DIFFERENTE
        if defaut := self.registre.authentifie(decision):
            return decision, defaut
        if not suspendu.emise_ms <= valeurs["decidee_ms"] < suspendu.expire_ms:
            return decision, DATE_HORS_DELAI
        return decision, ""

    def _deposee(self, suspendu: EtatSuspendu) -> tuple:
        try:
            brut = tc._insister(self._chemin(DECISIONS, suspendu.identifiant).read_bytes)
        except FileNotFoundError:
            return None, ""
        return self._examiner(suspendu, brut.decode("utf-8", "replace"))

    def deposer(self, decision) -> Decision:
        """Range une décision signée à côté de la demande. La première décision valide est définitive."""
        decision = Decision.lire(decision)
        suspendu = self.lire(decision.valeurs["demande"])
        if defaut := self._examiner(suspendu, decision)[1]:
            raise ErreurSas(f"décision refusée : {defaut}")
        ancienne, defaut = self._deposee(suspendu)
        if ancienne is not None and not defaut:
            raise ErreurSas(f"demande déjà décidée : {ancienne.verdict} par {ancienne.valeurs['validateur']}")
        chemin = self._chemin(DECISIONS, suspendu.identifiant)
        tc._ecrire_atomique(chemin, tc._octets(decision.vers_json()), True)
        tc._insister(chemin.read_bytes)  # l'analyse de l'antivirus est payée ici
        return decision

    def reprendre(self, identifiant: str, decision=None) -> Reprise:
        """Tranche une demande : `decision` signée, sinon celle qui a été déposée. La demande n'est consommée que si
        elle est approuvée, rejetée ou expirée ; un refus laisse l'humain décider encore."""
        debut = time.perf_counter_ns()
        suspendu = self._charger(identifiant)
        if suspendu is None:
            return Reprise(REPRISE_REFUSEE, None, debut, motif=ETAT_ALTERE)
        rendre = functools.partial(self._rendre, suspendu, debut)
        if self._reprise_lue(identifiant) is not None:
            return rendre(REPRISE_REFUSEE, motif=DEJA_CONSOMMEE)
        limite_ns, instant = time.perf_counter_ns() + self.marge_ms * 1_000_000, self.horloge()
        if instant < suspendu.emise_ms:
            return rendre(REPRISE_REFUSEE, motif=HORLOGE_INCOHERENTE)
        perimee = instant + self.marge_ms >= suspendu.expire_ms
        recue, defaut = self._deposee(suspendu)
        if decision is not None:
            premiere = recue if not defaut else None
            recue, defaut = self._examiner(suspendu, decision)
            approuvees = {d.valeurs["fiche_approuvee_sha256"] for d in (premiere, recue) if d is not None}
            # Rien, la fiche d'origine ou la fiche révisée : deux réponses différentes se contredisent.
            if not defaut and len(approuvees) > 1:
                defaut = DECISION_CONTRADICTOIRE
        if not defaut and recue is not None and recue.verdict == REJETE:
            return rendre(REPRISE_REJETEE, decision=recue, instant=instant)
        if perimee:
            return rendre(REPRISE_EXPIREE, decision=None, instant=instant)
        if recue is None:
            return rendre(REPRISE_REFUSEE if defaut else EN_ATTENTE, motif=defaut)
        action, fiche = suspendu.action, suspendu.fiche
        if recue.verdict == MODIFIE and not defaut:
            action, fiche = suspendu.reviser(recue.valeurs["modifications"])
        decrite, risque = fiche.valeurs(), fiche.valeurs()["risque"]
        preuve = self.verificateur.verifier(
            DemandeDepart(
                critique=risque["niveau"] == CRITIQUE,
                score=risque["score"],
                seuil=risque["seuil"],
                par_sas=True,
                signature=not defaut,
                verdict=recue.verdict,
                fiche=(fiche.empreinte, recue.valeurs["fiche_approuvee_sha256"]),
                action=(empreinte_action(action), decrite["action"]["sha256"]),
                contexte=(suspendu.contexte_sha256, decrite["contexte_sha256"]),
                emise_ms=suspendu.emise_ms,
                expire_ms=suspendu.expire_ms,
                instant_ms=instant,
                marge_ms=self.marge_ms,
            )
        )
        if defaut or not preuve.autorisee:
            differente = recue.valeurs["fiche_approuvee_sha256"] != fiche.empreinte
            motif = defaut or (FICHE_DIFFERENTE if differente else PREUVE_REFUSEE)
            return rendre(REPRISE_REFUSEE, motif=motif, decision=recue, preuve=preuve)
        return rendre(
            REPRISE_AUTORISEE_Z3,
            decision=recue,
            action=action,
            preuve=preuve,
            instant=instant,
            limite_ns=limite_ns,
        )

    def _rendre(self, suspendu: EtatSuspendu, debut: int, statut: str, *, instant: int | None = None, **faits):
        """La réponse ; si elle clôt la demande, elle est d'abord inscrite, par une création exclusive."""
        if instant is None:
            return Reprise(statut, suspendu, debut, **faits)
        decision, action, preuve = (faits.get(nom) for nom in ("decision", "action", "preuve"))
        corps = {
            "schema": SCHEMA_REPRISE,
            "demande": suspendu.identifiant,
            "demande_sha256": suspendu.empreinte,
            "statut": statut,
            "decision_sha256": decision.empreinte if decision else None,
            "decision": decision.vers_dict() if decision else None,
            "action_sha256": empreinte_action(action) if action else None,
            "theoremes": dict(preuve.theoremes) if preuve else None,
            "instant_ms": instant,
            "marge_ms": self.marge_ms,
        }
        texte = tc._canonique(corps)
        ligne = tc._octets(tc._canonique({**corps, "sceau": _signer(self._cle, SCHEMA_REPRISE, texte)}))
        chemin = self._chemin(REPRISES, suspendu.identifiant)
        try:
            descripteur = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            return Reprise(REPRISE_REFUSEE, suspendu, debut, motif=DEJA_CONSOMMEE)
        with os.fdopen(descripteur, "wb") as flux:
            flux.write(ligne)
            flux.flush()
            os.fsync(flux.fileno())
        return Reprise(statut, suspendu, debut, empreinte=tc._sha256(texte), **faits)

    def reprendre_et_executer(self, identifiant: str, fonction: Callable, decision=None) -> tuple:
        """(reprise, résultat). `fonction` n'est appelée qu'avec les arguments approuvés, et une seule fois."""
        reprise = self.reprendre(identifiant, decision)
        if not reprise.autorisee:
            return reprise, None
        reprise.franchir(reprise.action)
        return reprise, fonction(**reprise.action.valeurs())

    # --- suivi
    def etat(self, identifiant: str) -> dict:
        """Où en est une demande, sans rien y changer."""
        suspendu = self._charger(identifiant)
        if suspendu is None:
            return {"demande": identifiant, "statut": ALTEREE}
        decision, defaut = self._deposee(suspendu)
        reprise, restant = self._reprise_lue(identifiant), suspendu.expire_ms - self.horloge()
        if reprise is not None:
            statut = CONSOMMEE
        elif decision is not None and not defaut and (decision.verdict == REJETE or restant > self.marge_ms):
            statut = DECIDEE
        else:
            statut = EN_ATTENTE if restant > self.marge_ms else EXPIREE
        risque = json.loads(suspendu.fiche.corps)["risque"]
        return {
            "demande": identifiant,
            "statut": statut,
            "issue": reprise.get("statut", "INTERROMPUE") if reprise is not None else None,
            "outil": suspendu.action.outil,
            "niveau": risque["niveau"],
            "score": risque["score"],
            "verdict": decision.verdict if decision is not None and not defaut else None,
            "decision_refusee": defaut or None,
            "expire_le": _iso(suspendu.expire_ms),
            "restant_s": max(0, restant // 1_000),
        }

    def lister(self, toutes: bool = False) -> list:
        """Les demandes ouvertes, la plus récente d'abord ; `toutes` ajoute les closes."""
        closes = set() if toutes else {chemin.name for chemin in (self.dossier / REPRISES).glob("*.json")}
        fichiers = [
            chemin
            for chemin in (self.dossier / DEMANDES).glob("*.json")
            if _RE_DEMANDE.fullmatch(chemin.stem) and chemin.name not in closes
        ]
        fichiers.sort(key=lambda chemin: chemin.stat().st_mtime_ns, reverse=True)
        return [self.etat(chemin.stem) for chemin in fichiers[:MAX_LISTE]]

    def verifier(self, identifiant: str) -> dict:
        """Rejoue un dossier sans Z3 : sceaux, fiche recalculée, signature humaine, liens, fenêtre, unicité."""

        def rendre(motif: str = "", **faits) -> dict:
            verdict = DOSSIER_REJETE if motif else DOSSIER_VALIDE
            return {"demande": identifiant, "valide": not motif, "verdict": verdict, "motif": motif or None, **faits}

        suspendu = self._charger(identifiant)
        if suspendu is None:
            return rendre(ETAT_ALTERE)
        if not suspendu.fidele():
            return rendre(FICHE_DIFFERENTE)
        reprise = self._reprise_lue(identifiant)
        if reprise is None:
            decision, defaut = self._deposee(suspendu)
            return rendre(defaut, statut=DECIDEE if decision else EN_ATTENTE)
        corps = {nom: valeur for nom, valeur in reprise.items() if nom != "sceau"}
        sceau = _signer(self._cle, SCHEMA_REPRISE, tc._canonique(corps))
        if not tc._egal(reprise.get("sceau"), sceau) or corps.get("demande_sha256") != suspendu.empreinte:
            return rendre(REPRISE_INCOHERENTE)
        statut, decision = corps["statut"], None
        if corps["decision"] is not None:
            decision, defaut = self._examiner(suspendu, corps["decision"])
            if defaut:
                return rendre(defaut, statut=statut)
        attendu = {REPRISE_REJETEE: (REJETE,), REPRISE_EXPIREE: (None,), REPRISE_AUTORISEE_Z3: (APPROUVE, MODIFIE)}
        if (decision.verdict if decision else None) not in attendu.get(statut, ()):
            return rendre(REPRISE_INCOHERENTE, statut=statut)
        if statut == REPRISE_AUTORISEE_Z3:
            action, fiche = suspendu.reviser(decision.valeurs["modifications"])
            depart = DemandeDepart(
                True,
                SCORE_MAX,
                SEUIL_DEFAUT,
                True,
                True,
                decision.verdict,
                (fiche.empreinte, decision.valeurs["fiche_approuvee_sha256"]),
                (corps["action_sha256"], empreinte_action(action)),
                (suspendu.contexte_sha256, fiche.valeurs()["contexte_sha256"]),
                suspendu.emise_ms,
                suspendu.expire_ms,
                corps["instant_ms"],
                corps["marge_ms"],
            )
            if not all(_relire(depart).values()) or corps["theoremes"] != dict.fromkeys(INVARIANTS, ga.PROUVE):
                return rendre(REPRISE_INCOHERENTE, statut=statut)
        return rendre(statut=statut, validateur=decision.valeurs["validateur"] if decision else None)


# ---------------------------------------------------------------------------------------------- démonstration et banc
def _bac_a_sable(dossier: Path) -> tuple:
    """(sas, validateur, graphe, mission, virements partis) : clés jetables, aucun effet réel."""
    humain, cle, partis = Validateur.creer("julien"), secrets.token_bytes(ga.TAILLE_CLE), []
    politique = Politique(
        profils={
            "lire_solde": LECTURE_SEULE,
            "virer": ProfilImpact(
                ELEVE,
                "PERSONNELLES",
                "IRREVERSIBLE",
                "Demander un rappel de fonds à la banque, sans garantie.",
                externe=True,
                montant="montant",
                description="virement bancaire",
                alternatives=("Programmer le virement à demain, annulable d'ici là.",),
            ),
        }
    )
    sas = SasValidation(cle, dossier, {humain.nom: humain.cle_publique}, politique)

    def virer(client: str, montant: int) -> dict:
        partis.append((client, montant, time.perf_counter_ns()))
        return {"reference": f"VIR-{len(partis)}", "vire": montant}

    outils = (
        ga.OutilAgent("lire_solde", lambda client: {"solde": 5_000, "client": client}, champs=("solde",)),
        ga.OutilAgent("virer", virer, champs=("reference",)),
    )
    plan = (
        ga.ActionAgent("lire_solde", {"client": "C-7"}),
        ga.ActionAgent("virer", {"client": "C-7", "montant": 1_200}),
    )
    mission = ga.MissionAgent("Rembourser le client C-7", plan, ("solde", "reference"))
    return sas, humain, ga.GrapheAgentReflexif(outils, cle, validation=sas), mission, partis


def _demonstration() -> dict:
    """Un virement de 1 200 €, ramené à 900 € par l'humain, dans un dossier temporaire."""
    with tempfile.TemporaryDirectory() as dossier:
        sas, humain, graphe, mission, partis = _bac_a_sable(Path(dossier))
        pause = graphe.executer(mission)
        demande = pause.suspension.identifiant
        impatient = graphe.reprendre(demande)
        avant = len(partis)
        decision = humain.decider(pause.suspension, MODIFIE, "plafond du jour", {"montant": 900})
        fin = graphe.reprendre(demande, decision)
        rejeu = sas.reprendre(demande, decision)
        return {
            "fiche": pause.suspension.fiche.texte().split("\n"),
            "sans_decision": {"statut": impatient.statut, "virements": avant},
            "decision": decision.vers_dict(),
            "reprise": fin.reprise.vers_dict(),
            "mission": {"statut": fin.statut, "resultat": fin.resultat, "virements": len(partis)},
            "rejeu": {"statut": rejeu.statut, "motif": rejeu.motif},
            "dossier": sas.verifier(demande),
            "conforme": fin.statut == ga.MISSION_CONVERGEE_Z3 and [m for _, m, _ in partis] == [900] and not avant,
        }


def executer_banc_sas(iterations: int = 200) -> dict:
    """Latences sur ce poste. `reprise` : de la décision reçue au feu vert, tout compris (relecture, SHA-256, Ed25519,
    Z3, inscription synchronisée). `reprise_mission` : jusqu'à la première ligne de l'outil, dans le graphe."""
    ga._entier(iterations, "iterations", 1, 10_000)
    durees = collections.defaultdict(list)

    def mesurer(nom: str, geste: Callable):
        depart = time.perf_counter_ns()
        rendu = geste()
        durees[nom].append((time.perf_counter_ns() - depart) / 1e6)
        return rendu

    with tempfile.TemporaryDirectory() as dossier:
        sas, humain, graphe, mission, partis = _bac_a_sable(Path(dossier))
        simple, critique = mission.plan
        contexte = {"etapes": [{"rang": rang, "texte": "résultat déjà acquis " * 10} for rang in range(100)]}
        conforme = True
        for tour in range(iterations + 1):
            if tour == 1:  # le premier tour, qui charge Z3, ne compte pas
                durees.clear()
            conforme &= mesurer("depart_direct", lambda: sas.controler(simple)).autorisee
            for nom, verdict, changes in (("reprise", APPROUVE, None), ("reprise_modifiee", MODIFIE, {"montant": 9})):
                suspendu = mesurer("suspension", lambda: sas.suspendre(critique, contexte, objet="banc"))
                decision = humain.decider(suspendu, verdict, "", changes).vers_json()
                rendu = mesurer(nom, functools.partial(sas.reprendre, suspendu.identifiant, decision))
                conforme &= rendu.autorisee
                durees["dont_preuve_z3"].append(rendu.preuve.duree_ms)
            pause = graphe.executer(mission)
            decision = humain.decider(pause.suspension, APPROUVE).vers_json()
            depart = time.perf_counter_ns()
            fin = graphe.reprendre(pause.suspension.identifiant, decision)
            durees["reprise_mission"].append((partis[-1][2] - depart) / 1e6)
            conforme &= fin.statut == ga.MISSION_CONVERGEE_Z3
    rendu = {nom: ga._quantiles(valeurs) for nom, valeurs in durees.items()}
    reprises = ("reprise", "reprise_modifiee", "reprise_mission")
    tenues = all(rendu[nom]["p50_ms"] < BUDGET_REPRISE_MS for nom in reprises)
    sous = {nom: round(statistics.fmean(d < BUDGET_REPRISE_MS for d in durees[nom]), 3) for nom in reprises}
    return {
        "iterations": iterations,
        **rendu,
        "budget_reprise_ms": BUDGET_REPRISE_MS,
        "part_sous_budget": sous,
        "conforme": conforme and tenues,
    }


# ------------------------------------------------------------------------------------------------- façade et commande
def _chemin_usine(variable: str, defaut: str) -> Path:
    return Path(os.environ.get(variable) or Path.home() / ".usine-gnj" / defaut)


def politique_usine() -> Politique:
    """La politique de l'exploitant (`$USINE_SAS_POLITIQUE`) ; sans elle, tout outil est CRITIQUE."""
    if not (chemin := os.environ.get(VARIABLE_POLITIQUE)):
        return Politique()
    try:
        return Politique.lire(he.lire_json(Path(chemin).read_bytes()))
    except he.ErreurHesperides as exc:
        raise ErreurSas(f"politique : {exc}") from None


def sas_usine(politique: Politique | None = None, ttl_s: int = TTL_DEFAUT_S) -> SasValidation:
    registre = RegistreValidateurs(_chemin_usine(VARIABLE_VALIDATEURS, "validateurs.json"))
    dossier = _chemin_usine(VARIABLE_DOSSIER, "sas")
    cle = ga.charger_cle(True, variable=VARIABLE_CLE, variable_chemin=VARIABLE_CLE_CHEMIN, fichier="sas.cle")
    return SasValidation(cle, dossier, registre, politique or politique_usine(), ttl_s=ttl_s)


_CHAMPS = {
    "soumettre": ("action", "contexte", "objet", "alternatives", "impact", "ttl_s"),
    "lister": ("toutes",),
    "etat": ("demande",),
    "fiche": ("demande",),
    "reprendre": ("demande", "decision"),
    "prouver": tuple(DemandeDepart.__dataclass_fields__),
    "verifier": ("demande",),
}


def soumettre_validation_humaine(mode: str = "lister", contenu_json: str | dict = "") -> str:
    """Façade de l'outil MCP : JSON sur une ligne, sans espace. Elle ne signe jamais rien."""
    if mode not in MODES:
        raise ErreurSas(f"mode inconnu : {', '.join(MODES)} attendu")
    contenu = json.loads(ga._charge(contenu_json if contenu_json else {}, "contenu_json"))
    options = ga._objet(contenu, _CHAMPS[mode], "contenu_json")
    if mode == "prouver":
        verificateur = VerifierValidationHumaineZ3()
        if not options:
            return tc._canonique(verificateur.prouver_protocole())
        faits = {"critique": True, "score": SCORE_MAX, "seuil": SEUIL_DEFAUT, **options}
        return tc._canonique(verificateur.verifier(DemandeDepart(**faits)).vers_dict())
    exige = {"soumettre": "action", "lister": None}.get(mode, "demande")
    if exige and exige not in options:
        raise ErreurSas(f"contenu_json : `{exige}` attendu")
    sas = sas_usine()
    if mode == "lister":
        if type(toutes := options.get("toutes", False)) is not bool:
            raise ErreurSas("toutes : true ou false attendu")
        rendu = {"demandes": sas.lister(toutes), "validateurs": list(sas.registre.noms())}
    elif mode == "soumettre":
        action = ga.ActionAgent.lire(options.pop("action"))
        if not isinstance(options.get("alternatives", []), list):
            raise ErreurSas("alternatives : liste de textes attendue")
        if isinstance(gele := options.get("contexte"), dict) and gele.get("schema") == ga.SCHEMA_SUSPENSION:
            raise ErreurSas("contexte : seul le graphe de l'étape 74 suspend une mission")
        controle = sas.controler(action, options.get("impact"))
        risque = {"risque": controle.evaluation.vers_dict(), "preuve": controle.preuve.vers_dict()}
        if controle.autorisee:
            rendu = {"statut": EXECUTION_DIRECTE_Z3, **risque}
        else:
            rendu = {"statut": VALIDATION_REQUISE, **risque, **sas.suspendre(action, **options).presenter()}
    elif mode == "fiche":
        rendu = sas.lire(options["demande"]).presenter()
    elif mode == "reprendre":
        contexte = sas.lire(options["demande"]).contexte_valeurs()
        if contexte.get("schema") == ga.SCHEMA_SUSPENSION:
            raise ErreurSas("cette demande suspend une mission : la reprendre avec executer_agent_reflexif, mode "
                            "`reprendre`")  # fmt: skip
        reprise = sas.reprendre(options["demande"], options.get("decision"))
        rendu = {**reprise.vers_dict(), **({"contexte": contexte} if reprise.tranchee else {})}
    else:
        rendu = getattr(sas, mode)(options["demande"])
    return tc._canonique(rendu)


def _phrase(invite: str) -> str:
    """Phrase secrète tapée au clavier. Un programme sans terminal, donc un agent, ne peut pas la donner."""
    if not sys.stdin or not sys.stdin.isatty():
        raise ErreurSas("terminal interactif exigé : une décision se signe au clavier")
    return getpass.getpass(invite)


def _chemin_prive(nom: str) -> Path:
    return _chemin_usine(VARIABLE_VALIDATEURS, "validateurs.json").parent / f"validateur-{_nom(nom)}.pem"


def creer_validateur(nom: str, phrase: str) -> dict:
    """Crée une paire de clés : la privée, chiffrée, dans un fichier ; la publique, au registre."""
    registre = RegistreValidateurs(_chemin_usine(VARIABLE_VALIDATEURS, "validateurs.json"))
    if _nom(nom) in registre.noms():
        raise ErreurSas(f"validateur déjà inscrit : {nom}")
    humain, chemin = Validateur.creer(nom), _chemin_prive(nom)
    pem = humain.exporter(phrase)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    try:
        descripteur = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise ErreurSas(f"clé privée déjà présente : {chemin.name}") from None
    with os.fdopen(descripteur, "wb") as flux:
        flux.write(pem)
    registre.ajouter(nom, humain.cle_publique)
    return {"validateur": nom, "cle_publique": humain.cle_publique, "cle_privee": str(chemin)}


def _parametres(bruts: Iterable) -> dict:
    """« montant=900 » : valeur lue en JSON si elle en est, sinon en texte."""
    lus = {}
    for brut in bruts:
        nom, separateur, valeur = brut.partition("=")
        if not separateur or not nom:
            raise ErreurSas("--parametre : nom=valeur attendu")
        try:
            lus[nom] = he.lire_json(valeur)
        except he.ErreurHesperides:
            lus[nom] = valeur
    return lus


def _decider(options: argparse.Namespace) -> dict:
    """Montre la fiche exacte qui sera signée, puis demande la phrase secrète."""
    if not options.validateur or not options.verdict:
        raise ErreurSas("--validateur et --verdict attendus")
    sas = sas_usine()
    suspendu, changes = sas.lire(options.decider), _parametres(options.parametre)
    print(suspendu.reviser(changes)[1].texte(), file=sys.stderr)
    phrase = _phrase(f"\n{options.verdict} : phrase secrète de {_nom(options.validateur)} : ")
    try:
        pem = _chemin_prive(options.validateur).read_bytes()
    except FileNotFoundError:
        raise ErreurSas(f"aucune clé privée pour {options.validateur} : --creer-validateur d'abord") from None
    humain = Validateur.importer(options.validateur, pem, phrase)
    return sas.deposer(humain.decider(suspendu, options.verdict, options.motif, changes)).vers_dict()


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Sas de validation humaine (v1.67) : actions critiques gelées, fiche d'impact, décision signée. "
        f"Dossier : {VARIABLE_DOSSIER}, sinon ~/.usine-gnj/sas."
    )
    action = analyseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--lister", action="store_true", help="demandes ouvertes")
    action.add_argument("--fiche", metavar="DEMANDE", help="fiche d'impact à lire")
    action.add_argument("--decider", metavar="DEMANDE", help="montre la fiche, puis signe au clavier")
    action.add_argument("--verifier", metavar="DEMANDE", help="rejoue un dossier sans Z3")
    action.add_argument("--creer-validateur", metavar="NOM", help="crée une paire de clés Ed25519")
    action.add_argument("--protocole", action="store_true", help="prouve les règles, puis montre que chacune compte")
    action.add_argument("--demo", action="store_true", help="un virement suspendu, modifié, repris")
    action.add_argument("--banc", action="store_true", help="mesure les latences sur ce poste")
    analyseur.add_argument("--verdict", choices=VERDICTS)
    analyseur.add_argument("--validateur", metavar="NOM")
    analyseur.add_argument("--motif", default="")
    analyseur.add_argument("--parametre", metavar="NOM=VALEUR", action="append", default=[])
    options = analyseur.parse_args(arguments)
    for flux in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):  # en UTF-8, quelle que soit la console
            flux.reconfigure(encoding="utf-8")
    try:
        if options.fiche:
            print(sas_usine().lire(options.fiche).fiche.texte())
            return 0
        if options.creer_validateur:
            phrase = _phrase(f"Phrase secrète de {_nom(options.creer_validateur)} ({MIN_PHRASE} caractères) : ")
            if _phrase("Encore une fois : ") != phrase:
                raise ErreurSas("les deux phrases diffèrent")
            rendu = creer_validateur(options.creer_validateur, phrase)
        elif options.decider:
            rendu = _decider(options)
        elif options.lister:
            rendu = {"demandes": sas_usine().lister()}
        elif options.verifier:
            rendu = sas_usine().verifier(options.verifier)
        elif options.protocole:
            verificateur = VerifierValidationHumaineZ3()
            rendu = {
                **verificateur.prouver_protocole(),
                "sans": {garde: verificateur.prouver_protocole([garde])["refutes"] for garde in GARDES},
            }
        else:
            rendu = executer_banc_sas() if options.banc else _demonstration()
        print(json.dumps(rendu, ensure_ascii=False, indent=2))
        return 0 if rendu.get("conforme", rendu.get("valide", True)) else 1
    except (ga.ErreurGraphe, OSError) as exc:
        print(f"refus : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
