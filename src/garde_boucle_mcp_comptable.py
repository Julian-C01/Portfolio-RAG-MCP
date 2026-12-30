"""Garde-boucle MCP comptable (étape 120) : couper les boucles d'un agent branché sur un ERP comptable (type Cegid).

    from src.garde_boucle_mcp_comptable import GardeBoucleMcpComptable
    garde = GardeBoucleMcpComptable(max_appels_mission=12)
    decision = garde.enregistrer_et_verifier_appel("mission-1", "lire_ecritures", {"journal": "VE"}, curseur_page="p1")
    if decision.autorise: ...                                               # appeler l'ERP, sinon action_corrective
    cle = garde.enregistrer_mutation_sortante("FAC-001", empreinte)         # clé d'idempotence, à joindre à l'écriture
    garde.filtrer_evenement_webhook("FAC-001", empreinte).autorise          # False : écho de notre propre écriture

Règles, dans l'ordre :
- même (outil, arguments), même curseur de page déjà lu : PAGINATION_STAGNANTE, y compris pour un cycle p1, p2, p1 ;
- même (outil, arguments) sans curseur : APPEL_IDENTIQUE_REPETE dès la 2e tentative, celle en cours comprise
  (`seuil_appels_identiques`), avec escalade à l'expert ;
- `max_appels_mission` appels déjà autorisés : PLAFOND_APPELS_MISSION, avec escalade. Un appel bloqué ne consomme rien.

La clé d'idempotence reste la même tant que la même écriture est rejouée. Elle change si la pièce a reçu un autre contenu
entre-temps (écriture sortante ou événement externe) : un retour légitime à un ancien contenu n'est pas pris pour un doublon.

Limites.
- L'état vit en mémoire, dans un seul processus : un redémarrage remet les compteurs à zéro et oublie les échos attendus.
- La clé ne protège d'un doublon que si l'ERP ou son connecteur la vérifie.
- Une relecture identique après une écriture est bloquée elle aussi ; relever le seuil si la mission en a besoin.
- Le caractère « écriture » d'un outil est déduit de son nom, faute de `outils_ecriture`. Il ne sert qu'au rapport."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import unicodedata
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

MAX_APPELS_MISSION = 12
SEUIL_APPELS_IDENTIQUES = 2
FENETRE_ANTI_ECHO_S = 300.0
MAX_BLOCAGES_DETAILLES = 50

VERBES_ECRITURE = frozenset(
    "ajouter annuler comptabiliser creer ecrire enregistrer envoyer importer inserer lettrer mettre modifier passer poster "
    "pousser saisir supprimer valider add book create delete insert patch post push put send set submit update upsert "
    "write".split())


class TypeBoucleDetectee(StrEnum):
    AUCUNE = "AUCUNE"
    APPEL_IDENTIQUE_REPETE = "APPEL_IDENTIQUE_REPETE"
    PAGINATION_STAGNANTE = "PAGINATION_STAGNANTE"
    ECHO_WEBHOOK_SYNCHRO = "ECHO_WEBHOOK_SYNCHRO"
    PLAFOND_APPELS_MISSION = "PLAFOND_APPELS_MISSION"


ACTIONS = {
    TypeBoucleDetectee.AUCUNE: "Poursuivre.",
    TypeBoucleDetectee.APPEL_IDENTIQUE_REPETE:
        "Ne pas relancer cet appel : réutiliser le résultat déjà obtenu et transmettre le cas à l'expert-comptable.",
    TypeBoucleDetectee.PAGINATION_STAGNANTE:
        "Arrêter la lecture : cette page a déjà été lue. Signaler le relevé comme potentiellement incomplet.",
    TypeBoucleDetectee.ECHO_WEBHOOK_SYNCHRO:
        "Ignorer l'événement : il renvoie une écriture que l'agent vient de pousser.",
    TypeBoucleDetectee.PLAFOND_APPELS_MISSION:
        "Arrêter la mission et transmettre son état à l'expert-comptable.",
}
ESCALADES = frozenset({TypeBoucleDetectee.APPEL_IDENTIQUE_REPETE, TypeBoucleDetectee.PLAFOND_APPELS_MISSION})


@dataclass(frozen=True)
class DecisionGardeBoucle:
    autorise: bool
    type_boucle: TypeBoucleDetectee
    compteur_tentatives: int
    action_corrective: str
    escalade_expert_requise: bool
    empreinte_requete_sha256: str


@dataclass
class _EtatMission:
    tentatives: dict[tuple[str, str | None], int] = field(default_factory=dict)
    appels_autorises: int = 0
    blocages: Counter = field(default_factory=Counter)
    ecritures_escaladees: int = 0
    derniers_blocages: deque = field(default_factory=lambda: deque(maxlen=MAX_BLOCAGES_DETAILLES))


@dataclass
class _EtatPiece:
    generation: int = 0
    contenu_courant: str | None = None


def _canoniser(valeur: Any) -> Any:
    """Forme JSON étiquetée, donc sans collision entre types : 100, 100.0 et Decimal("100.00") s'y confondent, pas "100"."""
    if valeur is None or isinstance(valeur, bool):
        return valeur
    if isinstance(valeur, str):
        return unicodedata.normalize("NFC", valeur)
    if isinstance(valeur, (int, float, Decimal)):
        nombre = Decimal(repr(float(valeur))) if isinstance(valeur, float) else Decimal(valeur)
        if not nombre.is_finite():
            raise ValueError("Nombre non fini dans les arguments.")
        signe, chiffres, exposant = nombre.as_tuple()
        brut = "".join(map(str, chiffres)).lstrip("0")
        utile = brut.rstrip("0")
        if not utile:
            return ["nombre", "0"]
        return ["nombre", f"{'-' if signe else ''}{utile}e{exposant + len(brut) - len(utile)}"]
    if isinstance(valeur, (date, datetime)):
        return ["date", valeur.isoformat()]
    if isinstance(valeur, (list, tuple)):
        return ["liste", *map(_canoniser, valeur)]
    if isinstance(valeur, Mapping):
        if not all(isinstance(cle, str) for cle in valeur):
            raise TypeError("Les clés des arguments doivent être des chaînes.")
        objet = {unicodedata.normalize("NFC", cle): _canoniser(v) for cle, v in valeur.items()}
        if len(objet) != len(valeur):
            raise ValueError("Deux clés des arguments sont identiques une fois normalisées.")
        return objet
    raise TypeError(f"Type non pris en charge dans les arguments : {type(valeur).__name__}.")


def _sha256(*elements: Any) -> str:
    texte = json.dumps(elements, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(texte.encode("ascii")).hexdigest()


def empreinte_requete(outil: str, arguments: Mapping[str, Any]) -> str:
    """SHA-256 canonique de (outil, arguments), indépendant de l'ordre des clés et de l'écriture des nombres."""
    if not isinstance(arguments, Mapping):
        raise TypeError("`arguments` doit être un dictionnaire.")
    return _sha256(_canoniser(outil), _canoniser(arguments))


def _exiger_texte(**champs: Any) -> None:
    for nom, valeur in champs.items():
        if not isinstance(valeur, str) or not valeur.strip():
            raise ValueError(f"`{nom}` doit être une chaîne non vide.")


def _decision(type_boucle: TypeBoucleDetectee, compteur: int, empreinte: str) -> DecisionGardeBoucle:
    return DecisionGardeBoucle(type_boucle is TypeBoucleDetectee.AUCUNE, type_boucle, compteur, ACTIONS[type_boucle],
                               type_boucle in ESCALADES, empreinte)


class GardeBoucleMcpComptable:
    """Coupe-circuit déterministe, sûr entre fils d'exécution. `horloge` est injectable pour les tests."""

    def __init__(self, max_appels_mission: int = MAX_APPELS_MISSION, fenetre_anti_echo_s: float = FENETRE_ANTI_ECHO_S,
                 seuil_appels_identiques: int = SEUIL_APPELS_IDENTIQUES, outils_ecriture: Iterable[str] | None = None,
                 horloge: Callable[[], float] = time.monotonic) -> None:
        if max_appels_mission < 1:
            raise ValueError("`max_appels_mission` doit valoir au moins 1.")
        if seuil_appels_identiques < 2:
            raise ValueError("`seuil_appels_identiques` doit valoir au moins 2.")
        if not fenetre_anti_echo_s > 0:
            raise ValueError("`fenetre_anti_echo_s` doit être strictement positive.")
        self.max_appels_mission = max_appels_mission
        self.fenetre_anti_echo_s = fenetre_anti_echo_s
        self.seuil_appels_identiques = seuil_appels_identiques
        self._outils_ecriture = None if outils_ecriture is None else frozenset(outils_ecriture)
        self._horloge = horloge
        self._verrou = threading.RLock()
        self._missions: dict[str, _EtatMission] = {}
        self._pieces: dict[str, _EtatPiece] = {}
        self._echos_attendus: dict[tuple[str, str], list] = {}  # (pièce, contenu) -> [expiration, échos reçus]
        self._echos_neutralises = 0

    def enregistrer_et_verifier_appel(self, mission_id: str, outil: str, arguments: dict,
                                      curseur_page: str | None = None) -> DecisionGardeBoucle:
        """À appeler avant chaque appel d'outil : l'appel ne part vers l'ERP que si `autorise` vaut True."""
        _exiger_texte(mission_id=mission_id, outil=outil)
        if curseur_page is not None and not isinstance(curseur_page, str):
            raise TypeError("`curseur_page` doit être une chaîne ou None.")
        empreinte = empreinte_requete(outil, arguments)
        cle = (empreinte, curseur_page)
        with self._verrou:
            mission = self._missions.setdefault(mission_id, _EtatMission())
            tentative = mission.tentatives.get(cle, 0) + 1
            if curseur_page is not None and tentative > 1:
                type_boucle = TypeBoucleDetectee.PAGINATION_STAGNANTE
            elif tentative >= self.seuil_appels_identiques:
                type_boucle = TypeBoucleDetectee.APPEL_IDENTIQUE_REPETE
            elif mission.appels_autorises >= self.max_appels_mission:
                type_boucle = TypeBoucleDetectee.PLAFOND_APPELS_MISSION
            else:
                type_boucle = TypeBoucleDetectee.AUCUNE
            decision = _decision(type_boucle, tentative, empreinte)
            if decision.autorise:
                mission.appels_autorises += 1
            if decision.autorise or cle in mission.tentatives:  # un appel inédit refusé au plafond n'occupe pas de mémoire
                mission.tentatives[cle] = tentative
            if not decision.autorise:
                self._noter_blocage(mission, outil, curseur_page, decision)
            return decision

    def enregistrer_mutation_sortante(self, piece_id: str, empreinte_contenu: str) -> str:
        """Clé d'idempotence de l'écriture, et ouverture (ou prolongation) de sa fenêtre anti-écho. À appeler avant l'envoi."""
        _exiger_texte(piece_id=piece_id, empreinte_contenu=empreinte_contenu)
        with self._verrou:
            maintenant = self._horloge()
            self._purger_echos(maintenant)
            piece = self._pieces.setdefault(piece_id, _EtatPiece())
            if piece.contenu_courant != empreinte_contenu:
                piece.generation += 1
                piece.contenu_courant = empreinte_contenu
            attendu = self._echos_attendus.setdefault((piece_id, empreinte_contenu), [0.0, 0])
            attendu[0] = maintenant + self.fenetre_anti_echo_s
            return _sha256("mutation", piece_id, empreinte_contenu, piece.generation)

    def filtrer_evenement_webhook(self, piece_id: str, empreinte_contenu: str) -> DecisionGardeBoucle:
        """Refuse l'écho d'une écriture récente, autant de fois que l'ERP le livre ; laisse passer tout autre événement."""
        _exiger_texte(piece_id=piece_id, empreinte_contenu=empreinte_contenu)
        empreinte = _sha256("webhook", piece_id, empreinte_contenu)
        with self._verrou:
            self._purger_echos(self._horloge())
            attendu = self._echos_attendus.get((piece_id, empreinte_contenu))
            if attendu is not None:
                attendu[1] += 1
                self._echos_neutralises += 1
                return _decision(TypeBoucleDetectee.ECHO_WEBHOOK_SYNCHRO, attendu[1], empreinte)
            piece = self._pieces.get(piece_id)
            if piece is not None and piece.contenu_courant != empreinte_contenu:
                piece.contenu_courant = None  # modifiée hors de l'agent : la prochaine écriture aura une clé neuve
            return _decision(TypeBoucleDetectee.AUCUNE, 0, empreinte)

    def generer_rapport_diagnostic(self, mission_id: str) -> dict:
        """Synthèse sérialisable en JSON. Les échos webhook n'ont pas de mission : leur compte vaut pour tout le garde."""
        _exiger_texte(mission_id=mission_id)
        with self._verrou:
            mission = self._missions.get(mission_id) or _EtatMission()
            blocages = {t.value: mission.blocages[t] for t in (
                TypeBoucleDetectee.APPEL_IDENTIQUE_REPETE, TypeBoucleDetectee.PAGINATION_STAGNANTE,
                TypeBoucleDetectee.PLAFOND_APPELS_MISSION)}
            return {
                "mission_id": mission_id,
                "mission_connue": mission_id in self._missions,
                "appels_autorises": mission.appels_autorises,
                "appels_restants": self.max_appels_mission - mission.appels_autorises,
                "appels_bloques": sum(blocages.values()),
                "boucles_evitees": blocages,
                "ecritures_escaladees": mission.ecritures_escaladees,
                "escalade_expert_requise": any(mission.blocages[t] for t in ESCALADES),
                "derniers_blocages": [dict(blocage) for blocage in mission.derniers_blocages],
                "echos_webhook_neutralises_toutes_missions": self._echos_neutralises,
            }

    def _noter_blocage(self, mission: _EtatMission, outil: str, curseur: str | None, decision: DecisionGardeBoucle) -> None:
        ecriture = self._est_ecriture(outil)
        mission.blocages[decision.type_boucle] += 1
        mission.ecritures_escaladees += ecriture and decision.escalade_expert_requise
        mission.derniers_blocages.append({
            "outil": outil, "type_boucle": decision.type_boucle.value, "tentative": decision.compteur_tentatives,
            "curseur_page": curseur, "ecriture": ecriture, "escalade_expert_requise": decision.escalade_expert_requise,
            "empreinte_requete_sha256": decision.empreinte_requete_sha256})

    def _est_ecriture(self, outil: str) -> bool:
        if self._outils_ecriture is not None:
            return outil in self._outils_ecriture
        sans_accent = unicodedata.normalize("NFKD", outil).encode("ascii", "ignore").decode()
        mots = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", sans_accent)
        return any(mot.lower() in VERBES_ECRITURE for mot in mots)

    def _purger_echos(self, maintenant: float) -> None:
        for cle in [c for c, (expiration, _) in self._echos_attendus.items() if expiration <= maintenant]:
            del self._echos_attendus[cle]
