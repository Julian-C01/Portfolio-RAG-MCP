"""Bus d'événements MCP poussé par `gnj_mcp_rust` (étape 108, v1.98) : publier, s'abonner, mesurer.

    from src.mcp_event_push import publier_evenement_mcp
    publier_evenement_mcp("angle-mort", "rendu_termine", "EP05 prêt", metadonnees={"episode": "EP05"}, port=8811)

Un datagramme UDP part vers 127.0.0.1 ; le serveur le range et pousse aussitôt `notifications/resources/updated` et
`notifications/message` à son client MCP. Personne n'interroge personne.

Port : l'argument `port`, sinon la variable `GNJ_MCP_EVENT_PORT`, à donner aussi au serveur (champ `env` de `.mcp.json`).
Sans elle, le serveur prend un port libre, visible dans `statut_usine_rust` et `inspecter_bus_evenements_rust`.

La publication n'utilise que la bibliothèque standard : un autre projet (QuantLab, Angle Mort, cockpit 8800) peut charger
ou copier ce seul fichier. Seul `BusEvenementsMCP` a besoin du pont `src/mcp_rust_bridge.py`.

Limites.
- UDP n'accuse pas réception : `envoye` veut dire « remis au système », pas « reçu ». Un serveur éteint ne se voit pas.
- Un port n'a qu'un serveur : si deux clients MCP lancent chacun le leur, le second se replie sur un port dynamique.
- Aucune authentification : tout programme du poste peut publier. Un événement est une donnée, jamais une instruction.

Commande : `python -m src.mcp_event_push` mesure la latence de bout en bout."""

from __future__ import annotations

import json
import math
import os
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

URI_BUS = "gnj://events/bus"
VARIABLE_PORT = "GNJ_MCP_EVENT_PORT"
NIVEAUX = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")
EVENEMENTS_MAX, OCTETS_MAX, NOM_MAX = 100, 8_192, 64  # mêmes bornes que le serveur
MISE_A_JOUR, JOURNAL = "notifications/resources/updated", "notifications/message"

_PRISE = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # `sendto` est sûr entre fils
_PRISE.setblocking(False)  # publier ne doit jamais retenir l'appelant


@dataclass(frozen=True, slots=True)
class Publication:
    """Issue d'un envoi. `cause` dit pourquoi rien n'est parti quand `envoye` est faux."""

    envoye: bool
    octets: int
    duree_ms: float
    cause: str | None = None


def _port_configure() -> int | None:
    brut = os.environ.get(VARIABLE_PORT, "").strip()
    return int(brut) if brut.isascii() and brut.isdigit() and 0 < int(brut) < 65_536 else None


def publier_evenement_mcp(source: str, type_evenement: str, message: str, niveau: str = "info",
                          metadonnees: dict[str, Any] | None = None, *, port: int | None = None) -> Publication:
    """Publie un événement. Un événement mal formé lève `ValueError` ou `TypeError` : le serveur le jetterait sans le
    dire. Un bus absent ou un refus du système ne lève rien : un rendu ne doit pas échouer faute d'auditeur."""
    depart = time.perf_counter()
    for nom, valeur, maximum in (("source", source, NOM_MAX), ("type_evenement", type_evenement, NOM_MAX),
                                 ("message", message, OCTETS_MAX)):
        if not isinstance(valeur, str) or not valeur.strip() or len(valeur) > maximum:
            raise ValueError(f"{nom} doit être un texte non vide de {maximum} caractères au plus")
    if niveau not in NIVEAUX:
        raise ValueError(f"niveau doit être l'un de : {', '.join(NIVEAUX)}")
    if metadonnees is not None and not isinstance(metadonnees, dict):
        raise TypeError("metadonnees doit être un dictionnaire")
    if port is not None and not 0 < port < 65_536:
        raise ValueError("port doit être entre 1 et 65535")
    donnees = json.dumps({"source": source, "type": type_evenement, "niveau": niveau, "message": message,
                          "metadonnees": metadonnees or {}},
                         ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(donnees) > OCTETS_MAX:
        raise ValueError(f"événement de {len(donnees)} octets, {OCTETS_MAX} au plus")
    cible, cause = port or _port_configure(), None
    if cible is None:
        cause = f"aucun port : donner port ou {VARIABLE_PORT}"
    else:
        try:
            _PRISE.sendto(donnees, ("127.0.0.1", cible))
        except OSError as e:
            cause = f"envoi refusé : {e}"
    return Publication(cause is None, len(donnees), (time.perf_counter() - depart) * 1e3, cause)


@dataclass(frozen=True, slots=True)
class Notification:
    """Notification poussée par le serveur ; `instant` est lu sur `time.perf_counter` à son arrivée."""

    instant: float
    methode: str
    params: dict[str, Any]


def _resumer(mesures: list[float]) -> dict[str, float]:
    triees = sorted(mesures)
    rangs = {"mediane": 0.5, "p95": 0.95, "max": 1.0}
    return {nom: round(triees[math.ceil(part * len(triees)) - 1], 4) for nom, part in rangs.items()}


class BusEvenementsMCP:
    """Serveur natif et abonné : souscrit à `gnj://events/bus`, reçoit les notifications et mesure leur latence.

    Sans `port`, le serveur suit `GNJ_MCP_EVENT_PORT` ; avec 0, il prend un port libre."""

    def __init__(self, port: int | None = None, binaire: Path | None = None, *, souscrire: bool = True) -> None:
        from src.mcp_rust_bridge import ClientPush, ErreurPont

        self._erreur = ErreurPont
        self.client = ClientPush(binaire, environnement=None if port is None else {VARIABLE_PORT: str(port)})
        try:
            self.port: int | None = self.inspecter(0)["port"]
            if self.port is None:
                raise ErreurPont("le bus du serveur est inactif")
            if souscrire:
                self.souscrire()
        except BaseException:
            self.fermer()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.fermer()

    def fermer(self) -> int:
        return self.client.fermer()

    def souscrire(self) -> None:
        self.client.requete("resources/subscribe", {"uri": URI_BUS})

    def desouscrire(self) -> None:
        self.client.requete("resources/unsubscribe", {"uri": URI_BUS})

    def publier(self, source: str, type_evenement: str, message: str, niveau: str = "info",
                metadonnees: dict[str, Any] | None = None) -> Publication:
        """`publier_evenement_mcp` vers le port de ce serveur."""
        return publier_evenement_mcp(source, type_evenement, message, niveau, metadonnees, port=self.port)

    def attendre(self, delai_s: float = 5.0, methode: str | None = None) -> Notification | None:
        """Dort jusqu'à la notification suivante, ou la suivante de cette `methode` (les autres sont alors jetées)."""
        echeance = time.monotonic() + delai_s
        while (recue := self.client.attendre_notification(max(0.0, echeance - time.monotonic()))) is not None:
            if methode in (None, recue[1]["method"]):
                return Notification(recue[0], recue[1]["method"], recue[1].get("params", {}))
        return None

    def lire(self) -> dict[str, Any]:
        """Contenu de la ressource : `capacite`, `total_recus` et `evenements`, du plus ancien au plus récent."""
        return json.loads(self.client.requete("resources/read", {"uri": URI_BUS})["contents"][0]["text"])

    def inspecter(self, limite: int = 10) -> dict[str, Any]:
        return self.client.appeler("inspecter_bus_evenements_rust", {"limite": limite})

    def mesurer_latence(self, envois: int = 200, delai_s: float = 5.0) -> dict[str, Any]:
        """Latences en ms, un événement à la fois : `push`, du début de la publication à l'arrivée de
        `notifications/resources/updated` chez le client ; `publication`, durée de l'appel qui publie."""
        if envois < 1:
            raise ValueError("envois doit valoir au moins 1")
        pushs, publications = [], []
        for numero in range(-min(10, envois), envois):  # les tours négatifs chauffent caches et tubes
            depart = time.perf_counter()
            publication = self.publier("mcp_event_push", "sonde", "mesure de latence", metadonnees={"sonde": numero})
            if not publication.envoye:
                raise self._erreur(publication.cause)
            mise_a_jour = None
            while True:  # le journal, écrit juste après la mise à jour, dit de quel événement elle parle
                if (recue := self.attendre(delai_s)) is None:
                    raise self._erreur("événement perdu, ou client non abonné")
                if recue.methode == MISE_A_JOUR:
                    mise_a_jour = recue.instant
                elif recue.methode == JOURNAL and recue.params["data"]["metadonnees"] == {"sonde": numero}:
                    break
            if mise_a_jour is None:
                raise self._erreur("journal reçu sans mise à jour : client non abonné")
            if numero >= 0:
                pushs.append((mise_a_jour - depart) * 1e3)
                publications.append(publication.duree_ms)
        return {"envois": envois, "push_ms": _resumer(pushs), "publication_ms": _resumer(publications)}


def principal() -> int:
    from src.mcp_rust_bridge import ErreurPont

    try:
        with BusEvenementsMCP(0) as bus:
            mesures = bus.mesurer_latence(1_000)
    except (ErreurPont, OSError) as e:
        print(f"Échec : {e}", file=sys.stderr)
        return 1
    for titre, cle in (("Push de bout en bout", "push_ms"), ("Publication", "publication_ms")):
        m = mesures[cle]
        print(f"{titre} : {m['mediane']:.3f} ms en médiane, p95 {m['p95']:.3f} ms, max {m['max']:.3f} ms "
              f"({mesures['envois']} envois)")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(principal())
