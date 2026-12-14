"""Bus d'événements en mémoire des agents décentralisés. 100 % local, thread-safe.

Chaque charge est nettoyée (secrets puis données personnelles, securite.py) avant diffusion et
journalisation ; un message qui a atteint max_sauts est rejeté (anti-boucle).
"""
import logging
import threading
import uuid
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

import securite

MAX_WORKERS = 4
SAUTS_DEFAUT = 6
journal = logging.getLogger(__name__)


class MessageAgent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id_message: str = Field(default_factory=lambda: uuid.uuid4().hex, min_length=1)
    id_correlation: str = Field(min_length=1)
    emetteur: str = Field(min_length=1)
    destinataire: str = "*"
    sujet: str = Field(min_length=1)
    charge: dict = Field(default_factory=dict)
    saut: int = Field(0, ge=0)
    max_sauts: int = Field(SAUTS_DEFAUT, ge=1, le=32)
    horodatage_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _nettoyer(valeur, compteurs: list[dict]):
    """Copie de `valeur` sans secrets ni données personnelles (clés et valeurs, à toute profondeur)."""
    if isinstance(valeur, str):
        texte, secrets = securite.masquer_secrets(valeur)
        texte, pii = securite.masquer_pii(texte)
        compteurs.extend((secrets, pii))
        return texte
    if isinstance(valeur, BaseModel):
        valeur = valeur.model_dump(mode="json")
    if isinstance(valeur, dict):
        return {_nettoyer(c, compteurs): _nettoyer(v, compteurs) for c, v in valeur.items()}
    if isinstance(valeur, (list, tuple, set)):
        return [_nettoyer(v, compteurs) for v in valeur]
    return valeur


class BusEvenements:
    def __init__(self, chemin_journal: str | Path | None = None):
        self._abonnes: dict[str, list[Callable[[MessageAgent], None]]] = {}
        self._verrou = threading.RLock()
        self._verrou_journal = threading.Lock()
        self._chemin_journal = Path(chemin_journal) if chemin_journal else None
        self.rejets: deque[MessageAgent] = deque(maxlen=100)
        self.erreurs: deque[tuple[str, str]] = deque(maxlen=100)  # (sujet, type d'exception)

    def abonner(self, sujet: str, handler: Callable[[MessageAgent], None]) -> None:
        with self._verrou:
            self._abonnes.setdefault(sujet, []).append(handler)

    def publier(self, message: MessageAgent) -> bool:
        """Diffuse le message et attend ses abonnés. False s'il est rejeté (boucle)."""
        if message.saut >= message.max_sauts:
            self.rejets.append(message)
            journal.warning("message rejeté (saut %d/%d, sujet %s)", message.saut, message.max_sauts, message.sujet)
            return False
        compteurs: list[dict] = []
        charge = _nettoyer(message.charge, compteurs)
        masques = securite.additionner(*compteurs)
        if masques:
            charge["pii_masquees"] = securite.additionner(charge.get("pii_masquees"), masques)
        propre = message.model_copy(update={"charge": charge})
        self._journaliser(propre)
        with self._verrou:
            handlers = list(self._abonnes.get(propre.sujet, ()))
        if len(handlers) == 1:
            self._livrer(handlers[0], propre)
        elif handlers:
            # Un pool par diffusion : un abonné qui republie ne peut pas bloquer un pool partagé.
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(handlers))) as pool:
                for handler in handlers:
                    pool.submit(self._livrer, handler, propre)
        return True

    def _livrer(self, handler, message: MessageAgent) -> None:
        try:
            # Copie profonde : un abonné ne peut pas modifier ce que voient les autres.
            handler(message.model_copy(deep=True))
        except Exception as erreur:  # noqa: BLE001 - échec isolé, traité ci-dessous
            self.erreurs.append((message.sujet, type(erreur).__name__))
            journal.warning("abonné en échec sur %s : %s", message.sujet, type(erreur).__name__)

    def _journaliser(self, message: MessageAgent) -> None:
        if self._chemin_journal is None:
            return
        try:
            with self._verrou_journal:
                self._chemin_journal.parent.mkdir(parents=True, exist_ok=True)
                with self._chemin_journal.open("a", encoding="utf-8") as fichier:
                    fichier.write(message.model_dump_json(fallback=str) + "\n")
        except (OSError, ValueError) as erreur:  # le journal ne doit jamais faire échouer une question
            journal.warning("journal indisponible : %s", type(erreur).__name__)
