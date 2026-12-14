"""Bus Mycélium : télémétrie de l'essaim et nourrissage sélectif. 100 % local, 0 token.

Le plan de nourrissage est un avis : ce module ne modifie aucun seuil ni réglage de production.
Un seul processus écrivain est supposé par fichier d'état (sinon, la dernière écriture gagne).
"""
import atexit
import json
import logging
import math
import os
import tempfile
import threading
import weakref
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator

import securite

Organe = Literal["recherche", "verification", "synthese", "finops", "securite"]
Sante = Literal["sain", "vigilance", "carence"]

ORGANES: tuple[str, ...] = get_args(Organe)
FENETRE = 500
ALPHA_EMA = 0.2
MIN_MESURES = 5
RECENTES, REFERENCE_MIN, Z_DERIVE = 10, 20, 3.0
METRIQUES_MAX = 16
CONTEXTE_MAX = 8

# (organe, métrique) -> (vigilance, carence) sur la moyenne glissante ; au-dessus, c'est mauvais.
SEUILS = {
    ("recherche", "erreur"): (0.05, 0.20),
    ("recherche", "abstention"): (0.30, 0.60),
    ("recherche", "duree_ms"): (1500.0, 5000.0),
    ("verification", "erreur"): (0.05, 0.20),
    ("verification", "duree_ms"): (200.0, 1000.0),
    ("synthese", "erreur"): (0.05, 0.20),
    ("synthese", "duree_ms"): (100.0, 500.0),
    ("securite", "alerte"): (0.10, 0.30),
    ("securite", "bloque"): (0.10, 0.30),
}
# Métriques dont c'est la baisse, et non la hausse, qui signale une dérive.
BAISSE_MAUVAISE = {("finops", "tokens_economises")}

ACTIONS = {
    "recherche": "Vérifier l'index, la couverture documentaire et la latence de la recherche.",
    "verification": "Examiner les erreurs et la latence du filtrage des passages.",
    "synthese": "Examiner les erreurs et la latence de l'assemblage des réponses.",
    "finops": "Contrôler la compression des passages : l'économie de tokens recule.",
    "securite": "Relire les alertes et les requêtes bloquées, puis rejouer la suite adversariale.",
}

journal = logging.getLogger(__name__)


class SporeTelemetrie(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    organe: Organe
    metrique: str = Field(pattern=r"^[a-z0-9_]{1,48}$")
    valeur: float = Field(allow_inf_nan=False, ge=-1e12, le=1e12)
    unite: str = Field("", max_length=16)
    horodatage_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    contexte: dict = Field(default_factory=dict)

    @field_validator("contexte")
    @classmethod
    def _assainir(cls, contexte: dict) -> dict:
        """Scalaires seulement, textes masqués puis tronqués : rien de sensible n'est conservé."""
        propre = {}
        for cle, valeur in list(contexte.items())[:CONTEXTE_MAX]:
            if isinstance(valeur, str):
                valeur = securite.masquer_pii(securite.masquer_secrets(valeur)[0])[0][:120]
            elif not isinstance(valeur, (bool, int, float, type(None))):
                continue
            propre[str(cle)[:48]] = valeur
        return propre


class DiagnosticOrgane(BaseModel):
    organe: Organe
    sante: Sante
    score_sante: float = Field(ge=0.0, le=1.0)
    recommandation_action: str


class PlanNourrissage(BaseModel):
    priorites: list[DiagnosticOrgane]
    budget_alloue: dict[str, float]


def chemin_par_defaut() -> Path:
    base = os.environ.get("CHROMA_DIR", Path(__file__).resolve().parent / "chroma_db")
    return Path(base).resolve() / "mycelium_etat.json"


_reseaux: "weakref.WeakSet[ReseauMycelium]" = weakref.WeakSet()


@atexit.register
def _persister_tous() -> None:
    for reseau in list(_reseaux):
        reseau.persister()


def _derive(valeurs: list[float], baisse: bool) -> bool:
    """z-score de la moyenne récente face à la référence qui la précède, dans le mauvais sens."""
    reference, recentes = valeurs[:-RECENTES], valeurs[-RECENTES:]
    if len(reference) < REFERENCE_MIN:
        return False
    moyenne = math.fsum(reference) / len(reference)
    ecart_type = math.sqrt(math.fsum((v - moyenne) ** 2 for v in reference) / len(reference))
    # Plancher : sur une référence constante (0 erreur), un incident isolé n'est pas une dérive.
    ecart_type = max(ecart_type, 0.1 * abs(moyenne), 0.25)
    z = (math.fsum(recentes) / len(recentes) - moyenne) / (ecart_type / math.sqrt(len(recentes)))
    return (-z if baisse else z) > Z_DERIVE


def _score(valeur: float, vigilance: float, carence: float) -> float:
    """[0,8 ; 1] sain, ]0,5 ; 0,8] vigilance, [0 ; 0,5] carence."""
    if valeur < vigilance:
        return 1.0 - 0.2 * max(valeur, 0.0) / vigilance * 0.99
    if valeur < carence:
        return 0.8 - 0.3 * (valeur - vigilance) / (carence - vigilance) * 0.99
    return max(0.0, 0.5 * (1.0 - (valeur - carence) / carence))


class ReseauMycelium:
    def __init__(self, chemin: str | Path | Literal[False] | None = None, intervalle_ecriture_s: float = 1.0):
        """chemin : None = CHROMA_DIR/mycelium_etat.json, False = mémoire seule.
        intervalle_ecriture_s : écritures regroupées en arrière-plan (0 = à chaque spore)."""
        self.chemin = None if chemin is False else Path(chemin or chemin_par_defaut())
        self.intervalle = intervalle_ecriture_s
        self.erreurs_telemetrie = 0
        self._verrou = threading.RLock()
        self._verrou_ecriture = threading.Lock()
        self._spores: dict[str, deque] = {o: deque(maxlen=FENETRE) for o in ORGANES}
        self._ema: dict[str, dict[str, float]] = {o: {} for o in ORGANES}
        self._derives: dict[str, set[str]] = {o: set() for o in ORGANES}
        self._a_ecrire = False
        self._minuteur: threading.Timer | None = None
        self._charger()
        _reseaux.add(self)

    def emettre_spore(self, spore: SporeTelemetrie) -> bool:
        """Enregistre la mesure. True si la métrique dérive."""
        derive = self._enregistrer(spore)
        if self.chemin is not None:
            self._planifier_ecriture()
        return derive

    def _enregistrer(self, spore: SporeTelemetrie) -> bool:
        organe, metrique = spore.organe, spore.metrique
        with self._verrou:
            ema = self._ema[organe]
            if metrique not in ema and len(ema) >= METRIQUES_MAX:
                raise ValueError(f"trop de métriques pour l'organe {organe}")
            ema[metrique] = ALPHA_EMA * spore.valeur + (1 - ALPHA_EMA) * ema.get(metrique, spore.valeur)
            self._spores[organe].append(spore)
            derive = _derive([s.valeur for s in self._spores[organe] if s.metrique == metrique],
                             (organe, metrique) in BAISSE_MAUVAISE)
            (self._derives[organe].add if derive else self._derives[organe].discard)(metrique)
            self._a_ecrire = True
        return derive

    def spores(self, organe: str) -> list[SporeTelemetrie]:
        with self._verrou:
            return list(self._spores[organe])

    def moyenne(self, organe: str, metrique: str) -> float | None:
        with self._verrou:
            return self._ema[organe].get(metrique)

    def connecter_bus(self, bus) -> None:
        """Capteur passif : il ne publie rien et aucune de ses erreurs ne remonte au bus."""
        bus.abonner("reponse.prete", self._capter_reponse)
        bus.abonner("securite.alerte", self._capter_alerte)

    def _capter(self, organe: str, metrique: str, valeur, unite: str, correlation: str) -> None:
        try:
            self.emettre_spore(SporeTelemetrie(organe=organe, metrique=metrique, valeur=valeur, unite=unite,
                                               contexte={"id_correlation": correlation}))
        except Exception as erreur:  # noqa: BLE001 - la télémétrie ne bloque jamais le bus
            self.erreurs_telemetrie += 1
            journal.warning("spore perdue : %s", type(erreur).__name__)

    def _capter_reponse(self, message) -> None:
        try:
            charge, correlation = message.charge, message.id_correlation
            reponse = charge.get("reponse") or {}
            erreur_attribuee = False
            for etape in charge.get("trace", []):
                organe = etape.get("agent")
                self._capter(organe, "duree_ms", etape.get("duree_ms"), "ms", correlation)
                # L'erreur se propage d'agent en agent : seul le premier en cause est compté.
                if not erreur_attribuee:
                    erreur_attribuee = bool(etape.get("erreur"))
                    self._capter(organe, "erreur", float(erreur_attribuee), "ratio", correlation)
            bloque = bool(reponse.get("bloque"))
            if not bloque and not charge.get("erreur"):
                self._capter("recherche", "abstention", float(bool(reponse.get("abstention"))), "ratio", correlation)
                if reponse.get("resultats"):
                    self._capter("finops", "tokens_economises", charge.get("tokens_economises", 0), "tokens",
                                 correlation)
            self._capter("securite", "bloque", float(bloque), "ratio", correlation)
            self._capter("securite", "alerte", float(bool(reponse.get("alertes"))), "ratio", correlation)
        except Exception as erreur:  # noqa: BLE001 - message inattendu, même règle
            self.erreurs_telemetrie += 1
            journal.warning("réponse non mesurée : %s", type(erreur).__name__)

    def _capter_alerte(self, message) -> None:
        self._capter("securite", "alerte", 1.0, "ratio", message.id_correlation)

    def diagnostiquer(self) -> list[DiagnosticOrgane]:
        """Un diagnostic par organe, à partir des moyennes glissantes et des dérives."""
        with self._verrou:
            return [self._diagnostiquer(organe) for organe in ORGANES]

    def _diagnostiquer(self, organe: str) -> DiagnosticOrgane:
        comptes: dict[str, int] = {}
        for spore in self._spores[organe]:
            comptes[spore.metrique] = comptes.get(spore.metrique, 0) + 1
        score, causes = 1.0, []
        for metrique, nombre in sorted(comptes.items()):
            if nombre < MIN_MESURES:
                continue
            note = 1.0
            if (organe, metrique) in SEUILS:
                note = _score(self._ema[organe][metrique], *SEUILS[(organe, metrique)])
            derive = metrique in self._derives[organe]
            if derive:
                note = min(note, 0.7)
            if note <= 0.8:
                causes.append(f"{metrique}{' (dérive)' if derive else ''}")
            score = min(score, note)
        sante = "carence" if score <= 0.5 else "vigilance" if score <= 0.8 else "sain"
        if causes:
            action = f"{ACTIONS[organe]} Signaux : {', '.join(causes)}."
        elif any(n >= MIN_MESURES for n in comptes.values()):
            action = "Aucune action."
        else:
            action = "Mesures insuffisantes pour juger."
        return DiagnosticOrgane(organe=organe, sante=sante, score_sante=round(score, 4),
                                recommandation_action=action)

    def calculer_nourrissage_selectif(self) -> PlanNourrissage:
        """Budget d'attention (somme 1,0) réparti sur les organes faibles ; égal si tous sont sains."""
        return self.planifier(self.diagnostiquer())

    @staticmethod
    def planifier(diagnostics: list[DiagnosticOrgane]) -> PlanNourrissage:
        faibles = sorted((d for d in diagnostics if d.sante != "sain"),
                         key=lambda d: (d.sante != "carence", d.score_sante))
        if not faibles:
            return PlanNourrissage(priorites=[], budget_alloue={o: 1 / len(ORGANES) for o in ORGANES})
        total = math.fsum(1 - d.score_sante for d in faibles)
        budget = {d.organe: 0.0 for d in diagnostics if d.sante == "sain"}
        budget.update({d.organe: round((1 - d.score_sante) / total, 4) for d in faibles[1:]})
        budget[faibles[0].organe] = 1.0 - sum(budget.values())  # le plus faible absorbe l'arrondi
        return PlanNourrissage(priorites=faibles, budget_alloue=budget)

    def persister(self) -> bool:
        """Écriture atomique (fichier temporaire puis renommage). False si le disque refuse."""
        if self.chemin is None:
            return False
        with self._verrou_ecriture:
            with self._verrou:
                if self._minuteur is not None:
                    self._minuteur.cancel()
                    self._minuteur = None
                if not self._a_ecrire:
                    return True
                self._a_ecrire = False
                spores = [s for file in self._spores.values() for s in file]
                ema = {o: dict(v) for o, v in self._ema.items()}
                derives = {o: sorted(v) for o, v in self._derives.items()}
            temporaire = None
            try:
                etat = {"version": 1, "ema": ema, "derives": derives,
                        "spores": [s.model_dump(mode="json") for s in spores]}
                self.chemin.parent.mkdir(parents=True, exist_ok=True)
                descripteur, temporaire = tempfile.mkstemp(dir=self.chemin.parent, suffix=".tmp")
                with os.fdopen(descripteur, "w", encoding="utf-8") as fichier:
                    json.dump(etat, fichier, ensure_ascii=False)
                os.replace(temporaire, self.chemin)
                return True
            except (OSError, ValueError, TypeError) as erreur:
                self.erreurs_telemetrie += 1
                self._a_ecrire = True
                journal.warning("état mycélium non écrit : %s", type(erreur).__name__)
                if temporaire:
                    Path(temporaire).unlink(missing_ok=True)
                return False

    def _planifier_ecriture(self) -> None:
        if self.intervalle <= 0:
            self.persister()
            return
        with self._verrou:
            if self._minuteur is None:
                self._minuteur = threading.Timer(self.intervalle, self.persister)
                self._minuteur.daemon = True
                self._minuteur.start()

    def _charger(self) -> None:
        if self.chemin is None:
            return
        try:
            etat = json.loads(self.chemin.read_text(encoding="utf-8"))
            for brut in etat["spores"]:
                spore = SporeTelemetrie.model_validate(brut)
                self._spores[spore.organe].append(spore)
            for organe in ORGANES:
                self._ema[organe] = {m: float(v) for m, v in etat["ema"].get(organe, {}).items()}
                for spore in self._spores[organe]:
                    self._ema[organe].setdefault(spore.metrique, spore.valeur)
                self._derives[organe] = set(etat["derives"].get(organe, []))
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as erreur:
            journal.warning("état mycélium illisible, repart à vide : %s", type(erreur).__name__)
            for organe in ORGANES:
                self._spores[organe].clear()
                self._ema[organe] = {}
                self._derives[organe] = set()
