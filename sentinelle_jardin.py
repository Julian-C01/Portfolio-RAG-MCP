"""Le Garde du Jardin : ronde quotidienne santé et sécurité. Déterministe, locale, 0 token.

Lecture seule : rien n'est corrigé ni écrit. Fail-safe : une inspection impossible devient un
avertissement, jamais un « sain » silencieux. Le rapport ne reprend aucun contenu des journaux.
"""
import json
import logging
import os
import shutil
import stat
import subprocess  # nosec B404
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

import securite
from mycelium import ReseauMycelium

Categorie = Literal["integrite", "securite", "performance", "stockage"]
Severite = Literal["info", "avertissement", "critique"]
Statut = Literal["sain", "vigilance", "alerte"]

RACINE = Path(__file__).resolve().parent
MODULES_CRITIQUES = ("securite", "contrats", "bus_agents", "mycelium", "ruche_hybride")
SENSIBLES = (".env", ".env.*", "*.key", "*.pem", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*")
MODELES_PUBLICS = ("*.example",)
SUSPECTS = ("*.pkl", "*.pickle", "*.exe", "*.dll", "*.scr")

FENETRE_JOURNAUX = timedelta(hours=24)
LECTURE_MAX = 16 * 1024 * 1024  # au-dessus de la rotation des traces (10 Mio par défaut)
INJECTIONS_AVERTISSEMENT, INJECTIONS_CRITIQUE = 5, 20
ABSTENTION_MAX, REQUETES_MIN = 0.40, 10
MIO = 1024 * 1024
STOCKAGE_AVERTISSEMENT, STOCKAGE_CRITIQUE = 100 * MIO, 500 * MIO
PENALITES = {"critique": 40, "avertissement": 10, "info": 0}
journal = logging.getLogger(__name__)


class AlerteSentinelle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    categorie: Categorie
    severite: Severite
    message: str
    remediation: str

    @field_validator("message", "remediation")
    @classmethod
    def _masquer(cls, texte: str) -> str:
        """Dernier filet : un nom de fichier peut lui-même porter un secret ou une donnée personnelle."""
        return securite.masquer_pii(securite.masquer_secrets(texte)[0])[0]


class RapportSentinelle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    statut_global: Statut
    score_global: int = Field(ge=0, le=100)
    alertes: list[AlerteSentinelle]
    metriques_resume: dict
    horodatage_utc: datetime


def _alerte(categorie: Categorie, severite: Severite, message: str, remediation: str) -> AlerteSentinelle:
    return AlerteSentinelle(categorie=categorie, severite=severite, message=message, remediation=remediation)


def _correspond(chemin: str, motifs) -> bool:
    nom = chemin.rsplit("/", 1)[-1].lower()
    return any(fnmatch(nom, motif) for motif in motifs)


def _evenements(fichier: Path, limite: datetime):
    """Événements JSON récents de la fin du fichier ; les lignes illisibles sont ignorées."""
    with fichier.open("rb") as flux:
        taille = flux.seek(0, os.SEEK_END)
        flux.seek(max(taille - LECTURE_MAX, 0))
        lignes = flux.read(LECTURE_MAX).splitlines()
    for ligne in lignes[1 if taille > LECTURE_MAX else 0:]:  # première ligne coupée
        try:
            evenement = json.loads(ligne)
            instant = evenement.get("horodatage")
            if instant and datetime.fromisoformat(instant) < limite:
                continue
        except (ValueError, TypeError, AttributeError):
            continue
        yield evenement


class GardeDuJardin:
    def __init__(self, reseau: ReseauMycelium | None = None, dossier_logs: Path | None = None,
                 racine: Path = RACINE):
        """reseau : None = état persisté du Mycélium. dossier_logs : None = journaux et caches du projet."""
        self.reseau = reseau
        self.dossier_logs = Path(dossier_logs) if dossier_logs is not None else None
        self.racine = Path(racine)

    # --- Intégrité -----------------------------------------------------------------------------

    def inspecter_integrite(self) -> tuple[list[AlerteSentinelle], dict]:
        alertes, presents = [], 0
        for module in MODULES_CRITIQUES:
            chemin = self.racine / f"{module}.py"
            if not chemin.is_file() or not chemin.stat().st_size:
                alertes.append(_alerte("integrite", "critique", f"Module critique absent ou vide : {module}.py",
                                       "Restaurer le fichier depuis Git."))
                continue
            presents += 1
            if os.name == "posix" and chemin.stat().st_mode & stat.S_IWOTH:
                alertes.append(_alerte("integrite", "critique", f"Module modifiable par tous : {module}.py",
                                       "Retirer le droit d'écriture aux autres (chmod o-w)."))
        env = self.racine / ".env"
        if os.name == "posix" and env.is_file() and env.stat().st_mode & (stat.S_IRGRP | stat.S_IROTH):
            alertes.append(_alerte("securite", "avertissement", ".env lisible par d'autres comptes",
                                   "Restreindre les droits (chmod 600 .env)."))
        alertes += self._inspecter_git()
        return alertes, {"modules_presents": presents, "modules_attendus": len(MODULES_CRITIQUES)}

    def _inspecter_git(self) -> list[AlerteSentinelle]:
        """Fichiers sensibles suivis, ou non suivis et non ignorés. Sans dépôt (image Docker) : rien."""
        if not (self.racine / ".git").exists():
            return []
        git = shutil.which("git")
        try:
            # Seul « git ls-files » est lancé, sans shell ni entrée externe.
            sortie = subprocess.run(  # nosec B603
                [git or "git", "-c", "core.fsmonitor=false", "-C", str(self.racine),
                 "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard"],
                capture_output=True, timeout=5, check=True).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return [_alerte("integrite", "avertissement", "Suivi Git non vérifiable",
                            "Vérifier que git est installé et que le dépôt est lisible.")]
        alertes = []
        for entree in filter(None, sortie.split("\0")):
            etat, chemin = entree[0], entree[2:]
            if _correspond(chemin, SENSIBLES) and not _correspond(chemin, MODELES_PUBLICS):
                if etat == "?":
                    alertes.append(_alerte("securite", "avertissement", f"Fichier sensible non ignoré : {chemin}",
                                           "L'ajouter à .gitignore avant tout commit."))
                else:
                    alertes.append(_alerte("securite", "critique", f"Fichier sensible suivi par Git : {chemin}",
                                           "git rm --cached, puis révoquer les secrets qu'il contient."))
            elif _correspond(chemin, SUSPECTS):
                alertes.append(_alerte("integrite", "avertissement", f"Artefact exécutable ou sérialisé : {chemin}",
                                       "Vérifier sa provenance, puis le retirer du dépôt."))
        return alertes

    # --- Santé ---------------------------------------------------------------------------------

    def inspecter_sante_mycelium(self, reseau: ReseauMycelium | None = None) -> tuple[list[AlerteSentinelle], dict]:
        reseau = reseau or self.reseau or ReseauMycelium()
        priorites = reseau.calculer_nourrissage_selectif().priorites
        alertes = [_alerte("securite" if d.organe == "securite" else "performance",
                           "critique" if d.sante == "carence" else "avertissement",
                           f"Organe {d.organe} en {d.sante} (score {d.score_sante:.2f})",
                           d.recommandation_action) for d in priorites]
        return alertes, {"organes_en_carence": sum(d.sante == "carence" for d in priorites),
                         "organes_en_vigilance": sum(d.sante == "vigilance" for d in priorites)}

    # --- Journaux ------------------------------------------------------------------------------

    def _fichiers_journaux(self) -> list[Path]:
        if self.dossier_logs is not None:
            dossiers = [(self.dossier_logs, "*")]
        else:
            traces = Path(os.environ.get("TRACES_FICHIER", self.racine / "logs" / "traces_rag.jsonl"))
            index = Path(os.environ.get("CHROMA_DIR", self.racine / "chroma_db"))
            dossiers = [(traces.parent, "*"), (index, "cache_semantique.sqlite*")]
        return [f for dossier, motif in dossiers if dossier.is_dir() for f in dossier.glob(motif)
                if f.is_file() and any(s in f.name for s in (".jsonl", ".log", ".sqlite"))]

    def inspecter_journaux_soc(self, dossier_logs: Path | None = None) -> tuple[list[AlerteSentinelle], dict]:
        """Événements des dernières 24 h (seuls des compteurs en sortent) et volume sur disque."""
        garde = self if dossier_logs is None else GardeDuJardin(self.reseau, dossier_logs, self.racine)
        limite = datetime.now(UTC) - FENETRE_JOURNAUX
        injections = requetes = abstentions = octets = illisibles = partiels = 0
        for fichier in garde._fichiers_journaux():
            try:
                infos = fichier.stat()
                octets += infos.st_size
                # Journaux tournés compris ; un fichier non modifié depuis la fenêtre est sauté.
                if ".jsonl" not in fichier.name or infos.st_mtime < limite.timestamp():
                    continue
                partiels += infos.st_size > LECTURE_MAX
                for e in _evenements(fichier, limite):
                    if e.get("type") == "securite":
                        injections += bool(e.get("alertes"))
                    elif e.get("type") in ("requete", "agent") and not e.get("erreur"):
                        requetes += 1
                        abstentions += bool(e.get("abstention"))
            except OSError:
                illisibles += 1
        alertes = []
        if injections >= INJECTIONS_AVERTISSEMENT:
            alertes.append(_alerte("securite", "critique" if injections >= INJECTIONS_CRITIQUE else "avertissement",
                                   f"Pic d'alertes sécurité : {injections} requêtes signalées en 24 h",
                                   "Examiner les traces de type « securite » et l'origine des requêtes."))
        taux = abstentions / requetes if requetes else 0.0
        if requetes >= REQUETES_MIN and taux > ABSTENTION_MAX:
            alertes.append(_alerte("performance", "avertissement",
                                   f"Taux d'abstention anormal : {taux:.0%} sur {requetes} requêtes en 24 h",
                                   "Vérifier l'index (python indexeur.py) et la couverture documentaire."))
        if octets >= STOCKAGE_AVERTISSEMENT:
            alertes.append(_alerte("stockage", "critique" if octets >= STOCKAGE_CRITIQUE else "avertissement",
                                   f"Journaux et caches volumineux : {octets / MIO:.0f} Mio",
                                   "Archiver les journaux, réduire TRACES_ARCHIVES ou CACHE_TAILLE_MAX."))
        if partiels:
            alertes.append(_alerte("stockage", "avertissement", f"Journaux analysés en partie : {partiels}",
                                   "Activer la rotation des journaux (TRACES_TAILLE_MAX_MO)."))
        if illisibles:
            alertes.append(_alerte("stockage", "avertissement", f"Journaux illisibles : {illisibles}",
                                   "Vérifier les droits d'accès du dossier de journaux."))
        return alertes, {"alertes_injection_24h": injections, "requetes_24h": requetes,
                         "taux_abstention_24h": round(taux, 3), "journaux_mio": round(octets / MIO, 2)}

    # --- Ronde ---------------------------------------------------------------------------------

    def executer_ronde(self) -> RapportSentinelle:
        inspections = {"integrite": self.inspecter_integrite, "mycelium": self.inspecter_sante_mycelium,
                       "journaux": self.inspecter_journaux_soc}
        alertes, metriques = [], {}
        with ThreadPoolExecutor(max_workers=3) as bassin:
            futurs = {nom: bassin.submit(f) for nom, f in inspections.items()}
            for nom, futur in futurs.items():
                try:
                    trouvees, mesures = futur.result()
                    alertes += trouvees
                    metriques.update(mesures)
                except Exception as erreur:  # noqa: BLE001 - une inspection en panne ne tait pas les autres
                    journal.warning("inspection %s impossible : %s", nom, type(erreur).__name__)
                    alertes.append(_alerte("integrite", "avertissement",
                                           f"Inspection {nom} impossible ({type(erreur).__name__})",
                                           "Relancer la ronde et consulter la sortie d'erreur."))
        alertes.sort(key=lambda a: -PENALITES[a.severite])
        severites = {a.severite for a in alertes}
        statut = "alerte" if "critique" in severites else "vigilance" if "avertissement" in severites else "sain"
        return RapportSentinelle(
            statut_global=statut, score_global=max(0, 100 - sum(PENALITES[a.severite] for a in alertes)),
            alertes=alertes, metriques_resume=metriques, horodatage_utc=datetime.now(UTC))
