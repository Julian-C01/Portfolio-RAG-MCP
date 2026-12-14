"""Jumeau multimodal (v1.14) : voix et image -> réponse sourcée ou action confirmée.

Chaîne : perception -> filtre securite.py -> recherche -> décision déterministe par liste blanche ->
proposition -> confirmation humaine -> action (ticket local).

- L'intention vient uniquement de la voix : un texte lu dans une image n'est jamais un ordre.
- Rien n'est écrit sans confirmer() : jeton HMAC-SHA256 à usage unique, lié à l'outil et aux
  arguments exacts, canal clavier ou clic (jamais la voix), audit écrit avant l'action.
- confirmer() exige en plus la capacité d'interface, remise une seule fois à l'interface humaine
  (remettre_capacite_interface) : détenir le jeton d'une proposition ne suffit pas à l'exécuter.
- Le journal d'audit ne contient ni transcription, ni arguments, ni jeton, ni capacité, ni texte d'image.
- Aucune dépendance audio ou vision à l'import. Les adaptateurs fournis sont factices ou locaux ;
  aucun micro, caméra ni OCR n'est branché. Seule la synthèse ElevenLabs (cloud, sur consentement)
  s'appuie sur les briques optionnelles de requirements-multimodal.txt.
- Budget de 500 ms : la recherche du jumeau se fait sans reranker (environ 1,2 s sur CPU avec lui).
  Ses réponses sont donc moins précises que celles de l'API et du serveur MCP.

Usage : python jumeau_multimodal.py [--image "texte lu dans l'image"]
        (la phrase « prononcée » et la confirmation se tapent au clavier)"""
import argparse
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import securite

TTL_MIN_S = 60
TTL_MAX_S = 120
BUDGET_DECISION_MS = 500
CANAUX_CONFIRMATION = ("clavier", "clic")
DELAI_ECOUTE_S = 5.0
DELAI_OBSERVATION_S = 2.0

RACINE = Path(__file__).resolve().parent
DOSSIER_TICKETS = RACINE / "logs" / "tickets"
JOURNAL_AUDIT = RACINE / "logs" / "audit_jumeau.jsonl"

# Seuls outils qu'une demande peut déclencher, avec le type exact de leurs arguments.
LISTE_BLANCHE = {"creer_ticket": {"titre": str, "description": str}, "lister_documents": {}}

_QUESTION_MAX = 2_000  # même borne que contrats.QUESTION_MAX (non importé : module lourd)
_EXTRAIT_MAX = 300
_RE_TICKET = re.compile(r"\s*(?:cr[ée]er?|ouvre)\s+un\s+ticket\s*:(.*)", re.IGNORECASE | re.DOTALL)
_RE_LISTE = re.compile(r"\s*liste\s+les\s+documents\s*[.!?]*\s*", re.IGNORECASE)


# --------------------------------------------------------------------------- types

@dataclass
class Transcription:
    texte: str
    confiance: float = 1.0


@dataclass
class Observation:
    texte: str = ""  # texte lu dans l'image
    confiance: float = 1.0


@dataclass
class Proposition:
    outil: str
    arguments: dict
    jeton_confirmation: str = field(repr=False)
    expire_dans_s: float


@dataclass
class Resultat:
    statut: str  # lecture, proposition, executee, bloque, abstention, hors_budget, erreur
    message: str = ""
    proposition: Proposition | None = None
    sources: list[str] = field(default_factory=list)
    latence_decision_ms: float = 0.0
    donnees: dict | None = None


class Audio(Protocol):
    def ecouter(self, delai_s: float) -> Transcription | None: ...


class Vision(Protocol):
    def observer(self, delai_s: float) -> Observation | None: ...


class SyntheseVocale(Protocol):
    def dire(self, texte: str) -> None: ...

    def interrompre(self) -> None: ...


class ExecuteurMCP(Protocol):
    def outils(self) -> list[str]: ...

    def appeler(self, nom: str, arguments: dict) -> dict: ...


class ConsentementRequis(Exception):
    """Un adaptateur cloud est demandé sans consentement explicite."""


class ConfirmationRefusee(Exception):
    """motif : canal, capacite, inconnu, expire, arguments, audit ou outil."""

    def __init__(self, motif):
        super().__init__(f"confirmation refusée ({motif})")
        self.motif = motif


# --------------------------------------------------------------------------- adaptateurs locaux

class AudioFactice:
    """Un texte par appel à ecouter(), puis None."""

    def __init__(self, *textes):
        self._textes = list(textes)

    def ecouter(self, delai_s):
        return Transcription(self._textes.pop(0)) if self._textes else None


class VisionFactice:
    """Un texte par appel à observer(), puis None."""

    def __init__(self, *textes):
        self._textes = list(textes)

    def observer(self, delai_s):
        return Observation(self._textes.pop(0)) if self._textes else None


class SyntheseVocaleMemoire:
    def __init__(self):
        self.dits = []

    def dire(self, texte):
        self.dits.append(texte)

    def interrompre(self):
        pass


class ExecuteurLocal:
    """Tickets en fichiers JSON locaux ; liste des documents indexés en lecture seule."""

    def __init__(self, dossier_tickets: Path | None = None):
        self.dossier = Path(dossier_tickets) if dossier_tickets else DOSSIER_TICKETS

    def outils(self):
        return list(LISTE_BLANCHE)

    def appeler(self, nom, arguments):
        if nom == "creer_ticket":
            return self._creer_ticket(**arguments)
        if nom == "lister_documents":
            return self._lister_documents()
        raise ValueError("outil inconnu")

    def _creer_ticket(self, titre, description):
        identifiant = uuid.uuid4().hex[:12]
        self.dossier.mkdir(parents=True, exist_ok=True)
        fichier = self.dossier / f"ticket-{identifiant}.json"
        ticket = {"id": identifiant, "titre": titre, "description": description,
                  "cree_le": datetime.now(UTC).isoformat(timespec="seconds")}
        with fichier.open("x", encoding="utf-8") as f:
            json.dump(ticket, f, ensure_ascii=False, indent=2)
        return {"id": identifiant, "fichier": str(fichier)}

    def _lister_documents(self):
        from recherche_hybride import ouvrir_collection
        metas = ouvrir_collection().get(include=["metadatas"])["metadatas"]
        noms = Counter(_filtrer(str(m["source"])) for m in metas)  # un nom de fichier est aussi du contenu
        return {"documents": dict(sorted(noms.items()))}


class SyntheseVocaleElevenLabs:
    """Synthèse ElevenLabs : le texte (masqué) quitte la machine, d'où le consentement exigé."""

    cloud = True

    def __init__(self, consentement_cloud: bool = False, voix_id: str | None = None):
        if consentement_cloud is not True:
            raise ConsentementRequis("ElevenLabs est un service cloud : consentement_cloud=True requis")
        self.voix_id = voix_id or os.environ.get("ELEVENLABS_VOICE_ID", "JBFqnCBsd6RMkjVDRZzb")
        self._client = None

    def dire(self, texte):
        import numpy
        import sounddevice
        if self._client is None:
            from elevenlabs.client import ElevenLabs
            cle = os.environ.get("ELEVENLABS_API_KEY")
            if not cle:
                raise RuntimeError("ELEVENLABS_API_KEY absente")
            self._client = ElevenLabs(api_key=cle)
        son = b"".join(self._client.text_to_speech.convert(
            voice_id=self.voix_id, model_id="eleven_multilingual_v2", text=_masquer(texte),
            output_format="pcm_16000"))
        sounddevice.play(numpy.frombuffer(son, dtype="int16"), 16_000)  # non bloquant : interruptible

    def interrompre(self):
        if self._client is not None:
            import sounddevice
            sounddevice.stop()


# --------------------------------------------------------------------------- outils internes

def _masquer(texte):
    return securite.masquer_pii(securite.masquer_secrets(texte)[0])[0]


def _filtrer(texte):
    """Contenu venu de l'index, avant citation ou lecture à voix haute : masqué, ordres retirés."""
    return securite.neutraliser(_masquer(texte))


def _canonique(valeur):
    return json.dumps(valeur, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _empreinte(arguments):
    try:
        return hashlib.sha256(_canonique(arguments)).hexdigest()
    except (TypeError, ValueError, RecursionError):
        return None


def _recherche_par_defaut(question, *, utiliser_cache):
    import contrats
    return contrats.repondre({"question": question, "masquer_pii": True, "strategie": "direct"},
                             origine="jumeau", utiliser_cache=utiliser_cache, utiliser_reranker=False)


# --------------------------------------------------------------------------- jumeau

class Jumeau:
    def __init__(self, audio: Audio, vision: Vision | None, voix: SyntheseVocale | None, executeur: ExecuteurMCP,
                 recherche=None, horloge=time.perf_counter, journal: Path | None = None,
                 consentement_cloud: bool = False, ttl_s: float = 90):
        if consentement_cloud is not True:
            for adaptateur in (audio, vision, voix, executeur, recherche):
                if getattr(adaptateur, "cloud", False):
                    raise ConsentementRequis(f"{type(adaptateur).__name__} est un service cloud : "
                                             "consentement_cloud=True requis")
        if not TTL_MIN_S <= ttl_s <= TTL_MAX_S:
            raise ValueError(f"ttl_s doit être compris entre {TTL_MIN_S} et {TTL_MAX_S}")
        self.audio, self.vision, self.voix, self.executeur = audio, vision, voix, executeur
        self.recherche = recherche or _recherche_par_defaut
        self.horloge = horloge
        self.journal = Path(journal) if journal else JOURNAL_AUDIT
        self.ttl_s = ttl_s
        self._cle = secrets.token_bytes(32)
        self._attente = {}  # jeton -> (outil, arguments figés, échéance)
        self._verrou = threading.Lock()
        self._capacite = secrets.token_hex(32)
        self._capacite_remise = False

    def prechauffer(self):
        """Recherche à blanc (chargement des modèles) ; False si elle échoue."""
        try:
            self.recherche("préchauffage", utiliser_cache=False)
        except Exception:  # noqa: BLE001
            return False
        return True

    def remettre_capacite_interface(self) -> str:
        """Secret à présenter à confirmer(). Une seule remise, à l'interface humaine, avant toute demande."""
        with self._verrou:
            if self._capacite_remise:
                raise ConfirmationRefusee("capacite")
            self._capacite_remise = True
            return self._capacite

    # ----------------------------------------------------------------- perception -> proposition

    def traiter(self) -> Resultat:
        resultat = None
        try:
            if self.voix:
                self.voix.interrompre()  # une nouvelle demande coupe la réponse en cours
            entendu = self.audio.ecouter(DELAI_ECOUTE_S)
            vu = self.vision.observer(DELAI_OBSERVATION_S) if self.vision else None
            debut = self.horloge()
            resultat = self._decider(entendu.texte if entendu else "", vu.texte if vu else "", debut)
            if self.voix and resultat.message:
                self.voix.dire(_masquer(resultat.message))
        except Exception as erreur:  # noqa: BLE001 - aucune exception d'adaptateur ne remonte, aucun contenu dans le message
            if resultat and resultat.proposition:  # proposition jamais annoncée : jeton retiré
                with self._verrou:
                    self._attente.pop(resultat.proposition.jeton_confirmation, None)
            resultat = Resultat("erreur", f"Erreur d'un composant ({type(erreur).__name__}).",
                                latence_decision_ms=resultat.latence_decision_ms if resultat else 0.0)
        proposition = resultat.proposition
        self._auditer("decision", proposition.outil if proposition else None, resultat.statut,
                      arguments=proposition.arguments if proposition else None,
                      latence_ms=resultat.latence_decision_ms)
        return resultat

    def _decider(self, voix_brute, image_brute, debut):
        def latence():
            return (self.horloge() - debut) * 1000

        def hors_budget(ms):
            return Resultat("hors_budget", "Décision trop lente : aucune action proposée.", latence_decision_ms=ms)

        def fin(statut, message, **champs):
            ms = latence()
            if ms > BUDGET_DECISION_MS:
                return hors_budget(ms)
            return Resultat(statut, message, latence_decision_ms=ms, **champs)

        def bloque():
            return Resultat("bloque", "Demande bloquée par le filtre de sécurité.", latence_decision_ms=latence())

        voix = securite.filtrer_multimodal(voix_brute, "voix")
        image = securite.filtrer_multimodal(image_brute, "image")
        if voix.bloque or image.bloque:
            return bloque()
        # Une injection répartie entre la voix et l'image ne se voit que sur l'ensemble.
        # Chaque entrée respecte déjà la borne : leur réunion ne doit pas être refusée pour sa taille.
        if voix_brute and image_brute and securite.filtrer_multimodal(
                f"{voix_brute}\n{image_brute}", "image", taille_max=2 * securite.TAILLE_MAX_MULTIMODAL + 1).bloque:
            return bloque()
        demande, lu = voix.texte.strip(), image.texte.strip()
        if not demande:
            return fin("abstention", "Je n'ai entendu aucune demande.")

        # Intention : d'après la voix seule.
        if _RE_LISTE.fullmatch(demande):
            return self._lire_liste(fin)
        ticket = _RE_TICKET.fullmatch(demande)
        titre = ticket.group(1).strip() if ticket else ""
        if ticket and not titre:
            return fin("abstention", "Précisez le titre du ticket.")

        question = "\n".join(t for t in (titre or demande, lu) if t)[:_QUESTION_MAX]
        reponse = self.recherche(question, utiliser_cache=not ticket)
        if reponse.bloque:
            return bloque()
        passages = [] if reponse.abstention else list(reponse.resultats)
        sources = list(dict.fromkeys(_filtrer(p.source) for p in passages))

        if not ticket:
            if not passages:
                return fin("abstention", _filtrer(reponse.message or "Aucune source fiable dans la documentation."))
            premier = passages[0]
            return fin("lecture", _filtrer(f"D'après {premier.source} : {premier.extrait}")[:_EXTRAIT_MAX],
                       sources=sources)

        if "creer_ticket" not in self.executeur.outils():
            return fin("bloque", "Outil indisponible : creer_ticket.")
        description = f"{titre}\n\nTexte lu dans l'image : {lu}" if lu else titre
        arguments = {"titre": titre, "description": description}
        ms = latence()
        if ms > BUDGET_DECISION_MS:
            return hors_budget(ms)
        return Resultat("proposition", "Ticket prêt. Vérifiez-le puis confirmez au clavier ou par clic.",
                        proposition=self._proposer("creer_ticket", arguments), sources=sources,
                        latence_decision_ms=ms)

    def _lire_liste(self, fin):
        if "lister_documents" not in self.executeur.outils():
            return fin("bloque", "Outil indisponible : lister_documents.")
        resultat = fin("lecture", "")
        if resultat.statut == "lecture":  # le temps de l'outil ne compte pas dans la décision
            resultat.donnees = self.executeur.appeler("lister_documents", {})
            noms = ", ".join(_filtrer(str(n)) for n in (resultat.donnees or {}).get("documents", ()))
            resultat.message = _masquer(f"Documents indexés : {noms}" if noms else "Liste des documents prête.")
        return resultat

    # ----------------------------------------------------------------- jeton

    def _signer(self, nonce, outil, arguments, echeance):
        charge = _canonique([nonce, outil, arguments, echeance])
        return f"{nonce}.{hmac.new(self._cle, charge, hashlib.sha256).hexdigest()}"

    def _proposer(self, outil, arguments):
        maintenant = self.horloge()
        echeance = maintenant + self.ttl_s
        jeton = self._signer(secrets.token_hex(16), outil, arguments, echeance)
        with self._verrou:
            # Purge tardive : un jeton tout juste expiré garde le motif « expire ».
            for ancien in [j for j, (_, _, e) in self._attente.items() if maintenant - e > TTL_MAX_S]:
                del self._attente[ancien]
            self._attente[jeton] = (outil, copy.deepcopy(arguments), echeance)
        return Proposition(outil, copy.deepcopy(arguments), jeton, self.ttl_s)

    # ----------------------------------------------------------------- confirmation -> action

    def confirmer(self, jeton_confirmation: str, outil: str, arguments: dict, canal: str, *,
                  capacite: str | None = None) -> Resultat:
        """Exécute la proposition confirmée ou lève ConfirmationRefusee. Aucun réessai."""
        canal_connu = canal if canal in CANAUX_CONFIRMATION else "autre"
        outil_connu = next((nom for nom in LISTE_BLANCHE if nom == outil), None)

        def refuser(motif):
            self._auditer("confirmation", outil_connu, f"refus_{motif}", arguments=arguments, canal=canal_connu)
            raise ConfirmationRefusee(motif)

        if canal not in CANAUX_CONFIRMATION:
            refuser("canal")  # jeton non consommé
        if not (self._capacite_remise and isinstance(capacite, str) and hmac.compare_digest(
                capacite.encode("utf-8", "surrogatepass"), self._capacite.encode("utf-8"))):
            refuser("capacite")  # jeton non consommé
        with self._verrou:
            attente = self._attente.pop(jeton_confirmation, None) if isinstance(jeton_confirmation, str) else None
        if attente is None:
            refuser("inconnu")
        _, figes, echeance = attente
        if self.horloge() > echeance:
            refuser("expire")
        try:
            attendu = self._signer(jeton_confirmation.partition(".")[0], outil, arguments, echeance)
        except (TypeError, ValueError, RecursionError):
            refuser("arguments")
        if not hmac.compare_digest(attendu.encode("utf-8"), jeton_confirmation.encode("utf-8")):
            refuser("arguments")
        try:
            permis = outil in LISTE_BLANCHE and outil in self.executeur.outils()
            permis = permis and {k: type(v) for k, v in figes.items()} == LISTE_BLANCHE[outil]
        except Exception:  # noqa: BLE001
            permis = False
        if not permis:
            refuser("outil")
        if not self._auditer("avant_action", outil, "confirmee", arguments=figes, canal=canal):
            raise ConfirmationRefusee("audit")

        debut = self.horloge()
        try:
            donnees = self.executeur.appeler(outil, copy.deepcopy(figes))
            resultat = Resultat("executee", "Action exécutée.", donnees=donnees)
        except Exception as erreur:  # noqa: BLE001
            resultat = Resultat("erreur", f"L'action a échoué ({type(erreur).__name__}). Aucun nouvel essai.")
        self._auditer("apres_action", outil, resultat.statut, arguments=figes, canal=canal,
                      latence_ms=(self.horloge() - debut) * 1000)
        if self.voix:
            try:
                self.voix.dire(resultat.message)
            except Exception:  # noqa: BLE001
                # L'action a eu lieu : annoncer une erreur pousserait à la relancer.
                self._auditer("annonce", outil, "erreur", canal=canal)
        return resultat

    # ----------------------------------------------------------------- audit

    def _auditer(self, etape, outil, statut, *, arguments=None, canal=None, latence_ms=None):
        """Une ligne JSONL sans contenu brut ; False si elle n'a pas pu être écrite."""
        ligne = {"horodatage": datetime.now(UTC).isoformat(timespec="milliseconds"), "etape": etape,
                 "outil": outil, "empreinte_arguments": None if arguments is None else _empreinte(arguments),
                 "statut": statut, "canal": canal,
                 "latence_ms": None if latence_ms is None else round(latence_ms, 2)}
        try:
            with self._verrou:
                self.journal.parent.mkdir(parents=True, exist_ok=True)
                with self.journal.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
        except (OSError, ValueError) as erreur:
            print(f"Audit non écrit ({type(erreur).__name__})", file=sys.stderr, flush=True)
            return False
        return True


# --------------------------------------------------------------------------- point d'entrée

def main():
    analyseur = argparse.ArgumentParser(description="Jumeau multimodal : démonstration au clavier.")
    analyseur.add_argument("--image", default="", help="texte supposé lu dans l'image (aucune caméra branchée)")
    options = analyseur.parse_args()
    if not sys.stdin.isatty():
        print("Terminal interactif requis : la confirmation se tape au clavier.")
        return 1
    phrase = input("Demande (tapée à la place de la voix) : ")
    jumeau = Jumeau(AudioFactice(phrase), VisionFactice(options.image), None, ExecuteurLocal())
    capacite = jumeau.remettre_capacite_interface()  # ce terminal est l'interface humaine
    if not phrase.strip().lower().startswith("liste"):
        print("Préchauffage de la recherche...")
        jumeau.prechauffer()
    resultat = jumeau.traiter()
    print(f"[{resultat.statut}] {resultat.message} (décision : {resultat.latence_decision_ms:.0f} ms)")
    if resultat.sources:
        print("Sources : " + ", ".join(resultat.sources))
    proposition = resultat.proposition
    if proposition is None:
        return 1 if resultat.statut == "erreur" else 0
    print(f"Outil : {proposition.outil}")
    print("Arguments : " + json.dumps(proposition.arguments, ensure_ascii=False, indent=2))
    if input(f"Tapez « oui » pour confirmer (sous {proposition.expire_dans_s:.0f} s) : ").strip().lower() != "oui":
        print("Abandon : rien n'a été exécuté.")
        return 0
    try:
        final = jumeau.confirmer(proposition.jeton_confirmation, proposition.outil, proposition.arguments, "clavier",
                                 capacite=capacite)
    except ConfirmationRefusee as refus:
        print(f"Refus : {refus.motif}. Rien n'a été exécuté.")
        return 1
    print(f"[{final.statut}] {final.message}")
    if final.donnees:
        print(json.dumps(final.donnees, ensure_ascii=False))
    return 0 if final.statut == "executee" else 1


if __name__ == "__main__":
    sys.exit(main())
