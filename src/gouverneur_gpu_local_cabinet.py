"""Gouverneur du GPU local d'un cabinet comptable : échéances fiscales, budget VRAM et verrou réseau (étape 129).

    gouverneur = GouverneurGpuLocal(budget_vram_go=12)
    gouverneur.soumettre("ca3-dupont", "URGENCE_TVA_CA3", date(2027, 1, 19), {"dossier": "DUPONT"}, etape)
    gouverneur.executer_tout()
    gouverneur.resultat("ca3-dupont")

Une mission avance par étapes : ``etape(requete, etat, profil)`` rend ``(nouvel_etat, terminee)``. L'état est du JSON.

* **File** : classe fiscale, puis date d'échéance, puis ordre d'arrivée. Le plan est refait avant chaque tour, et une
  mission plus urgente se sert toujours la première.
* **Préemption** : elle n'a lieu qu'entre deux étapes. L'état est figé après chaque étape avec son empreinte SHA-256,
  vérifiée à la reprise ; une étape qui échoue laisse intact le dernier état valide.
* **VRAM** : la somme des besoins des missions actives ne dépasse jamais le budget, réserve et occupation externe
  déduites. Quand le profil nominal ne tient pas, la mission passe au profil quantifié léger et y reste ; si lui non
  plus ne tient pas, elle attend.
* **Réseau** : une requête qui contient une destination hors du poste et du réseau déclaré est refusée avant la file.
  Pendant une étape, les connexions, les résolutions de noms et les lancements de programmes sont aussi contrôlés.

Limites assumées :

* Le besoin en VRAM est calculé d'après le profil, il n'est pas mesuré : calibrer les profils sur la carte, et transmettre
  la mesure réelle des autres programmes par ``declarer_occupation_externe``.
* Le gouverneur ne charge aucun modèle : c'est à l'étape d'appeler le serveur local avec le profil reçu.
* Les étapes s'exécutent l'une après l'autre. Une étape longue retarde d'autant la préemption : les garder courtes.
* L'inspection d'un texte est volontairement stricte : une facture qui cite un site ou un courriel est refusée. Un nom
  de domaine nu n'y est reconnu que pour les extensions de ``EXTENSIONS_DOMAINE``.
* Le contrôle des connexions arrête une fuite accidentelle ou celle d'une bibliothèque. Ce n'est pas un bac à sable
  contre un code hostile (``ctypes``, connexion déjà ouverte, relais sur le réseau local) : garder le pare-feu du poste.
* Pendant une étape, ce contrôle vaut pour tous les fils du programme. File et états sont perdus à l'arrêt.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import socket
import sys
import threading
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import unquote, urlsplit

VERSION = "1.0.0"
MO_PAR_GO = 1024
RESERVE_SYSTEME_MO = 1024  # affichage et pilote
CONTEXTE_PAR_DEFAUT = 8192
PROFONDEUR_MAX = 64


class PrioriteFiscale(StrEnum):
    URGENCE_TVA_CA3 = "URGENCE_TVA_CA3"
    CLOTURE_BILAN = "CLOTURE_BILAN"
    REVISION_COURANTE = "REVISION_COURANTE"


class StatutMission(StrEnum):
    EN_ATTENTE = "EN_ATTENTE"
    ACTIVE = "ACTIVE"
    SUSPENDUE = "SUSPENDUE"
    TERMINEE = "TERMINEE"
    ECHEC = "ECHEC"
    BLOQUEE_RESEAU = "BLOQUEE_RESEAU"


_RANGS = {priorite: rang for rang, priorite in enumerate(PrioriteFiscale)}
_EN_FILE = frozenset({StatutMission.EN_ATTENTE, StatutMission.ACTIVE, StatutMission.SUSPENDUE})


class FuiteReseauBloqueeError(PermissionError):
    """Une destination hors du poste et du réseau déclaré a été refusée."""


class BudgetVramError(ValueError):
    """La mission ne tiendrait pas sur la carte, même seule et en profil léger."""


class EtatCorrompuError(RuntimeError):
    """L'état figé ne correspond plus à son empreinte."""


# --- Verrou réseau ---------------------------------------------------------------------------------------------------

_RESEAUX_LOCAUX = tuple(
    ipaddress.ip_network(r)
    for r in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")
)
_BOUCLE_LOCALE = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
_SUFFIXES_LOCAUX = (".local", ".lan", ".internal", ".home.arpa")

EXTENSIONS_DOMAINE = frozenset(
    "com net org fr eu io ai dev app cloud co biz info tech online site xyz gouv edu gov mil int me tv cc ly gg sh us uk "
    "de es it be ch lu nl pt ie at pl se no dk fi cz ru cn jp kr in br ca au nz za mc re pro shop store".split()
)
CLES_DESTINATION = frozenset(
    "url uri baseurl apibase apiurl endpoint host hote hostname destination serveur server proxy httpproxy httpsproxy "
    "allproxy webhook webhookurl callback callbackurl adresseip ip ipaddress".split()
)

# Motifs sans retour arrière coûteux : le texte inspecté peut être long et hostile.
_URL = re.compile(r"://([^\s/?#\"'<>]*)")
_SANS_SCHEMA = re.compile(r"(?<![\w:/])//([^\s/?#\"'<>]*[.:][^\s/?#\"'<>]*)")
_UNC = re.compile(r"(?<![\w:\\])\\{2,}+(?:[?.]\\++unc\\++)?([^\s\\/\"'<>]++)\\")
_COURRIEL = re.compile(r"[\w.+\-]@((?:[\w\-]{1,63}\.)+[\w\-]{2,63})")
_MOT_POINTE = re.compile(r"[\w\-]*+\.[\w.\-]*+")
_IPV4 = re.compile(r"(?<![\w.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?!\w|\.[0-9])")
_IPV6 = re.compile(r"(?<![\w.])([0-9a-f:.]{3,}+)(\w?)")


@dataclass(frozen=True)
class DestinationRefusee:
    chemin: str
    destination: str


@dataclass(frozen=True)
class VerdictReseau:
    autorisee: bool
    refus: tuple[DestinationRefusee, ...] = ()


def _adresse(hote: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        adresse = ipaddress.ip_address(hote.strip("[]").partition("%")[0])
    except ValueError:
        return None
    return getattr(adresse, "ipv4_mapped", None) or adresse


def _hote(autorite: str) -> str:
    """Hôte d'une autorité ``utilisateur@hote:port`` ; rendue telle quelle si elle est ambiguë, donc refusée ensuite."""
    if _adresse(autorite) is not None:
        return autorite.strip("[]")
    if "\\" in autorite:
        return autorite
    try:
        return urlsplit(f"//{autorite}").hostname or autorite
    except ValueError:
        return autorite


def _formes(texte: str) -> Iterator[str]:
    """Le texte normalisé, puis ses décodages successifs ``%xx`` : une adresse encodée reste une adresse."""
    for _ in range(10):
        lisible = unicodedata.normalize("NFKC", texte).replace("\u3002", ".").replace("\\/", "/")
        yield "".join(c for c in lisible if unicodedata.category(c) != "Cf").lower()
        decode = unquote(texte)
        if decode == texte:
            return
        texte = decode


class VerrouReseauSouverain:
    """Liste blanche : la boucle locale, plus les réseaux privés et les machines que le cabinet déclare."""

    def __init__(self, reseaux_lan: Iterable[str] = (), hotes_lan: Iterable[str] = ()):
        reseaux = list(_BOUCLE_LOCALE)
        for texte in reseaux_lan:
            reseau = ipaddress.ip_network(texte)
            if not any(reseau.version == prive.version and reseau.subnet_of(prive) for prive in _RESEAUX_LOCAUX):
                raise ValueError(f"{texte} n'est pas un réseau privé")
            reseaux.append(reseau)
        hotes = {"localhost"}
        for nom in hotes_lan:
            propre = nom.strip().lower().rstrip(".")
            if not re.fullmatch(r"[a-z0-9_\-]*[a-z_][a-z0-9_\-]*(\.[a-z0-9_\-]+)*", propre) or (
                "." in propre and not propre.endswith(_SUFFIXES_LOCAUX)
            ):
                raise ValueError(f"{nom!r} n'est pas un nom de machine locale")
            hotes.add(propre)
        self.reseaux = tuple(reseaux)
        self.hotes = frozenset(hotes)

    def hote_autorise(self, hote: str) -> bool:
        adresse = _adresse(hote)
        if adresse is not None:
            return any(adresse in reseau for reseau in self.reseaux)
        return hote.lower().rstrip(".") in self.hotes

    def inspecter(self, requete: Any) -> VerdictReseau:
        """Cherche une destination externe dans tous les textes de la requête, clés comprises."""
        refus = dict.fromkeys(self._parcourir(requete, "$", 0))
        return VerdictReseau(not refus, tuple(refus))

    def exiger_local(self, requete: Any) -> None:
        verdict = self.inspecter(requete)
        if not verdict.autorisee:
            detail = ", ".join(f"{r.destination} ({r.chemin})" for r in verdict.refus[:5])
            raise FuiteReseauBloqueeError(f"destination externe refusée : {detail}")

    def _parcourir(self, valeur: Any, chemin: str, profondeur: int) -> Iterator[DestinationRefusee]:
        if profondeur > PROFONDEUR_MAX:
            yield DestinationRefusee(chemin, "<imbrication trop profonde>")
        elif isinstance(valeur, str):
            for texte in _formes(valeur):
                for hote in self._externes(texte):
                    yield DestinationRefusee(chemin, hote)
        elif isinstance(valeur, bytes | bytearray):
            yield from self._parcourir(bytes(valeur).decode("latin-1"), chemin, profondeur)
        elif isinstance(valeur, Mapping):
            for cle, contenu in valeur.items():
                yield from self._parcourir(cle, f"{chemin}.<clé>", profondeur + 1)
                if re.sub(r"[\W_]", "", str(cle).lower()) in CLES_DESTINATION:
                    yield from self._destination(contenu, f"{chemin}.{cle}")
                yield from self._parcourir(contenu, f"{chemin}.{cle}", profondeur + 1)
        elif isinstance(valeur, list | tuple | set | frozenset):
            for rang, contenu in enumerate(valeur):
                yield from self._parcourir(contenu, f"{chemin}[{rang}]", profondeur + 1)
        elif valeur is not None and not isinstance(valeur, bool | int | float):
            yield DestinationRefusee(chemin, f"<type {type(valeur).__name__} non inspectable>")

    def _destination(self, valeur: Any, chemin: str) -> Iterator[DestinationRefusee]:
        """Sous une clé comme ``host``, tout ce qui n'est pas reconnu comme local est refusé."""
        for element in valeur if isinstance(valeur, list | tuple) else (valeur,):
            if element is None or isinstance(element, Mapping):
                continue
            texte = list(_formes(str(element)))[-1].strip()
            if not texte or "://" in texte or re.match(r"/(?!/)", texte):
                continue  # vide, URL complète (contrôlée comme texte) ou chemin relatif au serveur local
            hote = _hote(re.split(r"[/?#]", texte.removeprefix("//"), maxsplit=1)[0])
            if not self.hote_autorise(hote):
                yield DestinationRefusee(chemin, hote)

    def _externes(self, texte: str) -> Iterator[str]:
        for motif in (_URL, _SANS_SCHEMA):
            for autorite in motif.findall(texte):
                if autorite and not self.hote_autorise(_hote(autorite)):
                    yield _hote(autorite)
        for motif in (_UNC, _COURRIEL):
            for hote in motif.findall(texte):
                if hote not in {"?", "."} and not self.hote_autorise(hote):
                    yield hote
        for mot in _MOT_POINTE.findall(texte):
            etiquettes = [e for e in mot.strip(".-").split(".") if e]
            if len(etiquettes) > 1 and (
                etiquettes[0] == "www" or etiquettes[-1] in EXTENSIONS_DOMAINE or etiquettes[-1].startswith("xn--")
            ):
                yield ".".join(etiquettes)
        # Un mot accolé (``add::foo``) exclut l'adresse ; le motif le consomme au lieu de reprendre un caractère plus loin.
        for candidat in [*_IPV4.findall(texte), *(a for a, suite in _IPV6.findall(texte) if not suite)]:
            for forme in dict.fromkeys((candidat.rstrip("."), candidat.rstrip(".:"))):
                if forme.strip(":") and _adresse(forme) is not None and not self.hote_autorise(forme):
                    yield forme

    @contextmanager
    def confiner(self) -> Iterator[list[str]]:
        """Refuse, le temps du bloc, toute sortie réseau hors liste et tout lancement de programme.

        La liste rendue garde les refus : une étape qui avale l'exception est démasquée quand même.
        """
        _installer_controle()
        garde = (self, [])
        with _MUTEX_GARDES:
            _GARDES.append(garde)
        try:
            yield garde[1]
        finally:
            with _MUTEX_GARDES:
                _GARDES[:] = [g for g in _GARDES if g is not garde]


_GARDES: list[tuple[VerrouReseauSouverain, list[str]]] = []
_MUTEX_GARDES = threading.Lock()
_CONTROLE_INSTALLE = False
_CONNEXIONS = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})
_RESOLUTIONS = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"})
_PROGRAMMES = frozenset(
    "subprocess.Popen os.system os.startfile os.startfile/2 os.exec os.spawn os.posix_spawn os.fork os.forkpty "
    "_winapi.CreateProcess".split()
)


def _refuser(garde: tuple[VerrouReseauSouverain, list[str]], motif: str) -> None:
    garde[1].append(motif)
    raise FuiteReseauBloqueeError(f"sortie refusée pendant une étape : {motif}")


def _controler_adresse(adresse: Any, *, resolution: bool = False) -> None:
    if adresse is None or (not resolution and isinstance(adresse, str | bytes)):
        return  # connexion déjà établie, ou socket Unix, qui ne quitte pas le poste
    hote = adresse[0] if isinstance(adresse, tuple) and adresse else adresse
    hote = hote.decode("latin-1") if isinstance(hote, bytes) else str(hote)
    for garde in tuple(_GARDES):
        # Un nom passé à connect() est résolu par le système, sans contrôle de l'adresse obtenue : IP exigée.
        admis = garde[0].hote_autorise(hote) and (resolution or hote == "localhost" or _adresse(hote) is not None)
        if not admis:
            _refuser(garde, hote)


def _crochet(evenement: str, arguments: tuple) -> None:
    if not _GARDES:
        return
    if evenement in _CONNEXIONS:
        _controler_adresse(arguments[1])
    elif evenement in _RESOLUTIONS:
        _controler_adresse(arguments[0], resolution=True)
    elif evenement in _PROGRAMMES:
        for garde in tuple(_GARDES):
            _refuser(garde, f"lancement de programme ({evenement})")


def _controler_avant(methode: Callable) -> Callable:
    """``methode`` d'un socket, dont le dernier argument positionnel est l'adresse."""

    @functools.wraps(methode)
    def controlee(self, *arguments):
        if _GARDES and arguments:
            _controler_adresse(arguments[-1])
        return methode(self, *arguments)

    return controlee


def _installer_controle() -> None:
    """Pose une seule fois le contrôle, inerte hors de ``confiner``."""
    global _CONTROLE_INSTALLE
    with _MUTEX_GARDES:
        if _CONTROLE_INSTALLE:
            return
        # connect() résout un nom avant d'émettre son événement d'audit : contrôler aussi en amont, sinon le nom sort.
        for nom in ("connect", "connect_ex", "sendto"):
            setattr(socket.socket, nom, _controler_avant(getattr(socket.socket, nom)))
        if sys.platform == "win32":
            # Sous Windows, asyncio se connecte par ConnectEx et WSASendTo, qui n'émettent aucun événement d'audit.
            from asyncio.windows_events import IocpProactor

            connecter, envoyer = IocpProactor.connect, IocpProactor.sendto

            def connect(self, conn, address):
                _controler_adresse(address)
                return connecter(self, conn, address)

            def sendto(self, conn, buf, flags=0, addr=None):
                _controler_adresse(addr)
                return envoyer(self, conn, buf, flags, addr)

            IocpProactor.connect, IocpProactor.sendto = connect, sendto
        sys.addaudithook(_crochet)
        _CONTROLE_INSTALLE = True


# --- Profils et missions ---------------------------------------------------------------------------------------------


def _entier(valeur: Any, nom: str, minimum: int) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or valeur < minimum:
        raise ValueError(f"{nom} doit être un entier supérieur ou égal à {minimum}")
    return valeur


@dataclass(frozen=True)
class ProfilModele:
    nom: str
    quantification: str
    poids_mo: int
    cache_mo_par_1k_tokens: int
    surcout_mo: int = 512

    def __post_init__(self):
        for champ in ("poids_mo", "cache_mo_par_1k_tokens", "surcout_mo"):
            _entier(getattr(self, champ), champ, 1 if champ == "poids_mo" else 0)

    def besoin_mo(self, contexte_tokens: int) -> int:
        """Poids, cache du contexte arrondi au Mo supérieur et tampons de calcul."""
        return self.poids_mo + -(-self.cache_mo_par_1k_tokens * contexte_tokens // 1000) + self.surcout_mo


# Ordres de grandeur pour un modèle de 7 milliards de paramètres au format GGUF ; à calibrer sur la carte du cabinet.
PROFIL_NOMINAL = ProfilModele("7B nominal", "Q8_0", 7_725, 55)
PROFIL_LEGER = ProfilModele("7B léger", "Q4_K_M", 4_466, 55)

Etape = Callable[[Any, Any, ProfilModele], tuple[Any, bool]]


@dataclass(frozen=True)
class Evenement:
    rang: int
    type: str
    mission_id: str
    detail: str = ""


@dataclass
class _Mission:
    mission_id: str
    priorite: PrioriteFiscale
    echeance: date
    arrivee: int
    contexte_tokens: int
    etape: Etape
    requete: str
    etat: str
    empreinte: str
    statut: StatutMission = StatutMission.EN_ATTENTE
    profil: ProfilModele | None = None
    allegee: bool = False
    etapes_faites: int = 0
    suspensions: int = 0
    profils_utilises: list[str] = field(default_factory=list)
    erreur: str | None = None

    @property
    def rang(self) -> tuple[int, date, int]:
        return _RANGS[self.priorite], self.echeance, self.arrivee

    def figer(self, etat: Any) -> None:
        texte = _figer(etat, "état")
        self.etat, self.empreinte = texte, _sha256(texte)

    def relire(self) -> Any:
        if _sha256(self.etat) != self.empreinte:
            raise EtatCorrompuError(f"{self.mission_id} : l'état figé ne correspond plus à son empreinte")
        return json.loads(self.etat)


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8", "surrogatepass")).hexdigest()


def _figer(valeur: Any, nom: str) -> str:
    """JSON canonique. Ce que le JSON altérerait en silence (tuple, clé non textuelle, NaN) est refusé."""
    try:
        texte = json.dumps(valeur, ensure_ascii=False, sort_keys=True, allow_nan=False)
        fidele = json.loads(texte) == valeur
    except (TypeError, ValueError, RecursionError) as erreur:
        raise ValueError(f"{nom} : contenu non représentable en JSON ({erreur})") from erreur
    if not fidele:
        raise ValueError(f"{nom} : le JSON ne restituerait pas ce contenu à l'identique")
    return texte


# --- Ordonnanceur ----------------------------------------------------------------------------------------------------


class GouverneurGpuLocal:
    """File prioritaire, budget VRAM et verrou réseau d'une carte graphique partagée par le cabinet."""

    def __init__(
        self,
        budget_vram_go: int = 12,
        *,
        reserve_mo: int = RESERVE_SYSTEME_MO,
        profil_nominal: ProfilModele = PROFIL_NOMINAL,
        profil_leger: ProfilModele = PROFIL_LEGER,
        verrou: VerrouReseauSouverain | None = None,
    ):
        self.budget_mo = _entier(budget_vram_go, "budget_vram_go", 1) * MO_PAR_GO
        self.reserve_mo = _entier(reserve_mo, "reserve_mo", 0)
        if self.reserve_mo >= self.budget_mo:
            raise ValueError("la réserve couvre tout le budget VRAM")
        if (
            profil_leger.poids_mo >= profil_nominal.poids_mo
            or profil_leger.cache_mo_par_1k_tokens > profil_nominal.cache_mo_par_1k_tokens
            or profil_leger.surcout_mo > profil_nominal.surcout_mo
        ):
            raise ValueError("le profil léger doit occuper moins de VRAM que le profil nominal")
        self.profil_nominal = profil_nominal
        self.profil_leger = profil_leger
        self.verrou = verrou or VerrouReseauSouverain()
        self.pic_vram_mo = 0
        self._externe_mo = 0
        self._missions: dict[str, _Mission] = {}
        self._journal: list[Evenement] = []
        self._arrivees = 0
        self._replanifier = False
        self._mutex = threading.RLock()  # structures ; jamais tenu pendant une étape
        self._tour = threading.Lock()  # un seul tour à la fois

    # Consultation

    @property
    def vram_disponible_mo(self) -> int:
        """Ce que les missions peuvent se partager, avant toute allocation."""
        return max(0, self.budget_mo - self.reserve_mo - self._externe_mo)

    @property
    def vram_engagee_mo(self) -> int:
        with self._mutex:
            return sum(m.profil.besoin_mo(m.contexte_tokens) for m in self._missions.values() if m.profil)

    @property
    def journal(self) -> tuple[Evenement, ...]:
        with self._mutex:
            return tuple(self._journal)

    def file(self) -> list[str]:
        """Missions non terminées, de la plus à la moins prioritaire."""
        with self._mutex:
            return [m.mission_id for m in self._en_file()]

    def statut(self, mission_id: str) -> StatutMission:
        with self._mutex:
            return self._mission(mission_id).statut

    def etat(self, mission_id: str) -> Any:
        """Copie du dernier état figé."""
        with self._mutex:
            return self._mission(mission_id).relire()

    def resultat(self, mission_id: str) -> Any:
        with self._mutex:
            mission = self._mission(mission_id)
            if mission.statut is not StatutMission.TERMINEE:
                raise ValueError(f"{mission_id} n'est pas terminée ({mission.statut})")
            return mission.relire()

    def rapport(self) -> dict:
        with self._mutex:
            return {
                "budget_mo": self.budget_mo,
                "disponible_mo": self.vram_disponible_mo,
                "engagee_mo": self.vram_engagee_mo,
                "pic_mo": self.pic_vram_mo,
                "missions": [
                    {
                        "mission_id": m.mission_id,
                        "priorite": m.priorite.value,
                        "echeance": m.echeance.isoformat(),
                        "statut": m.statut.value,
                        "etapes_faites": m.etapes_faites,
                        "suspensions": m.suspensions,
                        "profils_utilises": list(m.profils_utilises),
                        "empreinte_etat": m.empreinte,
                        "erreur": m.erreur,
                    }
                    for m in sorted(self._missions.values(), key=lambda m: m.rang)
                ],
            }

    # Commandes

    def soumettre(
        self,
        mission_id: str,
        priorite: PrioriteFiscale | str,
        echeance: date,
        requete: Any,
        etape: Etape,
        *,
        contexte_tokens: int = CONTEXTE_PAR_DEFAUT,
        etat_initial: Any = None,
    ) -> None:
        """Inscrit une mission. Une requête à destination externe est refusée ici, avant d'entrer dans la file."""
        if not isinstance(mission_id, str) or not mission_id.strip():
            raise ValueError("mission_id doit être un texte non vide")
        if not isinstance(echeance, date) or isinstance(echeance, datetime):
            raise ValueError("echeance doit être une date, sans heure")
        if not callable(etape):
            raise ValueError("etape doit être une fonction")
        priorite = PrioriteFiscale(priorite)
        _entier(contexte_tokens, "contexte_tokens", 1)
        fige, etat = _figer(requete, "requête"), _figer(etat_initial, "état initial")
        try:
            # Le contrôle porte sur la copie figée, celle que recevra l'étape.
            self.verrou.exiger_local([mission_id, json.loads(fige), json.loads(etat)])
        except FuiteReseauBloqueeError as refus:
            with self._mutex:
                self._noter("REQUETE_BLOQUEE", mission_id, str(refus))
            raise
        minimum = self.profil_leger.besoin_mo(contexte_tokens)
        if minimum > self.budget_mo - self.reserve_mo:
            raise BudgetVramError(
                f"{mission_id} demande {minimum} Mo en profil léger pour {self.budget_mo - self.reserve_mo} Mo utilisables"
            )
        with self._mutex:
            if mission_id in self._missions:
                raise ValueError(f"la mission {mission_id} existe déjà")
            self._arrivees += 1
            self._missions[mission_id] = _Mission(
                mission_id, priorite, echeance, self._arrivees, contexte_tokens, etape, fige, etat, _sha256(etat)
            )
            self._noter("SOUMISSION", mission_id, f"{priorite.value}, échéance {echeance.isoformat()}")
            self._replanifier = True

    def declarer_occupation_externe(self, occupation_mo: int) -> None:
        """VRAM prise par d'autres programmes ; le plan suivant allège ou suspend ce qui ne tient plus."""
        _entier(occupation_mo, "occupation_mo", 0)
        with self._mutex:
            self._externe_mo = occupation_mo
            self._noter("OCCUPATION_EXTERNE", "", f"{occupation_mo} Mo")
            self._replanifier = True

    def relancer(self, mission_id: str) -> None:
        """Remet en file une mission en échec, à partir de son dernier état valide."""
        with self._mutex:
            mission = self._mission(mission_id)
            if mission.statut is not StatutMission.ECHEC:
                raise ValueError(f"{mission_id} n'est pas en échec ({mission.statut})")
            mission.relire()
            mission.statut, mission.erreur = StatutMission.EN_ATTENTE, None
            self._noter("RELANCE", mission_id, f"étape {mission.etapes_faites}")
            self._replanifier = True

    def executer_tour(self) -> int:
        """Refait le plan, puis joue une étape de chaque mission active. Rend le nombre d'étapes jouées.

        Une mission soumise pendant le tour l'interrompt après l'étape en cours : elle n'attend pas les autres.
        """
        if not self._tour.acquire(blocking=False):
            raise RuntimeError("un tour est déjà en cours")
        try:
            with self._mutex:
                self._replanifier = False
                self._planifier()
                actives = [m for m in self._en_file() if m.statut is StatutMission.ACTIVE]
            jouees = 0
            for mission in actives:
                if self._replanifier:
                    break
                self._jouer(mission)
                jouees += 1
            return jouees
        finally:
            self._tour.release()

    def executer_tout(self, max_tours: int = 10_000) -> int:
        """Enchaîne les tours. S'arrête quand plus rien ne peut avancer ; une mission peut alors rester en attente."""
        for tours in range(_entier(max_tours, "max_tours", 1)):
            if not self.executer_tour() and not self._replanifier:
                return tours
        if self.file():
            raise RuntimeError(f"missions inachevées après {max_tours} tours : {', '.join(self.file())}")
        return max_tours

    # Interne

    def _mission(self, mission_id: str) -> _Mission:
        if mission_id not in self._missions:
            raise KeyError(f"mission inconnue : {mission_id}")
        return self._missions[mission_id]

    def _en_file(self) -> list[_Mission]:
        return sorted((m for m in self._missions.values() if m.statut in _EN_FILE), key=lambda m: m.rang)

    def _noter(self, type_: str, mission_id: str, detail: str = "") -> None:
        self._journal.append(Evenement(len(self._journal) + 1, type_, mission_id, detail))

    def _planifier(self) -> None:
        """Sert la VRAM dans l'ordre de la file ; les libérations passent avant les nouvelles allocations."""
        libre = self.vram_disponible_mo
        plan: list[tuple[_Mission, ProfilModele | None]] = []
        for mission in self._en_file():
            choix = None
            for profil in (self.profil_leger,) if mission.allegee else (self.profil_nominal, self.profil_leger):
                if profil.besoin_mo(mission.contexte_tokens) <= libre:
                    choix = profil
                    libre -= profil.besoin_mo(mission.contexte_tokens)
                    break
            plan.append((mission, choix))

        nouvelles = [m for m, choix in plan if choix and m.profil is None]
        for mission, choix in plan:
            if mission.profil and choix is None:
                devant = next((n.mission_id for n in nouvelles if n.rang < mission.rang), None)
                motif = f"préemptée par {devant}" if devant else "VRAM saturée"
                mission.profil, mission.statut = None, StatutMission.SUSPENDUE
                mission.suspensions += 1
                self._noter("SUSPENSION", mission.mission_id, f"{motif}, état figé à l'étape {mission.etapes_faites}")
        for mission, choix in plan:
            if choix is None:
                continue
            if choix is self.profil_leger and not mission.allegee:
                mission.allegee = True
                self._noter("BASCULE_PROFIL_LEGER", mission.mission_id, choix.quantification)
            if mission.profil is None:
                reprise = mission.statut is StatutMission.SUSPENDUE
                self._noter("REPRISE" if reprise else "ADMISSION", mission.mission_id, choix.quantification)
            mission.profil, mission.statut = choix, StatutMission.ACTIVE
        engagee = self.vram_engagee_mo
        if engagee > self.vram_disponible_mo:
            raise RuntimeError(f"budget VRAM dépassé : {engagee} Mo pour {self.vram_disponible_mo} Mo")
        self.pic_vram_mo = max(self.pic_vram_mo, engagee)

    def _jouer(self, mission: _Mission) -> None:
        refus: list[str] = []
        profil = mission.profil
        try:
            etat = mission.relire()
            with self.verrou.confiner() as refus:
                nouvel_etat, terminee = mission.etape(json.loads(mission.requete), etat, profil)
            if not isinstance(terminee, bool):
                raise TypeError("etape doit rendre (état, terminée), avec terminée à True ou False")
            if not refus:
                with self._mutex:
                    mission.figer(nouvel_etat)
                    mission.etapes_faites += 1
                    if profil.nom not in mission.profils_utilises:
                        mission.profils_utilises.append(profil.nom)
                    if terminee:
                        self._clore(mission, StatutMission.TERMINEE)
        except Exception as erreur:
            if not refus:
                self._clore(mission, StatutMission.ECHEC, f"{type(erreur).__name__} : {erreur}")
        except BaseException:
            self._clore(mission, StatutMission.ECHEC, "étape interrompue")
            raise
        if refus:
            self._clore(mission, StatutMission.BLOQUEE_RESEAU, f"sortie refusée : {', '.join(dict.fromkeys(refus))}")

    def _clore(self, mission: _Mission, statut: StatutMission, erreur: str | None = None) -> None:
        with self._mutex:
            mission.statut, mission.erreur, mission.profil = statut, erreur, None
            self._noter(statut.value, mission.mission_id, erreur or f"{mission.etapes_faites} étapes")
