"""Compresseur contextuel et cache de préfixes (étape 111, v2.1) : payer une fois ce qui ne change pas.

    from src.cache_prefixe_souverain import CachePrefixeLocalLRU, CompresseurContexteSouverain, Document, SegmentateurPrefixeCache
    compression = CompresseurContexteSouverain().compresser([Document("bail-2026", "Le loyer est de 1 250 €.")])
    segmentation = SegmentateurPrefixeCache().segmenter("Quel est le loyer ?", instructions="Réponds avec tes sources.",
                                                        documents=compression.documents)
    segmentation.vers_requete()                           # arguments de client.messages.create(**...)
    CachePrefixeLocalLRU().consulter(segmentation)        # tokens lus, écrits, frais ; coût ; TTFT simulé

L'API compare les préfixes octet par octet, dans l'ordre outils, système, messages. Le texte normalisé est donc celui qui
est envoyé, pas seulement celui qui est haché : sinon le cache local annoncerait des succès que l'API ne ferait pas.

Limites.
- Le cache local prévoit, il ne remplace pas l'API : il ne garde aucune réponse et n'appelle personne. Une fois une vraie
  requête faite, `cout_usage` recalcule le coût à partir du champ `usage` de la réponse.
- Les tokens sont estimés à 4 caractères par token, comme ailleurs dans le projet. Passer `compteur` pour un vrai décompte.
- Le TTFT est simulé avec les débits de `ModeleTTFT`, qui sont des hypothèses et non des mesures.
- Les tarifs (USD par million de tokens) ont été relevés le 2026-12-29 sur platform.claude.com, API directe.
- Deux requêtes parallèles paient chacune l'écriture sur l'API ; le cache local les traite l'une après l'autre.
- La déduplication ne vise que les passages identiques. Deux formulations d'un même fait sont gardées toutes les deux."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
import unicodedata
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any

VERSION, ETAPE = "2.1.0", 111
MODELE_DEFAUT = "claude-opus-5-6"
MAX_POINTS_CONTROLE = 4     # limite de l'API ; ce module en pose trois au plus (outils, système, documents)
FENETRE_RECUL = 20          # positions examinées par l'API en remontant depuis un point de contrôle, lui compris
DUREES = {"5m": 300, "1h": 3600}
NIVEAUX = ("outils", "systeme", "documents")
METADONNEES_TECHNIQUES = frozenset({
    "chunk_hash", "distance", "embedding", "embeddings", "rank", "rerank_score", "score", "similarity", "token_count",
    "tokens", "vecteur", "vector"})  # propres à la recherche, inutiles au modèle, et variables d'une requête à l'autre

_CITATION = r'«[^»\n]{0,2000}»|“[^”\n]{0,2000}”|"[^"\n]{0,2000}"'
_PROTEGE = r"```.*?(?:```|\Z)|" + _CITATION
_RE_CITATION = re.compile(_CITATION)
_RE_NOMBRE = re.compile(r"\d+(?:[.,:/\-\u00a0\u202f ]\d+)*")
_RE_SUPERFLU = re.compile(
    rf"(?P<protege>{_PROTEGE})|(?P<vides>\n(?:[ \t]*\n){{2,}})|(?P<fin>[ \t]+(?=\n|\Z))|(?P<blancs>[ \t]{{2,}})"
    r"|(?P<invisible>[\u200b\ufeff]+)", re.DOTALL)
_RE_COUPURE = re.compile(rf"(?:{_PROTEGE})|(?P<sep>\n+|(?<=[.!?…]) +(?=[A-ZÀ-ÖØ-Þ«“\"(\[]))", re.DOTALL)
_RE_VOLATIL = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


class ErreurIntegrite(RuntimeError):
    """Un passage retiré n'est plus lisible en entier dans le document auquel le renvoi mène."""


# --------------------------------------------------------------------------- tarifs


@dataclass(frozen=True)
class Tarif:
    """Prix d'entrée en USD par million de tokens, et taille minimale d'un préfixe que l'API accepte de garder."""

    entree: Decimal
    ecriture_5m: Decimal
    ecriture_1h: Decimal
    lecture: Decimal
    minimum: int

    def cout(self, lus: int, ecrits: int, frais: int, ttl: str = "5m") -> Decimal:
        ecriture = self.ecriture_1h if ttl == "1h" else self.ecriture_5m
        return (lus * self.lecture + ecrits * ecriture + frais * self.entree) / 1_000_000


def _tarif(entree: str, ecriture_5m: str, ecriture_1h: str, lecture: str, minimum: int) -> Tarif:
    return Tarif(Decimal(entree), Decimal(ecriture_5m), Decimal(ecriture_1h), Decimal(lecture), minimum)


TARIFS = {
    "claude-fable-5-2": _tarif("8", "10", "16", "0.20", 512),
    "claude-opus-5-6": _tarif("4", "5", "8", "0.20", 512),
    "claude-sonnet-5-6": _tarif("2", "2.50", "4", "0.10", 512),
    "claude-haiku-5-5": _tarif("0.10", "0.125", "0.20", "0.01", 512),
    "claude-haiku-4-5": _tarif("1", "1.25", "2", "0.10", 4096),
}
PALIERS = {"claude-haiku-5-5": (100_000, _tarif("0.50", "0.625", "1", "0.05", 512))}  # au-delà de ce nombre de tokens


def tarif_pour(modele: str, tokens_prompt: int = 0) -> Tarif:
    if modele not in TARIFS:
        raise ValueError(f"modèle sans tarif connu : {modele!r} (connus : {', '.join(sorted(TARIFS))})")
    seuil, au_dela = PALIERS.get(modele, (None, None))
    return au_dela if seuil is not None and tokens_prompt > seuil else TARIFS[modele]


def cout_usage(modele: str, usage: Mapping[str, Any], ttl: str = "5m") -> tuple[Decimal, Decimal]:
    """(coût d'entrée réel, coût sans cache) d'après le champ `usage` d'une réponse de l'API Messages."""
    lus, ecrits, frais = (int(usage.get(cle) or 0) for cle in (
        "cache_read_input_tokens", "cache_creation_input_tokens", "input_tokens"))
    total = lus + ecrits + frais
    tarif = tarif_pour(modele, total)
    return tarif.cout(lus, ecrits, frais, ttl), tarif.cout(0, 0, total)


# --------------------------------------------------------------------------- textes


def estimer_tokens(texte: str) -> int:
    """Quatre caractères par token, comme partout dans le projet."""
    return -(-len(texte) // 4)


def normaliser(texte: str) -> str:
    """Forme stable d'un texte : Unicode NFC, fins de ligne LF, ni blancs en fin de ligne, ni lignes vides aux bords."""
    texte = unicodedata.normalize("NFC", texte.replace("\r\n", "\n").replace("\r", "\n"))
    return re.sub(r"[ \t]+(?=\n|\Z)", "", texte).strip("\n")


def json_canonique(valeur: Any) -> str:
    return json.dumps(_canonique(valeur), ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _canonique(valeur: Any, proprietes: bool = False) -> Any:
    """Trie les clés, sauf sous `properties` : l'ordre des paramètres d'un outil guide le modèle, il a un sens."""
    if isinstance(valeur, Mapping):
        cles = list(valeur) if proprietes else sorted(valeur)
        return {cle: _canonique(valeur[cle], cle == "properties" and not proprietes) for cle in cles}
    if isinstance(valeur, (list, tuple)):
        return [_canonique(element) for element in valeur]
    return valeur


def identifiants_critiques(texte: str) -> Counter:
    """Nombres, dates, montants et citations entre guillemets, avec leur nombre d'occurrences."""
    return Counter(_RE_NOMBRE.findall(texte)) + Counter(_RE_CITATION.findall(texte))


@dataclass(frozen=True)
class Document:
    """Un passage de référence. `aussi_dans` : les autres identifiants sous lesquels le même texte a été trouvé."""

    identifiant: str
    texte: str
    metadonnees: Mapping[str, Any] = field(default_factory=dict)
    aussi_dans: tuple[str, ...] = ()

    @property
    def contexte(self) -> str:
        donnees = dict(self.metadonnees)
        if self.aussi_dans:
            donnees["aussi_dans"] = list(self.aussi_dans)
        return json_canonique(donnees) if donnees else ""


def _ordonner(documents: Iterable[Document]) -> list[Document]:
    return sorted(documents, key=lambda d: (d.identifiant, d.texte, d.contexte))


# --------------------------------------------------------------------------- segmentation


@dataclass(frozen=True)
class Bloc:
    """Un bloc du préfixe. `empreinte` couvre ce bloc et tous ceux qui le précèdent."""

    niveau: str
    contenu: Mapping[str, Any]
    empreinte: str
    tokens: int
    tokens_cumules: int
    point_controle: bool = False


@dataclass(frozen=True)
class Segmentation:
    modele: str
    ttl: str
    blocs: tuple[Bloc, ...]
    question: str
    tokens_question: int
    alertes: tuple[str, ...] = ()

    @property
    def points_controle(self) -> tuple[Bloc, ...]:
        return tuple(bloc for bloc in self.blocs if bloc.point_controle)

    @property
    def empreinte_prefixe(self) -> str:
        return self.blocs[-1].empreinte if self.blocs else ""

    @property
    def tokens_prefixe(self) -> int:
        return self.blocs[-1].tokens_cumules if self.blocs else 0

    @property
    def tokens_total(self) -> int:
        return self.tokens_prefixe + self.tokens_question

    def vers_requete(self, max_tokens: int = 16_000) -> dict[str, Any]:
        """Arguments de `client.messages.create`. La question vient en dernier, sans marqueur."""
        marqueur = {"type": "ephemeral"} if self.ttl == "5m" else {"type": "ephemeral", "ttl": self.ttl}
        niveaux: dict[str, list] = {niveau: [] for niveau in NIVEAUX}
        for bloc in self.blocs:
            contenu = copy.deepcopy(dict(bloc.contenu))
            if bloc.point_controle:
                contenu["cache_control"] = dict(marqueur)
            niveaux[bloc.niveau].append(contenu)
        requete: dict[str, Any] = {"model": self.modele, "max_tokens": max_tokens}
        if niveaux["outils"]:
            requete["tools"] = niveaux["outils"]
        if niveaux["systeme"]:
            requete["system"] = niveaux["systeme"]
        requete["messages"] = [{"role": "user", "content": [*niveaux["documents"], {"type": "text", "text": self.question}]}]
        return requete


class SegmentateurPrefixeCache:
    """Range un prompt du plus stable au plus variable et marque la fin de chaque niveau stable.

    Un marqueur est posé même sous la taille minimale du modèle : l'API l'ignore sans erreur, alors qu'un marqueur omis à
    cause d'une estimation trop basse ferait perdre le cache. `CachePrefixeLocalLRU`, lui, tient compte du minimum.
    `trier` range les documents par identifiant : le même corpus rendu dans un autre ordre garde ainsi le même préfixe."""

    def __init__(self, modele: str = MODELE_DEFAUT, ttl: str = "5m", *, citations: bool = True, trier: bool = True,
                 compteur: Callable[[str], int] = estimer_tokens):
        tarif_pour(modele)
        if ttl not in DUREES:
            raise ValueError(f"durée inconnue : {ttl!r} (attendu : {' ou '.join(DUREES)})")
        self.modele, self.ttl, self.citations, self.trier, self.compteur = modele, ttl, citations, trier, compteur

    def segmenter(self, question: str, *, instructions: str | Sequence[str] = (), outils: Iterable[Mapping[str, Any]] = (),
                  documents: Iterable[Document] = ()) -> Segmentation:
        """Les instructions et documents vides sont omis : l'API refuse de mettre un bloc vide en cache."""
        if not question.strip():
            raise ValueError("la question est vide")
        textes = [normaliser(t) for t in ([instructions] if isinstance(instructions, str) else instructions)]
        documents = [replace(d, texte=normaliser(d.texte)) for d in documents]
        contenus = [("outils", outil) for outil in self._outils(outils)]
        contenus += [("systeme", {"type": "text", "text": t}) for t in textes if t.strip()]
        contenus += [("documents", self._bloc_document(d))
                     for d in (_ordonner(documents) if self.trier else documents) if d.texte.strip()]
        # Un outil à chargement différé ne peut pas porter de marqueur : c'est le dernier outil ordinaire qui le reçoit.
        fins = {niveau: i for i, (niveau, contenu) in enumerate(contenus) if not contenu.get("defer_loading")}

        blocs, empreinte, cumul = [], hashlib.sha256(self.modele.encode()).hexdigest(), 0
        for i, (niveau, contenu) in enumerate(contenus):
            serie = json_canonique(contenu)
            # Activer les citations modifie le prompt système côté API : les niveaux suivants changent aussi.
            graine = f"{empreinte}|{niveau}|{self.citations and niveau != 'outils'}|{serie}"
            empreinte = hashlib.sha256(graine.encode()).hexdigest()
            tokens = 0 if contenu.get("defer_loading") else self.compteur(self._texte_facture(niveau, contenu, serie))
            cumul += tokens
            blocs.append(Bloc(niveau, contenu, empreinte, tokens, cumul, fins.get(niveau) == i))
        alertes = tuple(
            f"{bloc.niveau} : valeur volatile {trouve.group()!r}, le préfixe changera à chaque requête"
            for bloc in blocs if bloc.niveau != "documents"
            for trouve in [_RE_VOLATIL.search(json_canonique(bloc.contenu))] if trouve)
        return Segmentation(self.modele, self.ttl, tuple(blocs), question, self.compteur(question), alertes)

    @staticmethod
    def _outils(outils: Iterable[Mapping[str, Any]]) -> list[dict]:
        propres = [_canonique({cle: v for cle, v in outil.items() if cle != "cache_control"}) for outil in outils]
        return sorted(propres, key=lambda o: (bool(o.get("defer_loading")), str(o.get("name", "")), json_canonique(o)))

    def _bloc_document(self, document: Document) -> dict:
        bloc = {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": document.texte},
                "title": document.identifiant}
        if document.contexte:
            bloc["context"] = document.contexte
        if self.citations:
            bloc["citations"] = {"enabled": True}
        return bloc

    @staticmethod
    def _texte_facture(niveau: str, contenu: Mapping[str, Any], serie: str) -> str:
        if niveau == "outils":
            return serie
        if niveau == "systeme":
            return contenu["text"]
        return "\n".join(filter(None, (contenu["title"], contenu.get("context"), contenu["source"]["data"])))


# --------------------------------------------------------------------------- cache local


@dataclass(frozen=True)
class ModeleTTFT:
    """Hypothèses de latence avant le premier token. À remplacer par des mesures avant toute promesse chiffrée."""

    fixe_s: float = 0.4
    debit_froid: float = 10_000.0   # tokens par seconde, sans cache
    debit_cache: float = 200_000.0  # tokens par seconde, relus depuis le cache

    def __post_init__(self):
        if self.fixe_s < 0 or self.debit_froid <= 0 or self.debit_cache <= 0:
            raise ValueError("latence fixe négative ou débit nul")

    def secondes(self, lus: int, traites: int) -> float:
        return self.fixe_s + lus / self.debit_cache + traites / self.debit_froid


@dataclass(frozen=True)
class ResultatCache:
    """`etat` : succes (tout le préfixe relu), partiel, echec, ou non_cachable (préfixe sous le minimum du modèle)."""

    etat: str
    tokens_lus: int
    tokens_ecrits: int
    tokens_frais: int
    cout: Decimal
    cout_sans_cache: Decimal
    ttft_s: float
    ttft_sans_cache_s: float

    @property
    def economie(self) -> Decimal:
        """Négative quand la requête écrit plus qu'elle ne relit : l'écriture coûte plus cher que l'entrée ordinaire."""
        return self.cout_sans_cache - self.cout

    @property
    def acceleration_ttft(self) -> float:
        return self.ttft_sans_cache_s / self.ttft_s if self.ttft_s else 1.0


@dataclass(frozen=True)
class StatistiquesCache:
    requetes: int = 0
    succes: int = 0
    partiels: int = 0
    echecs: int = 0
    non_cachables: int = 0
    tokens_lus: int = 0        # tokens économisés : relus au tarif du cache au lieu du plein tarif
    tokens_ecrits: int = 0
    tokens_frais: int = 0
    cout: Decimal = Decimal(0)
    cout_sans_cache: Decimal = Decimal(0)
    ttft_s: float = 0.0
    ttft_sans_cache_s: float = 0.0

    @property
    def hit_rate(self) -> float:
        """Part des requêtes dont tout le préfixe a été relu."""
        return self.succes / self.requetes if self.requetes else 0.0

    @property
    def hit_rate_tokens(self) -> float:
        """Part des tokens d'entrée relus depuis le cache."""
        total = self.tokens_lus + self.tokens_ecrits + self.tokens_frais
        return self.tokens_lus / total if total else 0.0

    @property
    def economie(self) -> Decimal:
        return self.cout_sans_cache - self.cout

    @property
    def reduction_cout(self) -> float:
        return float(self.economie / self.cout_sans_cache) if self.cout_sans_cache else 0.0

    @property
    def acceleration_ttft(self) -> float:
        return self.ttft_sans_cache_s / self.ttft_s if self.ttft_s else 1.0


_COMPTEUR_ETAT = {"succes": "succes", "partiel": "partiels", "echec": "echecs", "non_cachable": "non_cachables"}


class CachePrefixeLocalLRU:
    """Reproduit les règles du cache de l'API pour prévoir ce qu'une suite de requêtes coûtera.

    Chaque entrée tient en une empreinte SHA-256 et une échéance ; aucun texte n'est gardé. Le nombre d'entrées est borné
    par `capacite`, les moins récemment utilisées partent d'abord. Une relecture prolonge l'entrée, comme sur l'API."""

    def __init__(self, capacite: int = 256, *, ttft: ModeleTTFT | None = None, horloge: Callable[[], float] = time.monotonic):
        if capacite < 1:
            raise ValueError("la capacité doit valoir au moins 1")
        self.capacite, self.ttft, self._horloge = capacite, ttft or ModeleTTFT(), horloge
        self._echeances: OrderedDict[str, float] = OrderedDict()
        self._verrou = threading.Lock()
        self._stats = StatistiquesCache()
        self.evictions = 0

    def __len__(self) -> int:
        return len(self._echeances)

    def __contains__(self, empreinte: str) -> bool:
        with self._verrou:
            return self._echeances.get(empreinte, float("-inf")) > self._horloge()

    @property
    def statistiques(self) -> StatistiquesCache:
        return self._stats

    def remettre_compteurs(self) -> None:
        """Repart de zéro pour les mesures, sans vider le cache : utile après un préchauffage."""
        with self._verrou:
            self._stats, self.evictions = StatistiquesCache(), 0

    def vider(self) -> None:
        with self._verrou:
            self._echeances.clear()

    def consulter(self, segmentation: Segmentation) -> ResultatCache:
        """Compte une requête : ce qui est relu, ce qui est écrit, ce qui est payé plein tarif, puis met le cache à jour."""
        blocs, total = segmentation.blocs, segmentation.tokens_total
        tarif = tarif_pour(segmentation.modele, total)
        points = [i for i, b in enumerate(blocs) if b.point_controle and b.tokens_cumules >= tarif.minimum]
        with self._verrou:
            maintenant = self._horloge()
            for empreinte in [e for e, echeance in self._echeances.items() if echeance <= maintenant]:
                del self._echeances[empreinte]
            trouves = set()
            for i in points:
                fenetre = range(i, max(-1, i - FENETRE_RECUL), -1)
                trouves.update([j for j in fenetre if blocs[j].empreinte in self._echeances][:1])
            lus = max((blocs[j].tokens_cumules for j in trouves), default=0)
            cachables = blocs[points[-1]].tokens_cumules if points else 0
            for i in sorted(trouves.union(points)):  # le plus long en dernier : c'est lui qui survit le mieux à l'éviction
                self._echeances[blocs[i].empreinte] = maintenant + DUREES[segmentation.ttl]
                self._echeances.move_to_end(blocs[i].empreinte)
            while len(self._echeances) > self.capacite:
                self._echeances.popitem(last=False)
                self.evictions += 1

            ecrits, frais = cachables - lus, total - cachables
            etat = ("non_cachable" if not cachables else "succes" if not ecrits else "partiel" if lus else "echec")
            resultat = ResultatCache(
                etat, lus, ecrits, frais, tarif.cout(lus, ecrits, frais, segmentation.ttl), tarif.cout(0, 0, total),
                self.ttft.secondes(lus, ecrits + frais), self.ttft.secondes(0, total))
            stats = self._stats
            cumuls = {nom: getattr(stats, nom) + getattr(resultat, nom) for nom in (
                "tokens_lus", "tokens_ecrits", "tokens_frais", "cout", "cout_sans_cache", "ttft_s", "ttft_sans_cache_s")}
            compteur = _COMPTEUR_ETAT[etat]
            self._stats = replace(stats, requetes=stats.requetes + 1, **{compteur: getattr(stats, compteur) + 1}, **cumuls)
            return resultat


# --------------------------------------------------------------------------- compression


@dataclass(frozen=True)
class Renvoi:
    """Un passage retiré de `document`, remplacé par `marque`, et lisible en entier dans `source` (index de sortie)."""

    document: int
    source: int
    marque: str
    passage: str


@dataclass(frozen=True)
class ResultatCompression:
    documents: tuple[Document, ...]
    renvois: tuple[Renvoi, ...]
    metadonnees_retirees: tuple[str, ...]
    tokens_avant: int
    tokens_apres: int

    @property
    def taux_reduction(self) -> float:
        return 1 - self.tokens_apres / self.tokens_avant if self.tokens_avant else 0.0

    def restituer(self, index: int) -> str:
        """Texte complet du document `index`, chaque renvoi remplacé par le passage qu'il désigne."""
        texte, debut, morceaux = self.documents[index].texte, 0, []
        for renvoi in (r for r in self.renvois if r.document == index):
            position = texte.index(renvoi.marque, debut)
            morceaux += [texte[debut:position], renvoi.passage]
            debut = position + len(renvoi.marque)
        return "".join(morceaux) + texte[debut:]


def compacter(texte: str) -> str:
    """Retire les blancs superflus. Citations, blocs de code, indentation et colonnes de nombres restent intacts."""

    def alleger(m: re.Match) -> str:
        if m["protege"]:
            return m[0]
        if m["vides"]:
            return "\n\n"
        if m["fin"]:
            return ""
        avant, apres = m.string[m.start() - 1:m.start()], m.string[m.end():m.end() + 1]
        if avant.isdigit() and apres.isdigit():
            return m[0]  # « 12  500 » sont deux colonnes : les rapprocher en ferait un seul nombre
        if m["invisible"]:
            return ""
        return m[0] if avant in ("", "\n") else " "

    propre = normaliser(texte)
    allege = _RE_SUPERFLU.sub(alleger, propre)
    return allege if identifiants_critiques(allege) == identifiants_critiques(propre) else propre


class CompresseurContexteSouverain:
    """Retire les passages répétés d'un chunk à l'autre et les blancs ou métadonnées superflus.

    Une phrase identique peut porter un autre fait selon son contexte (« Le montant est de 100 €. » dans deux contrats).
    Elle n'est donc jamais effacée en silence : un renvoi `[idem A : début … fin]` prend sa place. Le renvoi n'est posé qu'à
    partir de `seuil` caractères, s'il est au moins deux fois plus court que le passage, et si son début et sa fin ne
    désignent qu'un seul passage de A. Seul un chunk entièrement identique, métadonnées comprises, disparaît ; son
    identifiant rejoint `aussi_dans` du chunk gardé."""

    MOTS_EXTRAIT = 12  # au-delà, début ou fin du passage sont trop banals pour le désigner

    def __init__(self, seuil: int = 80, *, trier: bool = True, compteur: Callable[[str], int] = estimer_tokens,
                 metadonnees_superflues: Iterable[str] = METADONNEES_TECHNIQUES):
        if seuil < 1:
            raise ValueError("le seuil doit valoir au moins 1")
        self.seuil, self.trier, self.compteur = seuil, trier, compteur
        self.superflues = frozenset(cle.lower() for cle in metadonnees_superflues)

    def compresser(self, chunks: Iterable[Document]) -> ResultatCompression:
        chunks = list(chunks)
        avant = sum(self._peser(chunk) for chunk in chunks)
        retirees: set[str] = set()
        uniques = self._sans_copies([self._alleger(chunk, retirees) for chunk in chunks if chunk.texte.strip()])
        documents, renvois = self._sans_redites(uniques)
        resultat = ResultatCompression(tuple(documents), tuple(renvois), tuple(sorted(retirees)), avant,
                                       sum(self._peser(d) for d in documents))
        self._verifier(uniques, resultat)
        return resultat

    def _peser(self, document: Document) -> int:
        contexte = json.dumps(dict(document.metadonnees), ensure_ascii=False, default=str) if document.metadonnees else ""
        return self.compteur("\n".join(filter(None, (document.identifiant, contexte, document.texte))))

    def _alleger(self, chunk: Document, retirees: set[str]) -> Document:
        gardees = {}
        for cle, valeur in chunk.metadonnees.items():
            vide = valeur is None or (isinstance(valeur, (str, list, tuple, dict, set)) and not valeur)
            if vide or cle.lower() in self.superflues:
                retirees.add(cle)
            else:
                gardees[cle] = valeur
        return replace(chunk, texte=compacter(chunk.texte), metadonnees=gardees)

    def _sans_copies(self, chunks: list[Document]) -> list[Document]:
        uniques: dict[tuple[str, str], Document] = {}
        for chunk in _ordonner(chunks) if self.trier else chunks:
            cle = (chunk.texte, json_canonique(chunk.metadonnees))
            garde = uniques.setdefault(cle, chunk)
            if garde is not chunk:
                noms = dict.fromkeys((*garde.aussi_dans, chunk.identifiant, *chunk.aussi_dans))
                noms.pop(garde.identifiant, None)
                uniques[cle] = replace(garde, aussi_dans=tuple(noms))
        return list(uniques.values())

    def _sans_redites(self, documents: list[Document]) -> tuple[list[Document], list[Renvoi]]:
        decoupes = [self._decouper(d.texte) for d in documents]
        connus: dict[str, tuple[int, int]] = {}  # passage -> (document, position) de sa première apparition en clair
        textes: dict[str, str] = {}  # plusieurs chunks peuvent porter le même identifiant
        for document in documents:
            textes[document.identifiant] = textes.get(document.identifiant, "") + "\n" + document.texte
        sortie, renvois = [], []
        for i, (document, passages) in enumerate(zip(documents, decoupes, strict=True)):
            morceaux, j = [], 0
            while j < len(passages):
                source, position = connus.get(passages[j][0], (i, 0))
                fin = j + 1
                if source != i:
                    while (fin < len(passages) and connus.get(passages[fin][0]) == (source, position + fin - j)
                           and passages[fin - 1][1] == decoupes[source][position + fin - j - 1][1]):
                        fin += 1
                suite = "".join(t + s for t, s in passages[j:fin])
                separateur = passages[fin - 1][1]
                passage = suite[:len(suite) - len(separateur)]
                marque = ""
                if source != i and len(passage) >= self.seuil:
                    marque = self._marquer(documents[source].identifiant, passage, textes[documents[source].identifiant])
                if marque and 2 * len(marque) <= len(passage):
                    renvois.append(Renvoi(i, source, marque, passage))
                    morceaux.append(marque + separateur)
                else:
                    connus.setdefault(passages[j][0], (i, j))
                    morceaux.append(suite)
                j = fin
            sortie.append(replace(document, texte="".join(morceaux)))
        return sortie, renvois

    @staticmethod
    def _decouper(texte: str) -> list[tuple[str, str]]:
        """Phrases et lignes, chacune avec le séparateur qui la suit. Ni citation ni bloc de code n'est coupé."""
        passages, debut = [], 0
        for m in _RE_COUPURE.finditer(texte):
            if m["sep"]:
                passages.append((texte[debut:m.start()], m[0]))
                debut = m.end()
        return [*passages, (texte[debut:], "")] if debut < len(texte) else passages

    @classmethod
    def _marquer(cls, identifiant: str, passage: str, source: str) -> str:
        """Renvoi au plus court qui ne désigne que `passage` dans `source`, ou "" s'il n'y en a pas."""
        mots = [m.span() for m in re.finditer(r"\S+", passage)]
        plafond = min(cls.MOTS_EXTRAIT, len(mots) // 2)
        attendu = source.count(passage)
        debut = next((d for n in range(3, plafond + 1) if source.count(d := passage[:mots[n - 1][1]]) == attendu), None)
        if debut is None:
            return ""
        fin = next((f for n in range(2, plafond + 1)
                    if passage.find(f := passage[mots[-n][0]:], len(debut)) == mots[-n][0]), None)
        return f"[idem {identifiant} : {' '.join(debut.split())} … {' '.join(fin.split())}]" if fin else ""

    @staticmethod
    def _verifier(originaux: list[Document], resultat: ResultatCompression) -> None:
        for renvoi in resultat.renvois:
            if renvoi.passage not in resultat.documents[renvoi.source].texte:
                raise ErreurIntegrite(f"passage introuvable dans {resultat.documents[renvoi.source].identifiant!r}")
        for i, original in enumerate(originaux):
            if resultat.restituer(i) != original.texte:
                raise ErreurIntegrite(f"{original.identifiant!r} n'est pas restitué à l'identique")
