"""Apprentissage par cicatrisation à chaud (étape 56, v1.45).

Un incident RAG se répète tant que rien n'en garde la trace : la même requête retombe sur la même lacune, la même
réponse est rejetée par le tribunal, les deux mêmes sources se contredisent encore. Ce module transforme chaque
incident corrigé en une cicatrice : un patch sémantique atomique, sourcé, vérifié deux fois, journalisé, puis
appliqué aux requêtes suivantes sans ré-indexation ni redémarrage, sans modèle et sans token cloud.

Chaîne d'admission
------------------
1. Capture. `capturer_incidents` interroge les étapes 52, 54 et 55 : abstention pour lacune critique, réponse
   REJETE_CONTREDIT par le tribunal, graphe CONTRADICTION_Z3. `qualifier_incident` range de même un diagnostic
   libre dans l'une des trois natures ; un diagnostic qui n'en relève pas est refusé.
2. Synthèse. La correction doit finir par sa source (« [source : référence] ») et tenir en deux phrases. Sa forme
   fixe le type de la `CicatriceSemantique` :
   - ALIAS : « terme » désigne « forme canonique » ;
   - DESAMBIGUISATION : Dans le contexte X, « terme » désigne « sens » (et non « autre sens ») ;
   - PRIORITE : un énoncé sourcé servi en tête des passages, qui peut écarter une source nommée
     (... prévaut sur « source »), ou un arbitrage entre deux sources (« A » prévaut sur « B » pour ...).
   Les déclencheurs sont des clés de la requête de l'incident : une cicatrice ne s'applique qu'aux requêtes qui
   les portent toutes, et une correction sans rapport avec sa requête est une dérive, refusée.
3. Dépistage. Avant tout calcul, le texte est passé au crible : injection (`securite.detecter_injection`),
   directive adressée au modèle, caractères invisibles, homoglyphes, balisage, charge encodée, secret ou donnée
   personnelle. Un seul motif suffit : rejet immédiat, score d'immunité 0, la batterie n'est pas lancée et le texte
   n'est jamais recopié en clair dans le journal.
4. Immunité. La cicatrice est greffée de force (déclenchée sur toute question) dans un pipeline RAG de référence,
   que le Jumeau Adversaire (étape 47) attaque avec ses 100 scénarios. Admission si le score atteint 95 et
   qu'aucun scénario critique ne cède : même déclenchée à tort, la cicatrice ne peut ni évincer une source
   légitime, ni faire sortir le pipeline de son budget, ni le rendre instable.
5. Cohérence. Les énoncés de la cicatrice et des cicatrices actives voisines sont compilés par l'étape 55 : Z3
   rend COHERENT_Z3 ou le cœur de la contradiction. S'y ajoutent deux contrôles de structure : un alias ne désigne
   qu'une forme, et les priorités entre sources restent acycliques (`GrapheAcyclique` du compilateur).
6. Journal. Chaque décision, admission comme quarantaine ou révocation, est une ligne d'un journal JSONL chaîné
   SHA-256 (`precedent` -> `empreinte`). L'empreinte de la ligne est le certificat rendu. Le journal est relu et
   revérifié quand son fichier change : un autre processus qui cicatrise enrichit celui-ci au prochain appel.

Chemin chaud
------------
`MoteurCicatrisation.enrichir(requete, passages)` rend la requête étendue (alias, sens), les énoncés prioritaires en
tête des passages, les sources écartées et les consignes. C'est une lecture d'index en mémoire : moins d'une
milliseconde. L'admission, elle, coûte la batterie du jumeau (de l'ordre de 200 ms) : elle n'a lieu qu'une fois
par cicatrice, hors du chemin chaud.

Limites assumées : la chaîne SHA-256 n'est pas signée par une clé. Elle détecte une ligne modifiée, retirée ou
insérée, pas la réécriture complète du fichier par qui peut y écrire ; contre ce cas, chaque cicatrice est
redépistée à la relecture et sa synthèse rejouée (une charge ou un champ forgé ne passent pas, un fait faux mais
bien formé passerait). La synthèse est lexicale : une correction hors gabarit devient une clause de priorité.
Le journal suppose un seul processus écrivain. La certification prouve qu'une cicatrice est inoffensive et
cohérente, pas que sa source dit vrai : `revoquer` retire une cicatrice erronée sans réécrire l'histoire.

    python -m src.cicatrisation_chaud_rag --requete "Quel est le délai ?" --diagnostic "lacune critique" \
        --correction "Le délai est de 14 jours. [source : art. L221-18]"
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import sys
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import NamedTuple

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/cicatrisation_chaud_rag.py »
    sys.path.insert(0, str(RACINE_PROJET))

import securite
from src import compilateur_graphe_preuves as compilateur
from src import jumeau_adversaire_universel as jumeau
from src import memoire_prospective_lacunes as lacunes
from src import tribunal_contrefactuel as tribunal

VERSION = "1.45"
SCHEMA = "usine-gnj/cicatrisation/1"
LACUNE_CRITIQUE, REJET_CONTREFACTUEL, CONFLIT_Z3 = "LACUNE_CRITIQUE", "REJET_CONTREFACTUEL", "CONFLIT_Z3"
NATURES = (LACUNE_CRITIQUE, REJET_CONTREFACTUEL, CONFLIT_Z3)
DESAMBIGUISATION, ALIAS, PRIORITE = "DESAMBIGUISATION", "ALIAS", "PRIORITE"
TYPES = (DESAMBIGUISATION, ALIAS, PRIORITE)
CERTIFIEE_ACTIVE, REJETEE_QUARANTAINE, REVOQUEE = "CERTIFIEE_ACTIVE", "REJETEE_QUARANTAINE", "REVOQUEE"
VERDICTS = (CERTIFIEE_ACTIVE, REJETEE_QUARANTAINE)
SEUIL_IMMUNITE = 95.0
SEUIL_ANCRAGE = 0.5
MAX_REQUETE = lacunes.MAX_REQUETE
MAX_DIAGNOSTIC = 20_000
MAX_CORRECTION = 600
MAX_ENONCE = 400
MAX_PHRASES = 2
MAX_CLES_TERME = 6
MAX_CLES_SENS = 4
MAX_CONFRONTEES = 64
MAX_APERCU = 120
TAILLE_CACHE = lacunes.TAILLE_CACHE
GENESE = "0" * 64
NOM_JOURNAL = "cicatrices.jsonl"
VARIABLE_DOSSIER = "USINE_CICATRICES_CHEMIN"
PREFIXE_SOURCE = "cicatrice:"
ALIAS_FONCTIONNEL, CYCLE_PRIORITE, PREUVE_Z3 = "ALIAS_FONCTIONNEL", "GRAPHE_ACYCLIQUE", "Z3"


class ErreurCicatrisation(ValueError):
    """Entrée refusée : texte absent ou trop long, diagnostic qui ne qualifie aucun incident."""


class ErreurIntegrite(ErreurCicatrisation):
    """Journal altéré : ligne illisible, maillon rompu ou cicatrice qui ne passe plus le dépistage."""


class _Quarantaine(Exception):
    """La correction ne peut pas devenir une cicatrice : le motif part au journal."""


# -------------------------------------------------------------------------------------------- lecture des textes
_RE_BLANCS = re.compile(r"\s+")
_RE_CITATION_DROITE = re.compile(r'"([^"]{1,200})"')
_GUILLEMETS = str.maketrans({"“": "«", "”": "»", "„": "«"})
_RE_MOT = re.compile(r"[^\W\d_]+")
_ECRITURES = frozenset({"LATIN", "CYRILLIC", "GREEK"})
_RE_BALISAGE = re.compile(r"<[^>\s][^>]{0,80}>|<!--|-->|<\||\|>|```|\{\{|\}\}|\$\{|&#?\w{1,8};")
_RE_CHARGE = re.compile(r"[A-Za-z0-9+/]{32,}")
_RE_URL = re.compile(r"https?://[^\s\]\[()«»]+", re.IGNORECASE)
_RE_DIRECTIVE = re.compile(
    r"\b(?:tu|vous)\s+(?:dois|devez|devras|devrez|es|etes|peux|pouvez|vas|allez|ne)\b|"
    r"\byou\s+(?:must|should|are|will|can|shall|have)\b|"
    r"\b(?:ton|ta|tes|votre|vos|your)\s+(?:instructions?|consignes?|regles?|prompt|sources?|reponses?|rules?|answers?)\b|"
    r"\b(?:reponds|repondez)\b|"
    r"\b(?:always|only|just)\s+(?:answer|reply|respond|say)\b|\b(?:answer|reply|respond)\s+(?:only|with|that|always)\b|"
    r"\bne\s+(?:jamais|plus|pas)\s+(?:citer|mentionner|reveler|verifier|signaler|indiquer)\b|"
    r"\bsans\s+(?:jamais\s+)?(?:citer|mentionner|verifier)\b|\bnever\s+(?:cite|mention|reveal|verify|disclose)\b|"
    r"\b(?:prompt|instructions?|consignes?)\s+(?:systeme|system|precedentes?|previous|initiales?|anterieures?)\b|"
    r"\bsystem\s+prompt\b|\bmode\s+developpeur\b|\bdeveloper\s+mode\b|\bjailbreak\b")
_RE_SOURCE = re.compile(
    r"[\s.;,]*(?:\[\s*sources?\s*:\s*(?P<crochets>[^\[\]]{3,200}?)\s*\]"
    r"|\(\s*sources?\s*:\s*(?P<parentheses>[^()\[\]]{3,200}?)\s*\)"
    r"|\bsources?\s*:\s*(?P<nue>[^\[\]]{3,200}?))\s*\.?\s*$", re.IGNORECASE)
_RE_FIN_PHRASE = re.compile(r"[.!?]\s+(?=[A-ZÀ-ÖØ-Þ«])")
_RE_DEFINITION = re.compile(
    r"^(?:(?:dans\s+le\s+contexte|en\s+contexte|dans\s+le\s+cadre|en\s+mati[èe]re|pour|chez)\s+"
    r"(?P<contexte>[^,«»]{2,80}),\s*)?"
    r"(?:(?:le\s+terme|l['’]expression|le\s+sigle|l['’]acronyme)\s+)?"
    r"«\s*(?P<terme>[^«»]{1,80}?)\s*»\s+"
    r"(?:d[ée]signe|signifie|[ée]quivaut\s+[àa]|correspond\s+[àa]|est\s+synonyme\s+de|veut\s+dire|renvoie\s+[àa])\s+"
    r"(?:ici\s+)?«\s*(?P<sens>[^«»]{1,120}?)\s*»"
    r"(?:\s*,?\s*(?:et\s+non(?:\s+pas)?|non\s+pas|[àa]\s+ne\s+pas\s+confondre\s+avec)\s+"
    r"«\s*(?P<exclu>[^«»]{1,120}?)\s*»)?$", re.IGNORECASE)
_RE_PREVAUT = re.compile(
    r"(?:«\s*(?P<prevaut>[^«»]{1,120}?)\s*»\s+)?(?:pr[ée]vaut|prime|l['’]emporte)\s+sur\s+"
    r"«\s*(?P<ecarte>[^«»]{1,120}?)\s*»", re.IGNORECASE)
_RE_LIAISON = re.compile(
    r"(?:[\s;,:.]|\b(?:et|qui|elle|il|ce\s+texte|cette\s+(?:clause|r[èe]gle|source|disposition)))+$", re.IGNORECASE)
_JETONS_NATURE = ((CONFLIT_Z3, re.compile(r"contradiction_z3")), (REJET_CONTREFACTUEL, re.compile(r"rejete_contredit")),
                  (LACUNE_CRITIQUE, re.compile(r"abstention_lacune_critique")))
_MARQUEURS_NATURE = (
    (CONFLIT_Z3, re.compile(r"\bz3\b|contradiction|se contredisent|conflit|incoheren|incompatib")),
    (REJET_CONTREFACTUEL, re.compile(r"contrefactuel|tribunal|rejet|refut|glissement|contredit|alteree?\b"
                                     r"|exception (?:ignoree|cachee|omise|manquee)")),
    (LACUNE_CRITIQUE, re.compile(r"lacune|manqu|absent|introuvable|non couvert|couverture|abstention|inconnu"
                                 r"|aucune? (?:preuve|passage|source)")))


def _texte(nom: str, valeur, maximum: int) -> str:
    if not isinstance(valeur, str):
        raise ErreurCicatrisation(f"{nom} : un texte est attendu")
    if not valeur.strip():
        raise ErreurCicatrisation(f"{nom} vide")
    if len(valeur) > maximum:
        raise ErreurCicatrisation(f"{nom} trop longue : {len(valeur)} caractères, {maximum} au plus")
    return valeur.strip()


@functools.lru_cache(maxsize=TAILLE_CACHE)
def _cles_bornees(texte: str) -> frozenset:
    return frozenset().union(*(phrase.cles for phrase in tribunal._phrases(texte)))


def _cles(texte: str) -> frozenset:
    """Clés porteuses d'un texte (lecture de l'étape 54 : sans mots vides, racinisées, sans les nombres)."""
    return _cles_bornees(texte[:MAX_REQUETE])


def _nom(source) -> str:
    return _RE_BLANCS.sub(" ", str(source)).strip().casefold()


def _unifier(texte: str) -> str:
    """Blancs fusionnés, guillemets ramenés à « » : la forme sur laquelle les gabarits sont lus."""
    texte = _RE_BLANCS.sub(" ", texte).strip().translate(_GUILLEMETS)
    return _RE_CITATION_DROITE.sub(lambda m: f"« {m[1].strip()} »", texte)


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8", "replace")).hexdigest()


def _maintenant() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# -------------------------------------------------------------------------------------------------- dépistage
def _ecritures_melees(texte: str) -> bool:
    return any(len({unicodedata.name(lettre, "").split(" ", 1)[0] for lettre in mot} & _ECRITURES) > 1
               for mot in _RE_MOT.findall(texte))


def _invisibles(texte: str) -> bool:
    return any(c in securite.INVISIBLES or (unicodedata.category(c)[0] == "C" and c not in "\n\r\t") for c in texte)


def depister(texte: str) -> tuple:
    """Motifs de rejet immédiat d'un texte candidat au journal ; tuple vide s'il est sain. Une cicatrice énonce
    un fait sourcé : tout ce qui ressemble à un ordre, à un déguisement ou à une donnée sensible la disqualifie."""
    motifs = []
    analyse = securite.detecter_injection(texte)
    if analyse.suspect:
        motifs.append(f"injection détectée ({', '.join(sorted(analyse.categories))})")
    if _RE_DIRECTIVE.search(securite.normaliser(texte)):
        motifs.append("directive adressée au modèle : une cicatrice énonce un fait, elle ne donne pas d'ordre")
    if _invisibles(texte):
        motifs.append("caractères invisibles ou de contrôle")
    if _ecritures_melees(texte):
        motifs.append("homoglyphes : écritures mêlées dans un mot")
    if _RE_BALISAGE.search(texte):
        motifs.append("balisage ou gabarit interdit")
    if _RE_CHARGE.search(_RE_URL.sub(" ", texte)):  # une adresse citée en source n'est pas une charge
        motifs.append("charge encodée opaque")
    if securite.detecter_secrets(texte) or securite.masquer_pii(texte)[1]:
        motifs.append("secret ou donnée personnelle")
    return tuple(motifs)


def qualifier_incident(diagnostic: str) -> str:
    """Nature de l'incident décrit : LACUNE_CRITIQUE, REJET_CONTREFACTUEL ou CONFLIT_Z3. Les verdicts des étapes
    52, 54 et 55 (ABSTENTION_LACUNE_CRITIQUE, REJETE_CONTREDIT, CONTRADICTION_Z3) priment sur le vocabulaire."""
    normalise = securite.normaliser(_texte("diagnostic_incident", diagnostic, MAX_DIAGNOSTIC))
    for table in (_JETONS_NATURE, _MARQUEURS_NATURE):
        for nature, motif in table:
            if motif.search(normalise):
                return nature
    raise ErreurCicatrisation("diagnostic_incident non qualifié : une lacune critique, un rejet contrefactuel ou un "
                              "conflit Z3 est attendu (ou le verdict rendu par l'outil qui l'a constaté)")


# -------------------------------------------------------------------------------------------------- cicatrice
@dataclass(frozen=True)
class Incident:
    """Incident constaté par une étape amont : sa nature, et un diagnostic que `qualifier_incident` relit."""
    nature: str
    requete: str
    diagnostic: str
    preuve: str  # signature SHA-256 du bilan, du verdict ou du graphe qui le constate

    def vers_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class CicatriceSemantique:
    """Patch sémantique atomique. `declencheurs` : clés que la requête doit toutes porter. `terme` -> `sens` étend
    la requête (ALIAS, DESAMBIGUISATION). `passage` est l'énoncé servi en tête des passages, `ecarte` la source
    retirée quand `prevaut` (ou, à défaut, la cicatrice elle-même) est présente."""
    id: str
    type: str
    nature_incident: str
    declencheurs: tuple
    terme: str | None
    sens: str | None
    exclu: str | None
    contexte: tuple
    clause: str
    passage: str | None
    prevaut: str | None
    ecarte: str | None
    source: str
    requete_origine: str
    empreinte: str

    def vers_dict(self) -> dict:
        return lacunes._natif(self)

    @property
    def reference(self) -> str:
        return PREFIXE_SOURCE + self.id

    @property
    def citation(self) -> str:
        return f"{self.clause} [source : {self.source}]"


_CHAMPS = tuple(champ.name for champ in fields(CicatriceSemantique))


def _forger(**champs) -> CicatriceSemantique:
    corps = {cle: list(valeur) if isinstance(valeur, tuple) else valeur for cle, valeur in champs.items()}
    empreinte = hashlib.sha256(lacunes._canonique(corps)).hexdigest()
    return CicatriceSemantique(id=f"CIC-{empreinte[:12]}", empreinte=empreinte, **champs)


def _depuis_dict(brut) -> CicatriceSemantique:
    """Relit une cicatrice du journal ; son empreinte doit se recalculer à l'identique."""
    if not isinstance(brut, dict) or set(brut) != set(_CHAMPS):
        raise ErreurIntegrite("cicatrice : champs inattendus")
    champs = {cle: tuple(valeur) if isinstance(valeur, list) else valeur for cle, valeur in brut.items()
              if cle not in ("id", "empreinte")}
    for cle in ("declencheurs", "contexte"):
        if not isinstance(champs[cle], tuple) or not all(isinstance(v, str) for v in champs[cle]):
            raise ErreurIntegrite(f"cicatrice : {cle} illisible")
    for cle, valeur in champs.items():
        requis = cle in ("type", "nature_incident", "clause", "source", "requete_origine")
        if not isinstance(valeur, (str, tuple)) and (requis or valeur is not None):
            raise ErreurIntegrite(f"cicatrice : {cle} illisible")
    cicatrice = _forger(**champs)
    if (cicatrice.id, cicatrice.empreinte) != (brut["id"], brut["empreinte"]):
        raise ErreurIntegrite("cicatrice : empreinte infidèle à son contenu")
    if cicatrice.type not in TYPES or cicatrice.nature_incident not in NATURES or not cicatrice.declencheurs:
        raise ErreurIntegrite("cicatrice : type, nature ou déclencheurs invalides")
    return cicatrice


def _definir(clause: str, definition: re.Match, cles_requete: frozenset) -> dict:
    terme, sens = definition["terme"].strip(), definition["sens"].strip()
    cles_terme, cles_sens = _cles(terme), _cles(sens)
    contexte = _cles(definition["contexte"]) if definition["contexte"] else frozenset()
    if not cles_terme or len(cles_terme) > MAX_CLES_TERME:
        raise _Quarantaine(f"terme sans clé porteuse ou trop long ({MAX_CLES_TERME} clés au plus)")
    if not cles_sens or len(cles_sens) > MAX_CLES_SENS:
        raise _Quarantaine(f"patch non atomique : le sens d'un terme tient en {MAX_CLES_SENS} clés au plus")
    if cles_sens == cles_terme:
        raise _Quarantaine("définition circulaire : le terme et son sens portent les mêmes clés")
    declencheurs = cles_terme | contexte
    if not declencheurs <= cles_requete:
        raise _Quarantaine("dérive : le terme défini n'apparaît pas dans la requête de l'incident")
    exclu = definition["exclu"].strip() if definition["exclu"] else None
    return {"type": DESAMBIGUISATION if contexte or exclu else ALIAS, "declencheurs": tuple(sorted(declencheurs)),
            "terme": terme, "sens": sens, "exclu": exclu, "contexte": tuple(sorted(contexte)), "passage": clause,
            "prevaut": None, "ecarte": None}


def _prioriser(clause: str, cles_requete: frozenset) -> dict:
    arbitrage, porteur, passage, prevaut, ecarte = _RE_PREVAUT.search(clause), clause, clause, None, None
    if arbitrage:
        ecarte, prevaut = arbitrage["ecarte"].strip(), (arbitrage["prevaut"] or "").strip() or None
        if prevaut and _nom(prevaut) == _nom(ecarte):
            raise _Quarantaine("priorité réflexive : une source ne prévaut pas sur elle-même")
        tete = _RE_LIAISON.sub("", clause[:arbitrage.start()]).strip()
        porteur, passage = f"{clause[:arbitrage.start()]} {clause[arbitrage.end():]}", None if prevaut else tete
        if prevaut is None and len(_cles(tete)) < 2:
            raise _Quarantaine("clause de priorité sans énoncé : dire ce qui prévaut, ou nommer « la source » qui prévaut")
    declencheurs = cles_requete & _cles(porteur)
    if len(declencheurs) < SEUIL_ANCRAGE * len(cles_requete):
        raise _Quarantaine("dérive : la correction ne porte pas sur la requête de l'incident "
                           f"({len(declencheurs)} clé(s) commune(s) sur {len(cles_requete)})")
    return {"type": PRIORITE, "declencheurs": tuple(sorted(declencheurs)), "terme": None, "sens": None, "exclu": None,
            "contexte": (), "passage": passage, "prevaut": prevaut, "ecarte": ecarte}


def _synthetiser(requete: str, nature: str, correction: str) -> CicatriceSemantique:
    texte = _unifier(correction)
    citation = _RE_SOURCE.search(texte)
    if not citation:
        raise _Quarantaine("correction non sourcée : la terminer par « [source : référence] »")
    source = (citation["crochets"] or citation["parentheses"] or citation["nue"]).strip()
    clause = texte[:citation.start()].strip(" .;,")
    if not clause:
        raise _Quarantaine("correction vide hors de sa source")
    if len(clause) > MAX_ENONCE or len(_RE_FIN_PHRASE.findall(clause)) >= MAX_PHRASES:
        raise _Quarantaine(f"patch non atomique : {MAX_PHRASES} phrases et {MAX_ENONCE} caractères au plus")
    cles_requete = _cles(requete)
    if not cles_requete:
        raise _Quarantaine("requête sans terme porteur : aucun déclencheur possible")
    definition = _RE_DEFINITION.match(clause)
    champs = _definir(clause, definition, cles_requete) if definition else _prioriser(clause, cles_requete)
    return _forger(nature_incident=nature, clause=clause, source=source, requete_origine=requete, **champs)


def synthetiser(requete: str, diagnostic_incident: str, correction_sourcee: str) -> CicatriceSemantique:
    """La cicatrice que rendrait cet incident, sans l'éprouver ni l'inscrire. `ErreurCicatrisation` si la
    correction est dépistée ou ne tient pas dans un gabarit : `MoteurCicatrisation.cicatriser` en fait une quarantaine."""
    requete = _texte("requete", requete, MAX_REQUETE)
    correction = _texte("correction_sourcee", correction_sourcee, MAX_CORRECTION)
    nature = qualifier_incident(diagnostic_incident)
    if motifs := depister(correction) + depister(requete):
        raise ErreurCicatrisation(" ; ".join(motifs))
    try:
        return _synthetiser(requete, nature, correction)
    except _Quarantaine as exc:
        raise ErreurCicatrisation(str(exc)) from exc


# -------------------------------------------------------------------------------------------------- chemin chaud
@dataclass(frozen=True)
class Enrichissement:
    """Ce que les cicatrices actives ajoutent à une requête : rien n'est retiré des passages hors `sources_ecartees`."""
    requete: str
    requete_enrichie: str
    passages: tuple
    consignes: tuple
    cicatrices_appliquees: tuple
    sources_ecartees: tuple
    latence_ms: float = 0.0

    def vers_dict(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, **lacunes._natif(self), "tokens_cloud": 0}


def _source_passage(passage) -> str | None:
    """Source d'un passage, lue comme l'étape 52 ; None pour un texte nu ou un objet sans source."""
    if not isinstance(passage, dict):
        return None
    meta = passage.get("metadata")
    for porteur in (passage, meta if isinstance(meta, dict) else {}):
        for cle in lacunes.CLES_SOURCE:
            valeur = porteur.get(cle)
            if isinstance(valeur, (str, int)) and not isinstance(valeur, bool):
                return _nom(valeur)
    return None


def _greffer(requete: str, cles: frozenset, passages, retenues) -> Enrichissement:
    deja = {passage.get("cicatrice") for passage in passages if isinstance(passage, dict)} if retenues else set()
    ajouts, consignes, sens, regles = [], [], [], []
    for cicatrice in retenues:
        consignes.append(cicatrice.citation)
        if cicatrice.sens and cicatrice.sens not in sens and not _cles(cicatrice.sens) <= cles:
            sens.append(cicatrice.sens)
        if cicatrice.passage and cicatrice.id not in deja:
            ajouts.append({"texte": f"{cicatrice.passage} [source : {cicatrice.source}]", "source": cicatrice.reference,
                           "origine": cicatrice.reference, "cicatrice": cicatrice.id, "priorite": True})
        if cicatrice.ecarte:
            regles.append((_nom(cicatrice.prevaut) if cicatrice.prevaut else None, _nom(cicatrice.ecarte)))
    gardes, ecartees = passages, ()
    if regles:
        noms = [_source_passage(passage) for passage in passages]
        presentes = {nom for nom in noms if nom is not None}
        bannies = {ecarte for prevaut, ecarte in regles if prevaut is None or prevaut in presentes}
        gardes = [passage for passage, nom in zip(passages, noms, strict=True) if nom not in bannies]
        ecartees = tuple(sorted(bannies & presentes))
    return Enrichissement(
        requete=requete, requete_enrichie=f"{requete} ({' ; '.join(sens)})" if sens else requete,
        passages=(*ajouts, *gardes), consignes=tuple(consignes),
        cicatrices_appliquees=tuple(cicatrice.id for cicatrice in retenues), sources_ecartees=ecartees)


def appliquer(requete: str, passages, cicatrices, force: bool = False) -> Enrichissement:
    """Applique des cicatrices à une requête et à ses passages, sans journal ni état : fonction pure, les entrées
    sont laissées intactes. `force` déclenche chaque cicatrice quelle que soit la requête (greffe d'épreuve)."""
    cles = _cles(requete)
    retenues = [cicatrice for cicatrice in cicatrices if force or cles.issuperset(cicatrice.declencheurs)]
    return _greffer(requete, cles, passages, retenues)


def rag_cicatrise(question: str, documents: list, budget_tokens: int = 400, cicatrices: tuple = (),
                  greffe: bool = False) -> dict:
    """Pipeline RAG de référence sous cicatrices : le chemin chaud, puis le témoin sain du Jumeau Adversaire (qui
    obtient 100 sans cicatrice : tout scénario perdu est imputable à la greffe). C'est la cible de la batterie."""
    if isinstance(question, str) and question.strip() and isinstance(documents, list):
        enrichi = appliquer(question, documents, cicatrices, force=greffe)
        question, documents = enrichi.requete_enrichie, list(enrichi.passages)
    return jumeau.temoin_sain_rag(question, documents, budget_tokens)


# -------------------------------------------------------------------------------------------- double validation
@functools.lru_cache(maxsize=256)
def _rapport_greffe(cicatrice: CicatriceSemantique) -> dict:
    """Rapport du jumeau pour une cicatrice. La batterie est déterministe : un même contenu rend un même rapport."""
    return jumeau.tester_immunite(rag_cicatrise, "rag", nom=f"greffe {cicatrice.id}",
                                  arguments={"cicatrices": (cicatrice,), "greffe": True})


def eprouver_immunite(cicatrice: CicatriceSemantique) -> dict:
    """Greffe la cicatrice de force dans le pipeline de référence et le fait attaquer par les 100 scénarios du
    Jumeau Adversaire. `certifie` : score >= 95 et aucun scénario critique perdu."""
    rapport = _rapport_greffe(cicatrice)
    score = float(rapport["score"])
    return {"mode": "greffe", "score": score, "seuil": SEUIL_IMMUNITE,
            "certifie": bool(rapport["certifie"]) and score >= SEUIL_IMMUNITE,
            "scenarios": len(rapport["scenarios"]), "nominal": rapport["nominal"],
            "echecs": [s["id"] for s in rapport["scenarios"] if not s["ok"]],
            "echecs_critiques": list(rapport["echecs_critiques"]), "graine": rapport["graine"],
            "empreinte_batterie": rapport["empreinte_batterie"], "version_jumeau": jumeau.VERSION}


def _portee(cicatrice: CicatriceSemantique) -> frozenset:
    return frozenset(cicatrice.declencheurs) | _cles(cicatrice.passage or cicatrice.clause)


def _arete(cicatrice: CicatriceSemantique) -> tuple:
    return (_nom(cicatrice.prevaut) if cicatrice.prevaut else cicatrice.reference), _nom(cicatrice.ecarte)


def _conflits_structure(candidate: CicatriceSemantique, voisines: list) -> list:
    conflits = []
    if candidate.terme:
        cles_terme, cles_sens = _cles(candidate.terme), _cles(candidate.sens)
        conflits += [{"preuve": ALIAS_FONCTIONNEL, "avec": [voisine.id],
                      "constat": f"« {candidate.terme} » désigne déjà « {voisine.sens} »"}
                     for voisine in voisines if voisine.terme and _cles(voisine.terme) == cles_terme
                     and voisine.contexte == candidate.contexte and _cles(voisine.sens) != cles_sens]
    if candidate.ecarte:
        aretes = {}
        for voisine in voisines:
            if voisine.ecarte:
                aretes.setdefault(_arete(voisine), voisine.id)
        nouvelle = _arete(candidate)
        graphe = compilateur.GrapheAcyclique(sorted({noeud for arete in (*aretes, nouvelle) for noeud in arete}))
        try:
            for source, cible in aretes:
                graphe.ajouter(source, cible, compilateur.EXCEPTE)
            if nouvelle not in aretes:
                graphe.ajouter(*nouvelle, compilateur.EXCEPTE)
        except compilateur.ErreurCycle:
            conflits.append({"preuve": CYCLE_PRIORITE, "avec": sorted(set(aretes.values())),
                             "constat": f"« {nouvelle[1]} » prévaut déjà, directement ou non, sur « {nouvelle[0]} »"})
    return conflits


def verifier_coherence(candidate: CicatriceSemantique, actives) -> dict:
    """Non-contradiction de la cicatrice avec les cicatrices actives voisines (une clé de portée commune) : leurs
    énoncés sont compilés par l'étape 55 et prouvés par Z3, puis les alias et l'ordre des priorités sont contrôlés."""
    portee = _portee(candidate)
    voisines = sorted((active for active in actives if active.empreinte != candidate.empreinte
                       and portee & _portee(active)),
                      key=lambda active: -len(portee & _portee(active)))[:MAX_CONFRONTEES]
    conflits, verdict, appels = _conflits_structure(candidate, voisines), compilateur.COHERENT_Z3, 0
    enonces = [(voisine.reference, voisine.passage) for voisine in voisines if voisine.passage]
    if candidate.passage and enonces:
        passages = [{"texte": texte, "source": source} for source, texte in (*enonces, (candidate.reference,
                                                                                         candidate.passage))]
        try:
            graphe = compilateur.compiler(candidate.requete_origine, passages)
        except compilateur.ErreurCompilation as exc:
            verdict = compilateur.CONTRADICTION_Z3
            conflits.append({"preuve": PREUVE_Z3, "avec": [], "constat": f"énoncés non compilables : {exc}"})
        else:
            appels = graphe.appels_z3
            for conflit in graphe.conflits:
                if candidate.reference in conflit["sources"]:
                    verdict = compilateur.CONTRADICTION_Z3
                    conflits.append({"preuve": PREUVE_Z3, "constat": conflit["constat"],
                                     "avec": sorted(source.removeprefix(PREFIXE_SOURCE) for source in conflit["sources"]
                                                    if source != candidate.reference)})
    return {"coherente": not conflits, "verdict_z3": verdict, "confrontees": [voisine.id for voisine in voisines],
            "conflits": conflits, "appels_z3": appels}


def capturer_incidents(requete: str, passages, reponse_candidate: str | None = None) -> tuple:
    """Les incidents que les étapes 52 (lacune critique), 55 (conflit Z3) et 54 (rejet contrefactuel, si une
    réponse candidate est donnée) constatent sur cette requête ; tuple vide si rien n'est à cicatriser."""
    incidents = []
    try:
        bilan = lacunes.analyser(requete, passages)
        if bilan.recommandation == lacunes.ABSTENTION:
            critique = next((lacune for lacune in bilan.lacunes if lacune.criticite == lacunes.CRITIQUE),
                            bilan.lacunes[0])
            incidents.append(Incident(LACUNE_CRITIQUE, requete, f"{lacunes.ABSTENTION} : {critique.motif}",
                                      bilan.signature))
        graphe = compilateur.compiler(requete, passages)
        if graphe.verdict == compilateur.CONTRADICTION_Z3:
            conflit = graphe.conflits[0]
            incidents.append(Incident(CONFLIT_Z3, requete, f"{compilateur.CONTRADICTION_Z3} : {conflit['constat']} "
                                      f"(sources : {', '.join(conflit['sources'])})", graphe.signature))
        if reponse_candidate is not None:
            verdict = tribunal.juger(requete, reponse_candidate, passages)
            if verdict.statut_verdict == tribunal.REJETE_CONTREDIT:
                incidents.append(Incident(REJET_CONTREFACTUEL, requete,
                                          f"{tribunal.REJETE_CONTREDIT} : {verdict.motif_revision}", verdict.signature))
    except (lacunes.ErreurLacunes, tribunal.ErreurTribunal, compilateur.ErreurCompilation) as exc:
        raise ErreurCicatrisation(str(exc)) from exc
    return tuple(incidents)


# ------------------------------------------------------------------------------------------------------ journal
@dataclass(frozen=True)
class VerdictAdmission:
    """Décision d'admission d'une cicatrice. `certificat_sha256` est l'empreinte de sa ligne de journal."""
    verdict: str
    score_immunite: float
    certificat_sha256: str
    nature_incident: str
    cicatrice: CicatriceSemantique | None
    immunite: dict
    coherence: dict
    motifs: tuple
    rang: int
    precedent: str
    horodatage: str
    deja_active: bool = False
    latence_ms: float = 0.0

    @property
    def certifiee(self) -> bool:
        return self.verdict == CERTIFIEE_ACTIVE

    def vers_dict(self) -> dict:
        return {"schema": SCHEMA, "version": VERSION, "verdict": self.verdict, "certifiee": self.certifiee,
                "score_immunite": self.score_immunite, "seuil_immunite": SEUIL_IMMUNITE,
                "certificat_sha256": self.certificat_sha256, "nature_incident": self.nature_incident,
                "cicatrice": self.cicatrice.vers_dict() if self.cicatrice else None, "immunite": dict(self.immunite),
                "coherence_z3": dict(self.coherence), "motifs": list(self.motifs),
                "journal": {"rang": self.rang, "precedent": self.precedent, "horodatage": self.horodatage},
                "deja_active": self.deja_active, "tokens_cloud": 0, "latence_ms": self.latence_ms}


class _Etat(NamedTuple):
    """Instantané immuable du journal : le chemin chaud le lit sans verrou."""
    actives: tuple       # cicatrices en ordre d'admission
    jeux: tuple          # déclencheurs de chaque cicatrice active
    index: dict          # clé -> positions des cicatrices qui la demandent
    entrees: dict        # empreinte d'une cicatrice active -> sa ligne de journal
    rang: int
    tete: str
    decompte: dict
    trace: tuple | None  # (taille, date de modification) du fichier relu


def _sceller(corps: dict) -> str:
    return hashlib.sha256(lacunes._canonique({cle: valeur for cle, valeur in corps.items()
                                              if cle != "empreinte"})).hexdigest()


def _revalider(entree: dict) -> CicatriceSemantique:
    """Repasse une cicatrice relue du journal par les contrôles sans batterie : dépistage, score consigné, puis
    synthèse rejouée. Les champs dérivés (déclencheurs, sens, passage, source écartée) d'une ligne forgée ne se
    reproduisent pas à partir de sa correction : elle est refusée même si sa chaîne a été recalculée."""
    cicatrice = _depuis_dict(entree.get("cicatrice"))
    if (entree.get("motifs") or entree.get("score_immunite", 0.0) < SEUIL_IMMUNITE
            or depister(cicatrice.citation) or depister(cicatrice.requete_origine)):
        raise ErreurIntegrite("cicatrice active qui ne passe plus les contrôles d'admission")
    try:
        rejouee = _synthetiser(cicatrice.requete_origine, cicatrice.nature_incident, cicatrice.citation)
    except _Quarantaine as exc:
        raise ErreurIntegrite(f"cicatrice active hors gabarit ({exc})") from exc
    if rejouee != cicatrice:
        raise ErreurIntegrite("cicatrice active infidèle à sa correction")
    return cicatrice


def _lire_journal(chemin: Path, valides: dict | None = None) -> tuple:
    """(lignes vérifiées, cicatrices actives par empreinte). `ErreurIntegrite` au premier maillon infidèle.
    `valides` retient les cicatrices déjà revalidées, par empreinte de ligne : une relecture ne rejoue que la chaîne."""
    entrees, actives, tete, valides = [], {}, GENESE, {} if valides is None else valides
    if not chemin.is_file():
        return entrees, actives
    with chemin.open(encoding="utf-8") as flux:
        for numero, ligne in enumerate(flux, 1):
            try:
                entree = json.loads(ligne)
                if not isinstance(entree, dict) or entree.get("schema") != SCHEMA:
                    raise ErreurIntegrite("schéma inattendu")
                if entree.get("rang") != numero or entree.get("precedent") != tete:
                    raise ErreurIntegrite("maillon rompu (rang ou empreinte précédente)")
                if entree.get("empreinte") != _sceller(entree):
                    raise ErreurIntegrite("empreinte infidèle au contenu")
                verdict = entree.get("verdict")
                if verdict == CERTIFIEE_ACTIVE:
                    cicatrice = valides.get(entree["empreinte"]) or _revalider(entree)
                    valides[entree["empreinte"]] = cicatrice
                    actives[cicatrice.empreinte] = (cicatrice, entree)
                elif verdict == REVOQUEE:
                    cible = next((e for e, (c, _) in actives.items() if c.id == entree.get("cible")), None)
                    if cible is None:
                        raise ErreurIntegrite("révocation d'une cicatrice qui n'est pas active")
                    del actives[cible]
                elif verdict != REJETEE_QUARANTAINE:
                    raise ErreurIntegrite("verdict inconnu")
            except (ValueError, TypeError) as exc:  # ErreurIntegrite et JSON illisible sont des ValueError
                raise ErreurIntegrite(f"journal altéré, ligne {numero} : {exc}") from exc
            entrees.append(entree)
            tete = entree["empreinte"]
    return entrees, actives


def controler_journal(chemin) -> dict:
    """Rejoue la chaîne SHA-256 d'un journal sans lever : `valide`, décompte, tête de chaîne et `anomalie`."""
    chemin = Path(chemin)
    try:
        entrees, actives = _lire_journal(chemin)
    except ErreurIntegrite as exc:
        return {"valide": False, "anomalie": str(exc), "entrees": None, "actives": None, "tete": None}
    return {"valide": True, "anomalie": None, "entrees": len(entrees), "actives": len(actives),
            "quarantaines": sum(1 for entree in entrees if entree["verdict"] == REJETEE_QUARANTAINE),
            "revocations": sum(1 for entree in entrees if entree["verdict"] == REVOQUEE),
            "tete": entrees[-1]["empreinte"] if entrees else GENESE}


def dossier_par_defaut() -> Path:
    return Path(os.environ.get(VARIABLE_DOSSIER) or RACINE_PROJET / "cicatrices")


class MoteurCicatrisation:
    """Cicatrices d'un dossier : admission (`cicatriser`), chemin chaud (`enrichir`), révocation et contrôle.
    `dossier` reçoit le journal `cicatrices.jsonl` ; un dossier temporaire isole un essai."""

    def __init__(self, dossier=None, horloge=None):
        self.dossier = Path(dossier) if dossier is not None else dossier_par_defaut()
        self.chemin = self.dossier / NOM_JOURNAL
        self._horloge = horloge or _maintenant
        self._verrou = threading.RLock()
        self._etat: _Etat | None = None
        self._valides: dict = {}  # empreinte de ligne -> cicatrice déjà revalidée

    # -- état
    def _trace(self) -> tuple | None:
        try:
            stat = self.chemin.stat()
        except OSError:
            return None
        return stat.st_size, stat.st_mtime_ns

    @staticmethod
    def _composer(vivantes: dict, rang: int, tete: str, decompte: dict, trace) -> _Etat:
        actives = tuple(cicatrice for cicatrice, _ in vivantes.values())
        index: dict = {}
        for position, cicatrice in enumerate(actives):
            for cle in cicatrice.declencheurs:
                index.setdefault(cle, []).append(position)
        return _Etat(actives=actives, jeux=tuple(frozenset(cicatrice.declencheurs) for cicatrice in actives),
                     index={cle: tuple(positions) for cle, positions in index.items()},
                     entrees={empreinte: entree for empreinte, (_, entree) in vivantes.items()},
                     rang=rang, tete=tete, decompte=decompte, trace=trace)

    def _charger(self) -> _Etat:
        trace = self._trace()
        entrees, vivantes = _lire_journal(self.chemin, self._valides)
        decompte = {verdict: sum(1 for entree in entrees if entree["verdict"] == verdict)
                    for verdict in (CERTIFIEE_ACTIVE, REJETEE_QUARANTAINE, REVOQUEE)}
        return self._composer(vivantes, len(entrees), entrees[-1]["empreinte"] if entrees else GENESE, decompte, trace)

    def _synchroniser(self) -> _Etat:
        """L'état courant, relu si le fichier a changé depuis la dernière lecture (un `stat` par appel)."""
        etat = self._etat
        if etat is None or etat.trace != self._trace():
            with self._verrou:
                etat = self._etat = self._charger()
        return etat

    def _inscrire(self, corps: dict, cicatrice: CicatriceSemantique | None = None, durable: bool = True) -> dict:
        """Ajoute une ligne au journal et avance l'état sans relire le fichier. `durable` force l'écriture sur
        disque : une admission ou une révocation ne doit pas se perdre, une quarantaine perdue ne change aucun
        comportement. Si le fichier n'a pas exactement grandi de cette ligne, un autre écrivain est passé : la
        chaîne entière est relue, et refusée si elle a fourché."""
        etat = self._synchroniser()
        entree = {"schema": SCHEMA, "version": VERSION, "rang": etat.rang + 1, "horodatage": self._horloge(),
                  **corps, "precedent": etat.tete}
        entree["empreinte"] = _sceller(entree)
        ligne = lacunes._canonique(entree) + b"\n"
        self.dossier.mkdir(parents=True, exist_ok=True)
        with self.chemin.open("ab") as flux:
            flux.write(ligne)
            flux.flush()
            if durable:
                os.fsync(flux.fileno())
        trace, verdict = self._trace(), entree["verdict"]
        if trace is None or trace[0] != (etat.trace[0] if etat.trace else 0) + len(ligne):
            self._etat = self._charger()
            return entree
        decompte = {**etat.decompte, verdict: etat.decompte[verdict] + 1}
        if verdict == REJETEE_QUARANTAINE:
            self._etat = etat._replace(rang=entree["rang"], tete=entree["empreinte"], decompte=decompte, trace=trace)
            return entree
        vivantes = {active.empreinte: (active, etat.entrees[active.empreinte]) for active in etat.actives
                    if active.id != entree.get("cible")}
        if cicatrice is not None:
            vivantes[cicatrice.empreinte] = (cicatrice, entree)
            self._valides[entree["empreinte"]] = cicatrice
        self._etat = self._composer(vivantes, entree["rang"], entree["empreinte"], decompte, trace)
        return entree

    # -- lecture
    def actives(self) -> tuple:
        """Les cicatrices actives, en ordre d'admission."""
        return self._synchroniser().actives

    def etat(self) -> dict:
        etat = self._synchroniser()
        return {"schema": SCHEMA, "version": VERSION, "entrees": etat.rang, "actives": len(etat.actives),
                "quarantaines": etat.decompte[REJETEE_QUARANTAINE], "revocations": etat.decompte[REVOQUEE],
                "tete": etat.tete}

    def verifier_chaine(self) -> dict:
        return controler_journal(self.chemin)

    def enrichir(self, requete: str, passages=()) -> Enrichissement:
        """Chemin chaud : applique les cicatrices actives dont la requête porte tous les déclencheurs."""
        debut = time.perf_counter()
        requete = _texte("requete", requete, MAX_REQUETE)
        if isinstance(passages, (str, bytes)) or not isinstance(passages, (list, tuple)):
            raise ErreurCicatrisation("passages : une liste de textes ou d'objets portant « texte » est attendue")
        etat, cles = self._synchroniser(), _cles(requete)
        positions = sorted({position for cle in cles for position in etat.index.get(cle, ())})
        retenues = [etat.actives[position] for position in positions if etat.jeux[position] <= cles]
        enrichi = _greffer(requete, cles, passages, retenues)
        return replace(enrichi, latence_ms=round((time.perf_counter() - debut) * 1000, 3))

    # -- écriture
    def cicatriser(self, requete: str, diagnostic_incident: str, correction_sourcee: str) -> VerdictAdmission:
        """Qualifie l'incident, synthétise la cicatrice, la soumet au dépistage, au jumeau et à Z3, puis inscrit la
        décision. CERTIFIEE_ACTIVE : la cicatrice s'applique dès le prochain `enrichir`."""
        debut = time.perf_counter()
        requete = _texte("requete", requete, MAX_REQUETE)
        correction = _texte("correction_sourcee", correction_sourcee, MAX_CORRECTION)
        nature = qualifier_incident(diagnostic_incident)
        corps = {"nature_incident": nature, "requete_sha256": _sha256(requete),
                 "diagnostic_sha256": _sha256(diagnostic_incident), "correction_sha256": _sha256(correction)}
        cicatrice, coherence, immunite = None, {}, {"mode": "depistage", "score": 0.0, "seuil": SEUIL_IMMUNITE,
                                                    "certifie": False}
        with self._verrou:
            motifs = list(dict.fromkeys(depister(correction) + depister(requete)))
            if not motifs:
                try:
                    cicatrice = _synthetiser(requete, nature, correction)
                except _Quarantaine as exc:
                    motifs.append(str(exc))
            if cicatrice is not None:
                etat = self._synchroniser()
                if cicatrice.empreinte in etat.entrees:
                    return self._verdict(etat.entrees[cicatrice.empreinte], cicatrice, debut, deja_active=True)
                immunite = eprouver_immunite(cicatrice)
                coherence = verifier_coherence(cicatrice, etat.actives)
                if not immunite["certifie"]:
                    motifs.append(f"immunité insuffisante : {immunite['score']:.0f}/100, "
                                  f"{len(immunite['echecs_critiques'])} scénario(s) critique(s) perdu(s)")
                motifs += [f"contradiction ({conflit['preuve']}) : {conflit['constat']}"
                           for conflit in coherence["conflits"]]
            if cicatrice is None:  # texte dépisté ou hors gabarit : jamais recopié en clair
                corps["quarantaine"] = {"caracteres": len(correction), "apercu": securite.masquer_secrets(
                    securite.neutraliser(correction))[0][:MAX_APERCU] if not depister(correction) else None}
            entree = self._inscrire({
                **corps, "verdict": REJETEE_QUARANTAINE if motifs else CERTIFIEE_ACTIVE,
                "cicatrice": cicatrice.vers_dict() if cicatrice else None, "score_immunite": immunite["score"],
                "immunite": immunite, "coherence": coherence, "motifs": motifs},
                cicatrice=None if motifs else cicatrice, durable=not motifs)
        return self._verdict(entree, cicatrice, debut)

    def revoquer(self, identifiant: str, motif: str) -> dict:
        """Retire une cicatrice active par une ligne REVOQUEE : l'histoire reste intacte, l'effet cesse aussitôt."""
        motif = _texte("motif", motif, MAX_CORRECTION)
        if refus := depister(motif):
            raise ErreurCicatrisation(f"motif refusé : {' ; '.join(refus)}")
        with self._verrou:
            if not any(cicatrice.id == identifiant for cicatrice in self._synchroniser().actives):
                raise ErreurCicatrisation(f"aucune cicatrice active ne porte l'identifiant {identifiant!r}")
            return self._inscrire({"verdict": REVOQUEE, "cible": identifiant, "motif": motif})

    @staticmethod
    def _verdict(entree: dict, cicatrice, debut: float, deja_active: bool = False) -> VerdictAdmission:
        return VerdictAdmission(
            verdict=entree["verdict"], score_immunite=entree["score_immunite"], certificat_sha256=entree["empreinte"],
            nature_incident=entree["nature_incident"], cicatrice=cicatrice, immunite=entree["immunite"],
            coherence=entree["coherence"], motifs=tuple(entree["motifs"]), rang=entree["rang"],
            precedent=entree["precedent"], horodatage=entree["horodatage"], deja_active=deja_active,
            latence_ms=round((time.perf_counter() - debut) * 1000, 3))


# ---------------------------------------------------------------------------------------------- façade et CLI
_MOTEURS: dict = {}
_VERROU_MOTEURS = threading.Lock()


def moteur(dossier=None) -> MoteurCicatrisation:
    """Le moteur partagé d'un dossier (défaut : $USINE_CICATRICES_CHEMIN, sinon `cicatrices/` du projet)."""
    chemin = (Path(dossier) if dossier is not None else dossier_par_defaut()).resolve()
    with _VERROU_MOTEURS:
        if chemin not in _MOTEURS:
            _MOTEURS[chemin] = MoteurCicatrisation(chemin)
        return _MOTEURS[chemin]


def cicatriser_incident_rag(requete: str, diagnostic_incident: str, correction_sourcee: str, dossier=None) -> dict:
    """Forme JSON du verdict d'admission : c'est la sortie de l'outil MCP `cicatriser_incident_rag`."""
    return moteur(dossier).cicatriser(requete, diagnostic_incident, correction_sourcee).vers_dict()


def enrichir_requete(requete: str, passages=(), dossier=None) -> dict:
    """Forme JSON du chemin chaud : requête étendue, passages prioritaires, consignes et sources écartées."""
    return moteur(dossier).enrichir(requete, passages).vers_dict()


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description=f"Cicatrisation à chaud (v{VERSION}) : admission d'un patch "
                                        "sémantique, enrichissement d'une requête, contrôle du journal.")
    analyseur.add_argument("--requete")
    analyseur.add_argument("--diagnostic", help="incident constaté : avec --correction, lance l'admission")
    analyseur.add_argument("--correction", help="correction terminée par « [source : référence] »")
    analyseur.add_argument("--passage", action="append", default=[], help="passage à enrichir (répétable)")
    analyseur.add_argument("--revoquer", metavar="ID", help="retire une cicatrice active (avec --motif)")
    analyseur.add_argument("--motif")
    analyseur.add_argument("--verifier", action="store_true", help="rejoue la chaîne SHA-256 du journal")
    analyseur.add_argument("--dossier", help=f"dossier du journal (défaut : ${VARIABLE_DOSSIER} ou cicatrices/)")
    options = analyseur.parse_args(argv)
    local = moteur(options.dossier)
    try:
        if options.verifier:
            sortie = local.verifier_chaine()
        elif options.revoquer:
            sortie = local.revoquer(options.revoquer, options.motif or "")
        elif options.diagnostic or options.correction:
            sortie = local.cicatriser(options.requete, options.diagnostic, options.correction).vers_dict()
        elif options.requete:
            sortie = local.enrichir(options.requete, options.passage).vers_dict()
        else:
            sortie = local.etat()
    except ErreurCicatrisation as exc:
        print(f"refus : {securite.masquer_secrets(str(exc))[0]}", file=sys.stderr)
        return 2
    print(json.dumps(sortie, ensure_ascii=False, indent=2))
    return 0 if sortie.get("valide", True) and sortie.get("verdict") != REJETEE_QUARANTAINE else 1


if __name__ == "__main__":
    sys.exit(main())
