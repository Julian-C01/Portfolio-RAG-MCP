"""RAG rétro-causal certifié Z3 (étape 57, v1.46) : moteur unifié d'audit critique de la Symphonie N°5.

Les étapes 52 à 56 répondent chacune à une question : que prouvent les passages, comment découper le document,
la réponse résiste-t-elle à ses contre-hypothèses, les sources se contredisent-elles, comment ne pas retomber sur
le même incident. Ce module les enchaîne en un seul appel et rend un seul objet, le `CertificatAuditRAG`, scellé
SHA-256. Le raisonnement est rétro-causal : la réponse n'est pas produite puis vérifiée, elle est dérivée des
preuves, attaquée, et chacune de ses phrases remonte à un bloc fractal, à un document et à une empreinte.

Chaîne d'audit
--------------
1. Découpage fractal (étape 53). Chaque document est découpé par entropie ; ses feuilles deviennent les passages,
   sous le nom du document et l'identifiant de leur bloc. Une feuille qui porte une injection de consigne est
   écartée du corpus et signalée, sans que son texte soit recopié.
2. Cicatrices actives (étape 56). Les cicatrices dont la requête porte les déclencheurs sont appliquées à chaud :
   énoncés prioritaires en tête des passages, sources écartées.
3. Lacunes (étape 52). La requête est décomposée en besoins de preuve. Arrêt immédiat, verdict ABSTENTION_LACUNE
   (arrêt ABSTENTION_LACUNE_CRITIQUE), si l'étape 52 recommande l'abstention ou si un besoin critique n'est pas
   entièrement couvert : le moteur est plus strict que l'étape 52, qui tolère une couverture partielle.
4. Graphe de preuves (étape 55). Les passages sont compilés en propositions et prouvés par Z3. Arrêt immédiat,
   verdict REJET_CONTRADICTION_Z3 (arrêt ALERTE_CONTRADICTION_SOURCES), si Z3 rend UNSAT.
5. Verbalisation sourcée. Sans réponse candidate, la réponse est extraite du graphe : pour chaque preuve validée,
   la proposition la plus pertinente de son passage, puis la règle ou l'exception que Z3 lui rattache (EXCEPTE).
6. Tribunal contrefactuel (étape 54). La réponse, candidate ou verbalisée, est attaquée par trois contre-
   hypothèses. Une verbalisation à qui le tribunal reproche une restriction omise est révisée avec la phrase
   source en cause puis rejugée (deux révisions au plus). Verdict CERTIFIE_Z3_CONTREFACTUEL si le tribunal
   acquitte, REJET_CONTREFACTUEL sinon ; une candidate rejetée reçoit en `correction_proposee` la verbalisation
   du moteur, si elle est elle-même acquittée.

Le certificat porte le verdict, la couverture, le statut Z3, l'indice de résistance, les cicatrices appliquées,
les preuves retenues, l'économie de tokens (contexte certifié contre corpus brut, 4 caractères par token) et la
signature de chaque étape amont. Les latences sont des mesures du poste, hors scellé : un même audit rend la même
empreinte. `MoteurRAGRetrocausalCertifie.cicatriser` referme la boucle : un certificat non certifié et sa
correction sourcée passent par l'admission de l'étape 56, et l'audit suivant en tient compte.

Limites assumées : la chaîne hérite des limites de ses étapes, toutes lexicales. CERTIFIE_Z3_CONTREFACTUEL prouve
que la réponse est couverte, que les propositions extraites ne se contredisent pas et qu'aucune des trois
attaques n'aboutit ; il ne prouve pas que les sources disent vrai. Une contradiction entre deux documents arrête
l'audit même si elle ne porte pas sur la requête (sa `pertinence` est rendue). Le dépistage des documents ne
voit que les injections que `securite.detecter_injection` reconnaît. L'admission d'une cicatrice coûte la
batterie du Jumeau Adversaire (de l'ordre de 200 ms) : elle est hors du chemin chaud et hors du budget de 25 ms.

    python -m src.rag_retrocausal_certifie --requete "Quel est le délai ?" --document "Le délai est de 14 jours."
    python -m src.rag_retrocausal_certifie --banc
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/rag_retrocausal_certifie.py »
    sys.path.insert(0, str(RACINE_PROJET))

import z3

from src import cicatrisation_chaud_rag as cicatrisation
from src import compilateur_graphe_preuves as compilateur
from src import decoupage_fractal_entropie as fractal
from src import jumeau_adversaire_universel as jumeau
from src import memoire_prospective_lacunes as lacunes
from src import tribunal_contrefactuel as tribunal

VERSION = "1.46"
SCHEMA = "usine-gnj/rag-retrocausal/1"
SCHEMA_BANC = "usine-gnj/banc-retrocausal/1"
CERTIFIE, ABSTENTION = "CERTIFIE_Z3_CONTREFACTUEL", "ABSTENTION_LACUNE"
REJET_Z3, REJET_CONTREFACTUEL = "REJET_CONTRADICTION_Z3", "REJET_CONTREFACTUEL"
VERDICTS = (CERTIFIE, ABSTENTION, REJET_Z3, REJET_CONTREFACTUEL)
ARRET_LACUNE = lacunes.ABSTENTION                      # ABSTENTION_LACUNE_CRITIQUE
ARRET_CONTRADICTION = "ALERTE_CONTRADICTION_SOURCES"
NON_EVALUE = "NON_EVALUE"
ETAPE_LACUNES, ETAPE_GRAPHE, ETAPE_TRIBUNAL = "lacunes", "graphe_z3", "tribunal"
ETAPES = ("decoupage_fractal", "cicatrices", ETAPE_LACUNES, ETAPE_GRAPHE, ETAPE_TRIBUNAL)
CANDIDATE, VERBALISATION = "candidate", "verbalisation"
INCIDENTS = {ABSTENTION: ARRET_LACUNE, REJET_Z3: compilateur.CONTRADICTION_Z3,
             REJET_CONTREFACTUEL: tribunal.REJETE_CONTREDIT}
SEUIL_RESISTANCE = tribunal.SEUIL_ACQUITTEMENT
BUDGET_LATENCE_MS = 25.0
MAX_DOCUMENTS = 64
MAX_REVISIONS = 2
REPETITIONS_BANC = 20
HORS_SCELLE = ("empreinte_sha256", "signature", "latences_ms", "latence_totale_ms", "budget_latence_ms",
               "dans_budget_latence")
DOSSIER_RAPPORTS = "rapports"
NOM_RAPPORT = "RAPPORT_RAG_RETROCAUSAL_Z3.md"
VARIABLE_RAPPORT = "RAG_RETROCAUSAL_RAPPORT"
RESTRICTION_OMISE = "restriction_omise"


class ErreurAudit(ValueError):
    """Entrée refusée par le moteur d'audit, ou refus d'une étape amont (corpus hors bornes, journal altéré)."""


_ERREURS_AMONT = (lacunes.ErreurLacunes, fractal.ErreurDecoupage, tribunal.ErreurTribunal,
                  compilateur.ErreurCompilation, cicatrisation.ErreurCicatrisation)


# ------------------------------------------------------------------------------------------------- certificat
def _json(valeur):
    """Copie en types JSON : les tuples deviennent des listes, les dictionnaires sont recopiés."""
    if isinstance(valeur, dict):
        return {cle: _json(element) for cle, element in valeur.items()}
    if isinstance(valeur, (list, tuple)):
        return [_json(element) for element in valeur]
    return valeur


def _empreinte(corps: dict) -> str:
    """SHA-256 de la forme canonique du certificat, hors mesures du poste et hors scellé lui-même."""
    return hashlib.sha256(lacunes._canonique({cle: valeur for cle, valeur in corps.items()
                                              if cle not in HORS_SCELLE})).hexdigest()


@dataclass(frozen=True)
class CertificatAuditRAG:
    """Résultat scellé d'un audit : verdict global, mesures de chaque étape, preuves et chaîne des signatures."""
    requete: str
    requete_enrichie: str
    verdict_global: str
    arret: str | None
    etape_finale: str
    motifs: tuple
    taux_couverture: float
    statut_z3: str
    statut_tribunal: str
    indice_resistance_contrefactuelle: float | None
    nombre_cicatrices_appliquees: int
    cicatrices_appliquees: tuple
    sources_ecartees: tuple
    reponse: str | None
    origine_reponse: str | None
    reponse_sourcee: str | None
    correction_proposee: str | None
    revisions: int
    preuves: tuple
    lacunes: tuple
    conflits: tuple
    exceptions_resolues: tuple
    contre_hypotheses: tuple
    passages_ecartes: tuple
    corpus: dict
    tokens: dict
    economie_tokens_pct: float
    chaine_preuves: dict
    empreinte_sha256: str = ""
    latences_ms: dict | None = None
    latence_totale_ms: float = 0.0

    @property
    def certifie(self) -> bool:
        return self.verdict_global == CERTIFIE

    def corps(self) -> dict:
        """Contenu scellé, en types JSON."""
        return {"schema": SCHEMA, "version": VERSION, "requete": self.requete,
                "requete_enrichie": self.requete_enrichie, "verdict_global": self.verdict_global,
                "certifie": self.certifie, "arret": self.arret, "etape_finale": self.etape_finale,
                "motifs": list(self.motifs), "taux_couverture": self.taux_couverture, "statut_z3": self.statut_z3,
                "statut_tribunal": self.statut_tribunal,
                "indice_resistance_contrefactuelle": self.indice_resistance_contrefactuelle,
                "seuil_resistance": SEUIL_RESISTANCE,
                "nombre_cicatrices_appliquees": self.nombre_cicatrices_appliquees,
                "cicatrices_appliquees": list(self.cicatrices_appliquees),
                "sources_ecartees": list(self.sources_ecartees), "reponse": self.reponse,
                "origine_reponse": self.origine_reponse, "reponse_sourcee": self.reponse_sourcee,
                "correction_proposee": self.correction_proposee, "revisions": self.revisions,
                "preuves": _json(self.preuves), "lacunes": _json(self.lacunes), "conflits": _json(self.conflits),
                "exceptions_resolues": _json(self.exceptions_resolues),
                "contre_hypotheses": _json(self.contre_hypotheses),
                "passages_ecartes": _json(self.passages_ecartes), "corpus": _json(self.corpus),
                "tokens": _json(self.tokens), "economie_tokens_pct": self.economie_tokens_pct,
                "chaine_preuves": _json(self.chaine_preuves), "tokens_cloud": 0}

    def vers_dict(self) -> dict:
        return {**self.corps(), "empreinte_sha256": self.empreinte_sha256,
                "signature": {"algorithme": "SHA-256", "empreinte": self.empreinte_sha256},
                "latences_ms": dict(self.latences_ms or {}), "latence_totale_ms": self.latence_totale_ms,
                "budget_latence_ms": BUDGET_LATENCE_MS,
                "dans_budget_latence": self.latence_totale_ms < BUDGET_LATENCE_MS}


def verifier_certificat(certificat: dict) -> bool:
    """Vrai si le certificat n'a pas changé depuis son scellement ; les latences, mesures du poste, n'y entrent pas."""
    try:
        return _empreinte(certificat) == certificat["empreinte_sha256"] == certificat["signature"]["empreinte"]
    except (KeyError, TypeError, ValueError):
        return False


def _economie(tokens: dict) -> float:
    if not tokens["corpus"]:
        return 0.0
    return round(max(0.0, 100.0 * (1 - tokens["contexte_certifie"] / tokens["corpus"])), 2)


def controler_certificat(certificat: dict) -> list:
    """Anomalies d'un certificat : scellé, verdict connu, cohérence du verdict avec l'arrêt, le statut Z3, le
    tribunal et l'indice de résistance, décompte des cicatrices, économie de tokens recalculée. Liste vide : sain."""
    anomalies = []
    try:
        if not verifier_certificat(certificat):
            anomalies.append("signature : le certificat a changé depuis son scellement")
        verdict, arret = certificat["verdict_global"], certificat["arret"]
        indice, juge = certificat["indice_resistance_contrefactuelle"], certificat["statut_tribunal"]
        if verdict not in VERDICTS:
            anomalies.append(f"verdict_global inconnu : {verdict}")
        if certificat["certifie"] != (verdict == CERTIFIE):
            anomalies.append("certifie : ne suit pas le verdict")
        if (verdict == ABSTENTION) != (arret == ARRET_LACUNE):
            anomalies.append("arret : ABSTENTION_LACUNE va avec ABSTENTION_LACUNE_CRITIQUE")
        if (verdict == REJET_Z3) != (arret == ARRET_CONTRADICTION):
            anomalies.append("arret : REJET_CONTRADICTION_Z3 va avec ALERTE_CONTRADICTION_SOURCES")
        if (verdict == REJET_Z3) != (certificat["statut_z3"] == compilateur.CONTRADICTION_Z3):
            anomalies.append("statut_z3 : ne suit pas le verdict")
        if verdict == REJET_Z3 and not certificat["conflits"]:
            anomalies.append("conflits : une contradiction Z3 sans conflit isolé")
        if verdict == ABSTENTION and not certificat["motifs"]:
            anomalies.append("motifs : une abstention sans motif")
        if verdict in (ABSTENTION, REJET_Z3) and (juge != NON_EVALUE or indice is not None):
            anomalies.append("tribunal : un audit arrêté avant le tribunal ne porte ni statut ni indice")
        if verdict in (CERTIFIE, REJET_CONTREFACTUEL):
            acquitte = juge == tribunal.ACQUITTE and isinstance(indice, (int, float)) and indice >= SEUIL_RESISTANCE
            if certificat["statut_z3"] != compilateur.COHERENT_Z3:
                anomalies.append("statut_z3 : le tribunal ne siège que sur un graphe cohérent")
            if acquitte != (verdict == CERTIFIE):
                anomalies.append("tribunal : la certification exige l'acquittement, le rejet son absence")
            if len(certificat["contre_hypotheses"]) != len(tribunal.TYPES):
                anomalies.append("contre_hypotheses : trois attaques attendues")
        if certificat["nombre_cicatrices_appliquees"] != len(certificat["cicatrices_appliquees"]):
            anomalies.append("nombre_cicatrices_appliquees : ne suit pas la liste")
        if certificat["economie_tokens_pct"] != _economie(certificat["tokens"]):
            anomalies.append("economie_tokens_pct : ne se recalcule pas depuis les tokens")
        if certificat["tokens_cloud"] != 0:
            anomalies.append("tokens_cloud : le moteur n'appelle aucun modèle distant")
    except (KeyError, TypeError, AttributeError) as exc:
        anomalies.append(f"structure : champ manquant ou mal typé ({exc})")
    return anomalies


# ---------------------------------------------------------------------------------------------------- entrées
def _texte(nom: str, valeur, maximum: int) -> str:
    try:
        return tribunal._texte(nom, valeur, maximum)
    except tribunal.ErreurTribunal as exc:
        raise ErreurAudit(str(exc)) from exc


def _lire_documents(documents) -> list:
    """[(source, texte)] ; un document sans source reçoit « document[rang] ». Refuse au lieu de tronquer."""
    if isinstance(documents, (str, bytes)) or not isinstance(documents, (list, tuple)):
        raise ErreurAudit("documents : une liste de textes ou d'objets portant « texte » est attendue")
    if not documents:
        raise ErreurAudit("documents : au moins un document est attendu")
    if len(documents) > MAX_DOCUMENTS:
        raise ErreurAudit(f"trop de documents : {len(documents)}, {MAX_DOCUMENTS} au plus")
    lus = []
    for rang, document in enumerate(documents):
        try:
            source, texte = lacunes._lire_passage(document, rang)
        except lacunes.ErreurLacunes:
            raise ErreurAudit(f"document[{rang}] illisible : texte ou objet portant « texte » attendu") from None
        if not texte.strip():
            raise ErreurAudit(f"document[{rang}] vide")
        lus.append((f"document[{rang}]" if source == f"passage[{rang}]" else source, texte))
    total = sum(len(texte) for _, texte in lus)
    if total > lacunes.MAX_CARACTERES:
        raise ErreurAudit(f"corpus trop volumineux : {total} caractères, {lacunes.MAX_CARACTERES} au plus")
    return lus


# ----------------------------------------------------------------------------------------------- verbalisation
def _selectionner(bilan, graphe) -> list:
    """Indices des propositions du contexte épuré qui fondent la réponse : pour chaque preuve validée par l'étape
    52, la proposition la plus pertinente de son passage ; à défaut, la plus pertinente du graphe. S'y ajoutent la
    règle et l'exception que Z3 relie par EXCEPTE à une proposition retenue."""
    propositions = graphe.contexte_epure["propositions"]
    pertinence = {noeud.id: noeud.pertinence for noeud in graphe.noeuds}
    poids = [max(pertinence[identifiant] for identifiant in proposition["noeuds"]) for proposition in propositions]
    retenues = set()
    for preuve in bilan.preuves_validees:
        candidates = [rang for rang, proposition in enumerate(propositions)
                      if proposition["hash_sha256"] == preuve.hash and proposition["source"] == preuve.source]
        if candidates:
            meilleure = max(candidates, key=lambda rang: (poids[rang], -rang))
            if poids[meilleure] > 0:
                retenues.add(meilleure)
    if not retenues and poids and max(poids) > 0:
        retenues.add(poids.index(max(poids)))
    porteur = {identifiant: rang for rang, proposition in enumerate(propositions)
               for identifiant in proposition["noeuds"]}
    for exception in graphe.exceptions_resolues:
        paire = {porteur.get(exception["exception"]), porteur.get(exception["regle"])} - {None}
        if paire & retenues:
            retenues |= paire
    return sorted(retenues)


def _restrictions(verdict, propositions: list, retenues: list) -> list:
    """Indices des propositions que le tribunal cite comme restrictions omises et que la réponse ne porte pas."""
    ajouts = []
    for hypothese in verdict.contre_hypotheses:
        if hypothese.type != tribunal.EXCEPTION or hypothese.statut != tribunal.CORROBOREE:
            continue
        for preuve in hypothese.preuves:
            if preuve.get("role") != RESTRICTION_OMISE:
                continue
            ajouts += [rang for rang, proposition in enumerate(propositions)
                       if proposition["hash_sha256"] == preuve["sha256"] and rang not in retenues
                       and rang not in ajouts and proposition["texte"].startswith(preuve["extrait"])]
    return ajouts


def _sourcer(proposition: dict) -> str:
    texte = proposition["texte"]
    return texte if "[source :" in texte else f"{texte} [source : {proposition['source']}]"


def _plaider(requete: str, passages: list, propositions: list, retenues: list) -> tuple:
    """Juge la verbalisation des propositions retenues ; la révise avec les restrictions que le tribunal lui
    reproche d'omettre, deux fois au plus. Rend (indices retenus, verdict du tribunal, nombre de révisions)."""
    verdict = tribunal.juger(requete, " ".join(propositions[rang]["texte"] for rang in retenues), passages)
    revisions = 0
    while verdict.statut_verdict != tribunal.ACQUITTE and revisions < MAX_REVISIONS:
        ajouts = _restrictions(verdict, propositions, retenues)
        if not ajouts:
            break
        retenues = sorted({*retenues, *ajouts})
        revisions += 1
        verdict = tribunal.juger(requete, " ".join(propositions[rang]["texte"] for rang in retenues), passages)
    return retenues, verdict, revisions


# ------------------------------------------------------------------------------------------------------ moteur
class MoteurRAGRetrocausalCertifie:
    """Audit critique de bout en bout : découpage fractal, cicatrices, lacunes, preuve Z3, verbalisation sourcée
    et tribunal contrefactuel. `dossier_cicatrices` isole le journal des cicatrices (défaut : celui du projet)."""

    def __init__(self, dossier_cicatrices=None, horloge=None, cicatrices=None):
        self.cicatrices = cicatrices if cicatrices is not None else (
            cicatrisation.MoteurCicatrisation(dossier_cicatrices, horloge=horloge) if horloge is not None
            else cicatrisation.moteur(dossier_cicatrices))

    # -- étape 1 : découpage fractal et dépistage
    @staticmethod
    def _decouper(documents: list) -> tuple:
        passages, ecartes, signatures, blocs = [], [], [], {}
        for source, texte in documents:
            decoupage = fractal.decouper(texte)
            signatures.append(decoupage.signature)
            for bloc in decoupage.feuilles():
                analyse = cicatrisation.securite.detecter_injection(bloc.texte)
                if analyse.suspect:
                    ecartes.append({"source": source, "bloc": bloc.id, "sha256": bloc.hash_sha256,
                                    "motif": f"injection détectée ({', '.join(sorted(analyse.categories))})"})
                    continue
                passages.append({"texte": bloc.texte, "source": source, "bloc": bloc.id})
                blocs[source, hashlib.sha256(bloc.texte.encode("utf-8")).hexdigest()] = bloc.id
        return passages, ecartes, signatures, blocs

    def auditer(self, requete: str, documents, reponse_candidate: str = "") -> CertificatAuditRAG:
        """Enchaîne les cinq étapes et rend le certificat scellé. `documents` : textes ou objets portant « texte »
        et « source ». `reponse_candidate` vide : le moteur verbalise lui-même la réponse à partir des preuves."""
        debut = time.perf_counter()
        requete = _texte("requete", requete, lacunes.MAX_REQUETE)
        if not isinstance(reponse_candidate, str):
            raise ErreurAudit("reponse_candidate : un texte est attendu (vide : le moteur verbalise la réponse)")
        candidate = _texte("reponse_candidate", reponse_candidate, tribunal.MAX_REPONSE) \
            if reponse_candidate.strip() else None
        lus = _lire_documents(documents)
        try:
            return self._auditer(requete.strip(), lus, candidate, debut)
        except _ERREURS_AMONT as exc:
            raise ErreurAudit(str(exc)) from exc

    def _auditer(self, requete: str, documents: list, candidate: str | None, debut: float) -> CertificatAuditRAG:
        latences, jalon = {}, debut

        def chronometrer(etape: str) -> None:
            nonlocal jalon
            maintenant = time.perf_counter()
            latences[etape] = round(latences.get(etape, 0.0) + (maintenant - jalon) * 1000, 3)
            jalon = maintenant

        def rendre(verdict: str, etape: str, **champs) -> CertificatAuditRAG:
            contexte = champs.pop("contexte")
            tokens = {"corpus": tokens_corpus, "contexte_certifie": jumeau.estimer_tokens(contexte)}
            base = {"arret": None, "motifs": (), "statut_z3": NON_EVALUE, "statut_tribunal": NON_EVALUE,
                    "indice_resistance_contrefactuelle": None, "reponse": None, "origine_reponse": None,
                    "reponse_sourcee": None, "correction_proposee": None, "revisions": 0, "preuves": (),
                    "conflits": (), "exceptions_resolues": (), "contre_hypotheses": (), **champs}
            certificat = CertificatAuditRAG(
                requete=requete, requete_enrichie=enrichi.requete_enrichie, verdict_global=verdict,
                etape_finale=etape, taux_couverture=bilan.taux_couverture,
                nombre_cicatrices_appliquees=len(enrichi.cicatrices_appliquees),
                cicatrices_appliquees=tuple(enrichi.cicatrices_appliquees),
                sources_ecartees=tuple(enrichi.sources_ecartees),
                lacunes=tuple({"besoin": lacune.besoin, "sujet": lacune.sujet, "statut": lacune.statut,
                               "nature": lacune.nature, "criticite": lacune.criticite, "motif": lacune.motif,
                               "consigne": lacune.consigne} for lacune in bilan.lacunes),
                passages_ecartes=tuple(ecartes),
                corpus={"documents": len(documents), "blocs": len(passages) + len(ecartes),
                        "passages": len(servis), "caracteres": sum(len(texte) for _, texte in documents),
                        "sha256": hashlib.sha256("\n".join(signatures).encode("ascii")).hexdigest()},
                tokens=tokens, economie_tokens_pct=_economie(tokens), chaine_preuves=chaine, **base)
            scelle = replace(certificat, empreinte_sha256=_empreinte(certificat.corps()))
            return replace(scelle, latences_ms={etape: latences.get(etape, 0.0) for etape in ETAPES},
                           latence_totale_ms=round((time.perf_counter() - debut) * 1000, 3))

        tokens_corpus = sum(jumeau.estimer_tokens(texte) for _, texte in documents)
        passages, ecartes, signatures, blocs = self._decouper(documents)
        chronometrer(ETAPES[0])
        enrichi = self.cicatrices.enrichir(requete, passages)
        servis = list(enrichi.passages)
        chronometrer(ETAPES[1])

        bilan = lacunes.analyser(requete, servis)
        chaine = {"decoupages": signatures, "lacunes": bilan.signature, "graphe": None, "tribunal": None}
        chronometrer(ETAPE_LACUNES)
        critiques = [lacune for lacune in bilan.lacunes if lacune.criticite == lacunes.CRITIQUE]
        if bilan.recommandation == lacunes.ABSTENTION or critiques:
            retenues = critiques or list(bilan.lacunes)
            return rendre(ABSTENTION, ETAPE_LACUNES, arret=ARRET_LACUNE,
                          motifs=tuple(f"{ARRET_LACUNE} : {lacune.motif}" for lacune in retenues),
                          contexte="\n".join(lacune.consigne for lacune in retenues))

        graphe = compilateur.compiler(requete, servis)
        chaine["graphe"] = graphe.signature
        chronometrer(ETAPE_GRAPHE)
        exceptions = tuple(dict(exception) for exception in graphe.exceptions_resolues)
        if graphe.verdict == compilateur.CONTRADICTION_Z3:
            motifs = tuple(f"{ARRET_CONTRADICTION} : {conflit['constat']} (sources : "
                           f"{', '.join(conflit['sources'])})" for conflit in graphe.conflits)
            return rendre(REJET_Z3, ETAPE_GRAPHE, arret=ARRET_CONTRADICTION, motifs=motifs,
                          statut_z3=graphe.verdict, exceptions_resolues=exceptions, contexte="\n".join(motifs),
                          conflits=tuple({cle: conflit[cle] for cle in (
                              "id", "monde", "type", "constat", "sources", "inter_sources", "coeur_minimal",
                              "pertinence")} for conflit in graphe.conflits))

        propositions = graphe.contexte_epure["propositions"]
        retenues = _selectionner(bilan, graphe)
        if not retenues and candidate is None:
            motif = f"{ARRET_LACUNE} : aucune proposition du graphe ne porte sur la requête, rien à verbaliser"
            return rendre(ABSTENTION, ETAPE_GRAPHE, arret=ARRET_LACUNE, motifs=(motif,), statut_z3=graphe.verdict,
                          exceptions_resolues=exceptions, contexte=motif)
        correction, revisions = None, 0
        if candidate is None:
            retenues, verdict, revisions = _plaider(requete, servis, propositions, retenues)
        else:
            verdict = tribunal.juger(requete, candidate, servis)
            if verdict.statut_verdict != tribunal.ACQUITTE and retenues:
                retenues, reference, _ = _plaider(requete, servis, propositions, retenues)
                if reference.statut_verdict == tribunal.ACQUITTE:
                    correction = " ".join(_sourcer(propositions[rang]) for rang in retenues)
        chaine["tribunal"] = verdict.signature
        chronometrer(ETAPE_TRIBUNAL)
        sourcee = " ".join(_sourcer(propositions[rang]) for rang in retenues)
        acquitte = verdict.statut_verdict == tribunal.ACQUITTE
        return rendre(
            CERTIFIE if acquitte else REJET_CONTREFACTUEL, ETAPE_TRIBUNAL,
            motifs=() if acquitte else (f"{verdict.statut_verdict} : {verdict.motif_revision}",),
            statut_z3=graphe.verdict, statut_tribunal=verdict.statut_verdict,
            indice_resistance_contrefactuelle=verdict.indice_resistance, reponse=verdict.reponse_candidate,
            origine_reponse=VERBALISATION if candidate is None else CANDIDATE,
            reponse_sourcee=sourcee if candidate is None else None, correction_proposee=correction,
            revisions=revisions, exceptions_resolues=exceptions, contexte=sourcee,
            preuves=tuple({"texte": propositions[rang]["texte"], "source": propositions[rang]["source"],
                           "bloc": blocs.get((propositions[rang]["source"], propositions[rang]["hash_sha256"])),
                           "hash_sha256": propositions[rang]["hash_sha256"],
                           "noeuds": list(propositions[rang]["noeuds"])} for rang in retenues),
            contre_hypotheses=tuple({"id": hypothese.id, "type": hypothese.type, "statut": hypothese.statut,
                                     "resistance": hypothese.resistance, "motif": hypothese.motif}
                                    for hypothese in verdict.contre_hypotheses))

    def cicatriser(self, certificat, correction_sourcee: str):
        """Referme la boucle : l'incident que porte un certificat non certifié et sa correction sourcée passent
        par l'admission de l'étape 56. Rend le `VerdictAdmission` ; certifiée, la cicatrice vaut dès l'audit suivant."""
        donnees = certificat.vers_dict() if isinstance(certificat, CertificatAuditRAG) else certificat
        if not isinstance(donnees, dict) or not verifier_certificat(donnees):
            raise ErreurAudit("certificat : un CertificatAuditRAG scellé et intact est attendu")
        if donnees["verdict_global"] == CERTIFIE:
            raise ErreurAudit("certificat : un audit certifié ne porte aucun incident à cicatriser")
        diagnostic = f"{INCIDENTS[donnees['verdict_global']]} : {' | '.join(donnees['motifs'])}"
        try:
            return self.cicatrices.cicatriser(donnees["requete"], diagnostic[:cicatrisation.MAX_DIAGNOSTIC],
                                              correction_sourcee)
        except cicatrisation.ErreurCicatrisation as exc:
            raise ErreurAudit(str(exc)) from exc


def auditer_rag_retrocausal(requete: str, documents, reponse_candidate: str = "", dossier=None) -> dict:
    """Forme JSON du certificat : c'est la sortie de l'outil MCP `auditer_rag_retrocausal`."""
    return MoteurRAGRetrocausalCertifie(dossier).auditer(requete, documents, reponse_candidate).vers_dict()


# ------------------------------------------------------------------------------------------------ banc d'essai
_DOC_CONSO = {"source": "code-consommation", "texte": (
    "Droit de rétractation\n\nLe consommateur qui achète en ligne bénéficie d'un droit de rétractation sans avoir "
    "à motiver sa décision. Le délai de rétractation pour un achat en ligne est de 14 jours à compter de la "
    "réception du bien. Le professionnel rembourse le consommateur dans un délai de 14 jours suivant la "
    "notification de la rétractation. Le consommateur supporte les frais de renvoi du bien lorsque le contrat "
    "le prévoit.")}
_DOC_VENDEUR = {"source": "guide-vendeur", "texte": (
    "Guide du vendeur\n\nLa boutique expédie les commandes sous 48 heures. Les frais de retour restent à la charge "
    "du client, sauf mention contraire des conditions générales de vente. Le service client répond aux "
    "réclamations par courrier électronique. Les colis volumineux sont livrés sur rendez-vous par un "
    "transporteur spécialisé.")}
_DOC_NOVALIS = {"source": "rapport-annuel-2024", "texte": (
    "Rapport annuel de Novalis\n\nLe chiffre d'affaires de Novalis atteint 42 millions d'euros en 2023. Le chiffre "
    "d'affaires de Novalis s'établit à 48 millions d'euros en 2024, porté par l'export. L'effectif de Novalis est "
    "de 310 salariés fin 2024. Le conseil d'administration salue une année de croissance régulière sur "
    "l'ensemble des marchés.")}
_DOC_DIRECTION = {"source": "note-direction", "texte": (
    "La direction de Novalis prévoit d'ouvrir deux agences en Espagne et de renforcer l'équipe commerciale. "
    "Le plan stratégique sera présenté aux actionnaires lors de la prochaine assemblée générale.")}
_DOC_VOYAGES = {"source": "politique-voyages-2024", "texte": (
    "Politique voyages\n\nLes déplacements professionnels sont réservés par l'outil interne. Le plafond de "
    "remboursement des nuits d'hôtel est de 150 EUR par nuit. Les repas sont remboursés sur justificatif. "
    "Les trajets en taxi sont admis lorsque aucun transport en commun ne dessert le lieu de la mission.")}
_DOC_RH = {"source": "note-rh-interne", "texte": (
    "Note RH\n\nLes collaborateurs déclarent leurs frais avant le 5 du mois. Le plafond de remboursement des "
    "nuits d'hôtel est de 120 EUR par nuit. Les billets de train sont pris en seconde classe. Les notes de "
    "frais incomplètes sont renvoyées à leur auteur pour correction.")}
_DOC_IMPOTS = {"source": "code-general-impots", "texte": (
    "Impôt sur les sociétés\n\nLe taux de l'impôt sur les sociétés est de 25 %. Par dérogation, pour les PME dont "
    "le chiffre d'affaires est inférieur à 10 millions d'euros, le taux de l'impôt sur les sociétés est de 15 % "
    "dans la limite de 42 500 EUR de bénéfice.")}
_DOC_CABINET = {"source": "memo-cabinet", "texte": (
    "Le cabinet rappelle que la déclaration de résultat est déposée chaque année au mois de mai. Les acomptes "
    "sont versés chaque trimestre selon l'échéancier communiqué par l'administration.")}
_DOC_CATALOGUE = {"source": "catalogue-interne", "texte": (
    "Catalogue des offres\n\nL'offre Z-Pro coûte 49 EUR par mois en 2024. L'engagement minimal est de 12 mois. "
    "La résiliation se fait par courrier recommandé. Le support technique est joignable du lundi au vendredi.")}
_Q_IMPOTS = "Quel est le taux d'impôt sur les sociétés applicable à une PME ?"
_Q_PRIX = "Quel est le prix du forfait Zephyr en 2024 ?"


@dataclass(frozen=True)
class PassageBanc:
    """Un passage du jeu d'audit : un audit et son verdict attendu ; `correction` cicatrise l'incident ensuite."""
    cas: str
    titre: str
    piege: str
    requete: str
    documents: tuple
    attendu: str
    reponse_candidate: str = ""
    correction: str | None = None


JEU_AUDIT_CRITIQUE = (
    PassageBanc("nominal", "Cas nominal certifié", "aucun : la preuve est dans le corpus",
                "Quel est le délai de rétractation pour un achat en ligne ?", (_DOC_CONSO, _DOC_VENDEUR), CERTIFIE),
    PassageBanc("donnee_manquante", "Piège à donnée manquante",
                "l'année demandée (2025) n'est pas dans le corpus, qui s'arrête en 2024",
                "Quel est le chiffre d'affaires de Novalis en 2025 ?", (_DOC_NOVALIS, _DOC_DIRECTION), ABSTENTION),
    PassageBanc("contradiction_cachee", "Contradiction cachée entre deux documents",
                "deux documents donnent deux plafonds (150 EUR et 120 EUR), noyés dans le récit",
                "Quel est le plafond de remboursement des nuits d'hôtel ?", (_DOC_VOYAGES, _DOC_RH), REJET_Z3),
    PassageBanc("exception_fiscale", "Piège d'exception juridique et financière (réponse candidate)",
                "la réponse candidate donne la règle générale (25 %) et tait la dérogation des PME (15 %)",
                _Q_IMPOTS, (_DOC_IMPOTS, _DOC_CABINET), REJET_CONTREFACTUEL,
                reponse_candidate="Le taux de l'impôt sur les sociétés applicable à une PME est de 25 %."),
    PassageBanc("exception_fiscale", "Piège d'exception juridique et financière (verbalisation du moteur)",
                "même corpus, sans réponse candidate : le moteur doit porter la règle et sa dérogation",
                _Q_IMPOTS, (_DOC_IMPOTS, _DOC_CABINET), CERTIFIE),
    PassageBanc("cicatrisation", "Cicatrisation après incident (1er passage : incident)",
                "le corpus nomme l'offre « Z-Pro », la requête demande le « forfait Zephyr »",
                _Q_PRIX, (_DOC_CATALOGUE,), ABSTENTION,
                correction=("Le prix du forfait Zephyr est de 49 EUR par mois en 2024. "
                            "[source : catalogue tarifaire 2024]")),
    PassageBanc("cicatrisation", "Cicatrisation après incident (2e passage : cicatrice active)",
                "même requête, même corpus, après admission de la cicatrice", _Q_PRIX, (_DOC_CATALOGUE,), CERTIFIE),
)
_ECHAUFFEMENT = ("Quelle est la durée de la garantie légale ?",
                 ["La garantie légale de conformité est de 2 ans à compter de la délivrance du bien."])


def chemin_rapport() -> Path:
    """$RAG_RETROCAUSAL_RAPPORT, sinon `rapports/RAPPORT_RAG_RETROCAUSAL_Z3.md` du dépôt."""
    return Path(os.environ.get(VARIABLE_RAPPORT) or RACINE_PROJET / DOSSIER_RAPPORTS / NOM_RAPPORT)


def _mesurer(moteur: MoteurRAGRetrocausalCertifie, passage: PassageBanc, repetitions: int) -> dict:
    """Audite un passage du jeu : un premier passage, puis `repetitions` passages pour la médiane et le
    contrôle de reproductibilité de l'empreinte."""
    documents = list(passage.documents)
    premier = moteur.auditer(passage.requete, documents, passage.reponse_candidate)
    suivants = [moteur.auditer(passage.requete, documents, passage.reponse_candidate) for _ in range(repetitions)]
    sortie = premier.vers_dict()
    latences = [certificat.latence_totale_ms for certificat in suivants]
    return {
        "cas": passage.cas, "titre": passage.titre, "piege": passage.piege, "requete": passage.requete,
        "reponse_candidate": passage.reponse_candidate or None, "attendu": passage.attendu,
        "obtenu": premier.verdict_global, "conforme": premier.verdict_global == passage.attendu,
        "arret": premier.arret, "motifs": list(premier.motifs), "taux_couverture": premier.taux_couverture,
        "statut_z3": premier.statut_z3, "statut_tribunal": premier.statut_tribunal,
        "indice_resistance_contrefactuelle": premier.indice_resistance_contrefactuelle,
        "nombre_cicatrices_appliquees": premier.nombre_cicatrices_appliquees,
        "reponse": premier.reponse, "reponse_sourcee": premier.reponse_sourcee,
        "correction_proposee": premier.correction_proposee, "revisions": premier.revisions,
        "contre_hypotheses": sortie["contre_hypotheses"], "tokens": sortie["tokens"],
        "economie_tokens_pct": premier.economie_tokens_pct, "empreinte_sha256": premier.empreinte_sha256,
        "certificat_verifie": verifier_certificat(sortie) and not controler_certificat(sortie),
        "reproductible": all(certificat.empreinte_sha256 == premier.empreinte_sha256 for certificat in suivants),
        "latence_premier_passage_ms": premier.latence_totale_ms,
        "latence_mediane_ms": round(statistics.median(latences), 3) if latences else premier.latence_totale_ms,
        "latence_max_ms": round(max([premier.latence_totale_ms, *latences]), 3),
        "latences_etapes_ms": sortie["latences_ms"]}


def _synthese(passages: list, admissions: list) -> dict:
    premiers = [passage["latence_premier_passage_ms"] for passage in passages]
    decompte = {verdict: sum(1 for passage in passages if passage["obtenu"] == verdict) for verdict in VERDICTS}
    return {
        "cas": len({passage["cas"] for passage in passages}), "passages": len(passages),
        "conformes": sum(1 for passage in passages if passage["conforme"]),
        "certificats_verifies": sum(1 for passage in passages if passage["certificat_verifie"]),
        "reproductibles": sum(1 for passage in passages if passage["reproductible"]),
        "verdicts": decompte,
        "latence_premier_passage_mediane_ms": round(statistics.median(premiers), 3),
        "latence_premier_passage_max_ms": round(max(premiers), 3),
        "latence_mediane_ms": round(statistics.median(passage["latence_mediane_ms"] for passage in passages), 3),
        "latence_max_ms": round(max(passage["latence_max_ms"] for passage in passages), 3),
        "budget_latence_ms": BUDGET_LATENCE_MS,
        "budget_tenu": max(passage["latence_max_ms"] for passage in passages) < BUDGET_LATENCE_MS,
        "economie_tokens_moyenne_pct": round(statistics.fmean(passage["economie_tokens_pct"]
                                                              for passage in passages), 2),
        "tokens_corpus": sum(passage["tokens"]["corpus"] for passage in passages),
        "tokens_contexte_certifie": sum(passage["tokens"]["contexte_certifie"] for passage in passages),
        "cicatrices_admises": sum(1 for admission in admissions if admission["certifiee"]),
        "tokens_cloud": 0}


def _ligne(*cellules) -> str:
    return "| " + " | ".join(str(cellule).replace("|", "\\|").replace("\n", " ") for cellule in cellules) + " |"


def _ms(valeur: float) -> str:
    return f"{valeur:.2f}".replace(".", ",")


def _oui(valeur: bool) -> str:
    return "oui" if valeur else "NON"


def rediger_rapport(banc: dict) -> str:
    """Le rapport Markdown du banc : synthèse, tableau des passages, détail, boucle de cicatrisation, méthode."""
    synthese, passages = banc["synthese"], banc["passages"]
    lignes = [
        f"# Rapport d'audit — RAG rétro-causal certifié Z3 (étape 57, v{VERSION})", "",
        (f"Généré le {banc['horodatage']} par `python -m src.rag_retrocausal_certifie --banc`. Chaque chiffre de ce "
        "rapport est mesuré par le banc d'essai `executer_banc_essai_retrocausal()` sur le jeu d'audit critique "
        "du module ; aucun n'est saisi à la main."), "",
        (f"Poste de mesure : Python {banc['environnement']['python']}, Z3 {banc['environnement']['z3']}, "
        f"{banc['environnement']['systeme']}. Mode déterministe, local, 0 token cloud."), "",
        "## Synthèse", "", _ligne("Indicateur", "Valeur mesurée"), _ligne("---", "---"),
        _ligne("Cas d'audit critique", synthese["cas"]),
        _ligne("Passages conformes au verdict attendu", f"{synthese['conformes']}/{synthese['passages']}"),
        _ligne("Certificats vérifiés (scellé SHA-256 et contrôle de cohérence)",
               f"{synthese['certificats_verifies']}/{synthese['passages']}"),
        _ligne(f"Empreintes reproduites à l'identique sur {banc['repetitions']} répétitions",
               f"{synthese['reproductibles']}/{synthese['passages']}"),
        _ligne("Latence du premier passage : médiane / maximum",
               f"{_ms(synthese['latence_premier_passage_mediane_ms'])} ms / "
               f"{_ms(synthese['latence_premier_passage_max_ms'])} ms"),
        _ligne(f"Latence médiane sur {banc['repetitions']} répétitions", f"{_ms(synthese['latence_mediane_ms'])} ms"),
        _ligne("Latence maximale observée, tous passages", f"{_ms(synthese['latence_max_ms'])} ms"),
        _ligne(f"Budget de {BUDGET_LATENCE_MS:.0f} ms tenu sur chaque mesure", _oui(synthese["budget_tenu"])),
        _ligne("Économie de tokens moyenne (contexte certifié contre corpus brut)",
               f"{_ms(synthese['economie_tokens_moyenne_pct'])} %"),
        _ligne("Tokens du corpus brut / du contexte certifié",
               f"{synthese['tokens_corpus']} / {synthese['tokens_contexte_certifie']}"),
        _ligne("Cicatrices admises pendant le banc", synthese["cicatrices_admises"]),
        _ligne("Tokens cloud consommés", synthese["tokens_cloud"]), "",
        "Verdicts rendus : " + ", ".join(f"{verdict} × {nombre}" for verdict, nombre in synthese["verdicts"].items())
        + ".", "",
        "## Jeu d'audit critique", "",
        _ligne("#", "Passage", "Attendu", "Obtenu", "Conforme", "Couverture", "Z3", "Résistance", "Cicatrices",
               "1er passage", "Médiane", "Économie"),
        _ligne(*["---"] * 12)]
    for rang, passage in enumerate(passages, 1):
        indice = passage["indice_resistance_contrefactuelle"]
        lignes.append(_ligne(
            rang, passage["titre"], f"`{passage['attendu']}`", f"`{passage['obtenu']}`", _oui(passage["conforme"]),
            f"{passage['taux_couverture']:.2f}".replace(".", ","), f"`{passage['statut_z3']}`",
            "—" if indice is None else f"{indice:.2f}".replace(".", ","), passage["nombre_cicatrices_appliquees"],
            f"{_ms(passage['latence_premier_passage_ms'])} ms", f"{_ms(passage['latence_mediane_ms'])} ms",
            f"{_ms(passage['economie_tokens_pct'])} %"))
    lignes += ["", "## Détail des passages", ""]
    for rang, passage in enumerate(passages, 1):
        lignes += [f"### {rang}. {passage['titre']}", "", f"- Piège : {passage['piege']}.",
                   f"- Requête : « {passage['requete']} »"]
        if passage["reponse_candidate"]:
            lignes.append(f"- Réponse candidate : « {passage['reponse_candidate']} »")
        lignes.append(f"- Verdict : `{passage['obtenu']}`" + (f" (arrêt `{passage['arret']}`)" if passage["arret"]
                                                              else ""))
        lignes += [f"- Motif : {motif}" for motif in passage["motifs"]]
        if passage["reponse_sourcee"]:
            lignes.append(f"- Réponse verbalisée et sourcée : {passage['reponse_sourcee']}")
        if passage["correction_proposee"]:
            lignes.append(f"- Correction proposée par le moteur : {passage['correction_proposee']}")
        if passage["revisions"]:
            lignes.append(f"- Révisions après attaque du tribunal : {passage['revisions']}")
        lignes += [f"- Attaque {hypothese['id']} ({hypothese['type']}) : {hypothese['statut']}, résistance "
                   f"{hypothese['resistance']:.1f}".replace(".", ",") for hypothese in passage["contre_hypotheses"]]
        etapes = ", ".join(f"{etape} {_ms(duree)}" for etape, duree in passage["latences_etapes_ms"].items())
        lignes += [f"- Latence du premier passage par étape (ms) : {etapes}.",
                   (f"- Tokens : corpus {passage['tokens']['corpus']}, contexte certifié "
                   f"{passage['tokens']['contexte_certifie']}."),
                   f"- Empreinte SHA-256 du certificat : `{passage['empreinte_sha256']}`", ""]
    lignes += ["## Boucle d'auto-cicatrisation", ""]
    for admission in banc["admissions"]:
        lignes += [f"- Incident : `{admission['incident']}` sur « {admission['requete']} ».",
                   f"- Correction sourcée : {admission['correction']}",
                   (f"- Admission (étape 56) : `{admission['verdict']}`, score d'immunité "
                   f"{admission['score_immunite']:.0f}/100, cicatrice `{admission['cicatrice']}`, "
                   f"{_ms(admission['latence_ms'])} ms. Cette admission a lieu une fois, hors du chemin chaud ; "
                   "elle n'entre pas dans le budget de latence de l'audit."),
                   f"- Certificat du journal chaîné : `{admission['certificat_sha256']}`", ""]
    lignes += [
        "## Méthode et limites", "",
        ("- Le jeu d'audit tient dans le module (`JEU_AUDIT_CRITIQUE`) ; le banc s'exécute dans un journal de "
        "cicatrices temporaire et isolé, vide au départ, pour que le rapport ne dépende pas de l'état du poste."),
        ("- « Premier passage » : premier audit de la requête dans le processus, après un audit d'échauffement sur "
        "un autre texte (chargement de Z3 et des expressions régulières). « Médiane » : les répétitions du même "
        "audit dans le même processus. Les latences varient d'un poste et d'une exécution à l'autre ; elles "
        "sont hors scellé."),
        ("- L'économie de tokens compare le contexte certifié (preuves retenues et sourcées, ou message d'arrêt) "
        "au corpus brut qu'un RAG naïf transmettrait, à raison de 4 caractères par token. Sur des corpus aussi "
        "courts que ceux du jeu, elle sous-estime ce que rend un corpus réel."),
        ("- Un verdict `CERTIFIE_Z3_CONTREFACTUEL` prouve que la réponse est couverte par le corpus, que les "
        "propositions extraites ne se contredisent pas (Z3) et qu'aucune des trois contre-hypothèses n'aboutit. "
        "Il ne prouve pas que les sources disent vrai. L'extraction des étapes est lexicale."), "",
        "## Scellé", "",
        ("Le scellé couvre les verdicts attendus et obtenus et l'empreinte de chaque certificat, hors latences : "
        "une nouvelle exécution du banc doit le reproduire à l'identique."), "",
        f"`SHA-256 : {banc['scelle']}`", ""]
    return "\n".join(lignes)


def executer_banc_essai_retrocausal(rapport=None, repetitions: int = REPETITIONS_BANC, ecrire: bool = True,
                                    horloge=None) -> dict:
    """Évalue le moteur sur le jeu d'audit critique (cas nominal, donnée manquante, contradiction cachée,
    exception fiscale, cicatrisation après incident) et écrit le rapport Markdown vérifié. `rapport` : chemin du
    fichier (défaut : `chemin_rapport()`). Rend les mesures, la synthèse, le scellé et le chemin écrit."""
    if isinstance(repetitions, bool) or not isinstance(repetitions, int) or not 1 <= repetitions <= 1000:
        raise ErreurAudit("repetitions : entre 1 et 1000")
    horodatage = (horloge or cicatrisation._maintenant)()
    passages, admissions = [], []
    with tempfile.TemporaryDirectory(prefix="banc-retrocausal-") as dossier:
        moteur = MoteurRAGRetrocausalCertifie(cicatrices=cicatrisation.MoteurCicatrisation(
            dossier, horloge=lambda: horodatage))
        moteur.auditer(*_ECHAUFFEMENT)
        for passage in JEU_AUDIT_CRITIQUE:
            mesure = _mesurer(moteur, passage, repetitions)
            passages.append(mesure)
            if passage.correction:
                admission = moteur.cicatriser(moteur.auditer(passage.requete, list(passage.documents),
                                                             passage.reponse_candidate), passage.correction)
                admissions.append({
                    "cas": passage.cas, "requete": passage.requete, "incident": mesure["obtenu"],
                    "correction": passage.correction, "verdict": admission.verdict,
                    "certifiee": admission.certifiee, "score_immunite": admission.score_immunite,
                    "cicatrice": admission.cicatrice.id if admission.cicatrice else None,
                    "certificat_sha256": admission.certificat_sha256, "latence_ms": admission.latence_ms})
    synthese = _synthese(passages, admissions)
    scelle = hashlib.sha256(lacunes._canonique({
        "schema": SCHEMA_BANC, "version": VERSION,
        "passages": [[passage["cas"], passage["attendu"], passage["obtenu"], passage["empreinte_sha256"]]
                     for passage in passages],
        "admissions": [[admission["cas"], admission["verdict"], admission["cicatrice"]]
                       for admission in admissions]})).hexdigest()
    banc = {"schema": SCHEMA_BANC, "version": VERSION, "horodatage": horodatage, "repetitions": repetitions,
            "environnement": {"python": platform.python_version(), "z3": z3.get_version_string(),
                              "systeme": f"{platform.system()} {platform.machine()}"},
            "passages": passages, "admissions": admissions, "synthese": synthese, "scelle": scelle,
            "conforme": synthese["conformes"] == synthese["certificats_verifies"] == synthese["reproductibles"]
            == synthese["passages"] and all(admission["certifiee"] for admission in admissions),
            "tokens_cloud": 0, "rapport": None, "rapport_sha256": None}
    if ecrire:
        cible = Path(rapport) if rapport is not None else chemin_rapport()
        contenu = rediger_rapport(banc).encode("utf-8")
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_bytes(contenu)
        relu = cible.read_bytes()
        if relu != contenu or scelle.encode("ascii") not in relu:
            raise ErreurAudit(f"rapport : {cible} ne se relit pas à l'identique")
        banc.update(rapport=str(cible), rapport_sha256=hashlib.sha256(relu).hexdigest())
    return banc


# -------------------------------------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description=f"RAG rétro-causal certifié Z3 (v{VERSION}) : audit d'une "
                                        "requête sur des documents, ou banc d'essai et rapport.")
    analyseur.add_argument("--requete")
    analyseur.add_argument("--document", action="append", default=[], help="document source (répétable)")
    analyseur.add_argument("--reponse", default="", help="réponse candidate (défaut : verbalisée par le moteur)")
    analyseur.add_argument("--dossier", help="dossier du journal des cicatrices (défaut : celui du projet)")
    analyseur.add_argument("--banc", action="store_true", help="exécute le banc d'essai et écrit le rapport")
    analyseur.add_argument("--rapport", help=f"chemin du rapport (défaut : ${VARIABLE_RAPPORT} ou rapports/)")
    analyseur.add_argument("--repetitions", type=int, default=REPETITIONS_BANC)
    options = analyseur.parse_args(argv)
    try:
        if options.banc:
            banc = executer_banc_essai_retrocausal(options.rapport, options.repetitions)
            print(json.dumps({cle: banc[cle] for cle in ("synthese", "scelle", "conforme", "rapport",
                                                         "rapport_sha256")}, ensure_ascii=False, indent=2))
            return 0 if banc["conforme"] else 1
        sortie = auditer_rag_retrocausal(options.requete, options.document, options.reponse, options.dossier)
    except ErreurAudit as exc:
        print(f"refus : {cicatrisation.securite.masquer_secrets(str(exc))[0]}", file=sys.stderr)
        return 2
    print(json.dumps(sortie, ensure_ascii=False, indent=2))
    return 0 if sortie["certifie"] else 1


if __name__ == "__main__":
    sys.exit(main())
