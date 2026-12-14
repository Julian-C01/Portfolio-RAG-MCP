"""Contrats d'entrée et de sortie (Pydantic v2) et façade sécurisée de la recherche.

- RequeteRecherche : ce qu'un client peut demander (API HTTP, serveur MCP, code Python).
- ReponseRAG       : ce que le moteur garantit de renvoyer ; validée avant chaque réponse, publiée
                     comme outputSchema par le serveur MCP. Champs inconnus refusés.
- SourceDocument   : un passage renvoyé et sa provenance.
- AlerteSecurite   : une injection de prompt repérée dans la question ou dans un document.
- DeroulementAgent : déroulé de l'agent Self-RAG (strategie="agent", étape 16) : sous-questions
                     nettoyées, verdicts, itérations, statut de la validation humaine, surcoût.
- RequeteReprise   : décision humaine sur une réponse en attente (POST /agent/reprendre).

repondre() est le point d'entrée unique de l'API et du serveur MCP :
question analysée (blocage si INJECTION_REQUETE=bloquer) -> chercher_avec_garde_fous (cache,
abstention, trace) -> extraits analysés et neutralisés (INJECTION_SORTIE) -> données personnelles
masquées si demandé -> alertes tracées (observabilite.signaler) -> validation Pydantic.
Les garde-fous s'appliquent après le cache : il garde le texte d'origine, la politique en vigueur
s'applique à chaque lecture.
strategie="agent" (ou STRATEGIE=agent) confie la recherche au graphe d'agent_self_rag.py, entre les
mêmes contrôles d'entrée (_controler_question) et de sortie (_assembler_reponse) ; la stratégie
« direct » (défaut) reste celle de la v1.4. Contrat 1.1 : ajouts seulement (strategie,
validation_humaine, bloc agent). Contrat 1.2 (étape 17) : ajouts seulement (option graphe, bloc
graphe, provenance et chemin_graphe des sources) ; sans "graphe": true ni GRAPHE=1, mêmes résultats.
Contrat 1.3 (étape 20) : ajouts seulement (options temporel et date_reference ; alertes_contradiction,
historique_temporel). version_contrat ne vaut « 1.3 » que pour une requête temporelle."""
import hashlib
import os
import re
import time
from datetime import date
from itertools import pairwise
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

import graphe_connaissances
import observabilite
import securite
from recherche_hybride import chercher_avec_garde_fous, etat_temporel

VERSION_CONTRAT = "1.2"
VERSION_CONTRAT_TEMPOREL = "1.3"
NOMBRE_MAX = 20
QUESTION_MAX = 2_000
ITERATIONS_MAX = 2       # reformulations au plus par l'agent
SOUS_QUESTIONS_MAX = 3   # parties au plus d'une question découpée par l'agent
MESSAGE_BLOCAGE = "Requête refusée : elle contient une tentative de détournement des instructions"
MESSAGE_TOUT_EXCLU = "Passages écartés par le garde-fou anti-injection : aucune source sûre à renvoyer"
STRATEGIES = ("direct", "agent")
STRATEGIE_PAR_DEFAUT = os.environ.get("STRATEGIE", STRATEGIES[0]).strip().lower()
if STRATEGIE_PAR_DEFAUT not in STRATEGIES:
    raise ValueError(f"STRATEGIE={STRATEGIE_PAR_DEFAUT!r} : attendu {', '.join(STRATEGIES)}")

Mode = Literal["hybride", "semantique", "mots"]
Niveau = Literal["faible", "moyen", "eleve"]
Strategie = Literal["direct", "agent"]
Verdict = Literal["pertinente", "ambigue", "non_couverte"]
StatutAgent = Literal["terminee", "en_attente_validation", "validee", "rejetee"]
Tentative = Literal["initiale", "expansion", "bascule_brute", "mots_cles"]


class RequeteRecherche(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    question: str = Field(min_length=1, max_length=QUESTION_MAX)
    nombre: int = 5
    mode: Mode = "hybride"
    masquer_pii: bool | None = None  # None : variable MASQUER_PII_SORTIE
    strategie: Strategie | None = None  # None : variable STRATEGIE (« direct » par défaut)
    validation_humaine: bool = False    # agent seulement : pause en zone grise, reprise par POST /agent/reprendre
    graphe: bool | None = None          # None : variable GRAPHE (désactivé par défaut)
    temporel: bool | None = None        # None : vrai si date_reference est donnée, sinon variable TEMPOREL
    date_reference: date | None = None  # date à laquelle lire les faits (défaut : aujourd'hui)

    @field_validator("nombre", mode="before")
    @classmethod
    def borner_nombre(cls, valeur):
        """Comme avant l'étape 15 : un nombre hors bornes est ramené entre 1 et NOMBRE_MAX, pas refusé."""
        if isinstance(valeur, bool):
            raise ValueError("nombre entier attendu")
        try:
            return max(1, min(int(valeur), NOMBRE_MAX))
        except (TypeError, ValueError):
            raise ValueError("nombre entier attendu") from None


class AlerteSecurite(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: Literal["injection_requete", "injection_document"]
    niveau: Niveau
    score: int = Field(ge=0)
    categories: tuple[str, ...] = Field(min_length=1)
    action: Literal["signale", "neutralise", "exclu", "bloque"]
    source: str | None = None  # document concerné (injection_document)


class SourceDocument(BaseModel):
    model_config = ConfigDict(extra="ignore")  # métadonnées internes (morceau, parent, distance…) non exposées

    source: str
    source_fichier: str | None = None
    format: str | None = None
    section: str | None = None
    page: str | None = None
    extrait: str
    enfant: str | None = None
    score_rerank: float | None = None
    score_rrf: float | None = None
    rang_semantique: int | None = Field(None, ge=1)
    rang_mots_cles: int | None = Field(None, ge=1)
    rang_etage1: int | None = Field(None, ge=1)
    alerte_injection: bool = False
    provenance: Literal["recherche", "graphe"] = "recherche"  # graphe : document pont (étape 17)
    chemin_graphe: list[str] = Field(default_factory=list)     # relations qui mènent à ce document

    @field_validator("page", mode="before")
    @classmethod
    def page_en_texte(cls, valeur):
        return None if valeur in (None, "") else str(valeur)


class SousQuestionAgent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    texte: str  # partie de la question, données personnelles retirées (jamais la version brute)
    verdict: Verdict
    confiance: float | None = Field(None, ge=0, le=1)
    tentatives: list[Tentative] = Field(min_length=1)
    retenue: Tentative | None = None  # tentative dont les sources sont renvoyées (None : partie non couverte)
    sources: list[str] = Field(default_factory=list)


class DeroulementAgent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statut: StatutAgent
    thread_id: str | None = Field(None, pattern=r"^[0-9a-f]{32}$")  # en attente de validation seulement
    iterations: int = Field(ge=0, le=ITERATIONS_MAX)  # tours de reformulation joués
    sous_questions: list[SousQuestionAgent] = Field(min_length=1, max_length=SOUS_QUESTIONS_MAX)
    pii_retirees_recherche: dict[str, int] = Field(default_factory=dict)
    nb_recherches: int = Field(ge=0)
    latence_moteur_ms: float = Field(ge=0)
    surcout_ms: float = Field(ge=0)  # latence de l'agent hors appels au moteur (orchestration et nœuds)

    @model_validator(mode="after")
    def coherence(self):
        if (self.statut == "en_attente_validation") != (self.thread_id is not None):
            raise ValueError("thread_id attendu si, et seulement si, la réponse attend une validation humaine")
        return self


class PontGraphe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    sauts: int = Field(ge=0, le=graphe_connaissances.SAUTS_MAX)  # 0 : fiche d'une entité citée
    chemin: list[str] = Field(min_length=1)


class DeroulementGraphe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entites_question: list[str] = Field(default_factory=list)  # noms du lexique ou codes, jamais de PII
    ponts: list[PontGraphe] = Field(default_factory=list, max_length=graphe_connaissances.PONTS_MAX)
    latence_ms: float = Field(ge=0)


class AlerteContradiction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["conflit", "source_perimee"]
    sujet: str
    attribut: str
    valeurs: list[str] = Field(min_length=2)
    sources: list[str] = Field(min_length=1)
    dates: list[date] = Field(default_factory=list)  # date_document des sources


class EtatHistorique(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sujet: str
    attribut: str
    valeur: str
    valide_depuis: date | None = None
    valide_jusqua: date | None = None  # exclu ; None : intervalle ouvert
    statut: Literal["ACTIF", "REMPLACE", "CONTESTE"]  # à ce jour
    en_vigueur: bool                                  # à date_reference
    date_document: date | None = None
    remplace_par: list[str] = Field(default_factory=list)
    conflit_avec: list[str] = Field(default_factory=list)
    sources: list[str] = Field(min_length=1)


class RequeteReprise(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    thread_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    decision: Literal["valider", "rejeter"]


class ReponseRAG(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_contrat: Literal["1.2", "1.3"] = VERSION_CONTRAT
    question: str
    mode: Mode
    strategie: Strategie = "direct"
    trace_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    cache_hit: bool
    abstention: bool
    bloque: bool = False
    message: str | None = None
    score_confiance: float | None = Field(None, ge=0, le=1)
    similarite_max: float | None = Field(None, ge=-1, le=1)
    latence_etage1_ms: float | None = Field(None, ge=0)
    latence_reranker_ms: float | None = Field(None, ge=0)
    latence_totale_ms: float = Field(ge=0)
    ms: float = Field(ge=0)  # alias historique de latence_totale_ms (API v1.x)
    resultats: list[SourceDocument] = Field(default_factory=list)
    alertes: list[AlerteSecurite] = Field(default_factory=list)
    pii_masquees: dict[str, int] = Field(default_factory=dict)
    agent: DeroulementAgent | None = None
    graphe: DeroulementGraphe | None = None
    date_reference: date | None = None
    alertes_contradiction: list[AlerteContradiction] = Field(default_factory=list)
    historique_temporel: list[EtatHistorique] = Field(default_factory=list)

    @model_validator(mode="after")
    def coherence(self):
        if self.version_contrat == VERSION_CONTRAT and (self.alertes_contradiction or self.historique_temporel
                                                        or self.date_reference):
            raise ValueError("champs temporels réservés au contrat 1.3")
        if self.bloque and not self.abstention:
            raise ValueError("une requête bloquée est aussi une abstention")
        if self.abstention and (self.resultats or not self.message):
            raise ValueError("abstention : aucun résultat et un message sont attendus")
        if self.strategie == "direct" and self.agent is not None:
            raise ValueError("bloc agent réservé à strategie='agent'")
        if self.strategie == "agent" and self.agent is None and not self.bloque:
            raise ValueError("strategie='agent' : bloc agent attendu (sauf requête bloquée)")
        if self.agent and self.agent.statut == "en_attente_validation" and self.abstention:
            raise ValueError("une réponse en attente de validation propose des sources : pas d'abstention")
        return self


def _alerte(type_alerte, analyse, action, source=None):
    return AlerteSecurite(type=type_alerte, niveau=analyse.niveau, score=analyse.score,
                          categories=tuple(analyse.categories) or ("signale_a_l_indexation",),
                          action=action, source=source)


_CHAMPS_TEXTE = ("extrait", "enfant", "section", "page", "format")
_CHAMPS_NOM = ("source", "source_fichier")
_ACTIONS = {"neutraliser": "neutralise", "exclure": "exclu", "signaler": "signale"}
_SANS_INVISIBLES = {ord(c): None for c in securite.INVISIBLES}
# Caractères examinés de part et d'autre d'une jonction entre deux passages : une formule tient dans la
# fenêtre courte (coût par caractère) ; commentaire HTML et image piégée peuvent être bien plus longs.
_FENETRE, _FENETRE_LONGUE = 150, 1000


def _analyse_nom(nom):
    """Analyse d'un nom de document, séparateurs compris et remplacés par des espaces."""
    variantes = (nom, re.sub(r"[_\-.]+", " ", nom), re.sub(r"[\W_]+", " ", nom))
    return max(map(securite.detecter_injection, variantes), key=lambda a: a.score)


def securiser_nom(nom: str) -> str:
    """Nom de document inchangé s'il est sain ; sinon (injection ou secret) un substitut stable, qui ne
    reprend que l'extension."""
    nom = str(nom)
    if not (_analyse_nom(nom).suspect or securite.detecter_secrets(nom)):
        return nom
    extension = re.search(r"\.[A-Za-z0-9]{1,5}\Z", nom)
    empreinte = hashlib.sha256(nom.encode("utf-8", "replace")).hexdigest()[:8]
    return f"document_masque_{empreinte}{extension.group(0) if extension else ''}"


def _fenetre(fin):
    return _FENETRE_LONGUE if any(m in fin[-_FENETRE_LONGUE:] for m in ("<!--", "](")) else _FENETRE


def _jonction(fin, debut):
    """(analyse, taille de fenêtre) si une charge est à cheval sur les deux textes (le score de la
    jonction dépasse celui des deux côtés réunis), sinon None."""
    n = _fenetre(fin)
    fin, debut = fin[-n:], debut[:n]
    # Fin de phrase puis majuscule : aucun mot n'a été coupé, inutile de recoller sans espace.
    phrase_finie = fin.endswith((".", "!", "?")) and debut[:1].isupper()
    for liant in (" ",) if phrase_finie else ("", " "):  # coupure entre deux mots ou au milieu d'un mot
        analyse = securite.detecter_injection(fin + liant + debut)
        if analyse.suspect and analyse.score > (securite.detecter_injection(fin).score
                                                + securite.detecter_injection(debut).score):
            return analyse, n
    return None


def _couper(fin, debut, n):
    """Retire de la fin d'un texte et du début du suivant la charge à cheval sur les deux."""
    a, b = fin.translate(_SANS_INVISIBLES), debut.translate(_SANS_INVISIBLES)
    for liant in ("", " "):
        g, d = a[-n:], b[:n]
        joint = g + liant + d
        net = securite.neutraliser(joint)
        if net == joint:
            continue
        p = len(os.path.commonprefix((joint, net)))
        s = min(len(os.path.commonprefix((joint[::-1], net[::-1]))), len(joint) - p)
        if p < len(g):
            a = a[:-len(g)] + g[:p] + securite.REMPLACEMENT_INJECTION
        if s < len(d):
            b = securite.REMPLACEMENT_INJECTION + d[len(d) - s:] + b[len(d):]
    if any(securite.detecter_injection(a[-n:] + liant + b[:n]).suspect for liant in ("", " ")):
        return securite.REMPLACEMENT_INJECTION, securite.REMPLACEMENT_INJECTION
    return a, b


def _controler_jonctions(elements, politique):
    """Paires de passages consécutifs, dans les deux ordres. elements : [(résultat, analyses)]."""
    for (r1, a1), (r2, a2) in pairwise(elements):
        for premier, second, analyses1, analyses2 in ((r1, r2, a1, a2), (r2, r1, a2, a1)):
            coupee = False
            for cle in ("extrait", "enfant"):
                if not (premier.get(cle) and second.get(cle)):
                    continue
                # Un enfant repris de son extrait n'est revu que si la jonction des extraits est suspecte.
                if cle == "enfant" and not coupee and all(x[cle] in x.get("extrait", "") for x in (premier, second)):
                    continue
                trouve = _jonction(premier[cle], second[cle])
                if trouve is None:
                    continue
                coupee = True
                analyses1.append(trouve[0])
                analyses2.append(trouve[0])
                if politique == "neutraliser":
                    premier[cle], second[cle] = _couper(premier[cle], second[cle], trouve[1])


def securiser_resultats(resultats, politique=None):
    """Analyse chaque champ texte issu des documents (extrait, enfant, noms, section, chemin_graphe…),
    le drapeau posé à l'indexation et les jonctions entre passages consécutifs (charge coupée en deux).
    Renvoie (résultats à renvoyer, alertes)."""
    politique = politique or securite.POLITIQUE_SORTIE
    if politique not in securite.POLITIQUES_SORTIE:
        raise ValueError(f"politique de sortie inconnue : {politique!r}")
    elements = []  # (copie du résultat, analyses suspectes)
    for resultat in resultats:
        r = dict(resultat)
        suspectes = []

        def controler(valeur, analyse, remplacement, suspectes=suspectes):
            if not analyse.suspect:
                return valeur
            suspectes.append(analyse)
            return remplacement(valeur, analyse) if politique == "neutraliser" else valeur

        for cle in _CHAMPS_TEXTE:
            if isinstance(r.get(cle), str) and r[cle]:
                r[cle] = controler(r[cle], securite.detecter_injection(r[cle]), securite.neutraliser)
        for cle in _CHAMPS_NOM:
            if r.get(cle):
                r[cle] = controler(r[cle], _analyse_nom(r[cle]), lambda nom, _: securiser_nom(nom))
        if r.get("chemin_graphe"):
            r["chemin_graphe"] = [controler(c, securite.detecter_injection(c), securite.neutraliser)
                                  for c in r["chemin_graphe"]]
        elements.append((r, suspectes))

    def signale(element):
        return bool(element[1] or element[0].get("alerte_injection"))

    _controler_jonctions(elements, politique)
    if politique == "exclure":  # retirer un passage en rapproche deux autres : on recommence
        restants, avant = [e for e in elements if not signale(e)], None
        while len(restants) != avant:
            avant = len(restants)
            _controler_jonctions(restants, politique)
            restants = [e for e in restants if not signale(e)]

    sortie, alertes = [], []
    for element in elements:
        r, suspectes = element
        if not signale(element):
            sortie.append(r)
            continue
        pire = max(suspectes, key=lambda a: a.score, default=None)
        if pire is None:  # signalé à l'indexation, plus repéré aujourd'hui (seuil ou motifs modifiés)
            pire = securite.Analyse()
            pire.categories = (r.get("motifs_injection") or "signale_a_l_indexation").split(",")
            pire.score = pire.seuil
        r["alerte_injection"] = True
        source = r.get("source")
        if source and politique != "signaler":
            source = securiser_nom(source)
        alertes.append(_alerte("injection_document", pire, _ACTIONS[politique], source))
        if politique != "exclure":
            sortie.append(r)
    return sortie, alertes


def _securiser_entrees(entrees, politique):
    """Historique temporel et contradictions (valeurs et noms tirés des documents) : (entrées, alertes)."""
    sortie, alertes = [], []
    for entree in entrees:
        e, suspectes = dict(entree), []

        def controler(valeur, nom, suspectes=suspectes):
            analyse = _analyse_nom(valeur) if nom else securite.detecter_injection(valeur)
            if not analyse.suspect:
                return valeur
            suspectes.append(analyse)
            if politique == "signaler":
                return valeur
            return securiser_nom(valeur) if nom else securite.neutraliser(valeur, analyse)

        for cle in ("sujet", "attribut", "valeur", "valeurs", "remplace_par", "conflit_avec", "sources"):
            valeur = e.get(cle)
            if isinstance(valeur, str):
                e[cle] = controler(valeur, False)
            elif valeur:
                e[cle] = [controler(v, cle == "sources") for v in valeur]
        if suspectes:
            source = (e.get("sources") or [None])[0]
            alertes.append(_alerte("injection_document", max(suspectes, key=lambda a: a.score),
                                   _ACTIONS[politique], source))
            if politique == "exclure":
                continue
        sortie.append(e)
    return sortie, alertes


def _masquer_resultats(resultats):
    compteurs = []
    for r in resultats:
        for cle in ("extrait", "enfant"):
            if r.get(cle):
                r[cle], compteur = securite.masquer_pii(r[cle])
                compteurs.append(compteur)
    return securite.additionner(*compteurs)


def _controler_question(requete, strategie, origine, t0):
    """Contrôles d'entrée communs aux deux stratégies : masquage de la question affichée et analyse
    anti-injection (blocage si INJECTION_REQUETE=bloquer). Renvoie le tuple
    (masquer, question_affichee, pii, alertes, réponse bloquée ou None)."""
    masquer = securite.MASQUER_PII_SORTIE if requete.masquer_pii is None else requete.masquer_pii
    question_affichee, pii = (securite.masquer_pii(requete.question) if masquer else (requete.question, {}))
    alertes = []
    analyse_question = securite.detecter_injection(requete.question)
    if analyse_question.suspect:
        bloquer = securite.POLITIQUE_REQUETE == "bloquer"
        alertes.append(_alerte("injection_requete", analyse_question, "bloque" if bloquer else "signale"))
        if bloquer:
            trace = {"trace_id": observabilite.nouveau_trace_id(), "origine": origine, "mode": requete.mode,
                     "nombre": requete.nombre, "cache_hit": False, "abstention": True, "bloque": True,
                     "nb_resultats": 0, "latence_totale_ms": round((time.perf_counter() - t0) * 1000, 2)}
            if strategie == "agent":
                trace = {"type": "agent", "strategie": "agent", **trace}
            trace = observabilite.enregistrer(trace, requete.question)
            observabilite.signaler(trace["trace_id"], alertes, pii, origine)
            return masquer, question_affichee, pii, alertes, ReponseRAG(
                question=question_affichee, mode=requete.mode, strategie=strategie, trace_id=trace["trace_id"],
                cache_hit=False, abstention=True, bloque=True, message=MESSAGE_BLOCAGE,
                latence_totale_ms=trace["latence_totale_ms"], ms=trace["latence_totale_ms"],
                alertes=alertes, pii_masquees=pii)
    return masquer, question_affichee, pii, alertes, None


def _assembler_reponse(requete, strategie, brut, controle, origine, agent=None, collection=None):
    """Contrôles de sortie communs : extraits analysés et neutralisés (INJECTION_SORTIE), données
    personnelles masquées si demandé, alertes tracées, validation Pydantic.
    brut : dict au format de chercher_avec_garde_fous ; controle : tuple de _controler_question."""
    masquer, question_affichee, pii, alertes, _ = controle
    resultats, alertes_documents = securiser_resultats(brut["resultats"])
    alertes = alertes + alertes_documents
    if masquer:
        pii = securite.additionner(pii, _masquer_resultats(resultats))
    message = brut["message"]
    if not brut["abstention"] and brut["resultats"] and not resultats:
        message = MESSAGE_TOUT_EXCLU
    politique = securite.POLITIQUE_SORTIE
    reecrire = politique != "signaler"

    def nom_sortie(nom):
        return securiser_nom(nom) if reecrire else nom

    def texte_sortie(texte):
        analyse = securite.detecter_injection(texte)
        return securite.neutraliser(texte, analyse) if reecrire else texte

    graphe = brut.get("graphe")
    if graphe:  # un pont écarté par la politique de sortie ne doit plus être annoncé
        renvoyees = {r["source"] for r in resultats}
        graphe = {**graphe, "entites_question": [texte_sortie(e) for e in graphe.get("entites_question", [])],
                  "ponts": [{**p, "source": nom_sortie(p["source"]), "chemin": [texte_sortie(c) for c in p["chemin"]]}
                            for p in graphe["ponts"] if nom_sortie(p["source"]) in renvoyees]}
    if agent is not None:  # le bloc agent cite aussi les documents par leur nom
        agent = agent.model_copy(update={"sous_questions": [
            s.model_copy(update={"sources": [nom_sortie(n) for n in s.sources]}) for s in agent.sous_questions]})
    temporel = {}
    if temporel_demande(requete):
        jour = requete.date_reference or date.fromisoformat(graphe_connaissances.aujourd_hui())
        historique, contradictions = ([], []) if brut["abstention"] else etat_temporel(requete.question, collection,
                                                                                       jour)
        historique, alertes_historique = _securiser_entrees(historique, politique)
        contradictions, alertes_contradictions = _securiser_entrees(contradictions, politique)
        alertes = alertes + alertes_historique + alertes_contradictions
        temporel = {"version_contrat": VERSION_CONTRAT_TEMPOREL, "date_reference": jour,
                    "historique_temporel": historique, "alertes_contradiction": contradictions}
    observabilite.signaler(brut["trace_id"], alertes, pii, origine)
    return ReponseRAG(**temporel, question=question_affichee, mode=requete.mode, strategie=strategie, trace_id=brut["trace_id"],
                      cache_hit=brut["cache_hit"], abstention=brut["abstention"], message=message,
                      score_confiance=brut["score_confiance"], similarite_max=brut["similarite_max"],
                      latence_etage1_ms=brut["latence_etage1_ms"], latence_reranker_ms=brut["latence_reranker_ms"],
                      latence_totale_ms=brut["latence_totale_ms"], ms=brut["latence_totale_ms"],
                      resultats=resultats, alertes=alertes, pii_masquees=pii, agent=agent, graphe=graphe)


def graphe_demande(requete):
    return graphe_connaissances.ACTIF if requete.graphe is None else requete.graphe


def temporel_demande(requete):
    if requete.temporel is not None:
        return requete.temporel
    return requete.date_reference is not None or graphe_connaissances.TEMPOREL


def repondre(requete, origine="python", **options):
    """Recherche sécurisée : requete est une RequeteRecherche (ou un dict équivalent).
    options : transmis à chercher_avec_garde_fous (collection, utiliser_cache, utiliser_reranker…).
    strategie « agent » : agent_self_rag.repondre_agent, importé à la demande (la stratégie « direct »
    ne charge pas LangGraph). Renvoie une ReponseRAG validée."""
    if not isinstance(requete, RequeteRecherche):
        requete = RequeteRecherche.model_validate(requete)
    if (requete.strategie or STRATEGIE_PAR_DEFAUT) == "agent":
        from agent_self_rag import repondre_agent
        return repondre_agent(requete, origine, **options)
    t0 = time.perf_counter()
    controle = _controler_question(requete, "direct", origine, t0)
    if controle[-1] is not None:
        return controle[-1]
    if graphe_demande(requete):  # transmis seulement s'il sert : sans graphe, l'appel reste celui de la v1.5
        options["graphe"] = True
        if requete.date_reference:
            options["date_reference"] = requete.date_reference
    brut = chercher_avec_garde_fous(requete.question, requete.nombre, requete.mode, origine=origine, **options)
    return _assembler_reponse(requete, "direct", brut, controle, origine, collection=options.get("collection"))
