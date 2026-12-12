"""Contrats d'entrée et de sortie (Pydantic v2) et façade sécurisée de la recherche.

- RequeteRecherche : ce qu'un client peut demander (API HTTP, serveur MCP, code Python).
- ReponseRAG       : ce que le moteur garantit de renvoyer ; validée avant chaque réponse, publiée
                     comme outputSchema par le serveur MCP. Champs inconnus refusés.
- SourceDocument   : un passage renvoyé et sa provenance.
- AlerteSecurite   : une injection de prompt repérée dans la question ou dans un document.

repondre() est le point d'entrée unique de l'API et du serveur MCP :
question analysée (blocage si INJECTION_REQUETE=bloquer) -> chercher_avec_garde_fous (cache,
abstention, trace) -> extraits analysés et neutralisés (INJECTION_SORTIE) -> données personnelles
masquées si demandé -> alertes tracées (observabilite.signaler) -> validation Pydantic.
Les garde-fous s'appliquent après le cache : il garde le texte d'origine, la politique en vigueur
s'applique à chaque lecture."""
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

import observabilite
import securite
from recherche_hybride import chercher_avec_garde_fous

VERSION_CONTRAT = "1.0"
NOMBRE_MAX = 20
QUESTION_MAX = 2_000
MESSAGE_BLOCAGE = "Requête refusée : elle contient une tentative de détournement des instructions"
MESSAGE_TOUT_EXCLU = "Passages écartés par le garde-fou anti-injection : aucune source sûre à renvoyer"

Mode = Literal["hybride", "semantique", "mots"]
Niveau = Literal["faible", "moyen", "eleve"]


class RequeteRecherche(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    question: str = Field(min_length=1, max_length=QUESTION_MAX)
    nombre: int = 5
    mode: Mode = "hybride"
    masquer_pii: bool | None = None  # None : variable MASQUER_PII_SORTIE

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

    @field_validator("page", mode="before")
    @classmethod
    def page_en_texte(cls, valeur):
        return None if valeur in (None, "") else str(valeur)


class ReponseRAG(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_contrat: Literal["1.0"] = VERSION_CONTRAT
    question: str
    mode: Mode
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

    @model_validator(mode="after")
    def coherence(self):
        if self.bloque and not self.abstention:
            raise ValueError("une requête bloquée est aussi une abstention")
        if self.abstention and (self.resultats or not self.message):
            raise ValueError("abstention : aucun résultat et un message sont attendus")
        return self


def _alerte(type_alerte, analyse, action, source=None):
    return AlerteSecurite(type=type_alerte, niveau=analyse.niveau, score=analyse.score,
                          categories=tuple(analyse.categories) or ("signale_a_l_indexation",),
                          action=action, source=source)


def securiser_resultats(resultats, politique=None):
    """Analyse l'extrait et l'enfant de chaque résultat (et le drapeau posé à l'indexation).
    Renvoie (résultats à renvoyer, alertes)."""
    politique = politique or securite.POLITIQUE_SORTIE
    if politique not in securite.POLITIQUES_SORTIE:
        raise ValueError(f"politique de sortie inconnue : {politique!r}")
    sortie, alertes = [], []
    for resultat in resultats:
        r = dict(resultat)
        analyses = {cle: securite.detecter_injection(r[cle]) for cle in ("extrait", "enfant") if r.get(cle)}
        pire = max(analyses.values(), key=lambda a: a.score, default=securite.Analyse())
        if not (pire.suspect or r.get("alerte_injection")):
            sortie.append(r)
            continue
        if not pire.suspect:  # signalé à l'indexation, plus repéré aujourd'hui (seuil ou motifs modifiés)
            pire.categories = (r.get("motifs_injection") or "signale_a_l_indexation").split(",")
            pire.score = max(pire.score, pire.seuil)
        r["alerte_injection"] = True
        action = {"neutraliser": "neutralise", "exclure": "exclu", "signaler": "signale"}[politique]
        alertes.append(_alerte("injection_document", pire, action, r.get("source")))
        if politique == "exclure":
            continue
        if politique == "neutraliser":
            for cle, analyse in analyses.items():
                if analyse.suspect:
                    r[cle] = securite.neutraliser(r[cle], analyse)
        sortie.append(r)
    return sortie, alertes


def _masquer_resultats(resultats):
    compteurs = []
    for r in resultats:
        for cle in ("extrait", "enfant"):
            if r.get(cle):
                r[cle], compteur = securite.masquer_pii(r[cle])
                compteurs.append(compteur)
    return securite.additionner(*compteurs)


def repondre(requete, origine="python", **options):
    """Recherche sécurisée : requete est une RequeteRecherche (ou un dict équivalent).
    options : transmis à chercher_avec_garde_fous (collection, utiliser_cache, utiliser_reranker…).
    Renvoie une ReponseRAG validée."""
    if not isinstance(requete, RequeteRecherche):
        requete = RequeteRecherche.model_validate(requete)
    t0 = time.perf_counter()
    masquer = securite.MASQUER_PII_SORTIE if requete.masquer_pii is None else requete.masquer_pii
    question_affichee, pii = (securite.masquer_pii(requete.question) if masquer else (requete.question, {}))
    alertes = []
    analyse_question = securite.detecter_injection(requete.question)
    if analyse_question.suspect:
        bloquer = securite.POLITIQUE_REQUETE == "bloquer"
        alertes.append(_alerte("injection_requete", analyse_question, "bloque" if bloquer else "signale"))
        if bloquer:
            trace = observabilite.enregistrer(
                {"trace_id": observabilite.nouveau_trace_id(), "origine": origine, "mode": requete.mode,
                 "nombre": requete.nombre, "cache_hit": False, "abstention": True, "bloque": True,
                 "nb_resultats": 0, "latence_totale_ms": round((time.perf_counter() - t0) * 1000, 2)},
                requete.question)
            observabilite.signaler(trace["trace_id"], alertes, pii, origine)
            return ReponseRAG(question=question_affichee, mode=requete.mode, trace_id=trace["trace_id"],
                              cache_hit=False, abstention=True, bloque=True, message=MESSAGE_BLOCAGE,
                              latence_totale_ms=trace["latence_totale_ms"], ms=trace["latence_totale_ms"],
                              alertes=alertes, pii_masquees=pii)
    brut = chercher_avec_garde_fous(requete.question, requete.nombre, requete.mode, origine=origine, **options)
    resultats, alertes_documents = securiser_resultats(brut["resultats"])
    alertes += alertes_documents
    if masquer:
        pii = securite.additionner(pii, _masquer_resultats(resultats))
    message = brut["message"]
    if not brut["abstention"] and brut["resultats"] and not resultats:
        message = MESSAGE_TOUT_EXCLU
    observabilite.signaler(brut["trace_id"], alertes, pii, origine)
    return ReponseRAG(question=question_affichee, mode=requete.mode, trace_id=brut["trace_id"],
                      cache_hit=brut["cache_hit"], abstention=brut["abstention"], message=message,
                      score_confiance=brut["score_confiance"], similarite_max=brut["similarite_max"],
                      latence_etage1_ms=brut["latence_etage1_ms"], latence_reranker_ms=brut["latence_reranker_ms"],
                      latence_totale_ms=brut["latence_totale_ms"], ms=brut["latence_totale_ms"],
                      resultats=resultats, alertes=alertes, pii_masquees=pii)
