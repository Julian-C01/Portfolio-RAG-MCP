"""Essaim décentralisé : trois agents qui ne se connaissent pas et ne communiquent que par le bus.

requete.recue -> AgentRecherche -> passages.trouves -> AgentVerification -> passages.verifies
-> AgentSynthese -> reponse.prete

Le retriever est injectable : callable(question) -> liste de passages, ou dict
{"resultats", "historique", "contradictions", "abstention", "score_confiance", "similarite_max"}.
"""
import threading
import time
import uuid

import securite
from bus_agents import SAUTS_DEFAUT, BusEvenements, MessageAgent
from controle_acces import ContexteIdentite, identite_active
from contrats import (
    MESSAGE_BLOCAGE,
    MESSAGE_TOUT_EXCLU,
    QUESTION_MAX,
    AlerteSecurite,
    ReponseRAG,
    securiser_resultats,
)
from mycelium import ReseauMycelium
from outils.bouclier_tokens import compresser_texte, estimer_jetons

REQUETE = "requete.recue"
TROUVES = "passages.trouves"
VERIFIES = "passages.verifies"
REPONSE = "reponse.prete"

NOMBRE_PASSAGES = 5
JETONS_PAR_PASSAGE = 400
MESSAGE_ABSTENTION = "Aucune source fiable trouvée dans la base documentaire"
MESSAGE_ECARTES = "Passages obsolètes ou contradictoires écartés : aucune source fiable à renvoyer"
MESSAGE_PANNE = "Un agent de l'essaim a échoué : aucune réponse fiable"
MESSAGE_DELAI = "Délai dépassé : aucune réponse fiable"


def retriever_par_defaut(question: str) -> dict:
    """Recherche hybride du projet et mémoire temporelle du graphe (imports lourds à la demande).
    L'identité éventuelle est lue dans le contexte (controle_acces.identite_courante)."""
    from recherche_hybride import chercher_avec_garde_fous, etat_temporel

    brut = chercher_avec_garde_fous(question, NOMBRE_PASSAGES, origine="essaim")
    historique, contradictions = ([], []) if brut["abstention"] else etat_temporel(question)
    return {**brut, "historique": historique, "contradictions": contradictions}


def sources_non_fiables(historique: list[dict], contradictions: list[dict]) -> set[str]:
    """Sources à écarter : valeurs remplacées, sources périmées et sources en conflit ouvert."""
    en_vigueur = {(h["sujet"], h["attribut"], s) for h in historique if h.get("en_vigueur") for s in h["sources"]}
    actives = {source for _, _, source in en_vigueur}
    ecartees = {s for h in historique if not h.get("en_vigueur") and h.get("statut") == "REMPLACE"
                for s in h["sources"] if s not in actives}
    for alerte in contradictions:
        for source in alerte["sources"]:
            if alerte["type"] == "conflit" or (alerte["sujet"], alerte["attribut"], source) not in en_vigueur:
                ecartees.add(source)
    return ecartees


class _Agent:
    nom = ""
    ecoute = ""
    publie = ""

    def __init__(self, bus: BusEvenements):
        self.bus = bus
        bus.abonner(self.ecoute, self.recevoir)

    def recevoir(self, message: MessageAgent) -> None:
        debut = time.perf_counter()
        try:
            charge = self.traiter(message)
        except Exception as erreur:  # noqa: BLE001 - échec isolé, traité ci-dessous
            charge = {"question": message.charge.get("question", ""), "passages": [],
                      "erreur": type(erreur).__name__}
        trace = [*message.charge.get("trace", []), {
            "agent": self.nom, "recu": message.sujet, "publie": self.publie, "saut": message.saut,
            "duree_ms": round((time.perf_counter() - debut) * 1000, 2), "erreur": charge.get("erreur")}]
        pii = securite.additionner(message.charge.get("pii_masquees"), charge.get("pii_masquees"))
        self.bus.publier(MessageAgent(
            id_correlation=message.id_correlation, emetteur=self.nom, sujet=self.publie,
            charge={**charge, "trace": trace, "pii_masquees": pii},
            saut=message.saut + 1, max_sauts=message.max_sauts))

    def traiter(self, message: MessageAgent) -> dict:
        raise NotImplementedError


class AgentRecherche(_Agent):
    nom, ecoute, publie = "recherche", REQUETE, TROUVES

    def __init__(self, bus: BusEvenements, retriever=None):
        self.retriever = retriever or retriever_par_defaut
        super().__init__(bus)

    def traiter(self, message: MessageAgent) -> dict:
        question = message.charge["question"]
        analyse = securite.detecter_injection(question)
        alertes = []
        if analyse.suspect:
            bloquer = securite.POLITIQUE_REQUETE == "bloquer"
            alertes.append({"type": "injection_requete", "niveau": analyse.niveau, "score": analyse.score,
                            "categories": list(analyse.categories) or ["injection"],
                            "action": "bloque" if bloquer else "signale"})
            if bloquer:
                return {"question": question, "passages": [], "alertes": alertes, "bloque": True}
        brut = self.retriever(question)
        if not isinstance(brut, dict):
            brut = {"resultats": list(brut)}
        return {"question": question, "alertes": alertes,
                "passages": [] if brut.get("abstention") else brut.get("resultats", []),
                **{cle: brut.get(cle) for cle in ("score_confiance", "similarite_max")},
                "historique": brut.get("historique") or [], "contradictions": brut.get("contradictions") or []}


class AgentVerification(_Agent):
    nom, ecoute, publie = "verification", TROUVES, VERIFIES

    def traiter(self, message: MessageAgent) -> dict:
        charge = message.charge
        passages = charge.get("passages", [])
        ecartees = sources_non_fiables(charge.get("historique", []), charge.get("contradictions", []))
        fiables = [p for p in passages if p.get("source") not in ecartees and not p.get("obsolete")
                   and str(p.get("extrait") or "").strip()]
        nb_perimes = len(passages) - len(fiables)
        # Politique « exclure » : entre agents, un passage piégé n'est pas transmis, même neutralisé.
        surs, alertes = securiser_resultats(fiables, "exclure")
        economises = 0
        for passage in surs:
            avant = estimer_jetons(passage["extrait"])
            passage["extrait"] = compresser_texte(passage["extrait"], JETONS_PAR_PASSAGE)
            economises += max(avant - estimer_jetons(passage["extrait"]), 0)
            if passage.get("enfant"):
                passage["enfant"] = compresser_texte(passage["enfant"], JETONS_PAR_PASSAGE)
        return {**{cle: charge.get(cle) for cle in ("question", "bloque", "erreur", "score_confiance",
                                                    "similarite_max")},
                "passages": surs, "nb_perimes": nb_perimes, "nb_injections": len(fiables) - len(surs),
                "tokens_economises": economises,
                "alertes": [*charge.get("alertes", []), *(a.model_dump(mode="json") for a in alertes)]}


class AgentSynthese(_Agent):
    nom, ecoute, publie = "synthese", VERIFIES, REPONSE

    def traiter(self, message: MessageAgent) -> dict:
        charge = message.charge
        passages = charge.get("passages", [])
        if charge.get("bloque"):
            motif = MESSAGE_BLOCAGE
        elif charge.get("erreur"):
            motif = MESSAGE_PANNE
        elif passages:
            motif = None
        elif charge.get("nb_injections"):
            motif = MESSAGE_TOUT_EXCLU
        elif charge.get("nb_perimes"):
            motif = MESSAGE_ECARTES
        else:
            motif = MESSAGE_ABSTENTION
        reponse = _reponse(message.id_correlation, charge.get("question", ""), passages, motif,
                           bloque=bool(charge.get("bloque")), alertes=charge.get("alertes", []),
                           pii=charge.get("pii_masquees", {}), score=charge.get("score_confiance"),
                           similarite=charge.get("similarite_max"))
        return {"reponse": reponse, "tokens_economises": charge.get("tokens_economises", 0),
                "erreur": charge.get("erreur")}


def _reponse(correlation, question, passages, motif, *, bloque=False, alertes=(), pii=None, score=None,
             similarite=None, duree_ms=0.0) -> dict:
    return ReponseRAG(
        question=question, mode="hybride", trace_id=correlation, cache_hit=False,
        abstention=motif is not None, bloque=bloque, message=motif, score_confiance=score,
        similarite_max=similarite, latence_totale_ms=duree_ms, ms=duree_ms, resultats=passages,
        alertes=[AlerteSecurite(**a) for a in alertes], pii_masquees=pii or {}).model_dump(mode="json")


class CoordinateurDecentralise:
    """Publie la question et attend la réponse portant le même id_correlation."""

    def __init__(self, retriever=None, bus: BusEvenements | None = None, max_sauts: int = SAUTS_DEFAUT,
                 mycelium=None):
        """mycelium : réseau de télémétrie ; None = en mémoire, False = désactivé."""
        self.bus = bus or BusEvenements()
        self.max_sauts = max_sauts
        self._attentes: dict[str, tuple[threading.Event, list]] = {}
        self._verrou = threading.Lock()
        self.agents = (AgentRecherche(self.bus, retriever), AgentVerification(self.bus), AgentSynthese(self.bus))
        self.bus.abonner(REPONSE, self._recevoir)
        self.mycelium = ReseauMycelium(False) if mycelium is None else mycelium or None
        if self.mycelium is not None:
            self.mycelium.connecter_bus(self.bus)

    def _recevoir(self, message: MessageAgent) -> None:
        with self._verrou:
            attente = self._attentes.get(message.id_correlation)
        if attente:
            attente[1].append(message.charge)
            attente[0].set()

    def executer(self, question: str, timeout_s: float = 5.0, identite: ContexteIdentite | None = None) -> dict:
        """identite (v1.21) : les passages visibles par cette identité uniquement, cache compris.
        None = pas de contrôle d'accès (comportement d'avant la v1.21)."""
        question = (question or "").strip()
        if not 1 <= len(question) <= QUESTION_MAX:
            raise ValueError(f"question de 1 à {QUESTION_MAX} caractères attendue")
        debut = time.perf_counter()
        correlation = uuid.uuid4().hex
        fini, recu = threading.Event(), []
        with self._verrou:
            self._attentes[correlation] = (fini, recu)
        message = MessageAgent(id_correlation=correlation, emetteur="coordinateur", sujet=REQUETE,
                               charge={"question": question}, max_sauts=self.max_sauts)

        def publier():
            try:
                # Le fil ne voit pas l'identité de l'appelant : on la pose ici, pour toute la chaîne d'agents.
                with identite_active(identite):
                    self.bus.publier(message)
            finally:
                fini.set()  # chaîne interrompue (anti-boucle) : inutile d'attendre le délai

        # Fil séparé : un retriever bloqué ne doit pas faire dépasser timeout_s à l'appelant.
        fil = threading.Thread(target=publier, daemon=True)
        fil.start()
        termine = fini.wait(timeout_s)
        if recu and self.mycelium is not None:
            fil.join(0.05)  # laisse le capteur, abonné parallèle, finir sa mesure
        with self._verrou:
            del self._attentes[correlation]
        duree = round((time.perf_counter() - debut) * 1000, 2)
        if recu:
            charge = recu[0]
            reponse = {**charge["reponse"], "latence_totale_ms": duree, "ms": duree}
        else:
            charge = {}
            affichee = securite.masquer_pii(securite.masquer_secrets(question)[0])[0]
            reponse = _reponse(correlation, affichee, [], MESSAGE_PANNE if termine else MESSAGE_DELAI,
                               duree_ms=duree)
        return {"reponse": reponse, "trace_agents": charge.get("trace", []), "duree_ms": duree,
                "tokens_economises": charge.get("tokens_economises", 0)}
