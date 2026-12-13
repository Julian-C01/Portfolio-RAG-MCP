"""Étape 16 : agent cyclique Self-RAG (LangGraph), 100 % local et déterministe.

    START → preparer_requete → rechercher → auto_evaluer ─┬─► [validation_humaine] → finaliser → END
                                   ▲                      ├─► abstention → END
                                   └── reformuler_requete ◄┘

preparer_requete    Découpe prudente d'une question à plusieurs volets (decouper_question) et nettoyage
                    des données personnelles pour la recherche (nettoyer_pour_recherche) : la donnée est
                    retirée avec son étiquette (« mon e-mail : … »), pas remplacée par un jeton ([EMAIL]
                    deviendrait le mot-clé « email » pour BM25). Les identifiants métier restent : mêmes
                    motifs validés que securite.masquer_pii (clé IBAN, clé NIR, adresse IP).
rechercher          chercher_avec_garde_fous (cache, abstention, trace reliée par trace_parent) pour
                    chaque partie à traiter.
auto_evaluer        Critique déterministe de chaque partie (juger) : pertinente, ambigue, non_couverte.
reformuler_requete  Itération 1 : expansion (sigles, termes TF × IDF des premiers passages de l'étage 1),
                    reclassée par le Cross-Encoder sur la question d'origine. Itération 2 : bascule vers
                    la question brute si des données personnelles ont été retirées (la donnée était
                    peut-être la clé), sinon mots-clés seuls en mode « mots ».
validation_humaine  Option (validation_humaine=True) : interrupt() en zone grise (partie ambiguë ou non
                    couverte) ; état en mémoire seulement (InMemorySaver, jamais sur disque : il contient
                    la question brute), expiré après AGENT_VALIDATION_TTL_S ; reprise par
                    reprendre(thread_id, "valider" | "rejeter") (API : POST /agent/reprendre).
finaliser           Fusion par alternance des rangs entre les parties, doublons (document, section) retirés.

Les contrôles d'entrée (injection, blocage) et de sortie (neutralisation, masquage, contrat Pydantic)
sont ceux du mode direct : contrats._controler_question et contrats._assembler_reponse.

Garantie : une question sans donnée personnelle et non découpée suit exactement l'appel du mode direct
(même requête, même clé de cache) ; la boucle ne s'ouvre que si une partie n'est pas couverte, ou, pour
une partie dont des données personnelles ont été retirées, si elle reste ambiguë (bascule à l'itération 2).

Self-RAG au sens strict (Asai et al., 2023) suppose un LLM entraîné à produire ses jetons de critique ;
ici la critique est déterministe, plus proche de l'évaluateur de CRAG (Yan et al., 2024). Aucun LLM
n'est appelé et LANGSMITH_TRACING vaut false par défaut : aucun appel réseau."""
import os

os.environ.setdefault("LANGSMITH_TRACING", "false")  # avant LangGraph : aucun traçage distant par défaut

import operator  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from collections import Counter  # noqa: E402
from typing import Annotated, TypedDict  # noqa: E402

from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langgraph.types import Command, interrupt  # noqa: E402

import contrats  # noqa: E402
import observabilite  # noqa: E402
import securite  # noqa: E402
from contrats import ITERATIONS_MAX, SOUS_QUESTIONS_MAX, DeroulementAgent, SousQuestionAgent  # noqa: E402
from recherche_hybride import (MESSAGE_ABSTENTION, RERANKER_PAR_DEFAUT, SEUIL_ABSTENTION_CONFIANCE,  # noqa: E402
                               chercher, chercher_avec_garde_fous, enrichir_par_graphe, index_bm25, mots,
                               ouvrir_collection)

SEUIL_PERTINENCE = SEUIL_ABSTENTION_CONFIANCE  # même seuil que l'abstention (0,5) : aucun nouveau réglage
TERMES_EXPANSION = 3       # termes ajoutés au plus par l'expansion
PASSAGES_EXPANSION = 3     # passages de l'étage 1 lus pour les choisir
TTL_VALIDATION_S = float(os.environ.get("AGENT_VALIDATION_TTL_S", "900"))
VALIDATIONS_MAX = 100      # réponses en attente gardées au plus (au-delà, les plus anciennes sont oubliées)
LIMITE_RECURSION = 3 * ITERATIONS_MAX + 8  # super-étapes du graphe : 3 × itérations + 5, plus une marge
MESSAGE_PARTIEL = "Sans source fiable pour : {}"
MESSAGE_REJET = "Réponse écartée par la validation humaine : aucune source renvoyée"
MESSAGE_ATTENTE = ("Sources proposées en attente de validation humaine : POST /agent/reprendre avec "
                   "thread_id et decision (valider ou rejeter)")

# Sigles courants en entreprise (RH, juridique, finance, informatique), développés par l'expansion.
# Liste générique écrite pendant le développement (comme le jeu d'attaques de l'étape 15) ; le jeu de
# questions de base ne déclenche jamais l'expansion, elle ne peut donc pas y être réglée.
SIGLES = {
    "rh": "ressources humaines", "drh": "direction des ressources humaines",
    "rgpd": "protection des données personnelles", "dpo": "délégué à la protection des données",
    "cnil": "commission nationale informatique et libertés", "cse": "comité social et économique",
    "rtt": "réduction du temps de travail", "cp": "congés payés",
    "cdi": "contrat à durée indéterminée", "cdd": "contrat à durée déterminée",
    "tva": "taxe sur la valeur ajoutée", "ht": "hors taxes", "ttc": "toutes taxes comprises",
    "daf": "directeur administratif et financier", "dsi": "direction des systèmes d'information",
    "rssi": "responsable de la sécurité des systèmes d'information", "sla": "engagement de niveau de service",
    "mfa": "authentification multifacteur", "vpn": "réseau privé virtuel", "ndf": "note de frais",
    "ik": "indemnités kilométriques",
}

# --------------------------------------------------------------------------- découpe des questions

_GUILLEMETS = re.compile(r"[«»\"“”]")
_QUESTIONS_MULTIPLES = re.compile(r"(?<=\?)\s+(?=\S)|\s*;\s*")
_LIAISON_INITIALE = re.compile(r"^(?:et|puis|ainsi que|mais aussi|aussi|enfin)(?![\w-])[\s,]*", re.I)
_INTERROGATIF = (r"(?:(?:quel(?:le)?s?|combien|comment|pourquoi|qui|où|quand|est-ce|que|quoi|lequel|laquelle|"
                 r"lesquel(?:le)?s|dois-je|puis-je|faut-il|peut-on|doit-on|ai-je|a-t-on|y a-t-il)(?![\w-])|qu['’])")
_ET_INTERROGATIF = re.compile(rf"\s*,?\s+(?:et|ainsi que|puis)\s+(?={_INTERROGATIF})", re.I)
_PREP_DE = r"(?:de la\s|de l['’]|des\s|du\s|de\s|d['’])"
# Noms de relation qui introduisent plusieurs compléments : « les règles de X et de Y ».
_TETES = (r"r[eè]gles?|conditions?|modalit[eé]s?|proc[eé]dures?|politiques?|d[eé]lais?|montants?|plafonds?|"
          r"tarifs?|prix|co[uû]ts?|frais|droits?|obligations?|dur[eé]es?|limites?|seuils?|crit[eè]res?|"
          r"bar[eè]mes?|indemnit[eé]s?|horaires?|niveaux?|offres?|r[eé]gimes?|mati[eè]re")
_ET_DE = re.compile(rf"\s+et\s+(?={_PREP_DE})", re.I)
_TETE_DE = re.compile(rf"(?<![\w-])(?:{_TETES})\s+(?={_PREP_DE})", re.I)
# Une partie n'est gardée que si c'est une question : point d'interrogation, mot interrogatif (en tête
# seulement pour qui / que / quoi / où, qui servent aussi de relatifs) ou inversion du sujet (« faut-il »).
_QUESTION = re.compile(
    r"\?|(?<![\w-])(?:quel(?:le)?s?|combien|comment|pourquoi|quand|lequel|laquelle|lesquel(?:le)?s|est-ce)(?![\w-])"
    r"|^(?:(?:à|a|de|pour|par|avec|chez|sur|sous|dans|en|vers)\s+)?(?:qui|que|quoi|où|qu['’])(?![\w-])"
    r"|\w-(?:t-)?(?:il|elle|on|je|vous|nous|ils|elles)(?![\w-])", re.I)

# --------------------------------------------------------------------------- nettoyage des données personnelles

_JETON_PII = r"\[(?:EMAIL|IBAN|NIR|TEL|IP)\]"
_ETIQUETTE_PII = (r"(?:(?:mon|ma|mes|notre|nos|votre|vos|son|sa|ses|le|la|un|une)\s+|l['’])?"
                  r"(?:adresse\s+(?:e-?mail|mail|ip|[ée]lectronique)|e-?mail|mail|courriel|"
                  r"num[ée]ro\s+de\s+(?:t[ée]l[ée]phone|portable|mobile|s[ée]curit[ée]\s+sociale|s[ée]cu)|num[ée]ro|"
                  r"n°\s*(?:de\s+)?s[ée]cu(?:rit[ée]\s+sociale)?|t[ée]l[ée]phone|t[ée]l\.?|portable|mobile|"
                  r"iban|rib|nir|s[ée]curit[ée]\s+sociale|ip|contact)")
_PII_ET_ETIQUETTE = re.compile(rf"(?:(?<![\w-]){_ETIQUETTE_PII}\s*(?:est|:|=)?\s*)?{_JETON_PII}", re.I)
_RESTES = (
    (re.compile(r"\(\s*[,;:.]?\s*\)"), " "),                                    # parenthèses vidées
    (re.compile(r"^\s*(?:bonjour|salut|hello)(?![\w-])[\s,!.]*", re.I), ""),     # formule d'appel
    (re.compile(r"(?<![\w-])(?:je\s+suis(?:\s+joignable\s+(?:au|à|a))?|joignable\s+(?:au|à|a)|depuis)"
                r"\s*(?=[,;:.?!]|$)", re.I), " "),                               # amorce orpheline
    (re.compile(r"\s*([,;:])(?:\s*[,;:])+"), r"\1"),                            # ponctuation répétée
    (re.compile(r"\s+([,.])"), r"\1"),
    (re.compile(r"^[\s,;:.]+|[\s,;:]+$"), ""),
    (re.compile(r"^(?:et|ou)(?![\w-])[\s,;:]*", re.I), ""),                    # liaison orpheline en tête
    (re.compile(r"\s{2,}"), " "),
)


def _majuscule(texte):
    return texte[:1].upper() + texte[1:]


def nettoyer_pour_recherche(texte):
    """(texte pour la recherche, {type: nombre}) : données personnelles retirées avec leur étiquette,
    identifiants métier conservés. Sans donnée personnelle, le texte est renvoyé tel quel ; s'il ne
    reste rien, la chaîne renvoyée est vide (l'appelant décide alors de chercher sur la question brute)."""
    masque, compteur = securite.masquer_pii(texte)
    if not compteur:
        return texte, compteur
    propre = _PII_ET_ETIQUETTE.sub(" ", masque)
    for motif, remplacement in _RESTES:
        propre = motif.sub(remplacement, propre)
    return _majuscule(propre.strip()), compteur


def _terminer(partie, question):
    """Majuscule initiale ; point d'interrogation si la question d'origine en finit un."""
    partie = _majuscule(partie.strip(" ,;"))
    if question.rstrip().endswith("?") and not partie.endswith("?"):
        partie += " ?"
    return partie


def _coordination_de(morceau):
    """« <tête> de X et de Y » -> [« <tête> de X », « <tête> de Y »], après un nom de relation."""
    m = _ET_DE.search(morceau)
    if m:
        gauche, droite = morceau[:m.start()], morceau[m.end():]
        tetes = list(_TETE_DE.finditer(gauche))
        if tetes:
            return [gauche, gauche[:tetes[-1].end()] + droite]
    return [morceau]


def decouper_question(question):
    """Parties d'une question à plusieurs volets (au plus SOUS_QUESTIONS_MAX), sinon [question].
    Trois règles prudentes, dans l'ordre :
    1. plusieurs points d'interrogation ou un point-virgule : « … ? Et … ? » ;
    2. « et / ainsi que / puis » suivi d'un mot interrogatif : « … et combien … ? » ;
    3. même préposition « de » des deux côtés d'un « et », après un nom de relation (règles, délais,
       conditions…) : « les règles de télétravail et de remboursement » -> « les règles de télétravail »
       + « les règles de remboursement ».
    Aucune découpe en présence de guillemets, si une partie n'est pas une question (« J'ai oublié mon
    ordinateur ; qui prévenir ? », « Je pars à Lyon et combien… ? » : le contexte resterait orphelin),
    ni si une partie, données personnelles retirées, garde moins de deux mots pleins : « droits et
    obligations », « facture d'électricité et d'internet », « … ? Mon numéro : 06… » restent entiers."""
    texte = " ".join(question.split())
    parties = []
    if not _GUILLEMETS.search(texte):
        for morceau in _QUESTIONS_MULTIPLES.split(texte):
            morceau = _LIAISON_INITIALE.sub("", morceau.strip())
            if not morceau:
                continue
            sous = [s for s in _ET_INTERROGATIF.split(morceau) if s.strip()]
            if len(sous) == 1:
                sous = _coordination_de(morceau)
            if not all(_QUESTION.search(s.strip()) for s in sous):
                return [question]
            parties += [_terminer(s, texte) for s in sous]
    if not 1 < len(parties) <= SOUS_QUESTIONS_MAX:
        return [question]
    if any(len(mots(nettoyer_pour_recherche(p)[0])) < 2 for p in parties):
        return [question]
    return parties

# --------------------------------------------------------------------------- critique, expansion, fusion


def juger(tentative):
    """Critique déterministe d'une tentative (Self-RAG sans LLM) :
    - initiale et bascule_brute (la question posée, nettoyée ou non) : règle d'abstention de l'étape 14,
      puis « pertinente » si la confiance du Cross-Encoder atteint SEUIL_PERTINENCE, « ambigue » sinon ;
    - expansion et mots_cles (requêtes fabriquées) : couverte seulement si la confiance, mesurée sur la
      question d'origine, atteint SEUIL_PERTINENCE. La similarité ne compte plus : une requête enrichie de
      mots tirés des passages s'en rapproche mécaniquement, une question hors base passerait."""
    if not tentative["resultats"]:
        return "non_couverte"
    confiance = tentative["confiance"]
    if tentative["tentative"] in ("initiale", "bascule_brute"):
        if tentative["abstention"]:
            return "non_couverte"
        return "pertinente" if confiance is None or confiance >= SEUIL_PERTINENCE else "ambigue"
    return "pertinente" if confiance is not None and confiance >= SEUIL_PERTINENCE else "non_couverte"


def _remplace(tentative, actuelle):
    """Une bascule vers la question brute remplace une version nettoyée ambiguë si le Cross-Encoder
    juge son meilleur passage plus pertinent (cas où la donnée personnelle était la clé)."""
    return (tentative["tentative"] == "bascule_brute" and tentative["confiance"] is not None
            and actuelle["confiance"] is not None and tentative["confiance"] > actuelle["confiance"])


def passages_etage1(question, mode, options):
    """Fournisseur par défaut de l'expansion : passages de l'étage 1 (sans Cross-Encoder) et IDF de BM25."""
    collection = options.get("collection")
    bm25, _ = index_bm25(ouvrir_collection(collection))
    passages = chercher(question, PASSAGES_EXPANSION, mode, par_document=False, utiliser_reranker=False,
                        collection=collection)
    return passages, bm25.idf


def etendre_requete(question, etage1, mode, options):
    """Expansion lexicale : sigles développés, puis au plus TERMES_EXPANSION termes rares (TF × IDF) des
    premiers passages de l'étage 1, hors passages signalés comme injection, hors chiffres et mots courts."""
    connus = set(mots(question))
    ajouts = [SIGLES[m] for m in sorted(connus) if m in SIGLES]
    passages, idf = etage1(question, mode, options)
    frequences = Counter()
    for p in passages:
        if not p.get("alerte_injection"):
            frequences.update(m for m in mots(p.get("enfant") or p.get("extrait") or "")
                              if m not in connus and len(m) > 3 and not m.isdigit())
    scores = {m: n * idf.get(m, 0.0) for m, n in frequences.items()}
    termes = [m for m, s in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0])) if s > 0][:TERMES_EXPANSION]
    return " ".join([question, *ajouts, *termes])


def fusionner(listes, nombre):
    """Alternance des rangs entre les parties (le meilleur passage de chaque partie passe en premier),
    doublons (document, section) retirés. Une seule liste est renvoyée telle quelle."""
    vus, sortie = set(), []
    for rang in range(max((len(liste) for liste in listes), default=0)):
        for liste in listes:
            if rang < len(liste):
                r = liste[rang]
                cle = (r["source"], r.get("parent", r.get("morceau")), r.get("section"))
                if cle not in vus:
                    vus.add(cle)
                    sortie.append(r)
    return sortie[:nombre]


def _simple(resultat):
    """Valeurs Python simples (pas de scalaires numpy) : l'état doit pouvoir être sauvegardé."""
    return {k: (v.item() if hasattr(v, "item") else v) for k, v in resultat.items()}

# --------------------------------------------------------------------------- graphe


class EtatSelfRAG(TypedDict, total=False):
    # Entrée
    question_brute: str        # jamais exposée ni tracée en clair ; en mémoire seulement
    nombre: int
    mode: str
    validation_humaine: bool
    conflits: list             # contradictions CONTESTE du graphe temporel (étape 20)
    options: dict              # transmis au moteur : collection, utiliser_cache, utiliser_reranker…
    origine: str
    trace_id: str
    # preparer_requete
    pii_retirees: dict         # {type: nombre} retirés de la question pour la recherche
    sous_questions: list       # [{"brute", "nettoyee", "pii"}], 1 à SOUS_QUESTIONS_MAX
    reranker: bool             # sans Cross-Encoder, expansion et mots-clés ne peuvent rien prouver
    # boucle
    iteration: int             # 0 = tentative initiale, puis 1 à ITERATIONS_MAX
    a_chercher: list           # tâches du prochain passage dans rechercher
    tentatives: Annotated[list, operator.add]           # historique complet (réducteur d'ajout)
    verdicts: list             # par partie : pertinente | ambigue | non_couverte
    retenues: list             # par partie : tentative retenue, ou None
    latence_moteur_ms: Annotated[float, operator.add]   # temps passé dans le moteur (ONNX, ChromaDB, BM25)
    # sortie
    resultats: list
    decision: str              # finaliser | abstention | validee | rejetee


def _besoins(etat, iteration):
    """Parties à retraiter à une itération donnée, et comment (échelle fixe)."""
    besoins = []
    for i, (sq, verdict) in enumerate(zip(etat["sous_questions"], etat["verdicts"])):
        if iteration == 1:
            if verdict == "non_couverte" and etat["reranker"]:
                besoins.append((i, "expansion"))
        elif iteration == 2:
            if sq["pii"] and verdict in ("non_couverte", "ambigue"):
                besoins.append((i, "bascule_brute"))
            elif verdict == "non_couverte" and etat["reranker"] and etat["mode"] != "mots":
                besoins.append((i, "mots_cles"))
    return besoins


def aiguiller(etat):
    """Après auto_evaluer : reformuler tant qu'une partie peut encore être sauvée, sinon conclure."""
    if any(_besoins(etat, k) for k in range(etat["iteration"] + 1, ITERATIONS_MAX + 1)):
        return "reformuler_requete"
    verdicts = etat["verdicts"]
    if all(v == "non_couverte" for v in verdicts):
        return "abstention"
    if etat["validation_humaine"] and (etat.get("conflits") or any(v != "pertinente" for v in verdicts)):
        return "validation_humaine"
    return "finaliser"


def construire_graphe(moteur=None, etage1=None, checkpointer=None):
    """Graphe compilé. moteur : fonction de recherche (défaut chercher_avec_garde_fous) ; etage1 :
    fournisseur des passages et des IDF de l'expansion (défaut passages_etage1). Les tests injectent les
    deux ; checkpointer : InMemorySaver pour la validation humaine, None sinon (aucune sauvegarde)."""
    moteur = moteur or chercher_avec_garde_fous
    etage1 = etage1 or passages_etage1

    def preparer_requete(etat):
        brute = etat["question_brute"]
        sous = []
        for partie in decouper_question(brute):
            propre, compte = nettoyer_pour_recherche(partie)
            nettoyee = propre if mots(propre) else partie
            sous.append({"brute": partie, "nettoyee": nettoyee, "pii": bool(compte) and nettoyee != partie})
        options = etat["options"]
        reranker = (RERANKER_PAR_DEFAUT if options.get("utiliser_reranker") is None
                    else bool(options["utiliser_reranker"]))
        return {"pii_retirees": securite.masquer_pii(brute)[1], "sous_questions": sous, "reranker": reranker,
                "iteration": 0, "verdicts": ["non_couverte"] * len(sous), "retenues": [None] * len(sous),
                "a_chercher": [{"i": i, "tentative": "initiale", "rappel": s["nettoyee"], "reference": None,
                                "mode": etat["mode"], "cache": None} for i, s in enumerate(sous)]}

    def rechercher(etat):
        nouvelles, total_ms = [], 0.0
        for tache in etat["a_chercher"]:
            options = dict(etat["options"])
            if tache["cache"] is False:
                options["utiliser_cache"] = False
            t0 = time.perf_counter()
            brut = moteur(tache["rappel"], etat["nombre"], tache["mode"], origine=etat["origine"],
                          question_reranker=tache["reference"], trace_parent=etat["trace_id"], **options)
            ms = (time.perf_counter() - t0) * 1000
            total_ms += ms
            nouvelles.append({"i": tache["i"], "iteration": etat["iteration"], "tentative": tache["tentative"],
                              "abstention": brut["abstention"], "confiance": brut["score_confiance"],
                              "similarite": brut["similarite_max"], "cache_hit": brut["cache_hit"],
                              "latence_etage1_ms": brut["latence_etage1_ms"],
                              "latence_reranker_ms": brut["latence_reranker_ms"],
                              "resultats": [_simple(r) for r in brut["resultats"]], "moteur_ms": round(ms, 2)})
        return {"tentatives": nouvelles, "latence_moteur_ms": total_ms, "a_chercher": []}

    def auto_evaluer(etat):
        verdicts, retenues = list(etat["verdicts"]), list(etat["retenues"])
        for t in etat["tentatives"]:
            if t["iteration"] != etat["iteration"]:
                continue
            verdict = juger(t)
            if verdict == "non_couverte":
                continue
            actuelle = retenues[t["i"]]
            if actuelle is None or _remplace(t, actuelle):
                retenues[t["i"]], verdicts[t["i"]] = t, verdict
        return {"verdicts": verdicts, "retenues": retenues}

    def reformuler_requete(etat):
        iteration = etat["iteration"] + 1
        while not _besoins(etat, iteration):  # itération sans travail sautée (bascule différée à la 2e)
            iteration += 1
        taches, ms = [], 0.0
        for i, tentative in _besoins(etat, iteration):
            sq = etat["sous_questions"][i]
            if tentative == "expansion":
                t0 = time.perf_counter()
                rappel = etendre_requete(sq["nettoyee"], etage1, etat["mode"], etat["options"])
                ms += (time.perf_counter() - t0) * 1000
                tache = {"rappel": rappel, "reference": sq["nettoyee"], "mode": etat["mode"]}
            elif tentative == "bascule_brute":
                tache = {"rappel": sq["brute"], "reference": None, "mode": etat["mode"]}
            else:
                tache = {"rappel": " ".join(mots(sq["nettoyee"])), "reference": sq["nettoyee"], "mode": "mots"}
            taches.append({"i": i, "tentative": tentative, "cache": False, **tache})
        return {"iteration": iteration, "a_chercher": taches, "latence_moteur_ms": ms}

    def validation_humaine(etat):
        decision = interrupt({
            "sous_questions": [securite.masquer_pii(s["nettoyee"])[0] for s in etat["sous_questions"]],
            "verdicts": etat["verdicts"], "contradictions": etat.get("conflits") or [],
            "sources": [[r["source"] for r in t["resultats"]] if t else [] for t in etat["retenues"]]})
        return {"decision": "validee" if decision == "valider" else "rejetee"}

    def finaliser(etat):
        return {"resultats": fusionner([t["resultats"] for t in etat["retenues"] if t], etat["nombre"]),
                "decision": etat.get("decision") or "finaliser"}

    def abstention(etat):
        return {"resultats": [], "decision": etat.get("decision") or "abstention"}

    graphe = StateGraph(EtatSelfRAG)
    for noeud in (preparer_requete, rechercher, auto_evaluer, reformuler_requete, validation_humaine,
                  finaliser, abstention):
        graphe.add_node(noeud.__name__, noeud)
    graphe.add_edge(START, "preparer_requete")
    graphe.add_edge("preparer_requete", "rechercher")
    graphe.add_edge("rechercher", "auto_evaluer")
    graphe.add_conditional_edges("auto_evaluer", aiguiller,
                                 ["reformuler_requete", "validation_humaine", "finaliser", "abstention"])
    graphe.add_edge("reformuler_requete", "rechercher")
    graphe.add_conditional_edges("validation_humaine",
                                 lambda etat: "finaliser" if etat["decision"] == "validee" else "abstention",
                                 ["finaliser", "abstention"])
    graphe.add_edge("finaliser", END)
    graphe.add_edge("abstention", END)
    return graphe.compile(checkpointer=checkpointer)

# --------------------------------------------------------------------------- façade

_SAUVEGARDE = InMemorySaver()  # validation humaine : état en mémoire seulement, jamais sur disque
_EN_ATTENTE = {}               # thread_id -> réponse en attente (graphe, requête, contrôles, échéance)
_GRAPHES = {}                  # (moteur, etage1, avec sauvegarde) -> graphe compilé une seule fois
_verrou = threading.Lock()


def _graphe(moteur, etage1, validation):
    cle = (moteur, etage1, bool(validation))
    with _verrou:
        if cle not in _GRAPHES:
            _GRAPHES[cle] = construire_graphe(moteur, etage1, _SAUVEGARDE if validation else None)
        return _GRAPHES[cle]


def prechauffer():
    """Compile les graphes par défaut (démarrage de l'API) : la première requête agent ne paie pas ce coût."""
    _graphe(None, None, False)
    _graphe(None, None, True)


def _purger(place=0):
    """Oublie les validations expirées, puis les plus anciennes au-delà de VALIDATIONS_MAX - place
    (place=1 avant d'en ajouter une). Appelé sous _verrou. « Plus ancienne » : ordre d'arrivée (ordre du
    dict), pas l'échéance : sous Windows, time.monotonic() avance par pas d'environ 15 ms et deux
    validations rapprochées auraient la même."""
    maintenant = time.monotonic()
    expirees = [t for t, attente in _EN_ATTENTE.items() if attente["expire"] <= maintenant]
    restantes = [t for t in _EN_ATTENTE if t not in expirees]
    a_oublier = expirees + restantes[:max(0, len(restantes) - VALIDATIONS_MAX + place)]
    for thread_id in a_oublier:
        _EN_ATTENTE.pop(thread_id, None)
        _SAUVEGARDE.delete_thread(thread_id)


def validations_en_attente():
    with _verrou:
        _purger()
        return len(_EN_ATTENTE)


def _texte(sous_question):
    return securite.masquer_pii(sous_question["nettoyee"])[0]  # jamais la version brute


def _repondre(requete, etat, controle, origine, trace_id, statut, thread_id, latence_ms, moteur_ms,
              trace_parent=None):
    """Assemble la réponse de l'agent (contrôles de sortie du mode direct) et écrit sa trace."""
    sous, verdicts, retenues, tentatives = (etat["sous_questions"], etat["verdicts"], etat["retenues"],
                                            etat["tentatives"])
    reprise = trace_parent is not None
    if statut == "en_attente_validation":
        resultats = fusionner([t["resultats"] for t in retenues if t], requete.nombre)
    else:
        resultats = etat.get("resultats") or []
    decision = etat.get("decision")
    abstention = statut != "en_attente_validation" and decision in ("abstention", "rejetee")
    bloc_graphe = None
    if contrats.graphe_demande(requete) and resultats:  # une fois, après la fusion des parties
        resultats, bloc_graphe = enrichir_par_graphe(" ".join(s["nettoyee"] for s in sous), resultats,
                                                     requete.nombre, etat["options"].get("collection"),
                                                     requete.date_reference)
    non_couvertes = [f"« {_texte(s)} »" for s, v in zip(sous, verdicts) if v == "non_couverte"]
    partiel = MESSAGE_PARTIEL.format(" ; ".join(non_couvertes)) if non_couvertes else None
    if statut == "en_attente_validation":
        message = MESSAGE_ATTENTE + (f" ; {partiel}" if partiel else "")
    elif decision == "rejetee":
        message = MESSAGE_REJET
    elif decision == "abstention":
        message = MESSAGE_ABSTENTION
    else:
        message = partiel
    initiales = {t["i"]: t for t in tentatives if t["tentative"] == "initiale"}
    references = [t for t in retenues if t] or list(initiales.values())
    confiances = [t["confiance"] for t in references if t["confiance"] is not None]
    similarites = [t["similarite"] for t in references if t["similarite"] is not None]
    etage1 = [t["latence_etage1_ms"] for t in tentatives if t["latence_etage1_ms"] is not None]
    rerank = [t["latence_reranker_ms"] for t in tentatives if t["latence_reranker_ms"] is not None]
    surcout = max(0.0, latence_ms - moteur_ms)
    # Tours de reformulation réellement joués (une bascule seule, palier 2, compte pour un tour).
    tours = max(0, len({t["iteration"] for t in tentatives}) - 1)
    agent = DeroulementAgent(
        statut=statut, thread_id=thread_id, iterations=tours,
        sous_questions=[SousQuestionAgent(
            texte=_texte(s), verdict=v,
            confiance=(r or initiales.get(i) or {}).get("confiance"),
            tentatives=[t["tentative"] for t in tentatives if t["i"] == i],
            retenue=r["tentative"] if r else None,
            sources=[x["source"] for x in r["resultats"]] if r else [])
            for i, (s, v, r) in enumerate(zip(sous, verdicts, retenues))],
        pii_retirees_recherche=etat["pii_retirees"], nb_recherches=len(tentatives),
        latence_moteur_ms=round(moteur_ms, 2), surcout_ms=round(surcout, 2))
    brut = {"trace_id": trace_id, "abstention": abstention, "message": message,
            "cache_hit": not reprise and bool(tentatives) and all(t["cache_hit"] for t in tentatives),
            "score_confiance": min(confiances) if confiances else None,
            "similarite_max": min(similarites) if similarites else None,
            "latence_etage1_ms": round(sum(etage1), 1) if etage1 and not reprise else None,
            "latence_reranker_ms": round(sum(rerank), 1) if rerank and not reprise else None,
            "latence_totale_ms": round(latence_ms, 2), "resultats": resultats, "graphe": bloc_graphe}
    trace = {"type": "agent_reprise" if reprise else "agent", "trace_id": trace_id, "origine": origine,
             "strategie": "agent", "mode": requete.mode, "nombre": requete.nombre, "cache_hit": brut["cache_hit"],
             "abstention": abstention, "statut": statut, "iterations": tours,
             "nb_sous_questions": len(sous), "verdicts": verdicts,
             "tentatives": [t["tentative"] for t in tentatives], "nb_recherches": 0 if reprise else len(tentatives),
             "pii_retirees": etat["pii_retirees"], "score_confiance": brut["score_confiance"],
             "latence_moteur_ms": round(moteur_ms, 2), "surcout_ms": round(surcout, 2),
             "latence_totale_ms": brut["latence_totale_ms"],
             "source_top1": resultats[0]["source"] if resultats else None, "nb_resultats": len(resultats)}
    if reprise:
        trace["trace_parent"] = trace_parent
    observabilite.enregistrer(trace, requete.question)
    return contrats._assembler_reponse(requete, "agent", brut, controle, origine, agent,
                                       etat["options"].get("collection"))


def repondre_agent(requete, origine="python", moteur=None, etage1=None, **options):
    """Recherche par l'agent : mêmes contrôles d'entrée et de sortie que le mode direct, graphe entre
    les deux. options : transmis au moteur (collection, utiliser_cache, utiliser_reranker…).
    Renvoie une ReponseRAG (strategie="agent", bloc agent). Si requete.validation_humaine et zone
    grise : statut « en_attente_validation » et thread_id, à passer à reprendre()."""
    if not isinstance(requete, contrats.RequeteRecherche):
        requete = contrats.RequeteRecherche.model_validate(requete)
    t0 = time.perf_counter()
    controle = contrats._controler_question(requete, "agent", origine, t0)
    if controle[-1] is not None:
        return controle[-1]
    trace_id = observabilite.nouveau_trace_id()
    graphe = _graphe(moteur, etage1, requete.validation_humaine)
    config = {"recursion_limit": LIMITE_RECURSION}
    thread_id = None
    if requete.validation_humaine:
        with _verrou:
            _purger(place=1)
        thread_id = secrets.token_hex(16)
        config["configurable"] = {"thread_id": thread_id}
    etat_initial = {"question_brute": requete.question, "nombre": requete.nombre, "mode": requete.mode,
                    "validation_humaine": requete.validation_humaine, "options": options, "origine": origine,
                    "trace_id": trace_id, "tentatives": [], "latence_moteur_ms": 0.0, "decision": ""}
    if requete.validation_humaine and contrats.temporel_demande(requete):
        _, alertes = contrats.etat_temporel(requete.question, options.get("collection"), requete.date_reference)
        etat_initial["conflits"] = [a for a in alertes if a["type"] == "conflit"]
    try:
        etat = graphe.invoke(etat_initial, config)
    except Exception as erreur:
        if thread_id:
            _SAUVEGARDE.delete_thread(thread_id)
        observabilite.enregistrer({"type": "agent", "trace_id": trace_id, "origine": origine, "strategie": "agent",
                                   "erreur": f"{type(erreur).__name__}: {erreur}",
                                   "latence_totale_ms": round((time.perf_counter() - t0) * 1000, 2)},
                                  requete.question)
        raise
    latence_ms = (time.perf_counter() - t0) * 1000
    if etat.get("__interrupt__"):
        with _verrou:
            _EN_ATTENTE[thread_id] = {"expire": time.monotonic() + TTL_VALIDATION_S, "graphe": graphe,
                                      "requete": requete, "origine": origine, "controle": controle,
                                      "trace_id": trace_id}
        statut = "en_attente_validation"
    else:
        if thread_id:
            _SAUVEGARDE.delete_thread(thread_id)
            thread_id = None
        statut = "terminee"
    return _repondre(requete, etat, controle, origine, trace_id, statut, thread_id, latence_ms,
                     etat["latence_moteur_ms"])


def reprendre(thread_id, decision, origine="python"):
    """Applique la décision humaine (« valider » ou « rejeter ») à une réponse en attente, puis oublie
    son état. KeyError si le thread_id est inconnu, déjà traité ou expiré (après TTL_VALIDATION_S)."""
    if decision not in ("valider", "rejeter"):
        raise ValueError("décision attendue : valider ou rejeter")
    t0 = time.perf_counter()
    with _verrou:
        _purger()
        attente = _EN_ATTENTE.pop(thread_id, None)
    if attente is None:
        raise KeyError("validation inconnue ou expirée")
    config = {"configurable": {"thread_id": thread_id}, "recursion_limit": LIMITE_RECURSION}
    try:
        etat = attente["graphe"].invoke(Command(resume=decision), config)
    finally:
        _SAUVEGARDE.delete_thread(thread_id)
    statut = "validee" if etat.get("decision") == "validee" else "rejetee"
    return _repondre(attente["requete"], etat, attente["controle"], origine, observabilite.nouveau_trace_id(),
                     statut, None, (time.perf_counter() - t0) * 1000, 0.0, trace_parent=attente["trace_id"])
