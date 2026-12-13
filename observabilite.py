"""Observabilité du moteur : une trace JSON par requête et des statistiques agrégées en temps réel.

- Trace : une ligne JSON par requête dans logs/traces_rag.jsonl (TRACES_FICHIER pour changer) :
  trace_id, horodatage UTC, origine (api, mcp, python), mode, cache_hit, abstention, score de
  confiance du Top 1, décomposition des temps (latence_etage1_ms, latence_reranker_ms,
  latence_totale_ms), document du Top 1.
- Confidentialité (RGPD) : la question n'est pas écrite, seulement l'empreinte SHA-256 tronquée de
  la question aux données personnelles masquées (securite.masquer_pii) : elle suffit à repérer les
  questions répétées sans permettre de retrouver un e-mail ou un IBAN par force brute.
  TRACES_QUESTIONS=1 ajoute la question en clair, données personnelles masquées, pour le débogage ;
  le message d'une erreur est masqué de la même façon. pii_question donne le nombre masqué par type.
- Sécurité : signaler() ajoute une ligne {"type": "securite"} reliée à la requête par son trace_id
  (alertes d'injection : type, niveau, score, catégories, action, document ; jamais le texte suspect)
  et le nombre de données personnelles masquées dans la réponse.
- Statistiques (GET /metrics de api_http.py) : depuis le démarrage du processus, percentiles de
  latence sur les FENETRE dernières requêtes.
- Agent (étape 16) : une ligne {"type": "agent"} par question (itérations, verdicts, tentatives,
  temps moteur, surcoût) ; ses recherches internes portent son trace_id dans trace_parent et sont
  écrites en {"type": "sous_recherche"} : elles ne comptent pas comme des requêtes. Une décision de
  validation humaine donne une ligne {"type": "agent_reprise"}.

Rotation : au-delà de TRACES_TAILLE_MAX_MO (10 Mo), le fichier devient .1, les anciens se décalent et
seules TRACES_ARCHIVES (5) archives sont conservées (.1 à .5). TRACES_TAILLE_MAX_MO=0 la désactive.

TRACES=0 désactive l'écriture du fichier ; les statistiques restent calculées."""
import hashlib
import json
import math
import os
import threading
import time
import unicodedata
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import securite

RACINE = Path(__file__).resolve().parent
FICHIER_TRACES = Path(os.environ.get("TRACES_FICHIER", RACINE / "logs" / "traces_rag.jsonl"))
ACTIVES = os.environ.get("TRACES", "1").lower() not in ("0", "false", "non", "off")
QUESTIONS_EN_CLAIR = os.environ.get("TRACES_QUESTIONS", "0").lower() in ("1", "true", "oui", "on")
FENETRE = 10_000
TAILLE_MAX_TRACES = int(float(os.environ.get("TRACES_TAILLE_MAX_MO", "10")) * 1024 * 1024)
ARCHIVES_TRACES = int(os.environ.get("TRACES_ARCHIVES", "5"))

_verrou = threading.Lock()
_compteurs = {}
_latences = deque(maxlen=FENETRE)  # (latence_totale_ms, cache_hit)
_surcouts = deque(maxlen=FENETRE)  # surcoût de l'agent hors moteur (ms)
_rerankings = {}  # {mode_reranking: nombre de recherches, sous-recherches de l'agent comprises}
_depuis = 0.0


def reinitialiser():
    global _depuis
    with _verrou:
        _compteurs.update(requetes=0, cache_hits=0, abstentions=0, erreurs=0, alertes_injection=0,
                          requetes_avec_alerte=0, pii_masquees=0, sous_recherches=0, erreurs_sous_recherches=0,
                          requetes_agent=0, reformulations=0, validations_demandees=0, validations_humaines=0)
        _latences.clear()
        _surcouts.clear()
        _rerankings.clear()
        _depuis = time.time()


reinitialiser()


def nouveau_trace_id():
    return uuid.uuid4().hex


def empreinte(question):
    """Empreinte stable de la question (espaces, casse et accents ignorés), sans la révéler.
    Calculée après masquage des données personnelles : deux questions qui ne diffèrent que par
    l'e-mail ou l'IBAN ont la même empreinte, qui ne permet donc pas de retrouver ces données."""
    question, _ = securite.masquer_pii(question)
    texte = unicodedata.normalize("NFKD", " ".join(question.lower().split()))
    texte = "".join(c for c in texte if not unicodedata.combining(c))
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()[:16]


def enregistrer(trace, question=None):
    """Ajoute la trace au fichier JSONL et aux statistiques. Ne lève jamais d'exception :
    un disque plein ne doit pas faire échouer une recherche. Une trace avec trace_parent (recherche
    interne de l'agent) est une « sous_recherche » : écrite, mais pas comptée comme une requête."""
    defaut = "sous_recherche" if trace.get("trace_parent") and "type" not in trace else "requete"
    trace = {"type": defaut, "horodatage": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **trace}
    if trace.get("erreur"):
        trace["erreur"] = securite.masquer_pii(str(trace["erreur"]))[0]
    if question is not None:
        masquee, pii = securite.masquer_pii(question)
        trace["question_empreinte"] = empreinte(question)
        if pii:
            trace["pii_question"] = pii
        if QUESTIONS_EN_CLAIR:
            trace["question"] = masquee
    with _verrou:
        sous_recherche = trace["type"] == "sous_recherche"
        if trace.get("erreur"):
            _compteurs["erreurs_sous_recherches" if sous_recherche else "erreurs"] += 1
        elif sous_recherche:
            _compteurs["sous_recherches"] += 1
        else:
            _compteurs["requetes"] += 1
            _compteurs["cache_hits"] += bool(trace.get("cache_hit"))
            _compteurs["abstentions"] += bool(trace.get("abstention"))
            _latences.append((trace["latence_totale_ms"], bool(trace.get("cache_hit"))))
            if trace["type"] == "agent":
                _compteurs["requetes_agent"] += 1
                _compteurs["reformulations"] += sum(t != "initiale" for t in trace.get("tentatives") or ())
                _compteurs["validations_demandees"] += trace.get("statut") == "en_attente_validation"
                if trace.get("surcout_ms") is not None:
                    _surcouts.append(trace["surcout_ms"])
            elif trace["type"] == "agent_reprise":
                _compteurs["validations_humaines"] += 1
        if mode := trace.get("mode_reranking"):
            _rerankings[mode] = _rerankings.get(mode, 0) + 1
        _ecrire(trace)
    return trace


def _ecrire(ligne):
    """Appelé sous _verrou : les lignes de deux requêtes simultanées ne s'entremêlent pas."""
    if not ACTIVES:
        return
    try:
        FICHIER_TRACES.parent.mkdir(parents=True, exist_ok=True)
        texte = json.dumps(ligne, ensure_ascii=False) + "\n"
        _tourner(len(texte.encode("utf-8")))
        with FICHIER_TRACES.open("a", encoding="utf-8") as f:
            f.write(texte)
    except OSError as erreur:
        print(f"Trace non écrite ({erreur})", flush=True)


def _tourner(ajout):
    """Rotation par taille, avant d'écrire `ajout` octets. Un renommage impossible (fichier ouvert par un
    autre programme sous Windows) n'empêche pas l'écriture : la rotation sera retentée à la ligne suivante."""
    try:
        taille = FICHIER_TRACES.stat().st_size
    except FileNotFoundError:
        return
    if TAILLE_MAX_TRACES <= 0 or not taille or taille + ajout <= TAILLE_MAX_TRACES:
        return

    def archive(n):
        return FICHIER_TRACES.with_name(f"{FICHIER_TRACES.name}.{n}")

    try:
        if ARCHIVES_TRACES <= 0:
            FICHIER_TRACES.unlink()
            return
        for n in range(ARCHIVES_TRACES - 1, 0, -1):
            if archive(n).exists():
                archive(n).replace(archive(n + 1))
        FICHIER_TRACES.replace(archive(1))
    except OSError as erreur:
        print(f"Rotation des traces impossible ({erreur})", flush=True)


def signaler(trace_id, alertes, pii_masquees=None, origine=None):
    """Trace de sécurité d'une requête (alertes : AlerteSecurite ou dicts équivalents). Ne compte pas
    comme une requête ; n'écrit rien s'il n'y a ni alerte ni donnée masquée. Ne lève jamais."""
    alertes = [a.model_dump(mode="json") if hasattr(a, "model_dump") else dict(a) for a in alertes or []]
    pii_masquees = {k: v for k, v in (pii_masquees or {}).items() if v}
    if not alertes and not pii_masquees:
        return None
    ligne = {"type": "securite", "horodatage": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
             "trace_id": trace_id, "origine": origine, "alertes": alertes, "pii_masquees": pii_masquees}
    with _verrou:
        _compteurs["alertes_injection"] += len(alertes)
        _compteurs["requetes_avec_alerte"] += bool(alertes)
        _compteurs["pii_masquees"] += sum(pii_masquees.values())
        _ecrire(ligne)
    return ligne


def centile(valeurs, p):
    """Centile par la méthode du rang le plus proche (une valeur réellement observée)."""
    if not valeurs:
        return None
    triees = sorted(valeurs)
    return round(triees[max(0, math.ceil(p / 100 * len(triees)) - 1)], 2)


def statistiques():
    with _verrou:
        compteurs, latences, surcouts, depuis = dict(_compteurs), list(_latences), list(_surcouts), _depuis
    n = compteurs["requetes"]
    toutes = [l for l, _ in latences]
    return {
        "depuis": datetime.fromtimestamp(depuis, timezone.utc).isoformat(timespec="seconds"),
        "total_requetes": n,
        "erreurs": compteurs["erreurs"],
        "cache_hits": compteurs["cache_hits"],
        "taux_cache_hit": round(compteurs["cache_hits"] / n, 4) if n else 0.0,
        "abstentions": compteurs["abstentions"],
        "taux_abstention": round(compteurs["abstentions"] / n, 4) if n else 0.0,
        "alertes_injection": compteurs["alertes_injection"],
        "requetes_avec_alerte": compteurs["requetes_avec_alerte"],
        "taux_alerte": round(compteurs["requetes_avec_alerte"] / n, 4) if n else 0.0,
        "pii_masquees_total": compteurs["pii_masquees"],
        "latence_moyenne_ms": round(sum(toutes) / len(toutes), 2) if toutes else None,
        "latence_p50_ms": centile(toutes, 50),
        "latence_p95_ms": centile(toutes, 95),
        "latence_p50_cache_hit_ms": centile([l for l, hit in latences if hit], 50),
        "latence_p50_cache_miss_ms": centile([l for l, hit in latences if not hit], 50),
        "fenetre_latences": len(latences),
        "reranking": dict(_rerankings),
        "agent": {
            "requetes": compteurs["requetes_agent"],
            "sous_recherches": compteurs["sous_recherches"],
            "erreurs_sous_recherches": compteurs["erreurs_sous_recherches"],
            "recherches_reformulees": compteurs["reformulations"],
            "validations_demandees": compteurs["validations_demandees"],
            "validations_humaines": compteurs["validations_humaines"],
            "surcout_p50_ms": centile(surcouts, 50),
            "surcout_p95_ms": centile(surcouts, 95),
        },
    }
