"""Observabilité du moteur : une trace JSON par requête et des statistiques agrégées en temps réel.

- Trace : une ligne JSON par requête dans logs/traces_rag.jsonl (TRACES_FICHIER pour changer) :
  trace_id, horodatage UTC, origine (api, mcp, python), mode, cache_hit, abstention, score de
  confiance du Top 1, décomposition des temps (latence_etage1_ms, latence_reranker_ms,
  latence_totale_ms), document du Top 1.
- Confidentialité : la question n'est pas écrite, seulement son empreinte SHA-256 tronquée, qui
  suffit à repérer les questions répétées. TRACES_QUESTIONS=1 l'ajoute en clair, pour le débogage.
- Statistiques (GET /metrics de api_http.py) : depuis le démarrage du processus, percentiles de
  latence sur les FENETRE dernières requêtes.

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

RACINE = Path(__file__).resolve().parent
FICHIER_TRACES = Path(os.environ.get("TRACES_FICHIER", RACINE / "logs" / "traces_rag.jsonl"))
ACTIVES = os.environ.get("TRACES", "1").lower() not in ("0", "false", "non", "off")
QUESTIONS_EN_CLAIR = os.environ.get("TRACES_QUESTIONS", "0").lower() in ("1", "true", "oui", "on")
FENETRE = 10_000

_verrou = threading.Lock()
_compteurs = {}
_latences = deque(maxlen=FENETRE)  # (latence_totale_ms, cache_hit)
_depuis = 0.0


def reinitialiser():
    global _depuis
    with _verrou:
        _compteurs.update(requetes=0, cache_hits=0, abstentions=0, erreurs=0)
        _latences.clear()
        _depuis = time.time()


reinitialiser()


def nouveau_trace_id():
    return uuid.uuid4().hex


def empreinte(question):
    """Empreinte stable de la question (espaces, casse et accents ignorés), sans la révéler."""
    texte = unicodedata.normalize("NFKD", " ".join(question.lower().split()))
    texte = "".join(c for c in texte if not unicodedata.combining(c))
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()[:16]


def enregistrer(trace, question=None):
    """Ajoute la trace au fichier JSONL et aux statistiques. Ne lève jamais d'exception :
    un disque plein ne doit pas faire échouer une recherche."""
    trace = {"horodatage": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **trace}
    if question is not None:
        trace["question_empreinte"] = empreinte(question)
        if QUESTIONS_EN_CLAIR:
            trace["question"] = question
    with _verrou:
        if trace.get("erreur"):
            _compteurs["erreurs"] += 1
        else:
            _compteurs["requetes"] += 1
            _compteurs["cache_hits"] += bool(trace.get("cache_hit"))
            _compteurs["abstentions"] += bool(trace.get("abstention"))
            _latences.append((trace["latence_totale_ms"], bool(trace.get("cache_hit"))))
        if ACTIVES:
            try:
                FICHIER_TRACES.parent.mkdir(parents=True, exist_ok=True)
                with FICHIER_TRACES.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(trace, ensure_ascii=False) + "\n")
            except OSError as erreur:
                print(f"Trace non écrite ({erreur})", flush=True)
    return trace


def centile(valeurs, p):
    """Centile par la méthode du rang le plus proche (une valeur réellement observée)."""
    if not valeurs:
        return None
    triees = sorted(valeurs)
    return round(triees[max(0, math.ceil(p / 100 * len(triees)) - 1)], 2)


def statistiques():
    with _verrou:
        compteurs, latences, depuis = dict(_compteurs), list(_latences), _depuis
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
        "latence_moyenne_ms": round(sum(toutes) / len(toutes), 2) if toutes else None,
        "latence_p50_ms": centile(toutes, 50),
        "latence_p95_ms": centile(toutes, 95),
        "latence_p50_cache_hit_ms": centile([l for l, hit in latences if hit], 50),
        "latence_p50_cache_miss_ms": centile([l for l, hit in latences if not hit], 50),
        "fenetre_latences": len(latences),
    }
