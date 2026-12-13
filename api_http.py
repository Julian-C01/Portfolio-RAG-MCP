"""API HTTP minimale (bibliothèque standard uniquement) pour n8n, Make ou tout outil no-code.

Lancer : python api_http.py            (port 8000, ou PORT=...)
         docker compose up api

Routes :
  GET  /sante                     -> {"statut": "ok", "morceaux": N}
  POST /chercher  {"question": "...", "nombre": 5, "mode": "hybride", "masquer_pii": false}  (alias : POST /search)
                                  -> ReponseRAG (contrats.py) : {"version_contrat", "question", "mode", "trace_id",
                                      "cache_hit", "abstention", "bloque", "message", "score_confiance",
                                      "similarite_max", "latence_etage1_ms", "latence_reranker_ms",
                                      "latence_totale_ms", "ms", "resultats": [SourceDocument...],
                                      "alertes": [AlerteSecurite...], "pii_masquees": {"email": 1, ...}}
                                  400 si la requête ne respecte pas RequeteRecherche (champ et motif, sans
                                  renvoyer la valeur reçue)
                                  Agent Self-RAG (étape 16) : "strategie": "agent" (défaut : variable STRATEGIE,
                                  "direct") ; réponse avec le bloc "agent" (sous-questions, verdicts, itérations).
                                  "validation_humaine": true : en zone grise, "agent.statut" vaut
                                  "en_attente_validation" et "agent.thread_id" est à renvoyer à /agent/reprendre
                                  GraphRAG (étape 17) : "graphe": true (défaut : variable GRAPHE, désactivé) ; réponse
                                  avec le bloc "graphe" (entités de la question, documents ponts et leur chemin)
                                  Mémoire temporelle (étape 20) : "temporel": true ou "date_reference":
                                  "AAAA-MM-JJ" ; contrat 1.3 avec "alertes_contradiction" et "historique_temporel"
  POST /agent/reprendre  {"thread_id": "...", "decision": "valider" | "rejeter"}
                                  -> ReponseRAG finale (agent.statut "validee" ou "rejetee") ; 404 si la
                                     validation est inconnue, déjà traitée ou expirée (AGENT_VALIDATION_TTL_S)
  GET  /metrics                   -> statistiques depuis le démarrage : total de requêtes, taux de cache
                                     hit, d'abstention et d'alerte d'injection, données personnelles
                                     masquées, latences moyenne, P50 et P95, état du cache, agent

Chaque réponse de recherche porte aussi l'en-tête X-Trace-Id (trace dans logs/traces_rag.jsonl).
Si API_TOKEN est défini, chaque requête doit porter l'en-tête « Authorization: Bearer <API_TOKEN> »."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pydantic import ValidationError

import cache_semantique
import securite
from contrats import STRATEGIE_PAR_DEFAUT, RequeteRecherche, RequeteReprise, repondre
from observabilite import statistiques
from recherche_hybride import SEUIL_ABSTENTION_CONFIANCE, SEUIL_ABSTENTION_SIMILARITE, ouvrir_collection

PORT = int(os.environ.get("PORT", "8000"))
API_TOKEN = os.environ.get("API_TOKEN", "")
TAILLE_MAX = 16_384  # octets : une question n'a pas besoin de plus


class Gestionnaire(BaseHTTPRequestHandler):
    def _repondre(self, code, donnees, entetes=None):
        corps = json.dumps(donnees, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        for nom, valeur in (entetes or {}).items():
            self.send_header(nom, valeur)
        self.end_headers()
        self.wfile.write(corps)

    def _autorise(self):
        if not API_TOKEN:
            return True
        # Comparaison en octets : compare_digest lève une exception sur une chaîne non ASCII. Les en-têtes
        # sont décodés en latin-1 par http.server, on retrouve donc les octets reçus.
        recu = self.headers.get("Authorization", "").encode("latin-1", "replace")
        return hmac.compare_digest(recu, f"Bearer {API_TOKEN}".encode("utf-8"))

    def do_GET(self):
        if not self._autorise():
            return self._repondre(401, {"erreur": "jeton manquant ou invalide"})
        chemin = self.path.split("?", 1)[0]
        if chemin == "/metrics":
            return self._repondre(200, {**statistiques(), "cache": cache_semantique.etat(),
                                        "seuils_abstention": {"similarite": SEUIL_ABSTENTION_SIMILARITE,
                                                              "confiance": SEUIL_ABSTENTION_CONFIANCE},
                                        "garde_fous": {"injection_requete": securite.POLITIQUE_REQUETE,
                                                       "injection_sortie": securite.POLITIQUE_SORTIE,
                                                       "injection_seuil": securite.SEUIL_INJECTION,
                                                       "masquer_pii_sortie": securite.MASQUER_PII_SORTIE}})
        if chemin != "/sante":
            return self._repondre(404, {"erreur": "route inconnue"})
        try:
            self._repondre(200, {"statut": "ok", "morceaux": ouvrir_collection().count()})
        except Exception as erreur:
            # Le détail (chemins, versions) reste dans le journal du serveur, données personnelles masquées.
            print(f"/sante indisponible : {type(erreur).__name__} : {securite.masquer_pii(str(erreur))[0]}", flush=True)
            self._repondre(503, {"statut": "base absente"})

    def do_POST(self):
        if not self._autorise():
            return self._repondre(401, {"erreur": "jeton manquant ou invalide"})
        chemin = self.path.split("?", 1)[0]
        if chemin not in ("/chercher", "/search", "/agent/reprendre"):
            return self._repondre(404, {"erreur": "route inconnue"})
        reprise = chemin == "/agent/reprendre"
        try:
            longueur = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            longueur = 0
        if not 0 < longueur <= TAILLE_MAX:
            return self._repondre(413 if longueur else 400, {"erreur": "corps JSON attendu (16 Ko max)"})
        try:
            brut = self.rfile.read(longueur)
            try:
                texte = brut.decode("utf-8")
            except UnicodeDecodeError:  # curl depuis un terminal Windows envoie les accents en cp1252
                texte = brut.decode("cp1252", errors="replace")
            requete = (RequeteReprise if reprise else RequeteRecherche).model_validate_json(texte)
        except ValidationError as erreur:
            # Champ et motif seulement : la valeur reçue peut contenir des données personnelles.
            details = [{"champ": ".".join(str(p) for p in e["loc"]) or "corps", "motif": e["msg"]}
                       for e in erreur.errors(include_input=False, include_url=False)]
            attendu = ('attendu : {"thread_id": "...", "decision": "valider" | "rejeter"}' if reprise
                       else 'attendu : {"question": "...", "nombre": 5, "mode": "hybride"}')
            return self._repondre(400, {"erreur": attendu, "details": details})
        try:
            if reprise:
                from agent_self_rag import reprendre  # LangGraph chargé seulement si l'agent sert
                try:
                    reponse = reprendre(requete.thread_id, requete.decision, origine="api")
                except KeyError:
                    return self._repondre(404, {"erreur": "validation inconnue, déjà traitée ou expirée"})
            else:
                reponse = repondre(requete, origine="api")
        except Exception as erreur:
            return self._repondre(503, {"erreur": f"recherche impossible : {securite.masquer_pii(str(erreur))[0]}"})
        self._repondre(200, reponse.model_dump(mode="json"), {"X-Trace-Id": reponse.trace_id})

    def log_message(self, fmt, *args):  # journal sobre, sans le contenu des questions
        print(f"{self.address_string()} {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")


if __name__ == "__main__":
    if STRATEGIE_PAR_DEFAUT == "agent":
        import agent_self_rag  # LangGraph chargé et graphes compilés avant la première requête
        agent_self_rag.prechauffer()
    print(f"API RAG sur http://0.0.0.0:{PORT} (jeton {'exigé' if API_TOKEN else 'désactivé'}, "
          f"stratégie par défaut : {STRATEGIE_PAR_DEFAUT})")
    ThreadingHTTPServer(("0.0.0.0", PORT), Gestionnaire).serve_forever()
