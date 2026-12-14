"""Passerelle locale compatible OpenAI devant llama-server, sur 127.0.0.1 uniquement.

Le modèle et le binaire ne sont lancés que si leurs empreintes SHA-256 correspondent au manifeste
modeles_locaux/manifeste_sha256.json. Chaque requête passe par routeur_finops (cache, traces) ;
aucun appel au cloud ne part d'ici.

Lancer : python passerelle_locale.py [--port 8765] [--port-moteur 8080] [--contexte 8192]
         python passerelle_locale.py --verifier-seulement
Jeton : variable PASSERELLE_JETON (en-tête « Authorization: Bearer <jeton> »).

Routes : GET /sante, GET /v1/finops, POST /v1/chat/completions (sans streaming)."""
import argparse
import hmac
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import routeur_finops
from modeles import empreinte_fichier
from routeur_finops import Reponse

HOTE = "127.0.0.1"
TAILLE_MAX = 1 << 20  # corps d'une requête : 1 Mio
DOSSIER_MODELES = Path(__file__).resolve().parent / "modeles_locaux"
_OUVREUR = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # ignore tout proxy d'environnement


def verrouiller_modele(chemin: Path, sha256_attendu: str) -> Path:
    """Renvoie le chemin seulement si le fichier existe et porte l'empreinte attendue."""
    chemin = Path(chemin)
    if not chemin.is_file():
        raise FileNotFoundError(f"fichier absent : {chemin.name}")
    attendu = (sha256_attendu or "").strip().lower()
    if not attendu:
        raise RuntimeError(f"{chemin.name} : aucune empreinte SHA-256 attendue")
    if not chemin.stat().st_size:
        raise RuntimeError(f"{chemin.name} : fichier vide")
    obtenu = empreinte_fichier(chemin)
    if obtenu != attendu:
        raise RuntimeError(f"{chemin.name} : empreinte SHA-256 inattendue "
                           f"({obtenu[:12]}… au lieu de {attendu[:12]}…)")
    return chemin


class MoteurLlama:
    """llama-server en sous-processus."""

    DELAI_DEMARRAGE_S = 300

    def __init__(self, binaire: Path, modele: Path, sha256: str, port: int = 8080, contexte: int = 8192):
        self.binaire, self.modele, self.sha256 = Path(binaire), Path(modele), sha256
        self.port, self.contexte = port, contexte
        self._processus = None
        # llama-server ouvre CORS à toute origine : sans clé, une page web pourrait l'interroger.
        self._cle = os.environ.get("LLAMA_API_KEY") or secrets.token_urlsafe(32)

    def _appel(self, route, donnees=None, delai=600):
        corps = None if donnees is None else json.dumps(donnees).encode("utf-8")
        requete = urllib.request.Request(f"http://{HOTE}:{self.port}{route}", corps,
                                         {"Content-Type": "application/json",
                                          "Authorization": f"Bearer {self._cle}"})
        try:
            with _OUVREUR.open(requete, timeout=delai) as reponse:
                return json.load(reponse)
        except (OSError, ValueError) as erreur:
            raise RuntimeError(f"llama-server {route} : {type(erreur).__name__}") from erreur

    def demarrer(self):
        verrouiller_modele(self.modele, self.sha256)
        with socket.socket() as essai:  # sinon /health répondrait pour un serveur inconnu
            essai.settimeout(1)
            if essai.connect_ex((HOTE, self.port)) == 0:
                raise RuntimeError(f"le port {self.port} est déjà occupé")
        env = {c: v for c, v in os.environ.items() if not c.upper().startswith("LLAMA_ARG_")}
        env["LLAMA_API_KEY"] = self._cle  # par l'environnement : absente de la ligne de commande
        commande = [str(self.binaire), "-m", str(self.modele), "--host", HOTE, "--port", str(self.port),
                    "-ngl", "99", "-c", str(self.contexte)]
        try:
            self._processus = subprocess.Popen(commande, env=env, stdin=subprocess.DEVNULL)
        except OSError as erreur:
            raise RuntimeError(f"llama-server impossible à lancer : {erreur}") from erreur
        limite = time.monotonic() + self.DELAI_DEMARRAGE_S
        try:
            while time.monotonic() < limite:
                if self._processus.poll() is not None:
                    raise RuntimeError(f"llama-server arrêté (code {self._processus.returncode})")
                if self.sante():
                    return
                time.sleep(0.5)
            raise RuntimeError(f"llama-server pas prêt après {self.DELAI_DEMARRAGE_S} s")
        except BaseException:
            self.arreter()
            raise

    def sante(self) -> bool:
        if self._processus is not None and self._processus.poll() is not None:
            return False
        try:
            self._appel("/health", delai=2)
            return True
        except RuntimeError:
            return False

    def completer(self, messages, *, max_jetons=1024) -> Reponse:
        donnees = self._appel("/v1/chat/completions",
                              {"messages": messages, "max_tokens": max_jetons, "stream": False})
        try:
            texte = donnees["choices"][0]["message"]["content"] or ""
            usage = donnees.get("usage") or {}
            return Reponse(texte, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0)))
        except (KeyError, IndexError, TypeError, ValueError) as erreur:
            raise RuntimeError("llama-server : réponse inattendue") from erreur

    def compter_jetons(self, texte: str) -> int:
        return len(self._appel("/tokenize", {"content": texte})["tokens"])

    def arreter(self):
        processus, self._processus = self._processus, None
        if processus is None or processus.poll() is not None:
            return
        processus.terminate()
        try:
            processus.wait(timeout=10)
        except subprocess.TimeoutExpired:
            processus.kill()
            processus.wait()


# --------------------------------------------------------------------------- serveur

def _texte(contenu):
    """Contenu d'un message : chaîne, ou liste de parties textuelles (format OpenAI)."""
    if isinstance(contenu, str):
        return contenu
    if isinstance(contenu, list) and all(isinstance(p, dict) and p.get("type") == "text"
                                         and isinstance(p.get("text"), str) for p in contenu):
        return "\n".join(p["text"] for p in contenu)
    raise ValueError("content : texte attendu")


def _lire_demande(corps):
    """(historique, question, max_tokens) ; ValueError avec un motif sans reprendre la valeur reçue."""
    try:
        donnees = json.loads(corps.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("JSON invalide") from None
    messages = donnees.get("messages") if isinstance(donnees, dict) else None
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages absents")
    propres = []
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ("system", "user", "assistant"):
            raise ValueError("messages : role system, user ou assistant attendu")
        propres.append({"role": m["role"], "content": _texte(m.get("content"))})
    if propres[-1]["role"] != "user" or not propres[-1]["content"].strip():
        raise ValueError("le dernier message doit être une question (role user)")
    if donnees.get("stream"):
        raise ValueError("streaming non pris en charge")
    maximum = donnees.get("max_tokens")
    maximum = 1024 if maximum is None else maximum
    if type(maximum) is not int or maximum < 1:
        raise ValueError("max_tokens : entier positif attendu")
    return propres[:-1], propres[-1]["content"], maximum


def _disponible(moteur):
    try:
        return bool(moteur.sante())
    except Exception:
        return False


def creer_serveur(moteur, port: int = 8765, jeton: str | None = None, hote: str = HOTE) -> ThreadingHTTPServer:
    """Serveur HTTP prêt à servir. Toute autre adresse que 127.0.0.1 est refusée."""
    if hote != HOTE:
        raise ValueError(f"la passerelle n'écoute que sur {HOTE}, pas sur {hote!r}")

    class Gestionnaire(BaseHTTPRequestHandler):
        timeout = 30  # client trop lent : connexion coupée

        def _repondre(self, code, donnees):
            corps = json.dumps(donnees, ensure_ascii=False).encode("utf-8", "replace")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)

        def _refus(self):
            """(code, message) si la requête doit être refusée, sinon None."""
            nom = self.headers.get("Host", "").strip().lower()
            nom, _, numero = nom.partition(":")
            if nom not in (HOTE, "localhost") or (numero and not numero.isdigit()):
                return 403, "en-tête Host refusé"
            if jeton and self.path.split("?", 1)[0] != "/sante":
                recu = self.headers.get("Authorization", "").encode("latin-1", "replace")
                if not hmac.compare_digest(recu, f"Bearer {jeton}".encode("utf-8")):
                    return 401, "jeton manquant ou invalide"
            return None

        def _vider(self, reste):
            try:
                while reste > 0 and (bloc := self.rfile.read1(min(reste, 1 << 16))):
                    reste -= len(bloc)
            except OSError:
                pass

        def do_GET(self):
            refus = self._refus()
            if refus:
                return self._repondre(refus[0], {"erreur": refus[1]})
            chemin = self.path.split("?", 1)[0]
            if chemin == "/sante":
                return self._repondre(200, {"statut": "ok", "moteur": _disponible(moteur)})
            if chemin == "/v1/finops":
                return self._repondre(200, routeur_finops.statistiques())
            self._repondre(404, {"erreur": "route inconnue"})

        def do_POST(self):
            # Le corps est lu avant tout refus : sinon Windows coupe la connexion avant la réponse. Trop gros,
            # on répond d'abord puis on le vide : un client qui n'a fait que l'annoncer n'attend pas.
            try:
                longueur = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                longueur = -1
            corps = self.rfile.read(longueur) if 0 < longueur <= TAILLE_MAX else b""
            refus = self._refus()
            if longueur > TAILLE_MAX:
                code, motif = refus or (413, "corps de 1 Mio au plus")
                self._repondre(code, {"erreur": motif})
                return self._vider(min(longueur, 8 * TAILLE_MAX))
            if refus:
                return self._repondre(refus[0], {"erreur": refus[1]})
            if self.path.split("?", 1)[0] != "/v1/chat/completions":
                return self._repondre(404, {"erreur": "route inconnue"})
            try:
                historique, question, maximum = _lire_demande(corps)
            except ValueError as erreur:
                return self._repondre(400, {"erreur": str(erreur)})
            try:
                resultat = routeur_finops.executer(
                    routeur_finops.Demande(question),
                    local=lambda messages: moteur.completer(messages, max_jetons=maximum),
                    modele_sha256=f"{moteur.sha256}|max_jetons={maximum}",
                    local_disponible=_disponible(moteur), historique=historique)
            except Exception as erreur:
                return self._repondre(503, {"erreur": f"requête impossible : {type(erreur).__name__}"})
            voie = resultat.decision.voie
            if voie is routeur_finops.Voie.BLOQUE:
                return self._repondre(503, {"erreur": resultat.decision.motif, "finops": {"voie": voie.value}})
            self._repondre(200, {
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": resultat.texte},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": resultat.jetons_entree, "completion_tokens": resultat.jetons_sortie,
                          "total_tokens": resultat.jetons_entree + resultat.jetons_sortie},
                "finops": {"voie": voie.value}})

        def log_message(self, fmt, *args):  # journal sobre, sans le contenu des questions
            print(f"{self.command} {self.path.split('?', 1)[0]} -> {args[1] if len(args) > 1 else ''}", flush=True)

    return ThreadingHTTPServer((HOTE, port), Gestionnaire)


# --------------------------------------------------------------------------- manifeste et CLI

def charger_manifeste(dossier: Path = DOSSIER_MODELES):
    """Vérifie toutes les empreintes du manifeste ; renvoie (binaire, modèle, SHA-256 du modèle)."""
    dossier = Path(dossier).resolve()
    manifeste = json.loads((dossier / "manifeste_sha256.json").read_text(encoding="utf-8-sig"))
    try:
        if manifeste["version"] != 1:
            raise RuntimeError("manifeste : version inconnue")
        fichiers = manifeste["fichiers"]
        binaire, modele = manifeste["moteur"]["binaire"], manifeste["modele"]["fichier"]
        for nom in (binaire, modele):
            if nom not in fichiers:
                raise RuntimeError(f"manifeste : {nom} absent de la liste des fichiers")
        for relatif, infos in fichiers.items():
            chemin = (dossier / relatif).resolve()
            if Path(relatif).anchor or "\\" in relatif or not chemin.is_relative_to(dossier):
                raise RuntimeError(f"manifeste : chemin refusé {relatif!r}")
            verrouiller_modele(chemin, infos["sha256"])
            if "taille" in infos and chemin.stat().st_size != infos["taille"]:
                raise RuntimeError(f"manifeste : taille inattendue pour {relatif}")
        return dossier / binaire, dossier / modele, fichiers[modele]["sha256"].strip().lower()
    except (KeyError, TypeError, AttributeError) as erreur:
        raise RuntimeError(f"manifeste mal formé : {type(erreur).__name__} {erreur}") from erreur


def main(arguments=None):
    analyseur = argparse.ArgumentParser(description="Passerelle locale devant llama-server.")
    analyseur.add_argument("--port", type=int, default=8765)
    analyseur.add_argument("--port-moteur", type=int, default=8080)
    analyseur.add_argument("--contexte", type=int, default=8192)
    analyseur.add_argument("--verifier-seulement", action="store_true")
    options = analyseur.parse_args(arguments)
    try:
        binaire, modele, sha256 = charger_manifeste()
    except (OSError, ValueError, RuntimeError) as erreur:
        print(f"Vérification échouée : {erreur}", file=sys.stderr)
        return 1
    print("Empreintes du manifeste vérifiées.", flush=True)
    if options.verifier_seulement:
        return 0
    jeton = os.environ.get("PASSERELLE_JETON") or None
    moteur = MoteurLlama(binaire, modele, sha256, options.port_moteur, options.contexte)
    serveur = None
    try:
        serveur = creer_serveur(moteur, options.port, jeton)  # port occupé : échec avant de charger le modèle
        moteur.demarrer()
        print(f"Passerelle sur http://{HOTE}:{options.port} (jeton {'exigé' if jeton else 'désactivé'})", flush=True)
        serveur.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, RuntimeError) as erreur:
        print(f"Démarrage impossible : {erreur}", file=sys.stderr)
        return 1
    finally:
        moteur.arreter()
        if serveur is not None:
            serveur.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
