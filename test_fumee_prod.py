"""Tests de fumée de la pile de production démarrée (docker-compose.prod.yml), bibliothèque standard seule.

Lancer : API_TOKEN=<jeton> python test_fumee_prod.py
Variables : API_TOKEN (obligatoire, celui de la pile), DOMAINE (localhost), PORT_HTTPS (443), PORT_HTTP (80).
Avec TLS_MODE=internal, le certificat de l'autorité locale est lu dans le conteneur Caddy : la chaîne TLS
est réellement vérifiée, jamais ignorée. Code de sortie 1 si un contrôle échoue."""
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(RACINE / "docker-compose.prod.yml")]
DOMAINE = os.environ.get("DOMAINE", "localhost")
PORT_HTTPS = int(os.environ.get("PORT_HTTPS", "443"))
PORT_HTTP = int(os.environ.get("PORT_HTTP", "80"))
JETON = os.environ.get("API_TOKEN", "")
ENTETES = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}
echecs = []


def controler(nom, ok, detail=""):
    print(f"  {'OK   ' if ok else 'ÉCHEC'} {nom}{f' : {detail}' if detail else ''}")
    if not ok:
        echecs.append(nom)


def compose(*args):
    return subprocess.run(COMPOSE + list(args), capture_output=True, text=True, encoding="utf-8", check=True).stdout


def contexte_tls():
    if os.environ.get("TLS_MODE", "internal") != "internal":
        return ssl.create_default_context()
    racine = Path(tempfile.mkdtemp(prefix="caddy_ca_")) / "root.crt"
    compose("cp", "caddy:/data/caddy/pki/authorities/local/root.crt", str(racine))
    return ssl.create_default_context(cafile=str(racine))


def requete(contexte, methode, chemin, corps=None, jeton=None, autorisation=None):
    connexion = http.client.HTTPSConnection(DOMAINE, PORT_HTTPS, context=contexte, timeout=60)
    entetes = {"Content-Type": "application/json"}
    if jeton or autorisation:
        entetes["Authorization"] = autorisation or f"Bearer {jeton}"
    connexion.request(methode, chemin, body=corps, headers=entetes)
    reponse = connexion.getresponse()
    resultat = reponse.status, {k.lower(): v for k, v in reponse.getheaders()}, reponse.read().decode("utf-8", "replace")
    connexion.close()
    return resultat


def securises(nom, entetes):
    faux = [k for k, v in ENTETES.items() if entetes.get(k) != v]
    faux += [k for k in ("server", "via") if k in entetes]
    controler(f"en-têtes de sécurité ({nom})", not faux, ", ".join(f"{k}={entetes.get(k)!r}" for k in faux))


def conteneur(service):
    identifiant = compose("ps", "-q", service).strip()
    sortie = subprocess.run(["docker", "inspect", identifiant], capture_output=True, text=True, encoding="utf-8",
                            check=True).stdout
    return json.loads(sortie)[0]


def main():
    if not JETON:
        print("API_TOKEN manquant")
        return 1
    contexte = contexte_tls()
    question = json.dumps({"question": "Combien de jours de télétravail par semaine ?", "nombre": 3}).encode("utf-8")
    print(f"=== Fumée : https://{DOMAINE}:{PORT_HTTPS} ===")

    for nom, args in (("sans jeton", {}), ("mauvais jeton", {"jeton": "0" * 64}),
                      ("jeton non ASCII", {"autorisation": "Bearer é".encode("latin-1")})):
        code, entetes, _ = requete(contexte, "GET", "/sante", **args)
        controler(f"GET /sante {nom} -> 401", code == 401, str(code))
    securises("401", entetes)
    code, _, _ = requete(contexte, "POST", "/chercher", question)
    controler("POST /chercher sans jeton -> 401", code == 401, str(code))

    code, entetes, corps = requete(contexte, "GET", "/sante", jeton=JETON)
    controler("GET /sante avec jeton -> 200", code == 200 and json.loads(corps)["morceaux"] > 0, f"{code} {corps[:80]}")
    securises("200", entetes)
    code, _, corps = requete(contexte, "POST", "/chercher", question, jeton=JETON)
    sources = [r["source"] for r in json.loads(corps).get("resultats", [])] if code == 200 else []
    controler("POST /chercher avec jeton -> 200 et le bon document",
              code == 200 and any("teletravail" in s for s in sources), f"{code} {sources[:3]}")

    for chemin in ("/metrics", "/metrics/", "/%6Detrics", "//metrics", "/inconnu"):
        code, entetes, _ = requete(contexte, "GET", chemin, jeton=JETON)
        controler(f"GET {chemin} avec jeton -> 404", code == 404, str(code))
    securises("404", entetes)

    gros = json.dumps({"question": "x" * 20_000}).encode("utf-8")
    code, entetes, _ = requete(contexte, "POST", "/chercher", gros, jeton=JETON)
    controler("corps de 20 Ko -> 413", code == 413, str(code))
    securises("413", entetes)

    connexion = http.client.HTTPConnection(DOMAINE, PORT_HTTP, timeout=10)
    connexion.request("GET", "/sante")
    reponse = connexion.getresponse()
    cible = reponse.getheader("Location", "")
    controler("HTTP redirigé vers HTTPS", reponse.status in (301, 308) and cible.startswith("https://"),
              f"{reponse.status} {cible}")

    api = conteneur("api")
    publies = {k: v for k, v in (api["NetworkSettings"]["Ports"] or {}).items() if v}
    controler("aucun port de l'API publié sur l'hôte", not publies and not api["HostConfig"]["PortBindings"],
              str(publies))
    with socket.socket() as s:
        s.settimeout(2)
        ouvert = s.connect_ex(("127.0.0.1", 8000)) == 0
    controler("127.0.0.1:8000 fermé sur l'hôte", not ouvert, "un autre programme écoute ?" if ouvert else "")

    hote = api["HostConfig"]
    controler("API : utilisateur non-root", api["Config"]["User"] == "rag", api["Config"]["User"])
    controler("API : lecture seule, cap_drop ALL, no-new-privileges",
              hote["ReadonlyRootfs"] and hote["CapDrop"] == ["ALL"]
              and any("no-new-privileges" in o for o in hote["SecurityOpt"] or []))
    controler("API : limites mémoire, CPU, processus",
              hote["Memory"] > 0 and hote["NanoCpus"] > 0 and (hote["PidsLimit"] or 0) > 0)
    reseaux = list(api["NetworkSettings"]["Networks"])
    interne = json.loads(subprocess.run(["docker", "network", "inspect", reseaux[0]], capture_output=True, text=True,
                                        encoding="utf-8", check=True).stdout)[0]["Internal"]
    controler("API : un seul réseau, sans accès à Internet", len(reseaux) == 1 and interne, ", ".join(reseaux))
    sortie = subprocess.run(COMPOSE + ["exec", "-T", "api", "python", "-c",
                                       "import socket; socket.create_connection(('1.1.1.1', 443), 3)"],
                            capture_output=True, text=True).returncode
    controler("API : connexion sortante impossible", sortie != 0)

    journaux = compose("logs", "--no-color")
    controler("jeton absent des journaux", JETON not in journaux)

    print(f"\n{'ÉCHEC : ' + str(len(echecs)) + ' contrôle(s)' if echecs else 'Tous les contrôles passent'}")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
