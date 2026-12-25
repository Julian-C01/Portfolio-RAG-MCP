# Déploiement en production (VPS)

La pile `docker-compose.prod.yml` place Caddy (HTTPS) devant l'API. L'API n'a aucun port publié et son réseau
Docker n'a pas d'accès à Internet.

```
Internet ─ 80/443 ─> caddy ── réseau « interne » (internal: true) ──> api:8000
```

**État :** validée sur un poste (Docker Desktop, TLS interne). **Pas encore déployée sur un VPS** : la partie
Let's Encrypt, DNS et pare-feu ci-dessous n'a pas été exécutée.

**Version de Docker :** 28.1 ou plus récente. Les versions 28.0.x refusent parfois de lancer un conteneur (`created`,
sortie 128, « bridge port not forwarding after 200ms », moby#49661) ; relancer alors la même commande `up` suffit.

## 1. Essai local (sans domaine)

```bash
export API_TOKEN=$(openssl rand -hex 32)          # PowerShell : $env:API_TOKEN = "<64 caractères hexadécimaux>"
docker compose -f docker-compose.prod.yml up -d --build --wait
python test_fumee_prod.py                          # 401 / 200 / 404 / 413, en-têtes, isolation
docker compose -f docker-compose.prod.yml down -v
```

Ports 80 ou 443 occupés : `PORT_HTTP=8080 PORT_HTTPS=8443` avant les deux commandes (la redirection HTTP
vise toujours le port 443, ce contrôle reste valable).

## 2. Préparer le serveur

- VPS Linux (Debian 12 ou Ubuntu 24.04), 2 vCPU et 4 Go : une requête avec reranker prend environ 1 s de CPU.
- Un nom de domaine avec un enregistrement `A` (et `AAAA` si IPv6) vers le serveur.
- Docker Engine et le plugin Compose (dépôt officiel Docker), Git.
- Connexion SSH par clé seulement, mises à jour de sécurité automatiques.
- **Pare-feu du fournisseur** (ou du réseau) : n'ouvrir que 22, 80 et 443. Docker écrit ses propres règles
  iptables et contourne `ufw` pour les ports publiés : ne comptez pas sur `ufw` seul.

## 3. Installer

```bash
git clone https://github.com/Julian-C01/Portfolio-RAG-MCP.git && cd Portfolio-RAG-MCP
cp .env.prod.example .env.prod && chmod 600 .env.prod
sed -i "s/^API_TOKEN=.*/API_TOKEN=$(openssl rand -hex 32)/" .env.prod
nano .env.prod                                     # DOMAINE, TLS_MODE (votre e-mail), DATA_DIR
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build --wait
```

Vos documents : `DATA_DIR=/srv/rag/documents`, lisible par l'utilisateur 1000 du conteneur
(`chmod -R o+rX /srv/rag/documents`).

## 4. Vérifier

```bash
set -a; . ./.env.prod; set +a
python3 test_fumee_prod.py
```

Avec `TLS_MODE` égal à une adresse e-mail, le certificat est vérifié avec les autorités du système.

## 5. Exploiter

Raccourci : `alias rag='docker compose --env-file .env.prod -f docker-compose.prod.yml'`

| Besoin | Commande |
|---|---|
| État | `rag ps` |
| Journaux (rotation 10 Mo × 3) | `rag logs -f --tail 100 api caddy` |
| Réindexer après un changement de documents | `rag run --rm indexeur` |
| Statistiques (`/metrics` n'est pas exposé) | `rag exec api python -c "import os,urllib.request as u; print(u.urlopen(u.Request('http://127.0.0.1:8000/metrics', headers={'Authorization': 'Bearer ' + os.environ['API_TOKEN']})).read().decode())"` |
| Changer le jeton | modifier `.env.prod`, puis `rag up -d --wait` |

Traces des requêtes (volume `traces`) : `traces_rag.jsonl`, 10 Mo puis 5 archives. La rotation est par
**taille**, pas par âge : si vous vous engagez sur une durée de conservation, ajoutez une purge.

**Sauvegarde :** vos documents et `.env.prod`. L'index et le cache se reconstruisent ; le volume `caddy_data`
contient les certificats (ne pas faire `down -v` en production).

## 6. Mettre à jour et revenir en arrière

```bash
git fetch --tags && git checkout <tag>             # une version dont la CI est verte
VERSION_IMAGE=<tag> docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build --wait
python3 test_fumee_prod.py
```

Retour arrière : `git checkout <tag précédent>`, puis la même commande avec `VERSION_IMAGE=<tag précédent>`
(sans `--build` si l'image est encore là). L'API est coupée quelques secondes pendant le remplacement.

## 7. Limites connues

- **Pas de limitation de débit** : l'image officielle de Caddy n'en a pas. Le jeton et la taille des requêtes
  (16 Ko) limitent l'abus, pas un client légitime ou un jeton volé qui sature le CPU.
- **Un seul jeton** pour tous les clients : pas de révocation individuelle.
- Le jeton est une variable d'environnement, lisible avec `docker inspect` par qui administre le serveur.
- **Une seule instance** : la validation humaine de l'agent et les statistiques sont en mémoire.
- Caddy tourne en root dans son conteneur, sans autre capacité que `NET_BIND_SERVICE`.
- `pymupdf` est distribué sous licence AGPL ou commerciale : à régler avant de proposer le service à un client.
