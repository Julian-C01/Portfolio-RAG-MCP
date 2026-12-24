# Étape 68/73 — Travail VII : Le Taureau crétois (v1.57.0)

Module : [`src/taureau_checkpoints_durables.py`](../../src/taureau_checkpoints_durables.py) · Outil MCP :
`gerer_checkpoint_taureau` ·
Tests : [`tests/test_taureau_checkpoints_durables.py`](../../tests/test_taureau_checkpoints_durables.py) ·
Mesures : [CHANGELOG](../../CHANGELOG.md)

## Problème

Une ingestion de deux heures coupée à la quatre-vingtième minute repart de zéro, ou d'un état à moitié écrit. Pire :
elle renvoie un courrier déjà parti. Il faut inscrire chaque étape finie, savoir reconnaître ce qui a été abîmé, et
reprendre à l'étape suivante sans rien sauter ni rejouer.

## Chaîne

```mermaid
flowchart TD
    P[Plan : étapes nommées,<br/>effet AUCUN, IDEMPOTENT ou UNIQUE] --> O[Origine signée<br/>plan et état initial]
    O --> X{Étape suivante}
    X -- effet UNIQUE --> D[Départ inscrit<br/>dans deux journaux] --> E[Étape]
    X -- autre --> E
    E --> J[Jalon : fichier mis en place<br/>par os.replace] --> L[Ligne de journal<br/>fsync]
    L --> X
    E -. arrêt brutal .-> R
    J -. arrêt brutal .-> R
    R[Reprise : tout est relu] --> Q[Pièces abîmées ou falsifiées<br/>en quarantaine]
    Q --> S[État refait : dernier jalon sain<br/>+ apports du journal]
    S --> Z{Z3 cherche une étape sautée,<br/>un effet rejoué, un maillon rompu}
    Z -- UNSAT --> C[REPRISE_CERTIFIEE_Z3] --> X
    Z -- SAT ou doute --> B[REPRISE_BLOQUEE_Z3<br/>motif et marche à suivre]
    B -. constat : jalon ou abandon .-> X
```

## Sur le disque

Un dossier par exécution, dans `$USINE_TAUREAU_CHEMIN`, sinon `checkpoints_taureau/` (hors Git). Chaque fait y est en
deux exemplaires.

| Fichier | Contenu | Écriture |
|---|---|---|
| `jalon-000042.json` | l'état complet après l'étape 42 | à côté, puis `os.replace` ; les 32 derniers sont gardés |
| `journal.jsonl` | une ligne par étape : ce qu'elle a apporté à l'état | ajout et `fsync` à chaque étape |
| `departs.jsonl` | les départs et abandons des étapes à effet unique, aussi dans le journal | ajout et `fsync` |
| `quarantaine/` | les pièces écartées, jamais détruites | à la réparation |
| `verrou` | un seul écrivain ; rendu par le système si le programme meurt | |

Chaque pièce porte `hash_precedent`, `hash_courant` (SHA-256 de l'en-tête, qui contient l'empreinte de l'apport et
celle de l'état) et une signature HMAC-SHA-256. L'empreinte révèle un accident ; la signature, un faux dont les
empreintes ont été refaites. La clé est hors du dossier (`$USINE_TAUREAU_CLE`, `$USINE_TAUREAU_CLE_CHEMIN` ou
`~/.usine-gnj/taureau.cle`) ; elle est créée avec la première exécution, jamais à une reprise.

## Trois sortes d'étapes

Entre un effet extérieur et son inscription, il y a toujours un instant où un arrêt laisse un doute. Le module ne le
nie pas : il demande de dire ce qu'une étape risque, et refuse un plan qui ne le dit pas.

| `effet` | Arrêt pendant l'étape | Résultat perdu dans les deux exemplaires |
|---|---|---|
| `AUCUN` : calcul, lecture | refaite | refaite |
| `IDEMPOTENT` : le système visé accepte `cle_idempotence` | refaite avec la même clé | refaite avec la même clé |
| `UNIQUE` : envoi, paiement, publication | arrêt sur `EFFET_INCERTAIN`, jamais relancée d'office | arrêt |

Le doute se lève par `constater`, une fonction qui vérifie au dehors, ou à la main par `jalon` (l'effet a eu lieu) ou
`abandon` (il n'a pas eu lieu).

## Reprise

Une pièce signée d'indice *i* prouve que tout ce qui précède *i* est acquis, car l'écrivain ne va pas plus vite.
L'examen en tire la dernière étape attestée et la dernière dont l'état peut être refait.

| Dégât | Suite |
|---|---|
| un jalon ou un journal abîmé, falsifié, effacé | rien n'est refait ; l'exemplaire manquant est reconstruit |
| les deux exemplaires d'un calcul | repli sur le dernier jalon sain, calcul refait ; les anciens jalons, s'ils reviennent, sont reconnus périmés |
| un jalon ancien, dans les deux exemplaires | `REPRISE_SOUS_RESERVE_Z3`, lacune nommée |
| les deux journaux, avec un effet unique à venir | `JOURNAUX_PERDUS` : rien n'est réécrit, un journal remis à neuf ferait croire que rien n'est parti |
| l'état d'un effet unique acquis, partout | `ETAT_PERDU` |
| le dossier entier ramené en arrière | `RETOUR_ARRIERE`, si l'appelant fournit `tete_attendue` |

## Ce que Z3 prouve

**Le protocole d'écriture**, une fois par processus (environ 80 ms). Un modèle d'une étape à effet unique : journaux,
fichier, nombre d'effets, et seize événements, dont l'arrêt, le dégât et chaque réparation. Z3 montre par récurrence
qu'un invariant résiste à tous, dans n'importe quel ordre, et qu'il entraîne :

| Théorème | Énoncé |
|---|---|
| `PAS_DE_DOUBLE_EFFET` | si l'effet a eu lieu, l'étape n'est jamais autorisée à repartir |
| `ACQUIS_REEL` | une étape tenue pour acquise a bien eu lieu |
| `UN_EXEMPLAIRE_SUFFIT` | jalon écrit deux fois, un exemplaire perdu : l'étape reste acquise |
| `REPRISE_SEULE` | arrêt avant tout départ, sans dégât : la reprise n'a besoin de personne |

Cinq gardes sont retirées une à une : départ inscrit avant l'effet, départ en deux exemplaires, blocage dans le doute,
pas de réparation dans le doute, constat tracé. Chaque fois, Z3 trouve un contre-exemple. Chacune est donc nécessaire.

**Chaque reprise**, avant de continuer, sur les faits relus : `MONOTONIE` (indices croissants), `CHAINAGE` (chaque
`hash_precedent` est le `hash_courant` d'avant), `SANS_SAUT`, `SANS_REJEU` (aucun effet unique parti ou acquis après
le point de reprise), `ETAT_EXACT`, et `ANCRAGE` si une tête est attendue. Une faute donne le théorème et l'étape. Les
mêmes contrôles sont refaits en Python ; un désaccord bloque.

Z3 raisonne sur un modèle du protocole. Que le code le suive est vérifié par les tests : arrêt à chaque étape et à
chaque moment d'écriture, vingt processus tués par `os._exit`, d'autres tués de l'extérieur, dégâts tirés au hasard.

## Usage

```python
from src import taureau_checkpoints_durables as taureau

etapes = [
    taureau.Etape("extraire", "AUCUN", lambda etat, contexte: {"pages": extraire(etat["source"])}),
    taureau.Etape("indexer", "IDEMPOTENT", lambda etat, contexte: indexer(etat["pages"], cle=contexte.cle_idempotence)),
    taureau.Etape("envoyer", "UNIQUE", envoyer_le_rapport, constater=chercher_dans_les_envoyes),
]
bilan = taureau.executer_durable("audit-2026-12", etapes, {"source": "contrats/"})
```

Après une panne, relancer le même appel suffit. Une étape reçoit une copie de l'état et rend ce qu'elle y ajoute. Par
MCP, l'agent mène lui-même les étapes : `creation`, `depart` avant un effet unique, `jalon` après chaque étape,
`reprise` au début d'une nouvelle session.

## Limites

- Après un arrêt pendant un effet unique, il faut une vérification au dehors. Aucun programme ne peut s'en passer.
- Effacer ensemble les derniers jalons et la fin des deux journaux laisse un passé cohérent : seul `tete_attendue`,
  gardé ailleurs, le révèle.
- L'état est signé, pas chiffré. L'outil MCP refuse un contenu où un secret est reconnu ; l'API Python ne le contrôle
  pas.
- Le code des étapes n'entre pas dans l'empreinte du plan : changer `version` quand une étape change de sens.
- L'état complet est réécrit à chaque étape : au-delà de quelques centaines de Ko, garder les données dans des
  fichiers et leurs chemins dans l'état.
- La reprise relit tout le journal : son coût croît avec le nombre d'étapes.
- Aucun module du dépôt ne l'utilise encore. `src/memoire_episodique.py`, cité par la consigne, n'existe pas.