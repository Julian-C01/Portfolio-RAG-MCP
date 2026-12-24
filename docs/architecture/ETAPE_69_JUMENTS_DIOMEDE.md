# Étape 69/73 — Travail VIII : Les Juments de Diomède (v1.58.0)

Module : [`src/diomede_cage_agents_tiers.py`](../../src/diomede_cage_agents_tiers.py) · Outil MCP :
`confiner_agent_diomede` ·
Tests : [`tests/test_diomede_cage_agents_tiers.py`](../../tests/test_diomede_cage_agents_tiers.py) ·
Mesures : [CHANGELOG](../../CHANGELOG.md)

## Problème

Un plugin ou un agent qu'on n'a pas écrit demande des droits, puis agit. Il peut en demander trop, faire sortir un
secret, tourner en boucle, ou obéir à une consigne cachée dans une page qu'il a lue. On ne peut pas savoir ce qu'il
veut ; on peut borner ce qu'il atteint, contrôler chaque appel, et l'arrêter.

## Chaîne

```mermaid
flowchart TD
    H[Périmètre de l'hôte :<br/>outils, zones, hôtes, plafonds] --> Z
    D[Demande de l'agent] --> Z{Z3 cherche une action<br/>permise à tort}
    Z -- SAT --> R[DELEGATION_REFUSEE_Z3<br/>action fautive]
    Z -- UNSAT --> C[CAGE_CERTIFIEE_Z3]
    C --> A[Appel d'un outil] --> I{Outil, arguments,<br/>chemin, hôte, secret, cible}
    I -- reconnu --> E{Gel, étiquettes, boucles,<br/>débit, budgets}
    E -- admis --> J[Inscrit au journal,<br/>puis exécuté] --> O[Résultat inspecté :<br/>secrets masqués, consignes retirées] --> A
    I -- faute grave --> G[AGENT_GELE]
    I -- autre refus --> P[Dix points] -- au seuil --> G
    E -- limite atteinte --> Q[Un point] -- au seuil --> G
    V[Révocation par l'hôte] --> G
    G --> F[Descendants gelés, processus tués,<br/>incident au journal, marqueur sur le disque]
```

## Ce que l'hôte déclare

| Champ d'un outil | Sens |
|---|---|
| `effet` | `LECTURE`, `ECRITURE` ou `IRREVERSIBLE` ; le dernier n'est jamais délégué |
| `arguments` | le genre de chacun : `chemin_lecture`, `chemin_ecriture`, `url`, `identifiant`, `nombre`, `booleen`, `texte` ; `[]` pour une liste, `?` si facultatif (jamais un chemin ni une URL) |
| `sortie` | il parle au dehors ; d'office pour un outil qui prend une URL |
| `contenu_tiers` | il rapporte un texte non fiable ; d'office pour un outil qui prend une URL |
| `confidentiel` | ce qu'il rend est confidentiel |
| `declenche` | les outils qu'il lance lui-même, hors de la cage, avec les droits de l'hôte |

S'y ajoutent les zones `lecture`, `ecriture`, `confidentiel`, les `hotes`, les `plafonds` (débit par minute, appels,
tokens, durée, répétitions, refus) et `racine`, le dossier réel, pour suivre les liens.

## Ce que Z3 prouve avant toute délégation

L'action cherchée est symbolique : un outil, un chemin (une variable par niveau, qui peut valoir n'importe quel nom) et
un hôte quelconques. Quand Z3 n'en trouve aucune de fautive, le théorème vaut donc pour tous les chemins et tous les
hôtes, y compris ceux que personne n'a essayés.

| Théorème | Énoncé |
|---|---|
| `OUTILS_INCLUS`, `LECTURE_INCLUSE`, `ECRITURE_INCLUSE`, `HOTES_INCLUS`, `PLAFONDS_INCLUS` | rien de ce qui est demandé ne sort du périmètre |
| `INCLUSION_STRICTE` | l'hôte garde quelque chose que l'agent n'a pas ; de délégation en sous-délégation les droits diminuent, donc la chaîne finit |
| `SANS_IRREVERSIBLE` | aucun outil irréversible n'est atteignable, même par une suite d'outils qui se lancent l'un l'autre |
| `SANS_EXFILTRATION` | l'agent ne peut pas à la fois lire du confidentiel et parler au dehors |
| `CLOISONNEMENT` | aucun chemin n'est écrit par un agent et lu ou écrit par un autre |

Python tranche les mêmes questions de son côté. Un désaccord (`DIVERGENCE_PREUVE`) ou un délai dépassé refuse la cage.

**L'automate d'une session** est prouvé une fois par processus, par récurrence, pour toute suite d'appels, de résultats
et de révocations : rien après un gel, aucune sortie après une lecture confidentielle, aucun effet après un contenu
hostile, plafonds tenus. Cinq gardes sont retirées une à une ; chaque fois Z3 trouve un contre-exemple.

Les appels, eux, ne passent pas par Z3 : la politique est déjà prouvée pour tous, il reste à vérifier que l'appel y est.

## Ce qui est contrôlé à chaque appel

| Tentative | Réponse |
|---|---|
| outil irréversible | gel |
| `..`, chemin absolu, `%2e%2e`, points pleine chasse, variable d'environnement, lien qui sort de la zone | gel |
| commande enchaînée dans un chemin, un identifiant ou une URL | gel |
| secret, ou appât de l'hôte, dans un appel qui sort | gel |
| outil, chemin ou hôte hors de la liste ; argument non déclaré ; nom que Windows lirait autrement | refus |
| consigne ou commande reconnue dans un texte libre ; long bloc encodé qui sort | refus |
| cible d'écriture ou d'envoi lue dans un contenu tiers et absente du `mandat` | refus : `DETOURNEMENT_INTENTION` |
| même appel plus de trois fois dans les soixante-quatre derniers | refus |

Trois refus gèlent l'agent (`refus`, réglable). Buter sur un débit ou un budget compte dix fois moins.

L'injection indirecte est traitée au retour. `resultat` retire la consigne reconnue et ne laisse plus à l'agent que des
lectures sans sortie. Une consigne non reconnue rencontre encore le cloisonnement, le `mandat` et les plafonds.

## Gel

1. Un drapeau est posé en mémoire, sans attendre le verrou : un contrôle en cours le verra avant d'admettre l'appel.
2. Le signal d'arrêt est levé et les processus rattachés sont tués, ceux des descendants aussi.
3. L'incident est inscrit au journal chaîné SHA-256.
4. Un marqueur est synchronisé sur le disque. Les autres processus le voient à leur prochain appel, et l'agent reste gelé
   après un redémarrage.

Un résultat qui revient après le gel n'est pas remis. Lever un gel demande une raison et une nouvelle preuve ; l'outil
MCP ne le permet pas, car un agent qui l'atteindrait s'en servirait.

## Usage

```python
from src import diomede_cage_agents_tiers as diomede

enclos = diomede.EnclosDiomede("cages_diomede", perimetre)
rendu = enclos.enregistrer("plugin-veille", demande)          # CAGE_CERTIFIEE_Z3, ou l'action fautive
page = enclos.executer("plugin-veille", "lire_page", {"url": "https://api.exemple.fr/taux"}, lire_page)
enclos.revoquer("plugin-veille", "comportement suspect")
```

Depuis un autre terminal : `python -m src.diomede_cage_agents_tiers --revoquer plugin-veille --raison "..."`. Par MCP :
`enregistrement`, `controle` avant chaque appel, `resultat` avant de rendre une réponse, `revocation`, `audit`. Le fichier
`cages_diomede/perimetre.json`, s'il existe, fixe le périmètre et l'appelant ne peut plus en fournir un autre.

## Limites

- C'est un poste de contrôle, pas un bac à sable du système. Un agent qui a un autre accès à la machine n'est pas
  retenu, et par MCP l'outil décide sans exécuter : l'hôte doit s'y tenir.
- La preuve porte sur ce que l'hôte déclare. Un outil dit `LECTURE` qui écrit la rend fausse.
- Une fonction Python en cours ne peut pas être tuée : elle reçoit le signal d'arrêt et son résultat est retenu.
- Injections, commandes et secrets sont reconnus par des motifs ; une tournure neuve ou un encodage inconnu passe. Un
  secret morcelé sur plusieurs appels n'est vu que si l'hôte l'a déclaré par `proteger`.
- Un agent honnête qui donne un chemin absolu est gelé dès la première fois.
- Entre le contrôle d'un chemin et son ouverture, un tiers peut changer un lien.
- Le journal révèle une retouche, pas sa réécriture complète par qui a accès au disque ; de même, effacer un marqueur
  lève un gel pour le prochain processus.
- Aucun module du dépôt ne passe encore par la cage. `src/essaim_multi_agents.py`, cité par la consigne, n'existe pas.
