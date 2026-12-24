# Étape 67/73 — Travail VI : Les Oiseaux du lac Stymphale (v1.56.0)

Module : [`src/stymphale_ordonnanceur_essaim.py`](../../src/stymphale_ordonnanceur_essaim.py) · Outil MCP :
`ordonnancer_essaim_stymphale` ·
Tests : [`tests/test_stymphale_ordonnanceur_essaim.py`](../../tests/test_stymphale_ordonnanceur_essaim.py) ·
Mesures : [CHANGELOG](../../CHANGELOG.md)

## Problème

Cinq cents demandes arrivent au même instant. Les lancer toutes sature la carte graphique (12 Go), le processeur et le
budget de tokens ; tout ralentit, et les demandes urgentes expirent avec les autres. Il faut choisir qui part, faire
attendre le reste sans le perdre, et pouvoir montrer que les plafonds ont tenu.

## Chaîne

```mermaid
flowchart TD
    D[Demande : priorité, VRAM,<br/>cœurs, tokens, durée] --> I{Tient-elle seule<br/>sous les plafonds ?}
    I -- non --> R[REFUSEE<br/>écart exact]
    I -- oui --> C{Même travail<br/>déjà en vol ?}
    C -- oui --> J[COALESCEE<br/>partage l'exécution,<br/>lui donne son urgence]
    C -- non --> B{Disjoncteur, file,<br/>seau à jetons}
    B -- pas maintenant --> X[DIFFEREE<br/>rendez-vous étalé]
    X -. revient à l'heure dite .-> D
    B -- oui --> F[4 files : critique, production,<br/>analyse, arrière-plan]
    F -- attend trop --> V[Monte d'un niveau]
    V --> F
    F --> T[Tour : priorité stricte,<br/>réserve, remblai sans retard]
    T --> Z{Z3 cherche un plafond dépassé<br/>ou une tête retardée}
    Z -- SAT ou doute --> K[Rien ne part,<br/>compteurs refaits]
    Z -- UNSAT --> E[Exécution]
    E -- cède au critique --> F
    E --> S[Résultat rendu à toutes<br/>les demandes du groupe]
```

Le noyau `OrdonnanceurStymphale` est une machine à états sans horloge ni fil : on lui donne l'heure. Le simulateur (temps
virtuel) et `EssaimStymphale` (fils réels) prennent donc exactement les mêmes décisions.

## Les ressources

| Ressource | Plafond par défaut | Réserve du critique | Rendue |
|---|---:|---:|---|
| `creneaux` (sémaphore borné) | 8 | 1 | à la fin de l'exécution |
| `vram_mo` | 10 240 (12 272 Mo de la carte, moins 2 Go pour l'affichage) | 2 048 | à la fin |
| `coeurs` | 12 | 1 | à la fin |
| `tokens` | 200 000 par minute glissante | 20 000 | une fenêtre après la fin |

Réglables par `$USINE_STYMPHALE_LIMITES` (JSON), lu une fois au démarrage. Un appelant MCP ne peut pas relever les limites
d'une exécution réelle ; il peut en essayer d'autres en simulation.

## Qui passe

- **Priorité stricte** entre niveaux, premier arrivé premier servi dans un niveau.
- **Réserve** : les trois niveaux ordinaires n'occupent jamais la part du critique.
- **Remblai** : quand la tête d'une file ne tient pas, une demande moins urgente peut passer si, une fois lancée, la tête
  tiendrait encore à côté d'elle. Une grosse demande n'est donc pas affamée par un flot de petites.
- **Vieillissement** : après 30 s d'attente, une demande monte d'un niveau, au plus jusqu'à PRODUCTION.
- **Préemption** : une tête critique bloquée fait céder des exécutions déclarées `preemptible`, les moins urgentes puis
  les plus récentes d'abord, sans victime inutile, et seulement si cela suffit. Elle est coopérative : la fonction
  interroge `contexte.doit_ceder()` et lève `CreneauCede`. Une même demande cède deux fois au plus.
- **Héritage** : une critique qui rejoint un travail d'arrière-plan lui donne son niveau.

## Contre-pression

Chaque niveau a son seau à jetons. Sans jeton, la demande reçoit `revenir_dans_ms` et le jeton est retenu à son nom :
revenir à l'heure dite suffit, et les rendez-vous d'un niveau sont tous différents (jusqu'à dix minutes). File pleine,
disjoncteur ouvert et surcharge donnent aussi un rendez-vous, étalé au rythme où la machine pourrait traiter ces
demandes, mais sans promesse.

Le disjoncteur s'ouvre après cinq échecs de ressource d'affilée (`SurchargeRessource`, `TimeoutError`, `MemoryError`,
`ConnectionError`, bail dépassé). Une erreur due à la demande ne compte pas. Le critique passe toujours.

## Ce que Z3 prouve

La politique, une fois par jeu de limites, pour des quantités entières quelconques. `n` et `c` : occupation non critique
et critique ; `d` : besoin ; `M` : plafond ; `R` : réserve ; `a` : ce qui occupait la machine quand la tête s'est
bloquée ; `b` : les remblais partis depuis.

| Théorème | Énoncé |
|---|---|
| `QUOTAS` | `n + c <= M` et `n <= M - R` sont conservés par tout lancement, toute libération, toute cession, tout héritage |
| `RESERVE_CRITIQUE` | si `c = 0` et `d <= R`, la critique part tout de suite |
| `REMBLAI_SANS_RETARD` | `b + d <= M` est conservé par chaque remblai |
| `PROGRES_CRITIQUE` | quand `a = 0`, la tête tient, quels que soient les remblais |
| `ATTENTE_BORNEE` | au rang `k`, l'attente ne dépasse pas `(k + 1) × (bail + fenêtre de tokens)` |
| `PROGRES_PRODUCTION` | la tête de PRODUCTION part quand `a = 0`, si aucune critique n'attend et si `c <= R` |

Des hypothèses contradictoires valent réfutation, et non preuve. Une politique réfutée (réserve plus grande que la carte,
plus un créneau pour les niveaux ordinaires) empêche l'ordonnanceur de démarrer. Dans les tests, chaque garde retirée du
modèle donne un contre-exemple.

Ensuite, à chaque tour, avant tout lancement, Z3 refait les sommes à partir des exécutions en cours, et non des compteurs.
Violation, doute, délai dépassé, désaccord avec le même contrôle en Python ou avec les compteurs : le tour est annulé et
les compteurs sont refaits.

Z3 raisonne sur un modèle de la politique. Que le code la suive est vérifié autrement : par la preuve de chaque tour, et
dans les tests par un oracle qui rejoue le journal.

## Usage

```python
from src import stymphale_ordonnanceur_essaim as stymphale

with stymphale.EssaimStymphale() as essaim:
    demande = {"id": "q1", "priorite": "PRODUCTION", "operation": "generation", "arguments": {"q": "TVA ?"},
               "vram_mo": 5200, "tokens": 1500, "duree_ms": 900}
    reponse = essaim.executer(demande, lambda contexte: interroger_le_modele("TVA ?"), delai_ms=30_000)
```

`executer` attend et revient seul à l'heure dite ; `soumettre` rend une admission et un futur. Par MCP : `etat`,
`simulation`, `verification` (ces demandes tiennent-elles ensemble ?) et `execution` d'un lot d'outils de lecture du
serveur. Les outils qui publient, écrivent un registre, exécutent une action ou purgent n'y sont pas admis.

Ne pas fusionner une opération qui a un effet : `coalescible` à faux. Deux clients se séparent par `espace`.

## Limites

- Les besoins sont déclarés, pas mesurés : le module ne lit pas la mémoire de la carte.
- Python n'interrompt pas un fil. Une exécution au-delà de son bail rend une erreur à ses appelants mais garde ses
  ressources ; la preuve suppose que les exécutions finissent dans leur bail et ne dépassent pas leurs tokens annoncés.
- La borne d'attente exclut la famine, elle ne prédit rien : au rang 0 elle vaut trois minutes avec les défauts.
- Sous un afflux critique continu au-delà de la réserve, les autres niveaux attendent.
- `attente_estimee_ms` est grossière, et plutôt optimiste : elle ignore les demandes plus urgentes qui arriveront après.
- État en mémoire, un seul processus. Les appels directs aux autres outils MCP ne passent pas par l'ordonnanceur, et
  aucun module du dépôt ne l'utilise encore : `src/essaim_multi_agents.py` et `src/routeur_souverain.py` n'existent pas.
