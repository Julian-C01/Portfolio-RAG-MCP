# Étape 66/73 — Travail V : Les Écuries d'Augias (v1.55.0)

Module : [`src/augias_hygiene_memoire.py`](../../src/augias_hygiene_memoire.py) · Outil MCP : `purger_ecuries_augias` ·
Tests : [`tests/test_augias_hygiene_memoire.py`](../../tests/test_augias_hygiene_memoire.py) ·
Mesures : [CHANGELOG](../../CHANGELOG.md)

## Problème

Une mémoire qui grossit accumule des redites, des faits expirés, des fragments illisibles et des entrées dont l'appui a
disparu. Ils prennent la place des bons passages et se paient en tokens. Les retirer sans contrôle est pire : « le taux
est de 10 % » et « le taux est de 20 % » se ressemblent à 90 %.

## Chaîne

```mermaid
flowchart TD
    E[Entrées : liste ou base.jsonl] --> V{Lecture stricte}
    V -- champ inconnu, id en double --> R[Refus, rien n'est modifié]
    V --> I[EcuriesAugias<br/>index tenu à jour]
    I --> P[Protection<br/>critiques, contraintes actives,<br/>preuves récentes, leurs appuis]
    P --> G[Élagage<br/>périmés, pollués, orphelines]
    G --> F[Fusion<br/>exact, quasi, version enrichie]
    F --> Q[Rétention<br/>requêtes de contrôle]
    Q --> Z{Z3 cherche une<br/>connaissance perdue}
    Z -- SAT ou doute --> B[PURGE_BLOQUEE_Z3<br/>connaissances nommées]
    Z -- UNSAT --> C[PURGE_CERTIFIEE_Z3]
    C -- simulation --> S[Rapport, aucune écriture]
    C -- execution --> O[Preuve refaite sur les octets]
    O --> K[Quarantaine] --> W[Base remplacée] --> J[Journal chaîné SHA-256]
    K -. restauration .-> E
```

## Ce qui autorise une fusion

| Motif | Condition | Ce que reçoit l'entrée gardée |
|---|---|---|
| `DOUBLON_EXACT` | même texte, à la typographie près | alias, sources, autorité, protections, échéance la plus lointaine |
| `QUASI_DOUBLON` | même suite de mots, à la casse, aux accents, à la ponctuation et aux articles près | idem |
| `VERSION_ENRICHIE` | tous les mots, dans l'ordre ; Jaccard ≥ 0,75, trigrammes ≥ 0,60, cosinus ≥ 0,85 ; version au moins aussi récente, sourcée et durable | alias seulement : les sources de l'ancienne n'attestent pas les mots ajoutés |

Interdisent toute fusion : un nombre, une unité (« mW » et « MW »), un signe, un symbole, une négation ou une réserve,
un nom propre ajouté, un ordre de mots différent, un autre espace, un autre sujet, un autre type et, pour un épisode,
une autre date. Une entrée protégée n'est absorbée que par un texte exactement égal.

## Ce que Z3 prouve

Pour chaque connaissance protégée `i`, trois faits sont relevés dans la base d'après : `p` (présente sous son nom),
`a` (un alias y mène), `t` (le texte lu est le même). Z3 cherche une violation de

```
pour tout i : (p_i ou a_i) et t_i      et      avant = après + fusionnées + mises en quarantaine
```

Les faits sont d'abord vérifiés cohérents, sans quoi la preuve serait vide. UNSAT certifie ; SAT rend un modèle dont on
lit les connaissances perdues. Le même contrôle est refait en Python : un désaccord ou un délai dépassé bloque la purge.
À l'exécution, la preuve est refaite sur les octets de la base à écrire, relus comme le ferait un autre programme.

Z3 raisonne sur des faits relevés par du code Python. Il ne prouve ni que ce code est juste, ni qu'un fait important a
bien été marqué critique.

## Tenir 5 ms

Les doublons, versions, échéances et protections sont tenus à jour à chaque ajout (0,06 ms par entrée) ; une passe ne
relit que ce qui est concerné. Les couples de versions sont trouvés sans perte : la version complète porte tous les mots
de l'autre, donc figure à chacun d'eux dans l'index inversé. Le rang d'une réponse de contrôle est exact, et sa
recherche s'arrête quand aucun contenu non lu ne peut plus la devancer. Le coût restant est surtout la preuve, à peu
près proportionnelle au nombre de connaissances protégées : budget tenu jusqu'à environ 6 000 entrées, 11,5 ms à 10 000.

## Dossier local

`$USINE_AUGIAS_CHEMIN`, sinon `memoire_augias/` (hors Git) :

| Fichier | Contenu |
|---|---|
| `base.jsonl` | la mémoire, une entrée par ligne |
| `quarantaine/aug-<16 hexa>.json` | entrées retirées, état d'avant des entrées modifiées, certificat, scellé SHA-256 |
| `journal.jsonl` | purges exécutées, bloquées et restaurées, chaînées SHA-256, sans aucun texte d'entrée |

Une restauration sur une base inchangée rend le fichier d'origine à l'octet près. Si des entrées ont été ajoutées
depuis, elles sont gardées. Si une entrée fusionnée a été modifiée depuis, la restauration est refusée : défaire
d'abord la purge la plus récente.

## Usage

```python
from src import augias_hygiene_memoire as augias

simulation = augias.purger_ecuries_augias(entrees)                      # n'écrit rien
plan = simulation["certificat"]["plan_sha256"]
fait = augias.purger_ecuries_augias(entrees, "execution", {"plan_attendu": plan})
augias.purger_ecuries_augias(fait["entrees_nettoyees"], "restauration", {"purge_id": fait["purge_id"]})
```

`plan_attendu` garantit que l'exécution applique le plan relu. Sans `instant_reference_iso`, l'heure courante sert de
référence, et une entrée qui expire entre les deux appels change le plan : l'exécution est alors refusée.

## Limites

- Des mots, pas du sens : paraphrases et fautes de frappe sont signalées parmi les `voisins`, jamais fusionnées.
- Deux valeurs pour une même phrase relèvent de l'étape 63 (`arbitrer_conflits_hydre`).
- Aucun module du dépôt n'alimente encore ce dossier : la base se donne en argument ou se dépose.
