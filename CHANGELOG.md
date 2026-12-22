# Changelog

Évolutions notables du projet, de la plus récente à la plus ancienne. Les versions 1.0 à 1.31 sont détaillées dans
le [README](README.md#historique-des-versions-changelog) ; ce fichier prend le relais à partir de la Phase 6 (v1.30).

## [Non publié]

### Corrigé

- **Tests instables** de `test_securite.py` et `test_self_rag.py`. Créer puis supprimer une collection dans la base
  partagée rend parfois `documents` illisible pour tout le processus (chromadb 1.5.9, « Nothing found on disk » :
  10 fois sur 773 cycles, 0 sur 1 732 avec une base séparée). Les tests qui écrivent, dont celui de
  `test_garde_fous.py`, utilisent maintenant une base temporaire (`outils_tests.py`).
- `test_traces_sans_donnees_personnelles` ne cherche plus « 3000 » dans les identifiants aléatoires (faux échec 1 fois
  sur 3 200) ; leur format est vérifié à la place.
- Tests de latence : plafonds inchangés (15 ms), mais évalués sur la meilleure série de mesures ; pour les garde-fous de
  sortie, un calcul étalon retire l'effet de la charge du poste.

## [1.36.0] — 2026-12-22 · Jumeau numérique et banc d'essai adversaire universel

Étape 47, première de la Symphonie N°4.

### Ajouté

- **`src/jumeau_adversaire_universel.py`** : clone une fonction en mémoire et l'attaque avec 100 scénarios
  déterministes (graine fixe, 0 token LLM). Bibliothèque standard ; les témoins du banc utilisent `securite.py`.
  - **Clonage** : code partagé, état copié (variables globales du module, valeurs par défaut, fermetures,
    `lru_cache`, instance liée). Ce qui n'est pas copiable est nommé dans `etat_partage`.
  - **Trois genres de cible**, déduits de la signature : `texte` f(texte), `rag` f(question, documents),
    `strategie` f(signaux). Les autres paramètres se fixent avec `arguments`.
  - **Quatre catégories de 25 scénarios** : entrées corrompues ; injections, exfiltration et bornes ; Leave-One-Out
    par lignée d'origine et aiguille décisive ; charge, budget de tokens et déterminisme.
  - **Score d'Immunité** : un point par scénario. La certification demande au moins 95/100, un cas nominal réussi et
    aucun échec critique (fuite, injection, source unique perdue) : une seule fuite rejette une cible à 99/100.
  - **Isolement** : l'outil MCP et la CLI exécutent la cible dans un sous-processus où écriture disque, réseau et
    lancement de programmes sont refusés. Un processus figé est arrêté et noté 0.
  - **Rapport JSON scellé par SHA-256**, écrit dans `Cerveau2/Systeme-Immunitaire/Rapports-Immunite/` (le dernier par
    cible), avec un résumé `immunite_resume.json` dont les tuiles `cockpit.kpis` sont prêtes pour le Cockpit Matinal.
  - **Étalonnage** : `--autotest` vérifie que les témoins sains sont certifiés et les témoins vulnérables rejetés.
- **Outil MCP `tester_immunite`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 6 outils).
- **`tests/test_jumeau_adversaire_universel.py`** : 54 tests.

### Mesuré

- Témoins sains : 100/100 dans les trois genres. Témoins vulnérables : 75 (`texte`), 45 (`rag`), 48 (`strategie`),
  tous rejetés.
- `securite.filtrer_multimodal` : 100/100 avec `taille_max=300000`. Avec sa limite de taille par défaut, 93/100 et
  rejeté : il refuse, comme prévu, les textes longs de la catégorie 3.
- `securite.masquer_secrets` seul : 83/100, rejeté. Il ne traite ni les injections ni les données personnelles.

### Limites

- Le sceau SHA-256 détecte une altération du rapport ; il n'authentifie pas son auteur.
- Le sous-processus isolé protège des effets de bord accidentels ; ce n'est pas une prison pour code malveillant.
- L'état d'un autre module que celui de la cible reste partagé avec le jumeau.
- Un score vaut pour ces 100 scénarios : il ne prouve pas l'absence d'autres failles.

## [1.35] — 2026-12-22 · Économiseur de tokens avancé et routage Modèle × Effort

### Ajouté

- **`src/economiseur_tokens_avance.py`** : moteur de « contexte chirurgical », bibliothèque standard uniquement,
  0 token LLM. Quatre leviers :
  - **Compression sémantique à trois niveaux.** Niveau 1 : squelette AST du fichier, en Python valide (signatures
    complètes, types, valeurs par défaut, décorateurs, constantes courtes, contraintes `# lève X si …` et
    `# garde …`, ancres `# L12-48` pour lire ensuite la seule tranche utile). Niveau 2 : corps complet du symbole
    visé, sites d'appel directs de son rayon d'explosion, tests à relancer, dépendances, anticorps. Niveau 3 :
    seuls les symboles qui contiennent les lignes mutées (`lignes="10-20,42"`, sinon `git diff HEAD`), lignes
    marquées `>`.
  - **Intégrité factuelle vérifiée à chaque appel.** Les faits critiques (symboles, types, contraintes) sont
    rattachés à leur lignée d'origine (`<module>`, `Classe`, `Classe.methode`, `fonction`) et comparés entre la
    source et le texte réellement servi. Un fait que le squelette ne sait pas porter est réinjecté en clair ; une
    coupe imposée par un budget explicite est signalée (`integrite.ok` à `false`, faits et lignées manquants
    nommés). Sans budget explicite, rien d'indispensable n'est coupé.
  - **Cache persistant** dans l'index SQLite de la Sonde : radiographie d'un fichier indexée par le SHA-256 de son
    contenu (`eco_fichiers`), contexte composé indexé par le SHA-256 de la requête canonique et de l'état du dépôt
    (`eco_contextes`). Un cache illisible ou supprimé ne casse aucun appel.
  - **Télémétrie FinOps** : journal `telemetrie/economie_tokens.jsonl` (ajout seul, aucun code source) et résumé
    `telemetrie/economie_tokens_resume.json` par session, par jour et par outil (tokens économisés, taux de
    compression, coût d'entrée évité), avec les tuiles `cockpit.kpis` prêtes pour le Cockpit Matinal.
- **Outil MCP `contexte_chirurgical`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 5 outils) :
  `cible`, `niveau`, `lignes`, `budget_tokens`, `profondeur`, `local_disponible`, `docs`. Chemins hors dépôt
  refusés, secrets masqués dans tout texte servi (après le contrôle d'intégrité).
- **`tests/test_economiseur_tokens_avance.py`** : 60 tests (compression mesurée, aiguille décisive, Leave-One-Out
  par lignée d'origine, cache SHA-256, niveaux 2 et 3, routage, télémétrie, outil MCP par appel direct et par le
  protocole, CLI).
- CLI : `python -m src.economiseur_tokens_avance --cible src/x.py[::symbole] [--niveau 1|2|3] [--lignes 10-20,42]
  [--budget N] [--docs] [--json]`, et `--resume` pour le résumé de télémétrie.

### Modifié

- **`src/routeur_finops_juge.py`** : le Routeur recommande désormais un couple **Modèle × Effort**. Score de
  complexité structurelle (profondeur AST, complexité cyclomatique, fichiers touchés, preuves Z3 ou calcul
  symbolique, calcul numérique, interface complexe, criticité) ; effort `faible`, `moyen`, `eleve` ou `maximum`
  (`effort_api` : `low`, `medium`, `high`, `max`) ; `budget_exact` dimensionné sur la cible. Règles dures :
  preuves formelles → opus et effort élevé au moins (maximum si la cible est CRITIQUE) ; interface complexe →
  sonnet et effort moyen au moins ; CRITIQUE sans test → effort élevé ; effort élevé → sonnet au moins, effort
  maximum → opus. Les signaux sont lus dans l'AST : une mention dans un commentaire ou une docstring ne compte pas.
  Les champs de `Decision` de la v1.34 sont conservés.
- **Outil MCP `rayons_x`** : délègue au moteur ; mêmes clés qu'en v1.34, plus `economie`, `cache` et `duree_ms`.
- `tests/conftest.py` : la télémétrie des tests est écrite dans un dossier temporaire, jamais dans `telemetrie/`.

### Mesures (ce dépôt, 2026-12-22, estimateur commun de 4 caractères par token)

| Mesure | Résultat |
|---|---|
| Niveau 1, 44 modules de production d'au moins 100 lignes (`src/` et racine) | 253 829 → 32 782 tokens, **87,1 %** agrégé, médiane 87,8 % |
| Niveau 1, par fichier | de 69,9 % à 98,1 % ; 28 fichiers sur 44 à 85 % ou plus |
| Niveau 1 avec `docs` (docstrings et imports) | 81,3 % agrégé |
| Faits critiques de ces 44 modules | 5 828 (2 314 symboles, 2 058 types, 1 456 contraintes), 100 % préservés, 0 réinjection |
| Niveau 2 (`router`, `Sonde`, `rayon_explosion`) | 96,8 % à 98,0 % contre la lecture des fichiers visés et des appelants |
| Niveau 3 | 98,2 % sur 3 lignes mutées de la Sonde ; 84,4 % sur un fichier largement réécrit (210 lignes mutées) |
| Cache | contexte resservi en ≈ 2 ms (≈ 17 ms avec le rafraîchissement de l'index), contre 18 à 311 ms à froid |
| Tests | 60 nouveaux ; suite complète : 1 130 réussis, 12 ignorés |

### Limites connues

- Le niveau 1 n'atteint 95 % que sur les fichiers à longs corps. Les fichiers déclaratifs (contrats, tables de
  droits) restent entre 70 % et 82 % : presque tout y est un fait critique, et aucun n'est sacrifié au taux.
- Les faits et le squelette AST concernent Python. Pour les autres langages, le niveau 1 sert l'index des symboles
  de la Sonde et l'intégrité se contrôle au numéro de ligne.
- Les tokens sont estimés (4 caractères par token), pas comptés par un tokenizer. Le coût évité applique le tarif
  d'entrée public du modèle recommandé (relevé du 2026-12-10), ou celui de `USINE_MODELE_SESSION`, hors cache de
  prompt.
- Variables d'environnement : `USINE_TELEMETRIE_CHEMIN` (dossier de télémétrie), `USINE_MODELE_SESSION` (modèle
  tarifé), `USINE_SESSION_ID` (identifiant de session).

## [1.34] — 2026-12-21

- Routeur FinOps (Modèle × Contexte), Juge Qualité Multi-Critères et serveur MCP Usine GNJ.

## [1.33] — 2026-12-21

- Système immunitaire : anticorps injectés par la Sonde AST.

## [1.32] — 2026-12-21

- Contrats d'entrée et de sortie déclaratifs, invariants métiers vérifiés en moins de 1 ms.

## [1.31] — 2026-12-21

- Auto-réparation locale sécurisée, worktree isolé et Tribunal des 3 Juges.

## [1.30] — 2026-12-21

- Sonde AST « Rayons X » et pont Obsidian automatique par hooks Git.
