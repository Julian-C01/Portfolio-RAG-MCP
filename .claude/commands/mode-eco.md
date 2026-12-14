---
description: Active le mode économie de tokens pour la tâche en cours
argument-hint: [tâche]
---

Applique le « Protocole FinOps & Économie de Tokens » de CLAUDE.md jusqu'à la fin de la tâche :

1. Travaille seul : aucun sous-agent.
2. Lis le code avec l'outil MCP `preparer_contexte_minimal` (ou `python outils/bouclier_tokens.py`),
   en mode `ast`, puis `diff` ou `tranche`. Sinon, tranches de 80 lignes au plus.
3. Déporte les traitements parallèles ou répétitifs dans un script Python ou sur le GPU local (127.0.0.1).
4. Filtre les sorties de commandes (résumé, dernières lignes) et réponds court.

Tâche : $ARGUMENTS
