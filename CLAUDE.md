# Portfolio RAG + MCP

## Protocole FinOps & Économie de Tokens

- **Un seul agent** : pas de sous-agents, sauf demande explicite.
- **Lecture ciblée** : passer par l'outil MCP `preparer_contexte_minimal` (ou
  `python outils/bouclier_tokens.py`), modes `ast`, `diff` ou `tranche` ; à défaut, des tranches
  de 80 lignes au plus. Jamais un fichier entier sans nécessité.
- **Déport du parallèle** : les traitements répétitifs ou de masse vont dans un script Python ou sur le
  GPU local (serveur sur `127.0.0.1` uniquement), pas dans le contexte du modèle.
- **Sorties courtes** : résumer les journaux de commandes au lieu de les recopier.

Commande : `/mode-eco`.
