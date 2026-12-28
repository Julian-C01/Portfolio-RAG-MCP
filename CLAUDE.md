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

## Cycle VI : règles immuables (étapes 102 à 106)

- 100 € cloisonnés, projets indépendants, marchés FR et EN, `autonomie_humaine_requise == False`.
- Dépense autonome : 30 € au plus, certitude Z3 de 100 % et demande réelle prouvée. Capital sous 75 € : arrêt d'urgence. Ce plancher
  prime : avec 100 €, 25 € au plus sont engageables.
- Noyaux Rust : 8 fils et 15 Mo au plus, repli Python identique au bit près. Compiler par `maturin develop --release` dans `.venv`.
- Étape 105 : `src/conseil_strategique_elite.py` et `rust_core/src/arbre_decision_venture.rs`, en ASCII strict.
- Étape 106 (cycle clos) : `src/bapteme_feu_100eur.py`, en ASCII strict. Sans mesures réelles ni `vendeur.json`, répétition générale : 0 € autorisé.
