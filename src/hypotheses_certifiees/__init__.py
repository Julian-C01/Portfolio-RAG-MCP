"""Registre des hypothèses certifiées (v1.38, étape 49).

Chaque `hyp_*.py` est un fichier généré par `src/synthese_neuro_symbolique.py` : `alpha(series, t)` et
`position(series, t)`, qui ne lisent que le passé, et `executer(signaux)`, la décision en production. Une hypothèse
n'arrive ici que prouvée par Z3, avec un DSR d'au moins 0,95 et au moins 95/100 au Jumeau Adversaire. `registre.json`,
scellé SHA-256, garde ses preuves, ses statistiques et l'empreinte de son code ; un fichier retouché n'est plus
chargé. Le registre et le code généré sont propres à chaque poste (hors du dépôt) : ils dépendent des données
éprouvées. Rien ici ne s'édite à la main : passer par `python -m src.synthese_neuro_symbolique` ou par l'outil MCP
`synthetiser_hypothese`.
"""
