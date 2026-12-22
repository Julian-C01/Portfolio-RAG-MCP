"""Registre des compétences distillées (v1.37, étape 48).

Chaque `skill_*.py` est un fichier généré par `src/distillation_nocturne_skills.py` : une fonction `executer(texte)`
déterministe, sans LLM, certifiée par le Jumeau Adversaire (au moins 95/100, aucun échec critique). `manifeste.json`
en garde le SHA-256, la version, le score et la latence mesurée ; un fichier retouché n'est plus chargé. Les candidats
non certifiés restent dans `quarantaine/`, hors du dépôt. Rien ici ne s'édite à la main : passer par
`python -m src.distillation_nocturne_skills` ou par l'outil MCP `distiller_competence`.
"""
