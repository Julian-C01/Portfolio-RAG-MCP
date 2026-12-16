# RAG documentaire hybride : indexeur, API HTTP (n8n), serveur MCP (stdio), évaluation.
# Cibles : « prod » (défaut, sans tests ni jeux d'évaluation) et « test » (prod + tests et évaluation).
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    HOTE_INTERFACE_WEB=0.0.0.0 \
    PORT_INTERFACE_WEB=8790 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    PIP_NO_CACHE_DIR=1 \
    MODELES_DIR=/opt/modeles \
    CHROMA_DIR=/app/chroma_db \
    DATA_DIR=/app/data \
    AUDIT_AI_ACT_CHEMIN=/app/logs/audit_ai_act.db \
    LANGSMITH_TRACING=false

RUN useradd --create-home --uid 1000 rag
WORKDIR /app

# Dépendances d'abord : couche en cache tant que requirements.lock ne change pas. Versions et empreintes figées.
COPY requirements.lock .
RUN pip install --require-hashes -r requirements.lock

# Modèles intégrés à l'image (embedding + reranker, ONNX, révision et SHA-256 vérifiés) : le conteneur
# fonctionne ensuite hors ligne. Ils restent à root, lisibles par tous : pas de chown qui les dupliquerait.
COPY modeles.py embeddings.py reranker.py parametres_rag.py ./
RUN python -c "import embeddings, reranker; embeddings.telecharger(); reranker.telecharger()"

# Le code appartient à root : l'utilisateur d'exécution ne peut pas le modifier.
COPY extracteur_documents.py indexeur.py recherche_hybride.py cache_semantique.py observabilite.py controle_acces.py \
     securite.py contrats.py agent_self_rag.py graphe_connaissances.py lexique_graphe.json serveur_mcp.py api_http.py ./
# v1.11 : hyperparamètres ; placés après les modèles pour qu'un nouveau réglage ne les retélécharge pas.
COPY parametres_rag.json ./
# v1.10 : passerelle local-first. Ni poids ni binaire llama-server dans l'image ; l'import vérifie les modules au build.
COPY compresseur_ast.py routeur_finops.py passerelle_locale.py filet_securite_pytest.py ./
RUN python -c "import compresseur_ast, routeur_finops, passerelle_locale, filet_securite_pytest"
# v1.14 : jumeau multimodal, adaptateurs locaux seulement (aucune dépendance audio ou vision dans l'image).
COPY jumeau_multimodal.py ./
RUN python -c "import jumeau_multimodal"
# Outil MCP preparer_contexte_minimal.
COPY outils/bouclier_tokens.py ./outils/
RUN python -c "import outils.bouclier_tokens"
# Étape 27 : bus d'événements, agents décentralisés et ligne de commande du produit.
COPY bus_agents.py agents_decentralises.py cli_produit.py mycelium.py ruche_hybride.py sentinelle_jardin.py cellule_rd_finops.py automatisation_metier_securisee.py ./
RUN python -c "import bus_agents, agents_decentralises, cli_produit"
# v1.22 : évaluation RAG en production (outil MCP evaluer_qualite_rag_production).
COPY evaluation_rag_production.py ./
# v1.24 : conformité AI Act. Journal chaîné SHA-256 dans /app/logs (volume). Les benchmark_*.json restent hors de
# l'image (.dockerignore) : la fiche modèle y affiche « n/d » au lieu de mesures figées.
COPY outils/conformite_ai_act.py ./outils/
RUN python -c "import evaluation_rag_production, outils.conformite_ai_act, automatisation_metier_securisee"
# v1.25 : interface web produit et démo publique (SSE + tableau de bord), bibliothèque standard seule.
# « docker run -p 127.0.0.1:8790:8790 <image> python interface_produit_web.py » ; écoute sur toutes les interfaces
# du conteneur seulement (HOTE_INTERFACE_WEB), le port publié reste sur la boucle locale de l'hôte.
COPY interface_produit_web.py ./
RUN python -c "import interface_produit_web"
# v1.26 : mémoire procédurale (skills distillés, validés par AST, rejoués en sandbox). Base SQLite hors image
# (MEMOIRE_PROCEDURALE_CHEMIN, à placer dans un volume).
COPY outils/memoire_procedurale.py ./outils/
RUN python -c "import outils.memoire_procedurale"
# v1.27 : génération contrainte par grammaire GBNF (llama-server local, LLAMA_SERVER_URL sur la boucle locale) et
# validation déterministe ; sans serveur joignable, repli déterministe sans réseau (GBNF_MODE_HORS_LIGNE=1 pour forcer).
COPY outils/generation_contrainte_gbnf.py ./outils/
RUN python -c "import outils.generation_contrainte_gbnf as g; [g.grammaire(n) for n in g.GRAMMAIRES_GBNF]"
# v1.28 : vérification formelle par solveur SMT Z3 (z3-solver, dans requirements.lock) : invariants RBAC
# multi-locataires et garde-fou risque/FinOps prouvés par réfutation ; la politique de référence doit être prouvée sûre
# au build, sinon l'image n'est pas construite.
COPY outils/verification_formelle_z3.py ./outils/
RUN python -c "import outils.verification_formelle_z3 as v; assert v.prouver_invariant_rbac_z3()['verdict'] == v.PROUVE_SUR"
# v1.29 : banc d'essai reproductible de toute l'architecture (hors ligne, sans coût d'API). Une itération au build :
# l'image n'est pas construite si l'un des six maillons échoue à son contrôle de correction (code de sortie 1).
COPY bench_architecture_complete.py ./
RUN python bench_architecture_complete.py --iterations 1 --sortie /tmp/rapport_bench_build.json --markdown "" \
    && rm -f /tmp/rapport_bench_build.json
COPY data_demo/ ./data/
# Seuls dossiers inscriptibles (volumes) : index + cache, traces.
RUN mkdir -p /app/chroma_db /app/logs && chown rag:rag /app/chroma_db /app/logs

FROM base AS test
COPY eval_rag.py seuils_ci.json eval_dataset.json eval_agent.json eval_graph.json eval_temporal.json eval_temporal_generalisation.json \
     test_garde_fous.py test_securite.py test_self_rag.py test_graph_rag.py test_durcissement.py test_graph_temporel.py ./
COPY data_graph/ ./data_graph/
COPY data_temporal/ ./data_temporal/
COPY data_temporal_generalisation/ ./data_temporal_generalisation/
# Les évaluations écrivent leurs benchmark_*.json dans /app.
RUN chown rag:rag /app
USER rag
CMD ["python", "eval_rag.py"]

# Dernière étape : cible par défaut de « docker build ».
FROM base AS prod
USER rag
EXPOSE 8000 8790
CMD ["python", "api_http.py"]
