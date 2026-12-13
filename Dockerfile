# RAG documentaire hybride : indexeur, API HTTP (n8n), serveur MCP (stdio), évaluation.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    PIP_NO_CACHE_DIR=1 \
    MODELES_DIR=/opt/modeles \
    CHROMA_DIR=/app/chroma_db \
    DATA_DIR=/app/data \
    LANGSMITH_TRACING=false

RUN useradd --create-home --uid 1000 rag
WORKDIR /app

# Dépendances d'abord : couche en cache tant que requirements.txt ne change pas
COPY requirements.txt .
RUN pip install -r requirements.txt

# Modèles intégrés à l'image (embedding + reranker, ONNX) : le conteneur fonctionne ensuite hors ligne (souveraineté)
COPY embeddings.py reranker.py ./
RUN python -c "import embeddings, reranker; embeddings.telecharger(); reranker.telecharger()"

COPY extracteur_documents.py indexeur.py recherche_hybride.py cache_semantique.py observabilite.py \
     securite.py contrats.py agent_self_rag.py graphe_connaissances.py lexique_graphe.json serveur_mcp.py api_http.py eval_rag.py eval_dataset.json \
     eval_agent.json eval_graph.json test_garde_fous.py test_securite.py test_self_rag.py test_graph_rag.py ./
COPY data_demo/ ./data/
COPY data_graph/ ./data_graph/
RUN mkdir -p /app/chroma_db /app/logs && chown -R rag:rag /app /opt/modeles
USER rag

EXPOSE 8000
CMD ["python", "api_http.py"]
