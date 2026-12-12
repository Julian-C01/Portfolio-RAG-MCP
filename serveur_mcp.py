"""Serveur MCP (stdio) : expose la recherche hybride à Claude ou à tout client MCP.

Lancer : python serveur_mcp.py   (ou : docker compose run --rm -i mcp)

Outils exposés :
- chercher_documents : passages les plus pertinents, avec document source et rangs détaillés.
- lister_documents   : documents indexés et nombre de morceaux de chacun."""
import json
from collections import Counter

from mcp.server.mcpserver import MCPServer

from recherche_hybride import MODES, chercher, ouvrir_collection

serveur = MCPServer("rag-documentaire")


@serveur.tool()
def chercher_documents(question: str, nombre: int = 5, mode: str = "hybride") -> str:
    """Recherche en deux étages dans la documentation interne : le sens (plongements
    ChromaDB) et les mots exacts (BM25) sont fusionnés par les rangs (RRF), puis un
    Cross-Encoder reclasse les 15 meilleurs candidats. Renvoie les passages (section
    complète du document dans `extrait`, phrase retrouvée dans `enfant`) avec leur
    document source, score_rerank (plus haut = plus pertinent), score_rrf, rang_semantique
    et rang_mots_cles. Citer le document source dans la réponse ; si aucun passage ne
    répond à la question, le dire plutôt qu'inventer. mode : "hybride" (défaut),
    "semantique" ou "mots"."""
    if mode not in MODES:
        mode = "hybride"
    try:
        resultats = chercher(question, max(1, min(nombre, 20)), mode)
    except Exception as erreur:  # base absente, collection supprimée…
        return f"Recherche impossible ({erreur}). Lancer d'abord : python indexeur.py"
    return json.dumps(resultats, ensure_ascii=False)


@serveur.tool()
def lister_documents() -> str:
    """Liste les documents indexés et leur nombre de morceaux."""
    try:
        metas = ouvrir_collection().get(include=["metadatas"])["metadatas"]
    except Exception as erreur:
        return f"Base indisponible ({erreur}). Lancer d'abord : python indexeur.py"
    return json.dumps(dict(sorted(Counter(m["source"] for m in metas).items())), ensure_ascii=False)


if __name__ == "__main__":
    serveur.run()  # transport stdio
