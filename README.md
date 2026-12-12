# RAG documentaire hybride + serveur MCP, évalué et conteneurisé

> Recherche fiable dans la documentation interne d'une PME, en **deux étages** : **sens + mots exacts** fusionnés par **RRF** sur de petits morceaux (*chunking parent-enfant*), puis **reclassement par un Cross-Encoder** ONNX ; exposés à Claude via **MCP** et à n8n via une **API HTTP**, mesurés par une **suite d'évaluation automatisée** (Hit@1, Hit@3, MRR, latence), déployables en **une commande Docker**, sans aucune donnée envoyée à un tiers.

**Résultat sur le jeu de démonstration (8 documents, 18 questions dont 6 formulées indirectement) : Hit@1 100 %, Hit@3 100 %, MRR 1,000, contre 88,9 % / 94,4 % / 0,921 pour la recherche hybride seule, au prix de ≈ 0,5 s par requête sur CPU.** Détails, comparaisons et limites [plus bas](#résultats-du-benchmark).

[English summary](#english-summary)

---

## Le problème

Dans une PME, un cabinet de conseil, juridique ou immobilier, l'information est dispersée dans des dizaines de procédures, grilles tarifaires, contrats et chartes. Les questions sont répétitives (« combien de jours de télétravail ? », « délai de réponse sur un ticket P1 ? ») et une mauvaise réponse coûte cher.

Un chatbot qui « devine » n'est pas acceptable. Ce projet traite la partie qui conditionne tout le reste : **retrouver le bon passage du bon document, à chaque fois, et le prouver par des mesures.** Le LLM ne répond ensuite qu'à partir de passages cités.

## Architecture

```mermaid
flowchart LR
    subgraph Ingestion
        D[Documents .md / .txt<br/>procédures, tarifs, SLA…] --> P[Parents<br/>sections ## ≤ 1 200 car.]
        P --> C[Enfants indexés<br/>~280 car., chevauchement 50<br/>+ préfixe Dossier / Document / Section]
        C --> E[Embeddings multilingues<br/>MiniLM-L12 ONNX, CPU]
        E --> V[(ChromaDB<br/>cosinus, persistant<br/>texte du parent en métadonnée)]
    end

    subgraph Étage 1 : rappel, ≈ 8 ms
        Q[Question] --> S[Recherche sémantique<br/>Top 60 enfants ChromaDB]
        Q --> B[Recherche lexicale<br/>Top 60 enfants BM25<br/>accents et mots vides normalisés]
        V -.-> S
        V -.-> B
        S --> F[Fusion RRF<br/>Σ 0,5 / 60 + rang]
        B --> F
        F --> G[Bonus titre IDF<br/>enfants → parents dédoublonnés<br/>Top 15 sections]
    end

    subgraph Étage 2 : précision, ≈ 0,5 s
        G --> X[Cross-Encoder mMiniLMv2-L12<br/>ONNX int8, paires question / section]
        X --> T[Tri par score_rerank<br/>+ 1 passage par document]
    end

    T --> M[Serveur MCP stdio<br/>chercher_documents]
    T --> H[API HTTP<br/>POST /chercher]
    M --> CL[Claude Desktop /<br/>Claude Code]
    H --> N8N[n8n / Make<br/>webhook → réponse sourcée]
    T --> EV[eval_rag.py<br/>Hit@1 · Hit@3 · MRR · ms]

    subgraph Docker[Docker Compose, réseau local]
        V
        M
        H
        EV
    end
```

| Fichier | Rôle |
|---|---|
| `indexeur.py` | Lit `DATA_DIR`, retire les propriétés YAML, découpe en **parents** (sections `##`, ≤ 1 200 caractères) et **enfants** (~280 caractères, chevauchement de 50), préfixe chaque enfant par `[Dossier \| Document \| Section]`, indexe les enfants dans ChromaDB avec le texte du parent en métadonnée (réindexation complète et idempotente). `--chunking paragraphes` : ancien découpage, pour comparer. |
| `embeddings.py` | Embedding multilingue `paraphrase-multilingual-MiniLM-L12-v2` en ONNX quantifié (onnxruntime + tokenizers, **sans PyTorch**, ≈ 118 Mo), mean pooling et normalisation L2. |
| `recherche_hybride.py` | Étage 1 : sémantique + BM25 → fusion RRF → bonus de titre → enfants remplacés par leur parent (dédoublonnés). Étage 2 (`utiliser_reranker=True`, défaut) : Cross-Encoder sur le Top 15, puis un passage par document. Modes `hybride`, `semantique`, `mots`. |
| `reranker.py` | Cross-Encoder multilingue `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1`, export ONNX quantifié int8 (≈ 118 Mo, **sans PyTorch**), téléchargé une fois et mis en cache. |
| `serveur_mcp.py` | Serveur MCP (stdio) : outils `chercher_documents` et `lister_documents`. |
| `api_http.py` | API HTTP en bibliothèque standard (`GET /sante`, `POST /chercher`), jeton Bearer optionnel comparé en temps constant. |
| `eval_rag.py` | Benchmark automatisé, par catégorie de question ; `comparatif` mesure l'avant / après (chunking × reranker) ; code de sortie 1 sous un seuil de Hit@3 (garde-fou CI). |
| `n8n/workflow_recherche_rag.json` | Workflow n8n importable : webhook → recherche → mise en forme avec sources → réponse. |
| `data_demo/`, `eval_dataset.json` | 8 documents d'une PME **fictive** et 18 questions calibrées. |

## Pourquoi la fusion hybride RRF plutôt qu'une recherche vectorielle seule

**1. Les deux méthodes échouent sur des questions différentes.**

- La recherche **vectorielle** comprend les reformulations (« la boîte participe à ma facture d'internet ? » → *indemnité forfaitaire de télétravail*), mais elle écrase les identifiants : `P1`, `PRO-27`, « 250 licences » ressemblent à n'importe quel autre code ou nombre. Sur notre jeu, elle place la grille tarifaire avant le SLA pour « ticket P1 », et la procédure achats avant la grille pour « 250 licences ».
- La recherche **lexicale BM25** est imbattable sur les codes, références et noms propres, mais aveugle aux synonymes : pour « le service a été coupé, a-t-on droit à un dédommagement ? », aucun mot ne figure dans la section *crédits de service* du SLA.

**2. RRF fusionne des rangs, pas des scores.** Une distance cosinus (0 à 2) et un score BM25 (0 à ∞, dépendant du corpus) ne sont pas comparables ; les normaliser (min-max, z-score) est fragile et change avec chaque requête. *Reciprocal Rank Fusion* (Cormack, Clarke & Büttcher, SIGIR 2009) n'utilise que les positions :

$$\text{score}(d) = \sum_{l \in \{\text{sém.},\, \text{BM25}\}} \frac{w_l}{k + \text{rang}_l(d)}, \qquad k = 60,\; w_l = 0{,}5$$

Un passage classé 3e dans les deux listes (2 × 0,5/63 ≈ 0,0159) passe devant un passage 1er dans une seule (0,5/61 ≈ 0,0082) : la fusion récompense le **consensus**, ce qui est exactement le comportement voulu pour éviter de servir au LLM un passage hors sujet. Aucun paramètre à apprendre, aucune donnée d'entraînement.

**3. Deux réglages de précision, mesurés et non supposés.**
- *Préfixe contextuel* `[Dossier | Document]` sur chaque morceau : un paragraphe qui dit « 30 € par mois » sans répéter « télétravail » reste rattaché à son document, pour BM25 comme pour l'embedding.
- *Bonus de titre pondéré par la rareté* (IDF sur les titres, ×1,5 au maximum) et *un passage par document* : le Top 5 couvre 5 documents distincts au lieu de 5 morceaux du même.

**4. Le modèle d'embedding compte autant que la fusion.** Le modèle par défaut de ChromaDB (`all-MiniLM-L6-v2`) est entraîné sur de l'anglais. Le remplacer par un modèle multilingue fait passer le Hit@1 hybride de 75 % à 100 % sur ce corpus français (tableau ci-dessous).

## Pourquoi deux étages : chunking parent-enfant + reranker Cross-Encoder

**Le dilemme de la taille des morceaux.** Un petit morceau porte un seul fait : son vecteur et ses mots ne sont pas dilués, il est donc bien *retrouvé*. Mais il est trop court pour que le LLM (ou un juge) comprenne de quoi il parle. Une section entière donne ce contexte, mais son vecteur mélange plusieurs sujets. Le **chunking parent-enfant** sépare les deux rôles :

- **Enfants** (~280 caractères, chevauchement de 50, coupés entre deux mots) : seuls indexés, dans ChromaDB et BM25, préfixés par `[Dossier | Document | Section]`.
- **Parents** (sections `##`, redécoupées au-delà de 1 200 caractères) : stockés en métadonnée de chaque enfant et **renvoyés à la place de l'enfant**, une seule fois si plusieurs enfants du même parent remontent. Le champ `enfant` garde la phrase qui a déclenché la correspondance.

**Le Cross-Encoder lit la question et le passage ensemble.** L'étage 1 compare des représentations calculées *séparément* (un vecteur par texte, des mots en commun). Un Cross-Encoder encode la paire (question, section) d'un bloc, avec une attention croisée sur tous les mots : il juge si la section *répond*, pas seulement si elle *ressemble*. Il coûte une inférence par candidat, donc on ne lui soumet que le **Top 15** de l'étage 1, et il renvoie un `score_rerank` par passage. Modèle : `mmarco-mMiniLMv2-L12-H384-v1` (entraîné sur mMARCO, 14 langues dont le français), en ONNX quantifié int8, sans PyTorch.

## Résultats du benchmark

Top 5 dédoublonné par document, 18 questions en 5 catégories : `factuelle`, `code_exact`, `reformulation`, `piege` (vocabulaire partagé entre plusieurs documents) et `indirecte` (6 questions en situation, sans les mots du document : « J'ai oublié mon ordinateur dans le train… », « Le stagiaire de mon équipe peut-il travailler de chez lui ? »). Mesuré le 12/12/2026 sur un PC portable Windows 11, CPU uniquement, après une requête d'échauffement (chargement des modèles hors chronomètre). Latence = recherche complète, de la question au Top 5.

**Avant / après** — `python eval_rag.py comparatif` → `benchmark_reranker.json`

| Configuration | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Hybride RRF seul, découpage par paragraphes (version précédente) | 88,9 % | 94,4 % | 0,921 | 7,1 ms |
| Hybride RRF + reranker, découpage par paragraphes | 88,9 % | 100 % | 0,926 | 387 ms |
| Parent-enfant + hybride RRF | 77,8 % | 100 % | 0,870 | 8,9 ms |
| **Parent-enfant + hybride RRF + reranker (défaut)** | **100 %** | **100 %** | **1,000** | **495 ms** |

Ce que montrent ces chiffres :
- **L'ancienne configuration tenait les 12 questions d'origine (100 %) mais cède sur les questions indirectes** : 66,7 % de Hit@1 dans cette catégorie. « Facture d'un prestataire » remonte la procédure de notes de frais (qui parle de factures) avant la procédure achats (`q15`, 4e) ; « ordinateur oublié dans le train » remonte la politique de télétravail (ordinateur, train) avant la charte de sécurité (`q13`, 3e).
- **Le parent-enfant seul améliore le rappel, pas le classement** : Hit@3 de 94,4 % à 100 %, mais Hit@1 en baisse (77,8 %). Des enfants plus petits trouvent le bon passage, mais davantage d'enfants d'autres documents entrent en concurrence sur quelques mots communs.
- **Le reranker seul corrige les questions indirectes mais en casse d'autres** : sur des paragraphes isolés, il classe mal `q08` (dédommagement après une panne) et `q12` (remise pour 250 licences), avec des écarts de score très faibles (−5,41 contre −5,44 sur `q08`).
- **C'est la combinaison qui supprime tous les échecs** : l'étage 1 sur petits enfants met la bonne section dans le Top 15, et le Cross-Encoder, qui lit cette section entière, la place en tête. Aucune des deux briques ne suffit seule.
- **Le prix est la latence** : ≈ 0,5 s par requête sur CPU au lieu de 8 ms, acceptable pour un assistant documentaire, pas pour une recherche à chaque frappe. `RERANKER=0` (ou `utiliser_reranker=False`) revient à l'étage 1 seul.

**Étage 1 seul, par mode** (index parent-enfant) — `python eval_rag.py tous --sans-reranker` → `benchmark_resultats.json`

| Mode | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Sémantique seule | 66,7 % | 94,4 % | 0,789 | 6,2 ms |
| BM25 seul | 83,3 % | 100 % | 0,917 | 1,0 ms |
| Hybride RRF | 77,8 % | 100 % | 0,870 | 7,8 ms |

**Modèle d'embedding par défaut de ChromaDB, anglais** (version précédente : découpage par paragraphes, 12 questions) — `benchmark_minilm_en.json`

| Mode | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Sémantique seule | 66,7 % | 75,0 % | 0,763 | 133 ms |
| BM25 seul | 91,7 % | 100 % | 0,958 | 0,9 ms |
| Hybride RRF | 75,0 % | 91,7 % | 0,833 | 138 ms |

Avec un embedding inadapté à la langue, la fusion est **dégradée** par la liste sémantique (75 % de Hit@1, moins que BM25 seul) : RRF ne corrige pas un mauvais modèle, elle le combine. D'où l'intérêt de mesurer chaque brique séparément.

**Limites, à lire avant de citer ces chiffres.** 8 documents et 18 questions écrites par l'auteur du corpus : c'est un test de non-régression et de démonstration, pas une preuve de performance générale. Les écarts de score du Cross-Encoder entre premier et deuxième passage sont parfois de quelques centièmes : sur un autre corpus, le 100 % ne se transposerait pas tel quel. Les métriques sont calculées au niveau du **document**, pas de la section : pour « Le stagiaire de mon équipe peut-il travailler de chez lui ? », le bon document arrive en tête, mais avec la section *Rythme autorisé* et non la section 1 qui contient la réponse, que le dédoublonnage par document écarte ensuite. Le reranker ne remplace pas la connaissance du monde : formulée « dans ChatGPT » au lieu de « à un assistant d'IA », la question `q16` ne retrouve plus la section *Outils d'IA générative* dans aucune configuration. Sur un corpus client, on construit un jeu d'au moins 50 à 100 questions issues de vraies demandes (tickets, e-mails internes), rédigées par des personnes qui n'ont pas écrit les documents, et l'on suit les mêmes métriques. Le benchmark mesure le *retrieval* ; la fidélité de la réponse générée (citations, refus quand l'information manque) s'évalue à part.

Reproduire : `python eval_rag.py comparatif` (ou `docker compose run --rm eval comparatif`). Le comparatif réindexe le corpus dans deux collections dédiées, sans toucher à la collection servie par l'API.

## Démarrage rapide (3 commandes)

Prérequis : Docker Desktop (ou Docker Engine + Compose v2).

```bash
git clone <url-du-depot> rag-hybride-mcp
cd rag-hybride-mcp
docker compose up --build
```

L'indexeur traite `data_demo/` puis s'arrête ; l'API démarre ensuite sur `http://localhost:8000`.

```bash
curl -s http://localhost:8000/chercher \
  -H "Content-Type: application/json" \
  -d '{"question": "Délai de première réponse pour un ticket P1 ?", "nombre": 3}'
```

**Évaluer :** `docker compose run --rm eval comparatif` (avant / après) ou `docker compose run --rm eval tous --sans-reranker` (3 modes de l'étage 1)

**Vos propres documents :** copier `.env.example` en `.env`, régler `DATA_DIR=/chemin/vers/vos/documents` et `API_TOKEN`, puis `docker compose up --build`.

**Brancher Claude (MCP)** — `claude_desktop_config.json` ou `.mcp.json` :

```json
{
  "mcpServers": {
    "rag-documentaire": {
      "command": "docker",
      "args": ["compose", "-f", "/chemin/vers/rag-hybride-mcp/docker-compose.yml", "run", "--rm", "-i", "mcp"]
    }
  }
}
```

**Brancher n8n :** importer `n8n/workflow_recherche_rag.json`, définir `RAG_API_URL` et `RAG_API_TOKEN` dans l'environnement de n8n, puis envoyer `{"question": "..."}` au webhook `question-rag`.

**Sans Docker (Python 3.12) :**

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt   # Windows : .venv\Scripts\pip
python indexeur.py && python eval_rag.py comparatif
python recherche_hybride.py "plafond hôtel à Paris" 3                   # 2 étages
python recherche_hybride.py "plafond hôtel à Paris" 3 hybride --sans-reranker
```

## Choix de conception

- **Souveraineté :** embeddings et reranking calculés en local sur CPU, modèles intégrés à l'image Docker à la construction (le conteneur tourne ensuite hors ligne), aucune API externe, télémétrie ChromaDB désactivée, API publiée sur `127.0.0.1` uniquement.
- **Sobriété :** pas de PyTorch, les deux modèles tournent en ONNX quantifié avec onnxruntime (image légère, démarrage rapide, aucune dépendance ajoutée pour le reranker), API HTTP sans framework, trois dépendances métier (ChromaDB, rank-bm25, MCP).
- **Sécurité :** utilisateur non root dans le conteneur, documents montés en lecture seule, jeton Bearer comparé en temps constant, taille des requêtes bornée, contenu des questions absent des journaux.
- **Testabilité :** chaque brique interrogeable seule (`mode=semantique|mots|hybride`, `utiliser_reranker=True|False`, `--chunking paragraphes|parent_enfant`), évaluation par catégorie, code de sortie exploitable en CI.

## Pistes d'évolution

Évaluation au niveau de la section (section attendue dans le jeu de questions) et option pour renvoyer plusieurs sections d'un même document · ingestion PDF / DOCX avec découpage par titres · seuil de `score_rerank` pour refuser de répondre quand aucun passage n'est pertinent · reranker plus fort (`bge-reranker-v2-m3`) si le budget de latence le permet · réindexation incrémentale (hash des fichiers) · filtres par métadonnées (service, date d'effet, confidentialité) · évaluation de la génération (fidélité des citations, taux de refus justifié).

---

## English summary

**Hybrid document RAG + MCP server, evaluated and containerised.** Reliable search over an SME's internal documentation (policies, pricing, SLAs, GDPR procedures) without hallucination-prone guessing.

- **Retrieval, stage 1:** dense search (multilingual MiniLM-L12, ONNX on CPU, no PyTorch) + BM25 lexical search over small **child chunks** (~280 chars, 50-char overlap), merged with **Reciprocal Rank Fusion** (k = 60, equal weights), then an IDF-weighted title boost; children are swapped for their deduplicated **parent section** (stored in metadata). RRF fuses *ranks*, so incomparable scores (cosine distance vs. BM25) never need normalising.
- **Retrieval, stage 2:** the top 15 parent sections are re-scored by a multilingual **Cross-Encoder** (`mmarco-mMiniLMv2-L12-H384-v1`, int8 ONNX, no PyTorch), which reads question and passage jointly; `utiliser_reranker=False` / `RERANKER=0` switches it off.
- **Why hybrid:** dense search handles paraphrases but blurs identifiers (`P1`, `PRO-27`, "250 licences"); BM25 nails identifiers but misses synonyms. On the demo set, hybrid is the only configuration with zero misses.
- **Interfaces:** MCP server (stdio) for Claude, dependency-free HTTP API for n8n / Make (importable workflow included).
- **Evaluation:** automated Hit@1 / Hit@3 / MRR / latency per question category, CI-friendly exit code. Demo results (8 fictional documents, 18 questions incl. 6 indirectly worded): **parent-child + hybrid RRF + reranker: Hit@1 100 %, Hit@3 100 %, MRR 1.000, ~495 ms/query on CPU**, vs. 88.9 % / 94.4 % / 0.921 at 7 ms for the previous hybrid-only pipeline. Neither brick alone removes every miss (parent-child only: 77.8 % Hit@1; reranker on paragraph chunks: 88.9 %) — the combination does. With ChromaDB's default English model, hybrid drops to 75 % Hit@1 — the embedding model matters as much as the fusion. The demo set is small and author-written: treat it as a regression test, not a general claim.
- **Deployment:** `docker compose up --build` indexes the documents, then serves the API on localhost. Embedding and reranker models baked into the image, runs offline, non-root, read-only document mount.

*All company data in `data_demo/` is fictional and for demonstration only.*
