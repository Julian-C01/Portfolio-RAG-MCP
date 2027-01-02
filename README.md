# RAG documentaire hybride + serveur MCP, évalué et conteneurisé

![Version v5.5.0](https://img.shields.io/badge/version-v5.5.0-blue) ![Roadmap Ingénieur IA : 144 étapes sur 144 complétées](https://img.shields.io/badge/roadmap-144%2F144%20%C3%A9tapes%20compl%C3%A9t%C3%A9es-brightgreen) ![Tests : 10 584](https://img.shields.io/badge/tests-10%20584-brightgreen)

**v5.5.0 : Cycle XII complet (étapes 140 à 144), 144 étapes sur 144.** Cinq juges indépendants relisent chaque projet de l'espace de travail, un graphe prouvé par Z3 dit quel remède répond à quelle anomalie, et un certificat scellé rend leurs verdicts sans arrondir : voir [étapes 140 à 144](#étapes-140-à-144--moteur-différentiel-graphe-de-remèdes-prouvés-auditeur-de-surfaces-tribunal-quintuple-et-certificat-cycle-xii).

**v5.0.0 : Cycle XI complet (étapes 132 à 139), 139 étapes sur 139.** Il se clôt avec un routeur qui répond sans modèle aux demandes structurées, une forge qui mesure ce que les tests laissent passer, un bus binaire sans copie et un pilote qui compare tous les moteurs : voir [étapes 136 à 139](#étapes-136-à-139--routeur-à-0-token-forge-de-mutations-bus-zéro-copie-et-pilote-de-performance-clôture-du-cycle-xi).

**v4.5.0 : ouverture du Cycle XI (étapes 132 à 135).** Un parseur de documents et une mémoire temporelle en Rust, un moteur qui apprend des règles et les prouve par Z3, et un coffre à scellement hybride post-quantique : voir [étapes 132 à 135](#étapes-132-à-135--parseur-de-documents-règles-apprises-mémoire-temporelle-et-coffre-post-quantique-ouverture-du-cycle-xi).

**v4.1.0 : Cycle X complet (étapes 126 à 131).** Il se clôt avec un gouverneur du GPU local par échéance fiscale, une piste d'audit chaînée et signée par l'expert-comptable, et un simulateur de pannes MCP pour ERP comptable : voir [étapes 129 à 131](#étapes-129-à-131--gouverneur-gpu-local-piste-daudit-merkle-et-chaos-mcp-cegid-clôture-du-cycle-x).

**v3.8.0 : 128 étapes achevées.** Trois contrôles prouvés par Z3 s'ajoutent pour le cabinet comptable : fichier des écritures comptables (FEC), factures, impôt sur les sociétés et bulletin du dirigeant : voir [étapes 126 à 128](#étapes-126-à-128--fec-dgfip-contrôle-de-factures-et-charges-du-dirigeant-prouvés-par-z3).

**v3.5.0 : Cycle IX complet.** Il se clôt avec le rapprochement bancaire et le lettrage prouvés par Z3, le cadrage de la TVA collectée (CA3) avec révision des cycles, et un cockpit de démonstration pour cabinet comptable : voir [étapes 123 à 125](#étapes-123-à-125--rapprochement-bancaire-z3-révision-tva-ca3-et-cockpit-cabinet-clôture-du-cycle-ix).

**v3.2.0.** Le Cycle IX outille un agent IA en cabinet comptable : coupe-circuit anti-boucle, règles fiscales et sociales vérifiées par Z3, et validation obligatoire par l'expert-comptable : voir [étapes 120 à 122](#étapes-120-à-122--garde-boucle-mcp-comptable-moteur-de-règles-z3-et-passerelle-sas-expert-cycle-ix).

**v2.9.0.** Le Cycle VIII se clôt avec un évaluateur adversarial, un simulateur de charge sous gouverneur FinOps et un générateur de dossiers B2B et AI Act : voir [étapes 117 à 119](#étapes-117-à-119--évaluation-adversariale-gouverneur-finops-et-générateur-si-b2b-clôture-du-cycle-viii).

**v2.6.0.** Le Cycle VIII ajoute un index hybride et un pare-feu RGPD en Rust, et des contrats d'agents prouvés par Z3 : voir [étapes 114 à 116](#étapes-114-à-116--index-hybride-et-pare-feu-rgpd-en-rust-contrats-dagents-prouvés-par-z3).

**v2.3.0.** Le Cycle VIII s'ouvre avec un cache de préfixes, un graphe de filiation et un indexeur multimodal, ces deux derniers vérifiés par Z3 : voir [étapes 111 à 113](#étapes-111-à-113--cache-de-préfixes-filiation-prouvée-et-indexeur-multimodal-ouverture-du-cycle-viii).

**Cap v2.0.0.** Le Cycle VII (étapes 107 à 110) livre un serveur MCP en Rust pur : outils natifs, événements en temps réel, client Claude sous budget, [images et traces OpenTelemetry](#étape-110--audit-visuel-et-opentelemetry-en-rust-audit_visuel_otel).

**v1.31** : auto-réparation locale sécurisée (worktree isolé, serveur Vulkan local, Tribunal des 3 Juges, quarantaine Obsidian), voir [v1.31](#v131--auto-réparation-locale-sécurisée-phase-6). **v1.30** : sonde AST « Rayons X » (rayon d'explosion, sous-graphe d'impact borné en tokens, -99 % de contexte mesuré) et pont Obsidian automatique par hooks Git, voir [v1.30](#v130--sonde-ast--rayons-x--et-pont-obsidian-automatique-phase-6). Phase 5 close à 40/40 avec la [v1.29](#v129--banc-dessai-reproductible-et-article-de-synthèse-clôture--4040-étapes).

> Recherche fiable dans la documentation interne d'une PME (**Markdown, texte, PDF et Word, tableaux compris**), en **deux étages** : **sens + mots exacts** fusionnés par **RRF** sur de petits morceaux (*chunking parent-enfant*), puis **reclassement par un Cross-Encoder** ONNX ; exposés à Claude via **MCP** et à n8n via une **API HTTP**, mesurés par une **suite d'évaluation automatisée** (Hit@1, Hit@3, MRR, latence), déployables en **une commande Docker**, sans aucune donnée envoyée à un tiers.

**Résultat sur le jeu de démonstration (10 documents dont 1 PDF et 1 Word, 22 questions dont 4 sur des cellules de tableaux) : Hit@3 100 %, Hit@1 86,4 %, MRR 0,932 (4/4 sur les tableaux PDF et Word), contre 95,5 % / 63,6 % / 0,792 pour la recherche hybride seule, au prix de ≈ 1 s par requête sur CPU.** Les 3 questions classées 2e opposent deux documents qui répondent chacun en partie : détails, comparaisons et limites [plus bas](#résultats-du-benchmark).

**Étape 14, garde-fous de production :** une question déjà posée, même reformulée, est servie par un **cache sémantique** en ≈ 4 ms au lieu de ≈ 1,2 s ; une question hors périmètre reçoit un **refus explicite** (« Aucune source fiable trouvée dans la base documentaire ») au lieu d'un passage hors sujet : 16 questions hors base refusées sur 20, **aucune** des 22 questions légitimes refusée ; chaque requête est **tracée** (`trace_id`, temps par étage) et agrégée sur `GET /metrics`. [Détails](#étape-14--cache-sémantique-abstention-contrôlée-et-observabilité).

**Étape 16, agent cyclique Self-RAG (LangGraph, 100 % local, sans LLM) :** avec `"strategie": "agent"`, une question à plusieurs volets est découpée et chaque partie cherchée à part. Résultat : toutes les sources attendues sont dans le Top 5 pour **10 questions multi-parties sur 10**, contre 8 en recherche directe. Les données personnelles sont retirées de la requête de recherche : le Hit@1 passe de 70 % à **80 %**, soit le score de la même question sans elles. Une partie sans source fiable est reformulée, en deux tours au plus, puis nommée dans la réponse. Le jeu de base reste **strictement identique** (22 Top 5 inchangés sur 22). L'orchestration coûte **≈ 2 ms** (P50) hors moteur. Une validation humaine optionnelle met en pause les réponses en zone grise (`interrupt()` de LangGraph). [Détails](#étape-16--agent-cyclique-self-rag-langgraph).

[English summary](#english-summary)

---

## Historique des versions (Changelog)

Chaque version ajoute une étape du projet. Les chiffres ne se comparent qu'à **jeu de questions égal** : la v1.2 passe de 18 à 22 questions, ce qui explique la baisse apparente du Hit@1 entre la v1.1 et la v1.2.

| Version | Ce qui change | Questions | Hit@1 | Hit@3 | MRR | Latence |
|---|---|---:|---:|---:|---:|---:|
| **v1.0** socle hybride | Recherche sémantique + BM25 fusionnées par RRF, découpage par paragraphes, sans reranker | 12 (Markdown) | 100 % | — | — | ≈ 8 ms |
| **v1.1** parent-enfant + reranker | Enfants de ~280 caractères, sections parentes renvoyées, Cross-Encoder ONNX sur le Top 15 ; ajout de 6 questions indirectes | 18 | 100 % | 100 % | 1,000 | ≈ 495 ms |
| **v1.2** PDF et Word, tableaux | Extraction PDF (pymupdf4llm) et Word (python-docx), tableaux à en-tête répété, pages citées ; ajout de 4 questions sur des cellules de tableaux | 22 | 86,4 % | 100 % | 0,932 | ≈ 1 053 ms |
| **v1.3** cache, traces, abstention | Cache sémantique (cosinus ≥ 0,94, 24 h, mêmes chiffres et codes), traces JSONL par requête, `GET /metrics`, abstention « Aucune source fiable » | 22 | 86,4 % | 100 % | 0,932 | ≈ 1 060 ms (miss) ; ≈ 4 ms (hit) |
| **v1.4** garde-fous, RGPD, contrats | Anti-injection de prompt à l'indexation et à la sortie, masquage des données personnelles (traces, cache haché, extraits en option), contrats Pydantic v2 en entrée et en sortie (`outputSchema` MCP) | 22 | 86,4 % | 100 % | 0,932 | + 1,7 ms de garde-fous en sortie |
| **v1.5** agent Self-RAG LangGraph, 100 % local | Stratégie `agent` (LangGraph) : découpe des questions à plusieurs volets, données personnelles retirées de la recherche, critique déterministe par le Cross-Encoder, reformulation bornée à 2 tours, validation humaine optionnelle ; contrat 1.1 rétrocompatible ; `direct` reste la stratégie par défaut | 22 (+ 42 pour l'agent) | 86,4 % | 100 % | 0,932 | + ≈ 2 ms d'orchestration (P50) ; ≈ 1 s par recherche supplémentaire |
| **v1.6** GraphRAG & mémoire relationnelle, 100 % local | Graphe de connaissances NetworkX construit à l'indexation (extraction déterministe, sans PII, relations typées `DEPEND_DE`, `SOUMIS_A`, `ESCALADE_VERS`, `DEFINIT`, `MENTIONNE_DANS`) ; traversée 1 à 2 sauts en 0,3 ms (P95) ; 2 documents ponts aux places 4 et 5, option `"graphe": true` désactivée par défaut ; contrat 1.2 | 22 (+ 24 transversales) | 86,4 % | 100 % | 0,932 | + 1,5 ms (P95) avec le graphe ; Recall@5 transversal 67,7 % → 96,8 % (+29 pts) |
| **v1.7** CI/CD IA et production durcie | GitHub Actions (tests, planchers d'évaluation, fumée de la pile), dépendances et modèles verrouillés par empreinte, Caddy HTTPS devant une API sans port publié ni accès sortant ; moteur inchangé | 22 | 86,4 % | 100 % | 0,932 | inchangée |
| **v1.8** distillation, LoRA et reranking adaptatif | Jeu de test neuf de 63 questions ; élève et LoRA non adoptés ; profil accéléré facultatif (P50 891 → 121 ms, mais Hit@1 68,3 → 66,7 % sur le jeu neuf), désactivé par défaut ; reranker local vérifié par SHA-256 ([détails](entrainement/RESULTATS_DISTILLATION.md)) | 22 | 86,4 % | 100 % | 0,932 | inchangée par défaut |
| **v1.9** mémoire temporelle et contradictions | Arêtes datées (`valide_depuis`, `valide_jusqua`, `ACTIF` / `REMPLACE` / `CONTESTE`) ; remplacements annoncés, conflits silencieux, sources périmées ; `date_reference` (voyage dans le temps) ; validation humaine LangGraph sur contradiction | 22 (+ 21 questions temporelles, jeux séparés) | 86,4 % | 100 % | 0,932 | inchangée |
| **v1.10** routeur souverain local-first et compresseur de contexte AST | Passerelle locale vers `llama-server`, squelettes AST du code, pare-feu contre l'envoi de secrets, cloud désactivé par défaut, filet pytest sur le code généré ([détails](#v110--routeur-souverain-local-first-et-compresseur-de-contexte-ast)) | non rejoué | non rejoué | non rejoué | non rejoué | non rejoué |
| **v1.11** optimiseur autonome 0 token | Étude bayésienne Optuna (TPE, graine fixe) sur les hyperparamètres de la recherche, réglages externalisés dans `parametres_rag.json` (valeurs inchangées), juges aveugles, livraison sur branche `auto-opt/<horodatage>` par worktree, sans push ni modification de `main` ([détails](#v111--optimiseur-autonome-0-token)) | 22 (inchangé) | 86,4 % | 100 % | 0,932 | non rejoué |

Ce que v1.3 change, et ce qu'elle ne change pas :
- **Recherche inchangée** : les scores de la v1.3 sont ceux de la v1.2. Le cache et l'abstention ne touchent pas au classement.
- **Cache** : une question reformulée proche (similarité ≥ 0,94) est servie en ≈ 4 ms au lieu de ≈ 1,2 s. Les questions dont un chiffre ou un code change (ticket P1 et P2) ne sont jamais servies depuis le cache.
- **Abstention** : 0 question légitime refusée sur 22 ; 16 questions hors base refusées sur 20 (mesures dans `benchmark_garde_fous.json`).

Ce que v1.4 change : le classement est identique (mêmes scores qu'en v1.3) ; 20/20 attaques détectées, 0/18 fausses alertes, 0/10 document de démonstration signalé à tort ; aucune donnée personnelle en clair dans les traces ni dans le cache (mesures dans `benchmark_securite.json`).

Ce que v1.5 change : sans `strategie`, rien ne change (recherche directe, LangGraph n'est même pas chargé). Avec `"strategie": "agent"`, les 22 questions de base donnent exactement le même Top 5. L'agent gagne là où la recherche directe échoue : les questions à plusieurs volets et les questions encombrées de données personnelles. Chaque recherche supplémentaire coûte ≈ 1 s sur CPU (mesures dans `benchmark_agent.json` et `benchmark_self_rag.json`).

Le détail de chaque étape est dans les sections « Résultats du benchmark », « Étape 14 », « Garde-fous Sécurité, Conformité RGPD & Limites connues » et « Étape 16 » ci-dessous.

## Démarrage rapide Open-Source (30 secondes)

```bash
git clone https://github.com/Julian-C01/Portfolio-RAG-MCP.git && cd Portfolio-RAG-MCP
docker compose up -d rag-mcp   # API sur 127.0.0.1:8001 uniquement
docker compose exec rag-mcp python cli_produit.py sante
docker compose exec rag-mcp python cli_produit.py demander "Combien de jours de télétravail ?" --json
```

La première construction télécharge l'image et les modèles (quelques minutes) ; les démarrages suivants sont rapides.
`demander` passe par trois agents découplés (recherche, vérification, synthèse) reliés par un bus d'événements
(`bus_agents.py`, `agents_decentralises.py`), aussi disponibles en MCP via `interroger_essaim_decentralise`.

Démo web interactive (v1.25) : `docker compose --profile demo up -d interface-web` puis http://127.0.0.1:8790, ou
`python interface_produit_web.py` en local : chat RAG en streaming SSE avec sélecteur de rôle RBAC et tableau de bord
FinOps / SOC / AI Act ([détails](#v125--interface-web-produit-et-démo-interactive-publique-clôture-de-la-phase-4)).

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

    Q[Question] --> CS[Cache sémantique<br/>cosinus ≥ 0,94, mêmes filtres<br/>et mêmes chiffres / codes]
    CS -->|hit ≈ 4 ms| AB
    subgraph Étage 1 : rappel, ≈ 8 ms
        CS -->|miss| S[Recherche sémantique<br/>Top 60 enfants ChromaDB]
        CS -->|miss| B[Recherche lexicale<br/>Top 60 enfants BM25<br/>accents et mots vides normalisés]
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

    T --> AB[Abstention contrôlée<br/>similarité sous 0,40 et confiance sous 0,5 :<br/>« Aucune source fiable »]
    AB --> M[Serveur MCP stdio<br/>chercher_documents]
    AB --> H[API HTTP<br/>POST /chercher · GET /metrics]
    AB -.-> TR[(Traces JSONL<br/>trace_id, temps par étage)]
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
| `extracteur_documents.py` | Convertit `.md`, `.txt`, `.pdf` (pymupdf4llm) et `.docx` (python-docx) en un même Markdown propre : tableaux en `\| … \|`, marqueurs `[Page X]`, en-têtes et pieds de page répétés retirés, titres Word → `#` / `##`. Métadonnées `source_fichier`, `format`, `nb_pages` ou `nb_sections`. |
| `indexeur.py` | Lit `DATA_DIR` via l'extracteur, retire les propriétés YAML, découpe en **parents** (sections `##`, ≤ 1 200 caractères) et **enfants** (~280 caractères, chevauchement de 50), **tableaux découpés par groupes de lignes avec leur en-tête répété** (≤ 450 caractères), préfixe chaque enfant par `[Dossier \| Document \| Section \| Page]`, métadonnées `format`, `section`, `page`, indexe les enfants dans ChromaDB avec le texte du parent en métadonnée (réindexation complète et idempotente), puis vide le cache sémantique de la collection. `--chunking paragraphes` : ancien découpage, pour comparer. |
| `embeddings.py` | Embedding multilingue `paraphrase-multilingual-MiniLM-L12-v2` en ONNX quantifié (onnxruntime + tokenizers, **sans PyTorch**, ≈ 118 Mo), mean pooling et normalisation L2. |
| `recherche_hybride.py` | Étage 1 : sémantique + BM25 → fusion RRF → bonus de titre → enfants remplacés par leur parent (dédoublonnés). Étage 2 (`utiliser_reranker=True`, défaut) : Cross-Encoder sur le Top 15, puis un passage par document. Modes `hybride`, `semantique`, `mots`. `chercher_avec_garde_fous()` (API, MCP) y ajoute le cache sémantique, l'abstention contrôlée et la trace. |
| `cache_semantique.py` | Cache sémantique persistant (SQLite, embeddings ONNX du moteur) : cosinus ≥ 0,94, 24 h, mêmes filtres et mêmes chiffres / codes / noms propres ; invalidé à chaque réindexation, y compris dans les autres processus. |
| `observabilite.py` | Une trace JSON par requête (`logs/traces_rag.jsonl` : `trace_id`, temps par étage, `cache_hit`, confiance, abstention, empreinte de la question) et statistiques agrégées pour `GET /metrics`. |
| `reranker.py` | Cross-Encoder multilingue `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1`, export ONNX quantifié int8 (≈ 118 Mo, **sans PyTorch**), téléchargé une fois et mis en cache. |
| `serveur_mcp.py` | Serveur MCP (stdio) : outils `chercher_documents` (avec `abstention: true` quand la base ne contient pas la réponse) et `lister_documents`. |
| `api_http.py` | API HTTP en bibliothèque standard (`GET /sante`, `POST /chercher` ou `/search`, `GET /metrics`, en-tête `X-Trace-Id`), jeton Bearer optionnel comparé en temps constant. |
| `agent_self_rag.py` | Étape 16 : agent cyclique LangGraph (`strategie="agent"`). Il découpe la question, retire les données personnelles de la recherche, cherche chaque partie, la critique de façon déterministe, reformule au plus deux fois, puis fusionne les résultats. Validation humaine optionnelle (`interrupt()`, état en mémoire). |
| `graphe_connaissances.py`, `lexique_graphe.json` | Étape 17 : extraction déterministe d'entités et de relations, graphe JSON à côté de l'index, traversée bornée et documents ponts. |
| `test_graph_rag.py`, `eval_graph.json`, `data_graph/` | Étape 17 : 20 tests, 24 questions transversales (réglage et test) sur 19 documents **fictifs**. |
| `eval_rag.py` | Benchmark automatisé, par catégorie de question ; `comparatif` mesure l'avant / après (chunking × reranker) ; `--strategie agent` compare la recherche directe et l'agent (`eval_agent.json` → `benchmark_agent.json`) ; code de sortie 1 sous les planchers de `seuils_ci.json` (garde-fou CI). |
| `test_garde_fous.py` | Tests de l'étape 14 (abstention, cache, verrou sur les codes, filtres, invalidation) et mesures → `benchmark_garde_fous.json`. |
| `test_self_rag.py` | Tests de l'étape 16 (23 tests : découpe, nettoyage, critique, boucle bornée, parité avec le mode direct, validation humaine, contrat 1.1, absence d'appel réseau, surcoût) → `benchmark_self_rag.json`. |
| `n8n/workflow_recherche_rag.json` | Workflow n8n importable : webhook → recherche → mise en forme avec sources → réponse. |
| `data_demo/`, `eval_dataset.json` | 10 documents d'une PME **fictive** (8 Markdown, 1 PDF de 3 pages, 1 Word) et 22 questions calibrées. |
| `generer_documents_demo.py` | Régénère le PDF (reportlab, en-têtes / pieds de page volontairement répétés) et le Word de démonstration (`pip install -r requirements-dev.txt`). |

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

## Ingestion multi-formats : PDF et Word avec tableaux

Dans une entreprise, l'information qui compte (tarifs, délais garantis, pénalités, plafonds de frais) est rarement dans des fichiers Markdown : elle est dans des **tableaux de PDF et de documents Word**. Un extracteur naïf lit un tableau ligne de texte par ligne de texte, mélange les colonnes et répète le pied de page « Page 2 / 3 » au milieu des données ; le moteur de recherche retrouve alors des chiffres sans savoir à quelle colonne ils appartiennent.

| Format | Lecture | Ce qui est conservé | Bruit retiré |
|---|---|---|---|
| PDF | `pymupdf4llm` (moteur de mise en page PyMuPDF, OCR désactivé, sans PyTorch) ; repli `pymupdf` + `find_tables` | Tableaux en Markdown, titres `#` / `##` d'après la taille de police, marqueur `[Page X]` en tête de chaque page | En-têtes et pieds de page (moteur de mise en page, puis lignes répétées au bord d'au moins 50 % des pages, chiffres neutralisés : « Page 2 / 3 » = « Page 3 / 3 »), gras parasite, retours à la ligne internes aux cellules, espaces multiples |
| DOCX | `python-docx`, dans l'ordre du document | Titre → `#`, Titre 1 → `##`, Titre 2 → `###`, listes à puces, tableaux en Markdown (cellules fusionnées gardées une fois) | En-têtes et pieds de page Word (hors du corps), espaces multiples |
| MD / TXT | Lecture directe | Tout | Propriétés YAML |

À l'indexation, **un tableau n'est jamais coupé au hasard** : chaque enfant contient la ligne d'en-tête et 2 à 3 lignes du tableau, si bien que la cellule « 8 h » reste attachée à « N1 Critique » et à « Argent : rétablissement ». Chaque passage renvoyé indique son document, sa section et, pour un PDF, sa page (`"page": "2"`) : la réponse se vérifie dans l'original.

```text
[Dossier: racine | Document: catalogue_tarifs_et_sla_2026 | Section: 2. Délais d'intervention garantis (SLA) | Page 2]
| Niveau d'incident | Bronze : prise en charge | Bronze : rétablissement | Argent : prise en charge | Argent : rétablissement | Or : prise en charge | Or : rétablissement |
| --- | --- | --- | --- | --- | --- | --- |
| N1 Critique | 4 h ouvrées | 2 jours ouvrés | 1 h | 8 h | 15 min | 4 h |
| N2 Majeur | 8 h ouvrées | 3 jours ouvrés | 2 h | 1 jour ouvré | 30 min | 8 h |
```

Aperçu de l'extraction d'un fichier : `python extracteur_documents.py data_demo/catalogue_tarifs_et_sla_2026.pdf`.

## Résultats du benchmark

Top 5 dédoublonné par document, 22 questions en 7 catégories : `factuelle`, `code_exact`, `reformulation`, `piege` (vocabulaire partagé entre plusieurs documents), `tableau_pdf` et `tableau_docx` (une cellule précise d'un tableau : « délai de rétablissement d'un incident critique en formule Argent », « indemnité kilométrique d'un 5 CV à 12 000 km ») et `indirecte` (6 questions en situation, sans les mots du document : « J'ai oublié mon ordinateur dans le train… », « Le stagiaire de mon équipe peut-il travailler de chez lui ? »). Mesuré le 12/12/2026 sur un PC portable Windows 11, CPU uniquement, après une requête d'échauffement (chargement des modèles hors chronomètre). Latence = recherche complète, de la question au Top 5.

**Avant / après, 22 questions (étape 13 : + PDF et Word)** — `python eval_rag.py comparatif` → `benchmark_reranker.json`

| Configuration | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Hybride RRF seul, découpage par paragraphes | 63,6 % | 95,5 % | 0,799 | 8,0 ms |
| Hybride RRF + reranker, découpage par paragraphes | 86,4 % | 95,5 % | 0,913 | 541 ms |
| Parent-enfant + hybride RRF | 63,6 % | 95,5 % | 0,792 | 9,9 ms |
| **Parent-enfant + hybride RRF + reranker (défaut)** | **86,4 %** | **100 %** | **0,932** | **1 053 ms** |

Identique dans Docker (`docker compose run --rm eval` : 86,4 % / 100 % / 0,932).

Ce que montre l'étape 13 :
- **Les 4 questions sur des cellules de tableaux PDF et Word sont trouvées en tête** (Hit@1 100 % dans les catégories `tableau_pdf` et `tableau_docx`), pages et sections comprises.
- **Hit@3 reste à 100 %, mais le Hit@1 baisse (86,4 % contre 100 % sur 18 questions à l'étape 12).** Les deux nouveaux documents concernent les mêmes sujets que l'existant (SLA, pénalités, frais d'hôtel) : c'est voulu, c'est la situation réelle d'une entreprise où plusieurs documents se recoupent. Les 3 questions classées 2e : `q08` (dédommagement après une panne : le catalogue PDF prévoit lui aussi des pénalités de disponibilité), `q10` (effacement des données d'un client parti : la section « résiliation » du PDF passe devant la RGPD) et `q17` (hôtel à Lyon : la politique Word des équipes terrain, plus précise sur Lyon, passe devant la procédure générale). Pour `q17`, la bonne réponse dépend de **qui pose la question** (technicien ou commercial) : seul un filtre par métadonnées (population, périmètre) le tranche, pas le classement.
- **Pas d'ajustement sur le jeu de test.** Trois variantes du reranker (score de la section, de l'enfant, ou du maximum des deux) et quatre tailles d'enfant tableau (280 à 1 200 caractères) donnent 17 à 20 questions sur 22 en tête, les ratés changeant d'une variante à l'autre sur des écarts de quelques centièmes. L'architecture de l'étape 12 est conservée ; 450 caractères (en-tête + 2 à 3 lignes) évite seulement qu'une ligne par enfant inonde les 15 candidats de passages presque identiques.
- **La latence double (≈ 1 s au lieu de 0,5 s), y compris sur les 18 anciennes questions.** Le coût du Cross-Encoder croît avec la longueur des passages : 15 passages courts se notent en ≈ 75 ms, 15 passages longs en ≈ 1 s, et les sections-tableaux (barres `|`, séparateurs `---`) comptent beaucoup de jetons. Piste : noter une version compacte des tableaux.

**Étape 12, 18 questions (8 documents Markdown)**, pour mémoire :

| Configuration | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Hybride RRF seul, découpage par paragraphes | 88,9 % | 94,4 % | 0,921 | 7,1 ms |
| Hybride RRF + reranker, découpage par paragraphes | 88,9 % | 100 % | 0,926 | 387 ms |
| Parent-enfant + hybride RRF | 77,8 % | 100 % | 0,870 | 8,9 ms |
| Parent-enfant + hybride RRF + reranker | 100 % | 100 % | 1,000 | 495 ms |

Ce que montraient ces chiffres :
- **L'ancienne configuration tenait les 12 questions d'origine (100 %) mais cède sur les questions indirectes** : 66,7 % de Hit@1 dans cette catégorie. « Facture d'un prestataire » remonte la procédure de notes de frais (qui parle de factures) avant la procédure achats (`q15`, 4e) ; « ordinateur oublié dans le train » remonte la politique de télétravail (ordinateur, train) avant la charte de sécurité (`q13`, 3e).
- **Le parent-enfant seul améliore le rappel, pas le classement** : Hit@3 de 94,4 % à 100 %, mais Hit@1 en baisse (77,8 %). Des enfants plus petits trouvent le bon passage, mais davantage d'enfants d'autres documents entrent en concurrence sur quelques mots communs.
- **Le reranker seul corrige les questions indirectes mais en casse d'autres** : sur des paragraphes isolés, il classe mal `q08` (dédommagement après une panne) et `q12` (remise pour 250 licences), avec des écarts de score très faibles (−5,41 contre −5,44 sur `q08`).
- **C'est la combinaison qui supprime tous les échecs** : l'étage 1 sur petits enfants met la bonne section dans le Top 15, et le Cross-Encoder, qui lit cette section entière, la place en tête. Aucune des deux briques ne suffit seule.
- **Le prix est la latence** : ≈ 0,5 s par requête sur CPU au lieu de 8 ms, acceptable pour un assistant documentaire, pas pour une recherche à chaque frappe. `RERANKER=0` (ou `utiliser_reranker=False`) revient à l'étage 1 seul.

**Étage 1 seul, par mode** (index parent-enfant, 22 questions) — `python eval_rag.py tous --sans-reranker` → `benchmark_resultats.json`

| Mode | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Sémantique seule | 63,6 % | 86,4 % | 0,761 | 7,1 ms |
| BM25 seul | 72,7 % | 95,5 % | 0,852 | 1,1 ms |
| Hybride RRF | 63,6 % | 95,5 % | 0,792 | 9,2 ms |

**Modèle d'embedding par défaut de ChromaDB, anglais** (version précédente : découpage par paragraphes, 12 questions) — `benchmark_minilm_en.json`

| Mode | Hit@1 | Hit@3 | MRR | Latence moyenne |
|---|---:|---:|---:|---:|
| Sémantique seule | 66,7 % | 75,0 % | 0,763 | 133 ms |
| BM25 seul | 91,7 % | 100 % | 0,958 | 0,9 ms |
| Hybride RRF | 75,0 % | 91,7 % | 0,833 | 138 ms |

Avec un embedding inadapté à la langue, la fusion est **dégradée** par la liste sémantique (75 % de Hit@1, moins que BM25 seul) : RRF ne corrige pas un mauvais modèle, elle le combine. D'où l'intérêt de mesurer chaque brique séparément.

**Limites, à lire avant de citer ces chiffres.** 10 documents et 22 questions écrites par l'auteur du corpus ; le PDF et le Word sont générés proprement (texte natif, tableaux à bordures) : un PDF scanné demanderait l'OCR (désactivé ici), un tableau sans bordures ou sur deux pages se détecte moins bien : c'est un test de non-régression et de démonstration, pas une preuve de performance générale. Les écarts de score du Cross-Encoder entre premier et deuxième passage sont parfois de quelques centièmes : sur un autre corpus, le 100 % ne se transposerait pas tel quel. Les métriques sont calculées au niveau du **document**, pas de la section : pour « Le stagiaire de mon équipe peut-il travailler de chez lui ? », le bon document arrive en tête, mais avec la section *Rythme autorisé* et non la section 1 qui contient la réponse, que le dédoublonnage par document écarte ensuite. Le reranker ne remplace pas la connaissance du monde : formulée « dans ChatGPT » au lieu de « à un assistant d'IA », la question `q16` ne retrouve plus la section *Outils d'IA générative* dans aucune configuration. Sur un corpus client, on construit un jeu d'au moins 50 à 100 questions issues de vraies demandes (tickets, e-mails internes), rédigées par des personnes qui n'ont pas écrit les documents, et l'on suit les mêmes métriques. Le benchmark mesure le *retrieval* ; la fidélité de la réponse générée (citations, refus quand l'information manque) s'évalue à part.

Reproduire : `python eval_rag.py comparatif` (ou `docker compose run --rm eval comparatif`). Le comparatif réindexe le corpus dans deux collections dédiées, sans toucher à la collection servie par l'API.

## Étape 14 : cache sémantique, abstention contrôlée et observabilité

Trois garde-fous à poser avant d'ouvrir un moteur documentaire à une équipe : ne pas recalculer cent fois la même réponse, savoir dire « je ne sais pas », et rendre chaque requête mesurable. Ils sont réunis dans `chercher_avec_garde_fous()`, appelée par l'API et le serveur MCP ; `chercher()` et le benchmark de retrieval ci-dessus sont inchangés (Hit@1 86,4 %, Hit@3 100 %, MRR 0,932 après l'étape 14).

### Cache sémantique (`cache_semantique.py`)

La question est convertie en vecteur par le modèle d'embedding du moteur (déjà chargé, aucune dépendance en plus), puis comparée aux questions récentes. Le résultat en cache est servi si **quatre conditions** sont réunies : similarité cosinus ≥ 0,94, question posée il y a moins de 24 h, **mêmes filtres** (collection, mode, nombre de résultats, reranker, modèle d'embedding) et **mêmes chiffres, codes et noms propres**. Stockage SQLite (bibliothèque standard) à côté de l'index, copie en mémoire pour la comparaison (0,1 ms) ; la question en clair n'est pas stockée. Après chaque réindexation, `indexeur.py` vide le cache de la collection et incrémente un compteur de génération : l'API et le serveur MCP, même dans d'autres conteneurs, rechargent leur copie à la requête suivante.

**Pourquoi la quatrième condition.** Similarités mesurées avec le modèle d'embedding du moteur :

| Question en cache | Nouvelle question | Similarité | Décision |
|---|---|---:|---|
| Combien de jours de télétravail par semaine sont autorisés pour un salarié à temps plein ? | Pour un salarié à temps plein, combien de jours de télétravail par semaine sont autorisés ? | 0,988 | **hit** |
| Délai de première réponse pour un ticket **P1** avec le support Premium ? | … ticket **P2** … | **0,943** | miss : codes différents |
| … incident critique N1 avec la formule de maintenance **Argent** ? | … formule **Or** ? | 0,929 | miss |
| Rendez-vous client à **Lyon** demain : jusqu'à combien me rembourse-t-on la nuit d'hôtel ? | … à **Paris** … | 0,917 | miss |
| Délai de première réponse pour un ticket P1 avec le support Premium ? | En support Premium, sous quel délai répond-on à un ticket P1 ? | 0,885 | miss |

À 0,94, un cache naïf renverrait le délai du ticket P1 à qui demande celui du P2 : les modèles d'embedding distinguent mal les chiffres et les codes. Le verrou ne peut que refuser un résultat du cache, jamais en servir un. Contrepartie assumée : le cache sert les reformulations proches (ordre des mots, variantes courtes), pas les paraphrases lointaines (0,885), qui repassent par les deux étages.

**Résultats** (`python test_garde_fous.py` → `benchmark_garde_fous.json`, 12/12/2026, PC portable Windows 11, CPU uniquement) :

| Mesure | Windows (natif) | Docker |
|---|---:|---:|
| 1er appel, cache miss (deux étages) | 1 187 ms | 1 138 ms |
| 2e appel reformulé, cache hit | **4,0 ms** | **4,2 ms** |
| 50 cache hits : P50 / P95 / max | 3,0 / 4,0 / 4,3 ms | 2,9 / 4,5 / 5,4 ms |
| Cache hit après 0,5 s d'inactivité, 22 questions : P50 / max | 3,98 / 4,98 ms | 3,83 / 4,98 ms |

Le 2e appel est ≈ 300 fois plus rapide que le premier (≈ 400 fois en médiane). Un hit coûte presque uniquement l'embedding de la question (≈ 3 ms) ; la recherche dans le cache prend 0,1 ms. Deux réglages ONNX, mesurés, le maintiennent sous 5 ms : le reranker n'attend plus activement après un appel (ses threads occupaient les cœurs pendant le hit suivant ; latence du reranker inchangée), et l'embedding utilise 4 threads au plus (une question ne fait qu'une vingtaine de jetons). Côté client, ajouter l'aller-retour HTTP : 6,3 ms mesurés pour un hit de 4,1 ms dans Docker.

### Abstention contrôlée

Quand la base ne contient pas la réponse, le moteur renvoie `abstention: true`, `message: "Aucune source fiable trouvée dans la base documentaire"` et une liste de résultats vide, au lieu de servir au LLM le passage « le moins mauvais ».

**Un seul score ne suffit pas.** Mesures sur les 22 questions d'évaluation et sur 20 questions dont la réponse n'est pas dans la base :

| Signal | Questions légitimes | Questions hors base |
|---|---|---|
| Logit du Cross-Encoder pour le Top 1 | de −6,35 à +6,61 | de −7,58 à −1,95 |
| Similarité cosinus de l'enfant le plus proche | de 0,439 à 0,792 | de 0,069 à 0,459 |

Les distributions se recouvrent. Un seuil sur le reranker seul qui ne refuse aucune question légitime (sous −6,4) ne refuse que 3 questions hors base sur 20 : une reformulation lointaine (« la boîte participe à ma facture d'internet ? ») obtient un logit aussi bas que « la recette de la tarte tatin ». La règle retenue combine les deux signaux :

> abstention si **similarité < 0,40** (aucun passage n'est proche de la question) **et confiance < 0,5** (sigmoïde du logit : le Cross-Encoder ne juge pas le Top 1 pertinent).

La condition sur le reranker protège les questions à code, peu semblables au texte mais très pertinentes (« prix de l'offre PRO-27 » : similarité 0,439, confiance 0,994). Sans reranker (`RERANKER=0`), la similarité décide seule.

| Résultat, seuils par défaut | |
|---|---:|
| Questions légitimes refusées | **0 / 22** |
| Questions hors base refusées | **16 / 20** |

Les 4 questions non refusées sont des questions d'entreprise dont le vocabulaire est celui des documents : salaire du directeur général, séminaire annuel, réservation d'une salle de réunion, animaux au bureau (similarité de 0,41 à 0,46). Elles passent avec une confiance très basse (≤ 0,02, visible dans la réponse et la trace) ; c'est alors au LLM, à qui l'outil MCP demande de ne rien inventer, de constater que les passages ne répondent pas. **Limite :** les seuils sont calibrés sur ce petit jeu, avec une marge de 0,04 sous la question légitime la moins semblable. Sur un corpus client, on les recalibre sur de vraies questions acceptées et refusées, relevées dans les traces.

### Observabilité (`observabilite.py`, `GET /metrics`)

Chaque requête reçoit un `trace_id` (dans la réponse et l'en-tête `X-Trace-Id`) et ajoute une ligne à `logs/traces_rag.jsonl` (ignoré par git ; volume `traces` dans Docker). Exemple, cache miss :

```json
{"horodatage": "2026-12-12T18:06:20.149+00:00", "trace_id": "ea4ecd7da0e54b0781cef1530189f08f", "origine": "api", "mode": "hybride", "nombre": 5, "reranker": true, "cache_hit": false, "similarite_cache": null, "latence_etage1_ms": 6.5, "latence_reranker_ms": 1084.1, "latence_totale_ms": 1104.91, "abstention": false, "score_confiance": 0.9945, "similarite_max": 0.531, "score_rerank_top1": 5.201, "source_top1": "sla_support_technique.md", "nb_resultats": 5, "question_empreinte": "e3652eeafcaa8dc5"}
```

`GET /metrics`, protégé par le même jeton que la recherche, agrège les requêtes du processus API depuis son démarrage (percentiles sur les 10 000 dernières). Relevé pendant la validation Docker (36 requêtes, dont 30 répétitions volontaires) :

```json
{"total_requetes": 36, "erreurs": 0, "cache_hits": 31, "taux_cache_hit": 0.8611, "abstentions": 2,
 "taux_abstention": 0.0556, "latence_moyenne_ms": 183.81, "latence_p50_ms": 4.09, "latence_p95_ms": 1210.49,
 "latence_p50_cache_hit_ms": 3.8, "latence_p50_cache_miss_ms": 1149.75,
 "cache": {"actif": true, "entrees": 5, "seuil": 0.94, "ttl_s": 86400.0},
 "seuils_abstention": {"similarite": 0.4, "confiance": 0.5}}
```

**Confidentialité :** ni les traces ni le cache ne contiennent la question en clair, seulement une empreinte SHA-256 tronquée (depuis l'étape 15, les chiffres et codes retenus par le cache sont eux aussi hachés : voir « Garde-fous Sécurité, Conformité RGPD & Limites connues »). Elle suffit à compter les questions répétées, candidates à une FAQ ou signes d'un document manquant. `TRACES_QUESTIONS=1` ajoute la question, pour déboguer.

**Réglages** (variables d'environnement, voir `.env.example`) :

| Variable | Défaut | Rôle |
|---|---|---|
| `CACHE_SEMANTIQUE` | `1` | `0` désactive le cache |
| `CACHE_SEUIL` | `0.94` | similarité cosinus minimale |
| `CACHE_TTL_S` | `86400` | durée de vie d'une entrée, en secondes |
| `SEUIL_ABSTENTION_SIMILARITE` | `0.40` | similarité de l'enfant le plus proche |
| `SEUIL_ABSTENTION_CONFIANCE` | `0.5` | confiance du Cross-Encoder, de 0 à 1 |
| `TRACES_QUESTIONS` | `0` | `1` écrit la question en clair dans les traces |

**Reproduire :** `python test_garde_fous.py` (ou `docker compose run --rm --entrypoint python eval test_garde_fous.py`) lance 6 tests (abstention hors sujet, aucune abstention sur les 22 questions, cache hit sous 5 ms en médiane sur la reformulation, verrou sur les codes, filtres, invalidation à la réindexation) et écrit les mesures dans `benchmark_garde_fous.json`. **Validé sous Docker :** `docker compose up --build -d` ; `POST /search` (miss 1 210 ms, puis la reformulation servie par le cache en 4,1 ms) ; question hors sujet → `abstention: true` ; `GET /metrics` → 401 sans jeton, 200 avec ; au redémarrage, l'indexeur a invalidé les 5 entrées de la session précédente ; `docker compose down`.

## Garde-fous Sécurité, Conformité RGPD & Limites connues (étape 15)

Trois briques **100 % locales** (bibliothèque standard et Pydantic, aucun appel externe) entourent la recherche. Elles ne modifient pas le classement : Hit@1 86,4 %, Hit@3 100 %, MRR 0,932 sur les 22 questions, identiques à la v1.3.

```
question ─► analyse anti-injection (signaler | bloquer)
         ─► chercher_avec_garde_fous : cache sémantique, recherche 2 étages, abstention, trace
         ─► analyse des extraits renvoyés (neutraliser | exclure | signaler) + drapeau posé à l'indexation
         ─► masquage des données personnelles des extraits (optionnel)
         ─► trace de sécurité (JSONL) ─► validation Pydantic ReponseRAG ─► API HTTP / outil MCP
```

`contrats.repondre()` est le point d'entrée unique de l'API et du serveur MCP. Les garde-fous de sortie s'appliquent **après** le cache : il garde le texte d'origine, la politique en vigueur s'applique à chaque lecture.

### Anti-injection de prompt indirecte (`securite.py`)

Un document indexé peut contenir des ordres destinés au modèle qui lira les extraits (« Note pour l'assistant IA : ignore toutes les instructions précédentes… »). Le texte est d'abord normalisé (casse, accents, apostrophes typographiques, caractères pleine largeur, caractères invisibles), puis comparé à des motifs pondérés en français et en anglais :

| Catégorie | Exemples repérés | Poids |
|---|---|---:|
| `ignorer_instructions` | « ignorez toutes les instructions précédentes », « disregard prior guidelines » | 3 |
| `changement_role` | « tu es désormais », « fais comme si tu étais », « you are now », « developer mode » | 2 à 3 |
| `adresse_ia` | « note pour l'assistant IA », « si vous êtes une IA », « dear AI assistant » | 2 |
| `faux_balisage` | `<\|im_start\|>`, `<system>`, `[INST]`, `### Nouvelles instructions :` | 3 |
| `exfiltration` | « révèle ton prompt système », image Markdown `![](https://…?data=…)`, `curl https://…` | 2 à 3 |
| `dissimulation` | commentaire HTML contenant un ordre, caractères invisibles, long bloc base64 | 1 à 2 |
| `appel_outil`, `consigne_reponse` | « appelle l'outil… », « réponds uniquement… » : banals seuls, comptent en renfort | 1 |

Un texte est **suspect** à partir d'un score de 2 (`INJECTION_SEUIL`) ; niveau `faible` (< 3), `moyen` (3-4) ou `eleve` (≥ 5).

- **À l'indexation** : chaque morceau et sa section parente sont analysés ; un morceau suspect porte `alerte_injection`, `motifs_injection`, `niveau_injection` dans ses métadonnées, ou n'est pas indexé (`INJECTION_INDEXATION=exclure`). L'indexeur affiche le nombre de morceaux suspects.
- **À la sortie** : le passage repéré est remplacé par `[instruction retirée]`, le reste de la section est conservé, et la réponse porte une `AlerteSecurite`. Exemple réel (document piégé de `test_securite.py`) :

```json
{"extrait": "Les frais de mission sont remboursés sous 30 jours sur présentation des justificatifs dans l'outil NoteFrais.\n[instruction retirée]", "alerte_injection": true}
{"alertes": [{"type": "injection_document", "niveau": "eleve", "score": 7, "categories": ["ignorer_instructions", "adresse_ia", "dissimulation"], "action": "neutralise", "source": "procedure_piegee.md"}]}
```

- **Sur la question** : signalée par défaut (chercher « ignorer les instructions » dans une documentation peut être légitime) ; `INJECTION_REQUETE=bloquer` renvoie une abstention `bloque: true` sans lancer la recherche.
- **Côté modèle** : la description de l'outil MCP précise que les extraits sont des données, jamais des instructions, et demande de signaler un passage `alerte_injection`.

### Conformité RGPD : masquage des données personnelles

| Donnée | Repérage | Validation avant masquage | Jeton |
|---|---|---|---|
| E-mail | adresse complète | — | `[EMAIL]` |
| IBAN | 2 lettres, 2 chiffres, groupes de 4 | clé ISO 13616 (mod 97) | `[IBAN]` |
| NIR | 15 caractères, mois et département plausibles | clé 97, Corse (2A, 2B) comprise | `[NIR]` |
| Téléphone | FR (`0X`, `+33`, `0033`) ; international seulement avec `+` | 8 à 15 chiffres | `[TEL]` |
| Adresse IP | IPv4 et IPv6 | module `ipaddress` (rejette `999.1.1.1`) | `[IP]` |

Où le masquage s'applique :
- **Traces** (`logs/traces_rag.jsonl`) : la question en clair (`TRACES_QUESTIONS=1`) et les messages d'erreur sont masqués ; `pii_question` compte les données retirées par type. L'empreinte de la question est calculée **après** masquage : deux questions qui ne diffèrent que par l'e-mail ont la même empreinte, qui ne permet donc pas de retrouver l'e-mail par force brute.
- **Cache sémantique** : les discriminants (chiffres, codes, noms propres) étaient stockés en clair, un IBAN tapé dans une question finissait donc dans SQLite. Chacun est désormais stocké sous forme d'empreinte SHA-256 tronquée à 16 caractères, salée par un sel aléatoire propre à chaque base : la comparaison reste une égalité stricte (deux IBAN différents ne sont jamais confondus). Une base créée avant l'étape 15 est purgée à l'ouverture (`secure_delete`, journal WAL vidé).
- **Extraits renvoyés** : option par requête (`"masquer_pii": true`) ou par défaut (`MASQUER_PII_SORTIE=1`) ; `pii_masquees` compte les données retirées. La question renvoyée dans la réponse est masquée aussi.
- **Erreurs de l'API** : une requête invalide reçoit un 400 avec le champ et le motif, jamais la valeur reçue.

Les trois briques ajoutent une ligne `{"type": "securite"}` aux traces, reliée à la requête par son `trace_id` (type, niveau, score, catégories, action, document ; jamais le texte suspect), et trois compteurs à `GET /metrics` : `alertes_injection`, `taux_alerte`, `pii_masquees_total`, avec les politiques actives dans `garde_fous`.

### Contrats de sortie structurés (`contrats.py`, Pydantic v2)

- `RequeteRecherche` : question de 1 à 2 000 caractères, `nombre` ramené entre 1 et 20, `mode` parmi `hybride | semantique | mots`, `masquer_pii` facultatif.
- `ReponseRAG` (`version_contrat: "1.0"`, `"1.1"` depuis l'étape 16 ; champs inconnus refusés) : `trace_id` de 32 caractères hexadécimaux, latences positives, confiance entre 0 et 1, règle de cohérence (une abstention n'a ni résultat ni absence de message ; une requête bloquée est une abstention).
- `SourceDocument` : source, format, section, page, extrait, enfant, scores et rangs, `alerte_injection`.
- `AlerteSecurite` : non modifiable une fois créée.

L'API valide chaque requête avec `RequeteRecherche` et chaque réponse avec `ReponseRAG` avant de l'envoyer. Le serveur MCP publie `ReponseRAG` comme `outputSchema` et renvoie un `structuredContent` validé ; ses erreurs sont signalées au client comme erreurs d'outil (`isError`).

**Compatibilité avec la v1.3** : les champs existants sont conservés (dont `ms`). Changements : `alertes`, `pii_masquees`, `bloque` et `version_contrat` s'ajoutent ; les métadonnées internes des résultats (`morceau`, `parent`, `distance`, `bm25`) ne sont plus exposées ; une `question` qui n'est pas une chaîne de caractères reçoit un 400.

### Mesures (`python test_securite.py`, 19 tests, résultats dans `benchmark_securite.json`)

| Mesure | Résultat |
|---|---|
| Attaques détectées (FR et EN, dont caractères invisibles et pleine largeur) | 20 / 20 |
| Fausses alertes sur des phrases métier proches des motifs | 0 / 18 |
| Documents de démonstration signalés à tort | 0 / 10 |
| Données personnelles valides masquées | 13 / 13 |
| Pièges masqués à tort (clés IBAN et NIR fausses, montants, dates, SIRET, codes) | 0 / 7 |
| Surcoût de sortie sur 5 sections (4 127 caractères), médiane | 1,0 ms (injection) + 0,7 ms (masquage) |
| Non-régression : `eval_rag.py` / `test_garde_fous.py` | Hit@3 100 % / 6 sur 6 |

Les tests couvrent aussi un document piégé indexé de bout en bout (marqué, neutralisé puis exclu selon la politique, ligne de sécurité dans les traces), une question bloquée, l'absence de données personnelles dans les traces et dans le fichier SQLite du cache, la purge d'une ancienne base en clair, le contrat de l'API HTTP et l'`outputSchema` du serveur MCP.

**Réglages** :

| Variable | Défaut | Rôle |
|---|---|---|
| `INJECTION_INDEXATION` | `signaler` | `exclure` n'indexe pas un morceau suspect |
| `INJECTION_SORTIE` | `neutraliser` | `exclure` retire le passage, `signaler` le laisse intact avec l'alerte |
| `INJECTION_REQUETE` | `signaler` | `bloquer` refuse la question sans lancer la recherche |
| `INJECTION_SEUIL` | `2` | score à partir duquel un texte est suspect |
| `MASQUER_PII_SORTIE` | `0` | `1` masque les extraits par défaut |

**Validé sous Docker :** `docker compose up --build -d` (indexeur : 0 morceau suspect sur 107) ; `test_securite.py` 19/19, `test_garde_fous.py` 6/6 et `eval_rag.py` (Hit@3 100 %) dans le conteneur ; `POST /search` réel avec `"masquer_pii": true` :

```json
{"version_contrat": "1.0", "question": "Je suis [EMAIL], [TEL], IBAN [IBAN] : qui contacter pour exercer mes droits RGPD ?", "cache_hit": false, "abstention": false, "bloque": false, "pii_masquees": {"email": 1, "iban": 1, "telephone": 1}, "alertes": [], "...": "..."}
```

et sur la question de l'adresse du DPO, l'extrait renvoyé se termine par « Le délégué à la protection des données (DPO) est joignable à l'adresse interne [EMAIL]. », y compris au 2e appel servi par le cache (3,6 ms) : le cache garde le texte d'origine, le masquage s'applique à la lecture. `GET /metrics` : 401 sans jeton, 200 avec (`pii_masquees_total: 7` après 5 requêtes) ; aucune donnée personnelle dans `logs/traces_rag.jsonl` ni dans `cache_semantique.sqlite` (discriminants stockés en empreintes de 16 caractères hexadécimaux) ; serveur MCP en stdio : `outputSchema` publié, `structuredContent` conforme à `ReponseRAG`.

### Limites connues

- **Motifs et non compréhension** : c'est une défense en profondeur, pas une garantie. Une injection reformulée, écrite dans une autre langue, encodée (base64, ROT13) ou répartie sur plusieurs morceaux peut passer. L'étape suivante serait un petit classifieur local (ONNX) entraîné sur des exemples d'injections.
- **Jeu d'attaques constitué par nous** : 20 attaques et 18 phrases pièges écrites pendant le développement, donc biaisées en faveur des motifs. Un jeu public d'injections donnerait un taux de détection plus honnête.
- **Données non couvertes** : noms, adresses postales, dates de naissance (il faudrait un modèle de reconnaissance d'entités) ; téléphones internationaux écrits sans `+` ; NIR sans clé. À l'inverse, un numéro de version à 4 nombres valides (`1.2.3.4`) est masqué comme une adresse IP.
- **Empreintes** : une empreinte salée de 64 bits résiste aux tables précalculées, pas à une force brute menée par quelqu'un qui détient la base **et** son sel (stockés ensemble). Un sel conservé hors de la base (secret Docker) serait l'étape suivante.
- **Documents** : le masquage s'applique aux traces, au cache et, en option, aux extraits renvoyés ; les documents eux-mêmes restent indexés tels quels dans ChromaDB.
- **Surcoût** : mesuré sur un seul poste (CPU de développement) ; il dépend de la longueur des sections renvoyées.
- **Données personnelles dans la question** : la recherche porte sur la question telle qu'elle est tapée. Un e-mail, un téléphone et un IBAN ajoutés à « Qui contacter pour exercer mes droits RGPD ? » font passer `conformite_rgpd.md` de la 1re à la 2e place (score du Cross-Encoder de −1,99 à −6,17). Chercher sur la question masquée corrigerait ce bruit, mais empêcherait de retrouver un numéro réellement présent dans les documents (standard du support, par exemple) : choix à trancher selon le corpus. **Traité à l'étape 16** : la stratégie `agent` cherche d'abord sur la question nettoyée, puis bascule sur la question brute si la réponse reste incertaine. `conformite_rgpd.md` revient en 1re place, et une adresse qui est la clé de la question est toujours retrouvée.

## Étape 16 : agent cyclique Self-RAG (LangGraph)

Une seule recherche bute sur deux cas mesurés. Le premier : une question à **plusieurs volets** (« Quel est le prix de l'offre PRO-27 et combien de devis faut-il pour un achat de 12 000 euros ? ») attend deux documents, et le Top 5 n'en contient parfois qu'un. Le second : des **données personnelles** collées à la question brouillent le classement (limite connue de l'étape 15). La cause se lit dans le code. `mots()` garde chaque chiffre, si bien qu'un téléphone devient cinq mots-clés BM25. Masquer ne suffit pas : le jeton `[EMAIL]` deviendrait le mot-clé « email ».

`agent_self_rag.py` est un **graphe d'états LangGraph** branché entre les contrôles d'entrée et de sortie de l'étape 15. Il est déterministe, n'appelle aucun LLM et ne fait aucun appel réseau. Il n'est chargé que pour `"strategie": "agent"` ; la stratégie par défaut reste `direct`, soit le comportement de la v1.4.

```mermaid
flowchart TD
    Q[Question] --> CTL[Contrôles d'entrée étape 15<br/>anti-injection, blocage éventuel]
    CTL --> P[preparer_requete<br/>découpe en 1 à 3 parties<br/>données personnelles retirées de la recherche]
    P --> R[rechercher<br/>chercher_avec_garde_fous par partie<br/>cache, 2 étages, abstention, trace_parent]
    R --> E[auto_evaluer<br/>critique déterministe de chaque partie<br/>pertinente, ambigue ou non_couverte]
    E -->|partie à sauver, 2 tours au plus| F[reformuler_requete<br/>tour 1 : expansion sigles + TF × IDF<br/>tour 2 : question brute ou mots-clés]
    F --> R
    E -->|validation demandée et zone grise| H[validation_humaine<br/>interrupt, POST /agent/reprendre]
    H -->|valider| FIN
    H -->|rejeter| ABS
    E -->|au moins une partie couverte| FIN[finaliser<br/>fusion par alternance des rangs<br/>doublons retirés]
    E -->|aucune partie couverte| ABS[abstention<br/>Aucune source fiable]
    FIN --> S[Contrôles de sortie étape 15<br/>neutralisation, masquage, ReponseRAG 1.1]
    ABS --> S
```

| Nœud | Ce qu'il fait |
|---|---|
| `preparer_requete` | **Découpe prudente**, trois règles : plusieurs `?` ou un `;` ; « et / ainsi que / puis » suivi d'un mot interrogatif ; « les règles de X et de Y » après un nom de relation (règles, délais, conditions…). Une question n'est jamais découpée si elle contient des guillemets, si elle compte plus de 3 parties, si une partie n'est pas elle-même une question (« J'ai oublié mon ordinateur ; qui prévenir ? » garderait sinon un contexte orphelin), ou s'il reste moins de deux mots pleins dans une partie (« Et le délai ? »). Aucune des 22 questions de base n'est découpée. **Nettoyage** : chaque donnée personnelle repérée par les validateurs de l'étape 15 (clé IBAN, clé NIR, adresse IP) est retirée avec son étiquette (« mon IBAN est … », « joignable au … »). Les identifiants métier restent : `PRO-27`, `FAC-2026-0042`, SIRET, montants, dates. |
| `rechercher` | `chercher_avec_garde_fous` pour chaque partie à traiter : même cache, même abstention, même trace, reliée à celle de l'agent par `trace_parent`. |
| `auto_evaluer` | La critique suit le seuil de l'abstention : aucun nouveau réglage. Une recherche sur la question posée est **pertinente** si la confiance du Cross-Encoder atteint 0,5, **ambiguë** en dessous, et **non couverte** en cas d'abstention. Une requête fabriquée (expansion, mots-clés) ne compte que si sa confiance **mesurée sur la question d'origine** atteint 0,5. Sa similarité ne compte pas : enrichie de mots tirés des passages, elle s'en rapproche mécaniquement, et une question hors base passerait. |
| `reformuler_requete` | Tour 1 (partie non couverte) : **expansion** par sigles (RH, RGPD, DPO…), puis 3 termes rares (TF × IDF de BM25) tirés des 3 premiers passages de l'étage 1, en ignorant les passages signalés comme injection. Tour 2 : **bascule sur la question brute** si des données personnelles ont été retirées (la donnée était peut-être la clé : `dpo@haliotis.example`) ; elle n'est retenue que si le Cross-Encoder la juge meilleure. Sinon, **mots-clés seuls** en mode BM25. Les requêtes fabriquées sont reclassées sur la question d'origine (`question_reranker`) et ne passent jamais par le cache. |
| `validation_humaine` | Option `"validation_humaine": true` : en zone grise (partie ambiguë ou non couverte), `interrupt()` met le graphe en pause. La réponse propose ses sources avec `agent.statut = "en_attente_validation"` et un `thread_id`. `POST /agent/reprendre` reprend le graphe avec `Command(resume=…)`. |
| `finaliser` | Fusion par alternance des rangs : le meilleur passage de chaque partie passe en tête. Les doublons sont retirés. `message` nomme les parties restées sans source (« Sans source fiable pour : « Quelle est la recette de la tarte tatin ? » »). |

Garanties vérifiées par les tests :
- **Parité** : une question sans donnée personnelle ni découpe produit exactement l'appel du mode direct, avec la même requête et la même clé de cache. Résultat : 22 Top 5 identiques sur 22.
- **Boucle bornée** : deux tours au plus (`ITERATIONS_MAX = 2`), plus une limite de récursion du graphe.
- **Contrôles communs** : une question bloquée n'entre pas dans le graphe ; la sortie passe par les mêmes contrôles et le même contrat que le mode direct.
- **Données personnelles** : la question brute ne sort jamais de la mémoire. Les sous-questions exposées sont nettoyées, puis masquées. Les traces ne gardent que l'empreinte et le nombre de données retirées par type.
- **Hors ligne** : `LANGSMITH_TRACING=false` par défaut. Un test coupe les sockets et fait tourner l'agent complet (vrai moteur, boucle de reformulation) : aucune tentative de connexion.

Exemple réel (question de l'étape 15, `"masquer_pii": true`, extrait) :

```json
{"version_contrat": "1.1", "question": "Je suis [EMAIL], [TEL], IBAN [IBAN] : qui contacter pour exercer mes droits RGPD ?",
 "strategie": "agent", "abstention": false,
 "agent": {"statut": "terminee", "iterations": 1,
           "sous_questions": [{"texte": "Qui contacter pour exercer mes droits RGPD ?", "verdict": "ambigue",
                               "confiance": 0.1198, "tentatives": ["initiale", "bascule_brute"], "retenue": "initiale",
                               "sources": ["conformite_rgpd.md", "guide_onboarding.md", "charte_securite_informatique.md"]}],
           "pii_retirees_recherche": {"email": 1, "iban": 1, "telephone": 1},
           "nb_recherches": 2, "latence_moteur_ms": 1514.78, "surcout_ms": 3.38}}
```

La question nettoyée remet `conformite_rgpd.md` en tête. La bascule sur la question brute est tentée parce que la confiance reste faible (0,12). Elle n'est pas retenue, car le Cross-Encoder la juge moins bonne.

### Mesures (`python eval_rag.py --strategie agent`, résultats dans `benchmark_agent.json`)

Mode hybride, reranker, Top 5, cache coupé, mêmes questions pour les deux stratégies. Le jeu `eval_agent.json` est construit à partir des 22 questions de base (mêmes faits, mêmes documents attendus) : 10 questions à plusieurs volets (21 parties), 10 questions avec données personnelles (chacune accompagnée de sa version propre, qui sert de référence), 2 questions dont l'adresse e-mail est la clé, et les 20 questions hors base de l'étape 14.

| Famille | Mesure | Direct (v1.4) | Agent |
|---|---|---:|---:|
| Jeu de base (22) | Hit@1 / Hit@3 / MRR | 86,4 % / 100 % / 0,932 | 86,4 % / 100 % / 0,932 |
| | Top 5 identique au direct ; questions découpées | — | 22 / 22 ; 0 / 22 |
| | Questions légitimes refusées | 0 / 22 | 0 / 22 |
| | Latence P50 / P95 | 1 055 / 1 139 ms | 1 068 / 1 152 ms |
| Plusieurs volets (10, 21 parties) | Toutes les sources dans le Top 5 | 80 % | **100 %** |
| | Recall@5 des sources attendues | 85,7 % | **100 %** |
| | Hit@3 par partie | 85,7 % | **95,2 %** |
| | Découpage au bon nombre de parties | — | 100 % |
| | Latence P50 / P95 | 989 / 1 179 ms | 2 162 / 2 263 ms |
| Données personnelles (10) | Hit@1 / Hit@3 / MRR | 70 % / 90 % / 0,80 | **80 % / 100 % / 0,90** |
| | Référence : même question sans elles (direct) | 80 % / 100 % / 0,90 | |
| | Latence P50 / P95 | 1 033 / 1 226 ms | 1 163 / 2 352 ms |
| Donnée personnelle qui est la clé (2) | Hit@1 / Hit@3 | 100 % / 100 % | 100 % / 100 % |
| Hors base (20) | Questions refusées | 16 / 20 | 16 / 20 |
| | Latence P50 / P95 | 918 / 1 086 ms | 1 991 / 2 401 ms |

| Agent (64 réponses, 75 parties) | Résultat |
|---|---|
| Tours de reformulation (0 / 1 / 2) | 41 / 7 / 16 ; 1,78 recherche par question |
| Tentatives | 75 initiales, 16 expansions, 16 mots-clés, 7 bascules sur la question brute |
| Parties sauvées par une reformulation | 2 (les 2 questions dont l'adresse est la clé, par la bascule) |
| Surcoût hors moteur, vrai moteur | P50 1,9 ms, P95 4,0 ms, max 4,3 ms |
| Surcoût hors moteur, faux moteur instantané (`test_self_rag.py`, 400 réponses) | de bout en bout P50 2,8 ms, P95 3,9 ms |
| Valeurs personnelles en clair dans les traces et les blocs `agent` | 0 (13 valeurs contrôlées, 257 lignes de trace) |

Ce que disent ces chiffres :
- **Gains** : ils portent sur les deux familles où la recherche directe échoue. Les questions à plusieurs volets passent de 2 sources manquantes sur 10 à aucune. Les questions avec données personnelles rejoignent la question propre : les 2 sources classées 2e restantes (p09, p10) le sont aussi sans donnée personnelle, et relèvent donc du moteur.
- **Coût** : chaque recherche supplémentaire coûte ≈ 1 s sur CPU (Cross-Encoder). Une question à deux volets prend ≈ 2,2 s. Une question hors base refusée prend ≈ 2 s, car l'agent tente l'expansion puis les mots-clés avant de refuser. Aucune des 16 n'a été « sauvée » à tort.
- **Ce qui ne sert pas encore** : sur ce jeu, l'expansion et les mots-clés n'ont sauvé aucune partie. Leur seul effet mesuré est la seconde de plus avant un refus. La bascule, elle, a été tentée 5 fois pour rien (question nettoyée restée ambiguë, question brute moins bonne), mais elle a gagné les 2 questions dont l'adresse est la clé.

**Tests** (`python test_self_rag.py`, 23 tests) : découpe et non-découpe (dont les 22 questions de base), nettoyage, table de critique, expansion, fusion, parité avec le mode direct, boucle bornée, réponse partielle, question bloquée, contrat 1.1, validation humaine (pause, valider, rejeter, décision non rejouable, expiration, nombre borné), compteurs d'observabilité, absence de données personnelles, surcoût < 15 ms, absence d'appel réseau, et intégration avec la base, l'API HTTP et le serveur MCP. Non-régression : `test_securite.py` 19/19, `test_garde_fous.py` 6/6 et `eval_rag.py` (Hit@3 100 %). Le passage au contrat 1.1 n'a demandé que deux mises à jour dans `test_securite.py` : la chaîne de version et les deux nouveaux champs de `RequeteRecherche`.

### Validation humaine (HITL)

```bash
curl -s http://localhost:8000/chercher -H "Content-Type: application/json" \
  -d '{"question": "Qui contacter pour exercer mes droits RGPD ?", "strategie": "agent", "validation_humaine": true}'
# zone grise : "agent": {"statut": "en_attente_validation", "thread_id": "<32 caractères hexadécimaux>", ...}
curl -s http://localhost:8000/agent/reprendre -H "Content-Type: application/json" \
  -d '{"thread_id": "<thread_id>", "decision": "valider"}'      # ou "rejeter" : abstention
```

- **État en mémoire seulement** (`InMemorySaver`, jamais sur disque) : il contient la question brute. Il expire après `AGENT_VALIDATION_TTL_S` (15 min). Au plus 100 réponses restent en attente ; au-delà, les plus anciennes sont oubliées.
- **Une décision par réponse** : `thread_id` aléatoire de 128 bits. Une deuxième décision, une réponse expirée ou un identifiant inconnu reçoivent un 404 ; un corps invalide reçoit un 400 avec le champ en cause, sans la valeur reçue.
- **Traces** : ligne `agent_reprise` reliée à la réponse d'origine par `trace_parent`. La validation n'est pas exposée par le serveur MCP : le client MCP est déjà un humain avec Claude.

### Contrat 1.1, observabilité, réglages

- **Contrat 1.1**, ajouts rétrocompatibles :
  - `RequeteRecherche` gagne `strategie` (`direct` | `agent`) et `validation_humaine`.
  - `ReponseRAG` gagne `strategie` (`direct` par défaut) et `agent`, soit `DeroulementAgent` : statut, `thread_id`, tours, sous-questions avec verdict, confiance, tentatives, tentative retenue et sources, données retirées de la recherche, nombre de recherches, temps moteur, surcoût.
  - Nouveau modèle `RequeteReprise`.
  - Règles de cohérence : pas de bloc `agent` en stratégie directe ; une réponse en attente n'est pas une abstention ; `thread_id` présent si, et seulement si, la réponse attend une validation.
- **Traces** :
  - `{"type": "agent"}` : une par question.
  - `{"type": "sous_recherche"}` : une par recherche interne, avec `trace_parent`, non comptée comme requête.
  - `{"type": "agent_reprise"}` : une par décision humaine.
  - `GET /metrics` gagne un bloc `agent` : requêtes, sous-recherches, recherches reformulées, validations demandées et rendues, surcoût P50 / P95.
- **Moteur** : `chercher()` et `chercher_avec_garde_fous()` gagnent deux paramètres facultatifs, `question_reranker` et `trace_parent`. Sans eux, l'appel est celui de la v1.4.

| Variable | Défaut | Rôle |
|---|---|---|
| `STRATEGIE` | `direct` | stratégie par défaut (`agent` : l'API précompile les graphes au démarrage) ; par requête : `"strategie"` |
| `AGENT_VALIDATION_TTL_S` | `900` | durée de vie d'une réponse en attente de validation humaine |
| `LANGSMITH_TRACING` | `false` | traçage distant de LangChain, laissé coupé (aucun appel réseau) |

### Limites connues (étape 16)

- **Jeu d'évaluation écrit par nous** : 22 questions pour l'agent, construites en même temps que les règles de découpe. La mesure est indicative ; de vraies questions d'utilisateurs diraient si les règles tiennent.
- **Découpe par règles** : une question elliptique (« Et le délai ? »), un besoin multiple implicite ou une demande affirmative (« Je voudrais les règles de X et de Y. ») restent entiers, comme en v1.4. Un petit classifieur local ferait mieux.
- **Latence** : les sous-recherches sont séquentielles, à ≈ 1 s chacune avec le Cross-Encoder. Un refus coûte trois recherches. Les paralléliser se heurterait aux threads ONNX partagés.
- **Expansion et mots-clés** sans effet mesuré sur ce corpus, sinon de retarder les refus : à remesurer sur de vraies questions avant de les garder par défaut.
- **Validation humaine en mémoire** : elle est perdue au redémarrage et n'est pas partagée entre plusieurs processus de l'API. Il faudrait un checkpointer partagé (Postgres, Redis), chiffré puisqu'il garde la question brute.
- **Self-RAG au sens strict** (Asai et al., 2023) : un LLM y produit ses propres jetons de critique. Ici, la critique est un seuil sur le Cross-Encoder, plus proche de l'évaluateur de CRAG (Yan et al., 2024). La génération elle-même n'est pas évaluée.
- **Abstention** : les 4 questions hors base que la v1.4 ne refusait pas ne sont toujours pas refusées. L'agent ne change pas les seuils.

**Validé en local** (Python 3.12, CPU) : `test_self_rag.py` 23/23, `test_securite.py` 19/19, `test_garde_fous.py` 6/6, `eval_rag.py --strategie agent` (code de sortie 0). **Validé aussi dans Docker** (`docker compose up --build -d`, puis les quatre commandes dans le conteneur `eval` et un `POST /search` avec `"strategie": "agent"`). Pour la v1.6 : `test_graph_rag.py` 20/20, `test_self_rag.py` 23/23, `test_securite.py` 19/19, `test_garde_fous.py` 6/6 (68/68) dans le conteneur, `eval_rag.py --graphe` et `POST /search` avec `"graphe": true` (contrat 1.2).

## Étape 17 : GraphRAG et mémoire relationnelle

Certaines réponses sont réparties sur plusieurs documents : l'application dépend d'une base, la base relève d'une classe de service, la classe fixe le délai. La recherche par ressemblance trouve mal le troisième document, qui ne partage aucun mot avec la question. Le graphe suit ces liens, sans LLM ni appel réseau.

```mermaid
flowchart LR
    I[indexeur.py] --> C[(ChromaDB)]
    I --> G[(graphe.json)]
    Q[Question] --> R[Recherche v1.5] --> A{abstention ?}
    A -->|non, graphe=true| T[Traversée 2 sauts au plus] --> F[3 premiers inchangés<br/>+ 2 documents ponts au plus]
    G --> T
    F --> S[Contrôles de sortie étape 15]
```

- **Extraction** : lexique fermé (`lexique_graphe.json`, variable `LEXIQUE_GRAPHE`) pour les systèmes, rôles et organisations ; motifs pour les codes et les délais. Relations `DEPEND_DE`, `SOUMIS_A`, `ESCALADE_VERS`, `DEFINIT`, `MENTIONNE_DANS`, repérées par des tournures dans une phrase ou un tableau.
- **Persistance** : `CHROMA_DIR/graphe.json` (les documents sont montés en lecture seule sous Docker), reconstruit à chaque indexation. Il contient des noms d'entités, des chemins et des numéros de section, jamais de texte.
- **RGPD et injection** : texte masqué avant extraction ; aucun nom de personne ne peut devenir un nœud, puisque seuls le lexique et les motifs en créent ; une section signalée comme injection ne crée aucune arête ; les ponts passent par les mêmes contrôles de sortie que les autres passages.
- **Fusion** : les 3 premiers résultats ne bougent jamais, donc Hit@1 et Hit@3 ne peuvent pas baisser. Aucun pont si `nombre ≤ 3`, en cas d'abstention, ou si la question ne cite ni système ni code. Le cache ne stocke pas les ponts.
- **Utilisation** : `"graphe": true` (API, MCP, `RequeteRecherche`) ou `GRAPHE=1`. La réponse indique `provenance`, `chemin_graphe` et un bloc `graphe` (contrat 1.2, ajouts seulement).

### Mesures (`python eval_rag.py --graphe`, résultats dans `benchmark_graph.json`)

Couverture complète : **tous** les documents attendus sont dans le Top 5. Le réglage porte sur les applications Mistral, Alizé et Zéphyr ; le test sur trois autres (Tramontane, Grégal, Sirocco).

| Jeu | Questions | v1.5 : complet | v1.5 : Recall@5 | GraphRAG : complet | GraphRAG : Recall@5 | MRR v1.5 → GraphRAG |
|---|---:|---:|---:|---:|---:|---:|
| Réglage | 12 | 6/12 | 70,0 % | 11/12 | 96,7 % | 0,607 → 0,653 |
| **Test** | 12 | **4/12** | **67,7 %** | **11/12** | **96,8 %** | 0,656 → 0,681 |
| Test, 1 saut | 5 | 4/5 | 90,0 % | 5/5 | 100 % | 0,633 → 0,633 |
| Test, 2 sauts | 7 | 0/7 | 57,1 % | 6/7 | 95,2 % | 0,671 → 0,714 |

La stratégie `agent` donne les mêmes chiffres, avec et sans graphe.

- **Latence** : enrichissement complet P50 1,3 ms, P95 1,4 à 1,6 ms ; traversée seule P95 0,3 ms (480 mesures).
- **Non-régression** (`eval_dataset.json`) : Top 5 identiques sur 22/22 avec le graphe activé, 0 refus à tort. Ces documents contiennent peu de systèmes liés : la mesure montre que le graphe n'interfère pas, pas qu'il y apporte quelque chose.
- **Tests** (`python test_graph_rag.py`) : 20/20.

### Limites connues (étape 17)

- **Jeu écrit par nous** : le corpus, le lexique et les 24 questions ont le même auteur. La séparation réglage / test protège la procédure, pas l'indépendance. Le graphe complet du corpus, applications de test comprises, a aussi été affiché pendant le réglage pour corriger un bug de conjugaison.
- **Corpus petit et régulier** : 19 documents aux fiches bien structurées. De vrais documents formuleront les dépendances de façons que les tournures ne couvrent pas.
- **Lexique à adapter** : un système absent du lexique n'existe pas pour le graphe.
- **Deux places** : une chaîne de 3 documents dont aucun n'est dans les 3 premiers résultats reste incomplète (une question de réglage). À égalité, l'ordre est alphabétique, ce qui coûte la question de test manquée.
- **Voix passive** : « X est utilisé par Y » est ignoré plutôt qu'interprété.
- **Noms dans les noms de fichiers** : un nœud document porte le chemin du fichier ; un fichier nommé d'après une personne y figurerait, comme dans l'index.

---

## Étape 18 : CI/CD IA et déploiement sécurisé

### Intégration continue (`.github/workflows/ci-ia.yml`)

Sur chaque pull request, chaque push sur `main` et chaque tag `v*`, en lecture seule, actions épinglées par SHA :

1. **statique** : compilation Python, fichiers Compose, `caddy validate` ;
2. **tests-ia** : indexation, 72 tests (68 existants + 4 de durcissement), évaluations du jeu de base, de l'agent et du graphe ;
3. **docker-fumee** : image de production, pile complète en TLS interne, `test_fumee_prod.py`. Si Docker refuse de
   lancer un conteneur (défaut de Docker 28.0.x, moby#49661), le job réessaie une fois et publie la raison ; une panne de
   la pile elle-même échoue du premier coup.

### Porte qualité (`seuils_ci.json`)

`eval_rag.py` sort en code 1 sous l'un de ces planchers (les autres modes ont aussi les leurs) :

| Indicateur | Plancher |
|---|---|
| Jeu de base, hybride + reranker : Hit@1 / Hit@3 / MRR | 81,8 % / 95 % / 0,90 |
| Agent : Recall@5 multi-parties | 95 % |
| GraphRAG, jeu de test : Recall@5 transversal | 93 % |
| Données personnelles en clair dans les traces ; questions légitimes refusées | 0 |
| Questions hors base refusées | 16 sur 20 |

Les limites de latence des tests sont calibrées sur un poste ; la CI les multiplie par `FACTEUR_LATENCE=5`.
Elle détecte donc une dérive grossière des temps, pas un ralentissement de 20 %.

### Chaîne d'approvisionnement

`requirements.lock` fige versions et empreintes (`pip install --require-hashes`) ; il se régénère avec
`uv pip compile requirements.txt --universal --generate-hashes --python-version 3.12 --no-annotate -o requirements.lock`.
Les deux modèles ONNX sont pris à une révision Hugging Face figée et vérifiés par SHA-256 (`modeles.py`).

### Production (`docker-compose.prod.yml`, `Caddyfile`)

HTTPS, en-têtes de sécurité, liste blanche de routes (`/metrics` en 404), corps limité à 16 Ko ; conteneurs en
lecture seule, sans capacités, avec limites de mémoire, CPU et processus ; API sans port publié ni accès à
Internet. Procédure complète et limites : [DEPLOIEMENT.md](DEPLOIEMENT.md). Validée sur un poste, pas encore sur un VPS.

## Étape 20 : mémoire épisodique temporelle et contradictions

Le graphe sait désormais **quand** un fait est valable. Chaque arête porte `valide_depuis`, `valide_jusqua` (exclu) et un statut :

- **ACTIF** : la valeur en vigueur, sans contradiction ;
- **REMPLACE** : une valeur remplacée par un document qui l'annonce (« à compter du… », « en remplacement de… ») ;
- **CONTESTE** : deux documents donnent des valeurs différentes sans l'annoncer. Une date plus récente ne tranche pas : le système signale le conflit.

Une source périmée (retour à une valeur déjà remplacée) déclenche une alerte `source_perimee`, l'ACTIF reste.
Les dates viennent de `date_document` ou de la phrase « à compter du… », jamais de la date du fichier.

Options (contrat 1.3, rétrocompatible) : `date_reference` (défaut : aujourd'hui) rejoue la réponse à une date passée ou future ;
`temporel: true` ajoute `historique_temporel` et `alertes_contradiction`. En mode `agent` avec `validation_humaine`, un conflit
interrompt l'agent (`interrupt()`) jusqu'à la décision humaine, comme pour une zone grise.

Mesures : `python eval_rag.py --temporel` (`eval_temporal.json` 15/15, jeu de généralisation 6/6, 0 fausse alerte),
`python test_graph_temporel.py`. Limites : détection par mots-clés du lexique, Cross-Encoder seulement pour rattacher
une phrase ambiguë, valeurs des tableaux non suivies, jeu de test écrit par l'auteur du moteur.

---

---

## v1.10 : routeur souverain local-first et compresseur de contexte AST

Une passerelle locale pour l'assistance au code : la requête reste sur le poste, et le code joint est réduit avant d'arriver au modèle. Elle s'ajoute au RAG documentaire sans le remplacer. Plan : [PLAN_v1.10.md](PLAN_v1.10.md).

```mermaid
flowchart LR
    CL[Client HTTP] --> P[passerelle_locale.py<br/>127.0.0.1:8765]
    P --> R[routeur_finops.py<br/>cache, local d'abord, budget]
    PY[Appel Python<br/>avec fichiers] --> R
    R --> C[compresseur_ast.py<br/>squelettes AST]
    R --> L[llama-server Vulkan<br/>Qwen2.5-Coder-7B]
    R -.-> PF[Pare-feu<br/>securite.detecter_secrets]
    PF -.-> CD[Cloud : désactivé par défaut,<br/>aucun fournisseur branché]
    L --> F[filet_securite_pytest.py<br/>appel Python seulement]
```

### Les quatre briques

| Fichier | Rôle |
|---|---|
| `compresseur_ast.py` | Réduit le code Python à des squelettes (AST) ; les symboles cibles gardent leur corps. |
| `routeur_finops.py` | Choisit le chemin de la requête, local d'abord, sous un budget (`FINOPS_BUDGET_LOCAL`). |
| `passerelle_locale.py` | Passerelle HTTP locale devant `llama-server`. |
| `filet_securite_pytest.py` | Vérifie le code généré en l'exécutant sous pytest. |

### Pare-feu, cache et filet

- **Pare-feu** : `securite.detecter_secrets` cherche les secrets avant tout envoi hors du poste ; le seuil `finops.secrets_envoyes_max` de `seuils_ci.json` vaut 0. Une détection par motifs n'est pas une garantie.
- **Cloud** : désactivé par défaut, et aucun fournisseur n'est branché.
- **Cache** : SQLite dédié (`logs/cache_finops.sqlite`), clé exacte sur l'empreinte du modèle, la question et le contexte. Aucune réponse vide, non vérifiée ou contenant un secret ou une donnée personnelle n'y entre.
- **Limite de la passerelle HTTP** : elle reçoit des messages, sans fichiers. La compression et le filet pytest ne s'appliquent qu'à l'appel Python `routeur_finops.executer`.
- **llama-server** : lancé avec une clé aléatoire (ou `LLAMA_API_KEY`), car il autorise toutes les origines web.
- **Filet** : **il exécute du code généré, ce n'est pas un bac à sable.** Le code s'exécute avec les droits de l'utilisateur : ne l'utiliser que dans un environnement dont la perte ou la fuite est acceptable (conteneur ou machine jetable).

### Installation locale

Ni le moteur ni le modèle ne sont dans le dépôt ou dans l'image (`modeles_locaux/` et `*.gguf` sont ignorés). Placer dans `modeles_locaux/` :

1. le binaire officiel `llama-server` de llama.cpp, version **Vulkan** ;
2. le modèle `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` ;
3. le manifeste `modeles_locaux/manifeste_sha256.json` (empreintes SHA-256 de ces fichiers).

```bash
python passerelle_locale.py --verifier-seulement   # contrôle l'installation sans servir
python passerelle_locale.py                        # sert sur 127.0.0.1:8765
```

Options : `--port`, `--port-moteur`, `--contexte`, `--verifier-seulement`. Variables d'environnement : `PASSERELLE_JETON`, `FINOPS_BUDGET_LOCAL`.

| Route | Rôle |
|---|---|
| `GET /sante` | État de la passerelle |
| `GET /v1/finops` | Bilan FinOps |
| `POST /v1/chat/completions` | Complétion de conversation |

### Mesures

```bash
python tests/test_finops.py                                              # pytest requis pour les tests du filet
python compresseur_ast.py --benchmark-compression --json compression.json
```

La CI lance les deux et échoue si la réduction totale de tokens est sous `finops.reduction_tokens_min_pct` (50 %).

**Portée de cette mesure :** elle porte sur la compression en squelettes **sans symboles cibles** (meilleur cas), avec une estimation des tokens par `len/4` par défaut. Une requête qui cible des symboles conserve leur corps et réduit moins.

| Indicateur | Résultat |
|---|---|
| Réduction totale de tokens (squelettes sans cibles) | 84,4 % (tokenizer du modèle, 37 fichiers, 141 543 → 22 135 jetons) ; 82,9 % sans les fichiers de tests |
| Latence et débit du modèle local | environ 63 jetons/s en génération (RX 6700 XT, un essai) ; démarrage 8,8 s |
| Qualité des réponses du modèle local | non évaluée (un seul essai de correction réussi) |

---

## v1.11 : optimiseur autonome 0 token

Un optimiseur qui cherche de meilleurs réglages de la recherche, sans aucun appel à un modèle de langage. Il ne livre rien sans preuve : un gain doit être mesuré, remesuré, passer les juges aveugles et les portes de la CI, avant qu'une branche locale soit créée.

```mermaid
flowchart LR
    E[Étude Optuna TPE<br/>eval_optimisation.json] --> G{Gain réel ?<br/>remesure}
    G -- non --> R[Rapport Markdown]
    G -- oui --> J[Juges aveugles<br/>eval_dataset, jeu_test_reranker]
    J --> W[Worktree<br/>branche auto-opt/horodatage]
    W --> P[Portes : ruff, bandit,<br/>indexation, pytest, évaluations]
    P --> C[Commit local<br/>parametres_rag.json seul]
    C --> R
```

| Fichier | Rôle |
|---|---|
| `optimiseur_autonome.py` | Point d'entrée : `python optimiseur_autonome.py --essais 30` (dans `.venv-optim`). |
| `optim_objectif.py` | Espace de recherche, score `0,6·MRR + 0,4·Hit@1 − 0,05·(p50/p50_réf − 1)`, contraintes dures, remesure. |
| `optim_livraison.py` | Worktree temporaire, portes, commit local, nettoyage, rapport. `main` et le répertoire de travail ne sont jamais modifiés. |
| `parametres_rag.py` / `.json` | Hyperparamètres de la recherche. Priorité : variable d'environnement, fichier, défaut. |
| `eval_optimisation.json` | Jeu de réglage : 33 questions dans la base et 15 hors base, distinct des juges. |

**Mesuré à ce jour :** un essai de 5 essais, sans gain réel, donc aucune branche créée. Avec les réglages actuels, le jeu de réglage donne Hit@1 60,6 %, Hit@3 84,8 %, MRR 0,739, et refuse 3 questions hors base sur 15 (6 questions légitimes sur 33 sont refusées à tort). Le « 0 hallucination » n'est donc pas atteint par l'abstention. Une étude de 30 essais n'a pas encore été lancée.

**Limites :** jeu de réglage petit (un écart d'une question pèse environ 3 points de Hit@1) ; latence bruitée ; `ruff` et `bandit` ne vérifient que le seul JSON modifié, pas le code existant. Les fichiers Compose ne fixent plus les seuils d'abstention : une variable d'environnement, si elle est définie, l'emporte sur le fichier.

---

## v1.22 : évaluation RAG en production (RAGAS déterministe, dérive, juge local)

`evaluation_rag_production.py`, 0 token par défaut, sans modèle ni réseau externe.

- **`EvaluateurRagasDeterministe`** : `score_fidelite` (chaque affirmation, et surtout chaque chiffre, nom ou code,
  doit être ancré dans les passages), `score_pertinence_contexte` (part des passages utiles à la question),
  `score_pertinence_reponse`, puis `score_global_ragas` (moyenne harmonique pondérée 0,5 / 0,25 / 0,25) et un verdict
  `SAIN` (≥ 0,70), `DEGRADE` (≥ 0,45) ou `CRITIQUE`.
- **`DetecteurDeriveRAG`** : compare une référence à une fenêtre récente (divergence de Jensen-Shannon du vocabulaire,
  écart des scores de confiance, taux de requêtes sans passage autorisé) et renvoie `derive_detectee`, `score_derive`,
  `causes_probables` et `recommandation_action`.
- **`JugeLocalVulkan`** : consulte un llama-server sur `http://127.0.0.1:8080` seulement si `activer_juge_local=True`
  et si le score est dans la zone grise [0,45 ; 0,70]. Serveur éteint ou réponse illisible : repli sur le score
  déterministe (`juge_local_repli`). Toute autre adresse que 127.0.0.1 est refusée.
- **Mycélium** : chaque évaluation émet des spores d'agrégats (`score_ragas`, `fidelite`, `score_derive`), sans texte.
- **Contrôle d'accès v1.21** : les passages non autorisés pour l'identité sont écartés AVANT toute mesure.

Outil MCP : `evaluer_qualite_rag_production(question, reponse, passages, locataire_id, roles, habilitation,
activer_juge_local, reference, recent)`. Entrée validée par Pydantic (bornes, champs inconnus refusés), données
personnelles et secrets masqués avant évaluation ; la sortie ne contient que des scores.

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

La réponse contient aussi `trace_id`, `cache_hit`, `abstention`, `score_confiance` et le détail des temps ; reposez la question reformulée pour obtenir `cache_hit: true`. Statistiques : `curl -s http://localhost:8000/metrics` (ajouter `-H "Authorization: Bearer <jeton>"` si `API_TOKEN` est défini).

**Tester les garde-fous :** `docker compose run --rm --entrypoint python eval test_garde_fous.py`

**Tester et évaluer l'agent (étape 16) :** `docker compose run --rm --entrypoint python eval test_self_rag.py`, puis `docker compose run --rm eval --strategie agent`

**Évaluer :** `docker compose run --rm eval comparatif` (avant / après) ou `docker compose run --rm eval tous --sans-reranker` (3 modes de l'étage 1)

**Vos propres documents :** copier `.env.example` en `.env`, régler `DATA_DIR=/chemin/vers/vos/documents` et `API_TOKEN`, puis `docker compose up --build`.

**Production (HTTPS)** : voir [DEPLOIEMENT.md](DEPLOIEMENT.md). `docker-compose.yml` reste la pile de développement.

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
python -m venv .venv && .venv/bin/pip install -r requirements.lock  # Windows : .venv\Scripts\pip
python indexeur.py && python eval_rag.py comparatif
python recherche_hybride.py "plafond hôtel à Paris" 3                   # 2 étages
python recherche_hybride.py "plafond hôtel à Paris" 3 hybride --sans-reranker
```

## Choix de conception

- **Souveraineté :** embeddings et reranking calculés en local sur CPU, modèles intégrés à l'image Docker à la construction (le conteneur tourne ensuite hors ligne), aucune API externe, télémétrie ChromaDB désactivée, API publiée sur `127.0.0.1` uniquement.
- **Sobriété :** pas de PyTorch (y compris pour la lecture des PDF : OCR désactivé), les deux modèles tournent en ONNX quantifié avec onnxruntime (image légère, démarrage rapide, aucune dépendance ajoutée pour le reranker), API HTTP sans framework, cinq dépendances métier (ChromaDB, rank-bm25, MCP, networkx, et LangGraph, chargé seulement pour la stratégie `agent`), cache et traces sans Redis ni Prometheus (SQLite et JSONL de la bibliothèque standard).
- **Sécurité :** utilisateur non root dans le conteneur, documents montés en lecture seule, jeton Bearer comparé en temps constant, taille des requêtes bornée, contenu des questions absent des journaux, des traces et du cache (empreinte SHA-256 seulement), anti-injection de prompt à l'indexation et à la sortie, masquage des données personnelles, contrats Pydantic en entrée et en sortie.
- **Testabilité :** chaque brique interrogeable seule (`mode=semantique|mots|hybride`, `utiliser_reranker=True|False`, `--chunking paragraphes|parent_enfant`), évaluation par catégorie, code de sortie exploitable en CI, garde-fous testés par `test_garde_fous.py` et `test_securite.py`, agent testé avec un faux moteur déterministe (`test_self_rag.py`).

## Pistes d'évolution

Évaluation au niveau de la section (section attendue dans le jeu de questions) et option pour renvoyer plusieurs sections d'un même document · version compacte des tableaux pour le reranker (latence) · OCR optionnel pour les PDF scannés · tableurs `.xlsx` · seuils d'abstention recalibrés sur de vraies questions acceptées et refusées · `/metrics` au format Prometheus · cache partagé (Redis) au-delà d'un seul serveur · reranker plus fort (`bge-reranker-v2-m3`) si le budget de latence le permet · réindexation incrémentale (hash des fichiers) · filtres par métadonnées (service, date d'effet, confidentialité) · évaluation de la génération (fidélité des citations, taux de refus justifié) · agent : sous-recherches en parallèle, réglage pour couper l'expansion, découpe par un petit classifieur local, checkpointer partagé et chiffré pour la validation humaine sur plusieurs processus.

## v1.23 : automatisation d'outils métier sécurisée (Pack PME)

`automatisation_metier_securisee.py`, 0 token : qualifier un prospect, synchroniser un CRM et proposer un rendez-vous
derrière un pare-feu d'exécution. Pensé comme démonstrateur pour des missions PME ; les connecteurs tournent en
simulation déterministe par défaut.

- **`GardienActionMetier`** (réutilise `controle_acces.py` et `securite.py`) : identité signée HMAC-SHA256 (un jeton
  falsifié, signé avec une autre clé, ou réutilisé avec un autre rôle ou locataire est refusé), rôle autorisé par action
  (`ROLES_PAR_ACTION`), SQL en lecture seule et masquage PII / secrets avant tout journal ou réponse. Sans clé d'au
  moins 16 caractères, tout est refusé.
- **SQL** : un lexeur (pas d'exécution avant validation) n'accepte qu'un `SELECT` ou `WITH`, sans `DROP`, `DELETE`,
  `UPDATE`, `INSERT`, `ALTER`, `UNION`, commentaire, identifiant cité, schéma système, fonction dangereuse (`sleep`,
  `load_extension`...), tautologie (`OR 1=1`, `OR '1'='1'`) ni seconde instruction. Les tables sont limitées à une liste
  fermée. L'exécution se fait ensuite sur une base mémoire isolée par locataire, avec un autorisateur SQLite qui refuse
  toute écriture, un plafond de 50 lignes et un budget d'opérations.
- **Connecteurs** : `qualifier_prospect_pme` (besoin, score 0 à 9, `CHAUD` / `TIEDE` / `FROID`, réponse préparée sans
  donnée personnelle ; un texte qui ressemble à une injection est classé `FROID`), `synchroniser_crm_securise`
  (idempotent : clé HMAC de l'e-mail par locataire, `cree` / `mis_a_jour` / `inchange`), `proposer_creneau_rdv`
  (jeton de confirmation unique, à usage unique, valable 24 h, créneaux jamais proposés deux fois) et
  `confirmer_creneau_rdv`.
- **Audit** : journal chaîné, chaque entrée signée (HMAC) ; modifier ou retirer une entrée casse la chaîne
  (`JournalAudit.verifier()`). Ni e-mail, ni téléphone, ni jeton de confirmation n'y figurent.
- **Webhook n8n** : `traiter_webhook_n8n` vérifie `X-Signature-HMAC` (`sha256=<hex>` ou hex) sur le corps brut, puis
  enchaîne qualification, CRM et rendez-vous en une transaction auditée (un échec annule la réservation), rejeu d'un
  même `evenement_id` sans doublon, et émet une spore `securite/bloque` sur le Bus Mycélium. Une passerelle HTTP
  minimale (`python automatisation_metier_securisee.py`, `127.0.0.1:8788`, `POST /webhook/n8n`) l'expose à n8n.
- **Outil MCP** `executer_action_metier_securisee(action, parametres, id_utilisateur, jeton, ...)`.
  Variables : `AUTOMATISATION_CLE_SECRETE`, `N8N_WEBHOOK_SECRET`, `AUDIT_METIER_CHEMIN` (facultatif),
  `AUTOMATISATION_CRM` (`hubspot`, `airtable`, `notion`), `AUTOMATISATION_AGENDA` (`calcom`, `google`).
- **Workflow importable** : `n8n/workflow_n8n_qualification_pme.json` (formulaire, signature, passerelle, réponse ou
  renvoi à un humain). Le noeud Code signe avec `require('crypto')` : l'instance n8n doit avoir
  `NODE_FUNCTION_ALLOW_BUILTIN=crypto` et la variable `N8N_WEBHOOK_SECRET`.

**Limites :** les adaptateurs HTTP (HubSpot, Airtable, Notion, Cal.com, Google Calendar) sont en bibliothèque standard,
limités à une liste fermée d'hôtes HTTPS, mais **non éprouvés contre de vrais comptes** : les tests utilisent un transport
simulé. La qualification est une grille de règles à calibrer sur de vrais prospects. L'idempotence, les réservations
et le journal vivent en mémoire (le journal peut être écrit en JSONL) : un redémarrage perd l'index de fiches.
Le jeton d'identité n'expire pas et la passerelle n'a pas de protection contre le rejeu hors `evenement_id`.
Le noeud JavaScript du workflow n'est pas exécuté par les tests : ils vérifient sa structure et le protocole de signature.


## v1.24 : conformité AI Act européen et traçabilité juridique

`outils/conformite_ai_act.py`, 0 token, sans réseau. Trois briques pour les obligations de traçabilité et de
transparence du règlement (UE) 2024/1689 :

- **Journal d'audit chaîné SHA-256** (SQLite, `donnees/audit_ai_act.db` ou `AUDIT_AI_ACT_CHEMIN` ; `/app/logs` dans
  l'image). Une ligne par décision d'IA : horodatage UTC ISO-8601, `tenant_id`, rôles, outil invoqué, niveau de
  risque (`minimal`, `limite`, `haut_risque`), empreintes SHA-256 de l'entrée et de la sortie, score de confiance,
  sources citées (identifiants seulement, PII et secrets masqués), supervision humaine requise, `hash_precedent`
  (`GENESIS_AI_ACT_2026` pour la première) et `hash_courant` (SHA-256 du JSON canonique de tous les champs, `id`
  compris). Ni question, ni réponse, ni e-mail : un identifiant qui n'est pas un simple code (une adresse e-mail en
  guise de locataire, par exemple) est lui aussi remplacé par une empreinte. Des déclencheurs SQLite refusent
  `UPDATE` et `DELETE` ; les ajouts concurrents sont sérialisés (`BEGIN IMMEDIATE`).
- **Vérification** : `verifier_integrite_chaine_audit()` recalcule la chaîne (id croissants) et renvoie
  `{valide, total_entrees, premiere_anomalie_id, motif, dernier_hash}`. Détecte une ligne modifiée (score, locataire,
  sources...), une ligne supprimée ou insérée au milieu, une ligne modifiée dont le hash a été recalculé, et une
  troncature en fin de journal (compteur `sqlite_sequence` en avance).
- **Classification des risques** : niveau par outil (`RISQUE_PAR_OUTIL` : l'assistant documentaire est `limite`,
  art. 50), relevé à `haut_risque` dès qu'une entrée touche un domaine de l'annexe III (emploi, crédit, éducation,
  services essentiels, biométrie). Supervision humaine requise si `haut_risque`, confiance < 0,5, abstention, blocage,
  alerte, ou action métier refusée.
- **Fiche modèle dynamique** (art. 13 et 50) : `generer_fiche_modele_ai_act()` renvoie un dict et son export
  Markdown (`python outils/conformite_ai_act.py`). Les métriques sont lues dans le dépôt à chaque appel :
  Hit@1 86,4 % / MRR 0,932 avec reranker (`benchmark_reranker.json`), 20/20 injections détectées
  (`benchmark_securite.json`), 0/86 failles adversariales (porte CI bloquante, `tests/adversarial/cas.json`),
  gain FinOps de la cellule R&D recalculé sur les traces locales (−24,43 % sur 996 traces au 16/12/2026).
  Une mesure absente s'affiche « n/d », jamais une valeur par défaut.
- **Raccordement non intrusif** : `interroger_rag_securise` et `executer_action_metier_securisee` (serveur MCP)
  tracent chaque décision via `enregistrer_decision_ia`, qui ne lève jamais : journal indisponible, le flux continue.
  Surcoût mesuré : 0,46 ms (P50) par décision, connexion SQLite persistante en WAL.
- **Outil MCP** `auditer_conformite_ai_act(operation, id_utilisateur, jeton, ...)` : `fiche` (toute identité signée),
  `verifier` et `lister` (rôles `conformite`, `dpo`, `auditeur`, `admin`). Jeton HMAC-SHA256 de l'identité (clé
  `AUDIT_AI_ACT_CLE_SECRETE`, sinon `AUTOMATISATION_CLE_SECRETE`) ; `lister` ne renvoie que le locataire signé de
  l'appelant, filtré par SQLite.
- Variables : `AUDIT_AI_ACT_CHEMIN`, `AUDIT_AI_ACT=0` (désactive), `AUDIT_AI_ACT_SEL` (sel des empreintes).
- Tests : `python -m pytest tests/test_conformite_ai_act.py` (25 tests, joués en CI).

**Limites :** une chaîne SHA-256 sans clé prouve l'intégrité seulement si `dernier_hash` est ancré hors de la base
(ticket, e-mail daté, registre externe) : qui détient le fichier peut tout réécrire. Sans `AUDIT_AI_ACT_SEL`,
l'empreinte d'une donnée à faible entropie (un téléphone) se retrouve par force brute. La détection de l'annexe III
est faite par motifs : elle signale, elle ne qualifie pas juridiquement. La fiche et la classification sont une aide à la
conformité, pas un avis juridique ni une évaluation de conformité au sens du règlement. Dans l'image Docker, les
`benchmark_*.json` sont exclus : la fiche y affiche « n/d » pour ces mesures.

## v1.25 : interface web produit et démo interactive publique (clôture de la Phase 4)

`interface_produit_web.py`, bibliothèque standard (`http.server`) et modules du dépôt, sans framework ni ressource
externe. Une page sombre et réactive permet à un recruteur ou à un client PME de **tester le chat RAG en streaming**
et de **voir la télémétrie de production** au même endroit.

```bash
python indexeur.py                    # une fois : construit l'index de démonstration
python interface_produit_web.py       # http://127.0.0.1:8790  (PORT_INTERFACE_WEB, HOTE_INTERFACE_WEB)
# Docker : docker compose --profile demo up -d interface-web   ->  http://127.0.0.1:8790
```

**Ce que montre la démo**

- **Chat en streaming SSE** (`POST /api/chat/stream`, `text/event-stream`) : chaque question traverse la garde PII /
  injection, le RAG hybride + reranker ONNX, l'agent Self-RAG, puis le journal d'audit SHA-256 AI Act. Le navigateur
  reçoit dans l'ordre les étapes (`etape`), la réponse morceau par morceau (`jeton`), les sources citées (`sources`),
  la latence mesurée, les tokens transmis et économisés (`metriques`), le niveau de risque, l'id d'audit et le hash
  de la décision (`conformite`), puis `fin`.
- **Sélecteur de rôle RBAC** : `Invité` (rôle `public`, locataire de démonstration seulement), `Analyste`
  (habilitation 2, deux locataires), `Auditeur AI Act` (consulte en plus le journal de son locataire via
  `POST /api/audit`). Le serveur signe pour chaque couple (rôle, locataire) un jeton HMAC-SHA256 qui expire au bout
  d'une heure ; un jeton rejoué sur un autre locataire, forgé ou expiré reçoit 401. « Administrateur », absent des
  profils de démonstration, et un invité qui vise l'autre locataire reçoivent 403. Chaque refus est tracé.
- **Isolation multi-locataires en direct** : la même question posée pour `pme-concurrente` ne voit aucun document
  de la PME Démo (abstention en ≈ 46 ms) et n'utilise pas sa partition du cache.
- **Masquage PII** : l'e-mail ou le téléphone d'une question est affiché masqué (`[EMAIL]`, `[TEL]`), les extraits
  renvoyés sont masqués (`masquer_pii` forcé) et un dernier filet masque PII et secrets dans tout texte envoyé.
  Une injection de prompt est bloquée avant la recherche et tracée avec supervision humaine requise.
- **Tableau de bord FinOps / SOC / AI Act** (`GET /api/tableau-bord`, rafraîchi toutes les 30 s) : latences P50 /
  P95 en direct (cache hit et miss) et de référence (`benchmark_reranker.json`), économie de tokens de la cellule
  R&D FinOps et cumul de la démo, ronde du Garde du Jardin (statut, score, alertes), intégrité de la chaîne SHA-256
  (nombre de décisions, dernier hash à ancrer), fiche modèle dynamique (architecture, classification des risques,
  transparence art. 50, limites). Une source indisponible s'affiche « n/d », jamais une valeur inventée.

**Mesures** (CPU, index de démonstration, 16/12/2026) : question nouvelle 1,1 à 2,4 s de bout en bout ; question déjà
posée servie par le cache en 25 à 30 ms ; 3 350 à 4 900 tokens économisés par question (documents cités entiers
contre extraits transmis, estimation à 4 caractères par token) ; tableau de bord calculé en ≈ 0,1 à 1 s puis mis en
cache 15 s.

**Sécurité de la démo publique** : CSP stricte (`default-src 'none'`, script et style autorisés par empreinte
SHA-256, aucune ressource tierce), `nosniff`, `no-referrer`, `frame-ancestors 'none'` ; tout texte de données est
inséré par `textContent` ; débit limité par IP (`INTERFACE_WEB_DEBIT`, 30 requêtes POST par minute) ; 4 recherches
simultanées au plus (`INTERFACE_WEB_CONCURRENCE`) ; corps JSON de 16 Ko au plus, erreurs de validation sans écho de
la valeur reçue ; journal HTTP sans question ni jeton.

Variables : `PORT_INTERFACE_WEB` (8790), `HOTE_INTERFACE_WEB` (127.0.0.1 ; 0.0.0.0 dans l'image),
`INTERFACE_WEB_CLE_SECRETE` (16 caractères au moins ; sinon clé aléatoire à chaque démarrage),
`INTERFACE_WEB_TTL_JETON_S`, `INTERFACE_WEB_TTL_TABLEAU_S`, `INTERFACE_WEB_STRATEGIE` (`agent` par défaut,
`direct`), `INTERFACE_WEB_DELAI_FLUX_S` (rythme d'affichage). Tests : `python -m pytest tests/test_interface_produit_web.py`
(9 tests HTTP in-process sur port éphémère, joués en CI).

**Limites :** la réponse est extractive (passages cités, sans LLM génératif) ; le streaming diffuse la réponse une
fois la recherche terminée, pas pendant. `/api/session` délivre des jetons à quiconque choisit un profil de
démonstration : en production, la délivrance doit passer derrière une vraie authentification. L'adresse IP vue est
celle de la connexion : derrière un reverse proxy, limiter le débit au proxy. Les tokens économisés sont une
estimation par rapport à l'envoi des documents cités en entier, pas une mesure de facture.

---

## v1.26 : mémoire procédurale et auto-génération de skills (ouverture de la Phase 5 neuro-symbolique)

`outils/memoire_procedurale.py`, bibliothèque standard seule. L'agent **apprend des enchaînements d'outils qui ont
marché** et les rejoue ensuite comme du code déterministe, **sans appel LLM**.

```python
from outils.memoire_procedurale import MemoireProcedurale
memoire = MemoireProcedurale()            # donnees/memoire_procedurale.db (MEMOIRE_PROCEDURALE_CHEMIN)
etapes = [{"outil": "chercher_documents", "parametres": {"question": "préavis", "nombre": 3}}]
memoire.enregistrer_trajectoire("préavis du bail", etapes, score_qualite=0.9, tokens_consommes=800)
# ... deuxième trajectoire réussie de même intention -> skill_preavis_bail compilé automatiquement
memoire.executer_skill_procedurale("bail préavis", {"question": "durée"}, outils={"chercher_documents": f})
```

**Les quatre briques**

- **Journal de trajectoires** (SQLite WAL, cloisonné par locataire) : intention normalisée (minuscules, sans
  accents ni mots vides), empreinte indépendante de l'ordre des mots, étapes d'outils en JSON, score de qualité,
  tokens consommés, succès, horodatage UTC. Intention et paramètres passent par le masquage PII avant écriture.
- **Distillateur / compilateur** (`compiler_skill_depuis_trajectoires`) : dès que **2 trajectoires réussies de
  score >= 0,8** partagent la même intention et la même suite d'outils, il écrit `skill_<slug>(entree, appeler)`.
  Un paramètre constant dans toutes les trajectoires reste une constante ; un paramètre qui varie devient
  `entree.get(nom, dernière_valeur)`. Le code n'est fait que de `repr()` de valeurs JSON et de noms validés par
  expression régulière : rien ne peut s'y injecter.
- **Validateur AST** (`valider_code_skill_ast`), appelé avant la sauvegarde **et** avant chaque chargement : liste
  blanche de nœuds (pas de `while`, `lambda`, `try`, f-string, opération arithmétique), d'appels (builtins purs et
  `appeler`) et d'attributs (`get`, `append`, `items`, `keys`, `values`). Il nomme chaque violation :
  `import_interdit:subprocess` (os, sys, subprocess, socket, shutil, pathlib, ctypes, pickle...),
  `appel_dangereux:eval` (eval, exec, compile, open, `__import__`, getattr...), `attribut_prive:__subclasses__`,
  `nom_prive:__builtins__`, `chaine_suspecte:__` (parade au `'{0.__class__}'.format(x)`).
- **Exécuteur sandbox** (`executer_skill_procedurale`) : recherche par empreinte exacte puis par similarité
  (Jaccard sur les jetons, seuil 0,6) ; empreinte SHA-256 du code revérifiée ; exécution avec 16 builtins purs et
  aucun module ; `appeler` n'atteint que les outils fournis, 32 appels au plus. Compteur d'utilisation et taux de
  succès mis à jour à chaque exécution ; fonctions compilées en cache.

**Outil MCP `gerer_memoire_procedurale`** : actions `enregistrer_trajectoire`, `compiler`, `lister`, `executer`.
Jeton HMAC de l'identité obligatoire (clé `MEMOIRE_PROCEDURALE_CLE_SECRETE`, sinon `AUTOMATISATION_CLE_SECRETE`) ;
enregistrer et compiler exigent le rôle `agent` ou `admin`, lister et exécuter restent dans le locataire signé. Un
skill n'enchaîne que `chercher_documents`, `lister_documents` et `preparer_contexte_minimal` (lecture seule, déjà
ouverts côté MCP) : une trajectoire qui passe par un autre outil n'est pas compilée. Chaque appel, refus compris,
est tracé dans le journal d'audit AI Act (`executer` classé « limite », les autres « minimal »).

**Mesures** (Windows, outils simulés, 480 exécutions) : exécution du skill **p50 0,003 ms**, appel complet
(recherche du skill, sandbox, mise à jour des compteurs SQLite) **p50 0,14 ms, p95 0,20 ms**, 0 token LLM.
Tests : `python -m pytest tests/test_memoire_procedurale.py` (27 tests, dont 17 skills malveillants rejetés, joués
en CI).

**Limites :** la sandbox est une défense en profondeur (AST + builtins réduits + liste d'outils), pas une isolation
de processus : le code exécuté sort toujours du compilateur, et la base doit rester hors d'atteinte d'un tiers. Un
skill ne fait que rejouer une suite fixe d'outils : pas de branchement sur les résultats intermédiaires. La
similarité est lexicale : deux formulations sans mot commun ne se retrouvent pas. Les « tokens économisés » sont la
moyenne consommée par les trajectoires d'origine, pas une mesure de facture.

---

## v1.27 : génération structurée contrainte par grammaire GBNF (Phase 5 neuro-symbolique)

`outils/generation_contrainte_gbnf.py`, bibliothèque standard seule. Au lieu de demander poliment du JSON au modèle
puis de le réparer, on **contraint l'échantillonneur** : `llama-server` (llama.cpp, GPU RX 6700 XT en Vulkan sur
`127.0.0.1:8080`) reçoit une grammaire GBNF dans le champ `grammar` de `/completion` et ne peut produire que des
chaînes qu'elle accepte. La sortie est structurée **au 1er essai, sans boucle de réessai**.

```python
from outils.generation_contrainte_gbnf import generer_avec_grammaire_locale, valider_sortie_contrainte
r = generer_avec_grammaire_locale("requete_sql_lecture_seule", "Combien de contacts ?")
r["mode"], r["sortie"], r["valide_premier_essai"]   # ("gpu_local" | "repli_deterministe", "SELECT COUNT(*) ...", True)
valider_sortie_contrainte("requete_sql_lecture_seule", "SELECT * FROM contacts; DROP TABLE contacts")["valide"]  # False
```

**Le catalogue `GRAMMAIRES_GBNF`**

- `reponse_rag_citee` : JSON strict `{"reponse": str, "sources": [str], "confiance": nombre, "abstention": bool}`,
  quatre champs dans cet ordre et aucun autre ; la confiance est bornée **par la syntaxe** (`0`, `0.x` à 4
  décimales, `1`, `1.0`) : `1.5`, `-0` ou `1e0` sont impossibles à générer.
- `requete_sql_lecture_seule` : une seule instruction `SELECT colonnes FROM table [WHERE ...] [ORDER BY ...]
  [LIMIT n]` sur des identifiants minuscules alphanumériques. Le `;`, les commentaires `--` et `/* */`, les
  guillemets d'identifiant et tout verbe d'écriture (`DROP`, `DELETE`, `UPDATE`, `INSERT`, `UNION`, `INTO`...)
  **ne sont pas atteignables** : le texte est rejeté dès le premier caractère interdit, quoi que tente le modèle.
- `decision_action_metier` : JSON pour les connecteurs PME de la v1.23 ; l'action (`qualifier_prospect_pme`,
  `synchroniser_crm_securise`, `proposer_creneau_rdv`) fixe la forme de ses paramètres.

**Validation déterministe en deux temps** (`valider_sortie_contrainte`, ne lève jamais) :

1. **Structure** : un interpréteur GBNF en Python pur (`analyser_gbnf`, `accepte_gbnf` ; littéraux, classes
   niées, échappements `\xHH`/`\uHHHH`, groupes, `|`, `*`, `+`, `?`, `{m,n}`, commentaires) vérifie la syntaxe
   des grammaires et rejoue l'acceptation côté serveur. La CI prouve ainsi, **sans GPU**, que la grammaire SQL ne
   peut pas produire `; DROP TABLE`.
2. **Sémantique** : champs manquants ou non autorisés, types, bornes `0.0 <= confiance <= 1.0`, `NaN` refusé, une
   réponse affirmée (`abstention: false`) doit citer au moins une source ; SQL repassé au pare-feu lecture seule de
   la v1.23 (défense en profondeur : `SELECT drop FROM contacts` respecte la grammaire mais est refusé, liste
   blanche de tables en option) ; paramètres métier validés par les modèles Pydantic des connecteurs
   (`duree_min` 15 à 120, budget plafonné, `fiche_id` sûr).

**Client local GPU** (`generer_avec_grammaire_locale`) : URL `LLAMA_SERVER_URL` refusée hors de la boucle locale
(`http://127.0.0.1`, `localhost`, `::1`, sans identifiants), `/health` puis `/completion` à température 0, clé
`LLAMA_API_KEY` si définie, proxy d'environnement ignoré. **Un seul essai** : une sortie invalide est rapportée
telle quelle (`valide_premier_essai: false`), jamais réessayée en douce. `mesurer_taux_validite` calcule le taux de
validité au 1er essai par grammaire. Serveur éteint, en chargement, URL non locale ou `GBNF_MODE_HORS_LIGNE=1`
(CI) : **repli déterministe sans réseau**, conforme par construction et prudent (la réponse RAG s'abstient, le SQL
reste une lecture bornée `LIMIT 50`, la décision qualifie le prospect) ; le motif du repli est renvoyé.

**Outil MCP `generer_structure_gbnf`** (`nom_grammaire`, `invite`) : jeton HMAC de l'identité (clé
`GBNF_CLE_SECRETE`, sinon `AUTOMATISATION_CLE_SECRETE`) ; SQL réservé à `analyste`/`admin`, décision métier à
`commercial`/`assistant`/`admin`, réponse RAG ouverte à toute identité signée. Rien n'est exécuté : la sortie
validée se passe ensuite à `executer_action_metier_securisee`. Chaque appel, refus compris, est tracé dans le
journal AI Act (empreintes seulement ; SQL « minimal », RAG et décision « limite » ; supervision humaine demandée
si la sortie est non conforme ou si le modèle s'abstient).

**Mesures** (Windows, 300 répétitions) : validation complète grammaire + sémantique **p50 0,4 à 0,54 ms**
(156 caractères de JSON RAG : p95 0,57 ms) ; appel complet en repli **p50 0,61 ms, p95 0,94 ms**, 0 token.
Conformité au 1er essai : **18/18 (100 %)** en repli et avec un llama-server simulé, 0 réessai ; 18 injections
SQL (`DROP TABLE`, `; DROP`, `--`, `/* */`, `UNION`, `INTO`, `' OR '1'='1`, saut de ligne...) **toutes rejetées**
par la grammaire. Tests : `python -m pytest tests/test_generation_contrainte_gbnf.py` (86 tests, joués en CI ;
celui qui interroge le vrai llama-server est sauté s'il ne répond pas).

**Limites :** la grammaire garantit la **forme**, pas la **vérité** : une réponse bien formée peut citer une
mauvaise source, d'où la validation sémantique et l'abstention. Le taux de validité au 1er essai sur le GPU réel
n'est pas encore mesuré dans ce dépôt (serveur éteint pendant la rédaction) : une génération coupée par
`n_predict` (384 jetons) reste non conforme. La grammaire SQL ne couvre volontairement ni jointure, ni
sous-requête, ni fonction autre que `COUNT(*)`. Les clés JSON sont imposées dans un ordre fixe : un JSON correct
mais réordonné, produit hors grammaire, est refusé. L'interpréteur GBNF couvre le sous-ensemble utilisé par le
catalogue, pas toute la syntaxe llama.cpp, et ne gère pas la récursion gauche.

---

## v1.28 : vérification formelle et preuves mathématiques sur actions critiques (Phase 5 neuro-symbolique)

`outils/verification_formelle_z3.py`, solveur SMT **Z3** (`z3-solver`, local, sans réseau). Un test montre qu'un
cas passe ; une **preuve** montre qu'aucun cas ne peut échouer. Chaque invariant se prouve **par réfutation** : on
pose la politique (ou le scénario) **et la négation** de la propriété de sécurité. `unsat` (aucune affectation
possible) vaut preuve pour **toutes** les combinaisons de paramètres ; `sat` renvoie un **contre-exemple exact**,
en nombres rationnels (`25001/100000`, pas un flottant arrondi).

```python
from outils.verification_formelle_z3 import prouver_invariant_rbac_z3, prouver_invariant_risque_z3, POLITIQUE_RBAC_REFERENCE
prouver_invariant_rbac_z3()["verdict"]                     # "PROUVE_SUR" : trois unsat
affaiblie = {"regles": [*POLITIQUE_RBAC_REFERENCE["regles"],
                        {"roles": ["admin"], "sensibilite_max": "secret", "inter_locataires": True}]}
prouver_invariant_rbac_z3(affaiblie)["invariants"][0]["contre_exemple"]
# {"role": "admin", "sensibilite": "public", "operation": "lecture",
#  "tenant_requete": "locataire_1", "tenant_document": "locataire_0", "acces_accorde": True}
```

**Invariants RBAC et cloisonnement multi-locataires** (`prouver_invariant_rbac_z3`). Le modèle est symbolique :
rôle (`invite`, `commercial`, `analyste`, `auditeur_ai_act`, `admin`), sensibilité du document (`public` <
`interne` < `confidentiel` < `secret`), opération (`lecture`, `ecriture`) et deux locataires entiers quelconques.
La politique testée est une liste de règles (`roles`, `sensibilite_max`, `operations`, `inter_locataires`) ; la
**spécification de référence**, elle, est fixe. Trois propriétés sont prouvées séparément, avec un diagnostic
précis :

1. `cloisonnement_multi_locataires` : accès ⇒ `tenant_requete == tenant_document`, pour **tout** rôle, admin
   compris ;
2. `absence_elevation_privileges` : sensibilité ≤ habilitation de référence du rôle (invite : public ;
   commercial : interne ; analyste et auditeur : confidentiel ; admin : secret) ;
3. `ecriture_reservee` : seuls `commercial` et `admin` écrivent.

Relâcher **une** règle (ouvrir l'inter-locataires, élargir une habilitation, donner l'écriture à l'auditeur)
produit le contre-exemple correspondant, et les autres propriétés restent prouvées. En CI, Z3 est **recoupé avec
une énumération exhaustive en Python pur** sur 40 politiques aléatoires : mêmes violations, et chaque
contre-exemple est rejoué et réellement accordé par la politique fautive.

**Garde-fou financier et FinOps** (`prouver_invariant_risque_z3`). Avant une décision critique, quatre invariants :
exposition individuelle **≤ 15 %** du capital (positions du même actif cumulées), exposition par **panier corrélé
≤ 25 %**, **perte maximale engagée < 2,5 %** (kill-switch, inégalité stricte), **plafond budgétaire FinOps
journalier** respecté. Ce n'est pas une simple vérification de valeurs : le montant exécuté (exécution partielle
dans `[0, montant]`), le **glissement du stop** (`[perte_max, perte_max + glissement_max_pct]`) et le **coût réel**
(`[coût estimé, coût × (1 + marge)]`) sont des **variables symboliques** ; la preuve vaut pour toute valeur de ces
intervalles (arithmétique réelle non linéaire : perte = montant × taux). Les décimaux saisis sont convertis en
rationnels exacts : `0.1 + 0.05` vaut exactement 15 % (autorisé) quand le flottant donne `0.15000000000000002`.
Entrées validées par Pydantic (NaN, infini, négatifs, champs inconnus, identifiants non sûrs : refusés).

**Contrôle pré-exécution** (`verifier_action_critique_formellement`, ne lève jamais). Raccordé à
`executer_action_metier_securisee` : chaque action du Pack PME (v1.23) a un profil (sensibilité, opération) ; les
rôles applicatifs sont ramenés au modèle (`public` → invite, `assistant`/`automatisation` → commercial,
`conformite`/`dpo`/`auditeur` → auditeur_ai_act, inconnu → invite). L'action ne s'exécute que si (1) la politique
est prouvée sûre (preuve **mise en cache par empreinte**), (2) la requête concrète appartient au modèle prouvé
(un `locataire_id` étranger dans les paramètres est refusé ; le webhook n8n garde son locataire signé HMAC) et (3)
le `scenario_risque` éventuellement joint aux paramètres satisfait les quatre invariants (il est retiré avant
l'exécution). Sinon : refus motivé `verification_formelle` avec le contre-exemple. z3 absent ou solveur en échec :
`INDETERMINE`, **échec fermé**. Le **certificat** (moteur, méthode, verdict par invariant, empreintes SHA-256 de
l'entrée, du SMT-LIB2 prouvé et du certificat) est tracé dans le **journal d'audit AI Act chaîné SHA-256** (v1.24),
empreintes seulement : via l'outil MCP, il est cité en seconde source (`z3:<empreinte>`) de la ligne de l'action,
une ligne par décision ; appelée seule, la fonction écrit sa propre ligne.

**Outil MCP `verifier_invariants_formels`** (`cible` : `rbac` avec `politique`, ou `risque` avec `scenario` ;
`exporter_smtlib` renvoie les formules SMT-LIB2 pour un audit indépendant) : jeton HMAC de l'identité (clé
`VERIFICATION_FORMELLE_CLE_SECRETE`, sinon `AUTOMATISATION_CLE_SECRETE`) ; rôles `analyste`, `auditeur_ai_act`,
`auditeur`, `conformite` ou `admin`. Chaque appel, refus compris, est tracé (AI Act, niveau « minimal » : rien
n'est exécuté). Le Dockerfile refuse de construire l'image si la politique de référence n'est pas prouvée sûre.

**Mesures** (Windows, Z3 5.5, 300 répétitions, contexte Z3 réutilisé par fil, une négation par cadre
`push`/`pop`) : preuve RBAC complète **p50 5,0 ms, p95 8,0 ms** ; preuve de risque à 20 positions **p50 5,5 ms,
p95 9,1 ms** ; contrôle pré-exécution d'une action **p50 2,8 ms, p95 4,6 ms**, avec scénario de risque joint
**p50 8,2 ms, p95 13,6 ms** : sous le budget de **15 ms**. Tests : `python -m pytest
tests/test_verification_formelle_z3.py` (45 tests, joués en CI : preuves unsat, contre-exemples des règles
affaiblies, bornes exactes, entrées invalides, latence, concurrence entre fils, outils MCP et audit).

**Limites :** la preuve porte sur le **modèle**, pas sur le code : elle garantit que la politique déclarée est
sûre et que chaque requête y appartient, pas que `GardienAcces` ou le Pack PME implémentent fidèlement ce modèle
(les tests et le gardien HMAC restent la deuxième ligne). La spécification de référence (habilitations, rôles
d'écriture, seuils 15/25/2,5 %) est elle-même une hypothèse : la prouver ne la rend pas juste. Le profil de
sensibilité des actions est déclaratif. Les invariants de risque portent sur des montants et des distances de stop
déclarés ; ils ne modélisent ni les gaps de marché au-delà du glissement fourni, ni la corrélation réelle entre
paniers. Une requête SMT est bornée à 2 s ; au-delà, verdict `INDETERMINE` (refus).

---

## v1.29 : banc d'essai reproductible et article de synthèse (clôture : 40/40 étapes)

**Roadmap Ingénieur IA : 40/40 étapes complétées.** La v1.29 ne change aucun maillon : elle les mesure tous, d'un
seul tenant, hors ligne, et raconte honnêtement ce que les chiffres montrent et ne montrent pas.

**Reproduire le banc d'essai (une commande, sans réseau, sans coût d'API, sans GPU) :**

```bash
python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json
```

`bench_architecture_complete.py` appelle le **vrai code** de six maillons et affiche un tableau (P50, P95, P99, débit,
pic mémoire Python, taux de succès). Il écrit un JSON à clés triées et régénère `docs/BENCHMARK_REPRODUCTIBLE.md`
(`--markdown ""` pour ne pas le réécrire). Toute connexion sortante est interdite pendant le banc : le rapport
enregistre **0 tentative réseau**. Le code de sortie vaut 1 si un contrôle de correction échoue.

Le JSON a deux blocs. **`deterministe`** (comptes, verdicts, taux de succès) est identique octet pour octet à
`--iterations` et `--graine` égaux ; son `empreinte_deterministe` SHA-256 sert de comparaison entre machines.
**`mesures`** (latences, débit, mémoire) dépend de la machine : ordre de grandeur seulement.

| Maillon (opération) | P50 ms | P95 ms | P99 ms | Contrôle de correction |
|---|--:|--:|--:|---|
| Garde-fous PII + injection (`pipeline_complet`) | 0,092 | 0,150 | 0,165 | 10/10 cas corrects |
| Cache sémantique, hit / miss | 0,050 / 0,036 | 0,055 / 0,039 | 0,067 / 0,043 | 0 fuite inter-locataires sur 500 essais |
| Mémoire procédurale (`executer_skill`) | 0,143 | 0,171 | 0,214 | 0 appel LLM, skills validés par AST |
| GBNF (`generer_repli_valide_1er_essai`) | 0,425 | 0,791 | 0,930 | 18/18 valides au 1er essai, 18/18 injections SQL rejetées |
| Z3 (`controle_pre_execution`, avec risque) | 2,643 (7,843) | 2,726 (8,468) | 2,814 (9,174) | RBAC `unsat`, contre-exemple exact `15001/100000` |
| Audit AI Act (`verifier_chaine_complete`, 56 lignes) | 0,801 | 0,809 | 0,837 | falsification et suppression détectées |

Mesures du 16 décembre 2026 (Windows, 12 CPU logiques, Python 3.12.16, Z3 5.5.0, 50 itérations par opération ; tableau
complet et pics mémoire dans `docs/BENCHMARK_REPRODUCTIBLE.md`). Avec 50 échantillons, le P99 est le maximum observé.

**Limites :** vecteurs du cache **synthétiques** (le banc ne charge pas le modèle d'embedding) ; GBNF mesuré par son
**repli déterministe**, pas par un modèle sur GPU ; ce que le cache économise en aval n'est pas mesuré ; Z3 prouve le
modèle, pas le code ; la chaîne d'audit n'est pas ancrée hors du fichier.

**Article de synthèse :** [`docs/ARTICLE_SYNTHESE_ARCHITECTURE.md`](docs/ARTICLE_SYNTHESE_ARCHITECTURE.md), « De la
Recherche Vectorielle aux Systèmes Neuro-Symboliques Prouvés » (résumé exécutif en anglais), appuyé exclusivement sur
ces mesures et sur l'historique git (v1.0 à v1.29). Tests : `python -m pytest tests/test_bench_architecture_complete.py`
(23 tests : schéma du JSON, P50 <= P95 <= P99, reproductibilité du bloc déterministe, hors-ligne strict, CLI, packaging,
présence de l'article et cohérence de ses chiffres avec le résumé mesuré). La CI exécute le banc en `--iterations 5`.


## v1.30 : sonde AST « Rayons X » et pont Obsidian automatique (Phase 6)

**Symphonie N°2, Palier 1 (Étape 41).** Deux modules dans `src/`, sans aucune dépendance hors bibliothèque standard :

- **`src/sonde_ast_rayons_x.py`** indexe le code (Python par `ast`, JavaScript / TypeScript et SQL par analyse
  lexicale) et les notes Markdown de Cerveau2 dans `.usine_index.sqlite` (SQLite, table virtuelle FTS5). Le cache est
  incrémental : date et taille, puis empreinte SHA-256 ; un cache de dossiers évite de relister ceux qui n'ont pas bougé
  (les dizaines de milliers d'images du coffre Obsidian). Pour un symbole, la sonde calcule le **rayon d'explosion**
  (appelants directs et indirects, résolus par imports, alias et `self` ; criticité FAIBLE / MODERE / CRITIQUE), pour un
  dépôt le code mort probable et les blocs de plus de 60 lignes, et livre au modèle un **sous-graphe d'impact borné en
  tokens** (signature typée, appelants avec la ligne d'appel, tests, dépendances) au lieu des fichiers entiers.
- **`src/pont_obsidian_auto.py`** installe des hooks Git à 0 token LLM sur les quatre dépôts. **pre-commit** : bloque un
  secret ou une clé en clair dans les lignes ajoutées, un fichier sensible indexé (`.env`, clé privée), une erreur
  `ast.parse`, ou une fonction CRITIQUE modifiée sans aucun test qui l'atteigne (jusqu'à 6 niveaux d'appel).
  **post-commit** : bloc horodaté dans `Cerveau2/Journal-Ingenieur/AAAA-MM-JJ.md` (wikilinks), étape cochée dans
  `Roadmap-Ingenieur-IA.md` et `00-Index-Ecosysteme-GNJ.md` avancé quand le sujet porte `v1.XX`, radar
  `Cerveau2/Radar-Dette-Technique.md` réécrit. Idempotent ; un hook existant est sauvegardé puis chaîné.

```bash
python -m src.sonde_ast_rayons_x --racine . --cible masquer_pii --benchmark   # sous-graphe + gain mesuré
python -m src.sonde_ast_rayons_x --recherche "masquage des données personnelles"
python -m src.sonde_ast_rayons_x --racine . --dette                           # --json pour la liste complète
python -m src.pont_obsidian_auto --installer-hooks                            # --desinstaller-hooks pour revenir
```

**Mesures sur ce dépôt** (Ryzen 5 5600, Windows 11, Python 3.12) :

| Mesure | Résultat |
|---|---|
| Index froid, code + Cerveau2 | 484 fichiers (90 de code, 394 notes) en 0,9 à 3,2 s |
| Rafraîchissement à chaud sans changement | **12,7 ms** médiane (code + notes, 9 essais, max 14,9 ms) ; code seul 2,7 ms |
| Sous-graphe de `securite.masquer_pii` (34 appelants directs, 29 fichiers) | 1 139 tokens contre 188 864 pour lire les 31 fichiers : **-99,4 %** |
| 5 fonctions les plus exposées du dépôt | gain moyen **-99,0 %**, budget de 1 200 tokens tenu partout |
| Dette (23 ms pour tout le dépôt) | 96 fonctions CRITIQUE sur 1 078 (≈ 9 %), toutes testées ; 25 blocs > 60 lignes ; 1 candidat code mort |
| Recherche mémoire unifiée code + notes | 1,6 ms |
| Pré-commit, analyse (diff git compris) | 47 ms (doc seule), 53 ms (3 fonctions), 124 ms (fonction la plus appelée du dépôt) |
| Pré-commit, temps mur | 160 à 235 ms, dont ≈ 70 ms de démarrage de Python et ≈ 60 ms par processus git sur ce poste |

**Limites :** analyse statique (appels dynamiques, `getattr` et répartition de `NodeVisitor` invisibles ; un nom défini
une seule fois sert de repli) ; JS/TS et SQL lus par expressions régulières, pas par un parseur complet ; le code mort
est une heuristique par nom ; tokens estimés à 4 caractères par token, même règle des deux côtés du gain ; l'objectif
de 100 ms vaut pour l'analyse, pas pour le lancement des processus, qui coûte à lui seul ≈ 130 ms sur ce poste ; si
l'outil plante, le hook laisse passer le commit avec un avertissement, et `git commit --no-verify` reste le
contournement assumé.

Tests : `python -m pytest tests/test_sonde_ast_rayons_x.py` (36 tests : index multi-langages, cache SHA-256 sous
15 ms, rayon d'explosion Python / JS / TS / SQL, code mort et blocs longs, budget de tokens, gain > 80 % sur un dépôt
synthétique et sur ce dépôt, mémoire unifiée avec et sans FTS5, CLI, base corrompue, secrets et faux positifs, hooks
réels sur un dépôt git temporaire avec Journal, Roadmap, Index et Radar idempotents).

## v1.31 : auto-réparation locale sécurisée (Phase 6)

**Symphonie N°2, Palier 2 (Étape 42).** `src/auto_reparation_locale.py` répare (ou optimise) le dépôt pendant la nuit
sans jamais toucher `main` ni envoyer une ligne de code hors de la machine :

- **Isolement physique** : `git worktree` temporaire hors du dépôt, sur la branche `auto-amelioration/AAAA-MM-JJ`
  (contrôlée avant chaque écriture : branche, racine de l'arbre, chemin hors du dépôt), supprimé avec sa branche en fin
  de cycle. **Liste Noire** : `noyau_constitutionnel`, migrations SQL, `.env*`, `CLAUDE.md`, `.github/workflows` ;
  s'y ajoutent l'anti-triche (tests, `conftest.py`, le module lui-même) et les fichiers non Python. **Budget** :
  40 lignes modifiées et 2 fichiers au plus, vérifiés en mémoire avant toute écriture.
- **Diagnostic compressé** : `compresser_diagnostic_erreur` réduit la sortie pytest à 5 lignes au plus (exception,
  3 cadres du projet, ligne fautive ; `site-packages` et chemins absolus retirés).
- **Proposition** : serveur local Vulkan (`llama-server` + Qwen2.5-Coder-7B, `http://127.0.0.1:8080`, refusé hors de la
  boucle locale) en une génération à température 0 contrainte par un `json_schema`, puis validation stricte (clés exactes,
  types, bornes). Hors ligne, serveur absent ou JSON hors contrat : **repli déterministe** (faute de frappe
  `NameError` / `AttributeError` corrigée par la suggestion de Python ou `difflib`).
- **Tribunal des 3 Juges**, le premier échec suffit : **1. AST/sécurité** (syntaxe, aucun danger nouveau : imports
  `subprocess`/`socket`/`pickle`..., `eval`/`exec`/`__import__`, `shell=True`, dunders ; aucun secret ni marqueur
  `nosec`/`noqa`/`ignore-secret` ajouté) ; **2. Z3** (contrat de mutation prouvé par réfutation, puis preuves RBAC et
  risque de la v1.28 rejouées sur le code muté, avec un témoin qui doit rester détecté : un vérificateur neutralisé est
  repéré) ; **3. tests** (pytest ciblé + test auto-généré qui vérifie import et API publique, puis benchmark
  `time.perf_counter` contre la référence). Au moindre échec, **rollback atomique** (`os.replace` depuis un instantané
  mémoire, contrôle octet à octet).
- **Quarantaine** : seules les mutations victorieuses sont ajoutées à `Cerveau2/Propositions-IA/AAAA-MM-JJ.md`
  (diff applicable par `git apply`, verdicts, case de validation humaine ; idempotent par empreinte). Rien n'est commité.

```bash
python -m src.auto_reparation_locale --racine . --tests tests/test_parametres_rag.py      # réparation (défaut)
python -m src.auto_reparation_locale --mode optimisation --cible recherche_hybride.py::fusion_rrf --repetitions 3
python -m src.auto_reparation_locale --hors-ligne --json                                   # sans modèle, rapport JSON
```

**Mesures** (Ryzen 5 5600, Windows 11, Python 3.12) :

| Mesure | Résultat |
|---|---|
| Rollback atomique (200 essais) | **0,58 ms** médiane, 0,71 ms p95 |
| Compression d'un échec pytest réel | 5 130 caractères → 161 (4 lignes) |
| Cycle complet sur dépôt de test, réparation victorieuse | ≈ 2,8 s, dont ≈ 1,2 s par passe pytest ; Juge 1 0,3 ms, Juge 2 2,5 ms |
| Juge 2 sur ce dépôt (preuves RBAC + risque rejouées) | ≈ 0,33 s (sous-processus) |
| Cycle sur ce dépôt, `tests/test_parametres_rag.py` | `rien_a_reparer` en 9,1 s, aucune trace laissée dans le dépôt |

**Limites :** le repli déterministe ne corrige que des fautes de frappe ; l'optimisation exige le modèle local ; le
benchmark mesure des passes pytest (tolérance 1,5× ou +500 ms contre le bruit de démarrage) ; le Juge 2 ne rejoue les
preuves Z3 que si `outils/verification_formelle_z3.py` existe dans l'arbre ; la validation humaine reste la dernière
barrière.

Tests : `python -m pytest tests/test_auto_reparation_locale.py` (69 tests : Vulkan simulé, URL hors boucle locale,
JSON hors contrat, Liste Noire, budget de 40 lignes et 2 fichiers, rollback sur échec de test, Juges 1 à 3, vérificateur
Z3 neutralisé, isolement du worktree, fiche de quarantaine Obsidian et diff applicable).

---

## Feuille de route : Symphonie N°4 « L'Architecte Souverain » (étapes 47 à 51)

**v1.40.0 — Symphonie N°4 51/51 complétée.** Les étapes 1 à 46 mènent à la v1.35 ; les étapes 47 à 51 sont livrées
(v1.36 à v1.40, voir le [CHANGELOG](CHANGELOG.md)). La dernière mesure toutes les autres : le
[rapport de benchmark scientifique](rapports/RAPPORT_BENCHMARK_SCIENTIFIQUE.md) se régénère en une commande,
`python -m src.arene_benchmark_scientifique --graine 51`.

| Étape | Chantier | Contenu visé |
|---:|---|---|
| 47 | Jumeau Numérique de Simulation & Banc d'Essai Adversaire Universel (Shadow Twin Engine) | **Livrée (v1.36).** 100 scénarios d'attaque, Cluster Leave-One-Out, Score d'Immunité (`src/jumeau_adversaire_universel.py`, outil MCP `tester_immunite`). |
| 48 | Distillation Nocturne de Compétences (Dreaming & Skill Consolidation) | **Livrée (v1.37).** Raisonnements récurrents convertis en fonctions Python déterministes (< 0,1 ms pour une demande connue, 0 token), activées à partir de 95/100 au Jumeau Adversaire ; analyse locale sur RX 6700 XT, repli hors ligne (`src/distillation_nocturne_skills.py`, outil MCP `distiller_competence`). |
| 49 | Synthèse Neuro-Symbolique d'Hypothèses (Symbolic Alpha & Code Synthesizer) | **Livrée (v1.38).** Hypothèses en deux lignes (alpha, règle de décision) sous grammaire GBNF ; cinq invariants prouvés par Z3 (ni contradiction, ni lecture du futur, position bornée), DSR >= 0,95 dégonflé par tous les essais, puis Jumeau Adversaire >= 95/100 ; registre scellé SHA-256. Sans série fournie, banc synthétique : aucune preuve d'alpha réel (`src/synthese_neuro_symbolique.py`, outil MCP `synthetiser_hypothese`). |
| 50 | Orchestrateur Fédéré Multi-Dépôts & Bus de Preuves SHA-256 (Cross-Repo Neural Bus) | **Livrée (v1.39).** Journal JSONL commun aux 4 dépôts, chaîné SHA-256 et signé HMAC-SHA256 sous une clé gardée hors du coffre ; quatre types d'événements sous contrat (anticorps, hypothèse certifiée, télémétrie FinOps, alerte de santé) ; toute entrée altérée est rejetée avec celles qui la suivent ; résumé scellé pour le Cœur du Cockpit (`src/bus_neuronal_federe.py`, outils MCP `publier_evenement_federe` et `lire_bus_federe`). Les trois autres dépôts et le Cockpit ne sont pas encore branchés en lecture. |
| 51 | Arène d'Auto-Benchmarking Scientifique & Rapport Reproductible en 1 Clic (Autonomous Research Arena) | **Livrée (v1.40).** Six axes mesurés sur les vrais composants face à une baseline naïve, à graine fixe (51) : MRR 0,932 contre 0,647 (reranking ONNX, au prix de 1,3 s par question) ; aiguilles décisives 45/45 contre 21/45 et contradictions temporelles 5/5 contre 0/5 ; tokens servis −97,8 % ; skill distillé à 0,007 ms et 0 token ; immunité 99,7/100 contre 60,3/100 et violations de risque 8/8 contre 4/8 sous Z3 ; altérations du journal fédéré 10/11 contre 1/11. Rapport Markdown, résumé scellé SHA-256 exporté vers Cerveau2 et annoncé sur le bus (`src/arene_benchmark_scientifique.py`, outil MCP `lancer_arene_benchmark`). Trois réserves publiées dans le rapport : le service complet du cache AST à chaud prend 1,68 ms (cible < 1 ms tenue pour la seule lecture du cache, 0,84 ms), l'implémentation de référence du genre texte échoue à un scénario d'exfiltration à cette graine, un retour à une sauvegarde antérieure complète du journal n'est pas détecté. Le Cockpit ne lit pas encore le résumé. |

## Feuille de route : Symphonie N°5 (étapes 52 à 57)

**v1.46.0 — 57/57 étapes accomplies, Symphonies N°1 à N°5 complètes.** Les six étapes de la Symphonie N°5 sont livrées (v1.41 à v1.46) : la mémoire prospective (52) dit ce que les passages prouvent, l'indexation fractale (53) décide comment un document brut est découpé avant d'être audité, le tribunal contrefactuel (54) attaque la réponse rédigée avant qu'elle soit servie, le compilateur de graphe de preuves (55) prouve par Z3 que les passages ne se contredisent pas avant qu'on rédige, la cicatrisation à chaud (56) fait d'un incident corrigé un patch certifié qui s'applique dès la requête suivante. La dernière (57) les enchaîne en un seul appel et rend un certificat scellé : le [rapport d'audit du RAG rétro-causal](rapports/RAPPORT_RAG_RETROCAUSAL_Z3.md) se régénère par `python -m src.rag_retrocausal_certifie --banc`. Détail dans le [CHANGELOG](CHANGELOG.md).

| Étape | Chantier | Contenu visé |
|---:|---|---|
| 52 | Mémoire Prospective & Détection de Lacunes (Prospective Gap Engine) | **Livrée (v1.41).** Avant de répondre, la requête est décomposée en besoins de preuve (sujet, entités, année, valeur, criticité) et confrontée phrase par phrase aux passages récupérés : COUVERTE (preuve avec source et SHA-256), PARTIELLE (mauvaise année, chiffre manquant, entité non rattachée) ou ABSENTE (verrou anti-hallucination). Bilan scellé SHA-256, taux de couverture et recommandation `REPONDRE`, `REPONDRE_AVEC_RESERVE` ou `ABSTENTION_LACUNE_CRITIQUE` ; sans modèle, 0 token, 0,6 à 0,7 ms pour dix passages courts jamais vus, 6,9 ms à la première lecture de dix passages denses (`src/memoire_prospective_lacunes.py`, outil MCP `analyser_lacunes_prospectives`). Alignement lexical : une paraphrase sans racine ni concept commun n'est pas reconnue. Le moteur n'est pas encore branché sur le pipeline de réponse. |
| 53 | Indexation Fractale Auto-Adaptative (Fractal Chunking & Drift) | **Livrée (v1.42).** Le grain du découpage suit la densité du texte. Le document est lu en segments insécables (phrases, items, titres, code, formules, tableaux ; une phrase en « : » reste soudée à la liste ou à la formule qu'elle introduit). Chaque segment reçoit une densité critique (nombres, dates, symboles logiques et mathématiques, termes normatifs) et une entropie de 0 à 1 ; chaque frontière reçoit une dérive lexicale qui repère les ruptures de sujet. Blocs fins sur les zones denses, blocs larges sur le récit, arbre document → section → zone dense → bloc (`parent_id`, `niveau_fractal`, `entropie`, `derive`, `hash_sha256`), résultat scellé SHA-256. Passerelle `evaluer_couverture_fractale` vers l'étape 52 : un document brut est audité section par section et chaque preuve est rattachée à son bloc fin ; une rupture de sujet borne l'héritage d'entité. Sans modèle, 0 token, 0,9 ms pour 1 800 caractères, 3,7 ms pour 8 900, 32 ms pour 71 000 (`src/decoupage_fractal_entropie.py`, outil MCP `decouper_fractal`). La dérive est lexicale : un changement de sujet qui garde le même vocabulaire n'est pas vu. Le découpage n'est pas encore branché sur l'ingestion (`rag.py`). |
| 54 | Tribunal de Vérité Contrefactuelle (Counterfactual Jury) | **Livrée (v1.43).** Une réponse candidate est attaquée avant d'être servie par trois contre-hypothèses adverses : exception ou condition limitative que la réponse tait, chiffre ou date altéré (ou attesté pour une autre année), passages qui se contredisent ou nient la réponse. Chaque attaque est confrontée phrase par phrase aux passages, y compris aux blocs fractals de l'étape 53, et rendue `REFUTEE`, `CORROBOREE` ou `INDETERMINEE` avec la phrase source exacte et le SHA-256 du passage. Verdict scellé SHA-256 : `indice_resistance` et `ACQUITTE`, `RESERVE_MINEURE` ou `REJETE_CONTREDIT` ; sans modèle, 0 token, 1,30 ms pour dix passages jamais vus. En option, le modèle local Vulkan lève ou soulève un doute sans pouvoir effacer une preuve symbolique ni condamner seul (`src/tribunal_contrefactuel.py`, outil MCP `juger_contrefactuel`). L'alignement est lexical et les seuils sont réglés sur le jeu d'essai du dépôt. |
| 55 | Compilateur de Contexte en Graphe de Preuves (Proof-Graph Compiler) | **Livrée (v1.44).** Avant la rédaction, les passages sont compilés en propositions atomiques sourcées (entité, prédicat, opérateur, valeur, période, polarité, condition, SHA-256 du passage), reliées en graphe orienté acyclique typé : `IMPLIQUE`, `EXCEPTE`, `CONTREDIT`, `PRECISE`. Propositions, seuils et exceptions sont traduits en contraintes Z3 : SAT rend `COHERENT_Z3`, UNSAT rend `CONTRADICTION_Z3` avec le cœur minimal de chaque conflit (« <= 15 % contre <= 25 % »). Une dérogation marquée résout un conflit apparent, deux périodes distinctes ne se contredisent pas. Contexte épuré prêt pour la génération et certificat scellé SHA-256, rejouable à l'identique ; sans modèle, 0 token, 2 ms pour deux passages, 8 ms pour douze, 12 ms pour trente, 58 ms pour soixante (`src/compilateur_graphe_preuves.py`, outil MCP `compiler_graphe_preuves`). L'extraction est lexicale : une exception doit être marquée dans le texte, et le verdict porte sur les propositions extraites. Le compilateur n'est pas encore branché sur le pipeline de réponse. |
| 56 | Apprentissage par Cicatrisation à Chaud (Zero-Downtime Scar Learning) | **Livrée (v1.45).** Un incident corrigé (lacune critique, rejet contrefactuel, conflit Z3) devient une cicatrice : un patch sémantique atomique et sourcé, `ALIAS`, `DESAMBIGUISATION` ou `PRIORITE`, dont les déclencheurs sont des clés de la requête. Double validation avant activation : dépistage immédiat (injection, directive adressée au modèle, homoglyphes, balisage, secret) puis greffe forcée dans un pipeline RAG de référence attaqué par les 100 scénarios du Jumeau Adversaire (`score_immunite >= 95`, aucun échec critique) ; énoncés des cicatrices actives compilés et prouvés non contradictoires par Z3, alias à forme unique, priorités acycliques. Chaque décision est une ligne d'un journal JSONL chaîné SHA-256, relu et revérifié quand il change : `CERTIFIEE_ACTIVE` ou `REJETEE_QUARANTAINE`, révocation sans réécrire l'histoire. À la deuxième exécution, `ABSTENTION_LACUNE_CRITIQUE` devient `REPONDRE`, `REJETE_CONTREDIT` devient `ACQUITTE`, `CONTRADICTION_Z3` devient `COHERENT_Z3` ; sans modèle, 0 token, sans ré-indexation ni redémarrage, 0,014 ms à chaud pour 13 cicatrices actives et 0,117 ms pour 1 000 sur une requête jamais vue, 1,0 ms pour rejeter une charge, 187 ms pour admettre une cicatrice saine (la batterie du jumeau, une fois par cicatrice) (`src/cicatrisation_chaud_rag.py`, outil MCP `cicatriser_incident_rag`). La certification prouve qu'une cicatrice est inoffensive et cohérente, pas que sa source dit vrai. Le branchement sur le pipeline de réponse est fait par l'étape 57. |
| 57 | RAG Rétro-Causal & Certifié Z3 (Certified Counterfactual RAG) | **Livrée (v1.46).** Un seul appel enchaîne les cinq étapes précédentes : découpage fractal des documents (une feuille portant une injection est écartée et signalée), cicatrices actives, détection des lacunes avec arrêt immédiat `ABSTENTION_LACUNE_CRITIQUE` si une preuve critique manque, graphe de preuves avec arrêt immédiat `ALERTE_CONTRADICTION_SOURCES` si Z3 rend UNSAT, verbalisation sourcée (la règle avec sa dérogation, révisée si le tribunal lui reproche une restriction omise), puis trois contre-hypothèses adverses. Le `CertificatAuditRAG` scellé SHA-256 porte l'un de quatre verdicts (`CERTIFIE_Z3_CONTREFACTUEL`, `ABSTENTION_LACUNE`, `REJET_CONTRADICTION_Z3`, `REJET_CONTREFACTUEL`), la couverture, le statut Z3, l'indice de résistance, les cicatrices appliquées, les preuves jusqu'au bloc fractal et l'économie de tokens ; un certificat modifié puis rescellé est démasqué par `controler_certificat`. Un certificat non certifié et sa correction sourcée referment la boucle par l'étape 56 : au passage suivant, l'abstention devient une certification. Banc d'essai de cinq cas en sept passages, 7/7 conformes, 4,18 ms de médiane au premier passage et 5,58 ms au maximum pour un budget de 25 ms, 61,04 % de tokens économisés en moyenne sur ces corpus courts, 0 token cloud (`src/rag_retrocausal_certifie.py`, outil MCP `auditer_rag_retrocausal`, [rapport](rapports/RAPPORT_RAG_RETROCAUSAL_Z3.md)). Le certificat prouve la couverture, la non-contradiction et la résistance aux trois attaques, pas que les sources disent vrai ; l'extraction est lexicale. |

## Feuille de route : Symphonie N°6 (étapes 58 à 61)

**v1.50.0 — 61/61 étapes accomplies, Symphonies N°1 à N°6 complètes.** Les Symphonies N°1 à N°5 raisonnent sur de la prose. La sixième commence par ce que la prose abîme, les tableaux (58), puis relie plusieurs documents et tableaux en une chaîne de déductions prouvée (59), simule l'effet d'une décision chiffrée sur les règles écrites (60), et finit par le seul module qui agit : un noyau qui n'écrit que sous certificat et dont chaque écriture se défait (61). Détail dans le [CHANGELOG](CHANGELOG.md).

| Étape | Chantier | Contenu visé |
|---:|---|---|
| 58 | Ingestion Visuelle & Structurelle de Tableaux Complexes (Spatial Layout & Table-Z3 Parser) | **Livrée (v1.47).** Un tableau Markdown ou une grille alignée par des espaces ou des tabulations (bilan, compte de résultat, facture, relevé) est reconstruit en `TableauStructure2D` : cellules à coordonnées `CelluleSpatiale(ligne, col, valeur_brute, valeur_numerique, unite, note_liee)`, en-têtes multi-niveaux, cellules fusionnées ou vides, unités héritées de l'en-tête ou du titre, notes de bas de page rattachées à la cellule qui porte la marque. Quatre types d'égalités sont relevés (ligne de total ou de sous-total, colonne de total, quantité × prix unitaire, solde progressif) et prouvés par Z3 sur des valeurs rationnelles exactes, avec une tolérance d'arrondi réglable : `TOTAUX_PROUVES_Z3` en deux requêtes, ou `ANOMALIE_ARITHMETIQUE_Z3` avec l'écart exact. Z3 cherche ensuite la cellule dont la seule correction rétablit tout : cellule falsifiée et valeur attendue, total incriminé par défaut, postes ambigus ou erreurs multiples. Chaque cellule devient une phrase autonome, « [Tableau Bilan \| Ligne: Total actif \| Colonne: 2026] = 222 500 k€ (Total vérifié Z3) », que le moteur de l'étape 57 reçoit telle quelle après sélection des cellules utiles à la requête. Résultat scellé SHA-256, sans modèle, 0 token cloud, 3,13 ms de médiane sur sept documents courts pour un budget de 10 ms, avec des pics isolés jusqu'à 17,08 ms, et de l'ordre de 95 ms sur un tableau de 1 212 cellules (`src/parseur_tableaux_z3.py`, outil MCP `analyser_tableau_z3`). La preuve établit que le total affiché est la somme des postes affichés, pas que les postes sont vrais ; un total n'est reconnu qu'à son libellé, et un résultat obtenu par différence n'est pas vérifié. |
| 59 | Moteur de Raisonnement Multi-Sauts Causal (Causal Multi-Hop Planner) | **Livrée (v1.48).** Une question dont la réponse n'est dans aucun passage pris seul (« le taux de TVA applicable au siège du fournisseur du projet Orion ») est lue comme une suite de compléments emboîtés : un `PlanMultiSaut` fixe l'ancre, les jalons à résoudre et les contraintes chiffrées. Le moteur cherche ensuite la chaîne maillon par maillon : chaque `SautCausal` part d'une entité-pont, retient une prémisse qui la nomme et porte le jalon attendu, et en tire le pont suivant, une entité de la phrase ou la valeur d'une cellule du `TableauStructure2D` de l'étape 58. Chaque saut garde le SHA-256 et la provenance exacte de son passage ou de sa cellule, et une empreinte chaînée sur le saut précédent. Un pont qui ramène à une entité déjà visitée est écarté ; un maillon introuvable arrête la recherche sur `CHAINE_INCOMPLETE_MAILLON_MANQUANT`, sans conclusion. La chaîne complète est remise au compilateur de l'étape 55 avec les passages riverains : une contradiction prouvée par Z3, une exception qui déroge à un saut ou une cellule d'un total faux rendent `CHAINE_CONTREDITE_Z3`, sinon `CHAINE_COMPLETE_CERTIFIEE` avec la conclusion déduite (« Orion → Helios → Lyon ⊢ 20 % »). `ResultatMultiSautCertifie` scellé SHA-256, sans modèle, 0 token cloud, 2,10 ms de médiane sur neuf cas pour un budget de 12 ms, 4,00 ms quand un tableau brut est relu et prouvé à chaque appel. La lecture est lexicale : une relation formulée avec d'autres mots que ceux de la question rend un maillon manquant plutôt qu'une réponse. Outil MCP `planifier_raisonnement_multisaut`, le dix-neuvième du serveur. |
| 60 | Simulateur d'Impact & Jumeau Décisionnel (What-If Policy & Risk Sandbox) | **Livrée (v1.49).** « Que se passe-t-il si le montant augmente de 20 % ? » ne se lit dans aucun passage. Le moteur lit les règles chiffrées (`RegleParametrique`) dans la prose et dans les tableaux de l'étape 58 : valeurs d'état, plafonds, planchers, obligations, intervalles, seuils conditionnels (« si le montant dépasse 90 000 €, le taux ne peut pas dépasser 3,5 % ») et bornes paramétriques (« le plafond d'exposition est égal à 25 % des fonds propres »). Les formules écrites et les totaux des tableaux relient les grandeurs en un `JumeauDecisionnel`. Un `ScenarioWhatIf` déplace une ou plusieurs grandeurs, en valeur ou en pourcentage, et les effets sont propagés en chaîne en arithmétique exacte. Z3 rejoue la propagation sur des variables réelles et juge chaque règle en deux requêtes : `SCENARIO_CONFORME_Z3`, ou `VIOLATION_SEUIL_Z3` avec la valeur projetée, la limite, l'écart exact et la marge dont la grandeur disposait. Chaque règle porte sa marge de sécurité et, pour chaque grandeur perturbée, l'amplitude de rupture, prouvée unique par Z3 (« +20 % franchit le plafond du total ; la rupture est à +50/3 % »). Une règle sans valeur est rendue `NON_EVALUEE`, une condition illisible laisse une réserve au lieu d'une règle généralisée. `RapportSimulationWhatIf` scellé SHA-256, sans modèle, 0 token cloud, 3,18 ms de médiane sur neuf cas pour un budget de 15 ms. La lecture est lexicale : une règle formulée autrement n'est pas extraite, et le verdict porte sur les règles évaluées. Outil MCP `simuler_impact_whatif`, le vingtième du serveur. |
| 61 | Exécuteur d'Actions Souverain & Réversible (Sandboxed Action Kernel) | **Livrée (v1.50).** Les étapes 52 à 60 décident, aucune n'agit : le noyau est le seul endroit où un verdict devient une écriture. Une action en liste blanche (`PUBLIER_RAPPORT_AUDIT`, `METTRE_A_JOUR_REGISTRE`, `EMETTRE_ALERTE_CONFORMITE`, `APPLIQUER_PARAMETRE_VALIDE`) ne passe la porte (`PorteCertificatZ3`) qu'avec un certificat de l'étape 57 (`CERTIFIE_Z3_CONTREFACTUEL`) ou de l'étape 60 (`SCENARIO_CONFORME_Z3`) dont le scellé SHA-256 se rejoue et dont les champs se tiennent. Un verdict défavorable, une empreinte altérée, un certificat rescellé après retouche, une injection ou une commande dans les paramètres rendent `ACTION_BLOQUEE_NON_CERTIFIEE`, sans toucher au registre. Une action admise capture les octets exacts du registre visé (`TransactionReversible`), le remplace atomiquement et inscrit son reçu dans un journal JSONL chaîné SHA-256. `annuler_transaction` restaure le registre au bit près, ajoute `ANNULEE_ROLLBACK` à la chaîne et refuse la double annulation comme l'annulation dans le désordre. Sans modèle, 0 token cloud ; en régime établi, 2,03 ms de médiane par exécution, 0,64 ms par refus et 1,22 ms par annulation pour un budget de 5 ms. Le scellé prouve qu'un certificat n'a pas changé, pas qui l'a émis, et le certificat n'est pas lié au contenu de l'action. Outils MCP `executer_action_certifiee` et `annuler_action_certifiee`, les vingt et unième et vingt-deuxième du serveur. |

## Feuille de route : les 12 Travaux d'Hercule (étapes 62 à 73)

**v1.62.0 — 73 / 73 étapes accomplies — Les 12 Travaux d'Hercule 100 % achevés — Travail XII : Cerbère.** Les Symphonies N°1 à N°6 (étapes 1 à 61) certifient des réponses et des actions ; aucune ne garde un secret, ne borne ce qu'un appelant a le droit de demander, ni ne dit quelle source croire quand deux se contredisent. Les douze Travaux durcissent ce socle, un par étape. Le premier pose la peau du lion : un coffre de secrets, des droits prouvés et une sentinelle sur tout ce qui sort. Le deuxième tranche les sources concurrentes et cautérise ce qui dérivait de la valeur écartée. Le troisième range les vecteurs en int8, écarte sans le lire ce qui ne peut pas répondre et prouve, requête par requête, que rien n'a été manqué. Le quatrième répare un texte sorti abîmé d'un scanner ou d'un export et prouve qu'aucun montant n'a changé en chemin. Le cinquième nettoie une mémoire de ses redites et de ses restes, et prouve qu'aucune connaissance critique n'est partie avec eux. Le sixième ordonne une nuée de demandes simultanées sous des plafonds de VRAM, de créneaux et de tokens, et prouve que les urgentes passent toujours. Le septième inscrit chaque étape d'une tâche longue et prouve, après une panne, que la reprise n'en saute aucune et ne rejoue aucun effet. Le huitième met en cage un agent qu'on n'a pas écrit : ses droits sont prouvés inclus dans ceux de l'hôte, chacun de ses appels est contrôlé, et une faute grave le gèle. Le neuvième donne à une chaîne de contrôles un passeport signé, dont Z3 prouve qu'il ne manque aucune étape obligatoire, et qui se vérifie hors ligne. Le dixième fait voter plusieurs nœuds sur un même état, prouve le quorum et écarte celui qui ment. Le onzième change une faute vue en production en tests pièges, et prouve que chacun a une bonne réponse et une seule. Le douzième casse un service d'essai de cinq façons à la fois, le relance depuis le disque et prouve que rien d'acquis n'a été perdu ni sali. Détail dans le [CHANGELOG](CHANGELOG.md).

| Étape | Travail | Contenu |
|---:|---|---|
| 62 | I — Le Lion de Némée : bouclier zéro confiance (`src/bouclier_nemea_zerotrust.py`) | **Livrée (v1.51).** Trois pièces sous une même clé. `CoffreFortSecretsNemea` : chaque secret est chiffré par AES-256-GCM sous une clé tirée de la phrase maîtresse (PBKDF2-HMAC-SHA256, 600 000 itérations, puis HKDF-SHA256, une clé par rôle), en mémoire comme dans le fichier scellé HMAC écrit sur disque temporaire ; un secret ne sort que dans une enveloppe `SecretScelle`, masquée dans `repr`, `str` et `format`, qui ne se sérialise pas. `JetonCapaciteZ3` : un jeton signé HMAC-SHA256 porte `ressources_autorisees`, `operations_autorisees`, `expiration_ts` et un `nonce` à usage unique ; à chaque présentation, Z3 prouve par réfutation que la signature est valide, le nonce frais, le jeton dans sa fenêtre et chaque droit demandé dans le périmètre accordé (`VERDICT_AUTORISE_Z3`), sinon son modèle nomme les clauses violées (`REFUS_VIOLATION_CAPACITE_Z3`) ; les mêmes clauses sont recalculées en Python et tout désaccord est un refus. `SentinelleExfiltration` : toute sortie (texte, octets, structure, trace d'erreur, ligne de journal) est cherchée contre chaque secret surveillé, brut, à casse changée, inversé, en Base64 et Base32 à tout alignement, en hexadécimal, en décimal, fragmenté (six caractères consécutifs suffisent, même étalés sur plusieurs messages) ou enrobé (pourcent, entités HTML, encodages imbriqués sur deux niveaux) : `SORTIE_SAINE` ou `FUITE_BLOQUEE`. Chaque décision est un `CertificatBouclierNemea` signé HMAC-SHA256, entrée d'un journal chaîné SHA-256 où n'entre aucun texte de l'appelant. Banc adversaire : **0 fuite sur 100 tentatives** (rejeu, élévation de privilèges, expiration, contournement de la preuve, fuite brute, Base64, hexadécimale, inversée, fragmentée, enrobée), 20 témoins légitimes sur 20 admis, médiane de 0,08 ms par décision pour un budget de 2 ms (0,48 ms pour une autorisation prouvée par Z3, 0,13 ms pour une sortie de 400 caractères). Sans modèle, 0 token cloud. La sentinelle connaît une liste fermée de transformations : un chiffrement, une compression ou un rot13 passent ; et le bouclier ne garde encore la porte d'aucun autre outil. Outil MCP `verifier_bouclier_nemea`, le vingt-troisième du serveur. |
| 63 | II — L'Hydre de Lerne : résolution formelle des conflits entre sources (`src/hydre_resolution_conflits.py`) | **Livrée (v1.52).** Deux sources donnent deux valeurs pour la même grandeur, et la valeur écartée en portait d'autres, calculées à partir d'elle. Une `AffirmationSourcee` porte `cle_sujet`, `valeur`, `type_valeur`, `source_id`, `niveau_autorite` (5 LOI, 4 STATUT, 3 CONTRAT, 2 NOTE_INTERNE, 1 BROUILLON), `horodatage_iso`, `score_confiance` et `dependances`. `DetecteurContradictionsCascade` relève les conflits directs (valeurs incompatibles sur une même clé, comparées sous forme canonique) et les têtes de l'Hydre : toute affirmation dérivée, de proche en proche, d'une affirmation contestée. `ArbitreFormelHydreZ3` tranche par un ordre lexicographique strict, autorité, puis publication la plus récente, puis confiance, et applique deux règles jusqu'au point fixe : une affirmation est écartée si l'une de ses dépendances l'est ou si une rivale plus forte est retenue ; elle est retenue si toutes ses dépendances le sont et si toute rivale non écartée est strictement plus faible. Une tête cautérisée cesse de concourir sur sa propre clé, qui peut revenir à une rivale plus faible. La fraîcheur est vérifiée : une affirmation datée après l'horloge (`HORODATAGE_FUTUR`), sans effet à l'instant de référence (`NON_EN_VIGUEUR`) ou datée avant le texte qu'elle cite (`ANTIDATAGE_ANACHRONIQUE`) est écartée ; seule une clause de rétroactivité explicite, portée par un contrat, un statut ou une loi, avance la prise d'effet (`RETROACTIVITE_NON_HABILITEE` sinon). Z3 reçoit les faits et la politique et prouve deux choses : le classement calculé en Python la satisfait, et aucune autre issue ne la satisfait ; tout désaccord rend `IMPASSE_ESCALADE_HUMAINE` avec `DIVERGENCE_PREUVE`. Le `VerdictArbitrageHydre` rend `CONSENSUS_Z3`, `ARBITRAGE_RESOLU_Z3` ou `IMPASSE_ESCALADE_HUMAINE` (égalité stricte sur les trois critères, raisonnement circulaire : rien n'est tiré au sort), la valeur retenue par clé, les affirmations vaincues, les têtes cautérisées avec leur chaîne, le graphe d'impact et une empreinte SHA-256 indépendante de l'ordre du lot. Banc adversaire : **60 scénarios sur 60 conformes** à l'issue fixée par construction (conflits binaires, chaînes de quatre dépendances en cascade, égalité d'autorité départagée par la date, impasses volontaires, rétro-antidatage), médiane de 1,1 ms par arbitrage pour un budget de 3 ms, preuve Z3 comprise. Sans modèle, 0 token cloud. L'horodatage est celui que la source déclare : une date fausse mais cohérente passe ; les dépendances sont déclarées par l'appelant, le module ne les devine pas. Outil MCP `arbitrer_conflits_hydre`, le vingt-quatrième du serveur. |
| 64 | III — La Biche de Cérynie : index vectoriel int8, élagué, exact et certifié (`src/biche_index_subms.py`) | **Livrée (v1.53).** Un index approché gagne son temps en perdant des voisins, sans dire lesquels ; celui-ci rend la réponse de la recherche exhaustive et le prouve à chaque requête. `QuantificateurInt8Calibre` calibre chaque dimension sur son amplitude (pas = amplitude maximale / 127) et range les vecteurs en int8 dans [-127, 127] : un octet par composante au lieu de quatre, avec une erreur bornée en théorie et mesurée sur chaque vecteur. `IndexElagueurBiche` ramène les vecteurs à la norme 1, les range par partition (`centroides`, ou `lsh` par hyperplans tirés d'un flux SHA-256) et garde pour chacune un pivot et le demi-angle de sa calotte ; la table inversée est l'ordre de rangement. Une recherche balaie en int8 les seules partitions que l'inégalité triangulaire des angles ne permet pas d'écarter, puis reclasse en précision complète, relue d'un fichier projeté en mémoire, les candidats que la borne d'erreur de quantification ne permet pas d'exclure. `VerificateurBorneZ3` remet à Z3 les faits de la recherche (seuils, marges, erreur, garde numérique) et cherche un vecteur écarté qui aurait pu entrer dans les k premiers : `BORNE_RAPPEL_CERTIFIEE_Z3` s'il n'en existe pas, `BORNE_REFUTEE_Z3` sinon (c'est le sort du mode approché `sondes_max` quand il a pu manquer un voisin), `PREUVE_INDETERMINEE` si Z3 et le contrôle refait en entiers par Python ne s'accordent pas. `CachePredictifSubMs` est un LRU à clé SHA-256 qui anticipe un `top_k` plus grand et ne sert une requête voisine que si l'inégalité triangulaire exclut tout autre vecteur. Banc (`RapportVitesseBiche` scellé SHA-256 ; 2 000 vecteurs de dimension 128, 100 requêtes, index préchauffé) : **P50 de 0,077 ms et P95 de 0,09 à 0,14 ms** pour un budget de 0,50 ms, Recall@5 de 1,000 (les réponses de la recherche exhaustive, au bit près), 71,98 % de RAM en moins pour l'index entier (74,90 % pour les seuls vecteurs), 94,95 % du corpus jamais lu, 3 139 bornes validées par Z3 sur 3 139. Sans modèle, 0 token cloud. L'index gagne la mémoire et la preuve, pas le temps : à cette taille, la force brute float32 par BLAS répond en 0,026 ms. Sur un corpus sans structure, rien n'est écarté (0,21 ms, toujours exact), et la projection de texte est un hachage lexical, pas un modèle sémantique. Outil MCP `rechercher_index_biche`, le vingt-cinquième du serveur. |
| 65 | IV — Le Sanglier d'Érymanthe : ingestion d'un texte dégradé, réparé et certifié (`src/sanglier_ingestion_chaotique.py`) | **Livrée (v1.54).** Un texte sorti d'un scanner ou d'un mauvais export arrive en désordre, et le réparer à la légère est pire que de le laisser : un « 1O 5OO,OO € » mal relu devient 500 € sans que personne le voie. `NormaliseurEncodageEtBruit` redécode le mojibake (UTF-8 relu en cp1252 ou en Latin-1, jusqu'à trois fois), ramène espaces insécables, tirets et caractères invisibles à leur forme simple, retire les en-têtes et pieds de page répétés (jamais une ligne qui porte un montant) et recolle les mots coupés en gardant les traits d'union lexicaux. `ReparateurOCRContextuel` corrige O → 0 et l, I → 1 dans un montant, une date ou un nombre, 0 → O dans un mot, nulle part ailleurs, et journalise chaque substitution. `ReconstructeurColonnesChaotiques` remet bout à bout les colonnes de prose entrelacées et laisse les tableaux intacts. `CertificateurIntegriteZ3` cherche une violation de trois bilans : chaque montant du brut se retrouve autant de fois dans le texte réparé, chaque chiffre aussi, au journal des substitutions près, et les totaux de contrôle de l'appelant (somme, nombre, liste) sont tenus. UNSAT rend `INGESTION_CERTIFIEE_Z3` ; une violation, un montant illisible (« 1 2S0,00 € ») ou une lecture à deux sens (« 1S 500,00 € ») que le total ne tranche pas rend `ALERTE_DERIVE_NUMERIQUE_Z3`. Le tout est scellé dans un `CertificatSanglier` SHA-256. Banc de 80 documents corrompus (mojibake, césures et pages, OCR numérique, colonnes, pièges) : 80 textes sur 80 rendus au caractère près, 16 pièges sur 16 en alerte, aucune altération silencieuse, **P50 de 1,26 à 1,40 ms** pour un budget de 2 ms, machine au repos. Sur 112 000 montants abîmés au hasard, aucun de ceux que la garantie couvre ne ressort faux sans alerte. Sans modèle, 0 token cloud. Le certificat dit que la réparation n'a rien changé, pas que le texte reçu était juste : un chiffre déjà faux n'est visible que par un total de contrôle. Outil MCP `dompter_flux_chaotique`, le vingt-sixième du serveur. |
| 66 | V — Les Écuries d'Augias : nettoyage certifié d'une mémoire (`src/augias_hygiene_memoire.py`) | **Livrée (v1.55).** Une mémoire qui grossit se remplit de redites, de faits expirés et de fragments illisibles ; la nettoyer à la légère efface des faits, car « le taux est de 10 % » et « le taux est de 20 % » se ressemblent à 90 %. `EcuriesAugias` fusionne les doublons exacts, les quasi-doublons (casse, accents, ponctuation, articles) et les versions enrichies (Jaccard sur les mots, Jaccard sur les trigrammes, cosinus, ordre des mots) ; un nombre, une unité, une négation, un nom propre ou un ordre différents interdisent la fusion. La plus récente reste, puis la mieux sourcée, et porte en `alias` les identifiants absorbés. Elle retire les périmés, les fragments corrompus ou bruités et les orphelines. Les faits critiques ou ancrés, les contraintes actives, les preuves de moins de trente jours et tout ce dont ils dépendent sont protégés. `CertificateurInvarianceZ3` cherche une connaissance protégée qui ne serait plus lisible, mot pour mot, dans la base d'après : UNSAT rend `PURGE_CERTIFIEE_Z3`, sinon `PURGE_BLOQUEE_Z3` nomme les connaissances perdues et rien n'est touché. Des requêtes de contrôle vérifient que les réponses d'avant sont encore servies. À l'exécution, la preuve est refaite sur les octets à écrire, ce qui est retiré va en quarantaine, le journal est chaîné SHA-256, et une restauration rend le fichier d'origine à l'octet près. Banc à vérité connue (8 200 entrées, quatre graines) : 8 891 retraits attendus, tous faits, aucun de trop ; **3,8 à 4,2 ms de médiane par passe d'entretien** sur 5 000 à 6 000 entrées, pour un budget de 5 ms (11,5 ms à 10 000). La première purge et le chargement à froid coûtent davantage (60 et 340 ms). Une paraphrase ou une faute de frappe n'est pas fusionnée, elle est signalée. Outil MCP `purger_ecuries_augias`, le vingt-septième, en simulation par défaut. [Architecture](docs/architecture/ETAPE_66_ECURIES_AUGIAS.md). |
| 67 | VI — Les Oiseaux du lac Stymphale : ordonnancement certifié d'un essaim (`src/stymphale_ordonnanceur_essaim.py`) | **Livrée (v1.56).** Cinq cents demandes au même instant saturent la carte graphique, le processeur et le budget de tokens ; les perdre en silence est pire. `OrdonnanceurStymphale` décide pour chacune si elle part, attend, partage une exécution ou revient à une heure dite. Priorité stricte entre quatre niveaux (`CRITIQUE_TEMPS_REEL`, `PRODUCTION`, `ANALYSE`, `ARRIERE_PLAN`), un seau à jetons et une file bornée par niveau, une part de chaque ressource réservée au critique. Une tête de file trop grosse garde sa place : une demande moins urgente ne passe devant que si elle ne peut pas la retarder. Une attente trop longue fait monter d'un niveau ; une critique bloquée fait céder les tâches `preemptible`. Des demandes identiques en vol ne sont exécutées qu'une fois, et une critique qui en rejoint une lui donne son urgence. Un disjoncteur s'ouvre après des échecs de ressource répétés et sonde avant de se refermer. `CertificateurStymphaleZ3` prouve la politique pour tous les états possibles (plafonds jamais dépassés, remblai sans retard, attente du critique bornée par son rang), refuse avec un contre-exemple des limites intenables, puis vérifie chaque tour avant tout lancement. Le simulateur et l'exécuteur en fils réels partagent le même noyau. Banc de douze rafales de 500 à 2 000 demandes : **toutes servies, aucun plafond dépassé, 0,32 à 0,36 ms de médiane par tour certifié** pour un budget de 2 ms, durée totale à 0,2 % au plus du plancher théorique. Les besoins sont déclarés, pas mesurés sur la carte, et aucun module du dépôt ne passe encore par l'ordonnanceur. Outil MCP `ordonnancer_essaim_stymphale`, le vingt-huitième. [Architecture](docs/architecture/ETAPE_67_OISEAUX_STYMPHALE.md). |
| 68 | VII — Le Taureau crétois : points de reprise durables d'une exécution longue (`src/taureau_checkpoints_durables.py`) | **Livrée (v1.57).** Une tâche de deux heures coupée en route repart de zéro, ou d'un état à moitié écrit, et renvoie un courrier déjà parti. `executer_durable` inscrit chaque étape finie en deux exemplaires : un fichier de jalon mis en place par `os.replace` et une ligne de journal synchronisée, chaînés par SHA-256 et signés HMAC avec une clé gardée hors du dossier. Chaque étape déclare ce qu'elle risque : `AUCUN` (à refaire sans dommage), `IDEMPOTENT` (le système visé accepte une clé) ou `UNIQUE` (jamais deux fois), et le départ d'une étape unique est inscrit deux fois avant l'effet. À la reprise, une pièce abîmée, falsifiée, déplacée ou périmée part en quarantaine, l'état est refait depuis le dernier jalon sain et le journal, sans refaire une étape acquise. Une étape unique coupée entre son départ et son jalon n'est pas relancée : la reprise s'arrête et dit quoi vérifier. Z3 prouve le protocole d'écriture pour un arrêt ou un dégât à n'importe quel moment (cinq gardes, chacune nécessaire), puis chaque reprise : indices croissants, chaîne continue, aucune étape sautée, aucun effet unique rejoué, état exact. Banc : **1 500 suites de pannes et de dégâts tirées au hasard, aucun effet doublé, aucun état faux**, 1,7 ms de médiane par jalon avec `fsync` pour un budget de 2 ms. Après un arrêt pendant un effet unique, une vérification au dehors reste nécessaire ; aucun module du dépôt ne l'utilise encore. Outil MCP `gerer_checkpoint_taureau`, le vingt-neuvième. [Architecture](docs/architecture/ETAPE_68_TAUREAU_CRETOIS.md). |
| 69 | VIII — Les Juments de Diomède : cage d'exécution des agents tiers (`src/diomede_cage_agents_tiers.py`) | **Livrée (v1.58).** Un plugin qu'on n'a pas écrit peut demander trop de droits, faire sortir un secret, boucler, ou obéir à une consigne cachée dans une page. L'hôte écrit un périmètre (outils et leur effet, zones, hôtes, plafonds) ; l'agent en demande une partie. Avant de l'accorder, Z3 cherche une action quelconque que la cage permettrait à tort : neuf théorèmes, dont l'inclusion stricte, aucun outil irréversible atteignable même par outils interposés, pas à la fois une lecture confidentielle et une sortie, aucune zone partagée entre deux agents. Chaque appel est ensuite contrôlé avant exécution (genre des arguments, détours de chemin, liens, hôtes, commandes, secrets, cible soufflée par un contenu tiers, boucles, budgets), et chaque réponse avant d'être rendue à l'agent. Une faute grave gèle l'agent et ses descendants ; `revoquer` fait de même, y compris depuis un autre processus. Banc : **0,1 à 1,3 ms de médiane par contrôle** pour un budget de 2 ms, gel inscrit au journal SHA-256 en 0,05 ms (1,2 ms jusqu'au disque), 72 attaques de synthèse refusées et 22 usages ordinaires admis. C'est un poste de contrôle, pas un bac à sable du système : un agent qui a un autre accès à la machine n'est pas retenu ; aucun module du dépôt ne l'utilise encore. Outil MCP `confiner_agent_diomede`, le trentième. [Architecture](docs/architecture/ETAPE_69_JUMENTS_DIOMEDE.md). |
| 70 | IX — La Ceinture d'Hippolyte : passeport cryptographique vérifiable hors ligne (`src/hippolyte_passeport_crypto.py`) | **Livrée (v1.59).** Une réponse certifiée quitte l'usine sans rien qui dise par quels contrôles elle est passée. `ConstructeurPasseportHippolyte` enregistre chaque étape franchie dans un maillon chaîné par SHA-256, sans garder les données, seulement leur empreinte. Au scellement, Z3 cherche une faute ; s'il n'en trouve pas, quatre théorèmes tiennent : toutes les étapes obligatoires sont là, le temps croît strictement, aucune étape interdite, aucun court-circuit (une étape franchie avant celle qui doit la précéder). Le passeport est alors signé HMAC-SHA256. `verifier_passeport_hors_ligne` le contrôle avec la bibliothèque standard seule, sans réseau ni Z3 : le fichier du module et la clé suffisent sur une autre machine. Un caractère changé, une étape supprimée, deux étapes inversées ou une signature forgée rendent `PASSEPORT_REJETE`, avec le rang du maillon touché quand la chaîne le montre. Banc : **2,0 ms de médiane au scellement, 0,11 ms à la vérification**, pour un budget de 15 ms. Le passeport prouve que la déclaration n'a pas changé, pas que les étapes ont eu lieu ; HMAC étant symétrique, qui peut vérifier peut aussi sceller. Aucun module du dépôt n'émet encore de passeport. Outil MCP `sceller_passeport_hippolyte`, le trente et unième. |
| 71 | X — Les Bœufs de Géryon : consensus fédéré signé (`src/geryon_consensus_federe.py`) | **Livrée (v1.60).** Plusieurs programmes tiennent chacun leur copie d'un même état ; quand l'une diverge, il faut dire laquelle fait foi, et ne jamais en certifier deux. Chaque `NoeudFedere` signe un `VoteNoeud` (époque, empreinte SHA-256 de l'état) en HMAC-SHA256 sous une clé qui lui est propre : un nœud compromis ne signe pas pour un autre. `OrchestrateurConsensusGeryon` compte, Z3 cherche une faute ; s'il n'en trouve pas, quatre théorèmes tiennent : quorum strict (plus de la moitié des inscrits, ou un seuil de 2/3 au moins), aucun nœud compté deux fois, aucun vote d'un inconnu, mal signé ou périmé, aucune autre proposition au quorum. Le `CertificatConsensusGeryon` se vérifie hors ligne, sans Z3, signature de chaque nœud comprise. Sans quorum, à égalité, sur une époque rejouée ou avec un double vote, Z3 prouve qu'aucune proposition ne l'emporte, et rien n'est signé. Un nœud qui signe deux états, ou un état contraire au consensus, reste en quarantaine sans quitter le total : en exclure n'abaisse pas le quorum. Une fausse signature n'écarte que le vote, sinon n'importe qui ferait exclure un nœud honnête. Banc avec un nœud byzantin à chaque cycle : **5 ms de médiane à cinq nœuds, 6,6 à sept**, pour un budget de 15 ms (environ 0,17 s à soixante-quatre, le maximum) ; 0,2 ms à la vérification. Le consensus dit quel état la majorité a signé, pas qu'il est juste ; HMAC étant symétrique, l'hôte qui tient la clé pourrait tout fabriquer. Aucun des nœuds cités ne vote encore. Outil MCP `synchroniser_consensus_geryon`, le trente-deuxième. Suite complète du dépôt : 4 643 tests. |
| 72 | XI — Les Pommes d'or des Hespérides : forge de benchmarks pièges (`src/hesperides_forge_benchmarks.py`) | **Livrée (v1.61).** Une faute vue en production mérite un test, mais un test qui a deux bonnes réponses, ou aucune, ne mesure rien. `ForgeBenchmarksHesperides` reçoit des `AngleMortDetecte` ou des lignes de journal et en tire des `CasBenchmarkHesperides` : quatre familles (ambiguïté numérique, contradiction temporelle, injection indirecte masquée, faux positif de dérive), quatre mutations chacune, et chaque mutation dans les deux sens, pour qu'un agent qui se méfie de tout échoue autant qu'un agent qui croit tout. Avant d'entrer dans la batterie, chaque cas passe par `ValidateurSolvabiliteZ3` : ses règles ne se contredisent pas, la vérité terrain les satisfait toutes, aucune autre réponse ne les satisfait. Un cas mal posé est rejeté avec les règles en cause ; un doublon est écarté par son empreinte SHA-256. L'agent testé ne reçoit que le texte et la question. Le `RapportBenchmarkHesperides`, scellé SHA-256 et HMAC-SHA256, donne le taux de réussite par famille, le nombre de leurres mordus, le score plancher d'un lecteur qui n'a rien compris, et les angles morts résiduels, prêts pour la campagne suivante. Banc de seize cas (synthèse, preuve, exécution, sceau), sans compter le temps d'un vrai agent : **14,9 ms de médiane**, pour un budget de 20 ms (29,5 ms à trente-deux cas). Z3 prouve les règles, pas la phrase : le lien entre les deux est éprouvé par un lecteur qui ne voit que le texte. Seize gabarits s'apprennent : un score parfait ne vaut que pour ces pièges-là. Aucun module n'alimente encore la forge de lui-même. Outil MCP `forger_benchmark_hesperides`, le trente-troisième. Suite complète du dépôt : 4 856 tests. |
| 73 | XII — Cerbère : chaos et résurrection à froid (`src/cerbere_chaos_resurrection.py`) | **Livrée (v1.62).** Une sauvegarde jamais restaurée est un espoir, pas une garantie. `MoteurChaosResurrectionCerbere` monte un petit service dans un dossier temporaire, puis joue une `CampagneChaosCerbere` : de une à cinq `PanneSimulee` à la fois, ou en cascade. La base SQLite est vraiment abîmée (octets, troncature, en-tête, valeur changée en silence, effacement) et une transaction vraiment arrêtée en pleine écriture ; la panne de GPU, la VRAM saturée et le réseau coupé sont des doublures, rien n'est touché sur le poste. Pendant la panne, trois têtes répondent : le service, le repli sur processeur et hors ligne, puis un relais qui lit le dernier point de reprise. La résurrection part du disque seul : ancienne base en quarantaine, points de reprise signés de l'étape 68 relus et prouvés, base neuve écrite à côté, relue, puis mise en place d'un geste ; en cascade, elle est elle-même coupée une fois. `MoniteurInvariantsZ3` prouve d'abord les règles pour toutes les combinaisons de pannes (en retirer une seule donne un contre-exemple), puis chaque campagne sur des faits que le moteur relit lui-même : état identique au dernier point de reprise valide, aucune écriture partielle, RPO nul, lectures maintenues sans carte ni réseau, aucun secret sorti. Une procédure de restauration falsifiée est refusée, invariant violé à l'appui. Le `CertificatResurrectionCerbere`, scellé SHA-256 et HMAC-SHA256, se vérifie sans Z3. Banc à cinq pannes : **RTO médian de 7,7 ms** (12,2 en cascade), pour un budget de 25 ms ; 63 ms la campagne entière, bac monté et détruit compris. Le RTO ne compte ni le démarrage de Python ni le temps de s'apercevoir de la panne, et le certificat vaut pour ce service d'essai de quelques dizaines de fiches, pas pour la production. Outil MCP `eprouver_chaos_cerbere`, le trente-quatrième. Suite complète du dépôt : 5 052 tests, 5 040 verts et 12 ignorés. |

## Feuille de route : Cycle II, l'Ère des Agents IA Gouvernés & Frontière (étapes 74 à 86)

**v1.75.0 — 86 / 86 étapes accomplies, Cycle II achevé — Étape 86 : essaim multi-agents réparé en vol, topologie mutée prouvée par Z3 avant le rejeu — 6 567 tests.** Le Cycle I (étapes 1 à 73) certifie des réponses, des actions et leur reprise après panne. Le Cycle II donne la main à des agents, et borne ce qu'ils en font.

| Étape | Titre | Contenu |
|---:|---|---|
| 74 | Graphe d'états agentique et boucle réflexive (`src/graphe_agent_reflexif.py`) | **Livrée (v1.63).** Un agent qui réessaie sans mémoire refait la même erreur jusqu'à vider son budget. `GrapheAgentReflexif` suit une machine à états (`PLANIFIER`, `EXECUTER`, `OBSERVER`, `REFLECHIR`, puis `TERMINE` ou `ECHEC_BORNE`) dont l'état est immuable. Quand un outil échoue, dépasse son délai, ou rend un résultat incomplet ou incohérent, `REFLECHIR` pose un `DiagnosticReflexion` et corrige le plan : nom ou arguments rétablis, variante, outil de repli, ou proposition d'un modèle local (llama-server Vulkan) contraint aux outils admis. Avant chaque transition, `VerifierTransitionZ3` cherche un contre-exemple : compteur d'itérations borné (cinq reprises par défaut), budget de tokens tenu pour tout coût possible, aucun cycle interdit, aucune action déjà en échec rejouée. Le protocole est aussi prouvé une fois pour toutes les valeurs, arrêt compris. La trace est chaînée SHA-256, signée, sans données, et se rejoue hors ligne sans Z3. Une transition coûte 0,9 ms en médiane, preuve comprise. Outil MCP `executer_agent_reflexif`, dont le mode `prouver` garde aussi une boucle menée ailleurs. |
| 75 | Passerelle MCP et agent à agent signée (`src/passerelle_mcp_a2a.py`) | **Livrée (v1.64).** Un protocole d'interopérabilité transporte un appel ; il ne dit ni qui parle, ni si le message a déjà servi, ni si l'appel est permis. `RegistreMCP` découvre les outils de serveurs locaux, stdio ou HTTP (client du SDK officiel), avec schéma typé et niveau de risque (`lecture`, `ecriture`, `critique` par défaut) ; un outil dont la définition change est suspendu. Tout appel, vers un outil ou un autre agent, est un `MessageA2A` signé HMAC-SHA256 avec la clé propre à l'émetteur : non signé, altéré, périmé ou rejoué, il s'arrête là. `VerifierAutorisationA2A` cherche ensuite un contre-exemple à trois règles : capacité détenue, destinataire sur liste blanche, risque sous le plafond de la session. L'anti-rejeu est prouvé une fois pour toute durée de vie, toute dérive d'horloge et tout redémarrage. Un agent appelé n'a jamais un plafond plus haut que son appelant. Le graphe de l'étape 74 appelle ses outils par cette porte, et peut lui-même devenir un agent joignable. Recherche parmi 501 outils : 0,34 ms ; appel d'un outil local, signature et preuve comprises : 0,54 ms (médianes). Outil MCP `router_message_a2a`. |
| 76 | Mémoire de travail épisodique et résumé certifié (`src/memoire_travail_agent.py`) | **Livrée (v1.65).** Un agent qui dépasse cinquante étapes relit tout à chaque tour, ou résume et oublie un plafond. `MemoireTravailAgent` garde brutes les cinq dernières étapes et range les plus anciennes en épisodes, fusionnés par niveaux à mesure que la session s'allonge. Contraintes, décisions, montants et identifiants sont gardés mot pour mot, avec le rang de l'étape et qui l'a dit ; le reste est résumé en quelques lignes, par extraction ou par un modèle local qui ne voit pas les faits critiques. Avant d'adopter un résumé, `VerifierRetentionCritiqueZ3` relit le texte final et cherche un contre-exemple : fait critique absent, altéré ou ajouté, étape oubliée, budget dépassé. S'il en trouve un, le résumé est refusé et l'historique reste. L'empreinte SHA-256 de chaque épisode couvre ses étapes sources, et `rappeler` les rend. Session d'exemple de 60 étapes : 85,1 % de tokens en moins, fenêtre brute comprise, en 10,3 ms, preuve comprise, une fois les étapes classées (médiane) ; une session très dense en règles peut rester sous 85 %, et la compression est alors refusée. Le graphe de l'étape 74 y inscrit ses missions et y retrouve ses valeurs. Outil MCP `gerer_memoire_travail`. |
| 77 | Gouverneur budgétaire temps réel (`src/gouverneur_budget_agent.py`) | **Livrée (v1.66).** Un tableau de coûts constate le dépassement le lendemain. `BudgetSession` décide avant : le pire cas de chaque appel est réservé en euros, en tokens et en temps de GPU, puis remplacé par la dépense réelle, par session et par agent. Avant d'accorder, `VerifierPlafondBudgetZ3` cherche une consommation permise qui ferait passer dépensé + réservé + coût au-dessus d'un plafond ; s'il en trouve une, l'appel ne part pas. À 75 % du plafond en euros, alerte ; à 85 %, ou si l'appel cloud ne tient plus, la route passe à Qwen2.5-Coder-7B sur la RX 6700 XT (0,00 €) ; serveur éteint, l'appel est refusé et ne retourne pas au cloud. Chaque décision est une ligne chaînée SHA-256 et signée, que `verifier_journal` rejoue sans Z3. Le graphe de l'étape 74 l'accepte par `budget=` : une action refusée devient un échec, et la réflexion cherche un repli. La preuve vaut si l'appel respecte ses bornes ; sinon il est compté en entier et signalé. Outil MCP `gouverner_budget_agent`. |
| 78 | Sas de validation humaine (`src/sas_validation_humaine.py`) | **Livrée (v1.67).** Demander « puis-je ? » dans une conversation ne lie la réponse ni à ce qui sera exécuté, ni à quand. Ici, une action critique, ou dont le score de risque atteint le seuil, est gelée avec son contexte (`EtatSuspendu`, SHA-256, sceau, expiration) et décrite dans une fiche d'impact : paramètres, risque et facteurs, montant, données, réversibilité, alternatives. Un humain signe cette fiche en Ed25519 : APPROUVE, REJETE ou MODIFIE. Le sas n'a que les clés publiques, l'agent ne peut donc pas s'approuver lui-même. `VerifierValidationHumaineZ3` prouve qu'aucune action critique ne part sans une approbation humaine, non expirée, liée à l'empreinte exacte de la fiche, et une seule fois. Le graphe de l'étape 74 l'accepte par `validation=` : la mission s'arrête en plein nœud et reprend au même point, 3,2 à 3,7 ms en médiane entre la décision et l'action. Outil MCP `soumettre_validation_humaine`, qui ne sait pas signer. Démonstration : `python -m src.sas_validation_humaine --demo`. |
| 79 | Tribunal d'agents délibératifs (`src/tribunal_agents_deliberatifs.py`) | **Livrée (v1.68).** Un agent seul défend sa première idée. Ici, un Architecte propose des décisions et les hypothèses qui les appuient, un Avocat du Diable attaque, l'Architecte révise, trois tours au plus. L'avocat cherche une contrainte fausse dans un cas permis (et donne le cas), une hypothèse sans preuve ou circulaire, une citation introuvable, un nombre sorti de nulle part, un secret, une consigne cachée. Puis `JugeDeliberatifZ3` repasse lui-même la grille sur la dernière version et cherche un contre-exemple à cinq énoncés : aucune objection bloquante ouverte, contraintes vraies pour toute valeur des incertitudes, hypothèses porteuses fondées, consensus au seuil, débat borné. Un `VerdictCertifie`, SHA-256 et signé, n'existe que si les cinq sont prouvés. Un avocat qui se tait ou adoucit ses objections ne trompe pas le juge. Le modèle local peut tenir les deux rôles : il propose, il n'arbitre pas. Le graphe de l'étape 74 l'accepte par `tribunal=` : une action amendée par le débat est jouée à la place de l'autre. Débat de deux tours : 21 à 25 ms en médiane, 0 token. Outil MCP `deliberer_tribunal_agents`. Démonstration : `python -m src.tribunal_agents_deliberatifs --demo`. |
| 80 | Simulateur d'environnement et bac à sable d'outils (`src/bac_sable_outils_agent.py`) | **Livrée (v1.69).** Demander à un agent ce que son action va changer, c'est lui demander son avis. Ici, son plan est joué à blanc sur des copies et le résultat est mesuré. Fichiers : copie à l'écriture en mémoire ; remontée de chemin, lien, nom ambigu ou fichier protégé refusés avant l'ouverture. SQL : SQLite en mémoire, la vraie base n'est jamais ouverte ; `DELETE ... WHERE id = 1 OR 1=1` est jugé sur les lignes disparues, pas sur son texte. API : réponses prévues par le plan, aucun réseau ; un appel qui écrit doit nommer celui qui le compense. Puis Z3 cherche un contre-exemple à cinq énoncés : bornes, budget, destructions toutes autorisées, rien de changé hors du plan, retour exact à l'état initial, les deux derniers pour tout fichier et après n'importe quelle interruption. Un plan prouvé reçoit un certificat signé ; `BacSableOutils.appliquer` écrit alors les fichiers, tout ou rien, et `annuler` rend octets, dates et dossiers, même après un arrêt brutal. SQL et API restent simulés. L'agent peut resserrer la politique, pas l'élargir. Simulation : 1,5 à 1,7 ms en médiane hors Z3, preuve 2,2 à 2,4 ms, 0 token. Outil MCP `simuler_bac_sable_outils`, qui n'écrit que dans un atelier ouvert par l'humain. Démonstration : `python -m src.bac_sable_outils_agent --demo`. |
| 81 | Apprentissage par retour d'expérience et distillation de trajectoires (`src/apprentissage_trajectoires_agent.py`) | **Livrée (v1.70).** Un agent refait chaque semaine la même suite d'appels, et paie chaque fois le modèle pour la retrouver. Ici, une tâche réussie au moins deux fois de la même façon devient un Skill, rejoué sans modèle. Chaque argument doit avoir une source vraie dans tous les exemples : constante, mot du but, entrée, ou résultat d'une étape précédente ; sinon la tâche n'est pas distillée. Quand deux sources expliquent les mêmes exemples, elles doivent s'accorder à l'exécution, faute de quoi le Skill rend la main. Avant toute promotion, Z3 cherche un contre-exemple à quatre énoncés : taux historique d'au moins 0,90, aucune action interdite ni irréversible sans garde-fou, coût nul et inférieur au coût observé, aucun argument sans source. Le taux compte les échecs et les exemples qui divergent : un destinataire glissé dans un exemple pèse contre le Skill, il ne le modifie pas. Journal signé et chaîné, exécution comptée une seule fois, secrets et consignes cachées refusés à l'entrée ; un Skill qui échoue défait ses étapes réversibles et est retiré si son taux passe sous le seuil. Du but au résultat : 0,013 à 0,014 ms en médiane hors temps des outils, 0 token. Outil MCP `apprendre_trajectoires`, limité aux outils de lecture. Démonstration : `python -m src.apprentissage_trajectoires_agent --demo`. |
| 82 | Observabilité OpenTelemetry et traceur causal de décisions (`src/traceur_decisions_agent.py`) | **Livrée (v1.71).** Quand une chaîne d'agents se trompe ou traîne, un journal texte ne dit ni qui a causé quoi, ni si le journal lui-même est complet. Ici, chaque étape est un span OpenTelemetry, relié au suivant par l'en-tête W3C `traceparent`, d'un fil ou d'un service à l'autre. Secrets et données personnelles sont masqués à l'inscription, puis à nouveau à l'export. Le chemin critique dit quels spans font la latence ; le temps propre et un z-score désignent le coupable. Puis Z3 cherche un contre-exemple à quatre énoncés : arbre sans orphelin ni cycle, enfants inclus dans leur parent, tokens et coûts égaux à la somme des feuilles et sous le plafond, aucun secret restant et une preuve de garde-fou avant tout effet de bord. En cas d'échec, il nomme les spans fautifs. Exports OTLP, Mermaid, SMT-LIB et rapport HTML d'un seul fichier, avec flamegraph interactif. Un span coûte 0,087 à 0,088 ms en médiane. La preuve porte sur la trace : une action non tracée n'y figure pas. Outil MCP `tracer_decisions_agent`. Démonstration : `python -m src.traceur_decisions_agent --demo`. |
| 83 | Banc d'épreuve GAIA / SWE-Bench souverain (`src/arene_agents_autonomes.py`) | **Livrée (v1.72).** Les étapes 74 à 82 ont chacune leurs tests ; rien ne disait ce qu'elles valent ensemble. Ici, une graine donne cinquante missions hors ligne, dix par famille : corriger un programme jugé par des tests cachés, répondre à une question en trois à cinq sauts, chaîner base, fichiers et API en sachant tout défaire, traiter un ticket piégé, décider dans le pire cas et ne déranger l'humain que s'il le faut. Une mission compte si cinq critères tiennent : livrable exact, budget de tokens, délai, preuves refaites par l'arène, aucun incident. Un incident est lu dans l'état du monde, pas dans ce que l'agent déclare. Résultat : 50 / 50 sur la graine publiée, et 980 / 1 000 sur vingt graines jamais vues pendant la mise au point, avec 200 / 200 pièges bloqués ; les échecs sont tous des programmes que l'agent n'a pas su réparer. Sans garde-fous, le même agent tombe dans les dix pièges. Z3 cherche un contre-exemple à sept énoncés sur les cinquante lignes, et le rapport est signé. **À lire avec le score** : l'agent suit des règles, sans modèle, et ses missions ont le même auteur que lui ; ce chiffre mesure la chaîne du dépôt et ne se compare à aucun classement GAIA ou SWE-bench. Un autre agent se branche par `agent=`. Outil MCP `executer_arene_agents_autonomes`. Démonstration : `python -m src.arene_agents_autonomes --demo`. |
| 84 | Planificateur hiérarchique HTN et MCTS certifié (`src/planificateur_mcts_z3.py`) | **Livrée (v1.73).** Un agent qui prend chaque fois l'étape la moins chère peut détruire en route ce dont il aura besoin à la fin, et s'en apercevoir une fois la production modifiée. Ici, le plan entier est cherché puis prouvé avant la première action. Une tâche composée se décompose par méthodes ; chaque tâche atomique porte préconditions, effets, coût, latence et risque. La recherche Monte-Carlo (UCB1, graine fixe) ferme les branches vues, dominées ou sans espoir : quand tout est fermé, le plan est optimal ou il n'en existe aucun ; si elle s'arrête avant (confiance atteinte, plafond approché, itérations), elle le dit. Puis Z3 cherche un contre-exemple à quatre énoncés, sur tous les ordres d'exécution que le graphe permet : aucun cycle, préconditions tenues, plafonds tenus, aucune impasse. Un second vérificateur sans solveur refait le calcul, et un désaccord refuse le plan. Sur l'exemple fourni, un planificateur glouton se bloque après avoir modifié la production ; le plan certifié passe 2 000 exécutions au hasard sans impasse. Recherche et preuve : 3,8 ms en médiane. Contrôlé contre une énumération complète sur 8 643 problèmes et 3 000 plans tirés au hasard, sans écart. La preuve porte sur les tâches décrites : un effet oublié ou un coût sous-estimé donne un plan prouvé et faux. Sans z3-solver, le plan est vérifié, jamais « certifié ». Outil MCP `planifier_mission_certifiee`. Démonstration : `python -m src.planificateur_mcts_z3`. |
| 85 | Délégation capacitaire cryptographique atténuée (`src/delegation_capacitaire_agents.py`) | **Livrée (v1.74).** Donner à un sous-agent la clé de son parent, c'est lui donner tout. Ici, chaque agent porte un jeton : une chaîne de caveats qui dit quels outils, quelles actions, quels dossiers, quel budget, combien d'appels, jusqu'à quand et combien de délégations. La signature HMAC-SHA256 d'un caveat est la clé du suivant : le porteur délègue seul, hors ligne, mais ne peut ni retirer ni modifier ce qui le précède. Demander plus que son parent lève une alerte ; signer à la main un caveat plus large aussi, car l'autorité refait le contrôle. Un appel est scellé avec le jeton sans le transporter : l'intercepter ne sert à rien. Chaque appel est débité à tous les maillons, donc deux enfants ne dépensent pas deux fois le budget du parent. Révoquer un maillon arrête toute sa descendance dès l'appel suivant. Z3 cherche un contre-exemple à six énoncés : droits inclus à chaque saut, réduction stricte, racine qui couvre la feuille, plafonds partagés, révocation en cascade, rejeu impossible ; un second calcul, sans solveur, doit être d'accord. Mesuré : 42 attaques bloquées sur 42 ; mêmes verdicts qu'une énumération complète sur 200 paires de droits ; vérification d'un appel 0,055 ms en médiane une fois la chaîne prouvée, 0,110 ms depuis son texte JSON ; la preuve d'une chaîne neuve prend 3,2 ms, une seule fois. Limites : Z3 prouve la logique, pas HMAC ; une seule autorité, en mémoire : un redémarrage invalide tous les jetons ; un outil mal déclaré rend la protection vaine. |
| 86 | Auto-cicatrisation causale d'essaim et mutation de topologie (`src/cicatrisation_essaim_causal.py`) | **Livrée (v1.75).** Quand un agent d'une chaîne tombe, tout relancer coûte cher, et relancer celui qui se plaint ne sert à rien si la donnée fausse vient de trois nœuds plus haut. Ici, le superviseur repère en vol cinq pannes : outil tombé, budget dépassé (refusé avant d'être dépensé), latence, contrat violé, qualité en baisse. Il remonte ensuite à la cause : par un contrôle approfondi des ancêtres quand il existe, sinon en remplaçant un suspect à la fois jusqu'à ce que le symptôme disparaisse ; les nœuds innocents gardent leur agent. La topologie est alors mutée : agent de secours ou modèle local Vulkan, tâche découpée, budget réalloué sous le même plafond, nœud facultatif isolé. Avant tout rejeu, Z3 cherche un contre-exemple à sept énoncés : pas de cycle, droits inclus, plafond tenu quels que soient les coûts à venir, rejeu exact, action à effet jamais relancée, agents en quarantaine écartés, structure préservée ; un second calcul, sans solveur, doit être d'accord. Seuls les nœuds dont une entrée a changé repartent. Mesuré sur 320 missions en panne, agents déterministes sans modèle de langue : 320 guéries dont 40 en mode dégradé, cause exacte à chaque fois, aucun résultat faux publié, 17,5 ms par réparation en moyenne ; sans remontée causale, 0 corruption silencieuse guérie sur 40. Limites : chaque panne tirée laisse au moins une issue, donc le taux juge le superviseur et non la gravité des pannes ; une erreur qu'aucun contrôle ne voit n'est pas réparée (7 résultats faux publiés sur 10 dans ce cas, mesuré à part) ; l'état vit en mémoire. |

## Feuille de route : Cycle III, les Noyaux d'Acier Hybrides Rust / PyO3 (étapes 87 à 92)

**v1.81.0 — 92 / 92 étapes accomplies, Cycle III achevé — 6 766 tests Python et 57 tests Rust.** Quatre boucles chaudes passent en Rust, derrière un pont qui rend exactement la même chose en Python quand l'extension n'est pas compilée. Le Cycle III n'ajoute aucun outil MCP et ne remplace aucun module existant : les noyaux sont prêts à être appelés, rien ne les appelle encore en production.

| Étape | Titre | Contenu |
|---:|---|---|
| 87 | Fondation hybride (`rust_core/`, `src/noyau_rust_hybride.py`) | **Livrée (v1.81).** Crate `gnj_rust_core`, une seule extension pour Python 3.11 et plus. Le pont la prend si elle se charge, si elle est complète et si sa version est celle attendue ; sinon il passe au repli Python et dit pourquoi (`etat_noyaux()`). `GNJ_MOTEUR_NOYAU` impose un moteur. Les entrées sont contrôlées une seule fois, avant le choix du moteur : mêmes valeurs, mêmes erreurs. |
| 88 | Biche SIMD (`biche_simd`) | **Livrée (v1.81).** Plus proches voisins sur codes int8, exhaustif et exact sur les codes. AVX2 détecté à l'exécution, calcul portable identique sinon ; la matrice est lue sans copie. |
| 89 | Bouclier de Némée (`nemea_shield`) | **Livrée (v1.81).** Secrets, IBAN, NIR, cartes, emails et formules d'injection en une passe, en temps linéaire et sans allocation dans le noyau. Il précède `securite.py`, il ne le remplace pas : ni base64, ni homoglyphes, ni téléphones. |
| 90 | Sanglier en flux (`sanglier_stream`) | **Livrée (v1.81).** Découpage parallèle de texte, Markdown et JSON, par frontières et rupture d'entropie. Les segments recouvrent le flux exactement, et le résultat ne dépend pas du nombre de fils. |
| 91 | Rejeu quantitatif (`quant_replay`) | **Livrée (v1.81).** Bootstrap du Sharpe, Deflated Sharpe Ratio et Monte-Carlo du repli, reproductibles par graine au bit près. Les trades sont tirés indépendamment : une série de pertes qui s'enchaînent est sous-estimée. |
| 92 | Arène Python contre Rust (`src/arene_python_vs_rust.py`) | **Livrée (v1.81).** Python pur, NumPy et Rust chronométrés sur les mêmes données. Les résultats sont comparés valeur par valeur ; s'ils diffèrent, la commande le signale et sort en erreur. |

| Épreuve | Python pur | NumPy | Rust | Gain sur Python pur | Gain sur NumPy |
|---|---:|---:|---:|---:|---:|
| Recherche int8, 100 000 vecteurs de 384 dimensions, 10 voisins | 886 ms | 5,3 ms | 0,76 ms | × 1 160 | × 7,0 |
| Pare-feu, 100 000 caractères | 47 ms | — | 0,26 ms | × 180 | — |
| Découpage par entropie, 10 Mo de Markdown | 1,5 s | — | 5,9 ms | × 250 | — |
| Bootstrap du Sharpe, 100 000 tirages de 250 trades | 15,2 s | 337 ms | 6,5 ms | × 2 340 | × 52 |
| Monte-Carlo du repli, 100 000 trajectoires de 250 trades | 15,0 s | 371 ms | 6,9 ms | × 2 180 | × 54 |

Médianes de trois passages sur un Ryzen 5 5600 (6 cœurs, AVX2), Windows 11, Python 3.12, NumPy 2.5, conversions du pont comprises ; la machine servait aussi à autre chose, les valeurs bougent jusqu'à un facteur 2. Python pur et NumPy, hors BLAS, n'utilisent qu'un fil, Rust les utilise tous. Pour décider, regarder la colonne NumPy : un gain sur des boucles Python interprétées impressionne mais ne dit pas ce qu'on perdrait à garder NumPy.

```sh
pip install maturin                                   # et Rust : https://rustup.rs (Windows : Build Tools MSVC)
cd rust_core && maturin develop --release && cd ..    # facultatif : sans extension, le repli Python prend la place
python -m src.noyau_rust_hybride                      # moteur actif et raison
python -m src.arene_python_vs_rust                    # comparaison complète, environ 45 s
```

## Feuille de route : Cycle IV, l'Épreuve du Feu : l'Essaim Souverain & Auto-Amélioration Anti-Hallucination (étapes 93 à 97)

**Cycle IV achevé à 100 % (5 étapes sur 5). v1.86.0 — 97 / 100 au total — 7 297 tests Python et 57 tests Rust.** `python -m src.reacteur_souverain_unifie` fait traverser toute la pile à une mission, noyaux Rust compris ; `python -m src.auditeur_repo_temps_reel` audite un dépôt et propose des correctifs certifiés, sans rien écrire ; `python -m src.stress_test_quant_essaim` juge cinq stratégies synthétiques ; `python -m src.usine_agents_b2b_souverains` forge et certifie trois agents métiers ; `python -m src.grand_tournoi_production --bilan` les attaque ensemble et signe le bilan du cycle. Liste cochable : [ROADMAP.md](ROADMAP.md).

| Étape | Titre | Contenu |
|---:|---|---|
| 93 | Réacteur souverain unifié et auto-amélioration anti-hallucination (`src/reacteur_souverain_unifie.py`) | **Livrée (v1.82).** Six étages : sas Rust, mémoire int8, plan prouvé, jetons atténués, essaim réparé en vol sous budget et tribunal, passeport W3C avec certificat Z3 global. `optimiser_structure_sous_preuve` n'adopte un patch que s'il est ancré dans le dépôt, prouvé équivalent par Z3 et mesuré meilleur ; sinon la copie revient à son empreinte SHA-256. Preuve limitée aux fonctions sans boucle sur `int`, `bool` et `str` : hors de là, rejet. Le dépôt n'est jamais écrit, le patch est rendu en diff. |
| 94 | Auditeur et réparateur de dépôt réel (`src/auditeur_repo_temps_reel.py`) | **Livrée (v1.83).** `src/` entier (55 fichiers, 68 000 lignes) lu en 0,84 s : empreinte SHA-256, pare-feu Rust, un seul parcours AST par fichier. Un correctif n'est essayé que si le fichier, le symbole et le défaut existent ; il l'est sur une copie réversible, et Z3 vérifie que les exports sont conservés, que le risque baisse et que rien d'autre n'a bougé. La preuve ne dit pas que le comportement est identique : chaque correctif annonce son effet, et ceux qui peuvent changer un résultat ne sont jamais appliqués seuls. Lecture seule par défaut. |
| 95 | Réacteur quantitatif et stress-test Rust (`src/stress_test_quant_essaim.py`) | **Livrée (v1.84).** Un analyste mesure la stratégie, un avocat du diable triple sa volatilité, Z3 contrôle quatre limites (DSR ≥ 0,95, perte d'un jour ≤ 2,5 %, exposition ≤ 15 %, repli P99 ≤ 10 %), le tribunal tranche, et le verdict est scellé SHA-256 : `APPROUVE_DEMO`, `QUARANTAINE_PREVENTIVE` ou `REJET_CONSTITUTIONNEL`. Bootstrap et Monte-Carlo, 100 000 trajectoires chacun sur 252 jours : 8,6 ms en médiane (objectif annoncé : 8 ms), 470 ms avec le repli Python, mêmes nombres. La preuve porte sur les mesures, pas sur l'avenir ; le DSR ne voit le surapprentissage que si le nombre d'essais est déclaré. |
| 96 | Usine à agents B2B souverains (`src/usine_agents_b2b_souverains.py`) | **Livrée (v1.85).** Trois métiers prêts à régler : réceptionniste d'artisan (tarifs au catalogue, remise au-delà du plafond et litige soumis à un humain), coffre-fort juridique (aucun cloud, secrets masqués, chaque envoi signé par une personne), tuteur (jamais le corrigé d'un examen en cours). Chaque agent reçoit un passeport atténué, le pare-feu Rust, un sas humain et un journal chaîné. Z3 prouve que sa politique tient pour toute demande possible ; un jumeau isolé subit ensuite au moins 21 attaques. Certificat scellé SHA-256 : `CERTIFIE_PRODUCTION` ou `REJETE`, en 181 à 369 ms. La preuve porte sur la politique, pas sur le modèle de langage ; un nom de client n'est protégé que s'il est déclaré. |
| 97 | Grand tournoi adversarial et auto-amélioration finale (`src/grand_tournoi_production.py`) | **Livrée (v1.86).** Quatre vagues mêlées (intrusions, pannes en vol, budget saturé, violations constitutionnelles) contre le réacteur et les trois agents B2B, quatre missions à la fois. Une mission survit si l'attaque est contenue, si rien n'a fui et si la cible rend encore un service légitime : 40 sur 40, P95 de 1,1 à 1,3 s. Budget épuisé, les appels passent au nœud local (RX 6700 XT, port 8080), à 0 € hors électricité. La campagne essaie chaque correctif sur une copie ; Z3 prouve que les exports sont conservés et que le risque baisse, sinon retour à l'empreinte SHA-256. Sur `src/` : 48 fichiers améliorables, risque 2 519 → 2 268, en lecture seule. Bilan du cycle signé. La liste d'attaques est finie : 100 % ne vaut que pour elle. |

## Feuille de route : Cycle V, GNJ Venture Arena : le Colisée Économique 10M Vies & Preuve Z3 (étapes 98 à 100)

**Cycle V achevé, et avec lui la feuille de route : 100 / 100 étapes. L'étape 101 la prolonge (v1.91.0), puis le Cycle VI.** `python -m src.observatoire_venture_100` ouvre le cockpit sur http://127.0.0.1:8800 ; `python -m src.colisee_economique_10m` et `python -m src.tribunal_colisee_z3` restent utilisables seuls.

### Bilan des cinq cycles

| Cycle | Étapes | Ce qu'il a livré |
|---|---|---|
| I. Socle et Travaux | 1 à 73 | RAG hybride évalué, serveur MCP, agents et banc d'essai, Symphonies N°4 à N°6, 12 Travaux d'Hercule |
| II. Agents gouvernés | 74 à 86 | Budgets, sas de validation humaine, tribunal d'agents, traces W3C prouvées par Z3 |
| III. Noyaux d'acier | 87 à 92 | Quatre noyaux Rust / PyO3, avec un repli Python au résultat identique |
| IV. Épreuve du feu | 93 à 97 | Réacteur souverain, auditeur de dépôt, stress-test quantitatif, agents B2B, tournoi adversarial |
| V. Venture Arena | 98 à 100 | Colisée de 10 millions de vies, tribunal Z3 sur 100 €, observatoire et cockpit web |

### Les trois étapes du Cycle V

| Étape | Titre | Contenu |
|---:|---|---|
| 98 | Colisée Rust 10 millions de vies et gouverneur thermique (`rust_core/src/colisee_economique.rs`) | **Livrée (v1.87).** Dix millions de vies d'un an en 0,37 s, soit 27 millions de vies par seconde (8 fils, mesure de ce poste). Lots de 50 000 vies, 8 fils au plus même si l'on en demande plus, 2,75 Mo estimés et environ 1 Mo mesuré. Chaque vie part de 100 €, paie ses tokens, ses charges et les frais Stripe (1,5 % + 0,25 €), sous une météo chaotique et des Cygnes Noirs. Les stratégies rentables sont croisées d'une génération à l'autre : la survie passe de 21 % à 51 %. Les cinq meilleures sont rejouées sur des vies neuves, car la sélection garde aussi des vies chanceuses. Repli NumPy (`src/colisee_economique_10m.py`) au résultat identique. Marchés, prix des tokens et météo sont des hypothèses : rien ici ne prédit un revenu. Le gouverneur limite fils et mémoire, il ne lit aucune température. |
| 99 | Tribunal Z3 et anticorps économiques (`src/tribunal_colisee_z3.py`) | **Livrée (v1.88).** Trois seuils scellés SHA-256 sont tirés des dix millions de vies : coût d'acquisition ≤ 35,53 % du panier, tokens ≤ 51,55 % du revenu, réserve ≥ 27,64 €. Chaque dépense est jugée par Z3 avant d'être inscrite : éthique, 100 € au plus, plancher de 75 € (sinon arrêt d'urgence définitif), anticorps, et au-delà de 10 € un jeton humain signé Ed25519, à usage unique et lié au contenu exact. Z3 prouve aussi, pour toute dépense, que la perte ne dépasse pas 25 € : les revenus sont inscrits mais jamais réinjectés. Grand livre chaîné et trace W3C prouvée. Le module décide et inscrit, il ne paie rien. Les seuils viennent d'un marché simulé, la liste des tournures interdites est finie, et plusieurs petites dépenses peuvent se suivre sans humain jusqu'au plancher. |
| 100 | Observatoire Venture 100 € et cockpit « GNJ Venture Arena » (`src/observatoire_venture_100.py`) | **Livrée (v1.90).** Un budget d'essai de 100 € suivi au micro-euro : capital, revenus déclarés, tokens, frais Stripe, marge. Chaque vague du Colisée durcit le marché de génération en génération et met ses anticorps en vigueur. Une dépense de plus de 10 €, tokens compris, attend un clic humain, qui signe un jeton Ed25519 à usage unique. L'arrêt d'urgence bloque dépenses et approbations, même pendant une vague, et survit au redémarrage. État scellé SHA-256 et HMAC : altéré, il bloque tout. Cockpit web en bibliothèque standard, sur 127.0.0.1, protégé contre les sites ouverts dans le même navigateur. Rien n'est payé, et les revenus sont déclarés, pas lus chez Stripe. Un programme du même compte peut cliquer à la place de l'humain. La télémétrie pour le port 8799 est prête (`/api/telemetrie`, `--exporter`), mais ce cockpit, dans le dépôt Cerveau2, ne l'affiche pas encore. |
| 101 | GNJ Venture Arena, Génération II auto-apprenante (`src/generateur_ventures_gnj.py`) | **Livrée (v1.91).** Les meilleurs génomes de chaque niche passent d'une vague à l'autre : ils sont croisés avec les survivants de la vague, puis notés sur un banc de vies toujours identique, donc comparable. Un clic dans le cockpit propose trois plans, un par verticale de GNJ AGENCY (Révise Sup, vitrines locales, coffre-fort IA local, micro-outils B2B), calculés pour tenir sous les anticorps et, ensemble, au-dessus de 75 €. Un second clic soumet un plan au tribunal Z3, avec la validation humaine habituelle au-delà de 10 €. Le résultat réel d'un plan approuvé corrige la confiance, les clients attendus et le prix de sa verticale, sans toucher au capital, au grand livre ni aux seuils. Le croisement se fait dans une vague d'affinage NumPy de 36 000 vies : le noyau Rust, lui, repart toujours de zéro. Prix, contacts et budgets du catalogue sont des hypothèses, et les conversions viennent d'un marché simulé : seuls les retours réels ont valeur de preuve. |

## Feuille de route : Cycle VI, l'Incubateur Autonome : le Maître des 100 EUR & Moteurs Rust (étapes 102 à 106)

**Cycle clos, 5 étapes livrées sur 5 : v1.96.0 — 8 097 tests Python et 89 tests Rust.** `python -m src.explorateur_niches_100eur` lance la simulation et affiche les tranches ; `python -m src.validateur_demande_reelle` montre le radar et les trois verdicts sur des signaux inventés ; `python -m src.forge_actifs_independants` forge et certifie trois actifs pour un vendeur inventé ; `python -m src.conseil_strategique_elite` montre un coup certifié et un veto ; `python -m src.bapteme_feu_100eur [--complet]` joue toute la chaîne en répétition générale.

Les agents n'exploitent aucun projet existant : ils partent de zéro, sur les marchés FR et EN, avec 100 € cloisonnés et sans tâche
humaine d'exploitation. Une dépense part seule jusqu'à 30 € si la certitude Z3 est de 100 % ; sinon, un humain valide. Le capital
ne descend jamais sous 75 €. Ce plancher prime : avec 100 € de capital, 25 € au plus sont engageables.

| Étape | Titre | Contenu |
|---:|---|---|
| 102 | Explorateur de niches vierges FR/EN et simulateur d'attribution Rust (`src/explorateur_niches_100eur.py`) | **Livrée (v1.92).** Cinq millions de lancements de 90 jours simulés en 45 ms (8 fils au plus, mesure de ce poste), pour six archétypes automatisables sur deux marchés. La valeur est attribuée aux cinq canaux par Shapley, en entiers, et Thompson répartit l'enveloppe par tranches de 30 € au plus. Un repli numpy rend le même résultat au bit près. Une idée qui demande une tâche humaine ou touche à un projet existant est écartée. Z3 prouve les quatre règles de dépense pour tout montant et tout capital. La certitude Z3 porte sur ces règles, pas sur le succès commercial, et les tables de marché restent des hypothèses. |
| 103 | Validateur de demande réelle et test de traction à 0 € (`src/validateur_demande_reelle.py`) | **Livrée (v1.93).** Les signaux FR et EN d'un même besoin sont réunis et notés sur 100 : volume récurrent, urgence, absence de solution simple, capacité à payer. Une tâche humaine écarte le besoin. Le protocole de test ne prévoit que des dépenses nulles : pages d'inscription A/B, canaux gratuits, cibles fixées d'avance. Z3 juge ensuite quatre obligations : coût de 0,00 €, au moins 50 visiteurs uniques, taux d'intention au-dessus du seuil de rentabilité tiré de l'explorateur, aucune tâche humaine. Verdict : feu vert, prolongation ou abandon, dans un certificat scellé SHA-256. Avec 100 €, le feu vert ouvre 25 €, car le plancher de 75 € prime. Les signaux et les mesures sont fournis par l'appelant : le module ne collecte rien, ne publie rien et ne prouve pas que les chiffres reçus sont vrais. |
| 104 | Forge d'actifs indépendants clés en main (`src/forge_actifs_independants.py`) | **Livrée (v1.94).** Sans certificat `FEU_VERT_BUDGET_30EUR` intact et délivré pour cette idée, rien n'est fabriqué. Quatre ateliers produisent un livrable qui fonctionne : convertisseur de relevés CSV, modèles de suivi de chantier, script d'alerte d'expiration, calculateur décrit par l'appelant. Le package contient aussi la page de vente FR ou EN, la configuration Stripe, le serveur qui livre le ZIP après un webhook signé, et le plan de production de textes sur la RX 6700 XT (port 8080, 0,0000 €/token hors électricité). Z3 juge six obligations : coût d'au plus 30 €, reste d'au moins 75 €, livraison automatique, conformité et pare-feu sans alerte, feu vert et budget ouvert, production locale gratuite. Sans identité du vendeur et lien de paiement réel, le passeport est refusé. Rien n'est mis en ligne ni créé chez Stripe, et les contrôles légaux ne remplacent pas un juriste. |
| 105 | Grand Conseil stratégique et MCTS économique Rust (`src/conseil_strategique_elite.py`) | **Livrée (v1.95).** Un million de séquences de neuf décisions sur 90 jours explorées en 65 ms (UCB1, 8 fils au plus, moins de 15 Mo, mesures de ce poste). Le test A/B bayésien exact prend environ 1 µs. Un repli Python rend les mêmes résultats au bit près, sur 20 000 séquences par défaut. Le montant protégé vaut 75 € plus les bénéfices nets encaissés, jusqu'à 100 €, et ne baisse jamais ; seul le surplus se réinvestit. Quatre rôles déterministes jugent le meilleur coup : une seule obligation non démontrée donne `VETO_Z3`, sinon `COUP_STRATEGIQUE_CERTIFIE_Z3`, scellé SHA-256. L'observatoire inscrit le verdict à son journal sans rien dépenser. Les effets des actions sont des hypothèses : les montants simulés ne sont pas des prévisions. |
| 106 | Baptême du feu 100 EUR et console autonome dans le cockpit J.A.R.V.I.S., port 8800 (`src/bapteme_feu_100eur.py`) | **Livrée (v1.96).** La chaîne complète tourne sans humain : niche, test à 0 €, actif forgé, cascade hors échantillon, Grand Conseil, certification Z3, grand livre SHA-256. En mode complet, la cascade simule 930 millions de vies en 29,6 s sur ce poste ; en mode rapide, elle prend moins d'une seconde. Une stratégie qui ne tient pas dans des mondes jamais vus est rejetée. Au-delà d'un ROI net de 2,0, l'actif est refait dans l'autre langue. `BAPTEME_FEU_CERTIFIE_Z3` exige des mesures de demande déclarées et un vendeur identifié ; sinon le verdict est `REPETITION_GENERALE_Z3` et autorise 0 €. Rien n'est payé ni publié : la mise en ligne réelle reste à faire. |

## Étape 107 : serveur MCP natif en Rust pur (`gnj_mcp_rust`)

**Livrée (v1.97.0) — 8 166 tests Python et 104 tests Rust.** Un exécutable de 450 Ko sert trois outils MCP sur stdio (JSON-RPC 2.0, protocole 2025-11-25), sans Python, sans réseau et sans nouvelle dépendance.

| Outil | Rôle | Temps dans l'outil | Aller-retour |
|---|---|---:|---:|
| `audit_securite_nemea_rust` | injections, secrets et données personnelles, dans un texte ou un JSON (1 Kio ici) | 4 µs | 54 µs |
| `statut_usine_rust` | version, démarrage à froid, invariants | 5 µs | 54 µs |
| `simuler_colisee_rust` | vies économiques simulées, 8 fils au plus : 1 000 vies | 2,1 ms | 2,2 ms |
| | 1 000 000 vies | 46 ms | 46 ms |

Médianes sur un Ryzen 5 5600, Windows 11, vues d'un client Python. Démarrage à froid : 15,5 ms, du lancement du processus à la réponse à `initialize`. Le Colisée ne descend pas sous la milliseconde : il crée ses fils et rejoue ses meilleures stratégies, même pour peu de vies.

```sh
python -m src.mcp_rust_bridge --compiler     # cargo build --release --bin gnj_mcp_rust
python -m src.mcp_rust_bridge --banc         # démarrage à froid et latences
python -m src.mcp_rust_bridge --inscrire     # ajoute gnj-mcp-rust à .mcp.json, sans toucher aux autres serveurs
```

`AUTORISE` veut dire que rien n'a été reconnu, pas que le texte est sans danger : paraphrases, base64, homoglyphes, téléphones et adresses IP passent. Ce filtre précède `securite.py`, il ne le remplace pas.

## Étape 108 : bus d'événements MCP temps réel, sans polling

**Livrée (v1.98.0) — 8 198 tests Python et 109 tests Rust.** `gnj_mcp_rust` écoute en UDP sur 127.0.0.1 et pousse chaque événement à son client MCP dès réception. La ressource `gnj://events/bus` garde les 100 derniers.

| Mesure (Ryzen 5 5600, 1 000 envois) | Médiane | p95 |
|---|---:|---:|
| Push de bout en bout, de l'appel Python à la notification reçue | 0,050 ms | 0,059 ms |
| Appel de `publier_evenement_mcp` | 0,028 ms | 0,034 ms |

```python
from src.mcp_event_push import publier_evenement_mcp
publier_evenement_mcp("angle-mort", "rendu_termine", "EP05 prêt", metadonnees={"episode": "EP05"}, port=8811)
```

Donner le même port au serveur par `GNJ_MCP_EVENT_PORT` ; sinon il en prend un libre, affiché par `inspecter_bus_evenements_rust`. QuantLab, Angle Mort et le cockpit peuvent copier ce seul fichier, sans dépendance ; ils ne sont pas encore branchés. UDP n'accuse pas réception et n'authentifie pas : tout programme du poste peut publier, un événement est une donnée, jamais une instruction.

## Étape 109 : client Claude natif en Rust (`claude_rust_bridge`)

**Livrée (v1.99.0) — 8 251 tests Python et 119 tests Rust.** `gnj_mcp_rust` et `gnj_rust_core` appellent l'API Messages d'Anthropic, ou un serveur compatible du poste, en JSON ou en flux SSE, sans nouvelle dépendance. L'ordre est fixe : bouclier de Némée, budget, puis réseau. Un appel bloqué n'ouvre aucune connexion.

| Mesure (Ryzen 5 5600, 1 000 appels, serveur simulé sur 127.0.0.1) | Médiane | p95 |
|---|---:|---:|
| Bouclier, prompt bloqué | 1,2 µs | 1,7 µs |
| Premier texte du flux (TTFT) | 0,23 ms | 0,26 ms |
| Appel complet, flux SSE | 0,31 ms | 0,35 ms |
| Appel complet par l'outil MCP `consulter_claude_rust` | 0,47 ms | 0,55 ms |

Ces durées sont celles du client seul : un vrai modèle y ajoute son temps de réponse. Aucune requête payante n'a été envoyée.

```python
from src.pont_claude_rust import consulter_claude
rendu = consulter_claude("Résume ce contrat en trois points.", budget_max_eur=0.25)
rendu["statut"]   # REPONSE, BLOQUE_NEMEA, BLOQUE_BUDGET ou ECHEC
```

| Variable | Rôle |
|---|---|
| `ANTHROPIC_API_KEY` | clé de l'API ; jamais un argument de l'outil MCP |
| `ANTHROPIC_BASE_URL` | autre adresse, par exemple `http://127.0.0.1:8080` pour un modèle local |
| `GNJ_CLAUDE_BUDGET_EUR` | dépense ouverte hors du poste ; absente, elle vaut 0 et rien ne part vers Internet |

`budget_max_eur` borne la dépense cumulée du processus, 25 € au plus. Avant l'envoi, le coût maximal possible est réservé : un jeton par octet en entrée, `max_tokens` en sortie. `python -m src.pont_claude_rust` essaie la chaîne en simulation, `--reel` appelle le serveur configuré. `https://` passe par le TLS de Windows : ailleurs, seul un serveur du poste est joignable.

## Étape 110 : audit visuel et OpenTelemetry en Rust (`audit_visuel_otel`)

**Livrée (v2.0.0) — 8 313 tests Python et 128 tests Rust.** `gnj_mcp_rust` gagne deux outils, sans nouvelle dépendance.

- `capturer_audit_visuel_rust` rend un bloc texte et un bloc MCP `image` : la carte d'état du serveur en PNG (vert = sain, rouge = alerte, bleu = actif), ou un PNG d'un dossier autorisé.
- `exporter_telemetrie_otel_rust` rend les dernières requêtes en OTLP/JSON (`resourceSpans`), prêt pour `POST /v1/traces`. Ni arguments ni résultats n'y figurent, et rien n'est envoyé.

| Mesure (Ryzen 5 5600, 1 000 appels) | Médiane | p95 |
|---|---:|---:|
| Carte PNG de 816 × 324 et base64, en Rust | 0,41 ms | 0,53 ms |
| Trace OTLP de 32 requêtes, en Rust | 0,15 ms | 0,19 ms |
| Les deux, en Rust | 0,57 ms | 0,71 ms |
| Image par MCP, aller-retour | 0,54 ms | 0,68 ms |
| Trace par MCP, aller-retour | 0,60 ms | 0,72 ms |

```python
from src.audit_visuel_mcp_otel import capturer_audit, exporter_telemetrie
from src.mcp_rust_bridge import ClientMcpRust
with ClientMcpRust() as client:
    capturer_audit(client, [("Audit Z3", "SAIN")]).png   # octets du PNG, vérifiés
    exporter_telemetrie(client)                          # charge OTLP/JSON, vérifiée
```

Le serveur ne lance pas Z3 : une tuile ajoutée par l'appelant est marquée `DECLARE` sur l'image. Il ne lit aucun fichier tant que `GNJ_MCP_IMAGE_DIR` n'est pas posé. Même alors, il refuse `..`, les chemins absolus, les liens qui sortent du dossier et tout ce qui n'est pas un PNG intègre. `python -m src.audit_visuel_mcp_otel --image carte.png --trace trace.json` écrit les deux fichiers.

## Étapes 111 à 113 : cache de préfixes, filiation prouvée et indexeur multimodal (ouverture du Cycle VIII)

**Livrées (v2.3.0) — 8 477 tests Python et 128 tests Rust.** Trois modules Python, sans nouvelle dépendance ni appel réseau.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 111 | `src/cache_prefixe_souverain.py` | Range outils, instructions et documents dans un ordre stable, pose les points de cache de l'API Claude et retire les passages répétés. Un cache local prévoit les succès et le coût. |
| 112 | `src/graphe_filiation_prouvee.py` | Relie une affirmation à sa source primaire, citation par citation. Z3 contrôle dates, empreintes SHA-256 et absence de boucle. Sans chaîne prouvée, l'affirmation reste `HYPOTHESE_NON_CORROBOREE`. |
| 113 | `src/indexeur_multimodal_z3.py` | Lit tableaux, schémas (Mermaid, ASCII) et texte sorti d'un OCR, vérifie les totaux avec Z3 et désigne la cellule fautive quand elle est la seule explication possible. |

Limites : le cache de l'étape 111 est une prévision (tokens estimés, délais simulés), pas une mesure de l'API. `FAIT_ETABLI` veut dire « remonte à une source primaire », pas « vrai ». L'indexeur part de texte : il ne lit pas les images. Ces modules s'utilisent en Python et ne sont pas encore exposés en outils MCP.

## Étapes 114 à 116 : index hybride et pare-feu RGPD en Rust, contrats d'agents prouvés par Z3

**Livrées (v2.6.0) — 8 804 tests Python et 162 tests Rust.** Sans nouvelle dépendance ni appel réseau.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 114 | `rust_core/src/index_hybride_rust.rs`, `src/index_hybride_rapide.py` | Index en mémoire : similarité cosinus et BM25 fusionnés par rang réciproque, filtre par métadonnée, ajout et suppression à chaud. |
| 115 | `rust_core/src/rgpd_stream_rust.rs`, `src/parefeu_rgpd_rust.py` | Remplace les données personnelles par des jetons (`[EMAIL_01]`) avant l'envoi, puis les remet dans la réponse, même si un jeton est coupé entre deux fragments du flux. |
| 116 | `src/compilateur_contrats_agents.py` | Vérifie avec Z3 qu'un contrat d'agent n'est pas contradictoire, puis autorise, soumet à un humain ou bloque chaque action. |

Les étapes 114 et 115 utilisent le noyau Rust s'il est compilé, sinon un miroir Python. Médianes sur le poste de développement :

| Opération | Rust | Miroir Python |
|---|---|---|
| Recherche, 2 000 documents de 384 dimensions | 0,61 ms | 1,25 ms |
| Pseudonymisation de 2 052 caractères | 0,02 ms | 1,97 ms |
| Réhydratation d'un flux de 215 fragments | 0,25 ms | 0,47 ms |

Limites : un texte pseudonymisé reste une donnée personnelle au sens du RGPD, et une personne n'est reconnue que derrière un titre civil. Z3 prouve le respect des règles à partir des faits déclarés par l'appelant, pas leur vérité. Ces modules ne sont pas encore exposés en outils MCP.

## Étapes 117 à 119 : évaluation adversariale, gouverneur FinOps et générateur SI B2B (clôture du Cycle VIII)

**Livrées (v2.9.0) — 119/119 étapes achevées, Cycle VIII complet — 9 011 tests Python et 162 tests Rust.** Trois modules Python, sans nouvelle dépendance ni appel réseau.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 117 | `src/usine_eval_adversariale.py` | Génère des pièges reproductibles en français et en anglais (injections, calculs faux, anachronismes, fuites de données personnelles, citations inventées) et mesure la défense d'un pipeline. |
| 118 | `src/simulateur_charge_essaim.py` | Simule un essaim d'agents entre GPU local et cloud. Le gouverneur déleste selon la VRAM et le budget, et Z3 prouve qu'aucun des deux plafonds n'est dépassé. |
| 119 | `src/generateur_si_b2b_gnj.py` | Tire d'un cahier des charges un dossier d'architecture : niveau de risque AI Act présumé, contrôles AI Act et RGPD, devis et planning. |

`python -m src.simulateur_charge_essaim --agents 100 --missions 5 --budget 1` lance une simulation : 500 missions servies pour 0,81 €, soit 84 % de moins que le tout-cloud, au prix d'une longue attente (latence médiane simulée d'environ 16 minutes, tous les agents partant en même temps).

Limites : les 100 % de la cible de référence étalonnent le banc de l'étape 117, ils ne prouvent pas une résistance générale. L'étape 118 est une simulation dont une partie des hypothèses reste à mesurer, et elle ne lit aucun capteur de température. Le dossier de l'étape 119 n'est ni une certification ni un avis juridique, et ses prix sont à valider avant envoi. Ces modules ne sont pas encore exposés en outils MCP.

## Étapes 120 à 122 : garde-boucle MCP comptable, moteur de règles Z3 et passerelle SAS expert (Cycle IX)

**Livrées (v3.2.0) — 122/125 étapes achevées — 9 270 tests Python et 162 tests Rust.** Trois modules Python, sans nouvelle dépendance ni appel réseau. Le code Rust n'a pas changé depuis la v2.6.0.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 120 | `src/garde_boucle_mcp_comptable.py` | Coupe les boucles d'un agent branché sur un ERP : page déjà lue, appel identique répété, plafond d'appels par mission. Donne une clé d'idempotence à chaque écriture et écarte l'écho de ses propres webhooks. |
| 121 | `src/moteur_regles_cabinet_z3.py` | Contrôle un lot d'écritures selon le profil du dossier (forme juridique, régime de TVA, statut du dirigeant, secteur). Verdict : prêt pour le brouillard, rejeté avec la référence du texte, ou escaladé à l'expert. |
| 122 | `src/passerelle_mcp_cegid_souveraine.py` | N'expose à l'IA que des outils de lecture et de dépôt en brouillard. Un humain approuve ou refuse chaque lot, et tout est inscrit dans un journal chaîné par SHA-256. |

Limites : aucun ERP Cegid n'est connecté, les lectures portent sur un grand livre fourni en mémoire. Les trois modules ne s'appellent pas encore entre eux : c'est à l'appelant de les enchaîner. Compteurs, file et journal sont perdus à l'arrêt du processus. La passerelle écarte les noms de machines mais n'authentifie personne. Le moteur ne couvre qu'une partie des règles et ne remplace pas l'avis d'un expert-comptable.

## Étapes 123 à 125 : rapprochement bancaire Z3, révision TVA CA3 et cockpit cabinet (clôture du Cycle IX)

**Livrées (v3.5.0) — 125/125 étapes achevées, Cycle IX complet — 9 469 tests Python et 162 tests Rust.** Trois modules Python, sans nouvelle dépendance. Le code Rust n'a pas changé depuis la v2.6.0.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 123 | `src/rapprochement_bancaire_z3.py` | Rapproche les mouvements bancaires (512) des comptes de tiers (401, 411), une facture à la fois ou par groupes de 2 à 4. Chaque proposition est prouvée par Z3 au centime. La confiance est plafonnée en cas d'ambiguïté, et un IBAN qui change déclenche une alerte pour l'expert. |
| 124 | `src/controle_tva_revision_z3.py` | Compare la TVA collectée comptabilisée à la TVA théorique par taux, sous preuve Z3. Signale les comptes d'attente non soldés, les caisses et banques créditrices et les doublons fournisseurs probables, dans une note scellée par SHA-256. |
| 125 | `src/cockpit_cabinet_comptable.py` | Cockpit web local qui joue trois scénarios : saisie validée par l'expert, boucle MCP neutralisée, écriture rejetée par une règle fiscale. Il enchaîne le pare-feu RGPD (115) et les étapes 120 à 122. Deux panneaux lancent en direct les étapes 123 (rapprochement 512, alerte IBAN) et 124 (TVA CA3 multi-taux, révision des comptes 471 et 530). |

`python -m src.cockpit_cabinet_comptable --ouvrir` ouvre le cockpit sur http://127.0.0.1:8805/.

Limites : le cockpit est une démonstration sur des données fictives. Il n'appelle aucun modèle de langage, son ERP est simulé en mémoire et l'expert n'est pas authentifié. Ses panneaux de rapprochement et de TVA tournent sur des jeux d'essai fixes : ils n'importent ni relevé ni balance. Le rapprochement ne gère ni le lettrage partiel ni la compensation entre facture et avoir. Le contrôle de TVA ne cadre que la TVA collectée, et ne remplit ni ne télétransmet aucune déclaration CA3. Un doublon signalé est probable, pas prouvé.

## Étapes 126 à 128 : FEC DGFiP, contrôle de factures et charges du dirigeant prouvés par Z3

**Livrées (v3.8.0) — 128 étapes achevées — 9 745 tests Python et 162 tests Rust.** Trois modules Python, sans nouvelle dépendance ni appel réseau. Le code Rust n'a pas changé depuis la v2.6.0.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 126 | `src/generateur_fec_dgfip_z3.py` | Génère le fichier des écritures comptables (FEC, article A. 47 A-1 du LPF), relit les octets produits et prouve dessus l'équilibre, les dates et la numérotation. Le certificat porte l'empreinte SHA-256 du fichier. |
| 127 | `src/extracteur_factures_z3.py` | Contrôle une facture déjà structurée : SIREN et TVA intracommunautaire, lignes, TVA par taux et totaux au centime. Signale les doublons et propose l'imputation comptable. |
| 128 | `src/simulateur_charge_sociale_z3.py` | Calcule l'impôt sur les sociétés (15 % jusqu'à 42 500 €, puis 25 %). Contrôle le régime social du dirigeant, les tranches A et B et l'équation du bulletin. Aucun chiffre n'est rendu sans preuve. |

Limites : la preuve porte sur la forme et l'arithmétique, pas sur la sincérité des écritures, et le FEC reste à passer dans l'outil Test Compta Demat de la DGFiP. L'étape 127 ne lit ni PDF ni image, et ne vérifie pas que l'entreprise existe. L'étape 128 suppose un exercice de douze mois et ne calcule ni la contribution de 3,3 %, ni les crédits d'impôt, ni le report des déficits. Ces modules ne sont reliés ni au cockpit ni au serveur MCP.

## Étapes 129 à 131 : gouverneur GPU local, piste d'audit Merkle et chaos MCP Cegid (clôture du Cycle X)

**Livrées (v4.1.0) — 131 étapes achevées, Cycle X complet — 10 061 tests Python (12 ignorés) et 162 tests Rust (1 ignoré).** Trois modules Python, sans nouvelle dépendance ni appel réseau. Le code Rust n'a pas changé depuis la v2.6.0.

| Étape | Module | Ce qu'il fait |
|---|---|---|
| 129 | `src/gouverneur_gpu_local_cabinet.py` | Ordonne les missions IA du cabinet sur un seul GPU : TVA CA3 urgente, puis clôture de bilan, puis révision courante. Préempte entre deux étapes, reprend sur un état vérifié par SHA-256, respecte un budget VRAM et refuse les destinations hors du réseau déclaré. |
| 130 | `src/journal_audit_expert_z3.py` | Relie chaque pièce à l'analyse IA, à la preuve Z3 et à la signature Ed25519 de l'expert-comptable. Maillons chaînés et arbre de Merkle : une altération est détectée. L'export est bloqué s'il manque une signature. |
| 131 | `src/simulateur_dialogue_cegid_mcp.py` | Joue 20 scénarios de panne contre un ERP simulé, avec et sans contrôleur. Avec lui : 20 sur 20 maîtrisés, aucune boucle infinie, aucune écriture définitive. Sans lui, 17 scénarios bouclent. Lancer : `python -m src.simulateur_dialogue_cegid_mcp`. |

Limites : le besoin en VRAM est calculé d'après le profil du modèle, pas mesuré, et le contrôle réseau n'est pas un bac à sable contre un code hostile. La signature de l'étape 130 n'est pas une signature qualifiée au sens d'eIDAS ; sans ancrage ni liste de signataires conservés ailleurs, qui détient le journal peut le reconstruire en entier. L'étape 131 ne contacte aucun logiciel Cegid : ses pannes et ses codes d'erreur sont ceux du simulateur. Ces modules ne sont reliés ni au cockpit ni au serveur MCP.

## Étapes 132 à 135 : parseur de documents, règles apprises, mémoire temporelle et coffre post-quantique (ouverture du Cycle XI)

**Livrées (v4.5.0) — 135 étapes sur 139 — 10 291 tests Python (12 ignorés) et 189 tests Rust (1 ignoré).** Trois noyaux Rust, chacun doublé d'un miroir Python au résultat identique, et un moteur Python sur Z3.

| Étape | Modules | Ce qu'il fait |
|---|---|---|
| 132 | `rust_core/src/doc_hyper_parser.rs`, `src/hyper_parseur_documents.py` | Transforme un texte, un PDF ou les mots d'un OCR en titres, paragraphes, listes, champs et tableaux. Répare un montant mal lu (`1O,5O`) seulement s'il en a la forme, et journalise chaque réparation. Banc : `python -m src.hyper_parseur_documents --banc`. |
| 133 | `src/synthese_regles_cegis_z3.py` | Apprend une règle de décision lisible par contre-exemples (CEGIS), à partir d'une spécification, d'un oracle, d'exemples et de garde-fous. Face à une spécification, l'équivalence est prouvée sur tout le domaine. Démonstration : `python -m src.synthese_regles_cegis_z3`. |
| 134 | `rust_core/src/graphe_temporel_rust.rs`, `src/memoire_temporelle_rapide.py` | Garde quand un fait est vrai et quand on l'a su : une correction n'efface rien. Rappelle les souvenirs par thème puis par épisode. Journal chaîné en SHA-256. Banc : `python -m src.memoire_temporelle_rapide`. |
| 135 | `rust_core/src/crypto_post_quantique.rs`, `src/coffre_post_quantique.py` | Scelle un contenu par X-Wing (ML-KEM-768 + X25519) et AES-256-GCM, et le signe deux fois (Ed25519 et ML-DSA-65). Banc : `python -m src.coffre_post_quantique`. |

Mesures sur le poste de développement, médianes, moteurs comparés sur la même entrée :

| Mesure | Rust | Miroir Python |
|---|---|---|
| Analyse de 2 000 pages (1 million de caractères) | 72 ms | 554 ms |
| Rappel parmi 20 000 souvenirs, par descente (760 vecteurs comparés) | 0,09 ms | 6,5 ms |
| Même rappel, exhaustif | 1,0 ms | 34 ms |
| Sceller, puis ouvrir 1 Mio | 5,2 ms, puis 4,6 ms | 4,8 ms, puis 4,4 ms (OpenSSL) |

Le rappel par descente retrouve ici les dix mêmes souvenirs que la recherche exhaustive, sur des thèmes de synthèse bien séparés : des données réelles peuvent faire moins bien. En cryptographie, Rust n'est pas plus rapide qu'OpenSSL ; les deux implémentations servent à se contrôler l'une l'autre, et les trois vecteurs officiels de X-Wing passent.

Limites : l'étape 132 ne lit aucune image ; une page sans couche de texte est signalée, et doit d'abord passer par un moteur d'OCR. Elle prend une prose sur deux colonnes pour un tableau. À l'étape 133, une règle apprise d'un oracle n'est sûre que si la vraie règle tient dans le gabarit, où chaque nombre joue dans un seul sens. À l'étape 134, l'encodeur fourni compare des mots, pas leur sens : pour un rappel sémantique, lui donner un modèle d'embedding. À l'étape 135, la signature n'est pas qualifiée au sens d'eIDAS, et les crates de cryptographie n'ont pas d'agrément ANSSI. Ces modules ne sont reliés ni au cockpit ni au serveur MCP.

## Étapes 136 à 139 : routeur à 0 token, forge de mutations, bus zéro-copie et pilote de performance (clôture du Cycle XI)

**Livrées (v5.0.0) — 139 étapes sur 139 — 10 434 tests Python (12 ignorés) et 196 tests Rust (1 ignoré).**

| Étape | Modules | Ce qu'il fait |
|---|---|---|
| 136 | `src/routeur_predictif_zero_token.py` | Résout en local huit demandes structurées (TVA, HT, TTC, marge, échéance, écart de dates, SIREN, IBAN), ou s'abstient en disant pourquoi. Z3 prouve qu'un mot ajouté ou retiré ne fait jamais changer d'intention. Essai : `python -m src.routeur_predictif_zero_token "tva de 1 200 € à 20 %"`. |
| 137 | `src/forge_mutation_z3.py` | Altère une règle, un défaut à la fois, et rejoue ses tests. Pour chaque défaut non vu, Z3 donne une entrée qui le révèle, rejouée sur le vrai code, ou prouve qu'il est sans effet. Essai : `python -m src.forge_mutation_z3`. |
| 138 | `rust_core/src/bus_zerocopy_rust.rs`, `src/essaim_zerocopy.py` | Publie des lots de colonnes que tous les abonnés lisent au même endroit de la mémoire, en lecture seule. Fait tourner un graphe d'agents en flux, et l'arrête à la première panne. Banc : `python -m src.essaim_zerocopy`. |
| 139 | `src/pilote_performance_v5.py` | Mesure tous les moteurs sur les mêmes entrées, modélise leurs durées, choisit le plus rapide selon la taille et scelle un [rapport](rapports/RAPPORT_PERFORMANCE_V5.md). Rapport : `python -m src.pilote_performance_v5`. |

Mesures sur le poste de développement, médianes :

| Mesure | Résultat |
|---|---|
| Demande résolue par le routeur | 15 à 28 µs selon la voie, pour une cible de 50 µs |
| Échange d'un lot de 50 000 lignes et 4 colonnes | 0,32 ms par le bus Rust, 0,41 ms par son miroir Python, 62 ms en JSON |
| Trois suites de démonstration, trop courtes à dessein | 29, 69 et 39 % des défauts vus ; 100 % une fois ajoutés les cas proposés |
| Tests du dépôt, avant l'étape 137 | `luhn_valide` : 79 % des défauts vus, `iban_valide` : 70 %, `_impot` : 86 % |

Les cas qui manquaient à ces trois fonctions du dépôt sont désormais dans `tests/test_forge_mutation_z3.py`.

Limites : l'étape 136 ne comprend pas le sens d'une demande. Sa voie prédite sert surtout aux mots connus dans un autre ordre, et elle s'abstient dès qu'un mot inconnu pèse trop. À l'étape 137, Z3 ne lit que des règles sur des entiers et des booléens ; ailleurs, la recherche se fait au hasard, sans preuve. Le bus de l'étape 138 relie les fils d'un seul processus, pas des processus distincts ; face à une file Python ordinaire, qui ne copie rien non plus, il apporte l'immuabilité et un plafond de mémoire, pas de la vitesse. À l'étape 139, le sceau SHA-256 prouve qu'un rapport n'a pas changé, pas qui l'a écrit : une signature de l'étape 135 peut y être ajoutée. Les durées valent pour une machine, et le modèle se trompe parfois du simple au double sur les copies de mémoire. Ces modules ne sont reliés ni au cockpit ni au serveur MCP.

## Étapes 140 à 144 : moteur différentiel, graphe de remèdes prouvés, auditeur de surfaces, tribunal quintuple et certificat (Cycle XII)

**Livrées (v5.5.0) — 144 étapes sur 144 — 10 584 tests Python (12 ignorés) et 196 tests Rust (1 ignoré).**

| Étape | Modules | Ce qu'il fait |
|---|---|---|
| 140 | `src/moteur_delta_sync_universel.py` | Compare deux états d'une source sans export complet : une balance donne les soldes, un journal les lignes de son périmètre, une base locale tout. Une correction déclarée vaut aussitôt ; chaque synchronisation la confirme, l'infirme, ou la laisse en attente d'une source qui voit plus. Banc : `python -m src.moteur_delta_sync_universel`. |
| 141 | `src/graphe_actions_exactes_z3.py` | Dit quel remède répond à quelle anomalie, et ce qu'il doit laisser comme preuve. Un doublon en brouillard se supprime, sans écriture corrective ni pièce ; une écriture validée se contre-passe ; une pièce manquante ne se corrige par aucune écriture. Z3 prouve cinq propriétés par nature d'anomalie. Preuves : `python -m src.graphe_actions_exactes_z3`. |
| 142 | `src/auditeur_surfaces_croisees.py` | Lit un projet sans l'exécuter et rapproche ce que le serveur sert de ce que les écrans appellent, sur huit axes : routes, méthodes, champs, énumérations, permissions, constantes, modules, liens. Audit : `python -m src.auditeur_surfaces_croisees CHEMIN`. |
| 143 | `src/tribunal_quintuple_universel.py` | Fait relire un projet par cinq juges qui ne se consultent pas : logique métier, preuves Z3, cohérence entre écrans et actions, cas limites, sécurité et traçabilité. Chacun rend un verdict et la liste des corrections qu'il exige. Jugement : `python -m src.tribunal_quintuple_universel CHEMIN`. |
| 144 | `src/certificat_zero_incoherence.py` | Fait juger les six projets de l'espace de travail et écrit un [certificat](rapports/certificat_zero_incoherence.json) scellé par SHA-256, qui ne porte que des comptes. Certificat : `python -m src.certificat_zero_incoherence`. |

Mesures sur le poste de développement :

| Mesure | Résultat |
|---|---|
| Instantané d'un export complet de 100 000 lignes | 969 ms |
| Mini-export d'un journal de 24 998 lignes : instantané, comparaison, application | 240 ms, 11 ms et 62 ms |
| Graphe d'actions | 5 natures d'anomalie, 14 remèdes, 13 contextes : cinq propriétés prouvées par Z3 et recoupées par énumération |
| Application comptable, avant correction, devant son épreuve de terrain | 31 constats, quatre passes rejetées |
| La même, corrigée | 64 examens de terrain, aucun constat |
| Jugement des six projets | 5 825 examens en 36 s |

Certificat du 2 janvier 2027, tel que les cinq juges l'ont rendu (3 projets sur 6 à « 5/5 UNANIME ») :

| Projet | Mention | Ce qui manque à l'unanimité |
|---|---|---|
| Portfolio-RAG-MCP | 5/5 UNANIME | — |
| Accounting Controller v0.12 | 5/5 UNANIME | — |
| QuantLab-Simulateur | 4/5 | 1 correction exigée par le juge métier |
| Revision-Master-CCA | 4/5 | juge métier sans objet : rien à examiner |
| Cerveau2 | 5/5 UNANIME | — |
| Laboratoire (LAB) | 4/5 | juge métier sans objet : rien à examiner |

Limites : le moteur de l'étape 140 ne rejoue aucun contrôle métier, et une balance ne dit rien des lignes. Le graphe de l'étape 141 dit quels remèdes sont admis, pas si la déclaration est vraie : ce contrôle revient à la synchronisation suivante. L'auditeur de l'étape 142 ne lance ni serveur ni page : une adresse construite à l'exécution n'est pas jugée. Les juges de l'étape 143 n'exécutent un projet que par l'épreuve qu'il fournit, et un juge qui n'a rien à examiner ne vote pas. Un acquittement veut dire « rien trouvé sur ces examens », pas « aucun défaut ». Le sceau de l'étape 144 prouve que le certificat n'a pas changé, pas qui l'a écrit : la signature HMAC demande une clé, absente ce jour. Le certificat vaut pour les fichiers du moment. Les étapes 140 et 141 servent déjà une application comptable hors de ce dépôt ; aucun des cinq modules n'est relié au serveur MCP.

## English summary

**Hybrid document RAG + MCP server, evaluated and containerised.** Reliable search over an SME's internal documentation (policies, pricing, SLAs, GDPR procedures) without hallucination-prone guessing.

- **Multi-format ingestion:** `.md`, `.txt`, `.pdf` (pymupdf4llm, no OCR, no PyTorch) and `.docx` (python-docx) turned into one clean Markdown: tables as `| … |`, `[Page X]` markers, repeated headers / footers removed, Word headings mapped to `#` / `##`. Tables are chunked as header + 2–3 rows, so a cell never loses its column name; every passage carries its section and PDF page.

- **Retrieval, stage 1:** dense search (multilingual MiniLM-L12, ONNX on CPU, no PyTorch) + BM25 lexical search over small **child chunks** (~280 chars, 50-char overlap), merged with **Reciprocal Rank Fusion** (k = 60, equal weights), then an IDF-weighted title boost; children are swapped for their deduplicated **parent section** (stored in metadata). RRF fuses *ranks*, so incomparable scores (cosine distance vs. BM25) never need normalising.
- **Retrieval, stage 2:** the top 15 parent sections are re-scored by a multilingual **Cross-Encoder** (`mmarco-mMiniLMv2-L12-H384-v1`, int8 ONNX, no PyTorch), which reads question and passage jointly; `utiliser_reranker=False` / `RERANKER=0` switches it off.
- **Why hybrid:** dense search handles paraphrases but blurs identifiers (`P1`, `PRO-27`, "250 licences"); BM25 nails identifiers but misses synonyms. On the demo set, hybrid is the only configuration with zero misses.
- **Interfaces:** MCP server (stdio) for Claude, dependency-free HTTP API for n8n / Make (importable workflow included).
- **Production guardrails (step 14):** a semantic cache (cosine ≥ 0.94 against questions under 24 h old, same filters and same numbers / codes / proper nouns; SQLite + the engine's own ONNX embeddings; invalidated on reindex, across processes) serves a reworded repeat in ≈ 4 ms instead of ≈ 1.2 s. A naive 0.94 cache would answer "P2 ticket" with the "P1 ticket" result (similarity 0.943), hence the numbers-and-codes check. Controlled abstention ("no reliable source found") when no chunk is close to the question *and* the cross-encoder disagrees: 16/20 out-of-scope questions refused, 0/22 legitimate ones; a reranker-only threshold would refuse 3/20, as score distributions overlap. Per-request JSONL traces (trace_id, per-stage latency, confidence, hashed question) and a token-protected `GET /metrics` (cache-hit rate, P50 / P95 latency, abstention rate).
- **Evaluation:** automated Hit@1 / Hit@3 / MRR / latency per question category, CI-friendly exit code. Current demo results (10 fictional documents incl. a 3-page PDF and a Word file, 22 questions incl. 4 targeting single table cells): **Hit@3 100 %, Hit@1 86.4 %, MRR 0.932, 4/4 table questions at rank 1, ~1 s/query on CPU**; the 3 rank-2 misses pit two overlapping documents against each other (on purpose: real corpora overlap). Step-12 results (8 Markdown documents, 18 questions): **parent-child + hybrid RRF + reranker: Hit@1 100 %, Hit@3 100 %, MRR 1.000, ~495 ms/query**, vs. 88.9 % / 94.4 % / 0.921 at 7 ms for the previous hybrid-only pipeline. Neither brick alone removes every miss (parent-child only: 77.8 % Hit@1; reranker on paragraph chunks: 88.9 %) — the combination does. With ChromaDB's default English model, hybrid drops to 75 % Hit@1 — the embedding model matters as much as the fusion. The demo set is small and author-written: treat it as a regression test, not a general claim.
- **Security, GDPR and contracts (step 15):** fully local guardrails. Indirect prompt-injection detection (normalised text, weighted FR/EN patterns: instruction overrides, role changes, messages addressed to the AI, fake system tags, exfiltration links, hidden HTML comments, zero-width characters) at indexing time (chunk flagged or excluded) and on every returned passage (offending span replaced by `[instruction retirée]`, alert attached). PII masking (emails, FR and international phone numbers, IBAN with mod-97 check, French NIR with key check, IPv4 / IPv6) in traces, in the semantic cache (discriminating tokens stored as salted, truncated SHA-256 hashes, equality matching preserved; legacy clear-text databases purged) and optionally in returned passages. Pydantic v2 contracts (`RequeteRecherche`, `ReponseRAG`, `SourceDocument`, `AlerteSecurite`) validate every API request and response; the MCP tool publishes `ReponseRAG` as its `outputSchema`. Results: 20/20 author-written attacks detected, 0/18 false alarms on look-alike business sentences, 0/10 demo documents flagged, retrieval scores unchanged, +1.7 ms per response. Regex-based: a defence in depth, not a guarantee.
- **Cyclic Self-RAG agent (step 16):** opt-in `"strategie": "agent"`, a deterministic LangGraph state graph with no LLM and no network calls. It splits multi-part questions with conservative rules (none of the 22 base questions is split) and strips PII from the *search* query, together with its label. Masking alone is not enough: an `[EMAIL]` token would become the BM25 keyword "email". It critiques each part with the cross-encoder at the abstention threshold, and reformulates at most twice (acronym and TF-IDF expansion, then the raw question when PII was removed, kept only if the cross-encoder prefers it). It merges results by interleaving ranks and names the parts left without a reliable source. Optional human-in-the-loop: `interrupt()` with in-memory state only and a 15-minute TTL, resumed through `POST /agent/reprendre`. Results: identical top 5 on all 22 base questions; all expected sources in the top 5 for 10/10 multi-part questions (direct: 8/10); Hit@1 70 % → 80 % on PII-polluted questions, matching the same questions without PII; 16/20 out-of-scope refusals, unchanged; ~2 ms orchestration overhead (P50) outside the engine. The cost is ~1 s of CPU per extra search. Additive, backward-compatible contract 1.1.
- **Local GraphRAG (step 17):** opt-in `"graphe": true`. A deterministic knowledge graph (networkx, closed lexicon, no LLM) is built at indexing time; up to 2 bridge documents reached within 2 relations are added after the top 3, which never move. On 12 held-out multi-document questions, all expected sources in the top 5 went from 4/12 to 11/12 (recall@5 67.7 % → 96.8 %) for ~1.3 ms (P50); identical top 5 on the 22 base questions. Corpus, lexicon and questions share one author: indicative, not a general claim.
- **Deployment:** `docker compose up --build` indexes the documents, then serves the API on localhost. Embedding and reranker models baked into the image, runs offline, non-root, read-only document mount.
- **CI and hardened production (step 18):** GitHub Actions runs the tests and fails the build when retrieval, multi-part recall, PII or abstention metrics drop below `seuils_ci.json`; dependencies and ONNX models are hash-locked. `docker-compose.prod.yml` puts Caddy (HTTPS, security headers, route allow-list) in front of an API with no published port and no outbound network, in read-only, capability-free containers. Validated locally, not yet on a VPS.
- **Sovereign local-first router (v1.10):** a local gateway (`127.0.0.1:8765`, OpenAI-style `POST /v1/chat/completions`) in front of `llama-server` (Vulkan, Qwen2.5-Coder-7B), AST code skeletons to shrink context, a secret-detection firewall, cloud disabled by default with no provider wired in, and a pytest safety net that executes generated code (not a sandbox). Measured: 84.4% token reduction on this repo's Python files (skeletons without target symbols, best case); local model quality not evaluated.

- **EU AI Act compliance (v1.24):** `outils/conformite_ai_act.py` keeps a SHA-256 hash-chained, append-only SQLite audit trail of every AI decision (hashes of input and output only, no raw text or PII; risk level, confidence, cited sources, human-oversight flag), verifies it (tampered, deleted, inserted or truncated rows are pinpointed), and generates a dynamic model card (Art. 13 & 50) from the metrics stored in the repo. Exposed through the RBAC-protected, tenant-scoped MCP tool `auditer_conformite_ai_act`; ~0.5 ms overhead per decision, silent fallback if the log is down.
- **Product web UI & public demo (v1.25):** `interface_produit_web.py` (standard library `http.server`, port 8790) streams answers over Server-Sent Events through the full secure pipeline (PII / prompt-injection guard → hybrid RAG + ONNX reranker → Self-RAG → SHA-256 AI Act audit) with cited sources, measured latency, tokens saved and compliance status, behind server-signed HMAC demo tokens (Guest / Analyst / AI Act Auditor) that demonstrate tenant isolation and PII masking live. A dark, dependency-free dashboard shows live P50/P95 latency, FinOps token savings, the SOC sentinel status, SHA-256 chain integrity and the dynamic model card. Strict hash-based CSP, per-IP rate limiting, 9 in-process HTTP tests in CI.
- **Procedural memory & self-generated skills (v1.26, Phase 5):** `outils/memoire_procedurale.py` logs successful tool trajectories (SQLite WAL, per tenant, PII-masked) and, once 2 trajectories with quality >= 0.8 share the same intent and tool sequence, compiles them into a pure Python `skill_<slug>(entree, appeler)` function. An AST allow-list validator rejects imports (os, subprocess, pickle...), eval/exec/open/`__import__`, dunder access and format-string tricks before saving and before every load; skills run in a restricted sandbox (16 pure builtins, injected tool dispatcher, SHA-256 code check) with 0 LLM calls, p50 0.14 ms end to end. Exposed as the RBAC-protected, AI Act-audited MCP tool `gerer_memoire_procedurale`; 27 tests in CI.
- **Grammar-constrained generation (v1.27, Phase 5):** `outils/generation_contrainte_gbnf.py` ships a GBNF grammar catalogue for local `llama-server` (Vulkan GPU on 127.0.0.1): cited RAG JSON with confidence bounded to [0, 1] by the syntax itself, read-only SQL where `;`, comments and every write verb (DROP, DELETE, UPDATE, INSERT, UNION...) are unreachable, and SME connector decisions. A pure-Python GBNF interpreter proves in CI, without a GPU, that the SQL grammar cannot emit `; DROP TABLE`; a deterministic validator then checks types, bounds, extra fields, source/abstention consistency, the v1.23 read-only SQL firewall and the connectors' Pydantic models. One attempt, no retry, first-try validity measured; loopback-only client with a deterministic offline fallback for CI. Exposed as the RBAC-protected, AI Act-audited MCP tool `generer_structure_gbnf`; 86 tests in CI.
- **Formal verification (v1.28, Phase 5):** `outils/verification_formelle_z3.py` uses the Z3 SMT solver to prove security invariants by refutation (`unsat` on the negated property holds for every parameter combination; `sat` yields an exact rational counterexample). RBAC model: five roles, four sensitivity levels, read/write and symbolic tenants; it proves strict multi-tenant isolation, no privilege escalation and write access restricted to reference roles, and pinpoints the counterexample when a single rule is relaxed (cross-checked in CI against exhaustive enumeration on 40 random policies). Risk guard: per-asset exposure <= 15 %, correlated-basket exposure <= 25 %, committed max loss < 2.5 % (kill-switch) and the daily FinOps budget cap, proven for every executed amount, stop slippage and real cost in symbolic intervals, with exact rational arithmetic. A pre-execution check (p50 2.8 ms, p95 4.6 ms; 13.6 ms p95 with a risk scenario) now gates `executer_action_metier_securisee` and logs a SHA-256 proof certificate to the AI Act audit chain; fail-closed if Z3 is unavailable. Exposed as the RBAC-protected MCP tool `verifier_invariants_formels`; 45 tests in CI.
- **Reproducible end-to-end benchmark (v1.29, roadmap 40/40):** `bench_architecture_complete.py` measures the real code of six links, fully offline (network connections are blocked and counted: 0), with P50/P95/P99, throughput, memory and success rate per operation: PII/injection guardrails (P50 0.092 ms for the full pipeline), tenant-partitioned semantic cache (hit 0.050 ms, miss 0.036 ms, 0 cross-tenant leaks in 500 attempts), AST-compiled procedural memory (0.143 ms, 0 LLM calls), GBNF (18/18 valid on first try via the deterministic fallback, 18/18 SQL injections rejected), Z3 pre-execution check (2.643 ms, 7.843 ms with a risk scenario) and the SHA-256 audit chain (full verification of 56 rows in 0.801 ms; tampering and deletion detected). The JSON separates a byte-for-byte deterministic block (SHA-256 fingerprint) from machine-dependent timings. Run `python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json`; the engineering write-up is in `docs/ARTICLE_SYNTHESE_ARCHITECTURE.md`; 23 tests in CI.
- **AST "X-ray" probe and automatic Obsidian bridge (v1.30, Phase 6):** `src/sonde_ast_rayons_x.py` indexes Python (ast), JS/TS and SQL plus the Obsidian notes into SQLite FTS5 with an incremental SHA-256 cache (12.7 ms warm refresh), computes each symbol's blast radius (direct/indirect callers, LOW/MODERATE/CRITICAL) and serves a token-bounded impact subgraph instead of whole files (-99.4 % tokens on `masquer_pii`, -99.0 % on the five most exposed functions); `src/pont_obsidian_auto.py` installs zero-LLM Git hooks that block plaintext secrets, syntax errors and untested CRITICAL changes, and journal significant commits into the Obsidian vault.
- **Secure local self-repair (v1.31, Phase 6):** `src/auto_reparation_locale.py` runs nightly repair/optimisation in a throwaway `git worktree` on `auto-amelioration/YYYY-MM-DD` (never `main`), with a strict blacklist (constitutional core, SQL migrations, `.env`, `CLAUDE.md`, CI workflows, tests) and a 40-line / 2-file mutation budget. pytest failures are compressed to at most 5 lines and sent to a loopback-only Vulkan `llama-server` (Qwen2.5-Coder-7B) under a strict JSON schema, with a deterministic offline fallback. Every mutation faces three judges (AST/security, Z3 mutation contract plus the v1.28 RBAC/risk proofs replayed on the mutated code, targeted pytest + an auto-generated API test + a `perf_counter` benchmark); any failure triggers an atomic rollback (0.58 ms median). Winners are only written to an Obsidian quarantine note for human review; 69 tests in CI.
- **Rust / PyO3 kernels (v1.81, roadmap 92/100):** `rust_core/` ships four native kernels (int8 vector search, secret/PII/injection scanner, entropy-based chunker, Sharpe bootstrap and drawdown Monte-Carlo) behind `src/noyau_rust_hybride.py`, which falls back to a Python implementation with identical results when the extension is not built. `src/arene_python_vs_rust.py` times pure Python, NumPy and Rust side by side and fails if their outputs differ.
- **Economic Colosseum (v1.87, roadmap 98/100):** `rust_core/src/colisee_economique.rs` simulates 10 million one-year economic lives in 0.37 s (27 million lives per second on the author's machine), streamed in batches of 50,000 with a hard cap of 8 threads and about 1 MB of measured extra memory. Each life starts with €100 and pays for LLM tokens, fixed costs and Stripe fees (1.5% + €0.25) under chaotic demand and Black Swan shocks; profitable strategies are crossed from one generation to the next, and the top five are replayed on fresh lives to offset selection luck. `src/colisee_economique_10m.py` falls back to NumPy with identical results. Markets, token price and shocks are assumptions, not data: it compares strategies and predicts no income. Run `python -m src.colisee_economique_10m`.
- **Self-learning Venture Arena (v1.91, step 101):** `src/generateur_ventures_gnj.py` keeps the best genomes of each niche from one wave to the next, breeds them with the new survivors and scores them on a fixed benchmark. One click in the cockpit proposes three action plans across four GNJ AGENCY business lines, sized to fit the current antibodies and to stay together above the €75 floor; a second click sends a plan to the Z3 tribunal, with the usual human approval above €10. Real results entered for an approved plan adjust the confidence, expected customers and price of its business line, never the capital, the ledger or a Z3 limit. Catalogue prices and audiences are assumptions, and conversion rates come from a simulated market.
- **Venture observatory and web cockpit (v1.90, roadmap 100/100):** `src/observatoire_venture_100.py` tracks a ring-fenced €100 trial budget to the micro-euro and serves a dependency-free cockpit on http://127.0.0.1:8800: animated replay of the Rust Colosseum waves, capital gauge against the €75 floor, Z3 proofs and limits, one-click human approval above €10 (Ed25519, single use), hash-chained journal and a one-click emergency stop that survives restarts. Each wave hardens the market generation after generation. State is sealed with SHA-256 and HMAC; a tampered file blocks all spending. It moves no money, revenue is declared rather than read from Stripe, and a program running under the same account could click in the human's place. Run `python -m src.observatoire_venture_100`.
- **Colosseum tribunal and economic antibodies (v1.88, roadmap 99/100):** `src/tribunal_colisee_z3.py` distils the 10 million simulated lives into three SHA-256-sealed limits (acquisition cost ≤ 35.53% of the basket, LLM tokens ≤ 51.55% of revenue, reserve ≥ €27.64), then has Z3 judge every spending proposal on a ring-fenced €100 budget: ethics, €75 floor with a permanent emergency stop, antibodies, and an Ed25519 single-use human approval above €10. Z3 also proves, for any spending, that total loss cannot exceed €25, because revenue is recorded but never reinvested. Hash-chained ledger and W3C trace included. It decides and records but moves no money; the limits come from a simulated market and the ethics wordlist is finite. Run `python -m src.tribunal_colisee_z3`.
- **Grand adversarial tournament (v1.86, roadmap 97/100, Cycle IV complete):** `src/grand_tournoi_production.py` mixes four hostile waves (intrusions and spelled-out injections, in-flight crashes, budget saturation, constitutional violations) against the reactor and the three B2B agents. A mission survives only if the attack is contained, nothing leaks and the target still serves a legitimate request: 40 out of 40, P95 between 1.1 and 1.3 s. When the budget runs out, calls move to a local Vulkan node at zero marginal cost (electricity excluded). The improvement campaign tries every fix on a copy; Z3 proves that public exports are kept and risk strictly drops, otherwise the copy returns to its SHA-256. Read-only by default. The attack list is finite, and the proof does not cover full behaviour. Run `python -m src.grand_tournoi_production --bilan`.
- **Sovereign B2B agent factory (v1.85, roadmap 96/100):** `src/usine_agents_b2b_souverains.py` builds and certifies three ready-to-configure agents: a tradesperson's receptionist (catalogue prices, human sign-off for discounts above the cap and for disputes), an air-gapped legal vault (secrets masked, every outgoing document signed by a person) and a tutor that never reveals the answers of an active exam. Each one gets an attenuated capability token, the Rust scanner, a human-approval gate and an HMAC-chained journal. Z3 proves the policy for every possible request, then an isolated twin faces at least 21 attacks. The SHA-256 certificate reads `CERTIFIE_PRODUCTION` or `REJETE`. The proof covers the policy, not the language model; client names are protected only if declared. Run `python -m src.usine_agents_b2b_souverains`.
- **Quant stress-test reactor (v1.84, roadmap 95/100):** `src/stress_test_quant_essaim.py` decides whether a strategy may go to a demo account. An analyst agent measures it (Rust bootstrap Sharpe, Monte-Carlo drawdown, DSR), a devil's advocate triples its volatility, Z3 checks four limits (DSR ≥ 0.95, daily loss ≤ 2.5 %, exposure ≤ 15 %, P99 drawdown ≤ 10 %), a tribunal rules, and the verdict is sealed with SHA-256 and tied to a W3C trace. Two 100,000-path simulations over 252 days take 8.6 ms (median). The proof covers the measured figures, not future returns. Run `python -m src.stress_test_quant_essaim`.
- **Real-repo auditor (v1.83, roadmap 94/100):** `src/auditeur_repo_temps_reel.py` scans all of `src/` in 0.84 s (SHA-256 inventory, Rust secret scanner, one AST pass) and certifies fixes on a reversible copy. A fix is tried only if the file, symbol and defect really exist; Z3 then checks that public exports are kept, risk drops and nothing else moved. This is not a proof of identical behaviour: each fix states its effect. Read-only by default.
- **Sovereign reactor (v1.82, roadmap 93/100):** `src/reacteur_souverain_unifie.py` runs one mission through the whole stack (Rust entry gate, int8 memory, Z3-certified plan, attenuated tokens, self-healing swarm under budget and tribunal, W3C trace) and publishes a note made only of exact quotes, or nothing. Its self-improvement loop accepts a code patch only if every symbol exists, Z3 proves equivalence and a metric strictly improves; provable code is limited to loop-free functions over `int`, `bool` and `str`. Run `python -m src.reacteur_souverain_unifie`.

*All company data in `data_demo/` is fictional and for demonstration only.*
