# RAG documentaire hybride + serveur MCP, évalué et conteneurisé

> Recherche fiable dans la documentation interne d'une PME (**Markdown, texte, PDF et Word, tableaux compris**), en **deux étages** : **sens + mots exacts** fusionnés par **RRF** sur de petits morceaux (*chunking parent-enfant*), puis **reclassement par un Cross-Encoder** ONNX ; exposés à Claude via **MCP** et à n8n via une **API HTTP**, mesurés par une **suite d'évaluation automatisée** (Hit@1, Hit@3, MRR, latence), déployables en **une commande Docker**, sans aucune donnée envoyée à un tiers.

**Résultat sur le jeu de démonstration (10 documents dont 1 PDF et 1 Word, 22 questions dont 4 sur des cellules de tableaux) : Hit@3 100 %, Hit@1 86,4 %, MRR 0,932 (4/4 sur les tableaux PDF et Word), contre 95,5 % / 63,6 % / 0,792 pour la recherche hybride seule, au prix de ≈ 1 s par requête sur CPU.** Les 3 questions classées 2e opposent deux documents qui répondent chacun en partie : détails, comparaisons et limites [plus bas](#résultats-du-benchmark).

**Étape 14, garde-fous de production :** une question déjà posée, même reformulée, est servie par un **cache sémantique** en ≈ 4 ms au lieu de ≈ 1,2 s ; une question hors périmètre reçoit un **refus explicite** (« Aucune source fiable trouvée dans la base documentaire ») au lieu d'un passage hors sujet : 16 questions hors base refusées sur 20, **aucune** des 22 questions légitimes refusée ; chaque requête est **tracée** (`trace_id`, temps par étage) et agrégée sur `GET /metrics`. [Détails](#étape-14--cache-sémantique-abstention-contrôlée-et-observabilité).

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

Ce que v1.3 change, et ce qu'elle ne change pas :
- **Recherche inchangée** : les scores de la v1.3 sont ceux de la v1.2. Le cache et l'abstention ne touchent pas au classement.
- **Cache** : une question reformulée proche (similarité ≥ 0,94) est servie en ≈ 4 ms au lieu de ≈ 1,2 s. Les questions dont un chiffre ou un code change (ticket P1 et P2) ne sont jamais servies depuis le cache.
- **Abstention** : 0 question légitime refusée sur 22 ; 16 questions hors base refusées sur 20 (mesures dans `benchmark_garde_fous.json`).

Le détail de chaque étape est dans les sections « Résultats du benchmark » et « Étape 14 » ci-dessous.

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
| `eval_rag.py` | Benchmark automatisé, par catégorie de question ; `comparatif` mesure l'avant / après (chunking × reranker) ; code de sortie 1 sous un seuil de Hit@3 (garde-fou CI). |
| `test_garde_fous.py` | Tests de l'étape 14 (abstention, cache, verrou sur les codes, filtres, invalidation) et mesures → `benchmark_garde_fous.json`. |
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

**Confidentialité :** ni les traces ni le cache ne contiennent la question en clair, seulement une empreinte SHA-256 tronquée. Elle suffit à compter les questions répétées, candidates à une FAQ ou signes d'un document manquant. `TRACES_QUESTIONS=1` ajoute la question, pour déboguer.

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
- **Sobriété :** pas de PyTorch (y compris pour la lecture des PDF : OCR désactivé), les deux modèles tournent en ONNX quantifié avec onnxruntime (image légère, démarrage rapide, aucune dépendance ajoutée pour le reranker), API HTTP sans framework, trois dépendances métier (ChromaDB, rank-bm25, MCP), cache et traces sans Redis ni Prometheus (SQLite et JSONL de la bibliothèque standard).
- **Sécurité :** utilisateur non root dans le conteneur, documents montés en lecture seule, jeton Bearer comparé en temps constant, taille des requêtes bornée, contenu des questions absent des journaux, des traces et du cache (empreinte SHA-256 seulement).
- **Testabilité :** chaque brique interrogeable seule (`mode=semantique|mots|hybride`, `utiliser_reranker=True|False`, `--chunking paragraphes|parent_enfant`), évaluation par catégorie, code de sortie exploitable en CI, garde-fous testés par `test_garde_fous.py`.

## Pistes d'évolution

Évaluation au niveau de la section (section attendue dans le jeu de questions) et option pour renvoyer plusieurs sections d'un même document · version compacte des tableaux pour le reranker (latence) · OCR optionnel pour les PDF scannés · tableurs `.xlsx` · seuils d'abstention recalibrés sur de vraies questions acceptées et refusées · `/metrics` au format Prometheus · cache partagé (Redis) au-delà d'un seul serveur · reranker plus fort (`bge-reranker-v2-m3`) si le budget de latence le permet · réindexation incrémentale (hash des fichiers) · filtres par métadonnées (service, date d'effet, confidentialité) · évaluation de la génération (fidélité des citations, taux de refus justifié).

---

## English summary

**Hybrid document RAG + MCP server, evaluated and containerised.** Reliable search over an SME's internal documentation (policies, pricing, SLAs, GDPR procedures) without hallucination-prone guessing.

- **Multi-format ingestion:** `.md`, `.txt`, `.pdf` (pymupdf4llm, no OCR, no PyTorch) and `.docx` (python-docx) turned into one clean Markdown: tables as `| … |`, `[Page X]` markers, repeated headers / footers removed, Word headings mapped to `#` / `##`. Tables are chunked as header + 2–3 rows, so a cell never loses its column name; every passage carries its section and PDF page.

- **Retrieval, stage 1:** dense search (multilingual MiniLM-L12, ONNX on CPU, no PyTorch) + BM25 lexical search over small **child chunks** (~280 chars, 50-char overlap), merged with **Reciprocal Rank Fusion** (k = 60, equal weights), then an IDF-weighted title boost; children are swapped for their deduplicated **parent section** (stored in metadata). RRF fuses *ranks*, so incomparable scores (cosine distance vs. BM25) never need normalising.
- **Retrieval, stage 2:** the top 15 parent sections are re-scored by a multilingual **Cross-Encoder** (`mmarco-mMiniLMv2-L12-H384-v1`, int8 ONNX, no PyTorch), which reads question and passage jointly; `utiliser_reranker=False` / `RERANKER=0` switches it off.
- **Why hybrid:** dense search handles paraphrases but blurs identifiers (`P1`, `PRO-27`, "250 licences"); BM25 nails identifiers but misses synonyms. On the demo set, hybrid is the only configuration with zero misses.
- **Interfaces:** MCP server (stdio) for Claude, dependency-free HTTP API for n8n / Make (importable workflow included).
- **Production guardrails (step 14):** a semantic cache (cosine ≥ 0.94 against questions under 24 h old, same filters and same numbers / codes / proper nouns; SQLite + the engine's own ONNX embeddings; invalidated on reindex, across processes) serves a reworded repeat in ≈ 4 ms instead of ≈ 1.2 s. A naive 0.94 cache would answer "P2 ticket" with the "P1 ticket" result (similarity 0.943), hence the numbers-and-codes check. Controlled abstention ("no reliable source found") when no chunk is close to the question *and* the cross-encoder disagrees: 16/20 out-of-scope questions refused, 0/22 legitimate ones; a reranker-only threshold would refuse 3/20, as score distributions overlap. Per-request JSONL traces (trace_id, per-stage latency, confidence, hashed question) and a token-protected `GET /metrics` (cache-hit rate, P50 / P95 latency, abstention rate).
- **Evaluation:** automated Hit@1 / Hit@3 / MRR / latency per question category, CI-friendly exit code. Current demo results (10 fictional documents incl. a 3-page PDF and a Word file, 22 questions incl. 4 targeting single table cells): **Hit@3 100 %, Hit@1 86.4 %, MRR 0.932, 4/4 table questions at rank 1, ~1 s/query on CPU**; the 3 rank-2 misses pit two overlapping documents against each other (on purpose: real corpora overlap). Step-12 results (8 Markdown documents, 18 questions): **parent-child + hybrid RRF + reranker: Hit@1 100 %, Hit@3 100 %, MRR 1.000, ~495 ms/query**, vs. 88.9 % / 94.4 % / 0.921 at 7 ms for the previous hybrid-only pipeline. Neither brick alone removes every miss (parent-child only: 77.8 % Hit@1; reranker on paragraph chunks: 88.9 %) — the combination does. With ChromaDB's default English model, hybrid drops to 75 % Hit@1 — the embedding model matters as much as the fusion. The demo set is small and author-written: treat it as a regression test, not a general claim.
- **Deployment:** `docker compose up --build` indexes the documents, then serves the API on localhost. Embedding and reranker models baked into the image, runs offline, non-root, read-only document mount.

*All company data in `data_demo/` is fictional and for demonstration only.*
