# De la Recherche Vectorielle aux Systèmes Neuro-Symboliques Prouvés : Architecture d'un Agent IA Souverain, FinOps et Conforme à l'AI Act

## Executive summary

This repository started on 12 December 2026 as a hybrid RAG (dense vectors plus BM25, served through MCP) and, over five days and 26 tagged releases (v1.3 to v1.28, then v1.29), became a sovereign agent architecture: local-first, token-frugal, multi-tenant, and auditable under the EU AI Act. Its distinguishing move is the last third of the roadmap, where probabilistic components are fenced in by deterministic ones: grammar-constrained generation (GBNF), AST-validated skills, and an SMT solver (Z3) that proves security invariants instead of sampling them.

This article reports only what `bench_architecture_complete.py` measures, offline, with no API cost: six links of the real code path, 50 iterations each, on one Windows machine (12 logical CPUs, Python 3.12.16, Z3 5.5.0). Medians range from 0.032 ms (PII masking) to 7.843 ms (Z3 pre-execution check with a risk scenario); every correctness check passes (6/6), with zero network attempts. We also say what the numbers do not show: the cache vectors are synthetic, GBNF is measured through its deterministic fallback rather than a GPU model, Z3 proves the model rather than the code, and the audit chain is not anchored outside the file. Reproduce everything with one command (see the last section).

## 1. Le problème : un RAG ne suffit plus dès qu'il agit

Le premier commit (`9a4e80a`, v1.0) livre un RAG hybride multilingue, un serveur MCP et une API HTTP. Tant que le système ne fait que **répondre**, une erreur coûte une mauvaise phrase. Dès qu'il **agit** (écrire dans un CRM, proposer un rendez-vous, engager un budget), une erreur coûte de l'argent, une fuite de données ou une amende. Toute la suite du dépôt répond à une seule question : comment laisser un modèle probabiliste approcher des actions réelles sans lui faire confiance ?

La réponse, construite version après version, tient en un principe : **le modèle propose, un composant déterministe dispose**. Plus on avance dans la roadmap, plus ce composant se rapproche d'une preuve.

## 2. Les étapes, vues par l'historique git

L'historique compte 39 commits avant celui-ci, du 12 au 16 décembre 2026. Les tags commencent à v1.3 ; v1.0 à v1.2 sont décrites dans le changelog du README. Les jalons utiles pour lire les mesures :

- **v1.0 à v1.9** : recherche hybride, Cross-Encoder ONNX, ingestion PDF/DOCX, cache sémantique, anti-injection et masquage RGPD (`f4cbdac`), agent Self-RAG (`7d99f9f`), GraphRAG, CI verrouillée par empreintes, mémoire temporelle.
- **v1.10 à v1.20** : routeur local-first et pare-feu FinOps (`481bd24`), optimiseur à 0 token, boucle LoRA, multi-agents, SOC quotidien.
- **v1.21** (`05df192`) : RBAC/ABAC et isolation multi-locataires. **v1.23** (`c7e3884`) : Pack PME et pare-feu d'exécution HMAC. **v1.24** (`ad286e5`) : journal d'audit AI Act chaîné SHA-256.
- **v1.26** (`3675d94`) : mémoire procédurale. **v1.27** (`7d86416`) : génération GBNF. **v1.28** (`35a9768`) : vérification formelle Z3. **v1.29** : ce banc d'essai et cet article.

## 3. Méthode : ce que mesure le banc, et ce qu'il ne mesure pas

`bench_architecture_complete.py` appelle le **vrai code** de six maillons, pas des copies simplifiées. Chaque opération est chronométrée après un échauffement non compté ; les percentiles sont calculés au rang le plus proche (nearest-rank). Toute connexion sortante est interdite par un verrou sur `socket` : le rapport enregistre **0 tentative réseau**.

Le rapport JSON sépare deux blocs. Le bloc `deterministe` (comptes, verdicts, taux de succès) est identique octet pour octet d'un run à l'autre : son empreinte SHA-256 est `4b924e4a3b84062a8cb1cc873bd551bf7dba98be2e9acbb512742b40b00e2691` (`4b924e4a3b84062a`…), vérifiée sur deux runs indépendants. Le bloc `mesures` (latences, débit, mémoire) dépend de la machine : il se reproduit en ordre de grandeur, jamais à l'octet près. Un P99 calculé sur 50 échantillons vaut le maximum observé : lisez-le comme un pire cas, pas comme un quantile stable.

## 4. Les six maillons

**Garde-fous RGPD et injection.** Le masquage de PII coûte 0,032 ms au P50, la détection d'injection 0,056 ms, le pipeline complet 0,092 ms (P99 0,165 ms), soit environ 9 600 vérifications par seconde sur un cœur. Sur le corpus du banc (10 cas : 3 bénins, 3 avec e-mail, téléphone ou IBAN, 4 injections dont une masquée par des caractères invisibles), 10/10 sont corrects. Dix cas valident le câblage, pas la robustesse : la résistance aux attaques relève de la suite adversariale du dépôt, pas de ce banc.

**Cache sémantique multi-locataires.** Un hit prend 0,050 ms, un miss 0,036 ms. D'après le code, le hit décode en plus le résultat JSON, alors que le miss s'arrête après le calcul de similarité. Le vrai gain du cache est ce qu'il évite en aval (recherche et Cross-Encoder), que ce banc **ne mesure pas** : n'en tirez aucun chiffre d'économie. Sur 500 tentatives de lecture d'un vecteur identique depuis l'autre locataire, **0 fuite** ; une question qui ne diffère que par un nombre (250 contre 900 euros) ne reçoit pas la réponse de l'autre. Le coût caché est l'écriture : `ajouter` coûte 0,095 ms mais pèse un pic Python de 919,2 Kio, car le code recopie le bloc de vecteurs de la partition à chaque ajout (`np.vstack`). C'est linéaire en la taille de la partition, un compromis acceptable pour quelques milliers d'entrées, pas pour des millions.

**Mémoire procédurale.** Rejouer un skill compilé coûte 0,143 ms au P50 (P99 0,214 ms), avec **0 appel LLM** sur 50 rejeux. Le distiller (deux trajectoires, génération du code, validation par AST) coûte 0,688 ms. Le compromis : le skill ne couvre que les intentions déjà vues ; une intention inconnue renvoie `aucun_skill` et retombe sur le modèle.

**Génération contrainte GBNF.** Sur 18 invites réparties sur trois grammaires, la validité au premier essai est de 100 % avec 0 réessai, et 18 injections SQL sur 18 (`; DROP TABLE`, `UNION`, commentaires, `INTO`...) sont rejetées. La génération coûte 0,425 ms au P50, le rejet 0,099 ms. Attention : ce 100 % est celui du **repli déterministe**, pas d'un modèle sur GPU. Il prouve la chaîne de validation et la grammaire, pas la qualité d'un modèle réel.

**Vérification formelle Z3.** Prouver le cloisonnement RBAC (trois `unsat`) coûte 4,520 ms au P50, prouver les quatre invariants de risque sur 20 positions 5,157 ms. Le contrôle pré-exécution d'une action coûte **2,643 ms**, et **7,843 ms** (P99 9,174 ms) avec un scénario de risque joint : sous le budget de 15 ms. Une politique affaiblie est détectée à chaque fois (contre-exemple sur le cloisonnement), et un dépassement d'exposition est rapporté en rationnel exact : `15001/100000`, soit 15,001 % contre une limite de 15 %.

**Journal d'audit AI Act.** Écrire une décision chaînée coûte 0,188 ms (environ 4 900 écritures par seconde). Vérifier **toute** la chaîne de 56 lignes coûte 0,801 ms : la vérification relit chaque ligne, donc son coût croît linéairement avec le journal. Sur copies falsifiées, une valeur modifiée et une ligne supprimée sont toutes deux détectées.

**Mémoire du processus.** Le pic de mémoire résidente, cumulatif, passe de 24,6 Mo après les garde-fous à 49,1 Mo après le cache (NumPy, SQLite), puis à 79,7 Mo après Z3 : le solveur ajoute environ 29 Mo natifs, que `tracemalloc` ne voit pas. La mémoire d'Python seule reste sous 1 Mo par opération.

## 5. Limites connues et compromis assumés

1. **Une seule machine, 50 itérations.** Les latences sont des ordres de grandeur ; rien ne garantit les mêmes valeurs sous Linux ou en CI.
2. **Vecteurs synthétiques.** Le banc ne charge pas le modèle d'embedding : les latences du cache excluent le calcul du plongement, et le seuil de similarité n'est pas éprouvé sur de vraies questions.
3. **Le RAG lui-même n'est pas dans ce banc.** Qualité de recherche (Hit@k), reranking et agent Self-RAG se mesurent par `eval_rag.py`, séparément.
4. **Preuve du modèle, pas du code.** Z3 garantit que la politique déclarée est sûre et que chaque requête y appartient, pas que `GardienAcces` l'implémente fidèlement. Les habilitations de référence et les seuils 15 %, 25 % et 2,5 % sont des hypothèses humaines : les prouver ne les rend pas justes.
5. **Chaîne d'audit non ancrée.** Les déclencheurs SQLite refusent la modification, mais qui détient le fichier peut les retirer, et le hash n'est pas une clé : réécrire **toute** la chaîne de façon cohérente ne serait pas détecté sans ancrage externe du dernier hash. Le banc ne prouve que la détection d'une modification isolée.
6. **GBNF et PII.** La grammaire garantit la forme, pas la vérité ; et un masquage par motifs rate ce qu'il ne connaît pas.

## 6. Reproduire chaque mesure

```bash
pip install --require-hashes -r requirements.lock
python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json
```

La commande affiche le tableau, écrit le JSON (`donnees/` est ignoré par git) et régénère `docs/BENCHMARK_REPRODUCTIBLE.md`. Pour comparer deux machines, comparez l'`empreinte_deterministe` (elle doit être identique à iterations et graine égales), puis seulement les latences. En CI, `--iterations 5 --markdown ""` suffit à détecter une régression de correction sans réécrire le résumé versionné. Un maillon isolé se rejoue par son test : `python -m pytest tests/test_verification_formelle_z3.py` pour Z3, et de même pour les autres modules.

## 7. Conclusion

La leçon de ces cinq jours n'est pas qu'un modèle peut tout faire, mais l'inverse : chaque fois qu'on a voulu lui laisser plus de pouvoir, on a ajouté un composant qui peut dire non, et on l'a rendu mesurable. Les cinq maillons hors Z3 additionnent, au P50, 0,898 ms (pipeline 0,092 + hit 0,050 + skill 0,143 + génération 0,425 + écriture d'audit 0,188), environ 8,7 ms avec le contrôle Z3 et son scénario de risque. C'est une somme de médianes sur un parcours hypothétique, pas une latence mesurée de bout en bout. Ce n'est pas une garantie de sécurité, c'est un budget que l'on peut vérifier, rejouer et contester, ce qui est la seule base honnête pour parler d'un agent « souverain » et « conforme ».
