# Plan v1.10 : routeur souverain local-first et compresseur de contexte AST

## 1. Les quatre briques
- `compresseur_ast.py` : réduit le code Python envoyé au modèle à des squelettes (AST) ; les symboles cibles gardent leur corps.
- `routeur_finops.py` : choisit le chemin d'une requête, local d'abord ; budget local `FINOPS_BUDGET_LOCAL` ; bilan sur `GET /v1/finops`.
- `passerelle_locale.py` : passerelle HTTP sur `127.0.0.1:8765` devant le moteur `llama-server`.
- `filet_securite_pytest.py` : vérifie du code généré en l'exécutant sous pytest.

## 2. Règles de sûreté
- Pare-feu : `securite.detecter_secrets` ; aucun secret ne part vers le cloud (`finops.secrets_envoyes_max` = 0).
- Cloud désactivé par défaut, aucun fournisseur branché.
- Le filet exécute du code généré : ce n'est pas un bac à sable.
- Ni poids ni binaire dans Git ou dans l'image (`modeles_locaux/`, `*.gguf`).

## 3. Installation locale
- Binaire officiel `llama-server` (Vulkan) et `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` dans `modeles_locaux/`.
- Empreintes : `modeles_locaux/manifeste_sha256.json`.

## Validation
- `python tests/test_finops.py` (CI, job `tests-ia`, pytest épinglé par empreinte).
- `python compresseur_ast.py --benchmark-compression --json <fichier>` : réduction totale au moins égale à `finops.reduction_tokens_min_pct` (seuil : 50 %). Mesuré : 84,4 % (tokenizer du modèle, 37 fichiers, 141 543 → 22 135 jetons) ; 82,9 % sans les fichiers de tests.
- La réduction est mesurée sur des squelettes sans symboles cibles (meilleur cas), tokens estimés par len/4 par défaut : ce n'est ni un gain garanti en usage réel ni un comptage du tokenizer du modèle.
- Latence : environ 63 jetons/s en génération sur RX 6700 XT (un essai). Qualité : non évaluée.
- Non-régression : 122 tests pytest passent en local ; les évaluations `eval_rag.py` n'ont pas été rejouées.
