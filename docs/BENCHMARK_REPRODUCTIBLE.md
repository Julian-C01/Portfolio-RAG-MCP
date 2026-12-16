# Banc d'essai reproductible de l'architecture (v1.29)

Généré par `bench_architecture_complete.py`. Ne pas éditer à la main : relancer la commande ci-dessous.

```bash
python bench_architecture_complete.py --iterations 50 --sortie donnees/rapport_bench_v1_29.json
```

- Itérations par opération : **50** (graine 129) ; tentatives réseau : **0** (toute connexion sortante est interdite pendant le banc).
- Environnement de cette exécution : Python 3.12.16, Windows AMD64, 12 CPU logiques, Z3 5.5.0, NumPy 2.5.5.
- Empreinte du bloc déterministe : `4b924e4a3b84062a8cb1cc873bd551bf7dba98be2e9acbb512742b40b00e2691`.
- Contrôles de correction : **6/6** maillons conformes.

## Latences et débit

| Maillon | Opération | P50 ms | P95 ms | P99 ms | Débit ops/s | Pic Python Kio | Succès |
|---|---|--:|--:|--:|--:|--:|--:|
| Garde-fous RGPD/PII et injection de prompt | `masquer_pii` | 0.032 | 0.049 | 0.053 | 29134 | 2.3 | 100% |
| Garde-fous RGPD/PII et injection de prompt | `detecter_injection` | 0.056 | 0.099 | 0.147 | 15453 | 3.0 | 100% |
| Garde-fous RGPD/PII et injection de prompt | `pipeline_complet` | 0.092 | 0.150 | 0.165 | 9595 | 3.2 | 100% |
| Cache sémantique SQLite multi-locataires | `trouver_hit` | 0.050 | 0.055 | 0.067 | 19667 | 3.6 | 100% |
| Cache sémantique SQLite multi-locataires | `trouver_miss` | 0.036 | 0.039 | 0.043 | 27312 | 2.3 | 100% |
| Cache sémantique SQLite multi-locataires | `ajouter` | 0.095 | 0.191 | 0.229 | 9547 | 919.2 | 100% |
| Mémoire procédurale compilée AST (0 token) | `executer_skill` | 0.143 | 0.171 | 0.214 | 6668 | 7.6 | 100% |
| Mémoire procédurale compilée AST (0 token) | `distiller_skill_ast` | 0.688 | 0.798 | 0.830 | 1429 | 58.3 | 100% |
| Génération contrainte GBNF et rejet d'injection SQL | `generer_repli_valide_1er_essai` | 0.425 | 0.791 | 0.930 | 2447 | 34.7 | 100% |
| Génération contrainte GBNF et rejet d'injection SQL | `rejeter_injection_sql` | 0.099 | 0.138 | 0.179 | 13175 | 22.6 | 100% |
| Vérification formelle Z3 (RBAC et risque) | `prouver_rbac_unsat` | 4.520 | 4.737 | 4.940 | 220 | 15.0 | 100% |
| Vérification formelle Z3 (RBAC et risque) | `prouver_risque_20_positions` | 5.157 | 6.555 | 7.309 | 184 | 25.8 | 100% |
| Vérification formelle Z3 (RBAC et risque) | `contre_exemple_rbac_affaibli` | 5.064 | 5.203 | 5.436 | 197 | 16.2 | 100% |
| Vérification formelle Z3 (RBAC et risque) | `controle_pre_execution` | 2.643 | 2.726 | 2.814 | 376 | 7.7 | 100% |
| Vérification formelle Z3 (RBAC et risque) | `controle_pre_execution_avec_risque` | 7.843 | 8.468 | 9.174 | 126 | 26.1 | 100% |
| Journal d'audit AI Act chaîné SHA-256 | `enregistrer_decision` | 0.188 | 0.263 | 0.283 | 4945 | 6.3 | 100% |
| Journal d'audit AI Act chaîné SHA-256 | `verifier_chaine_complete` | 0.801 | 0.809 | 0.837 | 1247 | 51.1 | 100% |

Pic de mémoire résidente du processus après chaque maillon (cumulatif, Mo) : garde_fous 24.6, cache_semantique 49.1, memoire_procedurale 49.1, gbnf 50.7, z3 79.7, audit_ai_act 79.9.

## Contrôles déterministes

- **Garde-fous RGPD/PII et injection de prompt** : conforme - `{"cas_corrects": 10, "cas_en_echec": [], "corpus": 10, "pipeline_succes": 50, "taux_succes_corpus": 1.0}`
- **Cache sémantique SQLite multi-locataires** : conforme - `{"dimension_vecteur": 384, "entrees_prechargees": 500, "faux_positif_discriminant_numerique": false, "fuites_inter_locataires": 0, "hits_corrects": 50, "locataires": 2, "miss_corrects": 50}`
- **Mémoire procédurale compilée AST (0 token)** : conforme - `{"appels_llm_pendant_les_rejeux": 0, "distillations_reussies": 20, "intention_inconnue": "aucun_skill", "rejeux_reussis": 50, "skill_compile_apres_2_trajectoires": true, "skills_valides_par_ast": true}`
- **Génération contrainte GBNF et rejet d'injection SQL** : conforme - `{"cas_generation": 18, "generations_valides": 50, "grammaires": ["decision_action_metier", "reponse_rag_citee", "requete_sql_lecture_seule"], "injections_sql_rejetees": 18, "injections_sql_testees": 18, "modes": {"repli_deterministe": 18}, "par_grammaire": {"decision_action_metier": 1.0, "reponse_rag_citee": 1.0, "requete_sql_lecture_seule": 1.0}, "reessais": 0, "taux_validite_1er_essai": 1.0}`
- **Vérification formelle Z3 (RBAC et risque)** : conforme - `{"certificat_rbac": "8e723f8554cc36fda502f7e114d3918ff7557995c89ed5e1f85759d36e140f32", "moteur": "z3", "preuves_reussies": 250, "rbac_affaibli": {"invariants_violes": ["cloisonnement_multi_locataires"], "verdict": "CONTRE_EXEMPLE_DETECTE"}, "rbac_reference": {"smt": ["unsat", "unsat", "unsat"], "verdict": "PROUVE_SUR"}, "risque_depassement": {"exposition_exacte": "15001/100000", "invariant_viole": "exposition_individuelle_max_15pct", "verdict": "CONTRE_EXEMPLE_DETECTE"}, "risque_sain": {"smt": ["unsat", "unsat", "unsat", "unsat"], "verdict": "PROUVE_SUR"}}`
- **Journal d'audit AI Act chaîné SHA-256** : conforme - `{"chaine_valide": true, "decisions_ecrites": 50, "falsification_detectee": true, "lignes_chainees": 56, "suppression_detectee": true, "verifications_reussies": 20}`

## Lecture honnête

- Les **latences dépendent de la machine** : elles se reproduisent en ordre de grandeur, pas à l'octet près. Seul le bloc `deterministe` du JSON est identique octet pour octet (même `empreinte_deterministe`).
- Vecteurs du cache **synthétiques** (dimension 384, graine fixe) : le banc ne charge pas le modèle d'embedding ONNX. Les latences du cache excluent donc le calcul du plongement.
- La génération GBNF mesure le **repli déterministe** (pas de llama-server, pas de GPU) : la validité à 100 % est celle du repli, pas celle d'un modèle réel.
- `tracemalloc` ne voit que la mémoire Python : celle de Z3 et de SQLite est native, d'où le pic du processus donné à part (cumulatif, donc croissant d'un maillon à l'autre).
- Les percentiles sont calculés au rang le plus proche (nearest-rank) sur les échantillons chronométrés, après échauffement non compté.
