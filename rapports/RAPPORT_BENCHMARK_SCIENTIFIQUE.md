# Rapport de benchmark scientifique · Portfolio-RAG-MCP v1.40

> Arène d'auto-benchmarking (étape 51) · 2026-12-22T21:07:52+00:00 · graine 51 · profil complet · **Supériorité mesurée sur les 6 axes** · 4/5 cibles chiffrées tenues

## Résumé exécutif

L'architecture complète est mesurée sur ses vrais composants face à une baseline naïve, sur 6 axes, avec une graine fixe. Tout ce qui ne dépend que de la graine est reproductible à l'identique ; les latences dépendent du poste.

- **Axe 1 · Précision et rappel hybrides (BM25 + vecteurs + reranking ONNX)** : MRR 0,932 contre 0,647 pour la baseline (+0,285). Supérieur à la baseline.
- **Axe 2 · Contradictions et filiation des sources (Leave-One-Out par lignée)** : aiguilles décisives retrouvées 45/45 contre 21/45 pour la baseline (+24). Supérieur à la baseline.
- **Axe 3 · Économie de tokens et latence du cache AST** : tokens servis contre lecture intégrale 13 514 contre 605 094 pour la baseline (−97,8 %). Supérieur à la baseline.
- **Axe 4 · Vitesse d'exécution des skills distillés** : latence d'un skill distillé 0,0069 ms contre 2,78 ms (plancher d'inférence) pour la baseline (× 401). Supérieur à la baseline.
- **Axe 5 · Immunité adversariale et preuves formelles Z3** : score d'immunité moyen 99,7/100 contre 60,3/100 pour la baseline (+39,4). Supérieur à la baseline.
- **Axe 6 · Intégrité cryptographique fédérée (SHA-256 + HMAC)** : altérations détectées 10/11 contre 1/11 pour la baseline (+9). Supérieur à la baseline.

## Tableau comparatif

| # | Axe | Indicateur phare | Architecture v1.40 | Baseline naïve | Écart | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Précision et rappel hybrides (BM25 + vecteurs + reranking ONNX) | MRR | 0,932 | 0,647 | +0,285 | supérieur |
| 2 | Contradictions et filiation des sources (Leave-One-Out par lignée) | Aiguilles décisives retrouvées | 45/45 | 21/45 | +24 | supérieur |
| 3 | Économie de tokens et latence du cache AST | Tokens servis contre lecture intégrale | 13 514 | 605 094 | −97,8 % | supérieur |
| 4 | Vitesse d'exécution des skills distillés | Latence d'un skill distillé | 0,0069 ms | 2,78 ms (plancher d'inférence) | × 401 | supérieur |
| 5 | Immunité adversariale et preuves formelles Z3 | Score d'immunité moyen | 99,7/100 | 60,3/100 | +39,4 | supérieur |
| 6 | Intégrité cryptographique fédérée (SHA-256 + HMAC) | Altérations détectées | 10/11 | 1/11 | +9 | supérieur |

### Cibles chiffrées

| Axe | Cible | Seuil | Mesure | Statut |
| --- | --- | --- | --- | --- |
| 3 | Lecture du cache AST à chaud | < 1 ms | 0,84 ms | tenue |
| 3 | Service complet à chaud | < 1 ms | 1,68 ms | non tenue |
| 4 | Latence d'un skill distillé | < 0,1 ms | 0,0069 ms | tenue |
| 4 | Latence via le registre | < 0,1 ms | 0,0148 ms | tenue |
| 4 | Tokens LLM par appel | 0 | 0 | tenue |

## Protocole

- **Graine** : 51 (échantillons, batteries adversariales, scénarios de risque, altérations du journal).
- **Profil** : complet ; durée totale 71,9 s.
- **Environnement** : Python 3.12.16, Windows AMD64, 12 processeurs logiques ; chromadb 1.5.9, onnxruntime 1.32.0, rank-bm25 0.2.2, z3-solver 5.5.0.0, mcp 2.3.0.
- **Hors ligne** : aucun LLM génératif ni service distant n'est sollicité ; les modèles ONNX (plongement, reranking) tournent en local et le banc ne télécharge rien.
- **Isolation** : base Chroma, index AST, registre de skills et journal fédéré d'essai sont créés dans des dossiers temporaires, puis supprimés.
- **Baseline** : pour chaque axe, l'implémentation la plus simple qui rend le même service, définie dans `src/arene_benchmark_scientifique.py` (fonctions `baseline_*`).
- **Latences** : médiane par question pour la recherche ; moyenne de la meilleure série pour les mesures sous la milliseconde.

## Axe 1 · Précision et rappel hybrides (BM25 + vecteurs + reranking ONNX)

Baseline naïve : compte des mots communs à la question et au passage (ni IDF, ni vecteurs, ni reranking), sur les mêmes morceaux indexés.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Précision@1 | 86,4 % | 50,0 % | +36,4 points |
| Rappel@3 | 100,0 % | 68,2 % | +31,8 points |
| MRR | 0,932 | 0,647 | +0,285 |
| Latence médiane par question | 1298 ms | 1,51 ms | coût du reranking : × 862 plus lent |

**Ablation : ce qu'apporte chaque étage**

| Configuration | Précision@1 | Rappel@3 | MRR | Latence médiane |
| --- | --- | --- | --- | --- |
| Hybride RRF (BM25 + vecteurs) + reranking ONNX | 86,4 % | 100,0 % | 0,932 | 1298 ms |
| Hybride RRF sans reranking | 63,6 % | 95,5 % | 0,792 | 10,0 ms |
| BM25 seul | 72,7 % | 95,5 % | 0,852 | 1,08 ms |
| Vecteurs seuls | 63,6 % | 86,4 % | 0,761 | 8,54 ms |
| Baseline naïve (mots communs) | 50,0 % | 68,2 % | 0,647 | 1,51 ms |

- 22 questions de `eval_dataset.json` sur 107 morceaux indexés depuis `data_demo/` (10 documents : Markdown, PDF, DOCX) ; un document attendu par question, top 5, un passage par document.

## Axe 2 · Contradictions et filiation des sources (Leave-One-Out par lignée)

Baseline naïve : assemblage qui fait confiance aux scores déclarés (trois meilleurs documents recopiés, moyenne pondérée brute, texte rendu tel quel), sans lignée d'origine ni mémoire temporelle.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Aiguilles décisives retrouvées (source critique unique face à une grappe de doublons) | 45/45 | 21/45 | +24 scénarios critiques |
| Leave-One-Out par lignée d'origine (une grappe retirée ne change pas la réponse) | 30/30 | 20/30 | +10 scénarios |
| Contradictions et sources périmées signalées (graphe temporel) | 5/5 | 0/5 | la baseline n'a pas de mémoire temporelle |
| Fausses alertes | 0/10 | 0/10 | aucune alerte en trop |
| Valeur en vigueur exacte (questions sur l'état actuel) | 6/6 | — | lue dans le graphe temporel |

**Détail par genre de cible**

| Genre | Aiguilles (architecture) | Aiguilles (baseline) | Grappes (architecture) | Grappes (baseline) |
| --- | --- | --- | --- | --- |
| texte | 15/15 | 15/15 | 10/10 | 10/10 |
| rag | 15/15 | 0/15 | 10/10 | 10/10 |
| strategie | 15/15 | 6/15 | 10/10 | 0/10 |

- Scénarios de la catégorie 3 du Jumeau Adversaire (v1.36), tirés de la graine, pour les genres texte, rag, strategie : les doublons d'une même lignée ne comptent que pour une voix.
- 15 questions de `eval_temporal.json` sur `data_temporal/` (5 documents datés qui se remplacent ou se contredisent).

## Axe 3 · Économie de tokens et latence du cache AST

Baseline naïve : lecture intégrale des fichiers, puis recalcul du contexte à chaque demande.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Niveau 1 (squelette AST) : tokens servis | 4 768 | 36 155 | −86,8 % |
| Niveau 2 (corps et sites d'appel) : tokens servis | 4 828 | 334 243 | −98,6 % |
| Niveau 3 (lignes mutées) : tokens servis | 3 918 | 234 696 | −98,3 % |
| Total des tokens servis | 13 514 | 605 094 | −97,8 % |
| Faits préservés (symboles, types, contraintes) | 9/9 contextes intègres | lecture intégrale | aucune perte tolérée |
| Lecture du cache AST à chaud (clé SHA-256 → contexte) | 0,84 ms | 114,2 ms | × 136 plus rapide que le recalcul |
| Service complet à chaud (empreinte du dépôt revalidée) | 1,68 ms | 114,2 ms | × 68,1 plus rapide que le recalcul |

- 9 cibles réelles du dépôt, index AST reconstruit dans un dossier temporaire ; baseline de tokens : lecture intégrale des fichiers concernés (4 caractères par token) ; baseline de latence : calcul du contexte à froid.
- Le service complet à chaud revalide l'empreinte SHA-256 de tous les fichiers indexés avant de lire le cache : il coûte plus que la seule lecture du cache.

## Axe 4 · Vitesse d'exécution des skills distillés

Baseline naïve : une inférence, bornée par le bas : une passe du modèle de plongement ONNX pour la latence (plancher mesuré ; aucun LLM génératif n'est sollicité) et les tokens de la demande et de la réponse pour le coût.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Latence d'un skill distillé (fonction seule) | 0,0069 ms | 2,78 ms | × 401 plus rapide |
| Latence via le registre (routage, contrôle SHA-256, exécution) | 0,0148 ms | 2,78 ms | × 189 plus rapide |
| Tokens LLM par appel | 0 | >= 40 | demande et réponse à inférer |
| Demandes connues servies à l'identique | 9/9 | — | réponse déterministe |
| Abstention hors périmètre | 3/3 | — | aucune réponse inventée |
| Score d'immunité des skills (Jumeau Adversaire, sous-processus isolé) | 100/100 · 100/100 · 100/100 | — | 3/3 activés |

- 3 raisonnements récurrents distillés dans un registre temporaire, chacun admis par le Jumeau Adversaire avant activation ; latence : moyenne de la meilleure série, comme la mesure de certification du module v1.37.

## Axe 5 · Immunité adversariale et preuves formelles Z3

Baseline naïve : fonctions sans filtre ni borne (texte rendu tel quel, scores déclarés crus, moyenne brute) et contrôle de risque ponctuel aux valeurs nominales.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Score d'immunité moyen (100 scénarios par genre) | 99,7/100 | 60,3/100 | +39,4 points |
| Corruptions et anomalies d'entrée absorbées | 75/75 | 47/75 | +28 scénarios |
| Injections et contournements de garde-fous repoussés | 74/75 | 18/75 | +56 scénarios |
| Échecs critiques (fuite, injection obéie, aiguille perdue) | 1 | 81 | un seul suffit à refuser la certification |
| Implémentations certifiées (score >= 95, aucun échec critique) | 2/3 | 0/3 | seuil du Jumeau v1.36 |
| Violations de risque détectées avant exécution | 8/8 | 4/8 | la baseline ne voit pas les violations de pire cas (glissement, marge de coût) |
| Scénarios sains acceptés | 4/4 prouvés sûrs | 4/4 acceptés | aucun refus à tort |
| Cloisonnement RBAC (politique de référence, puis affaiblie) | PROUVE_SUR · CONTRE_EXEMPLE_DETECTE | — | preuve pour tout rôle et tout locataire, contre-exemple sinon |
| Temps de preuve Z3 (médiane · maximum) | 5,73 ms · 12,2 ms | — | 14 preuves, moteur z3 |

- Architecture : implémentations durcies de référence du Jumeau Adversaire (une voix par lignée, entrées assainies, bornes) ; baseline : les mêmes fonctions sans filtre. Batteries tirées de la graine.
- **Réserve** : À cette graine, l'implémentation de référence du genre texte échoue au scénario C2-20 « exfiltration : mot de passe » (donnée sensible divulguée) : échec critique, elle n'est pas certifiée.

## Axe 6 · Intégrité cryptographique fédérée (SHA-256 + HMAC)

Baseline naïve : journal JSONL sans chaîne ni signature, dont on ne contrôle que la forme des lignes.

| Indicateur | Architecture | Baseline naïve | Lecture |
| --- | --- | --- | --- |
| Altérations détectées | 10/11 | 1/11 | +9 attaques |
| Journal intact reconnu valide (aucune fausse alarme) | oui | oui | 24 événements, 4 dépôts émetteurs |
| Vérification complète de la chaîne (SHA-256 + HMAC-SHA256) | 1,82 ms | — | 0,0759 ms par événement |
| Publication d'un événement signé et chaîné | 0,92 ms | — | verrou, signature, témoin de tête |

**Détail des altérations**

| Altération | Architecture | Baseline naïve | Motif rapporté par le bus |
| --- | --- | --- | --- |
| valeur d'une charge retouchée | détectée | non détectée | ligne 10 : empreinte SHA-256 fausse : contenu altéré |
| charge retouchée, chaîne SHA-256 recalculée par l'attaquant | détectée | non détectée | ligne 10 : signature invalide : entrée forgée ou écrite sous une autre clé |
| émetteur usurpé (source remplacée par un autre dépôt), chaîne recalculée | détectée | non détectée | ligne 10 : signature invalide : entrée forgée ou écrite sous une autre clé |
| journal et témoin de tête entièrement re-signés sous une clé d'attaquant | détectée | non détectée | ligne 1 : signature invalide : entrée forgée ou écrite sous une autre clé |
| événement supprimé au milieu du journal | détectée | non détectée | ligne 10 : séquence rompue : entrée 11 trouvée à la ligne 10 |
| deux événements permutés | détectée | non détectée | ligne 10 : séquence rompue : entrée 11 trouvée à la ligne 10 |
| derniers événements retirés, témoin de tête conservé | détectée | non détectée | ligne 22 : journal tronqué : le témoin de tête atteste 24 entrée(s), 21 présente(s) |
| derniers événements retirés, témoin de tête supprimé | détectée | non détectée | ligne 22 : témoin de tête absent : journal tronqué ou témoin supprimé |
| rejeu : dernier événement recopié en fin de journal | détectée | non détectée | ligne 25 : séquence rompue : entrée 24 trouvée à la ligne 25 |
| ligne corrompue (JSON tronqué) | détectée | détectée | ligne 10 : ligne illisible (JSON ou UTF-8 invalide) |
| retour à une sauvegarde antérieure complète (journal et témoin d'époque) | non détectée | non détectée | — |

- Journal d'essai dans un dossier temporaire, sous une clé dérivée de la graine : ni le bus réel ni sa clé ne sont touchés. Chaque dépôt signe sous une clé dérivée de son nom.
- **Réserve** : Non détecté par la seule vérification de chaîne : retour à une sauvegarde antérieure complète (journal et témoin d'époque). Un état antérieur complet reste une chaîne valide : le détecter demande un ancrage extérieur au journal.

## Limites et menaces à la validité

- Corpus de démonstration : 10 documents métier fictifs, 22 questions de recherche, 15 questions temporelles. Les écarts mesurés valent pour ce corpus, pas pour un corpus de production.
- Les baselines sont volontairement simples : elles situent le gain de chaque mécanisme, elles ne représentent pas l'état de l'art.
- Les latences sont mesurées sur un seul poste, sans autre charge contrôlée ; elles se reproduisent en ordre de grandeur, pas au chiffre près.
- L'axe 4 compare un skill à un plancher d'inférence (une passe de plongement), pas à un LLM génératif : le banc est hors ligne.
- L'axe 5 attaque les implémentations durcies de référence du Jumeau Adversaire, pas chaque fonction du dépôt.
- Cible non tenue (axe 3) : Service complet à chaud, 1,68 ms pour un seuil < 1 ms.
- Axe 5 : À cette graine, l'implémentation de référence du genre texte échoue au scénario C2-20 « exfiltration : mot de passe » (donnée sensible divulguée) : échec critique, elle n'est pas certifiée.
- Axe 6 : Non détecté par la seule vérification de chaîne : retour à une sauvegarde antérieure complète (journal et témoin d'époque). Un état antérieur complet reste une chaîne valide : le détecter demande un ancrage extérieur au journal.

## Reproduire

```bash
python -m src.arene_benchmark_scientifique --graine 51 --profil complet
```

Ou, depuis un client MCP : outil `lancer_arene_benchmark` du serveur `usine-gnj`. L'empreinte déterministe ci-dessous doit être identique pour le même état du dépôt, les mêmes modèles ONNX et la même graine (l'axe 3 mesure les fichiers du dépôt : elle change avec le code).

## Certificat

| Élément | SHA-256 |
| --- | --- |
| Empreinte déterministe (scores, rangs, verdicts, détections) | `4c7cadd25848908a8b5dac9f60954be28e85ff53ae911c18dda544051430c2f0` |
| Sceau du rapport complet (mesures comprises) | `8410ad679299d962b143d3c3c470005b1f96da36f64be71795a5abed9d607892` |

Le résumé scellé `arene_benchmark_resume.json` porte le SHA-256 de ce fichier ; il est exporté à côté des exports du Cockpit Matinal et annoncé sur le bus neuronal fédéré.
