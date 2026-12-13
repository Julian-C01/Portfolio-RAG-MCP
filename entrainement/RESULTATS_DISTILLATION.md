# v1.8 : distillation et fine-tuning LoRA du reranker

**Décision : aucun candidat adopté.** Le modèle de référence (`mmarco-mMiniLMv2-L12`, int8) reste le modèle par défaut.

## Protocole
- Professeur : `BAAI/bge-reranker-v2-m3` (révision `953dc6f`), utilisé seulement pour noter les paires.
- Données : 346 requêtes (manuelles et gabarits de titres et de tableaux, 20 hors sujet), 2 717 paires. Aucune à similarité > 0,85 avec le jeu de test ou les évaluations.
- Jeu de test neuf : 63 questions, figé avant l'entraînement (`EMPREINTE_TEST.txt`).
- (B) élève : 6 premières couches de la référence, embeddings gelés, KL + MSE, 8 époques.
- (C) LoRA : r = 8, alpha = 16, 0,31 % des paramètres, 5 époques, fusion puis int8.
- (T) témoin : la référence réexportée par la même chaîne int8, sans entraînement.
- Latence : Ryzen 5 5600, 3 passes, modèles entrelacés question par question.

## Résultats
| Modèle | Jeu neuf H@1 / H@3 / MRR | Jeu de base H@1 / H@3 / MRR | P50 / P95 ms | Reranker P50 / P95 ms | Taille Mo | Hors base refusées | Légitimes refusées | seuils_ci |
|---|---|---|---|---|---|---|---|---|
| A référence | 68,3 / 87,3 / 0,767 | 86,4 / 100 / 0,932 | 911 / 1255 | 901 / 1243 | 118,6 | 16/20 | 7/85 | OK |
| B élève 6c | 60,3 / 82,5 / 0,720 | 77,3 / 95,5 / 0,875 | 422 / 579 | 411 / 568 | 107,3 | 16/20 | 7/85 | échec |
| C LoRA | 73,0 / 88,9 / 0,816 | 95,5 / 100 / 0,977 | 815 / 1131 | 804 / 1119 | 118,2 | 16/20 | 7/85 | OK |
| T témoin | 65,1 / 88,9 / 0,759 | 90,9 / 100 / 0,947 | 818 / 1128 | 808 / 1116 | 118,2 | 16/20 | 7/85 | non mesuré |


## Lecture
- **Élève :** latence divisée par deux (-54 %), mais -8 points de Hit@1 sur le jeu neuf et échec des seuils. Tronquer à 6 couches puis réentraîner sur 2 700 paires ne suffit pas.
- **LoRA :** +4,7 points sur le jeu neuf (3 questions nettes : 7 corrigées, 4 perdues), sous le seuil de +5. Le seuil fixé à l'avance n'est pas abaissé après coup.
- **Bruit :** la seule quantification (témoin) déplace le Hit@1 de -3,2 points (jeu neuf) et +4,5 points (jeu de base). Des écarts de cet ordre ne prouvent rien à eux seuls.
- **Référence plus faible qu'annoncé :** 68,3 % de Hit@1 sur le jeu neuf, contre 86,4 % sur le jeu historique.
- **Abstention :** 7 refus sur 85 questions légitimes avec la référence, là où les évaluations existantes n'en montraient aucun.

## Limites
- Questions de test et d'entraînement rédigées par le même auteur (Claude), sur le même corpus fictif : le LoRA mesure une adaptation à ce domaine, pas un gain général.
- Le jeu neuf a désormais servi à décider : pour un prochain essai, il faudra le traiter comme un jeu de développement.
- Un réentraînement ne redonne pas forcément les mêmes octets : le SHA-256 verrouille un fichier, pas une recette.

## Reproduire
```
uv venv .venv-train --python 3.12   # torch (index CPU), transformers, peft, onnx, onnxruntime, accelerate, sentencepiece, et les dépendances de requirements.txt
.venv-train/Scripts/python -I entrainement/preparer_donnees.py
.venv-train/Scripts/python -I entrainement/distiller_reranker.py
.venv-train/Scripts/python -I entrainement/finetuner_lora.py      # environ 55 min sur ce processeur
.venv/Scripts/python entrainement/evaluer_candidats.py
```
Les deux modèles sources se téléchargent au préalable dans `.venv-train/hf` (révisions dans `commun.py`).

## Essayer le modèle LoRA sans l'adopter
```
MODELE_RERANKER_CHEMIN=modeles_locaux/reranker_lora/model.onnx
MODELE_RERANKER_SHA256=3df5a97b8c8113cc91b8bd508f789bd040b96f6462f29a41fb86d1e80a0cc18d
```

# v1.8 : reranking adaptatif (cascade)

**Décision : désactivé par défaut.** Le profil accéléré avec le modèle LoRA local tient les critères ; avec le modèle de référence, il perd 1 question sur 63.

Critères fixés avant la mesure du jeu neuf : ni Hit@1 ni Hit@3 en baisse sur les deux jeux, abstention sans régression, `seuils_ci.json` tenus. Calibrage sur `eval_dataset.json` et les questions hors base seulement (`calibrer_cascade.py` : marge RRF 0,322, 6 candidats).

| Variante (cumulative) | P50 / P95 ms | Jeu neuf H@1 / H@3 / MRR | Jeu de base H@1 / H@3 / MRR | seuils_ci | Critères |
|---|---|---|---|---|---|
| v1.7 référence | 891 / 1120 | 68,3 / 87,3 / 0,767 | 86,4 / 100 / 0,932 | OK | - |
| 1. padding dynamique (lot de 1) | 283 / 347 | 66,7 / 85,7 / 0,763 | 86,4 / 100 / 0,924 | échec (MRR sémantique 0,848) | non |
| 2. + sortie anticipée | 279 / 352 | 66,7 / 85,7 / 0,763 | 86,4 / 100 / 0,924 | échec | non |
| 3. + 6 candidats | 121 / 180 | 66,7 / 87,3 / 0,763 | 86,4 / 100 / 0,932 | OK | non |
| 4. + escalade LoRA | 114 / 162 | 74,6 / 90,5 / 0,816 | 95,5 / 100 / 0,977 | OK | oui |

| Agent et graphe | v1.7 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| Agent, Recall@5 multi-parties | 100 | 100 | 100 | 100 | 100 |
| Agent, Hit@1 avec données personnelles | 80 | 90 | 90 | 90 | 90 |
| Agent, hors base refusées | 16/20 | 16/20 | 16/20 | 16/20 | 16/20 |
| Agent, P50 ms (jeu de base) | 1061 | 302 | 298 | 141 | 133 |
| Graphe, Recall@5 test | 96,8 | 96,8 | 96,8 | 96,8 | **93,5** |

Abstention identique partout : 16/20 hors base, 7/85 légitimes refusées. La mesure `--graphe` de la référence, interrompue par une erreur d'index ChromaDB, a été rejouée sur un index neuf (réussie).

## Lecture
- **Padding :** la v1.7 complétait déjà chaque lot à sa longueur maximale. Le gain vient du lot de 1, qui supprime tout remplissage. Les logits int8 changent jusqu'à 1,2 (la quantification dynamique dépend du lot) : ce n'est pas un gain « sans perte ».
- **Sortie anticipée :** 7 requêtes sur 105, soit un effet négligeable. La marge RRF sépare mal les bons et les mauvais premiers résultats.
- **6 candidats :** c'est le second vrai levier de latence.
- **LoRA :** il porte tout le gain de précision. Mêmes réserves que plus haut, et le Recall@5 du graphe baisse de 3,3 points (plancher : 93).
- **Seuil calibré sur 22 questions :** une seule question le fixe (marge 0,317), il est fragile.

## Activer le profil
```
RERANKER_LOT=1
RERANKER_CASCADE=1
# facultatif, pour l'escalade : MODELE_RERANKER_CHEMIN et MODELE_RERANKER_SHA256 (ci-dessus)
```
Mesurer à nouveau : `.venv/Scripts/python entrainement/evaluer_cascade.py`. Les traces portent `mode_reranking` (`sortie_anticipee`, `cross_encoder_rapide`, `specialise_lora`).

