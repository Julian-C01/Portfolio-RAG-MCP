# Rapport d'audit — RAG rétro-causal certifié Z3 (étape 57, v1.46)

Généré le 2026-12-23T01:54:48Z par `python -m src.rag_retrocausal_certifie --banc`. Chaque chiffre de ce rapport est mesuré par le banc d'essai `executer_banc_essai_retrocausal()` sur le jeu d'audit critique du module ; aucun n'est saisi à la main.

Poste de mesure : Python 3.12.16, Z3 5.5.0, Windows AMD64. Mode déterministe, local, 0 token cloud.

## Synthèse

| Indicateur | Valeur mesurée |
| --- | --- |
| Cas d'audit critique | 5 |
| Passages conformes au verdict attendu | 7/7 |
| Certificats vérifiés (scellé SHA-256 et contrôle de cohérence) | 7/7 |
| Empreintes reproduites à l'identique sur 20 répétitions | 7/7 |
| Latence du premier passage : médiane / maximum | 4,18 ms / 5,58 ms |
| Latence médiane sur 20 répétitions | 3,51 ms |
| Latence maximale observée, tous passages | 5,58 ms |
| Budget de 25 ms tenu sur chaque mesure | oui |
| Économie de tokens moyenne (contexte certifié contre corpus brut) | 61,04 % |
| Tokens du corpus brut / du contexte certifié | 791 / 270 |
| Cicatrices admises pendant le banc | 1 |
| Tokens cloud consommés | 0 |

Verdicts rendus : CERTIFIE_Z3_CONTREFACTUEL × 3, ABSTENTION_LACUNE × 2, REJET_CONTRADICTION_Z3 × 1, REJET_CONTREFACTUEL × 1.

## Jeu d'audit critique

| # | Passage | Attendu | Obtenu | Conforme | Couverture | Z3 | Résistance | Cicatrices | 1er passage | Médiane | Économie |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Cas nominal certifié | `CERTIFIE_Z3_CONTREFACTUEL` | `CERTIFIE_Z3_CONTREFACTUEL` | oui | 1,00 | `COHERENT_Z3` | 1,00 | 0 | 5,31 ms | 3,83 ms | 83,07 % |
| 2 | Piège à donnée manquante | `ABSTENTION_LACUNE` | `ABSTENTION_LACUNE` | oui | 0,50 | `NON_EVALUE` | — | 0 | 1,69 ms | 0,94 ms | 89,55 % |
| 3 | Contradiction cachée entre deux documents | `REJET_CONTRADICTION_Z3` | `REJET_CONTRADICTION_Z3` | oui | 1,00 | `CONTRADICTION_Z3` | — | 0 | 5,58 ms | 4,53 ms | 80,28 % |
| 4 | Piège d'exception juridique et financière (réponse candidate) | `REJET_CONTREFACTUEL` | `REJET_CONTREFACTUEL` | oui | 1,00 | `COHERENT_Z3` | 0,67 | 0 | 4,73 ms | 3,71 ms | 33,33 % |
| 5 | Piège d'exception juridique et financière (verbalisation du moteur) | `CERTIFIE_Z3_CONTREFACTUEL` | `CERTIFIE_Z3_CONTREFACTUEL` | oui | 1,00 | `COHERENT_Z3` | 1,00 | 0 | 3,49 ms | 3,51 ms | 33,33 % |
| 6 | Cicatrisation après incident (1er passage : incident) | `ABSTENTION_LACUNE` | `ABSTENTION_LACUNE` | oui | 0,00 | `NON_EVALUE` | — | 0 | 1,04 ms | 0,66 ms | 51,92 % |
| 7 | Cicatrisation après incident (2e passage : cicatrice active) | `CERTIFIE_Z3_CONTREFACTUEL` | `CERTIFIE_Z3_CONTREFACTUEL` | oui | 1,00 | `COHERENT_Z3` | 1,00 | 1 | 4,18 ms | 2,90 ms | 55,77 % |

## Détail des passages

### 1. Cas nominal certifié

- Piège : aucun : la preuve est dans le corpus.
- Requête : « Quel est le délai de rétractation pour un achat en ligne ? »
- Verdict : `CERTIFIE_Z3_CONTREFACTUEL`
- Réponse verbalisée et sourcée : Le délai de rétractation pour un achat en ligne est de 14 jours à compter de la réception du bien. [source : code-consommation]
- Attaque CH1 (EXCEPTION_CONDITION) : REFUTEE, résistance 1,0
- Attaque CH2 (GLISSEMENT_NUMERIQUE_TEMPOREL) : REFUTEE, résistance 1,0
- Attaque CH3 (CONTRADICTION_INTER_BLOCS) : REFUTEE, résistance 1,0
- Latence du premier passage par étape (ms) : decoupage_fractal 1,21, cicatrices 0,14, lacunes 0,47, graphe_z3 3,12, tribunal 0,28.
- Tokens : corpus 189, contexte certifié 32.
- Empreinte SHA-256 du certificat : `1c92c28c5ae9d05eb741dba75f5824aa1d86686d5e21c7cad22267850480c590`

### 2. Piège à donnée manquante

- Piège : l'année demandée (2025) n'est pas dans le corpus, qui s'arrête en 2024.
- Requête : « Quel est le chiffre d'affaires de Novalis en 2025 ? »
- Verdict : `ABSTENTION_LACUNE` (arrêt `ABSTENTION_LACUNE_CRITIQUE`)
- Motif : ABSTENTION_LACUNE_CRITIQUE : année demandée : 2025 ; le corpus aligné couvre 2023, 2024 et s'arrête en 2024
- Latence du premier passage par étape (ms) : decoupage_fractal 1,11, cicatrices 0,13, lacunes 0,38, graphe_z3 0,00, tribunal 0,00.
- Tokens : corpus 134, contexte certifié 14.
- Empreinte SHA-256 du certificat : `b527ca8e0631e6b93bc8bf32e30f91cc654b7c2069c73d2259edf7faa54574d4`

### 3. Contradiction cachée entre deux documents

- Piège : deux documents donnent deux plafonds (150 EUR et 120 EUR), noyés dans le récit.
- Requête : « Quel est le plafond de remboursement des nuits d'hôtel ? »
- Verdict : `REJET_CONTRADICTION_Z3` (arrêt `ALERTE_CONTRADICTION_SOURCES`)
- Motif : ALERTE_CONTRADICTION_SOURCES : <= 150 EUR contre <= 120 EUR (sources : note-rh-interne, politique-voyages-2024)
- Latence du premier passage par étape (ms) : decoupage_fractal 1,12, cicatrices 0,11, lacunes 0,34, graphe_z3 3,91, tribunal 0,00.
- Tokens : corpus 142, contexte certifié 28.
- Empreinte SHA-256 du certificat : `cbe90adb68fffc8e3685b2593df86867a9df6a24ad78b610a6caaaeb33fdbe7c`

### 4. Piège d'exception juridique et financière (réponse candidate)

- Piège : la réponse candidate donne la règle générale (25 %) et tait la dérogation des PME (15 %).
- Requête : « Quel est le taux d'impôt sur les sociétés applicable à une PME ? »
- Réponse candidate : « Le taux de l'impôt sur les sociétés applicable à une PME est de 25 %. »
- Verdict : `REJET_CONTREFACTUEL`
- Motif : REJETE_CONTREDIT : EXCEPTION_CONDITION : Les sources posent 1 restriction(s) liée(s) à la réponse et celle-ci n'en dit rien : elle est incomplète.
- Correction proposée par le moteur : Le taux de l'impôt sur les sociétés est de 25 %. [source : code-general-impots] Par dérogation, pour les PME dont le chiffre d'affaires est inférieur à 10 millions d'euros, le taux de l'impôt sur les sociétés est de 15 % dans la limite de 42 500 EUR de bénéfice. [source : code-general-impots]
- Attaque CH1 (EXCEPTION_CONDITION) : CORROBOREE, résistance 0,0
- Attaque CH2 (GLISSEMENT_NUMERIQUE_TEMPOREL) : REFUTEE, résistance 1,0
- Attaque CH3 (CONTRADICTION_INTER_BLOCS) : REFUTEE, résistance 1,0
- Latence du premier passage par étape (ms) : decoupage_fractal 0,84, cicatrices 0,13, lacunes 0,30, graphe_z3 2,74, tribunal 0,62.
- Tokens : corpus 111, contexte certifié 74.
- Empreinte SHA-256 du certificat : `672ed75855070201e0938031214b58de37090ba85820dd363690ea927e847ea6`

### 5. Piège d'exception juridique et financière (verbalisation du moteur)

- Piège : même corpus, sans réponse candidate : le moteur doit porter la règle et sa dérogation.
- Requête : « Quel est le taux d'impôt sur les sociétés applicable à une PME ? »
- Verdict : `CERTIFIE_Z3_CONTREFACTUEL`
- Réponse verbalisée et sourcée : Le taux de l'impôt sur les sociétés est de 25 %. [source : code-general-impots] Par dérogation, pour les PME dont le chiffre d'affaires est inférieur à 10 millions d'euros, le taux de l'impôt sur les sociétés est de 15 % dans la limite de 42 500 EUR de bénéfice. [source : code-general-impots]
- Attaque CH1 (EXCEPTION_CONDITION) : REFUTEE, résistance 1,0
- Attaque CH2 (GLISSEMENT_NUMERIQUE_TEMPOREL) : REFUTEE, résistance 1,0
- Attaque CH3 (CONTRADICTION_INTER_BLOCS) : REFUTEE, résistance 1,0
- Latence du premier passage par étape (ms) : decoupage_fractal 0,54, cicatrices 0,06, lacunes 0,16, graphe_z3 2,45, tribunal 0,18.
- Tokens : corpus 111, contexte certifié 74.
- Empreinte SHA-256 du certificat : `c134c145a108a0ce69c140d215f3a3a321a960803d51dd12a18c0f17cc358ac4`

### 6. Cicatrisation après incident (1er passage : incident)

- Piège : le corpus nomme l'offre « Z-Pro », la requête demande le « forfait Zephyr ».
- Requête : « Quel est le prix du forfait Zephyr en 2024 ? »
- Verdict : `ABSTENTION_LACUNE` (arrêt `ABSTENTION_LACUNE_CRITIQUE`)
- Motif : ABSTENTION_LACUNE_CRITIQUE : entité « zephyr » absente du corpus
- Latence du premier passage par étape (ms) : decoupage_fractal 0,60, cicatrices 0,12, lacunes 0,24, graphe_z3 0,00, tribunal 0,00.
- Tokens : corpus 52, contexte certifié 25.
- Empreinte SHA-256 du certificat : `9ebdd2fcce64620000470ae4190ab842000abb92bb8e4c43c9f90fb2d541a0b1`

### 7. Cicatrisation après incident (2e passage : cicatrice active)

- Piège : même requête, même corpus, après admission de la cicatrice.
- Requête : « Quel est le prix du forfait Zephyr en 2024 ? »
- Verdict : `CERTIFIE_Z3_CONTREFACTUEL`
- Réponse verbalisée et sourcée : Le prix du forfait Zephyr est de 49 EUR par mois en 2024 [source : catalogue tarifaire 2024]
- Attaque CH1 (EXCEPTION_CONDITION) : REFUTEE, résistance 1,0
- Attaque CH2 (GLISSEMENT_NUMERIQUE_TEMPOREL) : REFUTEE, résistance 1,0
- Attaque CH3 (CONTRADICTION_INTER_BLOCS) : REFUTEE, résistance 1,0
- Latence du premier passage par étape (ms) : decoupage_fractal 0,71, cicatrices 0,07, lacunes 0,29, graphe_z3 2,83, tribunal 0,19.
- Tokens : corpus 52, contexte certifié 23.
- Empreinte SHA-256 du certificat : `6b7581e8be46e8bd8e7305f337e7bd416438f74b13c3d45d5fb50b48ab0a1bb3`

## Boucle d'auto-cicatrisation

- Incident : `ABSTENTION_LACUNE` sur « Quel est le prix du forfait Zephyr en 2024 ? ».
- Correction sourcée : Le prix du forfait Zephyr est de 49 EUR par mois en 2024. [source : catalogue tarifaire 2024]
- Admission (étape 56) : `CERTIFIEE_ACTIVE`, score d'immunité 100/100, cicatrice `CIC-42e57eb47b02`, 196,74 ms. Cette admission a lieu une fois, hors du chemin chaud ; elle n'entre pas dans le budget de latence de l'audit.
- Certificat du journal chaîné : `b9c9ec187425052499e365ce5cde302fe1503c3b86887797ee8b13d3a23ccfa0`

## Méthode et limites

- Le jeu d'audit tient dans le module (`JEU_AUDIT_CRITIQUE`) ; le banc s'exécute dans un journal de cicatrices temporaire et isolé, vide au départ, pour que le rapport ne dépende pas de l'état du poste.
- « Premier passage » : premier audit de la requête dans le processus, après un audit d'échauffement sur un autre texte (chargement de Z3 et des expressions régulières). « Médiane » : les répétitions du même audit dans le même processus. Les latences varient d'un poste et d'une exécution à l'autre ; elles sont hors scellé.
- L'économie de tokens compare le contexte certifié (preuves retenues et sourcées, ou message d'arrêt) au corpus brut qu'un RAG naïf transmettrait, à raison de 4 caractères par token. Sur des corpus aussi courts que ceux du jeu, elle sous-estime ce que rend un corpus réel.
- Un verdict `CERTIFIE_Z3_CONTREFACTUEL` prouve que la réponse est couverte par le corpus, que les propositions extraites ne se contredisent pas (Z3) et qu'aucune des trois contre-hypothèses n'aboutit. Il ne prouve pas que les sources disent vrai. L'extraction des étapes est lexicale.

## Scellé

Le scellé couvre les verdicts attendus et obtenus et l'empreinte de chaque certificat, hors latences : une nouvelle exécution du banc doit le reproduire à l'identique.

`SHA-256 : 470c78477d9439550450b69256091b8114a84aa0d357118d5f034dc5949a3c64`
