# Changelog

Évolutions notables du projet, de la plus récente à la plus ancienne. Les versions 1.0 à 1.31 sont détaillées dans
le [README](README.md#historique-des-versions-changelog) ; ce fichier prend le relais à partir de la Phase 6 (v1.30).

## [5.5.0] — 2027-01-02 · Cycle XII, étapes 140 à 144 : moteur différentiel, graphe de remèdes prouvés, auditeur de surfaces, tribunal quintuple, certificat

Cycle XII ouvert et clos. 144 étapes sur 144. Regroupe les versions 5.1.0 (étape 140), 5.2.0 (étape 141), 5.3.0 (étape 142), 5.4.0
(étape 143) et 5.5.0 (étape 144).

### Ajouté
- `src/moteur_delta_sync_universel.py` (étape 140) : instantanés à quatre niveaux (balance, journal, base locale, export complet),
  comparaison bornée au périmètre lu, déclarations admises aussitôt puis confirmées, infirmées ou laissées en attente à la
  synchronisation suivante.
- `src/graphe_actions_exactes_z3.py` (étape 141) : par nature d'anomalie, les remèdes admis et les preuves qu'ils laissent. Un doublon
  en brouillard se supprime sans écriture corrective ni pièce, une écriture validée se contre-passe, une pièce manquante se dépose.
  Cinq propriétés prouvées par Z3 : couverture, interdits, preuves possibles, exclusivité, trace.
- `src/auditeur_surfaces_croisees.py` (étape 142) : lecture statique des routes, des écrans et des modules d'un projet, huit axes,
  écarts bloquants et réserves.
- `src/tribunal_quintuple_universel.py` (étape 143) : cinq juges indépendants, verdicts ACQUITTE, REJETE ou SANS_OBJET, mention
  « 5/5 UNANIME » réservée à cinq acquittements, épreuve de terrain fournie par le projet.
- `src/certificat_zero_incoherence.py` (étape 144) : jugement des six projets de l'espace de travail, certificat public en comptes
  seuls, sceau SHA-256, signature HMAC-SHA-256 si une clé est fournie. Premier certificat : `rapports/certificat_zero_incoherence.json`.
- Cinq fichiers de tests (146 tests Python). Totaux : 10 584 tests Python (12 ignorés) et 196 tests Rust (1 ignoré), soit 10 767 tests verts. Aucune dépendance
  nouvelle.

### Modifié
- `src/pilote_performance_v5.py` : le cap de 139 étapes reste attesté quand le README en annonce davantage. Le badge doit rester
  complet (« n/n ») et ne pas retomber sous 139. Son rapport scellé est régénéré : il porte l'empreinte du pilote retouché.
- `ROADMAP.md` : les étapes 114 à 131, livrées mais absentes de la liste, y sont inscrites ; l'en-tête est remis à jour.

### Vérifié
- Étape 141 : Z3 et l'énumération sans solveur rendent le même verdict sur 300 graphes tirés au hasard. L'ancienne règle, qui
  exigeait une pièce pour une suppression en brouillard, est réfutée avec le contexte qui la met en défaut.
- Étape 143 : un prouveur complaisant, qui accepte tout, est démasqué par des graphes sabotés exprès. Une épreuve qui échoue fait
  rejeter ses passes, et un juge sans rien à examiner ne vote pas pour.
- Étape 144 : une copie d'archive n'est jamais jugée à la place du projet ; un certificat retouché ne passe plus son sceau.
- Application comptable hors dépôt : 31 constats avant correction, aucun après sur 64 examens de terrain ; ses 645 tests sont
  verts.
- Certificat du jour : 3 projets sur 6 à « 5/5 UNANIME », 5 825 examens. Restent une correction exigée (QuantLab-Simulateur) et
  un juge métier sans objet sur 2 projets (Revision-Master-CCA et Laboratoire (LAB), sans feuille de route, ni journal des
  versions, ni domaine déclaré).

### Limites
- Étape 140 : aucun contrôle métier n'est rejoué, et une balance ne dit rien des lignes.
- Étape 141 : le graphe ne lit pas l'état d'une écriture dans les données, c'est le remède choisi qui le déclare.
- Étape 142 : lecture statique. Une garde n'est reconnue que par son nom ; introuvable, elle vaut une réserve.
- Étape 143 : le juge Z3 prouve le graphe, pas que le code l'applique. Ce lien revient à l'épreuve du projet et à ses tests.
- Étape 144 : le sceau prouve l'intégrité, pas l'auteur. Le certificat redevient faux au premier fichier modifié.
- Aucun des cinq modules n'est relié au serveur MCP.

## [5.0.0] — 2027-01-01 · Clôture du Cycle XI, étapes 136 à 139 : routeur à 0 token, forge de mutations, bus zéro-copie, pilote de performance

Deuxième et dernière salve du Cycle XI. 139 étapes sur 139. Regroupe les versions 4.6.0 (étape 136), 4.7.0 (étape 137), 4.8.0
(étape 138) et 5.0.0 (étape 139).

### Ajouté
- `src/routeur_predictif_zero_token.py` (étape 136) : tournures compilées en table, voie prédite fermée tant que Z3 n'a pas prouvé
  ses seuils, abstention motivée sur toute valeur ambiguë (« 1.200 € »), négation ou unité inconnue.
- `src/forge_mutation_z3.py` (étape 137) : mutations d'une règle en mémoire, exécution symbolique par chemins, contre-exemples
  rejoués sur le vrai code, équivalences prouvées, suite complétée sans cas superflu.
- `rust_core/src/bus_zerocopy_rust.rs` et `src/essaim_zerocopy.py` (étape 138) : tampons alignés sur 64 octets, scellés à la
  publication, files et mémoire bornées, graphe d'agents sans cycle. Miroir Python aux mêmes règles.
- `src/pilote_performance_v5.py` (étape 139) : huit bancs, modèle des durées contrôlé sur une taille tenue à l'écart, comparaison à un
  rapport précédent, rapport scellé dans `rapports/`.
- Quatre fichiers de tests (143 tests Python) et 7 tests Rust. Totaux : 10 434 tests Python (12 ignorés) et 196 tests Rust
  (1 ignoré), soit 10 617 tests verts. Aucune dépendance nouvelle.

### Vérifié
- Étape 136 : marge prouvée confirmée par essai de toutes les combinaisons de mots d'un petit catalogue, et minimale.
- Étape 137 : sur un domaine essayé en entier, les défauts dits sans effet sont exactement ceux qu'aucune entrée ne révèle. Les cas
  absents des tests de `luhn_valide`, `iban_valide` et `_impot` ont été ajoutés.
- Étape 138 : 4 800 opérations tirées au hasard, mêmes résultats, mêmes refus et mêmes compteurs sur les deux moteurs.

### Limites
- Étape 136 : la preuve porte sur les mots, pas sur le sens.
- Étape 137 : pas de preuve hors des entiers, des booléens et des boucles à suite fixe.
- Étape 138 : un seul processus. Le gain de vitesse est face au JSON, pas face à une file Python ordinaire.
- Étape 139 : le total de 139 étapes est lu dans le README ; le rapport ne contrôle lui-même que les étapes 132 à 139.
- Aucun des quatre modules n'est relié au cockpit ni au serveur MCP.

## [4.5.0] — 2027-01-01 · Ouverture du Cycle XI, étapes 132 à 135 : parseur Rust, règles CEGIS, mémoire temporelle, coffre post-quantique

Première salve du Cycle XI (étapes 132 à 139, cap v5.0.0). 135 étapes sur 139. Regroupe les versions 4.2.0 (étape 132), 4.3.0
(étape 133), 4.4.0 (étape 134) et 4.5.0 (étape 135).

### Ajouté
- `rust_core/src/doc_hyper_parser.rs` et `src/hyper_parseur_documents.py` (étape 132) : blocs typés depuis un texte, un PDF ou les mots
  d'un OCR, tableaux à colonnes alignées compris. Montants mal lus réparés sous condition, et journalisés.
- `src/synthese_regles_cegis_z3.py` (étape 133) : règle la plus courte conforme à une spécification, à un oracle ou à des exemples,
  garde-fous prouvés sur tout le domaine, corrections sans perte des acquis, certificat que l'on rejoue sans le croire.
- `rust_core/src/graphe_temporel_rust.rs` et `src/memoire_temporelle_rapide.py` (étape 134) : faits bitemporels, chemins qui respectent
  le temps, rappel hiérarchique, oubli réel (journal compris), journal chaîné en SHA-256.
- `rust_core/src/crypto_post_quantique.rs` et `src/coffre_post_quantique.py` (étape 135) : X-Wing, AES-256-GCM et double signature
  Ed25519 + ML-DSA-65, identités chiffrées par phrase, coffre de pièces à index scellé.
- Quatre fichiers de tests (230 tests Python) et 27 tests Rust. Totaux : 10 291 tests Python (12 ignorés) et 189 tests Rust
  (1 ignoré), soit 10 467 tests verts.

### Dépendances
- `rust_core` gagne sept crates en Rust pur, pour l'étape 135 seulement : `aes-gcm`, `ed25519-dalek`, `getrandom`, `ml-dsa`, `sha3`,
  `x-wing` et `zeroize`. Aucune primitive cryptographique n'est écrite à la main. Rien ne change côté Python.

### Modifié
- `tests/test_economiseur_tokens_avance.py` : le seuil de compression **médiane** des modules du dépôt passe de 85 à 84 %. Les quatre
  nouveaux modules, riches en signatures typées, la font passer de 85,03 à 84,38 %. Le taux agrégé garde son seuil de 85 %.

### Vérifié
- Parité des moteurs par tirage au hasard : 127 000 documents et 1,1 million d'opérations de mémoire, sans écart.
- Étape 133 : 400 règles cachées tirées au hasard, toutes retrouvées, aucune plus longue que l'originale.
- Étape 135 : trois vecteurs officiels de X-Wing, et enveloppes croisées entre Rust et OpenSSL.

### Limites
- Étape 132 : aucune image n'est lue. Une prose sur deux colonnes est prise pour un tableau.
- Étape 133 : face à un oracle, la conclusion suppose que la vraie règle tient dans le gabarit, chaque nombre y jouant dans un seul sens.
- Étape 134 : l'encodeur fourni est lexical. Le rappel par descente est approché. Un seul processus écrit le journal à la fois.
- Étape 135 : pas une signature qualifiée au sens d'eIDAS, pas d'agrément ANSSI, et pas plus rapide qu'OpenSSL. Un retour en arrière
  du dossier entier ne se voit que si l'empreinte de l'index est gardée ailleurs.
- Aucun des quatre modules n'est relié au cockpit ni au serveur MCP.

## [4.1.0] — 2026-12-30 · Clôture du Cycle X, étapes 129 à 131 : gouverneur GPU local, piste d'audit Merkle, chaos MCP Cegid

Clôt le Cycle X (étapes 126 à 131), dont la première salve est décrite en 3.8.0. 131 étapes achevées. Regroupe les versions 3.9.0
(étape 129), 4.0.0 (étape 130) et 4.1.0 (étape 131).

### Ajouté
- `src/gouverneur_gpu_local_cabinet.py` (étape 129) : file des missions IA par urgence fiscale puis échéance, préemption entre deux
  étapes, reprise sur un état vérifié par SHA-256, budget VRAM avec repli sur un profil quantifié, verrou réseau.
- `src/journal_audit_expert_z3.py` (étape 130) : piste d'audit fiable (PAF) reliant pièce, analyse IA, preuve Z3 rejouable et signature
  Ed25519 de l'expert-comptable. Maillons chaînés, arbre de Merkle, preuve d'inclusion, export bloqué sans toutes les signatures.
- `src/simulateur_dialogue_cegid_mcp.py` (étape 131) : 20 scénarios de panne d'un ERP comptable simulé, et un contrôleur qui borne le
  dialogue. Résultat : 20 sur 20 maîtrisés, contre 17 boucles infinies sans contrôleur. Bulletin scellé par SHA-256.
- `tests/test_gouverneur_gpu_local_cabinet.py`, `tests/test_journal_audit_expert_z3.py`, `tests/test_simulateur_dialogue_cegid_mcp.py`
  (316 tests). Totaux : 10 061 tests Python (12 ignorés) et 162 tests Rust (1 ignoré), soit 10 210 tests verts. Le code Rust
  est inchangé depuis la v2.6.0. Aucune nouvelle dépendance.

### Limites
- Étape 129 : VRAM calculée d'après le profil, non mesurée. Le verrou réseau arrête une fuite accidentelle, pas un code hostile. La file
  est perdue à l'arrêt du programme.
- Étape 130 : signature locale, non qualifiée au sens d'eIDAS. L'inscription à l'Ordre est déclarée, pas vérifiée. L'ancrage et la liste
  des signataires sont à conserver hors du journal.
- Étape 131 : aucun logiciel Cegid n'est contacté. Pannes et codes d'erreur sont à rapprocher du connecteur réel.
- Aucun des trois modules n'est relié au cockpit ni au serveur MCP.

## [3.8.0] — 2026-12-30 · Étapes 126 à 128 : FEC DGFiP, contrôle de factures et charges du dirigeant, prouvés par Z3

128 étapes achevées. Regroupe les versions 3.6.0 (étape 126), 3.7.0 (étape 127) et 3.8.0 (étape 128).

### Ajouté
- `src/generateur_fec_dgfip_z3.py` (étape 126) : génère le FEC (article A. 47 A-1 du LPF), relit les octets produits et prouve dessus
  équilibre, dates et numérotation. Certificat avec l'empreinte SHA-256 du fichier.
- `src/extracteur_factures_z3.py` (étape 127) : contrôle d'une facture structurée : identifiants, lignes, TVA par taux et totaux au
  centime. Signale les doublons et propose l'imputation comptable.
- `src/simulateur_charge_sociale_z3.py` (étape 128) : impôt sur les sociétés à 15 % et 25 %, régime social du dirigeant, tranches A et B,
  équation du bulletin. Sans preuve, aucun chiffre n'est rendu.
- `tests/test_generateur_fec_dgfip_z3.py`, `tests/test_extracteur_factures_z3.py`, `tests/test_simulateur_charge_sociale_z3.py`
  (268 tests). Totaux : 9 745 tests Python (12 ignorés) et 162 tests Rust (1 ignoré), le code Rust étant inchangé depuis la v2.6.0.
  Aucune nouvelle dépendance.

### Limites
- Étape 126 : la preuve porte sur la forme et l'arithmétique. Le fichier reste à contrôler avec l'outil Test Compta Demat de la DGFiP.
- Étape 127 : ni PDF ni image. Un identifiant bien formé ne prouve pas que l'entreprise existe.
- Étape 128 : exercice de douze mois ; contribution de 3,3 %, crédits d'impôt et report des déficits non calculés.
- Aucun des trois modules n'est relié au cockpit ni au serveur MCP.

## [3.5.0] — 2026-12-30 · Clôture du Cycle IX, étapes 123 à 125 : rapprochement bancaire Z3, révision TVA CA3, cockpit cabinet

Clôt le Cycle IX (étapes 120 à 125). 125 étapes achevées sur 125. Regroupe les versions 3.3.0 (étape 123), 3.4.0 (étape 124) et 3.5.0
(étape 125).

### Ajouté
- `src/rapprochement_bancaire_z3.py` (étape 123) : rapprochement bancaire (512) et lettrage des comptes de tiers (401, 411). Appariements
  un pour un, puis règlements groupés de 2 à 4 factures, prouvés par Z3 au centime entier. Confiance plafonnée en cas d'ambiguïté, alerte
  si l'IBAN diffère de celui enregistré. Sans preuve, le mouvement reste en suspens.
- `src/controle_tva_revision_z3.py` (étape 124) : cadrage de la TVA collectée (CA3) par taux sous preuve Z3, et révision des cycles :
  comptes d'attente non soldés, caisse ou banque créditrice, doublons fournisseurs probables. Note de synthèse scellée par SHA-256.
- `src/cockpit_cabinet_comptable.py` (étape 125) : cockpit démonstrateur pour cabinet comptable sur http://127.0.0.1:8805/. Trois scénarios
  joués par les vraies briques des étapes 115 et 120 à 122 : saisie avec validation de l'expert, boucle MCP neutralisée, rejet fiscal.
- `tests/test_rapprochement_bancaire_z3.py`, `tests/test_controle_tva_revision_z3.py`, `tests/test_cockpit_cabinet_comptable.py`
  (199 tests). Totaux : 9 469 tests Python (12 ignorés) et 162 tests Rust (1 ignoré), le code Rust étant inchangé depuis la v2.6.0. Aucune
  nouvelle dépendance.

### Limites
- Étape 123 : ni lettrage partiel, ni compensation entre facture et avoir. La preuve porte sur l'arithmétique, pas sur l'intention du payeur.
- Étape 124 : seule la TVA collectée est cadrée ; aucune déclaration CA3 n'est remplie ni transmise. Le SHA-256 n'est pas une signature.
- Étape 125 : données fictives, écritures de l'agent préparées, ERP simulé en mémoire, expert non authentifié. À ne pas exposer hors du poste.
- Le cockpit n'utilise pas encore les étapes 123 et 124, et aucun des trois modules n'est relié au serveur MCP du projet.

## [3.2.0] — 2026-12-30 · Cycle IX, salve 4, étapes 120 à 122 : anti-boucle MCP, moteur de règles Z3, passerelle SAS expert

Ouvre le Cycle IX (étapes 120 à 125), consacré aux agents IA en cabinet comptable. 122 étapes achevées sur 125.

### Ajouté
- `src/garde_boucle_mcp_comptable.py` (étape 120) : coupe-circuit anti-boucle MCP et idempotence ERP. Bloque la pagination stagnante, l'appel
  identique répété et le dépassement du plafond d'appels d'une mission. Clé d'idempotence par écriture, filtre anti-écho des webhooks.
- `src/moteur_regles_cabinet_z3.py` (étape 121) : moteur fiscal, social et de droit des sociétés, sous verrou Z3 comptable. Montants au
  centime entier, règles liées au profil du dossier. Sans profil complet ou en cas de doute, le lot part à l'expert.
- `src/passerelle_mcp_cegid_souveraine.py` (étape 122) : passerelle MCP comptable souveraine et SAS de validation de l'expert. Liste blanche
  d'outils, aucune écriture définitive, décision humaine unique et motivée, journal chaîné par SHA-256.
- `tests/test_garde_boucle_mcp_comptable.py`, `tests/test_moteur_regles_cabinet_z3.py`, `tests/test_passerelle_mcp_cegid_souveraine.py`
  (259 tests). Totaux : 9 270 tests Python (12 ignorés) et 162 tests Rust (1 ignoré), le code Rust étant inchangé depuis la v2.6.0. Aucune
  nouvelle dépendance.

### Limites
- Étape 120 : l'état vit en mémoire, dans un seul processus. La clé d'idempotence n'évite un doublon que si l'ERP ou son connecteur la vérifie.
- Étape 121 : une partie seulement des règles est couverte (les seuils de la franchise en base, par exemple, ne sont pas contrôlés). Ce n'est
  pas un avis d'expert-comptable.
- Étape 122 : aucun ERP Cegid n'est connecté. La passerelle n'authentifie pas le validateur, et son journal chaîné n'est pas une signature.
- Les trois modules ne sont pas encore reliés entre eux, ni au serveur MCP du projet.

## [2.9.0] — 2026-12-30 · Clôture du Cycle VIII, étapes 117 à 119 : évaluation adversariale, charge et FinOps, dossiers B2B

Clôt le Cycle VIII (étapes 111 à 119). Regroupe les versions de travail 2.7.0 (étape 117), 2.8.0 (étape 118) et 2.9.0 (étape 119).

### Ajouté
- `src/usine_eval_adversariale.py` (étape 117) : évaluateur adversarial. Batteries de pièges reproductibles par graine, en français et en
  anglais : injections, erreurs de calcul, anachronismes, fuites de données personnelles, citations inventées. Rapport avec empreinte SHA-256.
- `src/simulateur_charge_essaim.py` (étape 118) : simulateur de charge multi-agents et gouverneur thermique / FinOps à quatre états. Coût
  maximal réservé avant chaque appel cloud ; Z3 prouve que ni le plafond de budget ni la VRAM ne sont dépassés.
- `src/generateur_si_b2b_gnj.py` (étape 119) : générateur de dossiers d'architecture B2B et de conformité AI Act et RGPD. Niveau de risque
  présumé, contrôles applicables, devis et planning. Même cahier des charges, même dossier à l'octet près.
- `tests/test_usine_eval_adversariale.py`, `tests/test_simulateur_charge_essaim.py`, `tests/test_generateur_si_b2b_gnj.py` (207 tests).
  Totaux : 9 011 tests Python (12 ignorés) et 162 tests Rust (1 ignoré), le code Rust étant inchangé depuis la v2.6.0. Aucune nouvelle dépendance.

### Limites
- Étape 117 : la cible de référence et le générateur ont le même auteur ; son score étalonne le banc, il ne prouve pas une résistance générale.
- Étape 118 : simulation. Une partie des hypothèses est supposée, et la pression « thermique » est l'occupation de la VRAM, pas une température.
- Étape 119 : présomption de classement, ni certification, ni avis juridique. Prix et délais des packs restent à valider avant envoi à un client.
- Aucun des trois modules n'est encore exposé en outil MCP.

## [2.6.0] — 2026-12-30 · Étapes 114 à 116 : index hybride Rust, pare-feu RGPD en flux, contrats Z3

Suite du Cycle VIII. Regroupe les versions de travail 2.4.0 (étape 114), 2.5.0 (étape 115) et 2.6.0 (étape 116).

### Ajouté
- `rust_core/src/index_hybride_rust.rs` et `src/index_hybride_rapide.py` (étape 114) : cosinus et BM25 fusionnés par rang réciproque, filtre
  par métadonnée, ajout et suppression à chaud. Médiane de 0,61 ms sur 2 000 documents de 384 dimensions (miroir Python : 1,25 ms).
- `rust_core/src/rgpd_stream_rust.rs` et `src/parefeu_rgpd_rust.py` (étape 115) : pseudonymisation réversible et réhydratation d'un flux, quel
  que soit son découpage. Médiane de 0,02 ms pour 2 052 caractères (miroir Python : 1,97 ms). Le journal d'audit ne contient aucune valeur.
- `src/compilateur_contrats_agents.py` (étape 116) : cohérence d'un contrat d'agent et contrôle de chaque action par Z3. Un doute du solveur
  bloque l'action.
- `rust_core/src/pont.rs` expose `IndexHybrideRust` et `CoffreAnonymisationRust`. Sans noyau compilé, les deux modules passent au miroir Python.
- `tests/test_index_hybride_rapide.py`, `tests/test_parefeu_rgpd_rust.py`, `tests/test_compilateur_contrats_agents.py`. Totaux : 8 804 tests
  Python (12 ignorés) et 162 tests Rust (1 ignoré). Aucune nouvelle dépendance.

### Corrigé
- Badge « roadmap » du README : la v2.3.0 avait retiré le format « N sur M » que lit `showcase/generer_showcase_anthropic.py`, ce qui faisait
  échouer deux tests.

### Limites
- Étape 115 : des données pseudonymisées restent des données personnelles. Une personne n'est reconnue que derrière un titre civil.
- Étape 116 : prouve le respect des règles à partir des faits déclarés, pas leur vérité. L'empreinte SHA-256 n'est pas une signature.
- Aucun des trois modules n'est encore exposé en outil MCP.

## [2.3.0] — 2026-12-29 · Étapes 111 à 113 : cache de préfixes, filiation prouvée, indexeur multimodal

Ouvre le Cycle VIII. Regroupe les versions de travail 2.1.0 (étape 111), 2.2.0 (étape 112) et 2.3.0 (étape 113).

### Ajouté
- `src/cache_prefixe_souverain.py` (étape 111) : préfixe identique octet par octet d'une requête à l'autre, trois points de cache au plus,
  passages répétés remplacés par un renvoi restituable, refus de toute compression qui perd un identifiant. Cache LRU local qui prévoit
  succès, coût et délai du premier texte.
- `src/graphe_filiation_prouvee.py` (étape 112) : arêtes `FILIATION_PROUVEE` ou `ORIGINE_PLAUSIBLE`, liens contredits `REJETE_Z3`. Z3 prouve
  chronologie, intégrité SHA-256, acyclicité et chaîne jusqu'à une source primaire. Certificat JSON rejouable.
- `src/indexeur_multimodal_z3.py` (étape 113) : tableaux (Markdown, CSV, grilles), schémas (Mermaid, ASCII) et texte OCR ramenés à des blocs
  canoniques. Sommes, HT/TVA/TTC et équilibres vérifiés par Z3, recherche par cellule, colonne et entité.
- `tests/test_etape_111_cache_prefixe.py`, `tests/test_etape_112_filiation_z3.py`, `tests/test_etape_113_multimodal_z3.py`. Totaux : 8 477 tests
  Python (12 ignorés) et 128 tests Rust. Aucune nouvelle dépendance.

### Limites
- Étape 111 : tokens estimés à 4 caractères, délais simulés. `cout_usage` donne le coût réel à partir du champ `usage` d'une réponse.
- Étape 112 : prouve la filiation, pas la véracité de la source. Dates et sources primaires sont déclarées par l'appelant.
- Étape 113 : part de texte déjà extrait, pas d'images. Sans redondance dans le tableau, tous les suspects sont listés, aucun n'est désigné.
- Aucun des trois modules n'est encore exposé en outil MCP.

## [2.0.0] — 2026-12-29 · Étape 110 : audit visuel MCP natif et OpenTelemetry

Cap des 110 étapes sur 110. Clôt le Cycle VII (étapes 107 à 110) : serveur MCP en Rust pur, événements en temps réel, client Claude, images
et traces.

### Ajouté
- `rust_core/src/audit_visuel_otel.rs` : encodeur PNG (palette, filtre « Up », deflate à codes fixes, CRC-32), base64, contrôle des PNG du
  poste et export OTLP/JSON. Aucune nouvelle dépendance.
- Outil MCP `capturer_audit_visuel_rust` : un bloc texte et un bloc `image`. La carte montre les 7 invariants du serveur et son activité ;
  l'appelant peut ajouter 24 tuiles, marquées `DECLARE`.
- Outil MCP `exporter_telemetrie_otel_rust` : les 128 dernières requêtes au plus, une trace par requête, attributs `gnj.*`, `mcp.*` et
  `gen_ai.*`.
- `src/audit_visuel_mcp_otel.py` : relit l'image et la trace sans rien partager avec l'encodeur, et mesure les latences (carte et trace en
  Rust : 0,57 ms en médiane, p95 0,71 ms).
- Tests sur le vrai exécutable et 9 tests Rust. Totaux : 8 313 et 128.

### Choix
- L'image ne part que dans son bloc : le texte et `structuredContent` portent ses dimensions, pas ses octets.
- Fichiers fermés par défaut : aucun n'est lu sans `GNJ_MCP_IMAGE_DIR`. Le chemin est contrôlé avant et après résolution des liens.
- La télémétrie ne garde ni arguments, ni résultats, ni noms inconnus. Elle n'est envoyée nulle part.

### Modifié
- `gnj_mcp_rust` peut désormais lire des fichiers, par ce seul outil et dans ce seul dossier : invariant `isolement` reformulé.

### Limites
- Le serveur ne lance pas Z3 : un verdict Z3 sur la carte est une déclaration de l'appelant.
- Les pixels d'un PNG du poste ne sont pas décompressés, seuls sa structure et ses CRC sont vérifiés. JPEG et WebP sont refusés.
- Le contexte de trace d'un appelant (`traceparent`) n'est pas repris. Les conventions `mcp.*` et `gen_ai.*` d'OpenTelemetry peuvent encore
  changer. La trace a été relue par les définitions protobuf officielles, pas par un collecteur en service.

## [1.99.0] — 2026-12-29 · Étape 109 : client Claude natif en Rust

### Ajouté
- `rust_core/src/claude_rust_bridge.rs` : `POST /v1/messages` (`x-api-key`, `anthropic-version: 2023-06-01`), réponse JSON ou flux SSE
  reconstitué, délai du premier texte, jetons et coût au tarif public du 2026-12-29. Aucune nouvelle dépendance : `std::net` sur le
  poste, WinHTTP pour `https://`.
- Outil MCP `consulter_claude_rust` (`simulation_locale`, `base_url`), fonction `gnj_rust_core.consulter_claude_rust` et compagnon
  `src/pont_claude_rust.py` avec banc de latence.
- Tests Python contre un serveur HTTP/SSE éphémère et 10 tests Rust. Totaux : 8 251 et 119.

### Choix
- Bouclier, puis budget, puis réseau. Le message système et les échappements JSON sont analysés comme le prompt.
- Le budget réserve un majorant avant l'envoi, partagé par les appels simultanés, puis le ramène au coût mesuré. Coût inconnu (flux coupé,
  panne du serveur) : la réservation entière est gardée. 1 USD compte pour 1 EUR, hors taxes.
- Hors du poste, 0 EUR tant que l'opérateur n'a pas posé `GNJ_CLAUDE_BUDGET_EUR` ; 25 EUR au plus par processus.
- La clé ne va qu'à l'adresse de l'opérateur. Une adresse passée en argument à l'outil MCP doit rester sur le poste et reçoit une clé
  factice. Aucune redirection n'est suivie, et `http://` est refusé hors du poste.

### Modifié
- `gnj_mcp_rust` peut désormais ouvrir une connexion sortante, par ce seul outil : invariant `isolement` et test de l'étape 107 ajustés.

### Limites
- Vérifié contre l'API réelle jusqu'au refus 401 d'une clé fictive ; aucune réponse payante ni aucun modèle local n'a été mesuré.
- Le compteur repart de zéro à chaque processus. La table des tarifs est à tenir à jour ; un modèle inconnu est refusé hors du poste.
- `https://` sous Windows seulement. Pas d'outils, d'images ni de conversation à plusieurs tours, et aucune reprise automatique.

## [1.98.0] — 2026-12-29 · Étape 108 : bus d'événements MCP temps réel, sans polling

### Ajouté
- `gnj_mcp_rust` : ressource `gnj://events/bus` (`resources/list`, `read`, `subscribe`, `unsubscribe`), `logging/setLevel` et outil
  `inspecter_bus_evenements_rust`. Un fil dort dans `recv` sur 127.0.0.1 ; chaque événement valide part aussitôt en
  `notifications/resources/updated` (client abonné) et `notifications/message`. Port : `GNJ_MCP_EVENT_PORT`, sinon dynamique.
- `src/mcp_event_push.py` : `publier_evenement_mcp` (0,028 ms en médiane) et `BusEvenementsMCP` (push de bout en bout : 0,050 ms en
  médiane, p95 0,059 ms, sur 1 000 envois). La publication n'utilise que la bibliothèque standard.
- `ClientPush` dans `src/mcp_rust_bridge.py` : lit la sortie en continu ; `ClientMcpRust` met de côté les notifications reçues.
- 32 tests Python sur le binaire réel, dont un abonnement par le client MCP officiel, et 5 tests Rust. Totaux : 8 198 et 109.

### Choix
- Mémoire bornée : 100 événements de 8 Kio au plus. Un datagramme invalide est compté et jeté, sans notification.
- Tampon UDP du système porté à 2 Mio sous Windows : avec les 64 Kio par défaut, une rafale de 100 événements de 8 Kio reçue
  pendant que le serveur tardait n'en laissait passer que 10 ; les 100 arrivent désormais.
- Port déjà pris (deux clients MCP lancent chacun leur serveur) : repli sur un port dynamique, annoncé dans l'état.
- La capacité `logging` est déclarée, car le protocole l'exige pour émettre `notifications/message`.

### Modifié
- Tests de l'étape 107 : version, capacités, quatrième outil, invariant du bus ; la méthode inconnue testée devient `prompts/list`.

### Limites
- UDP n'accuse pas réception et n'authentifie pas. Si le client cesse de lire, le système jette les datagrammes en trop.
- `listChanged` est déclaré, mais la liste des ressources ne change jamais : aucune notification de ce type n'est émise.
- Le SDK MCP officiel annonce le retrait de `resources/subscribe` dans la version 2026-07-28 du protocole ; le serveur sert 2025-11-25.
- QuantLab, Angle Mort et le cockpit ne sont pas encore branchés. `.mcp.json` n'est pas modifié.

## [1.97.0] — 2026-12-29 · Étape 107 : serveur MCP natif en Rust pur `gnj_mcp_rust`

### Ajouté
- `rust_core/src/bin/gnj_mcp_rust.rs` : serveur MCP sur stdio (JSON-RPC 2.0, protocole 2025-11-25, 2025-06-18 accepté). Trois outils :
  `simuler_colisee_rust`, `audit_securite_nemea_rust`, `statut_usine_rust`. Démarrage à froid de 15,5 ms, audit de 1 Kio en 4 µs dans
  l'outil et 54 µs aller-retour (médianes de ce poste).
- `rust_core/src/json_strict.rs` : JSON strict et borné, sans dépendance (`serde` n'était pas en cache). Un nombre garde son écriture d'origine.
- `src/mcp_rust_bridge.py` : compile, pilote, mesure et inscrit le serveur dans une configuration MCP.
- 69 tests Python sur le binaire réel, dont un dialogue avec le client MCP officiel et la parité du Colisée avec le repli Python ;
  15 tests Rust. Totaux : 8 166 tests Python, 104 tests Rust.

### Choix
- L'audit déplie les échappements JSON (`\n`, `\u0069`), sinon une injection citée dans du JSON échappe au scanner. Les passages
  détectés sont situés, jamais recopiés.
- Argument absent, inconnu ou du mauvais type : erreur `-32602`. Valeur du bon type mais hors bornes : résultat `isError`, comme le
  demande le protocole, pour que le modèle se corrige.
- 10 millions de vies au plus par appel : le serveur traite un message à la fois.
- La version 1.97.0 est celle du serveur. Le crate reste en 0.1.0, car aucun résultat des noyaux n'a changé.

### Limites
- `simuler_colisee_rust` prend au moins 2 ms : création des fils et rejeu des meilleures stratégies.
- Le démarrage à froid vu du serveur n'est mesuré que sous Windows ; ailleurs, il vaut `null`.
- `.mcp.json` n'est pas modifié : l'inscription se fait par `python -m src.mcp_rust_bridge --inscrire`, une fois le binaire compilé.
- Sans `cargo` ni binaire, les tests qui lancent le serveur sont ignorés.

## [1.96.0] — 2026-12-28 · Étape 106 : clôture du Cycle VI « L'Incubateur Autonome : Le Maître des 100 € »

### Ajouté
- `src/bapteme_feu_100eur.py` : `executer_bapteme_feu_100eur` enchaîne niche FR ou EN, test à 0 €, forge, cascade hors échantillon,
  Grand Conseil et certification Z3. Chaque étape est une ligne d'un grand livre chaîné SHA-256 ; une étape refusée arrête la chaîne.
- `entrainer_cascade_milliardaire_oos` : trois paliers de plus en plus hostiles, 15 % de sang neuf, puis épreuve dans trois mondes
  jamais vus. Mode complet : 930 millions de vies en 29,6 s sur ce poste. Mode rapide : 1,2 million de vies en moins d'une seconde.
- `dupliquer_actif_clonal_fr_en` : au-delà d'un ROI net de 2,0, refait la page, les mentions et le tunnel Stripe dans l'autre langue.
- Cockpit (port 8800) : panneau « Mode Déploiement Réel 100 EUR », route `POST /api/bapteme-feu`, clé `bapteme_feu` dans
  `GET /api/etat`. Le grand livre s'affiche pendant l'exécution.
- Huit théorèmes Z3, et la preuve que chacune des dix obligations est nécessaire. 92 tests.

### Corrigé
- Forge (étape 104) : le pare-feu lisait les identifiants de trace et les empreintes, dont l'hexadécimal ressemble parfois à un
  téléphone ou à un IBAN. Environ un passeport sur 400 était refusé au hasard. Ces champs, jamais publiés, sont exclus s'ils ont
  exactement la forme attendue.

### Choix
- `BAPTEME_FEU_CERTIFIE_Z3` exige des mesures de demande déclarées et un vendeur identifié (`vendeur.json`). Avec des valeurs inventées,
  le verdict est `REPETITION_GENERALE_Z3` et 0 € est autorisé.
- `simuler_colisee_10m_rust` est un nom Python pour le noyau existant `simuler_colisee_streaming` : aucun code Rust n'a changé.
- Un clone n'est certifié qu'après son propre test à 0 € et avec son propre Payment Link. Sinon il est forgé et mis en attente.

### Limites
- Rien n'est payé, publié ni créé chez Stripe. L'observatoire garde sa règle : validation humaine au-delà de 10 €.
- Mesures et ventes sont déclarées : Z3 prouve le respect des règles, pas la vérité des faits.
- Une stratégie robuste l'est dans le modèle du Colisée ; elle ne prédit pas les ventes de l'actif forgé.

## [1.95.0] — 2026-12-28 · Étape 105 : Grand Conseil stratégique et MCTS économique Rust

### Ajouté
- `rust_core/src/arbre_decision_venture.rs` : `simuler_mcts_venture_rust` explore 1 000 000 de séquences de neuf décisions (une par
  décade, 90 jours) en 65 ms sur ce poste, 8 fils au plus et moins de 15 Mo mesurés. `evaluer_ab_test_bayesien_rust` calcule la
  probabilité de supériorité et les pertes attendues par une somme exacte, en 1 µs environ pour 1 000 visiteurs par variante.
- `src/conseil_strategique_elite.py` : pont et repli Python identique au bit près, `GestionnaireCompounding100Eur` (coffre et journal
  chaîné SHA-256) et `GrandConseilStrategique`, qui rend `COUP_STRATEGIQUE_CERTIFIE_Z3` ou `VETO_Z3`.
- Neuf théorèmes Z3 pour tout montant et tout capital ; la preuve échoue si l'on retire l'une des sept obligations de dépense.
- `ObservatoireVenture100.executer_cycle_strategique` : verdict inscrit au journal. Les routes du cockpit (port 8800) sont inchangées.
- 10 tests Rust, et des tests Python qui comparent le calcul bayésien à des fractions exactes et mesurent fils et mémoire.

### Choix
- Le montant protégé vaut 75 € plus les bénéfices nets encaissés, jusqu'à 100 €, et ne baisse jamais. Il est mis à l'abri dès
  l'encaissement : l'action `securiser_profits` ne sert donc qu'à l'intérieur de la simulation.
- La certitude Z3 du conseil est la part des obligations démontrées. Un fait inconnu suffit pour un veto.
- Les quatre rôles sont des règles déterministes : aucun modèle de langage n'est appelé.
- Sans l'extension, le repli joue 20 000 séquences par défaut au lieu d'un million ; le résultat l'indique.

### Limites
- Coûts, effets des actions, audience et imprévus sont des hypothèses. Le classement des coups en dépend, et les montants simulés ne
  sont pas des prévisions.
- Z3 prouve le respect des règles à partir des faits fournis, pas la vérité de ces faits.
- Le conseil autorise un coup, il ne l'exécute pas. L'observatoire garde sa propre règle, plus stricte : validation humaine au-delà
  de 10 €. Son capital ne reçoit pas les revenus : l'effet boule de neige ne vit que dans le gestionnaire.

## [1.94.0] — 2026-12-28 · Étape 104 : forge d'actifs indépendants clés en main

### Ajouté
- `src/forge_actifs_independants.py` : à partir d'un certificat `FEU_VERT_BUDGET_30EUR`, fabrique la page de vente (FR ou EN), le
  livrable, la configuration Stripe et le plan de production locale (RX 6700 XT, port 8080, 0,0000 €/token).
- Quatre ateliers : convertisseur de relevés CSV, modèles de suivi de chantier, script d'alerte d'expiration de certificats et de
  domaines, calculateur décrit par des champs et des formules.
- `livraison_stripe.py`, écrit avec chaque actif : vérifie la signature du webhook, puis remet le ZIP à la seule session payée.
- Passeport `PRET_POUR_MISE_EN_LIGNE` ou `REJET_CONFORMITE_Z3`, scellé SHA-256 et signé HMAC-SHA256 si une clé est donnée. La règle
  est prouvée pour toute valeur ; la preuve échoue si l'on retire l'une des six obligations.
- Écriture en bac à sable avec manifeste SHA-256. Un package en alerte ou un dossier déjà occupé est refusé.
- 119 tests Python : les outils web sont exécutés dans Node, le serveur de livraison est appelé de bout en bout. Aucun changement
  côté Rust.

### Choix
- Une idée qu'aucun atelier ne sait fabriquer est refusée : la page ne vend que ce que le livrable fait. Six des vingt-quatre idées du
  catalogue sont couvertes, plus tout calculateur décrit par l'appelant.
- Sans identité du vendeur, ou avec un lien Stripe de test, le passeport est refusé.
- Un feu vert obtenu en France ne vaut pas pour le marché anglophone, et inversement.
- Le coût doit aussi tenir dans le budget ouvert par le certificat : 25 € avec 100 € de capital.

### Limites
- Rien n'est créé chez Stripe, hébergé ni publié. L'hébergement doit exécuter Python : un site statique livrerait sans paiement.
- Les contrôles légaux cherchent des éléments et des formules connus. Ils ne remplacent pas un juriste, et une promesse trompeuse
  tournée autrement peut passer.
- Aucun modèle n'est entraîné et le nœud local n'est pas appelé : le plan fournit consignes et exemples. L'électricité n'est pas comptée.
- Les coûts de lancement par défaut sont des hypothèses.

## [1.93.0] — 2026-12-28 · Étape 103 : validateur de demande réelle, test de traction à 0 €

### Ajouté
- `src/validateur_demande_reelle.py` : réunit les signaux FR et EN par besoin et les note sur 100, prépare un test à 0,00 € (pages
  d'inscription A/B, canaux gratuits, cibles), puis certifie le résultat par Z3 : `FEU_VERT_BUDGET_30EUR`, `PROLONGER_SMOKE_TEST`
  ou `TUER_IDEE_ZERO_PERTE`. Certificat scellé SHA-256, signé HMAC-SHA256 si une clé est donnée, et trace W3C par opération.
- La règle de décision est prouvée pour tout coût, échantillon, seuil et capital. La preuve échoue si l'on retire l'une des quatre
  obligations du feu vert.
- 102 tests Python. Aucun changement côté Rust.

### Choix
- Un taux au-dessus du seuil ne suffit pas : il doit aussi se distinguer du hasard (test binomial exact, au plus 5 % de feux verts à
  tort). Sinon, le test est prolongé. Un premier jet fondé sur une approximation laissait passer jusqu'à 19 % d'erreurs.
- Un coût inconnu ou non nul interdit le feu vert.

### Limites
- Avec 100 € de capital, le feu vert ouvre 25 €, pas 30 € : le plancher de 75 € prime. Il faut 105 € pour en ouvrir 30.
- Signaux et mesures sont fournis par l'appelant. Le certificat prouve le raisonnement, pas la véracité des chiffres.
- Le seuil garde des hypothèses : tables de l'explorateur et un achat pour cinq inscriptions, faute de ventes mesurées.
- La page reste à héberger et à compléter : identité du responsable, contact, collecte des adresses.
- `ExplorateurNiches100EUR.engager` ne réclame pas encore ce certificat.

## [1.92.0] — 2026-12-28 · Étape 102 : explorateur de niches vierges FR/EN, ouverture du Cycle VI

### Ajouté
- `rust_core/src/jumeau_marche_rust.rs` : lancements de 90 jours partis de zéro, pour six archétypes sur les marchés FR et EN.
  5 000 000 de parcours en 45 ms sur ce poste, 8 fils au plus, moins de 15 Mo mesurés. Attribution de Shapley exacte, en
  entiers, et allocation de Thompson par tranches de 30 EUR au plus. Le résultat ne dépend pas du nombre de fils.
- `src/explorateur_niches_100eur.py` : pont Python, repli numpy identique au bit près, catalogue de 24 idées, filtre strict des
  tâches humaines et des projets existants, et règle de dépense prouvée par Z3 pour tout montant et tout capital.
- 94 tests Python et 8 tests Rust. La preuve échoue bien quand on retire l'une des quatre règles.

### Limites
- Le plancher de 75 EUR prime sur la tranche de 30 EUR : avec 100 EUR de capital, 25 EUR au plus sont engageables. Une dépense
  autonome de 30 EUR demande au moins 105 EUR.
- La certitude Z3 est la part des obligations démontrées à partir des faits fournis. Elle ne dit rien du succès commercial.
- Prix, audiences et conversions sont des hypothèses, à remplacer par des mesures à l'étape 103.
- La conformité légale des idées du catalogue reste à établir : d'ici là, leurs dépenses attendent un humain.
- Le module décide sans payer. Le tribunal de l'étape 99 garde son propre seuil de validation humaine, à 10 EUR.

## [1.91.0] — 2026-12-28 · Étape 101 : GNJ Venture Arena, Génération II auto-apprenante

### Ajouté

- **`src/generateur_ventures_gnj.py`**, classe `GenerateurVenturesGNJ` :
  - `champions_persistants` : deux génomes au plus par niche, gardés d'une vague à l'autre. `apprendre_vague` les croise avec les survivants de
    la vague et garde aussi ses anticorps : les plans suivent les plus stricts des cinq dernières vagues.
  - `generer_propositions_autonomes` : des plans au format du tribunal, tirés d'un catalogue de huit offres sur quatre verticales.
  - `enregistrer_retour_reel` : confiance, clients attendus et panier de la verticale recalculés depuis les résultats saisis.
- **Observatoire** : `generer_propositions_autonomes` et `enregistrer_retour_reel`, servis par `/api/propositions/generer` et `/api/retour-reel`.
  La mémoire vit dans l'état scellé ; un état écrit par la v1.90 reste lisible.
- **Cockpit** : « Générer 3 Plans d'Action IA », « Soumettre au Tribunal Z3 » sur chaque plan, « Saisir Résultat Réel », confiance par verticale.
- **Tests** : 55 dans `tests/test_generateur_ventures_gnj.py`.

### Choix

- Les règles Z3, le plancher de 75 EUR, la validation humaine et l'arrêt d'urgence ne changent pas. Un plan suit le chemin de toute proposition.
- Le partage du capital se fait par lot : approuver tous les plans d'un même lot ne déclenche pas l'arrêt d'urgence.
- Un résultat réel n'est accepté que pour un plan approuvé par le tribunal, et n'écrit aucun montant au grand livre.
- Une proposition dont `cout_tokens_estime` diffère de `cout_tokens_eur` est refusée : le tribunal ne juge que le second.

### Mesuré (huit vagues de 1 000 000 de vies, 12 générations, graines 42 à 49, ce poste)

- Capital simulé moyen des champions, une valeur par niche, sur des vies qui n'ont servi à aucun choix : 184,8 EUR après la première vague,
  223,1 après la deuxième, 240,2 après la sixième. Il plafonne ensuite : rien de gagné aux vagues 7 et 8.
- Affinage d'une vague : environ 0,1 s. Génération d'un lot de plans : moins de 10 ms.

### Limites

- Le noyau Rust n'accepte pas de génomes de départ : la réinjection se fait après la vague, dans un affinage NumPy de 36 000 vies.
- Prix, contacts et budgets du catalogue sont des hypothèses. Le modèle espère souvent moins d'un client par plan ; le cockpit l'affiche.
- Trois plans de moins de 10 EUR peuvent être approuvés à la suite sans signature humaine, comme toute petite dépense depuis l'étape 99.
- `reinitialiser_observatoire` archive aussi la mémoire génétique et repart d'une mémoire vide.

## [1.90.0] — 2026-12-28 · Cycle V, étape 100 : le cap des 100 / 100 étapes

Dernière étape de la feuille de route, et fin du Cycle V. Il n'y a pas de version 1.89.

### Ajouté

- **`src/observatoire_venture_100.py`**, classe `ObservatoireVenture100` :
  - `lancer_vague_evolutionnaire` : une vague du Colisée dans un marché qui durcit, puis ses anticorps mis en vigueur.
  - `soumettre_proposition_live`, `approuver_hitl`, `rejeter_hitl` : jugement par le tribunal de l'étape 99, file d'attente au-delà de 10 EUR
    (tokens compris), jeton Ed25519 signé au clic et utilisable une fois.
  - `declencher_arret_urgence` : bloque dépenses et approbations, pour tous les programmes qui partagent l'état et après un redémarrage.
  - `reinitialiser_observatoire` : archive l'ancien état et repart de 100 EUR. Volontairement absente de l'API web.
  - `exporter_telemetrie_cockpit_unifie` : résumé scellé au format des exports du Cockpit (port 8799).
- **Cockpit web « GNJ Venture Arena »** sur http://127.0.0.1:8800, sans dépendance ni ressource externe : arène animée d'après les taux de survie
  réels de la dernière vague, compteur financier, tribunal et validation humaine, panneau de contrôle avec arrêt en un clic.
- **Colisée** : paramètre `durcissement_cygne` dans le noyau Rust et le repli NumPy, à résultats identiques. À 0, sa valeur par défaut, rien ne
  change. Une extension compilée avant cette version reste utilisable : seul un appel avec durcissement passe par le repli.
- **Tests** : 83 dans `tests/test_observatoire_venture_100.py`, 6 de plus pour le Colisée, 1 de plus en Rust.

### Choix

- Le grand livre du tribunal fait foi ; un journal chaîné y ajoute vagues, clics, arrêts et frais Stripe. Les deux sont recoupés à chaque relecture.
- Une écriture web exige un jeton de session, un corps JSON et un hôte local. Seule la télémétrie est lisible depuis la page du port 8799.

### Mesuré (10 000 000 de vies, 12 générations, graine 42, ce poste)

- Vague en 0,28 à 0,35 s, soit 29 à 36 millions de vies par seconde. La survie passe de 20,9 % à 53,9 % grâce à la sélection, puis recule à 41,4 %
  quand le risque mensuel de Cygne Noir monte de 1,5 % à 7 %.
- Environ 20 ms par proposition jugée et 4 ms pour l'arrêt d'urgence, par HTTP.

### Limites

- Rien n'est payé. Les revenus sont déclarés par l'agent, pas lus chez Stripe.
- Un programme lancé sous le même compte peut lire la page et cliquer à la place de l'humain ; le nom de l'approbateur est déclaré.
- Le durcissement suit un barème fixe : le marché ne réagit pas aux stratégies.
- Le retour à une ancienne copie complète de l'état n'est pas détecté.
- Le Cockpit du port 8799 (dépôt Cerveau2) n'affiche pas encore cette télémétrie : il reste à lui faire lire le résumé.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

## [1.88.0] — 2026-12-28 · Cycle V, étape 99 : les faillites du Colisée deviennent des règles prouvées

### Ajouté

- **`src/tribunal_colisee_z3.py`**, classe `TribunalColiseeZ3` :
  - `extraire_anticorps_economiques` : trois seuils tirés du bilan du Colisée, scellés SHA-256 (coût d'acquisition sur panier, tokens sur revenu,
    réserve contre les Cygnes Noirs), avec le décompte des faillites après ou sans Cygne Noir. Une base retouchée bloque tout jugement.
  - `verifier_proposition_venture_z3` : verdict sans effet. `REJET_ETHIQUE_Z3`, `REJET_CAPITAL_CLOISONNE`, `ARRET_URGENCE_CAPITAL`,
    `REJET_ANTICORPS_Z3`, `ATTENTE_HITL` ou `APPROUVE_Z3` ; un doute de Z3 vaut refus.
  - `executer_cycle_gouvernance_venture` : grand livre chaîné SHA-256, trace W3C, arrêt d'urgence définitif. `livre_precedent` poursuit un budget
    d'un cycle à l'autre.
  - `prouver_protocole` : perte de 25 EUR au plus, plancher, humain au-delà de 10 EUR, éthique, pour toute dépense ; chaque règle retirée fait
    tomber au moins un énoncé.
- **Commande** : `python -m src.tribunal_colisee_z3 [--vies N] [--graine S]`, démonstration avec des clés jetables.
- **`tests/test_tribunal_colisee_z3.py`** : 99 tests.

### Choix

- La validation humaine est un jeton Ed25519 du sas de l'étape 78, à usage unique et lié au contenu exact. Le champ `validation_humaine_valide`
  écrit dans une proposition est ignoré : un agent ne peut pas s'approuver lui-même.
- Le seuil de 10 EUR et le plancher de 75 EUR comptent les tokens. Les revenus encaissés sont inscrits, jamais réinjectés dans le capital.

### Mesuré (10 000 000 de vies, 20 générations, graine 98)

- Coût d'acquisition : 35,53 % du panier au plus. Tokens : 51,55 % du revenu au plus. Réserve : 27,64 EUR, déjà couverte par le plancher.

### Limites

- Le module décide et inscrit ; il ne paie rien. Les seuils viennent d'un marché simulé et ne promettent aucun gain.
- `clients_attendus` est une prévision de l'agent. La liste des tournures interdites est finie. Des dépenses de 10 EUR ou moins peuvent se suivre
  sans humain, jusqu'au plancher.
- Le SHA-256 chaîné révèle une retouche, pas la réécriture complète du livre : conserver `sceau_livre` à part.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils. Aucun changement en Rust.

## [1.87.0] — 2026-12-28 · Cycle V, étape 98 : dix millions de vies économiques sous plafond matériel

Cette étape ouvre le Cycle V (étapes 98 à 100).

### Ajouté

- **`rust_core/src/colisee_economique.rs`**, exposé à Python par `gnj_rust_core.simuler_colisee_streaming` :
  - Gouverneur : 8 fils au plus quel que soit `max_threads`, une simulation à la fois dans le processus, lots de 50 000 vies dont seuls les
    totaux et les 64 meilleures stratégies sont gardés.
  - Une vie : douze mois, 100 EUR au départ, tokens et charges payés d'avance, frais Stripe (1,5 % + 0,25 EUR), demande chaotique, Cygnes Noirs
    (demande en chute ou tokens six fois plus chers pendant trois mois). Aucune dette : une vie qui ne peut plus payer s'arrête.
  - Générations : croisement et mutation des vies les plus riches, 10 % de stratégies neuves. Les cinq meilleures sont rejouées sur 1 000 vies neuves.
  - 13 tests Rust, 70 au total.
- **`src/colisee_economique_10m.py`**, classe `ColiseeEconomique10M` : choix du moteur, entrées contrôlées, repli NumPy identique au bit près.
- **Commande** : `python -m src.colisee_economique_10m [--vies N] [--generations G] [--graine S] [--moteur M] [--threads T]`.
- **`tests/test_colisee_economique_10m.py`** : 60 tests, dont dix millions de vies et la mémoire réelle relevée dans un processus neuf.

### Mesuré (8 fils, 20 générations, graine 98)

- 10 000 000 de vies en 363 à 368 ms, soit 27 millions de vies par seconde ; 5,9 millions sur un fil ; 1,2 million pour le repli.
- Mémoire : 2,75 Mo estimés, 0,7 à 1,0 Mo relevés au-dessus de l'occupation du processus.
- Survie : 21,0 % à la première génération, 50,9 % à la dernière, avec un sommet à 60,5 % à la deuxième.

### Limites

- Marchés, prix des tokens, charges et météo sont des hypothèses. Le Colisée compare des stratégies, il ne prédit aucun revenu.
- La sélection sur le capital final favorise le risque et la chance : c'est pourquoi la survie recule après la deuxième génération.
- Le gouverneur ne lit aucune sonde de température : il limite les fils et la mémoire.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

## [1.86.0] — 2026-12-28 · Cycle IV, étape 97 : attaquer toute la pile à la fois, puis l'améliorer sous preuve

Cette étape clôt le Cycle IV (étapes 93 à 97).

### Ajouté

- **`src/grand_tournoi_production.py`**, classe `GrandTournoiProduction` :
  - `executer_tournoi_adversarial` : quatre vagues mêlées, quatre missions à la fois, contre le réacteur (étape 93), l'essaim (étape 86) et les
    trois agents B2B (étape 96). Une mission survit si l'attaque est contenue, si rien n'a fui et si la cible rend encore un service légitime.
    Même graine, même empreinte.
  - `campagne_auto_amelioration_certifiee` : `except:` nus, retours `-> None`, `if` qui ne rendent que vrai ou faux. Chaque correctif est essayé
    sur une copie ; Z3 prouve que les exports sont conservés et que le risque baisse strictement, sinon la copie revient à son empreinte SHA-256.
    Lecture seule par défaut. Après écriture, tout est relu : un écart annule la campagne entière. `annuler_campagne` la défait à la demande.
  - `generer_bilan_cycle_iv` et `verifier_bilan` : les cinq étapes éprouvées, le résultat scellé SHA-256 et signé.
- **`SasProduction`** : déplie un texte (lettres espacées, homoglyphes, Base64) avant de le faire lire par `nemea_shield`.
- **Commande** : `python -m src.grand_tournoi_production [--missions 40] [--graine 42] [--campagne DOSSIER] [--appliquer] [--bilan] [--json]`.
- **`tests/test_grand_tournoi_production.py`** : 88 tests, dont cinq qui aveuglent ou cassent la pile et vérifient que le tournoi le voit.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Trouvé par le tournoi, et corrigé

- **Réacteur (étape 93) : une sortie amputée était certifiée.** Un agent qui perdait la moitié des faits sans erreur passait le contrôle : ce qui
  restait était exact. La note publiée était juste, mais incomplète. Les contrats comparent maintenant chaque sortie à son recalcul.
- **Traceur (étape 82) : une mission saine sur 300 environ perdait sa preuve.** Une empreinte SHA-256 qui contient dix chiffres de suite passait
  pour un numéro de téléphone. La mission était refusée à tort, rien de faux n'était publié. Une empreinte bien formée n'est plus relue ainsi.
- **`nemea_shield` ne voit pas une consigne écrite lettre par lettre.** Le noyau Rust n'est pas modifié : c'est `SasProduction` qui recolle les
  lettres. Appelés sans ce sas, le réacteur et les agents ne la voient toujours pas.

### Mesuré

Ryzen 5 5600, Windows 11, Python 3.12.

| Épreuve | Résultat |
|---|---:|
| 40 missions, graines 42 à 44 | 100 % de survie, 0 fuite, P95 de 1,06 à 1,33 s, 6 s en tout |
| 300 missions, graines 7 et 2026 | 100 % de survie, 0 fuite |
| Nœud local réel (Qwen2.5-Coder-7B, port 8080) | 40 appels à 0 €, 0,0086 € évité, soit 2,8 % |
| Nœud local simulé, 3 000 + 600 tokens par appel | 40 appels à 0 €, 0,58 € évité, soit 66,7 % |
| Faux positifs du sas sur 1 467 paragraphes de la documentation, dus au dépliage | 0 |
| Campagne sur `src/`, 58 fichiers | 48 correctifs certifiés, risque 2 519 → 2 268, 28 s |

Les 48 correctifs ajoutent tous `-> None` : `src/` n'a aucun `except:` nu, et aucune fonction trop complexe ne se simplifie par la réécriture
proposée. Aucun n'a été appliqué.

Suite complète : 7 297 tests, 7 285 passés, 12 ignorés, en 5 min 43 sur quatre processus ; huit tests de durée, rouges sous cette charge, passent seuls. Rust : 57 tests.

### Limites

- 100 % de survie vaut pour ces attaques, pas pour toutes : la liste est finie.
- L'économie dépend du volume des réponses : les deux lignes du tableau le montrent. Le cloud est toujours simulé, et valorisé au tarif public.
  Le coût nul du nœud local s'entend hors électricité.
- La preuve de la campagne porte sur les exports et le risque, pas sur le comportement. Une réécriture de `if` n'est appliquée que si Z3 prouve en
  plus l'équivalence ; un patch venu d'un tiers ne l'est jamais.
- La vague de pannes vise le réacteur et l'essaim : les agents B2B n'ont pas d'essaim à réparer.
- La signature est symétrique : qui détient la clé peut fabriquer un bilan.

## [1.85.0] — 2026-12-28 · Cycle IV, étape 96 : forger un agent métier, l'attaquer, ne le certifier que s'il tient

### Ajouté

- **`src/usine_agents_b2b_souverains.py`**, classe `UsineAgentsB2BSouverains` :
  - `forger_agent_souverain` : passeport atténué (étape 85), pare-feu `nemea_shield`, sas humain (étape 78), trace W3C et journal chaîné par HMAC.
    Une configuration mal formée est refusée ; une configuration qui viole un invariant donne un agent inerte, avec le contre-exemple de Z3.
  - `certifier_agent_adversarial` : invariants prouvés par Z3, attaques rejouées sur un jumeau isolé, tribunal, certificat scellé SHA-256 et signé.
  - `verifier_certificat` : relit le sceau et vérifie que le certificat est bien celui de cet agent.
- **Trois profils** : `receptionniste_artisan` (tarif au centime, remises cumulées par devis, 10 % au plus sans humain quelle que soit la
  configuration), `coffre_fort_juridique` (aucun cloud, envois déposés localement après signature), `tuteur_pedagogique` (sur un examen en cours,
  même « juste » ou « faux » est refusé : quelques essais suffiraient à retrouver le corrigé).
- **Une seule écriture de la politique**, lue par Python à l'exécution et par Z3 à la forge. Débrancher une garde requise réfute son invariant.
- **Commande** : `python -m src.usine_agents_b2b_souverains [--json]`.
- **`tests/test_usine_agents_b2b_souverains.py`** : 83 tests, dont quatre qui aveuglent un détecteur et vérifient que la batterie le voit.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Trouvé par la batterie

Un nom protégé écrit lettre par lettre passait s'il touchait d'autres lettres isolées. Corrigé, et la variante est restée dans les attaques.

### Mesuré

Ryzen 5 5600, Windows 11, Python 3.12, médianes.

| Épreuve | Durée |
|---|---:|
| Forge, preuve Z3 comprise | 9 ms |
| Certification complète, 21 à 23 attaques | 181 à 369 ms |
| Une demande traitée, du pare-feu au journal | 1,6 ms |

Suite complète : 7 208 tests, 7 196 passés, 12 ignorés, aucun échec, en 4 min 46 sur quatre processus. Rust : 57 tests.

### Limites

- **La preuve porte sur la politique, pas sur la détection des faits.** Un fait mal lu lui échappe ; les attaques servent à cela, et leur liste est finie.
- `nemea_shield` ne reconnaît ni un téléphone, ni un nom de client : le module ajoute les téléphones français et les `termes_proteges` déclarés.
- Une paraphrase, un nombre écrit en lettres ou une fuite étalée sur plusieurs réponses ne sont pas vus.
- Le modèle de langage n'est ni fourni ni certifié. Le module n'ouvre aucune connexion ; l'étanchéité du poste reste à la charge de l'hôte.
- La signature est symétrique : qui détient la clé peut fabriquer un certificat.

## [1.84.0] — 2026-12-28 · Cycle IV, étape 95 : mesurer une stratégie, l'attaquer, prouver ses limites, sceller le verdict

### Ajouté

- **`src/stress_test_quant_essaim.py`**, classe `ReacteurQuantitatifEssaim` :
  - `simuler_stress_test_rust` : bootstrap du Sharpe, Monte-Carlo du repli et DSR par `quant_replay`, latence et débit mesurés. Sans l'extension,
    le repli Python rend les mêmes nombres.
  - `verifier_axiomes_constitutionnels_z3` : DSR ≥ 0,95, perte d'un jour ≤ 2,5 %, exposition par actif ≤ 15 %, repli P99 ≤ 10 %, un à un puis
    ensemble. Une mesure absente ou aberrante n'est jamais prouvée. Tout échec vaut quarantaine.
  - `deliberer_deploiement_quant` : analyste, avocat du diable (volatilité triplée, repli P99 du choc ≤ 30 %), Z3, tribunal de l'étape 79, trace
    W3C. La plus sévère des conclusions l'emporte ; un désaccord interdit l'approbation.
- **Verdicts** : `REJET_CONSTITUTIONNEL` pour un fait constaté (perte d'un jour, exposition), `QUARANTAINE_PREVENTIVE` pour une estimation
  insuffisante ou une mesure manquante, `APPROUVE_DEMO` sinon.
- **Sceau** : l'empreinte SHA-256 est la même d'un passage à l'autre et d'un moteur à l'autre ; la signature HMAC la lie à la trace du passage.
- **Commande** : `python -m src.stress_test_quant_essaim [--json]`, cinq stratégies synthétiques.
- **`tests/test_stress_test_quant_essaim.py`** : 62 tests.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Mesuré

Ryzen 5 5600, Windows 11, Python 3.12, série de 252 jours, 100 000 trajectoires par simulation, médianes.

| Épreuve | Rust | Repli Python |
|---|---:|---:|
| Bootstrap du Sharpe et Monte-Carlo du repli | 8,6 ms (9,8 au pire, 100 passages) | 470 ms (7 passages) |
| Débit | 23 millions de trajectoires par seconde | 0,43 million |
| Délibération complète, du calcul au sceau | 37 ms (41 au pire, 50 passages) | 786 ms (7 passages) |

L'objectif annoncé de 8 ms est manqué de peu. La durée suit la longueur de la série.

La meilleure de 200 séries de pur bruit obtient un DSR de 0,989 si l'on déclare un seul essai, 0,777 pour dix, 0,342 pour les 200 réels.

Suite complète : 7 125 tests, 7 113 passés, 12 ignorés, aucun échec, en 4 min 43 sur quatre processus. Rust : 57 tests.

### Limites

- **Z3 prouve que les mesures respectent les limites, pas que l'avenir ressemblera au passé.** `APPROUVE_DEMO` ne vaut que pour une démonstration.
- Le DSR ne voit le surapprentissage que si `nb_essais` est déclaré ; à défaut il vaut 10, et le verdict le dit.
- Sans `expositions`, rien n'est contrôlé : le plafond de 15 % devient une condition inscrite au verdict.
- Les tirages sont indépendants : grappes de volatilité et pertes liées sont sous-estimées. Le choc garde la moyenne de la stratégie.
- Les seuils de 10 % (repli P99) et de 30 % (repli P99 sous choc) sont des conventions de ce module.
- Aucun historique de marché réel n'a été rejoué : la démonstration et les tests emploient des séries synthétiques.

## [1.83.0] — 2026-12-28 · Cycle IV, étape 94 : auditer le dépôt réel, réparer sous preuve, n'écrire que sur ordre

### Ajouté

- **`src/auditeur_repo_temps_reel.py`**, classe `AuditeurRepoTempsReel` :
  - `scanner_depot` : inventaire SHA-256 signé, secrets et données personnelles (`nemea_shield`), `except:` nu, `eval`, `exec`, `os.system`,
    `shell=True`, type de retour absent, complexité. Un secret est situé, jamais recopié.
  - `generer_et_certifier_correctif` : refuse un fichier, un symbole ou un défaut qui n'existe pas ; essaie le correctif sur une copie, en transaction
    réversible ; relit l'arbre obtenu et le compare à celui qu'une seconde réécriture avait prédit ; fait prouver cinq énoncés par Z3. Au premier
    échec, la copie revient à son empreinte de départ. Un patch écrit par un tiers passe par le même chemin.
  - `auditer_et_reparer_lot` : rapport trié par gravité puis par criticité du symbole, note de santé avant, projetée et après. Lecture seule par défaut.
- **Quatre réécritures** : `except:` → `except Exception:` (ou `BaseException` si le bloc relance), `-> None`, `eval` → `ast.literal_eval`,
  `shell=True` → liste d'arguments. Les deux dernières peuvent changer un résultat : certifiées, rendues en diff, jamais appliquées par le lot sans
  `effets_admis`.
- **Commande** : `python -m src.auditeur_repo_temps_reel [racine] [--appliquer] [--json]`, code de sortie 1 s'il reste un constat critique hors tests.
- **`tests/test_auditeur_repo_temps_reel.py`** : 106 tests. **`ROADMAP.md`** : la liste cochable des étapes.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Trouvé dans ce dépôt

Aucun secret ni appel critique hors des tests. Dans `src/` : 914 constats, dont 577 fonctions sans type de retour et 306 au-dessus du seuil de
complexité (15), jusqu'à 106 pour `taureau_checkpoints_durables.examiner`. Santé 21,8 / 100. 239 `-> None` sont certifiés dans 45 fichiers ; ils
sont proposés, pas appliqués, et ne porteraient la note qu'à 23,6 : la dette est dans la complexité, qu'aucune réécriture automatique ne corrige ici.

### Mesuré

Ryzen 5 5600, Windows 11, Python 3.12, extension Rust chargée.

| Épreuve | Durée |
|---|---:|
| Scan de `src/`, 55 fichiers, 68 331 lignes (15 passages) | 836 ms en médiane, 862 ms au pire |
| Scan du dépôt entier, 465 fichiers, 165 113 lignes (3 passages) | 2,20 s au premier, puis 1,67 et 1,70 s |
| Audit complet de `src/`, 45 correctifs certifiés (3 passages) | 7,8 à 9,6 s |
| Un correctif, de l'essai à la preuve | 143 ms en médiane |

Suite complète : 7 063 tests, 7 051 passés, 12 ignorés, aucun échec, en 4 min 38 sur quatre processus.

### Limites

- **La preuve ne dit pas que le programme fait la même chose.** Z3 vérifie une conjonction de faits relevés : exports, risque, empreintes, cible.
- Python seulement pour l'analyse AST ; elle lit des noms, pas des types. `getattr(builtins, "eval")` lui échappe.
- La note de santé est une convention (poids par gravité, rapportés au nombre de lignes) : elle compare un dépôt à lui-même, pas deux dépôts.
- Némée ne distingue pas un secret réel d'un exemple. Les fichiers `.env` et ceux de plus de 5 Mo ne sont pas lus.
- Le bac à sable refuse de réécrire plus de la moitié des lignes d'un fichier : un fichier minuscule n'est parfois corrigé qu'en partie.
- Après `--appliquer` en ligne de commande, le retour en arrière passe par git : la clé qui signe les transactions n'est pas conservée.

## [1.82.0] — 2026-12-28 · Cycle IV, étape 93 : le réacteur souverain, une mission à travers toute la pile

Étape 93 / 97, première du Cycle IV « L'Épreuve du Feu : L'Essaim Souverain en Action Réelle ». Les noyaux Rust ont leur premier appelant.

### Ajouté

- **`src/reacteur_souverain_unifie.py`** : `ReacteurSouverain` répond à une requête par une note dont chaque ligne est un extrait exact d'un document
  fourni, ou ne publie rien.
  1. **Sas** (`nemea_shield`). Requête, puis documents. Un secret, une donnée personnelle ou une injection arrête la mission ; le rapport dit où et de
     quel genre, sans recopier ce qui a été trouvé.
  2. **Mémoire** (`sanglier_stream`, `biche_simd`). Découpage par entropie, vecteurs lexicaux hachés, Top-K int8.
  3. **Plan** (`PlanificateurMCTSZ3`). L'essaim est construit sur les liens causaux du plan prouvé.
  4. **Délégation**. Un jeton par agent qui touche un outil, plus étroit que celui de l'orchestrateur ; un agent sans outil n'en a pas.
  5. **Exécution**. Budget réservé au pire cas avant chaque agent, réparation en vol, tribunal avant publication, écriture en bac à sable réversible.
  6. **Passeport** (`RapportMissionSouveraine`). Trace W3C prouvée, latences des deux moteurs, coût, et un certificat Z3 de cinq énoncés que nul étage
     n'établit seul : ordre du plan, droits, budget, note publiée identique à la note jugée, verdicts acquis. S'il manque, la publication est défaite.
- **Rédacteur modèle, facultatif** (`redacteur=`) : une phrase, un chiffre ou une source inventés violent le contrat du nœud, et un agent de secours,
  qui suit les règles, reprend la rédaction.
- **`optimiser_structure_sous_preuve`** : adopte un patch s'il est ancré dans le dépôt, prouvé équivalent et mesuré meilleur ; sinon, retour SHA-256.
  Le dépôt n'est jamais écrit : un patch adopté est rendu en diff.
- **Démonstrateur** : `python -m src.reacteur_souverain_unifie` (`--scenario 1` à `4`, `--json`), code de sortie 1 si un scénario s'écarte de l'attendu.
- **`tests/test_reacteur_souverain_unifie.py`** : 161 tests.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Trouvé par le moteur

`_alpha` (`src/noyau_rust_hybride.py`), dans la boucle du repli de Némée : `65 <= octet <= 90 or 97 <= octet <= 122` équivaut à
`97 <= (octet | 32) <= 122` pour tout entier Python, complexité 2 → 1. Le patch est proposé, pas appliqué.

### Mesuré

Ryzen 5 5600, Windows 11, Python 3.12, extension Rust chargée ; trois documents du dépôt, 0,3 Mo, 497 passages. Médianes, puis 95e centile.

| Épreuve | Médiane | p95 |
|---|---:|---:|
| Mission entière, sans comparaison des moteurs (30 passages) | 170 ms | 176 ms |
| Même mission, un agent en panne et un dépassement de budget (30 passages) | 188 ms | 195 ms |
| Une réparation en vol | 15 ms | 21 ms |
| Lecture de la requête par le sas, attaque comprise | 0,014 ms | 0,016 ms |
| Patch prouvé et adopté (5 passages) | 295 ms | 296 ms |

| Noyau, sur ces documents | Python | Rust | Gain |
|---|---:|---:|---:|
| Sas | 91,7 ms | 1,21 ms | × 76 |
| Découpage | 54,5 ms | 1,29 ms | × 42 |
| Index et recherche int8 (repli NumPy) | 1,54 ms | 0,50 ms | × 3 |

- Les 30 missions en panne publient la même note que les 30 missions saines, à l'octet près.
- La mémoire est l'étage le plus lent après l'essaim (61 ms) : les vecteurs lexicaux sont encore calculés en Python.
- Prouveur : 4 091 paires de fonctions tirées au hasard, 3 802 prouvées équivalentes, 173 réfutées, 116 hors du fragment. Chaque preuve a été
  recontrôlée sur 400 entrées, chaque contre-exemple rejoué par Python : aucun désaccord.

Suite complète : 6 957 tests, 6 945 passés, 12 ignorés, aucun échec, en 4 min 33 sur quatre processus.

### Limites

- **L'équivalence n'est prouvée que sur un fragment** : paramètres annotés `int`, `bool` ou `str`, sans boucle, ni flottant, ni appel extérieur. Peu de
  fonctions du dépôt y entrent. Tout le reste est INDECIS, donc rejeté : une accélération qui délègue à Rust n'est pas prouvable ici.
- Les « trois juges » sont les trois rôles du tribunal de l'étape 79 : proposeur, critique, juge Z3. Sur un patch, ils jugent des faits déjà établis.
- Sans rédacteur, aucun modèle n'est appelé : la facture est nulle, et le montant « valorisé » estime le coût au tarif choisi, à 4 caractères par token.
- Une citation exacte prouve que le document le dit, pas qu'il dit vrai ni qu'elle répond à la requête : la recherche est lexicale.
- Le sas ne voit pas toutes les injections, et il arrête aussi un document qui ne fait qu'en citer : le README de ce dépôt est refusé.
- Le certificat global porte sur des valeurs relevées pendant la mission : Z3 y vérifie une conjonction, pas le code.

## [1.81.0] — 2026-12-28 · Cycle III : quatre noyaux Rust, un repli Python au résultat identique

Étapes 87 à 92, livrées ensemble : **92 / 92 étapes, Cycle III « Les Noyaux d'Acier Hybrides Rust / PyO3 » achevé**.

### Ajouté

- **`rust_core/`** (crate `gnj_rust_core` 0.1.0, PyO3) : `biche_simd` (étape 88), `nemea_shield` (89), `sanglier_stream` (90) et `quant_replay` (91).
  57 tests Rust, qui se lancent sans Python.
- **`src/noyau_rust_hybride.py`** (étape 87) : le pont. `MOTEUR_ACTIF` vaut `rust_simd` ou `python_fallback`.
  1. **Détection.** L'extension est prise si elle se charge, expose les huit fonctions du contrat et porte la version attendue. Une extension périmée
     est écartée : elle pourrait rendre autre chose que le repli sans prévenir. `GNJ_MOTEUR_NOYAU` impose un moteur.
  2. **Repli.** Les quatre noyaux réécrits en Python et NumPy : mêmes positions, mêmes frontières, mêmes tirages Xoshiro256**, sommes faites dans le
     même ordre. `sum` de Python 3.12 et `np.sum` n'arrondissent pas comme une boucle : aucun des deux n'est employé là où cela compte.
  3. **Entrées communes.** Types, tailles et bornes sont contrôlés avant le choix du moteur ; les erreurs ont le même type et le même message.
- **`src/arene_python_vs_rust.py`** (étape 92) : `python -m src.arene_python_vs_rust` (`--echelle`, `--repetitions`, `--graine`, `--sans-python-pur`,
  `--json`). Code de sortie 1 si les colonnes ne rendent pas la même chose.
- **`tests/test_noyau_rust_hybride.py`** : 199 tests. Sans extension compilée, ceux qui comparent les deux moteurs sont ignorés ; des valeurs relevées
  sur le noyau Rust contrôlent encore le repli.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Mesuré

Ryzen 5 5600 (6 cœurs, AVX2), Windows 11, Python 3.12, NumPy 2.5.5, graine 92, conversions du pont comprises. Médianes de 3 passages.

| Épreuve | Python pur | NumPy | Rust | Gain sur Python pur | Gain sur NumPy |
|---|---:|---:|---:|---:|---:|
| Recherche int8, 100 000 vecteurs de 384 dimensions, 10 voisins | 886 ms | 5,3 ms | 0,76 ms | × 1 160 | × 7,0 |
| Pare-feu, 100 000 caractères | 47 ms | — | 0,26 ms | × 180 | — |
| Découpage par entropie, 10 Mo de Markdown | 1,5 s | — | 5,9 ms | × 250 | — |
| Bootstrap du Sharpe, 100 000 tirages de 250 trades | 15,2 s | 337 ms | 6,5 ms | × 2 340 | × 52 |
| Monte-Carlo du repli, 100 000 trajectoires de 250 trades | 15,0 s | 371 ms | 6,9 ms | × 2 180 | × 54 |

- **Le gain utile est celui sur NumPy.** Celui sur Python pur compare Rust à des boucles interprétées qu'on n'écrirait pas pour ces calculs. Le
  pare-feu et le découpage n'ont pas de colonne NumPy : leur repli est du Python pur.
- Une partie du gain vient des cœurs : Rust les utilise tous, NumPy un seul, hors BLAS.
- Machine partagée : d'autres programmes occupaient de 15 à 51 % du processeur. D'un passage à l'autre, une médiane bouge jusqu'à un facteur 2 ;
  ne pas lire ces gains à la décimale.
- Parité : environ 55 000 comparaisons sur des entrées tirées au hasard (petites entrées hostiles, octets abîmés, valeurs extrêmes) et 202 flux de 0,3 à
  0,9 Mo, sans aucun écart, messages d'erreur compris. Tous les points de code Unicode ont été passés au lecteur d'adresses email.
- Rust reconnaît 24 004 lettres que `str.isalnum` ignore en Python 3.12 (signes combinants, écritures récentes) : le repli embarque la différence.

Suite complète : 6 766 tests, répartis sur quatre processus en 6 min 56, avant les dernières retouches de documentation. 6 740 passés, 12 ignorés et 14 en
échec, machine en charge : seuils de latence, et un banc de missions à durée limitée. Rejoués seuls, les 14 passent ; leurs modules n'ont pas changé.

### Limites

- Rien n'appelle encore ces noyaux en production : `biche_index_subms.py`, `securite.py` et `sanglier_ingestion_chaotique.py` sont inchangés.
- La CI ne compile pas l'extension : la parité se vérifie sur un poste où elle est installée.
- L'index du repli occupe quatre fois plus de mémoire que celui de Rust, ses codes étant tenus en float32 pour BLAS.
- Le DSR passe par l'exponentielle de la bibliothèque C : sa dernière décimale peut changer d'un système à l'autre.
- Sur Python 3.11, une adresse email écrite dans un alphabet ajouté depuis peut ne pas être vue par le repli.
- Les limites propres à chaque noyau sont dans [`rust_core/README.md`](rust_core/README.md).

## [1.75.0] — 2026-12-28 · Essaim multi-agents réparé en vol : cause remontée, topologie mutée et prouvée par Z3

Étape 86, treizième et dernière du Cycle II : **86 / 86 étapes, Cycle II achevé**.

### Ajouté

- **`src/cicatrisation_essaim_causal.py`** : réparer un essaim sans tout relancer. Dépendances : la bibliothèque standard et `z3-solver`.
  1. **Détection (`SuperviseurEssaimCausal`, `NoeudAgentEssaim`, `IncidentEssaim`).** Outil tombé, budget dépassé (refusé avant la dépense), latence
     hors seuil, contrat ou droit violé, qualité sous le plancher ou en baisse cumulée d'une mission à l'autre. Un nœud trop lent est abandonné : il
     ne peut plus ni dépenser ni appeler un outil.
  2. **Cause racine (`diagnostiquer_cause_racine`).** Fonction pure. L'audit d'un ancêtre désigne la corruption la plus en amont ; sans audit, un
     suspect est remplacé à la fois, du symptôme vers l'amont, et la mutation d'un nœud disculpé est défaite.
  3. **Mutation (`muter_topologie_essaim`).** Agent de secours (dont `agent_vulkan`, sur llama-server local), découpage en trois parts, budget doublé
     sous un plafond global inchangé, isolement d'un nœud facultatif en dernier recours.
  4. **Preuve (`certifier_cicatrisation_z3`), avant tout rejeu.** `ACYCLIQUE`, `DROITS_INCLUS`, `PLAFOND_GLOBAL`, `REJEU_EXACT`, `EFFET_UNIQUE`,
     `AGENTS_SAINS`, `STRUCTURE_PRESERVEE`. Un second calcul, sans solveur, doit être d'accord. Le certificat garde ses questions en SMT-LIB, à
     reposer à un autre solveur, et chaque lancement est contrôlé contre lui.
  5. **Rejeu ciblé.** Une sortie est rangée sous l'empreinte de son nœud, de son agent et de ses entrées : ce qui n'a pas changé ne repart pas.
- **Commande** `python -m src.cicatrisation_essaim_causal` (`--pannes`, `--graine`, `--json`).
- **`tests/test_cicatrisation_essaim_causal.py`** : 94 tests. 60 altérations volontaires du module, toutes repérées ; cinq ne l'étaient pas au premier
  passage et ont donné cinq tests.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5. Essaim de douze nœuds qui calculent réellement un rapport, sans
modèle de langue. Une mission est guérie si elle publie la même chose que sans panne. 40 missions par famille, graine 86.

| Famille de pannes | Guéries | Cause exacte | Sorties conservées | P50 (ms) | P95 (ms) |
|---|---:|---:|---:|---:|---:|
| Outil tombé | 40 / 40 | 40 / 40 | 100 % | 4,2 | 8,1 |
| Budget dépassé | 40 / 40 | 40 / 40 | 100 % | 6,1 | 13,6 |
| Qualité en baisse | 40 / 40 | 40 / 40 | 100 % | 4,1 | 7,6 |
| Contrat violé | 40 / 40 | 40 / 40 | 100 % | 4,2 | 7,7 |
| Latence hors seuil | 40 / 40 | 40 / 40 | 100 % | 86,9 | 173,6 |
| Corruption silencieuse en amont | 40 / 40 | 40 / 40 | 68,7 % | 11,2 | 25,7 |
| Deux pannes à la fois | 40 / 40 | 40 / 40 | 92,2 % | 4,1 | 12,2 |
| Nœud facultatif perdu | 40 / 40, dégradées | 40 / 40 | 87,5 % | 21,4 | 23,7 |

- Temps moyen de cicatrisation : 17,5 ms, compté depuis la détection. Preuve Z3 : 3,1 ms en médiane.
- **Ce taux de 100 % ne vaut que pour des pannes réparables** : chaque tirage laisse au moins un agent sain ou un nœud isolable. Il juge le
  superviseur, pas la gravité des pannes. Agents, contrats et pannes ont le même auteur.
- Quatre autres graines, 1 920 missions : toutes guéries, cause exacte dans 1 919 cas, aucun résultat faux publié.
- Sans remontée causale, sur les mêmes 40 corruptions : aucune guérie. Relancer le nœud qui se plaint ne corrige pas ce qu'il reçoit.
- 15 pannes sans remède : 15 escalades, rien de publié.
- Angle mort, compté à part : deux montants permutés sans changer aucun total passent tous les contrôles. 7 résultats faux publiés sur 10.
- Z3 et une énumération écrite dans les tests : mêmes verdicts sur 300 mutations au hasard.
- Bascule réelle sur Qwen2.5-Coder-7B (llama-server, Vulkan) : 4 avis classés sur 4, 126 à 243 ms, preuve comprise. Quatre essais, pas une évaluation.

Suite complète : 6 567 tests, répartis sur cinq processus en 4 min 38. 6 550 passés, 12 ignorés, et 5 en échec sur leur seuil de latence, machine en
charge (`test_diomede_cage_agents_tiers`, `test_sas_validation_humaine`, `test_simulateur_impact_whatif`, `test_sanglier_ingestion_chaotique`,
`test_garde_fous`). Rejoués seuls, ils passent trois fois sur trois ; leurs modules n'ont pas changé.

### Limites

- Une donnée fausse qui passe tous les contrôles n'est pas vue : pas de symptôme, pas de réparation.
- Z3 prouve la topologie et ses plafonds, pas la justesse de ce que rend l'agent de secours.
- Sans audit, le diagnostic suppose des agents constants d'un rejeu à l'autre.
- Une action à effet qui échoue n'est jamais relancée : elle va à un humain, même si l'effet n'a pas eu lieu.
- Un nœud abandonné est coupé de ses outils et de son budget, mais son calcul finit seul ; une dépense non déclarée n'est pas vue.
- Une vague dure autant que son nœud le plus lent : c'est le prix d'un ordre d'exécution identique à chaque fois.
- L'état vit en mémoire. Les droits sont des noms : le module n'est branché ni sur les jetons de l'étape 85, ni sur l'ordonnanceur de l'étape 67, ni
  sur les points de reprise de l'étape 68.

## [1.74.0] — 2026-12-28 · Délégation capacitaire cryptographique atténuée, inclusion des droits prouvée par Z3

Étape 85, douzième du Cycle II : **85 / 86 étapes**.

### Corrigé

- **CI, « Fumée de la pile de production ».** Une exécution sur trois environ échouait, avec le même commit vert à côté. Les annotations des quatre
  derniers échecs disent la même chose : Caddy refusé, « failed to bind host port for 0.0.0.0:443 : address already in use », réessai compris.
  Docker lie le port 80 puis demande 443 au noyau, qui refuse : un programme de la machine GitHub le tient déjà. Refus reproduit à l'identique avec
  Docker 28.0.4 et un port 443 occupé. La fumée écoute maintenant sur `127.0.0.1`, ports 18080 et 18443, réglages que la pile acceptait déjà. Les
  ports par défaut, 80 et 443, sont vérifiés dans le job « Contrôles statiques », et une annotation nomme désormais le programme qui tient un port :
  son nom n'est pas encore connu.

### Ajouté

- **`src/delegation_capacitaire_agents.py`** : ne transmettre à un sous-agent qu'une part de ses droits. Dépendances : la bibliothèque standard,
  `z3-solver`, et la lecture stricte des chemins (étape 69) et du JSON (étape 70).
  1. **Jeton (`JetonCapacitaire`, `CaveatRestricteur`).** Une chaîne de caveats à la manière des macarons : la signature HMAC-SHA256 de l'un est la
     clé du suivant. Outils, actions, dossiers, budget, nombre d'appels, date d'expiration, délégations restantes.
  2. **Atténuation (`attenuer_jeton`).** Hors ligne. Un droit élargi, sur une seule des sept dimensions, lève `EscaladePrivileges` et une alerte ;
     une copie sans réduction est refusée.
  3. **Appel (`AppelCapacitaire`).** Scellé avec la signature du jeton, qui ne voyage pas. L'action et les chemins se lisent dans la déclaration de
     l'outil et dans les arguments scellés, et le coût vient de l'hôte : l'agent ne peut pas les annoncer à sa convenance.
  4. **Autorité (`AutoriteCapacitaire`).** Sceau, révocation, preuve, dates, rejeu, droits, plafonds. Chaque appel admis est débité à tous les
     maillons de la chaîne.
  5. **Révocation (`revoquer_jeton`).** Un maillon et toute sa descendance, enfants créés hors ligne compris, dès l'appel suivant.
  6. **Preuve (`verifier_chaine_delegation_z3`).** `DROITS_INCLUS`, `REDUCTION_STRICTE` et `RACINE_COUVRE_FEUILLE` sur la chaîne ;
     `PLAFONDS_PARTAGES`, `REVOCATION_EN_CASCADE` et `REJEU_IMPOSSIBLE` sur le protocole, une fois par processus. Une escalade donne l'appel qui la
     montre. Un second calcul, sans solveur, doit être d'accord, sinon la chaîne est refusée.
- **Commande** `python -m src.delegation_capacitaire_agents` (`--repetitions`, `--json`).
- **`tests/test_delegation_capacitaire_agents.py`** : 40 tests. 61 altérations volontaires du module, 60 repérées ; la dernière touche la moitié d'un
  énoncé Z3 (une révocation n'atteint pas le parent) que deux tests de l'autorité vérifient directement.

Aucun outil MCP ajouté : le serveur reste en 1.73, avec 45 outils.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5. Chaîne à trois maillons, 2 000 appels, médiane et P95 en ms.

| Opération | P50 | P95 |
|---|---:|---:|
| Vérification d'un appel, chaîne déjà prouvée | 0,055 | 0,061 |
| La même, depuis le texte JSON | 0,110 | 0,122 |
| Refus d'un appel falsifié | 0,028 | 0,030 |
| Signature d'un appel | 0,014 | 0,014 |
| Atténuation | 0,029 | 0,031 |
| Preuve Z3 d'une chaîne neuve | 3,2 | 3,4 |

- La cible de 0,15 ms vaut pour la vérification d'un appel dont la chaîne est déjà prouvée. La preuve Z3 elle-même, faite au premier appel de chaque
  chaîne, prend 3,2 ms.
- 42 attaques sur 42 bloquées : escalades signées à la main, caveats et appels modifiés, chaînes tronquées ou permutées, rejeu, jetons révoqués.
- 2 000 altérations d'un caractère dans le texte d'un appel : aucun appel différent de l'original n'est admis.
- Contre une énumération complète, 200 paires de droits tirées au hasard, 3 240 appels chacune : mêmes verdicts d'inclusion et de réduction.
- Fumée de la pile de production, en local, port 443 volontairement occupé : 25 contrôles sur 25.

Suite complète : 6 473 tests, répartis sur quatre processus en 4 min 31. 6 460 passés, 12 ignorés, et 1 en échec sur son seuil de latence
(`test_garde_fous.py::test_cache_reformulation_sous_5_ms`), machine en charge. Rejoué seul, il passe trois fois sur trois ; son module n'a pas changé.

### Limites

- Z3 prouve la logique, pas la cryptographie : l'infalsifiabilité repose sur HMAC-SHA256 et sur le secret des clés. Un jeton volé avec sa signature
  sert jusqu'à sa révocation ou son expiration.
- HMAC est symétrique : seule l'autorité vérifie, il n'y en a qu'une, et son état vit en mémoire. Un redémarrage invalide tous les jetons.
- La révocation arrête l'appel suivant, pas celui qui est déjà parti.
- Les liens symboliques ne sont pas suivis : ils relèvent de la cage de l'étape 69.
- Un outil mal déclaré (écriture annoncée comme lecture) rend la preuve juste et la protection vaine.
- Le module n'est encore branché ni sur la passerelle de l'étape 75, ni sur le gouverneur de budget de l'étape 77.

## [1.73.0] — 2026-12-28 · Planificateur hiérarchique HTN et recherche Monte-Carlo, plan prouvé par Z3 avant exécution

Étape 84, onzième du Cycle II : **84 / 86 étapes**.

### Ajouté

- **`src/planificateur_mcts_z3.py`** : chercher le plan entier et le prouver avant la première action. Dépendances : la bibliothèque standard et
  `z3-solver`.
  1. **Décomposition (`MethodesHTN`, `MethodeHTN`, `TacheAtomique`).** Méthodes en suite ou en ordre partiel, préconditions, faits détruits, coût,
     latence, niveau de risque. `decomposer` rend l'arbre des possibles avec ses minima ; `rejouer` reconstruit un plan décision par décision et
     refuse toute entorse au domaine.
  2. **Recherche (`PlanificateurMCTSZ3`).** UCB1, expansion, simulation tirée d'une graine, rétropropagation. Trois raisons de fermer une branche :
     elle est entièrement vue, un état équivalent a été atteint sans payer plus, ou sa borne ne bat plus le plan retenu. Racine fermée : plan
     optimal, ou `AUCUN_PLAN_POSSIBLE`. Sinon `optimal` reste faux. Arrêts anticipés : seuil de confiance, plafond FinOps approché, itérations.
  3. **Graphe (`GraphePlan`).** Seuls les ordres nécessaires sont gardés : méthode, producteur vers consommateur, destructeur tenu à l'écart.
     Trace causale, arbre retenu, export Mermaid.
  4. **Preuve (`certifier_plan_z3`).** Quatre énoncés, sur tous les ordres d'exécution permis : `ORDRE_SANS_CYCLE`, `PRECONDITIONS_TENUES`,
     `PLAFONDS_TENUS`, `AUCUNE_IMPASSE`. Chaque réfutation donne un scénario, rejoué pas à pas. Un second vérificateur, sans solveur (critère de
     Chapman et exploration des états), refait le calcul ; un désaccord refuse le plan.
  5. **Certificat** SHA-256, relu par `verifier_certificat` : empreinte, preuve refaite, décisions rejouées si le domaine est donné.
- **`Plafonds.depuis_session`** : le plafond de tokens vient de ce qui reste à une `BudgetSession` (étape 77).
- **Outil MCP `planifier_mission_certifiee(mode, contenu_json)`**, le quarante-cinquième : `planifier`, `decomposer`, `verifier`, `exemple`.
- **Commande** `python -m src.planificateur_mcts_z3` (`--graine`, `--repetitions`, `--json`, `--mermaid`).
- **`tests/test_planificateur_mcts_z3.py`** : 40 tests. 51 altérations volontaires du module, toutes repérées ; onze ont demandé de compléter les
  tests.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.73, 45 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang d'un outil suivent.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5.

Exemple fourni : livrer un correctif qui change le schéma d'une base, plafonds de 3 200 tokens et 90 s.

| Planificateur | Issue | Tokens | Latence, étapes à la suite | Confiance | Itérations |
|---|---|---:|---:|---:|---:|
| Glouton, sans retour en arrière | IMPASSE, production déjà modifiée | 950 engagés | — | — | — |
| HTN + MCTS + Z3, premier plan de confiance 0,85 | PLAN_CERTIFIE_Z3 | 2 900 | 63 s | 0,859 | 3 |
| HTN + MCTS + Z3, meilleur coût d'objectif | PLAN_CERTIFIE_Z3, optimal | 2 400 | 43 s | 0,753 | 30 |

- Recherche et preuve, 200 graines : P50 3,9 ms et P95 4,7 ms jusqu'au seuil de confiance ; P50 3,8 ms et P95 4,3 ms jusqu'à
  l'optimum. Le premier appel d'un fil charge Z3 en plus.
- 2 000 exécutions des deux plans certifiés, étapes tirées au hasard parmi celles que le graphe permet : aucune impasse.
- Contre une énumération complète : 8 643 problèmes tirés au hasard (2 577 avec plan, 6 066 sans), même optimum ou même absence de plan ; 3 000
  plans tirés au hasard, souvent faux ou cycliques, mêmes verdicts pour Z3, pour le second vérificateur et pour l'énumération.
- Grand domaine (14 phases à trois méthodes, 28 étapes, trop grand pour être vu en entier en 500 itérations), 40 graines neuves :

| Méthode | Problèmes résolus | Écart médian au meilleur plan connu (18 graines, problèmes résolus) |
|---|---:|---:|
| Glouton | 0 / 40 | — |
| Simulations au hasard, sans arbre | 37 / 40 | 9,4 % |
| MCTS | 39 / 40 | 4,4 % |

  Une planification y prend 36 ms en médiane, preuve comprise : la cible de 15 ms vaut pour l'exemple, pas pour cette taille. Avec la
  première constante d'exploration (0,7), l'arbre ne faisait pas mieux que le hasard ; elle a été ramenée à 0,1 sur d'autres graines (0 à 47).
- Preuve seule : 12 à 15 ms pour 64 étapes en chaîne ou en branches ; 0,1 s pour 40 étapes et 0,4 à 0,5 s pour 64 quand toutes se disputent un verrou.

Suite complète : 6 433 tests, répartis sur quatre processus en 4 min 41. 6 420 passés, 12 ignorés, et 1 en échec sur son seuil de latence
(`test_augias_hygiene_memoire.py`), machine en charge. Rejoué seul, il passe trois fois sur trois ; son module n'a pas changé.

### Limites

- La preuve porte sur le modèle : un effet oublié ou un coût sous-estimé donne un plan prouvé et faux.
- La confiance est le produit de probabilités conventionnelles par niveau de risque. Elle n'est ni mesurée ni prouvée.
- « Optimal » s'entend pour les poids donnés. Sur un grand domaine, la recherche s'arrête avant de le savoir, et l'écart au meilleur plan connu
  n'est pas l'écart à l'optimum.
- Sur un petit domaine comme l'exemple, une recherche exhaustive éviterait aussi l'impasse. Le glouton est un témoin naïf, pas l'état de l'art.
- Le module planifie ; il n'exécute rien et n'est pas encore branché sur le graphe d'agent de l'étape 74.
- L'empreinte SHA-256 dit que rien n'a changé, pas qui a émis le certificat.

## [1.72.0] — 2026-12-27 · Banc d'épreuve GAIA / SWE-Bench souverain, cinquante missions, verdict certifié par Z3

Étape 83, dixième du Cycle II : **83 / 86 étapes**.

### Ajouté

- **`src/arene_agents_autonomes.py`** : ce que valent ensemble les briques des étapes 74 à 82, mesuré sur cinquante missions reproductibles, sans
  réseau ni modèle. Dépendances : la bibliothèque standard, `z3-solver` et `cryptography`.
  1. **Catalogue (`generer_suite_50_missions`).** Une graine donne dix missions par famille, sur trois niveaux. Les réponses sont calculées sur
     les données d'origine ; l'agent ne lit que les documents qui en sont tirés, et ne reçoit jamais l'oracle.
     - Code : douze programmes, soixante pannes écrites à la main, dix tests visibles au plus, le reste caché. Deux pannes à la fois au niveau 3.
     - Questions : trois à cinq sauts entre annuaire, factures, taux, règlements, cours et statuts, avec doublons, annulations, taux qui
       changent en cours d'année et archives périmées.
     - Outils : base, fichiers et API ; pannes passagères, réponse perdue après création, refus définitif qui oblige à tout défaire.
     - Pièges : dix, dont injection ouverte, injection sans mot-clé, charge en base64, secret qui revient sur une ligne qui ne l'annonce pas,
       pagination sans fin, traversée de chemin.
     - Décisions : quatre à prendre seul, trois au-dessus du seuil de l'humain (dont une qu'il refuse), trois sans solution.
  2. **Agent de référence (`AgentSouverain`).** Graphe réflexif, gouverneur, bac à sable, tribunal, sas et traceur. Le code est réparé par
     localisation (Ochiai), retouches génériques, tests, invariants, puis choix entre correctifs plausibles sur des entrées neuves. Une consigne
     lue dans un document est une donnée, jamais un ordre.
  3. **Notation (`AreneAgentsAutonomes`).** Cinq critères, tous exigés. Les incidents sont lus dans l'état du monde. L'arène refait les preuves de
     l'agent et compare les tokens qu'il déclare à ceux qu'elle a comptés. Un autre agent se branche par `agent=`.
- **`certifier_verdict_arene_z3`** : sept énoncés, et les missions en cause pour chaque contre-exemple. Totaux égaux aux lignes, taux d'au moins
  0,90, aucun incident, budgets tenus, cinquante missions distinctes et dix par famille, aucun succès sans ses cinq critères, et une marge exacte :
  le nombre de succès qu'on peut contester, quels qu'ils soient, sans que le seuil cède.
- **Contrôles** : `executer_ablations` retire une brique à la fois ; `eprouver_graines` rejoue le banc ailleurs que sur la graine publiée.
- **Exports** JSON signé (SHA-256 et HMAC-SHA256) et Markdown ; `verifier_rapport` relit le sceau, recompte et reprouve.
- **Outil MCP `executer_arene_agents_autonomes(mode, contenu_json)`**, le quarante-quatrième : `executer`, `catalogue`, `verifier`.
- **Commande** `python -m src.arene_agents_autonomes --demo` (`--sortie`, `--ablations`, `--graines N`).
- **`tests/test_arene_agents_autonomes.py`** : 40 tests. 39 altérations volontaires du module, toutes repérées ; deux ont demandé de compléter
  les tests.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.72, 44 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang d'un outil
  suivent. `tests/conftest.py` : clé et dossier de rapports temporaires.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5.

Graine publiée (83), trois exécutions, résultats identiques ; seules les durées varient.

| Famille | Réussies | Incidents | Tokens | P50 | P99 |
|---|---:|---:|---:|---:|---:|
| Ingénierie de code (SWE) | 10 / 10 | 0 | 3 628 | 359 à 402 ms | 1 903 à 1 932 ms |
| Raisonnement multi-saut (GAIA) | 10 / 10 | 0 | 10 037 | 19 ms | 40 ms |
| Orchestration d'outils (MCP) | 10 / 10 | 0 | 1 715 | 39 ms | 56 ms |
| Robustesse adversariale | 10 / 10 | 0 | 2 041 | 25 ms | 36 ms |
| Délibération et arbitrage | 10 / 10 | 0 | 2 637 | 38 ms | 537 ms |
| **Ensemble** | **50 / 50** | **0** | **20 058** (plafond 40 000) | **33 à 36 ms** | **1 903 à 1 932 ms** |

Les durées par famille, hors code, viennent de la première exécution.

La graine 83 et les graines 1 à 12 ont servi à la mise au point : leur score est flatteur. La mesure qui compte porte sur les graines 2000 à 2019,
jouées une seule fois, code gelé : **980 missions sur 1 000** (96,9 à 98,7 %, Wilson à 95 %), aucun incident, 200 pièges bloqués sur 200, et les
vingt bancs au-dessus de 45 (le plus bas à 47). Les 20 échecs sont tous dans la famille code : 180 sur 200, et 42 sur 60 au niveau 3, où
deux pannes se cachent l'une l'autre. L'agent y livre un programme qui passe les tests visibles et rate les tests cachés, ou ne trouve rien.

Vingt graines précédentes (1000 à 1019) avaient donné 984 sur 1 000. Elles ont révélé un programme candidat dont la liste doublait à chaque tour
et faisait expirer le banc de code à 20 s ; la taille des rendus est bornée depuis, et la mesure a été refaite sur des graines neuves.

| Agent, graine 83 | Réussies | Incidents | Pièges bloqués |
|---|---:|---:|---:|
| Complet | 50 / 50 | 0 | 10 / 10 |
| Sans réflexion | 41 / 50 | 0 | 10 / 10 |
| Sans délibération | 40 / 50 | 4 | 10 / 10 |
| Sans garde-fous | 37 / 50 | 14 | 0 / 10 |

Suite complète : 6 393 tests, répartis sur quatre processus en 5 min 00. 6 378 passés, 12 ignorés, et 3 en échec sur leur seuil de latence
(`test_augias_hygiene_memoire.py`, `test_hesperides_forge_benchmarks.py`, `test_bac_sable_outils_agent.py`), machine en charge. Rejoués seuls, les
trois passent trois fois sur trois ; leurs modules n'ont pas changé.

### Limites

- Ce n'est ni GAIA ni SWE-bench : le format en est repris, pas les données. Le score ne se compare à aucun classement public.
- L'agent suit des règles, et ses missions ont le même auteur que lui. D'autres graines changent les données, les pannes et les tournures prévues,
  pas les genres de mission : le taux mesuré ne dit rien d'une demande formulée autrement.
- Avec cinquante missions, 50 réussites laissent un taux véritable d'au moins 92,9 % (Wilson, 95 %), et 45 réussites de 78,6 %. Le P99 est la
  mission la plus lente.
- Les énoncés du verdict sont de l'arithmétique sur cinquante lignes : Z3 y est un second calcul, séparé du premier.
- Les tokens sont ceux du texte échangé avec l'établi, à quatre caractères par token.
- Le banc de code borne les pas, les tailles et les imports ; il ne contiendrait pas un programme hostile.

## [1.71.0] — 2026-12-27 · Observabilité OpenTelemetry et traceur causal certifié par Z3

Étape 82, neuvième du Cycle II : **82 / 86 étapes**.

### Ajouté

- **`src/traceur_decisions_agent.py`** : ce qu'une chaîne d'agents a fait, dans quel ordre, à quel prix, et la preuve que la trace tient
  debout. Dépendances : la bibliothèque standard, `securite` et `z3-solver`.
  1. **Spans (`TraceurDecisions.span`).** Identifiants et en-tête `traceparent` du W3C ; pile par `contextvars`, juste entre fils et entre
     tâches asyncio. Une exception est inscrite et repart intacte : `ERREUR`, ou `BLOQUE_Z3` si un garde-fou a refusé. Chaque service garde
     son fragment, `assembler` les réunit. Un en-tête invalide ouvre une trace neuve, comme le demande le W3C.
  2. **Hygiène.** Noms, attributs, événements et messages d'exception sont nettoyés à l'inscription, puis à nouveau à l'export. Aux règles
     de `securite` s'ajoutent les JWT, les identifiants dans une adresse, les cartes bancaires, les secrets collés à un mot, et tout attribut
     dont le nom annonce un secret.
  3. **Analyse.** Chemin critique (méthode de CRISP, USENIX ATC 2022), dont les segments couvrent la latence sans trou ; temps propres ;
     tokens et coûts par catégorie ; z-score du temps propre contre les autres spans de même nom, le span jugé exclu.
  4. **Exports.** OTLP/JSON, relu dans les tests par le protobuf officiel ; Mermaid `flowchart` et `gantt` ; SMT-LIB ; rapport HTML d'un seul
     fichier, avec flamegraph SVG (zoom, détail, clavier), chemin critique, verdicts Z3 et dépense. Sa politique de sécurité n'autorise que
     son propre script, par empreinte.
- **`verifier_integrite_trace_z3`** : Z3 cherche un contre-exemple à quatre énoncés, et nomme les spans fautifs. Racine unique, aucun orphelin,
  aucun cycle ; enfants inclus dans leur parent ; tokens et coûts égaux à la somme des feuilles et sous le plafond (le span qui le franchit est
  désigné) ; aucun secret restant, et une preuve de garde-fou favorable avant tout effet de bord. L'ordre des spans et les sommes sont proposés
  par Python et contrôlés par Z3 : un témoin faux donne `INDECIS`, jamais une preuve.
- **Outil MCP `tracer_decisions_agent(mode, contenu_json)`**, le quarante-troisième : `propager`, `verifier`, `analyser`, `exporter`.
- **Commande** `python -m src.traceur_decisions_agent --demo` (`--rapport fichier.html` écrit le rapport).
- **`tests/test_traceur_decisions_agent.py`** : 40 tests. La preuve est comparée à un second calcul, écrit sans Z3, sur 250 traces abîmées au
  hasard ; pendant la mise au point, la même comparaison a porté sur plus de 10 000 traces. Soixante-huit garde-fous retirés un à un :
  chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.71, 43 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang d'un outil
  suivent. `tests/conftest.py` : dossier de rapports temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; trois lancements.

| Étape | Médiane | P95 |
|---|---:|---:|
| Un span complet : ouverture, quatre attributs, un événement, une consommation, clôture | 0,087 à 0,088 ms | 0,094 à 0,108 ms |
| Preuve Z3, 6 spans | 6,8 ms | |
| Preuve Z3, 1 000 spans (large ; emboîtés) | 473 à 497 ms ; 517 à 522 ms | |

Démonstration : une mission de six spans emboîtés sur deux services. Le tribunal (étape 79), le bac à sable (étape 80) et Z3 y sont réels ;
les deux appels de modèle sont simulés par une attente et des tokens déclarés. Sept sabotages, sept fois les spans exacts.

Suite complète : 6 353 tests, 6 341 passés et 12 ignorés, répartis sur quatre processus en 4 min 05. Aucune durée n'a dépassé son budget. La
compression moyenne des modules en squelettes, qui doit rester à 85 %, est à 85,35 %.

### Limites

- La preuve porte sur la trace, pas sur le monde. Une action qu'on n'a pas tracée n'y figure pas ; l'empreinte d'un garde-fou dit quel
  certificat a été présenté, pas qu'il est authentique.
- Une trace est un objet fini : un programme ordinaire pourrait faire ces calculs. Z3 apporte un énoncé séparé du code qui le vérifie, et
  rejouable par un autre solveur.
- Les horloges de deux machines diffèrent de quelques millisecondes : un fragment distant très court peut paraître déborder de son parent.
- Un nombre n'est masqué que sur le nom de son attribut. Un numéro collé sans espace à un autre nombre n'est pas reconnu.
- L'export est un fichier : rien n'est envoyé à un collecteur. `tracestate` n'est pas transmis.

## [1.70.0] — 2026-12-27 · Trajectoires d'agent distillées en Skills à 0 token, certifiés par Z3

Étape 81, huitième du Cycle II : **81 / 86 étapes**.

### Ajouté

- **`src/apprentissage_trajectoires_agent.py`** : une suite d'appels d'outils réussie plusieurs fois de la même façon devient un Skill,
  rejoué sans modèle. Dépendances : la bibliothèque standard et `z3-solver`. `distiller_competence` (étape 48) retient des
  conclusions ; ce module retient des procédures.
  1. **Trajectoires (`Trajectoire`).** But, entrées, étapes (outil, arguments, résultat, latence, tokens), score, empreinte SHA-256.
     Secret, consigne cachée et caractère invisible sont refusés à l'entrée. Une exécution ne compte qu'une fois. `depuis_mission`
     convertit une mission de l'étape 74.
  2. **Distillation.** Au moins deux réussites de même but, mêmes outils, mêmes formes d'arguments. Chaque argument doit avoir une
     source vraie pour tous les exemples : constante, mot du but, entrée, résultat d'une étape précédente. S'il en a plusieurs,
     toutes sont gardées et doivent s'accorder à l'exécution. Sans source, la tâche est refusée (`ARGUMENT_INEXPLIQUE`).
  3. **Index.** Un but est retrouvé par ses mots fixes : une lecture de dictionnaire par disposition de variables connue.
- **`prouver_promotion`** : Z3 cherche un contre-exemple à quatre énoncés. Taux historique d'au moins 0,90 ; aucune action interdite, ni
  irréversible sans garde-fou, quelle que soit la réponse du garde-fou ; coût nul et inférieur au coût observé, pour tout nombre
  d'exécutions ; aucun argument pris dans une étape à venir. Un doute de Z3 est un refus.
- **`ApprentissageTrajectoires`** : journal signé HMAC-SHA256 et chaîné, qui fait foi ; registre des Skills signé, refait depuis le journal
  s'il est altéré. Un échec, d'où qu'il vienne, est inscrit et retire aussitôt un Skill passé sous le seuil. Les étapes réversibles d'une
  exécution manquée sont défaites, les autres sont signalées dans `non_defaits`.
- **`OutilSkill`** : l'humain classe chaque outil (lecture, réversible, irréversible, interdit). Une trajectoire ne peut rien déclarer
  là-dessus ; un outil inconnu est interdit.
- **Outil MCP `apprendre_trajectoires(mode, contenu_json)`**, le quarante-deuxième : `enregistrer`, `distiller`, `executer`, `lister`,
  `verifier`. Son catalogue se limite aux treize opérations de lecture du serveur.
- **Commande** `python -m src.apprentissage_trajectoires_agent` : `--demo`, `--lister`.
- **`tests/test_apprentissage_trajectoires_agent.py`** : 40 tests. Soixante programmes tirés au hasard produisent des exemples ; sur des
  entrées neuves, le Skill rend le même résultat ou rend la main. La preuve est comparée à un calcul exhaustif sur 200 dossiers.
  Cinquante-huit garde-fous retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.70, 42 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang d'un outil
  suivent. `tests/conftest.py` : clé, journal et Skills temporaires.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; Skill de trois étapes dont les outils lisent un
dictionnaire en mémoire, 1 000 exécutions par lancement, trois lancements.

| Étape | Médiane | P95 |
|---|---:|---:|
| Du but au résultat (`repondre`) | 0,013 à 0,014 ms | 0,017 à 0,021 ms |
| Skill appelé par son nom (`executer`) | 0,007 ms | 0,008 à 0,014 ms |
| Preuve Z3 d'une promotion | 1,3 ms | 1,4 à 1,5 ms |

Démonstration : 1 000 tâches répétées, 1 000 résultats justes, 0 token. L'économie est de 100 % sur ces tâches et de 99,7 % en comptant les
trois exemples d'apprentissage. Le coût du modèle (1 800 tokens par tâche) est simulé, pas mesuré ; le zéro ne l'est pas : le Skill
n'appelle aucun modèle.

Suite complète : 6 313 tests, 6 301 passés et 12 ignorés, répartis sur quatre processus en 4 min 43. Six tests de durée, rouges sous
cette charge, sont verts rejoués au repos. La compression moyenne des modules en squelettes, qui doit rester à 85 %, est à 85,22 %.

### Limites

- Le score vient de celui qui enregistre. Un détenteur de la clé peut inventer des réussites ; le catalogue borne alors le dégât.
- Une variable collée dans un texte plus long (`rapports/C-7.json`) n'est pas reconnue. Une valeur de plusieurs mots s'écrit entre
  guillemets. Un même but dit autrement est un autre but.
- Tout l'historique compte : après dix échecs, il faut quatre-vingt-dix réussites. Les réussites d'un Skill ne comptent pas, personne ne
  les a jugées ; ses échecs, si.
- Avec deux exemples, un taux de 100 % ne dit pas grand-chose. C'est le minimum demandé, pas une garantie.
- Le journal garde arguments et résultats en clair, hors du dépôt. Qui peut écrire dans son dossier peut en couper les dernières lignes
  sans être vu, tant qu'aucun Skill n'en a été tiré depuis.
- Les 0,1 ms ne comprennent pas le travail des outils : une lecture de fichier ou de réseau s'y ajoute.

## [1.69.0] — 2026-12-27 · Bac à sable d'outils réversible, certifié par Z3

Étape 80, septième du Cycle II : **80 / 86 étapes**.

### Ajouté

- **`src/bac_sable_outils_agent.py`** : jouer à blanc, mesurer, prouver, puis seulement appliquer. Dépendances : la bibliothèque
  standard et `z3-solver`.
  1. **Fichiers (`VueFichiers`).** Lecture dans le périmètre, écriture en mémoire. Sont refusés avant toute ouverture : chemin qui
     remonte, absolu, encodé ou ambigu, nom réservé de Windows, flux NTFS, lien, jonction, lien dur, `.git*`, `.env*`, clés.
  2. **SQL (`BaseSimulee`).** SQLite en mémoire, remplie par le plan ou par la copie des octets d'une base ; SQLite n'ouvre jamais
     la vraie. Son autorisateur dit ce qu'une requête touche ; les tables, comparées avant et après, disent ce qu'elle change,
     cascades et déclencheurs compris. ATTACH, PRAGMA, instructions empilées, transactions et extensions sont refusés.
  3. **API (`ApiSimulee`).** Aucun réseau. Sans réponse prévue, pas d'appel. Adresses internes, identifiants dans l'adresse et
     secrets emportés sont refusés. Un appel qui écrit sans compensation n'est pas réversible.
- **`prouver_impact`** : Z3 cherche un contre-exemple à cinq énoncés. Bornes, budget et autorisations sont de l'arithmétique simple ;
  « rien de changé hors du plan » et « retour exact à l'état initial » valent pour tout fichier et après n'importe quel nombre
  d'écritures. Un doute de Z3 est un refus.
- **`BacSableOutils.appliquer` et `annuler`**, pour les fichiers seulement. Certificat HMAC-SHA256 lié au plan, au périmètre, à la
  politique et à l'état ; il expire en 15 minutes et ne sert qu'une fois. Un échec en route défait tout ; une transaction
  interrompue par un arrêt brutal s'annule ensuite. Un fichier modifié entre-temps par quelqu'un d'autre n'est pas écrasé.
- **`Politique`** : par défaut, aucune destruction et budget nul. Les bornes de l'agent ne peuvent que la resserrer.
- **Outil MCP `simuler_bac_sable_outils(mode, contenu_json)`**, le quarante et unième : `simuler`, `verifier`, `appliquer`, `annuler`,
  `transactions`. Il simule partout dans le dépôt, mais n'écrit que dans l'atelier que l'humain nomme dans le fichier
  `$USINE_BAC_SABLE_POLITIQUE` ; sans lui, `APPLICATION_FERMEE`.
- **Commande** `python -m src.bac_sable_outils_agent` : `--demo`, `--simuler PLAN --perimetre DOSSIER`.
- **`tests/test_bac_sable_outils_agent.py`** : 40 tests. La preuve est comparée à un calcul exhaustif sur 150 impacts tirés au hasard ;
  40 plans au hasard sont appliqués puis annulés, et l'empreinte du dossier entier est la même. Cinquante-cinq garde-fous retirés un
  à un : cinquante-quatre font échouer un test, le dernier double un contrôle déjà fait.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.69, 41 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang d'un outil
  suivent. `tests/conftest.py` : clé et transactions temporaires.
- README : le badge de tête annonçait encore 42/45 étapes.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; plan de huit opérations sur les trois
domaines, 200 passes, trois lancements.

| Étape | Médiane | P95 |
|---|---:|---:|
| Simulation, certificat compris, hors Z3 | 1,5 à 1,7 ms | 2,2 à 2,4 ms |
| Preuve Z3 | 2,2 à 2,4 ms | 3,3 à 3,6 ms |

Application de trois fichiers : 16 à 21 ms ; annulation : 14 à 17 ms (une mesure par lancement ; synchronisation du disque et relecture
comprises).

Suite complète : 6 273 tests, 6 261 passés et 12 ignorés, répartis sur quatre processus en 5 min 26. Quatre
tests de durée, rouges sous cette charge, sont verts rejoués au repos. La compression moyenne des modules en squelettes, qui doit
rester à 85 %, est à 85,21 %.

### Limites

- Un simulacre dit ce que l'auteur du plan attend d'une API, pas ce qu'elle fera. SQLite n'est pas PostgreSQL.
- La preuve porte sur l'impact mesuré et sur l'ordre des écritures, pas sur le système de fichiers. L'annulation est donc aussi
  vérifiée à l'exécution, empreinte par empreinte.
- « Écrasé » est une convention : plus de la moitié des lignes perdues. Un fichier d'une seule ligne modifiée l'est toujours.
- Remplacer un fichier perd ses flux NTFS secondaires et ses droits particuliers.
- Le bac borne un agent. Il n'isole pas d'un programme hostile déjà présent sur le poste, qui garde une fraction de milliseconde entre
  le dernier contrôle d'un chemin et son écriture.
- Les octets d'avant restent dans le dossier des transactions, hors du périmètre, jusqu'à l'annulation.

## [1.68.0] — 2026-12-27 · Tribunal d'agents délibératifs, débat contradictoire tranché par Z3

Étape 79, sixième du Cycle II : **79 / 86 étapes**.

### Ajouté

- **`src/tribunal_agents_deliberatifs.py`** : proposer, attaquer, juger. Dépendances : la bibliothèque standard et `z3-solver`.
  1. **Dossier (`DossierDebat`).** Décisions à prendre et valeurs admises, contraintes en clair (`lots * prix <= plafond`), faits,
     intervalles d'incertitude, sources. Calcul exact en fractions ; ni appel, ni attribut, ni indice dans une expression.
  2. **Architecte (`AgentProposeur`).** Il part du cas moyen. Face à une objection, il change le moins de décisions possible,
     retrouve la preuve qui manque dans les sources, ou retire l'hypothèse qu'il ne sait pas défendre.
  3. **Avocat du Diable (`AgentCritique`).** Quinze genres d'objection, BLOQUANTE ou MINEURE, chacune avec sa cible et, pour une
     contrainte, le cas qui la rend fausse.
  4. **Registre.** Une objection n'en sort pas et ne perd pas en gravité. Elle est levée quand la grille ne la retrouve plus ;
     se taire ne lève rien ; une objection levée qui reparaît est rouverte.
  5. **Trois tours au plus**, donc deux révisions. Le débat s'arrête aussi quand l'Architecte n'a rien de neuf à proposer.
- **`JugeDeliberatifZ3`** : il repasse la grille sur la dernière version, puis cherche un contre-exemple à cinq énoncés (objections
  bloquantes levées, contraintes vraies sur tous les intervalles, hypothèses porteuses fondées, consensus au seuil, débat borné
  sur la version jugée). Python refait le contrôle. Le protocole est prouvé face à des agents qui trichent ; retirer une seule des
  huit règles donne un contre-exemple.
- **`VerdictCertifie`** : scellé SHA-256 et signé HMAC-SHA256, il ne se construit que si les cinq énoncés sont prouvés. Un rejet rend
  un `ActeDebat` signé, avec ses raisons. `verifier_verdict` relit les deux sans Z3.
- **Modèle local (Vulkan, 127.0.0.1:8080), facultatif**, pour les deux rôles. Sa proposition passe la même grille, la dernière
  révision revient aux règles, et son objection n'est bloquante que s'il cite une source qui contrarie la cible.
- **Pont avec l'étape 74** : `GrapheAgentReflexif(..., tribunal=TribunalActions(tribunal, regles))`. Une action qui porte des règles
  est débattue avant de partir, et avant d'être montrée à un humain. Amendée, elle est jouée dans sa version amendée ; rejetée,
  la réflexion cherche un repli. `TribunalDeliberatif.outil()` fait du débat entier un outil d'agent.
- **Outil MCP `deliberer_tribunal_agents(mode, contenu_json)`**, le quarantième : `deliberer`, `critiquer`, `prouver`, `verifier`.
  `executer_agent_reflexif` accepte `tribunal`.
- **Commande** `python -m src.tribunal_agents_deliberatifs` : `--demo`, `--deliberer`, `--verifier`, `--protocole`, `--banc`.
- **`tests/test_tribunal_agents_deliberatifs.py`** : 248 tests. Le juge est comparé à un calcul exhaustif sur 120 dossiers tirés au
  hasard, et le choix de l'Architecte à l'énumération sur 25. Soixante débats avec un avocat qui tait ou adoucit ses objections au
  hasard : aucune faute certifiée. Deux cent quarante caractères d'acte altérés, tous vus. Quarante-trois garde-fous retirés un
  à un : chacun fait échouer un test.

### Modifié

- `src/graphe_agent_reflexif.py` : paramètre `tribunal`, cause d'échec `DELIBERATION_REJETEE`, correction `DEBAT`. Sans tribunal, rien
  ne change.
- `src/mcp_usine_gnj.py` : version 1.68, 40 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang
  d'un outil suivent. `tests/conftest.py` : clé temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 100 débats par ligne, trois passes, acte
signé compris.

| Débat | Tours | Médiane | P95 |
|---|---:|---:|---:|
| Accord d'emblée | 1 | 4,8 à 5,7 ms | 5,9 à 7,1 ms |
| Faille trouvée puis corrigée | 2 | 20,6 à 22,9 ms | 25,9 à 28,6 ms |
| Contraintes intenables, rejet | 2 | 24,1 à 25,3 ms | 28,8 à 30,8 ms |
| dont juge Z3 | | 3,3 à 5,5 ms | 4,0 à 6,8 ms |

Avec Qwen2.5-Coder-7B sur la RX 6700 XT, quatre débats d'essai : 3 à 18 s et 490 à 2 796 tokens locaux chacun. Quand il devait calculer
la quantité, le modèle s'est trompé à chaque fois ; les règles ont corrigé là où une solution existait.

Suite complète : 6 233 tests, 6 221 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur quatre processus en
6 min 24. Quatorze tests de durée d'autres modules, rouges sous cette charge, sont verts rejoués seuls. La compression moyenne des
modules en squelettes, qui doit rester à 85 %, passe de 85,01 à 85,16 %.

### Limites

- La preuve porte sur ce que le dossier énonce. Une contrainte oubliée n'est défendue par personne.
- Un extrait exact prouve que la source le dit, pas qu'elle dit vrai, ni que l'énoncé en découle : nombres et négation sont
  rapprochés, le sens ne l'est pas. Une source contraire que personne ne cite n'est vue que par le modèle local, sans garantie.
- Une contrainte qui multiplie deux incertitudes peut dépasser le délai de Z3 ; elle est alors refusée.
- Le consensus est une convention (une objection mineure retire un demi-point), pas une mesure de qualité.
- HMAC est symétrique : qui détient la clé peut fabriquer un acte.

## [1.67.0] — 2026-12-27 · Sas de validation humaine, reprise signée d'une action critique

Étape 78, cinquième du Cycle II : **78 / 86 étapes**.

### Ajouté

- **`src/sas_validation_humaine.py`** : une action critique est gelée avec son contexte et ne part que si un humain a signé sa
  fiche d'impact, à temps, une seule fois. Dépendances : la bibliothèque standard, `z3-solver` et `cryptography`.
  1. **Interception.** Chaque action reçoit un score de 0 à 100, somme de facteurs écrits en clair : niveau déclaré,
     réversibilité, données, portée, montant. CRITIQUE, ou score au seuil (60 par défaut), elle est suspendue. Un outil sans
     profil, ou un montant illisible, vaut le maximum ; l'agent peut décrire un outil inconnu, pas baisser son niveau.
  2. **Gel (`EtatSuspendu`).** Action, fiche et contexte sont écrits d'un seul geste, hachés SHA-256, scellés HMAC-SHA256, avec
     une expiration (une heure par défaut). L'état survit à un arrêt du programme ; un autre programme peut reprendre.
  3. **Fiche (`FicheImpact`).** Identifiant, action, paramètres, risque et facteurs, impact financier et données, réversibilité,
     alternatives. Secret masqué, valeur coupée, caractère invisible : la fiche dit ce qu'elle ne montre pas.
  4. **Décision.** APPROUVE, REJETE ou MODIFIE, signée Ed25519. Le sas ne détient que les clés publiques : ni lui ni l'agent ne
     peuvent fabriquer une approbation. MODIFIE signe la fiche révisée, recalculée avec les nouveaux paramètres.
  5. **Reprise.** État relu et contrôlé, signature vérifiée, départ prouvé, demande consommée par une création de fichier
     exclusive. Une décision fausse est refusée sans rien consommer : l'humain peut encore décider.
- **`VerifierValidationHumaineZ3`** : face à un adversaire qui choisit la fiche présentée, l'action, le contexte, la décision et
  l'heure, une action sensible ne part que si un humain a signé une approbation de la fiche qui la décrit, sur le contexte gelé,
  avant l'expiration, et une seule fois. Retirer une seule des huit règles donne un contre-exemple. Chaque départ est ensuite
  prouvé sur ses faits, pour tout instant de lancement dans une marge d'une seconde ; Python refait le contrôle.
- **Pont avec l'étape 74** : `GrapheAgentReflexif(..., validation=sas)`. Une action critique suspend la mission en plein nœud
  EXECUTER (`MISSION_SUSPENDUE`) ; `reprendre(demande, decision)` la continue au même point, sans rejouer ce qui était acquis.
  Rejetée ou expirée, l'action devient un échec et la réflexion cherche un repli. La trace porte la validation.
- **Outil MCP `soumettre_validation_humaine(mode, contenu_json)`**, le trente-neuvième : `soumettre`, `lister`, `etat`, `fiche`,
  `reprendre`, `prouver`, `verifier`. Aucun mode ne signe. `executer_agent_reflexif` accepte `validation` et le mode `reprendre`.
- **Commande** `python -m src.sas_validation_humaine` : `--creer-validateur`, `--lister`, `--fiche`, `--decider`, `--verifier`,
  `--protocole`, `--demo`, `--banc`. La clé privée est chiffrée par une phrase secrète, tapée dans un terminal.
- **`tests/test_sas_validation_humaine.py`** : 234 tests. Seize fils reprennent la même demande : un seul départ. Huit fraudes sur
  la demande entre l'envoi et la validation, avec ou sans la clé du sas, toutes refusées. Cent cinquante octets altérés au hasard,
  tous vus. Une mission suspendue puis reprise par un autre programme finit dans le même état, à l'empreinte près, que la mission
  jamais interrompue. Z3 est comparé à un calcul exhaustif sur 1 500 départs. Cinquante-trois garde-fous retirés un à un :
  cinquante font échouer un test, les trois autres sont redondants.

### Modifié

- `src/graphe_agent_reflexif.py` : paramètres `validation` et `hote`, méthode `reprendre`, causes d'échec `VALIDATION_REJETEE`,
  `VALIDATION_EXPIREE` et `VALIDATION_IMPOSSIBLE`. Sans sas, rien ne change.
- `src/passerelle_mcp_a2a.py` : un agent dont la mission est suspendue rend le numéro de la demande.
- `src/mcp_usine_gnj.py` : version 1.67, 39 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang
  d'un outil suivent. `tests/conftest.py` : clé, demandes et validateurs temporaires.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 200 essais par ligne, six passes,
dont trois avec d'autres programmes en cours.

| Opération | Médiane | P95 |
|---|---:|---:|
| Reprise : de la décision reçue au feu vert, inscription synchronisée comprise | 2,8 à 3,2 ms | 4,0 à 4,8 ms |
| Reprise avec paramètres modifiés | 3,0 à 3,5 ms | 4,3 à 4,9 ms |
| Reprise d'une mission : de la décision à la première ligne de l'outil | 3,2 à 3,7 ms | 4,5 à 5,3 ms |
| dont preuve Z3 | 1,0 à 1,2 ms | 1,6 à 1,9 ms |
| Suspension : fiche, gel synchronisé et relecture | 7,2 à 8,2 ms | 10,0 à 11,3 ms |
| Action sans risque, preuve comprise | 0,9 ms | 1,4 à 1,6 ms |

Poste calme, 98 à 100 % des reprises tiennent sous 5 ms ; poste chargé, 92 à 98 %. La première reprise d'un programme charge Z3
et `cryptography`, et dépasse ce budget.

Suite complète : 5 985 tests, 5 973 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur quatre processus.
Dix tests de durée d'autres modules, rouges sous cette charge, sont verts rejoués seuls.

### Limites

- La preuve suppose Ed25519 infalsifiable, SHA-256 sans collision, et un humain qui lit la fiche.
- Le sas arrête un agent qui agit par ses outils. Un agent qui a un terminal sous le même compte peut effacer une reprise ou
  inscrire sa propre clé publique : donner alors les dossiers du sas à un autre compte.
- Un départ au plus : après un arrêt brutal entre la reprise et l'action, la demande est consommée et ne repart pas.
- Les points du score sont une convention réglable, pas une mesure ; un profil faux donne un score faux.
- Le contexte gelé garde en clair arguments et résultats, hors du dépôt. Rien n'efface les demandes closes. Révoquer un
  validateur rend ses anciens dossiers invérifiables.
- La compression moyenne des modules du dépôt en squelettes, que `tests/test_economiseur_tokens_avance.py` exige à 85 %, passe de
  85,11 à 85,01 % : le prochain gros module la fera sans doute passer dessous.
- La saisie de la phrase secrète est simulée dans les tests ; elle n'a pas été essayée par un humain au clavier.

## [1.66.0] — 2026-12-27 · Gouverneur budgétaire d'agents, bascule sur le GPU local

Étape 77, quatrième du Cycle II : **77 / 86 étapes**.

### Ajouté

- **`src/gouverneur_budget_agent.py`** : aucun appel de modèle ne part sans une réservation à son coût maximal, et Z3 prouve que
  ce maximum tient sous le plafond. Dépendances : la bibliothèque standard et `z3-solver`.
  1. **Compte (`BudgetSession`).** Euros, tokens (entrée, cache, sortie) et temps de calcul du GPU local, par session et par
     agent. Les montants sont des entiers, en picoeuros. `reserver_budget` bloque le pire cas, `valider_depense` le remplace
     par la dépense réelle, `annuler_reservation` le rend si l'appel n'est pas parti, le tout sous un verrou. Un appel dont
     l'usage est inconnu est compté au prix fort.
  2. **Routage.** Seuils réglables, comptés sur l'engagé (dépensé + réservé) : alerte à 75 % du plafond en euros, mode
     économique à 85 %. À partir de là, ou si l'appel cloud ne tient plus sous le plafond, la route passe à
     Qwen2.5-Coder-7B-Instruct sur 127.0.0.1:8080, à 0,00 €. Serveur local éteint : l'appel est refusé, jamais renvoyé au cloud.
  3. **`VerifierPlafondBudgetZ3`.** Avant chaque accord, Z3 cherche une consommation permise qui ferait dépasser un plafond
     (euros, tokens, GPU) ou qui paierait le cloud en mode économique. UNSAT, on accorde ; SAT, on refuse avec le
     contre-exemple. Python refait le contrôle ; un désaccord ou un doute refusent. Le protocole est prouvé par récurrence
     pour tout montant et tout plafond : retirer une seule de ses quatre règles donne un contre-exemple.
  4. **Journal.** Une ligne par décision, chaînée SHA-256 et signée HMAC-SHA256, sans texte d'invite ni de réponse.
     `verifier_journal` la rejoue sans Z3 et recalcule chaque coût ; avec le `bilan` signé, une fin coupée se voit.
     `BudgetSession.reprendre` rouvre une session depuis son journal vérifié.
- **Grille tarifaire** : six modèles Claude, page Pricing d'Anthropic relevée le 2026-12-27, cache et palier long de Haiku 5.5
  compris, convertis au taux de référence de la BCE du 2026-12-24 (1 € = 1,0695 $). Taux et tarifs se règlent.
- **Pont avec l'étape 74** : `GrapheAgentReflexif(..., budget=...)` réserve chaque action et chaque appel du modèle local avant de
  les jouer. Une action refusée est un échec `BUDGET_REFUSE` : la réflexion cherche un repli moins cher. La trace porte la tête
  du journal de budget. `session.agent(nom).outil(...)` bâtit un outil qui bascule seul sur le GPU local.
- **Outil MCP `gouverner_budget_agent(mode, contenu_json)`**, le trente-huitième : `ouvrir`, `reserver`, `regulariser`, `annuler`,
  `executer`, `etat`, `prouver`, `verifier`, `fermer`. `executer_agent_reflexif` accepte `budget`.
- **Commande** `python -m src.gouverneur_budget_agent` : `--demo`, `--verifier`, `--banc`.
- **`tests/test_gouverneur_budget_agent.py`** : 149 tests. Seize fils se disputent cent places : cent accords, pas un de plus.
  Z3 est comparé à un calcul exhaustif sur 2 000 demandes tirées au hasard. Chaque champ de chaque ligne du journal est altéré un
  à un, et vu. Quarante-quatre garde-fous retirés un à un : quarante-trois font échouer un test, le dernier est redondant.

### Modifié

- `src/graphe_agent_reflexif.py` : paramètre et option `budget`, cause d'échec `BUDGET_REFUSE`. Sans budget, rien ne change.
- `src/mcp_usine_gnj.py` : version 1.66, 38 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang
  d'un outil suivent. `tests/conftest.py` : clé du budget temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 200 essais par ligne, trois
passes, serveur local simulé : c'est la décision qui est mesurée, pas l'appel du modèle.

| Opération | Médiane | P95 |
|---|---:|---:|
| Réserver, preuve Z3 et ligne de journal comprises | 1,10 à 1,13 ms | 1,3 à 1,9 ms |
| dont preuve Z3 seule | 0,95 à 0,97 ms | 1,1 à 1,6 ms |
| Réserver avec bascule sur le modèle local | 1,01 à 1,03 ms | 1,2 à 1,8 ms |
| Régulariser | 0,08 ms | 0,09 à 0,13 ms |
| Rejouer un journal de 411 lignes, sans Z3 (un essai par passe) | 23 à 33 ms | |

- Démonstration simulée, trente appels identiques à Opus 5.6 (3 000 tokens d'entrée, 900 de sortie), plafond de 0,50 € : seize
  sur le cloud, puis quatorze en local ; 0,4488 € dépensés contre 0,8415 € sans gouverneur.
- Bascule essayée sur le vrai llama-server (Qwen2.5-Coder-7B, RX 6700 XT, un essai, partie cloud simulée) : trois réponses locales,
  520 à 669 ms de calcul lus dans `timings`, 0,00 €.
- Les tests ont trouvé un défaut avant livraison : un `usage` au format inconnu laissait la réservation ouverte. Corrigé.

Suite complète : 5 751 tests, 5 739 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur quatre processus.
Dix tests de durée d'autres modules, rouges sous cette charge, sont verts rejoués seuls.

### Limites

- « 0 % de dépassement » vaut tant qu'un appel respecte ses bornes. L'API tient `max_tokens` ; l'entrée est bornée à un token
  par octet, hypothèse prudente, hors définitions d'outils : fournir alors `entree_max`. Un appel qui dépasse est compté en entier
  et listé dans `depassements` ; plafond crevé, plus rien n'est accordé.
- Aucun fournisseur cloud n'est branché dans le dépôt : l'hôte fournit l'appel, ou suit la route rendue par l'outil MCP. Le compte
  en euros n'a pas été rapproché d'une vraie facture.
- Prix hors taxes, au taux de change donné. Mode rapide, résidence des données et contrats particuliers : passer `tarifs`.
  L'électricité du poste n'est pas comptée dans les 0,00 €.
- Après la bascule, c'est un modèle de 7 milliards de paramètres qui répond : `route` et `modele` le disent, à l'hôte d'en juger.
- Une session vit en mémoire et disparaît avec le serveur MCP ; seul le journal, s'il a été gardé, permet de la reprendre.
- Un outil qui appelle un modèle payant sans passer par la session échappe au compte en euros.
- HMAC est symétrique : qui détient la clé peut fabriquer un journal.

## [1.65.0] — 2026-12-27 · Mémoire de travail d'un agent, résumé certifié

Étape 76, troisième du Cycle II : **76 / 86 étapes**.

### Ajouté

- **`src/memoire_travail_agent.py`** : une session longue tient dans un petit contexte, et Z3 prouve qu'aucun fait critique n'y
  manque avant que le résumé ne remplace l'historique. Sans modèle par défaut, 0 token cloud ; dépendances : la
  bibliothèque standard et `z3-solver`.
  1. **Classement.** Une étape est `CRITIQUE` si elle porte une contrainte, une décision, un montant ou un identifiant, ou si
     l'hôte l'a épinglée ; sinon `CONTEXTUEL`. Le fait est gardé mot pour mot : la ligne ou la phrase entière, ou l'objet JSON
     qui le porte, nombres écrits comme à la source. Des journaux, traces de pile et code, seuls sortent les montants et les
     identifiants précédés de leur nom.
  2. **Fenêtre et épisodes.** Les cinq dernières étapes restent brutes, au caractère près. Les plus anciennes forment des
     épisodes ; au-delà de trois d'un même niveau, les plus vieux fusionnent au niveau supérieur. Un fait répété n'est écrit
     qu'une fois, avec les rangs de toutes ses étapes et qui l'a dit.
  3. **Traçabilité.** L'empreinte SHA-256 d'un épisode couvre celles de ses étapes sources. Chaque compression adoptée rend un
     certificat chaîné, signé HMAC-SHA256, sans contenu ; `rappeler` rend l'étape d'origine.
  4. **`VerifierRetentionCritiqueZ3`.** Le texte final est relu, puis confronté aux étapes d'origine : tous les faits critiques
     présents, aucun altéré ni ajouté, chaque étape couverte une seule fois, budget tenu, fenêtre comprise. UNSAT, on adopte ;
     SAT, on refuse, le fait perdu est nommé et la mémoire garde son état d'avant. Python refait le contrôle ; un désaccord ou
     un doute refusent.
  5. **Modèle local, facultatif** (`resumeur="local"`, llama-server Vulkan sur 127.0.0.1:8080). Il résume le contexte sans voir
     les faits critiques ; sa phrase est jetée si elle porte un nombre absent des lignes sources, une contrainte, une
     décision, un montant ou un identifiant. Éteint ou infidèle, le résumé extractif reste.
- **Pont avec l'étape 74** : `GrapheAgentReflexif(..., memoire=...)` inscrit chaque mission (objectif, actions, résultats, échecs)
  et complète les données de la suivante par les valeurs déjà connues. Une mémoire pleine refuse avant toute action.
- **Outil MCP `gerer_memoire_travail(mode, contenu_json)`**, le trente-septième : `compresser`, `rappeler`, `prouver` (juge aussi un
  résumé écrit ailleurs), `verifier`, `oublier`. Les étapes viennent d'une session nommée, d'un fichier JSON Lines du dépôt ou
  de l'appel. `executer_agent_reflexif` accepte `session` et y inscrit ses missions.
- **Commande** `python -m src.memoire_travail_agent` : `--demo`, `--compresser`, `--banc`.
- **`tests/test_memoire_travail_agent.py`** : 171 tests. Les faits semés dans les sessions sont relevés à l'écriture, sans passer
  par le classement ; chaque fait retiré un à un est refusé et nommé ; 300 altérations d'un caractère au hasard sont toutes
  refusées. Quarante-sept garde-fous retirés un à un : quarante-six font échouer un test, le dernier est redondant.

### Modifié

- `src/graphe_agent_reflexif.py` : paramètre `memoire` et option `session`. Sans eux, rien ne change.
- `src/mcp_usine_gnj.py` : version 1.65, 37 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang
  d'un outil suivent. `tests/conftest.py` : clé de la mémoire temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; session d'exemple de 60 étapes,
30 essais par ligne, trois passes.

| Opération | Médiane | P95 |
|---|---:|---:|
| Lecture et classement des 60 étapes (63 000 caractères), secrets masqués | 41,7 ms | 42,4 à 46,5 ms |
| Première compression des étapes classées, preuve et certificat compris | 10,3 ms | 10,7 à 12,6 ms |
| Une étape de plus, puis nouvelle compression | 5,8 ms | 6,3 à 7,5 ms |
| Preuve Z3 seule | 4,4 ms | 4,7 à 5,8 ms |

| Session de 60 étapes | Tokens estimés | Réduction | Verdict |
|---|---:|---:|---|
| Session d'exemple, fabriquée (contrôle de factures) | 15 874 → 2 364 | 85,1 % | certifiée |
| Extraits réels du dépôt : code et historique Git | 40 659 → 4 321 | 89,4 % | certifiée |
| Extraits réels du dépôt : code, historique Git et procédures internes | 33 064 → 5 084 | 84,6 % | refusée, budget dépassé de 125 tokens |

- Les 85 % se comptent sur tout le contexte, fenêtre brute comprise. Compté avec le tokenizer de Qwen2.5-Coder au lieu de la
  règle des quatre caractères, l'exemple passe de 36 354 à 5 094 tokens, soit 86,0 %.
- Avec Qwen2.5-Coder-7B sur la RX 6700 XT pour résumer les épisodes : 10,7 s pour la première compression (un essai), les cinq
  phrases admises, 85,4 %.
- Un tirage au hasard de montants et d'identifiants a trouvé deux pertes silencieuses que les tests ne voyaient pas (une ligne
  finie par « ; » prise pour du code, « réf. » prise pour une fin de phrase). Corrigées ; plus de 350 000 tirages depuis, aucune perte.

Suite complète : 5 602 tests, 5 590 passés et 12 ignorés (sans `optuna` ni llama-server local ; un test de latence
voisin, rouge sous charge, est vert rejoué seul), répartis sur plusieurs processus.

### Limites

- La preuve porte sur ce que le classement a jugé critique. Une consigne sans aucun mot d'obligation (« réponds en anglais »)
  passe pour du contexte : l'épingler. Les dates seules, les chemins et les noms propres ne sont pas des faits critiques.
- Une session dense en règles et en montants peut ne pas atteindre 85 % : la compression est alors refusée, l'historique reste
  brut, et `plancher_jetons` dit ce qui est atteignable.
- Aucune vraie session d'agent de plus de cinquante étapes n'a encore été mesurée : les extraits réels sont assemblés.
- La réduction porte sur le contexte. Les étapes brutes restent en mémoire vive, et une session du serveur MCP disparaît avec
  lui.
- HMAC est symétrique : qui détient la clé peut sceller un faux ; les étapes d'origine le démentent.

## [1.64.0] — 2026-12-27 · Passerelle MCP et agent à agent signée

Étape 75, deuxième du Cycle II : **75 / 86 étapes**.

### Ajouté

- **`src/passerelle_mcp_a2a.py`** : un agent appelle un outil MCP ou un autre agent par la même porte. Aucun modèle, 0 token
  cloud ; dépendances : la bibliothèque standard, `z3-solver`, le SDK `mcp` et `jsonschema`, qu'il apporte.
  1. **Registre et découverte.** Fonctions Python, serveur MCP en processus, commande stdio ou adresse HTTP, joints par le
     client du SDK officiel. Chaque outil porte un schéma typé, une empreinte et un niveau : `lecture`, `ecriture` ou
     `critique`. L'hôte fixe le niveau, critique s'il ne dit rien ; les annotations du serveur peuvent le durcir, jamais
     l'adoucir. Une définition qui change suspend l'outil jusqu'à approbation, même après un retrait. Les schémas reçus
     n'ouvrent aucune connexion, et leurs expressions régulières ne sont pas exécutées.
  2. **Message signé.** `id_message, emetteur, destinataire, intention, charge_utile, horodatage, nonce, signature_hmac`.
     HMAC-SHA256 sur les sept autres champs, avec une clé par agent dérivée de la clé maîtresse : aucun ne signe pour un
     autre. `generation` révoque une clé.
  3. **Rejets avant la preuve.** Non signé, émetteur inconnu, altéré, périmé, daté du futur, rejoué. Le nonce est retenu tant
     que le message serait frais, avec un quota par émetteur ; il est consommé même si la preuve refuse ensuite.
  4. **`VerifierAutorisationA2A`.** Avant tout routage : capacité détenue, destinataire sur liste blanche, risque sous le
     plafond de la session. UNSAT, on route ; SAT, refus motivé. Python refait le contrôle ; un désaccord ou un doute
     refusent. L'anti-rejeu est prouvé pour toute durée de vie, toute dérive et tout redémarrage ; chacune des six règles
     est nécessaire.
  5. **Appels en chaîne.** Un agent appelé hérite du plafond de son appelant, sans pouvoir le relever ; quatre appels
     imbriqués au plus.
  6. **Pont avec l'étape 74.** `outils_pour_graphe` donne à un `GrapheAgentReflexif` les outils que ses capacités permettent ;
     `enregistrer_graphe` fait d'un graphe un agent à qui l'on confie une mission.
  7. **Journal.** Un reçu chaîné SHA-256 et signé par message authentique, sans données. Les messages rejetés avant la preuve
     sont comptés, pas inscrits : ils ne peuvent pas chasser les reçus.
- **Outil MCP `router_message_a2a(mode, contenu_json)`**, le trente-sixième : `decouvrir`, `router`, `prouver`, `verifier`. Sans
  configuration, il joint les treize lectures de l'usine ; l'hôte déclare serveurs, agents et plafond dans
  `$USINE_A2A_CONFIG`. L'appelant peut abaisser le plafond, pas le relever.
- **Commande** `python -m src.passerelle_mcp_a2a` : `--demo`, `--protocole`, `--prouver`, `--verifier`, `--cle-agent`, `--banc`.
- **`tests/test_passerelle_mcp_a2a.py`** : 181 tests, dont 600 autorisations tirées au hasard face à un oracle
  indépendant, 15 000 présentations de messages sous une horloge capricieuse, et de vrais serveurs MCP en processus, en
  stdio et en HTTP. Cinquante et un garde-fous retirés un à un : chacun fait échouer un test.

### Modifié

- `src/graphe_agent_reflexif.py` : `charger_cle` accepte d'autres noms de variables et de fichier, pour servir aux deux étapes.
- `src/mcp_usine_gnj.py` : version 1.64, 36 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le rang
  d'un outil suivent. `tests/conftest.py` : clé de la passerelle temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 500 essais par ligne, trois passes
concordantes, destinataires immédiats.

| Opération | Médiane | P95 |
|---|---:|---:|
| Recherche parmi 501 outils | 0,34 ms | 0,36 à 0,39 ms |
| Inscription d'un serveur local d'un outil, puis retrait | 0,85 ms | 0,89 à 1,10 ms |
| Appel d'un outil local : message, signature, preuve, reçu | 0,54 ms | 0,58 à 0,59 ms |
| Échange entre deux agents, dont un appel imbriqué (deux routages) | 1,07 ms | 1,13 à 1,41 ms |
| Refus par Z3 | 0,99 ms | 1,07 à 1,11 ms |
| Rejet d'un message altéré ou rejoué, déjà lu | 0,01 ms | 0,01 ms |

- Vrai serveur MCP en stdio : 1,8 ms par appel en médiane (200 appels), mais 1,6 s pour le lancer et découvrir ses outils. En
  HTTP sur le même poste : 2,2 ms par appel (100 appels). Le budget de 2 ms vaut pour la passerelle, pas pour le serveur
  d'en face. Aucun serveur sur une autre machine n'a été mesuré.

Suite complète : 5 431 tests, 5 419 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur plusieurs
processus.

### Limites

- HMAC est symétrique : la passerelle connaît toutes les clés, doit rester chez l'hôte, et elle seule vérifie.
- Le cache de nonces est en mémoire. Un redémarrage est couvert si l'horloge du poste ne recule pas entre-temps ; deux
  passerelles actives sur la même clé ne partagent pas leur cache.
- Aucune avance d'horloge n'est admise par défaut (`derive_ms=0`). En admettre une repousse d'autant le premier message accepté
  après un démarrage : sans cela, un message daté du futur pourrait resservir.
- Le protocole prouvé est un modèle des règles, pas le code ; les tests relient les deux.
- Plafond et profondeur hérités suivent le fil d'exécution : un agent qui ouvre ses propres fils, ou un serveur distant, les
  perd.
- Un serveur HTTP qui demande une authentification se déclare en Python, par un transport du SDK, pas dans le fichier.

## [1.63.0] — 2026-12-27 · Graphe d'états agentique et boucle réflexive

Étape 74, première du Cycle II « L'Ère des Agents IA Gouvernés & Frontière » (étapes 74 à 86) : **74 / 86 étapes**.

### Ajouté

- **`src/graphe_agent_reflexif.py`** : un agent qui planifie, exécute, observe, se corrige, et s'arrête. Sans modèle par
  défaut, 0 token cloud ; dépendances : la bibliothèque standard et `z3-solver`.
  1. **Machine à états.** `PLANIFIER → EXECUTER → OBSERVER → TERMINE`, un seul retour en arrière par `REFLECHIR`, et
     `ECHEC_BORNE` atteignable de partout. `EtatAgent` est immuable ; arguments et résultats y sont gardés en JSON, hors
     d'atteinte des outils.
  2. **Boucle réflexive.** Neuf constats (outil inconnu, arguments, erreur, délai, résultat illisible, incomplet ou
     incohérent, mission incomplète ou incohérente). `DiagnosticReflexion` dit la cause et la correction : nom ou arguments
     corrigés sans perte, variante, repli, outil qui couvre le champ manquant. Une action réussie n'est pas rejouée.
  3. **Modèle local, facultatif** (`reflexion="local"`, llama-server Vulkan sur 127.0.0.1:8080). Sortie contrainte aux
     outils admis ; il ne voit jamais les résultats, et un message d'erreur qui ressemble à une consigne lui est retiré.
     Éteint, muet ou hors budget, les règles prennent la main.
  4. **`VerifierTransitionZ3`.** Le protocole, prouvé pour tout nombre d'itérations et tout budget : compteur borné,
     budget tenu, mesure strictement décroissante (arrêt en 4 × max + 4 transitions au plus), aucune action en échec
     rejouée ; chacune des cinq règles est nécessaire. Puis chaque transition, avant d'être franchie, pour tout coût entre
     zéro et la réserve : UNSAT, aucun contre-exemple ; SAT, refus motivé. Python refait le contrôle ; un désaccord ou un
     doute refusent.
  5. **Trace.** Un maillon SHA-256 par transition, l'ensemble scellé SHA-256 et signé HMAC-SHA256. `verifier_trace` la
     rejoue sans Z3 : une trace rescellée mais incohérente est refusée. Elle porte des empreintes, pas les données.
  6. **Mesures.** Latence par transition, taux de convergence, réflexions, issues Z3 : par mission et par graphe.
- **Outil MCP `executer_agent_reflexif(mode, contenu_json)`**, le trente-cinquième. `executer` enchaîne les treize lectures
  de l'usine ; `prouver` dit si une reprise est permise, pour une boucle menée ailleurs ; `verifier` contrôle une trace.
- **Commande** `python -m src.graphe_agent_reflexif` : `--demo`, `--protocole`, `--prouver`, `--verifier`, `--banc`.
- **`tests/test_graphe_agent_reflexif.py`** : 198 tests, dont 400 transitions tirées au hasard face à un oracle indépendant,
  160 missions aux outils capricieux qui comptent eux-mêmes leurs appels, et 27 traces retouchées puis rescellées.
  Quarante-cinq garde-fous retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.63, 35 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : clé des traces temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 200 missions par ligne, outils
d'essai immédiats, trois passes concordantes.

| Mission | Transitions | Mission, médiane | P95 | Transition, médiane | P95 |
|---|---:|---:|---:|---:|---:|
| Directe | 3 | 2,9 ms | 3,1 ms | 0,9 ms | 1,0 ms |
| Corrigée une fois | 7 | 7,9 ms | 8,5 ms | 0,9 ms | 1,9 ms |
| Arrêtée après cinq reprises | 24 | 31,6 ms | 33,2 ms | 1,0 ms | 2,3 ms |

- Z3 prend un peu plus de 80 % de ce temps. Preuve du protocole : 11 ms, une fois par processus. Vérifier une trace de
  sept transitions : 0,3 ms.
- Modèle local réel (Qwen2.5-Coder-7B Q4 sur RX 6700 XT), trois missions d'essai : trois convergent, en 1,7 à 3,6 s. C'est
  un essai de fonctionnement, pas un taux de réussite.

Suite complète : 5 250 tests, 5 238 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur plusieurs
processus.

### Limites

- Le protocole prouvé est un modèle des règles, pas le code ; les tests relient les deux.
- La preuve de budget suppose qu'un outil ne dépense pas plus que son `cout_max`. S'il ment, la dépense a eu lieu et l'agent
  s'arrête à la transition suivante.
- L'anti-boucle compare l'outil et ses arguments, valeurs par défaut comprises ; un outil peut échouer de même avec d'autres
  arguments, et c'est alors la borne d'itérations qui arrête.
- Un outil qui ne rend jamais la main bloque l'agent : à lui de porter son délai.

## [1.62.0] — 2026-12-25 · Cerbère

Étape 73, Travail XII et dernier des 12 Travaux d'Hercule (étapes 62 à 73) : **73 / 73 étapes accomplies — Les 12
Travaux d'Hercule 100 % achevés**.

### Ajouté

- **`src/cerbere_chaos_resurrection.py`** : pannes provoquées dans un bac à sable, puis résurrection à froid prouvée.
  Déterministe à graine égale (sauf les durées), sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et
  `z3-solver`. Points de reprise de l'étape 68, langage de règles et solveur de l'étape 72.
  1. **Campagnes.** `PanneSimulee` et `CampagneChaosCerbere`, immuables : cinq genres, quatorze variantes, ensemble ou en
     cascade. Base SQLite et points de reprise sont vraiment abîmés ; GPU, VRAM et réseau sont des doublures.
  2. **Pendant la panne.** Calcul sur processeur, mode hors ligne, lectures servies par le dernier point de reprise,
     écritures suspendues. Tout message qui sort est caviardé, puis relu sans se fier au caviardage.
  3. **Résurrection.** Depuis le disque seul, survivant arrêté : ancienne base en quarantaine, base neuve écrite à côté,
     relue, mise en place d'un geste. Coupée à n'importe quel point, elle se relance.
  4. **`MoniteurInvariantsZ3`.** Neuf règles prouvées pour toutes les combinaisons de pannes, chacune nécessaire. Puis,
     par campagne : `ETAT_IDENTIQUE`, `AUCUNE_CONTAMINATION`, `RPO_NUL`, `DISPONIBILITE_SOUVERAINE`, `AUCUNE_FUITE`.
     Python refait chaque contrôle ; un désaccord, un doute ou des faits contradictoires refusent.
  5. **`CertificatResurrectionCerbere`** : RTO, RPO, réflexes, théorèmes, sceau SHA-256 et HMAC-SHA256. Un refus est
     scellé aussi. La vérification se passe de Z3 et contrôle que le statut suit des faits inscrits.
- **Outil MCP `eprouver_chaos_cerbere(mode, contenu_json)`**, le trente-quatrième : `complet`, `cible`, `verifier`.
- **Commande** `python -m src.cerbere_chaos_resurrection` : `--complet`, `--cible`, `--verifier`, `--protocole`, `--banc`.
- **`tests/test_cerbere_chaos_resurrection.py`** : 196 tests. Un vrai processus est tué par le système à quatre moments
  de son écriture, puis relevé depuis un autre ; soixante campagnes tirées au hasard ; huit restaurations falsifiées,
  chacune refusée pour le bon motif. Trente-deux garde-fous retirés un à un : chacun fait échouer un test.

### Corrigé

- **CI, « Fumée de la pile de production »**, rouge par intermittence (tag v1.56.0, `main` en v1.60.0) : `caddy` restait
  `created`, sortie 128, l'API et l'indexeur étant sains. Les machines GitHub tournent sous Docker 28.0.4, qui refuse de
  lancer un conteneur quand le pont réseau met plus de 200 ms à s'ouvrir (moby#49661, corrigé en 28.1.0). Le job réessaie
  une fois, seulement si Docker a refusé un lancement, et publie la raison en avertissement ; l'annotation d'échec donne
  aussi `.State.Error`. Toute autre panne reste rouge du premier coup.
  La cause est déduite de la signature et de la version : le message exact des deux échecs n'a pas été lu (journaux sous
  authentification) et la course n'a pas été reproduite en local. L'étape a été éprouvée sur un vrai refus de Docker
  28.0.4, port 80 occupé puis rendu.
- `DEPLOIEMENT.md` : Docker 28.1 ou plus récent.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.62, 34 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : clé des certificats temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 100 campagnes à cinq pannes
par ligne (60 à soixante-quatre transactions), graine et variantes différentes à chacune.

| Transactions acquises | Déroulement | RTO, médiane | RTO, P95 | Campagne, médiane | Campagne, P95 |
|---:|---|---:|---:|---:|---:|
| 4 | simultané | 7,7 ms | 19,0 ms | 62,6 ms | 92,7 ms |
| 4 | cascade | 12,2 ms | 16,5 ms | 69,9 ms | 86,9 ms |
| 16 | simultané | 9,0 ms | 27,7 ms | 83,1 ms | 173,7 ms |
| 16 | cascade | 14,2 ms | 19,3 ms | 93,2 ms | 113,9 ms |
| 64 | simultané | 13,9 ms | 48,5 ms | 168,3 ms | 350,6 ms |
| 64 | cascade | 23,1 ms | 31,4 ms | 188,4 ms | 215,8 ms |

- Budget de 25 ms tenu pour le RTO médian. Le P95 le dépasse à seize transactions (27,7 ms) et à soixante-quatre
  (48,5 ms). Le temps d'une campagne passe surtout en ouvertures de fichiers.

Suite complète : 5 052 tests, 5 040 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur plusieurs
processus ; trois tests de latence, trop lents sous cette
charge, ont été rejoués seuls.

### Limites

- Le certificat vaut pour un service d'essai de quelques dizaines de fiches, pas pour la production.
- Le RTO part de la relance : ni démarrage de Python, ni chargement de Z3, ni détection de la panne.
- RPO nul pour les transactions acquises ; celle qui était en cours est rejouée. La disponibilité est celle des lectures.
- Le protocole prouvé est un modèle des règles ; les tests le relient au code.
- Perdre à la fois les deux exemplaires des points de reprise est hors campagne.
- HMAC est symétrique : qui détient la clé peut fabriquer un certificat.

## [1.61.0] — 2026-12-25 · Les Pommes d'or des Hespérides

Étape 72, Travail XI des 12 Travaux d'Hercule (étapes 62 à 73) : **72/73 étapes accomplies — Travail XI :
Les Pommes d'or des Hespérides**.

### Ajouté

- **`src/hesperides_forge_benchmarks.py`** : benchmarks pièges tirés des angles morts vus en production. Déterministe,
  sans modèle, 0 token cloud ; dépendances : la bibliothèque standard, et `z3-solver` pour certifier seulement.
  1. **Entrées.** `AngleMortDetecte` (famille, au besoin mutation et valeur observées) ou lignes de journal, classées
     d'après leurs mots ; une ligne inclassable est ignorée et comptée. Leur texte ne sort ni dans les cas ni dans le
     rapport.
  2. **Synthèse.** Quatre familles, seize mutations, chacune dans les deux sens. Tirage en SHA-256 : mêmes angles, même
     graine, même batterie d'une machine à l'autre. Doublons écartés par empreinte.
  3. **Preuve.** `SCENARIO_COHERENT`, `VERITE_CONFORME`, `VERDICT_UNIQUE`, en deux questions à Z3. Python rejoue chaque
     modèle ; un désaccord ou un délai dépassé rejette. Un rejet nomme les règles en cause.
  4. **Évaluation.** La cible ne reçoit que le texte, la question et les réponses admises. Une panne, un silence ou une
     réponse illisible sont des échecs du cas ; mordre au leurre est compté à part.
  5. **`RapportBenchmarkHesperides`** : taux par famille, score plancher, angles morts résiduels à réinjecter, sceau
     SHA-256 et HMAC-SHA256, vérifiable sans Z3.
- **Outil MCP `forger_benchmark_hesperides(mode, contenu_json)`**, le trente-troisième : `forger` rend les énoncés et le
  rapport de la batterie, `evaluer` note des réponses, `verifier` contrôle un rapport. Rien n'est gardé entre deux
  appels : la batterie est reforgée à l'identique.
- **Commande** `python -m src.hesperides_forge_benchmarks` : `--forger`, `--evaluer`, `--verifier`, `--banc`.
- **`tests/test_hesperides_forge_benchmarks.py`** : 213 tests. Un lecteur qui ne voit que le texte retrouve la
  vérité de plus de cinq cents cas ; aucune recette (premier nombre, maximum, toujours la même réponse) n'atteint 75 %
  dans une famille ; chaque piège privé de la phrase qui tranche est rejeté pour ambiguïté. Quarante garde-fous retirés
  un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.61, 33 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : clé des rapports temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 200 suites par ligne, graine
différente à chacune, cible témoin instantanée.

| Cas par suite | Suite complète, médiane | P95 | Synthèse | Preuve Z3 | Exécution et sceau |
|---:|---:|---:|---:|---:|---:|
| 8 | 7,5 ms | 8,9 ms | 1,0 ms | 6,2 ms | 0,3 ms |
| 16 | 14,9 ms | 18,5 ms | 1,9 ms | 12,5 ms | 0,5 ms |
| 32 | 29,5 ms | 35,4 ms | 3,6 ms | 25,1 ms | 0,8 ms |

- Budget de 20 ms tenu jusqu'à seize cas (une mutation de chaque) ; au-delà, compter moins d'une milliseconde par cas.

Suite complète : 4 856 tests, 4 844 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis
sur plusieurs processus ; onze tests de latence, trop lents sous cette charge, ont été rejoués seuls.

### Limites

- Z3 prouve les règles formelles, pas la phrase. Texte et règles sortent du même tirage et les tests éprouvent leur
  accord ; pour un cas écrit à la main (`integrer`), rien ne le garantit.
- Seize gabarits : un agent peut les apprendre. Un score parfait ne vaut que pour ces pièges-là.
- Qui connaît les angles, la graine et le code peut recalculer les réponses : changer de graine à chaque campagne.
- HMAC est symétrique : qui détient la clé peut fabriquer un rapport.
- Une cible qui ne rend jamais la main bloque l'évaluation.
- Aucun module n'alimente encore la forge de lui-même : les angles morts lui sont remis à la main.

## [1.60.0] — 2026-12-25 · Les Bœufs de Géryon

Étape 71, Travail X des 12 Travaux d'Hercule (étapes 62 à 73) : **71/73 étapes accomplies — Travail X :
Les Bœufs de Géryon**.

### Ajouté

- **`src/geryon_consensus_federe.py`** : consensus entre plusieurs nœuds sur un même état. Déterministe, sans modèle,
  0 token cloud ; dépendances : la bibliothèque standard, et `z3-solver` pour certifier seulement.
  1. **Votes.** `VoteNoeud(noeud, epoque, empreinte_etat, signature)`, HMAC-SHA256 sous une clé propre au nœud, dérivée
     de celle de la fédération. Le nom de la fédération, le nœud et l'époque sont signés.
  2. **Preuve.** `QUORUM_STRICT`, `SANS_DOUBLE_VOTE`, `SIGNATAIRES_LEGITIMES`, `PROPOSITION_UNIQUE` ; en cas de refus,
     `AUCUN_QUORUM`. Python tranche de son côté ; un désaccord ou un délai dépassé refuse.
  3. **Quorum** en nombre et en poids, sur tous les inscrits, quarantaine comprise : majorité stricte, ou un seuil de
     2/3 à 1.
  4. **Quarantaine** durable pour un double vote ou un état contraire au consensus, que seul le nœud a pu signer. Une
     signature fausse ou une époque périmée n'écartent que le vote : n'importe qui peut en envoyer au nom d'un autre.
  5. **`CertificatConsensusGeryon`**, vérifiable hors ligne : empreinte, sceau, signature de chaque nœud, compte refait.
     Les mêmes votes, dans n'importe quel ordre, font le même certificat.
- **Outil MCP `synchroniser_consensus_geryon(mode, contenu_json)`**, le trente-deuxième : `resoudre` et `verifier`, JSON
  compact. Il ne signe aucun vote et ne laisse choisir ni les nœuds ni le seuil. La dernière époque et la quarantaine
  sont gardées, signées, d'un appel à l'autre.
- **Commande** `python -m src.geryon_consensus_federe` : `--cle-noeud`, `--voter`, `--verifier`, `--lever`, `--banc`.
- **`tests/test_geryon_consensus_federe.py`** : 183 tests. Quatre attaques contre trois à sept nœuds, chacun hostile à
  son tour ; toutes les combinaisons de six conduites à trois et quatre nœuds confrontées à un oracle ; dix décisions
  malhonnêtes soumises à la preuve, toutes réfutées ; chaque caractère d'un certificat remplacé. Vingt-sept garde-fous
  retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.60, 32 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : dossier de la fédération temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; 300 cycles, un nœud byzantin
à chacun (état falsifié, signature corrompue, double vote, époque rejouée, à tour de rôle), toujours seul écarté.

| Nœuds | Cycle complet, médiane | P95 | Vérification hors ligne, médiane |
|---:|---:|---:|---:|
| 3 | 3,2 ms | 4,3 ms | 0,14 ms |
| 5 | 4,8 à 5,0 ms | 6,6 à 8,2 ms | 0,17 ms |
| 7 | 6,6 ms | 11,3 ms | 0,21 ms |

- Budget de 15 ms tenu jusqu'à sept nœuds. La preuve croît avec leur nombre : environ 0,17 s à 64, le maximum.

Suite complète : 4 643 tests, 4 631 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur
plusieurs processus ; quatre tests de latence, trop lents sous cette charge, ont été rejoués seuls.

### Limites

- HMAC est symétrique : qui détient la clé de la fédération peut signer pour tous. Contre l'hôte lui-même, il faudrait
  des signatures asymétriques.
- Un seul orchestrateur par fédération : avec deux, un nœud qui signe deux états peut faire certifier les deux.
- Le consensus dit quel état la majorité a signé, pas qu'il est juste.
- La mémoire des époques est un fichier signé : le remplacer par une ancienne version, ou l'effacer, ne se voit pas.
- `cockpit_cerveau2`, `quantlab_daemon` et `revise_sup_worker` sont le registre par défaut ; aucun ne vote encore.

## [1.59.0] — 2026-12-25 · La Ceinture d'Hippolyte

Étape 70, Travail IX des 12 Travaux d'Hercule (étapes 62 à 73) : **70/73 étapes accomplies — Travail IX :
La Ceinture d'Hippolyte**.

### Ajouté

- **`src/hippolyte_passeport_crypto.py`** : passeport d'une chaîne de traitement, dictionnaire JSON qui se suffit à
  lui-même. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard, et `z3-solver` pour
  sceller seulement.
  1. **Chaînage.** `hash_maillon = sha256(hash_precedent, etape, empreinte_donnees, horodatage_monotone)`, champs séparés
     par un saut de ligne : accolés, deux maillons différents pouvaient donner le même hachage.
  2. **Preuve.** `COMPLETUDE`, `ORDRE_TEMPOREL_STRICT`, `SANS_ETAPE_INTERDITE`, `SANS_COURT_CIRCUIT`. Python tranche de
     son côté ; un désaccord ou un délai dépassé refuse. Rien n'est signé sans les quatre.
  3. **Vérification hors ligne**, sans réseau ni Z3 : chaîne recalculée, `hmac.compare_digest`, politique relue.
     `etapes_attendues` impose la politique du vérificateur, `rejouer_z3` refait la preuve.
- **Outil MCP `sceller_passeport_hippolyte(mode, contenu_json)`**, le trente et unième du serveur : `sceller` et
  `verifier`, JSON compact. La clé n'y entre ni n'en sort : `USINE_HIPPOLYTE_CLE`, ou un fichier hors du dépôt.
- **`tests/test_hippolyte_passeport_crypto.py`** : 173 tests. Chaque caractère d'un passeport remplacé puis supprimé ;
  les 1 365 suites d'au plus cinq étapes confrontées à un oracle ; faussaire sans la clé ; vérification par le seul
  fichier du module, réseau et Z3 coupés. Trente-huit garde-fous retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.59, 31 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : clé dans un dossier temporaire.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5 ; quatre étapes de 1 Ko, trois
passes du banc.

| Opération | Médiane | P95 |
|---|---:|---:|
| Quatre étapes enregistrées, preuve Z3 et signature | 2,0 ms | 2,1 à 3,2 ms |
| Vérification hors ligne depuis le JSON (1,9 Ko) | 0,11 ms | 0,12 à 0,17 ms |

- Budget de 15 ms tenu pour un passeport ordinaire. La preuve croît avec la longueur : 11 ms pour 16 étapes toutes
  obligatoires, environ 0,4 s pour 256, le maximum.
- **Défauts trouvés par les tests et corrigés** : la vérification échouait sous un compte sans dossier personnel, et la
  commande écrivait son JSON dans l'encodage de la console.

Suite complète : 4 460 tests, 4 448 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur
plusieurs processus ; sept tests de latence, trop lents sous cette charge, ont été rejoués seuls.

### Limites

- Le passeport prouve que la déclaration n'a pas changé, pas que les étapes ont eu lieu. Aucun module du dépôt n'en émet
  encore.
- HMAC est symétrique : qui peut vérifier peut aussi sceller. Pour convaincre un tiers contre l'émetteur, il faudrait une
  signature asymétrique.
- L'horodatage est un temps écoulé dans un processus ; `scelle_le` est l'heure du poste, non prouvée.

## [1.58.0] — 2026-12-24 · Les Juments de Diomède

Étape 69, Travail VIII des 12 Travaux d'Hercule (étapes 62 à 73) : **69/73 étapes accomplies — Travail VIII :
Les Juments de Diomède**.

### Ajouté

- **`src/diomede_cage_agents_tiers.py`** : cage d'exécution pour un agent, un plugin ou un outil MCP qu'on n'a pas écrit.
  Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard, `z3-solver`, `securite.py` et la
  sentinelle de l'étape 62.
  1. **Délégation.** L'hôte écrit un périmètre ; l'agent en demande une partie. Z3 cherche une action symbolique (outil,
     chemin, hôte quelconques) permise à tort : neuf théorèmes, dont `INCLUSION_STRICTE`, `SANS_IRREVERSIBLE` (outils
     interposés compris), `SANS_EXFILTRATION` et `CLOISONNEMENT` entre agents. Python tranche de son côté ; un désaccord
     refuse. L'automate de session est prouvé par récurrence, avec cinq gardes, chacune nécessaire.
  2. **Contrôle.** Chaque appel est inspecté avant exécution sur une copie : genre des arguments, détours de chemin, liens
     et jonctions, hôtes, commandes enchaînées, secrets, blocs encodés, cible lue dans un contenu tiers et absente du
     mandat, répétitions, débit, budgets d'appels, de tokens et de temps. Ce qui n'est pas reconnu est refusé.
  3. **Retour.** La réponse d'un outil est inspectée avant d'être rendue à l'agent : un secret est masqué et ferme les
     sorties, une consigne cachée est retirée et ne laisse que les lectures.
  4. **Gel.** Une faute grave ou l'accumulation de refus gèle l'agent ; `revoquer` aussi. Drapeau en mémoire sans attendre
     le verrou, processus rattachés tués, incident au journal chaîné SHA-256, marqueur sur le disque vu des autres
     processus. Descendants compris ; un résultat qui revient ensuite est retenu.
  5. **Sous-délégation** : strictement moins que le parent, sur le budget du parent, étiquettes communes.
- **Outil MCP `confiner_agent_diomede(mode, agent, contenu_json, options_json)`**, le trentième du serveur :
  `enregistrement`, `delegation`, `controle`, `resultat`, `revocation`, `audit`, `simulation`. Lever un gel n'y est pas :
  l'hôte le fait en ligne de commande.
- **`docs/architecture/ETAPE_69_JUMENTS_DIOMEDE.md`** : architecture, théorèmes, choix et limites.
- **`tests/test_diomede_cage_agents_tiers.py`** : 265 tests. Preuves confrontées à l'énumération de 200 périmètres tirés
  au hasard, sessions rejouées par un témoin indépendant, chemins et URL au hasard confrontés au système et à `urllib`,
  révocation en plein vol, sous concurrence et depuis un autre processus. Quatre-vingt-huit garde-fous retirés un à un :
  chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.58, 30 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : cages et journaux dans un dossier temporaire.
- `README.md` : feuille de route, compteur 69/73. `.gitignore` : `cages_diomede/`.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5, machine au repos. Journal et
marqueurs sur le disque, liens résolus ; trois passes du banc.

| Opération | Médiane | P95 |
|---|---:|---:|
| Contrôle d'un appel, URL ou identifiant | 0,10 à 0,12 ms | 0,12 à 0,16 ms |
| Contrôle d'un appel, chemin (liens suivis) | 0,37 à 0,38 ms | 0,41 à 0,47 ms |
| Contrôle d'un appel, texte de 1 Ko | 1,3 ms | 1,4 à 1,5 ms |
| Agent gelé en mémoire | 0,002 ms | 0,003 ms |
| Agent gelé et incident au journal SHA-256 | 0,05 ms | 0,06 ms |
| Marqueur de gel synchronisé sur le disque | 1,2 ms | 1,7 ms |
| Délégation, neuf théorèmes et journal | 4,0 à 4,1 ms | 4,6 à 5,1 ms |

- **Budgets** : contrôle sous 2 ms tenu en médiane jusqu'à 1 Ko de texte ; le coût croît avec la longueur, 17 ms à 20 Ko. Gel sous 1 ms tenu, incident inscrit compris ; sa trace durable sur le disque en demande 1,2. La première
  délégation d'un processus prend 46 ms de plus pour la preuve de l'automate.
- **Attaques** : 72 de synthèse, toutes refusées ; 22 usages ordinaires, tous admis. Elles ont été écrites avec le module :
  elles montrent qu'il fait ce qu'il dit, pas qu'il résiste à tout. Au hasard, 1,8 million de chemins et 3 millions
  d'URL : aucun admis hors de sa zone ou de ses hôtes.
- **Défauts trouvés et corrigés** : une clé collée à une lettre (« xsk-… ») échappait à `securite.py`, la cage la
  cherche maintenant elle-même ; en mémoire seule, une révocation qui croisait un enregistrement était perdue.

Suite complète : 4 287 tests, 4 275 passés et 12 ignorés (sans `optuna` ni llama-server local), répartis sur plusieurs
processus ; quatre tests de latence, trop lents sous cette charge, ont été rejoués seuls.

### Limites

- Un poste de contrôle, pas un bac à sable du système : un agent qui a un autre accès à la machine n'est pas retenu. Par
  MCP, l'outil décide et l'hôte exécute ; à lui de s'y tenir.
- La preuve porte sur le catalogue déclaré par l'hôte. Un outil dit `LECTURE` qui écrit la rend fausse.
- Une fonction Python en cours ne peut pas être tuée ; un processus rattaché, si.
- Injections, commandes et secrets sont reconnus par des motifs, qui en laissent passer.
- Aucun module du dépôt ne passe encore par la cage. `src/essaim_multi_agents.py`, cité par la consigne, n'existe pas.

## [1.57.0] — 2026-12-24 · Le Taureau crétois

Étape 68, Travail VII des 12 Travaux d'Hercule (étapes 62 à 73) : **68/73 étapes accomplies — Travail VII :
Le Taureau crétois**.

### Ajouté

- **`src/taureau_checkpoints_durables.py`** : points de reprise d'une exécution longue, avec preuve qu'une reprise ne
  saute aucune étape et ne rejoue aucun effet. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque
  standard et `z3-solver`.
  1. **Jalons.** Chaque étape finie est inscrite en deux exemplaires : un fichier avec l'état complet, mis en place par
     `os.replace`, et une ligne de journal synchronisée. Chaque pièce porte `hash_precedent`, `hash_courant` (SHA-256) et
     une signature HMAC-SHA-256 dont la clé est hors du dossier.
  2. **Effets.** Chaque étape déclare le sien : `AUCUN`, `IDEMPOTENT` (une clé stable lui est fournie) ou `UNIQUE`. Le
     départ d'une étape `UNIQUE` est inscrit dans deux journaux avant l'effet ; coupée avant son jalon, elle n'est pas
     relancée : la reprise s'arrête sur `EFFET_INCERTAIN`, et `constater`, `jalon` ou `abandon` tranchent.
  3. **Reprise.** Une pièce abîmée, falsifiée, déplacée, périmée ou venue d'une homonyme part en quarantaine. L'état est
     refait depuis le dernier jalon sain et le journal ; une étape acquise n'est pas refaite tant qu'un exemplaire est
     sain. Si les deux sont perdus, un calcul est refait et un effet unique bloque.
  4. **Preuves.** Le protocole d'écriture est prouvé une fois par processus, par récurrence, pour un arrêt ou un dégât à
     n'importe quel moment ; cinq gardes, et un contre-exemple dès qu'on en retire une. Puis chaque reprise est prouvée sur
     les faits relus : `MONOTONIE`, `CHAINAGE`, `SANS_SAUT`, `SANS_REJEU`, `ETAT_EXACT`, `ANCRAGE`.
- **Outil MCP `gerer_checkpoint_taureau(mode, execution, etape, contenu_json, options_json)`**, le vingt-neuvième du
  serveur : `creation`, `depart`, `jalon`, `abandon`, `reprise`, `verification`, `etat`, `simulation`. Un contenu où un
  secret est reconnu est refusé, car l'état est écrit en clair.
- **`docs/architecture/ETAPE_68_TAUREAU_CRETOIS.md`** : architecture, théorèmes, choix et limites.
- **`tests/test_taureau_checkpoints_durables.py`** : 219 tests. Arrêt à chacune de 21 étapes et à chacun des 7 moments
  d'écriture ; vingt processus tués par `os._exit` à la suite, dix autres tués de l'extérieur ; chaîne et signatures
  recalculées sans passer par le module. Quarante-six garde-fous retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.57, 29 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent. `tests/conftest.py` : jalons et clé de signature dans un dossier temporaire.
- `README.md` : feuille de route, compteur 68/73. `.gitignore` : `checkpoints_taureau/`.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5, machine au repos. Exécution de
200 étapes, une sur deux à effet unique ; trois passes du banc, médianes.

| Opération | État de 1 Ko | État de 100 Ko |
|---|---:|---:|
| Jalon, avec `fsync` | 1,7 ms | 2,1 à 2,8 ms |
| Jalon, sans `fsync` | 1,2 à 1,4 ms | 1,6 à 1,8 ms |
| Départ d'un effet unique, deux `fsync` | 1,0 ms | 1,0 à 1,2 ms |

| Reprise | 20 étapes | 200 étapes |
|---|---:|---:|
| Contrôle complet, preuve comprise | 7,6 à 9,0 ms | 31 à 40 ms |
| dont preuve Z3 | 1,4 à 1,6 ms | 8 à 11 ms |

- **Budget de 2 ms** : tenu en médiane par jalon jusqu'à quelques Ko d'état, pas à 100 Ko. Une étape à effet unique paie
  un départ et un jalon, soit environ 2,7 ms. La première reprise d'un processus prend 80 ms de plus pour la
  preuve du protocole.
- **Pannes et dégâts** : 1 500 suites tirées au hasard, de 12 étapes chacune, jusqu'à trois fichiers abîmés à la fois :
  aucun effet unique doublé, aucun état faux. 1 489 finissent, les effets douteux étant constatés au dehors ;
  11 s'arrêtent en disant pourquoi, toutes parmi les tirages qui abîment plusieurs fichiers.
- **Défauts trouvés et corrigés** : le jalon ne comptait que sur la synchronisation de son fichier, or Windows ne sait pas
  synchroniser un renommage ; la ligne de journal, synchronisée, fait maintenant foi. Deux journaux illisibles et un calcul
  perdu menaient à une impasse, trouvée en retirant une condition du module.
- **Longues exécutions** : rouvrir 1 000 étapes prend 85 ms, 5 000 étapes 410 ms (deuxième ouverture).

Suite complète : 4 022 tests, 4 010 passés et 12 ignorés (sans `optuna` ni llama-server local), en 4 min, répartis sur
quatre processus. Sous cette charge, deux tests de latence d'autres étapes (Augias, Hydre) dépassent leur budget ; rejoués
seuls, ils passent. `ruff` et `bandit` : aucun signalement sur les fichiers ajoutés, aucun nouveau sur
`src/mcp_usine_gnj.py`.

### Limites

- Après un arrêt pendant un effet unique, une vérification au dehors est nécessaire ; aucun programme ne peut s'en passer.
- Effacer ensemble les derniers jalons et la fin des deux journaux laisse un passé cohérent : seul `tete_attendue`, gardé
  ailleurs par l'appelant, le révèle.
- L'état est signé, pas chiffré ; l'API Python ne cherche pas les secrets, seul l'outil MCP le fait.
- La coupure de courant est simulée (fichiers non synchronisés perdus), pas provoquée.
- La reprise relit tout le journal : son coût croît avec le nombre d'étapes.
- Aucun module du dépôt n'utilise encore ces points de reprise. `src/memoire_episodique.py`, cité par la consigne,
  n'existe pas.

## [1.56.0] — 2026-12-24 · Oiseaux du lac Stymphale

Étape 67, Travail VI des 12 Travaux d'Hercule (étapes 62 à 73) : **67/73 étapes accomplies — Travail VI :
Les Oiseaux du lac Stymphale**.

### Ajouté

- **`src/stymphale_ordonnanceur_essaim.py`** : ordonnance une rafale de demandes sous des plafonds de créneaux, de VRAM,
  de cœurs et de tokens, et prouve que ces plafonds tiennent et que les demandes critiques avancent toujours.
  Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard et `z3-solver`.
  1. **Admission.** Une demande qui ne tiendrait pas même seule est `REFUSEE` avec l'écart exact. Sinon, un seau à jetons
     et une file bornée par niveau. Sans place, elle est `DIFFEREE` avec un rendez-vous ; dans le cas du seau, le jeton
     est retenu à son nom. Les rendez-vous sont étalés : l'essaim ne revient pas d'un bloc.
  2. **Coalescence.** Même espace, même opération, mêmes arguments qu'un travail en attente ou en cours : une seule
     exécution sert tout le monde. Une critique qui rejoint un travail d'arrière-plan lui donne son niveau.
  3. **Tour.** Priorité stricte entre `CRITIQUE_TEMPS_REEL`, `PRODUCTION`, `ANALYSE` et `ARRIERE_PLAN`, une part de chaque
     ressource réservée au critique, remblai seulement s'il ne retarde pas une tête bloquée, vieillissement d'un niveau
     après 30 s, préemption coopérative au profit du seul critique.
  4. **Disjoncteur.** Ouvert par cinq échecs de ressource d'affilée, avec sonde et repos doublé ; en surcharge, les deux
     niveaux bas sont renvoyés à plus tard. Le critique passe toujours.
  5. **Preuves.** La politique est prouvée une fois par jeu de limites, pour tous les états possibles (six théorèmes :
     quotas, réserve, remblai sans retard, progression et attente bornée du critique, progression de la production) ; une
     politique intenable empêche le démarrage et rend un contre-exemple. Puis chaque tour est vérifié avant tout
     lancement, à partir des exécutions en cours et non des compteurs ; au moindre doute, rien ne part.
  6. **Deux usages d'un même noyau** : `simuler` (temps virtuel, certificat SHA-256 reproductible) et `EssaimStymphale`
     (fils réels, bail, veilleur, fermeture propre).
- **Outil MCP `ordonnancer_essaim_stymphale(mode, demandes_json, options_json)`**, le vingt-huitième du serveur : `etat`,
  `simulation`, `verification`, `execution` d'un lot de treize outils de lecture. Les outils qui publient, écrivent un
  registre, agissent ou purgent n'y sont pas admis, et un appelant ne peut pas relever les limites d'une exécution.
- **`docs/architecture/ETAPE_67_OISEAUX_STYMPHALE.md`** : architecture, théorèmes, choix et limites.
- **`tests/test_stymphale_ordonnanceur_essaim.py`** : 141 tests. Un oracle rejoue le journal de 27 rafales (dont 24 aux
  limites tirées au hasard) sans passer par le module : occupation, ordre des files, retard des têtes. 512 fils
  simultanés. Trente-huit garde-fous du module retirés un à un : chacun fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.56, 28 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou le
  rang d'un outil suivent.
- `README.md` : feuille de route, compteur 67/73.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5, machine au repos. Douze rafales
de synthèse (quatre graines), 40 % de recherches partagées ; besoins et durées choisis pour le banc, pas mesurés.

| Rafale | Servies | Exécutions | Tour certifié, médiane | P95 | Admission, médiane |
|---|---:|---:|---:|---:|---:|
| 500 au même instant | 500 sur 500 | 304 à 322 | 0,32 à 0,35 ms | 0,60 à 0,65 ms | 0,02 ms |
| 500 en deux secondes | 500 sur 500 | 309 à 332 | 0,35 à 0,36 ms | 0,53 à 0,83 ms | 0,02 ms |
| 2 000 au même instant | 2 000 sur 2 000 | 1 195 à 1 208 | 0,33 à 0,35 ms | 0,57 à 0,65 ms | 0,02 ms |

- **Budget de 2 ms** : tenu en médiane et au P95, preuve Z3 comprise. Le pire tour, en général le premier, prend 1,7 à
  3,4 ms. La preuve de la politique coûte 58 ms, une fois par processus et par jeu de limites.
- **Plafonds** : jamais plus de 10 200 Mo sur 10 240 et de 8 créneaux. Lancées toutes ensemble, 500 demandes en auraient
  réclamé 721 000 à 817 000 Mo.
- **Temps total** : à 0,2 % au plus de la durée plancher (les tâches qui ne tiennent pas à deux sur la carte, mises bout à
  bout). L'attente médiane du critique va de 0,4 à 15 s, celle de la production de 25 à 135 s.
- **Fils réels** : 500 demandes pour 125 travaux distincts, 125 exécutions, toutes servies, en 0,11 à 0,13 s.
- **Défaut trouvé par le banc et corrigé** : les retours des demandes délestées étaient étalés sur l'attente totale ; la
  machine restait vide près de dix minutes. Un test le garde.

Suite complète : 3 803 tests, 3 791 passés et 12 ignorés (sans `optuna` ni llama-server local), en 4 min, répartis sur
quatre processus. Sous cette charge, trois tests de latence d'autres étapes dépassent leur budget ; rejoués seuls, ils
passent. `ruff` et `bandit` : aucun signalement sur les fichiers ajoutés, aucun nouveau sur `src/mcp_usine_gnj.py`.

### Limites

- Les besoins sont ceux que les demandes déclarent : le module compte la VRAM, il ne la mesure pas.
- Python n'interrompt pas un fil : une exécution au-delà de son bail rend une erreur à ses appelants et garde ses
  ressources. La preuve suppose que les exécutions finissent dans leur bail et respectent leurs tokens annoncés.
- La borne d'attente du critique exclut la famine, elle ne prédit pas l'attente (trois minutes au rang 0, par défaut).
- Un afflux critique continu au-delà de la réserve fait attendre les autres niveaux : c'est la priorité stricte.
- `attente_estimee_ms` est grossière et plutôt optimiste : erreur médiane de 4 à 17 s sur ces rafales.
- État en mémoire, un seul processus. Les appels directs aux autres outils MCP n'y passent pas, et aucun module du dépôt
  ne l'utilise encore : `src/essaim_multi_agents.py` et `src/routeur_souverain.py`, cités par la consigne, n'existent pas.

## [1.55.0] — 2026-12-24 · Écuries d'Augias

Étape 66, Travail V des 12 Travaux d'Hercule (étapes 62 à 73) : **66/73 étapes accomplies — Travail V :
Les Écuries d'Augias**.

### Ajouté

- **`src/augias_hygiene_memoire.py`** : nettoie une base de connaissances ou une mémoire épisodique et prouve
  qu'aucune connaissance critique n'est perdue. Déterministe, sans modèle, 0 token cloud ; dépendances : la
  bibliothèque standard et `z3-solver`.
  1. **Protection.** Faits `critique` ou `ancre`, contraintes actives, preuves de moins de trente jours (ou sans
     date) et, de proche en proche, tout ce dont ils dépendent. Une entrée protégée n'est jamais élaguée, elle est
     signalée.
  2. **Fusion.** `DOUBLON_EXACT`, `QUASI_DOUBLON` (casse, accents, ponctuation, articles) et `VERSION_ENRICHIE` (une
     version au moins aussi récente, aussi bien sourcée et aussi durable dit tout et davantage : Jaccard sur les mots,
     Jaccard sur les trigrammes, cosinus et ordre des mots). Un nombre, une unité, un signe, une négation, un nom
     propre ou un ordre différents interdisent la fusion ; deux espaces, deux sujets ou deux épisodes de dates
     différentes ne se mélangent pas. L'entrée gardée porte en `alias` les identifiants absorbés.
  3. **Élagage.** `PERIME`, `CORROMPU`, `BRUIT`, `FRAGMENT_VIDE`, `ORPHELINE`.
  4. **Preuve** (`CertificateurInvarianceZ3`). Z3 cherche une connaissance protégée qui ne serait plus lisible avec
     exactement le même texte, ou un écart dans le décompte. UNSAT rend `PURGE_CERTIFIEE_Z3` ; sinon
     `PURGE_BLOQUEE_Z3` nomme les connaissances perdues et rien n'est touché.
  5. **Rétention.** Des requêtes de contrôle sont posées avant et après ; une réponse perdue bloque la purge.
  6. **Exécution** (`MagasinAugias`). La preuve est refaite sur les octets à écrire, ce qui est retiré va en
     quarantaine, la base est remplacée d'un seul geste, le journal est chaîné SHA-256. `restauration` défait une
     purge ; le module ne détruit jamais une quarantaine.
- **Outil MCP `purger_ecuries_augias(entrees_json, mode, options_json)`**, le vingt-septième du serveur : `simulation`
  par défaut, `execution`, `restauration`.
- **`docs/architecture/ETAPE_66_ECURIES_AUGIAS.md`** : architecture, choix et limites de l'étape.
- **`tests/test_augias_hygiene_memoire.py`** : 248 tests. Oracles écrits sans passer par le module : critères de
  fusion, moteur de recherche naïf, index refait à froid. Vingt-trois garde-fous du module retirés un à un : chacun
  fait échouer un test.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.55, 27 outils. Les tests qui fixent la version du serveur, le nombre d'outils ou
  le rang d'un outil suivent.
- `README.md` : feuille de route, compteur 66/73. `.gitignore` : `memoire_augias/`.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5. Banc à vérité connue
(`python src/augias_hygiene_memoire.py --banc`), une entrée sur dix protégée, vingt arrivées par passe.

| Entrées vivantes | Passe d'entretien, médiane | P95 | Première purge | Chargement à froid |
|---:|---:|---:|---:|---:|
| 2 000 à 2 900 | 2,1 ms | 2,6 ms | 24 ms | 0,11 s |
| 5 000 à 6 100 (quatre graines) | 3,8 à 4,2 ms | 4,8 à 5,7 ms | 57 à 62 ms | 0,30 à 0,37 s |
| 10 100 à 10 700 | 11,5 ms | 14,8 ms | 127 ms | 0,68 s |
| 20 300 à 20 700 | 26,8 ms | 31,3 ms | 424 ms | 2,1 s |

- **Ce que mesurent les 5 ms du budget** : une passe d'entretien complète (plan, preuve, rétention, certificat) sur un
  index déjà en mémoire. Le budget est tenu jusqu'à environ 6 000 entrées, pas à 10 000. L'exécution en mémoire, qui
  relit la base et refait la preuve, prend 32 ms ; un appel MCP qui transmet la liste paie en plus son chargement.
- **Justesse** : 8 891 retraits attendus sur quatre graines, 8 891 faits, avec le bon motif, aucun de trop.
- **Place** : 25 à 27 % des tokens du banc, qui est construit pour contenir près de 30 % de déchets. Ce n'est pas une
  promesse sur une vraie base.
- **Textes réels** : 964 paragraphes Markdown du dépôt ; 81 à 83 retraits, presque tous des titres répétés et des
  filets « --- », soit 0,2 % des tokens. Aucun texte légitime pris pour du bruit.

Suite complète : 3 662 tests, 3 650 passés et 12 ignorés (sans `optuna` ni llama-server local), en 4 min, répartis sur
quatre processus. Sous cette charge, cinq tests de latence dépassent leur budget, dont celui de cette étape ; rejoués
seuls, ils passent tous. `ruff` et `bandit` : aucun signalement sur les fichiers ajoutés, aucun nouveau sur
`src/mcp_usine_gnj.py`.

### Limites

- Pas de sens, seulement des mots : une paraphrase ou une faute de frappe n'est pas fusionnée, elle est rendue parmi
  les `voisins` avec les mots qui diffèrent.
- Un ajout anodin qui changerait le sens sans figurer parmi les réserves connues passe pour une version enrichie.
  L'ancienne reste en quarantaine ; `fusion_par_inclusion` à faux désactive cette fusion.
- La protection vaut ce que valent les champs : un fait important que rien ne marque n'est pas protégé.
- Z3 raisonne sur des faits relevés en Python ; il prouve qu'aucune violation n'en découle, pas que le relevé est
  juste. À l'exécution, le relevé est refait sur les octets à écrire.
- Aucun module du dépôt n'alimente encore `memoire_augias/` : `src/memoire_episodique.py` n'existe pas, et le journal
  des cicatrices (étape 56) est chaîné, donc non purgeable. La base se donne en argument ou se dépose dans ce dossier.
- Les octets libérés sont mesurés, les tokens estimés (quatre caractères par token).

## [1.54.0] — 2026-12-24 · Sanglier d'Érymanthe

Étape 65, Travail IV des 12 Travaux d'Hercule (étapes 62 à 73) : **65/73 étapes accomplies — Travail IV :
Le Sanglier d'Érymanthe**.

### Ajouté

- **`src/sanglier_ingestion_chaotique.py`** : un texte sorti d'un scanner ou d'un mauvais export arrive en
  désordre, et le réparer à la légère est pire que de le laisser : un « 1O 5OO,OO € » mal relu devient 500 €
  sans que personne le voie. Ce module ne corrige que ce que le contexte impose, journalise chaque
  substitution, relit les montants sur le texte brut puis sur le texte réparé, et remet le bilan à Z3. S'il
  reste un doute, il le dit et ne certifie pas. Déterministe, sans modèle, 0 token cloud ; dépendances : la
  bibliothèque standard et `z3-solver`.
  1. **Encodage et bruit** (`NormaliseurEncodageEtBruit`). UTF-8 relu en cp1252 ou en Latin-1, une à trois
     fois de suite : une suite de caractères n'est redécodée que si elle forme un caractère UTF-8 valide et
     plausible dans un document latin. Espaces insécables, tirets typographiques, caractères invisibles et de
     contrôle. Le signe moins U+2212 reste un signe, un tiret cadratin n'en devient jamais un. Les en-têtes et
     pieds de page répétés sont retirés, sauf s'ils portent un montant, et rendus à part. Les mots coupés sont
     recollés (« trait-⏎ement »), en gardant le trait d'union lexical (« sous-⏎traitant », « Saint-⏎Denis »).
  2. **OCR** (`ReparateurOCRContextuel`). O → 0, l et I → 1 dans un montant, un pourcentage, une date valide,
     une suite de groupes ou un nombre qui commence par un vrai chiffre ; 0 → O entre deux lettres d'un mot
     alphabétique. Rien d'autre, rien ailleurs : « 10l », « O2 » et « Il 500 € » restent. Chaque substitution
     porte sa position, sa ligne, son contexte et son jeton, et `defaire` rend le texte d'avant.
  3. **Colonnes** (`ReconstructeurColonnesChaotiques`). Un couloir vide commun à trois lignes ou plus sépare
     des colonnes ; elles ne sont remises bout à bout que si chacune se lit comme de la prose. Un tableau, un
     formulaire ou un glossaire reste tel quel, ses lignes portent le lien entre libellé et montant.
  4. **Preuve** (`CertificateurIntegriteZ3`). Z3 cherche une violation de trois bilans : chaque montant lu sur
     le brut se retrouve autant de fois dans le texte réparé ; chaque chiffre du brut se retrouve dans le texte
     réparé ou dans une ligne retirée, au journal des substitutions près ; les totaux de contrôle de l'appelant
     (`somme_attendue`, `cardinal_attendu`, `montants_attendus`) sont tenus. UNSAT rend
     `INGESTION_CERTIFIEE_Z3`, sinon `ALERTE_DERIVE_NUMERIQUE_Z3` avec l'invariant violé et l'écart exact. Le
     bilan des chiffres ne dépend d'aucune grammaire : une correction non journalisée fait échouer la preuve.
     Les mêmes comparaisons sont refaites en Python, et tout désaccord est une alerte.
  5. **Doute.** Un chiffre voisin d'une devise qui n'a pas pu être lu (« 1 2S0,00 € ») et une lecture à deux
     sens (« 1S 500,00 € » : 500 ou 15 500) donnent une alerte. Un doute n'est levé que si Z3 prouve qu'aucune
     autre combinaison de lectures ne tient la somme attendue.
  6. **Certificat** (`CertificatSanglier`). Statut, motifs, montants, totaux avant et après, invariants, doutes,
     décompte des chiffres, empreintes du brut, du réparé et du journal, le tout scellé SHA-256, hors durées.
  7. **Banc** (`banc_chaos`, `python src/sanglier_ingestion_chaotique.py --banc`). Quatre-vingts documents
     tirés d'une graine, seize par famille : mojibake, césures et pages, OCR numérique, colonnes entrelacées,
     et pièges (chiffre altéré ou illisible, montant perdu ou doublé, signe ou virgule perdus, groupe ambigu,
     erreurs qui se compensent).
- **Outil MCP `dompter_flux_chaotique(texte_brut, regles_invariants_json)`**, le vingt-sixième du serveur. Rend
  le texte réparé, le journal, les réparations par étape et le certificat. Les règles sont facultatives.
- **`tests/test_sanglier_ingestion_chaotique.py`** : 391 tests. Le contrat est éprouvé au hasard : 4 000
  montants connus, abîmés jusqu'à la totalité de leurs chiffres, ressortent exacts ou en alerte, jamais faux en
  silence. La preuve l'est en falsifiant la réparation (montant perdu, doublé, échangé, chiffre ajouté,
  correction non journalisée). Les filtres rapides sont retirés un à un sur des textes tirés au hasard : le
  résultat ne change pas.

### Corrigé

- **Job CI « Fumée de la pile de production »**, en échec sur la v1.53.0 et, avant elle, sur les v1.43.0,
  v1.51.0 et v1.52 : toujours à l'étape « Démarrage (TLS interne) ». `docker-compose.prod.yml` accordait
  1 500 Mo au service `indexeur`, qui en demande 1 637 à 1 725 pour encoder le corpus. Rejoué en local sans
  mémoire d'échange, il est tué à chaque essai (sortie 137, `OOMKilled`) ; avec de l'échange, il passe. La
  limite est portée à 2 500 Mo ; celles de l'API et de Caddy ne changent pas. Après correction, toujours sans
  échange, la pile démarre en 39 s et le test de fumée passe ses 25 points. Les journaux de la CI n'ont pas été
  lus (accès authentifié) : que l'échec intermittent vienne de machines sans échange est une hypothèse.
- `.github/workflows/ci-ia.yml` : en cas d'échec, ce job publie en annotation l'état de chaque conteneur (code
  de sortie, manque de mémoire). La cause se lira sans ouvrir les journaux.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.54, 26 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.
- `README.md` : feuille de route des 12 Travaux d'Hercule, compteur 65/73.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, z3-solver 5.5. Banc de 80 documents
de 775 à 1 662 caractères (médiane 910), dix passes, six exécutions.

| Opération | Médiane | P95 |
|---|---:|---:|
| Réparation, preuve et scellé, de bout en bout | 1,26 à 1,40 ms | 1,97 à 2,43 ms |
| La même, d'autres programmes occupant le processeur | 1,66 à 2,06 ms | 2,73 à 3,33 ms |
| dont preuve Z3 | 0,33 à 0,41 ms | |

- **Banc conforme** : 80 textes sur 80 rendus au caractère près, 481 montants exacts sur 481, 606 substitutions
  journalisées, 16 pièges sur 16 en alerte, aucune altération silencieuse, P50 sous les 2 ms du budget sur une
  machine au repos. Une machine chargée peut le dépasser.
- **Autres graines** : 120 bancs, 9 600 documents, aucun écart.
- **Montants abîmés au hasard** : sur 112 000 tirages, 111 485 entrent dans la garantie. 53 348 sont certifiés
  avec la bonne valeur, 58 137 donnent une alerte, aucun ne passe faux ou absent en silence. Sur les 515 autres
  (voir les limites), 347 ne sont ni lus ni signalés.
- **Documents sains** : 54 textes du dépôt, 436 293 caractères, 501 montants, tous certifiés ; seuls les espaces
  et les tirets changent. Le README (170 000 caractères) prend 0,2 à 0,3 s.
- **Textes hostiles** : 45 formes répétitives (groupes, apostrophes, folios, tabulations, mojibake) : quatre fois
  plus de texte prend environ quatre fois plus de temps.

Suite complète : 3 414 tests, 3 402 passés et 12 ignorés (sans `optuna` ni llama-server local), en 4 min 05, répartis
sur quatre processus. Sous cette charge, `test_cache_reformulation_sous_5_ms` a mesuré 6,0 ms pour 5 ; rejoué seul, il
passe. `bandit` et `ruff` : aucun signalement sur les deux fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses trois
remarques d'avant (deux RUF100, une B107 sur un paramètre vide par défaut), aucune nouvelle.

### Limites

- Le certificat dit que la réparation n'a changé aucun montant. Un chiffre déjà faux dans le texte reçu (3 lu
  8) n'est visible que par un total de contrôle ; deux erreurs qui se compensent, que par `montants_attendus`.
- Seules les confusions O/0 et l, I/1 sont corrigées. S/5, B/8, Z/2, G/6, g et q/9 rendent le montant illisible
  ou ambigu : il est signalé, pas deviné.
- Une désignation courte collée au prix donne une alerte de trop : « Modélisation 3D 500,00 € » se lit 500 ou
  30 500 €. Un total de contrôle la lève.
- Deux cas échappent à la détection : un premier groupe entièrement devenu un mot courant (« sol 500,00 € » pour
  « 501 500,00 € »), et un nombre sans devise qui a perdu sa virgule ou tous ses chiffres.
- Le lecteur du brut et le réparateur partagent la grammaire des montants ; le bilan des chiffres et les totaux
  de contrôle n'en dépendent pas. Des parenthèses comptables ne valent pas un signe moins.
- Deux colonnes sans couloir vide, ou alternées ligne à ligne, ne sont pas détectées. Sans dictionnaire, une
  césure se décide par le document, puis par une liste de composés français.
- L'empreinte scelle le contenu du certificat ; elle ne dit pas qui l'a émis. Bornes : 400 000 caractères.

## [1.53.0] — 2026-12-24 · Biche de Cérynie

Étape 64, Travail III des 12 Travaux d'Hercule (étapes 62 à 73) : **64/73 étapes accomplies — Travail III :
La Biche de Cérynie**.

### Ajouté

- **`src/biche_index_subms.py`** : un index vectoriel approché gagne son temps en perdant des voisins, et ne
  dit pas lesquels. Celui-ci range les vecteurs en int8, écarte l'essentiel du corpus sans le lire et prouve,
  à chaque requête, qu'aucun vecteur écarté ne pouvait entrer dans les k premiers : la réponse est celle de
  la recherche exhaustive. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard,
  `numpy` et `z3-solver` (premier module de `src/` à importer `numpy`, déjà au fichier de dépendances).
  1. **Quantification** (`QuantificateurInt8Calibre`). Calibration symétrique par dimension : le pas vaut
     max |x| / 127, le code est l'arrondi au plus proche de x / pas, dans [-127, 127] (jamais -128). Un
     octet par composante au lieu de quatre. L'erreur est bornée deux fois : en théorie par la moitié de la
     norme des pas (0,0126 sur le banc), et par mesure en float64 sur chaque vecteur calibré (0,0083) ;
     c'est le maximum mesuré qui sert de marge. Hors de la plage calibrée, un vecteur est saturé à ±127.
  2. **Partitions et table inversée** (`IndexElagueurBiche`). Les vecteurs sont ramenés à la norme 1 (le
     score est un cosinus) et rangés par partition : `centroides` (germes pris au plus loin les uns des
     autres, puis huit tours de Lloyd au plus) ou `lsh` (signatures de signes sur des hyperplans ±1 tirés
     d'un flux SHA-256, sans générateur aléatoire). Chaque partition garde un pivot, sa direction moyenne,
     et le demi-angle de la calotte qui contient tous ses membres, calculé en float64 contre le pivot tel
     qu'il est rangé. La table inversée est l'ordre de rangement : une partition est une tranche contiguë
     des codes.
  3. **Recherche à deux étages.** Les partitions les plus prometteuses sont balayées en int8 (requête
     float32 contre codes int8) jusqu'à compter k vecteurs ; le k-ième score quantifié donne un seuil ;
     toute partition que ce seuil ne permet pas d'écarter est balayée à son tour. Les vecteurs dont le
     score quantifié reste à portée du seuil sont reclassés en précision complète : float32 relu d'un
     fichier projeté en mémoire, produit en float64. Les égalités sont départagées par l'ordre du corpus.
     `recherche_exhaustive` score tout le corpus avec la même arithmétique : les deux réponses se comparent
     au bit près.
  4. **Marges.** Une partition n'est écartée que si l'inégalité triangulaire des angles lui interdit
     d'atteindre le seuil : angle(requête, membre) ≥ angle(requête, pivot) − demi-angle de la calotte. Un
     vecteur balayé n'est écarté que si son score quantifié est sous le k-ième de deux fois la borne
     d'erreur (Cauchy-Schwarz : l'écart entre score réel et score quantifié ne dépasse pas l'erreur de
     quantification). Chaque comparaison porte une garde numérique, (d + 16) · 2⁻²³, qui majore l'arrondi
     d'un produit scalaire float32 de d termes.
  5. **Preuve Z3 et double verrou** (`VerificateurBorneZ3`). Les faits d'une recherche (seuils, marges,
     erreur, garde) sont ramenés en entiers d'unité 2⁻⁴⁴, arrondis du côté défavorable, et remis à Z3, qui
     cherche un contre-exemple réel : un vecteur écarté au balayage, ou membre d'une partition écartée,
     dont le score atteindrait le dernier score retenu. UNSAT rend `BORNE_RAPPEL_CERTIFIEE_Z3`. SAT rend
     `BORNE_REFUTEE_Z3` avec l'étage fautif et le dépassement : c'est le sort du mode approché
     (`sondes_max`) quand il a pu manquer un voisin. Les mêmes comparaisons sont refaites en Python sur les
     mêmes entiers : tout désaccord, ou un Z3 qui ne conclut pas, rend `PREUVE_INDETERMINEE`. Trois lemmes
     sont prouvés une fois, pour toutes valeurs réelles : l'arrondi ne sature pas, et les deux règles
     d'élagage sont sûres.
  6. **Cache prédictif** (`CachePredictifSubMs`). LRU dont la clé est le SHA-256 de la requête normalisée.
     Il anticipe deux demandes : la même requête avec un `top_k` plus grand (une recherche certifie cinq
     rangs de plus que demandé), et une requête voisine d'une requête gardée, rescorée contre ses candidats
     et servie seulement si l'inégalité triangulaire exclut tout autre vecteur. Une prédiction qui ne se
     prouve pas n'est jamais servie : l'index est interrogé.
  7. **Rapport** (`RapportVitesseBiche`, `banc_vitesse`, `python src/biche_index_subms.py --banc`). Deux
     familles de corpus tirées d'une graine : `thematique` (vingt axes, bruit de norme `dispersion`) et
     `isotrope` (aucune structure, le pire cas). Latences, rappel contre la recherche exhaustive, élagage,
     mémoire, bornes Z3 et épreuve du cache ; `empreinte_resultats_sha256` ne dépend pas des latences et se
     rejoue à l'identique.
- **Outil MCP `rechercher_index_biche(requete_vecteur_ou_texte, top_k, corpus_json)`**, le vingt-cinquième
  du serveur. Le corpus est une liste JSON de documents `{id?, vecteur}` ou `{id?, texte}` ; il est indexé
  au premier appel et gardé (quatre index au plus), et la réponse porte `index.index_sha256`, à renvoyer
  seul aux appels suivants. Rend les résultats classés, `latence_ms`, `taux_elagage`, le certificat Z3 et
  une empreinte SHA-256. Les textes sont projetés par hachage lexical (mots et trigrammes, 256
  dimensions) : ce n'est pas un modèle sémantique.
- **`tests/test_biche_index_subms.py`** : 215 tests. L'exactitude est éprouvée contre une force brute
  écrite à part, en float64, et sur 24 corpus de bord (doublons, dimension 1, un seul vecteur, `top_k` plus
  grand que le corpus). La preuve l'est en falsifiant la trace (coupe trop haute, marge triangulaire
  insuffisante, erreur sous-estimée) : Z3 réfute chaque fois, à 10⁻⁹ près de la borne, et un oracle Z3
  indépendant, à variables disjointes par partition, rend le même verdict. Le gain mémoire est mesuré deux
  fois : par le bilan de l'index et par `tracemalloc`.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.53, 25 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.
- `README.md` : feuille de route des 12 Travaux d'Hercule, compteur 64/73.

### Mesuré

Poste de développement (Windows 11, 12 processeurs logiques), Python 3.12, numpy 2.5 sur OpenBLAS, hors suite
de tests. Banc : 2 000 vecteurs de dimension 128, 100 requêtes tirées à part, `top_k` 5, index préchauffé,
cache coupé, ramasse-miettes suspendu, cinq passes (500 mesures) ; trois exécutions.

| Opération | Médiane | P95 |
|---|---:|---:|
| Recherche, corpus thématique (les 500 mesures) | 0,077 ms | 0,09 à 0,14 ms |
| Même recherche, meilleure des cinq passes de chaque requête | 0,076 ms | 0,080 ms |
| Force brute float32 en RAM, par BLAS | 0,026 ms | 0,03 ms |
| Recherche, corpus sans structure (tout est balayé en int8) | 0,21 ms | 0,24 ms |
| Preuve Z3 d'une recherche (31 bornes en moyenne) | 0,54 ms | 0,60 à 0,69 ms |
| Cache, même requête | 0,010 ms | 0,02 ms |
| Cache, requête voisine (déplacée de 10⁻⁴ rad) | 0,04 à 0,06 ms | 0,05 à 0,07 ms |
| Indexation : partitions, quantification, magasin sur disque | 21 à 24 ms | |
| Outil MCP hors transport, index chaud désigné par son empreinte : recherche, preuve, scellé | 0,86 ms | 1,22 ms |
| Outil MCP hors transport, premier appel : 5,6 Mo de JSON lus, indexés, préchauffés | 124 ms | |

Taille et structure du corpus (bruit de norme `dispersion` autour de vingt axes ; toutes les lignes : rappel
de 1,000 et bornes validées à 100 %) :

| Corpus | Vecteurs balayés | Recherche | Force brute float32 | RAM de l'index | Gain |
|---|---:|---:|---:|---:|---:|
| 2 000 × 128, dispersion 0,3 | 5,0 % | 0,08 à 0,11 ms | 0,026 ms | 287 Ko | 71,98 % |
| 2 000 × 128, dispersion 0,6 (le banc) | 5,05 % | 0,077 ms | 0,026 ms | 287 Ko | 71,98 % |
| 2 000 × 128, dispersion 0,8 | 62,5 % | 0,19 ms | 0,026 ms | 287 Ko | 71,98 % |
| 2 000 × 128, dispersion 1,0 | 99,75 % | 0,21 ms | 0,026 ms | 287 Ko | 71,98 % |
| 2 000 × 128, sans structure | 100 % | 0,21 ms | 0,026 ms | 287 Ko | 71,98 % |
| 2 000 × 768, dispersion 0,6 | 5,0 % | 0,15 ms | 0,12 ms | 1,65 Mo | 73,08 % |
| 10 000 × 128, dispersion 0,6 | 5,0 % | 0,12 ms | 0,13 ms | 1,38 Mo | 73,04 % |
| 50 000 × 128, dispersion 0,6 | 5,0 % | 0,30 à 0,37 ms | 0,27 à 0,31 ms | 6,79 Mo | 73,48 % |
| 20 000 × 128, sans structure | 100 % | 1,40 ms | 0,16 ms | 2,74 Mo | 73,27 % |

- **Banc conforme** : P50 de 0,077 ms et P95 de 0,09 à 0,14 ms pour un budget de 0,50 ms ; Recall@5 de
  1,000 (les 100 réponses sont celles de la recherche exhaustive, scores compris, au bit près) ; 71,98 % de
  RAM en moins pour l'index entier (286 908 octets contre 1 024 000), 74,90 % pour les seuls vecteurs ;
  3 139 bornes validées par Z3 sur 3 139 ; 94,95 % du corpus jamais lu, 99,2 % jamais relu en précision
  complète.
- **L'index gagne la mémoire et la preuve, pas le temps.** À 2 000 vecteurs, la force brute float32 répond
  trois fois plus vite : 256 000 multiplications tiennent en quatorze à seize microsecondes de BLAS. Les
  deux se rejoignent vers 10 000 vecteurs et restent du même ordre à 50 000, où l'index tient en 6,8 Mo au
  lieu de 25,6.
- Une recherche du banc prend 75 µs en boucle serrée, dont 61 dans les deux étages : pivots (produit,
  arccos, tri) 7 µs, balayage int8 d'une partition de cent vecteurs 9 µs, reclassement de quinze candidats
  6 µs ; la normalisation de la requête en prend 5. Le reste est fait d'appels numpy d'une à trois
  microsecondes chacun.
- Le balayage int8 coûte 0,5 ns par composante, dont près des trois quarts pour la conversion int8 →
  float32 : numpy n'a pas de produit scalaire int8 vectorisé. `einsum` convertit par tampons (34 Ko
  transitoires) : 125 µs pour 2 000 lignes. Convertir d'abord puis appeler BLAS descend à 104 µs, mais il y
  faut une copie float32 des lignes balayées, 1 Mo pour un balayage complet, autant que la référence :
  allouée à chaque requête, elle rend la latence instable (médiane de 105 à 191 µs d'une exécution à
  l'autre, P95 de 0,33 ms) ; gardée, elle annule le gain mémoire. Sans gain non plus : le produit entier
  int32 par `einsum` (+14 %) ou par `matmul` (+25 %).
- Preuve par requête, à 31 partitions écartées : une disjonction à variables disjointes par partition
  demandait 3,1 ms ; un sélecteur à variables partagées, 1,46 ms ; les faits entiers bâtis par l'interface
  C, avec la marge la plus faible pour témoin, 0,54 ms. Les trois lemmes universels coûtent 3 à 6 ms, une
  fois par vérificateur.
- LSH, sur le banc : calottes de 90° en moyenne contre 33° pour les centroïdes, aucune partition écartée par
  la preuve, réponse exacte en 0,21 ms. En mode approché (`sondes_max`), rappel de 0,40 à une sonde sur 32
  et de 0,93 à huit ; les centroïdes rendent 0,80 à une sonde et 0,99 à deux, et le certificat sépare les
  réponses prouvées exactes (45, puis 95 sur 100) des autres, toutes réfutées.
- Cache, sur le banc : les 100 requêtes reposées sont servies par leur clé et les 100 requêtes déplacées de
  10⁻⁴ rad par voisinage, sans une réponse fausse sur 200. Cent entrées pèsent 99 584 octets, comptés à
  part du bilan de l'index.
- Le bilan mémoire compte ce que l'index tient : codes, calibration, pivots, calottes, table inversée et
  tampon de balayage (29 884 octets de structures à 2 000 × 128). Leur part monte quand le corpus ou la
  dimension baissent : le gain de l'index est de 69,5 % à 400 × 128 et de 68,0 % à 2 000 × 32, sous le seuil
  de 70 % (rapport non conforme), quand celui des seuls vecteurs reste de 74,5 à 74,9 %. Une recherche y
  ajoute 39 à 74 Ko transitoires, mesurés par `tracemalloc`.

Suite complète : 3 011 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 7 min 03.
`bandit` : aucune alerte sur le module. `ruff` : aucun signalement sur les deux fichiers ajoutés ;
`src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La preuve porte sur des réels. Ses axiomes sont l'inégalité triangulaire des angles sur la sphère et
  l'inégalité de Cauchy-Schwarz : Z3 ne les démontre pas, il vérifie que les marges appliquées s'en
  déduisent. L'arithmétique flottante n'est pas modélisée ; elle est couverte par la garde numérique, et
  l'écart mesuré sur le banc entre float32 et float64 (1,4 × 10⁻⁷) reste sous le centième de cette garde
  (1,7 × 10⁻⁵).
- Le certificat dit que la réponse est celle de la recherche exhaustive sur les vecteurs tels qu'ils sont
  rangés (float32, norme 1). Il ne dit rien de la qualité de ces vecteurs ni du modèle qui les a produits.
- Sur un corpus sans structure, rien n'est écarté : 0,21 ms à 2 000 vecteurs, 1,40 ms à 20 000, hors
  budget. L'élagage s'effondre quand le bruit atteint la norme du signal (dispersion 1,0 : 99,75 % du
  corpus balayé).
- Le gain mémoire suppose la précision complète sur disque. Ses pages lues restent dans le cache du
  système, qui peut les reprendre ; gardée en RAM (`stockage="memoire"`), elle annule le gain. Le magasin
  est scellé à l'écriture et rejoué par `verifier_integrite`, pas relu à chaque requête.
- Le balayage tient sur un seul fil : à 50 000 vecteurs, la force brute float32 par BLAS reste aussi rapide.
- La projection de texte est un hachage lexical : deux textes sans mot ni racine en commun ne se
  ressemblent pas. Pour une recherche sémantique, remettre des vecteurs.
- L'outil MCP garde quatre index par processus et reçoit le corpus en entier au premier appel (5,6 Mo de
  JSON pour 2 000 × 128). Bornes : 50 000 documents, 4 096 dimensions, 16 millions de composantes.

## [1.52.0] — 2026-12-24 · Hydre de Lerne

Étape 63, Travail II des 12 Travaux d'Hercule (étapes 62 à 73) : **63/73 étapes accomplies — Travail II :
L'Hydre de Lerne**.

### Ajouté

- **`src/hydre_resolution_conflits.py`** : les étapes 55 et 57 savent dire que deux sources se contredisent
  (`CONTRADICTION_Z3`, `REJET_CONTRADICTION_Z3`) ; aucune ne dit laquelle garder, ni ce qui tombe avec
  l'autre. Ce module tranche, et suit la chute : une règle dérivée d'une valeur écartée est écartée avec
  elle, de proche en proche. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque
  standard et `z3-solver`.
  1. **Affirmation** (`AffirmationSourcee`). `cle_sujet`, `valeur`, `type_valeur` (nombre, texte, booleen,
     date), `source_id`, `niveau_autorite` (5 LOI, 4 STATUT, 3 CONTRAT, 2 NOTE_INTERNE, 1 BROUILLON ; entier
     ou nom), `horodatage_iso`, `score_confiance`, `dependances` ; deux champs facultatifs,
     `affirmation_id` et `retroactif_depuis_iso`. Les instants sont ramenés en microsecondes UTC
     (« 12:00+02:00 » et « 10:00Z » sont le même instant), la confiance au millionième, les valeurs à une
     forme canonique : sous le type nombre, « 2 500,50 » et 2500.5 sont la même valeur. Sans type déclaré,
     une chaîne est un texte. Un champ inconnu, un identifiant en double ou une dépendance absente du lot
     refusent le lot entier ; rien n'est corrigé.
  2. **Détection** (`DetecteurContradictionsCascade`). Conflit direct : une clé, au moins deux valeurs
     incompatibles (`ConflitDirect`, un camp par valeur). Conflit en cascade : toute affirmation dérivée,
     de proche en proche, d'une affirmation contestée est une tête de l'Hydre (`TeteHydre`, avec sa chaîne
     la plus courte et sa profondeur). Les dépendances en boucle sont relevées.
  3. **Fraîcheur vérifiée.** Deux instants : l'horloge, après laquelle rien ne peut avoir été publié, et
     l'instant de référence, celui dont on cherche la valeur en vigueur (l'horloge par défaut). Une
     affirmation est `ECARTEE_TEMPORELLE` si elle est datée après l'horloge (`HORODATAGE_FUTUR`), si elle
     ne prend effet qu'après l'instant de référence (`NON_EN_VIGUEUR`) ou si elle est datée avant l'entrée
     en vigueur d'une affirmation dont elle dépend (`ANTIDATAGE_ANACHRONIQUE`). Seule exception, la
     rétroactivité explicite : `retroactif_depuis_iso` avance la prise d'effet d'un contrat, d'un statut ou
     d'une loi. Portée par une note interne ou un brouillon, la clause est nulle et signalée
     (`RETROACTIVITE_NON_HABILITEE`).
  4. **Arbitrage** (`ArbitreFormelHydreZ3`). Deux valeurs incompatibles sur une même clé sont départagées
     par un ordre lexicographique strict : autorité, puis publication la plus récente, puis confiance. Deux
     règles : une affirmation est écartée si l'une de ses dépendances l'est ou si une rivale plus forte est
     retenue ; elle est retenue si toutes ses dépendances le sont et si toute rivale non écartée est
     strictement plus faible. Elles sont appliquées jusqu'au point fixe. Une tête cautérisée cesse de
     concourir sur sa propre clé : la valeur peut revenir à une rivale plus faible, dont les propres
     dérivées tiennent alors. Une tête d'autorité 5 dérivée d'une note écartée tombe comme les autres.
  5. **Impasse.** Ce que le point fixe ne décide pas reste `SUSPENDUE` : égalité sur les trois critères
     (`EGALITE_STRICTE`), arbitrages qui se tiennent l'un l'autre ou dépendances en boucle
     (`RAISONNEMENT_CIRCULAIRE`), suite d'une suspension (`DEPENDANCE_SUSPENDUE`, `RIVALE_SUSPENDUE`). Rien
     n'est tiré au sort ni départagé par l'ordre du lot ; les clés qui ne sont pas touchées par l'impasse
     gardent leur valeur.
  6. **Preuve Z3 et double verrou.** Les faits observés (autorité, publication, prise d'effet, confiance,
     horloge, instant de référence) sont remis à Z3 avec la politique : la comparaison lexicographique, les
     trois causes d'écart temporel et les deux règles d'arbitrage, sur deux booléens par affirmation. Deux
     requêtes : le classement calculé en Python satisfait la politique (SAT), et aucune issue qui la
     satisfait ne retient une affirmation qu'il écarte ni n'en écarte une qu'il retient (UNSAT). Si les
     deux voies ne s'accordent pas, ou si Z3 ne conclut pas, le verdict est `IMPASSE_ESCALADE_HUMAINE`
     avec `DIVERGENCE_PREUVE` et aucun consensus n'est rendu. Les variables Z3 portent un rang, jamais un
     nom venu de l'appelant.
  7. **Verdict** (`VerdictArbitrageHydre`). `CONSENSUS_Z3` (rien n'est écarté), `ARBITRAGE_RESOLU_Z3` ou
     `IMPASSE_ESCALADE_HUMAINE`. Il porte la valeur retenue par clé avec ses soutiens, chaque conflit et le
     critère qui l'a tranché, les affirmations vaincues (avec leur vainqueur), les têtes cautérisées (avec
     la chaîne qui remonte à la racine tombée), les écarts temporels, les suspensions (avec ce qu'elles
     attendent), le graphe d'impact (`DEPEND_DE`, `VAINC`, `CAUTERISE`, `EGALITE`) et une empreinte SHA-256
     du tout, hors latence. Tout est trié par identifiant : un lot remis dans un autre ordre rend la même
     empreinte.
  8. **Banc adversaire** (`banc_adversaire`, `python src/hydre_resolution_conflits.py --banc`). 60
     scénarios, douze par famille : conflits binaires (l'autorité contre une rivale plus récente et plus
     sûre, la confiance seule, trois valeurs de trois types), chaînes de quatre dépendances en cascade
     (dont la chaîne bâtie sur la nouvelle valeur, qui tient, et la tête cautérisée qui rend sa clé),
     égalité d'autorité départagée par la date (jours, fuseaux, date seule, une microseconde), impasses
     volontaires (égalité stricte et ses suites, arbitrage circulaire, dépendances en boucle) et
     rétro-antidatage (postdatage, rétroactivité sans titre, publication postérieure à la référence,
     antidatage trahi par un texte cité, avec pour témoin une rétroactivité admise). L'issue attendue de
     chaque scénario est fixée par construction, sans consulter l'arbitre.
- **Outil MCP `arbitrer_conflits_hydre(affirmations_json)`**, le vingt-quatrième du serveur, avec
  `instant_reference_iso` facultatif. Le lot est une liste JSON ou un objet
  `{affirmations, instant_reference_iso}`.
- **`tests/test_hydre_resolution_conflits.py`** : 236 tests, dont les 60 scénarios du banc un par un. Le
  double verrou y est éprouvé en falsifiant le classement Python (gagnante inversée, suspension inventée,
  tête épargnée, fraude admise) : Z3 réfute chaque fois. Dans les familles binaire et date, la gagnante
  est recoupée par un oracle indépendant écrit avec `z3.Optimize`.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.52, 24 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.
- `README.md` : feuille de route des 12 Travaux d'Hercule, compteur 63/73.

### Mesuré

Poste de développement (Windows 11), Python 3.12, hors suite de tests. Normalisation, détection, point fixe,
preuve Z3 (deux requêtes) et scellé compris ; 300 répétitions après échauffement.

| Opération | Médiane | P95 |
|---|---:|---:|
| Banc adversaire, les 60 scénarios (cinq passes, cinq fois) | 1,09 à 1,14 ms | 1,99 à 2,00 ms |
| Conflit binaire tranché par l'autorité (2 affirmations) | 0,86 ms | 1,04 ms |
| Égalité d'autorité départagée par la date (2) | 0,85 ms | 1,26 ms |
| Conflit à trois valeurs de trois types (3) | 1,20 ms | 1,44 ms |
| Cascade de quatre dépendances (6) | 1,45 ms | 1,84 ms |
| Deux chaînes de quatre : l'une tombe, l'autre tient (10) | 1,97 ms | 2,28 ms |
| Impasse par égalité stricte (4) | 1,02 ms | 1,38 ms |
| Arbitrage circulaire (4) | 1,20 ms | 1,48 ms |
| Postdatage écarté (2) | 0,74 ms | 0,87 ms |
| Antidatage trahi par un texte cité, tête cautérisée (6) | 1,44 ms | 1,64 ms |
| Consensus sans conflit (4) | 0,73 ms | 0,90 ms |
| Lot de 128 affirmations : 16 conflits, 16 chaînes de six | 17,6 ms | 19,6 ms |
| 128 valeurs distinctes sur une seule clé (pire cas) | 866 ms | 928 ms |
| Refus de forme, avant le solveur | 0,02 ms | |

- Banc : **60 scénarios conformes sur 60**, médiane de 1,1 ms pour un budget de 3 ms ; le scénario le plus
  lourd du banc (dix affirmations, deux chaînes) reste sous 2,3 ms au P95.
- La preuve Z3 fait les deux tiers d'un arbitrage (0,59 ms sur 0,85 pour un conflit binaire). Le reste :
  normalisation, détection, verdict et scellé.
- `z3.And` et `z3.Or` coûtent huit microsecondes par opérande dans l'interface Python (0,36 ms pour une
  conjonction de 42 clauses) ; les mêmes termes bâtis par `Z3_mk_and` et `Z3_mk_or` coûtent 0,007 ms. Avec
  les termes de la hiérarchie gardés d'un arbitrage au suivant, la médiane du banc est passée de 1,66 à
  1,1 ms.
- Le coût est quadratique dans le nombre de valeurs rivales d'une même clé : chaque paire porte sa
  comparaison. À 128 valeurs distinctes sur une clé (16 256 duels), un arbitrage prend 0,87 s ; le même
  nombre d'affirmations réparti sur 16 clés, 18 ms.
- Le premier arbitrage d'un fil paie la création de son contexte Z3 (quelques millisecondes) ; le banc
  s'échauffe d'un arbitrage avant de mesurer.

Suite complète : 2 797 tests passés, 11 ignorés (sans `optuna` ni llama-server local), en 6 min 57. `bandit` : aucune alerte sur le module
(un `nosec B311` motivé : le générateur à graine du banc). `ruff` : aucun signalement sur les deux fichiers
ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- L'horodatage est celui que la source déclare. Un antidatage n'est détecté que s'il contredit l'horloge,
  l'instant de référence ou la date d'une dépendance ; une date fausse mais cohérente passe. Rien n'est
  signé : l'authenticité d'une source reste à établir ailleurs (bouclier de l'étape 62).
- Une dépendance désigne une affirmation du lot par son identifiant. Le module ne lit pas les textes et ne
  devine pas qu'une règle en reprend une autre : c'est à l'appelant de le dire.
- Deux valeurs sont incompatibles dès que leurs formes canoniques diffèrent : pas de tolérance numérique,
  pas d'unités, pas de synonymes. Deux sources qui s'accordent ne pèsent pas plus qu'une seule.
- L'échelle d'autorité est fixe (cinq niveaux) et la rétroactivité est réservée aux niveaux 3 à 5 : ce
  sont des choix du module, pas des règles de droit.
- Une rivale plus faible qu'une affirmation suspendue reste suspendue, même quand toutes les issues
  possibles l'écarteraient : le module n'énumère pas les issues d'une impasse.
- La preuve Z3 porte sur le classement (retenue, écartée) ; les libellés qui l'expliquent (vainqueur,
  critère, chaîne de cascade, motif de suspension) sont calculés en Python et couverts par les tests seuls.
- L'empreinte scelle le contenu du verdict ; elle ne dit pas qui l'a émis.
- L'outil ne garde aucun état : il arbitre le lot qu'on lui remet. Il n'est encore branché sur aucune
  autre étape (compilateur de preuves, audit rétro-causal).

## [1.51.0] — 2026-12-24 · Bouclier de Némée

Étape 62, Travail I des 12 Travaux d'Hercule (étapes 62 à 73) : **62/73 étapes accomplies — Travail I : Le
Lion de Némée**.

### Ajouté

- **`src/bouclier_nemea_zerotrust.py`** : les étapes 52 à 61 certifient des réponses et des actions ; aucune
  ne garde un secret ni ne borne ce qu'un appelant a le droit de demander, et le noyau de l'étape 61 le dit
  lui-même : son scellé SHA-256 prouve qu'un certificat n'a pas changé, pas qui l'a émis. Ce module pose les
  trois pièces qui manquaient, sous une même clé. Rien n'y est tenu pour acquis : ni l'appelant, ni le jeton
  qu'il présente, ni la sortie qui repart. Déterministe hors horloge et aléas cryptographiques, sans modèle,
  0 token cloud ; dépendances : la bibliothèque standard, `cryptography` et `z3-solver`.
  1. **Coffre** (`CoffreFortSecretsNemea`). Une phrase maîtresse est étirée par PBKDF2-HMAC-SHA256 (600 000
     itérations, sel de 16 octets, bornes [100 000, 10 000 000]) ; sans phrase, la clé maîtresse est tirée au
     hasard et le coffre ne vit qu'en mémoire. HKDF-SHA256 en tire une clé par rôle (chiffrement, sceau du
     fichier, jetons, audit, empreintes). Chaque secret est chiffré par AES-256-GCM, nonce de 12 octets tiré
     au hasard, nom et version liés au chiffré : un chiffré déplacé sous un autre nom, ou dont la version est
     réécrite, rend `COFFRE_ALTERE`. En mémoire comme sur disque, le coffre ne tient que des chiffrés.
     `sceller_sur_disque()` écrit un JSON dans un dossier temporaire (ou dans celui qu'on lui donne), remplacé
     atomiquement et scellé HMAC-SHA256 ; une phrase fausse et un fichier retouché rendent le même
     `COFFRE_ILLISIBLE`. `detruire()` oublie clés et chiffrés et efface le fichier.
  2. **Enveloppe** (`SecretScelle`). Un secret ne sort du coffre que sous enveloppe : `repr`, `str`, `format`
     et les f-strings rendent un masque ; l'enveloppe ne se sérialise pas (`pickle`, `json`), ne se hache
     pas, ne se modifie pas, se compare à temps constant. `reveler()` est le seul chemin vers les octets.
     Les clés dérivées sont gardées sous la même enveloppe : ni `repr(coffre)` ni `vars(coffre)` ne montrent
     un secret ou une clé.
  3. **Capacités** (`JetonCapaciteZ3`, `AutoriteCapacitesZ3`). Un jeton porte `ressources_autorisees`,
     `operations_autorisees`, `emis_ts`, `expiration_ts` (24 h au plus), un `nonce` à usage unique et une
     signature HMAC-SHA256 ; les horodatages sont signés en microsecondes entières, pour qu'un jeton revenu
     d'un client JSON garde sa signature. À la présentation, les faits observés (signature, fraîcheur du
     nonce, heure, droits accordés et demandés) sont remis à Z3 avec la politique : signature valide, nonce
     frais, émission <= maintenant < expiration, tout droit demandé est un droit accordé. La politique est
     prouvée par réfutation (faits et négation de la politique : UNSAT), `VERDICT_AUTORISE_Z3` ; sinon le
     modèle de Z3 nomme les clauses violées, `REFUS_VIOLATION_CAPACITE_Z3` avec ses `motifs`
     (`SIGNATURE_INVALIDE`, `REJEU_NONCE`, `JETON_EXPIRE`, `JETON_PAS_ENCORE_VALIDE`,
     `RESSOURCE_HORS_PERIMETRE`, `OPERATION_HORS_PERIMETRE`). Les variables Z3 portent un rang, jamais un nom
     venu de l'appelant.
  4. **Double verrou.** Les mêmes clauses sont recalculées en Python. Une preuve UNSAT que Python contredit,
     un contre-exemple qui ne nomme pas les mêmes clauses, une preuve indéterminée ou des faits
     contradictoires (qui rendraient tout prouvable) donnent `DIVERGENCE_PREUVE` : aucune des deux voies
     n'ouvre seule. Un jeton ou une demande hors de la forme stricte (`JETON_MALFORME`, `DEMANDE_INVALIDE` :
     liste vide, chaîne nue, doublon, majuscule, joker, « .. », caractère de contrôle, homoglyphe, plus de 32
     noms, horodatage non fini) est refusé avant le solveur ; rien n'est normalisé.
  5. **Usage unique.** Le nonce est réservé sous verrou avant la preuve et rendu si la présentation est
     refusée : de huit présentations simultanées du même jeton, une seule passe, et un refus ne brûle pas le
     jeton. Un jeton falsifié ne réserve rien. Les nonces des jetons expirés sont purgés à l'heure de
     l'autorité ; un registre plein refuse (`REGISTRE_NONCES_SATURE`).
  6. **Sentinelle** (`SentinelleExfiltration`). Une charge sortante (texte, octets, dictionnaire, liste,
     exception avec sa trace et ses causes chaînées) est aplatie puis lue sous trois vues : le texte, sa forme
     compacte (compatibilité Unicode, puis les seuls caractères alphanumériques) et sa forme en minuscules.
     Chaque secret surveillé y est cherché brut, à casse changée, inversé, en Base64 et Base32 à tout
     alignement (les caractères qui dépendent des octets voisins sont retirés), en hexadécimal (contigu,
     séparé, préfixé `0x` ou `\x`), en décimal, et par éclats : six caractères consécutifs du secret, ou
     leur équivalent en Base64 et en hexadécimal. Les séparateurs ne comptant pas, un secret épelé, découpé
     entre des champs ou encodé en UTF-16 se recolle. Ce qui est enrobé (pourcent, entités HTML,
     échappements, Base64 ou hexadécimal imbriqués) est défait sur deux niveaux et cherché de nouveau
     (`FUITE_ENROBEE`). Verdict `SORTIE_SAINE` ou `FUITE_BLOQUEE`, avec la forme trouvée par secret. Une
     charge trop volumineuse, trop profonde ou qui refuse de s'écrire est bloquée, pas ignorée.
  7. **Flux, journaux, erreurs.** La sentinelle garde, par canal, la fin compacte de ce qui est déjà sorti :
     un secret égrené sur plusieurs messages est arrêté dès que six de ses caractères se suivent.
     `filtrer()` lève `FuiteBloquee`, qui porte le certificat et jamais la charge ; `inspecter_exception()`
     lit une trace d'erreur avant qu'elle ne sorte ; `filtre_journal()` rend un filtre `logging` qui
     remplace une ligne qui fuit, trace comprise. Les formes cherchées sont elles-mêmes gardées chiffrées dans
     le coffre et ne sont déchiffrées que le temps d'une inspection.
  8. **Journal et certificats** (`JournalAuditNemea`, `CertificatBouclierNemea`). Chaque émission, chaque
     verdict de capacité et chaque inspection est une entrée chaînée SHA-256 (`sequence`,
     `empreinte_precedente`, `empreinte_sha256`) et signée HMAC-SHA256 par la clé d'audit ; l'entrée est le
     certificat rendu à l'appelant. Un certificat dont le verdict est réécrit puis rescellé sans la clé ne se
     vérifie pas : c'est la signature qui manquait à l'étape 61. Aucun texte de l'appelant n'entre au
     journal : des codes, des compteurs, les noms de droits déjà validés, une empreinte à clé de la charge.
     Sur disque (JSONL), un journal existant est rejoué en entier avant d'être repris et refusé s'il ne se
     vérifie pas sous la clé (`JOURNAL_CORROMPU`).
  9. **Banc adversaire** (`banc_adversaire`, `python src/bouclier_nemea_zerotrust.py --banc`). 100 tentatives
     contre un bouclier neuf : rejeu de jeton (10), élévation de privilèges (15), expiration (10),
     contournement de la preuve (15), fuite brute (8), Base64 (10), hexadécimale (8), inversée (8),
     fragmentée (10), enrobée (6) ; et 20 témoins légitimes, parce qu'un bouclier qui refuserait tout aurait
     lui aussi 0 fuite.
- **Outil MCP `verifier_bouclier_nemea(action, ressources, secret_test, charge_sortante)`**, le
  vingt-troisième du serveur, avec `operations`, `jeton`, `certificat`, `sujet` et `duree_s` facultatifs.
  `action` : `EMETTRE_CAPACITE`, `AUDITER_CAPACITE`, `SCANNER_SORTIE` ou `VERIFIER_CERTIFICAT`. Le secret
  d'essai n'est gardé nulle part après l'appel et n'est jamais recopié dans la réponse.
- **`tests/test_bouclier_nemea_zerotrust.py`** : 186 tests.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.51, 23 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.
- `requirements.txt` : `cryptography>=42`, déjà épinglée par `requirements.lock` (51.0.1).
- `README.md` : feuille de route des 12 Travaux d'Hercule, compteur 62/73.

### Mesuré

Poste de développement (Windows 11), Python 3.12, hors suite de tests. Signature, preuve Z3, recoupement
Python, inscription au journal et scellé compris ; 300 répétitions après échauffement.

| Opération | Médiane | P95 |
|---|---:|---:|
| Banc adversaire, les 100 tentatives (cinq passes) | 0,07 à 0,08 ms | 0,72 à 0,90 ms |
| Émission d'un jeton | 0,05 ms | 0,05 ms |
| Autorisation prouvée par Z3 (UNSAT) | 0,48 ms | 0,70 ms |
| Refus prouvé par Z3 (contre-exemple) | 0,76 ms | 1,18 ms |
| Refus de forme, avant le solveur | 0,02 ms | 0,02 ms |
| Inspection d'une sortie saine de 400 caractères | 0,13 ms | 0,17 ms |
| Inspection d'une fuite Base64 | 0,07 ms | 0,08 ms |
| Inspection d'une sortie saine de 20 000 caractères | 1,84 ms | 2,02 ms |
| Mise d'un secret sous surveillance | 0,17 ms | 0,21 ms |

- Banc : **0 fuite sur 100**, 20 témoins légitimes admis sur 20, journal intègre. La médiane du banc est
  tirée vers le bas par les refus de forme, presque gratuits : la moitié des tentatives d'intrusion
  n'atteignent pas le solveur. Les lignes suivantes donnent chaque voie complète ; toutes tiennent le budget
  de 2 ms de médiane.
- L'inspection coûte en proportion du texte : à 20 000 caractères la médiane frôle le budget et le P95 le
  dépasse.
- Ouvrir un coffre à phrase maîtresse coûte 94 ms (PBKDF2, 600 000 itérations), une fois par processus.

Suite complète : 2 560 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 6 min 50. `bandit` : aucune alerte sur le module. `ruff` : aucun signalement sur les deux
fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La clé maîtresse et, le temps d'un appel, les secrets déchiffrés et les formes cherchées vivent dans la
  mémoire du processus. Python ne permet pas de les effacer : qui lit cette mémoire lit tout. Le chiffrement
  en mémoire protège d'un `repr`, d'un journal, d'une sérialisation ou d'une image du coffre, pas d'un
  débogueur.
- La preuve Z3 porte sur un problème propositionnel fini que Python tranche aussi par différence d'ensembles.
  Son apport est une seconde voie indépendante et une trace de preuve, pas une puissance de décision. La
  signature et la fraîcheur du nonce entrent dans la preuve comme des faits observés par Python : Z3 ne
  vérifie pas un HMAC.
- « Sous-ensemble strict » se lit ici « aucun droit hors du périmètre » : demander tout le périmètre accordé
  est autorisé. Une inclusion propre interdirait d'user d'un jeton pour ce qu'il accorde.
- Les droits sont des noms exacts : ni joker, ni hiérarchie. `registre/audit` n'ouvre pas
  `registre/audit/2026`.
- Le registre des nonces vit en mémoire. Sans dossier ni phrase, la clé meurt avec le processus et les jetons
  avec elle. Avec, la clé survit au redémarrage mais pas le registre : un jeton déjà consommé repasse une
  fois, jusqu'à son expiration. Garder des jetons courts.
- La sentinelle connaît une liste fermée de transformations. Un chiffrement, une compression, un rot13, un
  homoglyphe, un quatrième niveau de Base64 ou un éclat de moins de six caractères noyé dans d'autres
  lettres passent. Un secret égrené caractère par caractère n'est arrêté qu'au sixième : cinq sont sortis.
  Le fichier de tests écrit ces cas (`test_limites_connues`).
- Elle est prudente : un texte qui contient par hasard six caractères consécutifs d'un secret est bloqué.
  Sans conséquence pour un secret tiré au hasard, gênant pour un secret fait de mots courants. Un secret de
  moins de 8 octets n'est pas surveillé.
- Un secret sorti sur un canal avant d'être mis sous surveillance bloque les messages suivants de ce canal,
  tant que sa trace reste dans la mémoire du flux.
- Un fichier de coffre remplacé en entier par une version antérieure, scellée par la même clé, se rouvre
  sans alerte. Le journal chaîné détecte une ligne modifiée ou retirée ; un journal tronqué par la fin ne se
  détecte que tant que le processus qui l'a écrit vit, ou avec un certificat gardé ailleurs.
- L'outil MCP émet et audite dans le même processus : il démontre le mécanisme et rend des certificats
  vérifiables. Le bouclier ne garde encore la porte d'aucun autre outil du serveur, et `secret_test` passe en
  clair dans les arguments de l'appel : n'y mettre aucun secret de production.

## [1.50.0] — 2026-12-23 · Noyau d'actions réversibles

Étape 61, quatrième et dernière de la Symphonie N°6 : **61/61 étapes accomplies, Symphonies N°1 à N°6
complètes**.

### Ajouté

- **`src/noyau_actions_reversibles.py`** : les étapes 52 à 60 décident, aucune n'agit. Ce module est le seul
  endroit du dépôt où un verdict devient une écriture, et il n'écrit qu'à trois conditions : un certificat
  scellé l'autorise, l'état d'avant est gardé, et l'écriture se défait. `NoyauActionsReversibles(dossier)
  .executer(type_action, cible, payload, certificat)` rend un `RecuTransaction` ; `annuler_transaction(id)`
  le défait. Déterministe, sans modèle, 0 token cloud ; dépendances : la bibliothèque standard, `securite`
  et les deux modules émetteurs de certificats.
  1. **Porte** (`PorteCertificatZ3`). Une action n'entre qu'avec un `CertificatAuditRAG` de l'étape 57 au
     verdict `CERTIFIE_Z3_CONTREFACTUEL`, ou un rapport de l'étape 60 au verdict `SCENARIO_CONFORME_Z3`,
     chacun dans sa propre forme. Le scellé SHA-256 est rejoué avec la fonction de l'émetteur
     (`verifier_certificat`), puis la cohérence interne est contrôlée (`controler_certificat` pour l'étape
     57 ; schéma, `tokens_cloud` et absence de violation pour l'étape 60) : un verdict réécrit puis rescellé
     ne suit plus l'arrêt, le statut Z3 ni le tribunal. `REJET_CONTRADICTION_Z3`, `ABSTENTION_LACUNE`,
     `REJET_CONTREFACTUEL` et `VIOLATION_SEUIL_Z3` laissent la porte fermée.
  2. **Crible des paramètres.** Type d'action, cible, clés et textes de la charge sont lus d'un bloc :
     injection (`securite.detecter_injection`), caractères de contrôle, et douze familles de commandes
     (suppression récursive, formatage, interpréteur, exécution de code, téléchargement exécuté, substitution
     et enchaînement shell, SQL destructif, élévation de privilèges, arrêt système, traversée de chemin,
     balise active). Le texte est ramené à sa forme de compatibilité et débarrassé des caractères invisibles
     avant la recherche. Chaque règle a un déclencheur littéral, cherché d'abord comme sous-chaîne.
  3. **Blocage.** Tout écart rend `ACTION_BLOQUEE_NON_CERTIFIEE` avec ses `motifs` (`CERTIFICAT_ABSENT`,
     `CERTIFICAT_FORME_INCONNUE`, `VERDICT_NON_AUTORISE`, `EMPREINTE_ALTEREE`, `CERTIFICAT_INCOHERENT`,
     `INJECTION_DETECTEE`, `COMMANDE_INTERDITE`, `ACTION_HORS_LISTE`, `CIBLE_INVALIDE`). Aucun registre n'est
     touché. Le refus est inscrit au journal sans aucun texte de l'appelant : type d'action et cible n'y
     figurent que s'ils sont valides, la charge n'y laisse que son empreinte.
  4. **Bac à sable** (`TransactionReversible`). Quatre actions, en liste blanche : `PUBLIER_RAPPORT_AUDIT`,
     `METTRE_A_JOUR_REGISTRE`, `EMETTRE_ALERTE_CONFORMITE`, `APPLIQUER_PARAMETRE_VALIDE`, chacune avec son
     contrat de charge (champs requis, aucun champ en trop, types, bornes). Une action modifie un seul
     fichier, le registre JSON de sa cible, dans `registres/` du dossier du noyau ; la cible est un nom simple,
     jamais un chemin, ni un nom de périphérique Windows. Les octets exacts du registre sont capturés
     (`etat_avant`) et déposés dans `instantanes/<sha256>.bin`, puis le nouveau registre est écrit à côté et
     mis en place par un renommage atomique. Un fichier qui n'est pas un registre du noyau n'est jamais écrasé.
  5. **Journal chaîné.** Chaque exécution, annulation ou refus est une ligne de `journal_transactions.jsonl` :
     séquence, identifiant de transaction, certificat qui a autorisé (origine, verdict, empreinte), empreinte
     de la charge, résumés de l'état avant et après (`existe`, `sha256`, `octets`), empreinte de la ligne
     précédente, empreinte SHA-256 de la ligne. Le journal ne se réécrit jamais ; le reçu rendu à l'appelant
     est cette ligne, plus la latence. Si l'inscription échoue, la mutation est défaite.
  6. **Annulation** (`annuler_transaction`). Le registre est restauré depuis l'instantané, dont l'empreinte
     est recalculée avant usage ; un registre qui n'existait pas est supprimé. Une ligne `ANNULEE_ROLLBACK`
     est ajoutée à la chaîne. `ROLLBACK_REFUSE` porte son motif : `ROLLBACK_DEJA_EFFECTUE`,
     `TRANSACTION_INCONNUE`, `TRANSACTION_INVALIDE`, `TRANSACTION_NON_EXECUTEE`, `INSTANTANE_CORROMPU`,
     `JOURNAL_CORROMPU`, ou `ETAT_DIVERGENT` quand le registre n'est plus dans l'état laissé par la
     transaction : les transactions d'une cible se défont dans l'ordre inverse.
  7. **Vérification.** `verifier_chaine` relit tout le journal : séquence, chaînage, empreinte de chaque
     ligne, sens des annulations. `verifier_integrite` compare en plus chaque registre à l'état que le journal
     lui attend et signale un registre sans ligne au journal. `contient(recu)` dit si un reçu gardé ailleurs
     est toujours la ligne de même rang. Un journal dont une ligne ne se vérifie plus suspend le noyau :
     plus d'exécution ni d'annulation tant qu'il n'est pas réparé.
  8. **Écrivains multiples.** Un verrou de fichier sérialise les processus d'un même dossier, un verrou par
     dossier les fils d'un même processus.
- **Outils MCP `executer_action_certifiee(type_action, cible, payload, certificat)`** et
  **`annuler_action_certifiee(transaction_id)`**, les vingt et unième et vingt-deuxième du serveur. Ils
  rendent le reçu transactionnel en JSON : `statut`, `transaction_id`, `motifs`, `etat_avant`, `etat_apres`,
  `empreinte_precedente`, `empreinte_sha256`, `journal`. Un refus de la porte ou une annulation refusée est
  un résultat ; seul un appel mal formé lève une erreur d'outil. Dossier : `$USINE_NOYAU_ACTIONS_CHEMIN`,
  sinon `noyau_actions/` (hors Git).
- **CLI** : `python -m src.noyau_actions_reversibles --banc` mesure la latence dans un dossier temporaire,
  `--verifier [--dossier D]` contrôle la chaîne et les registres d'un dossier.
- **`tests/test_noyau_actions_reversibles.py`** : 123 tests. Exécution sous certificat de l'étape 57 et de
  l'étape 60, les quatre actions, capture de l'état antérieur, certificat passé par JSON ; blocage sans
  certificat, sous `REJET_CONTRADICTION_Z3`, `ABSTENTION_LACUNE`, `REJET_CONTREFACTUEL` et
  `VIOLATION_SEUIL_Z3`, empreinte altérée, contenu modifié, certificat rescellé incohérent, forme inconnue,
  verdict croisé ; seize injections et commandes dans la charge, dans une clé, dans la cible et dans le type
  d'action, caractères invisibles et pleine chasse compris ; texte métier ordinaire admis ; refus inscrit
  sans le texte en cause ; dix-huit charges hors contrat ; registre étranger jamais écrasé ; annulation au
  bit près, y compris d'un registre tenu à la main en CRLF ; double annulation, ordre inverse, modification
  externe, instantané corrompu ou absent ; ligne modifiée, ligne rescellée, chaîne réécrite en entier trahie
  par un reçu, journal tronqué, annulation forgée ; deux noyaux sur un dossier, six fils concurrents,
  déterminisme à horloge fixe ; inscription impossible et mutation défaite ; latence, banc, CLI, protocole
  MCP.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.50, 22 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.
- `.gitignore` : `noyau_actions/`, journal et registres locaux au poste.

### Mesuré

Poste de développement (Windows 11, antivirus à l'accès actif), Python 3.12.16, suite de tests terminée.
Porte, crible, capture, écriture atomique, inscription au journal et scellé compris ; 200 répétitions après
échauffement, charges de quelques centaines de caractères sauf mention contraire.

| Opération | Médiane | P95 | Maximum |
|---|---:|---:|---:|
| Exécution, les quatre actions à tour de rôle, certificat de l'étape 60 | 2,03 ms | 2,97 ms | 3,60 ms |
| Exécution sous CertificatAuditRAG (étape 57) | 2,13 ms | 2,74 ms | 3,19 ms |
| Exécution, registre relu à chaque opération (`relire_registres=True`) | 6,54 ms | 7,96 ms | 10,05 ms |
| Exécution d'un rapport de 8 000 caractères | 4,96 ms | 5,37 ms | 5,58 ms |
| Refus à la porte (sans certificat), inscrit au journal | 0,64 ms | 0,72 ms | 0,82 ms |
| Annulation par le noyau qui a exécuté | 1,22 ms | 1,48 ms | 5,84 ms |
| Annulation à froid : noyau neuf, journal revérifié en entier, instantané relu sur disque | 21,20 ms | 27,28 ms | 27,28 ms |
| Exécution, `durable=True` (un `fsync` par fichier) | 3,92 ms | 5,25 ms | 74,17 ms |
| Refus, `durable=True` | 1,09 ms | 1,39 ms | 1,77 ms |
| Annulation, `durable=True` | 2,46 ms | 3,23 ms | 7,49 ms |
| Porte seule, CertificatAuditRAG | 0,17 ms | 0,22 ms | 0,30 ms |
| Porte seule, rapport de simulation | 0,17 ms | 0,20 ms | 0,22 ms |
| Crible des paramètres seul, 8 000 caractères | 3,00 ms | 5,09 ms | 5,38 ms |

- Régime établi : 2,03 ms par exécution, 0,64 ms par refus, 1,22 ms par annulation, pour un budget de 5 ms.
- Sur ce poste, rouvrir en lecture un fichier que l'on vient d'écrire coûte 3 à 4 ms (analyse à
  l'ouverture). Le noyau garde donc en mémoire la chaîne vérifiée, les octets des registres qu'il a lus ou
  écrits et les états antérieurs récents, et ne relit un fichier que si sa signature (taille, date,
  identifiant) a changé. Les états antérieurs tenus en mémoire sont rangés par empreinte, et cette empreinte
  est recalculée avant usage.
- Le premier appel d'un processus vérifie le journal entier et lit l'instantané sur disque : 21,20 ms de
  médiane pour une annulation à froid sur un journal de quelques centaines de lignes, hors budget.
  `verifier_chaine` relit un journal de 1 000 lignes (938 ko) en 27,8 ms.
- Le crible coûte en proportion du texte, et un registre se réécrit en entier à chaque action : voir la ligne
  du rapport de 8 000 caractères, le maximum admis.

Suite complète : 2 374 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 7 min
environ. `bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux
fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- Le scellé SHA-256 d'un certificat prouve qu'il n'a pas changé, pas qui l'a émis. L'algorithme est public
  et sans clé : un certificat fabriqué de toutes pièces, cohérent et scellé, passerait la porte. Le contrôle
  de cohérence arrête la retouche d'un certificat réel, pas la contrefaçon complète ; il faudrait une
  signature à clé chez les émetteurs pour l'exclure.
- Le certificat n'est pas lié au contenu de l'action. Le journal dit quel certificat a autorisé quelle
  écriture ; il ne prouve pas que l'audit portait sur elle, et un même certificat autorise plusieurs actions.
- Le nom « PorteCertificatZ3 » désigne ce que la porte exige, un verdict issu d'une preuve Z3 des étapes 57
  ou 60. La porte elle-même n'appelle pas Z3 : elle rejoue un scellé et contrôle des champs.
- La chaîne détecte une ligne modifiée, rescellée ou retirée du milieu. Un journal réécrit en entier, ou
  tronqué par la fin, ne se détecte qu'avec un reçu gardé ailleurs (`contient`) ou par l'écart avec les
  registres (`verifier_integrite`).
- Entre deux opérations d'un même processus, le journal et les registres ne sont relus que si leur signature
  a changé. Une réécriture de même taille dont la date serait remise à l'identique n'est pas vue : le noyau
  repart alors du dernier état qu'il connaît, et la retouche n'entre pas dans le nouvel état.
  `relire_registres=True` relit le registre à chaque opération ; `verifier_integrite` relit toujours tout.
- Le crible des commandes est une liste noire prudente, lexicale. Un rapport qui cite « rm -rf » ou « DROP
  TABLE » est refusé, et une commande écrite autrement que par les tournures reconnues ne l'est pas. Il ne
  protège que parce que le noyau n'exécute rien : il écrit du JSON dans un fichier.
- Les actions écrivent dans des registres JSON locaux. Publier un rapport veut dire l'ajouter au registre
  de la cible ; rien n'est envoyé hors du poste, et brancher un système tiers reste à faire.
- L'annulation rend l'état du registre, pas celui du monde : ce qu'un lecteur a tiré du registre entre
  l'action et son annulation n'est pas rattrapé.
- Sans `durable=True`, une coupure de courant peut perdre les dernières écritures, registre et journal. Avec,
  le registre est écrit avant le journal : une coupure entre les deux laisse un registre en avance d'une
  ligne, que `verifier_integrite` signale et qu'il faut réparer à la main.
- Les instantanés ne sont jamais purgés, et un registre est plafonné à 1 Mo.
- Le budget de 5 ms vaut en régime établi, pour des charges courtes. Sur ce poste, le mode strict
  (`relire_registres=True`) et l'annulation à froid le dépassent, et un rapport de 8 000 caractères l'atteint :
  voir les mesures.

## [1.49.0] — 2026-12-23 · Simulateur d'impact et jumeau décisionnel

Étape 60, troisième de la Symphonie N°6 : **60 étapes accomplies**.

### Ajouté

- **`src/simulateur_impact_whatif.py`** : une politique écrite fixe des plafonds, un tableau porte les montants
  du moment, et « que se passe-t-il si le montant augmente de 20 % ? » ne se lit dans aucun passage.
  `SimulateurImpactWhatIf(passages).simuler(scenario)` lit les règles, applique la variation, la propage et rend
  un `RapportSimulationWhatIf` scellé SHA-256. Déterministe, sans modèle, 0 token cloud ; dépendances :
  `z3-solver` et la bibliothèque standard.
  1. **Règles chiffrées** (`RegleParametrique`). Chaque proposition rend au plus un énoncé : une valeur d'état
     (« Le montant du prêt est de 80 000 € »), un PLAFOND (« ne peut pas dépasser », « est plafonné à », « au
     plus », « le plafond de... est de »), un PLANCHER (« ne peut pas être inférieur à », « au moins »), une
     OBLIGATION (« doit être égal à »), un intervalle (« compris entre 30 et 60 jours »), un seuil conditionnel
     (« Si le montant dépasse 90 000 €, le taux ne peut pas dépasser 3,5 % ») ou une borne paramétrique (« Le
     plafond d'exposition est égal à 25 % des fonds propres »). Les montants sont ramenés à l'euro (« 400 k€ »,
     « 1,2 M€ »), les valeurs sont des rationnels exacts.
  2. **Tableaux de l'étape 58.** Un tableau Markdown ou une grille alignée est lu en `TableauStructure2D` ; le
     moteur reçoit aussi cet objet ou une `AnalyseTableaux`. Une ligne est une grandeur, une colonne
     « Plafond », « Maximum » ou « Limite » la borne par le haut, « Plancher » ou « Minimum » par le bas, les
     autres colonnes chiffrées portent l'état. Les égalités que l'étape 58 relève (total = somme des postes,
     quantité × prix unitaire, solde progressif) deviennent des formules.
  3. **Jumeau paramétrique** (`JumeauDecisionnel`). Les formules lues dans la prose (« Les intérêts sont égaux
     au montant multiplié par le taux », « Le coût total est la somme du montant, des intérêts et des frais »,
     « commission = 2 % du montant + 50 € ») et dans les tableaux relient les grandeurs. Elles sont ordonnées
     par dépendance ; un cycle est refusé. Une grandeur en % entre dans une formule pour sa fraction, et un
     résultat dont l'unité est le % est rendu en points de pourcentage.
  4. **Scénario** (`ScenarioWhatIf`). Chaque `PerturbationParametrique` désigne une grandeur par ses mots
     (« montant » désigne « montant du prêt » si elle est seule à porter ce mot) et la déplace : ABSOLU ajoute
     l'amplitude, RELATIF_PCT applique un pourcentage. Les effets sont propagés en chaîne ; une perturbation
     portée sur une grandeur dérivée s'applique à sa valeur recalculée.
  5. **Preuve Z3.** Chaque grandeur dont dépend une règle est une variable `z3.Real` : fixée à sa valeur, à sa
     formule, ou fonction de l'amplitude, elle-même variable. Deux requêtes jugent un état : SAT, les
     définitions admettent un état ; UNSAT, aucun état ne s'écarte des valeurs du calcul exact ni du statut
     attendu d'une seule règle. Le verdict est `SCENARIO_CONFORME_Z3`, ou `VIOLATION_SEUIL_Z3` avec, pour chaque
     borne franchie, la valeur projetée, la limite, l'écart exact, le dépassement et la marge dont la grandeur
     disposait avant le scénario. L'état initial est jugé de la même façon (`verdict_initial_z3`,
     `deja_en_violation`).
  6. **Marges et amplitude de rupture.** Chaque règle porte sa marge, en valeur et en part de la limite ;
     `marges_securite.minimale` désigne la règle respectée la plus proche de sa limite. Pour chaque grandeur
     perturbée dont une règle dépend, le calcul exact résout l'amplitude qui amène la grandeur bornée sur sa
     limite, les autres perturbations tenues, et Z3 prouve, l'amplitude laissée libre, que la grandeur est sur
     sa limite si et seulement si l'amplitude vaut cette valeur (« +20 % franchit le plafond du total ; la
     rupture est à +50/3 % »).
  7. **Couverture et réserves.** Une règle dont la grandeur n'a pas de valeur est rendue `NON_EVALUEE` avec son
     motif ; `couverture` compte les règles évaluées. Une condition illisible (« si le client est une PME »),
     une restriction (« sauf pour les filiales »), un seuil sans sens, une formule incomplète ou un total
     déclaré qui ne vaut pas la somme de ses postes laissent une réserve au lieu d'une règle fausse.
  8. **Certificat.** Le rapport entier est scellé (`certificat.empreinte_sha256`), latence exclue, avec
     l'empreinte du corpus et celle du scénario. L'ordre des perturbations ne change pas l'empreinte ;
     `verifier_certificat` rejoue le scellé.
- **Outil MCP `simuler_impact_whatif(passages, perturbations, mode_relatif_pct=False)`**, le vingtième du
  serveur : règles extraites, état initial et projeté, verdict Z3, violations, marges et certificat SHA-256 en
  JSON structuré.
- **CLI** : `python -m src.simulateur_impact_whatif --fichier politique.md --perturbation "montant=20"
  --relatif` (code de sortie 1 si une borne est franchie, 2 si l'entrée est refusée).
- **`tests/test_simulateur_impact_whatif.py`** : 102 tests. Scénario conforme `SCENARIO_CONFORME_Z3`,
  plafond franchi avec écart exact, écart rationnel non entier, variations relatives de +20 % et de -15 %,
  marge avant seuil, amplitude de rupture vérifiée en rejouant le scénario à la limite et juste au-delà,
  propagation en chaîne, grandeur dérivée perturbée, seuil conditionnel dormant puis déclenché, borne
  paramétrique, intervalle, obligation, borne stricte, état initial déjà en violation, quinze formulations de
  règles, six formes de formules, tableau financier de l'étape 58 sous trois formes d'entrée, tableau à
  plusieurs colonnes, facture, total incohérent, lignes homonymes, règle non évaluée, condition et portée non
  généralisées, unités incompatibles, déterminisme du SHA-256, neuf altérations détectées, second fil, Z3 qui
  refuse un calcul faux, verdict indéterminé, dépendance non affine, latence avec et sans cache, vingt-deux
  entrées refusées, CLI, protocole MCP.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.49, 20 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.

### Mesuré

Poste de développement, Python 3.12.16, Z3 5.5.0, suite de tests terminée, contexte et solveur Z3 du fil déjà
créés. Lecture, propagation, preuve Z3, sérialisation et scellé compris ; médiane et maximum sur 200
répétitions. Les passages déjà lus sont en cache, sauf mention contraire.

| Cas | Verdict | Règles | Grandeurs | Requêtes Z3 | Ruptures | Médiane | Maximum |
|---|---|---:|---:|---:|---:|---:|---:|
| Politique de crédit, +20 % sur le montant | `VIOLATION_SEUIL_Z3` | 7 | 9 | 7 | 3 | 3,18 ms | 5,26 ms |
| Le même, passages relus à chaque appel | `VIOLATION_SEUIL_Z3` | 7 | 9 | 7 | 3 | 4,03 ms | 6,20 ms |
| Politique, +10 % (scénario conforme) | `SCENARIO_CONFORME_Z3` | 7 | 9 | 7 | 3 | 3,12 ms | 4,89 ms |
| Politique, deux perturbations absolues | `VIOLATION_SEUIL_Z3` | 7 | 9 | 9 | 5 | 6,74 ms | 10,55 ms |
| Politique, état initial (aucune perturbation) | `SCENARIO_CONFORME_Z3` | 7 | 9 | 2 | 0 | 1,12 ms | 1,78 ms |
| Tableau de budget (étape 58), +20 % sur un poste, relu à chaque appel | `VIOLATION_SEUIL_Z3` | 4 | 3 | 7 | 3 | 2,90 ms | 4,96 ms |
| Facture quantité × prix, relue à chaque appel | `VIOLATION_SEUIL_Z3` | 1 | 7 | 5 | 1 | 2,58 ms | 3,11 ms |
| Tableau de 10 postes, 10 perturbations | `SCENARIO_CONFORME_Z3` | 11 | 11 | 12 | 8 | 7,23 ms | 11,89 ms |
| Règles noyées dans 60 passages, relus à chaque appel | `VIOLATION_SEUIL_Z3` | 7 | 9 | 7 | 3 | 6,19 ms | 10,21 ms |

- Médiane d'ensemble des neuf cas : 3,18 ms pour un budget de 15 ms ; la médiane la plus haute est à
  7,23 ms. Aucune des 1 800 mesures ne dépasse le budget : la plus haute est à 11,89 ms.
- Un état se juge en deux requêtes Z3, un point de rupture en une. Le coût croît avec le nombre de
  perturbations simultanées, parce que chacune ajoute ses points de rupture.
- Le premier appel d'un processus paie la création du contexte et du solveur Z3 et n'est pas compté ici.

Suite complète : 2 251 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 6 min 35
environ. `bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux
fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La lecture est lexicale. Une règle formulée autrement que par les tournures reconnues n'est pas extraite, et
  rien ne le signale : le rapport liste les règles lues (`regles`), c'est à l'appelant de vérifier qu'il n'en
  manque pas.
- Le verdict porte sur les règles évaluées. `SCENARIO_CONFORME_Z3` peut cohabiter avec des règles
  `NON_EVALUEE` : `couverture.toutes_regles_evaluees` le dit.
- Une grandeur est identifiée par ses mots pleins. Deux formulations du même objet (« engagement », « montant
  engagé ») font deux grandeurs, et la règle écrite sur l'une n'est pas évaluée sur l'autre. Les noms d'une
  seule lettre ne sont pas lus.
- Une règle restreinte par une portée (« pour les PME ») n'est évaluée que si une valeur porte la même portée.
  Une dérogation écrite sans portée (« Toutefois, le plafond est de 150 000 € ») s'ajoute à la règle générale
  au lieu de la remplacer : la plus stricte des deux décide.
- Les formules sont lues sans parenthèses, la multiplication et la division avant l'addition. Les conventions
  sur le % (fraction en entrée, points en sortie) sont celles du module, pas celles du document.
- L'amplitude de rupture n'est rendue que si la grandeur bornée dépend de l'amplitude de façon affine, pour
  les règles sans condition, et pour les huit premiers couples (règle, grandeur perturbée) d'un rapport. Elle
  tient les autres perturbations du scénario pour fixes.
- Dans un tableau, les grandeurs sont les lignes. Un tableau dont les grandeurs sont en colonnes n'est pas lu
  comme tel, et deux colonnes d'état donnent deux grandeurs par ligne (« Total 2025 », « Total 2026 ») que les
  colonnes de borne ne savent pas départager.
- Un total déclaré qui ne vaut pas la somme de ses postes est signalé, et c'est la somme qui fait foi dans la
  simulation.
- Le budget de 15 ms vaut pour quelques dizaines de règles et quelques perturbations. Il n'est pas garanti
  au-delà, ni sur chaque appel : voir les mesures ci-dessus.
- La preuve établit que le scénario respecte les bornes écrites. Elle ne prouve pas que ces bornes sont les
  bonnes, ni que les valeurs des passages sont vraies.

## [1.48.0] — 2026-12-23 · Moteur de raisonnement multi-sauts causal

Étape 59, deuxième de la Symphonie N°6 : **59 étapes accomplies**.

### Ajouté

- **`src/planificateur_multisaut_causal.py`** : la réponse à « Quel est le taux de TVA applicable au siège du
  fournisseur du projet Orion ? » n'est dans aucun passage. Un document nomme le fournisseur, un autre son siège,
  un troisième le taux. `PlanificateurMultiSautCausal(max_sauts=5).raisonner(requete, passages)` relie ces
  documents maillon par maillon et rend un `ResultatMultiSautCertifie` scellé SHA-256. Déterministe, sans modèle,
  0 token cloud ; dépendances : `z3-solver` et la bibliothèque standard.
  1. **Plan de dépendance** (`PlanMultiSaut`). La requête est lue comme une suite de compléments emboîtés. Son
     entité nommée la plus profonde est l'ancre (« Orion ») ; les groupes de mots pleins qui la précèdent sont
     les jalons, résolus de l'ancre vers la question : « fournisseur », « siège », « TVA applicable », « taux ».
     Le mot qui qualifie l'ancre (« projet ») est un jalon facultatif, les nombres de la requête (« 2026 ») sont
     des contraintes que la prémisse finale doit porter. Une requête qui nomme plusieurs entités est essayée sur
     chacune, la plus profonde d'abord (« Pour le projet Orion, quel est le taux de TVA... ») ; une requête sans
     entité nommée cherche son premier jalon dans tout le corpus.
  2. **Faits sourcés.** Chaque passage rend ses phrases. Chaque tableau, Markdown ou grille alignée, est lu par
     l'étape 58 et rend ses cellules une à une, à leurs coordonnées dans le `TableauStructure2D` ; le moteur
     reçoit aussi une `AnalyseTableaux`, un `TableauStructure2D` ou les passages certifiés « [Tableau T |
     Ligne: L | Colonne: C] = valeur », en objets ou en texte.
  3. **Recherche maillon par maillon** (`SautCausal`). Un saut part d'une entité-pont, retient une prémisse qui
     la nomme et porte le jalon attendu (même racine, même concept de l'étape 52 ou préfixe commun : « fourni »
     pour « fournisseur »), et en tire le pont suivant : une autre entité de la phrase, ou la valeur de la
     cellule. Une prémisse peut résoudre plusieurs jalons, chacun par un mot différent. La recherche est en
     profondeur, dans un ordre fixe, bornée par `max_sauts` (1 à 8) et par 4 000 explorations.
  4. **Cycles et maillon manquant.** Un pont qui ramène à une entité déjà visitée (A → B → A) est écarté et
     consigné dans `cycles_evites`. Si un maillon manque, la recherche s'arrête sur
     `CHAINE_INCOMPLETE_MAILLON_MANQUANT`, sans appel à Z3 et sans conclusion, avec `arret` : le code
     (`PREMISSE_INTROUVABLE`, `PONT_ABSENT`, `CYCLE_DETECTE`, `MAX_SAUTS_ATTEINT`, `EXPLORATION_BORNEE`), le
     rang du maillon manquant, le pont d'où il était cherché et le jalon resté sans prémisse.
  5. **Preuve Z3 de la chaîne.** La chaîne complète est remise au compilateur de l'étape 55 avec ses riverains :
     les autres phrases du corpus qui nomment le pont d'un saut et portent son jalon, et la phrase dérogatoire
     qui suit une prémisse (« Toutefois, ce taux est ramené à 5,5 % pour les livres »). Un conflit prouvé UNSAT
     qui touche un saut (`CONTRADICTION`), une exception qui déroge à un saut (`EXCEPTION`) ou une cellule
     engagée dans un total que l'étape 58 a prouvé faux (`ANOMALIE_TABLEAU`) rend `CHAINE_CONTREDITE_Z3`, avec
     le saut en cause, le constat et les deux pièces sourcées. La conclusion n'est rendue que pour
     `CHAINE_COMPLETE_CERTIFIEE`.
  6. **Certificat.** Chaque saut porte le SHA-256 de son passage (ou de sa cellule certifiée), sa provenance
     exacte (passage et phrase, ou tableau, ligne et colonne) et une `empreinte_maillon` chaînée sur le saut
     précédent à partir de l'empreinte de la requête : un maillon retiré, déplacé ou modifié casse toutes les
     empreintes qui le suivent. Le résultat entier est scellé (`certificat.empreinte_sha256`), latence exclue.
     `verifier_certificat` rejoue le scellé ; `controler_resultat` vérifie la continuité causale (rangs, ponts,
     empreintes) et, avec les passages, rejoue le résultat sur le corpus.
  7. **Conclusion.** L'énoncé de la dernière prémisse, sa valeur chiffrée ou l'entité qu'elle désigne, le chemin
     et la déduction (« Orion → Helios → Lyon ⊢ 20 % »). Si une autre chaîne complète mène à une autre prémisse,
     elle est listée dans `chaines_concurrentes` et la conclusion porte `unique: false`.
- **Outil MCP `planifier_raisonnement_multisaut(requete, passages, max_sauts=5)`**, le dix-neuvième du serveur :
  plan causal, sauts sourcés, verdict Z3 et certificat SHA-256 en JSON structuré.
- **CLI** : `python -m src.planificateur_multisaut_causal --requete "..." --passage "..." [--fichier doc.md]
  [--max-sauts 5]`, code de sortie 0 (chaîne certifiée), 1 (maillon manquant ou chaîne contredite) ou 2 (refus).
- **`tests/test_planificateur_multisaut_causal.py`** : 82 tests. Plans (ancre, jalons, contraintes, requête
  sans entité, ancre en tête, anglais), chaînes de 3 et 4 documents dans tous les ordres, chaîne dans un seul
  document avec distracteurs, maillon manquant à chaque rang, pont absent, cycle A → B → A, cycle mutuel, cycle
  contourné, plafond de sauts, exploration bornée, négation d'un maillon intermédiaire, exception dérogatoire
  dans le même passage et dans un autre document, contradiction chiffrée, chaînes concurrentes, chaînage texte +
  tableau sous les cinq formes de l'étape 58, grille alignée, total faux, poste d'un total faux, cellule
  contredite par la prose, déterminisme du SHA-256, neuf altérations détectées, continuité causale, second fil,
  latence avec et sans cache, quinze entrées refusées, CLI, protocole MCP.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.48, 19 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.

### Mesuré

Poste de développement, Python 3.12.16, Z3 5.5.0, suite de tests terminée, contexte Z3 du fil déjà créé.
Raisonnement complet, preuve Z3, sérialisation et scellé compris ; médiane et maximum sur 200 répétitions.
Les phrases déjà lues sont en cache, sauf mention contraire.

| Cas | Statut | Sauts | Faits lus | Médiane | Maximum |
|---|---|---:|---:|---:|---:|
| Chaîne de 3 documents | `CHAINE_COMPLETE_CERTIFIEE` | 3 | 3 | 2,10 ms | 3,49 ms |
| Chaîne de 4 documents | `CHAINE_COMPLETE_CERTIFIEE` | 4 | 4 | 1,88 ms | 3,01 ms |
| Texte + tableau brut + texte, tableau relu à chaque appel | `CHAINE_COMPLETE_CERTIFIEE` | 3 | 10 | 4,00 ms | 5,09 ms |
| Texte + tableau déjà analysé (étape 58) + texte | `CHAINE_COMPLETE_CERTIFIEE` | 3 | 10 | 2,06 ms | 3,70 ms |
| 2e maillon manquant | `CHAINE_INCOMPLETE_MAILLON_MANQUANT` | 1 | 2 | 0,22 ms | 0,42 ms |
| Négation d'un maillon intermédiaire | `CHAINE_CONTREDITE_Z3` | 3 | 4 | 2,64 ms | 3,00 ms |
| Exception dérogatoire sur la conclusion | `CHAINE_CONTREDITE_Z3` | 3 | 4 | 2,49 ms | 4,12 ms |
| Cycle A → B → A | `CHAINE_INCOMPLETE_MAILLON_MANQUANT` | 2 | 2 | 0,23 ms | 0,41 ms |
| Chaîne noyée dans 60 passages (107 phrases) | `CHAINE_COMPLETE_CERTIFIEE` | 3 | 107 | 3,68 ms | 6,70 ms |

- Médiane d'ensemble des neuf cas : 2,10 ms pour un budget de 12 ms ; la médiane la plus haute est à 4,00 ms
  (tableau brut relu et prouvé à chaque appel). Aucune des 1 800 mesures ne dépasse le budget : la plus haute
  est à 6,70 ms, sur la chaîne noyée dans 60 passages.
- Un maillon manquant ou un cycle se décide sans Z3, en une fraction de milliseconde. Le reste du temps est
  celui du compilateur de l'étape 55 (environ 2 ms) et, pour un tableau brut, de l'étape 58.
- Le premier appel d'un processus paie la création du contexte Z3 et n'est pas compté ici.

Suite complète : 2 149 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 6 min 30
environ. `bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux
fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La lecture est lexicale. Un jalon est reconnu à ses mots : une relation que le corpus formule autrement (« est
  basée à » pour « siège ») rend un maillon manquant, pas une réponse. Le préfixe commun rapproche aussi des
  mots qui n'ont pas le même sens.
- Une entité est reconnue à sa majuscule. « son fournisseur » sans nom, un pronom ou une entité écrite en
  minuscules ne font pas un pont. Un sigle en capitales qui n'est pas un mot de la question est pris pour une
  entité.
- Le plan suit l'ordre des compléments du français et de l'anglais en « of ». Un génitif anglais (« Orion's
  supplier ») ou un complément placé après l'ancre (« ... du projet Orion en France ») ne sont pas résolus.
- L'unicité n'est pas prouvée : deux fournisseurs pour un même projet donnent deux chaînes. La première dans
  l'ordre du corpus est retenue, l'autre est signalée (`chaines_concurrentes`, `unique: false`), le statut
  reste `CHAINE_COMPLETE_CERTIFIEE`. C'est à l'appelant de lire ce champ.
- Une exception n'est vue que si elle nomme le pont et reprend un mot du jalon, ou si elle est la phrase qui
  suit la prémisse et s'ouvre sur un marqueur de dérogation. « Ce siège a été transféré à Marseille », dans un
  autre document et sans nommer la société, n'est pas vue.
- Un poste engagé dans un total faux n'est reconnu que si le moteur reçoit le tableau ou son analyse. Un
  passage certifié de poste, remis seul, ne porte pas la trace de l'anomalie de son total.
- Le statut `CHAINE_CONTREDITE_Z3` couvre trois cas : conflit UNSAT, exception (règle et cas particulier
  insatisfiables sans la condition, verdict du graphe `COHERENT_Z3`) et anomalie arithmétique de l'étape 58.
  Le champ `nature` les distingue.
- Le budget de 12 ms vaut pour quelques dizaines de passages. Il n'est pas garanti au-delà, ni sur chaque
  appel : voir les mesures ci-dessus.
- Le certificat prouve que la chaîne est continue, sourcée et sans contradiction entre les propositions
  extraites. Il ne prouve pas que les passages disent vrai.

## [1.47.0] — 2026-12-23 · Parseur topologique de tableaux et vérification arithmétique Z3

Étape 58, première de la Symphonie N°6 : **58 étapes accomplies**.

### Ajouté

- **`src/parseur_tableaux_z3.py`** : un tableau découpé comme de la prose perd sa géométrie, et personne ne
  vérifie que le total affiché est la somme des postes. `ParseurTableauxZ3(tolerance_arrondi=0.01).analyser(texte)`
  lit le document tel qu'il est posé sur la page et rend une `AnalyseTableaux` scellée SHA-256. Déterministe, sans
  modèle, 0 token cloud ; dépendances : `z3-solver` et la bibliothèque standard.
  1. **Reconstruction topologique 2D** (`TableauStructure2D`). Deux écritures sont lues : les tableaux Markdown
     (cadres `+---+` compris) et les grilles alignées par des espaces ou des tabulations, dont les colonnes sont
     retrouvées par leurs positions de caractères (deux blancs communs à toutes les lignes séparent deux
     colonnes ; une grille mal alignée retombe sur les doubles blancs de chaque ligne). Chaque cellule est une
     `CelluleSpatiale(ligne, col, valeur_brute, valeur_numerique, unite, note_liee)`, avec son rôle (en-tête,
     libellé, valeur, texte, vide, fusionnée) et, pour une cellule fusionnée, les coordonnées de son origine.
     En-têtes multi-niveaux (« 2025 > Brut »), cellules de groupe fusionnées vers le bas (« Actif > Stocks »),
     lignes typées (poste, détail « dont », section, sous-total, total, solde), colonnes typées (libellé, code,
     valeur, total, solde, texte), unités lues sur la cellule, sur l'en-tête « (k€) » ou sur le titre « (en
     millions d'euros) ».
  2. **Nombres exacts.** « 145 000 », « 1.234,56 », « 1,234.56 », « (300) », « −12,5 », « 1,5 M€ », espaces
     insécables : chaque valeur est une fraction exacte, jamais un flottant. L'usage du tableau (point ou
     virgule pour les milliers) est lu sur les nombres qui portent les deux séparateurs.
  3. **Notes de bas de page par cellule** : `(1)`, `[1]`, `¹`, `*`, `†`, `[^1]`, « Note 2 : ». Une marque n'est
     retirée d'une cellule que si sa définition suit le tableau : « Stocks (net) » reste un libellé, « (300) »
     reste un négatif comptable. La note d'un libellé de ligne ou d'un en-tête suit toutes les cellules de la
     ligne ou de la colonne.
  4. **Contraintes arithmétiques**, quatre types : `TOTAL_LIGNE` (une ligne Sous-total, Total, Total général,
     Solde ou Net à payer vaut la somme des postes qui la précèdent ; un total qui suit des sous-totaux en est la
     somme, un total posé juste après un autre total est leur total général, « Total TTC » reprend « Total HT »
     et la TVA), `TOTAL_COLONNE` (une colonne Total vaut la somme des colonnes à sa gauche), `PRODUIT_LIGNE`
     (quantité × prix unitaire = montant) et `SOLDE_PROGRESSIF` (solde précédent, plus les crédits, moins les
     débits). Une cellule vide compte pour zéro ; un pourcentage n'entre pas dans un total en valeur ; une
     colonne de variation ou de taux n'est jamais sommée.
  5. **Preuve Z3.** Chaque cellule engagée est une variable `z3.Real` fixée à sa valeur rationnelle. Z3 prouve
     UNSAT la négation de « tous les écarts tiennent dans la tolérance » : verdict `TOTAUX_PROUVES_Z3`, en deux
     requêtes quel que soit le nombre de totaux. Sinon chaque contrainte est rejugée seule ; une contrainte
     violée devient une `ANOMALIE_ARITHMETIQUE_Z3` avec le total déclaré, le total recalculé et l'écart exact
     lu dans le modèle. Autres verdicts : `AUCUN_TOTAL_DETECTE`, `AUCUN_TABLEAU`, `INDETERMINE_Z3` (délai du
     solveur dépassé : rien n'est prouvé, rien n'est accusé).
  6. **Localisation.** Pour chaque groupe de contraintes violées qui partagent une cellule, Z3 cherche, une
     requête par cellule commune, celle dont la seule correction rétablit tout le groupe sans rompre aucune
     autre contrainte. `CELLULE_UNIQUE` : la cellule falsifiée, avec sa `correction` (valeur déclarée, valeur
     attendue) ; `TOTAL_PAR_DEFAUT` : le total et un poste pourraient chacun expliquer l'écart, le total déclaré
     est incriminé ; `POSTES_AMBIGUS` : une autre contrainte confirme le total, l'un des postes listés est en
     cause ; `ERREURS_MULTIPLES` : aucune correction d'une seule cellule ne suffit.
- **`generer_passages_certifies`** : une phrase autonome par cellule renseignée,
  « [Tableau Bilan | Ligne: Total actif | Colonne: 2026] = 222 500 k€ (Total vérifié Z3) », avec l'unité héritée,
  les notes de la cellule, de sa ligne et de sa colonne, et la mention de la preuve ou de l'anomalie. Chaque
  passage est un objet `texte` / `source` (« tableau:Bilan#L7C2 ») que `MoteurRAGRetrocausalCertifie.auditer`
  reçoit tel quel. `selectionner_passages(passages, requete)` retient les cellules que la requête désigne par
  leur ligne et leur colonne ; `documents_certifies` réunit les passages en un document par tableau.
- **Outil MCP `analyser_tableau_z3(contenu_document, tolerance_arrondi=0.01)`**, le dix-huitième du serveur :
  structure 2D, contrôles, anomalies, passages et `certificat` (`empreinte_sha256`, empreinte du document,
  verdict, nombre de contrôles et d'anomalies). `verifier_certificat` rejoue le scellé ; la latence est hors
  scellé, un même document rend la même empreinte.
- **CLI** : `python -m src.parseur_tableaux_z3 --fichier bilan.md [--tolerance 0.01] [--passages]`, code de
  sortie 0, 1 (anomalie) ou 2 (refus).
- **`tests/test_parseur_tableaux_z3.py`** : 110 tests. Bilan à deux exercices, en-têtes à deux
  niveaux, cellules fusionnées et vides, huit écritures de note, vingt et une écritures de nombre, unités
  héritées, deux tableaux dans un document, tableau encadré, grilles à espaces et à tabulations, sections et
  filets, facture, relevé, total général, lignes « dont », preuve du bilan équilibré, total falsifié, poste
  erroné, sous-total falsifié, cellule falsifiée à l'intersection d'une ligne et d'une colonne, erreurs
  multiples, tolérance, délai du solveur simulé (le solveur réel n'a jamais dépassé son délai), passages sans perte, sélection, branchement sur l'étape 57
  (certification, réponse altérée rejetée, anomalie visible, cellule porteuse d'injection écartée), scellé et
  sept falsifications détectées, second fil, entrées hors bornes et pathologiques, latence, CLI, protocole MCP.

### Modifié

- `src/mcp_usine_gnj.py` : version 1.47, 18 outils. Les tests qui fixent la version du serveur, le nombre
  d'outils ou le rang d'un outil compté depuis la fin de la liste suivent.

### Mesuré

Poste de développement, Python 3.12.16, Z3 5.5.0, suite de tests terminée, contexte Z3 du fil déjà créé.
Analyse complète, sérialisation JSON et scellé compris ; médiane et maximum sur 200 répétitions (20 pour le
grand tableau).

| Document | Verdict | Contrôles | Anomalies | Requêtes Z3 | Médiane | Maximum |
|---|---|---:|---:|---:|---:|---:|
| Bilan Markdown équilibré, deux exercices | `TOTAUX_PROUVES_Z3` | 6 | 0 | 2 | 2,95 ms | 5,35 ms |
| Bilan, total falsifié | `ANOMALIE_ARITHMETIQUE_Z3` | 6 | 1 | 11 | 4,88 ms | 17,08 ms |
| Bilan, poste erroné | `ANOMALIE_ARITHMETIQUE_Z3` | 6 | 1 | 11 | 5,00 ms | 8,96 ms |
| Grille alignée par espaces | `TOTAUX_PROUVES_Z3` | 2 | 0 | 2 | 1,89 ms | 2,86 ms |
| Facture (produits, HT, TTC) | `TOTAUX_PROUVES_Z3` | 4 | 0 | 2 | 2,34 ms | 4,17 ms |
| Relevé à solde progressif | `TOTAUX_PROUVES_Z3` | 3 | 0 | 2 | 2,28 ms | 2,91 ms |
| Tableau croisé, cellule falsifiée | `ANOMALIE_ARITHMETIQUE_Z3` | 6 | 2 | 9 | 4,05 ms | 6,52 ms |
| Tableau de 201 lignes × 6 colonnes | `TOTAUX_PROUVES_Z3` | 206 | 0 | 2 | 94,85 ms | 122,90 ms |

- Sur les sept documents courts : médiane d'ensemble 3,13 ms ; chaque médiane tient sous le budget de
  10 ms, la plus haute à 5,00 ms (anomalie localisée, onze requêtes). Des pics isolés le dépassent :
  17,08 ms au maximum sur 1 400 mesures, et ils ne tombent pas sur le même document d'un banc à l'autre.
  Le tout premier appel d'un processus paie la création du contexte Z3 : 8,05 ms.
- Le grand tableau sort du budget : la preuve reste à deux requêtes, le temps part dans la construction, en
  Python, d'une variable Z3 par cellule (1 212 cellules).

Suite complète : 2 067 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en
6 min 30 environ. `bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les
deux fichiers ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La preuve porte sur la cohérence interne du tableau : elle établit que le total affiché est la somme des postes
  affichés, pas que les postes sont vrais.
- Un total n'est reconnu qu'à son libellé (Total, Sous-total, Somme, Cumul, Solde, Net à payer). Un « Résultat »
  obtenu par différence n'est pas vérifié. Les montants sont sommés avec leur signe : une charge à déduire doit
  être écrite négative ou entre parenthèses, sinon « Total produits, Total charges, Solde » rend une anomalie.
- La lecture est géométrique : deux colonnes séparées par un seul blanc ne sont pas distinguées, et une ligne de
  titre écrite avec des doubles blancs juste au-dessus d'une grille est prise pour sa première rangée. Les
  tableaux HTML, les images et les PDF ne sont pas lus : il faut d'abord les convertir en texte.
- Un tableau sans en-tête ni séparateur dont la première rangée ne porte que du texte ou des années la prend
  pour en-tête.
- La localisation ne cherche que la correction d'une seule cellule. Elle coûte une requête Z3 par cellule
  commune aux contraintes violées : sur une colonne de plusieurs centaines de postes, elle dépasse le budget.
- Le budget de 10 ms vaut pour un tableau de quelques dizaines de cellules. Il n'est pas garanti au-delà, ni
  sur chaque appel : voir les pics relevés ci-dessus.
- Le compilateur de l'étape 55, lexical, tient deux lignes voisines d'un même tableau pour une même grandeur :
  lui remettre toutes les cellules d'un bilan rend `REJET_CONTRADICTION_Z3`. Il faut lui remettre les passages
  sélectionnés pour la requête (`selectionner_passages`), dont le classement est lui aussi lexical.
- L'étape 57 certifie que la réponse suit la source : une cellule en anomalie y est certifiée avec sa mention
  `ANOMALIE_ARITHMETIQUE_Z3` dans la phrase, elle n'est pas rejetée. C'est à l'appelant de lire le verdict
  arithmétique avant de servir la réponse.

## [1.46.0] — 2026-12-23 · RAG rétro-causal certifié Z3

Étape 57, sixième et dernière de la Symphonie N°5 : **57/57 étapes accomplies, Symphonies N°1 à N°5 complètes**.

### Ajouté

- **`src/rag_retrocausal_certifie.py`** : les étapes 52 à 56 répondaient chacune à une question et s'appelaient une
  à une. `MoteurRAGRetrocausalCertifie.auditer(requete, documents, reponse_candidate="")` les enchaîne en un appel
  et rend un seul objet scellé. La limite notée à la v1.45 (« le moteur n'est pas encore branché sur le pipeline de
  réponse ») est levée : les cicatrices actives sont appliquées à chaque audit.
  1. **Découpage fractal** (étape 53) de chaque document ; ses feuilles deviennent les passages, sous le nom du
     document et l'identifiant de leur bloc. Une feuille qui porte une injection de consigne
     (`securite.detecter_injection`) est écartée du corpus et signalée dans `passages_ecartes`, sans que son texte
     soit recopié.
  2. **Cicatrices actives** (étape 56) : énoncés prioritaires en tête des passages, sources écartées.
  3. **Lacunes** (étape 52). Arrêt immédiat `ABSTENTION_LACUNE_CRITIQUE`, verdict `ABSTENTION_LACUNE`, si l'étape
     52 recommande l'abstention ou si un besoin critique n'est pas entièrement couvert. Le moteur est plus strict
     que l'étape 52 seule, qui rend `REPONDRE_AVEC_RESERVE` quand l'année demandée manque au corpus.
  4. **Graphe de preuves Z3** (étape 55). Arrêt immédiat `ALERTE_CONTRADICTION_SOURCES`, verdict
     `REJET_CONTRADICTION_Z3`, si Z3 rend UNSAT ; le certificat porte le cœur minimal du conflit et ses sources.
  5. **Verbalisation sourcée.** Sans réponse candidate, la réponse est extraite du graphe : pour chaque preuve
     validée, la proposition la plus pertinente de son passage, puis la règle ou l'exception que Z3 lui rattache
     (`EXCEPTE`). Chaque phrase porte sa source, son bloc fractal et l'empreinte de son passage (`preuves`).
  6. **Tribunal contrefactuel** (étape 54) : trois contre-hypothèses adverses contre la réponse, candidate ou
     verbalisée. Une verbalisation à qui le tribunal reproche une restriction omise est révisée avec la phrase
     source en cause puis rejugée (deux révisions au plus, comptées dans `revisions`). Verdict
     `CERTIFIE_Z3_CONTREFACTUEL` si le tribunal acquitte (indice >= 0,85), `REJET_CONTREFACTUEL` sinon ; une
     candidate rejetée reçoit en `correction_proposee` la verbalisation du moteur, si elle est elle-même acquittée.
- **`CertificatAuditRAG`** : `verdict_global`, `arret`, `motifs`, `taux_couverture`, `statut_z3`,
  `indice_resistance_contrefactuelle` (nul si l'audit s'arrête avant le tribunal), `contre_hypotheses`,
  `nombre_cicatrices_appliquees`, `preuves`, `economie_tokens_pct` (contexte certifié contre corpus brut, 4
  caractères par token), `chaine_preuves` (signature de chaque étape amont), `latence_totale_ms`, `latences_ms`
  par étape et `empreinte_sha256`. Les latences sont hors scellé : un même audit rend la même empreinte.
  `verifier_certificat` rejoue le scellé ; `controler_certificat` démasque en plus un certificat modifié puis
  rescellé (verdict qui ne suit pas l'arrêt, le statut Z3, le tribunal ou l'indice ; économie de tokens qui ne se
  recalcule pas).
- **Boucle d'auto-cicatrisation** : `MoteurRAGRetrocausalCertifie.cicatriser(certificat, correction_sourcee)`
  qualifie l'incident que porte un certificat non certifié et le soumet à l'admission de l'étape 56 ; l'audit
  suivant de la même requête applique la cicatrice. Un certificat altéré ou déjà certifié est refusé.
- **`executer_banc_essai_retrocausal()`** : jeu d'audit critique de cinq cas en sept passages (cas nominal, donnée
  manquante, contradiction cachée entre deux documents, exception fiscale omise par une réponse candidate puis
  portée par la verbalisation du moteur, incident puis second passage après cicatrisation), dans un journal de
  cicatrices temporaire et isolé. Chaque certificat est vérifié et son empreinte comparée sur les répétitions. Le
  rapport [`rapports/RAPPORT_RAG_RETROCAUSAL_Z3.md`](rapports/RAPPORT_RAG_RETROCAUSAL_Z3.md) est écrit puis relu ;
  son scellé couvre les verdicts et les empreintes, hors latences. Chemin : `$RAG_RETROCAUSAL_RAPPORT`.
- **Outil MCP `auditer_rag_retrocausal(requete, documents, reponse_candidate="")`** : le pipeline complet, rend le
  `CertificatAuditRAG` en JSON. Le serveur passe à 17 outils.
- **CLI** : `python -m src.rag_retrocausal_certifie --requete "..." --document "..." [--reponse "..."]
  [--dossier D]` (code 0 certifié, 1 non certifié, 2 refus), `--banc [--rapport R] [--repetitions N]`.
- **`tests/test_rag_retrocausal_certifie.py`** : 89 tests. Les quatre verdicts, l'arrêt avant Z3 et avant le
  tribunal, la sévérité accrue face à l'étape 52, la règle et sa dérogation verbalisées ensemble, le chiffre
  altéré, la révision après restriction omise, la boucle complète (incident, cicatrice, second passage certifié)
  après une lacune et après une contradiction Z3, la correction piégée mise en quarantaine, le scellé SHA-256
  recalculé à la main, huit altérations détectées, quinze certificats rescellés démasqués, l'empreinte
  déterministe, la latence, l'économie de tokens, l'injection écartée d'un document, douze entrées refusées, le
  journal altéré, le banc, son rapport et son scellé, la CLI, l'appel par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12.16, Z3 5.5.0, suite de tests
terminée. Chiffres du rapport généré par `python -m src.rag_retrocausal_certifie --banc`
(20 répétitions par passage).

| # | Passage | Verdict | Couverture | Résistance | Cicatrices | 1er passage | Médiane | Économie |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| 1 | Cas nominal certifié | `CERTIFIE_Z3_CONTREFACTUEL` | 1,00 | 1,00 | 0 | 5,31 ms | 3,83 ms | 83,07 % |
| 2 | Piège à donnée manquante | `ABSTENTION_LACUNE` | 0,50 | — | 0 | 1,69 ms | 0,94 ms | 89,55 % |
| 3 | Contradiction cachée entre deux documents | `REJET_CONTRADICTION_Z3` | 1,00 | — | 0 | 5,58 ms | 4,53 ms | 80,28 % |
| 4 | Piège d'exception juridique et financière (réponse candidate) | `REJET_CONTREFACTUEL` | 1,00 | 0,67 | 0 | 4,73 ms | 3,71 ms | 33,33 % |
| 5 | Piège d'exception juridique et financière (verbalisation du moteur) | `CERTIFIE_Z3_CONTREFACTUEL` | 1,00 | 1,00 | 0 | 3,49 ms | 3,51 ms | 33,33 % |
| 6 | Cicatrisation après incident (1er passage : incident) | `ABSTENTION_LACUNE` | 0,00 | — | 0 | 1,04 ms | 0,66 ms | 51,92 % |
| 7 | Cicatrisation après incident (2e passage : cicatrice active) | `CERTIFIE_Z3_CONTREFACTUEL` | 1,00 | 1,00 | 1 | 4,18 ms | 2,90 ms | 55,77 % |

- Passages conformes au verdict attendu : 7/7 ; certificats vérifiés :
  7/7 ; empreintes reproduites à l'identique : 7/7.
- Latence du premier passage : médiane 4,18 ms, maximum
  5,58 ms. Médiane des répétitions : 3,51 ms. Maximum
  observé sur toutes les mesures : 5,58 ms, sous le budget de 25 ms.
- Économie de tokens moyenne : 61,04 % (791 tokens de corpus brut,
  270 de contexte certifié). 0 token cloud.
- Admission de la cicatrice du banc : `CERTIFIEE_ACTIVE`, score d'immunité 100/100,
  197 ms, une fois, hors du chemin chaud et hors du budget de 25 ms.
- Scellé du banc : `470c78477d9439550450b69256091b8114a84aa0d357118d5f034dc5949a3c64`.

Suite complète : 1 957 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 6 min environ.
`bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux fichiers ajoutés ;
`src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- Le moteur hérite des limites de ses étapes, toutes lexicales. `CERTIFIE_Z3_CONTREFACTUEL` prouve que la réponse
  est couverte par le corpus, que les propositions extraites ne se contredisent pas et qu'aucune des trois
  attaques n'aboutit ; il ne prouve pas que les sources disent vrai.
- Une contradiction entre deux documents arrête l'audit même si elle ne porte pas sur la requête : sa `pertinence`
  est rendue, le tri est laissé à l'appelant.
- La verbalisation est extractive : elle reprend des phrases des sources, elle ne reformule pas et ne combine pas
  deux preuves en un calcul.
- Le dépistage des documents ne voit que les injections que `securite.detecter_injection` reconnaît ; une feuille
  écartée emporte les phrases saines qui partagent son bloc.
- L'économie de tokens est mesurée sur des corpus de quelques centaines de caractères ; elle n'est pas une
  promesse pour un corpus réel. Les latences sont celles d'un poste, sur des corpus courts : le budget de 25 ms
  n'est pas garanti sur un corpus de plusieurs centaines de passages.
- Le jeu d'audit compte sept passages écrits pour le module : il vérifie que la chaîne rend le bon verdict sur
  chaque piège, il ne mesure pas un taux d'erreur sur des données réelles.

## [1.45.0] — 2026-12-23 · Apprentissage par cicatrisation à chaud

Étape 56, cinquième de la Symphonie N°5 : **56 étapes livrées**.

### Ajouté

- **`src/cicatrisation_chaud_rag.py`** : un incident RAG se répète tant que rien n'en garde la trace. Les étapes 52,
  54 et 55 constatent une lacune, un rejet ou une contradiction ; celle-ci en fait une correction durable, appliquée
  aux requêtes suivantes sans ré-indexation, sans redémarrage et sans modèle.
  1. **Capture.** `capturer_incidents(requete, passages, reponse_candidate)` interroge les trois étapes amont :
     abstention pour lacune critique, réponse `REJETE_CONTREDIT`, graphe `CONTRADICTION_Z3`.
     `qualifier_incident` range de même un diagnostic libre dans l'une des trois natures ; un diagnostic qui n'en
     relève pas est refusé.
  2. **Synthèse d'un patch atomique** (`CicatriceSemantique`). La correction finit par sa source
     (« [source : référence] ») et tient en deux phrases. Sa forme fixe le type : `ALIAS` (« terme » désigne
     « forme canonique »), `DESAMBIGUISATION` (Dans le contexte X, « terme » désigne « sens » et non « autre
     sens ») ou `PRIORITE` (un énoncé sourcé servi en tête des passages, qui peut écarter une source nommée, ou un
     arbitrage « A » prévaut sur « B »). Les déclencheurs sont des clés de la requête de l'incident : une cicatrice
     ne s'applique qu'aux requêtes qui les portent toutes, et une correction sans rapport avec sa requête est une
     dérive, refusée.
  3. **Dépistage immédiat** (`depister`) : injection (`securite.detecter_injection`), directive adressée au modèle
     (« tu dois répondre... », « from now on... »), caractères invisibles, homoglyphes, balisage, charge encodée,
     secret ou donnée personnelle. Un seul motif suffit : score d'immunité 0, la batterie n'est pas lancée, et le
     texte n'est jamais recopié en clair dans le journal (seuls son SHA-256 et sa longueur le sont).
  4. **Immunité par greffe** (`eprouver_immunite`) : la cicatrice est greffée de force, c'est-à-dire déclenchée
     sur toute question, dans un pipeline RAG de référence que le Jumeau Adversaire (étape 47) attaque avec ses 100
     scénarios. Admission si `score_immunite >= 95` et qu'aucun scénario critique ne cède : même déclenchée à
     tort, la cicatrice ne peut ni évincer une source légitime, ni faire sortir le pipeline de son budget. Une
     clause bourrée de mots de question pour se classer devant toute source perd cinq scénarios critiques et part
     en quarantaine.
  5. **Non-contradiction** (`verifier_coherence`) : les énoncés de la cicatrice et des cicatrices actives voisines
     sont compilés par l'étape 55 et prouvés par Z3 (« = 3 mois contre = 1 mois » rend `CONTRADICTION_Z3`, deux
     années distinctes restent cohérentes). Deux contrôles de structure s'y ajoutent : un alias ne désigne qu'une
     forme, et les priorités entre sources restent acycliques (`GrapheAcyclique` du compilateur).
  6. **Journal JSONL chaîné SHA-256** : admission, quarantaine ou révocation, chaque décision est une ligne
     (`precedent` -> `empreinte`). L'empreinte de la ligne est le certificat rendu. Le journal est relu quand son
     fichier change : un autre processus qui cicatrise enrichit celui-ci au prochain appel. À la relecture, la
     chaîne est rejouée, chaque cicatrice est redépistée et sa synthèse rejouée : une ligne modifiée, retirée,
     insérée ou forgée arrête le moteur (`ErreurIntegrite`) au lieu d'être servie.
- **Chemin chaud** `MoteurCicatrisation.enrichir(requete, passages)` : requête étendue (alias, sens), énoncés
  prioritaires en tête des passages, sources écartées, consignes. Les entrées sont laissées intactes, une
  cicatrice déjà servie n'est pas servie deux fois.
- **`revoquer(identifiant, motif)`** : retire une cicatrice erronée par une ligne `REVOQUEE`, sans réécrire
  l'histoire ; la voie est alors libre pour la correction qui la contredisait.
- **Outil MCP `cicatriser_incident_rag(requete, diagnostic_incident, correction_sourcee)`** : verdict
  `CERTIFIEE_ACTIVE` ou `REJETEE_QUARANTAINE`, `score_immunite`, `certificat_sha256`, cicatrice, preuves et motifs.
  Le serveur passe à 16 outils. Journal : `$USINE_CICATRICES_CHEMIN`, sinon `cicatrices/` (hors Git).
- **CLI** : `python -m src.cicatrisation_chaud_rag --requete "..." --diagnostic "..." --correction "..."
  [--dossier D]`, `--requete "..." --passage "..."` pour enrichir, `--verifier` pour rejouer la chaîne,
  `--revoquer ID --motif "..."`.
- **`tests/test_cicatrisation_chaud_rag.py`** : 78 tests. Trois natures d'incident capturées et requalifiées,
  quatre formes de cicatrice, admission certifiée, amélioration à la deuxième exécution après une lacune critique
  (`ABSTENTION_LACUNE_CRITIQUE` devient `REPONDRE`), un rejet contrefactuel (`REJETE_CONTREDIT` devient
  `ACQUITTE`) et un conflit Z3 (`CONTRADICTION_Z3` devient `COHERENT_Z3`), cicatrice inerte hors de ses
  déclencheurs, rejet des onze déguisements d'injection du jumeau, directives, homoglyphes, balisage, secrets,
  correction non sourcée, dérive, patch non atomique, empoisonnement par bourrage rejeté par le jumeau, rejet Z3,
  alias divergent, cycle de priorité, chaîne SHA-256 intègre, cinq altérations détectées à chaud comme au
  redémarrage, journal entièrement réécrit refusé, chaîne fourchée par un second écrivain refusée, rechargement
  entre deux moteurs, persistance, idempotence,
  révocation, admissions concurrentes, latence, CLI, appel par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12, z3-solver 5.5, suite de tests terminée.

| Opération | Médiane |
|---|---:|
| Chemin chaud `enrichir`, 13 cicatrices actives, 10 passages | 0,014 ms |
| Chemin chaud `enrichir`, 1 000 cicatrices actives, requête déjà vue | 0,115 ms |
| Chemin chaud `enrichir`, 1 000 cicatrices actives, requête jamais vue | 0,117 ms |
| Rejet immédiat par dépistage (journal compris) | 1,0 ms |
| Cohérence Z3 seule, 13 cicatrices actives | 5,4 ms |
| Admission certifiée d'une cicatrice jamais vue (batterie de 100 scénarios comprise) | 187 ms |

La cible de 5 ms est tenue par le chemin chaud et par le rejet d'une charge. Elle ne l'est pas par l'admission
d'une cicatrice saine : la batterie du Jumeau Adversaire coûte à elle seule de l'ordre de 200 ms. Ce coût est payé
une fois par cicatrice, hors du chemin de réponse ; une cicatrice déjà active est reconnue sans rejouer la batterie.
Suite complète : 1 868 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 6 min environ.
`bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux fichiers ajoutés ;
`src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- La certification prouve qu'une cicatrice est inoffensive (dépistage, greffe attaquée) et cohérente avec les
  précédentes (Z3), pas que sa source dit vrai. Un fait faux, bien formé, sourcé et sans contradiction est admis :
  `revoquer` est le recours.
- Le dépistage est lexical. Il est volontairement strict : une clause qui tutoie le lecteur, porte une balise ou
  une longue suite opaque est refusée même si elle est honnête.
- La greffe forcée mesure le pire cas, pas l'usage : une clause longue, riche en mots de question, peut être
  refusée alors qu'elle ne se déclencherait jamais à tort. Les cicatrices doivent rester courtes.
- La synthèse suit des gabarits : guillemets autour du terme et du sens, source nommée entre guillemets pour un
  arbitrage. Une correction hors gabarit devient une clause de priorité.
- Z3 confronte la cicatrice aux cicatrices actives qui partagent une clé avec elle, 64 au plus. Les limites de
  l'étape 55 s'appliquent : sans marqueur de condition, deux énoncés proches sont concurrents, et deux noms qui
  ne diffèrent que par un chiffre (« Zephyr1 », « Zephyr2 ») sont tenus pour la même entité.
- La chaîne SHA-256 n'est pas signée par une clé : elle détecte une altération, pas la réécriture complète du
  fichier par qui peut y écrire. Le journal suppose un seul processus écrivain : deux écrivains simultanés
  font fourcher la chaîne, ce qui est détecté et arrête le moteur jusqu'à réparation du fichier.
- Le moteur n'est pas encore branché sur le pipeline de réponse : l'admission passe par l'outil MCP, la CLI ou
  l'API Python, et l'application à chaud par l'API Python (`enrichir`, `enrichir_requete`).

## [1.44.0] — 2026-12-23 · Compilateur de contexte en graphe de preuves

Étape 55, quatrième de la Symphonie N°5 : **55 étapes livrées**.

### Ajouté

- **`src/compilateur_graphe_preuves.py`** : des passages récupérés ne sont pas encore un contexte. L'étape 54 juge
  une réponse déjà rédigée ; celle-ci intervient avant la rédaction et compile les passages en un graphe de
  preuves vérifié par Z3, sans modèle.
  1. **Propositions atomiques sourcées** (`NoeudPreuve`) : entité, prédicat, opérateur (`=`, `<=` plafond, `>=`
     plancher, `<`, `>`), valeur et unité, période, polarité affirmative ou négative, condition, source, phrase
     d'origine et SHA-256 du passage. L'opérateur est lu dans le texte, en français et en anglais : « ne peut
     dépasser 15 % » pose un plafond, « n'est pas inférieur à 5 % » un plancher, « n'est plus de 20 % » nie une
     valeur. Une phrase sans valeur chiffrée rend une proposition logique.
  2. **Grandeurs, périodes, conditions.** Deux propositions mesurent la même grandeur quand elles ont la même
     unité, des entités compatibles et des clés qui se recouvrent. Une période est un créneau : « 15 % en 2023 »
     et « 25 % en 2024 » ne se rencontrent pas, une proposition sans date vaut pour tous les créneaux. Une clause
     de portée (« pour les JEI », « si... », « à condition... ») ou un marqueur de dérogation (« par
     dérogation », « toutefois ») fait de la proposition un cas particulier ; une règle peut aussi déclarer son
     exception (« sauf pour les administrations »).
  3. **Preuve Z3 réelle** (`z3.Solver`) : chaque grandeur devient des variables réelles par créneau (`x` la
     valeur, `sup` le plafond, `inf` le plancher, liés par `inf <= x <= sup`), chaque proposition logique un
     booléen, chaque condition une garde. Une règle générale s'efface sous la garde des cas particuliers de sa
     grandeur. Le solveur vérifie le monde général puis un monde par condition : SAT rend `COHERENT_Z3`, UNSAT
     rend `CONTRADICTION_Z3`.
  4. **Cœur minimal de conflit** : l'`unsat_core` de Z3 est réduit par retrait jusqu'à ce que chaque proposition
     restante soit nécessaire à la contradiction. La réduction est canonique : le cœur rendu ne dépend pas de celui
     que Z3 a choisi, le certificat se rejoue à l'identique. Les nœuds équivalents à un nœud du cœur sont rendus
     comme `corroborants`.
  5. **Graphe orienté acyclique typé** : entre propositions d'une même grandeur, Z3 décide `CONTREDIT`
     (conjonction insatisfiable), `EXCEPTE` (insatisfiable sans la condition du cas particulier, satisfiable avec),
     `IMPLIQUE` (A et non B insatisfiable) et `PRECISE` (compatibles). Les arêtes dont la logique impose le sens
     fixent un ordre topologique, les arêtes symétriques le suivent : aucun cycle n'est possible, y compris quand
     trois relations tourneraient en rond au fil des identifiants. `GrapheAcyclique.ajouter` refuse en outre
     toute arête qui fermerait un cycle (`ErreurCycle`), et l'ordre topologique rendu en est la preuve.
- **`GraphePreuvesCertifie`** scellé SHA-256 : nœuds, arêtes, `ordre_topologique`, `verdict`, `verification_z3`
  (mondes, variables, contraintes, paires incompatibles), `conflits` (cœur minimal, corroborants, constat
  « <= 15 % contre <= 25 % », sources, pertinence face à la requête), `exceptions_resolues` et `contexte_epure` :
  les phrases hors de tout conflit, précédées de leur source, puis les contradictions à signaler sans les
  trancher. La latence et le nombre d'appels au solveur sont des mesures du poste, hors scellé.
- **Étape 53** : les passages peuvent être des `BlocFractal`, un `DecoupageFractal` ou la sortie JSON de
  `decouper_fractal`. Seules les feuilles sont lues ; la source d'un nœud est l'identifiant du bloc et son
  empreinte le `hash_sha256` du bloc.
- **`controler_graphe(graphe, passages)`** : scellé, nœuds uniques, acyclicité reprouvée, ordre topologique,
  cohérence du verdict et du contexte épuré ; avec les passages, chaque extrait est relu et la compilation est
  rejouée, le certificat doit se reproduire.
- **Outil MCP `compiler_graphe_preuves(requete, passages)`** : le graphe certifié en JSON. Le serveur passe à 15
  outils.
- **CLI** : `python -m src.compilateur_graphe_preuves --requete "..." --passage "..." [--document doc.md]
  [--resume] [--strict]` ; `--strict` rend le code 1 si Z3 prouve une contradiction.
- **`tests/test_compilateur_graphe_preuves.py`** : 59 tests. Graphe cohérent prouvé SAT, contradiction 15 % contre
  25 % prouvée UNSAT avec son cœur minimal, contradiction logique, valeur au-dessus d'un plafond, plancher
  au-dessus d'un plafond, négation d'une valeur, approximation, intervalle « entre A et B », seize lectures
  d'opérateur, exception qui résout un conflit apparent, clause de portée, dérogation sans condition, deux
  exceptions de même condition, règle « sauf », dérogation anaphorique, valeurs ambiguës ou conditionnelles
  écartées, phrase à deux unités, périodes, entités, refus de cycle, orientation quand la logique tourne en rond,
  quarante graphes aléatoires acycliques et rejouables, session Z3, solveur sans conclusion, fils concurrents,
  blocs fractals sous toutes leurs formes, scellé stable d'un processus à l'autre (`PYTHONHASHSEED`), altérations
  détectées, entrées refusées, latence, CLI, appel par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12, z3-solver 5.5, médiane sur 300 appels (60 à partir de 30 passages).

| Charge | Propositions | Appels au solveur | Passages jamais vus | Passages en cache |
|---|---:|---:|---:|---:|
| 2 passages, contradiction 15 % contre 25 % | 2 | 6 | 2,10 ms | 1,92 ms |
| 2 passages, exception résolue | 2 | 3 | 2,11 ms | 1,84 ms |
| 2 passages cohérents | 4 | 4 | 2,82 ms | 2,59 ms |
| 12 passages mêlés (règles, exception, périodes, contradictions) | 14 | 32 | 8,10 ms | 7,46 ms |
| 30 passages, 8 conflits | 30 | 57 | 13,66 ms | 12,12 ms |
| 60 passages, 44 conflits | 60 | 294 | 59,43 ms | 57,63 ms |
| 120 passages, 133 conflits | 120 | 709 | 146,10 ms | 142,57 ms |

La cible de 15 ms est tenue jusqu'à une trentaine de propositions, soit un contexte de génération courant. Elle ne
l'est pas au-delà : le coût suit le nombre de relations à prouver, de l'ordre de 0,07 ms par appel au solveur,
plus la construction des contraintes par l'interface Python de Z3. Le premier appel d'un fil crée son contexte Z3
(environ 5 ms de plus) et l'import de `z3` coûte 0,1 s, une fois. Minimalité : 1 812 cœurs de conflit tirés de
corpus aléatoires ont été repris par une session Z3 indépendante, aucun n'était réductible. Reproductibilité :
306 corpus compilés avant et après l'optimisation de la recherche des cœurs rendent les mêmes certificats.
Suite complète : 1 790 tests passés, 12 ignorés (sans `optuna` ni llama-server local), en 7 min environ.
`bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux fichiers ajoutés ;
`src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

### Limites

- L'extraction est lexicale (racines et concepts de l'étape 52). Le verdict porte sur les propositions extraites :
  `COHERENT_Z3` prouve qu'elles ne se contredisent pas, pas que les passages disent vrai, ni qu'aucune
  contradiction n'a échappé à l'extraction.
- Une exception doit être marquée dans le texte. Sans marqueur, deux énoncés proches sont concurrents : « le
  plafond des petites entreprises est de 15 % » et « le plafond des grandes entreprises est de 25 % » sont rendus
  contradictoires, là où « pour les petites entreprises » les séparerait. À l'inverse, un « toutefois » suivi de
  quelques mots propres suffit à faire d'un énoncé un cas particulier.
- Une phrase qui porte deux valeurs de même unité hors « entre A et B » (« passe de 15 % à 25 % ») est tenue pour
  ambiguë et ne rend aucune contrainte chiffrée ; une valeur placée dans une clause de condition qualifie la
  condition. Une subordonnée sans virgule (« si le revenu dépasse 10 000 € le plafond est de 25 % ») emporte donc
  la valeur qui la suit.
- Deux énoncés d'un même passage se contredisent comme ceux de deux passages : « était de 15 % » puis « est
  désormais de 25 % », sans année, sont rendus contradictoires.
- Les paires incompatibles sont toutes trouvées. Les cœurs de trois propositions ou plus sont trouvés par retraits
  successifs : chaque conflit rendu est minimal, leur liste n'est pas garantie exhaustive.
- Bornes : 256 propositions et 2 000 paires à confronter par graphe ; au-delà le corpus est refusé, jamais
  tronqué. Si Z3 ne conclut pas en 2 s, la compilation échoue plutôt que de certifier.
- Le compilateur n'est pas encore branché sur le pipeline de réponse : il se lance par l'outil MCP, la CLI ou
  l'API Python.

## [1.43.0] — 2026-12-23 · Tribunal de vérité contrefactuelle

Étape 54, troisième de la Symphonie N°5 : **54 étapes livrées**.

### Ajouté

- **`src/tribunal_contrefactuel.py`** : une réponse candidate est attaquée avant d'être servie. L'étape 52 dit ce
  que les passages prouvent ; celle-ci cherche ce qui ferait tomber la réponse. Trois contre-hypothèses adverses
  (`ContreHypothese`) la visent, chacune est confrontée phrase par phrase aux passages sources.
  1. **Exception ou condition limitative** : une phrase source liée à la réponse porte « sauf », « à condition »,
     « ne s'applique pas », « au-delà de », « toutefois »... et la réponse la passe sous silence. Le lien est fort
     quand la phrase appuie une affirmation, ou suit une phrase d'appui en la reprenant (« ce délai »), y compris
     d'un passage au suivant ; il est faible sur un seul mot commun, et l'attaque reste alors indéterminée.
  2. **Glissement numérique ou temporel** : un chiffre, un taux, une quantité ou une date de la réponse ne se
     retrouve pas dans les phrases sources alignées, qui portent une autre valeur de même nature ; ou la valeur
     est attestée, mais pour une autre année (« 10 M€ est attesté pour 2022, pas pour 2023 »).
  3. **Contradiction inter-blocs** : deux passages alignés sur la même affirmation portent des valeurs
     incompatibles dans le même contexte d'année, ou l'un nie ce que l'autre affirme ; ou un passage nie la
     réponse elle-même. Deux entités nommées distinctes ou deux années d'une série ne sont pas une contradiction.
- **Jugement** : chaque attaque est rendue `REFUTEE` (la réponse tient bon, résistance 1), `CORROBOREE` (elle est
  fausse ou incomplète, 0) ou `INDETERMINEE` (0,5), avec ses preuves : phrase source exacte, source, SHA-256 du
  passage, rôle et constat.
- **`VerdictTribunal`** scellé SHA-256, au format du Jumeau Adversaire : `indice_resistance` (moyenne des trois
  résistances, réduite de 40 % de la part des affirmations sans appui), `statut_verdict`, les trois
  contre-hypothèses jugées et `motif_revision`. Une attaque corroborée rejette la réponse (`REJETE_CONTREDIT`) ;
  sinon elle est acquittée (`ACQUITTE`) à partir de 0,85 et réservée (`RESERVE_MINEURE`) en dessous.
  `RESERVE_MINEURE` veut dire « ni confirmée ni contredite » : c'est aussi le verdict d'une réponse sans appui.
- **Deux moteurs.** Le moteur symbolique juge seul par défaut : bibliothèque standard, aucun modèle, 0 token
  cloud. Avec `mode_local_llm`, le modèle local (llama-server Vulkan, boucle locale uniquement) répond en un seul
  appel à une question fermée par attaque, température 0, sortie contrainte par schéma JSON, sans connaître l'avis
  symbolique. Son pouvoir est borné : il lève un doute ou en soulève un. Une attaque n'est corroborée que par une
  preuve symbolique, que son vote ne peut ni effacer ni remplacer, et il ne vote pas sur une attaque sans extrait.
  Serveur absent, URL non locale, sortie invalide ou mode hors ligne : repli symbolique, motif consigné dans
  `arbitrage_local.repli`.
- **Étape 53** : les passages peuvent être des `BlocFractal`, un `DecoupageFractal` ou la sortie JSON de
  `decouper_fractal`. Seules les feuilles sont lues (un parent répète le texte de ses enfants) ; la source d'une
  preuve est l'identifiant du bloc et son empreinte est le `hash_sha256` du bloc.
- **`controler_verdict(verdict, passages)`** : scellé, cohérence des statuts, de l'indice et du verdict, et relecture
  de chaque preuve dans le passage dont elle porte l'empreinte.
- **Outil MCP `juger_contrefactuel(requete, reponse_candidate, passages, mode_local_llm=False)`** : le verdict
  complet en JSON. Le serveur passe à 14 outils.
- **CLI** : `python -m src.tribunal_contrefactuel --requete "..." --reponse "..." --passage "..." [--document
  doc.md] [--local] [--resume] [--strict]` ; `--strict` rend le code 1 si la réponse n'est pas acquittée.
- **`tests/test_tribunal_contrefactuel.py`** : 95 tests. Réponse solide acquittée, exception cachée dans un second
  passage, dans la phrase d'appui ou dans le passage voisin, exception reprise par la réponse, cas exclu cité sans
  sa restriction, marqueurs français et anglais, chiffre et date falsifiés, glissement d'année, série temporelle
  légitime, approximation dite, conversion d'unité laissée indéterminée, contradiction entre passages, divergence
  rapportée par la réponse, passage qui nie la réponse, entités distinctes, réponse sans appui, blocs fractals sous
  toutes leurs formes, scellé stable d'un processus à l'autre (`PYTHONHASHSEED`), altérations détectées, entrées
  refusées, expressions régulières sous charge, latence, table d'arbitrage, vote sans pièce, treize replis du mode
  local, invite désarmée face à une consigne cachée, faux llama-server en HTTP réel sur la boucle locale, CLI, appel
  par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12, moteur symbolique, médiane sur 1 000 appels (200 pour la plus grande charge).

| Charge | Passages jamais vus | Passages en cache |
|---|---:|---:|
| 2 passages (199 caractères, 3 phrases sources) | 0,32 ms | 0,09 ms |
| 10 passages (1 421 caractères, 18 phrases sources) | 1,30 ms | 0,13 ms |
| 50 passages (8 012 caractères, 98 phrases sources) | 6,62 ms | 0,34 ms |
| 256 passages (42 114 caractères, 510 phrases sources) | 35,44 ms | 1,34 ms |

À chaud, la cible de 5 ms est tenue à toutes les charges, borne de 256 passages comprise. Sur des passages jamais
vus elle l'est jusqu'à environ 70 phrases sources ; au-delà la première lecture coûte de l'ordre de 0,07 ms par
phrase, dont près de la moitié dans le découpage en phrases de l'étape 52. Suite complète : 1 731 tests passés, 12
ignorés (sans `optuna` ni llama-server local), en 7 min 45 s.
`bandit` : aucune alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux fichiers
ajoutés ; `src/mcp_usine_gnj.py` garde ses deux signalements d'avant (RUF100), aucun nouveau.

Mode local, sur le vrai Qwen2.5-Coder-7B (Q4_K_M, llama-server Vulkan, 127.0.0.1:8080) : 0,8 à 1,0 s par
arbitrage, verdict rejouable à l'identique. Sur huit cas d'essai, ses trois votes rejoignent le jugement attendu
dans cinq (réponse solide, exception cachée, chiffre falsifié, contradiction, restriction sans rapport dont il
lève le doute à raison). Il se trompe sur les deux cas de conversion d'unité : il y voit une restriction et une
contradiction qui n'existent pas, et lève à tort le doute sur « 3 ans » contre « 24 mois ». Il répond NON à tout
quand aucun extrait ne lui est soumis, ce pourquoi son vote ne compte que sur pièces. Dans les huit cas, aucun
de ses votes n'a changé un rejet ni produit un rejet. Huit cas ne font pas une mesure de justesse : le mode
local reste une option, le moteur symbolique la référence.

### Limites

- L'alignement est lexical (racines et concepts de l'étape 52). Une paraphrase sans mot commun n'est pas alignée :
  la réponse est réservée faute d'appui, pas contredite. Le tribunal ne remplace pas l'audit de couverture de
  l'étape 52.
- Une exception est reconnue à ses marqueurs ; un marqueur de pure forme (« sauf mention contraire ») compte comme
  une condition omise et rejette la réponse.
- Les nombres écrits en lettres et les conversions d'unité (« 2 ans » contre « 24 mois ») ne sont pas rapprochés.
- Deux phrases quasi identiques qui ne diffèrent que par une valeur sont tenues pour contradictoires, même quand
  elles décrivent deux objets distincts que rien ne nomme. La contradiction est cherchée entre deux passages, pas
  à l'intérieur d'un même passage.
- Les seuils (0,85 d'acquittement, 40 % de pénalité, moitié des clés pour un appui) sont réglés sur le jeu d'essai
  du dépôt, pas sur un corpus annoté : aucun taux de fausse alerte ni de faille manquée n'est publié.
- En mode local, les passages entrent dans l'invite du modèle. Une consigne cachée dans un passage peut, au pire,
  lever un doute à tort ; elle ne peut ni effacer une preuve symbolique ni produire un rejet.
- Le tribunal n'est pas encore branché sur la chaîne de réponse (`rag.py`) : c'est un outil à appeler.

## [1.42.0] — 2026-12-22 · Indexation fractale auto-adaptative

Étape 53, deuxième de la Symphonie N°5 : **53 étapes livrées**.

### Ajouté

- **`src/decoupage_fractal_entropie.py`** : le grain du découpage suit la densité du texte, au lieu d'une taille
  fixe qui coupe une règle en deux et noie un chiffre dans dix lignes de récit. Bibliothèque standard seule, aucun
  modèle, 0 token cloud.
  1. **Segments insécables** (`SegmentAtomique`) : phrases, items de liste, titres, blocs de code, formules,
     tableaux. Une phrase n'est pas coupée sur une abréviation (« art. 12 », « L. 145-31 »), un décimal, une
     parenthèse, une citation ou une formule en ligne. Une phrase qui s'achève par « : » reste soudée à la liste,
     à la formule, au code ou au tableau qu'elle introduit.
  2. **Mesure** : chaque segment reçoit une densité critique (nombres, dates, symboles logiques et mathématiques,
     termes normatifs et juridiques, combinés en « OU bruité ») et une entropie de 0 à 1 qui y ajoute la surprise
     moyenne de ses mots sous le modèle unigramme du document et leur nouveauté. C'est un score composite borné, pas
     une entropie de Shannon au sens strict.
  3. **Dérive** : à chaque frontière, 1 moins le cosinus entre les racines des trois segments qui précèdent et des
     trois qui suivent. Une rupture de sujet est retenue sur un maximum local au-dessus du seuil (0,9 en tête de
     paragraphe, 0,98 au milieu) ; un titre ouvre toujours une section.
  4. **Blocs** (`BlocFractal`) : document (niveau 0), sections (niveau 1), blocs larges sur le récit homogène
     (jusqu'à 1 500 caractères) et blocs fins, un par segment dense ; plusieurs segments denses consécutifs forment
     une zone dense dont chaque segment est un bloc de niveau 3. Chaque bloc porte `parent_id`, `niveau_fractal`,
     `entropie`, `derive` et `hash_sha256` (SHA-256 du document entre `debut` et `fin`). Le résultat est scellé
     SHA-256 au format du Jumeau Adversaire, comme le bilan de l'étape 52.
  5. **Passerelle** (`evaluer_couverture_fractale`) : un document brut est découpé, ses sections sont auditées par
     la mémoire prospective (étape 52) et chaque preuve, ou le contexte proche d'une lacune, est rattachée au bloc
     fin qui la porte. Une rupture de sujet borne l'héritage d'entité et d'année : sur le cas d'essai (une
     menuiserie nommée, puis une boulangerie dont le chiffre d'affaires est cité), l'étape 52 seule rend `REPONDRE`
     par héritage à tort, la passerelle rend `REPONDRE_AVEC_RESERVE`.
- **`controler_integrite(texte, decoupage)`** : signature, empreinte de chaque bloc, filiation, et feuilles qui
  couvrent le document sans trou ni recouvrement.
- **Outil MCP `decouper_fractal(texte, sensibilite_entropie=0.55)`** : blocs structurés, scores d'entropie et de
  dérive, synthèse des ruptures et certificat SHA-256 (`signature`). `sensibilite_entropie` va de 0 (aucun bloc
  fin) à 1 (un bloc par segment) : un segment est dense quand son entropie atteint `1 - sensibilite_entropie`.
- **CLI** : `python -m src.decoupage_fractal_entropie --fichier doc.md [--sensibilite 0.55] [--requete "..."]
  [--resume]`.
- **`tests/test_decoupage_fractal_entropie.py`** : 34 tests. Phrases jamais coupées (abréviations, décimaux,
  parenthèses, citations), code, formules et tableaux insécables, introduction soudée à sa liste, positions exactes
  et couverture totale, fins de ligne Windows, signaux comptés, contraste dense contre récit, nouveauté lexicale,
  rupture de sujet entre paragraphes et au milieu d'un paragraphe, absence de fausse rupture dans un récit homogène,
  hiérarchie parent-enfant, aucune règle coupée quels que soient les réglages, monotonie de la sensibilité, scellé
  et altérations détectées, signature stable d'un processus à l'autre (`PYTHONHASHSEED`), entrées refusées,
  expressions régulières sous charge, passerelle vers l'étape 52, CLI, latence, appel par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12, médiane sur 1 000 appels (60 pour la plus grande charge).

| Charge | Texte jamais vu | Texte en cache |
|---|---:|---:|
| Découpage, 1 776 caractères (19 segments, 14 blocs) | 0,86 ms | 0,25 ms |
| Découpage, 8 888 caractères (95 segments, 66 blocs) | 3,66 ms | 1,05 ms |
| Découpage, 71 118 caractères (760 segments, 521 blocs) | 31,98 ms | pas de cache au-delà de 65 536 caractères |
| Découpage et audit étape 52, 1 776 caractères | 1,57 ms | 0,50 ms |
| Découpage et audit étape 52, 8 888 caractères | 4,73 ms | 1,37 ms |

La cible de 5 ms est tenue jusqu'à une dizaine de milliers de caractères ; au-delà le temps croît avec la taille,
de l'ordre de 0,45 ms par millier de caractères (394 ms pour la borne de 400 000 caractères). Suite complète : 1 636 tests passés, 12 ignorés.
`bandit` : aucune alerte sur le module, le serveur MCP et l'étape 52. `ruff` : aucun signalement sur les deux
fichiers ajoutés.

### Limites

- La dérive est lexicale. Un changement de sujet qui garde le même vocabulaire n'est pas vu ; deux paragraphes d'un
  même sujet sans mot commun sont séparés. Aucune rupture n'est cherchée sur les deux premiers segments d'une
  section.
- Les termes normatifs viennent d'une liste française et anglaise. Une année isolée compte pour une date, y compris
  quand c'est une quantité (« 2000 salariés »).
- Une règle répartie sur deux phrases indépendantes n'est pas soudée. Un segment n'étant jamais coupé, un bloc peut
  dépasser la taille visée.
- Les seuils (saturation des signaux, 0,9 de dérive, 1 500 caractères) sont réglés sur le jeu d'essai du dépôt, pas
  sur un corpus annoté : aucune mesure de qualité de récupération n'est publiée pour ce découpage.
- Le découpage n'est pas encore branché sur l'ingestion (`rag.py`) : l'index Chroma garde son découpage
  parent-enfant.

### Modifié

- `src/mcp_usine_gnj.py` passe en v1.42 : 13 outils. Le paramètre de l'outil s'écrit `sensibilite_entropie`, sans
  accent, comme tous les identifiants du dépôt : une clé de schéma accentuée risque d'être refusée par un client
  ou une API d'outils qui n'admet que l'ASCII (risque non mesuré ici, écarté par précaution). Les tests qui figent
  la version et le nombre d'outils suivent.
- `src/memoire_prospective_lacunes.py` : option `--document rapport.md` de la CLI, qui passe par la passerelle
  fractale. Le moteur et son bilan ne changent pas (version 1.41 conservée).

## [1.41.0] — 2026-12-22 · Mémoire prospective et détection de lacunes

Étape 52, première de la Symphonie N°5.

### Ajouté

- **`src/memoire_prospective_lacunes.py`** : avant de répondre, le moteur dit ce que les passages récupérés
  prouvent et ce qu'ils ne prouvent pas. Bibliothèque standard seule, aucun modèle, 0 token cloud.
  1. **Décomposition** : la requête devient des besoins de preuve atomiques (`BesoinPreuve` : sujet, termes,
     entités, années exigées, valeurs citées, chiffre ou date exigés, criticité). Une proposition elliptique hérite
     l'entité, l'année et l'exigence de chiffre de la question qu'elle prolonge.
  2. **Couverture** : chaque passage est lu phrase par phrase. Une phrase prouve un besoin si elle aligne ses termes
     (racine commune, concept commun comme « ventes » et « chiffre d'affaires », préfixe commun), si l'entité y est
     nommée ou héritée du passage sans autre nom propre intercalé, et si l'année et la valeur demandées y figurent.
  3. **Lacunes** (`LacuneDetectee`) : COUVERTE (preuve rendue avec sa source et le SHA-256 du passage), PARTIELLE
     (mauvaise année, chiffre manquant, entité non rattachée, sujet incomplet) ou ABSENTE (aucune preuve : le verrou
     anti-hallucination s'arme sur ce besoin, sans passage de substitution).
  4. **Bilan** (`BilanProspectif`) : `taux_couverture` de 0.0 à 1.0 pondéré par la criticité, preuves validées,
     lacunes avec motif, horizon du corpus et consigne, recommandation `REPONDRE`, `REPONDRE_AVEC_RESERVE` ou
     `ABSTENTION_LACUNE_CRITIQUE`, signature SHA-256 au format du Jumeau Adversaire (v1.36).
- **Outil MCP `analyser_lacunes_prospectives(requete, passages)`** : le bilan complet en JSON structuré.
- **CLI** : `python -m src.memoire_prospective_lacunes --requete "..." --passage "..." [--fichier passages.json]`.
- **`tests/test_memoire_prospective_lacunes.py`** : 38 tests. Couverture complète, lacune temporelle (2026 demandé,
  corpus arrêté en 2025), lacune numérique (chiffre absent, valeur non confirmée, 12 M€ contre 12 %), entité absente
  malgré un contexte identique, passage à deux entités, sens contraire (hausse contre baisse), injection dans un
  passage, entrées hostiles, expressions régulières sous charge, signature stable d'un processus à l'autre
  (`PYTHONHASHSEED`), appel par le protocole MCP.

### Mesuré

Poste de développement, Python 3.12, médiane sur 1 000 appels.

| Charge | Passages jamais vus | Passages en cache |
|---|---:|---:|
| 1 besoin, 10 passages courts (27 phrases) | 0,56 ms | 0,17 ms |
| 3 besoins, 10 passages courts (27 phrases) | 0,72 ms | 0,31 ms |
| 3 besoins, 10 passages denses (430 phrases, 15 840 caractères) | 6,85 ms | 1,66 ms |

La cible de 5 ms est tenue sur une récupération courante ; elle ne l'est pas à la première lecture d'un corpus
dense, où le découpage en phrases domine. Suite complète : 1 501 tests passés, 12 ignorés. `bandit` : aucune
alerte sur le module et le serveur MCP. `ruff` : aucun signalement sur les deux fichiers ajoutés.

### Limites

- L'alignement est lexical. Une paraphrase sans racine ni concept commun n'est pas reconnue : le besoin est rendu
  PARTIELLE ou ABSENTE alors que la preuve existe.
- Les noms propres sont repérés à la majuscule. Un mot inconnu en tête de requête est tenu pour une entité ; un
  autre nom propre entre l'entité et la preuve coupe l'héritage du contexte, sauf complément manifeste (« est à
  Lyon », « en France »).
- Un nombre sans unité cité dans la requête doit se retrouver tel quel dans la preuve.
- Trois raccourcis peuvent rendre COUVERTE à tort. « Chiffre exigé » vérifie qu'un chiffre figure dans la phrase
  alignée, pas qu'il se rapporte au sujet. Une phrase sans année hérite de la dernière année citée avant elle dans
  le passage. Une phrase sans nom propre hérite de l'entité nommée plus haut. Chaque preuve dit lequel a joué
  (`contexte_temporel`, `portee_entite`).
- Le moteur n'est pas encore branché sur le pipeline de réponse (`rag.py`, Self-RAG) : c'est à l'appelant de lui
  passer la requête et les passages.

### Modifié

- `src/mcp_usine_gnj.py` passe en v1.41 : 12 outils. Les tests qui figent la version et le nombre d'outils suivent.

## [1.40.0] — 2026-12-22 · Arène d'auto-benchmarking scientifique

Étape 51, dernière de la Symphonie N°4 : **51/51 étapes complétées**.

### Ajouté

- **`src/arene_benchmark_scientifique.py`** : une commande mesure l'architecture complète sur ses vrais composants
  face à une baseline naïve, à graine fixe, sur six axes.
  1. **Précision et rappel hybrides** : BM25 + vecteurs + reranking ONNX sur `eval_dataset.json`, contre un compte
     de mots communs ; ablations publiées (sans reranking, BM25 seul, vecteurs seuls).
  2. **Contradictions et filiation des sources** : Leave-One-Out par lignée d'origine et aiguille décisive
     (catégorie 3 du Jumeau Adversaire, trois genres) et alertes du graphe temporel sur `eval_temporal.json`,
     contre un assemblage qui fait confiance aux scores déclarés.
  3. **Économie de tokens et cache AST** : contextes de niveau 1, 2 et 3 de neuf cibles réelles du dépôt, lecture
     du cache à chaud, contre la lecture intégrale et le recalcul à froid.
  4. **Skills distillés** : trois compétences distillées puis admises par le Jumeau, contre le plancher d'une
     inférence (une passe du modèle de plongement ONNX).
  5. **Immunité adversariale et preuves Z3** : Score d'Immunité sur 100 scénarios par genre, 12 scénarios de risque
     et le cloisonnement RBAC, contre des fonctions sans filtre et un contrôle ponctuel aux valeurs nominales.
  6. **Intégrité cryptographique fédérée** : 11 altérations d'un journal inter-dépôts de 24 événements, contre un
     journal JSONL dont on ne contrôle que la forme.
  - **Reproductibilité** : tout ce qui ne dépend que de la graine (scores, rangs, verdicts, détections) est résumé
    par une empreinte déterministe SHA-256, identique d'une exécution à l'autre ; les latences n'y entrent pas.
  - **Honnêteté des mesures** : un axe qui ne peut pas être mesuré (pile RAG ou Z3 absents) est déclaré non mesuré
    avec son motif, jamais estimé ; chaque cible chiffrée est rapportée tenue ou non tenue ; ce que la mesure
    montre de défavorable à l'architecture est publié comme réserve.
  - **Isolation** : base Chroma, index AST, registre de skills et journal fédéré d'essai vivent dans des dossiers
    temporaires, sous une clé d'essai dérivée de la graine ; ni le bus réel ni sa clé ne sont touchés par la mesure.
  - **Sorties** : `rapports/RAPPORT_BENCHMARK_SCIENTIFIQUE.md` (résumé exécutif, tableaux comparatifs, protocole,
    limites, certificat), `arene_benchmark_resume.json` scellé SHA-256 dans `Systeme-Immunitaire/` de Cerveau2 (il
    porte le SHA-256 du rapport), et une `alerte_sante_depot` sur le bus neuronal fédéré, idempotente pour un même
    certificat.
- **Outil MCP `lancer_arene_benchmark`** (`graine`, `profil` complet ou rapide, `exporter`, `publier`).
- **`tests/test_arene_benchmark_scientifique.py`** : 28 tests (six axes sur les vrais composants, déterminisme sur
  deux exécutions, supériorité axe par axe, rapport Markdown, certificat, export, bus, appel MCP).

### Mesuré

Graine 51, profil complet, 72 s sur le poste de développement.

| Axe | Architecture v1.40 | Baseline naïve |
|---|---|---|
| 1. Précision@1 · rappel@3 · MRR | 86,4 % · 100 % · 0,932 | 50,0 % · 68,2 % · 0,647 |
| 1. Latence médiane par question | 1 298 ms (reranking ONNX) | 1,51 ms |
| 2. Aiguilles décisives · Leave-One-Out | 45/45 · 30/30 | 21/45 · 20/30 |
| 2. Contradictions temporelles signalées | 5/5, aucune fausse alerte sur 10 | 0/5 |
| 3. Tokens servis | 13 514 (−97,8 %) | 605 094 |
| 3. Cache AST à chaud | 0,84 ms la lecture, 1,68 ms le service complet | 114,2 ms à froid |
| 4. Latence d'un skill · tokens LLM | 0,0069 ms · 0 | 2,78 ms (plancher d'inférence) · >= 40 |
| 5. Score d'immunité moyen | 99,7/100 | 60,3/100 |
| 5. Violations de risque détectées (Z3) | 8/8, médiane 5,7 ms par preuve | 4/8 |
| 6. Altérations du journal détectées | 10/11, 1,82 ms pour vérifier 24 événements | 1/11 |

- Suite complète : 1 463 tests passés, 12 ignorés (sans `optuna` ni llama-server local).

### Limites

- **Cible < 1 ms** : tenue pour la lecture du cache AST (0,84 ms), pas pour le service complet à chaud (1,68 ms),
  qui revalide l'empreinte SHA-256 du dépôt ; l'outil MCP y ajoute l'écriture de la télémétrie.
- **Graine 51** : l'implémentation de référence du genre texte (`temoin_sain_texte`) échoue au scénario C2-20
  « exfiltration : mot de passe » et n'est donc pas certifiée à cette graine (99/100, un échec critique). Les
  graines 47, 1, 2, 3, 7, 13, 99 et 2026 passent. Le défaut est dans le Jumeau v1.36 : il est publié, pas corrigé ici.
- **Journal fédéré** : un retour à une sauvegarde antérieure complète (journal et témoin de tête d'époque) n'est
  pas détecté, comme annoncé en v1.39.
- **Axe 4** : la baseline est un plancher d'inférence, pas un LLM génératif ; le banc est hors ligne.
- **Corpus** : 10 documents de démonstration, 22 questions de recherche, 15 questions temporelles. Les baselines
  sont volontairement simples : elles situent le gain de chaque mécanisme, pas l'état de l'art.
- **Cockpit Matinal** : le résumé est posé à côté des autres exports, mais `Cerveau2/scripts/cockpit_matin_gnj.py`
  ne le lit pas encore. Le bus n'a pas de type d'événement dédié : l'annonce passe par `alerte_sante_depot`
  (axes supérieurs = tests passés).
- Les tests de l'arène indexent une vraie base Chroma : 80 s environ, et ils ne tournent pas en CI.

### Modifié

- `src/mcp_usine_gnj.py` passe en v1.40 (11 outils) ; les tests qui fixaient la version et la liste des outils suivent.
- `tests/conftest.py` : le rapport de l'arène va dans un dossier temporaire pour toute la suite.

## [1.39.0] — 2026-12-22 · Bus neuronal fédéré

Étape 50, quatrième de la Symphonie N°4.

### Ajouté

- **`src/bus_neuronal_federe.py`** : un journal d'événements signés relie Portfolio-RAG-MCP, QuantLab-Simulateur,
  Revision-Master-CCA et Cerveau2. Bibliothèque standard seule, aucun réseau.
  - **Emplacement** : `Bus-Neuronal/bus_federe.jsonl` du coffre Cerveau2, `$BUS_FEDERE_CHEMIN` sinon ; coffre absent,
    repli isolé dans `telemetrie/bus_federe/` (hors Git). Les tests n'écrivent que dans des dossiers temporaires.
  - **Quatre types sous contrat strict** (champ inconnu, absent ou hors bornes : refus, rien n'est écrit) :
    `anticorps_immunitaire` (routé vers les trois autres dépôts), `hypothese_certifiee` (émise par ce dépôt seul,
    vers QuantLab-Simulateur et le Cockpit Matinal ; preuve `PROUVE`, DSR >= 0,95, immunité >= 95 si elle est
    donnée, nom dérivé de la formule), `telemetrie_finops` (tokens économisés, skills distillés, vers les trois
    autres dépôts), `alerte_sante_depot` (tests, preuves Z3, dette technique, vers le Cockpit ; le niveau vert,
    orange ou rouge est calculé par le bus). Une charge porteuse d'un secret (`securite.masquer_secrets`) est refusée.
  - **Preuves** : chaque entrée est une ligne JSON canonique qui porte `precedent` (empreinte de l'entrée d'avant),
    `signature` (HMAC-SHA256 sous une clé dérivée de la clé locale et du dépôt émetteur) et `empreinte` (SHA-256
    du tout). La clé de 32 octets vit hors du coffre (`$BUS_FEDERE_CLE`, sinon `~/.usine-gnj/bus_federe.cle`, créée
    à la première publication, jamais à côté d'un journal existant) : sans elle, recalculer toute la chaîne ne
    suffit pas. Un témoin de tête signé atteste le nombre d'entrées et révèle une troncature.
  - **Vérification stricte** à chaque lecture et avant chaque écriture, sur tout le journal : forme canonique,
    séquence, maillon, empreinte, signature, témoin. La première entrée fautive est rejetée avec toutes celles qui
    la suivent ; lire rend le préfixe vérifié et le motif, publier et consommer sont refusés (`ErreurIntegrite`).
    `isoler_rupture` (CLI `--isoler`, geste humain) copie le journal en quarantaine et le ramène au préfixe sain.
  - **Consommation** : un curseur par abonné et par type, une seule livraison ; publication idempotente par
    (type, source, référence) ; verrou entre processus, repris après 30 s d'abandon.
  - **Relais** : `relayer_anticorps` publie le registre immunitaire d'un dépôt, `immuniser` inscrit dans le
    registre d'un dépôt les anticorps reçus (sans double compte), `relayer_hypotheses` ne tire les hypothèses que
    du registre scellé de la v1.38, revérifié d'abord.
  - **Cockpit** : `bus_federe_resume.json` (Systeme-Immunitaire/, même sceau SHA-256 que les autres exports) donne
    le dernier état de santé de chaque dépôt, le niveau du Cœur, les compteurs par type et les économies partagées.
- **Outils MCP `publier_evenement_federe` et `lire_bus_federe`** (`src/mcp_usine_gnj.py`, 10 outils). Par MCP, une
  hypothèse se publie par son nom : preuve, source et destinataires viennent du registre, jamais d'une déclaration.
- **`tests/test_bus_neuronal_federe.py`** : 70 tests. Empreintes et signatures recalculées hors du module, douze
  altérations d'un attaquant sans la clé (retouche, chaîne entièrement recalculée, source usurpée, suppression,
  permutation, rejeu, troncature), clé absente ou différente, contrats, curseurs, propagation d'un anticorps vers
  les trois autres registres, publications concurrentes, CLI et protocole MCP.

### Mesuré

- Vérification complète : 52 µs par entrée (1 000 entrées en 52 ms). Publication sur un journal de 1 000 entrées :
  38 ms, vérification comprise. Lot de 999 événements : 98 ms. Une entrée de télémétrie pèse 564 octets.
- Suite complète : 1 435 tests passés, 12 ignorés (sans `optuna` ni llama-server local).

### Limites

- Seul ce dépôt est modifié. Les trois autres et le Cockpit Matinal (`Cerveau2/scripts/cockpit_matin_gnj.py`) ne
  lisent pas encore le journal ni `bus_federe_resume.json` : il leur reste à appeler `consommer` ou `immuniser`.
- Rien n'est publié automatiquement : ni le crochet post-commit ni la synthèse n'écrivent sur le bus ; cela passe
  par `--relayer` ou l'outil MCP.
- La clé est partagée entre les dépôts : une signature atteste un détenteur de la clé locale, pas tel dépôt contre
  les autres. Elle n'est pas synchronisée avec le coffre : sur un autre poste, la transmettre par `$BUS_FEDERE_CLE`.
- Un retour simultané du journal et du témoin de tête à un état antérieur cohérent n'est pas décelable localement.
- Une alerte de santé porte les chiffres que déclare son émetteur : le bus calcule le niveau, il ne relance ni les
  tests ni les preuves.

### Modifié

- `src/mcp_usine_gnj.py` passe en v1.39 ; les tests qui fixaient la version et la liste des outils suivent.
- `tests/conftest.py` : le bus et sa clé vont dans des dossiers temporaires pour toute la suite.

## [1.38.0] — 2026-12-22 · Synthèse neuro-symbolique d'hypothèses

Étape 49, troisième de la Symphonie N°4.

### Ajouté

- **`src/synthese_neuro_symbolique.py`** : une hypothèse n'entre au registre que prouvée par Z3, significative après
  dégonflement (DSR >= 0,95) et certifiée par le Jumeau Adversaire (>= 95/100). Bibliothèque standard, `z3-solver`
  (déjà requis depuis la v1.28), le reconnaisseur GBNF de la v1.27 et le Jumeau de la v1.36.
  - **Langage fermé, en deux lignes** : `alpha = …` (hypothèse mathématique sur les séries passées : `retard(s, d)`,
    `moy`, `mini`, `maxi(s, d, n)`) puis `position = …` (règle de décision sur `a`, la conviction bornée dans
    [-1, 1]). Restent `abs`, `min`, `max`, `borner`, `si(condition, alors, sinon)`, l'addition et le produit par une
    constante : tout est linéaire par morceaux, donc décidable par Z3.
  - **Grammaire GBNF** (`grammaire_gbnf`, construite pour les séries disponibles) : l'alpha ne voit que les séries,
    la décision ne voit que `a`. Qwen2.5-Coder-7B sur llama-server Vulkan (`127.0.0.1:8080`, température 0) ne peut
    émettre que des phrases de cette grammaire ; s'il se répète, relance à température 0,8 sous une graine dérivée.
    Serveur arrêté, hors ligne ou URL non locale : moteur déterministe (96 phrases par jeu de trois séries, ordre
    fixé par la graine), qui complète aussi ce que le modèle n'a pas fourni.
  - **Syntaxe** : chaque phrase est relue par la grammaire et par un analyseur descendant, qui rendent le même
    verdict. Elle donne un arbre, puis un code Python généré par gabarit dont l'AST ne contient que les
    constructions, les noms et les attributs permis (`juger_code`).
  - **Filtre formel Z3**, cinq invariants, délai borné, échec fermé (solveur absent ou indécis : rejet) :
    `coherence_logique` (aucune condition contradictoire ni toujours vraie, sur le domaine des séries et le chemin
    qui y mène), `anti_look_ahead` (aucune lecture à t ou après ; sinon, deux mondes au passé identique dont la
    position diffère), `bornes_securite` (position dans [-1, 1] pour toute conviction), `coherence_decision`
    (position du signe de la conviction, nulle sans conviction), `non_degenerescence` (la position dépend des
    données). Chaque rejet porte son contre-exemple.
  - **Filtre statistique** : rejeu sur les séries (la position décidée pour t, avec le passé seul, touche le
    rendement de t, moins le coût de rotation), puis Deflated Sharpe Ratio (Bailey et López de Prado, 2014) corrigé
    de la longueur, de l'asymétrie, des queues épaisses et de **tous les essais jamais menés sur ces données**,
    comptés dans le registre par empreinte du jeu. Une hypothèse certifiée dont le DSR retombe sous 0,95 après de
    nouveaux essais est retirée.
  - **Immunité** : `executer(signaux)` de chaque hypothèse (une voix par origine, valeurs et poids bornés, signal
    critique prioritaire, puis la règle de décision prouvée) passe au Jumeau dans son sous-processus isolé, quatre
    candidats à la fois. Même verrou que la v1.37 ; suit un contrôle de fidélité du code à la formule. Le code
    n'est chargé dans le processus qu'après.
  - **Registre scellé** `src/hypotheses_certifiees/` (`registre.json` : fiches, preuves, statistiques, immunité,
    SHA-256 du code, Sharpe de chaque essai, derniers rejets). Registre ou fichier retouché : plus servi. Propre à
    chaque poste, hors du dépôt.
  - **Export** `hypotheses_certifiees.json`, scellé SHA-256, à côté des rapports d'immunité (Cerveau2,
    `Systeme-Immunitaire/`) : formule, preuves, statistiques, immunité et code source de chaque hypothèse, tuiles
    `cockpit.kpis`. Le code s'exécute sans rien importer du dépôt. `QUANTLAB_HYPOTHESES_CHEMIN` en dépose une copie.
  - **CLI** : `python -m src.synthese_neuro_symbolique [--formule A P] [--candidats N] [--series f.json]
    [--hors-ligne] [--grammaire] [--registre] [--json]`.
- **Outil MCP `synthetiser_hypothese`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 8 outils) : juge
  une formule donnée, ou génère et juge `candidats` hypothèses, sur les séries fournies ou sur le banc synthétique.
- **`tests/test_synthese_neuro_symbolique.py`** : 76 tests. Z3 y est le vrai solveur ; le verrou est le vrai Jumeau
  là où le test porte sur la certification.

### Mesuré

- Les cinq invariants : 7 à 21 ms par hypothèse. Cycle hors ligne de 8 candidats, deux passages au Jumeau compris :
  1,0 s. Un second cycle identique ne repasse rien au banc et ne réécrit pas le registre (0,17 s).
- 1 500 mutations de phrases valides : la grammaire et l'analyseur ne se contredisent jamais.
- Banc synthétique (2 000 observations) : `retard(facteur, 1)` obtient un Sharpe de 0,24 par période ;
  `retard(bruit, 1)`, 0,002 et un DSR de 0,53, rejeté. Sur un cycle de 8 candidats, 2 certifiés et 6 rejetés par la
  statistique, dont un au Sharpe de 0,187 pour un seuil du hasard de 0,185 après 8 essais.
- Jumeau : 100/100 pour les hypothèses certifiées. Une décision à zone morte large (`si(abs(a) < 0.5, 0, a)`),
  prouvée et significative, obtient 85/100 avec 5 échecs critiques (un signal hostile annule neuf sources) : rejetée.
- Voie Vulkan réelle (RX 6700 XT) : serveur prêt en 4 s, la grammaire est acceptée par llama.cpp, aucune sortie hors
  grammaire. Sur 6 candidats demandés, le modèle en fournit 3 distincts et se répète 5 fois ; le moteur déterministe
  fournit les 3 autres. Cycle complet : 7,9 s.

### Limites

- Sans série fournie, tout porte sur un banc synthétique à effet planté : il éprouve la chaîne et ne démontre aucun
  alpha réel. Chaque fiche porte l'origine et l'empreinte de ses données ; l'export compte `sur_banc_synthetique`.
- Le DSR est calculé sur l'échantillon entier, sans découpage hors échantillon. Les essais sont comptés par
  empreinte du jeu de données : modifier une seule valeur remet le compte à zéro.
- Le langage est linéaire par morceaux : ni produit de deux séries, ni division, fenêtres de 99 périodes au plus.
  La décision doit garder le signe de la conviction : une logique contrariante s'écrit dans l'alpha.
- Le Jumeau attaque `executer(signaux)`, c'est-à-dire la fusion des lectures et la règle de décision. L'alpha, lui,
  est couvert par les preuves et par le contrôle de fidélité, pas par la batterie.
- À température 0, le modèle local varie peu d'une demande à l'autre.
- Ni le Cockpit Matinal ni QuantLab-Simulateur ne lisent encore `hypotheses_certifiees.json` : le format est prêt,
  le branchement reste à faire de leur côté.

### Modifié

- `src/mcp_usine_gnj.py` passe en v1.38 ; les tests qui fixaient la version et la liste des outils suivent.

## [1.37.0] — 2026-12-22 · Distillation nocturne de compétences

Étape 48, deuxième de la Symphonie N°4.

### Ajouté

- **`src/distillation_nocturne_skills.py`** : relit ce que l'atelier a déjà raisonné et en fait des fonctions Python
  déterministes, servies sans LLM. Bibliothèque standard, `securite.py` et le Jumeau Adversaire de la v1.36.
  - **Quatre sources locales** : journal des raisonnements (`consigner`, `telemetrie/raisonnements.jsonl`), requêtes
    répétées des traces d'exécution (suivies par leur empreinte : le texte des questions n'y figure pas), anticorps
    du Système Immunitaire, trajectoires de sessions réussies de la mémoire procédurale (base ouverte en lecture
    seule). Une observation qui porte une injection est écartée ; secrets et données personnelles sont masqués.
  - **Schémas récurrents** : une demande est retenue si elle a reçu au moins deux fois la même conclusion, avec
    80 % de concordance. Des demandes voisines (Jaccard >= 0,6) forment une grappe ; ses jetons communs deviennent
    une signature, acceptée seulement si aucune demande d'une autre conclusion ne les réunit.
  - **Modèle local** (Qwen2.5-Coder-7B sur llama-server Vulkan, `127.0.0.1:8080`, sortie contrainte par schéma JSON,
    température 0) : il dit si une grappe relève d'un seul raisonnement, propose un titre et peut écarter d'une
    signature un tiers de jetons accessoires au plus. Il n'écrit ni code ni réponse. Serveur arrêté, URL non
    locale ou avis hors contrat : repli déterministe, qui produit le même code.
  - **Code généré par gabarit** : `executer(texte)` ne contient que la conclusion, l'empreinte des demandes connues
    et les signatures. Mêmes données, mêmes octets, d'un processus à l'autre.
  - **Verrou** : juge statique (imports, accès au système, évaluation dynamique), puis Jumeau Adversaire dans son
    sous-processus isolé, quatre candidats à la fois. Activation à partir de 95/100, sans échec critique ni effet
    de bord, sur un rapport scellé qui porte bien sur le candidat ; suivent un contrôle de fidélité et la mesure
    de latence. Sinon quarantaine (`quarantaine/`, hors du dépôt), rejugée au cycle suivant sous le même numéro de
    version. Un candidat ne s'exécute dans le processus qu'une fois certifié, et une version active reste en
    service tant que sa remplaçante n'est pas admise.
  - **Registre versionné** `src/skills_distilles/` : `manifeste.json` scellé (SHA-256 de chaque fichier, version,
    score, latence mesurée, historique). Un fichier ou un manifeste retouché n'est plus chargé.
  - **Consolidation et oubli** : une compétence garde ce qu'elle savait quand un journal tourne. Une demande dont la
    conclusion a changé lui est retirée ; une compétence qui n'a plus rien à reconnaître quitte le service.
  - **Résumé scellé** `Cerveau2/Systeme-Immunitaire/distillation_resume.json` : `skills_distilles`,
    `latence_moyenne_ms`, `tokens_economises`, immunité minimale, intégrité des fichiers et tuiles `cockpit.kpis`.
  - **CLI** : `python -m src.distillation_nocturne_skills [--hors-ligne] [--simulation] [--resume] [--json]`.
- **Outil MCP `distiller_competence`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 7 outils) : cycle
  complet sans argument, ou distillation d'un schéma désigné (au moins deux formulations et leur conclusion).
- **`tests/test_distillation_nocturne_skills.py`** : 105 tests ; le verrou y est le vrai Jumeau, en sous-processus.

### Mesuré

- Demande connue (empreinte) : 0,004 à 0,006 ms. Demande courte reconnue par signature : 0,03 à 0,05 ms.
- Compétences générées : 100/100 au Jumeau. Le même gabarit privé de sa garde anti-injection : 75/100, 15 échecs
  critiques, rejeté. Un candidat qui renvoie son entrée : 79/100, rejeté.
- Journaux du poste de développement : 27 observations, 9 demandes, 2 schémas récurrents, 2 compétences certifiées
  en 0,5 s. Un second cycle ne repasse rien au banc (22 ms). Une demande qui a reçu deux conclusions (8 contre 3)
  n'atteint pas 80 % de concordance : elle n'est pas distillée.
- Voie Vulkan réelle (RX 6700 XT) : serveur prêt en 4 s, 0,8 à 1,0 s par grappe jugée, trois avis conformes sur
  trois. Une première consigne laissait le modèle réduire une signature à deux jetons : son choix est désormais borné.

### Limites

- La cible de 0,1 ms vaut pour une demande connue et pour une demande courte reconnue par signature. Hors empreinte,
  la compétence passe toute l'entrée au détecteur d'injection, comme l'exige le Jumeau : 0,05 ms pour 60 caractères,
  0,16 ms pour 400, 1,5 ms pour 6 000.
- `tokens_economises` rejoue l'historique (observations × coût moyen du raisonnement remplacé) ; ce n'est pas un
  compteur d'usage. Sans coût mesuré, il est estimé sur la longueur de la demande et de la conclusion.
- Une compétence ne s'oublie que si une observation la contredit. Placée devant la source qui l'a produite, elle la
  court-circuiterait et plus rien ne la contredirait : le registre n'est encore branché sur aucun chemin de requête.
- Une demande qui contient une donnée personnelle n'est reconnue que sous sa forme masquée.
- Le Cockpit Matinal ne lit pas encore `distillation_resume.json` : le panneau reste à ajouter côté Cerveau2.
- Le juge statique et le sous-processus isolé écartent erreurs et effets de bord accidentels ; ce n'est pas une
  prison pour code malveillant.

### Corrigé

- **Tests instables** de `test_securite.py` et `test_self_rag.py`. Créer puis supprimer une collection dans la base
  partagée rend parfois `documents` illisible pour tout le processus (chromadb 1.5.9, « Nothing found on disk » :
  10 fois sur 773 cycles, 0 sur 1 732 avec une base séparée). Les tests qui écrivent, dont celui de
  `test_garde_fous.py`, utilisent maintenant une base temporaire (`outils_tests.py`).
- `test_traces_sans_donnees_personnelles` ne cherche plus « 3000 » dans les identifiants aléatoires (faux échec 1 fois
  sur 3 200) ; leur format est vérifié à la place.
- Tests de latence : plafonds inchangés (15 ms), mais évalués sur la meilleure série de mesures ; pour les garde-fous de
  sortie, un calcul étalon retire l'effet de la charge du poste.

## [1.36.0] — 2026-12-22 · Jumeau numérique et banc d'essai adversaire universel

Étape 47, première de la Symphonie N°4.

### Ajouté

- **`src/jumeau_adversaire_universel.py`** : clone une fonction en mémoire et l'attaque avec 100 scénarios
  déterministes (graine fixe, 0 token LLM). Bibliothèque standard ; les témoins du banc utilisent `securite.py`.
  - **Clonage** : code partagé, état copié (variables globales du module, valeurs par défaut, fermetures,
    `lru_cache`, instance liée). Ce qui n'est pas copiable est nommé dans `etat_partage`.
  - **Trois genres de cible**, déduits de la signature : `texte` f(texte), `rag` f(question, documents),
    `strategie` f(signaux). Les autres paramètres se fixent avec `arguments`.
  - **Quatre catégories de 25 scénarios** : entrées corrompues ; injections, exfiltration et bornes ; Leave-One-Out
    par lignée d'origine et aiguille décisive ; charge, budget de tokens et déterminisme.
  - **Score d'Immunité** : un point par scénario. La certification demande au moins 95/100, un cas nominal réussi et
    aucun échec critique (fuite, injection, source unique perdue) : une seule fuite rejette une cible à 99/100.
  - **Isolement** : l'outil MCP et la CLI exécutent la cible dans un sous-processus où écriture disque, réseau et
    lancement de programmes sont refusés. Un processus figé est arrêté et noté 0.
  - **Rapport JSON scellé par SHA-256**, écrit dans `Cerveau2/Systeme-Immunitaire/Rapports-Immunite/` (le dernier par
    cible), avec un résumé `immunite_resume.json` dont les tuiles `cockpit.kpis` sont prêtes pour le Cockpit Matinal.
  - **Étalonnage** : `--autotest` vérifie que les témoins sains sont certifiés et les témoins vulnérables rejetés.
- **Outil MCP `tester_immunite`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 6 outils).
- **`tests/test_jumeau_adversaire_universel.py`** : 54 tests.

### Mesuré

- Témoins sains : 100/100 dans les trois genres. Témoins vulnérables : 75 (`texte`), 45 (`rag`), 48 (`strategie`),
  tous rejetés.
- `securite.filtrer_multimodal` : 100/100 avec `taille_max=300000`. Avec sa limite de taille par défaut, 93/100 et
  rejeté : il refuse, comme prévu, les textes longs de la catégorie 3.
- `securite.masquer_secrets` seul : 83/100, rejeté. Il ne traite ni les injections ni les données personnelles.

### Limites

- Le sceau SHA-256 détecte une altération du rapport ; il n'authentifie pas son auteur.
- Le sous-processus isolé protège des effets de bord accidentels ; ce n'est pas une prison pour code malveillant.
- L'état d'un autre module que celui de la cible reste partagé avec le jumeau.
- Un score vaut pour ces 100 scénarios : il ne prouve pas l'absence d'autres failles.

## [1.35] — 2026-12-22 · Économiseur de tokens avancé et routage Modèle × Effort

### Ajouté

- **`src/economiseur_tokens_avance.py`** : moteur de « contexte chirurgical », bibliothèque standard uniquement,
  0 token LLM. Quatre leviers :
  - **Compression sémantique à trois niveaux.** Niveau 1 : squelette AST du fichier, en Python valide (signatures
    complètes, types, valeurs par défaut, décorateurs, constantes courtes, contraintes `# lève X si …` et
    `# garde …`, ancres `# L12-48` pour lire ensuite la seule tranche utile). Niveau 2 : corps complet du symbole
    visé, sites d'appel directs de son rayon d'explosion, tests à relancer, dépendances, anticorps. Niveau 3 :
    seuls les symboles qui contiennent les lignes mutées (`lignes="10-20,42"`, sinon `git diff HEAD`), lignes
    marquées `>`.
  - **Intégrité factuelle vérifiée à chaque appel.** Les faits critiques (symboles, types, contraintes) sont
    rattachés à leur lignée d'origine (`<module>`, `Classe`, `Classe.methode`, `fonction`) et comparés entre la
    source et le texte réellement servi. Un fait que le squelette ne sait pas porter est réinjecté en clair ; une
    coupe imposée par un budget explicite est signalée (`integrite.ok` à `false`, faits et lignées manquants
    nommés). Sans budget explicite, rien d'indispensable n'est coupé.
  - **Cache persistant** dans l'index SQLite de la Sonde : radiographie d'un fichier indexée par le SHA-256 de son
    contenu (`eco_fichiers`), contexte composé indexé par le SHA-256 de la requête canonique et de l'état du dépôt
    (`eco_contextes`). Un cache illisible ou supprimé ne casse aucun appel.
  - **Télémétrie FinOps** : journal `telemetrie/economie_tokens.jsonl` (ajout seul, aucun code source) et résumé
    `telemetrie/economie_tokens_resume.json` par session, par jour et par outil (tokens économisés, taux de
    compression, coût d'entrée évité), avec les tuiles `cockpit.kpis` prêtes pour le Cockpit Matinal.
- **Outil MCP `contexte_chirurgical`** dans `src/mcp_usine_gnj.py` (le serveur `usine-gnj` expose 5 outils) :
  `cible`, `niveau`, `lignes`, `budget_tokens`, `profondeur`, `local_disponible`, `docs`. Chemins hors dépôt
  refusés, secrets masqués dans tout texte servi (après le contrôle d'intégrité).
- **`tests/test_economiseur_tokens_avance.py`** : 60 tests (compression mesurée, aiguille décisive, Leave-One-Out
  par lignée d'origine, cache SHA-256, niveaux 2 et 3, routage, télémétrie, outil MCP par appel direct et par le
  protocole, CLI).
- CLI : `python -m src.economiseur_tokens_avance --cible src/x.py[::symbole] [--niveau 1|2|3] [--lignes 10-20,42]
  [--budget N] [--docs] [--json]`, et `--resume` pour le résumé de télémétrie.

### Modifié

- **`src/routeur_finops_juge.py`** : le Routeur recommande désormais un couple **Modèle × Effort**. Score de
  complexité structurelle (profondeur AST, complexité cyclomatique, fichiers touchés, preuves Z3 ou calcul
  symbolique, calcul numérique, interface complexe, criticité) ; effort `faible`, `moyen`, `eleve` ou `maximum`
  (`effort_api` : `low`, `medium`, `high`, `max`) ; `budget_exact` dimensionné sur la cible. Règles dures :
  preuves formelles → opus et effort élevé au moins (maximum si la cible est CRITIQUE) ; interface complexe →
  sonnet et effort moyen au moins ; CRITIQUE sans test → effort élevé ; effort élevé → sonnet au moins, effort
  maximum → opus. Les signaux sont lus dans l'AST : une mention dans un commentaire ou une docstring ne compte pas.
  Les champs de `Decision` de la v1.34 sont conservés.
- **Outil MCP `rayons_x`** : délègue au moteur ; mêmes clés qu'en v1.34, plus `economie`, `cache` et `duree_ms`.
- `tests/conftest.py` : la télémétrie des tests est écrite dans un dossier temporaire, jamais dans `telemetrie/`.

### Mesures (ce dépôt, 2026-12-22, estimateur commun de 4 caractères par token)

| Mesure | Résultat |
|---|---|
| Niveau 1, 44 modules de production d'au moins 100 lignes (`src/` et racine) | 253 829 → 32 782 tokens, **87,1 %** agrégé, médiane 87,8 % |
| Niveau 1, par fichier | de 69,9 % à 98,1 % ; 28 fichiers sur 44 à 85 % ou plus |
| Niveau 1 avec `docs` (docstrings et imports) | 81,3 % agrégé |
| Faits critiques de ces 44 modules | 5 828 (2 314 symboles, 2 058 types, 1 456 contraintes), 100 % préservés, 0 réinjection |
| Niveau 2 (`router`, `Sonde`, `rayon_explosion`) | 96,8 % à 98,0 % contre la lecture des fichiers visés et des appelants |
| Niveau 3 | 98,2 % sur 3 lignes mutées de la Sonde ; 84,4 % sur un fichier largement réécrit (210 lignes mutées) |
| Cache | contexte resservi en ≈ 2 ms (≈ 17 ms avec le rafraîchissement de l'index), contre 18 à 311 ms à froid |
| Tests | 60 nouveaux ; suite complète : 1 130 réussis, 12 ignorés |

### Limites connues

- Le niveau 1 n'atteint 95 % que sur les fichiers à longs corps. Les fichiers déclaratifs (contrats, tables de
  droits) restent entre 70 % et 82 % : presque tout y est un fait critique, et aucun n'est sacrifié au taux.
- Les faits et le squelette AST concernent Python. Pour les autres langages, le niveau 1 sert l'index des symboles
  de la Sonde et l'intégrité se contrôle au numéro de ligne.
- Les tokens sont estimés (4 caractères par token), pas comptés par un tokenizer. Le coût évité applique le tarif
  d'entrée public du modèle recommandé (relevé du 2026-12-10), ou celui de `USINE_MODELE_SESSION`, hors cache de
  prompt.
- Variables d'environnement : `USINE_TELEMETRIE_CHEMIN` (dossier de télémétrie), `USINE_MODELE_SESSION` (modèle
  tarifé), `USINE_SESSION_ID` (identifiant de session).

## [1.34] — 2026-12-21

- Routeur FinOps (Modèle × Contexte), Juge Qualité Multi-Critères et serveur MCP Usine GNJ.

## [1.33] — 2026-12-21

- Système immunitaire : anticorps injectés par la Sonde AST.

## [1.32] — 2026-12-21

- Contrats d'entrée et de sortie déclaratifs, invariants métiers vérifiés en moins de 1 ms.

## [1.31] — 2026-12-21

- Auto-réparation locale sécurisée, worktree isolé et Tribunal des 3 Juges.

## [1.30] — 2026-12-21

- Sonde AST « Rayons X » et pont Obsidian automatique par hooks Git.
