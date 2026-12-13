# Plan v1.9 : mémoire temporelle et contradictions

## 1. Modèle d'arête (VERSION_GRAPHE = 2)
- Clé actuelle = relation (un 2e document est perdu). Nouvelle clé = (relation, source, section).
- Champs : valide_depuis, valide_jusqua (exclu, null = ouvert), statut ACTIF | REMPLACE | CONTESTE, date_document, remplace_par, conflit_avec[].
- Date d'effet : « à compter du … » dans la section, sinon front matter date_document, sinon inconnue (jamais le mtime).
- Attributs à valeur : relation A_VALEUR (delai_retablissement, sauvegarde, conservation), lexique « attributs ».
- Relations à valeur unique déclarées au lexique ; DEPEND_DE se compare par usage (paiement, archivage).

## 2. Détection à l'indexation (après extraction de tous les documents, triés par date)
1. Regrouper par (sujet, relation, usage ou attribut).
2. Même valeur : confirmation, sources cumulées.
3. Valeur différente + marqueur (« remplace », « désormais », « au lieu de », « ne … plus ») : ancienne = REMPLACE, valide_jusqua = date d'effet.
4. Valeur différente sans marqueur : les deux CONTESTE. Une date plus récente ne suffit pas à remplacer.
5. Retour à une valeur déjà REMPLACE sans marqueur : source périmée (CONTESTE), l'ACTIF reste.
- « ne … plus » doit fermer l'arête (aujourd'hui la phrase est ignorée par `negation`).
- Cross-Encoder : mesure la pertinence, pas la contradiction. Il sert seulement à rattacher une phrase ambiguë à un usage ou attribut (seuil) ; la règle tranche.
- « À venir » se calcule à la requête (valide_depuis > date), sans statut en plus.

## 3. Exposition (contrat 1.3, champs optionnels, `"temporel": true`)
- Requête : `date_reference` (défaut : aujourd'hui).
- ReponseRAG : `alertes_contradiction` [{sujet, attribut, valeurs, sources, dates, type: conflit | source_perimee}], `historique` [{valeur, valide_depuis, valide_jusqua, statut, source}].
- agent_self_rag : nœud après la critique ; alerte jointe au bloc `agent`, CONTESTE passe par `interrupt()` si validation humaine demandée.
- Traversée : ne suivre que les arêtes valides à date_reference.

## Validation
- eval_temporal.json 15/15 visé, 0 fausse alerte ; non-régression eval_graph et eval_rag.
