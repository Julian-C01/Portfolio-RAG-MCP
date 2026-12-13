---
document: Fiche applicative Alizé (facturation)
entreprise: Bréhat Logistique SAS (entreprise fictive, données de démonstration)
responsable: Direction administrative et financière
---

# Fiche applicative Alizé (facturation)

## 1. Rôle
Alizé produit les factures mensuelles des clients chargeurs et suit les encaissements.

## 2. Architecture
Les règlements par carte sont traités par Antarès : Alizé dépend de cette passerelle pour clôturer une facture. Les PDF émis sont archivés sur Rigel, dont Alizé dépend aussi.

## 3. Clôture mensuelle
La clôture a lieu le deuxième jour ouvré. Aucune mise en production n'est autorisée ce jour-là.
