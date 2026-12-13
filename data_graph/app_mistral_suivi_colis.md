---
document: Fiche applicative Mistral (suivi des colis)
entreprise: Bréhat Logistique SAS (entreprise fictive, données de démonstration)
responsable: Responsable applicatif
---

# Fiche applicative Mistral (suivi des colis)

## 1. Rôle
Mistral est le portail de suivi des colis consulté par les destinataires. Il affiche la position de chaque envoi et l'heure de livraison estimée.

## 2. Architecture
Mistral s'appuie sur la base Orion pour l'historique des envois. Les événements de scan lui parviennent par le bus Véga.

## 3. En cas de panne
Le support colis informe les destinataires par une bannière. L'équipe vérifie d'abord les composants sous-jacents avant de redémarrer l'application.
