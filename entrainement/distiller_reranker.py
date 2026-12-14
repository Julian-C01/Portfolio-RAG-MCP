"""Distillation : élève à 6 couches (les 6 premières du Cross-Encoder actuel) <- bge-reranker-v2-m3.

Perte : KL entre les classements des candidats d'une requête + MSE des logits. Les logits du professeur sont
d'abord ramenés à l'échelle du modèle actuel (ajustement affine), pour garder le sens du seuil d'abstention.
Usage : .venv-train/Scripts/python -I entrainement/distiller_reranker.py [--donnees F] [--sortie DOSSIER]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commun import (arguments, charger_reference, entrainer, exporter_int8, lire_donnees, logits,  # noqa: E402
                    noter_manquants)

import torch  # noqa: E402

COUCHES, TEMPERATURE, POIDS_MSE = 6, 2.0, 0.1


def main(argv=None):
    args = arguments(argv)
    torch.manual_seed(19)
    donnees = noter_manquants(args.donnees, args.sortie)
    tokenizer, modele = charger_reference()
    exemples = sum(lire_donnees(donnees), [])
    with torch.inference_mode():
        actuels = torch.cat([logits(modele.eval(), tokenizer, e) for e in exemples])
    professeur = torch.tensor([c["professeur"] for e in exemples for c in e["candidats"]])
    a, b = torch.linalg.lstsq(torch.stack([professeur, torch.ones_like(professeur)], 1), actuels[:, None]).solution[:, 0]
    print(f"échelle : cible = {a:.3f} x professeur + {b:.3f} ({len(professeur)} paires)", flush=True)

    modele.roberta.encoder.layer = modele.roberta.encoder.layer[:COUCHES]
    modele.config.num_hidden_layers = COUCHES
    modele.roberta.embeddings.requires_grad_(False)  # 250 000 jetons : trop peu de données pour les bouger

    def perte(scores, exemple):
        cible = a * torch.tensor([c["professeur"] for c in exemple["candidats"]]) + b
        kl = torch.nn.functional.kl_div(torch.log_softmax(scores / TEMPERATURE, 0),
                                        torch.log_softmax(cible / TEMPERATURE, 0), log_target=True, reduction="sum")
        return kl * TEMPERATURE ** 2 + POIDS_MSE * torch.nn.functional.mse_loss(scores, cible)

    entrainer(modele, tokenizer, perte, epoques=8, lr=5e-5, nom="distillation", donnees=donnees)
    exporter_int8(modele, "eleve_6c", args.sortie)


if __name__ == "__main__":
    main()
