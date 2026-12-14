"""Fine-tuning LoRA (r=8, alpha=16) du Cross-Encoder à 12 couches, fusion puis export ONNX int8.

Cible : moitié étiquette (passage visé ou non), moitié probabilité du professeur ; plus un terme de classement.
Exporte aussi le modèle d'origine avec la même chaîne (témoin : effet de la seule quantification).
Avec --sortie (boucle_lora.py) : pas de témoin, model.onnx et données notées dans ce dossier seulement.
Usage : .venv-train/Scripts/python -I entrainement/finetuner_lora.py [--donnees F] [--sortie DOSSIER]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from commun import arguments, charger_reference, entrainer, exporter_int8, noter_manquants  # noqa: E402

import torch  # noqa: E402
from peft import LoraConfig, TaskType, get_peft_model  # noqa: E402


def perte(scores, exemple):
    positif = torch.tensor([float(c["positif"]) for c in exemple["candidats"]])
    professeur = torch.sigmoid(torch.tensor([c["professeur"] for c in exemple["candidats"]]))
    valeur = torch.nn.functional.binary_cross_entropy_with_logits(scores, 0.5 * positif + 0.5 * professeur)
    if positif[0]:
        valeur = valeur - 0.5 * torch.log_softmax(scores, 0)[0]
    return valeur


def main(argv=None):
    args = arguments(argv)
    torch.manual_seed(19)
    donnees = noter_manquants(args.donnees, args.sortie)
    if not args.sortie:
        tokenizer, modele = charger_reference()
        exporter_int8(modele, "temoin_12c")
    tokenizer, modele = charger_reference()
    modele = get_peft_model(modele, LoraConfig(task_type=TaskType.SEQ_CLS, r=8, lora_alpha=16, lora_dropout=0.05,
                                               target_modules=["query", "key", "value"]))
    modele.print_trainable_parameters()
    entrainer(modele, tokenizer, perte, epoques=5, lr=2e-4, nom="lora", donnees=donnees)
    exporter_int8(modele.merge_and_unload(), "lora_12c", args.sortie)


if __name__ == "__main__":
    main()
