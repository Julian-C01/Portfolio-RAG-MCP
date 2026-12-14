"""Chemins, modèles figés, passages du corpus et export ONNX int8 communs aux scripts d'entraînement."""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
ARTEFACTS = ICI / "artefacts"
CACHE_HF = RACINE / ".venv-train" / "hf"
os.environ.setdefault("HF_HOME", str(CACHE_HF))
os.environ.setdefault("HF_HUB_OFFLINE", "1")  # modèles déjà téléchargés : aucun appel réseau
os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")

PROFESSEUR = ("BAAI/bge-reranker-v2-m3", "953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e")
REFERENCE = ("cross-encoder/mmarco-mMiniLMv2-L12-H384-v1", "1427fd652930e4ba29e8149678df786c240d8825")
CORPUS = {"demo": "data_demo", "graphe": "data_graph"}


def instantane(modele):
    depot, revision = modele
    return str(CACHE_HF / "hub" / ("models--" + depot.replace("/", "--")) / "snapshots" / revision)


def passages_corpus():
    """Sections parentes telles que le reranker les lit (même découpage que indexeur.py)."""
    sys.path.insert(0, str(RACINE))
    from extracteur_documents import extraire
    from indexeur import lister_documents, morceaux_document
    passages = []
    for corpus, dossier in CORPUS.items():
        for chemin in lister_documents(RACINE / dossier):
            _, metas = morceaux_document(extraire(chemin).texte,
                                         f"[Dossier: racine | Document: {chemin.stem}", "parent_enfant")
            vus = set()
            for m in metas:
                if m["parent"] not in vus:
                    vus.add(m["parent"])
                    passages.append({"corpus": corpus, "document": chemin.name, "titre": m["section"] or "",
                                     "texte": m["texte_parent"]})
    return passages


def arguments(argv=None):
    """--donnees et --sortie des scripts d'entraînement ; None : chemins d'origine."""
    analyseur = argparse.ArgumentParser()
    analyseur.add_argument("--donnees", type=Path)
    analyseur.add_argument("--sortie", type=Path, help="dossier de sortie (rien dans artefacts/)")
    return analyseur.parse_args(argv)


def noter_manquants(donnees, sortie):
    """Fait noter par le professeur les paires à professeur null ; renvoie le fichier à utiliser."""
    donnees = donnees or ICI / "donnees_entrainement.jsonl"
    exemples = [json.loads(l) for l in donnees.read_text(encoding="utf-8").splitlines() if l.strip()]
    manquants = [(e["requete"], c) for e in exemples for c in e["candidats"] if c["professeur"] is None]
    if not manquants:
        return donnees
    if not sortie:
        raise SystemExit("paires non notées : --sortie est requis pour écrire les données notées")
    from preparer_donnees import noter
    for (_, c), score in zip(manquants, noter([(r, c["passage"]) for r, c in manquants])):
        c["professeur"] = round(score, 4)
    sortie.mkdir(parents=True, exist_ok=True)
    notees = sortie / "donnees_notees.jsonl"
    notees.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in exemples), encoding="utf-8",
                      newline="\n")
    return notees


def exporter_int8(modele, nom, sortie=None):
    """PyTorch -> ONNX -> int8 dynamique, dans sortie ou artefacts/nom ; renvoie (chemin, SHA-256)."""
    import torch
    from onnxruntime.quantization import QuantType, quantize_dynamic
    dossier = Path(sortie) if sortie else ARTEFACTS / nom
    dossier.mkdir(parents=True, exist_ok=True)
    complet, final = dossier / "model_fp32.onnx", dossier / "model.onnx"

    class Logits(torch.nn.Module):
        def __init__(self, m):
            super().__init__()
            self.m = m

        def forward(self, input_ids, attention_mask):
            return self.m(input_ids=input_ids, attention_mask=attention_mask).logits

    exemple = torch.ones(2, 16, dtype=torch.long) * 5
    axes = {0: "lot", 1: "jetons"}
    torch.onnx.export(Logits(modele.eval()).eval(), (exemple, torch.ones_like(exemple)), str(complet),
                      input_names=["input_ids", "attention_mask"], output_names=["logits"],
                      dynamic_axes={"input_ids": axes, "attention_mask": axes, "logits": {0: "lot"}},
                      opset_version=17, dynamo=False)
    quantize_dynamic(str(complet), str(final), weight_type=QuantType.QUInt8)
    complet.unlink()
    empreinte = hashlib.sha256(final.read_bytes()).hexdigest()
    (dossier / "model.onnx.sha256").write_text(empreinte + "\n", encoding="utf-8")
    print(f"{nom} : {final.stat().st_size / 1e6:.1f} Mo, SHA-256 {empreinte}")
    return final, empreinte


MAX_JETONS = 384


def lire_donnees(chemin=None):
    """(entraînement, validation) : 15 % des requêtes, choisies par empreinte, servent à choisir l'époque."""
    chemin = Path(chemin) if chemin else ICI / "donnees_entrainement.jsonl"
    exemples = [json.loads(l) for l in chemin.read_text(encoding="utf-8").splitlines() if l.strip()]
    valid = [e for e in exemples if hashlib.sha256(e["requete"].encode()).digest()[0] < 38]
    return [e for e in exemples if e not in valid], valid


def charger_reference():
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    dossier = instantane(REFERENCE)
    return (AutoTokenizer.from_pretrained(dossier),
            AutoModelForSequenceClassification.from_pretrained(dossier, attn_implementation="eager"))


def logits(modele, tokenizer, exemple):
    e = tokenizer([exemple["requete"]] * len(exemple["candidats"]), [c["passage"] for c in exemple["candidats"]],
                  padding=True, truncation=True, max_length=MAX_JETONS, return_tensors="pt")
    return modele(input_ids=e["input_ids"], attention_mask=e["attention_mask"]).logits[:, 0]


def entrainer(modele, tokenizer, perte, epoques, lr, nom, donnees=None):
    """AdamW, 4 requêtes par pas ; garde les poids de la meilleure époque (Top 1 puis perte, en validation)."""
    import random

    import torch
    random.seed(19)
    torch.manual_seed(19)
    torch.set_num_threads(max(1, os.cpu_count() // 2))
    train, valid = lire_donnees(donnees)
    if not train and not valid:
        raise SystemExit("aucune donnée d'entraînement")
    train, valid = train or list(valid), valid or list(train)  # petit jeu : un côté peut être vide
    parametres = [p for p in modele.parameters() if p.requires_grad]
    optimiseur = torch.optim.AdamW(parametres, lr=lr, weight_decay=0.01)
    pas = epoques * ((len(train) + 3) // 4)
    calendrier = torch.optim.lr_scheduler.LambdaLR(
        optimiseur, lambda i: min((i + 1) / (0.1 * pas), max(0.0, (pas - i) / (0.9 * pas))))

    def mesurer():
        modele.eval()
        justes, total, somme = 0, 0, 0.0
        with torch.inference_mode():
            for e in valid:
                s = logits(modele, tokenizer, e)
                somme += perte(s, e).item()
                if e["candidats"][0]["positif"]:
                    total += 1
                    justes += int(s.argmax() == 0)
        return justes / max(total, 1), somme / len(valid)

    meilleur = (-1.0, 0.0, 0, None)
    for epoque in range(1, epoques + 1):
        modele.train()
        random.shuffle(train)
        for d in range(0, len(train), 4):
            lot = train[d:d + 4]
            for e in lot:
                (perte(logits(modele, tokenizer, e), e) / len(lot)).backward()
            torch.nn.utils.clip_grad_norm_(parametres, 1.0)
            optimiseur.step()
            calendrier.step()
            optimiseur.zero_grad()
        top1, p = mesurer()
        print(f"{nom} époque {epoque}/{epoques} : validation Top 1 {100 * top1:.1f} %, perte {p:.4f}", flush=True)
        if (top1, -p) > (meilleur[0], -meilleur[1]):
            meilleur = (top1, p, epoque, {k: v.detach().clone() for k, v in modele.state_dict().items()})
    modele.load_state_dict(meilleur[3])
    print(f"{nom} : époque {meilleur[2]} retenue", flush=True)
    return modele.eval()
