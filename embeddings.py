"""Fonction d'embedding multilingue, en ONNX pur (onnxruntime + tokenizers, sans PyTorch).

Pourquoi : le modèle par défaut de ChromaDB (all-MiniLM-L6-v2) est entraîné sur de l'anglais ;
sur une documentation en français, il rate les reformulations. On utilise ici
paraphrase-multilingual-MiniLM-L12-v2 (50+ langues, 384 dimensions), version ONNX quantifiée
(≈ 118 Mo, téléchargée une fois dans ~/.cache/rag_modeles).

EMBEDDING_MODEL=multilingue (défaut) ou minilm-en (modèle par défaut de ChromaDB, pour comparer)."""
import os
import urllib.request
from pathlib import Path

import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

DEPOT = "https://huggingface.co/Xenova/paraphrase-multilingual-MiniLM-L12-v2/resolve/main/"
FICHIERS = {"model.onnx": "onnx/model_quantized.onnx", "tokenizer.json": "tokenizer.json"}
CACHE = Path(os.environ.get("MODELES_DIR", Path.home() / ".cache" / "rag_modeles")) / "multilingual-MiniLM-L12-v2"
LONGUEUR_MAX = 256  # jetons : nos morceaux font quelques centaines de caractères
# Threads ONNX : 4 au plus (0 = choix d'onnxruntime). Une question ne fait qu'une vingtaine de jetons : au-delà,
# réveiller les threads coûte plus que le calcul (mesuré dans Docker : cache hit à froid P50 4,6 -> 4,0 ms,
# P95 6,7 -> 4,9 ms ; temps d'embedding de tout le corpus inchangé).
THREADS = int(os.environ.get("EMBEDDING_THREADS", min(4, os.cpu_count() or 1)))


def telecharger():
    CACHE.mkdir(parents=True, exist_ok=True)
    for local, distant in FICHIERS.items():
        cible = CACHE / local
        if not cible.exists():
            print(f"Téléchargement du modèle d'embedding : {distant}…", flush=True)
            temporaire = cible.with_suffix(".part")
            urllib.request.urlretrieve(DEPOT + distant, temporaire)
            temporaire.replace(cible)


class EmbeddingMultilingue(EmbeddingFunction[Documents]):
    def __init__(self):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        telecharger()
        self.tokenizer = Tokenizer.from_file(str(CACHE / "tokenizer.json"))
        self.tokenizer.enable_truncation(LONGUEUR_MAX)
        self.tokenizer.enable_padding()
        options = ort.SessionOptions()
        options.log_severity_level = 3
        options.intra_op_num_threads = THREADS
        self.session = ort.InferenceSession(str(CACHE / "model.onnx"), options, providers=["CPUExecutionProvider"])
        self.entrees = {i.name for i in self.session.get_inputs()}

    def __call__(self, input: Documents) -> Embeddings:
        vecteurs = []
        for i in range(0, len(input), 32):  # lots de 32 textes
            encodages = self.tokenizer.encode_batch(list(input[i:i + 32]))
            ids = np.array([e.ids for e in encodages], dtype=np.int64)
            masque = np.array([e.attention_mask for e in encodages], dtype=np.int64)
            flux = {"input_ids": ids, "attention_mask": masque}
            if "token_type_ids" in self.entrees:
                flux["token_type_ids"] = np.zeros_like(ids)
            jetons = self.session.run(None, flux)[0]                     # (lot, jetons, 384)
            m = masque[..., None].astype(np.float32)
            moyenne = (jetons * m).sum(1) / np.clip(m.sum(1), 1e-9, None)  # mean pooling
            vecteurs.extend(moyenne / np.linalg.norm(moyenne, axis=1, keepdims=True))
        return [v.astype(np.float32) for v in vecteurs]

    @staticmethod
    def name() -> str:
        return "multilingual-minilm-l12-onnx"

    def get_config(self):
        return {}

    @staticmethod
    def build_from_config(config):
        return EmbeddingMultilingue()


def fonction_embedding():
    """Fonction d'embedding choisie par EMBEDDING_MODEL."""
    if os.environ.get("EMBEDDING_MODEL", "multilingue") == "minilm-en":
        return DefaultEmbeddingFunction()
    return EmbeddingMultilingue()


def espace_distance():
    """Vecteurs normalisés : la distance cosinus est la plus lisible."""
    return {"hnsw:space": "cosine"}
