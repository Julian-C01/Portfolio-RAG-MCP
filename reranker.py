"""Étage 2 du retrieval : reclassement par un Cross-Encoder multilingue, en ONNX pur (sans PyTorch).

Pourquoi : la recherche hybride (étage 1) compare la question et les passages *séparément*
(un vecteur chacun, des mots en commun). Un Cross-Encoder lit la paire (question, passage)
*ensemble*, avec une attention croisée sur tous les mots : il juge bien mieux si le passage
répond vraiment, mais il est trop lent pour tout le corpus. On le réserve donc aux
15 meilleurs candidats de l'étage 1.

Modèle : cross-encoder/mmarco-mMiniLMv2-L12-H384-v1 (entraîné sur mMARCO, 14 langues dont le
français), export ONNX quantifié int8 publié par l'auteur (≈ 118 Mo, une fois dans
~/.cache/rag_modeles). Sortie : un logit par paire, plus haut = plus pertinent."""
import os
import urllib.request
from pathlib import Path

import numpy as np

DEPOT = "https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1/resolve/main/"
FICHIERS = {"model.onnx": "onnx/model_quint8_avx2.onnx", "tokenizer.json": "tokenizer.json"}
CACHE = Path(os.environ.get("MODELES_DIR", Path.home() / ".cache" / "rag_modeles")) / "mmarco-mMiniLMv2-L12"
LONGUEUR_MAX = 512  # jetons pour la paire : une section parente tient en entier
LOT = 16

_session = None  # (tokenizer, session ONNX, noms des entrées), chargés une seule fois


def telecharger():
    CACHE.mkdir(parents=True, exist_ok=True)
    for local, distant in FICHIERS.items():
        cible = CACHE / local
        if not cible.exists():
            print(f"Téléchargement du reranker : {distant}…", flush=True)
            temporaire = cible.with_suffix(".part")
            urllib.request.urlretrieve(DEPOT + distant, temporaire)
            temporaire.replace(cible)


def charger():
    global _session
    if _session is None:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        telecharger()
        tokenizer = Tokenizer.from_file(str(CACHE / "tokenizer.json"))
        tokenizer.enable_truncation(LONGUEUR_MAX)  # longest_first : le passage est rogné avant la question
        tokenizer.enable_padding()
        options = ort.SessionOptions()
        options.log_severity_level = 3
        # Pas d'attente active après un appel : sinon ses threads occupent les cœurs pendant l'embedding du
        # cache hit suivant (mesuré dans Docker : P50 d'un cache hit de 6,9 à 3,9 ms, reranker inchangé).
        options.add_session_config_entry("session.intra_op.allow_spinning", "0")
        session = ort.InferenceSession(str(CACHE / "model.onnx"), options, providers=["CPUExecutionProvider"])
        _session = (tokenizer, session, {i.name for i in session.get_inputs()})
    return _session


def scorer(question, passages):
    """Un score de pertinence (logit) par passage, dans l'ordre des passages."""
    if not passages:
        return []
    tokenizer, session, entrees = charger()
    scores = []
    for i in range(0, len(passages), LOT):
        encodages = tokenizer.encode_batch([(question, p) for p in passages[i:i + LOT]])
        ids = np.array([e.ids for e in encodages], dtype=np.int64)
        flux = {"input_ids": ids, "attention_mask": np.array([e.attention_mask for e in encodages], dtype=np.int64)}
        if "token_type_ids" in entrees:
            flux["token_type_ids"] = np.array([e.type_ids for e in encodages], dtype=np.int64)
        scores.extend(session.run(None, flux)[0][:, 0].tolist())
    return scores


def reclasser(question, candidats, cle_texte="extrait", nombre=3):
    """Trie les candidats (dicts) par score du Cross-Encoder, ajoute `score_rerank`, garde les `nombre` premiers."""
    for c, s in zip(candidats, scorer(question, [c[cle_texte] for c in candidats])):
        c["score_rerank"] = round(float(s), 3)
    return sorted(candidats, key=lambda c: c["score_rerank"], reverse=True)[:nombre]
