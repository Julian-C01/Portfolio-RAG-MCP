"""Étage 2 du retrieval : reclassement par un Cross-Encoder multilingue, en ONNX pur (sans PyTorch).

Pourquoi : la recherche hybride (étage 1) compare la question et les passages *séparément*
(un vecteur chacun, des mots en commun). Un Cross-Encoder lit la paire (question, passage)
*ensemble*, avec une attention croisée sur tous les mots : il juge bien mieux si le passage
répond vraiment, mais il est trop lent pour tout le corpus. On le réserve donc aux
15 meilleurs candidats de l'étage 1.

Modèle : cross-encoder/mmarco-mMiniLMv2-L12-H384-v1 (entraîné sur mMARCO, 14 langues dont le
français), export ONNX quantifié int8 publié par l'auteur (≈ 118 Mo, une fois dans
~/.cache/rag_modeles). Sortie : un logit par paire, plus haut = plus pertinent.

Modèle spécialisé local (v1.8, facultatif, voir entrainement/) : MODELE_RERANKER_CHEMIN désigne un
model.onnx, chargé seulement si son SHA-256 est celui attendu (MODELE_RERANKER_SHA256, ou
SHA256_SPECIALISE). Fichier absent : repli sur le modèle de référence. Empreinte absente ou différente :
erreur, rien n'est chargé. Le tokenizer reste celui de la référence, vérifié."""
import os
import sys
from pathlib import Path

import numpy as np

import parametres_rag
from modeles import empreinte_fichier, telecharger_verifie

DEPOT = "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"
REVISION = "1427fd652930e4ba29e8149678df786c240d8825"  # figée : changer aussi les empreintes
FICHIERS = {
    "model.onnx": ("onnx/model_quint8_avx2.onnx", "6c2513767fb63d008a4377bef7a7a3555433d9436342bb53e35a3a72ffc52d4b"),
    "tokenizer.json": ("tokenizer.json", "62c24cdc13d4c9952d63718d6c9fa4c287974249e16b7ade6d5a85e7bbb75626"),
}
CACHE = Path(os.environ.get("MODELES_DIR", Path.home() / ".cache" / "rag_modeles")) / "mmarco-mMiniLMv2-L12"
LONGUEUR_MAX = 512  # jetons pour la paire : une section parente tient en entier
# v1.8, profil accéléré, désactivé par défaut (voir entrainement/RESULTATS_DISTILLATION.md) : avec le modèle de
# référence, il fait perdre 1 question sur 63 en Hit@1.
# Inférence : sous-lots triés par longueur. 1 = aucun remplissage, et le score d'une paire ne dépend plus
# de ses voisines (la quantification int8 dynamique fait varier les logits avec la composition du lot).
# 0 = un seul lot de 16, comportement de la v1.7.
LOT_RAPIDE = int(os.environ.get("RERANKER_LOT", "0"))
# v1.8, cascade adaptative : réglée par entrainement/calibrer_cascade.py sur eval_dataset.json seulement.
# v1.11 : valeurs lues dans parametres_rag.json ; la variable d'environnement l'emporte.
_PARAMETRES = parametres_rag.charger()
CASCADE = os.environ.get("RERANKER_CASCADE", str(int(_PARAMETRES["cascade"]))).strip().lower() in (
    "1", "true", "oui", "on")
SEUIL_MARGE_RRF = float(os.environ.get("CASCADE_SEUIL_MARGE", _PARAMETRES["marge_sortie_anticipee"]))
CANDIDATS_CASCADE = int(os.environ.get("CASCADE_CANDIDATS", _PARAMETRES["candidats_cascade"]))
SHA256_SPECIALISE = None  # empreinte d'un modèle spécialisé adopté ; aucun à ce jour

_session = None  # (tokenizer, session ONNX, noms des entrées, modèle spécialisé ?), chargés une seule fois
_empreintes = {}  # (chemin, taille, mtime_ns) -> SHA-256 du modèle local


def telecharger():
    telecharger_verifie(DEPOT, REVISION, FICHIERS, CACHE, "du reranker")


def chemin_modele():
    """Fichier ONNX à charger : le modèle spécialisé local vérifié, sinon celui de référence."""
    demande = os.environ.get("MODELE_RERANKER_CHEMIN", "").strip()
    if not demande:
        return CACHE / "model.onnx"
    local = Path(demande)
    if not local.is_file():
        print(f"Reranker local absent ({local}) : repli sur le modèle de référence.", file=sys.stderr, flush=True)
        return CACHE / "model.onnx"
    attendu = (os.environ.get("MODELE_RERANKER_SHA256") or SHA256_SPECIALISE or "").strip().lower()
    if not attendu:
        raise RuntimeError("Reranker local : aucune empreinte attendue (MODELE_RERANKER_SHA256), modèle refusé")
    obtenu = empreinte_fichier(local)
    if obtenu != attendu:
        raise RuntimeError(f"Reranker local : empreinte SHA-256 inattendue pour {local} "
                           f"({obtenu[:12]}… au lieu de {attendu[:12]}…), modèle refusé")
    return local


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
        chemin = chemin_modele()
        session = ort.InferenceSession(str(chemin), options, providers=["CPUExecutionProvider"])
        _session = (tokenizer, session, {i.name for i in session.get_inputs()}, chemin != CACHE / "model.onnx")
    return _session


def scorer(question, passages, trier=None):
    """Un score de pertinence (logit) par passage, dans l'ordre des passages.

    Padding dynamique : les passages sont triés par longueur puis traités par sous-lots de LOT_RAPIDE, chacun
    complété à la longueur de son plus long élément seulement. trier=False (ou RERANKER_LOT=0) : comme en v1.7."""
    if not passages:
        return []
    tokenizer, session, entrees, _ = charger()
    if trier is None:
        trier = LOT_RAPIDE > 0
    encodages = tokenizer.encode_batch([(question, p) for p in passages])
    longueurs = [sum(e.attention_mask) for e in encodages]
    ordre = sorted(range(len(passages)), key=longueurs.__getitem__) if trier else list(range(len(passages)))
    lot = LOT_RAPIDE if trier else 16
    scores = [0.0] * len(passages)
    for d in range(0, len(ordre), lot):
        indices = ordre[d:d + lot]
        largeur = max(longueurs[i] for i in indices)
        flux = {nom: np.array([getattr(encodages[i], attribut)[:largeur] for i in indices], dtype=np.int64)
                for nom, attribut in (("input_ids", "ids"), ("attention_mask", "attention_mask"),
                                      ("token_type_ids", "type_ids")) if nom in entrees}
        for i, s in zip(indices, session.run(None, flux)[0][:, 0].tolist()):
            scores[i] = s
    return scores


def marge_rrf(candidats):
    """Écart relatif de score RRF entre le 1er candidat et le premier candidat d'un *autre* document."""
    if not candidats or not candidats[0].get("score_rrf"):
        return 0.0
    premier = candidats[0]
    suivant = next((c["score_rrf"] for c in candidats[1:] if c["source"] != premier["source"]), None)
    return 1.0 if suivant is None else (premier["score_rrf"] - suivant) / premier["score_rrf"]


def sortie_anticipee(candidats, similarite, similarite_min):
    """Vrai si le classement hybride suffit. Jamais sous le seuil de similarité : là, l'abstention dépend
    du Cross-Encoder."""
    return (similarite is not None and similarite >= similarite_min
            and marge_rrf(candidats) >= SEUIL_MARGE_RRF)


def mode_modele():
    """Étiquette du modèle qui juge, pour les traces."""
    return "specialise_lora" if charger()[3] else "cross_encoder_rapide"


def empreinte_modele():
    """SHA-256 du modèle effectif. Sans modèle local : la constante de référence, sans rien lire."""
    demande = os.environ.get("MODELE_RERANKER_CHEMIN", "").strip()
    if not demande or not Path(demande).is_file():
        return FICHIERS["model.onnx"][1]
    etat = os.stat(demande)
    cle = (demande, etat.st_size, etat.st_mtime_ns)
    if cle not in _empreintes:
        _empreintes[cle] = empreinte_fichier(demande)
    return _empreintes[cle]


def signature():
    """Réglages qui changent les réponses (clé du cache sémantique)."""
    return f"{os.environ.get('MODELE_RERANKER_CHEMIN', '')}|{empreinte_modele()}|{LOT_RAPIDE}|" + (
        f"{SEUIL_MARGE_RRF}|{CANDIDATS_CASCADE}" if CASCADE else "sans-cascade")


def reclasser(question, candidats, cle_texte="extrait", nombre=3):
    """Trie les candidats (dicts) par score du Cross-Encoder, ajoute `score_rerank`, garde les `nombre` premiers."""
    for c, s in zip(candidats, scorer(question, [c[cle_texte] for c in candidats])):
        c["score_rerank"] = round(float(s), 3)
    return sorted(candidats, key=lambda c: c["score_rerank"], reverse=True)[:nombre]
