"""Contrôle anti-fuite entre questions d'entraînement, jeu de test neuf et évaluations existantes.

Fuite : texte identique après normalisation, ou similarité > SEUIL, lexicale (difflib) ou sémantique
(cosinus du modèle d'embedding du moteur). Sans PyTorch : utilisable par les tests et la CI."""
import json
import sys
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path

import numpy as np

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
SEUIL = 0.85


def lire(nom):
    return json.loads((RACINE / nom).read_text(encoding="utf-8"))


def normaliser(texte):
    sans_accents = "".join(c for c in unicodedata.normalize("NFD", texte.lower()) if not unicodedata.combining(c))
    return " ".join("".join(c if c.isalnum() else " " for c in sans_accents).split())


def questions_test():
    return lire("entrainement/jeu_test_reranker.json")["questions"]


def questions_evaluation():
    """Toutes les questions des trois jeux d'évaluation existants."""
    textes = [q["question"] for q in lire("eval_dataset.json")] + [q["question"] for q in lire("eval_graph.json")["questions"]]
    for famille, liste in lire("eval_agent.json").items():
        if famille != "_description":
            textes += [q if isinstance(q, str) else q["question"] for q in liste]
    return textes


def vecteurs(textes):
    from embeddings import EmbeddingMultilingue
    return np.array(EmbeddingMultilingue()(list(textes)))


def fuites(candidates, references):
    """[(candidate, référence, motif, score)] : au plus une ligne par candidate en fuite."""
    cosinus = vecteurs(candidates) @ vecteurs(references).T
    normes = [normaliser(r) for r in references]
    trouvees = []
    for i, candidate in enumerate(candidates):
        n = normaliser(candidate)
        lexical = [SequenceMatcher(None, n, r, autojunk=False).ratio() for r in normes]
        j, k = int(np.argmax(lexical)), int(np.argmax(cosinus[i]))
        if n == normes[j] or lexical[j] > SEUIL:
            trouvees.append((candidate, references[j], "lexical", round(lexical[j], 3)))
        elif cosinus[i, k] > SEUIL:
            trouvees.append((candidate, references[k], "cosinus", round(float(cosinus[i, k]), 3)))
    return trouvees
