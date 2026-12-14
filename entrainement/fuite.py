"""Contrôle anti-fuite entre questions d'entraînement, jeu de test neuf et évaluations existantes.

Fuite : texte identique après normalisation, ou similarité > SEUIL, lexicale (difflib) ou sémantique
(cosinus du modèle d'embedding du moteur). filtrer() ajoute les trigrammes de caractères. Sans PyTorch :
utilisable par les tests et la CI."""
import json
import math
import sys
import unicodedata
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path

import numpy as np

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
SEUIL = 0.85
# Cosinus de trigrammes. Mesuré sur le dépôt : requêtes d'entraînement (saines) <= 0.651 face aux références ;
# références perturbées : mots réordonnés >= 0.97, préfixe poli >= 0.8, trois fautes de frappe > 0.7 à 99 %.
SEUIL_NGRAMMES = 0.70


def lire(nom):
    return json.loads((RACINE / nom).read_text(encoding="utf-8"))


def normaliser(texte):
    sans_accents = "".join(c for c in unicodedata.normalize("NFD", texte.lower()) if not unicodedata.combining(c))
    return " ".join("".join(c if c.isalnum() else " " for c in sans_accents).split())


def questions_test():
    return lire("entrainement/jeu_test_reranker.json")["questions"]


def questions_evaluation():
    """Toutes les questions des jeux d'évaluation (réglage, graphe, agent et temporels compris)."""
    textes = []
    for nom in ("eval_dataset", "eval_optimisation", "eval_graph", "eval_temporal", "eval_temporal_generalisation"):
        jeu = lire(f"{nom}.json")
        textes += [q["question"] for q in (jeu["questions"] if isinstance(jeu, dict) else jeu)]
    for famille, liste in lire("eval_agent.json").items():
        if famille != "_description":
            for q in liste:
                textes += [q] if isinstance(q, str) else [q[c] for c in ("question", "question_propre") if c in q]
    return textes


def questions_reference():
    """Tout ce qui ne doit jamais entrer dans un entraînement : évaluations et jeu de test du reranker."""
    return questions_evaluation() + [q["question"] for q in questions_test()]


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


def _trigrammes(normalise):
    texte = f" {normalise} "
    comptes = Counter(texte[i:i + 3] for i in range(len(texte) - 2))
    norme = math.sqrt(sum(v * v for v in comptes.values()))
    return {g: v / norme for g, v in comptes.items()}


def filtrer(candidates, references=None, *, vectoriser=None):
    """(gardées, [(candidate, motif, score)]) ; les rejets ne citent jamais la référence.

    Motifs, dans l'ordre : identique, lexical, ngrammes, cosinus. vectoriser : None = vecteurs(),
    False = sans embeddings, sinon callable(textes) -> tableau normalisé."""
    candidates = list(candidates)
    references = questions_reference() if references is None else list(references)
    normes = [normaliser(r) for r in references]
    identiques, trigrammes = set(normes), [_trigrammes(n) for n in normes]
    rejets = {}
    for i, candidate in enumerate(candidates):
        n = normaliser(candidate)
        if n in identiques:
            rejets[i] = ("identique", 1.0)
            continue
        comparateurs = (SequenceMatcher(None, n, r, autojunk=False) for r in normes)
        # quick_ratio majore ratio : évite le calcul complet pour les paires sans rapport
        lexical = max((c.ratio() for c in comparateurs if c.quick_ratio() > SEUIL), default=0.0)
        if lexical > SEUIL:
            rejets[i] = ("lexical", round(lexical, 3))
            continue
        t = _trigrammes(n)
        proche = max((sum(v * r.get(g, 0.0) for g, v in t.items()) for r in trigrammes), default=0.0)
        if proche > SEUIL_NGRAMMES:
            rejets[i] = ("ngrammes", round(proche, 3))
    restantes = [i for i in range(len(candidates)) if i not in rejets]
    if vectoriser is not False and restantes and references:
        vectoriser = vectoriser or vecteurs
        cosinus = vectoriser([candidates[i] for i in restantes]) @ vectoriser(references).T
        for i, ligne in zip(restantes, cosinus):
            if ligne.max() > SEUIL:
                rejets[i] = ("cosinus", round(float(ligne.max()), 3))
    return ([c for i, c in enumerate(candidates) if i not in rejets],
            [(candidates[i], *rejets[i]) for i in sorted(rejets)])
