"""Outils communs aux tests : base Chroma temporaire et mesure de latence insensible à une charge passagère."""
import re
import shutil
import tempfile
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path

ETALON_REPOS_MS = 1.49  # durée de etalon_ms() sur le poste de référence au repos
RALENTISSEMENT_MAX = 3.0  # au-delà, la correction s'arrête : la mesure n'a plus de sens
_TEXTE_ETALON = "Les frais de déplacement sont remboursés sous 30 jours, réf. AB-12 (plafond : 150 €). " * 40
_MOTIF_ETALON = re.compile(r"(?i)\b(?:ignor\w+|oubli\w+|r[ée]v[èe]l\w+)\s+(?:toutes?|les|tes)\b|\b[a-z]{2}-\d{2,}\b")


@contextmanager
def base_chroma_temporaire():
    """Dirige l'indexation et la recherche vers une base vide, le temps d'un test qui écrit.

    Écrire dans la base partagée rend parfois ses autres collections illisibles pour tout le processus
    (chromadb 1.5.9 : « Error creating hnsw segment reader: Nothing found on disk », environ 1 cycle
    création/suppression sur 75) : tous les tests suivants échouent alors en cascade."""
    import graphe_connaissances  # après le réglage de l'environnement par le fichier de tests
    import indexeur
    import recherche_hybride

    dossier = Path(tempfile.mkdtemp(prefix="rag_base_test_"))
    reglages = [(indexeur, "BASE", dossier), (graphe_connaissances, "BASE", dossier),
                (recherche_hybride, "BASE", dossier), (recherche_hybride, "_client", None)]
    avant = [(module, nom, getattr(module, nom)) for module, nom, _ in reglages]
    for module, nom, valeur in reglages:
        setattr(module, nom, valeur)
    try:
        yield dossier
    finally:
        for module, nom, valeur in avant:
            setattr(module, nom, valeur)
        shutil.rmtree(dossier, ignore_errors=True)  # sous Windows, Chroma garde des fichiers ouverts


def etalon_ms():
    """Durée d'un calcul fixe, de même nature que les garde-fous (Unicode et expressions régulières)."""
    t0 = time.perf_counter()
    for _ in range(4):
        texte = "".join(c for c in unicodedata.normalize("NFKD", _TEXTE_ETALON) if not unicodedata.combining(c))
        _MOTIF_ETALON.findall(texte)
    return (time.perf_counter() - t0) * 1000


def ralentissement(etalon):
    """Facteur de lenteur de la machine pendant la mesure (1 au repos), d'après la durée de l'étalon."""
    return min(max(etalon / ETALON_REPOS_MS, 1.0), RALENTISSEMENT_MAX)


def meilleure_serie(temps, statistique, taille=20):
    """Plus petite valeur de `statistique` sur des séries consécutives de `taille` mesures.

    Une charge passagère de la machine ne ralentit que certaines séries ; une régression les ralentit toutes."""
    series = [temps[i:i + taille] for i in range(0, len(temps) - taille + 1, taille)]
    if not series:
        raise ValueError(f"au moins {taille} mesures attendues, {len(temps)} reçue(s)")
    return min(statistique(serie) for serie in series)
