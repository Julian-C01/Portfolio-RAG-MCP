"""Hyperparamètres de la recherche (v1.11) : défauts, lecture, validation et écriture de parametres_rag.json.

Fichier lu : argument `chemin`, sinon variable PARAMETRES_RAG_CHEMIN, sinon parametres_rag.json à côté de ce
module. Les variables d'environnement individuelles (SEUIL_ABSTENTION_SIMILARITE, RERANKER_CASCADE…) gardent
la priorité sur le fichier : elles sont lues par les modules qui les utilisent."""
import json
import math
import numbers
import os
from pathlib import Path

VERSION = 1
FICHIER = Path(__file__).resolve().parent / "parametres_rag.json"
DEFAUTS = {
    "poids_semantique": 0.5,  # poids_mots = 1 - poids_semantique
    "k_rrf": 60,
    "bonus_titre": 0.5,
    "candidats_rerank": 15,
    "cascade": False,
    "marge_sortie_anticipee": 0.322,
    "candidats_cascade": 6,
    "seuil_abstention_similarite": 0.4,
    "seuil_abstention_confiance": 0.5,
}
# (minimum, maximum) inclus ; le type attendu est celui de la valeur par défaut.
BORNES = {
    "poids_semantique": (0, 1),
    "k_rrf": (1, 10_000),
    "bonus_titre": (0, 10),
    "candidats_rerank": (1, 1000),
    "marge_sortie_anticipee": (0, 1),
    "candidats_cascade": (1, 1000),
    "seuil_abstention_similarite": (0, 1),
    "seuil_abstention_confiance": (0, 1),
}


def valider(params):
    """Copie validée des paramètres donnés (tout ou partie), sans « version ». ValueError sinon."""
    if not isinstance(params, dict):
        raise ValueError(f"paramètres : objet attendu, pas {type(params).__name__}")  # noqa: TRY004 : contrat ValueError (tests, appelants)
    propres = {}
    for cle, valeur in params.items():
        if cle == "version":
            if type(valeur) is not int or valeur != VERSION:
                raise ValueError(f"version de paramètres non prise en charge : {valeur!r}")
            continue
        if cle not in DEFAUTS:
            raise ValueError(f"paramètre inconnu : {cle!r}")
        attendu = type(DEFAUTS[cle])
        if attendu is bool:
            if not isinstance(valeur, bool):
                raise ValueError(f"{cle} : booléen attendu, pas {valeur!r}")
            propres[cle] = valeur
            continue
        genre = numbers.Integral if attendu is int else numbers.Real
        if isinstance(valeur, bool) or not isinstance(valeur, genre):
            raise ValueError(f"{cle} : {'entier' if attendu is int else 'nombre'} attendu, pas {valeur!r}")  # noqa: TRY004 : contrat ValueError
        mini, maxi = BORNES[cle]
        if not (mini <= valeur <= maxi and math.isfinite(valeur)):  # NaN échoue aux comparaisons
            raise ValueError(f"{cle} : {valeur!r} hors de [{mini}, {maxi}]")
        propres[cle] = attendu(valeur)
    return propres


def charger(chemin=None):
    """DEFAUTS complétés par le fichier. Un fichier désigné doit exister ; celui par défaut est facultatif."""
    chemin = chemin or os.environ.get("PARAMETRES_RAG_CHEMIN")
    if not chemin:
        if not FICHIER.exists():
            return dict(DEFAUTS)
        chemin = FICHIER
    contenu = json.loads(Path(chemin).read_text(encoding="utf-8-sig"))
    return {**DEFAUTS, **valider(contenu)}


def ecrire(params, chemin):
    """Écrit tous les paramètres au format canonique (UTF-8, LF)."""
    complets = {"version": VERSION, **DEFAUTS, **valider(params)}
    Path(chemin).write_text(json.dumps(complets, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8", newline="\n")
