"""Téléchargement vérifié des modèles ONNX : révision Hugging Face figée et empreinte SHA-256 par fichier.

Un fichier déjà présent (cache local, cache CI, image Docker) est vérifié lui aussi, une fois par
processus. Un fichier qui ne correspond pas est retéléchargé ; si le téléchargement ne correspond pas
non plus, rien n'est installé et une erreur est levée : le moteur ne charge jamais un modèle inconnu."""
import hashlib
import urllib.request

_verifies = set()  # chemins déjà contrôlés dans ce processus (≈ 0,3 s par modèle)


def empreinte_fichier(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        while bloc := f.read(1 << 20):
            h.update(bloc)
    return h.hexdigest()


def telecharger_verifie(depot, revision, fichiers, cache, libelle):
    """fichiers : {nom local: (chemin dans le dépôt, SHA-256 attendu)}."""
    cache.mkdir(parents=True, exist_ok=True)
    for local, (distant, attendu) in fichiers.items():
        cible = cache / local
        if cible in _verifies:
            continue
        if not cible.exists() or empreinte_fichier(cible) != attendu:
            print(f"Téléchargement {libelle} : {distant}…", flush=True)
            temporaire = cible.with_suffix(".part")
            urllib.request.urlretrieve(f"https://huggingface.co/{depot}/resolve/{revision}/{distant}", temporaire)
            obtenu = empreinte_fichier(temporaire)
            if obtenu != attendu:
                temporaire.unlink()
                raise RuntimeError(f"{libelle} : empreinte SHA-256 inattendue pour {distant} "
                                   f"({obtenu[:12]}… au lieu de {attendu[:12]}…)")
            temporaire.replace(cible)
        _verifies.add(cible)
