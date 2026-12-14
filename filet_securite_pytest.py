"""Filet de sécurité : applique un correctif proposé par un modèle à une copie temporaire du projet
et y lance les tests demandés. Le projet d'origine n'est jamais modifié."""
import fnmatch
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

SORTIE_MAX = 4000
# Jamais copiés : secrets, dépôt, environnements, données et modèles.
EXCLUS = (".env*", "*.key", "*.pem", ".git", ".venv*", "venv", "__pycache__", "modeles_locaux",
          "chroma_db", "logs", "*.gguf")
# Seules variables d'environnement transmises aux tests.
VARIABLES_SYSTEME = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
                     "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL")


@dataclass(frozen=True)
class Verification:
    ok: bool
    code_retour: int
    duree_s: float
    sortie: str


def _ignorer(dossier, noms):
    ignores = []
    for nom in noms:
        chemin = os.path.join(dossier, nom)
        lien = os.path.islink(chemin) or getattr(os.path, "isjunction", lambda _: False)(chemin)
        if lien or any(fnmatch.fnmatch(nom.lower(), motif) for motif in EXCLUS):
            ignores.append(nom)
    return ignores


def _dans(racine, relatif):
    """Chemin résolu de `relatif` sous `racine` ; ValueError s'il est absolu ou en sort."""
    chemin = Path(relatif)
    if not relatif or chemin.anchor or "\0" in relatif:
        raise ValueError(f"chemin refusé : {relatif!r}")
    cible = (racine / chemin).resolve()
    if cible == racine or not cible.is_relative_to(racine):
        raise ValueError(f"chemin hors du projet : {relatif!r}")
    return cible


def _environnement(temporaire):
    env = {cle: valeur for cle, valeur in os.environ.items() if cle.upper() in VARIABLES_SYSTEME}
    for cle in ("TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE"):
        env[cle] = str(temporaire)
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
    return env


def _tuer(processus):
    """Arrête le processus et ses descendants."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(processus.pid)], capture_output=True)
    else:
        try:
            os.killpg(processus.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    processus.kill()
    processus.wait()


def _supprimer(dossier):
    def reessayer(fonction, chemin, _erreur):
        try:
            os.chmod(chemin, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            fonction(chemin)
        except OSError:
            pass

    for _ in range(5):  # sous Windows, un fichier peut rester verrouillé un instant après l'arrêt
        shutil.rmtree(dossier, onexc=reessayer)
        if not os.path.exists(dossier):
            return
        time.sleep(0.2)
    print(f"Dossier temporaire non supprimé : {dossier}", file=sys.stderr)


def verifier(correctif: dict[str, str], projet: Path, tests: Sequence[str], *, timeout_s: int = 120,
             python: str = sys.executable) -> Verification:
    """Lance les tests sur une copie corrigée du projet.

    Ce n'est PAS un bac à sable : le code testé s'exécute avec les droits de l'utilisateur (disque,
    réseau). Seuls la copie et la purge de l'environnement protègent le projet et les secrets."""
    projet = Path(projet).resolve()
    if not projet.is_dir():
        raise ValueError(f"projet introuvable : {projet}")
    if isinstance(tests, str) or not tests:
        raise ValueError("tests : liste non vide attendue")
    racine = Path(tempfile.mkdtemp(prefix="filet_")).resolve()
    try:
        copie, temporaire = racine / "projet", racine / "tmp"
        temporaire.mkdir()
        shutil.copytree(projet, copie, ignore=_ignorer)
        cibles = {_dans(copie, relatif): contenu for relatif, contenu in correctif.items()}
        for cible, contenu in cibles.items():
            cible.parent.mkdir(parents=True, exist_ok=True)
            cible.write_text(contenu, encoding="utf-8", newline="")
        for test in tests:
            if test.startswith(("-", "@")):  # option ou fichier d'arguments, pas un test
                raise ValueError(f"test refusé : {test!r}")
            fichier = test.split("::", 1)[0]
            if fichier != ".":
                _dans(copie, fichier)

        journal = racine / "sortie.txt"
        debut = time.monotonic()
        with open(journal, "wb") as flux:  # un fichier, pas un tube : un petit-enfant ne bloque rien
            processus = subprocess.Popen(
                [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests], cwd=copie,
                env=_environnement(temporaire), stdin=subprocess.DEVNULL, stdout=flux,
                stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
            expire = False
            try:
                code = processus.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                expire, code = True, -1
            finally:
                if processus.poll() is None:
                    _tuer(processus)
        duree = time.monotonic() - debut
        with open(journal, "rb") as flux:
            flux.seek(max(0, journal.stat().st_size - 4 * SORTIE_MAX))
            sortie = flux.read().decode("utf-8", "replace").replace("\r\n", "\n")
        if expire:
            sortie += f"\n[délai de {timeout_s} s dépassé]"
        return Verification(code == 0, code, duree, sortie[-SORTIE_MAX:])
    finally:
        _supprimer(racine)
