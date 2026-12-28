"""Vidéo vitrine anglaise de la v1.81.0 : 1920x1080, 60 i/s, voix off et sous-titres calés au mot.

    python showcase/generer_showcase_anthropic.py            # capture, voix, rendu, contrôle
    python showcase/generer_showcase_anthropic.py capture    # une seule étape : capture, voix, rendu ou controle
    python showcase/generer_showcase_anthropic.py apercu --instants 3,12,30    # images fixes, sans encodage

Aucun chiffre n'est écrit en dur : la capture exécute les bancs et les tests, garde leurs sorties exactes dans
`benchmarks_live.json`, et le texte lu comme les images en sont tirés. Relancer la capture change donc la vidéo.

- Capture : les deux bancs tournent seuls, l'un après l'autre ; les tests, qui ne mesurent rien, vont ensemble.
- Voix : ElevenLabs avec l'alignement au caractère, sinon la synthèse vocale de Windows (mots calés au prorata). Une
  prise est gardée dans `.cache/` sous l'empreinte de sa requête : relancer ne consomme pas de crédits.
- Rendu : quatre processus dessinent des tronçons sans perte, puis un seul encodage H.264 donne le fichier final.

Limites. Une machine, une exécution : les rapports changent d'une capture à l'autre. Le nombre de tests Python est celui
des tests collectés, la suite n'est pas rejouée ici."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import textwrap
import time
import wave
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
CACHE = ICI / ".cache"
PREUVES = ICI / "benchmarks_live.json"
VOIX = ICI / "voiceover_en.mp3"
VIDEO = ICI / "anthropic_showcase_v1_81_0.mp4"
CHRONO = CACHE / "chronologie.json"
PISTE = CACHE / "voix.wav"

L, H, IPS, HZ = 1920, 1080, 60, 48_000
AVANT, APRES, FINAL = 0.25, 0.35, 1.8        # silences autour de chaque acte, et tenue de la dernière carte
VOIX_ID, MODELE = "nPczCjzI2devNBz1zQrb", "eleven_multilingual_v2"      # Brian, voix posée


# --- 1. Capture ------------------------------------------------------------------------------------------------------

def _lancer(commande: list, dossier: Path = RACINE) -> dict:
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYO3_PYTHON": sys.executable,
           "PATH": f"{Path.home() / '.cargo' / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    debut = time.perf_counter()
    r = subprocess.run(commande, cwd=dossier, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       encoding="utf-8", errors="replace", check=False)
    sortie = r.stdout.replace(str(RACINE), "<repo>").strip("\n")
    if r.returncode:
        raise SystemExit(f"{commande} a échoué ({r.returncode}) :\n{sortie[-1500:]}")
    return {"code": r.returncode, "duree_s": round(time.perf_counter() - debut, 2), "sortie": sortie}


def _ms(texte: str) -> float | None:
    if texte == "-":
        return None
    valeur, unite = texte.split()
    return float(valeur) * {"s": 1000, "ms": 1, "µs": 0.001}[unite]


def _extraire(guerison: str, arene: str, rust: str, collecte: str) -> dict:
    """Chiffres affichés, lus dans les sorties. Un motif absent arrête tout : mieux vaut pas de vidéo qu'un faux."""
    def lire(motif: str, texte: str) -> tuple:
        if not (m := re.search(motif, texte)):
            raise SystemExit(f"Motif introuvable dans la sortie : {motif}")
        return m.groups()

    gueries, missions = lire(r"TOTAL\s+(\d+)/(\d+)", guerison)
    moyenne, preuve = lire(r"cicatrisation : ([\d.]+) ms ; preuve Z3 : ([\d.]+) ms", guerison)
    escalades, sans_remede = lire(r"(\d+) escalades sur (\d+)", guerison)
    temps = r"([\d.]+ [mµ]?s|-)"
    epreuves = [{"nom": m[1].strip(), "volume": m[2].strip(), "textes": [m[3], m[4], m[5]],
                 "ms": [_ms(m[3]), _ms(m[4]), _ms(m[5])], "x_pur": float(m[6]),
                 "x_numpy": None if m[7] == "-" else float(m[7]), "resultats": m[8]}
                for m in re.finditer(rf"(?m)^(.{{34}})(.+?)\s{{2,}}{temps}\s+{temps}\s+{temps}\s+([\d.]+)\s+([\d.]+|-)"
                                     r"\s+(\w+)$", arene)]
    if len(epreuves) != 5 or any(e["resultats"] != "identiques" for e in epreuves):
        raise SystemExit("L'arène ne rend pas cinq épreuves aux résultats identiques.")
    famille, modele, fils, py, npy = lire(
        r"(AMD64 Family \d+) (Model \d+).*?(\d+) processeurs logiques ; Python ([\d.]+), NumPy ([\d.]+)", arene)
    reussis = [tuple(map(int, m)) for m in re.findall(r"(\d+) passed; (\d+) failed", rust)]
    jalons = lire(r"roadmap-(\d+)%2F(\d+)", (RACINE / "README.md").read_text(encoding="utf-8"))
    return {
        "guerison": {"gueries": int(gueries), "missions": int(missions), "moyenne_ms": float(moyenne),
                     "preuve_z3_ms": float(preuve), "escalades": int(escalades), "sans_remede": int(sans_remede)},
        "epreuves": epreuves, "machine": f"{famille} {modele} · {fils} logical CPUs · Python {py} · NumPy {npy}",
        "tests_rust": {"reussis": sum(r for r, _ in reussis), "echoues": sum(e for _, e in reussis)},
        "tests_python_collectes": int(lire(r"(\d+) tests? collected", collecte)[0]),
        "jalons": [int(j) for j in jalons]}


def capturer() -> dict:
    py, git = sys.executable, ["git", "-C", str(RACINE)]
    print("Capture : bancs seuls, l'un après l'autre")
    guerison = _lancer([py, "-m", "src.cicatrisation_essaim_causal"])
    arene = _lancer([py, "-m", "src.arene_python_vs_rust"])
    with ThreadPoolExecutor(2) as fils:
        rust = fils.submit(_lancer, [str(Path.home() / ".cargo" / "bin" / "cargo"), "test", "--release"],
                           RACINE / "rust_core")
        collecte = fils.submit(_lancer, [py, "-m", "pytest", "--collect-only", "-q"])
        rust, collecte = rust.result(), collecte.result()
    collecte["sortie"] = collecte["sortie"].splitlines()[-1]
    depot = subprocess.check_output([*git, "remote", "get-url", "origin"], text=True).strip().removesuffix(".git")
    preuves = {
        "capture_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "version": subprocess.check_output([*git, "describe", "--tags", "--abbrev=0"], text=True).strip(),
        "commit": subprocess.check_output([*git, "rev-parse", "--short", "HEAD"], text=True).strip(),
        "depot": depot.removeprefix("https://"),
        "chiffres": _extraire(guerison["sortie"], arene["sortie"], rust["sortie"], collecte["sortie"]),
        "commandes": {"python -m src.cicatrisation_essaim_causal": guerison,
                      "python -m src.arene_python_vs_rust": arene, "cargo test --release": rust,
                      "python -m pytest --collect-only -q": {**collecte, "note": "dernière ligne seulement"}}}
    PREUVES.write_text(json.dumps(preuves, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"  {PREUVES.name} : {json.dumps(preuves['chiffres']['guerison'])}")
    return preuves


# --- 2. Voix ---------------------------------------------------------------------------------------------------------

_UNITES = [
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
    "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]
_DIZAINES = ["_", "_", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]


def en_lettres(nombre: str) -> str:
    """'1,360' -> 'one thousand three hundred sixty' ; '9.9' -> 'nine point nine'."""
    entier, _, decimales = nombre.replace(",", "").partition(".")

    def dire(n: int) -> str:
        if n < 20:
            return _UNITES[n]
        if n < 100:
            return _DIZAINES[n // 10] + (f"-{_UNITES[n % 10]}" if n % 10 else "")
        base, nom = (1000, "thousand") if n >= 1000 else (100, "hundred")
        return f"{dire(n // base)} {nom}" + (f" {dire(n % base)}" if n % base else "")

    return dire(int(entier)) + (" point " + " ".join(_UNITES[int(d)] for d in decimales) if decimales else "")


def actes(c: dict) -> list[str]:
    """Texte des quatre actes. `[[affiché|prononcé]]` sépare le sous-titre de ce que la voix doit lire."""
    def n(valeur: float, decimales: int = 0) -> str:
        texte = f"{valeur:,.{decimales}f}"
        return f"[[{texte}|{en_lettres(texte)}]]"

    g, e = c["guerison"], c["epreuves"]
    recherche, parefeu, monte_carlo = e[0], e[1], e[4]
    secondes = monte_carlo["ms"][0] / 1000
    return [
        ("Most autonomous agents fail in production: silent tool errors, privilege escalation, Python latency. "
         f"Over {n(c['jalons'][0])} milestones, I built a self-healing, neuro-symbolic runtime: Python orchestration, "
         "Z3 formal verification, and native Rust kernels."),
        ("First, self-healing. When an agent crashes or drifts, the causal supervisor isolates the root cause, mutates "
         "the swarm topology, and proves with Z3 that every capability and [[FinOps|Fin-Ops]] invariant holds before "
         f"replaying only the affected subgraph. All {n(g['gueries'])} recoverable faults healed, in "
         f"{n(g['moyenne_ms'])} milliseconds on average."),
        ("Second, native speed. With [[PyO3|Pie-O-three]] and Rayon, the four hottest paths run in Rust. "
         f"[[int8|int-eight]] vector search is {n(recherche['x_pur'])} times faster than pure Python, at "
         f"{n(recherche['ms'][2], 1)} milliseconds. The zero-allocation [[PII|P.I.I.]] and injection firewall scans "
         f"{n(100_000)} characters in {n(parefeu['ms'][2] * 1000)} microseconds. {n(100_000)} Monte-Carlo paths drop from "
         f"{n(secondes, 0 if secondes >= 10 else 1)} seconds to {n(monte_carlo['ms'][2], 1)} milliseconds."),
        (f"Every layer is backed by {n(c['tests_python_collectes'])} automated tests, cryptographic capability "
         "attenuation, and reproducible benchmarks. The code is open-source on GitHub. Let's build reliable, formally "
         "verified AI systems.")]


def decouper(texte: str) -> tuple[str, list[dict]]:
    """(texte à lire, mots affichés avec leur place dans ce texte)."""
    dit, mots = "", []
    for brut in re.findall(r"\[\[.+?\]\]\S*|\S+", texte):
        m = re.match(r"\[\[(.+?)\|(.+?)\]\](\S*)$", brut)
        affiche, parle = (m[1] + m[3], m[2] + m[3]) if m else (brut, brut)
        dit += " " if dit else ""
        mots.append({"mot": affiche, "a": len(dit), "b": len(dit) + len(parle)})
        dit += parle
    return dit, mots


def _cle_elevenlabs() -> str | None:
    for fichier in (RACINE / ".env", RACINE.parent / "Cerveau2" / ".env"):
        if fichier.is_file():
            for ligne in fichier.read_text(encoding="utf-8").splitlines():
                nom, _, valeur = ligne.partition("=")
                if nom.strip() == "ELEVENLABS_API_KEY" and valeur.strip():
                    return valeur.strip().strip("\"'")
    return None


def _prise_elevenlabs(cle: str, textes: list[str], i: int, debit: float) -> tuple[Path, list[float]]:
    """(mp3, instant de début de chaque caractère)."""
    import requests

    requete = {"text": textes[i], "model_id": MODELE, "seed": 81, "previous_text": " ".join(textes[:i]) or None,
               "next_text": " ".join(textes[i + 1:]) or None,
               "voice_settings": {"stability": 0.55, "similarity_boost": 0.75, "style": 0.0, "speed": debit}}
    empreinte = hashlib.sha256(json.dumps([VOIX_ID, requete], sort_keys=True).encode()).hexdigest()[:16]
    prise, son = CACHE / f"prise_{empreinte}.json", CACHE / f"prise_{empreinte}.mp3"
    if not (prise.is_file() and son.is_file()):
        r = requests.post(f"https://api.elevenlabs.io/v1/text-to-speech/{VOIX_ID}/with-timestamps", json=requete,
                          params={"output_format": "mp3_44100_192"}, headers={"xi-api-key": cle}, timeout=120)
        if not r.ok:
            raise RuntimeError(f"ElevenLabs {r.status_code} : {r.text[:200]}")
        corps = r.json()
        son.write_bytes(base64.b64decode(corps["audio_base64"]))
        prise.write_text(json.dumps(corps["alignment"]), encoding="utf-8")
    alignement = json.loads(prise.read_text(encoding="utf-8"))
    if "".join(alignement["characters"]) != textes[i]:
        raise RuntimeError("L'alignement rendu ne correspond pas au texte envoyé.")
    return son, alignement["character_start_times_seconds"]


def _prise_locale(textes: list[str], i: int) -> tuple[Path, list[float]]:
    son = CACHE / f"locale_{i}.wav"
    script = ("Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
              "try { $s.SelectVoiceByHints('NotSet', 'NotSet', 0, 'en-US') } catch {}; "
              "$s.SetOutputToWaveFile($env:SORTIE); $s.Speak($env:TEXTE); $s.Dispose()")
    subprocess.run(["powershell", "-NoProfile", "-Command", script], check=True,
                   env={**os.environ, "SORTIE": str(son), "TEXTE": textes[i]})
    duree = duree_ffprobe(son)
    return son, [duree * k / len(textes[i]) for k in range(len(textes[i]))]


def duree_ffprobe(fichier: Path) -> float:
    return float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of",
                                          "csv=p=0", str(fichier)], text=True))


def _ffmpeg(*arguments: str) -> str:
    r = subprocess.run(["ffmpeg", "-hide_banner", "-y", *arguments], stderr=subprocess.PIPE, encoding="utf-8",
                       errors="replace", check=False)
    if r.returncode:
        raise SystemExit(f"ffmpeg a échoué :\n{r.stderr[-1500:]}")
    return r.stderr


def sonoriser(preuves: dict, debit: float = 1.18, locale: bool = False) -> dict:
    CACHE.mkdir(exist_ok=True)
    decoupes = [decouper(a) for a in actes(preuves["chiffres"])]
    textes = [d[0] for d in decoupes]
    cle = None if locale else _cle_elevenlabs()
    source = "ElevenLabs" if cle else "synthèse locale"
    if cle:
        try:
            with ThreadPoolExecutor(2) as fils:
                prises = list(fils.map(lambda i: _prise_elevenlabs(cle, textes, i, debit), range(4)))
        except (OSError, RuntimeError) as erreur:       # requests.RequestException hérite d'OSError
            print(f"  ElevenLabs indisponible, repli local : {erreur}")
            source, cle = "synthèse locale", None
    if not cle:
        prises = [_prise_locale(textes, i) for i in range(4)]

    scenes, morceaux, image = [], [], 0
    for i, ((son, instants), (_, mots)) in enumerate(zip(prises, decoupes, strict=True)):
        brut = CACHE / f"acte_{i + 1}.wav"
        _ffmpeg("-i", str(son), "-ar", str(HZ), "-ac", "1", "-c:a", "pcm_s16le", str(brut))
        duree = duree_ffprobe(brut)
        images = math.ceil((AVANT + duree + (FINAL if i == 3 else APRES)) * IPS)
        with wave.open(str(brut)) as w:
            voix = np.frombuffer(w.readframes(w.getnframes()), np.int16)
        piste = np.zeros(images * HZ // IPS, np.int16)       # 800 échantillons par image : le calage est exact
        debut = round(AVANT * HZ)
        piste[debut:debut + len(voix)] = voix
        morceaux.append(piste)
        scenes.append({"image": image, "images": images, "voix_s": round(duree, 3),
                       "mots": [{"mot": m["mot"], "t": round(AVANT + instants[m["a"]], 3)} for m in mots]})
        image += images
    assemblee = CACHE / "voix_brute.wav"
    with wave.open(str(assemblee), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(HZ)
        w.writeframes(np.concatenate(morceaux).tobytes())
    cible = "loudnorm=I=-16:TP=-1.5:LRA=11"
    mesure = json.loads(re.search(r"\{[^{}]+input_i[^{}]+\}", _ffmpeg("-i", str(assemblee), "-af", f"{cible}:print_format=json",
                                                            "-f", "null", "-"))[0])
    regle = ":".join(f"measured_{a}={mesure[b]}" for a, b in (("I", "input_i"), ("TP", "input_tp"), ("LRA", "input_lra"),
                                                              ("thresh", "input_thresh")))
    _ffmpeg("-i", str(assemblee), "-af", f"{cible}:{regle}:offset={mesure['target_offset']}:linear=true", "-ar", str(HZ),
            "-c:a", "pcm_s16le", str(PISTE))
    _ffmpeg("-i", str(PISTE), "-c:a", "libmp3lame", "-b:a", "192k", str(VOIX))
    chrono = {"source": source, "images": image, "scenes": scenes}
    CHRONO.write_text(json.dumps(chrono, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Voix ({source}) : actes de {', '.join(str(s['voix_s']) for s in scenes)} s, total {image / IPS:.2f} s")
    return chrono


# --- 3. Dessin -------------------------------------------------------------------------------------------------------

FOND, PANNEAU, BORD = (3, 7, 18), (9, 14, 28), (34, 45, 66)
ENCRE, ENCRE2, ENCRE3 = (241, 245, 249), (156, 170, 190), (113, 128, 150)
ROUGE, VERT, AMBRE, VIOLET = (255, 59, 48), (52, 211, 153), (251, 191, 36), (167, 139, 250)
BLEU, SARCELLE, ORANGE = (57, 135, 229), (25, 158, 112), (217, 89, 38)     # Python, NumPy, Rust : palette validée


class Lutin(NamedTuple):
    source: Image.Image | tuple
    masque: Image.Image


def melange(a: tuple, b: tuple, p: float) -> tuple:
    return tuple(round(x + (y - x) * p) for x, y in zip(a, b, strict=True))


def borne(x: float) -> float:
    return 0.0 if x < 0 else 1.0 if x > 1 else x


def entree(t: float, debut: float, duree: float = 0.45) -> float:
    """0 avant `debut`, 1 après `debut + duree`, avec une arrivée amortie."""
    return 1 - (1 - borne((t - debut) / duree)) ** 3


@lru_cache(None)
def police(taille: int, gras: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype("consolab.ttf" if gras else "consola.ttf", taille)


@lru_cache(8192)
def texte(t: str, taille: int, couleur: tuple = ENCRE, gras: bool = False) -> Lutin:
    f = police(taille, gras)
    masque = Image.new("L", (math.ceil(f.getlength(t)) + 2, sum(f.getmetrics())), 0)
    ImageDraw.Draw(masque).text((0, 0), t, fill=255, font=f)
    return Lutin(couleur, masque)


def _forme(largeur: int, hauteur: int, dessin) -> Lutin:
    """Forme dessinée à quatre fois sa taille puis réduite : Pillow ne lisse pas ses tracés."""
    grand = Image.new("RGBA", (largeur * 4, hauteur * 4), (0, 0, 0, 0))
    dessin(ImageDraw.Draw(grand))
    petit = grand.resize((largeur, hauteur), Image.Resampling.BOX)
    return Lutin(petit.convert("RGB"), petit.getchannel("A"))


@lru_cache(None)
def cadre(largeur: int, hauteur: int, fond: tuple = PANNEAU, bord: tuple = BORD, rayon: int = 10, trait: int = 2) -> Lutin:
    return _forme(largeur, hauteur, lambda d: d.rounded_rectangle(
        (0, 0, largeur * 4 - 1, hauteur * 4 - 1), rayon * 4, fill=fond, outline=bord, width=trait * 4))


@lru_cache(None)
def halo(largeur: int, hauteur: int, couleur: tuple, flou: int = 22) -> Lutin:
    masque = Image.new("L", (largeur + flou * 6, hauteur + flou * 6), 0)
    ImageDraw.Draw(masque).rounded_rectangle((flou * 3, flou * 3, flou * 3 + largeur, flou * 3 + hauteur), 12, fill=150)
    return Lutin(couleur, masque.filter(ImageFilter.GaussianBlur(flou)))


@lru_cache(None)
def coche(cote: int, couleur: tuple = VERT) -> Lutin:
    c = cote * 4
    return _forme(cote, cote, lambda d: d.line([(c * .12, c * .55), (c * .4, c * .82), (c * .9, c * .2)], fill=couleur,
                                               width=round(c * .15), joint="curve"))


@lru_cache(None)
def croix(cote: int, couleur: tuple = ROUGE) -> Lutin:
    c = cote * 4

    def dessin(d: ImageDraw.ImageDraw) -> None:
        for a, b in (((.15, .15), (.85, .85)), ((.85, .15), (.15, .85))):
            d.line([(a[0] * c, a[1] * c), (b[0] * c, b[1] * c)], fill=couleur, width=round(c * .14))
    return _forme(cote, cote, dessin)


@lru_cache(None)
def pastille(rayon: int, couleur: tuple) -> Lutin:
    return _forme(rayon * 2, rayon * 2, lambda d: d.ellipse((0, 0, rayon * 8 - 1, rayon * 8 - 1), fill=couleur))


_ATTENUE = [[round(v * k / 64) for v in range(256)] for k in range(65)]


class Toile:
    def __init__(self, base: Image.Image) -> None:
        self.im = base.copy()
        self.d = ImageDraw.Draw(self.im)

    def pose(self, s: Lutin, x: float, y: float, a: float = 1.0, ancre: str = "gh") -> None:
        k = round(borne(a) * 64)
        if not k:
            return
        largeur, hauteur = s.masque.size
        x = round(x - {"g": 0, "c": largeur / 2, "d": largeur}[ancre[0]])
        y = round(y - {"h": 0, "m": hauteur / 2}[ancre[1]])
        masque = s.masque if k == 64 else s.masque.point(_ATTENUE[k])
        self.im.paste(s.source, (x, y, x + largeur, y + hauteur), masque)

    def ecrire(self, t: str, x: float, y: float, taille: int, couleur: tuple = ENCRE, gras: bool = False, a: float = 1.0,
               ancre: str = "gh") -> None:
        self.pose(texte(t, taille, couleur, gras), x, y, a, ancre)

    def barre(self, x: int, y: int, largeur: float, hauteur: int, couleur: tuple, a: float = 1.0) -> None:
        """Barre à bord droit lissé, pour qu'elle avance sans à-coups."""
        teinte = melange(FOND, couleur, a)
        entier = int(largeur)
        if entier:
            self.d.rectangle((x, y, x + entier - 1, y + hauteur - 1), fill=teinte)
        if reste := largeur - entier:
            self.d.rectangle((x + entier, y, x + entier, y + hauteur - 1), fill=melange(FOND, teinte, reste))


@lru_cache(16)
def _rouleau(lignes: tuple, taille: int, largeur: int) -> tuple[Image.Image, int]:
    """Sortie de terminal entière, dessinée une fois ; le défilement n'en découpe que la partie visible."""
    f, pas = police(taille), round(taille * 1.36)
    colonnes = int(largeur / f.getlength("M"))
    repliees = [r for ligne in lignes for r in (textwrap.wrap(ligne, colonnes, subsequent_indent="    ",
                                                             drop_whitespace=False) or [""])]
    image = Image.new("RGB", (largeur, pas * len(repliees)), PANNEAU)
    d = ImageDraw.Draw(image)
    fortes = ("TOTAL", "Guérison", "Temps moyen", "Tout est conforme", "test result")
    for i, r in enumerate(repliees):
        if r.startswith("$"):
            d.text((0, i * pas), r, ENCRE, police(taille, True))
        elif r.startswith("test ") and r.endswith(" ok"):
            d.text((0, i * pas), r[:-2], ENCRE2, f)
            d.text((f.getlength(r[:-2]), i * pas), "ok", VERT, f)
        else:
            d.text((0, i * pas), r, VERT if r.startswith(fortes) else ENCRE2, f)
    return image, pas


def terminal(T: Toile, x: int, y: int, largeur: int, hauteur: int, titre: str, lignes: tuple, avance: float, taille: int,
             a: float = 1.0) -> None:
    T.pose(cadre(largeur, hauteur), x, y, a)
    for i, c in enumerate((ROUGE, AMBRE, VERT)):
        T.pose(pastille(6, melange(PANNEAU, c, .75)), x + 20 + i * 22, y + 15, a)
    T.ecrire(titre, x + largeur / 2, y + 21, 16, ENCRE3, a=a, ancre="cm")
    image, pas = _rouleau(lignes, taille, largeur - 48)
    visible, vues = (hauteur - 58) // pas * pas, borne(avance) * image.height / pas
    haut = max(0, round(vues * pas) - visible)
    bas = min(image.height, max(1, int(vues)) * pas)
    if a > 0.02 and bas > haut:
        vue = image.crop((0, haut, image.width, bas))
        T.im.paste(vue, (x + 24, y + 46), Image.new("L", vue.size, round(255 * borne(a))))


@lru_cache(None)
def socle(numero: int, titre: str, version: str) -> Image.Image:
    im = Image.new("RGB", (L, H), FOND)
    d = ImageDraw.Draw(im)
    for px in range(30, L, 40):
        for py in range(30, H, 40):
            d.point((px, py), fill=(24, 33, 51))
    T = Toile(im)
    T.ecrire("Portfolio-RAG-MCP", 60, 46, 22, ENCRE, True)
    T.ecrire(version, 60 + police(22, True).getlength("Portfolio-RAG-MCP "), 46, 22, ENCRE3)
    T.ecrire(f"{titre}   {numero}/4", L - 60, 46, 22, ENCRE3, ancre="dh")
    return T.im


class Scene:
    """Un acte : sa durée et l'instant où chaque mot est prononcé."""

    def __init__(self, brut: dict) -> None:
        self.duree = brut["images"] / IPS
        self.mots = [(re.sub(r"[^a-z0-9]", "", m["mot"].lower()), m["mot"], m["t"]) for m in brut["mots"]]
        self.lignes = self._sous_titres()

    def quand(self, mot: str, apres: float = 0.0) -> float:
        for nu, _, t in self.mots:
            if nu == mot and t >= apres:
                return t
        raise SystemExit(f"Mot absent du texte lu : {mot}")

    def _sous_titres(self) -> list:
        phrases, courant = [], []
        for _, mot, t in self.mots:
            courant.append((mot, t))
            if mot[-1] in ".:" or (mot[-1] == "," and sum(len(m) + 1 for m, _ in courant) >= 26):
                phrases.append(courant)
                courant = []
        lignes = []
        for phrase in [*phrases, courant]:
            total = sum(len(m) + 1 for m, _ in phrase)
            cible, ligne, n = total / max(1, math.ceil(total / 66)), [], 0
            for mot, t in phrase:
                ligne.append((mot, t))
                n += len(mot) + 1
                if n >= cible - 3:
                    lignes.append(ligne)
                    ligne, n = [], 0
            if ligne:
                lignes.append(ligne)
        return lignes

    def sous_titrer(self, T: Toile, t: float) -> None:
        debuts = [ligne[0][1] - 0.08 for ligne in self.lignes]
        i = sum(d <= t for d in debuts) - 1
        if i < 0:
            return
        ligne, chasse = self.lignes[i], police(32).getlength("M")
        fin = debuts[i + 1] if i + 1 < len(debuts) else self.duree - 0.5
        a = min(entree(t, debuts[i], 0.12), 1 - borne((t - fin + 0.08) / 0.08))
        x = L / 2 - (sum(len(m) + 1 for m, _ in ligne) - 1) * chasse / 2
        for j, (mot, debut) in enumerate(ligne):
            dit = t >= debut - 0.03
            courant = dit and (j + 1 == len(ligne) or t < ligne[j + 1][1] - 0.03)
            T.ecrire(mot, x, 976, 32, ENCRE if courant else ENCRE2 if dit else (84, 97, 118), a=a)
            x += (len(mot) + 1) * chasse


# --- 4. Scènes -------------------------------------------------------------------------------------------------------

def scene_1(T: Toile, t: float, S: Scene, p: dict) -> None:
    c, pivot = p["chiffres"], S.quand("over")
    a = 1 - borne((t - pivot + 0.4) / 0.35)
    T.ecrire("Why autonomous agents break in production", 120, 250, 46, ENCRE, True, a * entree(t, 0.1))
    for i, (cle, titre, bas) in enumerate((
            ("silent", "Silent tool errors", ("The call returns.", "The data is wrong.")),
            ("privilege", "Privilege escalation", ("A sub-agent acts outside", "the scope it was granted.")),
            ("python", "Latency bottlenecks", ("Hot loops stay in the", "Python interpreter.")))):
        e = entree(t, S.quand(cle) - 0.1)
        x, y = 120 + i * 570, 400 + (1 - e) * 28
        T.pose(cadre(540, 290), x, y, a * e)
        T.pose(croix(36), x + 36, y + 40, a * e)
        T.ecrire(titre, x + 36, y + 104, 34, ENCRE, True, a * e)
        for j, ligne in enumerate(bas):
            T.ecrire(ligne, x + 36, y + 170 + j * 34, 25, ENCRE2, a=a * e)

    if t < pivot - 0.1:
        return
    faits, total = c["jalons"]
    b = entree(t, pivot)
    T.ecrire("Self-healing, neuro-symbolic agent runtime", 120, 140, 50, ENCRE, True, b)
    T.ecrire(f"{faits}/{total} Milestones · {p['version']} · Python + Z3 SMT + Rust PyO3", 120, 212, 30, ENCRE2, a=b)
    rempli = borne((t - pivot) / (S.quand("milestones") + 0.7 - pivot)) * faits
    for k in range(total):
        x, y, plein = 120 + k % 46 * 36.6, 290 + k // 46 * 38, borne(rempli - k)
        T.pose(cadre(30, 30, PANNEAU, BORD, 5, 1), x, y, b)
        T.pose(cadre(30, 30, BLEU, BLEU, 5, 1), x, y, b * plein)
    colonnes = (
        (S.quand("python", pivot), BLEU, "Python", "orchestration", (
            "cicatrisation_essaim_causal.py", "delegation_capacitaire_agents.py", "gouverneur_budget_agent.py",
            "noyau_rust_hybride.py")),
        (S.quand("z3"), VIOLET, "Z3 SMT", "formal verification", (
            "topology stays acyclic", "rights never widen", "spend stays under the cap", "external effects run once")),
        (S.quand("native"), ORANGE, "Rust · PyO3", "native kernels", (
            "biche_simd.rs", "nemea_shield.rs", "sanglier_stream.rs", "quant_replay.rs")))
    for i, (debut, couleur, titre, role, lignes) in enumerate(colonnes):
        e, x = entree(t, debut - 0.15), 120 + i * 580
        T.pose(cadre(520, 440), x, 420, b * (0.35 + 0.65 * e))
        T.pose(cadre(520, 440, PANNEAU, couleur), x, 420, b * e)
        T.ecrire(titre, x + 34, 450, 42, ENCRE, True, b * (0.3 + 0.7 * e))
        T.ecrire(role, x + 34, 506, 26, ENCRE2, a=b * (0.3 + 0.7 * e))
        for j, ligne in enumerate(lignes):
            f = b * entree(t, debut + 0.1 + j * 0.13)
            T.pose(pastille(5, couleur), x + 36, 591 + j * 58, f)
            T.ecrire(ligne, x + 60, 582 + j * 58, 23, ENCRE, a=f)
        if i:
            T.barre(x - 58, 639, 56 * e, 3, ENCRE3, b)
            for k in range(2):
                u = (t * 0.9 + k / 2) % 1
                T.pose(pastille(5, ENCRE), x - 60 + u * 60, 640, b * e * math.sin(math.pi * u), "cm")


# Mission d'exemple de src/cicatrisation_essaim_causal.py (essaim_exemple) : mêmes nœuds, mêmes dépendances.
NOEUDS = {"collecte": (.30, 0, "collect"), "releve": (.88, 0, "statement"), "nettoyage": (.30, 1, "clean"),
          "ventes": (.12, 2, "sales"), "couts": (.40, 2, "costs"), "tendance": (.65, 2, "trend"),
          "alertes": (.12, 3, "alerts"), "marge": (.38, 3, "margin"), "rapprochement": (.88, 3, "reconcile"),
          "juge": (.62, 4, "judge"), "rapport": (.38, 5, "report"), "publication": (.38, 6, "publish")}
LIENS = (("collecte", "nettoyage"), ("nettoyage", "ventes"), ("nettoyage", "couts"), ("nettoyage", "tendance"),
         ("ventes", "rapprochement"), ("couts", "rapprochement"), ("releve", "rapprochement"), ("ventes", "marge"),
         ("couts", "marge"), ("ventes", "alertes"), ("marge", "juge"), ("rapprochement", "juge"), ("tendance", "juge"),
         ("juge", "rapport"), ("marge", "rapport"), ("alertes", "rapport"), ("rapport", "publication"))
ENONCES = {"ACYCLIQUE": "acyclic", "DROITS_INCLUS": "rights contained", "PLAFOND_GLOBAL": "budget cap",
           "REJEU_EXACT": "exact replay", "EFFET_UNIQUE": "effect runs once", "AGENTS_SAINS": "healthy agents",
           "STRUCTURE_PRESERVEE": "structure preserved"}


def _centre(nom: str) -> tuple[float, float]:
    return 60 + NOEUDS[nom][0] * 860, 206 + NOEUDS[nom][1] * 104


def _courbe(a: str, b: str, u: float) -> tuple[float, float]:
    (x0, y0), (x1, y1) = _centre(a), _centre(b)
    y0, y1 = y0 + 30, y1 - 30
    s = u * u * (3 - 2 * u)
    return x0 + (x1 - x0) * s, y0 + (y1 - y0) * u


@lru_cache(None)
def _lien(a: str, b: str, couleur: tuple) -> tuple[Lutin, int, int]:
    points = [_courbe(a, b, k / 40) for k in range(41)]
    gauche, haut = int(min(x for x, _ in points)) - 4, int(points[0][1]) - 2
    trace = [((x - gauche) * 4, (y - haut) * 4) for x, y in points]
    return _forme(int(max(x for x, _ in points)) - gauche + 6, int(points[-1][1]) - haut + 4,
                  lambda d: d.line(trace, fill=couleur, width=9, joint="curve")), gauche, haut


def _etiquette(T: Toile, t: str, x: float, y: float, fond: tuple, encre: tuple, a: float) -> None:
    largeur = math.ceil(police(16, True).getlength(t)) + 20
    T.pose(cadre(largeur, 26, fond, fond, 6), x, y, a)
    T.ecrire(t, x + 10, y + 13, 16, encre, True, a, "gm")


def scene_2(T: Toile, t: float, S: Scene, p: dict) -> None:
    c = p["chiffres"]["guerison"]
    sortie = p["commandes"]["python -m src.cicatrisation_essaim_causal"]["sortie"]
    prouves = re.search(r"TOPOLOGIE_CERTIFIEE_Z3 : (.+)", sortie)[1]
    rejoues = re.search(r"rejeu : (.+)", sortie)[1].split(", ")
    symptome, cause, defaillant, secours = re.search(
        r"Une cicatrisation : (\w+) :.*?\) (\w+) : (\S+) -> (\S+)", sortie, re.DOTALL).groups()
    panne, isole, mute = S.quand("crashes"), S.quand("isolates"), S.quand("mutates")
    preuve, rejeu, bilan = S.quand("proves"), S.quand("replaying"), S.quand("all", S.quand("replaying"))

    T.ecrire("Swarm graph · captured incident", 60, 112, 24, ENCRE, True, entree(t, 0.1))
    etats = {}
    for i, nom in enumerate(NOEUDS):
        etats[nom] = [(0.15 + i * 0.05, BORD), (0.6 + i * (panne - 0.8) / 12, BLEU)]
    etats[symptome].append((panne, AMBRE))
    etats[cause] += [(isole, ROUGE), (mute + 0.5, VIOLET)]
    for i, nom in enumerate(rejoues):
        etats[nom].append((rejeu + 0.15 + i * 0.4, VERT))
    for a, b in LIENS:
        lutin, x, y = _lien(a, b, BORD)
        T.pose(lutin, x, y, entree(t, 0.4))
        touche = cause in (a, b)
        if touche:
            T.pose(_lien(a, b, ROUGE)[0], x, y, entree(t, isole) * (1 - entree(t, mute + 0.3)))
        if a in rejoues and b in rejoues:
            T.pose(_lien(a, b, VERT)[0], x, y, entree(t, etats[b][-1][0] - 0.2))
        depart = etats[a][-1][0] if t >= rejeu and a in rejoues else etats[a][1][0]
        if 0 < (u := (t - depart) / 0.6) < 1:
            T.pose(pastille(5, VERT if t >= rejeu else ENCRE), *_courbe(a, b, u), ancre="cm")
    if isole - 0.5 < t < isole + 0.3:       # la recherche remonte du symptôme vers la cause
        T.pose(pastille(9, ROUGE), *_courbe(cause, symptome, 1 - borne((t - isole + 0.5) / 0.6)), ancre="cm")
    for nom, suite in etats.items():
        x, y = _centre(nom)
        if nom == cause and isole <= t < mute + 0.9:
            T.pose(halo(184, 60, ROUGE), x, y, entree(t, isole) * (1 - entree(t, mute + 0.4)) *
                   (0.75 + 0.25 * math.sin(t * 7)), "cm")
        for debut, couleur in suite:
            fond = melange(PANNEAU, couleur, {ROUGE: .55, BORD: 0}.get(couleur, .14))
            T.pose(cadre(184, 60, fond, couleur), x, y, entree(t, debut, 0.25), "cm")
        a = entree(t, suite[0][0])
        T.ecrire(NOEUDS[nom][2], x, y - 10, 22, ENCRE, True, a, "cm")
        T.ecrire(nom, x, y + 14, 15, ENCRE2, a=a, ancre="cm")
    (sx, sy), (cx, cy) = _centre(symptome), _centre(cause)
    _etiquette(T, "SYMPTOM", sx + 20, sy - 54, AMBRE, FOND, entree(t, panne, .25) * (1 - entree(t, rejeu)))
    _etiquette(T, "ROOT CAUSE", cx - 104, cy - 54, ROUGE, (255, 255, 255),
               entree(t, isole, .25) * (1 - entree(t, mute + 0.3)))
    _etiquette(T, f"{defaillant} → {secours}", cx - 104, cy - 54, VIOLET, FOND, entree(t, mute + 0.55, .25))
    x = 60
    for couleur, nom in ((BLEU, "output kept"), (ROUGE, "root cause"), (VIOLET, "new agent"), (VERT, "replayed")):
        T.pose(cadre(16, 16, couleur, couleur, 4), x, 893, entree(t, 0.6))
        T.ecrire(nom, x + 26, 890, 20, ENCRE2, a=entree(t, 0.6))
        x += 215

    lignes = ("$ python -m src.cicatrisation_essaim_causal", *sortie.splitlines())
    terminal(T, 960, 112, 900, 480, "real captured output (French CLI)", lignes,
             0.03 + 0.97 * borne((t - 0.7) / (bilan - 0.7)), 18, entree(t, 0.2))
    a = entree(t, preuve - 0.3)
    T.pose(cadre(900, 200), 960, 608, a)
    T.ecrire("Checked before any replay", 984, 626, 22, ENCRE, True, a)
    for i, (cle, nom) in enumerate(ENONCES.items()):
        if f"{cle} PROUVE" not in prouves:
            raise SystemExit(f"Énoncé non prouvé dans la capture : {cle}")
        e = entree(t, preuve + 0.2 + i * (rejeu - preuve - 1.2) / 7, 0.25)
        x, y = 984 + i % 3 * 292, 676 + i // 3 * 42
        T.pose(coche(20), x, y + 2, a * e)
        T.ecrire(nom, x + 32, y, 21, ENCRE, a=a * (0.3 + 0.7 * e))
    badge, e = f"Z3 PROOF VERIFIED ({c['preuve_z3_ms']:.2f} ms median)", entree(t, rejeu - 0.75, 0.3)
    T.pose(halo(500, 40, VERT, 14), 1586, 780, e * 0.7, "cm")
    T.pose(cadre(500, 44, melange(PANNEAU, VERT, .22), VERT, 8), 1586, 780, e, "cm")
    T.pose(coche(22), 1352, 769, e)
    T.ecrire(badge, 1386, 780, 21, ENCRE, True, e, "gm")
    for i, (valeur, nom) in enumerate((
            (f"{c['gueries']}/{c['missions']}", "recoverable faults healed"), (f"{c['moyenne_ms']} ms", "mean healing time"),
            (f"{c['escalades']}/{c['sans_remede']}", "unrecoverable, escalated"))):
        e, x = entree(t, bilan + i * 0.35), 960 + i * 306
        T.pose(cadre(288, 104), x, 824 + (1 - e) * 16, e)
        T.ecrire(valeur, x + 20, 834 + (1 - e) * 16, 38, ENCRE, True, e)
        T.ecrire(nom, x + 20, 888 + (1 - e) * 16, 18, ENCRE2, a=e)


EPREUVES = (("int8 SIMD vector search", "100,000 × 384 dims, top 10"), ("PII + injection firewall", "100,000 characters"),
            ("Entropy chunking", "10 MB of text"), ("Sharpe bootstrap", "100,000 draws × 250"),
            ("Max-drawdown Monte-Carlo", "100,000 paths × 250"))


def _rapport(x: float) -> str:
    return f"×{x:,.0f}" if x >= 100 else f"×{x:.1f}"


def _duree(final: float, brut: str, p: float) -> str:
    """Durée en cours d'animation, au format de la sortie capturée."""
    valeur, unite = brut.split()
    return f"{float(valeur) * p:.{len(valeur.partition('.')[2])}f} {unite}" if p < 1 else brut


def scene_3(T: Toile, t: float, S: Scene, p: dict) -> None:
    c, depart = p["chiffres"], S.quand("with") - 0.3
    suite = S.quand("the", S.quand("int8"))
    foyers = {0: (S.quand("int8"), suite), 1: (suite, S.quand("microseconds") + 0.6),
              4: (S.quand("montecarlo") - 0.5, S.duree - 0.9)}
    force = {i: entree(t, a - 0.1, 0.35) * (1 - entree(t, b, 0.35)) for i, (a, b) in foyers.items()}
    T.ecrire("Same results, native speed", 60, 112, 40, ENCRE, True, entree(t, 0.1))
    x = 1010
    for couleur, nom in ((BLEU, "Pure Python"), (SARCELLE, "NumPy"), (ORANGE, "Rust · PyO3")):
        T.pose(cadre(18, 18, couleur, couleur, 4), x, 128, entree(t, 0.3))
        T.ecrire(nom, x + 28, 124, 23, ENCRE2, a=entree(t, 0.3))
        x += 60 + police(23).getlength(nom)
    T.ecrire("Rust vs pure Python", 1860, 124, 23, ENCRE2, a=entree(t, 0.3), ancre="dh")
    for i, e in enumerate(c["epreuves"]):
        y, debut, f = 182 + i * 138, depart + i * 0.3, force.get(i, 0)
        a = entree(t, 0.2 + i * 0.1) * (1 - 0.62 * max(force.values()) * (1 - f))
        T.pose(cadre(1836, 130, PANNEAU, BORD), 42, y, f)
        T.ecrire(EPREUVES[i][0], 60, y + 34, 27, ENCRE, True, a)
        T.ecrire(EPREUVES[i][1], 60, y + 70, 21, ENCRE2, a=a)
        presents = [(k, m) for k, m in enumerate(e["ms"]) if m is not None]
        ecoule = max(0.0, t - debut) / 2.4 * e["ms"][0]         # même horloge pour toutes les barres de la ligne
        haut = y + 65 - len(presents) * 17
        for j, (k, m) in enumerate(presents):
            avance = min(1.0, ecoule / m)
            largeur = max(3.0, 960 * m / e["ms"][0] * avance) if ecoule else 0.0
            T.barre(480, haut + j * 34 + 4, largeur, 26, (BLEU, SARCELLE, ORANGE)[k], a)
            if ecoule:
                T.ecrire(_duree(m, e["textes"][k], avance), 480 + largeur + 12, haut + j * 34 + 17, 21, ENCRE, a=a,
                         ancre="gm")
        g = entree(t, debut + 2.3, 0.35) * a
        T.ecrire(_rapport(e["x_pur"]), 1860, y + (22 if e["x_numpy"] else 38), 50, ENCRE, True, g, "dh")
        if e["x_numpy"]:
            T.ecrire(f"{_rapport(e['x_numpy'])} vs NumPy", 1860, y + 82, 21, ENCRE2, a=g, ancre="dh")
    a = entree(t, depart + 1)
    T.ecrire("Linear scale, full width = pure Python (Rust bars under 3 px drawn at 3 px). Medians. Rust uses every core.",
             60, 880, 19, ENCRE3, a=a)
    T.ecrire(f"$ python -m src.arene_python_vs_rust   {c['machine']}", 60, 908, 19, ENCRE3, a=a)


def scene_4(T: Toile, t: float, S: Scene, p: dict) -> None:
    c, fin = p["chiffres"], S.quand("the", S.quand("benchmarks"))
    a = 1 - borne((t - fin + 0.35) / 0.35)
    lignes = ("$ cargo test --release", *(x for x in p["commandes"]["cargo test --release"]["sortie"].splitlines() if x))
    terminal(T, 60, 112, 1040, 800, "rust_core · real captured output", lignes,
             0.03 + 0.97 * borne((t - 0.3) / (S.quand("cryptographic") - 0.1)), 19, a * entree(t, 0.05))
    n, r = c["tests_python_collectes"], c["tests_rust"]
    q = S.quand(str(n))
    tuiles = ((q, f"{round(n * entree(t, q, 0.9)):,}", "Python tests", "pytest --collect-only"),
              (q + 0.7, f"{r['reussis']} passed", f"Rust tests, {r['echoues']} failed", "cargo test --release"),
              (S.quand("cryptographic"), "HMAC + Z3", "capability attenuation", "src/delegation_capacitaire_agents.py"),
              (S.quand("reproducible"), "Live JSON", "reproducible benchmarks", "showcase/benchmarks_live.json"))
    for i, (debut, valeur, nom, preuve) in enumerate(tuiles):
        e = a * entree(t, debut - 0.1)
        y = 112 + i * 204 + (1 - entree(t, debut - 0.1)) * 20
        T.pose(cadre(730, 188), 1130, y, e)
        T.ecrire(valeur, 1162, y + 22, 54, ENCRE, True, e)
        T.ecrire(nom, 1162, y + 88, 27, ENCRE2, a=e)
        T.ecrire(preuve, 1162, y + 134, 21, ENCRE3, a=e)

    if t < fin - 0.05:
        return
    faits, total = c["jalons"]
    b = entree(t, fin, 0.6)
    T.ecrire("Portfolio-RAG-MCP", L / 2, 380, 84, ENCRE, True, b, "cm")
    url = p["depot"]
    ecrits = round(len(url) * borne((t - fin - 0.3) / 1.1))
    gauche = L / 2 - police(40).getlength(url) / 2
    if ecrits:
        T.ecrire(url[:ecrits], gauche, 500, 40, ENCRE, a=b, ancre="gm")
    if ecrits < len(url) or t % 1 < 0.55:
        T.barre(round(gauche + police(40).getlength("M") * ecrits) + 6, 480, 18, 40, ORANGE, b)
    a = entree(t, fin + 1.3)
    T.ecrire(f"{p['version']} · {faits}/{total} milestones · MIT License", L / 2, 590, 28, ENCRE2, a=a, ancre="cm")
    T.ecrire(f"Every figure comes from showcase/benchmarks_live.json, captured {p['capture_utc'][:10]}", L / 2, 700, 22,
             ENCRE3, a=entree(t, fin + 1.7), ancre="cm")


SCENES = ((scene_1, "Architecture"), (scene_2, "Self-healing"), (scene_3, "Native kernels"), (scene_4, "Evidence"))


def dessiner(image: int, chrono: dict, scenes: list[Scene], preuves: dict) -> Image.Image:
    i = max(k for k, s in enumerate(chrono["scenes"]) if s["image"] <= image)
    t, S = (image - chrono["scenes"][i]["image"]) / IPS, scenes[i]
    base = socle(i + 1, SCENES[i][1], preuves["version"])
    T = Toile(base)
    SCENES[i][0](T, t, S, preuves)
    voile = min(borne(t / 0.25), borne((S.duree - t) / (0.7 if i == 3 else 0.3)))
    if voile < 1:
        T.im = Image.blend(base, T.im, voile)
        T.d = ImageDraw.Draw(T.im)
    S.sous_titrer(T, t)
    T.barre(0, H - 4, L * (image + 1) / chrono["images"], 4, ENCRE3)
    return T.im


# --- 5. Rendu et contrôle --------------------------------------------------------------------------------------------

def _charger() -> tuple[dict, dict, list[Scene]]:
    preuves, chrono = (json.loads(f.read_text(encoding="utf-8")) for f in (PREUVES, CHRONO))
    return preuves, chrono, [Scene(s) for s in chrono["scenes"]]


def troncon(debut: int, fin: int, sortie: str) -> None:
    preuves, chrono, scenes = _charger()
    encodeur = subprocess.Popen(
        ["ffmpeg", "-v", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{L}x{H}", "-r", str(IPS), "-i", "-",
         "-vf", "scale=out_color_matrix=bt709:out_range=tv", "-c:v", "libx264", "-preset", "ultrafast", "-qp", "0",
         "-pix_fmt", "yuv444p", "-threads", "2", sortie], stdin=subprocess.PIPE)
    for image in range(debut, fin):
        encodeur.stdin.write(dessiner(image, chrono, scenes, preuves).tobytes())
    encodeur.stdin.close()
    if encodeur.wait():
        raise SystemExit(f"Encodage du tronçon {debut}-{fin} en échec")


def rendre() -> None:
    _, chrono, _ = _charger()
    bornes = [round(k * chrono["images"] / 12) for k in range(13)]
    fichiers = [CACHE / f"troncon_{k:02d}.mkv" for k in range(12)]
    debut = time.perf_counter()

    def lancer(k: int) -> None:
        subprocess.run([sys.executable, __file__, "troncon", "--de", str(bornes[k]), "--a", str(bornes[k + 1]),
                        "--sortie", str(fichiers[k])], check=True)
    with ThreadPoolExecutor(4) as fils:
        list(fils.map(lancer, range(12)))
    print(f"Rendu : {chrono['images']} images en {time.perf_counter() - debut:.0f} s")
    liste = CACHE / "troncons.txt"
    liste.write_text("".join(f"file '{f.name}'\n" for f in fichiers), encoding="utf-8")
    couleurs = ["-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709", "-color_range", "tv"]
    _ffmpeg("-f", "concat", "-i", str(liste), "-i", str(PISTE), "-map", "0:v", "-map", "1:a", "-c:v", "libx264",
            "-preset", "medium", "-crf", "16", "-pix_fmt", "yuv420p", "-r", str(IPS), *couleurs, "-c:a", "aac", "-b:a",
            "192k", "-ac", "2", "-movflags", "+faststart", str(VIDEO))
    for f in fichiers:
        f.unlink()


def controler() -> None:
    _, chrono, _ = _charger()
    flux = json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-count_packets", "-show_streams", "-show_format",
                                               "-of", "json", str(VIDEO)], text=True))
    v, s = (next(f for f in flux["streams"] if f["codec_type"] == nature) for nature in ("video", "audio"))
    volume = float(re.search(r"mean_volume: (-?[\d.]+) dB", _ffmpeg("-i", str(VIDEO), "-af", "volumedetect", "-vn", "-f",
                                                                   "null", "-"))[1])
    attendu = chrono["images"] / IPS
    verdicts = {
        f"{v['width']}x{v['height']}": (v["width"], v["height"]) == (L, H),
        f"{v['r_frame_rate']} i/s": v["r_frame_rate"] == v["avg_frame_rate"] == f"{IPS}/1",
        f"{v['nb_read_packets']} images": int(v["nb_read_packets"]) == chrono["images"],
        f"audio {s['codec_name']}, {volume} dB en moyenne": s["codec_name"] == "aac" and volume > -40,
        f"écart audio/vidéo {abs(float(v['duration']) - float(s['duration'])) * 1000:.0f} ms":
            abs(float(v["duration"]) - float(s["duration"])) < 0.05,
        f"{attendu:.2f} s": 65 <= attendu <= 75}
    print(f"{VIDEO.name}, {int(flux['format']['size']) / 1e6:.1f} Mo : " +
          " ; ".join(f"{nom} {'OK' if ok else 'ÉCHEC'}" for nom, ok in verdicts.items()))
    if not all(verdicts.values()):
        raise SystemExit(1)


def apercu(instants: str, sortie: str) -> None:
    preuves, chrono, scenes = _charger()
    images = [dessiner(min(chrono["images"] - 1, round(float(t) * IPS)), chrono, scenes, preuves)
              for t in instants.split(",")]
    planche = Image.new("RGB", (L * min(2, len(images)), H * math.ceil(len(images) / 2)))
    for k, image in enumerate(images):
        planche.paste(image, (k % 2 * L, k // 2 * H))
    planche.save(sortie)


def main() -> int:
    analyseur = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    analyseur.add_argument("etape", nargs="?", default="tout",
                           choices=("tout", "capture", "voix", "rendu", "controle", "apercu", "troncon"))
    analyseur.add_argument("--debit", type=float, default=1.18, help="vitesse de la voix, de 0.7 à 1.2")
    analyseur.add_argument("--voix-locale", action="store_true", help="n'appelle pas ElevenLabs")
    analyseur.add_argument("--instants", default="5", help="aperçu : secondes séparées par des virgules")
    analyseur.add_argument("--sortie", default=str(CACHE / "apercu.png"))
    analyseur.add_argument("--de", type=int, default=0)
    analyseur.add_argument("--a", type=int, default=0)
    o = analyseur.parse_args()
    if o.etape == "troncon":
        troncon(o.de, o.a, o.sortie)
    elif o.etape == "apercu":
        apercu(o.instants, o.sortie)
    if o.etape in ("tout", "capture"):
        capturer()
    if o.etape in ("tout", "voix"):
        sonoriser(json.loads(PREUVES.read_text(encoding="utf-8")), o.debit, o.voix_locale)
    if o.etape in ("tout", "rendu"):
        rendre()
    if o.etape in ("tout", "rendu", "controle"):
        controler()
    return 0


if __name__ == "__main__":
    sys.exit(main())
