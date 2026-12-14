"""Bouclier économie de tokens : ne transmettre au modèle que le contexte utile. 0 réseau.

Modes :
- ast     : squelette Python (compresseur_ast) ; "fichier.py::symbole" garde le corps du symbole ;
- diff    : écart avec HEAD (fichier non suivi : contenu entier) ;
- tranche : "fichier:debut-fin" (sans intervalle : les 80 premières lignes).

CLI : python outils/bouclier_tokens.py securite.py::detecter_injection --mode ast --max-tokens 1800
"""
import argparse
import json
import re
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from pathlib import Path, PurePosixPath

RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from compresseur_ast import compresser, estimer_jetons

MODES = ("ast", "diff", "tranche")
MAX_FICHIERS = 20
MAX_OCTETS = 500_000
MAX_LIGNES_TRANCHE = 80
JETONS_MIN, JETONS_MAX = 100, 8000
# Liste blanche : ce qui n'y figure pas (clés, bases, poids, .env…) n'est jamais lu.
EXTENSIONS = {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".ini", ".cfg", ".sh",
              ".ps1", ".html", ".css", ".js"}
NOMS_ADMIS = {"dockerfile", "caddyfile", "license"}
DOSSIERS_INTERDITS = {"chroma_db", "logs", "telemetrie", "modeles_locaux", "candidats_lora", "artefacts",
                      "node_modules", "__pycache__", "venv"}
DOSSIERS_CACHES_ADMIS = {".github", ".claude"}
_INTERVALLE = re.compile(r"^(.*):(\d+)-(\d+)$")
_MARQUE = "… [tronqué]\n"


def _analyser(demande: str, mode: str) -> tuple[str, str | None, tuple[int, int] | None]:
    """« chemin », « chemin::symbole » (ast) ou « chemin:debut-fin » (tranche)."""
    if mode == "ast" and "::" in demande:
        chemin, symbole = demande.split("::", 1)
        return chemin, symbole, None
    if mode == "tranche":
        m = _INTERVALLE.match(demande)
        debut, fin = (int(m[2]), int(m[3])) if m else (1, MAX_LIGNES_TRANCHE)
        if not 1 <= debut <= fin or fin - debut >= MAX_LIGNES_TRANCHE:
            raise ValueError(f"tranche invalide : 1 à {MAX_LIGNES_TRANCHE} lignes ({demande!r})")
        return (m[1] if m else demande), None, (debut, fin)
    return demande, None, None


def valider_chemin(chemin: str, racine: Path = RACINE) -> Path:
    """Chemin réel d'un fichier texte du dépôt, sinon ValueError."""
    refus = ValueError(f"chemin refusé : {chemin!r}")
    # UNC refusé avant toute résolution : la résoudre toucherait déjà le réseau.
    if not chemin or "\0" in chemin or chemin.replace("\\", "/").startswith("//"):
        raise refus
    racine = racine.resolve()
    try:
        reel = (racine / chemin).resolve(strict=True)  # suit les liens et jonctions
        relatif = reel.relative_to(racine)
    except (OSError, ValueError, RuntimeError):
        raise refus from None
    parties = [p.lower() for p in relatif.parts]
    for dossier in parties[:-1]:
        if (dossier in DOSSIERS_INTERDITS or dossier.startswith(".venv")
                or (dossier.startswith(".") and dossier not in DOSSIERS_CACHES_ADMIS)):
            raise refus
    nom = parties[-1] if parties else ""
    admis = PurePosixPath(nom).suffix in EXTENSIONS or nom in NOMS_ADMIS
    if parties[:1] == [".claude"]:
        admis = nom.endswith(".md")  # les réglages locaux restent privés
    if not admis or nom.startswith(".") or ":" in relatif.as_posix() or not reel.is_file():
        raise refus
    if reel.stat().st_size > MAX_OCTETS:
        raise ValueError(f"fichier trop volumineux (> {MAX_OCTETS} octets) : {chemin!r}")
    return reel


def _git(racine: Path, *arguments: str) -> str:
    commande = ["git", "--literal-pathspecs", "-c", "core.quotepath=off", *arguments]
    try:
        r = subprocess.run(commande, cwd=racine, capture_output=True, timeout=10, check=True)  # nosec B603
    except (OSError, subprocess.SubprocessError):
        raise ValueError("mode diff indisponible : git absent, dépôt invalide ou délai dépassé") from None
    return r.stdout.decode("utf-8", "replace")


def _diffs(racine: Path, noms: list[str]) -> dict[str, str | None]:
    """{nom: diff} en un seul appel à git ; None pour un fichier non suivi."""
    sortie = _git(racine, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
                  "--relative", "HEAD", "--", *noms)
    blocs = {}
    for bloc in re.split(r"(?m)^(?=diff --git )", sortie):
        for nom in noms:
            if bloc.startswith(f"diff --git a/{nom} b/{nom}\n"):
                blocs[nom] = bloc
    absents = [n for n in noms if n not in blocs]
    nouveaux = set(_git(racine, "ls-files", "--others", "-z", "--", *absents).split("\0")) if absents else set()
    return {n: None if n in nouveaux else blocs.get(n, "") for n in noms}


def _tronquer(texte: str, caracteres: int) -> tuple[str, bool]:
    """Coupe à une fin de ligne et le signale."""
    if len(texte) <= caracteres:
        return texte, False
    place = max(caracteres - len(_MARQUE), 0)
    coupe = texte[:texte.rfind("\n", 0, place) + 1]
    return (coupe + _MARQUE)[:max(caracteres, 0)], True


def compresser_texte(texte: str, max_tokens: int) -> str:
    """Passage de prose réduit : blancs superflus retirés, puis coupe au budget (4 caractères par jeton)."""
    dense = re.sub(r"\n\s*\n+", "\n", re.sub(r"[^\S\n]+", " ", texte)).strip()
    return _tronquer(dense, max_tokens * 4)[0].strip()


def extraire_contexte_chirurgical(chemins: list[str], mode: str = "ast", max_tokens: int = 1800, *,
                                  racine: Path = RACINE,
                                  filtre: Callable[[str], str] | None = None) -> dict:
    """Contexte réduit de `chemins`, au plus `max_tokens` jetons estimés (4 caractères par jeton).

    `filtre` (masquage de secrets, par exemple) s'applique avant la troncature, pour qu'une
    coupe ne laisse pas passer un secret à moitié. ValueError : mode, budget ou chemin refusé.
    """
    if mode not in MODES:
        raise ValueError(f"mode inconnu : {mode!r} (attendu : {', '.join(MODES)})")
    if not JETONS_MIN <= max_tokens <= JETONS_MAX:
        raise ValueError(f"max_tokens : de {JETONS_MIN} à {JETONS_MAX}")
    if not 1 <= len(chemins) <= MAX_FICHIERS:
        raise ValueError(f"de 1 à {MAX_FICHIERS} chemins attendus")

    racine = racine.resolve()
    demandes = []  # tout est validé avant la première lecture
    for demande in chemins:
        chemin, symbole, intervalle = _analyser(demande, mode)
        reel = valider_chemin(chemin, racine)
        demandes.append((reel, reel.relative_to(racine).as_posix(), symbole, intervalle))
    diffs = _diffs(racine, [nom for _, nom, _, _ in demandes]) if mode == "diff" else {}

    blocs, fiches = [], []
    for reel, nom, symbole, intervalle in demandes:
        source = reel.read_text(encoding="utf-8", errors="replace")
        fiche = {"chemin": nom, "jetons_complets": estimer_jetons(source)}
        entete = f"### {nom}"
        if mode == "diff":
            corps = source if diffs[nom] is None else diffs[nom] or "(aucun changement depuis HEAD)\n"
            entete += " (non suivi)" if diffs[nom] is None else ""
        elif mode == "tranche":
            lignes = source.splitlines()
            debut, fin = intervalle[0], min(intervalle[1], len(lignes))
            corps = "".join(f"{n}: {lignes[n - 1]}\n" for n in range(debut, fin + 1)) or "(hors du fichier)\n"
            entete += f" (lignes {debut}-{fin} sur {len(lignes)})"
        elif reel.suffix.lower() == ".py":
            compression = compresser(source, {symbole} if symbole else ())
            corps = compression.texte
            fiche["repli"] = compression.repli
            if symbole and symbole not in compression.symboles_conserves:
                fiche["symbole_introuvable"] = symbole
                entete += f" (symbole introuvable : {symbole})"
        else:
            corps = source
        if filtre:
            corps = filtre(corps)
        blocs.append((entete + "\n", corps if corps.endswith("\n") else corps + "\n"))
        fiches.append(fiche)

    # Partage du budget : la part non utilisée par un fichier profite aux suivants.
    morceaux, reste = [], max_tokens * 4
    for rang, ((entete, corps), fiche) in enumerate(zip(blocs, fiches, strict=True)):
        part = reste // (len(blocs) - rang)
        morceau, fiche["tronque"] = _tronquer(entete + corps, part)
        fiche["jetons_fournis"] = estimer_jetons(morceau)
        morceaux.append(morceau)
        reste -= len(morceau)

    texte = "".join(morceaux)
    complets = sum(f["jetons_complets"] for f in fiches)
    fournis = estimer_jetons(texte)
    economises = max(complets - fournis, 0)
    return {"mode": mode, "texte": texte, "fichiers": fiches, "jetons_complets": complets,
            "jetons_fournis": fournis, "jetons_economises": economises,
            "reduction_pct": round(100 * economises / complets, 1) if complets else 0.0,
            "tronque": any(f["tronque"] for f in fiches)}


def main(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Contexte minimal d'un ou plusieurs fichiers du dépôt.")
    analyseur.add_argument("chemins", nargs="+", help="chemin, chemin::symbole (ast) ou chemin:debut-fin (tranche)")
    analyseur.add_argument("--mode", choices=MODES, default="ast")
    analyseur.add_argument("--max-tokens", type=int, default=1800)
    analyseur.add_argument("--json", action="store_true", help="sortie JSON complète")
    args = analyseur.parse_args(arguments)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        r = extraire_contexte_chirurgical(args.chemins, args.mode, args.max_tokens)
    except ValueError as erreur:
        print(erreur, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(r["texte"])
        print(f"[{r['jetons_fournis']} jetons sur {r['jetons_complets']} : {r['reduction_pct']} % économisés]",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
