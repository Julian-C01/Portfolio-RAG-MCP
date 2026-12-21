"""Auto-réparation et optimisation nocturne sécurisée (v1.31, Symphonie N°2, Palier 2).

Cycle : isolement dans un `git worktree` temporaire sur la branche `auto-amelioration/AAAA-MM-JJ` (jamais sur main),
diagnostic pytest compressé à 5 lignes au plus, proposition d'une mutation par le serveur local Vulkan
(llama-server + Qwen2.5-Coder-7B sur 127.0.0.1) sous contrainte JSON stricte, avec repli déterministe hors ligne,
garde-fous (Liste Noire, budget de 40 lignes et 2 fichiers), puis Tribunal des 3 Juges :

1. Juge AST / sécurité : syntaxe, aucun danger nouveau (imports, eval/exec, shell=True, dunders), aucun secret ajouté.
2. Juge Z3 : contrat de mutation prouvé par réfutation, puis preuves RBAC et risque rejouées sur le code muté
   (avec un témoin négatif qui doit rester détecté) ; fail-closed si Z3 est absent.
3. Juge tests : pytest ciblé + test auto-généré (import et API publique préservés) + benchmark `time.perf_counter`.

Au moindre échec, rollback atomique (`os.replace` depuis un instantané mémoire, ~1 ms) ; seules les mutations
victorieuses sont écrites en quarantaine dans `Cerveau2/Propositions-IA/AAAA-MM-JJ.md` pour validation humaine.
Rien n'est commité ni poussé : le worktree et sa branche sont supprimés en fin de cycle.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import difflib
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

VERSION = "1.31"
RACINE_PROJET = Path(__file__).resolve().parents[1]
PREFIXE_BRANCHE = "auto-amelioration/"
BRANCHES_PROTEGEES = frozenset({"main", "master", "develop", "production", "release"})
PREFIXE_TEMP = "auto_reparation_"
BUDGET_LIGNES = 40
BUDGET_FICHIERS = 2
MAX_MODIFICATIONS = 4           # extraits remplacés par proposition (le budget en fichiers reste 2)
MAX_LIGNES_DIAGNOSTIC = 5
URL_DEFAUT = "http://127.0.0.1:8080"
MODELE_DEFAUT = "Qwen2.5-Coder-7B (llama-server Vulkan, 127.0.0.1)"
DELAI_SANTE_S = 1.5
DELAI_GENERATION_S = 120.0
DELAI_PYTEST_S = 600.0
DELAI_Z3_S = 120.0
TOLERANCE_BENCH = 1.5            # le candidat peut être au plus 1,5 fois plus lent ...
MARGE_BENCH_MS = 500.0           # ... ou 500 ms de plus (bruit du démarrage de pytest)
EXTRAIT_MAX_CARACTERES = 4000
VARIABLE_URL = "AUTO_REPARATION_LLM_URL"
VARIABLES_HORS_LIGNE = ("AUTO_REPARATION_HORS_LIGNE", "GBNF_MODE_HORS_LIGNE")
VARIABLE_QUARANTAINE = "AUTO_REPARATION_QUARANTAINE"
DOSSIER_QUARANTAINE = "Propositions-IA"
DOSSIER_TEST_GENERE = ".auto_reparation"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

LISTE_NOIRE = ("noyau_constitutionnel", "migrations SQL", ".env", "CLAUDE.md", ".github/workflows")

MODULES_DANGEREUX = frozenset({"subprocess", "socket", "ctypes", "pickle", "marshal", "shelve", "multiprocessing",
                               "http", "urllib", "requests", "httpx", "ftplib", "telnetlib", "smtplib", "importlib"})
APPELS_DANGEREUX = frozenset({"eval", "exec", "compile", "__import__", "breakpoint", "globals", "vars"})
OBJETS_DANGEREUX = frozenset({"os", "subprocess", "shutil", "pickle", "marshal", "ctypes", "socket", "sys"})
DUNDERS_DANGEREUX = frozenset({"__globals__", "__builtins__", "__subclasses__", "__code__", "__closure__",
                               "__dict__", "__getattribute__", "__reduce__", "__loader__"})
_RE_CONTOURNEMENT = re.compile(r"usine:\s*ignore-secret|pragma:\s*allowlist|#\s*noqa|#\s*nosec|#\s*type:\s*ignore",
                               re.I)

SCHEMA_MUTATION = {
    "type": "object", "additionalProperties": False,
    "required": ["modifications", "justification", "confiance"],
    "properties": {
        "modifications": {"type": "array", "minItems": 1, "maxItems": MAX_MODIFICATIONS, "items": {
            "type": "object", "additionalProperties": False, "required": ["fichier", "ancien", "nouveau"],
            "properties": {"fichier": {"type": "string", "maxLength": 200},
                           "ancien": {"type": "string", "minLength": 1, "maxLength": EXTRAIT_MAX_CARACTERES},
                           "nouveau": {"type": "string", "maxLength": EXTRAIT_MAX_CARACTERES}}}},
        "justification": {"type": "string", "maxLength": 400},
        "confiance": {"type": "number", "minimum": 0, "maximum": 1},
    },
}


class ErreurAutoReparation(RuntimeError):
    """Erreur de configuration ou d'isolement : le cycle s'arrête sans rien toucher."""


class ErreurGardeFou(ValueError):
    """Mutation refusée avant toute écriture (Liste Noire, budget, extrait introuvable, schéma)."""


def _ms(debut: float) -> float:
    return round((time.perf_counter() - debut) * 1000, 3)


def _date_du_jour(date: str | None) -> str:
    date = date or datetime.now().strftime("%Y-%m-%d")
    if not _DATE.match(date):
        raise ErreurAutoReparation(f"date invalide : {date!r} (AAAA-MM-JJ attendu)")
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError as exc:
        raise ErreurAutoReparation(f"date invalide : {date!r}") from exc
    return date


def _git(args: list, cwd) -> subprocess.CompletedProcess:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=env)


def _meme_chemin(a, b) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _dans(chemin, dossier) -> bool:
    chemin, dossier = (os.path.normcase(os.path.realpath(x)) for x in (chemin, dossier))
    return chemin == dossier or chemin.startswith(dossier.rstrip("\\/") + os.sep)


# ------------------------------------------------------------------------------------------------ 1. isolement

def verifier_branche(branche: str) -> str:
    """La seule branche admise : auto-amelioration/AAAA-MM-JJ, jamais main ni une branche protégée."""
    if branche in BRANCHES_PROTEGEES or not branche.startswith(PREFIXE_BRANCHE) \
            or not _DATE.match(branche[len(PREFIXE_BRANCHE):]):
        raise ErreurAutoReparation(f"branche refusée : {branche!r} (seule {PREFIXE_BRANCHE}AAAA-MM-JJ est admise)")
    return branche


class IsolationWorktree:
    """Worktree temporaire hors du dépôt, sur sa propre branche ; supprimé (branche comprise) à la sortie."""

    def __init__(self, racine, date: str | None = None, conserver: bool = False):
        self.date = _date_du_jour(date)
        self.branche = verifier_branche(PREFIXE_BRANCHE + self.date)
        self.conserver = conserver
        if not Path(racine).is_dir():
            raise ErreurAutoReparation(f"dossier introuvable : {racine}")
        sortie = _git(["rev-parse", "--show-toplevel"], racine)
        if sortie.returncode:
            raise ErreurAutoReparation(f"pas un dépôt git : {racine}")
        self.racine = Path(sortie.stdout.strip()).resolve()
        self._temp: Path | None = None
        self.chemin: Path | None = None

    def _liberer_branche(self) -> None:
        _git(["worktree", "prune"], self.racine)
        bloc = _git(["worktree", "list", "--porcelain"], self.racine).stdout.split("\n\n")
        for entree in bloc:
            if f"branch refs/heads/{self.branche}" not in entree:
                continue
            chemin = entree.splitlines()[0].removeprefix("worktree ").strip()
            if _meme_chemin(chemin, self.racine) or PREFIXE_TEMP not in chemin:
                raise ErreurAutoReparation(f"{self.branche} est extraite hors d'un worktree de quarantaine")
            _git(["worktree", "remove", "--force", chemin], self.racine)

    def __enter__(self) -> "IsolationWorktree":
        self._liberer_branche()
        self._temp = Path(tempfile.mkdtemp(prefix=PREFIXE_TEMP))
        self.chemin = self._temp / "arbre"
        sortie = _git(["worktree", "add", "--quiet", "-B", self.branche, str(self.chemin), "HEAD"], self.racine)
        if sortie.returncode:
            shutil.rmtree(self._temp, ignore_errors=True)
            raise ErreurAutoReparation(f"git worktree add a échoué : {sortie.stderr.strip()[:300]}")
        try:
            self.verifier()
        except ErreurAutoReparation:
            self.nettoyer()
            raise
        return self

    def verifier(self) -> None:
        """Garde physique : chemin distinct du dépôt, hors du dépôt, sur la branche attendue."""
        if _meme_chemin(self.chemin, self.racine) or _dans(self.chemin, self.racine):
            raise ErreurAutoReparation("le worktree doit vivre hors du dépôt principal")
        tete = _git(["rev-parse", "--abbrev-ref", "HEAD"], self.chemin).stdout.strip()
        if tete != self.branche or tete in BRANCHES_PROTEGEES:
            raise ErreurAutoReparation(f"worktree sur {tete!r} au lieu de {self.branche!r}")
        haut = _git(["rev-parse", "--show-toplevel"], self.chemin).stdout.strip()
        if not haut or not _meme_chemin(haut, self.chemin):
            raise ErreurAutoReparation("le worktree ne pointe pas sur son propre arbre")

    def nettoyer(self) -> None:
        if self.chemin is not None:
            _git(["worktree", "remove", "--force", str(self.chemin)], self.racine)
        _git(["branch", "-D", self.branche], self.racine)
        if self._temp is not None:
            shutil.rmtree(self._temp, ignore_errors=True)
        _git(["worktree", "prune"], self.racine)

    def __exit__(self, *exc) -> None:
        if not self.conserver:
            self.nettoyer()


# ------------------------------------------------------------------------------------------- 2. garde-fous

def est_protege(chemin: str) -> str | None:
    """Motif de refus si le chemin est hors de la zone mutable (Liste Noire et anti-triche), sinon None."""
    brut = str(chemin).replace("\\", "/").strip()
    bas = brut.lower()
    parties = [p for p in bas.split("/") if p not in ("", ".")]
    if not parties or brut.startswith("/") or re.match(r"^[a-z]:", bas) or ".." in parties or ".git" in parties:
        return "chemin hors de l'arbre de travail"
    nom = parties[-1]
    if "noyau_constitutionnel" in bas:
        return "Liste Noire : noyau_constitutionnel"
    if "migrations" in parties or nom.endswith(".sql"):
        return "Liste Noire : migrations SQL"
    if any(p == ".env" or p.startswith(".env.") or p == ".envrc" for p in parties):
        return "Liste Noire : .env"
    if nom == "claude.md":
        return "Liste Noire : CLAUDE.md"
    if bas.startswith(".github/workflows/") or "/.github/workflows/" in bas or parties[0] == ".github":
        return "Liste Noire : .github/workflows"
    if "auto_reparation_locale" in nom or parties[0] == DOSSIER_TEST_GENERE:
        return "auto-modification interdite"
    if parties[0] == "tests" or nom.startswith("test_") or nom == "conftest.py":
        return "tests protégés (une réparation corrige le code, jamais ses tests)"
    if not nom.endswith(".py"):
        return "seuls les fichiers Python sont mutables"
    return None


def valider_proposition(objet) -> dict:
    """Contrôle strict du JSON du modèle : clés exactes, types, bornes ; toute dérive est refusée."""
    if not isinstance(objet, dict) or set(objet) != {"modifications", "justification", "confiance"}:
        raise ErreurGardeFou("schéma : clés attendues modifications, justification, confiance")
    mods, conf, justif = objet["modifications"], objet["confiance"], objet["justification"]
    if not isinstance(mods, list) or not 1 <= len(mods) <= MAX_MODIFICATIONS:
        raise ErreurGardeFou("schéma : modifications doit être une liste non vide")
    for mod in mods:
        if not isinstance(mod, dict) or set(mod) != {"fichier", "ancien", "nouveau"} \
                or not all(isinstance(mod[k], str) for k in mod):
            raise ErreurGardeFou("schéma : chaque modification porte exactement fichier, ancien, nouveau (texte)")
        if not mod["ancien"] or mod["ancien"] == mod["nouveau"] or len(mod["fichier"]) > 200 \
                or max(len(mod["ancien"]), len(mod["nouveau"])) > EXTRAIT_MAX_CARACTERES:
            raise ErreurGardeFou("schéma : modification vide, identique ou trop longue")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not math.isfinite(conf) or not 0 <= conf <= 1:
        raise ErreurGardeFou("schéma : confiance hors de [0, 1]")
    if not isinstance(justif, str) or len(justif) > 400:
        raise ErreurGardeFou("schéma : justification invalide")
    return {"modifications": [dict(m) for m in mods], "justification": justif, "confiance": float(conf)}


def _lire_texte(chemin: Path) -> tuple[bytes, str, bool]:
    brut = chemin.read_bytes()
    texte = brut.decode("utf-8")
    return brut, texte.replace("\r\n", "\n"), "\r\n" in texte


def compter_lignes_diff(diff: str) -> int:
    return sum(1 for ligne in diff.splitlines()
               if ligne[:1] in "+-" and not ligne.startswith(("+++ ", "--- ")))


def preparer_plan(arbre, mutation: dict) -> dict:
    """Applique la mutation en mémoire, sans rien écrire : Liste Noire, extrait unique, budget 40 lignes / 2 fichiers."""
    arbre = Path(arbre).resolve()
    mutation = valider_proposition(mutation)
    for mod in mutation["modifications"]:
        motif = est_protege(mod["fichier"])
        if motif:
            raise ErreurGardeFou(f"{mod['fichier']} : {motif}")
    fichiers: dict[str, dict] = {}
    for mod in mutation["modifications"]:
        rel = mod["fichier"].replace("\\", "/")
        rel = rel[2:] if rel.startswith("./") else rel
        chemin = (arbre / rel).resolve()
        if not _dans(chemin, arbre) or not chemin.is_file():
            raise ErreurGardeFou(f"{rel} : fichier introuvable dans le worktree")
        if rel not in fichiers:
            brut, texte, crlf = _lire_texte(chemin)
            fichiers[rel] = {"chemin": chemin, "avant": brut, "texte_avant": texte, "texte": texte, "crlf": crlf}
        courant = fichiers[rel]
        ancien, nouveau = (mod[k].replace("\r\n", "\n") for k in ("ancien", "nouveau"))
        if courant["texte"].count(ancien) != 1:
            raise ErreurGardeFou(f"{rel} : l'extrait « ancien » doit apparaître exactement une fois")
        courant["texte"] = courant["texte"].replace(ancien, nouveau, 1)
    if len(fichiers) > BUDGET_FICHIERS:
        raise ErreurGardeFou(f"budget dépassé : {len(fichiers)} fichiers > {BUDGET_FICHIERS}")
    diffs = {rel: "".join(difflib.unified_diff(f["texte_avant"].splitlines(True), f["texte"].splitlines(True),
                                               f"a/{rel}", f"b/{rel}")) for rel, f in fichiers.items()}
    lignes = sum(compter_lignes_diff(d) for d in diffs.values())
    if lignes > BUDGET_LIGNES:
        raise ErreurGardeFou(f"budget dépassé : {lignes} lignes modifiées > {BUDGET_LIGNES}")
    diff = "".join(d if d.endswith("\n") else d + "\n" for d in diffs.values())
    return {"fichiers": fichiers, "diff": diff, "lignes": lignes, "nb_fichiers": len(fichiers),
            "empreinte": hashlib.sha256(diff.encode("utf-8")).hexdigest()[:12], "mutation": mutation}


def _ecrire_atomique(chemin: Path, donnees: bytes) -> None:
    temporaire = chemin.with_name(f".{chemin.name}.{os.getpid()}.tmp")
    temporaire.write_bytes(donnees)
    os.replace(temporaire, chemin)


def ecrire_plan(plan: dict) -> dict:
    """Écrit la mutation dans le worktree et renvoie l'instantané {chemin: octets d'origine} pour le rollback."""
    instantane = {}
    try:
        for f in plan["fichiers"].values():
            instantane[f["chemin"]] = f["avant"]
            texte = f["texte"].replace("\n", "\r\n") if f["crlf"] else f["texte"]
            _ecrire_atomique(f["chemin"], texte.encode("utf-8"))
    except OSError:
        rollback(instantane)
        raise
    return instantane


def rollback(instantane: dict) -> dict:
    """Restauration atomique (os.replace) depuis la mémoire, puis contrôle octet à octet."""
    debut = time.perf_counter()
    for chemin, octets in instantane.items():
        _ecrire_atomique(Path(chemin), octets)
    duree = _ms(debut)
    intact = all(Path(c).read_bytes() == o for c, o in instantane.items())
    return {"ms": duree, "intact": intact, "fichiers": len(instantane)}


# --------------------------------------------------------------------------------------- 3. diagnostic

_RE_CADRE = re.compile(r'^\s*File "(?P<f>[^"]+)", line (?P<l>\d+), in (?P<fn>\S+)')
_RE_EXCEPTION = re.compile(r"^(?:E\s+)?(?P<t>(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:Error|Exception|Exit|Interrupt|"
                           r"Warning|Failure|Iteration))(?::\s?(?P<m>.*))?$")
_RE_PYTEST_CADRE = re.compile(r"^(?P<f>[^\s:][^:]*\.py):(?P<l>\d+): (?P<t>\w+)$")
_RE_PYTEST_ECHEC = re.compile(r"^(?:FAILED|ERROR) \S+ - (?P<t>[\w.]+)(?::\s?(?P<m>.*))?$")


def _relatif(fichier: str, racine) -> str | None:
    if racine is None:
        return fichier.replace("\\", "/")
    try:
        chemin = Path(fichier)
        chemin = chemin if chemin.is_absolute() else Path(racine) / chemin
        if "site-packages" in chemin.parts or not _dans(chemin, racine):
            return None
        return Path(os.path.relpath(os.path.realpath(chemin), os.path.realpath(racine))).as_posix()
    except (OSError, ValueError):
        return None


def analyser_traceback(texte: str, racine=None) -> dict:
    """Type, message, cadres du projet (du plus haut au plus profond) et ligne fautive d'un traceback ou de pytest."""
    type_exc, message, cadres = "", "", []
    lignes = (texte or "").splitlines()
    for i, ligne in enumerate(lignes):
        if ligne.startswith("Traceback (most recent call last)"):
            cadres = []
        cadre = _RE_CADRE.match(ligne) or _RE_PYTEST_CADRE.match(ligne.strip())
        if cadre:
            rel = _relatif(cadre.group("f"), racine)
            suivante = lignes[i + 1].strip() if i + 1 < len(lignes) and _RE_CADRE.match(ligne) else ""
            if rel:
                cadres.append({"fichier": rel, "ligne": int(cadre.group("l")),
                               "fonction": cadre.groupdict().get("fn") or "?",
                               "code": "" if suivante.startswith("File ") else suivante})
            continue
        exc = _RE_EXCEPTION.match(ligne.strip()) or _RE_PYTEST_ECHEC.match(ligne.strip())
        if exc and (not type_exc or not _RE_PYTEST_ECHEC.match(ligne.strip())):
            type_exc, message = exc.group("t"), (exc.group("m") or "").strip()
    return {"type": type_exc, "message": message, "cadres": cadres}


def compresser_diagnostic_erreur(texte: str, racine=None, max_lignes: int = MAX_LIGNES_DIAGNOSTIC) -> str:
    """Traceback réduit à <= 5 lignes : exception, 3 cadres du projet au plus, ligne fautive."""
    max_lignes = max(1, min(int(max_lignes), MAX_LIGNES_DIAGNOSTIC))
    analyse = analyser_traceback(texte, racine)
    sortie = []
    if analyse["type"]:
        sortie.append(f"{analyse['type']}: {analyse['message']}".rstrip(": ")[:200])
    sortie += [f"{c['fichier']}:{c['ligne']} in {c['fonction']}" for c in analyse["cadres"][-3:]]
    if analyse["cadres"] and analyse["cadres"][-1]["code"]:
        sortie.append(f"> {analyse['cadres'][-1]['code']}"[:160])
    if not sortie:
        sortie = [ligne.strip()[:200] for ligne in (texte or "").splitlines() if ligne.strip()][-max_lignes:]
    if len(sortie) > max_lignes:
        sortie = sortie[:1] + sortie[len(sortie) - max_lignes + 1:] if max_lignes > 1 else sortie[:1]
    return "\n".join(sortie)


def extrait_code(arbre, fichier: str, ligne: int | None = None, fonction: str | None = None, rayon: int = 15) -> str:
    """Extrait numéroté et borné du fichier (autour d'une ligne ou d'une fonction), jamais le fichier entier."""
    chemin = Path(arbre) / fichier
    if not chemin.is_file():
        return ""
    lignes = _lire_texte(chemin)[1].splitlines()
    debut, fin = 0, min(len(lignes), 80)
    if fonction:
        for noeud in ast.walk(ast.parse("\n".join(lignes))):
            if isinstance(noeud, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and noeud.name == fonction:
                debut, fin = noeud.lineno - 1, noeud.end_lineno
                break
    elif ligne:
        debut, fin = max(0, ligne - 1 - rayon), min(len(lignes), ligne + rayon)
    texte = "\n".join(f"{n + 1:>5}: {lignes[n]}" for n in range(debut, fin))
    return texte[:EXTRAIT_MAX_CARACTERES]


# ---------------------------------------------------------------------------- 4. proposition (Vulkan local)

def _hors_ligne(valeur: bool | None) -> bool:
    if valeur is not None:
        return valeur
    return any(os.environ.get(v) == "1" for v in VARIABLES_HORS_LIGNE)


def construire_invite(mode: str, diagnostic: str, fichier: str, extrait: str) -> str:
    objectif = ("répare l'erreur ci-dessous" if mode == "reparation"
                else "optimise le code ci-dessous sans changer son comportement ni sa signature")
    return (f"Tu es un ingénieur Python rigoureux. Propose la plus petite modification sûre qui {objectif}.\n"
            f"Contraintes : au plus {BUDGET_FICHIERS} fichiers et {BUDGET_LIGNES} lignes modifiées, aucun import "
            "nouveau, aucun fichier de tests, aucun secret. « ancien » est un extrait EXACT et UNIQUE du fichier "
            "(sans les numéros de ligne). Réponds uniquement par un objet JSON conforme au schéma.\n\n"
            f"Diagnostic :\n{diagnostic}\n\nFichier {fichier} :\n{extrait}\n\nJSON :\n")


def _transport_defaut(methode: str, url: str, corps: dict | None, delai: float) -> dict:
    if str(RACINE_PROJET) not in sys.path:
        sys.path.insert(0, str(RACINE_PROJET))
    from outils.generation_contrainte_gbnf import transport_http_local
    return transport_http_local(methode, url, corps, delai)


def url_locale(url: str | None = None) -> str:
    """URL du serveur Vulkan, refusée hors de la boucle locale : aucun code ne quitte la machine."""
    url = (url or os.environ.get(VARIABLE_URL) or os.environ.get("LLAMA_SERVER_URL") or URL_DEFAUT).rstrip("/")
    morceaux = urllib.parse.urlsplit(url)
    if morceaux.scheme != "http" or morceaux.hostname not in ("127.0.0.1", "localhost", "::1") \
            or morceaux.username or morceaux.password:
        raise ErreurGardeFou("le serveur Vulkan doit écouter sur la boucle locale (http://127.0.0.1)")
    return url


def appeler_vulkan_local(invite: str, *, url: str | None = None, transport=None) -> dict:
    """Une seule génération, température 0, contrainte par SCHEMA_MUTATION (json_schema de llama-server)."""
    url, transport = url_locale(url), transport or _transport_defaut
    sante = transport("GET", f"{url}/health", None, DELAI_SANTE_S)
    if not isinstance(sante, dict) or sante.get("status") not in ("ok", "no slot available"):
        raise ConnectionError("serveur Vulkan indisponible")
    corps = {"prompt": invite, "n_predict": 768, "temperature": 0, "top_k": 1, "cache_prompt": True,
             "json_schema": SCHEMA_MUTATION}
    reponse = transport("POST", f"{url}/completion", corps, DELAI_GENERATION_S)
    contenu = reponse.get("content") if isinstance(reponse, dict) else None
    if not isinstance(contenu, str):
        raise ValueError("réponse du serveur sans champ content")
    return valider_proposition(json.loads(contenu.strip()))


def _suggestion(analyse: dict, texte: str, nom: str) -> str | None:
    trouve = re.search(r"Did you mean:? '(\w+)'\??", analyse["message"])
    if trouve:
        return trouve.group(1)
    try:
        noms = {n.id for n in ast.walk(ast.parse(texte)) if isinstance(n, ast.Name)}
        noms |= {n.name for n in ast.walk(ast.parse(texte))
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    except SyntaxError:
        return None
    proches = difflib.get_close_matches(nom, sorted((noms | set(dir(builtins))) - {nom}), n=1, cutoff=0.8)
    return proches[0] if proches else None


def repli_deterministe(analyse: dict, arbre) -> dict | None:
    """Hors ligne : corrige une faute de frappe (NameError / AttributeError) à la ligne fautive, sans modèle."""
    if analyse["type"] not in ("NameError", "AttributeError", "UnboundLocalError") or not analyse["cadres"]:
        return None
    cadre = analyse["cadres"][-1]
    nom = re.search(r"(?:name|attribute) '(\w+)'", analyse["message"])
    chemin = Path(arbre) / cadre["fichier"]
    if not nom or est_protege(cadre["fichier"]) or not chemin.is_file():
        return None
    texte = _lire_texte(chemin)[1]
    remplacement = _suggestion(analyse, texte, nom.group(1))
    lignes = texte.splitlines(True)
    if not remplacement or not 0 < cadre["ligne"] <= len(lignes):
        return None
    i = cadre["ligne"] - 1
    motif = rf"(?<=\.){nom.group(1)}\b" if analyse["type"] == "AttributeError" else rf"(?<![\w.]){nom.group(1)}\b"
    corrigee = re.sub(motif, remplacement, lignes[i])
    if corrigee == lignes[i]:
        return None
    for rayon in range(6):
        a, b = max(0, i - rayon), min(len(lignes), i + rayon + 1)
        bloc = "".join(lignes[a:b])
        if texte.count(bloc) == 1:
            nouveau = "".join(lignes[a:i]) + corrigee + "".join(lignes[i + 1:b])
            return {"modifications": [{"fichier": cadre["fichier"], "ancien": bloc, "nouveau": nouveau}],
                    "justification": f"{nom.group(1)} -> {remplacement} (faute de frappe, {analyse['type']})",
                    "confiance": 0.9}
    return None


def proposer_mutation(diagnostic: str, analyse: dict | None, arbre, *, mode: str = "reparation", fichier: str = "",
                      extrait: str = "", url: str | None = None, transport=None, hors_ligne: bool | None = None) -> dict:
    """Serveur Vulkan local en priorité ; repli déterministe s'il est absent, hors ligne ou hors contrat JSON."""
    debut, raison = time.perf_counter(), "mode hors ligne"
    if not _hors_ligne(hors_ligne):
        try:
            mutation = appeler_vulkan_local(construire_invite(mode, diagnostic, fichier, extrait),
                                            url=url, transport=transport)
            return {"source": "vulkan_local", "modele": os.environ.get("AUTO_REPARATION_MODELE", MODELE_DEFAUT),
                    "mutation": mutation, "raison": "", "duree_ms": _ms(debut)}
        except ErreurGardeFou as exc:
            raison = f"refus : {exc}"
        except Exception as exc:  # serveur absent, délai, JSON invalide : repli, jamais d'arrêt du cycle
            raison = f"{type(exc).__name__}: {str(exc)[:160]}"
    mutation = repli_deterministe(analyse, arbre) if analyse and mode == "reparation" else None
    return {"source": "repli_deterministe" if mutation else "aucune", "modele": None, "mutation": mutation,
            "raison": raison, "duree_ms": _ms(debut)}


# ------------------------------------------------------------------------------- 5. Tribunal des 3 Juges

def _dangers(arbre: ast.AST) -> dict:
    compte: dict[str, int] = {}

    def ajouter(cle: str) -> None:
        compte[cle] = compte.get(cle, 0) + 1

    for n in ast.walk(arbre):
        if isinstance(n, ast.Import):
            for alias in n.names:
                if alias.name.split(".")[0] in MODULES_DANGEREUX:
                    ajouter(f"import {alias.name.split('.')[0]}")
        elif isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in MODULES_DANGEREUX:
            ajouter(f"import {(n.module or '').split('.')[0]}")
        elif isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name) and n.func.id in APPELS_DANGEREUX:
                ajouter(f"appel {n.func.id}")
            elif isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                    and n.func.value.id in OBJETS_DANGEREUX:
                ajouter(f"appel {n.func.value.id}.{n.func.attr}")
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value for k in n.keywords):
                ajouter("shell=True")
        elif isinstance(n, ast.Attribute) and n.attr in DUNDERS_DANGEREUX:
            ajouter(f"attribut {n.attr}")
    return compte


def _lignes_ajoutees(diff: str) -> list[str]:
    return [ligne[1:] for ligne in diff.splitlines() if ligne.startswith("+") and not ligne.startswith("+++ ")]


def juge_ast_securite(plan: dict) -> dict:
    """Juge 1 : syntaxe valide, aucun danger nouveau, aucun secret ni marqueur de contournement ajouté."""
    debut, motifs = time.perf_counter(), []
    for rel, f in plan["fichiers"].items():
        try:
            apres = ast.parse(f["texte"], filename=rel)
        except SyntaxError as exc:
            motifs.append(f"{rel}: syntaxe invalide ligne {exc.lineno}")
            continue
        try:
            avant = _dangers(ast.parse(f["texte_avant"]))
        except SyntaxError:
            avant = {}
        nouveaux = sorted(k for k, v in _dangers(apres).items() if v > avant.get(k, 0))
        motifs += [f"{rel}: danger nouveau ({k})" for k in nouveaux]
    from src.pont_obsidian_auto import detecter_secrets
    for ligne in _lignes_ajoutees(plan["diff"]):
        if _RE_CONTOURNEMENT.search(ligne):
            motifs.append("marqueur de contournement ajouté")
        motifs += [f"secret ajouté ({nature})" for nature, _ in detecter_secrets(ligne)]
    return {"juge": "1-ast-securite", "ok": not motifs, "motifs": motifs[:10], "duree_ms": _ms(debut)}


_SCRIPT_Z3 = r'''
import json
from outils import verification_formelle_z3 as vf
sur = {"capital_eur": 100000, "glissement_max_pct": 0.01,
       "positions": [{"actif": "AAA", "panier": "tech", "montant_eur": 5000, "perte_max_pct": 0.05}],
       "decision": {"actif": "BBB", "panier": "sante", "montant_eur": 4000, "perte_max_pct": 0.05},
       "budget": {"plafond_journalier_eur": 10, "depense_jour_eur": 2, "cout_decision_eur": 0.5}}
temoin = json.loads(json.dumps(sur))
temoin["decision"]["montant_eur"] = 30000
print(json.dumps({"rbac": vf.prouver_invariant_rbac_z3()["verdict"],
                  "risque_sur": vf.prouver_invariant_risque_z3(sur)["verdict"],
                  "risque_temoin": vf.prouver_invariant_risque_z3(temoin)["verdict"]}))
'''
ATTENDU_Z3 = {"rbac": "PROUVE_SUR", "risque_sur": "PROUVE_SUR", "risque_temoin": "CONTRE_EXEMPLE_DETECTE"}


def prouver_contrat_mutation(lignes: int, fichiers: int, interdits: int, dangers_ajoutes: int) -> dict:
    """Réfutation SMT : unsat sur la négation du contrat (budget, Liste Noire, aucun danger) = contrat prouvé."""
    try:
        import z3
    except ImportError:
        return {"verdict": "INDETERMINE", "detail": "z3 absent (fail-closed)"}
    l, f, n, d = z3.Ints("lignes fichiers interdits dangers")
    solveur = z3.Solver()
    solveur.set("timeout", 2000)
    solveur.add(l == lignes, f == fichiers, n == interdits, d == dangers_ajoutes)
    solveur.add(z3.Not(z3.And(l >= 1, l <= BUDGET_LIGNES, f >= 1, f <= BUDGET_FICHIERS, n == 0, d == 0)))
    resultat = solveur.check()
    if resultat == z3.unsat:
        return {"verdict": "PROUVE_SUR", "detail": "négation du contrat insatisfiable"}
    if resultat == z3.sat:
        return {"verdict": "CONTRE_EXEMPLE_DETECTE", "detail": str(solveur.model())}
    return {"verdict": "INDETERMINE", "detail": "solveur indécis (fail-closed)"}


def invariants_formels_depot(arbre, delai: float = DELAI_Z3_S) -> dict:
    """Rejoue, sur le code de l'arbre donné, les preuves Z3 RBAC et risque (dont un témoin qui doit échouer)."""
    if not (Path(arbre) / "outils" / "verification_formelle_z3.py").is_file():
        return {"applicable": False, "ok": True, "verdicts": {}}
    env = {**os.environ, "PYTHONPATH": str(arbre), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}
    try:
        proc = subprocess.run([sys.executable, "-c", _SCRIPT_Z3], cwd=str(arbre), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", env=env, timeout=delai)
        verdicts = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.returncode == 0 else {}
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        verdicts = {}
    return {"applicable": True, "ok": verdicts == ATTENDU_Z3, "verdicts": verdicts}


def juge_invariants_z3(arbre, plan: dict) -> dict:
    """Juge 2 : contrat de mutation prouvé par Z3, puis invariants RBAC / risque rejoués sur le code muté."""
    debut = time.perf_counter()
    interdits = sum(1 for rel in plan["fichiers"] if est_protege(rel))
    dangers = 0
    for f in plan["fichiers"].values():
        try:
            avant, apres = _dangers(ast.parse(f["texte_avant"])), _dangers(ast.parse(f["texte"]))
            dangers += sum(max(0, v - avant.get(k, 0)) for k, v in apres.items())
        except SyntaxError:
            dangers += 1
    contrat = prouver_contrat_mutation(plan["lignes"], plan["nb_fichiers"], interdits, dangers)
    depot = invariants_formels_depot(arbre) if contrat["verdict"] == "PROUVE_SUR" else {"applicable": False}
    ok = contrat["verdict"] == "PROUVE_SUR" and depot.get("ok", False)
    return {"juge": "2-invariants-z3", "ok": ok, "contrat": contrat, "depot": depot, "duree_ms": _ms(debut)}


def _signatures_publiques(texte: str) -> dict:
    signatures = {}
    for n in ast.parse(texte).body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("_"):
            a = n.args
            params = [x.arg for x in a.posonlyargs + a.args] + ([a.vararg.arg] if a.vararg else []) \
                + [x.arg for x in a.kwonlyargs] + ([a.kwarg.arg] if a.kwarg else [])
            signatures[n.name] = None if n.decorator_list else params
        elif isinstance(n, ast.ClassDef) and not n.name.startswith("_"):
            signatures[n.name] = None
    return signatures


def generer_test_auto(arbre, plan: dict) -> Path | None:
    """Test pytest auto-généré : chaque module muté s'importe et garde son API publique (noms et paramètres)."""
    attendu = {}
    for rel, f in plan["fichiers"].items():
        module = rel[:-3].replace("/", ".").removesuffix(".__init__")
        if all(p.isidentifier() for p in module.split(".")):
            try:
                attendu[module] = _signatures_publiques(f["texte_avant"])
            except SyntaxError:
                attendu[module] = {}
    if not attendu:
        return None
    dossier = Path(arbre) / DOSSIER_TEST_GENERE
    dossier.mkdir(exist_ok=True)
    chemin = dossier / f"test_auto_genere_{plan['empreinte']}.py"
    chemin.write_text(
        f'"""Test auto-généré par auto_reparation_locale v{VERSION} : import et API publique préservés."""\n'
        "import importlib\nimport inspect\n\n"
        f"ATTENDU = {attendu!r}\n\n\n"
        "def test_modules_importables():\n"
        "    for module in ATTENDU:\n"
        "        importlib.import_module(module)\n\n\n"
        "def test_api_publique_preservee():\n"
        "    for module, symboles in ATTENDU.items():\n"
        "        objet = importlib.import_module(module)\n"
        "        for nom, params in symboles.items():\n"
        "            assert hasattr(objet, nom), f'{module}.{nom} a disparu'\n"
        "            if params is not None:\n"
        "                assert list(inspect.signature(getattr(objet, nom)).parameters) == params, nom\n",
        encoding="utf-8")
    return chemin


def executer_pytest(arbre, cibles: list, repetitions: int = 1, delai: float = DELAI_PYTEST_S) -> dict:
    """pytest dans le worktree (PYTHONPATH forcé sur l'arbre muté), durée médiane mesurée par time.perf_counter."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTEST_ADDOPTS", "PYTHONPATH")}
    env.update({"PYTHONPATH": str(arbre), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})
    commande = [sys.executable, "-m", "pytest", "-q", "-x", "--tb=native", "-p", "no:cacheprovider",
                "--rootdir", str(arbre), *[str(c) for c in cibles]]
    durees, code, sortie = [], -1, ""
    for _ in range(max(1, int(repetitions))):
        debut = time.perf_counter()
        try:
            proc = subprocess.run(commande, cwd=str(arbre), capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, timeout=delai)
            code, sortie = proc.returncode, proc.stdout + proc.stderr
        except subprocess.TimeoutExpired:
            code, sortie = -1, f"TimeoutError: pytest a dépassé {delai:.0f} s"
        durees.append(_ms(debut))
        if code != 0:
            break
    resume = next((ligne.strip() for ligne in reversed(sortie.splitlines()) if ligne.strip()), "")
    return {"ok": code == 0, "code": code, "duree_ms": round(statistics.median(durees), 3),
            "durees_ms": durees, "resume": resume[:200], "sortie": sortie}


def juge_tests(arbre, plan: dict, cibles: list, reference: dict | None, repetitions: int = 1) -> dict:
    """Juge 3 : pytest ciblé + test auto-généré, puis benchmark contre la référence (si elle passait)."""
    debut = time.perf_counter()
    test_auto = generer_test_auto(arbre, plan)
    toutes = list(cibles) + ([test_auto.relative_to(arbre).as_posix()] if test_auto else [])
    resultat = executer_pytest(arbre, toutes, repetitions)
    bench = {"candidat_ms": resultat["duree_ms"], "reference_ms": None, "gain_pct": None, "ok": True}
    if reference and reference.get("ok"):
        ref = reference["duree_ms"]
        bench.update(reference_ms=ref, gain_pct=round(100 * (ref - resultat["duree_ms"]) / ref, 1) if ref else 0.0,
                     ok=resultat["duree_ms"] <= max(ref * TOLERANCE_BENCH, ref + MARGE_BENCH_MS))
    motifs = [] if resultat["ok"] else [compresser_diagnostic_erreur(resultat["sortie"], arbre)]
    motifs += [] if bench["ok"] else [f"régression de performance : {bench['candidat_ms']} ms"]
    return {"juge": "3-tests-benchmark", "ok": resultat["ok"] and bench["ok"], "motifs": motifs,
            "resume": resultat["resume"], "test_auto": bool(test_auto), "benchmark": bench, "duree_ms": _ms(debut)}


def tribunal(arbre, plan: dict, cibles: list, reference: dict | None, repetitions: int = 1) -> list[dict]:
    """Les 3 juges dans l'ordre ; le premier échec suffit (les suivants ne siègent pas)."""
    verdicts = []
    for juge in (lambda: juge_ast_securite(plan), lambda: juge_invariants_z3(arbre, plan),
                 lambda: juge_tests(arbre, plan, cibles, reference, repetitions)):
        verdicts.append(juge())
        if not verdicts[-1]["ok"]:
            break
    return verdicts


# ------------------------------------------------------------------------------------------ 6. quarantaine

def dossier_quarantaine(dossier=None) -> Path:
    if dossier or os.environ.get(VARIABLE_QUARANTAINE):
        return Path(dossier or os.environ[VARIABLE_QUARANTAINE])
    from src.pont_obsidian_auto import ECOSYSTEME, cerveau_defaut
    return Path(cerveau_defaut() or os.path.join(ECOSYSTEME, "Cerveau2")) / DOSSIER_QUARANTAINE


def _rendre_entree(rapport: dict, plan: dict, verdicts: list) -> str:
    prop, juges = rapport["proposition"], {v["juge"]: v for v in verdicts}
    z3v, tests = juges["2-invariants-z3"], juges["3-tests-benchmark"]
    bench = tests["benchmark"]
    fichiers = ", ".join(f"`{rel}`" for rel in plan["fichiers"])
    formels = ", ".join(f"{k} {v}" for k, v in z3v["depot"].get("verdicts", {}).items()) or "non applicable"
    return "\n".join([
        f"<!-- proposition:{plan['empreinte']} -->",
        f"## {datetime.now().strftime('%H:%M')} · {rapport['mode']} · {fichiers} (`{plan['empreinte']}`)", "",
        f"- **Source** : {prop['source']}" + (f" ({prop['modele']})" if prop.get("modele") else "")
        + f", confiance {plan['mutation']['confiance']:.2f}",
        f"- **Justification** : {plan['mutation']['justification'] or '-'}",
        f"- **Budget** : {plan['lignes']} lignes / {plan['nb_fichiers']} fichier(s) "
        f"(plafond {BUDGET_LIGNES} / {BUDGET_FICHIERS})",
        f"- **Juge 1 AST/sécurité** : OK ({juges['1-ast-securite']['duree_ms']} ms)",
        f"- **Juge 2 Z3** : contrat {z3v['contrat']['verdict']} ; dépôt : {formels}",
        f"- **Juge 3 tests** : {tests['resume']} ; test auto-généré : {'oui' if tests['test_auto'] else 'non'} ; "
        f"bench {bench['candidat_ms']} ms (référence {bench['reference_ms']} ms, gain {bench['gain_pct']} %)",
        "", "Diagnostic d'origine :", "", "```text", rapport["diagnostic"] or "(optimisation)", "```", "",
        "```diff", plan["diff"].rstrip("\n"), "```", "",
        "- [ ] Relue et validée par un humain (`git apply` du bloc diff sur une branche dédiée, jamais sur main)",
        "",
    ])


def ecrire_quarantaine(rapport: dict, plan: dict, verdicts: list, dossier=None) -> tuple[Path, bool]:
    """Ajoute la mutation victorieuse à Propositions-IA/AAAA-MM-JJ.md (idempotent par empreinte du diff)."""
    chemin = dossier_quarantaine(dossier) / f"{rapport['date']}.md"
    chemin.parent.mkdir(parents=True, exist_ok=True)
    texte = chemin.read_text(encoding="utf-8") if chemin.is_file() else (
        f"---\ntype: propositions-ia\ndate: {rapport['date']}\nstatut: en-attente-validation-humaine\n"
        "tags: [auto-reparation, quarantaine]\n---\n\n"
        f"# Propositions IA · {rapport['date']}\n\n"
        "> Mutations victorieuses du Tribunal des 3 Juges (AST/sécurité, Z3, tests + benchmark), produites dans un "
        "worktree isolé. **Rien n'est appliqué sur main sans validation humaine.** Voir [[Roadmap-Ingenieur-IA]].\n\n")
    if f"<!-- proposition:{plan['empreinte']} -->" in texte:
        return chemin, False
    _ecrire_atomique(chemin, (texte + _rendre_entree(rapport, plan, verdicts)).encode("utf-8"))
    return chemin, True


# ------------------------------------------------------------------------------------------------ 7. cycle

def tests_cibles(arbre, cible: str | None = None) -> list[str]:
    """Le test du module ciblé s'il existe, sinon tout le dossier tests/."""
    if cible:
        candidat = Path("tests") / f"test_{Path(cible.split('::')[0]).stem}.py"
        if (Path(arbre) / candidat).is_file():
            return [candidat.as_posix()]
    return ["tests"] if (Path(arbre) / "tests").is_dir() else []


def _preparer_proposition(iso, rapport: dict, reference: dict, cible: str | None, **options) -> dict | None:
    if rapport["mode"] == "reparation":
        analyse = analyser_traceback(reference["sortie"], iso.chemin)
        rapport["diagnostic"] = compresser_diagnostic_erreur(reference["sortie"], iso.chemin)
        cadre = next((c for c in reversed(analyse["cadres"]) if not est_protege(c["fichier"])), None)
        fichier, extrait = (cadre["fichier"], extrait_code(iso.chemin, cadre["fichier"], cadre["ligne"])) \
            if cadre else ("", "")
    else:
        analyse, (fichier, _, fonction) = None, (cible or "").partition("::")
        rapport["diagnostic"] = f"optimisation de {cible}"
        extrait = extrait_code(iso.chemin, fichier, fonction=fonction or None) if fichier else ""
    prop = proposer_mutation(rapport["diagnostic"], analyse, iso.chemin, mode=rapport["mode"], fichier=fichier,
                             extrait=extrait, **options)
    rapport["proposition"] = {k: v for k, v in prop.items() if k != "mutation"}
    return prop["mutation"]


def _juger(iso, rapport: dict, mutation: dict, cibles: list, reference: dict, repetitions: int, quarantaine):
    try:
        plan = preparer_plan(iso.chemin, mutation)
    except ErreurGardeFou as exc:
        rapport.update(statut="bloquee", motif=str(exc))
        return
    rapport.update(empreinte=plan["empreinte"], lignes=plan["lignes"], fichiers=sorted(plan["fichiers"]))
    iso.verifier()  # dernière garde avant écriture : toujours dans le worktree, jamais sur main
    instantane = ecrire_plan(plan)
    verdicts = tribunal(iso.chemin, plan, cibles, reference, repetitions)
    rapport["juges"] = [{k: v for k, v in v_.items() if k != "sortie"} for v_ in verdicts]
    if len(verdicts) < 3 or not all(v["ok"] for v in verdicts):
        rapport["rollback"] = rollback(instantane)
        rapport.update(statut="rejetee", motif=next((f"{v['juge']}: {'; '.join(v.get('motifs', []))[:300]}"
                                                     for v in verdicts if not v["ok"]), ""))
        return
    note, ajoutee = ecrire_quarantaine(rapport, plan, verdicts, quarantaine)
    rapport.update(statut="victoire", quarantaine=str(note), quarantaine_ajoutee=ajoutee)


def executer_cycle(racine=".", *, tests: list | None = None, mode: str = "reparation", cible: str | None = None,
                   date: str | None = None, url: str | None = None, transport=None, hors_ligne: bool | None = None,
                   quarantaine=None, repetitions: int = 1, conserver_worktree: bool = False) -> dict:
    """Un cycle complet ; statut : rien_a_reparer, reference_en_echec, aucune_proposition, bloquee, rejetee, victoire."""
    if mode not in ("reparation", "optimisation"):
        raise ErreurAutoReparation("mode : reparation ou optimisation")
    if mode == "optimisation" and not cible:
        raise ErreurAutoReparation("le mode optimisation exige --cible chemin.py[::fonction]")
    debut = time.perf_counter()
    rapport = {"version": VERSION, "mode": mode, "date": _date_du_jour(date), "statut": None, "diagnostic": ""}
    with IsolationWorktree(racine, rapport["date"], conserver_worktree) as iso:
        rapport.update(branche=iso.branche, worktree=str(iso.chemin))
        cibles = list(tests) if tests else tests_cibles(iso.chemin, cible)
        reference = executer_pytest(iso.chemin, cibles, repetitions)
        rapport["reference"] = {k: v for k, v in reference.items() if k != "sortie"}
        if mode == "reparation" and reference["ok"]:
            rapport["statut"] = "rien_a_reparer"
        elif mode == "optimisation" and not reference["ok"]:
            rapport["statut"] = "reference_en_echec"
        else:
            options = {"url": url, "transport": transport, "hors_ligne": hors_ligne}
            mutation = _preparer_proposition(iso, rapport, reference, cible, **options)
            if mutation is None:
                rapport["statut"] = "aucune_proposition"
            else:
                _juger(iso, rapport, mutation, cibles, reference, repetitions, quarantaine)
    rapport["duree_ms"] = _ms(debut)
    return rapport


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.auto_reparation_locale", description=__doc__.split("\n")[0])
    parser.add_argument("--racine", default=".")
    parser.add_argument("--mode", choices=("reparation", "optimisation"), default="reparation")
    parser.add_argument("--tests", nargs="*", help="tests ciblés (défaut : test du module ciblé, sinon tests/)")
    parser.add_argument("--cible", help="chemin.py[::fonction] (obligatoire en optimisation)")
    parser.add_argument("--date", help="AAAA-MM-JJ (défaut : aujourd'hui)")
    parser.add_argument("--url", help=f"serveur Vulkan local (défaut : {URL_DEFAUT})")
    parser.add_argument("--hors-ligne", action="store_true", help="repli déterministe, sans appel au modèle")
    parser.add_argument("--quarantaine", help="dossier des fiches (défaut : Cerveau2/Propositions-IA)")
    parser.add_argument("--repetitions", type=int, default=1, help="répétitions du benchmark")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        rapport = executer_cycle(args.racine, tests=args.tests, mode=args.mode, cible=args.cible, date=args.date,
                                 url=args.url, hors_ligne=True if args.hors_ligne else None,
                                 quarantaine=args.quarantaine, repetitions=args.repetitions)
    except (ErreurAutoReparation, ErreurGardeFou) as exc:
        print(f"auto-réparation interrompue : {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rapport, ensure_ascii=False, indent=2, default=str))
    else:
        print(f"[auto-réparation v{VERSION}] {rapport['statut']} · branche {rapport['branche']} · "
              f"{rapport['duree_ms']:.0f} ms" + (f" · {rapport.get('motif')}" if rapport.get("motif") else ""))
        if rapport.get("quarantaine"):
            print(f"quarantaine : {rapport['quarantaine']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
