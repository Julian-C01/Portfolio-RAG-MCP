"""Pont Obsidian automatique (v1.30, Symphonie N°2, Palier 1) : hooks Git à 0 token LLM.

pre-commit (< 100 ms) : bloque le commit si une ligne ajoutée contient un secret ou une clé en clair, si un
fichier sensible (.env, clé privée) est indexé, si un fichier Python ne passe pas `ast.parse`, ou si une
fonction CRITIQUE (rayon d'explosion de la sonde « Rayons X ») est modifiée sans test qui l'atteigne.
Contournement explicite et assumé : `git commit --no-verify`.

post-commit : journalise chaque commit significatif dans `Cerveau2/Journal-Ingenieur/AAAA-MM-JJ.md` (wikilinks),
coche l'étape de `Roadmap-Ingenieur-IA.md` et met à jour `00-Index-Ecosysteme-GNJ.md` quand le sujet porte une
version v1.XX, puis tient `Cerveau2/Radar-Dette-Technique.md` à jour (code mort, blocs > 60 lignes, CRITIQUE).

    python -m src.pont_obsidian_auto --installer-hooks          # les 4 dépôts voisins
    python -m src.pont_obsidian_auto --desinstaller-hooks

Le hook importe ce module avec `python -E -s -S` : bibliothèque standard seule, démarrage minimal.
"""
from __future__ import annotations

import ast
import bisect
import math
import os
import re
import subprocess
import sys
import time
from datetime import datetime

VERSION_PONT = "v1.30"
MARQUEUR_HOOK = "usine-hook:pont_obsidian_auto"
DEPOTS_DEFAUT = ("Portfolio-RAG-MCP", "QuantLab-Simulateur", "Revision-Master-CCA", "Cerveau2")
RACINE_PROJET = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECOSYSTEME = os.path.dirname(RACINE_PROJET)
MOTIF_EXCLUSION = ".usine_index.sqlite*"
SUFFIXE_SAUVEGARDE = ".avant-usine"
DOSSIER_JOURNAL = "Journal-Ingenieur"
NOTE_RADAR = "Radar-Dette-Technique"
NOTE_ROADMAP = "Roadmap-Ingenieur-IA"
NOTE_INDEX = "00-Index-Ecosysteme-GNJ"
TYPES_SIGNIFICATIFS = frozenset({"feat", "fix", "perf", "refactor", "security", "sec", "revert"})
SEUIL_LIGNES_SIGNIFICATIF = 40
_DEBUT_VERSIONS, _FIN_VERSIONS = "<!-- usine:versions:debut -->", "<!-- usine:versions:fin -->"


# ------------------------------------------------------------------------------------------ outils communs

def _module_sonde():
    """Import tardif : la sonde (sqlite3, pathlib) n'est chargée que si une fonction Python a changé."""
    if __package__:
        from . import sonde_ast_rayons_x as sonde
    else:
        import sonde_ast_rayons_x as sonde
    return sonde


def _sortie_utf8() -> None:
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def _git(args: list, cwd) -> tuple:
    """(code retour, sortie standard décodée) ; l'environnement GIT_* du hook est conservé (index temporaire)."""
    try:
        sortie = subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        return 127, ""
    return sortie.returncode, sortie.stdout.decode("utf-8", errors="replace")


def _lire(chemin) -> tuple:
    """(texte en fins de ligne \\n, le fichier était-il en CRLF ?) ; (None, False) s'il manque."""
    try:
        with open(chemin, encoding="utf-8", errors="replace", newline="") as f:
            brut = f.read()
    except OSError:
        return None, False
    return brut.replace("\r\n", "\n"), "\r\n" in brut


def _ecrire(chemin, texte: str, crlf: bool = False) -> None:
    """Écriture atomique (fichier temporaire puis remplacement) : Obsidian ne lit jamais une note à moitié écrite."""
    temporaire = f"{chemin}.usine-tmp"
    with open(temporaire, "w", encoding="utf-8", newline="") as f:
        f.write(texte.replace("\n", "\r\n") if crlf else texte)
    os.replace(temporaire, chemin)


def cerveau_defaut():
    chemin = os.environ.get("CERVEAU2_CHEMIN") or os.path.join(ECOSYSTEME, "Cerveau2")
    return chemin if os.path.isdir(chemin) else None


# ----------------------------------------------------------------------------------------------- secrets

_MOTIFS_SECRETS = (
    ("clé AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("clé Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("clé OpenAI", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("jeton GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("clé Google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("jeton Slack", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("clé Stripe", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}")),
    ("jeton Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("clé privée", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
)
_RE_URL_SECRET = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s:/@'\"]{6,})@", re.I)
_RE_AFFECTATION = re.compile(r"""(?i)([\w.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|mot_de_passe|"""
                             r"""access[_-]?key|private[_-]?key|client[_-]?secret)[\w.-]*)["']?\s*[:=]\s*"""
                             r"""["']([^"'\s]{12,})["']""")
_RE_FACTICE = re.compile(r"(?i)x{4,}|\*{3,}|change[_-]?me|example|exemple|placeholder|dummy|fake|factice|votre|"
                         r"your[_-]|<[^>]*>|\$\{|\{\{|%\(|redacted|masqu|test|sample|demo|password|motdepasse|"
                         r"mot_de_passe|secret")
_RE_IGNORE_LIGNE = re.compile(r"usine:\s*ignore-secret|pragma:\s*allowlist secret")
_RE_FICHIER_SENSIBLE = re.compile(r"(?:^|/)(?:\.env(?:\.[\w.-]+)?|id_(?:rsa|dsa|ecdsa|ed25519)|credentials\.json"
                                  r"|[^/]+\.(?:pem|key|p12|pfx|jks|keystore))$", re.I)
_RE_FICHIER_MODELE = re.compile(r"\.(?:example|sample|template|dist)$|\.example\.", re.I)


def _entropie(valeur: str) -> float:
    n = len(valeur)
    return -sum(k / n * math.log2(k / n) for k in (valeur.count(c) for c in set(valeur)))


def _masquer(valeur: str) -> str:
    return f"{valeur[:4]}…{valeur[-2:]}" if len(valeur) > 8 else "…"


def _valeur_plausible(valeur: str) -> bool:
    """Un vrai secret mêle lettres et chiffres, n'est ni un nom de variable, ni un chemin, ni un modèle."""
    return (any(c.isdigit() for c in valeur) and any(c.isalpha() for c in valeur) and "/" not in valeur
            and not re.fullmatch(r"[A-Z0-9_]+", valeur) and not _RE_FACTICE.search(valeur)
            and _entropie(valeur) >= 3.0)


def detecter_secrets(ligne: str) -> list:
    """[(nature, extrait masqué)] des secrets en clair d'une ligne ; marqueur `usine: ignore-secret` respecté."""
    if _RE_IGNORE_LIGNE.search(ligne):
        return []
    trouves = []
    for nature, motif in _MOTIFS_SECRETS:
        trouves += [(nature, _masquer(m.group(0))) for m in motif.finditer(ligne)
                    if nature == "clé privée" or not _RE_FACTICE.search(m.group(0))]
    trouves += [("URL avec mot de passe", _masquer(m.group(1))) for m in _RE_URL_SECRET.finditer(ligne)
                if not _RE_FACTICE.search(m.group(1))]
    if not trouves:
        trouves += [(f"secret en clair ({m.group(1)})", _masquer(m.group(2))) for m in _RE_AFFECTATION.finditer(ligne)
                    if _valeur_plausible(m.group(2))]
    return trouves


def fichier_sensible(chemin: str) -> bool:
    return bool(_RE_FICHIER_SENSIBLE.search(chemin)) and not _RE_FICHIER_MODELE.search(chemin)


# ---------------------------------------------------------------------------------------------- pre-commit

_RE_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def analyser_diff(texte: str) -> dict:
    """chemin -> {ajouts: [(n° de ligne, texte)], lignes: contenu indexé complet ou None, binaire}.

    Le diff est demandé avec un contexte illimité (-U999999) : un seul bloc par fichier, dont les lignes « » et
    « + » reconstituent le contenu indexé ; une ligne de contenu commençant par « ++ » n'est jamais un en-tête.
    """
    fichiers, courant, nom, numero, blocs = {}, None, "", 0, 0
    for ligne in texte.split("\n"):
        if ligne.startswith("diff --git "):
            reste = ligne[len("diff --git a/"):]
            nom, courant, blocs = reste[: (len(reste) - 3) // 2], {"ajouts": [], "lignes": [], "binaire": False}, 0
            fichiers[nom] = courant
        elif courant is None:
            continue
        elif blocs == 0 and ligne.startswith("+++ b/"):
            fichiers[ligne[6:].rstrip("\t")] = fichiers.pop(nom)
            nom = ligne[6:].rstrip("\t")
        elif blocs == 0 and ligne.startswith("Binary files"):
            courant["binaire"] = True
        elif ligne.startswith("@@") and (m := _RE_HUNK.match(ligne)):
            numero, blocs = int(m.group(1)), blocs + 1
            if blocs > 1:
                courant["lignes"] = None
        elif blocs and ligne[:1] in ("+", " "):
            contenu = ligne[1:].rstrip("\r")
            if ligne[0] == "+":
                courant["ajouts"].append((numero, contenu))
            if courant["lignes"] is not None:
                courant["lignes"].append(contenu)
            numero += 1
    return fichiers


_COMMANDE_DIFF = ["git", "-c", "core.quotePath=false", "diff", "--cached", "--no-color", "--no-ext-diff",
                  "--no-renames", "-U999999", "--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=ACM"]
SEUIL_GRAPHE_MEMOIRE = 20  # au-delà, tout le graphe est chargé une fois plutôt qu'interrogé fonction par fonction


def executer_pre_commit(racine=".", chemin_index=None, anticiper: bool = False) -> tuple:
    """(code retour 0 ou 1, problèmes, durée en ms) pour le contenu indexé de `racine`.

    `anticiper` (mode hook) importe la sonde pendant que git calcule le diff dans son propre processus.
    """
    t0 = time.perf_counter()
    try:
        processus = subprocess.Popen(_COMMANDE_DIFF, cwd=racine, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        return 0, [], (time.perf_counter() - t0) * 1000
    if anticiper:
        _module_sonde()
    sortie, _ = processus.communicate()
    if processus.returncode != 0:
        return 0, [], (time.perf_counter() - t0) * 1000
    fichiers, problemes, arbres = analyser_diff(sortie.decode("utf-8", errors="replace")), [], {}
    for chemin, info in fichiers.items():
        if fichier_sensible(chemin):
            problemes.append(f"secret   {chemin} : fichier sensible indexé (à placer dans .gitignore)")
        problemes += [f"secret   {chemin}:{n} : {nature} ({extrait})"
                      for n, ligne in info["ajouts"] for nature, extrait in detecter_secrets(ligne)]
        if chemin.endswith(".py") and info["lignes"] is not None and not info["binaire"]:
            try:
                arbres[chemin] = ast.parse("\n".join(info["lignes"]).lstrip("\ufeff"), filename=chemin)
            except SyntaxError as exc:
                problemes.append(f"syntaxe  {chemin}:{exc.lineno} : {exc.msg}")
            except ValueError as exc:
                problemes.append(f"syntaxe  {chemin} : {exc}")
    if not any(p.startswith("syntaxe") for p in problemes):
        problemes += verifier_critiques(racine, fichiers, arbres, chemin_index)
    return (1 if problemes else 0), problemes, (time.perf_counter() - t0) * 1000


def _fonctions_modifiees(fichiers: dict, arbres: dict) -> list:
    modifiees = []
    for chemin, arbre in arbres.items():
        ajouts = sorted(n for n, _ in fichiers[chemin]["ajouts"])
        for noeud in ast.walk(arbre) if ajouts else ():
            if isinstance(noeud, (ast.FunctionDef, ast.AsyncFunctionDef)):
                i = bisect.bisect_left(ajouts, noeud.lineno)
                if i < len(ajouts) and ajouts[i] <= (noeud.end_lineno or noeud.lineno):
                    modifiees.append((chemin, noeud.name, noeud.lineno))
    return modifiees


def verifier_critiques(racine, fichiers: dict, arbres: dict, chemin_index=None) -> list:
    """Fonctions CRITIQUE modifiées sans aucun test qui les atteigne (graphe de la sonde ou test indexé)."""
    modifiees = _fonctions_modifiees(fichiers, arbres)
    if not modifiees:
        return []
    sonde = _module_sonde()
    modifiees = [m for m in modifiees if not sonde.est_fichier_test(m[0])]
    tests_indexes = "\n".join("\n".join(info["lignes"] or ()) for chemin, info in fichiers.items()
                              if sonde.est_fichier_test(chemin))
    problemes = []
    with sonde.Sonde(racine, chemin_index) as s:
        s.rafraichir(inclure_notes=False)
        if len(modifiees) > SEUIL_GRAPHE_MEMOIRE:
            s.charger_graphe()
        for chemin, nom, ligne in modifiees:
            symbole = s.symbole_en(chemin, nom, ligne)
            rayon = s.rayon_explosion(symbole) if symbole else None
            if rayon and rayon["criticite"] == "CRITIQUE" and not rayon["tests"] \
                    and not re.search(rf"\b{re.escape(nom)}\b", tests_indexes):
                problemes.append(f"critique {chemin}:{ligne} : {symbole['qualifie']} est CRITIQUE ({rayon['directs']} "
                                 f"appelants directs, {rayon['indirects']} indirects, {len(rayon['fichiers'])} "
                                 f"fichiers) et modifiée sans test associé")
    return problemes


def _hook_pre_commit(chemin_index=None) -> int:
    try:
        code, problemes, duree = executer_pre_commit(".", chemin_index, anticiper=True)
    except Exception as exc:  # noqa: BLE001 - un défaut de l'outil ne doit pas bloquer le dépôt
        print(f"[usine] AVERTISSEMENT : contrôle pré-commit interrompu ({type(exc).__name__} : {exc}), "
              "commit non vérifié", file=sys.stderr)
        return 0
    if problemes:
        print(f"[usine] commit bloqué par le pré-commit ({len(problemes)} problème(s), {duree:.0f} ms) :",
              file=sys.stderr)
        for probleme in problemes:
            print(f"  - {probleme}", file=sys.stderr)
        print("[usine] corrigez puis recommitez ; contournement assumé : git commit --no-verify", file=sys.stderr)
    elif os.environ.get("USINE_VERBEUX"):
        print(f"[usine] pré-commit OK ({duree:.0f} ms)", file=sys.stderr)
    return code


# --------------------------------------------------------------------------------------------- post-commit

_RE_TYPE_COMMIT = re.compile(r"^(\w+)(?:\([^)]*\))?!?:")
_RE_VERSION = re.compile(r"(?<![\w.])v(\d+)\.(\d+)(?!\d)")


def infos_commit(racine) -> dict:
    _, texte = _git(["-c", "core.quotePath=false", "log", "-1", "--numstat", "--no-renames",
                     "--format=%H%x1f%h%x1f%P%x1f%s%x1f%b%x1e"], racine)
    entete, _, stats = texte.partition("\x1e")
    sha, court, parents, sujet, corps = (entete.split("\x1f") + [""] * 5)[:5]
    fichiers = []
    for ligne in stats.strip().splitlines():
        morceaux = ligne.split("\t")
        if len(morceaux) == 3:
            fichiers.append((morceaux[2], int(morceaux[0]) if morceaux[0].isdigit() else 0,
                             int(morceaux[1]) if morceaux[1].isdigit() else 0))
    branche = _git(["rev-parse", "--abbrev-ref", "HEAD"], racine)[1].strip() or "HEAD"
    return {"sha": sha.strip(), "court": court, "parents": parents.split(), "sujet": sujet.strip(),
            "corps": corps.strip(), "fichiers": fichiers, "branche": branche}


def version_commit(sujet: str) -> str | None:
    versions = _RE_VERSION.findall(sujet)
    return f"v{versions[-1][0]}.{versions[-1][1]}" if versions else None


def _cle_version(version) -> tuple:
    m = re.fullmatch(r"v(\d+)\.(\d+)", version or "")
    return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)


def _auto_genere(chemin: str) -> bool:
    return chemin.startswith(f"{DOSSIER_JOURNAL}/") or chemin == f"{NOTE_RADAR}.md"


def est_significatif(info: dict) -> bool:
    """Version v1.XX, type feat/fix/perf/refactor/security/revert, ou >= 40 lignes / >= 5 fichiers (hors notes auto)."""
    texte = f"{info['sujet']}\n{info['corps']}"
    if re.search(r"\[(?:skip[ -]journal|journal[ -]skip)\]", texte, re.I) or len(info["parents"]) > 1:
        return False
    fichiers = [f for f in info["fichiers"] if not _auto_genere(f[0])]
    if not fichiers:
        return False
    if version_commit(info["sujet"]):
        return True
    m = _RE_TYPE_COMMIT.match(info["sujet"])
    if m and m.group(1).lower() in TYPES_SIGNIFICATIFS:
        return True
    return sum(a + s for _, a, s in fichiers) >= SEUIL_LIGNES_SIGNIFICATIF or len(fichiers) >= 5


def carte_notes(cerveau, profondeur: int = 1) -> dict:
    """Nom de note (sans .md) -> chemin, pour ne poser que des wikilinks qui existent.

    Racine du coffre et dossiers de premier niveau seulement : Roadmap, Index et fiches de dépôts y vivent, et
    un parcours complet relirait des dizaines de milliers d'images. Une note de la racine prime en cas d'homonyme.
    """
    carte, pile = {}, [(str(cerveau), 0)]
    while pile:
        dossier, niveau = pile.pop()
        try:
            with os.scandir(dossier) as it:
                entrees = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in entrees:
            if e.is_dir(follow_symlinks=False):
                if niveau < profondeur and not e.name.startswith("."):
                    pile.append((e.path, niveau + 1))
            elif e.name.endswith(".md"):
                carte.setdefault(e.name[:-3], e.path)
    return carte


def lien_depot(depot: str, carte: dict) -> str:
    if depot in carte:
        return f"[[{depot}]]"
    fiche = next((n for n in sorted(carte) if re.fullmatch(rf"\d+-{re.escape(depot)}", n)), None)
    return f"[[{fiche}|{depot}]]" if fiche else f"[[{depot}]]"


def _remplacer_bloc(texte: str, debut: str, fin: str, contenu: str, titre=None, avant=None) -> str:
    bloc = f"{debut}\n{contenu}\n{fin}"
    i, j = texte.find(debut), texte.find(fin)
    if i >= 0 and j > i:
        return texte[:i] + bloc + texte[j + len(fin):]
    insertion = (f"{titre}\n" if titre else "") + bloc + "\n"
    k = texte.find(f"\n{avant}") if avant else -1
    if k >= 0:
        return texte[:k + 1] + insertion + "\n" + texte[k + 1:]
    return texte.rstrip("\n") + "\n\n" + insertion


def _maj_date(texte: str, maintenant: datetime) -> str:
    fin = texte.find("\n---", 4) if texte.startswith("---\n") else -1
    if fin < 0:
        return texte
    return re.sub(r"(?m)^date:.*$", f"date: {maintenant:%Y-%m-%d}", texte[:fin], count=1) + texte[fin:]


def cocher_roadmap(carte: dict, version: str, depot: str, info: dict, maintenant: datetime) -> list:
    """Coche [x] les étapes non cochées qui citent la version, avec une ligne de preuve horodatée."""
    chemin = carte.get(NOTE_ROADMAP)
    texte, crlf = _lire(chemin) if chemin else (None, False)
    if texte is None:
        return []
    cochees = []
    motif = re.compile(rf"^([ \t]*[-*+][ \t]+)\[ \](.*(?<![\w.]){re.escape(version)}(?!\d).*)$", re.M)

    def cocher(m):
        cochees.append(m.group(2).strip()[:90])
        retrait = re.match(r"[ \t]*", m.group(1)).group(0)
        return (f"{m.group(1)}[x]{m.group(2)}\n{retrait}  - Validée automatiquement le {maintenant:%d/%m/%Y} dans "
                f"`{depot}` (commit `{info['court']}`, {version}) : {info['sujet']}")

    nouveau = motif.sub(cocher, texte)
    if cochees:
        _ecrire(chemin, nouveau, crlf)
    return cochees


def _maj_bloc_versions(texte: str, depot: str, version: str, info: dict, maintenant: datetime) -> str:
    lignes, i, j = {}, texte.find(_DEBUT_VERSIONS), texte.find(_FIN_VERSIONS)
    for ligne in texte[i + len(_DEBUT_VERSIONS):j].strip().split("\n") if 0 <= i < j else ():
        cellules = [c.strip() for c in ligne.strip().strip("|").split("|")]
        if len(cellules) == 4 and _cle_version(cellules[1]) >= (0, 0):
            lignes[cellules[0]] = (cellules[1], ligne.strip())
    if _cle_version(lignes.get(depot, ("",))[0]) <= _cle_version(version):
        lignes[depot] = (version, f"| {depot} | {version} | {maintenant:%Y-%m-%d} | `{info['court']}` |")
    contenu = "\n".join(["| Dépôt | Version | Date | Commit |", "|---|---|---|---|",
                         *(lignes[k][1] for k in sorted(lignes))])
    return _remplacer_bloc(texte, _DEBUT_VERSIONS, _FIN_VERSIONS, contenu,
                           "## Versions publiées (pont automatique)", "## Liens")


def maj_index(carte: dict, depot: str, version: str, info: dict, maintenant: datetime) -> bool:
    """Avance « → v1.XX » (et « N étapes ») sur la ligne du dépôt, tient la table des versions et la date."""
    chemin = carte.get(NOTE_INDEX)
    texte, crlf = _lire(chemin) if chemin else (None, False)
    if texte is None:
        return False
    cible, lignes = _cle_version(version), texte.split("\n")
    for i, ligne in enumerate(lignes):
        m = re.search(r"→\s*v(\d+)\.(\d+)", ligne)
        if m and depot in ligne and (int(m.group(1)), int(m.group(2))) < cible:
            ecart = cible[1] - int(m.group(2)) if cible[0] == int(m.group(1)) else 0
            ligne = ligne[:m.start()] + f"→ {version}" + ligne[m.end():]
            if ecart:
                ligne = re.sub(r"(\d+) étapes", lambda e: f"{int(e.group(1)) + ecart} étapes", ligne, count=1)
            lignes[i] = ligne
    texte = _maj_bloc_versions("\n".join(lignes), depot, version, info, maintenant)
    _ecrire(chemin, _maj_date(texte, maintenant), crlf)
    return True


def _entete_note(titre: str, theme: str, maintenant: datetime, presentation: str) -> str:
    return (f"---\nstatut: auto\nthème: {theme}\ndate: {maintenant:%Y-%m-%d}\n---\n\n# {titre}\n\n{presentation}\n"
            f"Vue : [[{NOTE_INDEX}]] · [[{NOTE_ROADMAP}]]\n")


def _rendre_radar(lien: str, dette: dict, info: dict, maintenant: datetime, limite: int = 10) -> str:
    rep, seuil = dette["repartition"], _module_sonde().SEUIL_BLOC_LIGNES
    lignes = [f"## {lien} · {maintenant:%d/%m/%Y %H:%M} · commit `{info['court']}`", "",
              "| Indicateur | Valeur |", "|---|---:|", f"| Fichiers de code | {dette['fichiers']} |",
              f"| Symboles | {dette['symboles']} |", f"| Erreurs de syntaxe | {len(dette['erreurs_syntaxe'])} |",
              f"| Code mort probable | {len(dette['code_mort'])} |", f"| Blocs > {seuil} lignes | {len(dette['blocs_longs'])} |",
              f"| Fonctions CRITIQUE | {len(dette['critiques'])} (dont {len(dette['critiques_sans_test'])} sans test) |",
              f"| Répartition | CRITIQUE {rep.get('CRITIQUE', 0)} · MODERE {rep.get('MODERE', 0)} · "
              f"FAIBLE {rep.get('FAIBLE', 0)} |"]
    sections = (("Erreurs de syntaxe", dette["erreurs_syntaxe"], lambda e: f"`{e['chemin']}` : {e['erreur']}"),
                ("CRITIQUE sans test", dette["critiques_sans_test"],
                 lambda e: f"`{e['chemin']}:{e['ligne']}` {e['qualifie']} ({e['directs']} directs, {e['fichiers']} fichiers)"),
                (f"Blocs > {seuil} lignes", dette["blocs_longs"],
                 lambda e: f"`{e['chemin']}:{e['ligne']}` {e['qualifie']} ({e['lignes']} lignes)"),
                ("Code mort probable", dette["code_mort"], lambda e: f"`{e['chemin']}:{e['ligne']}` {e['qualifie']}"))
    for titre, elements, format_ in sections:
        if elements:
            lignes += ["", f"### {titre} ({len(elements)})", *(f"- {format_(e)}" for e in elements[:limite])]
            if len(elements) > limite:
                lignes.append(f"- … {len(elements) - limite} de plus : `python -m src.sonde_ast_rayons_x --dette`")
    return "\n".join(lignes)


def maj_radar(cerveau, racine, depot: str, lien: str, info: dict, maintenant: datetime, chemin_index=None) -> str:
    sonde = _module_sonde()
    with sonde.Sonde(racine, chemin_index) as s:
        s.rafraichir(inclure_notes=False)
        dette = s.analyser_dette()
    chemin = os.path.join(cerveau, f"{NOTE_RADAR}.md")
    texte, crlf = _lire(chemin)
    if texte is None:
        critique, modere = sonde.SEUILS_CRITIQUE, sonde.SEUILS_MODERE
        texte = _entete_note("Radar de dette technique", "architecture", maintenant,
                             "Tenu par le pont Obsidian automatique (sonde AST « Rayons X », 0 token LLM) à chaque "
                             "commit significatif des quatre dépôts. Code mort probable : fonctions et classes jamais "
                             f"référencées (heuristique). CRITIQUE : >= {critique[0]} appelants directs, >= "
                             f"{critique[1]} au total ou >= {critique[2]} fichiers ; MODERE : >= {modere[0]} / "
                             f"{modere[1]} / {modere[2]}.")
    debut, fin = f"<!-- radar:{depot}:debut -->", f"<!-- radar:{depot}:fin -->"
    texte = _remplacer_bloc(texte, debut, fin, _rendre_radar(lien, dette, info, maintenant))
    _ecrire(chemin, _maj_date(texte, maintenant), crlf)
    return chemin


def journaliser(cerveau, info: dict, version, lien: str, liens: list, depot: str, maintenant: datetime):
    """Ajoute l'entrée du commit au journal du jour ; idempotent (marqueur du SHA complet)."""
    dossier = os.path.join(cerveau, DOSSIER_JOURNAL)
    os.makedirs(dossier, exist_ok=True)
    chemin = os.path.join(dossier, f"{maintenant:%Y-%m-%d}.md")
    texte, crlf = _lire(chemin)
    if texte is None:
        texte = _entete_note(f"Journal Ingénieur · {maintenant:%d/%m/%Y}", "journal", maintenant,
                             "Tenu par le pont Obsidian automatique (0 token LLM) : un bloc par commit significatif "
                             f"des quatre dépôts. Dette du jour : [[{NOTE_RADAR}]].")
    marque = f"<!-- commit:{info['sha']} -->"
    if marque in texte:
        return None
    noms = [f"[[{os.path.splitext(os.path.basename(c))[0]}]]" if depot == "Cerveau2" and c.endswith(".md")
            else f"`{c}`" for c, _, _ in info["fichiers"][:6]]
    if len(info["fichiers"]) > 6:
        noms.append(f"+{len(info['fichiers']) - 6}")
    entree = [f"## {maintenant:%H:%M} · {lien}" + (f" · {version}" if version else ""),
              f"- Commit `{info['court']}` ({info['branche']}) : {info['sujet']}",
              f"- {len(info['fichiers'])} fichier(s) · +{sum(f[1] for f in info['fichiers'])} / "
              f"-{sum(f[2] for f in info['fichiers'])} : {', '.join(noms)}",
              "- Liens : " + " · ".join(liens), marque]
    _ecrire(chemin, texte.rstrip("\n") + "\n\n" + "\n".join(entree) + "\n", crlf)
    return chemin


def executer_post_commit(racine=".", cerveau=None, maintenant=None, chemin_index=None) -> dict:
    """Journal, Roadmap, Index et Radar de Cerveau2 pour le dernier commit de `racine`, s'il est significatif."""
    cerveau = cerveau or cerveau_defaut()
    if not cerveau or not os.path.isdir(cerveau):
        return {"statut": "cerveau_introuvable"}
    info = infos_commit(racine)
    if not info["sha"] or not est_significatif(info):
        return {"statut": "ignore", "sha": info["sha"]}
    maintenant, racine = maintenant or datetime.now(), os.path.abspath(racine)
    depot, carte, version = os.path.basename(racine), carte_notes(cerveau), version_commit(info["sujet"])
    lien = lien_depot(depot, carte)
    cochees = cocher_roadmap(carte, version, depot, info, maintenant) if version else []
    index = maj_index(carte, depot, version, info, maintenant) if version else False
    try:
        radar = maj_radar(cerveau, racine, depot, lien, info, maintenant, chemin_index)
    except Exception as exc:  # noqa: BLE001 - le journal passe avant le radar
        radar = f"échec : {type(exc).__name__}"
    liens = ([f"[[{NOTE_ROADMAP}]] ({len(cochees)} étape(s) cochée(s))"] if cochees else []) \
        + ([f"[[{NOTE_INDEX}]]"] if index else []) + [f"[[{NOTE_RADAR}]]"]
    journal = journaliser(cerveau, info, version, lien, liens, depot, maintenant)
    return {"statut": "journalise" if journal else "deja_journalise", "journal": journal, "roadmap": cochees,
            "index": index, "radar": radar, "version": version, "anticorps": _immuniser(info, cerveau)}


def _immuniser(info: dict, cerveau) -> str | None:
    """v1.33 : un commit `fix` devient un anticorps dans `Cerveau2/Systeme-Immunitaire` (id, None ou échec)."""
    try:
        from src.systeme_immunitaire import DOSSIER_IMMUNITAIRE, distiller_commit
        anticorps = distiller_commit(info, os.path.join(cerveau, DOSSIER_IMMUNITAIRE))
    except Exception as exc:  # noqa: BLE001 - le journal passe avant l'immunité
        return f"échec : {type(exc).__name__}"
    return anticorps.id if anticorps else None


def _hook_post_commit(cerveau=None, chemin_index=None) -> int:
    try:
        r = executer_post_commit(".", cerveau, chemin_index=chemin_index)
    except Exception as exc:  # noqa: BLE001 - un post-commit ne doit jamais casser le dépôt
        print(f"[usine] post-commit : Cerveau2 non mis à jour ({type(exc).__name__} : {exc})", file=sys.stderr)
        return 0
    if r["statut"] == "journalise":
        details = [f"journal {os.path.basename(r['journal'])}"] + ([f"roadmap +{len(r['roadmap'])}"] if r["roadmap"] else []) \
            + (["index"] if r["index"] else []) + ["radar"] \
            + ([f"anticorps {r['anticorps']}"] if (r.get("anticorps") or "").startswith("AC-") else [])
        print(f"[usine] Cerveau2 : {' · '.join(details)}", file=sys.stderr)
    return 0


# ------------------------------------------------------------------------------------------- installation

def _dossiers_git(chemin) -> tuple:
    """(dossier .git commun, dossier des hooks en tenant compte de core.hooksPath) ou (None, None)."""
    code, sortie = _git(["rev-parse", "--git-common-dir"], chemin)
    if code != 0 or not sortie.strip():
        return None, None
    git_dir = os.path.normpath(os.path.join(chemin, sortie.strip()))
    code, perso = _git(["config", "--get", "core.hooksPath"], chemin)
    hooks = os.path.normpath(os.path.join(chemin, perso.strip())) if code == 0 and perso.strip() \
        else os.path.join(git_dir, "hooks")
    return git_dir, hooks


def _contenu_hook(type_hook: str, python: str, pont: str, cerveau) -> str:
    """Script sh : Python sans site (-E -s -S) importe le pont, dont le bytecode reste ainsi en cache."""
    option = f' --cerveau "{cerveau}"' if cerveau and type_hook == "post-commit" else ""
    lanceur = "import sys; sys.path.insert(0, sys.argv[1]); import pont_obsidian_auto as p; sys.exit(p.main(sys.argv[2:]))"
    appel = f'"$PY" -E -s -S -c "{lanceur}" "$SRC" --{type_hook}{option}'
    return "\n".join([
        "#!/bin/sh",
        f"# {MARQUEUR_HOOK} {VERSION_PONT} : écrit par `python -m src.pont_obsidian_auto --installer-hooks`, ne pas éditer.",
        f'PY="{python}"',
        f'SRC="{os.path.dirname(pont)}"',
        f'if [ -x "$0{SUFFIXE_SAUVEGARDE}" ]; then "$0{SUFFIXE_SAUVEGARDE}" "$@" || exit $?; fi',
        'if [ ! -f "$PY" ] || [ ! -f "$SRC/pont_obsidian_auto.py" ]; then echo "[usine] pont introuvable : contrôle ignoré" >&2; exit 0; fi',
        f"exec {appel}" if type_hook == "pre-commit" else f"{appel} || true", ""])


def _ajouter_exclusion(git_dir: str) -> None:
    """`.usine_index.sqlite*` dans .git/info/exclude : l'index local n'apparaît jamais dans `git status`."""
    chemin = os.path.join(git_dir, "info", "exclude")
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    texte = _lire(chemin)[0] or ""
    if MOTIF_EXCLUSION not in texte.split("\n"):
        prefixe = texte.rstrip("\n") + "\n" if texte.strip() else ""
        _ecrire(chemin, f"{prefixe}# {MARQUEUR_HOOK}\n{MOTIF_EXCLUSION}\n")


def _chemin_depot(depot: str) -> str:
    return depot if os.path.isabs(depot) else os.path.join(ECOSYSTEME, depot)


def installer_hooks(depots=None, cerveau=None, python=None, prechauffer: bool = True) -> list:
    """Installe pre-commit et post-commit (idempotent ; un hook étranger est sauvegardé puis chaîné)."""
    python = (python or sys.executable).replace("\\", "/")
    pont = os.path.abspath(__file__).replace("\\", "/")
    cerveau = (cerveau or cerveau_defaut() or "").replace("\\", "/") or None
    rapports = []
    for depot in depots or DEPOTS_DEFAUT:
        chemin = _chemin_depot(depot)
        git_dir, hooks = _dossiers_git(chemin) if os.path.isdir(chemin) else (None, None)
        if not git_dir:
            rapports.append({"depot": os.path.basename(chemin), "statut": "pas un dépôt git"})
            continue
        os.makedirs(hooks, exist_ok=True)
        for type_hook in ("pre-commit", "post-commit"):
            cible = os.path.join(hooks, type_hook)
            if os.path.exists(cible) and MARQUEUR_HOOK not in (_lire(cible)[0] or "") \
                    and not os.path.exists(cible + SUFFIXE_SAUVEGARDE):
                os.replace(cible, cible + SUFFIXE_SAUVEGARDE)
            with open(cible, "w", encoding="utf-8", newline="\n") as f:
                f.write(_contenu_hook(type_hook, python, pont, cerveau))
            os.chmod(cible, 0o755)
        _ajouter_exclusion(git_dir)
        rapport = {"depot": os.path.basename(chemin), "statut": "installé", "hooks": hooks}
        if prechauffer:
            with _module_sonde().Sonde(chemin) as s:
                rapport["index"] = s.rafraichir(inclure_notes=False)
        rapports.append(rapport)
    return rapports


def desinstaller_hooks(depots=None) -> list:
    """Retire les hooks du pont et restaure les hooks sauvegardés ; l'exclusion de l'index reste (inoffensive)."""
    rapports = []
    for depot in depots or DEPOTS_DEFAUT:
        chemin = _chemin_depot(depot)
        _, hooks = _dossiers_git(chemin) if os.path.isdir(chemin) else (None, None)
        if not hooks:
            rapports.append({"depot": os.path.basename(chemin), "statut": "pas un dépôt git"})
            continue
        for type_hook in ("pre-commit", "post-commit"):
            cible = os.path.join(hooks, type_hook)
            if os.path.exists(cible) and MARQUEUR_HOOK in (_lire(cible)[0] or ""):
                os.remove(cible)
                if os.path.exists(cible + SUFFIXE_SAUVEGARDE):
                    os.replace(cible + SUFFIXE_SAUVEGARDE, cible)
        rapports.append({"depot": os.path.basename(chemin), "statut": "désinstallé", "hooks": hooks})
    return rapports


def _option(argv: list, nom: str):
    return argv[argv.index(nom) + 1] if nom in argv and argv.index(nom) + 1 < len(argv) else None


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    _sortie_utf8()
    if "--pre-commit" in argv:
        return _hook_pre_commit(_option(argv, "--index"))
    if "--post-commit" in argv:
        return _hook_post_commit(_option(argv, "--cerveau"), _option(argv, "--index"))
    import argparse
    parseur = argparse.ArgumentParser(prog="python -m src.pont_obsidian_auto",
                                      description="Pont Obsidian automatique (v1.30) : hooks Git 0 token LLM.")
    action = parseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--installer-hooks", action="store_true", help="installe pre-commit et post-commit")
    action.add_argument("--desinstaller-hooks", action="store_true", help="retire les hooks du pont")
    parseur.add_argument("--depots", nargs="+", help=f"noms voisins ou chemins (défaut : {', '.join(DEPOTS_DEFAUT)})")
    parseur.add_argument("--cerveau", help="coffre Obsidian (défaut : Cerveau2 voisin ou $CERVEAU2_CHEMIN)")
    parseur.add_argument("--sans-prechauffage", action="store_true", help="n'indexe pas les dépôts à l'installation")
    args = parseur.parse_args(argv)
    if args.installer_hooks:
        rapports = installer_hooks(args.depots, args.cerveau, prechauffer=not args.sans_prechauffage)
    else:
        rapports = desinstaller_hooks(args.depots)
    for r in rapports:
        index = r.get("index")
        details = f", index {index['fichiers']} fichiers en {index['duree_ms']:.0f} ms" if index else ""
        print(f"{r['depot']} : {r['statut']}{details}")
    return 0 if all(r["statut"] in ("installé", "désinstallé") for r in rapports) else 1


if __name__ == "__main__":
    sys.exit(main())
