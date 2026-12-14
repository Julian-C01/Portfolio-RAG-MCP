"""Livraison d'un réglage optimisé (v1.11) : branche isolée, portes réelles, rapport Obsidian.

Le répertoire de travail et la branche de base du dépôt ne sont jamais modifiés : tout se passe dans un
worktree temporaire hors dépôt. Seul parametres_rag.json est commité, localement (jamais de push), et
uniquement si toutes les portes passent. Un rapport Markdown est écrit dans tous les cas.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

FICHIER_JSON = "parametres_rag.json"
# Variables qui masqueraient le JSON livré, détourneraient les données évaluées ou abaisseraient les planchers.
VARIABLES_RETIREES = (
    "PARAMETRES_RAG_CHEMIN", "SEUIL_ABSTENTION_SIMILARITE", "SEUIL_ABSTENTION_CONFIANCE", "RERANKER_CASCADE",
    "CASCADE_SEUIL_MARGE", "CASCADE_CANDIDATS", "RERANKER", "RERANKER_LOT", "SEUILS_CI", "SEUIL_HIT3",
    "EVAL_DATASET", "EVAL_DATASET_AGENT", "EVAL_DATASET_GRAPHE", "DATA_DIR", "COLLECTION", "CHUNKING",
    "EMBEDDING_MODEL", "LEXIQUE_GRAPHE", "GRAPHE", "TEMPOREL", "DATE_JOUR", "CACHE_DB", "CACHE_FINOPS_DB",
    "TRACES_FICHIER", "TRACES_FINOPS_FICHIER",
)
VARIABLES_GIT = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR",
                 "GIT_NAMESPACE")
COMMANDES_STATIQUES = {
    "ruff": ["-m", "ruff", "check", "--output-format", "json", "--no-cache", "."],
    # -q : sans lui, la barre de progression de bandit peut polluer le JSON de la sortie standard.
    "bandit": ["-m", "bandit", "-r", ".", "-f", "json", "-q",
               "-x", "*/.venv*,*/modeles_locaux*,*/chroma_db*,*/.git/*,*/__pycache__*"],
}
EVALUATIONS = (  # arguments exacts de .github/workflows/ci-ia.yml
    ("éval hybride", ["eval_rag.py", "hybride"]),
    ("éval agent", ["eval_rag.py", "--strategie", "agent"]),
    ("éval graphe", ["eval_rag.py", "--graphe"]),
    ("éval temporelle", ["eval_rag.py", "--temporel"]),
)
DELAI_STATIQUE, DELAI_INDEXATION, DELAI_TEST, DELAI_EVAL, DELAI_GIT = 600, 900, 900, 1800, 300


@dataclass
class Porte:
    nom: str
    ok: bool
    detail: str


@dataclass
class Livraison:
    branche: str | None
    commit: str | None
    rapport: Path
    portes: list[Porte]
    livree: bool
    motif: str


class _Refus(Exception):
    """Livraison refusée pour un motif attendu, à écrire tel quel dans le rapport."""


def dossier_rapports_defaut(depot: Path) -> Path:
    return Path(depot).resolve().parent / "Cerveau2" / "0 INBOX" / "Laboratoire-IA"


# --------------------------------------------------------------------------- processus et git

def _tuer_arbre(processus):
    """Arrête le processus lancé ici et ses enfants (eux seuls)."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(processus.pid)], capture_output=True, check=False)
    processus.kill()
    processus.wait(timeout=30)


def _executer(commande, cwd, env, delai):
    """(code, stdout, stderr). Sorties dans des fichiers : un petit-enfant survivant ne bloque pas la lecture."""
    with tempfile.TemporaryFile() as sortie, tempfile.TemporaryFile() as erreurs:
        processus = subprocess.Popen(commande, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                     stdout=sortie, stderr=erreurs)
        try:
            code = processus.wait(timeout=delai)
        except BaseException:  # délai dépassé ou Ctrl+C
            _tuer_arbre(processus)
            raise
        textes = []
        for flux in (sortie, erreurs):
            flux.seek(0)
            textes.append(flux.read().decode("utf-8", errors="replace"))
    return code, textes[0], textes[1]


def _git(depot, *args, verifier=True):
    env = {k: v for k, v in os.environ.items() if k not in VARIABLES_GIT}
    env["GIT_TERMINAL_PROMPT"] = "0"
    r = subprocess.run(["git", "-C", str(depot), *args], env=env, capture_output=True, encoding="utf-8",
                       errors="replace", stdin=subprocess.DEVNULL, timeout=DELAI_GIT, check=False)
    if verifier and r.returncode:
        raise _Refus(f"git {args[0]} a échoué : {(r.stderr or r.stdout).strip()}")
    return r


def environnement_portes(worktree: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() not in VARIABLES_RETIREES + VARIABLES_GIT}
    env.update(CHROMA_DIR=str(Path(worktree) / "chroma_db"), PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
               PYTHONDONTWRITEBYTECODE="1", LANGSMITH_TRACING="false")
    return env


def _extrait(texte, lignes=15):
    return "\n".join(texte.strip().splitlines()[-lignes:])


# --------------------------------------------------------------------------- portes

def mesurer_statique(outil: str, worktree: Path, executer=None) -> Counter:
    """Signalements ruff ou bandit comptés par (fichier, règle). Toute anomalie lève : jamais un succès."""
    worktree = Path(worktree).resolve()
    code, sortie, erreurs = (executer or _executer)(
        [sys.executable, *COMMANDES_STATIQUES[outil]], worktree, environnement_portes(worktree), DELAI_STATIQUE)
    if code not in (0, 1):
        raise RuntimeError(f"{outil} : code de sortie {code}. {_extrait(erreurs or sortie, 5)}")
    try:
        donnees = json.loads(sortie)
        if outil == "ruff":
            if not isinstance(donnees, list):
                raise TypeError("liste attendue")
            signalements = [(s["filename"], s.get("code") or "syntaxe") for s in donnees]
        else:
            if donnees["errors"]:
                raise RuntimeError(f"bandit : fichiers non analysés : {donnees['errors']}")
            signalements = [(s["filename"], s["test_id"]) for s in donnees["results"]]
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise RuntimeError(f"{outil} : sortie illisible (outil absent ?). {e!r} {_extrait(erreurs, 5)}") from e
    compte = Counter()
    for fichier, regle in signalements:
        chemin = Path(fichier)
        if chemin.is_absolute() and chemin.resolve().is_relative_to(worktree):
            chemin = chemin.resolve().relative_to(worktree)
        compte[(chemin.as_posix(), regle)] += 1
    return compte


def porte_statique(outil: str, avant, worktree: Path, executer=None) -> Porte:
    """`avant` : Counter mesuré avant l'écriture du JSON, ou l'exception levée par cette mesure."""
    if isinstance(avant, Exception):
        return Porte(outil, False, f"mesure initiale impossible : {avant}")
    try:
        apres = mesurer_statique(outil, worktree, executer)
    except Exception as e:  # noqa: BLE001 : une porte ne doit jamais faire tomber la suite
        return Porte(outil, False, str(e))
    nouveaux = apres - avant
    bilan = f"{sum(avant.values())} signalement(s) avant, {sum(apres.values())} après, {sum(nouveaux.values())} nouveau(x)"
    if nouveaux:
        bilan += " : " + ", ".join(f"{f} {r} (+{n})" for (f, r), n in sorted(nouveaux.items())[:20])
    return Porte(outil, not nouveaux, bilan)


def _porte_commande(nom, arguments, delai):
    def lancer(worktree):
        code, sortie, erreurs = _executer([sys.executable, *arguments], worktree,
                                          environnement_portes(worktree), delai)
        if code == 0:
            return Porte(nom, True, "code 0")
        return Porte(nom, False, f"code {code}\n{_extrait(sortie + chr(10) + erreurs)}")

    return nom, lancer


def _portes_reelles(worktree: Path, avant: dict) -> list:
    tests = sorted(worktree.glob("tests/test_*.py")) + sorted(worktree.glob("test_*.py"))
    tests = [t.relative_to(worktree).as_posix() for t in tests if t.name != "test_fumee_prod.py"]
    portes = [(outil, lambda w, o=outil: porte_statique(o, avant[o], w)) for outil in COMMANDES_STATIQUES]
    portes.append(_porte_commande("indexation", ["indexeur.py"], DELAI_INDEXATION))
    portes += [_porte_commande(f"pytest {t}", ["-m", "pytest", "-q", "-p", "no:cacheprovider", t], DELAI_TEST)
               for t in tests]
    if not tests:
        portes.append(("pytest", lambda w: Porte("pytest", False, "aucun fichier de tests dans le worktree")))
    portes += [_porte_commande(nom, args, DELAI_EVAL) for nom, args in EVALUATIONS]
    return portes


def _passer(portes, worktree, resultats):
    """Exécute les portes dans l'ordre ; au premier échec, les suivantes sont notées non exécutées."""
    echec = None
    for nom, lancer in portes:
        if echec:
            resultats.append(Porte(nom, False, "non exécutée (porte précédente en échec)"))
            continue
        try:
            porte = lancer(worktree)
            if not isinstance(porte, Porte):
                porte = Porte(nom, False, "résultat de porte invalide")
        except Exception as e:  # noqa: BLE001 : une porte en erreur est un échec, pas une panne
            porte = Porte(nom, False, f"exception : {type(e).__name__} : {e}")
        resultats.append(porte)
        if porte.ok is not True:
            echec = nom
    if not resultats:
        raise _Refus("aucune porte exécutée")
    if echec:
        raise _Refus(f"porte en échec : {echec}")


# --------------------------------------------------------------------------- worktree

def _contenu_json(worktree: Path, meilleurs: dict) -> bytes:
    """Format canonique, sans importer parametres_rag ; les clés doivent déjà exister dans la base."""
    actuel = json.loads((worktree / FICHIER_JSON).read_text(encoding="utf-8"))
    nouveaux = {k: v for k, v in meilleurs.items() if k != "version"}
    inconnues = sorted(set(nouveaux) - set(actuel))
    if inconnues:
        raise _Refus(f"paramètres absents de {FICHIER_JSON} dans la base : {', '.join(inconnues)}")
    donnees = {"version": actuel.get("version", 1), **actuel, **nouveaux}
    return (json.dumps(donnees, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _nom_de_branche(depot, horodatage, prefixe="auto-opt"):
    nom, i = f"{prefixe}/{horodatage}", 1
    while _git(depot, "show-ref", "--verify", "--quiet", f"refs/heads/{nom}", verifier=False).returncode == 0:
        i += 1
        nom = f"{prefixe}/{horodatage}-{i}"
    return nom


def _forcer(fonction, chemin, _erreur):
    """Windows : les objets en lecture seule résistent à rmtree."""
    try:
        os.chmod(chemin, stat.S_IWRITE)
        fonction(chemin)
    except OSError:
        pass


def _nettoyer(depot, temporaire, branche, livree) -> list[str]:
    """Ne touche qu'au worktree et à la branche créés ici (pas de `git worktree prune` global)."""
    worktree, alertes = temporaire / "wt", []
    try:
        retrait = _git(depot, "worktree", "remove", "--force", str(worktree), verifier=False)
        shutil.rmtree(temporaire, onexc=_forcer)
        if retrait.returncode:  # dossier supprimé à la main : retirer son seul enregistrement
            _git(depot, "worktree", "remove", "--force", str(worktree), verifier=False)
        if temporaire.exists():
            alertes.append(f"dossier temporaire à supprimer à la main : {temporaire}")
        if not livree and _git(depot, "show-ref", "--verify", "--quiet", f"refs/heads/{branche}",
                               verifier=False).returncode == 0:
            _git(depot, "branch", "-D", branche)
    except Exception as e:  # noqa: BLE001 : le nettoyage doit aller au bout et signaler son échec
        alertes.append(f"nettoyage incomplet ({worktree}, branche {branche}) : {e}")
    return alertes


def _livrer_branche(resultat, depot, base, portes, etat, infos):
    racine = Path(_git(depot, "rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if racine != depot:
        raise _Refus(f"{depot} n'est pas la racine du dépôt ({racine})")
    sha_base = _git(depot, "rev-parse", "--verify", f"{base}^{{commit}}").stdout.strip()
    absents = [f for f in ("parametres_rag.py", FICHIER_JSON)
               if _git(depot, "cat-file", "-e", f"{sha_base}:{f}", verifier=False).returncode]
    if absents:
        raise _Refus(f"la base « {base} » ne contient pas {', '.join(absents)} : le réglage serait sans effet. "
                     "Commiter ces fichiers sur la base avant de relancer.")
    for cle in ("user.name", "user.email"):
        if not _git(depot, "config", "--get", cle, verifier=False).stdout.strip():
            raise _Refus(f"identité git absente ({cle}) : la configurer dans le dépôt, aucune n'est inventée")

    temporaire = Path(tempfile.mkdtemp(prefix="auto-opt-")).resolve()
    if temporaire.is_relative_to(depot):
        temporaire.rmdir()
        raise _Refus("le dossier temporaire du système est dans le dépôt")
    worktree = temporaire / "wt"
    branche = _nom_de_branche(depot, datetime.now().strftime("%Y%m%d-%H%M%S"))
    infos["branche_tentee"] = branche
    try:
        _git(depot, "worktree", "add", "-b", branche, str(worktree), sha_base)
        reelles = portes is None
        if reelles:
            avant = {}
            for outil in COMMANDES_STATIQUES:
                try:
                    avant[outil] = mesurer_statique(outil, worktree)
                except Exception as e:  # noqa: BLE001 : la mesure initiale est rapportée, pas levée
                    avant[outil] = e
        base_json = json.loads((worktree / FICHIER_JSON).read_text(encoding="utf-8"))
        infos["ecarts_base"] = sorted(k for k, v in resultat.parametres_reference.items()
                                      if k != "version" and k in base_json and base_json[k] != v)
        contenu = _contenu_json(worktree, resultat.meilleurs_parametres)
        (worktree / FICHIER_JSON).write_bytes(contenu)
        _passer(_portes_reelles(worktree, avant) if reelles else portes, worktree, etat.portes)

        if (worktree / FICHIER_JSON).read_bytes() != contenu:
            raise _Refus(f"{FICHIER_JSON} a été modifié pendant les portes")
        _git(worktree, "add", "--", FICHIER_JSON)
        if _git(worktree, "diff", "--cached", "--quiet", verifier=False).returncode == 0:
            raise _Refus("aucun changement par rapport à la base : rien à commiter")
        _git(worktree, "commit", "-m", f"auto-opt : réglage RAG (score {resultat.score_reference:.4f} -> "
                                       f"{resultat.score_meilleur:.4f})")
        sha = _git(worktree, "rev-parse", "HEAD").stdout.strip()
        parent = _git(worktree, "rev-parse", "HEAD^").stdout.strip()
        touches = _git(worktree, "diff", "--name-only", sha_base, sha).stdout.split()
        tete = _git(depot, "rev-parse", f"refs/heads/{branche}").stdout.strip()
        if parent != sha_base or touches != [FICHIER_JSON] or tete != sha:
            raise _Refus(f"commit inattendu (fichiers : {touches}) : branche abandonnée")
        etat.branche, etat.commit, etat.livree = branche, sha, True
        etat.motif = "toutes les portes sont passées"
    finally:
        infos["alertes"] = _nettoyer(depot, temporaire, branche, etat.livree)


# --------------------------------------------------------------------------- rapport

def _val(v):
    if isinstance(v, float):
        return f"{v:.4f}".rstrip("0").rstrip(".")
    return "—" if v is None else str(v).replace("|", "\\|").replace("\n", " ")


def _tableau(entetes, lignes):
    return ["| " + " | ".join(entetes) + " |", "|" + " --- |" * len(entetes),
            *("| " + " | ".join(_val(c) for c in ligne) + " |" for ligne in lignes), ""]


def _rediger(resultat, depot, base, etat, infos, date):
    ref, cand = resultat.mesures_reference, resultat.meilleures_mesures
    avant, apres = resultat.parametres_reference, resultat.meilleurs_parametres
    statut = "livré" if etat.livree else "non livré"
    lignes = [
        "---", "type: rapport-auto-opt", f"date: {date.isoformat(timespec='seconds')}",
        f"statut: {statut}", f"branche: {etat.branche or 'aucune'}", "tags: [laboratoire-ia, rag, auto-opt]",
        "---", "", f"# Optimisation du RAG : {statut}", "", f"**Motif :** {etat.motif}", "",
        f"Verdict de l'optimiseur : gain réel = {'oui' if resultat.gain_reel else 'non'} ({resultat.motif})", "",
        "## Paramètres", "",
        *_tableau(["Paramètre", "Avant", "Candidat"],
                  [(k, avant.get(k), apres.get(k)) for k in dict.fromkeys([*avant, *apres]) if k != "version"]),
        "## Mesures", "",
        *_tableau(["Mesure", "Avant", "Candidat"], [
            ("Hit@1 (%)", ref.hit1, cand.hit1), ("Hit@3 (%)", ref.hit3, cand.hit3), ("MRR", ref.mrr, cand.mrr),
            ("p50 (ms)", ref.p50_ms, cand.p50_ms),
            ("Hors base refusées", f"{ref.hors_base_refusees}/{ref.hors_base_total}",
             f"{cand.hors_base_refusees}/{cand.hors_base_total}"),
            ("Faux refus", f"{ref.faux_refus}/{ref.n}", f"{cand.faux_refus}/{cand.n}"),
            ("Score", resultat.score_reference, resultat.score_meilleur)]),
        (f"Essais : {resultat.essais}, dont {resultat.essais_faisables} faisables. "
         f"Durée de l'optimisation : {_val(float(resultat.duree_s))} s."), "",
        "## Juges aveugles", "",
    ]
    if resultat.juges:
        lignes += _tableau(["Jeu", "Verdict", "Référence", "Candidat"],
                           [(j.get("nom"), "OK" if j.get("ok") is True else "ÉCHEC", j.get("reference"),
                             j.get("candidat")) for j in resultat.juges])
    else:
        lignes += ["Aucun juge consulté.", ""]
    lignes += ["## Portes", ""]
    if etat.portes:
        lignes += _tableau(["Porte", "Verdict", "Détail"],
                           [(p.nom, "OK" if p.ok else "ÉCHEC", p.detail[-600:]) for p in etat.portes])
    else:
        lignes += ["Aucune porte exécutée.", ""]
    lignes += ["## Branche", ""]
    if etat.livree:
        lignes += [f"Branche `{etat.branche}`, commit `{etat.commit}` (local, rien n'a été poussé).", "",
                   "Examiner puis fusionner :", "", "```powershell",
                   f'git -C "{depot}" diff {base}...{etat.branche}',
                   f'git -C "{depot}" switch {base}',
                   f'git -C "{depot}" merge --no-ff {etat.branche}', "```", ""]
    else:
        tentee = infos.get("branche_tentee")
        lignes += [f"Aucune branche livrée{f' (`{tentee}` abandonnée)' if tentee else ''}.", ""]
    if infos.get("ecarts_base"):
        lignes += [(f"**Attention :** la base `{base}` diffère de la référence mesurée pour : "
                    f"{', '.join(infos['ecarts_base'])}. Les mesures « Avant » ne décrivent pas cette base."), ""]
    lignes += [f"**Attention :** {a}" for a in infos.get("alertes", [])]
    lignes += [
        "", "## Limites", "",
        (f"- Jeu de réglage petit ({ref.n} questions dans la base, {ref.hors_base_total} hors base) : un écart "
         "d'une question pèse lourd et le surapprentissage reste possible."),
        "- La latence p50 est bruitée (machine, charge, caches) : ne pas conclure sur un faible écart.",
        ("- Aucune garantie « 0 hallucination » : seules les contraintes d'abstention mesurées sont vérifiées, "
         "sur ces jeux-là."),
        "- ruff et bandit comparent avant et après l'écriture du seul JSON : ils n'auditent pas le code existant.",
        "- Les mesures viennent de l'optimiseur ; le code qu'il a utilisé peut différer de celui de la base.",
        "",
    ]
    return "\n".join(lignes)


def _ecrire_rapport(dossier, texte, date, prefixe="auto-opt") -> Path:
    dossier.mkdir(parents=True, exist_ok=True)
    nom, i = f"{prefixe}-{date:%Y%m%d-%H%M%S}", 1
    while True:
        chemin = dossier / f"{nom}{f'-{i}' if i > 1 else ''}.md"
        try:
            with chemin.open("x", encoding="utf-8", newline="\n") as f:
                f.write(texte)
            return chemin
        except FileExistsError:
            i += 1


# --------------------------------------------------------------------------- point d'entrée

def livrer(resultat, *, depot: Path, dossier_rapports: Path | None = None, base: str = "main",
           portes: list | None = None) -> Livraison:
    depot = Path(depot).resolve()
    dossier = Path(dossier_rapports) if dossier_rapports else dossier_rapports_defaut(depot)
    etat = Livraison(None, None, Path(), [], False, "")
    infos = {}
    try:
        try:
            if not resultat.gain_reel:
                raise _Refus(f"aucun gain réel : {resultat.motif}")
            recales = [str(j.get("nom")) for j in resultat.juges if j.get("ok") is not True]
            if recales:
                raise _Refus(f"juge(s) en échec : {', '.join(recales)}")
            _livrer_branche(resultat, depot, base, portes, etat, infos)
        except _Refus as e:
            etat.motif = str(e)
        except Exception as e:  # noqa: BLE001 : le rapport doit être écrit quelle que soit l'erreur
            etat.motif = f"échec de la livraison : {type(e).__name__} : {e}"
        except BaseException:
            etat.motif = etat.motif if etat.livree else "interrompu avant la fin"
            raise
    finally:  # le rapport est écrit même après Ctrl+C
        date = datetime.now()
        texte = _rediger(resultat, depot, base, etat, infos, date)
        try:
            etat.rapport = _ecrire_rapport(dossier, texte, date)
        except OSError as e:
            etat.rapport = _ecrire_rapport(Path(tempfile.gettempdir()) / "auto-opt-rapports", texte, date)
            etat.motif += f" ; rapport écrit hors du dossier prévu ({e})"
    if infos.get("alertes"):
        etat.motif += " ; " + " ; ".join(infos["alertes"])
    return etat
