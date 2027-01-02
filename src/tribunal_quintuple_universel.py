"""Tribunal quintuple universel (étape 143) : cinq juges relisent un projet, chacun sur son axe, sans se consulter.

Une relecture unique laisse passer ce qu'elle ne regarde pas : un contrôle métier ne voit pas la clé écrite en clair, un
audit de sécurité ne voit pas le bouton qui envoie un champ que le serveur ignore. Le tribunal fait relire le même projet
cinq fois. Chaque juge ne reçoit que le dossier, ne lit le verdict d'aucun autre, et cherche à réfuter.

1. METIER, logique métier : version, feuille de route et journal des versions disent la même chose, chaque étape cochée
   cite des fichiers présents, la documentation ne cite que des fichiers qui existent, et chaque nature d'anomalie des
   domaines du projet garde un remède en tout contexte.
2. Z3, preuves mathématiques : le graphe d'actions de ces domaines (étape 141) est prouvé par Z3, recoupé par
   énumération, et des graphes sabotés exprès sont bien réfutés. Un prouveur qui accepte tout ne prouve rien. Le graphe
   du dépôt est ensuite appliqué à l'état réel : remèdes admis pour le dernier commit, historique publié jamais réécrit.
3. ECRANS, cohérence entre écrans et actions : l'audit de l'étape 142 (routes, méthodes, champs, énumérations,
   permissions, constantes, modules, liens).
4. LIMITES, cas limites et pièges de terrain : source qui ne se lit pas, JSON invalide, marque de fusion oubliée, clé
   écrite deux fois dans un dictionnaire, fonction ou test défini deux fois, arbre de travail non synchronisé.
5. CONFORMITE, sécurité, conformité et traçabilité : secret en clair, fichier de secrets suivi, écoute hors de la boucle
   locale, appel dangereux, projet sans historique.

Un dossier peut joindre ses propres pièces à chaque passe (``pieces``), par exemple l'épreuve de terrain d'une
application. Verdict d'un juge : ACQUITTE, REJETE dès qu'une correction est exigée, SANS_OBJET s'il n'a rien trouvé à
examiner. Une réserve n'empêche pas l'acquittement ; elle reste écrite au rapport. La mention « 5/5 UNANIME » demande
cinq acquittements : un juge sans objet ne vote pas pour. Un examen qui plante vaut rejet, jamais acquittement.
Le domaine « depot » vaut pour tout dépôt Git et ne dit rien du métier d'un projet : le juge métier ne le compte pas, et
reste sans objet devant un projet qui n'a ni document de pilotage, ni domaine déclaré, ni pièce.

    python -m src.tribunal_quintuple_universel [dossier] [--domaine comptabilite]

Limites. Les juges lisent les sources ; ils n'exécutent le projet que par les pièces que le dossier leur confie. Le juge
Z3 prouve le graphe d'actions du domaine, pas que le code l'applique : ce lien revient aux pièces du dossier et aux tests
du projet. La recherche de secrets ne connaît que des formats de clés publiés. Un acquittement dit « rien trouvé sur ces
examens », jamais « aucun défaut ».
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import re
import subprocess  # nosec B404
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

from src import auditeur_surfaces_croisees as surfaces
from src import graphe_actions_exactes_z3 as graphe

VERSION = "5.4.0"
PASSES = ("METIER", "Z3", "ECRANS", "LIMITES", "CONFORMITE")
TITRES = {
    "METIER": "Logique métier",
    "Z3": "Preuves mathématiques Z3",
    "ECRANS": "Cohérence inter-écrans et actions",
    "LIMITES": "Cas limites et pièges de terrain",
    "CONFORMITE": "Sécurité, conformité et traçabilité",
}
ACQUITTE, REJETE, SANS_OBJET = "ACQUITTE", "REJETE", "SANS_OBJET"
GENERIQUE = "depot"  # domaine commun à tout dépôt Git
BLOQUANT, RESERVE = surfaces.BLOQUANT, surfaces.RESERVE
UNANIME = f"{len(PASSES)}/{len(PASSES)} UNANIME"
TEXTES = (
    ".py",
    ".json",
    ".md",
    ".html",
    ".js",
    ".mjs",
    ".ts",
    ".css",
    ".toml",
    ".yml",
    ".yaml",
    ".sql",
    ".ps1",
    ".sh",
    ".rs",
    ".txt",
)

Releve = Sequence[str]  # gravité, lieu, constat, exigence
Examen = tuple[int, list[Releve]]  # nombre d'examens menés, constats relevés

_VERSION_README = re.compile(r"badge/version-v?(\d+\.\d+\.\d+)|^# .*?\bv(\d+\.\d+\.\d+)\b", re.MULTILINE)
_VERSION_JOURNAL = re.compile(r"^## \[?v?(\d+\.\d+\.\d+)\]?", re.MULTILINE)
_BADGE_ROUTE = re.compile(r"roadmap-(\d+)%2F(\d+)")
_ETAPE = re.compile(r"^- \[([xX ])\] (?:Étapes? )?(\d+)(?: à (\d+))?\b[. ].*$", re.MULTILINE)
_DOMAINE = re.compile(r"^[\w-]+\.(?:com|org|net|io|fr|dev|ai|app)$")
_CHEMIN_CITE = re.compile(r"`([\w./-]+/[\w.-]+\.[a-z]{1,5})`")
_EST_TEST = re.compile(r"(^|/)(tests?|essais)/|(^|/)(test_[^/]*|conftest)\.py$")
_JSON_COMMENTE = re.compile(r"(^|/)(tsconfig[^/]*|jsconfig|devcontainer|settings|launch|tasks|extensions)\.json$")
_FICHIER_SECRET = re.compile(
    r"(^|/)\.env(\.(?!example|exemple|sample|template|modele)[^/.]+)*$|\.(pem|p12|pfx)$|(^|/)id_(rsa|ed25519|ecdsa)$"
)
_FACTICE = re.compile(r"x{4}|X{4}|\.{3}|exemple|example|votre|your|factice|dummy|0{8}", re.IGNORECASE)
# Les motifs sont écrits en deux morceaux : ce fichier ne doit pas passer lui-même pour une fuite.
_SECRETS = {
    "clé privée": re.compile("-----BEGIN [A-Z ]*PRIVATE" + " KEY-----"),
    "clé Anthropic": re.compile(r"\bsk-" + r"ant-[A-Za-z0-9_-]{24,}"),
    "clé OpenAI": re.compile(r"\bsk-" + r"(?:proj-)?[A-Za-z0-9]{40,}\b"),
    "jeton GitHub": re.compile(r"\bgh[pousr]" + r"_[A-Za-z0-9]{36,}"),
    "clé AWS": re.compile(r"\bAKIA" + r"[0-9A-Z]{16}\b"),
    "jeton Slack": re.compile(r"\bxox[baprs]" + r"-[A-Za-z0-9-]{20,}"),
    "clé Stripe": re.compile(r"\b[sr]k_live" + r"_[A-Za-z0-9]{20,}"),
    "clé Google": re.compile(r"\bAIza" + r"[0-9A-Za-z_-]{35}\b"),
}


class Constat(NamedTuple):
    """Ce qu'un juge relève. ``gravite`` : BLOQUANT, une correction est exigée ; RESERVE, elle est seulement écrite."""

    passe: str
    gravite: str
    lieu: str
    constat: str
    exigence: str


class Verdict(NamedTuple):
    """Verdict d'un juge. ``examens`` : ce qu'il a réellement examiné ; à zéro, il est sans objet."""

    passe: str
    titre: str
    verdict: str
    examens: int
    constats: tuple[Constat, ...]
    empreinte: str

    @property
    def corrections(self) -> tuple[Constat, ...]:
        return tuple(c for c in self.constats if c.gravite == BLOQUANT)

    @property
    def reserves(self) -> tuple[Constat, ...]:
        return tuple(c for c in self.constats if c.gravite == RESERVE)


class Dossier(NamedTuple):
    """Ce que le tribunal reçoit. ``pieces`` : par passe, des examens propres au projet, appelés avec le dossier."""

    nom: str
    racine: Path
    domaines: tuple[str, ...] = ("depot",)
    profil: surfaces.Profil | None = None
    pieces: Mapping[str, Sequence[Callable[[Dossier], Examen]]] | None = None


class Jugement(NamedTuple):
    """Les cinq verdicts d'un projet, l'état du dépôt au moment du jugement, et l'empreinte de l'ensemble."""

    projet: str
    verdicts: tuple[Verdict, ...]
    etat: Mapping[str, Any]
    empreinte: str

    @property
    def score(self) -> int:
        return sum(v.verdict == ACQUITTE for v in self.verdicts)

    @property
    def unanime(self) -> bool:
        return self.score == len(PASSES) == len(self.verdicts)

    @property
    def mention(self) -> str:
        return UNANIME if self.unanime else f"{self.score}/{len(PASSES)}"

    @property
    def corrections(self) -> tuple[Constat, ...]:
        return tuple(c for v in self.verdicts for c in v.corrections)

    @property
    def reserves(self) -> tuple[Constat, ...]:
        return tuple(c for v in self.verdicts for c in v.reserves)


def _sceau(objet: Any) -> str:
    return hashlib.sha256(json.dumps(objet, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def _nom(noeud: ast.AST | None) -> str:
    return noeud.attr if isinstance(noeud, ast.Attribute) else noeud.id if isinstance(noeud, ast.Name) else ""


def _lire(racine: Path, nom: str) -> str | None:
    chemin = racine / nom
    return chemin.read_text(encoding="utf-8", errors="replace") if chemin.is_file() else None


def _plages(numeros: Iterable[int]) -> str:
    """« 114 à 131, 140 » : des numéros regroupés en plages."""
    plages: list[list[int]] = []
    for n in sorted(set(numeros)):
        if plages and n == plages[-1][1] + 1:
            plages[-1][1] = n
        else:
            plages.append([n, n])
    return ", ".join(str(a) if a == b else f"{a} à {b}" for a, b in plages)


def _git(racine: Path, *arguments: str) -> str | None:
    """Sortie d'une commande Git de lecture, ou ``None`` si elle échoue (dossier hors dépôt, Git absent)."""
    try:
        # Commande fixe, arguments en liste, aucun shell.
        fait = subprocess.run(["git", "-C", str(racine), *arguments], capture_output=True, timeout=60, check=False)  # nosec B603 B607
    except (OSError, subprocess.SubprocessError):
        return None
    return fait.stdout.decode("utf-8", "replace") if fait.returncode == 0 else None


def etat_git(racine: Path) -> dict[str, Any]:
    """Dernier commit, entrées qui en diffèrent, avance et retard sur la branche amont. ``suivi`` faux : rien n'est suivi."""
    if not (_git(racine, "ls-files", "--", ".") or "").strip():
        return {"suivi": False}
    ecart = (_git(racine, "rev-list", "--left-right", "--count", "HEAD...@{u}") or "").split()
    return {
        "suivi": True,
        "tete": (_git(racine, "rev-parse", "--short=12", "HEAD") or "").strip(),
        "branche": (_git(racine, "rev-parse", "--abbrev-ref", "HEAD") or "").strip(),
        "modifies": len((_git(racine, "status", "--porcelain", "--", ".") or "").splitlines()),
        "avance": int(ecart[0]) if len(ecart) == 2 else None,
        "retard": int(ecart[1]) if len(ecart) == 2 else None,
    }


# --- Passe 1 : logique métier -----------------------------------------------------------------------------------------


def examiner_pilotage(racine: Path) -> Examen:
    """README, journal des versions et feuille de route disent-ils la même chose ? Seuls les documents présents comptent.

    Une ligne « Étapes 1 à 46 » vaut pour toute la plage. Une feuille de route peut commencer après l'étape 1 : les étapes
    qui précèdent sa première ligne sont tenues pour faites, et le total annoncé se compare au plus grand numéro écrit."""
    lisez, journal, route = (_lire(racine, nom) for nom in ("README.md", "CHANGELOG.md", "ROADMAP.md"))
    examens, constats = 0, []
    annoncee, derniere = (_VERSION_README.search(lisez or ""), _VERSION_JOURNAL.search(journal or ""))
    if annoncee and derniere:
        examens += 1
        version = annoncee.group(1) or annoncee.group(2)
        if version != derniere.group(1):
            constat = (
                f"le README annonce la version {version}, le journal des versions s'arrête à {derniere.group(1)}"
            )
            constats.append(
                (BLOQUANT, "README.md", constat, "aligner la version annoncée sur la dernière entrée du journal")
            )
    etapes = [
        (
            m.group(1) != " ",
            range(int(m.group(2)), int(m.group(3) or m.group(2)) + 1),
            m.group(),
            route.count("\n", 0, m.start()) + 1,
        )
        for m in _ETAPE.finditer(route or "")
    ]
    if etapes:
        examens += 1
        numeros = [numero for _, plage, _, _ in etapes for numero in plage]
        if doubles := {n for n in numeros if numeros.count(n) > 1}:
            constats.append(
                (
                    BLOQUANT,
                    "ROADMAP.md",
                    f"étapes écrites deux fois : {_plages(doubles)}",
                    "ne garder qu'une ligne par étape",
                )
            )
        if absentes := set(range(min(numeros), max(numeros) + 1)) - set(numeros):
            constats.append(
                (
                    BLOQUANT,
                    "ROADMAP.md",
                    f"la feuille de route saute les étapes {_plages(absentes)}",
                    "inscrire ces étapes",
                )
            )
        badge = _BADGE_ROUTE.search(lisez or "")
        if badge:
            examens += 1
            total = max(numeros)
            faites = total - len({numero for cochee, plage, _, _ in etapes if not cochee for numero in plage})
            if (int(badge.group(1)), int(badge.group(2))) != (faites, total):
                constat = f"le README annonce {badge.group(1)} étapes sur {badge.group(2)}, la feuille de route en compte {faites} sur {total}"
                constats.append((BLOQUANT, "README.md", constat, "aligner le badge et la feuille de route"))
        for cochee, plage, texte, ligne in etapes:
            for chemin in _CHEMIN_CITE.findall(texte) if cochee else ():
                examens += 1
                if not (racine / chemin).exists():
                    constat = f"l'étape {plage[0]}, cochée, cite « {chemin} », fichier absent"
                    constats.append(
                        (BLOQUANT, f"ROADMAP.md:{ligne}", constat, "livrer ce fichier, ou corriger la ligne")
                    )
    return examens, constats


def examiner_citations(racine: Path, documents: Sequence[str] = ("README.md", "CLAUDE.md")) -> Examen:
    """Les fichiers que la documentation cite entre accents graves existent-ils ? Absent : réserve, il peut naître à l'exécution."""
    examens, constats = 0, []
    for document in documents:
        for chemin in sorted(set(_CHEMIN_CITE.findall(_lire(racine, document) or ""))):
            if _DOMAINE.match(chemin.split("/")[0]):
                continue  # adresse, pas fichier
            examens += 1
            if not (racine / chemin).exists():
                exigence = "corriger la citation, ou dire que le fichier est produit à l'exécution"
                constats.append((RESERVE, document, f"« {chemin} » est cité, fichier absent", exigence))
    return examens, constats


def examiner_catalogue(domaines: Sequence[str]) -> Examen:
    """Lecture directe du graphe, sans solveur : chaque nature est bien formée et garde un remède dans tout contexte."""
    examens, constats = 0, []
    for domaine in domaines:
        natures = graphe.CATALOGUE.get(domaine)
        if not natures:
            examens += 1
            constat = f"domaine « {domaine} » inconnu du catalogue d'actions ({', '.join(graphe.CATALOGUE)})"
            constats.append((BLOQUANT, domaine, constat, "décrire ce domaine dans le graphe, ou corriger le dossier"))
        for code, n in (natures or {}).items():
            examens += 1
            try:
                graphe.verifier_definition(n)
            except graphe.ErreurGraphe as erreur:
                constats.append(
                    (BLOQUANT, f"{domaine}.{code}", f"définition invalide : {erreur}", "corriger la nature")
                )
                continue
            for contexte in graphe.contextes(n):
                if not graphe.remedes_admissibles(n, contexte):
                    cas = ", ".join(f"{v} = {valeur}" for v, valeur in sorted(contexte.items())) or "tout contexte"
                    constats.append(
                        (
                            BLOQUANT,
                            f"{domaine}.{code}",
                            f"{n.libelle} : aucun remède pour {cas}",
                            "ajouter le remède qui manque",
                        )
                    )
    return examens, constats


# --- Passe 2 : preuves mathématiques Z3 -------------------------------------------------------------------------------


def saboter(n: graphe.Nature) -> list[tuple[str, graphe.Nature]]:
    """Variantes fautives d'une nature : (propriété visée, nature sabotée). Seules celles que l'énumération dit fautives restent."""
    premier, correctifs = n.remedes[0], [r for r in n.remedes if r.issue == graphe.CORRIGE]

    def avec(*remplaces: graphe.Remede) -> tuple[graphe.Remede, ...]:
        nouveaux = {r.code: r for r in remplaces}
        return tuple(nouveaux.pop(r.code, r) for r in n.remedes) + tuple(nouveaux.values())

    candidats = [
        (
            "TRACE",
            n._replace(remedes=avec(premier._replace(preuves=frozenset(), laisse=frozenset(), effet=graphe.AUCUN))),
        )
    ]
    candidats.append(
        (
            "PREUVES_POSSIBLES",
            n._replace(remedes=avec(premier._replace(preuves=premier.preuves | {"preuve_introuvable"}))),
        )
    )
    candidats += [("COUVERTURE", n._replace(remedes=(r,), interdits=())) for r in n.remedes if r.si][:1]
    candidats += [
        ("INTERDITS", n._replace(remedes=avec(graphe.trouver(n, code)._replace(si=())))) for code, _ in n.interdits
    ][:1]
    if len(correctifs) >= 2:
        candidats.append(("EXCLUSIVITE", n._replace(remedes=avec(*(r._replace(si=()) for r in correctifs[:2])))))
    elif correctifs:
        jumeau = correctifs[0]._replace(code=correctifs[0].code + "_BIS", libelle=correctifs[0].libelle + " (bis)")
        candidats.append(("EXCLUSIVITE", n._replace(remedes=avec(jumeau))))
    return [(propriete, mutant) for propriete, mutant in candidats if not graphe.contre_epreuve(mutant)[propriete]]


def examiner_preuves(domaines: Sequence[str]) -> Examen:
    """Chaque nature est prouvée par Z3, recoupée par énumération, et ses variantes sabotées doivent être réfutées."""
    examens, constats = 0, []
    for domaine in domaines:
        if domaine not in graphe.CATALOGUE:
            examens += 1
            constats.append(
                (
                    BLOQUANT,
                    domaine,
                    f"aucun graphe à prouver pour le domaine « {domaine} »",
                    "décrire ce domaine dans le graphe",
                )
            )
        for code, n in graphe.CATALOGUE.get(domaine, {}).items():
            lieu, preuve, recoupe = f"{domaine}.{code}", graphe.prouver(n), graphe.contre_epreuve(n)
            examens += 2
            for propriete in graphe.PROPRIETES:
                prouvee = preuve.proprietes[propriete] == graphe.PROUVE
                if not prouvee:
                    fautif = next((c for c in preuve.contre_exemples if c.get("propriete") == propriete), {})
                    constat = f"{propriete} réfutée par Z3 : remède {fautif.get('remede')}, contexte {fautif.get('contexte')}"
                    constats.append((BLOQUANT, lieu, constat, "corriger le graphe d'actions"))
                if prouvee != recoupe[propriete]:
                    constat = f"{propriete} : Z3 et l'énumération ne rendent pas le même verdict"
                    constats.append(
                        (BLOQUANT, lieu, constat, "ne rien certifier tant que les deux méthodes divergent")
                    )
            for propriete, mutant in saboter(n):
                examens += 1
                try:
                    tenue = graphe.prouver(mutant).proprietes[propriete] == graphe.PROUVE
                except graphe.ErreurGraphe:
                    tenue = False  # refusé dès sa définition : le sabotage n'est pas passé
                if tenue:
                    constat = (
                        f"Z3 laisse passer un graphe saboté : {propriete} reste « prouvée » sur une variante fautive"
                    )
                    constats.append((BLOQUANT, lieu, constat, "ne plus se fier à cette preuve, réparer le prouveur"))
    return examens, constats


def examiner_depot(racine: Path, profondeur: int = 30) -> Examen:
    """Le graphe du dépôt appliqué à l'état réel : remèdes admis pour le dernier commit, historique publié jamais réécrit.

    Chaque état connu de la branche amont doit descendre du précédent ; sinon un commit publié a été réécrit, ce que le graphe
    interdit. Le fait ne se corrige plus : il vaut réserve. Hors dépôt, ou sans commit, l'examen est sans objet."""
    etat, nature = etat_git(racine), graphe.CATALOGUE.get(GENERIQUE, {}).get("COMMIT_ERRONE")
    if nature is None or not etat["suivi"] or not etat["tete"]:
        return 0, []
    contexte = {"etat_commit": "PUBLIE" if etat["avance"] == 0 else "LOCAL"}
    admis = {r.code for r in graphe.remedes_admissibles(nature, contexte)}
    interdits = {
        code for code, clause in nature.interdits if all(contexte.get(v) in valeurs for v, valeurs in clause.items())
    }
    examens, constats = 1, []
    if not admis or admis & interdits:
        constat = f"commit {contexte['etat_commit']} : remèdes admis {sorted(admis)}, interdits {sorted(interdits)}"
        constats.append((BLOQUANT, "git", constat, "corriger le graphe du dépôt"))
    etats = (_git(racine, "reflog", "show", "--format=%H", "@{u}") or "").split()[:profondeur]
    for recent, ancien in itertools.pairwise(etats):
        examens += 1
        if _git(racine, "merge-base", "--is-ancestor", ancien, recent) is None:
            constat = f"l'historique publié a été réécrit : {recent[:8]} ne descend pas de {ancien[:8]}"
            constats.append(
                (RESERVE, "git", constat, "ne plus réécrire un commit publié : le renverser par un commit inverse")
            )
    return examens, constats


# --- Passe 3 : cohérence inter-écrans ---------------------------------------------------------------------------------


def examiner_surfaces(racine: Path, profil: surfaces.Profil | None) -> Examen:
    """Audit de l'étape 142 : routes, appels, imports, commandes documentées et liens réellement examinés."""
    audit = surfaces.auditer(racine, profil)
    return sum(n for _, n in audit.mesures), [
        (e.gravite, e.lieu, f"[{e.axe}] {e.constat}", e.exigence) for e in audit.ecarts
    ]


# --- Passe 4 : cas limites et pièges de terrain -----------------------------------------------------------------------


def _marque_de_fusion(texte: str) -> bool:
    etape = 0
    for ligne in texte.splitlines() if "<<<<<<< " in texte else ():
        if etape == 0 and ligne.startswith("<<<<<<< "):
            etape = 1
        elif etape == 1 and ligne.rstrip() == "=======":
            etape = 2
        elif etape == 2 and ligne.startswith(">>>>>>> "):
            return True
    return False


def doublons(arbre: ast.AST, nom: str) -> list[Releve]:
    """Clé écrite deux fois dans un dictionnaire, fonction définie deux fois dans un même bloc : la première est perdue.

    Une fonction décorée n'est jugée que si c'est un test : un décorateur peut l'avoir enregistrée avant qu'elle soit masquée."""
    constats: list[Releve] = []
    for n in ast.walk(arbre):
        if isinstance(n, ast.Dict):
            vues: dict[tuple[str, Any], ast.AST] = {}
            for cle, valeur in zip(n.keys, n.values, strict=True):
                if not isinstance(cle, ast.Constant):
                    continue
                repere = (type(cle.value).__name__, cle.value)
                if repere in vues:
                    meme = ast.dump(vues[repere]) == ast.dump(valeur)
                    constat = f"clé {cle.value!r} écrite deux fois dans le même dictionnaire" + (
                        "" if meme else " : la première valeur est perdue"
                    )
                    constats.append(
                        (RESERVE if meme else BLOQUANT, f"{nom}:{cle.lineno}", constat, "ne garder qu'une entrée")
                    )
                vues[repere] = valeur
        elif isinstance(n, ast.Module | ast.ClassDef):
            definies: dict[str, int] = {}
            for enfant in n.body:
                if not isinstance(enfant, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                if enfant.decorator_list and not enfant.name.startswith("test_"):
                    continue
                if enfant.name in definies:
                    constat = f"« {enfant.name} » est défini deux fois (déjà ligne {definies[enfant.name]}) : la première définition ne s'exécute jamais"
                    constats.append(
                        (BLOQUANT, f"{nom}:{enfant.lineno}", constat, "renommer ou supprimer l'une des deux")
                    )
                definies[enfant.name] = enfant.lineno
    return constats


def examiner_sources(racine: Path) -> Examen:
    """Chaque fichier texte du projet se lit-il ? Python, JSON, marques de fusion, clés et définitions en double."""
    examens, constats = 0, []
    for nom in surfaces.fichiers_du_projet(racine, TEXTES):
        texte = _lire(racine, nom) or ""
        examens += 1
        if _marque_de_fusion(texte):
            constats.append(
                (
                    BLOQUANT,
                    nom,
                    "marque de fusion Git restée dans le fichier",
                    "résoudre le conflit et retirer les marques",
                )
            )
        if nom.endswith(".json") and not _JSON_COMMENTE.search(nom):
            try:
                json.loads(texte.lstrip("\ufeff"))
            except ValueError as erreur:
                constats.append((BLOQUANT, nom, f"JSON invalide : {erreur}", "corriger le fichier"))
        if nom.endswith(".py"):
            try:
                constats += doublons(ast.parse(texte), nom)
            except SyntaxError as erreur:
                constats.append(
                    (
                        BLOQUANT,
                        f"{nom}:{erreur.lineno}",
                        f"le module ne se lit pas : {erreur.msg}",
                        "corriger la syntaxe",
                    )
                )
    return examens, constats


def examiner_synchronisation(racine: Path) -> Examen:
    """L'arbre de travail est-il le dernier commit, et la branche est-elle à jour de son amont ? Hors dépôt : sans objet."""
    etat = etat_git(racine)
    if not etat["suivi"]:
        return 0, []
    constats = []
    if etat["modifies"]:
        constat = f"{etat['modifies']} entrées diffèrent du dernier commit ({etat['tete'] or 'aucun'}) : le verdict porte sur l'arbre de travail"
        constats.append((RESERVE, "git", constat, "committer, puis rejuger"))
    if etat["retard"]:
        constat = f"la branche {etat['branche']} a {etat['retard']} commits de retard sur son amont"
        constats.append((RESERVE, "git", constat, "se remettre à jour avant de certifier"))
    return 1, constats


# --- Passe 5 : sécurité, conformité, traçabilité ----------------------------------------------------------------------


def examiner_secrets(racine: Path) -> Examen:
    """Clés aux formats connus écrites en clair dans un fichier texte. Le constat dit le genre et le lieu, jamais la valeur."""
    examens, constats = 0, []
    for nom in surfaces.fichiers_du_projet(racine, TEXTES):
        texte = _lire(racine, nom) or ""
        examens += 1
        for genre, motif in _SECRETS.items():
            for trouve in motif.finditer(texte):
                if _FACTICE.search(trouve.group()) or len(set(trouve.group())) < 10:
                    continue  # valeur d'exemple : « sk-ant-xxxx… »
                lieu = f"{nom}:{texte.count(chr(10), 0, trouve.start()) + 1}"
                constats.append(
                    (BLOQUANT, lieu, f"{genre} écrite en clair", "révoquer cette clé, puis la sortir du dépôt")
                )
    return examens, constats


def examiner_expositions(racine: Path) -> Examen:
    """Dans le code hors tests : écoute sur toutes les interfaces et appels qui élargissent la surface d'attaque (réserves)."""
    examens, constats = 0, []

    def reserve(nom: str, noeud: ast.AST, constat: str, exigence: str) -> None:
        constats.append((RESERVE, f"{nom}:{noeud.lineno}", constat, exigence))

    for nom in surfaces.fichiers_du_projet(racine, (".py",)):
        if _EST_TEST.search(nom):
            continue
        try:
            arbre = ast.parse(_lire(racine, nom) or "")
        except SyntaxError:
            continue
        examens += 1
        for n in ast.walk(arbre):
            if isinstance(n, ast.Constant) and n.value == "0.0.0.0":  # nosec B104
                reserve(
                    nom,
                    n,
                    "adresse « 0.0.0.0 » : écoute sur toutes les interfaces",
                    "écouter sur 127.0.0.1, ou dire ce qui protège l'accès",
                )
            if not isinstance(n, ast.Call):
                continue
            appel, porteur = _nom(n.func), _nom(getattr(n.func, "value", None))
            options = {k.arg: k.value.value for k in n.keywords if isinstance(k.value, ast.Constant)}
            if (
                appel in ("eval", "exec")
                and isinstance(n.func, ast.Name)
                and n.args
                and not isinstance(n.args[0], ast.Constant)
            ):
                reserve(
                    nom, n, f"« {appel} » sur une expression construite", "remplacer par une lecture sans exécution"
                )
            if options.get("shell") is True or (appel, porteur) == ("system", "os"):
                reserve(nom, n, "commande confiée à un shell", "passer les arguments en liste, sans shell")
            if options.get("verify") is False:
                reserve(nom, n, "certificat TLS non vérifié (verify=False)", "laisser la vérification active")
            if appel in ("load", "loads") and porteur == "pickle":
                reserve(
                    nom,
                    n,
                    "désérialisation « pickle » : exécute ce qu'elle lit",
                    "lire un format de données, ou ne lire que ses propres fichiers",
                )
    return examens, constats


def examiner_tracabilite(racine: Path) -> Examen:
    """Le projet a-t-il un historique, publié, et sans fichier de secrets suivi ?"""
    etat = etat_git(racine)
    if not etat["suivi"]:
        constat = "aucun fichier du dossier n'est suivi par Git : ni historique ni auteur des modifications"
        return 1, [
            (RESERVE, "git", constat, "placer le projet sous gestion de version, ou tenir un journal des livraisons")
        ]
    constats = []
    for nom in (_git(racine, "ls-files", "--", ".") or "").splitlines():
        if _FICHIER_SECRET.search(nom.strip('"')):
            constats.append(
                (
                    BLOQUANT,
                    nom,
                    "fichier de secrets suivi par Git",
                    "le retirer du dépôt et révoquer ce qu'il contient",
                )
            )
    if etat["avance"] is None:
        constats.append(
            (
                RESERVE,
                "git",
                "la branche n'a pas de branche amont : rien n'est sauvegardé hors de ce poste",
                "publier la branche",
            )
        )
    elif etat["avance"]:
        constats.append(
            (
                RESERVE,
                "git",
                f"{etat['avance']} commits ne sont pas publiés sur la branche amont",
                "publier ces commits",
            )
        )
    return 2, constats


# --- Le tribunal ------------------------------------------------------------------------------------------------------


def _jouer(commande: Sequence[str], racine: Path, delai: float) -> Any:
    """Joue une commande du projet dans son dossier et lit le JSON qu'elle écrit sur sa sortie."""
    # Commande choisie par le dossier, arguments en liste, aucun shell.
    fait = subprocess.run(list(commande), cwd=racine, capture_output=True, timeout=delai, check=False)  # nosec B603
    if fait.returncode:
        raise RuntimeError(
            f"l'épreuve a rendu le code {fait.returncode} : {fait.stderr.decode('utf-8', 'replace').strip()[-300:]}"
        )
    return json.loads(fait.stdout.decode("utf-8"))


def _examen(rendu: Mapping[str, Any]) -> Examen:
    return int(rendu["examens"]), [tuple(map(str, constat)) for constat in rendu["constats"]]


def epreuve(commande: Sequence[str], delai: float = 900.0) -> Callable[[Dossier], Examen]:
    """Pièce jouée par une commande du projet, qui écrit ``{"examens": n, "constats": [[gravité, lieu, constat, exigence]]}``."""
    return lambda dossier: _examen(_jouer(commande, dossier.racine, delai))


def epreuve_par_passe(
    commande: Sequence[str], passes: Sequence[str], delai: float = 900.0
) -> dict[str, list[Callable[[Dossier], Examen]]]:
    """Une seule exécution pour plusieurs passes : la commande écrit ``{passe: {"examens": n, "constats": [...]}}``.

    Chaque passe citée doit figurer dans la réponse. Si la commande échoue, chacune de ces passes est rejetée."""
    rendus: dict[str, Any] = {}

    def piece(passe: str) -> Callable[[Dossier], Examen]:
        def examiner(dossier: Dossier) -> Examen:
            if not rendus:
                try:
                    rendus["rendu"] = _jouer(commande, dossier.racine, delai)
                except Exception as erreur:  # noqa: BLE001 - quelle que soit la panne, chaque passe citée la rejoue
                    rendus["erreur"] = erreur
            if "erreur" in rendus:
                raise rendus["erreur"]
            return _examen(rendus["rendu"][passe])

        return examiner

    return {passe: [piece(passe)] for passe in passes}


def _instruire(passe: str, dossier: Dossier, examens: Sequence[Callable[[], Examen]]) -> Verdict:
    """Mène les examens d'une passe, puis les pièces du dossier. Un examen qui plante devient une correction exigée."""
    total, constats = 0, []
    pieces = [lambda piece=piece: piece(dossier) for piece in (dossier.pieces or {}).get(passe, ())]
    for examen in (*examens, *pieces):
        try:
            menes, releves = examen()
        except Exception as erreur:  # noqa: BLE001 - un examen qui casse vaut rejet, jamais acquittement
            constat = f"examen interrompu : {type(erreur).__name__} : {erreur}"
            menes, releves = 1, [(BLOQUANT, dossier.nom, constat, "rendre l'examen possible, puis rejuger")]
        total += menes
        constats += [Constat(passe, *map(str, releve)) for releve in releves]
    constats = sorted(set(constats), key=lambda c: (c.gravite != BLOQUANT, c.lieu, c.constat))
    verdict = REJETE if any(c.gravite == BLOQUANT for c in constats) else ACQUITTE if total else SANS_OBJET
    return Verdict(
        passe,
        TITRES[passe],
        verdict,
        total,
        tuple(constats),
        _sceau([passe, verdict, total, [list(c) for c in constats]]),
    )


def juge_metier(dossier: Dossier) -> Verdict:
    racine = dossier.racine
    metiers = [d for d in dossier.domaines if d != GENERIQUE]
    return _instruire(
        "METIER",
        dossier,
        [lambda: examiner_pilotage(racine), lambda: examiner_citations(racine), lambda: examiner_catalogue(metiers)],
    )


def juge_z3(dossier: Dossier) -> Verdict:
    depot = [lambda: examiner_depot(dossier.racine)] if GENERIQUE in dossier.domaines else []
    return _instruire("Z3", dossier, [lambda: examiner_preuves(dossier.domaines), *depot])


def juge_ecrans(dossier: Dossier) -> Verdict:
    return _instruire("ECRANS", dossier, [lambda: examiner_surfaces(dossier.racine, dossier.profil)])


def juge_limites(dossier: Dossier) -> Verdict:
    return _instruire(
        "LIMITES",
        dossier,
        [lambda: examiner_sources(dossier.racine), lambda: examiner_synchronisation(dossier.racine)],
    )


def juge_conformite(dossier: Dossier) -> Verdict:
    racine = dossier.racine
    return _instruire(
        "CONFORMITE",
        dossier,
        [
            lambda: examiner_secrets(racine),
            lambda: examiner_expositions(racine),
            lambda: examiner_tracabilite(racine),
        ],
    )


JUGES: dict[str, Callable[[Dossier], Verdict]] = {
    "METIER": juge_metier,
    "Z3": juge_z3,
    "ECRANS": juge_ecrans,
    "LIMITES": juge_limites,
    "CONFORMITE": juge_conformite,
}


def juger(dossier: Dossier) -> Jugement:
    """Les cinq passes, dans l'ordre, chacune sur le seul dossier."""
    dossier = dossier._replace(racine=Path(dossier.racine))
    verdicts, etat = tuple(JUGES[passe](dossier) for passe in PASSES), etat_git(dossier.racine)
    return Jugement(dossier.nom, verdicts, etat, _sceau([dossier.nom, etat, [v.empreinte for v in verdicts]]))


def rapport(jugement: Jugement, reserves_max: int = 40) -> str:
    """Rapport en Markdown : verdict par passe, puis les corrections exigées et les réserves, avec leur lieu."""
    etat = jugement.etat
    if etat.get("suivi"):
        depot = f"commit {etat['tete'] or 'aucun'}, {etat['modifies']} entrées modifiées"
    else:
        depot = "dossier hors gestion de version"
    lignes = [
        f"## {jugement.projet} : {jugement.mention}",
        "",
        f"État : {depot}. Empreinte : `{jugement.empreinte[:16]}`.",
        "",
    ]
    lignes += ["| Passe | Verdict | Examens | Corrections | Réserves |", "|---|---|---:|---:|---:|"]
    lignes += [
        f"| {v.titre} | {v.verdict} | {v.examens} | {len(v.corrections)} | {len(v.reserves)} |"
        for v in jugement.verdicts
    ]
    for titre, constats in (
        ("Corrections exigées", jugement.corrections),
        ("Réserves", jugement.reserves[:reserves_max]),
    ):
        if constats:
            lignes += ["", f"### {titre}", ""]
            lignes += [f"- [{c.passe}] `{c.lieu}` : {c.constat}. Exigence : {c.exigence}." for c in constats]
    if len(jugement.reserves) > reserves_max:
        lignes.append(f"- … et {len(jugement.reserves) - reserves_max} autres réserves.")
    return "\n".join(lignes) + "\n"


def main(arguments: Sequence[str]) -> int:
    """Juge le dossier donné (ou le dossier courant) ; code 0 si les cinq juges acquittent."""
    sys.stdout.reconfigure(encoding="utf-8")
    arguments = list(arguments)
    domaines = tuple(arguments[i + 1] for i, a in enumerate(arguments[:-1]) if a == "--domaine") or ("depot",)
    libres = [a for i, a in enumerate(arguments) if a != "--domaine" and (i == 0 or arguments[i - 1] != "--domaine")]
    racine = Path(libres[0]) if libres else Path.cwd()
    jugement = juger(Dossier(racine.resolve().name, racine, domaines))
    print(rapport(jugement))
    return 0 if jugement.unanime else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
