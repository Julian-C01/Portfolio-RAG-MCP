"""Système immunitaire du code (v1.33) : chaque bug résolu devient un anticorps compact, 0 token LLM.

Un **anticorps** tient en moins de 150 tokens : `id`, `zone_code` (`chemin`, `chemin::symbole` ou `dossier/`),
`symptome`, `cause_racine`, `regle_or`, `test_associe` (+ `occurrences` et `vu`, date de dernière rencontre).
Il est distillé automatiquement à partir de :
- un **commit `fix`** (hook post-commit du pont Obsidian ; trailers facultatifs `Symptome:`, `Cause:`, `Regle:`,
  `Test:`, `Zone:` dans le corps du message), ou des N derniers commits (`--depuis-git N`) ;
- une **violation de contrat** v1.32 (`brancher_sur_contrats()` abonne le registre aux violations) ;
- un **échec de test** : `pytest -p src.systeme_immunitaire` (plugin), ou un rapport JUnit (`--junit`) ;
- une saisie explicite (`distiller_bug`, `--ajouter`).

Le registre vit dans Cerveau2 : `Systeme-Immunitaire/anticorps.json` (fait foi) et la fiche lisible
`Systeme-Immunitaire/00-Registre-Anticorps.md`, réécrits de façon atomique. Dossier : `$SYSTEME_IMMUNITAIRE_CHEMIN`,
sinon `<Cerveau2>/Systeme-Immunitaire` (`$CERVEAU2_CHEMIN` ou Cerveau2 voisin du dépôt). Un même symptôme sur la
même zone (chiffres neutralisés) garde le même `id` : il n'incrémente que `occurrences`.

La Sonde « Rayons X » (`extraire_sous_graphe_impact`) appelle `bloc_injection()` : les anticorps des fichiers
interrogés sont injectés dans le sous-graphe dès qu'un agent approche de la zone.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

from src.contrats_invariants import MODE_AUDIT, VerificateurInvariants, ajouter_ecouteur

RACINE_PROJET = Path(__file__).resolve().parents[1]
DOSSIER_IMMUNITAIRE = "Systeme-Immunitaire"
NOM_JSON = "anticorps.json"
NOM_REGISTRE = "00-Registre-Anticorps.md"
MAX_TOKENS_ANTICORPS = 150
LIMITE_INJECTION = 3
VERSION_REGISTRE = 1
CHAMPS = ("id", "zone_code", "symptome", "cause_racine", "regle_or", "test_associe")
_RE_FIX = re.compile(r"^(?:fix|hotfix|bugfix)(?:\([^)]*\))?!?:\s*(.+)$", re.I)
_RE_TRAILER = re.compile(r"^(symptome|symptôme|cause|regle|règle|test|zone)\s*:\s*(.+)$", re.I | re.M)
_RE_FRAME = re.compile(r"""^(?:\s*File\s+"(?P<f1>[^"]+)",\s+line\s+(?P<l1>\d+)|(?P<f2>[^\s:"]+\.py):(?P<l2>\d+):)""", re.M)
_RE_TEST = re.compile(r"(^|/)(tests?|__tests__|specs?)/|(^|/)(test_[^/]*|conftest\.py)$|_test\.py$")
_CODE = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".sql")
_journal = logging.getLogger("systeme_immunitaire")


def estimer_tokens(texte: str) -> int:
    """Même règle que la Sonde (4 caractères par token)."""
    return math.ceil(len(texte) / 4)


def dossier_defaut() -> Path:
    env = os.environ.get("SYSTEME_IMMUNITAIRE_CHEMIN")
    if env:
        return Path(env)
    cerveau = os.environ.get("CERVEAU2_CHEMIN")
    return (Path(cerveau) if cerveau else RACINE_PROJET.parent / "Cerveau2") / DOSSIER_IMMUNITAIRE


def normaliser_chemin(chemin: str) -> str:
    """Chemin en `/`, relatif au projet s'il est dedans, sans `./` de tête."""
    texte = str(chemin or "").strip().replace("\\", "/")
    if os.path.isabs(texte):
        try:
            relatif = os.path.relpath(texte, RACINE_PROJET).replace("\\", "/")
            texte = texte if relatif.startswith("..") else relatif
        except ValueError:
            pass
    while texte.startswith("./"):
        texte = texte[2:]
    return texte


def normaliser_zone(zone: str) -> str:
    fichier, sep, symbole = str(zone or "").partition("::")
    return normaliser_chemin(fichier) + (f"::{symbole.strip()}" if sep and symbole.strip() else "")


def _une_ligne(texte, n: int) -> str:
    texte = " ".join(str(texte or "").split())
    return texte if len(texte) <= n else texte[:n - 1].rstrip() + "…"


def _empreinte_symptome(symptome: str) -> str:
    texte = symptome.lower()
    texte = re.sub(r"0x[0-9a-f]+|[0-9a-f]{8,}", "#", texte)
    texte = re.sub(r"\d+(?:[.,]\d+)?", "#", texte)
    texte = re.sub(r"[\w:/\\.-]*(?:tmp|temp)[\w:/\\.-]*", "<tmp>", texte)
    return " ".join(texte.split())[:160]


def identifiant(zone_code: str, symptome: str) -> str:
    cle = f"{normaliser_zone(zone_code)}|{_empreinte_symptome(symptome)}"
    return "AC-" + hashlib.sha1(cle.encode("utf-8")).hexdigest()[:8]


@dataclass
class Anticorps:
    id: str
    zone_code: str
    symptome: str
    cause_racine: str
    regle_or: str
    test_associe: str = ""
    occurrences: int = 1
    vu: str = field(default_factory=lambda: date.today().isoformat())

    def en_dict(self) -> dict:
        return asdict(self)

    def json_compact(self) -> str:
        return json.dumps(self.en_dict(), ensure_ascii=False, separators=(",", ":"))

    def tokens(self) -> int:
        return estimer_tokens(self.json_compact())

    @property
    def fichier(self) -> str:
        return self.zone_code.partition("::")[0]

    @property
    def symbole(self) -> str:
        return self.zone_code.partition("::")[2]

    def ligne(self) -> str:
        test = f" · test : {self.test_associe}" if self.test_associe else ""
        vu = f" ×{self.occurrences}" if self.occurrences > 1 else ""
        return (f"- {self.id}{vu} [{self.zone_code}] symptôme : {self.symptome} · cause : {self.cause_racine}"
                f" · règle d'or : {self.regle_or}{test}")


INVARIANTS_ANTICORPS = (VerificateurInvariants("Anticorps", mode=MODE_AUDIT)
                        .regle("id AC-xxxxxxxx", lambda a: re.fullmatch(r"AC-[0-9a-f]{8}", a.id) is not None)
                        .non_vide("zone_code").non_vide("symptome").non_vide("cause_racine").non_vide("regle_or")
                        .borne("occurrences", 1, None)
                        .regle(f"< {MAX_TOKENS_ANTICORPS} tokens", lambda a: a.tokens() < MAX_TOKENS_ANTICORPS))

# Longueurs maximales de départ, puis réduction proportionnelle jusqu'à tenir sous 150 tokens.
_LONGUEURS = {"zone_code": 90, "symptome": 120, "cause_racine": 120, "regle_or": 120, "test_associe": 80}


def forger_anticorps(zone_code: str, symptome: str, cause_racine: str, regle_or: str,
                     test_associe: str = "") -> Anticorps:
    """Anticorps compact (< 150 tokens), identifiant stable dérivé de la zone et du symptôme."""
    brut = {"zone_code": normaliser_zone(zone_code), "symptome": symptome, "cause_racine": cause_racine,
            "regle_or": regle_or, "test_associe": normaliser_zone(test_associe) if test_associe else ""}
    if not brut["zone_code"] or not str(symptome or "").strip():
        raise ValueError("un anticorps exige une zone_code et un symptôme")
    ident = identifiant(brut["zone_code"], str(symptome))
    echelle = 1.0
    while True:
        champs = {k: _une_ligne(v, max(24, int(_LONGUEURS[k] * echelle))) for k, v in brut.items()}
        champs["cause_racine"] = champs["cause_racine"] or "non documentée"
        champs["regle_or"] = champs["regle_or"] or f"ne pas réintroduire : {champs['symptome']}"
        anticorps = Anticorps(ident, **champs)
        if anticorps.tokens() < MAX_TOKENS_ANTICORPS or echelle < 0.2:
            return anticorps
        echelle *= 0.85


# --------------------------------------------------------------------------------------------- registre

class RegistreImmunitaire:
    """`anticorps.json` + `00-Registre-Anticorps.md` dans un dossier Cerveau2 (créé à la première écriture)."""

    def __init__(self, dossier=None):
        self.dossier = Path(dossier) if dossier else dossier_defaut()
        self._cache: tuple | None = None  # (mtime_ns, taille, liste)

    @property
    def chemin_json(self) -> Path:
        return self.dossier / NOM_JSON

    @property
    def chemin_registre(self) -> Path:
        return self.dossier / NOM_REGISTRE

    def charger(self) -> list:
        try:
            etat = self.chemin_json.stat()
        except OSError:
            return []
        cle = (etat.st_mtime_ns, etat.st_size)
        if self._cache and self._cache[0] == cle:
            return list(self._cache[1])
        try:
            donnees = json.loads(self.chemin_json.read_text(encoding="utf-8"))
            bruts = donnees["anticorps"] if isinstance(donnees, dict) else donnees
        except (OSError, ValueError, KeyError, TypeError) as exc:
            _journal.error("registre d'anticorps illisible (%s) : %s", self.chemin_json, exc)
            return []
        liste = []
        for brut in bruts if isinstance(bruts, list) else []:
            try:
                anticorps = Anticorps(**{k: brut[k] for k in Anticorps.__dataclass_fields__ if k in brut})
            except TypeError:
                continue
            if not INVARIANTS_ANTICORPS.violations(anticorps):
                liste.append(anticorps)
        self._cache = (cle, liste)
        return list(liste)

    def obtenir(self, ident: str) -> Anticorps | None:
        return next((a for a in self.charger() if a.id == ident), None)

    def enregistrer(self, anticorps: Anticorps) -> Anticorps:
        """Ajoute l'anticorps, ou incrémente `occurrences` s'il est déjà connu (les textes d'origine sont gardés)."""
        violations = INVARIANTS_ANTICORPS.violations(anticorps)  # pas d'exiger() : aucun écouteur ne doit boucler
        if violations:
            raise ValueError("anticorps invalide : " + " ; ".join(v.detail for v in violations))
        liste = self.charger()
        existant = next((a for a in liste if a.id == anticorps.id), None)
        if existant:
            existant.occurrences += anticorps.occurrences
            existant.vu = max(existant.vu, anticorps.vu)
            existant.test_associe = existant.test_associe or anticorps.test_associe
            resultat = existant
        else:
            liste.append(anticorps)
            resultat = anticorps
        self._ecrire(liste)
        return resultat

    def initialiser(self) -> bool:
        """Crée `anticorps.json` et la fiche s'ils manquent (idempotent) ; True si des fichiers ont été créés."""
        if self.chemin_json.exists() and self.chemin_registre.exists():
            return False
        self._ecrire(self.charger())
        return True

    def oublier(self, ident: str) -> bool:
        liste = self.charger()
        reste = [a for a in liste if a.id != ident]
        if len(reste) == len(liste):
            return False
        self._ecrire(reste)
        return True

    def _ecrire(self, liste: list) -> None:
        self.dossier.mkdir(parents=True, exist_ok=True)
        if self.chemin_json.exists():
            try:
                json.loads(self.chemin_json.read_text(encoding="utf-8"))
            except (OSError, ValueError):  # on ne détruit jamais un registre corrompu : copie de sauvegarde
                self.chemin_json.replace(self.chemin_json.with_suffix(f".corrompu-{os.getpid()}.json"))
        liste = sorted(liste, key=lambda a: (a.fichier, a.id))
        contenu = json.dumps({"version": VERSION_REGISTRE, "anticorps": [a.en_dict() for a in liste]},
                             ensure_ascii=False, indent=1) + "\n"
        _ecrire_atomique(self.chemin_json, contenu)
        _ecrire_atomique(self.chemin_registre, rendre_registre(liste))
        self._cache = None

    # ------------------------------------------------------------------------------------- correspondance

    def pour_fichiers(self, chemins, symboles=(), limite: int | None = LIMITE_INJECTION) -> list:
        """Anticorps des fichiers interrogés : symbole visé d'abord, puis les plus fréquents et récents."""
        fichiers = {normaliser_chemin(c) for c in chemins if c}
        noms = {str(s).rsplit(".", 1)[-1] for s in symboles if s}
        trouves = [a for a in self.charger() if any(_couvre(a.fichier, f) for f in fichiers)]
        trouves.sort(key=lambda a: (not (a.symbole and a.symbole.rsplit(".", 1)[-1] in noms),
                                    -a.occurrences, _inverse(a.vu), a.id))
        return trouves[:limite] if limite else trouves

    def bloc_injection(self, chemins, symboles=(), budget_tokens: int = 300,
                       limite: int = LIMITE_INJECTION) -> str:
        """Bloc Markdown compact à joindre au sous-graphe, borné à `budget_tokens` ; vide si rien ne s'applique."""
        trouves = self.pour_fichiers(chemins, symboles, limite=None)
        if not trouves:
            return ""
        lignes = [f"## Anticorps · {len(trouves)} lié(s) à cette zone sensible (règles à respecter)"]
        total = estimer_tokens(lignes[0]) + 1
        for anticorps in trouves[:limite]:
            cout = estimer_tokens(anticorps.ligne()) + 1
            if total + cout > budget_tokens:
                break
            lignes.append(anticorps.ligne())
            total += cout
        if len(lignes) == 1:
            return ""
        omis = len(trouves) - (len(lignes) - 1)
        if omis and total + 12 <= budget_tokens:
            lignes.append(f"… {omis} autre(s) : {NOM_REGISTRE}")
        return "\n".join(lignes)


def _inverse(texte: str) -> tuple:
    return tuple(-ord(c) for c in texte)


def _couvre(zone_fichier: str, fichier: str) -> bool:
    if not zone_fichier:
        return False
    if zone_fichier == fichier:
        return True
    if zone_fichier.endswith("/"):
        return fichier.startswith(zone_fichier)
    return not os.path.splitext(zone_fichier)[1] and fichier.startswith(zone_fichier + "/")


def _ecrire_atomique(chemin: Path, texte: str) -> None:
    temporaire = chemin.with_name(f"{chemin.name}.{os.getpid()}.tmp")
    temporaire.write_text(texte, encoding="utf-8", newline="\n")
    os.replace(temporaire, chemin)


def rendre_registre(liste: list) -> str:
    """Fiche Obsidian lisible, regroupée par fichier ; `anticorps.json` fait foi."""
    aujourd_hui = date.today().isoformat()
    lignes = ["---", "type: registre-anticorps", f"maj: {aujourd_hui}", f"total: {len(liste)}",
              "tags: [systeme-immunitaire, anticorps]", "---", "", "# Registre des anticorps", "",
              "> Généré par `src/systeme_immunitaire.py` (v1.33) : ne pas éditer à la main, `anticorps.json` fait foi.",
              "> Chaque anticorps est injecté par la Sonde « Rayons X » quand un agent approche de sa zone.", ""]
    if not liste:
        lignes.append("_Aucun anticorps pour l'instant._")
    fichier_courant = None
    for a in liste:
        if a.fichier != fichier_courant:
            fichier_courant = a.fichier
            lignes += [f"## `{a.fichier}`", ""]
        lignes += [f"### {a.id} · {a.symptome}", "",
                   f"- **Zone** : `{a.zone_code}`",
                   f"- **Cause racine** : {a.cause_racine}",
                   f"- **Règle d'or** : {a.regle_or}",
                   f"- **Test associé** : {f'`{a.test_associe}`' if a.test_associe else '_à écrire_'}",
                   f"- **Occurrences** : {a.occurrences} · dernière vue {a.vu}", ""]
    return "\n".join(lignes).rstrip() + "\n"


# --------------------------------------------------------------------------------------------- distillation

def _registre(registre) -> RegistreImmunitaire:
    if isinstance(registre, RegistreImmunitaire):
        return registre
    return RegistreImmunitaire(registre)


def distiller_bug(zone_code: str, symptome: str, cause_racine: str, regle_or: str, test_associe: str = "",
                  registre=None) -> Anticorps:
    return _registre(registre).enregistrer(forger_anticorps(zone_code, symptome, cause_racine, regle_or,
                                                            test_associe))


def distiller_violation(violation, registre=None, test_associe: str = "") -> Anticorps:
    """Anticorps d'une `Violation` de contrat v1.32 (zone = fichier::fonction)."""
    symbole = violation.fonction.rsplit(".", 1)[-1] if violation.fichier else violation.fonction
    zone = f"{violation.fichier}::{symbole}" if violation.fichier else violation.fonction
    return distiller_bug(zone, f"contrat {violation.nature} violé : {violation.regle} ({violation.detail})",
                         f"{violation.nature} « {violation.regle} » non garantie par l'appelant de {symbole}",
                         f"valider « {violation.regle} » en amont de {symbole}, jamais en aval",
                         test_associe, registre)


def brancher_sur_contrats(registre=None):
    """Abonne le registre aux violations de contrat ; renvoie l'écouteur (pour `retirer_ecouteur`)."""
    cible = _registre(registre)

    def ecouteur(violation):
        distiller_violation(violation, cible)
    ajouter_ecouteur(ecouteur)
    return ecouteur


def _zone_depuis_traceback(texte: str, fichier_test: str) -> tuple:
    """(zone, cause) : la frame de code projet la plus profonde, sinon le test lui-même."""
    frames = []
    for m in _RE_FRAME.finditer(texte or ""):
        chemin = normaliser_chemin(m.group("f1") or m.group("f2"))
        frames.append((chemin, m.group("l1") or m.group("l2")))
    projet = [f for f in frames if not os.path.isabs(f[0]) and "site-packages" not in f[0]]
    code = [f for f in projet if not _RE_TEST.search(f[0])]
    if code:
        return code[-1][0], f"échec levé en {code[-1][0]}:{code[-1][1]}"
    if projet:
        return projet[-1][0], f"assertion en échec en {projet[-1][0]}:{projet[-1][1]}"
    return normaliser_chemin(fichier_test), "échec du test (pas de trace exploitable)"


def _symptome_depuis_traceback(texte: str, message: str = "") -> str:
    lignes_e = [l[1:].strip() for l in (texte or "").splitlines() if l.startswith("E ")]
    if lignes_e:
        return " ".join(lignes_e[:2])
    if message:
        return message
    dernieres = [l.strip() for l in (texte or "").splitlines() if l.strip()]
    return dernieres[-1] if dernieres else "échec sans message"


def distiller_echec_test(nodeid: str, traceback_texte: str = "", message: str = "", registre=None) -> Anticorps:
    fichier_test = nodeid.split("::", 1)[0]
    zone, cause = _zone_depuis_traceback(traceback_texte, fichier_test)
    symptome = _symptome_depuis_traceback(traceback_texte, message)
    return distiller_bug(zone, symptome, cause, f"{nodeid.rsplit('::', 1)[-1]} doit rester vert avant tout commit",
                         nodeid, registre)


def distiller_rapport_junit(chemin, registre=None) -> list:
    """Un anticorps par cas en échec ou en erreur d'un rapport JUnit XML (`pytest --junitxml`)."""
    cible, sortie = _registre(registre), []
    for cas in ET.parse(chemin).getroot().iter("testcase"):
        for defaut in list(cas.findall("failure")) + list(cas.findall("error")):
            classe = cas.get("classname", "")
            fichier = classe.replace(".", "/") + ".py" if classe else cas.get("file", "")
            nodeid = f"{normaliser_chemin(cas.get('file') or fichier)}::{cas.get('name', '?')}"
            sortie.append(distiller_echec_test(nodeid, defaut.text or "", defaut.get("message", ""), cible))
    return sortie


def _trailers(corps: str) -> dict:
    cles = {"symptome": "symptome", "symptôme": "symptome", "cause": "cause", "regle": "regle", "règle": "regle",
            "test": "test", "zone": "zone"}
    return {cles[m.group(1).lower()]: m.group(2).strip() for m in _RE_TRAILER.finditer(corps or "")}


def distiller_commit(info: dict, registre=None) -> Anticorps | None:
    """Anticorps d'un commit `fix(...)` (format `infos_commit` du pont Obsidian) ; None pour tout autre commit."""
    m = _RE_FIX.match(info.get("sujet", ""))
    if not m:
        return None
    t = _trailers(info.get("corps", ""))
    fichiers = sorted(info.get("fichiers", []), key=lambda f: -(f[1] + f[2]))
    code = [f[0] for f in fichiers if f[0].endswith(_CODE) and not _RE_TEST.search(f[0])]
    tests = [f[0] for f in fichiers if _RE_TEST.search(f[0]) and f[0].endswith(_CODE)]
    zone = t.get("zone") or (code[0] if code else (fichiers[0][0] if fichiers else ""))
    if not zone:
        return None
    libres = [l.strip() for l in (info.get("corps") or "").splitlines()
              if l.strip() and not _RE_TRAILER.match(l.strip()) and not l.lower().startswith("co-authored-by")]
    symptome = t.get("symptome") or m.group(1)
    cause = t.get("cause") or (libres[0] if libres else f"corrigée par le commit {info.get('court', '')}")
    regle = t.get("regle") or f"ne pas réintroduire : {symptome}"
    return distiller_bug(zone, symptome, cause, regle, t.get("test") or (tests[0] if tests else ""), registre)


def _commits_recents(racine, nombre: int) -> list:
    sortie = subprocess.run(["git", "-c", "core.quotePath=false", "log", f"-{int(nombre)}", "--numstat",
                             "--no-renames", "--no-merges", "--format=\x1e%H\x1f%h\x1f%s\x1f%b\x1f"],
                            cwd=racine, capture_output=True, check=False)
    infos = []
    for bloc in sortie.stdout.decode("utf-8", errors="replace").split("\x1e")[1:]:
        sha, court, sujet, corps, stats = (bloc.split("\x1f") + [""] * 5)[:5]
        fichiers = []
        for ligne in stats.strip().splitlines():
            morceaux = ligne.split("\t")
            if len(morceaux) == 3:
                fichiers.append((morceaux[2], int(morceaux[0]) if morceaux[0].isdigit() else 0,
                                 int(morceaux[1]) if morceaux[1].isdigit() else 0))
        infos.append({"sha": sha, "court": court, "sujet": sujet.strip(), "corps": corps.strip(),
                      "fichiers": fichiers})
    return infos


def distiller_historique(racine=".", nombre: int = 50, registre=None) -> list:
    """Rejoue la distillation sur les `nombre` derniers commits (idempotent : un fix déjà connu n'est pas recompté)."""
    cible = _registre(registre)
    connus, sortie = {a.id for a in cible.charger()}, []
    for info in reversed(_commits_recents(racine, nombre)):
        if not _RE_FIX.match(info["sujet"]):
            continue
        apercu = _apercu_commit(info)
        if apercu and apercu in connus:
            continue
        anticorps = distiller_commit(info, cible)
        if anticorps:
            connus.add(anticorps.id)
            sortie.append(anticorps)
    return sortie


def _apercu_commit(info: dict) -> str | None:
    """Identifiant que produirait `distiller_commit`, sans écrire."""
    m = _RE_FIX.match(info["sujet"])
    t = _trailers(info.get("corps", ""))
    code = [f[0] for f in sorted(info["fichiers"], key=lambda f: -(f[1] + f[2]))
            if f[0].endswith(_CODE) and not _RE_TEST.search(f[0])]
    zone = t.get("zone") or (code[0] if code else (info["fichiers"][0][0] if info["fichiers"] else ""))
    return identifiant(zone, t.get("symptome") or m.group(1)) if zone else None


def bloc_injection(chemins, symboles=(), budget_tokens: int = 300, dossier=None) -> str:
    """Point d'entrée de la Sonde ; un registre absent ou illisible ne bloque jamais le sous-graphe."""
    try:
        return RegistreImmunitaire(dossier).bloc_injection(chemins, symboles, budget_tokens)
    except Exception as exc:  # noqa: BLE001
        _journal.error("injection d'anticorps impossible : %s: %s", type(exc).__name__, exc)
        return ""


# --------------------------------------------------------------------------------------------- plugin pytest

def pytest_runtest_logreport(report):
    """Chargé par `pytest -p src.systeme_immunitaire` : chaque échec (phase call) devient un anticorps."""
    if report.failed and report.when == "call":
        try:
            anticorps = distiller_echec_test(report.nodeid, str(report.longrepr or ""))
            _journal.warning("anticorps %s distillé pour %s", anticorps.id, report.nodeid)
        except Exception as exc:  # noqa: BLE001 - le plugin ne doit jamais casser la session de tests
            _journal.error("distillation impossible pour %s : %s", report.nodeid, exc)


# --------------------------------------------------------------------------------------------- CLI

def main(argv=None) -> int:
    import argparse

    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(encoding="utf-8", errors="replace")
    parseur = argparse.ArgumentParser(prog="python -m src.systeme_immunitaire",
                                      description="Système immunitaire du code (v1.33) : anticorps < 150 tokens.")
    parseur.add_argument("--dossier", help=f"dossier du registre (défaut : {dossier_defaut()})")
    action = parseur.add_mutually_exclusive_group(required=True)
    action.add_argument("--initialiser", action="store_true", help="crée le registre vide s'il manque")
    action.add_argument("--lister", action="store_true", help="tous les anticorps (JSON compact)")
    action.add_argument("--zone", nargs="+", metavar="FICHIER", help="bloc d'injection pour ces fichiers")
    action.add_argument("--depuis-git", type=int, metavar="N", help="distille les commits fix des N derniers")
    action.add_argument("--junit", metavar="XML", help="distille un rapport JUnit")
    action.add_argument("--ajouter", nargs=5, metavar=("ZONE", "SYMPTOME", "CAUSE", "REGLE", "TEST"))
    parseur.add_argument("--racine", default=".", help="dépôt Git pour --depuis-git")
    args = parseur.parse_args(argv)
    registre = RegistreImmunitaire(args.dossier)
    if args.initialiser:
        cree = registre.initialiser()
        print(json.dumps({"cree": cree, "total": len(registre.charger()), "registre": str(registre.chemin_registre)},
                         ensure_ascii=False))
    elif args.lister:
        for a in registre.charger():
            print(a.json_compact())
    elif args.zone:
        print(registre.bloc_injection(args.zone) or "Aucun anticorps pour cette zone.")
    else:
        if args.depuis_git:
            nouveaux = distiller_historique(args.racine, args.depuis_git, registre)
        elif args.junit:
            nouveaux = distiller_rapport_junit(args.junit, registre)
        else:
            nouveaux = [distiller_bug(*args.ajouter, registre=registre)]
        print(json.dumps({"distilles": [a.id for a in nouveaux], "total": len(registre.charger()),
                          "registre": str(registre.chemin_registre)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
