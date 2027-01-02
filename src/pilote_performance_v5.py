"""Pilote de performance (étape 139) : un seul banc pour tous les moteurs, un modèle de leurs durées, un rapport scellé.

* **Banc.** Chaque opération est mesurée à plusieurs tailles, sur la même entrée pour tous ses moteurs, et leurs résultats
  doivent être égaux.
* **Jumeau.** Pour chaque moteur, une droite ``durée = fixe + pente × taille`` est ajustée en erreur relative. Une taille est
  tenue à l'écart de l'ajustement : l'écart entre prévision et mesure sur cette taille est publié avec le modèle.
* **Pilote.** ``choisir`` rend le moteur que le jumeau prévoit le plus rapide à une taille donnée, et ``comparer`` signale ce
  qui a ralenti depuis un rapport précédent.
* **Rapport.** Mesures, empreintes des fichiers du Cycle XI et verdict, scellés en SHA-256. Le cap n'est attesté que si tous les
  moteurs attendus ont tourné, d'accord entre eux, sous les cibles de durée, et si les étapes sont cochées.

Limites assumées : le sceau SHA-256 montre qu'un rapport n'a pas été altéré après coup, pas qui l'a écrit ; pour cela, ``signer``
y ajoute la double signature de l'étape 135. Les durées valent pour une machine et un moment. Le total de 139 étapes est lu dans
le README : ce rapport ne contrôle par lui-même que les étapes 132 à 139, et ne rejoue pas la suite de tests.

Rapport : ``python -m src.pilote_performance_v5``, avec ``--ecrire`` pour l'enregistrer dans ``rapports/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import statistics
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

import numpy as np

from src import coffre_post_quantique as coffre
from src import essaim_zerocopy as essaim
from src import forge_mutation_z3 as forge
from src import hyper_parseur_documents as parseur
from src import mcp_rust_bridge as mcp
from src import memoire_temporelle_rapide as memoire
from src import routeur_predictif_zero_token as routeur
from src import synthese_regles_cegis_z3 as cegis

VERSION, ETAPES = "5.0.0", 139
RACINE = Path(__file__).resolve().parents[1]
RUST, PYTHON = "rust_natif", "python_miroir"
ATTESTE, NON_ATTESTE = "CAP_ATTESTE", "CAP_NON_ATTESTE"
REPETITIONS = (3, 200)
CIBLES_US = {"routage": 50.0}  # durée par unité de taille, à la plus grande taille mesurée
PREUVES = {
    132: ("rust_core/src/doc_hyper_parser.rs", "src/hyper_parseur_documents.py"),
    133: ("src/synthese_regles_cegis_z3.py",),
    134: ("rust_core/src/graphe_temporel_rust.rs", "src/memoire_temporelle_rapide.py"),
    135: ("rust_core/src/crypto_post_quantique.rs", "src/coffre_post_quantique.py"),
    136: ("src/routeur_predictif_zero_token.py",),
    137: ("src/forge_mutation_z3.py",),
    138: ("rust_core/src/bus_zerocopy_rust.rs", "src/essaim_zerocopy.py"),
    139: ("src/pilote_performance_v5.py",),
}


class ErreurPilote(ValueError):
    """Mesures insuffisantes, ou rapport altéré."""


class Banc(NamedTuple):
    """Opération à mesurer. Un moteur absent du poste vaut ``None`` ; ``tailles`` croît et en compte au moins trois."""

    nom: str
    famille: str
    tailles: tuple[int, ...]
    preparer: Callable[[int], Any]
    moteurs: Mapping[str, Callable[[Any], Any] | None]
    ranger: Callable[[Any], Any] = lambda _: None


def _memoires(souvenirs: int) -> dict[bool, Any]:
    vecteurs = np.random.default_rng(139).normal(size=(souvenirs, 64)).tolist()
    jumelles = {}
    for forcer in (False, True):
        jumelles[forcer] = memoire.MemoireTemporelleRapide(dimension=64, forcer_python=forcer)
        for rang, vecteur in enumerate(vecteurs):
            jumelles[forcer].memoriser(f"s{rang}", "", date=rang, theme=f"t{rang % 8}", vecteur=vecteur)
    return {**jumelles, "question": vecteurs[0]}


def bancs() -> tuple[Banc, ...]:
    """Les moteurs Rust, Z3, MCP, zéro-copie et post-quantique, sur des données de synthèse à graine fixe."""
    natif = memoire.MemoireTemporelleRapide().moteur == RUST
    alice, bruno = coffre.Identite.generer(), coffre.Identite.generer()
    guichet = routeur.RouteurZeroToken()
    guichet.certifier()
    demandes = ("quelle est la TVA de 1 200,50 € à 20 % ?", "échéance du 15/01/2027 à 30 jours",
                "le numéro SIREN 732829320 est-il bien valide ?", "rédige une lettre de relance")
    politique = cegis.cas_de_demonstration()[0]
    bus = {forcer: essaim.BusZeroCopie(forcer_python=forcer) for forcer in (False, True)}
    abonnes = {forcer: b.abonner("lot") for forcer, b in bus.items()}

    def sceller(forcer: bool) -> Callable[[bytes], bytes]:
        return lambda clair: coffre.ouvrir(coffre.sceller(clair, bruno.publique, alice, forcer_python=forcer), bruno, alice.publique,
                                           forcer_python=forcer)

    def echanger(forcer: bool) -> Callable[[np.ndarray], int]:
        def geste(montants: np.ndarray) -> int:
            bus[forcer].emettre("lot", {"montant": montants})
            return int(bus[forcer].recevoir(abonnes[forcer]).colonnes["montant"][-1])
        return geste

    return (
        Banc("analyse_document", "rust", (5, 25, 60, 150), parseur.document_exemple, {
            RUST: (lambda t: parseur.analyser_texte(t).blocs) if natif else None,
            PYTHON: lambda t: parseur.analyser_texte(t, forcer_python=True).blocs}),
        Banc("rappel_memoire", "rust", (100, 400, 1_000, 2_000), _memoires, {
            RUST: (lambda m: m[False].rappeler(m["question"], largeur=0, instant=10**9)) if natif else None,
            PYTHON: lambda m: m[True].rappeler(m["question"], largeur=0, instant=10**9)}),
        Banc("scellement", "post_quantique", (1 << 10, 1 << 17, 1 << 19, 1 << 20), lambda n: bytes(range(256)) * (n // 256), {
            RUST: sceller(False) if natif else None, "openssl": sceller(True)}),
        Banc("echange_lot", "zero_copie", (1_000, 10_000, 50_000, 200_000), np.arange, {
            RUST: echanger(False) if natif else None, PYTHON: echanger(True),
            "json": lambda m: json.loads(json.dumps(m.tolist()))[-1]}),
        Banc("routage", "routeur", (4, 20, 100, 200), lambda n: [demandes[i % 4] for i in range(n)], {
            "zero_token": lambda liste: [guichet.router(d).voie for d in liste]}),
        Banc("mutation_prouvee", "z3", (1, 2, 3, 4), range, {
            "z3": lambda tours: [forge.evaluer(*forge.REGLES_DEMO[0]).score for _ in tours]}),
        Banc("regle_apprise", "z3", (1, 2, 3, 4), range, {
            "z3": lambda tours: [str(cegis.MoteurReglesCegis(politique.variables).apprendre(specification=politique.specification).regle)
                                 for _ in tours]}),
        Banc("appel_mcp", "mcp", (10, 50, 200, 500), lambda n: (mcp.ClientMcpRust(), n), {
            RUST: (lambda c: [c[0].requete("ping") for _ in range(c[1])]) if mcp.chemin_binaire().is_file() else None},
            lambda c: c[0].fermer()),
    )


def mesurer_banc(banc: Banc, budget_s: float = 0.08) -> dict[str, Any]:
    """Durée médiane de chaque moteur à chaque taille, en microsecondes, moteurs alternés, et accord de leurs résultats."""
    gestes = {nom: geste for nom, geste in banc.moteurs.items() if geste is not None}
    mesures: dict[str, dict[int, float]] = {nom: {} for nom in gestes}
    accord = True
    for taille in banc.tailles if gestes else ():
        donnees = banc.preparer(taille)
        try:
            rendus = [geste(donnees) for geste in gestes.values()]  # premier tour : chauffe et comparaison
            accord = accord and all(rendu == rendus[0] for rendu in rendus)
            durees: dict[str, list[int]] = {nom: [] for nom in gestes}
            fin, tours = time.perf_counter() + budget_s, 0
            while tours < REPETITIONS[0] or (tours < REPETITIONS[1] and time.perf_counter() < fin):
                for nom, geste in gestes.items():
                    depart = time.perf_counter_ns()
                    geste(donnees)
                    durees[nom].append(time.perf_counter_ns() - depart)
                tours += 1
            for nom, valeurs in durees.items():
                mesures[nom][taille] = round(statistics.median(valeurs) / 1000, 2)
        finally:
            banc.ranger(donnees)
    return {"famille": banc.famille, "us": mesures, "resultats_egaux": accord,
            "absents": [nom for nom, geste in banc.moteurs.items() if geste is None]}


def ajuster(points: Mapping[int, float]) -> tuple[float, float]:
    """Part fixe et pente, toutes deux positives ou nulles, au moindre carré des erreurs relatives."""
    if len(points) < 2 or min(points.values()) <= 0:
        raise ErreurPilote("il faut au moins deux tailles et des durées positives")
    s0, sx, sxx, sy, sxy = (sum(f(n, t) / t**2 for n, t in points.items()) for f in (
        lambda n, t: 1, lambda n, t: n, lambda n, t: n * n, lambda n, t: t, lambda n, t: n * t))
    pente = (s0 * sxy - sx * sy) / (s0 * sxx - sx * sx)
    fixe = (sy - pente * sx) / s0
    if pente < 0:
        return sy / s0, 0.0
    return (fixe, pente) if fixe >= 0 else (0.0, sxy / sxx)


class JumeauPerformance:
    """Durées prévues, à partir des mesures d'un rapport."""

    def __init__(self, mesures: Mapping[str, Mapping[str, Any]]) -> None:
        self.droites: dict[str, dict[str, tuple[float, float]]] = {}
        self.controle: dict[str, dict[str, Any]] = {}
        for nom, mesure in mesures.items():
            series = {moteur: {int(n): t for n, t in serie.items()} for moteur, serie in mesure["us"].items() if len(serie) >= 3}
            if not series:
                continue
            ecartee = sorted(next(iter(series.values())))[-2]
            self.droites[nom] = {m: ajuster({n: t for n, t in s.items() if n != ecartee}) for m, s in series.items()}
            reel = {m: s[ecartee] for m, s in series.items()}
            self.controle[nom] = {
                "taille_ecartee": ecartee, "choisi": self.choisir(nom, ecartee), "plus_rapide_mesure": min(reel, key=reel.__getitem__),
                "erreur_pct": {m: round(100 * abs(self.predire(nom, m, ecartee) / t - 1), 1) for m, t in reel.items()}}

    def predire(self, operation: str, moteur: str, taille: int) -> float:
        """Durée prévue, en microsecondes."""
        fixe, pente = self.droites[operation][moteur]
        return fixe + pente * taille

    def choisir(self, operation: str, taille: int) -> str:
        """Moteur prévu le plus rapide à cette taille."""
        if operation not in self.droites:
            raise ErreurPilote(f"opération jamais mesurée : {operation}")
        return min(self.droites[operation], key=lambda moteur: self.predire(operation, moteur, taille))

    def bascules(self, operation: str) -> dict[str, int]:
        """Taille à partir de laquelle un moteur à part fixe plus lourde devient pourtant le meilleur des deux."""
        droites = sorted(self.droites[operation].items(), key=lambda d: d[1])
        return {f"{a} -> {b}": int((fb - fa) / (pa - pb)) + 1 for i, (a, (fa, pa)) in enumerate(droites)
                for b, (fb, pb) in droites[i + 1:] if pa > pb}


def _etapes(racine: Path) -> tuple[dict[str, Any], list[str]]:
    """Empreintes des fichiers du cycle, total déclaré, et ce qui manque pour attester le cap."""
    reserves, empreintes = [], []
    feuille, accueil = ((racine / nom).read_text(encoding="utf-8") if (racine / nom).is_file() else "" for nom in ("ROADMAP.md", "README.md"))
    for etape, chemins in PREUVES.items():
        for chemin in chemins:
            if (racine / chemin).is_file():  # fins de ligne ramenées à LF : Git les change selon le poste
                octets = (racine / chemin).read_bytes().replace(b"\r\n", b"\n")
                empreintes.append({"etape": etape, "sha256": hashlib.sha256(octets).hexdigest(), "fichier": chemin})
            else:
                reserves.append(f"étape {etape} : {chemin} absent")
        if f"- [x] {etape}. " not in feuille:
            reserves.append(f"étape {etape} : non cochée dans ROADMAP.md")
    badge = re.search(r"badge/roadmap-(\d+)%2F(\d+)", accueil)
    declare = "/".join(badge.groups()) if badge else "absent"
    # Le cap reste atteint quand d'autres étapes s'y ajoutent : le total déclaré peut le dépasser, pas retomber dessous.
    if not badge or badge[1] != badge[2] or int(badge[2]) < ETAPES:
        reserves.append(f"README : badge {declare} au lieu de {ETAPES}/{ETAPES}")
    return {"declarees_par_le_readme": declare, "controlees": sorted(PREUVES), "empreintes": empreintes}, reserves


def _sceau(rapport: Mapping[str, Any]) -> str:
    contenu = {cle: valeur for cle, valeur in rapport.items() if cle not in ("sceau", "signature")}
    texte = json.dumps(contenu, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(texte.encode()).hexdigest()


def etablir_rapport(liste: Sequence[Banc] | None = None, *, racine: Path = RACINE, budget_s: float = 0.08) -> dict[str, Any]:
    """Mesure tous les bancs, ajuste le jumeau et rend le rapport scellé, réserves comprises."""
    mesures = {banc.nom: mesurer_banc(banc, budget_s) for banc in (bancs() if liste is None else liste)}
    etapes, reserves = _etapes(racine)
    for nom, mesure in mesures.items():
        reserves += [f"{nom} : moteur {absent} absent" for absent in mesure["absents"]]
        if not mesure["resultats_egaux"]:
            reserves.append(f"{nom} : les moteurs ne rendent pas le même résultat")
        for moteur, serie in mesure["us"].items() if nom in CIBLES_US else ():
            unitaire = serie[max(serie)] / max(serie)
            if unitaire > CIBLES_US[nom]:
                reserves.append(f"{nom} : {unitaire:.1f} µs avec {moteur}, cible {CIBLES_US[nom]:g} µs")
    jumeau = JumeauPerformance(mesures)
    rapport = {
        "version": VERSION, "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "machine": {"python": platform.python_version(), "systeme": platform.system(), "fils": os.cpu_count()},
        "etapes": etapes, "mesures": mesures,
        "jumeau": {nom: {"droites_us": {m: [round(x, 6) for x in d] for m, d in droites.items()},
                         "bascules": jumeau.bascules(nom), **jumeau.controle[nom]} for nom, droites in jumeau.droites.items()},
        "verdict": NON_ATTESTE if reserves else ATTESTE, "reserves": reserves}
    rapport = json.loads(json.dumps(rapport))  # tailles en texte, comme à la relecture du fichier
    return {**rapport, "sceau": _sceau(rapport)}


def verifier_rapport(rapport: Mapping[str, Any], signataire: coffre.ClePublique | None = None) -> None:
    """Lève ``ErreurPilote`` si le rapport a changé depuis son scellement ou, avec ``signataire``, s'il n'est pas de lui."""
    if rapport.get("sceau") != _sceau(rapport):
        raise ErreurPilote("le rapport ne correspond pas à son sceau")
    if signataire is not None:
        try:
            authentique = coffre.verifier(rapport["sceau"].encode(), bytes.fromhex(rapport.get("signature", "")), signataire)
        except ValueError:
            authentique = False
        if not authentique:
            raise ErreurPilote("signature absente ou d'un autre auteur")


def signer(rapport: Mapping[str, Any], identite: coffre.Identite) -> dict[str, Any]:
    """Rapport accompagné de la double signature Ed25519 et ML-DSA-65 de son sceau."""
    verifier_rapport(rapport)
    return {**rapport, "signature": coffre.signer(rapport["sceau"].encode(), identite).hex()}


def comparer(rapport: Mapping[str, Any], reference: Mapping[str, Any], tolerance: float = 1.5) -> list[str]:
    """Mesures plus de ``tolerance`` fois plus lentes que dans le rapport de référence, à taille égale."""
    verifier_rapport(reference)
    lenteurs = []
    for nom, mesure in rapport["mesures"].items():
        for moteur, serie in mesure["us"].items():
            avant = reference["mesures"].get(nom, {}).get("us", {}).get(moteur, {})
            lenteurs += [f"{nom}, {moteur}, taille {n} : {avant[n]} -> {t} µs" for n, t in serie.items()
                         if n in avant and t > tolerance * avant[n]]
    return lenteurs


def en_markdown(rapport: Mapping[str, Any]) -> str:
    """Version lisible du rapport, avec son sceau."""
    lignes = [f"# Rapport de performance v{rapport['version']}", "",
              f"- Verdict : **{rapport['verdict']}**, étapes {rapport['etapes']['declarees_par_le_readme']}", f"- Date : {rapport['date']}",
              f"- Machine : {', '.join(f'{c} {v}' for c, v in rapport['machine'].items())}", f"- Sceau SHA-256 : `{rapport['sceau']}`",
              *(f"- Réserve : {reserve}" for reserve in rapport["reserves"]), "",
              "Durées médianes, tous moteurs sur la même entrée. L'erreur du jumeau est mesurée sur une taille tenue à l'écart.", "",
              "| Opération | Moteur | Taille | Durée (µs) | Erreur du jumeau |", "|---|---|---:|---:|---:|"]
    for nom, mesure in rapport["mesures"].items():
        for moteur, serie in mesure["us"].items():
            taille = max(serie, key=int)
            erreur = rapport["jumeau"].get(nom, {}).get("erreur_pct", {}).get(moteur, "-")
            lignes.append(f"| {nom} | {moteur} | {taille} | {serie[taille]:,.1f} | {erreur} % |".replace(",", " "))
    return "\n".join(lignes) + "\n"


def main(arguments: Sequence[str]) -> int:
    """Affiche le rapport ; code 1 si le cap n'est pas attesté."""
    sys.stdout.reconfigure(encoding="utf-8")
    rapport = etablir_rapport()
    if "--ecrire" in arguments:
        for nom, texte in (("rapport_performance_v5.json", json.dumps(rapport, ensure_ascii=False, indent=2) + "\n"),
                           ("RAPPORT_PERFORMANCE_V5.md", en_markdown(rapport))):
            (RACINE / "rapports" / nom).write_text(texte, encoding="utf-8", newline="\n")
    print(en_markdown(rapport))
    return 0 if rapport["verdict"] == ATTESTE else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
