"""Réacteur quantitatif et stress-test Rust (v1.84, étape 95), troisième étape du Cycle IV.

Une stratégie est jugée avant tout déploiement en démonstration. Un agent la mesure, un autre l'attaque, Z3 contrôle les
limites, un tribunal décide, et le verdict est scellé.

Les données
-----------
`rendements` : rendements **journaliers** de la stratégie, en fraction du capital (0.01 = +1 %). Un rendement par trade
fausserait le coupe-circuit, qui se lit au jour.

Le parcours (`deliberer_deploiement_quant`)
-------------------------------------------
1. Analyste Quant : bootstrap du Sharpe, Monte-Carlo du repli et DSR par `noyau_rust_hybride`, ou par son repli Python,
   qui rend les mêmes nombres. Dans un régime tendu, la série est d'abord dilatée (`REGIMES`).
2. Avocat du Diable : écarts à la moyenne multipliés par trois, coupe-circuit supposé en panne (une ouverture en gap le
   traverse). Il donne aussi la volatilité à partir de laquelle le pire jour connu franchit la limite.
3. Z3 : quatre axiomes, un à un puis ensemble.
4. Tribunal délibératif (étape 79) : il part de l'approbation et la défend contre les mêmes limites, le choc et la
   taille de l'échantillon.
5. La décision est la plus sévère de celles des règles et du tribunal. Un désaccord interdit l'approbation.

Les verdicts
------------
- REJET_CONSTITUTIONNEL : un fait constaté viole une limite (perte d'un jour au-delà de 2,5 %, exposition au-delà de
  15 %).
- QUARANTAINE_PREVENTIVE : une estimation ne suffit pas (DSR, repli P99, choc, échantillon), ou une mesure manque.
- APPROUVE_DEMO : tout est prouvé. L'accord vaut pour un compte de démonstration, jamais pour de l'argent réel.

Deux informations que les rendements ne contiennent pas
-------------------------------------------------------
- `nb_essais` : combien de variantes ont été essayées avant de retenir celle-ci. Sans lui, le DSR ne peut pas voir le
  surapprentissage. Non déclaré, il vaut `ESSAIS_PRUDENTS`, et le verdict le dit.
- `expositions` : part du capital par actif. Non déclarées, le plafond devient une condition de l'accord, inscrite au
  verdict (`exposition_source` = PRESCRITE) : rien n'a été contrôlé, c'est à l'exécution de l'appliquer.

Le sceau
--------
`empreinte` (SHA-256) ne dépend que des entrées et des résultats : même stratégie, même graine, même empreinte, en Rust
comme en Python. `signature` (HMAC-SHA256) lie cette empreinte à la trace W3C ; elle change donc à chaque passage.

Limites
-------
- Z3 prouve que les nombres mesurés respectent les limites, pas que l'avenir ressemblera au passé.
- Les tirages sont indépendants : les grappes de volatilité et les séries de pertes liées sont sous-estimées.
- Le choc garde la moyenne de la stratégie. Un krach qui en supprime aussi l'avantage serait pire.
- Le repli P99 est simulé sur un horizon égal à la longueur de la série.
- HMAC est symétrique : qui détient la clé peut fabriquer un verdict.

Démonstration, sur séries synthétiques : `python -m src.stress_test_quant_essaim [--json]`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import numbers
import random
import secrets
import statistics
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path

import numpy as np
import z3

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:
    sys.path.insert(0, str(RACINE_PROJET))

from src import noyau_rust_hybride as noyau
from src import traceur_decisions_agent as tda
from src import tribunal_agents_deliberatifs as tad

VERSION, SCHEMA = "1.84", "usine-gnj/stress-test-quant/1"
# Par gravité croissante
STATUTS = APPROUVE, QUARANTAINE, REJET = ("APPROUVE_DEMO", "QUARANTAINE_PREVENTIVE", "REJET_CONSTITUTIONNEL")
PROUVE, REFUTE, INDECIS = "PROUVE", "REFUTE", "INDECIS"
DECLAREE, PRESCRITE = "DECLAREE", "PRESCRITE"

SEUIL_DSR, LIMITE_JOUR, EXPO_MAX, LIMITE_DD_P99 = 0.95, 0.025, 0.15, 0.10
CHOC_VOLATILITE, LIMITE_DD_CHOC = 3.0, 0.30
OBSERVATIONS_MIN, ESSAIS_PRUDENTS, TIRAGES, GRAINE = 20, 10, 100_000, 42
REGIMES = {"normal": 1.0, "volatil": 2.0, "cygne_noir": CHOC_VOLATILITE}  # facteur appliqué aux écarts à la moyenne
DELAI_Z3_MS = 2_000

AXIOMES = {  # axiome : (mesure, sens de la limite, constaté sur les données ?)
    "PLANCHER_DSR": ("dsr", ">=", False),
    "COUPE_CIRCUIT_JOURNALIER": ("perte_journaliere_max", "<=", True),
    "PLAFOND_EXPOSITION": ("exposition_max_actif", "<=", True),
    "DRAWDOWN_P99_BORNE": ("drawdown_p99", "<=", False),
}


class ErreurStressTest(ValueError):
    """Entrée refusée."""


def _exiger(condition, detail: str) -> None:
    if not condition:
        raise ErreurStressTest(detail)


def _canonique(objet) -> str:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha256(donnees: str | bytes) -> str:
    return hashlib.sha256(donnees.encode() if isinstance(donnees, str) else donnees).hexdigest()


def _ms(depart_ns: int) -> float:
    return (time.perf_counter_ns() - depart_ns) / 1e6


def _est_nombre(valeur) -> bool:
    return isinstance(valeur, numbers.Real) and not isinstance(valeur, bool) and math.isfinite(valeur)


def _exact(valeur) -> Fraction:
    """La fraction que le nombre affiche : 0.025 vaut un quarantième, pas son arrondi binaire."""
    return Fraction(repr(float(valeur)))


def _serie(rendements) -> np.ndarray:
    _exiger(not isinstance(rendements, (str, bytes, Mapping)), "rendements : liste de nombres attendue")
    try:
        serie = np.asarray(list(rendements), dtype=object)
    except TypeError:
        raise ErreurStressTest("rendements : liste de nombres attendue") from None
    _exiger(serie.ndim == 1 and len(serie) >= 2, "rendements : deux valeurs au moins, sur une dimension")
    _exiger(all(map(_est_nombre, serie)), "rendements : nombres finis attendus")
    return serie.astype(np.float64)


def appliquer_choc(rendements, facteur: float) -> np.ndarray:
    """Écarts à la moyenne multipliés par `facteur` ; la moyenne ne bouge pas. Une perte ne dépasse pas le capital."""
    serie = _serie(rendements)
    _exiger(_est_nombre(facteur) and facteur >= 1.0, "facteur de choc : nombre d'au moins 1 attendu")
    if facteur == 1.0:
        return serie
    moyenne = float(serie.mean())
    return np.maximum(moyenne + facteur * (serie - moyenne), -1.0)


def perte_journaliere_max(serie: np.ndarray) -> float:
    """Pire perte d'un jour, en positif ; 0 si aucun jour ne perd."""
    return max(0.0, -float(serie.min()))


def volatilite_de_rupture(serie: np.ndarray, limite: float = LIMITE_JOUR) -> float | None:
    """Facteur de volatilité où le pire jour connu atteint la limite ; None si aucun facteur n'y mène."""
    moyenne, pire = float(serie.mean()), float(serie.min())
    return (limite + moyenne) / (moyenne - pire) if moyenne > pire and limite + moyenne > 0 else None


def _trace_integre(trace: tda.Trace) -> bool:
    """Preuve Z3 du seul fragment tenu ici : le parent d'un appelant distant n'y est pas, et n'a pas à y être."""
    spans = tuple(replace(s, parent_span_id=None, distant=False) if s.distant else s for s in trace.spans)
    return tda.verifier_integrite_trace_z3(replace(trace, spans=spans)).valide


@dataclass(frozen=True)
class VerdictQuant:
    """Le verdict. `corps` : JSON canonique scellé. Le reste (trace, durées, moteur) l'accompagne sans y entrer."""

    corps: str
    empreinte: str
    signature: str
    trace: tda.Trace
    traceparent: str
    moteur: str
    latences_ms: Mapping

    @property
    def details(self) -> dict:
        return json.loads(self.corps)

    @property
    def statut(self) -> str:
        return self.details["statut"]

    @property
    def motifs(self) -> list:
        return self.details["motifs"]

    @property
    def approuvee(self) -> bool:
        return self.statut == APPROUVE

    @property
    def trace_id(self) -> str:
        return self.trace.trace_id

    def vers_dict(self) -> dict:
        return {**self.details, "empreinte": self.empreinte, "signature": self.signature, "trace_id": self.trace_id,
                "traceparent": self.traceparent, "moteur": self.moteur, "latences_ms": dict(self.latences_ms)}


class AnalysteQuant:
    """Mesure la stratégie telle quelle. Ne conclut pas."""

    def __init__(self, reacteur: ReacteurQuantitatifEssaim):
        self.reacteur = reacteur

    def analyser(self, serie: np.ndarray, nb_essais: int, exposition: float) -> dict:
        simulation = self.reacteur.simuler_stress_test_rust(
            serie, self.reacteur.n_tirages, self.reacteur.graine, nb_essais=nb_essais)
        return {"simulation": simulation, "metriques": {
            "dsr": simulation["dsr"]["dsr"], "perte_journaliere_max": perte_journaliere_max(serie),
            "exposition_max_actif": exposition, "drawdown_p99": simulation["drawdown"]["drawdown_p99"],
            "observations": len(serie)}}


class AvocatDuDiable:
    """Cherche ce qui casserait la stratégie. Une objection BLOQUANTE interdit l'approbation."""

    def __init__(self, reacteur: ReacteurQuantitatifEssaim):
        self.reacteur = reacteur

    def attaquer(self, serie: np.ndarray) -> dict:
        """Cygne Noir : volatilité triplée, et aucune perte plafonnée."""
        choquee, reacteur = appliquer_choc(serie, CHOC_VOLATILITE), self.reacteur
        repli = reacteur.noyaux.quant_replay.simuler_monte_carlo_drawdown(
            choquee, 1.0, 1.0, reacteur.n_tirages, reacteur.graine)
        perte, objections = perte_journaliere_max(choquee), []
        if repli["drawdown_p99"] > LIMITE_DD_CHOC:
            objections.append({"code": "CYGNE_NOIR", "gravite": tad.BLOQUANTE,
                               "valeur": repli["drawdown_p99"], "limite": LIMITE_DD_CHOC})
        if perte > LIMITE_JOUR:  # attendu en krach : le coupe-circuit est là pour cela, s'il tient
            objections.append({"code": "COUPE_CIRCUIT_SOLLICITE", "gravite": tad.MINEURE,
                               "valeur": perte, "limite": LIMITE_JOUR})
        return {"facteur": CHOC_VOLATILITE, "drawdown_p99": repli["drawdown_p99"],
                "drawdown_median": repli["drawdown_median"], "perte_journaliere_max": perte,
                "volatilite_de_rupture": volatilite_de_rupture(serie), "objections": objections}


class ReacteurQuantitatifEssaim:
    """`moteur` : None (Rust si possible), "rust_simd" ou "python_fallback". `cle` signe les verdicts ; sans elle, une
    clé tirée au hasard ne sert que le temps de l'instance."""

    def __init__(self, *, moteur: str | None = None, n_tirages: int = TIRAGES, graine: int = GRAINE,
                 cle: bytes | None = None):
        self.noyaux = noyau.charger_noyaux(moteur or noyau.MOTEUR_ACTIF)
        self.n_tirages, self.graine = n_tirages, graine
        self._cle = cle or secrets.token_bytes(32)
        self.tribunal = tad.TribunalDeliberatif(self._cle)
        self.analyste, self.avocat = AnalysteQuant(self), AvocatDuDiable(self)

    @property
    def moteur(self) -> str:
        return self.noyaux.moteur

    # Simulation
    def simuler_stress_test_rust(self, rendements: Sequence[float], n_tirages: int = TIRAGES, graine: int = GRAINE, *,
                                 nb_essais: int = ESSAIS_PRUDENTS) -> dict:
        """Bootstrap du Sharpe puis Monte-Carlo du repli, `n_tirages` trajectoires chacun. `latence_ms` et
        `trajectoires_par_s` couvrent ces deux simulations ; le DSR est chronométré à part. Aucune perte n'est
        plafonnée : le repli mesuré est celui d'un compte dont le coupe-circuit ne jouerait pas."""
        serie, quant = _serie(rendements), self.noyaux.quant_replay
        depart = time.perf_counter_ns()
        bootstrap = quant.simuler_bootstrap_sharpe(serie, n_tirages, graine)
        milieu = time.perf_counter_ns()
        repli = quant.simuler_monte_carlo_drawdown(serie, 1.0, 1.0, n_tirages, graine)
        fin = time.perf_counter_ns()
        dsr = quant.calculer_dsr_rapide(serie, nb_essais, graine)
        return {"moteur": self.moteur, "n_tirages": n_tirages, "graine": graine, "observations": len(serie),
                "bootstrap": bootstrap, "drawdown": repli, "dsr": dsr, "trajectoires": 2 * n_tirages,
                "latence_ms": (fin - depart) / 1e6, "latence_bootstrap_ms": (milieu - depart) / 1e6,
                "latence_drawdown_ms": (fin - milieu) / 1e6, "latence_dsr_ms": _ms(fin),
                "trajectoires_par_s": 2 * n_tirages / max((fin - depart) / 1e9, 1e-9)}

    # Preuve
    def verifier_axiomes_constitutionnels_z3(self, metriques: dict, seuil_dsr: float = SEUIL_DSR,
                                             limite_dd_journalier: float = LIMITE_JOUR,
                                             expo_max_actif: float = EXPO_MAX, *,
                                             limite_dd_p99: float = LIMITE_DD_P99) -> dict:
        """Quatre axiomes, cherchés en défaut un à un puis ensemble. Pertes et replis sont des nombres positifs.

        Une mesure absente, non finie ou hors de son domaine (une perte négative, un DSR de 1.2) reste une inconnue :
        Z3 lui trouve une valeur qui viole l'axiome, qui n'est donc pas prouvé. `quarantaine` vaut vrai dès que la
        preuve commune échoue. D'autres limites peuvent être essayées ici ; la délibération garde celles du module."""
        _exiger(isinstance(metriques, Mapping), "metriques : objet attendu")
        limites = dict(zip(AXIOMES, (seuil_dsr, limite_dd_journalier, expo_max_actif, limite_dd_p99), strict=True))
        for nom, limite in limites.items():
            _exiger(_est_nombre(limite) and 0 < limite <= 1, f"{nom} : limite dans ]0, 1] attendue")
        depart, ctx = time.perf_counter_ns(), z3.Context()
        solveur, enonces, illisibles, termes = z3.SimpleSolver(ctx=ctx), {}, [], {}
        solveur.set("timeout", DELAI_Z3_MS)
        for nom, (mesure, sens, _) in AXIOMES.items():
            terme, valeur = z3.Real(mesure, ctx), metriques.get(mesure)
            limite = z3.RealVal(str(_exact(limites[nom])), ctx)
            solveur.add(terme >= 0, terme <= 1) if mesure == "dsr" else solveur.add(terme >= 0)
            if _est_nombre(valeur) and 0 <= valeur and (mesure != "dsr" or valeur <= 1):
                solveur.add(terme == z3.RealVal(str(_exact(valeur)), ctx))
            else:
                illisibles.append(mesure)
            termes[nom], enonces[nom] = terme, terme >= limite if sens == ">=" else terme <= limite
        _exiger(solveur.check() == z3.sat, "prémisses contradictoires : une preuve n'aurait aucun sens")

        def refuter(enonce) -> str:
            solveur.push()
            solveur.add(z3.Not(enonce))
            issue = solveur.check()
            solveur.pop()
            return PROUVE if issue == z3.unsat else REFUTE if issue == z3.sat else INDECIS

        theoremes = {nom: refuter(enonce) for nom, enonce in enonces.items()}
        conjonction = refuter(z3.And(*enonces.values()))
        violations = []
        for nom, (mesure, _, constate) in AXIOMES.items():
            if theoremes[nom] == PROUVE:
                continue
            lisible = mesure not in illisibles
            violations.append({
                "axiome": nom, "mesure": mesure, "limite": float(limites[nom]),
                "valeur": float(metriques[mesure]) if lisible else None,
                "ecart": float(abs(_exact(metriques[mesure]) - _exact(limites[nom]))) if lisible else None,
                "motif": "VIOLATION" if lisible and theoremes[nom] == REFUTE else
                         "MESURE_ILLISIBLE" if not lisible else INDECIS,
                "constitutionnelle": constate and lisible and theoremes[nom] == REFUTE})
        certifie = conjonction == PROUVE and not violations
        return {"certifie": certifie, "quarantaine": not certifie, "theoremes": theoremes, "conjonction": conjonction,
                "violations": violations, "limites": {nom: float(limite) for nom, limite in limites.items()},
                "solveur": f"z3 {z3.get_version_string()}", "duree_ms": _ms(depart)}

    # Délibération
    def deliberer_deploiement_quant(self, nom_strategie: str, rendements: Sequence[float],
                                    regime_marche: str = "normal", *, nb_essais: int | None = None,
                                    expositions: Mapping | None = None,
                                    traceparent: str | None = None) -> VerdictQuant:
        """Mesure, attaque, prouve, juge et scelle. `traceparent` : rattache le parcours à la trace d'un appelant."""
        depart = time.perf_counter_ns()
        _exiger(isinstance(nom_strategie, str) and 0 < len(nom_strategie.strip()) <= 120,
                "nom_strategie : texte de 1 à 120 caractères attendu")
        _exiger(regime_marche in REGIMES, f"regime_marche parmi {', '.join(REGIMES)}")
        _exiger(nb_essais is None or type(nb_essais) is int and nb_essais >= 1, "nb_essais : entier d'au moins 1")
        serie, exposition, source = _serie(rendements), EXPO_MAX, PRESCRITE
        if expositions is not None:
            _exiger(isinstance(expositions, Mapping) and expositions and all(map(_est_nombre, expositions.values())),
                    "expositions : {actif: part du capital} attendu, une part au moins")
            exposition, source = max(abs(float(part)) for part in expositions.values()), DECLAREE  # une vente compte
        essais, nom = nb_essais or ESSAIS_PRUDENTS, tda.assainir_texte(nom_strategie.strip())[0]
        latences, traceur = {}, tda.TraceurDecisions("stress-test-quant")

        with traceur.span("certification quantitative", "MISSION", {
                "strategie": nom, "regime": regime_marche, "moteur": self.moteur}, parent=traceparent) as racine:
            en_tete = racine.traceparent
            with traceur.span("agent analyste-quant", "AGENT") as span:
                debut = time.perf_counter_ns()
                analyse = self.analyste.analyser(appliquer_choc(serie, REGIMES[regime_marche]), essais, exposition)
                metriques, simulation = analyse["metriques"], analyse["simulation"]
                span.attribuer(metriques, trajectoires=simulation["trajectoires"])
                latences["analyste"], latences["simulation"] = _ms(debut), simulation["latence_ms"]
            with traceur.span("agent avocat-du-diable", "AGENT") as span:
                debut = time.perf_counter_ns()
                choc = self.avocat.attaquer(serie)
                span.attribuer(facteur=choc["facteur"], drawdown_p99=choc["drawdown_p99"],
                               objections=[o["code"] for o in choc["objections"]])
                latences["avocat"] = _ms(debut)
            with traceur.span("axiomes constitutionnels", "PREUVE_Z3") as span:
                preuve = self.verifier_axiomes_constitutionnels_z3(metriques)
                latences["z3"] = preuve.pop("duree_ms")
                span.garde_fou("axiomes", preuve, PROUVE if preuve["certifie"] else REFUTE)
                if preuve["quarantaine"]:
                    span.bloquer(", ".join(v["axiome"] for v in preuve["violations"]))
            with traceur.span("tribunal deliberatif", "TRIBUNAL") as span:
                debut = time.perf_counter_ns()
                debat = self._debattre(metriques, choc)
                span.garde_fou("tribunal", debat.acte.empreinte, PROUVE if debat.verdict else REFUTE)
                span.attribuer(decision=debat.decisions.get("decision"), tours=len(debat.tours))
                latences["tribunal"] = _ms(debut)
            statut, motifs = self._trancher(metriques, choc, preuve, debat)
            racine.attribuer(statut=statut, motifs=motifs)
            if statut != APPROUVE:
                racine.bloquer(statut)

        trace = traceur.trace()
        integre = _trace_integre(trace)
        if not integre:
            statut, motifs = max(statut, QUARANTAINE, key=STATUTS.index), [*motifs, "TRACE_NON_PROUVEE"]
        corps = _canonique({
            "schema": SCHEMA, "version": VERSION, "strategie": nom, "statut": statut, "motifs": motifs,
            "regime": regime_marche, "rendements_sha256": _sha256(serie.astype("<f8").tobytes()),
            "n_tirages": self.n_tirages, "graine": self.graine, "nb_essais": essais,
            "nb_essais_declare": nb_essais is not None, "exposition_source": source, "metriques": metriques,
            "simulation": {nom_: simulation[nom_] for nom_ in ("bootstrap", "drawdown", "dsr")}, "choc": choc,
            "axiomes": {cle: valeur for cle, valeur in preuve.items() if cle != "solveur"},
            "limite_dd_choc": LIMITE_DD_CHOC, "trace_integre": integre,
            "tribunal": {"statut": debat.statut, "decision": debat.decisions.get("decision"),
                         "tours": len(debat.tours), "dossier_sha256": json.loads(debat.acte.corps)["dossier_sha256"]}})
        empreinte, latences["totale"] = _sha256(corps), _ms(depart)
        return VerdictQuant(corps, empreinte, self._signer(empreinte, trace.trace_id), trace, en_tete, self.moteur,
                            latences)

    def _debattre(self, metriques: Mapping, choc: Mapping) -> tad.Deliberation:
        """Les décisions vont de la plus permissive à la plus sévère : le tribunal n'en change que contraint."""
        approuve, rejette = f'decision != "{APPROUVE}" or ', f'decision == "{REJET}" or '
        return self.tribunal.deliberer(tad.DossierDebat(
            "Faut-il deployer cette strategie en demonstration ?", {"decision": list(STATUTS)},
            {"plancher_dsr": approuve + "dsr >= seuil_dsr",
             "echantillon": approuve + "observations >= observations_min",
             "drawdown": approuve + "drawdown_p99 <= limite_dd",
             "cygne_noir": approuve + "drawdown_choc <= limite_choc",
             "coupe_circuit": rejette + "perte_jour <= limite_jour",
             "exposition": rejette + "exposition <= limite_exposition"},
            {"dsr": metriques["dsr"], "seuil_dsr": SEUIL_DSR, "observations": metriques["observations"],
             "observations_min": OBSERVATIONS_MIN, "drawdown_p99": metriques["drawdown_p99"],
             "limite_dd": LIMITE_DD_P99, "drawdown_choc": choc["drawdown_p99"], "limite_choc": LIMITE_DD_CHOC,
             "perte_jour": metriques["perte_journaliere_max"], "limite_jour": LIMITE_JOUR,
             "exposition": metriques["exposition_max_actif"], "limite_exposition": EXPO_MAX}))

    @staticmethod
    def _trancher(metriques: Mapping, choc: Mapping, preuve: Mapping, debat: tad.Deliberation) -> tuple:
        """(statut, motifs). Règles et tribunal concluent chacun de leur côté ; la plus sévère des deux l'emporte."""
        motifs = [v["axiome"] for v in preuve["violations"]]
        if not preuve["certifie"] and not motifs:
            motifs.append("CONJONCTION_NON_PROUVEE")
        if metriques["observations"] < OBSERVATIONS_MIN:
            motifs.append("ECHANTILLON_INSUFFISANT")
        motifs += [o["code"] for o in choc["objections"] if o["gravite"] == tad.BLOQUANTE]
        regle = REJET if any(v["constitutionnelle"] for v in preuve["violations"]) else (
            QUARANTAINE if motifs else APPROUVE)
        avis = debat.decisions.get("decision") if debat.verdict else None
        if avis not in STATUTS:
            return max(regle, QUARANTAINE, key=STATUTS.index), [*motifs, "TRIBUNAL_SANS_VERDICT"]
        if avis != regle:
            return max(regle, avis, QUARANTAINE, key=STATUTS.index), [*motifs, "DESACCORD_TRIBUNAL"]
        return regle, motifs

    def _signer(self, empreinte: str, trace_id: str) -> str:
        return hmac.new(self._cle, f"{SCHEMA}\n{empreinte}\n{trace_id}".encode(), hashlib.sha256).hexdigest()

    def verifier_sceau(self, verdict: VerdictQuant) -> bool:
        """Le corps est celui qui a été scellé, et la trace celle qui l'accompagnait."""
        return hmac.compare_digest(verdict.empreinte, _sha256(verdict.corps)) and hmac.compare_digest(
            verdict.signature, self._signer(verdict.empreinte, verdict.trace_id))


# --- Démonstration ------------------------------------------------------------------------------------------------
def serie_synthetique(moyenne: float, ecart: float, jours: int = 252, graine: int = 7) -> list:
    """Bruit gaussien recalé sur la moyenne et l'écart-type demandés. Ce n'est pas un historique de marché."""
    tirage = random.Random(graine)  # nosec B311
    bruit = [tirage.gauss(0.0, 1.0) for _ in range(jours)]
    centre, dispersion = statistics.fmean(bruit), statistics.stdev(bruit)
    return [moyenne + ecart * (valeur - centre) / dispersion for valeur in bruit]


def serie_surapprise(essais: int = 200, jours: int = 252, ecart: float = 0.004) -> list:
    """La meilleure de `essais` séries de pur bruit, d'espérance nulle : un beau Sharpe, aucun avantage."""
    def tirer(graine: int) -> list:
        tirage = random.Random(graine)  # nosec B311
        return [tirage.gauss(0.0, ecart) for _ in range(jours)]
    return max(map(tirer, range(essais)), key=lambda serie: statistics.fmean(serie) / statistics.stdev(serie))


def strategies_demo() -> dict:
    """Nom : (rendements, régime, options)."""
    robuste = serie_synthetique(0.0015, 0.004)
    accident = [*robuste[:-1], -0.031]
    return {
        "robuste": (robuste, "normal", {"nb_essais": 10, "expositions": {"A": 0.12, "B": -0.10}}),
        "surapprise": (serie_surapprise(), "normal", {"nb_essais": 200, "expositions": {"A": 0.10}}),
        "journee-noire": (accident, "normal", {"nb_essais": 10, "expositions": {"A": 0.10}}),
        "concentree": (robuste, "normal", {"nb_essais": 10, "expositions": {"A": 0.22}}),
        "robuste-en-krach": (robuste, "cygne_noir", {"nb_essais": 10, "expositions": {"A": 0.12}}),
    }


def main(arguments: list | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Certifie cinq strategies synthetiques.")
    analyseur.add_argument("--json", action="store_true", help="verdicts complets")
    options = analyseur.parse_args(arguments)
    reacteur = ReacteurQuantitatifEssaim()
    verdicts = [reacteur.deliberer_deploiement_quant(nom, serie, regime, **reste)
                for nom, (serie, regime, reste) in strategies_demo().items()]
    if options.json:
        print(json.dumps([verdict.vers_dict() for verdict in verdicts], indent=2))  # ASCII seul
        return 0
    print(f"moteur {reacteur.moteur}, {reacteur.n_tirages} trajectoires par simulation, series synthetiques")
    for verdict in verdicts:
        lu, mesures = verdict.details, verdict.details["metriques"]
        print(f"\n{lu['strategie']:<17} {lu['statut']:<23} {', '.join(lu['motifs']) or 'aucun motif'}\n"
              f"  DSR {mesures['dsr']:.3f} | pire jour {mesures['perte_journaliere_max']:.2%} | "
              f"DD P99 {mesures['drawdown_p99']:.1%} | exposition {mesures['exposition_max_actif']:.0%} | "
              f"DD P99 choc x3 {lu['choc']['drawdown_p99']:.1%}\n"
              f"  simulation {verdict.latences_ms['simulation']:.1f} ms, total {verdict.latences_ms['totale']:.1f} ms, "
              f"sha256 {verdict.empreinte[:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
