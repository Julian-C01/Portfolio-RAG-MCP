"""Colisée économique : dix millions de vies économiques simulées en flux, sous plafond matériel (v1.87, étape 98).

    from src.colisee_economique_10m import ColiseeEconomique10M
    bilan = ColiseeEconomique10M().simuler(10_000_000, n_generations=20, graine=98)
    bilan["taux_survie_pct"], bilan["vies_par_seconde"], bilan["strategies_survivantes"][0]

Une vie est une activité d'un an lancée avec 100 EUR et une stratégie : niche, conversion visée, panier moyen,
exécutions par mois, tokens par exécution. Chaque mois, elle paie d'avance ses charges fixes et ses tokens, vend, puis
verse les frais Stripe (1,5 % + 0,25 EUR par vente). Elle s'arrête quand elle ne peut plus payer ses charges et une
exécution. Une météo chaotique fait varier la demande ; des Cygnes Noirs la font chuter, ou multiplient par six le
prix des tokens, pendant trois mois. Les `n_vies` sont réparties entre les générations ; chacune croise et mute les
64 vies les plus riches de la précédente. Les cinq stratégies rendues sont classées après rejeu sur 1 000 vies neuves.
`durcissement_cygne` (0 par défaut) s'ajoute à la probabilité d'un Cygne Noir à chaque génération : le marché durcit
pendant que les stratégies s'adaptent, et le rejeu se fait dans le marché le plus dur.

Moteurs. Le noyau Rust (`rust_core/src/colisee_economique.rs`) sert dès que l'extension `gnj_rust_core` l'expose ;
sinon le repli NumPy prend la place et rend les mêmes valeurs, sur un seul fil. `GNJ_MOTEUR_NOYAU` impose un moteur,
comme pour `src/noyau_rust_hybride.py`.

Plafond matériel : 8 fils au plus même si l'appelant en demande plus, une simulation à la fois en Rust, et une mémoire
qui ne dépend pas du nombre de vies. `memoire_pic_estimee_mo` est calculée ; les tests mesurent la mémoire réelle.

Limites.
- Niches, prix des tokens, charges fixes et météo sont des hypothèses, pas des mesures : le Colisée compare des
  stratégies entre elles, il ne prédit aucun revenu.
- La sélection retient les vies les plus riches, donc aussi les plus chanceuses et les plus risquées : la survie peut
  baisser d'une génération à l'autre. `capital_selection` est ce tirage heureux, `capital_moyen_rejoue` la moyenne.
- Le gouverneur limite les fils et la mémoire ; il ne lit aucune sonde de température.

Commande : `python -m src.colisee_economique_10m [--vies N] [--generations G] [--graine S] [--moteur M]`."""

from __future__ import annotations

import argparse
import importlib
import math
import operator
import os
import time

import numpy as np

from src import noyau_rust_hybride as noyau

VERSION = "1.87"
VIES, GENERATIONS, CAPITAL, GRAINE = 10_000_000, 20, 100.0, 98
THREADS_MAX, MEMOIRE_MAX_MO = 8, 15.0
STRIPE_PART, STRIPE_FIXE = 0.015, 0.25
PROBA_CYGNE = 0.015
VIES_MAX, GENERATIONS_MAX, CAPITAL_MAX = 10_000_000_000, 10_000, 1e7
FONCTION = "simuler_colisee_streaming"

# Mêmes constantes que `rust_core/src/colisee_economique.rs` : les tests comparent les deux moteurs au bit près.
_PRIX_MTOK, _CHARGES_FIXES, _MOIS = 4.0, 9.0, 12
_ELITES, _PODIUM, _REJEUX, _DUREE_CYGNE = 64, 5, 1_000, 3
_HAUSSE_API, _DEMI_TOKENS, _PART_IMMIGRANTS, _MUTATION_NICHE = 6.0, 4_000.0, 0.1, 0.02
_BORNES = ((0.002, 0.06), (5.0, 250.0), (20.0, 3_000.0), (500.0, 20_000.0))
_NICHES = (("boutique_specialisee", 35.0, 0.030, 900.0, 0.35), ("micro_logiciel", 29.0, 0.022, 1_500.0, 0.55),
           ("contenu_seo", 12.0, 0.035, 2_500.0, 0.40), ("prospection_b2b", 90.0, 0.018, 500.0, 0.30),
           ("formation", 120.0, 0.012, 700.0, 0.25), ("impression_demande", 24.0, 0.030, 1_100.0, 0.30),
           ("support_ia", 60.0, 0.016, 800.0, 0.60), ("audit_ia", 150.0, 0.010, 400.0, 0.45))
_PANIER_REF, _PLAFOND, _MARCHE, _RESISTANCE = np.array([n[1:] for n in _NICHES]).T
_OR, _MASQUE, _PAS_32 = 0x9E3779B97F4A7C15, 2**64 - 1, 2.0**-32
_LOT_REPLI, _OCTETS_PAR_VIE = 10_000, 500  # le résultat ne dépend pas de la taille des lots


# --- Repli : le noyau Rust, vie par vie, en colonnes NumPy ---------------------------------------------------------


def _melanger(z):
    """Finaliseur de SplitMix64, sur un tableau uint64."""
    z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return z ^ (z >> np.uint64(31))


def _melanger_un(z: int) -> int:
    return int(_melanger(np.array([z & _MASQUE], np.uint64))[0])


def _clef(graine: int, generation: int) -> int:
    return _melanger_un(_melanger_un(graine + _OR) + (generation + 1) * _OR)


def _flux(clef: int, debut: int, fin: int) -> np.ndarray:
    return _melanger(np.arange(debut + 1, fin + 1, dtype=np.uint64) * np.uint64(_OR) + np.uint64(clef))


def _brut(flux: np.ndarray, k: int) -> np.ndarray:
    return _melanger(flux + np.uint64((k + 1) * _OR & _MASQUE))


def _paire(flux: np.ndarray, k: int) -> tuple[np.ndarray, np.ndarray]:
    z = _brut(flux, k)
    return (z >> np.uint64(32)) * _PAS_32, (z & np.uint64(0xFFFFFFFF)) * _PAS_32


def _concevoir(flux: np.ndarray, elites: list[tuple]) -> tuple[np.ndarray, list[np.ndarray]]:
    """Niche et gènes de chaque vie : tirés au hasard, ou croisés entre deux élites puis mutés."""
    origine, u_niche = _paire(flux, 0)
    niche = (u_niche * len(_NICHES)).astype(np.int64)
    uniformes = (*_paire(flux, 1), *_paire(flux, 2))
    genes = [bas + (haut - bas) * (u * u) for u, (bas, haut) in zip(uniformes, _BORNES, strict=True)]
    if elites:
        table = np.array([genome for _, _, genome in elites])
        a, b = ((u * len(elites)).astype(np.int64) for u in _paire(flux, 3))
        bits = _brut(flux, 4)
        herites = [table[np.where(bits >> np.uint64(g) & np.uint64(1), b, a), g] for g in range(5)]
        hasard = origine < _PART_IMMIGRANTS
        mutee = (bits >> np.uint64(32)) * _PAS_32 < _MUTATION_NICHE
        niche = np.where(hasard | mutee, niche, herites[0].astype(np.int64))
        for g, u in enumerate((*_paire(flux, 5), *_paire(flux, 6))):
            enfant = np.clip(herites[g + 1] * (0.85 + 0.3 * u), *_BORNES[g])
            genes[g] = np.where(hasard, genes[g], enfant)
    conversion, panier, frequence, tokens = genes
    return niche, [conversion, np.floor(panier * 100.0) / 100.0, np.floor(frequence), np.floor(tokens)]


def _vivre(flux: np.ndarray, niche: np.ndarray, genes: list[np.ndarray], capital_initial: float,
           proba_cygne: float) -> dict[str, np.ndarray]:
    """Douze mois d'activité ; une vie arrêtée garde son dernier état."""
    conversion, panier, frequence, tokens = genes
    plafond, marche, resistance = _PLAFOND[niche], _MARCHE[niche], _RESISTANCE[niche]
    ecart = panier / _PANIER_REF[niche]
    attrait = 1.0 / (1.0 + ecart * ecart)
    qualite = tokens / (tokens + _DEMI_TOKENS)
    efficace = conversion * plafond / (conversion + plafond) * qualite * attrait
    cout_base = tokens * (1.0 + 50.0 * conversion) * _PRIX_MTOK / 1e6

    n = len(flux)
    vivante, choc_api = np.ones(n, bool), np.zeros(n, bool)
    reste, cygnes = np.zeros(n, np.int64), np.zeros(n, np.int64)
    capital, sommet, creux = np.full(n, capital_initial), np.full(n, capital_initial), np.ones(n)
    recettes, stripe, depenses, fixes, total_ventes = np.zeros((5, n))
    meteo = 0.05 + 0.9 * _paire(flux, 7)[0]
    for mois in range(_MOIS):
        u_cygne, u_arrondi = _paire(flux, 8 + 2 * mois)
        b0, b1 = _paire(flux, 9 + 2 * mois)
        meteo = 3.99 * meteo * (1.0 - meteo)
        frappe = vivante & (reste == 0) & (u_cygne < proba_cygne)
        reste[frappe] = _DUREE_CYGNE
        choc_api = np.where(frappe, u_cygne >= proba_cygne * 0.5, choc_api)
        cygnes += frappe
        actif = reste > 0
        reste -= actif
        demande = (0.55 + 0.9 * meteo) * (b0 + b1)
        demande = np.where(actif & ~choc_api, demande * resistance, demande)
        cout = np.where(actif & choc_api, cout_base * _HAUSSE_API, cout_base)
        disponible = capital - _CHARGES_FIXES
        vivante &= disponible >= cout
        executions = np.where(vivante, np.minimum(frequence, np.floor(disponible / cout)), 0.0)
        depense = executions * cout
        prospects = executions * marche / (marche + executions)
        ventes = np.where(vivante, np.floor(prospects * efficace * demande + u_arrondi), 0.0)
        recette = ventes * panier
        frais = recette * STRIPE_PART + ventes * STRIPE_FIXE
        capital = np.where(vivante, np.maximum(disponible - depense + recette - frais, 0.0), capital)
        recettes += recette
        stripe += frais
        depenses += depense
        fixes += np.where(vivante, _CHARGES_FIXES, 0.0)
        total_ventes += ventes
        sommet = np.maximum(sommet, capital)
        creux = np.where(vivante, np.minimum(creux, capital / sommet), creux)
    return {"vivante": vivante, "capital": capital, "creux": creux, "chiffre_affaires": recettes, "stripe": stripe,
            "tokens": depenses, "fixes": fixes, "ventes": total_ventes, "cygnes": cygnes}


def _micro(euros: np.ndarray) -> int:
    """Somme en micro-euros entiers : exacte, donc indépendante de l'ordre."""
    return int(np.floor(euros * 1e6 + 0.5).astype(np.int64).sum())


def _rejouer(clef: int, elites: list[tuple], capital_initial: float, proba_cygne: float) -> list[dict]:
    """Les meilleures stratégies, notées sur des vies neuves ; celles qui perdent de l'argent en moyenne sortent."""
    notes = []
    for rang, (capital, _, genome) in enumerate(elites):
        flux = _flux(clef, rang * _REJEUX, (rang + 1) * _REJEUX)
        vie = _vivre(flux, np.full(_REJEUX, int(genome[0])), [np.full(_REJEUX, g) for g in genome[1:]],
                     capital_initial, proba_cygne)
        notes.append((-_micro(vie["capital"]), rang, int(vie["vivante"].sum()), capital, genome))
    strategies = []
    for oppose, _, survivantes, capital, (niche, conversion, panier, frequence, tokens) in sorted(notes)[:_PODIUM]:
        moyen = -oppose / 1e6 / _REJEUX
        if moyen > capital_initial:
            strategies.append({
                "niche": _NICHES[int(niche)][0], "taux_conversion": conversion, "panier_moyen": panier,
                "executions_par_mois": int(frequence), "tokens_par_execution": int(tokens),
                "capital_selection": capital, "capital_moyen_rejoue": moyen,
                "taux_survie_rejoue_pct": 100.0 * survivantes / _REJEUX})
    return strategies


def probabilites_cygne(n_generations: int, proba_cygne: float = PROBA_CYGNE, durcissement: float = 0.0) -> list[float]:
    """Probabilité mensuelle d'un Cygne Noir à chaque génération, plafonnée à 1."""
    return [min(proba_cygne + durcissement * generation, 1.0) for generation in range(n_generations)]


def _simuler_repli(n_vies: int, n_generations: int, capital_initial: float, max_threads: int, graine: int, *,
                   proba_cygne: float = PROBA_CYGNE, durcissement_cygne: float = 0.0) -> dict:
    """Même contrat et mêmes valeurs que `simuler_colisee_streaming` ; `max_threads` est sans effet (un seul fil)."""
    depart = time.perf_counter()
    sommes = dict.fromkeys(("capital", "chiffre_affaires", "stripe", "tokens", "fixes"), 0)
    survivantes = ventes = cygnes = frappees = frappees_survivantes = 0
    meilleur, creux = 0.0, 1.0
    elites: list[tuple] = []
    survie = []
    probas = probabilites_cygne(n_generations, proba_cygne, durcissement_cygne)
    for generation in range(n_generations):
        vies = n_vies // n_generations + (generation < n_vies % n_generations)
        clef, retenues, en_vie = _clef(graine, generation), [], 0
        for debut in range(0, vies, _LOT_REPLI):
            flux = _flux(clef, debut, min(vies, debut + _LOT_REPLI))
            niche, genes = _concevoir(flux, elites)
            vie = _vivre(flux, niche, genes, capital_initial, probas[generation])
            vivante, capital, touchee = vie["vivante"], vie["capital"], vie["cygnes"] > 0
            for cle in sommes:
                sommes[cle] += _micro(vie[cle])
            en_vie += int(vivante.sum())
            ventes += int(vie["ventes"].sum())
            cygnes += int(vie["cygnes"].sum())
            frappees += int(touchee.sum())
            frappees_survivantes += int((touchee & vivante).sum())
            meilleur, creux = max(meilleur, float(capital.max())), min(creux, float(vie["creux"].min()))
            rentables = np.flatnonzero(vivante & (capital > capital_initial))
            rentables = rentables[np.argsort(-capital[rentables], kind="stable")[:_ELITES]]
            retenues += [(float(capital[i]), debut + int(i), (float(niche[i]), *(float(g[i]) for g in genes)))
                         for i in rentables]
            retenues = sorted(retenues, key=lambda e: (-e[0], e[1]))[:_ELITES]
        elites = retenues or elites
        survivantes += en_vie
        survie.append(100.0 * en_vie / vies)
    strategies = _rejouer(_clef(graine, n_generations), elites, capital_initial, probas[-1])
    return {
        "vies_simulees": n_vies, "generations": n_generations, "vies_survivantes": survivantes,
        "taux_survie_pct": 100.0 * survivantes / n_vies, "survie_par_generation_pct": survie,
        "capital_moyen_final": sommes["capital"] / 1e6 / n_vies, "meilleur_capital": meilleur,
        "pire_drawdown_pct": 100.0 * (1.0 - creux), "total_chiffre_affaires": sommes["chiffre_affaires"] / 1e6,
        "total_ventes": ventes, "total_frais_stripe": sommes["stripe"] / 1e6,
        "total_cout_tokens": sommes["tokens"] / 1e6, "total_charges_fixes": sommes["fixes"] / 1e6,
        "cygnes_noirs": cygnes, "vies_frappees": frappees, "frappees_survivantes": frappees_survivantes,
        "strategies_survivantes": strategies, "threads_utilises": 1,
        "memoire_pic_estimee_mo": (_LOT_REPLI * _OCTETS_PAR_VIE + 8 * n_generations) / 1e6,
        "duree_ms": (time.perf_counter() - depart) * 1e3}


# --- Orchestrateur --------------------------------------------------------------------------------------------------


def _entier(nom: str, valeur, bas: int, haut: int) -> int:
    try:
        entier = operator.index(valeur)
    except TypeError:
        raise TypeError(f"{nom} : entier attendu, reçu {type(valeur).__name__}") from None
    if not bas <= entier <= haut:
        raise ValueError(f"{nom} doit être entre {bas} et {haut}, reçu {entier}")
    return entier


def _noyau_rust(moteur: str | None) -> tuple[object | None, str]:
    """Fonction Rust à utiliser, ou None et la raison du repli."""
    actifs = noyau.charger_noyaux(moteur)
    if actifs.moteur == noyau.PYTHON:
        return None, actifs.raison
    fonction = getattr(importlib.import_module("gnj_rust_core"), FONCTION, None)
    if fonction is not None:
        return fonction, actifs.raison
    raison = f"extension gnj_rust_core sans {FONCTION} : la recompiler (maturin develop --release)"
    if moteur == noyau.RUST:
        raise ImportError(raison)
    return None, raison


class ColiseeEconomique10M:
    """Colisée économique, servi par le noyau Rust si possible, sinon par le repli NumPy."""

    def __init__(self, moteur: str | None = None, max_threads: int = THREADS_MAX) -> None:
        self.max_threads = min(_entier("max_threads", max_threads, 1, _MASQUE), THREADS_MAX)
        fonction, self.raison = _noyau_rust(moteur or os.environ.get(noyau.VARIABLE, "").strip() or None)
        self.moteur = noyau.RUST if fonction else noyau.PYTHON
        self._simuler = fonction or _simuler_repli

    def simuler(self, n_vies: int = VIES, n_generations: int = GENERATIONS, capital_initial: float = CAPITAL,
                graine: int = GRAINE, *, proba_cygne: float = PROBA_CYGNE, durcissement_cygne: float = 0.0) -> dict:
        """Bilan du noyau, plus `moteur` et `vies_par_seconde`. Les moyennes comptent aussi les vies arrêtées."""
        n_vies = _entier("n_vies", n_vies, 1, VIES_MAX)
        n_generations = _entier("n_generations", n_generations, 1, min(GENERATIONS_MAX, n_vies))
        graine = _entier("graine", graine, 0, _MASQUE)
        capital_initial, proba_cygne = float(capital_initial), float(proba_cygne)
        durcissement_cygne = float(durcissement_cygne)
        if not (math.isfinite(capital_initial) and 0.0 < capital_initial <= CAPITAL_MAX):
            raise ValueError(f"capital_initial doit être dans ]0, {CAPITAL_MAX:.0f}], reçu {capital_initial}")
        if not 0.0 <= proba_cygne <= 1.0:
            raise ValueError(f"proba_cygne doit être dans [0, 1], reçu {proba_cygne}")
        if not 0.0 <= durcissement_cygne <= 1.0:
            raise ValueError(f"durcissement_cygne doit être dans [0, 1], reçu {durcissement_cygne}")
        fonction, moteur, options = self._simuler, self.moteur, {}
        if durcissement_cygne:
            options = {"durcissement_cygne": durcissement_cygne}
            if moteur == noyau.RUST and "durcissement_cygne" not in (getattr(fonction, "__text_signature__", "") or ""):
                fonction, moteur = _simuler_repli, noyau.PYTHON  # extension compilée avant l'étape 100
        bilan = fonction(n_vies, n_generations, capital_initial, self.max_threads, graine, proba_cygne=proba_cygne,
                         **options)
        return {**bilan, "moteur": moteur, "vies_par_seconde": n_vies / max(bilan["duree_ms"] / 1e3, 1e-9)}


def resumer(bilan: dict) -> str:
    """Bilan lisible, sans caractère hors cp1252."""
    def nombre(valeur: float, decimales: int = 0) -> str:
        return f"{valeur:,.{decimales}f}".replace(",", " ")

    lignes = [
        f"Colisée économique : {nombre(bilan['vies_simulees'])} vies, {bilan['generations']} générations",
        f"Moteur            : {bilan['moteur']}, {bilan['threads_utilises']} fil(s)",
        f"Durée             : {nombre(bilan['duree_ms'])} ms, soit {nombre(bilan['vies_par_seconde'])} vies/seconde",
        f"Mémoire estimée   : {bilan['memoire_pic_estimee_mo']:.2f} Mo (plafond {MEMOIRE_MAX_MO:.0f} Mo)",
        (f"Survie            : {bilan['taux_survie_pct']:.2f} % (première génération "
        f"{bilan['survie_par_generation_pct'][0]:.2f} %, dernière {bilan['survie_par_generation_pct'][-1]:.2f} %)"),
        (f"Capital final     : {nombre(bilan['capital_moyen_final'], 2)} EUR en moyenne, "
        f"{nombre(bilan['meilleur_capital'], 2)} EUR au mieux, pire repli {bilan['pire_drawdown_pct']:.2f} %"),
        (f"Frais Stripe      : {nombre(bilan['total_frais_stripe'])} EUR ; tokens LLM : "
        f"{nombre(bilan['total_cout_tokens'])} EUR"),
        (f"Cygnes Noirs      : {nombre(bilan['cygnes_noirs'])}, {nombre(bilan['frappees_survivantes'])} vies "
        f"survivantes sur {nombre(bilan['vies_frappees'])} frappées"),
        "Stratégies rentables, rejouées sur 1 000 vies neuves :"]
    lignes += [f"  {rang}. {s['niche']} : panier {s['panier_moyen']:.2f} EUR, conversion visée "
               f"{100 * s['taux_conversion']:.2f} %, {s['executions_par_mois']} exécutions/mois, "
               f"{s['tokens_par_execution']} tokens ; capital moyen {nombre(s['capital_moyen_rejoue'], 2)} EUR, "
               f"survie {s['taux_survie_rejoue_pct']:.1f} %"
               for rang, s in enumerate(bilan["strategies_survivantes"], 1)] or ["  aucune"]
    return "\n".join(lignes)


def principal(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Colisée économique : vies simulées en flux et débit réel.")
    analyseur.add_argument("--vies", type=int, default=VIES)
    analyseur.add_argument("--generations", type=int, default=GENERATIONS)
    analyseur.add_argument("--capital", type=float, default=CAPITAL)
    analyseur.add_argument("--graine", type=int, default=GRAINE)
    analyseur.add_argument("--threads", type=int, default=THREADS_MAX, help="8 au plus")
    analyseur.add_argument("--moteur", choices=noyau.MOTEURS, default=None)
    options = analyseur.parse_args(arguments)
    try:
        colisee = ColiseeEconomique10M(options.moteur, options.threads)
        bilan = colisee.simuler(options.vies, options.generations, options.capital, options.graine)
    except (ValueError, ImportError) as erreur:
        analyseur.error(str(erreur))
    print(resumer(bilan))
    return 0


if __name__ == "__main__":
    raise SystemExit(principal())
