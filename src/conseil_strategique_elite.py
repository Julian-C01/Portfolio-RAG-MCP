"""Grand Conseil strategique (etape 105, v1.95) : quel coup jouer ensuite, et en a-t-on le droit ?

Recherche. `rust_core/src/arbre_decision_venture.rs` explore des suites de neuf decisions sur 90 jours (MCTS, UCB1) et compare
deux variantes d'une page (Beta-Binomiale exacte). Sans l'extension, un repli Python pur rend le meme resultat au bit pres,
plus lentement : il part donc de 20 000 sequences au lieu de 1 000 000, et le resultat dit combien ont ete jouees.

Coffre. `GestionnaireCompounding100Eur` part de 100 EUR. Le montant protege vaut 75 EUR plus les benefices nets encaisses,
jusqu'a 100 EUR, et ne baisse jamais. Au-dela, seul le surplus net se reinvestit.

Conseil. Quatre roles deterministes, sans appel a un modele de langage, defendent chacun ses obligations : Chasseur de Revenus,
Controleur FinOps, Juriste RGPD et Ethique, Juge Z3. Une seule obligation non demontree, meme faute d'information, donne
VETO_Z3. Le verdict est scelle SHA-256, et signe HMAC-SHA256 si une cle est donnee.

Limites. Rien n'est depense ni publie ici. Z3 prouve le respect des regles a partir des faits fournis, pas la verite de ces faits
ni le succes commercial. Les couts, les effets des actions et l'audience sont des hypotheses : les montants simules ne sont pas
des previsions.

Commande : `python -m src.conseil_strategique_elite`.
"""

from __future__ import annotations

import functools
import hmac
import math
import os
import threading
import time
import unicodedata
from collections.abc import Mapping
from fractions import Fraction

import z3

from src import explorateur_niches_100eur as en
from src import forge_actifs_independants as fo
from src import traceur_decisions_agent as td
from src import validateur_demande_reelle as vd

try:
    import gnj_rust_core as _rust
except ImportError:
    _rust = None

VERSION = "1.95"
SCHEMA = "usine-gnj/conseil-strategique/1"
SEQUENCES, SEQUENCES_REPLI, GRAINE, FILS_MAX = 1_000_000, 20_000, 105, 8
MEMOIRE_MAX_OCTETS = 15 * 1024 * 1024
SACRE, PLANCHER, PLAFOND_AUTONOME = en.BUDGET, en.PLANCHER, en.TRANCHE_AUTONOME  # centimes : 100, 75 et 30 EUR
CERTIFIE, VETO = "COUP_STRATEGIQUE_CERTIFIE_Z3", "VETO_Z3"
DEPENSE_CERTIFIEE = "DEPENSE_CERTIFIEE_Z3"
ACTIONS = ("tester_prix", "lancer_ab_test", "scaler_acquisition", "dupliquer_fr_en", "securiser_profits", "pause_preventive")
COUTS = (200, 300, 1_000, 500, 100, 0)  # centimes par decade, hebergement compris ; hypotheses
CONFIANCE_CRO, PERTE_CRO = 0.95, 0.001  # adopter une variante : superiorite d'au moins 95 %, perte d'au plus 0,1 point

_DUPLIQUER, _SECURISER, _PAUSE = 3, 4, 5
_DECADES, _NOEUDS_MAX, _ARBRES_MAX, _PAR_ARBRE, _VISITES_AVANT_NOEUD = 9, 2_048, 64, 1_024, 8
_ECHELLE, _DEMI_GAIN, _PROBA_IMPREVU = 1_000_000, 10_000, 0.04
_SEQUENCES_MAX, _VISITEURS_MAX, _PRIORI_MAX = 100_000_000, 10_000_000, 1_000_000
_GAMMA, _MASQUE64, _LN_2 = 0x9E3779B97F4A7C15, (1 << 64) - 1, 0.6931471805599453
_CHOIX = [[a for a in range(6) if masque >> a & 1] for masque in range(64)]


class ErreurConseil(en.ErreurExplorateur):
    """Entree illisible : rien n'a ete engage."""


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurConseil(message)


def _ascii(texte) -> str:
    return unicodedata.normalize("NFKD", str(texte)).encode("ascii", "ignore").decode()


def _centimes(montant, nom: str) -> int:
    try:
        return en._centimes(montant, nom)
    except en.ErreurExplorateur as erreur:
        raise ErreurConseil(_ascii(erreur)) from None


# --- repli Python : memes tirages, memes operations dans le meme ordre que le noyau Rust
def _melanger(x: int) -> int:
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9 & _MASQUE64
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB & _MASQUE64
    return x ^ (x >> 31)


def _tirages(graine: int, index: int):
    etat = _melanger(graine + (index + 1) * _GAMMA & _MASQUE64)

    def u() -> float:
        nonlocal etat
        etat = etat + _GAMMA & _MASQUE64
        return (_melanger(etat) >> 11) * (1.0 / 9_007_199_254_740_992.0)

    return u


def _logarithme(n: int) -> float:
    mantisse, exposant = math.frexp(n)
    mantisse, exposant = mantisse * 2.0, exposant - 1
    s = (mantisse - 1.0) / (mantisse + 1.0)
    c = s * s
    serie = 1.0 + c * (1.0 / 3.0 + c * (1.0 / 5.0 + c * (1.0 / 7.0 + c * (1.0 / 9.0 + c * (1.0 / 11.0 + c * (1.0 / 13.0))))))
    return exposant * _LN_2 + 2.0 * s * serie


def _ucb1(noeud: tuple, masque: int) -> int:
    recompenses, visites, _, total = noeud
    quart, meilleur, choix = 0.25 * _logarithme(max(total[0], 1)), -1.0, _PAUSE
    for action in _CHOIX[masque]:
        n = visites[action]
        if n == 0:
            return action
        score = recompenses[action] / (n * _ECHELLE) + math.sqrt(quart / n)
        if score > meilleur:
            meilleur, choix = score, action
    return choix


def _jouer_sequence(u, noeuds: list, reglages: tuple) -> tuple:
    """Une sequence : (chemin dans l'arbre, capital final, vrai si le plancher a tenu)."""
    capital, sacre, plancher, plafond, coffre, (prix, visiteurs, second, conversion, part_variable) = reglages
    essais, bilingue, chemin, courant, dans_arbre = [1.0, 1.0, 1.0], False, [], 0, True
    for _ in range(_DECADES):
        libre = min(capital - max(plancher, coffre), plafond)
        cible = min(sacre, plancher + capital - sacre)
        masque = 1 << _PAUSE | sum(1 << a for a in range(_PAUSE) if COUTS[a] <= libre)
        if bilingue:
            masque &= ~(1 << _DUPLIQUER)
        if capital <= sacre or coffre >= cible:
            masque &= ~(1 << _SECURISER)
        if dans_arbre:
            noeud = noeuds[courant]
            action = _ucb1(noeud, masque)
            chemin.append((noeud, action))
            if noeud[2][action]:
                courant = noeud[2][action]
            elif noeud[1][action] >= _VISITES_AVANT_NOEUD and len(noeuds) < _NOEUDS_MAX:
                noeud[2][action] = courant = len(noeuds)
                noeuds.append(_noeud())
            else:
                dans_arbre = False
        else:
            permises = _CHOIX[masque]
            action = permises[int(u() * len(permises))]

        if action == _SECURISER:
            coffre = cible
        capital -= COUTS[action]
        activite = 2.0
        if action == 0:
            prix *= 1.0 + max(0.5 * (u() - 0.4), 0.0) / essais[0]
            essais[0] += 1.0
        elif action == 1:
            conversion = min(conversion * (1.0 + max(0.6 * (u() - 0.4), 0.0) / essais[1]), 1.0)
            essais[1] += 1.0
        elif action == 2:
            visiteurs *= 1.0 + (0.2 + 0.5 * u()) / essais[2]
            essais[2] += 1.0
        elif action == _DUPLIQUER:
            visiteurs += second * (0.2 + 0.6 * u())
            bilingue = True
        elif action == _PAUSE:
            activite = 1.0
        ventes = int(visiteurs * conversion * activite * u() + u())
        capital += ventes * int(prix * (1.0 - part_variable) - 25.0)
        if action != _PAUSE and u() < _PROBA_IMPREVU:
            capital -= min(int(500.0 + 2_500.0 * u()), capital - coffre)
        if capital < plancher:
            return chemin, capital, False
    return chemin, capital, True


def _noeud() -> tuple:
    return [0] * 6, [0] * 6, [0] * 6, [0]  # recompenses, visites, enfants, total


def _simuler_python(sequences: int, graine: int, reglages: tuple) -> dict:
    cumuls, arbres = [[0, 0, 0, 0] for _ in ACTIONS], min(-(-sequences // _PAR_ARBRE), _ARBRES_MAX)
    plancher = reglages[2]
    for rang in range(arbres):
        noeuds = [_noeud()]
        for index in range(sequences * rang // arbres, sequences * (rang + 1) // arbres):
            chemin, capital, vivant = _jouer_sequence(_tirages(graine, index), noeuds, reglages)
            gain = max(capital - plancher, 0) if vivant else 0
            recompense = gain * _ECHELLE // (gain + _DEMI_GAIN)
            for noeud, action in chemin:
                noeud[0][action] += recompense
                noeud[1][action] += 1
                noeud[3][0] += 1
            for k, valeur in enumerate((1, recompense, capital, int(not vivant))):
                cumuls[chemin[0][1]][k] += valeur
    meilleure = _PAUSE
    for action in range(6):
        if cumuls[action][:2] > cumuls[meilleure][:2]:
            meilleure = action
    return {"actions": [tuple(c) for c in cumuls], "meilleure": meilleure, "arbres": arbres, "fils": 1, "memoire": 0}


def _superiorite(a: int, b: int, c: int, d: int) -> float:
    """P(Y > X) pour X ~ Beta(a, b) et Y ~ Beta(c, d) : somme finie de termes positifs."""
    a, b, c, d = float(a), float(b), float(c), float(d)
    somme, terme, i, j = 0.0, 1.0, 0.0, 0.0
    while i < c:
        somme += terme
        terme *= (a + i) * (d + i) / ((a + b + d + i) * (1.0 + i))
        i += 1.0
        while somme > 1.0 and j < a:
            facteur = (b + j) / (b + d + j)
            somme *= facteur
            terme *= facteur
            j += 1.0
    while j < a and somme > 0.0:
        somme *= (b + j) / (b + d + j)
        j += 1.0
    return min(somme, 1.0)


def _ab_python(va: int, ca: int, vb: int, cb: int, alpha: int, beta: int) -> tuple:
    aa, ba, ab, bb = alpha + ca, beta + va - ca, alpha + cb, beta + vb - cb
    ma, mb = aa / (aa + ba), ab / (ab + bb)
    perte_b = ma * _superiorite(ab, bb, aa + 1, ba) - mb * _superiorite(ab + 1, bb, aa, ba)
    perte_a = mb * _superiorite(aa, ba, ab + 1, bb) - ma * _superiorite(aa + 1, ba, ab, bb)
    return _superiorite(aa, ba, ab, bb), max(perte_a, 0.0), max(perte_b, 0.0), ma, mb


# --- pont
def rust_disponible() -> bool:
    return hasattr(_rust, "simuler_mcts_venture_rust") and hasattr(_rust, "evaluer_ab_test_bayesien_rust")


def _moteur(moteur: str | None) -> str:
    _exiger(moteur in (None, "rust", "python"), "moteur : rust, python ou None")
    _exiger(moteur != "rust" or rust_disponible(), "noyau Rust absent : maturin develop --release dans rust_core")
    return moteur or ("rust" if rust_disponible() else "python")


def hypotheses_offre(opportunite: Mapping, taux_intention: float | None = None) -> dict:
    """Offre simulee, tiree des tables de l'etape 102. Un taux d'intention mesure remplace la conversion supposee."""
    _exiger(isinstance(opportunite, Mapping) and opportunite.get("archetype") in en.ARCHETYPES
            and opportunite.get("marche") in en.MARCHES, "opportunite : archetype et marche connus attendus")
    marche = en.MARCHES.index(opportunite["marche"])
    bas, haut, variable, _, *audience, conversion, _ = en._TABLE[en.ARCHETYPES.index(opportunite["archetype"])]
    panier = opportunite.get("panier_moyen_eur")
    concurrence = en._CONCURRENCE
    return {"prix": (bas + haut) / 2 if panier is None else float(_centimes(panier, "panier_moyen_eur")),
            "visiteurs": audience[marche] / _DECADES,
            "visiteurs_second": audience[1 - marche] / _DECADES * concurrence[1 - marche] / concurrence[marche],
            "conversion": conversion * concurrence[marche] if taux_intention is None else taux_intention * float(vd.ACHATS_PAR_INTENTION),
            "part_variable": variable + en._TAUX[marche]}


_HYPOTHESES = {"prix": 1e6, "visiteurs": 1e5, "visiteurs_second": 1e5, "conversion": 1.0, "part_variable": 1.0}


def simuler_mcts_venture(hypotheses: Mapping, capital_eur=100, coffre_eur=0, *, sequences: int | None = None, graine: int = GRAINE,
                         fils: int = FILS_MAX, moteur: str | None = None) -> dict:
    """Meilleure premiere action sur 90 jours. Montants simules en EUR : ce sont des hypotheses, pas des previsions."""
    moteur = _moteur(moteur)
    sequences = (SEQUENCES if moteur == "rust" else SEQUENCES_REPLI) if sequences is None else sequences
    for nom, valeur, haut in (("sequences", sequences, _SEQUENCES_MAX), ("fils", fils, 1 << 16)):
        _exiger(type(valeur) is int and 1 <= valeur <= haut, f"{nom} : un entier de 1 a {haut}")
    _exiger(type(graine) is int and 0 <= graine <= _MASQUE64, "graine : un entier positif de 64 bits")
    _exiger(isinstance(hypotheses, Mapping) and set(hypotheses) == set(_HYPOTHESES), f"hypotheses : {', '.join(_HYPOTHESES)}")
    offre = tuple(hypotheses[nom] for nom in _HYPOTHESES)
    _exiger(all(isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= haut
                for v, haut in zip(offre, _HYPOTHESES.values(), strict=True)), "hypotheses : nombres hors limites")
    capital, coffre = _centimes(capital_eur, "capital"), _centimes(coffre_eur, "coffre")
    _exiger(capital >= PLANCHER, "capital sous 75 EUR : arret d'urgence, aucune sequence a simuler")
    _exiger(0 <= coffre <= min(capital, SACRE), "coffre : de 0 a 100 EUR, dans la limite du capital")
    reglages = (capital, SACRE, PLANCHER, PLAFOND_AUTONOME, coffre, tuple(map(float, offre)))
    depart = time.perf_counter()
    if moteur == "rust":
        brut = _rust.simuler_mcts_venture_rust(sequences, graine, min(fils, FILS_MAX, os.cpu_count() or 1), *reglages)
    else:
        brut = _simuler_python(sequences, graine, reglages)
    duree = time.perf_counter() - depart
    actions = {}
    for nom, cout, (visites, recompense, somme, ruines) in zip(ACTIONS, COUTS, brut["actions"], strict=True):
        n = max(visites, 1)
        actions[nom] = {"visites": visites, "cout_eur": cout / 100, "recompense_millioniemes": recompense // n,
                        "capital_final_simule_eur": round(somme / n / 100, 2) if visites else None, "part_ruine": round(ruines / n, 6)}
    return {"meilleure_action": ACTIONS[brut["meilleure"]], "actions": actions, "sequences": sequences, "horizon_jours": 90,
            "graine": graine, "arbres": brut["arbres"], "fils": brut["fils"], "memoire_estimee_octets": brut["memoire"],
            "moteur": moteur, "hypotheses": dict(zip(_HYPOTHESES, reglages[-1], strict=True)), "duree_s": duree}


def evaluer_ab_test_bayesien(visiteurs_a: int, conversions_a: int, visiteurs_b: int, conversions_b: int, *, alpha: int = 1,
                             beta: int = 1, moteur: str | None = None) -> dict:
    """Probabilite que B batte A et perte attendue de chaque choix, en points de conversion. Loi a priori Beta(alpha, beta)."""
    moteur, mesures = _moteur(moteur), (visiteurs_a, conversions_a, visiteurs_b, conversions_b)
    _exiger(all(type(v) is int and 0 <= v <= _VISITEURS_MAX for v in mesures), f"mesures : des entiers de 0 a {_VISITEURS_MAX}")
    _exiger(conversions_a <= visiteurs_a and conversions_b <= visiteurs_b, "plus de conversions que de visiteurs")
    _exiger(all(type(v) is int and 1 <= v <= _PRIORI_MAX for v in (alpha, beta)), f"loi a priori : des entiers de 1 a {_PRIORI_MAX}")
    calcul = _rust.evaluer_ab_test_bayesien_rust if moteur == "rust" else _ab_python
    superiorite, perte_a, perte_b, moyenne_a, moyenne_b = calcul(*mesures, alpha, beta)
    if superiorite >= CONFIANCE_CRO and perte_b <= PERTE_CRO:
        decision = "ADOPTER_B"
    elif superiorite <= 1 - CONFIANCE_CRO and perte_a <= PERTE_CRO:
        decision = "GARDER_A"
    else:
        decision = "PROLONGER_TEST"
    return {"probabilite_superiorite_b": superiorite, "perte_attendue_si_a": perte_a, "perte_attendue_si_b": perte_b,
            "conversion_moyenne_a": moyenne_a, "conversion_moyenne_b": moyenne_b, "decision": decision, "moteur": moteur}


# --- regles Z3
_ENTIERS = ("capital_centimes", "coffre_centimes", "depense_centimes")
_BOOLEENS = ("reinvestissement", "autonomie_humaine_requise", "demande_reelle_positive")
_ENTIERS_CONSEIL = ("fils", "memoire_octets", "recompense_coup", "recompense_pause", "motifs_de_rejet", "alertes_contenu")
_CONSEIL = _ENTIERS_CONSEIL + tuple(en.EXIGENCES_LEGALES)


def _regle(s: Mapping) -> dict:
    """Obligations d'une depense, communes a la preuve generale et a chaque decision. Montants en centimes."""
    depense, reste = s["depense_centimes"], s["capital_centimes"] - s["depense_centimes"]
    return {
        "capital_residuel_au_moins_75_eur": reste >= PLANCHER,
        "depense_autonome_au_plus_30_eur": z3.And(depense >= 0, depense <= PLAFOND_AUTONOME),
        "coffre_sacre_intact": z3.Or(depense == 0, reste >= s["coffre_centimes"]),
        "reinvestissement_sur_surplus_net": z3.Implies(s["reinvestissement"], reste >= SACRE),
        "autonomie_sans_humain": z3.Not(s["autonomie_humaine_requise"]),
        "demande_reelle_prouvee": z3.Or(depense == 0, s["demande_reelle_positive"]),
        "certitude_z3_totale": s["certitude_z3"] == 1,
    }


def _regle_conseil(s: Mapping) -> dict:
    return {
        **_regle(s),
        "coup_au_moins_egal_a_la_pause": s["recompense_coup"] >= s["recompense_pause"],
        "gouverneur_thermique_respecte": z3.And(s["fils"] <= FILS_MAX, s["memoire_octets"] < MEMOIRE_MAX_OCTETS),
        "idee_admissible": s["motifs_de_rejet"] == 0,
        "contenu_sans_alerte": s["alertes_contenu"] == 0,
        **{f"conformite_{nom}": s[nom] for nom in en.EXIGENCES_LEGALES},
    }


ROLES = {
    "Chasseur de Revenus": ("coup_au_moins_egal_a_la_pause", "demande_reelle_prouvee"),
    "Controleur FinOps": ("capital_residuel_au_moins_75_eur", "depense_autonome_au_plus_30_eur", "coffre_sacre_intact",
                          "reinvestissement_sur_surplus_net", "gouverneur_thermique_respecte"),
    "Juriste RGPD et Ethique": ("idee_admissible", "contenu_sans_alerte", *(f"conformite_{nom}" for nom in en.EXIGENCES_LEGALES)),
    "Juge Z3": ("autonomie_sans_humain", "certitude_z3_totale"),
}


def _symboles(ctx) -> dict:
    entiers, booleens = _ENTIERS + _ENTIERS_CONSEIL, _BOOLEENS + tuple(en.EXIGENCES_LEGALES)
    return {**{nom: z3.Int(nom, ctx) for nom in entiers}, **{nom: z3.Bool(nom, ctx) for nom in booleens},
            "certitude_z3": z3.Real("certitude_z3", ctx)}


@functools.lru_cache(maxsize=1)
def _prouver() -> tuple:
    ctx = z3.Context()
    s = _symboles(ctx)
    capital, coffre, depense = (s[nom] for nom in _ENTIERS)
    permis, reste = z3.And(*_regle(s).values()), capital - depense
    theoremes = {
        "le_capital_reste_au_moins_a_75_eur": reste >= PLANCHER,
        "jamais_plus_de_30_eur_sans_humain": depense <= PLAFOND_AUTONOME,
        "la_certitude_est_de_100_pct": s["certitude_z3"] == 1,
        "aucune_tache_humaine": z3.Not(s["autonomie_humaine_requise"]),
        "une_depense_exige_une_demande_reelle": z3.Implies(depense > 0, s["demande_reelle_positive"]),
        "le_coffre_n_est_jamais_entame": z3.Implies(coffre <= capital, coffre <= reste),
        "le_reinvestissement_laisse_100_eur": z3.Implies(s["reinvestissement"], reste >= SACRE),
        "avec_100_eur_la_depense_ne_depasse_pas_25_eur": z3.Implies(capital == SACRE, depense <= SACRE - PLANCHER),
        "sous_75_eur_rien_ne_passe": capital >= PLANCHER,
    }

    def resoudre(*formules):
        solveur = vd._solveur(ctx)
        solveur.add(*formules)
        return solveur.check()

    preuves = {nom: resoudre(permis, z3.Not(theoreme)) == z3.unsat for nom, theoreme in theoremes.items()}
    temoins = {
        "30_eur_seuls_avec_105_eur": resoudre(permis, depense == PLAFOND_AUTONOME, capital == PLANCHER + PLAFOND_AUTONOME) == z3.sat,
        "reinvestir_30_eur_sur_130": resoudre(permis, s["reinvestissement"], depense == PLAFOND_AUTONOME, coffre == SACRE,
                                             capital == SACRE + PLAFOND_AUTONOME) == z3.sat,
        "coup_du_conseil_possible": resoudre(*_regle_conseil(s).values(), depense == 1_000) == z3.sat,
    }
    return preuves, temoins


def prouver_regles() -> dict:
    """Prouve les regles de depense pour tout montant et tout capital, et qu'elles laissent des depenses possibles."""
    preuves, temoins = _prouver()
    return {"prouve": all(preuves.values()) and all(temoins.values()), "theoremes": dict(preuves), "temoins": dict(temoins)}


def _juger(faits: Mapping, conseil: bool) -> dict:
    """Obligations et statut, a partir des seuls faits. Un fait inconnu (None) laisse son obligation INDECISE.

    Pour le conseil, la certitude n'est pas fournie : c'est la part des autres obligations qui sont demontrees."""
    attendus = {*_ENTIERS, *_BOOLEENS, *(_CONSEIL if conseil else ("certitude_z3",))}
    _exiger(set(faits) == attendus, "faits : liste incomplete ou inconnue")
    ctx = z3.Context()
    solveur, s = vd._solveur(ctx), _symboles(ctx)
    for nom in sorted(attendus - {"certitude_z3"}):
        valeur = faits[nom]
        if valeur is None and nom not in _ENTIERS:
            continue
        _exiger(type(valeur) is (int if nom in _ENTIERS + _ENTIERS_CONSEIL else bool), f"fait illisible : {nom}")
        solveur.add(s[nom] == valeur)

    def etat(formule) -> str:
        if solveur.check(z3.Not(formule)) == z3.unsat:
            return "DEMONTREE"
        return "REFUTEE" if solveur.check(formule) == z3.unsat else "INDECISE"

    regles = _regle_conseil(s) if conseil else _regle(s)
    totale = regles.pop("certitude_z3_totale")
    etats = {nom: etat(formule) for nom, formule in regles.items()}
    if conseil:
        certitude = Fraction(sum(e == "DEMONTREE" for e in etats.values()), len(etats))
    else:
        certitude = Fraction(faits["certitude_z3"])
    solveur.add(s["certitude_z3"] == vd._reel(certitude, ctx))
    etats["certitude_z3_totale"] = etat(totale)
    accord = all(e == "DEMONTREE" for e in etats.values())
    verdict = {"obligations": etats, "certitude_z3": float(certitude) if certitude == 1 else min(float(certitude), math.nextafter(1, 0)),
               "motifs": [f"{nom} : {e.lower()}" for nom, e in etats.items() if e != "DEMONTREE"]}
    if not conseil:
        return {"statut": DEPENSE_CERTIFIEE if accord else VETO, **verdict}
    avis = [{"agent": agent, "avis": "FAVORABLE" if all(etats[nom] == "DEMONTREE" for nom in noms) else "OPPOSE",
             "motifs": [f"{nom} : {etats[nom].lower()}" for nom in noms if etats[nom] != "DEMONTREE"]} for agent, noms in ROLES.items()]
    return {"statut": CERTIFIE if accord else VETO, **verdict, "avis": avis}


def _sceller(contenu: Mapping) -> str:
    """Empreinte SHA-256, sans les champs qui la portent ni la duree, qui varie d'un appel a l'autre."""
    return vd._empreinte({nom: v for nom, v in contenu.items() if nom not in ("empreinte", "signature", "traceparent", "duree_mcts_ms")})


# --- coffre
class GestionnaireCompounding100Eur:
    """Coffre sacre et effet boule de neige. Tient les comptes, n'execute aucun paiement. Utilisable depuis plusieurs fils."""

    def __init__(self, capital_eur=100, coffre_eur=0) -> None:
        """Par defaut, les 100 EUR de depart. Autres valeurs : reprise d'un etat deja constate."""
        self._capital, self._coffre = _centimes(capital_eur, "capital"), _centimes(coffre_eur, "coffre")
        _exiger(self._capital >= 0 and 0 <= self._coffre <= SACRE, "capital positif et coffre de 0 a 100 EUR attendus")
        _exiger(prouver_regles()["prouve"], "regles non prouvees : aucun mouvement admis")
        self._arret, self._references, self._journal, self._verrou = self._capital < PLANCHER, set(), [], threading.RLock()
        self._proteger()
        self._noter("OUVERTURE", 0, "capital de depart", "OUVERT")

    @property
    def capital_eur(self) -> float:
        return self._capital / 100

    @property
    def coffre_eur(self) -> float:
        """Montant isole, qu'aucune depense ne peut entamer. Ne baisse jamais."""
        return self._coffre / 100

    @property
    def capital_sacre_isole(self) -> bool:
        return self._coffre == SACRE

    @property
    def surplus_net_eur(self) -> float:
        """Ce qui depasse 100 EUR : seul montant reinvestissable."""
        return max(self._capital - SACRE, 0) / 100

    @property
    def engageable_eur(self) -> float:
        """Depense maximale d'une decision, si toutes les autres obligations sont tenues."""
        return 0.0 if self._arret else max(min(self._capital - max(PLANCHER, self._coffre), PLAFOND_AUTONOME), 0) / 100

    @property
    def arret_urgence(self) -> bool:
        return self._arret

    @property
    def journal(self) -> list[dict]:
        return [dict(ligne) for ligne in self._journal]

    def _proteger(self) -> None:
        if self._capital > SACRE:
            self._coffre = max(self._coffre, min(SACRE, PLANCHER + self._capital - SACRE))

    def _noter(self, genre: str, montant: int, sujet: str, statut: str) -> dict:
        ligne = {"rang": len(self._journal), "precedent": self._journal[-1]["sha256"] if self._journal else "0" * 64, "genre": genre,
                 "montant_centimes": montant, "sujet": _ascii(sujet)[:200], "statut": statut, "capital_centimes": self._capital,
                 "coffre_centimes": self._coffre, "arret_urgence": self._arret}
        ligne["sha256"] = vd._empreinte(ligne)
        self._journal.append(ligne)
        return dict(ligne)

    def _reference(self, reference) -> None:
        _exiger(isinstance(reference, str) and reference.strip(), "reference : le numero du mouvement reel est attendu")
        _exiger(reference not in self._references, "reference deja enregistree : mouvement refuse")

    def encaisser(self, brut_eur, frais_eur, reference: str) -> dict:
        """Inscrit un encaissement reel, frais deduits, et met aussitot a l'abri les benefices nets. Une reference ne sert qu'une fois."""
        brut, frais = _centimes(brut_eur, "brut"), _centimes(frais_eur, "frais")
        _exiger(0 < brut and 0 <= frais <= brut, "encaissement : un brut positif et des frais au plus egaux")
        with self._verrou:
            self._reference(reference)
            self._references.add(reference)
            self._capital += brut - frais
            self._proteger()
            return self._noter("ENCAISSEMENT", brut - frais, reference, "INSCRIT")

    def constater_perte(self, montant_eur, reference: str) -> dict:
        """Inscrit une perte subie (remboursement, litige). Elle ne se refuse pas ; sous 75 EUR, l'arret d'urgence est definitif."""
        montant = _centimes(montant_eur, "perte")
        _exiger(0 < montant, "perte : un montant positif")
        with self._verrou:
            self._reference(reference)
            self._references.add(reference)
            self._capital -= montant
            self._arret |= self._capital < PLANCHER
            return self._noter("PERTE", montant, reference, "ARRET_URGENCE" if self._arret else "INSCRIT")

    def faits(self, depense: int, reinvestissement: bool = False) -> dict:
        return {"capital_centimes": self._capital, "coffre_centimes": self._coffre, "depense_centimes": depense,
                "reinvestissement": reinvestissement}

    def demander_depense(self, montant_eur, *, certitude_z3=None, demande_reelle_positive: bool | None = None,
                         autonomie_humaine_requise: bool | None = None, reinvestissement: bool = False, sujet: str = "") -> dict:
        """Juge une depense par Z3 et la debite si elle est certifiee. Ce qui n'est pas dit vaut refus."""
        montant = _centimes(montant_eur, "depense")
        _exiger(montant > 0, "depense : au moins un centime")
        _exiger(certitude_z3 is None or isinstance(certitude_z3, (int, float, Fraction)) and not isinstance(certitude_z3, bool)
                and 0 <= certitude_z3 <= 1, "certitude_z3 : un nombre de 0 a 1")
        with self._verrou:
            verdict = _juger({**self.faits(montant, reinvestissement), "autonomie_humaine_requise": autonomie_humaine_requise,
                              "demande_reelle_positive": demande_reelle_positive, "certitude_z3": certitude_z3 or 0}, False)
            if self._arret and verdict["statut"] != VETO:
                verdict = {**verdict, "statut": VETO, "motifs": ["arret_urgence : definitif"]}
            if verdict["statut"] == DEPENSE_CERTIFIEE:
                self._capital -= montant
            ligne = self._noter("REINVESTISSEMENT" if reinvestissement else "DEPENSE", montant, sujet, verdict["statut"])
            return {**verdict, "montant_eur": montant / 100, "capital_eur": self.capital_eur, "coffre_eur": self.coffre_eur,
                    "sha256": ligne["sha256"]}

    def verifier_journal(self) -> bool:
        """Vrai si le journal est intact et finit sur le capital courant."""
        precedent = "0" * 64
        for rang, ligne in enumerate(self._journal):
            corps = {nom: v for nom, v in ligne.items() if nom != "sha256"}
            if (ligne["rang"], ligne["precedent"], ligne["sha256"]) != (rang, precedent, vd._empreinte(corps)):
                return False
            precedent = ligne["sha256"]
        return (self._journal[-1]["capital_centimes"], self._journal[-1]["coffre_centimes"]) == (self._capital, self._coffre)


# --- conseil
class GrandConseilStrategique:
    """Quatre roles jugent le meilleur coup de la recherche. Aucun effet : le conseil autorise, il ne depense pas."""

    def __init__(self, gestionnaire: GestionnaireCompounding100Eur | None = None, *, cle: bytes | None = None,
                 cle_certificat: bytes | None = None, traceur: td.TraceurDecisions | None = None) -> None:
        """`cle` signe les verdicts. `cle_certificat` : exige des certificats de demande signes de cette cle."""
        _exiger(all(c is None or isinstance(c, bytes) and len(c) >= 16 for c in (cle, cle_certificat)), "cle : au moins 16 octets")
        self.gestionnaire = gestionnaire or GestionnaireCompounding100Eur()
        self._cle, self._cle_certificat = cle, cle_certificat
        self.traceur = traceur or td.TraceurDecisions("conseil-strategique")

    def _demande_reelle(self, idee: Mapping, certificat) -> bool:
        """Vrai si le certificat est intact, au vert, et delivre pour cette idee sur ce marche."""
        return (isinstance(certificat, Mapping) and certificat.get("statut") == vd.FEU_VERT
                and vd.verifier_certificat(certificat, self._cle_certificat) and certificat.get("opportunite") == idee.get("id")
                and all(certificat.get(nom) == idee.get(nom) for nom in ("titre", "archetype", "marche")))

    def deliberer(self, opportunite: Mapping, certificat_demande: Mapping | None = None, *, mesures_cro: tuple | None = None,
                  sequences: int | None = None, graine: int = GRAINE, moteur: str | None = None, parent=None) -> dict:
        """Cherche le meilleur coup, le soumet aux quatre roles et rend un verdict scelle.

        `mesures_cro` : (visiteurs A, conversions A, visiteurs B, conversions B) d'un test en cours."""
        gestionnaire = self.gestionnaire
        with self.traceur.span("conseil.deliberer", "TRIBUNAL", parent=parent) as span:
            demande = isinstance(opportunite, Mapping) and self._demande_reelle(opportunite, certificat_demande)
            hypotheses = hypotheses_offre(opportunite, certificat_demande["taux_intention"] if demande else None)
            cro = None if mesures_cro is None else evaluer_ab_test_bayesien(*mesures_cro, moteur=moteur)
            with gestionnaire._verrou:
                faits = gestionnaire.faits(0)
            simulation, duree, coup = None, 0.0, "pause_preventive"
            if faits["capital_centimes"] >= PLANCHER:
                simulation = simuler_mcts_venture(hypotheses, faits["capital_centimes"] / 100,
                                                  min(faits["coffre_centimes"], faits["capital_centimes"]) / 100,
                                                  sequences=sequences, graine=graine, moteur=moteur)
                duree, coup = simulation.pop("duree_s"), simulation["meilleure_action"]
            notes = simulation["actions"] if simulation else {}
            conformite = en._conformite(opportunite) or dict.fromkeys(en.EXIGENCES_LEGALES, False)
            rejets, alertes = [_ascii(m) for m in en.motifs_de_rejet(opportunite)], fo.scanner_package(opportunite)
            faits |= {
                "depense_centimes": COUTS[ACTIONS.index(coup)], "demande_reelle_positive": demande,
                "autonomie_humaine_requise": opportunite.get("autonomie_humaine_requise") is not False,
                "fils": simulation["fils"] if simulation else 0,
                "memoire_octets": simulation["memoire_estimee_octets"] if simulation else 0,
                "recompense_coup": notes[coup]["recompense_millioniemes"] if notes else 0,
                "recompense_pause": notes["pause_preventive"]["recompense_millioniemes"] if notes else 0,
                "motifs_de_rejet": len(rejets), "alertes_contenu": len(alertes), **conformite,
            }
            contenu = {"schema": SCHEMA, "version": VERSION, "opportunite": opportunite.get("id"), "coup": coup,
                       "depense_eur": faits["depense_centimes"] / 100, "faits": faits, **_juger(faits, True),
                       "arret_urgence": faits["capital_centimes"] < PLANCHER or gestionnaire.arret_urgence,
                       "rejets": rejets, "alertes": alertes, "simulation": simulation, "cro": cro}
            if contenu["arret_urgence"]:
                contenu |= {"statut": VETO, "motifs": [*contenu["motifs"], "arret_urgence : definitif"]}
            empreinte = _sceller(contenu)
            span.attribuer(coup=coup, statut=contenu["statut"], certitude_z3=contenu["certitude_z3"])
            span.garde_fou("verdict_conseil", empreinte, td.PROUVE if contenu["statut"] == CERTIFIE else td.REFUTE)
            if contenu["statut"] != CERTIFIE:
                span.bloquer(VETO)
            return {**contenu, "empreinte": empreinte, "signature": vd._signer(empreinte, self._cle) if self._cle else None,
                    "traceparent": span.traceparent, "duree_mcts_ms": round(duree * 1_000, 3)}


def verifier_verdict(verdict: Mapping, cle: bytes | None = None) -> bool:
    """Vrai si le verdict est intact et se redemontre a partir de ses faits. Avec une cle, si la signature est la sienne."""
    try:
        empreinte, juge = _sceller(verdict), _juger(verdict["faits"], True)
        if verdict["arret_urgence"]:
            juge |= {"statut": VETO, "motifs": [*juge["motifs"], "arret_urgence : definitif"]}
        cout = COUTS[ACTIONS.index(verdict["coup"])]
        signe = cle is None or hmac.compare_digest(str(verdict["signature"]), vd._signer(empreinte, cle))
        return bool(hmac.compare_digest(str(verdict["empreinte"]), empreinte) and signe and verdict["faits"]["depense_centimes"] == cout
                    and all(verdict[nom] == valeur for nom, valeur in juge.items()))
    except (AttributeError, KeyError, TypeError, ValueError, z3.Z3Exception):
        return False


def main() -> int:
    print("Mesures et conformite inventees pour la demonstration. Montants simules : hypotheses, pas des previsions.")
    idee = {**next(n for n in en.catalogue_niches() if n["id"] == "micro_outil_saas-2-fr"), "panier_moyen_eur": 19,
            "conformite": dict.fromkeys(en.EXIGENCES_LEGALES, True)}
    certificat = vd.ValidateurDemandeReelle().evaluer_traction_et_certifier_z3(
        idee, {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": 160, "cout_eur": 0})
    intact = prouver_regles()["prouve"]
    for nom, preuve in (("avec demande prouvee", certificat), ("sans demande prouvee", None)):
        verdict = GrandConseilStrategique().deliberer(idee, preuve, mesures_cro=(1_000, 50, 1_000, 80))
        intact &= verifier_verdict(verdict)
        simulation = verdict["simulation"]
        print(f"  {nom} : {verdict['coup']} ({verdict['depense_eur']:.2f} EUR), {verdict['statut']}, {simulation['sequences']} sequences "
              f"en {verdict['duree_mcts_ms']:.0f} ms ({simulation['moteur']}, {simulation['fils']} fils), sceau {verdict['empreinte'][:16]}")
        for avis in verdict["avis"]:
            print(f"    {avis['agent']} : {avis['avis']} {'; '.join(avis['motifs'])}")
    return 0 if intact else 1


if __name__ == "__main__":
    raise SystemExit(main())
