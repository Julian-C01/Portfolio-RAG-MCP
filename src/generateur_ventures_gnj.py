"""Générateur de ventures GNJ : mémoire génétique entre vagues, plans d'action, retours réels (v1.91, étape 101).

    from src.generateur_ventures_gnj import GenerateurVenturesGNJ
    generateur = GenerateurVenturesGNJ()
    generateur.apprendre_vague(bilan_colisee, anticorps)
    plans = generateur.generer_propositions_autonomes(bilan_colisee, anticorps, capital_disponible=100.0)
    generateur.enregistrer_retour_reel(plans[0]["id"], revenu_reel_eur=290.0, clients_reels=1)
    memoire = generateur.exporter()  # du JSON ; GenerateurVenturesGNJ(memoire) reprend au même point

Mémoire génétique. Une vague du Colisée part toujours de zéro. `evoluer` prend ses stratégies survivantes et les champions
des vagues passées, les croise avec l'opérateur du Colisée sur trois générations, puis note chaque génome sur un banc
fixe : les mêmes 2 000 vies, dans le marché le plus dur d'une vague standard. Deux champions sont gardés par niche. Le
score de référence de chaque niche ne baisse donc jamais. Comme ce banc sert aussi à choisir, il flatte les élus ;
`capital_controle` les mesure sur 2 000 autres vies, qui ne servent à aucun choix : c'est le chiffre à croire.

Plans. Chaque offre du `CATALOGUE` est rapprochée des génomes : affinité de la niche avec la verticale, score du génome,
panier. Montant et tokens sont calculés pour tenir sous les anticorps en vigueur et sous les plus stricts des cinq
dernières vagues, avec 20 % de marge. Les plans d'un même lot tiennent ensemble au-dessus du plancher de 75 EUR.

Retours réels. Ils corrigent, par verticale, la confiance, le nombre de clients attendus et le panier. Ces trois valeurs
sont recalculées depuis les retours à chaque lecture : corriger un retour suffit à corriger l'apprentissage.

Limites.
- Le module propose, il ne décide pas : un plan n'engage rien tant que le tribunal de l'étape 99 ne l'a pas approuvé, et
  aucun retour ne modifie un seuil, le capital ou une règle Z3.
- Prix, contacts et budgets du `CATALOGUE` sont des hypothèses à remplacer par des chiffres constatés. Les taux de
  conversion viennent d'un marché simulé. `clients_esperes` peut être sous 1 : `clients_attendus` vaut alors 1, le
  minimum pour que le plan ait un sens, pas une prévision.
- Les retours sont déclarés par un humain ; rien n'est lu chez Stripe."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Mapping
from decimal import ROUND_FLOOR
from fractions import Fraction

import numpy as np

from src import colisee_economique_10m as ce
from src import tribunal_colisee_z3 as tz

VERSION = "1.91"
SCHEMA = "usine-gnj/generateur-ventures/1"
VIES_AFFINAGE, GENERATIONS_AFFINAGE, ELITES_PAR_NICHE = 12_000, 3, 6
VIES_BANC, CHAMPIONS_PAR_NICHE = 2_000, 2
PROBA_REFERENCE = 0.07  # risque mensuel de la 12e génération d'une vague standard : 0,015 + 11 x 0,005
GRAINE_REFERENCE, GRAINE_CONTROLE, GRAINE_AFFINAGE = 101_001, 101_002, 101_003
MAX_HISTORIQUE, MEMOIRE_ANTICORPS, MAX_PLANS = 20, 5, 60
MAX_PROPOSITIONS_LOT, MAX_NOTES = 8, 500
PRUDENCE = Fraction(4, 5)  # part des plafonds qu'un plan s'autorise
MAX_TOKENS, DEPENSE_UTILE = 2 * tz.EURO, 1 * tz.EURO  # sous 1 EUR, un achat n'a pas de sens : le plan devient gratuit
POIDS_DEPART, POIDS_RATIO = 2, 2  # retours fictifs neutres : un seul résultat ne fait pas basculer une verticale
BORNES_CLIENTS, BORNES_PANIER = (0.1, 3.0), (0.25, 4.0)
PROPOSE = "PROPOSE"

VERTICALES = {  # nom affiché, et affinité de chaque niche du Colisée avec la verticale
    "revise_sup_edtech": ("Révise Sup (edtech)", {
        "formation": 1.0, "contenu_seo": 0.7, "micro_logiciel": 0.5, "impression_demande": 0.2}),
    "vitrines_locales_pme": ("Vitrines locales PME", {
        "boutique_specialisee": 1.0, "prospection_b2b": 0.8, "impression_demande": 0.5, "contenu_seo": 0.3}),
    "coffre_fort_ia_local": ("Coffre-fort IA local", {
        "audit_ia": 1.0, "support_ia": 0.7, "prospection_b2b": 0.4, "formation": 0.3}),
    "micro_outils_b2b": ("Micro-outils B2B", {
        "micro_logiciel": 1.0, "support_ia": 0.7, "audit_ia": 0.5, "prospection_b2b": 0.4}),
}

# Hypothèses de départ. panier : prix bas et haut ; contacts : personnes intéressées touchées en 30 jours ; budget en EUR.
CATALOGUE = {
    "fiches-quiz": {
        "verticale": "revise_sup_edtech", "titre": "Pack de fiches et quiz pour une matière du supérieur",
        "description": "Un pack de révision prêt à l'emploi sur une seule matière, vendu en ligne avant les partiels.",
        "canal": "page de vente et associations étudiantes partenaires", "panier": (9, 29), "contacts": 160, "budget": 8.0,
        "executions": 40, "achat": "affiches avec QR code pour les associations partenaires",
        "etapes": ("Choisir une matière et un examen daté", "Produire dix fiches et trois quiz, relus par un enseignant")},
    "revision-guidee": {
        "verticale": "revise_sup_edtech", "titre": "Session de révision guidée avant partiels",
        "description": "Une session en petit groupe, avec exercices corrigés et plan de révision personnalisé.",
        "canal": "inscription en ligne", "panier": (29, 79), "contacts": 70, "budget": 6.0,
        "executions": 25, "achat": "salle ou outil de visioconférence pour une séance",
        "etapes": ("Fixer une date, deux semaines avant un examen", "Préparer les exercices et leur corrigé")},
    "site-vitrine": {
        "verticale": "vitrines_locales_pme", "titre": "Site vitrine pour un commerce sans site",
        "description": "Un site d'une page, avec horaires, plan et avis, montré en maquette avant tout engagement.",
        "canal": "visite en boutique", "panier": (290, 690), "contacts": 40, "budget": 14.0,
        "executions": 30, "achat": "cartes imprimées avec QR code vers la maquette",
        "etapes": ("Choisir dix commerces sans site dans une même rue", "Préparer une maquette pour les trois premiers")},
    "refonte-site": {
        "verticale": "vitrines_locales_pme", "titre": "Remise à niveau d'un site de commerçant",
        "description": "Correction de l'affichage mobile, des horaires et de la vitesse d'un site existant.",
        "canal": "visite en boutique", "panier": (120, 290), "contacts": 50, "budget": 7.5,
        "executions": 30, "achat": "nom de domaine et hébergement de la démonstration",
        "etapes": ("Relever trois défauts mesurables sur dix sites", "Corriger une page à titre d'exemple")},
    "audit-documentaire": {
        "verticale": "coffre_fort_ia_local", "titre": "Audit documentaire avec coffre-fort IA local",
        "description": "Recherche sourcée dans les documents du client, sur sa machine, sans envoi vers un service en ligne.",
        "canal": "rendez-vous demandé par le client", "panier": (150, 450), "contacts": 35, "budget": 12.0,
        "executions": 20, "achat": "support chiffré pour la démonstration sur site",
        "etapes": ("Définir vingt questions types avec le client", "Installer le coffre-fort et indexer un dossier test")},
    "essai-coffre-fort": {
        "verticale": "coffre_fort_ia_local", "titre": "Essai payant du coffre-fort IA sur un dossier",
        "description": "Une demi-journée d'essai sur un seul dossier, avec les réponses et leurs sources.",
        "canal": "rendez-vous demandé par le client", "panier": (60, 150), "contacts": 45, "budget": 6.0,
        "executions": 20, "achat": "impression du compte rendu et déplacement local",
        "etapes": ("Choisir un dossier sans donnée sensible", "Mesurer les réponses justes sur dix questions")},
    "controle-factures": {
        "verticale": "micro_outils_b2b", "titre": "Outil de contrôle de factures pour TPE",
        "description": "Un outil qui signale les mentions manquantes et les totaux faux avant l'envoi d'une facture.",
        "canal": "page de vente", "panier": (19, 49), "contacts": 120, "budget": 9.0,
        "executions": 40, "achat": "nom de domaine et page de vente",
        "etapes": ("Réduire l'outil à cinq contrôles utiles", "Le faire essayer à trois TPE volontaires")},
    "tache-automatisee": {
        "verticale": "micro_outils_b2b", "titre": "Automatisation d'une tâche répétitive",
        "description": "Un script sur mesure pour une seule tâche de bureau, livré avec son mode d'emploi.",
        "canal": "page de vente", "panier": (90, 250), "contacts": 45, "budget": 5.0,
        "executions": 25, "achat": "hébergement d'une démonstration",
        "etapes": ("Chronométrer la tâche chez un volontaire", "Livrer une première version sur un cas réel")},
}
_RANG_NICHE = {niche[0]: rang for rang, niche in enumerate(ce._NICHES)}
_CODES = (tz.CAC, tz.TOKENS, tz.RESERVE)


class ErreurGenerateur(ValueError):
    """Donnée illisible ou insuffisante : la mémoire n'a pas changé."""


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurGenerateur(message)


def _borner(valeur: float, bornes: tuple) -> float:
    return min(max(valeur, bornes[0]), bornes[1])


# --- Génomes --------------------------------------------------------------------------------------------------------

def _genome(strategie: Mapping) -> tuple:
    """(rang de la niche, conversion, panier, exécutions, tokens), la forme que croise le Colisée."""
    try:
        genome = (_RANG_NICHE[strategie["niche"]], *(float(strategie[cle]) for cle in (
            "taux_conversion", "panier_moyen", "executions_par_mois", "tokens_par_execution")))
    except (KeyError, TypeError, ValueError) as erreur:
        raise ErreurGenerateur(f"génome illisible ({type(erreur).__name__} : {erreur})") from None
    _exiger(all(bas <= gene <= haut for gene, (bas, haut) in zip(genome[1:], ce._BORNES, strict=True)),
            "génome hors des bornes du Colisée")
    return genome


def _strategies(resultat_colisee: Mapping) -> list[tuple]:
    liste = resultat_colisee.get("strategies_survivantes") if isinstance(resultat_colisee, Mapping) else None
    _exiger(isinstance(liste, list), "bilan du Colisée : strategies_survivantes, liste attendue")
    return [_genome(strategie) for strategie in liste]


def _eprouver(genomes: list[tuple], graine: int) -> list[tuple[float, float]]:
    """(capital moyen, survie en %) de chaque génome, tous sur les mêmes vies du marché de référence."""
    flux, notes = ce._flux(ce._clef(graine, 0), 0, VIES_BANC), []
    for debut in range(0, len(genomes), 8):
        lot = genomes[debut:debut + 8]
        colonnes = [np.repeat(colonne, VIES_BANC) for colonne in np.array(lot, dtype=float).T]
        vie = ce._vivre(np.tile(flux, len(lot)), colonnes[0].astype(np.int64), colonnes[1:], ce.CAPITAL, PROBA_REFERENCE)
        for rang in range(len(lot)):
            part = slice(rang * VIES_BANC, (rang + 1) * VIES_BANC)
            notes.append((ce._micro(vie["capital"][part]) / 1e6 / VIES_BANC, 100.0 * float(vie["vivante"][part].mean())))
    return notes


def _podiums(champions: Iterable[dict]) -> list[dict]:
    """Les meilleurs de chaque niche, sans doublon, du plus riche au moins riche."""
    gardes, vus, places = [], set(), dict.fromkeys(_RANG_NICHE, CHAMPIONS_PAR_NICHE)
    for champion in sorted(champions, key=lambda c: (-c["capital_reference"], c["vague"], _genome(c))):
        if places[champion["niche"]] and _genome(champion) not in vus:
            vus.add(_genome(champion))
            places[champion["niche"]] -= 1
            gardes.append(champion)
    return gardes


def _lire_anticorps(anticorps) -> dict[str, int]:
    _exiger(isinstance(anticorps, list) and all(isinstance(a, Mapping) for a in anticorps), "anticorps : liste attendue")
    seuils = {a.get("code"): a.get("valeur") for a in anticorps}
    _exiger(all(type(seuils.get(code)) is int and seuils[code] >= 0 for code in _CODES),
            f"anticorps attendus, en entiers positifs : {', '.join(_CODES)}")
    return {code: seuils[code] for code in _CODES}


class GenerateurVenturesGNJ:
    """Mémoire et propositions. `memoire` : ce qu'a rendu `exporter`, ou rien pour partir de zéro."""

    def __init__(self, memoire: Mapping | None = None) -> None:
        if memoire is None:
            memoire = {"schema": SCHEMA, "vagues": 0, "lots": 0, "champions": [], "historique": [], "plans": {},
                       "dernier_lot": [], "compteurs": {}}
        _exiger(isinstance(memoire, Mapping) and memoire.get("schema") == SCHEMA, "mémoire génétique illisible")
        self._m = json.loads(json.dumps(memoire))

    def exporter(self) -> dict:
        return json.loads(json.dumps(self._m))

    @property
    def champions_persistants(self) -> list[dict]:
        """Les génomes gardés d'une vague à l'autre, du meilleur au moins bon."""
        return [dict(champion) for champion in self._m["champions"]]

    # --- mémoire génétique
    def evoluer(self, resultat_colisee: Mapping) -> list[dict]:
        """Réinjecte les champions avec les survivants de la vague, les croise et note leurs descendants. Sans effet
        sur la mémoire : `integrer` retient le résultat. Le calcul peut donc se faire hors de tout verrou."""
        anciens = [_genome(champion) for champion in self._m["champions"]]
        survivants = _strategies(resultat_colisee)
        lignee, rang_vague = list(dict.fromkeys([*anciens, *survivants])), self._m["vagues"] + 1
        parents, enfants = lignee, []
        for generation in range(GENERATIONS_AFFINAGE):
            flux = ce._flux(ce._clef(GRAINE_AFFINAGE, rang_vague * GENERATIONS_AFFINAGE + generation), 0, VIES_AFFINAGE)
            niche, genes = ce._concevoir(flux, [(0.0, rang, genome) for rang, genome in enumerate(parents)])
            vie = ce._vivre(flux, niche, genes, ce.CAPITAL, PROBA_REFERENCE)
            merite = np.where(vie["vivante"], vie["capital"], 0.0)
            enfants = []
            for rang in range(len(ce._NICHES)):  # par niche : une niche dominante n'efface pas les autres
                places = np.flatnonzero((niche == rang) & (merite > ce.CAPITAL))
                enfants += [(rang, *(float(gene[i]) for gene in genes))
                            for i in places[np.argsort(-merite[places], kind="stable")[:ELITES_PAR_NICHE]]]
            parents = list(dict.fromkeys([*lignee, *enfants]))
        connus = set(anciens)
        neufs = [genome for genome in parents if genome not in connus]
        candidats = [{
            "niche": ce._NICHES[genome[0]][0], "taux_conversion": genome[1], "panier_moyen": genome[2],
            "executions_par_mois": int(genome[3]), "tokens_par_execution": int(genome[4]), "capital_reference": capital,
            "vague": rang_vague, "origine": "colisee" if genome in survivants else "croisement"}
            for genome, (capital, _) in zip(neufs, _eprouver(neufs, GRAINE_REFERENCE), strict=True)
            if capital > ce.CAPITAL]
        retenus = _podiums(candidats)
        controles = _eprouver([_genome(c) for c in retenus], GRAINE_CONTROLE)
        return [{**champion, "capital_controle": capital, "survie_controle_pct": survie}
                for champion, (capital, survie) in zip(retenus, controles, strict=True)]

    def integrer(self, candidats: list[dict], anticorps: list[dict]) -> dict:
        """Garde les meilleurs des anciens et des nouveaux champions, et les anticorps de la vague."""
        seuils, avant = _lire_anticorps(anticorps), {_genome(c) for c in self._m["champions"]}
        champions = _podiums([*self._m["champions"], *candidats])
        self._m["vagues"] += 1
        self._m["champions"] = champions
        tetes = {champion["niche"]: champion for champion in reversed(champions)}  # la meilleure de chaque niche

        def moyenne(cle: str) -> float:  # une niche sans champion compte pour le capital de départ
            return sum(tetes[niche][cle] if niche in tetes else ce.CAPITAL for niche in _RANG_NICHE) / len(_RANG_NICHE)

        progres = {
            "vague": self._m["vagues"], "champions": len(champions),
            "nouveaux": sum(_genome(c) not in avant for c in champions),
            "meilleur_reference": champions[0]["capital_reference"] if champions else 0.0,
            "meilleur_controle": champions[0]["capital_controle"] if champions else 0.0,
            "moyenne_reference": moyenne("capital_reference"), "moyenne_controle": moyenne("capital_controle"),
            "anticorps": seuils}
        self._m["historique"] = [*self._m["historique"], progres][-MAX_HISTORIQUE:]
        return dict(progres)

    def apprendre_vague(self, resultat_colisee: Mapping, anticorps: list[dict]) -> dict:
        return self.integrer(self.evoluer(resultat_colisee), anticorps)

    def _seuils_prudents(self, anticorps: list[dict]) -> dict[str, int]:
        """Le plus strict entre les anticorps en vigueur et ceux des dernières vagues."""
        passes = [progres["anticorps"] for progres in self._m["historique"][-MEMOIRE_ANTICORPS:]]
        tous = [_lire_anticorps(anticorps), *passes]
        return {code: (max if code == tz.RESERVE else min)(seuils[code] for seuils in tous) for code in _CODES}

    # --- calibration
    def calibration(self, verticale: str) -> dict:
        """Ce que les retours réels disent d'une verticale, comparé aux hypothèses de départ et non aux plans déjà
        corrigés. Sans retour : confiance 0,5 et facteurs 1."""
        _exiger(verticale in VERTICALES, f"verticale inconnue : {verticale}")
        mesures = [(plan["base"], plan["retour"]) for plan in self._m["plans"].values()
                   if plan["retour"] is not None and plan["proposition"]["verticale"] == verticale]
        succes = sum(min(1.0, retour["revenu_reel_eur"] / (base["clients"] * base["panier"])) for base, retour in mesures)
        clients = sum(retour["clients_reels"] for _, retour in mesures)
        attendus = sum(base["clients"] for base, _ in mesures)
        paniers = sum(retour["revenu_reel_eur"] / base["panier"] for base, retour in mesures)
        return {
            "verticale": verticale, "nom": VERTICALES[verticale][0], "retours": len(mesures),
            "confiance": round((POIDS_DEPART * 0.5 + succes) / (POIDS_DEPART + len(mesures)), 4),
            "facteur_clients": round(_borner((POIDS_RATIO + clients) / (POIDS_RATIO + attendus), BORNES_CLIENTS), 4),
            "facteur_panier": round(_borner((POIDS_RATIO + paniers) / (POIDS_RATIO + clients), BORNES_PANIER), 4),
            "revenu_reel_eur": round(sum(retour["revenu_reel_eur"] for _, retour in mesures), 2)}

    def enregistrer_retour_reel(self, id_action: str, revenu_reel_eur: float, clients_reels: int, notes: str = "") -> dict:
        """Inscrit le résultat constaté d'un plan, cumulé depuis son lancement ; un nouveau retour remplace le
        précédent. Agit sur les prochains plans seulement, que le tribunal jugera comme les autres."""
        plan = self._m["plans"].get(id_action) if isinstance(id_action, str) else None
        _exiger(plan is not None, "plan inconnu : seul un plan du générateur peut recevoir un résultat")
        revenu = tz._micro(revenu_reel_eur, "revenu_reel_eur", ROUND_FLOOR) / tz.EURO
        _exiger(type(clients_reels) is int and 0 <= clients_reels <= 1_000_000, "clients_reels : entier de 0 à 1 000 000")
        _exiger(clients_reels or not revenu, "un revenu sans client ne s'interprète pas : indiquer clients_reels")
        _exiger(isinstance(notes, str) and len(notes) <= MAX_NOTES, f"notes : {MAX_NOTES} caractères au plus")
        verticale = plan["proposition"]["verticale"]
        avant = self.calibration(verticale)["confiance"]
        plan["retour"] = {"revenu_reel_eur": revenu, "clients_reels": clients_reels, "notes": notes}
        return {"id_action": id_action, "titre": plan["proposition"]["titre"], "confiance_avant": avant,
                **self.calibration(verticale)}

    # --- propositions
    def _rapprocher(self, offre: Mapping, notes: Mapping[tuple, float]) -> tuple[float, tuple]:
        """(score de 0 à 1, génome porteur) : affinité de niche, pondérée par le score du génome (60 %) et par la
        proximité de son panier avec les prix de l'offre (40 %)."""
        affinites, (bas, haut) = VERTICALES[offre["verticale"]][1], offre["panier"]
        meilleur = max(notes.values())

        def score(genome: tuple) -> float:
            panier = genome[2]
            prix = panier / bas if panier < bas else haut / panier if panier > haut else 1.0
            return affinites.get(ce._NICHES[genome[0]][0], 0.0) * (0.6 * notes[genome] / meilleur + 0.4 * prix)

        porteur = max(notes, key=lambda genome: (score(genome), notes[genome], genome))
        return score(porteur), porteur

    def _ebaucher(self, offre: Mapping, genome: tuple, seuils: Mapping[str, int]) -> dict:
        """Clients, panier et dépense souhaitée d'un plan, avant le partage du capital entre les plans du lot."""
        mesure, (rang, conversion, panier, _, tokens) = self.calibration(offre["verticale"]), genome
        plafond = float(ce._PLAFOND[rang])
        esperes = offre["contacts"] * conversion * plafond / (conversion + plafond)
        base = {"clients": max(1, math.floor(esperes)), "panier": round(_borner(panier, offre["panier"]))}
        esperes *= mesure["facteur_clients"]
        clients = max(1, math.floor(esperes))
        prix = max(1.0, math.floor(base["panier"] * mesure["facteur_panier"] * 100) / 100)
        lu = tz._lire_action({"montant_eur": 0, "panier_moyen_eur": prix, "clients_attendus": clients})
        revenu = lu["revenu"]
        cout_ia = Fraction(tokens * (1.0 + 50.0 * conversion) * ce._PRIX_MTOK / 1e6) * offre["executions"] * tz.EURO
        ia = min(cout_ia, MAX_TOKENS, PRUDENCE * seuils[tz.TOKENS] * revenu / tz.EURO)
        budget = Fraction(offre["budget"]) * tz.EURO * min(Fraction(1), Fraction(1, 2) + Fraction(mesure["confiance"]))
        achat = min(budget, PRUDENCE * seuils[tz.CAC] * revenu / tz.EURO, PRUDENCE * (revenu - lu["stripe"]) - ia)
        return {"base": base, "esperes": esperes, "clients": clients, "prix": prix, "ia": ia,
                "achat": max(Fraction(0), achat), "confiance": mesure["confiance"]}

    def generer_propositions_autonomes(self, resultat_colisee: dict, anticorps: list[dict], capital_disponible: float,
                                       n_propositions: int = 3) -> list[dict]:
        """Des plans au format du tribunal, une verticale différente chacun tant qu'il en reste, les plus prometteuses
        d'abord. `capital_disponible` : ce qui reste du budget de 100 EUR, plancher compris."""
        _exiger(type(n_propositions) is int and 1 <= n_propositions <= MAX_PROPOSITIONS_LOT,
                f"n_propositions : entier de 1 à {MAX_PROPOSITIONS_LOT} attendu")
        capital = tz._micro(capital_disponible, "capital_disponible", ROUND_FLOOR)
        _exiger(capital <= tz.CAPITAL_MAX, "capital_disponible : 100 EUR au plus")
        seuils = self._seuils_prudents(anticorps)
        notes = {_genome(c): c["capital_reference"] for c in self._m["champions"]}
        inconnus = [genome for genome in dict.fromkeys(_strategies(resultat_colisee)) if genome not in notes]
        notes.update((genome, note[0]) for genome, note in zip(inconnus, _eprouver(inconnus, GRAINE_REFERENCE), strict=True))
        _exiger(notes, "aucun génome rentable, ni dans la vague ni en mémoire : lancer une autre vague")

        fiches: dict[str, list] = {verticale: [] for verticale in VERTICALES}
        for cle, offre in CATALOGUE.items():
            score, genome = self._rapprocher(offre, notes)
            fiches[offre["verticale"]].append((self._m["compteurs"].get(cle, 0), -score, cle, genome))
        priorite = {verticale: self.calibration(verticale)["confiance"] * max(-fiche[1] for fiche in liste)
                    for verticale, liste in fiches.items()}
        ordre = sorted(VERTICALES, key=lambda verticale: -priorite[verticale])
        choix = [sorted(fiches[verticale])[tour] for tour in range(2) for verticale in ordre][:n_propositions]

        ebauches = [self._ebaucher(CATALOGUE[cle], genome, seuils) for _, _, cle, genome in choix]
        marge = PRUDENCE * max(0, capital - max(tz.PLANCHER, seuils[tz.RESERVE]))
        total = sum(ebauche["achat"] + ebauche["ia"] for ebauche in ebauches)
        part = min(Fraction(1), marge / total) if total else Fraction(1)
        self._m["lots"] += 1
        lot = []
        for (_, oppose, cle, genome), ebauche in zip(choix, ebauches, strict=True):
            proposition = self._rediger(cle, genome, ebauche, -oppose, part)
            self._m["compteurs"][cle] = self._m["compteurs"].get(cle, 0) + 1
            self._m["plans"][proposition["id"]] = {"proposition": proposition, "base": ebauche["base"], "statut": PROPOSE,
                                                   "retour": None}
            lot.append(proposition)
        self._m["dernier_lot"] = [proposition["id"] for proposition in lot]
        self._oublier()
        return json.loads(json.dumps(lot))

    def _rediger(self, cle: str, genome: tuple, ebauche: Mapping, score: float, part: Fraction) -> dict:
        offre = CATALOGUE[cle]
        achat = math.floor(ebauche["achat"] * part / 10_000) * 10_000  # au centime inférieur
        montant = (achat if achat >= DEPENSE_UTILE else 0) / tz.EURO
        tokens = math.floor(ebauche["ia"] * part / 100) * 100 / tz.EURO
        depenser = (f"Dépenser {montant:.2f} EUR au plus : {offre['achat']}".replace(".", ",") if montant
                    else "Ne rien acheter : version gratuite, avec les moyens déjà en place")
        return {
            "id": f"plan-{self._m['lots']}-{cle}", "titre": offre["titre"], "verticale": offre["verticale"],
            "description": offre["description"], "canal": offre["canal"], "montant_eur": montant,
            "cout_tokens_estime": tokens, "cout_tokens_eur": tokens,  # le tribunal lit le second : ils restent égaux
            "panier_moyen_eur": ebauche["prix"], "clients_attendus": ebauche["clients"],
            "clients_esperes": round(ebauche["esperes"], 2),
            "etapes_execution": [
                *offre["etapes"], depenser, f"Présenter l'offre par ce canal : {offre['canal']}",
                "Au bout de 30 jours, saisir le résultat réel, même nul"],
            "score_fit_genetique": round(score, 4), "confiance_verticale": ebauche["confiance"],
            "genome_porteur": {"niche": ce._NICHES[genome[0]][0], "taux_conversion": round(genome[1], 5),
                               "panier_moyen": genome[2]}}

    def _oublier(self) -> None:
        """Ne garde que les derniers plans restés sans suite ; ceux qui sont approuvés, en attente ou mesurés restent."""
        libres = [cle for cle, plan in self._m["plans"].items()
                  if plan["retour"] is None and plan["statut"] not in (tz.APPROUVE, tz.ATTENTE)]
        for cle in libres[:-MAX_PLANS]:
            del self._m["plans"][cle]

    # --- suivi
    def noter_verdict(self, proposition: Mapping, statut: str) -> bool:
        """Reporte le verdict du tribunal sur le plan, si la proposition jugée est bien le plan, inchangé."""
        contenu = {nom: valeur for nom, valeur in proposition.items() if nom not in tz._HORS_CONTENU}
        plan = self._m["plans"].get(contenu.get("id")) if isinstance(contenu.get("id"), str) else None
        if plan is None or plan["proposition"] != contenu or plan["statut"] == tz.APPROUVE:
            return False
        plan["statut"] = statut
        return True

    def est_approuve(self, id_action: str) -> bool:
        plan = self._m["plans"].get(id_action) if isinstance(id_action, str) else None
        return plan is not None and plan["statut"] == tz.APPROUVE

    def resumer(self) -> dict:
        """Vue pour le cockpit : mémoire, verticales, dernier lot, et plans approuvés dont on attend le résultat."""
        plans = self._m["plans"]
        return {
            "vagues": self._m["vagues"], "champions": self.champions_persistants, "progression": list(self._m["historique"]),
            "verticales": [self.calibration(verticale) for verticale in VERTICALES],
            "dernier_lot": [{**plans[cle]["proposition"], "statut": plans[cle]["statut"],
                             "verticale_nom": VERTICALES[plans[cle]["proposition"]["verticale"]][0]}
                            for cle in self._m["dernier_lot"] if cle in plans],
            "plans_approuves": [{"id": cle, "titre": plan["proposition"]["titre"],
                                 "verticale": plan["proposition"]["verticale"], "retour": plan["retour"]}
                                for cle, plan in plans.items() if plan["statut"] == tz.APPROUVE]}
