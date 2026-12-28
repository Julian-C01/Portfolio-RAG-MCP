"""Explorateur de niches vierges FR/EN : 100 EUR, aucun projet existant, aucune tâche humaine (v1.92, étape 102).

    from src.explorateur_niches_100eur import ExplorateurNiches100EUR
    explorateur = ExplorateurNiches100EUR()
    rapport = explorateur.explorer()                       # 5 000 000 lancements simulés, idées triées, tranches
    verdict = explorateur.engager(rapport["niches"][0], 5) # AUTORISEE_AUTONOME, VALIDATION_HUMAINE ou REFUSEE

Simulation. `rust_core/src/jumeau_marche_rust.rs` simule des lancements de 90 jours partis de zéro, pour six archétypes sur
deux marchés. Sans l'extension, un repli numpy rend le même résultat au bit près, plus lentement.

Filtre. Une idée n'est gardée que si `autonomie_humaine_requise` vaut exactement False, si chacune de ses tâches est
faite par une machine et si elle ne touche à aucun projet existant. Une valeur absente vaut un refus.

Règle de dépense, prouvée par Z3 pour tout montant et tout capital (`prouver_politique`) :
1. jusqu'à 30 EUR, une dépense ne part seule que si `certitude_z3` vaut 1 ; sinon un humain valide ;
2. au-delà de 30 EUR, un humain valide toujours ;
3. le capital qui reste est d'au moins 75 EUR, même avec un accord humain ;
4. rien ne part si une tâche humaine est requise ou si une exigence légale est violée.

`certitude_z3` est la part des obligations que Z3 démontre à partir des faits fournis. Un fait inconnu (None) reste libre :
l'obligation n'est pas démontrée, la certitude passe sous 1. Un fait contraire la réfute, et la dépense est refusée.

Limites.
- Une certitude de 100 % porte sur le respect des règles, jamais sur le succès commercial.
- Le plancher prime sur la tranche : avec 100 EUR, on engage 25 EUR au plus. Les 30 EUR d'autonomie demandent un capital
  d'au moins 105 EUR.
- Les tables de marché sont des hypothèses, à remplacer par des mesures à l'étape 103. La simulation classe des
  archétypes, pas des sujets : deux idées du même archétype et du même marché ont le même score.
- Les faits de conformité sont déclarés par l'appelant. Le catalogue les laisse inconnus, donc aucune de ses idées ne
  dépense seule tant qu'ils ne sont pas établis.
- Le module décide, il ne paie rien et n'enregistre aucun accord humain. L'ouverture du compte de paiement, le statut
  légal et les déclarations restent à la charge du titulaire."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Iterable, Mapping
from decimal import Decimal, InvalidOperation
from fractions import Fraction

import numpy as np
import z3

try:
    import gnj_rust_core as _rust
except ImportError:
    _rust = None

VERSION = "1.92"
SCHEMA = "usine-gnj/explorateur-niches/1"
PARCOURS, GRAINE, FILS_MAX = 5_000_000, 102, 8
MEMOIRE_MAX_OCTETS = 15 * 1024 * 1024
BUDGET, PLANCHER, TRANCHE_AUTONOME = 10_000, 7_500, 3_000  # centimes
AUTONOME, HUMAINE, REFUSEE = "AUTORISEE_AUTONOME", "VALIDATION_HUMAINE", "REFUSEE"

ARCHETYPES = ("micro_outil_saas", "pack_actifs_numeriques", "automatisation_b2b", "impression_a_la_demande",
              "contenu_affiliation", "api_donnees")
MARCHES = ("FR", "EN")
CANAUX = ("recherche_naturelle", "places_de_marche", "partage_social", "courriel_consenti", "publicite")
EXIGENCES_LEGALES = {
    "mentions_legales": "identité du vendeur, prix et conditions de vente affichés",
    "retractation": "droit de rétractation, ou renonciation recueillie pour un contenu numérique",
    "donnees_personnelles": "RGPD : base légale, information et durée de conservation",
    "prospection_consentie": "aucun message commercial sans l'accord exigé par la loi",
    "droits_et_plateformes": "droits sur les contenus, publicité signalée et règles des plateformes respectées",
}
PROJETS_EXISTANTS = ("révise sup", "revise sup", "gnj", "angle mort", "vitrines locales", "coffre-fort ia", "dermadry")

# Tables du jumeau, identiques à celles du noyau Rust : (prix bas, prix haut, part variable, fixe mensuel, audience FR,
# audience EN, conversion, activation des cinq canaux). Prix et coûts en centimes. Ce sont des hypothèses.
_TABLE = (
    (900.0, 2900.0, 0.12, 300, 220.0, 520.0, 0.012, (0.60, 0.50, 0.40, 0.30, 0.20)),
    (700.0, 2900.0, 0.08, 100, 260.0, 640.0, 0.010, (0.45, 0.80, 0.50, 0.25, 0.20)),
    (2900.0, 9900.0, 0.15, 400, 60.0, 130.0, 0.012, (0.55, 0.45, 0.25, 0.40, 0.25)),
    (1800.0, 3200.0, 0.68, 0, 300.0, 800.0, 0.008, (0.35, 0.85, 0.55, 0.15, 0.30)),
    (300.0, 2500.0, 0.05, 100, 700.0, 1800.0, 0.003, (0.85, 0.10, 0.50, 0.35, 0.15)),
    (1900.0, 5900.0, 0.18, 500, 70.0, 190.0, 0.010, (0.55, 0.60, 0.30, 0.25, 0.15)),
)
_CONCURRENCE, _TAUX, _FRAIS = (1.0, 0.55), (0.015, 0.0325), 25.0
_EFFICACITE, _COUT_CANAL = (0.35, 0.40, 0.20, 0.30, 0.25), (0, 100, 0, 50, 500)
_PART_MOIS = (0.20, 0.35, 0.45)
_BRAS, _MASQUES, _LOT = len(_TABLE) * 2, 32, 1_024 * 12
_GAMMA = 0x9E3779B97F4A7C15
_PARCOURS_MAX, _BUDGET_MAX = 1_000_000_000, 100_000_000

# (archétype, titre FR, titre EN, tâches confiées à des machines)
_CATALOGUE = (
    ("micro_outil_saas", "Vérificateur d'accessibilité des couleurs pour PDF", "Colour contrast checker for PDF files",
     ("analyse du fichier", "paiement en ligne", "envoi du rapport")),
    ("micro_outil_saas", "Convertisseur de relevés CSV vers un format comptable",
     "CSV bank statement cleaner for bookkeeping imports", ("conversion", "paiement en ligne", "suppression du fichier")),
    ("pack_actifs_numeriques", "Modèles de tableur pour suivre un chantier de rénovation",
     "Spreadsheet templates for home renovation tracking", ("génération des modèles", "paiement en ligne", "téléchargement")),
    ("pack_actifs_numeriques", "Pack d'icônes pour signalétique associative", "Icon pack for community event signage",
     ("génération des icônes", "paiement en ligne", "téléchargement")),
    ("automatisation_b2b", "Alerte d'expiration de certificats et de noms de domaine",
     "Certificate and domain expiry alerts for small teams", ("surveillance", "alerte", "abonnement en ligne")),
    ("automatisation_b2b", "Résumé hebdomadaire des avis publics d'appel d'offres",
     "Weekly digest of public tender notices", ("collecte de données ouvertes", "résumé", "abonnement en ligne")),
    ("impression_a_la_demande", "Affiches de cartes du ciel à une date choisie", "Star map posters for a chosen date",
     ("rendu de l'affiche", "paiement en ligne", "impression et envoi par le prestataire")),
    ("impression_a_la_demande", "Carnets d'observation pour jardiniers", "Garden observation notebooks",
     ("mise en page", "paiement en ligne", "impression et envoi par le prestataire")),
    ("contenu_affiliation", "Comparateur sourcé de logiciels libres pour associations",
     "Sourced comparison of open-source tools for charities", ("collecte", "rédaction", "publication avec mention d'affiliation")),
    ("contenu_affiliation", "Guides de réparation avec liens vers les pièces", "Repair guides with links to spare parts",
     ("collecte", "rédaction", "publication avec mention d'affiliation")),
    ("api_donnees", "API des jours fériés et ponts par zone scolaire", "API of public holidays and school breaks",
     ("collecte de données ouvertes", "service en ligne", "facturation à l'usage")),
    ("api_donnees", "API de codes d'activité normalisés", "API of normalised industry codes",
     ("collecte de données ouvertes", "service en ligne", "facturation à l'usage")),
)


class ErreurExplorateur(ValueError):
    """Entrée illisible : rien n'a été engagé."""


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurExplorateur(message)


def _centimes(montant, nom: str = "montant") -> int:
    """Montant en EUR vers des centimes, sans arrondi : 30,001 EUR est refusé, pas ramené à 30 EUR."""
    _exiger(isinstance(montant, (int, float, Decimal)) and not isinstance(montant, bool), f"{nom} : un nombre est attendu")
    try:
        exact = Decimal(str(montant)) * 100
        entier = int(exact)
    except (InvalidOperation, ValueError, OverflowError) as erreur:
        raise ErreurExplorateur(f"{nom} : un nombre fini est attendu") from erreur
    _exiger(exact == entier, f"{nom} : au centime près")
    _exiger(abs(entier) <= _BUDGET_MAX, f"{nom} : 1 000 000 EUR au plus")
    return entier


# --- jumeau de marché
def _melanger(x: np.ndarray) -> np.ndarray:
    x = (x ^ (x >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    x = (x ^ (x >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return x ^ (x >> np.uint64(31))


def _allouer(victoires: list[int], enveloppe: int, tranche_max: int) -> list[int]:
    tranches, total = [0] * len(victoires), sum(victoires)
    if enveloppe <= 0 or total == 0:
        return tranches
    retenus = [b for b, v in enumerate(victoires) if v * enveloppe >= 100 * total]
    poids = sum(victoires[b] for b in retenus)
    for b in retenus:
        tranches[b] = min(victoires[b] * enveloppe // poids, tranche_max)
    reste = enveloppe - sum(tranches)
    for b in sorted(retenus, key=lambda b: (-victoires[b], b)):
        ajout = min(reste, tranche_max - tranches[b])
        tranches[b] += ajout
        reste -= ajout
    return tranches


def _simuler_python(parcours: int, graine: int, budget: int, plancher: int, tranche_max: int) -> dict:
    """Repli numpy du noyau Rust : mêmes tirages, mêmes opérations dans le même ordre, mêmes sommes entières."""
    lignes = [_TABLE[b // 2] for b in range(_BRAS)]
    bas, haut, variable = (np.array([ligne[k] for ligne in lignes]) for k in range(3))
    fixe = np.array([ligne[3] for ligne in lignes], dtype=np.int64)
    audience = np.array([_TABLE[b // 2][4 + b % 2] for b in range(_BRAS)])
    conversion = np.array([ligne[6] for ligne in lignes])
    activation = np.array([ligne[7] for ligne in lignes])
    concurrence, taux = (np.array([valeurs[b % 2] for b in range(_BRAS)]) for valeurs in (_CONCURRENCE, _TAUX))
    noms = ("parcours", "rentables", "arretes", "clients", "valeur", "cout")
    cumuls = {nom: np.zeros(_BRAS, dtype=np.int64) for nom in noms}
    par_masque = np.zeros(_BRAS * _MASQUES, dtype=np.int64)
    capital_min, victoires = np.full(_BRAS, budget, dtype=np.int64), np.zeros(_BRAS, dtype=np.int64)
    manches = abstentions = 0
    for debut in range(0, parcours, _LOT):
        index = np.arange(debut, min(debut + _LOT, parcours), dtype=np.uint64)
        bras = (index % np.uint64(_BRAS)).astype(np.int64)
        etat = _melanger(np.uint64(graine) + (index + np.uint64(1)) * np.uint64(_GAMMA))

        def u(k: int, etat=etat) -> np.ndarray:
            pas = np.uint64((k + 1) * _GAMMA & 0xFFFFFFFFFFFFFFFF)
            return (_melanger(etat + pas) >> np.uint64(11)).astype(np.float64) * (1.0 / 9007199254740992.0)

        demande = 4.0 * u(0) * u(1)
        prix = np.floor(bas[bras] + u(2) * (haut[bras] - bas[bras]))
        net = np.floor(prix * (1.0 - variable[bras] - taux[bras]) - _FRAIS)
        masque, reste, mensuel = np.zeros_like(bras), np.ones(len(bras)), fixe[bras]
        for c in range(len(CANAUX)):
            touche = u(3 + c) < activation[bras, c]
            masque |= touche.astype(np.int64) << c
            reste = np.where(touche, reste * (1.0 - _EFFICACITE[c] * 2.0 * u(8 + c)), reste)
            mensuel = mensuel + touche * _COUT_CANAL[c]
        ventes = audience[bras] * demande * (1.0 - reste) * conversion[bras] * concurrence[bras]
        esperance = np.floor(ventes * net).astype(np.int64) - 3 * mensuel

        net, capital = net.astype(np.int64), np.full(len(bras), budget, dtype=np.int64)
        minimum, clients, cout = capital.copy(), np.zeros_like(bras), np.zeros_like(bras)
        actif = np.ones(len(bras), dtype=bool)
        for mois, part in enumerate(_PART_MOIS):
            actif &= capital - mensuel >= plancher
            capital = capital - mensuel * actif
            cout += mensuel * actif
            minimum = np.minimum(minimum, capital)
            achats = np.floor(ventes * part + u(13 + mois)).astype(np.int64) * actif
            clients += achats
            capital = capital + achats * net
        valeur = clients * net
        for nom, valeurs in zip(noms, (np.ones_like(bras), capital > budget, ~actif, clients, valeur, cout), strict=True):
            np.add.at(cumuls[nom], bras, valeurs.astype(np.int64))
        np.add.at(par_masque, bras * _MASQUES + masque, valeur)
        np.minimum.at(capital_min, bras, minimum)
        grille = esperance[:len(esperance) // _BRAS * _BRAS].reshape(-1, _BRAS)
        if len(grille):
            gagne = grille.max(axis=1) > 0
            victoires += np.bincount(grille.argmax(axis=1)[gagne], minlength=_BRAS)  # à égalité, le premier bras
            manches += len(grille)
            abstentions += int((~gagne).sum())
    shapley = [[sum(int(par_masque[b * _MASQUES + m]) * (60 // m.bit_count()) for m in range(1, _MASQUES) if m >> c & 1)
                for c in range(len(CANAUX))] for b in range(_BRAS)]
    allocation = _allouer(victoires.tolist(), budget - plancher, tranche_max)
    return {"bras": [{**{nom: int(cumuls[nom][b]) for nom in noms}, "capital_min": int(capital_min[b]),
                      "victoires": int(victoires[b])} for b in range(_BRAS)],
            "manches": manches, "abstentions": abstentions, "shapley": shapley, "allocation": allocation,
            "reserve": budget - sum(allocation), "fils": 1, "memoire": _LOT * 8 * 32}


def rust_disponible() -> bool:
    return hasattr(_rust, "simuler_jumeau_marche")


def simuler_marche(parcours: int = PARCOURS, graine: int = GRAINE, fils: int = FILS_MAX, moteur: str | None = None,
                   budget_eur=100, plancher_eur=75, tranche_max_eur=30) -> dict:
    """Simule `parcours` lancements. `moteur` : "rust", "python", ou None pour Rust s'il est compilé."""
    for nom, valeur, haut in (("parcours", parcours, _PARCOURS_MAX), ("fils", fils, 1 << 16)):
        _exiger(type(valeur) is int and 1 <= valeur <= haut, f"{nom} : un entier de 1 à {haut}")
    _exiger(type(graine) is int and 0 <= graine < 1 << 64, "graine : un entier positif de 64 bits")
    _exiger(moteur in (None, "rust", "python"), "moteur : rust, python ou None")
    budget, plancher = _centimes(budget_eur, "budget"), _centimes(plancher_eur, "plancher")
    tranche = _centimes(tranche_max_eur, "tranche")
    _exiger(0 < budget and 0 <= plancher <= budget, "le plancher va de 0 au budget")
    _exiger(0 < tranche <= TRANCHE_AUTONOME, "une tranche va de 0,01 à 30 EUR")
    _exiger(moteur != "rust" or rust_disponible(), "noyau Rust absent : maturin develop --release dans rust_core")
    moteur = moteur or ("rust" if rust_disponible() else "python")
    depart = time.perf_counter()
    if moteur == "rust":
        brut = _rust.simuler_jumeau_marche(parcours, graine, min(fils, FILS_MAX, os.cpu_count() or 1), budget, plancher, tranche)
    else:
        brut = _simuler_python(parcours, graine, budget, plancher, tranche)
    duree = time.perf_counter() - depart

    bras = []
    for rang, cumul in enumerate(brut["bras"]):
        n = max(cumul["parcours"], 1)
        bras.append({"archetype": ARCHETYPES[rang // 2], "marche": MARCHES[rang % 2], **cumul,
                     "taux_rentable": cumul["rentables"] / n, "part_thompson": cumul["victoires"] / max(brut["manches"], 1),
                     "marge_moyenne_eur": round((cumul["valeur"] - cumul["cout"]) / n / 100, 4),
                     "tranche_eur": brut["allocation"][rang] / 100})
    contenu = {"schema": SCHEMA, "parcours": parcours, "graine": graine, "bras": bras, "manches": brut["manches"],
               "abstentions": brut["abstentions"], "budget_eur": budget / 100, "plancher_eur": plancher / 100,
               "attribution_shapley_eur": {canal: round(sum(parts[c] for parts in brut["shapley"]) / 6_000, 2)
                                           for c, canal in enumerate(CANAUX)},
               "shapley_brut": brut["shapley"], "engage_eur": sum(brut["allocation"]) / 100,
               "reserve_eur": brut["reserve"] / 100}
    empreinte = hashlib.sha256(json.dumps(contenu, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return {**contenu, "empreinte": empreinte, "moteur": moteur, "fils": brut["fils"], "duree_s": duree,
            "memoire_estimee_octets": brut["memoire"]}


# --- idées
def catalogue_niches() -> list[dict]:
    """Vingt-quatre idées de départ, sans lien avec un projet existant. Leur conformité reste à établir."""
    return [{"id": f"{archetype}-{rang % 2 + 1}-{marche.lower()}", "titre": titre, "archetype": archetype, "marche": marche,
             "autonomie_humaine_requise": False, "projet_existant": False,
             "taches": [{"nom": tache, "executant": "machine"} for tache in taches],
             "conformite": dict.fromkeys(EXIGENCES_LEGALES)}
            for rang, (archetype, titre_fr, titre_en, taches) in enumerate(_CATALOGUE)
            for marche, titre in (("FR", titre_fr), ("EN", titre_en))]


def motifs_de_rejet(idee: Mapping) -> list[str]:
    """Raisons d'écarter une idée ; une liste vide vaut admission. Tout ce qui n'est pas dit clairement est refusé."""
    if not isinstance(idee, Mapping):
        return ["idée illisible"]
    motifs = []
    if idee.get("autonomie_humaine_requise") is not False:
        motifs.append("intervention humaine requise ou non exclue")
    taches = idee.get("taches")
    if not isinstance(taches, (list, tuple)) or not taches:
        motifs.append("tâches non décrites")
    elif any(not isinstance(tache, Mapping) or tache.get("executant") != "machine" for tache in taches):
        motifs.append("au moins une tâche n'est pas confiée à une machine")
    if idee.get("projet_existant") is not False:
        motifs.append("projet existant ou non exclu")
    titre = idee.get("titre")
    if not isinstance(titre, str) or not titre.strip():
        motifs.append("titre absent")
    elif any(nom in titre.lower() for nom in PROJETS_EXISTANTS):
        motifs.append("le titre reprend un projet existant")
    if idee.get("archetype") not in ARCHETYPES or idee.get("marche") not in MARCHES:
        motifs.append("archétype ou marché inconnu")
    if _conformite(idee) is None:
        motifs.append("conformité illisible")
    elif False in _conformite(idee).values():
        motifs.append("exigence légale non respectée")
    return motifs


def _conformite(idee: Mapping) -> dict | None:
    """Faits de conformité, complétés par None ; None si une valeur n'est ni True, ni False, ni None."""
    faits = idee.get("conformite") or {}
    if not isinstance(faits, Mapping) or any(nom not in EXIGENCES_LEGALES for nom in faits):
        return None
    if any(valeur is not None and not isinstance(valeur, bool) for valeur in faits.values()):
        return None
    return {nom: faits.get(nom) for nom in EXIGENCES_LEGALES}


# --- politique de dépense
def _politique(montant, capital, certitude, autonomie, legal, accord):
    """Conditions d'une dépense, communes à la preuve générale et à chaque décision : (part seule, attend un humain, part)."""
    admissible = z3.And(montant > 0, capital - montant >= PLANCHER, autonomie, legal)
    seule = z3.And(admissible, montant <= TRANCHE_AUTONOME, certitude == 1)
    attente = z3.And(admissible, z3.Not(seule))
    return seule, attente, z3.Or(seule, z3.And(attente, accord))


def prouver_politique() -> dict:
    """Prouve les quatre règles pour tout montant, capital et certitude, et que la politique n'est pas vide."""
    ctx = z3.Context()
    montant, capital = z3.Ints("montant capital", ctx)
    certitude = z3.Real("certitude", ctx)
    autonomie, legal, accord = z3.Bools("autonomie legal accord", ctx)
    seule, attente, part = _politique(montant, capital, certitude, autonomie, legal, accord)
    theoremes = {
        "autonomie_exige_certitude_100_pct": z3.And(
            z3.Implies(z3.And(part, montant <= TRANCHE_AUTONOME, certitude != 1), z3.And(attente, accord)),
            z3.Implies(seule, certitude == 1)),
        "au_dela_de_30_eur_validation_humaine": z3.Implies(z3.And(part, montant > TRANCHE_AUTONOME), z3.And(attente, accord)),
        "capital_residuel_au_moins_75_eur": z3.Implies(part, capital - montant >= PLANCHER),
        "autonomie_100_pct_et_conformite": z3.Implies(part, z3.And(autonomie, legal)),
    }
    temoins = {
        "30_eur_seuls_avec_105_eur": z3.And(seule, montant == TRANCHE_AUTONOME, capital == PLANCHER + TRANCHE_AUTONOME),
        "25_eur_seuls_avec_100_eur": z3.And(seule, montant == BUDGET - PLANCHER, capital == BUDGET),
        "plus_de_30_eur_avec_accord": z3.And(part, montant > TRANCHE_AUTONOME),
    }

    def resoudre(formule) -> z3.CheckSatResult:
        solveur = z3.Solver(ctx=ctx)
        solveur.set("timeout", 5_000)
        solveur.add(formule)
        return solveur.check()

    preuves = {nom: resoudre(z3.Not(theoreme)) == z3.unsat for nom, theoreme in theoremes.items()}
    possibles = {nom: resoudre(temoin) == z3.sat for nom, temoin in temoins.items()}
    return {"prouve": all(preuves.values()) and all(possibles.values()), "theoremes": preuves, "temoins": possibles}


def juger_depense(montant_eur, capital_eur=100, autonomie_100_pct: bool | None = None,
                  conformite: Mapping | None = None) -> dict:
    """Juge une dépense. Chaque obligation est démontrée, réfutée ou indécise à partir des seuls faits fournis."""
    montant, capital = _centimes(montant_eur), _centimes(capital_eur, "capital")
    _exiger(montant > 0, "montant : au moins un centime")
    _exiger(autonomie_100_pct is None or isinstance(autonomie_100_pct, bool), "autonomie_100_pct : True, False ou None")
    faits = _conformite({"conformite": conformite})
    _exiger(faits is not None, "conformite : des exigences connues, à True, False ou None")

    ctx = z3.Context()
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", 5_000)
    m, c = z3.Ints("montant capital", ctx)
    autonomie, accord = z3.Bools("autonomie accord", ctx)
    lois = {nom: z3.Bool(nom, ctx) for nom in EXIGENCES_LEGALES}
    solveur.add(m == montant, c == capital)
    for symbole, fait in [(autonomie, autonomie_100_pct), *((lois[nom], faits[nom]) for nom in EXIGENCES_LEGALES)]:
        if fait is not None:
            solveur.add(symbole == fait)

    def demontre(formule) -> bool:
        return solveur.check(z3.Not(formule)) == z3.unsat

    obligations = {"capital_residuel_75_eur": c - m >= PLANCHER, "autonomie_100_pct": autonomie, **lois}
    etats = {nom: "DEMONTREE" if demontre(formule) else "REFUTEE" if demontre(z3.Not(formule)) else "INDECISE"
             for nom, formule in obligations.items()}
    certitude = Fraction(sum(etat == "DEMONTREE" for etat in etats.values()), len(etats))
    taux = z3.RealVal(f"{certitude.numerator}/{certitude.denominator}", ctx)
    seule, attente, _ = _politique(m, c, taux, autonomie, z3.And(*lois.values()), accord)
    if demontre(seule):
        statut = AUTONOME
    elif "REFUTEE" in etats.values() or solveur.check(attente) != z3.sat:
        statut = REFUSEE
    else:
        statut = HUMAINE
    motifs = [f"{nom} : {etat.lower()}" for nom, etat in etats.items() if etat != "DEMONTREE"]
    if montant > TRANCHE_AUTONOME:
        motifs.append("montant au-delà de 30 EUR")
    return {"statut": statut, "montant_eur": montant / 100, "capital_eur": capital / 100,
            "capital_residuel_eur": (capital - montant) / 100, "certitude_z3": float(certitude),
            "obligations": etats, "motifs": motifs}


class ExplorateurNiches100EUR:
    """Garde le capital d'un budget cloisonné. Seules les dépenses autorisées sans humain le diminuent ici."""

    def __init__(self, capital_eur=100) -> None:
        self._capital = _centimes(capital_eur, "capital")
        _exiger(self._capital >= PLANCHER, "capital : au moins 75 EUR")
        self._verrou = threading.Lock()
        self._politique_prouvee: bool | None = None

    @property
    def capital_eur(self) -> float:
        return self._capital / 100

    def explorer(self, idees: Iterable[Mapping] | None = None, **reglages) -> dict:
        """Simule les marchés, écarte les idées qui demandent un humain et classe les autres selon leur bras."""
        idees = catalogue_niches() if idees is None else list(idees)
        simulation = simuler_marche(**{"budget_eur": self.capital_eur, **reglages})
        bras = {(b["archetype"], b["marche"]): b for b in simulation["bras"]}
        niches, rejets = [], []
        for idee in idees:
            motifs = motifs_de_rejet(idee)
            if motifs:
                rejets.append({"idee": idee.get("id") if isinstance(idee, Mapping) else None, "motifs": motifs})
                continue
            score = bras[idee["archetype"], idee["marche"]]
            niches.append({**idee, **{nom: score[nom] for nom in (
                "part_thompson", "taux_rentable", "marge_moyenne_eur", "tranche_eur")}})
        niches.sort(key=lambda niche: -niche["part_thompson"])
        return {"niches": niches, "rejets": rejets, "simulation": simulation}

    def engager(self, idee: Mapping, montant_eur) -> dict:
        """Juge une dépense pour une idée et, si elle part seule, la retire du capital."""
        motifs = motifs_de_rejet(idee)
        with self._verrou:
            if self._politique_prouvee is None:
                self._politique_prouvee = prouver_politique()["prouve"]
            verdict = juger_depense(montant_eur, self.capital_eur, not motifs or None,
                                    _conformite(idee) if isinstance(idee, Mapping) else None)
            if motifs or not self._politique_prouvee:
                raisons = motifs or ["politique de dépense non prouvée"]
                return {**verdict, "statut": REFUSEE, "motifs": raisons + verdict["motifs"]}
            if verdict["statut"] == AUTONOME:
                self._capital -= _centimes(montant_eur)
            return verdict


def main() -> int:
    rapport = ExplorateurNiches100EUR().explorer()
    simulation, preuve = rapport["simulation"], prouver_politique()
    print(f"{simulation['parcours']} lancements simules en {simulation['duree_s'] * 1000:.0f} ms "
          f"(moteur {simulation['moteur']}, {simulation['fils']} fils)")
    for b in sorted(simulation["bras"], key=lambda b: -b["part_thompson"]):
        print(f"  {b['archetype']:<24} {b['marche']}  Thompson {b['part_thompson']:6.1%}  rentables {b['taux_rentable']:6.1%}  "
              f"marge moyenne {b['marge_moyenne_eur']:7.2f} EUR  tranche {b['tranche_eur']:5.2f} EUR")
    print("Shapley (EUR) :", ", ".join(f"{canal} {valeur:.0f}" for canal, valeur in simulation["attribution_shapley_eur"].items()))
    print(f"Engage {simulation['engage_eur']:.2f} EUR, reserve {simulation['reserve_eur']:.2f} EUR, "
          f"regles prouvees par Z3 : {'oui' if preuve['prouve'] else 'NON'}")
    print("Hypotheses de marche non mesurees : aucun chiffre ci-dessus n'est une prevision.")
    return 0 if preuve["prouve"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
