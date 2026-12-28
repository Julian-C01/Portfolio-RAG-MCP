"""Bapteme du feu (etape 106, v1.96) : le Cycle VI enchaine de bout en bout, sans intervention humaine.

    from src.bapteme_feu_100eur import executer_bapteme_feu_100eur
    rapport = executer_bapteme_feu_100eur()
    rapport["statut"], rapport["grand_livre"]

Chaine. Exploration FR/EN, test a 0 EUR, forge de l'actif, cascade hors echantillon, Grand Conseil, certification. Une etape
refusee arrete la chaine. Chaque etape est une ligne d'un grand livre chaine SHA-256.

Trois verdicts, juges par Z3 a partir des faits releves :
- BAPTEME_FEU_CERTIFIE_Z3 : toutes les obligations sont demontrees, avec des mesures de demande fournies et un vendeur identifie.
- REPETITION_GENERALE_Z3 : la chaine passe, mais les mesures ou le vendeur sont inventes. Rien n'est autorise : 0,00 EUR.
- BAPTEME_FEU_REFUSE_Z3 : au moins une autre obligation manque.

Cascade. Trois paliers de plus en plus hostiles. A chaque vague, `simuler_colisee_10m_rust` propose des strategies ; une population de
quarante genomes les croise, dont 15 % de sang neuf tire au hasard. Les finalistes sont ensuite rejoues dans des mondes jamais vus :
une strategie qui ne tient pas la promesse de son entrainement est rejetee comme sur-apprise.

Duplication. Au-dela d'un ROI net de 2,0 (benefice net sur couts), l'actif est refait dans l'autre langue : page, mentions, tunnel. Le
clone n'est certifie que si son propre marche a passe le test a 0 EUR et si son Payment Link existe.

Limites. Rien n'est paye, publie ni cree chez Stripe. Les mesures de demande et les ventes sont declarees par l'appelant : Z3 prouve le
respect des regles a partir de ces faits, pas leur verite. Le Colisee est un modele : une strategie robuste l'est dans ce modele, elle
ne predit pas les ventes de l'actif forge.

Commande : `python -m src.bapteme_feu_100eur [--complet]`.
"""

from __future__ import annotations

import argparse
import functools
import hmac
import math
import time
from collections.abc import Callable, Mapping
from fractions import Fraction

import numpy as np
import z3

from src import colisee_economique_10m as ce
from src import conseil_strategique_elite as cs
from src import explorateur_niches_100eur as en
from src import forge_actifs_independants as fo
from src import generateur_ventures_gnj as gv
from src import validateur_demande_reelle as vd

VERSION = "1.96"
SCHEMA = "usine-gnj/bapteme-feu/1"
GRAINE = 106
CERTIFIE, REPETITION, REFUSE = "BAPTEME_FEU_CERTIFIE_Z3", "REPETITION_GENERALE_Z3", "BAPTEME_FEU_REFUSE_Z3"
ROBUSTE, SUR_APPRISE = "ROBUSTE", "SUR_APPRISE"
CLONE_CERTIFIE, CLONE_EN_ATTENTE, CLONE_REFUSE = "CLONE_CERTIFIE_Z3", "CLONE_FORGE_EN_ATTENTE", "DUPLICATION_REFUSEE_ROI"
ATTENTE_ROI = "EN_ATTENTE_ROI_REEL"
ARRET = "ARRET_URGENCE"

PALIERS = ((0.015, 0.002), (0.030, 0.004), (0.045, 0.006))  # (proba mensuelle d'un Cygne Noir, hausse par generation)
MODES = {"rapide": (200_000, 8, 2), "complet": (10_000_000, 12, None)}  # (vies, generations, vagues ; None : au temps)
DUREE_PALIER_S = 10.0
POPULATION, ELITES, PART_SANG_NEUF = 40, 10, 0.15
VIES_ENTRAINEMENT, VIES_EPREUVE, LOT_VIES = 500, 2_000, 10_000
MARGE_HOSTILE = 0.015  # l'epreuve va au-dela du pire marche d'entrainement
RETENTION_MIN, SURVIE_MIN, ECARTS_TYPES = 0.5, 0.5, 3.0  # au moins la moitie du gain et des vies, gain sur a 3 ecarts-types
ROI_MIN = 2  # benefice net / couts, strictement depasse
MESURES_INVENTEES = {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": 160, "cout_eur": 0}
MEMOIRE_MAX_OCTETS = cs.MEMOIRE_MAX_OCTETS

_ENTIERS = ("capital_centimes", "depense_centimes", "fils", "memoire_octets", "strategies_robustes", "sur_apprises_admises")
_BOOLEENS = ("autonomie_humaine_requise", "test_concluant", "mesures_reelles", "vendeur_reel", "passeport_pret", "conseil_certifie")
_REEL = ("demande_reelle_mesuree", "vendeur_identifie")  # les seules obligations qui manquent a une repetition
_HORS_SCEAU = ("empreinte", "signature", "latences_ms", "livrables")


class ErreurBapteme(en.ErreurExplorateur):
    """Demande refusee : rien n'a ete lance."""


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurBapteme(message)


# --- cascade hors echantillon
def simuler_colisee_10m_rust(n_vies: int = 10_000_000, n_generations: int = 12, *, graine: int = GRAINE, proba_cygne: float = ce.PROBA_CYGNE,
                             durcissement: float = 0.0, moteur: str | None = None) -> dict:
    """Une vague du Colisee de l'etape 98 : noyau Rust `simuler_colisee_streaming`, 8 fils au plus, ou son repli NumPy."""
    return ce.ColiseeEconomique10M(moteur).simuler(n_vies, n_generations, graine=graine, proba_cygne=proba_cygne,
                                                   durcissement_cygne=durcissement)


def _arrondir(genomes: np.ndarray) -> list[tuple]:
    """Bornes et arrondis du Colisee : centimes, executions et tokens entiers."""
    bas, haut = np.array(ce._BORNES).T
    genomes[:, 1:] = np.clip(genomes[:, 1:], bas, haut)
    genomes[:, 2] = np.floor(genomes[:, 2] * 100.0) / 100.0
    genomes[:, 3:] = np.floor(genomes[:, 3:])
    return [tuple(map(float, genome)) for genome in genomes]


def _sang_neuf(n: int, hasard: np.random.Generator) -> list[tuple]:
    bas, haut = np.array(ce._BORNES).T
    niches = hasard.integers(len(ce._NICHES), size=(n, 1))
    return _arrondir(np.hstack([niches, bas + (haut - bas) * hasard.random((n, 4)) ** 2]))


def _croiser(parents: list[tuple], n: int, hasard: np.random.Generator) -> list[tuple]:
    table = np.array(parents)
    a, b = hasard.integers(len(parents), size=(2, n))
    enfants = np.where(hasard.random((n, 5)) < 0.5, table[a], table[b])
    enfants[:, 1:] *= 0.85 + 0.3 * hasard.random((n, 4))
    return _arrondir(enfants)


def _eprouver(genomes: list[tuple], clef: int, vies: int, proba: float) -> list[dict]:
    """Capital moyen, erreur type et survie de chaque genome, tous dans les memes mondes, par lots de 10 000 vies au plus."""
    flux, notes, par_lot = ce._flux(clef, 0, vies), [], max(LOT_VIES // vies, 1)
    for debut in range(0, len(genomes), par_lot):
        lot = genomes[debut:debut + par_lot]
        niche, *genes = (np.repeat(colonne, vies) for colonne in np.array(lot).T)
        vie = ce._vivre(np.tile(flux, len(lot)), niche.astype(np.int64), genes, ce.CAPITAL, proba)
        for capital, vivante in zip(vie["capital"].reshape(len(lot), vies), vie["vivante"].reshape(len(lot), vies), strict=True):
            notes.append({"capital_moyen": ce._micro(capital) / 1e6 / vies, "erreur_type": float(capital.std(ddof=1)) / math.sqrt(vies),
                          "survie": float(vivante.mean())})
    return notes


def valider_hors_echantillon(strategie: Mapping, *, graine: int = GRAINE, proba_entrainement: float = ce.PROBA_CYGNE,
                             vies: int = VIES_EPREUVE) -> dict:
    """Rejoue une strategie dans trois mondes neufs : marche courant, pire marche d'entrainement, marche plus hostile encore.

    `strategie` : le format du Colisee, plus `capital_entrainement`, la performance annoncee. Il faut, dans chaque monde, un gain sur a
    trois ecarts-types et la moitie des vies debout ; et, dans le monde d'entrainement, la moitie du gain annonce."""
    annonce = strategie.get("capital_entrainement") if isinstance(strategie, Mapping) else None
    _exiger(isinstance(annonce, (int, float)) and not isinstance(annonce, bool) and math.isfinite(annonce),
            "capital_entrainement : la performance annoncee est attendue")
    _exiger(type(vies) is int and 200 <= vies <= LOT_VIES, f"vies : un entier de 200 a {LOT_VIES}")
    genome = gv._genome(strategie)
    racine = ce._melanger_un(graine ^ 0x5EED_0F_0E77)  # une autre racine que l'entrainement : aucun monde commun
    probas = {"courant": ce.PROBA_CYGNE, "entrainement": proba_entrainement, "hostile": min(proba_entrainement + MARGE_HOSTILE, 1.0)}
    mondes, motifs = {}, []
    for rang, (nom, proba) in enumerate(probas.items()):
        note = _eprouver([genome], ce._clef(racine, rang), vies, proba)[0]
        mondes[nom] = {"proba_cygne": proba, **note}
        if note["capital_moyen"] - ECARTS_TYPES * note["erreur_type"] <= ce.CAPITAL:
            motifs.append(f"{nom} : gain non etabli")
        if note["survie"] < SURVIE_MIN:
            motifs.append(f"{nom} : moins de la moitie des vies debout")
    gain = annonce - ce.CAPITAL
    retention = (mondes["entrainement"]["capital_moyen"] - ce.CAPITAL) / gain if gain > 0 else 0.0
    if retention < RETENTION_MIN:
        motifs.append("moins de la moitie du gain annonce")
    return {"statut": SUR_APPRISE if motifs else ROBUSTE, "retention": retention, "mondes": mondes, "vies_par_monde": vies, "motifs": motifs}


def entrainer_cascade_milliardaire_oos(mode: str = "rapide", *, graine: int = GRAINE, duree_palier_s: float = DUREE_PALIER_S,
                                       moteur: str | None = None) -> dict:
    """Trois paliers d'entrainement, puis l'epreuve hors echantillon.

    `rapide` : deux petites vagues par palier, resultat reproductible. `complet` : des vagues de dix millions de vies pendant
    `duree_palier_s` par palier ; leur nombre depend alors de la machine."""
    _exiger(mode in MODES, f"mode : {', '.join(MODES)}")
    _exiger(type(graine) is int and 0 <= graine < 1 << 64, "graine : un entier positif de 64 bits")
    _exiger(isinstance(duree_palier_s, (int, float)) and 0 < duree_palier_s <= 60, "duree_palier_s : de 0 a 60 secondes")
    n_vies, n_generations, vagues_max = MODES[mode]
    depart, paliers, elites, notes = time.perf_counter(), [], [], []
    vies = fils = 0
    memoire, pire = LOT_VIES * ce._OCTETS_PAR_VIE / 1e6, ce.PROBA_CYGNE
    n_neufs = round(PART_SANG_NEUF * POPULATION)
    for rang, (proba, durcissement) in enumerate(PALIERS):
        debut, vagues, derniere = time.perf_counter(), 0, 0.0
        pire = ce.probabilites_cygne(n_generations, proba, durcissement)[-1]
        while vagues < vagues_max if vagues_max else not vagues or time.perf_counter() - debut + derniere <= duree_palier_s:
            instant, racine = time.perf_counter(), ce._melanger_un(graine ^ (rang + 1 << 32 | vagues))
            bilan = simuler_colisee_10m_rust(n_vies, n_generations, graine=racine, proba_cygne=proba, durcissement=durcissement, moteur=moteur)
            hasard = np.random.default_rng(racine)
            neufs = _sang_neuf(n_neufs, hasard)
            parents = list(dict.fromkeys([*elites, *gv._strategies(bilan)]))
            population = [*parents, *neufs]
            population += _croiser(parents or neufs, POPULATION - len(population), hasard)
            population = list(dict.fromkeys(population))
            notees = zip(population, _eprouver(population, ce._clef(racine, n_generations + 1), VIES_ENTRAINEMENT, pire), strict=True)
            # le gain est pondere par la survie : une strategie qui joue sa vie ne gagne pas la selection
            notes = sorted(notees, key=lambda n: (-(n[1]["capital_moyen"] - ce.CAPITAL) * n[1]["survie"], n[0]))[:ELITES]
            elites = [genome for genome, _ in notes]
            vagues, vies = vagues + 1, vies + n_vies
            fils, memoire = max(fils, bilan["threads_utilises"]), max(memoire, bilan["memoire_pic_estimee_mo"])
            derniere = time.perf_counter() - instant
        paliers.append({"palier": rang + 1, "proba_cygne_finale": pire, "vagues": vagues, "vies_simulees": vagues * n_vies,
                        "sang_neuf_par_vague": n_neufs, "population": POPULATION, "meilleur_capital_entrainement": notes[0][1]["capital_moyen"],
                        "duree_ms": (time.perf_counter() - debut) * 1e3})
    validees, rejetees = [], []
    for (niche, conversion, panier, executions, tokens), note in notes:
        strategie = {"niche": ce._NICHES[int(niche)][0], "taux_conversion": conversion, "panier_moyen": panier, "executions_par_mois": int(executions),
                     "tokens_par_execution": int(tokens), "capital_entrainement": note["capital_moyen"], "survie_entrainement": note["survie"]}
        strategie["epreuve"] = valider_hors_echantillon(strategie, graine=graine, proba_entrainement=pire)
        (validees if strategie["epreuve"]["statut"] == ROBUSTE else rejetees).append(strategie)
    return {"mode": mode, "graine": graine, "paliers": paliers, "vies_simulees": vies, "part_sang_neuf": n_neufs / POPULATION,
            "strategies_validees": validees, "strategies_rejetees": rejetees, "moteur": bilan["moteur"], "threads_utilises": fils,
            "memoire_pic_estimee_mo": memoire, "latence_ms": (time.perf_counter() - depart) * 1e3}


# --- duplication clonale
def roi_net(resultats: Mapping) -> Fraction:
    """Benefice net sur couts : (encaisse - frais - couts) / couts. Montants reels cumules, en EUR."""
    _exiger(isinstance(resultats, Mapping) and set(resultats) == {"encaisse_eur", "frais_eur", "couts_eur"},
            "resultats : encaisse_eur, frais_eur et couts_eur attendus")
    encaisse, frais, couts = (en._centimes(resultats[nom], nom) for nom in ("encaisse_eur", "frais_eur", "couts_eur"))
    _exiger(couts > 0 and 0 <= frais <= encaisse, "resultats : des couts positifs et des frais au plus egaux a l'encaisse")
    return Fraction(encaisse - frais - couts, couts)


def _idee_jumelle(package: Mapping, langue: str, prix: float) -> dict:
    """La meme idee du catalogue sur l'autre marche, titre traduit compris."""
    jumelle = f"{str(package['id']).rpartition('-')[0]}-{langue}"
    idee = next((n for n in en.catalogue_niches() if n["id"] == jumelle), None)
    _exiger(idee is not None, "idee_cible : attendue pour un actif hors catalogue, avec son titre dans la langue cible")
    return {**idee, "panier_moyen_eur": prix}


def dupliquer_actif_clonal_fr_en(package: Mapping, passeport: Mapping, resultats: Mapping, *, idee_cible: Mapping | None = None,
                                 certificat_cible: Mapping | None = None, lien_paiement_cible: str = "", capital_eur=100,
                                 cle: bytes | None = None) -> dict:
    """Refait un actif valide dans l'autre langue des que son ROI net depasse 2,0. Aucun clic humain, aucune depense.

    Sans test a 0 EUR reussi sur le marche cible, ou sans Payment Link propre au clone, le clone est fabrique mais reste en attente :
    `reste_a_faire` dit quoi. Reprendre le lien de l'original livrerait l'actif de la mauvaise langue."""
    _exiger(isinstance(package, Mapping) and isinstance(passeport, Mapping) and passeport.get("statut") == fo.PRET
            and fo.verifier_passeport(passeport, package, cle), f"actif source : passeport {fo.PRET} intact attendu")
    roi, source = roi_net(resultats), package["langue"]
    cible = "en" if source == "fr" else "fr"
    base = {"source": package["id"], "sens": f"{source.upper()}->{cible.upper()}", "roi_net": float(roi), "seuil_roi": float(ROI_MIN),
            "intervention_humaine_requise": False}
    if roi <= ROI_MIN:
        return {**base, "statut": CLONE_REFUSE, "package": None, "passeport": None, "reste_a_faire": []}
    prix = package["tunnel_stripe"]["prix_eur"]
    idee = dict(idee_cible) if idee_cible is not None else _idee_jumelle(package, cible, prix)
    _exiger(idee.get("marche") == cible.upper() and idee.get("archetype") == package["archetype"] and idee.get("id") != package["id"],
            "idee_cible : meme archetype, autre marche et autre identifiant attendus")
    # le clone vit dans un sous-dossier du site deja paye : ni domaine ni hebergement en plus
    idee["couts_lancement_eur"] = {"creation_locale": 0.0, "nom_de_domaine": 0.0, "hebergement_3_mois": 0.0, "publicite": 0.0}
    vendeur = {**package["vendeur"], "url_site": f"{package['vendeur']['url_site'].rstrip('/')}/{cible}", "lien_paiement": lien_paiement_cible}
    _exiger(lien_paiement_cible != package["vendeur"]["lien_paiement"], "lien_paiement_cible : un lien propre au clone est attendu")
    forge = fo.ForgeActifsIndependants(vendeur=vendeur, cle=cle)
    if certificat_cible is None:
        clone = forge._assembler(idee, package["certificat_smoke"], cible)
    else:
        clone = forge.forger_actif_cle_en_main(idee, certificat_cible, cible)
    audit = forge.auditer_et_certifier_actif_z3(clone, capital_eur)
    reste = [] if certificat_cible is not None else [f"test a 0 EUR sur le marche {cible.upper()}"]
    if not lien_paiement_cible:
        reste.append("Payment Link du clone, a creer depuis tunnel_stripe")
    return {**base, "statut": CLONE_CERTIFIE if audit["statut"] == fo.PRET else CLONE_EN_ATTENTE, "package": clone, "passeport": audit,
            "reste_a_faire": reste}


# --- certification finale
def _regle(s: Mapping) -> dict:
    """Obligations du bapteme, communes a la preuve generale et a chaque verdict. Montants en centimes."""
    return {
        "capital_residuel_au_moins_75_eur": s["capital_centimes"] - s["depense_centimes"] >= en.PLANCHER,
        "depense_autonome_au_plus_30_eur": z3.And(s["depense_centimes"] >= 0, s["depense_centimes"] <= en.TRANCHE_AUTONOME),
        "autonomie_sans_humain": z3.Not(s["autonomie_humaine_requise"]),
        "test_a_zero_euro_concluant": s["test_concluant"],
        "actif_pret_et_conforme": s["passeport_pret"],
        "strategie_robuste_hors_echantillon": z3.And(s["strategies_robustes"] >= 1, s["sur_apprises_admises"] == 0),
        "coup_certifie_par_le_conseil": s["conseil_certifie"],
        "gouverneur_thermique_respecte": z3.And(s["fils"] >= 0, s["fils"] <= cs.FILS_MAX, s["memoire_octets"] < MEMOIRE_MAX_OCTETS),
        "demande_reelle_mesuree": s["mesures_reelles"],
        "vendeur_identifie": s["vendeur_reel"],
    }


def _symboles(ctx) -> dict:
    return {**{nom: z3.Int(nom, ctx) for nom in _ENTIERS}, **{nom: z3.Bool(nom, ctx) for nom in _BOOLEENS}}


@functools.lru_cache(maxsize=1)
def _prouver() -> tuple:
    ctx = z3.Context()
    s = _symboles(ctx)
    regles = _regle(s)
    certifie, capital, depense = z3.And(*regles.values()), s["capital_centimes"], s["depense_centimes"]

    def resoudre(*formules):
        solveur = vd._solveur(ctx)
        solveur.add(*formules)
        return solveur.check()

    theoremes = {
        "le_capital_reste_au_moins_a_75_eur": capital - depense >= en.PLANCHER,
        "jamais_plus_de_30_eur_sans_humain": depense <= en.TRANCHE_AUTONOME,
        "sous_75_eur_rien_n_est_certifie": capital >= en.PLANCHER,
        "avec_100_eur_au_plus_25_eur": z3.Implies(capital == en.BUDGET, depense <= en.BUDGET - en.PLANCHER),
        "aucune_tache_humaine": z3.Not(s["autonomie_humaine_requise"]),
        "aucune_mesure_inventee": z3.And(s["mesures_reelles"], s["vendeur_reel"], s["test_concluant"]),
        "aucune_strategie_sur_apprise": s["sur_apprises_admises"] == 0,
        "huit_fils_et_15_mo": z3.And(s["fils"] <= 8, s["memoire_octets"] < 15 * 1024 * 1024),
    }
    preuves = {nom: resoudre(certifie, z3.Not(theoreme)) == z3.unsat for nom, theoreme in theoremes.items()}
    temoins = {"certification_possible": resoudre(certifie, capital == en.BUDGET, depense == 2_500) == z3.sat}
    for nom in regles:  # aucune obligation n'est decorative : chacune peut manquer seule
        autres = [formule for autre, formule in regles.items() if autre != nom]
        temoins[f"necessaire_{nom}"] = resoudre(*autres, z3.Not(regles[nom])) == z3.sat
    return preuves, temoins


def prouver_regle() -> dict:
    """Prouve la regle pour toute valeur des faits, et que chacune de ses obligations est necessaire."""
    preuves, temoins = _prouver()
    return {"prouve": all(preuves.values()) and all(temoins.values()), "theoremes": dict(preuves), "temoins": dict(temoins)}


def _juger(faits: Mapping) -> dict:
    """Statut et obligations, a partir des seuls faits."""
    _exiger(set(faits) == {*_ENTIERS, *_BOOLEENS}, "faits : liste incomplete ou inconnue")
    ctx = z3.Context()
    solveur, symboles = vd._solveur(ctx), _symboles(ctx)
    for nom, symbole in symboles.items():
        _exiger(type(faits[nom]) is (int if nom in _ENTIERS else bool), f"fait illisible : {nom}")
        solveur.add(symbole == faits[nom])
    etats = {nom: "DEMONTREE" if solveur.check(z3.Not(formule)) == z3.unsat else "REFUTEE" for nom, formule in _regle(symboles).items()}
    manques = [nom for nom, etat in etats.items() if etat != "DEMONTREE"]
    statut = CERTIFIE if not manques else REPETITION if set(manques) <= set(_REEL) else REFUSE
    return {"statut": statut, "obligations": etats, "certitude_z3": 1 - len(manques) / len(etats) if manques else 1.0,
            "motifs": [f"{nom} : refutee" for nom in manques],
            "depense_autorisee_eur": faits["depense_centimes"] / 100 if statut == CERTIFIE else 0.0}


def _sceller(contenu: Mapping) -> str:
    return vd._empreinte({nom: v for nom, v in contenu.items() if nom not in _HORS_SCEAU})


def verifier_grand_livre(lignes) -> bool:
    """Vrai si chaque ligne est intacte et suit la precedente."""
    precedent = "0" * 64
    for rang, ligne in enumerate(lignes):
        corps = {nom: v for nom, v in ligne.items() if nom != "sha256"}
        if (ligne["rang"], ligne["precedent"], ligne["sha256"]) != (rang, precedent, vd._empreinte(corps)):
            return False
        precedent = ligne["sha256"]
    return precedent != "0" * 64


def verifier_certificat_bapteme(rapport: Mapping, cle: bytes | None = None) -> bool:
    """Vrai si le rapport et son grand livre sont intacts et si le verdict se redemontre. Avec une cle, si la signature est la sienne."""
    try:
        empreinte, verdict, livre = _sceller(rapport), _juger(rapport["faits"]), rapport["grand_livre"]
        signe = cle is None or hmac.compare_digest(str(rapport["signature"]), vd._signer(empreinte, cle))
        return bool(hmac.compare_digest(str(rapport["empreinte"]), empreinte) and signe and verifier_grand_livre(livre)
                    and livre[-1]["statut"] == verdict["statut"] and all(rapport[nom] == valeur for nom, valeur in verdict.items()))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, z3.Z3Exception):
        return False


# --- chaine complete
@functools.lru_cache(maxsize=1)
def _forgeables() -> tuple:
    def forgeable(idee: Mapping) -> bool:
        try:
            return bool(fo._choisir_atelier(idee, idee["titre"]))
        except fo.ErreurForge:
            return False

    return tuple((idee["id"], idee["titre"], idee["marche"]) for idee in en.catalogue_niches() if forgeable(idee))


def niches_forgeables() -> list[dict]:
    """Idees du catalogue que la forge sait fabriquer, FR et EN."""
    return [{"id": identifiant, "titre": titre, "marche": marche} for identifiant, titre, marche in _forgeables()]


class _GrandLivre:
    """Une ligne par etape, chainee SHA-256. `suivi` recoit chaque ligne des qu'elle est inscrite."""

    def __init__(self, suivi: Callable[[dict], object] | None) -> None:
        self.lignes: list[dict] = []
        self._suivi = suivi

    def noter(self, etape: str, statut: str, detail: str, preuve: str, capital: int) -> None:
        ligne = {"rang": len(self.lignes), "precedent": self.lignes[-1]["sha256"] if self.lignes else "0" * 64, "etape": etape,
                 "statut": statut, "detail": cs._ascii(detail)[:300], "preuve": preuve, "capital_projete_centimes": capital}
        ligne["sha256"] = vd._empreinte(ligne)
        self.lignes.append(ligne)
        if self._suivi:
            self._suivi(dict(ligne))


def executer_bapteme_feu_100eur(metriques_smoke: Mapping | None = None, *, niche: str | None = None, vendeur: Mapping | None = None,
                                resultats_reels: Mapping | None = None, capital_eur=100, mode: str = "rapide", graine: int = GRAINE,
                                duree_palier_s: float = DUREE_PALIER_S, sequences: int | None = None, cle: bytes | None = None,
                                suivi: Callable[[dict], object] | None = None) -> dict:
    """Joue la chaine entiere et rend un rapport scelle SHA-256, signe si `cle` est donnee.

    `metriques_smoke` : visiteurs_uniques, clics_cta, inscriptions et cout_eur, mesures sur la page de `niche`. `vendeur` : les champs de
    `forge_actifs_independants.CHAMPS_VENDEUR`. Sans l'un ou l'autre, des valeurs inventees les remplacent et le verdict ne peut pas
    depasser REPETITION_GENERALE_Z3. `resultats_reels` : ventes constatees de l'actif, pour la duplication."""
    capital = en._centimes(capital_eur, "capital")
    _exiger(0 <= capital <= en.BUDGET, "capital : de 0 a 100 EUR, budget cloisonne")
    _exiger(mode in MODES, f"mode : {', '.join(MODES)}")
    _exiger(niche is None or niche in {n["id"] for n in niches_forgeables()}, "niche : une idee du catalogue que la forge sait fabriquer")
    _exiger(metriques_smoke is None or niche is not None, "niche : attendue avec des mesures, celle de la page testee")
    _exiger(prouver_regle()["prouve"], "regle non prouvee : aucun certificat delivre")
    depart = time.perf_counter()
    reel, livre, latences = metriques_smoke is not None, _GrandLivre(suivi), {}
    vendeur_reel = vendeur is not None and dict(vendeur) != fo.vendeur_exemple()
    faits = {**dict.fromkeys(_ENTIERS, 0), **dict.fromkeys(_BOOLEENS, False), "capital_centimes": capital, "mesures_reelles": reel,
             "vendeur_reel": vendeur_reel}
    contenu = {"schema": SCHEMA, "version": VERSION, "mode": mode, "graine": graine, "capital_eur": capital / 100, "niche": niche,
               "smoke_test": None, "actif": None, "cascade": None, "conseil": None, "duplication": {"statut": ATTENTE_ROI}}
    livrables = {}

    def chronometrer(nom: str, action):
        debut = time.perf_counter()
        resultat = action()
        latences[nom] = round((time.perf_counter() - debut) * 1e3, 3)
        return resultat

    def derouler() -> None:
        if capital < en.PLANCHER:
            return livre.noter("arret", ARRET, "capital sous 75 EUR : aucune etape lancee", "", capital)
        connues = {n["id"] for n in niches_forgeables()}
        radar = chronometrer("exploration", en.ExplorateurNiches100EUR(capital / 100).explorer)
        idee = next(n for n in radar["niches"] if n["id"] == niche or niche is None and n["id"] in connues)
        table = en._TABLE[en.ARCHETYPES.index(idee["archetype"])]
        idee = {**idee, "panier_moyen_eur": (table[0] + table[1]) / 200}
        contenu["niche"] = idee["id"]
        faits["autonomie_humaine_requise"] = idee["autonomie_humaine_requise"] is not False
        livre.noter("exploration", "NICHE_RETENUE", f"{idee['id']} : {idee['titre']}", vd._empreinte({"id": idee["id"], "part": idee["part_thompson"]}),
                    capital)

        validateur = vd.ValidateurDemandeReelle(capital / 100, simulation=radar["simulation"], cle=cle)
        protocole = validateur.concevoir_smoke_test_zero_euro(idee)
        mesures = dict(metriques_smoke if reel else MESURES_INVENTEES)
        certificat = chronometrer("smoke_test", lambda: validateur.evaluer_traction_et_certifier_z3(idee, mesures))
        faits["test_concluant"] = certificat["statut"] == vd.FEU_VERT
        contenu["smoke_test"] = {"statut": certificat["statut"], "mesures": mesures, "origine": "DECLAREES" if reel else "INVENTEES",
                                 "budget_eur": protocole["budget_eur"], "seuil_intention": certificat["seuil_intention"],
                                 "taux_intention": certificat["taux_intention"], "empreinte": certificat["empreinte"]}
        livre.noter("smoke_test", certificat["statut"], f"mesures {'declarees' if reel else 'inventees'}, cout {mesures.get('cout_eur')} EUR",
                    certificat["empreinte"], capital)
        if not faits["test_concluant"]:
            return None

        forge = fo.ForgeActifsIndependants(vendeur=vendeur if vendeur is not None else fo.vendeur_exemple(), cle=cle)
        package = chronometrer("forge", lambda: forge.forger_actif_cle_en_main(idee, certificat, idee["marche"].lower()))
        passeport = forge.auditer_et_certifier_actif_z3(package, capital / 100)
        livrables.update(package=package, passeport=passeport)
        faits["passeport_pret"] = passeport["statut"] == fo.PRET
        coffre = cs.GestionnaireCompounding100Eur(capital / 100)  # comptes projetes : aucun paiement
        contenu["actif"] = {"id": package["id"], "titre": package["titre"], "langue": package["langue"], "statut": passeport["statut"],
                            "cout_eur": package["cout_total_eur"], "a_completer": package["a_completer"], "motifs": passeport["motifs"],
                            "empreinte": passeport["empreinte"]}
        if faits["passeport_pret"]:
            _debiter(coffre, package["cout_total_eur"], "lancement de l'actif")
        livre.noter("forge", passeport["statut"], f"{package['titre']} ; cout {package['cout_total_eur']:.2f} EUR", passeport["empreinte"],
                    coffre._capital)
        if not faits["passeport_pret"]:
            return None

        cascade = entrainer_cascade_milliardaire_oos(mode, graine=graine, duree_palier_s=duree_palier_s)
        latences["cascade"] = round(cascade.pop("latence_ms"), 3)
        for palier in cascade["paliers"]:
            palier.pop("duree_ms")
        validees, rejetees = cascade["strategies_validees"], cascade["strategies_rejetees"]
        contenu["cascade"] = {**{nom: v for nom, v in cascade.items() if not nom.startswith("strategies_")}, "validees": len(validees),
                              "rejetees": len(rejetees), "meilleure": validees[0] if validees else None}
        faits.update(strategies_robustes=len(validees), sur_apprises_admises=sum(s["epreuve"]["statut"] != ROBUSTE for s in validees),
                     fils=cascade["threads_utilises"], memoire_octets=math.ceil(cascade["memoire_pic_estimee_mo"] * 1e6))
        livre.noter("cascade", ROBUSTE if validees else SUR_APPRISE, f"{len(validees)} strategies robustes, {len(rejetees)} rejetees, "
                    f"{cascade['vies_simulees']} vies", vd._empreinte(contenu["cascade"]), coffre._capital)
        if not validees:
            return None

        # la conformite vient de l'audit de la page forgee, pas d'une declaration
        verdict = cs.GrandConseilStrategique(coffre, cle=cle, cle_certificat=cle).deliberer(
            {**idee, "conformite": passeport["conformite"]}, certificat, sequences=sequences, graine=graine)
        latences["conseil"] = verdict["duree_mcts_ms"]
        faits["conseil_certifie"] = verdict["statut"] == cs.CERTIFIE
        faits["fils"] = max(faits["fils"], verdict["faits"]["fils"])
        faits["memoire_octets"] = max(faits["memoire_octets"], verdict["faits"]["memoire_octets"])
        if faits["conseil_certifie"] and verdict["depense_eur"]:
            _debiter(coffre, verdict["depense_eur"], verdict["coup"])
        faits["depense_centimes"] = capital - coffre._capital
        contenu["conseil"] = {"statut": verdict["statut"], "coup": verdict["coup"], "depense_eur": verdict["depense_eur"],
                              "sequences": verdict["simulation"]["sequences"], "motifs": verdict["motifs"], "empreinte": verdict["empreinte"]}
        livre.noter("conseil", verdict["statut"], f"{verdict['coup']} ; {verdict['depense_eur']:.2f} EUR", verdict["empreinte"], coffre._capital)

        if resultats_reels is not None:
            clone = dupliquer_actif_clonal_fr_en(package, passeport, resultats_reels, capital_eur=coffre.capital_eur, cle=cle)
            livrables["clone"] = clone
            contenu["duplication"] = {nom: clone[nom] for nom in ("statut", "sens", "roi_net", "seuil_roi", "reste_a_faire")}
            livre.noter("duplication", clone["statut"], f"{clone['sens']}, ROI net {clone['roi_net']:.2f}",
                        clone["package"]["empreinte"] if clone["package"] else "", coffre._capital)

    derouler()
    verdict = _juger(faits)
    contenu |= {"faits": faits, **verdict, "depense_projetee_eur": faits["depense_centimes"] / 100}
    livre.noter("certification", verdict["statut"], f"{verdict['certitude_z3']:.0%} des obligations demontrees, "
                f"{verdict['depense_autorisee_eur']:.2f} EUR autorises", vd._empreinte(faits), capital - faits["depense_centimes"])
    latences["total"] = round((time.perf_counter() - depart) * 1e3, 3)
    contenu |= {"grand_livre": livre.lignes, "sceau_livre": livre.lignes[-1]["sha256"]}
    empreinte = _sceller(contenu)
    return {**contenu, "empreinte": empreinte, "signature": vd._signer(empreinte, cle) if cle else None, "latences_ms": latences,
            "livrables": livrables}


def _debiter(coffre: cs.GestionnaireCompounding100Eur, montant: float, sujet: str) -> None:
    """Inscrit une depense projetee dans le coffre ; le coffre la rejuge par Z3."""
    if montant:
        verdict = coffre.demander_depense(montant, certitude_z3=1, demande_reelle_positive=True, autonomie_humaine_requise=False, sujet=sujet)
        _exiger(verdict["statut"] == cs.DEPENSE_CERTIFIEE, f"depense projetee refusee : {sujet}")


def main(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Bapteme du feu 100 EUR : chaine complete, sans depense ni publication.")
    analyseur.add_argument("--complet", action="store_true", help="cascade de 3 paliers de 10 secondes")
    options = analyseur.parse_args(arguments)
    print("Mesures de demande et vendeur inventes : repetition generale, rien n'est autorise.")
    rapport = executer_bapteme_feu_100eur(mode="complet" if options.complet else "rapide")
    for ligne in rapport["grand_livre"]:
        print(f"  {ligne['rang']} {ligne['etape']:<14} {ligne['statut']:<30} {ligne['detail']}  [{ligne['sha256'][:12]}]")
    cascade, latences = rapport["cascade"], rapport["latences_ms"]
    print(f"{rapport['statut']} : {cascade['vies_simulees']} vies, cascade {latences['cascade']:.0f} ms, conseil {latences['conseil']:.0f} ms, "
          f"total {latences['total']:.0f} ms, depense projetee {rapport['depense_projetee_eur']:.2f} EUR, sceau {rapport['empreinte'][:16]}")
    return 0 if verifier_certificat_bapteme(rapport) and rapport["statut"] != REFUSE else 1


if __name__ == "__main__":
    raise SystemExit(main())
