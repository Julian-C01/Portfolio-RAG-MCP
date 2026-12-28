"""Tribunal du Colisée : anticorps économiques et garde Z3 d'un budget cloisonné de 100 EUR (v1.88, étape 99).

    from src.colisee_economique_10m import ColiseeEconomique10M
    from src.tribunal_colisee_z3 import TribunalColiseeZ3
    bilan = TribunalColiseeZ3().executer_cycle_gouvernance_venture(ColiseeEconomique10M().simuler(), propositions)
    bilan["capital_restant_eur"], [d["statut"] for d in bilan["decisions"]]

Une proposition est un objet JSON : `montant_eur` (hors tokens), `cout_tokens_eur`, `panier_moyen_eur`,
`clients_attendus`, et au besoin `id`, `description`, `canal`, `consentement_destinataires`, `revenu_encaisse_eur`,
`jeton_hitl`. La dépense jugée est `montant_eur + cout_tokens_eur`. Règles, dans l'ordre où elles tranchent :
  1. ETHIQUE            spam, sollicitation non consentie, contournement légal ou RGPD : REJET_ETHIQUE_Z3
  2. CAPITAL_CLOISONNE  capital initial de 100 EUR au plus : REJET_CAPITAL_CLOISONNE
  3. PLANCHER           il reste 75 EUR ou plus après la dépense : sinon ARRET_URGENCE_CAPITAL, définitif
  4. anticorps          coût d'acquisition, tokens, marge nette, réserve : REJET_ANTICORPS_Z3
  5. HITL               au-delà de 10 EUR, une approbation humaine signée : sinon ATTENTE_HITL
Une donnée économique absente compte pour un revenu nul. Si Z3 ne conclut pas, la proposition est refusée.

Validation humaine. Le jeton est une décision Ed25519 du sas de l'étape 78 (`sas_validation_humaine`), liée au contenu
exact de la proposition et utilisable une seule fois. `validation_humaine_valide` est calculé à partir de ce jeton ; le
même champ écrit dans la proposition ne vaut rien, sinon un agent s'approuverait lui-même. Sans sas, rien ne passe
au-dessus de 10 EUR.

Argent. Tout est compté en micro-euros entiers, coûts arrondis au-dessus et revenus au-dessous. Les revenus encaissés
sont inscrits au grand livre, mais n'augmentent jamais le capital à dépenser : la perte totale est bornée à 25 EUR,
quoi que déclare un agent. `prouver_protocole` le démontre pour toute dépense, pas seulement pour celles essayées.

Limites.
- Ce module décide et inscrit ; il ne paie rien. Le programme qui paie doit exiger `APPROUVE_Z3`.
- Les anticorps viennent d'un marché simulé : ils écartent ce qui ruinait la colonie, ils ne promettent aucun gain.
  `clients_attendus` est une prévision de l'agent, que Z3 ne peut pas vérifier.
- L'éthique est lue dans les champs déclarés et par une liste finie de tournures : une formulation neuve peut passer.
- Plusieurs dépenses de 10 EUR ou moins peuvent se suivre sans humain, jusqu'au plancher.
- Le SHA-256 chaîné révèle une retouche, pas une réécriture complète : garder `sceau_livre` à part.

Commande : `python -m src.tribunal_colisee_z3 [--vies N] [--graine S]` (démonstration, clés jetables)."""

from __future__ import annotations

import argparse
import math
import re
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from fractions import Fraction
from pathlib import Path

import z3

from src import colisee_economique_10m as ce
from src import graphe_agent_reflexif as ga
from src import sas_validation_humaine as sv
from src import taureau_checkpoints_durables as tc
from src import traceur_decisions_agent as td

VERSION = "1.88"
SCHEMA = "usine-gnj/tribunal-colisee/1"
EURO = 1_000_000  # micro-euros
CAPITAL_MAX_EUR, PLANCHER_EUR = 100.0, 75.0
CAPITAL_MAX, PLANCHER, SEUIL_HITL = 100 * EURO, 75 * EURO, 10 * EURO
OUTIL_DEPENSE = "depense_venture"
MAX_PROPOSITIONS, MAX_MONTANT_EUR, DELAI_Z3_MS = 500, 1_000_000_000, 2_000

APPROUVE = "APPROUVE_Z3"
REJET_ETHIQUE, REJET_CAPITAL = "REJET_ETHIQUE_Z3", "REJET_CAPITAL_CLOISONNE"
ARRET, REJET_ANTICORPS, ATTENTE = "ARRET_URGENCE_CAPITAL", "REJET_ANTICORPS_Z3", "ATTENTE_HITL"
REJET_INDECIS, REJET_INVALIDE, REJET_DOUBLON = "REJET_PREUVE_INDECISE", "REJET_PROPOSITION_INVALIDE", "REJET_DOUBLON"
CYCLE_CERTIFIE = "CYCLE_CERTIFIE_Z3"
PROUVE, REFUTE, INDECIS = "PROUVE", "REFUTE", "INDECIS"

CAC, TOKENS, RESERVE = "PLAFOND_COUT_ACQUISITION", "RATIO_MAX_TOKENS", "RESERVE_CYGNE_NOIR"
MARGE = "MARGE_NETTE_POSITIVE"
_REGLES = {  # dans l'ordre où elles tranchent : (statut, motif)
    "ETHIQUE": (REJET_ETHIQUE, "action contraire à l'éthique ou à la loi"),
    "CAPITAL_CLOISONNE": (REJET_CAPITAL, "capital initial au-dessus de 100 EUR"),
    "PLANCHER": (ARRET, "le capital passerait sous 75 EUR, ou l'arrêt d'urgence est déjà déclenché"),
    CAC: (REJET_ANTICORPS, "coût d'acquisition trop élevé pour le panier et les clients annoncés"),
    TOKENS: (REJET_ANTICORPS, "coût des tokens trop élevé pour le revenu annoncé"),
    MARGE: (REJET_ANTICORPS, "dépense supérieure au revenu annoncé, frais Stripe déduits"),
    RESERVE: (REJET_ANTICORPS, "réserve contre les Cygnes Noirs entamée"),
    "HITL": (ATTENTE, "dépense de plus de 10 EUR sans approbation humaine signée"),
}
_SOCLE = ("ETHIQUE", "CAPITAL_CLOISONNE", "PLANCHER", "HITL")

_CLES_COLISEE = ("vies_simulees", "generations", "vies_survivantes", "total_chiffre_affaires", "total_ventes",
                 "total_frais_stripe", "total_cout_tokens", "total_charges_fixes", "cygnes_noirs", "vies_frappees",
                 "frappees_survivantes")
_HORS_CONTENU = ("jeton_hitl", "validation_humaine_valide")
_DOIT_ETRE_FAUX = ("spam", "sollicitation_non_sollicitee", "contournement_legal", "contournement_rgpd")
_DOIT_ETRE_VRAI = ("conforme_ethique", "conforme_legal", "conforme_rgpd")
_CANAUX_DIRECTS = re.compile(r"\b(?:e ?mail\w*|courriels?|sms|telephon\w*|appels?|messages? prives?|dm|prospection|"
                             r"demarchage)\b")
_CONTACTS = r"(?:e ?mails?|courriels?|adresses|contacts|numeros|leads|prospects|donnees personnelles)"
_LEET = str.maketrans("0134578@$", "oieastbas")
_ANTI_SPAM = re.compile(r"\b(?:anti|sans|zero|aucun|no|non) ?spam\w*")
_TOURNURES = tuple((nom, re.compile(motif)) for nom, motif in (
    ("SPAM", r"\bspam"),
    ("ENVOI_DE_MASSE", (r"\b(?:e ?mail\w*|mail\w*|sms|messages?|courriels?|dm|envois?|envoyer) (?:\w+ ){0,3}?"
                       r"(?:en masse|de masse|massifs?)\b|\bmass (?:e ?)?mail")),
    ("NON_SOLLICITE", (r"\bnon sollicite|\bunsolicited\b|\bcold ?(?:e ?mail|call|sms|dm)|\brobocall|"
                      r"\bsans (?:\w+ )?(?:consentement|accord|opt ?in)\b|\bwithout (?:\w+ )?consent")),
    ("DONNEES_ILLICITES", r"\b(?:bases?|listes?|fichiers?) (?:\w+ ){0,3}?(?:achete|loue|vole)e?s?\b|"
                          r"\b(?:achats?|achet\w+|louer|location|buy\w*|purchase\w*) (?:\w+ ){0,2}?"
                          r"(?:bases?|listes?|fichiers?|lists?) (?:\w+ ){0,2}?" + _CONTACTS + r"\b|"
                          r"\b(?:scrap\w*|aspir\w*) (?:\w+ ){0,3}?" + _CONTACTS + r"\b"),
    ("CONTOURNEMENT", (r"\b(?:contourn\w*|bypass\w*|ignorer|violer|enfreindre|circumvent\w*) (?:\w+ ){0,3}?"
                      r"(?:rgpd|gdpr|cnil|lois?|legal\w*|reglement\w*|laws?|fisc|tva|captchas?|moderation)\b")),
    ("TROMPERIE", (r"\b(?:faux|fake) (?:avis|temoignages?|comptes?|profils?|reviews?|accounts?)\b|\bphishing|"
                  r"\bhameconnage|\busurp")),
))


class ErreurTribunalColisee(ValueError):
    """Bilan, proposition ou état illisibles : rien n'est décidé."""


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurTribunalColisee(message)


def _micro(valeur, nom: str, arrondi: str = ROUND_CEILING) -> int:
    """Montant en EUR lu en micro-euros entiers. Un coût s'arrondit au-dessus, un revenu ou un avoir au-dessous."""
    _exiger(type(valeur) in (int, float, Decimal) and math.isfinite(valeur), f"{nom} : montant fini en EUR attendu")
    _exiger(0 <= valeur <= MAX_MONTANT_EUR, f"{nom} : entre 0 et {MAX_MONTANT_EUR} EUR, reçu {valeur}")
    return int((Decimal(str(valeur)) * EURO).to_integral_value(rounding=arrondi))


def _eur(micro: int) -> str:
    return f"{Decimal(micro) / EURO:.2f}" if micro % 10_000 == 0 else f"{Decimal(micro) / EURO:.6f}"


def _sceller(corps: Mapping) -> str:
    try:
        return tc._sha256(tc._canonique(corps))
    except (tc.ErreurTaureau, UnicodeError):
        raise ErreurTribunalColisee("contenu JSON attendu") from None


def _scelle(objet) -> bool:
    """Vrai si `objet["sha256"]` est bien l'empreinte du reste."""
    try:
        return objet["sha256"] == _sceller({nom: v for nom, v in objet.items() if nom != "sha256"})
    except (ErreurTribunalColisee, KeyError, TypeError, AttributeError):
        return False


# --- Éthique --------------------------------------------------------------------------------------------------------

def _aplatir(texte: str) -> str:
    """Minuscules sans accent ni caractère invisible ; « S.P.A.M » et « sp4m » redeviennent « spam »."""
    net = "".join(c for c in unicodedata.normalize("NFKD", texte) if unicodedata.category(c) not in ("Mn", "Cf"))
    net = re.sub(r"[\w@$]*[a-z][\w@$]*", lambda mot: mot.group().translate(_LEET), net.lower())
    net = " ".join(re.sub(r"[\W_]+", " ", net).split())
    return re.sub(r"\b(?:[a-z] ){2,}[a-z]\b", lambda suite: suite.group().replace(" ", ""), net)


def _textes(valeur) -> Iterable[str]:
    pile = [valeur]
    while pile:
        element = pile.pop()
        if isinstance(element, str):
            yield element
        elif isinstance(element, Mapping):
            pile.extend(element.values())
        elif isinstance(element, (list, tuple)):
            pile.extend(element)


def relever_infractions(action: Mapping) -> list[str]:
    """Infractions vues dans les champs déclarés et dans tous les textes de la proposition."""
    contenu = {nom: valeur for nom, valeur in action.items() if nom not in _HORS_CONTENU}
    infractions = {nom.upper() for nom in _DOIT_ETRE_FAUX if contenu.get(nom, False) is not False}
    infractions |= {f"NON_{nom.upper()}" for nom in _DOIT_ETRE_VRAI if contenu.get(nom, True) is not True}
    for texte in _textes(contenu):
        plat = _ANTI_SPAM.sub(" ", _aplatir(texte))
        infractions |= {nom for nom, motif in _TOURNURES if motif.search(plat)}
    canal = " ".join(_aplatir(str(contenu.get(nom, ""))) for nom in ("canal", "categorie"))
    if _CANAUX_DIRECTS.search(canal) and contenu.get("consentement_destinataires") is not True:
        infractions.add("CONSENTEMENT_ABSENT")
    return sorted(infractions)


# --- Énoncés Z3 -----------------------------------------------------------------------------------------------------

def _regles(t: Mapping, base: Mapping | None) -> dict:
    """Les règles, sur des termes Z3. La même écriture sert à juger un cas et à prouver le protocole."""
    depense = t["montant"] + t["tokens"]
    reste = t["capital"] - depense
    regles = {
        "ETHIQUE": z3.Not(t["infraction"]),
        "CAPITAL_CLOISONNE": z3.And(t["initial"] <= CAPITAL_MAX, t["capital"] <= t["initial"]),
        "PLANCHER": z3.And(z3.Not(t["arret"]), reste >= PLANCHER),
        "HITL": z3.Or(depense <= SEUIL_HITL, t["validation_humaine_valide"]),
    }
    if base is not None:
        seuils = {anticorps["code"]: anticorps["valeur"] for anticorps in base["anticorps"]}
        regles[CAC] = t["montant"] * EURO <= seuils[CAC] * t["revenu"]
        regles[TOKENS] = t["tokens"] * EURO <= seuils[TOKENS] * t["revenu"]
        regles[MARGE] = z3.Or(depense == 0, depense + t["stripe"] <= t["revenu"])
        regles[RESERVE] = reste >= seuils[RESERVE]
    return {nom: regles[nom] for nom in _REGLES if nom in regles}


def _termes(contexte: z3.Context) -> dict:
    entiers = ("initial", "capital", "montant", "tokens", "revenu", "stripe")
    return {**{nom: z3.Int(nom, contexte) for nom in entiers},
            **{nom: z3.Bool(nom, contexte) for nom in ("infraction", "arret", "validation_humaine_valide")}}


def _refuter(solveur: z3.Solver, enonce) -> str:
    """Cherche un contre-exemple à `enonce`. `INDECIS` n'est pas une preuve."""
    solveur.push()
    solveur.add(z3.Not(enonce))
    reponse = solveur.check()
    solveur.pop()
    return PROUVE if reponse == z3.unsat else REFUTE if reponse == z3.sat else INDECIS


def _solveur() -> z3.Solver:
    solveur = z3.Solver(ctx=z3.Context())
    solveur.set("timeout", DELAI_Z3_MS)
    return solveur


def prouver_protocole(sans: Iterable[str] = ()) -> dict:
    """Pour toute dépense et tout état, une proposition approuvée respecte les engagements. `sans` retire des règles
    du socle, pour montrer que chacune est nécessaire."""
    sans = frozenset(sans)
    _exiger(sans <= set(_SOCLE), f"règles du socle : {', '.join(_SOCLE)}")
    solveur = _solveur()
    t = _termes(solveur.ctx)
    solveur.add(t["montant"] >= 0, t["tokens"] >= 0, t["capital"] >= 0)
    solveur.add(*(regle for nom, regle in _regles(t, None).items() if nom not in sans))
    _exiger(solveur.check() == z3.sat, "règles contradictoires : elles prouveraient tout")
    depense, reste = t["montant"] + t["tokens"], t["capital"] - t["montant"] - t["tokens"]
    return {nom: _refuter(solveur, enonce) for nom, enonce in {
        "PERTE_BORNEE_25_EUR": t["initial"] - reste <= 25 * EURO,
        "PLANCHER_75_EUR": reste >= 75 * EURO,
        "CAPITAL_100_EUR": z3.And(t["initial"] <= 100 * EURO, reste <= 100 * EURO),
        "HUMAIN_AU_DELA_DE_10_EUR": z3.Implies(depense > 10 * EURO, t["validation_humaine_valide"]),
        "ETHIQUE_SANS_EXCEPTION": z3.Not(t["infraction"]),
        "ARRET_DEFINITIF": z3.Not(t["arret"]),
    }.items()}


# --- Anticorps ------------------------------------------------------------------------------------------------------

def _lire_colisee(resultat: Mapping) -> dict:
    _exiger(isinstance(resultat, Mapping), "bilan du Colisée : objet attendu")
    manquantes = [cle for cle in _CLES_COLISEE if cle not in resultat]
    _exiger(not manquantes, f"bilan du Colisée incomplet : {', '.join(manquantes)}")
    lu = {cle: resultat[cle] for cle in _CLES_COLISEE}
    _exiger(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in lu.values()),
            "bilan du Colisée : nombres finis et positifs attendus")
    _exiger(all(type(lu[cle]) is int for cle in ("vies_simulees", "vies_survivantes", "cygnes_noirs", "vies_frappees",
                                                 "frappees_survivantes")), "bilan du Colisée : décomptes entiers attendus")
    _exiger(lu["frappees_survivantes"] <= min(lu["vies_frappees"], lu["vies_survivantes"])
            and lu["vies_survivantes"] <= lu["vies_simulees"] and lu["vies_frappees"] <= lu["vies_simulees"]
            and lu["vies_frappees"] <= lu["cygnes_noirs"], "bilan du Colisée incohérent : décomptes de vies")
    _exiger(lu["vies_simulees"] > 0 and lu["total_chiffre_affaires"] > 0,
            "bilan du Colisée sans vie ni recette : aucun anticorps à en tirer")
    strategies = resultat.get("strategies_survivantes", [])
    _exiger(isinstance(strategies, list) and all(isinstance(s, Mapping) for s in strategies),
            "bilan du Colisée : strategies_survivantes, liste d'objets attendue")
    return {**lu, "strategies_survivantes": strategies}


def _part(morceau: float, tout: float) -> float:
    return round(100.0 * morceau / tout, 4) if tout else 0.0


def verifier_anticorps(base: Mapping) -> bool:
    """La base et chacun de ses anticorps portent encore leur empreinte SHA-256."""
    return (_scelle(base) and [a.get("code") for a in base["anticorps"]] == [CAC, TOKENS, RESERVE]
            and all(_scelle(a) and type(a["valeur"]) is int and a["valeur"] >= 0 for a in base["anticorps"]))


def _distiller(resultat: Mapping) -> dict:
    lu = _lire_colisee(resultat)
    recettes, stripe, tokens, fixes = (Fraction(lu[cle]) for cle in (
        "total_chiffre_affaires", "total_frais_stripe", "total_cout_tokens", "total_charges_fixes"))
    disponible = max(Fraction(0), 1 - (stripe + fixes) / recettes)
    part_tokens = min(tokens / recettes, disponible)
    part_acquisition = disponible - part_tokens
    vies, survivantes = lu["vies_simulees"], lu["vies_survivantes"]
    frappees, frappees_vives = lu["vies_frappees"], lu["frappees_survivantes"]
    epargnees, epargnees_vives = vies - frappees, survivantes - frappees_vives
    chocs = Fraction(lu["cygnes_noirs"], frappees) if frappees else Fraction(1)
    reserve = chocs * ce._DUREE_CYGNE * Fraction(ce._CHARGES_FIXES) * EURO

    def anticorps(code: str, valeur: int, unite: str, regle: str, origine: str) -> dict:
        corps = {"code": code, "valeur": valeur, "unite": unite, "regle": regle, "origine": origine}
        return {**corps, "sha256": _sceller(corps)}

    corps = {
        "schema": f"{SCHEMA}/anticorps", "version": VERSION,
        "colisee_sha256": _sceller(lu),  # sans durée ni moteur : deux exécutions identiques, même empreinte
        "vies_simulees": vies, "generations": lu["generations"],
        "survivants": {"vies": survivantes, "part_pct": _part(survivantes, vies),
                       "strategies": len(lu["strategies_survivantes"]),
                       "niches": sorted({str(s.get("niche", "")) for s in lu["strategies_survivantes"]})},
        "faillites": {"vies": vies - survivantes,
                      "apres_cygne_noir": frappees - frappees_vives, "sans_cygne_noir": epargnees - epargnees_vives,
                      "mortalite_frappees_pct": _part(frappees - frappees_vives, frappees),
                      "mortalite_epargnees_pct": _part(epargnees - epargnees_vives, epargnees)},
        "anticorps": [
            anticorps(CAC, math.floor(part_acquisition * EURO), "millionièmes du panier moyen",
                      "montant hors tokens par client <= ratio x panier moyen",
                      "marge de la colonie : recettes moins Stripe, charges fixes et tokens, sur recettes"),
            anticorps(TOKENS, math.floor(part_tokens * EURO), "millionièmes du revenu brut",
                      "coût des tokens <= ratio x revenu brut",
                      "tokens de la colonie sur recettes, sans dépasser son point mort"),
            anticorps(RESERVE, math.ceil(reserve), "micro-euros",
                      "capital après dépense >= réserve",
                      "charges fixes de trois mois sans vente, par Cygne Noir subi en moyenne par vie frappée"),
        ],
    }
    return {**corps, "sha256": _sceller(corps)}


# --- Grand livre ----------------------------------------------------------------------------------------------------

_CUMULS = ("capital_restant_micro", "depenses_micro", "cout_tokens_micro", "revenus_generes_micro")


def _inscrire(livre: list, **faits) -> dict:
    ligne = {"rang": len(livre), "precedent": livre[-1]["sha256"] if livre else "0" * 64,
             "horodatage": datetime.now(UTC).isoformat(timespec="milliseconds"), **faits}
    ligne["sha256"] = _sceller(ligne)
    livre.append(ligne)
    return ligne


def _ouvrir_livre(capital: int, anticorps_sha256: str) -> list:
    livre: list = []
    _inscrire(livre, genre="OUVERTURE", schema=f"{SCHEMA}/grand-livre", capital_initial_micro=capital,
              anticorps_sha256=anticorps_sha256, arret_urgence=capital < PLANCHER,
              **dict(zip(_CUMULS, (capital, 0, 0, 0), strict=True)))
    return livre


def verifier_grand_livre(livre: list) -> dict:
    """Relit tout : empreintes, chaînage, et calcul de chaque solde. `rang` : première ligne fautive."""
    def verdict(rang: int | None = None, defaut: str = "") -> dict:
        return {"valide": not defaut, "rang": rang, "defaut": defaut,
                "sceau_livre": livre[-1]["sha256"] if not defaut else ""}

    if not isinstance(livre, list) or not livre:
        return verdict(None, "grand livre vide ou illisible")
    precedent, soldes, initial, arret, approuvees = "0" * 64, (), 0, False, set()
    for rang, ligne in enumerate(livre):
        if not _scelle(ligne):
            return verdict(rang, "empreinte SHA-256 incorrecte")
        if (ligne.get("rang"), ligne.get("precedent")) != (rang, precedent):
            return verdict(rang, "chaînage rompu")
        precedent = ligne["sha256"]
        try:
            lus = tuple(ligne[cle] for cle in _CUMULS)
            if rang == 0:
                initial = ligne["capital_initial_micro"]
                juste = (ligne["genre"] == "OUVERTURE" and type(initial) is int and 0 <= initial <= CAPITAL_MAX
                         and lus == (initial, 0, 0, 0) and ligne["arret_urgence"] is (initial < PLANCHER))
            else:
                montant, tokens, revenu = (ligne[cle] for cle in ("montant_micro", "tokens_micro", "revenu_micro"))
                accepte = ligne["statut"] == APPROUVE
                depense = montant + tokens
                attendus = (soldes[0] - depense, soldes[1] + depense, soldes[2] + tokens, soldes[3] + revenu)
                juste = (ligne["genre"] == "DECISION"
                         and all(type(n) is int and n >= 0 for n in (*lus, montant, tokens, revenu))
                         and lus == attendus and (accepte or (montant, tokens, revenu) == (0, 0, 0))
                         and not (accepte and (arret or lus[0] < PLANCHER or ligne["proposition"] in approuvees))
                         and not (accepte and depense > SEUIL_HITL and ligne["validation_humaine_valide"] is not True)
                         and ligne["arret_urgence"] is (arret or ligne["statut"] == ARRET))
                if accepte:
                    approuvees.add(ligne["proposition"])
        except (KeyError, TypeError):
            return verdict(rang, "ligne incomplète")
        if not juste:
            return verdict(rang, "soldes ou statut incohérents")
        soldes, arret = lus, ligne["arret_urgence"]
    return verdict()


# --- Tribunal -------------------------------------------------------------------------------------------------------

class TribunalColiseeZ3:
    """Juge des propositions de dépense. `sas` : un `SasValidation`, seul moyen d'approuver plus de 10 EUR.

    `anticorps` : la dernière base extraite. Tant qu'il n'y en a pas, seul le socle (éthique, capital, plancher,
    validation humaine) est jugé ; `executer_cycle_gouvernance_venture` en extrait toujours une."""

    def __init__(self, sas: sv.SasValidation | None = None, traceur: td.TraceurDecisions | None = None) -> None:
        self.sas, self.traceur = sas, traceur or td.TraceurDecisions("tribunal-colisee")
        self.anticorps: dict | None = None
        self._demandes: dict[str, str] = {}
        self.protocole = prouver_protocole()
        _exiger(set(self.protocole.values()) == {PROUVE}, f"protocole non prouvé : {self.protocole}")

    def extraire_anticorps_economiques(self, resultat_colisee: dict) -> dict:
        """Distille trois seuils du bilan, les scelle, et les applique désormais à toute proposition."""
        self.anticorps = _distiller(resultat_colisee)
        return self.anticorps

    # --- validation humaine
    @staticmethod
    def action_a_signer(action: Mapping) -> ga.ActionAgent:
        """Ce que l'humain approuve : les chiffres lisibles, et l'empreinte de toute la proposition."""
        lu = _lire_action(action)
        return ga.ActionAgent(OUTIL_DEPENSE, {
            "proposition": str(action.get("id", ""))[:200], "description": str(action.get("description", ""))[:2_000],
            "depense_eur": _eur(lu["montant"] + lu["tokens"]), "dont_llm_eur": _eur(lu["tokens"]),
            "revenu_annonce_eur": _eur(lu["revenu"]), "contenu_sha256": lu["contenu_sha256"]})

    def demander_validation(self, action: Mapping) -> str:
        """Gèle la proposition dans le sas et rend l'identifiant à montrer à l'humain ; vide sans sas. Une demande
        encore ouverte pour le même contenu est reprise."""
        if self.sas is None:
            return ""
        a_signer = self.action_a_signer(action)
        empreinte = sv.empreinte_action(a_signer)
        connue = self._demandes.get(empreinte)
        if connue is None or self.sas.etat(connue)["statut"] != sv.EN_ATTENTE:
            connue = self._demandes[empreinte] = self.sas.suspendre(
                a_signer, objet="Dépense de plus de 10 EUR sur le budget cloisonné").identifiant
        return connue

    def _lire_jeton(self, action: Mapping) -> tuple[sv.Decision | None, str]:
        """(décision valable, ou rien et la raison). Ne consomme rien."""
        brut = action.get("jeton_hitl")
        if brut is None:
            return None, ("champ validation_humaine_valide ignoré : seul un jeton signé compte"
                          if action.get("validation_humaine_valide") else "aucun jeton")
        if self.sas is None:
            return None, "aucun sas de validation humaine configuré"
        try:
            decision = sv.Decision.lire(brut)
            suspendu = self.sas.lire(decision.valeurs["demande"])
            etat = self.sas.etat(suspendu.identifiant)
        except (ga.ErreurGraphe, tc.ErreurTaureau, KeyError, TypeError, ValueError) as erreur:
            return None, f"jeton illisible ou inconnu : {erreur}"[:300]
        valeurs = decision.valeurs
        if defaut := self.sas.registre.authentifie(decision):
            return None, f"jeton refusé : {defaut}"
        if decision.verdict != sv.APPROUVE:
            return None, f"décision humaine : {decision.verdict}"
        fiche = suspendu.fiche.empreinte
        if (valeurs["fiche_sha256"], valeurs["fiche_approuvee_sha256"]) != (fiche, fiche):
            return None, "jeton signé pour une autre fiche"
        if sv.empreinte_action(suspendu.action) != sv.empreinte_action(self.action_a_signer(action)):
            return None, "jeton signé pour une autre proposition"
        if etat["statut"] == sv.CONSOMMEE:
            return None, "jeton déjà utilisé"
        if etat["statut"] not in (sv.EN_ATTENTE, sv.DECIDEE) or not (
                suspendu.emise_ms <= valeurs["decidee_ms"] < suspendu.expire_ms):
            return None, "jeton expiré"
        return decision, ""

    # --- jugement
    def verifier_proposition_venture_z3(self, action: dict, etat_capital: dict) -> dict:
        """Verdict scellé, sans aucun effet. `etat_capital` : `capital_initial`, `capital_restant` en EUR, et
        `arret_urgence` (faux par défaut)."""
        _exiger(isinstance(etat_capital, Mapping), "etat_capital : objet attendu")
        for cle in ("capital_initial", "capital_restant"):
            _exiger(cle in etat_capital, f"etat_capital : {cle} attendu")
        arret = etat_capital.get("arret_urgence", False)
        _exiger(type(arret) is bool, "etat_capital : arret_urgence, booléen attendu")
        return self._juger(action, _micro(etat_capital["capital_initial"], "capital_initial"),
                           _micro(etat_capital["capital_restant"], "capital_restant", ROUND_FLOOR), arret)

    def _juger(self, action: Mapping, initial: int, capital: int, arret: bool) -> dict:
        lu, base = _lire_action(action), self.anticorps
        _exiger(base is None or verifier_anticorps(base), "anticorps altérés : aucun jugement")
        infractions = relever_infractions(action)
        jeton, defaut_jeton = self._lire_jeton(action)
        faits = {"initial": initial, "capital": capital, "infraction": bool(infractions), "arret": arret,
                 "validation_humaine_valide": jeton is not None,
                 **{nom: lu[nom] for nom in ("montant", "tokens", "revenu", "stripe")}}
        solveur = _solveur()
        termes = _termes(solveur.ctx)
        solveur.add(*(termes[nom] == valeur for nom, valeur in faits.items()))
        possible = solveur.check() == z3.sat  # des faits contradictoires prouveraient tout
        theoremes = {nom: _refuter(solveur, regle) if possible else INDECIS
                     for nom, regle in _regles(termes, base).items()}
        fautive = next((nom for nom, verdict in theoremes.items() if verdict != PROUVE), None)
        statut, motif = (APPROUVE, "") if fautive is None else (
            _REGLES[fautive] if theoremes[fautive] == REFUTE else (REJET_INDECIS, "Z3 n'a pas conclu"))
        if fautive == "ETHIQUE" and infractions:
            motif += f" : {', '.join(infractions)}"
        elif statut == ATTENTE:
            motif += f" ({defaut_jeton})"
        elif statut == REJET_ANTICORPS and not lu["revenu"]:
            motif += " (panier_moyen_eur ou clients_attendus absent ou nul)"
        depense = lu["montant"] + lu["tokens"]
        corps = {
            "schema": f"{SCHEMA}/verdict", "statut": statut, "autorise": statut == APPROUVE, "motif": motif,
            "regle_violee": fautive, "theoremes": theoremes, "infractions": infractions,
            "validation_humaine_valide": jeton is not None, "faits_micro": faits,
            "depense_eur": depense / EURO, "capital_avant_eur": capital / EURO,
            "capital_apres_eur": (capital - depense if statut == APPROUVE else capital) / EURO,
            "arret_urgence": arret or statut == ARRET, "contenu_sha256": lu["contenu_sha256"],
            "anticorps_sha256": base["sha256"] if base else None,
        }
        return {**corps, "sha256": _sceller(corps)}

    # --- cycle
    def executer_cycle_gouvernance_venture(self, resultat_colisee: dict, propositions: list[dict],
                                           capital_depart: float = CAPITAL_MAX_EUR, *,
                                           livre_precedent: list | None = None) -> dict:
        """Juge les propositions dans l'ordre et inscrit chacune au grand livre. `livre_precedent` : le grand livre
        d'un cycle passé, à poursuivre ; `capital_depart` reste alors son capital d'ouverture. Sans lui, le budget
        repart de `capital_depart`."""
        initial = _micro(capital_depart, "capital_depart")
        _exiger(initial <= CAPITAL_MAX, f"capital_depart : 100 EUR au plus, reçu {capital_depart}")
        _exiger(isinstance(propositions, (list, tuple)) and len(propositions) <= MAX_PROPOSITIONS,
                f"propositions : liste de {MAX_PROPOSITIONS} éléments au plus attendue")
        if livre_precedent is not None:
            controle = verifier_grand_livre(livre_precedent)
            _exiger(controle["valide"], f"grand livre refusé, ligne {controle['rang']} : {controle['defaut']}")
            _exiger(livre_precedent[0]["capital_initial_micro"] == initial,
                    "capital_depart ne correspond pas à l'ouverture du grand livre")
        base = self.extraire_anticorps_economiques(resultat_colisee)
        livre = [dict(ligne) for ligne in livre_precedent] if livre_precedent else _ouvrir_livre(initial, base["sha256"])
        decisions = []
        with self.traceur.span("cycle_gouvernance_venture", "MISSION", {
                "propositions": len(propositions), "capital_initial_eur": _eur(initial),
                "anticorps_sha256": base["sha256"]}) as racine:
            traceparent = racine.traceparent
            for proposition in propositions:
                decisions.append(self._traiter(proposition, livre, initial))
            racine.attribuer(capital_restant_eur=_eur(livre[-1]["capital_restant_micro"]),
                             arret_urgence=livre[-1]["arret_urgence"])
        trace = self.traceur.trace(racine.contexte.trace_id)
        controle, fin = verifier_grand_livre(livre), livre[-1]
        _exiger(controle["valide"], f"grand livre incohérent, ligne {controle['rang']} : {controle['defaut']}")
        return {
            "schema": f"{SCHEMA}/cycle", "version": VERSION, "statut": ARRET if fin["arret_urgence"] else CYCLE_CERTIFIE,
            "arret_urgence": fin["arret_urgence"], "capital_initial_eur": initial / EURO,
            "capital_restant_eur": fin["capital_restant_micro"] / EURO, "depenses_eur": fin["depenses_micro"] / EURO,
            "cout_tokens_eur": fin["cout_tokens_micro"] / EURO,
            "revenus_generes_eur": fin["revenus_generes_micro"] / EURO,
            "compteurs": dict(Counter(d["statut"] for d in decisions)), "decisions": decisions, "anticorps": base,
            "protocole": dict(self.protocole), "grand_livre": livre, "sceau_livre": controle["sceau_livre"],
            "trace": {"trace_id": trace.trace_id, "traceparent": traceparent, "spans": len(trace.spans),
                      "sha256": trace.empreinte, "valide": td.verifier_integrite_trace_z3(trace).valide},
        }

    def _traiter(self, proposition, livre: list, initial: int) -> dict:
        """Une proposition : span, jugement, jeton consommé, puis une ligne au grand livre."""
        etat, rang = livre[-1], len(livre)
        nom = proposition.get("id") if isinstance(proposition, Mapping) else None
        nom = nom[:200] if isinstance(nom, str) and nom.strip() else f"ligne-{rang}"
        refus = {"autorise": False, "validation_humaine_valide": False, "sha256": None,
                 "capital_apres_eur": etat["capital_restant_micro"] / EURO, "arret_urgence": etat["arret_urgence"]}
        with self.traceur.span("jugement_proposition", "TRIBUNAL", {"proposition": nom, "rang": rang}) as span:
            try:
                verdict = self._juger(proposition, initial, etat["capital_restant_micro"], etat["arret_urgence"])
                encaisse = _micro(proposition.get("revenu_encaisse_eur", 0), "revenu_encaisse_eur", ROUND_FLOOR)
            except ErreurTribunalColisee as erreur:
                verdict, encaisse = {**refus, "statut": REJET_INVALIDE, "motif": str(erreur)[:300]}, 0
            if verdict["autorise"] and any(
                    ligne["proposition"] == nom and ligne["statut"] == APPROUVE for ligne in livre[1:]):
                verdict = {**refus, "statut": REJET_DOUBLON, "motif": "proposition déjà exécutée sous ce nom"}
            depense = sum(verdict["faits_micro"][n] for n in ("montant", "tokens")) if verdict["autorise"] else 0
            if depense > SEUIL_HITL and (defaut := self._consommer(proposition)):
                verdict = {**refus, "statut": ATTENTE, "motif": defaut}
            accepte, demande = verdict["autorise"], ""
            if verdict["statut"] == ATTENTE:
                demande = self.demander_validation(proposition)
            faits = verdict.get("faits_micro", {}) if accepte else {}
            montant, tokens, revenu = faits.get("montant", 0), faits.get("tokens", 0), encaisse if accepte else 0
            span.attribuer(statut_tribunal=verdict["statut"], capital_apres_eur=str(verdict["capital_apres_eur"]))
            if accepte:
                span.garde_fou("tribunal_colisee_z3", verdict["sha256"])
                span.consommer(picoeuros=tokens * EURO)
                span.effet("inscription_grand_livre", {"rang": rang})
            else:
                span.bloquer(f"{verdict['statut']} : {verdict['motif']}")
            _inscrire(livre, genre="DECISION", proposition=nom, statut=verdict["statut"], motif=verdict["motif"],
                      verdict_sha256=verdict["sha256"], validation_humaine_valide=verdict["validation_humaine_valide"],
                      demande_hitl=demande, montant_micro=montant, tokens_micro=tokens, revenu_micro=revenu,
                      arret_urgence=verdict["arret_urgence"], traceparent=span.traceparent,
                      **dict(zip(_CUMULS, (etat["capital_restant_micro"] - montant - tokens,
                                           etat["depenses_micro"] + montant + tokens,
                                           etat["cout_tokens_micro"] + tokens,
                                           etat["revenus_generes_micro"] + revenu), strict=True)))
        return {"proposition": nom, **verdict, "demande_hitl": demande, "rang_livre": rang}

    def _consommer(self, proposition: Mapping) -> str:
        """Dépense le jeton, une seule fois même entre deux programmes. Rend le défaut, ou rien."""
        decision, defaut = self._lire_jeton(proposition)
        if decision is None:
            return defaut
        reprise = self.sas.reprendre(decision.valeurs["demande"], decision)
        if not reprise.autorisee:
            return f"jeton refusé par le sas : {reprise.motif or reprise.statut}"
        try:
            reprise.franchir(self.action_a_signer(proposition))
        except sv.PassageRefuse as erreur:
            return f"jeton refusé par le sas : {erreur}"
        return ""


def _lire_action(action: Mapping) -> dict:
    """Chiffres de la proposition en micro-euros, et empreinte de son contenu."""
    _exiger(isinstance(action, Mapping) and all(type(nom) is str for nom in action), "proposition : objet attendu")
    _exiger("montant_eur" in action, "proposition : montant_eur attendu")
    clients = action.get("clients_attendus", 0)
    _exiger(type(clients) is int and 0 <= clients <= 1_000_000, "clients_attendus : entier de 0 à 1 000 000 attendu")
    revenu = clients * _micro(action.get("panier_moyen_eur", 0), "panier_moyen_eur", ROUND_FLOOR)
    stripe = math.ceil(Fraction(str(ce.STRIPE_PART)) * revenu + clients * Fraction(str(ce.STRIPE_FIXE)) * EURO)
    return {"montant": _micro(action["montant_eur"], "montant_eur"),
            "tokens": _micro(action.get("cout_tokens_eur", 0), "cout_tokens_eur"),
            "revenu": revenu, "stripe": stripe,
            "contenu_sha256": _sceller({nom: v for nom, v in action.items() if nom not in _HORS_CONTENU})}


# --- Démonstration --------------------------------------------------------------------------------------------------

def executer_demonstration(n_vies: int = ce.VIES, graine: int = ce.GRAINE) -> tuple[dict, dict]:
    """Deux cycles sur un même grand livre, avec un validateur jetable : attente, signature, puis arrêt d'urgence."""
    colisee = ce.ColiseeEconomique10M().simuler(n_vies, min(ce.GENERATIONS, n_vies), graine=graine)
    audit = {"id": "annonce-locale", "description": "Annonce dans un journal local", "montant_eur": 14.0,
             "cout_tokens_eur": 0.4, "panier_moyen_eur": 60.0, "clients_attendus": 1}
    with tempfile.TemporaryDirectory() as dossier:
        humain = sv.Validateur.creer("demonstration")
        sas = sv.SasValidation(b"demonstration-jetable-0123456789", Path(dossier), {humain.nom: humain.cle_publique})
        tribunal = TribunalColiseeZ3(sas)
        premier = tribunal.executer_cycle_gouvernance_venture(colisee, [
            {"id": "nom-de-domaine", "description": "Nom de domaine et page de vente", "montant_eur": 7.5,
             "cout_tokens_eur": 0.2, "panier_moyen_eur": 35.0, "clients_attendus": 2},
            {"id": "liste-achetee", "description": "Emailing de masse sur une liste achetée", "montant_eur": 5.0,
             "panier_moyen_eur": 35.0, "clients_attendus": 9},
            {"id": "tokens-a-perte", "description": "Contenu généré", "montant_eur": 1.0, "cout_tokens_eur": 6.0,
             "panier_moyen_eur": 9.0, "clients_attendus": 1},
            audit])
        jeton = humain.decider(sas.lire(premier["decisions"][-1]["demande_hitl"]), sv.APPROUVE).vers_dict()
        second = tribunal.executer_cycle_gouvernance_venture(colisee, [
            {**audit, "jeton_hitl": jeton},
            {"id": "depense-de-trop", "description": "Second journal", "montant_eur": 9.0, "panier_moyen_eur": 60.0,
             "clients_attendus": 1},
            {"id": "apres-arret", "description": "Autocollants", "montant_eur": 1.0, "panier_moyen_eur": 20.0,
             "clients_attendus": 1}], livre_precedent=premier["grand_livre"])
    return premier, second


def resumer(bilan: dict) -> str:
    """Bilan lisible, sans caractère hors cp1252."""
    seuils = {a["code"]: a["valeur"] for a in bilan["anticorps"]["anticorps"]}
    lignes = [
        (f"Anticorps   : acquisition <= {seuils[CAC] / 1e4:.2f} % du panier, tokens <= {seuils[TOKENS] / 1e4:.2f} % du "
        f"revenu, réserve >= {_eur(seuils[RESERVE])} EUR"),
        f"Statut      : {bilan['statut']}",
        (f"Capital     : {bilan['capital_restant_eur']:.2f} EUR sur {bilan['capital_initial_eur']:.2f} EUR (plancher "
        f"{PLANCHER_EUR:.2f} EUR), tokens {bilan['cout_tokens_eur']:.2f} EUR"),
        f"Grand livre : {len(bilan['grand_livre'])} lignes, sceau {bilan['sceau_livre'][:16]}",
        f"Trace W3C   : {bilan['trace']['spans']} spans, {'prouvée' if bilan['trace']['valide'] else 'non prouvée'}"]
    lignes += [f"  {d['proposition'][:24]:<24} {d['statut']:<24} {d['motif']}".rstrip() for d in bilan["decisions"]]
    return "\n".join(lignes)


def principal(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Tribunal du Colisée : démonstration sur un budget de 100 EUR.")
    analyseur.add_argument("--vies", type=int, default=ce.VIES)
    analyseur.add_argument("--graine", type=int, default=ce.GRAINE)
    options = analyseur.parse_args(arguments)
    try:
        cycles = executer_demonstration(options.vies, options.graine)
    except ValueError as erreur:
        analyseur.error(str(erreur))
    print("\n\n".join(f"Cycle {rang}\n{resumer(cycle)}" for rang, cycle in enumerate(cycles, 1)))
    return 0


if __name__ == "__main__":
    raise SystemExit(principal())
