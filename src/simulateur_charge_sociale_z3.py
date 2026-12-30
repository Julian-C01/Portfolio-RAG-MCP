"""Impôt sur les sociétés et contrôle social du dirigeant, prouvés par Z3 au centime (étape 128).

Aucun montant n'est estimé. Chaque résultat est calculé en centimes entiers, puis Z3 établit deux choses à partir
des règles légales écrites en contraintes : le résultat les respecte, et aucun autre résultat ne les respecte.
Sans cette double preuve, ``PreuveImpossibleError`` est levée : aucun chiffre non prouvé n'est rendu.

* ``calculer_is_certifie_z3`` : taux réduit PME de 15 % jusqu'à 42 500 €, puis 25 % (CGI, art. 219, I).
* ``controler_bulletin_et_statut_z3`` : régime social du dirigeant, tranches A et B, équation du bulletin.

Limites assumées :

* L'exercice dure douze mois : le plafond de 42 500 € n'est pas proratisé.
* La contribution sociale de 3,3 %, les crédits d'impôt et le report des déficits ne sont pas calculés.
* L'impôt est rendu au centime ; l'arrondi à l'euro du relevé de solde reste à faire à la déclaration.
* Le résultat net est ``résultat fiscal - IS`` : les retraitements extra-comptables ne sont pas connus ici.
* La tranche B est tout ce qui dépasse le plafond, sans la borne de 8 plafonds de l'Agirc-Arrco.
* La majorité du gérant s'apprécie avec les parts du conjoint, des enfants mineurs et des cogérants : c'est à
  l'appelant de la qualifier.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from fractions import Fraction

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 10_000
MONTANT_MAX = 10**12  # au-delà, un flottant ne distingue plus sûrement deux centimes voisins
BRUIT_CENTIME = Fraction(1, 1000)  # absorbe le bruit binaire (0.1 + 0.2), pas un tiers de centime

TAUX_REDUIT_POURCENT = 15
TAUX_NORMAL_POURCENT = 25
PLAFOND_TAUX_REDUIT_CENTIMES = 42_500_00
SEUIL_CA_CENTIMES = 10_000_000_00

ASSIMILE_SALARIE = "ASSIMILE_SALARIE"
TNS = "TNS"

CERTIFIE = "CERTIFIE_Z3"
REJETE = "REJETE_INCOHERENCE"
A_COMPLETER = "A_COMPLETER"

_PRESIDENT = "PRESIDENT"
_DIRECTEUR_GENERAL = "DIRECTEUR_GENERAL"
_MAJORITAIRE = "GERANT_MAJORITAIRE"
_MINORITAIRE = "GERANT_MINORITAIRE"
_EGALITAIRE = "GERANT_EGALITAIRE"
_NON_ASSOCIE = "GERANT_NON_ASSOCIE"

_FONCTIONS = {
    "PRESIDENT": _PRESIDENT,
    "PRESIDENTE": _PRESIDENT,
    "DG": _DIRECTEUR_GENERAL,
    "DIRECTEURGENERAL": _DIRECTEUR_GENERAL,
    "DIRECTRICEGENERALE": _DIRECTEUR_GENERAL,
    "GERANTMAJORITAIRE": _MAJORITAIRE,
    "GERANTEMAJORITAIRE": _MAJORITAIRE,
    "TNSGERANTMAJORITAIRE": _MAJORITAIRE,  # valeur de StatutDirigeant (étape 121)
    "GERANTASSOCIEUNIQUE": _MAJORITAIRE,
    "GERANTEASSOCIEEUNIQUE": _MAJORITAIRE,
    "GERANTMINORITAIRE": _MINORITAIRE,
    "GERANTEMINORITAIRE": _MINORITAIRE,
    "GERANTEGALITAIRE": _EGALITAIRE,
    "GERANTEEGALITAIRE": _EGALITAIRE,
    "GERANTNONASSOCIE": _NON_ASSOCIE,
    "GERANTENONASSOCIEE": _NON_ASSOCIE,
}
_REGIMES = {
    "TNS": TNS,
    "TRAVAILLEURNONSALARIE": TNS,
    "ASSIMILESALARIE": ASSIMILE_SALARIE,
    "ASSIMILEESALARIEE": ASSIMILE_SALARIE,
}
_REGIMES_SAS = {_PRESIDENT: ASSIMILE_SALARIE, _DIRECTEUR_GENERAL: ASSIMILE_SALARIE}
# Fonctions possibles dans chaque forme, avec le régime social qu'elles imposent.
REGIME_PAR_FORME: Mapping[str, Mapping[str, str]] = {
    "SAS": _REGIMES_SAS,
    "SASU": _REGIMES_SAS,
    "SARL": {
        _MAJORITAIRE: TNS,
        _MINORITAIRE: ASSIMILE_SALARIE,
        _EGALITAIRE: ASSIMILE_SALARIE,
        _NON_ASSOCIE: ASSIMILE_SALARIE,
    },
    # L'associé unique détient tout : ni minorité ni égalité possibles.
    "EURL": {_MAJORITAIRE: TNS, _NON_ASSOCIE: ASSIMILE_SALARIE},
}


class PreuveImpossibleError(RuntimeError):
    """Z3 n'a pas établi que le résultat calculé est le seul conforme aux règles."""


@dataclass(frozen=True)
class ResultatISCertifie:
    """Décomposition de l'IS, en euros exacts au centime."""

    resultat_fiscal: Decimal
    base_imposable: Decimal
    eligible_taux_reduit: bool
    motifs_ineligibilite: tuple[str, ...]
    tranche_15: Decimal
    tranche_25: Decimal
    is_15: Decimal
    is_25: Decimal
    is_total: Decimal
    resultat_net: Decimal
    avertissements: tuple[str, ...]
    certifie_z3: bool


@dataclass(frozen=True)
class ResultatBulletinCertifie:
    """Contrôle du bulletin, en euros. ``valide_z3`` ne vaut ``True`` qu'avec le verdict ``CERTIFIE_Z3``."""

    verdict: str
    valide_z3: bool
    forme_juridique: str
    fonction: str | None
    regime_social: str | None
    remuneration_brute: Decimal
    tranche_a: Decimal
    tranche_b: Decimal
    cotisations_salariales: Decimal | None
    net_avant_impot: Decimal | None
    anomalies: tuple[str, ...]
    avertissements: tuple[str, ...]


def _centimes(valeur: object, nom: str, *, negatif_admis: bool = False) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, str, Decimal)):
        raise ValueError(f"{nom} : nombre attendu, reçu {valeur!r}")  # noqa: TRY004 (une seule exception pour l'appelant)
    try:
        nombre = Decimal(str(valeur).strip().replace(",", "."))
    except InvalidOperation:
        raise ValueError(f"{nom} : nombre illisible {valeur!r}") from None
    if not nombre.is_finite() or abs(nombre) > MONTANT_MAX:
        raise ValueError(f"{nom} : nombre hors limites {valeur!r}")
    exact = Fraction(nombre) * 100
    entier = round(exact)
    if abs(exact - entier) > BRUIT_CENTIME:
        raise ValueError(f"{nom} : {valeur!r} n'est pas un montant au centime")
    if entier < 0 and not negatif_admis:
        raise ValueError(f"{nom} : montant négatif {valeur!r}")
    return entier


def _booleen(valeur: object, nom: str) -> bool:
    """Exige un vrai booléen : la chaîne « non » serait vraie et ouvrirait à tort le taux réduit."""
    if not isinstance(valeur, bool):
        raise ValueError(f"{nom} : True ou False attendu, reçu {valeur!r}")  # noqa: TRY004
    return valeur


def _euros(centimes: int) -> Decimal:
    return Decimal(centimes).scaleb(-2)


def _cle(valeur: object) -> str:
    """« Gérant majoritaire », « GERANT_MAJORITAIRE » et « S.A.S. » se lisent sans accent ni séparateur."""
    texte = str(valeur.value if isinstance(valeur, Enum) else valeur)
    decompose = unicodedata.normalize("NFKD", texte)
    return "".join(c for c in decompose if c.isascii() and c.isalnum()).upper()


def _prouver_unique(
    regles: Sequence[z3.BoolRef], valeurs: Mapping[z3.ArithRef, int], contexte: z3.Context
) -> None:
    """Prouve que ``valeurs`` respecte les règles et qu'aucune autre affectation ne les respecte."""
    solveur = z3.Solver(ctx=contexte)
    solveur.set("timeout", DELAI_Z3_MS)
    solveur.add(*regles)
    solveur.push()
    solveur.add(*(variable == valeur for variable, valeur in valeurs.items()))
    if solveur.check() != z3.sat:
        raise PreuveImpossibleError("le résultat calculé ne respecte pas les règles")
    solveur.pop()
    solveur.add(z3.Or(*(variable != valeur for variable, valeur in valeurs.items())))
    if solveur.check() != z3.unsat:
        raise PreuveImpossibleError("le résultat calculé n'est pas prouvé unique")


def _impot(tranche: int, taux: int) -> int:
    """Impôt au centime le plus proche, le demi-centime comptant pour un."""
    return (tranche * taux + 50) // 100


def _regle_impot(impot: z3.ArithRef, tranche: z3.ArithRef, taux: int) -> z3.BoolRef:
    """Même arrondi, énoncé sans division : l'écart à l'impôt théorique est dans ]-0,5 ; +0,5] centime."""
    ecart = 100 * impot - taux * tranche
    return z3.And(ecart > -50, ecart <= 50)


def calculer_is_certifie_z3(
    resultat_fiscal: object,
    chiffre_affaires_ht: object,
    capital_libere: bool,
    detenu_75_pct_physiques: bool,
) -> ResultatISCertifie:
    """Calcule l'IS d'un exercice de douze mois et prouve sa décomposition.

    Lève ``ValueError`` sur une entrée illisible et ``PreuveImpossibleError`` si la preuve échoue.
    """
    resultat = _centimes(resultat_fiscal, "résultat fiscal", negatif_admis=True)
    ca = _centimes(chiffre_affaires_ht, "chiffre d'affaires HT")
    libere = _booleen(capital_libere, "capital_libere")
    physiques = _booleen(detenu_75_pct_physiques, "detenu_75_pct_physiques")

    motifs = []
    if ca >= SEUIL_CA_CENTIMES:
        motifs.append("chiffre d'affaires HT non inférieur à 10 000 000 €")
    if not libere:
        motifs.append("capital non entièrement libéré")
    if not physiques:
        motifs.append("capital détenu à moins de 75 % par des personnes physiques")
    eligible = not motifs
    avertissements = []
    if ca == SEUIL_CA_CENTIMES:
        avertissements.append(
            "Chiffre d'affaires égal à 10 000 000 € : l'article 219 vise un chiffre « n'excédant pas » ce seuil ; "
            "le taux réduit est écarté par prudence, à arbitrer par l'expert."
        )

    base = max(resultat, 0)
    tranche_15 = min(base, PLAFOND_TAUX_REDUIT_CENTIMES) if eligible else 0
    tranche_25 = base - tranche_15
    is_15 = _impot(tranche_15, TAUX_REDUIT_POURCENT)
    is_25 = _impot(tranche_25, TAUX_NORMAL_POURCENT)
    is_total = is_15 + is_25
    net = resultat - is_total

    ctx = z3.Context()  # un contexte par appel : celui par défaut de Z3 n'est pas sûr entre fils
    v_resultat, v_ca, v_base, v_t15, v_t25, v_is15, v_is25, v_total, v_net = z3.Ints(
        "resultat ca base tranche_15 tranche_25 is_15 is_25 is_total net", ctx
    )
    v_libere, v_physiques, v_eligible = z3.Bools("libere physiques eligible", ctx)
    plafond = z3.IntVal(PLAFOND_TAUX_REDUIT_CENTIMES, ctx)
    zero = z3.IntVal(0, ctx)
    regles = [
        v_resultat == resultat,
        v_ca == ca,
        v_libere == libere,
        v_physiques == physiques,
        v_eligible == z3.And(v_ca < SEUIL_CA_CENTIMES, v_libere, v_physiques),
        v_base == z3.If(v_resultat > 0, v_resultat, zero),
        v_base == v_t15 + v_t25,
        v_t15 >= 0,
        v_t25 >= 0,
        v_t15 <= z3.If(v_eligible, plafond, zero),
        # Le taux normal ne s'applique qu'une fois la tranche réduite épuisée.
        z3.Implies(z3.And(v_eligible, v_t25 > 0), v_t15 == plafond),
        _regle_impot(v_is15, v_t15, TAUX_REDUIT_POURCENT),
        _regle_impot(v_is25, v_t25, TAUX_NORMAL_POURCENT),
        v_total == v_is15 + v_is25,
        v_net == v_resultat - v_total,
    ]
    _prouver_unique(
        regles,
        {
            v_base: base,
            v_t15: tranche_15,
            v_t25: tranche_25,
            v_is15: is_15,
            v_is25: is_25,
            v_total: is_total,
            v_net: net,
        },
        ctx,
    )
    return ResultatISCertifie(
        resultat_fiscal=_euros(resultat),
        base_imposable=_euros(base),
        eligible_taux_reduit=eligible,
        motifs_ineligibilite=tuple(motifs),
        tranche_15=_euros(tranche_15),
        tranche_25=_euros(tranche_25),
        is_15=_euros(is_15),
        is_25=_euros(is_25),
        is_total=_euros(is_total),
        resultat_net=_euros(net),
        avertissements=tuple(avertissements),
        certifie_z3=True,
    )


def _controler_statut(
    statut_dirigeant: object, forme: str, regime_declare: object | None
) -> tuple[str | None, str | None, list[str], list[str]]:
    """Rend la fonction, le régime social, les anomalies et ce qui manque pour conclure."""
    regimes = REGIME_PAR_FORME[forme]
    cle = _cle(statut_dirigeant)
    fonction = _FONCTIONS.get(cle)
    declare = None
    if regime_declare is not None:
        declare = _REGIMES.get(_cle(regime_declare))
        if declare is None:
            raise ValueError(f"régime déclaré inconnu : {regime_declare!r} (TNS ou ASSIMILE_SALARIE)")

    if fonction is None:
        # Un régime donné à la place de la fonction : il n'est vérifiable que si la forme n'en admet qu'un.
        regime = _REGIMES.get(cle)
        if regime is None:
            raise ValueError(f"statut de dirigeant inconnu : {statut_dirigeant!r}")
        if declare not in (None, regime):
            return None, None, [f"Statut {regime} contredit par le régime déclaré {declare}."], []
        possibles = set(regimes.values())
        if regime not in possibles:
            return None, None, [f"Statut {regime} impossible pour un dirigeant de {forme}."], []
        if len(possibles) > 1:
            manque = f"Fonction du dirigeant de {forme} à préciser : le régime dépend de sa part au capital."
            return None, regime, [], [manque]
        return None, regime, [], []

    regime = regimes.get(fonction)
    if regime is None:
        return fonction, None, [f"Fonction {fonction} impossible dans une {forme}."], []
    if declare not in (None, regime):
        return fonction, regime, [f"{fonction} de {forme} : régime {regime} exigé, {declare} déclaré."], []
    return fonction, regime, [], []


def controler_bulletin_et_statut_z3(
    statut_dirigeant: object,
    forme_juridique: object,
    remuneration_brute: object,
    plafond_ss_mensuel: object,
    *,
    cotisations_salariales: object | None = None,
    net_avant_impot: object | None = None,
    regime_declare: object | None = None,
) -> ResultatBulletinCertifie:
    """Contrôle le régime social du dirigeant, le découpage en tranches et l'équation du bulletin.

    ``statut_dirigeant`` est la fonction (président, directeur général, gérant majoritaire, minoritaire,
    égalitaire ou non associé). Si un seul des montants ``cotisations_salariales`` et ``net_avant_impot`` est fourni, l'autre en
    est déduit ; si aucun ne l'est, le verdict est ``A_COMPLETER``, car aucun taux n'est supposé.
    """
    forme = _cle(forme_juridique)
    if forme not in REGIME_PAR_FORME:
        raise ValueError(f"forme juridique non couverte : {forme_juridique!r} ({', '.join(REGIME_PAR_FORME)})")
    fonction, regime, anomalies, manques = _controler_statut(statut_dirigeant, forme, regime_declare)

    brut = _centimes(remuneration_brute, "rémunération brute")
    plafond = _centimes(plafond_ss_mensuel, "plafond mensuel de la Sécurité sociale")
    if plafond == 0:
        raise ValueError("plafond mensuel de la Sécurité sociale : montant strictement positif attendu")
    cotisations = (
        None if cotisations_salariales is None else _centimes(cotisations_salariales, "cotisations salariales")
    )
    # Un net négatif se lit, pour être rejeté avec son motif plutôt que comme une saisie illisible.
    net = None if net_avant_impot is None else _centimes(net_avant_impot, "net avant impôt", negatif_admis=True)

    ctx = z3.Context()
    v_brut, v_a, v_b, v_cotisations, v_net = z3.Ints("brut tranche_a tranche_b cotisations net", ctx)
    tranche_a = min(brut, plafond)
    tranche_b = brut - tranche_a
    _prouver_unique(
        [
            v_brut == brut,
            v_brut == v_a + v_b,
            v_a >= 0,
            v_b >= 0,
            v_a <= plafond,
            z3.Implies(v_b > 0, v_a == plafond),
        ],
        {v_a: tranche_a, v_b: tranche_b},
        ctx,
    )

    if cotisations is None and net is None:
        manques.append("Cotisations salariales et net avant impôt absents : équation du bulletin non contrôlée.")
    else:
        equation = v_brut - v_cotisations == v_net
        if cotisations is None:
            cotisations = brut - net
            _prouver_unique([v_brut == brut, v_net == net, equation], {v_cotisations: cotisations}, ctx)
        elif net is None:
            net = brut - cotisations
            _prouver_unique(
                [v_brut == brut, v_cotisations == cotisations, equation], {v_net: net}, ctx
            )
        controles = (
            (
                equation,
                (
                    f"Bulletin déséquilibré : brut {_euros(brut)} - cotisations {_euros(cotisations)} = "
                    f"{_euros(brut - cotisations)}, net annoncé {_euros(net)} (écart {_euros(net - brut + cotisations)})."
                ),
            ),
            (
                z3.And(v_cotisations >= 0, v_cotisations <= v_brut),
                f"Cotisations salariales {_euros(cotisations)} hors de l'intervalle [0 ; brut].",
            ),
            (v_net >= 0, f"Net avant impôt négatif : {_euros(net)}."),
        )
        for regle, message in controles:
            solveur = z3.Solver(ctx=ctx)
            solveur.set("timeout", DELAI_Z3_MS)
            solveur.add(v_brut == brut, v_cotisations == cotisations, v_net == net, regle)
            reponse = solveur.check()
            if reponse == z3.unknown:
                raise PreuveImpossibleError("le contrôle du bulletin n'a pas abouti")
            if reponse == z3.unsat:
                anomalies.append(message)

    avertissements = list(manques)
    if regime == TNS and cotisations:
        avertissements.append(
            "Un TNS ne relève pas du bulletin de paie : ses cotisations personnelles ne sont pas salariales."
        )
    verdict = REJETE if anomalies else A_COMPLETER if manques else CERTIFIE
    return ResultatBulletinCertifie(
        verdict=verdict,
        valide_z3=verdict == CERTIFIE,
        forme_juridique=forme,
        fonction=fonction,
        regime_social=regime,
        remuneration_brute=_euros(brut),
        tranche_a=_euros(tranche_a),
        tranche_b=_euros(tranche_b),
        cotisations_salariales=None if cotisations is None else _euros(cotisations),
        net_avant_impot=None if net is None else _euros(net),
        anomalies=tuple(anomalies),
        avertissements=tuple(avertissements),
    )
