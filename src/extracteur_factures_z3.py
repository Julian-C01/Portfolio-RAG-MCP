"""Contrôle de factures fournisseurs et clients : normalisation, identifiants et preuve arithmétique Z3 (étape 127).

    from src.extracteur_factures_z3 import controler_facture_z3
    rapport = controler_facture_z3(facture, registre)      # rapport.verdict == "FACTURE_CERTIFIEE_Z3"

Une facture est un dictionnaire : ``sens`` (FOURNISSEUR par défaut, ou CLIENT), ``numero``, ``date_emission``,
``date_echeance``, ``tiers`` (``nom``, ``siren``, ``tva_intracom``), ``lignes`` (``quantite``, ``prix_unitaire_ht``,
``remise_ht``, ``montant_ligne_ht``, ``taux_tva``, ``nature``), ``tva_par_taux`` (``taux``, ``base_ht``, ``montant_tva``),
``total_ht``, ``total_tva``, ``total_ttc`` et, s'il y a du 0 %, ``motif_tva_zero``.

Conventions :

* les montants sont des centimes entiers ; quantités et prix unitaires portent six décimales au plus ;
* une donnée absente ou illisible lève ``ValueError`` : elle n'est jamais devinée ni ignorée ;
* la TVA d'un taux est admise si elle est l'arrondi au centime de la base, ou la somme des arrondis ligne à ligne ;
* les totaux, eux, ne tolèrent aucun écart ;
* un avoir s'écrit en montants négatifs : l'imputation inverse alors débit et crédit ;
* le verdict retient le motif le plus grave (identifiant, puis doublon, puis anomalie) ; ``anomalies`` les donne tous.

Limites assumées :

* l'entrée est déjà structurée : ni PDF ni image ne sont lus ici ;
* Luhn et la clé de TVA prouvent qu'un numéro est bien formé, pas que l'entreprise existe (Sirene, VIES) ;
* seuls les taux 0, 5,5, 10 et 20 % et les identifiants français sont traités ; le reste est refusé, pas certifié ;
* un quasi-doublon est à vérifier par un humain : deux achats identiques le même jour sont signalés aussi ;
* le registre ne doit pas contenir la facture contrôlée, sinon elle est son propre doublon ;
* l'imputation est une proposition : immobilisations et charges 61/62 restent à reclasser ;
* le SHA-256 scelle l'intégrité du rapport. Ce n'est pas une signature : il n'identifie personne.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import date, datetime
from decimal import Decimal
from fractions import Fraction

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 10_000
MONTANT_MAX = 10**12
ECHELLE = 10**6  # quantités et prix unitaires, en millionièmes
PRODUIT_PAR_CENTIME = ECHELLE * ECHELLE // 100
TAUX_PAR_UNITE = 100_000  # un taux est un entier : 20 % = 20 000, 5,5 % = 5 500
BRUIT_FLOTTANT = Fraction(1, 1000)  # en unités de l'échelle visée : absorbe 0.1 + 0.2, pas un dixième de centime

FACTURE_CERTIFIEE_Z3 = "FACTURE_CERTIFIEE_Z3"
ANOMALIE_ARITHMETIQUE = "ANOMALIE_ARITHMETIQUE"
DOUBLON_DETECTE = "DOUBLON_DETECTE"
IDENTIFIANT_INVALIDE = "IDENTIFIANT_INVALIDE"

FOURNISSEUR = "FOURNISSEUR"
CLIENT = "CLIENT"

AUTOLIQUIDATION_BTP = "AUTOLIQUIDATION_BTP"
EXONERATION = "EXONERATION"
FRANCHISE_EN_BASE = "FRANCHISE_EN_BASE"
MOTIFS_TVA_ZERO = frozenset({AUTOLIQUIDATION_BTP, EXONERATION, FRANCHISE_EN_BASE})

MARCHANDISE = "MARCHANDISE"
FOURNITURE = "FOURNITURE"
PRESTATION = "PRESTATION"
COMPTES_HT = {
    (FOURNISSEUR, MARCHANDISE): ("607", "Achats de marchandises"),
    (FOURNISSEUR, FOURNITURE): ("606", "Achats non stockés de matières et fournitures"),
    (FOURNISSEUR, PRESTATION): ("604", "Achats d'études et prestations de services"),
    (CLIENT, MARCHANDISE): ("707", "Ventes de marchandises"),
    (CLIENT, FOURNITURE): ("707", "Ventes de marchandises"),
    (CLIENT, PRESTATION): ("706", "Prestations de services"),
}
NATURE_PAR_DEFAUT = {FOURNISSEUR: FOURNITURE, CLIENT: PRESTATION}

TAUX_ADMIS = (0, 5_500, 10_000, 20_000)

_SEPARATEURS = re.compile(r"[\s.\-]")
_NOMBRE = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")
_MILLIERS_VIRGULE = re.compile(r"[+-]?[0-9]{1,3}(?:\.[0-9]{3})+,[0-9]+")
_MILLIERS_POINT = re.compile(r"[+-]?[0-9]{1,3}(?:,[0-9]{3})+\.[0-9]+")


# --- Rapport ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class AnomalieFacture:
    """Un contrôle en échec : ``ecart_centimes`` vaut constaté moins attendu, ``None`` s'il n'y a rien à chiffrer."""

    verdict: str
    code: str
    poste: str
    message: str
    ecart_centimes: int | None = None


@dataclass(frozen=True)
class LigneImputation:
    compte: str
    libelle: str
    debit_centimes: int
    credit_centimes: int


@dataclass(frozen=True)
class RapportFactureZ3:
    verdict: str
    numero: str
    sens: str
    anomalies: tuple[AnomalieFacture, ...]
    avertissements: tuple[str, ...]
    controles_prouves: tuple[str, ...]
    imputation: tuple[LigneImputation, ...]  # vide tant que la facture n'est pas certifiée
    facture_normalisee: dict
    empreinte_sha256: str
    version: str = VERSION

    @property
    def certifiee(self) -> bool:
        return self.verdict == FACTURE_CERTIFIEE_Z3

    def en_dict(self) -> dict:
        """Rapport en types JSON : les tuples deviennent des listes."""
        return json.loads(json.dumps(asdict(self), ensure_ascii=False))


# --- Forme normalisée ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Tiers:
    nom: str
    siren: str | None
    tva_intracom: str | None


@dataclass(frozen=True)
class LigneFacture:
    designation: str
    nature: str
    quantite_e6: int
    prix_unitaire_e6: int
    remise_centimes: int
    montant_centimes: int
    taux_e3: int


@dataclass(frozen=True)
class VentilationTva:
    taux_e3: int
    base_centimes: int
    tva_centimes: int


@dataclass(frozen=True)
class FactureNormalisee:
    sens: str
    numero: str
    date_emission: str
    date_echeance: str | None
    tiers: Tiers
    lignes: tuple[LigneFacture, ...]
    ventilation: tuple[VentilationTva, ...]
    total_ht_centimes: int
    total_tva_centimes: int
    total_ttc_centimes: int
    motif_tva_zero: str | None
    taux_autoliquidation_e3: int | None


@dataclass(frozen=True)
class _Reference:
    """Ce qu'il faut d'une facture du registre pour la comparer."""

    sens: str
    numero: str
    emission: date
    ttc: int
    tiers: Tiers


@dataclass(frozen=True)
class _Regle:
    code: str
    poste: str
    message: str
    formule: z3.BoolRef
    ecart: z3.ArithRef | None = None
    diviseur: int = 1


# --- Identifiants français -------------------------------------------------------------------------------------------


def _compact(valeur: object) -> str:
    return _SEPARATEURS.sub("", str(valeur)).upper()


def valider_siren(siren: object) -> bool:
    """Neuf chiffres dont la somme de Luhn est multiple de dix. Espaces, points et tirets sont tolérés."""
    if isinstance(siren, bool) or not isinstance(siren, (str, int)):
        return False
    chiffres = _compact(siren)
    if not re.fullmatch(r"[0-9]{9}", chiffres) or chiffres == "000000000":
        return False
    total = 0
    for rang, chiffre in enumerate(reversed(chiffres)):
        valeur = int(chiffre) * (2 if rang % 2 else 1)
        total += valeur - 9 if valeur > 9 else valeur
    return total % 10 == 0


def calculer_tva_intracom(siren: object) -> str:
    """Numéro de TVA français d'un SIREN : ``FR`` + (12 + 3 × (SIREN mod 97)) mod 97 + SIREN."""
    if not valider_siren(siren):
        raise ValueError(f"SIREN invalide : {siren!r}")
    chiffres = _compact(siren)
    return f"FR{(12 + 3 * (int(chiffres) % 97)) % 97:02d}{chiffres}"


def valider_tva_intracom(numero: object, siren: object = None) -> bool:
    """Vrai si la clé et le SIREN porté sont justes et, si ``siren`` est donné, si c'est bien le même."""
    if not isinstance(numero, str):
        return False
    compact = _compact(numero)
    porte = compact[4:]
    if not re.fullmatch(r"FR[0-9]{11}", compact) or not valider_siren(porte):
        return False
    return compact == calculer_tva_intracom(porte) and (siren is None or _compact(siren) == porte)


# --- Lecture ---------------------------------------------------------------------------------------------------------


def _champ(source: Mapping, cle: str, contexte: str) -> object:
    valeur = source.get(cle)
    if valeur is None or (isinstance(valeur, str) and not valeur.strip()):
        raise ValueError(f"{contexte} : champ « {cle} » absent")
    return valeur


def _fraction(valeur: object, nom: str) -> Fraction:
    if isinstance(valeur, str):
        texte = re.sub(r"\s|€|EUR", "", valeur, flags=re.IGNORECASE).replace("\u2212", "-")
        if _MILLIERS_VIRGULE.fullmatch(texte):
            texte = texte.replace(".", "")
        elif _MILLIERS_POINT.fullmatch(texte):
            texte = texte.replace(",", "")
        texte = texte.replace(",", ".")
        if not _NOMBRE.fullmatch(texte):
            raise ValueError(f"{nom} : nombre illisible {valeur!r}")
        lu = Decimal(texte)
    elif isinstance(valeur, (int, float, Decimal)) and not isinstance(valeur, bool):
        lu = Decimal(repr(valeur)) if isinstance(valeur, float) else Decimal(valeur)
    else:
        raise ValueError(f"{nom} : nombre attendu, reçu {valeur!r}")
    if not lu.is_finite() or abs(lu) > MONTANT_MAX:
        raise ValueError(f"{nom} : valeur hors limites {valeur!r}")
    return Fraction(lu)


def _entier(valeur: object, echelle: int, nom: str) -> int:
    exact = _fraction(valeur, nom) * echelle
    entier = round(exact)
    if abs(exact - entier) > (BRUIT_FLOTTANT if isinstance(valeur, float) else 0):
        raise ValueError(f"{nom} : trop de décimales dans {valeur!r}")
    return entier


def _centimes(source: Mapping, cle: str, contexte: str) -> int:
    return _entier(_champ(source, cle, contexte), 100, f"{contexte}, {cle}")


def _taux(valeur: object, nom: str) -> int:
    """Taux en millièmes de pour cent. ``0.2``, ``20`` et ``"20 %"`` valent 20 000."""
    pourcent = isinstance(valeur, str) and "%" in valeur
    lu = _fraction(valeur.replace("%", "") if isinstance(valeur, str) else valeur, nom)
    if not pourcent and lu in (Fraction(55, 1000), Fraction(1, 10), Fraction(1, 5)):
        lu *= 100
    entier = lu * 1000
    if entier.denominator != 1 or not 0 <= entier <= TAUX_PAR_UNITE:
        raise ValueError(f"{nom} : taux illisible {valeur!r}")
    return int(entier)


def _jour(valeur: object, nom: str) -> date:
    if isinstance(valeur, datetime):
        return valeur.date()
    if isinstance(valeur, date):
        return valeur
    if isinstance(valeur, str):
        texte = valeur.strip()
        for motif, forme in ((r"[0-9]{4}-[0-9]{2}-[0-9]{2}", "%Y-%m-%d"), (r"[0-9]{2}/[0-9]{2}/[0-9]{4}", "%d/%m/%Y")):
            if re.fullmatch(motif, texte):
                try:
                    return datetime.strptime(texte, forme).date()
                except ValueError:
                    break
    raise ValueError(f"{nom} : date illisible {valeur!r} (AAAA-MM-JJ ou JJ/MM/AAAA)")


def _cle(texte: str) -> str:
    """Clé de comparaison : ni casse, ni accent, ni ponctuation."""
    decompose = unicodedata.normalize("NFKD", texte).casefold()
    return "".join(c for c in decompose if c.isalnum())


def _choix(valeur: object, admis: frozenset | set | tuple, nom: str) -> str:
    texte = str(valeur).strip().upper()
    if texte not in admis:
        raise ValueError(f"{nom} : {valeur!r} inconnu, attendu parmi {', '.join(sorted(admis))}")
    return texte


def _lire_tiers(source: Mapping, contexte: str) -> Tiers:
    brut = _champ(source, "tiers", contexte)
    if not isinstance(brut, Mapping):
        raise ValueError(f"{contexte} : « tiers » doit être un dictionnaire")
    nom = " ".join(str(_champ(brut, "nom", f"{contexte}, tiers")).split())
    siren, tva = (_compact(brut[c]) if brut.get(c) is not None else "" for c in ("siren", "tva_intracom"))
    return Tiers(nom, siren or None, tva or None)


def _lire_reference(source: Mapping, sens_defaut: str, contexte: str) -> _Reference:
    if not isinstance(source, Mapping):
        raise ValueError(f"{contexte} : dictionnaire attendu")
    numero = " ".join(str(_champ(source, "numero", contexte)).split())
    if not _cle(numero):
        raise ValueError(f"{contexte} : numéro de pièce illisible {numero!r}")
    return _Reference(
        sens=_choix(source.get("sens") or sens_defaut, (FOURNISSEUR, CLIENT), f"{contexte}, sens"),
        numero=numero,
        emission=_jour(_champ(source, "date_emission", contexte), f"{contexte}, date_emission"),
        ttc=_centimes(source, "total_ttc", contexte),
        tiers=_lire_tiers(source, contexte),
    )


def _liste(source: Mapping, cle: str) -> Sequence[Mapping]:
    valeur = source.get(cle) or ()
    if isinstance(valeur, (str, Mapping)) or not isinstance(valeur, Sequence):
        raise ValueError(f"facture : « {cle} » doit être une liste")
    if not all(isinstance(element, Mapping) for element in valeur):
        raise ValueError(f"facture : « {cle} » ne doit contenir que des dictionnaires")
    return valeur


def normaliser_facture(facture: Mapping) -> FactureNormalisee:
    """Facture en centimes, dates ISO et identifiants compacts. Lève ``ValueError`` si une donnée manque."""
    reference = _lire_reference(facture, FOURNISSEUR, "facture")
    if str(facture.get("devise") or "EUR").strip().upper() not in ("EUR", "€"):
        raise ValueError(f"facture : devise {facture['devise']!r} non prise en charge")

    lignes = []
    for rang, brute in enumerate(_liste(facture, "lignes"), 1):
        ou = f"ligne {rang}"
        nature = brute.get("nature") or NATURE_PAR_DEFAUT[reference.sens]
        remise = brute.get("remise_ht")
        lignes.append(LigneFacture(
            designation=" ".join(str(brute.get("designation") or "").split()),
            nature=_choix(nature, (MARCHANDISE, FOURNITURE, PRESTATION), f"{ou}, nature"),
            quantite_e6=_entier(_champ(brute, "quantite", ou), ECHELLE, f"{ou}, quantite"),
            prix_unitaire_e6=_entier(_champ(brute, "prix_unitaire_ht", ou), ECHELLE, f"{ou}, prix_unitaire_ht"),
            remise_centimes=_entier(0 if remise is None else remise, 100, f"{ou}, remise_ht"),
            montant_centimes=_centimes(brute, "montant_ligne_ht", ou),
            taux_e3=_taux(_champ(brute, "taux_tva", ou), f"{ou}, taux_tva"),
        ))
    if not lignes:
        raise ValueError("facture : aucune ligne")

    ventilation: dict[int, VentilationTva] = {}
    for rang, brute in enumerate(_liste(facture, "tva_par_taux"), 1):
        ou = f"tva_par_taux {rang}"
        taux = _taux(_champ(brute, "taux", ou), f"{ou}, taux")
        if taux in ventilation:
            raise ValueError(f"{ou} : le taux {_pourcent(taux)} figure deux fois")
        ventilation[taux] = VentilationTva(taux, _centimes(brute, "base_ht", ou), _centimes(brute, "montant_tva", ou))

    motif, taux_du = facture.get("motif_tva_zero"), facture.get("taux_autoliquidation")
    echeance = facture.get("date_echeance")
    return FactureNormalisee(
        sens=reference.sens,
        numero=reference.numero,
        date_emission=reference.emission.isoformat(),
        date_echeance=_jour(echeance, "facture, date_echeance").isoformat() if echeance else None,
        tiers=reference.tiers,
        lignes=tuple(lignes),
        ventilation=tuple(ventilation[t] for t in sorted(ventilation)),
        total_ht_centimes=_centimes(facture, "total_ht", "facture"),
        total_tva_centimes=_centimes(facture, "total_tva", "facture"),
        total_ttc_centimes=reference.ttc,
        motif_tva_zero=_choix(motif, MOTIFS_TVA_ZERO, "facture, motif_tva_zero") if motif else None,
        taux_autoliquidation_e3=None if taux_du is None else _taux(taux_du, "facture, taux_autoliquidation"),
    )


# --- Outils ----------------------------------------------------------------------------------------------------------


def _arrondi(numerateur: int, diviseur: int) -> int:
    """Quotient à l'entier le plus proche, la moitié s'éloignant de zéro."""
    quotient = (2 * abs(numerateur) + diviseur) // (2 * diviseur)
    return -quotient if numerateur < 0 else quotient


def _pourcent(taux_e3: int) -> str:
    return f"{taux_e3 / 1000:g}".replace(".", ",") + " %"


def _euros(centimes: int) -> str:
    signe = "-" if centimes < 0 else ""
    return f"{signe}{abs(centimes) // 100},{abs(centimes) % 100:02d} €"


def _empreinte(contenu: object) -> str:
    texte = json.dumps(contenu, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(texte.encode("ascii")).hexdigest()


def verifier_empreinte(rapport: RapportFactureZ3 | Mapping) -> bool:
    """Vrai si le rapport, objet ou dictionnaire relu d'un JSON, n'a pas changé depuis son scellement."""
    contenu = rapport.en_dict() if isinstance(rapport, RapportFactureZ3) else dict(rapport)
    scellee = contenu.pop("empreinte_sha256", None)
    return isinstance(scellee, str) and scellee == _empreinte(contenu)


# --- Contrôles -------------------------------------------------------------------------------------------------------


def _controler_identifiants(facture: FactureNormalisee) -> tuple[list[AnomalieFacture], list[str]]:
    anomalies: list[AnomalieFacture] = []
    avertissements: list[str] = []
    siren, tva = facture.tiers.siren, facture.tiers.tva_intracom

    def refuser(code: str, poste: str, message: str) -> None:
        anomalies.append(AnomalieFacture(IDENTIFIANT_INVALIDE, code, poste, message))

    if siren is not None and not valider_siren(siren):
        refuser("SIREN_INVALIDE", "tiers.siren", f"SIREN {siren} : neuf chiffres vérifiant Luhn attendus.")
    if tva is not None and not tva.startswith("FR"):
        refuser("TVA_ETRANGERE_NON_VERIFIABLE", "tiers.tva_intracom", f"{tva} n'est pas un numéro français.")
    elif tva is not None and not valider_tva_intracom(tva):
        refuser("TVA_INTRACOM_INVALIDE", "tiers.tva_intracom", f"{tva} : format ou clé de contrôle erronés.")
    elif tva is not None and valider_siren(siren) and not valider_tva_intracom(tva, siren):
        refuser("TVA_SIREN_DISCORDANTS", "tiers.tva_intracom", f"{tva} ne correspond pas au SIREN {siren}.")
    if siren is None and tva is None:
        if facture.sens == CLIENT and facture.motif_tva_zero != AUTOLIQUIDATION_BTP:
            avertissements.append("Client sans SIREN ni numéro de TVA : admis pour un particulier seulement.")
        else:
            refuser("IDENTIFIANT_ABSENT", "tiers", "Ni SIREN ni numéro de TVA intracommunautaire.")
    elif tva is None:
        avertissements.append("Numéro de TVA intracommunautaire absent.")
    return anomalies, avertissements


def _regles(facture: FactureNormalisee, solveur: z3.Solver, ctx: z3.Context) -> list[_Regle]:
    """Pose les montants lus comme faits dans ``solveur`` et rend les règles à prouver."""

    def fait(nom: str, valeur: int) -> z3.ArithRef:
        variable = z3.Int(nom, ctx)
        solveur.add(variable == valeur)
        return variable

    def somme(termes: Sequence[z3.ArithRef]) -> z3.ArithRef:
        return z3.Sum([z3.IntVal(0, ctx), *termes])

    def au_centime(ecart: z3.ArithRef, unite: int) -> z3.BoolRef:
        return z3.And(2 * ecart <= unite, -2 * ecart <= unite)

    regles: list[_Regle] = []
    par_taux: dict[int, list[tuple[z3.ArithRef, LigneFacture]]] = defaultdict(list)
    for rang, ligne in enumerate(facture.lignes, 1):
        quantite, remise = fait(f"quantite_{rang}", ligne.quantite_e6), fait(f"remise_{rang}", ligne.remise_centimes)
        montant = fait(f"montant_{rang}", ligne.montant_centimes)
        par_taux[ligne.taux_e3].append((montant, ligne))
        ecart = (montant + remise) * PRODUIT_PAR_CENTIME - quantite * ligne.prix_unitaire_e6
        regles.append(_Regle("LIGNE_INCOHERENTE", f"lignes[{rang}]",
                             f"Ligne {rang} : quantité × prix unitaire - remise ≠ montant HT",
                             au_centime(ecart, PRODUIT_PAR_CENTIME), ecart, PRODUIT_PAR_CENTIME))

    ventilation = {v.taux_e3: v for v in facture.ventilation}
    if 0 in par_taux and 0 not in ventilation:  # une base à 0 % est souvent omise du tableau de TVA
        ventilation[0] = VentilationTva(0, sum(x.montant_centimes for _, x in par_taux[0]), 0)
    tvas = []
    for taux in sorted(ventilation.keys() | par_taux.keys()):
        nom, poste = _pourcent(taux), f"tva_par_taux[{_pourcent(taux)}]"
        variable = fait(f"taux_{taux}", taux)
        regles.append(_Regle("TAUX_TVA_NON_ADMIS", poste, f"Taux {nom} hors de 0, 5,5, 10 et 20 %",
                             z3.Or([variable == t for t in TAUX_ADMIS])))
        if taux not in ventilation:
            regles.append(_Regle("TAUX_NON_VENTILE", poste, f"Des lignes à {nom} manquent au tableau de TVA",
                                 z3.BoolVal(False, ctx)))
            continue
        base = fait(f"base_{taux}", ventilation[taux].base_centimes)
        tva = fait(f"tva_{taux}", ventilation[taux].tva_centimes)
        tvas.append(tva)
        ecart = base - somme([m for m, _ in par_taux[taux]])
        regles.append(_Regle("BASE_TVA_INCOHERENTE", poste, f"Base HT à {nom} ≠ somme des lignes à ce taux",
                             ecart == 0, ecart))
        ligne_a_ligne = sum(_arrondi(x.montant_centimes * taux, TAUX_PAR_UNITE) for _, x in par_taux[taux])
        ecart = tva * TAUX_PAR_UNITE - base * taux
        regles.append(_Regle("TVA_INCOHERENTE", poste, f"TVA à {nom} ≠ base × taux",
                             z3.Or(au_centime(ecart, TAUX_PAR_UNITE), tva == ligne_a_ligne), ecart, TAUX_PAR_UNITE))

    ht, tva = fait("total_ht", facture.total_ht_centimes), fait("total_tva", facture.total_tva_centimes)
    ttc = fait("total_ttc", facture.total_ttc_centimes)
    for code, poste, message, ecart in (
        ("TOTAL_HT_INCOHERENT", "total_ht", "Total HT ≠ somme des lignes",
         ht - somme([m for groupe in par_taux.values() for m, _ in groupe])),
        ("TOTAL_TVA_INCOHERENT", "total_tva", "Total TVA ≠ somme des TVA par taux", tva - somme(tvas)),
        ("TOTAL_TTC_INCOHERENT", "total_ttc", "Total TTC ≠ total HT + total TVA", ttc - (ht + tva)),
    ):
        regles.append(_Regle(code, poste, message, ecart == 0, ecart))

    if 0 in ventilation:
        regles.append(_Regle("MOTIF_TVA_ZERO_ABSENT", "motif_tva_zero",
                             "TVA à 0 % sans motif d'autoliquidation ou d'exonération",
                             z3.BoolVal(facture.motif_tva_zero is not None, ctx)))
    if facture.date_echeance:
        emission = fait("emission", date.fromisoformat(facture.date_emission).toordinal())
        echeance = fait("echeance", date.fromisoformat(facture.date_echeance).toordinal())
        regles.append(_Regle("ECHEANCE_ANTERIEURE", "date_echeance",
                             f"Échéance {facture.date_echeance} antérieure à l'émission {facture.date_emission}",
                             echeance >= emission))
    return regles


def _prouver(facture: FactureNormalisee, delai_ms: int) -> tuple[list[AnomalieFacture], list[str]]:
    """Cherche un contre-exemple à la conjonction des règles, puis à chacune si la conjonction ne tient pas."""
    ctx = z3.Context()  # un contexte par appel : Z3 n'est pas sûr entre fils sur un contexte partagé
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", delai_ms)
    regles = _regles(facture, solveur, ctx)
    noms = [f"{r.code}:{r.poste}" for r in regles]
    if solveur.check(z3.Not(z3.And([r.formule for r in regles]))) == z3.unsat and solveur.check() == z3.sat:
        return [], noms

    anomalies, prouves = [], []
    for regle, nom in zip(regles, noms, strict=True):
        issue = solveur.check(z3.Not(regle.formule))
        if issue == z3.unsat:
            prouves.append(nom)
        elif issue == z3.sat:
            ecart = None
            if regle.ecart is not None:
                brut = solveur.model().eval(regle.ecart, model_completion=True).as_long()
                ecart = _arrondi(brut, regle.diviseur)
            detail = "." if ecart is None else f" (écart de {_euros(ecart)})."
            anomalies.append(AnomalieFacture(ANOMALIE_ARITHMETIQUE, regle.code, regle.poste, regle.message + detail, ecart))
        else:
            anomalies.append(AnomalieFacture(ANOMALIE_ARITHMETIQUE, "PREUVE_NON_CONCLUANTE", regle.poste,
                                             f"Z3 n'a pas conclu dans le délai sur {regle.code}."))
    if not anomalies:
        anomalies.append(AnomalieFacture(ANOMALIE_ARITHMETIQUE, "PREUVE_NON_CONCLUANTE", "facture",
                                         "Z3 n'a pas conclu dans le délai sur l'ensemble des règles."))
    return anomalies, prouves


def _meme_tiers(a: Tiers, b: Tiers) -> bool:
    """Compare les SIREN, lus au besoin dans le numéro de TVA ; à défaut d'un des deux, les noms."""
    def siren(tiers: Tiers) -> str | None:
        tva = tiers.tva_intracom or ""
        return tiers.siren or (tva[4:] if re.fullmatch(r"FR[0-9]{11}", tva) else None)

    siren_a, siren_b = siren(a), siren(b)
    if siren_a and siren_b:
        return siren_a == siren_b
    return _cle(a.nom) == _cle(b.nom)


def _chercher_doublons(facture: _Reference, registre: Sequence[_Reference], delai_ms: int) -> list[AnomalieFacture]:
    """Énumère par Z3 les rangs du registre en conflit ; ``unsat`` prouve qu'il n'en reste aucun."""
    ctx = z3.Context()
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", delai_ms)
    rang, numero, emission, ttc = z3.Ints("rang numero emission ttc", ctx)
    codes: dict[str, int] = {}
    cle_facture = codes.setdefault(_cle(facture.numero), 0)
    solveur.add(numero == cle_facture, emission == facture.emission.toordinal(), ttc == facture.ttc)
    conflits = []
    for i, autre in enumerate(registre):
        meme_tiers = _meme_tiers(facture.tiers, autre.tiers)
        # Nos factures de vente suivent une seule numérotation : un numéro réutilisé est un doublon quel que soit le client.
        meme_emetteur = meme_tiers or facture.sens == CLIENT
        if facture.sens != autre.sens or not meme_emetteur:
            continue
        motifs = [numero == codes.setdefault(_cle(autre.numero), len(codes))]
        if meme_tiers:
            motifs.append(z3.And(ttc == autre.ttc, emission == autre.emission.toordinal()))
        conflits.append(z3.And(rang == i, z3.Or(motifs)))
    if not conflits:
        return []
    solveur.add(z3.Or(conflits))

    anomalies = []
    while (issue := solveur.check()) == z3.sat:
        i = solveur.model().eval(rang, model_completion=True).as_long()
        solveur.add(rang != i)
        autre = registre[i]
        meme_numero = _cle(autre.numero) == _cle(facture.numero)
        meme_montant_date = (autre.ttc, autre.emission) == (facture.ttc, facture.emission)
        exact = meme_numero and meme_montant_date and _meme_tiers(facture.tiers, autre.tiers)
        raison = "même numéro, même montant et même date" if exact else (
            "même numéro de pièce" if meme_numero else "même montant et même date, numéro différent")
        anomalies.append(AnomalieFacture(
            DOUBLON_DETECTE, "DOUBLON_EXACT" if exact else "QUASI_DOUBLON", f"registre[{i}]",
            f"Pièce {autre.numero} du {autre.emission.isoformat()} ({autre.tiers.nom}, {_euros(autre.ttc)}) : {raison}.",
        ))
    if issue != z3.unsat:
        anomalies.append(AnomalieFacture(ANOMALIE_ARITHMETIQUE, "PREUVE_NON_CONCLUANTE", "registre",
                                         "Z3 n'a pas conclu dans le délai sur l'absence de doublon."))
    return sorted(anomalies, key=lambda a: (a.code, int(re.sub(r"\D", "", a.poste) or 0)))


# --- Imputation ------------------------------------------------------------------------------------------------------


def _imputer(facture: FactureNormalisee) -> tuple[tuple[LigneImputation, ...], list[str]]:
    achat = facture.sens == FOURNISSEUR
    avertissements: list[str] = []
    ecritures: list[LigneImputation] = []

    def passer(compte: str, libelle: str, montant: int, au_debit: bool) -> None:
        if montant:
            debit = au_debit == (montant > 0)  # un avoir change de côté plutôt que de signe
            ecritures.append(LigneImputation(compte, libelle, abs(montant) if debit else 0, 0 if debit else abs(montant)))

    charges: dict[tuple[str, str], int] = defaultdict(int)
    for ligne in facture.lignes:
        charges[COMPTES_HT[facture.sens, ligne.nature]] += ligne.montant_centimes
    for (compte, libelle), montant in sorted(charges.items()):
        passer(compte, libelle, montant, achat)
    for v in facture.ventilation:
        compte, libelle = ("44566", "TVA déductible") if achat else ("44571", "TVA collectée")
        passer(compte, f"{libelle} {_pourcent(v.taux_e3)}", v.tva_centimes, achat)

    if achat and facture.motif_tva_zero == AUTOLIQUIDATION_BTP:
        taux = facture.taux_autoliquidation_e3
        if taux is None:
            taux = 20_000
            avertissements.append("Autoliquidation BTP : TVA due calculée à 20 % par défaut, taux à confirmer.")
        base = sum(x.montant_centimes for x in facture.lignes if x.taux_e3 == 0)
        due = _arrondi(base * taux, TAUX_PAR_UNITE)
        passer("44566", f"TVA déductible autoliquidée {_pourcent(taux)}", due, True)
        passer("44571", f"TVA due autoliquidée {_pourcent(taux)}", due, False)
    passer("401" if achat else "411", facture.tiers.nom, facture.total_ttc_centimes, not achat)

    if sum(e.debit_centimes for e in ecritures) != sum(e.credit_centimes for e in ecritures):
        raise RuntimeError("imputation déséquilibrée sur une facture pourtant certifiée")
    return tuple(ecritures), avertissements


# --- Entrée principale -----------------------------------------------------------------------------------------------


def controler_facture_z3(
    facture: Mapping, registre_factures_existantes: Sequence[Mapping] = (), *, delai_ms: int = DELAI_Z3_MS
) -> RapportFactureZ3:
    """Contrôle une facture et, si tout est prouvé, propose son imputation.

    Une entrée du registre se contente de ``numero``, ``date_emission``, ``total_ttc`` et ``tiers`` ; sans ``sens``, elle
    est réputée du même sens que la facture. Lève ``ValueError`` si la facture ou le registre est illisible.
    """
    normalisee = normaliser_facture(facture)
    if normalisee.taux_autoliquidation_e3 not in (None, *TAUX_ADMIS[1:]):
        raise ValueError(f"facture, taux_autoliquidation : {facture['taux_autoliquidation']!r} non admis")
    reference = _lire_reference(facture, FOURNISSEUR, "facture")
    registre = [_lire_reference(e, normalisee.sens, f"registre[{i}]") for i, e in enumerate(registre_factures_existantes)]

    identifiants, avertissements = _controler_identifiants(normalisee)
    doublons = _chercher_doublons(reference, registre, delai_ms)
    arithmetiques, prouves = _prouver(normalisee, delai_ms)
    if not any(a.poste.startswith("registre") for a in doublons):
        prouves.append("ABSENCE_DE_DOUBLON:registre")
    if normalisee.date_echeance is None:
        avertissements.append("Date d'échéance absente : chronologie non contrôlée.")
    if any(not brute.get("nature") for brute in facture["lignes"]):
        avertissements.append("Nature non précisée sur une ligne : compte de charge ou de produit à confirmer.")

    anomalies = (*identifiants, *doublons, *arithmetiques)
    gravite = (IDENTIFIANT_INVALIDE, DOUBLON_DETECTE, ANOMALIE_ARITHMETIQUE)
    verdict = min((a.verdict for a in anomalies), key=gravite.index, default=FACTURE_CERTIFIEE_Z3)
    imputation: tuple[LigneImputation, ...] = ()
    if verdict == FACTURE_CERTIFIEE_Z3:
        imputation, reserves = _imputer(normalisee)
        avertissements += reserves

    contenu = {
        "verdict": verdict,
        "numero": normalisee.numero,
        "sens": normalisee.sens,
        "anomalies": [asdict(a) for a in anomalies],
        "avertissements": avertissements,
        "controles_prouves": prouves,
        "imputation": [asdict(e) for e in imputation],
        "facture_normalisee": asdict(normalisee),
        "version": VERSION,
    }
    return RapportFactureZ3(
        verdict=verdict,
        numero=normalisee.numero,
        sens=normalisee.sens,
        anomalies=anomalies,
        avertissements=tuple(avertissements),
        controles_prouves=tuple(prouves),
        imputation=imputation,
        facture_normalisee=contenu["facture_normalisee"],
        empreinte_sha256=_empreinte(contenu),
    )
