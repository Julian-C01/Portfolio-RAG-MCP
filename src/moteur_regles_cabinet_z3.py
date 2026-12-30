"""Moteur de règles fiscales, sociales et de droit des sociétés, verrouillé par Z3 (étape 121).

Un agent IA propose des écritures ; ce moteur décide si elles peuvent partir en brouillard. Il n'invente rien :

* sans profil juridique et fiscal complet, aucune règle n'est appliquée et le dossier part à l'expert ;
* les montants sont ramenés au centime entier, puis chaque règle est une formule Z3 sur ces entiers ;
* une règle violée donne ``REJETE_VIOLATION_REGLE``, un doute normatif ``ESCALADE_ARBITRAGE_EXPERT`` ;
* le rejet prime sur l'escalade, mais toutes les anomalies sont rendues.

``valide_z3`` ne vaut ``True`` que si Z3 prouve toutes les règles ensemble, donc uniquement avec le statut
``PRET_BROUILLARD`` : un appelant qui ne lirait que ce booléen ne peut pas comptabiliser une écriture escaladée.

Limites assumées :

* ``LigneEcritureFec`` ne porte pas de numéro de pièce. Un lot équilibré dont un couple (journal, date) ne l'est
  pas est escaladé, car une écriture n'a qu'un journal et qu'une date.
* Le compte 68112 couvre toutes les immobilisations corporelles, pas seulement les immeubles : en SCI à l'IR,
  toute dotation à ce compte est soumise à l'expert.
* Le profil ne contient pas de chiffre d'affaires : les seuils de la franchise en base ne sont pas contrôlés.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from enum import Enum
from fractions import Fraction

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 10_000
MONTANT_MAX = 10**12  # au-delà, un flottant ne distingue plus sûrement deux centimes voisins
TOLERANCE_CENTIME = Fraction(1, 1000)  # absorbe le bruit binaire (0.1 + 0.2), pas un tiers de centime

PRET = "PRET_BROUILLARD"
ESCALADE = "ESCALADE_ARBITRAGE_EXPERT"
REJET = "REJETE_VIOLATION_REGLE"

# Taux légaux (%) : métropole, puis Corse et outre-mer. Tout autre taux est une ambiguïté, pas une valeur.
TAUX_TVA_CONNUS = frozenset(
    Fraction(t) for t in ("0", "2.1", "5.5", "10", "20", "0.9", "13", "1.05", "1.75", "8.5")
)

STANDARD = "STANDARD"
SOUS_TRAITANCE_BTP = "SOUS_TRAITANCE_BTP"
PRESTATION = "PRESTATION_SERVICES"
PRESTATION_ENCAISSEE = "PRESTATION_SERVICES_ENCAISSEE"
REMUNERATION_DIRIGEANT = "REMUNERATION_DIRIGEANT"
NATURES_CONNUES = frozenset(
    {STANDARD, SOUS_TRAITANCE_BTP, PRESTATION, PRESTATION_ENCAISSEE, REMUNERATION_DIRIGEANT}
)

# Références. Partie double : numérotation du PCG consolidé au 1er janvier 2026 (ancien art. 921-1).
REF_PARTIE_DOUBLE = "Art. 1031-1 PCG (règlement ANC n° 2014-03)"
REF_FEC = "Art. A. 47 A-1 LPF (format du FEC)"
REF_EXERCICE = "Art. L. 123-12 du Code de commerce"
REF_FRANCHISE = "Art. 293 B CGI"
REF_FRANCHISE_DEDUCTION = "Art. 293 E CGI"
REF_AUTOLIQUIDATION = "Art. 283-2 nonies CGI"
REF_ENCAISSEMENTS = "Art. 269-2 c CGI"
REF_TVA_FACTUREE = "Art. 283-3 CGI"
REF_TAUX = "Art. 278 à 281 nonies CGI"
REF_RESTAURATION = "Art. 278, 278-0 bis et 279 CGI"
REF_FIN_SIMPLIFIE = "Art. 38 de la loi de finances pour 2025 (fin du régime simplifié de TVA)"
REF_IDCC = "Art. R. 3243-1 du Code du travail"
REF_DIRIGEANT = "Art. L. 311-3 du Code de la sécurité sociale"
REF_SCI = "Art. 31 et 239 CGI"
REFS_TVA = frozenset(
    {REF_FRANCHISE, REF_FRANCHISE_DEDUCTION, REF_AUTOLIQUIDATION, REF_ENCAISSEMENTS, REF_TVA_FACTUREE}
    | {REF_TAUX, REF_RESTAURATION}
)
# La TVA quitte le CGI pour le CIBS au 1er janvier 2027 ; les renvois au CGI valent renvois au CIBS.
BASCULE_2027 = date(2027, 1, 1)
REF_CIBS = "Ordonnances n° 2025-1247 et n° 2026-671 (TVA recodifiée au CIBS au 1er janvier 2027)"


class FormeJuridique(Enum):
    SAS = "SAS"
    SASU = "SASU"
    SARL = "SARL"
    EURL = "EURL"
    SCI_IR = "SCI_IR"
    SCI_IS = "SCI_IS"
    EI_BNC = "EI_BNC"
    EI_BIC = "EI_BIC"


class RegimeTva(Enum):
    FRANCHISE_BASE_293B = "FRANCHISE_BASE_293B"
    REEL_SIMPLIFIE = "REEL_SIMPLIFIE"
    REEL_NORMAL_DEBITS = "REEL_NORMAL_DEBITS"
    REEL_NORMAL_ENCAISSEMENTS = "REEL_NORMAL_ENCAISSEMENTS"
    EXONERE = "EXONERE"


class StatutDirigeant(Enum):
    ASSIMILE_SALARIE = "ASSIMILE_SALARIE"
    TNS_GERANT_MAJORITAIRE = "TNS_GERANT_MAJORITAIRE"
    GERANT_NON_REMUNERE = "GERANT_NON_REMUNERE"
    SANS_OBJET = "SANS_OBJET"


class SecteurSpecifique(Enum):
    GENERAL = "GENERAL"
    BTP_AUTOLIQUIDATION = "BTP_AUTOLIQUIDATION"
    RESTAURATION_TAUX_MIXTES = "RESTAURATION_TAUX_MIXTES"
    PROFESSION_LIBERALE = "PROFESSION_LIBERALE"
    IMMOBILIER_LOCATIF = "IMMOBILIER_LOCATIF"


@dataclass
class ProfilDossierClient:
    dossier_id: str
    forme_juridique: FormeJuridique
    regime_tva: RegimeTva
    statut_dirigeant: StatutDirigeant
    secteur: SecteurSpecifique
    idcc_convention: str | None
    exercice_debut: str
    exercice_fin: str


@dataclass
class LigneEcritureFec:
    journal_code: str
    ecriture_date: str
    compte_num: str
    libelle: str
    debit: float
    credit: float
    taux_tva_applique: float | None = None
    nature_operation: str = STANDARD


@dataclass
class ResultatAuditEcritureZ3:
    valide_z3: bool
    statut: str
    anomalies: list[str]
    references_normatives: list[str]
    empreinte_sha256: str


@dataclass(frozen=True)
class _Regle:
    """Une règle : la formule doit être vraie, sinon ``message`` est rendu avec sa référence."""

    formule: z3.BoolRef
    message: str
    reference: str
    bloquante: bool


@dataclass(frozen=True)
class _Ligne:
    """Ligne lue et normalisée, avec ses inconnues Z3 fixées aux valeurs lues."""

    rang: int
    journal: str
    jour: date
    compte: str
    libelle: str
    nature: str
    debit_c: int
    credit_c: int
    taux_lu: Fraction | None
    debit: z3.ArithRef
    credit: z3.ArithRef
    quantieme: z3.ArithRef
    taux: z3.ArithRef

    @property
    def est_tva(self) -> bool:  # 4455 est la dette envers l'État, pas la taxe d'une opération
        return self.compte.startswith("445") and not self.compte.startswith("4455")


# --------------------------------------------------------------------------- lecture stricte


def _date_iso(valeur: object) -> date | None:
    if not isinstance(valeur, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", valeur):
        return None
    try:
        return date.fromisoformat(valeur)
    except ValueError:
        return None


def _nombre(valeur: object) -> Fraction | None:
    """Valeur décimale telle qu'elle s'affiche ; ``None`` si ce n'est pas un nombre fini."""
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, Decimal)):
        return None
    decimal = Decimal(repr(float(valeur))) if isinstance(valeur, float) else Decimal(valeur)
    return Fraction(decimal) if decimal.is_finite() else None


def _centimes(valeur: object) -> int | None:
    nombre = _nombre(valeur)
    if nombre is None or abs(nombre) >= MONTANT_MAX:
        return None
    centimes = round(nombre * 100)
    return centimes if abs(nombre * 100 - centimes) <= TOLERANCE_CENTIME else None


def _sans_accent(texte: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", texte) if not unicodedata.combining(c)).lower()


def _nature(valeur: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _sans_accent(str(valeur))).strip("_").upper()


def _mentionne_encaissement(libelle: str) -> bool:
    """Encaissement affirmé dans le libellé ; toute négation ou échéance future annule la mention."""
    texte = _sans_accent(libelle)
    if re.search(r"\b(non|pas|sans|attente|avant|futur|prevu|a encaisser|a recevoir|impaye\w*)\b", texte):
        return False
    return bool(re.search(r"\bencaisse(e|s|es|ment|ments)?\b", texte))


def _idcc_valide(idcc: object) -> bool:
    return isinstance(idcc, str) and bool(re.fullmatch(r"(IDCC\s*)?[0-9]{1,4}", idcc.strip(), re.IGNORECASE))


def _euros(centimes: int) -> str:
    signe = "-" if centimes < 0 else ""
    return f"{signe}{abs(centimes) // 100}.{abs(centimes) % 100:02d} EUR"


# --------------------------------------------------------------------------- moteur


class MoteurReglesCabinetZ3:
    """Contrôle un lot d'écritures au regard du profil du dossier. Sans état, sans réseau, déterministe."""

    def __init__(self, delai_ms: int = DELAI_Z3_MS) -> None:
        self.delai_ms = delai_ms

    def verifier_lot_ecritures(
        self, profil: ProfilDossierClient, lignes: list[LigneEcritureFec]
    ) -> ResultatAuditEcritureZ3:
        lignes = list(lignes)
        doutes = self._controler_profil(profil)
        if doutes:
            return self._resultat(profil, lignes, ESCALADE, doutes, [])
        if not lignes:
            return self._resultat(profil, lignes, REJET, ["Lot vide : aucune écriture à prouver."], [])

        contexte = z3.Context()  # un contexte par appel : le contexte global de Z3 n'est pas sûr entre fils
        solveur = z3.Solver(ctx=contexte)
        solveur.set("timeout", self.delai_ms)
        lues, illisibles = self._lire_lignes(lignes, solveur, contexte)
        if illisibles:
            return self._resultat(profil, lignes, REJET, illisibles, [REF_FEC])

        def fait(nom: str, valeur: bool) -> z3.BoolRef:
            inconnue = z3.Bool(nom, contexte)
            solveur.add(inconnue == valeur)
            return inconnue

        regles = [
            *self._regles_structure(profil, lues, contexte),
            *self._regles_tva(profil, lues, fait),
            *self._regles_sectorielles(profil, lues, fait),
            *self._regles_sociales(profil, lues, fait),
        ]
        violees, prouve = self._prouver(solveur, regles)
        violees.sort(key=lambda r: not r.bloquante)  # tri stable : les rejets d'abord
        anomalies = [r.message for r in violees]
        references = [r.reference for r in violees]
        if any(r.bloquante for r in violees):
            statut = REJET
        elif prouve:
            statut = PRET
        else:
            statut = ESCALADE
            if not violees:
                anomalies = ["Preuve Z3 non conclue dans le délai : arbitrage de l'expert requis."]
        if any(ligne.jour >= BASCULE_2027 for ligne in lues) and REFS_TVA.intersection(references):
            references.append(REF_CIBS)
        return self._resultat(profil, lignes, statut, anomalies, references)

    def verifier_empreinte(
        self, profil: ProfilDossierClient, lignes: list[LigneEcritureFec], resultat: ResultatAuditEcritureZ3
    ) -> bool:
        """Vrai si le résultat est bien celui de ce profil et de ces lignes, sans retouche."""
        return resultat.empreinte_sha256 == self._empreinte(profil, lignes, resultat)

    # ----------------------------------------------------------------------- profil

    @staticmethod
    def _controler_profil(profil: ProfilDossierClient) -> list[str]:
        doutes = []
        if not isinstance(profil.dossier_id, str) or not profil.dossier_id.strip():
            doutes.append("Profil incomplet : dossier_id absent.")
        for champ, attendu in (
            ("forme_juridique", FormeJuridique),
            ("regime_tva", RegimeTva),
            ("statut_dirigeant", StatutDirigeant),
            ("secteur", SecteurSpecifique),
        ):
            if not isinstance(getattr(profil, champ), attendu):
                doutes.append(f"Profil incomplet : {champ} absent ou hors de {attendu.__name__}.")
        debut, fin = _date_iso(profil.exercice_debut), _date_iso(profil.exercice_fin)
        if debut is None or fin is None:
            doutes.append("Profil incomplet : bornes d'exercice absentes ou hors du format AAAA-MM-JJ.")
        elif debut > fin:
            doutes.append("Profil incohérent : l'exercice finit avant d'avoir commencé.")
        return doutes

    # ----------------------------------------------------------------------- lignes

    @staticmethod
    def _lire_lignes(
        lignes: Sequence[LigneEcritureFec], solveur: z3.Solver, contexte: z3.Context
    ) -> tuple[list[_Ligne], list[str]]:
        lues, erreurs = [], []
        for rang, ligne in enumerate(lignes, 1):
            jour = _date_iso(ligne.ecriture_date)
            debit, credit = _centimes(ligne.debit), _centimes(ligne.credit)
            taux = None if ligne.taux_tva_applique is None else _nombre(ligne.taux_tva_applique)
            compte = ligne.compte_num
            defauts = []
            if jour is None:
                defauts.append(f"date illisible ({ligne.ecriture_date!r})")
            if debit is None or credit is None:
                defauts.append("montant illisible ou plus fin que le centime")
            if not isinstance(compte, str) or not re.fullmatch(r"[1-8][0-9]{2}[0-9A-Za-z]*", compte):
                defauts.append(f"compte hors plan comptable ({compte!r})")
            if ligne.taux_tva_applique is not None and (taux is None or taux < 0):
                defauts.append("taux de TVA illisible ou négatif")
            if defauts:
                erreurs.append(f"Ligne {rang} : {', '.join(defauts)}.")
                continue
            inconnues = (
                z3.Int(f"debit_{rang}", contexte),
                z3.Int(f"credit_{rang}", contexte),
                z3.Int(f"jour_{rang}", contexte),
                z3.Real(f"taux_{rang}", contexte),
            )
            valeur_taux = z3.RealVal(str(taux or 0), contexte)
            for inconnue, valeur in zip(
                inconnues, (debit, credit, jour.toordinal(), valeur_taux), strict=True
            ):
                solveur.add(inconnue == valeur)
            lues.append(
                _Ligne(
                    rang, str(ligne.journal_code), jour, compte, str(ligne.libelle),
                    _nature(ligne.nature_operation), debit, credit, taux, *inconnues,
                )
            )  # fmt: skip
        return lues, erreurs

    # ----------------------------------------------------------------------- règles

    @staticmethod
    def _regles_structure(
        profil: ProfilDossierClient, lignes: Sequence[_Ligne], contexte: z3.Context
    ) -> list[_Regle]:
        ecart = sum(x.debit_c - x.credit_c for x in lignes)
        regles = [
            _Regle(
                z3.Sum([x.debit for x in lignes]) == z3.Sum([x.credit for x in lignes]),
                f"Partie double rompue : débit - crédit = {_euros(ecart)}.",
                REF_PARTIE_DOUBLE,
                True,
            )
        ]
        groupes = defaultdict(list)
        for x in lignes:
            groupes[x.journal, x.jour].append(x)
        if ecart == 0 and len(groupes) > 1:
            for (journal, jour), groupe in groupes.items():
                regles.append(
                    _Regle(
                        z3.Sum([x.debit for x in groupe]) == z3.Sum([x.credit for x in groupe]),
                        f"Lot équilibré mais journal {journal} du {jour} déséquilibré : pièces à rapprocher.",
                        REF_PARTIE_DOUBLE,
                        False,
                    )
                )
        debut = z3.IntVal(_date_iso(profil.exercice_debut).toordinal(), contexte)
        fin = z3.IntVal(_date_iso(profil.exercice_fin).toordinal(), contexte)
        for x in lignes:
            regles += [
                _Regle(
                    z3.And(x.debit >= 0, x.credit >= 0),
                    f"Ligne {x.rang} : montant négatif interdit.",
                    REF_PARTIE_DOUBLE,
                    True,
                ),
                _Regle(
                    z3.Not(z3.And(x.debit > 0, x.credit > 0)),
                    f"Ligne {x.rang} : débit et crédit servis en même temps.",
                    REF_PARTIE_DOUBLE,
                    True,
                ),
                _Regle(
                    z3.Or(x.debit != 0, x.credit != 0),
                    f"Ligne {x.rang} : ligne sans montant, utilité à confirmer.",
                    REF_FEC,
                    False,
                ),
                _Regle(
                    z3.And(debut <= x.quantieme, x.quantieme <= fin),
                    f"Ligne {x.rang} : date {x.jour} hors exercice "
                    f"[{profil.exercice_debut}, {profil.exercice_fin}].",
                    REF_EXERCICE,
                    True,
                ),
            ]
        return regles

    @staticmethod
    def _regles_tva(
        profil: ProfilDossierClient, lignes: Sequence[_Ligne], fait: Callable[[str, bool], z3.BoolRef]
    ) -> list[_Regle]:
        franchise = fait("franchise", profil.regime_tva is RegimeTva.FRANCHISE_BASE_293B)
        exonere = fait("exonere", profil.regime_tva is RegimeTva.EXONERE)
        encaissements = fait("encaissements", profil.regime_tva is RegimeTva.REEL_NORMAL_ENCAISSEMENTS)
        simplifie = fait("simplifie", profil.regime_tva is RegimeTva.REEL_SIMPLIFIE)
        btp = profil.secteur is SecteurSpecifique.BTP_AUTOLIQUIDATION
        regles = []
        for x in lignes:
            collectee = fait(f"tva_collectee_{x.rang}", x.compte.startswith("4457"))
            autre_tva = fait(f"tva_autre_{x.rang}", x.compte.startswith(("4452", "4456", "4458")))
            taux_connu = fait(f"taux_connu_{x.rang}", x.taux_lu is None or x.taux_lu in TAUX_TVA_CONNUS)
            nature_connue = fait(f"nature_connue_{x.rang}", x.nature in NATURES_CONNUES)
            # La sous-traitance autoliquidée ne donne lieu à aucune TVA chez le prestataire.
            prestation = fait(
                f"prestation_{x.rang}",
                x.nature in {PRESTATION, PRESTATION_ENCAISSEE}
                or (x.compte.startswith(("704", "705", "706")) and not (btp and x.nature == SOUS_TRAITANCE_BTP)),
            )
            encaissee = fait(
                f"encaissee_{x.rang}", x.nature == PRESTATION_ENCAISSEE or _mentionne_encaissement(x.libelle)
            )
            regles += [
                _Regle(
                    z3.Implies(franchise, z3.And(z3.Not(collectee), x.taux == 0)),
                    f"Ligne {x.rang} : TVA interdite en franchise en base (compte {x.compte}).",
                    REF_FRANCHISE,
                    True,
                ),
                _Regle(
                    z3.Not(z3.And(franchise, autre_tva)),
                    f"Ligne {x.rang} : compte de TVA {x.compte} en franchise en base, aucune déduction permise.",
                    REF_FRANCHISE_DEDUCTION,
                    False,
                ),
                _Regle(
                    z3.Implies(exonere, z3.And(z3.Not(collectee), x.taux == 0)),
                    f"Ligne {x.rang} : TVA sur un dossier exonéré, périmètre de l'exonération à confirmer.",
                    REF_TVA_FACTUREE,
                    False,
                ),
                _Regle(
                    z3.Implies(z3.And(encaissements, prestation), encaissee),
                    f"Ligne {x.rang} : prestation aux encaissements sans mention d'encaissement effectif.",
                    REF_ENCAISSEMENTS,
                    False,
                ),
                _Regle(
                    z3.Implies(simplifie, x.quantieme < BASCULE_2027.toordinal()),
                    f"Ligne {x.rang} : régime simplifié de TVA supprimé au 2027-01-01, régime à confirmer.",
                    REF_FIN_SIMPLIFIE,
                    False,
                ),
                _Regle(
                    taux_connu,
                    f"Ligne {x.rang} : taux de TVA inconnu en droit français (attendu en %, ex. 20).",
                    REF_TAUX,
                    False,
                ),
                _Regle(
                    nature_connue,
                    f"Ligne {x.rang} : nature d'opération inconnue ({x.nature or 'vide'}).",
                    REF_FEC,
                    False,
                ),
            ]
        return regles

    @staticmethod
    def _regles_sectorielles(
        profil: ProfilDossierClient, lignes: Sequence[_Ligne], fait: Callable[[str, bool], z3.BoolRef]
    ) -> list[_Regle]:
        btp = fait("secteur_btp", profil.secteur is SecteurSpecifique.BTP_AUTOLIQUIDATION)
        sci_ir = fait("sci_ir", profil.forme_juridique is FormeJuridique.SCI_IR)
        taux_mixtes = fait(
            "restauration_assujettie",
            profil.secteur is SecteurSpecifique.RESTAURATION_TAUX_MIXTES
            and profil.regime_tva not in {RegimeTva.FRANCHISE_BASE_293B, RegimeTva.EXONERE},
        )
        zero = z3.IntVal(0, btp.ctx)

        def solde(prefixes: tuple[str, ...], source: Sequence[_Ligne]) -> z3.ArithRef:
            """TVA nette due (crédit - débit) sur les comptes visés."""
            return z3.Sum([zero] + [x.credit - x.debit for x in source if x.compte.startswith(prefixes)])

        regles = []
        groupes = defaultdict(list)
        for x in lignes:
            groupes[x.journal, x.jour].append(x)
            sous_traitance = fait(f"sous_traitance_{x.rang}", x.nature == SOUS_TRAITANCE_BTP)
            dotation = fait(f"dotation_corporelle_{x.rang}", x.compte.startswith("68112"))
            vente_sans_taux = fait(f"vente_sans_taux_{x.rang}", x.compte.startswith("70") and x.taux_lu is None)
            regles += [
                _Regle(
                    z3.Implies(sous_traitance, btp),
                    f"Ligne {x.rang} : sous-traitance BTP hors du secteur déclaré au profil.",
                    REF_AUTOLIQUIDATION,
                    False,
                ),
                _Regle(
                    z3.Not(z3.And(sci_ir, dotation)),
                    f"Ligne {x.rang} : amortissement ({x.compte}) en SCI à l'IR, régime IR ou IS à confirmer.",
                    REF_SCI,
                    False,
                ),
                _Regle(
                    z3.Not(z3.And(taux_mixtes, vente_sans_taux)),
                    f"Ligne {x.rang} : vente de restauration sans taux, ventilation 5,5 / 10 / 20 % à préciser.",
                    REF_RESTAURATION,
                    False,
                ),
            ]

        for (journal, jour), groupe in groupes.items():
            operation = [x for x in groupe if x.nature == SOUS_TRAITANCE_BTP]
            if not operation:
                continue
            due, deduite = solde(("4452", "4457", "4458"), operation), -solde(("4456",), operation)
            sans_tva = z3.And(
                [x.taux == 0 for x in operation]
                + [z3.And(x.debit == 0, x.credit == 0) for x in operation if x.est_tva]
            )
            # Chez le preneur, l'autoliquidation se lit comme une TVA due égale à la TVA déduite.
            autoliquidee = z3.And(due == deduite, due != 0)
            rangs = ", ".join(str(x.rang) for x in operation)
            regles.append(
                _Regle(
                    z3.Implies(btp, z3.Or(sans_tva, autoliquidee)),
                    f"Lignes {rangs} : TVA facturée sur sous-traitance BTP au lieu de l'autoliquidation.",
                    REF_AUTOLIQUIDATION,
                    True,
                )
            )
            detachees = [x for x in groupe if x.nature != SOUS_TRAITANCE_BTP and x.est_tva]
            if detachees:
                regles.append(
                    _Regle(
                        z3.Implies(btp, solde(("445",), detachees) == 0),
                        f"Journal {journal} du {jour} : TVA non rattachée à côté d'une sous-traitance BTP.",
                        REF_AUTOLIQUIDATION,
                        False,
                    )
                )
        return regles

    @staticmethod
    def _regles_sociales(
        profil: ProfilDossierClient, lignes: Sequence[_Ligne], fait: Callable[[str, bool], z3.BoolRef]
    ) -> list[_Regle]:
        statut, forme = profil.statut_dirigeant, profil.forme_juridique
        idcc = fait("idcc_renseignee", _idcc_valide(profil.idcc_convention))
        tns = fait("tns", statut is StatutDirigeant.TNS_GERANT_MAJORITAIRE)
        assimile = fait("assimile_salarie", statut is StatutDirigeant.ASSIMILE_SALARIE)
        non_remunere = fait("gerant_non_remunere", statut is StatutDirigeant.GERANT_NON_REMUNERE)
        par_actions = fait("societe_par_actions", forme in {FormeJuridique.SAS, FormeJuridique.SASU})
        individuelle = fait("entreprise_individuelle", forme in {FormeJuridique.EI_BNC, FormeJuridique.EI_BIC})
        regles = [
            _Regle(
                z3.Not(z3.And(par_actions, tns)),
                f"Profil : statut TNS incompatible avec une {forme.value} (président assimilé salarié).",
                REF_DIRIGEANT,
                False,
            ),
            _Regle(
                z3.Not(z3.And(individuelle, assimile)),
                "Profil : un entrepreneur individuel n'est pas assimilé salarié.",
                REF_DIRIGEANT,
                False,
            ),
        ]

        def vise_dirigeant(x: _Ligne) -> bool:
            mots = r"\b(gerant|gerante|gerance|dirigeant|dirigeante|president|presidente)\b"
            return x.nature == REMUNERATION_DIRIGEANT or bool(re.search(mots, _sans_accent(x.libelle)))

        # Des cotisations salariales ne sont normales chez un TNS que si le lot paie aussi un salarié.
        paie_salarie = fait(
            "paie_salarie", any(x.compte.startswith("641") and not vise_dirigeant(x) for x in lignes)
        )
        for x in lignes:
            remuneration = x.compte.startswith(("641", "644"))
            # Seule la nature explicite dispense d'IDCC : un libellé qui cite le gérant ne suffit pas.
            salaire = fait(f"salaire_{x.rang}", remuneration and x.nature != REMUNERATION_DIRIGEANT)
            dirigeant = fait(f"dirigeant_{x.rang}", vise_dirigeant(x))
            paie_dirigeant = fait(f"paie_dirigeant_{x.rang}", remuneration and vise_dirigeant(x))
            cotisation_salariee = fait(f"cotisation_salariee_{x.rang}", x.compte.startswith("645"))
            cotisation_tns = fait(f"cotisation_tns_{x.rang}", x.compte.startswith("646"))
            regles += [
                _Regle(
                    z3.Implies(salaire, idcc),
                    f"Ligne {x.rang} : rémunération ({x.compte}) sans convention collective IDCC valide.",
                    REF_IDCC,
                    False,
                ),
                _Regle(
                    z3.Implies(z3.And(tns, cotisation_salariee), z3.And(paie_salarie, z3.Not(dirigeant))),
                    f"Ligne {x.rang} : cotisations salariées ({x.compte}) pour un gérant majoritaire TNS.",
                    REF_DIRIGEANT,
                    False,
                ),
                _Regle(
                    z3.Not(z3.And(assimile, cotisation_tns)),
                    f"Ligne {x.rang} : cotisations d'exploitant ({x.compte}) pour un assimilé salarié.",
                    REF_DIRIGEANT,
                    False,
                ),
                _Regle(
                    z3.Not(z3.And(non_remunere, paie_dirigeant)),
                    f"Ligne {x.rang} : rémunération d'un gérant déclaré non rémunéré.",
                    REF_DIRIGEANT,
                    False,
                ),
            ]
        return regles

    # ----------------------------------------------------------------------- preuve et sceau

    @staticmethod
    def _prouver(solveur: z3.Solver, regles: Sequence[_Regle]) -> tuple[list[_Regle], bool]:
        """Règles violées, et vrai si Z3 prouve toutes les règles ensemble.

        Les faits fixent chaque inconnue : leur modèle est unique, l'évaluer suffit à désigner toutes les
        violations, là où un noyau d'insatisfiabilité n'en montrerait qu'une.
        """
        if solveur.check() != z3.sat:
            return [], False
        modele = solveur.model()
        violees = [r for r in regles if not z3.is_true(modele.eval(r.formule, model_completion=True))]
        solveur.add([r.formule for r in regles])
        return violees, solveur.check() == z3.sat and not violees

    def _resultat(
        self,
        profil: ProfilDossierClient,
        lignes: Sequence[LigneEcritureFec],
        statut: str,
        anomalies: list[str],
        references: list[str],
    ) -> ResultatAuditEcritureZ3:
        uniques = list(dict.fromkeys([REF_PARTIE_DOUBLE, *references]))
        resultat = ResultatAuditEcritureZ3(statut == PRET, statut, anomalies, uniques, "")
        resultat.empreinte_sha256 = self._empreinte(profil, lignes, resultat)
        return resultat

    @staticmethod
    def _empreinte(
        profil: ProfilDossierClient, lignes: Sequence[LigneEcritureFec], resultat: ResultatAuditEcritureZ3
    ) -> str:
        def canonique(valeur: object) -> object:
            if isinstance(valeur, Enum):
                return valeur.value
            if isinstance(valeur, (int, float, Decimal)) and not isinstance(valeur, bool):
                nombre = _nombre(valeur)
                return repr(valeur) if nombre is None else str(nombre)  # 20 et 20.0 : même empreinte
            return valeur if valeur is None or isinstance(valeur, (str, bool)) else repr(valeur)

        contenu = {
            "version": VERSION,
            "profil": {k: canonique(v) for k, v in vars(profil).items()},
            "lignes": [{k: canonique(v) for k, v in vars(ligne).items()} for ligne in lignes],
            "valide_z3": resultat.valide_z3,
            "statut": resultat.statut,
            "anomalies": resultat.anomalies,
            "references": resultat.references_normatives,
        }
        texte = json.dumps(contenu, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(texte.encode("ascii")).hexdigest()
