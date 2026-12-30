"""Pré-révision comptable : cadrage de la TVA collectée (CA3) sous Z3 et contrôle des cycles (étape 124).

Le moteur prépare le dossier de travail de l'expert-comptable ; il ne corrige ni ne déclare rien.

Conventions :

* un solde de balance vaut débit moins crédit : positif s'il est débiteur, négatif s'il est créditeur ;
* les montants sont ramenés au centime entier, et un montant illisible lève ``ValueError`` au lieu d'être ignoré ;
* un taux s'écrit en fraction (``0.055``) ou en pourcentage (``5.5``) : les taux légaux ne se recouvrent pas ;
* la TVA nette part de la TVA collectée *comptabilisée* : si le cadrage échoue, elle est à revoir elle aussi.

Limites assumées :

* un doublon est *probable*, jamais prouvé : un abonnement hebdomadaire ou une facture scindée en deux échéances
  égales est signalé aussi. Sans champ ``fournisseur``, le rapprochement se fait sur le seul compte 401 ;
* le SHA-256 scelle l'intégrité de la note. Ce n'est pas une signature électronique : il n'identifie personne.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from fractions import Fraction

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 10_000
FENETRE_DOUBLON_JOURS = 7
MONTANT_MAX = 10**12  # au-delà, un flottant ne distingue plus sûrement deux centimes voisins
BRUIT_CENTIME = Fraction(1, 10)  # en centimes : absorbe 0.1 + 0.2, pas un tiers de centime

CRITIQUE = "CRITIQUE"
ATTENTION = "ATTENTION"
INFO = "INFO"
SEVERITES = (CRITIQUE, ATTENTION, INFO)

STATUT_BLOQUANT = "ANOMALIES_CRITIQUES"
STATUT_A_REVOIR = "POINTS_A_REVOIR"
STATUT_INCOMPLET = "CONTROLE_INCOMPLET"
STATUT_SAIN = "AUCUNE_ANOMALIE_DETECTEE"

ATTENTE_NON_SOLDE = "ATTENTE_471_NON_SOLDE"
CAISSE_CREDITRICE = "CAISSE_53_CREDITRICE"
BANQUE_CREDITRICE = "BANQUE_512_CREDITRICE"
DOUBLON_FOURNISSEUR = "DOUBLON_FACTURE_FOURNISSEUR"
ECART_TVA = "ECART_TVA_COLLECTEE"
BALANCE_INCOMPLETE = "COMPTE_ABSENT_DE_LA_BALANCE"
NON_REALISE = "CONTROLE_NON_REALISE"

# Taux légaux (%) : métropole, puis Corse et outre-mer.
TAUX_TVA_POURCENT = frozenset(
    Fraction(t) for t in ("0", "2.1", "5.5", "10", "20", "0.9", "13", "1.05", "1.75", "8.5")
)


@dataclass(frozen=True)
class AnomalieRevision:
    code_controle: str
    severite: str
    compte_concerne: str
    montant_ecart_eur: float
    description: str
    action_recommandee: str


@dataclass(frozen=True)
class SyntheseTvaCa3:
    base_ht_soumise_eur: float  # bases à taux non nul ; le CA à 0 % n'est pas soumis
    tva_collectee_theorique_eur: float
    tva_collectee_comptabilisee_eur: float
    tva_deductible_eur: float
    tva_nette_a_payer_ou_credit_eur: float  # négative : crédit de TVA
    coherence_z3_valide: bool
    ecart_tva_eur: float  # comptabilisée moins théorique


@dataclass(frozen=True)
class _Ecriture:
    jour: date
    compte: str
    fournisseur: str
    piece: str
    libelle: str
    net_crediteur: int  # crédit moins débit, en centimes


def _decimal(valeur: object, nom: str) -> Decimal:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, str, Decimal)):
        raise ValueError(f"{nom} : nombre attendu, reçu {valeur!r}")  # noqa: TRY004 (une seule exception pour l'appelant)
    try:
        nombre = Decimal(str(valeur).strip().replace(",", "."))
    except InvalidOperation:
        raise ValueError(f"{nom} : nombre illisible {valeur!r}") from None
    if not nombre.is_finite() or abs(nombre) > MONTANT_MAX:
        raise ValueError(f"{nom} : nombre hors limites {valeur!r}")
    return nombre


def _centimes(valeur: object, nom: str) -> int:
    exact = Fraction(_decimal(valeur, nom)) * 100
    entier = round(exact)
    if abs(exact - entier) > BRUIT_CENTIME:
        raise ValueError(f"{nom} : {valeur!r} n'est pas un montant au centime")
    return entier


def _taux(valeur: object) -> Fraction:
    lu = Fraction(round(_decimal(valeur, "taux de TVA"), 8))
    if lu * 100 in TAUX_TVA_POURCENT:
        return lu
    if lu in TAUX_TVA_POURCENT:
        return lu / 100
    raise ValueError(f"taux de TVA inconnu : {valeur!r}")


def _jour(valeur: object) -> date:
    if isinstance(valeur, datetime):
        return valeur.date()
    if isinstance(valeur, date):
        return valeur
    texte = str(valeur).strip()
    for forme in ("%Y-%m-%d", "%Y%m%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(texte, forme).date()
        except ValueError:
            continue
    raise ValueError(f"date illisible : {valeur!r}")


def _ligne_unique(valeur: object) -> str:
    """Une seule ligne : un libellé ne doit pas pouvoir ajouter une fausse rubrique à la note."""
    return "" if valeur is None else " ".join(str(valeur).split())


def _euros(montant: float) -> str:
    return f"{montant:,.2f}".replace(",", " ").replace(".", ",") + " EUR"


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


class ControleurRevisionCabinetZ3:
    """Cadre la TVA collectée et révise les cycles trésorerie, fournisseurs et comptes d'attente."""

    def __init__(self, delai_ms: int = DELAI_Z3_MS) -> None:
        self.delai_ms = delai_ms

    # -- TVA ---------------------------------------------------------------------------------------------------

    def controler_coherence_tva_ca3(
        self,
        ca_ht_par_taux: dict[float, float],
        tva_collectee_comptabilisee: float,
        tva_deductible: float,
        tolerance_eur: float = 1.0,
    ) -> SyntheseTvaCa3:
        """Prouve que ``sum(base * taux)``, arrondi au centime, égale la TVA comptabilisée à la tolérance près."""
        bases: dict[Fraction, int] = {}
        for cle, montant in ca_ht_par_taux.items():
            taux = _taux(cle)
            if taux in bases:
                raise ValueError(f"taux de TVA fourni deux fois : {cle!r}")
            bases[taux] = _centimes(montant, f"base HT au taux {cle!r}")
        collectee = _centimes(tva_collectee_comptabilisee, "TVA collectée")
        deductible = _centimes(tva_deductible, "TVA déductible")
        if deductible < 0:
            raise ValueError("TVA déductible : montant positif attendu (solde débiteur du compte 4456)")
        tolerance = Fraction(_decimal(tolerance_eur, "tolérance")) * 100
        if tolerance < 0:
            raise ValueError("tolérance : valeur positive ou nulle attendue")

        exacte = sum((base * taux for taux, base in bases.items()), Fraction(0))
        theorique = (exacte + Fraction(1, 2)).__floor__()
        return SyntheseTvaCa3(
            base_ht_soumise_eur=sum(base for taux, base in bases.items() if taux) / 100,
            tva_collectee_theorique_eur=theorique / 100,
            tva_collectee_comptabilisee_eur=collectee / 100,
            tva_deductible_eur=deductible / 100,
            tva_nette_a_payer_ou_credit_eur=(collectee - deductible) / 100,
            coherence_z3_valide=self._prouver_cadrage(bases, theorique, collectee, tolerance),
            ecart_tva_eur=(collectee - theorique) / 100,
        )

    def _prouver_cadrage(
        self, bases: Mapping[Fraction, int], theorique: int, collectee: int, tolerance: Fraction
    ) -> bool:
        """Vrai si la négation du cadrage est insatisfiable. Un ``unknown`` de Z3 n'est pas une preuve."""
        contexte = z3.Context()  # un contexte par appel : Z3 n'est pas sûr entre fils sur un contexte partagé
        solveur = z3.Solver(ctx=contexte)
        solveur.set("timeout", self.delai_ms)

        def reel(valeur: Fraction | int) -> z3.ArithRef:
            return z3.RealVal(str(Fraction(valeur)), contexte)

        termes = []
        for rang, (taux, base) in enumerate(bases.items()):
            variable = z3.Real(f"base_{rang}", contexte)
            solveur.add(variable == reel(base))
            termes.append(variable * reel(taux))
        somme = z3.Sum(termes) if termes else reel(0)
        tva = z3.Int("tva_theorique", contexte)
        comptabilisee = z3.Real("tva_comptabilisee", contexte)
        solveur.add(comptabilisee == reel(collectee))
        solveur.add(z3.ToReal(tva) <= somme + reel(Fraction(1, 2)))  # arrondi au centime, demi vers le haut
        solveur.add(somme + reel(Fraction(1, 2)) < z3.ToReal(tva) + reel(1))
        ecart = comptabilisee - z3.ToReal(tva)
        cadrage = z3.And(
            z3.ToReal(tva) == reel(theorique), ecart <= reel(tolerance), -ecart <= reel(tolerance)
        )
        solveur.add(z3.Not(cadrage))
        return solveur.check() == z3.unsat

    # -- Cycles ------------------------------------------------------------------------------------------------

    def reviser_cycle_comptable(
        self,
        ecritures: list[dict],
        balance_comptes: dict[str, float],
        synthese_tva: SyntheseTvaCa3 | None = None,
    ) -> dict:
        """Révise les cycles et rend le dossier de travail, note de synthèse scellée comprise.

        Écriture : ``date``, ``compte``, ``debit`` et/ou ``credit`` ; ``fournisseur``, ``piece`` et ``libelle``
        sont facultatifs. ``synthese_tva`` joint le cadrage CA3 à la note.
        """
        lignes = sorted(
            (self._lire_ecriture(rang, brute) for rang, brute in enumerate(ecritures, 1)),
            key=lambda e: (e.jour, e.compte, e.fournisseur, e.piece, e.libelle, e.net_crediteur),
        )
        balance = self._lire_balance(balance_comptes)
        anomalies = [
            *self._controler_soldes(balance),
            *self._controler_presence(lignes, balance),
            *self._chercher_doublons(lignes),
            *self._controler_tva(synthese_tva),
            *self._controler_donnees(lignes, balance),
        ]
        anomalies.sort(
            key=lambda a: (SEVERITES.index(a.severite), a.code_controle, a.compte_concerne, a.description)
        )
        compte = {s: sum(a.severite == s for a in anomalies) for s in SEVERITES}
        if compte[CRITIQUE]:
            statut = STATUT_BLOQUANT
        elif compte[ATTENTION]:
            statut = STATUT_A_REVOIR
        else:
            statut = STATUT_INCOMPLET if compte[INFO] else STATUT_SAIN
        dossier = {
            "version": VERSION,
            "statut": statut,
            "periode": [lignes[0].jour.isoformat(), lignes[-1].jour.isoformat()] if lignes else [],
            "nombre_ecritures": len(lignes),
            "nombre_comptes": len(balance),
            "nombre_par_severite": compte,
            "anomalies": anomalies,
            "synthese_tva": synthese_tva,
            "empreinte_donnees": self._empreinte_donnees(lignes, balance),
        }
        corps = self._rediger(dossier)
        dossier["empreinte_sha256"] = _sha256(corps)
        dossier["note_synthese"] = self._sceller(corps)
        return dossier

    def verifier_empreinte(
        self,
        dossier: Mapping,
        ecritures: list[dict] | None = None,
        balance_comptes: dict[str, float] | None = None,
    ) -> bool:
        """Vrai si la note, l'empreinte et les champs concordent, et si les données fournies sont celles révisées."""
        try:
            corps = self._rediger(dossier)
            if dossier["empreinte_sha256"] != _sha256(corps) or dossier["note_synthese"] != self._sceller(corps):
                return False
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            return False
        if ecritures is None and balance_comptes is None:
            return True
        if ecritures is None or balance_comptes is None:
            raise ValueError("fournir les écritures et la balance ensemble")
        lignes = [self._lire_ecriture(rang, brute) for rang, brute in enumerate(ecritures, 1)]
        return dossier["empreinte_donnees"] == self._empreinte_donnees(lignes, self._lire_balance(balance_comptes))

    # -- Lecture -----------------------------------------------------------------------------------------------

    @staticmethod
    def _lire_ecriture(rang: int, brute: Mapping) -> _Ecriture:
        nom = f"écriture {rang}"
        compte = _ligne_unique(brute.get("compte"))
        if not compte:
            raise ValueError(f"{nom} : compte absent")
        if brute.get("debit") is None and brute.get("credit") is None:
            raise ValueError(f"{nom} : ni débit ni crédit")
        debit, credit = (
            0 if brute.get(sens) is None else _centimes(brute[sens], f"{nom}, {sens}") for sens in ("debit", "credit")
        )
        try:
            jour = _jour(brute.get("date"))
        except ValueError as erreur:
            raise ValueError(f"{nom} : {erreur}") from None
        return _Ecriture(
            jour=jour,
            compte=compte,
            fournisseur=_ligne_unique(brute.get("fournisseur")),
            piece=_ligne_unique(brute.get("piece")),
            libelle=_ligne_unique(brute.get("libelle")),
            net_crediteur=credit - debit,
        )

    @staticmethod
    def _lire_balance(balance_comptes: Mapping[str, float]) -> dict[str, int]:
        balance: dict[str, int] = {}
        for cle, solde in balance_comptes.items():
            compte = _ligne_unique(cle)
            if not compte or compte in balance:
                raise ValueError(f"balance : compte vide ou en double {cle!r}")
            balance[compte] = _centimes(solde, f"solde du compte {compte}")
        return balance

    # -- Contrôles ---------------------------------------------------------------------------------------------

    @staticmethod
    def _controler_soldes(balance: Mapping[str, int]) -> list[AnomalieRevision]:
        anomalies = []
        for compte, solde in balance.items():
            montant = abs(solde) / 100
            if compte.startswith("471") and solde:
                sens = "débiteur" if solde > 0 else "créditeur"
                anomalies.append(AnomalieRevision(
                    ATTENTE_NON_SOLDE, CRITIQUE, compte, montant,
                    f"Compte d'attente {compte} non soldé : solde {sens} de {_euros(montant)}.",
                    "Identifier chaque opération en attente et la reclasser dans son compte définitif.",
                ))
            elif compte.startswith("53") and solde < 0:
                anomalies.append(AnomalieRevision(
                    CAISSE_CREDITRICE, CRITIQUE, compte, montant,
                    f"Caisse {compte} créditrice de {_euros(montant)} : une caisse ne peut pas être négative.",
                    "Rapprocher le brouillard de caisse ; rechercher une recette omise ou une dépense mal datée.",
                ))
            elif compte.startswith("512") and solde < 0:
                anomalies.append(AnomalieRevision(
                    BANQUE_CREDITRICE, ATTENTION, compte, montant,
                    f"Banque {compte} créditrice de {_euros(montant)} : découvert réel ou erreur de saisie.",
                    "Rapprocher du relevé bancaire ; si le découvert est réel, le présenter au passif.",
                ))
        return anomalies

    @staticmethod
    def _controler_presence(lignes: Sequence[_Ecriture], balance: Mapping[str, int]) -> list[AnomalieRevision]:
        """Un compte surveillé, mouvementé mais absent de la balance, échapperait sinon au contrôle des soldes."""
        nets: dict[str, int] = defaultdict(int)
        for ligne in lignes:
            if ligne.compte.startswith(("471", "512", "53")) and ligne.compte not in balance:
                nets[ligne.compte] += ligne.net_crediteur
        return [
            AnomalieRevision(
                BALANCE_INCOMPLETE, ATTENTION, compte, abs(net) / 100,
                f"Compte {compte} mouvementé pour un net de {_euros(abs(net) / 100)}, mais absent de la balance.",
                "Rééditer la balance complète, puis relancer la révision.",
            )
            for compte, net in nets.items() if net
        ]

    @staticmethod
    def _meme_fournisseur(a: _Ecriture, b: _Ecriture) -> bool:
        if a.fournisseur and b.fournisseur:
            return a.fournisseur.casefold() == b.fournisseur.casefold()
        return a.compte == b.compte

    def _chercher_doublons(self, lignes: Sequence[_Ecriture]) -> list[AnomalieRevision]:
        """Une anomalie par facture en trop : trois saisies identiques en donnent deux, pas trois."""
        par_montant: dict[int, list[_Ecriture]] = defaultdict(list)
        for ligne in lignes:  # déjà triées par date ; un règlement (débit) n'est pas une facture
            if ligne.compte.startswith("401") and ligne.net_crediteur > 0:
                par_montant[ligne.net_crediteur].append(ligne)
        anomalies = []
        for centimes, factures in par_montant.items():
            for rang, facture in enumerate(factures):
                for precedente in reversed(factures[:rang]):
                    jours = (facture.jour - precedente.jour).days
                    if jours > FENETRE_DOUBLON_JOURS:
                        break
                    if self._meme_fournisseur(facture, precedente):
                        anomalies.append(self._doublon(precedente, facture, centimes / 100, jours))
                        break
        return anomalies

    @staticmethod
    def _doublon(premiere: _Ecriture, seconde: _Ecriture, montant: float, jours: int) -> AnomalieRevision:
        def reperer(facture: _Ecriture) -> str:
            piece = f", pièce {facture.piece}" if facture.piece else ""
            return f"{facture.jour.isoformat()} ({facture.compte}{piece})"

        nom = seconde.fournisseur or premiere.fournisseur or f"compte {seconde.compte}"
        return AnomalieRevision(
            DOUBLON_FOURNISSEUR, ATTENTION, seconde.compte, montant,
            f"Doublon probable, {nom} : {_euros(montant)} le {reperer(premiere)} et le {reperer(seconde)}, "
            f"à {jours} jour(s) d'écart.",
            "Comparer les deux pièces ; si c'est la même facture, extourner la seconde et bloquer son règlement.",
        )

    @staticmethod
    def _controler_tva(synthese: SyntheseTvaCa3 | None) -> list[AnomalieRevision]:
        if synthese is None or synthese.coherence_z3_valide:
            return []
        montant = abs(synthese.ecart_tva_eur)
        sens = "supérieure" if synthese.ecart_tva_eur > 0 else "inférieure"
        return [AnomalieRevision(
            ECART_TVA, CRITIQUE, "4457", montant,
            f"TVA collectée comptabilisée {sens} de {_euros(montant)} à la TVA théorique : cadrage non prouvé.",
            "Rapprocher les comptes 70 et 4457 par taux avant de déposer la CA3.",
        )]

    @staticmethod
    def _controler_donnees(lignes: Sequence[_Ecriture], balance: Mapping[str, int]) -> list[AnomalieRevision]:
        absents = []
        if not lignes:
            absents.append(("401", "Aucune écriture fournie : les doublons fournisseurs n'ont pas été recherchés."))
        if not balance:
            absents.append(("471, 512, 53", "Balance vide : les soldes d'attente et de trésorerie n'ont pas été vus."))
        return [
            AnomalieRevision(NON_REALISE, INFO, compte, 0.0, texte, "Fournir les données, puis relancer la révision.")
            for compte, texte in absents
        ]

    # -- Note scellée ------------------------------------------------------------------------------------------

    @staticmethod
    def _empreinte_donnees(lignes: Sequence[_Ecriture], balance: Mapping[str, int]) -> str:
        """Empreinte indépendante de l'ordre des écritures et des comptes."""
        rangees = sorted(
            [e.jour.isoformat(), e.compte, e.fournisseur, e.piece, e.libelle, e.net_crediteur] for e in lignes
        )
        return _sha256(json.dumps([rangees, sorted(balance.items())], ensure_ascii=True, separators=(",", ":")))

    @staticmethod
    def _sceller(corps: str) -> str:
        return f"{corps}Empreinte SHA-256 du texte ci-dessus : {_sha256(corps)}\n"

    @staticmethod
    def _rediger(dossier: Mapping) -> str:
        """Corps de la note, tiré des seuls champs du dossier : toute retouche d'un champ change l'empreinte."""
        periode = " au ".join(dossier["periode"]) or "non déterminée"
        texte = [
            f"NOTE DE SYNTHÈSE DE PRÉ-RÉVISION (moteur {dossier['version']})",
            f"Statut : {dossier['statut']}",
            f"Période des écritures : {periode}",
            f"Périmètre : {dossier['nombre_ecritures']} écriture(s), {dossier['nombre_comptes']} compte(s)",
            "Anomalies : " + ", ".join(f"{dossier['nombre_par_severite'][s]} {s}" for s in SEVERITES),
            f"Empreinte des données révisées : {dossier['empreinte_donnees']}",
            "",
            "1. Cadrage TVA CA3",
        ]
        tva = dossier["synthese_tva"]
        if tva is None:
            texte.append("Non joint à cette révision.")
        else:
            nette = tva.tva_nette_a_payer_ou_credit_eur
            texte += [
                f"Base HT soumise : {_euros(tva.base_ht_soumise_eur)}",
                f"TVA collectée théorique : {_euros(tva.tva_collectee_theorique_eur)}",
                f"TVA collectée comptabilisée : {_euros(tva.tva_collectee_comptabilisee_eur)}",
                f"Écart : {_euros(tva.ecart_tva_eur)}",
                f"TVA déductible : {_euros(tva.tva_deductible_eur)}",
                f"{'Crédit de TVA' if nette < 0 else 'TVA nette à payer'} : {_euros(abs(nette))}",
                f"Cohérence prouvée par Z3 : {'oui' if tva.coherence_z3_valide else 'non'}",
            ]
        texte += ["", "2. Points relevés"]
        for rang, a in enumerate(dossier["anomalies"], 1):
            texte += [
                f"{rang}. [{a.severite}] {a.code_controle}, compte {a.compte_concerne}, {_euros(a.montant_ecart_eur)}",
                f"   Constat : {a.description}",
                f"   Action : {a.action_recommandee}",
            ]
        if not dossier["anomalies"]:
            texte.append("Aucune anomalie détectée par les contrôles automatisés.")
        texte += ["", "Pré-révision automatisée, à valider par l'expert-comptable.", ""]
        return "\n".join(texte)
