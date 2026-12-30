"""Fichier des écritures comptables (FEC) généré puis certifié par Z3 (étape 126, article A. 47 A-1 du LPF).

``generer_fec_certifie`` met les lignes en forme, écrit le fichier en mémoire, **relit les octets produits** et prouve
la conformité sur cette relecture : l'empreinte SHA-256 du certificat désigne donc exactement ce qui a été prouvé.
``valider_ecriture_fec_z3`` applique les mêmes contrôles à des lignes déjà constituées, dans l'ordre fourni.

Chaque preuve est une réfutation : Z3 cherche un contre-exemple sur des centimes et des dates entiers, et seul
``unsat`` vaut preuve. Un délai dépassé donne une violation, jamais un accord. Python localise les fautes de son côté ;
si les deux avis divergent, le fichier est refusé (``PREUVE_Z3_INCOHERENTE``).

Règles retenues (LPF, art. A. 47 A-1 ; BOI-CF-IOR-60-40-20) :

* fichier à plat, noms des champs en première ligne, tabulation, codage ISO 8859-15, dates AAAAMMJJ ;
* montants signés, virgule décimale, aucun séparateur de milliers ;
* numérotation croissante et sans rupture, unique (``numerotation="fichier"``) ou propre à chaque journal
  (``"journal"``) ; un préfixe constant est admis (``AN0001``) ;
* écritures classées par date de validation : le générateur les trie, le validateur l'exige.

Limites assumées :

* La preuve porte sur la forme et l'arithmétique, pas sur la sincérité des écritures ni sur le bon choix des comptes.
* La lecture des textes (découpage, conversion en entiers) est faite par Python ; Z3 raisonne sur son résultat.
* Une séquence peut commencer à un autre numéro que 1. Une première écriture absente ne se voit donc que si
  ``premier_numero`` est fourni ; le certificat affiche toujours les bornes de chaque séquence.
* Les lignes d'une écriture doivent se suivre : un numéro qui revient plus loin est traité comme un doublon.
* Ce certificat ne remplace pas le contrôle par l'outil Test Compta Demat de la DGFiP.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import date
from decimal import Decimal
from itertools import groupby, pairwise
from pathlib import Path

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 30_000
SEPARATEUR = "\t"
FIN_LIGNE = "\r\n"
ENCODAGE = "iso-8859-15"
NUMEROTATIONS = ("fichier", "journal")

FEC_CONFORME = "FEC_CONFORME_DGFIP"
FEC_NON_CONFORME = "FEC_NON_CONFORME"
PROUVE, REFUTE, INDETERMINE, NON_EVALUE = "PROUVE", "REFUTE", "INDETERMINE", "NON_EVALUE"

COLONNES_FEC = (
    "JournalCode",
    "JournalLib",
    "EcritureNum",
    "EcritureDate",
    "CompteNum",
    "CompteLib",
    "CompAuxNum",
    "CompAuxLib",
    "PieceRef",
    "PieceDate",
    "EcritureLib",
    "Debit",
    "Credit",
    "EcritureLet",
    "DateLet",
    "ValidDate",
    "Montantdevise",
    "Idevise",
)
# Les autres colonnes doivent exister, mais restent à blanc si elles ne sont pas utilisées.
COLONNES_FACULTATIVES = ("CompAuxNum", "CompAuxLib", "EcritureLet", "DateLet", "Montantdevise", "Idevise")
COLONNES_OBLIGATOIRES = tuple(c for c in COLONNES_FEC if c not in COLONNES_FACULTATIVES)
COLONNES_DATE = ("EcritureDate", "PieceDate", "DateLet", "ValidDate")
COLONNES_MONTANT = ("Debit", "Credit", "Montantdevise")
PAIRES_FACULTATIVES = (("CompAuxNum", "CompAuxLib"), ("EcritureLet", "DateLet"), ("Montantdevise", "Idevise"))

_MONTANT_EUR = re.compile(r"([+-]?)([0-9]+)(?:,([0-9]{1,2}))?")
_MONTANT_DEVISE = re.compile(r"[+-]?[0-9]+(?:,[0-9]+)?")
_DATE = re.compile(r"[0-9]{8}")
_NUMERO = re.compile(r"(.*?)([0-9]+)")
_COMPTE = re.compile(r"[1-8][0-9]{2}.*")
_SIREN = re.compile(r"[0-9]{9}")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class Violation:
    """Écart constaté. ``ligne`` est le rang (dès 1, hors en-tête) de la ligne fournie par l'appelant."""

    code: str
    message: str
    ligne: int | None = None
    ecriture: str | None = None
    champ: str | None = None


@dataclass(frozen=True)
class RapportFEC:
    """Résultat des contrôles. Les avertissements signalent une anomalie probable sans refuser le fichier."""

    verdict: str
    violations: tuple[Violation, ...]
    avertissements: tuple[Violation, ...]
    preuves_z3: dict[str, str]
    nb_lignes: int
    nb_ecritures: int
    total_debit_centimes: int | None
    total_credit_centimes: int | None
    sequences: dict[str, tuple[int, int]] = field(default_factory=dict)

    @property
    def conforme(self) -> bool:
        return self.verdict == FEC_CONFORME


@dataclass(frozen=True)
class FECCertifie:
    """Fichier et certificat. ``contenu`` vaut ``None`` dès qu'une violation existe : rien de douteux n'est livré."""

    nom_fichier: str | None
    contenu: bytes | None
    rapport: RapportFEC
    certificat: dict

    @property
    def conforme(self) -> bool:
        return self.rapport.conforme

    def ecrire(self, dossier: str | Path) -> Path:
        """Écrit les octets certifiés, sans conversion de fin de ligne. Refuse un fichier non conforme."""
        if self.contenu is None or self.nom_fichier is None:
            raise ValueError("FEC non conforme : aucun fichier à écrire")
        chemin = Path(dossier) / self.nom_fichier
        chemin.write_bytes(self.contenu)
        return chemin


class _Prouveur:
    """Réfutations Z3 dans un contexte privé (Z3 n'est pas sûr entre fils sur un contexte partagé)."""

    def __init__(self) -> None:
        self.ctx = z3.Context()
        self.solveur = z3.Solver(ctx=self.ctx)
        self.solveur.set("timeout", DELAI_Z3_MS)
        self.statuts: dict[str, str] = {}
        self.violations: list[Violation] = []

    def entiers(self, prefixe: str, valeurs: Iterable[int]) -> tuple[list, list]:
        """Une inconnue par valeur, et les faits qui la fixent."""
        inconnues, faits = [], []
        for i, valeur in enumerate(valeurs):
            inconnue = z3.Int(f"{prefixe}{i}", self.ctx)
            inconnues.append(inconnue)
            faits.append(inconnue == valeur)
        return inconnues, faits

    def ou(self, clauses: list) -> z3.BoolRef:
        return z3.Or(*clauses) if clauses else z3.BoolVal(False, self.ctx)

    def contre_exemple(self, faits: list, negation: z3.BoolRef) -> z3.CheckSatResult:
        self.solveur.push()
        try:
            self.solveur.add(*faits, negation)
            return self.solveur.check()
        finally:
            self.solveur.pop()

    def conclure(self, nom: str, resultats: Sequence, *, faute_python: bool, complet: bool = True) -> None:
        """Fixe le statut d'une propriété et confronte l'avis de Z3 à celui de Python."""
        refute = z3.sat in resultats
        if refute:
            self.statuts[nom] = REFUTE
        elif z3.unknown in resultats:
            self.statuts[nom] = INDETERMINE
            self.violations.append(Violation("PREUVE_Z3_INDETERMINEE", f"{nom} : Z3 n'a pas conclu dans le délai"))
            return
        else:
            self.statuts[nom] = PROUVE if complet else NON_EVALUE
        if refute != faute_python:
            self.violations.append(Violation("PREUVE_Z3_INCOHERENTE", f"{nom} : Z3 et Python sont en désaccord"))


# --- Mise en forme et lecture ------------------------------------------------------------------------------------


def _formater_centimes(centimes: int) -> str:
    entier, reste = divmod(abs(centimes), 100)
    return f"{'-' if centimes < 0 else ''}{entier},{reste:02d}"


def _lire_centimes(texte: str) -> int | None:
    m = _MONTANT_EUR.fullmatch(texte)
    if m is None:
        return None
    centimes = int(m[2]) * 100 + int((m[3] or "").ljust(2, "0"))
    return -centimes if m[1] == "-" else centimes


def _lire_date(texte: str) -> date | None:
    if _DATE.fullmatch(texte) is None:
        return None
    try:
        return date(int(texte[:4]), int(texte[4:6]), int(texte[6:]))
    except ValueError:
        return None


def _en_texte(colonne: str, valeur: object) -> str | None:
    """Valeur au format du FEC, ou ``None`` si son type est inexploitable. Un texte passe tel quel : il sera jugé."""
    if valeur is None:
        return ""
    if isinstance(valeur, str):
        return valeur if valeur.strip() else ""
    if isinstance(valeur, bool):
        return None
    if colonne in COLONNES_DATE:
        return f"{valeur.year:04d}{valeur.month:02d}{valeur.day:02d}" if isinstance(valeur, date) else None
    if colonne in COLONNES_MONTANT:
        if not isinstance(valeur, int | float | Decimal):
            return None
        montant = Decimal(repr(valeur)) if isinstance(valeur, float) else Decimal(valeur)
        if not montant.is_finite():
            return None
        texte = f"{montant:f}".replace(".", ",")
        if colonne != "Montantdevise":
            # « 12,500 » vaut 12,50 ; « 12,505 » reste tel quel et sera refusé, jamais arrondi.
            entier, _, decimales = texte.partition(",")
            centimes = _lire_centimes(f"{entier},{decimales.rstrip('0') or '0'}")
            return texte if centimes is None else _formater_centimes(centimes)
        return texte
    return str(valeur) if isinstance(valeur, int) else None


def _normaliser(lignes: Iterable[Mapping[str, object]]) -> tuple[list[dict[str, str]], list[Violation]]:
    rangees: list[dict[str, str]] = []
    violations: list[Violation] = []
    absentes: dict[str, list[int]] = defaultdict(list)
    inconnues: dict[str, list[int]] = defaultdict(list)
    for rang, ligne in enumerate(lignes, 1):
        rangee: dict[str, str] = {}
        for colonne in COLONNES_FEC:
            if colonne not in ligne:
                absentes[colonne].append(rang)
                rangee[colonne] = ""
                continue
            texte = _en_texte(colonne, ligne[colonne])
            if texte is None:
                message = f"valeur inexploitable : {ligne[colonne]!r}"
                violations.append(Violation("TYPE_INVALIDE", message, rang, champ=colonne))
            rangee[colonne] = texte or ""
        for colonne in ligne:
            if colonne not in rangee:
                inconnues[str(colonne)].append(rang)
        rangees.append(rangee)
    for code, constats, texte in (
        ("COLONNE_MANQUANTE", absentes, "colonne réglementaire absente"),
        ("COLONNE_INCONNUE", inconnues, "colonne étrangère au FEC présente"),
    ):
        for colonne, rangs in constats.items():
            violations.append(Violation(code, f"{texte} ({len(rangs)} ligne(s))", rangs[0], champ=colonne))
    return rangees, violations


def _rendre(rangees: Iterable[Mapping[str, str]]) -> bytes:
    lignes = [SEPARATEUR.join(COLONNES_FEC)]
    lignes += [SEPARATEUR.join(r[c] for c in COLONNES_FEC) for r in rangees]
    return (FIN_LIGNE.join(lignes) + FIN_LIGNE).encode(ENCODAGE)


def lire_fec(contenu: bytes) -> list[dict[str, str]]:
    """Relit un FEC produit par ce module. ``ValueError`` si l'en-tête ou le nombre de champs est faux."""
    lignes = contenu.decode(ENCODAGE).split(FIN_LIGNE)
    if lignes[0].split(SEPARATEUR) != list(COLONNES_FEC):
        raise ValueError("en-tête du FEC non conforme aux 18 colonnes réglementaires")
    if lignes.pop() != "":
        raise ValueError("dernière ligne du FEC non terminée")
    rangees = []
    for numero, ligne in enumerate(lignes[1:], 2):
        champs = ligne.split(SEPARATEUR)
        if len(champs) != len(COLONNES_FEC):
            raise ValueError(f"ligne {numero} du fichier : {len(champs)} champs au lieu de {len(COLONNES_FEC)}")
        rangees.append(dict(zip(COLONNES_FEC, champs, strict=True)))
    return rangees


# --- Contrôles ---------------------------------------------------------------------------------------------------


def _controler_champs(
    rangees: Sequence[Mapping[str, str]], rangs: Sequence[int], deja_signales: set[tuple[int | None, str | None]]
) -> tuple[list[Violation], list[Violation]]:
    violations: list[Violation] = []
    avertissements: list[Violation] = []
    for rang, r in zip(rangs, rangees, strict=True):
        ecriture = r["EcritureNum"] or None

        def noter(code: str, message: str, champ: str, sortie=violations, rang=rang, ecriture=ecriture) -> None:
            sortie.append(Violation(code, message, rang, ecriture, champ))

        for colonne in COLONNES_FEC:
            texte = r[colonne]
            if not texte:
                if colonne in COLONNES_OBLIGATOIRES and (rang, colonne) not in deja_signales:
                    noter("CHAMP_OBLIGATOIRE_VIDE", "champ obligatoire vide", colonne)
                continue
            if _CONTROLE.search(texte):
                noter("CARACTERE_INTERDIT", "tabulation, saut de ligne ou caractère de contrôle", colonne)
            try:
                texte.encode(ENCODAGE)
            except UnicodeEncodeError as erreur:
                noter("CARACTERE_NON_ENCODABLE", f"{texte[erreur.start]!r} absent de l'ISO 8859-15", colonne)
            if colonne in COLONNES_DATE and _lire_date(texte) is None:
                noter("DATE_INVALIDE", f"{texte!r} n'est pas une date AAAAMMJJ", colonne)
            elif colonne in ("Debit", "Credit") and _lire_centimes(texte) is None:
                attendu = "attendu : signe éventuel, chiffres, virgule et deux décimales au plus"
                noter("MONTANT_INVALIDE", f"{texte!r} ({attendu})", colonne)
            elif colonne == "Montantdevise" and _MONTANT_DEVISE.fullmatch(texte) is None:
                noter("MONTANT_INVALIDE", f"{texte!r} : montant en devise illisible", colonne)
            elif colonne == "CompteNum" and _COMPTE.fullmatch(texte) is None:
                noter("COMPTE_INVALIDE", f"{texte!r} ne commence pas par trois chiffres du PCG", colonne)
            elif colonne == "EcritureNum" and _NUMERO.fullmatch(texte) is None:
                noter("NUMERO_INVALIDE", f"{texte!r} ne se termine pas par un nombre", colonne)

        for gauche, droite in PAIRES_FACULTATIVES:
            if bool(r[gauche]) != bool(r[droite]):
                noter("PAIRE_INCOMPLETE", f"{gauche} et {droite} vont ensemble", gauche, avertissements)
        debit, credit = _lire_centimes(r["Debit"]), _lire_centimes(r["Credit"])
        if debit and credit:
            noter("DEBIT_ET_CREDIT", "débit et crédit renseignés sur la même ligne", "Debit", avertissements)
        if debit == 0 and credit == 0 and not r["Montantdevise"]:
            noter("LIGNE_SANS_MONTANT", "débit et crédit nuls", "Debit", avertissements)
        comptabilisation, validation = _lire_date(r["EcritureDate"]), _lire_date(r["ValidDate"])
        if comptabilisation and validation and validation < comptabilisation:
            noter("VALIDATION_ANTICIPEE", "validée avant sa date de comptabilisation", "ValidDate", avertissements)
    return violations, avertissements


def _identite(rangee: Mapping[str, str]) -> tuple[str, ...]:
    """Des lignes qui se suivent et partagent cette identité forment une seule écriture."""
    return tuple(rangee[c] for c in ("EcritureNum", "JournalCode", "EcritureDate", "ValidDate"))


def _blocs(rangees: Sequence[Mapping[str, str]]) -> list[list[int]]:
    return [list(groupe) for _, groupe in groupby(range(len(rangees)), key=lambda i: _identite(rangees[i]))]


def _prouver_champs(p: _Prouveur, rangees: Sequence[Mapping[str, str]], date_cloture: str | None) -> list[Violation]:
    # Une longueur ou une date répétée ne se prouve qu'une fois : le fichier entier tient en peu d'inconnues.
    longueurs = sorted({len(r[c]) for r in rangees for c in COLONNES_OBLIGATOIRES})
    inconnues, faits = p.entiers("longueur", longueurs)
    resultat = p.contre_exemple(faits, p.ou([n < 1 for n in inconnues]))
    p.conclure("champs_obligatoires", [resultat], faute_python=0 in longueurs)

    textes = sorted({r[c] for r in rangees for c in COLONNES_DATE if r[c]})
    lisibles = [t for t in textes if _DATE.fullmatch(t)]
    complet = len(lisibles) == len(textes)
    annees, faits_a = p.entiers("annee", (int(t[:4]) for t in lisibles))
    mois, faits_m = p.entiers("mois", (int(t[4:6]) for t in lisibles))
    jours, faits_j = p.entiers("jour", (int(t[6:]) for t in lisibles))
    fautes = []
    for a, m, j in zip(annees, mois, jours, strict=True):
        bissextile = z3.And(a % 4 == 0, z3.Or(a % 100 != 0, a % 400 == 0))
        trente = z3.Or(m == 4, m == 6, m == 9, m == 11)
        dernier = z3.If(m == 2, z3.If(bissextile, 29, z3.IntVal(28, p.ctx)), z3.If(trente, 30, z3.IntVal(31, p.ctx)))
        fautes.append(z3.Or(a < 1, m < 1, m > 12, j < 1, j > dernier))
    resultat = p.contre_exemple(faits_a + faits_m + faits_j, p.ou(fautes))
    impossibles = any(_lire_date(t) is None for t in lisibles)
    p.conclure("dates_calendaires", [resultat], faute_python=impossibles, complet=complet)

    if date_cloture is None:
        return []
    limite = int(date_cloture)
    comptables = sorted({r["EcritureDate"] for r in rangees})
    lisibles = [t for t in comptables if _DATE.fullmatch(t)]
    tardives = [t for t in lisibles if int(t) > limite]
    inconnues, faits = p.entiers("comptabilisation", map(int, lisibles))
    resultat = p.contre_exemple(faits, p.ou([n > limite for n in inconnues]))
    complet = len(lisibles) == len(comptables)
    p.conclure("dates_avant_cloture", [resultat], faute_python=bool(tardives), complet=complet)
    message = f"écriture datée après la clôture du {date_cloture}"
    return [Violation("DATE_APRES_CLOTURE", f"{message} : {t}", champ="EcritureDate") for t in tardives]


def _prouver_equilibre(
    p: _Prouveur, rangees: Sequence[Mapping[str, str]], numerotation: str
) -> tuple[list[Violation], int | None, int | None]:
    violations: list[Violation] = []
    montants = [(_lire_centimes(r["Debit"]), _lire_centimes(r["Credit"])) for r in rangees]
    ecritures: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, r in enumerate(rangees):
        ecritures[(r["JournalCode"] if numerotation == "journal" else "", r["EcritureNum"])].append(i)

    resultats, totaux_d, totaux_c, desequilibre, complet = [], [], [], False, True
    for (journal, numero), membres in ecritures.items():
        debits = [montants[i][0] for i in membres]
        credits_ = [montants[i][1] for i in membres]
        if None in debits or None in credits_:
            complet = False
            continue
        d, faits_d = p.entiers("debit", debits)
        c, faits_c = p.entiers("credit", credits_)
        resultats.append(p.contre_exemple(faits_d + faits_c, z3.Sum(d) != z3.Sum(c)))
        totaux_d.append(sum(debits))
        totaux_c.append(sum(credits_))
        ecart = totaux_d[-1] - totaux_c[-1]
        if ecart:
            desequilibre = True
            ou = f" du journal {journal}" if journal else ""
            detail = f"débit {_formater_centimes(totaux_d[-1])}, crédit {_formater_centimes(totaux_c[-1])}"
            message = f"écriture {numero}{ou} : {detail}, écart {_formater_centimes(ecart)} EUR"
            violations.append(Violation("DESEQUILIBRE_ECRITURE", message, ecriture=numero))
    p.conclure("equilibre_par_ecriture", resultats, faute_python=desequilibre, complet=complet)

    if not complet:
        p.statuts["equilibre_global"] = NON_EVALUE
        return violations, None, None
    d, faits_d = p.entiers("total_debit", totaux_d)
    c, faits_c = p.entiers("total_credit", totaux_c)
    total_d, total_c = sum(totaux_d), sum(totaux_c)
    resultat = p.contre_exemple(faits_d + faits_c, z3.Sum(d) != z3.Sum(c))
    p.conclure("equilibre_global", [resultat], faute_python=total_d != total_c)
    if total_d != total_c:
        message = f"fichier : écart {_formater_centimes(total_d - total_c)} EUR entre débits et crédits"
        violations.append(Violation("DESEQUILIBRE_GLOBAL", message))
    return violations, total_d, total_c


def _prouver_sequence(
    p: _Prouveur, rangees: Sequence[Mapping[str, str]], numerotation: str, premier_numero: int | None
) -> tuple[list[Violation], dict[str, tuple[int, int]], int]:
    violations: list[Violation] = []
    blocs = [rangees[b[0]] for b in _blocs(rangees)]
    suites: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    complet = True
    for r in blocs:
        m = _NUMERO.fullmatch(r["EcritureNum"])
        if m is None:
            complet = False
            continue
        suites[r["JournalCode"] if numerotation == "journal" else "*"].append((m[1], int(m[2]), r["EcritureNum"]))

    resultats, faute, bornes = [], False, {}
    for cle, suite in suites.items():
        ou = "" if cle == "*" else f" dans le journal {cle}"
        nombres = [n for _, n, _ in suite]
        bornes[cle] = (min(nombres), max(nombres))
        prefixes = sorted({prefixe for prefixe, _, _ in suite})
        if len(prefixes) > 1:
            conseil = "" if numerotation == "journal" else ' ; essayer numerotation="journal"'
            message = f"préfixes différents dans une même séquence{ou} : {prefixes}{conseil}"
            violations.append(Violation("PREFIXES_HETEROGENES", message, champ="EcritureNum"))
        avant = len(violations)
        for n, effectif in sorted(Counter(nombres).items()):
            if effectif > 1:
                texte = next(t for _, valeur, t in suite if valeur == n)
                message = f"numéro {texte} porté par {effectif} écritures distinctes ou non contiguës{ou}"
                violations.append(Violation("DOUBLON_NUMERO", message, ecriture=texte, champ="EcritureNum"))
        attendus = sorted(set(nombres))
        if premier_numero is not None and attendus[0] != premier_numero:
            message = f"la séquence commence à {attendus[0]} au lieu de {premier_numero}{ou}"
            violations.append(Violation("PREMIER_NUMERO_INATTENDU", message, champ="EcritureNum"))
        for a, b in pairwise(attendus):
            if b != a + 1:
                manque = f"numéro {a + 1} absent" if b == a + 2 else f"numéros {a + 1} à {b - 1} absents"
                violations.append(Violation("TROU_SEQUENCE", f"{manque}{ou}", champ="EcritureNum"))
        for (_, a, _), (_, b, texte) in pairwise(suite):
            if b < a:
                message = f"numéro {texte} placé après {a}{ou}"
                violations.append(Violation("NUMEROTATION_NON_CROISSANTE", message, ecriture=texte))
        faute = faute or len(violations) > avant
        # Chaque numéro vaut le précédent plus un : par récurrence, ni trou, ni doublon, ni inversion.
        inconnues, faits = p.entiers("numero", nombres)
        ruptures = [b != a + 1 for a, b in pairwise(inconnues)]
        if premier_numero is not None:
            ruptures.append(inconnues[0] != premier_numero)
        resultats.append(p.contre_exemple(faits, p.ou(ruptures)))
    p.conclure("sequence_continue", resultats, faute_python=faute, complet=complet)

    lisibles = [r for r in blocs if _DATE.fullmatch(r["ValidDate"])]
    inconnues, faits = p.entiers("validation", (int(r["ValidDate"]) for r in lisibles))
    resultat = p.contre_exemple(faits, p.ou([b < a for a, b in pairwise(inconnues)]))
    inversions = [(a, b) for a, b in pairwise(lisibles) if int(b["ValidDate"]) < int(a["ValidDate"])]
    for a, b in inversions:
        message = f"écriture validée le {b['ValidDate']} placée après une écriture du {a['ValidDate']}"
        violations.append(Violation("ORDRE_VALIDATION", message, ecriture=b["EcritureNum"], champ="ValidDate"))
    complet = len(lisibles) == len(blocs)
    p.conclure("ordre_validation", [resultat], faute_python=bool(inversions), complet=complet)
    return violations, bornes, len({(cle, texte) for cle, suite in suites.items() for _, _, texte in suite})


def _prouver_nommage(p: _Prouveur, nom: str, siren: str, cloture: str) -> None:
    chiffre = z3.Range("0", "9", p.ctx)
    officiel = z3.Concat(z3.Loop(chiffre, 9, 9), z3.Re("FEC", p.ctx), z3.Loop(chiffre, 8, 8), z3.Re(".txt", p.ctx))
    inconnue = z3.String("nom", p.ctx)
    attendu = z3.Concat(*(z3.StringVal(t, p.ctx) for t in (siren, "FEC", cloture, ".txt")))
    negation = z3.Or(z3.Not(z3.InRe(inconnue, officiel)), inconnue != attendu)
    resultat = p.contre_exemple([inconnue == z3.StringVal(nom, p.ctx)], negation)
    p.conclure("nommage", [resultat], faute_python=False)


def _analyser(
    rangees: Sequence[Mapping[str, str]],
    rangs: Sequence[int],
    prealables: Sequence[Violation],
    numerotation: str,
    premier_numero: int | None,
    identite: tuple[str, str, str] | None = None,
    cloture: str | None = None,
    avis: Sequence[Violation] = (),
) -> RapportFEC:
    violations = list(prealables)
    if not rangees:
        violations.append(Violation("AUCUNE_ECRITURE", "le fichier ne contient aucune ligne d'écriture"))
        return RapportFEC(FEC_NON_CONFORME, tuple(violations), tuple(avis), {}, 0, 0, 0, 0)
    absentes = {v.champ for v in prealables if v.code == "COLONNE_MANQUANTE"}
    signales = {(v.ligne, v.champ) for v in prealables if v.code == "TYPE_INVALIDE"}
    signales |= {(rang, champ) for champ in absentes for rang in rangs}
    prouveur = _Prouveur()
    fautes, avertissements = _controler_champs(rangees, rangs, signales)
    violations += fautes
    violations += _prouver_champs(prouveur, rangees, cloture)
    fautes, total_d, total_c = _prouver_equilibre(prouveur, rangees, numerotation)
    violations += fautes
    fautes, sequences, nb_ecritures = _prouver_sequence(prouveur, rangees, numerotation, premier_numero)
    violations += fautes
    if identite is not None:
        _prouver_nommage(prouveur, *identite)
    violations += prouveur.violations
    conforme = not violations and all(s == PROUVE for s in prouveur.statuts.values())
    return RapportFEC(
        verdict=FEC_CONFORME if conforme else FEC_NON_CONFORME,
        violations=tuple(violations),
        avertissements=(*avis, *avertissements),
        preuves_z3=prouveur.statuts,
        nb_lignes=len(rangees),
        nb_ecritures=nb_ecritures,
        total_debit_centimes=total_d,
        total_credit_centimes=total_c,
        sequences=sequences,
    )


def _verifier_options(numerotation: str) -> None:
    if numerotation not in NUMEROTATIONS:
        raise ValueError(f"numerotation doit valoir {' ou '.join(NUMEROTATIONS)}, pas {numerotation!r}")


def valider_ecriture_fec_z3(
    lignes: Iterable[Mapping[str, object]], *, numerotation: str = "fichier", premier_numero: int | None = None
) -> RapportFEC:
    """Contrôle des lignes de FEC dans l'ordre fourni.

    Un montant est un texte au format du FEC (``"1234,56"``) ou un nombre exact au centime ; une date est un texte
    AAAAMMJJ ou un objet ``date``.
    """
    _verifier_options(numerotation)
    rangees, violations = _normaliser(lignes)
    return _analyser(rangees, range(1, len(rangees) + 1), violations, numerotation, premier_numero)


# --- Génération --------------------------------------------------------------------------------------------------


def _cle_siren_valide(siren: str) -> bool:
    """Clé de Luhn : un chiffre sur deux est doublé, en partant de la droite."""
    return sum(int(c) if i % 2 == 0 else sum(divmod(2 * int(c), 10)) for i, c in enumerate(reversed(siren))) % 10 == 0


def _ordre_validation(rangees: Sequence[Mapping[str, str]], numerotation: str) -> list[int]:
    """Indices des lignes, écritures classées par date de validation puis par numéro.

    L'ordre fourni est gardé si un tri masquerait une faute (numéro qui revient) ou n'a pas de sens (champ illisible).
    """
    blocs = _blocs(rangees)
    cles = []
    for bloc in blocs:
        r = rangees[bloc[0]]
        m = _NUMERO.fullmatch(r["EcritureNum"])
        if m is None or _DATE.fullmatch(r["ValidDate"]) is None:
            return list(range(len(rangees)))
        cles.append((r["ValidDate"], r["JournalCode"] if numerotation == "journal" else "", int(m[2])))
    if len({cle[1:] for cle in cles}) != len(cles):
        return list(range(len(rangees)))
    return [i for _, bloc in sorted(zip(cles, blocs, strict=True)) for i in bloc]


def _sceller(certificat: dict) -> dict:
    """Ajoute l'empreinte du certificat : SHA-256 de son JSON trié, compact et ASCII, sans cette dernière clé."""
    corps = json.dumps(certificat, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return {**certificat, "empreinte_certificat_sha256": hashlib.sha256(corps.encode("ascii")).hexdigest()}


def generer_fec_certifie(
    ecritures: Iterable[Mapping[str, object]],
    siren: str,
    date_cloture: str | date,
    *,
    numerotation: str = "fichier",
    premier_numero: int | None = None,
) -> FECCertifie:
    """Produit le FEC d'un exercice et son certificat, à partir des lignes d'écriture (une par ligne du fichier).

    Le résultat est déterministe : ni horodatage, ni dépendance à l'ordre dans lequel les écritures sont fournies.
    """
    _verifier_options(numerotation)
    rangees, violations = _normaliser(ecritures)
    avis = []
    cloture = _en_texte("EcritureDate", date_cloture) or ""
    if _lire_date(cloture) is None:
        violations.append(Violation("DATE_CLOTURE_INVALIDE", f"{date_cloture!r} n'est pas une date AAAAMMJJ"))
        cloture = ""
    siren_lisible = isinstance(siren, str) and _SIREN.fullmatch(siren) is not None
    if not siren_lisible:
        violations.append(Violation("SIREN_INVALIDE", f"{siren!r} ne compte pas exactement neuf chiffres"))
    elif not _cle_siren_valide(siren):
        avis.append(Violation("SIREN_CLE_INVALIDE", f"{siren} ne respecte pas la clé de contrôle des SIREN"))
    nom = f"{siren}FEC{cloture}.txt" if siren_lisible and cloture else None

    ordre = _ordre_validation(rangees, numerotation)
    rangees = [rangees[i] for i in ordre]
    contenu: bytes | None = None
    if rangees and not violations:
        # Un caractère hors jeu ou un séparateur dans un champ empêche la relecture : l'analyse dira lequel.
        try:
            contenu = _rendre(rangees)
            relues = lire_fec(contenu)
        except ValueError:
            contenu = None
        else:
            if relues != rangees:
                violations.append(Violation("RELECTURE_DIVERGENTE", "le fichier relu diffère des écritures fournies"))
            rangees = relues
    rapport = _analyser(
        rangees,
        [i + 1 for i in ordre],
        violations,
        numerotation,
        premier_numero,
        identite=(nom, siren, cloture) if nom else None,
        cloture=cloture or None,
        avis=avis,
    )
    if rapport.conforme and contenu is None:
        raise RuntimeError("rapport conforme sans fichier relu : défaut interne")
    if not rapport.conforme:
        contenu = None
    certificat = _sceller(
        {
            "norme": "LPF art. A. 47 A-1",
            "version_generateur": VERSION,
            "version_z3": z3.get_version_string(),
            "nom_fichier": nom,
            "encodage": ENCODAGE,
            "numerotation": numerotation,
            "empreinte_fec_sha256": None if contenu is None else hashlib.sha256(contenu).hexdigest(),
            "taille_octets": None if contenu is None else len(contenu),
            **json.loads(json.dumps(asdict(rapport))),
        }
    )
    return FECCertifie(nom, contenu, rapport, certificat)
