"""Rapprochement bancaire (512) et lettrage des comptes tiers (401, 411), prouvés par Z3 (étape 123).

Le moteur propose, l'expert valide. Une proposition n'existe que si Z3 a prouvé, sur des centimes entiers, que la
somme des écritures égale le mouvement, que les signes concordent et que chaque date tient dans la fenêtre. Un délai
Z3 dépassé vaut absence de preuve : le mouvement reste en suspens.

Déroulé : appariements exacts 1-pour-1, puis règlements groupés de 2 à 4 factures d'un même compte. À chaque passe,
l'indice le plus fort passe d'abord : facture citée dans le libellé, IBAN confirmé, puis montant et dates seuls.

La preuve porte sur l'arithmétique, pas sur l'intention du payeur. ``score_confiance`` porte donc le doute :

* au plus 0,50 si une autre solution est aussi plausible (factures de même montant, mouvement en double) ou si le
  libellé cite une facture absente de la proposition ;
* au plus 0,30 si l'IBAN du mouvement diffère de celui enregistré, avec ``ALERTE_CHANGEMENT_IBAN_EXPERT_REQUIS``.

Limites assumées :

* Pas de lettrage partiel, ni de facture et d'avoir compensés dans un même règlement : tout reste en suspens.
* Un IBAN absent d'un côté ne peut pas être comparé : ni alerte, ni bonus de confiance.
* Une donnée illisible (montant nul, non fini ou plus fin que le centime, date invalide, compte hors 401 et 411)
  n'est jamais lettrée : elle ressort dans les suspens ou les écritures non lettrées.
* Les 1-pour-1 passent avant les groupes, sans recherche du nombre maximal de lettrages.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from fractions import Fraction

import z3

VERSION = "1.0.0"
DELAI_Z3_MS = 10_000
FENETRE_JOURS_DEFAUT = 45
FACTURES_MAX_PAR_REGLEMENT = 4
MONTANT_MAX = 10**10  # au-delà, le bruit binaire d'un flottant approche la tolérance ci-dessous
TOLERANCE_CENTIME = Fraction(1, 1000)  # en centimes : absorbe 0.1 + 0.2, pas un tiers de centime
COMPTES_LETTRABLES = ("401", "411")
ALERTE_IBAN = "ALERTE_CHANGEMENT_IBAN_EXPERT_REQUIS"

PLAFOND_AMBIGU = 0.50
PLAFOND_ALERTE_IBAN = 0.30

# Force de l'indice qui relie un mouvement à des écritures, de la plus forte à la plus faible.
CITEE, IBAN_CONFIRME, MONTANT_SEUL = 0, 1, 2


@dataclass
class MouvementBancaire:
    """Ligne de relevé : montant positif pour un encaissement, négatif pour un décaissement."""

    mouvement_id: str
    date_valeur: str
    libelle_banque: str
    montant_eur: float
    iban_tiers: str | None = None


@dataclass
class EcritureTiers:
    """Solde ouvert d'un tiers : positif pour une créance client, négatif pour une dette fournisseur."""

    ecriture_id: str
    compte_tiers: str
    date_piece: str
    reference_facture: str
    montant_solde_eur: float
    iban_enregistre: str | None = None


@dataclass
class PropositionLettrage:
    """Lettrage prouvé au centime, à valider par l'expert selon son score et son alerte."""

    code_lettrage: str
    mouvement_id: str
    ecritures_ids: list[str]
    montant_total_eur: float
    score_confiance: float
    prouve_z3: bool
    alerte_securite: str | None
    empreinte_sha256: str


@dataclass(frozen=True)
class _Mouvement:
    id: str
    jour: date
    centimes: int
    iban: str | None
    libelle: str


@dataclass(frozen=True)
class _Ecriture:
    id: str
    compte: str
    jour: date
    centimes: int
    iban: str | None
    motif: re.Pattern[str] | None


@dataclass(frozen=True)
class _Choix:
    mouvement: _Mouvement
    ecritures: tuple[_Ecriture, ...]
    ambigu: bool


def _date_iso(valeur: object) -> date | None:
    if not isinstance(valeur, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", valeur):
        return None
    try:
        return date.fromisoformat(valeur)
    except ValueError:
        return None


def _centimes(valeur: object) -> int | None:
    """Montant en centimes entiers, ou ``None`` s'il n'est pas un nombre de centimes exploitable."""
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, Decimal)):
        return None
    decimal = Decimal(repr(float(valeur))) if isinstance(valeur, float) else Decimal(valeur)
    if not decimal.is_finite() or abs(decimal) > MONTANT_MAX:
        return None
    exact = Fraction(decimal) * 100
    centimes = round(exact)
    return centimes if abs(exact - centimes) <= TOLERANCE_CENTIME else None


def _iban(valeur: object) -> str | None:
    """IBAN sans espaces ni ponctuation usuelle ; tout autre caractère est gardé, donc divergent."""
    if valeur is None:
        return None
    return re.sub(r"[\s.\-]", "", str(valeur)).upper() or None


def _majuscules(texte: object) -> str:
    decompose = unicodedata.normalize("NFKD", str(texte or ""))
    return "".join(c for c in decompose if not unicodedata.combining(c)).upper()


def _motif_reference(reference: object) -> re.Pattern[str] | None:
    """Motif qui retrouve une référence dans un libellé, séparateurs libres ; ``None`` si elle est trop banale."""
    blocs = re.findall(r"[A-Z0-9]+", _majuscules(reference))
    compacte = "".join(blocs)
    minimum = 5 if compacte.isdigit() else 4  # « 2026 » seul serait une année, pas une facture
    if len(compacte) < minimum or not re.search(r"[0-9]", compacte):
        return None
    return re.compile(r"(?<![A-Z0-9])" + r"[^A-Z0-9]*".join(blocs) + r"(?![A-Z0-9])")


def _code_lettrage(rang: int) -> str:
    """0 -> AA, 1 -> AB, 25 -> AZ, 26 -> BA, 675 -> ZZ, 676 -> AAA."""
    reste, code = rang + 27, ""
    while reste:
        reste, chiffre = divmod(reste - 1, 26)
        code = chr(65 + chiffre) + code
    return code


def _empreinte(contenu: object) -> str:
    texte = json.dumps(contenu, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(texte.encode("ascii")).hexdigest()


def _canonique(valeur: object) -> str | None:
    if valeur is None:
        return None
    if isinstance(valeur, (int, float, Decimal)) and not isinstance(valeur, bool):
        centimes = _centimes(valeur)
        return f"{centimes}c" if centimes is not None else repr(valeur)
    return str(valeur)


def _ecart(mouvement: _Mouvement, ecriture: _Ecriture) -> int:
    return abs((mouvement.jour - ecriture.jour).days)


def _citee(mouvement: _Mouvement, ecriture: _Ecriture) -> bool:
    return ecriture.motif is not None and ecriture.motif.search(mouvement.libelle) is not None


def _iban_confirme(mouvement: _Mouvement, ecriture: _Ecriture) -> bool:
    return mouvement.iban is not None and mouvement.iban == ecriture.iban


def _iban_divergent(mouvement: _Mouvement, ecriture: _Ecriture) -> bool:
    return None not in (mouvement.iban, ecriture.iban) and mouvement.iban != ecriture.iban


def _indice(mouvement: _Mouvement, ecritures: Iterable[_Ecriture]) -> int:
    ecritures = tuple(ecritures)
    if all(_citee(mouvement, e) for e in ecritures):
        return CITEE
    if all(_iban_confirme(mouvement, e) for e in ecritures):
        return IBAN_CONFIRME
    return MONTANT_SEUL


def _sommes_exactes(cible: int, valeurs: Sequence[int]) -> list[tuple[int, ...]]:
    """Combinaisons de 2 à 4 rangs dont la somme vaut ``cible`` : les deux premières de chaque taille.

    Deux suffisent pour choisir et pour savoir si le choix est unique. Coût quadratique, même pour quatre factures :
    les paires sont indexées par somme.
    """
    n = len(valeurs)
    rangs: dict[int, list[int]] = defaultdict(list)
    for i, valeur in enumerate(valeurs):
        rangs[valeur].append(i)
    paires: dict[int, list[tuple[int, int]]] = defaultdict(list)
    if n >= 4:
        for i in range(n):
            for j in range(i + 1, n):
                paires[valeurs[i] + valeurs[j]].append((i, j))

    trouvees: dict[int, list[tuple[int, ...]]] = {2: [], 3: [], 4: []}
    for i in range(n):
        reste = cible - valeurs[i]
        suite = rangs.get(reste, [])
        trouvees[2] += [(i, j) for j in suite[bisect_left(suite, i + 1) :][:2]]
        for j in range(i + 1, n):
            if len(trouvees[3]) < 2:
                suite = rangs.get(reste - valeurs[j], [])
                trouvees[3] += [(i, j, k) for k in suite[bisect_left(suite, j + 1) :][:2]]
            if len(trouvees[4]) < 2 and paires:
                couples = paires.get(reste - valeurs[j], [])
                trouvees[4] += [(i, j, *c) for c in couples[bisect_left(couples, (j + 1, 0)) :][:2]]
        if all(len(solutions) >= 2 for solutions in trouvees.values()):
            break
    return [s for solutions in trouvees.values() for s in solutions[:2]]


class _Session:
    """État d'un rapprochement : ce qui est lettré, et ce qui l'est sans aucun doute."""

    def __init__(self, mouvements: list[_Mouvement], ecritures: list[_Ecriture], fenetre: int, delai: int) -> None:
        self.mouvements, self.ecritures, self.fenetre = mouvements, ecritures, fenetre
        self.choix: list[_Choix] = []
        self.pris_m: set[str] = set()
        self.pris_e: set[str] = set()
        self.surs_m: set[str] = set()
        self.surs_e: set[str] = set()
        self.solveur = z3.Solver(ctx=z3.Context())
        self.solveur.set("timeout", delai)

    def prouver(self, mouvement: _Mouvement, ecritures: Sequence[_Ecriture]) -> bool:
        """Vrai seulement si Z3 réfute l'existence d'un écart : la négation des règles est insatisfiable."""
        ctx = self.solveur.ctx
        banque, fenetre = z3.Int("banque", ctx), z3.Int("fenetre", ctx)
        soldes = [z3.Int(f"solde_{i}", ctx) for i in range(len(ecritures))]
        ecarts = [z3.Int(f"ecart_{i}", ctx) for i in range(len(ecritures))]
        if not soldes:
            return False
        regles = [z3.Sum(soldes) == banque, banque != 0]
        regles += [z3.Or(z3.And(s > 0, banque > 0), z3.And(s < 0, banque < 0)) for s in soldes]
        regles += [z3.And(e >= 0, e <= fenetre) for e in ecarts]
        self.solveur.push()
        try:
            self.solveur.add(banque == mouvement.centimes, fenetre == self.fenetre)
            for ecriture, solde, ecart in zip(ecritures, soldes, ecarts, strict=True):
                self.solveur.add(solde == ecriture.centimes, ecart == _ecart(mouvement, ecriture))
            self.solveur.add(z3.Not(z3.And(regles)))
            return self.solveur.check() == z3.unsat
        finally:
            self.solveur.pop()

    def _retenir(self, mouvement: _Mouvement, ecritures: tuple[_Ecriture, ...], ambigu: bool) -> None:
        if not self.prouver(mouvement, ecritures):
            return
        self.choix.append(_Choix(mouvement, ecritures, ambigu))
        ids = {e.id for e in ecritures}
        self.pris_m.add(mouvement.id)
        self.pris_e |= ids
        if not ambigu:
            self.surs_m.add(mouvement.id)
            self.surs_e |= ids

    # -- 1-pour-1 --------------------------------------------------------------------------------------------------

    def apparier_un_pour_un(self) -> None:
        par_montant: dict[int, list[_Ecriture]] = defaultdict(list)
        for e in self.ecritures:
            par_montant[e.centimes].append(e)
        liens = [
            (_indice(m, (e,)), m, e)
            for m in self.mouvements
            for e in par_montant.get(m.centimes, [])
            if _ecart(m, e) <= self.fenetre
        ]
        liens.sort(key=lambda x: (x[0], _iban_divergent(x[1], x[2]), _ecart(x[1], x[2]), x[1].jour, x[1].id, x[2].id))
        du_mouvement: dict[str, list[tuple[int, str]]] = defaultdict(list)
        de_l_ecriture: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for indice, m, e in liens:
            du_mouvement[m.id].append((indice, e.id))
            de_l_ecriture[e.id].append((indice, m.id))
        for indice, m, e in liens:
            if m.id in self.pris_m or e.id in self.pris_e:
                continue
            # Un rival déjà lettré avec certitude n'est plus un rival ; lettré dans le doute, il le reste.
            ambigu = any(
                i <= indice and autre != e.id and autre not in self.surs_e for i, autre in du_mouvement[m.id]
            ) or any(i <= indice and autre != m.id and autre not in self.surs_m for i, autre in de_l_ecriture[e.id])
            self._retenir(m, (e,), ambigu)

    # -- Règlements groupés ----------------------------------------------------------------------------------------

    def _groupes(
        self, m: _Mouvement, indice: int, par_compte: dict[str, list[_Ecriture]], exclues: set[str]
    ) -> list[tuple[_Ecriture, ...]]:
        """Groupes exacts pour ce mouvement, du plus au moins plausible, limités à l'indice demandé."""
        admis = {CITEE: _citee, IBAN_CONFIRME: _iban_confirme, MONTANT_SEUL: lambda _m, _e: True}[indice]
        cible = abs(m.centimes)
        groupes = []
        for ecritures in par_compte.values():
            pool = [
                e
                for e in ecritures
                if e.id not in exclues
                and (e.centimes > 0) == (m.centimes > 0)
                and abs(e.centimes) < cible
                and _ecart(m, e) <= self.fenetre
                and admis(m, e)
            ]
            if len(pool) < 2:
                continue
            pool.sort(key=lambda e: (_iban_divergent(m, e), _ecart(m, e), e.id))
            for rangs in _sommes_exactes(cible, [abs(e.centimes) for e in pool]):
                groupes.append(tuple(sorted((pool[r] for r in rangs), key=lambda e: (e.jour, e.id))))
        groupes.sort(
            key=lambda g: (
                any(_iban_divergent(m, e) for e in g),
                len(g),
                sum(_ecart(m, e) for e in g),
                [e.id for e in g],
            )
        )
        return groupes

    def apparier_groupes(self) -> None:
        par_compte: dict[str, list[_Ecriture]] = defaultdict(list)
        for e in self.ecritures:
            par_compte[e.compte].append(e)
        par_compte = {compte: liste for compte, liste in par_compte.items() if len(liste) >= 2}
        meme_montant: dict[int, list[_Mouvement]] = defaultdict(list)
        for m in self.mouvements:
            meme_montant[m.centimes].append(m)
        for indice in (CITEE, IBAN_CONFIRME, MONTANT_SEUL):
            for m in self.mouvements:
                if m.id in self.pris_m:
                    continue
                groupes = self._groupes(m, indice, par_compte, self.pris_e)
                if not groupes:
                    continue
                choisi = groupes[0]
                rival = any(
                    autre.id != m.id
                    and autre.id not in self.surs_m
                    and all(_ecart(autre, e) <= self.fenetre for e in choisi)
                    and _indice(autre, choisi) <= indice
                    for autre in meme_montant[m.centimes]
                )
                ambigu = rival or any(g != choisi for g in self._groupes(m, indice, par_compte, self.surs_e))
                self._retenir(m, choisi, ambigu)

    # -- Restitution -----------------------------------------------------------------------------------------------

    def noter(self, choix: _Choix) -> tuple[float, str | None]:
        m, ecritures = choix.mouvement, choix.ecritures
        score = 0.60 if len(ecritures) == 1 else 0.50
        score += 0.20 * sum(_citee(m, e) for e in ecritures) / len(ecritures)
        score += 0.10 * all(_iban_confirme(m, e) for e in ecritures)
        ecart_max = max(_ecart(m, e) for e in ecritures)
        score += 0.10 * (1 - ecart_max / self.fenetre if self.fenetre else 1)
        retenues = {e.id for e in ecritures}
        if choix.ambigu or any(e.id not in retenues and _citee(m, e) for e in self.ecritures):
            score = min(score, PLAFOND_AMBIGU)
        alerte = None
        if any(_iban_divergent(m, e) for e in ecritures):
            score, alerte = min(score, PLAFOND_ALERTE_IBAN), ALERTE_IBAN
        return round(score, 4), alerte


class MoteurRapprochementBancaireZ3:
    """Rapproche le compte 512 des comptes 401 et 411. Le résultat ne dépend pas de l'ordre des entrées."""

    def __init__(self, delai_ms: int = DELAI_Z3_MS) -> None:
        self.delai_ms = delai_ms

    def rapprocher_et_lettrer(
        self,
        mouvements: list[MouvementBancaire],
        ecritures: list[EcritureTiers],
        fenetre_jours_max: int = FENETRE_JOURS_DEFAUT,
    ) -> dict:
        """Rend les propositions prouvées, les mouvements en suspens, les écritures non lettrées et l'empreinte.

        Lève ``ValueError`` si un identifiant est répété ou si la fenêtre n'est pas un entier positif ou nul.
        """
        self._controler_fenetre(fenetre_jours_max)
        self._controler_unicite("mouvement_id", [m.mouvement_id for m in mouvements])
        self._controler_unicite("ecriture_id", [e.ecriture_id for e in ecritures])
        mouvements = sorted(mouvements, key=lambda m: (str(m.date_valeur), m.mouvement_id))
        ecritures = sorted(ecritures, key=lambda e: (str(e.date_piece), e.ecriture_id))

        session = _Session(
            [lu for m in mouvements if (lu := self._lire_mouvement(m))],
            [lue for e in ecritures if (lue := self._lire_ecriture(e))],
            fenetre_jours_max,
            self.delai_ms,
        )
        session.apparier_un_pour_un()
        session.apparier_groupes()

        source_m = {m.mouvement_id: m for m in mouvements}
        source_e = {e.ecriture_id: e for e in ecritures}
        session.choix.sort(key=lambda c: (len(c.ecritures) > 1, c.mouvement.jour, c.mouvement.id))
        propositions = []
        for rang, choix in enumerate(session.choix):
            score, alerte = session.noter(choix)
            proposition = PropositionLettrage(
                code_lettrage=_code_lettrage(rang),
                mouvement_id=choix.mouvement.id,
                ecritures_ids=[e.id for e in choix.ecritures],
                montant_total_eur=sum(e.centimes for e in choix.ecritures) / 100,
                score_confiance=score,
                prouve_z3=True,
                alerte_securite=alerte,
                empreinte_sha256="",
            )
            proposition.empreinte_sha256 = _empreinte(
                {
                    "version": VERSION,
                    "fenetre": fenetre_jours_max,
                    "code": proposition.code_lettrage,
                    "score": repr(score),
                    "alerte": alerte,
                    "mouvement": self._champs(source_m[choix.mouvement.id]),
                    "ecritures": [self._champs(source_e[e.id]) for e in choix.ecritures],
                }
            )
            propositions.append(proposition)

        suspens = [m for m in mouvements if m.mouvement_id not in session.pris_m]
        non_lettrees = [e for e in ecritures if e.ecriture_id not in session.pris_e]
        return {
            "propositions_lettrees": propositions,
            "mouvements_en_suspens": suspens,
            "ecritures_non_lettrees": non_lettrees,
            "empreinte_audit_sha256": _empreinte(
                {
                    "version": VERSION,
                    "fenetre": fenetre_jours_max,
                    "propositions": [p.empreinte_sha256 for p in propositions],
                    "suspens": [self._champs(m) for m in suspens],
                    "non_lettrees": [self._champs(e) for e in non_lettrees],
                }
            ),
        }

    def prouver_lettrage(
        self,
        mouvement: MouvementBancaire,
        ecritures: list[EcritureTiers],
        fenetre_jours_max: int = FENETRE_JOURS_DEFAUT,
    ) -> bool:
        """Contrôle Z3 d'un lettrage donné, saisi à la main par exemple : montant, signes, dates, compte unique."""
        self._controler_fenetre(fenetre_jours_max)
        lu = self._lire_mouvement(mouvement)
        lues = [self._lire_ecriture(e) for e in ecritures]
        if lu is None or None in lues or not 1 <= len(lues) <= FACTURES_MAX_PAR_REGLEMENT:
            return False
        if len({e.compte for e in lues}) != 1 or len({e.id for e in lues}) != len(lues):
            return False
        return _Session([], [], fenetre_jours_max, self.delai_ms).prouver(lu, lues)

    @staticmethod
    def _controler_fenetre(fenetre: object) -> None:
        if isinstance(fenetre, bool) or not isinstance(fenetre, int) or fenetre < 0:
            raise ValueError("fenetre_jours_max doit être un entier positif ou nul")

    @staticmethod
    def _controler_unicite(champ: str, ids: list[str]) -> None:
        vus: set[str] = set()
        for identifiant in ids:
            if identifiant in vus:
                raise ValueError(f"{champ} en double : {identifiant}")
            vus.add(identifiant)

    @staticmethod
    def _lire_mouvement(m: MouvementBancaire) -> _Mouvement | None:
        jour, centimes = _date_iso(m.date_valeur), _centimes(m.montant_eur)
        if jour is None or not centimes:
            return None
        return _Mouvement(m.mouvement_id, jour, centimes, _iban(m.iban_tiers), _majuscules(m.libelle_banque))

    @staticmethod
    def _lire_ecriture(e: EcritureTiers) -> _Ecriture | None:
        jour, centimes = _date_iso(e.date_piece), _centimes(e.montant_solde_eur)
        compte = str(e.compte_tiers).strip()
        if jour is None or not centimes or not compte.startswith(COMPTES_LETTRABLES):
            return None
        motif = _motif_reference(e.reference_facture)
        return _Ecriture(e.ecriture_id, compte, jour, centimes, _iban(e.iban_enregistre), motif)

    @staticmethod
    def _champs(objet: MouvementBancaire | EcritureTiers) -> dict[str, str | None]:
        return {nom: _canonique(valeur) for nom, valeur in vars(objet).items()}
