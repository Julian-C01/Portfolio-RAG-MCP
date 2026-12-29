"""Filiation documentée (étape 112, v2.2.0) : d'où vient une affirmation, et qu'est-ce qui le prouve ?

    from src.graphe_filiation_prouvee import Citation, Document, GrapheFiliation
    graphe = GrapheFiliation()
    graphe.ajouter_document(Document.sceller("loi", texte_loi, "2024-01-01T00:00:00+00:00", primaire=True))
    graphe.ajouter_document(Document.sceller("note", texte_note, "2024-02-01T00:00:00+00:00"))
    graphe.relier("loi", "note", Citation(extrait, empreinte_de_la_loi))
    graphe.affirmer("a1", "Le délai est de trente jours", ["note"], extrait=passage)
    graphe.certificat()["affirmations"][0]["statut"]      # FAIT_ETABLI ou HYPOTHESE_NON_CORROBOREE

Une arête va de la source vers le document qui la cite. Deux types seulement entrent dans le graphe :
- FILIATION_PROUVEE : l'extrait est retrouvé mot pour mot dans la source et dans la cible, la cible porte la référence `[source]`, la
  source n'est pas postérieure à la cible, et les empreintes SHA-256 concordent (scellée, recalculée, notée par le citant).
- ORIGINE_PLAUSIBLE : simple proximité, sans citation vérifiée. Une citation introuvable est rétrogradée ici, jamais promue.
Un lien contredit par les faits (anachronisme, empreinte altérée, boucle de citations) est REJETE_Z3 et sort du graphe.

Preuves Z3. Chaque règle est démontrée par l'absurde (sa négation est UNSAT avec les faits relevés) ; une règle violée rend le cœur
minimal des faits en cause. L'acyclicité est un rang entier strictement croissant : elle attrape aussi les boucles entre documents de
même horodatage, que la seule chronologie laisse passer. La chaîne doit atteindre une source primaire intacte. Tout résultat
indéterminé (délai dépassé) vaut absence de preuve.

Politique épistémique. FAIT_ETABLI exige que le passage soit cité à chaque saut, de l'appui jusqu'à la source primaire, par des
filiations prouvées. Tout le reste est HYPOTHESE_NON_CORROBOREE, quel que soit le score de proximité.

Limites. FAIT_ETABLI veut dire « remonte à une source primaire », pas « vrai ». L'appelant déclare les horodatages, les sources primaires
et la fidélité de l'affirmation à son extrait. Le sceau du certificat n'est pas une signature : seul le rejeu sur les documents
(`verifier_certificat(certificat, graphe)`) détecte un certificat réécrit puis rescellé.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from pathlib import Path

import z3

VERSION = "2.2.0"
SCHEMA = "usine-gnj/filiation-prouvee/1"
FILIATION_PROUVEE, ORIGINE_PLAUSIBLE, REJETE = "FILIATION_PROUVEE", "ORIGINE_PLAUSIBLE", "REJETE_Z3"
FAIT_ETABLI, HYPOTHESE = "FAIT_ETABLI", "HYPOTHESE_NON_CORROBOREE"
PROUVEE, VIOLEE, INDETERMINEE = "PROUVEE", "VIOLEE", "INDETERMINEE"
SEUIL_PROXIMITE = 0.2
MIN_MOTS_EXTRAIT = 3        # en dessous, un extrait se retrouve partout et ne prouve rien
DELAI_Z3_MS = 5_000

ANACHRONISME, CYCLE, AUTO_CITATION = "ANACHRONISME", "CYCLE_DE_CITATIONS", "AUTO_CITATION"
SOURCE_ALTEREE, CIBLE_ALTEREE, EMPREINTE_DISCORDANTE = "SOURCE_ALTEREE", "CIBLE_ALTEREE", "EMPREINTE_CITEE_DISCORDANTE"
ABSENT_SOURCE, ABSENT_CIBLE, SANS_REFERENCE = "EXTRAIT_ABSENT_DE_LA_SOURCE", "EXTRAIT_ABSENT_DE_LA_CIBLE", "REFERENCE_ABSENTE"
SANS_CITATION, TROP_LOIN = "SANS_CITATION", "PROXIMITE_INSUFFISANTE"
SANS_APPUI, PASSAGE_ABSENT, APPUI_ALTERE = "SANS_APPUI", "PASSAGE_ABSENT_DE_L_APPUI", "APPUI_ALTERE"
SEULEMENT_PLAUSIBLE, LIEN_REJETE = "ORIGINE_SEULEMENT_PLAUSIBLE", "LIEN_REJETE_EN_AMONT"
NON_TRANSMIS, SANS_PRIMAIRE = "PASSAGE_NON_TRANSMIS", "SANS_SOURCE_PRIMAIRE"

LIMITES = ("Prouve la filiation jusqu'à une source primaire, pas la véracité de cette source.",
           "Horodatages, statut primaire et fidélité de l'affirmation à son extrait sont déclarés par l'appelant.",
           "Le sceau SHA-256 n'est pas une signature : rejouer sur les documents pour détecter un certificat rescellé.")

_EPOQUE = datetime(1970, 1, 1, tzinfo=UTC)
_RE_EMPREINTE = re.compile(r"[0-9a-f]{64}")
_RE_MOT = re.compile(r"\w+")


def _canonique(objet) -> str:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha256(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def _normaliser(texte: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", texte).replace("\u2019", "'").casefold().split())


def contient_extrait(texte: str, extrait: str) -> bool:
    """Extrait retrouvé mot pour mot (casse et espaces mis à part), sans couper un mot ni un nombre."""
    cherche = _normaliser(extrait)
    if len(_RE_MOT.findall(cherche)) < MIN_MOTS_EXTRAIT:
        return False
    avant = r"(?<!\w)" + (r"(?<!\d[., '])(?<![-\u2212])" if cherche[0].isdigit() else "")
    apres = r"(?!\w)" + (r"(?![., ']\d)" if cherche[-1].isdigit() else "")
    return re.search(avant + re.escape(cherche) + apres, _normaliser(texte)) is not None


def proximite_lexicale(a: str, b: str) -> float:
    """Cosinus des ensembles de mots de quatre lettres et plus, de 0 à 1."""
    mots_a, mots_b = ({mot for mot in _RE_MOT.findall(_normaliser(texte)) if len(mot) > 3} for texte in (a, b))
    return round(len(mots_a & mots_b) / math.sqrt(len(mots_a) * len(mots_b)), 6) if mots_a and mots_b else 0.0


def _verifier_empreinte(valeur: str) -> None:
    if not isinstance(valeur, str) or not _RE_EMPREINTE.fullmatch(valeur):
        raise ValueError("Empreinte SHA-256 attendue : 64 chiffres hexadécimaux en minuscules.")


@dataclass(frozen=True, slots=True)
class Document:
    """Document archivé. L'empreinte scelle aussi la date et le statut primaire : antidater un document se voit."""

    identifiant: str
    contenu: str
    horodatage: datetime | str
    empreinte: str
    primaire: bool = False

    def __post_init__(self):
        if not self.identifiant.strip():
            raise ValueError("Identifiant de document vide.")
        date = datetime.fromisoformat(self.horodatage) if isinstance(self.horodatage, str) else self.horodatage
        if date.utcoffset() is None:
            raise ValueError(f"Horodatage sans fuseau pour « {self.identifiant} » : l'ordre serait ambigu.")
        object.__setattr__(self, "horodatage", date.astimezone(UTC))
        _verifier_empreinte(self.empreinte)

    @classmethod
    def sceller(cls, identifiant: str, contenu: str, horodatage: datetime | str, primaire: bool = False) -> Document:
        """Scelle un document au moment de l'archivage."""
        provisoire = cls(identifiant, contenu, horodatage, "0" * 64, primaire)
        return cls(identifiant, contenu, provisoire.horodatage, provisoire.recalculer(), primaire)

    @property
    def instant(self) -> int:
        """Microsecondes depuis 1970, en entier exact."""
        return (self.horodatage - _EPOQUE) // timedelta(microseconds=1)

    def recalculer(self) -> str:
        return _sha256(_canonique([self.identifiant, self.contenu, self.instant, bool(self.primaire)]))

    @property
    def intact(self) -> bool:
        return self.recalculer() == self.empreinte


@dataclass(frozen=True, slots=True)
class Citation:
    """Passage repris, et empreinte de la source notée par celui qui la cite."""

    extrait: str
    empreinte_source: str

    def __post_init__(self):
        _verifier_empreinte(self.empreinte_source)


@dataclass(frozen=True, slots=True)
class Lien:
    source: str
    cible: str
    citation: Citation | None = None
    score: float | None = None


@dataclass(frozen=True, slots=True)
class Affirmation:
    identifiant: str
    texte: str
    appuis: tuple[str, ...]
    extrait: str


@dataclass(frozen=True, slots=True)
class VerdictLien:
    lien: Lien
    statut: str
    motifs: tuple[str, ...]
    obligations: Mapping[str, str]
    coeurs: Mapping[str, tuple[str, ...]]
    proximite: float


@dataclass(frozen=True, slots=True)
class VerdictAffirmation:
    affirmation: Affirmation
    statut: str
    chaine: tuple[str, ...]     # de la source primaire à l'appui
    motifs: tuple[str, ...]
    preuve: str


class VerificateurFiliationZ3:
    """Juge les liens, l'acyclicité et la continuité des chaînes. Contexte Z3 propre à l'instance."""

    def __init__(self, delai_ms: int = DELAI_Z3_MS):
        self.ctx = z3.Context()
        self.delai_ms = delai_ms

    def _solveur(self) -> z3.Solver:
        solveur = z3.Solver(ctx=self.ctx)
        solveur.set("timeout", self.delai_ms)
        return solveur

    def _coeur(self, faits: Mapping[str, z3.BoolRef], socle: Iterable[z3.BoolRef] = ()) -> tuple[str, ...]:
        """Cœur minimal, réduit par retrait dans un ordre fixe ; vide si les faits ne se contredisent pas."""
        solveur = self._solveur()
        solveur.add(*socle)
        gardes = {nom: z3.Bool(f"garde:{nom}", self.ctx) for nom in faits}
        solveur.add(*(z3.Implies(gardes[nom], faits[nom]) for nom in faits))
        restants = list(faits)
        if solveur.check(*gardes.values()) != z3.unsat:
            return ()
        for nom in faits:
            essai = [autre for autre in restants if autre != nom]
            if solveur.check(*(gardes[autre] for autre in essai)) == z3.unsat:
                restants = essai
        return tuple(restants)

    def verifier_lien(self, lien: Lien, source: Document, cible: Document) -> VerdictLien:
        """Classe un lien. Les règles de citation ne rétrogradent que le lien ; les autres le rejettent."""
        ctx, citation = self.ctx, lien.citation
        proximite = proximite_lexicale(source.contenu, cible.contenu) if lien.score is None else lien.score
        faits: dict[str, z3.BoolRef] = {}

        def entier(nom, valeur):
            variable = z3.Int(nom, ctx)
            faits[nom] = variable == z3.IntVal(valeur, ctx)
            return variable

        def empreinte(nom, valeur):
            variable = z3.BitVec(nom, 256, ctx)
            faits[nom] = variable == z3.BitVecVal(int(valeur, 16), 256, ctx)
            return variable

        def constat(nom, valeur):
            variable = z3.Bool(nom, ctx)
            faits[nom] = variable == z3.BoolVal(bool(valeur), ctx)
            return variable

        reel = z3.Real("proximite", ctx)
        fraction = Fraction(proximite)
        faits["proximite"] = reel == z3.Q(fraction.numerator, fraction.denominator, ctx)
        seuil = Fraction(SEUIL_PROXIMITE)
        scellee = empreinte("empreinte_source_scellee", source.empreinte)
        bloquantes = {
            AUTO_CITATION: constat("documents_distincts", source.identifiant != cible.identifiant),
            ANACHRONISME: entier("horodatage_source", source.instant) <= entier("horodatage_cible", cible.instant),
            SOURCE_ALTEREE: empreinte("empreinte_source_recalculee", source.recalculer()) == scellee,
            CIBLE_ALTEREE: empreinte("empreinte_cible_recalculee", cible.recalculer())
            == empreinte("empreinte_cible_scellee", cible.empreinte)}
        formelles = {SANS_CITATION: constat("citation_fournie", citation is not None)}
        if citation is not None:
            bloquantes[EMPREINTE_DISCORDANTE] = empreinte("empreinte_citee", citation.empreinte_source) == scellee
            formelles = {
                ABSENT_SOURCE: constat("extrait_dans_source", contient_extrait(source.contenu, citation.extrait)),
                ABSENT_CIBLE: constat("extrait_dans_cible", contient_extrait(cible.contenu, citation.extrait)),
                SANS_REFERENCE: constat("reference_dans_cible", f"[{source.identifiant}]" in cible.contenu)}
        regles = {**bloquantes, **formelles, TROP_LOIN: reel >= z3.Q(seuil.numerator, seuil.denominator, ctx)}

        solveur = self._solveur()
        solveur.add(*faits.values())
        if solveur.check() != z3.sat:
            raise RuntimeError("Faits relevés incohérents ou indéterminés : aucune preuve ne vaudrait.")
        obligations, coeurs = {}, {}
        for motif, regle in regles.items():
            solveur.push()
            solveur.add(z3.Not(regle))
            reponse = solveur.check()
            solveur.pop()
            obligations[motif] = PROUVEE if reponse == z3.unsat else VIOLEE if reponse == z3.sat else INDETERMINEE
            if reponse == z3.sat:
                coeurs[motif] = self._coeur(faits, (regle,))
        manques = {motif for motif, etat in obligations.items() if etat != PROUVEE}
        if manques.isdisjoint(bloquantes) and manques.isdisjoint(formelles):
            statut, manques = FILIATION_PROUVEE, set()      # une citation vérifiée n'a pas besoin de proximité
        elif manques.isdisjoint(bloquantes) and TROP_LOIN not in manques:
            statut = ORIGINE_PLAUSIBLE
        else:
            statut = REJETE
        return VerdictLien(lien, statut, tuple(m for m in regles if m in manques), obligations, coeurs, proximite)

    def verifier_acyclicite(self, liens: Iterable[tuple[str, str]]) -> tuple[bool, tuple[str, ...]]:
        """(acyclique, cœur minimal) : existe-t-il un rang entier qui croît strictement de chaque source vers sa cible ?"""
        rangs: dict[str, z3.ArithRef] = {}
        contraintes = {}
        for source, cible in liens:
            for nom in (source, cible):
                rangs.setdefault(nom, z3.Int(f"rang:{nom}", self.ctx))
            contraintes[f"{source} -> {cible}"] = rangs[source] < rangs[cible]
        solveur = self._solveur()
        solveur.add(*contraintes.values())
        if solveur.check() == z3.sat:
            return True, ()
        return False, self._coeur(contraintes)

    def chaine_existe(self, appui: str, documents: Mapping[str, Document], aretes: Iterable[tuple[str, str, bool]]) -> str:
        """PROUVEE si l'appui remonte à une source primaire intacte par des arêtes utilisables, VIOLEE si Z3 l'exclut."""
        entrantes: dict[str, list[tuple[str, bool]]] = {}
        for source, cible, utilisable in aretes:
            entrantes.setdefault(cible, []).append((source, utilisable))
        amont, file = {appui}, deque([appui])
        while file:
            for source, _ in entrantes.get(file.popleft(), ()):
                if source not in amont:
                    amont.add(source)
                    file.append(source)
        atteint = {nom: z3.Bool(f"atteint:{nom}", self.ctx) for nom in sorted(amont)}
        rang = {nom: z3.Int(f"rang:{nom}", self.ctx) for nom in sorted(amont)}
        solveur = self._solveur()
        for nom in sorted(amont):
            racine = z3.BoolVal(bool(documents[nom].primaire and documents[nom].intact), self.ctx)
            sauts = [z3.And(z3.BoolVal(utilisable, self.ctx), atteint[source], rang[source] < rang[nom])
                     for source, utilisable in entrantes.get(nom, ())]
            solveur.add(z3.Implies(atteint[nom], z3.Or(racine, *sauts)))
        solveur.add(atteint[appui])
        reponse = solveur.check()
        return PROUVEE if reponse == z3.sat else VIOLEE if reponse == z3.unsat else INDETERMINEE


class GrapheFiliation:
    """Documents, liens et affirmations ; `analyser` les juge, `certificat` en rend compte."""

    def __init__(self, verificateur: VerificateurFiliationZ3 | None = None):
        self.verificateur = verificateur or VerificateurFiliationZ3()
        self.documents: dict[str, Document] = {}
        self.liens: list[Lien] = []
        self.affirmations: dict[str, Affirmation] = {}
        self._analyse: tuple[tuple[VerdictLien, ...], tuple[VerdictAffirmation, ...]] | None = None

    def ajouter_document(self, document: Document) -> None:
        if document.identifiant in self.documents:
            raise ValueError(f"Document déjà présent : « {document.identifiant} ».")
        self.documents[document.identifiant] = document
        self._analyse = None

    def _exiger(self, *identifiants: str) -> None:
        for identifiant in identifiants:
            if identifiant not in self.documents:
                raise KeyError(f"Document inconnu : « {identifiant} ».")

    def relier(self, source: str, cible: str, citation: Citation | None = None, score: float | None = None) -> None:
        """Propose un lien ; son type est jugé, jamais déclaré. `score` : proximité sémantique externe, sinon lexicale."""
        self._exiger(source, cible)
        if score is not None and not (math.isfinite(score) and 0 <= score <= 1):
            raise ValueError("Le score de proximité doit être compris entre 0 et 1.")
        lien = Lien(source, cible, citation, score)
        if lien not in self.liens:
            self.liens.append(lien)
            self._analyse = None

    def affirmer(self, identifiant: str, texte: str, appuis: Iterable[str] = (), extrait: str | None = None) -> None:
        """Rattache une affirmation à ses documents d'appui. `extrait` : le passage qui la porte, à défaut son texte."""
        if isinstance(appuis, str):
            raise TypeError("`appuis` attend une liste d'identifiants.")
        appuis = tuple(dict.fromkeys(appuis))
        self._exiger(*appuis)
        if identifiant in self.affirmations:
            raise ValueError(f"Affirmation déjà présente : « {identifiant} ».")
        self.affirmations[identifiant] = Affirmation(identifiant, texte, appuis, texte if extrait is None else extrait)
        self._analyse = None

    def analyser(self) -> tuple[tuple[VerdictLien, ...], tuple[VerdictAffirmation, ...]]:
        if self._analyse is None:
            juges = [self.verificateur.verifier_lien(lien, self.documents[lien.source], self.documents[lien.cible])
                     for lien in self.liens]
            verdicts = self._ecarter_cycles(juges)
            self._analyse = verdicts, tuple(self._juger(a, verdicts) for a in self.affirmations.values())
        return self._analyse

    def _ecarter_cycles(self, verdicts: list[VerdictLien]) -> tuple[VerdictLien, ...]:
        """Rejette toute citation prise dans une boucle, puis fait prouver par Z3 que le reste est acyclique."""
        # Sur une boucle, les horodatages croissent et reviennent au départ : ils sont tous égaux.
        voisins: dict[str, set[str]] = {}
        prouvees = {(v.lien.source, v.lien.cible) for v in verdicts if v.statut == FILIATION_PROUVEE}
        simultanees = sorted((s, c) for s, c in prouvees if self.documents[s].instant == self.documents[c].instant)
        for source, cible in simultanees:
            voisins.setdefault(source, set()).add(cible)
        boucles = [(s, c) for s, c in simultanees if s in self._accessibles(c, voisins)]
        coeur: tuple[str, ...] = ()
        if boucles:
            acyclique, coeur = self.verificateur.verifier_acyclicite(boucles)
            if acyclique:
                raise RuntimeError("Désaccord entre le parcours du graphe et Z3 sur une boucle de citations.")
        if not self.verificateur.verifier_acyclicite(sorted(prouvees - set(boucles)))[0]:
            raise RuntimeError("Acyclicité non démontrée : aucun certificat ne peut être rendu.")
        rendus = []
        for v in verdicts:
            if v.statut == FILIATION_PROUVEE:
                if (v.lien.source, v.lien.cible) in boucles:
                    v = VerdictLien(v.lien, REJETE, (CYCLE,), {**v.obligations, CYCLE: VIOLEE}, {**v.coeurs, CYCLE: coeur}, v.proximite)
                else:
                    v = VerdictLien(v.lien, v.statut, v.motifs, {**v.obligations, CYCLE: PROUVEE}, v.coeurs, v.proximite)
            rendus.append(v)
        return tuple(rendus)

    @staticmethod
    def _accessibles(depart: str, voisins: Mapping[str, Iterable[str]]) -> dict[str, str | None]:
        """Parcours en largeur : chaque nœud accessible et son prédécesseur."""
        vus: dict[str, str | None] = {depart: None}
        file = deque([depart])
        while file:
            courant = file.popleft()
            for suivant in sorted(voisins.get(courant, ())):
                if suivant not in vus:
                    vus[suivant] = courant
                    file.append(suivant)
        return vus

    def _juger(self, affirmation: Affirmation, verdicts: tuple[VerdictLien, ...]) -> VerdictAffirmation:
        aretes, sources = [], {}
        for v in verdicts:
            utilisable = v.statut == FILIATION_PROUVEE and contient_extrait(v.lien.citation.extrait, affirmation.extrait)
            aretes.append((v.lien.source, v.lien.cible, utilisable))
            if utilisable:
                sources.setdefault(v.lien.cible, set()).add(v.lien.source)
        motifs, preuve = set() if affirmation.appuis else {SANS_APPUI}, VIOLEE
        for appui in affirmation.appuis:
            document = self.documents[appui]
            if not document.intact:
                motifs.add(APPUI_ALTERE)
                continue
            if not contient_extrait(document.contenu, affirmation.extrait):
                motifs.add(PASSAGE_ABSENT)
                continue
            etat = self.verificateur.chaine_existe(appui, self.documents, aretes)
            vus = self._accessibles(appui, sources)
            racine = next((nom for nom in vus if self.documents[nom].primaire and self.documents[nom].intact), None)
            if etat == INDETERMINEE:
                preuve = INDETERMINEE
                motifs.add(INDETERMINEE)
                continue
            if (etat == PROUVEE) != (racine is not None):
                raise RuntimeError("Désaccord entre le parcours du graphe et Z3 sur une chaîne de preuve.")
            if racine is not None:
                chaine, courant = [], racine
                while courant is not None:
                    chaine.append(courant)
                    courant = vus[courant]
                return VerdictAffirmation(affirmation, FAIT_ETABLI, tuple(chaine), (), PROUVEE)
            entrants = [v for v in verdicts if v.lien.cible in vus and v.lien.source not in vus]
            causes = {{FILIATION_PROUVEE: NON_TRANSMIS, ORIGINE_PLAUSIBLE: SEULEMENT_PLAUSIBLE, REJETE: LIEN_REJETE}[v.statut]
                      for v in entrants}
            motifs |= causes or {SANS_PRIMAIRE}
        return VerdictAffirmation(affirmation, HYPOTHESE, (), tuple(sorted(motifs)), preuve)

    def certificat(self) -> dict:
        """Certificat de provenance, identique d'un rejeu à l'autre et scellé SHA-256."""
        liens, affirmations = self.analyser()
        corps = {
            "schema": SCHEMA, "version": VERSION, "moteur": f"z3 {z3.get_version_string()}",
            "politique": {"seuil_proximite": SEUIL_PROXIMITE, "mots_extrait_minimum": MIN_MOTS_EXTRAIT,
                          "promotion_origine_plausible": False},
            "documents": [{"identifiant": d.identifiant, "horodatage": d.horodatage.isoformat(), "primaire": bool(d.primaire),
                           "empreinte_scellee": d.empreinte, "empreinte_recalculee": d.recalculer(), "intact": d.intact,
                           "sha256_contenu": _sha256(d.contenu)} for d in self.documents.values()],
            "liens": [{"source": v.lien.source, "cible": v.lien.cible, "statut": v.statut, "motifs": list(v.motifs),
                       "obligations": dict(v.obligations), "coeurs_z3": {m: list(c) for m, c in v.coeurs.items()},
                       "proximite": v.proximite, "proximite_declaree": v.lien.score is not None,
                       "citation": v.lien.citation and {"extrait": v.lien.citation.extrait,
                                                        "empreinte_source": v.lien.citation.empreinte_source}} for v in liens],
            "affirmations": [{"identifiant": v.affirmation.identifiant, "texte": v.affirmation.texte, "extrait": v.affirmation.extrait,
                              "appuis": list(v.affirmation.appuis), "statut": v.statut, "chaine": list(v.chaine),
                              "motifs": list(v.motifs), "preuve_chaine": v.preuve} for v in affirmations],
            "bilan": {**{statut: sum(v.statut == statut for v in liens) for statut in (FILIATION_PROUVEE, ORIGINE_PLAUSIBLE, REJETE)},
                      **{statut: sum(v.statut == statut for v in affirmations) for statut in (FAIT_ETABLI, HYPOTHESE)}},
            "limites": list(LIMITES)}
        return {**corps, "empreinte_certificat": _sha256(_canonique(corps))}

    def exporter_certificat(self, chemin: str | Path) -> Path:
        """Écrit le certificat en JSON lisible (UTF-8)."""
        chemin = Path(chemin)
        chemin.write_text(json.dumps(self.certificat(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        return chemin


def verifier_certificat(certificat: str | Mapping, graphe: GrapheFiliation | None = None) -> dict:
    """Contrôle le sceau et, si le graphe est fourni, rejoue l'analyse. `rejeu_concordant` vaut None sans rejeu."""
    donnees = dict(json.loads(certificat) if isinstance(certificat, str) else certificat)
    sceau = donnees.pop("empreinte_certificat", None)
    concordant = None
    if graphe is not None:
        attendu = graphe.certificat()
        # La version de Z3 peut changer d'une machine à l'autre sans que le verdict change.
        concordant = all(donnees.get(cle) == valeur for cle, valeur in attendu.items() if cle not in ("moteur", "empreinte_certificat"))
        concordant = concordant and set(donnees) == set(attendu) - {"empreinte_certificat"}
    return {"sceau_valide": sceau == _sha256(_canonique(donnees)), "rejeu_concordant": concordant}
