"""Routeur d'intentions à 0 token (étape 136) : répondre en local aux demandes structurées, sans appeler de modèle.

Deux voies, puis l'abstention :

* **Exacte.** Chaque intention décrit ses tournures (``tva {ht:montant} [ht] {taux:taux}``). Elles sont compilées en une table :
  une demande connue se résout par une lecture et un accès au dictionnaire.
* **Prédite.** Une tournure nouvelle, des mots connus dans un autre ordre par exemple, est notée par ses mots, en entiers.
  Elle n'est suivie que si la confiance atteint un seuil, si l'avance sur la deuxième intention atteint une marge, et si les
  valeurs n'ont qu'une lecture possible.
* **Abstention.** Dans le doute, le routeur ne répond pas et dit pourquoi : à l'appelant de consulter un modèle.

La voie prédite reste fermée tant que ``certifier`` n'a pas réglé ses deux seuils. Le premier écarte toute erreur sur des
exemples annotés. Le second est le plus petit pour lequel Z3 prouve, sur toutes les combinaisons de mots et pour les deux
voies, qu'ajouter ou retirer **un** mot ne fait jamais passer d'une intention à une autre : au pire, le routeur s'abstient.

Limites assumées : la preuve porte sur les mots, pas sur le sens de la demande ; remplacer un mot par un autre (« tva » par
« ttc ») change bien l'intention, et c'est voulu. Le français seul est pris en charge, et les montants sont en euros.

Essai : ``python -m src.routeur_predictif_zero_token "tva de 1 200 € à 20 %"``, ou ``--banc``.
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal
from itertools import pairwise, permutations, product
from typing import Any, NamedTuple

from src.parefeu_rgpd_rust import iban_valide, luhn_valide

EXACTE, PREDITE, ABSTENTION = "EXACTE", "PREDITE", "ABSTENTION"
SEUIL_MINIMAL = 600  # pour mille
TOURNURES_MAX = 20_000
LONGUEUR_MAX = 500
POIDS = 60
# Marques des valeurs lues : en capitales, donc impossibles à écrire dans une demande, qui est mise en minuscules.
ACCEPTE = {"montant": "NDM", "taux": "T", "nombre": "N", "siren": "N", "date": "J", "iban": "I"}
ILLISIBLE = "Q"
MOIS = ("janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout", "septembre", "octobre", "novembre", "decembre")
VIDES = frozenset({
    "a", "au", "aux", "bien", "bonjour", "ce", "d", "de", "des", "du", "en", "est", "il", "l", "la", "le", "les",
    "m", "me", "merci", "moi", "plait", "pour", "que", "quel", "quelle", "quelles", "quels", "s", "se", "stp",
    "sur", "svp", "t", "te", "un", "une", "vous", "y"})
BLOQUANTS = frozenset({
    "annule", "aucun", "aucune", "exonere", "exoneree", "hors", "jamais", "ne", "ni", "non", "pas", "pourquoi",
    "sans", "sauf", "si"})

SYNONYMES = (("hors taxes", "ht"), ("hors taxe", "ht"), ("toutes taxes comprises", "ttc"))
_ACCENTS = str.maketrans({
    **dict(zip("àâäáãéèêëíìîïóòôöõúùûüçñ", "aaaaaeeeeiiiiooooouuuucn", strict=True)), "œ": "oe", "æ": "ae", "−": "-", "–": "-",
    **dict.fromkeys("\u00a0\u202f\u2009\t\r\n", " "), **{chr(c): None for c in range(0x300, 0x370)}})
_LEXEMES = re.compile(
    rf"""(?P<mot>[^\W\d_]+(?!\w))
    |(?P<date>(?<![\w/.-])(?:\d{{4}}-\d\d-\d\d|\d{{1,2}}(?P<trait>[/.-])\d{{1,2}}(?P=trait)\d{{4}}|\d{{1,2}}(?:er)?\ (?:{"|".join(MOIS)})\ \d{{4}})
         (?![\w/-]|\.\d))
    |(?P<iban>(?<!\w)[a-z]{{2}}\d\d\ ?[a-z0-9]{{4}}(?:\ ?(?=[a-z]*\d)[a-z0-9]{{4}}){{1,6}}(?:\ ?(?=[a-z]*\d)[a-z0-9]{{1,3}})?(?!\w))
    |(?P<nombre>(?<![\w.,/-])-?(?:\d{{1,3}}(?:\ \d{{3}})+|\d+)(?:[.,]\d+)?)
         (?:\ ?(?P<unite>%|pour\ ?cents?|€|euros?|eur)(?!\w)|(?![\w/]|[.,]\d|-\d))
    |[.,:;?!'’"«»](?!\d)|(?<=[a-z])-(?=[a-z])
    |(?P<reste>\w+|\S)""", re.VERBOSE)
_ELEMENT = re.compile(r"\[([^]]*)\]|\(([^)]*)\)|\{(\w+):(\w+)\}|([^\s\[({]+)")


class ErreurRouteur(ValueError):
    """Catalogue ou exemples contradictoires : rien n'est mis en service."""


class Intention(NamedTuple):
    """Demande que l'on sait résoudre : ses tournures, et la fonction appelée avec les valeurs lues, par leur nom."""

    nom: str
    tournures: tuple[str, ...]
    calcul: Callable[..., Any]


class Reponse(NamedTuple):
    """Issue d'une demande. ``motif`` n'est rempli qu'en cas d'abstention ; ``confiance`` est en millièmes."""

    voie: str
    intention: str | None = None
    valeurs: dict[str, Any] | None = None
    resultat: Any = None
    confiance: int = 0
    motif: str = ""


def _jour(texte: str) -> date:
    morceaux = re.split(r"[/. -]", texte)
    if len(morceaux[0]) == 4:
        return date(*map(int, morceaux))
    jour, mois, annee = morceaux
    return date(int(annee), MOIS.index(mois) + 1 if mois in MOIS else int(mois), int(jour.removesuffix("er")))


def _taux(texte: str) -> Decimal:
    taux = Decimal(texte)
    if not 0 <= taux <= 100:
        raise ValueError(f"taux hors de 0 à 100 % : {texte}")
    return taux


_CONVERTIR = {"montant": Decimal, "taux": _taux, "nombre": int, "siren": str, "date": _jour,
              "iban": lambda texte: texte.replace(" ", "").upper()}


def lire(demande: str) -> tuple[list[str], list[str]]:
    """Mots utiles et marques de valeurs dans l'ordre, puis le texte de chaque valeur."""
    jetons, valeurs = [], []
    texte = demande.lower().translate(_ACCENTS)
    for locution, mot in SYNONYMES:
        texte = texte.replace(locution, mot)
    for lu in _LEXEMES.finditer(texte):
        genre = lu.lastgroup
        if genre == "mot":
            if lu[0] not in VIDES:
                jetons.append(lu[0])
        elif genre in ("nombre", "unite"):
            brut = lu["nombre"]
            entiere, virgule, decimales = brut.replace(".", ",").partition(",")
            # « 1.200 » se lit mille deux cents ou un virgule deux : on ne devine pas.
            ambigu = len(decimales) == 3 and len(entiere.lstrip("-")) <= 3 and entiere.strip("-0")
            if ambigu or len(brut) > 20:
                jetons.append(ILLISIBLE)
                continue
            jetons.append(("D" if virgule else "N") if genre == "nombre" else "T" if lu["unite"][0] in "%p" else "M")
            valeurs.append(brut.replace(" ", "").replace(",", "."))
        elif genre:
            jetons.append({"date": "J", "iban": "I"}.get(genre, ILLISIBLE))
            if genre != "reste":
                valeurs.append(lu[0])
    return jetons, valeurs


def _deplier(tournure: str) -> Iterable[tuple[str, tuple[str, ...]]]:
    """Toutes les formes d'une tournure : suite de jetons attendue, et noms des valeurs dans l'ordre."""
    choix: list[list[tuple[str, str]]] = []
    for facultatif, groupe, nom, genre, mot in _ELEMENT.findall(tournure):
        if nom:
            if genre not in ACCEPTE:
                raise ErreurRouteur(f"type inconnu dans « {tournure} » : {genre}")
            choix.append([(marque, nom) for marque in ACCEPTE[genre]])
        else:
            formes = [(" ".join(lire(forme)[0]), "") for forme in (facultatif or groupe or mot).split("|")]
            choix.append(formes + [("", "")] * bool(facultatif))
    for forme in product(*choix):
        yield " ".join(texte for texte, _ in forme if texte), tuple(nom for _, nom in forme if nom)


class RouteurZeroToken:
    """Table des tournures et poids des mots d'un catalogue d'intentions."""

    def __init__(self, intentions: Sequence[Intention] | None = None) -> None:
        self.intentions = tuple(CATALOGUE if intentions is None else intentions)
        self.seuil: int | None = None
        self.marge: int | None = None
        self._table: dict[str, tuple[int, tuple[str, ...]]] = {}
        self._types: list[dict[str, str]] = []
        porteurs: dict[str, set[int]] = {}
        for rang, intention in enumerate(self.intentions):
            types = {nom: genre for t in intention.tournures for _, _, nom, genre, _ in _ELEMENT.findall(t) if nom}
            self._types.append(types)
            for tournure in intention.tournures:
                for forme, noms in _deplier(tournure):
                    if not noms or sorted(noms) != sorted(types):
                        raise ErreurRouteur(f"« {tournure} » doit donner une fois chaque valeur de {intention.nom}")
                    if self._table.setdefault(forme, (rang, noms)) != (rang, noms):
                        raise ErreurRouteur(f"deux lectures pour « {forme} » ({intention.nom})")
                    if len(self._table) > TOURNURES_MAX:
                        raise ErreurRouteur(f"plus de {TOURNURES_MAX} tournures : réduire les choix facultatifs")
                    for mot in forme.split():
                        if mot.islower():
                            porteurs.setdefault(mot, set()).add(rang)
        # Plus un mot est partagé entre intentions, moins il compte ; un mot inconnu pèse le maximum contre la confiance.
        self._poids = {mot: (max(1, POIDS // len(rangs)), tuple(sorted(rangs))) for mot, rangs in sorted(porteurs.items())}

    def _resoudre(self, voie: str, rang: int, noms: Sequence[str], textes: Sequence[str], confiance: int) -> Reponse:
        intention, types = self.intentions[rang], self._types[rang]
        try:
            valeurs = {nom: _CONVERTIR[types[nom]](texte) for nom, texte in zip(noms, textes, strict=True)}
            return Reponse(voie, intention.nom, valeurs, intention.calcul(**valeurs), confiance)
        except (ValueError, ArithmeticError) as erreur:
            return Reponse(ABSTENTION, intention.nom, motif=f"valeur refusée : {erreur}")

    def router(self, demande: str) -> Reponse:
        """Résout la demande en local, ou s'abstient. Aucun modèle n'est appelé."""
        if len(demande) > LONGUEUR_MAX:
            return Reponse(ABSTENTION, motif=f"demande de plus de {LONGUEUR_MAX} caractères")
        jetons, textes = lire(demande)
        connue = self._table.get(" ".join(jetons))
        if connue is not None:
            return self._resoudre(EXACTE, *connue, textes, 1000)
        if self.seuil is None or self.marge is None:
            return Reponse(ABSTENTION, motif="tournure inconnue, et voie prédite non certifiée")
        return self._predire(jetons, textes)

    def _noter(self, mots: Iterable[str]) -> tuple[int, int, int, int]:
        """Meilleure intention, son score, celui de la suivante, et le total des poids de la demande."""
        notes, total = [0] * len(self.intentions), 0
        for mot in mots:
            poids, rangs = self._poids.get(mot, (POIDS, ()))
            total += poids
            for rang in rangs:
                notes[rang] += poids
        meilleure = max(range(len(notes)), key=notes.__getitem__)
        return meilleure, notes[meilleure], max((n for r, n in enumerate(notes) if r != meilleure), default=0), total

    def _lecture_unique(self, rang: int, marques: Sequence[str]) -> tuple[str, ...] | None:
        """Noms des valeurs dans l'ordre de la demande, s'il n'y a qu'une façon de les attribuer."""
        types = self._types[rang]
        if len(marques) != len(types):
            return None
        lectures = [ordre for ordre in permutations(types) if all(m in ACCEPTE[types[n]] for m, n in zip(marques, ordre, strict=True))]
        return lectures[0] if len(lectures) == 1 else None

    def _predire(self, jetons: Sequence[str], textes: Sequence[str]) -> Reponse:
        mots = {jeton for jeton in jetons if jeton.islower()}
        if ILLISIBLE in jetons or not mots:
            return Reponse(ABSTENTION, motif="valeur ou symbole illisible" if mots else "aucun mot utile")
        for valeur, suivant in pairwise(jetons):
            if valeur in ("N", "D") and suivant.islower() and suivant not in self._poids:
                return Reponse(ABSTENTION, motif=f"unité inconnue : {suivant}")
        rang, note, rivale, total = self._noter(mots)
        confiance, nom = 1000 * note // total, self.intentions[rang].nom
        if 1000 * note < self.seuil * total or 1000 * (note - rivale) < self.marge * total:
            return Reponse(ABSTENTION, nom, confiance=confiance, motif="confiance ou marge insuffisante")
        if any(rang not in self._poids.get(mot, (0, ()))[1] for mot in mots & BLOQUANTS):
            return Reponse(ABSTENTION, nom, confiance=confiance, motif="négation ou exclusion dans la demande")
        noms = self._lecture_unique(rang, [jeton for jeton in jetons if not jeton.islower()])
        if noms is None:
            return Reponse(ABSTENTION, nom, confiance=confiance, motif="valeurs manquantes, en trop ou ambiguës")
        return self._resoudre(PREDITE, rang, noms, textes, confiance)

    def _paires_confusibles(self) -> list[tuple[int, int]]:
        """Couples ordonnés d'intentions que les mêmes valeurs peuvent servir : les seules qu'un mot peut faire confondre."""
        genres = [list(types.values()) for types in self._types]
        return [(i, j) for i, a in enumerate(genres) for j, b in enumerate(genres) if i != j and len(a) == len(b)
                and any(all(set(ACCEPTE[x]) & set(ACCEPTE[y]) for x, y in zip(a, ordre, strict=True)) for ordre in permutations(b))]

    def certifier(self, exemples: Iterable[tuple[str, str | None]] | None = None,
                  seuil_minimal: int = SEUIL_MINIMAL) -> dict[str, Any]:
        """Règle les deux seuils, ouvre la voie prédite et rend le certificat scellé. ``None`` annote une demande hors sujet."""
        import z3  # une seconde d'import : inutile à la voie exacte

        annotes = list(EXEMPLES if exemples is None else exemples)
        self.seuil, self.marge = max(1, seuil_minimal), 1
        for demande, attendue in annotes:
            reponse = self.router(demande)
            if reponse.voie != ABSTENTION and reponse.intention != attendue:
                if reponse.voie == EXACTE or reponse.confiance >= 1000:
                    self.seuil = self.marge = None
                    raise ErreurRouteur(f"« {demande} » est comprise comme {reponse.intention}, pas comme {attendue}")
                self.seuil = reponse.confiance + 1

        sacs: list[set[frozenset[str]]] = [set() for _ in self.intentions]  # mots de chaque tournure connue
        for forme, (rang, _) in self._table.items():
            jetons = forme.split()
            sacs[rang].add(frozenset(j for j in jetons if j.islower()))
            for place, jeton in enumerate(jetons):
                voisine = self._table.get(" ".join(jetons[:place] + jetons[place + 1:])) if jeton.islower() else None
                if voisine is not None and voisine[0] != rang:
                    self.seuil = self.marge = None
                    raise ErreurRouteur(f"« {forme} » change d'intention si l'on retire « {jeton} »")

        solveur, mots = z3.Solver(), list(self._poids)
        solveur.set("timeout", 20_000)
        avant, apres = ([z3.Bool(f"{moment}_{mot}") for mot in mots] for moment in ("avant", "apres"))
        inconnus, inconnus_apres = z3.Ints("inconnus inconnus_apres")
        solveur.add(inconnus >= 0, inconnus_apres >= inconnus, *(z3.Implies(a, b) for a, b in zip(avant, apres, strict=True)))
        solveur.add(z3.Sum([z3.If(b, 1, 0) - z3.If(a, 1, 0) for a, b in zip(avant, apres, strict=True)])
                    + inconnus_apres - inconnus == 1)
        mesures = []
        for presents, etrangers in ((avant, inconnus), (apres, inconnus_apres)):
            notes = [z3.Sum([z3.If(x, self._poids[mot][0], 0) for x, mot in zip(presents, mots, strict=True)
                             if rang in self._poids[mot][1]]) for rang in range(len(self.intentions))]
            total = z3.Sum([z3.If(x, self._poids[mot][0], 0) for x, mot in zip(presents, mots, strict=True)] + [POIDS * etrangers])
            connues = [z3.And(etrangers == 0, z3.Or([z3.And([x if mot in sac else z3.Not(x) for x, mot in zip(presents, mots, strict=True)])
                                                     for sac in sorted(formes, key=sorted)])) for formes in sacs]
            mesures.append((notes, total, connues))
        paires = self._paires_confusibles()

        def bascule(marge: int) -> dict[str, list[str]] | None:
            """Demande suivie dont un mot de plus change l'intention, ou ``None`` si Z3 prouve qu'il n'y en a pas."""
            def suivie(rang: int, notes: list, total: Any, _: list) -> Any:
                return z3.And(total > 0, 1000 * notes[rang] >= self.seuil * total,
                              *(1000 * (notes[rang] - n) >= marge * total for r, n in enumerate(notes) if r != rang))
            solveur.push()
            solveur.add(z3.Or([z3.Or(z3.And(z3.Or(suivie(i, *mesures[0]), mesures[0][2][i]), suivie(j, *mesures[1])),
                                     z3.And(suivie(i, *mesures[0]), mesures[1][2][j])) for i, j in paires]))
            verdict = solveur.check()
            temoin = None
            if verdict == z3.sat:
                modele = solveur.model()
                temoin = {moment: [m for m, x in zip(mots, xs, strict=True) if z3.is_true(modele.eval(x, model_completion=True))]
                          for moment, xs in (("avant", avant), ("apres", apres))}
            solveur.pop()
            if verdict == z3.unknown:
                self.seuil = self.marge = None
                raise ErreurRouteur("Z3 n'a pas conclu : voie prédite laissée fermée")
            return temoin

        bas, haut, temoin = 0, 1000, None  # une marge plus grande admet moins de demandes : la recherche peut être dichotomique
        while haut - bas > 1:
            milieu = (bas + haut) // 2
            trouve = bascule(milieu)
            bas, haut, temoin = (bas, milieu, temoin) if trouve is None else (milieu, haut, trouve)
        if bascule(haut) is not None:
            self.seuil = self.marge = None
            raise ErreurRouteur("aucune marge ne sépare ces intentions")
        self.marge = haut
        justes = sum(r.voie != ABSTENTION for r, (_, a) in ((self.router(d), (d, a)) for d, a in annotes) if a is not None)
        certificat = {
            "catalogue": hashlib.sha256(json.dumps([i[:2] for i in self.intentions], ensure_ascii=False).encode()).hexdigest(),
            "tournures": len(self._table), "mots": len(mots), "seuil": self.seuil, "marge": self.marge,
            "propriete": "un mot ajouté ou retiré ne fait jamais changer d'intention", "verdict": "PROUVE_Z3",
            "contre_exemple_sous_la_marge": temoin, "exemples": len(annotes), "erreurs": 0,
            "couverture": f"{justes}/{sum(a is not None for _, a in annotes)}"}
        scelle = json.dumps(certificat, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return {**certificat, "sceau": hashlib.sha256(scelle.encode()).hexdigest()}


def _cents(montant: Decimal) -> Decimal:
    return montant.quantize(Decimal("0.01"), ROUND_HALF_UP)


_V = "[calcule|calculer|combien|donne]"
CATALOGUE = (
    Intention("tva_sur_ht", (f"{_V} [montant] tva {{ht:montant}} [ht] {{taux:taux}}", f"{_V} [montant] tva {{taux:taux}} {{ht:montant}} [ht]"),
              lambda ht, taux: _cents(ht * taux / 100)),
    Intention("ttc_depuis_ht", (f"{_V} [montant|prix] ttc {{ht:montant}} [ht] [avec] [tva] {{taux:taux}}",
                                "{ht:montant} ht [avec tva] {taux:taux} [combien|donne] ttc"),
              lambda ht, taux: _cents(ht + ht * taux / 100)),
    Intention("ht_depuis_ttc", (f"{_V} [montant|prix] ht {{ttc:montant}} ttc [avec] [tva] {{taux:taux}}",),
              lambda ttc, taux: _cents(ttc * 100 / (100 + taux))),
    Intention("marge_commerciale", (f"{_V} [montant] marge achat {{achat:montant}} vente {{vente:montant}}",
                                    f"{_V} [montant] marge vente {{vente:montant}} achat {{achat:montant}}"),
              lambda achat, vente: _cents(vente - achat)),
    Intention("echeance", (f"{_V} [date] echeance [facture] {{depart:date}} {{jours:nombre}} jours",
                           f"{_V} [date] echeance [facture] {{jours:nombre}} jours [apres|depuis] {{depart:date}}"),
              lambda depart, jours: depart + timedelta(days=jours)),
    Intention("ecart_en_jours", ("[combien|nombre] jours (entre|depuis) {debut:date} (et|jusqu) {fin:date}",),
              lambda debut, fin: (fin - debut).days),
    Intention("siren_valide", ("[controle|verifie] [numero] siren [numero] {siren:siren} [valide|correct]",),
              lambda siren: len(siren) == 9 and siren.isdigit() and luhn_valide(siren)),
    Intention("iban_valide", ("[controle|verifie] [numero] iban [numero] {iban:iban} [valide|correct]",),
              lambda iban: iban_valide(iban)),
)
EXEMPLES: tuple[tuple[str, str | None], ...] = (
    ("Quelle est la TVA de 1 200 € à 20 % ?", "tva_sur_ht"),
    ("calcule-moi vite la TVA à 5,5 % sur 80 euros", "tva_sur_ht"),
    ("montant TTC pour 100 € HT avec une TVA de 10 %", "ttc_depuis_ht"),
    ("le prix TTC total de 250 € à 20 %", "ttc_depuis_ht"),
    ("prix hors taxe de 120 € TTC à 20 %", "ht_depuis_ttc"),
    ("échéance de la facture du 15/01/2027 à 30 jours", "echeance"),
    ("date d'échéance à 45 jours après le 1er mars 2027", "echeance"),
    ("combien de jours entre le 01/01/2027 et le 31/01/2027 ?", "ecart_en_jours"),
    ("vérifie le SIREN 732 829 320", "siren_valide"),
    ("le numéro SIREN 732829320 est-il bien valide ?", "siren_valide"),
    ("732 829 320 est-il un numéro SIREN valide ?", "siren_valide"),
    ("à 30 jours, quelle échéance pour une facture du 15/01/2027 ?", "echeance"),
    ("pourquoi la TVA de 100 € est-elle à 20 % ?", None),
    ("rédige une lettre de relance pour la facture de 1 200 €", None),
    ("quel taux de TVA appliquer à un restaurant ?", None),
    ("la TVA de 1 200 € à 20 % est-elle déductible sur un véhicule de tourisme ?", None),
    ("ne calcule pas la TVA de 100 € à 20 %", None),
    ("facture de 300 € payée avec 10 % de remise", None),
    ("TVA et taxes de 100 € à 20 %", None),
    ("calcule le double de la TVA de 100 € HT à 20 %", None),
)


def mesurer(tours: int = 2_000) -> dict[str, Any]:
    """Durée d'une résolution selon la voie, en microsecondes, sur des demandes répétées ; certification comprise."""
    routeur, depart = RouteurZeroToken(), time.perf_counter()
    certificat = routeur.certifier()
    bilan: dict[str, Any] = {"certification_ms": round((time.perf_counter() - depart) * 1000), "certificat": certificat}
    for demande in ("quelle est la TVA de 1 200,50 € à 20 % ?", "vérifie l'IBAN FR76 3000 6000 0112 3456 7890 189",
                    "à 30 jours, quelle échéance pour une facture du 15/01/2027 ?", "rédige une lettre de relance pour la facture de 1 200 €"):
        durees = []
        for _ in range(tours):
            debut = time.perf_counter_ns()
            reponse = routeur.router(demande)
            durees.append((time.perf_counter_ns() - debut) / 1000)
        durees.sort()
        bilan[demande] = {"voie": reponse.voie, "resultat": str(reponse.resultat), "motif": reponse.motif,
                          "mediane_us": round(statistics.median(durees), 1), "p99_us": round(durees[int(0.99 * tours)], 1)}
    return bilan


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1:] in ([], ["--banc"]):
        print(json.dumps(mesurer(), ensure_ascii=False, indent=2))
    else:
        essai = RouteurZeroToken()
        essai.certifier()
        print(json.dumps(essai.router(" ".join(sys.argv[1:]))._asdict(), ensure_ascii=False, indent=2, default=str))
