"""Graphe d'actions exactes (étape 141) : par nature d'anomalie, les remèdes admis, leurs preuves, et cinq propriétés prouvées par Z3.

Répondre à une anomalie n'est pas cocher « corrigé ». Un doublon encore en brouillard se supprime : il ne reste ni écriture
corrective ni pièce, et en exiger une revient à demander ce qui n'existe pas. Une écriture validée ne se supprime plus : elle se
contre-passe, et la contre-passation laisse une écriture et sa pièce. Une pièce manquante ne se corrige par aucune écriture. Le
graphe range ces cas par domaine et par nature. Pour chaque nature, Z3 prouve sur tous les contextes que :

- COUVERTURE : au moins un remède est toujours admis ;
- INTERDITS : aucun remède n'est admis là où la règle du domaine l'interdit ;
- PREUVES_POSSIBLES : un remède n'exige que ce que son exécution laisse ou que le contexte fournit déjà ;
- EXCLUSIVITE : dans un contexte complet, un seul remède correctif est admis ;
- TRACE : tout remède admis laisse une preuve, ou un effet que la synchronisation suivante peut contrôler.

Une propriété réfutée vient avec le contexte qui la met en défaut. ``contre_epreuve`` refait le même examen par énumération, sans
solveur : sur ces domaines de quelques contextes, elle suffirait. Z3 tient quand les variables se multiplient.

    python -m src.graphe_actions_exactes_z3            # les natures du catalogue et leurs preuves

Limites. Le graphe dit quels remèdes sont admis et quelles preuves ils demandent, pas si la déclaration est vraie : ce contrôle
revient à la synchronisation suivante (étape 140). L'état d'une écriture n'est pas lu dans les données : c'est le remède choisi
qui le déclare. Le catalogue couvre la comptabilité et la reprise d'un commit ; tout autre domaine se décrit avec les mêmes types.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import sys
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any, NamedTuple

import z3

VERSION = "5.2.0"
AUCUN, CORRIGE, JUSTIFIE = "AUCUN", "CORRIGE", "JUSTIFIE"
PROUVE, REFUTE = "PROUVE_Z3", "REFUTE_Z3"
PROPRIETES = ("COUVERTURE", "INTERDITS", "PREUVES_POSSIBLES", "EXCLUSIVITE", "TRACE")
CONTEXTES_MAX = 1 << 16
Clause = Mapping[str, frozenset[str]]

_VERROU = threading.Lock()  # le contexte par défaut de Z3 n'admet qu'un fil à la fois
_PREUVES: dict[str, Preuve] = {}


class ErreurGraphe(ValueError):
    """Graphe mal défini, remède inconnu ou non admis, preuve manquante ou en trop."""

    def __init__(self, message: str, manquantes: Sequence[str] = (), en_trop: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.manquantes, self.en_trop = tuple(manquantes), tuple(en_trop)


class Remede(NamedTuple):
    """Une façon de répondre. ``si`` : clauses dont l'une au moins doit tenir ; sans clause, le remède est toujours admis."""

    code: str
    libelle: str
    si: tuple[Clause, ...]
    preuves: frozenset[str]
    facultatives: frozenset[str]
    laisse: frozenset[str]
    effet: str
    issue: str


class Nature(NamedTuple):
    """Une nature d'anomalie : variables de contexte, remèdes, interdits du domaine et preuves que le contexte fournit."""

    code: str
    libelle: str
    variables: Mapping[str, tuple[str, ...]]
    remedes: tuple[Remede, ...]
    interdits: tuple[tuple[str, Clause], ...]
    fournies: Mapping[str, tuple[Clause, ...]]


class Preuve(NamedTuple):
    """Verdict de Z3 sur une nature. ``contre_exemples`` : propriété, remède, contexte fautif et explication."""

    nature: str
    verdict: str
    proprietes: Mapping[str, str]
    contre_exemples: tuple[Mapping[str, Any], ...]
    contextes: int
    requetes: int
    empreinte: str


def _clause(donnee: Mapping[str, str | Iterable[str]]) -> Clause:
    return {v: frozenset((valeurs,) if isinstance(valeurs, str) else valeurs) for v, valeurs in donnee.items()}


def remede(
    code: str,
    libelle: str,
    *,
    si: Iterable[Mapping[str, Any]] = (),
    preuves: Iterable[str] = (),
    facultatives: Iterable[str] = (),
    laisse: Iterable[str] | None = None,
    effet: str = AUCUN,
    issue: str = CORRIGE,
) -> Remede:
    """Remède aux ensembles figés. Sans ``laisse``, son exécution laisse exactement les preuves qu'il exige."""
    exigees = frozenset(preuves)
    return Remede(
        code,
        libelle,
        tuple(_clause(c) for c in si),
        exigees,
        frozenset(facultatives),
        exigees if laisse is None else frozenset(laisse),
        effet,
        issue,
    )


def nature(
    code: str,
    libelle: str,
    remedes: Iterable[Remede],
    *,
    variables: Mapping[str, Iterable[str]] | None = None,
    interdits: Iterable[tuple[str, Mapping[str, Any]]] = (),
    fournies: Mapping[str, Iterable[Mapping[str, Any]]] | None = None,
) -> Nature:
    """Nature contrôlée : lève ``ErreurGraphe`` si une clause cite une variable ou une valeur que la nature ne connaît pas."""
    n = Nature(
        code,
        libelle,
        {v: tuple(valeurs) for v, valeurs in (variables or {}).items()},
        tuple(remedes),
        tuple((r, _clause(c)) for r, c in interdits),
        {p: tuple(_clause(c) for c in clauses) for p, clauses in (fournies or {}).items()},
    )
    verifier_definition(n)
    return n


def verifier_definition(n: Nature) -> None:
    """Codes uniques, au moins un remède, domaines non vides, clauses écrites avec les seules variables et valeurs déclarées."""
    codes = [r.code for r in n.remedes]
    if not codes or len(set(codes)) != len(codes):
        raise ErreurGraphe(f"{n.code} : il faut au moins un remède, et des codes tous différents")
    taille = 1
    for v, valeurs in n.variables.items():
        taille *= len(valeurs)
        if not valeurs or len(set(valeurs)) != len(valeurs):
            raise ErreurGraphe(f"{n.code} : la variable « {v} » doit avoir des valeurs, toutes différentes")
    if taille > CONTEXTES_MAX:
        raise ErreurGraphe(f"{n.code} : {taille} contextes, au-delà des {CONTEXTES_MAX} admis")
    clauses = (
        [c for r in n.remedes for c in r.si]
        + [c for _, c in n.interdits]
        + [c for liste in n.fournies.values() for c in liste]
    )
    for clause in clauses:
        for v, valeurs in clause.items():
            if v not in n.variables or not valeurs or not valeurs <= set(n.variables[v]):
                raise ErreurGraphe(f"{n.code} : clause sur « {v} » hors des valeurs déclarées")
    for r in n.remedes:
        if r.issue not in (CORRIGE, JUSTIFIE) or r.preuves & r.facultatives:
            raise ErreurGraphe(
                f"{n.code} : remède « {r.code} » mal défini (issue, ou preuve à la fois exigée et facultative)"
            )
    if inconnus := sorted({code for code, _ in n.interdits} - set(codes)):
        raise ErreurGraphe(f"{n.code} : interdit posé sur un remède inconnu ({', '.join(inconnus)})")


def definition(n: Nature) -> dict[str, Any]:
    """La nature en données triées, pour l'empreinte et les rapports."""

    def clause(c: Clause) -> dict[str, list[str]]:
        return {v: sorted(valeurs) for v, valeurs in sorted(c.items())}

    return {
        "code": n.code,
        "libelle": n.libelle,
        "variables": {v: list(valeurs) for v, valeurs in sorted(n.variables.items())},
        "remedes": [
            {
                "code": r.code,
                "libelle": r.libelle,
                "si": [clause(c) for c in r.si],
                "preuves": sorted(r.preuves),
                "facultatives": sorted(r.facultatives),
                "laisse": sorted(r.laisse),
                "effet": r.effet,
                "issue": r.issue,
            }
            for r in n.remedes
        ],
        "interdits": [[code, clause(c)] for code, c in n.interdits],
        "fournies": {p: [clause(c) for c in clauses] for p, clauses in sorted(n.fournies.items())},
    }


def _sceau(objet: Any) -> str:
    return hashlib.sha256(
        json.dumps(objet, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


# --- Lecture du graphe, sans solveur -----------------------------------------------------------------------------------------


def _tient(clause: Clause, contexte: Mapping[str, str]) -> bool:
    return all(contexte[v] in valeurs for v, valeurs in clause.items())


def _garde(r: Remede, contexte: Mapping[str, str]) -> bool:
    return not r.si or any(_tient(c, contexte) for c in r.si)


def contextes(n: Nature, partiel: Mapping[str, str] | None = None) -> Iterator[dict[str, str]]:
    """Tous les contextes complets compatibles avec ce que l'on sait déjà. Une variable absente de ``partiel`` reste libre."""
    connu = dict(partiel or {})
    for v, valeur in connu.items():
        if v not in n.variables or valeur not in n.variables[v]:
            raise ErreurGraphe(f"{n.code} : contexte « {v} = {valeur} » inconnu")
    libres = [v for v in n.variables if v not in connu]
    for valeurs in itertools.product(*(n.variables[v] for v in libres)):
        yield connu | dict(zip(libres, valeurs, strict=True))


def trouver(n: Nature, code: str) -> Remede:
    """Le remède de ce code, ou ``ErreurGraphe`` avec la liste de ceux que la nature connaît."""
    for r in n.remedes:
        if r.code == code:
            return r
    raise ErreurGraphe(f"{n.libelle} : remède « {code} » inconnu. Admis : {', '.join(r.code for r in n.remedes)}")


def admis(n: Nature, r: Remede, contexte: Mapping[str, str] | None = None) -> bool:
    """Le remède est-il admis ? Avec un contexte partiel, il suffit qu'un contexte complet compatible l'admette."""
    return any(_garde(r, c) for c in contextes(n, contexte))


def remedes_admissibles(n: Nature, contexte: Mapping[str, str] | None = None) -> tuple[Remede, ...]:
    """Les remèdes à proposer, dans l'ordre du graphe."""
    return tuple(r for r in n.remedes if admis(n, r, contexte))


def declare(n: Nature, r: Remede) -> dict[str, str]:
    """Ce que choisir ce remède affirme du contexte : les variables qui n'ont qu'une valeur possible là où il est admis."""
    possibles: dict[str, set[str]] = {v: set() for v in n.variables}
    for c in contextes(n):
        if _garde(r, c):
            for v, valeur in c.items():
                possibles[v].add(valeur)
    return {
        v: next(iter(valeurs)) for v, valeurs in possibles.items() if len(valeurs) == 1 and len(n.variables[v]) > 1
    }


def exiger(
    n: Nature, code: str, fournies: Mapping[str, Any] | Iterable[str], contexte: Mapping[str, str] | None = None
) -> Remede:
    """Contrôle une réponse : remède connu, admis dans ce contexte, toutes ses preuves, et aucune qu'il ne peut pas laisser.

    ``fournies`` : noms des preuves données, ou dictionnaire dont seules les valeurs non vides comptent."""
    r = trouver(n, code)
    if not admis(n, r, contexte):
        raise ErreurGraphe(f"{n.libelle} : « {r.libelle} » n'est pas admis dans ce contexte")
    presentes = {p for p, valeur in fournies.items() if valeur} if isinstance(fournies, Mapping) else set(fournies)
    manquantes, en_trop = sorted(r.preuves - presentes), sorted(presentes - r.preuves - r.facultatives)
    if manquantes:
        raise ErreurGraphe(f"« {r.libelle} » : {', '.join(manquantes)} à fournir", manquantes=manquantes)
    if en_trop:
        raise ErreurGraphe(
            f"« {r.libelle} » ne laisse pas de {', '.join(en_trop)} : choisir le remède qui en laisse",
            en_trop=en_trop,
        )
    return r


def contre_epreuve(n: Nature) -> dict[str, bool]:
    """Les cinq propriétés par énumération de tous les contextes, sans solveur : ``True`` si la propriété tient."""
    tous = list(contextes(n))
    correctifs = [r for r in n.remedes if r.issue == CORRIGE]

    def fournie(preuve: str, c: Mapping[str, str]) -> bool:
        return any(_tient(clause, c) for clause in n.fournies.get(preuve, ()))

    return {
        "COUVERTURE": all(any(_garde(r, c) for r in n.remedes) for c in tous),
        "INTERDITS": not any(
            _garde(trouver(n, code), c) and _tient(clause, c) for code, clause in n.interdits for c in tous
        ),
        "PREUVES_POSSIBLES": not any(
            _garde(r, c) and not fournie(p, c) for r in n.remedes for p in r.preuves - r.laisse for c in tous
        ),
        "EXCLUSIVITE": all(sum(_garde(r, c) for r in correctifs) <= 1 for c in tous),
        "TRACE": not any(_garde(r, c) for r in n.remedes if not r.preuves and r.effet == AUCUN for c in tous),
    }


# --- Preuves par Z3 ----------------------------------------------------------------------------------------------------------


def prouver(n: Nature) -> Preuve:
    """Prouve les cinq propriétés sur tous les contextes. Le résultat est gardé : une même définition n'est prouvée qu'une fois."""
    cle = _sceau(definition(n))
    with _VERROU:
        if cle not in _PREUVES:
            _PREUVES[cle] = _prouver(n, cle)
        return _PREUVES[cle]


def _prouver(n: Nature, cle: str) -> Preuve:
    solveur, rang = (
        z3.Solver(),
        {v: {valeur: i for i, valeur in enumerate(valeurs)} for v, valeurs in n.variables.items()},
    )
    x = {v: z3.Int(f"{n.code}.{v}") for v in n.variables}
    solveur.add(*(z3.And(x[v] >= 0, x[v] < len(valeurs)) for v, valeurs in n.variables.items()))

    def clause(c: Clause) -> z3.BoolRef:
        return z3.And(
            *(z3.Or(*(x[v] == rang[v][valeur] for valeur in sorted(valeurs))) for v, valeurs in sorted(c.items()))
        )

    def une(clauses: Sequence[Clause], vide: bool) -> z3.BoolRef:
        return z3.Or(*(clause(c) for c in clauses)) if clauses else z3.BoolVal(vide)

    gardes = {r.code: une(r.si, True) for r in n.remedes}
    echecs: list[dict[str, Any]] = []
    requetes = 0

    def chercher(propriete: str, formule: z3.BoolRef, code: str, detail: str) -> None:
        """Pose la négation de la propriété : tout contexte qui la satisfait est un contre-exemple."""
        nonlocal requetes
        requetes += 1
        solveur.push()
        try:
            solveur.add(formule)
            resultat = solveur.check()
            if resultat == z3.unsat:
                return
            fautif = {}
            if resultat == z3.sat:
                modele = solveur.model()
                fautif = {v: n.variables[v][modele.eval(x[v], model_completion=True).as_long()] for v in n.variables}
            echecs.append(
                {
                    "propriete": propriete,
                    "remede": code,
                    "contexte": fautif,
                    "detail": detail if resultat != z3.unknown else "solveur indécis : " + detail,
                }
            )
        finally:
            solveur.pop()

    chercher("COUVERTURE", z3.Not(z3.Or(*gardes.values())), "", "aucun remède admis dans ce contexte")
    for code, interdit in n.interdits:
        chercher(
            "INTERDITS", z3.And(gardes[code], clause(interdit)), code, "remède admis là où le domaine l'interdit"
        )
    for r in n.remedes:
        for preuve in sorted(r.preuves - r.laisse):
            chercher(
                "PREUVES_POSSIBLES",
                z3.And(gardes[r.code], z3.Not(une(n.fournies.get(preuve, ()), False))),
                r.code,
                f"« {preuve} » exigée, alors que rien ne la laisse ni ne la fournit",
            )
        if not r.preuves and r.effet == AUCUN:
            chercher(
                "TRACE",
                gardes[r.code],
                r.code,
                "ni preuve, ni effet que la synchronisation suivante puisse contrôler",
            )
    for a, b in itertools.combinations([r for r in n.remedes if r.issue == CORRIGE], 2):
        chercher(
            "EXCLUSIVITE",
            z3.And(gardes[a.code], gardes[b.code]),
            f"{a.code}+{b.code}",
            "deux remèdes correctifs admis ensemble",
        )

    refutees = {e["propriete"] for e in echecs}
    proprietes = {p: REFUTE if p in refutees else PROUVE for p in PROPRIETES}
    taille = 1
    for valeurs in n.variables.values():
        taille *= len(valeurs)
    return Preuve(
        n.code,
        REFUTE if refutees else PROUVE,
        proprietes,
        tuple(echecs),
        taille,
        requetes,
        _sceau({"definition": cle, "proprietes": proprietes, "contre_exemples": echecs}),
    )


# --- Catalogue ---------------------------------------------------------------------------------------------------------------

BROUILLARD, VALIDEE = "BROUILLARD", "VALIDEE"
SUPPRESSION, ECRITURE, PIECE, JUSTIFICATION = (
    "SUPPRESSION_BROUILLARD",
    "ECRITURE_CORRECTIVE",
    "PIECE_RATTACHEE",
    "JUSTIFICATION",
)
ECRITURE_MANQUANTE = "ECRITURE_MANQUANTE"
ANOMALIE_LEVEE, ECRITURE_RETROUVEE, CONTROLE_EXECUTE = "ANOMALIE_LEVEE", "ECRITURE_RETROUVEE", "CONTROLE_EXECUTE"


def _comptabilite() -> dict[str, Nature]:
    """Comptabilité française : une écriture en brouillard se supprime, une écriture validée se contre-passe (PCG, art. 921-3)."""
    etat = {"etat_ecriture": (BROUILLARD, VALIDEE)}
    justifier = remede(JUSTIFICATION, "Justifier / Maintenir en l'état", preuves=("commentaire",), issue=JUSTIFIE)

    def supprimer(**cause: str) -> Remede:
        return remede(
            SUPPRESSION,
            "Doublon supprimé en brouillard (Quadra)",
            si=({"etat_ecriture": BROUILLARD} | cause,),
            facultatives=("commentaire",),
            effet=ANOMALIE_LEVEE,
        )

    def ecrire(libelle: str, *si: Mapping[str, str], code: str = ECRITURE) -> Remede:
        return remede(
            code,
            libelle,
            si=si,
            preuves=("ecriture_corrective", "piece"),
            facultatives=("commentaire",),
            effet=ECRITURE_RETROUVEE,
        )

    return {
        n.code: n
        for n in (
            nature(
                "DOUBLON",
                "Écriture comptabilisée en double",
                (supprimer(), ecrire("Contre-passé (écriture validée)", {"etat_ecriture": VALIDEE}), justifier),
                variables=etat,
                interdits=((SUPPRESSION, {"etat_ecriture": VALIDEE}),),
            ),
            nature(
                "ECART_RAPPROCHEMENT",
                "Écart entre la comptabilité et une pièce externe",
                (
                    supprimer(cause="DOUBLON"),
                    ecrire("Contre-passé (écriture validée)", {"cause": "DOUBLON", "etat_ecriture": VALIDEE}),
                    ecrire(
                        "Écriture manquante comptabilisée", {"cause": "ECRITURE_ABSENTE"}, code=ECRITURE_MANQUANTE
                    ),
                    justifier,
                ),
                variables={"cause": ("DOUBLON", "ECRITURE_ABSENTE", "DECALAGE")} | etat,
                interdits=(
                    (SUPPRESSION, {"etat_ecriture": VALIDEE}),
                    (SUPPRESSION, {"cause": ("ECRITURE_ABSENTE", "DECALAGE")}),
                    (ECRITURE, {"cause": ("ECRITURE_ABSENTE", "DECALAGE")}),
                    (ECRITURE_MANQUANTE, {"cause": ("DOUBLON", "DECALAGE")}),
                ),
            ),
            nature(
                "PIECE_MANQUANTE",
                "Pièce manquante : le contrôle n'a pas pu être exécuté",
                (
                    remede(
                        PIECE,
                        "Pièce obtenue et déposée",
                        si=({"piece_obtenue": "OUI"},),
                        preuves=("piece",),
                        laisse=(),
                        facultatives=("commentaire",),
                        effet=CONTROLE_EXECUTE,
                    ),
                    justifier,
                ),
                variables={"piece_obtenue": ("OUI", "NON")},
                fournies={"piece": ({"piece_obtenue": "OUI"},)},
            ),
            nature(
                "ANOMALIE",
                "Anomalie à corriger par une écriture, ou à justifier",
                (ecrire("Corrigé en comptabilité"), justifier),
            ),
        )
    }


def _depot() -> dict[str, Nature]:
    """Dépôt Git : un commit resté local se réécrit, un commit publié se renverse par un commit inverse."""
    return {
        "COMMIT_ERRONE": nature(
            "COMMIT_ERRONE",
            "Commit erroné",
            (
                remede(
                    "REECRITURE_LOCALE",
                    "Commit réécrit avant publication",
                    si=({"etat_commit": "LOCAL"},),
                    effet="HISTORIQUE_CORRIGE",
                ),
                remede(
                    "COMMIT_INVERSE",
                    "Commit inverse (historique publié)",
                    si=({"etat_commit": "PUBLIE"},),
                    preuves=("commit_inverse",),
                ),
                remede(JUSTIFICATION, "Justifier / Laisser en l'état", preuves=("commentaire",), issue=JUSTIFIE),
            ),
            variables={"etat_commit": ("LOCAL", "PUBLIE")},
            interdits=(("REECRITURE_LOCALE", {"etat_commit": "PUBLIE"}),),
        )
    }


CATALOGUE: dict[str, dict[str, Nature]] = {"comptabilite": _comptabilite(), "depot": _depot()}


def certifier(domaine: str | Mapping[str, Nature]) -> dict[str, Any]:
    """Preuves de toutes les natures d'un domaine, sous un sceau SHA-256. ``verdict`` : prouvé si toutes le sont."""
    nom, natures = (domaine, CATALOGUE.get(domaine)) if isinstance(domaine, str) else ("", domaine)
    if not natures:
        raise ErreurGraphe(f"Domaine « {nom} » inconnu. Connus : {', '.join(CATALOGUE)}")
    detail = {code: prouver(n)._asdict() for code, n in natures.items()}
    corps = {
        "domaine": nom,
        "version": VERSION,
        "natures": detail,
        "verdict": PROUVE if all(p["verdict"] == PROUVE for p in detail.values()) else REFUTE,
    }
    return corps | {"sceau": _sceau(corps)}


def main(arguments: Sequence[str]) -> int:
    """Affiche le catalogue et ses preuves ; code 1 si une propriété est réfutée."""
    sys.stdout.reconfigure(encoding="utf-8")
    refute = False
    for domaine in arguments or list(CATALOGUE):
        certificat = certifier(domaine)
        print(f"{domaine} : {certificat['verdict']}, sceau {certificat['sceau'][:16]}")
        for code, n in CATALOGUE[domaine].items():
            preuve = certificat["natures"][code]
            print(
                f"  {code} ({preuve['contextes']} contexte(s), {preuve['requetes']} requêtes) : {preuve['verdict']}"
            )
            for r in n.remedes:
                print(f"    - {r.libelle} : preuves {sorted(r.preuves) or 'aucune'}, effet {r.effet}")
            for echec in preuve["contre_exemples"]:
                print(f"    ! {echec['propriete']} {echec['remede']} {echec['contexte']} : {echec['detail']}")
        refute = refute or certificat["verdict"] != PROUVE
    return int(refute)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
