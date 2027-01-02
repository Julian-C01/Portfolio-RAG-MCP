"""Moteur différentiel universel (étape 140) : deux états d'une source comparés sans export complet, et des déclarations admises
tout de suite puis contrôlées à la synchronisation suivante.

Régénérer un export complet (un FEC) pour savoir si une correction a été passée coûte des minutes. Une balance ou un journal se
sortent en deux secondes, et une base locale se lit sur place. Le moteur prend ce qu'on lui donne et ne conclut pas au-delà :

- une BALANCE donne les soldes par compte, pas les lignes ;
- un JOURNAL donne les lignes de son périmètre ; ce qui est hors périmètre n'est ni retiré, ni confirmé ;
- une BASE_LOCALE ou un EXPORT_COMPLET donnent tout.

Validation déclarative : une personne déclare un remède (« doublon supprimé en brouillard ») avec ce que l'on devra constater
ensuite. La déclaration vaut aussitôt, ``VALIDEE_DECLARATIF``. À chaque synchronisation, chaque attendu est observé, contredit ou
non observable à ce niveau ; la déclaration devient ``CONFIRMEE``, ``INFIRMEE``, ou reste en attente d'une source qui voit plus.

    python -m src.moteur_delta_sync_universel          # banc : instantané, comparaison et application d'un mini-export

Limites. Les montants sont des centimes entiers ; un texte ambigu (« 1.200 ») est refusé, jamais deviné. La clé d'une ligne est
celle que donne le schéma : si le logiciel source renumérote, prendre une clé de contenu. Le moteur ne rejoue aucun contrôle
métier : l'hôte lui remet les anomalies encore relevées. Un attendu jamais observable laisse la déclaration en attente.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import json
import re
import sqlite3
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

VERSION = "5.1.0"
BALANCE, JOURNAL, BASE_LOCALE, EXPORT_COMPLET = NIVEAUX = ("BALANCE", "JOURNAL", "BASE_LOCALE", "EXPORT_COMPLET")
LIGNE_ABSENTE, LIGNE_PRESENTE, OCCURRENCES_AU_PLUS, AGREGAT_EGAL, ANOMALIE_LEVEE = GENRES = (
    "LIGNE_ABSENTE",
    "LIGNE_PRESENTE",
    "OCCURRENCES_AU_PLUS",
    "AGREGAT_EGAL",
    "ANOMALIE_LEVEE",
)
VALIDEE_DECLARATIF, CONFIRMEE, INFIRMEE = "VALIDEE_DECLARATIF", "CONFIRMEE", "INFIRMEE"
OBSERVE, CONTREDIT, NON_OBSERVABLE = "OBSERVE", "CONTREDIT", "NON_OBSERVABLE"
_MONTANT = re.compile(r"(-?)(\d{1,3}(?:[ \u00a0\u202f']\d{3})+|\d+)(?:[.,](\d{1,2}))?\Z")
FEC = {
    "journal": "JournalCode",
    "numero": "EcritureNum",
    "date": "EcritureDate",
    "compte": "CompteNum",
    "piece": "PieceRef",
    "libelle": "EcritureLib",
    "debit": "Debit",
    "credit": "Credit",
}


class ErreurDelta(ValueError):
    """Source illisible, niveau ou attendu inconnu, registre altéré."""


class Schema(NamedTuple):
    """Comment lire une ligne : champs de sa clé stable, de son groupe (journal), de son compte et de ses montants."""

    cle: tuple[str, ...]
    groupe: str = ""
    compte: str = ""
    debit: str = ""
    credit: str = ""


SCHEMA_ECRITURES = Schema(("journal", "numero"), "journal", "compte", "debit", "credit")
SCHEMA_BALANCE = Schema(("compte",), "", "compte", "debit", "credit")


class Entree(NamedTuple):
    """Toutes les lignes d'une même clé : leur groupe, leur empreinte commune, leur nombre et leurs mouvements par compte."""

    groupe: str
    empreinte: str
    occurrences: int
    mouvements: tuple[tuple[str, int], ...]


class Instantane(NamedTuple):
    """État d'une source. ``perimetre`` : groupes couverts, ``None`` pour tout. ``agregats`` : soldes, ``None`` si partiels."""

    source: str
    niveau: str
    perimetre: frozenset[str] | None
    lignes: Mapping[str, Entree]
    agregats: Mapping[str, int] | None
    empreinte: str


class Delta(NamedTuple):
    """Ce qui a changé entre deux états, sur la seule part que les deux couvrent."""

    ajoutees: tuple[str, ...]
    retirees: tuple[str, ...]
    modifiees: tuple[str, ...]
    inchangees: int
    hors_perimetre: int
    agregats: Mapping[str, tuple[int, int]]
    lignes_comparees: bool
    agregats_compares: bool
    identique: bool
    empreinte: str


class Attendu(NamedTuple):
    """Ce que la synchronisation devra constater. ``perimetre`` : groupe de la ligne, ou contrôle à rejouer."""

    genre: str
    cible: str
    valeur: int | None = None
    perimetre: str = ""


class Synchronisation(NamedTuple):
    """État synchronisé, et anomalies encore relevées par les contrôles que l'hôte a pu rejouer (``None`` : aucun rejeu)."""

    instantane: Instantane
    anomalies: frozenset[str] | None = None
    rejoues: frozenset[str] | None = None


class Constat(NamedTuple):
    attendu: Attendu
    resultat: str
    detail: str


def _sceau(objet: Any) -> str:
    return hashlib.sha256(
        json.dumps(objet, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def centimes(valeur: object, champ: str = "montant") -> int:
    """« 1 234,56 » ou « 1234.5 » en euros, ou un entier déjà en centimes. Un flottant ou un texte ambigu est refusé."""
    if isinstance(valeur, bool | float):
        raise ErreurDelta(f"{champ} : ni booléen ni flottant, des centimes entiers ou un texte en euros")
    if isinstance(valeur, int):
        return valeur
    texte = str(valeur).strip()
    if not texte:
        return 0
    lu = _MONTANT.match(texte)
    if lu is None:
        raise ErreurDelta(f"{champ} illisible : « {texte} »")
    signe, entier, decimales = lu.groups()
    return (-1 if signe else 1) * (int(re.sub(r"\D", "", entier)) * 100 + int((decimales or "").ljust(2, "0")))


# --- Lecture directe et mini-exports -----------------------------------------------------------------------------------------


def lire_tableau(source: str | Path, separateur: str | None = None) -> list[dict[str, str]]:
    """Mini-export délimité (tabulation, barre, point-virgule ou virgule) avec ligne d'en-tête. ``Path`` : fichier ; ``str`` : texte."""
    if isinstance(source, Path):
        octets = source.read_bytes()
        try:
            source = octets.decode("utf-8-sig")
        except UnicodeDecodeError:
            source = octets.decode("cp1252")
    lignes = [ligne for ligne in source.lstrip("\ufeff").splitlines() if ligne.strip()]
    if not lignes:
        return []
    separateur = separateur or max("\t|;,", key=lignes[0].count)
    lecteur = csv.reader(lignes, delimiter=separateur)
    entetes = [e.strip() for e in next(lecteur)]
    if len(entetes) < 2 or len(set(entetes)) != len(entetes):
        raise ErreurDelta("En-tête illisible : séparateur introuvable ou colonnes en double")
    sortie = []
    for numero, valeurs in enumerate(lecteur, start=2):
        if len(valeurs) != len(entetes):
            raise ErreurDelta(f"Ligne {numero} : {len(valeurs)} valeurs pour {len(entetes)} colonnes")
        sortie.append(dict(zip(entetes, (v.strip() for v in valeurs), strict=True)))
    return sortie


def lire_sqlite(chemin: Path, requete: str, parametres: Sequence[Any] = ()) -> list[dict[str, Any]]:
    """Lecture directe d'une base locale, ouverte en lecture seule : une seule requête SELECT."""
    if not requete.lstrip().lower().startswith(("select", "with")):
        raise ErreurDelta("Lecture seule : une requête SELECT")
    with contextlib.closing(sqlite3.connect(Path(chemin).resolve().as_uri() + "?mode=ro", uri=True)) as connexion:
        connexion.row_factory = sqlite3.Row
        return [dict(ligne) for ligne in connexion.execute(requete, tuple(parametres))]


def renommer(lignes: Iterable[Mapping[str, Any]], correspondance: Mapping[str, str] = FEC) -> list[dict[str, Any]]:
    """Ramène les colonnes d'un logiciel aux noms du schéma. La casse des en-têtes est ignorée ; une colonne absente est dite."""
    sortie = []
    for ligne in lignes:
        presentes = {str(k).lower(): k for k in ligne}
        if manquantes := sorted(col for col in correspondance.values() if col.lower() not in presentes):
            raise ErreurDelta(f"Colonnes absentes : {', '.join(manquantes)}")
        sortie.append({nom: ligne[presentes[col.lower()]] for nom, col in correspondance.items()})
    return sortie


# --- Instantanés -------------------------------------------------------------------------------------------------------------


def _soldes(lignes: Mapping[str, Entree]) -> dict[str, int]:
    soldes: dict[str, int] = {}
    for entree in lignes.values():
        for compte, montant in entree.mouvements:
            soldes[compte] = soldes.get(compte, 0) + montant
    return soldes


def _sceller(
    source: str,
    niveau: str,
    perimetre: frozenset[str] | None,
    lignes: Mapping[str, Entree],
    agregats: Mapping[str, int] | None,
) -> Instantane:
    corps = [
        niveau,
        sorted(perimetre) if perimetre is not None else None,
        sorted((cle, e.empreinte, e.occurrences) for cle, e in lignes.items()),
        sorted(agregats.items()) if agregats is not None else None,
    ]
    return Instantane(source, niveau, perimetre, lignes, agregats, _sceau(corps))


def instantane(
    source: str,
    niveau: str,
    lignes: Iterable[Mapping[str, Any]],
    schema: Schema = SCHEMA_ECRITURES,
    perimetre: Iterable[str] | None = None,
) -> Instantane:
    """Fige l'état d'une source. Les lignes d'une même clé forment une entrée, quel que soit leur ordre dans l'export.

    Une BALANCE n'a pas de lignes : chaque ligne reçue est un compte. Un JOURNAL couvre ``perimetre``, ou à défaut les groupes
    qu'il contient : mieux vaut le donner, car un journal vidé n'apparaît plus dans ses propres lignes."""
    if niveau not in NIVEAUX:
        raise ErreurDelta(f"Niveau « {niveau} » inconnu. Admis : {', '.join(NIVEAUX)}")

    def champ(ligne: Mapping[str, Any], nom: str) -> str:
        if nom not in ligne:
            raise ErreurDelta(f"Champ « {nom} » absent d'une ligne de {source}")
        return str(ligne[nom]).strip()

    def montant(ligne: Mapping[str, Any]) -> int:
        return sum(
            signe * centimes(ligne.get(nom, 0), nom) for nom, signe in ((schema.debit, 1), (schema.credit, -1)) if nom
        )

    if niveau == BALANCE:
        soldes: dict[str, int] = {}
        for ligne in lignes:
            compte = champ(ligne, schema.compte)
            soldes[compte] = soldes.get(compte, 0) + montant(ligne)
        return _sceller(source, niveau, None, {}, soldes)
    couvert = frozenset(perimetre) if perimetre is not None else None
    brut: dict[str, tuple[str, list[str], list[tuple[str, int]]]] = {}
    for ligne in lignes:
        cle, groupe = (
            "|".join(champ(ligne, c) for c in schema.cle),
            champ(ligne, schema.groupe) if schema.groupe else "",
        )
        if couvert is not None and groupe not in couvert:
            raise ErreurDelta(f"Ligne « {cle} » du groupe « {groupe} », hors du périmètre annoncé")
        _, empreintes, mouvements = brut.setdefault(cle, (groupe, [], []))
        if brut[cle][0] != groupe:
            raise ErreurDelta(f"Clé « {cle} » partagée par deux groupes : la clé du schéma n'est pas stable")
        empreintes.append(_sceau({str(k): str(v).strip() for k, v in ligne.items()}))
        if schema.compte:
            mouvements.append((champ(ligne, schema.compte), montant(ligne)))
    entrees = {
        cle: Entree(groupe, _sceau(sorted(empreintes)), len(empreintes), tuple(sorted(mouvements)))
        for cle, (groupe, empreintes, mouvements) in brut.items()
    }
    if niveau == JOURNAL and couvert is None:
        couvert = frozenset(e.groupe for e in entrees.values())
    return _sceller(source, niveau, couvert, entrees, _soldes(entrees) if couvert is None and schema.compte else None)


def comparer(avant: Instantane, apres: Instantane) -> Delta:
    """Différence entre deux états. Une ligne que l'autre état ne couvre pas est comptée hors périmètre, jamais retirée."""
    detail = BALANCE not in (avant.niveau, apres.niveau)

    def couvertes(etat: Instantane, autre: Instantane) -> dict[str, Entree]:
        return (
            {cle: e for cle, e in etat.lignes.items() if autre.perimetre is None or e.groupe in autre.perimetre}
            if detail
            else {}
        )

    a, b = couvertes(avant, apres), couvertes(apres, avant)
    communes = a.keys() & b.keys()
    modifiees = sorted(
        cle for cle in communes if (a[cle].empreinte, a[cle].occurrences) != (b[cle].empreinte, b[cle].occurrences)
    )
    ajoutees, retirees = sorted(b.keys() - a.keys()), sorted(a.keys() - b.keys())
    compares = avant.agregats is not None and apres.agregats is not None
    agregats = {}
    if compares:
        for compte in sorted(avant.agregats.keys() | apres.agregats.keys()):
            x, y = avant.agregats.get(compte, 0), apres.agregats.get(compte, 0)
            if x != y:
                agregats[compte] = (x, y)
    corps = [avant.empreinte, apres.empreinte, ajoutees, retirees, modifiees, sorted(agregats.items())]
    return Delta(
        tuple(ajoutees),
        tuple(retirees),
        tuple(modifiees),
        len(communes) - len(modifiees),
        len(avant.lignes) - len(a) + len(apres.lignes) - len(b),
        agregats,
        detail,
        compares,
        (detail or compares) and not (ajoutees or retirees or modifiees or agregats),
        _sceau(corps),
    )


def appliquer(base: Instantane, partiel: Instantane) -> Instantane:
    """Base locale mise à jour par un mini-export : les groupes qu'il couvre sont remplacés, les autres gardés tels quels."""
    if BALANCE in (base.niveau, partiel.niveau) or base.perimetre is not None:
        raise ErreurDelta("Il faut une base complète avec ses lignes, et un mini-export de lignes")
    if partiel.perimetre is None:
        lignes = dict(partiel.lignes)
    else:
        lignes = {cle: e for cle, e in base.lignes.items() if e.groupe not in partiel.perimetre} | dict(
            partiel.lignes
        )
    return _sceller(base.source, BASE_LOCALE, None, lignes, _soldes(lignes) if base.agregats is not None else None)


# --- Déclarations : admises tout de suite, contrôlées ensuite -----------------------------------------------------------------


def observer(attendu: Attendu, synchro: Synchronisation) -> Constat:
    """Un attendu face à un état synchronisé : observé, contredit, ou non observable à ce niveau, avec la raison."""
    etat = synchro.instantane
    if attendu.genre == ANOMALIE_LEVEE:
        if synchro.anomalies is None or (synchro.rejoues is not None and attendu.perimetre not in synchro.rejoues):
            return Constat(
                attendu,
                NON_OBSERVABLE,
                f"le contrôle {attendu.perimetre or attendu.cible} n'a pas pu être rejoué sur {etat.niveau}",
            )
        levee = attendu.cible not in synchro.anomalies
        return Constat(
            attendu,
            OBSERVE if levee else CONTREDIT,
            "l'anomalie n'est plus relevée" if levee else "l'anomalie est toujours relevée",
        )
    if attendu.genre == AGREGAT_EGAL:
        if etat.agregats is None or attendu.valeur is None:
            return Constat(
                attendu, NON_OBSERVABLE, f"{etat.niveau} partiel : le solde de {attendu.cible} n'y est pas entier"
            )
        solde = etat.agregats.get(attendu.cible, 0)
        return Constat(
            attendu, OBSERVE if solde == attendu.valeur else CONTREDIT, f"solde {solde}, attendu {attendu.valeur}"
        )
    if attendu.genre not in GENRES:
        raise ErreurDelta(f"Attendu « {attendu.genre} » inconnu. Admis : {', '.join(GENRES)}")
    if etat.niveau == BALANCE:
        return Constat(attendu, NON_OBSERVABLE, "une balance ne donne pas les lignes")
    if etat.perimetre is not None and attendu.perimetre not in etat.perimetre:
        return Constat(attendu, NON_OBSERVABLE, f"le groupe « {attendu.perimetre} » n'est pas dans ce mini-export")
    occurrences = etat.lignes[attendu.cible].occurrences if attendu.cible in etat.lignes else 0
    if attendu.genre == OCCURRENCES_AU_PLUS:
        tenu = occurrences <= (attendu.valeur or 0)
    else:
        tenu = (occurrences == 0) == (attendu.genre == LIGNE_ABSENTE)
    return Constat(attendu, OBSERVE if tenu else CONTREDIT, f"{occurrences} occurrence(s) de la ligne")


def controler(attendus: Sequence[Attendu], synchro: Synchronisation) -> tuple[str, tuple[Constat, ...]]:
    """Statut d'une déclaration après une synchronisation : un seul attendu contredit l'infirme, tous observés la confirment."""
    constats = tuple(observer(a, synchro) for a in attendus)
    resultats = {c.resultat for c in constats}
    statut = INFIRMEE if CONTREDIT in resultats else CONFIRMEE if resultats == {OBSERVE} else VALIDEE_DECLARATIF
    return statut, constats


class RegistreDeclarations:
    """Déclarations et contrôles, en journal chaîné par SHA-256. Avec un fichier, chaque événement y est ajouté aussitôt."""

    def __init__(
        self, fichier: Path | None = None, horloge: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        self.fichier, self.horloge, self.evenements = fichier, horloge, []
        if fichier is not None and fichier.exists():
            self.evenements = [
                json.loads(ligne) for ligne in fichier.read_text(encoding="utf-8").splitlines() if ligne.strip()
            ]
            if not self.integre():
                raise ErreurDelta(f"Registre altéré : {fichier}")

    def _inscrire(self, type_: str, donnees: dict[str, Any]) -> dict[str, Any]:
        corps = {
            "type": type_,
            "le": self.horloge().isoformat(timespec="seconds"),
            **donnees,
            "precedent": self.evenements[-1]["empreinte"] if self.evenements else "",
        }
        evenement = corps | {"empreinte": _sceau(corps)}
        if self.fichier is not None:
            with self.fichier.open("a", encoding="utf-8") as flux:
                flux.write(json.dumps(evenement, ensure_ascii=False, sort_keys=True) + "\n")
        self.evenements.append(evenement)
        return evenement

    def integre(self) -> bool:
        """Chaque événement porte l'empreinte du précédent et la sienne : une ligne modifiée, retirée ou déplacée se voit."""
        precedent = ""
        for e in self.evenements:
            corps = {k: v for k, v in e.items() if k != "empreinte"}
            if corps.get("precedent") != precedent or e.get("empreinte") != _sceau(corps):
                return False
            precedent = e["empreinte"]
        return True

    def etat(self) -> dict[str, dict[str, Any]]:
        """Dernier état de chaque déclaration : statut, attendus, et dernier contrôle s'il y en a eu un."""
        declarations: dict[str, dict[str, Any]] = {}
        for e in self.evenements:
            if e["type"] == "DECLARATION":
                declarations[e["identifiant"]] = {
                    k: e[k] for k in ("identifiant", "objet", "remede", "attendus", "par", "le")
                } | {"statut": VALIDEE_DECLARATIF, "controle": None}
            else:
                declarations[e["identifiant"]] |= {
                    "statut": e["statut"],
                    "controle": {k: e[k] for k in ("le", "niveau", "source", "constats")},
                }
        return declarations

    def en_attente(self) -> list[str]:
        return [i for i, d in self.etat().items() if d["statut"] == VALIDEE_DECLARATIF]

    def declarer(
        self, identifiant: str, objet: str, remede: str, attendus: Sequence[Attendu], par: str
    ) -> dict[str, Any]:
        """Admet la déclaration tout de suite. Sans rien à constater ensuite, elle est refusée : une parole seule ne suffit pas."""
        if not attendus:
            raise ErreurDelta("Déclaration sans attendu : rien ne pourrait la confirmer ni l'infirmer")
        if inconnus := sorted({a.genre for a in attendus} - set(GENRES)):
            raise ErreurDelta(f"Attendu inconnu : {', '.join(inconnus)}")
        if identifiant in self.en_attente():
            raise ErreurDelta(f"Déclaration « {identifiant} » déjà en attente de contrôle")
        self._inscrire(
            "DECLARATION",
            {
                "identifiant": identifiant,
                "objet": objet,
                "remede": remede,
                "par": par,
                "attendus": [list(a) for a in attendus],
            },
        )
        return self.etat()[identifiant]

    def synchroniser(self, synchro: Synchronisation) -> dict[str, str]:
        """Contrôle différé : toutes les déclarations en attente face au nouvel état. Rend le statut de chacune."""
        etat, statuts = self.etat(), {}
        for identifiant in self.en_attente():
            statut, constats = controler([Attendu(*a) for a in etat[identifiant]["attendus"]], synchro)
            self._inscrire(
                "CONTROLE",
                {
                    "identifiant": identifiant,
                    "statut": statut,
                    "niveau": synchro.instantane.niveau,
                    "source": synchro.instantane.empreinte,
                    "constats": [[c.attendu.cible, c.resultat, c.detail] for c in constats],
                },
            )
            statuts[identifiant] = statut
        return statuts


# --- Banc --------------------------------------------------------------------------------------------------------------------


def _ecritures_de_banc(nombre: int) -> list[dict[str, Any]]:
    journaux = ("AC", "VT", "BQ", "OD")
    return [
        {
            "journal": journaux[(i // 2) % 4],
            "numero": i // 2,
            "compte": ("606100", "401000")[i % 2],
            "debit": (i % 997) * 100 if i % 2 == 0 else 0,
            "credit": ((i - 1) % 997) * 100 if i % 2 else 0,
            "piece": f"P{i // 2}",
        }
        for i in range(nombre)
    ]


def mesurer(lignes: int = 100_000) -> dict[str, Any]:
    """Durées, en millisecondes, d'un instantané complet, d'un mini-export d'un journal, de la comparaison et de l'application."""
    ecritures = _ecritures_de_banc(lignes)
    journal = [dict(e) for e in ecritures if e["journal"] == "AC"][
        :-2
    ]  # la dernière écriture d'achats a été supprimée
    durees: dict[str, float] = {}

    def chrono(nom: str, action: Callable[[], Any]) -> Any:
        debut = time.perf_counter()
        resultat = action()
        durees[nom] = round((time.perf_counter() - debut) * 1000, 2)
        return resultat

    base = chrono("instantane_complet_ms", lambda: instantane("banc", EXPORT_COMPLET, ecritures))
    partiel = chrono("instantane_journal_ms", lambda: instantane("banc", JOURNAL, journal, perimetre=("AC",)))
    delta = chrono("comparaison_ms", lambda: comparer(base, partiel))
    chrono("application_ms", lambda: appliquer(base, partiel))
    return {
        "lignes": lignes,
        "lignes_du_journal": len(journal),
        **durees,
        "retirees": len(delta.retirees),
        "hors_perimetre": delta.hors_perimetre,
    }


def main(arguments: Sequence[str]) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(mesurer(int(arguments[0]) if arguments else 100_000), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
