"""Certificat zéro incohérence (étape 144) : le tribunal de l'étape 143 sur tous les projets de l'espace, sous un sceau.

Six projets vivent côte à côte et se citent : une incohérence dans l'un se paie dans les autres. L'orchestrateur fait
juger chaque projet par les cinq juges, puis écrit un certificat : pour chaque projet, sa mention (« 5/5 UNANIME » ou le
nombre d'acquittements), le verdict et le nombre d'examens de chaque passe, l'état du dépôt au moment du jugement. Le tout
est scellé par un SHA-256, et signé par HMAC-SHA-256 quand une clé est fournie.

Le certificat ne porte que des comptes : ni chemin, ni nom de fichier, ni constat. Il peut donc être publié. Le détail
des corrections exigées et des réserves va dans un rapport à part, qui reste sur le poste.

    python -m src.certificat_zero_incoherence                          # juge les six projets, affiche le tableau
    python -m src.certificat_zero_incoherence --sortie certificat.json --rapport donnees/tribunal.md
    python -m src.certificat_zero_incoherence --projet Portfolio-RAG-MCP --espace ..

Le code de sortie vaut 0 quand tous les projets jugés sont unanimes. ``GNJ_CLE_CERTIFICAT`` : clé de signature.

Limites. Un sceau SHA-256 prouve que le certificat n'a pas changé, pas qui l'a écrit : seule la signature HMAC le dit, à
qui détient la clé. Le certificat vaut pour l'arbre de travail du moment ; il redevient faux au premier fichier modifié.
Un projet sans domaine déclaré n'est jugé que sur ce qui se lit sans le connaître : ses documents de pilotage, ses
surfaces, ses sources et son dépôt. « Zéro incohérence » veut dire « aucune trouvée par ces cinq passes ».
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import sys
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

from src import auditeur_surfaces_croisees as surfaces
from src import tribunal_quintuple_universel as tribunal

VERSION = "5.5.0"
ESPACE = Path(__file__).resolve().parents[2]  # le dossier qui contient les dépôts
ABSENT = "ABSENT"
FILS_MAX = 4
HORS_PROJET = frozenset({"archives", "archive", "sauvegardes", "backup", "backups", "node_modules", "site-packages"})


class Projet(NamedTuple):
    """Un projet à juger. ``chemin`` : motif relatif à l'espace de travail. ``epreuve`` : commande jouée dans le dossier
    du projet (« {python} » désigne l'interpréteur courant), qui rend les examens de terrain des ``passes`` citées."""

    nom: str
    chemin: str
    domaines: tuple[str, ...] = (tribunal.GENERIQUE,)
    profil: surfaces.Profil | None = None
    epreuve: tuple[str, ...] = ()
    passes: tuple[str, ...] = ()


PROJETS: tuple[Projet, ...] = (
    Projet("Portfolio-RAG-MCP", "Portfolio-RAG-MCP", ("comptabilite", tribunal.GENERIQUE)),
    Projet(
        "Accounting Controller v0.12",
        "Cerveau2/**/app_accounting_controller",
        ("comptabilite",),
        surfaces.Profil(
            ("serveur_accounting_controller.py",),
            ("index.html",),
            publiques=frozenset({"/api/connexion", "/api/deconnexion"}),
        ),
        ("{python}", "epreuve_tribunal.py"),
        ("METIER", "ECRANS", "LIMITES", "CONFORMITE"),
    ),
    Projet("QuantLab-Simulateur", "QuantLab-Simulateur"),
    Projet("Revision-Master-CCA", "Revision-Master-CCA"),
    Projet("Cerveau2", "Cerveau2"),
    Projet(
        "Laboratoire (LAB)", "*-LAB"
    ),  # dossier désigné par son suffixe : son nom complet reste hors du dépôt public
)


def _sceau(objet: Any) -> str:
    return hashlib.sha256(json.dumps(objet, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def trouver(projet: Projet, espace: Path) -> Path | None:
    """Le dossier vivant du projet : jamais une copie d'archive ou de sauvegarde, et le moins profond s'il en reste plusieurs.

    Un motif comme ``**/application`` trouve aussi ``_archives/application_avant/application``. Juger cette copie à la
    place du projet donnerait un verdict sur un code qui ne tourne plus."""
    espace = Path(espace)

    def vivant(chemin: Path) -> bool:
        parties = chemin.relative_to(espace).parts
        return chemin.is_dir() and not any(p.startswith(("_", ".")) or p.lower() in HORS_PROJET for p in parties)

    return min(filter(vivant, espace.glob(projet.chemin)), key=lambda c: (len(c.parts), str(c)), default=None)


def dossier(projet: Projet, espace: Path) -> tribunal.Dossier | None:
    """Le dossier à remettre au tribunal, ou ``None`` si le projet n'est pas dans l'espace de travail."""
    racine = trouver(projet, espace)
    if racine is None:
        return None
    commande = [sys.executable if argument == "{python}" else argument for argument in projet.epreuve]
    pieces = tribunal.epreuve_par_passe(commande, projet.passes) if commande else None
    return tribunal.Dossier(projet.nom, racine, projet.domaines, projet.profil, pieces)


def juger_espace(
    projets: Sequence[Projet] = PROJETS, espace: Path = ESPACE
) -> list[tuple[Projet, tribunal.Jugement | None]]:
    """Juge chaque projet, quatre à la fois au plus. Un projet introuvable rend ``None`` : il ne sera pas dit unanime."""
    dossiers = [dossier(projet, espace) for projet in projets]
    with ThreadPoolExecutor(max_workers=min(FILS_MAX, max(1, len(projets)))) as fils:
        jugements = list(fils.map(lambda d: tribunal.juger(d) if d is not None else None, dossiers))
    return list(zip(projets, jugements, strict=True))


def _fiche(projet: Projet, jugement: tribunal.Jugement | None) -> dict[str, Any]:
    if jugement is None:
        return {"projet": projet.nom, "mention": ABSENT, "unanime": False, "passes": [], "etat": {}, "empreinte": ""}
    passes = [
        {
            "passe": v.passe,
            "titre": v.titre,
            "verdict": v.verdict,
            "examens": v.examens,
            "corrections": len(v.corrections),
            "reserves": len(v.reserves),
        }
        for v in jugement.verdicts
    ]
    return {
        "projet": projet.nom,
        "mention": jugement.mention,
        "unanime": jugement.unanime,
        "passes": passes,
        "etat": dict(jugement.etat),
        "empreinte": jugement.empreinte,
    }


def certificat(
    jugements: Sequence[tuple[Projet, tribunal.Jugement | None]], jour: str | None = None, cle: bytes | None = None
) -> dict[str, Any]:
    """Le certificat publiable : comptes par projet et par passe, mention d'ensemble, sceau SHA-256, signature si ``cle``."""
    fiches = [_fiche(projet, jugement) for projet, jugement in jugements]
    unanimes = sum(fiche["unanime"] for fiche in fiches)
    corps = {
        "certificat": "zéro incohérence",
        "version": VERSION,
        "date": jour or datetime.date.today().isoformat(),
        "projets": fiches,
        "unanimes": unanimes,
        "total": len(fiches),
        "mention": f"{unanimes}/{len(fiches)} projets à {tribunal.UNANIME}",
        "zero_incoherence": bool(fiches) and unanimes == len(fiches),
    }
    sceau = _sceau(corps)
    signature = hmac.new(cle, sceau.encode(), hashlib.sha256).hexdigest() if cle else None
    return corps | {"sceau": sceau, "signature": signature}


def verifier(document: Mapping[str, Any], cle: bytes | None = None) -> bool:
    """Le sceau correspond-il au contenu ? Un certificat signé demande la clé : sans elle, ou avec une autre, il est refusé."""
    corps = {champ: valeur for champ, valeur in document.items() if champ not in ("sceau", "signature")}
    if not hmac.compare_digest(_sceau(corps), str(document.get("sceau"))):
        return False
    if document.get("signature") is None:
        return True
    attendue = hmac.new(cle or b"", str(document["sceau"]).encode(), hashlib.sha256).hexdigest()
    return bool(cle) and hmac.compare_digest(attendue, str(document["signature"]))


def evolution(ancien: Mapping[str, Any], nouveau: Mapping[str, Any]) -> list[str]:
    """Ce qui a changé d'un certificat au suivant : une ligne par projet dont la mention ou un verdict a bougé."""
    avant = {fiche["projet"]: fiche for fiche in ancien.get("projets", ())}
    lignes = []
    for fiche in nouveau.get("projets", ()):
        passee = avant.get(fiche["projet"])
        if passee is None:
            lignes.append(f"{fiche['projet']} : nouveau, {fiche['mention']}")
            continue
        hier = {p["passe"]: p["verdict"] for p in passee["passes"]}
        bouge = [
            f"{p['titre']} {hier.get(p['passe'], ABSENT)} → {p['verdict']}"
            for p in fiche["passes"]
            if hier.get(p["passe"]) != p["verdict"]
        ]
        if bouge or passee["mention"] != fiche["mention"]:
            lignes.append(
                f"{fiche['projet']} : {passee['mention']} → {fiche['mention']}"
                + (f" ({' ; '.join(bouge)})" if bouge else "")
            )
    return lignes


def tableau(document: Mapping[str, Any]) -> str:
    """Le certificat en Markdown : une ligne par projet, un verdict et un nombre d'examens par passe."""
    titres = [tribunal.TITRES[passe] for passe in tribunal.PASSES]
    lignes = [f"# Certificat zéro incohérence du {document['date']} : {document['mention']}", ""]
    lignes += ["| Projet | Mention | " + " | ".join(titres) + " |", "|---|---|" + "---|" * len(titres)]
    for fiche in document["projets"]:
        passes = {p["passe"]: f"{p['verdict']} ({p['examens']})" for p in fiche["passes"]}
        lignes.append(
            f"| {fiche['projet']} | {fiche['mention']} | "
            + " | ".join(passes.get(passe, "") for passe in tribunal.PASSES)
            + " |"
        )
    lignes += [
        "",
        f"Sceau SHA-256 : `{document['sceau']}`. Signature : {'HMAC-SHA-256' if document['signature'] else 'aucune'}.",
    ]
    return "\n".join(lignes) + "\n"


def rapport(jugements: Sequence[tuple[Projet, tribunal.Jugement | None]], document: Mapping[str, Any]) -> str:
    """Le rapport détaillé, à garder sur le poste : le tableau, puis corrections exigées et réserves de chaque projet."""
    parties = [tableau(document)]
    for projet, jugement in jugements:
        parties.append(
            tribunal.rapport(jugement)
            if jugement is not None
            else f"## {projet.nom} : {ABSENT}\n\nProjet introuvable dans l'espace de travail.\n"
        )
    return "\n".join(parties)


def _option(arguments: list[str], nom: str) -> list[str]:
    return [arguments[i + 1] for i, argument in enumerate(arguments[:-1]) if argument == nom]


def main(arguments: Sequence[str]) -> int:
    """Juge les projets, affiche le certificat, écrit ``--sortie`` et ``--rapport`` s'ils sont demandés."""
    sys.stdout.reconfigure(encoding="utf-8")
    arguments = list(arguments)
    espace = Path(next(iter(_option(arguments, "--espace")), ESPACE))
    voulus = _option(arguments, "--projet")
    projets = [projet for projet in PROJETS if not voulus or projet.nom in voulus]
    jugements = juger_espace(projets, espace)
    cle = os.environ.get("GNJ_CLE_CERTIFICAT", "").encode() or None
    document = certificat(jugements, cle=cle)
    print(tableau(document))
    for sortie in _option(arguments, "--sortie"):
        chemin = Path(sortie)
        if chemin.is_file():
            for ligne in evolution(json.loads(chemin.read_text(encoding="utf-8")), document):
                print(f"Depuis le dernier certificat : {ligne}")
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for sortie in _option(arguments, "--rapport"):
        Path(sortie).parent.mkdir(parents=True, exist_ok=True)
        Path(sortie).write_text(rapport(jugements, document), encoding="utf-8")
    return 0 if document["zero_incoherence"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
