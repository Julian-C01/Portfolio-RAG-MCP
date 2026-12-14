"""Compresseur de contexte par AST (bibliothèque standard seule).

Un fichier Python envoyé à un modèle est réduit à son squelette : imports, constantes courtes,
signatures, décorateurs, première ligne des docstrings. Seuls les corps des symboles ciblés (« f »,
« Classe.methode », ou une classe entière) sont gardés ; les autres deviennent « ... ».

Lancer la mesure : python compresseur_ast.py --benchmark-compression [racine] [--url http://127.0.0.1:8080]
                   [--json fichier]"""
import argparse
import ast
import json
import math
import os
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path

LONGUEUR_CONSTANTE = 120  # au-delà, seul le nom de la constante est gardé
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_EXCLUS = ("venv", "__pycache__", "modeles_locaux", "chroma_db", "logs", ".git")


@dataclass(frozen=True)
class Compression:
    texte: str
    jetons_avant: int
    jetons_apres: int
    symboles_conserves: tuple[str, ...]
    repli: bool


def estimer_jetons(texte: str) -> int:
    """Estimation grossière : un jeton pour quatre caractères."""
    return math.ceil(len(texte) / 4)


def _enfants(noeud):
    """Instructions directement contenues dans un bloc (if, try, with, for, match…)."""
    for enfant in ast.iter_child_nodes(noeud):
        if isinstance(enfant, ast.stmt):
            yield enfant
        elif isinstance(enfant, (ast.excepthandler, ast.match_case)):
            yield from _enfants(enfant)


def _noms(noeuds, prefixe=""):
    """Noms qualifiés des fonctions, classes et méthodes."""
    for n in noeuds:
        if isinstance(n, _DEFINITIONS):
            yield prefixe + n.name
            if isinstance(n, ast.ClassDef):
                yield from _noms(n.body, f"{prefixe}{n.name}.")
        else:
            yield from _noms(_enfants(n), prefixe)


class _Squelette:
    def __init__(self, source, cibles):
        self.source = source
        self.lignes = source.split("\n")
        self.cibles = cibles

    def _retrait(self, numero):
        ligne = self.lignes[numero - 1]
        return ligne[:len(ligne) - len(ligne.lstrip())]

    @staticmethod
    def _debut(noeud):
        return min([noeud.lineno] + [d.lineno for d in getattr(noeud, "decorator_list", [])])

    def _segment(self, noeud):
        # Équivaut à ast.get_source_segment, sans redécouper toute la source à chaque appel.
        debut, fin = noeud.lineno - 1, noeud.end_lineno - 1
        bloc = [ligne.encode("utf-8") for ligne in self.lignes[debut:fin + 1]]
        bloc[-1] = bloc[-1][:noeud.end_col_offset]
        bloc[0] = bloc[0][noeud.col_offset:]
        return b"\n".join(bloc).decode("utf-8") or ast.unparse(noeud)

    def _docstring(self, noeud, retrait):
        texte = (ast.get_docstring(noeud) or "").strip()
        if not texte:
            return []
        ligne = texte.split("\n")[0].strip()
        sur = "\\" not in ligne and '"""' not in ligne and not ligne.endswith('"')
        return [retrait + (f'"""{ligne}"""' if sur else repr(ligne))]

    def _ligne_propre(self, noeud):
        """Vrai si l'instruction (ou son premier décorateur) commence sa ligne."""
        if getattr(noeud, "decorator_list", []):
            return True
        return not self.lignes[noeud.lineno - 1].encode("utf-8")[:noeud.col_offset].strip()

    def _entete(self, noeud):
        """Décorateurs et signature, jusqu'aux deux-points."""
        premier = noeud.body[0]
        debut, corps = self._debut(noeud), self._debut(premier)
        if self._ligne_propre(premier):
            entete = self.lignes[debut - 1:corps - 1]
            while entete and (not entete[-1].strip() or entete[-1].lstrip().startswith("#")):
                entete.pop()
        else:  # « def f(): return 1 » ou « b): return 1 » : la signature finit sur la ligne du corps
            fin = self.lignes[corps - 1].encode("utf-8")[:premier.col_offset].decode("utf-8", "replace")
            entete = self.lignes[debut - 1:corps - 1] + [fin.rstrip()]
        return entete

    def definition(self, noeud, prefixe, retrait):
        nom = prefixe + noeud.name
        origine = self._retrait(noeud.lineno)
        if nom in self.cibles:
            bloc = self.lignes[self._debut(noeud) - 1:noeud.end_lineno]
            if origine == retrait:
                return bloc
            return [retrait + l[len(origine):] if l.startswith(origine) else l for l in bloc]
        entete = [retrait + l[len(origine):] if l.startswith(origine) else l for l in self._entete(noeud)]
        premier = noeud.body[0]
        interieur = self._retrait(self._debut(premier)) if self._ligne_propre(premier) else ""
        if len(interieur) <= len(origine) or not interieur.startswith(origine):
            interieur = origine + "    "
        interieur = retrait + interieur[len(origine):]
        corps = self._docstring(noeud, interieur)
        if not isinstance(noeud, ast.ClassDef):
            return entete + corps + [interieur + "..."]
        membres = noeud.body[1:] if ast.get_docstring(noeud) is not None else noeud.body
        corps += self.bloc(membres, f"{nom}.", interieur)
        return entete + (corps or [interieur + "..."])

    def affectation(self, noeud, retrait):
        texte = self._segment(noeud)
        if len(texte) <= LONGUEUR_CONSTANTE:
            return [retrait + texte]
        if isinstance(noeud, ast.AnnAssign) and isinstance(noeud.target, ast.Name):
            return [f"{retrait}{noeud.target.id}: {ast.unparse(noeud.annotation)} = ..."]
        cibles = getattr(noeud, "targets", [])
        if cibles and all(isinstance(c, ast.Name) for c in cibles):
            return [retrait + " = ".join(c.id for c in cibles) + " = ..."]
        return []

    def bloc(self, noeuds, prefixe="", retrait=""):
        sortie = []
        for n in noeuds:
            if isinstance(n, _DEFINITIONS):
                sortie += self.definition(n, prefixe, retrait)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                sortie.append(retrait + self._segment(n))
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                sortie += self.affectation(n, retrait)
            else:  # if, try, with… : on remonte les imports et définitions qu'ils contiennent
                enfants = list(_enfants(n))
                if any(nom in self.cibles for nom in _noms(enfants, prefixe)):
                    origine = self._retrait(n.lineno)
                    sortie += [retrait + l[len(origine):] if l.startswith(origine) else l
                               for l in self.lignes[n.lineno - 1:n.end_lineno]]
                else:
                    utiles = [e for e in enfants if not isinstance(e, (ast.Assign, ast.AnnAssign))]
                    sortie += self.bloc(utiles, prefixe, retrait)
        return sortie


def compresser(source: str, cibles: Collection[str] = (), *,
               compter: Callable[[str], int] = estimer_jetons) -> Compression:
    """Squelette de `source`, corps des cibles compris. Source illisible : rendue telle quelle (repli)."""
    avant = compter(source)
    cibles = {cibles} if isinstance(cibles, str) else set(cibles)
    try:
        propre = source.removeprefix("﻿").replace("\r\n", "\n").replace("\r", "\n")
        arbre = ast.parse(propre)
        squelette = _Squelette(propre, cibles)
        docstring = ast.get_docstring(arbre) is not None
        lignes = squelette._docstring(arbre, "") + squelette.bloc(arbre.body[1:] if docstring else arbre.body)
        texte = "\n".join(lignes) + "\n" if lignes else ""
        ast.parse(texte)  # garantie : le résultat reste du Python valide
        trouvees = tuple(sorted(cibles & set(_noms(arbre.body))))
    except (SyntaxError, ValueError, RecursionError):
        return Compression(source, avant, avant, (), True)
    apres = compter(texte)
    if apres >= avant:
        return Compression(source, avant, avant, trouvees, False)
    return Compression(texte, avant, apres, trouvees, False)


# --------------------------------------------------------------------------- mesure

def _compteur_llama(url):
    """Comptage réel par POST /tokenize d'un llama-server local."""
    analyse = urllib.parse.urlsplit(url)
    if analyse.scheme != "http" or analyse.hostname != "127.0.0.1":
        raise ValueError("--url : seule une adresse http://127.0.0.1 est acceptée")
    ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # jamais de proxy

    cle = os.environ.get("LLAMA_API_KEY")
    entetes = {"Content-Type": "application/json", **({"Authorization": f"Bearer {cle}"} if cle else {})}

    def compter(texte):
        requete = urllib.request.Request(url.rstrip("/") + "/tokenize",
                                         json.dumps({"content": texte}).encode("utf-8"),
                                         entetes)
        with ouvreur.open(requete, timeout=60) as reponse:
            return len(json.load(reponse)["tokens"])
    return compter


def _fichiers_python(racine):
    for dossier, sous_dossiers, noms in os.walk(racine):
        sous_dossiers[:] = sorted(d for d in sous_dossiers if not d.startswith(".venv") and d not in _EXCLUS)
        for nom in sorted(noms):
            if nom.endswith(".py"):
                yield Path(dossier) / nom


def mesurer(racine, compter=estimer_jetons):
    """Compression sans cibles de tous les .py sous `racine` : détail par fichier et total pondéré."""
    fichiers = []
    for chemin in _fichiers_python(racine):
        resultat = compresser(chemin.read_text(encoding="utf-8-sig", errors="replace"), compter=compter)
        fichiers.append({"fichier": chemin.relative_to(racine).as_posix(), "avant": resultat.jetons_avant,
                         "apres": resultat.jetons_apres, "repli": resultat.repli})
    avant, apres = sum(f["avant"] for f in fichiers), sum(f["apres"] for f in fichiers)
    return {"fichiers": fichiers, "nombre_fichiers": len(fichiers), "replis": sum(f["repli"] for f in fichiers),
            "avant": avant, "apres": apres, "reduction_pct": round(100 * (1 - apres / avant), 1) if avant else 0.0}


def main(arguments=None):
    analyseur = argparse.ArgumentParser(description="Compression de contexte Python par AST.")
    analyseur.add_argument("--benchmark-compression", nargs="?", const=str(Path(__file__).resolve().parent),
                           metavar="racine", required=True)
    analyseur.add_argument("--url", help="llama-server local pour un comptage réel (http://127.0.0.1:8080)")
    analyseur.add_argument("--json", help="fichier de sortie JSON")
    options = analyseur.parse_args(arguments)
    racine = Path(options.benchmark_compression).resolve()
    if not racine.is_dir():
        analyseur.error(f"dossier introuvable : {racine}")
    try:
        compter = _compteur_llama(options.url) if options.url else estimer_jetons
        bilan = mesurer(racine, compter)
    except (OSError, ValueError, KeyError) as erreur:
        print(f"Mesure impossible : {erreur}", file=sys.stderr)
        return 1
    bilan["methode"] = "llama-server /tokenize" if options.url else "estimation len/4"
    print(f"Comptage : {bilan['methode']}" + ("" if options.url else " (pas un comptage réel de jetons)"))
    for f in bilan["fichiers"]:
        reduction = 100 * (1 - f["apres"] / f["avant"]) if f["avant"] else 0.0
        print(f"{f['fichier']:<45} {f['avant']:>8} {f['apres']:>8} {reduction:>6.1f} %"
              + ("  (repli)" if f["repli"] else ""))
    print(f"{'TOTAL (pondéré)':<45} {bilan['avant']:>8} {bilan['apres']:>8} {bilan['reduction_pct']:>6.1f} %")
    print(f"{bilan['nombre_fichiers']} fichiers, {bilan['replis']} repli(s)")
    if options.json:
        Path(options.json).write_text(json.dumps(bilan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
