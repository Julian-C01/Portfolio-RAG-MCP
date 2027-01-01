"""Économiseur de tokens avancé (v1.35) : compression mesurée, intégrité factuelle par lignée d'origine (aiguille
décisive, Leave-One-Out), cache SHA-256 déterministe, routage Modèle × Effort, télémétrie FinOps et outil MCP
`contexte_chirurgical`."""
import ast
import asyncio
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

import pytest

from src import economiseur_tokens_avance as eco
from src import routeur_finops_juge as routeur
from src.sonde_ast_rayons_x import Sonde, estimer_tokens

RACINE_DEPOT = Path(__file__).resolve().parents[1]
SECRET = "sk-" + "a1B2" * 12  # construit par concaténation : jamais de secret littéral dans un fichier de test
SEUIL_COMPRESSION = 85.0
# Médiane des modules du dépôt : elle baisse dès qu'arrivent des modules riches en signatures typées (85,03 % en v4.1.0,
# 84,38 % en v4.5.0). Le taux agrégé, lui, garde le seuil de 85 %.
SEUIL_MEDIANE_DEPOT = 84.0


# ------------------------------------------------------------------------------------ gabarits de code

def _corps(retrait: str, n: int) -> str:
    """Corps de calcul : ce que la lecture aveugle paie et qu'un squelette n'a pas à montrer."""
    return "".join(f"{retrait}total = round(total * 1.0{k % 10} + {k} * 0.5 - min(total, {k + 1}) / 3, 2)\n"
                   for k in range(n))


def _module_standard(etapes: int = 8) -> str:
    """Fichier « standard » : garde de module, constantes, dataclass, classe à méthodes, fonctions typées."""
    m, f = _corps(" " * 8, 12), _corps(" " * 4, 16)
    source = f'''"""Facturation de démonstration : lignes, remises plafonnées et totaux."""
from __future__ import annotations

import functools
import sys
from dataclasses import dataclass
from decimal import Decimal

if sys.version_info < (3, 10):
    raise RuntimeError("Python 3.10 ou plus récent requis")

TAUX_TVA: float = 0.2
PLAFOND_REMISE = 500
DEVISES = ("EUR", "USD", "CHF")


class ErreurFacturation(ValueError):
    """Erreur métier levée par la facturation."""


@dataclass(frozen=True)
class Ligne:
    """Ligne de facture : libellé, quantité, prix unitaire."""

    libelle: str
    quantite: int = 1
    prix_unitaire: float = 0.0

    def total(self, arrondi: int = 2) -> float:
        """Total hors taxes de la ligne."""
        if self.quantite < 0:
            raise ErreurFacturation("quantité négative")
        total = self.quantite * self.prix_unitaire
{m}        return round(total, arrondi)


class Facture:
    """Facture : lignes, remise plafonnée, total TTC."""

    devise: str = "EUR"

    def __init__(self, client: str, lignes: list[Ligne] | None = None) -> None:
        self.client = client
        self.lignes = list(lignes or [])
        self.remise = 0.0

    @property
    def total_ht(self) -> float:
        """Somme des lignes, hors taxes."""
        total = sum(ligne.total() for ligne in self.lignes)
{m}        return total

    def appliquer_remise(self, remise: float, *, motif: str = "commerciale") -> float:
        """Applique une remise plafonnée et renvoie le nouveau total."""
        if remise > PLAFOND_REMISE:
            raise ErreurFacturation(f"remise {{remise}} au-delà du plafond ({{motif}})")
        assert remise >= 0, "remise négative"
        total = self.total_ht - remise
{m}        self.remise = remise
        return total

    @staticmethod
    def arrondir(valeur: float, decimales: int = 2) -> float:
        """Arrondi commercial."""
        total = valeur
{m}        return round(total, decimales)


@functools.lru_cache(maxsize=64)
def taux_devise(devise: str) -> Decimal:
    """Taux de conversion vers l'euro."""
    if devise not in DEVISES:
        raise ErreurFacturation(f"devise inconnue : {{devise}}")
    total = len(devise)
{f}    return Decimal(total)
'''
    for i in range(etapes):
        source += (f"\n\ndef etape_{i}(montant: float, taux: float = TAUX_TVA, *, remise: float = 0.0) -> float:\n"
                   f'    """Étape {i} du calcul : montant TTC après remise."""\n'
                   "    if montant < 0:\n"
                   f'        raise ErreurFacturation("montant négatif à l\'étape {i}")\n'
                   f"    total = montant * (1 + taux) - remise\n{f}    return total\n")
    return source


LIGNEE = "aiguille_decisive"
AIGUILLE = '''
SEUIL_AIGUILLE: Decimal = Decimal("0.7310")


@functools.lru_cache(maxsize=128)
def aiguille_decisive(montant: Decimal, *, plafond: int = 4096) -> dict[str, Decimal]:
    """Seule fonction du fichier à porter ces types et ces contraintes."""
    if montant > plafond:
        raise DepassementPlafond(f"montant {montant} au-delà de {plafond}")
    assert plafond % 2 == 0, "plafond impair"
    total = montant
    return {"total": total}
'''
FAITS_AIGUILLE = [
    f"symbole {LIGNEE} : {LIGNEE}",
    f"type {LIGNEE} : montant: Decimal",
    f"type {LIGNEE} : plafond: int",
    f"type {LIGNEE} : -> dict[str, Decimal]",
    f"contrainte {LIGNEE} : plafond=4096",
    f"contrainte {LIGNEE} : @functools.lru_cache(maxsize=128)",
    f"contrainte {LIGNEE} : lève DepassementPlafond si montant > plafond",
    f"contrainte {LIGNEE} : garde plafond % 2 == 0",
]
FAITS_SEUIL = [
    "symbole <module> : SEUIL_AIGUILLE",
    "type <module> : SEUIL_AIGUILLE: Decimal",
    "contrainte <module> : SEUIL_AIGUILLE: Decimal = Decimal('0.7310')",
]


def _botte_de_foin(avant: int = 20, apres: int = 20) -> str:
    """Gros fichier où l'aiguille est noyée entre des dizaines de fonctions anodines."""
    foin = [f"def foin_{i}(montant: float, taux: float = 0.2) -> float:\n    total = montant * (1 + taux)\n"
            f"{_corps('    ', 10)}    return total\n" for i in range(avant + apres)]
    entete = ('"""Botte de foin."""\nimport functools\nfrom decimal import Decimal\n\n\n'
              'class DepassementPlafond(ValueError):\n    """Plafond dépassé."""\n')
    return "\n\n".join([entete, *foin[:avant]]) + "\n" + AIGUILLE + "\n\n" + "\n\n".join(foin[avant:])


def _remplissage(prefixe: str, n: int = 20) -> str:
    """Code de production volumineux sans lien avec les cibles."""
    return "\n\n".join(f'def {prefixe}_aide_{i}(parametre):\n    """Aide {i}."""\n    total = parametre\n'
                       f"{_corps('    ', 8)}    return total\n" for i in range(n))


NOYAU = ("def calculer(x: float, taux: float = 0.2) -> float:\n"
         '    """Applique trois fois le taux, arrondi au centime."""\n'
         "    if x < 0 or taux < 0:\n"
         "        raise ValueError(x)\n"
         "    for _ in range(3):\n"
         "        x = x * (1 + taux)\n"
         "    return round(x, 2)\n")
SERVICE = ("from noyau import calculer\n\n\n"
           "def traiter(lignes, remise=0):\n"
           "    total = 0\n"
           "    for ligne in lignes:\n"
           "        if ligne.get('annulee'):\n"
           "            continue\n"
           "        total += ligne['prix'] * (1 - remise)\n"
           "    return calculer(total, 0.2) if total else 0\n")


def _ecrire(racine: Path, relatif: str, texte: str) -> Path:
    chemin = racine / relatif
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_bytes(texte.encode("utf-8"))  # octets identiques sur tous les systèmes : SHA-256 reproductibles
    return chemin


def _depot(racine: Path) -> Path:
    fichiers = {
        "facturation.py": _module_standard(),
        "noyau.py": NOYAU + "\n\n" + _remplissage("noyau"),
        "service.py": SERVICE + "\n\n" + _remplissage("service"),
        "outils.py": "def petit(x):\n    return x + 1\n\n\n" + _remplissage("outils"),
        "tests/test_service.py": "from service import traiter\n\n\ndef test_traiter():\n"
                                 "    assert traiter([{'prix': 10}]) == 17.28\n",
        "preuves.py": "import z3\n\n\ndef prouver_borne(limite: int) -> bool:\n    solveur = z3.Solver()\n"
                      "    x = z3.Int('x')\n    solveur.add(x > limite, x < limite)\n"
                      "    return solveur.check() == z3.unsat\n",
        "interface.py": "import tkinter as tk\n\n\ndef construire(racine):\n"
                        + "".join(f"    champ_{i} = tk.Entry(racine)\n    champ_{i}.pack()\n" for i in range(10))
                        + "    return tk.Button(racine, text='Valider')\n",
        "numerique.py": "import numpy as np\n\n\ndef resoudre(a, b):\n    return np.linalg.solve(a, b)\n",
        "mention.py": '"""Parle de z3, de tkinter et de numpy.linalg sans les utiliser."""\n\n\n'
                      "def addition(a: int, b: int) -> int:\n"
                      '    """Ni z3.Solver() ni <div><span><button> ici : une addition."""\n'
                      "    return a + b\n",
    }
    for i in range(6):
        fichiers[f"module_{i}.py"] = (f"from noyau import calculer\n\n\ndef appel_{i}(v):\n"
                                      f"    return calculer(v, 0.0{i})\n\n\n" + _remplissage(f"module{i}"))
    for relatif, texte in fichiers.items():
        _ecrire(racine, relatif, texte)
    return racine


@pytest.fixture()
def depot(tmp_path, monkeypatch):
    for variable in ("USINE_INDEX_CHEMIN", "USINE_MODELE_SESSION", "USINE_SESSION_ID"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("SYSTEME_IMMUNITAIRE_CHEMIN", str(tmp_path / "anticorps"))
    monkeypatch.setenv("USINE_TELEMETRIE_CHEMIN", str(tmp_path / "telemetrie"))
    return _depot(tmp_path / "depot")


@pytest.fixture()
def moteur(depot):
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        yield eco.Economiseur(sonde)


def _contexte(depot: Path, cible: str, **options) -> tuple:
    """Appel complet, comme l'outil MCP : index rafraîchi, moteur neuf, cache persistant sur disque."""
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        return moteur.contexte(cible, **options), moteur.cache.stats


def _taux(radio: dict, variante: str = "noyau") -> float:
    return 100 * (1 - estimer_tokens(radio[variante]["texte"]) / radio["tokens_source"])


# ------------------------------------------------------------------------------------ niveau 1 : compression

SOURCE_MINI = '''"""Module de démonstration."""
import os

LIMITE: int = 3


class Compte(dict):
    """Compte bancaire."""
    solde: float = 0.0

    def retirer(self, montant: float) -> float:
        """Retire un montant."""
        if montant > self.solde:
            raise ValueError("solde insuffisant")
        self.solde -= montant
        return self.solde


def ouvrir(nom: str, *, depot: float = 0.0) -> Compte:
    """Ouvre un compte."""
    compte = Compte(nom=nom)
    compte.solde = depot
    return compte
'''


def test_squelette_format_exact_et_ancres_de_lignes():
    assert eco.squelette(SOURCE_MINI, complet=False).split("\n") == [
        "LIMITE: int = 3",
        "class Compte(dict):  # L7-16",
        "    solde: float = 0.0",
        "    def retirer(self, montant: float) -> float:  # L11-16",
        "        # lève ValueError si montant > self.solde",
        "        ...",
        "def ouvrir(nom: str, *, depot: float=0.0) -> Compte: ...  # L19-23",
    ]
    complet = eco.squelette(SOURCE_MINI).split("\n")
    assert complet[:2] == ["# Module de démonstration.", "import os"]
    assert "class Compte(dict):  # L7-16 · Compte bancaire." in complet
    ast.parse("\n".join(complet))  # un squelette reste du Python valide
    assert eco.squelette("def casse(:\n") is None and eco.extraire_faits("def casse(:\n") is None
    assert not eco.verifier_integrite("def casse(:\n", "")["ok"]


def test_niveau1_compresse_un_fichier_standard_d_au_moins_85_pct():
    source = _module_standard()
    radio = eco.radiographier(source)
    assert radio["analysable"] and radio["lignes"] == source.count("\n")
    assert radio["tokens_source"] == estimer_tokens(source)
    assert _taux(radio) >= SEUIL_COMPRESSION
    for variante in ("noyau", "complet"):
        integrite = radio[variante]["integrite"]
        assert integrite["ok"] and integrite["taux_pct"] == 100.0 and integrite["preserves"] == integrite["total"] > 60
        assert all(gardes == attendus > 0 for gardes, attendus in integrite["par_nature"].values())
        ast.parse(radio[variante]["texte"])
    assert _taux(radio, "complet") < _taux(radio)  # docstrings et imports : confort payant, servi sur demande
    assert [s[0] for s in radio["symboles"]][:4] == ["ErreurFacturation", "Ligne", "Ligne.total", "Facture"]
    assert eco.radiographier(source) == radio  # fonction pure de la source


def test_niveau1_mesure_sur_les_modules_de_production_du_depot():
    """Mesure réelle, sans gabarit : tous les modules de `src/` et de la racine d'au moins 100 lignes."""
    chemins = [*sorted((RACINE_DEPOT / "src").glob("*.py")), *sorted(RACINE_DEPOT.glob("*.py"))]
    sources = [p.read_text(encoding="utf-8", errors="replace") for p in chemins
               if not p.name.startswith(("test_", "conftest"))]
    radios = [eco.radiographier(s) for s in sources if s.count("\n") >= 100]
    assert len(radios) >= 20
    assert all(r["analysable"] and r["noyau"]["integrite"]["ok"] and r["complet"]["integrite"]["ok"] for r in radios)
    assert not any(ligne.startswith("# fait ") for r in radios for ligne in r["noyau"]["texte"].split("\n"))
    assert sum(r["noyau"]["integrite"]["total"] for r in radios) > 3000  # faits critiques tous préservés
    naifs = sum(r["tokens_source"] for r in radios)
    servis = sum(estimer_tokens(r["noyau"]["texte"]) for r in radios)
    assert 100 * (1 - servis / naifs) >= SEUIL_COMPRESSION, f"taux agrégé {100 * (1 - servis / naifs):.1f} %"
    assert statistics.median(_taux(r) for r in radios) >= SEUIL_MEDIANE_DEPOT


def test_contexte_niveau1_d_un_fichier(moteur, depot):
    source = (depot / "facturation.py").read_text(encoding="utf-8")
    r = moteur.contexte("facturation.py")
    assert r["niveau"] == 1 and r["cache"] == "miss" and r["cible"] == "facturation.py"
    assert r["contexte"].startswith(f"## Squelette N1 · facturation.py · {source.count(chr(10))} lignes\n")
    assert r["integrite"]["ok"] and r["integrite"]["taux_pct"] == 100.0 and r["integrite"]["perimetre"] == "fichier"
    assert eco.verifier_integrite(source, r["contexte"])["ok"]  # contrôle indépendant sur le texte servi
    economie = r["economie"]
    assert economie["tokens_naifs"] == estimer_tokens(source)
    assert economie["tokens_economises"] == economie["tokens_naifs"] - r["tokens"]
    assert economie["taux_compression_pct"] >= SEUIL_COMPRESSION
    assert r["tokens"] == estimer_tokens(r["contexte"]) <= r["budget_tokens"] and r["budget_respecte"]
    assert "omise(s)" not in r["contexte"] and "import functools" not in r["contexte"]
    assert set(r["decision"]) == {"palier", "modele", "effort", "effort_api", "score", "score_structurel",
                                  "budget_exact", "motifs"}
    docs = moteur.contexte("facturation.py", docs=True)
    assert "# Facturation de démonstration" in docs["contexte"] and "import functools, sys" in docs["contexte"]
    assert docs["integrite"]["ok"] and docs["tokens"] > r["tokens"]


def test_niveau1_fichiers_hors_gabarit(depot):
    _ecrire(depot, "mini.py", "X = 1\n")
    _ecrire(depot, "casse.py", "def casse(:\n    return 1\n")
    _ecrire(depot, "vide.py", "")
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        mini, casse, vide = (moteur.contexte(nom) for nom in ("mini.py", "casse.py", "vide.py"))
        inconnu = moteur.contexte("inexistant.py::rien")
    assert mini["contexte"] == "## Fichier complet · mini.py · 1 lignes\nX = 1" and mini["integrite"]["ok"]
    assert casse["contexte"].startswith("## Index des symboles · casse.py") and casse["integrite"]["ok"]
    assert casse["integrite"]["perimetre"] == "index" and vide["integrite"]["ok"]
    assert "Aucun symbole indexé sous ce nom" in inconnu["contexte"] and inconnu["economie"]["tokens_naifs"] == 0
    assert inconnu["integrite"]["ok"] and inconnu["integrite"]["total"] == 0


# ------------------------------------------------------------------------------------ intégrité : aiguille décisive

@pytest.mark.parametrize(("avant", "apres"), [(0, 40), (20, 20), (40, 0)])
def test_aiguille_preservee_ou_qu_elle_soit_dans_la_botte(avant, apres):
    source = _botte_de_foin(avant, apres)
    faits = {str(f) for f in eco.extraire_faits(source)}
    assert {f for f in faits if f" {LIGNEE} : " in f} == set(FAITS_AIGUILLE) and set(FAITS_SEUIL) <= faits
    squelette = eco.squelette(source, complet=False)
    rapport = eco.verifier_integrite(source, squelette)
    assert rapport["ok"] and rapport["total"] == rapport["preserves"] == len(faits)
    for fragment in ("SEUIL_AIGUILLE: Decimal = Decimal('0.7310')", "@functools.lru_cache(maxsize=128)",
                     "def aiguille_decisive(montant: Decimal, *, plafond: int=4096) -> dict[str, Decimal]:",
                     "    # lève DepassementPlafond si montant > plafond", "    # garde plafond % 2 == 0"):
        assert fragment in squelette
    assert estimer_tokens(squelette) < 0.15 * estimer_tokens(source)  # ... dans moins de 15 % du fichier


ALTERATIONS = [
    ("type de retour", lambda s: s.replace(" -> dict[str, Decimal]", ""), FAITS_AIGUILLE[3:4]),
    ("type de paramètre", lambda s: s.replace("montant: Decimal", "montant"), FAITS_AIGUILLE[1:2]),
    ("valeur par défaut", lambda s: s.replace("plafond: int=4096", "plafond: int"), FAITS_AIGUILLE[4:5]),
    ("décorateur", lambda s: s.replace("@functools.lru_cache(maxsize=128)\n", ""), FAITS_AIGUILLE[5:6]),
    ("condition de levée", lambda s: s.replace("    # lève DepassementPlafond si montant > plafond\n", ""),
     FAITS_AIGUILLE[6:7]),
    ("assertion", lambda s: s.replace("    # garde plafond % 2 == 0\n", ""), FAITS_AIGUILLE[7:8]),
    ("seuil altéré d'un chiffre", lambda s: s.replace("Decimal('0.7310')", "Decimal('0.7311')"), FAITS_SEUIL[2:3]),
    ("constante retirée", lambda s: s.replace("SEUIL_AIGUILLE: Decimal = Decimal('0.7310')\n", ""), FAITS_SEUIL),
    ("symbole renommé", lambda s: s.replace("def aiguille_decisive(", "def aiguille_emoussee("), FAITS_AIGUILLE),
]


@pytest.mark.parametrize(("alteration", "attendus"), [pytest.param(a, m, id=nom) for nom, a, m in ALTERATIONS])
def test_aiguille_decisive_chaque_fait_perdu_est_nomme(alteration, attendus):
    """Retirer ou altérer une seule aiguille du squelette suffit à faire échouer le contrôle, sur elle seule."""
    source = _botte_de_foin()
    squelette = eco.squelette(source, complet=False)
    altere = alteration(squelette)
    assert altere != squelette
    rapport = eco.verifier_integrite(source, altere)
    assert not rapport["ok"] and rapport["taux_pct"] < 100.0
    assert sorted(rapport["manquants"]) == sorted(attendus)
    assert rapport["total"] - rapport["preserves"] == len(attendus)
    assert rapport["lignees_manquantes"] == sorted({fait.split(" ", 2)[1] for fait in attendus})


# ------------------------------------------------------------------------------------ intégrité : Leave-One-Out

def _noeud(arbre, lignee: str):
    noeud = arbre
    for nom in lignee.split("."):
        noeud = next(n for n in noeud.body
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == nom)
    return noeud


def _sans_lignee(squelette: str, lignee: str) -> str:
    """Squelette privé d'une lignée d'origine : son bloc entier (décorateurs compris) laisse place à `...`."""
    lignes, arbre = squelette.split("\n"), ast.parse(squelette)
    if lignee == eco.MODULE:  # niveau fichier : affectations et gardes de module
        retirees = {n for a in arbre.body if isinstance(a, (ast.Assign, ast.AnnAssign))
                    for n in range(a.lineno, a.end_lineno + 1)}
        return "\n".join(ligne for n, ligne in enumerate(lignes, 1)
                         if n not in retirees and not ligne.startswith(("# lève ", "# garde ")))
    noeud = _noeud(arbre, lignee)
    debut = min([noeud.lineno, *(d.lineno for d in noeud.decorator_list)])
    retrait = lignes[debut - 1][:len(lignes[debut - 1]) - len(lignes[debut - 1].lstrip())]
    return "\n".join([*lignes[:debut - 1], retrait + "...", *lignes[noeud.end_lineno:]])


def test_leave_one_out_par_lignee_d_origine():
    """Chaque lignée est décisive : sans elle, le contrôle nomme ses faits (et ceux de ses membres), eux seuls."""
    source = _module_standard()
    faits = eco.extraire_faits(source)
    squelette = eco.squelette(source, complet=False)
    lignees = sorted({f.lignee for f in faits})
    assert {eco.MODULE, "ErreurFacturation", "Ligne", "Ligne.total", "Facture", "Facture.__init__",
            "Facture.total_ht", "Facture.appliquer_remise", "Facture.arrondir", "taux_devise", "etape_0"} <= set(lignees)
    assert {f.nature for f in faits} == set(eco.NATURES)
    for lignee in lignees:
        perdus = sorted(f for f in faits if f.lignee == lignee or f.lignee.startswith(lignee + "."))
        rapport = eco.verifier_integrite(source, _sans_lignee(squelette, lignee))
        assert not rapport["ok"], lignee
        assert rapport["total"] == len(faits) and rapport["total"] - rapport["preserves"] == len(perdus), lignee
        assert rapport["manquants"] == [str(f) for f in perdus[:eco.MAX_MANQUANTS]], lignee
        assert rapport["lignees_manquantes"] == sorted({f.lignee for f in perdus}), lignee


def test_faits_critiques_rattaches_a_leur_lignee():
    faits = {str(f) for f in eco.extraire_faits(_module_standard())}
    assert {"contrainte <module> : lève RuntimeError si sys.version_info < (3, 10)",
            "contrainte <module> : TAUX_TVA: float = 0.2", "type <module> : TAUX_TVA: float",
            "type ErreurFacturation : base ValueError", "contrainte Ligne : @dataclass(frozen=True)",
            "symbole Ligne : Ligne.quantite", "type Ligne : Ligne.quantite: int", "contrainte Ligne : quantite: int = 1",
            "contrainte Ligne.total : lève ErreurFacturation si self.quantite < 0",
            "contrainte Facture.total_ht : @property", "type Facture.__init__ : lignes: list[Ligne] | None",
            "contrainte Facture.appliquer_remise : motif='commerciale'",
            "contrainte Facture.appliquer_remise : lève ErreurFacturation si remise > PLAFOND_REMISE",
            "contrainte Facture.appliquer_remise : garde remise >= 0",
            "contrainte taux_devise : @functools.lru_cache(maxsize=64)", "type taux_devise : -> Decimal",
            "contrainte etape_0 : taux=TAUX_TVA"} <= faits


def test_fait_non_representable_reinjecte():
    """Filet de sécurité : un fait que le squelette ne sait pas porter est réinjecté en clair, jamais perdu."""
    arbre = ast.parse(SOURCE_MINI)
    orphelin = eco.Fait("contrainte", eco.MODULE, "invariant métier hors AST")
    faits = eco.extraire_faits(SOURCE_MINI) | {orphelin}
    texte, rapport = eco._rendre(arbre, faits, complet=False)
    assert texte.split("\n")[-2:] == ["# faits réinjectés (non représentables dans le squelette)",
                                      "# fait contrainte <module> : invariant métier hors AST"]
    assert rapport["ok"] and rapport["total"] == len(faits)
    assert orphelin in eco._faits_texte(texte)


@pytest.mark.parametrize("budget", [64, 120, 200, 350, 500, 800, 1500])
def test_integrite_jamais_optimiste_sous_budget(moteur, depot, budget):
    """Budget explicite : il est tenu, et le verdict d'intégrité rendu vaut le contrôle indépendant du texte servi."""
    source = (depot / "facturation.py").read_text(encoding="utf-8")
    r = moteur.contexte("facturation.py", budget_tokens=budget)
    independant = eco.verifier_integrite(source, r["contexte"])
    assert r["tokens"] <= r["budget_tokens"] == budget and r["budget_respecte"]
    assert (r["integrite"]["ok"], r["integrite"]["preserves"], r["integrite"]["total"]) == (
        independant["ok"], independant["preserves"], independant["total"])
    assert r["integrite"]["ok"] == ("indispensable(s) omise(s)" not in r["contexte"])


def test_budget_explicite_coupe_signalee(moteur):
    complet = moteur.contexte("facturation.py")
    coupe = moteur.contexte("facturation.py", budget_tokens=200)
    assert complet["integrite"]["ok"] and coupe["tokens"] <= 200 < complet["tokens"]
    assert not coupe["integrite"]["ok"] and 0 < coupe["integrite"]["preserves"] < coupe["integrite"]["total"]
    assert coupe["integrite"]["manquants"] and coupe["integrite"]["lignees_manquantes"]
    assert "ligne(s) indispensable(s) omise(s), budget 200 tokens" in coupe["contexte"]


# ------------------------------------------------------------------------------------ cache SHA-256

def test_cle_de_cache_sha256_canonique():
    requete = {"outil": "contexte_chirurgical", "cible": "a.py", "niveau": 1, "plages": [[3, 9]], "budget": None}
    empreinte = hashlib.sha256(b"etat du depot").hexdigest()
    canon = json.dumps(requete, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    cle = eco.cle_requete(requete, empreinte)
    assert cle == hashlib.sha256(f"{eco.VARIANTE}\n{canon}\n{empreinte}".encode()).hexdigest()
    assert cle == eco.cle_requete(dict(reversed(list(requete.items()))), empreinte)  # ordre des clés indifférent
    autres = [eco.cle_requete({**requete, "niveau": 2}, empreinte),
              eco.cle_requete({**requete, "cible": "b.py"}, empreinte),
              eco.cle_requete({**requete, "plages": [[3, 10]]}, empreinte),
              eco.cle_requete(requete, hashlib.sha256(b"autre etat").hexdigest())]
    assert len({cle, *autres}) == 5 and all(len(c) == 64 for c in (cle, *autres))


def test_empreinte_et_cle_identiques_d_un_index_et_d_un_processus_a_l_autre(depot, tmp_path):
    """Ni `hash()` salé ni horloge dans les clés : index neufs, processus distincts, mêmes SHA-256."""
    def etat(index: Path) -> tuple:
        with Sonde(depot, index) as sonde:
            sonde.rafraichir(inclure_notes=False)
            moteur = eco.Economiseur(sonde)
            r = moteur.contexte("facturation.py")
            return moteur.cache.empreinte_code(), r["contexte"], r["integrite"]

    a, b = etat(tmp_path / "index_a.sqlite"), etat(tmp_path / "index_b.sqlite")
    assert a == b and len(a[0]) == 64
    requete = {"outil": "contexte_chirurgical", "cible": "a.py", "niveau": 1}
    script = ("import json, sys\nfrom pathlib import Path\nfrom src import economiseur_tokens_avance as eco\n"
              "from src.sonde_ast_rayons_x import Sonde\n"
              "with Sonde(Path(sys.argv[1]), Path(sys.argv[2])) as sonde:\n"
              "    sonde.rafraichir(inclure_notes=False)\n"
              "    print(eco.CacheContextes(sonde.cx).empreinte_code())\n"
              "print(eco.cle_requete(json.loads(sys.argv[3]), 'empreinte'))\n")
    environnement = {**os.environ, "PYTHONHASHSEED": "4242", "PYTHONPATH": str(RACINE_DEPOT)}
    sortie = subprocess.run([sys.executable, "-c", script, str(depot), str(tmp_path / "index_c.sqlite"),
                             json.dumps(requete)], capture_output=True, text=True, check=True,
                            cwd=RACINE_DEPOT, env=environnement, timeout=120).stdout.split()
    assert sortie == [a[0], eco.cle_requete(requete, "empreinte")]


def test_cache_resservi_a_zero_token_recalcule(depot):
    r1, s1 = _contexte(depot, "facturation.py")
    assert r1["cache"] == "miss"
    assert s1 == {"fichiers_hit": 0, "fichiers_miss": 1, "contextes_hit": 0, "contextes_miss": 1}
    with Sonde(depot) as sonde:  # nouveau processus simulé : index rouvert, moteur neuf, calcul interdit
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        moteur._construire = lambda *_: pytest.fail("recalcul alors que le cache devait servir")
        r2 = moteur.contexte("facturation.py")
        lectures = sonde.cx.execute("SELECT outil, cible, lectures FROM eco_contextes").fetchall()
    assert r2["cache"] == "hit"
    assert moteur.cache.stats == {"fichiers_hit": 0, "fichiers_miss": 0, "contextes_hit": 1, "contextes_miss": 0}
    assert lectures == [("contexte_chirurgical", "facturation.py", 1)]
    for cle in ("cible", "niveau", "contexte", "tokens", "budget_tokens", "integrite", "decision"):
        assert r1[cle] == r2[cle], cle
    assert r1["economie"] == r2["economie"]


def test_cache_invalide_par_le_contenu_et_retrouve_au_retour(depot):
    fichier = depot / "facturation.py"
    origine = fichier.read_bytes()
    r1, _ = _contexte(depot, "facturation.py")
    fichier.write_bytes(origine.replace(b"PLAFOND_REMISE = 500", b"PLAFOND_REMISE = 750"))
    r2, s2 = _contexte(depot, "facturation.py")
    assert r2["cache"] == "miss" and s2["fichiers_miss"] == 1  # même taille, autre SHA-256 : rien n'est resservi
    assert "PLAFOND_REMISE = 750" in r2["contexte"] and "PLAFOND_REMISE = 500" not in r2["contexte"]
    assert r2["integrite"]["ok"]
    fichier.write_bytes(origine)
    r3, s3 = _contexte(depot, "facturation.py")
    assert r3["cache"] == "hit" and r3["contexte"] == r1["contexte"]  # même SHA-256, même clé, même contexte
    assert s3["fichiers_miss"] == 0


def test_radiographie_adressee_par_le_contenu(depot):
    shutil.copyfile(depot / "facturation.py", depot / "copie_facturation.py")
    sha = hashlib.sha256((depot / "facturation.py").read_bytes()).hexdigest()
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        a, b = moteur.contexte("facturation.py"), moteur.contexte("copie_facturation.py")
        entrees = sonde.cx.execute("SELECT sha256, variante FROM eco_fichiers WHERE sha256=?", (sha,)).fetchall()
    assert (moteur.cache.stats["fichiers_miss"], moteur.cache.stats["fichiers_hit"]) == (1, 1)
    assert entrees == [(sha, eco.VARIANTE)]  # deux chemins, un seul contenu : une seule radiographie
    assert a["contexte"].split("\n")[1:] == b["contexte"].split("\n")[1:] and a["cache"] == b["cache"] == "miss"


def test_cache_composite_suit_l_etat_du_depot(depot):
    r1, s1 = _contexte(depot, "noyau.py::calculer")
    _ecrire(depot, "outils.py", (depot / "outils.py").read_text(encoding="utf-8") + "\n\ndef nouveau(x):\n    return x\n")
    r2, s2 = _contexte(depot, "noyau.py::calculer")
    assert (r1["cache"], r2["cache"]) == ("miss", "miss")  # l'empreinte du dépôt a changé : clé différente
    assert r2["contexte"] == r1["contexte"]  # ... pour un contexte recalculé identique
    assert s1["fichiers_miss"] == 1 and (s2["fichiers_hit"], s2["fichiers_miss"]) == (1, 0)  # radiographie resservie
    _ecrire(depot, "client_tardif.py", "from noyau import calculer\n\n\ndef facturer(v):\n    return calculer(v, 0.5)\n")
    r3, _ = _contexte(depot, "noyau.py::calculer")
    assert "client_tardif.py" not in r2["contexte"]
    assert "### Site d'appel · client_tardif.py:5" in r3["contexte"]  # jamais de contexte périmé resservi


def test_cache_corrompu_ou_inutilisable_ne_casse_rien(depot):
    r1, _ = _contexte(depot, "facturation.py")
    with Sonde(depot) as sonde:
        sonde.cx.execute("UPDATE eco_contextes SET charge='{pas du json'")
        sonde.cx.execute("UPDATE eco_fichiers SET charge='{pas du json'")
        sonde.cx.commit()
    r2, s2 = _contexte(depot, "facturation.py")
    assert r2["cache"] == "miss" and r2["contexte"] == r1["contexte"] and s2["fichiers_miss"] == 1
    r3, _ = _contexte(depot, "facturation.py")
    assert r3["cache"] == "hit"  # l'entrée corrompue a été réécrite
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        sonde.cx.execute("DROP TABLE eco_contextes")
        sonde.cx.execute("DROP TABLE eco_fichiers")
        sonde.cx.commit()
        r4, r5 = moteur.contexte("facturation.py"), moteur.contexte("noyau.py::calculer")
    assert r4["cache"] == r5["cache"] == "miss" and r4["contexte"] == r1["contexte"] and r5["integrite"]["ok"]


def test_anticorps_injectes_sans_contexte_perime(depot, tmp_path):
    immunite = pytest.importorskip("src.systeme_immunitaire")
    avant, _ = _contexte(depot, "noyau.py::calculer")
    registre = immunite.RegistreImmunitaire(tmp_path / "anticorps")
    registre.enregistrer(immunite.forger_anticorps("noyau.py::calculer", "ValueError sur un taux négatif",
                                                   "taux non validé en amont", "Valider le taux avant calculer()"))
    apres, _ = _contexte(depot, "noyau.py::calculer")
    assert "AC-" not in avant["contexte"]
    assert apres["cache"] == "miss" and "AC-" in apres["contexte"] and apres["integrite"]["ok"]


# ------------------------------------------------------------------------------------ niveaux 2 et 3

def test_niveau2_corps_cible_et_rayon_d_explosion(moteur):
    r = moteur.contexte("noyau.py::calculer")
    texte = r["contexte"]
    assert r["niveau"] == 2 and r["integrite"]["ok"] and r["integrite"]["perimetre"] == "symboles"
    assert texte.startswith("## calculer · noyau.py:1-7 [")
    assert "1|def calculer(x: float, taux: float = 0.2) -> float:" in texte and "4|        raise ValueError(x)" in texte
    assert texte.count("### Site d'appel · ") == 7  # service.py et les six modules
    assert "### Site d'appel · service.py:10 · " in texte
    assert "10>    return calculer(total, 0.2) if total else 0" in texte  # la ligne d'appel est marquée
    assert "### Site d'appel · module_3.py:5 · " in texte and "5>    return calculer(v, 0.03)" in texte
    assert "pytest tests/test_service.py" in texte
    assert "noyau_aide_" not in texte and "service_aide_" not in texte  # le reste des fichiers n'est pas servi
    assert "indispensable(s) omise(s)" not in texte and r["budget_respecte"]
    assert r["economie"]["taux_compression_pct"] >= 95.0
    assert r["decision"]["palier"] in ("sonnet", "opus") and r["decision"]["effort"] in routeur.EFFORTS


def test_niveau2_integrite_par_lignee(moteur, depot):
    faits = eco.extraire_faits((depot / "facturation.py").read_text(encoding="utf-8"))
    for q in ("Facture.appliquer_remise", "Facture.total_ht", "Ligne", "Facture", "taux_devise", "etape_3"):
        r = moteur.contexte(f"facturation.py::{q}")
        attendus = [f for f in faits if f.lignee == q or f.lignee.startswith(q + ".")]
        assert r["niveau"] == 2 and r["integrite"]["ok"], q
        assert r["integrite"]["total"] == r["integrite"]["preserves"] == len(attendus) > 0, q
        assert f"## {q} · facturation.py:" in r["contexte"], q
    methode = moteur.contexte("facturation.py::Facture.appliquer_remise")["contexte"]
    assert "raise ErreurFacturation(f\"remise {remise} au-delà du plafond ({motif})\")" in methode
    assert "def total_ht" not in methode and "def etape_0" not in methode


def test_niveau2_classe_longue_servie_en_sous_squelette(depot):
    methodes = "".join(f"    def methode_{i}(self, valeur: float, facteur: int = {i}) -> float:\n"
                       f'        """Méthode {i}."""\n        total = valeur * facteur\n{_corps(" " * 8, 9)}'
                       "        return total\n\n" for i in range(12))
    _ecrire(depot, "grosse.py", f'class Registre:\n    """Registre volumineux."""\n\n    capacite: int = 64\n\n{methodes}')
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        moteur = eco.Economiseur(sonde)
        classe, methode = moteur.contexte("grosse.py::Registre"), moteur.contexte("grosse.py::Registre.methode_7")
    faits = eco.extraire_faits((depot / "grosse.py").read_text(encoding="utf-8"))
    assert classe["integrite"]["ok"] and classe["integrite"]["total"] == len(faits)
    assert "    def methode_7(self, valeur: float, facteur: int=7) -> float: ...  # L" in classe["contexte"]
    assert "total = round(" not in classe["contexte"]  # aucun corps : cibler chemin::Classe.methode pour l'obtenir
    assert "total = round(" in methode["contexte"] and "def methode_6" not in methode["contexte"]
    assert methode["integrite"]["ok"]
    assert methode["integrite"]["total"] == sum(f.lignee == "Registre.methode_7" for f in faits) == 5


def test_niveau2_homonymes_signales(depot):
    _ecrire(depot, "doublon_a.py", "def doublon(x):\n    return x + 1\n")
    _ecrire(depot, "doublon_b.py", "def doublon(x):\n    return x + 2\n")
    r, _ = _contexte(depot, "doublon")
    assert r["contexte"].startswith("# 2 homonymes « doublon » : préciser chemin::nom")
    assert "doublon_a.py:1-2" in r["contexte"] and "doublon_b.py:1-2" in r["contexte"]


def test_niveau3_lignes_mutees_explicites(moteur, depot):
    lignes = (depot / "facturation.py").read_text(encoding="utf-8").split("\n")
    numero = next(n for n, ligne in enumerate(lignes, 1) if "raise ErreurFacturation(f\"remise" in ligne)
    r = moteur.contexte("facturation.py", lignes=str(numero))
    texte = r["contexte"]
    assert r["niveau"] == 3 and r["integrite"]["ok"] and r["integrite"]["perimetre"] == "lignes"
    assert r["integrite"]["total"] == 1
    assert texte.startswith(f"# Contexte chirurgical N3 · facturation.py · 1 ligne(s) mutée(s) : {numero}\n")
    assert f"{numero}>            raise ErreurFacturation(f\"remise" in texte  # la ligne mutée est marquée
    assert "## Facture.appliquer_remise · facturation.py:" in texte  # son symbole englobant, en entier
    assert f"{numero - 1}|        if remise > PLAFOND_REMISE:" in texte
    assert "def total_ht" not in texte and "def etape_0" not in texte and "class Ligne" not in texte
    assert r["economie"]["taux_compression_pct"] >= SEUIL_COMPRESSION
    plusieurs = moteur.contexte("facturation.py", lignes=f"{numero}, 12-13")
    assert "## Lignes mutées hors symbole · facturation.py" in plusieurs["contexte"]
    assert "12>TAUX_TVA: float = 0.2" in plusieurs["contexte"] and plusieurs["integrite"]["total"] == 3
    hors_cible = moteur.contexte("noyau.py::calculer", lignes="500")
    assert "Aucune ligne mutée dans l'étendue de la cible" in hors_cible["contexte"]
    assert "1|def calculer(" in hors_cible["contexte"]


def test_niveau3_symbole_tres_long_servi_par_fenetres(depot):
    _ecrire(depot, "longue.py", "def longue(valeur: float) -> float:\n    total = valeur\n"
            + _corps("    ", 150) + "    return total\n")
    r, _ = _contexte(depot, "longue.py", lignes="80")
    texte = r["contexte"]
    assert r["niveau"] == 3 and r["integrite"]["ok"]
    assert "1|def longue(valeur: float) -> float:" in texte and "\n⋮\n" in texte
    assert "\n80>    total = round(" in texte and "\n77|" in texte and "\n83|" in texte
    assert "\n40|" not in texte and "\n84|" not in texte and "\n152|" not in texte
    assert r["economie"]["taux_compression_pct"] >= 90.0


@pytest.mark.skipif(shutil.which("git") is None, reason="Git indisponible")
def test_niveau3_lit_les_lignes_mutees_dans_git(depot, tmp_path, monkeypatch):
    vide = _ecrire(tmp_path, "gitconfig_vide", "")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(vide))  # ni hooks ni réglages de la machine
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    def git(*arguments):
        subprocess.run(["git", "-C", str(depot), "-c", "user.name=Essai", "-c", "user.email=essai@exemple.invalid",
                        *arguments], check=True, capture_output=True, timeout=60)

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "etat initial")
    _ecrire(depot, "noyau.py", (depot / "noyau.py").read_text(encoding="utf-8").replace("range(3)", "range(4)"))
    assert eco.lignes_mutees(depot, "noyau.py", 400) == [[5, 5]]
    assert eco.lignes_mutees(depot, "service.py", 400) == []
    r, _ = _contexte(depot, "noyau.py", niveau=3)
    assert r["niveau"] == 3 and "5>    for _ in range(4):" in r["contexte"] and r["integrite"]["ok"]
    assert "1 ligne(s) mutée(s) : 5" in r["contexte"] and "## calculer · noyau.py:1-7" in r["contexte"]
    repli, _ = _contexte(depot, "service.py", niveau=3)  # fichier inchangé : repli signalé, jamais silencieux
    assert repli["niveau"] == 1 and repli["contexte"].startswith("# Aucune ligne mutée détectée")
    _ecrire(depot, "tout_neuf.py", "def nouveau(x):\n    return x\n")
    assert eco.lignes_mutees(depot, "tout_neuf.py", 2) == [[1, 2]]  # fichier non suivi : toutes ses lignes


def test_plages_de_lignes_et_arguments_invalides(moteur):
    assert eco.analyser_plages("12") == [[12, 12]]
    assert eco.analyser_plages("10-20, 42; 18-25") == [[10, 25], [42, 42]]
    assert eco.analyser_plages("5,6,7") == [[5, 7]]
    for invalide in ("0", "20-10", "abc", "3-"):
        with pytest.raises(ValueError, match="plage de lignes invalide"):
            eco.analyser_plages(invalide)
    with pytest.raises(ValueError, match="niveau"):
        moteur.contexte("noyau.py", niveau=4)
    with pytest.raises(ValueError, match="plage de lignes invalide"):
        moteur.contexte("noyau.py", lignes="abc")


# ------------------------------------------------------------------------------------ routage Modèle × Effort

def _mesures(**champs) -> dict:
    base = {"resolus": 1, "complexite": 1, "lignes": 5, "directs": 0, "appelants": 0, "fichiers": ["a.py"],
            "criticite": "FAIBLE", "tests": [], "fichier_entier": False, "profondeur_ast": 1, "preuves": False,
            "maths": False, "ui": 0, "sites": 0, "tokens_cibles": 40, "tokens_signatures": 12}
    return {**base, **champs}


def test_regles_dures_modele_x_effort():
    assert routeur.EFFORTS == ("faible", "moyen", "eleve", "maximum")
    assert routeur.EFFORT_API == {"faible": "low", "moyen": "medium", "eleve": "high", "maximum": "max"}
    simple = routeur.router(_mesures())
    assert (simple.palier, simple.effort, simple.effort_api) == ("local_vulkan", "faible", None)
    distant = routeur.router(_mesures(), local_disponible=False)
    assert (distant.palier, distant.effort, distant.effort_api) == ("haiku", "faible", "low")
    preuve = routeur.router(_mesures(preuves=True))
    assert (preuve.palier, preuve.effort, preuve.effort_api) == ("opus", "eleve", "high")
    assert any("preuves" in signal and "opus" in signal for signal in preuve.signaux)
    critique = routeur.router(_mesures(preuves=True, criticite="CRITIQUE", tests=["tests/test_a.py"]))
    assert (critique.palier, critique.effort, critique.effort_api) == ("opus", "maximum", "max")
    sans_test = routeur.router(_mesures(criticite="CRITIQUE"))
    assert sans_test.palier == "opus" and sans_test.effort in ("eleve", "maximum")
    interface = routeur.router(_mesures(ui=routeur.SEUIL_UI))
    assert routeur.INDEX_PALIER[interface.palier] >= routeur.INDEX_PALIER["sonnet"] and interface.effort != "faible"
    assert routeur.router(_mesures(ui=routeur.SEUIL_UI - 1)).palier == "local_vulkan"
    echelle = [routeur.router(_mesures(profondeur_ast=p, complexite=c, fichiers=["a.py"] * f), local_disponible=False)
               for p, c, f in ((1, 1, 1), (3, 6, 2), (6, 15, 5), (8, 30, 10))]  # la structure seule règle l'effort
    assert [d.effort for d in echelle] == ["faible", "moyen", "eleve", "maximum"]
    assert [d.effort_api for d in echelle] == ["low", "medium", "high", "max"] and echelle[3].palier == "opus"
    for decision in (simple, distant, preuve, critique, sans_test, interface, *echelle):  # couple cohérent
        rang, effort = routeur.INDEX_PALIER[decision.palier], routeur.EFFORTS.index(decision.effort)
        assert rang >= (0, 0, routeur.INDEX_PALIER["sonnet"], routeur.INDEX_PALIER["opus"])[effort]
        assert decision.effort_api == (None if decision.palier == "local_vulkan" else routeur.EFFORT_API[decision.effort])


def test_score_structurel_borne_et_budget_exact():
    scores = [routeur.score_structurel(_mesures(profondeur_ast=p, complexite=c, fichiers=["a.py"] * f))[0]
              for p, c, f in ((1, 1, 1), (3, 6, 2), (6, 15, 5), (8, 30, 10), (80, 300, 100))]
    assert scores == sorted(scores) and scores[0] < scores[1] < scores[2] < scores[3] == scores[4]  # plafonné
    score, signaux = routeur.score_structurel(_mesures(preuves=True, maths=True, ui=routeur.SEUIL_UI))
    assert {"preuves=30.0", "calcul_numerique=10.0", "ui_complexe=15.0"} <= set(signaux)
    assert score == routeur.score_structurel(_mesures())[0] + 55.0
    assert routeur.budget_exact(_mesures(resolus=0)) == routeur.BUDGET_EXACT_MIN
    symbole = _mesures(tokens_cibles=400, sites=3)
    assert routeur.budget_exact(symbole) == (round((400 + 3 * routeur.TOKENS_PAR_SITE) * routeur.MARGE_BUDGET)
                                             + routeur.TOKENS_ENTETES)
    assert routeur.budget_exact(_mesures(tokens_cibles=400, sites=99)) == routeur.budget_exact(
        _mesures(tokens_cibles=400, sites=routeur.SITES_BUDGET))
    fichier = _mesures(fichier_entier=True, tokens_signatures=200, tokens_cibles=9000)
    assert routeur.budget_exact(fichier) == round(200 * routeur.MARGE_BUDGET) + routeur.TOKENS_ENTETES
    assert routeur.budget_exact(_mesures(tokens_cibles=10 ** 6)) == routeur.PLAFOND_TOKENS_DEFAUT
    assert routeur.prix_entree("claude-fable-5-2") == 8.0 and routeur.prix_entree("claude-opus-5-6") == 4.0
    assert (routeur.prix_entree("opus"), routeur.prix_entree("sonnet"), routeur.prix_entree("haiku")) == (4.0, 2.0, 0.1)
    assert routeur.prix_entree("local_vulkan") == routeur.prix_entree("modele-inconnu") == routeur.prix_entree("") == 0.0


def test_signaux_structurels_lus_dans_l_ast():
    plat = "def f(a):\n    if a == 1:\n        return 1\n    elif a == 2:\n        return 2\n    elif a == 3:\n        return 3\n    return 0\n"
    imbrique = "def f(a):\n    if a == 1:\n        if a == 2:\n            if a == 3:\n                return 3\n    return 0\n"
    assert routeur.profondeur_ast("x = 1\n") < routeur.profondeur_ast(plat) < routeur.profondeur_ast(imbrique)
    assert routeur.signaux_code("import z3\ns = z3.Solver()\n")["preuves"]
    assert routeur.signaux_code("from z3 import *\ns = Solver()\n")["preuves"]
    assert routeur.signaux_code("s = z3.Solver()\n", {"z3": "z3"})["preuves"]  # alias importé par le fichier
    assert routeur.signaux_code("import sympy as sp\nx = sp.Symbol('x')\n")["preuves"]
    assert not routeur.signaux_code('"""Parle de z3.Solver()."""\n# import z3\nx = "z3"\n')["preuves"]
    assert not routeur.signaux_code("import z3\nx = 1\n")["preuves"]  # importé mais inutilisé
    assert routeur.signaux_code("import numpy as np\nr = np.linalg.solve(a, b)\n")["maths"]
    assert routeur.signaux_code("from scipy.optimize import minimize\nr = minimize(f, 0)\n")["maths"]
    assert not routeur.signaux_code("import numpy as np\nr = np.array([1, 2]) * 3 + 1\n")["maths"]
    assert routeur.signaux_code("import tkinter as tk\n" + "b = tk.Button()\n" * 8)["ui"] == 8
    gabarit = "<div><span></span></div>" * 4
    assert routeur.signaux_code(f'page = "{gabarit}"\n')["ui"] == 16
    assert routeur.signaux_code(f'def f():\n    """{gabarit}"""\n    return 1\n')["ui"] == 0  # simple mention
    react = "function Carte() { return <div className='a'><button onClick={f}>ok</button></div>; }\n"
    assert routeur.signaux_code(react)["ui"] >= 3  # hors Python : repli textuel


def test_routage_des_cibles_du_depot(depot):
    cibles = ["preuves.py::prouver_borne", "interface.py::construire", "numerique.py::resoudre",
              "mention.py::addition", "noyau.py::calculer", "facturation.py"]
    decisions = {d.cible: d for d in routeur.router_cibles(depot, cibles)}
    preuve = decisions["preuves.py::prouver_borne"]
    assert preuve.mesures["preuves"] and (preuve.palier, preuve.effort, preuve.effort_api) == ("opus", "eleve", "high")
    interface = decisions["interface.py::construire"]
    assert interface.mesures["ui"] == 11
    assert (interface.palier, interface.effort, interface.effort_api) == ("sonnet", "moyen", "medium")
    assert decisions["numerique.py::resoudre"].mesures["maths"]
    assert "calcul_numerique=10.0" in decisions["numerique.py::resoudre"].signaux
    simple = decisions["mention.py::addition"]
    assert not simple.mesures["preuves"] and not simple.mesures["maths"] and simple.mesures["ui"] == 0
    assert (simple.palier, simple.effort, simple.effort_api) == ("local_vulkan", "faible", None)
    for d in decisions.values():
        assert routeur.BUDGET_EXACT_MIN <= d.budget_exact <= routeur.PLAFOND_TOKENS_DEFAUT
        assert d.modele == routeur.PALIERS[routeur.INDEX_PALIER[d.palier]].modele and d.score_structurel > 0
    assert decisions["facturation.py"].mesures["fichier_entier"]
    assert decisions["noyau.py::calculer"].mesures["sites"] == 7
    assert [d.en_dict() for d in routeur.router_cibles(depot, cibles)] == [decisions[c].en_dict() for c in cibles]


# ------------------------------------------------------------------------------------ télémétrie FinOps

EVENEMENT = {"outil": "contexte_chirurgical", "cible": "a.py", "niveau": 1, "tokens_naifs": 1000,
             "tokens_contexte": 100, "tokens_economises": 900, "taux_compression_pct": 90.0, "cache": False,
             "palier": "opus", "modele": "claude-opus-5-5", "effort": "eleve", "modele_tarif": "claude-opus-5-5",
             "prix_entree_usd_mtok": 4.0, "cout_evite_usd": 0.0036, "integrite_ok": True, "duree_ms": 3.2}


def test_telemetrie_journal_resume_et_tuiles_du_cockpit(tmp_path):
    a = eco.Telemetrie(tmp_path / "telemetrie", session="session-a")
    a.enregistrer(EVENEMENT)
    a.enregistrer({**EVENEMENT, "cache": True})
    b = eco.Telemetrie(tmp_path / "telemetrie", session="session-b")
    b.enregistrer({**EVENEMENT, "outil": "rayons_x", "niveau": 0, "tokens_naifs": 500, "tokens_contexte": 50,
                   "tokens_economises": 450, "cout_evite_usd": 0.0018, "integrite_ok": None})
    journal = [json.loads(ligne) for ligne in a.journal.read_text(encoding="utf-8").splitlines()]
    assert [e["session"] for e in journal] == ["session-a", "session-a", "session-b"]
    assert all(e["horodatage"].endswith("Z") and len(e["jour"]) == 10 for e in journal)
    resume = json.loads(a.chemin_resume.read_text(encoding="utf-8"))
    assert resume["schema"] == eco.SCHEMA_RESUME == "usine-gnj/economie-tokens/1" and resume["version"] == eco.VERSION
    assert resume["journal_octets"] == a.journal.stat().st_size
    cumul = resume["cumul"]
    assert (cumul["appels"], cumul["tokens_naifs"], cumul["tokens_contexte"], cumul["tokens_economises"]) == (
        3, 2500, 250, 2250)
    assert (cumul["succes_cache"], cumul["integrite_ko"]) == (1, 0) and cumul["cout_evite_usd"] == pytest.approx(0.009)
    assert (cumul["taux_compression_pct"], cumul["taux_cache_pct"]) == (90.0, 33.3)
    assert set(resume["outils"]) == {"contexte_chirurgical:N1", "rayons_x"}
    assert resume["outils"]["contexte_chirurgical:N1"]["appels"] == 2
    assert resume["sessions"]["session-a"]["appels"] == 2 and resume["sessions"]["session-b"]["tokens_economises"] == 450
    assert resume["aujourd_hui"]["appels"] == 3 and len(resume["jours"]) == 1
    assert resume["session_courante"]["id"] == "session-b" and a.resumer()["session_courante"]["appels"] == 2
    tuiles = resume["cockpit"]["kpis"]
    assert resume["cockpit"]["titre"] == "Économie de tokens" and len(tuiles) == 4
    assert all(len(t) == 3 and all(isinstance(x, str) and x for x in t) for t in tuiles)  # [valeur, libellé, détail]
    assert tuiles[0][0] == "2\u202f250" and tuiles[2][0] == "33,3 %" and tuiles[3][0] == "100 %"


def test_telemetrie_reprise_incrementale_et_reconstruction(tmp_path):
    t = eco.Telemetrie(tmp_path, session="s")
    assert t.resumer()["cumul"]["appels"] == 0  # journal absent : résumé vide, sans erreur
    evenement = {"outil": "contexte_chirurgical", "niveau": 2, "tokens_naifs": 400, "tokens_contexte": 100,
                 "tokens_economises": 300, "cache": False, "cout_evite_usd": 0.0012, "integrite_ok": False}
    for _ in range(3):
        t.enregistrer(evenement)
    reference = t.resumer()
    assert reference["cumul"]["appels"] == 3 and reference["cumul"]["integrite_ko"] == 3
    assert reference["cockpit"]["kpis"][3][0] == "3 alerte(s)"
    assert t.resumer()["cumul"] == reference["cumul"]  # replier deux fois ne compte pas double
    t.chemin_resume.write_text("{pas du json", encoding="utf-8")
    assert t.resumer()["cumul"] == reference["cumul"]  # résumé illisible : reconstruit depuis le journal
    t.chemin_resume.unlink()
    assert t.resumer()["cumul"] == reference["cumul"]
    with open(t.journal, "a", encoding="utf-8", newline="\n") as flux:
        flux.write("ligne illisible\n")
        flux.write('{"outil": "contexte_chirurgical", "tokens_naifs": 10')  # écriture en cours ailleurs
    partiel = t.resumer()
    assert partiel["cumul"] == reference["cumul"] and partiel["journal_octets"] < t.journal.stat().st_size
    with open(t.journal, "a", encoding="utf-8", newline="\n") as flux:
        flux.write(', "tokens_economises": 7}\n')
    assert t.resumer()["cumul"]["appels"] == 4 and t.resumer()["cumul"]["tokens_economises"] == 907
    t.journal.write_text("", encoding="utf-8")
    assert t.resumer()["cumul"]["appels"] == 0  # journal tronqué : repart de zéro au lieu de mentir


def test_cout_evite_au_tarif_du_modele(depot, tmp_path, monkeypatch):
    telemetrie = eco.Telemetrie(tmp_path / "telemetrie", session="s")
    with Sonde(depot) as sonde:
        sonde.rafraichir(inclure_notes=False)
        r1 = eco.Economiseur(sonde, telemetrie).contexte("noyau.py::calculer")
        monkeypatch.setenv("USINE_MODELE_SESSION", "claude-fable-5-2")
        r2 = eco.Economiseur(sonde, telemetrie).contexte("noyau.py::calculer")
    prix = routeur.prix_entree(r1["decision"]["palier"])
    assert prix > 0 and r1["economie"]["cout_evite_usd"] == round(r1["economie"]["tokens_economises"] * prix / 1e6, 6)
    assert r2["cache"] == "hit"  # le coût n'est pas figé dans le cache : il suit le tarif de la session
    assert r2["economie"]["cout_evite_usd"] == round(r2["economie"]["tokens_economises"] * 8.0 / 1e6, 6)
    journal = [json.loads(ligne) for ligne in telemetrie.journal.read_text(encoding="utf-8").splitlines()]
    assert [e["modele_tarif"] for e in journal] == [r1["decision"]["modele"], "claude-fable-5-2"]
    assert [e["cache"] for e in journal] == [False, True] and all(e["integrite_ok"] for e in journal)
    assert all("contexte" not in e and "def calculer" not in json.dumps(e) for e in journal)  # aucun code journalisé
    resume = telemetrie.resumer()
    assert resume["cumul"]["cout_evite_usd"] == pytest.approx(sum(e["cout_evite_usd"] for e in journal))
    assert resume["cumul"]["taux_cache_pct"] == 50.0


def test_sans_telemetrie_rien_n_est_ecrit(depot, tmp_path):
    r = eco.contexte_chirurgical(depot, "facturation.py")
    assert r["integrite"]["ok"] and r["cache"] == "miss" and not (tmp_path / "telemetrie").exists()
    assert eco.dossier_telemetrie() == tmp_path / "telemetrie"


def test_cli_contexte_et_resume(depot, capsys):
    assert eco.main(["--racine", str(depot), "--cible", "facturation.py", "--cible", "noyau.py::calculer",
                     "--json"]) == 0
    sorties = json.loads(capsys.readouterr().out)
    assert [s["niveau"] for s in sorties] == [1, 2] and all(s["integrite"]["ok"] for s in sorties)
    assert eco.main(["--racine", str(depot), "--cible", "facturation.py"]) == 0
    texte = capsys.readouterr().out
    assert "## Squelette N1 · facturation.py" in texte and "cache hit" in texte and "intégrité" in texte
    assert eco.main(["--racine", str(depot), "--cible", "noyau.py", "--lignes", "9-1"]) == 2
    assert "plage de lignes invalide" in capsys.readouterr().err
    assert eco.main(["--resume"]) == 0
    resume = json.loads(capsys.readouterr().out)
    assert resume["schema"] == eco.SCHEMA_RESUME and resume["cumul"]["appels"] == 3


# ------------------------------------------------------------------------------------ outil MCP contexte_chirurgical

@pytest.fixture()
def usine(depot, tmp_path, monkeypatch):
    mcp_usine = pytest.importorskip("src.mcp_usine_gnj")
    monkeypatch.setenv("USINE_RACINE", str(depot))
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(tmp_path / "Cerveau2"))
    return mcp_usine


def test_mcp_expose_contexte_chirurgical(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and usine.OUTILS[0] == "contexte_chirurgical"
    outil = outils["contexte_chirurgical"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"cible", "niveau", "lignes", "budget_tokens", "profondeur",
                                         "local_disponible", "docs"}
    assert schema["required"] == ["cible"] and "AVANT" in outil.description
    assert eco.VERSION == routeur.VERSION == "1.35" and usine.VERSION == "1.73"


def test_mcp_contexte_chirurgical_trois_niveaux_et_cache(usine):
    fichier = usine.contexte_chirurgical("facturation.py")
    assert fichier["niveau"] == 1 and fichier["cache"] == "miss" and fichier["integrite"]["ok"]
    assert fichier["economie"]["taux_compression_pct"] >= SEUIL_COMPRESSION
    assert fichier["economie"]["cout_evite_usd"] >= 0 and fichier["decision"]["effort"] in routeur.EFFORTS
    encore = usine.contexte_chirurgical("facturation.py")
    assert encore["cache"] == "hit" and encore["contexte"] == fichier["contexte"]
    symbole = usine.contexte_chirurgical("noyau.py::calculer")
    assert symbole["niveau"] == 2 and "### Site d'appel · service.py:10" in symbole["contexte"]
    mute = usine.contexte_chirurgical("noyau.py", lignes="3-4")
    assert mute["niveau"] == 3 and "3>    if x < 0 or taux < 0:" in mute["contexte"]
    assert "4>        raise ValueError(x)" in mute["contexte"] and mute["integrite"]["ok"]
    carte = usine.contexte_chirurgical("noyau.py", niveau=2)
    assert "## Rayon d'explosion · noyau.py" in carte["contexte"] and "calculer [" in carte["contexte"]


def test_mcp_contexte_chirurgical_par_le_protocole(usine):
    res = asyncio.run(usine.serveur.call_tool("contexte_chirurgical", {"cible": "noyau.py::calculer",
                                                                        "budget_tokens": 400}))
    assert not res.is_error
    structure = res.structured_content or json.loads(res.content[0].text)
    assert structure["niveau"] == 2 and structure["tokens"] <= structure["budget_tokens"] == 400
    assert "1|def calculer(" in structure["contexte"] and structure["integrite"]["ok"]
    assert json.loads(json.dumps(structure, ensure_ascii=False)) == structure  # sérialisable de bout en bout


def test_mcp_refuse_chemins_interdits_et_arguments_invalides(usine):
    for interdit in ("../x.py", "C:/Windows/x.py", "/etc/passwd", "  "):
        with pytest.raises(usine.ToolError, match="refusée"):
            usine.contexte_chirurgical(interdit)
    with pytest.raises(usine.ToolError, match="niveau"):
        usine.contexte_chirurgical("noyau.py", niveau=7)
    with pytest.raises(usine.ToolError, match="plage de lignes invalide"):
        usine.contexte_chirurgical("noyau.py", lignes="20-10")


def test_mcp_masque_les_secrets_sans_fausser_l_integrite(usine, depot, tmp_path):
    _ecrire(depot, "config_demo.py", '"""Configuration de démonstration."""\n' + f'CLE_SERVICE = "{SECRET}"\n\n\n'
            "def connecter(hote: str, port: int = 443) -> str:\n" + '    """Ouvre la connexion."""\n'
            + f'    jeton = "{SECRET}"\n' + "    total = port\n" + _corps("    ", 8)
            + '    return f"{hote}:{total}:{jeton}"\n')
    squelette = usine.contexte_chirurgical("config_demo.py")
    corps = usine.contexte_chirurgical("config_demo.py::connecter")
    for r in (squelette, corps):
        assert SECRET not in json.dumps(r, ensure_ascii=False) and "[CLE_API]" in r["contexte"]
        assert r["integrite"]["ok"]  # contrôle fait avant le masquage : il n'est pas faussé
    assert "CLE_SERVICE = '[CLE_API]'" in squelette["contexte"]
    journal = (tmp_path / "telemetrie" / "economie_tokens.jsonl").read_text(encoding="utf-8")
    with Sonde(depot) as sonde:
        contextes = [charge for (charge,) in sonde.cx.execute("SELECT charge FROM eco_contextes")]
    assert SECRET not in journal and len(contextes) == 2
    assert all(SECRET not in charge for charge in contextes)  # le cache ne garde que le texte masqué


def test_mcp_rayons_x_enrichi_et_resservi_du_cache(usine):
    r = usine.rayons_x("noyau.py::calculer")
    assert {"cible", "decision", "profondeur", "budget_tokens", "tokens", "sous_graphe", "economie", "cache",
            "duree_ms"} <= set(r)
    assert r["cache"] == "miss" and r["tokens"] <= r["budget_tokens"] and "calculer" in r["sous_graphe"]
    assert r["decision"]["effort"] in routeur.EFFORTS and r["decision"]["budget_exact"] > 0
    assert r["economie"]["tokens_economises"] > 0 and r["economie"]["taux_compression_pct"] >= SEUIL_COMPRESSION
    encore = usine.rayons_x("noyau.py::calculer")
    assert encore["cache"] == "hit" and encore["sous_graphe"] == r["sous_graphe"]
    borne = usine.rayons_x("outils.py::petit", budget_tokens=200)
    assert borne["tokens"] <= 200 and borne["decision"]["palier"] == "local_vulkan"
    with pytest.raises(usine.ToolError, match="refusée"):
        usine.rayons_x("../x.py")


def test_mcp_alimente_le_resume_du_cockpit(usine, tmp_path):
    usine.contexte_chirurgical("facturation.py")
    usine.contexte_chirurgical("facturation.py")
    usine.rayons_x("noyau.py::calculer")
    resume = json.loads((tmp_path / "telemetrie" / "economie_tokens_resume.json").read_text(encoding="utf-8"))
    assert resume["cumul"]["appels"] == 3 and resume["cumul"]["succes_cache"] == 1
    assert set(resume["outils"]) == {"contexte_chirurgical:N1", "rayons_x"}
    assert resume["cumul"]["tokens_economises"] > 0 and resume["cumul"]["integrite_ko"] == 0
    assert len(resume["sessions"]) == 1 and resume["session_courante"]["appels"] == 3
    assert [t[1] for t in resume["cockpit"]["kpis"]] == [
        "Tokens économisés aujourd'hui", "Coût d'entrée évité aujourd'hui", "Contextes resservis du cache",
        "Intégrité factuelle"]
