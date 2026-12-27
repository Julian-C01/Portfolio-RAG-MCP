"""Taureau crétois (v1.57, étape 68) : exécutions longues, arrêt à chaque étape et à chaque moment, processus vraiment
tués, falsification, pertes simples et doubles, effets uniques, preuves Z3, clé, latence et outil MCP. `Monde` compte
les effets au dehors ; `relire_chaine` recalcule empreintes et signatures sans passer par le module."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from src import taureau_checkpoints_durables as ta

RACINE = Path(__file__).resolve().parents[1]
CLE = bytes(range(32))
AUTRE_CLE = bytes(range(1, 33))
A, I, U = ta.AUCUN, ta.IDEMPOTENT, ta.UNIQUE


class Monde:
    """Ce qui se passe au dehors : `appels` compte les exécutions, `effets` les effets réellement produits."""

    def __init__(self):
        self.appels, self.effets, self.cles = Counter(), Counter(), set()

    def fonction(self, etat: dict, contexte: ta.Contexte) -> dict:
        self.appels[contexte.index] += 1
        if contexte.cle_idempotence not in self.cles or contexte.parametres["effet"] == U:
            self.effets[contexte.index] += 1             # hors effet unique, la clé évite un doublon au dehors
        self.cles.add(contexte.cle_idempotence)
        return self.resultat(etat, contexte)

    @staticmethod
    def resultat(etat: dict, contexte: ta.Contexte) -> dict:
        return {"total": etat.get("total", 0) * 3 + contexte.index, f"e{contexte.index}": [contexte.index, "é€"]}

    def constater(self, etat: dict, contexte: ta.Contexte):
        return self.resultat(etat, contexte) if self.effets[contexte.index] else ta.EFFET_ABSENT

    def plan(self, effets, constater: bool = True) -> list:
        constat = self.constater if constater else None
        return [ta.Etape(f"etape-{i}", effet, self.fonction, {"effet": effet}, "1", constat)
                for i, effet in enumerate(effets, 1)]


def _cycle(nombre: int) -> list:
    return [(A, I, U)[i % 3] for i in range(nombre)]


def _etat_attendu(nombre: int) -> dict:
    etat = {}
    for i in range(1, nombre + 1):
        etat |= {"total": etat.get("total", 0) * 3 + i, f"e{i}": [i, "é€"]}
    return etat


def _lancer(dossier: Path, plan: list, nom: str = "essai", **options) -> dict:
    return ta.executer_durable(nom, plan, dossier=dossier, cle=CLE, **{"durable": False, **options})


def _ouvrir(dossier: Path, nom: str = "essai", **options) -> ta.ExecutionDurable:
    return ta.ExecutionDurable(nom, dossier=dossier, cle=CLE, **{"durable": False, "attente_s": 0, **options})


def _verifier(dossier: Path, nom: str = "essai", **options) -> dict:
    return ta.verifier_execution(nom, dossier=dossier, cle=CLE, **options)


def _panne(index: int, moment: str):
    def sonde(ici: int, quand: str) -> None:
        if (ici, quand) == (index, moment):
            raise ta.PanneSimulee
    return sonde


def _couper(dossier: Path, plan: list, index: int, moment: str = "autorisee", **options) -> None:
    with pytest.raises(ta.PanneSimulee):
        _lancer(dossier, plan, sonde=_panne(index, moment), **options)


def _jalon(dossier: Path, index: int, nom: str = "essai") -> Path:
    return dossier / nom / f"jalon-{index:06d}.json"


def _retourner(chemin: Path, position: int | None = None) -> None:
    contenu = bytearray(chemin.read_bytes())
    contenu[len(contenu) // 2 if position is None else position] ^= 1
    chemin.write_bytes(contenu)


def _photo(dossier: Path) -> dict:
    return {str(p.relative_to(dossier)): p.read_bytes() for p in sorted(dossier.rglob("*"))
            if p.is_file() and p.name != ta.VERROU}


def _motifs(rendu: dict) -> set:
    return {anomalie["motif"] for anomalie in rendu["anomalies"]}


def _lire(dossier: Path, journal: str) -> ta._Journal:
    return ta._lire_journal(journal, (dossier / "essai" / journal).read_bytes(), "essai", ta.Signataire(CLE))


def _retirer_ligne(dossier: Path, journal: str, garder) -> None:
    """Réécrit un journal en ne gardant que les pièces voulues, avec les rangs et les sceaux d'un vrai écrivain."""
    signataire, chemin = ta.Signataire(CLE), dossier / "essai" / journal
    pieces = [piece for piece in _lire(dossier, journal).pieces if garder(piece)]
    lignes = [ta._texte_ligne(piece, journal, rang, signataire) for rang, piece in enumerate(pieces)]
    chemin.write_bytes("".join(lignes).encode())


def relire_chaine(dossier: Path, cle: bytes = CLE) -> list:
    """Empreinte, signature, chaînage et état refaits à la main à partir du journal et des fichiers."""
    def texte(objet) -> bytes:
        return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()

    derivee = hmac.new(cle, b"usine-gnj/taureau/1|piece", hashlib.sha256).digest()
    jalons, etat, precedente = [], None, "0" * 64
    for ligne in (dossier / "journal.jsonl").read_bytes().splitlines():
        piece = json.loads(ligne)["piece"]
        entete = piece["entete"]
        assert piece["hash_courant"] == hashlib.sha256(texte(entete)).hexdigest()
        assert piece["signature"] == hmac.new(derivee, piece["hash_courant"].encode(), hashlib.sha256).hexdigest()
        assert entete["hash_precedent"] == precedente
        if entete["genre"] != "JALON":
            continue
        assert entete["index"] == len(jalons)
        etat = piece["apport"]["etat"] if etat is None else {**etat, **piece["apport"]}
        assert entete["etat_sha256"] == hashlib.sha256(texte(etat)).hexdigest()
        fichier = dossier / f"jalon-{entete['index']:06d}.json"
        if fichier.exists():
            assert json.loads(fichier.read_bytes()) == {**piece, "etat": etat}
        precedente = piece["hash_courant"]
        jalons.append(entete)
    return jalons


# ------------------------------------------------------------------------------------------------- exécution longue
def test_execution_longue_chaine_et_etat(tmp_path):
    monde = Monde()
    bilan = _lancer(tmp_path, monde.plan(_cycle(24)))
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(24)
    assert monde.appels == monde.effets == Counter(range(1, 25))
    assert bilan["reprise"]["statut"] == ta.REPRISE_CERTIFIEE_Z3
    jalons = relire_chaine(tmp_path / "essai")
    assert len(jalons) == 25 and [j["origine"] for j in jalons[1:]] == [ta.EXECUTEE] * 24
    assert bilan["tete"] == json.loads(_jalon(tmp_path, 24).read_bytes())["hash_courant"]


def test_relancer_une_execution_terminee_ne_fait_rien(tmp_path):
    monde = Monde()
    premier = _lancer(tmp_path, monde.plan(_cycle(20)))
    avant = _photo(tmp_path)
    second = _lancer(tmp_path, monde.plan(_cycle(20)))
    assert second["statut"] == ta.TERMINEE and second["executees"] == [] and len(second["acquises_avant"]) == 20
    assert second["etat"] == premier["etat"] and _photo(tmp_path) == avant and max(monde.appels.values()) == 1
    assert second["reprise"]["terminee"] and second["reprise"]["prochaine"] is None


@pytest.mark.parametrize("moment", ta.MOMENTS)
def test_arret_a_chaque_etape_et_a_chaque_moment(tmp_path, moment):
    """Vingt et une étapes, coupées une fois à chacune : l'étape acquise n'est jamais refaite, l'effet unique jamais
    doublé, l'état final est celui d'une exécution sans panne."""
    apres_effet = moment in ("effet", "jalon_provisoire")
    for k in range(1, 22):
        monde, nom = Monde(), f"arret-{k}"
        plan = monde.plan(_cycle(21))
        if moment.startswith("depart") and plan[k - 1].effet != U:
            continue
        _couper(tmp_path, plan, k, moment, nom=nom)
        menee = ta.MOMENTS.index(moment) >= ta.MOMENTS.index("effet")
        assert set(monde.appels) == set(range(1, k + menee))
        bilan = _lancer(tmp_path, plan, nom=nom)
        acquise = moment in ("jalon_fichier", "jalon_journal")
        assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(21)
        assert len(bilan["acquises_avant"]) == k - 1 + acquise
        refaite = apres_effet and plan[k - 1].effet != U
        assert monde.appels == Counter(range(1, 22)) + Counter([k] if refaite else [])
        assert monde.effets == Counter(range(1, 22))
        assert bilan["constatees"] == ([f"etape-{k}"] if apres_effet and plan[k - 1].effet == U else [])
        relire_chaine(tmp_path / nom)


ENFANT = """
import json, os, sys, time
from src import taureau_checkpoints_durables as ta
dossier, etape, moment, pause = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
monde = os.path.join(dossier, "monde.txt")

def effets():
    return open(monde).read().split() if os.path.exists(monde) else []

def resultat(etat, contexte):
    return {"total": etat.get("total", 0) * 3 + contexte.index, f"e{contexte.index}": [contexte.index, "é€"]}

def fonction(etat, contexte):
    time.sleep(pause)
    with open(monde, "a") as flux:
        flux.write(f"{contexte.index}\\n")
    time.sleep(pause)
    return resultat(etat, contexte)

def constater(etat, contexte):
    return resultat(etat, contexte) if str(contexte.index) in effets() else ta.EFFET_ABSENT

def sonde(index, quand):
    if (index, quand) == (etape, moment):
        os._exit(137)

plan = [ta.Etape(f"etape-{i}", (ta.AUCUN, ta.IDEMPOTENT, ta.UNIQUE)[(i - 1) % 3], fonction, constater=constater)
        for i in range(1, 21)]
bilan = ta.executer_durable("reel", plan, dossier=dossier, sonde=sonde)
print(json.dumps({"statut": bilan["statut"], "etat": bilan["etat"], "executees": len(bilan["executees"])}))
"""


def _enfant(dossier: Path, etape: int = 0, moment: str = "-", pause: float = 0.0) -> list:
    return [sys.executable, "-c", ENFANT, str(dossier), str(etape), moment, str(pause)]


def _environnement(dossier: Path) -> dict:
    return {**os.environ, "USINE_TAUREAU_CLE": CLE.hex(), "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(RACINE)}


def test_vingt_processus_vraiment_tues(tmp_path):
    """`os._exit` à chacune des vingt étapes, dans la même exécution, avec `fsync` : aucun `finally` ne passe."""
    for etape in range(1, 21):
        possibles = [m for m in ta.MOMENTS if etape % 3 == 0 or not m.startswith("depart")]
        moment = possibles[etape % len(possibles)]
        fini = subprocess.run(_enfant(tmp_path, etape, moment), cwd=RACINE, env=_environnement(tmp_path),
                              capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
        assert fini.returncode == 137, fini.stderr
    fini = subprocess.run(_enfant(tmp_path), cwd=RACINE, env=_environnement(tmp_path), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, check=True)
    bilan = json.loads(fini.stdout)
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(20) and bilan["executees"] <= 1
    effets = Counter(map(int, (tmp_path / "monde.txt").read_text().split()))
    assert set(effets) == set(range(1, 21)) and all(effets[i] == 1 for i in range(3, 21, 3))
    assert max(effets.values()) <= 2
    relire_chaine(tmp_path / "reel")


def test_processus_tue_de_l_exterieur(tmp_path):
    """Le parent tue l'enfant à un instant quelconque, dix fois, puis le laisse finir."""
    alea = random.Random(68)
    for _ in range(10):
        enfant = subprocess.Popen(_enfant(tmp_path, pause=0.01), cwd=RACINE, env=_environnement(tmp_path),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.25 + alea.random() * 0.35)
        enfant.kill()
        enfant.wait(30)
    fini = subprocess.run(_enfant(tmp_path), cwd=RACINE, env=_environnement(tmp_path), capture_output=True, text=True,
                          encoding="utf-8", timeout=60, check=True)
    assert json.loads(fini.stdout)["etat"] == _etat_attendu(20)
    effets = Counter(map(int, (tmp_path / "monde.txt").read_text().split()))
    assert set(effets) == set(range(1, 21)) and all(effets[i] == 1 for i in range(3, 21, 3))


def test_creation_coupee_ne_laisse_pas_de_demi_execution(tmp_path, monkeypatch):
    def coupure(*_):
        raise ta.PanneSimulee
    with monkeypatch.context() as m:
        m.setattr(ta.os, "rename", coupure)
        with pytest.raises(ta.PanneSimulee):
            ta.creer_execution("essai", Monde().plan([A]), dossier=tmp_path, cle=CLE)
    assert not (tmp_path / "essai").exists()
    assert _lancer(tmp_path, Monde().plan([A]))["statut"] == ta.TERMINEE


def test_coupure_de_courant_les_fichiers_non_synchronises_sont_perdus(tmp_path):
    """Seul le journal est synchronisé à chaque étape : sans aucun fichier de jalon sur le disque, rien ne manque."""
    monde = Monde()
    plan = monde.plan(_cycle(20))
    _couper(tmp_path, plan, 15)
    for index in range(1, 15):
        chemin = _jalon(tmp_path, index)
        chemin.write_bytes(b"\0" * chemin.stat().st_size) if index % 2 else chemin.unlink()
    bilan = _lancer(tmp_path, plan)
    assert bilan["etat"] == _etat_attendu(20) and max(monde.appels.values()) == 1
    assert _verifier(tmp_path)["statut"] == ta.JALONS_INTEGRES


# ------------------------------------------------------------------------------------- altération et falsification
def test_tout_octet_change_dans_un_jalon_est_vu(tmp_path):
    _lancer(tmp_path, Monde().plan([A, U]))
    chemin, signataire = _jalon(tmp_path, 2), ta.Signataire(CLE)
    original = chemin.read_bytes()
    copie = tmp_path / "copie.json"
    for position in range(0, len(original), 5):
        for masque in (1, 0x20):
            contenu = bytearray(original)
            contenu[position] ^= masque
            copie.write_bytes(contenu)
            with pytest.raises(ta._Alteration):
                ta._lire_jalon(copie, 2, "essai", signataire)
    copie.write_bytes(original)
    assert ta._lire_jalon(copie, 2, "essai", signataire)[0].index == 2


def test_tout_octet_change_dans_un_journal_est_vu(tmp_path):
    _lancer(tmp_path, Monde().plan([A, U]))
    chemin, signataire = tmp_path / "essai" / ta.JOURNAL, ta.Signataire(CLE)
    original = chemin.read_bytes()
    assert _lire(tmp_path, ta.JOURNAL).fiable
    for position in range(len(original)):
        contenu = bytearray(original)
        contenu[position] ^= 1
        assert not ta._lire_journal(ta.JOURNAL, bytes(contenu), "essai", signataire).fiable, position


@pytest.mark.parametrize("retouche", [
    lambda b: b.replace(b'{"apport"', b'{ "apport"', 1), lambda b: b + b"\n", lambda b: b.rstrip(b"\n"),
    lambda b: b.replace(b'{"apport"', b'{"apport":{},"apport"', 1)])
def test_reecriture_equivalente_vue(tmp_path, retouche):
    """Espace, saut de ligne, clé répétée : le contenu relu est le même, les octets non."""
    _lancer(tmp_path, Monde().plan([A, U]))
    chemin = _jalon(tmp_path, 2)
    chemin.write_bytes(retouche(chemin.read_bytes()))
    assert _motifs(_verifier(tmp_path)) == {ta.NON_CANONIQUE}
    ligne = (tmp_path / "essai" / ta.JOURNAL).read_bytes().splitlines()[0]
    lu = ta._lire_journal(ta.JOURNAL, retouche(ligne).rstrip(b"\n") + b"\n", "essai", ta.Signataire(CLE))
    assert lu.fiable == (retouche(ligne).rstrip(b"\n") == ligne)


@pytest.mark.parametrize("degat", ta.DEGATS)
@pytest.mark.parametrize("k", [2, 3, 4, 13])
def test_un_exemplaire_perdu_ne_fait_rien_refaire(tmp_path, degat, k):
    monde = Monde()
    plan = monde.plan(_cycle(14))
    _couper(tmp_path, plan, k)
    ta._abimer(tmp_path / "essai", degat) if not degat.endswith("falsifie") else _falsifier(_jalon(tmp_path, k - 1))
    assert _verifier(tmp_path)["anomalies"]
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(14)
    assert monde.appels == monde.effets == Counter(range(1, 15))
    assert _verifier(tmp_path)["anomalies"] == [] and len(relire_chaine(tmp_path / "essai")) == 15


def _falsifier(chemin: Path, cle: bytes | None = None) -> None:
    """Change l'état et refait toutes les empreintes, avec une autre clé s'il y en a une."""
    objet = json.loads(chemin.read_bytes())
    objet["etat"]["total"] = 999
    objet["entete"]["etat_sha256"] = ta._sha256(ta._canonique(objet["etat"]))
    objet["hash_courant"] = ta._sha256(ta._canonique(objet["entete"]))
    if cle:
        objet["signature"] = ta.Signataire(cle).piece(objet["hash_courant"])
    chemin.write_bytes(ta._octets(ta._canonique(objet) + "\n"))


@pytest.mark.parametrize("cle", [None, AUTRE_CLE])
def test_jalon_falsifie_rejete_et_mis_en_quarantaine(tmp_path, cle):
    monde = Monde()
    plan = monde.plan(_cycle(20))
    _couper(tmp_path, plan, 10)
    _falsifier(_jalon(tmp_path, 9), cle)
    faux = _jalon(tmp_path, 9).read_bytes()
    controle = _verifier(tmp_path)
    assert controle["statut"] == ta.ALTERATION_DETECTEE and _motifs(controle) == {ta.SIGNATURE_FAUSSE}
    assert controle["reprise_possible"] and controle["acquises"] == 9
    bilan = _lancer(tmp_path, plan)
    assert bilan["etat"] == _etat_attendu(20) and monde.appels == Counter(range(1, 21))
    ecartes = list((tmp_path / "essai" / ta.QUARANTAINE).iterdir())
    assert [e.read_bytes() for e in ecartes] == [faux]
    assert {"JALON_ECARTE", "JALON_REFAIT"} <= {r["action"] for r in bilan["reprise"]["reparations"]}


def test_repli_sur_le_dernier_jalon_sain_sans_rejouer(tmp_path):
    """Les cinq derniers fichiers sont abîmés : l'état repart du jalon 7 et du journal."""
    monde = Monde()
    plan = monde.plan(_cycle(20))
    _couper(tmp_path, plan, 13)
    for index in range(8, 13):
        _retourner(_jalon(tmp_path, index))
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.index == 12 and ouverte.etat == _etat_attendu(12)
        assert ouverte.reprise["statut"] == ta.REPRISE_CERTIFIEE_Z3
        refaits = [r["index"] for r in ouverte.reprise["reparations"] if r["action"] == "JALON_REFAIT"]
        assert refaits == list(range(8, 13))
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(20) and max(monde.appels.values()) == 1


def test_journal_coupe_a_chaque_octet_de_sa_fin(tmp_path):
    monde = Monde()
    plan = monde.plan([A, A, U, A])
    _couper(tmp_path, plan, 4)
    chemin = tmp_path / "essai" / ta.JOURNAL
    original = chemin.read_bytes()
    debut = original[:-1].rindex(b"\n") + 1
    photo = tmp_path / "photo"
    shutil.copytree(tmp_path / "essai", photo)
    for fin in range(debut, len(original), 17):
        shutil.rmtree(tmp_path / "essai")
        shutil.copytree(photo, tmp_path / "essai")
        chemin.write_bytes(original[:fin])
        with _ouvrir(tmp_path) as ouverte:
            assert ouverte.index == 3 and ouverte.motif is None and ouverte.etat == _etat_attendu(3)
        assert chemin.read_bytes() == original


@pytest.mark.parametrize(("echange", "motif"), [((3, 5), ta.MAL_PLACE), ((5, 4), ta.MAL_PLACE)])
def test_jalon_copie_sur_un_autre(tmp_path, echange, motif):
    plan = Monde().plan(_cycle(8))
    _couper(tmp_path, plan, 6)
    shutil.copyfile(_jalon(tmp_path, echange[0]), _jalon(tmp_path, echange[1]))
    assert _motifs(_verifier(tmp_path)) == {motif}
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(8)


def test_jalon_d_une_homonyme_effacee_est_ecarte(tmp_path):
    """Même nom, même plan, autre naissance : un vieux jalon authentique ne fait pas sauter d'étapes."""
    vieux, neuf = Monde(), Monde()
    _lancer(tmp_path, vieux.plan(_cycle(8)))
    shutil.move(tmp_path / "essai", tmp_path / "ancien")
    _couper(tmp_path, neuf.plan(_cycle(8)), 3)
    shutil.copyfile(tmp_path / "ancien" / "jalon-000007.json", _jalon(tmp_path, 7))
    controle = _verifier(tmp_path)
    assert _motifs(controle) == {ta.MAUVAISE_EXECUTION} and controle["acquises"] == 2
    assert _lancer(tmp_path, neuf.plan(_cycle(8)))["statut"] == ta.TERMINEE
    assert neuf.appels == Counter(range(1, 9))


def test_ligne_retiree_au_milieu_du_journal(tmp_path):
    plan = Monde().plan(_cycle(8))
    _couper(tmp_path, plan, 7)
    chemin = tmp_path / "essai" / ta.JOURNAL
    lignes = chemin.read_bytes().splitlines(keepends=True)
    chemin.write_bytes(b"".join(lignes[:3] + lignes[4:]))
    controle = _verifier(tmp_path)
    assert controle["statut"] == ta.ALTERATION_DETECTEE and ta.MAL_PLACE in _motifs(controle)
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(8)


def test_retour_en_arriere_du_dossier_entier(tmp_path):
    """Une vieille copie complète est cohérente avec elle-même : seule la tête gardée au dehors la trahit."""
    monde = Monde()
    plan = monde.plan(_cycle(9))
    _couper(tmp_path, plan, 4)
    shutil.copytree(tmp_path / "essai", tmp_path / "copie")
    tete = _lancer(tmp_path, plan)["tete"]
    shutil.rmtree(tmp_path / "essai")
    shutil.move(tmp_path / "copie", tmp_path / "essai")
    assert _verifier(tmp_path)["statut"] == ta.JALONS_INTEGRES
    controle = _verifier(tmp_path, tete_attendue=tete)
    assert controle["statut"] == ta.ALTERATION_DETECTEE and controle["motif"] == ta.RETOUR_ARRIERE
    bilan = _lancer(tmp_path, plan, tete_attendue=tete)
    assert bilan["statut"] == ta.BLOQUEE and bilan["executees"] == [] and monde.effets[6] == 1
    assert bilan["reprise"]["certificat"]["preuve_z3"]["contre_exemples"] == [{"theoreme": "ANCRAGE"}]


# ----------------------------------------------------------------------------------------------- pertes en double
def test_deux_exemplaires_perdus_un_calcul_est_refait(tmp_path):
    monde = Monde()
    plan = monde.plan([A] * 10)
    _couper(tmp_path, plan, 7)
    _retourner(_jalon(tmp_path, 6))
    _retirer_ligne(tmp_path, ta.JOURNAL, lambda p: p.index != 6)
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(10)
    assert monde.appels == Counter(range(1, 11)) + Counter([6])


def test_repli_atteste_generation_et_jalon_perime(tmp_path):
    """L'étape 5 est perdue en double alors que la 6 l'atteste : repli, recalcul ; l'ancien jalon remis est vu."""
    monde = Monde()
    plan = monde.plan([A] * 10)
    _couper(tmp_path, plan, 7)
    vieux = _jalon(tmp_path, 6).read_bytes()
    for index in (5, 6):
        _retourner(_jalon(tmp_path, index))
    _retirer_ligne(tmp_path, ta.JOURNAL, lambda p: p.index != 5)
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.index == 4 and ouverte.reprise["statut"] == ta.REPRISE_CERTIFIEE_Z3
        assert ouverte.reprise["certificat"]["a_recalculer"] == ["etape-5", "etape-6"]
        for etape in plan[4:6]:
            ouverte.jalonner(etape.nom, monde.fonction(ouverte.etat, ouverte.contexte(ouverte.index + 1)))
    _jalon(tmp_path, 6).write_bytes(vieux)
    assert ta.PERIME in _motifs(_verifier(tmp_path))
    bilan = _lancer(tmp_path, plan)
    assert bilan["etat"] == _etat_attendu(10) and monde.appels == Counter(range(1, 11)) + Counter([5, 6])
    assert [j["generation"] for j in relire_chaine(tmp_path / "essai")] == [0] * 5 + [1] * 6


def test_effet_unique_perdu_en_double_bloque(tmp_path):
    """Jalon et ligne de l'étape 3 détruits : son départ inscrit suffit à empêcher un second effet."""
    monde = Monde()
    plan = monde.plan(_cycle(6), constater=False)
    _couper(tmp_path, plan, 4)
    _retourner(_jalon(tmp_path, 3))
    _retirer_ligne(tmp_path, ta.JOURNAL, lambda p: (p.index, p.genre) != (3, ta.JALON))
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.EFFET_INCERTAIN
    assert bilan["effet_incertain"] and bilan["executees"] == [] and monde.effets[3] == 1


def test_etat_perdu_d_un_effet_unique_bloque(tmp_path):
    """L'étape 1, unique, est attestée par le départ de la 2 ; son résultat n'existe plus nulle part."""
    monde = Monde()
    plan = monde.plan([U, U, A])
    _couper(tmp_path, plan, 2, "depart_double")
    _retourner(_jalon(tmp_path, 1))
    _retirer_ligne(tmp_path, ta.JOURNAL, lambda p: (p.index, p.genre) != (1, ta.JALON))
    avant = _photo(tmp_path)
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.ETAT_PERDU
    assert monde.effets == Counter([1]) and _photo(tmp_path) == avant
    with _ouvrir(tmp_path) as ouverte, pytest.raises(ta.RepriseBloquee, match="ETAT_PERDU"):
        ouverte.abandonner("etape-1")


def _perdre_les_journaux(dossier: Path) -> None:
    for nom in (ta.JOURNAL, ta.DEPARTS):
        (dossier / "essai" / nom).write_bytes(b"illisible\n")


def test_deux_journaux_perdus_avec_un_effet_unique_a_venir(tmp_path):
    """Plus rien ne prouve que l'étape unique n'est pas partie : la reprise s'arrête et garde la trace du doute."""
    monde = Monde()
    plan = monde.plan([A, A, U, A], constater=False)
    _couper(tmp_path, plan, 3, "effet")
    assert monde.effets[3] == 1
    _perdre_les_journaux(tmp_path)
    avant = _photo(tmp_path)
    for _ in range(2):
        bilan = _lancer(tmp_path, plan)
        assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.JOURNAUX_PERDUS
    assert _photo(tmp_path) == avant and monde.effets[3] == 1
    with _ouvrir(tmp_path) as ouverte:                   # l'appelant a constaté l'effet : il l'inscrit
        constat = monde.resultat(ouverte.etat, ouverte.contexte(3))
        assert ouverte.jalonner("etape-3", constat)["statut"] == ta.JALON_INSCRIT
    departs = _lire(tmp_path, ta.DEPARTS)
    assert departs.fiable and [p.genre for p in departs.pieces] == [ta.OUVERTURE, ta.DEPART]
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(4) and monde.effets[3] == 1


@pytest.mark.parametrize("effet_fait", [True, False])
def test_deux_journaux_abimes_le_depart_encore_lisible(tmp_path, effet_fait):
    """Une ligne illisible peut cacher un départ plus récent : même avec un départ lisible, rien n'est réécrit."""
    monde = Monde()
    plan = monde.plan([A, U, A], constater=False)
    _couper(tmp_path, plan, 2, "effet" if effet_fait else "depart_double")
    for nom in (ta.JOURNAL, ta.DEPARTS):
        with open(tmp_path / "essai" / nom, "ab") as flux:
            flux.write(b"illisible\n")
    avant = _photo(tmp_path)
    assert _lancer(tmp_path, plan)["reprise"]["motif"] == ta.EFFET_INCERTAIN and _photo(tmp_path) == avant
    with _ouvrir(tmp_path) as ouverte:
        if effet_fait:
            ouverte.jalonner("etape-2", monde.resultat(ouverte.etat, ouverte.contexte(2)))
        else:
            ouverte.abandonner("etape-2")
    assert _lire(tmp_path, ta.JOURNAL).fiable and _lire(tmp_path, ta.DEPARTS).fiable
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(3) and monde.effets == Counter([1, 2, 3])


def test_deux_journaux_perdus_l_appelant_abandonne(tmp_path):
    monde = Monde()
    plan = monde.plan([A, A, U, A])
    _couper(tmp_path, plan, 3)
    _perdre_les_journaux(tmp_path)
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.abandonner("etape-3", "vérifié au dehors")["statut"] == ta.ABANDON_INSCRIT
        assert ouverte.departir("etape-3")["tentative"] == 2
        ouverte.abandonner("etape-3")
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(4) and monde.effets == Counter([1, 2, 3, 4])


def test_deux_journaux_perdus_sans_effet_unique_a_venir(tmp_path):
    monde = Monde()
    plan = monde.plan([A, U, A, A])
    _couper(tmp_path, plan, 4)
    _perdre_les_journaux(tmp_path)
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(4) and max(monde.appels.values()) == 1


def test_deux_journaux_perdus_et_un_calcul_perdu(tmp_path):
    """L'étape 2 est perdue en double, la 3 encore attestée, et un effet unique suit : l'appelant peut trancher."""
    monde = Monde()
    plan = monde.plan([A, A, A, U], constater=False)
    _couper(tmp_path, plan, 4)
    _retirer_ligne(tmp_path, ta.JOURNAL, lambda p: p.index != 2)
    for nom in (ta.JOURNAL, ta.DEPARTS):
        with open(tmp_path / "essai" / nom, "ab") as flux:
            flux.write(b"illisible\n")
    for index in (2, 3):
        _retourner(_jalon(tmp_path, index))
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.JOURNAUX_PERDUS
    assert bilan["arret"]["nom"] == "etape-2" and bilan["reprise"]["certificat"]["derniere_etape_attestee"] == 3
    with _ouvrir(tmp_path) as ouverte:
        ouverte.abandonner("etape-2", "rien n'est parti")
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(4)
    assert monde.appels == Counter([1, 2, 2, 3, 3, 4]) and monde.effets[4] == 1


def test_etat_qui_n_est_pas_celui_annonce(tmp_path):
    """Une ligne signée de la bonne clé, mais qui annonce un autre état que celui que son apport produit."""
    plan = Monde().plan([A] * 5)
    _couper(tmp_path, plan, 4)
    pieces = _lire(tmp_path, ta.JOURNAL).pieces
    menteuse = ta._composer({**pieces[3].entete, "etat_sha256": "0" * 64}, pieces[3].apport, ta.Signataire(CLE))
    lignes = [ta._texte_ligne(p, ta.JOURNAL, i, ta.Signataire(CLE)) for i, p in enumerate([*pieces[:3], menteuse])]
    (tmp_path / "essai" / ta.JOURNAL).write_text("".join(lignes), encoding="utf-8", newline="")
    _jalon(tmp_path, 3).unlink()
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.ETAT_DIVERGENT
    assert _verifier(tmp_path)["statut"] == ta.ALTERATION_DETECTEE


def test_ouverture_rapide_sur_une_chaine_a_lacunes(tmp_path):
    """Dernier fichier abîmé, début du journal perdu : seul un autre fichier permet de refaire l'état."""
    monde = Monde()
    plan = monde.plan([A] * 12)
    _couper(tmp_path, plan, 9, conserver=3)
    (tmp_path / "essai" / ta.JOURNAL).unlink()
    _couper(tmp_path, plan, 11)
    _retourner(_jalon(tmp_path, 10))
    with _ouvrir(tmp_path, complet=False) as ouverte:
        assert ouverte.index == 10 and ouverte.etat == _etat_attendu(10)
        assert ouverte.reprise["statut"] == ta.REPRISE_SOUS_RESERVE_Z3
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(12) and max(monde.appels.values()) == 1


def test_menage_apres_un_arret(tmp_path):
    """Fichier provisoire et jalon trop ancien partent à l'ouverture ; un journal abîmé est gardé à part."""
    plan = Monde().plan([A] * 9)
    _couper(tmp_path, plan, 5, "jalon_journal", conserver=3)
    _couper(tmp_path, plan, 6, "jalon_provisoire")
    assert not _jalon(tmp_path, 2).exists() and _jalon(tmp_path, 6).with_suffix(".json.tmp").exists()
    chemin = tmp_path / "essai" / ta.JOURNAL
    _retourner(chemin)
    abime = chemin.read_bytes()
    with _ouvrir(tmp_path) as ouverte:
        assert "PROVISOIRE_RETIRE" in {r["action"] for r in ouverte.reprise["reparations"]}
    assert not list((tmp_path / "essai").glob("*.tmp"))
    assert abime in [p.read_bytes() for p in (tmp_path / "essai" / ta.QUARANTAINE).iterdir()]


def test_jalons_anciens_perdus_reprise_sous_reserve(tmp_path):
    """Trois jalons complets gardés, journal effacé : la fin suffit à reprendre, la lacune est dite."""
    monde = Monde()
    plan = monde.plan([A] * 12)
    _couper(tmp_path, plan, 10, conserver=3)
    (tmp_path / "essai" / ta.JOURNAL).unlink()
    bilan = _lancer(tmp_path, plan)
    certificat = bilan["reprise"]["certificat"]
    assert certificat["statut"] == ta.REPRISE_SOUS_RESERVE_Z3 and certificat["lacunes"] == [1, 2, 3, 4, 5, 6]
    assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(12) and max(monde.appels.values()) == 1
    assert ta.verifier_certificat(certificat)


def test_plus_aucun_jalon_authentique(tmp_path):
    plan = Monde().plan([A, A])
    _lancer(tmp_path, plan)
    for chemin in (tmp_path / "essai").glob("*.json*"):
        chemin.write_bytes(b"{}\n")
    with pytest.raises(ta.ErreurTaureau, match="aucun jalon authentique"):
        _lancer(tmp_path, plan)


def test_plan_perdu_redonne_par_l_appelant(tmp_path):
    monde = Monde()
    plan = monde.plan([A] * 6)
    _couper(tmp_path, plan, 5)
    _jalon(tmp_path, 0).unlink()
    (tmp_path / "essai" / ta.JOURNAL).unlink()
    with pytest.raises(ta.ErreurTaureau, match="redonner les étapes"):
        _ouvrir(tmp_path)
    assert _lancer(tmp_path, plan)["etat"] == _etat_attendu(6) and max(monde.appels.values()) == 1


def test_jalons_contradictoires_bloquent(tmp_path):
    """Deux suites authentiques du même jalon 2 : aucune n'est choisie au hasard."""
    monde = Monde()
    plan = monde.plan([A] * 5)
    _couper(tmp_path, plan, 3)
    shutil.copytree(tmp_path / "essai", tmp_path / "branche")
    _couper(tmp_path, plan, 4)
    autre = _jalon(tmp_path, 3).read_bytes()
    shutil.rmtree(tmp_path / "essai")
    shutil.move(tmp_path / "branche", tmp_path / "essai")
    _couper(tmp_path, plan, 4)
    _jalon(tmp_path, 3).write_bytes(autre)
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.JALONS_CONTRADICTOIRES
    assert "MONOTONIE" in {c["theoreme"] for c in bilan["reprise"]["certificat"]["preuve_z3"]["contre_exemples"]}


@pytest.mark.parametrize("graine", range(24))
def test_pannes_et_degats_au_hasard(tmp_path, graine):
    """Arrêts et dégâts tirés au hasard, un ou plusieurs fichiers à la fois : jamais deux fois l'effet unique. Une
    exécution qui finit a un état exact ; sinon elle est bloquée et le dit."""
    alea, monde = random.Random(graine), Monde()
    effets = [alea.choice([A, I, U]) for _ in range(12)]
    plan, multiple = monde.plan(effets), graine % 2
    bilan = None
    for _ in range(40):
        k, moment = alea.randint(1, 12), alea.choice(ta.MOMENTS)
        try:
            bilan = _lancer(tmp_path, plan, sonde=_panne(k, moment), conserver=alea.choice([2, 5, 32]))
            break
        except ta.PanneSimulee:
            pass
        except ta.ErreurTaureau as exc:
            assert multiple and ("aucun jalon authentique" in str(exc) or "plan" in str(exc))
            return
        fichiers = [p for p in (tmp_path / "essai").iterdir() if p.is_file() and p.name != ta.VERROU]
        for chemin in alea.sample(fichiers, min(len(fichiers), alea.randint(0, 3 if multiple else 1))):
            taille = chemin.stat().st_size
            if taille and alea.random() < 0.6:
                _retourner(chemin, alea.randrange(taille))
            else:
                chemin.write_bytes(chemin.read_bytes()[:alea.randrange(taille + 1)])
    if bilan is None:
        bilan = _lancer(tmp_path, plan)
    assert all(monde.effets[i] <= 1 for i, effet in enumerate(effets, 1) if effet in (I, U)), monde.effets
    if bilan["statut"] == ta.TERMINEE:
        assert bilan["etat"] == _etat_attendu(12) and set(monde.effets) == set(range(1, 13))
    else:
        assert multiple and bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] in ta.QUE_FAIRE


def test_reparation_elle_meme_coupee(tmp_path, monkeypatch):
    """La reprise meurt à chacune de ses écritures : la suivante refait le même examen et aboutit."""
    monde = Monde()
    plan = monde.plan(_cycle(8))
    _couper(tmp_path, plan, 7)
    shutil.copytree(tmp_path / "essai", tmp_path / "modele")
    vraie, ecritures = ta._remplacer, 0
    for coupure in range(1, 12):
        shutil.rmtree(tmp_path / "essai")
        shutil.copytree(tmp_path / "modele", tmp_path / "essai")
        for index in (4, 6):
            _retourner(_jalon(tmp_path, index))
        _retourner(tmp_path / "essai" / ta.JOURNAL)
        ecritures = 0

        def remplacer(*arguments, coupure=coupure):
            nonlocal ecritures
            ecritures += 1
            if ecritures == coupure:
                raise ta.PanneSimulee
            vraie(*arguments)

        monkeypatch.setattr(ta, "_remplacer", remplacer)
        try:
            with _ouvrir(tmp_path):
                pass
        except ta.PanneSimulee:
            monkeypatch.setattr(ta, "_remplacer", vraie)
            with _ouvrir(tmp_path) as ouverte:
                assert ouverte.index == 6 and ouverte.etat == _etat_attendu(6)
                assert ouverte.reprise["statut"] == ta.REPRISE_CERTIFIEE_Z3
        else:
            break
    assert coupure == ecritures + 1 >= 4 and max(monde.appels.values()) == 1


# ------------------------------------------------------------------------------------------------- effets uniques
def test_depart_inscrit_en_double_avant_l_effet(tmp_path):
    vus = []

    def effet(_etat, _contexte):
        for nom in (ta.JOURNAL, ta.DEPARTS):
            ligne = json.loads((tmp_path / "essai" / nom).read_bytes().splitlines()[-1])
            vus.append((ligne["piece"]["entete"]["genre"], ligne["piece"]["entete"]["index"]))

    _lancer(tmp_path, [ta.Etape("envoi", U, effet)])
    assert vus == [(ta.DEPART, 1)] * 2


@pytest.mark.parametrize("reponse", ["effet_absent", "apport", "inconnu"])
def test_effet_incertain_constate(tmp_path, reponse):
    monde = Monde()
    plan = monde.plan([A, U, A], constater=False)
    _couper(tmp_path, plan, 2, "effet" if reponse == "apport" else "depart_double")
    rendu = {"effet_absent": ta.EFFET_ABSENT, "apport": {"total": 5, "e2": [2, "é€"]}, "inconnu": None}[reponse]
    plan[1] = ta.Etape("etape-2", U, monde.fonction, {"effet": U}, "1", lambda etat, contexte: rendu)
    bilan = _lancer(tmp_path, plan)
    if reponse == "inconnu":
        assert bilan["statut"] == ta.BLOQUEE and bilan["arret"]["nom"] == "etape-2" and not monde.effets[2]
    else:
        assert bilan["statut"] == ta.TERMINEE and bilan["etat"] == _etat_attendu(3) and monde.effets[2] == 1
        assert bilan["constatees"] == (["etape-2"] if reponse == "apport" else [])


def test_effet_incertain_mene_a_la_main(tmp_path):
    plan = [{"nom": "envoi", "effet": U}, {"nom": "bilan", "effet": A}]
    ta.creer_execution("essai", plan, dossier=tmp_path, cle=CLE)
    with _ouvrir(tmp_path) as ouverte:
        with pytest.raises(ta.ErreurTaureau, match="inscrire son départ"):
            ouverte.jalonner("envoi")
        with pytest.raises(ta.ErreurTaureau, match="rien à abandonner"):
            ouverte.abandonner("envoi")
        assert ouverte.departir("envoi")["statut"] == ta.DEPART_INSCRIT
        with pytest.raises(ta.RepriseBloquee, match="EFFET_INCERTAIN"):
            ouverte.departir("envoi")
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.reprise["motif"] == ta.EFFET_INCERTAIN and "ne pas la relancer" in ouverte.reprise["que_faire"]
        with pytest.raises(ta.RepriseBloquee):
            ouverte.departir("envoi")
        ouverte.abandonner("envoi", "serveur injoignable")
        assert ouverte.departir("envoi")["tentative"] == 2
        ouverte.jalonner("envoi", {"envoye": True})
        assert ouverte.departir("bilan")["statut"] == ta.DEPART_NON_REQUIS
    assert _verifier(tmp_path)["statut"] == ta.JALONS_INTEGRES


def test_effet_non_commis_est_relancable(tmp_path):
    essais = []

    def envoi(_etat, contexte):
        essais.append(contexte.cle_idempotence)
        if len(essais) < 3:
            raise ta.EffetNonCommis("serveur occupé")
        return {"envoye": True}

    plan = [ta.Etape("envoi", U, envoi)]
    for _ in range(2):
        bilan = _lancer(tmp_path, plan)
        assert bilan["statut"] == ta.EN_ECHEC and not bilan["effet_incertain"]
        assert bilan["erreur"] == {"etape": "envoi", "type": "EffetNonCommis", "message": "serveur occupé"}
    assert _lancer(tmp_path, plan)["etat"] == {"envoye": True} and len(set(essais)) == 1


@pytest.mark.parametrize("effet", [A, U])
def test_erreur_d_une_etape(tmp_path, effet):
    appels = []

    def fragile(_etat, _contexte):
        appels.append(1)
        if len(appels) == 1:
            raise RuntimeError("panne")

    plan = [ta.Etape("a", A, lambda e, c: {"a": 1}), ta.Etape("b", effet, fragile)]
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.EN_ECHEC and bilan["executees"] == ["a"] and bilan["effet_incertain"] == (effet == U)
    assert _lancer(tmp_path, plan)["statut"] == (ta.TERMINEE if effet == A else ta.BLOQUEE)
    assert len(appels) == (2 if effet == A else 1)


def test_cle_d_idempotence_stable_et_propre_a_l_etape(tmp_path):
    cles = []
    plan = [ta.Etape(f"e{i}", I, lambda e, c: cles.append(c.cle_idempotence)) for i in range(3)]
    _lancer(tmp_path, plan)
    shutil.rmtree(tmp_path / "essai")
    _lancer(tmp_path, plan)
    assert cles[:3] == cles[3:] and len(set(cles)) == 3
    assert cles[0] == ta.cle_idempotence("essai", ta.empreinte_plan(plan), 1, "e0")


# ---------------------------------------------------------------------------------- idempotence, plan, concurrence
def test_jalon_repete_divergent_ou_hors_ordre(tmp_path):
    ta.creer_execution("essai", Monde().plan([A, A, A]), dossier=tmp_path, cle=CLE)
    with _ouvrir(tmp_path) as ouverte:
        with pytest.raises(ta.ErreurTaureau, match="étape attendue"):
            ouverte.jalonner("etape-2", {})
        with pytest.raises(ta.ErreurTaureau, match="aucune étape"):
            ouverte.jalonner("etape-9", {})
        recu = ouverte.jalonner("etape-1", {"x": 1})
        assert recu["statut"] == ta.JALON_INSCRIT and recu["prochaine"]["nom"] == "etape-2"
    avant = _photo(tmp_path)
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.jalonner("etape-1", {"x": 1})["statut"] == ta.JALON_DEJA_ACQUIS
        with pytest.raises(ta.JalonDivergent):
            ouverte.jalonner("etape-1", {"x": 2})
        for geste in (ouverte.departir, ouverte.abandonner):
            with pytest.raises(ta.ErreurTaureau, match="déjà acquise"):
                geste("etape-1")
    assert _photo(tmp_path) == avant


@pytest.mark.parametrize("changement", ["effet", "parametres", "version", "nombre", "ordre"])
def test_plan_different_refuse(tmp_path, changement):
    plan = Monde().plan([A, A, U])
    _couper(tmp_path, plan, 2)
    autre = {"effet": lambda: Monde().plan([A, A, A]), "nombre": lambda: plan[:2], "ordre": lambda: plan[::-1],
             "parametres": lambda: [*plan[:2], ta.Etape("etape-3", U, print, {"effet": U, "x": 1}, "1")],
             "version": lambda: [*plan[:2], ta.Etape("etape-3", U, print, {"effet": U}, "2")]}[changement]()
    with pytest.raises(ta.PlanDifferent, match="étape"):
        _lancer(tmp_path, autre)
    assert _lancer(tmp_path, plan)["statut"] == ta.TERMINEE


def test_etat_initial_different_refuse(tmp_path):
    plan = Monde().plan([A])
    ta.executer_durable("essai", plan, {"total": 1}, dossier=tmp_path, cle=CLE)
    with pytest.raises(ta.PlanDifferent, match="état initial"):
        ta.executer_durable("essai", plan, {"total": 2}, dossier=tmp_path, cle=CLE)


def test_un_seul_ecrivain(tmp_path):
    plan = Monde().plan([A, A])
    ta.creer_execution("essai", plan, dossier=tmp_path, cle=CLE)
    with _ouvrir(tmp_path):
        with pytest.raises(ta.ExecutionOccupee):
            _ouvrir(tmp_path)
        assert _verifier(tmp_path)["active"]
    with _ouvrir(tmp_path):
        pass
    assert not _verifier(tmp_path)["active"]


def test_seize_lancements_simultanes(tmp_path):
    monde, verrou = Monde(), threading.Barrier(16)
    plan = monde.plan(_cycle(6))

    def lancer(_):
        verrou.wait()
        return _lancer(tmp_path, plan, attente_s=30)["etat"]

    with ThreadPoolExecutor(16) as fils:
        assert list(fils.map(lancer, range(16))) == [_etat_attendu(6)] * 16
    assert monde.appels == Counter(range(1, 7)) and len(relire_chaine(tmp_path / "essai")) == 7


def test_verification_pendant_une_execution(tmp_path):
    monde, fini, controles = Monde(), threading.Event(), []

    def observer():
        while not fini.is_set():
            try:
                controles.append(_verifier(tmp_path))
            except ta.ExecutionInconnue:
                pass

    fil = threading.Thread(target=observer)
    fil.start()
    try:
        bilan = _lancer(tmp_path, monde.plan([A, U] * 30), conserver=4, attente_s=30)
    finally:
        fini.set()
        fil.join()
    assert bilan["statut"] == ta.TERMINEE and controles
    assert {c["statut"] for c in controles} == {ta.JALONS_INTEGRES}


@pytest.mark.parametrize("quand", [1, 2])
def test_lecture_pendant_que_l_ecrivain_avance(tmp_path, monkeypatch, quand):
    """L'écrivain inscrit un départ entre deux lectures : c'est un retard, pas une altération."""
    ta.creer_execution("essai", Monde().plan([U, A]), dossier=tmp_path, cle=CLE)
    vraie, lectures = ta._lire_octets, []
    with _ouvrir(tmp_path) as ouverte:
        ouverte._rangs = {ta.JOURNAL: 1, ta.DEPARTS: 1}

        def lire(chemin):
            octets = vraie(chemin)
            lectures.append(chemin.name)
            if len(lectures) == quand:
                ouverte.departir("etape-1")
            return octets

        monkeypatch.setattr(ta, "_lire_octets", lire)
        examen = ta.examiner(tmp_path / "essai", "essai", ta.Signataire(CLE))
    assert {a["nature"] for a in examen.anomalies} <= {ta.INTERRUPTION} and examen.sain == 0
    assert examen.ouvert == (1 if quand == 1 else 0)


def test_verification_ne_change_rien(tmp_path):
    plan = Monde().plan(_cycle(6))
    _couper(tmp_path, plan, 5, "jalon_provisoire")
    _retourner(_jalon(tmp_path, 3))
    avant = _photo(tmp_path)
    assert _verifier(tmp_path)["statut"] == ta.ALTERATION_DETECTEE and _photo(tmp_path) == avant


# --------------------------------------------------------------------------------------- état, disque, arguments
def test_l_etat_vu_est_celui_qui_sera_relu(tmp_path):
    recus = []

    def premiere(etat, _contexte):
        etat["liste"].append("modifiée sur place")
        return {"tuple": (1, 2), "texte": "\ud800 é \x00", "grand": 10 ** 40, "reel": 0.1 + 0.2}

    plan = [ta.Etape("a", A, premiere), ta.Etape("b", A, lambda e, c: recus.append(e))]
    bilan = ta.executer_durable("essai", plan, {"liste": []}, dossier=tmp_path, cle=CLE)
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.etat == bilan["etat"] == recus[0] == {
            "liste": [], "tuple": [1, 2], "texte": "\ud800 é \x00", "grand": 10 ** 40, "reel": 0.1 + 0.2}


@pytest.mark.parametrize("apport", [{1: "x"}, {"a": {2: 3}}, {"a": float("nan")}, {"a": {1, 2}}, [1], "texte"])
def test_apport_non_transmissible(tmp_path, apport):
    bilan = _lancer(tmp_path, [ta.Etape("a", A, lambda e, c: apport)])
    assert bilan["statut"] == ta.EN_ECHEC and bilan["erreur"]["type"] == "ErreurTaureau"
    assert _verifier(tmp_path)["acquises"] == 0


def test_etat_trop_gros(tmp_path, monkeypatch):
    monkeypatch.setattr(ta, "MAX_ETAT", 200)
    plan = [ta.Etape(f"e{i}", A, lambda e, c: {f"k{c.index}": "x" * 80}) for i in range(4)]
    bilan = _lancer(tmp_path, plan)
    assert bilan["statut"] == ta.EN_ECHEC and "garder les données dans des fichiers" in bilan["erreur"]["message"]


def test_jalons_anciens_retires_du_disque(tmp_path):
    _lancer(tmp_path, Monde().plan([A] * 20), conserver=4)
    assert sorted(p.name for p in (tmp_path / "essai").glob("jalon-*")) == [
        f"jalon-{i:06d}.json" for i in (0, 17, 18, 19, 20)]
    controle = _verifier(tmp_path)
    assert controle["statut"] == ta.JALONS_INTEGRES and controle["anomalies"] == [] and controle["acquises"] == 20


def test_disque_plein_puis_reprise(tmp_path, monkeypatch):
    monde = Monde()
    plan = monde.plan([A, U, A])
    vraie = ta._ecrire

    def pleine(chemin, contenu, durable):
        if "jalon-000002" in chemin.name:
            raise OSError(28, "No space left on device")
        vraie(chemin, contenu, durable)

    monkeypatch.setattr(ta, "_ecrire", pleine)
    with ta.ExecutionDurable(*_creee(tmp_path, plan), dossier=tmp_path, cle=CLE, durable=False) as ouverte:
        bilan = ouverte.derouler(plan)
        assert bilan["statut"] == ta.EN_ECHEC and bilan["effet_incertain"]
        with pytest.raises(ta.ErreurTaureau, match="rouvrir"):
            ouverte.jalonner("etape-2", {})
    monkeypatch.setattr(ta, "_ecrire", vraie)
    bilan = _lancer(tmp_path, plan)
    assert bilan["constatees"] == ["etape-2"] and bilan["etat"] == _etat_attendu(3) and monde.effets[2] == 1


def _creee(dossier: Path, plan: list) -> tuple:
    ta.creer_execution("essai", plan, dossier=dossier, cle=CLE, durable=False)
    return ("essai", plan)


def test_synchronisations_demandees_au_disque(tmp_path, monkeypatch):
    """Durable : une synchronisation du journal par étape, deux de plus avant un effet unique."""
    plan = Monde().plan([A, U])
    ta.creer_execution("essai", plan, dossier=tmp_path, cle=CLE)
    appels, vraie = [], os.fsync
    monkeypatch.setattr(ta.os, "fsync", lambda d: (appels.append(d), vraie(d)))
    with _ouvrir(tmp_path, durable=True) as ouverte:
        ouverte.jalonner("etape-1", {})
        assert len(appels) == 1
        ouverte.departir("etape-2")
        assert len(appels) == 3
        ouverte.jalonner("etape-2", {})
        assert len(appels) == 4


@pytest.mark.parametrize("nom", ["", "A", "../x", "a/b", "a\\b", ".cache", "a.", "con", "nul.txt", "com1", "é",
                                 "x" * 81, "a\n", None, 3])
def test_noms_d_execution_refuses(tmp_path, nom):
    with pytest.raises(ta.ErreurTaureau, match="execution"):
        ta.creer_execution(nom, Monde().plan([A]), dossier=tmp_path, cle=CLE)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(("etapes", "message"), [
    ([], "liste de 1"), ("x", "liste de 1"), ([{"nom": "a"}], "`effet` attendu"), (["a"], "`effet` attendu"),
    ([{"nom": "a", "effet": "PEUT_ETRE"}], "à déclarer"), ([{"nom": "", "effet": A}], "imprimables"),
    ([{"nom": "a", "effet": A, "zz": 1}], "champ inconnu zz"), ([{"nom": "a", "effet": A}] * 2, "même nom"),
    ([{"nom": "a", "effet": A, "parametres": [1]}], "objet JSON"),
    ([{"nom": "a", "effet": A, "version": 2}], "version")])
def test_etapes_refusees(tmp_path, etapes, message):
    with pytest.raises(ta.ErreurTaureau, match=message):
        ta.creer_execution("essai", etapes, dossier=tmp_path, cle=CLE)


def test_usages_refuses(tmp_path):
    plan = Monde().plan([A])
    ta.creer_execution("essai", plan, dossier=tmp_path, cle=CLE)
    with pytest.raises(ta.ExecutionExistante):
        ta.creer_execution("essai", plan, dossier=tmp_path, cle=CLE)
    with pytest.raises(ta.ExecutionInconnue):
        _ouvrir(tmp_path, "autre")
    with pytest.raises(ta.ErreurTaureau, match="aucune fonction"), _ouvrir(tmp_path) as ouverte:
        ouverte.derouler([ta.Etape("etape-1", A, None, {"effet": A}, "1")])
    with pytest.raises(ta.ErreurTaureau, match="rouvrir"):
        ouverte.jalonner("etape-1", {})
    for conserver in (0, True, "3"):
        with pytest.raises(ta.ErreurTaureau, match="conserver"):
            ta.creer_execution("autre", plan, dossier=tmp_path, cle=CLE, conserver=conserver)


# ------------------------------------------------------------------------------------------------ clé de signature
def test_cle_creee_a_la_creation_et_jamais_a_la_reprise(tmp_path, monkeypatch):
    chemin = tmp_path / "coffre" / "taureau.cle"
    monkeypatch.setenv(ta.VARIABLE_CLE_CHEMIN, str(chemin))
    plan = Monde().plan([A, A])
    ta.creer_execution("essai", plan, dossier=tmp_path / "jalons")
    assert len(bytes.fromhex(chemin.read_text().strip())) == 32
    assert chemin.read_text().strip().encode() not in b"".join(_photo(tmp_path / "jalons").values())
    chemin.unlink()
    with pytest.raises(ta.ErreurTaureau, match="clé de signature absente"):
        ta.executer_durable("essai", plan, dossier=tmp_path / "jalons")
    assert not chemin.exists()


@pytest.mark.parametrize(("valeur", "message"), [("zz", "hexadécimal"), ("00" * 16, "trop courte")])
def test_cle_refusee(monkeypatch, valeur, message):
    monkeypatch.setenv(ta.VARIABLE_CLE, valeur)
    with pytest.raises(ta.ErreurTaureau, match=message):
        ta.charger_cle()


def test_cle_creee_par_plusieurs_fils(tmp_path, monkeypatch):
    monkeypatch.setenv(ta.VARIABLE_CLE_CHEMIN, str(tmp_path / "c" / "cle"))
    with ThreadPoolExecutor(8) as fils:
        assert len(set(fils.map(lambda _: ta.charger_cle(creer=True), range(32)))) == 1


def test_autre_cle_dite_comme_telle(tmp_path):
    plan = Monde().plan([A, A])
    _couper(tmp_path, plan, 2)
    avant = _photo(tmp_path)
    with pytest.raises(ta.ErreurTaureau, match="autre clé"):
        ta.executer_durable("essai", plan, dossier=tmp_path, cle=AUTRE_CLE)
    assert _photo(tmp_path) == avant


# ----------------------------------------------------------------------------------------------------- preuves Z3
def _chaine(nombre: int) -> list:
    return [(i, ta._sha256(f"h{i}"), ta._sha256(f"h{i - 1}") if i else ta.GENESE) for i in range(nombre + 1)]


def _prouver(**champs) -> dict:
    base = {"maillons": _chaine(6), "atteste": 6, "reprise": 7, "ouvert": 0, "fiables": True, "total": 10,
            "uniques": [3, 6, 9], "lu": "a", "annonce": "a", "attendue": None}
    return ta.prouver_reprise(**{**base, **champs})


def test_protocole_prouve():
    preuve = ta.prouver_protocole()
    assert preuve["statut"] == ta.PROTOCOLE_CERTIFIE_Z3 and set(preuve["theoremes"].values()) == {ta.UNSAT}
    assert {"PAS_DE_DOUBLE_EFFET", "ACQUIS_REEL", "UN_EXEMPLAIRE_SUFFIT", "REPRISE_SEULE",
            "CONSERVATION/DEGAT", "CONSERVATION/ARRET"} <= set(preuve["theoremes"])


@pytest.mark.parametrize("garde", ta.GARDES)
def test_chaque_garde_du_protocole_est_necessaire(garde):
    preuve = ta.prouver_protocole(frozenset({garde}))
    assert preuve["statut"] == ta.PROTOCOLE_REFUTE_Z3 and preuve["refutes"]
    assert all(preuve["theoremes"][nom] == ta.SAT for nom in preuve["refutes"])


def test_protocole_garde_inconnue_et_refus_d_ouvrir(tmp_path, monkeypatch):
    with pytest.raises(ta.ErreurTaureau, match="garde inconnue"):
        ta.prouver_protocole(frozenset({"AUTRE"}))
    ta.creer_execution("essai", Monde().plan([A]), dossier=tmp_path, cle=CLE)
    refutee = ta.prouver_protocole(frozenset({"DOUTE_BLOQUE"}))
    monkeypatch.setattr(ta, "prouver_protocole", lambda: refutee)
    with pytest.raises(ta.ErreurTaureau, match="pas prouvé"):
        _ouvrir(tmp_path)


@pytest.mark.parametrize(("champs", "theoreme", "etape"), [
    ({"maillons": [*_chaine(5), (5, "x", ta._sha256("h5"))]}, "MONOTONIE", None),
    ({"reprise": 12}, "MONOTONIE", None),
    ({"maillons": [*_chaine(5), (6, "x", "ailleurs")]}, "CHAINAGE", None),
    ({"maillons": [(0, "x", "y")], "atteste": 6}, "CHAINAGE", None),
    ({"reprise": 9}, "SANS_SAUT", 7), ({"reprise": 3}, "SANS_REJEU", 3), ({"reprise": 4}, "SANS_REJEU", 6),
    ({"atteste": 8, "reprise": 9, "ouvert": 9}, "SANS_REJEU", 9), ({"fiables": False}, "SANS_REJEU", 9),
    ({"lu": "b"}, "ETAT_EXACT", None), ({"attendue": "f" * 64}, "ANCRAGE", None)])
def test_reprise_fautive_refutee_avec_contre_exemple(champs, theoreme, etape):
    preuve = _prouver(**champs)
    assert preuve["statut"] == ta.REPRISE_BLOQUEE_Z3 and preuve["theoremes"][theoreme] == ta.SAT
    exemple = next(c for c in preuve["contre_exemples"] if c["theoreme"] == theoreme)
    assert exemple.get("etape") == etape


def test_reprise_saine_prouvee():
    preuve = _prouver(attendue=ta._sha256("h4"))
    assert preuve["statut"] == ta.REPRISE_CERTIFIEE_Z3 and set(preuve["theoremes"]) == set(ta.THEOREMES)
    assert set(preuve["theoremes"].values()) == {ta.UNSAT} and preuve["faits_coherents"]
    assert _prouver(reprise=4, uniques=[2, 9])["statut"] == ta.REPRISE_CERTIFIEE_Z3
    assert _prouver(fiables=False, uniques=[2])["statut"] == ta.REPRISE_CERTIFIEE_Z3


def test_preuve_contre_un_oracle_sur_des_reprises_tirees_au_hasard():
    """L'oracle déroule la reprise étape par étape au lieu d'évaluer des formules."""
    alea, vus = random.Random(68), Counter()
    for _ in range(400):
        total = alea.randint(1, 9)
        atteste = alea.randint(0, total)
        reprise = alea.choice([atteste + 1, atteste + 1, alea.randint(1, total + 1)])
        ouvert = alea.choice([0, 0, atteste + 1 if atteste < total else 0])
        fiables, maillons = alea.random() < 0.8, _chaine(atteste)
        uniques = [i for i in range(1, total + 1) if alea.random() < 0.4]
        if casse := alea.random() < 0.2:
            j = alea.randrange(len(maillons))
            maillons[j] = (maillons[j][0], maillons[j][1], "ailleurs")
        sautees = [i for i in range(1, reprise) if i > atteste]
        rejouees = [i for i in range(reprise, total + 1) if i in uniques
                    and (i <= atteste or i == ouvert or (not fiables and i > atteste))]
        preuve = _prouver(maillons=maillons, atteste=atteste, reprise=reprise, ouvert=ouvert, fiables=fiables,
                          total=total, uniques=uniques)
        fautes = {"CHAINAGE": casse, "SANS_SAUT": sautees, "SANS_REJEU": rejouees}
        attendus = {nom for nom, faux in fautes.items() if faux}
        assert {c["theoreme"] for c in preuve["contre_exemples"]} == attendus
        assert preuve["statut"] == (ta.REPRISE_BLOQUEE_Z3 if attendus else ta.REPRISE_CERTIFIEE_Z3)
        for exemple in preuve["contre_exemples"]:
            if exemple["theoreme"] == "SANS_REJEU":
                assert exemple["etape"] == rejouees[0]
        vus[preuve["statut"]] += 1
    assert min(vus.values()) > 80


def test_desaccord_et_indetermination_bloquent(tmp_path, monkeypatch):
    plan = Monde().plan([A, A])
    _couper(tmp_path, plan, 2)
    with monkeypatch.context() as m:
        m.setattr(ta, "_controle_python", lambda *_: {"CHAINAGE"})
        bilan = _lancer(tmp_path, plan)
        assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.DIVERGENCE_PREUVE
    with monkeypatch.context() as m:
        m.setattr(ta, "_chercher", lambda _solveur: ta.INDETERMINE)
        bilan = _lancer(tmp_path, plan)
        assert bilan["statut"] == ta.BLOQUEE and bilan["reprise"]["motif"] == ta.PREUVE_INDETERMINEE
    with monkeypatch.context() as m:
        m.setattr(ta, "decider", lambda _examen: ta.EFFET_INCERTAIN)
        with _ouvrir(tmp_path) as ouverte:
            assert ouverte.reprise["motif"] == ta.DIVERGENCE_PREUVE
    assert _lancer(tmp_path, plan)["statut"] == ta.TERMINEE


def test_preuve_dans_plusieurs_fils():
    with ThreadPoolExecutor(8) as fils:
        rendus = list(fils.map(lambda i: _prouver(reprise=7 if i % 2 else 3)["statut"], range(64)))
    assert rendus == [ta.REPRISE_BLOQUEE_Z3, ta.REPRISE_CERTIFIEE_Z3] * 32


def test_certificat_scelle(tmp_path):
    plan = Monde().plan(_cycle(5))
    _couper(tmp_path, plan, 4)
    with _ouvrir(tmp_path) as ouverte:
        certificat = ouverte.reprise["certificat"]
    with _ouvrir(tmp_path) as ouverte:
        assert ouverte.reprise["certificat"] == certificat                 # même disque, même certificat
    assert ta.verifier_certificat(certificat) and certificat["dernier_jalon_sain"] == 3
    assert certificat["protocole_z3"] == ta.PROTOCOLE_CERTIFIE_Z3
    for champ, valeur in (("dernier_jalon_sain", 4), ("statut", "AUTRE"), ("tete", "0" * 64)):
        assert not ta.verifier_certificat({**certificat, champ: valeur})
    refuse = {**certificat, "preuve_z3": {**certificat["preuve_z3"], "theoremes": {"CHAINAGE": ta.SAT}}}
    corps = {cle: v for cle, v in refuse.items() if cle != "empreinte_sha256"}
    assert not ta.verifier_certificat({**corps, "empreinte_sha256": ta._sha256(ta._canonique(corps))})
    assert not ta.verifier_certificat(None) and not ta.verifier_certificat({})


# ------------------------------------------------------------------------------------------ utilitaires, simulation
def test_utilitaires_partages(tmp_path):
    assert ta._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}' and ta._octets("\ud800") == b"\xed\xa0\x80"
    assert ta._egal("ab", "ab") and not ta._egal("aé", "ab") and not ta._egal(None, "ab")
    assert ta._normaliser({"a": (1,)}, "x") == ({"a": [1]}, '{"a":[1]}')
    chemin = tmp_path / "f"
    ta._ecrire_atomique(chemin, b"1", True)
    ta._ecrire(chemin, b"2", False)
    assert ta._lire_octets(chemin) == b"2" and list(tmp_path.iterdir()) == [chemin]
    piece = ta._composer({"index": 1, "genre": ta.DEPART, "tentative": 2}, "{}", ta._signataire(CLE))
    assert piece.rang_depart == 3 and json.loads(ta._texte_piece(piece))["hash_courant"] == piece.empreinte
    assert ta._insister(lambda: 7) == 7
    essais = []

    def tenu():
        essais.append(1)
        raise PermissionError
    with pytest.raises(PermissionError):
        ta._insister(tenu, essais=3)
    assert len(essais) == 3


def test_fichier_tenu_n_est_pas_pris_pour_abime(tmp_path, monkeypatch):
    plan = Monde().plan([A, A])
    _couper(tmp_path, plan, 2)
    avant, vraie = _photo(tmp_path), Path.read_bytes

    def lire(chemin):
        if chemin.name == "jalon-000001.json":
            raise PermissionError
        return vraie(chemin)

    monkeypatch.setattr(Path, "read_bytes", lire)
    monkeypatch.setattr(ta.time, "sleep", lambda _: None)
    with pytest.raises(ta.ErreurTaureau, match="tenu par un autre programme"):
        _ouvrir(tmp_path)
    monkeypatch.undo()
    assert _photo(tmp_path) == avant


def test_simulation_surmonte_tout():
    rendu = ta.simuler_pannes(6)
    assert rendu["statut"] == "PANNES_SURMONTEES" and len(rendu["scenarios"]) == len(ta.MOMENTS) + len(ta.DEGATS)
    assert rendu["arrets"] == sum(ligne["arrets"] for ligne in rendu["scenarios"]) >= 90
    with pytest.raises(ta.ErreurTaureau, match="3 à 200"):
        ta.simuler_pannes(2)


def test_ligne_de_commande(tmp_path):
    env = {**_environnement(tmp_path), "USINE_TAUREAU_CHEMIN": str(tmp_path)}
    _lancer(tmp_path, Monde().plan([A, A]), nom="cli")
    commande = [sys.executable, "src/taureau_checkpoints_durables.py"]

    def lancer(*arguments):
        return subprocess.run([*commande, *arguments], cwd=RACINE, env=env, capture_output=True, text=True,
                              encoding="utf-8", timeout=60, check=False)
    assert json.loads(lancer().stdout)["executions"][0]["terminee"]
    assert lancer("--verifier", "cli").returncode == 0
    _retourner(tmp_path / "cli" / "jalon-000002.json")
    assert lancer("--verifier", "cli").returncode == 1
    refus = lancer("--verifier", "absente")
    assert refus.returncode == 2 and "aucune exécution" in refus.stderr


# --------------------------------------------------------------------------------------------------------- latence
def _mediane(geste, nombre: int) -> float:
    mesures = []
    for i in range(nombre):
        depart = time.perf_counter()
        geste(i)
        mesures.append((time.perf_counter() - depart) * 1e3)
    return sorted(mesures)[nombre // 2]


def test_latence_d_un_jalon(tmp_path):
    """Budget de 2 ms en médiane, `fsync` compris. Sur un disque où les mêmes appels nus dépassent déjà 1,5 ms,
    c'est le surcoût du module qui est borné."""
    plan = [ta.Etape(f"e{i}", A) for i in range(130)]
    ta.creer_execution("essai", plan, {"donnees": "x" * 1_000}, dossier=tmp_path, cle=CLE)
    octets = b"x" * 2_500

    def nu(i):
        ta._ecrire(tmp_path / "nu.tmp", octets, False)
        os.replace(tmp_path / "nu.tmp", tmp_path / f"nu-{i}.json")
        journal.write(octets[:1_200])
        os.fsync(journal.fileno())
        if i >= 32:
            (tmp_path / f"nu-{i - 32}.json").unlink()

    with open(tmp_path / "nu.jsonl", "ab", buffering=0) as journal, _ouvrir(tmp_path, durable=True) as ouverte:
        meilleurs = []
        for passe in range(3):
            socle = _mediane(nu, 40)
            jalon = _mediane(lambda i, debut=passe * 40: ouverte.jalonner(f"e{debut + i}", {"rang": i}), 40)
            meilleurs.append((jalon, socle))
    assert any(jalon < ta.BUDGET_MS or (socle > 1.5 and jalon - socle < 1.0) for jalon, socle in meilleurs), meilleurs


def test_latence_de_la_preuve_d_une_reprise():
    faits = {"maillons": _chaine(20), "atteste": 20, "reprise": 21, "total": 24, "uniques": [3, 9, 21]}
    _prouver(**faits)
    medianes = [_mediane(lambda _: _prouver(**faits), 15) for _ in range(3)]
    assert min(medianes) < 4.0, medianes                 # 1,4 ms sur le poste de développement


def test_longue_execution_de_mille_etapes(tmp_path):
    plan = [ta.Etape(f"e{i}", A, lambda e, c: {"n": e.get("n", 0) + 1}) for i in range(1_000)]
    _couper(tmp_path, plan, 901)
    bilan = _lancer(tmp_path, plan)
    assert bilan["etat"] == {"n": 1_000} and len(bilan["executees"]) == 100
    assert bilan["reprise"]["statut"] == ta.REPRISE_CERTIFIEE_Z3


# ------------------------------------------------------------------------------------------------------- outil MCP
@pytest.fixture
def usine(tmp_path, monkeypatch):
    from src import mcp_usine_gnj
    monkeypatch.setenv(ta.VARIABLE_DOSSIER, str(tmp_path / "jalons"))
    monkeypatch.setenv(ta.VARIABLE_CLE, CLE.hex())
    return mcp_usine_gnj


def _appeler(usine, **arguments) -> dict:
    rendu = asyncio.run(usine.serveur.call_tool("gerer_checkpoint_taureau", arguments))
    return getattr(rendu, "structured_content", None) or json.loads(rendu.content[0].text)


PLAN_MCP = {"etapes": [{"nom": "lire", "effet": A}, {"nom": "publier", "effet": U}, {"nom": "clore", "effet": A}],
            "etat": {"dossier": "rapport"}}


def test_mcp_expose_l_outil(usine):
    outils = {o.name: o for o in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 39 and usine.OUTILS[-11] == "gerer_checkpoint_taureau"
    assert ta.VERSION == "1.57" and usine.VERSION == "1.67" and "v1.67" in usine.serveur.instructions
    assert "39 outils" in usine.__doc__ and "gerer_checkpoint_taureau" in usine.__doc__
    assert "gerer_checkpoint_taureau" not in usine.OPERATIONS_STYMPHALE
    description = outils["gerer_checkpoint_taureau"].description
    assert all(mot in description for mot in (*ta.MODES, *ta.EFFETS, ta.REPRISE_CERTIFIEE_Z3, ta.EFFET_INCERTAIN))


def test_mcp_parcours_complet_avec_panne(usine):
    assert _appeler(usine)["executions"] == []
    creee = _appeler(usine, mode="creation", execution="rapport", contenu_json=json.dumps(PLAN_MCP))
    assert creee["statut"] == "EXECUTION_CREEE" and creee["prochaine"]["nom"] == "lire"
    assert _appeler(usine, mode="jalon", execution="rapport", etape="lire", contenu_json={"pages": 12})["index"] == 1
    assert _appeler(usine, mode="depart", execution="rapport", etape="publier")["statut"] == ta.DEPART_INSCRIT
    # L'agent disparaît ici ; une autre session reprend.
    detail = _appeler(usine, execution="rapport")
    assert [e["situation"] for e in detail["etapes"]] == ["ACQUISE", "INCERTAINE", "A_FAIRE"]
    reprise = _appeler(usine, mode="reprise", execution="rapport")
    assert reprise["statut"] == ta.REPRISE_BLOQUEE_Z3 and reprise["motif"] == ta.EFFET_INCERTAIN
    assert reprise["certificat"]["preuve_z3"]["contre_exemples"] == [{"theoreme": "SANS_REJEU", "etape": 2}]
    with pytest.raises(usine.ToolError, match="EFFET_INCERTAIN"):
        _appeler(usine, mode="depart", execution="rapport", etape="publier")
    recu = _appeler(usine, mode="jalon", execution="rapport", etape="publier", contenu_json={"url": "interne/42"})
    reprise = _appeler(usine, mode="reprise", execution="rapport", options_json={"tete_attendue": recu["tete"]})
    assert reprise["statut"] == ta.REPRISE_CERTIFIEE_Z3 and reprise["prochaine"]["nom"] == "clore"
    assert reprise["etat"] == {"dossier": "rapport", "pages": 12, "url": "interne/42"}
    assert _appeler(usine, mode="jalon", execution="rapport", etape="clore")["terminee"]
    assert _appeler(usine)["executions"] == [{"execution": "rapport", "acquises": 3, "total": 3, "terminee": True,
                                              "motif": None}]
    assert _appeler(usine, mode="verification", execution="rapport")["statut"] == ta.JALONS_INTEGRES


def test_mcp_abandon_puis_nouvel_essai(usine):
    _appeler(usine, mode="creation", execution="envoi", contenu_json={"etapes": [{"nom": "envoi", "effet": U}]})
    _appeler(usine, mode="depart", execution="envoi", etape="envoi")
    rendu = _appeler(usine, mode="abandon", execution="envoi", etape="envoi", options_json={"raison": "hors ligne"})
    assert rendu["statut"] == ta.ABANDON_INSCRIT
    assert _appeler(usine, mode="depart", execution="envoi", etape="envoi")["tentative"] == 2


def test_mcp_alteration_detectee_puis_reparee(usine, tmp_path):
    _appeler(usine, mode="creation", execution="essai", contenu_json=PLAN_MCP)
    _appeler(usine, mode="jalon", execution="essai", etape="lire", contenu_json={"pages": 12})
    _falsifier(_jalon(tmp_path / "jalons", 1))
    controle = _appeler(usine, mode="verification", execution="essai")
    assert controle["statut"] == ta.ALTERATION_DETECTEE and controle["anomalies"][0]["motif"] == ta.SIGNATURE_FAUSSE
    reprise = _appeler(usine, mode="reprise", execution="essai")
    assert reprise["etat"]["pages"] == 12 and "total" not in reprise["etat"]


@pytest.mark.parametrize(("arguments", "message"), [
    ({"mode": "autre"}, "mode"), ({"mode": "reprise", "execution": "absente"}, "aucune exécution"),
    ({"mode": "creation", "execution": "x", "contenu_json": {"etapes": [], "zz": 1}}, "champ inconnu zz"),
    ({"mode": "creation", "execution": "../x", "contenu_json": PLAN_MCP}, "execution"),
    ({"mode": "etat", "options_json": {"zz": 1}}, "option inconnue"),
    ({"mode": "etat", "contenu_json": {"a": 1}}, "n'a pas de sens"),
    ({"mode": "etat", "options_json": "{"}, "options_json"), ({"mode": "jalon", "execution": "x"}, "nom de l'étape"),
    ({"mode": "verification", "execution": "x", "options_json": {"tete_attendue": "abc"}}, "64 caractères"),
    ({"mode": "simulation", "options_json": {"etapes": 1}}, "3 à 200")])
def test_mcp_refus(usine, arguments, message):
    with pytest.raises(usine.ToolError, match=message):
        _appeler(usine, **arguments)


def test_mcp_secret_refuse_et_gros_etat_omis(usine, tmp_path):
    secret = "sk-ant-" + "api03-" + "aB3dE5fG7hJ9" * 4
    with pytest.raises(usine.ToolError, match="secret"):
        _appeler(usine, mode="creation", execution="s", contenu_json={**PLAN_MCP, "etat": {"cle": secret}})
    _appeler(usine, mode="creation", execution="gros", contenu_json=PLAN_MCP)
    with pytest.raises(usine.ToolError, match="secret"):
        _appeler(usine, mode="jalon", execution="gros", etape="lire", contenu_json={"cle": secret})
    _appeler(usine, mode="jalon", execution="gros", etape="lire", contenu_json={"texte": "mot " * 6_000})
    rendu = _appeler(usine, mode="reprise", execution="gros")
    assert "etat" not in rendu and rendu["etat_cles"] == ["dossier", "texte"]
    rendu = _appeler(usine, mode="reprise", execution="gros", options_json={"inclure_etat": True})
    assert "mot mot" in rendu["etat"]["texte"]
    ta.creer_execution("avec-secret", [{"nom": "a", "effet": A}], {"cle": secret}, dossier=tmp_path / "jalons")
    rendu = _appeler(usine, mode="reprise", execution="avec-secret")
    assert rendu["etat_omis"] == "secret détecté" and secret not in json.dumps(rendu)
