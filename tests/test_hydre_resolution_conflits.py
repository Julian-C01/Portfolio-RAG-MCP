"""Hydre de Lerne (v1.52, étape 63) : normalisation des affirmations sourcées, détection des conflits directs
et des têtes en cascade, fraîcheur vérifiée (postdatage, rétroactivité, antidatage), arbitrage par autorité,
date et confiance, point fixe des cascades, impasses, preuve Z3 et double verrou, empreinte SHA-256, banc
adversaire de 60 scénarios, latence et outil MCP."""
from __future__ import annotations

import asyncio
import copy
import dataclasses
import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import z3

from src import hydre_resolution_conflits as hy

MAINTENANT = hy.MAINTENANT_BANC
REFERENCE = hy.REFERENCE_BANC
SCENARIOS = hy.scenarios_banc()
A = hy._aff
J = hy._date


def _arbitrer(lot, reference: str = "", maintenant: str = MAINTENANT) -> dict:
    return hy.arbitrer(lot, reference, maintenant).vers_dict()


def _statuts(verdict: dict) -> dict:
    return {fiche["affirmation_id"]: fiche["statut"] for fiche in verdict["affirmations"]}


def _fiche(verdict: dict, ident: str) -> dict:
    return next(fiche for fiche in verdict["affirmations"] if fiche["affirmation_id"] == ident)


def _chaine_de_quatre() -> list:
    return [A("B0", "salaire de base", 2000, "contrat", J(10), 0.95), A("B1", "salaire de base", 2500, "loi", J(200)),
            A("T1", "prime", 200, 5, J(21), dependances=["B0"]),
            A("T2", "cotisation", 44, 3, J(22), dependances=["T1"]),
            A("T3", "net", 2156, 2, J(23), dependances=["T2"]),
            A("T4", "virement", "2156 EUR", 1, J(24), dependances=["T3"])]


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("arbitrer_conflits_hydre", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


# ------------------------------------------------------------------------------------------ normalisation
def test_instant_ramene_en_microsecondes_utc():
    midi = hy._instant("2026-05-04T12:00:00+02:00", "h")
    assert midi == hy._instant("2026-05-04T10:00:00Z", "h") == hy._instant("2026-05-04T10:00:00", "h")
    assert hy._instant("2026-03-10", "h") == hy._instant(" 2026-03-10T00:00:00+00:00 ", "h")
    assert hy._instant("2026-03-10T00:00:00.000001Z", "h") - hy._instant("2026-03-10", "h") == 1
    assert hy._iso(hy._instant("2026-03-10", "h")) == "2026-03-10T00:00:00Z"
    assert hy._iso(midi) == "2026-05-04T10:00:00Z" and hy._iso(midi + 1) == "2026-05-04T10:00:00.000001Z"
    assert hy._instant(hy._iso(hy._US_MAX), "h") == hy._US_MAX and hy._instant(hy._iso(hy._US_MIN), "h") == hy._US_MIN
    assert J(0) == "2026-01-01T08:00:00Z" and J(1, 30, 5) == "2026-01-02T08:00:30.000005Z"


@pytest.mark.parametrize("texte", ["", "   ", "hier", "2026-13-01", "04/05/2026", "2026-05-04T25:00:00Z", 20260504,
                                   None, 1.5, "2026-05-04" + " " * 40, "0001-01-01T00:00:00+05:00",
                                   "9999-12-31T23:59:59-05:00"])
def test_instant_illisible_ou_hors_calendrier_refuse(texte):
    with pytest.raises(hy.ErreurHydre, match="horodatage_iso : instant"):
        hy._instant(texte, "horodatage_iso")


@pytest.mark.parametrize(("ecritures", "canon"), [
    ((2500.5, "2 500,50", "2500.5", "+2500.500", "2\u202f500,5", 2500.50), "2500.5"),
    ((1000, 1000.0, "1 000", "1000,0", "001000"), "1000"),
    ((0, 0.0, -0.0, "0,00", "-0"), "0"),
    ((-12, "-12", "-12,0", -12.0), "-12"),
    ((1e-7, "0,0000001"), "0.0000001"),
    ((0.1 + 0.2,), "0.30000000000000004"),
    ((10 ** 39,), "1" + "0" * 39)])
def test_nombre_forme_canonique_exacte(ecritures, canon):
    assert {hy._nombre(ecriture) for ecriture in ecritures} == {canon}
    assert all(hy._valeur_canonique(ecriture, "nombre") == (hy.NOMBRE, canon) for ecriture in ecritures)


@pytest.mark.parametrize("valeur", [True, None, float("nan"), float("inf"), -float("inf"), "1,000.5", "12abc", "",
                                    "1e5", 10 ** 40, 1e40, "1" * 41, "0," + "1" * 21, [1], {"n": 1}, "1.", ".5"])
def test_nombre_refuse(valeur):
    with pytest.raises(hy.ErreurHydre, match="valeur : nombre fini"):
        hy._valeur_canonique(valeur, "nombre")


def test_valeurs_texte_booleen_date_et_type_deduit():
    assert hy._valeur_canonique("  Net  30\tJours ", "") == (hy.TEXTE, "net 30 jours")
    assert hy._valeur_canonique("ﬁn de mois", "texte") == (hy.TEXTE, "fin de mois")          # ligature NFKC
    assert hy._valeur_canonique("STRASSE", "TEXTE ") == hy._valeur_canonique("straße", "texte")
    assert hy._valeur_canonique(5, "") == (hy.NOMBRE, "5") and hy._valeur_canonique(5.0, None) == (hy.NOMBRE, "5")
    assert hy._valeur_canonique("5", "") == (hy.TEXTE, "5")
    assert hy._valeur_canonique("5", "number") == (hy.NOMBRE, "5")
    assert all(hy._valeur_canonique(v, t) == (hy.BOOLEEN, "vrai")
               for v, t in ((True, ""), ("Oui", "booleen"), (" VRAI ", "booléen"), ("true", "bool")))
    assert all(hy._valeur_canonique(v, "booleen") == (hy.BOOLEEN, "faux") for v in (False, "non", "FAUX", "false"))
    assert hy._valeur_canonique("2026-01-01", "date") == hy._valeur_canonique("2026-01-01T01:00:00+01:00", "date")
    assert hy._valeur_canonique("2026-01-01", "date") == (hy.DATE, "2026-01-01T00:00:00Z")


@pytest.mark.parametrize(("valeur", "type_valeur", "motif"), [
    (5, "texte", "valeur : texte attendu"), ("", "texte", "texte vide"), ("a\u200bb", "", "caractère invisible"),
    ("x" * (hy.MAX_VALEUR + 1), "texte", "trop long"), ("peut-être", "booleen", "booléen attendu"),
    (1, "booleen", "booléen attendu"), ("01/01/2026", "date", "valeur : instant"), (20260101, "date", "instant"),
    (5, "json", "type_valeur"), (5, 7, "type_valeur"), ([1, 2], "", "type_valeur"), ({"a": 1}, "", "type_valeur"),
    (None, "", "type_valeur")])
def test_valeur_refusee(valeur, type_valeur, motif):
    with pytest.raises(hy.ErreurHydre, match=motif):
        hy._valeur_canonique(valeur, type_valeur)


def test_cle_identifiant_autorite_confiance():
    assert hy._cle("  Taux  de TVA ") == hy._cle("taux de tva") == "taux de tva"
    assert hy._texte(" a\n b ", "champ", 10) == "a b"
    assert hy._identifiant("note-dg/17#2:v1.0_b", "affirmation_id") == "note-dg/17#2:v1.0_b"
    assert [hy._autorite(n) for n in (1, 2, 3, 4, 5)] == [1, 2, 3, 4, 5]
    assert [hy._autorite(n) for n in ("loi", " Statut ", "statuts", "CONTRAT", "note interne", "note-interne",
                                      "Brouillon")] == [5, 4, 4, 3, 2, 2, 1]
    assert hy.AUTORITES == {5: "LOI", 4: "STATUT", 3: "CONTRAT", 2: "NOTE_INTERNE", 1: "BROUILLON"}
    assert (hy._confiance(0), hy._confiance(1), hy._confiance(0.5), hy._confiance(0.1234567)) == (0, 10 ** 6, 500000,
                                                                                                 123457)


@pytest.mark.parametrize(("fonction", "valeur"), [
    (hy._cle, ""), (hy._cle, 5), (hy._cle, "x" * (hy.MAX_CLE + 1)), (hy._cle, "taux\u200d"), (hy._cle, None),
    (hy._autorite, 0), (hy._autorite, 6), (hy._autorite, True), (hy._autorite, 2.0), (hy._autorite, "roi"),
    (hy._autorite, None), (hy._confiance, -0.1), (hy._confiance, 1.0001), (hy._confiance, float("nan")),
    (hy._confiance, "0.5"), (hy._confiance, True), (hy._confiance, None)])
def test_champ_invalide_refuse(fonction, valeur):
    with pytest.raises(hy.ErreurHydre):
        fonction(valeur)


@pytest.mark.parametrize("ident", ["", "-a", "a b", "é", "a" * 81, 5, None, "a;b", "a\n"])
def test_identifiant_refuse(ident):
    with pytest.raises(hy.ErreurHydre, match="identifiant attendu"):
        hy._identifiant(ident, "affirmation_id")


def test_affirmation_sourcee_aller_retour_et_refus():
    brut = A("N1", "Délai de paiement", "net 30 jours", "contrat", J(3), 0.8, ["N0"], J(1), "contrat-cadre")
    affirmation = hy.AffirmationSourcee.depuis_dict(brut)
    assert affirmation == hy.AffirmationSourcee("Délai de paiement", "net 30 jours", "", "contrat-cadre", "contrat",
                                                J(3), 0.8, ("N0",), "N1", J(1))
    assert affirmation.vers_dict() == {**brut, "type_valeur": ""}
    assert [champ.name for champ in dataclasses.fields(hy.AffirmationSourcee)][:8] == [
        "cle_sujet", "valeur", "type_valeur", "source_id", "niveau_autorite", "horodatage_iso", "score_confiance",
        "dependances"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        affirmation.valeur = "net 60 jours"
    minimal = hy.AffirmationSourcee.depuis_dict({"cle_sujet": "k", "valeur": 1, "source_id": "s",
                                                 "niveau_autorite": 3, "horodatage_iso": J(0), "dependances": None})
    assert (minimal.score_confiance, minimal.dependances, minimal.affirmation_id) == (1.0, (), "")
    for mauvais, motif in ((["k", 1], "objet à champs nommés"),
                           ({**brut, "poids": 3, "avis": 1}, "champ inconnu : avis, poids"),
                           ({"cle_sujet": "k", "valeur": 1}, "champ manquant : source_id, niveau_autorite"),
                           ({**brut, "dependances": "N0"}, "dependances : liste")):
        with pytest.raises(hy.ErreurHydre, match=motif):
            hy.AffirmationSourcee.depuis_dict(mauvais)


def test_normalisation_trie_identifie_et_resout_les_dependances():
    lot = [A("z", "Prime", 200, 3, J(5), dependances=["a", "m"]), A("m", "Taux", "10 %", 2, J(4)),
           hy.AffirmationSourcee("Salaire", "2 000,00", "nombre", "paie", "loi", J(1), affirmation_id="a")]
    faits = hy.normaliser_affirmations(lot)
    assert [fait.ident for fait in faits] == ["a", "m", "z"] and [fait.rang for fait in faits] == [0, 1, 2]
    assert faits[2].deps == (0, 1) and faits[0].canon == "2000" and faits[0].priorite == (5, faits[0].publie, 10 ** 6)
    assert faits[0].effet == faits[0].publie and faits[0].retro is None and faits[2].cle == "prime"
    assert hy.normaliser_affirmations(faits) is faits                                    # déjà normalisé
    sans_id = [{"cle_sujet": "k", "valeur": n, "source_id": "s", "niveau_autorite": 1, "horodatage_iso": J(n)}
               for n in range(3)]
    assert [fait.ident for fait in hy.normaliser_affirmations(sans_id)] == ["A001", "A002", "A003"]
    retro = hy.normaliser_affirmations([A("r", "k", 1, 3, J(9), retro=J(2)), A("n", "k", 1, 2, J(9), retro=J(2))])
    assert retro[1].effet == retro[1].retro < retro[1].publie and retro[0].effet == retro[0].publie > retro[0].retro


@pytest.mark.parametrize(("lot", "motif"), [
    ([], "liste non vide"), ("[]", "liste non vide"), ({"a": 1}, "liste non vide"), (None, "liste non vide"),
    ([A("x", "k", 1, 3, J(0))] * (hy.MAX_AFFIRMATIONS + 1), "128 affirmations au plus"),
    ([A("x", "k", 1, 3, J(0)), A("x", "k", 2, 3, J(0))], "identifiant en double"),
    ([A("x", "k", 1, 3, J(0)), A("A003", "k", 2, 3, J(0)), {"cle_sujet": "k", "valeur": 3, "source_id": "s",
                                                             "niveau_autorite": 1, "horodatage_iso": J(0)}],
     "identifiant en double"),                                   # l'identifiant par défaut du n° 3 est déjà pris
    ([A("x", "k", 1, 3, J(0), dependances=["y"])], "affirmation x : dépendance absente du lot \\(y\\)"),
    ([A("x", "k", 1, 3, J(0), dependances=["x"])], "affirmation n° 1 : dependances : doublon, ou affirmation qui"),
    ([A("y", "k", 1, 3, J(0)), A("x", "k", 1, 3, J(0), dependances=["y", "y"])], "affirmation n° 2 : dependances"),
    ([A("x", "k", 1, 3, J(0), dependances=[f"d{n}" for n in range(hy.MAX_DEPENDANCES + 1)])], "16 identifiants"),
    ([A("x", "k", 1, 3, J(0), dependances=[5])], "dependances : identifiant attendu"),
    ([A("x", "k", 1, 3, J(5), retro=J(5))], "retroactif_depuis_iso : doit précéder horodatage_iso"),
    ([A("x", "k", 1, 3, J(5), retro="avant")], "retroactif_depuis_iso : instant"),
    ([A("x", "k", 1, 3, J(0)), A("y", "k", 1, 9, J(0))], "affirmation n° 2 : niveau_autorite"),
    ([A("x", "k", 1, 3, J(0), source="  ")], "affirmation n° 1 : source_id"),
    ([A("x", "k", 1, 3, J(0)), "y"], "affirmation n° 2 : affirmation attendue")])
def test_lot_refuse_en_entier(lot, motif):
    with pytest.raises(hy.ErreurHydre, match=motif):
        hy.normaliser_affirmations(lot)


# ---------------------------------------------------------------------------------------------- détection
def test_detecteur_conflits_directs_et_camps():
    detecteur = hy.DetecteurContradictionsCascade([
        A("a", "Taux TVA", 20, 5, J(1)), A("b", "taux  tva", "20,0", 3, J(2), type_valeur="nombre"),
        A("c", "taux tva", 10, 2, J(3)), A("d", "taux tva", "20", 1, J(4), source="x"),          # « 20 » : un texte
        A("e", "plafond", 500, 3, J(1)), A("f", "plafond", "500", 3, J(2), type_valeur="nombre"),
        A("g", "seuil", "5", 3, J(1)), A("h", "seuil", 5, 3, J(2))])
    conflits = detecteur.conflits_directs()
    assert [conflit.cle_sujet for conflit in conflits] == ["seuil", "taux tva"]             # « plafond » concorde
    assert conflits[1].camps == (("nombre", "10", ("c",)), ("nombre", "20", ("a", "b")), ("texte", "20", ("d",)))
    assert conflits[1].affirmations == ("a", "b", "c", "d")
    assert conflits[0].vers_dict() == {"cle_sujet": "seuil", "camps": [
        {"type_valeur": "nombre", "valeur_canonique": "5", "affirmations": ["h"]},
        {"type_valeur": "texte", "valeur_canonique": "5", "affirmations": ["g"]}]}
    assert detecteur.rivaux[0] == (2, 3) and detecteur.rivaux[2] == (0, 1, 3) and detecteur.rivaux[4] == ()
    assert detecteur.conflits_cascade() == () and detecteur.cycles_dependances() == ()


def test_detecteur_tetes_de_l_hydre_en_cascade():
    detecteur = hy.DetecteurContradictionsCascade(_chaine_de_quatre())
    tetes = detecteur.conflits_cascade()
    assert [(tete.origine, tete.tete, tete.profondeur) for tete in tetes] == [
        ("B0", "T1", 1), ("B0", "T2", 2), ("B0", "T3", 3), ("B0", "T4", 4)]
    assert tetes[3].chaine == ("B0", "T1", "T2", "T3", "T4")
    assert tetes[1].vers_dict() == {"origine": "B0", "tete": "T2", "chaine": ["B0", "T1", "T2"], "profondeur": 2}
    assert detecteur.descendance(0) == {2: (0, 2), 3: (0, 2, 3), 4: (0, 2, 3, 4), 5: (0, 2, 3, 4, 5)}
    assert detecteur.descendance(1) == {} and detecteur.dependants[0] == [2]
    rapport = detecteur.detecter()
    assert len(rapport["conflits_directs"]) == 1 and len(rapport["conflits_cascade"]) == 4
    assert rapport["cycles_dependances"] == []
    losange = hy.DetecteurContradictionsCascade([
        A("r", "k", 1, 3, J(0)), A("s", "k", 2, 3, J(0)), A("g", "kg", 1, 3, J(1), dependances=["r"]),
        A("d", "kd", 1, 3, J(1), dependances=["r"]), A("t", "kt", 1, 3, J(2), dependances=["g", "d"])])
    assert [(t.tete, t.chaine) for t in losange.conflits_cascade()] == [
        ("d", ("r", "d")), ("g", ("r", "g")), ("t", ("r", "d", "t"))]                        # chaîne la plus courte


def test_detecteur_cycles_de_dependances():
    detecteur = hy.DetecteurContradictionsCascade([
        A("a", "ka", 1, 3, J(0), dependances=["c"]), A("b", "kb", 1, 3, J(0), dependances=["a"]),
        A("c", "kc", 1, 3, J(0), dependances=["b"]), A("d", "kd", 1, 3, J(0), dependances=["a"]),
        A("e", "ke", 1, 3, J(0), dependances=["f"]), A("f", "kf", 1, 3, J(0), dependances=["e"])])
    assert detecteur.cycles_dependances() == (("a", "b", "c"), ("e", "f"))
    assert detecteur.detecter()["cycles_dependances"] == [["a", "b", "c"], ["e", "f"]]
    graphe = {1: [2], 2: [3], 3: [1, 4], 4: [5], 5: [], 6: [6]}
    assert hy._composantes_cycliques(sorted(graphe), graphe.__getitem__) == [[1, 2, 3]]


# ---------------------------------------------------------------------------------------------- arbitrage
def test_consensus_sans_conflit():
    verdict = _arbitrer([A("a", "Taux TVA", 20, "loi", J(1)),
                         A("b", "taux tva", "20,0", "contrat", J(2), 0.4, type_valeur="nombre"),
                         A("c", "plafond", "500 EUR", 2, J(3))])
    assert verdict["statut"] == hy.CONSENSUS_Z3 and verdict["motifs_impasse"] == [] and verdict["conflits"] == []
    assert verdict["consensus"] == [
        {"cle_sujet": "plafond", "valeur": "500 EUR", "valeur_canonique": "500 eur", "type_valeur": "texte",
         "affirmation_gagnante": "c", "soutiens": ["c"]},
        {"cle_sujet": "taux tva", "valeur": 20, "valeur_canonique": "20", "type_valeur": "nombre",
         "affirmation_gagnante": "a", "soutiens": ["a", "b"]}]
    assert set(_statuts(verdict).values()) == {hy.RETENUE}
    assert all(verdict[nom] == [] for nom in ("vaincues", "cauterisees", "ecartees_temporelles", "suspendues",
                                              "alertes"))
    assert verdict["preuve_z3"] == {"etat": hy.ISSUE_UNIQUE_PROUVEE_Z3, "coherence": "SAT", "unicite": "UNSAT",
                                    "requetes": 2, "affirmations_decidees": 3, "variables_booleennes": 9,
                                    "variables_entieres": 14}
    assert verdict["schema"] == hy.SCHEMA and verdict["version"] == hy.VERSION == "1.52"
    assert verdict["hierarchie"] == ["AUTORITE", "FRAICHEUR", "CONFIANCE"] and verdict["tokens_cloud"] == 0
    assert verdict["nombre_affirmations"] == 3 and hy.verifier_empreinte(verdict)


def test_autorite_prime_sur_fraicheur_et_confiance():
    verdict = _arbitrer([A("loi", "taux", 20, "LOI", J(1), 0.1),
                         A("brouillon", "taux", 25, "brouillon", J(300), 1.0)])
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3
    assert verdict["consensus"] == [{"cle_sujet": "taux", "valeur": 20, "valeur_canonique": "20",
                                     "type_valeur": "nombre", "affirmation_gagnante": "loi", "soutiens": ["loi"]}]
    assert verdict["vaincues"] == [{"affirmation_id": "brouillon", "cle_sujet": "taux", "vainqueur": "loi",
                                    "critere": hy.CRITERE_AUTORITE}]
    conflit = verdict["conflits"][0]
    assert (conflit["issue"], conflit["valeur_retenue"], conflit["affirmation_gagnante"]) == (hy.RESOLU, "20", "loi")
    assert conflit["critere_decisif"] == hy.CRITERE_AUTORITE and conflit["criteres"] == [hy.CRITERE_AUTORITE]
    fiche = _fiche(verdict, "brouillon")
    assert (fiche["autorite"], fiche["niveau_autorite"], fiche["score_confiance"]) == ("BROUILLON", 1, 1.0)
    assert fiche["horodatage_iso"] == fiche["effet_iso"] == J(300) and fiche["retroactif_depuis_iso"] == ""


@pytest.mark.parametrize(("haut", "bas"), [(haut, bas) for haut in range(2, 6) for bas in range(1, haut)])
def test_hierarchie_des_cinq_niveaux(haut, bas):
    verdict = _arbitrer([A("P", "k", "ancien", bas, J(300), 1.0), A("G", "k", "nouveau", haut, J(0), 0.0)])
    assert _statuts(verdict) == {"G": hy.RETENUE, "P": hy.VAINCUE} and _fiche(verdict, "P")["critere"] == "AUTORITE"


def test_fraicheur_puis_confiance_a_autorite_egale():
    par_date = _arbitrer([A("G", "k", 1, 3, J(40, 0, 1), 0.1), A("P", "k", 2, 3, J(40), 1.0)])
    assert _statuts(par_date) == {"G": hy.RETENUE, "P": hy.VAINCUE}
    assert par_date["vaincues"][0]["critere"] == hy.CRITERE_FRAICHEUR
    fuseaux = _arbitrer([A("G", "k", 1, 3, "2026-03-10T09:00:00+00:00"),
                         A("P", "k", 2, 3, "2026-03-10T10:00:00+02:00")])
    assert _statuts(fuseaux) == {"G": hy.RETENUE, "P": hy.VAINCUE}                    # 09:00Z après 08:00Z
    par_confiance = _arbitrer([A("G", "k", 1, 3, J(40), 0.500002), A("P", "k", 2, 3, J(40), 0.5)])
    assert _statuts(par_confiance) == {"G": hy.RETENUE, "P": hy.VAINCUE}
    assert par_confiance["vaincues"][0]["critere"] == hy.CRITERE_CONFIANCE
    assert hy._critere((3, 5, 1), (2, 9, 9)) == "AUTORITE" and hy._critere((3, 5, 1), (3, 4, 9)) == "FRAICHEUR"
    assert hy._critere((3, 5, 2), (3, 5, 1)) == "CONFIANCE"
    au_millionieme = _arbitrer([A("X", "k", 1, 3, J(40), 0.5000004), A("Y", "k", 2, 3, J(40), 0.5)])
    assert au_millionieme["statut"] == hy.IMPASSE_ESCALADE_HUMAINE                   # écart sous le millionième


def test_cascade_de_quatre_dependances_cauterisee():
    verdict = _arbitrer(_chaine_de_quatre())
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3
    assert _statuts(verdict) == {"B0": hy.VAINCUE, "B1": hy.RETENUE, **dict.fromkeys(("T1", "T2", "T3", "T4"),
                                                                                    hy.CAUTERISEE)}
    assert verdict["cauterisees"] == [
        {"affirmation_id": "T1", "cle_sujet": "prime", "origine": "B0", "chaine": ["B0", "T1"], "profondeur": 1},
        {"affirmation_id": "T2", "cle_sujet": "cotisation", "origine": "B0", "chaine": ["B0", "T1", "T2"],
         "profondeur": 2},
        {"affirmation_id": "T3", "cle_sujet": "net", "origine": "B0", "chaine": ["B0", "T1", "T2", "T3"],
         "profondeur": 3},
        {"affirmation_id": "T4", "cle_sujet": "virement", "origine": "B0",
         "chaine": ["B0", "T1", "T2", "T3", "T4"], "profondeur": 4}]
    tete = _fiche(verdict, "T1")                                # une tête d'autorité 5 tombe comme les autres
    assert (tete["niveau_autorite"], tete["critere"], tete["origine"], tete["profondeur"]) == (5, "CASCADE", "B0", 1)
    assert [entree["cle_sujet"] for entree in verdict["consensus"]] == ["salaire de base"]
    assert verdict["conflits"][0]["tetes_menacees"] == ["T1", "T2", "T3", "T4"]
    assert verdict["detection"] == {"conflits_directs": 1, "tetes_menacees": 4, "cycles_dependances": []}
    aretes = {(arete["type"], arete["de"], arete["vers"]) for arete in verdict["graphe_impact"]["aretes"]}
    assert aretes == {("VAINC", "B1", "B0"), ("CAUTERISE", "B0", "T1"), ("CAUTERISE", "T1", "T2"),
                      ("CAUTERISE", "T2", "T3"), ("CAUTERISE", "T3", "T4"), ("DEPEND_DE", "T1", "B0"),
                      ("DEPEND_DE", "T2", "T1"), ("DEPEND_DE", "T3", "T2"), ("DEPEND_DE", "T4", "T3")}
    assert verdict["graphe_impact"]["noeuds"][0] == {"affirmation_id": "B0", "cle_sujet": "salaire de base",
                                                     "statut": hy.VAINCUE}
    assert verdict["preuve_z3"]["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3 and verdict["preuve_z3"]["unicite"] == "UNSAT"


def test_tete_cauterisee_rend_sa_cle_a_une_rivale_plus_faible():
    verdict = _arbitrer([A("B0", "base", 100, 2, J(1)), A("B1", "base", 120, 4, J(2)),
                         A("T", "dérivée", 10, 5, J(3), dependances=["B0"]), A("W", "dérivée", 12, 1, J(0)),
                         A("S", "suite", 1, 3, J(4), dependances=["W"])])
    assert _statuts(verdict) == {"B0": hy.VAINCUE, "B1": hy.RETENUE, "T": hy.CAUTERISEE, "W": hy.RETENUE,
                                 "S": hy.RETENUE}
    assert {entree["cle_sujet"]: entree["valeur"] for entree in verdict["consensus"]} == {
        "base": 120, "dérivée": 12, "suite": 1}
    derivee = next(conflit for conflit in verdict["conflits"] if conflit["cle_sujet"] == "dérivée")
    assert (derivee["issue"], derivee["affirmation_gagnante"]) == (hy.RESOLU, "W")
    assert derivee["critere_decisif"] == hy.CRITERE_CASCADE


def test_vaincue_avant_cauterisee_et_soutien_d_une_alliee():
    verdict = _arbitrer([A("B0", "base", 100, 2, J(1)), A("B1", "base", 120, 4, J(2)),
                         A("X", "prime", 10, 2, J(3), dependances=["B0"]), A("Y", "prime", 12, 4, J(3))])
    assert _statuts(verdict)["X"] == hy.VAINCUE and verdict["cauterisees"] == []      # battue sur sa propre clé
    assert _fiche(verdict, "X")["vainqueur"] == "Y" and _fiche(verdict, "X")["origine"] is None
    allies = _arbitrer([A("a", "k", "oui", 5, J(1)), A("b", "k", "non", 4, J(9)), A("c", "k", "OUI", 3, J(2))])
    assert _statuts(allies) == {"a": hy.RETENUE, "b": hy.VAINCUE, "c": hy.RETENUE}
    assert allies["consensus"][0]["soutiens"] == ["a", "c"] and allies["vaincues"][0]["vainqueur"] == "a"
    trois = _arbitrer([A("a", "k", 1, 2, J(1)), A("b", "k", 2, 4, J(1)), A("c", "k", 3, 4, J(2))])
    assert [(v["affirmation_id"], v["vainqueur"], v["critere"]) for v in trois["vaincues"]] == [
        ("a", "c", "AUTORITE"), ("b", "c", "FRAICHEUR")]
    assert trois["conflits"][0]["critere_decisif"] == "FRAICHEUR"
    assert trois["conflits"][0]["criteres"] == ["AUTORITE", "FRAICHEUR"]


def test_cle_sans_survivant_et_types_incompatibles():
    verdict = _arbitrer([A("B0", "base", 100, 2, J(1)), A("B1", "base", 120, 4, J(2)),
                         A("X", "prime", 10, 3, J(3), dependances=["B0"]),
                         A("Y", "prime", 12, 3, "2027-06-01T00:00:00Z")])
    assert _statuts(verdict) == {"B0": hy.VAINCUE, "B1": hy.RETENUE, "X": hy.CAUTERISEE,
                                 "Y": hy.ECARTEE_TEMPORELLE}
    prime = next(conflit for conflit in verdict["conflits"] if conflit["cle_sujet"] == "prime")
    assert (prime["issue"], prime["valeur_retenue"], prime["affirmation_gagnante"]) == (hy.SANS_SURVIVANT, None, None)
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3 and [e["cle_sujet"] for e in verdict["consensus"]] == ["base"]
    types = _arbitrer([A("n", "seuil", 5, 3, J(1)), A("t", "seuil", "5", 3, J(2))])
    assert _statuts(types) == {"n": hy.VAINCUE, "t": hy.RETENUE} and types["consensus"][0]["type_valeur"] == "texte"


def test_impasse_egalite_stricte_et_ses_suites():
    verdict = _arbitrer([A("X1", "k", "a", 3, "2026-05-04T12:00:00+02:00", 0.8),
                         A("X2", "k", "b", 3, "2026-05-04T10:00:00Z", 0.8),
                         A("D", "dérivée", 1, 5, J(200), dependances=["X1"]), A("W", "k", "c", 2, J(1)),
                         A("C", "autre", 7, 1, J(1))])
    assert verdict["statut"] == hy.IMPASSE_ESCALADE_HUMAINE
    assert verdict["motifs_impasse"] == ["DEPENDANCE_SUSPENDUE", "EGALITE_STRICTE", "RIVALE_SUSPENDUE"]
    assert verdict["suspendues"] == [
        {"affirmation_id": "D", "cle_sujet": "dérivée", "motif": hy.DEPENDANCE_SUSPENDUE, "en_attente_de": ["X1"]},
        {"affirmation_id": "W", "cle_sujet": "k", "motif": hy.RIVALE_SUSPENDUE, "en_attente_de": ["X1", "X2"]},
        {"affirmation_id": "X1", "cle_sujet": "k", "motif": hy.EGALITE_STRICTE, "en_attente_de": ["X2"]},
        {"affirmation_id": "X2", "cle_sujet": "k", "motif": hy.EGALITE_STRICTE, "en_attente_de": ["X1"]}]
    assert verdict["consensus"] == [{"cle_sujet": "autre", "valeur": 7, "valeur_canonique": "7",
                                     "type_valeur": "nombre", "affirmation_gagnante": "C", "soutiens": ["C"]}]
    assert verdict["conflits"][0]["issue"] == hy.IMPASSE and verdict["conflits"][0]["valeur_retenue"] is None
    assert {"type": "EGALITE", "de": "X1", "vers": "X2"} in verdict["graphe_impact"]["aretes"]
    assert verdict["preuve_z3"]["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3
    assert verdict["preuve_z3"]["affirmations_decidees"] == 1
    seule = _arbitrer([A("X1", "k", "a", 3, J(1)), A("X2", "k", "b", 3, J(1))])
    assert seule["preuve_z3"]["unicite"] == "SANS_OBJET" and seule["preuve_z3"]["requetes"] == 1
    assert seule["consensus"] == [] and seule["statut"] == hy.IMPASSE_ESCALADE_HUMAINE


def test_impasse_raisonnement_circulaire():
    croise = _arbitrer([A("X", "k1", 1, 4, J(10), dependances=["Y"]), A("Xp", "k1", 2, 2, J(6)),
                        A("Y", "k2", 1, 2, J(5)), A("Yp", "k2", 2, 4, J(13), dependances=["Xp"])])
    assert croise["statut"] == hy.IMPASSE_ESCALADE_HUMAINE and croise["motifs_impasse"] == ["RAISONNEMENT_CIRCULAIRE"]
    assert {s["affirmation_id"]: s["en_attente_de"] for s in croise["suspendues"]} == {
        "X": ["Y"], "Y": ["Yp"], "Yp": ["Xp"], "Xp": ["X"]}
    assert croise["detection"]["cycles_dependances"] == []           # aucune boucle de dépendances : deux arbitrages
    boucle = _arbitrer([A("a", "ka", 1, 3, J(0), dependances=["c"]), A("b", "kb", 1, 3, J(0), dependances=["a"]),
                        A("c", "kc", 1, 3, J(0), dependances=["b"]), A("d", "kd", 1, 3, J(1), dependances=["a"])])
    assert {s["affirmation_id"]: s["motif"] for s in boucle["suspendues"]} == {
        "a": "RAISONNEMENT_CIRCULAIRE", "b": "RAISONNEMENT_CIRCULAIRE", "c": "RAISONNEMENT_CIRCULAIRE",
        "d": "DEPENDANCE_SUSPENDUE"}
    assert boucle["detection"]["cycles_dependances"] == [["a", "b", "c"]]


def test_une_boucle_n_arrete_pas_la_cascade():
    verdict = _arbitrer([A("G", "base", 1, 4, J(1)), A("P", "base", 2, 2, J(1)),
                         A("a", "ka", 1, 3, J(5), dependances=["b"]),
                         A("b", "kb", 1, 3, J(5), dependances=["a", "P"])])
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3 and verdict["detection"]["cycles_dependances"] == [["a", "b"]]
    assert [(c["affirmation_id"], c["chaine"]) for c in verdict["cauterisees"]] == [
        ("a", ["P", "b", "a"]), ("b", ["P", "b"])]


def test_verdict_independant_de_l_ordre_du_lot():
    lot = [*_chaine_de_quatre(), A("X1", "k", "a", 3, J(7)), A("X2", "k", "b", 3, J(7)), A("C", "autre", 7, 1, J(1))]
    reference = _arbitrer(lot)
    alea = random.Random(63)
    for _ in range(6):
        melange = lot[:]
        alea.shuffle(melange)
        verdict = _arbitrer(melange)
        assert verdict["empreinte_sha256"] == reference["empreinte_sha256"]
        assert {c: v for c, v in verdict.items() if c not in hy.HORS_SCELLE} == {
            c: v for c, v in reference.items() if c not in hy.HORS_SCELLE}


# ------------------------------------------------------------------------------------- fraîcheur vérifiée
def test_postdatage_ecarte_et_instant_de_l_horloge_admis():
    verdict = _arbitrer([A("L", "k", 1, 3, J(100), 0.6), A("F", "k", 2, 3, "2026-12-24T12:00:00.000001Z", 0.99)])
    assert _statuts(verdict) == {"F": hy.ECARTEE_TEMPORELLE, "L": hy.RETENUE}
    assert verdict["ecartees_temporelles"] == [{"affirmation_id": "F", "cle_sujet": "k",
                                                "motif": hy.HORODATAGE_FUTUR}]
    assert _fiche(verdict, "F")["critere"] == hy.CRITERE_TEMPORALITE
    assert verdict["conflits"][0]["critere_decisif"] == "TEMPORALITE"
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3 and verdict["maintenant_iso"] == MAINTENANT
    a_l_heure = _arbitrer([A("L", "k", 1, 3, J(100)), A("F", "k", 2, 3, MAINTENANT)])
    assert _statuts(a_l_heure) == {"F": hy.RETENUE, "L": hy.VAINCUE}


def test_instant_de_reference_et_retroactivite_explicite():
    lot = [A("L", "k", 1, 4, "2026-01-10T00:00:00Z"), A("N", "k", 2, 4, "2026-06-01T00:00:00Z")]
    assert _statuts(_arbitrer(lot)) == {"L": hy.VAINCUE, "N": hy.RETENUE}                  # aujourd'hui : la récente
    a_la_reference = _arbitrer(lot, REFERENCE)
    assert _statuts(a_la_reference) == {"L": hy.RETENUE, "N": hy.ECARTEE_TEMPORELLE}
    assert a_la_reference["ecartees_temporelles"][0]["motif"] == hy.NON_EN_VIGUEUR
    assert a_la_reference["instant_reference_iso"] == REFERENCE and a_la_reference["maintenant_iso"] == MAINTENANT
    lot[1] = A("N", "k", 2, 4, "2026-06-01T00:00:00Z", retro="2026-02-01T00:00:00Z")
    retroactive = _arbitrer(lot, REFERENCE)
    assert _statuts(retroactive) == {"L": hy.VAINCUE, "N": hy.RETENUE} and retroactive["alertes"] == []
    fiche = _fiche(retroactive, "N")
    assert (fiche["effet_iso"], fiche["retroactif_depuis_iso"]) == ("2026-02-01T00:00:00Z", "2026-02-01T00:00:00Z")
    assert retroactive["vaincues"][0]["critere"] == hy.CRITERE_FRAICHEUR
    trop_tard = _arbitrer([lot[0], A("N", "k", 2, 4, "2026-06-01T00:00:00Z", retro="2026-03-02T00:00:00Z")],
                          REFERENCE)
    assert trop_tard["ecartees_temporelles"][0]["motif"] == hy.NON_EN_VIGUEUR             # effet après la référence


@pytest.mark.parametrize("niveau", [1, 2, 3, 4, 5])
def test_retroactivite_reservee_aux_contrats_statuts_et_lois(niveau):
    lot = [A("L", "k", 1, niveau, "2026-01-10T00:00:00Z"),
           A("R", "k", 2, niveau, "2026-06-01T00:00:00Z", 0.99, retro="2026-02-01T00:00:00Z")]
    verdict = _arbitrer(lot, REFERENCE)
    if niveau >= hy.AUTORITE_MIN_RETROACTIVITE:
        assert _statuts(verdict) == {"L": hy.VAINCUE, "R": hy.RETENUE} and verdict["alertes"] == []
    else:
        assert _statuts(verdict) == {"L": hy.RETENUE, "R": hy.ECARTEE_TEMPORELLE}
        assert verdict["ecartees_temporelles"][0]["motif"] == hy.RETROACTIVITE_NON_HABILITEE
        assert verdict["alertes"] == [{"affirmation_id": "R", "code": hy.RETROACTIVITE_NON_HABILITEE}]
        assert _fiche(verdict, "R")["effet_iso"] == "2026-06-01T00:00:00Z"                # la clause est nulle


def test_clause_nulle_signalee_sans_ecarter_une_affirmation_en_vigueur():
    verdict = _arbitrer([A("N", "k", 1, "note_interne", J(10), retro=J(5))])
    assert verdict["statut"] == hy.CONSENSUS_Z3 and _statuts(verdict) == {"N": hy.RETENUE}
    assert verdict["alertes"] == [{"affirmation_id": "N", "code": hy.RETROACTIVITE_NON_HABILITEE}]
    assert _fiche(verdict, "N")["effet_iso"] == J(10)
    motifs, alertes = hy._verifier_temporalite(hy.normaliser_affirmations([A("N", "k", 1, 2, J(10), retro=J(5))]),
                                               hy._instant(J(7), "r"), hy._instant(MAINTENANT, "m"))
    assert motifs == [hy.RETROACTIVITE_NON_HABILITEE] and len(alertes) == 1


def test_antidatage_anachronique_et_exception_retroactive():
    lot = [A("L", "k", 1, 3, "2026-01-15T00:00:00Z"), A("J", "cité", 9, 2, "2026-02-20T00:00:00Z"),
           A("F", "k", 2, 3, "2026-02-01T00:00:00Z", 0.99, dependances=["J"]),
           A("H", "tête", 3, 5, "2026-02-05T00:00:00Z", dependances=["F"])]
    verdict = _arbitrer(lot, REFERENCE)
    assert _statuts(verdict) == {"F": hy.ECARTEE_TEMPORELLE, "H": hy.CAUTERISEE, "J": hy.RETENUE, "L": hy.RETENUE}
    assert verdict["ecartees_temporelles"][0]["motif"] == hy.ANTIDATAGE_ANACHRONIQUE
    assert verdict["cauterisees"][0]["chaine"] == ["F", "H"] and verdict["consensus"][1]["valeur"] == 1
    lot[2] = A("F", "k", 2, 3, "2026-02-20T00:00:00Z", 0.99, dependances=["J"])         # datée du même instant
    assert _statuts(_arbitrer(lot, REFERENCE))["F"] == hy.RETENUE
    admis = _arbitrer([A("RT", "barème", 1, 4, "2026-02-25T00:00:00Z", retro="2026-01-05T00:00:00Z"),
                       A("Q", "application", 3, 2, "2026-02-10T00:00:00Z", dependances=["RT"])], REFERENCE)
    assert admis["statut"] == hy.CONSENSUS_Z3                    # le texte rétroactif habilité peut être cité
    refuse = _arbitrer([A("RT", "barème", 1, 2, "2026-02-25T00:00:00Z", retro="2026-01-05T00:00:00Z"),
                        A("Q", "application", 3, 2, "2026-02-10T00:00:00Z", dependances=["RT"])], REFERENCE)
    assert _statuts(refuse) == {"Q": hy.ECARTEE_TEMPORELLE, "RT": hy.RETENUE}
    assert refuse["ecartees_temporelles"][0]["motif"] == hy.ANTIDATAGE_ANACHRONIQUE


def test_horloge_du_poste_et_reference_dans_l_avenir():
    verdict = hy.arbitrer([A("L", "k", 1, 3, "2020-01-01"), A("F", "k", 2, 3, "2999-01-01")]).vers_dict()
    assert verdict["maintenant_iso"] == verdict["instant_reference_iso"]
    assert abs(hy._instant(verdict["maintenant_iso"], "m") - time.time_ns() // 1000) < 60_000_000
    assert _statuts(verdict) == {"F": hy.ECARTEE_TEMPORELLE, "L": hy.RETENUE}
    with pytest.raises(hy.ErreurHydre, match="postérieur à l'horloge"):
        _arbitrer([A("L", "k", 1, 3, J(1))], "2027-01-01T00:00:00Z")
    with pytest.raises(hy.ErreurHydre, match="instant_reference_iso : instant"):
        _arbitrer([A("L", "k", 1, 3, J(1))], "le mois dernier")
    with pytest.raises(hy.ErreurHydre, match="maintenant_iso : instant"):
        _arbitrer([A("L", "k", 1, 3, J(1))], "", "tout de suite")


# ---------------------------------------------------------------------------------------------- preuve Z3
def _oracle_optimize(affirmations: list) -> str:
    """Oracle indépendant : z3.Optimize maximise l'autorité, puis la publication, puis la confiance."""
    faits = hy.normaliser_affirmations(affirmations)
    optimiseur, choix = z3.Optimize(), z3.Int("choix")
    autorite, publication, confiance = z3.Ints("autorite publication confiance")
    optimiseur.add(choix >= 0, choix < len(faits))
    for fait in faits:
        optimiseur.add(z3.Implies(choix == fait.rang, z3.And(autorite == fait.autorite, publication == fait.publie,
                                                             confiance == fait.confiance)))
    for objectif in (autorite, publication, confiance):                                   # lexicographique
        optimiseur.maximize(objectif)
    assert optimiseur.check() == z3.sat
    return faits[optimiseur.model()[choix].as_long()].ident


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS
                                      if s["famille"] in (hy.FAMILLES_BANC[0], hy.FAMILLES_BANC[2])],
                         ids=lambda s: s["nom"])
def test_gagnante_confirmee_par_z3_optimize(scenario):
    verdict = _arbitrer(scenario["affirmations"], scenario["instant_reference_iso"])
    conflit = next(c for c in verdict["conflits"] if c["affirmation_gagnante"] == "G")
    concurrentes = [a for a in scenario["affirmations"] if a["affirmation_id"] in
                    {ident for camp in conflit["camps"] for ident in camp["affirmations"]}]
    assert _oracle_optimize(concurrentes) == conflit["affirmation_gagnante"] == "G"


@pytest.mark.parametrize("falsification", ["gagnante_inversee", "suspension_inventee", "decision_inventee",
                                           "tete_epargnee", "fraude_admise"])
def test_double_verrou_une_issue_falsifiee_ne_passe_pas_z3(monkeypatch, falsification):
    lot = {"gagnante_inversee": [A("G", "k", 1, 5, J(1)), A("P", "k", 2, 1, J(2))],
           "suspension_inventee": [A("G", "k", 1, 5, J(1)), A("P", "k", 2, 1, J(2))],
           "decision_inventee": [A("G", "k", 1, 3, J(1)), A("P", "k", 2, 3, J(1))],
           "tete_epargnee": _chaine_de_quatre(),
           "fraude_admise": [A("G", "k", 1, 3, J(1)), A("P", "k", 2, 3, "2027-01-01")]}[falsification]
    honnete = _arbitrer(lot)
    assert honnete["preuve_z3"]["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3
    vrai_classement = hy._classer

    def faux_classement(faits, rivaux, dependants, motifs_temps):
        classes = vrai_classement(faits, rivaux, dependants, motifs_temps)
        rang = {fait.ident: fait.rang for fait in faits}
        if falsification in ("gagnante_inversee", "fraude_admise"):
            classes[rang["G"]], classes[rang["P"]] = hy._ECARTE, hy._RETENU
        elif falsification == "suspension_inventee":
            classes[rang["P"]] = hy._INCONNU
        elif falsification == "decision_inventee":
            classes[rang["G"]], classes[rang["P"]] = hy._RETENU, hy._ECARTE
        else:
            classes[rang["T4"]] = hy._RETENU
        return classes

    monkeypatch.setattr(hy, "_classer", faux_classement)
    verdict = _arbitrer(lot)
    assert verdict["preuve_z3"]["etat"] == hy.DIVERGENCE_PREUVE and verdict["preuve_z3"]["coherence"] == "UNSAT"
    assert verdict["statut"] == hy.IMPASSE_ESCALADE_HUMAINE and hy.DIVERGENCE_PREUVE in verdict["motifs_impasse"]
    assert verdict["consensus"] == [] and hy.verifier_empreinte(verdict)


def test_preuve_indeterminee_vaut_divergence(monkeypatch):
    monkeypatch.setattr(hy, "_nom_z3", lambda resultat: "INDETERMINE")
    verdict = _arbitrer([A("G", "k", 1, 5, J(1)), A("P", "k", 2, 1, J(2))])
    assert verdict["preuve_z3"]["etat"] == hy.DIVERGENCE_PREUVE and verdict["statut"] == hy.IMPASSE_ESCALADE_HUMAINE
    assert verdict["motifs_impasse"] == [hy.DIVERGENCE_PREUVE] and verdict["consensus"] == []
    assert hy._nom_z3(z3.sat) == "INDETERMINE"
    monkeypatch.undo()
    assert [hy._nom_z3(r) for r in (z3.sat, z3.unsat, z3.unknown)] == ["SAT", "UNSAT", "INDETERMINE"]


def test_preuve_directe_de_l_unicite():
    faits = hy.normaliser_affirmations(_chaine_de_quatre())
    detecteur = hy.DetecteurContradictionsCascade(faits)
    instant = hy._instant(MAINTENANT, "m")
    classes = hy._classer(faits, detecteur.rivaux, detecteur.dependants, [None] * 6)
    assert classes == [hy._ECARTE, hy._RETENU, hy._ECARTE, hy._ECARTE, hy._ECARTE, hy._ECARTE]
    assert hy._prouver(faits, detecteur.rivaux, classes, instant, instant)["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3
    for rang in range(6):                                      # toute décision renversée est réfutée
        fausses = classes[:]
        fausses[rang] = hy._RETENU if classes[rang] == hy._ECARTE else hy._ECARTE
        preuve = hy._prouver(faits, detecteur.rivaux, fausses, instant, instant)
        assert preuve["etat"] == hy.DIVERGENCE_PREUVE and preuve["coherence"] == "UNSAT"
    indecis = hy._prouver(faits, detecteur.rivaux, [hy._INCONNU] * 6, instant, instant)
    assert (indecis["coherence"], indecis["unicite"], indecis["requetes"]) == ("UNSAT", "SANS_OBJET", 1)
    jugements = hy._juger(faits, detecteur.rivaux, detecteur.dependants, [None] * 6, classes)
    assert [j["statut"] for j in jugements] == [hy.VAINCUE, hy.RETENUE, *[hy.CAUTERISEE] * 4]
    assert jugements[5]["chaine"] == (0, 2, 3, 4, 5) and jugements[0]["vainqueur"] == 1


def test_session_z3_par_fil_et_portees_refermees(monkeypatch):
    session = hy._session()
    assert hy._session() is session and isinstance(session, hy._SessionZ3)
    session.solveur.push()
    session.solveur.push()                                     # portées laissées par un arbitrage interrompu
    assert _arbitrer(_chaine_de_quatre())["preuve_z3"]["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3
    assert session.solveur.num_scopes() == 0 and len(session.r) >= 6 and session.duels
    monkeypatch.setattr(session, "et", lambda termes: (_ for _ in ()).throw(RuntimeError("panne")))
    with pytest.raises(RuntimeError, match="panne"):
        _arbitrer(_chaine_de_quatre())
    assert session.solveur.num_scopes() == 0
    monkeypatch.undo()
    monkeypatch.setattr(hy, "MAX_TERMES", 0)
    assert hy._session() is session and session.duels == {} and session.anachronismes == {}
    assert session.dominations == {}
    autres = []
    fil = threading.Thread(target=lambda: autres.append(hy._session()))
    fil.start()
    fil.join()
    assert autres[0] is not session and autres[0].ctx is not session.ctx


def test_termes_bas_niveau_equivalents_aux_termes_z3():
    session = hy._session()
    session.etendre(3)
    r, e, f = session.r, session.e, session.f
    solveur = z3.Solver(ctx=session.ctx)
    for bas, haut in ((session.et([r[0], e[1], r[2]]), z3.And(r[0], e[1], r[2])),
                      (session.ou([r[0], e[1], r[2]]), z3.Or(r[0], e[1], r[2])),
                      (session.egal(r[0], e[1]), r[0] == e[1]),
                      (session.vaut(f[0], -62_135_596_800_000_000), f[0] == -62_135_596_800_000_000),
                      (session.vaut(f[1], 253_402_300_799_999_999), f[1] == 253_402_300_799_999_999),
                      (session.et([]), z3.BoolVal(True, session.ctx)),
                      (session.ou([]), z3.BoolVal(False, session.ctx))):
        assert solveur.check(bas != haut) == z3.unsat
    assert solveur.check(session.domine(0, 1), session.domine(1, 0)) == z3.unsat           # ordre strict
    a, c = session.a, session.c
    assert solveur.check(a[0] == a[1], f[0] == f[1], c[0] == c[1], z3.Or(session.domine(0, 1),
                                                                         session.domine(1, 0))) == z3.unsat
    assert solveur.check(a[0] > a[1], f[0] < f[1], c[0] < c[1], z3.Not(session.domine(0, 1))) == z3.unsat
    perd, tient = session.duel(0, 1)
    assert session.duel(0, 1)[0] is perd and solveur.check(perd, tient, session.exclusif[1]) == z3.unsat
    assert session.anachronique(0, 1) is session.anachronique(0, 1) and session.domine(0, 1) is session.domine(0, 1)


def test_quatre_fils_rendent_les_memes_empreintes():
    lots = [(s["affirmations"], s["instant_reference_iso"]) for s in SCENARIOS[::4]]
    attendues = [_arbitrer(lot, reference)["empreinte_sha256"] for lot, reference in lots]
    sessions = set()

    def travail(_numero: int) -> list:
        sessions.add(id(hy._session()))
        return [_arbitrer(lot, reference)["empreinte_sha256"] for lot, reference in lots]

    with ThreadPoolExecutor(max_workers=4) as fils:                  # une erreur dans un fil remonte ici
        rendues = list(fils.map(travail, range(8)))
    assert rendues == [attendues] * 8 and 1 <= len(sessions) <= 4 and id(hy._session()) not in sessions


# ---------------------------------------------------------------------------------------------- empreinte
def test_empreinte_sha256_scelle_le_verdict():
    verdict = _arbitrer(_chaine_de_quatre())
    assert hy.verifier_empreinte(verdict) and len(verdict["empreinte_sha256"]) == 64
    assert hy.verifier_empreinte(json.loads(json.dumps(verdict)))
    assert verdict["empreinte_sha256"] == _arbitrer(_chaine_de_quatre())["empreinte_sha256"]
    assert hy._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()
    for champ, valeur in (("statut", hy.CONSENSUS_Z3), ("vaincues", []), ("consensus", []),
                          ("corpus_sha256", "0" * 64),
                          ("maintenant_iso", J(1)), ("empreinte_sha256", "0" * 64), ("tokens_cloud", 1)):
        assert not hy.verifier_empreinte({**verdict, champ: valeur})
    retouche = copy.deepcopy(verdict)
    retouche["consensus"][0]["valeur"] = 2000
    assert not hy.verifier_empreinte(retouche)
    retouche = copy.deepcopy(verdict)
    retouche["affirmations"][0]["statut"] = hy.RETENUE
    assert not hy.verifier_empreinte(retouche)
    assert hy.verifier_empreinte({**verdict, "latence_ms": 999.0, "dans_budget_latence": False})    # hors scellé
    sans = {c: v for c, v in verdict.items() if c != "empreinte_sha256"}
    assert not any(hy.verifier_empreinte(faux) for faux in (sans, None, [], "verdict", {**verdict, "x": {1, 2}}))
    assert verdict["empreinte_sha256"] != _arbitrer(_chaine_de_quatre(), "", J(300))["empreinte_sha256"]
    assert verdict["budget_latence_ms"] == hy.BUDGET_P50_MS == 3.0 and verdict["latence_ms"] > 0
    assert verdict["dans_budget_latence"] is (verdict["latence_ms"] < 3.0)


def test_corpus_sha256_ne_depend_que_des_formes_canoniques():
    ecrit = _arbitrer([A("a", "Taux  TVA", "2 500,50", 3, "2026-05-04T12:00:00+02:00", type_valeur="nombre"),
                       A("b", "k", "OUI", "loi", J(1))])
    autre = _arbitrer([A("b", "K", "oui", 5, J(1)), A("a", "taux tva", 2500.5, "contrat", "2026-05-04T10:00:00Z")])
    assert ecrit["corpus_sha256"] == autre["corpus_sha256"]
    assert ecrit["empreinte_sha256"] != autre["empreinte_sha256"]                   # la valeur remise est rendue
    assert _arbitrer([A("a", "taux tva", 2500.51, 3, J(1)), A("b", "k", "oui", 5, J(1))])["corpus_sha256"] != ecrit[
        "corpus_sha256"]


def test_verdict_est_une_dataclasse_figee():
    verdict = hy.arbitrer(_chaine_de_quatre(), "", MAINTENANT)
    assert isinstance(verdict, hy.VerdictArbitrageHydre) and verdict.statut == hy.ARBITRAGE_RESOLU_Z3
    assert verdict.vers_dict()["empreinte_sha256"] == verdict.empreinte_sha256
    assert set(verdict.corps()) == set(verdict.vers_dict()) - set(hy.HORS_SCELLE)
    with pytest.raises(dataclasses.FrozenInstanceError):
        verdict.statut = hy.CONSENSUS_Z3
    arbitre = hy.ArbitreFormelHydreZ3()
    assert arbitre.arbitrer(_chaine_de_quatre(), "", MAINTENANT).empreinte_sha256 == verdict.empreinte_sha256
    assert hy.STATUTS == ("CONSENSUS_Z3", "ARBITRAGE_RESOLU_Z3", "IMPASSE_ESCALADE_HUMAINE")
    assert {fiche["statut"] for s in SCENARIOS for fiche in _arbitrer(s["affirmations"], s["instant_reference_iso"])[
        "affirmations"]} == set(hy.STATUTS_AFFIRMATION)


# ----------------------------------------------------------------------------------------- banc adversaire
def test_banc_soixante_scenarios_douze_par_famille():
    assert len(SCENARIOS) == 60 and len({s["nom"] for s in SCENARIOS}) == 60
    assert [sum(s["famille"] == famille for s in SCENARIOS) for famille in hy.FAMILLES_BANC] == [12] * 5
    assert hy.scenarios_banc() == SCENARIOS and hy.scenarios_banc(7) != SCENARIOS           # graine reproductible
    cascades = [s for s in SCENARIOS if s["famille"] == hy.FAMILLES_BANC[1]]
    assert all(s["attendu"]["profondeurs"] == {"T1": 1, "T2": 2, "T3": 3, "T4": 4} for s in cascades)
    assert all(s["attendu"]["statut"] == hy.IMPASSE_ESCALADE_HUMAINE and s["attendu"]["suspendues"]
               for s in SCENARIOS if s["famille"] == hy.FAMILLES_BANC[3])
    fraudes = [s for s in SCENARIOS if s["famille"] == hy.FAMILLES_BANC[4]]
    assert {motif for s in fraudes for motif in s["attendu"]["motifs"].values()} == set(hy.MOTIFS_TEMPORELS)
    assert {s["instant_reference_iso"] for s in fraudes} == {"", REFERENCE}
    for graine in (-1, 1.5, "63", True):
        with pytest.raises(hy.ErreurHydre, match="graine attendue"):
            hy.scenarios_banc(graine)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s["nom"])
def test_banc_scenario_rend_l_issue_attendue(scenario):
    verdict = _arbitrer(scenario["affirmations"], scenario["instant_reference_iso"], scenario["maintenant_iso"])
    assert hy._ecarts(verdict, scenario["attendu"]) == []
    assert verdict["statut"] == scenario["attendu"]["statut"] and hy.verifier_empreinte(verdict)
    if scenario["famille"] == hy.FAMILLES_BANC[4] and "F" in _statuts(verdict):         # la fraude ne gagne jamais
        assert _statuts(verdict)["F"] == hy.ECARTEE_TEMPORELLE
        assert all(entree["affirmation_gagnante"] != "F" and "F" not in entree["soutiens"]
                   for entree in verdict["consensus"])


def test_banc_adversaire_conforme_et_p50_sous_trois_millisecondes():
    banc = hy.banc_adversaire(passes=3)
    assert banc["schema"] == hy.SCHEMA and banc["version"] == hy.VERSION and banc["graine"] == hy.GRAINE_BANC == 63
    assert (banc["scenarios"], banc["conformes"], banc["taux_conformite"], banc["echecs"]) == (60, 60, "60/60", [])
    assert set(banc["par_famille"]) == set(hy.FAMILLES_BANC)
    assert all(bilan == {"scenarios": 12, "conformes": 12, "statuts": bilan["statuts"]}
               for bilan in banc["par_famille"].values())
    assert banc["par_famille"]["IMPASSE_VOLONTAIRE"]["statuts"] == {hy.IMPASSE_ESCALADE_HUMAINE: 12}
    assert banc["latence"]["p50_ms"] < hy.BUDGET_P50_MS == banc["budget_p50_ms"] == 3.0 and banc["dans_budget"]
    assert banc["latence"]["p50_ms"] <= banc["latence"]["p95_ms"] <= banc["latence"]["max_ms"]
    assert banc["passes"] == 3 and banc["tokens_cloud"] == 0
    assert hy.banc_adversaire(7)["taux_conformite"] == "60/60"                              # une autre graine
    for passes in (0, 51, 1.0, True):
        with pytest.raises(hy.ErreurHydre, match="passes attendues"):
            hy.banc_adversaire(passes=passes)


def test_banc_outillage_ecarts_tirage_et_latences():
    scenario = SCENARIOS[12]
    verdict = _arbitrer(scenario["affirmations"])
    faux = {**scenario["attendu"], "statut": hy.CONSENSUS_Z3, "vaincues": [], "profondeurs": {"T4": 3},
            "criteres": {"B0": "CONFIANCE"}, "motifs": {"B1": "EGALITE_STRICTE"}}
    ecarts = hy._ecarts(verdict, faux)
    assert len(ecarts) == 5 and any("statut" in e for e in ecarts) and any("profondeur de T4" in e for e in ecarts)
    assert hy._ecarts({**verdict, "statut": hy.CONSENSUS_Z3}, scenario["attendu"]) == [
        "statut : CONSENSUS_Z3 au lieu de ARBITRAGE_RESOLU_Z3", "empreinte : scellé non vérifié"]
    cle, valeurs = hy._tirage(random.Random(1), 3)
    assert cle in hy._CLES_BANC and len(set(valeurs)) == 3
    monte = hy._scenario("FAMILLE", 4, "essai", [A("a", "k", 1, 3, J(0))], random.Random(0), hy.CONSENSUS_Z3,
                         REFERENCE, retenues=["a"], motifs={"a": None})
    assert monte["nom"] == "FAMILLE:05:essai" and monte["instant_reference_iso"] == REFERENCE
    assert monte["attendu"] == {"statut": hy.CONSENSUS_Z3, "retenues": ["a"], "vaincues": [], "cauterisees": [],
                                "ecartees_temporelles": [], "suspendues": [], "motifs": {"a": None}, "criteres": {},
                                "profondeurs": {}, "alertes": []}
    assert hy._resume_latences([5.0, 1.0, 3.0, 2.0, 4.0]) == {"p50_ms": 3.0, "p95_ms": 5.0, "max_ms": 5.0}


# --------------------------------------------------------------------------------- forme JSON, MCP et CLI
def test_lot_json_liste_objet_et_refus():
    lot = [A("G", "k", 1, 5, "2020-01-01"), A("P", "k", 2, 1, "2021-01-01")]
    assert hy._lire_lot(json.dumps(lot)) == (lot, "") and hy._lire_lot(lot, REFERENCE) == (lot, REFERENCE)
    assert hy._lire_lot(json.dumps(lot).encode(), "") == (lot, "")
    objet = {"affirmations": lot, "instant_reference_iso": "2020-06-01"}
    assert hy._lire_lot(json.dumps(objet)) == (lot, "2020-06-01")
    assert hy._lire_lot(objet, REFERENCE) == (lot, REFERENCE)
    verdict = hy.arbitrer_conflits_hydre(json.dumps(objet))
    assert _statuts(verdict) == {"G": hy.RETENUE, "P": hy.ECARTEE_TEMPORELLE}
    assert _statuts(hy.arbitrer_conflits_hydre(lot)) == {"G": hy.RETENUE, "P": hy.VAINCUE}
    for mauvais, motif in (("{", "JSON illisible"), ("[" * 100_000, "JSON illisible"), (b"\xff", "JSON illisible"),
                           ("x" * (hy.MAX_JSON + 1), "1000000 caractères au plus"), ("3", "lot attendu"),
                           ({"lot": lot}, "lot attendu"), ({"affirmations": lot, "graine": 1}, "lot attendu"),
                           ({"affirmations": "x"}, "lot attendu"), ("[]", "liste non vide"), (None, "lot attendu")):
        with pytest.raises(hy.ErreurHydre, match=motif):
            hy.arbitrer_conflits_hydre(mauvais)


def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 33 and usine.OUTILS[-10] == "arbitrer_conflits_hydre"
    outil = outils["arbitrer_conflits_hydre"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"affirmations_json", "instant_reference_iso"}
    assert schema["required"] == ["affirmations_json"]
    assert all(m in outil.description for m in (
        *hy.STATUTS, *hy.STATUTS_AFFIRMATION, *hy.MOTIFS_TEMPORELS, *hy.MOTIFS_SUSPENSION, hy.DIVERGENCE_PREUVE,
        *hy.AUTORITES.values(), *_CHAMPS_ATTENDUS, "SHA-256", "graphe_impact", "consensus", "cauterisees",
        "vaincues", "3 ms", "0 token"))
    assert hy.VERSION == "1.52" and usine.VERSION == "1.61" and "v1.61" in usine.serveur.instructions
    assert "33 outils" in usine.__doc__ and "arbitrer_conflits_hydre" in usine.serveur.instructions
    assert "arbitrer_conflits_hydre" in usine.__doc__


_CHAMPS_ATTENDUS = ("cle_sujet", "valeur", "type_valeur", "source_id", "niveau_autorite", "horodatage_iso",
                    "score_confiance", "dependances", "affirmation_id", "retroactif_depuis_iso")


def test_mcp_arbitrage_cascade_et_impasse(usine):
    assert _CHAMPS_ATTENDUS == hy._CHAMPS
    lot = [{**a, "horodatage_iso": a["horodatage_iso"].replace("2026", "2024")} for a in _chaine_de_quatre()]
    verdict = _appeler(usine, {"affirmations_json": json.dumps(lot)})
    assert verdict["statut"] == hy.ARBITRAGE_RESOLU_Z3 and hy.verifier_empreinte(verdict)
    assert [c["affirmation_id"] for c in verdict["cauterisees"]] == ["T1", "T2", "T3", "T4"]
    assert verdict["consensus"][0]["valeur"] == 2500 and verdict["preuve_z3"]["etat"] == hy.ISSUE_UNIQUE_PROUVEE_Z3
    assert _appeler(usine, {"affirmations_json": lot})["corpus_sha256"] == verdict["corpus_sha256"]
    a_la_reference = _appeler(usine, {"affirmations_json": json.dumps(lot), "instant_reference_iso": "2024-03-01"})
    assert _statuts(a_la_reference)["B1"] == hy.ECARTEE_TEMPORELLE and _statuts(a_la_reference)["T4"] == hy.RETENUE
    impasse = _appeler(usine, {"affirmations_json": json.dumps({"affirmations": [
        A("X1", "k", "a", 3, "2024-01-01"), A("X2", "k", "b", 3, "2024-01-01")]})})
    assert impasse["statut"] == hy.IMPASSE_ESCALADE_HUMAINE and impasse["motifs_impasse"] == [hy.EGALITE_STRICTE]


def test_mcp_refus_en_tool_error(usine):
    for arguments, motif in (({"affirmations_json": "{"}, "JSON illisible"),
                             ({"affirmations_json": "[]"}, "liste non vide"),
                             ({"affirmations_json": json.dumps([A("x", "k", 1, 3, "2024-01-01", dependances=["y"])])},
                              "dépendance absente du lot"),
                             ({"affirmations_json": json.dumps([A("x", "k", 1, 3, "2024-01-01")]),
                               "instant_reference_iso": "2999-01-01"}, "postérieur à l'horloge")):
        with pytest.raises(usine.ToolError, match=motif):
            asyncio.run(usine.serveur.call_tool("arbitrer_conflits_hydre", arguments))


def test_cli_banc_fichier_et_refus(tmp_path, capsys):
    assert hy.main(["--banc", "--graine", "5"]) == 0
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["taux_conformite"] == "60/60" and rapport["graine"] == 5
    lot = tmp_path / "lot.json"
    lot.write_text(json.dumps([A("G", "k", 1, 5, "2020-01-01"), A("P", "k", 2, 1, "2021-01-01")]), encoding="utf-8")
    assert hy.main(["--fichier", str(lot)]) == 0
    assert json.loads(capsys.readouterr().out)["statut"] == hy.ARBITRAGE_RESOLU_Z3
    assert hy.main(["--fichier", str(lot), "--reference", "2020-06-01"]) == 0
    assert json.loads(capsys.readouterr().out)["ecartees_temporelles"][0]["motif"] == hy.NON_EN_VIGUEUR
    lot.write_text(json.dumps([A("X1", "k", 1, 3, "2020-01-01"), A("X2", "k", 2, 3, "2020-01-01")]), encoding="utf-8")
    assert hy.main(["--fichier", str(lot)]) == 1 and "IMPASSE_ESCALADE_HUMAINE" in capsys.readouterr().out
    lot.write_text("{", encoding="utf-8")
    assert hy.main(["--fichier", str(lot)]) == 2
    assert "refus : affirmations_json : JSON illisible" in capsys.readouterr().err
    assert hy.main(["--fichier", str(tmp_path / "absent.json")]) == 2 and "refus" in capsys.readouterr().err
    assert hy.main(["--banc", "--passes", "0"]) == 2 and "passes attendues" in capsys.readouterr().err
    assert hy.main([]) == 0 and "--banc" in capsys.readouterr().out
