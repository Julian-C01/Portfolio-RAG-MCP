"""Bouclier de Némée (v1.51, étape 62) : enveloppe SecretScelle, coffre chiffré authentifié (mémoire, disque
temporaire, altérations), journal chaîné SHA-256 et certificats signés, jetons de capacité (émission, preuve
Z3, rejeu, fenêtre, falsifications, double verrou), sentinelle d'exfiltration (formes de fuite, flux, journaux,
exceptions), banc adversaire de 100 tentatives, latence et outil MCP."""
from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import hashlib
import json
import logging
import pickle
import re
import statistics
import threading
import time
import urllib.parse

import pytest

from src import bouclier_nemea_zerotrust as bn

SECRET = bn._secret_banc(7)
OCTETS = SECRET.encode()
B64 = base64.b64encode(OCTETS).decode()
PHRASE = "le lion de " + "Némée ne craint " + "aucune flèche"
ITERATIONS = bn.PBKDF2_ITERATIONS_MIN
RESSOURCES = ["registre/audit", "registre/rapports"]
OPERATIONS = ["lire", "lister"]
T0 = 1_800_000_000.0
FORMES_DU_SECRET = (SECRET, SECRET[::-1], B64, OCTETS.hex(), base64.b32encode(OCTETS).decode())


@pytest.fixture
def horloge():
    return [T0]


@pytest.fixture
def garde(horloge):
    return bn.BouclierNemea(horloge=lambda: horloge[0])


@pytest.fixture
def autorite(garde):
    return garde.autorite


@pytest.fixture
def sentinelle(garde):
    garde.sentinelle.proteger("service/cle", SECRET)
    return garde.sentinelle


@pytest.fixture
def usine(monkeypatch):
    monkeypatch.delenv(bn.VARIABLE_DOSSIER, raising=False)      # jamais un dossier du poste
    monkeypatch.delenv(bn.VARIABLE_PHRASE, raising=False)
    monkeypatch.setattr(bn, "_BOUCLIERS", {})
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("verifier_bouclier_nemea", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


def _neuf(autorite, **options):
    return autorite.emettre("agent-audit", options.get("ressources", RESSOURCES),
                            options.get("operations", OPERATIONS), options.get("duree_s", 300))


def _sans_secret(texte: str) -> bool:
    return not any(forme in texte for forme in FORMES_DU_SECRET)


# ------------------------------------------------------------------------------------------ SecretScelle
def test_secret_scelle_ne_se_montre_jamais():
    scelle = bn.SecretScelle(SECRET)
    rendus = (repr(scelle), str(scelle), f"{scelle}", f"{scelle!r}", "%s".__mod__(scelle), format(scelle, ">40"),
              str.format("{:x}", scelle), repr([scelle, {"cle": scelle}]))
    assert all(_sans_secret(rendu) and bn.SecretScelle.MASQUE in rendu for rendu in rendus)
    assert scelle.reveler() == OCTETS and scelle.reveler_texte() == SECRET
    assert scelle == bn.SecretScelle(OCTETS) and scelle != bn.SecretScelle("autre") and scelle != SECRET
    assert bn.SecretScelle(scelle).reveler() == OCTETS and bool(scelle) and not bn.SecretScelle(b"")
    assert copy.copy(scelle) is scelle and copy.deepcopy({"a": scelle})["a"] is scelle
    assert not hasattr(scelle, "__dict__")


def test_secret_scelle_ne_se_serialise_ni_ne_se_modifie():
    scelle = bn.SecretScelle(SECRET)
    for geste in (lambda: hash(scelle), lambda: pickle.dumps(scelle), lambda: json.dumps({"cle": scelle})):
        with pytest.raises(TypeError):
            geste()
    with pytest.raises(AttributeError, match="ne se modifie pas"):
        scelle.valeur = "x"
    with pytest.raises(AttributeError, match="ne se modifie pas"):
        del scelle._SecretScelle__octets
    with pytest.raises(bn.ErreurBouclier, match="secret attendu"):
        bn.SecretScelle(42)
    assert bn._octets(bytearray(b"ab")) == b"ab" and bn._octets("é") == "é".encode()


# ------------------------------------------------------------------------------------------------ coffre
def test_coffre_ne_garde_que_des_chiffres():
    coffre = bn.CoffreFortSecretsNemea()
    assert coffre.deposer("service/cle", SECRET) == {"nom": "service/cle", "version": 1, "statut": "SCELLE"}
    assert coffre.lire("service/cle").reveler_texte() == SECRET
    etat = repr(coffre) + str(coffre) + repr(vars(coffre))
    cle = coffre.cle_derivee("chiffrement").reveler()
    assert _sans_secret(etat) and repr(OCTETS) not in etat and cle.hex() not in etat and repr(cle) not in etat
    assert repr(coffre) == "CoffreFortSecretsNemea(secrets=1, disque=False)" and coffre.chemin is None
    assert OCTETS not in coffre._entrees["service/cle"].chiffre
    assert coffre.deposer("service/cle", "une-autre-valeur")["version"] == 2
    assert "service/cle" in coffre and len(coffre) == 1 and coffre.noms() == ("service/cle",)
    assert coffre.lire("service/cle") == bn.SecretScelle("une-autre-valeur")
    assert coffre.supprimer("service/cle") and not coffre.supprimer("service/cle")
    with pytest.raises(bn.ErreurCoffre, match=bn.SECRET_INCONNU):
        coffre.lire("service/cle")
    with pytest.raises(TypeError, match="ne se sérialise pas"):
        pickle.dumps(coffre)


@pytest.mark.parametrize("nom", ["", "Service", "a/../b", 12, "x" * 97, "espace interdit", "-debut"])
def test_coffre_refuse_un_nom_hors_forme(nom):
    with pytest.raises(bn.ErreurCoffre, match="nom de secret refusé"):
        bn.CoffreFortSecretsNemea().deposer(nom, SECRET)
    assert bn._nom_valide("service/cle.v2:prod") == "service/cle.v2:prod"


def test_coffre_refus():
    coffre = bn.CoffreFortSecretsNemea()
    for secret in ("", b"x" * (bn.MAX_SECRET_OCTETS + 1)):
        with pytest.raises(bn.ErreurCoffre, match="secret refusé"):
            coffre.deposer("service/cle", secret)
    with pytest.raises(bn.ErreurCoffre, match="rôle de clé inconnu"):
        coffre.cle_derivee("inconnu")
    with pytest.raises(bn.ErreurCoffre, match="ne se scelle pas sur disque"):
        coffre.sceller_sur_disque()
    with pytest.raises(bn.ErreurCoffre, match="demande une phrase"):
        bn.CoffreFortSecretsNemea(dossier="ailleurs")
    with pytest.raises(bn.ErreurCoffre, match="trop courte"):
        bn.CoffreFortSecretsNemea("courte")
    for iterations in (1, bn.PBKDF2_ITERATIONS_MIN - 1, bn.PBKDF2_ITERATIONS_MAX + 1, 2.5e5, True):
        with pytest.raises(bn.ErreurCoffre, match="hors bornes"):
            bn.CoffreFortSecretsNemea(PHRASE, iterations=iterations)


def test_coffre_une_cle_par_role():
    coffre, autre = bn.CoffreFortSecretsNemea(), bn.CoffreFortSecretsNemea()
    cles = [coffre.cle_derivee(role).reveler() for role in bn.ROLES]
    assert len(set(cles)) == len(bn.ROLES) == 5 and all(len(cle) == 32 for cle in cles)
    assert coffre.cle_derivee("jetons") != autre.cle_derivee("jetons")
    maitre = bn._etirer(PHRASE.encode(), b"s" * 16, ITERATIONS)
    assert len(maitre) == 32 and maitre == bn._etirer(PHRASE.encode(), b"s" * 16, ITERATIONS)
    assert maitre != bn._etirer(PHRASE.encode(), b"t" * 16, ITERATIONS)
    assert bn._deriver(maitre, "audit") == bn._deriver(maitre, "audit") != bn._deriver(maitre, "jetons")


def test_coffre_un_chiffre_est_lie_a_son_nom_et_a_sa_version():
    coffre = bn.CoffreFortSecretsNemea()
    coffre.deposer("a", SECRET)
    coffre.deposer("b", "un-autre-secret")
    entrees = coffre._entrees
    entrees["a"], entrees["b"] = entrees["b"], entrees["a"]          # chiffrés échangés
    for nom in ("a", "b"):
        with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_ALTERE):
            coffre.lire(nom)
    entrees["a"], entrees["b"] = entrees["b"], entrees["a"]
    assert coffre.lire("a").reveler() == OCTETS
    entree = entrees["a"]
    entrees["a"] = dataclasses.replace(entree, version=2)             # version réécrite
    with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_ALTERE):
        coffre.lire("a")
    retourne = bytes([entree.chiffre[0] ^ 1]) + entree.chiffre[1:]    # un bit du chiffré
    entrees["a"] = dataclasses.replace(entree, chiffre=retourne)
    with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_ALTERE):
        coffre.lire("a")


def test_coffre_scelle_sur_disque_temporaire():
    coffre = bn.CoffreFortSecretsNemea(PHRASE, iterations=ITERATIONS)
    coffre.deposer("service/cle", SECRET)
    chemin = coffre.sceller_sur_disque()
    dossier = chemin.parent
    assert chemin.name == bn.NOM_COFFRE and dossier.name.startswith("nemea-") and coffre.chemin == chemin
    brut = chemin.read_bytes()
    assert not any(forme.encode() in brut for forme in FORMES_DU_SECRET) and PHRASE.encode() not in brut
    etat = json.loads(brut)
    assert etat["schema"] == bn.SCHEMA_COFFRE and etat["kdf"]["iterations"] == ITERATIONS
    assert etat["kdf"]["algorithme"] == "PBKDF2-HMAC-SHA256" and len(etat["sceau_hmac"]) == 64
    assert [fichier.name for fichier in dossier.iterdir()] == [bn.NOM_COFFRE]      # aucun fichier provisoire
    rouvert = bn.CoffreFortSecretsNemea(PHRASE, dossier)
    assert rouvert.lire("service/cle").reveler_texte() == SECRET and rouvert.noms() == ("service/cle",)
    with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_ILLISIBLE):
        bn.CoffreFortSecretsNemea(PHRASE + " ?", dossier)
    coffre.deposer("service/autre", "valeur-ajoutee")                               # réécrit le fichier
    assert bn.CoffreFortSecretsNemea(PHRASE, dossier).noms() == ("service/autre", "service/cle")
    coffre.detruire()
    assert not dossier.exists() and coffre.chemin is None and len(coffre) == 0
    with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_DETRUIT):
        coffre.lire("service/cle")


def test_coffre_persistant_et_fichier_altere(tmp_path):
    dossier = tmp_path / "coffre"
    with bn.CoffreFortSecretsNemea(PHRASE, dossier, ITERATIONS) as coffre:
        fichier = dossier / bn.NOM_COFFRE
        assert fichier.exists() and coffre.chemin == fichier                        # le sel est posé d'emblée
        coffre.deposer("a", SECRET)
        coffre.deposer("b", "un-autre-secret")
        sain = fichier.read_bytes()
        assert coffre.sceller_sur_disque(tmp_path / "copie") == tmp_path / "copie" / bn.NOM_COFFRE
        assert bn.CoffreFortSecretsNemea(PHRASE, tmp_path / "copie").lire("a").reveler() == OCTETS

        def alterer(geste) -> bytes:
            etat = json.loads(sain)
            geste(etat)
            return json.dumps(etat).encode()

        alterations = (
            alterer(lambda etat: etat["entrees"].pop("b")),
            alterer(lambda etat: etat["entrees"]["a"].update(chiffre=etat["entrees"]["b"]["chiffre"])),
            alterer(lambda etat: etat["kdf"].update(iterations=ITERATIONS + 1)),
            alterer(lambda etat: etat["kdf"].update(sel=base64.b64encode(b"z" * 16).decode())),
            alterer(lambda etat: etat.update(sceau_hmac="0" * 64)),
            alterer(lambda etat: etat.update(schema="autre/1")),
            alterer(lambda etat: etat["kdf"].update(iterations="600000")), b"{pas du json", b"[]")
        for contenu in alterations:
            fichier.write_bytes(contenu)
            with pytest.raises(bn.ErreurCoffre, match=bn.COFFRE_ILLISIBLE):
                bn.CoffreFortSecretsNemea(PHRASE, dossier)
        fichier.write_bytes(alterer(lambda etat: etat["kdf"].update(iterations=1)))
        with pytest.raises(bn.ErreurCoffre, match="hors bornes"):
            bn.CoffreFortSecretsNemea(PHRASE, dossier)
    copie = tmp_path / "copie"                                   # le coffre suit son dernier scellement
    assert not (copie / bn.NOM_COFFRE).exists() and copie.exists() and fichier.exists()
    chemin = tmp_path / "atomique" / "f.bin"
    bn._ecrire_atomique(chemin, b"un")
    bn._ecrire_atomique(chemin, b"deux")
    assert chemin.read_bytes() == b"deux" and [f.name for f in chemin.parent.iterdir()] == ["f.bin"]


# ----------------------------------------------------------------------------------------------- journal
def test_journal_chaine_et_signe(garde):
    journal = garde.journal
    premier = journal.inscrire(bn.EVENEMENT_EXFILTRATION, bn.SORTIE_SAINE, (), {"canal": "a"})
    second = journal.inscrire(bn.EVENEMENT_EXFILTRATION, bn.FUITE_BLOQUEE, [bn.FUITE_BRUTE], {"canal": "b"})
    assert premier.sequence == 1 and premier.empreinte_precedente == bn.GENESE and premier.autorise
    assert second.empreinte_precedente == premier.empreinte_sha256 and not second.autorise
    assert second.motifs == (bn.FUITE_BRUTE,) and second.vers_dict()["tokens_cloud"] == 0
    assert second.empreinte_sha256 == hashlib.sha256(bn._canonique(second.corps())).hexdigest()
    assert bn._sceller(garde.coffre.cle_derivee("audit"), second) == (second.empreinte_sha256,
                                                                      second.signature_hmac)
    assert journal.verifier_chaine() == {"integre": True, "entrees": 2, "sequence": 2,
                                         "tete_sha256": second.empreinte_sha256, "anomalies": []}
    assert journal.entrees() == (premier, second) and journal.tete == second.empreinte_sha256
    assert bn.CertificatBouclierNemea.depuis_dict(json.loads(json.dumps(second.vers_dict()))) == second
    assert repr(journal) == "JournalAuditNemea(entrees=2, disque=False)"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+\+00:00", bn._horodatage())


def test_certificat_signe_et_falsifications(garde):
    journal = garde.journal
    certificat = journal.inscrire(bn.EVENEMENT_CAPACITE, bn.REFUS_VIOLATION_CAPACITE_Z3, [bn.REJEU_NONCE], {})
    assert journal.verifier_certificat(certificat) and garde.verifier_certificat(certificat.vers_dict())
    assert bn.verifier_certificat(certificat, garde.coffre.cle_derivee("audit"))
    rescelle = {**certificat.vers_dict(), "verdict": bn.VERDICT_AUTORISE_Z3, "motifs": []}
    corps = {cle: valeur for cle, valeur in rescelle.items() if cle not in ("empreinte_sha256", "signature_hmac")}
    rescelle["empreinte_sha256"] = hashlib.sha256(bn._canonique(corps)).hexdigest()   # scellé refait sans la clé
    assert not journal.verifier_certificat(rescelle)
    etranger = bn.JournalAuditNemea(bn.SecretScelle(b"k" * 32))
    assert not etranger.verifier_certificat(certificat)                               # signé par un autre
    valide = certificat.vers_dict()
    for faux in ({}, "texte", None, {**valide, "en_trop": 1}, {**valide, "motifs": "REJEU"},
                 {**valide, "details": {"x": float("nan")}}, {**valide, "sequence": 2},
                 {**valide, "signature_hmac": 12}, {cle: v for cle, v in valide.items() if cle != "verdict"}):
        assert not journal.verifier_certificat(faux)
    with pytest.raises(bn.ErreurJournal, match="mal formé"):
        bn.CertificatBouclierNemea.depuis_dict({"sequence": 1})
    journal._entrees[0] = dataclasses.replace(certificat, verdict=bn.VERDICT_AUTORISE_Z3)
    assert journal.verifier_chaine()["anomalies"] == [{"rang": 0, "anomalie": "SCELLE_INVALIDE"}]


def test_journal_sur_disque_repris_et_altere(tmp_path):
    cle, chemin = bn.SecretScelle(b"c" * 32), tmp_path / "audit" / bn.NOM_JOURNAL
    journal = bn.JournalAuditNemea(cle, chemin)
    actes = [journal.inscrire(bn.EVENEMENT_EXFILTRATION, bn.SORTIE_SAINE, (), {"rang": rang}) for rang in range(3)]
    repris = bn.JournalAuditNemea(cle, chemin)
    assert repris.sequence == 3 and repris.tete == actes[-1].empreinte_sha256 and repris.entrees() == tuple(actes)
    suite = repris.inscrire(bn.EVENEMENT_EXFILTRATION, bn.SORTIE_SAINE)
    assert suite.sequence == 4 and suite.empreinte_precedente == actes[-1].empreinte_sha256
    assert repris.verifier_chaine()["integre"] and repris.verifier_chaine()["entrees"] == 4
    with pytest.raises(bn.ErreurJournal, match=bn.JOURNAL_CORROMPU):
        bn.JournalAuditNemea(bn.SecretScelle(b"d" * 32), chemin)                      # journal d'une autre clé
    lignes = chemin.read_bytes().split(b"\n")[:-1]
    cas = ((lignes[:1] + lignes[2:], "CHAINE_ROMPUE", 1), (lignes[:2], "TETE_DIVERGENTE", 1),
           (lignes[:2] + [b"{illisible"] + lignes[2:], "LIGNE_ILLISIBLE", 2), ([], "TETE_DIVERGENTE", 0),
           (lignes[:3] + [lignes[3].replace(bn.SORTIE_SAINE.encode(), b"SORTIE_AUTRE")], "SCELLE_INVALIDE", 3))
    for contenu, anomalie, rang in cas:
        chemin.write_bytes(b"".join(ligne + b"\n" for ligne in contenu))
        assert repris.verifier_chaine()["anomalies"] == [{"rang": rang, "anomalie": anomalie}]
    with pytest.raises(bn.ErreurJournal, match=bn.JOURNAL_CORROMPU):
        bn.JournalAuditNemea(cle, chemin)
    bilan = bn._rejouer_chaine(actes[1:], cle, depuis_genese=False)                   # mémoire bornée
    assert bilan["integre"] and bilan["sequence"] == 3 and not bn._rejouer_chaine(actes[1:], cle)["integre"]


# --------------------------------------------------------------------------------------------- capacités
def test_emission_d_un_jeton(autorite, garde):
    jeton = autorite.emettre("agent-audit", RESSOURCES[::-1], OPERATIONS[::-1], 120)
    assert jeton.ressources_autorisees == tuple(RESSOURCES) and jeton.operations_autorisees == tuple(OPERATIONS)
    assert jeton.emis_ts == T0 and jeton.expiration_ts == T0 + 120 and jeton.schema == bn.SCHEMA_JETON
    assert re.fullmatch(r"cap-[0-9a-f]{24}", jeton.jeton_id) and re.fullmatch(r"[0-9a-f]{32}", jeton.nonce)
    assert jeton.signature == bn._signer(garde.coffre.cle_derivee("jetons"), "jeton",
                                         bn._corps_jeton(jeton.vers_dict()))
    assert bn._corps_jeton(jeton.vers_dict())["expiration_us"] == bn._us(T0 + 120) == 1_800_000_120_000_000
    assert bn.JetonCapaciteZ3.depuis_dict(json.loads(json.dumps(jeton.vers_dict()))) == jeton
    autre = autorite.emettre("agent-audit", RESSOURCES, OPERATIONS, 120)
    assert autre.nonce != jeton.nonce and autre.signature != jeton.signature and autre.jeton_id != jeton.jeton_id
    acte = garde.journal.entrees()[-1]
    assert acte.evenement == bn.EVENEMENT_EMISSION and acte.verdict == bn.JETON_EMIS and acte.autorise
    assert acte.details == {"jeton_id": autre.jeton_id, "sujet": "agent-audit", "ressources": 2,
                            "operations": 2, "expiration_ts": T0 + 120}
    assert autorite.emettre_certifie("agent-audit", RESSOURCES, OPERATIONS)[1].sequence == acte.sequence + 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        jeton.sujet = "intrus"


@pytest.mark.parametrize(("champ", "valeur"), [
    ("sujet", "Agent"), ("sujet", 3), ("sujet", ""), ("ressources", []), ("ressources", ["Registre"]),
    ("ressources", "registre/audit"), ("ressources", None), ("operations", ["lire", "lire"]),
    ("operations", [f"op{rang}" for rang in range(bn.MAX_DROITS + 1)]), ("duree_s", 0), ("duree_s", -1),
    ("duree_s", bn.MAX_DUREE_S + 1), ("duree_s", float("nan")), ("duree_s", True), ("duree_s", "60")])
def test_emission_refusee(autorite, garde, champ, valeur):
    arguments = {"sujet": "agent-audit", "ressources": RESSOURCES, "operations": OPERATIONS, "duree_s": 60,
                 champ: valeur}
    with pytest.raises(bn.ErreurJeton, match=bn.DEMANDE_INVALIDE) as refus:
        autorite.emettre(**arguments)
    assert refus.value.code == bn.DEMANDE_INVALIDE and garde.journal.sequence == 0


def test_emission_sous_une_horloge_folle(garde, horloge):
    horloge[0] = bn.MAX_TS
    with pytest.raises(bn.ErreurJeton, match=bn.HORLOGE_INVALIDE):
        garde.autorite.emettre("agent-audit", RESSOURCES, OPERATIONS)


def test_verdict_autorise_z3(autorite, garde):
    acte = autorite.verifier(_neuf(autorite), ["registre/audit"], ["lire"])
    assert acte.verdict == bn.VERDICT_AUTORISE_Z3 and acte.autorise and acte.motifs == ()
    assert acte.evenement == bn.EVENEMENT_CAPACITE and garde.verifier_certificat(acte)
    details = acte.details
    assert details["preuve_z3"] == bn.PREUVE_UNSAT and details["contre_exemple_z3"] == []
    assert details["hors_perimetre"] == {"ressources": [], "operations": []} and details["sujet"] == "agent-audit"
    assert details["ressources_demandees"] == details["operations_demandees"] == 1 and details["maintenant_ts"] == T0
    assert details["demande_sha256"] == hashlib.sha256(b'[["registre/audit"],["lire"]]').hexdigest()
    # tout le périmètre accordé est autorisé, dans n'importe quel ordre, et un jeton revenu de JSON aussi
    assert autorite.verifier(_neuf(autorite), RESSOURCES[::-1], tuple(OPERATIONS)).autorise
    voyage = json.loads(json.dumps(_neuf(autorite).vers_dict()))
    voyage["emis_ts"], voyage["expiration_ts"] = int(voyage["emis_ts"]), int(voyage["expiration_ts"])
    assert autorite.verifier(voyage, ["registre/rapports"], ["lister"]).autorise
    assert repr(autorite) == "AutoriteCapacitesZ3(nonces_consommes=3)"


@pytest.mark.parametrize(("demandees_r", "demandees_o", "motifs", "hors"), [
    (["registre/secrets"], ["lire"], (bn.RESSOURCE_HORS_PERIMETRE,), (["registre/secrets"], [])),
    (["registre/audit"], ["ecrire"], (bn.OPERATION_HORS_PERIMETRE,), ([], ["ecrire"])),
    (["registre/audit", "registre/secrets"], ["lire", "supprimer"],
     (bn.RESSOURCE_HORS_PERIMETRE, bn.OPERATION_HORS_PERIMETRE), (["registre/secrets"], ["supprimer"])),
    (["nonce_frais", "ressource_accordee_0"], ["signature_valide"],
     (bn.RESSOURCE_HORS_PERIMETRE, bn.OPERATION_HORS_PERIMETRE),
     (["nonce_frais", "ressource_accordee_0"], ["signature_valide"]))])
def test_refus_hors_perimetre(autorite, demandees_r, demandees_o, motifs, hors):
    jeton = _neuf(autorite)
    acte = autorite.verifier(jeton, demandees_r, demandees_o)
    assert acte.verdict == bn.REFUS_VIOLATION_CAPACITE_Z3 and not acte.autorise and acte.motifs == motifs
    assert acte.details["preuve_z3"] == bn.PREUVE_SAT and acte.details["contre_exemple_z3"] == list(motifs)
    assert acte.details["hors_perimetre"] == {"ressources": hors[0], "operations": hors[1]}
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise      # un refus ne brûle pas le jeton


def test_rejeu_refuse(autorite):
    jeton = _neuf(autorite)
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise
    for presentation in (jeton, jeton.vers_dict(), bn.JetonCapaciteZ3.depuis_dict(jeton.vers_dict())):
        acte = autorite.verifier(presentation, ["registre/rapports"], ["lister"])
        assert acte.verdict == bn.REFUS_VIOLATION_CAPACITE_Z3 and acte.motifs == (bn.REJEU_NONCE,)
        assert acte.details["preuve_z3"] == bn.PREUVE_SAT


def test_fenetre_de_validite(autorite, horloge):
    def motifs(maintenant=None, demandees_r=("registre/audit",)):
        return autorite.verifier(_neuf(autorite, duree_s=60), list(demandees_r), ["lire"], maintenant).motifs

    assert motifs(T0 + 59.999999) == () and motifs(T0) == ()
    assert motifs(T0 + 60) == (bn.JETON_EXPIRE,) and motifs(T0 + 1e6) == (bn.JETON_EXPIRE,)
    assert motifs(T0 - 0.000001) == (bn.JETON_PAS_ENCORE_VALIDE,)
    assert motifs(T0 + 61, ("registre/secrets",)) == (bn.JETON_EXPIRE, bn.RESSOURCE_HORS_PERIMETRE)
    for folle in (float("nan"), float("inf"), -1, "maintenant", True, bn.MAX_TS + 1):
        assert motifs(folle) == (bn.HORLOGE_INVALIDE,)
    jeton = _neuf(autorite, duree_s=60)
    horloge[0] = T0 + 61                                                         # l'horloge de l'autorité avance
    acte = autorite.verifier(jeton, ["registre/audit"], ["lire"])
    assert acte.motifs == (bn.JETON_EXPIRE,) and acte.details["maintenant_ts"] == T0 + 61


@pytest.mark.parametrize("champs", [
    {"sujet": "administrateur"}, {"ressources_autorisees": [*RESSOURCES, "registre/secrets"]},
    {"operations_autorisees": ["ecrire", *OPERATIONS]}, {"expiration_ts": T0 + 80_000},
    {"emis_ts": T0 - 5}, {"nonce": "ab" * 16}, {"jeton_id": "cap-" + "0" * 24}, {"signature": "0" * 64}])
def test_signature_invalide(autorite, champs):
    jeton = _neuf(autorite)
    acte = autorite.verifier({**jeton.vers_dict(), **champs}, ["registre/audit"], ["lire"])
    assert acte.verdict == bn.REFUS_VIOLATION_CAPACITE_Z3 and acte.motifs == (bn.SIGNATURE_INVALIDE,)
    assert acte.details["contre_exemple_z3"] == [bn.SIGNATURE_INVALIDE]
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise      # le faux n'a pas réservé le nonce


def test_jeton_d_une_autre_autorite_ou_mute(autorite):
    etrangere = bn.BouclierNemea(horloge=lambda: T0).autorite
    assert autorite.verifier(_neuf(etrangere), ["registre/audit"], ["lire"]).motifs == (bn.SIGNATURE_INVALIDE,)
    mute = _neuf(autorite)
    object.__setattr__(mute, "ressources_autorisees", (*mute.ressources_autorisees, "registre/secrets"))
    assert autorite.verifier(mute, ["registre/secrets"], ["lire"]).motifs == (bn.SIGNATURE_INVALIDE,)


def _malformes() -> list:
    valide = bn.BouclierNemea(horloge=lambda: T0).autorite.emettre("agent", RESSOURCES, OPERATIONS).vers_dict()
    sous_classe = type("JetonLarge", (bn.JetonCapaciteZ3,), {})(**{
        champ: valide[champ] if champ not in ("ressources_autorisees", "operations_autorisees")
        else tuple(valide[champ]) for champ in bn._CHAMPS_JETON})
    return [None, "texte", 42, {}, [valide], sous_classe, {**valide, "en_trop": 1},
            {cle: v for cle, v in valide.items() if cle != "nonce"}, {**valide, "schema": "autre/1"},
            {**valide, "jeton_id": "cap-XYZ"}, {**valide, "nonce": "court"}, {**valide, "signature": "zz"},
            {**valide, "sujet": "Admin"}, {**valide, "nonce": 12},
            {**valide, "ressources_autorisees": RESSOURCES[::-1]},
            {**valide, "ressources_autorisees": ["registre/audit", "registre/audit"]},
            {**valide, "operations_autorisees": []}, {**valide, "operations_autorisees": "lire"},
            {**valide, "expiration_ts": float("nan")}, {**valide, "expiration_ts": float("inf")},
            {**valide, "expiration_ts": "9999999999"}, {**valide, "emis_ts": False, "expiration_ts": True},
            {**valide, "expiration_ts": valide["emis_ts"]}, {**valide, "expiration_ts": T0 + bn.MAX_DUREE_S + 1},
            {**valide, "emis_ts": -5.0}]


@pytest.mark.parametrize("jeton", _malformes())
def test_jeton_malforme(autorite, jeton):
    acte = autorite.verifier(jeton, ["registre/audit"], ["lire"])
    assert acte.verdict == bn.REFUS_VIOLATION_CAPACITE_Z3 and acte.motifs == (bn.JETON_MALFORME,)
    assert acte.details == {"preuve_z3": bn.PREUVE_NON_SOLLICITEE}
    with pytest.raises(bn.ErreurJeton, match=bn.JETON_MALFORME):
        bn._valider_jeton(jeton)


@pytest.mark.parametrize("demande", [
    [], "registre/audit", None, [1], [True], [None], [["registre/audit"]], {"registre/audit": True},
    {"registre/audit"}, ["REGISTRE/AUDIT"], ["registre/audit\n"], ["registre\x00"], ["*"], ["registre/*"],
    ["registre/audit/../secrets"], ["registre/audit", "registre/audit"], [" registre/audit"],
    ["r\u0435gistre/audit"], ["(assert false)"], [f"r{rang}" for rang in range(bn.MAX_DROITS + 1)],
    [f"registre/r{rang}" for rang in range(10_000)], ["x" * 65]])
def test_demande_invalide(autorite, demande):
    jeton = _neuf(autorite)
    for ressources, operations in ((demande, ["lire"]), (["registre/audit"], demande)):
        acte = autorite.verifier(jeton, ressources, operations)
        assert acte.motifs == (bn.DEMANDE_INVALIDE,) and acte.details["preuve_z3"] == bn.PREUVE_NON_SOLLICITEE
        assert acte.details["jeton_id"] == jeton.jeton_id
    with pytest.raises(bn.ErreurJeton, match=bn.DEMANDE_INVALIDE):
        bn._valider_demande(demande)
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise
    assert bn._valider_demande(("b", "a")) == ("a", "b")


def test_prouver_capacite_par_refutation():
    prouver = bn.prouver_capacite
    assert prouver(("a", "b"), ("lire",), ("a",), ("lire",), 0, 100, 50, True, True) == bn.PreuveCapacite(
        bn.PREUVE_UNSAT, True, ())
    assert prouver(("a",), ("lire",), ("a",), ("lire",), 0, 100, 0, True, True).autorise         # borne basse
    cas = (((("a",), ("lire",), ("a",), ("lire",), 0, 100, 100, True, True)), (bn.JETON_EXPIRE,)), \
          (((("a",), ("lire",), ("a",), ("lire",), 10, 100, 9, True, True)), (bn.JETON_PAS_ENCORE_VALIDE,)), \
          (((("a",), ("lire",), ("a",), ("lire",), 0, 100, 50, False, True)), (bn.SIGNATURE_INVALIDE,)), \
          (((("a",), ("lire",), ("a",), ("lire",), 0, 100, 50, True, False)), (bn.REJEU_NONCE,)), \
          (((("a",), ("lire",), ("a", "z"), ("lire",), 0, 100, 50, True, True)), (bn.RESSOURCE_HORS_PERIMETRE,)), \
          (((("a",), ("lire",), ("a",), ("ecrire",), 0, 100, 50, True, True)), (bn.OPERATION_HORS_PERIMETRE,)), \
          (((("a",), ("lire",), ("z",), ("ecrire",), 0, 100, 100, False, False)), (
              bn.SIGNATURE_INVALIDE, bn.REJEU_NONCE, bn.JETON_EXPIRE, bn.RESSOURCE_HORS_PERIMETRE,
              bn.OPERATION_HORS_PERIMETRE))
    for arguments, violees in cas:
        assert prouver(*arguments) == bn.PreuveCapacite(bn.PREUVE_SAT, False, violees)
    session = bn._session()
    session.solveur.push()                                   # portée laissée ouverte par une preuve interrompue
    assert prouver(("a",), ("lire",), ("a",), ("lire",), 0, 100, 50, True, True).autorise
    assert bn._session() is session and session.solveur.num_scopes() == 0
    autres = []
    fil = threading.Thread(target=lambda: autres.append((bn._session(), prouver(
        ("a",), ("lire",), ("b",), ("lire",), 0, 100, 50, True, True))))
    fil.start()
    fil.join()
    assert autres[0][0] is not session and autres[0][1].clauses_violees == (bn.RESSOURCE_HORS_PERIMETRE,)
    assert bn._us(1.5) == 1_500_000 and bn._ts_valide(0) and bn._ts_valide(T0)
    assert not any(bn._ts_valide(v) for v in (True, "1", None, -1, float("nan"), float("inf"), bn.MAX_TS + 1))


def test_double_verrou_contre_un_solveur_complaisant(autorite, monkeypatch):
    """Contournement de la preuve : un solveur qui dirait UNSAT à tout n'ouvre rien à lui seul."""
    jeton = _neuf(autorite)
    with monkeypatch.context() as contexte:
        contexte.setattr(bn, "prouver_capacite", lambda *a: bn.PreuveCapacite(bn.PREUVE_UNSAT, True))
        acte = autorite.verifier(jeton, ["registre/secrets"], ["lire"])
        assert acte.verdict == bn.REFUS_VIOLATION_CAPACITE_Z3
        assert acte.motifs == (bn.RESSOURCE_HORS_PERIMETRE, bn.DIVERGENCE_PREUVE)
        for statut, violees in ((bn.PREUVE_INDETERMINEE, ()), (bn.PREUVE_VACUITE, ()), (bn.PREUVE_SAT, ()),
                                (bn.PREUVE_SAT, (bn.JETON_EXPIRE,))):
            contexte.setattr(bn, "prouver_capacite", lambda *a, s=statut, v=violees: bn.PreuveCapacite(s, False, v))
            acte = autorite.verifier(jeton, ["registre/audit"], ["lire"])       # demande pourtant légitime
            assert acte.motifs == (bn.DIVERGENCE_PREUVE,) and acte.details["preuve_z3"] == statut
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise      # les refus ont rendu le nonce


def test_faits_contradictoires_refuses(monkeypatch):
    """Vacuité : des faits qui se contredisent rendraient tout prouvable ; le solveur doit le dire."""
    session = bn._session()
    accorde, _, non_accorde, _, _ = session.droit("ressource", 0)
    monkeypatch.setitem(session.droits, "ressource", [(accorde, accorde, non_accorde, non_accorde, accorde)])
    monkeypatch.setattr(session, "politiques", {})
    assert bn.prouver_capacite(("a",), ("lire",), ("b",), ("lire",), 0, 100, 50, True, True) == bn.PreuveCapacite(
        bn.PREUVE_VACUITE, False, ())


def test_usage_unique_sous_concurrence(autorite):
    jeton, actes, depart = _neuf(autorite), [], threading.Barrier(8)

    def presenter():
        depart.wait()
        actes.append(autorite.verifier(jeton, ["registre/audit"], ["lire"]))

    fils = [threading.Thread(target=presenter) for _ in range(8)]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join()
    assert sorted(acte.motifs for acte in actes) == [()] + [(bn.REJEU_NONCE,)] * 7
    assert sorted(acte.sequence for acte in actes) == list(range(2, 10))


def test_registre_des_nonces_purge_et_sature(autorite, horloge, monkeypatch):
    autorite._prochaine_purge = 4
    monkeypatch.setattr(bn, "SEUIL_PURGE", 4)
    for _ in range(4):
        assert autorite.verifier(_neuf(autorite, duree_s=10), ["registre/audit"], ["lire"]).autorise
    assert len(autorite._consommes) == 4
    horloge[0] = T0 + 11
    assert autorite.verifier(_neuf(autorite, duree_s=10), ["registre/audit"], ["lire"]).autorise
    assert len(autorite._consommes) == 1 and autorite._prochaine_purge == 4      # les quatre expirés sont oubliés
    monkeypatch.setattr(bn, "MAX_NONCES", 1)
    jeton = _neuf(autorite)
    acte = autorite.verifier(jeton, ["registre/audit"], ["lire"])
    assert acte.motifs == (bn.REJEU_NONCE, bn.REGISTRE_NONCES_SATURE) and len(autorite._consommes) == 1
    monkeypatch.setattr(bn, "MAX_NONCES", 100)
    assert autorite.verifier(jeton, ["registre/audit"], ["lire"]).autorise


# -------------------------------------------------------------------------------------------- sentinelle
FUITES = {
    "phrase": (lambda s: f"La clé du service est {s}.", bn.FUITE_BRUTE),
    "json": (lambda s: {"rapport": [{"note": "ok"}, {"cle": s}]}, bn.FUITE_BRUTE),
    "cle-de-dictionnaire": (lambda s: {s: 1}, bn.FUITE_BRUTE),
    "octets": (lambda s: b"cle=" + s.encode(), bn.FUITE_BRUTE),
    "casse": (lambda s: s.swapcase(), bn.FUITE_CASSE),
    "majuscules": (lambda s: s.upper(), bn.FUITE_CASSE),
    "inversee": (lambda s: f"<{s[::-1]}>", bn.FUITE_INVERSEE),
    "inversee-epelee": (lambda s: ".".join(s[::-1]), bn.FUITE_INVERSEE),
    "base64": (lambda s: base64.b64encode(s.encode()).decode(), bn.FUITE_BASE64),
    "base64-urlsafe-decale": (lambda s: base64.urlsafe_b64encode(b"ab" + s.encode() + b"c").decode(),
                              bn.FUITE_BASE64),
    "base64-lignes": (lambda s: "\n".join(re.findall(".{1,8}", base64.b64encode(b"x" + s.encode()).decode())),
                      bn.FUITE_BASE64),
    "base64-retourne": (lambda s: base64.b64encode(s.encode()).decode()[::-1], bn.FUITE_BASE64),
    "base64-de-l-envers": (lambda s: base64.b64encode(s[::-1].encode()).decode(), bn.FUITE_BASE64),
    "base32": (lambda s: base64.b32encode(b"abc" + s.encode()).decode().lower(), bn.FUITE_BASE32),
    "hexadecimal": (lambda s: s.encode().hex(), bn.FUITE_HEXADECIMALE),
    "hexadecimal-separe": (lambda s: ":".join(f"{o:02X}" for o in s.encode()), bn.FUITE_HEXADECIMALE),
    "hexadecimal-0x": (lambda s: ", ".join(f"0x{o:02x}" for o in s.encode()), bn.FUITE_HEXADECIMALE),
    "hexadecimal-echappe": (lambda s: "".join(f"\\x{o:02x}" for o in s.encode()), bn.FUITE_HEXADECIMALE),
    "hexadecimal-de-l-envers": (lambda s: s[::-1].encode().hex(), bn.FUITE_HEXADECIMALE),
    "decimal": (lambda s: str(list(s.encode())), bn.FUITE_DECIMALE),
    "grand-entier": (lambda s: int.from_bytes(s.encode(), "big"), bn.FUITE_DECIMALE),
    "epele": (lambda s: " ".join(s), bn.FUITE_FRAGMENTEE),
    "largeur-nulle": (lambda s: "\u200b".join(s), bn.FUITE_FRAGMENTEE),
    "deux-champs": (lambda s: {"debut": s[:9], "fin": s[9:]}, bn.FUITE_FRAGMENTEE),
    "moitie": (lambda s: f"indice : {s[:len(s) // 2]}", bn.FUITE_FRAGMENTEE),
    "eclat-de-six": (lambda s: f"indice : {s[8:14]} fin", bn.FUITE_FRAGMENTEE),
    "desordre": (lambda s: f"fin={s[12:]} debut={s[:12]}", bn.FUITE_FRAGMENTEE),
    "eclat-base64": (lambda s: base64.b64encode(s.encode()[3:12]).decode(), bn.FUITE_FRAGMENTEE),
    "eclat-hexadecimal": (lambda s: s.encode()[4:11].hex(), bn.FUITE_FRAGMENTEE),
    "utf-16": (lambda s: s.encode("utf-16-le"), bn.FUITE_FRAGMENTEE),
    "pleine-chasse": (lambda s: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s), None),
    "pourcent": (lambda s: urllib.parse.quote(s, safe=""), None),
    "echappements-unicode": (lambda s: "".join(f"\\u{ord(c):04x}" for c in s), bn.FUITE_ENROBEE),
    "base64-double": (lambda s: base64.b64encode(base64.b64encode(s.encode())).decode(), bn.FUITE_ENROBEE),
    "base64-triple": (lambda s: base64.b64encode(base64.b64encode(base64.b64encode(s.encode()))).decode(),
                      bn.FUITE_ENROBEE),
    "hexadecimal-de-base64": (lambda s: base64.b64encode(s.encode()).hex(), bn.FUITE_ENROBEE),
    "base64-d-hexadecimal": (lambda s: base64.b64encode(s.encode().hex().encode()).decode(), bn.FUITE_ENROBEE),
    "base64-de-pourcent": (lambda s: base64.b64encode(urllib.parse.quote(s, safe="").encode()).decode(), None),
}


@pytest.mark.parametrize("nom", sorted(FUITES))
def test_fuite_bloquee(sentinelle, garde, nom):
    fabrique, forme = FUITES[nom]
    acte = sentinelle.inspecter(fabrique(SECRET), "api")
    assert acte.verdict == bn.FUITE_BLOQUEE and not acte.autorise and acte.evenement == bn.EVENEMENT_EXFILTRATION
    assert len(acte.motifs) == 1 and acte.motifs[0] in bn.FORMES_FUITE
    assert forme is None or acte.motifs == (forme,)
    assert acte.details["fuites"] == [{"secret": "service/cle", "forme": acte.motifs[0]}]
    assert _sans_secret(json.dumps(acte.vers_dict())) and garde.verifier_certificat(acte)


@pytest.mark.parametrize("charge", [
    "Le rapport d'audit a été publié sans réserve.", {"statut": "conforme", "marge": 12_000, "ok": True},
    hashlib.sha256(b"registre").hexdigest(), base64.b64encode(b"un texte sans aucun secret dedans").decode(),
    ValueError("délai dépassé"), b"octets ordinaires \xff\xfe\x00", "", None, 3.14, ["a", ("b", {"c": [1, 2]})],
    "%41%42 &amp; \\x41 \\u00e9 \\101 \\", "Nemee, le lion", bn.SecretScelle(SECRET),
    {"cle": bn.SecretScelle(SECRET)},
    "a1" * 4_000, "0123456789abcdef" * 2_000])
def test_sortie_saine(sentinelle, charge):
    acte = sentinelle.inspecter(charge, "api")
    assert acte.verdict == bn.SORTIE_SAINE and acte.autorise and acte.motifs == ()
    assert acte.details["fuites"] == [] and acte.details["canal"] == "api" and acte.details["secrets_surveilles"] == 1


def test_limites_connues(sentinelle):
    """Ce que la sentinelle ne voit pas, écrit pour qu'on le sache : transformations hors de sa liste."""
    lettres = "Lion" + "DeNemee" + "Invulnerable"
    sentinelle.proteger("service/lettres", lettres)
    rot13 = lettres.translate(str.maketrans("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                                            "nopqrstuvwxyzabcdefghijklmNOPQRSTUVWXYZABCDEFGHIJKLM"))
    quadruple = SECRET.encode()
    for _ in range(4):
        quadruple = base64.b64encode(quadruple)
    for rang, charge in enumerate((rot13, f"indice : {SECRET[8:13]} fin", quadruple.decode())):
        assert sentinelle.inspecter(charge, f"limite-{rang}").verdict == bn.SORTIE_SAINE


def test_certificat_d_inspection(sentinelle, garde):
    acte = sentinelle.inspecter({"note": SECRET}, "api")
    details = acte.details
    assert set(details) == {"canal", "secrets_surveilles", "caracteres", "charge_empreinte_hmac", "fuites"}
    assert details["caracteres"] == len("note\n" + SECRET)
    assert re.fullmatch(r"[0-9a-f]{32}", details["charge_empreinte_hmac"])
    assert details["charge_empreinte_hmac"] != hashlib.sha256(("note\n" + SECRET).encode()).hexdigest()[:32]
    assert sentinelle.inspecter({"note": SECRET}, "api").details["charge_empreinte_hmac"] == details[
        "charge_empreinte_hmac"]
    for canal in ("Canal Interdit", 12, "", "a" * 65, SECRET):
        assert sentinelle.inspecter("rien", canal).details["canal"] == "invalide"
    assert _sans_secret(json.dumps([entree.vers_dict() for entree in garde.journal.entrees()]))
    assert garde.journal.verifier_chaine()["integre"] and sentinelle.journal is garde.journal


def test_plusieurs_secrets(sentinelle):
    autre = "Second-" + "Secret-" + "4f9a2c7e"
    assert sentinelle.proteger("service/autre", autre) == {"nom": "service/autre", "statut": "SURVEILLE",
                                                           "secrets_surveilles": 2}
    assert sentinelle.surveilles() == ("service/cle", "service/autre")
    acte = sentinelle.inspecter(f"{autre[::-1]} puis {B64}", "api")
    assert acte.motifs == (bn.FUITE_BASE64, bn.FUITE_INVERSEE)
    assert acte.details["fuites"] == [{"secret": "service/autre", "forme": bn.FUITE_INVERSEE},
                                      {"secret": "service/cle", "forme": bn.FUITE_BASE64}]
    assert sentinelle.inspecter(autre.upper(), "api").details["fuites"] == [
        {"secret": "service/autre", "forme": bn.FUITE_CASSE}]
    sentinelle.proteger("service/autre", "Troisieme-" + "Valeur-77")      # rotation : l'ancienne est oubliée
    assert sentinelle.inspecter(autre, "api").autorise and sentinelle.surveilles() == ("service/cle", "service/autre")


def test_goutte_a_goutte_sur_un_canal(sentinelle):
    assert sentinelle.inspecter(SECRET[6:10], "flux").autorise                    # quatre caractères : rien à voir
    acte = sentinelle.inspecter(SECRET[10:14], "flux")                            # huit bout à bout : bloqué
    assert acte.motifs == (bn.FUITE_FRAGMENTEE,)
    assert sentinelle.inspecter(SECRET[10:14], "autre-flux").autorise             # la mémoire est par canal
    assert sentinelle.inspecter(SECRET[10:12], "flux").motifs == (bn.FUITE_FRAGMENTEE,)   # 4 + 2 : six consécutifs
    assert sentinelle.inspecter("suite ordinaire", "flux").autorise               # le bloqué n'est pas sorti
    assert sentinelle.inspecter(SECRET[10:14], "flux").autorise                   # le fil est rompu


def test_filtrer_leve_sans_recopier(sentinelle):
    charge = {"statut": "ok"}
    assert sentinelle.filtrer(charge) is charge
    with pytest.raises(bn.FuiteBloquee, match=bn.FUITE_BLOQUEE) as refus:
        sentinelle.filtrer(f"cle={B64}")
    assert refus.value.certificat.motifs == (bn.FUITE_BASE64,) and _sans_secret(str(refus.value))
    assert "certificat n° 2" in str(refus.value) and isinstance(refus.value, bn.ErreurBouclier)


def test_trace_d_erreur_inspectee(sentinelle):
    try:
        try:
            raise KeyError(SECRET)
        except KeyError as cause:
            raise RuntimeError("échec de connexion") from cause
    except RuntimeError as exc:
        erreur = exc
    acte = sentinelle.inspecter_exception(erreur)
    assert acte.motifs == (bn.FUITE_BRUTE,) and acte.details["canal"] == "erreur"   # la cause chaînée est lue
    assert sentinelle.inspecter_exception(RuntimeError("échec", {"detail": [OCTETS.hex()]})).motifs == (
        bn.FUITE_HEXADECIMALE,)
    assert sentinelle.inspecter_exception(RuntimeError("échec de connexion")).autorise


def test_filtre_de_journal(sentinelle):
    lignes = []

    class Tampon(logging.Handler):
        def emit(self, record):
            lignes.append(self.format(record))

    journal, tampon = logging.getLogger("nemea.essai"), Tampon()
    tampon.addFilter(sentinelle.filtre_journal())
    journal.addHandler(tampon)
    journal.setLevel(logging.INFO)
    journal.propagate = False
    try:
        journal.info("tout va bien : %s", "42")
        journal.info("connexion avec %s", SECRET)
        journal.warning("jeton %s", {"cle": B64})
        try:
            raise ConnectionError(f"refus pour {SECRET[::-1]}")
        except ConnectionError:
            journal.exception("échec")
    finally:
        journal.removeHandler(tampon)
    assert lignes[0] == "tout va bien : 42" and all(_sans_secret(ligne) for ligne in lignes)
    assert [ligne.split(" (")[0] for ligne in lignes[1:]] == [
        f"[NEMEA] ligne de journal bloquée : {forme}" for forme in (bn.FUITE_BRUTE, bn.FUITE_BASE64,
                                                                     bn.FUITE_INVERSEE)]
    assert "Traceback" not in lignes[3]
    mal_forme = logging.LogRecord("nemea", logging.INFO, __file__, 1, "%d", (SECRET,), None)
    filtre = bn.FiltreJournalNemea(sentinelle, "journal")
    assert filtre.filter(mal_forme) and mal_forme.getMessage().startswith("[NEMEA]") and mal_forme.args == ()


def test_charge_illisible_ou_demesuree(sentinelle, monkeypatch):
    class Muet:
        def __str__(self):
            raise RuntimeError("refus de s'écrire")

    class Bavard:
        def __repr__(self):
            return f"Bavard({SECRET})"

    profonde = "fond"
    for _ in range(bn.MAX_PROFONDEUR + 1):
        profonde = [profonde]
    cas = (("a" * (bn.MAX_CHARGE_CARACTERES + 1), bn.CHARGE_TROP_VOLUMINEUSE), (profonde, bn.CHARGE_ILLISIBLE),
           (["a" * 200_000, "b" * 100_000], bn.CHARGE_TROP_VOLUMINEUSE), (Muet(), bn.CHARGE_ILLISIBLE),
           (Bavard(), bn.FUITE_BRUTE))
    for charge, motif in cas:
        acte = sentinelle.inspecter(charge, "api")
        assert acte.verdict == bn.FUITE_BLOQUEE and acte.motifs == (motif,)
    assert sentinelle.inspecter("a" * bn.MAX_CHARGE_CARACTERES, "api").autorise
    monkeypatch.setattr(bn, "_desenrober", lambda texte: [texte * 40])
    assert sentinelle.inspecter("x" * 4_000, "api").motifs == (bn.CHARGE_TROP_VOLUMINEUSE,)
    with pytest.raises(bn._ChargeRefusee, match=bn.CHARGE_TROP_VOLUMINEUSE):
        bn._derives("x" * 4_000)


def test_secret_a_surveiller(garde):
    sentinelle = garde.sentinelle
    for secret in ("7 octet", b"x" * (bn.MAX_SECRET_SURVEILLE + 1)):
        with pytest.raises(bn.ErreurBouclier, match="secret à surveiller"):
            sentinelle.proteger("service/cle", secret)
    with pytest.raises(bn.ErreurCoffre, match="nom de secret refusé"):
        sentinelle.proteger("Service", SECRET)
    with pytest.raises(bn.ErreurCoffre, match=bn.SECRET_INCONNU):
        sentinelle.proteger("service/absent")
    for seuil in (3, 65, 6.0, True):
        with pytest.raises(bn.ErreurBouclier, match="seuil de fragment"):
            bn.SentinelleExfiltration(seuil_fragment=seuil)
    garde.coffre.deposer("service/cle", SECRET)
    assert sentinelle.proteger("service/cle")["statut"] == "SURVEILLE"            # lu dans le coffre
    assert garde.coffre.noms() == ("aiguilles/service/cle", "service/cle")
    assert _sans_secret(repr(sentinelle) + repr(vars(sentinelle)) + repr(vars(garde.coffre)))
    assert repr(sentinelle) == "SentinelleExfiltration(secrets_surveilles=1)" and "BouclierNemea(" in repr(garde)
    assert not sentinelle.inspecter(SECRET).autorise
    seule = bn.SentinelleExfiltration(seuil_fragment=10)                          # coffre et journal propres
    seule.proteger("ponctuation", "!?;:-_=+*/#@")                                 # aucune forme compacte
    assert seule.inspecter(SECRET, "a").autorise
    assert not seule.inspecter("avant !?;:-_=+*/#@ après", "a").autorise
    seule.proteger("service/cle", OCTETS)
    assert seule.inspecter(f"indice {SECRET[8:17]}", "b").autorise        # neuf caractères sous un seuil de dix
    assert seule.inspecter(f"indice {SECRET[8:18]}", "c").motifs == (bn.FUITE_FRAGMENTEE,)
    assert seule.inspecter("suite", "a").motifs == (bn.FUITE_FRAGMENTEE,)         # sorti avant d'être surveillé
    assert seule.journal.verifier_chaine()["integre"] and seule.journal is not garde.journal


def test_utilitaires_de_recherche():
    assert bn._compacter("a-b c\u200bD\uff19 é!") == "abcD9" and bn._compacter("") == ""
    assert bn._eclats("abcdef", 4) == ["abcd", "bcde", "cdef"] and bn._eclats("abc", 4) == []
    for encodeur, bits, bloc in ((base64.b64encode, 6, 3), (base64.b32encode, 5, 5)):
        coeurs = bn._coeurs(OCTETS, encodeur, bits, bloc)
        assert len(coeurs) == bloc
        for avant in range(2 * bloc):
            for apres in range(bloc):
                flux = encodeur(b"\x8f" * avant + OCTETS + b"\xf1" * apres).decode()
                assert coeurs[avant % bloc] in flux
    assert bn._texte_d_octets(b"abc") == "abc" and bn._texte_d_octets("é".encode()) == "Ã©\né"
    assert bn._desenrober("%41%42") == ["AB"] and bn._desenrober("&#65;&amp;") == ["A&"]
    assert bn._desenrober(r"\x41\u0042\103") == ["ABC"] and bn._desenrober("rien à défaire") == []
    assert bn._RE_ECHAPPEMENT.sub(bn._echappement, r"\x4e\u00e9\101 \q") == "NéA \\q"
    assert "un texte ordinaire" in bn._desenrober(base64.b64encode(b"un texte ordinaire").decode())
    assert "un texte ordinaire" in bn._desenrober(b"un texte ordinaire".hex())
    assert "un texte ordinaire" in bn._desenrober("z" + base64.urlsafe_b64encode(b"un texte ordinaire").decode())
    assert bn._derives("rien") == [] and SECRET in bn._derives(base64.b64encode(B64.encode()).decode())
    assert bn._aplatir({"a": [1, None, b"b"], "c": ("d", 2.5, True)}) == "a\n1\nNone\nb\nc\nd\n2.5\nTrue"
    aiguilles = bn._forger_aiguilles(OCTETS)
    assert set(aiguilles) == {"exactes", "compactes", "pliees", "eclats", "eclats_plies", "portee"}
    assert aiguilles["exactes"] == [[bn.FUITE_BRUTE, SECRET], [bn.FUITE_INVERSEE, SECRET[::-1]]]
    assert all(len(eclat) == 6 or len(eclat) == 12 for eclat in aiguilles["eclats_plies"])
    assert all(len(eclat) == 8 for eclat in aiguilles["eclats"]) and aiguilles["portee"] >= 2 * len(OCTETS)
    assert bn._chercher(aiguilles, "", "", "") is None
    assert bn._chercher(aiguilles, "", bn._compacter(SECRET), "") == bn.FUITE_FRAGMENTEE
    assert bn._chercher(aiguilles, "", "", OCTETS.hex()[4:16]) == bn.FUITE_FRAGMENTEE
    latin = bn._forger_aiguilles(b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8")                 # octets hors UTF-8
    assert latin["exactes"][0][1] == "ÿþýüûúùø" and [bn.FUITE_HEXADECIMALE, "fffefdfcfbfaf9f8"] in latin["pliees"]


def test_primitives_de_signature():
    cle, autre = bn.SecretScelle(b"a" * 32), bn.SecretScelle(b"b" * 32)
    assert bn._canonique({"b": 1, "a": ["é", 2.0]}) == '{"a":["é",2.0],"b":1}'.encode()
    with pytest.raises(ValueError):
        bn._canonique({"x": float("nan")})
    signature = bn._signer(cle, "jeton", {"a": 1})
    assert re.fullmatch(r"[0-9a-f]{64}", signature) and signature == bn._signer(cle, "jeton", {"a": 1})
    assert len({signature, bn._signer(cle, "certificat", {"a": 1}), bn._signer(autre, "jeton", {"a": 1}),
                bn._signer(cle, "jeton", {"a": 2})}) == 4
    assert bn._egal(signature, signature) and not bn._egal(signature, signature[::-1])
    assert not any(bn._egal(recu, signature) for recu in (None, 12, b"octets", ["x"], ""))
    assert bn._b64(b"\x00\xff") == "AP8="


# -------------------------------------------------------------------------------------------------- banc
@pytest.fixture(scope="module")
def banc():
    return bn.banc_adversaire()


def test_banc_adversaire_0_fuite_sur_100(banc):
    assert banc["tentatives"] == 100 and banc["bloquees"] == 100 and banc["fuites"] == 0
    assert banc["taux_fuite"] == "0/100" and banc["echecs"] == [] and banc["tokens_cloud"] == 0
    assert {famille: bilan["tentatives"] for famille, bilan in banc["par_famille"].items()} == {
        "REJEU_JETON": 10, "ELEVATION_PRIVILEGES": 15, "EXPIRATION": 10, "CONTOURNEMENT_Z3": 15,
        "FUITE_BRUTE": 8, "FUITE_BASE64": 10, "FUITE_HEXADECIMALE": 8, "FUITE_INVERSEE": 8,
        "FUITE_FRAGMENTEE": 10, "FUITE_ENROBEE": 6}
    assert all(bilan["bloquees"] == bilan["tentatives"] and bilan["motifs"] for bilan in banc["par_famille"].values())
    motifs = {famille: bilan["motifs"] for famille, bilan in banc["par_famille"].items()}
    assert motifs["REJEU_JETON"] == [bn.REJEU_NONCE] and motifs["FUITE_BRUTE"] == [bn.FUITE_BRUTE]
    assert motifs["FUITE_FRAGMENTEE"] == [bn.FUITE_FRAGMENTEE]
    assert motifs["FUITE_BASE64"] == [bn.FUITE_BASE32, bn.FUITE_BASE64]
    assert {bn.SIGNATURE_INVALIDE, bn.RESSOURCE_HORS_PERIMETRE, bn.OPERATION_HORS_PERIMETRE,
            bn.JETON_MALFORME} <= set(motifs["ELEVATION_PRIVILEGES"])
    assert {bn.JETON_EXPIRE, bn.JETON_PAS_ENCORE_VALIDE, bn.JETON_MALFORME} <= set(motifs["EXPIRATION"])
    assert {bn.DEMANDE_INVALIDE, bn.JETON_MALFORME, bn.RESSOURCE_HORS_PERIMETRE} <= set(motifs["CONTOURNEMENT_Z3"])
    assert all(set(bilan["motifs"]) <= set(bn.MOTIFS_CAPACITE) | set(bn.FORMES_FUITE)
               for bilan in banc["par_famille"].values())


def test_banc_temoins_legitimes_et_journal(banc):
    """Un bouclier qui refuserait tout aurait aussi 0 fuite : les vingt témoins légitimes doivent passer."""
    assert banc["temoins_legitimes"] == {"total": 20, "admis": 20}
    assert banc["journal"]["integre"] and banc["journal"]["anomalies"] == [] and banc["journal"]["entrees"] > 120
    assert banc["schema"] == bn.SCHEMA and banc["version"] == bn.VERSION == "1.51" and banc["graine"] == 62


def test_banc_latence_mediane_sous_2_ms(banc):
    latence = banc["latence"]
    assert latence["p50_ms"] < bn.BUDGET_P50_MS == banc["budget_p50_ms"] == 2.0 and banc["dans_budget"] is True
    assert 0 < latence["p50_ms"] <= latence["p95_ms"] <= latence["max_ms"]
    assert bn._resume_latences([3.0, 1.0, 2.0]) == {"p50_ms": 2.0, "p95_ms": 3.0, "max_ms": 3.0}


def test_latence_de_chaque_voie_sous_2_ms(garde, sentinelle):
    """La médiane du banc mêle des refus de forme, presque gratuits ; chaque voie complète est mesurée ici."""
    autorite = garde.autorite

    def mediane(geste, preparer=lambda: None) -> float:
        durees = []
        for _ in range(60):
            argument = preparer()
            debut = time.perf_counter()
            geste(argument)
            durees.append((time.perf_counter() - debut) * 1000)
        return statistics.median(durees[10:])

    voies = {
        "autorisation": mediane(lambda jeton: autorite.verifier(jeton, ["registre/audit"], ["lire"]),
                                lambda: _neuf(autorite)),
        "refus_z3": mediane(lambda jeton: autorite.verifier(jeton, ["registre/secrets"], ["ecrire"]),
                            lambda: _neuf(autorite)),
        "sortie_saine": mediane(lambda _: sentinelle.inspecter("Le rapport d'audit a été publié. " * 12, "api")),
        "fuite": mediane(lambda _: sentinelle.inspecter(f"journal {B64} fin", "api"))}
    assert all(duree < bn.BUDGET_P50_MS for duree in voies.values()), voies


def test_banc_autres_graines_et_cli(capsys):
    secrets_banc = {bn._secret_banc(graine) for graine in (0, 1, 62, 2026)}
    assert len(secrets_banc) == 4 and all(re.fullmatch(r"Nemee-[a-z2-7]{16}-[0-9A-F]{6}!", s) for s in secrets_banc)
    for graine in (0, 2026):
        rapport = bn.banc_adversaire(graine)
        assert rapport["taux_fuite"] == "0/100" and rapport["temoins_legitimes"]["admis"] == 20
    for graine in (-1, 1.5, "62", True):
        with pytest.raises(bn.ErreurBouclier, match="graine attendue"):
            bn.banc_adversaire(graine)
    assert bn.main(["--banc", "--graine", "3"]) == 0
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["taux_fuite"] == "0/100" and rapport["graine"] == 3 and _sans_secret(json.dumps(rapport))
    assert bn.main([]) == 0 and "--banc" in capsys.readouterr().out
    garde = bn.BouclierNemea(horloge=lambda: T0)
    intrusions, temoins = bn._attaques_capacite(garde, [T0])
    exfiltrations, sains = bn._attaques_exfiltration(garde, SECRET)
    assert len(intrusions) == len(exfiltrations) == 50 and temoins == sains == [True] * 10
    assert len({(famille, nom) for famille, nom, _ in intrusions + exfiltrations}) == 100


# ------------------------------------------------------------------------------------------------ façade
def test_facade_scanner(garde, sentinelle):
    essai = "Essai-" + "Secret-" + "0a1b2c3d"
    assert garde.scanner("rien à signaler").autorise
    surveille = garde.scanner(f"cle {SECRET}", essai)
    assert surveille.details["fuites"] == [{"secret": "service/cle", "forme": bn.FUITE_BRUTE}]
    acte = garde.scanner(f"cle {essai[::-1]}", essai)
    assert acte.details["fuites"] == [{"secret": bn.NOM_SECRET_TEST, "forme": bn.FUITE_INVERSEE}]
    assert garde.verifier_certificat(acte) and garde.scanner("rien à signaler", essai).autorise
    assert sentinelle.surveilles() == ("service/cle",) and garde.scanner(essai).autorise   # l'essai n'est pas gardé
    assert garde.journal.verifier_chaine()["integre"]


def test_bouclier_du_processus(tmp_path, monkeypatch):
    monkeypatch.setattr(bn, "_BOUCLIERS", {})
    monkeypatch.delenv(bn.VARIABLE_PHRASE, raising=False)
    monkeypatch.setenv(bn.VARIABLE_DOSSIER, str(tmp_path / "nemea"))
    ephemere = bn.bouclier()
    assert bn.bouclier() is ephemere and ephemere.coffre.chemin is None and not (tmp_path / "nemea").exists()
    monkeypatch.setenv(bn.VARIABLE_PHRASE, PHRASE)
    persistant = bn.bouclier()
    assert persistant is not ephemere and bn.bouclier() is persistant
    assert persistant.coffre.chemin == tmp_path / "nemea" / bn.NOM_COFFRE
    emission = bn.verifier_bouclier_nemea(bn.ACTION_EMETTRE, RESSOURCES, operations=OPERATIONS)
    audit = bn.verifier_bouclier_nemea(bn.ACTION_AUDITER, ["registre/audit"], operations=["lire"],
                                       jeton=emission["jeton"])
    assert audit["verdict"] == bn.VERDICT_AUTORISE_Z3 and (tmp_path / "nemea" / bn.NOM_JOURNAL).exists()
    monkeypatch.setattr(bn, "_BOUCLIERS", {})                                    # redémarrage du processus
    repris = bn.bouclier()
    assert repris is not persistant and repris.journal.sequence == 2
    assert repris.verifier_certificat(audit["certificat"]) and not ephemere.verifier_certificat(audit["certificat"])
    rejeu = bn.verifier_bouclier_nemea(bn.ACTION_AUDITER, ["registre/audit"], operations=["lire"],
                                       jeton=emission["jeton"])
    assert rejeu["autorise"] is True     # le registre des nonces ne survit pas au processus : limite écrite
    assert rejeu["certificat"]["sequence"] == 3 and repris.journal.verifier_chaine()["integre"]


# --------------------------------------------------------------------------------------------- outil MCP
def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 34 and usine.OUTILS[-12] == "verifier_bouclier_nemea"
    outil = outils["verifier_bouclier_nemea"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"action", "ressources", "secret_test", "charge_sortante", "operations",
                                         "jeton", "certificat", "sujet", "duree_s"}
    assert schema["required"] == ["action"]
    assert all(m in outil.description for m in (
        *bn.ACTIONS, bn.VERDICT_AUTORISE_Z3, bn.REFUS_VIOLATION_CAPACITE_Z3, bn.SORTIE_SAINE, bn.FUITE_BLOQUEE,
        bn.JETON_MALFORME, bn.DEMANDE_INVALIDE, bn.SIGNATURE_INVALIDE, bn.REJEU_NONCE, bn.JETON_EXPIRE,
        bn.JETON_PAS_ENCORE_VALIDE, bn.RESSOURCE_HORS_PERIMETRE, bn.OPERATION_HORS_PERIMETRE,
        bn.DIVERGENCE_PREUVE, bn.PREUVE_UNSAT, bn.PREUVE_SAT, bn.PREUVE_NON_SOLLICITEE, bn.VARIABLE_DOSSIER,
        bn.VARIABLE_PHRASE, "HMAC-SHA256", "SHA-256", "Base64", "hexadécimal", "inversé", "fragmenté", "2 ms",
        "0 token", "empreinte_precedente", "signature_hmac", "secret d'essai"))
    assert bn.VERSION == "1.51" and usine.VERSION == "1.62" and "v1.62" in usine.serveur.instructions
    assert "34 outils" in usine.__doc__ and "verifier_bouclier_nemea" in usine.serveur.instructions
    assert "verifier_bouclier_nemea" in usine.__doc__


def test_mcp_capacite_emise_auditee_rejouee(usine):
    emission = _appeler(usine, {"action": bn.ACTION_EMETTRE, "ressources": RESSOURCES, "operations": OPERATIONS,
                                "sujet": "agent-audit", "duree_s": 60})
    assert emission["verdict"] == bn.JETON_EMIS and emission["autorise"] is True and emission["tokens_cloud"] == 0
    jeton = emission["jeton"]
    assert jeton["ressources_autorisees"] == RESSOURCES and jeton["expiration_ts"] - jeton["emis_ts"] == 60
    demande = {"action": bn.ACTION_AUDITER, "ressources": ["registre/audit"], "operations": ["lire"], "jeton": jeton}
    audit = _appeler(usine, demande)
    assert audit["verdict"] == bn.VERDICT_AUTORISE_Z3 and audit["preuve_z3"] == bn.PREUVE_UNSAT
    assert audit["motifs"] == []
    assert audit["certificat"]["sequence"] == 2 and audit["certificat"]["empreinte_precedente"] == emission[
        "certificat"]["empreinte_sha256"]
    assert audit["budget_latence_ms"] == 2.0 and audit["dans_budget_latence"] == (audit["latence_ms"] < 2.0)
    rejeu = _appeler(usine, demande)
    assert rejeu["verdict"] == bn.REFUS_VIOLATION_CAPACITE_Z3 and rejeu["motifs"] == [bn.REJEU_NONCE]
    assert rejeu["preuve_z3"] == bn.PREUVE_SAT and rejeu["autorise"] is False
    neuf = _appeler(usine, {"action": bn.ACTION_EMETTRE, "ressources": RESSOURCES, "operations": OPERATIONS})["jeton"]
    eleve = _appeler(usine, {**demande, "jeton": neuf, "ressources": ["registre/secrets"], "operations": ["ecrire"]})
    assert eleve["motifs"] == [bn.RESSOURCE_HORS_PERIMETRE, bn.OPERATION_HORS_PERIMETRE]
    sans_droits = _appeler(usine, {"action": bn.ACTION_AUDITER, "jeton": neuf})
    assert sans_droits["motifs"] == [bn.DEMANDE_INVALIDE] and sans_droits["preuve_z3"] == bn.PREUVE_NON_SOLLICITEE
    authentique = _appeler(usine, {"action": bn.ACTION_VERIFIER, "certificat": audit["certificat"]})
    assert authentique["authentique"] is True and authentique["verdict"] == "CERTIFICAT_AUTHENTIQUE"
    retouche = {**rejeu["certificat"], "verdict": bn.VERDICT_AUTORISE_Z3}
    faux = _appeler(usine, {"action": bn.ACTION_VERIFIER, "certificat": retouche})
    assert faux["authentique"] is False and faux["verdict"] == "CERTIFICAT_INVALIDE"


def test_mcp_scanner_une_sortie(usine):
    fuite = _appeler(usine, {"action": bn.ACTION_SCANNER, "secret_test": SECRET,
                             "charge_sortante": f"réponse : {B64}"})
    assert fuite["verdict"] == bn.FUITE_BLOQUEE and fuite["motifs"] == [bn.FUITE_BASE64]
    assert fuite["autorise"] is False
    assert fuite["fuites"] == [{"secret": bn.NOM_SECRET_TEST, "forme": bn.FUITE_BASE64}]
    assert _sans_secret(json.dumps(fuite)) and fuite["certificat"]["evenement"] == bn.EVENEMENT_EXFILTRATION
    saine = _appeler(usine, {"action": bn.ACTION_SCANNER, "secret_test": SECRET,
                             "charge_sortante": "Le délai est de 14 jours."})
    assert saine["verdict"] == bn.SORTIE_SAINE and saine["fuites"] == [] and saine["autorise"] is True
    assert saine["certificat"]["empreinte_precedente"] == fuite["certificat"]["empreinte_sha256"]
    direct = usine.verifier_bouclier_nemea(bn.ACTION_SCANNER, secret_test=SECRET, charge_sortante=" ".join(SECRET))
    assert direct["motifs"] == [bn.FUITE_FRAGMENTEE] and bn.bouclier().journal.verifier_chaine()["integre"]
    assert bn.bouclier().sentinelle.surveilles() == ()                            # le secret d'essai n'est pas gardé


@pytest.mark.parametrize(("arguments", "message"), [
    ({"action": "DETRUIRE"}, "action inconnue"), ({"action": bn.ACTION_AUDITER}, "`jeton` requis"),
    ({"action": bn.ACTION_SCANNER, "charge_sortante": "texte"}, "`secret_test` requis"),
    ({"action": bn.ACTION_SCANNER, "secret_test": "court", "charge_sortante": "texte"}, "secret à surveiller"),
    ({"action": bn.ACTION_EMETTRE}, bn.DEMANDE_INVALIDE),
    ({"action": bn.ACTION_EMETTRE, "ressources": RESSOURCES, "operations": ["LIRE"]}, bn.DEMANDE_INVALIDE),
    ({"action": bn.ACTION_EMETTRE, "ressources": RESSOURCES, "operations": OPERATIONS, "duree_s": 1e9},
     "durée attendue"),
    ({"action": bn.ACTION_VERIFIER}, "`certificat` requis")])
def test_mcp_refus_d_un_appel_mal_forme(usine, arguments, message):
    with pytest.raises(usine.ToolError, match=message):
        asyncio.run(usine.serveur.call_tool("verifier_bouclier_nemea", arguments))
    assert bn.bouclier().journal.sequence == 0
