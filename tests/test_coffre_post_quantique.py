"""Coffre post-quantique (étape 135) : vecteurs officiels, croisement Rust / OpenSSL, altérations et coffre."""

from __future__ import annotations

import hashlib

import pytest

from src import coffre_post_quantique as cp
from src.coffre_post_quantique import (
    ClePublique,
    CoffrePostQuantique,
    ErreurCoffre,
    Identite,
)

OPENSSL = cp.MLKEM768PrivateKey is not None
NATIF = all(hasattr(cp.gnj_rust_core, nom) for nom in cp._FONCTIONS)
pytestmark = pytest.mark.skipif(not (OPENSSL or NATIF), reason="aucun moteur post-quantique")
MOTEURS = [pytest.param(True, id="openssl", marks=pytest.mark.skipif(not OPENSSL, reason="cryptography trop ancien")),
           pytest.param(False, id="rust", marks=pytest.mark.skipif(not NATIF, reason="noyau Rust non compilé"))]
COUT = 1 << 14  # le moins cher admis : ces tests ne mesurent pas la résistance de la phrase


@pytest.fixture(scope="module")
def alice():
    return Identite(bytes(range(64)))


@pytest.fixture(scope="module")
def bob():
    return Identite(bytes(range(64, 128)))


# Graine, début du SHA-256 de la clé publique : vecteurs de test officiels de X-Wing (draft-connolly-cfrg-xwing-kem).
@pytest.mark.parametrize("forcer_python", MOTEURS)
def test_cle_publique_du_vecteur_officiel_x_wing(forcer_python):
    graine = bytes.fromhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    kem, signature = cp._appeler("pq_cles_publiques", graine + bytes(32), forcer_python=forcer_python)
    assert hashlib.sha256(kem).hexdigest().startswith("2e816deebcd76c5c80d0cd2d")
    assert (len(kem), len(signature)) == (cp.TAILLE_PUBLIQUE_KEM, cp.TAILLE_PUBLIQUE_SIGNATURE)


@pytest.mark.parametrize("lecteur", MOTEURS)
@pytest.mark.parametrize("auteur", MOTEURS)
def test_chaque_moteur_ouvre_les_enveloppes_de_l_autre(auteur, lecteur, alice, bob):
    """Deux implémentations indépendantes se contrôlent l'une l'autre."""
    for taille in (0, 1, 16, 5000):
        clair = bytes(i % 251 for i in range(taille))
        enveloppe = cp.sceller(clair, bob.publique, alice, contexte="bilan é".encode(), forcer_python=auteur)
        assert len(enveloppe) == cp.SURCOUT + len("bilan é".encode()) + taille
        assert cp.ouvrir(enveloppe, bob, alice.publique, forcer_python=lecteur) == clair
    signature = cp.signer(b"acte", alice, forcer_python=auteur)
    assert len(signature) == cp.TAILLE_SIGNATURE
    assert cp.verifier(b"acte", signature, alice.publique, forcer_python=lecteur)
    assert not cp.verifier(b"Acte", signature, alice.publique, forcer_python=lecteur)


@pytest.mark.skipif(not (OPENSSL and NATIF), reason="les deux moteurs sont nécessaires")
def test_memes_cles_publiques_des_deux_cotes():
    for graine in range(20):
        secret = hashlib.sha512(bytes([graine])).digest()
        assert cp._appeler("pq_cles_publiques", secret) == cp._appeler("pq_cles_publiques", secret, forcer_python=True)


@pytest.mark.parametrize("forcer_python", MOTEURS)
def test_toute_alteration_est_refusee(forcer_python, alice, bob):
    enveloppe = cp.sceller(b"solde : 1 200,00", bob.publique, alice, contexte=b"ctx", forcer_python=forcer_python)
    for position in [*range(0, len(enveloppe), 211), len(enveloppe) - 1, len(enveloppe) - 3320]:
        copie = bytearray(enveloppe)
        copie[position] ^= 1
        with pytest.raises(ErreurCoffre):
            cp.ouvrir(copie, bob, alice.publique, forcer_python=forcer_python)
    for fausse in (b"", enveloppe[:-1], enveloppe + b"\0", b"x" * len(enveloppe)):
        with pytest.raises(ErreurCoffre, match="GNJPQ1"):
            cp.ouvrir(fausse, bob, alice.publique, forcer_python=forcer_python)


@pytest.mark.parametrize("forcer_python", MOTEURS)
def test_les_deux_signatures_sont_exigees(forcer_python, alice, bob):
    bonne, fausse = (cp.signer(b"acte", i, forcer_python=forcer_python) for i in (alice, bob))
    for melange in (bonne[:64] + fausse[64:], fausse[:64] + bonne[64:], bonne[:-1], b""):
        assert not cp.verifier(b"acte", melange, alice.publique, forcer_python=forcer_python)


@pytest.mark.parametrize("forcer_python", MOTEURS)
def test_mauvaises_cles_et_mauvais_usage(forcer_python, alice, bob):
    enveloppe = cp.sceller(b"x", bob.publique, alice, contexte=b"paie", forcer_python=forcer_python)
    with pytest.raises(ErreurCoffre, match="autre clé"):
        cp.ouvrir(enveloppe, alice, alice.publique, forcer_python=forcer_python)
    with pytest.raises(ErreurCoffre, match="expéditeur"):
        cp.ouvrir(enveloppe, bob, bob.publique, forcer_python=forcer_python)
    with pytest.raises(ErreurCoffre, match="autre usage"):
        cp.ouvrir(enveloppe, bob, alice.publique, contexte=b"bilan", forcer_python=forcer_python)
    with pytest.raises(ErreurCoffre, match="contexte"):
        cp.sceller(b"x", bob.publique, alice, contexte=bytes(cp.CONTEXTE_MAX + 1), forcer_python=forcer_python)


@pytest.mark.parametrize("forcer_python", MOTEURS)
def test_resigner_le_contenu_d_un_autre_le_rend_illisible(forcer_python, alice, bob):
    pirate = Identite(bytes(64))
    volee = bytearray(cp.sceller(b"secret", bob.publique, alice, forcer_python=forcer_python)[:-cp.TAILLE_SIGNATURE])
    volee[52:84] = cp._empreinte(pirate.publique.signature)
    if OPENSSL:
        volee += cp._MoteurOpenSSL()._signer(pirate.secret, b"GNJPQ1/enveloppe", bytes(volee))
        with pytest.raises(ErreurCoffre, match="indéchiffrable"):
            cp.ouvrir(volee, bob, pirate.publique, forcer_python=forcer_python)


def test_scellement_non_deterministe_et_entete(alice, bob):
    a, b = (cp.sceller(b"x", bob.publique, alice, contexte=b"c") for _ in range(2))
    assert a != b
    entete = cp.lire_entete(a)
    assert (entete.contexte, entete.longueur) == (b"c", 1)
    assert entete.destinataire == cp._empreinte(bob.publique.scellement)


# -- clés -------------------------------------------------------------------------------------------------------------------


def test_secret_absent_de_repr_et_cle_exportable(alice, bob):
    assert alice.secret.hex() not in repr(alice) and repr(alice.secret) not in repr(alice)
    texte = alice.publique.exporter()
    assert ClePublique.importer(f" {texte}\n") == alice.publique
    assert alice.publique.empreinte() != bob.publique.empreinte()
    autre = "B" if texte[40] != "B" else "C"
    for faux in (texte[:40] + autre + texte[41:], texte[7:], texte[:-4], "gnjpq1:é", ""):
        with pytest.raises(ErreurCoffre):
            ClePublique.importer(faux)
    with pytest.raises(ErreurCoffre, match="taille"):
        ClePublique(b"", b"")


def test_identite_neuve_et_secret_de_taille_fausse():
    assert Identite.generer() != Identite.generer()
    with pytest.raises(ErreurCoffre, match="64 octets"):
        Identite(bytes(63))


def test_identite_sur_disque(alice, tmp_path):
    chemin, phrase = tmp_path / "alice.id", "phrase de passe " + "d'essai"
    alice.enregistrer(chemin, phrase, cout=COUT)
    assert alice.secret not in chemin.read_bytes()
    assert Identite.charger(chemin, phrase) == alice
    with pytest.raises(ErreurCoffre, match="existe déjà"):
        alice.enregistrer(chemin, phrase, cout=COUT)
    with pytest.raises(ErreurCoffre, match="phrase fausse"):
        Identite.charger(chemin, phrase + "!")
    octets = bytearray(chemin.read_bytes())
    octets[9] = 60  # coût démesuré : refusé avant tout calcul
    chemin.write_bytes(octets)
    with pytest.raises(ErreurCoffre, match="hors bornes"):
        Identite.charger(chemin, phrase)
    chemin.write_bytes(b"autre chose")
    with pytest.raises(ErreurCoffre, match="fichier d'identité"):
        Identite.charger(chemin, phrase)
    with pytest.raises(ErreurCoffre, match="trop courte"):
        alice.enregistrer(tmp_path / "b.id", "court", cout=COUT)


# -- coffre -----------------------------------------------------------------------------------------------------------------


@pytest.fixture
def coffre(tmp_path, alice):
    coffre = CoffrePostQuantique(tmp_path / "coffre", alice)
    coffre.deposer("bilan.pdf", b"bilan 2026")
    coffre.deposer("statuts", b"")
    return coffre


def test_coffre_aller_retour_et_versions(coffre, tmp_path, alice):
    assert coffre.deposer("bilan.pdf", b"bilan corrige") == 2
    relu = CoffrePostQuantique(tmp_path / "coffre", alice)
    assert relu.noms() == ("bilan.pdf", "statuts")
    assert (relu.retirer("bilan.pdf"), relu.retirer("statuts")) == (b"bilan corrige", b"")
    assert relu.verifier() == {}
    assert relu.empreinte_index() == coffre.empreinte_index()
    fichiers = list((tmp_path / "coffre").iterdir())
    assert len(fichiers) == 3
    assert not any(b"bilan" in f.read_bytes() or "bilan" in f.name for f in fichiers)


def test_coffre_suppression_et_refus(coffre, tmp_path, bob):
    assert coffre.supprimer("statuts") and not coffre.supprimer("statuts")
    with pytest.raises(ErreurCoffre, match="absente"):
        coffre.retirer("statuts")
    with pytest.raises(ErreurCoffre, match="vide"):
        coffre.deposer(" ", b"x")
    with pytest.raises(ErreurCoffre, match="autre clé"):
        CoffrePostQuantique(tmp_path / "coffre", bob)


def test_coffre_detecte_echange_retour_arriere_et_disparition(coffre, tmp_path, alice):
    dossier = tmp_path / "coffre"
    bilan, statuts = (dossier / coffre._index[nom]["fichier"] for nom in ("bilan.pdf", "statuts"))
    ancien = bilan.read_bytes()
    coffre.deposer("bilan.pdf", b"version 2")
    (dossier / coffre._index["bilan.pdf"]["fichier"]).write_bytes(ancien)
    statuts.unlink()
    assert coffre.verifier() == {"bilan.pdf": "la pièce a été remplacée ou altérée",
                                 "statuts": "le fichier de la pièce a disparu"}
    (dossier / "index.gnjpq").unlink()
    with pytest.raises(ErreurCoffre, match="plus d'index"):
        CoffrePostQuantique(dossier, alice)


def test_sans_moteur_le_refus_est_clair(monkeypatch):
    monkeypatch.setattr(cp, "gnj_rust_core", None)
    monkeypatch.setattr(cp, "MLKEM768PrivateKey", None)
    with pytest.raises(ErreurCoffre, match="ni noyau Rust"):
        cp.moteur_actif()


def test_banc():
    bilan = cp.mesurer(taille=1024, repetitions=3)
    moteurs = [m for m in (cp.RUST_NATIF, cp.PYTHON_MIROIR) if f"{m}_ms" in bilan]
    assert moteurs and bilan["surcout_octets"] == 4605
    assert all(duree > 0 for m in moteurs for duree in bilan[f"{m}_ms"].values())


def test_utilitaires():
    assert cp._sha3(b"a", b"b") == hashlib.sha3_256(b"ab").digest()
    with pytest.raises(ErreurCoffre, match="hors bornes"):
        cp._cle_phrase("x", b"s" * 16, 3 << 14)
