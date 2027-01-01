"""Coffre à scellement hybride post-quantique (étape 135).

Un contenu scellé aujourd'hui peut être volé, gardé, puis déchiffré par un futur ordinateur quantique. Chaque protection
est donc doublée, et il faut casser les deux pour passer :

* confidentialité : X-Wing (ML-KEM-768 + X25519), puis AES-256-GCM ;
* authenticité : Ed25519 **et** ML-DSA-65 (FIPS 204) ; une seule signature fausse suffit au refus.

Le calcul vient de ``rust_core/src/crypto_post_quantique.rs`` (crates RustCrypto et dalek) ou, sans noyau compilé, du
miroir de ce fichier, bâti sur ``cryptography`` (OpenSSL). Les deux suivent le même format : chacun ouvre les enveloppes
de l'autre, ce qui recoupe deux implémentations indépendantes.

Trois niveaux d'usage : :func:`sceller` et :func:`ouvrir` pour un contenu, :func:`signer` et :func:`verifier` pour une
signature seule, :class:`CoffrePostQuantique` pour un dossier de pièces.

Limites assumées :

* **Ce n'est pas une signature qualifiée** au sens d'eIDAS, et aucune de ces bibliothèques Rust n'a d'agrément ANSSI.
* Une clé publique doit être reçue par un canal sûr : comparer son ``empreinte()`` de vive voix, par exemple.
* Pas de confidentialité persistante côté destinataire : qui vole son secret lit les anciennes enveloppes.
* Le coffre détecte une pièce remplacée, retirée ou ramenée à une ancienne version, mais pas un dossier **entier** remis
  dans un état antérieur : garder ``empreinte_index()`` ailleurs pour le voir.
* Python ne permet pas d'effacer à coup sûr un secret de la mémoire vive.

Banc : ``python -m src.coffre_post_quantique``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
        MLKEM768PublicKey,
    )
except ImportError:  # version de cryptography sans algorithmes post-quantiques
    MLKEM768PrivateKey = None

try:
    import gnj_rust_core
except ImportError:  # noyau non compilé : le miroir OpenSSL suffit
    gnj_rust_core = None

RUST_NATIF, PYTHON_MIROIR = "rust_natif", "python_openssl"
MAGIE = b"GNJPQ1\x00\x01"
TAILLE_SECRET = 64
TAILLE_PUBLIQUE_KEM = 1216
TAILLE_PUBLIQUE_SIGNATURE = 1984
TAILLE_SIGNATURE = 3373
TAILLE_ENTETE = 1216
SURCOUT = TAILLE_ENTETE + 16 + TAILLE_SIGNATURE
CONTEXTE_MAX = 4096
CLAIR_MAX = 64 << 20
_CAPSULE = slice(84, 1204)
_ETIQUETTE_XWING = b"\\.//^\\"
_FONCTIONS = ("pq_cles_publiques", "pq_sceller", "pq_ouvrir", "pq_signer", "pq_verifier")
_PREFIXE_CLE = "gnjpq1:"
_MAGIE_IDENTITE = b"GNJPQ-ID1"
COUT_DEFAUT = 1 << 17  # scrypt : 128 Mio par essai de phrase


class ErreurCoffre(ValueError):
    """Opération refusée : argument faux, enveloppe altérée, mauvaise clé."""


# ---------------------------------------------------------------------------------------------------------------------
# Miroir OpenSSL de crypto_post_quantique.rs
# ---------------------------------------------------------------------------------------------------------------------


def _sha3(*morceaux: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(morceaux)).digest()


def _empreinte(publique: bytes) -> bytes:
    return _sha3(b"GNJPQ1/empreinte", publique)


def _partage(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    """Combinaison X-Wing des deux secrets partagés."""
    return _sha3(ss_m, ss_x, ct_x, pk_x, _ETIQUETTE_XWING)


class _MoteurOpenSSL:
    """Même format et mêmes refus que le noyau Rust."""

    @staticmethod
    def _kem(secret: bytes) -> tuple[Any, X25519PrivateKey, bytes]:
        if len(secret) != TAILLE_SECRET:
            raise ValueError("le secret doit faire 64 octets")
        etendu = hashlib.shake_256(secret[:32]).digest(96)
        ml, x = MLKEM768PrivateKey.from_seed_bytes(etendu[:64]), X25519PrivateKey.from_private_bytes(etendu[64:])
        return ml, x, ml.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()

    @staticmethod
    def _signataire(secret: bytes) -> tuple[Ed25519PrivateKey, Any, bytes]:
        if len(secret) != TAILLE_SECRET:
            raise ValueError("le secret doit faire 64 octets")
        ed = Ed25519PrivateKey.from_private_bytes(_sha3(b"GNJPQ1/graine-ed25519", secret[32:]))
        ml = MLDSA65PrivateKey.from_seed_bytes(_sha3(b"GNJPQ1/graine-ml-dsa-65", secret[32:]))
        return ed, ml, ed.public_key().public_bytes_raw() + ml.public_key().public_bytes_raw()

    def _signer(self, secret: bytes, domaine: bytes, message: bytes) -> bytes:
        ed, ml, _ = self._signataire(secret)
        resume = domaine + hashlib.sha3_512(message).digest()
        return ed.sign(resume) + ml.sign(resume, domaine)

    @staticmethod
    def _controler(publique: bytes, domaine: bytes, message: bytes, signature: bytes) -> bool:
        if len(publique) != TAILLE_PUBLIQUE_SIGNATURE:
            raise ValueError("la clé publique de signature doit faire 1984 octets")
        if len(signature) != TAILLE_SIGNATURE:
            return False
        resume = domaine + hashlib.sha3_512(message).digest()
        try:
            Ed25519PublicKey.from_public_bytes(publique[:32]).verify(signature[:64], resume)
            MLDSA65PublicKey.from_public_bytes(publique[32:]).verify(signature[64:], resume, domaine)
        except (InvalidSignature, ValueError):
            return False
        return True

    def pq_cles_publiques(self, secret: bytes) -> tuple[bytes, bytes]:
        return self._kem(secret)[2], self._signataire(secret)[2]

    def pq_signer(self, secret: bytes, message: bytes) -> bytes:
        return self._signer(secret, b"GNJPQ1/signature-detachee", message)

    def pq_verifier(self, publique: bytes, message: bytes, signature: bytes) -> bool:
        return self._controler(publique, b"GNJPQ1/signature-detachee", message, signature)

    def pq_sceller(self, clair: bytes, contexte: bytes, secret: bytes, destinataire: bytes) -> bytes:
        if len(contexte) > CONTEXTE_MAX:
            raise ValueError("le contexte dépasse 4096 octets")
        if len(clair) > CLAIR_MAX:
            raise ValueError("le contenu dépasse 64 Mio")
        if len(destinataire) != TAILLE_PUBLIQUE_KEM:
            raise ValueError("la clé publique de scellement doit faire 1216 octets")
        pk_x = destinataire[1184:]
        ephemere = X25519PrivateKey.generate()
        ct_x = ephemere.public_key().public_bytes_raw()
        try:
            ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(destinataire[:1184]).encapsulate()
            ss_x = ephemere.exchange(X25519PublicKey.from_public_bytes(pk_x))
        except ValueError as erreur:
            raise ValueError("la clé publique de scellement est invalide") from erreur
        ids = _empreinte(destinataire) + _empreinte(self._signataire(secret)[2])
        nonce = os.urandom(12)
        entete = b"".join((MAGIE, len(contexte).to_bytes(4, "big"), len(clair).to_bytes(8, "big"), ids, ct_m, ct_x,
                           nonce, contexte))
        cle = _sha3(b"GNJPQ1/cle", _partage(ss_m, ss_x, ct_x, pk_x), ids)
        signe = entete + AESGCM(cle).encrypt(nonce, clair, entete)
        return signe + self._signer(secret, b"GNJPQ1/enveloppe", signe)

    def pq_ouvrir(self, enveloppe: bytes, secret: bytes, expediteur: bytes) -> bytes:
        entete = lire_entete(enveloppe)
        if len(expediteur) != TAILLE_PUBLIQUE_SIGNATURE:
            raise ValueError("la clé publique de signature doit faire 1984 octets")
        ml, x, publique = self._kem(secret)
        if _empreinte(publique) != entete.destinataire:
            raise ValueError("l'enveloppe est scellée pour une autre clé")
        if _empreinte(expediteur) != entete.expediteur:
            raise ValueError("l'enveloppe ne vient pas de l'expéditeur attendu")
        signe, signature = enveloppe[:-TAILLE_SIGNATURE], enveloppe[-TAILLE_SIGNATURE:]
        if not self._controler(expediteur, b"GNJPQ1/enveloppe", signe, signature):
            raise ValueError("signature hybride refusée")
        capsule, fin = signe[_CAPSULE], TAILLE_ENTETE + len(entete.contexte)
        ct_m, ct_x = capsule[:1088], capsule[1088:]
        try:
            ss_x = x.exchange(X25519PublicKey.from_public_bytes(ct_x))
            partage = _partage(ml.decapsulate(ct_m), ss_x, ct_x, publique[1184:])
            cle = _sha3(b"GNJPQ1/cle", partage, entete.destinataire, entete.expediteur)
            return AESGCM(cle).decrypt(signe[TAILLE_ENTETE - 12:TAILLE_ENTETE], signe[fin:], signe[:fin])
        except (InvalidTag, ValueError) as erreur:
            raise ValueError("contenu indéchiffrable") from erreur


def moteur_actif(forcer_python: bool = False) -> str:
    """Moteur qui servira ; :class:`ErreurCoffre` si aucun des deux n'est disponible."""
    if not forcer_python and all(hasattr(gnj_rust_core, nom) for nom in _FONCTIONS):
        return RUST_NATIF
    if MLKEM768PrivateKey is None:
        raise ErreurCoffre("ni noyau Rust, ni version de cryptography dotée de ML-KEM et de ML-DSA")
    return PYTHON_MIROIR


def _appeler(nom: str, *arguments: bytes, forcer_python: bool = False) -> Any:
    source = gnj_rust_core if moteur_actif(forcer_python) == RUST_NATIF else _MoteurOpenSSL()
    try:
        return getattr(source, nom)(*arguments)
    except ValueError as erreur:
        raise ErreurCoffre(str(erreur)) from erreur


# ---------------------------------------------------------------------------------------------------------------------
# Clés
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ClePublique:
    """Partie publique d'une identité, à transmettre à ses correspondants."""

    scellement: bytes
    signature: bytes

    def __post_init__(self) -> None:
        if len(self.scellement) != TAILLE_PUBLIQUE_KEM or len(self.signature) != TAILLE_PUBLIQUE_SIGNATURE:
            raise ErreurCoffre("clé publique de taille fausse")

    def empreinte(self) -> str:
        """64 caractères à comparer par un autre canal."""
        return _sha3(b"GNJPQ1/identite", self.scellement, self.signature).hex()

    def exporter(self) -> str:
        """Texte d'une ligne, avec de quoi repérer une faute de copie."""
        octets = self.scellement + self.signature
        return _PREFIXE_CLE + base64.urlsafe_b64encode(octets + _sha3(octets)[:4]).decode("ascii")

    @classmethod
    def importer(cls, texte: str) -> ClePublique:
        """Relit une clé exportée."""
        texte = texte.strip()
        try:
            octets = base64.b64decode(texte.removeprefix(_PREFIXE_CLE), altchars=b"-_", validate=True)
        except (ValueError, binascii.Error) as erreur:
            raise ErreurCoffre("clé publique illisible") from erreur
        octets, controle = octets[:-4], octets[-4:]
        if not texte.startswith(_PREFIXE_CLE) or _sha3(octets)[:4] != controle:
            raise ErreurCoffre("clé publique illisible ou mal recopiée")
        return cls(octets[:TAILLE_PUBLIQUE_KEM], octets[TAILLE_PUBLIQUE_KEM:])


@dataclass(frozen=True)
class Identite:
    """Secret de 64 octets et sa clé publique. Le secret n'apparaît ni dans ``repr`` ni dans les journaux."""

    secret: bytes = field(repr=False)
    publique: ClePublique = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "publique", ClePublique(*_appeler("pq_cles_publiques", bytes(self.secret))))

    @classmethod
    def generer(cls) -> Identite:
        """Identité neuve, tirée de l'aléa du système."""
        return cls(os.urandom(TAILLE_SECRET))

    def enregistrer(self, chemin: str | Path, phrase: str, *, cout: int = COUT_DEFAUT) -> None:
        """Écrit le secret, chiffré par une phrase (scrypt puis AES-256-GCM). Refuse d'écraser un fichier."""
        if len(phrase) < 12:
            raise ErreurCoffre("phrase trop courte : 12 caractères au moins")
        sel, nonce = os.urandom(16), os.urandom(12)
        entete = _MAGIE_IDENTITE + cout.bit_length().to_bytes(1, "big") + sel + nonce
        chiffre = AESGCM(_cle_phrase(phrase, sel, cout)).encrypt(nonce, self.secret, entete)
        try:
            with Path(chemin).open("xb") as fichier:
                fichier.write(entete + chiffre)
        except FileExistsError as erreur:
            raise ErreurCoffre("ce fichier d'identité existe déjà") from erreur

    @classmethod
    def charger(cls, chemin: str | Path, phrase: str) -> Identite:
        """Relit une identité enregistrée."""
        octets = Path(chemin).read_bytes()
        n = len(_MAGIE_IDENTITE)
        if len(octets) != n + 29 + TAILLE_SECRET + 16 or not octets.startswith(_MAGIE_IDENTITE):
            raise ErreurCoffre("ce n'est pas un fichier d'identité")
        entete, chiffre = octets[:n + 29], octets[n + 29:]
        cle = _cle_phrase(phrase, entete[n + 1:n + 17], 1 << max(entete[n] - 1, 0))
        try:
            return cls(AESGCM(cle).decrypt(entete[n + 17:], chiffre, entete))
        except InvalidTag as erreur:
            raise ErreurCoffre("phrase fausse ou fichier altéré") from erreur


def _cle_phrase(phrase: str, sel: bytes, cout: int) -> bytes:
    if cout.bit_count() != 1 or not 1 << 14 <= cout <= 1 << 20:
        raise ErreurCoffre("coût scrypt hors bornes : puissance de deux entre 2^14 et 2^20")
    return hashlib.scrypt(phrase.encode("utf-8"), salt=sel, n=cout, r=8, p=1, maxmem=(cout << 10) + (1 << 20), dklen=32)


# ---------------------------------------------------------------------------------------------------------------------
# Enveloppes et signatures
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entete:
    """Partie lisible d'une enveloppe. Rien n'y est sûr avant :func:`ouvrir`."""

    destinataire: bytes
    expediteur: bytes
    contexte: bytes
    longueur: int


def lire_entete(enveloppe: bytes) -> Entete:
    """Entête d'une enveloppe, sans contrôle cryptographique."""
    if len(enveloppe) >= SURCOUT and enveloppe[:8] == MAGIE:
        contexte, longueur = int.from_bytes(enveloppe[8:12], "big"), int.from_bytes(enveloppe[12:20], "big")
        if contexte <= CONTEXTE_MAX and longueur <= CLAIR_MAX and len(enveloppe) == SURCOUT + contexte + longueur:
            return Entete(enveloppe[20:52], enveloppe[52:84], enveloppe[TAILLE_ENTETE:TAILLE_ENTETE + contexte], longueur)
    raise ErreurCoffre("ce ne sont pas des octets d'enveloppe GNJPQ1")


def sceller(clair: bytes, destinataire: ClePublique, expediteur: Identite, *, contexte: bytes = b"",
            forcer_python: bool = False) -> bytes:
    """Enveloppe que seul ``destinataire`` peut ouvrir, signée par ``expediteur``.

    ``contexte`` est **public** mais infalsifiable : y mettre de quoi lier l'enveloppe à son usage, jamais un secret.
    """
    return _appeler("pq_sceller", bytes(clair), bytes(contexte), expediteur.secret, destinataire.scellement,
                    forcer_python=forcer_python)


def ouvrir(enveloppe: bytes, destinataire: Identite, expediteur: ClePublique, *, contexte: bytes | None = None,
           forcer_python: bool = False) -> bytes:
    """Contenu de l'enveloppe, après contrôle des deux signatures. ``contexte`` : valeur exigée, si elle est donnée."""
    enveloppe = bytes(enveloppe)
    clair = _appeler("pq_ouvrir", enveloppe, destinataire.secret, expediteur.signature, forcer_python=forcer_python)
    if contexte is not None and lire_entete(enveloppe).contexte != contexte:
        raise ErreurCoffre("l'enveloppe a été scellée pour un autre usage")
    return clair


def signer(message: bytes, signataire: Identite, *, forcer_python: bool = False) -> bytes:
    """Signature détachée de 3373 octets : Ed25519 puis ML-DSA-65."""
    return _appeler("pq_signer", signataire.secret, bytes(message), forcer_python=forcer_python)


def verifier(message: bytes, signature: bytes, signataire: ClePublique, *, forcer_python: bool = False) -> bool:
    """Vrai si les **deux** signatures sont bonnes."""
    return _appeler("pq_verifier", signataire.signature, bytes(message), bytes(signature), forcer_python=forcer_python)


# ---------------------------------------------------------------------------------------------------------------------
# Coffre
# ---------------------------------------------------------------------------------------------------------------------


def _ecrire_atomique(chemin: Path, octets: bytes) -> None:
    provisoire = chemin.with_name(chemin.name + ".tmp")
    with provisoire.open("wb") as fichier:
        fichier.write(octets)
        fichier.flush()
        os.fsync(fichier.fileno())
    os.replace(provisoire, chemin)


class CoffrePostQuantique:
    """Dossier de pièces scellées pour son propriétaire, avec un index scellé lui aussi.

    Les noms des pièces sont chiffrés ; leur nombre et leur taille restent visibles. Un seul processus à la fois.
    """

    _INDEX = "index.gnjpq"
    _CONTEXTE_INDEX = b"GNJ/coffre/index"

    def __init__(self, dossier: str | Path, identite: Identite) -> None:
        self._dossier, self._identite, self._verrou = Path(dossier), identite, threading.RLock()
        self._dossier.mkdir(parents=True, exist_ok=True)
        self._index: dict[str, dict[str, Any]] = {}
        chemin = self._dossier / self._INDEX
        if chemin.exists():
            self._index = json.loads(self._ouvrir(chemin.read_bytes(), self._CONTEXTE_INDEX))
        elif any(self._dossier.glob("*.piece")):
            raise ErreurCoffre("le coffre contient des pièces mais plus d'index")

    def _ouvrir(self, octets: bytes, contexte: bytes) -> bytes:
        return ouvrir(octets, self._identite, self._identite.publique, contexte=contexte)

    def _sceller(self, octets: bytes, contexte: bytes) -> bytes:
        return sceller(octets, self._identite.publique, self._identite, contexte=contexte)

    def _ecrire_index(self, index: dict[str, dict[str, Any]]) -> None:
        clair = json.dumps(index, ensure_ascii=False, sort_keys=True).encode("utf-8")
        _ecrire_atomique(self._dossier / self._INDEX, self._sceller(clair, self._CONTEXTE_INDEX))
        self._index = index

    def noms(self) -> tuple[str, ...]:
        """Noms des pièces, triés."""
        return tuple(sorted(self._index))

    def deposer(self, nom: str, donnees: bytes) -> int:
        """Scelle une pièce ; un nom déjà pris est remplacé. Rend le numéro de version."""
        if not isinstance(nom, str) or not nom.strip():
            raise ErreurCoffre("nom de pièce vide")
        with self._verrou:
            ancienne = self._index.get(nom)
            version = ancienne["version"] + 1 if ancienne else 1
            fichier = f"{os.urandom(16).hex()}.piece"
            enveloppe = self._sceller(donnees, f"GNJ/coffre/{fichier}".encode("ascii"))
            # La nouvelle pièce d'abord, l'index ensuite, l'ancienne pièce en dernier : une coupure ne perd rien.
            _ecrire_atomique(self._dossier / fichier, enveloppe)
            fiche = {"fichier": fichier, "version": version, "sha256": hashlib.sha256(enveloppe).hexdigest()}
            self._ecrire_index({**self._index, nom: fiche})
            if ancienne:
                (self._dossier / ancienne["fichier"]).unlink(missing_ok=True)
            return version

    def retirer(self, nom: str) -> bytes:
        """Rend le contenu d'une pièce, qui reste au coffre."""
        with self._verrou:
            fiche = self._index.get(nom)
            if fiche is None:
                raise ErreurCoffre("pièce absente du coffre")
            try:
                enveloppe = (self._dossier / fiche["fichier"]).read_bytes()
            except FileNotFoundError as erreur:
                raise ErreurCoffre("le fichier de la pièce a disparu") from erreur
            if hashlib.sha256(enveloppe).hexdigest() != fiche["sha256"]:
                raise ErreurCoffre("la pièce a été remplacée ou altérée")
            return self._ouvrir(enveloppe, f"GNJ/coffre/{fiche['fichier']}".encode("ascii"))

    def supprimer(self, nom: str) -> bool:
        """Ôte une pièce du coffre. Le support peut en garder des traces physiques."""
        with self._verrou:
            fiche = self._index.get(nom)
            if fiche is None:
                return False
            self._ecrire_index({n: f for n, f in self._index.items() if n != nom})
            (self._dossier / fiche["fichier"]).unlink(missing_ok=True)
            return True

    def verifier(self) -> dict[str, str]:
        """Pièces en défaut et leur motif ; vide si tout s'ouvre."""
        defauts = {}
        for nom in self.noms():
            try:
                self.retirer(nom)
            except ErreurCoffre as erreur:
                defauts[nom] = str(erreur)
        return defauts

    def empreinte_index(self) -> str:
        """SHA-256 de l'index, à garder hors du coffre pour détecter un retour en arrière complet."""
        return hashlib.sha256(json.dumps(self._index, sort_keys=True).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------------------------------------------------
# Banc
# ---------------------------------------------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _identites_de_banc() -> tuple[Identite, Identite]:
    return Identite.generer(), Identite.generer()


def mesurer(taille: int = 1 << 20, repetitions: int = 15) -> dict[str, Any]:
    """Durée médiane de chaque opération, par moteur, sur un contenu de ``taille`` octets."""
    emetteur, recepteur = _identites_de_banc()
    clair = os.urandom(taille)

    def mediane(action: Callable[[], Any]) -> float:
        durees = []
        for _ in range(repetitions):
            depart = time.perf_counter()
            action()
            durees.append(time.perf_counter() - depart)
        return round(sorted(durees)[repetitions // 2] * 1000, 3)

    bilan: dict[str, Any] = {"octets": taille, "surcout_octets": SURCOUT}
    for force in (False, True):
        try:
            moteur = moteur_actif(force)
        except ErreurCoffre:
            continue
        enveloppe = sceller(clair, recepteur.publique, emetteur, forcer_python=force)
        signature = signer(clair, emetteur, forcer_python=force)
        bilan[f"{moteur}_ms"] = {
            "cles_publiques": mediane(lambda f=force: _appeler("pq_cles_publiques", emetteur.secret, forcer_python=f)),
            "sceller": mediane(lambda f=force: sceller(clair, recepteur.publique, emetteur, forcer_python=f)),
            "ouvrir": mediane(lambda e=enveloppe, f=force: ouvrir(e, recepteur, emetteur.publique, forcer_python=f)),
            "signer": mediane(lambda f=force: signer(clair, emetteur, forcer_python=f)),
            "verifier": mediane(lambda s=signature, f=force: verifier(clair, s, emetteur.publique, forcer_python=f)),
        }
    return bilan


if __name__ == "__main__":
    print(json.dumps({"1_kio": mesurer(1 << 10), "1_mio": mesurer(1 << 20)}, ensure_ascii=False, indent=2))
