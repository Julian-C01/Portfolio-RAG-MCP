"""Journal de piste d'audit d'un cabinet : pièce, analyse IA, preuve Z3 et signature de l'expert-comptable (étape 130).

    journal = JournalAuditPAF("DUPONT SARL", "732829320", signataires=[expert])
    piece = PieceSource.depuis_octets(pdf, nom="F-001.pdf", numero="F-001", date_piece=date(2026, 3, 2),
                                      ht="1000.00", tva="200.00", ttc="1200.00", liees=[bon_de_livraison])
    analyse = AnalyseIA.depuis_textes(modele, prompt, sortie)
    maillon = journal.ajouter(piece, analyse, prouver_equilibre(piece), "c.martin")
    journal.signer(maillon.index, "ec.durand", cle_privee)
    rapport = verifier_integrite_paf(journal, signataires_de_confiance=[expert], ancrage=ancrage_conserve_ailleurs)
    export = rapport.export_audit()                        # ExportBloqueError s'il manque une seule signature

* **Chaîne** : chaque maillon contient l'empreinte SHA-256 du précédent. La signature Ed25519 de l'expert porte sur
  l'empreinte du maillon : signer engage donc aussi le contenu de tous ceux qui le précèdent.
* **Arbre de Merkle** : une feuille par maillon, signature comprise. Feuilles et noeuds ont des préfixes distincts et un
  noeud impair monte sans être dupliqué (RFC 6962). ``preuve_inclusion`` montre une pièce sans dévoiler les autres.
* **Preuve Z3** : l'énoncé SMT-LIB est conservé et rejoué à la vérification ; un verdict inventé est donc contredit.
  Un verdict transmis par un autre module sans son énoncé (``PreuveZ3.declaree``), ou que Z3 ne retrouve pas dans le
  délai, donne lieu à une réserve.
* **Signature** : seul un signataire enregistré ``EC_INSCRIT_ORDRE`` peut signer. Valider un verdict autre que
  ``PROUVE`` exige un motif écrit, repris dans l'export.
* **Confidentialité** : le journal garde l'empreinte des pièces, des prompts et des sorties, jamais leur texte.

Limites assumées :

* Une altération est détectée, elle n'est pas empêchée. Qui détient le fichier peut le reconstruire en entier avec une
  autre clé, ou en retirer les derniers maillons : passer ``signataires_de_confiance`` et ``ancrage``, conservés hors du
  journal. Sans eux, l'export porte une réserve.
* L'article 289, VII, 1° du CGI demande un lien entre la facture et la livraison ou la prestation : c'est le rôle de
  ``liees``. Le journal documente les contrôles, il ne les remplace pas ; l'entreprise assujettie en reste responsable.
* La signature Ed25519 locale n'est pas une signature qualifiée au sens d'eIDAS : elle n'a pas la présomption de
  fiabilité de l'article 1367 du Code civil. Les heures sont celles du poste, sans horodatage qualifié.
* L'inscription à l'Ordre est déclarée par le cabinet, le module ne consulte pas le tableau.
* Les originaux restent à archiver : une empreinte ne permet pas de reconstituer une pièce.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

import z3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

VERSION = "1.0.0"
SCHEMA = "portfolio-rag/journal-audit-paf/1"
SCHEMA_EXPORT = "portfolio-rag/export-audit-paf/1"

EC_INSCRIT_ORDRE = "EC_INSCRIT_ORDRE"
COLLABORATEUR = "COLLABORATEUR"
ROLES = (EC_INSCRIT_ORDRE, COLLABORATEUR)

PROUVE, REFUTE, INDETERMINE = "PROUVE", "REFUTE", "INDETERMINE"
VERDICTS = (PROUVE, REFUTE, INDETERMINE)
REGLE_EQUILIBRE = "EQUILIBRE_HT_TVA_TTC"

FORMAT_ILLISIBLE = "FORMAT_ILLISIBLE"
CONTENU_ALTERE = "CONTENU_ALTERE"
CHAINE_ROMPUE = "CHAINE_ROMPUE"
HORODATAGE_INCOHERENT = "HORODATAGE_INCOHERENT"
SIGNATURE_INVALIDE = "SIGNATURE_INVALIDE"
SIGNATAIRE_NON_HABILITE = "SIGNATAIRE_NON_HABILITE"
DEROGATION_NON_MOTIVEE = "DEROGATION_NON_MOTIVEE"
PREUVE_CONTREDITE = "PREUVE_CONTREDITE"
RACINE_DIVERGENTE = "RACINE_DIVERGENTE"
SCEAU_DIVERGENT = "SCEAU_DIVERGENT"
ANCRAGE_DIVERGENT = "ANCRAGE_DIVERGENT"

DELAI_Z3_MS = 5_000
MAX_TEXTE = 500
MAX_ENONCE = 200_000

MENTIONS = (
    "Article 289, VII, 1° du CGI : des contrôles documentés et permanents doivent établir une piste d'audit fiable "
    "entre la facture et la livraison de biens ou la prestation de services qui la fonde.",
    "Ces contrôles relèvent de la responsabilité de l'entreprise assujettie. Cet export les documente, il ne les "
    "remplace pas.",
    "Signatures Ed25519 locales, non qualifiées au sens d'eIDAS : la présomption de fiabilité de l'article 1367 du "
    "Code civil ne s'applique pas, la fiabilité du procédé reste à démontrer.",
    "Heures relevées sur le poste du cabinet, sans horodatage qualifié.",
    "Les originaux des pièces, des prompts et des sorties du modèle doivent être conservés : seules leurs empreintes "
    "figurent ici.",
)

_RE_SHA256 = re.compile(r"[0-9a-f]{64}")
_RE_SIGNATURE = re.compile(r"[0-9a-f]{128}")
_RE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,79}")
_RE_SIREN = re.compile(r"[0-9]{9}")
_RE_HEURE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_RE_JOUR = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FORMAT_HEURE = "%Y-%m-%dT%H:%M:%SZ"
_COMMANDES_SMT = {
    "assert", "declare-const", "declare-datatypes", "declare-fun", "declare-sort", "define-fun", "define-sort",
}  # fmt: skip


class ErreurPAF(ValueError):
    """Donnée refusée par le journal."""


class JournalCorrompuError(ErreurPAF):
    """Journal altéré : il ne peut être ni rouvert ni complété."""


class SignatureRefuseeError(ErreurPAF):
    """Signataire non habilité, clé étrangère, maillon déjà signé ou motif absent."""


class ExportBloqueError(ErreurPAF):
    """Export demandé alors que le journal est altéré, vide ou incomplètement signé."""


# --- Formes canoniques et contrôles de champs ---


def _canonique(valeur: Any) -> str:
    return json.dumps(valeur, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _empreinte(domaine: str, valeur: Any) -> str:
    """SHA-256 d'une valeur ; le domaine empêche de faire passer une empreinte pour une autre."""
    return hashlib.sha256(f"{SCHEMA}/{domaine}\n{_canonique(valeur)}".encode()).hexdigest()


def empreinte_octets(contenu: bytes) -> str:
    if not isinstance(contenu, (bytes, bytearray, memoryview)):
        raise ErreurPAF("contenu attendu en octets")
    return hashlib.sha256(contenu).hexdigest()


def _texte(valeur: object, nom: str, *, vide: bool = False) -> None:
    if not isinstance(valeur, str) or len(valeur) > MAX_TEXTE or valeur != valeur.strip() or not (valeur or vide):
        raise ErreurPAF(f"{nom} : texte de 1 à {MAX_TEXTE} caractères attendu, sans espace au bord")
    if any(ord(c) < 32 or 0x7F <= ord(c) < 0xA0 or 0xD800 <= ord(c) < 0xE000 for c in valeur):
        raise ErreurPAF(f"{nom} : caractère de contrôle ou invalide")


def _motif(valeur: object, regle: re.Pattern[str], nom: str) -> None:
    if not isinstance(valeur, str) or not regle.fullmatch(valeur):
        raise ErreurPAF(f"{nom} : format invalide")


def _entier(valeur: object, nom: str, minimum: int | None = None) -> None:
    if type(valeur) is not int or (minimum is not None and valeur < minimum):
        raise ErreurPAF(f"{nom} : entier attendu")


def _jour(valeur: object, nom: str) -> None:
    _motif(valeur, _RE_JOUR, nom)
    try:
        date.fromisoformat(valeur)
    except ValueError as exc:
        raise ErreurPAF(f"{nom} : date inexistante") from exc


def _heure(valeur: object, nom: str) -> None:
    _motif(valeur, _RE_HEURE, nom)
    try:
        datetime.strptime(valeur, _FORMAT_HEURE)
    except ValueError as exc:
        raise ErreurPAF(f"{nom} : date inexistante") from exc


def _en_heure(instant: datetime) -> str:
    if not isinstance(instant, datetime) or instant.tzinfo is None:
        raise ErreurPAF("horodatage : datetime avec fuseau attendu")
    return instant.astimezone(UTC).strftime(_FORMAT_HEURE)


def _centimes(valeur: object, nom: str) -> int:
    """Euros (texte, ``Decimal`` ou entier) en centimes, sans arrondi : un flottant est refusé."""
    if isinstance(valeur, bool) or not isinstance(valeur, (str, int, Decimal)):
        raise ErreurPAF(f"{nom} : montant attendu en texte, Decimal ou entier")
    try:
        montant = Decimal(valeur)
    except InvalidOperation as exc:
        raise ErreurPAF(f"{nom} : montant illisible") from exc
    if not montant.is_finite() or abs(montant) >= Decimal(10) ** 13:
        raise ErreurPAF(f"{nom} : montant hors limites")
    if montant != montant.quantize(Decimal("0.01")):
        raise ErreurPAF(f"{nom} : plus de deux décimales")
    return int(montant * 100)


def _euros(centimes: int) -> str:
    signe = "-" if centimes < 0 else ""
    return f"{signe}{abs(centimes) // 100}.{abs(centimes) % 100:02d}"


def _champs(classe: type, source: object, nom: str) -> dict[str, Any]:
    attendus = {f.name for f in fields(classe)}
    if not isinstance(source, Mapping) or set(source) != attendus:
        raise ErreurPAF(f"{nom} : champs manquants ou inconnus")
    return dict(source)


# --- Contenu d'un maillon ---


@dataclass(frozen=True, slots=True)
class PieceLiee:
    """Justificatif de l'opération : bon de commande, bon de livraison, contrat, relevé de paiement."""

    nature: str
    reference: str
    sha256: str

    def __post_init__(self) -> None:
        _texte(self.nature, "nature de la pièce liée")
        _texte(self.reference, "référence de la pièce liée")
        _motif(self.sha256, _RE_SHA256, "empreinte de la pièce liée")

    @classmethod
    def depuis_octets(cls, contenu: bytes, *, nature: str, reference: str) -> PieceLiee:
        return cls(nature, reference, empreinte_octets(contenu))


@dataclass(frozen=True, slots=True)
class PieceSource:
    nature: str
    nom: str
    numero: str
    date_piece: str
    sha256: str
    taille: int
    ht_centimes: int
    tva_centimes: int
    ttc_centimes: int
    liees: tuple[PieceLiee, ...] = ()

    def __post_init__(self) -> None:
        for champ in ("nature", "nom", "numero"):
            _texte(getattr(self, champ), f"{champ} de la pièce")
        _jour(self.date_piece, "date de la pièce")
        _motif(self.sha256, _RE_SHA256, "empreinte de la pièce")
        _entier(self.taille, "taille de la pièce", 1)
        for champ in ("ht_centimes", "tva_centimes", "ttc_centimes"):
            _entier(getattr(self, champ), champ)
        if not isinstance(self.liees, tuple) or not all(isinstance(p, PieceLiee) for p in self.liees):
            raise ErreurPAF("pièces liées : PieceLiee attendues")

    @classmethod
    def depuis_octets(
        cls,
        contenu: bytes,
        *,
        nom: str,
        numero: str,
        date_piece: date,
        ht: str | int | Decimal,
        tva: str | int | Decimal,
        ttc: str | int | Decimal,
        nature: str = "FACTURE",
        liees: Iterable[PieceLiee] = (),
    ) -> PieceSource:
        if not isinstance(date_piece, date) or isinstance(date_piece, datetime):
            raise ErreurPAF("date de la pièce : date attendue")
        montants = (_centimes(ht, "HT"), _centimes(tva, "TVA"), _centimes(ttc, "TTC"))
        empreinte = empreinte_octets(contenu)
        return cls(nature, nom, numero, date_piece.isoformat(), empreinte, len(bytes(contenu)), *montants, tuple(liees))

    @classmethod
    def _lire(cls, source: object) -> PieceSource:
        champs = _champs(cls, source, "pièce")
        if not isinstance(champs["liees"], (list, tuple)):
            raise ErreurPAF("pièces liées : liste attendue")
        champs["liees"] = tuple(PieceLiee(**_champs(PieceLiee, p, "pièce liée")) for p in champs["liees"])
        return cls(**champs)


@dataclass(frozen=True, slots=True)
class AnalyseIA:
    modele: str
    prompt_sha256: str
    sortie_sha256: str

    def __post_init__(self) -> None:
        _texte(self.modele, "modèle")
        _motif(self.prompt_sha256, _RE_SHA256, "empreinte du prompt")
        _motif(self.sortie_sha256, _RE_SHA256, "empreinte de la sortie")

    @classmethod
    def depuis_textes(cls, modele: str, prompt: str, sortie: str) -> AnalyseIA:
        if not isinstance(prompt, str) or not isinstance(sortie, str):
            raise ErreurPAF("prompt et sortie attendus en texte")
        try:
            return cls(modele, empreinte_octets(prompt.encode()), empreinte_octets(sortie.encode()))
        except UnicodeEncodeError as exc:
            raise ErreurPAF("prompt ou sortie : caractère invalide") from exc


def _controler_enonce(enonce: str) -> None:
    """N'admet que des déclarations et des assertions : un énoncé relu ne doit pouvoir ni lire ni écrire de fichier."""
    if len(enonce) > MAX_ENONCE or not enonce.isascii() or re.search(r'[;|"\\]', enonce):
        raise ErreurPAF("énoncé SMT-LIB : trop long, ou symbole entre barres, chaîne ou commentaire")
    profondeur = 0
    for position, caractere in enumerate(enonce):
        if caractere == "(":
            if profondeur == 0:
                commande = re.compile(r"\(\s*([a-z-]+)\s").match(enonce, position)
                if commande is None or commande[1] not in _COMMANDES_SMT:
                    raise ErreurPAF("énoncé SMT-LIB : commande non admise")
            profondeur += 1
        elif caractere == ")":
            profondeur -= 1
        elif profondeur == 0 and not caractere.isspace():
            profondeur = -1
        if profondeur < 0:
            break
    if profondeur != 0:
        raise ErreurPAF("énoncé SMT-LIB : parenthèses ou texte hors commande")


def _resoudre(enonce: str, delai_ms: int = DELAI_Z3_MS) -> str:
    """Verdict de l'énoncé, dont la dernière assertion est la négation de la propriété.

    Des hypothèses contradictoires prouveraient n'importe quoi : elles sont refusées.
    """
    _controler_enonce(enonce)
    contexte = z3.Context()
    solveur = z3.Solver(ctx=contexte)
    solveur.set("timeout", delai_ms)
    try:
        assertions = list(z3.parse_smt2_string(enonce, ctx=contexte))
        if not assertions:
            raise ErreurPAF("énoncé SMT-LIB : aucune assertion")
        solveur.add(*assertions[:-1])
        if solveur.check() == z3.unsat:
            raise ErreurPAF("énoncé SMT-LIB : hypothèses contradictoires")
        solveur.add(assertions[-1])
        reponse = solveur.check()
    except z3.Z3Exception as exc:
        raise ErreurPAF("énoncé SMT-LIB illisible par Z3") from exc
    return PROUVE if reponse == z3.unsat else REFUTE if reponse == z3.sat else INDETERMINE


@dataclass(frozen=True, slots=True)
class PreuveZ3:
    regle: str
    verdict: str
    solveur: str
    enonce_smt2: str
    certificat_sha256: str

    def __post_init__(self) -> None:
        _texte(self.regle, "règle")
        _texte(self.solveur, "solveur")
        if self.verdict not in VERDICTS:
            raise ErreurPAF(f"verdict Z3 inconnu, attendu : {', '.join(VERDICTS)}")
        if not isinstance(self.enonce_smt2, str) or not isinstance(self.certificat_sha256, str):
            raise ErreurPAF("preuve Z3 : texte attendu")
        if self.enonce_smt2:
            _controler_enonce(self.enonce_smt2)
        if self.certificat_sha256 or not self.enonce_smt2:
            _motif(self.certificat_sha256, _RE_SHA256, "certificat de la preuve")

    @property
    def rejouable(self) -> bool:
        return bool(self.enonce_smt2)

    @classmethod
    def depuis_enonce(cls, regle: str, enonce_smt2: str) -> PreuveZ3:
        return cls(regle, _resoudre(enonce_smt2), f"z3 {z3.get_version_string()}", enonce_smt2, "")

    @classmethod
    def prouver(cls, regle: str, hypotheses: Sequence[z3.BoolRef], propriete: z3.BoolRef) -> PreuveZ3:
        """Interroge Z3 sur ``hypotheses => propriete`` et garde l'énoncé pour le rejouer."""
        solveur = z3.Solver(ctx=propriete.ctx)
        solveur.add(*hypotheses, z3.Not(propriete))
        lignes = solveur.to_smt2().splitlines()
        utiles = [ligne for ligne in lignes if not ligne.startswith((";", "(set-info", "(check-sat"))]
        return cls.depuis_enonce(regle, "\n".join(utiles).strip())

    @classmethod
    def declaree(cls, regle: str, verdict: str, certificat_sha256: str) -> PreuveZ3:
        """Verdict rendu par un autre module, connu par la seule empreinte de son rapport : il ne sera pas rejoué."""
        return cls(regle, verdict, f"z3 {z3.get_version_string()}", "", certificat_sha256)


def _enonce_equilibre(piece: PieceSource) -> str:
    valeurs = {"ht": piece.ht_centimes, "tva": piece.tva_centimes, "ttc": piece.ttc_centimes}
    lignes = [f"(declare-const {nom} Int)" for nom in valeurs]
    lignes += [f"(assert (= {nom} {v if v >= 0 else f'(- {-v})'}))" for nom, v in valeurs.items()]
    return "\n".join([*lignes, "(assert (not (= (+ ht tva) ttc)))"])


def prouver_equilibre(piece: PieceSource) -> PreuveZ3:
    """Prouve au centime que HT + TVA = TTC sur les montants de la pièce."""
    return PreuveZ3.depuis_enonce(REGLE_EQUILIBRE, _enonce_equilibre(piece))


def _rejouer_preuve(piece: PieceSource, preuve: PreuveZ3) -> tuple[str | None, bool]:
    """Raison pour laquelle la preuve ne tient pas, ou ``None``, et vrai si Z3 a bien retrouvé le verdict annoncé."""
    if preuve.regle == REGLE_EQUILIBRE and preuve.rejouable and preuve.enonce_smt2 != _enonce_equilibre(piece):
        return "la preuve porte sur d'autres montants que ceux de la pièce", False
    if not preuve.rejouable:
        return None, False
    try:
        obtenu = _resoudre(preuve.enonce_smt2)
    except ErreurPAF as exc:
        return str(exc), False
    if INDETERMINE in (obtenu, preuve.verdict) or obtenu == preuve.verdict:
        return None, obtenu == preuve.verdict
    return f"verdict annoncé {preuve.verdict}, verdict rejoué {obtenu}", False


@dataclass(frozen=True, slots=True)
class Signataire:
    identifiant: str
    role: str
    cle_publique: str
    numero_ordre: str = ""

    def __post_init__(self) -> None:
        _motif(self.identifiant, _RE_ID, "identifiant du signataire")
        if self.role not in ROLES:
            raise ErreurPAF(f"rôle inconnu, attendu : {', '.join(ROLES)}")
        _motif(self.cle_publique, _RE_SHA256, "clé publique Ed25519")
        _texte(self.numero_ordre, "numéro d'inscription à l'Ordre", vide=self.role != EC_INSCRIT_ORDRE)

    @classmethod
    def depuis_cle(
        cls, identifiant: str, cle: Ed25519PrivateKey | Ed25519PublicKey, *, role: str, numero_ordre: str = ""
    ) -> Signataire:
        publique = cle.public_key() if isinstance(cle, Ed25519PrivateKey) else cle
        return cls(identifiant, role, publique.public_bytes_raw().hex(), numero_ordre)


@dataclass(frozen=True, slots=True)
class SignatureEC:
    signataire: str
    role: str
    numero_ordre: str
    cle_publique: str
    horodatage: str
    motif: str
    valeur: str

    def __post_init__(self) -> None:
        Signataire(self.signataire, self.role, self.cle_publique, self.numero_ordre)
        _heure(self.horodatage, "heure de signature")
        _texte(self.motif, "motif", vide=True)
        _motif(self.valeur, _RE_SIGNATURE, "signature")

    @property
    def identite(self) -> Signataire:
        return Signataire(self.signataire, self.role, self.cle_publique, self.numero_ordre)


@dataclass(frozen=True, slots=True)
class Maillon:
    index: int
    horodatage: str
    precedente: str
    collaborateur: str
    piece: PieceSource
    ia: AnalyseIA
    preuve: PreuveZ3
    empreinte: str
    signature: SignatureEC | None = None

    def __post_init__(self) -> None:
        _entier(self.index, "index", 0)
        _heure(self.horodatage, "heure du maillon")
        _motif(self.precedente, _RE_SHA256, "empreinte précédente")
        _motif(self.collaborateur, _RE_ID, "identifiant du collaborateur")
        _motif(self.empreinte, _RE_SHA256, "empreinte du maillon")

    @classmethod
    def _lire(cls, source: object) -> Maillon:
        champs = _champs(cls, source, "maillon")
        champs["piece"] = PieceSource._lire(champs["piece"])
        champs["ia"] = AnalyseIA(**_champs(AnalyseIA, champs["ia"], "analyse IA"))
        champs["preuve"] = PreuveZ3(**_champs(PreuveZ3, champs["preuve"], "preuve Z3"))
        if champs["signature"] is not None:
            champs["signature"] = SignatureEC(**_champs(SignatureEC, champs["signature"], "signature"))
        return cls(**champs)

    def calculer_empreinte(self) -> str:
        """Empreinte du contenu, hors signature : l'expert peut signer après l'ajout des maillons suivants."""
        contenu = asdict(self)
        del contenu["empreinte"], contenu["signature"]
        return _empreinte("maillon", contenu)

    def feuille(self) -> str:
        return hashlib.sha256(b"\x00" + _canonique(asdict(self)).encode()).hexdigest()


def _message_signe(journal_id: str, maillon: Maillon, signature: SignatureEC) -> bytes:
    corps = asdict(signature)
    del corps["valeur"]
    corps |= {"journal_id": journal_id, "index": maillon.index, "empreinte": maillon.empreinte}
    return bytes.fromhex(_empreinte("signature", corps))


# --- Arbre de Merkle ---


def _noeud(gauche: str, droite: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(gauche) + bytes.fromhex(droite)).hexdigest()


class _ArbreMerkle:
    """Arbre tenu à jour par niveau : poser ou remplacer une feuille coûte un chemin, pas l'arbre entier."""

    def __init__(self, feuilles: Iterable[str] = ()) -> None:
        self.niveaux: list[list[str]] = [[]]
        for position, feuille in enumerate(feuilles):
            self.poser(position, feuille)

    def poser(self, position: int, valeur: str) -> None:
        niveau = 0
        while True:
            rang = self.niveaux[niveau]
            rang[position : position + 1] = [valeur]
            if len(rang) == 1:
                return
            position //= 2
            paire = rang[2 * position : 2 * position + 2]
            valeur = _noeud(*paire) if len(paire) == 2 else paire[0]
            niveau += 1
            if niveau == len(self.niveaux):
                self.niveaux.append([])

    @property
    def racine(self) -> str:
        return self.niveaux[-1][0] if self.niveaux[0] else hashlib.sha256(b"").hexdigest()

    def chemin(self, position: int) -> tuple[tuple[str, str], ...]:
        etapes = []
        for rang in self.niveaux[:-1]:
            voisin = position ^ 1
            if voisin < len(rang):
                etapes.append(("G" if voisin < position else "D", rang[voisin]))
            position //= 2
        return tuple(etapes)


def calculer_racine_merkle(feuilles: Iterable[str]) -> str:
    return _ArbreMerkle(feuilles).racine


def verifier_inclusion(maillon: Maillon, chemin: Iterable[tuple[str, str]], racine: str) -> bool:
    """Vrai si le maillon appartient au journal dont voici la racine, sans avoir besoin des autres maillons."""
    valeur = maillon.feuille()
    for cote, voisin in chemin:
        if cote not in ("G", "D") or not _RE_SHA256.fullmatch(voisin):
            return False
        valeur = _noeud(voisin, valeur) if cote == "G" else _noeud(valeur, voisin)
    return valeur == racine


# --- Journal ---


@dataclass(frozen=True, slots=True)
class AncragePAF:
    """Repère à conserver hors du journal (autre poste, courriel au client, dépôt tiers).

    Il reste valable quand le journal s'allonge, et révèle un maillon retiré ou réécrit.
    """

    journal_id: str
    nb_maillons: int
    tete_chaine: str


def _genese(journal_id: str, dossier: str, siren: str) -> str:
    return _empreinte("genese", {"journal_id": journal_id, "dossier": dossier, "siren": siren})


def _sceller(entete: Mapping[str, Any]) -> str:
    """Empreinte de tout ce qui entoure les maillons : dossier, signataires, nombre de maillons et racine."""
    retenus = {k: v for k, v in entete.items() if k not in ("maillons", "sceau")}
    return _empreinte("sceau", retenus | {"nb_maillons": len(entete["maillons"])})


class JournalAuditPAF:
    """Journal en ajout seul, sans modification ni suppression : une erreur se corrige par un nouveau maillon."""

    def __init__(
        self,
        dossier: str,
        siren: str,
        *,
        signataires: Iterable[Signataire] = (),
        journal_id: str | None = None,
        horloge: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        _texte(dossier, "dossier")
        _motif(siren, _RE_SIREN, "SIREN")
        self._dossier, self._siren = dossier, siren
        self._journal_id = uuid.uuid4().hex if journal_id is None else journal_id
        _motif(self._journal_id, _RE_ID, "identifiant du journal")
        self._horloge = horloge
        self._verrou = threading.RLock()
        self._signataires: dict[str, Signataire] = {}
        self._maillons: list[Maillon] = []
        self._arbre = _ArbreMerkle()
        for signataire in signataires:
            self.enregistrer_signataire(signataire)

    def __len__(self) -> int:
        return len(self._maillons)

    @property
    def journal_id(self) -> str:
        return self._journal_id

    @property
    def maillons(self) -> tuple[Maillon, ...]:
        return tuple(self._maillons)

    @property
    def racine_merkle(self) -> str:
        return self._arbre.racine

    def _tete(self) -> str:
        if self._maillons:
            return self._maillons[-1].empreinte
        return _genese(self._journal_id, self._dossier, self._siren)

    def _maillon(self, index: int) -> Maillon:
        if type(index) is not int or not 0 <= index < len(self._maillons):
            raise ErreurPAF(f"maillon {index} absent du journal")
        return self._maillons[index]

    def ancrage(self) -> AncragePAF:
        with self._verrou:
            return AncragePAF(self._journal_id, len(self._maillons), self._tete())

    def enregistrer_signataire(self, signataire: Signataire) -> None:
        with self._verrou:
            connu = self._signataires.setdefault(signataire.identifiant, signataire)
            if connu != signataire:
                raise ErreurPAF(f"signataire {signataire.identifiant} déjà enregistré avec une autre identité")

    def ajouter(
        self,
        piece: PieceSource,
        ia: AnalyseIA,
        preuve: PreuveZ3,
        collaborateur: str,
        *,
        horodatage: datetime | None = None,
    ) -> Maillon:
        """Ajoute un maillon, en attente de signature. Une preuve contredite par Z3 est refusée."""
        for valeur, classe in ((piece, PieceSource), (ia, AnalyseIA), (preuve, PreuveZ3)):
            if not isinstance(valeur, classe):
                raise ErreurPAF(f"{classe.__name__} attendu")
        raison, _ = _rejouer_preuve(piece, preuve)
        if raison:
            raise ErreurPAF(f"preuve Z3 refusée : {raison}")
        with self._verrou:
            heure = _en_heure(horodatage or self._horloge())
            if self._maillons and heure < self._maillons[-1].horodatage:
                raise ErreurPAF("horodatage antérieur au maillon précédent")
            brut = Maillon(len(self._maillons), heure, self._tete(), collaborateur, piece, ia, preuve, "0" * 64)
            maillon = replace(brut, empreinte=brut.calculer_empreinte())
            self._maillons.append(maillon)
            self._arbre.poser(maillon.index, maillon.feuille())
            return maillon

    def signer(
        self,
        index: int,
        signataire: str,
        cle_privee: Ed25519PrivateKey,
        *,
        motif: str = "",
        horodatage: datetime | None = None,
    ) -> Maillon:
        """Validation de l'expert-comptable. Le journal ne conserve jamais la clé privée."""
        with self._verrou:
            maillon = self._maillon(index)
            identite = self._signataires.get(signataire)
            if identite is None or identite.role != EC_INSCRIT_ORDRE:
                raise SignatureRefuseeError(f"{signataire} n'est pas enregistré comme {EC_INSCRIT_ORDRE}")
            if cle_privee.public_key().public_bytes_raw().hex() != identite.cle_publique:
                raise SignatureRefuseeError("la clé privée ne correspond pas à la clé enregistrée")
            if maillon.signature is not None:
                raise SignatureRefuseeError(f"maillon {index} déjà signé")
            if maillon.preuve.verdict != PROUVE and not motif:
                raise SignatureRefuseeError(f"verdict {maillon.preuve.verdict} : motif écrit obligatoire")
            genese = _genese(self._journal_id, self._dossier, self._siren)
            precedente = self._maillons[index - 1].calculer_empreinte() if index else genese
            if maillon.calculer_empreinte() != maillon.empreinte or maillon.precedente != precedente:
                raise JournalCorrompuError(f"maillon {index} altéré : signature refusée")
            heure = _en_heure(horodatage or self._horloge())
            if heure < maillon.horodatage:
                raise SignatureRefuseeError("signature antérieure au maillon")
            champs = (identite.identifiant, identite.role, identite.numero_ordre, identite.cle_publique, heure, motif)
            signature = SignatureEC(*champs, "0" * 128)
            valeur = cle_privee.sign(_message_signe(self._journal_id, maillon, signature)).hex()
            signe = replace(maillon, signature=replace(signature, valeur=valeur))
            self._maillons[index] = signe
            self._arbre.poser(index, signe.feuille())
            return signe

    def verifier_piece(self, index: int, contenu: bytes) -> bool:
        """Vrai si l'original présenté est, à l'octet près, celui qui a été enregistré."""
        return empreinte_octets(contenu) == self._maillon(index).piece.sha256

    def preuve_inclusion(self, index: int) -> tuple[tuple[str, str], ...]:
        with self._verrou:
            self._maillon(index)
            return self._arbre.chemin(index)

    def vers_json(self) -> str:
        """Forme canonique du journal, la seule que ``depuis_json`` accepte de relire."""
        with self._verrou:
            contenu: dict[str, Any] = {
                "schema": SCHEMA,
                "journal_id": self._journal_id,
                "dossier": self._dossier,
                "siren": self._siren,
                "signataires": [asdict(s) for _, s in sorted(self._signataires.items())],
                "maillons": [asdict(m) for m in self._maillons],
                "racine_merkle": self.racine_merkle,
            }
            return _canonique(contenu | {"sceau": _sceller(contenu)})

    @classmethod
    def depuis_json(cls, texte: str, **options: Any) -> JournalAuditPAF:
        """Rouvre un journal intact. ``options`` : ``signataires_de_confiance``, ``ancrage``, ``rejouer_preuves``."""
        rapport = verifier_integrite_paf(texte, **options)
        if not rapport.integre:
            raise JournalCorrompuError("; ".join(a.message for a in rapport.anomalies[:5]))
        source = json.loads(texte)
        signataires = [Signataire(**s) for s in source["signataires"]]
        journal = cls(source["dossier"], source["siren"], signataires=signataires, journal_id=source["journal_id"])
        journal._maillons = [Maillon._lire(m) for m in source["maillons"]]
        journal._arbre = _ArbreMerkle(m.feuille() for m in journal._maillons)
        return journal


# --- Vérification et export ---


@dataclass(frozen=True, slots=True)
class AnomaliePAF:
    code: str
    message: str
    index: int | None = None


@dataclass(frozen=True, slots=True)
class ExportAuditPAF:
    contenu: str  # JSON canonique, journal compris : l'export se revérifie seul
    empreinte: str
    markdown: str

    def vers_json(self) -> str:
        return _canonique({"export": json.loads(self.contenu), "empreinte": self.empreinte})


@dataclass(frozen=True, slots=True)
class RapportIntegritePAF:
    integre: bool
    nb_maillons: int
    racine_merkle: str
    anomalies: tuple[AnomaliePAF, ...]
    maillons_non_signes: tuple[int, ...]
    reserves: tuple[str, ...]
    journal_json: str

    @property
    def motifs_blocage(self) -> tuple[str, ...]:
        motifs = [f"{a.code} : {a.message}" for a in self.anomalies]
        if self.integre and not self.nb_maillons:
            motifs.append("journal vide")
        if self.maillons_non_signes:
            liste = ", ".join(map(str, self.maillons_non_signes[:20]))
            motifs.append(f"{len(self.maillons_non_signes)} maillon(s) sans signature {EC_INSCRIT_ORDRE} : {liste}")
        return tuple(motifs)

    @property
    def exportable(self) -> bool:
        return self.integre and not self.motifs_blocage

    def export_audit(self, *, horodatage: datetime | None = None) -> ExportAuditPAF:
        """Export à remettre au vérificateur, établi sur le journal tel qu'il était au moment du contrôle."""
        if not self.exportable:
            raise ExportBloqueError("export bloqué : " + " ; ".join(self.motifs_blocage))
        export = {
            "schema": SCHEMA_EXPORT,
            "version": VERSION,
            "etabli_le": _en_heure(horodatage or datetime.now(UTC)),
            "integre": True,
            "nb_maillons": self.nb_maillons,
            "racine_merkle": self.racine_merkle,
            "reserves": list(self.reserves),
            "mentions": list(MENTIONS),
            "journal": json.loads(self.journal_json),
        }
        empreinte = _empreinte("export", export)
        return ExportAuditPAF(_canonique(export), empreinte, _rediger(export, empreinte))


def _cellule(valeur: object) -> str:
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(valeur))


def _rediger(export: Mapping[str, Any], empreinte: str) -> str:
    journal = export["journal"]
    lignes = [
        "# Piste d'audit fiable : export de contrôle",
        "",
        f"- Dossier : {_cellule(journal['dossier'])} (SIREN {journal['siren']})",
        f"- Journal : `{journal['journal_id']}`",
        f"- Établi le : {export['etabli_le']}",
        f"- Intégrité : vérifiée sur {export['nb_maillons']} maillon(s), tous signés par un expert-comptable",
        f"- Racine de Merkle (SHA-256) : `{export['racine_merkle']}`",
        f"- Empreinte de l'export : `{empreinte}`",
        "",
        "## Pièces",
        "",
        "| N° | Pièce | Date | HT | TVA | TTC | Verdict Z3 | Collaborateur | Signataire | Signé le |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for m in journal["maillons"]:
        piece, signature = m["piece"], m["signature"]
        montants = (_euros(piece[c]) for c in ("ht_centimes", "tva_centimes", "ttc_centimes"))
        signataire = f"{signature['signataire']} (Ordre {signature['numero_ordre']})"
        colonnes = (m["index"], f"{piece['nature']} {piece['numero']}", piece["date_piece"], *montants)
        colonnes += (m["preuve"]["verdict"], m["collaborateur"], signataire, signature["horodatage"])
        lignes.append("| " + " | ".join(map(_cellule, colonnes)) + " |")
    lignes += ["", "## Empreintes et justificatifs", ""]
    for m in journal["maillons"]:
        lignes.append(f"### Maillon {m['index']} : {_cellule(m['piece']['numero'])}")
        lignes.append("")
        lignes.append(f"- Pièce {_cellule(m['piece']['nom'])} : `{m['piece']['sha256']}`")
        lignes += [
            f"- {_cellule(p['nature'])} {_cellule(p['reference'])} : `{p['sha256']}`" for p in m["piece"]["liees"]
        ]
        lignes.append(f"- Prompt ({_cellule(m['ia']['modele'])}) : `{m['ia']['prompt_sha256']}`")
        lignes.append(f"- Sortie du modèle : `{m['ia']['sortie_sha256']}`")
        lignes.append(f"- Règle prouvée ou contrôlée : {_cellule(m['preuve']['regle'])}")
        lignes.append(f"- Maillon : `{m['empreinte']}`")
        lignes.append(f"- Signature : `{m['signature']['valeur']}`")
        if m["signature"]["motif"]:
            lignes.append(f"- Motif de l'expert-comptable : {_cellule(m['signature']['motif'])}")
        lignes.append("")
    lignes += ["## Réserves", "", *([f"- {_cellule(r)}" for r in export["reserves"]] or ["- Aucune."])]
    lignes += ["", "## Portée juridique", "", *(f"- {m}" for m in export["mentions"]), ""]
    return "\n".join(lignes)


def _sans_doublon(paires: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(paires)) != len(paires):
        raise ErreurPAF("champ répété")
    return dict(paires)


def _charger(texte: str) -> dict[str, Any]:
    try:
        source = json.loads(texte, object_pairs_hook=_sans_doublon)
        canonique = _canonique(source)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ErreurPAF("JSON illisible") from exc
    if canonique != texte:
        raise ErreurPAF("le texte n'est plus sous sa forme canonique")
    return source


def _controler_signature(
    journal_id: str, maillon: Maillon, admis: Mapping[str, Signataire]
) -> Iterable[tuple[str, str]]:
    signature = maillon.signature
    if signature.role != EC_INSCRIT_ORDRE or admis.get(signature.signataire) != signature.identite:
        yield SIGNATAIRE_NON_HABILITE, f"{signature.signataire} n'est pas un {EC_INSCRIT_ORDRE} reconnu avec cette clé"
    try:
        cle = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signature.cle_publique))
        cle.verify(bytes.fromhex(signature.valeur), _message_signe(journal_id, maillon, signature))
    except (InvalidSignature, ValueError):
        yield SIGNATURE_INVALIDE, "la signature ne correspond pas au contenu"
    if signature.horodatage < maillon.horodatage:
        yield HORODATAGE_INCOHERENT, "signature antérieure au maillon"
    if maillon.preuve.verdict != PROUVE and not signature.motif:
        yield DEROGATION_NON_MOTIVEE, f"verdict {maillon.preuve.verdict} validé sans motif"


def _reserves(maillons: Sequence[Maillon], independantes: bool, ancre: bool, rejouer: bool) -> tuple[str, ...]:
    def liste(filtre: Callable[[Maillon], bool]) -> str:
        return ", ".join(str(m.index) for m in maillons if filtre(m))

    reserves = []
    if not independantes:
        reserves.append("Clés des signataires lues dans le journal lui-même : à comparer à une source indépendante.")
    if not ancre:
        reserves.append("Aucun ancrage externe fourni : le retrait des derniers maillons ne serait pas détecté.")
    if not rejouer:
        reserves.append("Preuves Z3 non rejouées lors de ce contrôle.")
    if sans_lien := liste(lambda m: not m.piece.liees):
        reserves.append(f"Aucun justificatif de livraison ou de prestation rattaché : maillon(s) {sans_lien}.")
    if declares := liste(lambda m: not m.preuve.rejouable):
        reserves.append(f"Verdict Z3 déclaré par un autre module, non rejouable : maillon(s) {declares}.")
    if derogations := liste(lambda m: m.preuve.verdict != PROUVE):
        reserves.append(f"Verdict Z3 autre que PROUVE : maillon(s) {derogations}.")
    return tuple(reserves)


def verifier_integrite_paf(
    journal: JournalAuditPAF | str,
    *,
    signataires_de_confiance: Iterable[Signataire] | None = None,
    ancrage: AncragePAF | None = None,
    rejouer_preuves: bool = True,
) -> RapportIntegritePAF:
    """Recalcule tout le journal (objet ou JSON) et localise chaque altération. Ne lève pas sur un journal falsifié.

    ``rapport.export_audit()`` donne ensuite l'export de contrôle fiscal, ou lève ``ExportBloqueError``.
    """
    texte = journal.vers_json() if isinstance(journal, JournalAuditPAF) else journal
    if not isinstance(texte, str):
        raise ErreurPAF("journal attendu : JournalAuditPAF ou texte JSON")
    anomalies: list[AnomaliePAF] = []
    indecis: list[int] = []

    def signaler(code: str, message: str, index: int | None = None) -> None:
        ou = "" if index is None else f"maillon {index} : "
        anomalies.append(AnomaliePAF(code, ou + message, index))

    def conclure(maillons: Sequence[Maillon] = (), nombre: int = 0, racine: str = "") -> RapportIntegritePAF:
        reserves = _reserves(maillons, signataires_de_confiance is not None, ancrage is not None, rejouer_preuves)
        if indecis:
            liste = ", ".join(map(str, indecis))
            reserves += (f"Verdict Z3 annoncé mais non retrouvé dans le délai de contrôle : maillon(s) {liste}.",)
        return RapportIntegritePAF(
            integre=not anomalies,
            nb_maillons=nombre,
            racine_merkle=racine,
            anomalies=tuple(anomalies),
            maillons_non_signes=tuple(m.index for m in maillons if m.signature is None),
            reserves=reserves,
            journal_json=texte,
        )

    # 1. Lecture stricte de l'enveloppe.
    try:
        source = _charger(texte)
        cles = {"schema", "journal_id", "dossier", "siren", "signataires", "maillons", "racine_merkle", "sceau"}
        if not isinstance(source, dict) or set(source) != cles or source["schema"] != SCHEMA:
            raise ErreurPAF("enveloppe ou schéma inconnu")
        if not isinstance(source["maillons"], list) or not isinstance(source["signataires"], list):
            raise ErreurPAF("listes attendues")
        _motif(source["journal_id"], _RE_ID, "identifiant du journal")
        _texte(source["dossier"], "dossier")
        _motif(source["siren"], _RE_SIREN, "SIREN")
        declares = [Signataire(**_champs(Signataire, s, "signataire")) for s in source["signataires"]]
    except ErreurPAF as exc:
        signaler(FORMAT_ILLISIBLE, str(exc))
        return conclure()
    if source["sceau"] != _sceller(source):
        signaler(SCEAU_DIVERGENT, "l'en-tête, les signataires ou la racine ont changé depuis le scellement")
    confiance = declares if signataires_de_confiance is None else signataires_de_confiance
    admis = {s.identifiant: s for s in confiance}

    # 2. Maillons : contenu, chaînage, signature, preuve.
    maillons: list[Maillon] = []
    precedente, heure = _genese(source["journal_id"], source["dossier"], source["siren"]), ""
    for index, brut in enumerate(source["maillons"]):
        try:
            maillon = Maillon._lire(brut)
        except ErreurPAF as exc:
            signaler(FORMAT_ILLISIBLE, str(exc), index)
            precedente = heure = ""
            continue
        maillons.append(maillon)
        recalculee = maillon.calculer_empreinte()
        if recalculee != maillon.empreinte:
            signaler(CONTENU_ALTERE, "le contenu ne correspond plus à son empreinte", index)
        if maillon.index != index or (precedente and maillon.precedente != precedente):
            signaler(CHAINE_ROMPUE, "le lien avec le maillon précédent est rompu", index)
        if maillon.horodatage < heure:
            signaler(HORODATAGE_INCOHERENT, "heure antérieure au maillon précédent", index)
        if maillon.signature is not None:
            for code, message in _controler_signature(source["journal_id"], maillon, admis):
                signaler(code, message, index)
        if rejouer_preuves:
            raison, retrouve = _rejouer_preuve(maillon.piece, maillon.preuve)
            if raison:
                signaler(PREUVE_CONTREDITE, raison, index)
            elif maillon.preuve.rejouable and not retrouve:
                indecis.append(index)
        precedente, heure = recalculee, maillon.horodatage

    # 3. Racine de Merkle et repère externe.
    nombre, racine = len(source["maillons"]), ""
    if len(maillons) == nombre:
        racine = calculer_racine_merkle(m.feuille() for m in maillons)
        if racine != source["racine_merkle"]:
            signaler(RACINE_DIVERGENTE, "la racine de Merkle recalculée diffère de la racine enregistrée")
    if ancrage is not None:
        genese = _genese(source["journal_id"], source["dossier"], source["siren"])
        tetes = {0: genese} | {m.index + 1: m.calculer_empreinte() for m in maillons}
        if ancrage.journal_id != source["journal_id"] or tetes.get(ancrage.nb_maillons) != ancrage.tete_chaine:
            signaler(ANCRAGE_DIVERGENT, "l'historique ancré a été retiré, réécrit ou appartient à un autre journal")
    return conclure(maillons, nombre, racine)


def verifier_export_paf(texte: str, **options: Any) -> RapportIntegritePAF:
    """Revérifie un export JSON reçu : son empreinte, puis tout le journal qu'il contient."""
    source = _charger(texte)
    if not isinstance(source, dict) or set(source) != {"export", "empreinte"} or not isinstance(source["export"], dict):
        raise ErreurPAF("export inconnu")
    export = source["export"]
    if export.get("schema") != SCHEMA_EXPORT or _empreinte("export", export) != source["empreinte"]:
        raise JournalCorrompuError("export altéré : son empreinte ne correspond plus")
    rapport = verifier_integrite_paf(_canonique(export.get("journal")), **options)
    annonce = (export.get("nb_maillons"), export.get("racine_merkle"))
    if rapport.integre and (not rapport.exportable or annonce != (rapport.nb_maillons, rapport.racine_merkle)):
        raise JournalCorrompuError("export incohérent avec le journal qu'il contient")
    return rapport
