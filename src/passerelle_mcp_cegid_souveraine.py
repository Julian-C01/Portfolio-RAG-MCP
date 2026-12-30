"""Passerelle MCP comptable souveraine (étape 122) : l'IA lit et prépare, l'expert-comptable décide.

    from src.passerelle_mcp_cegid_souveraine import PasserelleMcpComptableSouveraine
    passerelle = PasserelleMcpComptableSouveraine(grand_livre={"DOS-1": lignes}, validateurs_habilites=["m.durand"])
    retour = passerelle.executer_outil_mcp("preparer_lot_brouillard", {...})       # statut EN_ATTENTE_EXPERT
    passerelle.statuer_sur_brouillard(retour["lot"]["lot_id"], "m.durand", True, "Pièce vérifiée")
    passerelle.exporter_registre_audit_cabinet()

Règles.
- Liste blanche : seuls les outils du catalogue s'exécutent. Toute autre demande lève `ErreurSecuriteMcp`, y compris si
  l'appelant se déclare humain : aucune écriture définitive n'est programmée ici, elle se fait dans l'ERP.
- `statuer_sur_brouillard` n'est pas un outil MCP. L'application du cabinet l'appelle après avoir authentifié la personne.
- Une décision est unique, motivée, et prise par quelqu'un d'autre que l'auteur du lot.
- Appels, refus et décisions sont inscrits dans un journal chaîné par SHA-256.

Limites.
- Le filtre des identifiants (« ia », « agent », « llm », « bot »...) écarte les noms de machines, il n'authentifie personne.
  `validateurs_habilites` restreint la décision aux personnes nommées ; l'authentification reste à la charge de l'appelant.
- SHA-256 sans clé détecte une altération, mais n'est pas une signature électronique : qui peut réécrire tout le journal
  peut le resceller. Conserver ailleurs la dernière empreinte révèle aussi une troncature.
- File et journal vivent en mémoire : exporter le registre avant l'arrêt du processus.
- Aucun appel réseau : les lectures portent sur le grand livre fourni au constructeur, pas sur un ERP Cegid connecté."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import unicodedata
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any

CENTIME = Decimal("0.01")
MONTANT_MAX = Decimal(10) ** 12
EMPREINTE_GENESE = "0" * 64

OUTILS_DEFINITIFS_INTERDITS = frozenset({"valider_ecriture_definitive", "cloturer_exercice", "supprimer_ecriture"})
JETONS_NON_HUMAINS = frozenset({"ia", "ai", "agent", "agents", "llm", "llms", "bot", "bots", "chatbot", "robot", "gpt"})
PREFIXES_NON_HUMAINS = ("agent", "llm", "chatbot")


class NiveauPrivilegeMcp(StrEnum):
    LECTURE_SEULE = "LECTURE_SEULE"
    ECRITURE_BROUILLARD = "ECRITURE_BROUILLARD"
    VALIDATION_DEFINITIVE_INTERDITE_IA = "VALIDATION_DEFINITIVE_INTERDITE_IA"


class StatutBrouillard(StrEnum):
    EN_ATTENTE_EXPERT = "EN_ATTENTE_EXPERT"
    APPROUVE_EXPERT = "APPROUVE_EXPERT"
    REJETE_EXPERT = "REJETE_EXPERT"


class ErreurPasserelleMcp(ValueError):
    """Demande invalide : argument, équilibre, lot ou dossier."""


class ErreurSecuriteMcp(PermissionError):
    """Demande interdite : outil hors catalogue, privilège insuffisant ou validateur non admis."""


class ErreurIntegriteAudit(RuntimeError):
    """Un lot ou le journal ne correspond plus à son empreinte."""


@dataclass(frozen=True)
class LotBrouillardComptable:
    lot_id: str
    dossier_id: str
    auteur_agent: str
    resume_operation: str
    montant_total_debit: Decimal
    montant_total_credit: Decimal
    statut: StatutBrouillard = StatutBrouillard.EN_ATTENTE_EXPERT
    validateur_humain: str | None = None
    motif_decision: str | None = None
    empreinte_sha256: str = ""

    def en_dict(self) -> dict[str, Any]:
        """Forme JSON : montants en texte à deux décimales, donc sans arrondi binaire."""
        return asdict(self) | {
            "montant_total_debit": f"{self.montant_total_debit:.2f}",
            "montant_total_credit": f"{self.montant_total_credit:.2f}",
            "statut": self.statut.value,
        }

    def calculer_empreinte(self) -> str:
        return _empreinte(self.en_dict())

    def sceller(self) -> LotBrouillardComptable:
        return replace(self, empreinte_sha256=self.calculer_empreinte())

    def est_integre(self) -> bool:
        return self.empreinte_sha256 == self.calculer_empreinte()


def _empreinte(contenu: Mapping[str, Any]) -> str:
    """SHA-256 du contenu canonique, hors champ `empreinte_sha256`."""
    utile = {cle: valeur for cle, valeur in contenu.items() if cle != "empreinte_sha256"}
    brut = json.dumps(utile, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(brut.encode("utf-8")).hexdigest()


def _texte(valeur: Any, nom: str, maximum: int = 200) -> str:
    """Texte non vide, sans caractère invisible : l'expert doit lire exactement ce qui est scellé."""
    if not isinstance(valeur, str) or not valeur.strip():
        raise ErreurPasserelleMcp(f"{nom} : texte non vide attendu")
    texte = unicodedata.normalize("NFC", valeur.strip())
    if len(texte) > maximum:
        raise ErreurPasserelleMcp(f"{nom} : {maximum} caractères au plus")
    if any(unicodedata.category(c).startswith("C") and c not in "\n\t" for c in texte):
        raise ErreurPasserelleMcp(f"{nom} : caractère invisible ou de contrôle refusé")
    return texte


def _montant(valeur: Any, nom: str, zero_admis: bool = False) -> Decimal:
    """Montant exact au centime. Un flottant est lu sous sa forme affichée ; au-delà du centime, il est refusé."""
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, str, Decimal)):
        raise ErreurPasserelleMcp(f"{nom} : montant attendu")
    try:
        montant = Decimal(repr(valeur) if isinstance(valeur, float) else valeur)
    except InvalidOperation:
        raise ErreurPasserelleMcp(f"{nom} : montant illisible") from None
    if not montant.is_finite() or abs(montant) > MONTANT_MAX:
        raise ErreurPasserelleMcp(f"{nom} : montant hors limites")
    if montant < 0 or (montant == 0 and not zero_admis):
        raise ErreurPasserelleMcp(f"{nom} : montant strictement positif attendu")
    if montant != montant.quantize(CENTIME):
        raise ErreurPasserelleMcp(f"{nom} : deux décimales au plus")
    return montant.quantize(CENTIME)


def _cle_identite(identifiant: str) -> str:
    return unicodedata.normalize("NFKC", identifiant).strip().casefold()


def _identifiant_humain(valeur: Any) -> str:
    """Refuse un identifiant vide, déguisé ou de machine. Compare des mots entiers : « sophia » et « talbot » passent."""
    try:
        identifiant = _texte(valeur, "validateur_humain")
    except ErreurPasserelleMcp as erreur:
        raise ErreurSecuriteMcp(f"Validation refusée : {erreur}") from None
    base = unicodedata.normalize("NFKD", identifiant)
    if any(c.isalpha() and not unicodedata.name(c, "").startswith("LATIN") for c in base):
        raise ErreurSecuriteMcp("Validation refusée : identifiant en lettres latines attendu")
    base = "".join(c for c in base if not unicodedata.combining(c))
    if not any(c.isalnum() for c in base):
        raise ErreurSecuriteMcp("Validation refusée : identifiant sans lettre ni chiffre")
    # Trois lectures : mots tels quels, mots séparés par la casse (« ValideurIA »), et lettres recollées (« l.l.m »).
    par_casse = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", base)
    jetons = {j for forme in (base, par_casse) for j in re.split(r"[^a-z]+", forme.casefold()) if j}
    jetons.add(re.sub(r"[^a-z]", "", base.casefold()))
    if any(j in JETONS_NON_HUMAINS or j.startswith(PREFIXES_NON_HUMAINS) for j in jetons):
        raise ErreurSecuriteMcp("Validation refusée : un agent IA ne peut pas valider, un humain habilité est requis")
    return identifiant


def _schema(obligatoires: Mapping[str, dict], facultatifs: Mapping[str, dict] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": {**obligatoires, **(facultatifs or {})}, "required": list(obligatoires),
            "additionalProperties": False}


_TEXTE = {"type": "string", "minLength": 1}
_MONTANT = {"type": ["string", "number"], "description": "Montant en euros, deux décimales au plus"}
_LECTURE = NiveauPrivilegeMcp.LECTURE_SEULE
_BROUILLARD = NiveauPrivilegeMcp.ECRITURE_BROUILLARD

# nom -> (niveau requis, description, schéma d'entrée)
_CATALOGUE: dict[str, tuple[NiveauPrivilegeMcp, str, dict[str, Any]]] = {
    "consulter_balance_dossier": (
        _LECTURE, "Balance d'un dossier : débit, crédit et solde par compte. Lecture seule.",
        _schema({"dossier_id": _TEXTE})),
    "consulter_grand_livre_dossier": (
        _LECTURE, "Lignes du grand livre d'un dossier, filtrables par début de numéro de compte. Lecture seule.",
        _schema({"dossier_id": _TEXTE}, {"compte": _TEXTE})),
    "preparer_lot_brouillard": (
        _BROUILLARD, "Dépose un lot équilibré dans la file de révision. Rien n'est écrit dans l'ERP.",
        _schema({"dossier_id": _TEXTE, "auteur_agent": _TEXTE, "resume_operation": _TEXTE,
                 "montant_total_debit": _MONTANT, "montant_total_credit": _MONTANT})),
    "lister_brouillards_en_attente": (
        _LECTURE, "Lots en attente de l'expert-comptable, filtrables par dossier. Lecture seule.",
        _schema({}, {"dossier_id": _TEXTE})),
}


class PasserelleMcpComptableSouveraine:
    """Orchestrateur cloisonné : lecture, brouillard, et sas de décision réservé à un humain."""

    def __init__(self, grand_livre: Mapping[str, Iterable[Mapping[str, Any]]] | None = None,
                 niveau: NiveauPrivilegeMcp = NiveauPrivilegeMcp.ECRITURE_BROUILLARD,
                 validateurs_habilites: Iterable[str] | None = None,
                 horloge: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self.niveau = NiveauPrivilegeMcp(niveau)
        if self.niveau not in (_LECTURE, _BROUILLARD):
            raise ErreurSecuriteMcp(f"{self.niveau} n'est pas un mode de session : ce niveau n'est jamais accordé")
        if isinstance(validateurs_habilites, str):
            raise ErreurPasserelleMcp("validateurs_habilites : liste d'identifiants attendue")
        # None : pas de liste, filtre des noms de machines seul. Liste vide : personne ne peut statuer.
        self._habilites = (None if validateurs_habilites is None
                           else frozenset(_cle_identite(_identifiant_humain(v)) for v in validateurs_habilites))
        self._grand_livre = {_texte(dossier, "dossier_id"): [self._ligne(ligne) for ligne in lignes]
                             for dossier, lignes in (grand_livre or {}).items()}
        self._horloge = horloge
        self._verrou = threading.RLock()
        self._lots: dict[str, LotBrouillardComptable] = {}
        self._journal: list[dict[str, Any]] = []
        self._executeurs: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "consulter_balance_dossier": self._consulter_balance,
            "consulter_grand_livre_dossier": self._consulter_grand_livre,
            "preparer_lot_brouillard": self._preparer_lot,
            "lister_brouillards_en_attente": self._lister_en_attente,
        }

    # --- Catalogue -------------------------------------------------------------------------------------------------

    def lister_outils_mcp_exposes(self) -> list[dict]:
        """Outils du mode courant, au format MCP. Le cloisonnement est revérifié à chaque appel."""
        self._verifier_cloisonnement()
        return [{
            "name": nom,
            "description": description,
            "inputSchema": copy.deepcopy(schema),
            "annotations": {"readOnlyHint": niveau is _LECTURE, "destructiveHint": False},
            "_meta": {"niveau_privilege": niveau.value, "ecriture_definitive": False},
        } for nom, (niveau, description, schema) in _CATALOGUE.items() if self._accorde(niveau)]

    def _verifier_cloisonnement(self) -> None:
        """Ce qui est exécutable est exactement ce qui est déclaré, et rien n'y est définitif."""
        interdits = OUTILS_DEFINITIFS_INTERDITS | {"statuer_sur_brouillard"}
        if (set(self._executeurs) != set(_CATALOGUE) or interdits & set(self._executeurs)
                or any(niveau not in (_LECTURE, _BROUILLARD) for niveau, _, _ in _CATALOGUE.values())):
            raise ErreurSecuriteMcp("Cloisonnement rompu : catalogue et outils exécutables divergent")

    def _accorde(self, requis: NiveauPrivilegeMcp) -> bool:
        return requis is _LECTURE or (requis is _BROUILLARD and self.niveau is _BROUILLARD)

    # --- Exécution -------------------------------------------------------------------------------------------------

    def executer_outil_mcp(self, nom_outil: str, arguments: dict, appelant_est_ia: bool = True) -> dict:
        """Exécute un outil du catalogue. `appelant_est_ia` est tracé, mais n'accorde aucun droit supplémentaire."""
        acteur = "IA" if appelant_est_ia else "HUMAIN"
        with self._verrou:
            try:
                self._verifier_cloisonnement()
                self._controler_outil(nom_outil, acteur)
                resultat = self._executeurs[nom_outil](self._controler_arguments(nom_outil, arguments))
            except (ErreurSecuriteMcp, ErreurPasserelleMcp) as erreur:
                self._journaliser_refus(acteur, nom_outil, erreur)
                raise
            if nom_outil == "preparer_lot_brouillard":
                self._journaliser("BROUILLARD_CREE", acteur, nom_outil, lot=resultat["lot"])
            else:
                self._journaliser("CONSULTATION", acteur, nom_outil, detail=str(arguments.get("dossier_id", "TOUS")))
            return {"outil": nom_outil, **resultat}

    def _controler_outil(self, nom_outil: Any, acteur: str) -> None:
        if not isinstance(nom_outil, str):
            raise ErreurSecuriteMcp("SÉCURITÉ : nom d'outil invalide")
        if _cle_identite(nom_outil) in OUTILS_DEFINITIFS_INTERDITS:
            motif = ("interdite à un agent IA, passer par preparer_lot_brouillard puis la décision de l'expert-comptable"
                     if acteur == "IA" else "absente de la passerelle, à faire dans l'ERP par une personne habilitée")
            raise ErreurSecuriteMcp(f"SÉCURITÉ : {_cle_identite(nom_outil)} est une opération définitive {motif}")
        if nom_outil not in _CATALOGUE:
            raise ErreurSecuriteMcp(f"SÉCURITÉ : outil hors catalogue {nom_outil[:80]!r}")
        if not self._accorde(_CATALOGUE[nom_outil][0]):
            raise ErreurSecuriteMcp(f"SÉCURITÉ : {nom_outil} exige {_CATALOGUE[nom_outil][0]}, session {self.niveau}")

    @staticmethod
    def _controler_arguments(nom_outil: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ErreurPasserelleMcp("arguments : dictionnaire attendu")
        schema = _CATALOGUE[nom_outil][2]
        if manquants := [cle for cle in schema["required"] if cle not in arguments]:
            raise ErreurPasserelleMcp(f"Arguments manquants : {', '.join(manquants)}")
        if inconnus := [str(cle)[:80] for cle in arguments if cle not in schema["properties"]]:
            raise ErreurPasserelleMcp(f"Arguments inconnus : {', '.join(inconnus)}")
        return arguments

    @staticmethod
    def _ligne(ligne: Mapping[str, Any]) -> dict[str, Any]:
        return {"date": str(ligne.get("date", "")), "journal": str(ligne.get("journal", "")),
                "compte": _texte(ligne.get("compte"), "compte"), "libelle": str(ligne.get("libelle", "")),
                "debit": _montant(ligne.get("debit", 0), "debit", zero_admis=True),
                "credit": _montant(ligne.get("credit", 0), "credit", zero_admis=True)}

    def _lignes(self, dossier: Any) -> tuple[str, list[dict[str, Any]]]:
        dossier_id = _texte(dossier, "dossier_id")
        if dossier_id not in self._grand_livre:
            raise ErreurPasserelleMcp(f"Aucun grand livre chargé pour le dossier {dossier_id}")
        return dossier_id, self._grand_livre[dossier_id]

    def _consulter_balance(self, arguments: dict[str, Any]) -> dict[str, Any]:
        dossier_id, lignes = self._lignes(arguments["dossier_id"])
        cumuls: dict[str, list[Decimal]] = {}
        for ligne in lignes:
            cumul = cumuls.setdefault(ligne["compte"], [Decimal(0), Decimal(0)])
            cumul[0] += ligne["debit"]
            cumul[1] += ligne["credit"]
        debit = sum((c[0] for c in cumuls.values()), Decimal(0))
        credit = sum((c[1] for c in cumuls.values()), Decimal(0))
        return {"dossier_id": dossier_id,
                "comptes": [{"compte": compte, "debit": f"{d:.2f}", "credit": f"{c:.2f}", "solde": f"{d - c:.2f}"}
                            for compte, (d, c) in sorted(cumuls.items())],
                "total_debit": f"{debit:.2f}", "total_credit": f"{credit:.2f}", "equilibree": debit == credit}

    def _consulter_grand_livre(self, arguments: dict[str, Any]) -> dict[str, Any]:
        dossier_id, lignes = self._lignes(arguments["dossier_id"])
        prefixe = _texte(arguments["compte"], "compte") if "compte" in arguments else ""
        return {"dossier_id": dossier_id,
                "lignes": [ligne | {"debit": f"{ligne['debit']:.2f}", "credit": f"{ligne['credit']:.2f}"}
                           for ligne in lignes if ligne["compte"].startswith(prefixe)]}

    def _preparer_lot(self, arguments: dict[str, Any]) -> dict[str, Any]:
        debit = _montant(arguments["montant_total_debit"], "montant_total_debit")
        credit = _montant(arguments["montant_total_credit"], "montant_total_credit")
        if debit != credit:
            raise ErreurPasserelleMcp(f"Brouillard déséquilibré : débit {debit} EUR, crédit {credit} EUR, "
                                      f"écart {abs(debit - credit)} EUR")
        lot = LotBrouillardComptable(
            lot_id=f"LOT-{uuid.uuid4().hex.upper()}",
            dossier_id=_texte(arguments["dossier_id"], "dossier_id"),
            auteur_agent=_texte(arguments["auteur_agent"], "auteur_agent"),
            resume_operation=_texte(arguments["resume_operation"], "resume_operation", 2000),
            montant_total_debit=debit, montant_total_credit=credit).sceller()
        self._lots[lot.lot_id] = lot
        return {"statut": lot.statut.value, "lot": lot.en_dict(),
                "message": "Lot en file de révision : aucune écriture comptable sans décision de l'expert-comptable."}

    def _lister_en_attente(self, arguments: dict[str, Any]) -> dict[str, Any]:
        dossier_id = _texte(arguments["dossier_id"], "dossier_id") if "dossier_id" in arguments else None
        lots = [lot.en_dict() for lot in self._lots.values()
                if lot.statut is StatutBrouillard.EN_ATTENTE_EXPERT and dossier_id in (None, lot.dossier_id)]
        return {"nombre": len(lots), "lots": lots}

    # --- Sas humain ------------------------------------------------------------------------------------------------

    def statuer_sur_brouillard(self, lot_id: str, validateur_humain: str, approuver: bool,
                               motif: str) -> LotBrouillardComptable:
        """Décision unique et motivée d'un humain. Approuver ne comptabilise rien : l'écriture se fait dans l'ERP."""
        with self._verrou:
            try:
                validateur = _identifiant_humain(validateur_humain)
                if self._habilites is not None and _cle_identite(validateur) not in self._habilites:
                    raise ErreurSecuriteMcp(f"Validation refusée : {validateur} n'est pas habilité")
                # Un « false » textuel serait vrai en Python : seul un booléen vaut décision.
                if not isinstance(approuver, bool):
                    raise ErreurPasserelleMcp("approuver : booléen attendu")
                motif_net = _texte(motif, "motif", 2000)
                lot = self._lots.get(lot_id) if isinstance(lot_id, str) else None
                if lot is None:
                    raise ErreurPasserelleMcp(f"Lot inconnu : {str(lot_id)[:80]}")
                if lot.statut is not StatutBrouillard.EN_ATTENTE_EXPERT:
                    raise ErreurPasserelleMcp(f"Lot déjà statué : {lot.statut}")
                if _cle_identite(validateur) == _cle_identite(lot.auteur_agent):
                    raise ErreurSecuriteMcp("Validation refusée : l'auteur d'un lot ne peut pas le valider")
            except (ErreurSecuriteMcp, ErreurPasserelleMcp) as erreur:
                self._journaliser_refus(str(validateur_humain)[:80], "statuer_sur_brouillard", erreur)
                raise
            self._exiger_integrite()
            statut = StatutBrouillard.APPROUVE_EXPERT if approuver else StatutBrouillard.REJETE_EXPERT
            decide = replace(lot, statut=statut, validateur_humain=validateur, motif_decision=motif_net).sceller()
            self._lots[lot_id] = decide
            self._journaliser("DECISION_EXPERT", validateur, "statuer_sur_brouillard", lot=decide.en_dict())
            return decide

    # --- Piste d'audit ---------------------------------------------------------------------------------------------

    def _journaliser(self, evenement: str, acteur: str, operation: str, detail: str = "",
                     lot: dict[str, Any] | None = None) -> None:
        entree = {"sequence": len(self._journal) + 1, "horodatage": self._horloge().isoformat(),
                  "evenement": evenement, "acteur": acteur, "operation": operation, "detail": detail[:500],
                  "lot": copy.deepcopy(lot),
                  "empreinte_precedente": self._journal[-1]["empreinte_sha256"] if self._journal else EMPREINTE_GENESE}
        self._journal.append(entree | {"empreinte_sha256": _empreinte(entree)})

    def _journaliser_refus(self, acteur: str, operation: Any, erreur: Exception) -> None:
        evenement = "REFUS_SECURITE" if isinstance(erreur, ErreurSecuriteMcp) else "REFUS_CONTROLE"
        # ascii() : un nom hostile (demi-codet isolé, caractère invisible) reste journalisable et lisible.
        self._journaliser(evenement, ascii(acteur)[1:-1], ascii(operation)[1:-1][:80], detail=ascii(str(erreur))[1:-1]
                          if not str(erreur).isprintable() else str(erreur))

    @staticmethod
    def verifier_registre(registre: list[dict]) -> bool:
        """Contrôle hors ligne d'un export : séquence, chaînage et empreinte de chaque entrée et de chaque lot."""
        precedente = EMPREINTE_GENESE
        try:
            for rang, entree in enumerate(registre, start=1):
                lot = entree["lot"]
                if (entree["sequence"] != rang or entree["empreinte_precedente"] != precedente
                        or entree["empreinte_sha256"] != _empreinte(entree)
                        or (lot is not None and lot["empreinte_sha256"] != _empreinte(lot))):
                    return False
                precedente = entree["empreinte_sha256"]
        except (KeyError, TypeError, ValueError):
            return False
        return True

    def verifier_integrite(self) -> bool:
        """Journal intact, et chaque lot de la file identique à sa dernière trace au journal."""
        with self._verrou:
            derniers = {e["lot"]["lot_id"]: e["lot"] for e in self._journal if e["lot"]}
            return (self.verifier_registre(self._journal)
                    and derniers == {cle: lot.en_dict() for cle, lot in self._lots.items()}
                    and all(lot.est_integre() for lot in self._lots.values()))

    def _exiger_integrite(self) -> None:
        if not self.verifier_integrite():
            raise ErreurIntegriteAudit("Piste d'audit altérée : un lot ou le journal ne correspond plus à son empreinte")

    def exporter_registre_audit_cabinet(self) -> list[dict]:
        """Historique complet, sérialisable en JSON. Refuse d'exporter une piste altérée."""
        with self._verrou:
            self._exiger_integrite()
            return copy.deepcopy(self._journal)
