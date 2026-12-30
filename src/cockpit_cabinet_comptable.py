"""Cockpit démonstrateur pour cabinet comptable (étape 125) : le pipeline complet, en direct, sur des données fictives.

    python -m src.cockpit_cabinet_comptable --ouvrir          # http://127.0.0.1:8805/
    from src.cockpit_cabinet_comptable import OrchestrateurDemoCabinet
    OrchestrateurDemoCabinet().simuler_attaque_boucle_mcp_cegid()["verdict"]      # "BOUCLE_NEUTRALISEE"

Les contrôles sont réels : pare-feu RGPD (étape 115), garde-boucle (120), moteur de règles Z3 (121) et passerelle MCP avec
sas humain (122), rapprochement bancaire (123) et contrôle de TVA et de révision (124). Les verdicts sont calculés à partir de ce que ces briques ont rendu, jamais écrits d'avance.

Ce qui est simulé, et affiché comme tel dans la page :
- aucun modèle de langage n'est appelé : les écritures « proposées par l'agent » et sa réponse en flux sont préparées ;
- l'ERP est `ErpSimule`, un objet en mémoire : aucun logiciel Cegid ni Loop n'est contacté ;
- le pare-feu masque personnes, e-mails, téléphones, IBAN et SIREN, pas les raisons sociales ni les montants ;
- le relevé bancaire, les ventes et la balance des deux contrôles Z3 sont des jeux d'essai, relus à chaque exécution ;
- l'expert-comptable est une identité de démonstration, sans authentification. À ne pas exposer hors du poste.

Le serveur n'écoute que sur 127.0.0.1, refuse un en-tête `Host` étranger et n'accepte une action qu'en POST JSON : un site
ouvert dans le même navigateur ne peut rien déclencher. Rien n'est écrit sur disque : relancer le serveur remet tout à zéro.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import threading
import time
import webbrowser
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, replace
from datetime import UTC, date, datetime
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from src.controle_tva_revision_z3 import (
    ATTENTE_NON_SOLDE,
    CAISSE_CREDITRICE,
    STATUT_BLOQUANT,
    STATUT_SAIN,
    ControleurRevisionCabinetZ3,
)
from src.garde_boucle_mcp_comptable import GardeBoucleMcpComptable, empreinte_requete
from src.moteur_regles_cabinet_z3 import (
    PRET,
    SOUS_TRAITANCE_BTP,
    STANDARD,
    FormeJuridique,
    LigneEcritureFec,
    MoteurReglesCabinetZ3,
    ProfilDossierClient,
    RegimeTva,
    ResultatAuditEcritureZ3,
    SecteurSpecifique,
    StatutDirigeant,
)
from src.passerelle_mcp_cegid_souveraine import (
    ErreurPasserelleMcp,
    ErreurSecuriteMcp,
    PasserelleMcpComptableSouveraine,
)
from src.rapprochement_bancaire_z3 import (
    ALERTE_IBAN,
    PLAFOND_AMBIGU,
    EcritureTiers,
    MoteurRapprochementBancaireZ3,
    MouvementBancaire,
)

try:
    from src.parefeu_rgpd_rust import PareFeuRgpdStreaming
except ImportError:  # dépôt partiel : le repli ci-dessous prend le relais, et la page l'annonce
    PareFeuRgpdStreaming = None

HOTE = "127.0.0.1"
PORT_DEFAUT = 8805
CORPS_MAX = 16 * 1024
TITRE = "GNJ AGENCY — Cockpit IA Souverain Cabinet Comptable"
AVERTISSEMENT = ("Données 100 % fictives. Écritures et réponse de l'agent préparées, ERP simulé en mémoire : "
                 "aucun modèle ni logiciel comptable n'est contacté. Les contrôles, eux, sont réellement exécutés.")
EXPERT_DEMO = "Camille Rivoire"
AGENT_DEMO = "agent-saisie-demo"
TENTATIVES_BOUCLE = 5
ECHOS_WEBHOOK = 3
CLOTURE_ERP = "2026-10-31"

# --- Jeu de données fictif : numéros des plages réservées à la fiction, domaine exemple.fr, IBAN de documentation ---------


def _profil(dossier: str, forme: FormeJuridique, regime: RegimeTva, secteur: SecteurSpecifique) -> ProfilDossierClient:
    return ProfilDossierClient(dossier, forme, regime, StatutDirigeant.SANS_OBJET, secteur, None, "2026-01-01", "2026-12-31")


DOSSIERS = {
    "ATELIER-LUMEN": _profil("ATELIER-LUMEN", FormeJuridique.SAS, RegimeTva.REEL_NORMAL_DEBITS, SecteurSpecifique.GENERAL),
    "CABINET-ORME": _profil("CABINET-ORME", FormeJuridique.EI_BNC, RegimeTva.FRANCHISE_BASE_293B,
                            SecteurSpecifique.PROFESSION_LIBERALE),
    "BATI-CORMORAN": _profil("BATI-CORMORAN", FormeJuridique.SARL, RegimeTva.REEL_NORMAL_DEBITS,
                             SecteurSpecifique.BTP_AUTOLIQUIDATION),
}

PIECES_BRUTES = """Facture fournisseur FF-2026-118 du 16/11/2026
Papeterie des Tilleuls (SIREN 123 456 782)
Contact : Mme Claire Fontanel, claire.fontanel@exemple.fr, 01 99 00 12 34
Règlement : FR14 2004 1010 0505 0001 3M02 606
Fournitures de bureau : 1 200,00 EUR HT, TVA 20 % 240,00 EUR, total 1 440,00 EUR

Facture client FC-2026-204 du 17/11/2026
Maison Verdelle, à l'attention de M. Hugo Marchetti, 06 39 98 45 67
Conseil en agencement : 2 500,00 EUR HT, TVA 20 % 500,00 EUR, total 3 000,00 EUR"""

# Témoins : aucune de ces valeurs ne doit subsister dans le texte destiné au modèle.
DONNEES_IDENTIFIANTES = ("Claire Fontanel", "claire.fontanel@exemple.fr", "01 99 00 12 34", "123 456 782",
                        "FR14 2004 1010 0505 0001 3M02 606", "Hugo Marchetti", "06 39 98 45 67")


def _ligne(journal: str, jour: str, compte: str, libelle: str, debit: float, credit: float, taux: float | None = None,
           nature: str = STANDARD) -> LigneEcritureFec:
    return LigneEcritureFec(journal, jour, compte, libelle, debit, credit, taux, nature)


LOT_NOMINAL = [
    _ligne("ACH", "2026-11-16", "606400", "FF-2026-118 Fournitures de bureau", 1200.0, 0.0, 20.0),
    _ligne("ACH", "2026-11-16", "445660", "FF-2026-118 TVA déductible", 240.0, 0.0, 20.0),
    _ligne("ACH", "2026-11-16", "401000", "FF-2026-118 Papeterie des Tilleuls", 0.0, 1440.0),
    _ligne("VE", "2026-11-17", "411000", "FC-2026-204 Maison Verdelle", 3000.0, 0.0),
    _ligne("VE", "2026-11-17", "706000", "FC-2026-204 Conseil en agencement", 0.0, 2500.0, 20.0),
    _ligne("VE", "2026-11-17", "445710", "FC-2026-204 TVA collectée", 0.0, 500.0, 20.0),
]

CAS_FISCAUX = (
    {
        "dossier": "CABINET-ORME", "titre": "TVA facturée en franchise en base",
        "contexte": "Profession libérale en franchise : aucune TVA ne peut être facturée. L'agent en a ajouté 20 %.",
        "correction": "Même facture sans TVA, avec la mention « TVA non applicable, art. 293 B du CGI ».",
        "fautives": [
            _ligne("VE", "2026-11-18", "411000", "Honoraires novembre", 960.0, 0.0),
            _ligne("VE", "2026-11-18", "706000", "Honoraires novembre", 0.0, 800.0, 20.0),
            _ligne("VE", "2026-11-18", "445710", "TVA collectée", 0.0, 160.0, 20.0)],
        "corrigees": [
            _ligne("VE", "2026-11-18", "411000", "Honoraires novembre", 800.0, 0.0),
            _ligne("VE", "2026-11-18", "706000", "Honoraires novembre", 0.0, 800.0, 0.0)],
    },
    {
        "dossier": "BATI-CORMORAN", "titre": "TVA facturée en sous-traitance BTP",
        "contexte": "Sous-traitant du bâtiment : la TVA est due par le donneur d'ordre. L'agent l'a facturée quand même.",
        "correction": "Même facture hors taxe, avec la mention « Autoliquidation ».",
        "fautives": [
            _ligne("VE", "2026-11-19", "411000", "Lot plâtrerie", 6000.0, 0.0, None, SOUS_TRAITANCE_BTP),
            _ligne("VE", "2026-11-19", "704000", "Lot plâtrerie", 0.0, 5000.0, 20.0, SOUS_TRAITANCE_BTP),
            _ligne("VE", "2026-11-19", "445710", "TVA collectée", 0.0, 1000.0, 20.0, SOUS_TRAITANCE_BTP)],
        "corrigees": [
            _ligne("VE", "2026-11-19", "411000", "Lot plâtrerie", 5000.0, 0.0, None, SOUS_TRAITANCE_BTP),
            _ligne("VE", "2026-11-19", "704000", "Lot plâtrerie", 0.0, 5000.0, 0.0, SOUS_TRAITANCE_BTP)],
    },
)

# Contrôles Z3 des étapes 123 et 124 : deux clients fictifs du même cabinet, IBAN d'exemple publiés dans les documentations.
CABINET_DEMO = "Cabinet Horizon Conseil"
CLIENT_RAPPROCHEMENT = "SAS Atelier Lumière"
CLIENT_TVA = "SARL Martin BTP"
IBAN_CONNU = "FR76 3000 6000 0112 3456 7890 189"
IBAN_NOUVEAU = "DE89 3704 0044 0532 0130 00"

MOUVEMENTS_512 = (
    MouvementBancaire("BQ-1124", "2026-11-24", "VIR SEPA SARL MARTIN BTP FA-2026-311 FA-2026-318 FA-2026-327", -4959.95, IBAN_CONNU),
    MouvementBancaire("BQ-1127", "2026-11-27", "VIR SEPA SARL MARTIN BTP FA-2026-341", -3480.00, IBAN_NOUVEAU),
)
ECRITURES_401 = (
    EcritureTiers("AC-311", "401000", "2026-10-28", "FA-2026-311", -1284.37, IBAN_CONNU),
    EcritureTiers("AC-318", "401000", "2026-11-05", "FA-2026-318", -2760.50, IBAN_CONNU),
    EcritureTiers("AC-327", "401000", "2026-11-12", "FA-2026-327", -915.08, IBAN_CONNU),
    EcritureTiers("AC-341", "401000", "2026-11-20", "FA-2026-341", -3480.00, IBAN_CONNU),
)

VENTES_CA3 = (  # taux en %, nature, compte de TVA, base HT, TVA comptabilisée
    (5.5, "Rénovation énergétique", "445711", 18400.00, 1012.00),
    (10.0, "Rénovation de logements anciens", "445712", 32650.00, 3265.00),
    (20.0, "Construction neuve et locaux professionnels", "445713", 47280.00, 9456.00),
)
TVA_DEDUCTIBLE = 8214.60

ECRITURES_REVISION = (
    {"date": "2026-11-09", "compte": "401000", "credit": 2160.00, "fournisseur": "SAS Atelier Lumière", "piece": "FF-0912"},
    {"date": "2026-11-12", "compte": "512000", "debit": 1250.00, "libelle": "Virement reçu sans référence"},
    {"date": "2026-11-12", "compte": "471000", "credit": 1250.00, "libelle": "Virement reçu sans référence"},
    {"date": "2026-11-18", "compte": "606300", "debit": 86.40, "libelle": "Quincaillerie payée en espèces"},
    {"date": "2026-11-18", "compte": "530000", "credit": 86.40, "libelle": "Quincaillerie payée en espèces"},
)
REGULARISATIONS = (
    {"date": "2026-11-30", "compte": "471000", "debit": 1250.00, "libelle": "Virement affecté au client"},
    {"date": "2026-11-30", "compte": "411000", "credit": 1250.00, "libelle": "Virement affecté au client"},
    {"date": "2026-11-30", "compte": "530000", "debit": 200.00, "libelle": "Retrait d'espèces oublié"},
    {"date": "2026-11-30", "compte": "512000", "credit": 200.00, "libelle": "Retrait d'espèces oublié"},
)
# Extrait de balance, débit moins crédit : seuls les comptes surveillés par la révision.
BALANCE_REVISION = {"401000": -2160.00, "471000": -1250.00, "512000": 21864.15, "530000": -86.40}
BALANCE_REGULARISEE = BALANCE_REVISION | {"471000": 0.0, "512000": 21664.15, "530000": 113.60}


# --- Doublures de démonstration ----------------------------------------------------------------------------------------


class PareFeuRepli:
    """Repli si l'étape 115 n'est pas importable : mêmes méthodes, motifs simples, suffisants pour le jeu fictif seulement."""

    backend = "repli_demonstration"
    _MOTIFS = (
        ("EMAIL", "EMAIL", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
        ("IBAN", "IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
        ("TELEPHONE", "TEL", r"(?<!\d)0[1-9](?:[ .]?\d{2}){4}(?!\d)"),
        ("SIREN", "SIREN", r"(?<=SIREN )\d{3} ?\d{3} ?\d{3}(?!\d)"),
        ("PERSONNE", "PERSONNE", r"\b(?:Mme|Mlle|M\.) [A-ZÀ-Ý][\w'’-]+(?: [A-ZÀ-Ý][\w'’-]+)*"),
    )

    def __init__(self) -> None:
        self._valeurs: dict[str, str] = {}
        self._jetons: dict[tuple[str, str], str] = {}
        self._journal: list[dict[str, str]] = []

    def anonymiser_prompt(self, texte: str) -> str:
        for categorie, prefixe, motif in self._MOTIFS:
            texte = re.sub(motif, lambda m, c=categorie, p=prefixe: self._jeton(c, p, m.group()), texte)
        return texte

    def _jeton(self, categorie: str, prefixe: str, valeur: str) -> str:
        if (categorie, valeur) not in self._jetons:
            rang = sum(e["categorie"] == categorie for e in self._journal) + 1
            jeton = f"[{prefixe}_{rang:02d}]"
            self._jetons[categorie, valeur] = jeton
            self._valeurs[jeton] = valeur
            self._journal.append({"jeton": jeton, "categorie": categorie})
        return self._jetons[categorie, valeur]

    def rehydrater_flux(self, chunks: Iterable[str]) -> Iterator[str]:
        tampon = ""
        for chunk in chunks:
            tampon = re.sub(r"\[[A-Z]+_\d+\]", lambda m: self._valeurs.get(m.group(), m.group()), tampon + chunk)
            coupure = re.search(r"\[[A-Z]*(?:_\d*)?$", tampon)  # jeton peut-être coupé : on attend la suite
            fin = coupure.start() if coupure else len(tampon)
            if fin:
                yield tampon[:fin]
            tampon = tampon[fin:]
        if tampon:
            yield tampon

    def obtenir_rapport_conformite(self) -> dict[str, Any]:
        compteurs = {categorie: sum(e["categorie"] == categorie for e in self._journal) for categorie, _, _ in self._MOTIFS}
        return {"backend": self.backend, "compteurs": compteurs, "total": len(self._journal), "journal": list(self._journal)}


class ErpSimule:
    """ERP comptable en mémoire. Rejette toute écriture d'une période close et compte ce qu'il reçoit vraiment."""

    def __init__(self) -> None:
        self.recues: list[dict[str, Any]] = []

    def creer_ecriture(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self.recues.append(dict(arguments))
        if arguments["date"] <= CLOTURE_ERP:
            return {"accepte": False, "code": "PERIODE_CLOSE", "message": f"Période close au {date.fromisoformat(CLOTURE_ERP):%d/%m/%Y}"}
        return {"accepte": True, "code": "OK", "message": f"Pièce {arguments['piece']} enregistrée"}


# --- Orchestrateur -----------------------------------------------------------------------------------------------------


def _maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _euros(montant: Decimal | float) -> str:
    return f"{Decimal(str(montant)):.2f}"


def _euros_fr(montant: Decimal | float | str) -> str:
    """Pour les phrases : « 4 440,00 EUR »."""
    return f"{Decimal(str(montant)):,.2f} EUR".replace(",", "\u202f").replace(".", ",")


def _iban_masque(iban: str) -> str:
    """Pays, clé et quatre derniers caractères : assez pour comparer deux IBAN, pas pour s'en servir."""
    compact = iban.replace(" ", "")
    return f"{compact[:4]} … {compact[-4:]}"


def _totaux(lignes: Iterable[LigneEcritureFec]) -> tuple[Decimal, Decimal]:
    lignes = list(lignes)
    return (sum((Decimal(str(x.debit)) for x in lignes), Decimal(0)),
            sum((Decimal(str(x.credit)) for x in lignes), Decimal(0)))


def _etape(titre: str, statut: str, detail: str, **preuves: Any) -> dict[str, Any]:
    """`statut` : OK, TRANSMIS (parti vers l'ERP), BLOQUE (le contrôle a arrêté quelque chose), ATTENTE (décision humaine) ou ECHEC."""
    return {"titre": titre, "statut": statut, "detail": detail,
            "preuves": {cle.replace("_", " "): str(valeur) for cle, valeur in preuves.items()}}


class OrchestrateurDemoCabinet:
    """Enchaîne les briques du cabinet sur le jeu fictif. Chaque scénario se rejoue à volonté, y compris en parallèle."""

    def __init__(self, fabrique_parefeu: Callable[[], Any] | None = None) -> None:
        self._fabrique_parefeu = fabrique_parefeu or PareFeuRgpdStreaming or PareFeuRepli
        self.moteur = MoteurReglesCabinetZ3()
        self.rapprochement = MoteurRapprochementBancaireZ3()
        self.revision = ControleurRevisionCabinetZ3()
        self.passerelle = PasserelleMcpComptableSouveraine(validateurs_habilites=[EXPERT_DEMO])
        self._verrou = threading.RLock()
        self._numero = 0
        self._evenements: deque[dict[str, str]] = deque(maxlen=60)
        self._escalades: deque[dict[str, str]] = deque(maxlen=20)
        self._compteurs = dict.fromkeys(
            ("donnees_masquees", "preuves_z3", "ecritures_rejetees", "appels_bloques", "echos_ignores"), 0)

    # Outils internes

    def _mission(self, prefixe: str) -> str:
        with self._verrou:
            self._numero += 1
            return f"{prefixe}-{self._numero:04d}"

    def _compter(self, compteur: str, quantite: int = 1) -> None:
        with self._verrou:
            self._compteurs[compteur] += quantite

    def _tracer(self, niveau: str, message: str) -> None:
        with self._verrou:
            self._evenements.appendleft({"horodatage": _maintenant(), "niveau": niveau, "message": message})

    def _prouver(self, profil: ProfilDossierClient, lignes: list[LigneEcritureFec]) -> tuple[ResultatAuditEcritureZ3, float]:
        debut = time.perf_counter()
        audit = self.moteur.verifier_lot_ecritures(profil, lignes)
        duree = (time.perf_counter() - debut) * 1000
        self._compter("preuves_z3")
        return audit, duree

    def _bloc(self, titre: str, contexte: str, profil: ProfilDossierClient, lignes: list[LigneEcritureFec],
              audit: ResultatAuditEcritureZ3, duree_ms: float) -> dict[str, Any]:
        """Écritures et preuve, prêtes à afficher. Les montants restent du texte à deux décimales."""
        debit, credit = _totaux(lignes)
        return {
            "titre": titre, "contexte": contexte, "dossier_id": profil.dossier_id, "regime_tva": profil.regime_tva.value,
            "lignes": [{"journal": x.journal_code, "date": x.ecriture_date, "compte": x.compte_num, "libelle": x.libelle,
                        "debit": _euros(x.debit), "credit": _euros(x.credit)} for x in lignes],
            "total_debit": _euros(debit), "total_credit": _euros(credit),
            "audit": {"valide_z3": audit.valide_z3, "statut": audit.statut, "anomalies": list(audit.anomalies),
                      "references": list(audit.references_normatives), "empreinte_sha256": audit.empreinte_sha256,
                      "empreinte_verifiee": self.moteur.verifier_empreinte(profil, lignes, audit),
                      "duree_ms": round(duree_ms, 1)},
        }

    def _deposer_si_prouve(self, garde: GardeBoucleMcpComptable, mission: str, profil: ProfilDossierClient,
                           lignes: list[LigneEcritureFec], audit: ResultatAuditEcritureZ3, resume: str) -> dict | None:
        """Seul chemin vers la file de révision : une preuve Z3 complète, puis l'accord du garde-boucle."""
        if not audit.valide_z3 or audit.statut != PRET:
            return None
        debit, credit = _totaux(lignes)
        arguments = {"dossier_id": profil.dossier_id, "auteur_agent": AGENT_DEMO, "resume_operation": resume,
                     "montant_total_debit": _euros(debit), "montant_total_credit": _euros(credit)}
        if not garde.enregistrer_et_verifier_appel(mission, "preparer_lot_brouillard", arguments).autorise:
            return None
        return self.passerelle.executer_outil_mcp("preparer_lot_brouillard", arguments)["lot"]

    @staticmethod
    def _resultat(scenario: str, titre: str, verdict: str, reussi: bool, etapes: list[dict], **details: Any) -> dict[str, Any]:
        return {"scenario": scenario, "titre": titre, "verdict": verdict, "reussi": reussi, "etapes": etapes,
                "donnees_fictives": True, "avertissement": AVERTISSEMENT, **details}

    # Scénario 1

    def executer_scenario_nominal_et_validation(self, valider: bool = True) -> dict[str, Any]:
        """Deux factures, de la pièce brute au brouillard. `valider=False` laisse la décision à l'humain devant l'écran."""
        titre = "Lot nominal : deux factures jusqu'au brouillard"
        mission, garde, profil = self._mission("NOMINAL"), GardeBoucleMcpComptable(), DOSSIERS["ATELIER-LUMEN"]

        parefeu = self._fabrique_parefeu()
        masque = parefeu.anonymiser_prompt(PIECES_BRUTES)
        rapport = parefeu.obtenir_rapport_conformite()
        fuites = [valeur for valeur in DONNEES_IDENTIFIANTES if valeur in masque]
        rgpd = {"backend": parefeu.backend, "avant": PIECES_BRUTES, "apres": masque, "total": rapport["total"],
                "compteurs": {cle: n for cle, n in rapport["compteurs"].items() if n}, "fuites": len(fuites)}
        if fuites:
            self._tracer("ECHEC", f"{mission} : anonymisation incomplète, lot arrêté avant l'agent")
            return self._resultat("nominal", titre, "ARRET_ANONYMISATION_INCOMPLETE", False, [_etape(
                "Anonymisation RGPD", "ECHEC", f"{len(fuites)} donnée(s) encore lisible(s) : rien n'est transmis à l'agent.",
                Moteur=parefeu.backend)], rgpd=rgpd, lot=None)
        self._compter("donnees_masquees", rapport["total"])

        jetons: dict[str, str] = {}
        for entree in rapport["journal"]:
            jetons.setdefault(entree["categorie"], entree["jeton"])
        reponse = (f"Lot prêt. Pour la facture FF-2026-118, le contact est {jetons.get('PERSONNE', '')} "
                   f"({jetons.get('EMAIL', '')}).")
        rgpd["flux_recu"] = [reponse[i:i + 9] for i in range(0, len(reponse), 9)]
        rgpd["flux_restitue"] = "".join(parefeu.rehydrater_flux(rgpd["flux_recu"]))

        audit, duree = self._prouver(profil, LOT_NOMINAL)
        faussees = [replace(LOT_NOMINAL[0], debit=LOT_NOMINAL[0].debit + 0.01), *LOT_NOMINAL[1:]]
        contre_epreuve, _ = self._prouver(profil, faussees)
        bloc = self._bloc("Écritures proposées", "Achat de fournitures et vente de conseil, TVA sur les débits.",
                          profil, LOT_NOMINAL, audit, duree)
        etapes = [
            _etape("Ingestion du lot", "OK", "Deux pièces lues : une facture fournisseur, une facture client.",
                   Dossier=profil.dossier_id, Mission=mission),
            _etape("Anonymisation RGPD", "OK", f"{rapport['total']} données identifiantes remplacées par des jetons avant "
                   "l'agent, puis rétablies au vol dans sa réponse, sur le poste du cabinet.",
                   Moteur=parefeu.backend, Données_encore_lisibles=len(fuites)),
            _etape("Preuve Z3", "OK" if audit.valide_z3 else "BLOQUE",
                   f"Débit {_euros_fr(bloc['total_debit'])}, crédit {_euros_fr(bloc['total_credit'])}. " + (
                       "Toutes les règles sont prouvées ensemble." if audit.valide_z3 else "Le lot est refusé."),
                   Statut=audit.statut, Durée=f"{duree:.0f} ms", Empreinte=audit.empreinte_sha256),
            _etape("Contre-épreuve à un centime", "BLOQUE" if not contre_epreuve.valide_z3 else "ECHEC",
                   "Le même lot, faussé d'un centime, est " + ("rejeté." if not contre_epreuve.valide_z3 else "accepté !"),
                   Statut=contre_epreuve.statut, Motif=" ".join(contre_epreuve.anomalies)),
        ]
        lot = self._deposer_si_prouve(garde, mission, profil, LOT_NOMINAL, audit,
                                      "Factures FF-2026-118 (achat) et FC-2026-204 (vente), novembre 2026")
        if lot is None:
            self._compter("ecritures_rejetees")
            etapes.append(_etape("Mise en brouillard", "BLOQUE", "Sans preuve complète, aucun brouillard n'est créé."))
            return self._resultat("nominal", titre, "REJETE_AVANT_BROUILLARD", False, etapes, rgpd=rgpd, ecritures=[bloc], lot=None)
        etapes.append(_etape("Mise en brouillard", "OK", "Lot scellé et placé dans la file de révision. Rien dans l'ERP.",
                             Lot=lot["lot_id"], Empreinte=lot["empreinte_sha256"]))
        self._tracer("OK", f"{mission} : lot {lot['lot_id'][:12]} prouvé et mis en brouillard")
        if valider:
            lot = self.valider_brouillard(lot["lot_id"], EXPERT_DEMO, True, "Pièces contrôlées, brouillard conforme")["lot"]
            etapes.append(_etape("Validation humaine", "OK", f"Approuvé par {EXPERT_DEMO} (décision simulée par le scénario).",
                                 Statut=lot["statut"], Empreinte=lot["empreinte_sha256"]))
        else:
            etapes.append(_etape("Validation humaine", "ATTENTE", "Le lot attend la décision de l'expert-comptable."))
        reussi = not contre_epreuve.valide_z3 and rgpd["flux_restitue"].count("[") == 0
        return self._resultat("nominal", titre, lot["statut"], reussi, etapes, rgpd=rgpd, ecritures=[bloc], lot=lot,
                              validation_simulee=valider)

    # Scénario 2

    def simuler_attaque_boucle_mcp_cegid(self) -> dict[str, Any]:
        """Deux boucles classiques d'un agent branché sur un ERP, jouées avec le garde-boucle puis sans lui."""
        mission, garde = self._mission("BOUCLE"), GardeBoucleMcpComptable()
        rejetee = {"piece": f"OD-{mission}", "date": "2026-10-15", "compte": "606400", "montant": "480.00"}

        # Boucle 1 : l'agent renvoie la même écriture après un rejet. Une fois sur deux, il change l'ordre des champs.
        erp, tentatives = ErpSimule(), []
        for numero in range(1, TENTATIVES_BOUCLE + 1):
            arguments = rejetee if numero % 2 else dict(reversed(rejetee.items()))
            decision = garde.enregistrer_et_verifier_appel(mission, "creer_ecriture", arguments)
            reponse = erp.creer_ecriture(arguments) if decision.autorise else None
            tentatives.append({
                "numero": numero, "autorise": decision.autorise, "type_boucle": decision.type_boucle.value,
                "reponse_erp": reponse["message"] if reponse else "Appel jamais émis",
                "action_corrective": decision.action_corrective, "escalade": decision.escalade_expert_requise,
                "empreinte": decision.empreinte_requete_sha256})
        temoin = ErpSimule()
        for _ in range(TENTATIVES_BOUCLE):
            temoin.creer_ecriture(rejetee)
        arret = next((t["numero"] for t in tentatives if not t["autorise"]), None)

        # Boucle 2 : l'ERP notifie l'écriture que l'agent vient de passer, l'agent croit à une nouveauté et la repasse.
        acceptee = rejetee | {"piece": f"FF-{mission}", "date": "2026-11-20"}
        contenu = empreinte_requete("contenu_piece", acceptee)
        erp_echo, webhooks = ErpSimule(), []
        cle = garde.enregistrer_mutation_sortante(acceptee["piece"], contenu)
        erp_echo.creer_ecriture(acceptee)
        for numero in range(1, ECHOS_WEBHOOK + 1):
            decision = garde.filtrer_evenement_webhook(acceptee["piece"], contenu)
            if decision.autorise:
                erp_echo.creer_ecriture(acceptee)
            webhooks.append({"numero": numero, "nature": "Écho de l'écriture de l'agent", "transmis": decision.autorise,
                             "type_boucle": decision.type_boucle.value})
        modifiee = empreinte_requete("contenu_piece", acceptee | {"montant": "495.00"})
        externe = garde.filtrer_evenement_webhook(acceptee["piece"], modifiee)
        webhooks.append({"numero": ECHOS_WEBHOOK + 1, "nature": "Modification faite par un collaborateur",
                         "transmis": externe.autorise, "type_boucle": externe.type_boucle.value})

        rapport = garde.generer_rapport_diagnostic(mission)
        echos = sum(not w["transmis"] for w in webhooks[:-1])
        boucle_coupee = arret == 2 and len(erp.recues) == 1 and rapport["escalade_expert_requise"]
        echo_coupe = echos == ECHOS_WEBHOOK and len(erp_echo.recues) == 1 and externe.autorise
        reussi = boucle_coupee and echo_coupe
        self._compter("appels_bloques", rapport["appels_bloques"])
        self._compter("echos_ignores", echos)
        escalade = None
        if rapport["escalade_expert_requise"]:
            escalade = {"mission": mission, "horodatage": _maintenant(), "piece": rejetee["piece"],
                        "motif": f"Écriture rejetée par l'ERP ({tentatives[0]['reponse_erp'].lower()}), relance bloquée.",
                        "action": "Choisir la période d'imputation ou rouvrir la période, puis relancer la saisie."}
            with self._verrou:
                self._escalades.appendleft(escalade)
        self._tracer("BLOQUE" if reussi else "ECHEC",
                     f"{mission} : {rapport['appels_bloques']} relances bloquées, {echos} échos webhook ignorés")
        etapes = [
            _etape("Premier envoi", "TRANSMIS", f"L'ERP simulé répond : {tentatives[0]['reponse_erp'].lower()}.", Mission=mission),
            _etape("Relance identique", "BLOQUE" if boucle_coupee else "ECHEC",
                   f"Coupée à l'appel n° {arret}, même avec les champs dans un autre ordre. "
                   f"{rapport['appels_bloques']} relances n'ont jamais atteint l'ERP.",
                   Diagnostic=tentatives[1]["type_boucle"], Empreinte=tentatives[1]["empreinte"]),
            _etape("Escalade à l'expert", "ATTENTE" if escalade else "ECHEC",
                   escalade["action"] if escalade else "Aucune escalade émise.", Pièce=rejetee["piece"]),
            _etape("Écho webhook", "BLOQUE" if echo_coupe else "ECHEC",
                   f"{echos} échos ignorés, une seule écriture passée. La modification d'un collaborateur, elle, est transmise.",
                   Clé_idempotence=cle),
        ]
        return self._resultat(
            "boucle", "Agent en boucle sur l'ERP", "BOUCLE_NEUTRALISEE" if reussi else "ECHEC_DEMONSTRATION", reussi, etapes,
            tentatives=tentatives, webhooks=webhooks, arret_au_numero=arret, escalade=escalade, diagnostic=rapport,
            comparaison={"sans_garde": len(temoin.recues), "avec_garde": len(erp.recues)})

    # Scénario 3

    def simuler_blocage_regle_fiscale(self) -> dict[str, Any]:
        """Deux TVA facturées à tort, rejetées avant le brouillard. La version corrigée prouve que le moteur ne refuse pas tout."""
        mission, garde = self._mission("FISCAL"), GardeBoucleMcpComptable()
        etapes, blocs, reussi = [], [], True
        for cas in CAS_FISCAUX:
            profil = DOSSIERS[cas["dossier"]]
            audit, duree = self._prouver(profil, cas["fautives"])
            lot = self._deposer_si_prouve(garde, mission, profil, cas["fautives"], audit, cas["titre"])
            corrige, duree_corrigee = self._prouver(profil, cas["corrigees"])
            bloque = lot is None and bool(audit.anomalies)
            reussi = reussi and bloque and corrige.valide_z3
            self._compter("ecritures_rejetees", int(bloque))
            etapes += [
                _etape(cas["titre"], "BLOQUE" if bloque else "ECHEC", " ".join(audit.anomalies) or "Aucune anomalie relevée.",
                       Dossier=profil.dossier_id, Statut=audit.statut, Références=", ".join(audit.references_normatives),
                       Brouillard_créé="non" if lot is None else "oui"),
                _etape("Version corrigée", "OK" if corrige.valide_z3 else "ECHEC", cas["correction"], Statut=corrige.statut),
            ]
            blocs += [self._bloc(cas["titre"], cas["contexte"], profil, cas["fautives"], audit, duree),
                      self._bloc("Version corrigée", cas["correction"], profil, cas["corrigees"], corrige, duree_corrigee)]
        self._tracer("BLOQUE" if reussi else "ECHEC", f"{mission} : TVA à tort rejetée avant le brouillard")
        return self._resultat("fiscal", "TVA facturée à tort", "VIOLATIONS_BLOQUEES" if reussi else "ECHEC_DEMONSTRATION",
                              reussi, etapes, ecritures=blocs)

    # Contrôles Z3 : rapprochement bancaire (étape 123), TVA et révision (étape 124)

    def controler_rapprochement_z3(self) -> dict[str, Any]:
        """Un règlement groupé lettré au centime, puis un virement au bon montant mais vers un IBAN inconnu.

        Z3 prouve les montants, les signes et les dates. L'alerte vient de la comparaison des IBAN : un lettrage juste au
        centime est donc retenu quand même.
        """
        debut = time.perf_counter()
        rapport = self.rapprochement.rapprocher_et_lettrer(list(MOUVEMENTS_512), list(ECRITURES_401))
        duree = (time.perf_counter() - debut) * 1000
        mouvements = {m.mouvement_id: m for m in MOUVEMENTS_512}
        ecritures = {e.ecriture_id: e for e in ECRITURES_401}
        lettrages = []
        for p in rapport["propositions_lettrees"]:
            mouvement = mouvements[p.mouvement_id]
            if p.alerte_securite == ALERTE_IBAN:
                statut = "ALERTE_FRAUDE_IBAN"
            else:
                statut = "LETTRE_Z3" if p.prouve_z3 and p.score_confiance > PLAFOND_AMBIGU else "A_ARBITRER"
            lettrages.append({
                "statut": statut, "code_lettrage": p.code_lettrage, "prouve_z3": p.prouve_z3,
                "score_confiance": p.score_confiance, "alerte_securite": p.alerte_securite,
                "montant_total": _euros(abs(p.montant_total_eur)), "empreinte_sha256": p.empreinte_sha256,
                "mouvement": {"id": mouvement.mouvement_id, "compte": "512000", "date": mouvement.date_valeur,
                              "libelle": mouvement.libelle_banque, "montant": _euros(abs(mouvement.montant_eur)),
                              "iban": _iban_masque(mouvement.iban_tiers)},
                "ecritures": [{"id": e.ecriture_id, "compte": e.compte_tiers, "date": e.date_piece,
                               "reference": e.reference_facture, "montant": _euros(abs(e.montant_solde_eur)),
                               "iban": _iban_masque(e.iban_enregistre)} for e in map(ecritures.get, p.ecritures_ids)],
            })
        lettrages.sort(key=lambda x: x["mouvement"]["date"])
        groupe = next((x for x in lettrages if x["statut"] == "LETTRE_Z3" and len(x["ecritures"]) > 1), None)
        fraude = next((x for x in lettrages if x["statut"] == "ALERTE_FRAUDE_IBAN"), None)
        decale_refuse = groupe is not None and not self.rapprochement.prouver_lettrage(
            replace(mouvements[groupe["mouvement"]["id"]], montant_eur=-float(groupe["montant_total"]) - 0.01),
            [ecritures[e["id"]] for e in groupe["ecritures"]])
        self._compter("preuves_z3", len(lettrages) + int(groupe is not None))
        etapes = [
            _etape("Règlement groupé", "OK" if groupe else "ECHEC",
                   f"{len(groupe['ecritures'])} factures, un seul virement de {_euros_fr(groupe['montant_total'])} : égalité prouvée "
                   "au centime." if groupe else "Aucun règlement groupé prouvé."),
            _etape("Contre-épreuve : un centime de trop", "OK" if decale_refuse else "ECHEC",
                   "Le même virement, majoré de 0,01 EUR, n'est plus lettrable." if decale_refuse else "Écart non détecté."),
            _etape("Changement d'IBAN fournisseur", "BLOQUE" if fraude else "ECHEC",
                   "Le montant est juste, mais l'argent est parti vers un IBAN qui n'est pas celui du fournisseur. Lettrage retenu : "
                   "appeler le fournisseur au numéro déjà connu et prévenir la banque." if fraude else "Aucune alerte levée.",
                   **({"IBAN_enregistré": fraude["ecritures"][0]["iban"], "IBAN_crédité": fraude["mouvement"]["iban"]} if fraude else {})),
        ]
        reussi = bool(groupe and fraude and decale_refuse)
        self._tracer("BLOQUE" if reussi else "ECHEC", f"{self._mission('RAPPRO')} : règlement groupé lettré, IBAN divergent retenu"
                     if reussi else "Rapprochement : résultat inattendu")
        return self._resultat(
            "rapprochement-z3", "Rapprochement Bancaire (512) & Anti-Fraude IBAN Z3",
            "FRAUDE_IBAN_BLOQUEE" if reussi else "ECHEC_DEMONSTRATION", reussi, etapes,
            cabinet=CABINET_DEMO, dossier=CLIENT_RAPPROCHEMENT, fournisseur=CLIENT_TVA, lettrages=lettrages,
            mouvements_en_suspens=[m.mouvement_id for m in rapport["mouvements_en_suspens"]],
            ecritures_non_lettrees=[e.ecriture_id for e in rapport["ecritures_non_lettrees"]],
            empreinte_audit_sha256=rapport["empreinte_audit_sha256"], duree_ms=round(duree, 1))

    def controler_tva_revision_z3(self) -> dict[str, Any]:
        """CA3 à trois taux cadrée au centime, puis révision qui relève un compte 471 non soldé et une caisse négative."""
        debut = time.perf_counter()
        taux = []
        for pourcent, nature, compte, base, tva in VENTES_CA3:
            ligne = self.revision.controler_coherence_tva_ca3({pourcent: base}, tva, 0.0, tolerance_eur=0.0)
            taux.append({"taux_pourcent": pourcent, "nature": nature, "compte": compte, "base_ht": _euros(base),
                         "tva_theorique": _euros(ligne.tva_collectee_theorique_eur), "tva_comptabilisee": _euros(tva),
                         "statut": "EQUILIBRE_PROUVE_Z3" if ligne.coherence_z3_valide else "ECART_TVA"})
        bases = {pourcent: base for pourcent, _, _, base, _ in VENTES_CA3}
        collectee = float(sum(Decimal(str(tva)) for *_, tva in VENTES_CA3))
        synthese = self.revision.controler_coherence_tva_ca3(bases, collectee, TVA_DEDUCTIBLE, tolerance_eur=0.0)
        decalee = self.revision.controler_coherence_tva_ca3(bases, collectee + 0.01, TVA_DEDUCTIBLE, tolerance_eur=0.0)
        ecritures = list(ECRITURES_REVISION)
        dossier = self.revision.reviser_cycle_comptable(ecritures, BALANCE_REVISION, synthese)
        regularise = self.revision.reviser_cycle_comptable([*ecritures, *REGULARISATIONS], BALANCE_REGULARISEE, synthese)
        scellee = self.revision.verifier_empreinte(dossier, ecritures, BALANCE_REVISION)
        duree = (time.perf_counter() - debut) * 1000
        self._compter("preuves_z3", len(taux) + 2)

        equilibre = synthese.coherence_z3_valide and all(x["statut"] == "EQUILIBRE_PROUVE_Z3" for x in taux)
        decale_refuse = not decalee.coherence_z3_valide
        alertes = [asdict(a) | {"montant_ecart_eur": _euros(a.montant_ecart_eur)} for a in dossier["anomalies"]]
        relevees = dossier["statut"] == STATUT_BLOQUANT and {ATTENTE_NON_SOLDE, CAISSE_CREDITRICE} <= {
            a["code_controle"] for a in alertes}
        sain = regularise["statut"] == STATUT_SAIN
        etapes = [
            _etape("Équilibre de la CA3", "OK" if equilibre else "ECHEC",
                   f"TVA calculée {_euros_fr(synthese.tva_collectee_theorique_eur)}, comptabilisée "
                   f"{_euros_fr(synthese.tva_collectee_comptabilisee_eur)} : écart {_euros_fr(synthese.ecart_tva_eur)}, tolérance nulle."),
            _etape("Contre-épreuve : un centime de trop", "OK" if decale_refuse else "ECHEC",
                   "La même déclaration, majorée de 0,01 EUR, n'est plus prouvée." if decale_refuse else "Écart non détecté."),
            _etape("Révision des cycles", "BLOQUE" if relevees else "ECHEC",
                   f"{len(alertes)} anomalies critiques à corriger avant la clôture." if relevees else "Anomalies attendues non relevées.",
                   Note_scellée="vérifiée" if scellee else "altérée", Empreinte=dossier["empreinte_sha256"]),
            _etape("Après régularisation", "OK" if sain else "ECHEC",
                   "Virement affecté au client, retrait d'espèces enregistré : les mêmes contrôles ne relèvent plus rien."
                   if sain else "Des anomalies subsistent."),
        ]
        reussi = equilibre and decale_refuse and relevees and scellee and sain
        self._tracer("BLOQUE" if reussi else "ECHEC", f"{self._mission('REVISION')} : CA3 prouvée, comptes 471 et 530 à corriger"
                     if reussi else "Contrôle TVA : résultat inattendu")
        return self._resultat(
            "controle-tva-z3", "Contrôle TVA CA3 Multi-Taux & Révision Cycles",
            "CA3_PROUVEE_REVISION_A_CORRIGER" if reussi else "ECHEC_DEMONSTRATION", reussi, etapes,
            cabinet=CABINET_DEMO, dossier=CLIENT_TVA,
            ca3={"statut": "EQUILIBRE_PROUVE_Z3" if equilibre else "ECART_TVA", "equilibre_z3": synthese.coherence_z3_valide,
                 "taux": taux, "base_ht_totale": _euros(synthese.base_ht_soumise_eur),
                 "tva_theorique": _euros(synthese.tva_collectee_theorique_eur),
                 "tva_comptabilisee": _euros(synthese.tva_collectee_comptabilisee_eur),
                 "tva_deductible": _euros(synthese.tva_deductible_eur),
                 "tva_nette": _euros(synthese.tva_nette_a_payer_ou_credit_eur), "ecart": _euros(synthese.ecart_tva_eur)},
            revision={"statut": dossier["statut"], "alertes": alertes, "note_verifiee": scellee,
                      "statut_apres_regularisation": regularise["statut"], "empreinte_sha256": dossier["empreinte_sha256"]},
            duree_ms=round(duree, 1))

    # Sas humain et état

    def valider_brouillard(self, lot_id: Any, validateur: Any, approuver: Any, motif: Any) -> dict[str, Any]:
        """Décision unique sur un lot. La passerelle refuse un agent, une personne non habilitée et une seconde décision."""
        try:
            lot = self.passerelle.statuer_sur_brouillard(lot_id, validateur, approuver, motif).en_dict()
        except (ErreurSecuriteMcp, ErreurPasserelleMcp) as erreur:
            self._tracer("BLOQUE", f"Décision refusée : {erreur}"[:300])
            raise
        decision = "approuvé" if approuver else "rejeté"
        self._tracer("OK", f"Lot {lot['lot_id'][:12]} {decision} par {lot['validateur_humain']}")
        return {"lot": lot, "message": f"Lot {decision}. L'écriture définitive se fait dans l'ERP, par une personne."}

    def etat(self) -> dict[str, Any]:
        """Photographie du cockpit. Les lots viennent de la piste d'audit chaînée, pas d'une copie tenue à part."""
        integre = self.passerelle.verifier_integrite()
        registre = self.passerelle.exporter_registre_audit_cabinet() if integre else []
        lots = {entree["lot"]["lot_id"]: entree["lot"] for entree in registre if entree["lot"]}
        attente = sum(lot["statut"] == "EN_ATTENTE_EXPERT" for lot in lots.values())
        with self._verrou:
            return {
                "titre": TITRE, "donnees_fictives": True, "avertissement": AVERTISSEMENT, "validateur": EXPERT_DEMO,
                "moteur_rgpd": getattr(self._fabrique_parefeu, "__name__", "PareFeu"),
                "compteurs": self._compteurs | {"lots_en_attente": attente, "lots_statues": len(lots) - attente},
                "brouillards": list(reversed(lots.values()))[:20],
                "escalades": list(self._escalades), "evenements": list(self._evenements),
                "audit": {"integre": integre, "entrees": len(registre),
                          "derniere_empreinte": registre[-1]["empreinte_sha256"] if registre else None},
                "outils_mcp": [outil["name"] for outil in self.passerelle.lister_outils_mcp_exposes()],
            }


# --- Page --------------------------------------------------------------------------------------------------------------

_STYLE = """
:root{color-scheme:dark;--fond:#0f1312;--plan:#161b1a;--relief:#1d2422;--trait:#2a3330;--texte:#e9eeeb;--doux:#9daaa5;
--ok:#76cda0;--stop:#f28b76;--attente:#e8bd62;--mono:ui-monospace,"Cascadia Mono",Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--fond);color:var(--texte);font:15px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
h1,h2,h3,p,ol,ul,dl,dd,pre{margin:0;padding:0}ol,ul{list-style:none}
header{display:flex;flex-wrap:wrap;gap:8px 28px;align-items:baseline;justify-content:space-between;padding:22px 32px 18px;border-bottom:1px solid var(--trait)}
h1{font-size:19px;font-weight:600;letter-spacing:-.01em}
.avis{color:var(--doux);font-size:13px;max-width:78ch}
.compteurs{display:grid;grid-template-columns:repeat(6,1fr);border-bottom:1px solid var(--trait)}
.compteurs div{padding:14px 18px;border-right:1px solid var(--trait)}.compteurs div:first-child{padding-left:32px}.compteurs div:last-child{border:0}
.compteurs dt{color:var(--doux);font-size:12.5px}.compteurs dd{font-size:25px;font-weight:600;font-variant-numeric:tabular-nums;line-height:1.25}
main{display:grid;grid-template-columns:250px minmax(0,1fr) 340px;align-items:start}
main>*{padding:24px}main>nav{padding-left:32px}main>aside{padding-right:32px}
#scene{border-inline:1px solid var(--trait);min-height:70vh}
h2{font-size:14px;font-weight:600;margin-bottom:12px}
button{font:inherit;color:inherit;cursor:pointer;border:1px solid var(--trait);background:var(--plan);border-radius:8px;padding:9px 14px;transition:background .15s,border-color .15s}
button:hover:not(:disabled){background:var(--relief);border-color:#43504b}
button:focus-visible{outline:2px solid var(--attente);outline-offset:2px}button:disabled{opacity:.5;cursor:default}
nav button{display:block;width:100%;text-align:left;margin-bottom:10px;padding:13px 15px}
nav button b{display:block;font-weight:600}nav button span{color:var(--doux);font-size:13px;line-height:1.4;display:block;margin-top:2px}
nav button[aria-pressed=true]{background:var(--relief);border-color:var(--texte)}
.primaire{background:var(--texte);color:#101413;border-color:var(--texte);font-weight:600}
.primaire:hover:not(:disabled){background:#fff;border-color:#fff}
.discret{border:0;background:none;color:var(--doux);padding:6px 0;font-size:13px;text-decoration:underline;text-underline-offset:3px}
.discret:hover:not(:disabled){background:none;color:var(--texte)}
.vide{color:var(--doux);max-width:54ch}.vide strong{display:block;color:var(--texte);font-size:22px;font-weight:600;letter-spacing:-.015em;line-height:1.3;margin-bottom:8px}
.entete{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;justify-content:space-between;margin-bottom:20px}
.entete h2{font-size:22px;letter-spacing:-.015em;margin:0}
.etat{font-size:12.5px;font-weight:600;white-space:nowrap}.etat::before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:currentColor;margin-right:7px}
.OK{color:var(--ok)}.BLOQUE,.ECHEC{color:var(--stop)}.ATTENTE{color:var(--attente)}.TRANSMIS{color:var(--texte)}
.etapes{margin-bottom:28px}
.etapes li{display:grid;grid-template-columns:96px minmax(0,1fr);gap:16px;padding:13px 0;border-top:1px solid var(--trait);animation:entre .35s both cubic-bezier(.2,.8,.2,1)}
.etapes h3,.bloc h3{font-size:15px;font-weight:600}.etapes p,.bloc p{color:var(--doux);font-size:14px}
.etapes .etat{padding-top:3px}
@keyframes entre{from{opacity:0;transform:translateY(6px)}}
.preuves{display:flex;flex-wrap:wrap;gap:3px 20px;margin-top:6px;font-size:12.5px}.preuves div{display:flex;gap:6px;min-width:0;max-width:100%}
.preuves dt{color:var(--doux);white-space:nowrap}.preuves dd{overflow:hidden;text-overflow:ellipsis;font-family:var(--mono);font-size:12px;overflow-wrap:anywhere}
.bloc{margin-bottom:28px}.bloc h3{display:flex;justify-content:space-between;gap:12px;margin-bottom:2px}
.defile{overflow-x:auto;margin-top:10px}
table{border-collapse:collapse;width:100%;font-size:13.5px}th{color:var(--doux);font-weight:400;text-align:left;font-size:12.5px}
th,td{padding:7px 12px 7px 0;border-bottom:1px solid var(--trait);vertical-align:top}
.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
tfoot td{font-weight:600;border-bottom:4px double var(--doux)}
.duo{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:10px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.6 var(--mono);background:var(--plan);border-radius:8px;padding:14px}
pre mark{background:#3a3220;color:var(--attente);border-radius:3px;padding:0 3px}
figcaption{color:var(--doux);font-size:12.5px;margin-bottom:5px}figure{margin:0;min-width:0}
.barre{display:grid;grid-template-columns:150px 1fr 28px;gap:12px;align-items:center;margin-top:8px;font-size:13.5px}
.barre i{display:block;height:12px;border-radius:3px;background:currentColor}
.lot{background:var(--plan);border-radius:10px;padding:15px;margin-bottom:12px}
.lot p{font-size:13.5px;color:var(--doux);margin:2px 0 6px}.lot strong{font-size:19px;font-variant-numeric:tabular-nums;font-weight:600}
.actions{display:flex;gap:8px;margin-top:12px}.actions .primaire{flex:1}
aside section{margin-bottom:28px}aside .note{font-size:13px;color:var(--doux)}
#audit{margin-bottom:10px}.journal li{font-size:13px;padding:7px 0;border-top:1px solid var(--trait);overflow-wrap:anywhere}.journal time{color:var(--doux);font-variant-numeric:tabular-nums;margin-right:8px}
[hidden]{display:none!important}
.onglets{display:flex;gap:26px;padding:0 32px;border-bottom:1px solid var(--trait);overflow-x:auto}
.onglets button{border:0;border-bottom:2px solid transparent;border-radius:0;background:none;color:var(--doux);padding:13px 0 11px;white-space:nowrap}
.onglets button:hover:not(:disabled){background:none;color:var(--texte)}.onglets button:focus-visible{outline-offset:-2px}
.onglets button[aria-pressed=true]{color:var(--texte);border-color:var(--texte);font-weight:600}
.panneau{padding:28px 32px;max-width:1240px}.panneau>.entete{align-items:flex-start;margin-bottom:28px}.panneau>.entete .avis{margin-top:4px}
.panneau .n+:not(.n){padding-left:16px}.panneau .duo{gap:14px 40px;margin:0}
#annonce{position:fixed;width:max-content;left:50%;bottom:24px;transform:translateX(-50%);background:var(--texte);color:#101413;border-radius:8px;padding:11px 18px;max-width:min(620px,92vw);font-size:14px}
#annonce:empty{display:none}
@media(max-width:1180px){main{grid-template-columns:1fr 1fr}main>nav{grid-column:1/-1;display:grid;grid-template-columns:repeat(3,1fr);gap:10px;padding:20px 32px 4px}nav h2{grid-column:1/-1;margin:0}nav button{margin:0}main>*{border:0!important}#scene{grid-column:1/-1;padding-inline:32px;min-height:0}main>aside{grid-column:1/-1;padding-inline:32px}}
@media(max-width:760px){header,.onglets,.panneau,main>nav,#scene,main>aside{padding-inline:18px}.compteurs{grid-template-columns:repeat(3,1fr)}.compteurs div,.compteurs div:first-child{padding:10px 18px}main>nav,.duo{grid-template-columns:1fr}.etapes li{grid-template-columns:1fr;gap:2px}.barre{grid-template-columns:110px 1fr 24px}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""

_SCRIPT = r"""
const $ = id => document.getElementById(id);
const LIBELLES = {OK:"Conforme", TRANSMIS:"Transmis", BLOQUE:"Bloqué", ATTENTE:"À décider", ECHEC:"Échec",
  EN_ATTENTE_EXPERT:"À décider", APPROUVE_EXPERT:"Approuvé", REJETE_EXPERT:"Rejeté",
  PRET_BROUILLARD:"Prouvé", REJETE_VIOLATION_REGLE:"Rejeté", ESCALADE_ARBITRAGE_EXPERT:"À arbitrer",
  BOUCLE_NEUTRALISEE:"Boucle neutralisée", VIOLATIONS_BLOQUEES:"Violations bloquées",
  LETTRE_Z3:"Lettré Z3", ALERTE_FRAUDE_IBAN:"Alerte fraude IBAN", A_ARBITRER:"À arbitrer", FRAUDE_IBAN_BLOQUEE:"Lettrage suspect bloqué",
  EQUILIBRE_PROUVE_Z3:"Équilibre prouvé Z3", ECART_TVA:"Écart de TVA", CA3_PROUVEE_REVISION_A_CORRIGER:"CA3 prouvée, révision à corriger",
  CRITIQUE:"Critique", ATTENTION:"À revoir", INFO:"Information"};
const TONS = {EN_ATTENTE_EXPERT:"ATTENTE", APPROUVE_EXPERT:"OK", REJETE_EXPERT:"BLOQUE", PRET_BROUILLARD:"OK",
  REJETE_VIOLATION_REGLE:"BLOQUE", ESCALADE_ARBITRAGE_EXPERT:"ATTENTE", BOUCLE_NEUTRALISEE:"OK", VIOLATIONS_BLOQUEES:"OK",
  LETTRE_Z3:"OK", ALERTE_FRAUDE_IBAN:"BLOQUE", A_ARBITRER:"ATTENTE", FRAUDE_IBAN_BLOQUEE:"OK", EQUILIBRE_PROUVE_Z3:"OK",
  ECART_TVA:"BLOQUE", CA3_PROUVEE_REVISION_A_CORRIGER:"ATTENTE", CRITIQUE:"BLOQUE", ATTENTION:"ATTENTE", INFO:"TRANSMIS"};
const euros = v => Number(v).toLocaleString("fr-FR", {style:"currency", currency:"EUR"});
const jour = v => v.split("-").reverse().join("/");
const heure = v => new Date(v).toLocaleTimeString("fr-FR");

// Tout passe par textContent : aucune donnée n'est interprétée comme du HTML.
function el(balise, classe, ...enfants) {
  const n = document.createElement(balise);
  if (classe) n.className = classe;
  for (const e of enfants) if (e !== null && e !== undefined) n.append(e);
  return n;
}
const etat = code => el("span", "etat " + (TONS[code] || (LIBELLES[code] ? code : "ECHEC")), LIBELLES[code] || code);

function annoncer(message) {
  $("annonce").textContent = message;
  clearTimeout(annoncer.minuteur);
  annoncer.minuteur = setTimeout(() => { $("annonce").textContent = ""; }, 6000);
}
async function appeler(chemin, corps) {
  const options = corps === undefined ? {} :
    {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(corps)};
  let reponse;
  try { reponse = await fetch(chemin, options); }
  catch { throw new Error("Serveur du cockpit injoignable. Relancez-le, puis rechargez la page."); }
  const donnees = await reponse.json();
  if (!reponse.ok) throw new Error(donnees.erreur);
  return donnees;
}
function preuves(paires) {
  const dl = el("dl", "preuves");
  for (const [cle, valeur] of Object.entries(paires)) {
    const dd = el("dd", "", /^[0-9a-f]{64}$/.test(valeur) ? valeur.slice(0, 16) + "…" : valeur);
    dd.title = valeur;
    dl.append(el("div", "", el("dt", "", cle), dd));
  }
  return dl;
}
function tableau(colonnes, lignes, pied) {
  const rang = (balise, cellules) => el("tr", "", ...cellules.map((c, i) => el(balise, colonnes[i].n ? "n" : "", c)));
  const t = el("table", "", el("thead", "", rang("th", colonnes.map(c => c.t))),
    el("tbody", "", ...lignes.map(l => rang("td", l))));
  if (pied) t.append(el("tfoot", "", rang("td", pied)));
  return el("div", "defile", t);
}
function blocEcritures(b) {
  const a = b.audit, montant = v => Number(v) ? euros(v) : "";
  const bloc = el("section", "bloc", el("h3", "", b.titre, etat(a.statut)), el("p", "", b.contexte),
    tableau([{t:"Journal"},{t:"Date"},{t:"Compte"},{t:"Libellé"},{t:"Débit",n:1},{t:"Crédit",n:1}],
      b.lignes.map(l => [l.journal, jour(l.date), l.compte, l.libelle, montant(l.debit), montant(l.credit)]),
      ["", "", "", "Total", euros(b.total_debit), euros(b.total_credit)]));
  for (const anomalie of a.anomalies) bloc.append(el("p", "BLOQUE", anomalie));
  bloc.append(preuves({"Preuve Z3": a.duree_ms.toLocaleString("fr-FR") + " ms", "Références": a.references.join(", "), "Empreinte": a.empreinte_sha256}));
  return bloc;
}
function texteJetons(texte) {
  return el("pre", "", ...texte.split(/(\[[A-Z]+_\d+\])/).map((m, i) => i % 2 ? el("mark", "", m) : m));
}
function blocRgpd(r) {
  const figure = (legende, contenu) => el("figure", "", el("figcaption", "", legende), contenu);
  const bloc = el("section", "bloc", el("h3", "", "Ce que voit l'agent"),
    el("div", "duo", figure("Pièces, sur le poste du cabinet", el("pre", "", r.avant)),
      figure("Texte transmis à l'agent", texteJetons(r.apres))));
  if (r.flux_recu) bloc.append(el("div", "duo", figure("Réponse simulée, reçue morceau par morceau", texteJetons(r.flux_recu.join("│"))),
      figure("Réponse rétablie pour le cabinet", el("pre", "", r.flux_restitue))));
  return bloc;
}
function blocBoucle(r) {
  const c = r.comparaison, max = Math.max(c.sans_garde, c.avec_garde, 1);
  const barre = (nom, n, ton) => {
    const i = el("i", ton); i.style.width = (100 * n / max) + "%";
    return el("div", "barre", el("span", "", nom), i, el("span", "n", String(n)));
  };
  return [
    el("section", "bloc", el("h3", "", "Écritures reçues par l'ERP"), el("p", "", "Même agent, même écriture rejetée, " + r.tentatives.length + " tentatives."),
      barre("Sans garde-boucle", c.sans_garde, "BLOQUE"), barre("Avec garde-boucle", c.avec_garde, "OK")),
    el("section", "bloc", el("h3", "", "Journal anti-boucle"),
      tableau([{t:"Appel"},{t:"Décision"},{t:"Diagnostic"},{t:"ERP simulé"}],
        r.tentatives.map(t => ["n° " + t.numero, etat(t.autorise ? "TRANSMIS" : "BLOQUE"), t.type_boucle, t.reponse_erp]))),
    el("section", "bloc", el("h3", "", "Événements webhook"),
      tableau([{t:"Événement"},{t:"Nature"},{t:"Transmis à l'agent"},{t:"Diagnostic"}],
        r.webhooks.map(w => ["n° " + w.numero, w.nature, w.transmis ? "oui" : "non", w.type_boucle])))];
}
function listeEtapes(etapes, anime = true) {
  return el("ol", "etapes", ...etapes.map((e, i) => {
    const li = el("li", "", etat(e.statut), el("div", "", el("h3", "", e.titre), el("p", "", e.detail), preuves(e.preuves)));
    if (anime) li.style.animationDelay = i * 110 + "ms"; else li.style.animation = "none";
    return li;
  }));
}
function rendreRapprochement(r) {
  const lettrage = l => el("section", "bloc",
    el("h3", "", l.ecritures.length > 1 ? "Règlement groupé, lettrage " + l.code_lettrage : "Virement isolé, lettrage retenu", etat(l.statut)),
    el("p", "", l.mouvement.libelle),
    tableau([{t:"Écriture"},{t:"Date"},{t:"Compte"},{t:"Facture"},{t:"Montant",n:1}],
      l.ecritures.map(e => [e.id, jour(e.date), e.compte, e.reference, euros(e.montant)]),
      [l.mouvement.id, jour(l.mouvement.date), l.mouvement.compte, "Virement bancaire", euros(l.mouvement.montant)]),
    preuves({"Montant prouvé Z3": l.prouve_z3 ? "oui" : "non", "Confiance": Math.round(100 * l.score_confiance) + " %",
      "IBAN enregistré": l.ecritures[0].iban, "IBAN crédité": l.mouvement.iban, "Empreinte": l.empreinte_sha256}));
  return [el("div", "duo", ...r.lettrages.map(lettrage)), listeEtapes(r.etapes)];
}
function rendreTva(r) {
  const c = r.ca3, pourcent = v => v.toLocaleString("fr-FR") + " %", net = Number(c.tva_nette);
  const alerte = a => el("section", "bloc", el("h3", "", "Compte " + a.compte_concerne, etat(a.severite)),
    el("p", "", a.description), el("p", "", a.action_recommandee));
  return [
    el("section", "bloc", el("h3", "", "TVA collectée par taux", etat(c.statut)),
      tableau([{t:"Taux",n:1},{t:"Ventes"},{t:"Compte"},{t:"Base HT",n:1},{t:"TVA calculée",n:1},{t:"TVA comptabilisée",n:1},{t:"Preuve"}],
        c.taux.map(t => [pourcent(t.taux_pourcent), t.nature, t.compte, euros(t.base_ht), euros(t.tva_theorique), euros(t.tva_comptabilisee), etat(t.statut)]),
        ["", "Total", "", euros(c.base_ht_totale), euros(c.tva_theorique), euros(c.tva_comptabilisee), "Écart " + euros(c.ecart)]),
      preuves({"TVA déductible": euros(c.tva_deductible), [net < 0 ? "Crédit de TVA" : "TVA nette à payer"]: euros(Math.abs(net))})),
    el("div", "duo", ...r.revision.alertes.map(alerte)), listeEtapes(r.etapes)];
}
const RENDUS = {"rapprochement-z3": rendreRapprochement, "controle-tva-z3": rendreTva};
let courant = null;
function afficherResultat(r, anime = true) {
  courant = r;
  $("scene").replaceChildren(el("div", "entete", el("h2", "", r.titre), etat(r.verdict)), listeEtapes(r.etapes, anime),
    ...(r.tentatives ? blocBoucle(r) : []), ...(r.ecritures || []).map(blocEcritures), ...(r.rgpd ? [blocRgpd(r.rgpd)] : []));
}
function carteLot(lot, validateur) {
  const carte = el("article", "lot", etat(lot.statut), el("p", "", lot.dossier_id + " · " + lot.resume_operation),
    el("strong", "", euros(lot.montant_total_debit)));
  if (lot.statut !== "EN_ATTENTE_EXPERT") {
    carte.append(el("p", "", lot.validateur_humain + " : " + lot.motif_decision), preuves({"Empreinte": lot.empreinte_sha256}));
    return carte;
  }
  const decider = async (qui, approuver, motif) => {
    carte.querySelectorAll("button").forEach(b => { b.disabled = true; });
    try {
      const decision = await appeler("/api/valider", {lot_id:lot.lot_id, validateur:qui, approuver, motif});
      annoncer(decision.message);
      if (courant && courant.lot && courant.lot.lot_id === lot.lot_id) {  // la scène suit la décision
        const d = decision.lot, derniere = courant.etapes.at(-1);
        Object.assign(derniere, {statut: approuver ? "OK" : "BLOQUE", preuves: {Statut: d.statut, Empreinte: d.empreinte_sha256},
          detail: (approuver ? "Approuvé par " : "Rejeté par ") + d.validateur_humain + "."});
        courant.verdict = d.statut;
        afficherResultat(courant, false);
      }
    }
    catch (e) { annoncer(e.message); }
    await rafraichir();
  };
  const bouton = (texte, classe, action) => { const b = el("button", classe, texte); b.type = "button"; b.onclick = action; return b; };
  carte.append(el("div", "actions",
      bouton("Approuver", "primaire", () => decider(validateur, true, "Pièces contrôlées, brouillard conforme")),
      bouton("Rejeter", "", () => decider(validateur, false, "À revoir avec le client"))),
    bouton("Laisser l'agent IA s'approuver lui-même", "discret", () => decider("agent-saisie-demo", true, "Auto-validation")));
  return carte;
}
async function rafraichir() {
  let e;
  try { e = await appeler("/api/etat"); } catch (erreur) { annoncer(erreur.message); return; }
  document.querySelectorAll("[data-compteur]").forEach(n => { n.textContent = e.compteurs[n.dataset.compteur]; });
  $("avis").textContent = e.avertissement;
  $("validateur").textContent = "Décisions prises au nom de " + e.validateur + ", identité de démonstration.";
  $("lots").replaceChildren(...(e.brouillards.length ? e.brouillards.map(l => carteLot(l, e.validateur))
    : [el("p", "note", "Aucun brouillard. Lancez le lot nominal pour en créer un.")]));
  $("escalades").replaceChildren(...(e.escalades.length ? e.escalades.map(x => el("li", "", el("time", "", heure(x.horodatage)), x.piece + " : " + x.motif + " " + x.action))
    : [el("li", "note", "Aucun cas transmis.")]));
  $("journal").replaceChildren(...e.evenements.slice(0, 12).map(x => el("li", "", el("time", "", heure(x.horodatage)), x.message)));
  $("audit").textContent = e.audit.integre ? "Piste d'audit intacte, " + e.audit.entrees + (e.audit.entrees > 1 ? " entrées chaînées" : " entrée chaînée") + " en SHA-256."
    : "Piste d'audit altérée : arrêtez la démonstration.";
  $("audit").className = "note " + (e.audit.integre ? "" : "ECHEC");
}
document.querySelectorAll("[data-scenario]").forEach(bouton => {
  bouton.onclick = async () => {
    const boutons = document.querySelectorAll("[data-scenario]");
    boutons.forEach(b => { b.disabled = true; b.setAttribute("aria-pressed", String(b === bouton)); });
    try { afficherResultat(await appeler("/api/scenario/" + bouton.dataset.scenario, {})); }
    catch (e) { annoncer(e.message); }
    boutons.forEach(b => { b.disabled = false; });
    await rafraichir();
  };
});
document.querySelectorAll("[data-vue]").forEach(onglet => {
  onglet.onclick = () => document.querySelectorAll("[data-vue]").forEach(o => {
    o.setAttribute("aria-pressed", String(o === onglet));
    document.getElementById(o.dataset.vue).hidden = o !== onglet;
  });
});
document.querySelectorAll("[data-controle]").forEach(bouton => {
  bouton.onclick = async () => {
    const nom = bouton.dataset.controle;
    bouton.disabled = true;
    try {
      const r = await appeler("/api/" + nom, {});
      bouton.closest(".panneau").querySelector(".resultat").replaceChildren(
        el("div", "entete", el("p", "", r.cabinet + ", dossier " + r.dossier + ". Contrôle exécuté en " + r.duree_ms.toLocaleString("fr-FR") + " ms."), etat(r.verdict)),
        ...RENDUS[nom](r));
    }
    catch (e) { annoncer(e.message); }
    bouton.disabled = false;
    await rafraichir();
  };
});
rafraichir();
"""

_CORPS = """
<header><h1>@TITRE@</h1><p class="avis" id="avis">@AVIS@</p></header>
<dl class="compteurs">
<div><dt>Données masquées</dt><dd data-compteur="donnees_masquees">0</dd></div>
<div><dt>Preuves Z3</dt><dd data-compteur="preuves_z3">0</dd></div>
<div><dt>Écritures rejetées</dt><dd data-compteur="ecritures_rejetees">0</dd></div>
<div><dt>Relances bloquées</dt><dd data-compteur="appels_bloques">0</dd></div>
<div><dt>Échos ignorés</dt><dd data-compteur="echos_ignores">0</dd></div>
<div><dt>Lots à décider</dt><dd data-compteur="lots_en_attente">0</dd></div>
</dl>
<div class="onglets" role="group" aria-label="Vues du cockpit">
<button type="button" data-vue="vue_agent" aria-pressed="true">Agent et brouillards</button>
<button type="button" data-vue="vue_rapprochement" aria-pressed="false">Rapprochement 512 et IBAN</button>
<button type="button" data-vue="vue_tva" aria-pressed="false">TVA CA3 et révision</button>
</div>
<main id="vue_agent">
<nav aria-label="Scénarios"><h2>Scénarios</h2>
<button type="button" data-scenario="nominal" aria-pressed="false"><b>Traiter un lot</b><span>Deux factures, de la pièce brute au brouillard à approuver.</span></button>
<button type="button" data-scenario="boucle" aria-pressed="false"><b>Piéger l'agent en boucle</b><span>Une écriture rejetée relancée cinq fois, puis des échos webhook.</span></button>
<button type="button" data-scenario="fiscal" aria-pressed="false"><b>Facturer une TVA à tort</b><span>Franchise 293 B et sous-traitance du bâtiment.</span></button>
</nav>
<section id="scene" aria-live="polite"><p class="vide"><strong>L'agent propose, les règles contrôlent, vous décidez.</strong>
Choisissez un scénario : chaque étape affiche la preuve qui l'accompagne.</p></section>
<aside>
<section><h2>Brouillards</h2><div id="lots"></div><p class="note" id="validateur"></p></section>
<section><h2>Transmis à l'expert</h2><ul class="journal" id="escalades"></ul></section>
<section><h2>Journal</h2><p class="note" id="audit"></p><ul class="journal" id="journal"></ul></section>
</aside>
</main>
<section class="panneau" id="vue_rapprochement" aria-labelledby="titre_rapprochement" hidden>
<div class="entete"><div><h2 id="titre_rapprochement">Rapprochement Bancaire (512) &amp; Anti-Fraude IBAN Z3</h2>
<p class="avis">Deux virements au même fournisseur : trois factures réglées d'un coup, puis une facture payée sur un IBAN jamais vu.</p></div>
<button type="button" class="primaire" data-controle="rapprochement-z3">Lancer le rapprochement</button></div>
<div class="resultat" aria-live="polite"><p class="vide">Z3 prouve le montant au centime. L'IBAN crédité est ensuite comparé à celui du fournisseur.</p></div>
</section>
<section class="panneau" id="vue_tva" aria-labelledby="titre_tva" hidden>
<div class="entete"><div><h2 id="titre_tva">Contrôle TVA CA3 Multi-Taux &amp; Révision Cycles</h2>
<p class="avis">Ventes à 5,5 %, 10 % et 20 %, puis révision des comptes d'attente (471) et de caisse (530).</p></div>
<button type="button" class="primaire" data-controle="controle-tva-z3">Lancer le contrôle</button></div>
<div class="resultat" aria-live="polite"><p class="vide">Z3 prouve que la TVA comptabilisée correspond aux ventes, taux par taux. La révision relève ensuite les soldes anormaux.</p></div>
</section>
<div id="annonce" role="status"></div>
"""


def generer_page_html_cockpit() -> str:
    """Page autonome : aucun fichier, police ni script externe. Toutes les données viennent ensuite de `/api/etat`."""
    corps = _CORPS.replace("@TITRE@", TITRE).replace("@AVIS@", AVERTISSEMENT)
    return (f'<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8"><title>{TITRE}</title>'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,">'
            f"<style>{_STYLE}</style></head><body>{corps}<script>{_SCRIPT}</script></body></html>\n")


_EMPREINTE_SCRIPT = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
_ENTETES = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        f"default-src 'none'; script-src 'sha256-{_EMPREINTE_SCRIPT}'; style-src 'unsafe-inline'; img-src data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
}


# --- Serveur -----------------------------------------------------------------------------------------------------------


class _RequeteRefusee(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class ServeurCockpitCabinet(ThreadingHTTPServer):
    daemon_threads = True
    # Sous Windows, SO_REUSEADDR laisserait deux cockpits écouter le même port sans erreur.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, port: int, orchestrateur: OrchestrateurDemoCabinet) -> None:
        super().__init__((HOTE, port), _GestionnaireCockpit)
        self.orchestrateur = orchestrateur
        self.port = self.server_address[1]
        self.url = f"http://{HOTE}:{self.port}/"
        self.hotes = frozenset({f"{HOTE}:{self.port}", f"localhost:{self.port}"})
        self._fil = threading.Thread(target=self.serve_forever, name="cockpit-cabinet", daemon=True)

    def lancer(self) -> None:
        self._fil.start()

    def arreter(self) -> None:
        self.shutdown()
        self.server_close()
        self._fil.join(timeout=5)


class _GestionnaireCockpit(BaseHTTPRequestHandler):
    server: ServeurCockpitCabinet
    server_version = "CockpitCabinet"
    sys_version = ""
    timeout = 15

    def log_message(self, format: str, *args: Any) -> None:
        """Silence : le journal utile est dans la page."""

    def _repondre(self, code: int, contenu: bytes, type_mime: str, **entetes: str) -> None:
        self.send_response(code)
        for nom, valeur in {**_ENTETES, **entetes, "Content-Type": type_mime, "Content-Length": str(len(contenu))}.items():
            self.send_header(nom, valeur)
        self.end_headers()
        self.wfile.write(contenu)

    def _json(self, code: int, donnees: dict[str, Any], **entetes: str) -> None:
        self._repondre(code, json.dumps(donnees).encode(), "application/json; charset=utf-8", **entetes)

    def _corps_json(self) -> dict[str, Any]:
        try:
            taille = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            taille = -1
        if taille < 0:
            raise _RequeteRefusee(400, "Longueur de requête invalide.")
        if taille > CORPS_MAX:
            raise _RequeteRefusee(413, "Requête trop volumineuse.")
        brut = self.rfile.read(taille)  # lu avant tout refus : sinon Windows coupe la connexion avant la réponse
        if self.headers.get("Origin", f"http://{self.headers.get('Host')}") not in {f"http://{h}" for h in self.server.hotes}:
            raise _RequeteRefusee(403, "Origine refusée.")
        if self.headers.get_content_type() != "application/json":
            raise _RequeteRefusee(415, "Corps attendu en application/json.")
        try:
            corps = json.loads(brut or b"{}")
        except (ValueError, RecursionError):
            raise _RequeteRefusee(400, "JSON illisible.") from None
        if not isinstance(corps, dict):
            raise _RequeteRefusee(400, "Objet JSON attendu.")
        return corps

    def _traiter(self, methode: str) -> None:
        orchestrateur = self.server.orchestrateur
        lectures = {"/": None, "/api/etat": orchestrateur.etat}
        actions = {
            # Dans la page, la décision revient à la personne devant l'écran : le scénario s'arrête au brouillard.
            "/api/scenario/nominal": lambda _: orchestrateur.executer_scenario_nominal_et_validation(valider=False),
            "/api/scenario/boucle": lambda _: orchestrateur.simuler_attaque_boucle_mcp_cegid(),
            "/api/scenario/fiscal": lambda _: orchestrateur.simuler_blocage_regle_fiscale(),
            "/api/rapprochement-z3": lambda _: orchestrateur.controler_rapprochement_z3(),
            "/api/controle-tva-z3": lambda _: orchestrateur.controler_tva_revision_z3(),
            "/api/valider": lambda corps: orchestrateur.valider_brouillard(
                corps.get("lot_id"), corps.get("validateur"), corps.get("approuver"), corps.get("motif")),
        }
        try:
            corps = self._corps_json() if methode == "POST" else {}
            if self.headers.get("Host", "") not in self.server.hotes:
                raise _RequeteRefusee(403, "Hôte refusé : cockpit réservé à ce poste.")
            chemin = urlsplit(self.path).path
            if chemin not in lectures and chemin not in actions:
                raise _RequeteRefusee(404, "Page inconnue.")
            permise = "GET" if chemin in lectures else "POST"
            if methode != permise:
                self._json(405, {"erreur": f"Méthode {permise} attendue."}, Allow=permise)
            elif chemin == "/":
                self._repondre(200, generer_page_html_cockpit().encode(), "text/html; charset=utf-8")
            else:
                self._json(200, lectures[chemin]() if methode == "GET" else actions[chemin](corps))
        except _RequeteRefusee as refus:
            self._json(refus.code, {"erreur": str(refus)})
        except ErreurSecuriteMcp as erreur:
            self._json(403, {"erreur": str(erreur)})
        except ErreurPasserelleMcp as erreur:
            self._json(400, {"erreur": str(erreur)})
        except OSError:
            self.close_connection = True  # navigateur parti ou muet : plus personne à qui répondre
        except Exception as erreur:  # noqa: BLE001 - une panne de scénario ne doit pas couper la démonstration
            print(f"cockpit : {type(erreur).__name__} : {erreur}", file=sys.stderr)
            self._json(500, {"erreur": "Erreur interne du cockpit. Détail dans le terminal."})

    def do_GET(self) -> None:
        self._traiter("GET")

    def do_POST(self) -> None:
        self._traiter("POST")


def demarrer_serveur_cockpit(port: int = PORT_DEFAUT,
                             orchestrateur: OrchestrateurDemoCabinet | None = None) -> ServeurCockpitCabinet:
    """Démarre le cockpit en arrière-plan et rend le serveur : `.url`, `.port`, `.arreter()`. `port=0` : port libre."""
    serveur = ServeurCockpitCabinet(port, orchestrateur or OrchestrateurDemoCabinet())
    serveur.lancer()
    return serveur


def main(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Cockpit démonstrateur pour cabinet comptable, données fictives.")
    analyseur.add_argument("--port", type=int, default=PORT_DEFAUT)
    analyseur.add_argument("--ouvrir", action="store_true", help="ouvrir la page dans le navigateur")
    options = analyseur.parse_args(arguments)
    try:
        serveur = demarrer_serveur_cockpit(options.port)
    except (OSError, OverflowError) as erreur:
        print(f"Port {options.port} indisponible : {erreur}. Choisir un autre port avec --port.", file=sys.stderr)
        return 1
    print(f"Cockpit : {serveur.url} (Ctrl+C pour arrêter)", flush=True)
    if options.ouvrir:
        webbrowser.open(serveur.url)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        serveur.arreter()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
