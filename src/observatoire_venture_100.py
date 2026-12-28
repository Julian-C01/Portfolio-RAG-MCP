"""Observatoire Venture : 100 EUR cloisonnés sous Z3, et le cockpit « GNJ Venture Arena » (v1.91, étapes 100 et 101).

    from src.observatoire_venture_100 import ObservatoireVenture100
    observatoire = ObservatoireVenture100()
    observatoire.lancer_vague_evolutionnaire(1_000_000, n_generations=12, graine=42)
    observatoire.soumettre_proposition_live({"id": "domaine", "montant_eur": 7.5, "cout_tokens_eur": 0.2,
                                             "panier_moyen_eur": 35.0, "clients_attendus": 2})
    observatoire.etat()["capital_restant"]

Le Colisée (étape 98) simule, le Tribunal (étape 99) distille les anticorps et juge ; l'observatoire garde l'état d'un
budget d'essai entre deux lancements, et le montre. Une proposition a le format décrit dans `tribunal_colisee_z3`, plus
`ventes_encaissees` (nombre de paiements reçus, pour les frais Stripe ; sinon `clients_attendus`, au moins 1).

Vagues. Le marché durcit : la probabilité mensuelle d'un Cygne Noir monte à chaque génération pendant que les stratégies
s'adaptent. Ce barème est fixe, il ne réagit pas aux stratégies. La dernière vague fixe les anticorps en vigueur. Sans
aucune vague, la première proposition en lance une petite : rien n'est jugé sans anticorps.

État. Un fichier JSON porte le grand livre du tribunal, un journal chaîné SHA-256 et un sceau SHA-256 doublé d'un
HMAC-SHA256 (clé locale). Il est relu en entier dès qu'il change ; un fichier altéré bloque toute dépense. Chaque
opération est écrite sous verrou : plusieurs programmes peuvent partager le dossier sans dépenser deux fois.

Validation humaine. Au-delà de 10 EUR, tokens compris, la proposition attend un clic. Le clic fait signer un jeton
Ed25519 à usage unique, puis le tribunal rejuge tout. L'arrêt d'urgence bloque les dépenses et les approbations ; seule
`reinitialiser_observatoire`, absente de l'API web, le lève, en archivant l'ancien état.

Plans d'action. `generer_propositions_autonomes` fait proposer des plans par `generateur_ventures_gnj`, dont la mémoire
génétique vit dans l'état scellé et apprend à chaque vague. Un plan suit le même chemin que toute proposition. Une fois
approuvé, `enregistrer_retour_reel` y attache le résultat constaté : il règle les plans suivants, et ne change ni le
capital, ni le grand livre, ni un seuil. La remise à zéro archive aussi cette mémoire.

Baptême du feu. `executer_bapteme_feu` joue la chaîne de l'étape 106 avec le capital du grand livre et garde le dernier
rapport dans l'état scellé. Il ne dépense rien. Le vendeur réel se décrit dans `vendeur.json`, à côté de l'état ; sans ce
fichier ou sans mesures de demande, le verdict reste une répétition générale.

Cockpit web. Bibliothèque standard seule, sur 127.0.0.1. Une écriture exige le jeton de session inscrit dans la page, un
corps JSON et un en-tête `Host` local : un site ouvert dans le même navigateur ne peut rien déclencher.

Limites.
- Rien n'est payé : le module décide et inscrit. `revenu_encaisse_eur` est déclaré par l'agent, pas lu chez Stripe.
- Les clés de validation vivent dans ce processus. Un programme lancé sous le même compte peut lire la page et cliquer à
  la place de l'humain, et le nom de l'approbateur est déclaré. Pour un agent non fiable, le sas de l'étape 78 garde la clé
  hors de sa portée.
- Le sceau ne voit pas le retour à une ancienne copie complète du fichier : garder `sceau` à part.
- Le cockpit du port 8799 (dépôt Cerveau2) doit encore lire cette télémétrie ; elle est prête en fichier et par HTTP.

Commande : `python -m src.observatoire_venture_100 [--port 8800] [--dossier D] [--telemetrie | --exporter |
--reinitialiser]`. Dossier par défaut : `$USINE_VENTURE_DOSSIER`, sinon `~/.usine-gnj/observatoire_venture`."""

from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import secrets
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from src import bapteme_feu_100eur as bf
from src import bus_neuronal_federe as bn
from src import colisee_economique_10m as ce
from src import conseil_strategique_elite as cs
from src import generateur_ventures_gnj as gv
from src import jumeau_adversaire_universel as jumeau
from src import sas_validation_humaine as sv
from src import taureau_checkpoints_durables as tc
from src import tribunal_colisee_z3 as tz

VERSION = "1.91"
SCHEMA = "usine-gnj/observatoire-venture/1"
HOTE, PORT = "127.0.0.1", 8800
VARIABLE_DOSSIER = "USINE_VENTURE_DOSSIER"
VIES, GENERATIONS, GRAINE, VIES_CALIBRAGE = 1_000_000, 12, 42, 200_000
VIES_MIN, VIES_MAX, GENERATIONS_MAX = 10_000, 100_000_000, 100  # sous 10 000 vies, les seuils ne sont que du bruit
DURCISSEMENT = 0.005  # ajouté à chaque génération à la probabilité mensuelle d'un Cygne Noir
TTL_HITL_S, MAX_JOURNAL, MAX_VAGUES = 86_400, 5_000, 20
MAX_PROPOSITION, MAX_CORPS = 16_000, 64_000
NOM_ETAT, NOM_CLE, NOM_RESUME = "etat.json", "observatoire.key", "observatoire_venture_resume.json"
NOM_VENDEUR = "vendeur.json"

BLOQUE = "BLOQUE_ARRET_URGENCE"
EN_ATTENTE, APPROUVEE, REJETEE = "EN_ATTENTE", "APPROUVEE", "REJETEE"
_MONTANTS = ("montant_micro", "tokens_micro", "revenu_micro", "stripe_micro")
_ORIGINES_COCKPIT = tuple(f"http://{hote}:{bn.PORT_COCKPIT}" for hote in (HOTE, "localhost"))


class ErreurObservatoire(ValueError):
    """Demande impossible : rien n'a changé."""


class ConflitObservatoire(ErreurObservatoire):
    """La demande est lisible, mais l'état actuel l'interdit."""


class ErreurIntegrite(ErreurObservatoire):
    """État altéré ou illisible : plus aucune dépense tant qu'il n'est pas remis à zéro."""


def _maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _euros(micro: int) -> float:
    return micro / tz.EURO


def _frais_stripe(proposition: Mapping, revenu_micro: int) -> int:
    """1,5 % du revenu encaissé plus 0,25 EUR par paiement, arrondis au micro-euro au-dessus."""
    paiements = proposition.get("ventes_encaissees", max(1, proposition.get("clients_attendus", 0)))
    if type(paiements) is not int or not 1 <= paiements <= 1_000_000:
        raise ErreurObservatoire("ventes_encaissees : entier de 1 à 1 000 000 attendu")
    if not revenu_micro:
        return 0
    return math.ceil(Fraction(str(ce.STRIPE_PART)) * revenu_micro
                     + paiements * Fraction(str(ce.STRIPE_FIXE)) * tz.EURO)


# --- Journal et intégrité -------------------------------------------------------------------------------------------

def _noter(etat: dict, genre: str, sujet: str, statut: str, motif: str = "", **montants: int) -> dict:
    journal, livre = etat["journal"], etat["livre"]
    ligne = {"rang": len(journal), "precedent": journal[-1]["sha256"] if journal else "0" * 64,
             "horodatage": _maintenant(), "genre": genre, "sujet": sujet[:200], "statut": statut, "motif": motif[:500],
             **{nom: montants.get(nom, 0) for nom in _MONTANTS},
             "capital_restant_micro": livre[-1]["capital_restant_micro"] if livre else tz.CAPITAL_MAX,
             "sceau_livre": livre[-1]["sha256"] if livre else ""}
    ligne["sha256"] = tz._sceller(ligne)
    journal.append(ligne)
    return ligne


def _defaut(etat: Mapping) -> str:
    """Premier défaut d'un état relu, ou rien : chaînes intactes, et totaux du journal égaux à ceux du grand livre."""
    livre, journal, precedent = etat["livre"], etat["journal"], "0" * 64
    if livre:
        controle = tz.verifier_grand_livre(livre)
        if not controle["valide"]:
            return f"grand livre, ligne {controle['rang']} : {controle['defaut']}"
    for rang, ligne in enumerate(journal):
        if not tz._scelle(ligne) or (ligne["rang"], ligne["precedent"]) != (rang, precedent):
            return f"journal, ligne {rang} : empreinte ou chaînage incorrect"
        precedent = ligne["sha256"]
    if not journal or journal[-1]["sceau_livre"] != (livre[-1]["sha256"] if livre else ""):
        return "le journal et le grand livre ne finissent pas au même point"
    montant, tokens, revenu, _ = (sum(ligne[nom] for ligne in journal) for nom in _MONTANTS)
    fin = livre[-1] if livre else dict.fromkeys(tz._CUMULS, 0)
    if (montant + tokens, tokens, revenu) != tuple(fin[nom] for nom in tz._CUMULS[1:]):
        return "les totaux du journal ne sont pas ceux du grand livre"
    if livre and livre[-1]["arret_urgence"] and not etat["arret"]:
        return "arrêt d'urgence du grand livre effacé"
    if etat["anticorps"] is not None and not tz.verifier_anticorps(etat["anticorps"]):
        return "anticorps altérés"
    return ""


class ObservatoireVenture100:
    """Le budget d'essai, son état durable, et ce qu'on peut lui faire. Utilisable depuis plusieurs fils.

    `approbateurs` : les seuls noms admis pour une validation humaine. `moteur` : voir `ColiseeEconomique10M`."""

    def __init__(self, dossier: str | Path | None = None, *, moteur: str | None = None,
                 approbateurs: Iterable[str] = ("Julian",), ttl_hitl_s: int = TTL_HITL_S) -> None:
        self.dossier = Path(dossier or os.environ.get(VARIABLE_DOSSIER)
                            or Path.home() / ".usine-gnj" / "observatoire_venture")
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.fichier = self.dossier / NOM_ETAT
        self._verrou, self._vague = threading.RLock(), threading.Lock()
        self._fichiers = bn.Bus(self.dossier)  # pour son verrou entre processus
        self._cle = self._charger_cle()
        self._validateurs = {nom: sv.Validateur.creer(nom) for nom in approbateurs}
        self.sas = sv.SasValidation(self._cle, self.dossier / "sas",
                                    {nom: v.cle_publique for nom, v in self._validateurs.items()}, ttl_s=ttl_hitl_s)
        self.tribunal = tz.TribunalColiseeZ3(self.sas)
        self.colisee = ce.ColiseeEconomique10M(moteur)
        self._bapteme: list[dict] | None = None  # lignes du bapteme en cours ; None au repos
        self._etat: dict | None = None
        self._vu: tuple | None = None
        if not self.fichier.exists():
            with self._transaction(neuf=True):
                pass

    # --- état durable
    def _charger_cle(self) -> bytes:
        chemin = self.dossier / NOM_CLE
        with self._fichiers._verrouiller():
            if not chemin.exists():
                tc._ecrire_atomique(chemin, secrets.token_hex(32).encode(), True)
            return tc._insister(chemin.read_bytes)

    def _signer(self, sceau: str) -> str:
        return hmac.new(self._cle, f"{SCHEMA}:{sceau}".encode(), "sha256").hexdigest()

    def _signature_fichier(self) -> tuple:
        infos = self.fichier.stat()
        return infos.st_mtime_ns, infos.st_size, infos.st_ino

    def _relire(self) -> dict:
        """L'état courant, relu et contrôlé en entier si le fichier a changé."""
        try:
            vu = self._signature_fichier()
            if self._etat is not None and vu == self._vu:
                return self._etat
            enveloppe = json.loads(tc._insister(self.fichier.read_bytes))
            etat, sceau = enveloppe["etat"], tz._sceller(enveloppe["etat"])
            if enveloppe["sha256"] != sceau or not hmac.compare_digest(enveloppe["hmac_sha256"], self._signer(sceau)):
                raise ErreurIntegrite("état altéré : sceau SHA-256 ou signature incorrects")
            defaut = _defaut(etat)
        except ErreurIntegrite:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as erreur:
            raise ErreurIntegrite(f"état illisible ({type(erreur).__name__})") from None
        if defaut:
            raise ErreurIntegrite(f"état altéré : {defaut}")
        self._etat, self._vu = etat, vu
        return etat

    @contextmanager
    def _transaction(self, neuf: bool = False) -> Iterator[dict]:
        """Un brouillon de l'état, seul écrivain ; écrit d'un bloc à la sortie, oublié si une exception survient."""
        with self._verrou, self._fichiers._verrouiller():
            if neuf:
                etat = {"schema": SCHEMA, "cree_le": _maintenant(), "livre": [], "journal": [], "vagues": [],
                        "vagues_total": 0, "vies_total": 0, "demandes": {}, "colisee": None, "anticorps": None,
                        "arret": None, "genetique": None}
                archive = self._archiver()
                _noter(etat, "OUVERTURE", "budget cloisonné", "OUVERT", archive)
            else:
                lu = self._relire()
                etat = {nom: valeur.copy() if isinstance(valeur, (list, dict)) else valeur for nom, valeur in lu.items()}
            yield etat
            sceau = tz._sceller(etat)
            octets = json.dumps({"sha256": sceau, "hmac_sha256": self._signer(sceau), "etat": etat}).encode("ascii")
            tc._ecrire_atomique(self.fichier, octets, True)
            self._etat, self._vu = etat, self._signature_fichier()

    def _archiver(self) -> str:
        if not self.fichier.exists():
            return ""
        archives = self.dossier / "archives"
        archives.mkdir(exist_ok=True)
        octets = tc._insister(self.fichier.read_bytes)
        cible = archives / f"etat-{datetime.now(UTC):%Y%m%dT%H%M%S%f}.json"
        tc._ecrire_atomique(cible, octets, True)
        return f"remise à zéro ; ancien état archivé dans {cible.name}"

    def verifier_integrite(self) -> dict:
        """Relit le fichier et recalcule toutes les chaînes, même s'il n'a pas changé."""
        with self._verrou:
            self._etat = None
            try:
                etat = self._relire()
            except ErreurIntegrite as erreur:
                return {"valide": False, "defaut": str(erreur), "sceau": ""}
            return {"valide": True, "defaut": "", "sceau": tz._sceller(etat)}

    # --- lecture
    @staticmethod
    def _generateur(etat: Mapping) -> gv.GenerateurVenturesGNJ:
        """Copie de travail de la mémoire génétique ; vide pour un état écrit avant l'étape 101."""
        return gv.GenerateurVenturesGNJ(etat.get("genetique"))

    @staticmethod
    def _ouvertes(etat: Mapping) -> list[dict]:
        instant = sv.horloge_systeme()
        return [d for d in etat["demandes"].values() if d["statut"] == EN_ATTENTE and instant < d["expire_ms"]]

    def etat(self, limite_journal: int | None = None) -> dict:
        """Vue complète en EUR. `limite_journal` : ne rendre que les dernières lignes du journal."""
        with self._verrou:
            etat = self._relire()
        livre, journal = etat["livre"], etat["journal"]
        fin = livre[-1] if livre else dict(zip(tz._CUMULS, (tz.CAPITAL_MAX, 0, 0, 0), strict=True))
        capital, depenses, tokens, revenus = (fin[nom] for nom in tz._CUMULS)
        stripe = sum(ligne["stripe_micro"] for ligne in journal)
        attente = [{nom: valeur for nom, valeur in d.items() if nom != "contenu"} for d in self._ouvertes(etat)]
        return {
            "schema": SCHEMA, "version": VERSION, "capital_initial": tz.CAPITAL_MAX_EUR,
            "capital_restant": _euros(capital), "revenus_generes": _euros(revenus), "cout_tokens_llm": _euros(tokens),
            "frais_stripe": _euros(stripe), "depenses_totales": _euros(depenses),
            "marge_nette": _euros(revenus - stripe - depenses), "plancher_urgence": tz.PLANCHER_EUR,
            "marge_avant_arret": _euros(capital - tz.PLANCHER), "seuil_hitl": _euros(tz.SEUIL_HITL),
            "arret_urgence_actif": etat["arret"] is not None, "arret_urgence": etat["arret"],
            "anticorps_actifs": etat["anticorps"]["anticorps"] if etat["anticorps"] else [],
            "journal_decisions_sha256": journal if limite_journal is None else journal[-limite_journal:],
            "journal_total": len(journal), "sceau_journal": journal[-1]["sha256"],
            "sceau_livre": livre[-1]["sha256"] if livre else "",
            "demandes_hitl_en_attente": attente, "protocole_z3": dict(self.tribunal.protocole),
            "vagues_total": etat["vagues_total"], "vies_total": etat["vies_total"],
            "derniere_vague": etat["vagues"][-1] if etat["vagues"] else None, "vague_en_cours": self._vague.locked(),
            "generateur": self._generateur(etat).resumer(),
            "bapteme_feu": self._console_bapteme(etat),
        }

    def _console_bapteme(self, etat: Mapping) -> dict:
        """Telemetrie du panneau : bornes, grand livre en cours d'ecriture, dernier rapport."""
        lignes = self._bapteme
        return {"coffre_sacre_eur": cs.SACRE / 100, "plafond_autonome_eur": cs.PLAFOND_AUTONOME / 100,
                "plancher_eur": cs.PLANCHER / 100, "en_cours": lignes is not None, "grand_livre_en_cours": list(lignes or ()),
                "vendeur_renseigne": (self.dossier / NOM_VENDEUR).is_file(), "niches": bf.niches_forgeables(),
                "dernier": etat.get("bapteme")}

    # --- vagues
    def lancer_vague_evolutionnaire(self, n_vies: int = VIES, n_generations: int = GENERATIONS, graine: int = GRAINE,
                                    *, durcissement: float = DURCISSEMENT) -> dict:
        """Simule une vague dans un marché qui durcit, puis met en vigueur les anticorps qu'elle donne. La simulation
        se fait hors verrou : elle ne retarde jamais un arrêt d'urgence. Une seule vague à la fois."""
        n_vies = ce._entier("n_vies", n_vies, VIES_MIN, VIES_MAX)
        n_generations = ce._entier("n_generations", n_generations, 1, GENERATIONS_MAX)
        if not self._vague.acquire(blocking=False):
            raise ConflitObservatoire("une vague est déjà en cours")
        try:
            bilan = self.colisee.simuler(n_vies, n_generations, graine=graine, durcissement_cygne=durcissement)
            with self._verrou:
                memoire = self._generateur(self._relire())
            candidats = memoire.evoluer(bilan)  # hors verrou, comme la simulation
            with self._transaction() as etat:
                if len(etat["journal"]) >= MAX_JOURNAL:
                    raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire à zéro")
                cycle = self._juger(etat, bilan, [])
                etat["vagues_total"] += 1
                etat["vies_total"] += n_vies
                memoire = self._generateur(etat)
                progres = memoire.integrer(candidats, cycle["anticorps"]["anticorps"])
                etat["genetique"] = memoire.exporter()
                vague = {
                    "rang": etat["vagues_total"], "horodatage": _maintenant(), "graine": graine,
                    "durcissement_cygne": durcissement,
                    "proba_cygne_par_generation": ce.probabilites_cygne(n_generations, durcissement=durcissement),
                    **{nom: bilan[nom] for nom in (
                        "vies_simulees", "generations", "vies_survivantes", "taux_survie_pct",
                        "survie_par_generation_pct", "capital_moyen_final", "cygnes_noirs", "strategies_survivantes",
                        "moteur", "threads_utilises", "memoire_pic_estimee_mo", "duree_ms", "vies_par_seconde")},
                    "colisee_sha256": cycle["anticorps"]["colisee_sha256"],
                    "anticorps_sha256": cycle["anticorps"]["sha256"], "memoire_genetique": progres}
                etat["vagues"] = [*etat["vagues"], vague][-MAX_VAGUES:]
                _noter(etat, "VAGUE", f"vague {vague['rang']}", "ANTICORPS_EN_VIGUEUR",
                       f"{n_vies} vies, {n_generations} générations, graine {graine}, survie "
                       f"{bilan['taux_survie_pct']:.2f} %, anticorps {vague['anticorps_sha256'][:16]}")
        finally:
            self._vague.release()
        return vague

    def _juger(self, etat: dict, bilan: Mapping, propositions: list) -> dict:
        """Un cycle du tribunal, à la suite du grand livre. Le brouillon reçoit le livre et les anticorps."""
        cycle = self.tribunal.executer_cycle_gouvernance_venture(bilan, propositions,
                                                                 livre_precedent=etat["livre"] or None)
        etat["livre"], etat["anticorps"], etat["colisee"] = cycle["grand_livre"], cycle["anticorps"], dict(bilan)
        if cycle["arret_urgence"] and etat["arret"] is None:
            etat["arret"] = {"motif": "plancher de 75 EUR : le tribunal a déclenché l'arrêt", "horodatage": _maintenant()}
        return cycle

    # --- propositions
    def _bloquer(self, etat: dict, genre: str, sujet: str) -> dict:
        motif = f"arrêt d'urgence actif : {etat['arret']['motif']}"
        if len(etat["journal"]) < MAX_JOURNAL:
            _noter(etat, genre, sujet, BLOQUE, motif)
        return {"proposition": sujet, "statut": BLOQUE, "autorise": False, "motif": motif, "id_demande": "",
                "depense_eur": 0.0, "capital_restant": _euros(etat["journal"][-1]["capital_restant_micro"])}

    def _executer(self, etat: dict, genre: str, proposition: Mapping) -> dict:
        """Juge et inscrit une proposition au grand livre et au journal."""
        if etat["colisee"] is None:
            raise ConflitObservatoire("aucun anticorps en vigueur : lancer une vague")
        if len(etat["journal"]) >= MAX_JOURNAL:
            raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire à zéro")
        try:
            decision = self._juger(etat, etat["colisee"], [proposition])["decisions"][0]
        except OverflowError:
            raise ErreurObservatoire("proposition : nombre hors limites") from None
        ligne = etat["livre"][-1]
        stripe = _frais_stripe(proposition, ligne["revenu_micro"]) if decision["autorise"] else 0
        _noter(etat, genre, decision["proposition"], decision["statut"], decision["motif"], stripe_micro=stripe,
               **{nom: ligne[nom] for nom in _MONTANTS[:3]})
        self._suivre_plan(etat, proposition, decision["statut"])
        return {"proposition": decision["proposition"], "statut": decision["statut"], "autorise": decision["autorise"],
                "motif": decision["motif"], "id_demande": decision["demande_hitl"],
                "depense_eur": _euros(ligne["montant_micro"] + ligne["tokens_micro"]),
                "revenu_eur": _euros(ligne["revenu_micro"]), "frais_stripe_eur": _euros(stripe),
                "capital_restant": _euros(ligne["capital_restant_micro"]), "theoremes": decision.get("theoremes", {}),
                "verdict_sha256": decision["sha256"], "contenu_sha256": decision.get("contenu_sha256", "")}

    def _suivre_plan(self, etat: dict, proposition: Mapping, statut: str) -> None:
        memoire = self._generateur(etat)
        if memoire.noter_verdict(proposition, statut):
            etat["genetique"] = memoire.exporter()

    def soumettre_proposition_live(self, proposition: dict) -> dict:
        """Verdict du tribunal, avec son effet : inscrite si approuvée, en file d'attente au-delà de 10 EUR, bloquée
        d'emblée si l'arrêt d'urgence est actif."""
        try:
            texte = tc._canonique(proposition)
        except tc.ErreurTaureau:
            raise ErreurObservatoire("proposition : objet JSON attendu") from None
        if not isinstance(proposition, dict) or len(texte) > MAX_PROPOSITION:
            raise ErreurObservatoire(f"proposition : objet JSON de {MAX_PROPOSITION} caractères au plus attendu")
        contenu = json.loads(texte)
        if "ventes_encaissees" in contenu:
            _frais_stripe(contenu, 0)  # refusée avant tout jugement si elle est illisible
        if "cout_tokens_estime" in contenu and contenu["cout_tokens_estime"] != contenu.get("cout_tokens_eur"):
            raise ErreurObservatoire("cout_tokens_estime diffère de cout_tokens_eur, le seul que le tribunal juge")
        with self._verrou:
            etat = self._relire()
        if etat["colisee"] is None and etat["arret"] is None:
            self.lancer_vague_evolutionnaire(VIES_CALIBRAGE)
        with self._transaction() as etat:
            if etat["arret"] is not None:
                nom = contenu.get("id")
                return self._bloquer(etat, "PROPOSITION", nom if isinstance(nom, str) and nom else "sans nom")
            verdict = self._executer(etat, "PROPOSITION", contenu)
            if verdict["statut"] == tz.ATTENTE:
                verdict["id_demande"] = self._mettre_en_attente(etat, contenu, verdict)
            return verdict

    def _mettre_en_attente(self, etat: dict, contenu: dict, verdict: Mapping) -> str:
        """Range la demande ; le même contenu, déjà en attente, garde sa première demande."""
        for demande in self._ouvertes(etat):
            if demande["contenu_sha256"] == verdict["contenu_sha256"]:
                return demande["id_demande"]
        lu, suspendu = tz._lire_action(contenu), self.sas.lire(verdict["id_demande"])
        etat["demandes"][suspendu.identifiant] = {
            "id_demande": suspendu.identifiant, "proposition": verdict["proposition"],
            "description": str(contenu.get("description", ""))[:300], "depense_eur": _euros(lu["montant"] + lu["tokens"]),
            "cout_tokens_eur": _euros(lu["tokens"]), "revenu_annonce_eur": _euros(lu["revenu"]),
            "cree_le": _maintenant(), "expire_ms": suspendu.expire_ms, "statut": EN_ATTENTE,
            "contenu_sha256": verdict["contenu_sha256"], "contenu": contenu}
        return suspendu.identifiant

    def _trouver(self, etat: Mapping, id_demande: str, approbateur: str) -> tuple[dict, sv.Validateur]:
        if not isinstance(approbateur, str) or approbateur not in self._validateurs:
            raise ErreurObservatoire(f"approbateur inconnu ; admis : {', '.join(self._validateurs)}")
        demande = next((d for d in self._ouvertes(etat) if d["id_demande"] == id_demande), None)
        if demande is None:
            raise ConflitObservatoire("demande inconnue, expirée ou déjà tranchée")
        return demande, self._validateurs[approbateur]

    def approuver_hitl(self, id_demande: str, approbateur: str = "Julian") -> dict:
        """Signe l'accord humain, puis fait rejuger la proposition : capital, anticorps et arrêt ont pu changer."""
        with self._transaction() as etat:
            demande, validateur = self._trouver(etat, id_demande, approbateur)
            if etat["arret"] is not None:
                return self._bloquer(etat, "HITL_APPROBATION", demande["proposition"])
            jeton = validateur.decider(self.sas.lire(id_demande), sv.APPROUVE).vers_dict()
            verdict = self._executer(etat, "HITL_APPROBATION", {**demande["contenu"], "jeton_hitl": jeton})
            etat["demandes"][id_demande] = {**demande, "statut": APPROUVEE if verdict["autorise"] else REJETEE,
                                            "tranchee_par": approbateur, "tranchee_le": _maintenant()}
            return {**verdict, "id_demande": id_demande, "approbateur": approbateur}

    def rejeter_hitl(self, id_demande: str, approbateur: str = "Julian", motif: str = "") -> dict:
        """Refus humain signé et définitif. Possible aussi pendant un arrêt d'urgence."""
        with self._transaction() as etat:
            demande, validateur = self._trouver(etat, id_demande, approbateur)
            motif = str(motif)[:300]
            self.sas.deposer(validateur.decider(self.sas.lire(id_demande), sv.REJETE, motif))
            etat["demandes"][id_demande] = {**demande, "statut": REJETEE, "tranchee_par": approbateur,
                                            "tranchee_le": _maintenant()}
            _noter(etat, "HITL_REJET", demande["proposition"], REJETEE, motif or f"refusée par {approbateur}")
            self._suivre_plan(etat, demande["contenu"], REJETEE)
            return {"proposition": demande["proposition"], "statut": REJETEE, "autorise": False, "motif": motif,
                    "id_demande": id_demande, "approbateur": approbateur, "depense_eur": 0.0,
                    "capital_restant": _euros(etat["journal"][-1]["capital_restant_micro"])}

    # --- plans d'action et retours réels
    def generer_propositions_autonomes(self, n_propositions: int = 3) -> dict:
        """Des plans calibrés sur les anticorps et sur le capital encore libre, demandes en attente déduites. Rien n'est
        jugé ni engagé : chaque plan reste à soumettre."""
        with self._verrou:
            sans_vague = self._relire()["colisee"] is None
        if sans_vague:
            self.lancer_vague_evolutionnaire(VIES_CALIBRAGE)
        with self._transaction() as etat:
            if len(etat["journal"]) >= MAX_JOURNAL:
                raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire à zéro")
            attente = [tz._lire_action(demande["contenu"]) for demande in self._ouvertes(etat)]
            libre = etat["livre"][-1]["capital_restant_micro"] - sum(lu["montant"] + lu["tokens"] for lu in attente)
            memoire = self._generateur(etat)
            propositions = memoire.generer_propositions_autonomes(
                etat["colisee"], etat["anticorps"]["anticorps"], _euros(max(0, libre)), n_propositions)
            etat["genetique"] = memoire.exporter()
            _noter(etat, "PLANS", f"{len(propositions)} plans d'action", gv.PROPOSE,
                   ", ".join(proposition["id"] for proposition in propositions))
            return {"propositions": propositions, "capital_libre": _euros(max(0, libre))}

    def enregistrer_retour_reel(self, id_action: str, revenu_reel_eur: float, clients_reels: int, notes: str = "") -> dict:
        """Résultat constaté d'un plan que le tribunal a approuvé. N'écrit aucun montant au grand livre."""
        with self._transaction() as etat:
            memoire = self._generateur(etat)
            if not memoire.est_approuve(id_action):
                raise ConflitObservatoire("résultat refusé : ce plan n'a pas été approuvé par le tribunal")
            if len(etat["journal"]) >= MAX_JOURNAL:
                raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire à zéro")
            retour = memoire.enregistrer_retour_reel(id_action, revenu_reel_eur, clients_reels, notes)
            etat["genetique"] = memoire.exporter()
            _noter(etat, "RETOUR_REEL", id_action, "APPRENTISSAGE",
                   f"{revenu_reel_eur} EUR, {clients_reels} clients ; confiance {retour['verticale']} : "
                   f"{retour['confiance_avant']} puis {retour['confiance']}")
            return retour

    # --- conseil stratégique
    def executer_cycle_strategique(self, opportunite: Mapping, certificat_demande: Mapping | None = None, *,
                                   mesures_cro: tuple | None = None, sequences: int | None = None,
                                   graine: int = cs.GRAINE) -> dict:
        """Le Grand Conseil (étape 105) cherche le prochain coup avec le capital du grand livre, et le journal garde son
        verdict. Aucune dépense : un coup certifié reste à soumettre par `soumettre_proposition_live`, dont les règles
        s'appliquent en plus. La recherche se fait hors verrou, comme les vagues."""
        nom = str(opportunite.get("id") or "sans nom") if isinstance(opportunite, Mapping) else "sans nom"

        def capital(etat: Mapping) -> int:
            return etat["livre"][-1]["capital_restant_micro"] if etat["livre"] else tz.CAPITAL_MAX

        with self._verrou:
            etat = self._relire()
        depart = capital(etat)
        if etat["arret"] is None:
            coffre = cs.GestionnaireCompounding100Eur(depart // 10_000 / 100)  # au centime inférieur
            verdict = cs.GrandConseilStrategique(coffre, cle=self._cle).deliberer(
                opportunite, certificat_demande, mesures_cro=mesures_cro, sequences=sequences, graine=graine)
        with self._transaction() as etat:
            if etat["arret"] is not None:
                return self._bloquer(etat, "CONSEIL", nom)
            if capital(etat) != depart:
                raise ConflitObservatoire("le capital a changé pendant la délibération : relancer le cycle")
            if len(etat["journal"]) >= MAX_JOURNAL:
                raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire à zéro")
            _noter(etat, "CONSEIL", f"{verdict['coup']} : {nom}", verdict["statut"],
                   f"verdict {verdict['empreinte']} ; {'; '.join(verdict['motifs']) or 'aucune objection'}")
            return verdict

    # --- bapteme du feu
    def _vendeur(self) -> dict | None:
        fichier = self.dossier / NOM_VENDEUR
        if not fichier.is_file():
            return None
        try:
            vendeur = json.loads(fichier.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ErreurObservatoire(f"{NOM_VENDEUR} illisible") from None
        if not isinstance(vendeur, dict):
            raise ErreurObservatoire(f"{NOM_VENDEUR} : un objet JSON attendu")
        return vendeur

    def executer_bapteme_feu(self, niche: str | None = None, visiteurs_uniques: int | None = None, clics_cta: int | None = None,
                             inscriptions: int | None = None, cout_eur: float | None = None, mode: str = "rapide",
                             graine: int = bf.GRAINE) -> dict:
        """Joue la chaine de l'etape 106 et inscrit son verdict au journal. Aucune depense : un lancement certifie reste a
        soumettre par `soumettre_proposition_live`, dont les regles s'appliquent en plus. Hors verrou, comme les vagues."""
        mesures = {"visiteurs_uniques": visiteurs_uniques, "clics_cta": clics_cta, "inscriptions": inscriptions}
        if any(v is not None for v in mesures.values()) and None in mesures.values():
            raise ErreurObservatoire("mesures : visiteurs_uniques, clics_cta et inscriptions vont ensemble")
        metriques = None if visiteurs_uniques is None else {**mesures, "cout_eur": cout_eur}

        def capital(etat: Mapping) -> int:
            return etat["livre"][-1]["capital_restant_micro"] if etat["livre"] else tz.CAPITAL_MAX

        if not self._vague.acquire(blocking=False):
            raise ConflitObservatoire("une vague ou un bapteme est deja en cours")
        try:
            with self._verrou:
                etat = self._relire()
            depart = capital(etat)
            if etat["arret"] is None:
                self._bapteme = lignes = []
                rapport = bf.executer_bapteme_feu_100eur(
                    metriques, niche=niche, vendeur=self._vendeur(), capital_eur=depart // 10_000 / 100, mode=mode, graine=graine,
                    cle=self._cle, suivi=lignes.append)
            with self._transaction() as etat:
                if etat["arret"] is not None:
                    return self._bloquer(etat, "BAPTEME_FEU", niche or "sans niche")
                if capital(etat) != depart:
                    raise ConflitObservatoire("le capital a change pendant le bapteme : le relancer")
                if len(etat["journal"]) >= MAX_JOURNAL:
                    raise ConflitObservatoire(f"journal plein ({MAX_JOURNAL} lignes) : remettre l'observatoire a zero")
                rapport = {nom: valeur for nom, valeur in rapport.items() if nom != "livrables"}
                etat["bapteme"] = {**rapport, "horodatage": _maintenant()}
                _noter(etat, "BAPTEME_FEU", f"bapteme du feu : {rapport['niche']}", rapport["statut"],
                       f"rapport {rapport['empreinte']} ; {'; '.join(rapport['motifs']) or 'aucune objection'}")
                return etat["bapteme"]
        finally:
            self._bapteme = None
            self._vague.release()

    # --- arrêt et remise à zéro
    def declencher_arret_urgence(self, motif: str = "Arret manuel 1 clic") -> dict:
        """Bloque toute dépense, tout de suite et pour tous les programmes qui partagent le dossier. Le premier motif
        est gardé."""
        with self._transaction() as etat:
            if etat["arret"] is None:
                etat["arret"] = {"motif": str(motif)[:300] or "sans motif", "horodatage": _maintenant()}
                _noter(etat, "ARRET_URGENCE", "observatoire", tz.ARRET, etat["arret"]["motif"])
            return {"arret_urgence_actif": True, **etat["arret"]}

    def reinitialiser_observatoire(self) -> dict:
        """Repart de 100 EUR, sans anticorps ni arrêt. L'ancien fichier, même altéré, est gardé dans `archives/`."""
        with self._transaction(neuf=True):
            pass
        return self.etat()

    # --- télémétrie
    def exporter_telemetrie_cockpit_unifie(self, dossier: str | Path | None = None) -> dict:
        """Résumé scellé SHA-256, au format des autres exports du Cockpit Spatial Unifié (port 8799) : `cockpit.kpis`
        est une liste de [valeur, libellé, note]. Avec `dossier`, l'écrit aussi dans `observatoire_venture_resume.json`."""
        vue = self.etat(1)
        vague, attente = vue["derniere_vague"], len(vue["demandes_hitl_en_attente"])

        def eur(valeur: float, decimales: int = 2) -> str:
            return f"{valeur:.{decimales}f} EUR".replace(".", ",")

        niveau = "rouge" if vue["arret_urgence_actif"] else "orange" if attente else "vert"
        kpis = [
            [eur(vue["capital_restant"]), "Capital restant", f"plancher {eur(vue['plancher_urgence'])}"],
            [eur(vue["marge_nette"]), "Marge nette", f"revenus déclarés {eur(vue['revenus_generes'])}"],
            [eur(vue["cout_tokens_llm"], 6), "Coût des tokens LLM", "au micro-euro"],
            [str(attente), "Validations humaines en attente", f"au-delà de {eur(vue['seuil_hitl'])}"],
            ["ARRÊT" if vue["arret_urgence_actif"] else "Armé", "Arrêt d'urgence",
             (vue["arret_urgence"] or {}).get("motif", "aucune dépense bloquée")],
            [f"{vague['taux_survie_pct']:.2f} %".replace(".", ",") if vague else "aucune vague", "Survie au Colisée",
             f"{vague['vies_par_seconde'] / 1e6:.1f} M vies/s, {vague['moteur']}" if vague else "à lancer"]]
        resume = jumeau.sceller({
            "schema": f"{SCHEMA}/telemetrie", "version": VERSION, "maj": _maintenant(), "niveau": niveau,
            **{nom: vue[nom] for nom in (
                "capital_initial", "capital_restant", "revenus_generes", "cout_tokens_llm", "frais_stripe",
                "marge_nette", "plancher_urgence", "arret_urgence_actif", "sceau_journal", "sceau_livre",
                "vagues_total", "vies_total")},
            "demandes_hitl": attente, "anticorps": {a["code"]: a["valeur"] for a in vue["anticorps_actifs"]},
            "cockpit": {"titre": "GNJ Venture Arena", "port": bn.PORT_COCKPIT, "kpis": kpis}})
        if dossier is not None:
            cible = Path(dossier)
            cible.mkdir(parents=True, exist_ok=True)
            tc._ecrire_atomique(cible / NOM_RESUME, json.dumps(resume, ensure_ascii=False, indent=1).encode(), False)
        return resume


# --- Serveur web ----------------------------------------------------------------------------------------------------

_OBLIGATOIRES = ("id_demande", "id_action", "revenu_reel_eur", "clients_reels")


class _Refus(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def _constante_refusee(nom: str):
    raise ValueError(f"{nom} n'est pas du JSON")


class ServeurCockpit(ThreadingHTTPServer):
    """Cockpit local. `jeton` : exigé par toute écriture, dans l'en-tête `X-Jeton-Cockpit`."""

    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # sous Windows, deux serveurs pourraient sinon tenir le même port

    def __init__(self, observatoire: ObservatoireVenture100, port: int = PORT) -> None:
        self.observatoire, self.jeton = observatoire, secrets.token_urlsafe(32)
        super().__init__((HOTE, port), _Requete)
        self.url = f"http://{HOTE}:{self.server_port}"
        self.hotes = {f"{hote}:{self.server_port}" for hote in (HOTE, "localhost")}


class _Requete(BaseHTTPRequestHandler):
    server: ServeurCockpit
    server_version, sys_version, timeout = "GNJ-Venture-Arena", "", 15

    def log_message(self, *_arguments) -> None:
        """Le journal utile est celui de l'observatoire."""

    def _envoyer(self, code: int, corps: bytes, genre: str, **entetes: str) -> None:
        self.send_response(code)
        for nom, valeur in {"Content-Type": genre, "Content-Length": str(len(corps)), "Cache-Control": "no-store",
                            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                            "Referrer-Policy": "no-referrer", **entetes}.items():
            self.send_header(nom, valeur)
        self.end_headers()
        self.wfile.write(corps)

    def _json(self, code: int, objet: Mapping, **entetes: str) -> None:
        self._envoyer(code, json.dumps(objet).encode("ascii"), "application/json; charset=utf-8", **entetes)

    def _repondre(self, action) -> None:
        try:
            if self.headers.get("Host", "") not in self.server.hotes:
                raise _Refus(403, "hôte refusé : cockpit local uniquement")
            action()
        except _Refus as refus:
            self._json(refus.code, {"erreur": str(refus)})
        except ErreurIntegrite as erreur:
            self._json(503, {"erreur": str(erreur)})
        except ConflitObservatoire as erreur:
            self._json(409, {"erreur": str(erreur)})
        except (ValueError, TypeError) as erreur:
            self._json(400, {"erreur": str(erreur)[:500]})
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def do_GET(self) -> None:
        self._repondre(self._lire)

    def do_POST(self) -> None:
        self._repondre(self._ecrire)

    def _lire(self) -> None:
        chemin, observatoire = self.path.partition("?")[0], self.server.observatoire
        if chemin == "/":
            nonce = secrets.token_urlsafe(16)
            self._envoyer(200, rendre_cockpit(self.server.jeton, nonce).encode("utf-8"), "text/html; charset=utf-8", **{
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
                    "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")})
        elif chemin == "/api/etat":
            self._json(200, observatoire.etat(40))
        elif chemin == "/api/telemetrie":  # en lecture seule : le seul point ouvert à la page du port 8799
            origine = self.headers.get("Origin", "")
            permis = {"Access-Control-Allow-Origin": origine, "Vary": "Origin"} if origine in _ORIGINES_COCKPIT else {}
            self._json(200, observatoire.exporter_telemetrie_cockpit_unifie(), **permis)
        else:
            raise _Refus(404, "adresse inconnue")

    def _corps(self) -> dict:
        brut = self.headers.get("Content-Length", "")
        if not (brut.isascii() and brut.isdigit() and len(brut) < 12):
            raise _Refus(411, "Content-Length attendu")
        taille = int(brut)
        if taille > MAX_CORPS:
            self.rfile.read(min(taille, 1_000_000))  # sans quoi Windows coupe la connexion avant la réponse
            raise _Refus(413, f"corps de {MAX_CORPS} octets au plus")
        octets = self.rfile.read(taille)
        if not hmac.compare_digest(self.headers.get("X-Jeton-Cockpit", "").encode(), self.server.jeton.encode()):
            raise _Refus(403, "jeton de session absent ou incorrect : recharger la page")
        if self.headers.get_content_type() != "application/json":
            raise _Refus(415, "application/json attendu")
        try:
            objet = json.loads(octets or b"{}", parse_constant=_constante_refusee)
        except (ValueError, RecursionError):
            raise _Refus(400, "corps JSON illisible") from None
        if not isinstance(objet, dict):
            raise _Refus(400, "objet JSON attendu")
        return objet

    def _ecrire(self) -> None:
        corps, observatoire = self._corps(), self.server.observatoire
        gestes = {  # chemin : (méthode, champs admis)
            "/api/simuler": (observatoire.lancer_vague_evolutionnaire, ("n_vies", "n_generations", "graine")),
            "/api/hitl/approuver": (observatoire.approuver_hitl, ("id_demande", "approbateur")),
            "/api/hitl/rejeter": (observatoire.rejeter_hitl, ("id_demande", "approbateur", "motif")),
            "/api/arret-urgence": (observatoire.declencher_arret_urgence, ("motif",)),
            "/api/propositions/generer": (observatoire.generer_propositions_autonomes, ("n_propositions",)),
            "/api/retour-reel": (observatoire.enregistrer_retour_reel,
                                 ("id_action", "revenu_reel_eur", "clients_reels", "notes")),
            "/api/bapteme-feu": (observatoire.executer_bapteme_feu, ("niche", "visiteurs_uniques", "clics_cta", "inscriptions",
                                                                     "cout_eur", "mode", "graine"))}
        if self.path == "/api/proposition":
            resultat = observatoire.soumettre_proposition_live(corps)
        elif self.path in gestes:
            geste, champs = gestes[self.path]
            if inconnus := sorted(set(corps) - set(champs)):
                raise _Refus(400, f"champs inconnus : {', '.join(inconnus)[:200]}")
            if manquants := [nom for nom in champs if nom in _OBLIGATOIRES and nom not in corps]:
                raise _Refus(400, f"{', '.join(manquants)} attendu")
            resultat = geste(**corps)
        else:
            raise _Refus(404, "adresse inconnue")
        self._json(200, {"resultat": resultat, "etat": observatoire.etat(40)})


def creer_serveur(observatoire: ObservatoireVenture100, port: int = PORT) -> ServeurCockpit:
    """Serveur prêt, sur 127.0.0.1 ; `port=0` en prend un libre. L'appelant lance `serve_forever`."""
    return ServeurCockpit(observatoire, port)


def rendre_cockpit(jeton: str, nonce: str) -> str:
    """La page complète, sans aucune ressource externe."""
    return PAGE.replace("__JETON__", jeton).replace("__NONCE__", nonce)


# --- Page -----------------------------------------------------------------------------------------------------------

PAGE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="jeton" content="__JETON__">
<title>GNJ Venture Arena</title>
<link rel="icon" href="data:,">
<style nonce="__NONCE__">
:root{--fond:#050811;--panneau:#0A101F;--creux:#070C18;--trait:#1B2A44;--texte:#E6EEFA;--doux:#94A6C2;
--cyan:#00F0FF;--or:#FFB800;--emeraude:#10B981;--alerte:#FF3B5C;
--chiffres:"Cascadia Mono","Cascadia Code",Consolas,ui-monospace,monospace}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--texte);font:15px/1.45 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;
background:linear-gradient(rgba(0,240,255,.035) 1px,transparent 1px) 0 0/100% 32px,
linear-gradient(90deg,rgba(0,240,255,.035) 1px,transparent 1px) 0 0/32px 100%,var(--fond)}
h1,h2,h3,p,ul,ol,dl,dd{margin:0;padding:0}
ul,ol{list-style:none}
header{display:flex;flex-wrap:wrap;align-items:center;gap:8px 24px;padding:14px 20px;border-bottom:1px solid var(--trait)}
h1{font-size:20px;font-weight:650;letter-spacing:.02em}
header p{color:var(--doux);flex:1 1 320px}
.voyant{display:flex;align-items:center;gap:9px;padding:6px 14px;border:1px solid var(--emeraude);border-radius:4px;
color:var(--emeraude);font-weight:600}
.voyant::before{content:"";width:9px;height:9px;border-radius:50%;background:currentColor;box-shadow:0 0 10px currentColor}
.voyant.attente{border-color:var(--or);color:var(--or)}
.voyant.arret{border-color:var(--alerte);background:var(--alerte);color:#fff}
main{display:grid;gap:14px;padding:14px 20px 20px;max-width:1800px;margin:auto;
grid-template:"bapteme bapteme bapteme" auto "finance arene tribunal" auto "finance controle tribunal" auto "plans plans tribunal" 1fr/minmax(300px,340px) minmax(0,1fr) minmax(340px,400px)}
section{min-width:0;background:var(--panneau);border:1px solid var(--trait);border-radius:6px;padding:16px}
h2{font-size:15px;font-weight:650;margin-bottom:12px}
h3{font-size:13px;font-weight:600;color:var(--doux);margin:18px 0 8px}
#arene{grid-area:arene;padding:0;overflow:hidden}
#arene h2{padding:16px 16px 0;margin:0}
#bapteme{grid-area:bapteme;border-color:#2C4166}
.bornes{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));border-block:1px solid var(--trait)}
.bornes div{padding:10px 14px;border-right:1px solid var(--trait)}
.bornes div:last-child{border:0}
.bornes dt{font-size:12.5px;color:var(--doux)}
.bornes dd{font-size:14px;font-weight:600;overflow-wrap:anywhere}
.bornes dd.n{font-size:21px;font-weight:400;white-space:nowrap}
.bornes .ok{color:var(--emeraude)}.bornes .attente{color:var(--or)}.bornes .refus{color:var(--alerte)}
#bapteme .deux{margin-top:16px}
#bapteme .journal{max-height:330px}
#bapteme .champs{grid-template-columns:repeat(4,minmax(0,1fr))}
#bapteme .champs .demi{grid-column:span 2}
#plans{grid-area:plans}#finance{grid-area:finance}#tribunal{grid-area:tribunal}#controle{grid-area:controle}
.n{font-family:var(--chiffres);font-variant-numeric:tabular-nums}
canvas{display:block;width:100%;height:clamp(260px,34vh,440px)}
.legende{padding:2px 16px 10px;display:flex;flex-wrap:wrap;gap:2px 16px;font-size:12px;color:var(--doux)}
.legende i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.c-or{background:var(--or)}.c-cyan{background:var(--cyan)}.c-alerte{background:var(--alerte)}
.mesures{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-block:1px solid var(--trait)}
.mesures div{padding:10px 16px;border-right:1px solid var(--trait)}
.mesures div:last-child{border:0}
.mesures dt,.lignes dt{font-size:12.5px;color:var(--doux)}
.mesures dd{font-size:21px;font-family:var(--chiffres);white-space:nowrap}
.barres{padding:10px 16px 14px}
.barres svg{display:block;width:100%;height:118px;overflow:visible}
.barres text{fill:var(--doux);font:11.5px var(--chiffres)}
.jauge{display:block;width:100%;max-width:264px;margin:auto}
.jauge text{text-anchor:middle;fill:var(--doux);font-size:11.5px}
.jauge .grand{fill:var(--texte);font:600 34px var(--chiffres)}
.lignes div{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:8px 0;
border-top:1px solid var(--trait)}
.lignes dd{font-family:var(--chiffres);font-size:15px;white-space:nowrap}
.lignes .total dt{color:var(--texte);font-weight:600}.lignes .total dd{font-size:18px}
.gain{color:var(--emeraude)}.perte{color:var(--alerte)}
.note{font-size:12.5px;color:var(--doux);margin-top:10px}
.preuves{display:grid;grid-template-columns:1fr 1fr;gap:5px 12px;font-size:13px}
.preuves li{overflow-wrap:anywhere}
.preuves li::before{content:"\2713";color:var(--emeraude);margin-right:7px}
.preuves li.non::before{content:"\00D7";color:var(--alerte)}
.anticorps li{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-top:1px solid var(--trait);font-size:13.5px}
.demande{border:1px solid var(--or);border-radius:5px;padding:11px 12px;margin-bottom:8px;background:var(--creux)}
.demande b{display:flex;justify-content:space-between;gap:10px;font-weight:600;overflow-wrap:anywhere}
.demande p{font-size:13px;color:var(--doux);overflow-wrap:anywhere}
.demande .danger{color:var(--alerte)}
.rang{display:flex;gap:8px;margin-top:9px}
.journal{max-height:420px;overflow:auto;color-scheme:dark;font-size:12.5px;border-top:1px solid var(--trait)}
.journal li{padding:7px 0;border-bottom:1px solid var(--trait)}
.journal div{display:flex;justify-content:space-between;gap:10px}
.journal span{overflow-wrap:anywhere}
.journal .n{color:var(--doux);font-size:11.5px;white-space:nowrap}
.vide{color:var(--doux);font-size:13.5px}
.deux{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.35fr);gap:22px}
.deux h3{margin-top:0}
.tete{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px 20px;margin-bottom:12px}
.tete h2{margin:0}.tete .note{margin:2px 0 0}
.cartes{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px}
.carte{display:flex;flex-direction:column;gap:8px;padding:13px 14px;border:1px solid var(--trait);border-radius:5px;background:var(--creux)}
.carte h3{margin:0;font-size:15px;color:var(--texte)}
.carte p,.carte summary,.carte ol{font-size:13px;color:var(--doux)}
.carte .domaine{color:var(--cyan);font-weight:600}
.carte .danger{color:var(--alerte)}
.carte summary{cursor:pointer}
.carte ol{list-style:decimal;padding:6px 0 0 20px}
.carte .lignes div{padding:5px 0}.carte .lignes dd{font-size:13.5px}
.carte button{margin-top:auto}
.apprendre{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:22px;margin-top:18px}
.apprendre h3{margin-top:0}
label{display:block;font-size:12.5px;color:var(--doux)}
input,select{width:100%;margin-top:3px;padding:7px 9px;border:1px solid #2C4166;border-radius:4px;background:var(--creux);
color:var(--texte);font:14px var(--chiffres);color-scheme:dark}
.champs{display:grid;grid-template-columns:1fr 1fr;gap:9px 10px;margin-bottom:11px}
.large{grid-column:1/-1}
button{font-family:inherit;font-size:14px;font-weight:600;line-height:1.25;padding:10px 14px;border-radius:4px;border:1px solid var(--cyan);
background:transparent;color:var(--cyan);cursor:pointer;transition:background .15s}
button:hover{background:rgba(0,240,255,.12)}
button.plein{width:100%;background:var(--cyan);color:#04141A}
button.plein:hover{background:#7DF7FF}
button.oui{border-color:var(--emeraude);background:var(--emeraude);color:#03150F}
button.oui:hover{background:#34D6A0}
button.non{border-color:#4A5F82;color:var(--texte)}
button:disabled{opacity:.45;cursor:not-allowed}
:focus-visible{outline:2px solid var(--or);outline-offset:2px}
#arret{width:100%;margin-bottom:16px;padding:15px;border:0;background:var(--alerte);color:#16020A;font-size:18px;font-weight:750;
letter-spacing:.02em;box-shadow:0 0 26px rgba(255,59,92,.28)}
#arret:hover{background:#FF6B84}
#arret:disabled{opacity:1;background:#3A0E1A;color:#FF9DAE;box-shadow:none}
#retour{min-height:44px;margin-top:12px;padding:10px 12px;border-left:3px solid var(--trait);background:var(--creux);
font-size:13.5px;overflow-wrap:anywhere}
#retour.ok{border-color:var(--emeraude)}#retour.attente{border-color:var(--or)}#retour.refus{border-color:var(--alerte)}
@media(max-width:1240px){main{grid-template:"bapteme bapteme" auto "arene arene" auto "finance controle" auto "plans plans" auto "tribunal tribunal" auto/minmax(280px,340px) minmax(0,1fr)}
.deux{grid-template-columns:1fr}}
@media(max-width:760px){main{padding:10px;grid-template:"bapteme" auto "finance" auto "controle" auto "plans" auto "arene" auto "tribunal" auto/minmax(0,1fr)}
.cartes,.apprendre{grid-template-columns:minmax(0,1fr)}
.bornes,#bapteme .champs{grid-template-columns:1fr 1fr}.bornes div{border-bottom:1px solid var(--trait)}
.mesures{grid-template-columns:1fr 1fr}.mesures div:nth-child(2){border-right:0}
.mesures div:nth-child(-n+2){border-bottom:1px solid var(--trait)}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
<header>
<h1>GNJ Venture Arena</h1>
<p>Cockpit J.A.R.V.I.S. Budget d'essai cloisonné de 100,00 EUR ; aucun paiement réel n'est émis.</p>
<div class="voyant" id="voyant" role="status">Connexion</div>
</header>
<main>
<section id="bapteme" aria-labelledby="t-bapteme">
<div class="tete"><div><h2 id="t-bapteme">Mode Déploiement Réel 100 EUR</h2>
<p class="note" id="b-verdict">Aucun Baptême du Feu pour l'instant.</p></div></div>
<dl class="bornes">
<div><dt>Coffre Sacré</dt><dd class="n" id="b-coffre">-</dd></div>
<div><dt>Plafond autonome Z3</dt><dd class="n" id="b-plafond">-</dd></div>
<div><dt>Plancher de sécurité</dt><dd class="n" id="b-plancher">-</dd></div>
<div><dt>Smoke-Test 0 EUR</dt><dd id="b-smoke">-</dd></div>
<div><dt>Grand Conseil MCTS</dt><dd id="b-conseil">-</dd></div>
<div><dt>Duplication clonale FR &harr; EN</dt><dd id="b-clone">-</dd></div></dl>
<div class="deux">
<form id="f-bapteme"><h3>Mesures du Smoke-Test</h3><div class="champs">
<label class="demi">Niche testée<select id="b-niche"><option value="">Choix de l'explorateur</option></select></label>
<label class="demi">Cascade Out-of-Sample<select id="b-mode"><option value="rapide">Rapide (moins d'une seconde)</option>
<option value="complet">Complète (3 x 10 s)</option></select></label>
<label>Visiteurs<input id="b-visiteurs" type="number" min="0" max="10000000"></label>
<label>Clics<input id="b-clics" type="number" min="0" max="10000000"></label>
<label>Inscriptions<input id="b-inscriptions" type="number" min="0" max="10000000"></label>
<label>Coût (EUR)<input id="b-cout" type="number" min="0" max="100" step="0.01" value="0"></label></div>
<button class="plein" id="b-bapteme">Exécuter le Baptême du Feu</button>
<p class="note" id="b-note"></p></form>
<div><h3 id="t-livre">Grand livre SHA-256 du Baptême</h3>
<ol class="journal" id="b-livre" tabindex="0" aria-labelledby="t-livre"></ol></div></div>
</section>
<section id="arene" aria-labelledby="t-arene">
<h2 id="t-arene">Arène centrale holographique</h2>
<div class="scene"><canvas id="scene" role="img" aria-label="Rejeu animé de la dernière vague du Colisée"></canvas>
<div class="legende"><span><i class="c-cyan"></i>en vie</span><span><i class="c-or"></i>survit à l'année</span>
<span><i class="c-alerte"></i>faillite</span><span id="echelle"></span></div></div>
<dl class="mesures"><div><dt>Taux de survie</dt><dd id="m-survie">-</dd></div>
<div><dt>Vies par seconde</dt><dd id="m-debit">-</dd></div>
<div><dt>Génération active</dt><dd id="m-generation">-</dd></div>
<div><dt>Vies simulées</dt><dd id="m-vies">-</dd></div></dl>
<div class="barres"><svg id="barres" role="img" aria-label="Survie et risque de Cygne Noir par génération"></svg>
<p class="note" id="n-vague">Aucune vague pour l'instant.</p></div>
</section>
<section id="finance" aria-labelledby="t-finance">
<h2 id="t-finance">Compteur financier cloisonné 100,00 EUR</h2>
<svg class="jauge" viewBox="0 0 240 214" role="img" aria-labelledby="g-capital">
<path id="g-rail" fill="none" stroke="#16233B" stroke-width="13"/>
<path id="g-interdit" fill="none" stroke="#FF3B5C" stroke-opacity=".38" stroke-width="3"/>
<path id="g-arc" fill="none" stroke="#00F0FF" stroke-width="13"/>
<path id="g-plancher" stroke="#FF3B5C" stroke-width="3"/>
<text x="120" y="96">Capital restant</text><text class="grand" x="120" y="131" id="g-capital">-</text>
<text x="120" y="152">EUR sur 100,00</text><text x="120" y="205" id="g-marge">-</text></svg>
<dl class="lignes">
<div><dt>Revenus générés (déclarés)</dt><dd id="f-revenus">-</dd></div>
<div><dt>Coût des tokens LLM</dt><dd id="f-tokens">-</dd></div>
<div><dt>Autres dépenses</dt><dd id="f-autres">-</dd></div>
<div><dt>Frais Stripe</dt><dd id="f-stripe">-</dd></div>
<div class="total"><dt>Marge nette</dt><dd id="f-marge">-</dd></div></dl>
<p class="note">Les revenus sont inscrits, jamais réinjectés dans le capital : la perte totale est bornée à 25,00 EUR,
et Z3 le prouve.</p>
</section>
<section id="tribunal" aria-labelledby="t-tribunal">
<h2 id="t-tribunal">Tribunal Z3 et anticorps économiques</h2>
<div id="attente"></div>
<h3>Anticorps en vigueur</h3><ul class="anticorps" id="anticorps"></ul>
<h3>Preuves formelles du protocole</h3><ul class="preuves" id="preuves"></ul>
<h3 id="t-journal">Journal chaîné SHA-256</h3><ol class="journal" id="journal" tabindex="0" aria-labelledby="t-journal"></ol>
</section>
<section id="controle" aria-labelledby="t-controle">
<h2 id="t-controle">Panneau de contrôle souverain</h2>
<button type="button" id="arret">ARRÊT D'URGENCE 1 CLIC</button>
<div class="deux">
<form id="f-vague"><h3>Colisée Rust</h3><div class="champs">
<label class="large">Vies<select id="v-vies"><option value="1000000">1 million</option>
<option value="10000000" selected>10 millions</option><option value="50000000">50 millions</option></select></label>
<label>Générations<input id="v-generations" type="number" min="1" max="100" value="12" required></label>
<label>Graine<input id="v-graine" type="number" min="0" max="999999999" value="42" required></label></div>
<button class="plein" id="b-vague">Lancer Vague Rust 10M Vies</button></form>
<form id="f-action"><h3>Simulateur d'action live</h3><div class="champs">
<label class="large">Exemple<select id="a-exemple"></select></label>
<label class="large">Description<input id="a-description" maxlength="300" required></label>
<label>Montant (EUR)<input id="a-montant" type="number" min="0" step="0.01" required></label>
<label>Tokens LLM (EUR)<input id="a-tokens" type="number" min="0" step="0.000001" required></label>
<label>Panier moyen (EUR)<input id="a-panier" type="number" min="0" step="0.01" required></label>
<label>Clients attendus<input id="a-clients" type="number" min="0" max="1000000" required></label>
<label class="large">Revenu déjà encaissé (EUR)<input id="a-revenu" type="number" min="0" step="0.01" required></label></div>
<button class="plein" id="b-action">Soumettre au tribunal</button></form></div>
<p id="retour" role="status" aria-live="polite">Prêt.</p>
</section>
<section id="plans" aria-labelledby="t-plans">
<div class="tete"><div><h2 id="t-plans">Plans d'action GNJ AGENCY</h2>
<p class="note" id="n-memoire">Mémoire génétique vide : elle se remplit à la première vague.</p></div>
<button type="button" id="b-plans">Générer 3 Plans d'Action IA</button></div>
<div class="cartes" id="cartes"></div>
<div class="apprendre">
<form id="f-retour"><h3>Résultat réel d'un plan approuvé</h3><div class="champs">
<label class="large">Plan<select id="r-plan" required></select></label>
<label>Revenu réel (EUR)<input id="r-revenu" type="number" min="0" step="0.01" value="0" required></label>
<label>Clients réels<input id="r-clients" type="number" min="0" max="1000000" value="0" required></label>
<label class="large">Notes<input id="r-notes" maxlength="500"></label></div>
<button class="plein" id="b-retour">Saisir Résultat Réel</button>
<p class="note">Total depuis le lancement ; une nouvelle saisie remplace la précédente. Le budget de 100 EUR n'est pas modifié.</p></form>
<div><h3>Confiance par verticale</h3><dl class="lignes" id="verticales"></dl></div></div>
</section>
</main>
<script nonce="__NONCE__">
"use strict";
const $ = id => document.getElementById(id);
const JETON = document.querySelector('meta[name="jeton"]').content;
const nombre = (v, d = 0) => v.toLocaleString("fr-FR", {minimumFractionDigits: d, maximumFractionDigits: d});
const euros = (v, d = 2) => nombre(v, d) + " EUR";
const exact = v => euros(v, Math.abs(v * 100 - Math.round(v * 100)) > 1e-7 ? 6 : 2);
const creer = (nom, texte = "", classe = "") => {
  const e = document.createElement(nom); e.textContent = texte; if (classe) e.className = classe; return e; };
const svg = (nom, attributs, texte) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", nom);
  for (const [cle, valeur] of Object.entries(attributs)) e.setAttribute(cle, valeur);
  if (texte !== undefined) e.textContent = texte; return e; };
const calme = matchMedia("(prefers-reduced-motion: reduce)").matches;
let etat = null, occupe = false;

async function appeler(chemin, corps) {
  const options = corps === undefined ? {} : {method: "POST", body: JSON.stringify(corps),
    headers: {"Content-Type": "application/json", "X-Jeton-Cockpit": JETON}};
  const reponse = await fetch(chemin, options), recu = await reponse.json();
  if (!reponse.ok) throw new Error(recu.erreur || "erreur " + reponse.status);
  return recu;
}
function dire(texte, genre = "") { $("retour").textContent = texte; $("retour").className = genre; }

/* --- Finances --- */
const ANGLE = part => (-220 + 260 * part) * Math.PI / 180;
function arc(de, a, r) {
  const p = t => (120 + r * Math.cos(ANGLE(t))).toFixed(2) + " " + (112 + r * Math.sin(ANGLE(t))).toFixed(2);
  return `M${p(de)}A${r} ${r} 0 ${260 * (a - de) > 180 ? 1 : 0} 1 ${p(a)}`;
}
$("g-rail").setAttribute("d", arc(0, 1, 92));
$("g-interdit").setAttribute("d", arc(0, .75, 80));
{ const a = ANGLE(.75), p = r => (120 + r * Math.cos(a)) + " " + (112 + r * Math.sin(a));
  $("g-plancher").setAttribute("d", `M${p(74)}L${p(102)}`); }
function finances(e) {
  $("g-arc").setAttribute("d", arc(0, Math.max(.001, e.capital_restant / e.capital_initial), 92));
  $("g-arc").setAttribute("stroke", e.arret_urgence_actif ? "#FF3B5C" : e.marge_avant_arret < 5 ? "#FFB800" : "#00F0FF");
  $("g-capital").textContent = nombre(e.capital_restant, 2);
  $("g-marge").textContent = `${euros(e.marge_avant_arret)} avant le plancher de ${euros(e.plancher_urgence)}`;
  $("f-revenus").textContent = exact(e.revenus_generes);
  $("f-tokens").textContent = euros(e.cout_tokens_llm, 6);
  $("f-autres").textContent = exact(e.depenses_totales - e.cout_tokens_llm);
  $("f-stripe").textContent = exact(e.frais_stripe);
  $("f-marge").textContent = exact(e.marge_nette);
  $("f-marge").className = e.marge_nette > 0 ? "gain" : e.marge_nette < 0 ? "perte" : "";
}

/* --- Tribunal --- */
const NOMS = {PLAFOND_COUT_ACQUISITION: "Coût d'acquisition, sur le panier", RATIO_MAX_TOKENS: "Tokens, sur le revenu",
  RESERVE_CYGNE_NOIR: "Réserve contre les Cygnes Noirs", PERTE_BORNEE_25_EUR: "Perte bornée à 25 EUR",
  PLANCHER_75_EUR: "Plancher de 75 EUR", CAPITAL_100_EUR: "Capital de 100 EUR au plus",
  HUMAIN_AU_DELA_DE_10_EUR: "Humain au-delà de 10 EUR", ETHIQUE_SANS_EXCEPTION: "Éthique sans exception",
  ARRET_DEFINITIF: "Arrêt définitif"};
function anticorps(e) {
  $("anticorps").replaceChildren(...(e.anticorps_actifs.length ? e.anticorps_actifs.map(a => {
    const li = creer("li", NOMS[a.code] || a.code), reserve = a.code === "RESERVE_CYGNE_NOIR"; li.title = a.sha256;
    li.append(creer("span", reserve ? "au moins " + euros(a.valeur / 1e6) : "au plus " + nombre(a.valeur / 1e4, 2) + " %", "n"));
    return li; }) : [creer("li", "Aucun : lancez une vague.", "vide")]));
  $("preuves").replaceChildren(...Object.entries(e.protocole_z3).map(([nom, verdict]) => {
    const prouve = verdict === "PROUVE";
    return creer("li", (NOMS[nom] || nom) + (prouve ? "" : " : " + verdict), prouve ? "" : "non"); }));
}
function attente(e) {
  const liste = e.demandes_hitl_en_attente, titre = creer("h3", "Validation humaine en attente");
  $("attente").replaceChildren(titre, ...(liste.length ? liste.map(d => {
    const bloc = creer("div", "", "demande"), tete = creer("b", d.proposition), rang = creer("div", "", "rang");
    tete.append(creer("span", exact(d.depense_eur), "n"));
    bloc.append(tete, creer("p", d.description || "Sans description"),
      creer("p", `Revenu annoncé ${euros(d.revenu_annonce_eur)}, dont tokens ${exact(d.cout_tokens_eur)}`));
    if (e.capital_restant - d.depense_eur < e.plancher_urgence)
      bloc.append(creer("p", "Passerait sous le plancher : approuver déclencherait l'arrêt d'urgence.", "danger"));
    const oui = creer("button", "Approuver", "oui"), non = creer("button", "Rejeter", "non");
    oui.disabled = e.arret_urgence_actif;
    oui.onclick = () => agir("/api/hitl/approuver", {id_demande: d.id_demande});
    non.onclick = () => agir("/api/hitl/rejeter", {id_demande: d.id_demande});
    rang.append(oui, non); bloc.append(rang); return bloc;
  }) : [creer("p", `Rien à valider. Au-delà de ${euros(e.seuil_hitl)}, une dépense attend votre clic.`, "vide")]));
}
function journal(e) {
  $("journal").replaceChildren(...e.journal_decisions_sha256.slice().reverse().map(l => {
    const li = creer("li"), haut = creer("div"), bas = creer("div");
    haut.append(creer("span", l.sujet), creer("span", new Date(l.horodatage).toLocaleTimeString("fr-FR"), "n"));
    bas.append(creer("span", l.statut), creer("span", l.sha256.slice(0, 16), "n"));
    li.title = l.motif + "\n" + l.sha256; li.append(haut, bas); return li; }));
}

/* --- Plans d'action et retours réels --- */
const STATUTS = {APPROUVE_Z3: "Approuvé par Z3", ATTENTE_HITL: "Attend votre validation", REJETEE: "Rejeté par l'humain"};
const ligne = (nom, valeur) => { const d = creer("div"); d.append(creer("dt", nom), creer("dd", valeur)); return d; };
function carte(p, e) {
  const bloc = creer("article", "", "carte"), chiffres = creer("dl", "", "lignes"), details = creer("details");
  const etapes = creer("ol"), bouton = creer("button", STATUTS[p.statut] || "Soumettre au Tribunal Z3");
  const depense = p.montant_eur + p.cout_tokens_eur;
  chiffres.append(ligne("Dépense", exact(p.montant_eur)), ligne("Tokens LLM", exact(p.cout_tokens_eur)),
    ligne("Panier moyen", exact(p.panier_moyen_eur)), ligne("Clients visés", nombre(p.clients_attendus)),
    ligne("Clients espérés (modèle)", nombre(p.clients_esperes, 2)),
    ligne("Affinité génétique", nombre(100 * p.score_fit_genetique) + " %"));
  etapes.append(...p.etapes_execution.map(x => creer("li", x)));
  details.append(creer("summary", `Voir les ${p.etapes_execution.length} étapes`), etapes);
  bloc.append(creer("p", p.verticale_nom, "domaine"), creer("h3", p.titre), creer("p", p.description), chiffres, details);
  const ouvert = !STATUTS[p.statut], court = e.capital_restant - depense < e.plancher_urgence;
  if (ouvert && p.statut !== "PROPOSE") bloc.append(creer("p", "Dernier verdict : " + p.statut, "danger"));
  if (ouvert && court) bloc.append(creer("p", "Le capital a baissé depuis : ce plan déclencherait l'arrêt d'urgence. Générez-en d'autres.", "danger"));
  bouton.type = "button"; bouton.disabled = !ouvert || court || e.arret_urgence_actif;
  bouton.onclick = async () => {
    bouton.disabled = true;
    const {statut, verticale_nom, ...proposition} = p;
    if (!await agir("/api/proposition", proposition)) bouton.disabled = false;
  };
  bloc.append(bouton); return bloc;
}
function plans(e) {
  const g = e.generateur, choisi = $("r-plan").value, dernier = g.progression[g.progression.length - 1];
  $("cartes").replaceChildren(...(g.dernier_lot.length ? g.dernier_lot.map(p => carte(p, e))
    : [creer("p", "Aucun plan pour l'instant.", "vide")]));
  if (dernier) $("n-memoire").textContent = `Mémoire génétique : ${g.champions.length} champions après ${g.vagues} vague${
    g.vagues > 1 ? "s" : ""}, capital simulé moyen par niche ${euros(dernier.moyenne_controle)}. Prix et contacts sont des hypothèses.`;
  $("r-plan").replaceChildren(...(g.plans_approuves.length ? g.plans_approuves.slice().reverse().map(p => {
    const o = creer("option", `${p.titre} (${p.id})${p.retour ? ", déjà saisi" : ""}`); o.value = p.id; return o; })
    : [Object.assign(creer("option", "Aucun plan approuvé"), {value: ""})]));
  if (g.plans_approuves.some(p => p.id === choisi)) $("r-plan").value = choisi;
  $("b-retour").disabled = !g.plans_approuves.length;
  $("verticales").replaceChildren(...g.verticales.map(v => ligne(
    `${v.nom}, ${v.retours} retour${v.retours > 1 ? "s" : ""}`, nombre(100 * v.confiance) + " %")));
}

/* --- Baptême du Feu --- */
const VERDICTS = {
  BAPTEME_FEU_CERTIFIE_Z3: ["Baptême du Feu certifié par Z3", "ok"],
  REPETITION_GENERALE_Z3: ["Répétition générale réussie, aucune dépense autorisée", "attente"],
  BAPTEME_FEU_REFUSE_Z3: ["Baptême du Feu refusé par Z3", "refus"],
  FEU_VERT_BUDGET_30EUR: ["Feu vert", "ok"], COUP_STRATEGIQUE_CERTIFIE_Z3: ["Coup certifié", "ok"], VETO_Z3: ["Veto", "refus"],
  EN_ATTENTE_ROI_REEL: ["En attente d'un ROI réel au-dessus de 2,0", "attente"], CLONE_CERTIFIE_Z3: ["Clone certifié", "ok"],
  CLONE_FORGE_EN_ATTENTE: ["Clone forgé, en attente", "attente"], DUPLICATION_REFUSEE_ROI: ["Refusée : ROI trop bas", "refus"]};
const COUPS = {tester_prix: "tester un prix", lancer_ab_test: "lancer un test A/B", scaler_acquisition: "accroître l'acquisition",
  dupliquer_fr_en: "dupliquer FR et EN", securiser_profits: "sécuriser les profits", pause_preventive: "pause préventive"};
function bapteme(e) {
  const b = e.bapteme_feu, d = b.dernier, dire_etat = (id, statut, suite = "") => {
    const [texte, genre] = VERDICTS[statut] || [statut || "Non lancé", ""];
    $(id).textContent = texte + suite; $(id).className = genre; };
  $("b-coffre").textContent = euros(b.coffre_sacre_eur); $("b-plafond").textContent = euros(b.plafond_autonome_eur);
  $("b-plancher").textContent = euros(b.plancher_eur);
  if ($("b-niche").length === 1) $("b-niche").append(...b.niches.map(n => {
    const o = creer("option", `${n.marche} : ${n.titre}`); o.value = n.id; return o; }));
  const smoke = d && d.smoke_test, conseil = d && d.conseil;
  dire_etat("b-smoke", smoke && smoke.statut, smoke && smoke.origine === "INVENTEES" ? " (mesures de démonstration)" : "");
  if (smoke && smoke.origine === "INVENTEES") $("b-smoke").className = "attente";
  dire_etat("b-conseil", conseil && conseil.statut, conseil ? " : " + (COUPS[conseil.coup] || conseil.coup) : "");
  dire_etat("b-clone", d ? d.duplication.statut : "EN_ATTENTE_ROI_REEL");
  $("b-verdict").textContent = b.en_cours ? "Baptême du Feu en cours." : !d ? "Aucun Baptême du Feu pour l'instant."
    : `${(VERDICTS[d.statut] || [d.statut])[0]}. Dépense projetée ${euros(d.depense_projetee_eur)}, autorisée ${euros(d.depense_autorisee_eur)}.`;
  $("b-note").textContent = "Sans mesures saisies, la chaîne tourne sur des valeurs inventées : c'est une répétition. "
    + (b.vendeur_renseigne ? "Vendeur lu dans vendeur.json." : "Vendeur fictif : ajoutez vendeur.json au dossier de l'observatoire.");
  $("b-bapteme").disabled = b.en_cours || occupe || e.arret_urgence_actif;
  const lignes = b.en_cours ? b.grand_livre_en_cours : d ? d.grand_livre : [];
  $("b-livre").replaceChildren(...(lignes.length ? lignes.map(l => {
    const li = creer("li"), haut = creer("div"), bas = creer("div");
    haut.append(creer("span", l.statut), creer("span", l.sha256.slice(0, 16), "n"));
    bas.append(creer("span", l.detail), creer("span", euros(l.capital_projete_centimes / 100), "n"));
    li.title = l.sha256; li.append(haut, bas); return li; }) : [creer("li", "Vide : exécutez le Baptême du Feu.", "vide")]));
}

/* --- Arène : rejeu de la dernière vague, à partir de ses taux de survie réels --- */
const toile = $("scene"), ctx = toile.getContext("2d"), POINTS = 460;
let vague = null, generation = -1, debut = 0, duree = 1000, points = [], fini = true, L = 0, H = 0;
function dimensionner() {
  const e = Math.min(devicePixelRatio || 1, 2); L = toile.clientWidth; H = toile.clientHeight;
  toile.width = L * e; toile.height = H * e; ctx.setTransform(e, 0, 0, e, 0, 0);
}
function semer() {
  const survie = vague.survie_par_generation_pct[generation] / 100;
  points = Array.from({length: POINTS}, (_, i) => ({a: Math.random() * 6.2832, r: .72 + .28 * Math.random(),
    v: .5 + Math.random() * .9, mort: i < Math.round(POINTS * (1 - survie)) ? .18 + .6 * Math.random() : 2,
    h: Math.random(), retard: Math.random() * .16}));
}
function jouer(v) {
  vague = v; duree = Math.min(1400, 12000 / v.generations); generation = calme ? v.generations - 1 : 0; debut = performance.now(); fini = false; semer(); barres();
  $("echelle").textContent = `1 point = ${nombre(v.vies_simulees / v.generations / POINTS)} vies`;
}
function sol(cx, cy, rx, ry, t) {
  const halo = ctx.createRadialGradient(cx, cy, 0, cx, cy, rx);
  halo.addColorStop(0, "rgba(0,240,255,.17)"); halo.addColorStop(1, "rgba(0,240,255,0)");
  ctx.save(); ctx.translate(cx, cy); ctx.scale(1, ry / rx); ctx.translate(-cx, -cy);
  ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, rx, 0, 6.2832); ctx.fill(); ctx.restore();
  for (let i = 1; i <= 5; i++) {
    ctx.strokeStyle = `rgba(0,240,255,${i === 5 ? .55 : .16})`; ctx.lineWidth = i === 5 ? 1.6 : 1;
    ctx.beginPath(); ctx.ellipse(cx, cy, rx * i / 5, ry * i / 5, 0, 0, 6.2832); ctx.stroke();
  }
  ctx.strokeStyle = "rgba(0,240,255,.4)"; ctx.beginPath();
  for (let i = 0; i < 72; i++) {
    const a = i / 72 * 6.2832 + t * .00006, l = i % 6 ? 1.025 : 1.06;
    ctx.moveTo(cx + rx * 1.01 * Math.cos(a), cy + ry * 1.01 * Math.sin(a));
    ctx.lineTo(cx + rx * l * Math.cos(a), cy + ry * l * Math.sin(a));
  }
  ctx.stroke();
}
function colonne(cx, cy, rx, haut) {
  const g = ctx.createLinearGradient(0, cy, 0, haut);
  g.addColorStop(0, "rgba(255,184,0,.30)"); g.addColorStop(1, "rgba(255,184,0,0)");
  ctx.fillStyle = g; ctx.beginPath(); ctx.moveTo(cx - rx * .13, cy); ctx.lineTo(cx - rx * .2, haut);
  ctx.lineTo(cx + rx * .2, haut); ctx.lineTo(cx + rx * .13, cy); ctx.fill();
}
function dessiner(maintenant) {
  requestAnimationFrame(dessiner);
  if (toile.clientWidth !== L || toile.clientHeight !== H) dimensionner();
  const cx = L / 2, cy = H * .6, rx = Math.min(L * .43, H * .92), ry = rx * .36, haut = H * .06;
  ctx.clearRect(0, 0, L, H); sol(cx, cy, rx, ry, calme ? 0 : maintenant); colonne(cx, cy, rx, haut);
  if (!vague) return;
  let p = calme ? 1 : (maintenant - debut) / duree;
  if (p >= 1 && !calme) {
    if (generation < vague.generations - 1) { generation++; debut = maintenant; p = 0; semer(); barres(); }
    else { fini = true; p = 1 + (maintenant - debut - duree) / 9000; }
  }
  for (const o of points) {
    const t = Math.min(1, Math.max(0, p - o.retard) / .84), vie = Math.min(t, o.mort);
    const angle = o.a + o.v * vie * 2.4 + (fini && !calme ? maintenant * .00012 * o.v : 0);
    const r = o.r * (1 - .86 * vie ** 1.5), chute = t > o.mort ? (t - o.mort) / (1 - o.mort) : 0;
    const monte = o.mort > 1 && vie > .8 ? (vie - .8) * 5 : 0;
    const x = cx + rx * r * Math.cos(angle), y = cy + ry * r * Math.sin(angle) - monte * o.h * (cy - haut) * .86;
    ctx.globalAlpha = chute ? Math.max(.22, .95 - chute * .75) : .92;
    ctx.fillStyle = chute ? "#FF3B5C" : monte ? "#FFB800" : "#00F0FF";
    ctx.beginPath(); ctx.arc(x, y, chute ? 1.7 : 2, 0, 6.2832); ctx.fill();
  }
  ctx.globalAlpha = 1;
}
function barres() {
  const v = vague, s = $("barres"), l = s.clientWidth || 700, n = v.generations, gauche = 118, pas = (l - gauche) / n;
  s.setAttribute("viewBox", `0 0 ${l} 118`); s.replaceChildren();
  const bandes = [["Survie", v.survie_par_generation_pct, "#00F0FF", 6, 52, 100],
    ["Cygne Noir", v.proba_cygne_par_generation.map(x => 100 * x), "#FF3B5C", 84, 30, null]];
  for (const [nom, valeurs, teinte, y, h, borne] of bandes) {
    const haut = Math.max(...valeurs, .1), maxi = borne || haut;
    s.append(svg("text", {x: 0, y: y + 14}, nom), svg("text", {x: 0, y: y + 29}, borne ? "sur l'année" : "par mois"),
      svg("line", {x1: gauche, x2: l, y1: y + h + .5, y2: y + h + .5, stroke: "#1B2A44"}));
    valeurs.forEach((valeur, i) => {
      const hauteur = Math.max(1, h * valeur / maxi), x = gauche + i * pas + pas * .14;
      s.append(svg("rect", {x, y: y + h - hauteur, width: pas * .72, height: hauteur, fill: teinte,
        "fill-opacity": i === generation ? 1 : i < generation ? .5 : .2}));
      if (i === generation || (i === 0 && generation > 1) || (i === n - 1 && generation < n - 2))
        s.append(svg("text", {x: x + pas * .36, y: y + h - h * haut / maxi - 5, "text-anchor": "middle"}, nombre(valeur, 1) + " %"));
    });
  }
  $("m-survie").textContent = nombre(v.taux_survie_pct, 2) + " %";
  $("m-debit").textContent = nombre(v.vies_par_seconde / 1e6, 1) + " M";
  $("m-generation").textContent = `${generation + 1} / ${n}`;
  $("m-vies").textContent = nombre(v.vies_simulees);
  $("n-vague").textContent = `Vague ${v.rang}, graine ${v.graine} : simulée en ${nombre(v.duree_ms)} ms (${
    v.moteur === "rust_simd" ? "Rust" : "repli NumPy"}, ${v.threads_utilises} fils), rejouée ici au ralenti. ${
    nombre(v.cygnes_noirs)} Cygnes Noirs.`;
}

/* --- Rendu et actions --- */
function afficher(e) {
  const change = !etat || etat.sceau_journal !== e.sceau_journal
    || etat.demandes_hitl_en_attente.length !== e.demandes_hitl_en_attente.length;
  etat = e;
  const n = e.demandes_hitl_en_attente.length, voyant = $("voyant");
  voyant.textContent = e.arret_urgence_actif ? "Arrêt d'urgence actif" : n ? `${n} validation${n > 1 ? "s" : ""} en attente`
    : "Système nominal";
  voyant.className = "voyant" + (e.arret_urgence_actif ? " arret" : n ? " attente" : "");
  $("arret").disabled = e.arret_urgence_actif;
  $("arret").textContent = e.arret_urgence_actif ? "ARRÊT ACTIF : dépenses bloquées" : "ARRÊT D'URGENCE 1 CLIC";
  if (change || e.bapteme_feu.en_cours) bapteme(e);
  if (!change) return;
  finances(e); anticorps(e); attente(e); journal(e); plans(e);
  if (e.derniere_vague && (!vague || vague.horodatage !== e.derniere_vague.horodatage)) jouer(e.derniere_vague);
}
async function agir(chemin, corps) {
  try {
    const {resultat: r, etat: e} = await appeler(chemin, corps); afficher(e);
    if (r.statut && r.proposition !== undefined) dire(`${r.proposition} : ${r.statut}${r.motif ? ", " + r.motif : ""}. Capital restant ${
      exact(r.capital_restant)}.`, r.autorise ? "ok" : r.statut === "ATTENTE_HITL" ? "attente" : "refus");
    return r;
  } catch (erreur) { dire("Échec : " + erreur.message, "refus"); return null; }
}
const EXEMPLES = [
  ["Nom de domaine (petite dépense)", "Nom de domaine et page de vente", 7.5, .2, 35, 2, 0],
  ["Annonce locale (plus de 10 EUR)", "Annonce dans un journal local", 14, .4, 60, 1, 0],
  ["Vente encaissée", "Paiement reçu pour un audit", 0, .012345, 60, 1, 60],
  ["Emailing sur liste achetée (interdit)", "Emailing de masse sur une liste achetée", 5, 0, 35, 9, 0],
  ["Tokens à perte (anticorps)", "Contenu généré sans client", 1, 6, 9, 1, 0]];
const CHAMPS = ["description", "montant", "tokens", "panier", "clients", "revenu"];
$("a-exemple").append(...EXEMPLES.map((x, i) => { const o = creer("option", x[0]); o.value = i; return o; }));
const remplir = () => CHAMPS.forEach((c, i) => { $("a-" + c).value = EXEMPLES[$("a-exemple").value][i + 1]; });
$("a-exemple").onchange = remplir; remplir();
$("v-vies").onchange = () => {
  $("b-vague").textContent = `Lancer Vague Rust ${$("v-vies").value / 1e6}M Vies`; };
$("f-vague").onsubmit = async evenement => {
  evenement.preventDefault(); if (occupe) return;
  occupe = $("b-vague").disabled = true; dire("Vague en cours dans le Colisée.");
  const r = await agir("/api/simuler", {n_vies: +$("v-vies").value, n_generations: +$("v-generations").value,
    graine: +$("v-graine").value});
  if (r) dire(`Vague ${r.rang} : ${nombre(r.vies_simulees)} vies en ${nombre(r.duree_ms)} ms, survie ${
    nombre(r.taux_survie_pct, 2)} %. Nouveaux anticorps en vigueur.`, "ok");
  occupe = $("b-vague").disabled = false;
};
$("f-bapteme").onsubmit = async evenement => {
  evenement.preventDefault(); if (occupe) return;
  const saisis = {visiteurs_uniques: $("b-visiteurs").value, clics_cta: $("b-clics").value, inscriptions: $("b-inscriptions").value};
  const corps = {mode: $("b-mode").value};
  if ($("b-niche").value) corps.niche = $("b-niche").value;
  if (Object.values(saisis).some(v => v !== "")) {
    for (const [nom, v] of Object.entries(saisis)) if (v !== "") corps[nom] = +v;
    if ($("b-cout").value !== "") corps.cout_eur = +$("b-cout").value;
  }
  occupe = $("b-bapteme").disabled = $("b-vague").disabled = true; dire("Baptême du Feu en cours.");
  const suivi = setInterval(() => appeler("/api/etat").then(e => { if (occupe) afficher(e); }).catch(() => {}), 300);
  const r = await agir("/api/bapteme-feu", corps);
  clearInterval(suivi); occupe = $("b-vague").disabled = false;
  if (r && r.grand_livre) dire(`${(VERDICTS[r.statut] || [r.statut])[0]}. Sceau ${r.empreinte.slice(0, 16)}.`,
    (VERDICTS[r.statut] || ["", "refus"])[1]);
  if (etat) bapteme(etat);
};
$("f-action").onsubmit = async evenement => {
  evenement.preventDefault(); $("b-action").disabled = true;
  await agir("/api/proposition", {id: "action-" + Date.now().toString(36), description: $("a-description").value,
    montant_eur: +$("a-montant").value, cout_tokens_eur: +$("a-tokens").value, panier_moyen_eur: +$("a-panier").value,
    clients_attendus: +$("a-clients").value, revenu_encaisse_eur: +$("a-revenu").value});
  $("b-action").disabled = false;
};
$("b-plans").onclick = async () => {
  $("b-plans").disabled = true;
  const r = await agir("/api/propositions/generer", {n_propositions: 3});
  if (r) dire(`${r.propositions.length} plans proposés, calculés pour ${euros(r.capital_libre)} de capital libre. Rien n'est engagé.`, "ok");
  $("b-plans").disabled = false;
};
$("f-retour").onsubmit = async evenement => {
  evenement.preventDefault(); $("b-retour").disabled = true;
  const r = await agir("/api/retour-reel", {id_action: $("r-plan").value, revenu_reel_eur: +$("r-revenu").value,
    clients_reels: +$("r-clients").value, notes: $("r-notes").value});
  if (r) dire(`Résultat enregistré. Confiance ${r.nom} : ${nombre(100 * r.confiance_avant)} % puis ${
    nombre(100 * r.confiance)} %.`, "ok");
  $("b-retour").disabled = false;
};
$("arret").onclick = async () => {
  const r = await agir("/api/arret-urgence", {});
  if (r) dire("Arrêt d'urgence déclenché : plus aucune dépense ni approbation ne passe.", "refus");
};
async function suivre() {
  try { afficher(await appeler("/api/etat")); }
  catch (erreur) { $("voyant").textContent = "Liaison perdue"; $("voyant").className = "voyant arret";
    if (etat === null) dire(erreur.message, "refus"); }
  setTimeout(suivre, 2000);
}
addEventListener("resize", () => { if (vague) barres(); });
requestAnimationFrame(dessiner); suivre();
</script>
</body>
</html>
"""


def principal(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Observatoire Venture 100 EUR et cockpit GNJ Venture Arena.")
    analyseur.add_argument("--port", type=int, default=PORT)
    analyseur.add_argument("--dossier", default=None, help="dossier de l'état")
    geste = analyseur.add_mutually_exclusive_group()
    geste.add_argument("--telemetrie", action="store_true", help="affiche le résumé destiné au Cockpit 8799")
    geste.add_argument("--exporter", action="store_true", help="écrit ce résumé à côté des exports du Cockpit 8799")
    geste.add_argument("--reinitialiser", action="store_true", help="archive l'état et repart de 100 EUR")
    options = analyseur.parse_args(arguments)
    try:
        observatoire = ObservatoireVenture100(options.dossier)
        if options.reinitialiser:
            print(f"Capital restant : {observatoire.reinitialiser_observatoire()['capital_restant']:.2f} EUR")
        elif options.telemetrie:
            print(json.dumps(observatoire.exporter_telemetrie_cockpit_unifie(), indent=1))
        elif options.exporter:
            if (cible := jumeau.dossier_export()) is None:
                raise ErreurObservatoire("coffre Cerveau2 introuvable : rien n'a été écrit")
            observatoire.exporter_telemetrie_cockpit_unifie(cible)
            print(f"Résumé écrit : {Path(cible) / NOM_RESUME}")
        else:
            with creer_serveur(observatoire, options.port) as serveur:
                print(f"GNJ Venture Arena : {serveur.url} (Ctrl+C pour arrêter)", flush=True)
                try:
                    serveur.serve_forever()
                except KeyboardInterrupt:
                    print("Cockpit arrêté.")
    except (ValueError, OSError) as erreur:
        analyseur.error(str(erreur))
    return 0


if __name__ == "__main__":
    raise SystemExit(principal())
