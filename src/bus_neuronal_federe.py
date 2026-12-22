"""Bus neuronal fédéré (v1.39, étape 50) : un journal d'événements signés relie les quatre dépôts de l'écosystème.

Lancer : python -m src.bus_neuronal_federe --verifier | --lire [ABONNE] | --relayer | --resume | --isoler

Portfolio-RAG-MCP, QuantLab-Simulateur, Revision-Master-CCA et Cerveau2 publient et consomment sur un même journal
local, `Bus-Neuronal/bus_federe.jsonl` du coffre Cerveau2 ($BUS_FEDERE_CHEMIN sinon ; coffre absent : repli isolé
dans `telemetrie/bus_federe/` du dépôt, hors Git). Bibliothèque standard seule, aucun réseau.

Quatre types d'événements, chacun sous contrat strict (champ inconnu, absent ou hors bornes : refus) :
- anticorps_immunitaire : un bug corrigé dans un dépôt ; routé vers les trois autres, que `immuniser` inscrit dans
                          leur registre immunitaire (v1.33).
- hypothese_certifiee   : formule prouvée par Z3 et de DSR >= 0,95 (v1.38), émise par Portfolio-RAG-MCP seul, routée
                          vers QuantLab-Simulateur et le Cockpit Matinal. `relayer_hypotheses` ne la tire que du
                          registre scellé, jamais d'une déclaration.
- telemetrie_finops     : tokens économisés sur une période et skills distillés, partagés avec les trois autres dépôts.
- alerte_sante_depot    : tests, preuves Z3 et dette technique d'un dépôt, vers le Cockpit Matinal (port 8799) ; le
                          niveau (vert, orange, rouge) est calculé par le bus, pas déclaré par l'émetteur.

Preuves. Chaque entrée est une ligne JSON canonique (clés triées, séparateurs compacts, UTF-8) qui porte :
- `precedent` : l'empreinte de l'entrée d'avant (64 zéros pour la première), d'où la chaîne ;
- `signature` : HMAC-SHA256 du contenu, sous une clé dérivée de la clé locale et du dépôt émetteur ;
- `empreinte` : SHA-256 de tout le reste, signature comprise.
La clé (32 octets) vit hors du coffre : $BUS_FEDERE_CLE (hexadécimal), sinon le fichier $BUS_FEDERE_CLE_CHEMIN ou
`~/.usine-gnj/bus_federe.cle`, créé à la première publication. Sans elle, un SHA-256 seul se recalcule : qui peut
écrire dans le coffre pourrait réécrire toute la chaîne. Un témoin de tête signé (`bus_federe.tete.json`) atteste
le nombre d'entrées, ce qui révèle une troncature de la fin du journal.
Limites : la clé est partagée, elle atteste « écrit par un détenteur de la clé locale » et non tel dépôt contre
les autres ; un retour simultané du journal et du témoin à un état antérieur cohérent n'est pas décelable ici.

Vérification stricte, à chaque lecture et avant chaque écriture, sur tout le journal : la première entrée altérée,
déplacée, rejouée, non canonique, mal signée ou mal chaînée est rejetée avec toutes celles qui la suivent. Lire
rend le préfixe vérifié et le diagnostic ; publier et consommer sont refusés (`ErreurIntegrite`) tant que la
rupture n'est pas isolée (`isoler_rupture`, geste humain : copie en quarantaine, journal ramené au préfixe sain).

Consommation : un curseur par abonné et par type (`curseurs/<abonné>.json`) ; un événement est livré une fois.
Si le journal a été raccourci sous un curseur (isolement), celui-ci repart de zéro : livraison au moins une fois,
les consommateurs dédoublonnent par `id` ou `reference`. Publication idempotente par (type, source, reference).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import sys
import time
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path

RACINE_PROJET = Path(__file__).resolve().parents[1]
if str(RACINE_PROJET) not in sys.path:  # lancement direct « python src/bus_neuronal_federe.py »
    sys.path.insert(0, str(RACINE_PROJET))

VERSION = "1.39"
SCHEMA = "usine-gnj/bus-federe/1"
SCHEMA_RESUME = "usine-gnj/bus-federe-resume/1"
DEPOTS = ("Portfolio-RAG-MCP", "QuantLab-Simulateur", "Revision-Master-CCA", "Cerveau2")
DEPOT_LOCAL = "Portfolio-RAG-MCP"
COCKPIT = "Cockpit-Matinal"
PORT_COCKPIT = 8799
ABONNES = (*DEPOTS, COCKPIT)
TYPES = ("anticorps_immunitaire", "hypothese_certifiee", "telemetrie_finops", "alerte_sante_depot")
EMETTEURS = {"hypothese_certifiee": (DEPOT_LOCAL,)}  # la synthèse neuro-symbolique vit dans ce dépôt
REFERENCES = {"anticorps_immunitaire": "id", "hypothese_certifiee": "nom"}  # clé d'idempotence par défaut
NIVEAUX = ("vert", "orange", "rouge")
SEUIL_DSR = 0.95
SEUIL_IMMUNITE = 95
GENESE = "0" * 64
MAX_CHARGE_OCTETS = 16_384
MAX_SKILLS = 50
LIMITE_DEFAUT = 20
LIMITE_MAX = 200
DELAI_VERROU_S = 5.0
VERROU_PERIME_S = 30.0
VARIABLE_BUS = "BUS_FEDERE_CHEMIN"
VARIABLE_CLE = "BUS_FEDERE_CLE"
VARIABLE_CLE_CHEMIN = "BUS_FEDERE_CLE_CHEMIN"
DOSSIER_COFFRE = "Bus-Neuronal"
DOSSIER_QUARANTAINE = "quarantaine"
DOSSIER_CURSEURS = "curseurs"
NOM_JOURNAL = "bus_federe.jsonl"
NOM_TETE = "bus_federe.tete.json"
NOM_VERROU = "bus_federe.verrou"
NOM_RESUME = "bus_federe_resume.json"
CHAMPS = ("charge", "destinataires", "empreinte", "horodatage", "id", "precedent", "reference", "schema", "seq",
          "signature", "source", "type")  # triés : l'ordre du JSON canonique
_RE_ANTICORPS = re.compile(r"AC-[0-9a-f]{8}")
_RE_HYPOTHESE = re.compile(r"hyp_[0-9a-f]{12}")
_RE_SHA256 = re.compile(r"[0-9a-f]{64}")


class ErreurBus(ValueError):
    """Événement, demande ou clé refusés."""


class ErreurIntegrite(ErreurBus):
    """Journal altéré, tronqué ou réécrit : ni écriture ni consommation tant que la rupture n'est pas isolée."""

    def __init__(self, integrite: dict):
        self.integrite = integrite
        rupture = integrite["rupture"]
        super().__init__(f"bus rejeté à la ligne {rupture['ligne']} : {rupture['motif']}")


# ------------------------------------------------------------------------------------------ outils communs

def _maintenant() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _canonique(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _sha256(donnees: bytes) -> str:
    return hashlib.sha256(donnees).hexdigest()


def _egal(recu, attendu: str) -> bool:
    return isinstance(recu, str) and hmac.compare_digest(recu.encode("utf-8", "replace"), attendu.encode("utf-8"))


def _signer(cle: bytes, role: str, objet) -> str:
    """HMAC-SHA256 sous une clé dérivée du rôle (dépôt émetteur, ou « tete » pour le témoin)."""
    derivee = hmac.new(cle, f"{SCHEMA}|{role}".encode(), hashlib.sha256).digest()
    return hmac.new(derivee, _canonique(objet), hashlib.sha256).hexdigest()


def _corps(entree: dict) -> dict:
    return {c: v for c, v in entree.items() if c not in ("signature", "empreinte")}


def _empreinte(entree: dict) -> str:
    return _sha256(_canonique({c: v for c, v in entree.items() if c != "empreinte"}))


def _ecrire_atomique(chemin: Path, donnees: bytes) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    temporaire = chemin.with_name(f"{chemin.name}.{os.getpid()}.tmp")
    temporaire.write_bytes(donnees)
    os.replace(temporaire, chemin)


def dossier_bus() -> Path:
    """$BUS_FEDERE_CHEMIN, sinon `Bus-Neuronal/` du coffre Cerveau2, sinon repli local hors Git."""
    explicite = os.environ.get(VARIABLE_BUS)
    if explicite:
        return Path(explicite)
    coffre = Path(os.environ.get("CERVEAU2_CHEMIN") or RACINE_PROJET.parent / "Cerveau2")
    return coffre / DOSSIER_COFFRE if coffre.is_dir() else RACINE_PROJET / "telemetrie" / "bus_federe"


def chemin_cle() -> Path:
    return Path(os.environ.get(VARIABLE_CLE_CHEMIN) or Path.home() / ".usine-gnj" / "bus_federe.cle")


def charger_cle(creer: bool = False) -> bytes | None:
    """Clé locale du bus ; None si elle n'existe pas (elle n'est créée que sur demande, à la première publication)."""
    brut = os.environ.get(VARIABLE_CLE)
    if not brut:
        chemin = chemin_cle()
        try:
            brut = chemin.read_text(encoding="ascii")
        except FileNotFoundError:
            if not creer:
                return None
            brut = secrets.token_hex(32)
            chemin.parent.mkdir(parents=True, exist_ok=True)
            with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as f:
                f.write(brut + "\n")
        except (OSError, ValueError) as exc:
            raise ErreurBus(f"clé du bus illisible ({type(exc).__name__})") from exc
    try:
        cle = bytes.fromhex(brut.strip())
    except ValueError:
        raise ErreurBus("clé du bus illisible : hexadécimal attendu") from None
    if len(cle) < 32:
        raise ErreurBus("clé du bus trop courte : 32 octets au moins")
    return cle


def _compter_secrets(texte: str) -> dict:
    try:
        import securite
    except ImportError:
        return {}
    return securite.masquer_secrets(texte)[1]


# ------------------------------------------------------------------------------------------------ contrats

def _champs(charge: dict, requis: tuple, optionnels: tuple = ()) -> None:
    manquants = [c for c in requis if c not in charge]
    inconnus = sorted(str(c) for c in charge if c not in requis and c not in optionnels)
    if manquants:
        raise ErreurBus(f"charge : champ requis absent ({', '.join(manquants)})")
    if inconnus:
        raise ErreurBus(f"charge : champ inconnu ({', '.join(inconnus)})")


def _texte(valeur, nom: str, maxi: int = 300, vide: bool = False) -> str:
    if not isinstance(valeur, str) or len(valeur) > maxi or not (vide or valeur.strip()):
        raise ErreurBus(f"charge.{nom} : texte{'' if vide else ' non vide'} de {maxi} caractères au plus")
    return valeur.strip()


def _entier(valeur, nom: str, mini: int = 0, maxi: int = 10 ** 12) -> int:
    if type(valeur) is not int or not mini <= valeur <= maxi:
        raise ErreurBus(f"charge.{nom} : entier entre {mini} et {maxi}")
    return valeur


def _reel(valeur, nom: str, mini: float, maxi: float) -> float:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not math.isfinite(valeur) \
            or not mini <= valeur <= maxi:
        raise ErreurBus(f"charge.{nom} : nombre entre {mini} et {maxi}")
    return float(valeur)


def _compteurs(valeur, nom: str, requis: tuple, optionnels: tuple = ()) -> dict:
    if not isinstance(valeur, dict):
        raise ErreurBus(f"charge.{nom} : objet attendu ({', '.join(requis + optionnels)})")
    _champs(valeur, requis, optionnels)
    return {c: _entier(valeur.get(c, 0), f"{nom}.{c}", 0, 10 ** 9) for c in requis + optionnels}


def _charge_anticorps(charge: dict) -> dict:
    if "id" not in charge:  # bug décrit sans identifiant : l'anticorps est forgé comme le ferait le dépôt (v1.33)
        _champs(charge, ("zone_code", "symptome"), ("cause_racine", "regle_or", "test_associe"))
        from src.systeme_immunitaire import forger_anticorps
        try:
            charge = forger_anticorps(charge["zone_code"], charge["symptome"], charge.get("cause_racine", ""),
                                      charge.get("regle_or", ""), charge.get("test_associe", "")).en_dict()
        except (ValueError, TypeError, AttributeError) as exc:
            raise ErreurBus(f"anticorps refusé : {exc}") from exc
    _champs(charge, ("id", "zone_code", "symptome", "regle_or"), ("cause_racine", "test_associe", "occurrences", "vu"))
    if not isinstance(charge["id"], str) or not _RE_ANTICORPS.fullmatch(charge["id"]):
        raise ErreurBus("charge.id : identifiant d'anticorps attendu (AC- suivi de 8 chiffres hexadécimaux)")
    vu = charge.get("vu") or date.today().isoformat()
    try:
        date.fromisoformat(vu)
    except (TypeError, ValueError):
        raise ErreurBus("charge.vu : date AAAA-MM-JJ attendue") from None
    return {"id": charge["id"], "zone_code": _texte(charge["zone_code"], "zone_code", 200),
            "symptome": _texte(charge["symptome"], "symptome"),
            "cause_racine": _texte(charge.get("cause_racine", ""), "cause_racine", vide=True),
            "regle_or": _texte(charge["regle_or"], "regle_or"),
            "test_associe": _texte(charge.get("test_associe", ""), "test_associe", 200, vide=True),
            "occurrences": _entier(charge.get("occurrences", 1), "occurrences", 1, 10 ** 6), "vu": vu}


def _charge_hypothese(charge: dict) -> dict:
    _champs(charge, ("formule", "preuve", "dsr"),
            ("nom", "formule_sha256", "immunite", "sharpe", "observations", "essais", "origine", "code_sha256"))
    formule = _texte(charge["formule"], "formule", 600)
    empreinte = _sha256(formule.encode("utf-8", "replace"))
    if charge.get("formule_sha256", empreinte) != empreinte:
        raise ErreurBus("charge.formule_sha256 : ne correspond pas à la formule")
    nom = f"hyp_{empreinte[:12]}"  # même dérivation que le registre des hypothèses (v1.38)
    if charge.get("nom", nom) != nom:
        raise ErreurBus(f"charge.nom : ne correspond pas à la formule ({nom} attendu)")
    if charge["preuve"] != "PROUVE":
        raise ErreurBus("hypothèse refusée : preuve Z3 absente (preuve = PROUVE attendu)")
    dsr = _reel(charge["dsr"], "dsr", 0.0, 1.0)
    if dsr < SEUIL_DSR:
        raise ErreurBus(f"hypothèse refusée : DSR {dsr:.4f} sous le seuil de {SEUIL_DSR}")
    sortie = {"nom": nom, "formule": formule, "formule_sha256": empreinte, "preuve": "PROUVE", "dsr": dsr}
    if "immunite" in charge:
        sortie["immunite"] = _entier(charge["immunite"], "immunite", 0, 100)
        if sortie["immunite"] < SEUIL_IMMUNITE:
            raise ErreurBus(f"hypothèse refusée : immunité {sortie['immunite']}/100 sous le seuil de {SEUIL_IMMUNITE}")
    if "sharpe" in charge:
        sortie["sharpe"] = _reel(charge["sharpe"], "sharpe", -1e6, 1e6)
    for champ in ("observations", "essais"):
        if champ in charge:
            sortie[champ] = _entier(charge[champ], champ, 0, 10 ** 9)
    if "origine" in charge:
        sortie["origine"] = _texte(charge["origine"], "origine", 40)
    if "code_sha256" in charge:
        if not isinstance(charge["code_sha256"], str) or not _RE_SHA256.fullmatch(charge["code_sha256"]):
            raise ErreurBus("charge.code_sha256 : SHA-256 hexadécimal attendu")
        sortie["code_sha256"] = charge["code_sha256"]
    return sortie


def _charge_telemetrie(charge: dict) -> dict:
    _champs(charge, ("tokens_economises",), ("skills_distilles", "cout_evite_usd", "appels", "periode"))
    skills = charge.get("skills_distilles", [])
    if not isinstance(skills, (list, tuple)) or len(skills) > MAX_SKILLS:
        raise ErreurBus(f"charge.skills_distilles : liste de {MAX_SKILLS} noms au plus")
    sortie = {"tokens_economises": _entier(charge["tokens_economises"], "tokens_economises"),
              "skills_distilles": sorted({_texte(s, "skills_distilles", 80) for s in skills})}
    if "cout_evite_usd" in charge:
        sortie["cout_evite_usd"] = _reel(charge["cout_evite_usd"], "cout_evite_usd", 0.0, 1e9)
    if "appels" in charge:
        sortie["appels"] = _entier(charge["appels"], "appels")
    if "periode" in charge:
        sortie["periode"] = _texte(charge["periode"], "periode", 40)
    return sortie


def _charge_alerte(charge: dict) -> dict:
    _champs(charge, ("tests",), ("preuves_z3", "dette_technique", "detail"))
    tests = _compteurs(charge["tests"], "tests", ("passes", "echecs"), ("ignores",))
    preuves = _compteurs(charge.get("preuves_z3", {}), "preuves_z3", (), ("prouvees", "refutees"))
    dette = _compteurs(charge.get("dette_technique", {}), "dette_technique", (),
                       ("code_mort", "blocs_longs", "critiques"))
    if tests["echecs"] or preuves["refutees"] or dette["critiques"]:
        niveau = "rouge"
    else:
        niveau = "orange" if dette["code_mort"] or dette["blocs_longs"] else "vert"
    sortie = {"niveau": niveau, "tests": tests, "preuves_z3": preuves, "dette_technique": dette}
    if "detail" in charge:
        sortie["detail"] = _texte(charge["detail"], "detail", 300)
    return sortie


CONTRATS = {"anticorps_immunitaire": _charge_anticorps, "hypothese_certifiee": _charge_hypothese,
            "telemetrie_finops": _charge_telemetrie, "alerte_sante_depot": _charge_alerte}


def destinataires_par_defaut(type_evenement: str, source: str) -> tuple:
    if type_evenement == "hypothese_certifiee":
        return ("QuantLab-Simulateur", COCKPIT)
    if type_evenement == "alerte_sante_depot":
        return (COCKPIT,)
    return tuple(d for d in DEPOTS if d != source)  # anticorps et télémétrie : les trois autres dépôts


def _liste_de(valeurs, permis: tuple, nom: str) -> tuple:
    if isinstance(valeurs, str):
        valeurs = [valeurs]
    if not isinstance(valeurs, (list, tuple)) or not valeurs or not all(isinstance(v, str) for v in valeurs):
        raise ErreurBus(f"{nom} : liste non vide parmi {', '.join(permis)}")
    inconnus = [v for v in valeurs if v not in permis]
    if inconnus:
        raise ErreurBus(f"{nom} inconnu : {', '.join(inconnus)} (attendu : {', '.join(permis)})")
    return tuple(p for p in permis if p in valeurs)


def _abonne(abonne) -> str:
    if not isinstance(abonne, str) or abonne not in ABONNES:
        raise ErreurBus(f"abonné inconnu : {abonne!r} (attendu : {', '.join(ABONNES)})")
    return abonne


def _limite(limite) -> int:
    if type(limite) is not int or not 1 <= limite <= LIMITE_MAX:
        raise ErreurBus(f"limite : entre 1 et {LIMITE_MAX}")
    return limite


def preparer(type_evenement: str, charge: dict, source: str = DEPOT_LOCAL, destinataires=None,
             reference: str | None = None) -> dict:
    """Valide un événement avant publication et rend son contenu normalisé ; `ErreurBus` sinon."""
    if not isinstance(type_evenement, str) or type_evenement not in TYPES:
        raise ErreurBus(f"type inconnu : {type_evenement!r} (attendu : {', '.join(TYPES)})")
    if not isinstance(source, str) or source not in DEPOTS:
        raise ErreurBus(f"source inconnue : {source!r} (attendu : {', '.join(DEPOTS)})")
    if source not in EMETTEURS.get(type_evenement, DEPOTS):
        raise ErreurBus(f"{type_evenement} : émis par {', '.join(EMETTEURS[type_evenement])} seulement")
    if not isinstance(charge, dict):
        raise ErreurBus("charge : objet JSON attendu")
    charge = CONTRATS[type_evenement](charge)
    if destinataires is None:
        destinataires = destinataires_par_defaut(type_evenement, source)
    else:
        destinataires = _liste_de(destinataires, ABONNES, "destinataire")
        if source in destinataires:
            raise ErreurBus("destinataires : un dépôt ne s'adresse pas à lui-même")
    if reference is None:
        reference = charge.get(REFERENCES.get(type_evenement, ""), "")
    if not isinstance(reference, str) or len(reference) > 120:
        raise ErreurBus("reference : texte de 120 caractères au plus")
    try:
        canonique = _canonique(charge)
    except (TypeError, ValueError) as exc:
        raise ErreurBus(f"charge non sérialisable ({type(exc).__name__})") from exc
    if len(canonique) > MAX_CHARGE_OCTETS:
        raise ErreurBus(f"charge trop lourde : {len(canonique)} octets, {MAX_CHARGE_OCTETS} au plus")
    trouves = _compter_secrets(canonique.decode("utf-8"))
    if trouves:
        raise ErreurBus(f"charge refusée : secret détecté ({', '.join(sorted(trouves))})")
    return {"type": type_evenement, "source": source, "destinataires": list(destinataires),
            "reference": reference.strip(), "charge": charge}


# ----------------------------------------------------------------------------------------------- le bus

def _controler(ligne: bytes, numero: int, precedent: str, cle: bytes | None) -> tuple:
    """(entrée, None) si la ligne `numero` est intacte et prolonge la chaîne, (None, motif) sinon."""
    try:
        entree = json.loads(ligne.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, "ligne illisible (JSON ou UTF-8 invalide)"
    if not isinstance(entree, dict) or tuple(sorted(entree)) != CHAMPS:
        return None, "champs manquants ou inattendus"
    try:
        if _canonique(entree) != ligne:
            return None, "forme non canonique : ligne retouchée"
    except (TypeError, ValueError):
        return None, "forme non canonique : ligne retouchée"
    destinataires = entree["destinataires"]
    if (entree["schema"] != SCHEMA or entree["type"] not in TYPES or entree["source"] not in DEPOTS
            or not isinstance(entree["charge"], dict) or not isinstance(destinataires, list) or not destinataires
            or any(d not in ABONNES for d in destinataires)
            or not all(isinstance(entree[c], str) for c in ("id", "horodatage", "reference"))):
        return None, "enveloppe invalide (schéma, type, source ou destinataires)"
    if type(entree["seq"]) is not int or entree["seq"] != numero:
        return None, f"séquence rompue : entrée {entree['seq']!r} trouvée à la ligne {numero}"
    if not _egal(entree["precedent"], precedent):
        return None, "chaîne SHA-256 rompue : le maillon précédent ne correspond pas"
    if not _egal(entree["empreinte"], _empreinte(entree)):
        return None, "empreinte SHA-256 fausse : contenu altéré"
    if cle is None:
        return None, "signature invérifiable : clé locale du bus absente"
    if not _egal(entree["signature"], _signer(cle, entree["source"], _corps(entree))):
        return None, "signature invalide : entrée forgée ou écrite sous une autre clé"
    return entree, None


def _integrite(entrees: list, lignes: int, rupture: dict | None) -> dict:
    return {"valide": rupture is None, "entrees": len(entrees), "rejetees": max(0, lignes - len(entrees)),
            "tete": entrees[-1]["empreinte"] if entrees else GENESE, "rupture": rupture}


class Bus:
    """Journal chaîné, témoin de tête, verrou et curseurs d'un dossier."""

    def __init__(self, dossier=None):
        self.dossier = Path(dossier) if dossier else dossier_bus()

    @property
    def journal(self) -> Path:
        return self.dossier / NOM_JOURNAL

    @property
    def tete(self) -> Path:
        return self.dossier / NOM_TETE

    @contextmanager
    def _verrouiller(self):
        """Un seul écrivain ou lecteur à la fois, entre processus ; un verrou abandonné est repris après 30 s."""
        self.dossier.mkdir(parents=True, exist_ok=True)
        verrou, echeance = self.dossier / NOM_VERROU, time.monotonic() + DELAI_VERROU_S
        while True:
            try:
                os.close(os.open(verrou, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
                break
            except (FileExistsError, PermissionError):
                try:
                    if time.time() - verrou.stat().st_mtime > VERROU_PERIME_S:
                        verrou.unlink()
                        continue
                except OSError:
                    pass  # relâché entre-temps : nouvel essai
                if time.monotonic() > echeance:
                    raise ErreurBus(f"bus occupé : verrou tenu depuis plus de {DELAI_VERROU_S:g} s") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            try:
                verrou.unlink()
            except OSError:
                pass

    def _lire_chaine(self, cle: bytes | None = None) -> tuple:
        """(entrées vérifiées, intégrité) : contrôle tout le journal, s'arrête à la première rupture."""
        try:
            brut = self.journal.read_bytes()
        except FileNotFoundError:
            brut = b""
        except OSError as exc:
            raise ErreurBus(f"journal du bus illisible ({type(exc).__name__})") from exc
        lignes = brut.split(b"\n")
        inachevee = lignes.pop() != b""  # le journal finit par un saut de ligne, sinon la dernière est tronquée
        cle = cle or charger_cle()
        entrees, precedent, rupture = [], GENESE, None
        for numero, ligne in enumerate(lignes, 1):
            entree, motif = _controler(ligne, numero, precedent, cle)
            if motif:
                rupture = {"ligne": numero, "motif": motif}
                break
            entrees.append(entree)
            precedent = entree["empreinte"]
        if rupture is None and inachevee:
            rupture = {"ligne": len(lignes) + 1, "motif": "ligne inachevée : écriture interrompue ou journal tronqué"}
        if rupture is None:
            motif = self._controler_tete(entrees, cle)
            if motif:
                rupture = {"ligne": len(entrees) + 1, "motif": motif}
        return entrees, _integrite(entrees, len(lignes) + inachevee, rupture)

    def _controler_tete(self, entrees: list, cle: bytes | None) -> str | None:
        try:
            temoin = json.loads(self.tete.read_text(encoding="utf-8"))
            seq, empreinte, signature = temoin["seq"], temoin["empreinte"], temoin["signature"]
        except FileNotFoundError:
            return "témoin de tête absent : journal tronqué ou témoin supprimé" if entrees else None
        except (OSError, ValueError, KeyError, TypeError):
            return "témoin de tête illisible"
        if type(seq) is not int or seq < 1 or not isinstance(empreinte, str):
            return "témoin de tête illisible"
        if cle is None:
            return "témoin de tête invérifiable : clé locale du bus absente"
        if not _egal(signature, _signer(cle, "tete", {"seq": seq, "empreinte": empreinte})):
            return "témoin de tête falsifié : signature invalide"
        if seq > len(entrees):
            return f"journal tronqué : le témoin de tête atteste {seq} entrée(s), {len(entrees)} présente(s)"
        if entrees[seq - 1]["empreinte"] != empreinte:
            return f"journal réécrit : le témoin de tête ne reconnaît pas l'entrée {seq}"
        return None  # un témoin en retard (arrêt entre l'ajout et son écriture) reste couvert par les signatures

    def _ecrire_tete(self, seq: int, empreinte: str, cle: bytes) -> None:
        temoin = {"schema": SCHEMA, "seq": seq, "empreinte": empreinte,
                  "signature": _signer(cle, "tete", {"seq": seq, "empreinte": empreinte})}
        _ecrire_atomique(self.tete, _canonique(temoin) + b"\n")

    def _entame(self) -> bool:
        try:
            return self.tete.exists() or self.journal.stat().st_size > 0
        except OSError:
            return False

    def etat(self) -> tuple:
        """(entrées vérifiées, intégrité), sans rien créer si le bus n'existe pas encore."""
        if not self.dossier.is_dir():
            return [], _integrite([], 0, None)
        with self._verrouiller():
            return self._lire_chaine()

    def verifier(self) -> dict:
        return self.etat()[1]

    # ------------------------------------------------------------------------------------ publication

    def publier_lot(self, lot) -> list:
        """Publie des événements `{type_evenement, charge, source, destinataires, reference}` sous un seul verrou et
        une seule vérification. Rend les entrées, `deja_publie` vrai pour celles que le journal portait déjà."""
        prepares = [preparer(**evenement) for evenement in lot]
        if not prepares:
            return []
        with self._verrouiller():
            cle = charger_cle(creer=not self._entame())  # jamais de clé neuve à côté d'un journal existant
            entrees, integrite = self._lire_chaine(cle)
            if not integrite["valide"]:
                raise ErreurIntegrite(integrite)
            connus = {(e["type"], e["source"], e["reference"]): e for e in entrees if e["reference"]}
            resultats, lignes, precedent, seq = [], [], integrite["tete"], len(entrees)
            for prepare in prepares:
                repere = (prepare["type"], prepare["source"], prepare["reference"])
                if prepare["reference"] and repere in connus:
                    resultats.append({**connus[repere], "deja_publie": True})
                    continue
                seq += 1
                corps = {"schema": SCHEMA, "seq": seq, "horodatage": _maintenant(), **prepare, "precedent": precedent}
                corps["id"] = f"EV-{_sha256(_canonique(corps))[:12]}"
                entree = {**corps, "signature": _signer(cle, prepare["source"], corps)}
                entree["empreinte"] = precedent = _empreinte(entree)
                lignes.append(_canonique(entree) + b"\n")
                connus[repere] = entree
                resultats.append({**entree, "deja_publie": False})
            if lignes:
                self._ajouter(b"".join(lignes))
                self._ecrire_tete(seq, precedent, cle)
        return resultats

    def publier(self, type_evenement: str, charge: dict, source: str = DEPOT_LOCAL, destinataires=None,
                reference: str | None = None) -> dict:
        return self.publier_lot([{"type_evenement": type_evenement, "charge": charge, "source": source,
                                  "destinataires": destinataires, "reference": reference}])[0]

    def _ajouter(self, bloc: bytes) -> None:
        descripteur = os.open(self.journal, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            while bloc:
                bloc = bloc[os.write(descripteur, bloc):]
            os.fsync(descripteur)
        finally:
            os.close(descripteur)

    # ---------------------------------------------------------------------------- lecture, consommation

    def lire(self, abonne: str | None = None, types=None, depuis: int = 0, limite: int = LIMITE_DEFAUT) -> dict:
        """Lecture sans effet : le préfixe vérifié, filtré ; `integrite` dit si des entrées ont été rejetées."""
        abonne = _abonne(abonne) if abonne is not None else None
        types, limite = (TYPES if types is None else _liste_de(types, TYPES, "type")), _limite(limite)
        if type(depuis) is not int or depuis < 0:
            raise ErreurBus("depuis : numéro de séquence positif ou nul")
        entrees, integrite = self.etat()
        retenus = [e for e in entrees if e["seq"] > depuis and e["type"] in types
                   and (abonne is None or abonne in e["destinataires"])]
        return {"evenements": retenus[:limite], "restants": max(0, len(retenus) - limite), "integrite": integrite}

    def consommer(self, abonne: str, types=None, limite: int = LIMITE_DEFAUT) -> dict:
        """Livre à `abonne` les événements qui lui sont adressés et qu'il n'a pas encore reçus, puis avance ses
        curseurs. Refusé (`ErreurIntegrite`) si le journal n'est pas intact."""
        abonne, limite = _abonne(abonne), _limite(limite)
        types = TYPES if types is None else _liste_de(types, TYPES, "type")
        with self._verrouiller():
            entrees, integrite = self._lire_chaine()
            if not integrite["valide"]:
                raise ErreurIntegrite(integrite)
            curseurs, reinitialise = self._lire_curseurs(abonne, entrees)
            attendus = [e for e in entrees if e["type"] in types and abonne in e["destinataires"]
                        and e["seq"] > curseurs.get(e["type"], 0)]
            livres = attendus[:limite]
            arret = attendus[limite]["seq"] - 1 if len(attendus) > limite else len(entrees)
            for type_evenement in types:
                curseurs[type_evenement] = max(curseurs.get(type_evenement, 0), arret)
            ancre = max(curseurs.values())
            _ecrire_atomique(self.dossier / DOSSIER_CURSEURS / f"{abonne}.json", _canonique({
                "abonne": abonne, "types": curseurs,
                "ancre": {"seq": ancre, "empreinte": entrees[ancre - 1]["empreinte"] if ancre else GENESE}}) + b"\n")
        return {"abonne": abonne, "evenements": livres, "restants": len(attendus) - len(livres),
                "curseurs": curseurs, "curseur_reinitialise": reinitialise, "integrite": integrite}

    def _lire_curseurs(self, abonne: str, entrees: list) -> tuple:
        """({type: dernière séquence livrée}, réinitialisé) ; repart de zéro si le journal a changé sous l'ancre."""
        try:
            etat = json.loads((self.dossier / DOSSIER_CURSEURS / f"{abonne}.json").read_text(encoding="utf-8"))
            curseurs, seq, empreinte = etat["types"], etat["ancre"]["seq"], etat["ancre"]["empreinte"]
            if type(seq) is not int or seq < 0 or not isinstance(curseurs, dict) \
                    or any(t not in TYPES or type(v) is not int or not 0 <= v <= seq for t, v in curseurs.items()):
                raise ValueError("curseur incohérent")
        except FileNotFoundError:
            return {}, False
        except (OSError, ValueError, KeyError, TypeError):
            return {}, True
        if seq > len(entrees) or (entrees[seq - 1]["empreinte"] if seq else GENESE) != empreinte:
            return {}, True
        return dict(curseurs), False

    # ------------------------------------------------------------------------------------- isolement

    def isoler_rupture(self) -> dict:
        """Geste humain après une rupture : copie le journal fautif en quarantaine, puis le ramène au préfixe
        vérifié et resigne le témoin de tête. Sans effet sur un journal intact."""
        with self._verrouiller():
            entrees, integrite = self._lire_chaine()
            if integrite["valide"]:
                return {"isole": False, "conservees": len(entrees), "ecartees": 0, "copie": None, "rupture": None}
            horodatage = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
            copie = self.dossier / DOSSIER_QUARANTAINE / f"bus_federe-{horodatage}.jsonl"
            copie.parent.mkdir(parents=True, exist_ok=True)
            if self.journal.exists():
                shutil.copyfile(self.journal, copie)
            if self.tete.exists():
                shutil.copyfile(self.tete, copie.with_suffix(".tete.json"))
            _ecrire_atomique(self.journal, b"".join(_canonique(e) + b"\n" for e in entrees))
            if entrees:
                self._ecrire_tete(len(entrees), entrees[-1]["empreinte"], charger_cle())
            else:
                self.tete.unlink(missing_ok=True)
        return {"isole": True, "conservees": len(entrees), "ecartees": integrite["rejetees"], "copie": str(copie),
                "rupture": integrite["rupture"]}


def _bus(bus) -> Bus:
    return bus if isinstance(bus, Bus) else Bus(bus)


# ------------------------------------------------------------------------------------------------- relais

def relayer_anticorps(source: str = DEPOT_LOCAL, registre=None, bus=None) -> dict:
    """Publie les anticorps du registre immunitaire de `source` que le bus ne porte pas encore."""
    from src.systeme_immunitaire import RegistreImmunitaire
    registre = registre if isinstance(registre, RegistreImmunitaire) else RegistreImmunitaire(registre)
    lot, refuses = [], []
    for anticorps in registre.charger():
        evenement = {"type_evenement": "anticorps_immunitaire", "charge": anticorps.en_dict(), "source": source}
        try:
            preparer(**evenement)
        except ErreurBus as exc:
            refuses.append({"id": anticorps.id, "motif": str(exc)})
        else:
            lot.append(evenement)
    return {"evenements": _bus(bus).publier_lot(lot), "refuses": refuses}


def immuniser(depot: str, registre=None, bus=None) -> dict:
    """Consomme les anticorps adressés à `depot` et les inscrit dans son registre immunitaire : un bug corrigé
    ailleurs y est désormais rappelé avant toute modification de la zone. Un anticorps déjà connu n'est pas
    recompté."""
    from src.systeme_immunitaire import Anticorps, RegistreImmunitaire
    registre = registre if isinstance(registre, RegistreImmunitaire) else RegistreImmunitaire(registre)
    bus, acquis, connus, ecartes = _bus(bus), [], [], []
    while True:
        lot = bus.consommer(depot, types=("anticorps_immunitaire",), limite=LIMITE_MAX)
        for evenement in lot["evenements"]:
            charge = evenement["charge"]
            if registre.obtenir(charge["id"]):
                connus.append(charge["id"])
                continue
            try:
                registre.enregistrer(Anticorps(**charge))
            except (ValueError, TypeError) as exc:
                ecartes.append({"id": charge["id"], "motif": str(exc)})
            else:
                acquis.append({"id": charge["id"], "source": evenement["source"], "evenement": evenement["id"]})
        if not lot["restants"]:
            break
    return {"depot": depot, "acquis": acquis, "deja_connus": connus, "ecartes": ecartes,
            "registre": str(registre.dossier)}


def relayer_hypotheses(noms=None, registre=None, bus=None) -> dict:
    """Publie vers QuantLab-Simulateur et le Cockpit les hypothèses du registre certifié (Z3 prouvé, DSR >= 0,95,
    Jumeau >= 95/100) que le bus ne porte pas encore. La preuve vient du registre scellé, revérifié d'abord : un
    registre altéré ne relaie rien. `noms` restreint l'envoi."""
    if not hasattr(registre, "certifiees"):
        from src import synthese_neuro_symbolique as synthese
        registre = synthese.Registre(registre)
    controle = registre.verifier()
    if not controle.get("ok"):
        raise ErreurBus(f"registre des hypothèses altéré ({len(controle.get('alterees', []))} fichier(s)) : "
                        "aucune hypothèse relayée")
    fiches = registre.certifiees()
    if noms is not None:
        absents = [str(n) for n in noms if n not in fiches]
        if absents:
            raise ErreurBus(f"hypothèse absente du registre certifié : {', '.join(absents)}")
        fiches = {n: fiches[n] for n in noms}
    lot, refusees = [], []
    for nom, fiche in fiches.items():
        try:
            stats = fiche["statistiques"]
            charge = {"nom": nom, "formule": fiche["formule"], "preuve": fiche["preuve"]["verdict"],
                      "dsr": stats["dsr"], "immunite": fiche["immunite"]["score"], "sharpe": stats["sharpe"],
                      "observations": stats["observations"], "essais": stats["essais"],
                      "origine": fiche["donnees"]["origine"], "code_sha256": fiche["code"]["sha256"]}
            preparer("hypothese_certifiee", charge)
        except (ErreurBus, KeyError, TypeError) as exc:
            refusees.append({"nom": nom, "motif": f"{type(exc).__name__} : {exc}"})
        else:
            lot.append({"type_evenement": "hypothese_certifiee", "charge": charge})
    return {"evenements": _bus(bus).publier_lot(lot), "refusees": refusees}


# ------------------------------------------------------------------------------------------------- cockpit

def composer_resume(bus=None) -> dict:
    """Résumé scellé (SHA-256 du JSON canonique privé de `signature`, comme les autres exports) pour le Cockpit
    Matinal : dernier état de santé de chaque dépôt, niveau du Cœur, compteurs par type, économies partagées."""
    from src import jumeau_adversaire_universel as jumeau
    entrees, integrite = _bus(bus).etat()
    par_type, sante, tokens, skills = dict.fromkeys(TYPES, 0), {}, 0, set()
    for entree in entrees:
        par_type[entree["type"]] += 1
        charge = entree["charge"]
        if entree["type"] == "alerte_sante_depot":
            sante[entree["source"]] = {**{c: charge[c] for c in ("niveau", "tests", "preuves_z3", "dette_technique")},
                                       "horodatage": entree["horodatage"], "evenement": entree["id"]}
        elif entree["type"] == "telemetrie_finops":
            tokens += charge["tokens_economises"]
            skills.update(charge["skills_distilles"])
    niveaux = [etat["niveau"] for etat in sante.values()]
    coeur = "rouge" if not integrite["valide"] else max(niveaux, key=NIVEAUX.index, default="inconnu")
    rupture = integrite["rupture"]
    kpis = [
        [str(len(entrees)), "Événements vérifiés", "chaîne SHA-256 et signatures HMAC recontrôlées à chaque lecture"],
        ["Intacte" if rupture is None else f"Rompue ligne {rupture['ligne']}", "Chaîne de preuves",
         f"tête {integrite['tete'][:12]}" if rupture is None else rupture["motif"]],
        [f"{len(sante)}/{len(DEPOTS)}", "Dépôts suivis",
         " · ".join(f"{niveaux.count(n)} {n}" for n in NIVEAUX) if niveaux else "aucune alerte de santé reçue"],
        [str(par_type["anticorps_immunitaire"]), "Anticorps propagés", "un bug corrigé protège les trois autres dépôts"],
        [str(par_type["hypothese_certifiee"]), "Hypothèses transmises", f"Z3 prouvé, DSR >= {SEUIL_DSR}"],
        [str(tokens), "Tokens économisés partagés", f"{len(skills)} skill(s) distillé(s)"]]
    return jumeau.sceller({
        "schema": SCHEMA_RESUME, "version": VERSION, "maj": entrees[-1]["horodatage"] if entrees else _maintenant(),
        "integrite": integrite, "evenements": len(entrees), "par_type": par_type, "depots": list(DEPOTS),
        "sante": sante, "finops": {"tokens_economises": tokens, "skills_distilles": sorted(skills)},
        "coeur": {"niveau": coeur, "port": PORT_COCKPIT, "depots": {d: sante.get(d, {}).get("niveau", "inconnu")
                                                                    for d in DEPOTS}},
        "cockpit": {"titre": "Bus neuronal fédéré", "kpis": kpis}})


def exporter_resume(resume: dict | None = None, dossier=None, bus=None) -> Path | None:
    """Écrit `bus_federe_resume.json` dans `dossier`, sinon à côté des exports que lit le Cockpit (Cerveau2,
    Systeme-Immunitaire/). None si le coffre n'existe pas."""
    from src import jumeau_adversaire_universel as jumeau
    cible = Path(dossier) if dossier else jumeau.dossier_export()
    if cible is None:
        return None
    resume = resume or composer_resume(bus)
    _ecrire_atomique(cible / NOM_RESUME, (json.dumps(resume, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    return cible / NOM_RESUME


# ----------------------------------------------------------------------------------------------------- CLI

def _court(evenement: dict) -> dict:
    return {c: evenement[c] for c in ("id", "seq", "type", "source", "destinataires", "reference", "horodatage",
                                      "charge", "empreinte")}


def main(argv=None) -> int:
    analyseur = argparse.ArgumentParser(description="Bus neuronal fédéré : vérifier, lire, relayer, résumer, isoler.")
    analyseur.add_argument("--dossier", help="dossier du bus (défaut : $BUS_FEDERE_CHEMIN, Cerveau2, repli local)")
    actions = analyseur.add_mutually_exclusive_group(required=True)
    actions.add_argument("--verifier", action="store_true", help="contrôle toute la chaîne ; code 1 si rompue")
    actions.add_argument("--lire", nargs="?", const="", metavar="ABONNE", help="événements vérifiés (d'un abonné)")
    actions.add_argument("--relayer", action="store_true", help="publie anticorps et hypothèses certifiées locaux")
    actions.add_argument("--resume", action="store_true", help="écrit le résumé scellé du Cockpit Matinal")
    actions.add_argument("--isoler", action="store_true", help="met la rupture en quarantaine (préfixe sain gardé)")
    options = analyseur.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    bus, code = Bus(options.dossier), 0
    try:
        if options.verifier:
            sortie = bus.verifier()
            code = 0 if sortie["valide"] else 1
        elif options.lire is not None:
            lot = bus.lire(options.lire or None, limite=LIMITE_MAX)
            sortie = {**lot, "evenements": [_court(e) for e in lot["evenements"]]}
        elif options.relayer:
            anticorps, hypotheses = relayer_anticorps(bus=bus), relayer_hypotheses(bus=bus)
            sortie = {"anticorps": sum(not e["deja_publie"] for e in anticorps["evenements"]),
                      "hypotheses": sum(not e["deja_publie"] for e in hypotheses["evenements"]),
                      "refuses": anticorps["refuses"] + hypotheses["refusees"],
                      "resume": str(exporter_resume(bus=bus) or "")}
        elif options.resume:
            sortie = {"resume": str(exporter_resume(bus=bus) or "")}
        else:
            sortie = bus.isoler_rupture()
    except ErreurBus as exc:
        print(f"[bus] {exc}", file=sys.stderr)
        return 2
    print(json.dumps(sortie, ensure_ascii=False, indent=1))
    return code


if __name__ == "__main__":
    sys.exit(main())
