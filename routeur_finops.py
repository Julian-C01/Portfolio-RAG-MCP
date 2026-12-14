"""Routeur FinOps « local d'abord » : cache exact, puis modèle local, puis cloud seulement s'il est
autorisé et que le pare-feu de sortie ne trouve ni secret, ni donnée personnelle, ni injection
(question, contexte, et contenu brut et nom de chaque fichier joint).

Variables (lues à chaque appel) : FINOPS_BUDGET_LOCAL (6000 jetons), TRACES_FINOPS_FICHIER
(logs/traces_finops.jsonl), CACHE_FINOPS_DB (logs/cache_finops.sqlite).
Les traces ne contiennent jamais le texte d'une question, d'un contexte ou d'une réponse."""
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from itertools import pairwise
from pathlib import Path

import cache_semantique
import securite
from compresseur_ast import compresser, estimer_jetons
from filet_securite_pytest import Verification

RACINE = Path(__file__).resolve().parent
BUDGET_LOCAL = 6000
_VECTEUR = [1.0]  # vecteur constant : la clé est exacte, aucun modèle d'embedding n'intervient
_verrou_traces = threading.Lock()


class Voie(str, Enum):
    CACHE = "cache"
    LOCAL = "local"
    CLOUD = "cloud"
    BLOQUE = "bloque"


@dataclass(frozen=True)
class Reponse:
    texte: str
    jetons_entree: int = 0
    jetons_sortie: int = 0


@dataclass(frozen=True)
class Demande:
    question: str
    fichiers: tuple[Path, ...] = ()
    cibles: tuple[str, ...] = ()
    tests: tuple[str, ...] = ()
    cloud_autorise: bool = False


@dataclass(frozen=True)
class Verdict:
    autorise: bool
    question_masquee: str
    alertes: tuple[str, ...]


@dataclass(frozen=True)
class Decision:
    voie: Voie
    motif: str
    contexte: str
    jetons_estimes: int
    alertes: tuple[str, ...]


@dataclass(frozen=True)
class Resultat:
    decision: Decision
    texte: str
    jetons_entree: int
    jetons_sortie: int
    verification: object | None


def controler_sortie_cloud(question: str, contexte: str) -> Verdict:
    """Pare-feu de sortie. La PII de la question est masquée ; celle du contexte bloque, comme tout
    secret ou toute injection. Ne voit que ce contexte : les fichiers bruts sont contrôlés par
    decider() et executer()."""
    secrets = securite.additionner(securite.detecter_secrets(question), securite.detecter_secrets(contexte))
    question_masquee, pii_question = securite.masquer_pii(question)
    pii_contexte = securite.masquer_pii(contexte)[1]
    injection = securite.detecter_injection(question)
    alertes = [f"secret:{t}" for t in secrets]
    alertes += [f"pii:{t}:contexte" for t in pii_contexte]
    alertes += [f"pii:{t}:question_masquee" for t in pii_question]
    if injection.suspect:
        alertes.append(f"injection:{','.join(injection.categories)}")
    # Un fichier à la fois : des indices faibles de fichiers différents ne s'additionnent pas.
    analyses = (securite.detecter_injection(partie) for partie in re.split(r"\n\n(?=### )", contexte))
    injectees = [c for a in analyses if a.suspect for c in a.categories]
    if injectees:
        alertes.append(f"injection:{','.join(dict.fromkeys(injectees))}:contexte")
    autorise = not secrets and not pii_contexte and not injection.suspect and not injectees
    return Verdict(autorise, question_masquee, tuple(alertes))


def _alertes_fichiers(fichiers):
    """Contenu BRUT (la compression peut masquer une charge) et nom de chaque fichier joint. Les
    alertes désignent le fichier par son rang : ni son nom ni son texte n'entrent dans les traces."""
    alertes = []
    for rang, (nom, texte) in enumerate(fichiers, 1):
        lieu = f"fichier{rang}"
        if "\x00" in texte:  # binaire ou UTF-16 : illisible pour les détecteurs
            alertes.append(f"illisible:{lieu}")
        # « ignore_les_instructions.txt » : les séparateurs d'un nom valent des espaces.
        for quoi, valeur in ((lieu, texte), (f"{lieu}:nom", nom), (f"{lieu}:nom", re.sub(r"[_\-.]+", " ", nom))):
            alertes += [f"secret:{t}:{quoi}" for t in securite.detecter_secrets(valeur)]
            alertes += [f"pii:{t}:{quoi}" for t in securite.masquer_pii(valeur)[1]]
            injection = securite.detecter_injection(valeur)
            if injection.suspect:
                alertes.append(f"injection:{','.join(injection.categories)}:{quoi}")
    # Charge coupée entre deux fichiers joints à la suite.
    for rang, ((_, avant), (_, apres)) in enumerate(pairwise(fichiers), 1):
        for fin, debut in ((avant[-1000:], apres[:1000]), (apres[-1000:], avant[:1000])):
            seuls = securite.detecter_injection(fin).score + securite.detecter_injection(debut).score
            for liant in ("", " "):  # coupure au milieu d'un mot ou entre deux mots
                jointure = securite.detecter_injection(fin + liant + debut)
                if jointure.suspect and jointure.score > seuls:
                    alertes.append(f"injection:{','.join(jointure.categories)}:fichiers{rang}-{rang + 1}")
    return tuple(dict.fromkeys(alertes))


def _controler(question, contexte, fichiers):
    """controler_sortie_cloud, plus l'inspection des fichiers joints : passage obligé vers le cloud."""
    verdict = controler_sortie_cloud(question, contexte)
    alertes = _alertes_fichiers(fichiers)
    return Verdict(verdict.autorise and not alertes, verdict.question_masquee, (*verdict.alertes, *alertes))


def _contexte(demande):
    """(contexte, [(nom, texte brut)]). Fichiers joints : .py compressés autour des cibles, le reste
    brut ; seul le nom figure en en-tête. Une seule lecture : le texte inspecté est celui envoyé."""
    parties, bruts = [], []
    for chemin in map(Path, demande.fichiers):
        texte = chemin.read_text(encoding="utf-8-sig", errors="replace")
        bruts.append((chemin.name, texte))
        if chemin.suffix.lower() == ".py":
            texte = compresser(texte, demande.cibles).texte
        parties.append(f"### {chemin.name}\n{texte}")
    return "\n\n".join(parties), bruts


def decider(demande: Demande, *, local_disponible: bool) -> Decision:
    """Choisit la voie (hors cache) sans appeler de modèle."""
    return _decider(demande, local_disponible)[0]


def _decider(demande, local_disponible):
    """(décision, fichiers bruts lus pour la prendre)."""
    contexte, fichiers = _contexte(demande)
    jetons = estimer_jetons(contexte) + estimer_jetons(demande.question)
    budget = int(os.environ.get("FINOPS_BUDGET_LOCAL") or BUDGET_LOCAL)
    if local_disponible and jetons <= budget:
        return Decision(Voie.LOCAL, "dans le budget local", contexte, jetons, ()), fichiers
    motif = "budget local dépassé" if local_disponible else "modèle local indisponible"
    verdict = _controler(demande.question, contexte, fichiers)
    voie = Voie.CLOUD
    if not demande.cloud_autorise:
        voie, motif = Voie.BLOQUE, f"{motif}, cloud non autorisé"
    elif not verdict.autorise:
        voie, motif = Voie.BLOQUE, f"{motif}, refusé par le pare-feu"
    return Decision(voie, motif, contexte, jetons, verdict.alertes), fichiers


# --------------------------------------------------------------------------- cache

def _sensible(*textes):
    return any(securite.detecter_secrets(t) or securite.masquer_pii(t)[1] for t in textes if t)


def _avec_cache(action):
    """Ouvre le cache dédié le temps d'une opération ; une panne du cache ne bloque jamais une requête."""
    cache = None
    try:
        fichier = os.environ.get("CACHE_FINOPS_DB") or RACINE / "logs" / "cache_finops.sqlite"
        cache = cache_semantique.CacheSemantique(fichier, seuil=0.94)
        return action(cache)
    except Exception as erreur:
        print(f"Cache FinOps indisponible : {type(erreur).__name__}", flush=True)
        return None
    finally:
        if cache is not None and cache._db is not None:
            cache._db.close()


def _filtres(question, contexte, historique, modele_sha256):
    matiere = f"{question}\x00{contexte}"
    if historique:
        matiere += "\x00" + json.dumps(historique, ensure_ascii=False, sort_keys=True)
    return {"modele": modele_sha256, "cle": hashlib.sha256(matiere.encode("utf-8", "replace")).hexdigest()}


# --------------------------------------------------------------------------- traces

def _fichier_traces():
    return Path(os.environ.get("TRACES_FINOPS_FICHIER") or RACINE / "logs" / "traces_finops.jsonl")


def _tracer(resultat, debut):
    decision = resultat.decision
    ligne = {"horodatage": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "voie": decision.voie.value,
             "motif": decision.motif, "jetons_estimes": decision.jetons_estimes,
             "jetons_entree": resultat.jetons_entree, "jetons_sortie": resultat.jetons_sortie,
             "verification_ok": getattr(resultat.verification, "ok", None), "alertes": list(decision.alertes),
             "latence_ms": round(1000 * (time.perf_counter() - debut))}
    try:
        with _verrou_traces:
            fichier = _fichier_traces()
            fichier.parent.mkdir(parents=True, exist_ok=True)
            with open(fichier, "a", encoding="utf-8") as f:
                f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    except OSError as erreur:
        print(f"Trace FinOps non écrite : {type(erreur).__name__}", flush=True)


def statistiques() -> dict:
    """Totaux calculés à partir des traces."""
    total = {"requetes": 0, "par_voie": {v.value: 0 for v in Voie}, "jetons_entree": 0, "jetons_sortie": 0}
    try:
        lignes = _fichier_traces().read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return total
    for ligne in lignes:
        try:
            trace = json.loads(ligne)
            voie = Voie(trace["voie"]).value
            entree, sortie = int(trace["jetons_entree"]), int(trace["jetons_sortie"])
        except (ValueError, KeyError, TypeError):
            continue  # ligne tronquée ou étrangère
        total["requetes"] += 1
        total["par_voie"][voie] += 1
        total["jetons_entree"] += entree
        total["jetons_sortie"] += sortie
    return total


# --------------------------------------------------------------------------- exécution

def _verifier(verifier, texte):
    if verifier is None:
        return None
    try:
        return verifier(texte)
    except Exception as erreur:  # une réponse qui fait échouer la vérification n'est pas validée
        return Verification(False, -1, 0.0, type(erreur).__name__)


def _messages(question, contexte, historique):
    systeme = [{"role": "system", "content": contexte}] if contexte else []
    return [*historique, *systeme, {"role": "user", "content": question}]


def executer(demande: Demande, *, local: Callable[[list[dict]], Reponse],
             cloud: Callable[[list[dict]], Reponse] | None = None,
             verifier: Callable[[str], Verification] | None = None, modele_sha256: str = "",
             local_disponible: bool = True, historique: Sequence[dict] = ()) -> Resultat:
    """Cache, puis local, puis escalade cloud si permise. `historique` (messages précédents) est
    transmis au seul modèle local et entre dans la clé de cache : avec lui, jamais de cloud."""
    debut = time.perf_counter()
    historique = list(historique)
    if historique or cloud is None:
        demande_routee = replace(demande, cloud_autorise=False)
    else:
        demande_routee = demande
    decision, fichiers = _decider(demande_routee, local_disponible)
    contexte, question = decision.contexte, demande.question
    filtres = _filtres(question, contexte, historique, modele_sha256)

    def finir(voie, motif, texte="", reponse=None, verification=None, alertes=()):
        final = replace(decision, voie=voie, motif=motif,
                        alertes=tuple(dict.fromkeys((*decision.alertes, *alertes))))
        resultat = Resultat(final, texte, reponse.jetons_entree if reponse else 0,
                            reponse.jetons_sortie if reponse else 0, verification)
        _tracer(resultat, debut)
        return resultat

    trouve = _avec_cache(lambda c: c.trouver(_VECTEUR, "", filtres))
    if trouve:
        texte = trouve[0]["texte"]
        verification = _verifier(verifier, texte)  # les tests ont pu changer depuis la mise en cache
        if verification is None or verification.ok:
            return finir(Voie.CACHE, "réponse en cache", texte, verification=verification)

    def terminer(voie, motif, reponse, verification, alertes=()):
        if verification is not None and not verification.ok:
            alertes = (*alertes, "verification_echouee")
        elif reponse.texte.strip() and not _sensible(question, contexte, reponse.texte,
                                                     *(str(m.get("content", "")) for m in historique)):
            _avec_cache(lambda c: c.ajouter(_VECTEUR, "", filtres, {"texte": reponse.texte}))
        return finir(voie, motif, reponse.texte, reponse, verification, alertes)

    if decision.voie is Voie.BLOQUE:
        return finir(Voie.BLOQUE, decision.motif)

    reponse_locale = verification_locale = None
    alertes, motif_cloud = [], decision.motif
    if decision.voie is Voie.LOCAL:
        try:
            reponse_locale = local(_messages(question, contexte, historique))
        except Exception as erreur:
            alertes.append(f"erreur_locale:{type(erreur).__name__}")
            motif_cloud = "échec du modèle local"
        else:
            verification_locale = _verifier(verifier, reponse_locale.texte)
            if verification_locale is None or verification_locale.ok:
                return terminer(Voie.LOCAL, decision.motif, reponse_locale, verification_locale)
            motif_cloud = "réponse locale non vérifiée"

    # Ici : voie cloud directe, ou échec local à escalader si c'est permis.
    verdict = _controler(question, contexte, fichiers)
    if demande_routee.cloud_autorise and verdict.autorise:
        try:
            reponse = cloud(_messages(verdict.question_masquee, contexte, []))
        except Exception as erreur:
            alertes.append(f"erreur_cloud:{type(erreur).__name__}")
        else:
            return terminer(Voie.CLOUD, motif_cloud, reponse, _verifier(verifier, reponse.texte),
                            (*alertes, *verdict.alertes))
    elif demande_routee.cloud_autorise:
        alertes += verdict.alertes
    if reponse_locale is not None:
        return terminer(Voie.LOCAL, "réponse locale non vérifiée, sans escalade", reponse_locale,
                        verification_locale, alertes)
    return finir(Voie.BLOQUE, "aucune réponse disponible", alertes=alertes)
