"""Validateur de demande réelle : signaux faibles FR/EN, puis test de traction à 0,00 EUR avant toute dépense (v1.93, étape 103).

    from src.validateur_demande_reelle import ValidateurDemandeReelle
    validateur = ValidateurDemandeReelle()
    radar = validateur.detecter_signaux_faibles(signaux)               # opportunités notées sur 100, et rejets motivés
    test = validateur.concevoir_smoke_test_zero_euro(radar["opportunites"][0])
    certificat = validateur.evaluer_traction_et_certifier_z3(radar["opportunites"][0], {
        "visiteurs_uniques": 120, "clics_cta": 30, "inscriptions": 14, "cout_eur": 0})

Un signal est une idée au format de l'explorateur (titre, archetype, marche, taches, autonomie_humaine_requise, projet_existant,
conformite) avec cinq mesures : `intentions_mensuelles`, `mois_recurrents` (0 à 12), `urgence` et `absence_solution` (0 à 10),
`panier_moyen_eur`. Les signaux qui portent le même `besoin` sont réunis, en français comme en anglais.

Quatre obligations, jugées par Z3 : le test a coûté 0,00 EUR, il a reçu au moins 50 visiteurs uniques, le taux d'intention dépasse
le seuil de rentabilité, aucune tâche n'est humaine. La règle elle-même est prouvée pour toute valeur (`prouver_regle`).
- FEU_VERT_BUDGET_30EUR : les quatre sont démontrées.
- TUER_IDEE_ZERO_PERTE : une tâche est humaine, ou l'échantillon est atteint et le taux ne dépasse pas le seuil.
- PROLONGER_SMOKE_TEST : tout le reste, dont un taux au-dessus du seuil que l'échantillon ne suffit pas à distinguer du hasard.

Seuil. L'explorateur donne le coût moyen d'un lancement, la marge par client et le nombre de visites : on en tire le taux d'achat
qui couvre le coût. Une inscription n'est pas un achat : on suppose qu'un inscrit sur cinq achète, le seuil d'intention est donc
cinq fois plus haut. Un panier mesuré plus faible que celui de l'explorateur relève le seuil ; un panier plus fort ne l'abaisse pas.

Limites.
- Le certificat prouve le raisonnement sur les chiffres reçus, pas que ces chiffres sont vrais ni que le produit se vendra.
- Le plancher de 75 EUR prime : avec 100 EUR, le feu vert ouvre 25 EUR. Il en ouvre 30 à partir de 105 EUR.
- Le feu vert ne dépense rien. `ExplorateurNiches100EUR.engager` juge ensuite la dépense, conformité légale comprise, mais il
  ne réclame pas encore ce certificat.
- Un inscrit sur cinq, le poids des critères et les tables de l'explorateur sont des hypothèses.
- L'écart au seuil est jugé par un test binomial exact : au plus 5 % de feux verts à tort si le vrai taux est au seuil. Ce nombre
  d'inscriptions est calculé hors de Z3, qui vérifie qu'il est atteint. Réévaluer après chaque visiteur augmente ce risque :
  fixer la taille du test avant de le lancer.
- À 50 visiteurs, une bonne idée au seuil très bas peut n'avoir aucun inscrit et être écartée. Le protocole conseille une taille.
- L'empreinte SHA-256 révèle une altération, elle ne désigne pas l'auteur. Pour cela, donner une `cle` : HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import math
from collections.abc import Iterable, Mapping
from fractions import Fraction

import z3

from src import explorateur_niches_100eur as en
from src import traceur_decisions_agent as td

VERSION = "1.93"
SCHEMA = "usine-gnj/validateur-demande/1"
FEU_VERT, PROLONGER, TUER = "FEU_VERT_BUDGET_30EUR", "PROLONGER_SMOKE_TEST", "TUER_IDEE_ZERO_PERTE"
LANGUES = {"fr": ("FR",), "en": ("EN",), "mixte": en.MARCHES}
VISITEURS_MIN = 50
ACHATS_PAR_INTENTION = Fraction(1, 5)  # hypothèse : un inscrit sur cinq achète
RISQUE = 0.05  # part admise de feux verts à tort quand le vrai taux est au seuil
POIDS = {"volume": 30, "urgence": 25, "absence_solution": 20, "capacite_a_payer": 25}
_VOLUME_PLEIN, _PANIER_PLEIN, _MOIS_PLEINS = 10_000, 50, 6
_ENTIER_MAX = 10_000_000

ErreurValidateur = en.ErreurExplorateur

_TEXTES = {
    "FR": {"A": "{titre} : gagnez du temps", "B": "{titre} : simple, clair, sans engagement", "cta": "Je m'inscris en avant-première",
           "prix": "Prix prévu : {prix} EUR.", "gratuit": "Accès gratuit. Les liens d'affiliation seront signalés.",
           "etat": "Ce service n'est pas encore ouvert. Aucun paiement n'est demandé.", "courriel": "Votre adresse e-mail",
           "accord": "J'accepte de recevoir un message à l'ouverture. Je peux me désinscrire à tout moment.",
           "mentions": "Responsable : {{IDENTITE_RESPONSABLE}}. Contact et suppression : {{CONTACT}}. Adresses effacées après 90 jours."},
    "EN": {"A": "{titre}: save time", "B": "{titre}: simple, clear, no commitment", "cta": "Join the early access list",
           "prix": "Planned price: {prix} EUR.", "gratuit": "Free access. Affiliate links will be disclosed.",
           "etat": "This service is not open yet. No payment is requested.", "courriel": "Your email address",
           "accord": "I agree to receive one message at launch. I can unsubscribe at any time.",
           "mentions": "Controller: {{IDENTITE_RESPONSABLE}}. Contact and deletion: {{CONTACT}}. Addresses erased after 90 days."},
}
_PAGE = """<!doctype html>
<html lang="{langue}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{titre}</title>
<style>body{{font:18px/1.5 system-ui,sans-serif;max-width:34rem;margin:12vh auto;padding:0 1rem}}
input[type=email],button{{font:inherit;width:100%;padding:.7rem;margin:.4rem 0;box-sizing:border-box}}small{{color:#555}}</style></head>
<body><main><h1>{accroche}</h1><p>{offre} {etat}</p>
<form method="post" action="/inscription"><input type="hidden" name="variante" value="{variante}">
<label>{courriel}<input type="email" name="courriel" required autocomplete="email"></label>
<label><input type="checkbox" name="accord" required> {accord}</label>
<button type="submit">{cta}</button></form><small>{mentions}</small></main></body></html>
"""


def _nombre(source: Mapping, nom: str, haut: float) -> float:
    valeur = source.get(nom)
    en._exiger(isinstance(valeur, (int, float)) and not isinstance(valeur, bool) and 0 <= valeur <= haut,
               f"{nom} : un nombre de 0 à {haut:g}")
    return valeur


def _empreinte(contenu: Mapping) -> str:
    return hashlib.sha256(json.dumps(contenu, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# --- signaux
def _noter(signaux: list[dict]) -> dict:
    """Note sur 100 des signaux d'un même besoin et d'un même marché. Le plus gros volume compte seul : deux sources peuvent
    avoir vu les mêmes personnes."""
    volume = max(s["volume"] for s in signaux)

    def moyenne(nom: str) -> float:
        return math.fsum(s[nom] for s in signaux) / len(signaux)

    parts = {"volume": min(1.0, math.log1p(volume) / math.log1p(_VOLUME_PLEIN)), "urgence": moyenne("urgence") / 10,
             "absence_solution": moyenne("absence_solution") / 10,
             "capacite_a_payer": min(1.0, moyenne("panier") / _PANIER_PLEIN)}
    details = {nom: round(POIDS[nom] * part, 1) for nom, part in parts.items()}
    return {"score": round(math.fsum(details.values()), 1), "details": details, "intentions_recurrentes": round(volume, 1),
            "panier": round(moyenne("panier"), 2)}


def _lire_signal(brut: Mapping, marche: str) -> dict:
    en._exiger(brut.get("archetype") in en.ARCHETYPES, "archétype inconnu")
    titre = brut.get("titre")
    en._exiger(isinstance(titre, str) and titre.strip(), "titre absent")
    besoin = brut.get("besoin", titre)
    en._exiger(isinstance(besoin, str) and besoin.strip(), "besoin : un texte")
    recurrence = min(1.0, _nombre(brut, "mois_recurrents", 12) / _MOIS_PLEINS)
    return {"brut": brut, "besoin": " ".join(besoin.casefold().split()), "marche": marche,
            "volume": _nombre(brut, "intentions_mensuelles", _ENTIER_MAX) * recurrence,
            "urgence": _nombre(brut, "urgence", 10), "absence_solution": _nombre(brut, "absence_solution", 10),
            "panier": _nombre(brut, "panier_moyen_eur", 1_000_000)}


def _autonome(opportunite: Mapping) -> bool:
    """Vrai si aucune tâche n'est humaine. Une idée que l'explorateur écarte pour une autre raison est refusée ici."""
    en._exiger(isinstance(opportunite, Mapping), "opportunité illisible")
    autres = en.motifs_de_rejet({**opportunite, "autonomie_humaine_requise": False, "taches": [{"executant": "machine"}]})
    en._exiger(not autres, "opportunité écartée : " + ", ".join(autres))
    return not en.motifs_de_rejet(opportunite) and opportunite.get("autonomie_100_pct", True) is True


# --- règle de décision
def _regle(cout, visiteurs, inscriptions, requises, seuil, autonomie) -> tuple:
    """Obligations et statuts, communs à la preuve générale et à chaque décision."""
    ecart = inscriptions - seuil * visiteurs
    obligations = {
        "cout_du_test_nul": cout == 0,
        "echantillon_minimal": visiteurs >= VISITEURS_MIN,
        "intention_au_dessus_du_seuil": z3.And(ecart > 0, inscriptions >= requises),
        "autonomie_100_pct": autonomie,
    }
    feu_vert = z3.And(*obligations.values())
    tuer = z3.Or(z3.Not(autonomie), z3.And(visiteurs >= VISITEURS_MIN, ecart <= 0))
    return obligations, {FEU_VERT: feu_vert, TUER: tuer, PROLONGER: z3.Not(z3.Or(feu_vert, tuer))}


def _reel(valeur: Fraction, ctx):
    return z3.RealVal(f"{valeur.numerator}/{valeur.denominator}", ctx)


def _solveur(ctx) -> z3.Solver:
    solveur = z3.Solver(ctx=ctx)
    solveur.set("timeout", 5_000)
    return solveur


def prouver_regle() -> dict:
    """Prouve la règle pour tout coût, échantillon, seuil et capital, et que chaque statut peut être atteint."""
    ctx = z3.Context()
    cout, visiteurs, inscriptions, requises, capital = z3.Ints("cout visiteurs inscriptions requises capital", ctx)
    seuil, autonomie = z3.Real("seuil", ctx), z3.Bool("autonomie", ctx)
    _, statuts = _regle(cout, visiteurs, inscriptions, requises, seuil, autonomie)
    feu_vert = statuts[FEU_VERT]
    libre = capital - en.PLANCHER
    budget = z3.If(feu_vert, z3.If(libre < en.TRANCHE_AUTONOME, libre, z3.IntVal(en.TRANCHE_AUTONOME, ctx)), z3.IntVal(0, ctx))
    theoremes = {
        "feu_vert_exige_cout_nul": z3.Implies(feu_vert, cout == 0),
        "feu_vert_exige_50_visiteurs": z3.Implies(feu_vert, visiteurs >= VISITEURS_MIN),
        "feu_vert_exige_taux_au_dessus_du_seuil": z3.Implies(feu_vert, inscriptions > seuil * visiteurs),
        "feu_vert_exige_les_inscriptions_requises": z3.Implies(feu_vert, inscriptions >= requises),
        "feu_vert_exige_autonomie": z3.Implies(feu_vert, autonomie),
        "un_seul_statut": z3.PbEq([(formule, 1) for formule in statuts.values()], 1),
        "aucun_budget_sans_feu_vert": z3.Implies(z3.Not(feu_vert), budget == 0),
        "budget_30_eur_et_plancher_75_eur": z3.Implies(capital >= en.PLANCHER, z3.And(
            budget >= 0, budget <= en.TRANCHE_AUTONOME, capital - budget >= en.PLANCHER)),
    }
    cas = {FEU_VERT: (100, 20), TUER: (100, 0), PROLONGER: (10, 5)}
    preuves, possibles = {}, {}
    for nom, theoreme in theoremes.items():
        solveur = _solveur(ctx)
        solveur.add(z3.Not(theoreme))
        preuves[nom] = solveur.check() == z3.unsat
    for statut, (vus, inscrits) in cas.items():
        solveur = _solveur(ctx)
        solveur.add(statuts[statut], cout == 0, visiteurs == vus, inscriptions == inscrits, requises == 6,
                    seuil == _reel(Fraction(1, 20), ctx), autonomie)
        possibles[statut] = solveur.check() == z3.sat
    return {"prouve": all(preuves.values()) and all(possibles.values()), "theoremes": preuves, "temoins": possibles}


def _juger(faits: Mapping) -> dict:
    """Statut, état des quatre obligations et budget, à partir des seuls faits. Un coût inconnu (None) reste libre."""
    ctx = z3.Context()
    solveur = _solveur(ctx)
    cout, visiteurs, inscriptions, requises = z3.Ints("cout visiteurs inscriptions requises", ctx)
    seuil, autonomie = z3.Real("seuil", ctx), z3.Bool("autonomie", ctx)
    vus, taux = faits["visiteurs_uniques"], Fraction(faits["seuil_intention"])
    minimum = inscriptions_requises(vus, taux)
    solveur.add(cout >= 0, visiteurs == vus, inscriptions == faits["inscriptions"], seuil == _reel(taux, ctx),
                requises == (vus + 1 if minimum is None else minimum), autonomie == faits["autonomie_100_pct"])
    if faits["cout_centimes"] is not None:
        solveur.add(cout == faits["cout_centimes"])

    def demontre(formule) -> bool:
        return solveur.check(z3.Not(formule)) == z3.unsat

    obligations, statuts = _regle(cout, visiteurs, inscriptions, requises, seuil, autonomie)
    etats = {nom: "DEMONTREE" if demontre(formule) else "REFUTEE" if demontre(z3.Not(formule)) else "INDECISE"
             for nom, formule in obligations.items()}
    statut = next((nom for nom in (FEU_VERT, TUER) if demontre(statuts[nom])), PROLONGER)
    libre = min(en.TRANCHE_AUTONOME, faits["capital_centimes"] - en.PLANCHER)
    return {"statut": statut, "obligations": etats, "certitude_z3": sum(e == "DEMONTREE" for e in etats.values()) / len(etats),
            "budget_max_eur": libre / 100 if statut == FEU_VERT else 0.0}


def _risque(visiteurs: int, inscriptions: int, taux: float) -> float:
    """Probabilité d'avoir au moins `inscriptions`, au-dessus de la moyenne attendue, quand le vrai taux est `taux`."""
    log_p, log_q, total = math.log(taux), math.log1p(-taux), 0.0
    for k in range(inscriptions, visiteurs + 1):
        terme = math.exp(math.lgamma(visiteurs + 1) - math.lgamma(k + 1) - math.lgamma(visiteurs - k + 1)
                         + k * log_p + (visiteurs - k) * log_q)
        total += terme
        if terme < total * 1e-12:  # les termes décroissent : la suite est négligeable
            break
    return total


def inscriptions_requises(visiteurs: int, seuil: Fraction) -> int | None:
    """Plus petit nombre d'inscriptions que le hasard n'atteint pas plus de 5 fois sur 100 au seuil. None si aucun n'y suffit."""
    if seuil >= 1:
        return None
    bas, haut = math.floor(seuil * visiteurs) + 1, visiteurs + 1
    while bas < haut:
        milieu = (bas + haut) // 2
        if _risque(visiteurs, milieu, float(seuil)) <= RISQUE:
            haut = milieu
        else:
            bas = milieu + 1
    return bas if bas <= visiteurs else None


def verifier_certificat(certificat: Mapping, cle: bytes | None = None) -> bool:
    """Vrai si l'empreinte est intacte, si le statut se redémontre à partir des faits et, avec une clé, si la signature est la sienne."""
    try:
        contenu = {nom: v for nom, v in certificat.items() if nom not in ("empreinte", "signature", "traceparent")}
        empreinte = _empreinte(contenu)
        verdict = _juger(contenu["faits"])
        fidele = all(contenu[nom] == valeur for nom, valeur in verdict.items())
        signe = cle is None or hmac.compare_digest(str(certificat["signature"]), _signer(empreinte, cle))
        return bool(hmac.compare_digest(str(certificat["empreinte"]), empreinte) and fidele and signe)
    except (AttributeError, KeyError, TypeError, ValueError, ZeroDivisionError, z3.Z3Exception):
        return False


def _signer(empreinte: str, cle: bytes) -> str:
    return hmac.new(cle, empreinte.encode(), hashlib.sha256).hexdigest()


class ValidateurDemandeReelle:
    """Classe les signaux, prépare le test à 0,00 EUR et certifie son résultat. Ne publie rien, ne dépense rien."""

    def __init__(self, capital_eur=100, *, simulation: Mapping | None = None, traceur: td.TraceurDecisions | None = None,
                 cle: bytes | None = None) -> None:
        """`simulation` : résultat de `simuler_marche`, pour ne pas le recalculer. `cle` : signe les certificats (HMAC-SHA256)."""
        self._capital = en._centimes(capital_eur, "capital")
        en._exiger(self._capital >= en.PLANCHER, "capital : au moins 75 EUR")
        en._exiger(cle is None or isinstance(cle, bytes) and len(cle) >= 16, "cle : au moins 16 octets")
        self._simulation, self._cle = simulation, cle
        self._regle_prouvee: bool | None = None
        self.traceur = traceur or td.TraceurDecisions("validateur-demande")

    def seuil_intention(self, opportunite: Mapping) -> Fraction:
        """Taux d'inscription qui couvre le coût moyen d'un lancement, d'après la simulation de l'explorateur. 1 au plus."""
        if self._simulation is None:
            self._simulation = en.simuler_marche()
        archetype, marche = en.ARCHETYPES.index(opportunite["archetype"]), en.MARCHES.index(opportunite["marche"])
        bras = self._simulation["bras"][archetype * 2 + marche]
        ligne = en._TABLE[archetype]
        achat_modele = Fraction(str(ligne[6])) * Fraction(str(en._CONCURRENCE[marche]))
        en._exiger(bras["clients"] > 0 and bras["valeur"] > 0, "simulation trop courte pour calculer un seuil")
        net = Fraction(bras["valeur"], bras["clients"])
        if opportunite.get("panier_moyen_eur") is not None:
            panier = Fraction(str(_nombre(opportunite, "panier_moyen_eur", 1_000_000))) * 100
            net = min(net, panier * (1 - Fraction(str(ligne[2])) - Fraction(str(en._TAUX[marche]))) - Fraction(str(en._FRAIS)))
        if net <= 0:
            return Fraction(1)
        return min(Fraction(1), achat_modele * bras["cout"] / (bras["clients"] * net) / ACHATS_PAR_INTENTION)

    def detecter_signaux_faibles(self, signaux_bruts: Iterable[Mapping], langue: str = "mixte", *, parent=None) -> dict:
        """Réunit les signaux par besoin, écarte ceux qui demandent un humain et note les autres sur 100."""
        en._exiger(isinstance(langue, str) and langue in LANGUES, f"langue : {', '.join(LANGUES)}")
        en._exiger(isinstance(signaux_bruts, Iterable) and not isinstance(signaux_bruts, (str, bytes, Mapping)),
                   "signaux : une liste est attendue")
        with self.traceur.span("demande.detecter_signaux", "PLANIFICATEUR", {"langue": langue}, parent=parent) as span:
            groupes, rejets, bannis, ignores = {}, [], set(), 0
            for rang, brut in enumerate(signaux_bruts):
                try:
                    en._exiger(isinstance(brut, Mapping), "signal illisible")
                    marche = str(brut.get("marche") or brut.get("langue")).upper()
                    en._exiger(marche in en.MARCHES, "marché inconnu")
                    if marche not in LANGUES[langue]:
                        ignores += 1
                        continue
                    signal = _lire_signal(brut, marche)
                except ErreurValidateur as erreur:
                    rejets.append({"rang": rang, "besoin": None, "motifs": [str(erreur)]})
                    continue
                motifs = en.motifs_de_rejet({**brut, "marche": marche})
                if motifs:  # le besoin entier est écarté : un autre signal ne rend pas la tâche automatique
                    bannis.add(signal["besoin"])
                    rejets.append({"rang": rang, "besoin": signal["besoin"], "motifs": motifs})
                    continue
                groupes.setdefault((signal["besoin"], brut["archetype"]), {}).setdefault(marche, []).append(signal)
            opportunites = [self._reunir(besoin, archetype, marches) for (besoin, archetype), marches in groupes.items()
                            if besoin not in bannis]
            opportunites.sort(key=lambda o: (-o["score_signal"], not o["confirme_fr_en"], o["id"], o["archetype"]))
            span.attribuer(opportunites=len(opportunites), rejets=len(rejets), ignores=ignores)
            return {"schema": SCHEMA, "langue": langue, "opportunites": opportunites, "rejets": rejets, "ignores": ignores,
                    "traceparent": span.traceparent}

    @staticmethod
    def _reunir(besoin: str, archetype: str, marches: Mapping) -> dict:
        notes = {marche: _noter(marches[marche]) for marche in en.MARCHES if marche in marches}
        meilleur = max(notes, key=lambda marche: notes[marche]["score"])
        phares = {marche: max(marches[marche], key=lambda s: s["volume"])["brut"] for marche in notes}
        faits = [en._conformite(s["brut"]) for s in marches[meilleur]]
        return {"id": besoin, "titre": phares[meilleur]["titre"].strip(), "archetype": archetype, "marche": meilleur,
                "titres": {marche: brut["titre"].strip() for marche, brut in phares.items()},
                "autonomie_humaine_requise": False, "autonomie_100_pct": True, "projet_existant": False,
                "taches": [dict(tache) for tache in phares[meilleur]["taches"]],
                "conformite": {nom: all(f[nom] for f in faits) or None for nom in en.EXIGENCES_LEGALES},
                "score_signal": notes[meilleur]["score"], "details_score": notes[meilleur]["details"],
                "scores_par_marche": {marche: note["score"] for marche, note in notes.items()},
                "confirme_fr_en": len(notes) == 2, "nombre_signaux": sum(map(len, marches.values())),
                "intentions_recurrentes": notes[meilleur]["intentions_recurrentes"],
                "panier_moyen_eur": notes[meilleur]["panier"]}

    def concevoir_smoke_test_zero_euro(self, opportunite: Mapping, *, parent=None) -> dict:
        """Protocole du test : pages d'inscription A/B, canaux gratuits, mesures, seuils et règle d'arrêt."""
        en._exiger(_autonome(opportunite), "opportunité écartée : intervention humaine requise ou non exclue")
        with self.traceur.span("demande.concevoir_smoke_test", "PLANIFICATEUR", parent=parent) as span:
            seuil = self.seuil_intention(opportunite)
            titres = opportunite.get("titres") or {opportunite["marche"]: opportunite["titre"]}
            ligne = en._TABLE[en.ARCHETYPES.index(opportunite["archetype"])]
            prix = opportunite.get("panier_moyen_eur") or (ligne[0] + ligne[1]) / 200
            pages = {marche: self._page(marche, titres[marche], prix, opportunite["archetype"])
                     for marche in en.MARCHES if marche in titres}
            paliers = {n: inscriptions_requises(n, seuil) for n in (VISITEURS_MIN, 100, 200, 400)}
            # taille où un taux double du seuil suffit : de quoi fixer la durée du test avant de le lancer
            double = min(Fraction(1), 2 * seuil)
            cible = next((n for n in range(VISITEURS_MIN, 5_001, 10)
                          if (requis := inscriptions_requises(n, seuil)) is not None and requis <= double * n), None)
            contenu = {
                "schema": SCHEMA, "opportunite": opportunite.get("id"), "marche": opportunite["marche"],
                "budget_eur": 0.0, "couts_eur": {"hebergement": 0.0, "nom_de_domaine": 0.0, "publicite": 0.0, "outils": 0.0},
                "canaux": ["recherche_naturelle", "partage_social"], "canaux_exclus": ["publicite", "places_de_marche", "courriel_consenti"],
                "pages": pages, "repartition_ab": {"A": 0.5, "B": 0.5}, "duree_max_jours": 30,
                "metriques": {
                    "visiteurs_uniques": "visiteurs distincts du marché visé, hors robots, hors proches et hors titulaire",
                    "clics_cta": "visiteurs distincts qui ont cliqué sur le bouton",
                    "inscriptions": "adresses distinctes laissées avec accord, prix affiché : l'intention d'achat",
                    "cout_eur": "tout ce qui a été payé pour le test : doit valoir 0,00"},
                "cibles": {"visiteurs_uniques_min": VISITEURS_MIN, "visiteurs_uniques_conseilles": cible,
                           "taux_clic_cta": round(float(double), 4), "taux_intention_min": round(float(seuil), 6),
                           "inscriptions_requises": paliers},
                "seuil_intention": str(seuil),
                "regle": {FEU_VERT: "quatre obligations démontrées", PROLONGER: "échantillon insuffisant ou coût non établi à 0,00 EUR",
                          TUER: "échantillon atteint et taux au plus égal au seuil, ou tâche humaine"},
                "a_completer": ["{{IDENTITE_RESPONSABLE}}", "{{CONTACT}}", "/inscription"],
            }
            span.attribuer(opportunite=str(opportunite.get("id")), budget_eur=0.0, seuil_intention=float(seuil))
            return {**contenu, "empreinte": _empreinte(json.loads(json.dumps(contenu))), "traceparent": span.traceparent}

    @staticmethod
    def _page(marche: str, titre: str, prix: float, archetype: str) -> dict:
        textes = _TEXTES[marche]
        montant = f"{prix:.2f}".replace(".", "," if marche == "FR" else ".")
        offre = textes["gratuit"] if archetype == "contenu_affiliation" else textes["prix"].format(prix=montant)
        accroches = {variante: textes[variante].format(titre=titre) for variante in "AB"}
        fixes = {nom: html.escape(textes[nom]) for nom in ("etat", "courriel", "accord", "cta", "mentions")}
        return {"langue": marche.lower(), "accroches": accroches, "cta": textes["cta"], "offre": offre, "html": {
            variante: _PAGE.format(langue=marche.lower(), titre=html.escape(titre), accroche=html.escape(accroche),
                                   variante=variante, offre=html.escape(offre), **fixes)
            for variante, accroche in accroches.items()}}

    def evaluer_traction_et_certifier_z3(self, opportunite: Mapping, metriques_smoke: Mapping, *, parent=None) -> dict:
        """Juge le résultat du test et rend un certificat scellé. Sans `cout_eur`, le coût est inconnu : pas de feu vert."""
        autonome = _autonome(opportunite)
        en._exiger(isinstance(metriques_smoke, Mapping), "métriques illisibles")
        mesures = {nom: metriques_smoke.get(nom) for nom in ("visiteurs_uniques", "clics_cta", "inscriptions")}
        for nom, valeur in mesures.items():
            en._exiger(type(valeur) is int and 0 <= valeur <= _ENTIER_MAX, f"{nom} : un entier positif")
        en._exiger(mesures["inscriptions"] <= mesures["clics_cta"] <= mesures["visiteurs_uniques"],
                   "métriques incohérentes : inscriptions <= clics <= visiteurs")
        cout = metriques_smoke.get("cout_eur")
        centimes = None if cout is None else en._centimes(cout, "cout_eur")
        en._exiger(centimes is None or 0 <= centimes <= self._capital, "cout_eur : de 0 au capital")

        with self.traceur.span("demande.certifier_traction", "PREUVE_Z3", parent=parent) as span:
            if self._regle_prouvee is None:
                self._regle_prouvee = prouver_regle()["prouve"]
            en._exiger(self._regle_prouvee, "règle de décision non prouvée : aucun certificat délivré")
            seuil = self.seuil_intention(opportunite)
            faits = {**mesures, "cout_centimes": centimes, "seuil_intention": str(seuil), "autonomie_100_pct": autonome,
                     "capital_centimes": self._capital}
            verdict = _juger(faits)
            vus = mesures["visiteurs_uniques"]
            contenu = {
                "schema": SCHEMA, "version": VERSION, "opportunite": opportunite.get("id"), "titre": opportunite["titre"],
                "archetype": opportunite["archetype"], "marche": opportunite["marche"], "faits": faits, **verdict,
                "taux_clic_cta": round(mesures["clics_cta"] / vus, 6) if vus else None,
                "taux_intention": round(mesures["inscriptions"] / vus, 6) if vus else None,
                "seuil_intention": round(float(seuil), 6),
                "inscriptions_requises": inscriptions_requises(max(vus, VISITEURS_MIN), seuil),
                "capital_preserve_eur": None if centimes is None else (self._capital - centimes) / 100,
                "motifs": [f"{nom} : {etat.lower()}" for nom, etat in verdict["obligations"].items() if etat != "DEMONTREE"],
            }
            empreinte = _empreinte(contenu)
            span.attribuer(opportunite=str(opportunite.get("id")), statut=verdict["statut"], certitude_z3=verdict["certitude_z3"],
                           budget_max_eur=verdict["budget_max_eur"])
            etats = verdict["obligations"].values()
            span.garde_fou("certificat_traction", empreinte,
                           td.PROUVE if verdict["statut"] == FEU_VERT else td.REFUTE if "REFUTEE" in etats else td.INDECIS)
            if verdict["statut"] != FEU_VERT:
                span.bloquer(verdict["statut"])
            return {**contenu, "empreinte": empreinte, "signature": _signer(empreinte, self._cle) if self._cle else None,
                    "traceparent": span.traceparent}


def signaux_exemple() -> list[dict]:
    """Quatre signaux inventés, pour la démonstration : aucun n'a été mesuré."""
    niches = {niche["id"]: niche for niche in en.catalogue_niches()}

    def signal(niche: str, besoin: str, volume: int, mois: int, urgence: int, absence: int, panier: float, **champs) -> dict:
        return {**niches[niche], "besoin": besoin, "intentions_mensuelles": volume, "mois_recurrents": mois, "urgence": urgence,
                "absence_solution": absence, "panier_moyen_eur": panier, **champs}

    return [signal("micro_outil_saas-2-fr", "releves bancaires", 900, 12, 7, 6, 19),
            signal("micro_outil_saas-2-en", "releves bancaires", 4_000, 12, 7, 5, 19),
            signal("automatisation_b2b-1-en", "certificats expires", 700, 9, 9, 3, 39),
            signal("impression_a_la_demande-1-fr", "cartes du ciel livrees en main propre", 2_000, 12, 4, 4, 25,
                   taches=[{"nom": "livraison en main propre", "executant": "humain"}])]


def main() -> int:
    validateur = ValidateurDemandeReelle()
    radar = validateur.detecter_signaux_faibles(signaux_exemple())
    print("Signaux et mesures inventes pour la demonstration.")
    for o in radar["opportunites"]:
        print(f"  {o['score_signal']:5.1f}/100  {o['id']} ({o['marche']})")
    print(f"  {len(radar['rejets'])} signal rejete : une tache y demande un humain")
    meilleure = radar["opportunites"][0]
    protocole = validateur.concevoir_smoke_test_zero_euro(meilleure)
    print(f"Test a {protocole['budget_eur']:.2f} EUR, seuil d'intention {protocole['cibles']['taux_intention_min']:.2%}")
    intact = True
    for vus, clics, inscrits in ((120, 30, 14), (20, 6, 3), (200, 5, 0)):
        c = validateur.evaluer_traction_et_certifier_z3(meilleure, {
            "visiteurs_uniques": vus, "clics_cta": clics, "inscriptions": inscrits, "cout_eur": 0})
        intact &= verifier_certificat(c)
        print(f"  {inscrits:>3} inscrits sur {vus:>3} : {c['statut']}, budget {c['budget_max_eur']:.2f} EUR, "
              f"certitude Z3 {c['certitude_z3']:.0%}, sceau {c['empreinte'][:16]}")
    return 0 if intact else 1


if __name__ == "__main__":
    raise SystemExit(main())
