"""Vérification formelle et preuves mathématiques sur actions critiques (étape 39, v1.28, Phase 5 neuro-symbolique).

Le solveur SMT Z3 prouve des invariants de sécurité par réfutation : on pose la NÉGATION de la propriété avec le
modèle de la politique ; « unsat » (aucune affectation possible) vaut preuve pour TOUTES les combinaisons de
paramètres, « sat » fournit un contre-exemple exact (valeurs rationnelles, pas des flottants arrondis).

- prouver_invariant_rbac_z3 : rôles (invite, commercial, analyste, auditeur_ai_act, admin), sensibilité des
  documents (public < interne < confidentiel < secret), opération (lecture, ecriture) et locataires symboliques.
  Invariants : cloisonnement strict (accès ⇒ tenant_requete == tenant_document), pas d'élévation de privilèges
  (sensibilité ≤ habilitation de référence du rôle), écriture réservée aux rôles de référence.
- prouver_invariant_risque_z3 : garde-fou financier et FinOps sur une décision dont le montant exécuté, le
  glissement du stop et le coût réel sont SYMBOLIQUES (intervalles) : exposition individuelle ≤ 15 %, panier
  corrélé ≤ 25 %, perte maximale engagée < 2,5 % (kill-switch), plafond budgétaire journalier respecté.
- verifier_action_critique_formellement : contrôle pré-exécution des actions du Pack PME (v1.23) ; preuve de la
  politique (mise en cache par empreinte), appartenance de la requête concrète au modèle prouvé, scénario de risque
  éventuel, certificat SHA-256 tracé dans le journal d'audit AI Act (v1.24).

Chaque fil a son contexte Z3 (sûr entre fils), chaque négation son cadre push/pop, chaque requête un délai borné.
Aucun appel réseau."""
from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from decimal import Decimal
from fractions import Fraction

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

try:  # dépendance déclarée (requirements.txt) ; absente : les vérifications échouent fermées
    import z3
    Z3_DISPONIBLE = True
except ImportError:  # pragma: no cover - environnement sans z3-solver
    z3 = None
    Z3_DISPONIBLE = False

VERSION = "1.28"
DELAI_SOLVEUR_MS = 2000          # borne dure par requête SMT ; au-delà le verdict est INDETERMINE (fermé)
BUDGET_LATENCE_MS = 15.0         # objectif du contrôle pré-exécution (mesuré, rapporté dans le certificat)

PROUVE_SUR = "PROUVE_SUR"
CONTRE_EXEMPLE = "CONTRE_EXEMPLE_DETECTE"
INDETERMINE = "INDETERMINE"
NON_APPLICABLE = "NON_APPLICABLE"

# --------------------------------------------------------------------------- univers du modèle RBAC

ROLES = ("invite", "commercial", "analyste", "auditeur_ai_act", "admin")
SENSIBILITES = ("public", "interne", "confidentiel", "secret")     # ordre total : rang = indice
OPERATIONS = ("lecture", "ecriture")

# Spécification de référence (ce que l'on PROUVE) : indépendante de la politique vérifiée.
HABILITATION_REFERENCE = {"invite": "public", "commercial": "interne", "analyste": "confidentiel",
                          "auditeur_ai_act": "confidentiel", "admin": "secret"}
ROLES_ECRITURE_REFERENCE = frozenset({"commercial", "admin"})

# Politique effectivement appliquée : règles d'autorisation (union). Affaiblir une règle (élargir la sensibilité,
# ajouter « ecriture », poser inter_locataires=True) doit produire un contre-exemple.
POLITIQUE_RBAC_REFERENCE: dict = {"regles": [
    {"roles": ["invite"], "sensibilite_max": "public", "operations": ["lecture"]},
    {"roles": ["commercial"], "sensibilite_max": "interne", "operations": ["lecture", "ecriture"]},
    {"roles": ["analyste"], "sensibilite_max": "confidentiel", "operations": ["lecture"]},
    {"roles": ["auditeur_ai_act"], "sensibilite_max": "confidentiel", "operations": ["lecture"]},
    {"roles": ["admin"], "sensibilite_max": "secret", "operations": ["lecture", "ecriture"]},
]}

# Rôles applicatifs existants (v1.21 à v1.27) ramenés au modèle formel ; inconnu : invite (le moins privilégié).
ALIAS_ROLES = {"public": "invite", "assistant": "commercial", "automatisation": "commercial",
               "conformite": "auditeur_ai_act", "dpo": "auditeur_ai_act", "auditeur": "auditeur_ai_act"}

# Actions du Pack PME : (sensibilité de la ressource touchée, opération).
PROFIL_ACTIONS: dict[str, tuple[str, str]] = {
    "qualifier_prospect_pme": ("interne", "lecture"),
    "synchroniser_crm_securise": ("interne", "ecriture"),
    "proposer_creneau_rdv": ("interne", "lecture"),
    "confirmer_creneau_rdv": ("interne", "ecriture"),
    "interroger_crm_lecture": ("confidentiel", "lecture"),
    "traiter_webhook_n8n": ("interne", "ecriture"),
}
ACTIONS_INTER_LOCATAIRES = frozenset({"traiter_webhook_n8n"})  # le locataire vient du corps signé HMAC (v1.23)

REGLES_MAX = 64


class RegleAcces(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[str] = Field(min_length=1, max_length=len(ROLES))
    sensibilite_max: str
    operations: list[str] = Field(default_factory=lambda: ["lecture"], min_length=1, max_length=2)
    inter_locataires: bool = False

    @field_validator("roles")
    @classmethod
    def _roles_connus(cls, valeur: list[str]) -> list[str]:
        inconnus = [r for r in valeur if r not in ROLES]
        if inconnus:
            raise ValueError(f"rôle inconnu : {inconnus[0][:40]}")
        return valeur

    @field_validator("sensibilite_max")
    @classmethod
    def _sensibilite_connue(cls, valeur: str) -> str:
        if valeur not in SENSIBILITES:
            raise ValueError("sensibilité inconnue")
        return valeur

    @field_validator("operations")
    @classmethod
    def _operations_connues(cls, valeur: list[str]) -> list[str]:
        if any(o not in OPERATIONS for o in valeur):
            raise ValueError("opération inconnue")
        return valeur


class PolitiqueRbac(BaseModel):
    model_config = ConfigDict(extra="forbid")
    regles: list[RegleAcces] = Field(max_length=REGLES_MAX)


# --------------------------------------------------------------------------- outils communs

def _canonique(valeur) -> str:
    return json.dumps(valeur, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def empreinte(valeur) -> str:
    return hashlib.sha256(_canonique(valeur).encode("utf-8")).hexdigest()


def _version_z3() -> str:
    return z3.get_version_string() if Z3_DISPONIBLE else "absent"


def _exiger_z3() -> None:
    if not Z3_DISPONIBLE:
        raise RuntimeError("z3-solver n'est pas installé")


_LOCAL = threading.local()


def _contexte():
    """Un contexte Z3 par fil : z3 n'est pas sûr entre fils sur un même contexte, et en créer un coûte ~3 ms."""
    ctx = getattr(_LOCAL, "ctx", None)
    if ctx is None:
        ctx = _LOCAL.ctx = z3.Context()
    return ctx


def _solveur(ctx, *hypotheses):
    solveur = z3.Solver(ctx=ctx)
    solveur.add(*hypotheses)
    solveur.set("timeout", DELAI_SOLVEUR_MS)
    return solveur


def _rationnel(x: float) -> Fraction:
    """Valeur décimale exacte telle que saisie (0.15 vaut 3/20, pas l'arrondi binaire du flottant)."""
    if isinstance(x, bool) or not isinstance(x, int | float) or not math.isfinite(x):
        raise ValueError("valeur numérique finie attendue")
    return Fraction(Decimal(repr(x))) if isinstance(x, float) else Fraction(x)


def _reel(x, ctx):
    f = x if isinstance(x, Fraction) else _rationnel(x)
    return z3.RealVal(f"{f.numerator}/{f.denominator}", ctx)


def _valeur(modele, expr) -> dict:
    """Valeur exacte d'une expression du modèle : fraction et approximation décimale."""
    v = modele.eval(expr, model_completion=True)
    if z3.is_int_value(v):
        return {"exact": str(v.as_long()), "decimal": float(v.as_long())}
    if z3.is_rational_value(v):
        f = Fraction(v.numerator_as_long(), v.denominator_as_long())
        return {"exact": f"{f.numerator}/{f.denominator}" if f.denominator != 1 else str(f.numerator),
                "decimal": float(f)}
    texte = v.as_decimal(12) if z3.is_algebraic_value(v) else str(v)  # irrationnel (arithmétique non linéaire)
    return {"exact": texte, "decimal": float(texte.rstrip("?"))}


def _certificat(nature: str, entree, invariants: list[dict], verdict: str, duree_ms: float,
                smtlib: list[str]) -> dict:
    corps = {
        "nature": nature, "version": VERSION, "moteur": f"z3 {_version_z3()}", "methode": "refutation_smt",
        "verdict": verdict, "empreinte_entree": empreinte(entree),
        "empreinte_smtlib": hashlib.sha256("\n".join(smtlib).encode("utf-8")).hexdigest(),
        "invariants": {i["nom"]: i["resultat_smt"] for i in invariants},
    }
    return {**corps, "duree_ms": round(duree_ms, 3), "empreinte_certificat": empreinte(corps)}


def _verdict(invariants: list[dict]) -> str:
    if any(i["verdict"] == CONTRE_EXEMPLE for i in invariants):
        return CONTRE_EXEMPLE
    if any(i["verdict"] != PROUVE_SUR for i in invariants):
        return INDETERMINE
    return PROUVE_SUR


def _refuter(solveur, negation, nom: str, decrire, smtlib: list[str]) -> dict:
    """unsat de (hypothèses ∧ ¬propriété) ⇒ propriété prouvée ; sat ⇒ contre-exemple décrit par `decrire`.
    Les hypothèses sont déjà dans le solveur : chaque négation est posée dans son propre cadre (push/pop)."""
    solveur.push()
    try:
        solveur.add(negation)
        smtlib.append(solveur.sexpr())
        resultat = solveur.check()
        if resultat == z3.unsat:
            return {"nom": nom, "verdict": PROUVE_SUR, "resultat_smt": "unsat"}
        if resultat == z3.sat:
            return {"nom": nom, "verdict": CONTRE_EXEMPLE, "resultat_smt": "sat",
                    "contre_exemple": decrire(solveur.model())}
        return {"nom": nom, "verdict": INDETERMINE, "resultat_smt": "unknown",
                "motif": solveur.reason_unknown()[:120]}
    finally:
        solveur.pop()


# --------------------------------------------------------------------------- 1. invariants RBAC multi-locataires

def _modele_rbac(politique: PolitiqueRbac, ctx):
    r, s, o = z3.Int("role", ctx), z3.Int("sensibilite", ctx), z3.Int("operation", ctx)
    t_req, t_doc = z3.Int("tenant_requete", ctx), z3.Int("tenant_document", ctx)
    domaine = [r >= 0, r < len(ROLES), s >= 0, s < len(SENSIBILITES), o >= 0, o < len(OPERATIONS)]
    clauses = []
    for regle in politique.regles:
        conditions = [z3.Or(*[r == ROLES.index(x) for x in regle.roles]),
                      s <= SENSIBILITES.index(regle.sensibilite_max),
                      z3.Or(*[o == OPERATIONS.index(x) for x in regle.operations])]
        if not regle.inter_locataires:
            conditions.append(t_req == t_doc)
        clauses.append(z3.And(*conditions))
    acces = z3.Or(*clauses) if clauses else z3.BoolVal(False, ctx)
    return (r, s, o, t_req, t_doc), domaine, acces


def _habilitation_reference(r, ctx):
    expr = z3.IntVal(0, ctx)
    for i, role in enumerate(ROLES):
        expr = z3.If(r == i, z3.IntVal(SENSIBILITES.index(HABILITATION_REFERENCE[role]), ctx), expr)
    return expr


def _politique(politique) -> PolitiqueRbac:
    if politique is None:
        politique = POLITIQUE_RBAC_REFERENCE
    if isinstance(politique, PolitiqueRbac):
        return politique
    try:
        return PolitiqueRbac.model_validate(politique)
    except ValidationError as erreur:
        raise ValueError(f"politique RBAC invalide : {erreur.errors()[0]['msg'][:120]}") from None


def prouver_invariant_rbac_z3(politique: dict | None = None, exporter_smtlib: bool = False) -> dict:
    """Prouve, pour toute combinaison (rôle, sensibilité, opération, tenant_requete, tenant_document), que la
    politique n'ouvre ni accès inter-locataires, ni élévation de privilèges, ni écriture hors des rôles de
    référence. Verdict PROUVE_SUR (trois « unsat ») ou CONTRE_EXEMPLE_DETECTE avec l'affectation exacte."""
    _exiger_z3()
    regles = _politique(politique)
    debut = time.perf_counter()
    ctx = _contexte()
    (r, s, o, t_req, t_doc), domaine, acces = _modele_rbac(regles, ctx)
    solveur = _solveur(ctx, *domaine, acces)

    def decrire(m) -> dict:
        tr, td = m.eval(t_req, model_completion=True).as_long(), m.eval(t_doc, model_completion=True).as_long()
        return {"role": ROLES[m.eval(r).as_long()], "sensibilite": SENSIBILITES[m.eval(s).as_long()],
                "operation": OPERATIONS[m.eval(o).as_long()], "tenant_requete": f"locataire_{tr}",
                "tenant_document": f"locataire_{td}", "acces_accorde": True}

    smtlib: list[str] = []
    ecriture = z3.Or(*[r == ROLES.index(x) for x in sorted(ROLES_ECRITURE_REFERENCE)])
    invariants = [
        _refuter(solveur, t_req != t_doc, "cloisonnement_multi_locataires", decrire, smtlib),
        _refuter(solveur, s > _habilitation_reference(r, ctx), "absence_elevation_privileges", decrire, smtlib),
        _refuter(solveur, z3.And(o == OPERATIONS.index("ecriture"), z3.Not(ecriture)),
                 "ecriture_reservee", decrire, smtlib),
    ]
    verdict = _verdict(invariants)
    duree = (time.perf_counter() - debut) * 1000
    resultat = {"verdict": verdict, "invariants": invariants, "duree_ms": round(duree, 3),
                "certificat": _certificat("rbac_multi_locataires", regles.model_dump(), invariants, verdict, duree,
                                          smtlib)}
    if exporter_smtlib:
        resultat["smtlib"] = smtlib
    return resultat


def acces_autorise_z3(politique, role: str, sensibilite: str, operation: str, tenant_requete: str,
                      tenant_document: str) -> bool:
    """Appartenance d'une requête concrète au modèle : satisfiabilité de l'accès avec les valeurs fixées."""
    _exiger_z3()
    if role not in ROLES or sensibilite not in SENSIBILITES or operation not in OPERATIONS:
        return False
    ctx = _contexte()
    (r, s, o, t_req, t_doc), domaine, acces = _modele_rbac(_politique(politique), ctx)
    solveur = _solveur(ctx, *domaine, acces, r == ROLES.index(role), s == SENSIBILITES.index(sensibilite),
                o == OPERATIONS.index(operation),
                (t_req == t_doc) if tenant_requete == tenant_document else (t_req != t_doc))
    return solveur.check() == z3.sat


# --------------------------------------------------------------------------- 2. garde-fou financier et FinOps

EXPOSITION_INDIVIDUELLE_MAX = Fraction(15, 100)
EXPOSITION_PANIER_MAX = Fraction(25, 100)
PERTE_ENGAGEE_MAX = Fraction(25, 1000)      # strict : perte maximale engagée < 2,5 % (kill-switch)
POSITIONS_MAX = 500
_IDENT = r"^[A-Za-z0-9_.:-]{1,64}$"


class Position(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    actif: str = Field(pattern=_IDENT)
    panier: str = Field(pattern=_IDENT)
    montant_eur: float = Field(ge=0, le=1e13)
    perte_max_pct: float = Field(ge=0, le=1)     # distance au stop : part du montant perdue au pire


class BudgetFinOps(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    plafond_journalier_eur: float = Field(ge=0, le=1e9)
    depense_jour_eur: float = Field(ge=0, le=1e9)
    cout_decision_eur: float = Field(ge=0, le=1e9)
    marge_incertitude_pct: float = Field(default=0.0, ge=0, le=10)


class ScenarioRisque(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    capital_eur: float = Field(gt=0, le=1e13)
    positions: list[Position] = Field(default_factory=list, max_length=POSITIONS_MAX)
    decision: Position
    glissement_max_pct: float = Field(default=0.0, ge=0, le=1)
    budget: BudgetFinOps


def _scenario(scenario) -> ScenarioRisque:
    if isinstance(scenario, ScenarioRisque):
        return scenario
    try:
        return ScenarioRisque.model_validate(scenario)
    except ValidationError as erreur:
        e = erreur.errors()[0]
        lieu = ".".join(str(x) for x in e.get("loc", ()))[:80]
        raise ValueError(f"scénario de risque invalide ({lieu}) : {e['msg'][:120]}") from None


def prouver_invariant_risque_z3(scenario: dict, exporter_smtlib: bool = False) -> dict:
    """Prouve avant exécution que la décision respecte les quatre invariants pour TOUT montant exécuté dans
    [0, montant demandé] (exécution partielle), tout glissement du stop dans [perte_max, perte_max + glissement]
    et tout coût réel dans [coût estimé, coût × (1 + marge)]. Sinon : valeurs exactes qui violent l'invariant."""
    _exiger_z3()
    sc = _scenario(scenario)
    debut = time.perf_counter()
    ctx = _contexte()
    capital = _reel(sc.capital_eur, ctx)
    m, p, c = z3.Real("montant_execute", ctx), z3.Real("perte_decision_pct", ctx), z3.Real("cout_reel_eur", ctx)
    stop = _rationnel(sc.decision.perte_max_pct)
    cout = _rationnel(sc.budget.cout_decision_eur)
    hypotheses = [m >= 0, m <= _reel(sc.decision.montant_eur, ctx),
                  p >= _reel(stop, ctx), p <= _reel(min(stop + _rationnel(sc.glissement_max_pct), Fraction(1)), ctx),
                  c >= _reel(cout, ctx), c <= _reel(cout * (1 + _rationnel(sc.budget.marge_incertitude_pct)), ctx)]

    def somme(groupe: str, cle: str):
        termes = [_reel(x.montant_eur, ctx) for x in sc.positions if getattr(x, groupe) == cle]
        if getattr(sc.decision, groupe) == cle:
            termes.append(m)
        return z3.Sum(*termes) if termes else z3.RealVal(0, ctx)

    actifs = sorted({x.actif for x in sc.positions} | {sc.decision.actif})
    paniers = sorted({x.panier for x in sc.positions} | {sc.decision.panier})
    expo = {a: somme("actif", a) / capital for a in actifs}
    panier = {k: somme("panier", k) / capital for k in paniers}
    perte = (z3.Sum(*[_reel(_rationnel(x.montant_eur) * _rationnel(x.perte_max_pct), ctx) for x in sc.positions],
                    m * p) if sc.positions else m * p) / capital
    budget = _reel(sc.budget.depense_jour_eur, ctx) + c
    plafond = _reel(sc.budget.plafond_journalier_eur, ctx)

    def variables(mod) -> dict:
        return {"montant_execute_eur": _valeur(mod, m), "perte_decision_pct": _valeur(mod, p),
                "cout_reel_eur": _valeur(mod, c)}

    def pire(mod, table: dict, limite: Fraction, nom_cle: str) -> dict:
        valeurs = {k: _valeur(mod, v) for k, v in table.items()}
        cle = max(valeurs, key=lambda k: valeurs[k]["decimal"])
        return {**variables(mod), nom_cle: cle, "exposition": valeurs[cle], "limite": float(limite)}

    smtlib: list[str] = []
    solveur = _solveur(ctx, *hypotheses)
    invariants = [
        _refuter(solveur, z3.Or(*[v > _reel(EXPOSITION_INDIVIDUELLE_MAX, ctx) for v in expo.values()]),
                 "exposition_individuelle_max_15pct",
                 lambda mod: pire(mod, expo, EXPOSITION_INDIVIDUELLE_MAX, "actif"), smtlib),
        _refuter(solveur, z3.Or(*[v > _reel(EXPOSITION_PANIER_MAX, ctx) for v in panier.values()]),
                 "exposition_panier_correle_max_25pct",
                 lambda mod: pire(mod, panier, EXPOSITION_PANIER_MAX, "panier"), smtlib),
        _refuter(solveur, perte >= _reel(PERTE_ENGAGEE_MAX, ctx), "perte_max_engagee_inf_2_5pct",
                 lambda mod: {**variables(mod), "perte_engagee": _valeur(mod, perte),
                              "limite_stricte": float(PERTE_ENGAGEE_MAX)}, smtlib),
        _refuter(solveur, budget > plafond, "plafond_budget_finops_journalier",
                 lambda mod: {**variables(mod), "depense_totale_eur": _valeur(mod, budget),
                              "plafond_eur": float(sc.budget.plafond_journalier_eur)}, smtlib),
    ]
    verdict = _verdict(invariants)
    duree = (time.perf_counter() - debut) * 1000
    resultat = {"verdict": verdict, "invariants": invariants, "duree_ms": round(duree, 3),
                "certificat": _certificat("risque_finops", sc.model_dump(), invariants, verdict, duree, smtlib)}
    if exporter_smtlib:
        resultat["smtlib"] = smtlib
    return resultat


# --------------------------------------------------------------------------- 3. contrôle pré-exécution

_CACHE_POLITIQUES: dict[str, dict] = {}
_VERROU = threading.Lock()


def preuve_politique_en_cache(politique=None) -> dict:
    """Preuve RBAC mémorisée par empreinte de la politique : une politique se prouve une fois, pas à chaque appel."""
    regles = _politique(politique)
    cle = empreinte(regles.model_dump())
    with _VERROU:
        preuve = _CACHE_POLITIQUES.get(cle)
    if preuve is None:
        preuve = prouver_invariant_rbac_z3(regles)
        with _VERROU:
            if len(_CACHE_POLITIQUES) > 64:
                _CACHE_POLITIQUES.clear()
            _CACHE_POLITIQUES[cle] = preuve
    return preuve


def role_formel(roles) -> str:
    """Rôle du modèle formel le plus habilité parmi ceux de l'identité (alias appliqués, inconnu : invite)."""
    candidats = [ALIAS_ROLES.get(r, r) for r in (roles or []) if isinstance(r, str)]
    candidats = [r for r in candidats if r in ROLES] or ["invite"]
    return max(candidats, key=lambda r: (SENSIBILITES.index(HABILITATION_REFERENCE[r]),
                                         r in ROLES_ECRITURE_REFERENCE, ROLES.index(r)))


def _tenant_ressource(action: str, parametres, tenant_requete: str) -> str:
    """Locataire visé par les paramètres s'il est explicite ; sinon celui de l'identité (le Pack PME n'agit que
    dans le locataire signé). Le webhook n8n porte son locataire dans un corps signé HMAC : hors périmètre."""
    if action in ACTIONS_INTER_LOCATAIRES or not isinstance(parametres, dict):
        return tenant_requete
    for cle in ("locataire_id", "tenant_id", "tenant_document"):
        valeur = parametres.get(cle)
        if valeur is not None:
            return str(valeur)[:64]
    return tenant_requete


def verifier_action_critique_formellement(action: str, parametres, identite, *, politique=None,
                                          scenario_risque=None, tracer: bool = True,
                                          chemin_audit=None) -> dict:
    """Contrôle formel avant exécution. PROUVE_SUR seulement si : la politique est prouvée sûre, la requête
    concrète (rôle, sensibilité de l'action, opération, locataires) appartient au modèle prouvé, et le scénario de
    risque éventuel satisfait les quatre invariants. Ne lève pas : z3 absent ou erreur ⇒ INDETERMINE (fermé).
    Le certificat est tracé dans le journal d'audit AI Act chaîné SHA-256 (empreintes seulement)."""
    debut = time.perf_counter()
    tenant_requete = str(getattr(identite, "locataire_id", "defaut"))
    roles = list(getattr(identite, "roles", []) or [])
    if action not in PROFIL_ACTIONS and scenario_risque is None:
        return {"verdict": NON_APPLICABLE, "action": action, "motif": "action_hors_perimetre", "duree_ms": 0.0}
    rapport: dict = {"action": action}
    try:
        _exiger_z3()
        preuve = preuve_politique_en_cache(politique)
        rapport["politique"] = {"verdict": preuve["verdict"],
                                "empreinte_certificat": preuve["certificat"]["empreinte_certificat"]}
        verdicts = [preuve["verdict"]]
        if action in PROFIL_ACTIONS:
            sensibilite, operation = PROFIL_ACTIONS[action]
            role = role_formel(roles)
            tenant_doc = _tenant_ressource(action, parametres, tenant_requete)
            autorise = acces_autorise_z3(politique, role, sensibilite, operation, tenant_requete, tenant_doc)
            rapport["requete"] = {"role_formel": role, "sensibilite": sensibilite, "operation": operation,
                                  "meme_locataire": tenant_doc == tenant_requete, "acces_dans_modele": autorise}
            verdicts.append(PROUVE_SUR if autorise else CONTRE_EXEMPLE)
        if scenario_risque is not None:
            risque = prouver_invariant_risque_z3(scenario_risque)
            rapport["risque"] = {"verdict": risque["verdict"],
                                 "violations": [i for i in risque["invariants"] if i["verdict"] != PROUVE_SUR],
                                 "empreinte_certificat": risque["certificat"]["empreinte_certificat"]}
            verdicts.append(risque["verdict"])
        verdict = (CONTRE_EXEMPLE if CONTRE_EXEMPLE in verdicts else
                   PROUVE_SUR if all(v == PROUVE_SUR for v in verdicts) else INDETERMINE)
    except ValueError as erreur:
        verdict, rapport["motif"] = CONTRE_EXEMPLE, str(erreur)[:200]   # entrée invalide : rien n'est prouvable
    except Exception as erreur:  # z3 absent ou panne du solveur : échec fermé
        verdict, rapport["motif"] = INDETERMINE, type(erreur).__name__
    duree = (time.perf_counter() - debut) * 1000
    corps = {"nature": "action_critique", "version": VERSION, "moteur": f"z3 {_version_z3()}", "verdict": verdict,
             "action": action, "tenant": tenant_requete, "rapport": rapport,
             "empreinte_parametres": empreinte(parametres)}
    certificat = {**corps, "duree_ms": round(duree, 3), "dans_budget_latence": duree < BUDGET_LATENCE_MS,
                  "empreinte_certificat": empreinte(corps)}
    resultat = {"verdict": verdict, "certificat": certificat, "duree_ms": round(duree, 3), "audit_id": None}
    if tracer:
        resultat["audit_id"] = tracer_certificat("verifier_action_critique_formellement", certificat, identite,
                                                 action=action if action in PROFIL_ACTIONS else None,
                                                 chemin=chemin_audit)
    return resultat


def tracer_certificat(outil: str, certificat: dict, identite, action: str | None = None, chemin=None) -> int | None:
    """Trace un certificat de preuve dans le journal AI Act (v1.24). Ne lève jamais."""
    try:
        from outils import conformite_ai_act
    except Exception:  # pragma: no cover - exécution hors dépôt
        return None
    prouve = certificat.get("verdict") == PROUVE_SUR
    return conformite_ai_act.enregistrer_decision_ia(
        outil, action=action, tenant_id=str(getattr(identite, "locataire_id", "defaut")),
        roles=list(getattr(identite, "roles", []) or []), entree={"empreinte": certificat.get("empreinte_entree")
                                                                   or certificat.get("empreinte_parametres")},
        sortie=certificat, score_confiance=1.0 if prouve else 0.0,
        sources_citees=[f"z3:{certificat['empreinte_certificat'][:16]}"],
        supervision_humaine_requise=not prouve, chemin=chemin)


# --------------------------------------------------------------------------- RBAC de l'outil MCP

CIBLES = ("rbac", "risque")
ROLES_VERIFICATION = frozenset({"analyste", "auditeur_ai_act", "auditeur", "conformite", "admin"})


def autoriser_verification(identite, jeton, cible: str, cle_secrete: str | None) -> tuple[bool, str]:
    """Jeton HMAC de l'identité (v1.21) ; preuves réservées aux rôles d'analyse, d'audit et d'administration."""
    from controle_acces import verifier_signature_identite

    if cible not in CIBLES:
        return False, "cible_inconnue"
    if not cle_secrete or len(cle_secrete) < 16:
        return False, "cle_non_configuree"
    if not isinstance(jeton, str) or not verifier_signature_identite(identite, jeton, cle_secrete):
        return False, "jeton_invalide"
    if not ROLES_VERIFICATION & set(identite.roles):
        return False, "role_non_autorise"
    return True, "ok"


if __name__ == "__main__":  # démonstration : python outils/verification_formelle_z3.py
    print(json.dumps(prouver_invariant_rbac_z3()["certificat"], indent=2, ensure_ascii=False))
    affaiblie = {"regles": [*POLITIQUE_RBAC_REFERENCE["regles"],
                            {"roles": ["admin"], "sensibilite_max": "secret", "inter_locataires": True}]}
    print(json.dumps(prouver_invariant_rbac_z3(affaiblie)["invariants"], indent=2, ensure_ascii=False))
