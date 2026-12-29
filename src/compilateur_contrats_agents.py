"""Compilateur de contrats agentiques (étape 116) : cohérence d'un contrat et contrôle de chaque action, jugés par Z3.

    from src.compilateur_contrats_agents import ActionAgentProposee, CompilateurContratsZ3, ContratAgent
    compilateur = CompilateurContratsZ3()
    coherent, contradictions = compilateur.compiler_et_verifier_coherence(contrat)
    preuve = compilateur.evaluer_action(contrat, action)

Compilation. Un contrat est cohérent si Z3 trouve au moins une exécution qui respecte toutes ses règles. Sinon, chaque contradiction
est nommée (« CODE : détail »).

Évaluation. Les faits (contrat et action) sont affirmés, puis chaque règle est soumise au solveur. Seule une réponse `sat` autorise :
un `unknown`, un délai dépassé, un nombre non fini ou un contrat incohérent bloquent l'action.

Exactitude. Les montants sont lus en décimal exact (0.1 vaut 1/10) : pas d'erreur d'arrondi binaire au ras d'un seuil. Les textes
sont comparés à l'identique en Python puis numérotés, car le type String de Z3 interprète les séquences d'échappement : deux noms
d'outils différents pourraient y devenir égaux.

Limites. Z3 prouve le respect des règles à partir des faits déclarés par l'appelant (solde, appels, présence de données personnelles),
pas leur vérité. L'empreinte SHA-256 permet de détecter une altération, mais n'authentifie pas son auteur : ce n'est pas une signature
à clé.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, fields
from decimal import Decimal
from enum import Enum
from fractions import Fraction
from typing import Any

import z3

SCHEMA = "contrat-agent/1"
DELAI_Z3_MS = 2_000


@dataclass(frozen=True)
class ContratAgent:
    agent_id: str
    role: str
    budget_max_eur: float
    cout_unitaire_max_eur: float
    plancher_securite_eur: float
    outils_autorises: set[str]
    outils_interdits: set[str]
    outils_validation_humaine: set[str]
    domaine_autorise: str
    max_appels_par_mission: int

    def __post_init__(self) -> None:
        _exiger_textes(self, "agent_id", "role", "domaine_autorise")
        for nom in ("outils_autorises", "outils_interdits", "outils_validation_humaine"):
            outils = getattr(self, nom)
            # Une chaîne seule serait lue lettre par lettre : l'interdiction serait perdue sans bruit.
            if isinstance(outils, str) or not all(isinstance(outil, str) for outil in outils):
                raise TypeError(f"{nom} doit être un ensemble de chaînes")
            object.__setattr__(self, nom, set(outils))


@dataclass(frozen=True)
class ActionAgentProposee:
    action_id: str
    agent_id: str
    outil: str
    cout_estime_eur: float
    solde_actuel_eur: float
    appels_deja_effectues: int
    domaine_cible: str
    contient_donnees_personnelles: bool
    anonymisation_active: bool

    def __post_init__(self) -> None:
        _exiger_textes(self, "action_id", "agent_id", "outil", "domaine_cible")


class VerdictContrat(Enum):
    AUTORISE = "AUTORISE"
    VALIDATION_HUMAINE_REQUISE = "VALIDATION_HUMAINE_REQUISE"
    BLOQUE_VIOLATION_CONTRAT = "BLOQUE_VIOLATION_CONTRAT"


@dataclass(frozen=True)
class PreuveEvaluationContrat:
    verdict: VerdictContrat
    sat_z3: bool
    regles_violees: list[str]
    explication_claire: str
    empreinte_sha256: str
    latence_ms: float


def _exiger_textes(objet: Any, *noms: str) -> None:
    for nom in noms:
        if not isinstance(getattr(objet, nom), str):
            raise TypeError(f"{nom} doit être une chaîne")


def _montant(valeur: Any) -> Fraction | None:
    """Valeur décimale exacte, ou None si elle n'est pas un nombre fini."""
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float, Decimal)):
        return None
    try:
        return Fraction(str(valeur))
    except ValueError:
        return None


def _entier(valeur: Any) -> int | None:
    return valeur if isinstance(valeur, int) and not isinstance(valeur, bool) else None


def _canonique(valeur: Any) -> Any:
    if isinstance(valeur, (str, bool)):
        return valeur
    if isinstance(valeur, set):
        return sorted(valeur)
    montant = _montant(valeur)
    return {"invalide": repr(valeur)} if montant is None else {"nombre": str(montant)}


def _empreinte(contrat: ContratAgent, action: ActionAgentProposee, verdict: VerdictContrat, sat: bool, regles: list[str]) -> str:
    corps = {
        "schema": SCHEMA,
        "contrat": {champ.name: _canonique(getattr(contrat, champ.name)) for champ in fields(contrat)},
        "action": {champ.name: _canonique(getattr(action, champ.name)) for champ in fields(action)},
        "verdict": verdict.value,
        "sat_z3": sat,
        "regles_violees": regles,
    }
    return hashlib.sha256(json.dumps(corps, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class _Modele:
    """Un contrat, et au besoin une action, traduits en contraintes dans un contexte Z3 isolé (sûr entre fils d'exécution)."""

    def __init__(self, contrat: ContratAgent, delai_ms: int) -> None:
        self.contrat = contrat
        self.ctx = z3.Context()
        self.solveur = z3.Solver(ctx=self.ctx)
        self.solveur.set("timeout", delai_ms)
        self._numeros: dict[str, int] = {}
        self.budget, self.cout_max, self.plancher, self.cout, self.solde = z3.Reals(
            "budget_max cout_unitaire_max plancher cout_estime solde_actuel", self.ctx)
        self.appels_max, self.appels, self.agent, self.outil, self.domaine = z3.Ints(
            "appels_max appels_effectues agent outil domaine", self.ctx)
        self.personnelles, self.anonymisees, self.valeurs_valides = z3.Bools(
            "donnees_personnelles anonymisation valeurs_valides", self.ctx)
        self._invalides: list[str] = []
        self._fixer_nombre(self.budget, "budget_max_eur", _montant(contrat.budget_max_eur))
        self._fixer_nombre(self.cout_max, "cout_unitaire_max_eur", _montant(contrat.cout_unitaire_max_eur))
        self._fixer_nombre(self.plancher, "plancher_securite_eur", _montant(contrat.plancher_securite_eur))
        self._fixer_nombre(self.appels_max, "max_appels_par_mission", _entier(contrat.max_appels_par_mission))

    @property
    def invalides(self) -> str:
        return ", ".join(self._invalides)

    def _fixer_nombre(self, symbole: z3.ArithRef, nom: str, valeur: Fraction | int | None) -> None:
        if valeur is None:
            self._invalides.append(nom)
        else:
            fabrique = z3.RealVal if symbole.is_real() else z3.IntVal
            self.solveur.add(symbole == fabrique(str(valeur), self.ctx))

    def _numero(self, texte: str) -> int:
        return self._numeros.setdefault(texte, len(self._numeros))

    def _appartient(self, outils: set[str]) -> z3.BoolRef:
        return z3.Or([z3.BoolVal(False, self.ctx), *(self.outil == self._numero(outil) for outil in sorted(outils))])

    def fixer_action(self, action: ActionAgentProposee) -> None:
        self._fixer_nombre(self.cout, "cout_estime_eur", _montant(action.cout_estime_eur))
        self._fixer_nombre(self.solde, "solde_actuel_eur", _montant(action.solde_actuel_eur))
        self._fixer_nombre(self.appels, "appels_deja_effectues", _entier(action.appels_deja_effectues))
        self.solveur.add(
            self.agent == self._numero(action.agent_id),
            self.outil == self._numero(action.outil),
            self.domaine == self._numero(action.domaine_cible),
            # Dans le doute (valeur non booléenne), les données sont personnelles et ne sont pas anonymisées.
            self.personnelles == (action.contient_donnees_personnelles is not False),
            self.anonymisees == (action.anonymisation_active is True),
        )

    def regles_contrat(self) -> dict[str, z3.BoolRef]:
        return {
            "VALEUR_NUMERIQUE_INVALIDE": self.valeurs_valides,
            "BUDGET_NEGATIF": self.budget >= 0,
            "COUT_UNITAIRE_NEGATIF": self.cout_max >= 0,
            "COUT_UNITAIRE_SUPERIEUR_AU_BUDGET": self.cout_max <= self.budget,
            "PLANCHER_SUPERIEUR_AU_BUDGET": self.plancher <= self.budget,
            "APPELS_MAX_INFERIEUR_A_UN": self.appels_max >= 1,
            "AUCUN_OUTIL_AUTORISE": self._appartient(self.contrat.outils_autorises),
        }

    def regles_action(self) -> dict[str, z3.BoolRef]:
        return {
            "VALEUR_NUMERIQUE_INVALIDE": self.valeurs_valides,
            "AGENT_NON_TITULAIRE": self.agent == self._numero(self.contrat.agent_id),
            "OUTIL_NON_AUTORISE": self._appartient(self.contrat.outils_autorises),
            "OUTIL_INTERDIT": z3.Not(self._appartient(self.contrat.outils_interdits)),
            "COUT_NEGATIF": self.cout >= 0,
            "COUT_UNITAIRE_DEPASSE": self.cout <= self.cout_max,
            "PLANCHER_SECURITE_FRANCHI": self.solde - self.cout >= self.plancher,
            "COMPTEUR_APPELS_NEGATIF": self.appels >= 0,
            "QUOTA_APPELS_DEPASSE": self.appels + 1 <= self.appels_max,
            "DOMAINE_NON_AUTORISE": self.domaine == self._numero(self.contrat.domaine_autorise),
            "DONNEES_PERSONNELLES_NON_ANONYMISEES": z3.Implies(self.personnelles, self.anonymisees),
        }

    def juger(self, regles: dict[str, z3.BoolRef]) -> tuple[bool, list[str]]:
        """(toutes les règles tiennent ensemble, codes des règles que les faits rendent fausses)."""
        self.solveur.push()
        self.solveur.add(self.valeurs_valides == (not self._invalides))
        try:
            if self.solveur.check(*self._reperer(regles)) == z3.sat:
                return True, []
            violees = [code for code in regles if self.solveur.check(z3.Bool(f"regle_{code}", self.ctx)) != z3.sat]
            return False, violees or ["DECISION_Z3_INDETERMINEE"]
        finally:
            self.solveur.pop()

    def _reperer(self, regles: dict[str, z3.BoolRef]) -> list[z3.BoolRef]:
        reperes = []
        for code, regle in regles.items():
            repere = z3.Bool(f"regle_{code}", self.ctx)
            self.solveur.add(z3.Implies(repere, regle))
            reperes.append(repere)
        return reperes

    def outils_contradictoires(self) -> tuple[bool, list[str]]:
        """(énumération complète, outils que Z3 trouve à la fois autorisés et interdits)."""
        self.solveur.push()
        try:
            self.solveur.add(self._appartient(self.contrat.outils_autorises), self._appartient(self.contrat.outils_interdits))
            noms = {numero: texte for texte, numero in self._numeros.items()}
            trouves: list[str] = []
            while (reponse := self.solveur.check()) == z3.sat:
                numero = self.solveur.model()[self.outil].as_long()
                trouves.append(noms[numero])
                self.solveur.add(self.outil != numero)
            return reponse == z3.unsat, sorted(trouves)
        finally:
            self.solveur.pop()

    def execution_possible(self) -> bool:
        """Existe-t-il une action conforme, partant d'un solde qui ne dépasse pas le budget ?"""
        self.solveur.push()
        try:
            self.solveur.add(self.valeurs_valides, self.solde <= self.budget, *self.regles_action().values())
            return self.solveur.check() == z3.sat
        finally:
            self.solveur.pop()


class CompilateurContratsZ3:
    """Vérifie un contrat avant exécution, puis chaque action demandée par l'agent."""

    def __init__(self, delai_z3_ms: int = DELAI_Z3_MS) -> None:
        self.delai_z3_ms = delai_z3_ms

    def compiler_et_verifier_coherence(self, contrat: ContratAgent) -> tuple[bool, list[str]]:
        """(True, []) si une exécution valide existe, sinon (False, liste des contradictions « CODE : détail »)."""
        modele = _Modele(contrat, self.delai_z3_ms)
        _, codes = modele.juger(modele.regles_contrat())
        details = {
            "VALEUR_NUMERIQUE_INVALIDE": f"nombre absent, non fini ou du mauvais type ({modele.invalides})",
            "BUDGET_NEGATIF": f"le budget ({contrat.budget_max_eur} EUR) est négatif",
            "COUT_UNITAIRE_NEGATIF": f"le coût unitaire maximal ({contrat.cout_unitaire_max_eur} EUR) est négatif",
            "COUT_UNITAIRE_SUPERIEUR_AU_BUDGET": f"le coût unitaire maximal ({contrat.cout_unitaire_max_eur} EUR) dépasse le budget "
                                                 f"({contrat.budget_max_eur} EUR)",
            "PLANCHER_SUPERIEUR_AU_BUDGET": f"le plancher de sécurité ({contrat.plancher_securite_eur} EUR) dépasse le budget "
                                            f"({contrat.budget_max_eur} EUR)",
            "APPELS_MAX_INFERIEUR_A_UN": f"le quota ({contrat.max_appels_par_mission}) ne permet aucun appel",
            "AUCUN_OUTIL_AUTORISE": "la liste des outils autorisés est vide",
            "DECISION_Z3_INDETERMINEE": "le solveur n'a pas conclu dans le délai imparti",
        }
        contradictions = [f"{code} : {details[code]}" for code in codes]
        complet, outils = modele.outils_contradictoires()
        contradictions += [f"OUTIL_AUTORISE_ET_INTERDIT : l'outil « {outil} » est à la fois autorisé et interdit" for outil in outils]
        if not complet:
            contradictions.append("DECISION_Z3_INDETERMINEE : la recherche d'outils contradictoires n'a pas abouti")
        # Un contrat sans contradiction nommée doit encore exhiber une exécution valide.
        if not contradictions and not modele.execution_possible():
            contradictions.append("AUCUNE_EXECUTION_VALIDE : aucune action ne peut respecter toutes les règles du contrat")
        return not contradictions, contradictions

    def evaluer_action(self, contrat: ContratAgent, action: ActionAgentProposee) -> PreuveEvaluationContrat:
        """Verdict sur une action, avec les règles violées, leur explication et l'empreinte SHA-256 du tout."""
        debut = time.perf_counter()
        coherent, contradictions = self.compiler_et_verifier_coherence(contrat)
        modele = _Modele(contrat, self.delai_z3_ms)
        modele.fixer_action(action)
        conforme, violees = modele.juger(modele.regles_action())
        sat = coherent and conforme
        if not coherent:
            violees = ["CONTRAT_INCOHERENT", *violees]

        if not sat:
            verdict = VerdictContrat.BLOQUE_VIOLATION_CONTRAT
            details = self._details_action(contrat, action, modele.invalides, contradictions)
            explication = "Action bloquée. " + " ; ".join(f"{code} : {details[code]}" for code in violees) + "."
        elif action.outil in contrat.outils_validation_humaine:
            verdict = VerdictContrat.VALIDATION_HUMAINE_REQUISE
            explication = (f"Toutes les règles sont respectées, mais l'outil « {action.outil} » exige l'accord d'un humain avant "
                           "exécution (Art. 22 RGPD / AI Act).")
        else:
            verdict = VerdictContrat.AUTORISE
            explication = f"Toutes les règles du contrat sont respectées : l'outil « {action.outil} » peut être exécuté."

        empreinte = _empreinte(contrat, action, verdict, sat, violees)
        return PreuveEvaluationContrat(verdict, sat, violees, explication, empreinte, (time.perf_counter() - debut) * 1_000)

    @staticmethod
    def _details_action(contrat: ContratAgent, action: ActionAgentProposee, invalides: str, contradictions: list[str]) -> dict[str, str]:
        return {
            "CONTRAT_INCOHERENT": f"le contrat est contradictoire ({' | '.join(contradictions)})",
            "VALEUR_NUMERIQUE_INVALIDE": f"nombre absent, non fini ou du mauvais type ({invalides})",
            "AGENT_NON_TITULAIRE": f"l'agent « {action.agent_id} » n'est pas le titulaire du contrat (« {contrat.agent_id} »)",
            "OUTIL_NON_AUTORISE": f"l'outil « {action.outil} » ne figure pas parmi les outils autorisés",
            "OUTIL_INTERDIT": f"l'outil « {action.outil} » est interdit",
            "COUT_NEGATIF": f"le coût estimé ({action.cout_estime_eur} EUR) est négatif",
            "COUT_UNITAIRE_DEPASSE": f"le coût estimé ({action.cout_estime_eur} EUR) dépasse le maximum par action "
                                     f"({contrat.cout_unitaire_max_eur} EUR)",
            "PLANCHER_SECURITE_FRANCHI": f"un solde de {action.solde_actuel_eur} EUR moins {action.cout_estime_eur} EUR passe sous le "
                                         f"plancher de {contrat.plancher_securite_eur} EUR",
            "COMPTEUR_APPELS_NEGATIF": f"le nombre d'appels déjà effectués ({action.appels_deja_effectues}) est négatif",
            "QUOTA_APPELS_DEPASSE": f"{action.appels_deja_effectues} appels déjà effectués pour un quota de "
                                    f"{contrat.max_appels_par_mission}",
            "DOMAINE_NON_AUTORISE": f"le domaine « {action.domaine_cible} » n'est pas « {contrat.domaine_autorise} »",
            "DONNEES_PERSONNELLES_NON_ANONYMISEES": "des données personnelles sortiraient sans anonymisation (RGPD)",
            "DECISION_Z3_INDETERMINEE": "le solveur n'a pas conclu dans le délai imparti",
        }
