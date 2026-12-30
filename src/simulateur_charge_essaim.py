"""Simulateur de charge multi-agents et gouverneur thermique / FinOps (étape 118).

    from src.simulateur_charge_essaim import ProfilCharge, SimulateurChargeEssaim
    resultat = SimulateurChargeEssaim(ProfilCharge(100, 5, 2000, 500, 0.2, 1.0)).simuler()

Simulation à événements discrets, déterministe, sans réseau ni GPU. Tous les agents partent à t = 0, puis chacun envoie sa
mission suivante dès que la précédente est servie.

États du gouverneur, du moins au plus sévère :
- NOMINAL_LOCAL_FIRST : mission simple en local, mission complexe sur Opus.
- HYBRIDE_EQUILIBRE (VRAM > 60 % ou budget >= 50 %) : les complexes passent sur Sonnet ; si seule la VRAM est tendue, une simple
  sur deux déborde aussi sur Sonnet.
- DELESTAGE_ECO_LOCAL (VRAM > 85 % ou budget >= 80 %) : pression budgétaire, tout revient en local ; pression VRAM, les
  admissions locales attendent que l'occupation retombe à 75 %, et les complexes restent sur Sonnet, qui n'occupe pas de VRAM.
- COUPE_CIRCUIT_BUDGET : une réservation aurait dépassé le plafond. Elle est refusée et le cloud est fermé pour de bon.

Garantie. Un appel cloud n'est lancé qu'après réservation de son coût maximal, en picoeuros entiers, et un contexte local n'est
ouvert que s'il tient dans la VRAM. `prouver_invariants` soumet à Z3 les gardes mêmes que le gouverneur exécute.

Comptes. traitées = local + cloud. Délestées : la part du local que le gouverneur a détournée du cloud ou mise en attente. Refusées :
ni le local ni le cloud ne pouvaient les prendre. L'économie se mesure sur les seules missions traitées.

Limites. Mesurés : 63 tokens/s en génération (un essai), taille du modèle. Publics : tarifs et taux de `gouverneur_budget_agent`.
Supposés, donc à remplacer par des mesures : tout champ d'`HypothesesCharge` marqué ainsi. Les latences valent ce que valent ces
hypothèses. Aucun capteur de température n'est lu : la pression « thermique » est l'occupation de la VRAM. La qualité d'une mission
complexe servie par le modèle local n'est pas évaluée.

Commande : `python -m src.simulateur_charge_essaim --agents 100 --missions 5 --budget 1`.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import random
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from fractions import Fraction

import z3

from src.gouverneur_budget_agent import PICO, grille_tarifaire

VERSION = "118.1"
OPUS, SONNET = "claude-opus-5-6", "claude-sonnet-5-6"
SEUIL_VRAM_HYBRIDE, SEUIL_VRAM_DELESTAGE, SEUIL_VRAM_REPRISE = 60, 85, 75  # % de la VRAM
SEUIL_BUDGET_HYBRIDE, SEUIL_BUDGET_DELESTAGE = 50, 80  # % du plafond
MAX_MISSIONS = 200_000
MAX_TOKENS = 1_000_000
KIO = 1024


class ErreurSimulation(ValueError):
    """Profil invalide ou usage incohérent du gouverneur."""


class EtatGouverneur(StrEnum):
    NOMINAL_LOCAL_FIRST = "NOMINAL_LOCAL_FIRST"
    HYBRIDE_EQUILIBRE = "HYBRIDE_EQUILIBRE"
    DELESTAGE_ECO_LOCAL = "DELESTAGE_ECO_LOCAL"
    COUPE_CIRCUIT_BUDGET = "COUPE_CIRCUIT_BUDGET"


def _entier(valeur, nom: str, mini: int, maxi: int) -> None:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or not mini <= valeur <= maxi:
        raise ErreurSimulation(f"{nom} : entier de {mini} à {maxi} attendu, reçu {valeur!r}")


def _reel(valeur, nom: str, mini: float, maxi: float) -> None:
    if isinstance(valeur, bool) or not isinstance(valeur, (int, float)) or not mini <= valeur <= maxi:
        raise ErreurSimulation(f"{nom} : nombre de {mini} à {maxi} attendu, reçu {valeur!r}")


@dataclass(frozen=True)
class ProfilCharge:
    nb_agents: int
    missions_par_agent: int
    tokens_moyens_entree: int
    tokens_moyens_sortie: int
    ratio_complexite_haute: float
    budget_plafond_eur: float
    vram_max_mo: int = 12288  # RX 6700 XT

    def __post_init__(self):
        _entier(self.nb_agents, "nb_agents", 1, MAX_MISSIONS)
        _entier(self.missions_par_agent, "missions_par_agent", 1, MAX_MISSIONS)
        if self.total_missions > MAX_MISSIONS:
            raise ErreurSimulation(f"{self.total_missions} missions : {MAX_MISSIONS} au plus")
        _entier(self.tokens_moyens_entree, "tokens_moyens_entree", 1, MAX_TOKENS)
        _entier(self.tokens_moyens_sortie, "tokens_moyens_sortie", 1, MAX_TOKENS)
        _reel(self.ratio_complexite_haute, "ratio_complexite_haute", 0.0, 1.0)
        _reel(self.budget_plafond_eur, "budget_plafond_eur", 0.0, 1e6)
        _entier(self.vram_max_mo, "vram_max_mo", 0, 1 << 24)

    @property
    def total_missions(self) -> int:
        return self.nb_agents * self.missions_par_agent


@dataclass(frozen=True)
class HypothesesCharge:
    """Constantes du modèle de charge. « Supposé » : aucune mesure dans le dépôt."""

    debit_local_tok_s: float = 63.0  # mesuré (README, un essai) ; partagé entre les contextes actifs, sans gain de lot
    debit_lecture_local_tok_s: float = 500.0  # supposé
    modele_local_kio: int = math.ceil(4_683_074_336 / KIO)  # taille du fichier Qwen2.5-Coder-7B Q4_K_M
    tampon_calcul_kio: int = 300 * KIO  # supposé
    kv_kio_par_token: int = 56  # 28 couches x 512 valeurs x (K + V) x 2 octets (f16)
    contexte_max_local: int = 32_768
    premier_token_opus_s: float = 1.5  # supposé
    debit_opus_tok_s: float = 60.0  # supposé
    premier_token_sonnet_s: float = 1.0  # supposé
    debit_sonnet_tok_s: float = 80.0  # supposé
    dispersion_pct: int = 25  # supposé : écart maximal d'une mission à la moyenne de tokens

    def __post_init__(self):
        for nom in ("debit_local_tok_s", "debit_lecture_local_tok_s", "debit_opus_tok_s", "debit_sonnet_tok_s"):
            _reel(getattr(self, nom), nom, 1e-3, 1e9)
        for nom in ("premier_token_opus_s", "premier_token_sonnet_s"):
            _reel(getattr(self, nom), nom, 0.0, 3600.0)
        for nom in ("modele_local_kio", "tampon_calcul_kio"):
            _entier(getattr(self, nom), nom, 0, 1 << 34)
        _entier(self.kv_kio_par_token, "kv_kio_par_token", 1, 1 << 20)
        _entier(self.contexte_max_local, "contexte_max_local", 1, 1 << 24)
        _entier(self.dispersion_pct, "dispersion_pct", 0, 99)

    @property
    def socle_kio(self) -> int:
        """VRAM occupée par le modèle chargé, avant tout contexte."""
        return self.modele_local_kio + self.tampon_calcul_kio

    def contexte_kio(self, tokens: int) -> int:
        """VRAM d'un contexte, réservée par blocs de 256 tokens."""
        return math.ceil(tokens / 256) * 256 * self.kv_kio_par_token


@dataclass(frozen=True)
class ResultatSimulationEssaim:
    missions_traitees: int
    missions_local_vulkan: int
    missions_cloud_api: int
    missions_delestees: int
    cout_total_eur: float
    economie_vs_tout_cloud_pct: float
    pic_vram_mo: int
    latence_p50_ms: float
    latence_p99_ms: float
    etat_final: EtatGouverneur
    invariant_budget_respecte: bool
    invariant_vram_respecte: bool
    empreinte_sha256: str = ""
    missions_refusees: int = 0
    etats_traverses: tuple[EtatGouverneur, ...] = ()  # par ordre de première apparition


# ------------------------------------------------------------------------------------------------- gardes et preuve
def garde_budget(engage, cout_max, plafond):
    """Vraie si la réservation tient sous le plafond. Accepte des entiers comme des termes Z3."""
    return engage + cout_max <= plafond


def garde_vram(occupee, besoin, capacite):
    """Vraie si l'allocation tient dans la VRAM. Accepte des entiers comme des termes Z3."""
    return occupee + besoin <= capacite


def prouver_invariants(budget: Callable = garde_budget, vram: Callable = garde_vram) -> dict[str, bool]:
    """Preuve par récurrence, pour toute suite d'opérations : vrai si Z3 ne trouve aucun contre-exemple."""
    plafond, regle, reserve, cout_max, cout, occupee, besoin, capacite = z3.Ints(
        "plafond regle reserve cout_max cout occupee besoin capacite"
    )

    def sous_plafond(r, v):
        return z3.And(r >= 0, v >= 0, r + v <= plafond)

    def en_vram(o):
        return z3.And(o >= 0, o <= capacite)

    obligations = {
        "BUDGET_INITIAL": z3.Implies(plafond >= 0, sous_plafond(z3.IntVal(0), z3.IntVal(0))),
        "BUDGET_RESERVATION": z3.Implies(
            z3.And(sous_plafond(regle, reserve), cout_max >= 0, budget(regle + reserve, cout_max, plafond)),
            sous_plafond(regle, reserve + cout_max),
        ),
        "BUDGET_REGLEMENT": z3.Implies(
            z3.And(sous_plafond(regle, reserve), cout >= 0, cout <= cout_max, cout_max <= reserve),
            sous_plafond(regle + cout, reserve - cout_max),
        ),
        "VRAM_ALLOCATION": z3.Implies(
            z3.And(en_vram(occupee), besoin >= 0, vram(occupee, besoin, capacite)), en_vram(occupee + besoin)
        ),
        "VRAM_LIBERATION": z3.Implies(
            z3.And(en_vram(occupee), besoin >= 0, besoin <= occupee), en_vram(occupee - besoin)
        ),
    }
    verdicts = {}
    for nom, obligation in obligations.items():
        solveur = z3.Solver()
        solveur.add(z3.Not(obligation))
        verdicts[nom] = solveur.check() == z3.unsat
    return verdicts


# ------------------------------------------------------------------------------------------------- gouverneur
class GouverneurThermiqueFinOps:
    """Tient le budget (picoeuros) et la VRAM (Kio) en entiers, et en déduit l'état et le routage."""

    def __init__(self, budget_plafond_eur: float, vram_max_mo: int, hypotheses: HypothesesCharge | None = None):
        _reel(budget_plafond_eur, "budget_plafond_eur", 0.0, 1e6)
        _entier(vram_max_mo, "vram_max_mo", 0, 1 << 24)
        self.hypotheses = hypotheses or HypothesesCharge()
        self.plafond = math.floor(Fraction(budget_plafond_eur) * PICO)
        self.capacite = vram_max_mo * KIO
        self.regle = self.reserve = self.pic_engage = 0
        self.local_disponible = garde_vram(0, self.hypotheses.socle_kio, self.capacite)
        self.occupee = self.hypotheses.socle_kio if self.local_disponible else 0
        self.pic_vram = self.occupee
        self.contextes = 0
        self._coupe = self._vram_saturee = False
        self._simples_en_tension = 0
        self.etat = EtatGouverneur.NOMINAL_LOCAL_FIRST
        self.transitions: list[EtatGouverneur] = [self.etat]
        self._actualiser()

    @property
    def engage(self) -> int:
        return self.regle + self.reserve

    def _budget_atteint(self, seuil_pct: int) -> bool:
        return self.engage > 0 and self.engage * 100 >= seuil_pct * self.plafond

    def _vram_depasse(self, seuil_pct: int) -> bool:
        return self.occupee * 100 > seuil_pct * self.capacite

    def _actualiser(self) -> None:
        self._vram_saturee = self._vram_depasse(SEUIL_VRAM_REPRISE if self._vram_saturee else SEUIL_VRAM_DELESTAGE)
        if self._coupe:
            etat = EtatGouverneur.COUPE_CIRCUIT_BUDGET
        elif self._vram_saturee or self._budget_atteint(SEUIL_BUDGET_DELESTAGE):
            etat = EtatGouverneur.DELESTAGE_ECO_LOCAL
        elif self._vram_depasse(SEUIL_VRAM_HYBRIDE) or self._budget_atteint(SEUIL_BUDGET_HYBRIDE):
            etat = EtatGouverneur.HYBRIDE_EQUILIBRE
        else:
            etat = EtatGouverneur.NOMINAL_LOCAL_FIRST
        if etat is not self.etat:
            self.etat = etat
            self.transitions.append(etat)

    # budget
    def reserver(self, cout_max: int) -> bool:
        """Réserve le coût maximal d'un appel cloud. Un refus déclenche le coupe-circuit, définitif."""
        if cout_max < 0:
            raise ErreurSimulation("coût négatif")
        if self._coupe or not garde_budget(self.engage, cout_max, self.plafond):
            self._coupe = True
            self._actualiser()
            return False
        self.reserve += cout_max
        self.pic_engage = max(self.pic_engage, self.engage)
        self._actualiser()
        return True

    def regler(self, cout_max: int, cout: int) -> None:
        """Remplace une réservation par le coût constaté, jamais supérieur."""
        if not 0 <= cout <= cout_max <= self.reserve:
            raise ErreurSimulation("règlement supérieur à la réservation, ou sans réservation")
        self.reserve -= cout_max
        self.regle += cout
        self._actualiser()

    # VRAM
    def hebergeable(self, tokens: int) -> bool:
        """Le contexte tiendrait-il sur le GPU, seul avec le modèle ?"""
        return (
            self.local_disponible
            and tokens <= self.hypotheses.contexte_max_local
            and garde_vram(self.hypotheses.socle_kio, self.hypotheses.contexte_kio(tokens), self.capacite)
        )

    def allouer(self, besoin: int) -> bool:
        """Ouvre un contexte local. Gelé en saturation, sauf si le GPU est libre : sinon la file ne se viderait jamais."""
        if besoin < 0:
            raise ErreurSimulation("allocation négative")
        gel = self._vram_saturee and self.contextes > 0
        if gel or not self.local_disponible or not garde_vram(self.occupee, besoin, self.capacite):
            return False
        self.occupee += besoin
        self.contextes += 1
        self.pic_vram = max(self.pic_vram, self.occupee)
        self._actualiser()
        return True

    def liberer(self, besoin: int) -> None:
        if not self.contextes or not 0 <= besoin <= self.occupee - self.hypotheses.socle_kio:
            raise ErreurSimulation("libération sans allocation")
        self.occupee -= besoin
        self.contextes -= 1
        self._actualiser()

    # routage
    def modele_cloud(self, complexe: bool, hebergeable: bool) -> str | None:
        """Modèle cloud voulu dans l'état courant, ou None pour le local."""
        if self._coupe:
            return None
        if not hebergeable:
            return OPUS if complexe and self.etat is EtatGouverneur.NOMINAL_LOCAL_FIRST else SONNET
        if self._budget_atteint(SEUIL_BUDGET_DELESTAGE):
            return None
        if complexe:
            return OPUS if self.etat is EtatGouverneur.NOMINAL_LOCAL_FIRST else SONNET
        if self.etat is EtatGouverneur.HYBRIDE_EQUILIBRE and not self._budget_atteint(SEUIL_BUDGET_HYBRIDE):
            self._simples_en_tension += 1
            return SONNET if self._simples_en_tension % 2 == 0 else None
        return None

    @property
    def budget_respecte(self) -> bool:
        return 0 <= self.regle <= self.pic_engage <= self.plafond

    @property
    def vram_respectee(self) -> bool:
        return 0 <= self.occupee <= self.pic_vram <= self.capacite


# ------------------------------------------------------------------------------------------------- simulateur
@dataclass(slots=True)
class _Mission:
    agent: int
    entree: int
    sortie: int
    complexe: bool
    debut: float = 0.0
    contexte: int = 0
    modele: str = ""
    cout_max: int = 0
    delestee: bool = False


def centile(valeurs: Sequence[float], pct: int) -> float:
    """Centile au plus proche rang : la plus petite valeur observée qui couvre au moins `pct` % de l'échantillon."""
    _entier(pct, "pct", 1, 100)
    if not valeurs:
        return 0.0
    return sorted(valeurs)[(pct * len(valeurs) + 99) // 100 - 1]


def calculer_empreinte(
    profil: ProfilCharge, resultat: ResultatSimulationEssaim, hypotheses: HypothesesCharge | None = None, graine: int = 118
) -> str:
    """SHA-256 du JSON canonique : version, profil, hypothèses, graine et résultat sans son empreinte."""
    corps = asdict(resultat)
    del corps["empreinte_sha256"]
    charge = {
        "version": VERSION,
        "profil": asdict(profil),
        "hypotheses": asdict(hypotheses or HypothesesCharge()),
        "graine": graine,
        "resultat": corps,
    }
    return hashlib.sha256(json.dumps(charge, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class SimulateurChargeEssaim:
    """Joue un profil de charge. Même profil, mêmes hypothèses et même graine : même résultat, même empreinte."""

    def __init__(self, profil: ProfilCharge, hypotheses: HypothesesCharge | None = None, graine: int = 118):
        _entier(graine, "graine", 0, 1 << 63)
        self.profil, self.hypotheses, self.graine = profil, hypotheses or HypothesesCharge(), graine
        self.tarifs = grille_tarifaire()
        self.sortie_max = profil.tokens_moyens_sortie + self._ecart(profil.tokens_moyens_sortie)
        self.gouverneur = GouverneurThermiqueFinOps(profil.budget_plafond_eur, profil.vram_max_mo, self.hypotheses)
        self.latences_ms: list[float] = []

    def _ecart(self, moyenne: int) -> int:
        return moyenne * self.hypotheses.dispersion_pct // 100

    def cout(self, modele: str, entree: int, sortie: int) -> int:
        """Coût d'un appel cloud, en picoeuros."""
        tarif = self.tarifs[modele].pour(entree)
        return entree * tarif.entree + sortie * tarif.sortie

    def generer_missions(self) -> list[_Mission]:
        """Missions par tours d'agents. Les écarts vont par paires opposées, ce qui conserve les moyennes demandées."""
        p, total = self.profil, self.profil.total_missions
        ratio = Fraction(str(p.ratio_complexite_haute))
        alea = random.Random(self.graine)  # nosec B311 : simulation, aucun usage cryptographique
        ecart_e, ecart_s = self._ecart(p.tokens_moyens_entree), self._ecart(p.tokens_moyens_sortie)
        missions, de, ds = [], 0, 0
        for i in range(total):
            if i % 2:
                de, ds = -de, -ds
            elif i == total - 1:
                de = ds = 0
            else:
                de, ds = alea.randint(-ecart_e, ecart_e), alea.randint(-ecart_s, ecart_s)
            missions.append(
                _Mission(
                    i % p.nb_agents,
                    p.tokens_moyens_entree + de,
                    p.tokens_moyens_sortie + ds,
                    math.floor((i + 1) * ratio) > math.floor(i * ratio),
                )
            )
        return missions

    def _duree_cloud(self, m: _Mission) -> float:
        h = self.hypotheses
        if m.modele == OPUS:
            return h.premier_token_opus_s + m.sortie / h.debit_opus_tok_s
        return h.premier_token_sonnet_s + m.sortie / h.debit_sonnet_tok_s

    def simuler(self) -> ResultatSimulationEssaim:
        p, h = self.profil, self.hypotheses
        g = self.gouverneur = GouverneurThermiqueFinOps(p.budget_plafond_eur, p.vram_max_mo, h)
        toutes = self.generer_missions()
        a_faire = [deque(toutes[a :: p.nb_agents]) for a in range(p.nb_agents)]
        attente: deque[_Mission] = deque()
        nuage: list[tuple[float, int, _Mission]] = []  # (fin, rang, mission)
        gpu: list[tuple[float, int, _Mission]] = []  # (travail cumulé à atteindre, rang, mission)
        latences: list[float] = []
        maintenant = travail = 0.0  # `travail` : secondes de GPU reçues par chaque contexte actif depuis le départ
        rang = local = cloud = delestees = refusees = cout_reference = 0

        def demarrer_local(m: _Mission) -> bool:
            nonlocal rang
            if not g.allouer(m.contexte):
                return False
            rang += 1
            charge = m.entree / h.debit_lecture_local_tok_s + m.sortie / h.debit_local_tok_s
            heapq.heappush(gpu, (travail + charge, rang, m))
            return True

        def soumettre(m: _Mission) -> bool:
            """Route une mission ; faux si ni le local ni le cloud ne peuvent la prendre."""
            nonlocal rang
            m.debut = maintenant
            # le contexte est dimensionné sur la sortie maximale : la longueur réelle n'est pas connue d'avance
            tokens = m.entree + self.sortie_max
            hebergeable = g.hebergeable(tokens)
            modele = g.modele_cloud(m.complexe, hebergeable)
            if modele:
                cout_max = self.cout(modele, m.entree, self.sortie_max)
                if g.reserver(cout_max):
                    m.modele, m.cout_max = modele, cout_max
                    rang += 1
                    heapq.heappush(nuage, (maintenant + self._duree_cloud(m), rang, m))
                    return True
            if not hebergeable:
                return False
            m.contexte = h.contexte_kio(tokens)
            m.delestee = m.complexe or modele is not None
            if attente or not demarrer_local(m):
                m.delestee = True
                attente.append(m)
            return True

        def prochaine(agent: int) -> None:
            nonlocal refusees
            while a_faire[agent] and not soumettre(a_faire[agent].popleft()):
                refusees += 1

        for agent in range(p.nb_agents):
            prochaine(agent)
        while nuage or gpu:
            fin_gpu = maintenant + max(0.0, gpu[0][0] - travail) * len(gpu) if gpu else math.inf
            if nuage and nuage[0][0] <= fin_gpu:
                fin, _, m = heapq.heappop(nuage)
                if gpu:
                    travail += (fin - maintenant) / len(gpu)
                maintenant = fin
                g.regler(m.cout_max, self.cout(m.modele, m.entree, m.sortie))
                cloud += 1
            else:
                maintenant = fin_gpu
                travail, _, m = heapq.heappop(gpu)
                g.liberer(m.contexte)
                local += 1
                delestees += m.delestee
            latences.append(round((maintenant - m.debut) * 1000, 3))
            cout_reference += self.cout(OPUS if m.complexe else SONNET, m.entree, m.sortie)
            while attente and demarrer_local(attente[0]):
                attente.popleft()
            prochaine(m.agent)

        if attente or local + cloud + refusees != p.total_missions:
            raise RuntimeError("simulation incohérente : des missions ont été perdues")
        self.latences_ms = latences
        resultat = ResultatSimulationEssaim(
            missions_traitees=local + cloud,
            missions_local_vulkan=local,
            missions_cloud_api=cloud,
            missions_delestees=delestees,
            cout_total_eur=g.regle / PICO,  # non arrondi : un arrondi pourrait repasser au-dessus du plafond
            economie_vs_tout_cloud_pct=round(100 * (1 - g.regle / cout_reference), 4) if cout_reference else 0.0,
            pic_vram_mo=math.ceil(g.pic_vram / KIO),
            latence_p50_ms=centile(latences, 50),
            latence_p99_ms=centile(latences, 99),
            etat_final=g.etat,
            invariant_budget_respecte=g.budget_respecte and g.reserve == 0 and g.regle / PICO <= p.budget_plafond_eur,
            invariant_vram_respecte=g.vram_respectee,
            missions_refusees=refusees,
            etats_traverses=tuple(dict.fromkeys(g.transitions)),
        )
        return replace(resultat, empreinte_sha256=calculer_empreinte(p, resultat, h, self.graine))


def main(arguments: Sequence[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Simule une rafale de missions multi-agents sous gouverneur FinOps.")
    analyseur.add_argument("--agents", type=int, default=100)
    analyseur.add_argument("--missions", type=int, default=5)
    analyseur.add_argument("--entree", type=int, default=2000)
    analyseur.add_argument("--sortie", type=int, default=500)
    analyseur.add_argument("--ratio", type=float, default=0.2)
    analyseur.add_argument("--budget", type=float, default=1.0)
    analyseur.add_argument("--vram", type=int, default=12288)
    a = analyseur.parse_args(arguments)
    try:
        profil = ProfilCharge(a.agents, a.missions, a.entree, a.sortie, a.ratio, a.budget, a.vram)
    except ErreurSimulation as erreur:
        analyseur.error(str(erreur))
    print(json.dumps(asdict(SimulateurChargeEssaim(profil).simuler()), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
