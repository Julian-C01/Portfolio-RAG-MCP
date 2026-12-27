"""Oiseaux du lac Stymphale (v1.56, étape 67) : plafonds, priorité stricte, réserve, remblai, préemption,
vieillissement, coalescence, seaux, disjoncteur, preuves Z3, simulation, exécution réelle dans des fils, latence et
outil MCP. L'oracle `rejouer` refait l'occupation et les files à partir du seul journal, sans passer par les compteurs
du module."""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import random
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import z3

from src import stymphale_ordonnanceur_essaim as st

RACINE = Path(__file__).resolve().parents[1]
C, P, A, F = st.NIVEAUX
LARGE = {nom: {"capacite": 100_000, "debit_par_s": 100_000} for nom in st.NIVEAUX}
MS = 1_000


def _limites(**champs) -> st.Limites:
    return st.Limites.lire({"seaux": LARGE, **champs})


def _d(ident: str, priorite: str = P, **champs) -> dict:
    return {"id": ident, "priorite": priorite, **champs}


def _demande(ident: str, priorite: str = P, **champs) -> st.Demande:
    return st.Demande.lire(_d(ident, priorite, **champs))


def _jouer(demandes: list, **limites) -> tuple:
    return st.simuler(st.lire_demandes(demandes), _limites(**limites), trace=True)[:2]


def _departs(noyau) -> list:
    return [e[3] for e in noyau.trace if e[1] == "LANCEE"]


def _debuts(suivis: dict) -> dict:
    return {ident: suivi.debut_us / MS for ident, suivi in suivis.items() if suivi.debut_us is not None}


def rejouer(trace: list, limites: st.Limites) -> dict:
    """Refait tout à partir du journal : occupation exacte à chaque lancement, ordre des files, retard des têtes."""
    fenetre = limites.fenetre_budget_ms * MS
    besoins, critiques, passes = {}, {}, []                 # exécutions en cours ; (échéance, tokens, critique)
    files, tetes = [deque() for _ in range(4)], {}          # tetes : critique bloquée -> occupants à ce moment
    fins, meneur_de, niveau_de, pics, membres = {}, {}, {}, [0] * 4, {}

    def occupation(t: int, sauf_critique: bool) -> list:
        total = [sum(b[r] for n, b in besoins.items() if not (sauf_critique and critiques[n])) for r in range(4)]
        total[3] += sum(tokens for fin, tokens, critique in passes if fin > t and not (sauf_critique and critique))
        return total

    def tiendrait(besoin, niveau: int, t: int) -> bool:
        total, autres = occupation(t, False), occupation(t, True)
        communs = [p - r for p, r in zip(limites.plafonds, limites.reserves, strict=True)]
        return all(not b or (total[r] + b <= limites.plafonds[r] and (niveau == 0 or autres[r] + b <= communs[r]))
                   for r, b in enumerate(besoin))

    connus = {e[3]: e[5] for e in trace if e[1] == "LANCEE"}
    for t, genre, *reste in trace:
        if genre == "ADMISE":
            files[reste[1]].append(reste[0])
            membres[reste[0]], niveau_de[reste[0]] = {reste[0]}, reste[1]
        elif genre == "COALESCEE":
            membres[reste[2]].add(reste[0])
        elif genre in ("VIEILLIE", "HERITEE"):
            meneur, ancien, nouveau = reste
            niveau_de[meneur] = nouveau
            if meneur in files[ancien]:
                files[ancien].remove(meneur)
                files[nouveau].append(meneur)
            elif nouveau == 0:
                critiques[next(n for n, m in meneur_de.items() if m == meneur and n in besoins)] = True
        elif genre == "ABANDONNEE":
            for meneur, groupe in membres.items():          # un travail part avec sa dernière demande
                if reste[0] in groupe:
                    groupe.discard(reste[0])
                    for file in files:
                        if not groupe and meneur in file:
                            file.remove(meneur)
        elif genre == "LANCEE":
            numero, meneur, niveau, besoin = reste
            assert files[niveau][0] == meneur, "premier arrivé, premier servi dans un niveau"
            for plus_urgent in range(niveau):
                if files[plus_urgent]:
                    tete = files[plus_urgent][0]
                    assert tete not in connus or not tiendrait(connus[tete], plus_urgent, t) or plus_urgent, (
                        f"{meneur} est passée devant la critique {tete}, qui tenait")
            if niveau and files[0] and files[0][0] not in tetes:
                tetes[files[0][0]] = set(besoins)
            files[niveau].popleft()
            besoins[numero], critiques[numero], meneur_de[numero] = besoin, niveau == 0, meneur
            total, autres = occupation(t, False), occupation(t, True)
            for r in range(4):
                pics[r] = max(pics[r], total[r])
                if besoin[r]:
                    assert total[r] <= limites.plafonds[r], (st.RESSOURCES[r], t)
                    commun = limites.plafonds[r] - limites.reserves[r]
                    assert niveau == 0 or autres[r] <= commun, (st.RESSOURCES[r], t)
            if meneur in tetes and niveau == 0:             # elle part au plus tard quand ses occupants sont rendus
                rendus = [fins.get(n, t) + (fenetre if besoin[3] else 0) for n in tetes.pop(meneur)]
                assert not rendus or t <= max(rendus), f"{meneur} retardée par un remblai"
        elif genre in ("TERMINEE", "CEDEE"):
            numero = reste[0]
            tokens = reste[2] if genre == "TERMINEE" else reste[3]
            if tokens:
                passes.append((t + fenetre, tokens, critiques[numero]))
            fins[numero] = t
            del besoins[numero]
            if genre == "CEDEE":
                files[niveau_de[reste[1]]].appendleft(reste[1])
    assert not besoins, "toute exécution finit"
    return {"pics": pics, "attente": [len(f) for f in files]}


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


@pytest.fixture
def partage(monkeypatch):
    """Un ordonnanceur de processus neuf, fermé après le test."""
    monkeypatch.setattr(st, "_PARTAGE", {})
    yield
    if "essaim" in st._PARTAGE:
        st._PARTAGE["essaim"].fermer()


# ------------------------------------------------------------------------------------------------ lecture stricte
@pytest.mark.parametrize(
    ("champs", "message"),
    [
        ({"prioritee": P}, "champ inconnu 'prioritee'"),
        ({"priorite": "URGENT"}, "priorite : CRITIQUE_TEMPS_REEL"),
        ({"priorite": 0}, "priorite : CRITIQUE_TEMPS_REEL"),
        ({"vram_mo": -1}, "vram_mo : entier"),
        ({"vram_mo": True}, "vram_mo : entier"),
        ({"vram_mo": 1.5}, "vram_mo : entier"),
        ({"tokens": "12"}, "tokens : entier"),
        ({"duree_ms": 0}, "duree_ms : entier"),
        ({"attente_max_ms": 0}, "attente_max_ms : entier"),
        ({"coalescible": "false"}, "coalescible : true ou false"),
        ({"preemptible": 1}, "preemptible : true ou false"),
        ({"arguments": [1]}, "arguments : objet"),
        ({"operation": " "}, "operation : texte"),
        ({"operation": "x", "arguments": {"a": float("nan")}}, "non transmissible"),
        ({"id": ""}, "id : texte"),
    ],
)
def test_demande_refusee_si_mal_ecrite(champs, message):
    with pytest.raises(st.ErreurStymphale, match=message):
        st.Demande.lire({**_d("a"), **champs})


@pytest.mark.parametrize("brut", [None, "", "[]", "{", '[{"id": "a", "id": "b", "priorite": "ANALYSE"}]', 3,
                                  [_d("a"), _d("a")], [{"id": "a"}]])
def test_liste_de_demandes_refusee(brut):
    with pytest.raises(st.ErreurStymphale):
        st.lire_demandes(brut)
    with pytest.raises(st.ErreurStymphale, match="2 au plus"):
        st.lire_demandes([_d("a"), _d("b"), _d("c")], 2)


@pytest.mark.parametrize(
    ("champs", "message"),
    [
        ({"vram": 5}, "champ inconnu 'vram'"),
        ({"concurrence_max": 0}, "concurrence_max : entier"),
        ({"concurrence_max": "8"}, "concurrence_max : entier"),
        ({"seaux": {"URGENT": {}}}, "champ inconnu 'URGENT'"),
        ({"seaux": {P: {"debit_par_s": 0}}}, "debit_par_s : nombre"),
        ({"seaux": {P: {"debit_par_s": float("inf")}}}, "debit_par_s : nombre"),
        ({"seaux": {P: {"capacite": 0}}}, "capacite : entier"),
        ({"files_max": {P: 0}}, "files_max.PRODUCTION"),
        ([], "objet attendu"),
    ],
)
def test_limites_refusees(champs, message):
    with pytest.raises(st.ErreurStymphale, match=message):
        st.Limites.lire(champs)


def test_limites_reserve_deduite_et_aller_retour():
    assert st.Limites().reserves == (1, 2_048, 1, 20_000) and st.Limites().communs == (7, 8_192, 11, 180_000)
    petites = st.Limites.lire({"concurrence_max": 1, "vram_max_mo": 1_000, "files_max": 7})
    assert petites.reserves == (0, 250, 1, 20_000) and petites.files_max == (7,) * 4
    assert st.Limites.lire(json.dumps(petites.vers_dict())) == petites and hash(petites)


# ------------------------------------------------------------------------------------------------------ preuves Z3
def test_politique_prouvee_pour_les_limites_par_defaut():
    preuve = st.prouver_politique(st.Limites())
    assert preuve["statut"] == st.POLITIQUE_CERTIFIEE_Z3
    assert {t["verdict"] for t in preuve["theoremes"]} == {st.UNSAT} and len(preuve["theoremes"]) == 11
    assert {t["nom"] for t in preuve["theoremes"]} == {
        "QUOTAS", "RESERVE_CRITIQUE", "REMBLAI_SANS_RETARD", "PROGRES_CRITIQUE", "ATTENTE_BORNEE",
        "PROGRES_PRODUCTION"}


@pytest.mark.parametrize(
    ("champs", "nom"),
    [
        ({"reserve_vram_mo": 20_000}, "QUOTAS"),                    # réserve plus grande que la carte
        ({"reserve_tokens": 200_001}, "QUOTAS"),
        ({"reserve_creneaux": 8}, "PROGRES_PRODUCTION"),            # plus un créneau pour les autres niveaux
        ({"reserve_coeurs": 12}, "PROGRES_PRODUCTION"),
    ],
)
def test_politique_intenable_refusee_par_z3(champs, nom):
    limites = _limites(**champs)
    preuve = st.prouver_politique(limites)
    assert preuve["statut"] == st.POLITIQUE_REFUTEE_Z3
    assert nom in {t["nom"] for t in preuve["theoremes"] if t["verdict"] != st.UNSAT}
    with pytest.raises(st.PolitiqueRefutee, match=nom):
        st.OrdonnanceurStymphale(limites)


def test_chaque_garde_de_la_politique_est_necessaire():
    """Une garde retirée doit donner un contre-exemple : la preuve ne tient pas toute seule."""
    ctx, retirees = z3.Context(), 0
    for theoreme in st.theoremes(st.Limites(), ctx):
        assert st._demontrer(theoreme, ctx)["verdict"] == st.UNSAT
        for garde in [nom for nom in theoreme.hypotheses if nom not in ("besoin", "part", "rang")]:
            reste = {nom: h for nom, h in theoreme.hypotheses.items() if nom != garde}
            rendu = st._demontrer(theoreme._replace(hypotheses=reste), ctx)
            assert rendu["verdict"] == st.SAT and rendu["contre_exemple"], (theoreme.nom, theoreme.etape, garde)
            retirees += 1
    assert retirees >= 15


def test_hypotheses_contradictoires_ne_prouvent_rien():
    ctx = z3.Context()
    x = z3.Int("x", ctx)
    absurde = st.Theoreme("T", "e", "", {"a": x > 1, "b": x < 0}, x == 7)
    assert st._demontrer(absurde, ctx)["verdict"] == "HYPOTHESES_CONTRADICTOIRES"


def test_verification_dit_l_exces_exact():
    demandes = [_d("a", C, vram_mo=6_000), _d("b", P, vram_mo=5_000, tokens=190_000)]
    rendu = st.verifier_allocation(demandes)
    assert rendu["statut"] == st.ALLOCATION_BLOQUEE_Z3
    assert rendu["depassements"] == [
        {"portee": "TOTAL", "ressource": "vram_mo", "demande": 11_000, "plafond": 10_240, "exces": 760},
        {"portee": "HORS_CRITIQUE", "ressource": "tokens", "demande": 190_000, "plafond": 180_000, "exces": 10_000}]
    assert st.verifier_allocation(demandes[:1])["statut"] == st.ALLOCATION_CERTIFIEE_Z3


def test_verification_contre_un_calcul_naif():
    hasard, limites, vus = random.Random(1), st.Limites(), Counter()
    for _ in range(150):
        lot = [_d(f"d{i}", hasard.choice(st.NIVEAUX), vram_mo=hasard.choice([0, 500, 2_048, 3_000]),
                  coeurs=hasard.randrange(4), tokens=hasard.choice([0, 1_000, 60_000]))
               for i in range(hasard.randrange(1, 10))]
        sommes = [0] * 8
        for d in lot:
            for r, b in enumerate((1, d["vram_mo"], d["coeurs"], d["tokens"])):
                sommes[r] += b
                sommes[4 + r] += b if d["priorite"] != C else 0
        attendu = all(s <= p for s, p in zip(sommes, (*limites.plafonds, *limites.communs), strict=True))
        statut = st.verifier_allocation(lot, limites)["statut"]
        assert statut == (st.ALLOCATION_CERTIFIEE_Z3 if attendu else st.ALLOCATION_BLOQUEE_Z3)
        vus[statut] += 1
    assert min(vus.values()) > 20


def test_demande_impossible_refusee_avec_l_ecart():
    noyau = st.OrdonnanceurStymphale(_limites())
    refus = noyau.soumettre(_demande("trop", P, vram_mo=8_193), 0)
    assert refus.statut == st.REFUSEE and refus.depassements[0]["exces"] == 1
    assert refus.depassements[0]["portee"] == "HORS_CRITIQUE" and not noyau.vivantes
    assert noyau.soumettre(_demande("critique", C, vram_mo=8_193), 0).statut == st.ADMISE
    longue = noyau.soumettre(_demande("longue", C, duree_ms=120_001), 0)
    assert longue.statut == st.REFUSEE and longue.depassements[0]["portee"] == "BAIL"


def test_compteur_fausse_le_tour_est_bloque_puis_repris():
    """Un compteur qui ment laisserait passer trop de VRAM : Z3, qui repart des exécutions en cours, l'arrête."""
    noyau = st.OrdonnanceurStymphale(_limites())
    noyau.soumettre(_demande("a", C, vram_mo=9_000), 0)
    assert len(noyau.planifier(0)) == 1
    noyau.occupation[st.VRAM] = 0
    noyau.soumettre(_demande("b", C, vram_mo=9_000), 1)
    assert noyau.planifier(1) == [] and noyau.blocage["statut"] == st.ALLOCATION_BLOQUEE_Z3
    assert noyau.blocage["depassements"][0]["exces"] == 18_000 - 10_240
    assert noyau.occupation[st.VRAM] == 9_000 and noyau.vivantes["b"].execution is None     # compteurs refaits
    assert noyau.prochain_reveil() == 1 + st.REPRISE_US
    assert noyau.planifier(1 + st.REPRISE_US) == [] and noyau.prochain_reveil() is None     # sinon, boucle sans fin
    noyau.terminer(noyau.vivantes["a"].execution, st.REPRISE_US + 2)
    assert [ex.groupe.meneur.id for ex in noyau.planifier(st.REPRISE_US + 2)] == ["b"]
    assert noyau.blocage is None


def test_compteur_fausse_sans_depassement_bloque_aussi():
    noyau = st.OrdonnanceurStymphale(_limites())
    noyau.occupation[st.COEURS] = noyau.autres[st.COEURS] = 3
    noyau.soumettre(_demande("a"), 0)
    assert noyau.planifier(0) == [] and noyau.blocage["statut"] == st.DIVERGENCE_PREUVE
    assert len(noyau.planifier(1)) == 1 and noyau.occupation == [1, 0, 1, 0]


def test_preuve_indeterminee_rien_ne_part(monkeypatch):
    monkeypatch.setattr(st.z3, "Z3_solver_check", lambda *_: 0)
    noyau, suivis, _ = st.simuler(st.lire_demandes([_d("a"), _d("b", C)]), _limites())
    rendu = st.bilan_simulation([s.demande for s in suivis.values()], noyau, suivis)
    assert rendu["statut"] == st.RAFALE_BLOQUEE_Z3 and rendu["bilan"]["executions"] == 0
    assert noyau.blocage["statut"] == st.PREUVE_INDETERMINEE and rendu["bilan"]["sans_issue"] == 2


def test_desaccord_entre_z3_et_python_bloque(monkeypatch):
    monkeypatch.setattr(st.CertificateurStymphaleZ3, "_relever", lambda *_: [])
    rendu = st.verifier_allocation([_d("a", C, vram_mo=20_000)])
    assert rendu["statut"] == st.DIVERGENCE_PREUVE


# --------------------------------------------------------------------------------------- priorité, réserve, remblai
def test_priorite_stricte_puis_ordre_d_arrivee():
    demandes = [_d(f"{n[0]}{i}", n) for i in range(3) for n in reversed(st.NIVEAUX)]
    demandes = [{**d, "id": f"{d['priorite']}-{k}"} for k, d in enumerate(demandes)]
    noyau, _ = _jouer(demandes, concurrence_max=1, vieillissement_ms=0)
    departs = _departs(noyau)
    assert [d.rpartition("-")[0] for d in departs] == [n for n in st.NIVEAUX for _ in range(3)]
    for n in st.NIVEAUX:
        rangs = [int(d.rpartition("-")[2]) for d in departs if d.startswith(n)]
        assert rangs == sorted(rangs)


def test_la_reserve_laisse_partir_le_critique_tout_de_suite():
    fond = [_d(f"f{i}", F, duree_ms=500, vram_mo=1_000) for i in range(40)]
    noyau, suivis = _jouer([*fond, _d("urgente", C, vram_mo=2_048, arrivee_ms=100)])
    assert _debuts(suivis)["urgente"] == 100
    assert sum(debut == 0 for debut in _debuts(suivis).values()) == 7       # un créneau reste au critique
    rejouer(noyau.trace, noyau.limites)


def test_une_tete_bloquee_n_est_pas_retardee_par_plus_petit_qu_elle():
    """La critique attend 10 000 Mo. Une petite tâche GPU tiendrait maintenant, mais la retarderait : elle attend. Une
    tâche sans VRAM ne la gêne pas : elle passe."""
    demandes = [_d("en_cours", P, vram_mo=4_000, duree_ms=1_000),
                _d("tete", C, vram_mo=10_000, arrivee_ms=10, duree_ms=100),
                _d("gpu", P, vram_mo=1_000, arrivee_ms=20, duree_ms=5_000),
                _d("cpu", F, arrivee_ms=20, duree_ms=5_000)]
    noyau, suivis = _jouer(demandes)
    assert _debuts(suivis) == {"en_cours": 0, "tete": 1_000, "gpu": 1_100, "cpu": 20}
    rejouer(noyau.trace, noyau.limites)


def test_un_flot_de_petites_n_affame_pas_une_grande():
    flot = [_d(f"p{i}", P, vram_mo=2_000, duree_ms=300, arrivee_ms=20 * i) for i in range(200)]
    noyau, suivis = _jouer([*flot, _d("grande", P, vram_mo=8_000, arrivee_ms=50)])
    assert _debuts(suivis)["grande"] < 700
    rejouer(noyau.trace, noyau.limites)


def test_vieillissement_sort_l_arriere_plan_de_la_famine():
    flot = [_d(f"p{i}", P, duree_ms=100, arrivee_ms=90 * i) for i in range(120)]
    commun = {"concurrence_max": 1}
    _, vieilli = _jouer([*flot, _d("fond", F)], vieillissement_ms=1_000, **commun)
    _, jamais = _jouer([*flot, _d("fond", F)], vieillissement_ms=0, **commun)
    assert _debuts(vieilli)["fond"] < 3_000 and _debuts(jamais)["fond"] == 12_000


def test_vieillissement_ne_mene_jamais_au_critique():
    noyau, _ = _jouer([_d(f"f{i}", F, duree_ms=1_000) for i in range(30)], concurrence_max=1, vieillissement_ms=100)
    assert {e[4] for e in noyau.trace if e[1] == "VIEILLIE"} == {st.ANALYSE, st.PRODUCTION}


def test_budget_de_tokens_sur_fenetre_glissante():
    limites = {"budget_tokens_max": 1_000, "reserve_tokens": 0, "fenetre_budget_ms": 10_000}
    noyau, suivis = _jouer([_d(f"t{i}", P, tokens=400, duree_ms=100) for i in range(5)], **limites)
    assert sorted(_debuts(suivis).values()) == [0, 0, 10_100, 10_100, 20_200]
    assert rejouer(noyau.trace, noyau.limites)["pics"][3] == 800


def test_les_tokens_d_un_remblai_fini_comptent_encore_contre_la_tete():
    """La critique attend 800 tokens jusqu'à 10,1 s. Un remblai de 200 passe ; un second tiendrait dans le budget du
    moment, mais il la ferait attendre dix secondes de plus."""
    demandes = [_d("en_cours", P, tokens=600, duree_ms=100), _d("tete", C, tokens=800, arrivee_ms=10),
                _d("r1", F, tokens=200, arrivee_ms=20, duree_ms=50), _d("r2", F, tokens=200, arrivee_ms=90)]
    noyau, suivis = _jouer(demandes, budget_tokens_max=1_000, reserve_tokens=0, fenetre_budget_ms=10_000,
                           vieillissement_ms=0)
    assert _debuts(suivis) == {"en_cours": 0, "r1": 20, "r2": 10_070, "tete": 10_100}       # r2 : ceux de r1 rendus
    assert noyau.compteurs["TOUR_BLOQUE"] == 0              # la garde suffit, Z3 n'a rien eu à arrêter
    rejouer(noyau.trace, noyau.limites)


def test_tokens_reels_remplacent_l_annonce():
    noyau = st.OrdonnanceurStymphale(_limites(budget_tokens_max=1_000, reserve_tokens=0, fenetre_budget_ms=1_000))
    noyau.soumettre(_demande("a", P, tokens=900), 0)
    ex = noyau.planifier(0)[0]
    noyau.soumettre(_demande("b", P, tokens=800), 0)
    assert noyau.planifier(0) == []
    noyau.terminer(ex, 10, tokens=100)
    assert len(noyau.planifier(10)) == 1 and noyau.occupation[st.TOKENS] == 900
    noyau.terminer(noyau.vivantes["b"].execution, 20, tokens=1_500)         # plus qu'annoncé : compté et signalé
    assert noyau.compteurs["DEPASSEMENT_TOKENS"] == 1 and noyau.occupation[st.TOKENS] == 1_600
    noyau.soumettre(_demande("c", C, tokens=1), 30)
    noyau.soumettre(_demande("d", C), 30)
    assert noyau.planifier(30) == [] and noyau.prochain_reveil() == 1_000 * MS + 10
    assert len(noyau.planifier(1_000 * MS + 20)) == 2
    with pytest.raises(st.ErreurStymphale, match="tokens consommés"):
        noyau.terminer(noyau.vivantes["c"].execution, 1_000 * MS + 30, tokens=-1)


# ------------------------------------------------------------------------------------------------------ préemption
def test_preemption_par_le_critique_et_reprise():
    demandes = [_d("fond", F, vram_mo=8_000, tokens=100, duree_ms=1_000, preemptible=True),
                _d("urgente", C, vram_mo=9_000, arrivee_ms=300, duree_ms=200)]
    noyau, suivis = _jouer(demandes)
    assert _debuts(suivis)["urgente"] == 305 and _departs(noyau) == ["fond", "urgente", "fond"]
    assert suivis["fond"].issue == st.SERVIE and suivis["fond"].fin_us == 1_505 * MS
    assert next(e for e in noyau.trace if e[1] == "CEDEE")[5] == 31         # 305 ms sur 1 000, arrondi
    rejouer(noyau.trace, noyau.limites)
    _, sans = _jouer([{**demandes[0], "preemptible": False}, demandes[1]])
    assert _debuts(sans)["urgente"] == 1_000
    _, coupee = _jouer(demandes, preemptions_max=0)
    assert _debuts(coupee)["urgente"] == 1_000


def test_preemption_la_moins_urgente_sans_victime_inutile():
    demandes = [_d("a1", A, vram_mo=2_000, preemptible=True), _d("f1", F, vram_mo=1_000, preemptible=True),
                _d("f2", F, vram_mo=3_000, preemptible=True), _d("cpu", F, preemptible=True),
                _d("urgente", C, vram_mo=6_500, arrivee_ms=10)]
    noyau, _ = _jouer(demandes)
    assert [e[3] for e in noyau.trace if e[1] == "CESSION_DEMANDEE"] == ["f2"]
    egales = [_d("a", A, vram_mo=4_000, preemptible=True), _d("f", F, vram_mo=4_000, preemptible=True)]
    noyau, _ = _jouer([*egales, _d("urgente", C, vram_mo=5_000, arrivee_ms=10)])
    assert [e[3] for e in noyau.trace if e[1] == "CESSION_DEMANDEE"] == ["f"]
    petite_recente = [_d("grande", F, vram_mo=5_000, preemptible=True),
                      _d("petite", F, vram_mo=1_000, preemptible=True)]
    noyau, _ = _jouer([*petite_recente, _d("urgente", C, vram_mo=8_000, arrivee_ms=10)])
    assert [e[3] for e in noyau.trace if e[1] == "CESSION_DEMANDEE"] == ["grande"]     # la petite reste
    trop = [*demandes[:4], _d("ferme", P, vram_mo=1_900), _d("urgente", C, vram_mo=9_000, arrivee_ms=10)]
    assert _jouer(trop)[0].compteurs["CESSION_DEMANDEE"] == 0               # toutes ensemble ne suffiraient pas


def test_preemption_plafonnee_et_jamais_entre_niveaux_ordinaires():
    fond = _d("fond", F, vram_mo=8_000, duree_ms=1_000, preemptible=True)
    urgentes = [_d(f"u{i}", C, vram_mo=9_000, duree_ms=50, arrivee_ms=100 + 400 * i) for i in range(6)]
    noyau, suivis = _jouer([fond, *urgentes], preemptions_max=2)
    assert noyau.compteurs["CEDEE"] == 2 and suivis["fond"].issue == st.SERVIE
    noyau, suivis = _jouer([fond, _d("prod", P, vram_mo=8_000, arrivee_ms=10)])
    assert noyau.compteurs["CESSION_DEMANDEE"] == 0 and _debuts(suivis)["prod"] == 1_000


def test_pas_de_cession_quand_ce_sont_les_tokens_qui_manquent():
    limites = {"budget_tokens_max": 1_000, "reserve_tokens": 0, "fenetre_budget_ms": 5_000}
    noyau, _ = _jouer([_d("fond", F, tokens=900, vram_mo=8_000, preemptible=True),
                       _d("u", C, tokens=500, vram_mo=9_000, arrivee_ms=10)], **limites)
    assert noyau.compteurs["CESSION_DEMANDEE"] == 0


# ------------------------------------------------------------------------------------------------------ coalescence
def test_vingt_agents_une_execution():
    memes = [_d(f"agent{i}", A, operation="recherche", arguments={"q": "tva", "k": 5}, arrivee_ms=i)
             for i in range(20)]
    noyau, suivis = _jouer([*memes, _d("autre", A, operation="recherche", arguments={"q": "tva", "k": 6})])
    assert noyau.compteurs["LANCEE"] == 2 and noyau.compteurs[st.COALESCEE] == 19
    assert {s.issue for s in suivis.values()} == {st.SERVIE} and len({s.fin_us for s in suivis.values()}) == 1


@pytest.mark.parametrize(
    ("champs", "partagee"),
    [
        ({}, True),
        ({"arguments": {"k": 5, "q": "tva"}}, True),                # l'ordre des clés ne compte pas
        ({"arguments": {"q": "TVA", "k": 5}}, False),
        ({"arguments": {"q": "tva", "k": 5.0}}, False),
        ({"espace": "client-b"}, False),                            # deux clients ne partagent rien
        ({"operation": "rayons_x"}, False),
        ({"coalescible": False}, False),
        ({"operation": None, "arguments": None}, False),
    ],
)
def test_ce_qui_se_partage(champs, partagee):
    base = {"operation": "recherche", "arguments": {"q": "tva", "k": 5}, "espace": "client-a"}
    noyau = st.OrdonnanceurStymphale(_limites())
    noyau.soumettre(_demande("a", **base), 0)
    assert noyau.soumettre(_demande("b", **{**base, **champs}), 0).statut == (st.COALESCEE if partagee else st.ADMISE)


def test_pas_de_cache_apres_la_fin():
    noyau = st.OrdonnanceurStymphale(_limites())
    noyau.soumettre(_demande("a", operation="r"), 0)
    ex = noyau.planifier(0)[0]
    assert noyau.soumettre(_demande("b", operation="r"), 1).meneur == "a"
    assert sorted(d.id for d in noyau.terminer(ex, 2)) == ["a", "b"] and not noyau.en_vol
    assert noyau.soumettre(_demande("c", operation="r"), 3).statut == st.ADMISE
    with pytest.raises(st.ErreurStymphale, match="inconnue ou déjà finie"):
        noyau.terminer(ex, 4)
    with pytest.raises(st.ErreurStymphale, match="déjà en cours"):
        noyau.soumettre(_demande("c"), 4)


def test_une_critique_donne_son_niveau_au_travail_qu_elle_rejoint():
    file = [_d(f"p{i}", P, duree_ms=1_000) for i in range(10)]
    fond = _d("fond", F, operation="r", duree_ms=1_000)
    noyau, suivis = _jouer([*file, fond, _d("u", C, operation="r", arrivee_ms=500)], concurrence_max=2,
                           reserve_creneaux=1)
    assert _debuts(suivis)["u"] == _debuts(suivis)["fond"] == 500           # sur le créneau réservé
    rejouer(noyau.trace, noyau.limites)


def test_rang_annonce_a_qui_rejoint_une_critique_en_attente():
    noyau = st.OrdonnanceurStymphale(_limites(concurrence_max=1))
    rangs = [noyau.soumettre(_demande(f"u{i}", C, operation=f"r{i}"), 0).rang for i in range(3)]
    rejointe = noyau.soumettre(_demande("suit", C, operation="r1"), 0)
    assert rangs == [0, 1, 2] and rejointe.rang == 1
    assert rejointe.borne_us == 2 * noyau.limites.liberation_max_us and rejointe.vers_dict()["coalescee_avec"] == "u1"


def test_heritage_en_cours_annule_la_cession_et_libere_la_part_commune():
    noyau = st.OrdonnanceurStymphale(_limites())
    noyau.soumettre(_demande("fond", F, operation="r", vram_mo=8_000, preemptible=True), 0)
    ex = noyau.planifier(0)[0]
    noyau.soumettre(_demande("u1", C, vram_mo=9_000), 1)
    noyau.planifier(1)
    assert ex.cede and noyau.a_ceder == [ex]
    assert noyau.soumettre(_demande("u2", C, operation="r"), 2).statut == st.COALESCEE
    assert not ex.cede and ex.critique and noyau.autres == [0, 0, 0, 0] and noyau.occupation[st.VRAM] == 8_000
    noyau.planifier(2)
    assert noyau.a_ceder == []


def test_un_meneur_qui_renonce_ne_prive_pas_les_autres():
    noyau = st.OrdonnanceurStymphale(_limites(concurrence_max=1))
    noyau.soumettre(_demande("bloque"), 0)
    ex = noyau.planifier(0)[0]
    for ident in ("a", "b"):
        noyau.soumettre(_demande(ident, operation="r"), 0)
    assert noyau.abandonner("a", 1) and not noyau.abandonner("a", 1) and len(noyau.files[st.PRODUCTION]) == 1
    noyau.terminer(ex, 2)
    assert [d.id for d in noyau.terminer(noyau.planifier(2)[0], 3)] == ["b"]
    noyau.soumettre(_demande("c", operation="r"), 4)
    assert noyau.abandonner("c", 5) and not any(noyau.files) and not noyau.en_vol and noyau.travail == [[0] * 4] * 4


# --------------------------------------------------------------------------- seau à jetons, rendez-vous, disjoncteur
def test_seau_a_jetons_contre_un_modele_naif():
    hasard = random.Random(3)
    for _ in range(40):
        capacite, debit = hasard.randrange(1, 8), hasard.choice([1, 3, 10, 250])
        seau, pas = st.SeauJetons(capacite, debit), -(-1_000_000 // debit)
        t, jetons, plein = 0, capacite, 0                           # modèle : un compteur rempli pas à pas
        for _ in range(60):
            t += hasard.randrange(0, 3 * pas)
            while jetons < capacite and plein + pas <= t:
                jetons, plein = jetons + 1, plein + pas
            if jetons == capacite:
                plein = t
            assert seau.disponibles(t) == jetons and (seau.du(t) == t) == (jetons > 0)
            if jetons:
                seau.prendre(t)
                jetons -= 1


def test_seau_lisse_une_rafale_et_tient_ses_rendez_vous():
    limites = st.Limites.lire({"concurrence_max": 200, "coeurs_max": 200, "files_max": 10_000,
                               "seaux": {P: {"capacite": 10, "debit_par_s": 100}}})
    demandes = [_d(f"d{i}", P, coeurs=0, duree_ms=1) for i in range(60)]
    _, suivis, _ = st.simuler(st.lire_demandes(demandes), limites)
    admises = sorted(s.admise_us for s in suivis.values())
    assert admises == [0] * 10 + [10_000 * k for k in range(1, 51)]         # 10 d'un coup, puis une toutes les 10 ms
    assert max(s.reports for s in suivis.values()) == 1                     # revenir à l'heure dite suffit


def test_revenir_trop_tot_ne_change_rien_et_le_billet_expire():
    noyau = st.OrdonnanceurStymphale(st.Limites.lire({"seaux": {P: {"capacite": 1, "debit_par_s": 1}}}))
    noyau.soumettre(_demande("a"), 0)
    assert noyau.soumettre(_demande("b"), 0).delai_us == 1_000_000
    for t in (10, 20, 30):
        tot = noyau.soumettre(_demande("b"), t)
        assert tot.cause == "RENDEZ_VOUS" and tot.delai_us == 1_000_000 - t
    assert noyau.soumettre(_demande("c"), 40).delai_us == 2_000_000 - 40    # le jeton de b lui reste promis
    assert noyau.soumettre(_demande("b"), 1_000_000).statut == st.ADMISE
    expire = 2_000_000 + st.VALIDITE_BILLET_US
    assert noyau.soumettre(_demande("d"), expire).statut == st.ADMISE
    assert noyau.soumettre(_demande("c"), expire).cause == st.DEBIT         # venu trop tard : il reprend la file


def test_file_pleine_renvoie_avec_des_retours_etales_et_le_critique_passe():
    noyau = st.OrdonnanceurStymphale(_limites(files_max={F: 5}, concurrence_max=1))
    admissions = [noyau.soumettre(_demande(f"f{i}", F, duree_ms=100), 0) for i in range(25)]
    differees = [a for a in admissions if a.statut == st.DIFFEREE]
    assert len(differees) == 20 and {a.cause for a in differees} == {st.FILE_PLEINE}
    delais = [a.delai_us for a in differees]
    assert delais == sorted(set(delais)) and min(b - a for a, b in itertools.pairwise(delais)) == 100 * MS
    assert noyau.soumettre(_demande("u", C), 0).statut == st.ADMISE


def test_disjoncteur_s_ouvre_sonde_et_se_referme():
    noyau = st.OrdonnanceurStymphale(_limites(echecs_max=3, repos_ms=1_000, repos_max_ms=3_000))
    t = 0

    def passer(ident: str, issue: str, niveau: str = P) -> None:
        noyau.soumettre(_demande(ident, niveau), t)
        noyau.terminer(noyau.planifier(t)[0], t + 1, issue)

    for i, issue in enumerate((st.ECHEC, st.ECHEC, st.ERREUR, st.ECHEC, st.ECHEC)):
        passer(f"a{i}", issue)
        assert noyau.disjoncteur.etat == st.FERME                           # une ERREUR n'accuse pas la machine
    passer("a5", st.ECHEC)
    assert noyau.disjoncteur.etat == st.OUVERT
    refus = noyau.soumettre(_demande("b", P), t + 2)
    assert refus.cause == st.DISJONCTEUR_OUVERT and refus.delai_us >= 999 * MS
    assert noyau.soumettre(_demande("u", C), t + 2).statut == st.ADMISE     # le critique passe toujours
    noyau.terminer(noyau.planifier(t + 2)[0], t + 3)
    for repos in (2_000, 3_000, 3_000):                                     # la sonde échoue : repos doublé, plafonné
        t = noyau.disjoncteur.reprise_us
        passer(f"sonde{repos}{t}", st.ECHEC)
        assert noyau.disjoncteur.etat == st.OUVERT and noyau.disjoncteur.reprise_us - t - 1 == repos * MS
    t = noyau.disjoncteur.reprise_us
    assert noyau.soumettre(_demande("sonde", P), t).statut == st.ADMISE
    assert noyau.soumettre(_demande("suivante", P), t).cause == st.DISJONCTEUR_OUVERT       # une sonde à la fois
    noyau.terminer(noyau.planifier(t)[0], t + 1)
    assert noyau.disjoncteur.etat == st.FERME and noyau.disjoncteur.repos_us == 1_000 * MS


def test_disjoncteur_ignore_le_passe_et_survit_a_une_sonde_abandonnee():
    noyau = st.OrdonnanceurStymphale(_limites(echecs_max=1, repos_ms=10))
    noyau.soumettre(_demande("vieille"), 0)
    noyau.soumettre(_demande("fautive"), 0)
    vieille, fautive = noyau.planifier(0)
    noyau.terminer(fautive, 5, st.ECHEC)
    t = noyau.disjoncteur.reprise_us
    assert noyau.soumettre(_demande("sonde"), t).statut == st.ADMISE
    noyau.terminer(vieille, t)
    assert noyau.disjoncteur.etat == st.DEMI_OUVERT          # partie avant l'ouverture : ne prouve rien
    noyau.abandonner("sonde", t)
    assert noyau.soumettre(_demande("sonde2"), t).statut == st.ADMISE


def test_surcharge_deleste_les_niveaux_bas_puis_les_reprend():
    fond = [_d(f"f{i}", F, duree_ms=1_000) for i in range(60)]
    prod = [_d(f"p{i}", P, duree_ms=1_000, arrivee_ms=1) for i in range(5)]
    noyau, suivis = _jouer([*fond, *prod], concurrence_max=2, attente_surcharge_ms=20_000)
    causes = Counter((e[3], e[4]) for e in noyau.trace if e[1] == st.DIFFEREE)
    assert causes[(st.ARRIERE_PLAN, st.SURCHARGE)] and not any(niveau == st.PRODUCTION for niveau, _ in causes)
    bascules = [e[2:] for e in noyau.trace if e[1] == st.SURCHARGE]
    assert [armee for armee, _ in bascules][:2] == [True, False]
    assert all(attente > 20_000 * MS if armee else attente <= 10_000 * MS for armee, attente in bascules)
    assert {s.issue for s in suivis.values()} == {st.SERVIE}


# ------------------------------------------------------------------------------------------------ rafales simulées
@pytest.mark.parametrize("graine", range(24))
def test_rafales_au_hasard_verifiees_par_l_oracle(graine):
    """Limites et demandes tirées au hasard : l'oracle refait l'occupation, l'ordre et le retard des têtes."""
    hasard = random.Random(graine)
    limites = _limites(concurrence_max=hasard.randrange(1, 10), vram_max_mo=hasard.choice([4_000, 8_000, 12_000]),
                       coeurs_max=hasard.randrange(2, 12), budget_tokens_max=hasard.choice([4_000, 50_000]),
                       fenetre_budget_ms=hasard.choice([500, 5_000]), preemptions_max=hasard.randrange(3),
                       vieillissement_ms=hasard.choice([0, 300, 5_000]), files_max=hasard.choice([3, 1_000]),
                       echecs_max=hasard.choice([2, 50]), attente_surcharge_ms=hasard.choice([1_000, 60_000]))
    demandes = []
    for i in range(140):
        demandes.append(_d(
            f"d{i}", hasard.choice(st.NIVEAUX), vram_mo=hasard.choice([0, 0, 500, 1_500, 3_000]),
            coeurs=hasard.randrange(3), tokens=hasard.choice([0, 0, 200, 1_500]), duree_ms=hasard.randrange(1, 400),
            duree_reelle_ms=hasard.randrange(1, 600), arrivee_ms=hasard.randrange(1_500),
            preemptible=hasard.random() < 0.5, echec=hasard.random() < 0.1,
            **({"operation": "r", "arguments": {"q": hasard.randrange(15)}} if hasard.random() < 0.4 else {}),
            **({"attente_max_ms": hasard.randrange(1, 3_000)} if hasard.random() < 0.15 else {})))
    lues = st.lire_demandes(demandes)
    noyau, suivis, _ = st.simuler(lues, limites, trace=True)
    refait = rejouer(noyau.trace, limites)
    assert refait["attente"] == [0, 0, 0, 0] and refait["pics"] == noyau.pics
    assert all(s.issue is not None for s in suivis.values())                # personne n'est perdu
    assert noyau.occupation[:3] == noyau.autres[:3] == [0, 0, 0] and noyau.travail == [[0] * 4] * 4
    assert not noyau.vivantes and not noyau.en_vol and not noyau.en_cours
    rendu = st.bilan_simulation(lues, noyau, suivis)
    assert rendu["statut"] == st.RAFALE_CERTIFIEE_Z3, rendu["certificat"]["preuve_z3"]
    assert rendu["duree_plancher_ms"] <= rendu["duree_simulee_ms"]


@pytest.mark.parametrize(("nombre", "etalement"), [(500, 0), (800, 0), (1_500, 1_000)])
def test_rafale_de_cinq_cents_et_plus_servie_en_entier(nombre, etalement):
    demandes = st.lire_demandes(st.generer_rafale(nombre, 67, etalement))
    noyau, suivis, _ = st.simuler(demandes, trace=True)
    rendu = st.bilan_simulation(demandes, noyau, suivis)
    bilan = rendu["bilan"]
    assert rendu["statut"] == st.RAFALE_CERTIFIEE_Z3 and bilan["servies"] == nombre and not bilan["sans_issue"]
    assert bilan["executions"] - bilan["cessions"] + sum(s.coalescee is not None for s in suivis.values()) == nombre
    assert rejouer(noyau.trace, noyau.limites)["pics"] == noyau.pics
    assert rendu["sans_controle"]["vram_mo"] > 10 * noyau.limites.vram_max_mo
    attentes = {n: v["attente_ms"]["p50"] for n, v in rendu["par_niveau"].items()}
    assert attentes[C] < attentes[P] < attentes[A]


def test_critique_pas_de_rang_au_dela_de_sa_borne():
    demandes = [_d(f"u{i}", C, vram_mo=6_000, duree_ms=900) for i in range(30)]
    _, suivis = _jouer([*demandes, _d("fond", P, vram_mo=8_000, duree_ms=1_000)], duree_max_ms=1_000,
                       fenetre_budget_ms=1)
    for rang, d in enumerate(demandes):
        suivi = suivis[d["id"]]
        assert suivi.borne_us == (rang + 1) * 1_001 * MS and suivi.debut_us - suivi.admise_us <= suivi.borne_us


def test_retours_cales_sur_le_debit_la_machine_ne_dort_pas():
    """Régression : des retours étalés sur l'attente totale laissaient la machine vide pendant dix minutes."""
    demandes = st.lire_demandes(st.generer_rafale(500, 67))
    noyau, suivis, _ = st.simuler(demandes)
    rendu = st.bilan_simulation(demandes, noyau, suivis)
    assert rendu["duree_simulee_ms"] < 1.1 * rendu["duree_plancher_ms"]


def test_simulation_reproductible_et_scellee():
    demandes = st.generer_rafale(120, 5, 300)
    rendus = [st.ordonnancer_essaim_stymphale("simulation", demandes) for _ in range(2)]
    certificat = rendus[0]["certificat"]
    assert certificat == rendus[1]["certificat"] and st.certificat_valide(certificat)
    assert not st.certificat_valide({**certificat, "statut": "AUTRE"}) and not st.certificat_valide([])
    assert st.ordonnancer_essaim_stymphale("simulation", demandes[1:])["certificat"] != certificat


def test_echecs_expirations_et_abandons_ont_une_issue():
    demandes = [_d("rate", P, echec=True), _d("coupee", P, duree_ms=10, duree_reelle_ms=5_000),
                _d("bloque", P, duree_ms=900), _d("lasse", P, attente_max_ms=50)]
    _, suivis = _jouer(demandes, concurrence_max=3, reserve_creneaux=0, duree_max_ms=1_000)
    assert {i: s.issue for i, s in suivis.items()} == {"rate": st.ECHOUEE, "coupee": st.EXPIREE, "bloque": st.SERVIE,
                                                       "lasse": st.ABANDONNEE}
    assert suivis["coupee"].fin_us == 1_000 * MS and suivis["lasse"].fin_us == 50 * MS


def test_latence_par_tour_certifie():
    demandes = st.lire_demandes(st.generer_rafale(500, 67))
    st.prouver_politique(st.Limites())
    p50 = min(st._quantiles(st.simuler(demandes)[2]["tour_certifie"])["p50"] for _ in range(3))
    assert p50 < st.BUDGET_MS, f"P50 {p50} ms"


# --------------------------------------------------------------------------------------- exécution réelle, en fils
def test_cinq_cents_fils_simultanes_plafond_tenu_et_doublons_fusionnes():
    garde, en_cours, pic, appels, depart = threading.Lock(), [0], [0], Counter(), threading.Barrier(512)

    def travail(cle: int):
        def corps(_contexte):
            with garde:
                en_cours[0] += 1
                pic[0] = max(pic[0], en_cours[0])
                appels[cle] += 1
            time.sleep(0.001)
            with garde:
                en_cours[0] -= 1
            return cle * 2
        return corps

    with st.EssaimStymphale(_limites(concurrence_max=6)) as essaim:
        def agent(i: int) -> int:
            depart.wait(30)
            demande = _d(f"a{i}", st.NIVEAUX[i % 4], operation="t", arguments={"cle": i % 64}, coeurs=0, duree_ms=1)
            return essaim.executer(demande, travail(i % 64), 60_000)

        with ThreadPoolExecutor(512) as fils:
            assert list(fils.map(agent, range(512))) == [(i % 64) * 2 for i in range(512)]
        etat = essaim.etat()
    assert 1 <= pic[0] <= 6 and sum(appels.values()) == etat["compteurs"]["LANCEE"] < 512
    assert etat["compteurs"].get("TOUR_BLOQUE", 0) == 0 and etat["en_cours"] == []


def test_vingt_agents_en_vol_une_seule_execution_reelle():
    parti, liberer, appels = threading.Event(), threading.Event(), []

    def lente(_contexte):
        appels.append(1)
        parti.set()
        assert liberer.wait(10)
        return {"valeur": 42}

    with st.EssaimStymphale(_limites()) as essaim:
        suivis = [essaim.soumettre(_d(f"a{i}", A, operation="r"), lente) for i in range(20)]
        assert parti.wait(10)
        suivis.append(essaim.soumettre(_d("tard", C, operation="r"), lente))
        assert [a.statut for a, _ in suivis] == [st.ADMISE] + [st.COALESCEE] * 20
        liberer.set()
        assert all(futur.result(10).valeur == {"valeur": 42} for _, futur in suivis) and len(appels) == 1


def test_une_erreur_rend_le_creneau_et_atteint_chaque_demandeur():
    def fautive(_contexte):
        raise KeyError("absent")

    with st.EssaimStymphale(_limites(echecs_max=2)) as essaim:
        for i in range(5):
            with pytest.raises(KeyError, match="absent"):
                essaim.executer(_d(f"e{i}"), fautive)
        assert essaim.etat()["disjoncteur"]["etat"] == st.FERME             # faute de la demande, pas de la machine

        def saturee(_contexte):
            raise st.SurchargeRessource("mémoire GPU pleine")

        for i in range(2):
            with pytest.raises(st.SurchargeRessource):
                essaim.executer(_d(f"s{i}"), saturee)
        with pytest.raises(st.DemandeDifferee, match="DISJONCTEUR_OUVERT"):
            essaim.executer(_d("apres"), lambda _: 1, delai_ms=5)
        assert essaim.executer(_d("critique", C), lambda _: 1) == 1
        with pytest.raises(st.DemandeRefusee, match="vram_mo 99999 pour 8192"):
            essaim.executer(_d("enorme", vram_mo=99_999), lambda _: 1)
        etat = essaim.etat()
        assert all(r["occupe"] == 0 for r in etat["ressources"].values())


def test_preemption_reelle_cooperative():
    commence, essais = threading.Event(), []

    def patiente(contexte):
        essais.append(1)
        commence.set()
        while len(essais) == 1:
            if contexte.doit_ceder():
                contexte.tokens_consommes = 7
                raise st.CreneauCede
            time.sleep(0.001)
        return "finie"

    with st.EssaimStymphale(_limites()) as essaim:
        _, fond = essaim.soumettre(_d("fond", F, vram_mo=8_000, tokens=50, preemptible=True), patiente)
        assert commence.wait(10)
        assert essaim.executer(_d("urgente", C, vram_mo=9_000), lambda _: "urgent", 10_000) == "urgent"
        assert fond.result(10).valeur == "finie" and len(essais) == 2
        etat = essaim.etat()
    assert etat["compteurs"]["CEDEE"] == 1 and etat["ressources"]["tokens"]["occupe"] == 57


def test_bail_depasse_l_appelant_est_rendu_la_ressource_reste_prise():
    liberer = threading.Event()
    with st.EssaimStymphale(_limites(duree_max_ms=50)) as essaim:
        pendue = _d("pendue", vram_mo=3_000, duree_ms=10, operation="r")
        _, futur = essaim.soumettre(pendue, lambda _: liberer.wait(20))
        with pytest.raises(st.DelaiDepasse, match="bail de 50 ms"):
            futur.result(10)
        etat = essaim.etat()
        assert etat["en_cours"][0]["en_retard"] and etat["ressources"]["vram_mo"]["occupe"] == 3_000
        assert essaim.executer(_d("meme", duree_ms=10, operation="r"), lambda _: "neuve") == "neuve"    # pas rejointe
        liberer.set()
    assert essaim.noyau.occupation[st.VRAM] == 0 and essaim.noyau.disjoncteur.echecs <= 1


def test_le_veilleur_relance_quand_seul_le_temps_debloque():
    limites = {"budget_tokens_max": 100, "reserve_tokens": 0, "fenetre_budget_ms": 80}
    with st.EssaimStymphale(_limites(**limites)) as essaim:
        essaim.executer(_d("a", tokens=100), lambda _: None)
        debut = time.monotonic()
        assert essaim.executer(_d("b", tokens=100), lambda _: "servie", 10_000) == "servie"
        assert time.monotonic() - debut > 0.05


def test_le_veilleur_reprend_apres_une_preuve_indeterminee(monkeypatch):
    verifier, reponses = st.z3.Z3_solver_check, [0, 0]
    with st.EssaimStymphale(_limites()) as essaim:
        monkeypatch.setattr(st.z3, "Z3_solver_check", lambda *a: reponses.pop() if reponses else verifier(*a))
        assert essaim.executer(_d("a"), lambda _: "servie", 10_000) == "servie"
        assert essaim.etat()["compteurs"]["TOUR_BLOQUE"] == 2 and not reponses


def test_delai_attente_imbriquee_et_fermeture():
    liberer = threading.Event()
    essaim = st.EssaimStymphale(_limites(concurrence_max=1))
    _, premiere = essaim.soumettre(_d("a"), lambda _: liberer.wait(20))
    with pytest.raises(st.DelaiDepasse, match="abandonnée"):
        essaim.executer(_d("b"), lambda _: 1, delai_ms=20)
    _, attend = essaim.soumettre(_d("c"), lambda _: 1)
    liberer.set()
    assert premiere.result(10).valeur is True and attend.result(10).valeur == 1
    with pytest.raises(st.ErreurStymphale, match="attente imbriquée"):
        essaim.executer(_d("d"), lambda _: essaim.executer(_d("e"), lambda _: 1))
    with pytest.raises(st.ErreurStymphale, match="ne peut pas fermer"):
        essaim.executer(_d("f"), lambda _: essaim.fermer())
    essaim.fermer()
    essaim.fermer()
    with pytest.raises(st.ErreurStymphale, match="fermé"):
        essaim.soumettre(_d("g"), lambda _: 1)


def test_fermeture_rend_une_erreur_a_ceux_qui_attendent():
    liberer, essaim = threading.Event(), st.EssaimStymphale(_limites(concurrence_max=1))
    _, tourne = essaim.soumettre(_d("a"), lambda _: liberer.wait(20))
    _, attend = essaim.soumettre(_d("b"), lambda _: 1)
    fil = threading.Thread(target=essaim.fermer)
    fil.start()
    with pytest.raises(st.ErreurStymphale, match="fermé"):
        attend.result(10)
    liberer.set()
    fil.join(10)
    assert tourne.result(1).valeur is True and not fil.is_alive()


def test_lot_partage_erreurs_et_delai():
    liberer = threading.Event()
    operations = {"double": lambda n: 2 * n, "faute": lambda: 1 / 0, "pendue": lambda: liberer.wait(20)}
    lot = [_d("a", operation="double", arguments={"n": 4}), _d("b", operation="double", arguments={"n": 4}),
           _d("c", operation="faute"), _d("d", operation="double", arguments={"m": 1}),
           _d("e", operation="pendue"), _d("f", operation="double", vram_mo=9_000)]
    with st.EssaimStymphale(_limites()) as essaim:
        rendu = essaim.executer_lot(st.lire_demandes(lot), operations, 300)
        liberer.set()
        lignes = {ligne["id"]: ligne for ligne in rendu["demandes"]}
        assert lignes["a"]["resultat"] == 8 and lignes["b"]["resultat_de"] == "a" and "resultat" not in lignes["b"]
        assert lignes["c"]["erreur"].startswith("ZeroDivisionError") and "TypeError" in lignes["d"]["erreur"]
        assert [lignes[i]["statut"] for i in "abcdef"] == [st.SERVIE, st.SERVIE, st.ECHOUEE, st.ECHOUEE, st.EXPIREE,
                                                           st.REFUSEE]
        with pytest.raises(st.ErreurStymphale, match="double, faute, pendue attendu"):
            essaim.executer_lot(st.lire_demandes([_d("x", operation="rm")]), operations)
    differe = st.Limites.lire({"seaux": {P: {"capacite": 1, "debit_par_s": 0.1}}})
    with st.EssaimStymphale(differe) as essaim:
        lot = [_d(i, operation="double", arguments={"n": k}) for k, i in enumerate("ab")]
        lignes = essaim.executer_lot(st.lire_demandes(lot), operations, 100)["demandes"]
        assert lignes[1]["statut"] == st.DIFFEREE and 9_000 < lignes[1]["revenir_dans_ms"] < 10_000


# ---------------------------------------------------------------------------------------------- façade, CLI, MCP
@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (("rafale",), "mode : etat"),
        (("etat", [_d("a")]), "aucune demande"),
        (("simulation",), "liste non vide"),
        (("simulation", None, {"delai_ms": 5}), "champ inconnu 'delai_ms'"),
        (("simulation", [_d("a")], {"rafale": {}}), "pas les deux"),
        (("simulation", None, {"rafale": {"doublons": 2}}), "doublons"),
        (("simulation", None, {"rafale": {"nombre": 10_001}}), "rafale.nombre"),
        (("execution", [_d("a", operation="x")], {"limites": {}}), "champ inconnu 'limites'"),
        (("execution", [_d("a", operation="x", preemptible=True)]), "réservé à la simulation"),
        (("execution", [_d("a", operation="x")]), "aucune attendu"),
        (("verification", "[{]"), "JSON illisible"),
    ],
)
def test_facade_refus_clairs(partage, arguments, message):
    with pytest.raises(st.ErreurStymphale, match=message):
        st.ordonnancer_essaim_stymphale(*arguments)


def test_facade_politique_refutee_rendue_avec_son_contre_exemple():
    rendu = st.ordonnancer_essaim_stymphale("simulation", [_d("a")], {"limites": {"reserve_creneaux": 8}})
    assert rendu["statut"] == st.POLITIQUE_REFUTEE_Z3 and rendu["theoremes"][0]["nom"] == "PROGRES_PRODUCTION"


def test_limites_du_processus_lues_dans_l_environnement(partage, monkeypatch):
    monkeypatch.setenv(st.VARIABLE_LIMITES, '{"vram_max_mo": 6000}')
    assert st.essaim_partage() is st.essaim_partage()
    assert st.ordonnancer_essaim_stymphale()["ressources"]["vram_mo"]["plafond"] == 6_000


def test_ligne_de_commande(tmp_path):
    fichier = tmp_path / "rafale.json"
    fichier.write_text(json.dumps([_d("a", vram_mo=9_000)]), encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    codes = []
    for arguments in (["--nombre", "40"], ["--fichier", str(fichier), "--mode", "verification"], ["--options", "{"]):
        rendu = subprocess.run([sys.executable, "src/stymphale_ordonnanceur_essaim.py", *arguments], cwd=RACINE,
                               env=env, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
        codes.append(rendu.returncode)
    assert codes == [0, 1, 2] and "refus : options : JSON illisible" in rendu.stderr


def _appeler(usine, **arguments) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool("ordonnancer_essaim_stymphale", arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 39
    assert usine.OUTILS[-12] == "ordonnancer_essaim_stymphale"
    schema = outils["ordonnancer_essaim_stymphale"].input_schema
    assert set(schema["properties"]) == {"mode", "demandes_json", "options_json"} and not schema.get("required")
    assert st.VERSION == "1.56" and usine.VERSION == "1.67" and "v1.67" in usine.serveur.instructions
    assert "39 outils" in usine.__doc__ and "ordonnancer_essaim_stymphale" in usine.__doc__
    assert "ordonnancer_essaim_stymphale" in usine.serveur.instructions


def test_mcp_etat_simulation_et_verification(usine, partage):
    etat = _appeler(usine)
    assert etat["statut"] == st.POLITIQUE_CERTIFIEE_Z3 and etat["disjoncteur"]["etat"] == st.FERME
    assert "ATTENTE_BORNEE" in etat["theoremes"] and etat["limites"]["vram_max_mo"] == 10_240
    rendu = _appeler(usine, mode="simulation", options_json={"rafale": {"nombre": 500}, "max_details": 3})
    assert rendu["statut"] == st.RAFALE_CERTIFIEE_Z3 and rendu["bilan"]["servies"] == 500
    assert len(rendu["demandes"]) == 3 and st.certificat_valide(rendu["certificat"])
    rendu = _appeler(usine, mode="verification", demandes_json=json.dumps([_d("a", vram_mo=9_000)]))
    assert rendu["statut"] == st.ALLOCATION_BLOQUEE_Z3 and rendu["depassements"][0]["exces"] == 808
    with pytest.raises(usine.ToolError, match="champ inconnu 'prio'"):
        _appeler(usine, mode="verification", demandes_json=[{"id": "a", "prio": P}])


def test_mcp_execution_lecture_seule_et_erreurs_masquees(usine, partage, monkeypatch):
    texte = {"texte_brut": "Montant : 1O 5OO,OO €"}
    lot = [_d(f"a{i}", A, operation="dompter_flux_chaotique", arguments=texte) for i in range(6)]
    rendu = _appeler(usine, mode="execution", demandes_json=lot)
    assert rendu["statut"] == "LOT_SERVI" and rendu["executions"] == 1 and rendu["bilan"] == {st.SERVIE: 6}
    assert rendu["demandes"][0]["resultat"] and all(ligne["resultat_de"] == "a0" for ligne in rendu["demandes"][1:])
    interdits = set(usine.OUTILS) - set(usine.OPERATIONS_STYMPHALE)
    assert {"executer_action_certifiee", "annuler_action_certifiee", "publier_evenement_federe", "reparer_local",
            "purger_ecuries_augias", "ordonnancer_essaim_stymphale", "cicatriser_incident_rag"} <= interdits
    for nom in ("executer_action_certifiee", "ordonnancer_essaim_stymphale", "main", "__import__"):
        with pytest.raises(usine.ToolError, match="operation : analyser_lacunes"):
            _appeler(usine, mode="execution", demandes_json=[_d("a", operation=nom)])
    jeton = "ghp_" + "a1B2" * 9

    def bavarde(texte_brut: str, regles_invariants_json: str = "") -> dict:
        raise RuntimeError(f"jeton {jeton}")

    monkeypatch.setattr(usine, "dompter_flux_chaotique", bavarde)
    rendu = _appeler(usine, mode="execution", demandes_json=lot[:1])
    assert rendu["statut"] == "LOT_PARTIEL" and jeton not in json.dumps(rendu)


MESURES = ("economie", "resultats", "cache", "maintenant_iso", "empreinte_sha256", "dans_budget_latence")


def _sans_mesures(objet):
    """Retire ce qui change d'un appel à l'autre : durées, cache, texte qui porte sa latence."""
    if isinstance(objet, dict):
        return {k: _sans_mesures(v) for k, v in objet.items() if "_ms" not in k and k not in MESURES}
    return [_sans_mesures(v) for v in objet] if isinstance(objet, list) else objet


def test_mcp_chaque_operation_rend_en_parallele_ce_qu_elle_rend_seule(usine, partage, monkeypatch, tmp_path):
    (tmp_path / "depot").mkdir()
    (tmp_path / "depot" / "a.py").write_text("def f(x):\n    return x + 1\n\n\ndef g(x):\n    return f(x)\n", "utf-8")
    monkeypatch.setenv("USINE_RACINE", str(tmp_path / "depot"))
    monkeypatch.setenv("USINE_INDEX_CHEMIN", str(tmp_path / "index.db"))
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(tmp_path / "depot"))
    monkeypatch.setenv(st.VARIABLE_LIMITES, json.dumps({"seaux": LARGE}))
    passages = ["Le contrat Durand prévoit un loyer de 1 200 € par mois.", "Le taux de TVA est de 20 %."]
    arguments = {
        "contexte_chirurgical": lambda i: {"cible": "a.py", "docs": bool(i % 2)},
        "rayons_x": lambda i: {"cible": "f", "budget_tokens": 400 + i},
        "chercher_cerveau": lambda i: {"requete": "f", "limite": 1 + i},
        "analyser_lacunes_prospectives": lambda i: {"requete": f"Quel est le loyer {i} ?", "passages": passages},
        "decouper_fractal": lambda i: {"texte": " ".join(passages) * (i + 1)},
        "juger_contrefactuel": lambda i: {"requete": "Quel est le loyer ?", "passages": passages,
                                          "reponse_candidate": f"Le loyer est de {1_198 + i} €."},
        "compiler_graphe_preuves": lambda i: {"requete": f"Loyer {i} ?", "passages": passages},
        "auditer_rag_retrocausal": lambda i: {"requete": "Quel est le loyer ?", "documents": passages,
                                              "reponse_candidate": f"Le loyer est de {1_198 + i} € par mois."},
        "analyser_tableau_z3": lambda i: {"contenu_document": (
            f"| Poste | Montant |\n|---|---|\n| A | {i} |\n| B | 5 |\n| Total | {5 + i + i % 2} |")},
        "planifier_raisonnement_multisaut": lambda i: {"requete": "Quel est le loyer du contrat Durand ?",
                                                       "passages": passages, "max_sauts": 1 + i},
        "simuler_impact_whatif": lambda i: {"passages": ["Le budget est de 4 000 €.",
                                                         "Le budget est plafonné à 5 000 €."],
                                            "perturbations": {"budget": 10.0 * i}},
        "arbitrer_conflits_hydre": lambda i: {"instant_reference_iso": "2026-01-01", "affirmations_json": [
            {"affirmation_id": f"a{k}", "cle_sujet": "tva", "valeur": 20 + k + i, "source_id": f"s{k}",
             "niveau_autorite": 5 - k, "horodatage_iso": "2025-01-01", "score_confiance": 0.9} for k in range(2)]},
        "dompter_flux_chaotique": lambda i: {"texte_brut": f"Montant : 1O 5{i:02d},OO €"},
    }
    assert set(arguments) == set(usine.OPERATIONS_STYMPHALE)
    cas = [(nom, i, fabrique(i)) for i in range(8) for nom, fabrique in arguments.items()]
    seuls = [_sans_mesures(getattr(usine, nom)(**a)) for nom, _, a in cas]
    rendu = _appeler(usine, mode="execution", demandes_json=[
        _d(f"{nom}-{i}", operation=nom, arguments=a) for nom, i, a in cas])
    assert rendu["statut"] == "LOT_SERVI", [ligne for ligne in rendu["demandes"] if "erreur" in ligne][:3]
    lignes = {ligne["id"]: ligne for ligne in rendu["demandes"]}
    obtenus = [_sans_mesures(lignes[ligne.get("resultat_de", ident)]["resultat"]) for ident, ligne in lignes.items()]
    assert obtenus == json.loads(json.dumps(seuls))
