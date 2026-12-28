"""Essaim réparé en vol (v1.75, étape 86) : détection, cause racine, mutations, preuve Z3 contre une énumération,
rejeu ciblé, pannes au hasard sur des graphes au hasard."""
import concurrent.futures
import itertools
import json
import random
import sys
from dataclasses import replace

import pytest

from src import cicatrisation_essaim_causal as ce

z3 = pytest.importorskip("z3")


def noeud(nom, *deps, agent="a", secours=("b", "c"), budget=10, **options):
    return ce.NoeudAgentEssaim(nom, agent, deps, budget=budget, secours=secours, **options)


def somme(ctx):
    """Le travail sain : 1, plus ce que rendent les dépendances."""
    ctx.depenser(1)
    return {"v": 1 + sum(e["v"] for e in ctx.entrees.values() if "v" in e)}


def equipe(**fautes):
    """Agents a, b et c. `fautes` : {agent: {nœud: fonction}} ; ailleurs, le travail sain."""
    def agent(nom):
        def executer(ctx):
            return fautes.get(nom, {}).get(ctx.noeud.racine, somme)(ctx)
        return ce.AgentEssaim(nom, executer)
    return [agent(n) for n in "abc"]


def tomber(_ctx):
    raise ConnectionError("outil injoignable")


def fausser(ctx):
    return {"v": somme(ctx)["v"] + 100}


def exact(attendu):
    return lambda _e, s: [] if s["v"] == attendu else [f"v = {s['v']}"]


def essaim(*noeuds, agents=None, plafond=1_000, **options):
    return ce.SuperviseurEssaimCausal(ce.TopologieEssaim(noeuds), agents or equipe(), plafond, **options)


CHAINE = (noeud("n1"), noeud("n2", "n1"), noeud("n3", "n2"), noeud("n4", "n3", contrat=exact(4)))


# --- Description de l'essaim ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("fabrique", [
    lambda: noeud("mission"), lambda: noeud("a~1"), lambda: noeud(""), lambda: noeud("n", budget=-1),
    lambda: noeud("n", budget=1.5), lambda: noeud("n", latence_max_ms=0), lambda: noeud("n", decouper=len),
    lambda: noeud("n", effet=True, facultatif=True), lambda: noeud("n", secours="bc"),
    lambda: ce.TopologieEssaim(()), lambda: ce.TopologieEssaim((noeud("n"), noeud("n"))),
    lambda: ce.TopologieEssaim((noeud("n", "absent"),)), lambda: essaim(noeud("n", agent="inconnu")),
    lambda: essaim(noeud("n"), plafond=-1), lambda: essaim(noeud("n"), fils=0)])
def test_description_incorrecte_refusee(fabrique):
    with pytest.raises(ce.ErreurEssaim):
        fabrique()


def test_utilitaires_forme_canonique_et_refus():
    assert ce._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}' == ce._canonique({"a": "é", "b": 1})
    with pytest.raises(ValueError, match="JSON"):
        ce._canonique(float("inf"))
    ce._exiger(True, "rien")
    with pytest.raises(ce.ErreurEssaim, match="motif"):
        ce._exiger(False, "motif")


def test_ancetres_du_plus_proche_au_plus_lointain_et_descendants():
    t = ce.TopologieEssaim((*CHAINE, noeud("x", "n1")))
    assert t.ancetres("n4") == ("n3", "n2", "n1") and set(t.descendants(["n2"])) == {"n2", "n3", "n4"}
    assert t.ordre.index("n1") < t.ordre.index("x") and len(t.ordre) == 5


def test_essaim_sain_termine_sans_incident_et_ne_paie_chaque_noeud_qu_une_fois():
    r = essaim(*CHAINE).executer({})
    assert r.statut == ce.TERMINE and r.sorties["n4"] == {"v": 4} and r.depense == 4
    assert [n for n, _ in r.executions] == ["n1", "n2", "n3", "n4"] and len(r.certificats) == 1


# --- Détection en vol ----------------------------------------------------------------------------------------------

def _sans_fin(ctx):
    while True:
        ctx.depenser(3)


def _hors_droits(ctx):
    ctx.outil("supprimer")


@pytest.mark.parametrize("genre, faute, options", [
    (ce.CRASH, tomber, {}), (ce.CRASH, lambda _: sys.exit(3), {}), (ce.BUDGET, _sans_fin, {}),
    (ce.LATENCE, lambda ctx: ctx.attendre(60), {"latence_max_ms": 200}),
    (ce.CONTRAT, lambda _: {"w": 1}, {"contrat": exact(1)}), (ce.CONTRAT, _hors_droits, {}),
    (ce.CONTRAT, lambda _: {"v": float("nan")}, {}), (ce.CONTRAT, lambda _: {"v": {1, 2}}, {}),
    (ce.QUALITE, lambda _: {"v": 0}, {"evaluer": lambda _e, s: min(1, s["v"]), "qualite_min": 0.5})])
def test_chaque_genre_de_panne_est_detecte_et_repare_sur_place(genre, faute, options):
    r = essaim(noeud("n", secours=("b",), **options), noeud("m", "n"), agents=equipe(a={"n": faute})).executer({})
    assert [s.incident.genre for s in r.suivis] == [genre] and r.suivis[0].causes == ("n",)
    assert r.statut == ce.CICATRISE and r.sorties["m"] == {"v": 2} and r.depense <= 1_000


def test_agent_qui_avale_le_refus_de_budget_reste_en_faute():
    def ruse(ctx):
        try:
            ctx.depenser(11)
        except Exception:  # noqa: BLE001
            return {"v": 1}
    r = essaim(noeud("n", secours=("b",)), agents=equipe(a={"n": ruse})).executer({})
    assert r.suivis[0].incident.genre == ce.BUDGET


def test_noeud_abandonne_ne_depense_plus_et_n_appelle_plus_d_outil():
    vus, appels, refus = [], [], []

    def lent(ctx):
        vus.append(ctx)
        ctx.arret.wait(30)
        for tentative in (lambda: ctx.depenser(5), lambda: ctx.outil("o")):
            try:
                tentative()
            except Exception as exc:  # noqa: BLE001
                refus.append(str(exc))
        ctx.fini_test = True
        return {"v": 1}
    n = noeud("n", latence_max_ms=100, droits={"o"})
    agents = [replace(a, droits=frozenset({"o"})) for a in equipe(a={"n": lent})]
    r = essaim(n, agents=agents, outils={"o": lambda: appels.append(1)}).executer({})
    assert vus[0].fini.wait(10) and refus == ["nœud abandonné"] * 2 and not appels
    assert vus[0].issue is None and vus[0].depense == 0 and r.depense == 1 and r.sorties == {"n": {"v": 1}}


def test_derive_de_qualite_cumulee_d_une_mission_a_l_autre():
    """0,90 passe le plancher à chaque fois ; c'est la répétition qui trahit l'agent."""
    notes = {"a": 0.90, "b": 1.0, "c": 1.0}
    agents = [ce.AgentEssaim(n, lambda _ctx, n=n: {"note": notes[n]}) for n in notes]
    sup = essaim(noeud("n", evaluer=lambda _e, s: s["note"], qualite_min=0.8, qualite_attendue=1.0), agents=agents)
    statuts = [sup.executer({}).statut for _ in range(4)]
    assert statuts == [ce.TERMINE, ce.CICATRISE, ce.CICATRISE, ce.CICATRISE]
    notes["a"] = 1.0  # l'agent s'est rétabli : plus d'alerte
    assert sup.executer({}).statut == ce.TERMINE


def test_un_agent_qui_modifie_ses_entrees_n_altere_pas_celles_des_autres():
    def vandale(ctx):
        ctx.entrees["n1"]["v"] = 999
        return {"v": 0}
    r = essaim(noeud("n1"), noeud("x", "n1"), noeud("y", "n1"), agents=equipe(a={"x": vandale}), fils=1).executer({})
    assert r.sorties["y"] == {"v": 2} and r.sorties["n1"] == {"v": 1}


# --- Cause racine --------------------------------------------------------------------------------------------------

def _sorties(**valeurs):
    return {ce.MISSION: "{}", **{n: json.dumps({"v": v}) for n, v in valeurs.items()}}


def _audit(entrees, sortie):
    return [] if sortie["v"] == 1 + sum(e.get("v", 0) for e in entrees.values()) else ["faux"]


def test_audit_designe_la_corruption_la_plus_en_amont():
    t = ce.TopologieEssaim([replace(n, audit=_audit) for n in CHAINE])
    symptome = ce.IncidentEssaim(ce.CONTRAT, "n4", "a", "")
    d = ce.diagnostiquer_cause_racine(t, _sorties(n1=1, n2=50, n3=99), symptome)  # n2 et n3 faux tous les deux
    assert (d.causes, d.fondement) == (("n2",), ce.AUDIT)
    assert d.impactes == ("n2", "n3", "n4") and d.sains == ("mission", "n1")[1:]
    assert ce.diagnostiquer_cause_racine(t, _sorties(n1=1, n2=50, n3=99), symptome,
                                         [(ce.AUDIT, ("n2",))]).fondement == ce.AUCUN  # coupable sans remède


def test_un_audit_sain_disculpe_et_une_sortie_illisible_accuse():
    t = ce.TopologieEssaim([replace(n, audit=_audit) if n.nom != "n1" else n for n in CHAINE])
    symptome = ce.IncidentEssaim(ce.CONTRAT, "n4", "a", "")
    ecartes = [(ce.INTERVENTION, ("n4",))]
    assert ce.diagnostiquer_cause_racine(t, _sorties(n1=7, n2=8, n3=9), symptome, ecartes).causes == ("n1",)
    casse = {**_sorties(n1=1, n2=2), "n3": '{"w":1}'}
    assert ce.diagnostiquer_cause_racine(t, casse, symptome).causes == ("n3",)


def test_sans_audit_les_suspects_vont_du_symptome_vers_l_amont_puis_ensemble_puis_l_isolement():
    t = ce.TopologieEssaim((noeud("n1"), noeud("n2", "n1"), noeud("s", "n2", facultatif=True)))
    symptome, ecartes, suite = ce.IncidentEssaim(ce.CRASH, "s", "a", ""), set(), []
    while (d := ce.diagnostiquer_cause_racine(t, _sorties(n1=1, n2=2), symptome, ecartes)).causes:
        suite.append((d.fondement, d.causes))
        ecartes.add(suite[-1])
    assert suite == [(ce.INTERVENTION, ("s",)), (ce.INTERVENTION, ("n2",)), (ce.INTERVENTION, ("n1",)),
                     (ce.COLLECTIF, ("s", "n2", "n1")), (ce.RECOURS, ("s",))]
    seul = ce.diagnostiquer_cause_racine(t, _sorties(n1=1, n2=2), symptome, [suite[0]], remontee=False)
    assert seul.causes == ("s",) and seul.fondement == ce.RECOURS


@pytest.mark.parametrize("coupable", ["n1", "n2", "n3", "n4"])
def test_corruption_silencieuse_attribuee_au_bon_noeud_et_les_innocents_gardent_leur_agent(coupable):
    r = essaim(*CHAINE, agents=equipe(a={coupable: fausser})).executer({})
    assert r.statut == ce.CICATRISE and r.sorties["n4"] == {"v": 4}
    assert [s.incident.noeud for s in r.suivis] == ["n4"] and r.suivis[0].causes == (coupable,)
    assert {n.nom: n.agent for n in r.topologie.noeuds} == {n.nom: "b" if n.nom == coupable else "a" for n in CHAINE}


def test_deux_parents_corrompus_que_rien_ne_distingue_sont_remplaces_ensemble():
    r = essaim(noeud("p"), noeud("q"), noeud("s", "p", "q", contrat=exact(3)),
               agents=equipe(a={"p": fausser, "q": fausser})).executer({})
    assert r.statut == ce.CICATRISE and r.sorties["s"] == {"v": 3}
    assert r.suivis[0].remedes[0][2] == ce.COLLECTIF and {"p", "q"} <= set(r.suivis[0].causes)


def test_panne_du_symptome_et_corruption_en_amont_sont_toutes_deux_trouvees():
    r = essaim(*CHAINE, agents=equipe(a={"n1": fausser, "n4": tomber})).executer({})
    assert r.statut == ce.CICATRISE and r.sorties["n4"] == {"v": 4} and len(r.suivis) == 1
    assert r.suivis[0].causes == ("n4", "n1")


def test_un_facultatif_qui_se_plaint_a_raison_n_est_pas_isole():
    """L'isoler ferait taire le seul nœud qui a vu la donnée fausse."""
    r = essaim(noeud("n1"), noeud("f", "n1", facultatif=True, contrat=exact(2)), noeud("s", "n1", "f"),
               agents=equipe(a={"n1": fausser})).executer({})
    assert r.statut == ce.CICATRISE and r.suivis[0].causes == ("n1",) and r.sorties["s"] == {"v": 4}


def test_cause_auditee_puis_seconde_cause_sans_audit_dans_le_meme_incident():
    r = essaim(noeud("p"), noeud("q", audit=_audit), noeud("s", "p", "q", contrat=exact(3)),
               agents=equipe(a={"p": fausser, "q": fausser})).executer({})
    assert [s.causes for s in r.suivis] == [("q", "p")] and r.sorties["s"] == {"v": 3}


def test_un_secours_corrompu_est_vu_par_l_audit_avant_de_relancer_l_aval():
    r = essaim(CHAINE[0], noeud("n2", "n1", audit=_audit), noeud("s", "n2", contrat=exact(3)),
               agents=equipe(a={"n2": fausser}, b={"n2": lambda _: {"v": 7}})).executer({})
    assert r.executions == [("n1", "a"), ("n2", "a"), ("s", "a"), ("n2", "b"), ("n2", "c"), ("s", "a")]


def test_deux_plaintes_d_une_meme_vague_pour_une_seule_cause():
    r = essaim(noeud("p"), noeud("x", "p", contrat=exact(2)), noeud("y", "p", contrat=exact(2)),
               agents=equipe(a={"p": fausser})).executer({})
    assert [(s.incident.noeud, s.causes) for s in r.suivis] == [("x", ("p",))] and r.sorties["y"] == {"v": 2}


def test_les_agents_essayes_en_vain_restent_en_quarantaine():
    fautes = {"n1": tomber}
    mission = ce._Mission(essaim(*CHAINE, agents=equipe(a=fautes, b=fautes)), "{}")
    assert mission.mener().statut == ce.CICATRISE and mission.quarantaine == {("n1", "a"), ("n1", "b")}

# --- Rejeu ciblé ---------------------------------------------------------------------------------------------------

def test_seul_le_sous_graphe_affecte_est_rejoue():
    noeuds = (noeud("n1"), noeud("x1"), noeud("x2", "x1"), noeud("n2", "n1", audit=_audit),
              noeud("s", "n2", "x2", contrat=exact(5)))
    r = essaim(*noeuds, agents=equipe(a={"n2": fausser})).executer({})
    suite = [n for n, _ in r.executions[r.suivis[0].depuis:]]
    assert suite == ["n2", "s"] and r.sorties["s"] == {"v": 5}
    assert r.suivis[0].certificat.rejeu == ("n2", "s") and r.conserves(r.suivis[0]) == 3


def test_deux_agents_en_panne_sur_le_meme_noeud_l_amont_n_est_pas_touche():
    fautes = {"n4": tomber}
    r = essaim(*CHAINE, agents=equipe(a=fautes, b=fautes)).executer({})
    assert r.sorties["n4"] == {"v": 4} and [n for n, _ in r.executions].count("n2") == 1
    assert [a for n, a in r.executions if n == "n4"] == ["a", "b", "c"]


def test_un_calcul_deja_fait_n_est_jamais_repaye():
    """L'amont est remplacé à tort, sans que ses sorties changent : l'aval ne repart pas, l'échec connu non plus."""
    r = essaim(*CHAINE, agents=equipe(a={"n4": tomber}, b={"n4": tomber}, c={"n4": tomber})).executer({})
    assert r.statut == ce.ESCALADE and "n4" not in r.sorties and r.sorties["n3"] == {"v": 3}
    assert len({(n, a) for n, a in r.executions}) == len(r.executions)


def test_lancement_hors_certificat_refuse():
    sup = essaim(*CHAINE)
    mission = ce._Mission(sup, "{}")
    with pytest.raises(ce.ErreurEssaim, match="hors certificat"):
        mission.derouler(sup.topologie, ["n1"], frozenset({"n2"}))
    mission.depense = 995
    with pytest.raises(ce.ErreurEssaim, match="hors certificat"):
        mission.derouler(sup.topologie, ["n1"], frozenset({"n1"}))
    assert not mission.executions


@pytest.mark.parametrize("agents, statut", [(equipe(), ce.TERMINE), (equipe(a={"envoi": tomber}), ce.ESCALADE)])
def test_un_noeud_a_effet_part_au_plus_une_fois(agents, statut):
    r = essaim(noeud("n"), noeud("envoi", "n", effet=True), agents=agents).executer({})
    assert r.statut == statut and [n for n, _ in r.executions].count("envoi") == 1
    if statut == ce.ESCALADE:
        assert any(c.enonces[ce.EFFET] == ce.REFUTE for c in r.certificats)


def test_plafond_trop_court_escalade_sans_etre_depasse():
    def cher(ctx):
        ctx.depenser(10)
        tomber(ctx)
    r = essaim(noeud("n"), noeud("m", "n"), agents=equipe(a={"n": cher}), plafond=25).executer({})
    assert r.statut == ce.ESCALADE and r.depense == 10
    assert r.certificats[-1].enonces[ce.PLAFOND] == ce.REFUTE and r.certificats[-1].contre_exemples[ce.PLAFOND]


def test_nombre_d_essais_borne():
    r = essaim(*CHAINE, agents=equipe(a={"n1": fausser}), max_essais=2).executer({})
    assert r.statut == ce.ESCALADE and r.suivis[0].essais == 2


@pytest.mark.parametrize("noeuds, plafond", [((noeud("x", "y"), noeud("y", "x")), 1_000), ((noeud("x"),), 9)])
def test_topologie_de_depart_non_certifiee_ne_part_pas(noeuds, plafond):
    with pytest.raises(ce.ErreurEssaim, match="départ refusée"):
        essaim(*noeuds, plafond=plafond).executer({})


# --- Mutations -----------------------------------------------------------------------------------------------------

def _muter(t, incident, fondement=ce.INTERVENTION, agents=None, **options):
    d = ce.DiagnosticCausal((incident.noeud,), fondement, (), ())
    return ce.muter_topologie_essaim(t, d, incident, agents or {a.nom: a for a in equipe()}, **options)


def _decoupable(**options):
    return noeud("d", "n", decouper=lambda e, i, k: {"n": {"l": e["n"]["l"][i::k]}},
                 fusionner=lambda s: {"v": sum(x["v"] for x in s)}, budget=12, **options)


def test_bascule_ecarte_la_quarantaine_et_les_agents_sans_les_droits():
    t = ce.TopologieEssaim((noeud("n", droits={"lire"}),))
    agents = {a.nom: replace(a, droits=frozenset({"lire"}) if a.nom != "b" else frozenset()) for a in equipe()}
    incident = ce.IncidentEssaim(ce.CRASH, "n", "a", "")
    propositions = _muter(t, incident, agents=agents)
    assert [m.topologie.par_nom["n"].agent for m in propositions] == ["c"]
    assert propositions[0].quarantaine == {("n", "a")}
    assert _muter(t, incident, agents=agents, quarantaine=[("n", "c")]) == []


def test_ordre_des_strategies_pour_un_budget_depasse():
    t = ce.TopologieEssaim((noeud("n"), _decoupable()))
    propositions = _muter(t, ce.IncidentEssaim(ce.BUDGET, "d", "a", ""))
    assert [m.strategie for m in propositions] == [ce.REALLOCATION, ce.DECOUPAGE, ce.BASCULE, ce.BASCULE]
    assert propositions[0].topologie.par_nom["d"].budget == 24
    parts = [n for n in propositions[1].topologie.noeuds if n.part]
    assert sum(p.budget for p in parts) == 12 and {p.racine for p in parts} == {"d"}
    assert propositions[1].topologie.par_nom["d"].agent == ce.FUSION


def test_decoupage_execute_les_parts_puis_un_noeud_decoupe_se_recompose_a_la_bascule():
    def lourd(ctx):
        ctx.depenser(4 * len(ctx.entrees["n"]["l"]) // 6)
        if len(ctx.entrees["n"]["l"]) > 3:
            ctx.attendre(60)
        return {"v": sum(ctx.entrees["n"]["l"])}
    agents = equipe(a={"n": lambda _: {"l": [1, 2, 3, 4, 5, 6]}, "d": lourd})
    r = essaim(noeud("n"), _decoupable(latence_max_ms=250), agents=agents).executer({})
    assert r.suivis[0].remedes[0][0] == ce.DECOUPAGE and r.sorties["d"] == {"v": 21}
    assert {n for n, _ in r.executions} == {"n", "d", "d~1", "d~2", "d~3"}
    entier = _muter(r.topologie, ce.IncidentEssaim(ce.CRASH, "d", ce.FUSION, ""))[0].topologie
    assert len(entier.noeuds) == 2 and entier.par_nom["d"].agent == "b" and entier.par_nom["d"].budget == 12
    assert entier.par_nom["d"].dependances == ("n",)


def test_isolement_reserve_aux_facultatifs_et_jamais_au_seul_parent_d_un_noeud():
    n, f, s = noeud("n"), noeud("f", "n", facultatif=True), noeud("s", "n", "f")
    incident = ce.IncidentEssaim(ce.CRASH, "f", "a", "")
    t = _muter(ce.TopologieEssaim((n, f, s)), incident, ce.RECOURS)
    assert [m.strategie for m in t] == [ce.ISOLATION] and t[0].topologie.par_nom["s"].dependances == ("n",)
    assert _muter(ce.TopologieEssaim((n, replace(f, facultatif=False), s)), incident, ce.RECOURS) == []
    assert _muter(ce.TopologieEssaim((n, f, noeud("s", "f"))), incident, ce.RECOURS) == []


def test_facultatif_perdu_mode_degrade():
    fautes = {"f": tomber}
    r = essaim(noeud("n"), noeud("f", "n", facultatif=True), noeud("s", "n", "f"),
               agents=equipe(a=fautes, b=fautes, c=fautes)).executer({})
    assert r.statut == ce.DEGRADE and r.sorties["s"] == {"v": 2} and "f" not in r.sorties


def test_agent_en_recidive_quitte_les_noeuds_qu_il_n_a_pas_encore_servis():
    fautes = {n.nom: tomber for n in CHAINE}
    r = essaim(*CHAINE, agents=equipe(a=fautes)).executer({})
    assert r.statut == ce.CICATRISE and len(r.suivis) == 2  # n1 puis n2 ; n3 et n4 ne lui sont plus confiés
    assert [a for _, a in r.executions] == ["a", "b", "a", "b", "b", "b"]


# --- Preuve Z3 -----------------------------------------------------------------------------------------------------

REF = ce.TopologieEssaim((noeud("n1", droits={"lire"}), noeud("n2", "n1"), noeud("n3", "n2", effet=True)))
DROITS = {a.nom: replace(a, droits=frozenset({"lire", "ecrire"})) for a in equipe()}


def _certifier(apres=REF, avant=REF, agents=None, **faits):
    faits = {"acquis": (), "depense": 0, "plafond": 100, **faits}
    faits.setdefault("rejeu", ce.calculer_rejeu(avant, apres, faits["acquis"]))
    return ce.certifier_cicatrisation_z3(REF, avant, apres, agents or DROITS, **faits)


def _avec(nom, **champs):
    return REF.modifier(replace(REF.par_nom[nom], **champs))


@pytest.mark.parametrize("enonce, faits, indice", [
    (ce.ACYCLIQUE, {"apres": _avec("n1", dependances=("n2",))}, "n1"),
    (ce.DROITS, {"apres": _avec("n1", droits={"lire", "ecrire"})}, "n1 / ecrire"),
    (ce.DROITS, {"apres": _avec("n1", agent="b"), "agents": {a.nom: a for a in equipe()}}, "n1 / lire"),
    (ce.PLAFOND, {"plafond": 29}, "n1"), (ce.PLAFOND, {"depense": 71}, "n1"),
    (ce.REJEU, {"apres": _avec("n1", agent="b"), "acquis": ("n1", "n2"), "rejeu": ("n1", "n3")}, "n2"),
    (ce.REJEU, {"acquis": ("n1",), "rejeu": ("n1", "n2", "n3")}, "perimes"),
    (ce.EFFET, {"entames": ("n3",)}, "n3"),
    (ce.AGENTS, {"quarantaine": [("n2", "a")]}, "n2 / a"),
    (ce.AGENTS, {"apres": _avec("n2", agent="intrus")}, "n2 / intrus"),
    (ce.STRUCTURE, {"apres": REF.modifier(retirer=["n3"])}, "n3"),
    (ce.STRUCTURE, {"apres": _avec("n3", dependances=("n1",))}, "n3 / lien n2"),
    (ce.STRUCTURE, {"apres": _avec("n2", latence_max_ms=99_999)}, "n2 / garde-fous")])
def test_mutation_falsifiee_refutee_avec_son_contre_exemple(enonce, faits, indice):
    c = _certifier(**faits)
    assert c.statut == ce.REFUSEE and c.enonces[enonce] == ce.REFUTE and not c.certifie
    assert indice in json.dumps(c.contre_exemples[enonce], ensure_ascii=False)
    assert {e for e, v in c.enonces.items() if v != ce.PROUVE} <= {enonce, ce.REJEU, ce.STRUCTURE}


def test_certificat_rejouable_par_un_autre_solveur_et_empreinte_stable():
    c = _certifier(_avec("n2", agent="b"), acquis=("n1", "n2"))
    assert c.certifie and c.rejeu == ("n2", "n3") and c.engage == 20
    questions = c.smtlib.split("(push 1)")[1:]
    assert len(questions) == len(ce.ENONCES) == 7
    for question in questions:
        solveur = z3.Solver()
        solveur.from_string(question.partition("(check-sat)")[0])
        assert solveur.check() == z3.unsat
    assert c.empreinte == _certifier(_avec("n2", agent="b"), acquis=("n1", "n2")).empreinte
    assert c.empreinte != _certifier(_avec("n2", agent="c"), acquis=("n1", "n2")).empreinte


def test_preuve_indecise_ou_calculs_en_desaccord_valent_refus(monkeypatch):
    vrai = ce._interroger
    monkeypatch.setattr(ce, "_interroger", lambda q: ({**vrai(q)[0], ce.DROITS: ce.INDECIS}, {}))
    assert _certifier().statut == ce.INDECISE and not _certifier().certifie
    monkeypatch.setattr(ce, "_interroger", vrai)
    direct = ce._Lecture.verifier
    monkeypatch.setattr(ce._Lecture, "verifier", lambda self: {**direct(self), ce.PLAFOND: False})
    assert _certifier().statut == ce.DIVERGENCE and not _certifier().certifie


def _ordonnable(liens):
    return any(all(p.index(d) < p.index(n) for n, deps in enumerate(liens) for d in deps)
               for p in itertools.permutations(range(len(liens))))


def test_z3_d_accord_avec_une_enumeration_sur_300_mutations_au_hasard():
    """L'oracle est écrit ici, sans le module : permutations pour les cycles, point fixe pour le rejeu."""
    alea, vus = random.Random(1), {e: set() for e in ce.ENONCES}
    for _ in range(300):
        liens = [[d for d in range(4) if d != n and alea.random() < (0.45 if d < n else 0.08)] for n in range(4)]
        perdus = [{d for d in range(i) if alea.random() < 0.05} for i in range(4)]
        ref = ce.TopologieEssaim([noeud(f"n{i}", *(f"n{d}" for d in {*deps, *perdus[i]} if d < i),
                                        budget=alea.randrange(5), droits=alea.sample(["x", "y"], alea.randrange(3)))
                                  for i, deps in enumerate(liens)])
        apres = ce.TopologieEssaim([replace(n, dependances=[f"n{d}" for d in deps], agent=alea.choice("aab"),
                                            droits=n.droits | set(alea.sample(["x", "y"], alea.random() < 0.15)))
                                    for n, deps in zip(ref.noeuds, liens, strict=True)])
        agents = {a.nom: replace(a, droits=frozenset("xy" if alea.random() < 0.9 else "x")) for a in equipe()}
        acquis = {f"n{i}" for i in range(4) if alea.random() < 0.5}
        perimes = {n.nom for n in apres.noeuds
                   if (n.agent, n.dependances) != (ref.par_nom[n.nom].agent, ref.par_nom[n.nom].dependances)}
        for _tour in range(4):
            perimes |= {n.nom for n in apres.noeuds if perimes.intersection(n.dependances)}
        attendu = {n.nom for n in ref.noeuds} - (acquis - perimes)
        rejeu = attendu ^ ({alea.choice(["n0", "n1", "n2", "n3"])} if alea.random() < 0.2 else set())
        quarantaine, depense = {(f"n{alea.randrange(4)}", "b")}, alea.randrange(12)
        c = ce.certifier_cicatrisation_z3(ref, ref, apres, agents, acquis=acquis, rejeu=rejeu, depense=depense,
                                          plafond=16, quarantaine=quarantaine)
        table, ordonnable = {n.nom: n for n in apres.noeuds}, _ordonnable(liens)
        oracle = {ce.ACYCLIQUE: ordonnable, ce.REJEU: rejeu == attendu, ce.EFFET: True,
                  ce.DROITS: all(n.droits <= ref.par_nom[n.nom].droits & agents[n.agent].droits
                                 for n in apres.noeuds),
                  ce.PLAFOND: depense + sum(table[n].budget for n in rejeu) <= 16,
                  ce.AGENTS: not any((n, table[n].agent) in quarantaine for n in rejeu),
                  ce.STRUCTURE: all(set(n.dependances) <= set(table[n.nom].dependances) for n in ref.noeuds)}
        for enonce, vrai in oracle.items():
            if enonce != ce.REJEU or ordonnable:
                assert (c.enonces[enonce] == ce.PROUVE) == vrai, (enonce, apres, faits_courts(c))
                vus[enonce].add(vrai)
        assert c.statut != ce.DIVERGENCE and c.certifie == all(v == ce.PROUVE for v in c.enonces.values())
    assert all(v == {True, False} for e, v in vus.items() if e != ce.EFFET)  # le tirage a couvert les deux issues


def faits_courts(certificat):
    return certificat.statut, certificat.enonces


# --- Chaos ---------------------------------------------------------------------------------------------------------

def _graphe_au_hasard(alea, taille=8):
    """Un graphe connexe vers `fin`, seul à savoir ce qui est juste : le symptôme y est loin de sa cause."""
    liens = {f"n{i}": sorted({f"n{alea.randrange(i)}" for _ in range(alea.randrange(1, 3))}) if i else []
             for i in range(taille)}
    valeurs = {}
    for nom, deps in liens.items():
        valeurs[nom] = 1 + sum(valeurs[d] for d in deps)
    feuilles = [n for n in liens if not any(n in deps for deps in liens.values())]
    attendu = 1 + sum(valeurs[f] for f in feuilles)
    return [*(noeud(n, *deps) for n, deps in liens.items()), noeud("fin", *feuilles, contrat=exact(attendu))], attendu


@pytest.mark.parametrize("graine", range(6))
def test_corruption_au_hasard_sur_graphe_au_hasard(graine):
    alea = random.Random(graine)
    for _ in range(8):
        noeuds, attendu = _graphe_au_hasard(alea)
        coupable = alea.choice(noeuds[:-1]).nom
        r = essaim(*noeuds, agents=equipe(a={coupable: fausser}), plafond=5_000, max_essais=64).executer({})
        assert r.statut == ce.CICATRISE and r.sorties["fin"] == {"v": attendu}
        assert r.suivis[0].causes == (coupable,) and all(c.statut != ce.DIVERGENCE for c in r.certificats)


@pytest.mark.parametrize("graine", range(4))
def test_chaos_jamais_de_resultat_faux_ni_de_plafond_depasse(graine):
    """Pannes sur les trois agents à la fois : guérir est parfois impossible, mentir ou trop dépenser jamais."""
    alea, statuts = random.Random(100 + graine), set()
    for _ in range(12):
        noeuds, attendu = _graphe_au_hasard(alea, 6)
        fautes = {a: {n.nom: alea.choice((tomber, fausser, _sans_fin)) for n in noeuds if alea.random() < 0.25}
                  for a in "abc"}
        r = essaim(*noeuds, agents=equipe(**fautes), plafond=alea.choice((75, 150, 2_000))).executer({})
        statuts.add(r.statut)
        assert r.sorties.get("fin", {"v": attendu}) == {"v": attendu} and r.depense <= 2_000
        assert ("fin" in r.sorties) == (r.statut != ce.ESCALADE)
        assert all(c.depense + c.engage <= c.plafond for c in r.certificats if c.certifie)
        assert r.depense <= r.certificats[-1].plafond
    assert ce.CICATRISE in statuts


def test_meme_mission_memes_decisions():
    def jouer():
        r = essaim(*CHAINE, noeud("x", "n1"), agents=equipe(a={"n1": fausser, "x": tomber})).executer({})
        return r.executions, [s.remedes for s in r.suivis], [c.empreinte for c in r.certificats], r.depense
    assert jouer() == jouer()


def test_plusieurs_essaims_en_parallele():
    sup = essaim(*CHAINE, agents=equipe(a={"n2": fausser}))
    with concurrent.futures.ThreadPoolExecutor(4) as fils:
        rapports = list(fils.map(sup.executer, [{}] * 12))
    assert {(r.statut, r.sorties["n4"]["v"], r.suivis[0].causes) for r in rapports} == {(ce.CICATRISE, 4, ("n2",))}


# --- Raccords, campagne et commande --------------------------------------------------------------------------------

def test_bascule_sur_un_modele_local_vulkan(monkeypatch):
    from outils import generation_contrainte_gbnf as gbnf
    recus = []

    def transport(methode, url, corps, _delai):
        recus.append((methode, url, corps["temperature"]))
        return {"choices": [{"message": {"content": " 41 "}}]}
    monkeypatch.setattr(gbnf, "transport_http_local", transport)
    vulkan = ce.agent_vulkan("vulkan", lambda e: f"{e}", lambda texte: {"v": int(texte)})
    r = essaim(noeud("n", secours=("vulkan",)), noeud("m", "n"),
               agents=[*equipe(a={"n": tomber}), vulkan]).executer({})
    assert r.sorties["m"] == {"v": 42} and "(local)" in r.suivis[0].remedes[0][3]
    assert recus == [("POST", "http://127.0.0.1:8080/v1/chat/completions", 0)]
    with pytest.raises(ValueError, match="boucle locale"):
        ce.agent_vulkan("v", str, str, url="http://example.com:8080")


def test_cicatrisation_visible_dans_le_traceur_de_l_etape_82():
    from src import traceur_decisions_agent as tr
    traceur = tr.TraceurDecisions("essaim")
    essaim(*CHAINE, agents=equipe(a={"n2": fausser}), traceur=traceur).executer({})
    span = traceur.trace().racine()
    assert span.nom == "cicatrisation" and span.attributs["causes"] == "n2" and span.attributs["gueri"] is True


def test_campagne_guerit_plus_de_95_pour_cent_sans_rien_publier_de_faux():
    r = ce.lancer_campagne(4, graine=7, latence_max_ms=400)
    total, renonce = r["total"], r["sans_remede"]
    assert total["missions"] == total["detectees"] == 32 and total["gueries"] > 0.95 * 32
    assert total["publies_faux"] == renonce["publies_faux"] == 0 and renonce["escalades"] == renonce["missions"]
    assert total["causes_exactes"] > 0.9 * 32 and r["temoin_sans_remontee"]["gueries"] == 0
    assert r["familles"]["FACULTATIF_PERDU"]["degradees"] == 4 and r["exemple"].certificat.certifie


def test_angle_mort_une_permutation_que_rien_ne_controle_est_publiee_fausse():
    """Limite connue, tenue par un test : sans symptôme, aucun incident, et le résultat faux sort."""
    essais = [ce.eprouver([ce.PanneEssaim(ce.PERMUTATION, "ventes")], g, latence_max_ms=10_000) for g in range(12)]
    assert not any(e["detecte"] for e in essais) and any(e["publie_faux"] for e in essais)


def test_commande(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(type(sys.stdout), "reconfigure", lambda *_a, **_k: None, raising=False)
    assert ce.main(["--pannes", "1", "--json"]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["reussi"] and r["taux_guerison_pct"] == 100.0 and r["version"] == "1.75"
    assert ce.main(["--pannes", "1"]) == 0
    sortie = capsys.readouterr().out
    assert "Guérison en vol" in sortie and ce.CERTIFIEE in sortie and "Tout est conforme." in sortie
    with pytest.raises(SystemExit):
        ce.main(["--pannes", "0"])
