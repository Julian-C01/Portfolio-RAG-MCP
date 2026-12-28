"""Étape 103 : signaux faibles FR/EN, test de traction à 0,00 EUR et certificat Z3."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from fractions import Fraction
from html.parser import HTMLParser
from math import comb
from pathlib import Path

import pytest
import z3

from src import explorateur_niches_100eur as en
from src import traceur_decisions_agent as td
from src import validateur_demande_reelle as vd

RACINE = Path(__file__).resolve().parent.parent
NICHES = {niche["id"]: niche for niche in en.catalogue_niches()}
CONFORME = dict.fromkeys(en.EXIGENCES_LEGALES, True)
HUMAIN = [{"nom": "livraison", "executant": "humain"}]


def _signal(niche: str = "micro_outil_saas-2-fr", **champs) -> dict:
    return {**NICHES[niche], "besoin": "releves", "intentions_mensuelles": 1_000, "mois_recurrents": 12, "urgence": 6,
            "absence_solution": 6, "panier_moyen_eur": 20, **champs}


def _mesures(vus: int, inscrits: int, cout=0, **champs) -> dict:
    return {"visiteurs_uniques": vus, "clics_cta": max(inscrits, vus // 4), "inscriptions": inscrits, "cout_eur": cout, **champs}


@pytest.fixture(scope="module")
def simulation() -> dict:
    return en.simuler_marche()


@pytest.fixture
def validateur(simulation) -> vd.ValidateurDemandeReelle:
    return vd.ValidateurDemandeReelle(simulation=simulation)


@pytest.fixture
def opportunite(validateur) -> dict:
    return validateur.detecter_signaux_faibles([_signal(conformite=CONFORME)])["opportunites"][0]


# --- signaux
def test_les_signaux_sont_classes_du_plus_fort_au_plus_faible(validateur):
    radar = validateur.detecter_signaux_faibles([
        _signal(besoin="faible", intentions_mensuelles=10, urgence=1), _signal(besoin="fort", intentions_mensuelles=9_000, urgence=9),
        _signal(besoin="moyen")])
    assert [o["id"] for o in radar["opportunites"]] == ["fort", "moyen", "faible"]
    assert all(0 <= o["score_signal"] <= 100 for o in radar["opportunites"])


def test_les_bornes_du_score_sont_0_et_100(validateur):
    nul = dict.fromkeys(("intentions_mensuelles", "mois_recurrents", "urgence", "absence_solution", "panier_moyen_eur"), 0)
    plein = {"intentions_mensuelles": 1e6, "mois_recurrents": 12, "urgence": 10, "absence_solution": 10, "panier_moyen_eur": 500}
    scores = {o["id"]: o["score_signal"] for o in validateur.detecter_signaux_faibles(
        [_signal(besoin="nul", **nul), _signal(besoin="plein", **plein)])["opportunites"]}
    assert scores == {"nul": 0, "plein": 100}


@pytest.mark.parametrize("critere, haut", [("intentions_mensuelles", 5_000), ("urgence", 9), ("absence_solution", 9), ("panier_moyen_eur", 40)])
def test_chaque_critere_releve_le_score(validateur, critere, haut):
    radar = validateur.detecter_signaux_faibles([_signal(besoin="base"), _signal(besoin="mieux", **{critere: haut})])
    assert [o["id"] for o in radar["opportunites"]] == ["mieux", "base"]


def test_un_pic_d_un_mois_pese_moins_qu_une_demande_recurrente(validateur):
    radar = validateur.detecter_signaux_faibles([_signal(besoin="pic", mois_recurrents=1), _signal(besoin="durable")])
    assert [o["id"] for o in radar["opportunites"]] == ["durable", "pic"]


def test_un_besoin_vu_en_francais_et_en_anglais_est_reuni(validateur):
    radar = validateur.detecter_signaux_faibles([_signal(), _signal("micro_outil_saas-2-en", besoin=" Releves ", urgence=9)])
    (o,) = radar["opportunites"]
    assert o["confirme_fr_en"] and o["marche"] == "EN" and set(o["titres"]) == {"FR", "EN"} and o["nombre_signaux"] == 2
    assert o["score_signal"] == max(o["scores_par_marche"].values())


def test_repeter_un_signal_ne_gonfle_pas_le_score(validateur):
    un, trois = (validateur.detecter_signaux_faibles([_signal()] * n)["opportunites"][0] for n in (1, 3))
    assert un["score_signal"] == trois["score_signal"]


@pytest.mark.parametrize("langue, marche", [("fr", "FR"), ("en", "EN")])
def test_la_langue_filtre_les_signaux(validateur, langue, marche):
    radar = validateur.detecter_signaux_faibles([_signal(), _signal("micro_outil_saas-2-en")], langue)
    assert [o["marche"] for o in radar["opportunites"]] == [marche] and radar["ignores"] == 1


def test_la_langue_du_signal_remplace_le_marche(validateur):
    signal = _signal(langue="en")
    del signal["marche"]
    assert validateur.detecter_signaux_faibles([signal])["opportunites"][0]["marche"] == "EN"


@pytest.mark.parametrize("champs", [{"taches": HUMAIN}, {"autonomie_humaine_requise": True}, {"autonomie_humaine_requise": None}, {"taches": []}])
def test_une_logistique_humaine_est_rejetee(validateur, champs):
    radar = validateur.detecter_signaux_faibles([_signal(urgence=10, **champs)])
    assert radar["opportunites"] == [] and len(radar["rejets"]) == 1 and radar["rejets"][0]["motifs"]


def test_un_signal_humain_ecarte_tout_le_besoin(validateur):
    for signaux in ([_signal(), _signal(taches=HUMAIN)], [_signal(taches=HUMAIN), _signal()]):
        assert validateur.detecter_signaux_faibles(signaux)["opportunites"] == []


def test_un_projet_existant_est_rejete(validateur):
    assert validateur.detecter_signaux_faibles([_signal(titre="Module pour Angle Mort")])["opportunites"] == []


@pytest.mark.parametrize("brut", [None, "texte", {}, _signal(urgence=11), _signal(urgence=float("nan")), _signal(panier_moyen_eur=-1),
                                  _signal(intentions_mensuelles="100"), _signal(marche="DE"), _signal(archetype="x"), _signal(titre=" ")])
def test_un_signal_illisible_est_rejete_sans_bloquer_les_autres(validateur, brut):
    radar = validateur.detecter_signaux_faibles([brut, _signal(besoin="sain")])
    assert [o["id"] for o in radar["opportunites"]] == ["sain"] and radar["rejets"][0]["rang"] == 0


@pytest.mark.parametrize("signaux, langue", [([], "de"), ([], None), ("texte", "fr"), ({}, "fr"), (None, "fr")])
def test_une_demande_illisible_est_refusee(validateur, signaux, langue):
    with pytest.raises(vd.ErreurValidateur):
        validateur.detecter_signaux_faibles(signaux, langue)


def test_les_champs_inconnus_ne_sont_pas_recopies(validateur):
    radar = validateur.detecter_signaux_faibles([_signal(auteur="personne@exemple.fr")])
    assert "personne@exemple.fr" not in json.dumps(radar)


# --- seuil
def test_le_seuil_vient_du_cout_et_de_la_marge_de_l_explorateur(validateur, simulation):
    bras = simulation["bras"][0]
    attendu = Fraction("0.012") * bras["cout"] / bras["valeur"] * 5
    assert validateur.seuil_intention({"archetype": "micro_outil_saas", "marche": "FR"}) == attendu


def test_un_panier_plus_faible_releve_le_seuil_un_plus_fort_ne_l_abaisse_pas(validateur):
    base = {"archetype": "micro_outil_saas", "marche": "FR"}
    modele, faible, fort, nul = (validateur.seuil_intention({**base, "panier_moyen_eur": p}) for p in (None, 5, 900, 0))
    assert faible > modele == fort and nul == 1


@pytest.mark.parametrize("taux", [Fraction(3, 1000), Fraction(1, 50), Fraction(9, 100), Fraction(1, 2)])
@pytest.mark.parametrize("vus", [50, 75, 200])
def test_le_risque_de_feu_vert_a_tort_reste_sous_5_pour_cent(taux, vus):
    def risque(k: int) -> Fraction:
        return sum(comb(vus, i) * taux**i * (1 - taux) ** (vus - i) for i in range(k, vus + 1))

    requis = vd.inscriptions_requises(vus, taux)
    assert risque(requis) <= Fraction(5, 100)
    assert requis == int(taux * vus) + 1 or risque(requis - 1) > Fraction(5, 100)
    assert vd._risque(vus, requis, float(taux)) == pytest.approx(float(risque(requis)))


def test_aucune_inscription_ne_suffit_a_un_seuil_de_100_pour_cent():
    assert vd.inscriptions_requises(500, Fraction(1)) is None


# --- protocole
def test_le_protocole_coute_zero_euro(validateur, opportunite):
    protocole = validateur.concevoir_smoke_test_zero_euro(opportunite)
    assert protocole["budget_eur"] == 0 and set(protocole["couts_eur"].values()) == {0.0}
    assert all(en._COUT_CANAL[en.CANAUX.index(canal)] == 0 for canal in protocole["canaux"])
    assert "publicite" in protocole["canaux_exclus"]


def test_le_protocole_fixe_ses_cibles_avant_le_test(validateur, opportunite):
    cibles = validateur.concevoir_smoke_test_zero_euro(opportunite)["cibles"]
    assert cibles["visiteurs_uniques_min"] == 50 and cibles["visiteurs_uniques_conseilles"] >= 50
    assert 0 < cibles["taux_intention_min"] < cibles["taux_clic_cta"] <= 1
    vus, requis = 100, cibles["inscriptions_requises"][100]
    assert validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(vus, requis))["statut"] == vd.FEU_VERT
    assert validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(vus, requis - 1))["statut"] != vd.FEU_VERT


def test_les_pages_a_b_existent_dans_les_deux_langues(validateur):
    o = validateur.detecter_signaux_faibles([_signal(), _signal("micro_outil_saas-2-en")])["opportunites"][0]
    pages = validateur.concevoir_smoke_test_zero_euro(o)["pages"]
    assert set(pages) == {"FR", "EN"}
    for langue, page in pages.items():
        assert page["accroches"]["A"] != page["accroches"]["B"] and set(page["html"]) == {"A", "B"}
        assert f'lang="{langue.lower()}"' in page["html"]["A"]
    assert "Aucun paiement" in pages["FR"]["html"]["A"] and "20,00 EUR" in pages["FR"]["html"]["A"]
    assert "No payment" in pages["EN"]["html"]["B"] and "20.00 EUR" in pages["EN"]["html"]["B"]


def test_la_page_demande_un_accord_non_coche_et_ne_charge_rien(validateur, opportunite):
    champs, balises = [], set()

    class Lecteur(HTMLParser):
        def handle_starttag(self, balise, attributs):
            balises.add(balise)
            if balise == "input":
                champs.append(dict(attributs))

    texte = validateur.concevoir_smoke_test_zero_euro(opportunite)["pages"]["FR"]["html"]["A"]
    Lecteur().feed(texte)
    (accord,) = [c for c in champs if c.get("type") == "checkbox"]
    assert "required" in accord and "checked" not in accord
    assert not balises & {"script", "img", "link", "iframe"} and "http" not in texte


def test_le_titre_est_echappe_dans_la_page(validateur):
    o = validateur.detecter_signaux_faibles([_signal(titre="<script>alert(1)</script> {cta}")])["opportunites"][0]
    texte = validateur.concevoir_smoke_test_zero_euro(o)["pages"]["FR"]["html"]["A"]
    assert "<script>" not in texte and "&lt;script&gt;" in texte


def test_l_affiliation_n_affiche_pas_de_prix(validateur):
    page = validateur.concevoir_smoke_test_zero_euro(NICHES["contenu_affiliation-1-fr"])["pages"]["FR"]
    assert "affiliation" in page["offre"] and "EUR" not in page["offre"]


def test_pas_de_protocole_pour_une_idee_humaine(validateur, opportunite):
    with pytest.raises(vd.ErreurValidateur, match="intervention humaine"):
        validateur.concevoir_smoke_test_zero_euro({**opportunite, "taches": HUMAIN})


# --- certificat
def test_la_regle_est_prouvee_pour_toute_valeur():
    preuve = vd.prouver_regle()
    assert preuve["prouve"] and len(preuve["theoremes"]) == 8 and all(preuve["temoins"].values())


@pytest.mark.parametrize("obligation", ["cout_du_test_nul", "echantillon_minimal", "intention_au_dessus_du_seuil", "autonomie_100_pct"])
def test_la_preuve_echoue_si_une_obligation_est_retiree(monkeypatch, obligation):
    origine = vd._regle

    def affaiblie(*termes):
        obligations, statuts = origine(*termes)
        feu_vert = z3.And(*(f for nom, f in obligations.items() if nom != obligation))
        return obligations, {**statuts, vd.FEU_VERT: feu_vert, vd.PROLONGER: z3.Not(z3.Or(feu_vert, statuts[vd.TUER]))}

    monkeypatch.setattr(vd, "_regle", affaiblie)
    assert not vd.prouver_regle()["prouve"]


def test_une_traction_prouvee_donne_le_feu_vert(validateur, opportunite):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18))
    assert c["statut"] == "FEU_VERT_BUDGET_30EUR" and c["certitude_z3"] == 1 and c["motifs"] == []
    assert set(c["obligations"].values()) == {"DEMONTREE"} and c["taux_intention"] == 0.15


@pytest.mark.parametrize("capital, budget", [(75, 0), (100, 25), (105, 30), (500, 30)])
def test_le_budget_respecte_30_eur_et_le_plancher_de_75(simulation, opportunite, capital, budget):
    c = vd.ValidateurDemandeReelle(capital, simulation=simulation).evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18))
    assert c["statut"] == vd.FEU_VERT and c["budget_max_eur"] == budget


def test_l_explorateur_accepte_le_budget_du_feu_vert(validateur, opportunite):
    budget = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18))["budget_max_eur"]
    assert en.ExplorateurNiches100EUR().engager(opportunite, budget)["statut"] == en.AUTONOME


@pytest.mark.parametrize("vus, inscrits", [(50, 0), (200, 1), (5_000, 100)])
def test_une_faible_conversion_tue_l_idee_sans_entamer_les_100_eur(validateur, opportunite, vus, inscrits):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(vus, inscrits))
    assert c["statut"] == "TUER_IDEE_ZERO_PERTE" and c["budget_max_eur"] == 0 and c["capital_preserve_eur"] == 100


@pytest.mark.parametrize("vus, inscrits", [(0, 0), (10, 10), (49, 0), (49, 40)])
def test_un_echantillon_trop_faible_prolonge_le_test(validateur, opportunite, vus, inscrits):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(vus, inscrits))
    assert c["statut"] == "PROLONGER_SMOKE_TEST" and c["budget_max_eur"] == 0
    assert c["obligations"]["echantillon_minimal"] == "REFUTEE"


def test_un_taux_non_distinguable_du_hasard_prolonge_le_test(validateur, opportunite):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(50, 3))
    assert c["taux_intention"] > c["seuil_intention"] and c["inscriptions_requises"] > 3 and c["statut"] == vd.PROLONGER


@pytest.mark.parametrize("cout, etat", [(0.01, "REFUTEE"), (5, "REFUTEE"), (None, "INDECISE")])
def test_un_cout_non_nul_ou_inconnu_interdit_le_feu_vert(validateur, opportunite, cout, etat):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(500, 200, cout))
    assert c["statut"] == vd.PROLONGER and c["obligations"]["cout_du_test_nul"] == etat and c["budget_max_eur"] == 0
    assert c["capital_preserve_eur"] == (None if cout is None else 100 - cout)


@pytest.mark.parametrize("champs", [{"autonomie_100_pct": False}, {"autonomie_100_pct": None}, {"taches": HUMAIN}, {"autonomie_humaine_requise": True}])
def test_une_tache_humaine_tue_l_idee_malgre_la_traction(validateur, opportunite, champs):
    c = validateur.evaluer_traction_et_certifier_z3({**opportunite, **champs}, _mesures(500, 200))
    assert c["statut"] == vd.TUER and c["obligations"]["autonomie_100_pct"] == "REFUTEE"


@pytest.mark.parametrize("mesures", [
    None, {}, _mesures(100, 5, clics_cta=4), _mesures(100, 5, clics_cta=101), _mesures(-1, 0), _mesures(100, True), _mesures(100.0, 5),
    _mesures(100, 5, -1), _mesures(100, 5, 0.001), _mesures(100, 5, float("nan")), _mesures(100, 5, 101)])
def test_des_metriques_illisibles_ne_donnent_aucun_certificat(validateur, opportunite, mesures):
    with pytest.raises(vd.ErreurValidateur):
        validateur.evaluer_traction_et_certifier_z3(opportunite, mesures)


def test_une_regle_non_prouvee_ne_delivre_aucun_certificat(monkeypatch, validateur, opportunite):
    monkeypatch.setattr(vd, "prouver_regle", lambda: {"prouve": False})
    with pytest.raises(vd.ErreurValidateur, match="non prouvée"):
        validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18))


# --- sceau
def test_le_certificat_est_reproductible_et_revele_toute_alteration(validateur, opportunite):
    a, b = (validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18)) for _ in range(2))
    assert a["empreinte"] == b["empreinte"] and len(a["empreinte"]) == 64
    assert vd.verifier_certificat(json.loads(json.dumps(a)))
    for alteration in ({"budget_max_eur": 30.0}, {"titre": "autre"}, {"faits": {**a["faits"], "inscriptions": 30}}, {"empreinte": "0" * 64}):
        assert not vd.verifier_certificat({**a, **alteration})
    assert not vd.verifier_certificat({}) and not vd.verifier_certificat(None)


def test_un_statut_invente_est_refuse_meme_avec_une_empreinte_recalculee(validateur, opportunite):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, _mesures(200, 0))
    faux = {n: v for n, v in c.items() if n not in ("empreinte", "signature", "traceparent")} | {"statut": vd.FEU_VERT, "budget_max_eur": 25.0}
    assert not vd.verifier_certificat({**faux, "empreinte": vd._empreinte(faux)})


def test_la_cle_signe_le_certificat(simulation, opportunite):
    cle = b"cle-de-test-assez-longue"
    c = vd.ValidateurDemandeReelle(simulation=simulation, cle=cle).evaluer_traction_et_certifier_z3(opportunite, _mesures(120, 18))
    assert vd.verifier_certificat(c, cle) and not vd.verifier_certificat(c, b"une-autre-cle-de-test")
    with pytest.raises(vd.ErreurValidateur):
        vd.ValidateurDemandeReelle(cle=b"courte")


# --- traces
def test_les_trois_operations_forment_une_trace_prouvee(simulation):
    traceur = td.TraceurDecisions("essai")
    v = vd.ValidateurDemandeReelle(simulation=simulation, traceur=traceur)
    with traceur.span("mission", "MISSION") as mission:
        radar = v.detecter_signaux_faibles([_signal()])
        o = radar["opportunites"][0]
        resultats = [radar, v.concevoir_smoke_test_zero_euro(o), v.evaluer_traction_et_certifier_z3(o, _mesures(120, 18))]
    assert {td.ContexteW3C.lire(r["traceparent"]).trace_id for r in resultats} == {mission.contexte.trace_id}
    trace = traceur.trace()
    assert [s.nom for s in trace.spans] == ["mission", "demande.detecter_signaux", "demande.concevoir_smoke_test", "demande.certifier_traction"]
    assert td.verifier_integrite_trace_z3(trace).valide and trace.vers_otlp()["resourceSpans"]


@pytest.mark.parametrize("mesures, verdict, statut", [
    (_mesures(120, 18), td.PROUVE, td.OK), (_mesures(200, 0), td.REFUTE, td.BLOQUE_Z3), (_mesures(500, 200, None), td.INDECIS, td.BLOQUE_Z3)])
def test_le_span_porte_l_empreinte_et_le_verdict(validateur, opportunite, mesures, verdict, statut):
    c = validateur.evaluer_traction_et_certifier_z3(opportunite, mesures, parent="00-" + "12" * 16 + "-" + "34" * 8 + "-01")
    (span,) = validateur.traceur.trace("12" * 16).spans
    assert (span.gardes[0]["empreinte"], span.gardes[0]["verdict"], span.statut) == (c["empreinte"], verdict, statut)


def test_la_demonstration_s_affiche_en_cp1252():
    fini = subprocess.run([sys.executable, "-X", "utf8=0", "-m", "src.validateur_demande_reelle"], cwd=RACINE, capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "cp1252"}, timeout=120, check=False)
    assert fini.returncode == 0, fini.stderr
    sortie = fini.stdout.decode("ascii")
    assert all(statut in sortie for statut in (vd.FEU_VERT, vd.PROLONGER, vd.TUER))
