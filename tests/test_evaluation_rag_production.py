"""Étape 33 (v1.22) : évaluation RAG en production. Sans modèle ni réseau externe."""
import json
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import evaluation_rag_production as ev
from controle_acces import ContexteIdentite
from mycelium import ReseauMycelium

QUESTION = "Quel est le délai de remboursement des frais de déplacement ?"
PASSAGES = [{"extrait": "Les frais de déplacement sont remboursés sous 30 jours après dépôt du justificatif."},
            {"extrait": "Le télétravail est autorisé deux jours par semaine pour les équipes techniques."}]
FIDELE = "Les frais de déplacement sont remboursés sous 30 jours après le dépôt du justificatif."
HALLUCINEE = "Le remboursement est versé en 3 heures par Jupiter Finance grâce au code ZX-9987."


def juge_repond(score):
    return lambda charge: {"choices": [{"message": {"content": json.dumps({"score": score})}}]}


def port_ferme():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- RAGAS déterministe

def test_reponse_fidele_vs_hallucinee():
    e = ev.EvaluateurRagasDeterministe()
    fidele = e.evaluer(QUESTION, FIDELE, PASSAGES)
    inventee = e.evaluer(QUESTION, HALLUCINEE, PASSAGES)
    assert fidele.score_fidelite > 0.9 and fidele.verdict == "SAIN"
    assert inventee.score_fidelite < 0.3
    assert inventee.verdict == "CRITIQUE" and inventee.score_global_ragas < fidele.score_global_ragas


def test_scores_bornes_et_cas_vides():
    e = ev.EvaluateurRagasDeterministe()
    for q, r, p in [("", "", []), (QUESTION, FIDELE, []), (QUESTION, "", PASSAGES)]:
        res = e.evaluer(q, r, p)
        for note in (res.score_fidelite, res.score_pertinence_contexte, res.score_pertinence_reponse,
                     res.score_global_ragas):
            assert 0.0 <= note <= 1.0
        assert res.score_global_ragas == 0.0 and res.verdict == "CRITIQUE"


def test_pertinence_contexte_proportion_de_passages_utiles():
    e = ev.EvaluateurRagasDeterministe()
    textes = [p["extrait"] for p in PASSAGES]
    assert e.score_pertinence_contexte(QUESTION, textes) == 0.5
    assert e.score_pertinence_contexte(QUESTION, textes[:1]) == 1.0


def test_pertinence_reponse_hors_sujet():
    e = ev.EvaluateurRagasDeterministe()
    assert e.score_pertinence_reponse(QUESTION, FIDELE) > e.score_pertinence_reponse(QUESTION, "Il fait beau.")


def test_moyenne_harmonique_ponderee_et_verdicts():
    assert ev.moyenne_harmonique_ponderee({"fidelite": 1, "contexte": 1, "reponse": 1}, ev.POIDS) == pytest.approx(1)
    assert ev.moyenne_harmonique_ponderee({"fidelite": 0, "contexte": 1, "reponse": 1}, ev.POIDS) == 0.0
    assert [ev.verdict_pour(x) for x in (0.9, 0.7, 0.5, 0.45, 0.2)] == ["SAIN", "SAIN", "DEGRADE", "DEGRADE", "CRITIQUE"]


# ---------------------------------------------------------------- dérive

QUESTIONS_STABLES = ["quel est le délai de remboursement des frais", "comment déclarer un congé annuel",
                     "où trouver la politique de télétravail", "quel est le plafond des notes de frais",
                     "comment demander du matériel informatique", "quand est versée la paie"]


def test_derive_detectee_vs_trafic_stable():
    ref = ev.EchantillonTrafic(questions=QUESTIONS_STABLES, scores_confiance=[0.8, 0.85, 0.78, 0.82, 0.8, 0.84],
                               taux_sans_passage=0.05)
    stable = ev.DetecteurDeriveRAG().analyser(ref, ref.model_copy())
    assert not stable.derive_detectee and stable.score_derive == pytest.approx(0.0, abs=1e-9)
    nouveau = ev.EchantillonTrafic(
        questions=["cyberattaque ransomware procédure incident", "chiffrement clés rotation HSM",
                   "audit conformité RGPD registre traitements", "sauvegarde restauration plan reprise",
                   "pare-feu règles segmentation réseau", "vulnérabilité correctif priorité critique"],
        scores_confiance=[0.4, 0.35, 0.45, 0.38, 0.42, 0.4], taux_sans_passage=0.4)
    rapport = ev.DetecteurDeriveRAG().analyser(ref, nouveau)
    assert rapport.derive_detectee and rapport.score_derive > 0.6
    assert len(rapport.causes_probables) == 3 and "Réindexer" in rapport.recommandation_action


def test_derive_fenetre_insuffisante():
    petit = ev.EchantillonTrafic(questions=["a b c"])
    rapport = ev.DetecteurDeriveRAG().analyser(petit, petit)
    assert not rapport.derive_detectee and "insuffisante" in rapport.causes_probables[0]


def test_jensen_shannon_bornes():
    from collections import Counter
    a = Counter({"x": 3, "y": 1})
    assert ev.divergence_jensen_shannon(a, a) == pytest.approx(0.0)
    assert ev.divergence_jensen_shannon(Counter({"x": 1}), Counter({"y": 1})) == pytest.approx(1.0)


# ---------------------------------------------------------------- juge local

def zone_grise_cas():
    """Réponse à moitié fidèle : score déterministe dans [0.45 ; 0.70]."""
    reponse = "Les frais de déplacement sont remboursés sous 30 jours. Le budget annuel atteint 12 000 euros."
    res = ev.EvaluateurRagasDeterministe().evaluer(QUESTION, reponse, PASSAGES)
    assert 0.45 <= res.score_global_ragas <= 0.70, res
    return reponse, res


def test_juge_local_valide_hote():
    with pytest.raises(ValueError):
        ev.JugeLocalVulkan(True, url="http://exemple.com:8080")
    with pytest.raises(ValueError):
        ev.JugeLocalVulkan(True, url="https://127.0.0.1:8080")
    ev.JugeLocalVulkan(True, url="http://127.0.0.1:8080")


def test_juge_local_verdict_json_mocke():
    reponse, base = zone_grise_cas()
    juge = ev.JugeLocalVulkan(True, transport=juge_repond(0.9))
    res = ev.evaluer_avec_juge(QUESTION, reponse, PASSAGES, juge=juge)
    assert res.juge_local_utilise and not res.juge_local_repli
    assert res.score_global_ragas == pytest.approx((base.score_global_ragas + 0.9) / 2)


def test_juge_hors_zone_grise_ou_desactive_non_sollicite():
    appels = []
    juge = ev.JugeLocalVulkan(True, transport=lambda c: appels.append(c) or juge_repond(1)(c))
    ev.evaluer_avec_juge(QUESTION, FIDELE, PASSAGES, juge=juge)  # score > 0.70
    _, _ = zone_grise_cas()
    inactif = ev.JugeLocalVulkan(False, transport=lambda c: appels.append(c))
    ev.evaluer_avec_juge(QUESTION, zone_grise_cas()[0], PASSAGES, juge=inactif)
    assert appels == []


@pytest.mark.parametrize("sortie", ["pas du json", '{"score": "haut"}', '{"score": NaN}', '{"score": true}', "{}"])
def test_juge_reponse_illisible_repli(sortie):
    reponse, base = zone_grise_cas()
    juge = ev.JugeLocalVulkan(True, transport=lambda c: {"choices": [{"message": {"content": sortie}}]})
    res = ev.evaluer_avec_juge(QUESTION, reponse, PASSAGES, juge=juge)
    assert res.juge_local_repli and not res.juge_local_utilise
    assert res.score_global_ragas == base.score_global_ragas


def test_juge_serveur_gpu_eteint_repli_propre():
    reponse, base = zone_grise_cas()
    for url in (ev.URL_JUGE_DEFAUT, f"http://127.0.0.1:{port_ferme()}"):
        juge = ev.JugeLocalVulkan(True, url=url, timeout_s=2)
        if url == ev.URL_JUGE_DEFAUT:  # 8080 peut être occupé sur la machine : on force la panne
            juge._transport = lambda c: (_ for _ in ()).throw(ConnectionRefusedError())
        res = ev.evaluer_avec_juge(QUESTION, reponse, PASSAGES, juge=juge)
        assert res.juge_local_repli and res.score_global_ragas == base.score_global_ragas


# ---------------------------------------------------------------- spore Mycélium

def test_spore_emise_sans_contenu():
    reseau = ReseauMycelium(False)
    ev.evaluer_avec_juge(QUESTION, FIDELE, PASSAGES, mycelium=reseau)
    spores = reseau.spores("verification")
    assert {s.metrique for s in spores} >= {"score_ragas", "fidelite"}
    brut = json.dumps([s.model_dump(mode="json") for s in spores])
    assert "remboursés" not in brut and "frais" not in brut


def test_telemetrie_en_panne_ne_casse_pas():
    class Cassee:
        def emettre_spore(self, spore):
            raise RuntimeError("boom")
    assert ev.evaluer_avec_juge(QUESTION, FIDELE, PASSAGES, mycelium=Cassee()).verdict == "SAIN"


# ---------------------------------------------------------------- outil MCP + RBAC/ABAC

def passages_multi():
    return [{"extrait": "Les frais de déplacement sont remboursés sous 30 jours.",
             "acces": {"locataire_id": "acme"}},
            {"extrait": "Le code coffre secret des salaires est ZETA-4471 réservé à la direction.",
             "acces": {"locataire_id": "acme", "roles_autorises": ["rh"]}},
            {"extrait": "Autre société : le délai de remboursement est de 90 jours.",
             "acces": {"locataire_id": "globex"}}]


@pytest.fixture
def mcp(monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    monkeypatch.setattr(serveur_mcp, "_mycelium", ReseauMycelium(False))
    return serveur_mcp


def test_outil_mcp_evalue_et_emet(mcp):
    sortie = mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, [{"extrait": PASSAGES[0]["extrait"]}])
    assert sortie["ragas"]["verdict"] == "SAIN" and sortie["derive"] is None
    assert mcp._mycelium.spores("verification")


def test_outil_mcp_isolation_rbac_abac(mcp):
    reponse_secrete = "Le code coffre secret des salaires est ZETA-4471 réservé à la direction."
    q = "Quel est le code du coffre des salaires ?"
    public = mcp.evaluer_qualite_rag_production(q, reponse_secrete, passages_multi(), "acme", ["public"])
    rh = mcp.evaluer_qualite_rag_production(q, reponse_secrete, passages_multi(), "acme", ["rh"])
    autre = mcp.evaluer_qualite_rag_production(q, reponse_secrete, passages_multi(), "globex", ["public"])
    assert public["ragas"]["passages_evalues"] == 1 and rh["ragas"]["passages_evalues"] == 2
    assert autre["ragas"]["passages_evalues"] == 1
    assert public["ragas"]["score_fidelite"] < 0.4 < rh["ragas"]["score_fidelite"]  # secret hors périmètre : non ancré
    assert autre["ragas"]["score_fidelite"] < 0.4
    for sortie in (public, rh, autre):
        assert "ZETA" not in json.dumps(sortie)


def test_outil_mcp_habilitation(mcp):
    p = [{"extrait": PASSAGES[0]["extrait"], "acces": {"habilitation_min": 3}}]
    bas = mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, p, habilitation=1)
    haut = mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, p, habilitation=3)
    assert bas["ragas"]["passages_evalues"] == 0 and haut["ragas"]["passages_evalues"] == 1


def test_outil_mcp_derive(mcp):
    ref = {"questions": QUESTIONS_STABLES, "scores_confiance": [0.8] * 6, "taux_sans_passage": 0.0}
    rec = {"questions": ["ransomware incident cyberattaque"] * 6, "scores_confiance": [0.3] * 6,
           "taux_sans_passage": 0.5}
    sortie = mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, PASSAGES, reference=ref, recent=rec)
    assert sortie["derive"]["derive_detectee"]
    assert mcp._mycelium.spores("recherche")


def test_outil_mcp_validation_stricte(mcp):
    ToolError = mcp.ToolError
    with pytest.raises(ToolError):
        mcp.evaluer_qualite_rag_production("", FIDELE, [])
    with pytest.raises(ToolError):
        mcp.evaluer_qualite_rag_production(QUESTION, "x" * 8001, [])
    with pytest.raises(ToolError):
        mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, [{"extrait": "a"}] * 21)
    with pytest.raises(ToolError):
        mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, [{"extrait": "a", "inconnu": 1}])
    with pytest.raises(ToolError):
        mcp.evaluer_qualite_rag_production(QUESTION, FIDELE, [], habilitation=-1)


def test_outil_mcp_pii_masquees_avant_evaluation(mcp, monkeypatch):
    vus = []
    original = ev.EvaluateurRagasDeterministe.evaluer

    def espion(self, question, reponse, passages, identite=None):
        vus.append((question, reponse, passages))
        return original(self, question, reponse, passages, identite)
    monkeypatch.setattr(ev.EvaluateurRagasDeterministe, "evaluer", espion)
    mcp.evaluer_qualite_rag_production("Écrire à jean.dupont@exemple.fr ?", "Oui : jean.dupont@exemple.fr",
                                       [{"extrait": "Contact jean.dupont@exemple.fr"}])
    assert "jean.dupont@exemple.fr" not in json.dumps(vus, default=str)


def test_identite_active_filtre_sans_parametre():
    from controle_acces import identite_active
    p = [{"extrait": PASSAGES[0]["extrait"], "acces": {"locataire_id": "acme"}}]
    with identite_active(ContexteIdentite(id_utilisateur="u", locataire_id="globex")):
        assert ev.EvaluateurRagasDeterministe().evaluer(QUESTION, FIDELE, p).passages_evalues == 0
    assert ev.EvaluateurRagasDeterministe().evaluer(QUESTION, FIDELE, p).passages_evalues == 1
