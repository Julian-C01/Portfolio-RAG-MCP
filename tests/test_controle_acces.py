"""Étape 32 (v1.21) : contrôle d'accès RBAC / ABAC et isolation multi-locataires. Sans modèle ni réseau."""
import sys
import time
from pathlib import Path

import numpy as np
import pytest

DEPOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPOT))

import cli_produit
import recherche_hybride as rh
from agents_decentralises import CoordinateurDecentralise
from cache_semantique import CacheSemantique
from controle_acces import (
    GARDIEN,
    ContexteIdentite,
    MetadonneesAcces,
    cle_partition_cache,
    identite_active,
    identite_courante,
    signer_identite,
    verifier_signature_identite,
)

CLE = "cle-de-test-0123456789abcdef"


def ident(**champs):
    return ContexteIdentite(id_utilisateur=champs.pop("id_utilisateur", "u1"), **champs)


def passage(source, **acces):
    p = {"source": source, "extrait": f"texte de {source}", "enfant": "...", "distance": 0.2}
    if acces:
        p["acces"] = acces
    return p


RH = {"roles_autorises": ["rh"], "habilitation_min": 2, "locataire_id": "A"}


# --- Contrats et défauts -------------------------------------------------------------------------
def test_contexte_identite_defauts_permissifs():
    i = ContexteIdentite(id_utilisateur="x")
    assert (i.locataire_id, i.roles, i.departement, i.niveau_habilitation) == ("defaut", ["public"], None, 1)


def test_metadonnees_par_defaut_sans_restriction():
    m = MetadonneesAcces()
    assert (m.locataire_id, m.roles_autorises, m.departements_autorises, m.habilitation_min) == (
        "defaut", [], [], 1)


# --- Isolation multi-locataires -----------------------------------------------------------------
def test_isolation_stricte_entre_locataires():
    a_rh = ident(locataire_id="A", roles=["rh"], niveau_habilitation=5)
    doc_b = MetadonneesAcces(locataire_id="B")
    decision = GARDIEN.verifier_document(a_rh, doc_b)
    assert decision.autorise is False and decision.motif == "locataire"


def test_locataire_defaut_ne_voit_pas_le_locataire_A():
    assert GARDIEN.verifier_document(ident(), MetadonneesAcces(locataire_id="A")).autorise is False


def test_meme_locataire_sans_restriction_autorise():
    assert GARDIEN.verifier_document(ident(locataire_id="A"), MetadonneesAcces(locataire_id="A")).autorise


# --- RBAC : rôles --------------------------------------------------------------------------------
def test_rbac_rh_autorise_direction_refuse():
    doc = MetadonneesAcces(**RH)
    assert GARDIEN.verifier_document(ident(locataire_id="A", roles=["rh"], niveau_habilitation=2), doc).autorise
    refus = GARDIEN.verifier_document(ident(locataire_id="A", roles=["direction"], niveau_habilitation=2), doc)
    assert refus.autorise is False and refus.motif == "role_ou_departement"


def test_rbac_un_role_parmi_plusieurs_suffit():
    doc = MetadonneesAcces(roles_autorises=["paie", "rh"])
    assert GARDIEN.verifier_document(ident(roles=["stagiaire", "paie"]), doc).autorise


# --- ABAC : habilitation et département -----------------------------------------------------------
def test_abac_habilitation_insuffisante_refusee():
    doc = MetadonneesAcces(**RH)
    refus = GARDIEN.verifier_document(ident(locataire_id="A", roles=["rh"], niveau_habilitation=1), doc)
    assert refus.autorise is False and refus.motif == "habilitation"


def test_abac_habilitation_egale_autorisee():
    doc = MetadonneesAcces(habilitation_min=3)
    assert GARDIEN.verifier_document(ident(niveau_habilitation=3), doc).autorise
    assert not GARDIEN.verifier_document(ident(niveau_habilitation=2), doc).autorise


def test_abac_departement_autorise_sans_le_role():
    doc = MetadonneesAcces(departements_autorises=["finance"])
    assert GARDIEN.verifier_document(ident(roles=["public"], departement="finance"), doc).autorise
    assert not GARDIEN.verifier_document(ident(roles=["public"], departement="rh"), doc).autorise
    assert not GARDIEN.verifier_document(ident(roles=["public"]), doc).autorise


def test_metadonnees_illisibles_refusees():
    passages = [passage("ok.md"), {"source": "bug.md", "acces": {"habilitation_min": "n'importe quoi"}}]
    assert [p["source"] for p in GARDIEN.filtrer_passages(ident(), passages)] == ["ok.md"]


# --- Filtrage des passages -----------------------------------------------------------------------
def test_filtrer_passages_garde_ordre_et_ne_trahit_pas_les_masques():
    passages = [passage("public.md", locataire_id="A"), passage("salaires.md", **RH),
                passage("annuaire.md", locataire_id="B"), passage("procedure.md")]  # sans étiquette : locataire « defaut »
    visibles = GARDIEN.filtrer_passages(ident(locataire_id="A", roles=["direction"], niveau_habilitation=3), passages)
    # Seul le document du même locataire, sans restriction, reste visible ; les autres disparaissent sans trace.
    assert [p["source"] for p in visibles] == ["public.md"]


def test_filtrer_passages_rbac_rh_contre_direction():
    passages = [passage("paie.md", roles_autorises=["rh"], locataire_id="A"),
                passage("cadres.md", roles_autorises=["direction"], locataire_id="A")]
    rh_ = GARDIEN.filtrer_passages(ident(locataire_id="A", roles=["rh"]), passages)
    dir_ = GARDIEN.filtrer_passages(ident(locataire_id="A", roles=["direction"]), passages)
    assert [p["source"] for p in rh_] == ["paie.md"]
    assert [p["source"] for p in dir_] == ["cadres.md"]


def test_passage_sans_metadonnees_reste_visible_dans_le_locataire_defaut():
    assert [p["source"] for p in GARDIEN.filtrer_passages(ident(), [passage("a.md")])] == ["a.md"]


def test_latence_filtrage_sous_2_ms():
    passages = [passage(f"d{i}.md", roles_autorises=["rh"] if i % 2 else [], locataire_id="A")
                for i in range(200)]
    identite = ident(locataire_id="A", roles=["public"])
    GARDIEN.filtrer_passages(identite, passages)  # échauffement
    debut = time.perf_counter()
    for _ in range(50):
        GARDIEN.filtrer_passages(identite, passages)
    moyenne_ms = (time.perf_counter() - debut) * 1000 / 50
    assert moyenne_ms < 2.0, moyenne_ms


# --- Partitionnement du cache -------------------------------------------------------------------
def test_cle_partition_distingue_roles_locataire_et_habilitation():
    base = cle_partition_cache(ident(locataire_id="A", roles=["rh"], niveau_habilitation=2))
    assert base != cle_partition_cache(ident(locataire_id="A", roles=["direction"], niveau_habilitation=2))
    assert base != cle_partition_cache(ident(locataire_id="B", roles=["rh"], niveau_habilitation=2))
    assert base != cle_partition_cache(ident(locataire_id="A", roles=["rh"], niveau_habilitation=3))


def test_cle_partition_identique_pour_collegues_au_meme_profil():
    a = cle_partition_cache(ident(id_utilisateur="alice", roles=["rh", "paie"]))
    b = cle_partition_cache(ident(id_utilisateur="bob", roles=["paie", "rh"]))
    assert a == b and "alice" not in a


def test_cache_semantique_ne_fuit_pas_entre_roles(tmp_path):
    cache = CacheSemantique(fichier=tmp_path / "cache.db")
    vecteur = np.array([1.0, 0.0, 0.0], dtype=np.float32)
    rh_ = {"collection": "documents", "partition": cle_partition_cache(ident(roles=["rh"]))}
    direction = {"collection": "documents", "partition": cle_partition_cache(ident(roles=["direction"]))}
    cache.ajouter(vecteur, "salaire du DG ?", rh_, {"resultats": [{"source": "paie.md"}]})
    assert cache.trouver(vecteur, "salaire du DG ?", direction) is None
    assert cache.trouver(vecteur, "salaire du DG ?", rh_) is not None


# --- Signature HMAC d'identité ------------------------------------------------------------------
def test_signature_valide():
    identite = ident(roles=["rh"], locataire_id="A")
    sig = signer_identite(identite, CLE)
    assert verifier_signature_identite(identite, sig, CLE)


def test_signature_rejette_une_identite_falsifiee():
    identite = ident(roles=["public"], locataire_id="A")
    sig = signer_identite(identite, CLE)
    usurpee = ident(roles=["direction"], locataire_id="A")
    assert verifier_signature_identite(usurpee, sig, CLE) is False


def test_signature_rejette_mauvaise_cle_et_signature_absente():
    identite = ident(roles=["rh"])
    assert verifier_signature_identite(identite, signer_identite(identite, CLE), "autre-cle") is False
    assert verifier_signature_identite(identite, None, CLE) is False


# --- Propagation de l'identité ------------------------------------------------------------------
def test_identite_active_none_ne_change_rien_et_se_restaure():
    assert identite_courante() is None
    with identite_active(None):
        assert identite_courante() is None
    with identite_active(ident(roles=["rh"])):
        assert identite_courante().roles == ["rh"]
    assert identite_courante() is None


# --- Pré-filtrage dans la recherche (avant reranking et similarité) -----------------------------
class _FauxCollection:
    name = "documents"
    metadata: dict = {}  # noqa: RUF012 - instance factice, jamais modifiée

    def count(self):
        return 3


def _brancher_recherche(monkeypatch, passages):
    monkeypatch.setattr(rh, "ouvrir_collection", lambda collection=None: _FauxCollection())
    monkeypatch.setattr(rh, "fusion_rrf", lambda col, question, profondeur, vecteur=None: [dict(p) for p in passages])


def test_pre_filtrage_avant_reranking(monkeypatch):
    passages = [passage("paie.md", roles_autorises=["rh"], locataire_id="A"), passage("public.md", locataire_id="A")]
    _brancher_recherche(monkeypatch, passages)
    resultats = rh.chercher("question", 5, utiliser_reranker=False,
                            identite=ident(locataire_id="A", roles=["direction"]))
    assert [r["source"] for r in resultats] == ["public.md"]


def test_retrocompatibilite_sans_identite_rien_n_est_filtre(monkeypatch):
    passages = [passage("paie.md", roles_autorises=["rh"], locataire_id="A"), passage("public.md")]
    _brancher_recherche(monkeypatch, passages)
    resultats = rh.chercher("question", 5, utiliser_reranker=False)
    assert [r["source"] for r in resultats] == ["paie.md", "public.md"]


def test_chercher_avec_garde_fous_transmet_l_identite_courante(monkeypatch):
    captures = {}

    def faux_chercher(question, nombre, mode, par_document, reranker, collection, vecteur, mesures,
                      question_reranker=None, identite=None):
        captures["identite"] = identite
        captures["partition"] = identite and cle_partition_cache(identite)
        mesures.update(latence_etage1_ms=0.1, latence_reranker_ms=None, mode_reranking=None, similarite_max=None)
        return []

    monkeypatch.setattr(rh, "chercher", faux_chercher)
    monkeypatch.setattr(rh, "plongement", lambda q: np.zeros(3, dtype=np.float32))
    monkeypatch.setattr(rh.observabilite, "enregistrer", lambda trace, question: None)
    with identite_active(ident(locataire_id="A", roles=["rh"])):
        rh.chercher_avec_garde_fous("question", utiliser_cache=False, utiliser_reranker=False)
    assert captures["identite"].locataire_id == "A"
    assert "roles=rh" in captures["partition"]


# --- Agents : l'identité traverse le coordinateur -----------------------------------------------
def test_coordinateur_transmet_l_identite_au_retriever():
    vus = []

    def retriever(question):
        vus.append(identite_courante())
        return {"resultats": [], "abstention": True}

    coordinateur = CoordinateurDecentralise(retriever, mycelium=False)
    coordinateur.executer("question", 5.0, identite=ident(locataire_id="A", roles=["rh"]))
    coordinateur.executer("question", 5.0)
    assert vus[0].locataire_id == "A" and vus[0].roles == ["rh"]
    assert vus[1] is None


# --- Outil MCP et CLI ----------------------------------------------------------------------------
def test_outil_mcp_transmet_l_identite(monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    captures = {}

    def faux_repondre(requete, origine="python", **options):
        captures["identite"] = identite_courante()
        return "reponse-simulee"

    monkeypatch.setattr(serveur_mcp, "repondre", faux_repondre)
    assert serveur_mcp.interroger_rag_securise("q", locataire_id="A", roles=["rh"], habilitation=2) == \
        "reponse-simulee"
    assert captures["identite"].locataire_id == "A"
    assert captures["identite"].roles == ["rh"]
    assert captures["identite"].niveau_habilitation == 2
    assert identite_courante() is None


def test_outil_mcp_roles_absents_donnent_public(monkeypatch):
    serveur_mcp = pytest.importorskip("serveur_mcp")
    captures = {}
    monkeypatch.setattr(serveur_mcp, "repondre",
                        lambda requete, origine="python", **o: captures.setdefault("i", identite_courante()))
    serveur_mcp.interroger_rag_securise("q")
    assert captures["i"].roles == ["public"] and captures["i"].locataire_id == "defaut"


class _CoordinateurFaux:
    def __init__(self, avec_identite=True):
        self.appels = []
        self.avec_identite = avec_identite

    def executer(self, question, timeout_s, **options):
        if not self.avec_identite and options:
            raise AssertionError("options inattendues sans identité")
        self.appels.append(options.get("identite"))
        return {"reponse": {"abstention": True, "message": "vide", "resultats": []},
                "duree_ms": 1.0, "tokens_economises": 0}


def test_cli_options_d_identite_transmises(capsys):
    coordinateur = _CoordinateurFaux()
    code = cli_produit.main(["demander", "q", "--locataire", "A", "--roles", "rh, paie", "--habilitation", "2"],
                            coordinateur=coordinateur)
    assert code == 0
    identite = coordinateur.appels[0]
    assert (identite.locataire_id, identite.roles, identite.niveau_habilitation) == ("A", ["rh", "paie"], 2)


def test_cli_sans_option_appel_inchange():
    coordinateur = _CoordinateurFaux(avec_identite=False)
    assert cli_produit.main(["demander", "q"], coordinateur=coordinateur) == 0
    assert coordinateur.appels == [None]


def test_cli_habilitation_negative_refusee():
    assert cli_produit.main(["demander", "q", "--habilitation", "-1"], coordinateur=_CoordinateurFaux()) == 2


def test_ruche_propage_l_identite_aux_workers():
    from ruche_hybride import ChefRucheHybride, MicroWorkerLocal, TacheCloisonnee

    vus = []

    def traitement(requete, vue):
        vus.append(identite_courante())
        return {}

    chef = ChefRucheHybride(retriever=lambda q: {"resultats": []}, sources={}, mycelium=False,
                            worker=MicroWorkerLocal(traitement=traitement))
    tache = TacheCloisonnee(id_tache="t1", perimetre="lexique", requete="q", cles_autorisees=[], plafond_tokens=100)
    with identite_active(ident(locataire_id="A", roles=["rh"])):
        chef.lancer_workers([tache], {}, timeout_s=5)
    assert vus[0].locataire_id == "A" and vus[0].roles == ["rh"]
