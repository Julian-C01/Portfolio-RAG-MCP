"""Bœufs de Géryon (v1.60, étape 71) : consensus nominal, nœuds byzantins, refus prouvés par Z3, certificat hors
ligne, époques gardées entre deux appels, latence et outil MCP. Deux oracles ne passent pas par le module : `_signer`
refait la signature d'un vote comme le ferait un nœud, `_attendu` dit autrement quel état doit l'emporter."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import itertools
import json
import os
import random
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from src import geryon_consensus_federe as ge

RACINE = Path(__file__).resolve().parents[1]
CLE = bytes(range(32))
AUTRE_CLE = bytes(range(1, 33))
SAIN, FAUX, TIERS = (hashlib.sha256(nom).hexdigest() for nom in (b"sain", b"faux", b"tiers"))
NOMS = [n.identifiant for n in ge.NOEUDS_DEFAUT]


def _noms(nombre: int) -> list:
    return [f"noeud_{rang}" for rang in range(nombre)]


def _signer(noeud: str, epoque: int = 1, etat: str = SAIN, cle: bytes = CLE, federation: str = "usine-gnj") -> dict:
    cle_noeud = hmac.new(cle, f"usine-gnj/cle-noeud-geryon/1\n{noeud}".encode(), hashlib.sha256).digest()
    message = f"usine-gnj/vote-geryon/1\n{federation}\n{noeud}\n{epoque}\n{etat}"
    return {
        "noeud": noeud,
        "epoque": epoque,
        "empreinte_etat": etat,
        "signature": hmac.new(cle_noeud, message.encode(), hashlib.sha256).hexdigest(),
    }


def _orchestrateur(noms, poids=None, **options) -> ge.OrchestrateurConsensusGeryon:
    poids = poids or [1] * len(noms)
    return ge.OrchestrateurConsensusGeryon(
        CLE, [ge.NoeudFedere(nom, "executant", p) for nom, p in zip(noms, poids, strict=True)], **options
    )


def _resoudre(noms, votes, **options) -> ge.CertificatConsensusGeryon:
    orchestrateur = _orchestrateur(noms, **options)
    orchestrateur.soumettre_lot(votes)
    return orchestrateur.resoudre()


def _refus(noms, votes, **options) -> dict:
    with pytest.raises(ge.ConsensusRefuse) as capture:
        _resoudre(noms, votes, **options)
    return capture.value.rejet


def _refus_prouve(rejet: dict, motif: str) -> bool:
    return (rejet["statut"], rejet["motif"], rejet["theoremes"]) == (
        ge.CONSENSUS_REJETE_Z3,
        motif,
        {ge.AUCUN_QUORUM: ge.PROUVE},
    )


def _codes(rendu: dict) -> list:
    return [anomalie["code"] for anomalie in rendu["anomalies"]]


def _ecartes(ecarts) -> dict:
    ecarts = [e if isinstance(e, dict) else e.vers_dict() for e in ecarts]
    return {e["noeud"]: (e["codes"], e["quarantaine"]) for e in ecarts}


@pytest.fixture
def certificat() -> dict:
    noms = _noms(5)
    votes = [*(_signer(nom) for nom in noms[:3]), _signer(noms[3], etat=FAUX), _signer("intrus")]
    return _resoudre(noms, votes).vers_dict()


def _resceller(donnees: dict, cle: bytes = CLE) -> dict:
    """Refait l'empreinte et le sceau, comme un faussaire qui aurait la clé qu'on lui donne."""
    corps = {champ: valeur for champ, valeur in donnees.items() if champ not in ("empreinte", "signature")}
    texte = json.dumps(corps, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    empreinte = hashlib.sha256(texte.encode()).hexdigest()
    message = f"usine-gnj/consensus-geryon/1\n{empreinte}".encode()
    return {**corps, "empreinte": empreinte, "signature": hmac.new(cle, message, hashlib.sha256).hexdigest()}


# ------------------------------------------------------------------------------------------------ consensus nominal
@pytest.mark.parametrize("nombre", range(3, 8))
def test_consensus_unanime(nombre):
    noms = _noms(nombre)
    certificat = _resoudre(noms, [_signer(nom) for nom in noms])
    assert certificat.proposition == SAIN and certificat.noeuds_signataires == tuple(noms)
    assert not (certificat.rejetes or certificat.usurpes or certificat.absents or certificat.votes_hors_registre)
    assert certificat.vers_dict()["verdict"] == ge.CONSENSUS_CERTIFIE_Z3
    assert certificat.vers_dict()["theoremes"] == list(ge.THEOREMES)
    assert ge.verifier_certificat_hors_ligne(certificat.vers_json(), CLE)["valide"]


@pytest.mark.parametrize("nombre", range(3, 8))
def test_consensus_majoritaire_au_plus_juste(nombre):
    """La plus petite majorité stricte passe ; une voix de moins ne passe pas."""
    noms, majorite = _noms(nombre), nombre // 2 + 1
    certificat = _resoudre(noms, [_signer(nom) for nom in noms[:majorite]])
    assert len(certificat.signataires) == majorite and certificat.absents == tuple(noms[majorite:])
    rejet = _refus(noms, [_signer(nom) for nom in noms[: majorite - 1]])
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["voix_requises"] == majorite
    assert rejet["decompte"] == [
        {"proposition": SAIN, "voix": majorite - 1, "poids": majorite - 1, "noeuds": noms[: majorite - 1]}
    ]


def test_ecosysteme_par_defaut():
    orchestrateur = ge.OrchestrateurConsensusGeryon(CLE, ge.NOEUDS_DEFAUT)
    etat = {"taux": 0.1, "source": "é"}
    for nom in NOMS:
        vote = ge.signer_vote(ge.deriver_cle_noeud(CLE, nom), nom, 1, ge.empreinte_etat(etat))
        assert vote.vers_dict() == _signer(nom, etat=ge.empreinte_etat(etat))  # oracle indépendant
        assert orchestrateur.soumettre(vote) == {"noeud": nom, "code": ge.VOTE_RECU, "compte": True}
    assert orchestrateur.resoudre().noeuds_signataires == tuple(sorted(NOMS))


@pytest.mark.parametrize(
    ("nombre", "voix", "seuil", "passe"),
    [
        (3, 2, "2/3", True),
        (4, 3, "2/3", True),
        (6, 4, "2/3", True),
        (7, 4, "2/3", False),
        (7, 5, "2/3", True),
        (7, 4, ge.MAJORITE_STRICTE, True),
        (4, 3, "4/5", False),
        (5, 4, "4/5", True),
        (5, 4, "1/1", False),
        (5, 5, "1/1", True),
    ],
)
def test_seuil_configure(nombre, voix, seuil, passe):
    noms = _noms(nombre)
    votes = [_signer(nom) for nom in noms[:voix]]
    if passe:
        assert _resoudre(noms, votes, seuil=seuil).seuil == seuil
    else:
        rejet = _refus(noms, votes, seuil=seuil)
        assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["voix_requises"] > voix


@pytest.mark.parametrize(
    "seuil", ["1/2", "3/5", "3/2", "0/1", "2/0", "02/3", "2/3\n", "majorite", "", None, 0.7, True]
)
def test_seuil_trop_bas_ou_illisible(seuil):
    with pytest.raises(ge.ErreurGeryon, match="seuil"):
        _orchestrateur(_noms(3), seuil=seuil)


def test_un_vote_en_retard_complete_le_quorum():
    noms = _noms(5)
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([_signer(nom) for nom in noms[:2]])
    with pytest.raises(ge.ConsensusRefuse, match=ge.QUORUM_ABSENT):
        orchestrateur.resoudre()
    assert orchestrateur.epoque == 1 and orchestrateur.derniere_epoque == 0
    orchestrateur.soumettre(_signer(noms[2]))
    assert len(orchestrateur.resoudre().signataires) == 3
    assert orchestrateur.epoque == 2 and orchestrateur.derniere_epoque == 1


def test_le_poids_compte_en_plus_du_nombre():
    noms = _noms(5)
    rejet = _refus(noms, [_signer(noms[0])], poids=[100, 1, 1, 1, 1])
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["decompte"][0]["poids"] == 100  # un seul nœud lourd
    assert _refus_prouve(_refus(noms, [_signer(nom) for nom in noms[1:]], poids=[100, 1, 1, 1, 1]), ge.QUORUM_ABSENT)
    assert _resoudre(noms, [_signer(nom) for nom in noms[:3]], poids=[100, 1, 1, 1, 1]).proposition == SAIN


# ------------------------------------------------------------------------------------------------ nœuds byzantins
CODES_ATTAQUE = {
    "etat_falsifie": (ge.ETAT_DIVERGENT, True),
    "signature_corrompue": (ge.SIGNATURE_INVALIDE, False),
    "double_vote": (ge.DOUBLE_VOTE, True),
    "epoque_rejouee": (ge.EPOQUE_PERIMEE, False),
}


@pytest.mark.parametrize("attaque", ge.ATTAQUES)
@pytest.mark.parametrize("nombre", range(3, 8))
def test_un_byzantin_est_isole_sans_bloquer_les_honnetes(nombre, attaque):
    noms = _noms(nombre)
    for hostile in noms:
        orchestrateur = _orchestrateur(noms, derniere_epoque=4)
        votes = ge.votes_byzantins(attaque, ge.deriver_cle_noeud(CLE, hostile), hostile, 5, SAIN)
        orchestrateur.soumettre_lot([*votes, *(_signer(nom, 5) for nom in noms if nom != hostile)])
        certificat = orchestrateur.resoudre()
        code, durable = CODES_ATTAQUE[attaque]
        assert certificat.proposition == SAIN and hostile not in certificat.noeuds_signataires
        assert len(certificat.signataires) == nombre - 1 and _ecartes(certificat.rejetes) == {
            hostile: ([code], durable)
        }
        assert orchestrateur.quarantaine == ({hostile: {"code": code, "epoque": 5}} if durable else {})


@pytest.mark.parametrize(
    "deforme",
    [
        {"signature": "zz"},
        {"signature": None},
        {"epoque": "1"},
        {"epoque": True},
        {"epoque": 0},
        {"epoque": 2**63},
        {"empreinte_etat": SAIN.upper()},
        {"empreinte_etat": SAIN + "\n"},
        {"poids": 9},
    ],
)
def test_vote_illisible_ecarte_sans_erreur(deforme):
    noms = _noms(3)
    certificat = _resoudre(noms, [{**_signer(noms[0]), **deforme}, *(_signer(nom) for nom in noms[1:])])
    assert _ecartes(certificat.rejetes) == {noms[0]: ([ge.VOTE_ILLISIBLE], False)}


@pytest.mark.parametrize(
    "dechet", [None, 3, "vote", [], {}, {"noeud": ["x"]}, {"noeud": "x\ny"}, {"noeud": "inconnu"}]
)
def test_dechet_sans_nom_compte_a_part(dechet):
    noms = _noms(3)
    certificat = _resoudre(noms, [dechet, *(_signer(nom) for nom in noms)])
    assert certificat.votes_hors_registre == 1 and not certificat.rejetes and len(certificat.signataires) == 3


@pytest.mark.parametrize("champ", ["epoque", "empreinte_etat", "noeud", "federation", "cle"])
def test_un_vote_retouche_perd_sa_signature(champ):
    noms = _noms(3)
    vote = {
        "epoque": {**_signer(noms[0], 9), "epoque": 1},
        "empreinte_etat": {**_signer(noms[0], etat=FAUX), "empreinte_etat": SAIN},
        "noeud": {**_signer(noms[1]), "noeud": noms[0]},
        "federation": _signer(noms[0], federation="autre"),
        "cle": _signer(noms[0], cle=AUTRE_CLE),
    }[champ]
    orchestrateur = _orchestrateur(noms)
    assert orchestrateur.soumettre(vote) == {"noeud": noms[0], "code": ge.SIGNATURE_INVALIDE, "compte": False}
    assert _refus_prouve(_refus(noms, [vote, _signer(noms[1])]), ge.QUORUM_ABSENT)


def test_de_faux_votes_au_nom_des_honnetes_ne_les_excluent_pas():
    """Sans aucune clé, un attaquant écrit au nom de tous : ni quarantaine, ni quorum perdu."""
    noms = _noms(5)
    faux = [{**_signer(nom, etat=FAUX), "signature": "a" * 64} for nom in noms]
    rejoues = [_signer(nom, 1, FAUX) for nom in noms]
    orchestrateur = _orchestrateur(noms, derniere_epoque=1)
    orchestrateur.soumettre_lot([*faux, *rejoues, *(_signer(nom, 2) for nom in noms)])
    certificat = orchestrateur.resoudre()
    assert len(certificat.signataires) == 5 and not certificat.rejetes and not orchestrateur.quarantaine
    assert _ecartes(certificat.usurpes) == {nom: ([ge.EPOQUE_PERIMEE, ge.SIGNATURE_INVALIDE], False) for nom in noms}


def test_noeuds_inconnus_jamais_comptes_et_urne_bornee():
    noms = _noms(3)
    intrus = [_signer(f"intrus_{rang:04d}") for rang in range(900)]
    rejet = _refus(noms, [*intrus, _signer(noms[0])])
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["votes_hors_registre"] == 900
    certificat = _resoudre(noms, [*reversed(intrus), *(_signer(nom) for nom in noms[:2])])
    assert certificat.votes_hors_registre == 900 and certificat.noeuds_signataires == tuple(noms[:2])
    assert certificat.noeuds_rejetes == tuple(f"intrus_{rang:04d}" for rang in range(ge.MAX_INCONNUS))
    orchestrateur = _orchestrateur(noms)
    for rang in range(3_000):
        orchestrateur.soumettre({**_signer(noms[rang % 3]), "signature": f"{rang:064x}"})
    assert sum(len(votes) for sorts in orchestrateur._urne.values() for votes in sorts.values()) == 3


def test_la_quarantaine_n_abaisse_pas_le_quorum():
    """Sept nœuds, trois exclus : il faut toujours quatre voix, pas trois."""
    noms = _noms(7)
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([*(_signer(nom) for nom in noms[:4]), *(_signer(nom, etat=FAUX) for nom in noms[4:])])
    orchestrateur.resoudre()
    assert set(orchestrateur.quarantaine) == set(noms[4:])
    orchestrateur.soumettre_lot([_signer(nom, 2) for nom in (*noms[:3], *noms[4:])])
    with pytest.raises(ge.ConsensusRefuse) as capture:
        orchestrateur.resoudre()
    rejet = capture.value.rejet
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["voix_requises"] == 4 and rejet["absents"] == [noms[3]]
    assert _ecartes(rejet["rejetes"]) == {nom: ([ge.NOEUD_EN_QUARANTAINE], True) for nom in noms[4:]}
    orchestrateur.soumettre(_signer(noms[3], 2))
    assert len(orchestrateur.resoudre().signataires) == 4


def test_lever_la_quarantaine():
    noms = _noms(3)
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([_signer(noms[0]), _signer(noms[0], etat=FAUX)])
    assert orchestrateur.quarantaine == {noms[0]: {"code": ge.DOUBLE_VOTE, "epoque": 1}}  # dès la réception
    with pytest.raises(ge.ErreurGeryon, match="double vote dans l'époque en cours"):
        orchestrateur.lever_quarantaine(noms[0])
    orchestrateur.ouvrir_epoque(2)
    assert orchestrateur.soumettre(_signer(noms[0], 2))["code"] == ge.NOEUD_EN_QUARANTAINE
    orchestrateur.ouvrir_epoque(5)
    orchestrateur.lever_quarantaine(noms[0])
    assert not orchestrateur.quarantaine and orchestrateur.soumettre(_signer(noms[0], 5))["compte"]
    with pytest.raises(ge.ErreurGeryon, match="pas en quarantaine"):
        orchestrateur.lever_quarantaine(noms[0])


# ---------------------------------------------------------------------------------------------- refus prouvés par Z3
@pytest.mark.parametrize(
    "etats", [[SAIN, SAIN, FAUX, FAUX], [SAIN] * 3 + [FAUX] * 3, [SAIN, FAUX, TIERS], [SAIN, SAIN, FAUX, FAUX, TIERS]]
)
def test_partage_egal(etats):
    noms = _noms(len(etats))
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([_signer(nom, etat=etat) for nom, etat in zip(noms, etats, strict=True)])
    with pytest.raises(ge.ConsensusRefuse, match=ge.PARTAGE_EGAL) as capture:
        orchestrateur.resoudre()
    rejet = capture.value.rejet
    assert _refus_prouve(rejet, ge.PARTAGE_EGAL) and len(rejet["decompte"]) == len(set(etats))
    assert not rejet["rejetes"] and not orchestrateur.quarantaine  # personne n'a tort pour l'instant


def test_rejeu_d_epoque_ancienne():
    noms = _noms(3)
    orchestrateur = _orchestrateur(noms)
    anciens = [_signer(nom) for nom in noms]
    orchestrateur.soumettre_lot(anciens)
    orchestrateur.resoudre()
    assert {recu["code"] for recu in orchestrateur.soumettre_lot(anciens)} == {ge.EPOQUE_PERIMEE}
    with pytest.raises(ge.ConsensusRefuse) as capture:
        orchestrateur.resoudre()
    assert _refus_prouve(capture.value.rejet, ge.EPOQUE_PERIMEE) and not orchestrateur.quarantaine
    with pytest.raises(ge.ErreurGeryon, match=ge.EPOQUE_PERIMEE):
        orchestrateur.ouvrir_epoque(2)


def test_epoque_future_ecartee():
    noms = _noms(3)
    rejet = _refus(noms, [_signer(nom, 2) for nom in noms])
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT)
    assert _ecartes(rejet["rejetes"]) == {nom: ([ge.EPOQUE_FUTURE], False) for nom in noms}


def test_double_vote_ne_fait_pas_le_quorum():
    noms = _noms(3)
    rejet = _refus(noms, [_signer(noms[0]), _signer(noms[1]), _signer(noms[1], etat=FAUX)])
    assert _refus_prouve(rejet, ge.DOUBLE_VOTE) and rejet["decompte"][0]["noeuds"] == [noms[0]]
    assert _ecartes(rejet["rejetes"]) == {noms[1]: ([ge.DOUBLE_VOTE], True)}
    seul = _refus(noms, [_signer(noms[0], etat=etat) for etat in (SAIN, FAUX, TIERS)])
    assert _refus_prouve(seul, ge.QUORUM_ABSENT) and not seul["decompte"]


def test_le_meme_vote_repete_ne_compte_qu_une_fois():
    noms = _noms(3)
    rejet = _refus(noms, [_signer(noms[0])] * 5)
    assert _refus_prouve(rejet, ge.QUORUM_ABSENT) and rejet["decompte"][0]["voix"] == 1 and not rejet["rejetes"]
    assert len(_resoudre(noms, [_signer(nom) for nom in noms[:2]] * 3).signataires) == 2


def test_urne_vide():
    assert _refus_prouve(_refus(_noms(3), []), ge.QUORUM_ABSENT)


def _scrutin(votes, noms, **options) -> ge.Scrutin:
    votes = tuple(ge.VoteNoeud(**vote) for vote in votes)
    signes = tuple(v.vers_dict() == _signer(v.noeud, v.epoque, v.empreinte_etat) and v.noeud in noms for v in votes)
    champs = {"epoque": 1, "derniere_epoque": 0, "seuil": ge.MAJORITE_STRICTE, "quarantaine": frozenset()} | options
    return ge.Scrutin(tuple(ge.NoeudFedere(nom) for nom in noms), votes=votes, signes=signes, **champs)


A, B, C = _noms(3)
DECISIONS_FAUSSES = {
    "quorum_manque": ([_signer(A), _signer(B)], {0}, {}, ge.QUORUM_STRICT, ge.QUORUM_ABSENT),
    "meme_vote_compte_deux_fois": (
        [_signer(A), _signer(A), _signer(B)],
        {0, 1, 2},
        {},
        ge.SANS_DOUBLE_VOTE,
        ge.DOUBLE_VOTE,
    ),
    "deux_etats_signes": (
        [_signer(A), _signer(B), _signer(B, etat=FAUX)],
        {0, 1},
        {},
        ge.SANS_DOUBLE_VOTE,
        ge.DOUBLE_VOTE,
    ),
    "intrus": (
        [_signer(A), _signer(B), _signer("intrus")],
        {0, 1, 2},
        {},
        ge.SIGNATAIRES_LEGITIMES,
        ge.NOEUD_INCONNU,
    ),
    "signature_fausse": (
        [_signer(A), _signer(B), {**_signer(C), "signature": "0" * 64}],
        {0, 1, 2},
        {},
        ge.SIGNATAIRES_LEGITIMES,
        ge.SIGNATURE_INVALIDE,
    ),
    "vote_perime": (
        [_signer(A, 2), _signer(B, 2), _signer(C, 1)],
        {0, 1, 2},
        {"epoque": 2, "derniere_epoque": 1},
        ge.SIGNATAIRES_LEGITIMES,
        ge.EPOQUE_PERIMEE,
    ),
    "vote_futur": (
        [_signer(A), _signer(B), _signer(C, 2)],
        {0, 1, 2},
        {},
        ge.SIGNATAIRES_LEGITIMES,
        ge.EPOQUE_FUTURE,
    ),
    "epoque_deja_close": (
        [_signer(A), _signer(B)],
        {0, 1},
        {"derniere_epoque": 1},
        ge.SIGNATAIRES_LEGITIMES,
        ge.EPOQUE_PERIMEE,
    ),
    "quarantaine": (
        [_signer(A), _signer(B), _signer(C)],
        {0, 1, 2},
        {"quarantaine": frozenset([C])},
        ge.SIGNATAIRES_LEGITIMES,
        ge.NOEUD_EN_QUARANTAINE,
    ),
    "autre_etat": (
        [_signer(A), _signer(B), _signer(C, etat=FAUX)],
        {0, 1, 2},
        {},
        ge.SIGNATAIRES_LEGITIMES,
        ge.ETAT_DIVERGENT,
    ),
}


@pytest.mark.parametrize("cas", DECISIONS_FAUSSES)
def test_z3_refute_une_decision_malhonnete(cas):
    """L'orchestrateur ne prend pas ces décisions ; la preuve doit les refuser s'il les prenait un jour."""
    votes, retenus, options, theoreme, code = DECISIONS_FAUSSES[cas]
    preuve = ge.prouver_consensus(_scrutin(votes, [A, B, C], **options), SAIN, retenus)
    assert preuve.theoremes[theoreme] == ge.REFUTE and not preuve.etablie
    assert code in [anomalie["code"] for anomalie in preuve.anomalies]
    assert ge.DIVERGENCE not in preuve.theoremes.values()


def test_z3_refute_une_proposition_battue_et_un_refus_abusif():
    scrutin = _scrutin([_signer(A), _signer(B), _signer(C, etat=FAUX)], [A, B, C])
    battue = ge.prouver_consensus(scrutin, FAUX, {2})
    assert battue.theoremes[ge.PROPOSITION_UNIQUE] == battue.theoremes[ge.QUORUM_STRICT] == ge.REFUTE
    assert ge.prouver_consensus(scrutin).theoremes == {ge.AUCUN_QUORUM: ge.REFUTE}
    juste = ge.prouver_consensus(scrutin, SAIN, {0, 1})
    assert juste.etablie and juste.theoremes == dict.fromkeys(ge.THEOREMES, ge.PROUVE) and not juste.anomalies


def _attendu(noms, votes, requises: int) -> str | None:
    """Oracle : les états signés à l'époque 1 par chaque nœud ; un seul état par nœud, sinon il ne compte pas."""
    signes = {
        nom: {
            v["empreinte_etat"]
            for v in votes
            if v["noeud"] == nom and v["epoque"] == 1 and v == _signer(nom, 1, v["empreinte_etat"])
        }
        for nom in noms
    }
    voix = Counter(next(iter(etats)) for etats in signes.values() if len(etats) == 1)
    return next((etat for etat, nombre in voix.items() if nombre >= requises), None)


def _conduites(nom: str) -> list:
    return [
        [],
        [_signer(nom)],
        [_signer(nom, etat=FAUX)],
        [_signer(nom), _signer(nom, etat=FAUX)],
        [{**_signer(nom), "signature": "0" * 64}],
        [_signer(nom, 2)],
    ]


@pytest.mark.parametrize(
    ("nombre", "seuil", "requises"), [(3, ge.MAJORITE_STRICTE, 2), (4, ge.MAJORITE_STRICTE, 3), (4, "4/5", 4)]
)
def test_toutes_les_conduites_possibles_contre_un_oracle(nombre, seuil, requises):
    """Six conduites par nœud : 216 scrutins à trois nœuds, 1 296 à quatre. La preuve n'est jamais en défaut."""
    noms = _noms(nombre)
    for conduites in itertools.product(*map(_conduites, noms)):
        votes = list(itertools.chain(*conduites))
        voulu = _attendu(noms, votes, requises)
        if voulu is None:
            rejet = _refus(noms, votes, seuil=seuil)
            assert rejet["theoremes"] == {ge.AUCUN_QUORUM: ge.PROUVE} and rejet["motif"] != ge.PREUVE_NON_ETABLIE
        else:
            certificat = _resoudre(noms, votes, seuil=seuil)
            assert certificat.proposition == voulu and len(certificat.signataires) >= requises


@pytest.mark.parametrize("graine", range(8))
def test_l_ordre_d_arrivee_ne_change_rien(graine):
    tirage, noms = random.Random(graine), _noms(6)  # nosec B311
    votes = [_signer(nom, tirage.choice([1, 1, 1, 2]), tirage.choice([SAIN, SAIN, SAIN, FAUX])) for nom in noms * 2]
    votes += [_signer(f"intrus_{rang}") for rang in range(30)] + [
        {**votes[0], "signature": f"{r:064x}"} for r in (3, 1, 2)
    ]
    votes += [_signer(nom) for nom in noms[:4]]
    rendus = set()
    for _ in range(6):
        tirage.shuffle(votes)
        orchestrateur = _orchestrateur(tirage.sample(noms, 6))
        orchestrateur.soumettre_lot(votes)
        try:
            rendu = orchestrateur.resoudre().vers_json()
        except ge.ConsensusRefuse as refus:
            rendu = ge._canonique(refus.rejet)
        rendus.add((rendu, ge._canonique(orchestrateur.quarantaine)))
    assert len(rendus) == 1


@pytest.mark.parametrize(("reponse", "issue"), [(None, ge.INDECIS), (True, ge.DIVERGENCE)])
def test_un_doute_de_z3_vaut_refus(monkeypatch, reponse, issue):
    noms = _noms(3)
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([_signer(nom) for nom in noms])
    with monkeypatch.context() as m:
        m.setattr(ge._Moteur, "_satisfiable", lambda self, formule: reponse)
        with pytest.raises(ge.ConsensusRefuse, match=ge.PREUVE_NON_ETABLIE) as capture:
            orchestrateur.resoudre()
    assert set(capture.value.rejet["theoremes"].values()) == {issue} and orchestrateur.derniere_epoque == 0
    assert orchestrateur.resoudre().epoque == 1  # l'urne n'a pas été perdue


def test_faits_contradictoires_ne_prouvent_rien(monkeypatch):
    moteur = ge._moteur()
    monkeypatch.setattr(moteur, "cases", lambda nombre, cases=moteur.cases: [cases(1)[0]] * nombre)
    preuve = ge.prouver_consensus(_scrutin([_signer(A), _signer(B)], [A, B, C]), SAIN, {0, 1})
    assert set(preuve.theoremes.values()) == {ge.INDECIS} and not preuve.etablie


def test_sans_z3_aucun_consensus(monkeypatch):
    monkeypatch.setitem(sys.modules, "z3", None)
    monkeypatch.delattr(ge._LOCAL, "moteur", raising=False)
    with pytest.raises(ge.ErreurGeryon, match="z3-solver est absent"):
        _resoudre(_noms(3), [_signer(nom) for nom in _noms(3)])


# ------------------------------------------------------------------------------------- certificat et vérification
def test_certificat_complet_et_verifiable(certificat):
    assert certificat == _resceller(certificat)  # oracle indépendant
    rendu = ge.verifier_certificat_hors_ligne(certificat, CLE, rejouer_z3=True)
    assert rendu["valide"] and rendu["verdict"] == ge.CERTIFICAT_VALIDE and all(rendu["controles"].values())
    assert rendu["signataires"] == _noms(3) and rendu["rejetes"] == ["intrus", "noeud_3"]
    assert certificat["absents"] == ["noeud_4"] and certificat["votes_hors_registre"] == 1
    assert ge.CertificatConsensusGeryon.depuis_dict(certificat).vers_dict() == certificat


def test_chaque_caractere_du_certificat_compte(certificat):
    texte = ge._canonique(certificat)
    for rang, lettre in enumerate(texte):
        altere = texte[:rang] + ("1" if lettre != "1" else "2") + texte[rang + 1 :]
        assert not ge.verifier_certificat_hors_ligne(altere, CLE)["valide"], rang


def _retirer_un_signataire(c):
    c["signataires"].pop()


def _doubler_un_signataire(c):
    c["signataires"][1] = c["signataires"][0]


def _inventer_un_signataire(c):
    c["signataires"][0] = _signer("intrus")


def _abimer_une_signature(c):
    c["signataires"][0]["signature"] = "0" * 64


def _changer_la_proposition(c):
    c["proposition"] = FAUX


def _changer_l_epoque(c):
    c["epoque"] = 2


@pytest.mark.parametrize(
    ("retouche", "code", "controle"),
    [
        (_retirer_un_signataire, ge.QUORUM_ABSENT, "quorum"),
        (_doubler_un_signataire, ge.DOUBLE_VOTE, "signatures_noeuds"),
        (_inventer_un_signataire, ge.NOEUD_INCONNU, "signatures_noeuds"),
        (_abimer_une_signature, ge.SIGNATURE_INVALIDE, "signatures_noeuds"),
        (_changer_la_proposition, ge.ETAT_DIVERGENT, "signatures_noeuds"),
        (_changer_l_epoque, ge.EPOQUE_PERIMEE, "signatures_noeuds"),
    ],
)
def test_retouches(certificat, retouche, code, controle):
    """Sans la clé, l'empreinte ou le sceau tombent. Même rescellé avec la clé, le compte est refait."""
    retouche(certificat)
    assert ge.verifier_certificat_hors_ligne(certificat, CLE)["motif"] == ge.EMPREINTE_DIFFERENTE
    sans_cle = ge.verifier_certificat_hors_ligne(_resceller(certificat, AUTRE_CLE), CLE)
    assert sans_cle["motif"] == ge.SCEAU_INVALIDE and not sans_cle["controles"]["sceau_hmac"]
    rescelle = ge.verifier_certificat_hors_ligne(_resceller(certificat), CLE)
    assert not rescelle["valide"] and code in _codes(rescelle) and not rescelle["controles"][controle]
    assert rescelle["controles"]["sceau_hmac"] and "proposition" not in rescelle


@pytest.mark.parametrize(
    "retouche",
    [
        {"schema": "x"},
        {"verdict": ge.CONSENSUS_REJETE_Z3},
        {"theoremes": [ge.QUORUM_STRICT]},
        {"epoque": "1"},
        {"seuil": "1/2"},
        {"noeuds": []},
        {"noeuds": [ge.NoeudFedere("a").vers_dict()] * 3},
        {"proposition": "x"},
        {"signataires": {}},
        {"rejetes": [{"noeud": "a", "codes": ["X"], "quarantaine": False}]},
        {"absents": [1]},
        {"votes_hors_registre": -1},
        {"solveur": "z3"},
        {"ajout": 1},
    ],
)
def test_format_strict(certificat, retouche):
    rendu = ge.verifier_certificat_hors_ligne(_resceller({**certificat, **retouche}), CLE)
    assert rendu["motif"] == ge.FORMAT_INVALIDE and not any(rendu["controles"].values())


def test_format_noeuds_tries(certificat):
    certificat["noeuds"].reverse()
    assert ge.verifier_certificat_hors_ligne(_resceller(certificat), CLE)["motif"] == ge.FORMAT_INVALIDE


@pytest.mark.parametrize("texte", ["", "{", "[]", b"\xff", '{"a":1,"a":2}', '{"a":NaN}', " " * (ge.MAX_JSON + 1)])
def test_json_corrompu(texte):
    assert ge.verifier_certificat_hors_ligne(texte, CLE)["motif"] == ge.JSON_CORROMPU


def test_exigences_du_verificateur(certificat):
    registre = certificat["noeuds"]
    assert ge.verifier_certificat_hors_ligne(certificat, CLE, registre_attendu=registre, epoque_minimale=1)["valide"]
    for autre in (registre[:-1], [{**registre[0], "poids": 2}, *registre[1:]]):
        rendu = ge.verifier_certificat_hors_ligne(certificat, CLE, registre_attendu=autre)
        assert rendu["motif"] == ge.REGISTRE_DIFFERENT and all(rendu["controles"].values())
    assert ge.verifier_certificat_hors_ligne(certificat, CLE, epoque_minimale=2)["motif"] == ge.EPOQUE_PERIMEE


def test_verifier_par_l_orchestrateur():
    noms = _noms(3)
    orchestrateur = _orchestrateur(noms)
    orchestrateur.soumettre_lot([_signer(nom) for nom in noms])
    certificat = orchestrateur.resoudre()
    assert orchestrateur.verifier(certificat, rejouer_z3=True)["valide"]
    assert orchestrateur.verifier(certificat.vers_json())["valide"]
    assert _orchestrateur(_noms(4)).verifier(certificat)["motif"] == ge.REGISTRE_DIFFERENT


def test_verification_sur_une_machine_sans_z3(certificat, tmp_path):
    """Le seul fichier du module, copié ailleurs, Z3 et le réseau interdits."""
    (tmp_path / "geryon.py").write_bytes((RACINE / "src" / "geryon_consensus_federe.py").read_bytes())
    (tmp_path / "certificat.json").write_text(ge._canonique(certificat), encoding="utf-8")
    code = (
        "import sys; sys.modules['z3'] = sys.modules['socket'] = None; import geryon;"
        "donnees = open('certificat.json', 'rb').read();"
        f"print(geryon.verifier_certificat_hors_ligne(donnees, bytes.fromhex('{CLE.hex()}'))['verdict'])"
    )
    rendu = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False
    )
    assert rendu.stdout.strip() == ge.CERTIFICAT_VALIDE, rendu.stderr


# --------------------------------------------------------------------------------------- registre, clés, dataclasses
def test_dataclasses_immuables_et_validees():
    noeud, vote = ge.NoeudFedere("a"), ge.VoteNoeud(**_signer("a"))
    for objet, champ in ((noeud, "poids"), (vote, "epoque")):
        with pytest.raises(FrozenInstanceError):
            setattr(objet, champ, 2)
    for champs in (
        {"identifiant": ""},
        {"identifiant": "a\nb"},
        {"identifiant": "a", "role": "X"},
        {"identifiant": "a", "poids": 0},
        {"identifiant": "a", "poids": True},
    ):
        with pytest.raises(ge.ErreurGeryon):
            ge.NoeudFedere(**champs)
    with pytest.raises(ge.ErreurGeryon, match="epoque"):
        replace(vote, epoque=0)


def test_registre():
    orchestrateur = _orchestrateur(_noms(2))
    with pytest.raises(ge.ErreurGeryon, match="trop petite"):
        orchestrateur.resoudre()
    with pytest.raises(ge.ErreurGeryon, match="différents"):
        orchestrateur.enregistrer_noeud(ge.NoeudFedere("noeud_0"))
    assert orchestrateur.enregistrer_noeud({"identifiant": "z", "role": "juge", "poids": 2}).poids == 2
    orchestrateur.soumettre(_signer("z"))
    with pytest.raises(ge.ErreurGeryon, match="figé"):
        orchestrateur.enregistrer_noeud(ge.NoeudFedere("tardif"))
    with pytest.raises(ge.ErreurGeryon, match="64"):
        _orchestrateur(_noms(65))


def test_cles():
    cles = {ge.deriver_cle_noeud(cle, nom) for cle in (CLE, AUTRE_CLE) for nom in ("a", "b")}
    assert len(cles) == 4 and CLE not in cles and all(len(cle) == 32 for cle in cles)
    for mauvaise in (b"courte", "a" * 32, None):
        with pytest.raises(ge.ErreurGeryon, match="clé"):
            ge.OrchestrateurConsensusGeryon(mauvaise)
    assert CLE.hex() not in repr(vars(_orchestrateur(_noms(3)))["_noeuds"])


def test_empreinte_etat():
    assert ge.empreinte_etat("é") == ge.empreinte_etat("é".encode()) == hashlib.sha256("é".encode()).hexdigest()
    assert ge.empreinte_etat({"b": 1, "a": 2}) == ge.empreinte_etat({"a": 2, "b": 1})
    for impossible in (float("nan"), {1, 2}, "\ud800"):
        with pytest.raises(ge.ErreurGeryon, match="empreindre"):
            ge.empreinte_etat(impossible)


def test_votes_de_plusieurs_fils():
    noms = _noms(7)
    orchestrateur = _orchestrateur(noms)
    votes = [_signer(nom) for nom in noms] * 20 + [_signer(f"x{rang}") for rang in range(60)]
    with ThreadPoolExecutor(4) as fils:
        list(fils.map(orchestrateur.soumettre, votes))
    certificat = orchestrateur.resoudre()
    assert len(certificat.signataires) == 7 and certificat.votes_hors_registre == 60


# ------------------------------------------------------------------------------------------------------------ banc
def test_banc_p50_sous_15_ms():
    rendu = ge.executer_banc_geryon(60)
    assert rendu["cycles_justes"] == 60 and rendu["byzantins"] == 1
    assert rendu["consensus"]["p50_ms"] < 15 and rendu["verification"]["p50_ms"] < 15 and rendu["conforme"]


def test_banc_bornes():
    for arguments in ((0,), (10, 2), (10, 65), (True,)):
        with pytest.raises(ge.ErreurGeryon):
            ge.executer_banc_geryon(*arguments)
    with pytest.raises(ge.ErreurGeryon, match="attaque inconnue"):
        ge.votes_byzantins("x", CLE, "a", 2, SAIN)


# ------------------------------------------------------------------------------------------- outil MCP et commande
@pytest.fixture
def usine(tmp_path, monkeypatch):
    from src import mcp_usine_gnj

    monkeypatch.setenv(ge.VARIABLE_DOSSIER, str(tmp_path / "geryon"))
    monkeypatch.setenv(ge.VARIABLE_CLE, CLE.hex())
    return mcp_usine_gnj


def _appeler(usine, **arguments) -> dict:
    texte = asyncio.run(usine.serveur.call_tool("synchroniser_consensus_geryon", arguments)).content[0].text
    rendu = json.loads(texte)
    assert texte == json.dumps(rendu, ensure_ascii=False, sort_keys=True, separators=(",", ":"))  # compact
    return rendu


def _lot(epoque: int = 1, noms=NOMS, etat: str = SAIN) -> dict:
    return {"epoque": epoque, "votes": [_signer(nom, epoque, etat) for nom in noms]}


def test_mcp_expose_l_outil(usine):
    outils = {o.name: o for o in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 41
    assert usine.OUTILS[-10] == "synchroniser_consensus_geryon"
    assert ge.VERSION == "1.60" and usine.VERSION == "1.69" and "v1.69" in usine.serveur.instructions
    assert "41 outils" in usine.__doc__ and "synchroniser_consensus_geryon" in usine.__doc__
    assert "synchroniser_consensus_geryon" in usine.serveur.instructions
    assert "synchroniser_consensus_geryon" not in usine.OPERATIONS_STYMPHALE
    description = outils["synchroniser_consensus_geryon"].description
    assert all(
        mot in description
        for mot in (
            *ge.MODES,
            *NOMS,
            ge.CONSENSUS_CERTIFIE_Z3,
            ge.CONSENSUS_REJETE_Z3,
            ge.QUORUM_ABSENT,
            ge.PARTAGE_EGAL,
            ge.EPOQUE_PERIMEE,
            ge.DOUBLE_VOTE,
            ge.CERTIFICAT_VALIDE,
            ge.CERTIFICAT_REJETE,
            ge.VARIABLE_CLE,
            ge.VARIABLE_DOSSIER,
        )
    )


@pytest.mark.parametrize("en_texte", [False, True])
def test_mcp_consensus_puis_verification(usine, en_texte):
    forme = json.dumps if en_texte else dict
    contenu = _lot(noms=NOMS[:2])
    contenu["votes"].append({**_signer(NOMS[2]), "signature": "0" * 64})
    rendu = _appeler(usine, contenu_json=forme(contenu))
    certificat = rendu["certificat"]
    assert rendu["statut"] == ge.CONSENSUS_CERTIFIE_Z3 and certificat["proposition"] == SAIN
    assert _ecartes(certificat["rejetes"]) == {NOMS[2]: ([ge.SIGNATURE_INVALIDE], False)}
    assert CLE.hex() not in json.dumps(rendu)
    assert _appeler(usine, mode="verifier", contenu_json=forme(certificat))["verdict"] == ge.CERTIFICAT_VALIDE
    exigeant = {"certificat": certificat, "epoque_minimale": 2}
    assert _appeler(usine, mode="verifier", contenu_json=forme(exigeant))["motif"] == ge.EPOQUE_PERIMEE
    altere = copy.deepcopy(certificat) | {"proposition": FAUX}
    assert _appeler(usine, mode="verifier", contenu_json=forme(altere))["verdict"] == ge.CERTIFICAT_REJETE


def test_mcp_les_epoques_survivent_aux_appels(usine):
    """Chaque appel rouvre l'état : le rejeu d'une époque close est refusé, et un refus n'en ferme aucune."""
    assert _appeler(usine, contenu_json=_lot(3))["certificat"]["epoque"] == 3
    for epoque in (3, 2):
        rejet = _appeler(usine, contenu_json=_lot(epoque, etat=FAUX))
        assert _refus_prouve(rejet, ge.EPOQUE_PERIMEE) and rejet["derniere_epoque"] == 3 and rejet["epoque"] == 4
    assert _refus_prouve(_appeler(usine, contenu_json=_lot(900, NOMS[:1])), ge.QUORUM_ABSENT)
    assert _appeler(usine, contenu_json=_lot(4))["statut"] == ge.CONSENSUS_CERTIFIE_Z3


def test_mcp_la_quarantaine_survit_aux_appels(usine, capsys):
    double = {"epoque": 1, "votes": [_signer(NOMS[0]), _signer(NOMS[1]), _signer(NOMS[1], etat=FAUX)]}
    assert _refus_prouve(_appeler(usine, contenu_json=double), ge.DOUBLE_VOTE)
    certificat = _appeler(usine, contenu_json=_lot(2, NOMS))["certificat"]
    assert _ecartes(certificat["rejetes"]) == {NOMS[1]: ([ge.NOEUD_EN_QUARANTAINE], True)}
    assert ge.main(["--lever", NOMS[1]]) == 0 and json.loads(capsys.readouterr().out)["quarantaine"] == {}
    assert len(_appeler(usine, contenu_json=_lot(3))["certificat"]["signataires"]) == 3


def test_mcp_l_appelant_ne_choisit_pas_les_noeuds(usine, tmp_path):
    with pytest.raises(usine.ToolError, match="exactement les champs"):
        _appeler(usine, contenu_json={**_lot(), "noeuds": [NOMS[0]]})
    (tmp_path / "geryon").mkdir(exist_ok=True)
    registre = {
        "federation": "atelier",
        "seuil": "2/3",
        "noeuds": [{"identifiant": nom, "role": "juge", "poids": 1} for nom in _noms(4)],
    }
    (tmp_path / "geryon" / "noeuds.json").write_text(json.dumps(registre), encoding="utf-8")
    votes = [_signer(nom, federation="atelier") for nom in _noms(3)]
    certificat = _appeler(usine, contenu_json={"epoque": 1, "votes": votes})["certificat"]
    assert (certificat["federation"], certificat["seuil"], len(certificat["noeuds"])) == ("atelier", "2/3", 4)


def test_mcp_une_seule_certification_par_epoque(usine):
    """Deux moitiés d'écosystème ne peuvent pas faire certifier deux états, même en même temps."""
    lots = [_lot(1, NOMS, etat) for etat in (SAIN, FAUX, TIERS, SAIN)]
    with ThreadPoolExecutor(4) as fils:
        rendus = [
            json.loads(r) for r in fils.map(lambda lot: ge.synchroniser_consensus_geryon("resoudre", lot), lots)
        ]
    assert Counter(r["statut"] for r in rendus) == {ge.CONSENSUS_CERTIFIE_Z3: 1, ge.CONSENSUS_REJETE_Z3: 3}


@pytest.mark.parametrize(
    "retouche", [{"derniere_epoque": 0}, {"signature": "0" * 64}, {"federation": "x"}, {"ajout": 1}]
)
def test_etat_retouche_arrete_tout(usine, tmp_path, retouche):
    _appeler(usine, contenu_json=_lot(5))
    chemin = tmp_path / "geryon" / "etat.json"
    chemin.write_text(json.dumps(json.loads(chemin.read_text(encoding="utf-8")) | retouche), encoding="utf-8")
    with pytest.raises(usine.ToolError, match=r"etat\.json"):
        _appeler(usine, contenu_json=_lot(5))


def test_etat_d_une_autre_federation(usine, tmp_path):
    _appeler(usine, contenu_json=_lot())
    registre = {"federation": "autre", "seuil": "2/3", "noeuds": [n.vers_dict() for n in ge.NOEUDS_DEFAUT]}
    (tmp_path / "geryon" / "noeuds.json").write_text(json.dumps(registre), encoding="utf-8")
    with pytest.raises(usine.ToolError, match="autre fédération"):
        _appeler(usine, contenu_json=_lot(2))


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"mode": "signer", "contenu_json": {}}, "mode inconnu"),
        ({"contenu_json": ""}, "JSON illisible"),
        ({"contenu_json": {"epoque": 1}}, "contenu_json"),
        ({"contenu_json": {"epoque": 0, "votes": []}}, "epoque"),
        ({"contenu_json": {"epoque": 1, "votes": {}}}, "votes"),
        ({"contenu_json": {"epoque": 1, "votes": [0] * 1025}}, "1024"),
        ({"mode": "verifier", "contenu_json": {"certificat": {}, "zz": 1}}, "registre_attendu"),
        ({"mode": "verifier", "contenu_json": {"certificat": {}, "epoque_minimale": "x"}}, "epoque_minimale"),
    ],
)
def test_mcp_refus_d_usage(usine, arguments, message):
    with pytest.raises(usine.ToolError, match=message):
        _appeler(usine, **arguments)


def test_mcp_sans_cle_rien_n_est_cree(usine, tmp_path, monkeypatch):
    monkeypatch.delenv(ge.VARIABLE_CLE)
    with pytest.raises(usine.ToolError, match="clé de fédération absente"):
        _appeler(usine, contenu_json=_lot())
    assert not (tmp_path / "geryon").exists()


def test_commande_de_la_cle_au_certificat(usine, tmp_path, monkeypatch, capsys):
    """Le parcours réel : l'hôte délivre les clés, chaque nœud signe chez lui, l'outil compte, on vérifie."""
    monkeypatch.delenv(ge.VARIABLE_CLE)
    etat = tmp_path / "etat_partage.json"
    etat.write_bytes(b'{"taux": 0.1}')
    votes = []
    for nom in NOMS:
        assert ge.main(["--cle-noeud", nom]) == 0
        monkeypatch.setenv(ge.VARIABLE_CLE_NOEUD, capsys.readouterr().out.strip())
        assert ge.main(["--voter", str(etat), "--noeud", nom, "--epoque", "1"]) == 0
        votes.append(json.loads(capsys.readouterr().out))
    certificat = _appeler(usine, contenu_json={"epoque": 1, "votes": votes})["certificat"]
    assert (
        certificat["proposition"] == hashlib.sha256(etat.read_bytes()).hexdigest()
        and len(certificat["signataires"]) == 3
    )
    fichier = tmp_path / "certificat.json"
    fichier.write_text(json.dumps(certificat), encoding="utf-8")
    assert ge.main(["--verifier", str(fichier)]) == 0 and ge.main(["--verifier", str(fichier), "--epoque", "2"]) == 1
    if os.name != "nt":
        assert (tmp_path / "geryon" / "federation.cle").stat().st_mode & 0o077 == 0


def test_commande_refus(usine, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(ge.VARIABLE_CLE_NOEUD, raising=False)
    fichier = tmp_path / "x"
    fichier.write_text("x")
    for arguments, message in (
        (["--cle-noeud", "intrus"], "hors du registre"),
        (["--voter", str(fichier), "--noeud", "a", "--epoque", "1"], ge.VARIABLE_CLE_NOEUD),
        (["--lever", NOMS[0]], "pas en quarantaine"),
        (["--verifier", str(tmp_path / "absent")], "absent"),
    ):
        assert ge.main(arguments) == 2 and message in capsys.readouterr().err


@pytest.mark.parametrize("cle", ["zz", "ab", ""])
def test_cle_illisible(monkeypatch, tmp_path, cle):
    monkeypatch.setenv(ge.VARIABLE_DOSSIER, str(tmp_path))
    monkeypatch.setenv(ge.VARIABLE_CLE, cle)
    with pytest.raises(ge.ErreurGeryon, match="clé"):
        ge.charger_cle()


def test_utilitaires_internes():
    """Nomme les utilitaires très appelés, que le contrôle d'avant commit veut voir éprouvés."""
    assert ge._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}' and ge._entier(0, "x") == 0
    assert ge._texte("ab", ge._RE_ROLE, "x") == "ab" and ge._liste([1], "x", 1) == [1]
    assert ge._champs({"a": 1}, ("a",), "x") == {"a": 1} and ge._cle_valide(bytearray(CLE)) == CLE
    assert ge._anomalie("C", "d") == {"code": "C", "detail": "d"} and ge._anomalie("C", "d", "n")["noeud"] == "n"
    assert ge._hmac(CLE, "a", 1) == hmac.new(CLE, b"a\n1", hashlib.sha256).hexdigest()
    assert (
        ge._seuil("2/3") == (2, 3) and ge._seuil(ge.MAJORITE_STRICTE) is None and ge.lire_json('{"a":1}') == {"a": 1}
    )
    assert [ge.voix_requises(n) for n in (3, 4, 7)] == [2, 3, 4] and ge.voix_requises(7, "2/3") == 5
    assert ge._registre(ge.NOEUDS_DEFAUT) == ge._registre_complet(reversed(ge.NOEUDS_DEFAUT))
    assert ge._code_vote(ge.VoteNoeud(**_signer("a")), True, {"a"}, 1, 0, ()) == ge.VOTE_RECU
    assert ge._quorum_de(_scrutin([], [A, B, C]), {A, B}) and not ge._quorum_de(_scrutin([], [A, B, C]), {A})
    moteur = ge._moteur()
    assert moteur.et([]) is moteur.vrai and moteur.ou([]) is moteur.faux
