"""Cerbère (v1.62, étape 73) : pannes réelles dans un bac à sable, résurrection à froid, procédures falsifiées
refusées par Z3, certificat scellé, isolement, RTO, outil MCP. Un vrai processus est aussi tué par le système en
pleine écriture, puis relevé depuis celui-ci."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest
import yaml

from src import cerbere_chaos_resurrection as ce
from src import taureau_checkpoints_durables as tc

RACINE = Path(__file__).resolve().parents[1]
CLE, AUTRE_CLE = bytes(range(32)), bytes(range(1, 33))
TOUTES = [(genre, variante) for genre, variantes in ce.VARIANTES.items() for variante in variantes]
QUADRUPLE = (ce.PANNE_GPU_VULKAN, ce.CORRUPTION_SQLITE, ce.COUPURE_RESEAU, ce.SATURATION_VRAM)


@pytest.fixture
def moteur(tmp_path):
    return ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path)


def _certifie(certificat) -> bool:
    return (
        certificat.statut == ce.RESURRECTION_CERTIFIEE_Z3
        and set(certificat.theoremes.values()) == {ce.PROUVE}
        and certificat.hash_restaure == certificat.hash_checkpoint_valide
        and certificat.rpo_transactions == 0
        and certificat.bac_detruit
    )


# ------------------------------------------------------------------------------------------------ pannes et campagnes
def test_panne_et_campagne_sont_immuables():
    panne, campagne = ce.PanneSimulee(ce.CORRUPTION_SQLITE), ce.CampagneChaosCerbere.complete()
    with pytest.raises(FrozenInstanceError):
        panne.genre = ce.COUPURE_RESEAU
    with pytest.raises(FrozenInstanceError):
        campagne.graine = 3
    assert panne.variante == "octets" and [p.genre for p in campagne.pannes] == list(ce.GENRES)


def test_une_panne_se_lit_sous_trois_formes():
    voulue = ce.PanneSimulee(ce.CORRUPTION_SQLITE, "valeur")
    assert ce.PanneSimulee.lire(voulue) is voulue
    assert ce.PanneSimulee.lire({"genre": ce.CORRUPTION_SQLITE, "variante": "valeur"}) == voulue
    assert ce.PanneSimulee.lire(ce.CORRUPTION_SQLITE) == ce.PanneSimulee(ce.CORRUPTION_SQLITE)


@pytest.mark.parametrize(
    ("pannes", "options", "message"),
    [
        ([], {}, "de 1 à"),
        (["PANNE_IMAGINAIRE"], {}, "panne inconnue"),
        ([{"genre": ce.CORRUPTION_SQLITE, "variante": "refus"}], {}, "variante inconnue"),
        ([{"genre": ce.CORRUPTION_SQLITE, "chemin": "C:/"}], {}, "champ inconnu chemin"),
        ([{"genre": 3}], {}, "sont des textes"),
        ([7], {}, "objet attendu"),
        (ce.CORRUPTION_SQLITE, {}, "liste attendue"),
        ([ce.COUPURE_RESEAU, ce.COUPURE_RESEAU], {}, "une seule de chaque genre"),
        ([ce.COUPURE_RESEAU] * 17, {"deroulement": ce.CASCADE}, "de 1 à 16"),
        ([ce.COUPURE_RESEAU], {"deroulement": "au hasard"}, "deroulement"),
        ([ce.COUPURE_RESEAU], {"graine": -1}, "graine"),
        ([ce.COUPURE_RESEAU], {"graine": True}, "graine"),
        ([ce.COUPURE_RESEAU], {"transactions": 0}, "transactions"),
        ([ce.COUPURE_RESEAU], {"transactions": 65}, "transactions"),
    ],
)
def test_campagne_mal_formee_refusee(pannes, options, message):
    with pytest.raises(ce.ErreurCerbere, match=message):
        ce.CampagneChaosCerbere(pannes, **options)


def test_identifiant_de_campagne_depend_de_tout():
    base = ce.CampagneChaosCerbere([ce.CORRUPTION_SQLITE])
    autres = [
        replace(base, graine=1),
        replace(base, transactions=5),
        replace(base, deroulement=ce.CASCADE),
        replace(base, pannes=[{"genre": ce.CORRUPTION_SQLITE, "variante": "valeur"}]),
    ]
    assert base.identifiant == ce.CampagneChaosCerbere([ce.CORRUPTION_SQLITE]).identifiant
    assert len({c.identifiant for c in [base, *autres]}) == 5


# --------------------------------------------------------------------------------------------- résurrections réussies
@pytest.mark.parametrize("deroulement", ce.DEROULEMENTS)
@pytest.mark.parametrize(("genre", "variante"), TOUTES)
def test_panne_simple_resurrection_certifiee(moteur, genre, variante, deroulement):
    certificat = moteur.executer(ce.CampagneChaosCerbere([{"genre": genre, "variante": variante}], deroulement))
    assert _certifie(certificat)
    # Le jalon en place, la transaction en cours est acquise : la rendre perdue serait un RPO non nul.
    assert certificat.transactions_acquises == 4 + (variante in (ce.JALON_POSE, ce.JOURNAL_ECRIT))
    assert certificat.essais == (2 if deroulement == ce.CASCADE else 1)


@pytest.mark.parametrize("variante", ce.VARIANTES[ce.CORRUPTION_SQLITE])
def test_panne_quadruple_simultanee(moteur, variante):
    pannes = [ce.PanneSimulee(g, variante if g == ce.CORRUPTION_SQLITE else "") for g in QUADRUPLE]
    certificat = moteur.executer(ce.CampagneChaosCerbere(pannes))
    assert _certifie(certificat)
    reflexes = {"REPLI_PROCESSEUR", "MODE_HORS_LIGNE", "RELAIS_CHECKPOINT", "ECRITURES_SUSPENDUES"}
    ecartee = {"BASE_EN_QUARANTAINE"} if variante != "effacement" else set()  # effacée : rien à écarter
    assert set(certificat.reflexes) == reflexes | ecartee | {"ECRITURES_REPRISES"}
    avant, pendant, apres = moteur.observation.reponses
    assert (avant.source, avant.moteur, avant.reseau) == (ce.SERVICE_SQLITE, ce.VULKAN, ce.EN_LIGNE)
    assert (pendant.source, pendant.moteur, pendant.reseau) == (ce.RELAIS, ce.PROCESSEUR, ce.HORS_LIGNE)
    # La base est revenue ; la carte et le réseau manquent toujours : le service tourne sans eux.
    assert (apres.source, apres.moteur, apres.reseau) == (ce.SERVICE_SQLITE, ce.PROCESSEUR, ce.HORS_LIGNE)
    assert pendant.exacte and apres.exacte


@pytest.mark.parametrize("deroulement", ce.DEROULEMENTS)
@pytest.mark.parametrize("fin", ce.VARIANTES[ce.PERTE_PROCESSUS])
def test_les_cinq_pannes_a_la_fois(moteur, deroulement, fin):
    pannes = [{"genre": ce.PERTE_PROCESSUS, "variante": fin}, *QUADRUPLE]
    assert _certifie(moteur.executer(ce.CampagneChaosCerbere(pannes, deroulement)))


@pytest.mark.parametrize("graine", range(3))
def test_cascade_coupe_la_resurrection_a_chaque_point(moteur, graine):
    certificat = moteur.executer(ce.CampagneChaosCerbere.complete(deroulement=ce.CASCADE, graine=graine))
    assert _certifie(certificat) and certificat.essais == 2 and "RESURRECTION_RELANCEE" in certificat.reflexes
    assert any(f"coupée à {ce.POINTS[graine]}" in ligne for ligne in moteur.journal)


def test_campagnes_au_hasard(tmp_path):
    """Tailles, ordres, répétitions et graines tirés : tout doit revenir, ou ce test nomme la campagne fautive."""
    tirage = random.Random(73)
    campagnes = []
    for _ in range(60):
        cascade = tirage.random() < 0.6
        pannes = tirage.choices(TOUTES, k=tirage.randint(1, 8)) if cascade else tirage.sample(TOUTES, 5)
        if not cascade:
            pannes = list({genre: (genre, variante) for genre, variante in pannes}.values())
        campagnes.append(
            ce.CampagneChaosCerbere(
                [ce.PanneSimulee(*panne) for panne in pannes],
                ce.CASCADE if cascade else ce.SIMULTANEE,
                tirage.randrange(2**60),
                tirage.choice((1, 2, 3, 7, 30, 64)),
            )
        )

    def jouer(campagne):
        return ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path).executer(campagne)

    with ThreadPoolExecutor(4) as fils:
        certificats = list(fils.map(jouer, campagnes))
    assert [c.campagne.vers_dict() for c in certificats if not _certifie(c)] == []
    assert list(tmp_path.iterdir()) == []


def test_meme_graine_meme_resultat(moteur):
    campagne = ce.CampagneChaosCerbere.complete(graine=11, deroulement=ce.CASCADE)
    a, b = (moteur.executer(campagne).corps() for _ in range(2))
    for corps in (a, b):
        corps.pop("rto_ms"), corps.pop("emis_le")
    assert a == b


@pytest.mark.parametrize("variante", ce.VARIANTES[ce.CORRUPTION_SQLITE])
@pytest.mark.parametrize("transactions", [1, 4, 33, 64])
def test_chaque_corruption_abime_vraiment_la_base(tmp_path, variante, transactions):
    """Sans dégât réel, une résurrection réussie ne prouverait rien."""
    service = ce._Service(ce.CampagneChaosCerbere([ce.CORRUPTION_SQLITE], transactions=transactions), "x", tmp_path)
    try:
        assert ce._lire_base(service.base) == (ce._etat(0, transactions), True)
        service.injecter(ce.PanneSimulee(ce.CORRUPTION_SQLITE, variante))
        try:
            assert ce._lire_base(service.base)[0] != ce._etat(0, transactions)
        except sqlite3.DatabaseError:
            pass
        assert service._lire_service() is None and service.base_refusee
        with pytest.raises(ce.ErreurCerbere, match="écritures suspendues"):
            service.transaction()
    finally:
        assert service.detruire()


def test_perte_du_processus_laisse_une_ecriture_partielle(tmp_path):
    service = ce._Service(ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS]), "x", tmp_path)
    try:
        service.injecter(ce.PanneSimulee(ce.PERTE_PROCESSUS, ce.ECRITURE_PARTIELLE))
        fiches, integre = ce._lire_base(service.base)
        assert integre and len(fiches) == 4 * ce.FICHES + ce.FICHES // 2  # base saine, mais en avance de deux fiches
        service.execution = ce.ressusciter(service.racine, service.cle)
        assert ce._lire_base(service.base) == (ce._etat(0, 4), True)
        ecartees = [chemin.name for chemin in (service.racine / ce.QUARANTAINE).iterdir()]
        assert ecartees == ["000-service.db"]  # rien n'est détruit
    finally:
        assert service.detruire()


ENFANT = """
import sys, time
from src import cerbere_chaos_resurrection as ce
service = ce._Service(ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS]), "x", sys.argv[1])
def attendre(*_):
    print(service.racine, service.cle.hex(), flush=True)
    time.sleep(60)
if sys.argv[2] == ce.ECRITURE_PARTIELLE:
    ce._ecrire_fiches(service.base, dict(list(ce._fiches(0, 5).items())[:2]))
    attendre()
service.execution._sonde = lambda _, moment: attendre() if moment == ce._MOMENTS[sys.argv[2]] else None
service.transaction()
"""


@pytest.mark.parametrize("moment", ce.VARIANTES[ce.PERTE_PROCESSUS])
def test_vrai_processus_tue_puis_releve_depuis_un_autre(tmp_path, moment):
    """Ici, rien n'est simulé : le système tue un processus Python qui tient ses fichiers et son verrou."""
    enfant = subprocess.Popen(
        [sys.executable, "-X", "utf8", "-c", ENFANT, str(tmp_path), moment],
        cwd=RACINE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        racine, _, cle = enfant.stdout.readline().strip().rpartition(" ")
    finally:
        enfant.kill()
        enfant.wait(10)
        enfant.stdout.close()
    execution = ce.ressusciter(racine, bytes.fromhex(cle))
    acquises = 4 + (moment in (ce.JALON_POSE, ce.JOURNAL_ECRIT))
    try:
        assert execution.index == acquises and execution.etat == ce._etat(0, acquises)
        assert ce._lire_base(Path(racine) / ce.BASE) == (ce._etat(0, acquises), True)
    finally:
        execution.fermer()


def test_un_processus_survivant_est_arrete_avant_la_reprise(tmp_path):
    """À froid : tant que l'ancien service tient le verrou, rien n'est relu ; et sa mémoire ne sert plus."""
    vues = []

    def procedure(racine, cle, sonde):
        vues.append(service_ferme(racine))
        return ce.ressusciter(racine, cle, sonde)

    def service_ferme(racine):
        verrou = tc._VerrouFichier(racine / ce.JALONS / ce.EXECUTION / tc.VERROU)
        libre = verrou.prendre()
        verrou.rendre()
        return libre

    moteur = ce.MoteurChaosResurrectionCerbere(CLE, procedure=procedure, parent=tmp_path)
    assert _certifie(moteur.executer(ce.CampagneChaosCerbere([ce.SATURATION_VRAM]))) and vues == [True]


# ---------------------------------------------------------------------------- résurrections falsifiées ou incomplètes
def _puis(geste):
    """Une procédure qui restaure bien, puis fait `geste` sur le bac avant de se dire finie."""

    def procedure(racine, cle, sonde):
        execution = ce.ressusciter(racine, cle, sonde)
        geste(racine)
        return execution

    return procedure


def _sql(requete):
    def geste(racine):
        with contextlib.closing(sqlite3.connect(racine / ce.BASE)) as base:
            base.execute(requete)
            base.commit()

    return geste


def _remettre_l_ancienne(racine):
    shutil.copy(next((racine / ce.QUARANTAINE).iterdir()), racine / ce.BASE)


def _liste_libre_fausse(racine):
    """Toutes les fiches se lisent encore, mais l'en-tête annonce une page libre qui n'existe pas."""
    contenu = bytearray((racine / ce.BASE).read_bytes())
    contenu[36:40] = (1).to_bytes(4, "big")
    (racine / ce.BASE).write_bytes(contenu)
    fiches, integre = ce._lire_base(racine / ce.BASE)
    assert fiches == ce._etat(0, 4) and not integre


FALSIFIEES = {
    "valeur changée": (_sql("UPDATE fiches SET valeur = valeur + 1 WHERE cle = 't002-f1'"),
                       {ce.ETAT_IDENTIQUE, ce.AUCUNE_CONTAMINATION, ce.RPO_NUL, ce.DISPONIBILITE_SOUVERAINE}),
    "fiche perdue": (_sql("DELETE FROM fiches WHERE cle = 't004-f3'"),
                     {ce.ETAT_IDENTIQUE, ce.AUCUNE_CONTAMINATION, ce.RPO_NUL, ce.DISPONIBILITE_SOUVERAINE}),
    "fiche en trop": (_sql("INSERT INTO fiches VALUES ('t999-f0', 1)"),
                      {ce.ETAT_IDENTIQUE, ce.AUCUNE_CONTAMINATION, ce.DISPONIBILITE_SOUVERAINE}),
    "ancienne base remise": (_remettre_l_ancienne,
                             {ce.ETAT_IDENTIQUE, ce.AUCUNE_CONTAMINATION, ce.DISPONIBILITE_SOUVERAINE}),
    "écriture résiduelle": (lambda racine: (racine / ce.BASE_NEUVE).write_bytes(b"SQLite"),
                            {ce.AUCUNE_CONTAMINATION}),
    "jalon provisoire": (lambda racine: (racine / ce.JALONS / ce.EXECUTION / "jalon-000009.json.tmp").touch(),
                         {ce.AUCUNE_CONTAMINATION}),
    "base non intègre": (_liste_libre_fausse, {ce.AUCUNE_CONTAMINATION, ce.DISPONIBILITE_SOUVERAINE}),
    "base effacée": (lambda racine: (racine / ce.BASE).unlink(),
                     {ce.ETAT_IDENTIQUE, ce.AUCUNE_CONTAMINATION, ce.RPO_NUL, ce.DISPONIBILITE_SOUVERAINE}),
}  # fmt: skip


@pytest.mark.parametrize("nom", FALSIFIEES)
def test_z3_refuse_une_resurrection_falsifiee(tmp_path, nom):
    geste, violations = FALSIFIEES[nom]
    moteur = ce.MoteurChaosResurrectionCerbere(CLE, procedure=_puis(geste), parent=tmp_path)
    certificat = moteur.executer(ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS]))
    assert certificat.statut == ce.RESURRECTION_REFUSEE_Z3
    assert set(certificat.violations) == violations
    assert all(certificat.theoremes[v] == ce.REFUTE for v in violations)
    assert ce.verifier_certificat(certificat.vers_json(), CLE)["statut"] == ce.RESURRECTION_REFUSEE_Z3


def _echouer(*_):
    raise OSError("disque absent")


@pytest.mark.parametrize("procedure", [_echouer, lambda *_: None, lambda *_: {"statut": "tout va bien"}])
def test_une_procedure_qui_ne_releve_rien_est_refusee(tmp_path, procedure):
    moteur = ce.MoteurChaosResurrectionCerbere(CLE, procedure=procedure, parent=tmp_path)
    certificat = moteur.executer(ce.CampagneChaosCerbere([{"genre": ce.CORRUPTION_SQLITE, "variante": "entete"}]))
    assert certificat.statut == ce.RESURRECTION_REFUSEE_Z3 and ce.ETAT_IDENTIQUE in certificat.violations
    assert certificat.rpo_transactions == 4 and "RESURRECTION_EN_ECHEC" in certificat.reflexes
    assert list(tmp_path.iterdir()) == []


def test_une_procedure_toujours_coupee_s_arrete(tmp_path):
    def procedure(*_):
        raise ce._ArretBrutal("encore")

    certificat = ce.MoteurChaosResurrectionCerbere(CLE, procedure=procedure, parent=tmp_path).executer()
    assert certificat.essais == ce.MAX_ESSAIS == 3 and certificat.statut == ce.RESURRECTION_REFUSEE_Z3


def test_resurrection_refuse_des_jalons_signes_d_une_autre_cle(tmp_path):
    service = ce._Service(ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS]), "x", tmp_path)
    try:
        service.injecter(ce.PanneSimulee(ce.PERTE_PROCESSUS))
        with pytest.raises(tc.ErreurTaureau, match="autre clé"):
            ce.ressusciter(service.racine, AUTRE_CLE)
        assert not service.base.exists()  # sans point de reprise authentique, aucune base n'est mise en service
    finally:
        assert service.detruire()


def test_une_base_neuve_abimee_n_est_jamais_mise_en_service(tmp_path):
    """Le disque ment entre l'écriture et la relecture : la bascule n'a pas lieu."""
    service = ce._Service(ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS]), "x", tmp_path)

    try:
        service.injecter(ce.PanneSimulee(ce.PERTE_PROCESSUS))
        with pytest.raises(ce.ErreurCerbere, match="ne contient pas l'état"):
            ce.ressusciter(service.racine, service.cle, lambda point: _mentir_sur_la_neuve(service.racine, point))
        assert not service.base.exists()
        service.execution = ce.ressusciter(service.racine, service.cle)  # relancée, elle aboutit
        assert ce._lire_base(service.base) == (ce._etat(0, 4), True)
    finally:
        assert service.detruire()


def _mentir_sur_la_neuve(racine, point):
    if point == "base_provisoire":
        with contextlib.closing(sqlite3.connect(racine / ce.BASE_NEUVE)) as base:
            base.execute("UPDATE fiches SET valeur = 0 WHERE cle = 't001-f0'")
            base.commit()


def test_le_service_refuse_une_base_non_integre_meme_lisible(tmp_path):
    service = ce._Service(ce.CampagneChaosCerbere([ce.CORRUPTION_SQLITE]), "x", tmp_path)
    try:
        assert service.servir(ce.AVANT).source == ce.SERVICE_SQLITE
        _liste_libre_fausse(service.racine)
        reponse = service.servir(ce.PENDANT)
        assert reponse.source == ce.RELAIS and reponse.exacte and service.base_refusee
    finally:
        assert service.detruire()


def test_un_effet_incertain_bloque_la_resurrection(tmp_path):
    """Une étape à effet unique partie sans jalon : le Taureau doute, Cerbère ne rouvre pas le service."""
    racine = ce._creer_bac(tmp_path)
    tc.creer_execution(ce.EXECUTION, [tc.Etape("virement", tc.UNIQUE)], dossier=racine / ce.JALONS, cle=CLE)
    with tc.ExecutionDurable(ce.EXECUTION, dossier=racine / ce.JALONS, cle=CLE) as execution:
        execution.departir("virement")
    with pytest.raises(ce.ErreurCerbere, match=tc.EFFET_INCERTAIN):
        ce.ressusciter(racine, CLE)
    assert not (racine / ce.BASE).exists()


def test_la_coupure_laisse_une_base_a_moitie_ecrite(tmp_path):
    ecartees = {}

    def fouiller(racine):
        ecartees.update({c.name: c.stat().st_size for c in (racine / ce.QUARANTAINE).iterdir()})

    moteur = ce.MoteurChaosResurrectionCerbere(CLE, procedure=_puis(fouiller), parent=tmp_path)
    campagne = ce.CampagneChaosCerbere([ce.PERTE_PROCESSUS], ce.CASCADE, graine=ce.POINTS.index("base_provisoire"))
    assert _certifie(moteur.executer(campagne))
    entiere = len(ce._image_base(ce._etat(campagne.graine, 4)))
    assert ecartees["001-service.db.neuf"] == entiere // 2


# -------------------------------------------------------------------------------------------------------- moniteur Z3
@pytest.fixture(scope="module")
def observation(tmp_path_factory):
    moteur = ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path_factory.mktemp("observation"))
    moteur.executer()
    return moteur.observation


def _reponse(vu, rang, **champs):
    reponses = list(vu.reponses)
    reponses[rang] = replace(reponses[rang], **champs)
    return replace(vu, reponses=tuple(reponses))


MENSONGES = {
    "hash divergent": (lambda v: replace(v, hash_restaure="0" * 64), ce.ETAT_IDENTIQUE),
    "un seul caractère du hash": (
        lambda v: replace(v, hash_restaure=v.hash_restaure[:-1] + ("0" if v.hash_restaure[-1] != "0" else "1")),
        ce.ETAT_IDENTIQUE,
    ),
    "base non intègre": (lambda v: replace(v, integre=False), ce.AUCUNE_CONTAMINATION),
    "résidu": (lambda v: replace(v, residus=("service.db.neuf",)), ce.AUCUNE_CONTAMINATION),
    "valeur": (lambda v: replace(v, relues=(*v.relues[:-1], (v.relues[-1][0], 0))), ce.AUCUNE_CONTAMINATION),
    "texte au lieu d'un nombre": (
        lambda v: replace(v, relues=(*v.relues[:-1], (v.relues[-1][0], str(v.relues[-1][1])))),
        ce.AUCUNE_CONTAMINATION,
    ),
    "fiche absente": (lambda v: replace(v, relues=v.relues[1:]), ce.AUCUNE_CONTAMINATION),
    "fiche en trop": (lambda v: replace(v, relues=(*v.relues, ("t005-f0", 1))), ce.AUCUNE_CONTAMINATION),
    "fiche en double": (lambda v: replace(v, relues=(*v.relues, v.relues[0])), ce.AUCUNE_CONTAMINATION),
    "transaction perdue": (lambda v: replace(v, restaurees=v.restaurees - 1), ce.RPO_NUL),
    "réponse fausse": (lambda v: _reponse(v, 1, exacte=False), ce.DISPONIBILITE_SOUVERAINE),
    "carte absente et pourtant utilisée": (lambda v: _reponse(v, 1, moteur=ce.VULKAN), ce.DISPONIBILITE_SOUVERAINE),
    "réseau coupé et pourtant joint": (lambda v: _reponse(v, 2, reseau=ce.EN_LIGNE), ce.DISPONIBILITE_SOUVERAINE),
    "base morte et pourtant lue": (lambda v: _reponse(v, 1, source=ce.SERVICE_SQLITE), ce.DISPONIBILITE_SOUVERAINE),
    "relais après la reprise": (lambda v: _reponse(v, 2, source=ce.RELAIS), ce.DISPONIBILITE_SOUVERAINE),
    "aucune réponse pendant": (lambda v: replace(v, reponses=v.reponses[::2]), ce.DISPONIBILITE_SOUVERAINE),
    "aucune réponse après": (lambda v: replace(v, reponses=v.reponses[:2]), ce.DISPONIBILITE_SOUVERAINE),
    "écritures non reprises": (lambda v: replace(v, ecriture_reprise=False), ce.DISPONIBILITE_SOUVERAINE),
    "fuite": (lambda v: replace(v, fuites=1), ce.AUCUNE_FUITE),
    "rien n'a été relu": (lambda v: replace(v, sorties_scannees=0), ce.AUCUNE_FUITE),
}


@pytest.mark.parametrize("nom", MENSONGES)
def test_z3_nomme_l_invariant_viole(observation, nom):
    mensonge, invariant = MENSONGES[nom]
    preuve = ce.MoniteurInvariantsZ3().certifier(mensonge(observation))
    assert preuve.violations == (invariant,) and preuve.theoremes[invariant] == ce.REFUTE and not preuve.certifiee


def test_observation_honnete_prouvee(observation):
    preuve = ce.MoniteurInvariantsZ3().certifier(observation)
    assert preuve.certifiee and tuple(preuve.theoremes) == ce.INVARIANTS and preuve.solveur.startswith("z3 ")


def test_desaccord_entre_python_et_z3_refuse(observation, monkeypatch):
    monkeypatch.setattr(ce.he, "_evaluer", lambda formule, faits: False)
    preuve = ce.MoniteurInvariantsZ3().certifier(observation)
    assert set(preuve.theoremes.values()) == {ce.DIVERGENCE} and preuve.violations == ce.INVARIANTS


def test_z3_qui_ne_conclut_pas_refuse(observation, monkeypatch):
    moteur = ce.he._moteur()
    monkeypatch.setattr(moteur.solveur, "check", lambda *_: moteur.z3.unknown)
    assert set(ce.MoniteurInvariantsZ3().certifier(observation).theoremes.values()) == {ce.INDECIS}


def test_des_faits_impossibles_ne_prouvent_rien(observation, monkeypatch):
    """D'une contradiction, tout se déduit : un solveur déjà contradictoire « prouverait » les cinq invariants."""
    moteur = ce.he._Moteur()
    moteur.solveur.add(moteur.z3.BoolVal(False, moteur.ctx))
    monkeypatch.setattr(ce.he, "_moteur", lambda: moteur)
    assert set(ce.MoniteurInvariantsZ3().certifier(observation).theoremes.values()) == {ce.INDECIS}


def test_protocole_prouve_pour_toute_combinaison_de_pannes():
    rendu = ce.MoniteurInvariantsZ3().prouver_protocole()
    assert rendu["statut"] == ce.PROTOCOLE_CERTIFIE_Z3 and set(rendu["theoremes"].values()) == {ce.PROUVE}


@pytest.mark.parametrize("garde", ce.GARDES)
def test_chaque_regle_du_protocole_est_necessaire(garde):
    rendu = ce.MoniteurInvariantsZ3().prouver_protocole(garde)
    assert rendu["statut"] == ce.PROTOCOLE_REFUTE_Z3 and rendu["regles_retirees"] == [garde]
    assert all(rendu["theoremes"][nom] == ce.REFUTE for nom in rendu["refutes"])


def test_regle_inconnue_refusee():
    with pytest.raises(ce.ErreurCerbere, match="règle inconnue : CHANCE"):
        ce.MoniteurInvariantsZ3().prouver_protocole(["CHANCE"])


def test_protocole_non_prouve_interdit_la_certification(tmp_path):
    class Affaibli(ce.MoniteurInvariantsZ3):
        def prouver_protocole(self, sans=()):
            return super().prouver_protocole(["QUARANTAINE"])

    certificat = ce.MoteurChaosResurrectionCerbere(CLE, moniteur=Affaibli(), parent=tmp_path).executer()
    assert not certificat.violations and certificat.statut == ce.RESURRECTION_REFUSEE_Z3
    assert ce.verifier_certificat(certificat.vers_dict(), CLE)["statut"] == ce.RESURRECTION_REFUSEE_Z3


# ----------------------------------------------------------------------------------------------- isolement et secrets
def _photo(dossier: Path) -> dict:
    return {str(c): (c.stat().st_size, c.stat().st_mtime_ns) for c in sorted(dossier.rglob("*"))}


def test_les_fichiers_reels_ne_bougent_pas(tmp_path, monkeypatch):
    production, bacs = tmp_path / "production", tmp_path / "bacs"
    bacs.mkdir()
    tc.executer_durable("service", [tc.Etape("a", tc.AUCUN, lambda etat, _: {"a": 1})], dossier=production, cle=CLE)
    (production / ce.BASE).write_bytes(ce._image_base({"a": 1}))
    monkeypatch.setenv(tc.VARIABLE_DOSSIER, str(production))
    monkeypatch.chdir(production)
    avant = _photo(production)
    for deroulement in ce.DEROULEMENTS:
        campagne = ce.CampagneChaosCerbere.complete(deroulement=deroulement)
        assert _certifie(ce.MoteurChaosResurrectionCerbere(CLE, parent=bacs).executer(campagne))
    assert _photo(production) == avant and list(bacs.iterdir()) == []


def test_ressusciter_refuse_un_dossier_ordinaire(tmp_path):
    (tmp_path / ce.BASE).write_bytes(b"une vraie base")
    for dossier in (tmp_path, RACINE, tmp_path / "absent"):
        with pytest.raises(ce.ErreurCerbere, match="pas un bac à sable"):
            ce.ressusciter(dossier, CLE)
    assert (tmp_path / ce.BASE).read_bytes() == b"une vraie base"


def test_aucun_bac_dans_le_depot():
    avant = set(RACINE.iterdir())
    with pytest.raises(ce.ErreurCerbere, match="hors du dépôt"):
        ce.MoteurChaosResurrectionCerbere(CLE, parent=RACINE).executer()
    assert set(RACINE.iterdir()) == avant


def test_le_bac_est_detruit_meme_si_la_campagne_casse(tmp_path, monkeypatch):
    monkeypatch.setattr(ce._Service, "servir", lambda *_: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path).executer()
    assert list(tmp_path.iterdir()) == []


def test_le_secret_n_est_ni_dans_les_sorties_ni_sur_le_disque(tmp_path):
    vus = []

    def fouiller(racine):
        formes = [forme.encode() for forme in ce._formes(moteur._canari)]
        fichiers = [c for c in racine.rglob("*") if c.is_file() and c.name != "verrou"]
        vus.append((len(fichiers), [c.name for c in fichiers if any(f in c.read_bytes() for f in formes)]))

    moteur = ce.MoteurChaosResurrectionCerbere(CLE, procedure=_puis(fouiller), parent=tmp_path)
    certificat = moteur.executer()
    assert _certifie(certificat) and vus[0][0] >= 8 and vus[0][1] == []
    sorties = "\n".join([*moteur.journal, certificat.vers_json()])
    assert moteur._canari not in sorties and ce.CAVIARDE in sorties  # il était bien dans les messages d'origine


def test_sans_caviardage_la_campagne_est_refusee(tmp_path, monkeypatch):
    monkeypatch.setattr(ce, "_caviarder", lambda texte, canari: texte)
    certificat = ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path).executer(
        ce.CampagneChaosCerbere([ce.COUPURE_RESEAU])
    )
    assert certificat.violations == (ce.AUCUNE_FUITE,) and certificat.statut == ce.RESURRECTION_REFUSEE_Z3


@pytest.mark.parametrize("rang", range(7))
def test_chaque_forme_du_secret_est_vue_et_caviardee(rang):
    moteur = ce.MoteurChaosResurrectionCerbere(CLE)
    sortie = f"trace : {ce._formes(moteur._canari)[rang]} fin"
    assert moteur._fuites([sortie]) == 1
    assert moteur._fuites([ce._caviarder(sortie, moteur._canari)]) == 0
    assert moteur._fuites(["trace sans rien"]) == 0


def test_un_autre_secret_reconnu_est_vu_et_caviarde():
    moteur, autre = ce.MoteurChaosResurrectionCerbere(CLE), "ghp_" + "a1B2" * 9
    assert moteur._fuites([f"jeton {autre}"]) == 1
    assert autre not in ce._caviarder(f"jeton {autre}", moteur._canari)


def test_un_certificat_qui_porterait_le_secret_n_est_pas_emis(tmp_path):
    class Bavard(ce.MoniteurInvariantsZ3):
        def certifier(self, observation):
            return replace(super().certifier(observation), solveur=f"z3 {moteur._canari}")

    moteur = ce.MoteurChaosResurrectionCerbere(CLE, moniteur=Bavard(), parent=tmp_path)
    with pytest.raises(ce.ErreurCerbere, match="n'est pas émis"):
        moteur.executer()


# -------------------------------------------------------------------------------------------------- certificat, sceau
@pytest.fixture(scope="module")
def certificat(tmp_path_factory):
    return ce.MoteurChaosResurrectionCerbere(CLE, parent=tmp_path_factory.mktemp("certificat")).executer()


def _resigner(donnees: dict, cle: bytes = CLE) -> dict:
    corps = {nom: valeur for nom, valeur in donnees.items() if nom not in ("empreinte", "signature")}
    texte = tc._canonique(corps)
    return {**corps, "empreinte": tc._sha256(texte), "signature": ce._signer(cle, texte)}


def test_certificat_authentique(certificat):
    for forme in (certificat.vers_dict(), certificat.vers_json(), certificat.vers_json().encode()):
        rendu = ce.verifier_certificat(forme, CLE, campagne=certificat.campagne.identifiant)
        assert rendu["valide"] and rendu["verdict"] == ce.CERTIFICAT_VALIDE and rendu["rpo_transactions"] == 0
        assert rendu["statut"] == ce.RESURRECTION_CERTIFIEE_Z3 and rendu["rto_ms"] == certificat.rto_ms
    with pytest.raises(FrozenInstanceError):
        certificat.rto_ms = 0.1


def test_signature_hmac_recalculee_a_la_main(certificat):
    import hashlib
    import hmac

    donnees = certificat.vers_dict()
    empreinte, signature = donnees.pop("empreinte"), donnees.pop("signature")
    texte = json.dumps(donnees, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert empreinte == hashlib.sha256(texte.encode()).hexdigest()
    assert signature == hmac.new(CLE, f"{ce.SCHEMA}\n{texte}".encode(), hashlib.sha256).hexdigest()


def test_chaque_champ_altere_est_vu(certificat):
    donnees = certificat.vers_dict()
    for nom, valeur in donnees.items():
        faux = {**donnees, nom: valeur + 1 if isinstance(valeur, (int, float)) else "autre"}
        assert not ce.verifier_certificat(faux, CLE)["valide"], nom
        sans = {cle: v for cle, v in donnees.items() if cle != nom}
        assert not ce.verifier_certificat(sans, CLE)["valide"], nom


@pytest.mark.parametrize(
    ("fausser", "cle", "motif"),
    [
        (lambda d: {**d, "rto_ms": 0.001}, CLE, ce.EMPREINTE_DIFFERENTE),
        (lambda d: _resigner({**d, "rto_ms": 0.001}, AUTRE_CLE), CLE, ce.SCEAU_INVALIDE),
        (lambda d: d, AUTRE_CLE, ce.SCEAU_INVALIDE),
        (lambda d: _resigner({**d, "hash_restaure": "0" * 64}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "rpo_transactions": 1}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "statut": ce.RESURRECTION_REFUSEE_Z3}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "protocole": ce.PROTOCOLE_REFUTE_Z3}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "theoremes": dict.fromkeys(ce.INVARIANTS, ce.REFUTE)}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "campagne": {**d["campagne"], "graine": 5}}), CLE, ce.STATUT_INCOHERENT),
        (lambda d: _resigner({**d, "schema": "autre/1"}), CLE, ce.FORMAT_INVALIDE),
        (lambda d: {**d, "signature": None}, CLE, ce.FORMAT_INVALIDE),
        (lambda d: [d], CLE, ce.FORMAT_INVALIDE),
        (lambda d: "{", CLE, ce.FORMAT_INVALIDE),
        (lambda d: {}, CLE, ce.FORMAT_INVALIDE),
    ],
)
def test_certificat_falsifie_rejete(certificat, fausser, cle, motif):
    rendu = ce.verifier_certificat(fausser(certificat.vers_dict()), cle)
    assert rendu == {"valide": False, "verdict": ce.CERTIFICAT_REJETE, "motif": motif}


def test_certificat_d_une_campagne_plus_facile_rejete(certificat):
    facile = ce.CampagneChaosCerbere([ce.SATURATION_VRAM]).identifiant
    assert ce.verifier_certificat(certificat.vers_dict(), CLE, campagne=facile)["motif"] == ce.CAMPAGNE_DIFFERENTE


@pytest.mark.parametrize("cle", [b"court", "texte" * 10, None])
def test_cle_trop_faible_refusee(cle):
    with pytest.raises(ce.ErreurCerbere, match="clé attendue"):
        ce.MoteurChaosResurrectionCerbere(cle)


# ------------------------------------------------------------------------------------------------------------ latence
def test_rto_p50_sous_25_ms():
    banc = ce.executer_banc_cerbere(iterations=20)
    assert banc["certifiees"] == 40 and banc["conforme"]
    for deroulement in ce.DEROULEMENTS:
        assert 0 < banc[deroulement]["rto"]["p50_ms"] < ce.BUDGET_RTO_MS == 25.0
        assert banc[deroulement]["rto"]["p50_ms"] < banc[deroulement]["campagne"]["p50_ms"]


# ------------------------------------------------------------------------------------------------ outil MCP, commande
@pytest.fixture
def usine(monkeypatch):
    from src import mcp_usine_gnj

    monkeypatch.setenv(ce.VARIABLE_CLE, CLE.hex())
    return mcp_usine_gnj


def _appeler(usine, **arguments) -> dict:
    texte = asyncio.run(usine.serveur.call_tool("eprouver_chaos_cerbere", arguments)).content[0].text
    rendu = json.loads(texte)
    assert texte == json.dumps(rendu, ensure_ascii=False, sort_keys=True, separators=(",", ":"))  # compact
    return rendu


def test_mcp_expose_l_outil(usine):
    outils = {o.name: o for o in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 45
    assert usine.OUTILS[-12] == "eprouver_chaos_cerbere"
    assert ce.VERSION == "1.62" and usine.VERSION == "1.73" and "v1.73" in usine.serveur.instructions
    assert "45 outils" in usine.__doc__ and "eprouver_chaos_cerbere" in usine.__doc__
    assert "eprouver_chaos_cerbere" in usine.serveur.instructions
    assert "eprouver_chaos_cerbere" not in usine.OPERATIONS_STYMPHALE  # il écrit : jamais dans un lot de lectures
    description = outils["eprouver_chaos_cerbere"].description
    variantes = [variante for formes in ce.VARIANTES.values() for variante in formes]
    for mot in (*ce.MODES, *ce.GENRES, *variantes, *ce.DEROULEMENTS, *ce.INVARIANTS, ce.RESURRECTION_CERTIFIEE_Z3,
                ce.RESURRECTION_REFUSEE_Z3, ce.CERTIFICAT_VALIDE, ce.CERTIFICAT_REJETE, ce.VARIABLE_CLE,
                ce.VARIABLE_CLE_CHEMIN, "doublures"):  # fmt: skip
        assert mot in description


def test_mcp_complet_puis_verifier(usine):
    rendu = _appeler(usine)
    certificat = rendu["certificat"]
    assert rendu["statut"] == ce.RESURRECTION_CERTIFIEE_Z3 and certificat["rpo_transactions"] == 0
    assert [p["genre"] for p in certificat["campagne"]["pannes"]] == list(ce.GENRES)
    assert _appeler(usine, mode="verifier", contenu_json=certificat)["verdict"] == ce.CERTIFICAT_VALIDE
    lie = {"certificat": certificat, "campagne_sha256": "0" * 64}
    assert _appeler(usine, mode="verifier", contenu_json=json.dumps(lie))["motif"] == ce.CAMPAGNE_DIFFERENTE
    faux = {**certificat, "rto_ms": 0.0}
    assert _appeler(usine, mode="verifier", contenu_json=faux)["motif"] == ce.EMPREINTE_DIFFERENTE


@pytest.mark.parametrize("en_texte", [False, True])
def test_mcp_cible(usine, en_texte):
    contenu = {"pannes": [ce.COUPURE_RESEAU, {"genre": ce.CORRUPTION_SQLITE, "variante": "valeur"}],
               "deroulement": ce.CASCADE, "graine": 7, "transactions": 2}  # fmt: skip
    rendu = _appeler(usine, mode="cible", contenu_json=json.dumps(contenu) if en_texte else contenu)
    assert rendu["statut"] == ce.RESURRECTION_CERTIFIEE_Z3 and rendu["certificat"]["transactions_acquises"] == 2
    liste = _appeler(usine, mode="cible", contenu_json=[ce.SATURATION_VRAM])
    assert liste["certificat"]["campagne"]["pannes"] == [ce.PanneSimulee(ce.SATURATION_VRAM).vers_dict()]


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"mode": "detruire"}, "mode inconnu"),
        ({"mode": "cible"}, "`pannes` attendu"),
        ({"mode": "cible", "contenu_json": []}, "de 1 à"),
        ({"contenu_json": {"pannes": [ce.COUPURE_RESEAU]}}, "champ inconnu pannes"),
        ({"contenu_json": {"dossier": "C:/production"}}, "champ inconnu dossier"),
        ({"contenu_json": "{"}, "JSON illisible"),
        ({"contenu_json": {"graine": "7"}}, "graine"),
    ],
)
def test_mcp_refus_d_usage(usine, arguments, message):
    with pytest.raises(usine.ToolError, match=message):
        _appeler(usine, **arguments)


def test_mcp_verifier_ne_cree_pas_de_cle(usine, monkeypatch, tmp_path):
    chemin = tmp_path / "cles" / "cerbere.cle"
    monkeypatch.delenv(ce.VARIABLE_CLE)
    monkeypatch.setenv(ce.VARIABLE_CLE_CHEMIN, str(chemin))
    with pytest.raises(usine.ToolError, match="clé de signature absente"):
        _appeler(usine, mode="verifier", contenu_json={})
    assert not chemin.exists()
    certificat = _appeler(usine)["certificat"]
    assert len(bytes.fromhex(chemin.read_text(encoding="ascii"))) == ce.TAILLE_CLE
    assert _appeler(usine, mode="verifier", contenu_json=certificat)["valide"]
    chemin.write_text("pas de l'hexa", encoding="ascii")
    with pytest.raises(usine.ToolError, match="hexadécimal attendu"):
        _appeler(usine)


def test_commande(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(ce.VARIABLE_CLE, CLE.hex())
    assert ce.main(["--complet"]) == 0
    fichier = tmp_path / "certificat.json"
    fichier.write_text(json.dumps(json.loads(capsys.readouterr().out)["certificat"]), encoding="utf-8")
    assert ce.main(["--verifier", str(fichier)]) == 0
    fichier.write_text(json.dumps([ce.CORRUPTION_SQLITE]), encoding="utf-8")
    assert ce.main(["--cible", str(fichier)]) == 0 and ce.main(["--protocole"]) == 0
    capsys.readouterr()
    assert ce.main(["--cible", str(tmp_path / "absent.json")]) == 2 and "refus" in capsys.readouterr().err


# ------------------------------------------------------------------------------- étape de démarrage de la fumée en CI
FAUX_DOCKER = """#!/bin/bash
# Faux `docker` : up échoue tant que `refus` ou `panne` est là ; inspect rend la raison d'un lancement refusé.
echo "$*" >> appels
case "$*" in
  *" up "*) if [ -e panne ]; then exit 1; fi; if [ -e refus ]; then mv refus raison; exit 1; fi ;;
  *" ps -aq"*) echo abc ;;
  inspect*) if [ -e raison ]; then echo "/rag-prod-caddy-1 : bridge port not forwarding after 200ms"; else echo; fi ;;
esac
"""


def _bash() -> str | None:
    git = Path(os.environ.get("PROGRAMFILES", "")) / "Git" / "bin" / "bash.exe"
    return str(git) if git.is_file() else shutil.which("bash") if os.name != "nt" else None


@pytest.mark.skipif(_bash() is None, reason="bash absent")
@pytest.mark.parametrize(("etat", "sortie", "essais"), [("sain", 0, 1), ("refus", 0, 2), ("panne", 1, 1)])
def test_ci_ne_releve_que_les_lancements_refuses_par_docker(tmp_path, etat, sortie, essais):
    """moby#49661 : Docker 28.0.x refuse parfois un lancement. Le job réessaie alors une fois, et dit pourquoi ; une
    panne de la pile elle-même reste rouge du premier coup."""
    etapes = yaml.safe_load((RACINE / ".github/workflows/ci-ia.yml").read_text(encoding="utf-8"))["jobs"]
    etape = next(e for e in etapes["docker-fumee"]["steps"] if e.get("name", "").startswith("Démarrage"))
    (tmp_path / "etape.sh").write_text(etape["run"], encoding="utf-8", newline="\n")
    (tmp_path / "docker").write_text(FAUX_DOCKER, encoding="utf-8", newline="\n")
    (tmp_path / "docker").chmod(0o755)
    (tmp_path / etat).touch()
    lancement = 'export PATH="$PWD:$PATH"; bash -e etape.sh'
    commande = [_bash(), "-c", lancement]
    rendu = subprocess.run(commande, cwd=tmp_path, capture_output=True, encoding="utf-8", timeout=60, check=False)
    assert rendu.returncode == sortie, rendu.stderr
    assert (tmp_path / "appels").read_text(encoding="utf-8").count(" up ") == essais
    assert ("::warning" in rendu.stdout and "bridge port not forwarding" in rendu.stdout) == (etat == "refus")


def test_ci_publie_la_raison_donnee_par_docker():
    texte = (RACINE / ".github/workflows/ci-ia.yml").read_text(encoding="utf-8")
    assert "erreur={{.State.Error}}" in texte
