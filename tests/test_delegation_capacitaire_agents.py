"""Délégation capacitaire atténuée (v1.74, étape 85) : caveats, atténuation, preuve Z3 contre une énumération, rejeu,
falsification, plafonds partagés, révocation en cascade, latences."""
import concurrent.futures
import dataclasses
import itertools
import json
import os
import random
import subprocess
import sys
from fractions import Fraction

import pytest

from src import delegation_capacitaire_agents as dl

z3 = pytest.importorskip("z3")
FACTEUR = float(os.environ.get("FACTEUR_LATENCE", "1"))
SEL, T1 = "a" * 32, {"chemin": "rapports/2026/t1.md"}
BASE = {"agent": "agent", "outils": ["o1", "o2"], "actions": ["lire", "ecrire"], "chemins": ["x", "y"], "budget": 100,
        "appels": 10, "expire_ms": 1_000, "delegations": 3, "sel": SEL}
LARGES = {"outils": ("o1", "o9"), "actions": ("lire", "supprimer"), "chemins": ("x", "z"), "budget": 101,
          "appels": 11, "expire_ms": 1_001, "delegations": 3}


class Horloge:
    """Heure en millisecondes exactes : `Fraction` évite tout arrondi aux bornes."""

    def __init__(self, ms=1_000_000):
        self.ms = ms

    def __call__(self):
        return Fraction(self.ms, 1000)


def caveat(**champs):
    return dl.CaveatRestricteur(**{**BASE, **champs})


def enfant(**champs):
    return caveat(**{"budget": 50, "delegations": 2, **champs})


def permis(droits, outil, action, chemin, cout, deja, instant):
    """Oracle écrit sans le module : un appel tient-il dans ces droits ?"""
    zones = [() if z == "." else tuple(z.split("/")) for z in droits.chemins]
    return (outil in droits.outils and action in droits.actions and any(chemin[:len(z)] == z for z in zones)
            and cout <= droits.budget and deja < droits.appels and instant < droits.expire_ms)


@pytest.fixture
def heure():
    return Horloge()


@pytest.fixture
def systeme(heure):
    return dl.exemple_chaine(heure)


def lire(jeton, heure, arguments=None, outil="lire_fichier"):
    return jeton.signer(outil, T1 if arguments is None else arguments, heure)


def motif(autorite, appel, cout=0):
    return autorite.verifier(appel, cout=cout).motif


# ------------------------------------------------------------------------------------------------- caveats et jetons
def test_caveat_sous_forme_unique():
    c = caveat(outils=["b", "a", "b"], chemins=["x/y", "x", "./x/z/", "w"])
    assert (c.outils, c.chemins) == (("a", "b"), ("w", "x"))
    assert caveat(chemins=["x", "."]).chemins == (".",)
    assert c.octets() == caveat(outils=["a", "b"], chemins=["w", "x"]).octets()


def test_caveat_refuse_les_valeurs_hors_norme():
    mauvais = {"agent": ["", "a b", "x" * 65, None, "a\n"],
               "outils": [[], "lire", ["a;b"], [1], ["o"] * 65],
               "actions": [["tout"], []], "budget": [-1, 1.5, True, 10**16], "appels": [0, True],
               "expire_ms": [0, "9"], "delegations": [-1, 16], "sel": ["A" * 32, "a" * 31]}
    for nom, valeurs in mauvais.items():
        for valeur in valeurs:
            with pytest.raises(dl.ErreurDelegation):
                caveat(**{nom: valeur})
    with pytest.raises(dl.ErreurDelegation) as refus:
        dl._motif("valeur; hostile", dl._RE_NOM, "outil")
    assert "outil" in str(refus.value) and "hostile" not in str(refus.value)  # un journal ne la recopie pas


def test_dossiers_ambigus_refuses():
    for chemin in ("/etc", "../x", "x/../y", "C:/x", "~", "x%2f..", "x\x00", "x/*", "nul", "x.", 3, None,
                   "x" * 2_000):
        with pytest.raises(dl.ErreurDelegation):
            caveat(chemins=[chemin])


def test_jeton_exporte_puis_importe(systeme, heure):
    autorite, _, _, b = systeme
    relu = dl.JetonCapacitaire.importer(b.exporter())
    assert relu == b and relu.identifiant == b.identifiant
    assert motif(autorite, lire(relu, heure)) == dl.AUTORISE


def test_la_signature_ne_sort_ni_dans_l_affichage_ni_dans_l_appel(systeme, heure):
    b = systeme[3]
    visibles = repr(b) + str(b) + lire(b, heure).vers_json() + b.identifiant
    assert b.signature.hex() not in visibles and repr(b.signature) not in visibles
    domaines = (b"caveat", b"appel", b"identifiant")  # un même message, trois usages, trois sceaux
    assert len({dl._mac(b.signature, domaine, b"message") for domaine in domaines}) == 3


def test_json_lu_strictement(systeme, heure):
    b = systeme[3]
    objet = json.loads(b.exporter())
    for faux in ({**objet, "en_trop": 1}, {**objet, "schema": "autre"}, {**objet, "signature": "zz"},
                 {**objet, "caveats": []}, {**objet, "caveats": objet["caveats"] * 9}):
        with pytest.raises(dl.ErreurDelegation):
            dl.JetonCapacitaire.importer(json.dumps(faux))
    texte = lire(b, heure).vers_json()
    for faux in ("[]", "{", texte.replace(dl.SCHEMA, "autre"),
                 texte.replace('"nonce"', '"outil"'), texte[:-1] + ',"sceau":"' + "0" * 64 + '"}', 3):
        with pytest.raises(dl.ErreurDelegation):
            dl.AppelCapacitaire.depuis_json(faux)


# ------------------------------------------------------------------------------------------------------- atténuation
def test_les_droits_non_precises_sont_herites(systeme, heure):
    _, racine, *_ = systeme
    a = dl.attenuer_jeton(racine, "a", budget=7, horloge=heure).droits
    attendus = {**racine.droits.vers_dict(), "agent": "a", "budget": 7, "delegations": 2, "sel": a.sel}
    assert a.vers_dict() == attendus and a.sel != racine.droits.sel


def test_toute_escalade_est_refusee_et_signalee(systeme, heure, caplog):
    a = systeme[2]
    demandes = {"outils": ["lire_fichier", "supprimer_fichier"], "actions": ["lire", "supprimer"],
                "chemins": ["rapports", "clients"], "budget": 1_000_001, "appels": 1_000_001, "ttl_s": 601,
                "delegations": 2}
    for nom, valeur in demandes.items():
        with pytest.raises(dl.EscaladePrivileges) as refus:
            dl.attenuer_jeton(a, "pirate", horloge=heure, **{"budget": 1, nom: valeur})
        assert refus.value.dimensions == ("expire_ms" if nom == "ttl_s" else nom,)
        assert refus.value.alerte == dl.AlerteSecurite(dl.ESCALADE, "pirate", refus.value.alerte.detail, heure.ms)
    assert sum("ESCALADE_PRIVILEGES" in ligne for ligne in caplog.messages) == len(demandes)


def test_les_bornes_egales_au_parent_sont_admises(systeme, heure):
    a = systeme[2]
    egal = dl.attenuer_jeton(a, "c", budget=1_000_000, appels=1_000_000, ttl_s=600, delegations=1, actions=["lire"],
                             horloge=heure)
    assert egal.droits.expire_ms == a.droits.expire_ms and egal.droits.delegations == 1


def test_attenuation_nulle_refusee(systeme, heure):
    for demande in ({}, {"delegations": 0}, {"chemins": ["rapports", "rapports/2026"]}):
        with pytest.raises(dl.ErreurDelegation, match="nulle"):
            dl.attenuer_jeton(systeme[2], "clone", horloge=heure, **demande)


def test_parent_expire_ou_duree_invalide(systeme, heure):
    b = systeme[3]
    for ttl in (0, -1, True, "60", float("nan"), 90_000):
        with pytest.raises(dl.ErreurDelegation, match="ttl_s"):
            dl.attenuer_jeton(b, "c", ttl_s=ttl, horloge=heure)
    heure.ms = b.droits.expire_ms
    with pytest.raises(dl.ErreurDelegation, match="expiré"):
        dl.attenuer_jeton(b, "c", budget=1, horloge=heure)


def test_la_profondeur_de_delegation_s_epuise(systeme, heure):
    c = dl.attenuer_jeton(systeme[3], "c", budget=1, horloge=heure)
    assert c.droits.delegations == 0
    with pytest.raises(dl.EscaladePrivileges) as refus:
        dl.attenuer_jeton(c, "d", budget=0, horloge=heure)
    assert refus.value.dimensions == ("delegations",)


# --------------------------------------------------------------------------------------------------------- preuve Z3
def test_chaine_a_trois_maillons_prouvee(systeme):
    preuve = dl.verifier_chaine_delegation_z3(systeme[3])
    assert preuve.certifiee and preuve.enonces == dict.fromkeys(dl.ENONCES_CHAINE + dl.ENONCES_PROTOCOLE, dl.PROUVE)
    assert (preuve.maillon, preuve.dimensions, preuve.contre_exemple) == (None, (), None)


def test_chaque_temoin_est_un_appel_perdu(systeme):
    jeton = systeme[3]
    temoins = dl.verifier_chaine_delegation_z3(jeton).temoins
    assert len(temoins) == 2
    for (parent, suivant), t in zip(itertools.pairwise(jeton.caveats), temoins, strict=True):
        chemin = () if t["chemin"] == "." else tuple(t["chemin"].split("/"))
        appel = (t["outil"], t["action"], chemin, t["depense"], t["appels_deja_faits"], t["instant_ms"])
        assert permis(parent, *appel) and not permis(suivant, *appel)


def test_chaque_dimension_elargie_a_son_contre_exemple():
    for nom, valeur in LARGES.items():
        parent, faux = caveat(), enfant(**{nom: valeur})
        preuve = dl.verifier_chaine_delegation_z3([parent, faux])
        assert (preuve.statut, preuve.enonces[dl.INCLUS]) == (dl.CHAINE_REFUTEE, dl.REFUTE), nom
        assert (preuve.maillon, preuve.dimensions) == (1, (nom,))
        if nom != "delegations":
            t = preuve.contre_exemple
            chemin = () if t["chemin"] == "." else tuple(t["chemin"].split("/"))
            appel = (t["outil"], t["action"], chemin, t["depense"], t["appels_deja_faits"], t["instant_ms"])
            assert permis(faux, *appel) and not permis(parent, *appel), nom


def test_z3_d_accord_avec_une_enumeration_complete():
    """200 paires tirées au hasard, 3 240 appels chacune ; l'oracle ne partage aucun code avec le module."""
    hasard = random.Random(85)
    chemins = [c for n in range(4) for c in itertools.product("xy", repeat=n)]
    appels = list(itertools.product(("o1", "o2", "o3"), ("lire", "ecrire"), chemins, range(3), range(3), range(4)))
    zones = [".", "x", "y", "x/x", "x/y", "y/x"]

    def tirer(delegations):
        return caveat(outils=hasard.sample(["o1", "o2", "o3"], hasard.randint(1, 3)), budget=hasard.randint(0, 2),
                      actions=hasard.sample(["lire", "ecrire"], hasard.randint(1, 2)), appels=hasard.randint(1, 3),
                      chemins=hasard.sample(zones, hasard.randint(1, 3)), expire_ms=hasard.randint(1, 4),
                      delegations=delegations)

    vus = set()
    for i in range(200):
        parent, suivant = tirer(2), tirer(1)
        if i % 2:  # une paire sur deux part du parent, sinon presque aucune ne serait incluse
            suivant = dataclasses.replace(parent, delegations=1, **{n: getattr(suivant, n) for n in hasard.sample(
                ["outils", "actions", "chemins", "budget", "appels", "expire_ms"], hasard.randint(0, 2))})
        du_parent, du_suivant = ({a for a in appels if permis(d, *a)} for d in (parent, suivant))
        preuve = dl.verifier_chaine_delegation_z3([parent, suivant])
        inclus, strict = du_suivant <= du_parent, bool(du_parent - du_suivant)
        assert preuve.statut != dl.DIVERGENCE
        assert (preuve.enonces[dl.INCLUS] == dl.PROUVE, preuve.enonces[dl.STRICTE] == dl.PROUVE) == (inclus, strict)
        vus.add((inclus, strict))
    assert vus == set(itertools.product((True, False), repeat=2))  # les quatre issues sont exercées


def test_chaine_de_longueur_maximale():
    chaine = [caveat(budget=100 - i, delegations=15 - i) for i in range(dl.MAX_CHAINE)]
    assert dl.verifier_chaine_delegation_z3(chaine).certifiee
    chaine[9] = caveat(budget=93, delegations=6)
    preuve = dl.verifier_chaine_delegation_z3(chaine)
    assert (preuve.maillon, preuve.dimensions) == (9, ("budget",))
    for longueur in (0, 17):
        with pytest.raises(dl.ErreurDelegation):
            dl.verifier_chaine_delegation_z3([caveat()] * longueur)


def test_elargissement_rattrape_plus_bas_quand_meme_refuse():
    """Racine et feuille sont en règle ; le maillon du milieu ne l'est pas."""
    preuve = dl.verifier_chaine_delegation_z3([caveat(), enfant(budget=500), enfant(budget=10, delegations=1)])
    assert preuve.enonces[dl.RACINE] == dl.PROUVE and preuve.statut == dl.CHAINE_REFUTEE and preuve.maillon == 1


def test_maillon_sans_reduction_refute():
    preuve = dl.verifier_chaine_delegation_z3([caveat(), enfant(), enfant(delegations=1)])
    assert preuve.enonces[dl.INCLUS] == dl.PROUVE and preuve.enonces[dl.STRICTE] == dl.REFUTE
    assert (preuve.maillon, preuve.dimensions, preuve.temoins[1]) == (2, (), None)


def test_les_preuves_du_protocole_ne_sont_pas_vides():
    assert set(dl.prouver_protocole().values()) == {dl.PROUVE}
    assert dl.prouver_protocole(dl.RETENTION_MS - 1)[dl.ANTI_REJEU] == dl.REFUTE  # une milliseconde de moins suffit
    assert dl.prouver_protocole(debit_partage=False)[dl.PLAFONDS] == dl.REFUTE
    assert dl.prouver_protocole(heritage=False)[dl.CASCADE] == dl.REFUTE


def test_un_desaccord_entre_les_deux_calculs_refuse(systeme, heure, monkeypatch):
    autorite, _, _, b = systeme
    monkeypatch.setattr(dl, "droits_reduits", lambda *_: False)
    assert dl.verifier_chaine_delegation_z3(b).statut == dl.DIVERGENCE
    assert motif(autorite, lire(b, heure)) == dl.NON_PROUVEE


def test_une_preuve_indecise_refuse_sans_etre_gardee(systeme, heure, monkeypatch):
    autorite, _, _, b = systeme
    with monkeypatch.context() as m:
        m.setattr(dl._Moteur, "chercher", lambda *_: None)
        assert dl.verifier_chaine_delegation_z3(b).statut == dl.CHAINE_INDECISE
        assert motif(autorite, lire(b, heure)) == dl.NON_PROUVEE
        assert set(dl.prouver_protocole(99_999).values()) == {dl.INDECIS}
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE
    assert set(dl.prouver_protocole(99_999).values()) == {dl.PROUVE}


# --------------------------------------------------------------------------------------------------------- l'autorité
def test_droits_appliques_a_l_appel(systeme, heure):
    autorite, racine, a, b = systeme
    ecrit = {**T1, "contenu": "x"}
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE
    assert motif(autorite, lire(a, heure, ecrit, "ecrire_fichier")) == dl.AUTORISE
    assert motif(autorite, lire(b, heure, ecrit, "ecrire_fichier")) == dl.HORS_DROITS
    assert motif(autorite, lire(a, heure, T1, "supprimer_fichier")) == dl.HORS_DROITS
    assert motif(autorite, lire(racine, heure, T1, "outil_inconnu")) == dl.HORS_DROITS
    lecteur = dl.attenuer_jeton(a, "lecteur", actions=["lire"], horloge=heure)  # garde l'outil, perd l'action
    assert motif(autorite, lire(lecteur, heure, ecrit, "ecrire_fichier")) == dl.HORS_DROITS
    assert not autorite.alertes


def test_chemins_pieges_dans_les_arguments(systeme, heure):
    autorite, _, _, b = systeme
    for chemin in ("clients/x", "rapports", "rapports/20260/x", "rapports/2026/../2025/x", "/rapports/2026/x",
                   "rapports/2026%2f..%2fx", "Rapports/2026/x", "C:rapports/2026/x", "", None, 3, ["rapports/2026"]):
        assert motif(autorite, lire(b, heure, {"chemin": chemin})) == dl.HORS_DROITS, chemin
    for arguments in ({}, {**T1, "destination": "clients/x"}, {"destination": "rapports/2026/x"}):
        assert motif(autorite, lire(b, heure, arguments)) == dl.HORS_DROITS, arguments
    assert autorite.consommation(b) == {"appels": 0, "budget": 0}


def test_l_hote_execute_les_arguments_scelles(systeme, heure):
    autorite, _, a, b = systeme
    arguments = {"chemin": "rapports/2026/été.md", "contenu": "x"}
    appel = a.signer("ecrire_fichier", arguments, heure)
    arguments["chemin"] = "clients/x"  # changé après la signature
    verdict = autorite.verifier(appel, cout=0)
    assert verdict.arguments == {"chemin": "rapports/2026/été.md", "contenu": "x"}
    assert [nom for nom, _ in verdict.lignee] == ["agent-root", "sous-agent-a"]
    assert autorite.verifier(lire(b, heure, {"chemin": "clients/x"}), cout=0).arguments is None


def test_la_campagne_d_attaques_ne_passe_jamais():
    attaques = dl.rejouer_attaques()
    assert len(attaques) == 42 and [a for a in attaques if a[2] == dl.AUTORISE] == []
    attendus = {"escalade signée": {dl.ESCALADE}, "caveat modifié": {dl.FALSIFIE}, "chaîne": {dl.FALSIFIE},
                "appel modifié": {dl.FALSIFIE}, "rejeu": {dl.REJEU, dl.PERIME}, "après révocation": {dl.REVOQUE}}
    assert {f: {m for g, _, m in attaques if g == f} for f, *_ in attaques} == attendus


def test_aucune_alteration_du_texte_n_est_admise(systeme, heure):
    """2 000 altérations d'un caractère : jamais un appel différent de l'original n'est admis."""
    autorite, _, _, b = systeme
    hasard, original = random.Random(85), lire(b, heure)
    texte, admis = original.vers_json(), 0
    for _ in range(2_000):
        rang = hasard.randrange(len(texte))
        altere = texte[:rang] + hasard.choice('0123456789abcdef"{}[],:./ \\zé') + texte[rang + hasard.randint(0, 1):]
        if autorite.verifier(altere, cout=0).autorise:
            admis += 1
            assert dl.AppelCapacitaire.depuis_json(altere) == original
    assert admis <= 1 and autorite.consommation(b)["appels"] == admis


def test_un_caveat_forge_est_refuse_avec_alerte(systeme, heure):
    autorite, _, a, _ = systeme
    pirate = dl.forger_enfant(a, chemins=("clients",))
    verdict = autorite.verifier(lire(pirate, heure, {"chemin": "clients/x"}), cout=0)
    assert (verdict.motif, verdict.autorise) == (dl.ESCALADE, False) and "chemins" in verdict.detail
    assert [(x.code, x.agent) for x in autorite.alertes] == [(dl.ESCALADE, "pirate")]
    clone = dl.forger_enfant(a)  # mêmes droits que le parent : pas une escalade, mais pas une réduction non plus
    assert motif(autorite, lire(clone, heure)) == dl.NON_PROUVEE


def test_un_appel_ne_sert_qu_une_fois(systeme, heure):
    """Le sceau est oublié une milliseconde après la dernière date où l'appel pourrait repasser."""
    autorite, racine, *_ = systeme
    avance = racine.signer("lire_fichier", T1, Horloge(heure.ms + dl.DERIVE_MS))
    assert motif(autorite, avance) == dl.AUTORISE
    heure.ms += dl.RETENTION_MS
    assert motif(autorite, avance) == dl.REJEU
    heure.ms += 1
    assert motif(autorite, avance) == dl.PERIME
    assert motif(autorite, lire(racine, heure)) == dl.AUTORISE and len(autorite._sceaux) == len(autorite._sortie) == 1


def test_bornes_de_fraicheur_et_d_expiration(systeme, heure):
    autorite, racine, _, b = systeme
    depart = heure.ms
    for ecart, attendu in ((dl.DERIVE_MS, dl.AUTORISE), (dl.DERIVE_MS + 1, dl.PERIME), (-dl.FENETRE_MS, dl.AUTORISE),
                           (-dl.FENETRE_MS - 1, dl.PERIME)):
        assert motif(autorite, racine.signer("lire_fichier", T1, Horloge(depart + ecart))) == attendu, ecart
    heure.ms = b.droits.expire_ms - 1
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE
    heure.ms += 1
    assert motif(autorite, lire(b, heure)) == dl.EXPIRE
    heure.ms = depart  # une horloge remise en arrière ne rend pas vie au jeton
    assert motif(autorite, lire(b, heure)) == dl.EXPIRE


def test_budget_partage_entre_freres(systeme, heure):
    """Deux enfants à 600 000 sous un parent à 1 000 000 : le second s'arrête au plafond du parent."""
    autorite, _, a, _ = systeme
    f1, f2 = (dl.attenuer_jeton(a, n, budget=600_000, horloge=heure) for n in ("f1", "f2"))
    assert motif(autorite, lire(f1, heure), 600_000) == dl.AUTORISE
    refus = autorite.verifier(lire(f2, heure), cout=400_001)
    assert refus.motif == dl.BUDGET_EPUISE and "sous-agent-a" in refus.detail
    assert autorite.consommation(f2) == {"appels": 0, "budget": 0}  # un refus ne débite rien
    assert motif(autorite, lire(f2, heure), 400_000) == dl.AUTORISE
    assert motif(autorite, lire(a, heure), 1) == dl.BUDGET_EPUISE
    assert autorite.consommation(a) == {"appels": 2, "budget": 1_000_000}
    for cout in (-1, 1.5, True, None):
        with pytest.raises(dl.ErreurDelegation):
            autorite.verifier(lire(a, heure), cout=cout)


def test_nombre_d_appels_partage(systeme, heure):
    autorite, racine, *_ = systeme
    a = dl.attenuer_jeton(racine, "a", appels=3, horloge=heure)
    f1, f2 = (dl.attenuer_jeton(a, n, appels=2, horloge=heure) for n in ("f1", "f2"))
    issues = [motif(autorite, lire(j, heure)) for j in (f1, f1, f1, f2, f2, a, racine)]
    assert issues == [dl.AUTORISE] * 2 + [dl.APPELS_EPUISES, dl.AUTORISE] + [dl.APPELS_EPUISES] * 2 + [dl.AUTORISE]


def test_revocation_en_cascade(systeme, heure):
    autorite, racine, a, b = systeme
    frere = dl.attenuer_jeton(racine, "frere", budget=1, horloge=heure)
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE  # la preuve en cache ne doit pas survivre à la révocation
    assert dl.revoquer_jeton(autorite, a, "compromis")["nouveau"]
    tardif = dl.attenuer_jeton(b, "tardif", budget=1, horloge=heure)  # délégué hors ligne après la révocation
    assert [motif(autorite, lire(j, heure)) for j in (a, b, tardif)] == [dl.REVOQUE] * 3
    assert [motif(autorite, lire(j, heure)) for j in (racine, frere)] == [dl.AUTORISE] * 2
    assert [x.code for x in autorite.alertes] == [dl.REVOQUE] * 3


def test_revoquer_un_enfant_n_atteint_pas_le_parent(systeme, heure):
    autorite, racine, a, b = systeme
    lignee = autorite.verifier(lire(b, heure), cout=0).lignee
    assert dict(lignee)["sous-agent-b"] == b.identifiant
    issue = dl.revoquer_jeton(autorite, lignee[-1][1])
    assert issue == {"identifiant": b.identifiant, "nouveau": True, "revocations": 1}
    assert not dl.revoquer_jeton(autorite, b)["nouveau"]
    assert [motif(autorite, lire(j, heure)) for j in (racine, a, b)] == [dl.AUTORISE, dl.AUTORISE, dl.REVOQUE]


def test_les_jetons_d_une_autre_autorite_sont_etrangers(systeme, heure):
    """Une autorité neuve, donc un redémarrage, ne reconnaît aucun ancien jeton."""
    autorite, _, _, b = systeme
    neuve = dl.AutoriteCapacitaire(dl.OUTILS_EXEMPLE, heure)
    assert [motif(neuve, lire(j, heure)) for j in systeme[1:]] == [dl.FALSIFIE] * 3
    for cible in (dl.exemple_chaine(heure)[3], dl.JetonCapacitaire(b.caveats, bytes(32)), "pas un identifiant", None):
        with pytest.raises(dl.ErreurDelegation):
            dl.revoquer_jeton(autorite, cible)
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE


def test_declaration_des_outils():
    for outils in ({}, {"o": "lire"}, {"o p": dl.OutilDeclare("lire")}):
        with pytest.raises(dl.ErreurDelegation):
            dl.AutoriteCapacitaire(outils)
    with pytest.raises(dl.ErreurDelegation):
        dl.OutilDeclare("tout")
    autorite = dl.AutoriteCapacitaire({"o": dl.OutilDeclare("lire", chemins=("source", "cible")),
                                       "sans_chemin": dl.OutilDeclare("executer", chemins=())})
    droits = {"actions": ["lire", "executer"], "chemins": ["x"], "budget": 0, "appels": 9, "ttl_s": 60}
    with pytest.raises(dl.ErreurDelegation, match="non déclarés"):
        autorite.emettre("r", outils=["o", "inconnu"], **droits)
    jeton = autorite.emettre("r", outils=["o", "sans_chemin"], **droits)
    assert motif(autorite, jeton.signer("o", {"source": "x/a", "cible": "x/b"})) == dl.AUTORISE
    assert motif(autorite, jeton.signer("o", {"source": "x/a", "cible": "y/b"})) == dl.HORS_DROITS
    assert motif(autorite, jeton.signer("sans_chemin", {})) == dl.AUTORISE
    reduit = dl.attenuer_jeton(jeton, "reduit", outils=["o"])  # garde l'action, perd l'outil
    assert motif(autorite, reduit.signer("sans_chemin", {})) == dl.HORS_DROITS


def test_registres_bornes(systeme, heure, monkeypatch):
    """Plein, le registre des sceaux refuse. Preuves et compteurs expirés sont purgés, pas les compteurs vivants."""
    autorite, racine, _, b = systeme
    bref, voisin = (dl.attenuer_jeton(racine, n, ttl_s=t, horloge=heure) for n, t in (("bref", 1), ("voisin", 900)))
    monkeypatch.setattr(dl, "MAX_SCEAUX", 2)
    monkeypatch.setattr(dl, "MAX_PREUVES", 1)
    assert [motif(autorite, lire(j, heure)) for j in (bref, voisin, b)] == [dl.AUTORISE, dl.AUTORISE, dl.SATURE]
    assert len(autorite._preuves) == 1 and bref.identifiant in autorite._compteurs
    heure.ms += dl.RETENTION_MS + 1
    assert motif(autorite, lire(b, heure)) == dl.AUTORISE
    assert [autorite.consommation(j)["appels"] for j in (racine, voisin, b)] == [3, 1, 1]
    assert bref.identifiant not in autorite._compteurs


# ------------------------------------------------------------------------------- concurrence, latence, démonstration
def test_huit_fils_ne_depassent_pas_le_plafond(systeme, heure):
    autorite, racine, *_ = systeme
    enfants = [dl.attenuer_jeton(racine, f"f{i}", appels=60, budget=100, horloge=heure) for i in range(3)]
    commun = dl.attenuer_jeton(racine, "commun", appels=50, horloge=heure)
    appels = [lire(commun, heure) for _ in range(100)] * 2 + [lire(e, heure) for e in enfants for _ in range(20)]
    intervalle = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # change de fil presque à chaque instruction : une course sans verrou se verrait
    try:
        with concurrent.futures.ThreadPoolExecutor(8) as fils:
            issues = list(fils.map(lambda appel: motif(autorite, appel, 1), appels))
    finally:
        sys.setswitchinterval(intervalle)
    assert issues.count(dl.AUTORISE) == 50 + 60
    assert autorite.consommation(commun) == {"appels": 50, "budget": 50}
    assert autorite.consommation(racine) == {"appels": 110, "budget": 110}


def test_latence_et_preuve_faite_une_seule_fois(systeme, heure, monkeypatch):
    mesures = [dl.mesurer(400) for _ in range(3)]
    assert min(m["verification"]["p50"] for m in mesures) < dl.BUDGET_MS * FACTEUR
    assert min(m["refus_falsification"]["p50"] for m in mesures) < dl.BUDGET_MS * FACTEUR
    autorite, _, _, b = systeme
    preuves, reelle = [], dl.verifier_chaine_delegation_z3
    monkeypatch.setattr(dl, "verifier_chaine_delegation_z3", lambda c: preuves.append(c) or reelle(c))
    assert [motif(autorite, lire(b, heure)) for _ in range(5)] == [dl.AUTORISE] * 5 and len(preuves) == 1


def test_demonstration_en_ligne_de_commande():
    commande = [sys.executable, "-m", "src.delegation_capacitaire_agents", "--json", "--repetitions", "50"]
    rendu = subprocess.run(commande, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    assert rendu.returncode == 0, rendu.stderr[-800:]
    r = json.loads(rendu.stdout)
    assert r["reussi"] and r["attaques"]["bloquees"] == r["attaques"]["tentees"] == 42
    assert r["apres_revocation_de_a"] == {"agent-root": dl.AUTORISE, "sous-agent-a": dl.REVOQUE,
                                          "sous-agent-b": dl.REVOQUE}
