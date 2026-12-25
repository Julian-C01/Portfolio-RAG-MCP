"""Tests du bus neuronal fédéré (v1.39, étape 50).

Bus, clé de signature, registres immunitaires et export du Cockpit vivent dans des dossiers temporaires : ni
Cerveau2, ni le dossier personnel, ni les autres dépôts ne sont touchés. Les empreintes et les signatures sont
recalculées ici sans passer par le module, et les altérations sont celles d'un attaquant qui écrit dans le coffre
sans détenir la clé.
"""
import asyncio
import hashlib
import hmac
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from src import bus_neuronal_federe as bn
from src import jumeau_adversaire_universel as jau
from src import systeme_immunitaire as si

PORTFOLIO, QUANTLAB, REVISION, CERVEAU = bn.DEPOTS
COCKPIT = bn.COCKPIT
FORMULE = "alpha = retard(facteur, 1)\nposition = borner(2 * a, -1, 1)"
NOM = "hyp_" + hashlib.sha256(FORMULE.encode()).hexdigest()[:12]
SANTE = {"tests": {"passes": 1200, "echecs": 0}, "preuves_z3": {"prouvees": 5}}
FINOPS = {"tokens_economises": 4200, "skills_distilles": ["resumer_ticket"]}
BUG = {"zone_code": "src/moteur.py::calculer", "symptome": "division par zéro quand la série est vide",
       "cause_racine": "dénominateur non contrôlé", "regle_or": "tester la longueur avant de diviser",
       "test_associe": "tests/test_moteur.py::test_serie_vide"}


def hypothese(dsr=0.97, **champs):
    return {"formule": FORMULE, "preuve": "PROUVE", "dsr": dsr, **champs}


def canon(objet) -> bytes:
    return json.dumps(objet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def lignes(bus) -> list:
    return bus.journal.read_bytes().split(b"\n")[:-1]


def ecrire(bus, contenu: list) -> None:
    bus.journal.write_bytes(b"".join(ligne + b"\n" for ligne in contenu))


def peupler(bus) -> list:
    """Un événement de chaque type, émis par quatre dépôts différents."""
    return [bus.publier("anticorps_immunitaire", BUG, source=QUANTLAB), bus.publier("hypothese_certifiee", hypothese()),
            bus.publier("telemetrie_finops", FINOPS, source=REVISION),
            bus.publier("alerte_sante_depot", SANTE, source=CERVEAU)]


@pytest.fixture
def bus(tmp_path, monkeypatch):
    monkeypatch.setenv("BUS_FEDERE_CHEMIN", str(tmp_path / "bus"))
    monkeypatch.setenv("BUS_FEDERE_CLE_CHEMIN", str(tmp_path / "cle" / "bus_federe.cle"))
    monkeypatch.delenv("BUS_FEDERE_CLE", raising=False)
    monkeypatch.setenv("SYSTEME_IMMUNITAIRE_CHEMIN", str(tmp_path / "coffre"))
    return bn.Bus()


@pytest.fixture
def usine(bus):
    return pytest.importorskip("src.mcp_usine_gnj")


# ------------------------------------------------------------------------------- publication et lecture

def test_publication_et_lecture_inter_depots(bus):
    publies = peupler(bus)
    assert [e["seq"] for e in publies] == [1, 2, 3, 4] and not any(e["deja_publie"] for e in publies)
    assert len({e["id"] for e in publies}) == 4 and all(e["id"].startswith("EV-") for e in publies)
    recus = {abonne: [(e["type"], e["source"]) for e in bus.lire(abonne)["evenements"]] for abonne in bn.ABONNES}
    assert recus == {
        PORTFOLIO: [("anticorps_immunitaire", QUANTLAB), ("telemetrie_finops", REVISION)],
        QUANTLAB: [("hypothese_certifiee", PORTFOLIO), ("telemetrie_finops", REVISION)],
        REVISION: [("anticorps_immunitaire", QUANTLAB)],
        CERVEAU: [("anticorps_immunitaire", QUANTLAB), ("telemetrie_finops", REVISION)],
        COCKPIT: [("hypothese_certifiee", PORTFOLIO), ("alerte_sante_depot", CERVEAU)]}
    tout = bus.lire()
    assert tout["integrite"] == {"valide": True, "entrees": 4, "rejetees": 0, "tete": publies[-1]["empreinte"],
                                 "rupture": None}
    assert [e["charge"] for e in tout["evenements"]][2] == FINOPS and tout["restants"] == 0
    assert [e["seq"] for e in bus.lire(depuis=2)["evenements"]] == [3, 4]
    assert [e["seq"] for e in bus.lire(types=["alerte_sante_depot", "hypothese_certifiee"])["evenements"]] == [2, 4]
    page = bus.lire(limite=3)
    assert len(page["evenements"]) == 3 and page["restants"] == 1


def test_lire_un_bus_absent_ne_cree_rien(bus):
    assert bus.lire() == {"evenements": [], "restants": 0, "integrite": {
        "valide": True, "entrees": 0, "rejetees": 0, "tete": "0" * 64, "rupture": None}}
    assert not bus.dossier.exists() and not bn.chemin_cle().exists()


@pytest.mark.parametrize("genre, charge, source, attendus", [
    ("anticorps_immunitaire", BUG, PORTFOLIO, [QUANTLAB, REVISION, CERVEAU]),
    ("anticorps_immunitaire", BUG, CERVEAU, [PORTFOLIO, QUANTLAB, REVISION]),
    ("hypothese_certifiee", hypothese(), PORTFOLIO, [QUANTLAB, COCKPIT]),
    ("telemetrie_finops", FINOPS, QUANTLAB, [PORTFOLIO, REVISION, CERVEAU]),
    ("alerte_sante_depot", SANTE, REVISION, [COCKPIT]),
])
def test_routage_par_defaut(bus, genre, charge, source, attendus):
    assert bus.publier(genre, charge, source=source)["destinataires"] == attendus


def test_destinataires_explicites_controles(bus):
    entree = bus.publier("telemetrie_finops", FINOPS, source=QUANTLAB, destinataires=[COCKPIT, PORTFOLIO])
    assert entree["destinataires"] == [PORTFOLIO, COCKPIT]  # ordre canonique des abonnés
    for destinataires, fragment in (([QUANTLAB], "lui-même"), (["Inconnu"], "inconnu"), ([], "liste non vide")):
        with pytest.raises(bn.ErreurBus, match=fragment):
            bus.publier("telemetrie_finops", FINOPS, source=QUANTLAB, destinataires=destinataires)
    assert len(lignes(bus)) == 1


# --------------------------------------------------------------------------------- chaîne et signatures

def test_chaine_sha256_et_signatures_recalculees_hors_du_module(bus):
    peupler(bus)
    cle, precedent = bytes.fromhex(bn.chemin_cle().read_text(encoding="ascii").strip()), "0" * 64
    assert len(cle) == 32
    for numero, ligne in enumerate(lignes(bus), 1):
        entree = json.loads(ligne)
        assert canon(entree) == ligne and tuple(sorted(entree)) == bn.CHAMPS and entree["schema"] == bn.SCHEMA
        assert entree["seq"] == numero and entree["precedent"] == precedent
        sans_empreinte = {c: v for c, v in entree.items() if c != "empreinte"}
        assert entree["empreinte"] == hashlib.sha256(canon(sans_empreinte)).hexdigest()
        corps = {c: v for c, v in sans_empreinte.items() if c != "signature"}
        derivee = hmac.new(cle, f"usine-gnj/bus-federe/1|{entree['source']}".encode(), hashlib.sha256).digest()
        assert entree["signature"] == hmac.new(derivee, canon(corps), hashlib.sha256).hexdigest()
        precedent = entree["empreinte"]
    temoin = json.loads(bus.tete.read_text(encoding="utf-8"))
    assert temoin["seq"] == 4 and temoin["empreinte"] == precedent == bus.verifier()["tete"]


def _retoucher(ligne: bytes, **champs) -> bytes:
    return canon({**json.loads(ligne), **champs})


def _retoucher_charge(ligne: bytes, **champs) -> bytes:
    entree = json.loads(ligne)
    entree["charge"].update(champs)
    return canon(entree)


def _recalculer(contenu: list, numero: int, **champs) -> list:
    """Attaquant sans la clé : retouche la charge de l'entrée `numero`, puis recalcule empreintes et maillons."""
    sortie, precedent = [], None
    for position, ligne in enumerate(contenu, 1):
        entree = json.loads(ligne)
        if position == numero:
            entree["charge"].update(champs)
        if position >= numero:
            if precedent is not None:
                entree["precedent"] = precedent
            sans = {c: v for c, v in entree.items() if c != "empreinte"}
            entree["empreinte"] = precedent = hashlib.sha256(canon(sans)).hexdigest()
        sortie.append(canon(entree))
    return sortie


ALTERATIONS = {
    "charge_retouchee": (lambda L: [L[0], _retoucher_charge(L[1], dsr=0.99), *L[2:]], 2, "empreinte SHA-256 fausse"),
    "chaine_recalculee_sans_la_cle": (lambda L: _recalculer(L, 2, dsr=0.99), 2, "signature invalide"),
    "source_usurpee": (lambda L: _recalculer([L[0], _retoucher(L[1], source=QUANTLAB), *L[2:]], 2), 2,
                       "signature invalide"),
    "entree_supprimee": (lambda L: [L[0], *L[2:]], 2, "séquence rompue"),
    "entrees_permutees": (lambda L: [L[0], L[2], L[1], L[3]], 2, "séquence rompue"),
    "entree_rejouee": (lambda L: [*L, L[3]], 5, "séquence rompue"),
    "maillon_retouche": (lambda L: [*L[:2], _retoucher(L[2], precedent="f" * 64), L[3]], 3, "chaîne SHA-256 rompue"),
    "forme_non_canonique": (lambda L: [*L[:2], json.dumps(json.loads(L[2])).encode(), L[3]], 3, "non canonique"),
    "ligne_illisible": (lambda L: [b"{pas du json", *L[1:]], 1, "ligne illisible"),
    "champ_en_trop": (lambda L: [L[0], _retoucher(L[1], niveau="vert"), *L[2:]], 2, "champs manquants ou inattendus"),
    "fin_tronquee": (lambda L: L[:3], 4, "journal tronqué"),
    "journal_vide": (lambda L: [], 1, "journal tronqué"),
}


@pytest.mark.parametrize("cas", sorted(ALTERATIONS))
def test_alteration_detectee_et_rejetee(bus, cas):
    alterer, ligne, fragment = ALTERATIONS[cas]
    peupler(bus)
    bus.consommer(COCKPIT, limite=1)
    intact = lignes(bus)
    ecrire(bus, alterer(list(intact)))
    apres = bus.journal.read_bytes()
    lecture = bus.lire(limite=50)
    integrite = lecture["integrite"]
    assert not integrite["valide"] and integrite["rupture"]["ligne"] == ligne and fragment in integrite["rupture"]["motif"]
    assert integrite["entrees"] == ligne - 1 and integrite["rejetees"] == max(0, len(lignes(bus)) - (ligne - 1))
    # seul le préfixe vérifié est servi : l'entrée fautive et toutes celles qui la suivent sont rejetées
    assert [canon(e) for e in lecture["evenements"]] == intact[:ligne - 1]
    with pytest.raises(bn.ErreurIntegrite, match=f"ligne {ligne}") as refus:
        bus.publier("telemetrie_finops", FINOPS, source=QUANTLAB)
    assert refus.value.integrite["rupture"]["ligne"] == ligne
    with pytest.raises(bn.ErreurIntegrite):
        bus.consommer(COCKPIT)
    assert bus.journal.read_bytes() == apres  # rien n'est écrit sur une chaîne rompue


def test_ligne_inachevee_et_temoin_de_tete(bus):
    peupler(bus)
    intact, temoin = bus.journal.read_bytes(), bus.tete.read_bytes()
    bus.journal.write_bytes(intact[:-40])
    rupture = bus.verifier()["rupture"]
    assert rupture["ligne"] == 4 and "inachevée" in rupture["motif"] and bus.verifier()["rejetees"] == 1
    bus.journal.write_bytes(intact)
    assert bus.verifier()["valide"]
    bus.tete.unlink()
    assert "témoin de tête absent" in bus.verifier()["rupture"]["motif"] and bus.verifier()["entrees"] == 4
    bus.tete.write_bytes(canon({**json.loads(temoin), "seq": 9}) + b"\n")
    assert "témoin de tête falsifié" in bus.verifier()["rupture"]["motif"]
    bus.tete.write_text("pas du json", encoding="utf-8")
    assert "témoin de tête illisible" in bus.verifier()["rupture"]["motif"]
    # un témoin en retard d'une entrée (arrêt entre l'ajout et son écriture) reste valide, puis est rattrapé
    bus.tete.write_bytes(temoin)
    bus.publier("telemetrie_finops", FINOPS, source=QUANTLAB)
    bus.tete.write_bytes(temoin)
    assert bus.verifier() == {**bus.verifier(), "valide": True, "entrees": 5}
    bus.publier("telemetrie_finops", FINOPS, source=QUANTLAB)
    assert json.loads(bus.tete.read_text(encoding="utf-8"))["seq"] == 6


def test_cle_locale_exigee_et_jamais_recreee(bus, monkeypatch):
    peupler(bus)
    fichier = bn.chemin_cle()
    originale = fichier.read_text(encoding="ascii")
    assert len(originale.strip()) == 64 and not list(bus.dossier.rglob("*.cle"))  # la clé vit hors du bus
    fichier.unlink()
    assert "clé locale du bus absente" in bus.verifier()["rupture"]["motif"] and bus.verifier()["entrees"] == 0
    with pytest.raises(bn.ErreurIntegrite, match="ligne 1"):
        bus.publier("telemetrie_finops", FINOPS)
    assert not fichier.exists()  # jamais de clé neuve à côté d'un journal existant
    monkeypatch.setenv("BUS_FEDERE_CLE", "ab" * 32)
    assert "signature invalide" in bus.verifier()["rupture"]["motif"]
    monkeypatch.setenv("BUS_FEDERE_CLE", originale.strip())  # la variable d'environnement prime sur le fichier
    assert bus.verifier()["valide"] and bus.publier("telemetrie_finops", FINOPS)["seq"] == 5 and not fichier.exists()
    for valeur, fragment in (("ab" * 8, "trop courte"), ("pas de l'hexa", "hexadécimal")):
        monkeypatch.setenv("BUS_FEDERE_CLE", valeur)
        with pytest.raises(bn.ErreurBus, match=fragment):
            bus.verifier()


def test_publication_idempotente_par_reference(bus):
    premier = bus.publier("anticorps_immunitaire", BUG, source=QUANTLAB)
    second = bus.publier("anticorps_immunitaire", BUG, source=QUANTLAB)
    assert premier["reference"].startswith("AC-") and second["deja_publie"] and second["id"] == premier["id"]
    assert bus.publier("anticorps_immunitaire", BUG, source=REVISION)["seq"] == 2  # même bug, autre dépôt
    assert [bus.publier("telemetrie_finops", FINOPS)["seq"] for _ in range(2)] == [3, 4]  # sans référence : distincts
    assert bus.publier("telemetrie_finops", FINOPS, reference="2026-S52")["seq"] == 5
    assert bus.publier("telemetrie_finops", FINOPS, reference="2026-S52")["deja_publie"] and len(lignes(bus)) == 5
    lot = bus.publier_lot([{"type_evenement": "hypothese_certifiee", "charge": hypothese()}] * 2)
    assert [e["deja_publie"] for e in lot] == [False, True] and lot[0]["reference"] == NOM and len(lignes(bus)) == 6


# ----------------------------------------------------------------------------------------------- contrats

REFUS = [
    ("hypothese_certifiee", hypothese(dsr=0.94), PORTFOLIO, "DSR 0.9400 sous le seuil"),
    ("hypothese_certifiee", hypothese(preuve="REFUTE"), PORTFOLIO, "preuve Z3 absente"),
    ("hypothese_certifiee", hypothese(immunite=90), PORTFOLIO, "immunité 90/100"),
    ("hypothese_certifiee", hypothese(), QUANTLAB, "émis par Portfolio-RAG-MCP seulement"),
    ("hypothese_certifiee", hypothese(nom="hyp_000000000000"), PORTFOLIO, "charge.nom"),
    ("hypothese_certifiee", hypothese(formule_sha256="0" * 64), PORTFOLIO, "formule_sha256"),
    ("hypothese_certifiee", hypothese(dsr=float("nan")), PORTFOLIO, "charge.dsr"),
    ("hypothese_certifiee", {"formule": FORMULE, "dsr": 0.99}, PORTFOLIO, "champ requis absent \\(preuve\\)"),
    ("telemetrie_finops", {"tokens_economises": -1}, PORTFOLIO, "tokens_economises"),
    ("telemetrie_finops", {"tokens_economises": True}, PORTFOLIO, "tokens_economises"),
    ("telemetrie_finops", {**FINOPS, "modele": "x"}, PORTFOLIO, "champ inconnu \\(modele\\)"),
    ("telemetrie_finops", {"tokens_economises": 1, "skills_distilles": [3]}, PORTFOLIO, "skills_distilles"),
    ("alerte_sante_depot", {"preuves_z3": {}}, PORTFOLIO, "champ requis absent \\(tests\\)"),
    ("alerte_sante_depot", {**SANTE, "niveau": "vert"}, PORTFOLIO, "champ inconnu \\(niveau\\)"),
    ("alerte_sante_depot", {"tests": {"passes": 1, "echecs": "3"}}, PORTFOLIO, "tests.echecs"),
    ("alerte_sante_depot", {"tests": {"passes": 1}}, PORTFOLIO, "champ requis absent \\(echecs\\)"),
    ("anticorps_immunitaire", {**BUG, "id": "AC-XYZ"}, PORTFOLIO, "charge.id"),
    ("anticorps_immunitaire", {"zone_code": "src/a.py"}, PORTFOLIO, "champ requis absent \\(symptome\\)"),
    ("anticorps_immunitaire", {"zone_code": "src/a.py", "symptome": "  "}, PORTFOLIO, "anticorps refusé"),
    ("ordre_de_bourse", {}, PORTFOLIO, "type inconnu"),
    ("telemetrie_finops", FINOPS, "Depot-Fantome", "source inconnue"),
    ("telemetrie_finops", [1, 2], PORTFOLIO, "objet JSON attendu"),
]


@pytest.mark.parametrize("genre, charge, source, fragment", REFUS)
def test_evenement_hors_contrat_refuse(bus, genre, charge, source, fragment):
    with pytest.raises(bn.ErreurBus, match=fragment):
        bus.publier(genre, charge, source=source)
    assert not bus.journal.exists() and not bn.chemin_cle().exists()


def test_charge_porteuse_d_un_secret_ou_trop_lourde_refusee(bus, monkeypatch):
    pytest.importorskip("securite")
    cle_aws = "AKIA" + "IOSFODNN7EXAMPLE"  # assemblée ici : aucune clé d'exemple dans le dépôt
    with pytest.raises(bn.ErreurBus, match="secret détecté"):
        bus.publier("alerte_sante_depot", {**SANTE, "detail": f"déploiement en échec avec {cle_aws}"})
    monkeypatch.setattr(bn, "MAX_CHARGE_OCTETS", 40)
    with pytest.raises(bn.ErreurBus, match="charge trop lourde"):
        bus.publier("telemetrie_finops", FINOPS)
    assert not bus.journal.exists()


@pytest.mark.parametrize("charge, niveau", [
    (SANTE, "vert"),
    ({**SANTE, "dette_technique": {"blocs_longs": 2}}, "orange"),
    ({**SANTE, "dette_technique": {"code_mort": 1}}, "orange"),
    ({**SANTE, "dette_technique": {"critiques": 1}}, "rouge"),
    ({"tests": {"passes": 10, "echecs": 1}}, "rouge"),
    ({**SANTE, "preuves_z3": {"prouvees": 4, "refutees": 1}}, "rouge"),
])
def test_niveau_de_sante_calcule_par_le_bus(bus, charge, niveau):
    publie = bus.publier("alerte_sante_depot", charge, source=REVISION)["charge"]
    assert publie["niveau"] == niveau and set(publie["tests"]) == {"passes", "echecs", "ignores"}
    assert set(publie["preuves_z3"]) == {"prouvees", "refutees"}
    assert set(publie["dette_technique"]) == {"code_mort", "blocs_longs", "critiques"}


# ------------------------------------------------------------------------------------------ consommation

def test_consommation_une_seule_livraison_par_abonne_et_par_type(bus):
    peupler(bus)
    premier = bus.consommer(COCKPIT, limite=1)
    assert [e["type"] for e in premier["evenements"]] == ["hypothese_certifiee"] and premier["restants"] == 1
    assert [e["type"] for e in bus.consommer(COCKPIT)["evenements"]] == ["alerte_sante_depot"]
    vide = bus.consommer(COCKPIT)
    assert vide["evenements"] == [] and vide["restants"] == 0 and not vide["curseur_reinitialise"]
    # curseurs par type : consommer la télémétrie d'abord ne fait pas perdre l'anticorps plus ancien
    assert [e["seq"] for e in bus.consommer(PORTFOLIO, types=["telemetrie_finops"])["evenements"]] == [3]
    assert [e["seq"] for e in bus.consommer(PORTFOLIO)["evenements"]] == [1]
    assert [e["seq"] for e in bus.consommer(CERVEAU)["evenements"]] == [1, 3]  # abonnés indépendants
    bus.publier("alerte_sante_depot", {"tests": {"passes": 3, "echecs": 2}}, source=QUANTLAB)
    suite = bus.consommer(COCKPIT)
    assert [(e["seq"], e["charge"]["niveau"]) for e in suite["evenements"]] == [(5, "rouge")]
    assert suite["curseurs"]["alerte_sante_depot"] == 5 and bus.consommer(COCKPIT)["evenements"] == []
    assert len(bus.lire(COCKPIT)["evenements"]) == 3  # lire ne consomme pas
    for abonne, limite, fragment in (("Inconnu", 5, "abonné inconnu"), (COCKPIT, 0, "limite"), (COCKPIT, 999, "limite")):
        with pytest.raises(bn.ErreurBus, match=fragment):
            bus.consommer(abonne, limite=limite)
    with pytest.raises(bn.ErreurBus, match="type inconnu"):
        bus.consommer(COCKPIT, types=["rumeur"])


# ----------------------------------------------------------------------------------------------- immunité

def test_un_anticorps_protege_les_trois_autres_depots(bus, tmp_path):
    registres = {depot: si.RegistreImmunitaire(tmp_path / "immunite" / depot) for depot in bn.DEPOTS}
    anticorps = registres[QUANTLAB].enregistrer(si.forger_anticorps(**BUG))  # le bug est corrigé dans QuantLab
    relais = bn.relayer_anticorps(QUANTLAB, registres[QUANTLAB], bus)
    (evenement,) = relais["evenements"]
    assert not relais["refuses"] and evenement["reference"] == anticorps.id and evenement["source"] == QUANTLAB
    assert evenement["destinataires"] == [PORTFOLIO, REVISION, CERVEAU] and evenement["charge"] == anticorps.en_dict()
    registres[CERVEAU].enregistrer(si.forger_anticorps(**BUG))  # Cerveau2 connaissait déjà ce bug
    for depot in (PORTFOLIO, REVISION):
        rapport = bn.immuniser(depot, registres[depot], bus)
        assert rapport["acquis"] == [{"id": anticorps.id, "source": QUANTLAB, "evenement": evenement["id"]}]
        acquis = registres[depot].obtenir(anticorps.id)
        assert acquis.en_dict() == anticorps.en_dict()
        # la protection est active : l'anticorps est rappelé dès qu'on touche la zone dans le dépôt immunisé
        assert [a.id for a in registres[depot].pour_fichiers(["src/moteur.py"])] == [anticorps.id]
        assert BUG["regle_or"] in registres[depot].bloc_injection(["src/moteur.py"])
        assert bn.immuniser(depot, registres[depot], bus)["acquis"] == []  # livré une seule fois
    deja = bn.immuniser(CERVEAU, registres[CERVEAU], bus)
    assert deja["acquis"] == [] and deja["deja_connus"] == [anticorps.id]
    assert registres[CERVEAU].obtenir(anticorps.id).occurrences == 1  # pas de double compte
    assert bn.immuniser(QUANTLAB, tmp_path / "immunite" / "source", bus)["acquis"] == []  # l'émetteur ne se relit pas
    assert bn.relayer_anticorps(QUANTLAB, registres[QUANTLAB], bus)["evenements"][0]["deja_publie"]
    assert len(lignes(bus)) == 1 and bus.verifier()["valide"]


def test_anticorps_decrit_sans_identifiant_est_forge(bus):
    entree = bus.publier("anticorps_immunitaire", {"zone_code": BUG["zone_code"], "symptome": BUG["symptome"]})
    attendu = si.forger_anticorps(BUG["zone_code"], BUG["symptome"], "", "")
    assert entree["charge"]["id"] == attendu.id == entree["reference"]
    assert entree["charge"]["regle_or"] == attendu.regle_or and entree["charge"]["occurrences"] == 1


# ---------------------------------------------------------------------------------------------- hypothèses

class RegistreFactice:
    def __init__(self, fiches, ok=True):
        self.fiches, self.ok = fiches, ok

    def verifier(self):
        return {"ok": self.ok, "alterees": [] if self.ok else ["hyp.py"]}

    def certifiees(self):
        return self.fiches


def fiche(formule=FORMULE, dsr=0.97, score=100):
    return {"formule": formule, "preuve": {"verdict": "PROUVE"}, "immunite": {"score": score},
            "statistiques": {"dsr": dsr, "sharpe": 0.11, "observations": 1999, "essais": 1},
            "donnees": {"origine": "synthetique"}, "code": {"sha256": "a" * 64}}


def test_hypotheses_relayees_depuis_le_registre_scelle(bus):
    faible = "alpha = retard(bruit, 1)\nposition = a"
    nom_faible = "hyp_" + hashlib.sha256(faible.encode()).hexdigest()[:12]
    registre = RegistreFactice({NOM: fiche(), nom_faible: fiche(faible, dsr=0.4)})
    relais = bn.relayer_hypotheses(registre=registre, bus=bus)
    (evenement,) = relais["evenements"]
    assert evenement["source"] == PORTFOLIO and evenement["destinataires"] == [QUANTLAB, COCKPIT]
    assert evenement["charge"] == {
        "nom": NOM, "formule": FORMULE, "formule_sha256": hashlib.sha256(FORMULE.encode()).hexdigest(),
        "preuve": "PROUVE", "dsr": 0.97, "immunite": 100, "sharpe": 0.11, "observations": 1999, "essais": 1,
        "origine": "synthetique", "code_sha256": "a" * 64}
    assert [r["nom"] for r in relais["refusees"]] == [nom_faible] and "DSR" in relais["refusees"][0]["motif"]
    assert [e["reference"] for e in bus.consommer(QUANTLAB)["evenements"]] == [NOM]
    assert [e["reference"] for e in bus.consommer(COCKPIT)["evenements"]] == [NOM]
    assert bus.consommer(REVISION)["evenements"] == []
    assert bn.relayer_hypotheses([NOM], registre, bus)["evenements"][0]["deja_publie"] and len(lignes(bus)) == 1
    with pytest.raises(bn.ErreurBus, match="absente du registre certifié"):
        bn.relayer_hypotheses(["hyp_ffffffffffff"], registre, bus)
    with pytest.raises(bn.ErreurBus, match="registre des hypothèses altéré"):
        bn.relayer_hypotheses(registre=RegistreFactice({NOM: fiche()}, ok=False), bus=bus)
    assert len(lignes(bus)) == 1


# ------------------------------------------------------------------------------------------------- cockpit

def test_resume_scelle_pour_le_coeur_du_cockpit(bus, tmp_path):
    peupler(bus)
    bus.publier("alerte_sante_depot", {**SANTE, "dette_technique": {"blocs_longs": 3}}, source=PORTFOLIO)
    bus.publier("alerte_sante_depot", {"tests": {"passes": 40, "echecs": 2}}, source=QUANTLAB)
    bus.publier("alerte_sante_depot", SANTE, source=QUANTLAB)  # le dernier état d'un dépôt fait foi
    bus.publier("telemetrie_finops", {"tokens_economises": 800, "skills_distilles": ["trier_factures"]})
    resume = bn.composer_resume(bus)
    assert jau.verifier_signature(resume) and resume["schema"] == "usine-gnj/bus-federe-resume/1"
    assert resume["version"] == bn.VERSION == "1.39" and resume["evenements"] == 8 and resume["integrite"]["valide"]
    assert resume["par_type"] == {"anticorps_immunitaire": 1, "hypothese_certifiee": 1, "telemetrie_finops": 2,
                                  "alerte_sante_depot": 4}
    assert resume["coeur"] == {"niveau": "orange", "port": 8799, "depots": {
        PORTFOLIO: "orange", QUANTLAB: "vert", REVISION: "inconnu", CERVEAU: "vert"}}
    assert resume["sante"][QUANTLAB]["tests"] == {"passes": 1200, "echecs": 0, "ignores": 0}
    assert resume["finops"] == {"tokens_economises": 5000, "skills_distilles": ["resumer_ticket", "trier_factures"]}
    kpis = resume["cockpit"]["kpis"]
    assert len(kpis) == 6 and all(len(k) == 3 for k in kpis) and kpis[0][0] == "8" and kpis[1][0] == "Intacte"
    assert kpis[2][0] == "3/4" and kpis[5][0] == "5000"
    chemin = bn.exporter_resume(bus=bus)
    assert chemin == tmp_path / "coffre" / "bus_federe_resume.json"
    assert jau.verifier_signature(json.loads(chemin.read_text(encoding="utf-8")))
    intact = lignes(bus)
    ecrire(bus, [*intact[:5], _retoucher_charge(intact[5], niveau="vert"), *intact[6:]])
    rompu = bn.composer_resume(bus)
    assert rompu["coeur"]["niveau"] == "rouge" and rompu["evenements"] == 5 and jau.verifier_signature(rompu)
    assert rompu["cockpit"]["kpis"][1][0] == "Rompue ligne 6" and QUANTLAB not in rompu["sante"]


# ----------------------------------------------------------------------------------------------- isolement

def test_isolement_d_une_rupture_puis_reprise(bus):
    peupler(bus)
    assert bus.isoler_rupture() == {"isole": False, "conservees": 4, "ecartees": 0, "copie": None, "rupture": None}
    bus.consommer(COCKPIT)
    intact = lignes(bus)
    ecrire(bus, [*intact[:2], _retoucher_charge(intact[2], tokens_economises=9), intact[3]])
    fautif = bus.journal.read_bytes()
    rapport = bus.isoler_rupture()
    assert rapport["isole"] and rapport["conservees"] == 2 and rapport["ecartees"] == 2
    assert rapport["rupture"]["ligne"] == 3 and Path(rapport["copie"]).read_bytes() == fautif
    assert lignes(bus) == intact[:2] and bus.verifier() == {
        "valide": True, "entrees": 2, "rejetees": 0, "tete": json.loads(intact[1])["empreinte"], "rupture": None}
    assert bus.publier("telemetrie_finops", FINOPS, source=REVISION)["seq"] == 3
    reprise = bus.consommer(COCKPIT)  # son curseur pointait au-delà du journal ramené : il repart de zéro
    assert reprise["curseur_reinitialise"] and [e["seq"] for e in reprise["evenements"]] == [2]
    assert not bus.consommer(COCKPIT)["curseur_reinitialise"]


# --------------------------------------------------------------------------------------------- concurrence

def test_publications_concurrentes_gardent_une_chaine_intacte(bus):
    def emettre(rang):
        return [bn.Bus().publier("telemetrie_finops", {"tokens_economises": rang * 100 + i}, source=bn.DEPOTS[rang])
                ["seq"] for i in range(8)]

    with ThreadPoolExecutor(max_workers=4) as executeur:
        sequences = sorted(seq for lot in executeur.map(emettre, range(4)) for seq in lot)
    assert sequences == list(range(1, 33)) and bus.verifier()["valide"] and bus.verifier()["entrees"] == 32
    assert not (bus.dossier / bn.NOM_VERROU).exists()


def test_verrou_abandonne_repris_et_verrou_tenu_respecte(bus, monkeypatch):
    bus.dossier.mkdir(parents=True)
    verrou = bus.dossier / bn.NOM_VERROU
    verrou.write_bytes(b"")
    ancien = time.time() - 2 * bn.VERROU_PERIME_S
    os.utime(verrou, (ancien, ancien))
    assert bus.publier("telemetrie_finops", FINOPS)["seq"] == 1 and not verrou.exists()
    verrou.write_bytes(b"")
    monkeypatch.setattr(bn, "DELAI_VERROU_S", 0.1)
    with pytest.raises(bn.ErreurBus, match="bus occupé"):
        bus.publier("telemetrie_finops", FINOPS)
    assert verrou.exists() and len(lignes(bus)) == 1  # le verrou d'un autre n'est pas volé


# ------------------------------------------------------------------------------------- emplacement et CLI

def test_emplacement_coffre_puis_repli_local_isole(tmp_path, monkeypatch):
    monkeypatch.setenv("BUS_FEDERE_CHEMIN", str(tmp_path / "explicite"))
    assert bn.dossier_bus() == tmp_path / "explicite" == bn.Bus().dossier
    monkeypatch.delenv("BUS_FEDERE_CHEMIN")
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(tmp_path / "Cerveau2"))
    assert bn.dossier_bus() == bn.RACINE_PROJET / "telemetrie" / "bus_federe"  # coffre absent : repli hors Git
    (tmp_path / "Cerveau2").mkdir()
    assert bn.dossier_bus() == tmp_path / "Cerveau2" / "Bus-Neuronal"
    monkeypatch.delenv("BUS_FEDERE_CLE_CHEMIN")
    assert bn.chemin_cle() == Path.home() / ".usine-gnj" / "bus_federe.cle"  # jamais dans le coffre


def test_cli(bus, capsys, tmp_path):
    assert bn.main(["--verifier"]) == 0 and json.loads(capsys.readouterr().out)["entrees"] == 0
    peupler(bus)
    assert bn.main(["--lire", COCKPIT]) == 0
    sortie = json.loads(capsys.readouterr().out)
    assert [e["type"] for e in sortie["evenements"]] == ["hypothese_certifiee", "alerte_sante_depot"]
    assert bn.main(["--resume"]) == 0
    assert Path(json.loads(capsys.readouterr().out)["resume"]) == tmp_path / "coffre" / "bus_federe_resume.json"
    assert bn.main(["--lire", "Inconnu"]) == 2 and "[bus] abonné inconnu" in capsys.readouterr().err
    intact = lignes(bus)
    ecrire(bus, [intact[0], *intact[2:]])
    assert bn.main(["--dossier", str(bus.dossier), "--verifier"]) == 1
    assert json.loads(capsys.readouterr().out)["rupture"]["ligne"] == 2
    assert bn.main(["--isoler"]) == 0 and json.loads(capsys.readouterr().out)["conservees"] == 1
    assert bn.main(["--verifier"]) == 0 and json.loads(capsys.readouterr().out)["valide"]


# ----------------------------------------------------------------------------------------------------- MCP

def _appeler(usine, outil: str, arguments: dict) -> dict:
    resultat = asyncio.run(usine.serveur.call_tool(outil, arguments))
    assert not resultat.is_error
    return resultat.structured_content or json.loads(resultat.content[0].text)


def test_mcp_outils_declares(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 31
    assert usine.OUTILS[-23:-21] == ("publier_evenement_federe", "lire_bus_federe")
    schemas = {nom: getattr(outils[nom], "input_schema", None) or getattr(outils[nom], "inputSchema", None)
               for nom in usine.OUTILS[-23:-21]}
    assert set(schemas["publier_evenement_federe"]["properties"]) == {"type_evenement", "charge", "source",
                                                                      "destinataires", "exporter"}
    assert schemas["publier_evenement_federe"]["required"] == ["type_evenement"]
    assert set(schemas["lire_bus_federe"]["properties"]) == {"abonne", "types", "depuis", "limite", "consommer"}
    assert not schemas["lire_bus_federe"].get("required")
    assert all(t in outils["publier_evenement_federe"].description for t in (*bn.TYPES, "HMAC-SHA256", "DSR >= 0,95"))
    assert all(m in outils["lire_bus_federe"].description for m in ("rejetées", "signature HMAC", "curseur"))
    assert bn.VERSION == "1.39" and usine.VERSION == "1.59"
    assert all(nom in usine.serveur.instructions for nom in usine.OUTILS[-23:-21])


def test_mcp_publie_lit_et_consomme_par_le_protocole(usine, bus, tmp_path):
    alerte = {"tests": {"passes": 310, "echecs": 4}, "dette_technique": {"critiques": 1}}
    sortie = _appeler(usine, "publier_evenement_federe", {"type_evenement": "alerte_sante_depot", "charge": alerte,
                                                         "source": QUANTLAB})
    (publie,) = sortie["publies"]
    assert publie["seq"] == 1 and publie["source"] == QUANTLAB and publie["destinataires"] == [COCKPIT]
    assert sortie["deja_publies"] == [] and sortie["refuses"] == [] and sortie["integrite"]["valide"]
    assert sortie["integrite"]["tete"] == publie["empreinte"] and sortie["coeur"]["niveau"] == "rouge"
    assert sortie["coeur"]["depots"][QUANTLAB] == "rouge" and sortie["coeur"]["port"] == 8799
    export = json.loads(Path(sortie["resume"]).read_text(encoding="utf-8"))
    assert Path(sortie["resume"]) == tmp_path / "coffre" / "bus_federe_resume.json" and jau.verifier_signature(export)
    lecture = _appeler(usine, "lire_bus_federe", {"abonne": COCKPIT})
    (lu,) = lecture["evenements"]
    assert lecture["mode"] == "lecture" and lu["id"] == publie["id"] and lu["charge"]["niveau"] == "rouge"
    assert lu["charge"]["tests"]["echecs"] == 4 and lecture["integrite"]["entrees"] == 1 and "curseurs" not in lecture
    assert _appeler(usine, "lire_bus_federe", {"abonne": REVISION})["evenements"] == []
    livraison = _appeler(usine, "lire_bus_federe", {"abonne": COCKPIT, "consommer": True})
    assert livraison["mode"] == "consommation" and [e["id"] for e in livraison["evenements"]] == [publie["id"]]
    assert livraison["curseurs"]["alerte_sante_depot"] == 1 and not livraison["curseur_reinitialise"]
    assert _appeler(usine, "lire_bus_federe", {"abonne": COCKPIT, "consommer": True})["evenements"] == []
    discret = usine.publier_evenement_federe("telemetrie_finops", FINOPS, exporter=False)
    assert discret["resume"] is None and discret["publies"][0]["destinataires"] == [QUANTLAB, REVISION, CERVEAU]


def test_mcp_propage_un_anticorps_vers_les_autres_depots(usine, bus, tmp_path):
    sortie = usine.publier_evenement_federe("anticorps_immunitaire", BUG, source=REVISION, exporter=False)
    (publie,) = sortie["publies"]
    assert publie["reference"] == si.forger_anticorps(**BUG).id and publie["destinataires"] == [PORTFOLIO, QUANTLAB, CERVEAU]
    rejeu = usine.publier_evenement_federe("anticorps_immunitaire", BUG, source=REVISION, exporter=False)
    assert rejeu["publies"] == [] and rejeu["deja_publies"][0]["id"] == publie["id"]
    (recu,) = usine.lire_bus_federe(abonne=PORTFOLIO, types=["anticorps_immunitaire"])["evenements"]
    assert recu["charge"]["regle_or"] == BUG["regle_or"] and recu["source"] == REVISION
    registre = si.RegistreImmunitaire(tmp_path / "immunite")
    assert [a["id"] for a in bn.immuniser(PORTFOLIO, registre, bus)["acquis"]] == [publie["reference"]]
    assert registre.pour_fichiers(["src/moteur.py"])[0].regle_or == BUG["regle_or"]


def test_mcp_hypothese_tiree_du_registre_scelle(usine, bus, tmp_path, monkeypatch):
    pytest.importorskip("z3")
    monkeypatch.setenv("HYPOTHESES_CERTIFIEES_CHEMIN", str(tmp_path / "registre"))
    assert usine.publier_evenement_federe("hypothese_certifiee", exporter=False)["publies"] == []  # registre vide
    certifiee = usine.synthetiser_hypothese(formule=FORMULE, exporter=False)
    assert certifiee["certifiees"] == 1 and certifiee["hypotheses"][0]["nom"] == NOM
    for charge, source, fragment in ((hypothese(dsr=0.99), PORTFOLIO, "registre scellé"), ({"nom": NOM}, QUANTLAB, "registre scellé"),
                                     ({"nom": "hyp_ffffffffffff"}, PORTFOLIO, "absente du registre certifié")):
        with pytest.raises(usine.ToolError, match=fragment):
            usine.publier_evenement_federe("hypothese_certifiee", charge, source=source)
    assert not bus.journal.exists()  # une hypothèse déclarée, sans preuve au registre, ne monte pas sur le bus
    sortie = _appeler(usine, "publier_evenement_federe", {"type_evenement": "hypothese_certifiee",
                                                         "charge": {"nom": NOM}, "exporter": False})
    (publie,) = sortie["publies"]
    assert publie["reference"] == NOM and publie["destinataires"] == [QUANTLAB, COCKPIT]
    (recue,) = usine.lire_bus_federe(abonne=QUANTLAB, consommer=True)["evenements"]
    charge = recue["charge"]
    assert charge["formule"] == FORMULE and charge["preuve"] == "PROUVE" and charge["dsr"] >= 0.95
    assert charge["immunite"] >= 95 and charge["origine"] == "synthetique" and len(charge["code_sha256"]) == 64
    assert usine.publier_evenement_federe("hypothese_certifiee", exporter=False)["deja_publies"][0]["id"] == publie["id"]


def test_mcp_rejette_une_chaine_alteree(usine, bus):
    usine.publier_evenement_federe("telemetrie_finops", FINOPS, exporter=False)
    usine.publier_evenement_federe("alerte_sante_depot", SANTE, exporter=False)
    intact = lignes(bus)
    ecrire(bus, _recalculer(intact, 1, tokens_economises=999_999))  # réécriture complète, sans la clé
    lecture = usine.lire_bus_federe()
    assert lecture["evenements"] == [] and not lecture["integrite"]["valide"]
    assert lecture["integrite"]["rupture"] == {"ligne": 1, "motif": lecture["integrite"]["rupture"]["motif"]}
    assert "signature invalide" in lecture["integrite"]["rupture"]["motif"] and lecture["integrite"]["rejetees"] == 2
    with pytest.raises(usine.ToolError, match="bus rejeté à la ligne 1"):
        usine.publier_evenement_federe("telemetrie_finops", FINOPS)
    with pytest.raises(usine.ToolError, match="bus rejeté à la ligne 1"):
        usine.lire_bus_federe(abonne=COCKPIT, consommer=True)
    with pytest.raises(usine.ToolError, match="bus rejeté"):
        asyncio.run(usine.serveur.call_tool("lire_bus_federe", {"abonne": COCKPIT, "consommer": True}))
    assert lignes(bus) == _recalculer(intact, 1, tokens_economises=999_999)


def test_mcp_refuse_les_demandes_invalides(usine, bus):
    refus = [(usine.publier_evenement_federe, {"type_evenement": "rumeur"}, "type inconnu"),
             (usine.publier_evenement_federe, {"type_evenement": "telemetrie_finops"}, "champ requis absent"),
             (usine.publier_evenement_federe, {"type_evenement": "alerte_sante_depot", "charge": SANTE,
                                               "source": "Ailleurs"}, "source inconnue"),
             (usine.publier_evenement_federe, {"type_evenement": "telemetrie_finops", "charge": FINOPS,
                                               "destinataires": ["Ailleurs"]}, "destinataire inconnu"),
             (usine.lire_bus_federe, {"limite": 0}, "limite"), (usine.lire_bus_federe, {"depuis": -1}, "depuis"),
             (usine.lire_bus_federe, {"abonne": "Ailleurs"}, "abonné inconnu"),
             (usine.lire_bus_federe, {"types": ["rumeur"]}, "type inconnu"),
             (usine.lire_bus_federe, {"consommer": True}, "exige un abonné"),
             (usine.lire_bus_federe, {"abonne": COCKPIT, "consommer": True, "depuis": 3}, "exige un abonné")]
    for outil, arguments, fragment in refus:
        with pytest.raises(usine.ToolError, match=fragment):
            outil(**arguments)
    with pytest.raises(usine.ToolError, match="type inconnu"):
        asyncio.run(usine.serveur.call_tool("publier_evenement_federe", {"type_evenement": "rumeur"}))
    assert not bus.journal.exists() and not bn.chemin_cle().exists()


# ------------------------------------------------------------------------------------- brique des contrats

def test_champs_requis_et_inconnus_nommes():
    """`_champs` porte les quatre contrats : elle nomme chaque champ fautif, l'absence d'un requis d'abord."""
    bn._champs({"a": 1, "b": 2}, ("a",), ("b",))
    bn._champs({}, ())
    with pytest.raises(bn.ErreurBus, match=r"champ requis absent \(a, c\)"):
        bn._champs({"b": 2}, ("a", "c"), ("b",))
    with pytest.raises(bn.ErreurBus, match=r"champ inconnu \(x, z\)"):
        bn._champs({"a": 1, "z": 0, "x": 0}, ("a",))
    with pytest.raises(bn.ErreurBus, match="champ requis absent"):
        bn._champs({"x": 0}, ("a",))
