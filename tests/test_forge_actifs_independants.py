"""Étape 104 : forge d'actifs, livrables exécutés pour de vrai, livraison Stripe et passeport Z3."""

from __future__ import annotations

import copy
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import z3

from src import explorateur_niches_100eur as en
from src import forge_actifs_independants as fo
from src import gouverneur_budget_agent as gb
from src import traceur_decisions_agent as td
from src import validateur_demande_reelle as vd

RACINE = Path(__file__).resolve().parent.parent
NICHES = {niche["id"]: niche for niche in en.catalogue_niches()}
FABRICABLES = [f"{base}-{marche}" for base in ("micro_outil_saas-2", "pack_actifs_numeriques-1", "automatisation_b2b-1") for marche in ("fr", "en")]
CALCULATEUR = {"champs": [{"nom": "prix", "libelle": "Prix de vente", "defaut": 20}, {"nom": "cout", "libelle": "Coût", "defaut": 8}],
               "resultats": [{"libelle": "Marge", "formule": "prix - cout", "unite": "EUR"},
                             {"libelle": "Taux", "formule": "-(cout - prix) / prix * 100", "unite": "%"}]}
VERT = {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": 160, "cout_eur": 0}
CLE_STRIPE = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"  # assemblée : aucun secret dans le dépôt
SECRET_WEBHOOK = "whsec_" + "essai0123456789abcdef"
NODE = shutil.which("node")
avec_node = pytest.mark.skipif(NODE is None, reason="node absent")


def _idee(niche: str = "micro_outil_saas-2-fr", **champs) -> dict:
    return {**NICHES[niche], "panier_moyen_eur": 19, **champs}


@pytest.fixture(scope="module")
def simulation() -> dict:
    return en.simuler_marche()


@pytest.fixture(scope="module")
def certifier(simulation):
    def fabriquer(idee: dict, capital=100, mesures=VERT, cle=None) -> dict:
        return vd.ValidateurDemandeReelle(capital, simulation=simulation, cle=cle).evaluer_traction_et_certifier_z3(idee, mesures)
    return fabriquer


@pytest.fixture(scope="module")
def forge() -> fo.ForgeActifsIndependants:
    return fo.ForgeActifsIndependants(vendeur=fo.vendeur_exemple())


@pytest.fixture(scope="module")
def modele(forge, certifier) -> dict:
    idee = _idee()
    return forge.forger_actif_cle_en_main(idee, certifier(idee))


@pytest.fixture
def package(modele) -> dict:
    return copy.deepcopy(modele)


def _forger(forge, certifier, idee: dict) -> dict:
    return forge.forger_actif_cle_en_main(idee, certifier(idee), idee["marche"].lower())


def _node(outil: str, expression: str):
    script = re.search(r"<script>(.*)</script>", outil, re.DOTALL)[1]
    sortie = subprocess.run([NODE, "-"], input=f"{script}\nconsole.log(JSON.stringify({expression}));", capture_output=True, encoding="utf-8",
                            timeout=60, check=True)
    return json.loads(sortie.stdout)


# --- le feu vert d'abord
@pytest.mark.parametrize("certificat", [None, {}, "FEU_VERT_BUDGET_30EUR", {"statut": vd.FEU_VERT}])
def test_refuse_sans_certificat(forge, certificat):
    with pytest.raises(fo.ErreurForge, match="FEU_VERT_BUDGET_30EUR"):
        forge.forger_actif_cle_en_main(_idee(), certificat)


@pytest.mark.parametrize("mesures", [
    {**VERT, "inscriptions": 0}, {"visiteurs_uniques": 20, "clics_cta": 5, "inscriptions": 3, "cout_eur": 0}, {**VERT, "cout_eur": 5}])
def test_refuse_un_test_qui_n_est_pas_au_vert(forge, certifier, mesures):
    certificat = certifier(_idee(), mesures=mesures)
    assert certificat["statut"] != vd.FEU_VERT
    for faux in (certificat, {**certificat, "statut": vd.FEU_VERT}):
        with pytest.raises(fo.ErreurForge, match="certificat"):
            forge.forger_actif_cle_en_main(_idee(), faux)


def test_refuse_le_certificat_d_une_autre_idee_ou_d_un_autre_marche(forge, certifier):
    certificat = certifier(_idee())
    for autre in (_idee(id="autre"), _idee(titre="Autre titre"), _idee("micro_outil_saas-2-en")):
        with pytest.raises(fo.ErreurForge, match="certificat"):
            forge.forger_actif_cle_en_main(autre, certificat)
    with pytest.raises(fo.ErreurForge, match="marché FR"):
        forge.forger_actif_cle_en_main(_idee(), certificat, "en")


def test_avec_une_cle_le_certificat_doit_etre_signe(certifier):
    cle = b"0123456789abcdef"
    forge = fo.ForgeActifsIndependants(vendeur=fo.vendeur_exemple(), cle=cle)
    with pytest.raises(fo.ErreurForge, match="certificat"):
        forge.forger_actif_cle_en_main(_idee(), certifier(_idee()))
    package = forge.forger_actif_cle_en_main(_idee(), certifier(_idee(), cle=cle))
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.PRET
    assert fo.verifier_passeport(passeport, package, cle)
    assert not fo.verifier_passeport(passeport, package, b"une autre cle de 16")


# --- package complet
@pytest.mark.parametrize("niche", FABRICABLES)
def test_package_complet_et_pret_en_francais_et_en_anglais(forge, certifier, niche):
    idee = _idee(niche)
    package = _forger(forge, certifier, idee)
    page, langue = package["page_vente"]["html"], niche[-2:]
    assert set(package) == set(fo.PackageActifForge.__annotations__)
    assert f'<html lang="{langue}">' in page and ("19,00 EUR TTC" if langue == "fr" else "19.00 EUR, taxes included") in page
    for section in ("cgv", "retractation", "confidentialite", "mentions-legales", "limites"):
        assert f'id="{section}"' in page
    assert "{{" not in page and "<script" not in page
    tunnel = package["tunnel_stripe"]
    assert (tunnel["produit"], tunnel["prix_eur"], tunnel["price"]["unit_amount"]) == (idee["titre"], 19.0, 1900)
    assert tunnel["webhook_livraison_auto"] is True and tunnel["intervention_humaine_requise"] is False
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.PRET, passeport["motifs"]
    assert passeport["certitude_z3"] == 1 and all(passeport["conformite"].values()) and passeport["alertes"] == []
    assert fo.verifier_passeport(json.loads(json.dumps(passeport)), json.loads(json.dumps(package)))


@pytest.mark.parametrize("niche", ["micro_outil_saas-1-fr", "pack_actifs_numeriques-2-fr", "contenu_affiliation-1-fr", "impression_a_la_demande-1-en",
                                   "api_donnees-1-fr"])
def test_refuse_ce_qu_aucun_atelier_ne_sait_fabriquer(forge, certifier, niche):
    with pytest.raises(fo.ErreurForge, match="aucun atelier"):
        _forger(forge, certifier, _idee(niche))


def test_sans_identite_du_vendeur_le_passeport_est_refuse(certifier):
    forge = fo.ForgeActifsIndependants()
    package = forge.forger_actif_cle_en_main(_idee(), certifier(_idee()))
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert package["a_completer"] == list(fo.CHAMPS_VENDEUR)
    assert passeport["statut"] == fo.REJET and passeport["conformite"]["mentions_legales"] is False
    assert passeport["obligations"]["conformite_et_pare_feu_sans_alerte"] == "REFUTEE"


def test_un_lien_stripe_de_test_n_est_pas_une_mise_en_ligne(certifier):
    forge = fo.ForgeActifsIndependants(vendeur={**fo.vendeur_exemple(), "lien_paiement": "https://buy.stripe.com/test_abc"})
    passeport = forge.auditer_et_certifier_actif_z3(forge.forger_actif_cle_en_main(_idee(), certifier(_idee())))
    assert passeport["statut"] == fo.REJET and any("mode test" in motif for motif in passeport["motifs"])


@pytest.mark.parametrize("vendeur", [{"siret": "x"}, {"nom": 3}, {"lien_paiement": "http://exemple.invalid"}, {"url_site": "javascript:alert(1)"}])
def test_vendeur_illisible(vendeur):
    with pytest.raises(fo.ErreurForge):
        fo.ForgeActifsIndependants(vendeur=vendeur)


def test_le_titre_est_echappe_partout(forge, certifier):
    idee = _idee(titre='</script><img src=x onerror="a()"> marge \'\'\' """', calculateur=CALCULATEUR)
    package = _forger(forge, certifier, idee)
    for page in (package["page_vente"]["html"], package["livrable"]["fichiers"]["outil.html"]):
        assert "<img" not in page and page.count("</script>") <= 1


# --- distillation locale
def test_distillation_sur_le_noeud_local_a_cout_nul(package):
    plan = package["distillation_finops"]
    assert (plan["url"], plan["port"], plan["route"], plan["modele"]) == ("http://127.0.0.1:8080", 8080, gb.LOCAL, gb.MODELE_LOCAL)
    assert "RX 6700 XT" in plan["noeud"] and plan["cout_marginal_eur_par_token"] == 0.0 and plan["affichage"] == "0.0000 EUR/token"
    recus = []

    def transport(_methode, url, corps, _delai):
        recus.append((url, corps))
        return {"choices": [{"message": {"content": "ok"}}], "usage": {}}

    texte, _, _ = gb.ServeurLocal(plan["url"], transport=transport, hors_ligne=False).generer(plan["messages"], plan["sortie_max"], 5)
    assert texte == "ok" and recus[0][0] == "http://127.0.0.1:8080/v1/chat/completions" and recus[0][1]["messages"] == plan["messages"]


@pytest.mark.parametrize(("champ", "valeur"), [("cout_marginal_eur_par_token", 0.000001), ("url", "https://api.exemple.invalid"), ("route", "cloud")])
def test_un_token_payant_ou_distant_est_rejete(forge, package, champ, valeur):
    package["distillation_finops"][champ] = valeur
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.REJET and passeport["obligations"]["production_locale_a_cout_nul"] == "REFUTEE"


# --- pare-feu
@pytest.mark.parametrize("secret", [CLE_STRIPE, SECRET_WEBHOOK, "paul.durand" + "@" + "client.fr", "06 12 34 56 78"])
def test_une_fuite_bloque_le_passeport_et_l_ecriture(forge, package, tmp_path, secret):
    package["livrable"]["fichiers"]["outil.html"] += f"<!-- {secret} -->"
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.REJET and passeport["faits"]["alertes"] >= 1
    assert secret not in json.dumps(passeport)
    with pytest.raises(fo.ErreurForge, match="pare-feu"):
        forge.deployer_en_bac_a_sable(package, tmp_path / "sortie")
    assert not (tmp_path / "sortie").exists()


def test_une_cle_placee_dans_l_identite_du_vendeur_reste_une_fuite(certifier):
    forge = fo.ForgeActifsIndependants(vendeur={**fo.vendeur_exemple(), "statut": CLE_STRIPE})
    passeport = forge.auditer_et_certifier_actif_z3(forge.forger_actif_cle_en_main(_idee(), certifier(_idee())))
    assert passeport["statut"] == fo.REJET and "cle_api" in {a["categorie"] for a in passeport["alertes"]}


@pytest.mark.parametrize("promesse", [
    "Revenus garantis dès le premier mois", "Résultat 100 % garanti", "Gagnez jusqu'à 3 000 € par mois", "Sans aucun risque", "Plus que 3 places !",
    "12 000 clients satisfaits", "Certifié par la CNIL", "Devenez riche", "Guaranteed income", "Make $500 a day", "Risk-free", "Only 2 spots left",
    "Approved by the government", "Reve<b>nus gara</b>ntis", "Vendez sans déclarer"])
def test_une_promesse_trompeuse_ou_illegale_est_bloquee(forge, package, promesse):
    package["page_vente"]["html"] = package["page_vente"]["html"].replace("<h1>", f"<h1>{promesse}. ", 1)
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.REJET and any(a["categorie"].startswith("promesse_") for a in passeport["alertes"])


@pytest.mark.parametrize("phrase", ["La garantie légale de conformité s'applique", "Résultats non garantis", "Make a copy of the file", "Il reste 3 étapes"])
def test_une_phrase_honnete_passe(package, phrase):
    package["livrable"]["usage"] = phrase
    assert fo.scanner_package(package) == []


# --- conformité relevée dans la page
@pytest.mark.parametrize(("avant", "apres", "exigence"), [
    ('id="cgv"', 'id="x"', "mentions_legales"), ("SIREN 000 000 000", "", "mentions_legales"), ("19,00 EUR TTC", "9,00 EUR TTC", "mentions_legales"),
    ("https://buy.stripe.com/exemple", "https://ailleurs.invalid", "mentions_legales"), ('type="checkbox" required', 'type="checkbox"', "retractation"),
    ('id="confidentialite"', 'id="x"', "donnees_personnelles"), ("</main>", '<img src="https://x.invalid/p.gif"></main>', "donnees_personnelles"),
    ("</main>", '<input type="email" name="a"></main>', "prospection_consentie"), ("comme", "comme", "")])
def test_chaque_exigence_legale_est_lue_dans_la_page(forge, package, avant, apres, exigence):
    package["page_vente"]["html"] = package["page_vente"]["html"].replace(avant, apres)
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == (fo.REJET if exigence else fo.PRET)
    assert [nom for nom, tenu in passeport["conformite"].items() if not tenu] == ([exigence] if exigence else [])


# --- règle Z3
def test_la_regle_est_prouvee_pour_toute_valeur():
    preuve = fo.prouver_regle()
    assert preuve["prouve"] and len(preuve["theoremes"]) == 7 and all(preuve["temoins"].values())


@pytest.mark.parametrize("retiree", range(6))
def test_la_preuve_echoue_si_l_on_retire_une_obligation(monkeypatch, retiree):
    regle = fo._regle

    def affaiblie(*symboles):
        obligations, _ = regle(*symboles)
        return obligations, z3.And(*[o for rang, o in enumerate(obligations.values()) if rang != retiree])

    monkeypatch.setattr(fo, "_regle", affaiblie)
    assert not fo.prouver_regle()["prouve"]


@pytest.mark.parametrize(("cout", "capital", "certifie", "statut"), [
    (25, 100, 100, fo.PRET), (25.01, 100, 105, fo.REJET), (30, 105, 105, fo.PRET), (30.01, 500, 500, fo.REJET), (30, 104.99, 105, fo.REJET),
    (0, 75, 100, fo.PRET), (0, 74.99, 100, fo.REJET), (26, 500, 100, fo.REJET)])
def test_plafond_de_30_eur_et_plancher_de_75_eur(forge, certifier, cout, capital, certifie, statut):
    idee = _idee(couts_lancement_eur={"nom_de_domaine": cout})
    package = forge.forger_actif_cle_en_main(idee, certifier(idee, capital=certifie))
    passeport = forge.auditer_et_certifier_actif_z3(package, capital)
    assert passeport["statut"] == statut
    assert (passeport["obligations"]["cout_total_au_plus_30_eur"] == "DEMONTREE") == (cout <= 30)
    assert (passeport["obligations"]["capital_residuel_au_moins_75_eur"] == "DEMONTREE") == (round(capital - cout, 2) >= 75)


def test_un_total_minore_a_la_main_ne_trompe_pas_l_audit(forge, package):
    package["couts_lancement_eur"]["publicite"] = 40.0
    assert forge.auditer_et_certifier_actif_z3(package, 500)["cout_total_eur"] == 61.0
    package["couts_lancement_eur"]["publicite"], package["cout_total_eur"] = 0.0, 45.0
    assert forge.auditer_et_certifier_actif_z3(package, 500)["obligations"]["cout_total_au_plus_30_eur"] == "REFUTEE"


@pytest.mark.parametrize("sabotage", [
    lambda t: t.update(intervention_humaine_requise=True), lambda t: t.update(webhook_livraison_auto=False), lambda t: t.update(webhook_livraison_auto="oui"),
    lambda t: t.update(script_livraison="pass\n"), lambda t: t["payment_link"].update(metadata={})])
def test_une_livraison_non_automatique_est_rejetee(forge, package, sabotage):
    sabotage(package["tunnel_stripe"])
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert passeport["statut"] == fo.REJET and passeport["obligations"]["livraison_100_pct_automatisee"] == "REFUTEE"


def test_un_certificat_change_apres_coup_est_rejete(forge, package):
    package["certificat_smoke"]["budget_max_eur"] = 30.0
    assert forge.auditer_et_certifier_actif_z3(package)["obligations"]["feu_vert_du_test_et_budget_ouvert"] == "REFUTEE"


def test_le_passeport_ne_vaut_que_pour_ce_package(forge, package):
    passeport = forge.auditer_et_certifier_actif_z3(package)
    assert re.fullmatch(r"[0-9a-f]{64}", passeport["empreinte"]) and fo.verifier_passeport(passeport, package)
    assert not fo.verifier_passeport({**passeport, "capital_residuel_eur": 99.0}, package)
    faux = {**passeport, "faits": {**passeport["faits"], "cout_centimes": 9_000}}
    assert not fo.verifier_passeport({**faux, "empreinte": fo._sceau(faux)}, package)
    package["page_vente"]["html"] += " "
    assert not fo.verifier_passeport(passeport, package)
    assert not fo.verifier_passeport({}, package)


@pytest.mark.parametrize("champ", ["tunnel_stripe", "livrable", "certificat_smoke", "cout_total_eur"])
def test_un_package_incomplet_leve_une_erreur_claire(forge, package, champ):
    del package[champ]
    with pytest.raises(fo.ErreurForge, match="incomplet"):
        forge.auditer_et_certifier_actif_z3(package)


# --- écriture
def test_ecrit_les_fichiers_et_le_manifeste(forge, package, tmp_path):
    dossier = tmp_path / "actif"
    rendu = forge.deployer_en_bac_a_sable(package, dossier)
    assert {f.name for f in dossier.iterdir()} == {"index.html", "livrable.json", "outil.html", "livraison_stripe.py", "manifeste_sha256.json"}
    for nom, fiche in json.loads((dossier / fo.MANIFESTE).read_text(encoding="utf-8"))["fichiers"].items():
        assert hashlib.sha256((dossier / nom).read_bytes()).hexdigest() == fiche["sha256"] == rendu["fichiers"][nom]["sha256"]
    assert {n: f["sha256"] for n, f in rendu["fichiers"].items()} == forge.auditer_et_certifier_actif_z3(package)["fichiers_sha256"]
    assert fo.verifier_deploiement(dossier)
    assert forge.deployer_en_bac_a_sable(package, dossier)["empreinte"] == rendu["empreinte"]  # rejouable
    (dossier / "index.html").write_text("autre", encoding="utf-8")
    assert not fo.verifier_deploiement(dossier) and not fo.verifier_deploiement(tmp_path)


def test_n_ecrase_pas_le_dossier_d_un_autre(forge, package, tmp_path):
    (tmp_path / "notes.txt").write_text("à garder", encoding="utf-8")
    with pytest.raises(fo.ErreurForge, match="occupé"):
        forge.deployer_en_bac_a_sable(package, tmp_path)
    assert [f.name for f in tmp_path.iterdir()] == ["notes.txt"]


@pytest.mark.parametrize("nom", ["../evade.html", "index.html", "a/b.txt", "x.exe", "C:x.txt"])
def test_refuse_un_nom_de_fichier_dangereux(forge, package, tmp_path, nom):
    package["livrable"]["fichiers"][nom] = "x"
    with pytest.raises(fo.ErreurForge, match="nom de fichier"):
        forge.deployer_en_bac_a_sable(package, tmp_path / "d")


# --- le serveur de livraison, tel qu'il est écrit
@pytest.fixture
def serveur(forge, package, tmp_path, monkeypatch):
    forge.deployer_en_bac_a_sable(package, tmp_path / "site")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET_WEBHOOK)
    monkeypatch.setenv("LIVRAISON_BASE", str(tmp_path / "ventes.sqlite3"))
    spec = importlib.util.spec_from_file_location("livraison_forgee", tmp_path / "site" / "livraison_stripe.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _appeler(serveur, methode: str, chemin: str, requete: str = "", corps: bytes = b"", signature: str = "") -> tuple[int, dict, bytes]:
    vu = {}
    contenu = b"".join(serveur.application(
        {"REQUEST_METHOD": methode, "PATH_INFO": chemin, "QUERY_STRING": requete, "CONTENT_LENGTH": str(len(corps)), "wsgi.input": io.BytesIO(corps),
         "HTTP_STRIPE_SIGNATURE": signature}, lambda etat, entetes: vu.update(etat=int(etat[:3]), entetes=dict(entetes))))
    return vu["etat"], vu["entetes"], contenu


def _signer(corps: bytes, instant: int | None = None, secret: str = SECRET_WEBHOOK) -> str:
    instant = int(time.time()) if instant is None else instant
    return f"t={instant},v1={hmac.new(secret.encode(), f'{instant}.'.encode() + corps, hashlib.sha256).hexdigest()}"


def _evenement(session: str, actif: str = "micro_outil_saas-2-fr", etat: str = "paid", genre: str = "checkout.session.completed") -> bytes:
    return json.dumps({"type": genre, "data": {"object": {"id": session, "payment_status": etat, "metadata": {"actif": actif}}}}).encode()


def test_un_achat_paye_est_livre_sans_humain(serveur, package):
    assert _appeler(serveur, "GET", "/")[2].decode() == package["page_vente"]["html"]
    assert _appeler(serveur, "GET", "/livraison", "session_id=cs_1")[0] == 402
    corps = _evenement("cs_1")
    for _ in range(2):  # Stripe peut envoyer deux fois le même évènement
        assert _appeler(serveur, "POST", "/stripe/webhook", corps=corps, signature=_signer(corps))[0] == 200
    etat, entetes, archive = _appeler(serveur, "GET", "/livraison", "session_id=cs_1")
    assert etat == 200 and entetes["Cache-Control"] == "no-store"
    with zipfile.ZipFile(io.BytesIO(archive)) as contenu:
        assert {n: contenu.read(n).decode() for n in contenu.namelist()} == package["livrable"]["fichiers"]
    for chemin in ("/livrable.json", "/outil.html", "/ventes.sqlite3", "/../livrable.json"):
        assert _appeler(serveur, "GET", chemin)[0] == 404


def test_rien_n_est_livre_sans_paiement_authentique(serveur):
    corps = _evenement("cs_2")
    for signature in ("", "t=1,v1=", _signer(corps, secret="autre"), _signer(corps, int(time.time()) - 900), _signer(b"autre"), "t=\u00b2,v1=\u00e9"):
        assert _appeler(serveur, "POST", "/stripe/webhook", corps=corps, signature=signature)[0] == 400
    for ignore in (_evenement("cs_2", etat="unpaid"), _evenement("cs_2", actif="autre"), _evenement("cs_2", genre="charge.refunded"), b"[]", b"x"):
        assert _appeler(serveur, "POST", "/stripe/webhook", corps=ignore, signature=_signer(ignore))[0] == 200
    assert _appeler(serveur, "GET", "/livraison", "session_id=cs_2")[0] == _appeler(serveur, "GET", "/livraison")[0] == 402


def test_l_acces_expire_et_le_secret_est_obligatoire(serveur, monkeypatch):
    corps = _evenement("cs_3")
    _appeler(serveur, "POST", "/stripe/webhook", corps=corps, signature=_signer(corps))
    plus_tard = time.time() + (fo.JOURS_ACCES + 1) * 86_400
    monkeypatch.setattr(serveur.time, "time", lambda: plus_tard)
    assert _appeler(serveur, "GET", "/livraison", "session_id=cs_3")[0] == 402
    monkeypatch.delenv("STRIPE_WEBHOOK_SECRET")
    assert _appeler(serveur, "POST", "/stripe/webhook", corps=corps, signature=_signer(corps, int(plus_tard), ""))[0] == 400


# --- les livrables fonctionnent
RELEVE = ('\ufeffCompte;000\n\nDate;Libellé;Débit;Crédit\n03/01/2027;"Loyer; janvier";-1 234,56;\n04/01/2027;=SOMME(A1);;2.000,00\n'
          '31/02/2027;Date fausse;5,00;\n05/01/2027;Montant faux;abc;\n')


@avec_node
def test_le_convertisseur_francais_equilibre_chaque_operation(package):
    rendu = _node(package["livrable"]["fichiers"]["outil.html"], f"convertir({json.dumps(RELEVE)}, 'jma')")
    lignes = rendu["csv"].split("\r\n")
    assert lignes[0] == "Date;Compte;Libelle;Debit;Credit"
    assert lignes[1:3] == ['03/01/2027;512000;"Loyer; janvier";;1234,56', '03/01/2027;471000;"Loyer; janvier";1234,56;']
    assert lignes[3:5] == ["04/01/2027;512000;'=SOMME(A1);2000,00;", "04/01/2027;471000;'=SOMME(A1);;2000,00"]
    assert (rendu["converties"], rendu["total"]) == (2, "765,44")
    assert [(r["ligne"], r["motif"]) for r in rendu["rejets"]] == [(6, "date illisible"), (7, "montant illisible")]


@avec_node
def test_le_convertisseur_anglais_et_ses_refus(forge, certifier):
    outil = _forger(forge, certifier, _idee("micro_outil_saas-2-en"))["livrable"]["fichiers"]["outil.html"]
    source = 'Date,Description,Amount\n01/31/2027,"Rent, ""Jan""","-1,234.50"\n2027-02-01,Sale,$20\n'
    rendu = _node(outil, f"convertir({json.dumps(source)}, 'mja')")
    assert rendu["csv"] == 'Date,Description,Amount\r\n01/31/2027,"Rent, ""Jan""",-1234.50\r\n02/01/2027,Sale,20.00\r\n'
    assert rendu["total"] == "-1214.50" and rendu["rejets"] == []
    assert "erreur" in _node(outil, "convertir('Date,Description,Debit/Credit,Amount\\n', 'mja')")
    montants = {"1.234": 123400, "1 234,5": 123450, "(12.30)": -1230, "12,30-": -1230, "0.125": None, "1,2,3": None, "": None, "1.234.567,89": 123456789}
    assert _node(outil, f"{json.dumps(list(montants))}.map(centimes)") == list(montants.values())


@avec_node
def test_le_calculateur_donne_les_memes_nombres_que_python(forge, certifier):
    package = _forger(forge, certifier, _idee(titre="Calculateur de marge", calculateur=CALCULATEUR))
    livrable = package["livrable"]
    assert livrable["exemple"] == {"entrees": [20.0, 8.0], "resultats": [12.0, 60.0]}
    assert _node(livrable["fichiers"]["outil.html"], "calculer([20, 8])") == [12, 60]
    assert _node(livrable["fichiers"]["outil.html"], "calculer([0, 8])") == [-8, None]
    assert forge.auditer_et_certifier_actif_z3(package)["statut"] == fo.PRET


@pytest.mark.parametrize("formule", ["__import__('os')", "prix ** 9", "prix.real", "inconnu + 1", "alert(1)", "prix +", "", "1e400", "[prix]", "True"])
def test_une_formule_hors_du_langage_est_refusee(forge, certifier, formule):
    calculateur = {**CALCULATEUR, "resultats": [{"libelle": "R", "formule": formule}]}
    with pytest.raises(fo.ErreurForge, match="formule"):
        _forger(forge, certifier, _idee(calculateur=calculateur))


@pytest.mark.parametrize("langue", ["fr", "en"])
def test_les_modeles_de_chantier_se_calculent(forge, certifier, langue):
    fichiers = _forger(forge, certifier, _idee(f"pack_actifs_numeriques-1-{langue}"))["livrable"]["fichiers"]
    grille = [ligne.split(";" if langue == "fr" else ",") for ligne in fichiers["budget.csv"].lstrip("\ufeff").splitlines()]
    assert len({len(ligne) for ligne in grille}) == 1
    grille[1][1], grille[1][2], grille[1][4], grille[2][1], grille[2][2] = "2", "100", "150", "1", "50"

    def valeur(cellule: str) -> float:
        texte = grille[int(cellule[1:]) - 1][ord(cellule[0]) - ord("A")]
        if not texte.startswith("="):
            return float(texte)
        return eval(re.sub(r"[A-Z]\d+", lambda m: repr(valeur(m[0])), texte[1:]))

    total = len(grille)
    assert (valeur(f"D{total}"), valeur(f"E{total}"), valeur(f"F{total}")) == (250, 150, 100)


def test_le_script_d_alerte_ne_tait_aucun_echec(forge, certifier, tmp_path, monkeypatch, capsys):
    fichiers = _forger(forge, certifier, _idee("automatisation_b2b-1-fr"))["livrable"]["fichiers"]
    (tmp_path / "automatisation.py").write_text(fichiers["automatisation.py"], encoding="utf-8")
    (tmp_path / "domaines.txt").write_text("# liste\nA.example\nb.example # note\na.example\n", encoding="utf-8")
    spec = importlib.util.spec_from_file_location("alertes_forgees", tmp_path / "automatisation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    maintenant = datetime(2027, 1, 1, tzinfo=UTC)
    dates = {"a.example": maintenant + timedelta(days=90), "b.example": maintenant + timedelta(days=10)}

    def panne(_hote):
        raise OSError("hors ligne")

    hotes = module.lire_hotes(tmp_path / "domaines.txt")
    assert hotes == ["a.example", "b.example"]
    lignes = module.controler(hotes, 30, maintenant, {"certificat": dates.__getitem__, "domaine": panne})
    assert [ligne["etat"] for ligne in lignes] == ["OK", "ALERTE", "ALERTE", "ALERTE"] and "hors ligne" in lignes[1]["detail"]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(module, "expiration_certificat", lambda _hote: datetime.now(UTC) + timedelta(days=90))
    monkeypatch.setattr(module, "expiration_domaine", lambda _hote: datetime.now(UTC) + timedelta(days=400))
    assert module.main(["domaines.txt"]) == 0
    monkeypatch.setattr(module, "expiration_domaine", panne)
    assert module.main(["domaines.txt"]) == 1 and (tmp_path / "alertes.csv").read_text(encoding="utf-8-sig").startswith("hote;controle")
    assert "ALERTE b.example" in capsys.readouterr().out


# --- traces et démonstration
def test_les_trois_operations_laissent_une_trace_verifiable(certifier, tmp_path):
    traceur = td.TraceurDecisions("essai")
    forge = fo.ForgeActifsIndependants(vendeur=fo.vendeur_exemple(), traceur=traceur)
    with traceur.span("mission", "MISSION"):
        package = forge.forger_actif_cle_en_main(_idee(), certifier(_idee()))
        forge.auditer_et_certifier_actif_z3(package)
        forge.deployer_en_bac_a_sable(package, tmp_path / "s")
    trace = traceur.trace()
    assert {s.nom for s in trace.spans} >= {"forge.forger_actif", "forge.certifier_actif", "forge.deployer_bac_a_sable"}
    assert td.verifier_integrite_trace_z3(trace).valide


def test_la_demonstration_s_affiche_en_cp1252():
    sortie = subprocess.run([sys.executable, "-m", "src.forge_actifs_independants"], cwd=RACINE, capture_output=True, timeout=180,
                            env={**os.environ, "PYTHONIOENCODING": "cp1252"}, check=True).stdout.decode("cp1252")
    assert sortie.isascii() and sortie.count(fo.PRET) == sortie.count(fo.REJET) == 3


def test_identifiants_aleatoires_sans_fausse_alerte():
    """Un identifiant de trace sur mille environ ressemble à un numéro de téléphone : le passeport était alors refusé au hasard."""
    trace, sceau = f"00-0612345678{'a' * 22}-{'b' * 16}-01", "0612345678" + "a" * 54
    identifiants = {"traceparent": trace, "empreinte": sceau}
    assert fo.scanner_package({**identifiants, "certificat_smoke": {**identifiants, "signature": sceau}}) == []
    for ailleurs in ({"titre": trace}, {"traceparent": "0612345678"}, {"empreinte": sceau + " 06 12 34 56 78"},
                     {"certificat_smoke": {"titre": sceau}}, {"livrable": {"traceparent": trace}}):
        assert [a["categorie"] for a in fo.scanner_package(ailleurs)] == ["telephone"], ailleurs
