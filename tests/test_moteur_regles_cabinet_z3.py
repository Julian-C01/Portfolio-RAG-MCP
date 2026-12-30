"""Moteur de règles du cabinet (étape 121) : profil exigé, écritures prouvées par Z3, doutes escaladés."""

from __future__ import annotations

import random
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from src import moteur_regles_cabinet_z3 as mr
from src.moteur_regles_cabinet_z3 import (
    ESCALADE,
    PRET,
    REJET,
    FormeJuridique,
    LigneEcritureFec,
    MoteurReglesCabinetZ3,
    ProfilDossierClient,
    RegimeTva,
    SecteurSpecifique,
    StatutDirigeant,
)

ST = "SOUS_TRAITANCE_BTP"
MOTEUR = MoteurReglesCabinetZ3()


def profil(**champs) -> ProfilDossierClient:
    base = ProfilDossierClient(
        dossier_id="DOS-001",
        forme_juridique=FormeJuridique.SAS,
        regime_tva=RegimeTva.REEL_NORMAL_DEBITS,
        statut_dirigeant=StatutDirigeant.ASSIMILE_SALARIE,
        secteur=SecteurSpecifique.GENERAL,
        idcc_convention="1486",
        exercice_debut="2026-01-01",
        exercice_fin="2026-12-31",
    )
    return replace(base, **champs)


def ligne(compte, debit=0.0, credit=0.0, taux=None, nature="STANDARD", libelle="Pièce", jour="2026-03-15",
          journal="OD"):  # fmt: skip
    return LigneEcritureFec(journal, jour, compte, libelle, debit, credit, taux, nature)


def vente(taux=20.0, **champs):
    return [
        ligne("411000", debit=1200.0, **champs),
        ligne("707000", credit=1000.0, taux=taux, **champs),
        ligne("445710", credit=200.0, taux=taux, **champs),
    ]


def audit(lignes, **champs):
    return MOTEUR.verifier_lot_ecritures(profil(**champs), lignes)


def attendu(resultat, statut, reference=None, extrait=None):
    assert resultat.statut == statut, resultat.anomalies
    assert resultat.valide_z3 is (statut == PRET)
    assert bool(resultat.anomalies) is (statut != PRET)
    if reference:
        assert reference in resultat.references_normatives
    if extrait:
        assert any(extrait in a for a in resultat.anomalies), resultat.anomalies


# --------------------------------------------------------------------------- partie double


def test_vente_equilibree_prete_au_brouillard():
    attendu(audit(vente()), PRET, mr.REF_PARTIE_DOUBLE)


def test_desequilibre_d_un_centime_rejete():
    lignes = vente()
    lignes[0].debit = 1200.01
    attendu(audit(lignes), REJET, mr.REF_PARTIE_DOUBLE, "débit - crédit = 0.01 EUR")


def test_bruit_binaire_des_flottants_absorbe():
    lignes = [ligne("607000", debit=0.1), ligne("607000", debit=0.2), ligne("401000", credit=0.1 + 0.2)]
    attendu(audit(lignes), PRET)


@pytest.mark.parametrize("montant", [33.333, float("nan"), float("inf"), 1e15, "100", None, True])
def test_montant_illisible_rejete(montant):
    attendu(audit([ligne("607000", debit=montant), ligne("401000", credit=montant)]), REJET, mr.REF_FEC)


def test_debit_et_credit_sur_la_meme_ligne_rejete():
    lignes = [ligne("607000", debit=100.0, credit=100.0)]
    attendu(audit(lignes), REJET, extrait="débit et crédit servis en même temps")


def test_montants_negatifs_equilibres_rejetes():
    lignes = [ligne("607000", debit=-50.0), ligne("401000", credit=-50.0)]
    attendu(audit(lignes), REJET, extrait="montant négatif")


def test_lot_vide_rejete():
    attendu(audit([]), REJET, extrait="Lot vide")


def test_ligne_sans_montant_escaladee():
    attendu(audit([*vente(), ligne("471000")]), ESCALADE, extrait="sans montant")


def test_pieces_desequilibrees_qui_se_compensent_escaladees():
    lignes = [ligne("607000", debit=80.0, jour="2026-03-15"), ligne("401000", credit=80.0, jour="2026-03-16")]
    attendu(audit(lignes), ESCALADE, extrait="pièces à rapprocher")


@pytest.mark.parametrize("compte", ["", "44 5710", " 445710", "TVA", "912000", "４４５７10", 445710])
def test_compte_mal_forme_rejete(compte):
    attendu(audit([ligne(compte, debit=1.0), ligne("401000", credit=1.0)]), REJET, mr.REF_FEC, "plan comptable")


# --------------------------------------------------------------------------- exercice


@pytest.mark.parametrize("jour", ["2025-12-31", "2027-01-01"])
def test_hors_exercice_rejete(jour):
    attendu(audit(vente(jour=jour)), REJET, mr.REF_EXERCICE, "hors exercice")


@pytest.mark.parametrize("jour", ["2026-01-01", "2026-12-31"])
def test_bornes_de_l_exercice_incluses(jour):
    attendu(audit(vente(jour=jour)), PRET)


@pytest.mark.parametrize("jour", ["15/03/2026", "20260315", "2026-02-30", "", None])
def test_date_illisible_rejetee(jour):
    attendu(audit(vente(jour=jour)), REJET, extrait="date illisible")


# --------------------------------------------------------------------------- profil


@pytest.mark.parametrize(
    "champs",
    [
        {"dossier_id": "  "},
        {"forme_juridique": None},
        {"regime_tva": "FRANCHISE_BASE_293B"},
        {"statut_dirigeant": None},
        {"secteur": None},
        {"exercice_debut": ""},
        {"exercice_debut": "2027-01-01"},
    ],
)
def test_profil_incomplet_escalade_avant_toute_regle(champs):
    desequilibre = [ligne("607000", debit=1.0)]
    attendu(audit(desequilibre, **champs), ESCALADE, extrait="Profil inco")


@pytest.mark.parametrize(
    ("forme", "statut"),
    [
        (FormeJuridique.SASU, StatutDirigeant.TNS_GERANT_MAJORITAIRE),
        (FormeJuridique.EI_BNC, StatutDirigeant.ASSIMILE_SALARIE),
    ],
)
def test_statut_incompatible_avec_la_forme_escalade(forme, statut):
    attendu(audit(vente(), forme_juridique=forme, statut_dirigeant=statut), ESCALADE, mr.REF_DIRIGEANT)


# --------------------------------------------------------------------------- TVA


def test_franchise_compte_4457_rejete():
    resultat = audit(vente(taux=None), regime_tva=RegimeTva.FRANCHISE_BASE_293B)
    attendu(resultat, REJET, "Art. 293 B CGI", "TVA interdite en franchise")


def test_franchise_taux_seul_rejete():
    lignes = [ligne("411000", debit=100.0), ligne("706000", credit=100.0, taux=20.0)]
    attendu(audit(lignes, regime_tva=RegimeTva.FRANCHISE_BASE_293B), REJET, "Art. 293 B CGI")


@pytest.mark.parametrize("taux", [None, 0.0])
def test_franchise_sans_tva_prete(taux):
    lignes = [ligne("411000", debit=100.0), ligne("706000", credit=100.0, taux=taux)]
    attendu(audit(lignes, regime_tva=RegimeTva.FRANCHISE_BASE_293B), PRET)


def test_franchise_tva_deductible_escaladee():
    lignes = [ligne("607000", debit=100.0), ligne("445660", debit=20.0), ligne("401000", credit=120.0)]
    attendu(audit(lignes, regime_tva=RegimeTva.FRANCHISE_BASE_293B), ESCALADE, mr.REF_FRANCHISE_DEDUCTION)


def test_exonere_avec_tva_escalade():
    attendu(audit(vente(), regime_tva=RegimeTva.EXONERE), ESCALADE, mr.REF_TVA_FACTUREE)


@pytest.mark.parametrize("taux", [19.6, 0.2])
def test_taux_inconnu_escalade(taux):
    attendu(audit(vente(taux=taux)), ESCALADE, mr.REF_TAUX)


def test_nature_inconnue_escaladee():
    attendu(audit(vente(nature="SOUS_TRAITANCE")), ESCALADE, extrait="nature d'opération inconnue")


def test_regime_simplifie_supprime_en_2027():
    exercice = {"exercice_debut": "2026-07-01", "exercice_fin": "2027-06-30"}
    simplifie = {"regime_tva": RegimeTva.REEL_SIMPLIFIE, **exercice}
    attendu(audit(vente(jour="2026-12-31"), **simplifie), PRET)
    attendu(audit(vente(jour="2027-01-01"), **simplifie), ESCALADE, mr.REF_FIN_SIMPLIFIE)


def test_recodification_cibs_citee_a_partir_de_2027_seulement():
    champs = {
        "regime_tva": RegimeTva.FRANCHISE_BASE_293B,
        "exercice_debut": "2026-07-01",
        "exercice_fin": "2027-06-30",
    }
    attendu(audit(vente(jour="2027-02-01"), **champs), REJET, mr.REF_CIBS)
    assert mr.REF_CIBS not in audit(vente(jour="2026-12-31"), **champs).references_normatives


# --------------------------------------------------------------------------- encaissements


def prestation(libelle="Mission de conseil", nature="STANDARD"):
    return [
        ligne("411000", debit=1200.0),
        ligne("706000", credit=1000.0, taux=20.0, libelle=libelle, nature=nature),
        ligne("445710", credit=200.0, taux=20.0),
    ]


@pytest.mark.parametrize(
    ("libelle", "nature"),
    [
        ("Mission de conseil", "STANDARD"),
        ("Mission de conseil", "PRESTATION_SERVICES"),
        ("Mission non encaissée", "PRESTATION_SERVICES"),
        ("En attente d'encaissement", "PRESTATION_SERVICES"),
        ("Honoraires à encaisser", "PRESTATION_SERVICES"),
    ],
)
def test_prestation_aux_encaissements_sans_preuve_escaladee(libelle, nature):
    resultat = audit(prestation(libelle, nature), regime_tva=RegimeTva.REEL_NORMAL_ENCAISSEMENTS)
    attendu(resultat, ESCALADE, mr.REF_ENCAISSEMENTS)


@pytest.mark.parametrize(
    ("libelle", "nature"),
    [("Mission", "PRESTATION_SERVICES_ENCAISSEE"), ("Encaissement facture 12 du 15/03", "PRESTATION_SERVICES")],
)
def test_prestation_encaissee_prete(libelle, nature):
    attendu(audit(prestation(libelle, nature), regime_tva=RegimeTva.REEL_NORMAL_ENCAISSEMENTS), PRET)


def test_prestation_aux_debits_et_vente_de_biens_aux_encaissements_pretes():
    attendu(audit(prestation()), PRET)
    attendu(audit(vente(), regime_tva=RegimeTva.REEL_NORMAL_ENCAISSEMENTS), PRET)


# --------------------------------------------------------------------------- BTP

BTP = {"secteur": SecteurSpecifique.BTP_AUTOLIQUIDATION}


def achat_sous_traitance(autoliquide: bool):
    fournisseur = 1000.0 if autoliquide else 1200.0
    lignes = [
        ligne("604000", debit=1000.0, taux=20.0, nature=ST),
        ligne("445660", debit=200.0, taux=20.0, nature=ST),
        ligne("401000", credit=fournisseur, nature=ST),
    ]
    return lignes + ([ligne("445710", credit=200.0, taux=20.0, nature=ST)] if autoliquide else [])


def test_btp_tva_facturee_par_le_sous_traitant_rejetee():
    lignes = [
        ligne("411000", debit=1200.0, nature=ST),
        ligne("704000", credit=1000.0, taux=20.0, nature=ST),
        ligne("445710", credit=200.0, nature=ST),
    ]
    attendu(audit(lignes, **BTP), REJET, "Art. 283-2 nonies CGI", "au lieu de l'autoliquidation")


def test_btp_tva_deduite_sans_autoliquidation_rejetee():
    attendu(audit(achat_sous_traitance(autoliquide=False), **BTP), REJET, mr.REF_AUTOLIQUIDATION)


def test_btp_taux_seul_rejete():
    lignes = [ligne("411000", debit=100.0, nature=ST), ligne("704000", credit=100.0, taux=20.0, nature=ST)]
    attendu(audit(lignes, **BTP), REJET, mr.REF_AUTOLIQUIDATION)


def test_btp_tva_en_attente_basculee_reste_une_tva_facturee():
    lignes = [ligne("445870", debit=200.0, nature=ST), ligne("445710", credit=200.0, nature=ST)]
    attendu(audit(lignes, **BTP), REJET, mr.REF_AUTOLIQUIDATION)


def test_btp_autoliquidation_du_preneur_prete():
    attendu(audit(achat_sous_traitance(autoliquide=True), **BTP), PRET)


@pytest.mark.parametrize("regime", [RegimeTva.REEL_NORMAL_DEBITS, RegimeTva.REEL_NORMAL_ENCAISSEMENTS])
def test_btp_facture_hors_taxe_du_sous_traitant_prete(regime):
    lignes = [ligne("411000", debit=1000.0, nature=ST), ligne("704000", credit=1000.0, nature=ST)]
    attendu(audit(lignes, regime_tva=regime, **BTP), PRET)


def test_btp_tva_non_rattachee_escaladee():
    lignes = [
        ligne("411000", debit=1200.0, nature=ST),
        ligne("704000", credit=1000.0, nature=ST),
        ligne("445710", credit=200.0),
    ]
    attendu(audit(lignes, **BTP), ESCALADE, extrait="TVA non rattachée")


def test_btp_travaux_ordinaires_avec_tva_prets():
    attendu(audit(vente(), **BTP), PRET)


def test_sous_traitance_hors_secteur_declare_escaladee():
    attendu(audit(achat_sous_traitance(autoliquide=True)), ESCALADE, extrait="hors du secteur")


# --------------------------------------------------------------------------- restauration, SCI


def test_restauration_vente_sans_taux_escaladee():
    champs = {"secteur": SecteurSpecifique.RESTAURATION_TAUX_MIXTES}
    attendu(audit(vente(taux=None), **champs), ESCALADE, mr.REF_RESTAURATION)
    attendu(audit(vente(taux=10.0), **champs), PRET)


@pytest.mark.parametrize(
    ("forme", "statut"), [(FormeJuridique.SCI_IR, ESCALADE), (FormeJuridique.SCI_IS, PRET)]
)
def test_amortissement_en_sci(forme, statut):
    lignes = [ligne("681120", debit=5000.0), ligne("281300", credit=5000.0)]
    champs = {"statut_dirigeant": StatutDirigeant.SANS_OBJET, "secteur": SecteurSpecifique.IMMOBILIER_LOCATIF}
    resultat = audit(lignes, forme_juridique=forme, **champs)
    attendu(resultat, statut, mr.REF_SCI if statut == ESCALADE else None)


# --------------------------------------------------------------------------- social


def paie(compte="641100", nature="STANDARD", libelle="Salaires mars"):
    return [ligne(compte, debit=2000.0, nature=nature, libelle=libelle), ligne("421000", credit=2000.0)]


@pytest.mark.parametrize("compte", ["641100", "644000"])
@pytest.mark.parametrize("idcc", [None, "", "à voir"])
def test_paie_sans_idcc_escaladee(compte, idcc):
    attendu(audit(paie(compte), idcc_convention=idcc), ESCALADE, mr.REF_IDCC)


def test_paie_avec_idcc_prete():
    attendu(audit(paie()), PRET)


def test_seule_la_nature_explicite_dispense_d_idcc():
    attendu(audit(paie(nature="REMUNERATION_DIRIGEANT"), idcc_convention=None), PRET)
    assistante = paie(libelle="Salaire assistante du président")
    attendu(audit(assistante, idcc_convention=None), ESCALADE, mr.REF_IDCC)


TNS = {"forme_juridique": FormeJuridique.SARL, "statut_dirigeant": StatutDirigeant.TNS_GERANT_MAJORITAIRE}
URSSAF = [ligne("645100", debit=800.0), ligne("431000", credit=800.0)]


def test_tns_avec_cotisations_salariees_escalade():
    attendu(audit(URSSAF, **TNS), ESCALADE, mr.REF_DIRIGEANT)
    gerance = paie("644000", libelle="Rémunération de gérance")
    attendu(audit(gerance + URSSAF, **TNS), ESCALADE, mr.REF_DIRIGEANT)


def test_tns_qui_emploie_un_salarie_pret():
    attendu(audit(paie() + URSSAF, **TNS), PRET)


def test_cotisations_d_exploitant_pour_un_assimile_salarie_escaladees():
    attendu(audit([ligne("646000", debit=9.0), ligne("431000", credit=9.0)]), ESCALADE, mr.REF_DIRIGEANT)


def test_gerant_non_remunere_mais_paye_escalade():
    champs = {
        "forme_juridique": FormeJuridique.SARL,
        "statut_dirigeant": StatutDirigeant.GERANT_NON_REMUNERE,
    }
    attendu(audit(paie(nature="REMUNERATION_DIRIGEANT"), **champs), ESCALADE, extrait="non rémunéré")


# --------------------------------------------------------------------------- verdict, sceau, robustesse


def test_le_rejet_prime_et_toutes_les_anomalies_sont_rendues():
    lignes = [*paie(), *vente(jour="2025-06-01")]
    resultat = audit(lignes, idcc_convention=None, regime_tva=RegimeTva.FRANCHISE_BASE_293B)
    attendu(resultat, REJET)
    assert {mr.REF_EXERCICE, mr.REF_FRANCHISE, mr.REF_IDCC} <= set(resultat.references_normatives)
    assert "IDCC" in resultat.anomalies[-1]  # les escalades suivent les rejets


def test_preuve_non_conclue_escaladee(monkeypatch):
    monkeypatch.setattr(MoteurReglesCabinetZ3, "_prouver", staticmethod(lambda solveur, regles: ([], False)))
    attendu(audit(vente()), ESCALADE, extrait="Preuve Z3 non conclue")


def test_empreinte_sha256_stable_et_sensible_a_toute_retouche():
    lignes, resultat = vente(), audit(vente())
    assert re.fullmatch(r"[0-9a-f]{64}", resultat.empreinte_sha256)
    assert audit(vente()).empreinte_sha256 == resultat.empreinte_sha256
    assert MOTEUR.verifier_empreinte(profil(), lignes, resultat)
    assert not MOTEUR.verifier_empreinte(profil(dossier_id="DOS-002"), lignes, resultat)
    assert not MOTEUR.verifier_empreinte(profil(), lignes, replace(resultat, statut=REJET))
    lignes[1].libelle = "Retouche"
    assert not MOTEUR.verifier_empreinte(profil(), lignes, resultat)


def test_equilibre_identique_au_calcul_entier_sur_lots_aleatoires():
    alea = random.Random(121)
    for _ in range(40):
        montants = [alea.randint(1, 10**7) for _ in range(alea.randint(1, 12))]
        ecart = alea.choice([0, 0, 1, -1, 250])
        lignes = [ligne("607000", debit=m / 100) for m in montants]
        lignes.append(ligne("401000", credit=(sum(montants) + ecart) / 100))
        valide = ecart == 0
        assert audit(lignes).valide_z3 is valide or sum(montants) + ecart == 0


def test_appels_simultanes_identiques_a_l_appel_seul():
    lots = [vente(), paie(), achat_sous_traitance(True), URSSAF] * 4
    seuls = [audit(lot).empreinte_sha256 for lot in lots]
    with ThreadPoolExecutor(4) as fils:
        assert [r.empreinte_sha256 for r in fils.map(audit, lots)] == seuls
