"""Passerelle MCP comptable (étape 122) : catalogue cloisonné, brouillards, sas humain et piste d'audit SHA-256."""

from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from decimal import Decimal

import pytest

from src import passerelle_mcp_cegid_souveraine as pm
from src.passerelle_mcp_cegid_souveraine import (
    ErreurIntegriteAudit,
    ErreurPasserelleMcp,
    ErreurSecuriteMcp,
    NiveauPrivilegeMcp,
    PasserelleMcpComptableSouveraine,
    StatutBrouillard,
)

OUTILS_SURS = {"consulter_balance_dossier", "consulter_grand_livre_dossier", "preparer_lot_brouillard",
               "lister_brouillards_en_attente"}
DEFINITIFS = ["valider_ecriture_definitive", "cloturer_exercice", "supprimer_ecriture"]
GRAND_LIVRE = {
    "DOS-1": [
        {"date": "2026-01-05", "journal": "ACH", "compte": "606400", "libelle": "Fournitures", "debit": "0.10"},
        {"date": "2026-01-06", "journal": "ACH", "compte": "606400", "libelle": "Fournitures", "debit": "0.20"},
        {"date": "2026-01-06", "journal": "ACH", "compte": "401000", "libelle": "Fournisseur", "credit": "0.30"},
    ],
    "DOS-2": [{"compte": "512000", "debit": 50}],
}


@pytest.fixture
def passerelle():
    return PasserelleMcpComptableSouveraine(grand_livre=GRAND_LIVRE)


def arguments(**changements):
    return {"dossier_id": "DOS-1", "auteur_agent": "agent-saisie", "resume_operation": "Facture F-12",
            "montant_total_debit": "1200.50", "montant_total_credit": "1200.50"} | changements


def deposer(passerelle, **changements):
    return passerelle.executer_outil_mcp("preparer_lot_brouillard", arguments(**changements))["lot"]["lot_id"]


def en_attente(passerelle, **filtre):
    return passerelle.executer_outil_mcp("lister_brouillards_en_attente", filtre)["lots"]


# --- Catalogue ---------------------------------------------------------------------------------------------------------

def test_catalogue_limite_aux_quatre_outils_surs(passerelle):
    outils = passerelle.lister_outils_mcp_exposes()
    assert {o["name"] for o in outils} == OUTILS_SURS
    assert all(o["_meta"]["ecriture_definitive"] is False for o in outils)
    assert NiveauPrivilegeMcp.VALIDATION_DEFINITIVE_INTERDITE_IA not in {o["_meta"]["niveau_privilege"] for o in outils}
    assert [o["name"] for o in outils if not o["annotations"]["readOnlyHint"]] == ["preparer_lot_brouillard"]
    json.dumps(outils)


def test_modifier_le_catalogue_recu_ne_change_pas_la_passerelle(passerelle):
    passerelle.lister_outils_mcp_exposes()[0]["inputSchema"]["properties"]["pirate"] = {}
    assert "pirate" not in passerelle.lister_outils_mcp_exposes()[0]["inputSchema"]["properties"]


@pytest.mark.parametrize("nom", [*DEFINITIFS, "statuer_sur_brouillard"])
def test_outil_definitif_injecte_rompt_le_cloisonnement(passerelle, nom):
    passerelle._executeurs[nom] = lambda arguments: {}
    with pytest.raises(ErreurSecuriteMcp, match="Cloisonnement rompu"):
        passerelle.lister_outils_mcp_exposes()
    with pytest.raises(ErreurSecuriteMcp):
        passerelle.executer_outil_mcp(nom, {})


def test_mode_lecture_seule_masque_et_refuse_le_brouillard():
    lecture = PasserelleMcpComptableSouveraine(GRAND_LIVRE, NiveauPrivilegeMcp.LECTURE_SEULE)
    assert {o["name"] for o in lecture.lister_outils_mcp_exposes()} == OUTILS_SURS - {"preparer_lot_brouillard"}
    with pytest.raises(ErreurSecuriteMcp, match="ECRITURE_BROUILLARD"):
        deposer(lecture)
    assert en_attente(lecture) == []


def test_niveau_definitif_jamais_accorde_a_une_session():
    with pytest.raises(ErreurSecuriteMcp, match="jamais accordé"):
        PasserelleMcpComptableSouveraine(niveau=NiveauPrivilegeMcp.VALIDATION_DEFINITIVE_INTERDITE_IA)


# --- Blocage de l'écriture définitive ----------------------------------------------------------------------------------

@pytest.mark.parametrize("nom", [*DEFINITIFS, " Valider_Ecriture_Definitive ", "CLOTURER_EXERCICE"])
def test_ecriture_definitive_bloquee_pour_l_ia(passerelle, nom):
    with pytest.raises(ErreurSecuriteMcp, match="SÉCURITÉ.*interdite à un agent IA"):
        passerelle.executer_outil_mcp(nom, {"lot_id": "X"})
    trace = passerelle.exporter_registre_audit_cabinet()[-1]
    assert (trace["evenement"], trace["acteur"]) == ("REFUS_SECURITE", "IA")


@pytest.mark.parametrize("nom", DEFINITIFS)
def test_se_declarer_humain_n_ouvre_pas_l_ecriture_definitive(passerelle, nom):
    with pytest.raises(ErreurSecuriteMcp, match="absente de la passerelle"):
        passerelle.executer_outil_mcp(nom, {}, appelant_est_ia=False)


@pytest.mark.parametrize("nom", ["statuer_sur_brouillard", "ecrire_sql", "", None, "__init__", "\ud800"])
def test_outil_hors_catalogue_refuse_et_trace(passerelle, nom):
    with pytest.raises(ErreurSecuriteMcp):
        passerelle.executer_outil_mcp(nom, {})
    assert passerelle.exporter_registre_audit_cabinet()[-1]["evenement"] == "REFUS_SECURITE"


# --- Lecture -----------------------------------------------------------------------------------------------------------

def test_balance_exacte_au_centime(passerelle):
    balance = passerelle.executer_outil_mcp("consulter_balance_dossier", {"dossier_id": "DOS-1"})
    assert balance["comptes"] == [
        {"compte": "401000", "debit": "0.00", "credit": "0.30", "solde": "-0.30"},
        {"compte": "606400", "debit": "0.30", "credit": "0.00", "solde": "0.30"}]
    assert balance["equilibree"] is True


def test_balance_desequilibree_signalee(passerelle):
    assert passerelle.executer_outil_mcp("consulter_balance_dossier", {"dossier_id": "DOS-2"})["equilibree"] is False


def test_grand_livre_filtre_par_compte(passerelle):
    lire = passerelle.executer_outil_mcp
    assert len(lire("consulter_grand_livre_dossier", {"dossier_id": "DOS-1"})["lignes"]) == 3
    filtre = lire("consulter_grand_livre_dossier", {"dossier_id": "DOS-1", "compte": "401"})["lignes"]
    assert [ligne["compte"] for ligne in filtre] == ["401000"]


@pytest.mark.parametrize("outil", ["consulter_balance_dossier", "consulter_grand_livre_dossier"])
def test_dossier_inconnu_refuse_plutot_que_vide(passerelle, outil):
    with pytest.raises(ErreurPasserelleMcp, match="Aucun grand livre"):
        passerelle.executer_outil_mcp(outil, {"dossier_id": "DOS-9"})


# --- Brouillards -------------------------------------------------------------------------------------------------------

def test_brouillard_equilibre_mis_en_attente(passerelle):
    retour = passerelle.executer_outil_mcp("preparer_lot_brouillard", arguments())
    lot = retour["lot"]
    assert retour["statut"] == lot["statut"] == StatutBrouillard.EN_ATTENTE_EXPERT
    assert (lot["validateur_humain"], lot["motif_decision"]) == (None, None)
    assert len(lot["empreinte_sha256"]) == 64
    assert en_attente(passerelle) == [lot]
    json.dumps(retour)


def test_file_filtree_par_dossier(passerelle):
    deposer(passerelle)
    autre = deposer(passerelle, dossier_id="DOS-2")
    assert [lot["lot_id"] for lot in en_attente(passerelle, dossier_id="DOS-2")] == [autre]
    assert len(en_attente(passerelle)) == 2


def test_brouillard_desequilibre_d_un_centime_rejete(passerelle):
    with pytest.raises(ErreurPasserelleMcp, match="déséquilibré.*écart 0.01"):
        deposer(passerelle, montant_total_credit="1200.51")
    assert en_attente(passerelle) == []
    assert passerelle.exporter_registre_audit_cabinet()[0]["evenement"] == "REFUS_CONTROLE"


@pytest.mark.parametrize("montant", [0, -5, "NaN", "Infinity", "1e30", "abc", "10.001", 0.1 + 0.2, True, None])
def test_montant_invalide_rejete_meme_equilibre(passerelle, montant):
    with pytest.raises(ErreurPasserelleMcp):
        deposer(passerelle, montant_total_debit=montant, montant_total_credit=montant)
    assert en_attente(passerelle) == []


def test_montants_de_types_differents_compares_exactement(passerelle):
    deposer(passerelle, montant_total_debit=1200.1, montant_total_credit=Decimal("1200.10"))
    assert en_attente(passerelle)[0]["montant_total_debit"] == "1200.10"


@pytest.mark.parametrize("intrus", [{"statut": "APPROUVE_EXPERT"}, {"validateur_humain": "m.durand"},
                                    {"appelant_est_ia": False}])
def test_l_ia_ne_peut_pas_glisser_une_validation_dans_les_arguments(passerelle, intrus):
    with pytest.raises(ErreurPasserelleMcp, match="Arguments inconnus"):
        deposer(passerelle, **intrus)


@pytest.mark.parametrize("args", [None, [], {"dossier_id": "DOS-1"}])
def test_arguments_absents_ou_mal_types(passerelle, args):
    with pytest.raises(ErreurPasserelleMcp):
        passerelle.executer_outil_mcp("preparer_lot_brouillard", args)


@pytest.mark.parametrize("champ", ["dossier_id", "auteur_agent", "resume_operation"])
@pytest.mark.parametrize("valeur", ["  ", 12, "montant \u202e05.1"])
def test_texte_vide_ou_trompeur_refuse(passerelle, champ, valeur):
    with pytest.raises(ErreurPasserelleMcp, match=champ):
        deposer(passerelle, **{champ: valeur})


# --- Sas humain --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("approuver", "statut"), [(True, StatutBrouillard.APPROUVE_EXPERT),
                                                   (False, StatutBrouillard.REJETE_EXPERT)])
def test_decision_de_l_expert(passerelle, approuver, statut):
    lot_id = deposer(passerelle)
    avant = en_attente(passerelle)[0]["empreinte_sha256"]
    lot = passerelle.statuer_sur_brouillard(lot_id, "m.durand", approuver, "Pièce contrôlée")
    assert (lot.statut, lot.validateur_humain, lot.motif_decision) == (statut, "m.durand", "Pièce contrôlée")
    assert lot.est_integre() and lot.empreinte_sha256 != avant
    assert en_attente(passerelle) == []


@pytest.mark.parametrize("identifiant", [
    "ia", "agent", "llm", "bot", "IA", " Agent ", "agent-saisie", "llm_v2", "bot42", "compta.ia", "ValideurIA", "l.l.m",
    "agentia", "ａｇｅｎｔ", "а\u0433ent", "a\u200bgent", "", "   ", "--", None, 7])
def test_identifiant_non_humain_refuse(passerelle, identifiant):
    lot_id = deposer(passerelle)
    with pytest.raises(ErreurSecuriteMcp, match="Validation refusée"):
        passerelle.statuer_sur_brouillard(lot_id, identifiant, True, "Auto-validation")
    assert en_attente(passerelle)[0]["lot_id"] == lot_id
    assert passerelle.exporter_registre_audit_cabinet()[-2]["evenement"] == "REFUS_SECURITE"


@pytest.mark.parametrize("identifiant", ["Sophia Martin", "Talbot", "Claude Dupont", "Maria", "EC-75-0042", "Zoé Lefèvre"])
def test_noms_humains_proches_des_mots_interdits_acceptes(passerelle, identifiant):
    lot = passerelle.statuer_sur_brouillard(deposer(passerelle), identifiant, True, "Vu")
    assert lot.validateur_humain == identifiant


def test_seuls_les_validateurs_habilites_statuent():
    passerelle = PasserelleMcpComptableSouveraine(validateurs_habilites=["M.Durand"])
    lot_id = deposer(passerelle)
    with pytest.raises(ErreurSecuriteMcp, match="pas habilité"):
        passerelle.statuer_sur_brouillard(lot_id, "p.martin", True, "Vu")
    assert passerelle.statuer_sur_brouillard(lot_id, "m.durand", True, "Vu").statut is StatutBrouillard.APPROUVE_EXPERT


def test_listes_d_habilitation_vide_ou_invalide():
    personne = PasserelleMcpComptableSouveraine(validateurs_habilites=[])
    with pytest.raises(ErreurSecuriteMcp, match="pas habilité"):
        personne.statuer_sur_brouillard(deposer(personne), "m.durand", True, "Vu")
    with pytest.raises(ErreurSecuriteMcp):
        PasserelleMcpComptableSouveraine(validateurs_habilites=["agent"])
    with pytest.raises(ErreurPasserelleMcp):
        PasserelleMcpComptableSouveraine(validateurs_habilites="m.durand")


def test_l_auteur_ne_valide_pas_son_propre_lot(passerelle):
    lot_id = deposer(passerelle, auteur_agent="saisie-auto")
    with pytest.raises(ErreurSecuriteMcp, match="auteur"):
        passerelle.statuer_sur_brouillard(lot_id, "Saisie-Auto", True, "Vu")


def test_decision_unique(passerelle):
    lot_id = deposer(passerelle)
    passerelle.statuer_sur_brouillard(lot_id, "m.durand", False, "Justificatif absent")
    with pytest.raises(ErreurPasserelleMcp, match="déjà statué"):
        passerelle.statuer_sur_brouillard(lot_id, "m.durand", True, "Finalement oui")


@pytest.mark.parametrize(("approuver", "motif"), [("false", "Vu"), (1, "Vu"), (None, "Vu"), (True, " "), (False, None)])
def test_decision_ambigue_ou_sans_motif_refusee(passerelle, approuver, motif):
    lot_id = deposer(passerelle)
    with pytest.raises(ErreurPasserelleMcp):
        passerelle.statuer_sur_brouillard(lot_id, "m.durand", approuver, motif)
    assert len(en_attente(passerelle)) == 1


def test_lot_inconnu(passerelle):
    with pytest.raises(ErreurPasserelleMcp, match="Lot inconnu"):
        passerelle.statuer_sur_brouillard("LOT-0", "m.durand", True, "Vu")


def test_decisions_concurrentes_une_seule_retenue(passerelle):
    lot_id = deposer(passerelle)

    def tenter(rang):
        try:
            return passerelle.statuer_sur_brouillard(lot_id, f"expert.{rang}", rang % 2 == 0, "Vu")
        except ErreurPasserelleMcp:
            return None

    with ThreadPoolExecutor(4) as pool:
        assert sum(lot is not None for lot in pool.map(tenter, range(16))) == 1
    assert passerelle.verifier_integrite()


# --- Piste d'audit -----------------------------------------------------------------------------------------------------

@pytest.fixture
def registre(passerelle):
    passerelle.statuer_sur_brouillard(deposer(passerelle), "m.durand", True, "Pièce contrôlée")
    with pytest.raises(ErreurSecuriteMcp):
        passerelle.executer_outil_mcp("cloturer_exercice", {})
    passerelle.executer_outil_mcp("consulter_balance_dossier", {"dossier_id": "DOS-1"})
    return passerelle.exporter_registre_audit_cabinet()


def test_registre_complet_chaine_et_verifiable_apres_json(registre):
    assert [e["evenement"] for e in registre] == ["BROUILLARD_CREE", "DECISION_EXPERT", "REFUS_SECURITE", "CONSULTATION"]
    assert registre[0]["empreinte_precedente"] == pm.EMPREINTE_GENESE
    assert [e["empreinte_precedente"] for e in registre[1:]] == [e["empreinte_sha256"] for e in registre[:-1]]
    assert registre[1]["lot"]["validateur_humain"] == registre[1]["acteur"] == "m.durand"
    assert PasserelleMcpComptableSouveraine.verifier_registre(json.loads(json.dumps(registre)))


@pytest.mark.parametrize("alterer", [
    lambda r: r[1].update(acteur="p.martin"),
    lambda r: r[1]["lot"].update(montant_total_debit="9.00"),
    lambda r: r[0].update(horodatage="2020-01-01T00:00:00+00:00"),
    lambda r: r.pop(1),
    lambda r: r.reverse(),
    lambda r: r[2].pop("lot"),
], ids=["acteur", "montant", "date", "suppression", "ordre", "champ"])
def test_toute_alteration_du_registre_est_detectee(registre, alterer):
    copie = copy.deepcopy(registre)
    alterer(copie)
    assert not PasserelleMcpComptableSouveraine.verifier_registre(copie)


def test_export_isole_du_journal_interne(passerelle, registre):
    registre[0]["lot"]["dossier_id"] = "PIRATE"
    assert passerelle.exporter_registre_audit_cabinet()[0]["lot"]["dossier_id"] == "DOS-1"


def test_lot_fige_et_substitution_detectee(passerelle):
    lot_id = deposer(passerelle)
    lot = passerelle._lots[lot_id]
    with pytest.raises(FrozenInstanceError):
        lot.statut = StatutBrouillard.APPROUVE_EXPERT
    # Lot remplacé puis rescellé : son empreinte est valide, seul le journal révèle la substitution.
    passerelle._lots[lot_id] = replace(lot, montant_total_debit=Decimal(9), montant_total_credit=Decimal(9)).sceller()
    with pytest.raises(ErreurIntegriteAudit):
        passerelle.statuer_sur_brouillard(lot_id, "m.durand", True, "Vu")
    with pytest.raises(ErreurIntegriteAudit):
        passerelle.exporter_registre_audit_cabinet()
