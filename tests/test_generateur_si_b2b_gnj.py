"""Générateur de SI B2B (étape 119) : classement AI Act, contrôles, packs, document et empreinte."""

from __future__ import annotations

import itertools
import os
import re
import subprocess
import sys
import unicodedata
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from src import generateur_si_b2b_gnj as g

RACINE = Path(__file__).resolve().parents[1]
MINIMAL, ART50, HAUT = (g.NiveauRisqueAiAct.MINIMAL, g.NiveauRisqueAiAct.LIMITE_TRANSPARENCE_ART50,
                        g.NiveauRisqueAiAct.HAUT_RISQUE)
PACK_1, PACK_2, PACK_3 = g.OffrePackGnj
GEN = g.GenerateurSiB2BGnj()
BASE = g.CahierDesChargesClient(
    nom_client="Atelier Exemple", secteur_activite="Menuiserie", cas_usage="Recherche dans les fiches techniques",
    traite_donnees_personnelles=False, decision_impact_humain=False, interaction_directe_utilisateur=False,
    hebergement_souverain_requis=False, pack_choisi=PACK_1)
DRAPEAUX = ("traite_donnees_personnelles", "decision_impact_humain", "interaction_directe_utilisateur",
            "hebergement_souverain_requis")


def references(cdc: g.CahierDesChargesClient) -> list[str]:
    return [c.reference_legale for c in GEN.generer_dossier(cdc).controles_conformite]


def tous_les_cas():
    for secteur, pack in itertools.product(("Menuiserie", "Santé"), g.OffrePackGnj):
        for valeurs in itertools.product((False, True), repeat=4):
            yield replace(BASE, secteur_activite=secteur, pack_choisi=pack, **dict(zip(DRAPEAUX, valeurs, strict=True)))


# --- Classement AI Act

def test_classement_minimal():
    assert GEN.classifier_risque_ai_act(BASE) is MINIMAL


def test_classement_transparence_art50():
    assert GEN.classifier_risque_ai_act(replace(BASE, interaction_directe_utilisateur=True)) is ART50


def test_decision_sur_une_personne_est_a_haut_risque():
    assert GEN.classifier_risque_ai_act(replace(BASE, decision_impact_humain=True)) is HAUT


@pytest.mark.parametrize("secteur", ["Santé", "SANTE", "e-santé", "Clinique vétérinaire", "Juridique", "Cabinet d'avocats", "RH",
                                     "R.H.", "conseil_RH", "Ressources  humaines", "Recrutement", "Finance", "Services financiers",
                                     "Banque", "Assurance", "Healthcare", "Legal", "HR", "Banking",
                                     unicodedata.normalize("NFD", "Santé")])
def test_secteurs_sensibles(secteur):
    assert GEN.classifier_risque_ai_act(replace(BASE, secteur_activite=secteur)) is HAUT


@pytest.mark.parametrize("secteur", ["Banquets et réceptions", "Rhumerie", "Rhum", "Commerce", "Restauration", "Architecture", "Chr"])
def test_secteurs_voisins_non_retenus(secteur):
    assert GEN.classifier_risque_ai_act(replace(BASE, secteur_activite=secteur)) is MINIMAL


def test_haut_risque_prime_sur_la_transparence():
    cdc = replace(BASE, secteur_activite="Finance", interaction_directe_utilisateur=True)
    assert GEN.classifier_risque_ai_act(cdc) is HAUT
    assert "AI Act, art. 50" in references(cdc)


# --- Contrôles

def test_aucun_controle_quand_rien_n_est_declenche():
    assert references(BASE) == []
    assert "Aucun contrôle de ce registre" in GEN.generer_dossier(BASE).markdown_dossier_complet


def test_controles_ai_act_du_haut_risque():
    assert references(replace(BASE, secteur_activite="Santé")) == ["AI Act, art. 9", "AI Act, art. 12", "AI Act, art. 14"]


def test_controle_art50_seul():
    assert references(replace(BASE, interaction_directe_utilisateur=True)) == ["AI Act, art. 50"]


def test_donnees_personnelles_activent_art25_et_art32():
    assert references(replace(BASE, traite_donnees_personnelles=True)) == ["RGPD, art. 25", "RGPD, art. 32"]


def test_decision_active_art22_et_art14():
    refs = references(replace(BASE, traite_donnees_personnelles=True, decision_impact_humain=True))
    assert {"RGPD, art. 22", "AI Act, art. 14"} <= set(refs)


def test_reponses_incoherentes_signalees():
    cdc = replace(BASE, decision_impact_humain=True)
    assert {"RGPD, art. 22", "RGPD, art. 25", "RGPD, art. 32"} <= set(references(cdc))
    assert "Réponses à vérifier" in GEN.generer_dossier(cdc).markdown_dossier_complet
    coherent = replace(cdc, traite_donnees_personnelles=True)
    assert "Réponses à vérifier" not in GEN.generer_dossier(coherent).markdown_dossier_complet


def test_les_sept_controles_sans_doublon():
    refs = references(replace(BASE, **dict.fromkeys(DRAPEAUX, True)))
    assert refs == ["AI Act, art. 9", "AI Act, art. 12", "AI Act, art. 14", "AI Act, art. 50",
                    "RGPD, art. 22", "RGPD, art. 25", "RGPD, art. 32"]


def test_chaque_preuve_designe_un_fichier_et_un_test_reels():
    for controle in GEN.generer_dossier(replace(BASE, **dict.fromkeys(DRAPEAUX, True))).controles_conformite:
        assert controle.statut == "ACTIF_PAR_DEFAUT"
        assert (RACINE / "src" / f"{controle.brique_gnj_associée}.py").is_file()
        assert f"src/{controle.brique_gnj_associée}.py" in controle.preuve_technique
        fichier, nom = re.search(r"(tests/\w+\.py)::(\w+)", controle.preuve_technique).groups()
        assert re.search(rf"^def {nom}\(", (RACINE / fichier).read_text(encoding="utf-8"), re.MULTILINE), nom


# --- Packs, devis et planning

def test_grille_couvre_les_trois_packs_sans_chevauchement():
    assert list(g.GRILLE_PACKS) == [PACK_1, PACK_2, PACK_3]
    p1, p2, p3 = g.GRILLE_PACKS.values()
    assert 0 < p1.budget_eur[0] < p1.budget_eur[1] < p2.budget_eur[0] < p2.budget_eur[1] < p3.budget_eur[0] < p3.budget_eur[1]
    assert 0 < p1.delai_jours < p2.delai_jours < p3.delai_jours


@pytest.mark.parametrize("pack", list(g.OffrePackGnj))
def test_pack_choisi_conserve_avec_ses_conditions(pack):
    dossier = GEN.generer_dossier(replace(BASE, pack_choisi=pack))
    assert dossier.pack_recommande is pack
    assert dossier.fourchette_budget_eur == g.GRILLE_PACKS[pack].budget_eur
    assert dossier.delai_livraison_jours == g.GRILLE_PACKS[pack].delai_jours


@pytest.mark.parametrize("choisi, attendu", [(PACK_1, PACK_2), (PACK_2, PACK_2), (PACK_3, PACK_3)])
def test_haut_risque_exige_au_moins_le_pack_2(choisi, attendu):
    dossier = GEN.generer_dossier(replace(BASE, secteur_activite="Santé", pack_choisi=choisi))
    assert dossier.pack_recommande is attendu
    assert dossier.fourchette_budget_eur == g.GRILLE_PACKS[attendu].budget_eur
    assert ("Le client avait choisi" in dossier.markdown_dossier_complet) is (choisi is not attendu)


@pytest.mark.parametrize("pack", list(g.OffrePackGnj))
def test_devis_et_planning_tombent_juste(pack):
    dossier = GEN.generer_dossier(replace(BASE, pack_choisi=pack))
    lignes = re.findall(r"^\| [^|*]+ \| (\d+) % \| ([\d ]+) € \| ([\d ]+) € \| J(\d+) à J(\d+) \|$",
                        dossier.markdown_dossier_complet, re.MULTILINE)
    parts, bas, haut, debuts, fins = ([int(v.replace(" ", "")) for v in colonne] for colonne in zip(*lignes, strict=True))
    assert len(lignes) == len(g.PHASES) and sum(parts) == 100
    assert (sum(bas), sum(haut)) == dossier.fourchette_budget_eur
    assert debuts == [1] + [fin + 1 for fin in fins[:-1]]
    assert all(debut <= fin for debut, fin in zip(debuts, fins, strict=True))
    assert fins[-1] == dossier.delai_livraison_jours


# --- Architecture et document

def test_cinq_briques_du_socle_existent():
    briques = GEN.generer_dossier(BASE).briques_reutilisees_80_pct
    assert briques == ["index_hybride_rapide", "parefeu_rgpd_rust", "compilateur_contrats_agents", "graphe_filiation_prouvee",
                       "audit_visuel_mcp_otel"]
    assert all((RACINE / "src" / f"{brique}.py").is_file() for brique in briques)


def test_personnalisation_suit_le_cahier_des_charges():
    simple = " ".join(GEN.generer_dossier(BASE).personnalisation_20_pct)
    complet = " ".join(GEN.generer_dossier(replace(BASE, **dict.fromkeys(DRAPEAUX, True))).personnalisation_20_pct)
    assert BASE.cas_usage in simple and BASE.secteur_activite in simple
    for attendu in ("Hébergement souverain", "art. 50", "validation humaine", "six mois"):
        assert attendu in complet and attendu not in simple


def test_markdown_complet_pour_tous_les_cas():
    for cdc in tous_les_cas():
        dossier = GEN.generer_dossier(cdc)
        texte = dossier.markdown_dossier_complet
        assert re.findall(r"^## (\d)\. ", texte, re.MULTILINE) == list("123456")
        assert dossier.niveau_risque_ai_act.value in texte
        assert g.GRILLE_PACKS[dossier.pack_recommande].libelle in texte
        assert all(f"| {c.reference_legale} | {c.exigence} |" in texte for c in dossier.controles_conformite)
        assert all(f"`{brique}`" in texte for brique in dossier.briques_reutilisees_80_pct)
        assert "ni avis juridique, ni certification, ni marquage CE" in texte
        assert not re.search(r"\b(None|True|False)\b", texte)


def test_mention_art50_livree_dans_le_dossier():
    assert g.MENTION_ART50 in GEN.generer_dossier(replace(BASE, interaction_directe_utilisateur=True)).markdown_dossier_complet
    assert g.MENTION_ART50 not in GEN.generer_dossier(BASE).markdown_dossier_complet


def test_echeances_suivent_les_obligations_declenchees():
    for cdc in tous_les_cas():
        dossier = GEN.generer_dossier(cdc)
        texte = dossier.markdown_dossier_complet
        assert ("2 décembre 2027" in texte) is (dossier.niveau_risque_ai_act is HAUT)
        assert ("depuis le 2 août 2026" in texte) is cdc.interaction_directe_utilisateur


def test_saisie_ne_casse_pas_le_document():
    piege = "A | B\n\n## Faux titre <script> [x](http://exemple.fr)"
    texte = GEN.generer_dossier(replace(BASE, nom_client=piege, secteur_activite=piege, cas_usage=piege)).markdown_dossier_complet
    assert len(re.findall(r"^## ", texte, re.MULTILINE)) == 6
    assert not re.search(r"(?<!\\)<script|(?<!\\)\[x", texte)
    for bloc in re.findall(r"(?:^\|.*\n)+", texte, re.MULTILINE):
        assert len({len(re.findall(r"(?<!\\)\|", ligne)) for ligne in bloc.splitlines()}) == 1


# --- Empreinte et robustesse

def test_empreinte_stable_et_verifiable():
    for cdc in tous_les_cas():
        dossier = GEN.generer_dossier(cdc)
        assert dossier == g.GenerateurSiB2BGnj().generer_dossier(cdc)
        assert re.fullmatch(r"[0-9a-f]{64}", dossier.empreinte_sha256)
        assert g.calculer_empreinte(dossier) == dossier.empreinte_sha256


def test_empreinte_identique_dans_un_autre_processus():
    code = ("from tests.test_generateur_si_b2b_gnj import BASE, GEN;"
            "print(GEN.generer_dossier(BASE).empreinte_sha256)")
    sortie = subprocess.run([sys.executable, "-c", code], cwd=RACINE, env={**os.environ, "PYTHONHASHSEED": "119"},
                            capture_output=True, text=True, check=True, timeout=60).stdout.strip()
    assert sortie == GEN.generer_dossier(BASE).empreinte_sha256


def test_empreinte_distingue_chaque_cahier_des_charges():
    cas = [*tous_les_cas(), replace(BASE, nom_client="Autre client"), replace(BASE, cas_usage="Autre usage")]
    assert len({GEN.generer_dossier(cdc).empreinte_sha256 for cdc in cas}) == len(cas)


def test_empreinte_revele_une_alteration():
    dossier = GEN.generer_dossier(BASE)
    for modification in ({"nom_client": "X"}, {"fourchette_budget_eur": (1, 2)}, {"delai_livraison_jours": 1},
                         {"niveau_risque_ai_act": HAUT}, {"personnalisation_20_pct": []}, {"markdown_dossier_complet": ""}):
        assert g.calculer_empreinte(replace(dossier, **modification)) != dossier.empreinte_sha256


def test_saisie_equivalente_meme_empreinte():
    a = replace(BASE, nom_client="Société Élan")
    b = replace(BASE, nom_client=unicodedata.normalize("NFD", "  Société   Élan "))
    assert GEN.generer_dossier(a).empreinte_sha256 == GEN.generer_dossier(b).empreinte_sha256


@pytest.mark.parametrize("champ, valeur, erreur", [
    ("nom_client", "  ", ValueError), ("cas_usage", "", ValueError), ("secteur_activite", None, TypeError),
    ("decision_impact_humain", "non", TypeError), ("traite_donnees_personnelles", 1, TypeError),
    ("pack_choisi", "PACK_1_LANCEMENT_RAPIDE", TypeError)])
def test_cahier_des_charges_invalide_refuse(champ, valeur, erreur):
    with pytest.raises(erreur, match=champ):
        replace(BASE, **{champ: valeur})


def test_listes_independantes_d_un_dossier_a_l_autre():
    premier = GEN.generer_dossier(BASE)
    premier.briques_reutilisees_80_pct.clear()
    assert len(GEN.generer_dossier(BASE).briques_reutilisees_80_pct) == 5
    with pytest.raises(FrozenInstanceError):
        premier.nom_client = "X"
