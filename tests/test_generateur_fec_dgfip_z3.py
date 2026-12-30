"""FEC (étape 126) : format A. 47 A-1, équilibre au centime et séquence prouvés par Z3, refus du moindre doute."""

from __future__ import annotations

import calendar
import hashlib
import json
import random
from datetime import date
from decimal import Decimal

import pytest
import z3

from src import generateur_fec_dgfip_z3 as fec
from src.generateur_fec_dgfip_z3 import (
    COLONNES_FEC,
    COLONNES_OBLIGATOIRES,
    FEC_CONFORME,
    FEC_NON_CONFORME,
    generer_fec_certifie,
    lire_fec,
    valider_ecriture_fec_z3,
)

SIREN = "732829320"  # clé de contrôle valide
CLOTURE = "20261231"
LIBELLES = {"AC": "Journal des achats", "VE": "Journal des ventes", "BQ": "Banque"}


def ligne(num="1", journal="AC", compte="606000", debit="0,00", credit="0,00", jour="20260115", **champs) -> dict:
    base = dict.fromkeys(COLONNES_FEC, "")
    base.update(
        JournalCode=journal,
        JournalLib=LIBELLES.get(journal, journal),
        EcritureNum=num,
        EcritureDate=jour,
        CompteNum=compte,
        CompteLib=f"Compte {compte}",
        PieceRef=f"P-{num}",
        PieceDate=jour,
        EcritureLib="Opération",
        Debit=debit,
        Credit=credit,
        ValidDate=jour,
    )
    return {**base, **champs}


def ecriture(num="1", journal="AC", montant="100,00", jour="20260115", **champs) -> list[dict]:
    return [
        ligne(num, journal, "606000", montant, "0,00", jour, **champs),
        ligne(num, journal, "401000", "0,00", montant, jour, **champs),
    ]


def multi_journaux() -> list[dict]:
    return [
        ligne("1", "AC", "606000", "100,00", "0,00", "20260110"),
        ligne("1", "AC", "445660", "20,00", "0,00", "20260110"),
        ligne("1", "AC", "401000", "0,00", "120,00", "20260110", CompAuxNum="F100", CompAuxLib="Fournisseur Été"),
        ligne("2", "VE", "411000", "1200,00", "0,00", "20260115", CompAuxNum="C200", CompAuxLib="Client Martin"),
        ligne("2", "VE", "707000", "0,00", "1000,00", "20260115"),
        ligne("2", "VE", "445710", "0,00", "200,00", "20260115"),
        ligne("3", "BQ", "512000", "1200,00", "0,00", "20260220"),
        ligne("3", "BQ", "411000", "0,00", "1200,00", "20260220", EcritureLet="A", DateLet="20260220"),
    ]


def codes(resultat) -> set[str]:
    return {v.code for v in getattr(resultat, "rapport", resultat).violations}


def avis(resultat) -> set[str]:
    return {v.code for v in getattr(resultat, "rapport", resultat).avertissements}


# --- Fichier conforme --------------------------------------------------------------------------------------------


def test_les_18_colonnes_reglementaires_dans_l_ordre():
    attendu = (
        "JournalCode JournalLib EcritureNum EcritureDate CompteNum CompteLib CompAuxNum CompAuxLib PieceRef "
        "PieceDate EcritureLib Debit Credit EcritureLet DateLet ValidDate Montantdevise Idevise"
    )
    assert " ".join(COLONNES_FEC) == attendu
    assert len(COLONNES_FEC) == 18


def test_fec_multi_journaux_conforme():
    r = generer_fec_certifie(multi_journaux(), SIREN, CLOTURE)
    assert r.conforme and r.certificat["verdict"] == FEC_CONFORME
    assert r.rapport.violations == () and r.rapport.avertissements == ()
    assert set(r.rapport.preuves_z3.values()) == {"PROUVE"}
    assert set(r.rapport.preuves_z3) == {
        "champs_obligatoires",
        "dates_calendaires",
        "dates_avant_cloture",
        "equilibre_par_ecriture",
        "equilibre_global",
        "sequence_continue",
        "ordre_validation",
        "nommage",
    }
    assert (r.rapport.nb_lignes, r.rapport.nb_ecritures) == (8, 3)
    assert r.rapport.total_debit_centimes == r.rapport.total_credit_centimes == 252_000
    assert r.rapport.sequences == {"*": (1, 3)}


def test_format_exact_du_fichier():
    r = generer_fec_certifie(ecriture(EcritureLib="Été à 5 €"), SIREN, CLOTURE)
    entete, premiere, seconde, fin = r.contenu.split(b"\r\n")
    assert entete == "\t".join(COLONNES_FEC).encode("ascii")
    assert premiere == (
        "AC\tJournal des achats\t1\t20260115\t606000\tCompte 606000\t\t\tP-1\t20260115\tÉté à 5 €\t100,00\t0,00"
        "\t\t\t20260115\t\t"
    ).encode("iso-8859-15")
    assert seconde.count(b"\t") == 17
    assert fin == b""


def test_nommage_officiel_et_date_objet():
    r = generer_fec_certifie(ecriture(), SIREN, date(2026, 12, 31))
    assert r.nom_fichier == r.certificat["nom_fichier"] == "732829320FEC20261231.txt"
    assert r.contenu == generer_fec_certifie(ecriture(), SIREN, CLOTURE).contenu


def test_relecture_et_ecriture_sur_disque(tmp_path):
    r = generer_fec_certifie(multi_journaux(), SIREN, CLOTURE)
    chemin = r.ecrire(tmp_path)
    assert chemin.name == r.nom_fichier
    assert hashlib.sha256(chemin.read_bytes()).hexdigest() == r.certificat["empreinte_fec_sha256"]
    assert lire_fec(chemin.read_bytes()) == multi_journaux()


def test_nombres_et_dates_python_mis_en_forme():
    lignes = [
        ligne(debit=Decimal("1234.5"), credit=0, compte=606000, EcritureDate=date(2026, 1, 15)),
        ligne(debit=0.0, credit=1234.5, compte="401AE"),
    ]
    relues = lire_fec(generer_fec_certifie(lignes, SIREN, CLOTURE).contenu)
    assert [(r["Debit"], r["Credit"]) for r in relues] == [("1234,50", "0,00"), ("0,00", "1234,50")]
    assert relues[0]["EcritureDate"] == "20260115" and relues[0]["CompteNum"] == "606000"


def test_montants_signes_et_devise_admis():
    lignes = ecriture(montant="-50,00") + ecriture("2", montant="0,00", Montantdevise="-369,99", Idevise="USD")
    r = generer_fec_certifie(lignes, SIREN, CLOTURE)
    assert r.conforme and r.rapport.avertissements == ()


# --- Déterminisme et scellement ----------------------------------------------------------------------------------


def test_sha256_deterministe_quel_que_soit_l_ordre_des_ecritures():
    reference = generer_fec_certifie(multi_journaux(), SIREN, CLOTURE)
    lignes = multi_journaux()
    for ordre in ([lignes[6:], lignes[:3], lignes[3:6]], [lignes[3:6], lignes[6:], lignes[:3]]):
        autre = generer_fec_certifie([x for bloc in ordre for x in bloc], SIREN, CLOTURE)
        assert autre.contenu == reference.contenu
        assert autre.certificat == reference.certificat
    assert reference.certificat["empreinte_fec_sha256"] == hashlib.sha256(reference.contenu).hexdigest()


def test_un_libelle_change_l_empreinte():
    a = generer_fec_certifie(ecriture(), SIREN, CLOTURE).certificat
    b = generer_fec_certifie(ecriture(EcritureLib="Autre"), SIREN, CLOTURE).certificat
    assert a["empreinte_fec_sha256"] != b["empreinte_fec_sha256"]


@pytest.mark.parametrize("montant", ["100,00", "x"])
def test_certificat_scelle_et_serialisable(montant):
    certificat = json.loads(json.dumps(generer_fec_certifie(ecriture(montant=montant), SIREN, CLOTURE).certificat))
    sceau = certificat.pop("empreinte_certificat_sha256")
    corps = json.dumps(certificat, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    assert sceau == hashlib.sha256(corps.encode("ascii")).hexdigest()


# --- Équilibre ---------------------------------------------------------------------------------------------------


def test_un_centime_de_desequilibre_rejete():
    lignes = multi_journaux()
    lignes[2]["Credit"] = "119,99"
    r = generer_fec_certifie(lignes, SIREN, CLOTURE)
    assert r.certificat["verdict"] == FEC_NON_CONFORME
    assert codes(r) == {"DESEQUILIBRE_ECRITURE", "DESEQUILIBRE_GLOBAL"}
    faute = r.rapport.violations[0]
    assert faute.ecriture == "1" and "écart 0,01 EUR" in faute.message
    assert r.rapport.preuves_z3["equilibre_par_ecriture"] == "REFUTE"
    assert r.contenu is None and r.certificat["empreinte_fec_sha256"] is None


def test_desequilibres_qui_se_compensent_rejetes():
    lignes = ecriture("1") + ecriture("2")
    lignes[0]["Debit"], lignes[2]["Debit"] = "100,01", "99,99"
    r = valider_ecriture_fec_z3(lignes)
    assert [v.ecriture for v in r.violations] == ["1", "2"]
    assert codes(r) == {"DESEQUILIBRE_ECRITURE"}
    assert r.preuves_z3["equilibre_global"] == "PROUVE"


def test_montants_au_dela_de_la_precision_des_flottants():
    lignes = ecriture(montant="90071992547409930,01")
    assert valider_ecriture_fec_z3(lignes).conforme
    lignes[0]["Debit"] = "90071992547409930,02"
    assert "DESEQUILIBRE_ECRITURE" in codes(valider_ecriture_fec_z3(lignes))


# --- Séquence ----------------------------------------------------------------------------------------------------


def test_trou_de_sequence():
    r = generer_fec_certifie(ecriture("1") + ecriture("2") + ecriture("4") + ecriture("9"), SIREN, CLOTURE)
    assert codes(r) == {"TROU_SEQUENCE"}
    assert [v.message for v in r.rapport.violations] == ["numéro 3 absent", "numéros 5 à 8 absents"]
    assert r.rapport.preuves_z3["sequence_continue"] == "REFUTE"


@pytest.mark.parametrize(
    ("lignes", "attendu"),
    [
        # Le numéro revient plus loin : doublon, et retour en arrière après le 2.
        (ecriture("1") + ecriture("2") + ecriture("1"), {"DOUBLON_NUMERO", "NUMEROTATION_NON_CROISSANTE"}),
        # Deux journaux sous une numérotation unique.
        (ecriture("1", "AC") + ecriture("1", "VE") + ecriture("2"), {"DOUBLON_NUMERO"}),
        # Même nombre, écrit autrement.
        (ecriture("1") + ecriture("01") + ecriture("2"), {"DOUBLON_NUMERO"}),
    ],
)
def test_doublon_de_numero(lignes, attendu):
    assert codes(generer_fec_certifie(lignes, SIREN, CLOTURE)) == attendu
    assert codes(valider_ecriture_fec_z3(lignes)) == attendu


def test_numerotation_propre_a_chaque_journal():
    lignes = ecriture("AC01", "AC") + ecriture("AC02", "AC") + ecriture("VE01", "VE")
    r = generer_fec_certifie(lignes, SIREN, CLOTURE, numerotation="journal")
    assert r.conforme and r.rapport.sequences == {"AC": (1, 2), "VE": (1, 1)}
    assert "PREFIXES_HETEROGENES" in codes(generer_fec_certifie(lignes, SIREN, CLOTURE))
    sans_ac01 = generer_fec_certifie(lignes[2:], SIREN, CLOTURE, numerotation="journal", premier_numero=1)
    assert codes(sans_ac01) == {"PREMIER_NUMERO_INATTENDU"}


def test_sequence_pouvant_commencer_ailleurs_qu_a_un():
    lignes = ecriture("3371") + ecriture("3372")
    assert generer_fec_certifie(lignes, SIREN, CLOTURE).conforme
    assert codes(generer_fec_certifie(lignes, SIREN, CLOTURE, premier_numero=1)) == {"PREMIER_NUMERO_INATTENDU"}


def test_ordre_exige_par_le_validateur_et_numeros_croissants_dans_le_temps():
    inverse = ecriture("2", jour="20260201") + ecriture("1", jour="20260101")
    assert codes(valider_ecriture_fec_z3(inverse)) == {"NUMEROTATION_NON_CROISSANTE", "ORDRE_VALIDATION"}
    assert generer_fec_certifie(inverse, SIREN, CLOTURE).conforme  # le générateur trie
    contradictoire = ecriture("1", jour="20260201") + ecriture("2", jour="20260101")
    assert codes(generer_fec_certifie(contradictoire, SIREN, CLOTURE)) == {"NUMEROTATION_NON_CROISSANTE"}


# --- Dates, champs et formats ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "texte", ["20260230", "20261301", "20250229", "2026-01-15", "15012026", "2026011", "２０２６０１１５"]
)
@pytest.mark.parametrize("champ", ["EcritureDate", "PieceDate", "ValidDate"])
def test_date_invalide(champ, texte):
    r = generer_fec_certifie(ecriture(**{champ: texte}), SIREN, CLOTURE)
    assert "DATE_INVALIDE" in codes(r)
    assert not codes(r) & {"PREUVE_Z3_INCOHERENTE", "PREUVE_Z3_INDETERMINEE"}
    assert {v.champ for v in r.rapport.violations if v.code == "DATE_INVALIDE"} == {champ}
    assert r.rapport.preuves_z3["dates_calendaires"] != "PROUVE"


def test_calendrier_z3_identique_a_celui_de_python():
    for annee in (1900, 2000, 2024, 2026):
        for mois in range(1, 13):
            dernier = calendar.monthrange(annee, mois)[1]
            for jour, attendu in ((dernier, "PROUVE"), (dernier + 1, "REFUTE")):
                r = valider_ecriture_fec_z3(ecriture(PieceDate=f"{annee}{mois:02d}{jour:02d}"))
                assert r.preuves_z3["dates_calendaires"] == attendu
                assert "PREUVE_Z3_INCOHERENTE" not in codes(r)


def test_ecriture_datee_apres_la_cloture():
    assert codes(generer_fec_certifie(ecriture(jour="20270101"), SIREN, CLOTURE)) == {"DATE_APRES_CLOTURE"}
    assert generer_fec_certifie(ecriture(jour="20261231", ValidDate="20270315"), SIREN, CLOTURE).conforme


@pytest.mark.parametrize("colonne", COLONNES_FEC)
def test_colonne_manquante(colonne):
    lignes = ecriture()
    for x in lignes:
        del x[colonne]
    r = generer_fec_certifie(lignes, SIREN, CLOTURE)
    manquantes = [v for v in r.rapport.violations if v.code == "COLONNE_MANQUANTE"]
    assert [v.champ for v in manquantes] == [colonne]
    assert "CHAMP_OBLIGATOIRE_VIDE" not in codes(r) and r.contenu is None


@pytest.mark.parametrize("colonne", COLONNES_OBLIGATOIRES)
@pytest.mark.parametrize("vide", ["", "   ", None])
def test_champ_obligatoire_vide(colonne, vide):
    lignes = ecriture()
    lignes[1][colonne] = vide
    r = generer_fec_certifie(lignes, SIREN, CLOTURE)
    vides = [(v.ligne, v.champ) for v in r.rapport.violations if v.code == "CHAMP_OBLIGATOIRE_VIDE"]
    assert vides == [(2, colonne)]
    assert r.rapport.preuves_z3["champs_obligatoires"] == "REFUTE"


def test_colonne_inconnue():
    assert codes(valider_ecriture_fec_z3(ecriture(Sens="D"))) == {"COLONNE_INCONNUE"}


@pytest.mark.parametrize(
    "montant", ["100.00", "1 000,00", "1.000,00", "10,001", "abc", "1e3", ",50", 0.1 + 0.2, Decimal("1.005")]
)
def test_montant_invalide(montant):
    r = generer_fec_certifie(ecriture(montant=montant), SIREN, CLOTURE)
    assert codes(r) == {"MONTANT_INVALIDE"}
    assert r.rapport.preuves_z3["equilibre_global"] == "NON_EVALUE"


@pytest.mark.parametrize("montant", [True, float("nan"), float("inf"), [100]])
def test_type_de_montant_inexploitable(montant):
    assert codes(generer_fec_certifie(ecriture(montant=montant), SIREN, CLOTURE)) == {"TYPE_INVALIDE"}


@pytest.mark.parametrize("texte", ["a\tb", "a\nb", "a\r\nb", "a\x00b", "a\x85b"])
def test_separateur_dans_un_champ_refuse(texte):
    assert codes(generer_fec_certifie(ecriture(EcritureLib=texte), SIREN, CLOTURE)) == {"CARACTERE_INTERDIT"}


def test_caractere_hors_iso_8859_15_refuse():
    r = generer_fec_certifie(ecriture(CompteLib="Société 東京"), SIREN, CLOTURE)
    assert codes(r) == {"CARACTERE_NON_ENCODABLE"}


@pytest.mark.parametrize(
    ("champs", "code"),
    [({"CompteNum": "40A"}, "COMPTE_INVALIDE"), ({"EcritureNum": "AC-"}, "NUMERO_INVALIDE")],
)
def test_compte_et_numero_invalides(champs, code):
    assert codes(generer_fec_certifie(ecriture(**champs), SIREN, CLOTURE)) == {code}


@pytest.mark.parametrize("siren", ["73282932", "7328293200", "73282932A", "732 829 320", 732829320, None])
def test_siren_invalide(siren):
    r = generer_fec_certifie(ecriture(), siren, CLOTURE)
    assert codes(r) == {"SIREN_INVALIDE"} and r.nom_fichier is None


def test_cloture_invalide_et_cle_siren_douteuse(tmp_path):
    r = generer_fec_certifie(ecriture(), SIREN, "20260231")
    assert codes(r) == {"DATE_CLOTURE_INVALIDE"}
    with pytest.raises(ValueError, match="non conforme"):
        r.ecrire(tmp_path)
    douteux = generer_fec_certifie(ecriture(), "123456789", CLOTURE)
    assert douteux.conforme and avis(douteux) == {"SIREN_CLE_INVALIDE"}


def test_avertissements_sans_refus():
    lignes = ecriture(CompAuxNum="F1") + [ligne("1")] + [ligne("1", debit="5,00", credit="5,00", ValidDate="20260115")]
    r = generer_fec_certifie(lignes, SIREN, CLOTURE)
    assert r.conforme and avis(r) == {"PAIRE_INCOMPLETE", "LIGNE_SANS_MONTANT", "DEBIT_ET_CREDIT"}
    assert avis(valider_ecriture_fec_z3(ecriture(ValidDate="20260101"))) == {"VALIDATION_ANTICIPEE"}


def test_fichier_vide_et_option_inconnue():
    assert codes(generer_fec_certifie([], SIREN, CLOTURE)) == {"AUCUNE_ECRITURE"}
    assert codes(valider_ecriture_fec_z3(iter(()))) == {"AUCUNE_ECRITURE"}
    with pytest.raises(ValueError, match="numerotation"):
        valider_ecriture_fec_z3(ecriture(), numerotation="mois")


def test_rang_de_la_ligne_fournie_garde_malgre_le_tri():
    lignes = ecriture("2", jour="20260301") + ecriture("1", jour="20260101")
    lignes[1]["CompteNum"] = "XYZ"
    assert [v.ligne for v in generer_fec_certifie(lignes, SIREN, CLOTURE).rapport.violations] == [2]


# --- Rôle de Z3 --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reponse", "code"), [(z3.unknown, "PREUVE_Z3_INDETERMINEE"), (z3.sat, "PREUVE_Z3_INCOHERENTE")]
)
def test_sans_preuve_z3_pas_de_certificat(monkeypatch, reponse, code):
    monkeypatch.setattr(fec._Prouveur, "contre_exemple", lambda self, faits, negation: reponse)
    r = generer_fec_certifie(multi_journaux(), SIREN, CLOTURE)
    assert codes(r) == {code} and r.contenu is None


def test_tirage_au_hasard_z3_et_python_toujours_d_accord():
    hasard = random.Random(126)
    for _ in range(60):
        lignes, sain = [], True
        for n in range(1, hasard.randint(2, 7)):
            if n > 1 and hasard.random() < 0.08:
                lignes += ecriture(str(n - 1), "BQ")  # doublon, puis trou
                sain = False
                continue
            montants = [hasard.randint(1, 10**7) for _ in range(hasard.randint(1, 4))]
            total = sum(montants)
            if hasard.random() < 0.1:
                total += hasard.choice((-1, 1))
                sain = False
            lignes += [ligne(str(n), debit=Decimal(m).scaleb(-2)) for m in montants]
            lignes.append(ligne(str(n), compte="401000", credit=Decimal(total).scaleb(-2)))
        r = generer_fec_certifie(lignes, SIREN, CLOTURE)
        assert r.conforme is sain
        assert not codes(r) & {"PREUVE_Z3_INCOHERENTE", "PREUVE_Z3_INDETERMINEE"}
