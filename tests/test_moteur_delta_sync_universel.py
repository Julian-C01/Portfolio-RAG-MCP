"""Moteur différentiel (étape 140) : instantanés, mini-exports, comparaison bornée au périmètre, déclarations contrôlées ensuite."""

from __future__ import annotations

import json
import random
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from src import moteur_delta_sync_universel as ds
from src.moteur_delta_sync_universel import (
    AGREGAT_EGAL,
    ANOMALIE_LEVEE,
    BALANCE,
    BASE_LOCALE,
    CONFIRMEE,
    CONTREDIT,
    EXPORT_COMPLET,
    INFIRMEE,
    JOURNAL,
    LIGNE_ABSENTE,
    LIGNE_PRESENTE,
    NON_OBSERVABLE,
    OBSERVE,
    OCCURRENCES_AU_PLUS,
    VALIDEE_DECLARATIF,
    Attendu,
    ErreurDelta,
    Schema,
    Synchronisation,
    appliquer,
    centimes,
    comparer,
    controler,
    instantane,
    observer,
)

HORLOGE = lambda: datetime(2027, 1, 2, 9, 30, tzinfo=UTC)


def ecriture(journal: str, numero: int, charge: int, piece: str = "") -> list[dict]:
    """Un achat en deux lignes : la charge au débit, le fournisseur au crédit. Montants en centimes."""
    commun = {"journal": journal, "numero": numero, "piece": piece or f"FA-{numero}"}
    return [
        commun | {"compte": "606100", "debit": charge, "credit": 0},
        commun | {"compte": "401000", "debit": 0, "credit": charge},
    ]


def livre(*ecritures: list[dict]) -> list[dict]:
    return [ligne for e in ecritures for ligne in e]


ACHAT, DOUBLON, VENTE, BANQUE = (
    ecriture("AC", 1, 120_00),
    ecriture("AC", 2, 120_00, "FA-1"),
    ecriture("VT", 3, 300_00),
    ecriture("BQ", 4, 50_00),
)
AVANT = livre(ACHAT, DOUBLON, VENTE, BANQUE)
APRES = livre(ACHAT, VENTE, BANQUE)  # le doublon a été supprimé en brouillard
CONTENU = Schema(("journal", "piece", "compte", "debit", "credit"), "journal", "compte", "debit", "credit")


# --- Montants et lectures ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("texte", "attendu"),
    [
        ("1 234,56", 123456),
        ("1234.5", 123450),
        ("-12,50", -1250),
        ("0", 0),
        ("", 0),
        ("  7 ", 700),
        ("1\u202f000\u00a0000,01", 100000001),
        ("12'345", 1234500),
        (215_40, 21540),
        (-3, -3),
    ],
)
def test_un_montant_en_euros_devient_des_centimes_entiers(texte, attendu):
    assert centimes(texte) == attendu


@pytest.mark.parametrize(
    "texte", ["1.200", "1,200", "12,345", "1 23", "12,50-", "douze", "1e3", "12.5.1", 12.5, True, "--1"]
)
def test_un_montant_ambigu_ou_flottant_est_refuse_jamais_devine(texte):
    with pytest.raises(ErreurDelta):
        centimes(texte, "debit")


@pytest.mark.parametrize("separateur", ["\t", "|", ";", ","])
def test_un_mini_export_se_lit_quel_que_soit_son_separateur(separateur):
    texte = "\ufeff" + "\n".join(
        separateur.join(cellules)
        for cellules in (("Compte", "Debit", "Credit"), ("512000", " 61714.34 ", "0"), ("401000", "0", "120"))
    )
    lignes = ds.lire_tableau(texte + "\n\n")
    assert lignes == [
        {"Compte": "512000", "Debit": "61714.34", "Credit": "0"},
        {"Compte": "401000", "Debit": "0", "Credit": "120"},
    ]
    assert ds.lire_tableau("") == []


def test_un_fichier_cp1252_se_lit_et_une_ligne_bancale_est_refusee(tmp_path):
    fichier = tmp_path / "balance.csv"
    fichier.write_bytes("Compte;Libellé;Débit\n606100;Fournitures d'été;12,50\n".encode("cp1252"))
    assert ds.lire_tableau(fichier) == [{"Compte": "606100", "Libellé": "Fournitures d'été", "Débit": "12,50"}]
    with pytest.raises(ErreurDelta, match="Ligne 3 : 2 valeurs pour 3 colonnes"):
        ds.lire_tableau("a;b;c\n1;2;3\n4;5")
    with pytest.raises(ErreurDelta, match="En-tête illisible"):
        ds.lire_tableau("compte\n512000")
    with pytest.raises(ErreurDelta, match="En-tête illisible"):
        ds.lire_tableau("a;a\n1;2")


def test_une_base_locale_se_lit_sur_place_sans_pouvoir_etre_modifiee(tmp_path):
    base = tmp_path / "compta locale.db"
    with sqlite3.connect(base) as connexion:
        connexion.execute(
            "create table ecritures (journal text, numero integer, piece text, compte text, debit integer, credit integer)"
        )
        connexion.executemany(
            "insert into ecritures values (?, ?, ?, ?, ?, ?)",
            [tuple(e[c] for c in ("journal", "numero", "piece", "compte", "debit", "credit")) for e in AVANT],
        )
    connexion.close()
    avant = base.read_bytes()
    lignes = ds.lire_sqlite(base, "select * from ecritures where journal = ? order by numero, compte", ("AC",))
    assert len(lignes) == 4 and lignes[0] == {
        "journal": "AC",
        "numero": 1,
        "piece": "FA-1",
        "compte": "401000",
        "debit": 0,
        "credit": 120_00,
    }
    assert ds.lire_sqlite(base, "  WITH t AS (select count(*) n from ecritures) select n from t") == [{"n": 8}]
    assert (
        instantane("base", BASE_LOCALE, ds.lire_sqlite(base, "select * from ecritures")).empreinte
        == instantane("base", BASE_LOCALE, AVANT).empreinte
    )
    for requete in (
        "delete from ecritures",
        "insert into ecritures values ('AC', 9, 'P', '6', 1, 0)",
        "drop table ecritures",
    ):
        with pytest.raises(ErreurDelta, match="Lecture seule"):
            ds.lire_sqlite(base, requete)
    with pytest.raises(sqlite3.Error):
        ds.lire_sqlite(base, "select 1; delete from ecritures")
    assert base.read_bytes() == avant


def test_les_colonnes_d_un_fec_sont_ramenees_aux_noms_du_schema():
    fec = [
        {
            "JOURNALCODE": "AC",
            "EcritureNum": "12",
            "EcritureDate": "20260114",
            "CompteNum": "606100",
            "PieceRef": "FA-12",
            "EcritureLib": "Achat",
            "Debit": "120,00",
            "Credit": "0,00",
            "ValidDate": "",
        }
    ]
    assert ds.renommer(fec) == [
        {
            "journal": "AC",
            "numero": "12",
            "date": "20260114",
            "compte": "606100",
            "piece": "FA-12",
            "libelle": "Achat",
            "debit": "120,00",
            "credit": "0,00",
        }
    ]
    assert instantane("fec", EXPORT_COMPLET, ds.renommer(fec)).agregats == {"606100": 120_00}
    with pytest.raises(ErreurDelta, match="Colonnes absentes : Credit, PieceRef"):
        ds.renommer([{k: v for k, v in fec[0].items() if k not in ("Credit", "PieceRef")}])


# --- Instantanés -------------------------------------------------------------------------------------------------------------


def test_l_empreinte_d_un_instantane_ne_depend_pas_de_l_ordre_de_l_export():
    reference, rng = instantane("d", EXPORT_COMPLET, AVANT), random.Random(140)
    for _ in range(20):
        melange = AVANT[:]
        rng.shuffle(melange)
        assert instantane("autre nom", EXPORT_COMPLET, melange).empreinte == reference.empreinte
    assert reference.agregats == {"606100": 590_00, "401000": -590_00} and reference.perimetre is None
    assert reference.lignes["AC|1"] == ds.Entree(
        "AC", reference.lignes["AC|1"].empreinte, 2, (("401000", -120_00), ("606100", 120_00))
    )
    assert instantane("d", BASE_LOCALE, AVANT).empreinte != reference.empreinte  # le niveau fait partie de l'état
    assert instantane("d", EXPORT_COMPLET, APRES).empreinte != reference.empreinte
    assert ds._soldes(reference.lignes) == reference.agregats and len(ds._sceau([1])) == 64


def test_une_balance_donne_les_soldes_sans_les_lignes():
    balance = instantane(
        "d",
        BALANCE,
        [
            {"compte": "512000", "debit": "61 714,34", "credit": ""},
            {"compte": "401000", "debit": "0", "credit": "590,00"},
            {"compte": "512000", "debit": "", "credit": "215,40"},
        ],
        ds.SCHEMA_BALANCE,
    )
    assert (
        balance.agregats == {"512000": 6149894, "401000": -59000}
        and balance.lignes == {}
        and balance.perimetre is None
    )


def test_un_journal_couvre_son_perimetre_et_ne_donne_pas_de_solde_entier():
    achats = [ligne for ligne in AVANT if ligne["journal"] == "AC"]
    extrait = instantane("d", JOURNAL, achats)
    assert (
        extrait.perimetre == frozenset({"AC"})
        and extrait.agregats is None
        and set(extrait.lignes) == {"AC|1", "AC|2"}
    )
    assert instantane("d", JOURNAL, [], perimetre=("AC",)).perimetre == frozenset(
        {"AC"}
    )  # un journal vidé reste couvert
    with pytest.raises(ErreurDelta, match="hors du périmètre annoncé"):
        instantane("d", JOURNAL, AVANT, perimetre=("AC",))


def test_un_instantane_refuse_un_niveau_un_champ_ou_une_cle_incoherents():
    with pytest.raises(ErreurDelta, match="Niveau « FEC » inconnu"):
        instantane("d", "FEC", AVANT)
    with pytest.raises(ErreurDelta, match="Champ « numero » absent"):
        instantane("d", EXPORT_COMPLET, [{"journal": "AC", "compte": "6", "debit": 1, "credit": 0}])
    with pytest.raises(ErreurDelta, match="partagée par deux groupes"):
        instantane(
            "d",
            EXPORT_COMPLET,
            [{"journal": "AC", "numero": 1}, {"journal": "VT", "numero": 1}],
            Schema(("numero",), "journal"),
        )
    with pytest.raises(ErreurDelta, match="debit illisible"):
        instantane(
            "d", EXPORT_COMPLET, [{"journal": "AC", "numero": 1, "compte": "6", "debit": "1.200", "credit": 0}]
        )


# --- Comparaison et application ----------------------------------------------------------------------------------------------


def test_deux_exports_complets_se_comparent_ligne_a_ligne_et_solde_a_solde():
    modifie = livre(ACHAT, ecriture("VT", 3, 310_00), BANQUE, ecriture("OD", 5, 10_00))
    delta = comparer(instantane("d", EXPORT_COMPLET, AVANT), instantane("d", EXPORT_COMPLET, modifie))
    assert (delta.ajoutees, delta.retirees, delta.modifiees, delta.inchangees) == (("OD|5",), ("AC|2",), ("VT|3",), 2)
    assert (
        delta.agregats == {"401000": (-590_00, -490_00), "606100": (590_00, 490_00)}
        and not delta.identique
        and delta.hors_perimetre == 0
    )
    meme = comparer(instantane("d", EXPORT_COMPLET, AVANT), instantane("d", BASE_LOCALE, list(reversed(AVANT))))
    assert (
        meme.identique
        and meme.inchangees == 4
        and meme.lignes_comparees
        and meme.agregats_compares
        and len(meme.empreinte) == 64
    )


def test_un_mini_export_ne_fait_pas_croire_que_le_reste_a_disparu():
    base = instantane("d", EXPORT_COMPLET, AVANT)
    achats = instantane("d", JOURNAL, [ligne for ligne in APRES if ligne["journal"] == "AC"], perimetre=("AC",))
    delta = comparer(base, achats)
    assert delta.retirees == ("AC|2",) and delta.ajoutees == () and delta.modifiees == () and delta.inchangees == 1
    assert (
        delta.hors_perimetre == 2 and delta.lignes_comparees and not delta.agregats_compares and delta.agregats == {}
    )
    inverse = comparer(achats, base)
    assert inverse.ajoutees == ("AC|2",) and inverse.hors_perimetre == 2


def test_une_balance_se_compare_a_un_export_par_les_seuls_soldes():
    base = instantane("d", EXPORT_COMPLET, AVANT)
    balance = instantane(
        "d",
        BALANCE,
        [
            {"compte": "606100", "debit": "470,00", "credit": ""},
            {"compte": "401000", "debit": "", "credit": "470,00"},
        ],
        ds.SCHEMA_BALANCE,
    )
    delta = comparer(base, balance)
    assert (
        not delta.lignes_comparees and delta.agregats_compares and delta.retirees == () and delta.hors_perimetre == 4
    )
    assert delta.agregats == {"401000": (-590_00, -470_00), "606100": (590_00, 470_00)} and not delta.identique
    rien = comparer(instantane("d", JOURNAL, ACHAT), balance)  # ni lignes ni soldes en commun : rien n'est affirmé
    assert not rien.identique and not rien.lignes_comparees and not rien.agregats_compares


def test_appliquer_un_mini_export_donne_le_meme_etat_qu_un_export_complet():
    rng = random.Random(1400)
    for _ in range(60):
        journaux = ("AC", "VT", "BQ", "OD")
        avant = livre(
            *(ecriture(rng.choice(journaux), n, rng.randint(1, 900) * 100) for n in range(rng.randint(3, 25)))
        )
        touche = rng.choice(journaux)
        gardees = [ligne for ligne in avant if ligne["journal"] != touche or rng.random() < 0.6]
        apres = gardees + livre(
            *(ecriture(touche, 1000 + n, rng.randint(1, 900) * 100) for n in range(rng.randint(0, 3)))
        )
        extrait = instantane(
            "d", JOURNAL, [ligne for ligne in apres if ligne["journal"] == touche], perimetre=(touche,)
        )
        mise_a_jour = appliquer(instantane("d", EXPORT_COMPLET, avant), extrait)
        assert mise_a_jour.empreinte == instantane("d", BASE_LOCALE, apres).empreinte
        assert (
            mise_a_jour.agregats == instantane("d", BASE_LOCALE, apres).agregats and mise_a_jour.niveau == BASE_LOCALE
        )
    complet = appliquer(instantane("d", EXPORT_COMPLET, AVANT), instantane("d", EXPORT_COMPLET, APRES))
    assert complet.empreinte == instantane("d", BASE_LOCALE, APRES).empreinte
    for base, partiel in (
        (instantane("d", BALANCE, [], ds.SCHEMA_BALANCE), instantane("d", JOURNAL, ACHAT)),
        (instantane("d", JOURNAL, ACHAT), instantane("d", JOURNAL, ACHAT)),
    ):
        with pytest.raises(ErreurDelta, match="base complète"):
            appliquer(base, partiel)


# --- Déclarations : admises tout de suite, contrôlées ensuite -----------------------------------------------------------------

CLE_DOUBLON = "AC|FA-1|606100|12000|0"
ATTENDUS = (Attendu(OCCURRENCES_AU_PLUS, CLE_DOUBLON, 1, "AC"), Attendu(ANOMALIE_LEVEE, "S10-0042", perimetre="S10"))


def test_chaque_attendu_dit_ce_que_chaque_niveau_permet_de_conclure():
    complet, achats = instantane("d", EXPORT_COMPLET, APRES), instantane("d", JOURNAL, ACHAT, perimetre=("AC",))
    balance = instantane("d", BALANCE, [{"compte": "512000", "debit": "61 498,94", "credit": ""}], ds.SCHEMA_BALANCE)
    ventes = instantane("d", JOURNAL, VENTE, perimetre=("VT",))
    absente, presente = (
        Attendu(LIGNE_ABSENTE, "AC|2", perimetre="AC"),
        Attendu(LIGNE_PRESENTE, "AC|1", perimetre="AC"),
    )
    solde = Attendu(AGREGAT_EGAL, "512000", 6149894)
    resultats = {
        (a.genre, e.niveau, tuple(sorted(e.perimetre or ()))): observer(a, Synchronisation(e)).resultat
        for a in (absente, presente, solde)
        for e in (complet, achats, ventes, balance)
    }
    assert resultats == {
        (LIGNE_ABSENTE, EXPORT_COMPLET, ()): OBSERVE,
        (LIGNE_ABSENTE, JOURNAL, ("AC",)): OBSERVE,
        (LIGNE_ABSENTE, JOURNAL, ("VT",)): NON_OBSERVABLE,
        (LIGNE_ABSENTE, BALANCE, ()): NON_OBSERVABLE,
        (LIGNE_PRESENTE, EXPORT_COMPLET, ()): OBSERVE,
        (LIGNE_PRESENTE, JOURNAL, ("AC",)): OBSERVE,
        (LIGNE_PRESENTE, JOURNAL, ("VT",)): NON_OBSERVABLE,
        (LIGNE_PRESENTE, BALANCE, ()): NON_OBSERVABLE,
        (AGREGAT_EGAL, EXPORT_COMPLET, ()): CONTREDIT,
        (AGREGAT_EGAL, JOURNAL, ("AC",)): NON_OBSERVABLE,
        (AGREGAT_EGAL, JOURNAL, ("VT",)): NON_OBSERVABLE,
        (AGREGAT_EGAL, BALANCE, ()): OBSERVE,
    }
    assert observer(Attendu(LIGNE_ABSENTE, "AC|1", perimetre="AC"), Synchronisation(complet)).resultat == CONTREDIT
    assert observer(Attendu(LIGNE_PRESENTE, "AC|2", perimetre="AC"), Synchronisation(complet)).resultat == CONTREDIT
    assert observer(solde, Synchronisation(balance)).detail == "solde 6149894, attendu 6149894"
    with pytest.raises(ErreurDelta, match="Attendu « DEVINE » inconnu"):
        observer(Attendu("DEVINE", "x"), Synchronisation(complet))


def test_une_anomalie_n_est_dite_levee_que_si_son_controle_a_ete_rejoue():
    etat, levee = instantane("d", EXPORT_COMPLET, APRES), Attendu(ANOMALIE_LEVEE, "S10-0042", perimetre="S10")
    assert observer(levee, Synchronisation(etat)).resultat == NON_OBSERVABLE
    assert observer(levee, Synchronisation(etat, frozenset())).resultat == OBSERVE
    assert observer(levee, Synchronisation(etat, frozenset({"S10-0042"}))).resultat == CONTREDIT
    assert observer(levee, Synchronisation(etat, frozenset(), frozenset({"G13"}))).resultat == NON_OBSERVABLE
    assert (
        observer(levee, Synchronisation(etat, frozenset(), frozenset({"S10"}))).detail
        == "l'anomalie n'est plus relevée"
    )


def test_un_doublon_declare_supprime_est_confirme_par_le_journal_pas_par_la_balance():
    balance = instantane("d", BALANCE, [{"compte": "606100", "debit": "470,00", "credit": ""}], ds.SCHEMA_BALANCE)
    statut, constats = controler(ATTENDUS, Synchronisation(balance))
    assert statut == VALIDEE_DECLARATIF and [c.resultat for c in constats] == [NON_OBSERVABLE, NON_OBSERVABLE]
    achats = instantane(
        "d", JOURNAL, [ligne for ligne in APRES if ligne["journal"] == "AC"], CONTENU, perimetre=("AC",)
    )
    assert (
        controler(ATTENDUS, Synchronisation(achats))[0] == VALIDEE_DECLARATIF
    )  # le contrôle S10 n'a pas encore été rejoué
    assert controler(ATTENDUS, Synchronisation(achats, frozenset(), frozenset({"S10"})))[0] == CONFIRMEE
    encore = instantane(
        "d", JOURNAL, [ligne for ligne in AVANT if ligne["journal"] == "AC"], CONTENU, perimetre=("AC",)
    )
    statut, constats = controler(ATTENDUS, Synchronisation(encore, frozenset({"S10-0042"})))
    assert (
        statut == INFIRMEE
        and [c.resultat for c in constats] == [CONTREDIT, CONTREDIT]
        and constats[0].detail == "2 occurrence(s) de la ligne"
    )
    assert controler(ATTENDUS[:1], Synchronisation(encore))[0] == INFIRMEE  # un seul attendu contredit suffit


def test_le_registre_admet_tout_de_suite_puis_confirme_ou_infirme(tmp_path):
    fichier = tmp_path / "declarations.jsonl"
    registre = ds.RegistreDeclarations(fichier, HORLOGE)
    admise = registre.declarer("S10-0042", "S10", "SUPPRESSION_BROUILLARD", ATTENDUS, "j.petit")
    assert (
        admise["statut"] == VALIDEE_DECLARATIF
        and admise["controle"] is None
        and registre.en_attente() == ["S10-0042"]
    )
    registre.declarer(
        "G13-0001", "G13", "SUPPRESSION_BROUILLARD", [Attendu(AGREGAT_EGAL, "512000", 6149894)], "j.petit"
    )
    balance = instantane("d", BALANCE, [{"compte": "512000", "debit": "61 498,94", "credit": ""}], ds.SCHEMA_BALANCE)
    assert registre.synchroniser(Synchronisation(balance)) == {"S10-0042": VALIDEE_DECLARATIF, "G13-0001": CONFIRMEE}
    encore = instantane(
        "d", JOURNAL, [ligne for ligne in AVANT if ligne["journal"] == "AC"], CONTENU, perimetre=("AC",)
    )
    assert registre.synchroniser(Synchronisation(encore, frozenset({"S10-0042"}))) == {"S10-0042": INFIRMEE}
    assert registre.en_attente() == [] and registre.synchroniser(Synchronisation(balance)) == {}
    relu = ds.RegistreDeclarations(fichier, HORLOGE)
    etat = relu.etat()
    assert etat["G13-0001"]["statut"] == CONFIRMEE and etat["G13-0001"]["controle"]["niveau"] == BALANCE
    assert etat["S10-0042"]["statut"] == INFIRMEE and etat["S10-0042"]["controle"]["constats"][0] == [
        CLE_DOUBLON,
        CONTREDIT,
        "2 occurrence(s) de la ligne",
    ]
    assert relu.integre() and len(relu.evenements) == 5 and etat["S10-0042"]["le"] == "2027-01-02T09:30:00+00:00"
    relu.declarer(
        "S10-0042", "S10", "ECRITURE_CORRECTIVE", [Attendu(LIGNE_PRESENTE, "OD|77", perimetre="OD")], "j.petit"
    )  # nouvelle réponse
    assert relu.en_attente() == ["S10-0042"]


def test_le_registre_refuse_une_parole_sans_attendu_un_doublon_et_un_journal_altere(tmp_path):
    fichier = tmp_path / "declarations.jsonl"
    registre = ds.RegistreDeclarations(fichier, HORLOGE)
    with pytest.raises(ErreurDelta, match="Déclaration sans attendu"):
        registre.declarer("S10-0042", "S10", "SUPPRESSION_BROUILLARD", [], "j.petit")
    with pytest.raises(ErreurDelta, match="Attendu inconnu : DEVINE"):
        registre.declarer("S10-0042", "S10", "SUPPRESSION_BROUILLARD", [Attendu("DEVINE", "x")], "j.petit")
    registre.declarer("S10-0042", "S10", "SUPPRESSION_BROUILLARD", ATTENDUS, "j.petit")
    with pytest.raises(ErreurDelta, match="déjà en attente de contrôle"):
        registre.declarer("S10-0042", "S10", "SUPPRESSION_BROUILLARD", ATTENDUS, "c.morel")
    assert ds.RegistreDeclarations(None, HORLOGE).evenements == [] and not (tmp_path / "absent.jsonl").exists()
    lignes = fichier.read_text(encoding="utf-8").splitlines()
    fichier.write_text(lignes[0].replace("j.petit", "c.morel") + "\n", encoding="utf-8")
    with pytest.raises(ErreurDelta, match="Registre altéré"):
        ds.RegistreDeclarations(fichier, HORLOGE)
    evenement = json.loads(lignes[0])
    assert evenement["precedent"] == "" and evenement["empreinte"] == ds._sceau(
        {k: v for k, v in evenement.items() if k != "empreinte"}
    )


# --- Banc --------------------------------------------------------------------------------------------------------------------


def test_le_banc_retrouve_l_ecriture_supprimee_sans_toucher_aux_autres_journaux(capsys):
    mesure = ds.mesurer(4_000)
    assert (
        mesure["retirees"] == 1
        and mesure["lignes"] == 4_000
        and mesure["lignes_du_journal"] == 998
        and mesure["hors_perimetre"] == 1_500
    )
    assert all(
        mesure[nom] >= 0
        for nom in ("instantane_complet_ms", "instantane_journal_ms", "comparaison_ms", "application_ms")
    )
    ecritures = ds._ecritures_de_banc(8)
    assert [e["journal"] for e in ecritures] == ["AC", "AC", "VT", "VT", "BQ", "BQ", "OD", "OD"]
    assert instantane("banc", EXPORT_COMPLET, ecritures).agregats == {"606100": 1200, "401000": -1200}
    assert ds.main(["2000"]) == 0 and json.loads(capsys.readouterr().out)["lignes"] == 2_000
    assert (
        ds._sceller("s", BALANCE, None, {}, {"512000": 1}).empreinte
        == instantane(
            "s", BALANCE, [{"compte": "512000", "debit": 1}], Schema(("compte",), "", "compte", "debit")
        ).empreinte
    )
    assert Path(ds.__file__).name == "moteur_delta_sync_universel.py"
