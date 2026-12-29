"""Indexeur multimodal (étape 113) : factures, bilans et schémas lus, prouvés par Z3, puis retrouvés."""

from __future__ import annotations

import random
import time
from decimal import Decimal
from fractions import Fraction

import pytest

from src import indexeur_multimodal_z3 as im

FACTURE = """# Facture FAC-2O24-OO17

Émise le l2/O3/2O24 par Atelier Boréal pour un montant de 1 8OO,OO €.

Tableau 1 : Détail des prestations

| Réf | Désignation | Qté | PU HT | Montant HT |
|-----|-------------|-----|-------|------------|
| B12 | Audit | 2 | 4OO,OO | 8OO,OO |
| S3  | Formation | 3 | 200,00 | 600 , 00 |
| O7  | Support | 1 | 1OO,00 | l00,00 |
|     | Total HT | | | 1 5OO,OO |
|     | TVA 2O % | | | 3OO,OO |
|     | **Total TTC** | | | **1 8OO,OO €** |
"""

SCHEMAS = """## Architecture

```mermaid
flowchart LR
    A[Client web] -->|HTTPS| B{Passerelle}
    B -- jeton valide --> C[(Base comptable)]
    B -.-> D["Journal (audit)"] & E
```
Figure 1 : Parcours d'une requête de paiement

+----------+  SQL   +---------+
| Serveur  |--lit-->| Cache   |
| fiscal   |        |         |
+----------+        +---------+
     |
     v
+----------+
| Archives |
+----------+
Figure 2 : Conservation des factures
"""


@pytest.fixture
def parseur():
    return im.ParseurDocumentStructure()


@pytest.fixture
def validateur():
    return im.ValidateurArithmetiqueZ3()


@pytest.fixture
def index():
    index = im.IndexeurMultimodalSouverain()
    index.indexer(FACTURE, "facture")
    index.indexer(SCHEMAS, "schemas")
    return index


def valider(texte, **options):
    return im.ValidateurArithmetiqueZ3(**options).valider(im.ParseurDocumentStructure().analyser(texte, "d"))


# --- facture et bilan complets


def test_facture_bruitee_lue_et_prouvee(parseur, validateur):
    document = parseur.analyser(FACTURE, "facture")
    (tableau,) = document.tableaux
    assert tableau.legende == "Tableau 1 : Détail des prestations"
    assert [ligne[4].valeur for ligne in tableau.lignes] == [Decimal(v) for v in (800, 600, 100, 1500, 300, 1800)]
    assert [ligne[0].texte for ligne in tableau.lignes[:3]] == ["B12", "S3", "O7"]
    rapport = validateur.valider(document)
    assert rapport.verdict == im.COHERENT and not rapport.anomalies and not rapport.non_couvertes
    assert {c[0] for c in rapport.contraintes} == {im.SOMME, im.HT_TVA_TTC, im.TAUX_TVA, im.PRODUIT}
    assert all(respectee for *_, respectee in rapport.contraintes)


BILAN = """Poste                      2023        2024
ACTIF
Immobilisations          10 000      12 000
Stocks                    5 000       4 000
Total actif              15 000      16 000
PASSIF
Capitaux propres          9 000      10 000
Dettes                    6 000       {dettes}
Total passif             15 000      16 000
"""


def test_bilan_aligne_actif_egal_passif():
    rapport = valider(BILAN.format(dettes="6 000"))
    assert rapport.verdict == im.COHERENT
    assert [c[0] for c in rapport.contraintes].count(im.ACTIF_PASSIF) == 2
    assert [c[0] for c in rapport.contraintes].count(im.SOMME) == 4


def test_bilan_erreur_limitee_a_sa_colonne():
    rapport = valider(BILAN.format(dettes="8 000"))
    (anomalie,) = rapport.anomalies
    assert {s.colonne for s in anomalie.suspects} == {"2024"}
    # Le total passif est tenu par l'actif : seuls les deux postes du passif restent possibles.
    assert {s.ligne for s in anomalie.suspects} == {"Capitaux propres", "Dettes"}


def test_facture_en_deux_blocs_reliee():
    texte = """Désignation;Quantité;Prix unitaire;Montant
Vis;10;1,50;15,00
Écrous;4;2,25;{ecrous}

Total HT : 24,00 €
TVA (20 %) : 4,80 €
Total TTC : 28,80 €
"""
    assert valider(texte.format(ecrous="9,00")).verdict == im.COHERENT
    (anomalie,) = valider(texte.format(ecrous="6,00")).anomalies
    assert (anomalie.localisation, anomalie.cellule.adresse) == (im.PROUVEE, "L2C4")
    assert anomalie.cellule.attendu == Decimal("9.00")


def test_sous_totaux_remise_acompte_et_net():
    rapport = valider("""| Poste | Montant |
|---|---|
| Lot A | 100,00 |
| Lot B | 50,00 |
| Sous-total 1 | 150,00 |
| Lot C | 80,00 |
| Sous-total 2 | 80,00 |
| Remise | 30,00 |
| Total HT | 200,00 |
| TVA 5,5 % | 11,00 |
| Total TTC | 211,00 |
| Acompte versé | 11,00 |
| Net à payer | 200,00 |
""")
    assert rapport.verdict == im.COHERENT, rapport.anomalies
    assert im.NET in {c[0] for c in rapport.contraintes}


# --- erreurs de lecture


@pytest.mark.parametrize(("avant", "apres", "adresse", "attendu"), [
    ("| 8OO,OO |", "| 300,00 |", "L1C5", "800.00"),  # total de ligne
    ("| 3OO,OO |", "| 380,00 |", "L5C5", "300.00"),  # TVA
    ("| 1 5OO,OO |", "| 1 600,00 |", "L4C5", "1500.00"),  # total HT
    ("**1 8OO,OO €**", "**1 300,00 €**", "L6C5", "1800.00"),  # total TTC
    ("| 3 | 200,00", "| 8 | 200,00", "L2C3", "3"),  # quantité, face au prix unitaire
])
def test_cellule_fautive_designee(avant, apres, adresse, attendu):
    assert avant in FACTURE
    rapport = valider(FACTURE.replace(avant, apres))
    (anomalie,) = rapport.anomalies
    assert rapport.verdict == im.ANOMALIE
    designee = [s for s in anomalie.suspects if s.adresse == adresse]
    assert designee and designee[0].attendu == Decimal(attendu)
    if adresse == "L2C3":  # quantité ou prix : l'arithmétique seule ne tranche pas, la lecture oui
        assert anomalie.localisation in (im.PROBABLE, im.AMBIGUE)
    else:
        assert anomalie.localisation == im.PROUVEE and anomalie.cellule == designee[0]
        assert anomalie.cellule.ecart == anomalie.cellule.lu - Decimal(attendu)


def test_deux_erreurs_simultanees_prouvees():
    rapport = valider(FACTURE.replace("| 8OO,OO |", "| 300,00 |").replace("| 600 , 00 |", "| 680,00 |"))
    assert {(a.localisation, a.cellule.adresse, a.cellule.attendu) for a in rapport.anomalies} == {
        (im.PROUVEE, "L1C5", Decimal("800.00")), (im.PROUVEE, "L2C5", Decimal("600.00"))}


def test_sans_redondance_aucun_coupable_invente():
    rapport = valider("Total HT : 1 000,00 €\nTVA : 250,00 €\nTotal TTC : 1 200,00 €\n")
    (anomalie,) = rapport.anomalies
    assert anomalie.localisation == im.AMBIGUE and anomalie.cellule is None
    assert {(s.ligne, s.attendu) for s in anomalie.suspects} == {
        ("Total HT", Decimal("950.00")), ("TVA", Decimal("200.00")), ("Total TTC", Decimal("1250.00"))}


def test_cellule_illisible_deduite():
    rapport = valider(FACTURE.replace("| 3OO,OO |", "| 3#0,00 |"))
    assert rapport.verdict == im.INCOMPLET and not rapport.anomalies
    (deduite,) = rapport.deductions
    assert (deduite.adresse, deduite.lu, deduite.attendu) == ("L5C5", None, Decimal("300"))


def test_injection_aleatoire_jamais_silencieuse():
    """Toute altération d'un montant est vue, et une cellule dite prouvée est toujours la bonne."""
    hasard = random.Random(113)
    for _ in range(40):
        postes = [(hasard.randint(1, 9), Decimal(hasard.randint(100, 99_999)) / 100) for _ in range(4)]
        totaux = [q * p for q, p in postes]
        ht = sum(totaux)
        tva = (ht * Decimal("0.2")).quantize(Decimal("0.01"))
        colonne = [*totaux, ht, tva, ht + tva]
        cible = hasard.randrange(len(colonne))
        juste, faux = colonne[cible], colonne[cible] + Decimal(hasard.choice((1, 10, 30, 300))) * hasard.choice((1, -1))
        noms = ["P1", "P2", "P3", "P4", "Total HT", "TVA 20 %", "Total TTC"]

        def tableau(valeurs, noms=noms, postes=postes):
            lignes = [f"{nom};{postes[i][0] if i < 4 else ''};{postes[i][1] if i < 4 else ''};{v:.2f}"
                      for i, (nom, v) in enumerate(zip(noms, valeurs, strict=True))]
            return "Article;Qté;PU HT;Montant HT\n" + "\n".join(lignes)

        assert valider(tableau(colonne)).verdict == im.COHERENT
        colonne[cible] = faux
        (anomalie,) = valider(tableau(colonne)).anomalies
        assert anomalie.localisation == im.PROUVEE
        assert (anomalie.cellule.ligne, anomalie.cellule.attendu) == (noms[cible], juste)


# --- comptabilité générale

JOURNAL = """Compte;Libellé;Débit;Crédit
607000;Achats;1 000,00;
445660;TVA déductible;{tva};
401000;Fournisseurs;;1 200,00
{total}"""


def test_debit_egal_credit():
    total = ";Totaux;1 200,00;1 200,00"
    rapport = valider(JOURNAL.format(tva="200,00", total=total))
    assert rapport.verdict == im.COHERENT
    assert [c[0] for c in rapport.contraintes] == [im.SOMME, im.SOMME, im.DEBIT_CREDIT]
    assert valider(JOURNAL.format(tva="200,00", total="")).verdict == im.COHERENT
    assert valider(JOURNAL.format(tva="280,00", total="")).verdict == im.ANOMALIE


def test_releve_avec_solde_non_equilibre():
    rapport = valider("Date;Libellé;Débit;Crédit;Solde\n01/02/2024;Virement;;500,00;500,00\n"
                      "02/02/2024;Loyer;300,00;;200,00\n")
    assert rapport.verdict == im.SANS_CONTRAINTE and len(rapport.non_couvertes) == 4


def test_colonnes_ht_tva_ttc_par_ligne():
    texte = ("| Client | HT | Taux TVA | TVA | TTC |\n|---|---|---|---|---|\n| Nord | 33,33 | 20 % | 6,67 | 40,00 |\n"
             "| Sud | 100,00 | 10 % | 10,00 | {} |\n| Total | 133,33 | | 16,67 | 150,00 |\n")
    assert valider(texte.format("110,00")).verdict == im.COHERENT
    (anomalie,) = valider(texte.format("170,00")).anomalies
    assert (anomalie.localisation, anomalie.cellule.adresse) == (im.PROUVEE, "L2C5")


# --- formats de tableaux


@pytest.mark.parametrize(("forme", "texte"), [
    ("markdown", "| Poste | Montant |\n|---|---|\n| Loyer | 1 200,50 |\n| Total | 1 200,50 |"),
    ("csv", "Poste;Montant\nLoyer;1 200,50\nTotal;1 200,50"),
    ("csv", 'Poste,Montant,Note\nLoyer,"1,200.50",a\nTotal,"1,200.50",b'),
    ("grille", "+-------+----------+\n| Poste | Montant  |\n+=======+==========+\n| Loyer | 1 200,50 |\n"
               "| Total | 1 200,50 |\n+-------+----------+"),
    ("aligne", "Poste      Montant\n-----      -------\nLoyer      1 200,50\nTotal ....... 1 200,50"),
])
def test_formats_ramenes_au_meme_canon(parseur, forme, texte):
    (tableau,) = parseur.analyser(texte).tableaux
    assert tableau.format == forme and tableau.entetes[:2] == ("Poste", "Montant")
    assert [ligne[1].valeur for ligne in tableau.lignes] == [Decimal("1200.50")] * 2
    assert [tableau.libelle(i) for i in (1, 2)] == ["Loyer", "Total"]


def test_grille_alignee_cellules_vides(parseur):
    (tableau,) = parseur.analyser("Libellé            Débit       Crédit\nAchats            100,00\n"
                                  "Fournisseurs                    100,00\n").tableaux
    assert [[c.texte for c in ligne] for ligne in tableau.lignes] == [["Achats", "100,00", ""],
                                                                      ["Fournisseurs", "", "100,00"]]


# --- bruit OCR


@pytest.mark.parametrize(("lu", "valeur"), [
    ("1 2OO,5O", "1200.50"), ("l.234,S6", "1234.56"), ("1,234,56", "1234.56"), ("12 34 , 56", "1234.56"),
    ("(1 OOO,00)", "-1000.00"), ("O,OO", "0.00"), ("1 234;56 €", "1234.56"),
])
def test_montants_repares(lu, valeur):
    nombre = im.analyser_nombre(lu, ocr=True)
    assert nombre.valeur == Decimal(valeur) and nombre.corrige
    assert im.analyser_nombre(lu) is None  # sans mode OCR, rien n'est deviné


@pytest.mark.parametrize("lu", ["10 20", "BOL", "12.34,56", "12/03/2024", "SO", "", "1 2#0"])
def test_montants_refuses(lu):
    assert im.analyser_nombre(lu, ocr=True) is None


def test_separateur_seul_signale_ambigu():
    assert im.analyser_nombre("1.234").ambigu and im.analyser_nombre("1,234").valeur == 1234
    assert not im.analyser_nombre("0,125").ambigu and im.analyser_nombre("0,125").valeur == Decimal("0.125")


RECIT_INTACT = """Olivier boit 3 BOLS de SOJA et de l'H2O ; la vitamine B12, l'iPhone 5S et le bucket S3 restent.
Il en a 2, Sol en veut 5 l. En 2023, 45 € ont été versés. Voir B2,S4 et lib1.so, réf. FAC-2O24-OO1.
Le lot O2,O3 pèse 12 kg ; COVID-19, 24/7, version 1.10.2, IBAN FR76 3000 6000 0112."""


def test_recit_strictement_intact():
    assert im.nettoyer_recit(RECIT_INTACT) == (RECIT_INTACT, ())


def test_recit_bruite_repare_et_idempotent():
    brut = "Olivier règle 1 2OO,5O € le l2/O3/2O24, soit 2O % ; Il 5OO € dès le 3O juin 2O24, en 2O25, puis 234 ,56 €."
    propre, corrections = im.nettoyer_recit(brut)
    assert propre == ("Olivier règle 1 200,50 € le 12/03/2024, soit 20 % ; Il 500 € dès le 30 juin 2024, en 2025, "
                      "puis 234,56 €.")
    assert len(corrections) == 7
    assert im.nettoyer_recit(propre) == (propre, ())
    assert im.nettoyer_recit("le 3l/O2/2O24")[0] == "le 3l/O2/2O24"  # 31 février : on ne touche à rien


def test_bloc_de_code_intact(parseur):
    code = "prix = '1 2OO,5O €'"
    (bloc,) = parseur.analyser(f"```python\n{code}\n```").blocs
    assert (bloc.type, bloc.texte) == ("code", code)


# --- schémas


def test_mermaid_noeuds_liens_legende(parseur):
    schema = parseur.analyser(SCHEMAS).schemas[0]
    assert (schema.format, schema.genre) == ("mermaid", "flowchart")
    assert dict(schema.noeuds) == {"A": "Client web", "B": "Passerelle", "C": "Base comptable",
                                   "D": "Journal (audit)", "E": "E"}
    assert schema.liens == (im.Lien("Client web", "Passerelle", "HTTPS"),
                            im.Lien("Passerelle", "Base comptable", "jeton valide"),
                            im.Lien("Passerelle", "Journal (audit)"), im.Lien("Passerelle", "E"))
    assert schema.legende == "Figure 1 : Parcours d'une requête de paiement"


def test_mermaid_sequence_sans_cloture(parseur):
    (schema,) = parseur.analyser("sequenceDiagram\n  participant C as Client\n  C->>API: POST /paiement\n"
                                 "  API-->>C: 201\n").schemas
    assert schema.liens == (im.Lien("Client", "API", "POST /paiement"), im.Lien("API", "Client", "201"))


def test_ascii_boites_et_fleches(parseur):
    schema = parseur.analyser(SCHEMAS).schemas[1]
    assert [nom for _, nom in schema.noeuds] == ["Serveur fiscal", "Cache", "Archives"]
    assert set(schema.liens) == {im.Lien("Serveur fiscal", "Cache", "lit"), im.Lien("Serveur fiscal", "Archives")}
    assert schema.legende == "Figure 2 : Conservation des factures"
    (enligne,) = parseur.analyser("[Saisie] --> [Contrôle] --> [Paiement]").schemas
    assert enligne.liens == (im.Lien("Saisie", "Contrôle"), im.Lien("Contrôle", "Paiement"))


# --- index


def test_recherche_par_colonne_entite_et_plage(index):
    (cellule,) = index.rechercher(colonne="Montant HT", entite="Formation")
    assert (cellule.valeur, cellule.metadonnees["adresse"]) == (Decimal("600.00"), "L2C5")
    assert cellule.metadonnees["corrigee_ocr"] and cellule.metadonnees["brut"] == "600 , 00"
    plage = index.rechercher(colonne="montant ht", minimum=600, maximum="1500")
    assert [r.valeur for r in plage] == [800, 600, 1500]
    assert {r.type for r in index.rechercher(minimum=1800)} == {"cellule", "paragraphe"}
    assert [r.metadonnees["ligne"] for r in index.rechercher(colonne="Réf", entite="B12")] == ["Audit"]


def test_recherche_hybride_cellules_et_legendes(index):
    assert index.rechercher("montant HT de la formation", types=["cellule"])[0].metadonnees["adresse"] == "L2C5"
    assert index.rechercher("1 500")[0].valeur == 1500
    assert index.rechercher("conservation des factures", types=["schema"])[0].bloc == "schemas#S2"
    assert index.rechercher("parcours paiment")[0].bloc == "schemas#S1"  # faute de frappe tolérée
    assert [r.bloc for r in index.rechercher(entite="Base comptable")] == ["schemas#S1"]
    assert index.rechercher("zygomatique") == []


def test_index_porte_la_validation_et_se_remplace(index):
    assert index.rechercher(types=["tableau"])[0].metadonnees["validation"] == im.COHERENT
    rapport = index.indexer(FACTURE.replace("| 3OO,OO |", "| 380,00 |"), "facture")
    assert rapport.verdict == im.ANOMALIE
    (tableau,) = index.rechercher(types=["tableau"])
    assert tableau.metadonnees["anomalies"] == ["L5C5"]
    (tva,) = index.rechercher(colonne="Montant HT", entite="TVA")
    assert tva.valeur == 380 and tva.metadonnees["anomalie"] == im.PROUVEE
    assert index.retirer("facture") and not index.retirer("facture")
    assert index.rechercher(types=["tableau"]) == []


@pytest.mark.parametrize("texte", ["000 " * 10_000, "AA-" * 10_000, "a-" * 15_000, "1O " * 10_000, "+--+ " * 2_000])
def test_texte_hostile_en_temps_borne(texte):
    debut = time.perf_counter()
    im.IndexeurMultimodalSouverain().indexer(texte, "hostile")
    assert time.perf_counter() - debut < 2.0  # quelques dizaines de ms en temps normal


def test_titre_vide_et_nombre_demesure(parseur):
    assert [b.texte for b in parseur.analyser("# \nSuite").paragraphes] == ["# \nSuite"]
    assert im.analyser_nombre("9" * 5_000) is None
    assert valider("Poste;Montant\nA;" + "9" * 5_000 + "\nB;1,00\nTotal;1,00").verdict == im.INCOMPLET


def test_determinisme_et_refus(parseur):
    assert parseur.analyser(FACTURE).empreinte == im.ParseurDocumentStructure().analyser(FACTURE).empreinte
    assert valider(FACTURE).empreinte == valider(FACTURE).empreinte
    assert parseur.analyser("").blocs == ()
    with pytest.raises(im.ErreurDocument):
        parseur.analyser("x" * (im.MAX_CARACTERES + 1))
    with pytest.raises(im.ErreurDocument):
        parseur.analyser(None)


# --- utilitaires internes très appelés : un défaut ici fausserait toutes les preuves

COLONNES = """| Poste | HT | TVA | TTC | Taux |
|-------|----|-----|-----|------|
| Conseil | 100,00 | 20,00 | 120,00 | 20 % |
| Licence | 50,00 | 12.34,56 | 60,00 | 20 % |
"""


@pytest.fixture
def prouve(parseur, validateur):
    """Validateur chargé avec COLONNES, et son tableau."""
    (tableau,) = parseur.analyser(COLONNES, "d").tableaux
    validateur.valider(tableau)
    return validateur, tableau


@pytest.mark.parametrize(("texte", "attendu"), [("", 0), ("abc", 0), ("1 8OO,5O €", 3), ("FAC-2024-0017", 8)])
def test_chiffres_ne_compte_que_les_vrais_chiffres(texte, attendu):
    assert im._chiffres(texte) == attendu


def test_nommer_numerote_par_genre_et_repart_a_chaque_document(parseur):
    for source in ("a", "b"):
        document = parseur.analyser(COLONNES + "\nRécit.\n\n" + COLONNES + "\nSuite.\n", source)
        assert [t.identifiant for t in document.tableaux] == [f"{source}#T1", f"{source}#T2"]
        assert [p.identifiant for p in document.paragraphes] == [f"{source}#P1", f"{source}#P2"]
    assert (parseur._nommer("S"), parseur._nommer("S"), parseur._nommer("T")) == ("b#S1", "b#S2", "b#T3")


def test_cellule_et_lisible_selon_la_nature(prouve):
    validateur, tableau = prouve
    nom = tableau.identifiant
    assert validateur._cellule((nom, 1, 4)) is tableau.lignes[0][3]
    assert validateur._cellule((nom, 2, 3)).nature == "illisible"
    assert validateur._lisible((nom, 1, 2)) and validateur._lisible((nom, 2, 3))  # montant lu, montant à déduire
    assert not validateur._lisible((nom, 1, 1)) and not validateur._lisible((nom, 1, 5))  # libellé, taux


def test_egal_pose_resultat_moins_operandes(prouve):
    _, tableau = prouve
    validateur = im.ValidateurArithmetiqueZ3(tolerance="0.01")
    validateur.valider(tableau)
    ttc, ht, tva = ((tableau.identifiant, 1, k) for k in (4, 2, 3))
    contrainte = validateur._egal(im.HT_TVA_TTC, ttc, [(1, ht), (1, tva)], Fraction(1, 200))
    assert contrainte.termes == ((1, ttc), (-1, ht), (-1, tva)) and contrainte.produit is None
    assert contrainte.tolerance == Fraction(1, 100) + Fraction(1, 200)
    assert contrainte.description == f"{im.HT_TVA_TTC} : Conseil / TTC ({tableau.identifiant} L1C4)"
    assert sum(k * validateur._valeurs[r] for k, r in contrainte.termes) == 0


def test_chaque_ref_de_contrainte_compte_a_partir_de_un(prouve):
    validateur, tableau = prouve
    contraintes = [c for c in validateur._contraintes(tableau) if c.type == im.HT_TVA_TTC]
    assert [c.refs for c in contraintes] == [tuple((tableau.identifiant, i, k) for k in (4, 2, 3)) for i in (1, 2)]
    assert all(validateur._cellule(ref).adresse == f"L{ref[1]}C{ref[2]}" for c in contraintes for ref in c.refs)
