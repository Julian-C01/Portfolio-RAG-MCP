"""Pare-feu RGPD (étape 115) : détection, réhydratation en flux et audit, sur chaque moteur disponible."""

from __future__ import annotations

import hashlib
import json
import random

import pytest

from src import parefeu_rgpd_rust as pr

EMAIL = "jean.dupont" + "@exemple.fr"
IBAN = "FR76 3000 6000 0112 3456 7890 189"
TEL = "06 39 98 12 34"  # plage réservée à la fiction par l'Arcep
NIR = "2 55 08 14 168 025 38"
SIREN = "732 829 320"
PERSONNE = "Mme Claire Martin"
VALEURS = (EMAIL, IBAN, TEL, NIR, SIREN, PERSONNE)
DOSSIER = f"{PERSONNE} ({EMAIL}, {TEL}), NIR {NIR}, IBAN {IBAN}, société {SIREN}. Copie à {EMAIL}."
MASQUE = ("[PERSONNE_01] ([EMAIL_01], [TEL_01]), NIR [NIR_01], IBAN [IBAN_01], société [SIREN_01]. "
          "Copie à [EMAIL_01].")


@pytest.fixture(params=["python_miroir", "rust_natif"])
def parefeu(request):
    if request.param == "rust_natif" and pr._classe_rust() is None:
        pytest.skip("gnj_rust_core pas encore recompilé avec rgpd_stream_rust")
    return pr.PareFeuRgpdStreaming(request.param)


def verifier(parefeu, jeton, valeur):
    assert parefeu.anonymiser_prompt(f"Voir {valeur}, merci.") == f"Voir {jeton}, merci."
    assert parefeu.rehydrater_texte(f"Voir {jeton}, merci.") == f"Voir {valeur}, merci."


@pytest.mark.parametrize("valeur", [EMAIL, "a+b_c%d@sous.domaine.co.uk", "andré@exemple.fr", "0639981234@exemple.fr"])
def test_email(parefeu, valeur):
    verifier(parefeu, "[EMAIL_01]", valeur)


def test_email_en_fin_de_phrase(parefeu):
    assert parefeu.anonymiser_prompt(f"Écrire à {EMAIL}.") == "Écrire à [EMAIL_01]."


@pytest.mark.parametrize("valeur", [
    IBAN, IBAN.replace(" ", ""), IBAN.replace(" ", "\u00a0"), IBAN.replace(" ", "").lower(),
    "DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32",
    IBAN[:-1],  # un chiffre oublié : la donnée reste sensible
])
def test_iban(parefeu, valeur):
    verifier(parefeu, "[IBAN_01]", valeur)


def test_iban_suivi_d_un_mot_en_majuscules(parefeu):
    assert parefeu.anonymiser_prompt(f"{IBAN} MERCI") == "[IBAN_01] MERCI"


@pytest.mark.parametrize("valeur", [
    TEL, "0639981234", "01.99.00.12.34", "06-39-98-12-34", "+33639981234", "+33 6 39 98 12 34", "+33 (0)6 39 98 12 34",
    "(+33) 6 39 98 12 34", "0033 639 981 234"])
def test_telephone(parefeu, valeur):
    verifier(parefeu, "[TEL_01]", valeur)


@pytest.mark.parametrize("valeur", [NIR, NIR.replace(" ", ""), "2550814168025", "1 85 05 2A 006 084 36"])
def test_nir(parefeu, valeur):
    verifier(parefeu, "[NIR_01]", valeur)


@pytest.mark.parametrize(("texte", "attendu"), [
    (f"Société {SIREN}", "Société [SIREN_01]"),
    ("SIREN : 732829320", "SIREN : [SIREN_01]"),
    ("RCS de Paris B 732.829.320", "RCS de Paris B [SIREN_01]"),
])
def test_siren(parefeu, texte, attendu):
    assert parefeu.anonymiser_prompt(texte) == attendu
    assert parefeu.rehydrater_texte(attendu) == texte


@pytest.mark.parametrize("valeur", [
    "M. Dupont", PERSONNE, "Mlle Zoé Noël", "Dr House", "Me Élodie O'Connor", "M. Dominique de Villepin",
    "Mme Marine Le Pen", "M. J.-P. Martin", "M. DUPONT", "Mme d’Estaing"])
def test_personne(parefeu, valeur):
    verifier(parefeu, "[PERSONNE_01]", valeur)


def test_personnes_voisines_et_adresse_derriere_un_titre(parefeu):
    assert parefeu.anonymiser_prompt("M. Dupont Mme Martin") == "[PERSONNE_01] [PERSONNE_02]"
    assert parefeu.anonymiser_prompt(f"Dr {EMAIL}") == "Dr [EMAIL_01]"


@pytest.mark.parametrize("texte", [
    "", "jean@local", "@pseudo", "10 € @ l'unité",
    "TVA FR40303265045", "Réf. AB12 3456 7890 1234 5678", "de12 personnes sont venues hier",
    "Le 01-02-2024 10:30", "0.0123456789", "réf 063998123", "355081416802538", "SIRET 73282932000074",
    "SIREN 732829321", "732 829 321", "Commande 732829320", "732 829 320 €", "1 732 829 320", "732 829 320 000",
    "M. le Maire", "Mme la Présidente", "Me voici", "Mmes et MM.", "😀 é ß 漢字 \0",
])
def test_faux_positifs_rejetes(parefeu, texte):
    assert parefeu.anonymiser_prompt(texte) == texte
    assert parefeu.obtenir_rapport_conformite()["total"] == 0


def test_dossier_complet_aller_retour(parefeu):
    masque = parefeu.anonymiser_prompt(DOSSIER)
    assert masque == MASQUE
    assert parefeu.anonymiser_prompt(masque) == masque  # déjà masqué : rien ne change
    assert parefeu.rehydrater_texte(masque) == DOSSIER


def test_coherence_de_session(parefeu):
    assert parefeu.anonymiser_prompt("a@b.fr, c@d.fr, a@b.fr") == "[EMAIL_01], [EMAIL_02], [EMAIL_01]"
    assert parefeu.anonymiser_prompt("c@d.fr") == "[EMAIL_02]"
    assert pr.PareFeuRgpdStreaming(parefeu.backend).anonymiser_prompt("c@d.fr") == "[EMAIL_01]"


def test_plus_de_99_valeurs(parefeu):
    texte = " ".join(f"u{n}@exemple.fr" for n in range(1, 121))
    masque = parefeu.anonymiser_prompt(texte)
    assert masque.endswith("[EMAIL_99] [EMAIL_100] " + " ".join(f"[EMAIL_{n}]" for n in range(101, 121)))
    assert "".join(parefeu.rehydrater_flux(masque)) == texte


@pytest.mark.parametrize("taille", [1, 2, 3, 4, 5, 11, 1_000])
def test_flux_decoupe(parefeu, taille):
    masque = parefeu.anonymiser_prompt(DOSSIER)
    morceaux = list(parefeu.rehydrater_flux(masque[i:i + taille] for i in range(0, len(masque), taille)))
    assert "".join(morceaux) == DOSSIER
    assert not any("[" in morceau or "]" in morceau for morceau in morceaux)  # aucun jeton coupé ne sort


def test_jeton_coupe_entre_deux_evenements(parefeu):
    parefeu.anonymiser_prompt(EMAIL)
    assert list(parefeu.rehydrater_flux(["Bonjour [EMA", "IL_01]", " !"])) == ["Bonjour ", EMAIL, " !"]


def test_purge_finale(parefeu):
    parefeu.anonymiser_prompt(EMAIL)
    assert list(parefeu.rehydrater_flux(["fin [EMAIL_0"])) == ["fin ", "[EMAIL_0"]
    assert list(parefeu.rehydrater_flux(["suite"])) == ["suite"]
    coffre = parefeu._coffre
    assert coffre.rehydrater_chunk("fin [EMAIL_0") == "fin "
    assert (coffre.vider_tampon(), coffre.vider_tampon()) == ("[EMAIL_0", "")


def test_crochet_ordinaire_rendu_sans_attendre(parefeu):
    assert list(parefeu.rehydrater_flux(["[voir", " la note](x) t[", "0]"])) == ["[voir", " la note](x) t", "[0]"]


def test_jeton_inconnu_laisse_tel_quel(parefeu):
    parefeu.anonymiser_prompt(EMAIL)
    assert parefeu.rehydrater_texte("[EMAIL_02] [EMAIL_1] [[EMAIL_01]]") == f"[EMAIL_02] [EMAIL_1] [{EMAIL}]"


def test_flux_croises(parefeu):
    parefeu.anonymiser_prompt(f"{EMAIL} {TEL}")
    flux_a, flux_b = parefeu.rehydrater_flux(["a[EMA", "IL_01]"]), parefeu.rehydrater_flux(["b[TE", "L_01]"])
    assert [next(flux_a), next(flux_b), next(flux_a), next(flux_b)] == ["a", "b", EMAIL, TEL]


def test_jeton_ecrit_par_l_utilisateur(parefeu):
    texte = f"Le jeton [EMAIL_01] désigne {EMAIL}"
    masque = parefeu.anonymiser_prompt(texte)
    assert masque == "Le jeton [EMAIL_01] désigne [EMAIL_02]"
    assert parefeu.rehydrater_texte(masque) == texte


def test_rapport_sans_donnee_brute(parefeu):
    parefeu.anonymiser_prompt(DOSSIER)
    rapport = parefeu.obtenir_rapport_conformite()
    assert rapport["statut"] == "CONFORME_RGPD_ART_25"
    assert rapport["backend"] == parefeu.backend
    assert rapport["compteurs"] == dict.fromkeys(pr.CATEGORIES, 1)
    assert {"jeton": "[TEL_01]", "categorie": "TELEPHONE"} in rapport["journal"]
    affiche = json.dumps(rapport, ensure_ascii=False) + repr(parefeu) + repr(parefeu._coffre)
    for valeur in VALEURS:
        for forme in (valeur, valeur.replace(" ", ""), hashlib.sha256(valeur.encode()).hexdigest()):
            assert forme not in affiche
    assert "Martin" not in affiche and "dupont" not in affiche


def test_empreinte_de_session(parefeu):
    parefeu.anonymiser_prompt(EMAIL)
    empreinte = parefeu.obtenir_rapport_conformite()["empreinte_sha256"]
    assert len(empreinte) == 64 and set(empreinte) <= set("0123456789abcdef")
    parefeu.anonymiser_prompt(EMAIL)  # aucun nouveau jeton
    assert parefeu.obtenir_rapport_conformite()["empreinte_sha256"] == empreinte
    parefeu.anonymiser_prompt(TEL)
    assert parefeu.obtenir_rapport_conformite()["empreinte_sha256"] != empreinte
    autre = pr.PareFeuRgpdStreaming(parefeu.backend)
    autre.anonymiser_prompt(EMAIL)
    assert autre.obtenir_rapport_conformite()["empreinte_sha256"] != empreinte


def test_demi_caractere_refuse(parefeu):
    with pytest.raises(UnicodeEncodeError):
        parefeu.anonymiser_prompt("\ud83d")
    with pytest.raises(UnicodeEncodeError):
        list(parefeu.rehydrater_flux(["\ud83d"]))


def test_temps_lineaire(parefeu):
    for motif in ("M.", "a.", "a@", "0 ", "[E", "1.", "AB12-"):
        assert parefeu.rehydrater_texte(parefeu.anonymiser_prompt(motif * 10_000)) == motif * 10_000


def test_aller_retour_sur_textes_tires_au_hasard(parefeu):
    hasard = random.Random(115)
    briques = [*VALEURS, "[", "]", "[EMAIL_01]", "[TEL_", "M. ", "@", " ", ".", "-", "\n", "é", "7", "Le ", "SIREN "]
    for _ in range(300):
        texte = "".join(hasard.choices(briques, k=12))
        masque = parefeu.anonymiser_prompt(texte)
        bornes = sorted(hasard.choices(range(len(masque) + 1), k=5))
        morceaux = [masque[a:b] for a, b in zip([0, *bornes], [*bornes, len(masque)], strict=True)]
        assert "".join(parefeu.rehydrater_flux(morceaux)) == parefeu.rehydrater_texte(masque)
        neuf = pr.PareFeuRgpdStreaming(parefeu.backend)
        assert neuf.rehydrater_texte(neuf.anonymiser_prompt(texte)) == texte


def test_parite_des_deux_moteurs():
    if pr._classe_rust() is None:
        pytest.skip("gnj_rust_core pas encore recompilé avec rgpd_stream_rust")
    hasard = random.Random(116)
    alphabet = [*VALEURS, *"0123456789 .-+()@[]_'\n", "FR", "M. ", "Le ", "de ", "RCS ", "É", "E\u0301", "Œ", "ł", "€", "漢"]
    for _ in range(3_000):
        texte = "".join(hasard.choices(alphabet, k=20))
        rust, miroir = pr.PareFeuRgpdStreaming("rust_natif"), pr.PareFeuRgpdStreaming("python_miroir")
        assert rust.anonymiser_prompt(texte) == miroir.anonymiser_prompt(texte)
        assert rust._coffre.journal_audit() == miroir._coffre.journal_audit()


def test_choix_du_moteur(monkeypatch):
    monkeypatch.setattr(pr, "_classe_rust", lambda: None)
    assert pr.PareFeuRgpdStreaming().backend == "python_miroir"
    with pytest.raises(RuntimeError, match="maturin"):
        pr.PareFeuRgpdStreaming("rust_natif")
    with pytest.raises(ValueError, match="moteur attendu"):
        pr.PareFeuRgpdStreaming("java")


# --------------------------------------------------------------------------- briques de l'automate Python

def test_classes_lettre_et_mot():
    for c in "aZéÀœŸжا漢":
        assert pr._lettre(c) and pr._mot(c), c
    for c in "×÷_-@ .\u00a0\u2019\u2028\u3000\ufe0f\ufeff\U0001f600\0":
        assert not pr._lettre(c) and not pr._mot(c), repr(c)
    assert all(pr._mot(c) and not pr._lettre(c) for c in "0123456789")
    assert pr._lettre("\u0663")  # chiffre arabe : rangé parmi les lettres, comme en Rust, seuls 0 à 9 sont des chiffres


def test_analyseur_car_et_bord_gauche():
    analyseur = pr._Analyseur("a é1-b")
    assert [analyseur.car(i) for i in (0, 5, 6, 99)] == ["a", "b", "\0", "\0"]
    # Un bord gauche est le début du texte, ou une position précédée d'autre chose qu'une lettre ou un chiffre.
    assert [analyseur.bord_gauche(i) for i in range(7)] == [True, False, True, False, False, True, False]


def test_analyseur_sauter_s_arrete_au_maximum_a_la_classe_et_a_la_fin():
    analyseur = pr._Analyseur("  \u00a0x12")
    espace, chiffre = pr._ESPACES.__contains__, pr._CHIFFRES.__contains__
    assert analyseur.sauter(0, espace, 9) == 3
    assert analyseur.sauter(0, espace, 2) == 2
    assert analyseur.sauter(0, espace, 0) == 0
    assert analyseur.sauter(3, espace, 9) == 3
    assert analyseur.sauter(4, chiffre, 9) == 6
