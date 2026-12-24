"""Indexation fractale auto-adaptative (v1.42, étape 53) : segments insécables, mesure d'entropie et de densité,
dérive sémantique, arbre fractal scellé, passerelle vers la mémoire prospective (étape 52), latence et outil MCP."""
import asyncio
import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import pytest

from src import decoupage_fractal_entropie as dfe
from src import jumeau_adversaire_universel as jau
from src import memoire_prospective_lacunes as mpl

RACINE = Path(__file__).resolve().parents[1]
RECIT_1 = ("Le fondateur de la maison a grandi dans un petit village de montagne, entouré de forêts et de rivières. "
           "Enfant, il passait ses étés dans l'atelier de son grand-père, où il apprenait à reconnaître les essences "
           "de bois. Le grand-père lui racontait l'histoire de chaque meuble, et le garçon écoutait sans jamais se "
           "lasser. Ces souvenirs d'atelier ont nourri toute sa vie son goût du bois et du travail bien fait.")
RECIT_2 = ("Devenu adulte, il a quitté le village pour apprendre le métier chez un ébéniste de la vallée. "
           "L'ébéniste lui a transmis la patience, le respect du bois et l'amour des meubles simples. "
           "Quand il est revenu au village, il a ouvert son propre atelier dans la grange de son grand-père. "
           "Les habitants du village sont venus nombreux admirer les premiers meubles sortis de l'atelier.")
RECIT = f"{RECIT_1}\n\n{RECIT_2}"
CUISINE = ("La recette du pain au levain demande de la farine, de l'eau, du sel et beaucoup de temps. "
           "Le boulanger mélange la farine et l'eau, puis laisse reposer la pâte pendant une nuit entière. "
           "Au matin, la pâte a gonflé et le boulanger la façonne avant de la glisser dans le four chaud. "
           "Le pain sort du four avec une croûte dorée et une mie parfumée que tout le quartier vient acheter.")
REGLES = ["Le locataire doit payer le loyer avant le 5 de chaque mois, sous peine d'une pénalité de 10 %.",
          "Conformément à l'art. 12 du contrat, le dépôt de garantie s'élève à 2 400 €, soit deux mois de loyer.",
          "Toute sous-location est interdite sans l'accord écrit du bailleur (art. L. 145-31 du Code de commerce).",
          "Le préavis de résiliation est de 3 mois à compter du 1er janvier 2026."]
ENUMERATION = ("Le bailleur doit :\n- délivrer un logement décent ;\n- assurer la jouissance paisible des lieux ;\n"
               "- entretenir la toiture et les murs.")
FORMULE = "La révision annuelle suit la formule :\n$$ L_n = L_0 \\times \\frac{IRL_n}{IRL_0} $$"
INSECABLES = [*REGLES, ENUMERATION, FORMULE]
CLAUSES = "## Clauses du bail\n\n" + " ".join(REGLES) + f"\n\n{ENUMERATION}\n\n{FORMULE}\n"
DOC = f"{RECIT}\n\n{CUISINE}\n\n{CLAUSES}"
Q_DEPOT = "Quel est le montant du dépôt de garantie ?"
ACME = ("Acme est une menuiserie fondée à Lyon. Acme fabrique des meubles en chêne massif. Les meubles d'Acme sont "
        "vendus dans toute la région. L'atelier d'Acme emploie des menuisiers et des ébénistes.")
BOULANGERIE = ("La boulangerie du quartier ouvre chaque matin à l'aube. Le boulanger pétrit la pâte et surveille le "
               "four. Le chiffre d'affaires atteint 9 M€ en 2025. Les clients du quartier achètent le pain chaud du "
               "boulanger.")
Q_ACME = "Quel est le chiffre d'affaires d'Acme en 2025 ?"


def sha(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def textes(texte: str) -> list:
    return [s["texte"] for s in dfe.mesurer_segments(texte)]


def mesure(phrase: str) -> dict:
    (segment,) = dfe.mesurer_segments(phrase)
    return segment


def feuilles(decoupage: dict) -> list:
    return [b for b in decoupage["blocs"] if not b["enfants"]]


def sans_latence(sortie: dict) -> dict:
    return {c: v for c, v in sortie.items() if c != "latence_ms"}


def a_froid(appel, tours: int = 40) -> float:
    durees = []
    for _ in range(tours):
        dfe._mesurer_en_cache.cache_clear()
        mpl._decouper_en_cache.cache_clear()
        debut = time.perf_counter()
        appel()
        durees.append((time.perf_counter() - debut) * 1000)
    return statistics.median(durees)


@pytest.fixture
def usine():
    return pytest.importorskip("src.mcp_usine_gnj")


def _appeler(usine, outil: str, arguments: dict):
    return asyncio.run(usine.serveur.call_tool(outil, arguments))


# -------------------------------------------------------------------------------------------- segments insécables

def test_phrase_jamais_coupee_sur_abreviation_decimale_ou_parenthese():
    texte = ("Conformément à l'art. 12, M. Dupont verse 3.5 % du prix (cf. annexe B. Durand). "
             "Le solde suit l'article L. 145-31. Fin du texte.")
    assert textes(texte) == ["Conformément à l'art. 12, M. Dupont verse 3.5 % du prix (cf. annexe B. Durand).",
                             "Le solde suit l'article L. 145-31.", "Fin du texte."]
    assert textes("Voir la réf. 12 et le tél. 01 02. Puis la suite... Et la fin ?! Oui.") == [
        "Voir la réf. 12 et le tél. 01 02.", "Puis la suite...", "Et la fin ?!", "Oui."]


def test_citation_et_formule_en_ligne_restent_entieres():
    assert textes("Il a dit : « Je pars. Elle reste. » Puis il est sorti. Le coût vaut $C = A. B$ en tout. Fin.") == [
        "Il a dit : « Je pars. Elle reste. » Puis il est sorti.", "Le coût vaut $C = A. B$ en tout.", "Fin."]
    assert textes("Le champ `a. B` est requis. Suite [note. Bis] ici. Fin.") == [
        "Le champ `a. B` est requis.", "Suite [note. Bis] ici.", "Fin."]


def test_code_formule_et_tableau_sont_insecables():
    texte = ("Avant.\n\n```python\nx = 1. \n\nY = 2.\n```\n\n$$\nE = mc^2\n\\quad\n$$\n\n| a | b |\n|---|---|\n"
             "| 1 | 2 |\n\nAprès.")
    segments = dfe.mesurer_segments(texte)
    assert [s["genre"] for s in segments] == [dfe.PHRASE, dfe.CODE, dfe.FORMULE, dfe.TABLEAU, dfe.PHRASE]
    assert segments[1]["texte"] == "```python\nx = 1. \n\nY = 2.\n```"
    assert segments[2]["texte"] == "$$\nE = mc^2\n\\quad\n$$" and segments[3]["texte"].count("\n") == 2
    assert all(s["densite"] >= dfe.PLANCHERS[s["genre"]] for s in segments[1:4])
    # sans fermeture : la formule s'arrête à la ligne blanche, le code va jusqu'au bout
    assert textes("$$\nx = 1\n\nSuite. Fin.") == ["$$\nx = 1", "Suite.", "Fin."]
    assert textes("Avant.\n```\nx = 1.\n\nY = 2.") == ["Avant.", "```\nx = 1.\n\nY = 2."]


def test_introduction_soudee_a_ce_qu_elle_introduit():
    assert textes(f"Rappel. {ENUMERATION}\n\nSuite.") == ["Rappel.", ENUMERATION, "Suite."]
    assert mesure(ENUMERATION)["genre"] == dfe.ENUMERATION and mesure(FORMULE)["genre"] == dfe.FORMULE
    assert mesure("Voici le code :\n\n```\nx = 1\n```")["genre"] == dfe.CODE
    libre = dfe.mesurer_segments("Courses.\n\n- pain\n- lait frais\n  entier\n\n- sel\n\n1. un. Deux.\n2) trois")
    assert [s["texte"] for s in libre] == ["Courses.", "- pain", "- lait frais\n  entier", "- sel", "1. un. Deux.",
                                           "2) trois"]
    assert {s["genre"] for s in libre[1:]} == {dfe.ITEM} and libre[4]["nombres"] == 0
    assert textes("Titre annoncé :\n\n## Partie") == ["Titre annoncé :", "## Partie"]  # un titre n'est pas soudé


def test_positions_exactes_et_couverture_totale():
    decoupage = dfe.decouper_fractal(DOC)
    for bloc in decoupage["blocs"]:
        assert bloc["hash_sha256"] == sha(DOC[bloc["debut"]:bloc["fin"]])
        assert (bloc["texte"] is None) == bool(bloc["enfants"])
        assert bloc["texte"] in (None, DOC[bloc["debut"]:bloc["fin"]])
    assert "".join("".join(b["texte"].split()) for b in feuilles(decoupage)) == "".join(DOC.split())
    assert decoupage["document"] == {"hash_sha256": sha(DOC), "caracteres": len(DOC), "segments": 19}
    assert dfe.controler_integrite(DOC, decoupage) == []
    assert dfe._borner("  a b \n", 0, 7) == (2, 5) and dfe._borner("ab", 0, 2) == (0, 2)


def test_fins_de_ligne_windows_et_caracteres_larges():
    crlf = DOC.replace("\n", "\r\n")
    decoupage = dfe.decouper_fractal(crlf)
    assert dfe.controler_integrite(crlf, decoupage) == []
    reference = dfe.decouper_fractal(DOC)
    assert [b["texte"].replace("\r\n", "\n") for b in feuilles(decoupage)] == [b["texte"] for b in feuilles(reference)]
    large = "İstanbul compte 15 millions d'habitants. Œuvre majeure : la mosquée de 1616. Fin 𝒳."
    assert dfe.controler_integrite(large, dfe.decouper_fractal(large)) == []
    assert dfe._abaisser("İa") == "İa" and dfe._plier("Été à Œuvre") == "Ete a Ouvre" and len(dfe._plier("œß’")) == 3


# ------------------------------------------------------------------------------------------ entropie et densité

def test_signaux_comptes_nombres_dates_symboles_normatifs():
    taux = mesure("Le taux passe de 12,5 % à 14 % le 3 mars 2025.")
    assert (taux["nombres"], taux["dates"], taux["symboles"], taux["normatifs"]) == (2, 1, 0, 0.0)
    logique = mesure("Si x ≥ 10 alors y = 2 × x + 1.")
    assert (logique["nombres"], logique["symboles"]) == (3, 4) and logique["densite"] > 0.9
    regle = mesure("Le locataire doit respecter l'article 7 du contrat.")
    assert regle["normatifs"] == 3.0 and regle["nombres"] == 1  # doit, article, contrat et la référence « article 7 »
    assert mesure("Rendez-vous le 12/05/2025, puis le 2026-01-31 et en août 2027.")["dates"] == 3
    assert mesure("The tenant shall pay the rent; subletting is prohibited.")["normatifs"] == 2.0
    assert mesure("Soit α + β → γ, donc a * b ≠ c / d.")["symboles"] >= 6
    assert dfe._ficher("pénalités") == (1.0, "penali") and dfe._ficher("les") == (0.0, None)
    assert dfe._ficher("2025") == (0.0, None) and dfe._ficher("x" * 90)[1] == "x" * 6 and "x" * 90 not in dfe._FICHES


def test_entropie_forte_sur_le_dense_faible_sur_le_recit():
    recit = dfe.mesurer_segments(RECIT)
    assert len(recit) == 8 and all(s["densite"] == 0.0 and s["entropie"] < 0.3 for s in recit)
    assert all(mesure(regle)["entropie"] > 0.6 for regle in REGLES)
    assert mesure(FORMULE)["entropie"] > 0.9 and mesure(ENUMERATION)["entropie"] >= 0.5
    # une année isolée dans une longue phrase de récit ne suffit pas, un chiffre dans une phrase brève si
    assert mesure("En 1987, la famille s'installe à Lyon, où le père ouvre un atelier de menuiserie.")["entropie"] < 0.45
    assert mesure("Elle a étudié le droit à Paris avant de voyager longtemps.")["entropie"] < 0.45
    assert mesure("Acme emploie 2000 salariés.")["entropie"] > 0.45
    assert all(0.0 <= s[cle] <= 1.0 for s in dfe.mesurer_segments(DOC) for cle in ("entropie", "densite", "derive"))


def test_nouveaute_lexicale_et_surprise():
    premiere, repetee, neuve = dfe.mesurer_segments(
        "Le chat noir dort sur le canapé rouge. Le chat noir dort sur le canapé rouge. "
        "Un orage violent éclate soudain dehors.")
    assert (premiere["nouveaute"], repetee["nouveaute"], neuve["nouveaute"]) == (1.0, 0.0, 1.0)
    assert repetee["entropie"] < premiere["entropie"] < neuve["entropie"]  # mots répétés : moins de surprise
    assert neuve["surprise"] == 1.0 and 0.0 < premiere["surprise"] < 1.0
    assert mesure("Encore.")["entropie"] == 0.0  # aucun mot porteur


# ------------------------------------------------------------------------------------------------------ dérive

def test_rupture_de_sujet_detectee_entre_deux_paragraphes():
    (rupture,) = dfe.detecter_derives(f"{RECIT}\n\n{CUISINE}")
    assert rupture == {"ordre": 8, "position": len(RECIT) + 2, "derive": 1.0, "cause": "derive"}
    trois = dfe.detecter_derives(f"{CUISINE}\n\n{RECIT_2}\n\n{' '.join(REGLES)}")
    assert [r["ordre"] for r in trois] == [4, 8] and all(r["derive"] >= dfe.SEUIL_DERIVE for r in trois)


def test_pas_de_rupture_dans_un_recit_homogene():
    assert dfe.detecter_derives(RECIT) == [] and dfe.detecter_derives(CUISINE) == []
    decoupage = dfe.decouper_fractal(RECIT)
    assert decoupage["synthese"]["sections"] == 1 and decoupage["synthese"]["ruptures"] == []
    internes = [s["derive"] for s in dfe.mesurer_segments(RECIT)[2:]]
    assert max(internes) < dfe.SEUIL_DERIVE  # le récit garde ses mots d'un paragraphe à l'autre


def test_rupture_au_milieu_d_un_paragraphe_et_seuil_reglable():
    (rupture,) = dfe.detecter_derives(f"{RECIT_1} {CUISINE}")
    assert rupture["position"] == len(RECIT_1) + 1 and rupture["cause"] == "derive"
    # sans aucun mot commun la dérive vaut 1 : seuil au maximum, la rupture tient ; segments trop pauvres, non
    assert len(dfe.detecter_derives(f"{RECIT}\n\n{CUISINE}", seuil_derive=1.0)) == 1
    assert dfe.detecter_derives("Le chat dort. Le chien court.\n\nLa pluie tombe. Le vent souffle.") == []
    assert dfe._ecart({"a", "b"}, {"b", "c"}) == 0.5 and dfe._ecart(set(), {"a"}) == 0.0
    assert dfe._ecart({"a"}, {"b"}) == 1.0 and dfe._ecart({"a"}, {"a"}) == 0.0


def test_titre_ouvre_une_section_et_garde_son_sous_titre():
    decoupage = dfe.decouper_fractal(DOC)
    sections = [b for b in decoupage["blocs"] if b["nature"] == dfe.SECTION]
    assert [(s["rupture"], s["titre"]) for s in sections] == [("debut", None), ("derive", None),
                                                               ("titre", "Clauses du bail")]
    assert decoupage["synthese"]["ruptures"] == [
        {"bloc": "F.2", "position": DOC.index("La recette"), "derive": 1.0, "cause": "derive"},
        {"bloc": "F.3", "position": DOC.index("## Clauses"), "derive": 1.0, "cause": "titre"}]
    double = dfe.decouper_fractal(f"# Bail\n## Clauses\n\n{REGLES[0]}\n\n## Annexe\n\n{RECIT_1}")
    assert [b["titre"] for b in double["blocs"] if b["nature"] == dfe.SECTION] == ["Bail", "Annexe"]


# ------------------------------------------------------------------------------------------------ arbre fractal

def test_contraste_blocs_fins_sur_le_dense_blocs_larges_sur_le_recit():
    decoupage = dfe.decouper_fractal(DOC)
    larges = [b for b in decoupage["blocs"] if b["nature"] == dfe.NARRATIF]
    fins = [b for b in decoupage["blocs"] if b["nature"] == dfe.ATOME]
    assert [b["texte"] for b in larges] == [RECIT, CUISINE] and [b["segments"] for b in larges] == [8, 4]
    assert [b["texte"] for b in fins] == INSECABLES and all(b["segments"] == 1 for b in fins)
    assert max(b["entropie"] for b in larges) < 0.3 < decoupage["parametres"]["seuil_entropie"] == 0.45
    assert min(b["entropie"] for b in fins) > 0.55
    synthese = decoupage["synthese"]
    assert (synthese["blocs_fins"], synthese["blocs_larges"], synthese["zones_denses"]) == (6, 2, 1)
    assert synthese["taille_moyenne_fine"] * 4 < synthese["taille_moyenne_large"]
    assert synthese["feuilles"] == 9 and synthese["blocs"] == len(decoupage["blocs"]) == 14


def test_rattachement_hierarchique_du_detail_a_la_section_mere():
    decoupage = dfe.decouper_fractal(DOC)
    blocs = {b["id"]: b for b in decoupage["blocs"]}
    racine = decoupage["blocs"][0]
    assert (racine["id"], racine["parent_id"], racine["niveau_fractal"], racine["nature"]) == ("F", None, 0, "document")
    assert racine["enfants"] == ["F.1", "F.2", "F.3"] and decoupage["synthese"]["niveau_max"] == 3
    for bloc in decoupage["blocs"][1:]:
        parent = blocs[bloc["parent_id"]]
        assert bloc["id"] in parent["enfants"] and bloc["id"].startswith(parent["id"] + ".")
        assert bloc["niveau_fractal"] == parent["niveau_fractal"] + 1 == bloc["id"].count(".")
        assert parent["debut"] <= bloc["debut"] < bloc["fin"] <= parent["fin"]
    depot = next(b for b in decoupage["blocs"] if b["texte"] == REGLES[1])
    zone, section = blocs[depot["parent_id"]], blocs[blocs[depot["parent_id"]]["parent_id"]]
    assert (depot["niveau_fractal"], zone["nature"], section["titre"]) == (3, dfe.ZONE_DENSE, "Clauses du bail")
    assert zone["segments"] == 6 and zone["genre"] == dfe.MIXTE and zone["signaux"]["normatifs"] >= 10
    assert blocs["F.3.1"]["nature"] == dfe.TITRE and blocs["F.3.1"]["texte"] == "## Clauses du bail"
    assert [b["id"] for b in decoupage["blocs"]] == sorted(blocs, key=lambda i: [int(n) for n in i[2:].split(".") if n])


def test_aucune_regle_coupee_quels_que_soient_les_reglages():
    for sensibilite in (0.0, 0.3, 0.55, 0.8, 1.0):
        for taille in (200, 1500):
            decoupage = dfe.decouper_fractal(DOC, sensibilite, taille_large=taille)
            frontieres = {b["debut"] for b in feuilles(decoupage)} | {b["fin"] for b in feuilles(decoupage)}
            for regle in INSECABLES:
                debut = DOC.index(regle)
                assert not any(debut < f < debut + len(regle) for f in frontieres), (sensibilite, taille, regle)
                assert sum(regle in b["texte"] for b in feuilles(decoupage)) == 1
            assert dfe.controler_integrite(DOC, decoupage) == []
    segments = dfe.mesurer_segments(DOC)
    bornes = {s["debut"] for s in segments} | {s["fin"] for s in segments}
    assert all({b["debut"], b["fin"]} <= bornes for b in dfe.decouper_fractal(DOC, 1.0)["blocs"])


def test_sensibilite_des_extremes_et_monotonie():
    aucun = dfe.decouper_fractal(DOC, 0.0)["synthese"]
    assert aucun["blocs_fins"] == 0 and aucun["zones_denses"] == 0 and aucun["niveau_max"] == 2
    tout = dfe.decouper_fractal(DOC, 1.0)
    assert tout["synthese"]["blocs_larges"] == 0 and tout["synthese"]["blocs_fins"] == 18  # 19 segments, 1 titre
    assert all(b["segments"] == 1 for b in feuilles(tout))
    comptes = [dfe.decouper_fractal(DOC, s / 20)["synthese"]["feuilles"] for s in range(21)]
    assert comptes == sorted(comptes) and comptes[0] == 3 and comptes[-1] == 19
    assert dfe.decouper_fractal(DOC, 1)["signature"] == tout["signature"]  # 1 et 1.0 : même réglage, même scellé


def test_bloc_large_borne_sans_couper_un_segment():
    decoupage = dfe.decouper_fractal(RECIT, taille_large=300)
    larges = feuilles(decoupage)
    assert len(larges) > 2 and all(b["nature"] == dfe.NARRATIF for b in larges)
    assert all(b["fin"] - b["debut"] <= 300 for b in larges if b["segments"] > 1)
    longue = "Ce récit paisible " + "avance doucement et " * 30 + "s'achève enfin."
    (bloc,) = feuilles(dfe.decouper_fractal(longue, taille_large=200))
    assert bloc["texte"] == longue and len(longue) > 200  # un segment plus long que la borne reste entier
    cumuls = dfe._Cumuls(dfe._segmenter(RECIT))
    entier = dfe._bloc(RECIT, dfe._segmenter(RECIT), cumuls, 0, 8, "F.1", "F", 1, dfe.SECTION)
    assert entier.texte == RECIT and entier.segments == 8 and entier.genre == dfe.PHRASE and entier.feuille
    assert entier.vers_passage() == {"texte": RECIT, "source": "F.1"}


# ------------------------------------------------------------------------------------------------------- scellé

def test_determinisme_et_certificat_sha256():
    premier, second = dfe.decouper_fractal(DOC), dfe.decouper_fractal(DOC)
    assert sans_latence(premier) == sans_latence(second)
    assert set(premier) == {"schema", "version", "document", "parametres", "blocs", "synthese", "tokens_cloud",
                            "signature", "latence_ms"}
    assert (premier["schema"], premier["version"], premier["tokens_cloud"]) == (dfe.SCHEMA, "1.42", 0)
    assert premier["signature"]["algorithme"] == "SHA-256" and len(premier["signature"]["empreinte"]) == 64
    assert dfe.verifier_signature(premier) and dfe.verifier_signature({**premier, "latence_ms": 99.0})
    assert mpl.verifier_signature(premier) and jau.verifier_signature(sans_latence(premier))  # mêmes outils
    objet = dfe.decouper(DOC)
    assert objet.signature == premier["signature"]["empreinte"] and len(objet.feuilles()) == 9
    assert [s.id for s in objet.sections()] == ["F.1", "F.2", "F.3"] and objet.vers_dict()["blocs"] == premier["blocs"]
    assert dfe.decouper_fractal(DOC, 0.6)["signature"] != premier["signature"]  # le réglage entre dans le scellé


def test_alteration_detectee():
    decoupage = dfe.decouper_fractal(DOC)
    falsifie = json.loads(json.dumps(decoupage))
    cible = next(b for b in falsifie["blocs"] if b["texte"] == REGLES[0])
    cible["texte"] = cible["texte"].replace("10 %", "1 %")
    assert not dfe.verifier_signature(falsifie)
    anomalies = dfe.controler_integrite(DOC, falsifie)
    assert "signature invalide" in anomalies and f"{cible['id']} : texte différent du document" in anomalies
    assert "le document n'est pas celui du découpage" in dfe.controler_integrite(DOC + " Ajout.", decoupage)
    deplace = json.loads(json.dumps(decoupage))
    deplace["blocs"][2]["parent_id"] = "F.2"
    assert "F.1.1 : filiation rompue" in dfe.controler_integrite(DOC, deplace)
    assert dfe.controler_integrite(DOC, {"blocs": 3}) == ["signature invalide", "découpage illisible : KeyError"]


def test_signature_stable_d_un_processus_a_l_autre():
    """L'ordre des ensembles change avec PYTHONHASHSEED : le découpage scellé, lui, ne doit pas changer."""
    commande = [sys.executable, "-m", "src.decoupage_fractal_entropie", "--texte", DOC]
    empreintes = set()
    for graine in ("1", "4242"):
        env = {**os.environ, "PYTHONHASHSEED": graine, "PYTHONIOENCODING": "utf-8"}
        sortie = subprocess.run(commande, cwd=RACINE, env=env, capture_output=True, timeout=60, check=True)
        empreintes.add(json.loads(sortie.stdout.decode("utf-8"))["signature"]["empreinte"])
    assert empreintes == {dfe.decouper_fractal(DOC)["signature"]["empreinte"]}


# ------------------------------------------------------------------------------------------- entrées et bornes

def test_entrees_refusees_sans_troncature():
    for texte in ("", "  \n\t ", None, 12, ["a"], b"octets"):
        with pytest.raises(dfe.ErreurDecoupage, match="texte"):
            dfe.decouper_fractal(texte)
    with pytest.raises(dfe.ErreurDecoupage, match="trop volumineux"):
        dfe.decouper_fractal("a" * (dfe.MAX_CARACTERES + 1))
    with pytest.raises(dfe.ErreurDecoupage, match="UTF-8"):
        dfe.decouper_fractal("demi-substitut \ud800 isolé")
    for sensibilite in (-0.1, 1.01, float("nan"), float("inf"), "0.5", None, True):
        with pytest.raises(dfe.ErreurDecoupage, match="sensibilite_entropie"):
            dfe.decouper_fractal(DOC, sensibilite)
    with pytest.raises(dfe.ErreurDecoupage, match="seuil_derive"):
        dfe.detecter_derives(DOC, 1.5)
    for taille in (199, 20_001, 300.0, True):
        with pytest.raises(dfe.ErreurDecoupage, match="taille_large"):
            dfe.decouper_fractal(DOC, taille_large=taille)
    with pytest.raises(dfe.ErreurDecoupage, match="texte vide"):
        dfe.mesurer_segments(" ")
    assert issubclass(dfe.ErreurDecoupage, ValueError)
    assert dfe._valider("a", 0.5, 0.9, 1500) == (sha("a"), 0.5, 0.9)


def test_bornes_et_absence_de_regex_explosive():
    hostiles = ["a " * 50_000, "1 000 " * 15_000, "." * 90_000, "A" * 90_000, "d'" * 40_000, "12,5 %" * 10_000,
                "(" * 90_000, "$a" * 40_000, "- a\n" * 30_000, "?! " * 30_000, "art. 5 " * 20_000,
                "Fin. Suite " * 20_000, "| a |\n" * 30_000, "```\n" * 30_000, "# t\n" * 20_000, "$$\n" * 30_000,
                "«" * 50_000, "x = y. " * 20_000, "\n" * 50_000 + "fin"]
    for texte in hostiles:
        debut = time.perf_counter()
        decoupage = dfe.decouper_fractal(texte)
        assert time.perf_counter() - debut < 2.0, texte[:12]
        assert dfe.controler_integrite(texte, decoupage) == [], texte[:12]


# -------------------------------------------------------------------------------------- passerelle étape 52

def test_feuilles_au_format_des_passages_de_l_etape_52():
    decoupage = dfe.decouper_fractal(DOC)
    bilan = mpl.analyser_lacunes_prospectives(Q_DEPOT, feuilles(decoupage))  # les blocs servent tels quels
    (preuve,) = bilan["preuves_validees"]
    bloc = next(b for b in decoupage["blocs"] if b["id"] == preuve["source"])
    assert bloc["texte"] == REGLES[1] and preuve["hash"] == bloc["hash_sha256"] == sha(REGLES[1])
    assert bilan["recommandation"] == mpl.REPONDRE and bilan["corpus"]["passages"] == 9
    assert bilan["signature"]["algorithme"] == decoupage["signature"]["algorithme"] == "SHA-256"
    assert set(dfe.HORS_SCELLE) == set(mpl.HORS_SCELLE) and dfe.sceller is mpl.sceller


def test_passerelle_preuve_ancree_au_bloc_fin_et_a_sa_section():
    sortie = dfe.evaluer_couverture_fractale(Q_DEPOT, DOC)
    assert (sortie["schema"], sortie["version"]) == (dfe.SCHEMA_COUVERTURE, dfe.VERSION)
    assert sortie["recommandation"] == mpl.REPONDRE and sortie["taux_couverture"] == 1.0
    (ancre,) = sortie["ancrages"]
    assert (ancre["besoin"], ancre["statut"], ancre["section"], ancre["bloc"]) == ("B1", "COUVERTE", "F.3", "F.3.2.2")
    assert (ancre["parent_id"], ancre["niveau_fractal"], ancre["nature"]) == ("F.3.2", 3, dfe.ATOME)
    assert DOC[ancre["debut"]:ancre["fin"]] == REGLES[1] and ancre["hash_sha256"] == sha(REGLES[1])
    (preuve,) = sortie["bilan"]["preuves_validees"]
    section = next(b for b in dfe.decouper(DOC).sections() if b.id == "F.3")
    assert preuve["source"] == "F.3" and preuve["hash"] == section.hash_sha256 and "2 400 €" in preuve["extrait"]
    assert sortie["decoupage"]["empreinte"] == dfe.decouper_fractal(DOC)["signature"]["empreinte"]
    assert sortie["decoupage"]["document"]["hash_sha256"] == sha(DOC) and sortie["tokens_cloud"] == 0


def test_passerelle_lacune_temporelle_et_besoin_absent():
    sortie = dfe.evaluer_couverture_fractale("Quel est le préavis de résiliation en 2027 ?", DOC)
    (ancre,) = sortie["ancrages"]
    assert sortie["recommandation"] == mpl.REPONDRE_AVEC_RESERVE and ancre["statut"] == mpl.PARTIELLE
    assert DOC[ancre["debut"]:ancre["fin"]] == REGLES[3] and "2027" in sortie["bilan"]["lacunes"][0]["motif"]
    absent = dfe.evaluer_couverture_fractale("Quel est le chiffre d'affaires de Zorglub Industries en 2026 ?", DOC)
    assert absent["recommandation"] == mpl.ABSTENTION and absent["taux_couverture"] == 0.0
    assert absent["ancrages"] == [{"besoin": "B1", "statut": mpl.ABSENTE, "section": None, "bloc": None}]
    assert absent["bilan"]["verrou_anti_hallucination"]["actif"]
    composite = dfe.evaluer_couverture_fractale("Quel est le dépôt de garantie et quel est le préavis en 2027 ?", DOC)
    assert [a["besoin"] for a in composite["ancrages"]] == [b["identifiant"] for b in composite["bilan"]["besoins"]]


def test_passerelle_la_rupture_de_sujet_borne_l_heritage_d_entite():
    document = f"{ACME}\n\n{BOULANGERIE}"
    a_plat = mpl.analyser_lacunes_prospectives(Q_ACME, [document])  # un seul passage : Acme est héritée à tort
    assert a_plat["recommandation"] == mpl.REPONDRE and a_plat["preuves_validees"][0]["portee_entite"] == "heritee"
    sortie = dfe.evaluer_couverture_fractale(Q_ACME, document)
    assert [r["cause"] for r in sortie["decoupage"]["synthese"]["ruptures"]] == ["derive"]
    assert sortie["recommandation"] == mpl.REPONDRE_AVEC_RESERVE and sortie["bilan"]["decompte"]["COUVERTE"] == 0
    (ancre,) = sortie["ancrages"]
    assert ancre["statut"] == mpl.PARTIELLE and ancre["section"] == "F.2"
    assert document[ancre["debut"]:ancre["fin"]] == "Le chiffre d'affaires atteint 9 M€ en 2025."
    assert ancre["nature"] == dfe.ATOME and "acme" in sortie["bilan"]["lacunes"][0]["motif"]


def test_passerelle_scellee_et_bilan_verifiable_par_l_etape_52():
    premier, second = (dfe.evaluer_couverture_fractale(Q_DEPOT, DOC) for _ in range(2))
    assert sans_latence(premier) == sans_latence(second) and dfe.verifier_signature(premier)
    assert mpl.verifier_signature(premier["bilan"]) and "latence_ms" not in premier["bilan"]
    direct = mpl.analyser_lacunes_prospectives(Q_DEPOT, [s.vers_passage() for s in dfe.decouper(DOC).sections()])
    assert premier["bilan"] == sans_latence(direct)
    falsifie = json.loads(json.dumps(premier))
    falsifie["ancrages"][0]["bloc"] = "F.1.1"
    assert not dfe.verifier_signature(falsifie)
    with pytest.raises(dfe.ErreurDecoupage, match="requête vide"):
        dfe.evaluer_couverture_fractale("  ", DOC)
    with pytest.raises(dfe.ErreurDecoupage, match="texte vide"):
        dfe.evaluer_couverture_fractale(Q_DEPOT, "")
    extrait_long = "Le dépôt de garantie " + "reste dû et " * 30 + "s'élève à 2 400 €."
    (ancre,) = dfe.evaluer_couverture_fractale(Q_DEPOT, extrait_long)["ancrages"]
    assert ancre["bloc"] is not None and len(extrait_long) > mpl.MAX_EXTRAIT  # extrait tronqué, bloc retrouvé
    vide = dfe._ancrage("B1", mpl.ABSENTE, "F.9", "introuvable", DOC, {}, {})
    assert vide == {"besoin": "B1", "statut": mpl.ABSENTE, "section": "F.9", "bloc": None}


# ---------------------------------------------------------------------------------------------------------- CLI

def test_cli_decoupage_resume_audit_et_refus(tmp_path, capsys):
    fichier = tmp_path / "bail.md"
    fichier.write_text(DOC, encoding="utf-8")
    assert dfe.main(["--fichier", str(fichier)]) == 0
    complet = json.loads(capsys.readouterr().out)
    assert sans_latence(complet) == sans_latence(dfe.decouper_fractal(DOC))
    assert dfe.main(["--texte", DOC, "--sensibilite", "1", "--resume"]) == 0
    resume = json.loads(capsys.readouterr().out)
    assert "blocs" not in resume and resume["synthese"]["blocs_larges"] == 0
    assert resume["signature"] == dfe.decouper_fractal(DOC, 1.0)["signature"]
    assert dfe.main(["--fichier", str(fichier), "--requete", Q_DEPOT]) == 0
    assert json.loads(capsys.readouterr().out)["ancrages"][0]["bloc"] == "F.3.2.2"
    for arguments in (["--texte", " "], ["--texte", DOC, "--sensibilite", "2"], [], ["--texte", "a", "--fichier", "b"],
                      ["--fichier", str(tmp_path / "absent.md")], ["--texte", DOC, "--requete", " "]):
        assert dfe.main(arguments) == 2
        assert capsys.readouterr().err.startswith("refus : ")


def test_cli_de_l_etape_52_audite_un_document_brut(tmp_path, capsys):
    fichier = tmp_path / "bail.md"
    fichier.write_text(DOC, encoding="utf-8")
    assert mpl.main(["--requete", Q_DEPOT, "--document", str(fichier)]) == 0
    sortie = json.loads(capsys.readouterr().out)
    assert sans_latence(sortie) == sans_latence(dfe.evaluer_couverture_fractale(Q_DEPOT, DOC))
    assert mpl.main(["--requete", Q_DEPOT, "--document", str(fichier), "--passage", "x"]) == 2
    assert "sans --passage" in capsys.readouterr().err
    assert mpl.main(["--requete", Q_DEPOT, "--document", str(tmp_path / "absent.md")]) == 2
    (tmp_path / "vide.md").write_text(" \n", encoding="utf-8")
    assert mpl.main(["--requete", Q_DEPOT, "--document", str(tmp_path / "vide.md")]) == 2
    assert "texte vide" in capsys.readouterr().err
    assert mpl.main(["--requete", Q_DEPOT, "--passage", REGLES[1]]) == 0  # la voie des passages est inchangée
    assert json.loads(capsys.readouterr().out)["recommandation"] == mpl.REPONDRE


# ------------------------------------------------------------------------------------------------------ latence

def test_latence_sous_10_ms_a_froid_et_a_chaud():
    dense = "\n\n".join([DOC] * 5)  # 8 900 caractères, 95 segments
    dfe.decouper_fractal(dense)  # import et compilation hors mesure
    assert a_froid(lambda: dfe.decouper_fractal(DOC)) < 10 and a_froid(lambda: dfe.decouper_fractal(dense)) < 10
    chaud = []
    for _ in range(40):
        debut = time.perf_counter()
        sortie = dfe.decouper_fractal(dense)
        chaud.append((time.perf_counter() - debut) * 1000)
        assert sortie["latence_ms"] < 10
    assert statistics.median(chaud) < 10
    assert a_froid(lambda: dfe.evaluer_couverture_fractale(Q_DEPOT, DOC)) < 10
    assert dfe.decouper(DOC).latence_ms < 10 and len(dfe.mesurer_segments(dense)) == 95


# ---------------------------------------------------------------------------------------------------------- MCP

def test_mcp_outil_declare(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 28 and usine.OUTILS[-16] == "decouper_fractal"
    outil = outils["decouper_fractal"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"texte", "sensibilite_entropie"} and schema["required"] == ["texte"]
    assert schema["properties"]["sensibilite_entropie"]["default"] == dfe.SENSIBILITE_DEFAUT == 0.55
    assert all(nom.isascii() for nom in schema["properties"])  # clés admises par tous les clients MCP
    assert all(m in outil.description for m in ("AVANT", "entropie", "derive", "parent_id", "niveau_fractal",
                                                "hash_sha256", "SHA-256", "zone_dense", "0 token", "signature"))
    assert dfe.VERSION == "1.42" and usine.VERSION == "1.56" and "decouper_fractal" in usine.serveur.instructions
    assert "v1.56" in usine.serveur.instructions and "28 outils" in usine.__doc__


def test_mcp_decoupage_par_le_protocole(usine):
    resultat = _appeler(usine, "decouper_fractal", {"texte": DOC})
    assert not resultat.is_error
    sortie = resultat.structured_content or json.loads(resultat.content[0].text)
    assert sans_latence(sortie) == sans_latence(dfe.decouper_fractal(DOC))
    assert dfe.verifier_signature(sortie) and dfe.controler_integrite(DOC, sortie) == [] and sortie["latence_ms"] < 10
    assert {"id", "parent_id", "niveau_fractal", "entropie", "derive", "hash_sha256"} <= set(sortie["blocs"][0])
    fin = _appeler(usine, "decouper_fractal", {"texte": DOC, "sensibilite_entropie": 1.0})
    fin = fin.structured_content or json.loads(fin.content[0].text)
    assert fin["synthese"]["blocs_larges"] == 0 and fin["parametres"]["sensibilite_entropie"] == 1.0


def test_mcp_refus_propres(usine):
    with pytest.raises(usine.ToolError, match="texte vide"):
        _appeler(usine, "decouper_fractal", {"texte": "   "})
    with pytest.raises(usine.ToolError, match="sensibilite_entropie"):
        _appeler(usine, "decouper_fractal", {"texte": DOC, "sensibilite_entropie": 1.5})
    with pytest.raises(usine.ToolError, match="trop volumineux"):
        _appeler(usine, "decouper_fractal", {"texte": "a" * (dfe.MAX_CARACTERES + 1)})
    with pytest.raises(usine.ToolError):
        _appeler(usine, "decouper_fractal", {"sensibilite_entropie": 0.5})  # texte manquant
