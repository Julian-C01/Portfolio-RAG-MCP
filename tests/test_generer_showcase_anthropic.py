"""Vidéo vitrine : les chiffres viennent de la capture, les sous-titres suivent la voix, le dessin tient ses bords."""

import copy
import json

import pytest

pytest.importorskip("PIL")

from showcase import generer_showcase_anthropic as vitrine

PREUVES = json.loads(vitrine.PREUVES.read_text(encoding="utf-8"))
CHIFFRES = PREUVES["chiffres"]
SORTIES = [PREUVES["commandes"][c]["sortie"] for c in (
    "python -m src.cicatrisation_essaim_causal", "python -m src.arene_python_vs_rust", "cargo test --release",
    "python -m pytest --collect-only -q")]


def _consolas() -> bool:
    try:
        vitrine.police(20)
    except OSError:
        return False
    return True


avec_consolas = pytest.mark.skipif(not _consolas(), reason="police Consolas absente (hors Windows)")


# --- Chiffres ---

def test_chiffres_livres_relus_dans_les_sorties_brutes():
    relus = vitrine._extraire(*SORTIES)
    assert {**relus, "jalons": CHIFFRES["jalons"]} == CHIFFRES


@pytest.mark.parametrize("rang", range(4))
def test_sortie_illisible_arrete_la_capture(rang):
    sorties = list(SORTIES)
    sorties[rang] = "rien"
    if rang == 2:       # aucune ligne « passed » : zéro test compté, jamais un nombre inventé
        assert vitrine._extraire(*sorties)["tests_rust"] == {"reussis": 0, "echoues": 0}
    else:
        with pytest.raises(SystemExit):
            vitrine._extraire(*sorties)


def test_resultats_differents_entre_moteurs_refuses():
    sorties = [SORTIES[0], SORTIES[1].replace("identiques", "differents", 1), *SORTIES[2:]]
    with pytest.raises(SystemExit):
        vitrine._extraire(*sorties)


def test_capture_sans_chemin_personnel():
    assert "Users" not in json.dumps(PREUVES)


def test_texte_lu_suit_les_chiffres():
    modifies = copy.deepcopy(CHIFFRES)
    modifies["guerison"]["moyenne_ms"] = 41.2
    modifies["epreuves"][0]["x_pur"] = 12.0
    modifies["tests_python_collectes"] = 5
    avant, apres = vitrine.actes(CHIFFRES), vitrine.actes(modifies)
    assert "[[41|forty-one]] milliseconds" in apres[1]
    assert "[[12|twelve]] times" in apres[2]
    assert "[[5|five]] automated" in apres[3]
    assert avant[0] == apres[0]


@pytest.mark.parametrize(("nombre", "lettres"), [
    ("0.6", "zero point six"), ("10", "ten"), ("92", "ninety-two"), ("320", "three hundred twenty"),
    ("1,461", "one thousand four hundred sixty-one"), ("100,000", "one hundred thousand"), ("4.05", "four point zero five")])
def test_en_lettres(nombre, lettres):
    assert vitrine.en_lettres(nombre) == lettres


@pytest.mark.parametrize(("brut", "ms"), [("-", None), ("1.05 s", 1050), ("0.22 ms", 0.22), ("30 µs", 0.03)])
def test_durees_en_millisecondes(brut, ms):
    assert vitrine._ms(brut) == (None if ms is None else pytest.approx(ms))


# --- Voix et sous-titres ---

def test_decoupage_affiche_et_prononce():
    dit, mots = vitrine.decouper("With [[PyO3|Pie-O-three]], [[0.6|zero point six]] ms.")
    assert dit == "With Pie-O-three, zero point six ms."
    assert [m["mot"] for m in mots] == ["With", "PyO3,", "0.6", "ms."]
    assert [dit[m["a"]:m["b"]] for m in mots] == ["With", "Pie-O-three,", "zero point six", "ms."]


def _scene(acte: int) -> vitrine.Scene:
    mots = vitrine.decouper(vitrine.actes(CHIFFRES)[acte])[1]
    return vitrine.Scene({"images": 1200, "mots": [{"mot": m["mot"], "t": 0.3 * i} for i, m in enumerate(mots)]})


@pytest.mark.parametrize("acte", range(4))
def test_sous_titres_complets_et_courts(acte):
    scene = _scene(acte)
    assert [m for ligne in scene.lignes for m, _ in ligne] == [mot for _, mot, _ in scene.mots]
    assert all(sum(len(m) + 1 for m, _ in ligne) <= 80 for ligne in scene.lignes)


def test_mot_absent_du_texte_refuse():
    scene = _scene(1)
    assert scene.quand("crashes") > 0
    with pytest.raises(SystemExit):
        scene.quand("blockchain")


# --- Dessin ---

def test_borne_et_entree():
    assert [vitrine.borne(x) for x in (-1, 0.25, 3)] == [0, 0.25, 1]
    valeurs = [vitrine.entree(t / 20, 0.2, 0.5) for t in range(21)]
    assert valeurs[4] == 0 and valeurs[-1] == 1 and valeurs == sorted(valeurs)


def test_forme_et_cadre_lisses():
    s = vitrine.cadre(40, 20, (10, 20, 30), (200, 0, 0), 6, 2)
    assert s.masque.size == (40, 20)
    assert s.masque.getpixel((0, 0)) < 128 < s.masque.getpixel((20, 10))
    assert s.source.getpixel((20, 10)) == (10, 20, 30) and s.source.getpixel((20, 0)) == (200, 0, 0)
    plein = vitrine._forme(8, 8, lambda d: d.rectangle((0, 0, 31, 31), fill=(1, 2, 3)))
    assert plein.masque.getextrema() == (255, 255)


def test_pose_opacite_ancres_et_bords():
    fond = vitrine.Image.new("RGB", (60, 40), (0, 0, 0))
    lutin = vitrine.Lutin((200, 100, 50), vitrine.Image.new("L", (10, 10), 255))
    toile = vitrine.Toile(fond)
    toile.pose(lutin, 5, 5, 0)
    assert toile.im.getbbox() is None
    toile.pose(lutin, 30, 20, 1, "cm")
    assert toile.im.getbbox() == (25, 15, 35, 25) and toile.im.getpixel((30, 20)) == (200, 100, 50)
    toile.pose(lutin, 60, 0, 0.5, "dh")
    assert toile.im.getpixel((55, 5)) == pytest.approx((100, 50, 25), abs=2)
    toile.pose(lutin, -5, -5)       # à cheval sur le bord : rogné, sans erreur
    assert toile.im.getpixel((4, 4)) == (200, 100, 50) and fond.getbbox() is None


def test_barre_au_bord_fractionnaire():
    toile = vitrine.Toile(vitrine.Image.new("RGB", (40, 10), vitrine.FOND))
    toile.barre(0, 0, 10.5, 10, (255, 255, 255))
    assert toile.im.getpixel((9, 5)) == (255, 255, 255) and toile.im.getpixel((11, 5)) == vitrine.FOND
    assert 100 < toile.im.getpixel((10, 5))[0] < 160


@avec_consolas
def test_police_et_images_des_quatre_scenes():
    assert vitrine.police(20) is vitrine.police(20) and vitrine.police(20).getlength("i") == vitrine.police(20).getlength("M")
    scenes = [_scene(i) for i in range(4)]
    chrono = {"images": 4800, "scenes": [{"image": 1200 * i, "images": 1200} for i in range(4)]}
    for image in (0, 500, 1199, 2000, 3100, 4000, 4799):
        rendu = vitrine.dessiner(image, chrono, scenes, PREUVES)
        assert rendu.size == (1920, 1080) and rendu.getpixel((10, 500)) == vitrine.FOND
