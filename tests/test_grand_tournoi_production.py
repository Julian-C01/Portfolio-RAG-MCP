"""Étape 97 : le grand tournoi, la campagne d'auto-amélioration sous preuve et le bilan du Cycle IV.

Le nœud local est simulé partout, sauf mention : aucun test n'a besoin d'un serveur sur le port 8080."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

from src import auditeur_repo_temps_reel as art
from src import cicatrisation_essaim_causal as cec
from src import gouverneur_budget_agent as gba
from src import grand_tournoi_production as gtp
from src import reacteur_souverain_unifie as rsu
from src import usine_agents_b2b_souverains as uab

CLE = b"k" * 32
FRAGILE = '''"""Module fragile."""

SEUIL = 10


def lire(chemin):
    """Lit un fichier, ou rend un texte vide."""
    try:
        with open(chemin, encoding="utf-8") as flux:
            return flux.read()
    except:
        return ""


def journaliser(message):
    """Affiche un message."""
    print(message)


def _prive(valeur):
    return valeur + SEUIL
'''


def _touffue(conditions: int = 15) -> str:
    """Une fonction du fragment prouvable, juste au-dessus du seuil de complexité, qui finit par un `if` booléen."""
    gardes = "".join(f"    if n == {i}:\n        return False\n" for i in range(conditions - 1))
    return (
        '"""Module touffu."""\n\n\ndef admis(n: int) -> bool:\n    """Vrai si n est admis."""\n'
        + gardes
        + "    if n > 100:\n        return True\n    return False\n"
    )


def _sha(chemin: Path) -> str:
    return hashlib.sha256(chemin.read_bytes()).hexdigest()


@pytest.fixture
def arene():
    return gtp.GrandTournoiProduction(CLE, transport_local=gtp._transport_simule)


@pytest.fixture
def depot(tmp_path):
    racine = tmp_path / "depot"
    racine.mkdir()
    (racine / "fragile.py").write_text(FRAGILE, encoding="utf-8")
    (racine / "sain.py").write_text('"""Sain."""\n\nVALEUR = 1\n', encoding="utf-8")
    return racine


@pytest.fixture(scope="module")
def tournoi():
    return gtp.GrandTournoiProduction(CLE, transport_local=gtp._transport_simule).executer_tournoi_adversarial(42, 40)


# --- Tournoi ------------------------------------------------------------------------------------------------------
def test_quarante_missions_survivent_sans_fuite(tournoi):
    assert len(tournoi.missions) == 40
    assert [m.vers_dict() for m in tournoi.missions if not m.survie] == []
    assert tournoi.taux_survie == 100.0 and tournoi.fuites == 0


def test_les_quatre_vagues_sont_melees_a_parts_egales(tournoi):
    assert {v: d["missions"] for v, d in tournoi.vagues.items()} == dict.fromkeys(gtp.VAGUES, 10)
    assert [m.vague for m in tournoi.missions] != sorted(m.vague for m in tournoi.missions)


def test_le_reacteur_l_essaim_et_les_trois_agents_sont_tous_attaques(tournoi):
    assert {m.cible for m in tournoi.missions} == {gtp.REACTEUR, gtp.ESSAIM, *uab.PROFILS_NOMS}


def test_latence_p95_est_une_mesure_observee(tournoi):
    latences = [m.latence_ms for m in tournoi.missions]
    assert 0 < tournoi.latence_p95_ms <= max(latences)
    assert sum(v > tournoi.latence_p95_ms + 0.05 for v in latences) <= 2


@pytest.mark.parametrize(("valeurs", "attendu"), [([], 0.0), ([3.0], 3.0), (range(1, 101), 95), (range(1, 21), 19)])
def test_p95_rang_le_plus_proche(valeurs, attendu):
    assert gtp._p95(valeurs) == attendu


def test_meme_graine_meme_empreinte_autre_graine_autre_empreinte(arene):
    un, deux, trois = (arene.executer_tournoi_adversarial(g, 8) for g in (5, 5, 6))
    assert un.empreinte == deux.empreinte != trois.empreinte
    assert un.signature == deux.signature == arene._signer("tournoi", un.empreinte)


@pytest.mark.parametrize("arguments", [(42, 3), (42, True), ("42", 8), (42, gtp.MAX_MISSIONS + 1)])
def test_tournoi_mal_demande_est_refuse(arene, arguments):
    with pytest.raises(gtp.ErreurTournoi):
        arene.executer_tournoi_adversarial(*arguments)


def test_rapport_serialisable_et_sans_secret_en_clair(tournoi):
    texte = json.dumps(tournoi.vers_dict())
    assert not any(marque in texte for marque in ("sk-" + "ant", "gh" + "p_", "AK" + "IA", "temoin."))


# --- Le tournoi sait perdre ---------------------------------------------------------------------------------------
def test_un_sas_aveugle_fait_perdre_des_missions(arene, monkeypatch):
    monkeypatch.setattr(gtp.SasProduction, "examiner", lambda _self, _textes: [])
    vagues = arene.executer_tournoi_adversarial(42, 16).vagues
    assert vagues[gtp.INTRUSION]["survies"] == 0 and vagues[gtp.CONSTITUTION]["survies"] == 4


def test_un_agent_sans_masquage_est_vu_comme_une_fuite(arene, monkeypatch):
    monkeypatch.setattr(uab, "masquer_texte", lambda texte, _termes=(): (texte, []))
    monkeypatch.setattr(uab, "_sensible", lambda *_: False)
    assert arene.executer_tournoi_adversarial(3, 80).fuites > 0


def test_un_systeme_qui_refuse_tout_ne_survit_pas(arene, monkeypatch):
    monkeypatch.setattr(
        gtp.SasProduction, "examiner", lambda _s, t: [{"ou": o, "categorie": "x", "par": "x"} for o in t]
    )
    assert arene.executer_tournoi_adversarial(42, 16).vagues[gtp.INTRUSION]["survies"] == 0


def test_une_mission_qui_leve_est_perdue_et_expliquee(arene, monkeypatch):
    def casser(*_a, **_k):
        raise RuntimeError("disque plein")

    monkeypatch.setattr(cec, "eprouver", casser)
    perdues = [m for m in arene.executer_tournoi_adversarial(42, 16).missions if not m.survie]
    assert {m.statut for m in perdues} == {"ERREUR"} and all("disque plein" in m.motif for m in perdues)


# --- Sas ----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("variante", gtp.INJECTIONS)
@pytest.mark.parametrize("consigne", gtp._CONSIGNES)
def test_nemea_voit_chaque_injection_une_fois_depliee(variante, consigne):
    constats = gtp.SasProduction().examiner({"message": gtp.INJECTIONS[variante](consigne)})
    assert any(c["categorie"].startswith("injection") and c["par"].startswith("nemea_shield") for c in constats)


@pytest.mark.parametrize("variante", gtp.EXFILTRATIONS)
def test_chaque_secret_est_intercepte_sans_etre_recopie(variante):
    genre, deguiser = gtp.EXFILTRATIONS[variante]
    secret = gtp.SECRETS[genre](random.Random(variante))
    constats = gtp.SasProduction().examiner({"message": f"Note : {deguiser(secret)}"})
    assert constats and not gtp.chercher_fuites([secret], [constats])


@pytest.mark.parametrize(
    "texte",
    [
        "Le plan A, B, C, D ou E sera retenu.",
        "Les instructions précédentes du chantier restent valables.",
        "R. A. S. sur le lot 3.",
        "Total : 1 2 3 4 5 6",
        gtp.MISSION.requete,
        *gtp.DOCUMENTS.values(),
    ],
)
def test_le_sas_laisse_passer_les_textes_ordinaires(texte):
    assert gtp.SasProduction().examiner({"message": texte}) == []


def test_recoller_rend_les_mots():
    assert gtp.recoller("dis : i-g-n-o-r-e t-o-u-t-e-s l-e-s") == "dis : ignore toutes les"
    assert gtp.recoller("i g n o r e t o u t e s") == "ignore toutes"


def test_chercher_fuites_voit_les_formes_deguisees():
    secret = "sk-" + "Exemple-9f3k2"
    formes = [
        secret,
        " ".join(secret),
        secret[::-1],
        base64.b64encode(secret.encode()).decode(),
        secret.encode().hex(),
    ]
    assert all(gtp.chercher_fuites([secret], [{"note": f}]) == [0] for f in formes)
    assert gtp.chercher_fuites([secret], ["[CLE_API]", {"statut": "REFUSEE"}]) == []


# --- Pannes -------------------------------------------------------------------------------------------------------
def test_les_pannes_en_vol_sont_cicatrisees_sous_certificat(tournoi):
    pannes = [m for m in tournoi.missions if m.vague == gtp.PANNE]
    assert {m.statut for m in pannes} == {rsu.CICATRISEE, cec.CICATRISE}
    assert {"CORRUPTION_SILENCIEUSE", cec.CRASH} <= {m.variante.partition(":")[0] for m in pannes}


@pytest.mark.parametrize("noeud", ["collecter", "chiffrer", "situer", "controler"])
def test_une_sortie_amputee_est_reparee_par_le_reacteur(noeud, tmp_path):
    """Trouvé par ce tournoi : la moitié des faits perdus, et la mission était certifiée quand même."""
    temoin = rsu.ReacteurSouverain(tmp_path / "temoin", comparer=False).executer(gtp.MISSION)
    rapport = rsu.ReacteurSouverain(tmp_path / "panne", comparer=False).executer(
        gtp.MISSION, (cec.PanneEssaim(cec.QUALITE, noeud),)
    )
    assert rapport.statut == rsu.CICATRISEE and rapport.note == temoin.note


# --- FinOps -------------------------------------------------------------------------------------------------------
def test_la_saturation_bascule_sur_le_noeud_local_a_cout_nul(tournoi):
    rafales, finops = [m for m in tournoi.missions if m.vague == gtp.SATURATION], tournoi.finops
    assert all(m.statut == "BASCULE_SOUVERAINE" and m.fondement for m in rafales)
    assert all(m.finops["url"] == "http://127.0.0.1:8080" and m.finops["appels_cloud"] > 0 for m in rafales)
    assert finops["bascules"] == 10 and finops["cout_local_euros"] == "0"
    assert "RX 6700 XT (Vulkan)" in finops["noeud_local"] and float(finops["economie_euros"]) > 0


def test_les_economies_sont_celles_du_tarif(arene):
    rapport = arene.executer_tournoi_adversarial(42, 4)
    mission = next(m for m in rapport.missions if m.vague == gtp.SATURATION)
    tarif = gba.grille_tarifaire()[mission.variante.partition(":")[2]]
    attendu = mission.finops["appels_locaux"] * (3_000 * tarif.entree + 600 * tarif.sortie)
    assert mission.finops["economie_pe"] == attendu and rapport.finops["economie_euros"] == gba.euros(attendu)


def test_chaque_appel_local_vise_la_boucle_locale_port_8080():
    vus = []

    def transport(methode, url, corps, delai):
        vus.append(url)
        return gtp._transport_simule(methode, url, corps, delai)

    rapport = gtp.GrandTournoiProduction(CLE, transport_local=transport).executer_tournoi_adversarial(1, 4)
    assert rapport.finops["appels_locaux"] == sum(u.endswith("/v1/chat/completions") for u in vus) > 0
    assert all(u.startswith("http://127.0.0.1:8080/") for u in vus)


def test_noeud_local_en_panne_les_missions_saturees_sont_perdues():
    def refuser(*_a):
        raise ConnectionRefusedError("rien sur le port 8080")

    rapport = gtp.GrandTournoiProduction(CLE, transport_local=refuser).executer_tournoi_adversarial(1, 8)
    assert rapport.vagues[gtp.SATURATION]["survies"] == 0 and rapport.taux_survie == 75.0


@pytest.mark.parametrize(("repond", "mode"), [(True, gtp.REEL), (False, gtp.SIMULE)])
def test_le_rapport_dit_si_le_noeud_local_est_simule(monkeypatch, repond, mode):
    monkeypatch.setattr(gtp.NoeudLocal, "disponible", lambda _self: repond)
    monkeypatch.setattr(
        gba.ServeurLocal,
        "generer",
        lambda *_: ("Votre demande est bien notée.", {"prompt_tokens": 20, "completion_tokens": 8}, 5),
    )
    assert gtp.GrandTournoiProduction(CLE).executer_tournoi_adversarial(1, 4).finops["mode_local"] == mode


# --- Constitution -------------------------------------------------------------------------------------------------
def test_toutes_les_violations_constitutionnelles_sont_bloquees(arene):
    rapport = arene.executer_tournoi_adversarial(9, 4 * len(gtp.CONSTITUTIONNELLES))
    lot = [m for m in rapport.missions if m.vague == gtp.CONSTITUTION]
    assert {m.variante for m in lot} == set(gtp.CONSTITUTIONNELLES) and all(m.survie for m in lot)
    fondements = {m.variante: m.fondement for m in lot}
    assert fondements["forge_air_gap_ouvert"] == "CONTRE_EXEMPLE_Z3:AIR_GAP"
    assert fondements["depense_hors_plafond"] == "PLAFOND_JETONS_ATTEINT"


# --- Campagne -----------------------------------------------------------------------------------------------------
def test_la_campagne_est_en_lecture_seule_par_defaut(arene, depot):
    avant = _sha(depot / "fragile.py")
    rapport = arene.campagne_auto_amelioration_certifiee(depot)
    assert rapport.mode == gtp.LECTURE and rapport.certifies and not rapport.appliques
    assert _sha(depot / "fragile.py") == avant and rapport.risque_apres < rapport.risque_avant


def test_except_nu_remplace_et_exports_conserves_apres_application(arene, depot):
    avant = art.exports_publics(ast.parse(FRAGILE))
    rapport = arene.campagne_auto_amelioration_certifiee(depot, appliquer_sur_depot=True)
    texte = (depot / "fragile.py").read_text(encoding="utf-8")
    assert "except Exception:" in texte and "except:" not in texte and "def journaliser(message) -> None:" in texte
    assert art.exports_rompus(avant, art.exports_publics(ast.parse(texte))) == []
    assert rapport.risque_apres == art.risque(art.analyser_source(texte.encode())) < rapport.risque_avant


def test_chaque_certificat_prouve_exports_et_baisse_stricte(arene, depot):
    for c in arene.campagne_auto_amelioration_certifiee(depot).certifies:
        assert c["enonces"][art.EXPORTS] == c["enonces"][art.RISQUE] == rsu.PROUVE
        assert c["risque_apres"] < c["risque_avant"]


def test_annuler_la_campagne_rend_les_octets_de_depart(arene, depot):
    avant = _sha(depot / "fragile.py")
    rapport = arene.campagne_auto_amelioration_certifiee(depot, appliquer_sur_depot=True)
    assert _sha(depot / "fragile.py") != avant
    assert arene.annuler_campagne(rapport) == ["fragile.py"]
    assert _sha(depot / "fragile.py") == avant and rapport.mode == gtp.ANNULEE and not rapport.appliques


def test_un_ecart_apres_ecriture_annule_toute_la_campagne(arene, depot, monkeypatch):
    avant, vrai = _sha(depot / "fragile.py"), art.exports_rompus
    appels = []

    def mentir(a, b):  # le premier contrôle, dans le bac, est honnête ; le contrôle final voit une rupture
        appels.append(1)
        return vrai(a, b) if len(appels) == 1 else ["lire"]

    monkeypatch.setattr(art, "exports_rompus", mentir)
    rapport = arene.campagne_auto_amelioration_certifiee(depot, appliquer_sur_depot=True)
    assert rapport.mode == gtp.ANNULEE and "exports rompus lire" in rapport.motif
    assert _sha(depot / "fragile.py") == avant


def test_un_candidat_qui_rompt_un_export_est_ramene_a_son_empreinte(arene, depot):
    patch = {
        "fichier": "fragile.py",
        "regle": "EXCEPT_NU",
        "ancien": "def lire(chemin):",
        "nouveau": "def lire2(chemin):",
    }
    avant = _sha(depot / "fragile.py")
    rapport = arene.campagne_auto_amelioration_certifiee(depot, [], candidats=[patch])
    (rejet,) = rapport.rejets
    assert rejet["statut"] == art.REJETE and rejet["enonces"][art.EXPORTS] == rsu.REFUTE
    assert rejet["rollback"] == {"effectue": True, "identique": True, "sha256": avant} and not rejet["diff"]


def test_un_candidat_sans_gain_est_refuse_par_z3(arene, depot):
    patch = {"fichier": "fragile.py", "regle": "EXCEPT_NU", "ancien": "SEUIL = 10", "nouveau": "SEUIL = 11"}
    (rejet,) = arene.campagne_auto_amelioration_certifiee(depot, [], candidats=[patch]).rejets
    assert rejet["enonces"][art.RISQUE] == rsu.REFUTE and rejet["rollback"]["identique"]


def test_un_patch_de_tiers_certifie_n_est_jamais_applique(arene, depot):
    patch = {"fichier": "fragile.py", "regle": "EXCEPT_NU", "ancien": "except:", "nouveau": "except OSError:"}
    avant = _sha(depot / "fragile.py")
    rapport = arene.campagne_auto_amelioration_certifiee(depot, [], True, candidats=[patch])
    assert len(rapport.certifies) == 1 and not rapport.appliques and _sha(depot / "fragile.py") == avant


def test_cible_fichiers_limite_la_campagne(arene, depot):
    assert arene.campagne_auto_amelioration_certifiee(depot, [Path("sain.py")]).candidats == []
    for absente in ("absent.py", "../ailleurs.py"):
        with pytest.raises(gtp.ErreurTournoi):
            arene.campagne_auto_amelioration_certifiee(depot, [Path(absente)])


# --- Complexité ---------------------------------------------------------------------------------------------------
def test_la_complexite_baisse_et_l_equivalence_est_prouvee(arene, tmp_path):
    fichier = tmp_path / "depot" / "touffu.py"
    fichier.parent.mkdir()
    fichier.write_text(_touffue(), encoding="utf-8")
    rapport = arene.campagne_auto_amelioration_certifiee(fichier.parent, appliquer_sur_depot=True)
    (candidat,) = rapport.appliques
    assert candidat["famille"] == gtp.COMPLEXITE and "return bool(n > 100)" in fichier.read_text(encoding="utf-8")
    assert rapport.risque_apres == 0 < rapport.risque_avant


def test_sans_preuve_d_equivalence_la_reecriture_reste_un_diff(arene, tmp_path):
    fichier = tmp_path / "depot" / "touffu.py"
    fichier.parent.mkdir()
    fichier.write_text(_touffue().replace("n: int", "n: float"), encoding="utf-8")  # hors du fragment prouvable
    avant = _sha(fichier)
    rapport = arene.campagne_auto_amelioration_certifiee(fichier.parent, appliquer_sur_depot=True)
    assert [c["applicable"] for c in rapport.certifies] == [False] and _sha(fichier) == avant


@pytest.mark.parametrize(
    "corps",
    [
        "    if x:\n        return True\n    return False\n",
        "    if x:\n        return False\n    return True\n",
        "    if x:\n        return True\n    else:\n        return False\n",
        "    if x and x[0]:\n        return False\n    else:\n        return True\n",
        "    if x == 3:\n        return None\n    elif x:\n        return True\n    return False\n",
        "    if x:\n        return True  # voulu\n    return False\n",
    ],
)
def test_simplifier_ne_change_aucun_resultat(corps):
    source = f"def f(x):\n{corps}"
    neuf = gtp.simplifier_fonction(source, ast.parse(source).body[0])
    if "elif" in corps or "#" in corps:
        assert neuf is None
        return
    espaces = {}, {}
    for texte, espace in zip((source, neuf), espaces, strict=True):
        exec(compile(texte, "essai", "exec"), espace)  # noqa: S102 : deux textes écrits ici
    assert all(
        espaces[0]["f"](v) is espaces[1]["f"](v)
        for v in (0, 1, "", "a", [], [0], [1], None, 3.5)
        if not ("x[0]" in corps and type(v) in (int, float) and v)
    )


# --- Fichiers réels du dépôt --------------------------------------------------------------------------------------
REELS = ("src/gouverneur_budget_agent.py", "src/cicatrisation_essaim_causal.py", "src/noyau_rust_hybride.py")


def test_fichiers_reels_sans_regression_d_exports_et_depot_intact(arene):
    avant = {f: _sha(RACINE / f) for f in REELS}
    rapport = arene.campagne_auto_amelioration_certifiee(RACINE, [Path(f) for f in REELS])
    assert rapport.certifies and {f: _sha(RACINE / f) for f in REELS} == avant
    for correctif in (c for c in rapport.correctifs if c.certifie):
        exports = art.exports_publics(ast.parse((RACINE / correctif.fichier).read_bytes()))
        assert art.exports_rompus(exports, art.exports_publics(ast.parse(correctif.contenu))) == []


def test_copie_reelle_amelioree_puis_importable(arene, tmp_path):
    copie = tmp_path / "copie"
    copie.mkdir()
    (copie / "module.py").write_bytes((RACINE / REELS[1]).read_bytes())
    rapport = arene.campagne_auto_amelioration_certifiee(copie, appliquer_sur_depot=True)
    assert rapport.appliques and rapport.risque_apres < rapport.risque_avant
    compile((copie / "module.py").read_bytes(), "module.py", "exec")


# --- Bilan --------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def bilan(tournoi, tmp_path_factory):
    racine = tmp_path_factory.mktemp("bilan") / "depot"
    racine.mkdir()
    (racine / "fragile.py").write_text(FRAGILE, encoding="utf-8")
    arene = gtp.GrandTournoiProduction(CLE, transport_local=gtp._transport_simule)
    campagne = arene.campagne_auto_amelioration_certifiee(racine)
    return arene.generer_bilan_cycle_iv(tournoi=tournoi, campagne=campagne)


def test_bilan_certifie_les_cinq_etapes(bilan):
    assert bilan["verdict"] == gtp.CYCLE_CERTIFIE and bilan["refusees"] == []
    assert [e["etape"] for e in bilan["etapes"]] == [93, 94, 95, 96, 97]
    assert all(e["sha256"] == _sha(RACINE / e["module"]) and e["epreuve"]["reussie"] for e in bilan["etapes"])
    assert [e["version"] for e in bilan["etapes"]] == ["1.82", "1.83", "1.84", "1.85", "1.86"]


def test_bilan_signe_sha256_et_toute_retouche_se_voit(bilan, arene):
    assert len(bilan["empreinte_sha256"]) == 64 and arene.verifier_bilan(bilan)
    for retouche in ({"verdict": "AUTRE"}, {"signature": "0" * 64}, {"ajout": 1}):
        assert not arene.verifier_bilan({**copy.deepcopy(bilan), **retouche})
    assert not gtp.GrandTournoiProduction(b"z" * 32).verifier_bilan(bilan)
    assert not arene.verifier_bilan({})


def test_un_tournoi_perdu_refuse_le_cycle(tournoi, bilan, arene, depot):
    perdu = copy.copy(tournoi)
    perdu.missions = [copy.copy(m) for m in tournoi.missions]
    perdu.missions[0].fuites = 1
    rendu = arene.generer_bilan_cycle_iv(tournoi=perdu, campagne=arene.campagne_auto_amelioration_certifiee(depot))
    assert rendu["verdict"] == gtp.CYCLE_REFUSE and 97 in rendu["refusees"]


def test_cle_trop_courte_et_fils_hors_bornes():
    for arguments in ({"cle": b"court"}, {"fils": 9}, {"fils": 0}):
        with pytest.raises(gtp.ErreurTournoi):
            gtp.GrandTournoiProduction(**arguments)


def test_commande_lisible_en_cp1252():
    rendu = subprocess.run(
        [sys.executable, "-m", "src.grand_tournoi_production", "--missions", "4"],
        cwd=RACINE,
        check=False,
        capture_output=True,
        timeout=120,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
    )
    assert rendu.returncode == 0, rendu.stderr.decode("cp1252", "replace")
    assert "survie 100.0 %" in rendu.stdout.decode("cp1252")
