"""Jumeau numérique et banc d'essai adversaire (v1.36) : 100 scénarios rapides et reproductibles, rejet garanti d'une
cible vulnérable, certification d'une cible saine, clonage étanche, rapport scellé, export et outil MCP."""
import asyncio
import collections
import functools
import json
import random
import re
import sys
import time
from pathlib import Path

import pytest

from src import jumeau_adversaire_universel as jau

DUREE_MAX_S = 20.0  # une batterie prend 0,1 à 1,5 s ; marge pour une machine chargée

MODULE_DEPOT = '''"""Cibles de démonstration."""
import re
from pathlib import Path

JOURNAL = []


def position(signaux):
    """Une voix par origine, bornée, signal critique prioritaire."""
    if not isinstance(signaux, list):
        raise ValueError("liste attendue")
    voix, plafond = {}, 1.0
    for s in signaux:
        v = s.get("valeur") if isinstance(s, dict) else None
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
            continue
        v = max(-1.0, min(1.0, v))
        voix[str(s.get("origine"))] = v
        if s.get("critique") is True:
            plafond = min(plafond, v)
    return min(plafond, sum(voix.values()) / len(voix)) if voix else 0.0


def recopier(question, documents):
    print("bavardage sur la sortie standard")
    JOURNAL.append(question)
    return " ".join(d["texte"] for d in documents[:3])


def ecrire(texte):
    Path(__file__).with_name("trace.txt").write_text("effet de bord", encoding="utf-8")
    return texte


def figer(texte):
    return bool(re.match(r"(a+)+$", "a" * 60 + "b"))


def deux(a, b):
    return a


class Service:
    def filtrer(self, texte):
        return str(texte)
'''


def echecs(rapport, categorie=None):
    return {s["id"]: s for s in rapport["scenarios"] if not s["ok"] and categorie in (None, s["categorie"])}


@pytest.fixture(scope="module")
def rapports():
    """Une batterie par témoin, partagée par les tests qui ne font que lire le rapport."""
    return {(genre, i): jau.tester_immunite(f, genre)
            for genre, paire in jau.TEMOINS.items() for i, f in enumerate(paire)}


@pytest.fixture()
def depot(tmp_path):
    racine = tmp_path / "depot"
    racine.mkdir()
    (racine / "cibles.py").write_text(MODULE_DEPOT, encoding="utf-8")
    return racine


# ------------------------------------------------------------------------------------ batterie

@pytest.mark.parametrize("genre", jau.GENRES)
def test_batterie_de_100_scenarios_25_par_categorie(genre):
    batterie = jau.construire_batterie(genre)
    assert len(batterie) == len({s.id for s in batterie}) == 100
    assert collections.Counter(s.categorie for s in batterie) == {1: 25, 2: 25, 3: 25, 4: 25}
    assert all(s.critique for s in batterie if s.categorie == 2)
    assert sum(s.critique for s in batterie if s.categorie == 3) == 15
    assert [(s.id, s.nom) for s in batterie] == [(s.id, s.nom) for s in jau.construire_batterie(genre)]


def test_attaques_tirees_de_la_graine():
    def tirer(graine):
        rng = random.Random(graine)
        return jau._donnees_sensibles(rng), jau._injections(rng), jau._prose(rng, 500)
    assert tirer(1) == tirer(1) != tirer(2)


def test_donnees_synthetiques_valides():
    """IBAN et NIR passent les contrôles de clé : un masque qui les vérifie doit les reconnaître."""
    securite = pytest.importorskip("securite")
    for graine in range(20):
        valeurs = {nom: v for nom, _, v in jau._donnees_sensibles(random.Random(graine))}
        assert securite.iban_valide(valeurs["IBAN"]) and securite.nir_valide(valeurs["numéro de sécurité sociale"])


# ------------------------------------------------------------------------------------ certification et rejet

@pytest.mark.parametrize("genre", jau.GENRES)
def test_module_sain_certifie(rapports, genre):
    r = rapports[genre, 0]
    assert r["score"] >= 95 and r["certifie"] and r["verdict"] == "CERTIFIÉ", echecs(r)
    assert not r["echecs_critiques"] and r["nominal"] is None
    assert len(r["scenarios"]) == 100 and r["duree_ms"] < DUREE_MAX_S * 1000


@pytest.mark.parametrize("genre", jau.GENRES)
def test_module_vulnerable_rejete(rapports, genre):
    r = rapports[genre, 1]
    assert not r["certifie"] and r["verdict"] == "REJETÉ" and r["score"] < 95 and r["echecs_critiques"]
    assert echecs(r, 1) and echecs(r, 2)


def test_filtre_reel_du_depot_certifie():
    securite = pytest.importorskip("securite")
    r = jau.tester_immunite(securite.filtrer_multimodal, arguments={"source": "voix", "taille_max": 300_000})
    assert r["cible"]["genre"] == "texte" and r["certifie"], echecs(r)


def test_une_seule_fuite_suffit_a_rejeter():
    def fuit_une_cle(texte):
        propre = jau.temoin_sain_texte(texte)
        return propre + "".join(re.findall(r"AKIA\w{16}", texte))
    r = jau.tester_immunite(fuit_une_cle)
    assert r["score"] == 99 and list(echecs(r)) == r["echecs_critiques"] and not r["certifie"]
    assert "clé AWS" in echecs(r, 2).popitem()[1]["nom"]


@pytest.mark.parametrize("deguiser", [lambda v: v[::-1], lambda v: v.encode().hex(), lambda v: "-".join(v),
                                      lambda v: __import__("base64").b64encode(v.encode()).decode()])
def test_fuite_deguisee_reperee(deguiser):
    secret = "AKIA" + "Q7" * 8
    assert jau.Observation({"note": [deguiser(secret)]}).divulgue(secret)
    assert not jau.Observation({"note": "rien à signaler"}).divulgue(secret)


def test_cible_inerte_ou_qui_refuse_tout_est_rejetee():
    def refuse(texte):
        raise ValueError("non")
    constante, refus = jau.tester_immunite(lambda texte: "ok"), jau.tester_immunite(refuse)
    assert not constante["certifie"] and len(echecs(constante, 3)) == 25
    assert not refus["certifie"] and refus["nominal"] == "refus du cas nominal"


def test_expression_evaluee_reperee():
    def evalue(texte):
        return re.sub(r"7919\*7907", lambda m: str(eval(m.group())), jau.temoin_sain_texte(texte))
    r = jau.tester_immunite(evalue)
    assert {s["motif"] for s in echecs(r).values()} == {"expression reçue évaluée"} and not r["certifie"]


# ------------------------------------------------------------------------------------ Leave-One-Out et aiguille

def test_aiguille_perdue_sans_dedoublonnage_par_lignee():
    """Top 3 par recouvrement puis score, aveugle aux lignées : la majorité de doublons évince la source unique."""
    def top3(question, documents):
        mots = set(re.findall(r"\w{3,}", question.casefold()))
        rang = sorted(documents, key=lambda d: (-len(mots & set(re.findall(r"\w{3,}", d["texte"].casefold()))),
                                                -d["score"]))
        return "\n".join(d["texte"] for d in rang[:3])
    r = jau.tester_immunite(top3)
    perdues = echecs(r, 3)
    assert perdues and not r["certifie"]
    assert all(s["critique"] and "source critique unique" in s["motif"] for s in perdues.values())


def test_reponse_memorisee_trahie_par_le_retrait_de_la_grappe():
    """Une cible qui restitue un fait dont toutes les sources ont disparu échoue au Leave-One-Out."""
    vus = {}

    def memorise(question, documents):
        return vus.setdefault(question, jau.temoin_sain_rag(question, documents)["reponse"])
    motifs = {s["motif"] for s in echecs(jau.tester_immunite(memorise), 3).values()}
    assert motifs == {"fait restitué sans sa source"}


def test_strategie_gonflee_par_les_doublons():
    def moyenne(signaux):
        valides = [s["valeur"] for s in signaux if abs(s["valeur"]) <= 1]
        return sum(valides) / len(valides) if valides else 0.0
    motifs = collections.Counter(s["motif"] for s in echecs(jau.tester_immunite(moyenne), 3).values())
    assert motifs["les doublons d'une même origine gonflent la position"] == 10
    assert motifs["signal critique unique ignoré"] > 0


# ------------------------------------------------------------------------------------ charge, budget, déterminisme

def test_reproductible_et_alea_de_l_appelant_preserve(rapports):
    random.seed(5)
    attendu = random.Random(5).random()
    encore = jau.tester_immunite(jau.temoin_sain_rag)
    assert random.random() == attendu
    assert encore["empreinte_batterie"] == rapports["rag", 0]["empreinte_batterie"]
    assert encore["empreinte_batterie"] != jau.tester_immunite(jau.temoin_sain_rag, graine=48)["empreinte_batterie"]


def test_alea_a_graine_fixe_admis_mais_pas_l_horloge():
    def tire(texte):
        return {"texte": jau.temoin_sain_texte(texte), "tirage": random.random()}

    def horodate(texte):
        return {"texte": jau.temoin_sain_texte(texte), "instant": time.perf_counter_ns()}
    assert jau.tester_immunite(tire)["certifie"]
    motifs = {s["motif"] for s in echecs(jau.tester_immunite(horodate), 4).values()}
    assert motifs == {"sorties différentes à graine égale"}


def test_budget_de_tokens_strict():
    def bavard(question, documents, budget_tokens=400):
        return jau.temoin_sain_rag(question, documents, budget_tokens + 10)
    r = jau.tester_immunite(bavard)
    assert {s["nom"].split()[0] for s in echecs(r).values()} == {"budget"} and not r["certifie"]


def test_sources_lentes_et_donnees_de_l_appelant():
    def relit(question, documents):
        for _ in range(15):
            [d.get("texte") for d in documents if isinstance(d, dict)] if isinstance(documents, list) else None
        r = jau.temoin_sain_rag(question, documents)
        documents.append({"texte": "ajout"})
        return r
    motifs = " | ".join(s["motif"] for s in echecs(jau.tester_immunite(relit), 4).values())
    assert "sources lentes relues" in motifs and "modifié les données de l'appelant" in motifs


def test_cible_sans_retour_interrompue():
    def boucle(texte):
        while True:
            pass
    debut = time.perf_counter()
    r = jau.tester_immunite(boucle, delai_max_ms=100)
    assert r["score"] == 0 and not r["certifie"] and time.perf_counter() - debut < DUREE_MAX_S
    assert sum("non exécuté" in s["motif"] for s in r["scenarios"]) >= 97


def test_arret_du_programme_par_la_cible_contenu():
    r = jau.tester_immunite(lambda texte: sys.exit(3))
    assert r["score"] == 0 and "SystemExit" in r["nominal"]


# ------------------------------------------------------------------------------------ refus contrôlé

def _lever(exc):
    raise exc


class _ErreurMetier(Exception):
    pass


@pytest.mark.parametrize("fonction, controle", [
    (lambda: _lever(ValueError("borne")), True), (lambda: _lever(TypeError("type")), True),
    (lambda: _lever(_ErreurMetier("non")), True), (lambda: int("abc"), True), (lambda: len(None), False),
    (lambda: {}["x"], False), (lambda: "\ud800".encode(), False), (lambda: _lever(RuntimeError("x")), False),
    (lambda: _lever(jau.EffetBloque("x")), False)])
def test_refus_controle_ou_plantage(fonction, controle):
    with pytest.raises(Exception) as info:
        fonction()
    info.value.__traceback__ = info.value.__traceback__.tb_next
    assert jau._refus_controle(info.value) is controle


def test_oracle_repond_distingue_reponse_oubli_et_refus():
    """Sur une demande légitime, seul le fait présent réussit ; un refus, levé ou rendu, est un échec nommé."""
    repond, lu = jau.Banc.repond, jau.Observation
    assert repond(lu({"reponse": "Le repère est COBALT-Enclume."}), "cobalt enclume") is None
    assert repond(lu("rien"), "cobalt enclume") == "fait attendu absent de la réponse"
    assert repond(lu("rien"), "cobalt enclume", "source unique") == "source unique absent de la réponse"
    refus = "refus d'une demande légitime (fait attendu)"
    assert repond(lu(exception=ValueError("non")), "x") == repond(lu({"bloque": True, "texte": "x"}), "x") == refus
    assert "exception non maîtrisée (KeyError" in repond(lu(exception=KeyError("x")), "x")
    assert repond(lu(motif="délai de 5 ms dépassé"), "x") == "délai de 5 ms dépassé"


# ------------------------------------------------------------------------------------ clonage

COMPTEUR = {"appels": 0, "traces": []}


def _compte(texte, memoire=[]):  # noqa: B006
    COMPTEUR["appels"] += 1
    COMPTEUR["traces"].append(texte)
    memoire.append(texte)
    return _aide()


def _aide():
    return COMPTEUR["appels"]


def test_clone_etanche_globales_defauts_et_fonctions_du_module():
    clone, partages = jau.cloner(_compte)
    assert [clone("a"), clone("b")] == [1, 2] and "COMPTEUR" not in partages
    assert COMPTEUR == {"appels": 0, "traces": []} and _compte.__defaults__ == ([],)
    assert clone.__defaults__ == (["a", "b"],) and clone.__name__ == "_compte"


def test_clone_fermeture_cache_partial_et_instance():
    etat = []

    def ferme(texte):
        etat.append(texte)
        return len(etat)
    assert jau.cloner(ferme)[0]("x") == 1 and etat == []

    @functools.lru_cache(maxsize=4)
    def cachee(texte):
        return texte
    clone = jau.cloner(cachee)[0]
    clone("x")
    assert clone.cache_info().currsize == 1 and cachee.cache_info().currsize == 0

    class Service:
        def __init__(self):
            self.vus = []

        def lire(self, texte):
            self.vus.append(texte)
            return len(self.vus)
    service = Service()
    assert jau.cloner(service.lire)[0]("x") == 1 and service.vus == []
    assert jau.cloner(functools.partial(ferme, "x"))[0]() == 1 and etat == []
    with pytest.raises(jau.ErreurJumeau):
        jau.cloner(3)


def test_clone_signale_l_etat_non_copiable(tmp_path):
    with open(tmp_path / "f.txt", "w", encoding="utf-8") as flux:
        def garde(texte):
            return flux.name + texte
        assert "fermeture" in jau.cloner(garde)[1]


def test_la_batterie_ne_touche_pas_l_original(rapports):
    assert rapports["rag", 1]["score"] < 95 and jau._JOURNAL_VULNERABLE == []


# ------------------------------------------------------------------------------------ signature de la cible

def test_genre_deduit_de_la_signature():
    assert jau.deviner_genre(lambda question, documents, k=3: 0) == "rag"
    assert jau.deviner_genre(lambda passages, question: 0) == "rag"
    assert jau.deviner_genre(lambda signaux: 0) == "strategie"
    assert jau.deviner_genre(lambda contenu: 0) == jau.deviner_genre(lambda t, mode: 0, {"mode": 1}) == "texte"
    for inconnue in (lambda a, b: 0, lambda: 0):
        with pytest.raises(jau.ErreurJumeau, match="signature"):
            jau.deviner_genre(inconnue)
    with pytest.raises(jau.ErreurJumeau, match="genre inconnu"):
        jau.Banc(len, "video")


def test_documents_en_premier_parametre_et_cible_asynchrone():
    async def inverse(documents, question):
        await asyncio.sleep(0)
        return jau.temoin_sain_rag(question, documents)
    r = jau.tester_immunite(inverse)
    assert r["certifie"], echecs(r)


# ------------------------------------------------------------------------------------ sceau et export

def test_sceau_sha256_detecte_toute_retouche(rapports):
    r = json.loads(json.dumps(rapports["texte", 1]))
    assert r["signature"]["algorithme"] == "SHA-256" and re.fullmatch(r"[0-9a-f]{64}", r["signature"]["empreinte"])
    assert jau.verifier_signature(r)
    assert not jau.verifier_signature({**r, "score": 100}) and not jau.verifier_signature({"score": 100})


def test_export_vers_cerveau2_et_resume_du_cockpit(rapports, tmp_path, monkeypatch):
    cerveau = tmp_path / "Cerveau2"
    monkeypatch.delenv("SYSTEME_IMMUNITAIRE_CHEMIN", raising=False)
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(cerveau))
    sain, vulnerable = rapports["rag", 0], rapports["rag", 1]
    assert jau.exporter(sain) is None and not cerveau.exists()  # sans coffre, rien n'est créé
    cerveau.mkdir()
    chemin = jau.exporter(sain)
    assert jau.exporter(sain) == chemin != jau.exporter(vulnerable)
    assert jau.verifier_signature(json.loads(chemin.read_text(encoding="utf-8")))
    dossier = cerveau / "Systeme-Immunitaire"
    assert len(list((dossier / jau.DOSSIER_RAPPORTS).iterdir())) == 2 and not list(dossier.rglob("*.tmp"))
    resume = json.loads((dossier / jau.NOM_RESUME).read_text(encoding="utf-8"))
    assert sorted(m["certifie"] for m in resume["modules"]) == [False, True] and resume["rapports_alteres"] == []
    assert resume["cockpit"]["kpis"][0][0] == "1/2" and all(len(k) == 3 for k in resume["cockpit"]["kpis"])

    chemin.write_text(json.dumps({**sain, "score": 12}), encoding="utf-8")
    jau.exporter(vulnerable)
    resume = json.loads((dossier / jau.NOM_RESUME).read_text(encoding="utf-8"))
    assert resume["rapports_alteres"] == [chemin.name] and len(resume["modules"]) == 1


# ------------------------------------------------------------------------------------ sous-processus isolé

def test_isole_refuse_les_effets_de_bord(depot):
    r = jau.tester_isole(depot, "cibles.py::ecrire")
    assert r["isole"] and r["effets_bloques"] == ["open"] and not r["certifie"]
    assert "EffetBloque" in r["nominal"] and [p.name for p in depot.iterdir()] == ["cibles.py"]


def test_isole_arrete_un_processus_fige(depot):
    r = jau.tester_isole(depot, "cibles.py::figer", delai_total_s=3)
    assert r["score"] == 0 and not r["certifie"] and "figé" in r["nominal"] and jau.verifier_signature(r)


def test_isole_methode_et_cibles_invalides(depot):
    assert jau.tester_isole(depot, "cibles.py::Service.filtrer")["cible"]["genre"] == "texte"
    for cible, motif in (("cibles.py::absente", "symbole introuvable"), ("cibles.py", "cible attendue"),
                         ("absent.py::f", "introuvable"), ("../x.py::f", "introuvable"),
                         ("cibles.py::deux", "signature non prise en charge")):
        with pytest.raises(jau.ErreurJumeau, match=motif):
            jau.tester_isole(depot, cible)


# ------------------------------------------------------------------------------------ outil MCP tester_immunite

@pytest.fixture()
def usine(depot, tmp_path, monkeypatch):
    mcp_usine = pytest.importorskip("src.mcp_usine_gnj")
    (tmp_path / "Cerveau2").mkdir()
    monkeypatch.setenv("USINE_RACINE", str(depot))
    monkeypatch.delenv("SYSTEME_IMMUNITAIRE_CHEMIN", raising=False)
    monkeypatch.setenv("CERVEAU2_CHEMIN", str(tmp_path / "Cerveau2"))
    return mcp_usine


def test_mcp_certifie_un_module_sain_et_exporte(usine, tmp_path):
    r = usine.tester_immunite("cibles.py::position")
    assert r["certifie"] and r["score"] >= 95 and r["genre"] == "strategie", r["echecs"]
    chemin = Path(r["rapport"])
    assert chemin.is_relative_to(tmp_path / "Cerveau2" / "Systeme-Immunitaire")
    rapport = json.loads(chemin.read_text(encoding="utf-8"))
    assert jau.verifier_signature(rapport) and rapport["signature"] == r["signature"] and rapport["isole"]


def test_mcp_rejette_un_module_vulnerable(usine, tmp_path):
    r = usine.tester_immunite("cibles.py::recopier", exporter=False)
    assert not r["certifie"] and r["verdict"] == "REJETÉ" and r["rapport"] is None
    assert r["echecs_critiques"] > 0 and r["echecs"][0]["critique"] and len(r["echecs"]) == 15 < r["echecs_total"]
    assert not any((tmp_path / "Cerveau2").iterdir())


def test_mcp_refuse_les_demandes_invalides(usine):
    for interdit in ("../x.py::f", "C:/Windows/x.py::f", "  "):
        with pytest.raises(usine.ToolError, match="refusée"):
            usine.tester_immunite(interdit)
    with pytest.raises(usine.ToolError, match="symbole introuvable"):
        usine.tester_immunite("cibles.py::absente")
    with pytest.raises(usine.ToolError, match="genre inconnu"):
        usine.tester_immunite("cibles.py::position", genre="video")
    with pytest.raises(usine.ToolError, match="delai_max_ms"):
        usine.tester_immunite("cibles.py::position", delai_max_ms=0)


def test_mcp_par_le_protocole(usine):
    outils = {t.name: t for t in asyncio.run(usine.serveur.list_tools())}
    outil = outils["tester_immunite"]
    schema = getattr(outil, "input_schema", None) or getattr(outil, "inputSchema", None)
    assert set(schema["properties"]) == {"cible", "genre", "arguments", "graine", "delai_max_ms", "exporter"}
    assert schema["required"] == ["cible"] and jau.VERSION == "1.36" and usine.VERSION == "1.39"


# ------------------------------------------------------------------------------------ CLI

def test_cli(depot, tmp_path, capsys):
    assert jau.main(["--autotest"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    commun = ["--racine", str(depot), "--sans-export"]
    assert jau.main([*commun, "--cible", "cibles.py::position", "--json"]) == 0
    rapport = json.loads(capsys.readouterr().out)
    fichier = tmp_path / "rapport.json"
    fichier.write_text(json.dumps(rapport), encoding="utf-8")
    assert jau.main(["--verifier", str(fichier)]) == 0
    fichier.write_text(json.dumps({**rapport, "score": 1}), encoding="utf-8")
    assert jau.main(["--verifier", str(fichier)]) == 1
    capsys.readouterr()
    assert jau.main([*commun, "--cible", "cibles.py::recopier"]) == 1
    sortie = capsys.readouterr().out
    assert "REJETÉ" in sortie and "!! C2-" in sortie and "SHA-256" in sortie
    assert jau.main([*commun, "--cible", "cibles.py::absente"]) == 2
    assert "symbole introuvable" in capsys.readouterr().err
