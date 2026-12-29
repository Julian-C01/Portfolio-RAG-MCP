"""Étape 112 : filiation prouvée, rejets Z3, politique épistémique et certificat de provenance."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import random
from datetime import UTC, datetime, timedelta

import pytest

from src import graphe_filiation_prouvee as gf
from src.graphe_filiation_prouvee import Citation, Document, GrapheFiliation

JOUR = datetime(2024, 3, 1, 9, tzinfo=UTC)
PASSAGE = "le délai de paiement est fixé à trente jours"


def doc(nom, jours=0, primaire=False, cite=(), passage=PASSAGE):
    references = " ".join(f"[{source}]" for source in cite)
    return Document.sceller(nom, f"Document {nom} : {passage}. {references}", JOUR + timedelta(days=jours), primaire)


def graphe(*documents):
    g = GrapheFiliation()
    for document in documents:
        g.ajouter_document(document)
    return g


def citer(g, source, cible, extrait=PASSAGE):
    g.relier(source, cible, Citation(extrait, g.documents[source].empreinte))


def lien(g, rang=0):
    return g.analyser()[0][rang]


def verdict(g, rang=0):
    return g.analyser()[1][rang]


@pytest.fixture
def chaine():
    """loi (primaire) -> rapport -> article -> note, un saut tous les dix jours."""
    g = graphe(doc("loi", 0, True), doc("rapport", 10, cite=["loi"]), doc("article", 20, cite=["rapport"]), doc("note", 30, cite=["article"]))
    for source, cible in (("loi", "rapport"), ("rapport", "article"), ("article", "note")):
        citer(g, source, cible)
    g.affirmer("a1", "Le paiement est dû sous trente jours", ["note"], extrait=PASSAGE)
    return g


# --- Filiation prouvée -------------------------------------------------------------------------------------------------------------

def test_chaine_multisaut_authentique(chaine):
    liens, _ = chaine.analyser()
    assert [v.statut for v in liens] == [gf.FILIATION_PROUVEE] * 3
    assert all(v.motifs == () and v.obligations[gf.CYCLE] == gf.PROUVEE for v in liens)
    assert verdict(chaine).statut == gf.FAIT_ETABLI
    assert verdict(chaine).chaine == ("loi", "rapport", "article", "note")


def test_appui_direct_sur_la_source_primaire():
    g = graphe(doc("loi", primaire=True))
    g.affirmer("a", PASSAGE, ["loi"])
    assert (verdict(g).statut, verdict(g).chaine) == (gf.FAIT_ETABLI, ("loi",))


def test_horodatages_egaux_acceptes():
    g = graphe(doc("loi", 0, True), doc("note", 0, cite=["loi"]))
    citer(g, "loi", "note")
    assert lien(g).statut == gf.FILIATION_PROUVEE


def test_fuseaux_compares_en_temps_absolu():
    source = Document.sceller("loi", f"{PASSAGE}.", "2024-03-01T10:00:00+02:00", True)       # 08:00 UTC
    cible = Document.sceller("note", f"{PASSAGE} [loi]", "2024-03-01T09:00:00+00:00")
    g = graphe(source, cible)
    citer(g, "loi", "note")
    assert lien(g).statut == gf.FILIATION_PROUVEE


# --- Rejets formels ----------------------------------------------------------------------------------------------------------------

def test_anachronisme_de_trois_jours_rejete():
    g = graphe(doc("a", 0, cite=["b"]), doc("b", 3, True))      # A prétend citer B, publié trois jours après A
    citer(g, "b", "a")
    g.affirmer("x", PASSAGE, ["a"])
    v = lien(g)
    assert (v.statut, v.motifs) == (gf.REJETE, (gf.ANACHRONISME,))
    assert set(v.coeurs[gf.ANACHRONISME]) == {"horodatage_source", "horodatage_cible"}
    assert (verdict(g).statut, verdict(g).motifs) == (gf.HYPOTHESE, (gf.LIEN_REJETE,))


def test_anachronisme_d_une_microseconde_rejete():
    tard = Document.sceller("loi", f"{PASSAGE}.", JOUR + timedelta(microseconds=1), True)
    g = graphe(tard, doc("note", 0, cite=["loi"]))
    citer(g, "loi", "note")
    assert lien(g).motifs == (gf.ANACHRONISME,)


def test_source_plausible_mais_posterieure_rejetee():
    g = graphe(doc("a", 0), doc("b", 3))
    g.relier("b", "a", score=0.99)
    assert lien(g).statut == gf.REJETE and gf.ANACHRONISME in lien(g).motifs


@pytest.mark.parametrize(("altere", "motif"), [("loi", gf.SOURCE_ALTEREE), ("note", gf.CIBLE_ALTEREE)])
def test_contenu_altere_apres_scellement(altere, motif):
    documents = {"loi": doc("loi", 0, True), "note": doc("note", 5, cite=["loi"])}
    documents[altere] = dataclasses.replace(documents[altere], contenu=documents[altere].contenu + " Ajout discret.")
    g = graphe(*documents.values())
    citer(g, "loi", "note")
    g.affirmer("x", PASSAGE, ["note"])
    assert (lien(g).statut, lien(g).motifs) == (gf.REJETE, (motif,))
    assert len(lien(g).coeurs[motif]) == 2
    assert verdict(g).statut == gf.HYPOTHESE


def test_empreinte_citee_alteree_d_un_seul_bit():
    g = graphe(doc("loi", 0, True), doc("note", 5, cite=["loi"]))
    vraie = g.documents["loi"].empreinte
    g.relier("loi", "note", Citation(PASSAGE, f"{int(vraie, 16) ^ 1:064x}"))
    assert (lien(g).statut, lien(g).motifs) == (gf.REJETE, (gf.EMPREINTE_DISCORDANTE,))


def test_antidater_ou_declarer_primaire_apres_coup_se_voit():
    loi = doc("loi", 3)
    assert loi.intact
    assert not dataclasses.replace(loi, horodatage=JOUR).intact
    assert not dataclasses.replace(loi, primaire=True).intact


def test_source_primaire_alteree_ne_fonde_rien():
    loi = dataclasses.replace(doc("loi", primaire=True), empreinte="0" * 64)
    g = graphe(loi)
    g.affirmer("a", PASSAGE, ["loi"])
    assert (verdict(g).statut, verdict(g).motifs) == (gf.HYPOTHESE, (gf.APPUI_ALTERE,))


def test_boucle_de_meme_horodatage_rejetee():
    g = graphe(doc("a", 0, cite=["c"]), doc("b", 0, cite=["a"]), doc("c", 0, cite=["b"]), doc("d", 1, cite=["c"]))
    for source, cible in (("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")):
        citer(g, source, cible)
    liens = g.analyser()[0]
    assert [v.statut for v in liens] == [gf.REJETE] * 3 + [gf.FILIATION_PROUVEE]
    assert set(liens[0].coeurs[gf.CYCLE]) == {"a -> b", "b -> c", "c -> a"}


def test_auto_citation_rejetee():
    g = graphe(doc("a", 0, cite=["a"]))
    citer(g, "a", "a")
    assert (lien(g).statut, lien(g).motifs) == (gf.REJETE, (gf.AUTO_CITATION,))


# --- Politique épistémique ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("score", [None, 0.5, 1.0])
def test_lien_seulement_plausible_reste_une_hypothese(score):
    g = graphe(doc("loi", 0, True), doc("note", 5))
    g.relier("loi", "note", score=score)
    g.affirmer("x", PASSAGE, ["note"])
    assert (lien(g).statut, lien(g).motifs) == (gf.ORIGINE_PLAUSIBLE, (gf.SANS_CITATION,))
    assert (verdict(g).statut, verdict(g).chaine) == (gf.HYPOTHESE, ())
    assert verdict(g).motifs == (gf.SEULEMENT_PLAUSIBLE,)


@pytest.mark.parametrize("maillon", [0, 1, 2])
def test_un_seul_maillon_plausible_rompt_la_chaine(chaine, maillon):
    g = graphe(*chaine.documents.values())
    for rang, prouve in enumerate(chaine.liens):
        g.relier(prouve.source, prouve.cible, None if rang == maillon else prouve.citation)
    g.affirmer("a", PASSAGE, ["note"])
    assert (verdict(g).statut, verdict(g).motifs) == (gf.HYPOTHESE, (gf.SEULEMENT_PLAUSIBLE,))


@pytest.mark.parametrize(("extrait", "cite", "motifs"), [
    ("le délai de paiement est fixé à soixante jours", ["loi"], (gf.ABSENT_SOURCE, gf.ABSENT_CIBLE)),
    (PASSAGE, [], (gf.SANS_REFERENCE,)),
    ("trente jours", ["loi"], (gf.ABSENT_SOURCE, gf.ABSENT_CIBLE)),         # trop court pour prouver quoi que ce soit
])
def test_citation_non_verifiee_retrogradee(extrait, cite, motifs):
    g = graphe(doc("loi", 0, True), doc("note", 5, cite=cite))
    citer(g, "loi", "note", extrait)
    g.affirmer("x", PASSAGE, ["note"])
    assert (lien(g).statut, lien(g).motifs) == (gf.ORIGINE_PLAUSIBLE, motifs)
    assert verdict(g).statut == gf.HYPOTHESE


def test_une_preuve_suffit_meme_a_cote_d_un_lien_plausible():
    g = graphe(doc("loi", 0, True), doc("blog", 1), doc("note", 5, cite=["loi"]))
    g.relier("blog", "note")
    citer(g, "loi", "note")
    g.affirmer("x", PASSAGE, ["blog", "note"])
    assert (verdict(g).statut, verdict(g).chaine) == (gf.FAIT_ETABLI, ("loi", "note"))


def test_passage_non_transmis_par_la_citation():
    """La note cite bien la loi, mais sur un autre point : l'affirmation n'en hérite pas."""
    autre = "les pénalités de retard sont exigibles sans rappel"
    g = graphe(doc("loi", 0, True, passage=autre), doc("note", 5, cite=["loi"], passage=f"{autre} ; {PASSAGE}"))
    citer(g, "loi", "note", autre)
    g.affirmer("x", PASSAGE, ["note"])
    g.affirmer("y", autre, ["note"])
    assert lien(g).statut == gf.FILIATION_PROUVEE
    assert (verdict(g, 0).statut, verdict(g, 0).motifs) == (gf.HYPOTHESE, (gf.NON_TRANSMIS,))
    assert verdict(g, 1).statut == gf.FAIT_ETABLI


def test_autres_affirmations_sans_preuve():
    g = graphe(doc("rapport", 0), doc("note", 5, cite=["rapport"]))
    citer(g, "rapport", "note")
    g.affirmer("sans-appui", PASSAGE)
    g.affirmer("sans-primaire", PASSAGE, ["note"])
    g.affirmer("absente", "la lune est faite de fromage", ["note"])
    assert [v.statut for v in g.analyser()[1]] == [gf.HYPOTHESE] * 3
    assert [v.motifs for v in g.analyser()[1]] == [(gf.SANS_APPUI,), (gf.SANS_PRIMAIRE,), (gf.PASSAGE_ABSENT,)]


def test_documents_sans_rapport_rejetes():
    g = graphe(doc("a", 0, passage="recette traditionnelle du gratin savoyard"), doc("b", 1, passage="calendrier lunaire des marées"))
    g.relier("a", "b", score=0.05)
    assert lien(g).statut == gf.REJETE and gf.TROP_LOIN in lien(g).motifs


def test_delai_z3_depasse_ne_vaut_jamais_preuve(chaine, monkeypatch):
    monkeypatch.setattr(chaine.verificateur, "chaine_existe", lambda *_: gf.INDETERMINEE)
    assert (verdict(chaine).statut, verdict(chaine).motifs) == (gf.HYPOTHESE, (gf.INDETERMINEE,))


# --- Lecture des extraits et entrées invalides -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("texte", "extrait", "attendu"), [
    ("Un  total de\n5 millions d\u2019euros.", "total de 5 MILLIONS d'euros", True),
    ("Un total de 2,5 millions d'euros.", "5 millions d'euros", False),
    ("Un total de 12 500 euros versés.", "500 euros versés", False),
    ("Il fait -5 degrés ce matin.", "5 degrés ce matin", False),
    ("Le taux passe à 3,75 %.", "le taux passe à 3", False),
    ("Une surcharge de paiement due.", "charge de paiement due", False),
])
def test_extrait_ne_coupe_ni_mot_ni_nombre(texte, extrait, attendu):
    assert gf.contient_extrait(texte, extrait) is attendu


def test_entrees_invalides(chaine):
    with pytest.raises(ValueError, match="fuseau"):
        Document.sceller("x", "texte", "2024-03-01T10:00:00")
    with pytest.raises(ValueError, match="SHA-256"):
        Citation(PASSAGE, "abc")
    with pytest.raises(ValueError, match="déjà présent"):
        chaine.ajouter_document(doc("loi"))
    with pytest.raises(KeyError, match="inconnu"):
        chaine.relier("loi", "fantome")
    with pytest.raises(ValueError, match="score"):
        chaine.relier("loi", "note", score=float("nan"))


# --- Certificat --------------------------------------------------------------------------------------------------------------------

def test_certificat_json_auditable(chaine, tmp_path):
    texte = chaine.exporter_certificat(tmp_path / "certificat.json").read_text(encoding="utf-8")
    donnees = json.loads(texte)
    assert donnees == chaine.certificat()
    assert donnees["bilan"] == {gf.FILIATION_PROUVEE: 3, gf.ORIGINE_PLAUSIBLE: 0, gf.REJETE: 0, gf.FAIT_ETABLI: 1, gf.HYPOTHESE: 0}
    assert donnees["politique"]["promotion_origine_plausible"] is False
    contenu = chaine.documents["loi"].contenu.encode()
    assert donnees["documents"][0]["sha256_contenu"] == hashlib.sha256(contenu).hexdigest()
    # Le sceau se recalcule sans le module.
    sceau = donnees.pop("empreinte_certificat")
    brut = json.dumps(donnees, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(brut).hexdigest() == sceau
    assert gf.verifier_certificat(texte, chaine) == {"sceau_valide": True, "rejeu_concordant": True}


def test_certificat_falsifie_detecte(chaine):
    faux = copy.deepcopy(chaine.certificat())
    faux["affirmations"][0]["texte"] = "Le paiement est dû sous soixante jours"
    assert gf.verifier_certificat(faux) == {"sceau_valide": False, "rejeu_concordant": None}
    del faux["empreinte_certificat"]
    faux["empreinte_certificat"] = gf._sha256(gf._canonique(faux))       # rescellé : seul le rejeu le trahit
    assert gf.verifier_certificat(faux, chaine) == {"sceau_valide": True, "rejeu_concordant": False}


def test_ajout_apres_analyse_invalide_le_resultat(chaine):
    avant = chaine.certificat()["empreinte_certificat"]
    assert chaine.certificat()["empreinte_certificat"] == avant
    chaine.ajouter_document(doc("nouveau", 40))
    assert chaine.certificat()["empreinte_certificat"] != avant


# --- Tirage au hasard contre un oracle indépendant ---------------------------------------------------------------------------------

@pytest.mark.parametrize("graine", range(25))
def test_graphes_aleatoires_contre_oracle(graine):
    alea = random.Random(graine)
    noms = [f"d{i}" for i in range(7)]
    jours = {nom: alea.randrange(4) for nom in noms}
    primaires = set(alea.sample(noms, 2))
    paires = [(s, c) for s in noms for c in noms if s != c and alea.random() < 0.25]
    cites = {paire for paire in paires if alea.random() < 0.7}
    alteres = set(alea.sample(noms, alea.randrange(2)))
    documents = [doc(nom, jours[nom], nom in primaires, [s for s, c in cites if c == nom]) for nom in noms]
    g = graphe(*(dataclasses.replace(d, contenu=d.contenu + " Retouche.") if d.identifiant in alteres else d for d in documents))
    for source, cible in paires:
        if (source, cible) in cites:
            citer(g, source, cible)
        else:
            g.relier(source, cible)
    for nom in noms:
        g.affirmer(nom, PASSAGE, [nom])

    bonnes = {(s, c) for s, c in cites if jours[s] <= jours[c] and not {s, c} & alteres}
    fermeture = set(bonnes)
    for pivot in noms:
        fermeture |= {(s, c) for s in noms for c in noms if (s, pivot) in fermeture and (pivot, c) in fermeture}
    bonnes = {(s, c) for s, c in bonnes if (c, s) not in fermeture}
    etablis = primaires - alteres
    for _ in noms:
        etablis |= {c for s, c in bonnes if s in etablis}

    liens, affirmations = g.analyser()
    assert {(v.lien.source, v.lien.cible) for v in liens if v.statut == gf.FILIATION_PROUVEE} == bonnes
    assert {v.affirmation.identifiant for v in affirmations if v.statut == gf.FAIT_ETABLI} == etablis
    for v in affirmations:
        assert all(saut in bonnes for saut in zip(v.chaine, v.chaine[1:], strict=False))
