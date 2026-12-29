"""Cache de préfixes et compression du contexte (étape 111) : marqueurs, économies au centime près, zéro fait perdu."""

from __future__ import annotations

import json
import random
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pytest

from src import cache_prefixe_souverain as cps
from src.cache_prefixe_souverain import (
    CachePrefixeLocalLRU,
    CompresseurContexteSouverain,
    Document,
    ModeleTTFT,
    SegmentateurPrefixeCache,
)

INSTRUCTIONS = "Tu es un analyste. Réponds uniquement à partir des documents, avec leurs références. " * 30
OUTILS = [
    {"name": "lire_bail", "description": "Lit un bail.", "input_schema": {
        "type": "object", "properties": {"raison": {"type": "string"}, "bail": {"type": "string"}}, "required": ["bail"]}},
    {"name": "calculer", "description": "Calcule.", "input_schema": {"type": "object", "properties": {}}},
]
CORPUS = [Document(f"doc-{i:02d}", f"Article {i}. Le loyer du lot {i} est de {1000 + i} €. " * 40) for i in range(4)]
PHRASE = "Le loyer annuel est fixé à 12 500,75 € hors taxes, payable le 01/03/2026 selon l'article L. 145-34 du Code."


class Horloge:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def segmenter(question="Quel est le loyer ?", documents=CORPUS, instructions=INSTRUCTIONS, outils=OUTILS, **options):
    return SegmentateurPrefixeCache(**options).segmenter(
        question, instructions=instructions, outils=outils, documents=documents)


def marqueurs(objet):
    """Tous les cache_control d'une requête, où qu'ils soient."""
    if isinstance(objet, dict):
        ici = [objet["cache_control"]] if "cache_control" in objet else []
        return ici + [m for v in objet.values() for m in marqueurs(v)]
    return [m for v in objet for m in marqueurs(v)] if isinstance(objet, list) else []


# ------------------------------------------------------------------ segmentation


def test_un_marqueur_a_la_fin_de_chaque_niveau_stable():
    requete = segmenter().vers_requete()
    contenu = requete["messages"][0]["content"]
    for niveau in (requete["tools"], requete["system"], contenu[:-1]):
        assert ["cache_control" in bloc for bloc in niveau] == [False] * (len(niveau) - 1) + [True]
    assert marqueurs(requete) == [{"type": "ephemeral"}] * 3
    assert len(marqueurs(requete)) <= cps.MAX_POINTS_CONTROLE


def test_la_question_est_en_dernier_sans_marqueur_et_hors_empreinte():
    a, b = segmenter("Quel est le loyer ?"), segmenter("Qui est le bailleur ?")
    assert a.vers_requete()["messages"][0]["content"][-1] == {"type": "text", "text": "Quel est le loyer ?"}
    assert a.blocs == b.blocs
    assert "Quel est le loyer ?" not in json.dumps([dict(bloc.contenu) for bloc in a.blocs], ensure_ascii=False)


def test_requete_identique_octet_par_octet_quel_que_soit_l_ordre_d_arrivee():
    reference = json.dumps(segmenter().vers_requete())
    for graine in range(5):
        alea = random.Random(graine)
        outils = [dict(alea.sample(list(o.items()), len(o))) for o in alea.sample(OUTILS, len(OUTILS))]
        assert json.dumps(segmenter(documents=alea.sample(CORPUS, len(CORPUS)), outils=outils).vers_requete()) == reference


def test_l_ordre_des_parametres_d_un_outil_est_respecte():
    outil = next(o for o in segmenter().vers_requete()["tools"] if o["name"] == "lire_bail")
    assert list(outil["input_schema"]["properties"]) == ["raison", "bail"]


def test_le_texte_hache_est_le_texte_envoye():
    windows = segmenter(instructions="Règle un.  \r\nRe\u0301gle deux.\r\n")
    unix = segmenter(instructions="Règle un.\nRégle deux.")
    assert windows.empreinte_prefixe == unix.empreinte_prefixe
    assert windows.vers_requete() == unix.vers_requete()


def test_une_modification_n_invalide_que_la_suite():
    base, autre = segmenter(), segmenter(documents=[*CORPUS[:-1], Document("doc-03", "Texte changé.")])
    identiques = [x.empreinte == y.empreinte for x, y in zip(base.points_controle, autre.points_controle, strict=True)]
    assert identiques == [True, True, False]
    sans_citations = segmenter(citations=False)
    identiques = [x.empreinte == y.empreinte for x, y in zip(base.points_controle, sans_citations.points_controle, strict=True)]
    assert identiques == [True, False, False]
    assert segmenter(modele="claude-sonnet-5-6").points_controle[0].empreinte != base.points_controle[0].empreinte


def test_niveaux_absents_blocs_vides_et_marqueurs_etrangers():
    seule = segmenter(instructions="  ", outils=[], documents=[Document("vide", " \n")]).vers_requete()
    assert "tools" not in seule and "system" not in seule and marqueurs(seule) == []
    deja = [{**o, "cache_control": {"type": "ephemeral"}} for o in OUTILS]
    assert len(marqueurs(segmenter(outils=deja).vers_requete())) == 3
    assert "cache_control" in deja[0]  # l'entrée de l'appelant n'est pas modifiée


def test_un_outil_differe_ne_porte_jamais_le_marqueur():
    outils = [*OUTILS, {"name": "archive", "description": "x" * 4000, "input_schema": {"type": "object"}, "defer_loading": True}]
    segmentation = segmenter(outils=outils)
    rendus = segmentation.vers_requete()["tools"]
    assert [("cache_control" in o, o.get("defer_loading", False)) for o in rendus] == [
        (False, False), (True, False), (False, True)]
    assert segmentation.tokens_prefixe == segmenter().tokens_prefixe


def test_duree_d_une_heure_et_entrees_refusees():
    assert marqueurs(segmenter(ttl="1h").vers_requete())[0] == {"type": "ephemeral", "ttl": "1h"}
    for options in ({"ttl": "2h"}, {"modele": "modele-inconnu"}):
        with pytest.raises(ValueError):
            SegmentateurPrefixeCache(**options)
    with pytest.raises(ValueError, match="question"):
        segmenter("  ")


def test_une_valeur_volatile_dans_les_instructions_est_signalee():
    assert segmenter().alertes == ()
    alertes = segmenter(instructions=INSTRUCTIONS + "Il est 2026-12-29T10:42.").alertes
    assert len(alertes) == 1 and "2026-12-29T10:42" in alertes[0]


# ------------------------------------------------------------------ cache et FinOps


def test_cent_pour_cent_de_succes_sur_un_corpus_partage():
    cache = CachePrefixeLocalLRU()
    assert cache.consulter(segmenter("Préchauffage")).etat == "echec"
    cache.remettre_compteurs()
    resultats = [cache.consulter(segmenter(f"Question numéro {i} ?")) for i in range(50)]
    assert {r.etat for r in resultats} == {"succes"} and all(r.tokens_ecrits == 0 for r in resultats)
    assert cache.statistiques.hit_rate == 1.0
    assert cache.statistiques.tokens_lus == 50 * segmenter().tokens_prefixe


@pytest.mark.parametrize(("ttl", "ecriture"), [("5m", "5"), ("1h", "8")])
def test_economies_exactes(ttl, ecriture):
    """Prix d'Opus 5.6 : entrée 4 $, lecture 0,20 $. Un caractère compte ici pour un token."""
    cache = CachePrefixeLocalLRU()
    segmentation = segmenter("q" * 100, instructions="s" * 10_000, outils=[], documents=[], ttl=ttl, compteur=len)
    froid, chaud = cache.consulter(segmentation), cache.consulter(segmentation)
    million = Decimal(1_000_000)
    assert (froid.tokens_lus, froid.tokens_ecrits, froid.tokens_frais) == (0, 10_000, 100)
    assert (chaud.tokens_lus, chaud.tokens_ecrits, chaud.tokens_frais) == (10_000, 0, 100)
    assert froid.cout == (10_000 * Decimal(ecriture) + 100 * 4) / million
    assert chaud.cout == (10_000 * Decimal("0.20") + 100 * 4) / million == Decimal("0.0024")
    assert froid.cout_sans_cache == chaud.cout_sans_cache == Decimal("0.0404")
    assert froid.economie < 0 < chaud.economie == Decimal("0.038")
    stats = cache.statistiques
    assert stats.economie == froid.economie + chaud.economie
    assert (stats.requetes, stats.succes, stats.echecs, stats.hit_rate) == (2, 1, 1, 0.5)
    assert stats.hit_rate_tokens == 10_000 / 20_200


def test_tarifs_coherents_avec_les_multiplicateurs_publies():
    lecture = {"claude-fable-5-2": "0.025", "claude-opus-5-6": "0.05", "claude-sonnet-5-6": "0.05"}
    grilles = [*cps.TARIFS.items(), *((modele, tarif) for modele, (_, tarif) in cps.PALIERS.items())]
    for modele, tarif in grilles:
        assert tarif.ecriture_5m == tarif.entree * Decimal("1.25") and tarif.ecriture_1h == tarif.entree * 2
        assert tarif.lecture == tarif.entree * Decimal(lecture.get(modele, "0.1"))
    assert cps.tarif_pour("claude-haiku-5-5", 100_000).entree == Decimal("0.10")
    assert cps.tarif_pour("claude-haiku-5-5", 100_001).entree == Decimal("0.50")


def test_cout_reel_depuis_le_champ_usage():
    usage = {"input_tokens": 100, "cache_read_input_tokens": 10_000, "cache_creation_input_tokens": None, "output_tokens": 9}
    assert cps.cout_usage("claude-opus-5-6", usage) == (Decimal("0.0024"), Decimal("0.0404"))


def test_un_prefixe_sous_le_minimum_n_est_jamais_annonce_en_cache():
    cache = CachePrefixeLocalLRU()
    court = segmenter(instructions="s" * 511, outils=[], documents=[], compteur=len)
    assert [cache.consulter(court).etat for _ in range(2)] == ["non_cachable"] * 2
    assert len(cache) == 0 and cache.statistiques.economie == 0
    juste = segmenter(instructions="s" * 512, outils=[], documents=[], compteur=len)
    assert [cache.consulter(juste).etat for _ in range(2)] == ["echec", "succes"]


def test_succes_partiel_quand_seul_le_corpus_change():
    cache = CachePrefixeLocalLRU()
    cache.consulter(segmenter())
    autre = segmenter(documents=[Document("nouveau", "Autre corpus. " * 200)])
    resultat = cache.consulter(autre)
    assert resultat.etat == "partiel"
    assert resultat.tokens_lus == autre.points_controle[1].tokens_cumules
    assert resultat.tokens_lus + resultat.tokens_ecrits == autre.tokens_prefixe


@pytest.mark.parametrize(("ajouts", "etat"), [(19, "partiel"), (20, "echec")])
def test_fenetre_de_recul_de_vingt_blocs(ajouts, etat):
    """Un corpus qui s'allonge relit l'ancien préfixe s'il est dans les 20 positions, marqueur compris."""
    longs = [Document(f"d{i:03d}", f"Passage {i}. " * 60) for i in range(40)]
    cache = CachePrefixeLocalLRU()
    cache.consulter(segmenter(documents=longs[:10], instructions="", outils=[]))
    assert cache.consulter(segmenter(documents=longs[:10 + ajouts], instructions="", outils=[])).etat == etat


def test_expiration_et_prolongation_a_chaque_relecture():
    horloge = Horloge()
    cache = CachePrefixeLocalLRU(horloge=horloge)
    etats = []
    for instant in (0, 299, 598, 898):  # le dernier arrive 300 s après la relecture précédente
        horloge.t = instant
        etats.append(cache.consulter(segmenter()).etat)
    assert etats == ["echec", "succes", "succes", "echec"]


def test_ttft_simule():
    cache = CachePrefixeLocalLRU(ttft=ModeleTTFT(fixe_s=0.5, debit_froid=1_000, debit_cache=100_000))
    segmentation = segmenter("q" * 100, instructions="s" * 10_000, outils=[], documents=[], compteur=len)
    froid, chaud = cache.consulter(segmentation), cache.consulter(segmentation)
    assert froid.ttft_s == pytest.approx(10.6) and froid.acceleration_ttft == 1.0
    assert chaud.ttft_s == pytest.approx(0.7) and chaud.acceleration_ttft == pytest.approx(10.6 / 0.7)
    with pytest.raises(ValueError):
        ModeleTTFT(debit_froid=0)


# ------------------------------------------------------------------ éviction et mémoire


def _isolee(i):
    return segmenter(instructions=f"Client {i}. " + "s" * 3000, outils=[], documents=[])


def test_eviction_du_moins_recemment_utilise():
    cache = CachePrefixeLocalLRU(capacite=2)
    a, b, c = (_isolee(i) for i in range(3))
    for segmentation in (a, b, a, c):  # a est relu : c'est b qui part
        cache.consulter(segmentation)
    assert [s.empreinte_prefixe in cache for s in (a, b, c)] == [True, False, True]
    assert (len(cache), cache.evictions) == (2, 1)
    with pytest.raises(ValueError):
        CachePrefixeLocalLRU(capacite=0)


def test_memoire_bornee_sur_des_milliers_de_prefixes():
    cache = CachePrefixeLocalLRU(capacite=32)
    for i in range(200):
        cache.consulter(_isolee(i))
    tracemalloc.start()
    try:
        reference = tracemalloc.get_traced_memory()[0]
        for i in range(200, 3200):
            cache.consulter(_isolee(i))
            assert len(cache) <= 32
        croissance = tracemalloc.get_traced_memory()[0] - reference
    finally:
        tracemalloc.stop()
    assert cache.evictions == 3200 - 32
    assert croissance < 64 * 1024  # les 3 000 textes pèsent environ 9 Mo


def test_compteurs_justes_sous_quatre_fils():
    cache = CachePrefixeLocalLRU(capacite=8)
    segmentations = [_isolee(i % 12) for i in range(400)]
    with ThreadPoolExecutor(4) as fils:
        resultats = list(fils.map(cache.consulter, segmentations))
    stats = cache.statistiques
    assert stats.requetes == 400 == stats.succes + stats.echecs and len(cache) == 8
    assert stats.cout == sum(r.cout for r in resultats)


# ------------------------------------------------------------------ compression


def test_redite_remplacee_par_un_renvoi_restituable():
    chunks = [Document("A", f"Contrat Alpha. {PHRASE} Fin du contrat Alpha."),
              Document("B", f"Contrat Beta. {PHRASE} Dépôt de garantie : 3 000 €.")]
    resultat = CompresseurContexteSouverain().compresser(chunks)
    a, b = resultat.documents
    assert a.texte == chunks[0].texte
    assert b.texte.startswith("Contrat Beta. [idem A : Le loyer annuel … du Code.] ") and b.texte.endswith("3 000 €.")
    assert [resultat.restituer(i) for i in (0, 1)] == [c.texte for c in chunks]
    assert resultat.tokens_apres < resultat.tokens_avant


def test_un_renvoi_ne_designe_qu_un_seul_passage():
    """Deux phrases de A ont le même début et la même fin : seul le montant, placé dans l'extrait, les distingue."""
    modele = "Le loyer dû par le preneur est de {} € hors taxes et hors charges, payable à terme échu par virement bancaire."
    tardif = "Le loyer dû par le preneur au titre du bail commercial signé entre les parties ce jour est de {} € par an."
    compresseur = CompresseurContexteSouverain()
    resultat = compresseur.compresser([Document("A", f"{modele.format(100)} {modele.format(900)}"), Document("B", modele.format(900))])
    assert resultat.renvois == () or "900" in resultat.renvois[0].marque
    resultat = compresseur.compresser([Document("A", f"{tardif.format(100)} {tardif.format(900)}"), Document("B", tardif.format(900))])
    assert resultat.renvois == () and "900" in resultat.documents[1].texte


def test_une_phrase_courte_identique_reste_dans_chaque_contrat():
    chunks = [Document("X", "Contrat X. Le montant est de 100 €."), Document("Y", "Contrat Y. Le montant est de 100 €.")]
    resultat = CompresseurContexteSouverain().compresser(chunks)
    assert [d.texte for d in resultat.documents] == [c.texte for c in chunks] and resultat.renvois == ()


def test_copie_integrale_retiree_sauf_si_ses_metadonnees_different():
    resultat = CompresseurContexteSouverain().compresser([
        Document("A", PHRASE, {"page": 3, "score": 0.91}), Document("B", PHRASE, {"page": 3, "score": 0.88}),
        Document("C", PHRASE, {"page": 7})])
    assert [(d.identifiant, d.aussi_dans, dict(d.metadonnees)) for d in resultat.documents] == [
        ("A", ("B",), {"page": 3}), ("C", (), {"page": 7})]
    contextes = [b["context"] for b in segmenter(documents=resultat.documents).vers_requete()["messages"][0]["content"][:-1]]
    assert json.loads(contextes[0]) == {"page": 3, "aussi_dans": ["B"]}


def test_metadonnees_superflues_retirees_valeurs_nulles_utiles_gardees():
    meta = {"Score": 0.9, "embedding": [0.1] * 50, "auteur": "", "tags": [], "note": None, "date": "2026-03-01",
            "page": 0, "signe": False}
    resultat = CompresseurContexteSouverain().compresser([Document("A", PHRASE, meta)])
    assert resultat.documents[0].metadonnees == {"date": "2026-03-01", "page": 0, "signe": False}
    assert set(resultat.metadonnees_retirees) == {"Score", "embedding", "auteur", "tags", "note"}


@pytest.mark.parametrize(("brut", "attendu"), [
    ("Le   loyer  est\u200b dû.   \r\n\r\n\r\n\r\nFin.", "Le loyer est dû.\n\nFin."),
    ("2025  1 250  300", "2025  1 250  300"),                       # colonnes de nombres
    ("Il dit  « deux  espaces »  ici.", "Il dit « deux  espaces » ici."),  # citation littérale
    ("def f():\n    return  1", "def f():\n    return 1"),           # indentation
    ("```\na  =  1\n\n\n\nb\n```", "```\na  =  1\n\n\n\nb\n```"),     # bloc de code
    ("12\u202f500\u00a0€", "12\u202f500\u00a0€"),                     # espaces insécables
])
def test_compactage_des_blancs(brut, attendu):
    assert cps.compacter(brut) == attendu == cps.compacter(attendu)


def test_une_citation_n_est_jamais_coupee_par_un_renvoi():
    citation = f"« Avant. {PHRASE} Après. »"
    resultat = CompresseurContexteSouverain().compresser([Document("A", PHRASE), Document("B", f"Il écrit : {citation}")])
    assert citation in resultat.documents[1].texte


def test_aucun_identifiant_perdu_sur_des_corpus_tires_au_hasard():
    alea = random.Random(111)
    reductions = 0
    for _ in range(150):
        phrases = [f"Au {alea.randint(1, 28):02d}/{alea.randint(1, 12):02d}/2026, la facture n° F-{alea.randint(1, 9999)} de "
                   f"{alea.randint(1, 999)} {alea.randint(100, 999)},{alea.randint(10, 99)} € cite « l'article  {n} » du bail "
                   f"et engage solidairement les deux parties signataires jusqu'au terme prévu au contrat.{alea.choice(['', '  ', chr(9)])}" for n in range(8)]
        chunks = [Document(f"c{i}", alea.choice([" ", "\n", "\n\n\n"]).join(alea.choices(phrases, k=alea.randint(1, 6))))
                  for i in range(5)]
        resultat = CompresseurContexteSouverain().compresser(chunks)
        avant = set().union(*(cps.identifiants_critiques(c.texte) for c in chunks))
        apres = set().union(*(cps.identifiants_critiques(d.texte) for d in resultat.documents))
        assert avant <= apres
        sorties = {nom: resultat.restituer(i) for i, d in enumerate(resultat.documents)
                   for nom in (d.identifiant, *d.aussi_dans)}
        assert sorties == {c.identifiant: cps.compacter(c.texte) for c in chunks}
        reductions += bool(resultat.renvois)
    assert reductions > 100  # le tirage exerce bien la déduplication


def test_une_perte_est_refusee():
    compresseur = CompresseurContexteSouverain()
    originaux = [Document("A", PHRASE)]
    resultat = compresseur.compresser(originaux)
    faux = cps.replace(resultat, documents=(Document("A", PHRASE.replace("12 500,75", "12 500,57")),))
    with pytest.raises(cps.ErreurIntegrite):
        compresseur._verifier(originaux, faux)


def test_chaine_complete_le_meme_corpus_melange_reste_en_cache():
    chunks = [Document(f"c{i}", f"Lot {i}. {PHRASE} " * 6 + f"Référence {i}.", {"score": i / 10}) for i in range(6)]
    cache = CachePrefixeLocalLRU()
    for tour in range(10):
        alea = random.Random(tour)
        melange = [cps.replace(c, metadonnees={"score": alea.random()}) for c in alea.sample(chunks, len(chunks))]
        documents = CompresseurContexteSouverain().compresser(melange).documents
        cache.consulter(segmenter(f"Question {tour} ?", documents=documents))
    stats = cache.statistiques
    assert (stats.echecs, stats.succes, stats.hit_rate) == (1, 9, 0.9)
    assert stats.reduction_cout > 0.7
