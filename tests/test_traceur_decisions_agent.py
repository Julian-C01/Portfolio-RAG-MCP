"""Traceur causal de décisions (v1.71, étape 82) : spans, contexte W3C, hygiène, analyse, preuve Z3, exports, outil
MCP.

Les secrets d'exemple sont assemblés par concaténation : le pré-commit refuse une clé écrite d'un bloc."""

import asyncio
import base64
import contextlib
import contextvars
import hashlib
import json
import random
import re
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from src import traceur_decisions_agent as tda

RACINE = Path(__file__).resolve().parents[1]
CLE = "sk-" + "ant-api03-Ab12cd34Ef56gh78"
JETON = "Bearer " + "abcdef0123456789abcdef"
JWT = "eyJhbGciOiJI" + ".eyJzdWIiOiIx" + ".SflKxwRJSMeKKF2QT4"
MDP = "Azerty-" + "2026!"
TRACE = "ab" * 16


def sid(numero: int) -> str:
    return f"{numero:016x}"


def fabriquer(*lignes, **trace) -> tda.Trace:
    """(numéro, parent, début, fin, champs) : une trace écrite à la main, totaux justes sauf mention contraire."""
    spans = [
        {
            "trace_id": TRACE,
            "span_id": sid(numero),
            "parent_span_id": sid(parent) if parent else None,
            "nom": f"n{numero}",
            "debut_ns": debut * 1_000,
            "fin_ns": fin * 1_000,
            **(reste[0] if reste else {}),
        }
        for numero, parent, debut, fin, *reste in lignes
    ]
    return tda.Trace.lire({"spans": spans, **trace})


def chaine(**trace) -> tda.Trace:
    """Trois spans emboîtés, vingt tokens."""
    return fabriquer(
        (1, None, 0, 100, {"tokens_entree": 5}),
        (2, 1, 10, 90, {"tokens_sortie": 7}),
        (3, 2, 20, 80, {"tokens_entree": 8, "picoeuros": 3}),
        **trace,
    )


def modifier(trace: tda.Trace, rang: int, **champs) -> tda.Trace:
    spans = tuple(replace(span, **champs) if i == rang else span for i, span in enumerate(trace.spans))
    return replace(trace, spans=spans)


def motifs(trace: tda.Trace) -> dict:
    preuve = tda.verifier_integrite_trace_z3(trace)
    assert preuve.valide == (not preuve.contre_exemples)
    return {cas["motif"]: preuve.fautifs(cas["motif"]) for cas in preuve.contre_exemples}


def arbre_au_hasard(rng: random.Random, nombre: int) -> tda.Trace:
    lignes = [(1, None, 0, 10_000, {"tokens_entree": rng.randrange(50)})]
    for numero in range(2, nombre + 1):
        parent, _, debut, fin, _ = rng.choice(lignes)
        debut = rng.randint(debut, fin)
        comptes = {"tokens_sortie": rng.randrange(50), "picoeuros": rng.randrange(99)}
        lignes.append((numero, parent, debut, rng.randint(debut, fin), comptes))
    return fabriquer(*lignes)


# ------------------------------------------------------------------------------------------------------------- spans
def test_spans_imbriques_et_pile():
    traceur = tda.TraceurDecisions("svc")
    assert tda.span_courant() is None
    with traceur.span("mission", "MISSION", {"tour": 1}) as mission:
        with traceur.span("plan", "PLANIFICATEUR") as plan:
            assert tda.span_courant() is plan and plan.parent_span_id == mission.contexte.span_id
            with traceur.span("route") as route:
                assert route.contexte.trace_id == mission.contexte.trace_id
        with traceur.span("debat") as debat:
            assert tda.span_courant() is debat and debat.parent_span_id == mission.contexte.span_id
        assert tda.span_courant() is mission
    assert tda.span_courant() is None
    trace = traceur.trace()
    assert [(span.nom, niveau) for span, niveau in trace.parcours] == [
        ("mission", 0),
        ("plan", 1),
        ("route", 2),
        ("debat", 1),
    ]
    assert trace.spans[0].attributs == {"tour": 1} and all(
        re.fullmatch("[0-9a-f]{16}", s.span_id) for s in trace.spans
    )
    assert re.fullmatch("[0-9a-f]{32}", trace.trace_id) and tda.verifier_integrite_trace_z3(trace).valide


def test_fils_isoles_et_reprise_par_en_tete():
    traceur, erreurs = tda.TraceurDecisions(), []

    def travailler(parent):
        try:
            with traceur.span("fil", parent=parent) as span:
                for _ in range(20):
                    with traceur.span("pas") as pas:
                        pas.consommer(tokens_entree=1)
                assert tda.span_courant() is span
        except Exception as exc:  # noqa: BLE001 - un fil ne remonte pas son erreur tout seul
            erreurs.append(exc)

    with traceur.span("racine") as racine:
        fils = [threading.Thread(target=travailler, args=(racine.traceparent,)) for _ in range(8)]
        isole = threading.Thread(target=travailler, args=(None,))
        for fil in (*fils, isole):
            fil.start()
        for fil in (*fils, isole):
            fil.join()
        assert tda.span_courant() is racine
    assert not erreurs and len(traceur.traces()) == 2
    trace = traceur.trace(racine.contexte.trace_id)
    assert len(trace.spans) == 1 + 8 * 21 and trace.racine().tokens_agreges == 160
    assert not any(span.distant for span in trace.spans) and tda.verifier_integrite_trace_z3(trace).valide


def test_taches_asyncio_gardent_leur_parent():
    traceur = tda.TraceurDecisions()

    async def tache(numero: int):
        with traceur.span(f"tache-{numero}") as span:
            await asyncio.sleep(0.001 * (3 - numero))
            with traceur.span(f"fille-{numero}") as fille:
                await asyncio.sleep(0)
                assert fille.parent_span_id == span.contexte.span_id

    async def mission():
        with traceur.span("mission"):
            await asyncio.gather(*map(tache, range(3)))

    asyncio.run(mission())
    trace = traceur.trace()
    parents = {span.nom: trace.par_id[span.parent_span_id].nom for span in trace.spans if span.parent_span_id}
    assert parents == {f"tache-{i}": "mission" for i in range(3)} | {f"fille-{i}": f"tache-{i}" for i in range(3)}
    assert tda.verifier_integrite_trace_z3(trace).valide


def test_exceptions_inscrites_et_rendues_intactes():
    class RefusMaison(Exception):
        pass

    traceur = tda.TraceurDecisions(blocages=(RefusMaison,))
    cas = (
        (ValueError("cle " + CLE), tda.ERREUR),
        (tda.BlocageZ3("non"), tda.BLOQUE_Z3),
        (RefusMaison(), tda.BLOQUE_Z3),
    )
    for erreur, statut in cas:
        with pytest.raises(type(erreur)) as levee, traceur.span("echec"):
            raise erreur
        span = traceur.trace().spans[0]
        assert levee.value is erreur and span.statut == statut and span.message.startswith(type(erreur).__name__)
        (fait,) = span.evenements
        assert fait["nom"] == "exception" and fait["instant_ns"] == span.fin_ns and CLE not in str(span.vers_dict())
        assert tda.verifier_integrite_trace_z3(traceur.trace()).valide
    with traceur.span("refus poli") as span:
        span.bloquer("budget " + CLE)
    assert traceur.trace().spans[0].statut == tda.BLOQUE_Z3 and CLE not in traceur.trace().spans[0].message
    assert tda.span_courant() is None


def test_enfant_clos_apres_son_parent():
    traceur = tda.TraceurDecisions()
    parent = traceur.span("parent").__enter__()
    enfant = traceur.span("enfant").__enter__()
    parent.__exit__(None, None, None)
    enfant.consommer(tokens_entree=3)
    contextvars.copy_context().run(enfant.__exit__, None, None, None)  # fermé dans un autre contexte : toléré
    tda._COURANT.set(None)
    un, deux = (span.contexte.span_id for span in (parent, enfant))
    assert motifs(traceur.trace()) == {
        "FIN_APRES_PARENT": [deux],
        "AGREGAT_TOKENS_FAUX": [un],
        "TOTAL_TOKENS_INCOMPLET": [un],
    }


def test_usages_refuses_et_utilitaires():
    traceur = tda.TraceurDecisions()
    with pytest.raises(tda.ErreurTraceur):
        traceur.trace()
    with traceur.span("a") as span:
        with pytest.raises(tda.ErreurTraceur, match="ouverts"):
            traceur.trace()
        for mauvais in (-1, 1.5, True, 2**63):
            with pytest.raises(tda.ErreurTraceur):
                span.consommer(picoeuros=mauvais)
        for preuve, verdict in (("abc", tda.PROUVE), ("0" * 64, tda.PROUVE), ({}, tda.PROUVE), ({"a": 1}, "OUI")):
            with pytest.raises(tda.ErreurTraceur):
                span.garde_fou("g", preuve, verdict)
    for geste in (lambda: span.attribuer(a=1), lambda: span.evenement("e"), span.__enter__, lambda: span.traceparent):
        with pytest.raises(tda.ErreurTraceur):
            geste()
    for arguments in (("",), (3,), ("a", None), ("a", "B", [1])):
        with pytest.raises(tda.ErreurTraceur):
            traceur.span(*arguments)
    for reglage in ({"plafond_tokens": -1}, {"plafond_picoeuros": 1.5}, {"max_spans": 0}):
        with pytest.raises(tda.ErreurTraceur):
            tda.TraceurDecisions(**reglage)
    with pytest.raises(tda.ErreurTraceur):
        tda._exiger(False, "non")
    with pytest.raises(tda.ErreurTraceur):
        tda._canonique({"x": float("nan")})
    assert tda._canonique({"b": 1, "a": "é"}) == '{"a":"é","b":1}'
    assert tda._sha256("a") == hashlib.sha256(b"a").hexdigest() and tda._z(-3) == "(- 3)"
    assert (tda._ms(1_234_567), tda._nombre(12_345), tda._euros(0)) == ("1,235 ms", "12 345", "0 €")
    assert abs(tda._maintenant_ns() - time.time_ns()) < 10**9


# --------------------------------------------------------------------------------------------------- contexte W3C
def test_traceparent_aller_retour():
    en_tete = f"00-{TRACE}-{'cd' * 8}-01"
    contexte = tda.ContexteW3C.lire(f" {en_tete}\t")
    assert contexte == tda.ContexteW3C(TRACE, "cd" * 8, 1) and contexte.traceparent == en_tete
    assert tda.ContexteW3C.lire(f"cc-{TRACE}-{'cd' * 8}-00-suite") == tda.ContexteW3C(TRACE, "cd" * 8, 0)
    enfant = tda.ContexteW3C.neuf(tda.ContexteW3C(TRACE, "cd" * 8, 0xFE))
    assert enfant.trace_id == TRACE and enfant.span_id != "cd" * 8 and enfant.traceparent.endswith("-03")
    traceur = tda.TraceurDecisions()
    with traceur.span("aval", parent=en_tete) as span:
        assert span.traceparent == f"00-{TRACE}-{span.contexte.span_id}-01"
    recu = traceur.trace(TRACE).spans[0]
    assert recu.parent_span_id == "cd" * 8 and recu.distant


def test_traceparent_invalide_ouvre_une_trace_neuve():
    bon = f"00-{TRACE}-{'cd' * 8}-01"
    mauvais = [
        "",
        bon.upper(),
        bon + "-suite",
        bon + "\n",
        "ff" + bon[2:],
        bon.replace(TRACE, "0" * 32),
        bon.replace("cd" * 8, "0" * 16),
        bon[:-1],
        bon.replace("-", "_"),
        bon.replace("a", "g"),
        "x" * 9_999,
    ]
    traceur = tda.TraceurDecisions()
    for en_tete in mauvais:
        with pytest.raises(tda.ErreurTraceur, match="traceparent"):
            tda.ContexteW3C.lire(en_tete)
        with traceur.span("racine", parent=en_tete):
            pass
        span = traceur.trace().spans[0]
        assert span.parent_span_id is None and span.trace_id != TRACE and not span.distant
        assert [fait["nom"] for fait in span.evenements] == ["traceparent_refuse"]


def test_chaine_distribuee_reunie():
    amont, aval = tda.TraceurDecisions("amont", plafond_tokens=100), tda.TraceurDecisions("aval", plafond_tokens=1)
    with amont.span("mission"), amont.span("route") as route:
        route.consommer(tokens_entree=10)
        with aval.span("tribunal", parent=route.traceparent) as tribunal:
            tribunal.consommer(tokens_sortie=30, picoeuros=7)
            with aval.span("preuve") as preuve:
                preuve.consommer(tokens_entree=2)
    seul = aval.trace()
    assert motifs(seul).keys() >= {"SPAN_ORPHELIN", "RACINE_ABSENTE"}
    entiere = tda.assembler(seul, amont.trace())
    assert [span.service for span in entiere.spans] == ["amont", "amont", "aval", "aval"]
    assert [span.tokens_agreges for span in entiere.spans] == [42, 42, 32, 2]
    assert entiere.racine().picoeuros_agreges == 7 and entiere.plafond_tokens == 100
    assert tda.verifier_integrite_trace_z3(entiere).valide
    with pytest.raises(tda.ErreurTraceur, match="deux fragments"):
        tda.assembler(seul, seul)
    with pytest.raises(tda.ErreurTraceur, match="même trace"):
        tda.assembler(seul, chaine())


# ----------------------------------------------------------------------------------------------------------- hygiène
def test_secrets_masques_partout():
    traceur = tda.TraceurDecisions("svc " + CLE)
    with traceur.span("nom " + CLE, "CAT " + CLE, {"a": f"voir {CLE}", CLE: 1, "liste": [{"b": JETON}, JWT]}) as span:
        span.evenement("fait " + CLE, {"en_tete": f"Authorization: {JETON}"})
        span.attribuer(
            url="https://moi:" + MDP + "@hote.fr/x", mail="jean.dupont@exemple.fr", dit="dbpassword=" + MDP
        )
        span.attribuer(
            carte="4539 1488 0343 6467",
            facture="4539 1488 0343 6468",
            sain="basic understanding, risk-assessment-of-the-long-plan",
        )
        span.garde_fou("garde " + CLE, {"certificat": 1})
    trace = traceur.trace()
    texte = json.dumps(trace.vers_dict(), ensure_ascii=False)
    for secret in ("Ab12cd34", "abcdef0123456789", "SflKxwRJ", MDP, "jean.dupont", "4539 1488 0343 6467"):
        assert secret not in texte, secret
    span = trace.spans[0]
    assert span.attributs["facture"].endswith("6468") and span.attributs["sain"].startswith(
        "basic understanding, risk-assessment-of"
    )
    assert span.assainis == 14 and tda.verifier_integrite_trace_z3(trace).valide


def test_noms_d_attributs_sensibles():
    for nom in (
        "password",
        "apiKey",
        "X-Api-Key",
        "clé_api",
        "db.mot_de_passe",
        "authToken",
        "Set-Cookie",
        "IBAN",
        "jeton",
    ):
        assert tda.assainir(123456, nom) == (tda.MASQUE, 1), nom
        assert tda.assainir({"a": [1]}, nom) == (tda.MASQUE, 1) and tda.assainir(tda.MASQUE, nom) == (tda.MASQUE, 0)
        assert tda.assainir(None, nom) == (None, 0) and tda.assainir(True, nom) == (True, 0)
    for nom in ("tokens_entree", "token_count", "cle", "secretaire", "passage", "authorize", "nirvana"):
        assert tda.assainir(5, nom) == (5, 0), nom


def test_secret_coupe_par_la_limite():
    for recul in range(0, 60, 3):
        for texte in ("mot " * 500, "x" * 1_990 + " "):
            propre, _ = tda.assainir_texte(texte[: 2_000 - recul] + CLE + " fin" * 50)
            assert (
                len(propre) <= tda.MAX_TEXTE
                and "ant-api" not in propre
                and tda.assainir_texte(propre) == (propre, False)
            )
    propre, masque = tda.assainir_texte("a " * 495 + CLE)
    assert masque and "ant-" not in propre
    assert len(tda.assainir_texte("z" * 5_000)[0]) <= tda.MAX_TEXTE
    long_jeton = "eyJ" + ".".join(["A1b2" * 45] * 3)  # masqués, les premiers font remonter le dernier, coupé en deux
    assert "A1b2" not in tda.assainir_texte(" ".join([long_jeton] * 6))[0]


def test_valeurs_hostiles():
    class Muet:
        def __str__(self):
            raise RuntimeError

    boucle = []
    boucle.append(boucle)
    touffu = []
    touffu += [touffu] * 60  # soixante branches à chaque niveau : sans budget, le parcours ne finit pas
    profond = {"a": {"b": {"c": {"d": {"e": {"f": {"g": CLE}}}}}}}
    traceur = tda.TraceurDecisions()
    with traceur.span("hostile") as span:
        span.attribuer(
            {"jean@ex.fr": 1, "paul@ex.fr": 2, 5: "entier"},
            boucle=boucle,
            touffu=touffu,
            profond=profond,
            large=[boucle] * 200,
            muet=Muet(),
            enorme=10**5_000,
            grand=2**70,
            nan=float("nan"),
            octets=CLE.encode(),
            dictionnaire={str(i): i for i in range(200)},
            ensemble={1},
        )
        span.evenement("fait", {"profond": profond, **{str(i): i for i in range(200)}})
    trace = traceur.trace()
    attributs = trace.spans[0].attributs
    assert "ant-api" not in json.dumps(trace.vers_dict(), allow_nan=False)
    assert attributs["profond"]["a"]["b"]["c"]["d"]["e"]["f"] == "[…]"
    assert attributs["muet"] == "[Muet]" and attributs["nan"] == "nan" and attributs["grand"] == str(2**70)
    assert len(attributs["large"]) == len(attributs["dictionnaire"]) == tda.MAX_ATTRIBUTS
    assert attributs["large"][-1] == "… 137 de plus" and attributs["octets"] == f"[{len(CLE)} octets]"
    assert len([nom for nom in attributs if nom.startswith("[EMAIL]")]) == 2
    assert tda.verifier_integrite_trace_z3(trace).valide


def test_nettoyage_stable_et_secrets_colles():
    rng = random.Random(82)
    secrets = [CLE, JETON, JWT, "password=" + MDP, "dbpassword=" + MDP, "x" + CLE, "https://u:" + MDP + "@h.fr"]
    neutres = [
        "rapport",
        " ",
        "\n",
        "é",
        "\u200b",
        "«",
        ",",
        "'",
        "2026-12-27",
        "x" * 90,
        " jean@exemple.fr ",
        "[EMAIL]",
    ]
    for _ in range(400):
        texte = "".join(rng.choice(rng.choice((secrets, neutres))) + rng.choice(("", " ", "-")) for _ in range(12))
        maximum = rng.choice((60, 128, 1_000))
        propre, masque = tda.assainir_texte(texte, maximum)
        assert tda.assainir_texte(propre) == (propre, False), texte
        assert not any(s in propre for s in ("Ab12cd34", "abcdef0123456789", "SflKxwRJ", MDP)), texte
        assert masque or maximum < 1_000 or not any(secret in texte for secret in secrets)


def test_limites_comptees_et_eviction():
    traceur = tda.TraceurDecisions(max_spans=3)
    with traceur.span("bavard") as span:
        for i in range(tda.MAX_ATTRIBUTS + 2):
            span.attribuer({f"a{i}": i})
        span.attribuer(a0="remplacé")
        for _ in range(tda.MAX_EVENEMENTS + 3):
            span.evenement("e")
    bavard = traceur.trace()
    assert bavard.spans[0].ecartes == 5 and bavard.spans[0].attributs["a0"] == "remplacé"
    assert motifs(bavard) == {"SPAN_INCOMPLET": [bavard.spans[0].span_id]}
    with traceur.span("deux"), traceur.span("trois"):
        pass
    assert len(traceur.traces()) == 2
    with traceur.span("quatre"):
        pass
    assert [t.spans[0].nom for t in traceur.traces()] == ["deux", "quatre"]
    with pytest.raises(tda.ErreurTraceur, match="évincée"):
        traceur.trace(bavard.trace_id)
    with traceur.span("deborde"):
        for _ in range(5):
            with traceur.span("fille"):
                pass
    debordee = traceur.trace()
    ouvert = tda.TraceurDecisions(max_spans=2)
    with ouvert.span("longue") as longue:
        for _ in range(4):
            contextvars.Context().run(lambda: ouvert.span("courte").__enter__().__exit__(None, None, None))
    assert longue.contexte.trace_id in {trace.trace_id for trace in ouvert.traces()}  # ouverte : jamais évincée
    assert len(debordee.spans) == 3 and debordee.ecartes == 3 and "SPANS_ECARTES" in motifs(debordee)


# ----------------------------------------------------------------------------------------------------------- analyse
def test_chemin_critique_calcule_a_la_main():
    # 2 et 3 en parallèle, 3 finit plus tard ; 4 les suit ; 5 court dans 3 ; 6 tourne encore quand 4 commence.
    trace = fabriquer(
        (1, None, 0, 100), (2, 1, 5, 30), (3, 1, 10, 50), (4, 1, 60, 95), (5, 3, 20, 40), (6, 1, 45, 97)
    )
    analyse = tda.analyser_trace(trace)
    assert [(nom, debut // 1_000, fin // 1_000) for nom, debut, fin in analyse.segments] == [
        (sid(1), 0, 5),
        (sid(2), 5, 30),
        (sid(1), 30, 45),
        (sid(6), 45, 97),
        (sid(1), 97, 100),
    ]
    assert set(analyse.chemin) == {sid(1), sid(2), sid(6)}
    suite = tda.analyser_trace(
        fabriquer((1, None, 0, 100), (2, 1, 5, 30), (3, 1, 10, 50), (4, 1, 60, 95), (5, 3, 20, 40))
    )
    assert suite.contributions_ns == {sid(1): 25_000, sid(3): 20_000, sid(5): 20_000, sid(4): 35_000}
    assert suite.latence_ns == 100_000 and suite.vers_dict()["latence_ms"] == 0.1


def test_chemin_critique_couvre_la_latence():
    rng = random.Random(1)
    for _ in range(300):
        trace = arbre_au_hasard(rng, rng.randint(1, 25))
        racine, analyse = trace.racine(), tda.analyser_trace(trace)
        bornes = [racine.debut_ns, *(fin for _, _, fin in analyse.segments)]
        assert [debut for _, debut, _ in analyse.segments] == bornes[:-1] and bornes[-1] == racine.fin_ns
        for nom, debut, fin in analyse.segments:
            span = trace.par_id[nom]
            assert span.debut_ns <= debut < fin <= span.fin_ns
            assert span.parent_span_id is None or span.parent_span_id in analyse.chemin
        assert sum(analyse.contributions_ns.values()) == analyse.latence_ns


def test_temps_propres_contre_un_pointage():
    rng = random.Random(2)
    for _ in range(60):
        lignes = [(1, None, 0, 60)]
        for numero in range(2, rng.randint(3, 9)):
            parent, _, debut, fin = rng.choice(lignes)
            debut = rng.randint(debut, fin)
            lignes.append((numero, parent, debut, rng.randint(debut, fin)))
        propres = tda.analyser_trace(fabriquer(*lignes)).propres_ns
        for numero, _, debut, fin in lignes:
            enfants = [(d, f) for _, parent, d, f in lignes if parent == numero]
            attendu = sum(not any(d <= t < f for d, f in enfants) for t in range(debut, fin))
            assert propres[sid(numero)] == attendu * 1_000


def test_anomalies_par_z_score():
    def mesure(numero: int, *durees) -> tda.Trace:
        lignes = [(i + 2, 1, 1_000 * i, 1_000 * i + d, {"nom": "appel"}) for i, d in enumerate(durees)]
        trace = fabriquer((1, None, 0, 1_000 * len(durees)), *lignes)
        identifiant = f"{numero:032x}"
        return replace(trace, spans=tuple(replace(s, trace_id=identifiant) for s in trace.spans))

    normales = (100, 102, 98, 101, 99, 103, 97, 100)
    (alerte,) = tda.analyser_trace(mesure(1, *normales, 400)).anomalies
    assert alerte["nom"] == "appel" and alerte["mesures"] == 8 and alerte["z"] > 100
    assert not tda.analyser_trace(mesure(1, *normales, 104)).anomalies
    peu = tda.analyser_trace(mesure(1, 100, 101, 99, 400))
    assert not peu.anomalies and peu.non_juges == 5  # trois points de comparaison ne suffisent pas
    courte = mesure(2, 400)
    assert tda.detecter_anomalies(courte) == ((), 2)  # aucun point de comparaison : pas d'avis
    trouvees, non_juges = tda.detecter_anomalies(courte, [mesure(1, *normales), courte])
    assert [a["span_id"] for a in trouvees] == [sid(2)] and non_juges == 1 and trouvees[0]["mesures"] == 8
    assert not tda.detecter_anomalies(mesure(3, *[100] * 9, 101))[0]  # plancher de l'écart-type
    assert tda.detecter_anomalies(mesure(3, *[100] * 9, 106))[0]


def test_depense_par_categorie():
    trace = fabriquer(
        (1, None, 0, 100, {"categorie": "MISSION"}),
        (2, 1, 0, 40, {"categorie": "MODELE", "tokens_entree": 10, "picoeuros": 5}),
        (3, 1, 40, 90, {"categorie": "MODELE", "tokens_sortie": 4, "picoeuros": 6}),
    )
    assert tda.analyser_trace(trace).categories == {
        "MISSION": {"spans": 1, "tokens": 0, "picoeuros": 0, "propre_ns": 10_000},
        "MODELE": {"spans": 2, "tokens": 14, "picoeuros": 11, "propre_ns": 90_000},
    }
    assert trace.racine().tokens_agreges == 14 and trace.racine().picoeuros_agreges == 11


# ------------------------------------------------------------------------------------------------------------ preuve
def test_preuve_de_traces_saines():
    rng = random.Random(3)
    for nombre in (1, 2, 6, 15, 30):
        trace = arbre_au_hasard(rng, nombre)
        plafond = sum(span.tokens for span in trace.spans)
        preuve = tda.verifier_integrite_trace_z3(replace(trace, plafond_tokens=plafond))
        assert preuve.valide and preuve.theoremes == dict.fromkeys(tda.INVARIANTS, tda.PROUVE)
        assert not preuve.contre_exemples and preuve.vers_dict()["valide"] is True


def _oracle(trace: tda.Trace) -> tuple:
    """Les mêmes énoncés, recalculés sans Z3 et sans le code du module."""
    premiers, fautes = {}, set()
    for span in trace.spans:
        if premiers.setdefault(span.span_id, span) is not span:
            fautes.add(("IDENTIFIANT_DOUBLE", span.span_id))
    racines = [span for span in trace.spans if span.parent_span_id is None]
    fautes |= {("RACINES_MULTIPLES", span.span_id) for span in racines[1:]}
    fautes |= set() if racines else {("RACINE_ABSENTE", None)}
    cycle = False
    for span in trace.spans:
        if span.fin_ns < span.debut_ns:
            fautes.add(("DUREE_NEGATIVE", span.span_id))
        parent = premiers.get(span.parent_span_id)
        if parent is None:
            fautes |= {("SPAN_ORPHELIN", span.span_id)} if span.parent_span_id else set()
            continue
        fautes |= {("DEBUT_AVANT_PARENT", span.span_id)} if span.debut_ns < parent.debut_ns else set()
        fautes |= {("FIN_APRES_PARENT", span.span_id)} if span.fin_ns > parent.fin_ns else set()
        ancetre = parent
        for _ in trace.spans:
            if ancetre is not None and ancetre is not span:
                ancetre = premiers.get(ancetre.parent_span_id)
        if ancetre is span:
            fautes, cycle = fautes | {("CYCLE", span.span_id)}, True
    if cycle:
        return fautes, True

    def total(span) -> int:
        enfants = [e for e in trace.spans if e.parent_span_id == span.span_id and premiers[span.span_id] is span]
        return span.tokens + sum(map(total, enfants))

    fautes |= {("AGREGAT_TOKENS_FAUX", span.span_id) for span in trace.spans if span.tokens_agreges != total(span)}
    if sum(span.tokens_agreges for span in racines) != sum(span.tokens for span in trace.spans):
        fautes |= {("TOTAL_TOKENS_INCOMPLET", span.span_id) for span in racines} or {("TOTAL_TOKENS_INCOMPLET", None)}
    cumul = 0
    for span in sorted(trace.spans, key=lambda s: s.fin_ns):
        if trace.plafond_tokens is not None and cumul <= trace.plafond_tokens < cumul + span.tokens:
            fautes.add(("PLAFOND_TOKENS_DEPASSE", span.span_id))
        cumul += span.tokens
    return fautes, False


def test_preuve_contre_un_oracle_independant():
    rng, vus = random.Random(4), set()
    for _ in range(250):
        trace = arbre_au_hasard(rng, rng.randint(2, 10))
        for _ in range(rng.randrange(4)):
            rang = rng.randrange(len(trace.spans))
            span, autre = trace.spans[rang], rng.choice(trace.spans)
            champ = rng.choice((
                {"parent_span_id": autre.span_id},
                {"parent_span_id": None},
                {"parent_span_id": sid(rng.randrange(50, 99))},
                {"debut_ns": span.debut_ns - rng.randint(1, 3)},
                {"fin_ns": span.fin_ns + rng.randint(1, 3)},
                {"fin_ns": span.debut_ns - 1},
                {"tokens_agreges": span.tokens_agreges + rng.choice((-1, 1))},
                {"span_id": autre.span_id},
            ))  # fmt: skip
            trace = modifier(trace, rang, **champ)
        if rng.random() < 0.3:
            trace = replace(trace, plafond_tokens=rng.randrange(1, 200))
        attendues, cycle = _oracle(trace)
        preuve = tda.verifier_integrite_trace_z3(trace)
        rendues = {(cas["motif"], nom) for cas in preuve.contre_exemples for nom in cas["span_ids"] or [None]}
        assert {faute for faute in rendues if "COUT" not in faute[0]} == attendues
        assert (preuve.theoremes[tda.COMPTES] == tda.INDECIS) == cycle
        vus |= {motif for motif, _ in attendues}
    assert len(vus) == 11  # tous les motifs que l'oracle connaît ont été vus


def test_cycle_injecte():
    trace = fabriquer((1, None, 0, 100), (2, 1, 1, 99), (3, 2, 2, 98), (4, 3, 3, 97), (5, 4, 4, 96))
    preuve = tda.verifier_integrite_trace_z3(modifier(trace, 1, parent_span_id=sid(4)))
    assert preuve.fautifs("CYCLE") == [sid(2), sid(4), sid(3)]  # et ni la racine, ni le span 5 qui pend au cycle
    assert preuve.theoremes[tda.ARBRE] == tda.REFUTE and preuve.theoremes[tda.COMPTES] == tda.INDECIS
    assert preuve.theoremes[tda.AUDIT] == tda.PROUVE and not preuve.valide
    boucle = modifier(modifier(trace, 1, parent_span_id=sid(2)), 3, parent_span_id=sid(5))
    cas = [c["span_ids"] for c in tda.verifier_integrite_trace_z3(boucle).contre_exemples if c["motif"] == "CYCLE"]
    assert cas == [[sid(2)], [sid(4), sid(5)]]
    with pytest.raises(tda.ErreurTraceur, match="topologie"):
        tda.analyser_trace(boucle)


def test_span_orphelin_et_racines():
    orpheline = modifier(chaine(), 2, parent_span_id="f" * 16)
    comptes = {"AGREGAT_TOKENS_FAUX": [sid(1), sid(2)], "AGREGAT_COUT_FAUX": [sid(1), sid(2)]}
    assert motifs(orpheline) == {"SPAN_ORPHELIN": [sid(3)], **comptes}
    recalculee = motifs(fabriquer((1, None, 0, 9, {"tokens_entree": 1}), (2, 7, 1, 2, {"tokens_entree": 1})))
    assert recalculee == {"SPAN_ORPHELIN": [sid(2)], "TOTAL_TOKENS_INCOMPLET": [sid(1)]}
    assert motifs(modifier(chaine(), 1, parent_span_id=None))["RACINES_MULTIPLES"] == [sid(2)]
    assert motifs(modifier(chaine(), 0, parent_span_id="1" * 16))["RACINE_ABSENTE"] == []
    assert motifs(modifier(chaine(), 2, trace_id="cd" * 16)) == {"TRACE_MELANGEE": [sid(3)]}
    details = {c["motif"]: c["details"] for c in tda.verifier_integrite_trace_z3(orpheline).contre_exemples}
    assert details["SPAN_ORPHELIN"] == f"parent {'f' * 16} absent de la trace"


def test_debordement_temporel():
    trace = chaine()
    for champ, borne, sens, motif in (
        ("fin_ns", trace.spans[1].fin_ns, 1, "FIN_APRES_PARENT"),
        ("debut_ns", trace.spans[1].debut_ns, -1, "DEBUT_AVANT_PARENT"),
    ):
        assert motifs(modifier(trace, 2, **{champ: borne})) == {}
        faussee = modifier(trace, 2, **{champ: borne + sens})
        assert motifs(faussee) == {motif: [sid(3)]}
        assert "1 ns" in tda.verifier_integrite_trace_z3(faussee).contre_exemples[0]["details"]
    assert motifs(modifier(trace, 2, fin_ns=trace.spans[2].debut_ns - 1)) == {"DUREE_NEGATIVE": [sid(3)]}


def test_comptes_conserves():
    trace = chaine()
    assert [span.tokens_agreges for span in trace.spans] == [20, 15, 8]
    assert motifs(modifier(trace, 1, tokens_agreges=14)) == {"AGREGAT_TOKENS_FAUX": [sid(2)]}
    assert motifs(modifier(trace, 1, picoeuros_agreges=4)) == {"AGREGAT_COUT_FAUX": [sid(2)]}
    cas = tda.verifier_integrite_trace_z3(modifier(trace, 1, tokens_agreges=14)).contre_exemples[0]
    assert cas["details"] == "tokens : 14 déclarés, 15 aux feuilles"
    faux = modifier(trace, 0, tokens_agreges=21)
    assert motifs(faux) == {"AGREGAT_TOKENS_FAUX": [sid(1)], "TOTAL_TOKENS_INCOMPLET": [sid(1)]}
    negative = fabriquer((1, None, 0, 9, {"tokens_entree": -5}))
    assert motifs(negative) == {"CONSOMMATION_NEGATIVE": [sid(1)]}


def test_plafond_budgetaire():
    assert motifs(chaine(plafond_tokens=20, plafond_picoeuros=3)) == {}
    # par ordre de fin : 3 (8 tokens), 2 (7), 1 (5) ; c'est le deuxième qui franchit 14
    assert motifs(chaine(plafond_tokens=14)) == {"PLAFOND_TOKENS_DEPASSE": [sid(2)]}
    assert motifs(chaine(plafond_picoeuros=0)) == {"PLAFOND_COUT_DEPASSE": [sid(3)]}
    cas = tda.verifier_integrite_trace_z3(chaine(plafond_tokens=19)).contre_exemples[0]
    assert cas["span_ids"] == [sid(1)] and cas["details"] == "tokens : cumul 20, plafond 19"


def test_effet_de_bord_exige_un_garde_fou():
    traceur = tda.TraceurDecisions()

    def jouer(geste) -> dict:
        with traceur.span("agir", effet_de_bord=True) as span:
            geste(span)
        return motifs(traceur.trace())

    refuse = {"EFFET_SANS_GARDE_FOU"}
    assert jouer(lambda s: None).keys() == refuse
    assert jouer(lambda s: s.garde_fou("bac", {"certificat": 1})) == {}
    assert jouer(lambda s: (s.garde_fou("bac", "a" * 64), s.effet("écrire"))) == {}
    assert jouer(lambda s: s.garde_fou("bac", {"certificat": 1}, tda.REFUTE)).keys() == refuse
    assert jouer(lambda s: (s.effet("écrire"), time.sleep(0.001), s.garde_fou("bac", "a" * 64))).keys() == refuse
    assert jouer(lambda s: s.bloquer("refus")) == {}  # bloqué avant d'agir : rien à autoriser
    assert jouer(lambda s: (s.effet("écrire"), s.bloquer("trop tard"))).keys() == refuse
    ancienne = {"nom": "bac", "empreinte": "a" * 64, "verdict": tda.PROUVE, "instant_ns": 9_999}
    for instant, attendu in ((9_999, refuse), (10_000, set())):  # une preuve d'avant le span n'est pas la sienne
        garde = ({**ancienne, "instant_ns": instant},)
        assert motifs(modifier(chaine(), 1, effet_de_bord=True, gardes=garde)).keys() == attendu
    with traceur.span("agir") as span:
        span.effet("écrire")
    assert motifs(traceur.trace()) == {"EFFET_SANS_GARDE_FOU": [traceur.trace().spans[0].span_id]}


def test_fuite_recue_signalee_mais_jamais_exportee():
    trace = chaine()
    sales = {
        "attributs": {"note": f"voir {CLE}"},
        "nom": f"n {CLE}",
        "message": JETON,
        "evenements": ({"nom": "e", "instant_ns": 1, "attributs": {"x": [CLE]}},),
        "gardes": ({"nom": CLE, "empreinte": "a" * 64, "verdict": tda.PROUVE, "instant_ns": 25_000},),
    }
    for champ, valeur in sales.items():
        fautive = modifier(trace, 1, **{champ: valeur, "effet_de_bord": champ == "nom"})
        preuve = tda.verifier_integrite_trace_z3(fautive)
        assert preuve.fautifs("ATTRIBUT_NON_ASSAINI") == [sid(2)], champ
        sorties = [
            str(preuve.vers_dict()),
            json.dumps(fautive.vers_otlp()),
            fautive.vers_mermaid(),
            fautive.vers_smtlib(),
        ]
        sorties += [fautive.vers_mermaid("gantt"), fautive.vers_html(preuve)]
        assert not any("Ab12cd34" in sortie or "abcdef0123" in sortie for sortie in sorties), champ
        assert tda.verifier_integrite_trace_z3(fautive.propre()).fautifs("ATTRIBUT_NON_ASSAINI") == []
    profond = modifier(trace, 1, attributs={"a": {"b": {"c": {"d": {"e": {"f": {"g": CLE}}}}}}})
    assert motifs(profond) == {"ATTRIBUT_NON_ASSAINI": [sid(2)]}


def test_un_temoin_faux_ne_prouve_rien(monkeypatch):
    trace, ordonner = chaine(), tda._ordonner
    monkeypatch.setattr(tda, "_ordonner", lambda parents, n: (dict.fromkeys(range(n), 0), []))
    assert tda.verifier_integrite_trace_z3(trace).theoremes == dict.fromkeys(tda.INVARIANTS, tda.INDECIS)
    monkeypatch.setattr(tda, "_ordonner", lambda parents, n: (ordonner(parents, n)[0], [[1]]))  # cycle inventé
    preuve = tda.verifier_integrite_trace_z3(trace)
    assert not preuve.valide and not preuve.contre_exemples
    monkeypatch.undo()
    boucle = modifier(trace, 1, parent_span_id=sid(3))
    monkeypatch.setattr(tda, "_ordonner", lambda parents, n: (dict(enumerate(range(n))), []))  # cycle caché
    assert tda.verifier_integrite_trace_z3(boucle).theoremes == dict.fromkeys(tda.INVARIANTS, tda.INDECIS)


def test_grande_trace_profonde_et_large():
    profonde = fabriquer((1, None, 0, 9_000), *((i, i - 1, i, 9_000 - i) for i in range(2, 401)))
    large = fabriquer((1, None, 0, 9_000), *((i, 1, i, i + 1) for i in range(2, 401)))
    for trace in (profonde, large):
        preuve = tda.verifier_integrite_trace_z3(trace)
        assert preuve.valide and preuve.duree_ms < 5_000
        assert sum(tda.analyser_trace(trace).contributions_ns.values()) == 9_000_000
    assert tda.verifier_integrite_trace_z3(modifier(profonde, 399, fin_ns=9_000_000)).fautifs("FIN_APRES_PARENT") == [
        sid(400)
    ]


# ----------------------------------------------------------------------------------------------------------- exports
def test_smtlib_rejouable_seul():
    z3 = pytest.importorskip("z3")
    for trace, attendu in ((chaine(plafond_tokens=20), z3.unsat), (chaine(plafond_tokens=19), z3.sat)):
        texte = trace.vers_smtlib()
        assert texte.endswith("(check-sat-assuming (ordre temoin arbre))\n(check-sat-assuming (arbre faute))\n")
        solveur = z3.Solver()
        solveur.from_string(texte.partition("(check-sat")[0])
        assert solveur.check(*z3.Bools("ordre temoin arbre")) == z3.sat
        assert solveur.check(*z3.Bools("arbre faute")) == attendu


def test_otlp_relu_par_le_protobuf_officiel():
    trace_pb2 = pytest.importorskip("opentelemetry.proto.trace.v1.trace_pb2")
    json_format = pytest.importorskip("google.protobuf.json_format")

    def en_base64(noeud):
        """OTLP écrit les identifiants en hexadécimal ; le lecteur JSON de protobuf les attend en Base64."""
        if isinstance(noeud, dict):
            ids = ("traceId", "spanId", "parentSpanId")
            return {
                n: base64.b64encode(bytes.fromhex(v)).decode() if n in ids else en_base64(v) for n, v in noeud.items()
            }
        return list(map(en_base64, noeud)) if isinstance(noeud, list) else noeud

    amont, aval = tda.TraceurDecisions("amont"), tda.TraceurDecisions("aval")
    with contextlib.suppress(tda.BlocageZ3), amont.span("a", "M", {"f": 1.5, "l": [1, {"k": True}], "n": None}) as a:
        a.consommer(tokens_entree=2**40)
        with aval.span("b", parent=a.traceparent) as b:
            b.garde_fou("g", {"certificat": 1})
            raise tda.BlocageZ3("non")
    trace = tda.assembler(amont.trace(), aval.trace())
    lu = json_format.ParseDict(en_base64(json.loads(json.dumps(trace.vers_otlp()))), trace_pb2.TracesData())
    premier, second = (ressource.scope_spans[0].spans[0] for ressource in lu.resource_spans)
    assert [r.resource.attributes[0].value.string_value for r in lu.resource_spans] == ["amont", "aval"]
    assert premier.trace_id.hex() == trace.trace_id == second.trace_id.hex() and not premier.parent_span_id
    assert second.parent_span_id == premier.span_id and (premier.kind, second.kind) == (1, 2)
    assert (premier.flags, second.flags) == (0x101, 0x301) and premier.start_time_unix_nano == trace.spans[0].debut_ns
    attributs = {attribut.key: attribut.value for attribut in premier.attributes}
    assert attributs["gen_ai.usage.input_tokens"].int_value == 2**40 and attributs["f"].double_value == 1.5
    assert attributs["l"].array_value.values[1].kvlist_value.values[0].value.bool_value is True
    assert second.status.code == 2 and second.status.message.startswith("BLOQUE_Z3")
    assert [fait.name for fait in second.events] == ["garde_fou", "exception"]


def test_mermaid_noms_hostiles():
    trace = modifier(chaine(), 1, nom='click "]; %%{init}%% <b>\n', categorie="end", statut=tda.ERREUR)
    schema = trace.vers_mermaid()
    lignes = schema.splitlines()
    assert lignes[0] == "flowchart TD" and "  s0 ==> s1" in lignes and "  class s1 echec" in lignes
    noeud = next(ligne for ligne in lignes if ligne.startswith('  s1["'))
    assert noeud.count('"') == 2 and "%" not in noeud and "<b>" not in noeud and "ERREUR" in noeud
    gantt = trace.vers_mermaid("gantt").splitlines()
    assert gantt[2:4] == ["  dateFormat x", "  axisFormat %Q µs"] and "  2 click init b :crit, s1, 10, 90" in gantt
    parallele = fabriquer((1, None, 0, 100), (2, 1, 0, 90), (3, 1, 0, 100)).vers_mermaid()
    assert "  s0 --> s2" in parallele and "  s0 ==> s1" in parallele and "  class s0,s1 critique" in parallele
    cyclique = modifier(chaine(), 1, parent_span_id=sid(3))
    assert "s2 --> s1" in cyclique.vers_mermaid()
    with pytest.raises(tda.ErreurTraceur):
        trace.vers_mermaid("svg")


def test_rapport_html_autonome(tmp_path):
    piege = "<img src=x onerror=alert(1)>\"'</script>"
    trace = modifier(chaine(plafond_tokens=20), 1, nom=piege, categorie=piege, attributs={piege: piege})
    page = trace.vers_html()
    assert "<img" not in page and page.count("<script>") == page.count("</script>") == 1
    assert not re.search(r"""(?:src|href)=|url\(|@import|https?://""", chaine().vers_html())
    politique = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
    for balise in ("script", "style"):
        contenu = re.search(f"<{balise}>(.*?)</{balise}>", page, re.DOTALL)[1]
        empreinte = base64.b64encode(hashlib.sha256(contenu.encode()).digest()).decode()
        assert f"{balise}-src 'sha256-{empreinte}'" in politique
    assert "default-src 'none'" in politique and "unsafe" not in politique and " style=" not in page
    assert "Trace prouvée par Z3 : 4 invariants sur 4" in page and page.count('<g class="s"') == 3
    assert page.count('class="fil" y=') == 3 and "plafond 20" in page
    for fausse in (modifier(trace, 1, parent_span_id=sid(3)), modifier(trace, 2, fin_ns=10**9)):
        assert "Trace non certifiée" in fausse.vers_html() and "Contre-exemples" in fausse.vers_html()
    with pytest.raises(tda.ErreurTraceur, match="autre trace"):
        trace.vers_html(tda.verifier_integrite_trace_z3(chaine()))
    chemin = tda.ecrire_rapport(page, tmp_path / "sous" / "r.html")
    assert chemin.read_text(encoding="utf-8") == page and [p.name for p in chemin.parent.iterdir()] == ["r.html"]


def test_trace_recue_refusee():
    bon = {"trace_id": TRACE, "span_id": sid(1), "nom": "a", "debut_ns": 0, "fin_ns": 1}
    assert tda.Trace.lire({"spans": [bon]}).spans[0].categorie == "AGENT"
    garde = {"nom": "g", "empreinte": "x", "verdict": tda.PROUVE, "instant_ns": 0}
    for champ in (
        {"trace_id": "AB" * 16},
        {"span_id": "0" * 16},
        {"parent_span_id": 3},
        {"nom": None},
        {"nom": "x" * 200},
        {"debut_ns": 1.0},
        {"fin_ns": True},
        {"picoeuros": 2**63},
        {"statut": "BIEN"},
        {"attributs": []},
        {"evenements": [{"nom": "e"}]},
        {"gardes": [garde]},
        {"effet_de_bord": 1},
        {"inconnu": 1},
    ):
        with pytest.raises(tda.ErreurTraceur):
            tda.Trace.lire({"spans": [{**bon, **champ}]})
    for trace in ({}, {"spans": []}, {"spans": [bon], "plafond_tokens": -1}, {"spans": [bon], "x": 1}, []):
        with pytest.raises(tda.ErreurTraceur):
            tda.Trace.lire(trace)
    relue = tda.Trace.lire(json.loads(json.dumps(chaine(plafond_tokens=20).vers_dict())))
    assert relue == chaine(plafond_tokens=20) and relue.empreinte == chaine(plafond_tokens=20).empreinte


# --------------------------------------------------------------------------------------- mesure, démonstration, MCP
def test_surcout_sous_un_demi_milliseconde():
    mesure = tda.mesurer_surcout(1_000)
    assert mesure["spans"] == 1_000 and mesure["p50_ms"] < tda.BUDGET_SPAN_MS


def test_demonstration_en_ligne_de_commande(tmp_path):
    rapport = tmp_path / "rapport.html"
    commande = [
        sys.executable,
        "-m",
        "src.traceur_decisions_agent",
        "--demo",
        "--iterations",
        "300",
        "--rapport",
        str(rapport),
    ]
    rendu = subprocess.run(commande, cwd=RACINE, capture_output=True, encoding="utf-8", timeout=120, check=False)
    assert rendu.returncode == 0, rendu.stdout + rendu.stderr
    for attendu in ("Prouver l'impact", "NON_FUITE_ET_AUDIT", "flowchart TD", "Conforme : oui"):
        assert attendu in rendu.stdout
    assert rendu.stdout.count("spans exacts") == 7 and "MANQUÉ" not in rendu.stdout
    assert rapport.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_mcp_expose_l_outil():
    usine = pytest.importorskip("src.mcp_usine_gnj")
    outils = {outil.name: outil for outil in asyncio.run(usine.serveur.list_tools())}
    assert set(outils) == set(usine.OUTILS) and len(outils) == 45
    assert usine.OUTILS[-3] == "tracer_decisions_agent" not in usine.OPERATIONS_STYMPHALE
    assert tda.VERSION == "1.71" and usine.VERSION == "1.73" and "v1.73" in usine.serveur.instructions
    assert "45 outils" in usine.__doc__ and "tracer_decisions_agent" in usine.__doc__
    description = outils["tracer_decisions_agent"].description
    assert all(f"`{nom}`" in description for nom in (*tda.MODES, *tda.FORMATS))
    assert (
        all(nom in description for nom in tda.INVARIANTS) and "tracer_decisions_agent" in usine.serveur.instructions
    )


def test_mcp_de_la_propagation_au_rapport(tmp_path, monkeypatch):
    usine = pytest.importorskip("src.mcp_usine_gnj")
    monkeypatch.setenv(tda.VARIABLE_DOSSIER, str(tmp_path))

    def appeler(mode: str, contenu: dict) -> dict:
        return json.loads(usine.tracer_decisions_agent(mode, contenu))

    racine = appeler("propager", {})
    enfant = appeler("propager", {"traceparent": racine["traceparent"]})
    assert enfant["trace_id"] == racine["trace_id"] and enfant["parent_span_id"] == racine["span_id"]
    ids = ("trace_id", "span_id", "parent_span_id")
    spans = [
        {**{n: racine[n] for n in ids}, "nom": "mission", "debut_ns": 0, "fin_ns": 9_000},
        {**{n: enfant[n] for n in ids}, "nom": "voir " + CLE, "debut_ns": 1_000, "fin_ns": 8_000, "tokens_entree": 4},
    ]
    preuve = appeler("verifier", {"spans": spans})
    assert [c["motif"] for c in preuve["contre_exemples"]] == ["ATTRIBUT_NON_ASSAINI"]
    spans[1]["nom"] = "voir"
    assert appeler("verifier", {"spans": spans, "plafond_tokens": 4})["valide"] is True
    analyse = appeler("analyser", {"spans": spans, "reference": [{"spans": spans}]})
    assert analyse["valide"] and [e["contribution_ms"] for e in analyse["chemin_critique"]] == [0.002, 0.007]
    for forme in ("otlp", "mermaid", "gantt", "smtlib"):
        assert appeler("exporter", {"spans": spans, "format": forme})["format"] == forme
    rendu = appeler("exporter", {"spans": spans, "format": "html"})
    page = (tmp_path / f"{racine['trace_id']}.html").read_bytes()
    assert Path(rendu["chemin"]).parent == tmp_path and rendu["sha256"] == hashlib.sha256(page).hexdigest()
    for mode, contenu in (
        ("x", {}),
        ("verifier", {}),
        ("verifier", {"spans": spans, "format": "otlp"}),
        ("exporter", {"spans": spans, "format": "pdf"}),
        ("propager", {"traceparent": "00-x"}),
    ):
        with pytest.raises(usine.ToolError):
            usine.tracer_decisions_agent(mode, contenu)


def test_une_empreinte_de_garde_qui_ressemble_a_un_telephone_reste_intacte():
    """Dix chiffres en tête d'un SHA-256 passaient pour un numéro : une mission saine sur 300 perdait sa preuve."""
    empreinte = "0692208777c2771a3f0e009dcba2eb609419db8fd920e4b7a5e056ba76c8bdf1"
    assert tda.assainir_texte(empreinte)[1]  # le détecteur, lui, s'y trompe toujours
    traceur = tda.TraceurDecisions("essai")
    with traceur.span("mission", "MISSION") as span:
        span.garde_fou("tribunal", empreinte)
        span.effet("publication", {"chemin": "note.md"})
    trace = traceur.trace()
    assert trace.spans[0].gardes[0]["empreinte"] == empreinte and tda.verifier_integrite_trace_z3(trace).valide
