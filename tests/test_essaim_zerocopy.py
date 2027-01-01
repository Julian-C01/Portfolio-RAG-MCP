"""Bus binaire et essaim d'agents (étape 138) : mêmes règles sur les deux moteurs, aucune perte, aucune écriture tardive."""

from __future__ import annotations

import random
import threading
import time

import numpy as np
import pytest

from src import essaim_zerocopy as ez
from src.essaim_zerocopy import (
    Agent,
    BusZeroCopie,
    ErreurEssaim,
    ErreurLot,
    EssaimZeroCopie,
    lire_lot,
)

NATIF_LIE = BusZeroCopie().moteur == ez.RUST_NATIF
sans_natif = pytest.mark.skipif(not NATIF_LIE, reason="noyau Rust non compilé")


@pytest.fixture(params=[True, pytest.param(False, marks=sans_natif)], ids=["python", "rust"])
def forcer(request):
    return request.param


def adresse(tableau):
    return tableau.__array_interface__["data"][0]


# -- lots -------------------------------------------------------------------------------------------------------------------


def test_les_abonnes_lisent_les_memes_octets_sans_pouvoir_les_changer(forcer):
    bus = BusZeroCopie(forcer_python=forcer)
    abonnes = [bus.abonner("lot"), bus.abonner("lot", "autre")]
    source = {"montant": np.arange(5), "taux": np.linspace(0, 1, 6, dtype="f4").reshape(3, 2), "vide": np.zeros((0, 4)),
              "solde": [True, False], "pièce": np.array([b"F-01", b"F-2"])}
    assert bus.emettre("lot", source) == (1, 2)
    source["montant"][0] = 99  # l'original reste libre : le lot est déjà figé
    recus = [bus.recevoir(a) for a in abonnes]
    for nom, tableau in recus[0].colonnes.items():
        attendu = np.arange(5) if nom == "montant" else np.asarray(source[nom])
        assert tableau.dtype == attendu.dtype and tableau.shape == attendu.shape and (tableau == attendu).all()
        assert adresse(tableau) == adresse(recus[1].colonnes[nom])
        with pytest.raises(ValueError):
            tableau.flags.writeable = True


def test_ecriture_sur_place_puis_scellement(forcer):
    bus = BusZeroCopie(forcer_python=forcer)
    abonne = bus.abonner("x")
    lot, colonnes = bus.reserver({"ht": ("<i8", (4,)), "tva": ("<i8", (4,))})
    colonnes["ht"][:] = [100, 200, 300, 400]
    np.floor_divide(colonnes["ht"], 5, out=colonnes["tva"])
    with pytest.raises(BufferError, match="vue en écriture"):
        bus.publier("x", lot, 0)
    assert not lot.scelle
    del colonnes
    bus.publier("x", lot, 0)
    recu = bus.recevoir(abonne)
    assert lot.scelle and recu.colonnes["tva"].tolist() == [20, 40, 60, 80] and len(recu.lot) == len(lot)
    assert bus.publier("x", recu.lot) == (2, 1)  # transmis tel quel, sans copie
    assert adresse(bus.recevoir(abonne).colonnes["ht"]) == adresse(recu.colonnes["ht"])


@pytest.mark.parametrize(("colonnes", "message"), [
    ({}, "colonnes"), ({"a": ["texte"]}, "np.char.encode"), ({"a": [object()]}, "type non porté"), ({"a": 3}, "dimensions"),
    ({"a": np.zeros((2, 2, 2))}, "dimensions"), ({"": [1]}, "nom de colonne"), ({"é" * 17: [1]}, "nom de colonne"),
    ({f"c{n}": [1] for n in range(257)}, "colonnes")])
def test_colonnes_refusees(forcer, colonnes, message):
    bus = BusZeroCopie(forcer_python=forcer)
    with pytest.raises(ErreurLot, match=message):
        bus.emettre("x", colonnes)
    assert bus.compteurs()["memoire"] == 0


def test_un_lot_altere_est_refuse_ou_reste_dans_ses_bornes():
    entete, total = ez._disposer({"a": ("<i8", (6,)), "b": ("<f4", (3, 2)), "c": ("|S3", (4,))})
    sain = entete + bytes(total - len(entete))
    assert list(lire_lot(memoryview(sain))) == ["a", "b", "c"]
    for tronque in (b"", sain[:63], sain[:128], sain[:-1], sain + b"\0"):
        with pytest.raises(ErreurLot):
            lire_lot(memoryview(tronque))
    alea, refus = random.Random(138), 0
    for _ in range(4_000):
        octets = bytearray(sain)
        for _ in range(alea.randint(1, 3)):
            octets[alea.randrange(len(entete))] = alea.choice((0, 1, 2, 64, 128, 255, alea.randrange(256)))
        try:
            for tableau in lire_lot(memoryview(octets)).values():
                tableau.tobytes()
        except ErreurLot:
            refus += 1
    assert refus > 1_000


# -- bus --------------------------------------------------------------------------------------------------------------------


@sans_natif
def test_parite_rust_python_operations_tirees_au_hasard():
    for graine in range(60):
        alea = random.Random(graine)
        reglages = {"profondeur": alea.randint(1, 3), "memoire_max": alea.choice((400, 2_000))}
        paire = [BusZeroCopie(**reglages), BusZeroCopie(**reglages, forcer_python=True)]
        gardes = ([], [])
        for _ in range(80):
            geste = alea.choices(("abonner", "desabonner", "emettre", "recevoir", "lacher", "clore", "fermer"),
                                 (3, 1, 10, 10, 3, 0.4, 0.1))[0]
            sujets = alea.choices("xyz", k=alea.randint(0, 2))
            abonne, valeurs = alea.randint(1, 6), list(range(alea.randint(0, 20)))

            def jouer(bus, garde, geste=geste, sujets=sujets, abonne=abonne, valeurs=valeurs):
                try:
                    if geste == "abonner":
                        return bus.abonner(*sujets)
                    if geste == "emettre":
                        return bus.emettre((sujets or ["x"])[0], {"v": valeurs or [0]}, 0)
                    if geste == "recevoir":
                        recu = bus.recevoir(abonne, 0)
                        garde.append(recu)
                        return recu and (recu.numero, recu.sujet, recu.colonnes["v"].tolist())
                    if geste == "lacher":
                        return garde.clear()
                    return getattr(bus, geste)(*{"fermer": ()}.get(geste, (abonne if geste == "desabonner" else "x",)))
                except (ValueError, OSError) as erreur:  # TimeoutError et BrokenPipeError sont des OSError
                    return type(erreur), str(erreur)

            rendus = [jouer(bus, garde) for bus, garde in zip(paire, gardes, strict=True)]
            assert rendus[0] == rendus[1], (graine, geste)
            assert paire[0].compteurs() == paire[1].compteurs(), (graine, geste)


def test_memoire_plafonnee_puis_rendue_au_dernier_lecteur(forcer):
    bus = BusZeroCopie(memoire_max=1_000, forcer_python=forcer)
    abonne = bus.abonner("x")
    bus.emettre("x", {"a": np.zeros(80, "i8")})
    with pytest.raises(ValueError, match="taille"):
        bus.emettre("x", {"a": np.zeros(500, "i8")}, 0)
    with pytest.raises(TimeoutError, match="mémoire"):
        bus.emettre("x", {"a": np.zeros(80, "i8")}, 0)
    colonne = bus.recevoir(abonne).colonnes["a"]
    assert bus.compteurs()["memoire"] == 768  # la colonne seule suffit à garder le lot
    minuteur = threading.Timer(0.05, lambda tenu: tenu.clear(), [[colonne]])
    del colonne
    minuteur.start()
    assert bus.emettre("x", {"a": np.zeros(80, "i8")}, 20) == (2, 1)
    minuteur.join()


def test_attentes(forcer):
    bus = BusZeroCopie(profondeur=1, forcer_python=forcer)
    abonne = bus.abonner("x")
    depart = time.perf_counter()
    with pytest.raises(TimeoutError, match="aucun lot"):
        bus.recevoir(abonne, 0.15)
    assert time.perf_counter() - depart >= 0.14
    bus.emettre("x", {"a": [1]})
    with pytest.raises(TimeoutError, match="file d'un abonné"):
        bus.emettre("x", {"a": [2]}, 0)
    threading.Timer(0.05, bus.fermer).start()
    with pytest.raises(BrokenPipeError):
        bus.emettre("x", {"a": [2]}, 20)


def test_reglages_refuses():
    for reglages in ({"profondeur": 0}, {"memoire_max": 0}):
        with pytest.raises(ValueError):
            BusZeroCopie(**reglages)


def test_producteurs_concurrents_sans_perte(forcer):
    bus = BusZeroCopie(profondeur=3, memoire_max=2_000, forcer_python=forcer)
    abonnes, recus = [bus.abonner("x") for _ in range(2)], [[], []]

    def lire(rang):
        for recu in bus.ecouter(abonnes[rang]):
            recus[rang].append((recu.numero, int(recu.colonnes["v"][0])))

    def produire(debut):
        for n in range(debut, debut + 100):
            bus.emettre("x", {"v": [n]})

    lecteurs = [threading.Thread(target=lire, args=(r,)) for r in range(2)]
    producteurs = [threading.Thread(target=produire, args=(d,)) for d in (0, 100, 200)]
    for fil in lecteurs + producteurs:
        fil.start()
    for fil in producteurs:
        fil.join()
    bus.clore("x")
    for fil in lecteurs:
        fil.join()
    assert recus[0] == recus[1] and [n for n, _ in recus[0]] == list(range(1, 301))
    assert sorted(v for _, v in recus[0]) == list(range(300))
    assert bus.compteurs() == {"publies": 300, "livres": 600, "octets": 300 * 192, "memoire": 0, "abonnes": 2}


# -- essaim -----------------------------------------------------------------------------------------------------------------


def chaine(journal):
    return [Agent("tva", ("factures",), lambda c: {"ht": c["ht"], "tva": c["ht"] // 5}, "taxees"),
            Agent("total", ("taxees",), lambda c: {"ttc": [int((c["ht"] + c["tva"]).sum())]}, "totaux"),
            Agent("archive", ("factures", "taxees"), lambda c: journal.append(len(c)))]


def test_essaim_en_flux(forcer):
    journal = []
    essaim = EssaimZeroCopie(chaine(journal), profondeur=2, memoire_max=20_000, forcer_python=forcer)
    lots = ({"ht": np.full(10, 100 * n)} for n in range(50))
    assert [int(r.colonnes["ttc"][0]) for r in essaim.executer("factures", lots, ["totaux"])] == [1_200 * n for n in range(50)]
    assert sorted(journal) == [1] * 50 + [2] * 50  # l'agent sans sortie a tout lu avant la fin
    assert essaim.derniers_compteurs["publies"] == 150


@pytest.mark.parametrize("coupable", ["agent", "source"])
def test_une_panne_arrete_l_essaim(forcer, coupable):
    def lots():
        yield {"ht": [1]}
        if coupable == "source":
            raise KeyError("fichier illisible")
        while True:
            yield {"ht": [0]}

    essaim = EssaimZeroCopie([Agent("agent", ("f",), lambda c: {"r": [1 // int(c["ht"][0])]}, "s")], profondeur=1,
                             forcer_python=forcer)
    with pytest.raises(ErreurEssaim, match=f"^{coupable} : ") as panne:
        list(essaim.executer("f", lots(), ["s"]))
    assert isinstance(panne.value.__cause__, ZeroDivisionError if coupable == "agent" else KeyError)


def test_panne_d_un_agent_sans_sortie(forcer):
    essaim = EssaimZeroCopie([Agent("id", ("f",), dict, "s"), Agent("puits", ("f",), lambda c: 1 // 0)], forcer_python=forcer)
    with pytest.raises(ErreurEssaim, match="puits"):
        list(essaim.executer("f", [{"a": [1]}], ["s"]))


def test_abandon_de_la_recolte(forcer):
    avant = threading.active_count()
    flux = EssaimZeroCopie([Agent("id", ("f",), dict, "s")], profondeur=1, forcer_python=forcer).executer(
        "f", ({"a": [n]} for n in range(10_000)), ["s"])
    assert next(flux).colonnes["a"].tolist() == [0]
    flux.close()
    assert threading.active_count() == avant


@pytest.mark.parametrize("agents", [
    [], [Agent("a", ("x",), dict), Agent("a", ("y",), dict)], [Agent("a", (), dict)], [Agent("a", ("x",), dict, "x")],
    [Agent("a", ("x",), dict, "y"), Agent("b", ("y",), dict, "x")], [Agent(str(n), ("x",), dict) for n in range(17)]])
def test_graphes_refuses(agents):
    with pytest.raises(ValueError):
        EssaimZeroCopie(agents)


def test_sujets_orphelins():
    essaim = EssaimZeroCopie([Agent("a", ("x",), dict, "y")])
    for sujet, sorties in (("autre", ["y"]), ("x", ["z"]), ("x", [])):
        with pytest.raises(ValueError, match="personne ne publie|aucune sortie"):
            next(essaim.executer(sujet, [], sorties))


def test_banc():
    bilan = ez.mesurer(lignes=2_000, tours=3)
    assert bilan["resultats_identiques"] and {"json", ez.PYTHON_MIROIR} <= set(bilan["ms"])


def test_miroir_ferme():
    miroir = ez._MiroirBus(1, 100)
    miroir._ouvert()
    miroir.fermer()
    with pytest.raises(BrokenPipeError):
        miroir._ouvert()
