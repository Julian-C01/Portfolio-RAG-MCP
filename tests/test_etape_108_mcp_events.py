"""Bus d'événements MCP temps réel (étape 108) : vrai binaire, vrais datagrammes, notifications lues sur ses tubes."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from src import mcp_event_push as push
from src import mcp_rust_bridge as pont

FACTEUR = float(os.environ.get("FACTEUR_LATENCE", "1"))
EP05 = {"source": "angle-mort", "type": "rendu_termine", "niveau": "notice", "message": "EP05 : rendu fini, « prêt »\n",
        "metadonnees": {"episode": "EP05", "duree_s": 92.5, "formats": ["tiktok", "reels"], "ok": True, "id": 2**70}}
QUANT = {"source": "quantlab", "type": "alerte_drawdown", "niveau": "alert", "message": "Drawdown de 12 %",
         "metadonnees": {"seuil_pct": 10}}


@pytest.fixture(scope="module")
def binaire():
    """Le binaire à jour. Sans cargo ni binaire (CI Python seule), les tests sont ignorés."""
    if os.environ.get(pont.VARIABLE):
        return pont.chemin_binaire()
    if pont.trouver_cargo():
        return pont.compiler()
    if not pont.chemin_binaire().is_file():
        pytest.skip("gnj_mcp_rust non compilé et cargo absent")
    return pont.chemin_binaire()


@pytest.fixture
def bus(binaire):
    with push.BusEvenementsMCP(0, binaire) as bus:
        yield bus


def publier(bus, evenement):
    return push.publier_evenement_mcp(evenement["source"], evenement["type"], evenement["message"], evenement["niveau"],
                                      evenement.get("metadonnees"), port=bus.port)


def sans_enveloppe(recu: dict) -> dict:
    return {cle: valeur for cle, valeur in recu.items() if cle not in ("sequence", "recu_unix_ms")}


def envoyer_brut(port: int, donnees: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as prise:
        prise.sendto(donnees, ("127.0.0.1", port))


# --- Protocole -------------------------------------------------------------------------------------------------------


def test_poignee_de_main_et_liste(bus):
    capacites = bus.client.serveur["capabilities"]
    assert capacites["resources"] == {"subscribe": True, "listChanged": True}
    assert capacites["logging"] == {} and capacites["tools"] == {"listChanged": False}
    ressources = bus.client.requete("resources/list")["resources"]
    assert [(r["uri"], r["mimeType"]) for r in ressources] == [(push.URI_BUS, "application/json")]
    assert bus.client.requete("resources/templates/list") == {"resourceTemplates": []}


@pytest.mark.parametrize(("methode", "params", "code"), [
    ("resources/read", {"uri": "gnj://autre"}, -32002),
    ("resources/subscribe", {"uri": "gnj://autre"}, -32002),
    ("resources/subscribe", {}, -32602),
    ("resources/list", {"cursor": "z"}, -32602),
    ("logging/setLevel", {"level": "grave"}, -32602),
])
def test_requetes_refusees(bus, methode, params, code):
    with pytest.raises(pont.ErreurJsonRpc) as refus:
        bus.client.requete(methode, params)
    assert refus.value.code == code


def test_ressources_refusees_avant_initialize(binaire):
    with pont.ClientMcpRust(binaire, initialiser=False) as client, pytest.raises(pont.ErreurJsonRpc) as refus:
        client.requete("resources/subscribe", {"uri": push.URI_BUS})
    assert refus.value.code == -32600


# --- Push réel ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("evenement", [EP05, QUANT], ids=["angle-mort", "quantlab"])
def test_evenement_pousse_puis_lu_a_l_identique(bus, evenement):
    avant = time.time_ns() // 1_000_000
    assert publier(bus, evenement).envoye
    mise_a_jour, journal = bus.attendre(), bus.attendre()  # aucune requête entre l'envoi et la réception
    assert (mise_a_jour.methode, mise_a_jour.params) == (push.MISE_A_JOUR, {"uri": push.URI_BUS})
    assert journal.methode == push.JOURNAL
    assert (journal.params["level"], journal.params["logger"]) == (evenement["niveau"], evenement["source"])
    lu = bus.lire()
    assert (lu["capacite"], lu["total_recus"], len(lu["evenements"])) == (100, 1, 1)
    assert sans_enveloppe(lu["evenements"][0]) == evenement
    assert lu["evenements"][0] == journal.params["data"]
    assert avant - 50 <= lu["evenements"][0]["recu_unix_ms"] <= time.time_ns() // 1_000_000 + 50


def test_abonnement_et_desabonnement(binaire):
    with push.BusEvenementsMCP(0, binaire, souscrire=False) as bus:
        publier(bus, QUANT)
        assert bus.attendre().methode == push.JOURNAL  # sans abonnement : le journal seul
        bus.souscrire()
        publier(bus, QUANT)
        assert [bus.attendre().methode, bus.attendre().methode] == [push.MISE_A_JOUR, push.JOURNAL]
        bus.desouscrire()
        publier(bus, QUANT)
        assert bus.attendre().methode == push.JOURNAL
        assert bus.attendre(0.2) is None


def test_niveau_du_journal(bus):
    bus.client.requete("logging/setLevel", {"level": "error"})
    publier(bus, EP05)
    publier(bus, QUANT)
    assert [bus.attendre().methode for _ in range(3)] == [push.MISE_A_JOUR, push.MISE_A_JOUR, push.JOURNAL]


def test_requete_et_notifications_ne_se_melangent_pas(binaire):
    """Un client qui ne lit que pendant ses requêtes met les notifications de côté."""
    with pont.ClientMcpRust(binaire) as client:
        client.requete("resources/subscribe", {"uri": push.URI_BUS})
        port = client.appeler("statut_usine_rust")["bus_evenements"]["port"]
        push.publier_evenement_mcp("cockpit-8800", "test", "bonjour", port=port)
        limite = time.monotonic() + 5
        while len(client.notifications) < 2 and time.monotonic() < limite:
            assert client.requete("ping") == {}
        assert [n["method"] for n in client.notifications] == [push.MISE_A_JOUR, push.JOURNAL]


def test_client_officiel_mcp(binaire):
    """Le SDK MCP officiel s'abonne, reçoit la notification typée et lit la ressource."""
    mcp = pytest.importorskip("mcp")
    anyio = pytest.importorskip("anyio")
    from mcp.client.stdio import stdio_client

    async def dialoguer():
        recue, methodes = anyio.Event(), []

        async def recevoir(message):
            racine = getattr(message, "root", message)
            methodes.append(getattr(racine, "method", None))
            if methodes[-1] == push.MISE_A_JOUR:
                recue.set()

        parametres = mcp.StdioServerParameters(command=str(binaire), env={push.VARIABLE_PORT: "0"})
        async with stdio_client(parametres) as (lecture, ecriture), \
                mcp.ClientSession(lecture, ecriture, message_handler=recevoir) as session:
            await session.initialize()
            await session.subscribe_resource(push.URI_BUS)
            etat = await session.call_tool("inspecter_bus_evenements_rust", {})
            port = etat.model_dump(by_alias=True)["structuredContent"]["port"]
            push.publier_evenement_mcp("quantlab", "alerte", "réel", port=port)
            with anyio.fail_after(10):
                await recue.wait()
            return (await session.read_resource(push.URI_BUS)).contents[0].text

    assert json.loads(anyio.run(dialoguer))["evenements"][0]["message"] == "réel"


# --- Bornes --------------------------------------------------------------------------------------------------------------


def test_memoire_bornee_a_cent_evenements(bus):
    for numero in range(250):
        assert bus.publier("quantlab", "tick", "x" * 200, metadonnees={"n": numero}).envoye
        assert bus.attendre(methode=push.MISE_A_JOUR) is not None
    lu = bus.lire()
    assert lu["total_recus"] == 250
    assert [e["metadonnees"]["n"] for e in lu["evenements"]] == list(range(150, 250))
    etat = bus.inspecter(100)
    assert (etat["evenements_en_memoire"], etat["capacite"], etat["total_oublies"]) == (100, 100, 150)
    assert etat["derniers_evenements"] == lu["evenements"]
    assert etat["octets_en_memoire"] < 100 * 1_024


def test_datagrammes_invalides_rejetes_sans_notification(bus):
    invalides = [b"{", b"\xff\xfe", b"[]", b'{"source":"a"}', json.dumps({**QUANT, "niveau": "grave"}).encode(),
                 json.dumps({**QUANT, "intrus": 1}).encode(), json.dumps({**QUANT, "message": "x" * 9_000}).encode(),
                 b"x" * 60_000]
    for donnees in invalides:
        envoyer_brut(bus.port, donnees)
    publier(bus, QUANT)  # le serveur survit, et la première notification est celle du seul événement valide
    assert [bus.attendre().methode, bus.attendre().params["data"]["sequence"]] == [push.MISE_A_JOUR, 1]
    etat = bus.inspecter()
    assert (etat["total_recus"], etat["total_rejetes"], len(etat["derniers_evenements"])) == (1, len(invalides), 1)
    assert "octets" in etat["dernier_rejet"]


def test_plus_grand_evenement_admis(bus):
    vide = bus.publier("a", "b", "x").octets - 1
    assert bus.publier("a", "b", "x" * (push.OCTETS_MAX - vide)).octets == push.OCTETS_MAX
    for _ in range(2):
        assert bus.attendre(methode=push.MISE_A_JOUR)
    assert len(bus.lire()["evenements"][1]["message"]) == push.OCTETS_MAX - vide


@pytest.mark.skipif(os.name != "nt", reason="gel du processus par l'API Windows")
def test_rafale_gardee_si_le_serveur_tarde(bus):
    """Cent événements de 8 Kio arrivent pendant que le serveur est gelé : le tampon du système les garde tous."""
    import ctypes

    processus = ctypes.c_void_p(int(bus.client.processus._handle))
    assert ctypes.windll.ntdll.NtSuspendProcess(processus) == 0
    try:
        for numero in range(push.EVENEMENTS_MAX):
            assert bus.publier("quantlab", "rafale", "x" * 8_000, metadonnees={"n": numero}).envoye
    finally:
        ctypes.windll.ntdll.NtResumeProcess(processus)
    for _ in range(push.EVENEMENTS_MAX):
        assert bus.attendre(methode=push.MISE_A_JOUR) is not None
    assert [e["metadonnees"]["n"] for e in bus.lire()["evenements"]] == list(range(push.EVENEMENTS_MAX))


def test_latence_push_et_publication(bus):
    mesures = bus.mesurer_latence(200)
    assert mesures["push_ms"]["p95"] < 50 * FACTEUR
    assert mesures["publication_ms"]["mediane"] < 0.5 * FACTEUR
    assert 0 < bus.inspecter()["dernier_push_us"] < 50_000 * FACTEUR


@pytest.mark.skipif(os.name != "nt", reason="temps processeur lu par l'API Windows")
def test_aucun_travail_au_repos(bus):
    """Zéro polling : sans événement, le serveur ne consomme aucun cycle mesurable."""
    import ctypes
    from ctypes import wintypes

    cycles = ctypes.windll.kernel32.QueryProcessCycleTime
    cycles.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong)]

    def lire() -> int:
        valeur = ctypes.c_ulonglong()
        assert cycles(int(bus.client.processus._handle), ctypes.byref(valeur))
        return valeur.value

    time.sleep(0.1)
    avant = lire()
    time.sleep(1.0)
    assert lire() == avant


# --- Port ------------------------------------------------------------------------------------------------------------------


def port_libre() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as prise:
        prise.bind(("127.0.0.1", 0))
        return prise.getsockname()[1]


def test_port_configure_partage_par_l_environnement(binaire, monkeypatch):
    port = port_libre()
    monkeypatch.setenv(push.VARIABLE_PORT, str(port))
    with push.BusEvenementsMCP(binaire=binaire) as bus:
        assert (bus.port, bus.inspecter()["etat"]) == (port, "PORT_FIXE")
        assert push.publier_evenement_mcp("cockpit-8800", "test", "par la variable").envoye
        assert bus.attendre().methode == push.MISE_A_JOUR
        with push.BusEvenementsMCP(binaire=binaire) as second:  # même port demandé : repli annoncé, serveur vivant
            etat = second.client.appeler("statut_usine_rust")
            assert etat["etat"] == "OPERATIONNEL" and second.port != port
            assert etat["bus_evenements"]["etat"] == "REPLI_PORT_DYNAMIQUE"
            assert str(port) in etat["bus_evenements"]["avertissement"]


# --- Publication -------------------------------------------------------------------------------------------------------------


def test_publication_sans_bus_ne_leve_rien(monkeypatch):
    monkeypatch.delenv(push.VARIABLE_PORT, raising=False)
    sans_port = push.publier_evenement_mcp("a", "b", "c")
    assert not sans_port.envoye and push.VARIABLE_PORT in sans_port.cause
    libre = port_libre()
    assert all(push.publier_evenement_mcp("a", "b", "c", port=libre).envoye for _ in range(5))  # personne n'écoute


@pytest.mark.parametrize(("arguments", "erreur"), [
    ({"source": ""}, ValueError), ({"source": "x" * 65}, ValueError), ({"message": " "}, ValueError),
    ({"niveau": "grave"}, ValueError), ({"message": "é" * 5_000}, ValueError), ({"metadonnees": [1]}, TypeError),
    ({"metadonnees": {"x": float("nan")}}, ValueError), ({"metadonnees": {"x": object()}}, TypeError),
    ({"port": 70_000}, ValueError),
])
def test_evenement_mal_forme_refuse_avant_l_envoi(arguments, erreur):
    with pytest.raises(erreur):
        push.publier_evenement_mcp(**{"source": "a", "type_evenement": "b", "message": "c", "port": 9, **arguments})


def test_publication_utilisable_hors_du_depot(bus, tmp_path):
    """Un autre projet charge ce seul fichier, sans le paquet `src` ni bibliothèque tierce."""
    copie = tmp_path / "mcp_event_push.py"
    copie.write_bytes(Path(push.__file__).read_bytes())
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import mcp_event_push as m; "
            "print(m.publier_evenement_mcp('quantlab', 'alerte', 'dehors', port=int(sys.argv[2])).envoye)")
    fini = subprocess.run([sys.executable, "-I", "-S", "-c", code, str(tmp_path), str(bus.port)], cwd=tmp_path,
                          capture_output=True, text=True, timeout=30, check=False)
    assert fini.stdout.strip() == "True", fini.stderr
    assert bus.attendre().methode == push.MISE_A_JOUR
    assert bus.lire()["evenements"][0]["message"] == "dehors"


def test_commande(binaire, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(pont.VARIABLE, str(binaire))
    assert push.principal() == 0
    assert "Push de bout en bout" in capsys.readouterr().out
    monkeypatch.setenv(pont.VARIABLE, str(tmp_path / "absent"))
    assert push.principal() == 1
