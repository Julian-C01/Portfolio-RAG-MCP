"""Audit visuel et OpenTelemetry (étape 110) : le vrai exécutable, de vraies images, de vrais chemins hostiles."""

from __future__ import annotations

import base64
import copy
import json
import os
import struct
import time
import zlib

import pytest

from src import audit_visuel_mcp_otel as audit
from src import mcp_rust_bridge as pont

VERT, ROUGE, BLEU = (27, 122, 61), (198, 40, 40), (21, 101, 192)


@pytest.fixture(scope="module")
def binaire():
    if os.environ.get(pont.VARIABLE):
        return pont.chemin_binaire()
    if pont.trouver_cargo():
        return pont.compiler()
    if not pont.chemin_binaire().is_file():
        pytest.skip("gnj_mcp_rust non compilé et cargo absent")
    return pont.chemin_binaire()


@pytest.fixture(scope="module")
def client(binaire):
    """Serveur sans dossier d'images : le réglage par défaut."""
    with pont.ClientMcpRust(binaire, environnement={audit.VARIABLE_IMAGES: ""}) as client:
        yield client


@pytest.fixture
def neuf(binaire):
    with pont.ClientMcpRust(binaire) as client:
        yield client


@pytest.fixture(scope="module")
def dossier(tmp_path_factory, client):
    """`autorise/` est ouvert au serveur, `secret.png` est à côté."""
    racine = tmp_path_factory.mktemp("images")
    (racine / "autorise" / "sous").mkdir(parents=True)
    png = audit.capturer_audit(client).png
    for nom in ("secret.png", "autorise/carte.png", "autorise/sous/été.png"):
        (racine / nom).write_bytes(png)
    return racine


@pytest.fixture(scope="module")
def ouvert(binaire, dossier):
    with pont.ClientMcpRust(binaire, environnement={audit.VARIABLE_IMAGES: str(dossier / "autorise")}) as client:
        yield client


def appeler(client, **arguments) -> dict:
    return client.requete("tools/call", {"name": audit.OUTIL_IMAGE, "arguments": arguments})


def bloc_png(genre: bytes, contenu: bytes) -> bytes:
    return struct.pack(">I", len(contenu)) + genre + contenu + struct.pack(">I", zlib.crc32(genre + contenu))


def png_minimal(largeur: int = 1, hauteur: int = 1) -> bytes:
    entete = struct.pack(">IIBBBBB", largeur, hauteur, 8, 0, 0, 0, 0)
    return audit.SIGNATURE + bloc_png(b"IHDR", entete) + bloc_png(b"IDAT", zlib.compress(b"\0\0")) + bloc_png(b"IEND", b"")


# --- Image ----------------------------------------------------------------------------------------------------------


def test_bloc_image_mcp_et_png_reel(client):
    resultat = appeler(client)
    texte, image = resultat["content"]
    assert resultat["isError"] is False
    assert texte["type"] == "text" and json.loads(texte["text"]) == resultat["structuredContent"]
    assert set(image) == {"type", "data", "mimeType"}
    assert (image["type"], image["mimeType"]) == ("image", "image/png")
    png = base64.b64decode(image["data"], validate=True)
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and png[12:16] == b"IHDR"
    structure = resultat["structuredContent"]
    assert audit.verifier_png(png) == struct.unpack(">II", png[16:24]) == (structure["largeur"], structure["hauteur"])
    assert structure["octets_png"] == len(png) < 64_000
    assert image["data"] not in texte["text"]  # l'image n'est envoyée qu'une fois


def test_decodeur_independant_et_couleurs(client):
    image = pytest.importorskip("PIL.Image")
    import io

    capture = audit.capturer_audit(client, [("Audit Z3", "ALERTE")])
    lue = image.open(io.BytesIO(capture.png))
    lue.load()
    assert (lue.format, lue.size) == ("PNG", (capture.largeur, capture.hauteur))
    pixels = lue.convert("RGB")
    couleurs = {"SAIN": VERT, "ALERTE": ROUGE, "ACTIF": BLEU}
    for i, panneau in enumerate(capture.details["panneaux"]):
        coin = (12 + i % 3 * 268 + 2, 96 + i // 3 * 76 + 2)
        assert pixels.getpixel(coin) == couleurs[panneau["etat"]], panneau
    assert pixels.getpixel((2, 2)) == ROUGE  # une seule alerte suffit au bandeau
    sain = image.open(io.BytesIO(audit.capturer_audit(client).png)).convert("RGB")
    assert sain.getpixel((2, 2)) == VERT


def test_carte_suit_les_invariants_du_serveur(client):
    statut = client.appeler("statut_usine_rust")
    panneaux = audit.capturer_audit(client, [("Preuve", "SAIN")]).details["panneaux"]
    origine = {"verifie_a_l_appel": "VERIFIE", "par_construction": "CONSTRUCTION"}
    attendus = [(i["nom"], "SAIN" if i["actif"] else "ALERTE", origine[i["garantie"]]) for i in statut["invariants"]]
    lus = [(p["nom"], p["etat"], p["detail"]) for p in panneaux]
    assert lus[:len(attendus)] == attendus
    assert [nom for nom, etat, _ in lus if etat == "ACTIF"] == ["messages_recus", "evenements_recus"]
    assert int(lus[len(attendus)][2]) == statut["messages_recus"] + 1
    assert lus[-1] == ("Preuve", "SAIN", "DECLARE")


@pytest.mark.parametrize("nombre", [1, 24])
def test_carte_agrandie(client, nombre):
    capture = audit.capturer_audit(client, [("é" * 64, "ACTIF")] * nombre)
    assert len(capture.details["panneaux"]) == 9 + nombre
    assert capture.hauteur == 96 + -(-(9 + nombre) // 3) * 76


@pytest.mark.parametrize("panneaux", [
    [{"nom": "x", "etat": "SAIN"}] * 25, [{"nom": "x", "etat": "vert"}], [{"nom": " ", "etat": "SAIN"}],
    [{"nom": "x" * 65, "etat": "SAIN"}]])
def test_panneaux_hors_bornes(client, panneaux):
    assert appeler(client, panneaux=panneaux)["isError"] is True


@pytest.mark.parametrize("arguments", [
    {"panneaux": "x"}, {"panneaux": ["x"]}, {"panneaux": [{"nom": "x"}]}, {"panneaux": [{"nom": 1, "etat": "SAIN"}]},
    {"panneaux": [{"nom": "x", "etat": "SAIN", "detail": "VERIFIE"}]}, {"chemin": 1}, {"fichier": "x.png"},
    {"chemin": "x.png", "panneaux": []}])
def test_arguments_mal_formes(client, arguments):
    with pytest.raises(pont.ErreurJsonRpc) as refus:
        appeler(client, **arguments)
    assert refus.value.code == -32602


def test_sdk_officiel_reconnait_l_image(binaire):
    mcp = pytest.importorskip("mcp")
    anyio = pytest.importorskip("anyio")
    from mcp.client.stdio import stdio_client

    async def dialoguer():
        parametres = mcp.StdioServerParameters(command=str(binaire))
        async with stdio_client(parametres) as (lecture, ecriture), mcp.ClientSession(lecture, ecriture) as session:
            await session.initialize()
            await session.list_tools()  # le SDK valide ensuite le contenu structuré contre outputSchema
            return await session.call_tool(audit.OUTIL_IMAGE, {}), await session.call_tool(audit.OUTIL_TRACE, {})

    image, trace = (reponse.model_dump(by_alias=True) for reponse in anyio.run(dialoguer))
    assert [bloc["type"] for bloc in image["content"]] == ["text", "image"]
    audit.verifier_png(base64.b64decode(image["content"][1]["data"], validate=True))
    assert audit.verifier_otlp(trace["structuredContent"])


# --- Fichiers du poste ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("chemin", ["carte.png", "sous/été.png", "sous\\été.png"])
def test_image_autorisee_rendue_a_l_octet_pres(ouvert, dossier, chemin):
    capture = audit.capturer_audit(ouvert, chemin=chemin)
    assert capture.png == (dossier / "autorise" / chemin.replace("\\", "/")).read_bytes()
    assert (capture.details["source"], capture.details["panneaux"]) == ("fichier_local", [])


HOSTILES = ["../secret.png", "..\\secret.png", "sous/../../secret.png", "sous/..\\..\\secret.png", "./../secret.png",
            "../autorise/carte.png", "sous/../carte.png", "/secret.png", "\\secret.png", "\\\\127.0.0.1\\C$\\secret.png",
            "\\\\?\\C:\\secret.png", "C:/secret.png", "C:secret.png", "carte.png:flux", "carte.png::$DATA", "", ".", "..",
            ".. /secret.png", "carte.png.", "carte.png\0.txt"]


@pytest.mark.parametrize("chemin", HOSTILES)
def test_traversee_refusee(ouvert, client, chemin):
    for serveur in (ouvert, client):
        resultat = appeler(serveur, chemin=chemin)
        assert resultat["isError"] is True and "structuredContent" not in resultat
        (bloc,) = resultat["content"]
        assert bloc["type"] == "text" and bloc["text"].startswith("chemin refusé")


def test_chemin_absolu_vers_un_vrai_fichier_refuse(ouvert, dossier):
    for cible in (dossier / "secret.png", dossier / "autorise" / "carte.png"):
        for chemin in (str(cible), cible.as_posix()):
            with pytest.raises(pont.ErreurOutil, match="chemin refusé"):
                audit.capturer_audit(ouvert, chemin=chemin)


def test_lien_vers_l_exterieur_refuse(ouvert, dossier):
    lien = dossier / "autorise" / "lien"
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(dossier), str(lien))  # sans droits d'administrateur, contrairement à un lien symbolique
    else:
        lien.symlink_to(dossier, target_is_directory=True)
    try:
        assert (lien / "secret.png").is_file()  # le lien mène bien au secret
        with pytest.raises(pont.ErreurOutil, match="il sort du dossier autorisé"):
            audit.capturer_audit(ouvert, chemin="lien/secret.png")
    finally:
        os.rmdir(lien) if os.name == "nt" else lien.unlink()


def test_sans_dossier_autorise_rien_n_est_lu(client):
    with pytest.raises(pont.ErreurOutil, match="aucun dossier"):
        audit.capturer_audit(client, chemin="carte.png")


def test_fichiers_qui_ne_sont_pas_des_png(ouvert, dossier):
    sain = png_minimal()
    cas = {"absent.png": None, "texte.png": b"GNJ_SECRET=1", "vide.png": b"", "coupe.png": sain[:-3],
           "suite.png": sain + b"cache", "altere.png": sain[:-20] + b"\xff" + sain[-19:], "geant.png": png_minimal(9_000),
           "nul.png": png_minimal(0), "lourd.png": sain + bytes(3 << 20)}
    for nom, contenu in cas.items():
        if contenu is not None:
            (dossier / "autorise" / nom).write_bytes(contenu)
        with pytest.raises(pont.ErreurOutil) as refus:
            audit.capturer_audit(ouvert, chemin=nom)
        assert str(dossier) not in str(refus.value) and "SECRET" not in str(refus.value)
    (dossier / "autorise" / "minimal.png").write_bytes(sain)
    assert audit.capturer_audit(ouvert, chemin="minimal.png").png == sain
    with pytest.raises(pont.ErreurOutil, match="introuvable"):
        audit.capturer_audit(ouvert, chemin="sous")


# --- OpenTelemetry ------------------------------------------------------------------------------------------------------


def test_trace_otlp_conforme(neuf):
    avant = time.time_ns()
    neuf.appeler("statut_usine_rust")
    neuf.requete("ping")
    charge = audit.exporter_telemetrie(neuf)
    (ressource,), (portee,) = charge["resourceSpans"], charge["resourceSpans"][0]["scopeSpans"]
    spans = portee["spans"]
    assert spans == audit.verifier_otlp(charge)
    assert [span["name"] for span in spans] == ["initialize", "tools/call statut_usine_rust", "ping"]
    assert len({span["traceId"] for span in spans}) == 3
    service = audit.lire_attributs(ressource["resource"]["attributes"])
    assert (service["service.name"], service["service.version"]) == ("gnj_mcp_rust", "2.0.0")
    for span in spans:
        assert len(span["traceId"]) == 32 and len(span["spanId"]) == 16
        attributs = audit.lire_attributs(span["attributes"])
        assert (attributs["gnj.step"], attributs["gnj.version"], attributs["gnj.zero_trust"]) == (110, "v2.0.0", True)
        duree_ns = int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"])
        assert attributs["gnj.latency_us"] == pytest.approx(duree_ns / 1e3)
        assert (span["kind"], span["status"]) == (2, {})
    marge = 50_000_000  # l'horloge murale de Windows avance par pas
    assert avant - marge <= int(spans[1]["startTimeUnixNano"]) <= time.time_ns() + marge


def test_trace_garde_les_erreurs_sans_les_donnees(neuf):
    secret = "jean.dupont@exemple.fr"
    neuf.appeler("audit_securite_nemea_rust", {"payload": secret})
    appeler(neuf, chemin=f"../{secret}.png")
    for methode, params in ((secret, {}), ("tools/call", {"name": secret})):
        with pytest.raises(pont.ErreurJsonRpc):
            neuf.requete(methode, params)
    charge = audit.exporter_telemetrie(neuf)
    assert secret not in json.dumps(charge, ensure_ascii=False)
    spans = audit.verifier_otlp(charge)[1:]
    erreurs = [audit.lire_attributs(span["attributes"]).get("error.type") for span in spans]
    assert erreurs == [None, "tool_error", "-32601", "-32602"]
    assert [span["status"] for span in spans] == [{}, {"code": 2}, {"code": 2}, {"code": 2}]
    assert [span["name"] for span in spans[2:]] == ["_OTHER", "tools/call"]


def test_trace_bornee_et_stable(neuf):
    for _ in range(140):
        neuf.requete("ping")
    complet = audit.verifier_otlp(audit.exporter_telemetrie(neuf, 128))
    assert len(complet) == 128
    suivant = audit.verifier_otlp(audit.exporter_telemetrie(neuf, 2))
    assert suivant[0] == complet[-1]  # un span réexporté garde ses identifiants et ses dates
    assert suivant[1]["name"] == f"tools/call {audit.OUTIL_TRACE}"
    for limite in (0, 129):
        with pytest.raises(pont.ErreurOutil):
            audit.exporter_telemetrie(neuf, limite)


def test_identifiants_differents_d_un_serveur_a_l_autre(binaire):
    vus = set()
    for _ in range(3):
        with pont.ClientMcpRust(binaire) as client:
            vus |= {span["traceId"] for span in audit.verifier_otlp(audit.exporter_telemetrie(client))}
    assert len(vus) == 3


def _modifier(span: dict, **champs) -> None:
    span.update(champs)


@pytest.mark.parametrize("abimer", [
    lambda s: _modifier(s, traceId="0" * 32), lambda s: _modifier(s, traceId=s["traceId"].upper() + "A"),
    lambda s: _modifier(s, spanId="g" * 16), lambda s: _modifier(s, startTimeUnixNano=1),
    lambda s: _modifier(s, endTimeUnixNano="1"), lambda s: _modifier(s, kind="SPAN_KIND_SERVER"),
    lambda s: s["attributes"].append({"key": "x", "value": {"intValue": 1}}),
    lambda s: s["attributes"].append(s["attributes"][0])])
def test_verificateur_otlp_refuse_les_ecarts(neuf, abimer):
    charge = copy.deepcopy(audit.exporter_telemetrie(neuf))
    abimer(charge["resourceSpans"][0]["scopeSpans"][0]["spans"][0])
    with pytest.raises(ValueError, match="OTLP invalide"):
        audit.verifier_otlp(charge)


def test_verificateur_png_refuse_les_ecarts():
    sain = png_minimal()
    assert audit.verifier_png(sain) == (1, 1)
    for abime in (b"", sain[1:], sain[:-1], sain[:20] + b"\xff" + sain[21:], png_minimal(2)):
        with pytest.raises(ValueError):
            audit.verifier_png(abime)


# --- Latence et commande --------------------------------------------------------------------------------------------------


def test_latence_png_base64_et_otlp_sous_5_ms(binaire):
    mesures = audit.mesurer(100)
    assert 0 < mesures["image_rust"]["mediane"] and 0 < mesures["otlp_rust"]["mediane"]
    assert mesures["total_rust"]["mediane"] < 5_000, audit.formater(mesures)


def test_mesure_refuse_zero_appel():
    with pytest.raises(ValueError):
        audit.mesurer(0)


def test_commande(binaire, tmp_path, capsys):
    image, trace = tmp_path / "carte.png", tmp_path / "trace.json"
    assert audit.principal(["--image", str(image), "--trace", str(trace)]) == 0
    assert audit.verifier_png(image.read_bytes()) and audit.verifier_otlp(json.loads(trace.read_text("utf-8")))
    assert "7 sain(s), 0 alerte(s), 2 actif(s)" in capsys.readouterr().out
    assert audit.principal(["--image", str(tmp_path / "absent" / "carte.png")]) == 2
    assert audit.principal(["--banc", "2"]) == 0
    assert "aller-retour" in capsys.readouterr().out
