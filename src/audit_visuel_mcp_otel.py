"""Audit visuel et télémétrie du serveur MCP natif (étape 110, v2.0) : recevoir l'image, la vérifier, exporter les traces.

    from src.audit_visuel_mcp_otel import capturer_audit, exporter_telemetrie
    from src.mcp_rust_bridge import ClientMcpRust
    with ClientMcpRust() as client:
        audit = capturer_audit(client, [("Audit Z3", "SAIN")])
        audit.png                                         # octets d'un fichier PNG, vérifiés
        exporter_telemetrie(client)                       # charge OTLP/JSON, prête pour POST /v1/traces

Tout est produit en Rust (`rust_core/src/audit_visuel_otel.rs`). Ce module contrôle ce qui arrive, sans rien partager avec
l'encodeur : le PNG est décompressé par `zlib`, la trace est relue champ par champ.

Limites.
- La carte montre les invariants de ce serveur. Une tuile ajoutée par l'appelant est marquée DECLARE : le serveur ne lance
  pas Z3 et ne vérifie pas ce qu'on lui déclare.
- `chemin` ne lit que des PNG, sous le dossier `GNJ_MCP_IMAGE_DIR` du serveur. Sans cette variable, tout est refusé.
- La télémétrie garde les 128 dernières requêtes en mémoire et n'envoie rien. Chaque requête a sa propre trace : le contexte
  d'un appelant (`traceparent`) n'est pas repris.

Commande : `python -m src.audit_visuel_mcp_otel [--image CARTE.png] [--trace TRACE.json] [--banc N]`."""

from __future__ import annotations

import argparse
import base64
import json
import re
import struct
import sys
import time
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.mcp_rust_bridge import ClientMcpRust, ErreurOutil, ErreurPont, _resumer

VERSION, ETAPE = "2.0.0", 110
OUTIL_IMAGE, OUTIL_TRACE = "capturer_audit_visuel_rust", "exporter_telemetrie_otel_rust"
VARIABLE_IMAGES = "GNJ_MCP_IMAGE_DIR"
ETATS = ("SAIN", "ALERTE", "ACTIF")
SIGNATURE = b"\x89PNG\r\n\x1a\n"
OCTETS_PAR_PIXEL = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}  # canaux, par type de couleur PNG
TRACE_ID, SPAN_ID = re.compile(r"(?!0{32})[0-9a-f]{32}"), re.compile(r"(?!0{16})[0-9a-f]{16}")
TYPES_ATTRIBUT = {"stringValue": str, "boolValue": bool, "intValue": str, "doubleValue": (int, float)}


@dataclass(frozen=True)
class AuditVisuel:
    """Image rendue par le serveur, vérifiée, avec le résumé qui l'accompagne."""

    png: bytes
    largeur: int
    hauteur: int
    details: dict[str, Any]


def verifier_png(octets: bytes) -> tuple[int, int]:
    """Contrôle un PNG jusqu'aux pixels (blocs, CRC, décompression, taille) et rend ses dimensions. `ValueError` sinon."""
    if not octets.startswith(SIGNATURE):
        raise ValueError("signature PNG absente")
    position, blocs = len(SIGNATURE), []
    while position < len(octets):
        if len(octets) < position + 12:
            raise ValueError("bloc PNG tronqué")
        longueur, genre = struct.unpack_from(">I4s", octets, position)
        corps = octets[position + 4:position + 8 + longueur]
        somme = octets[position + 8 + longueur:position + 12 + longueur]
        if len(somme) != 4 or zlib.crc32(corps) != int.from_bytes(somme, "big"):
            raise ValueError(f"CRC faux ou bloc tronqué : {genre!r}")
        blocs.append((genre, corps[4:]))
        position += 12 + longueur
    genres = [genre for genre, _ in blocs]
    if len(blocs) < 3 or genres[0] != b"IHDR" or genres[-1] != b"IEND" or len(blocs[0][1]) != 13 or b"IDAT" not in genres:
        raise ValueError("blocs PNG manquants ou mal placés")
    largeur, hauteur, profondeur, couleur, _, _, entrelace = struct.unpack(">IIBBBBB", blocs[0][1])
    try:
        pixels = zlib.decompress(b"".join(contenu for genre, contenu in blocs if genre == b"IDAT"))
    except zlib.error as e:
        raise ValueError(f"pixels illisibles : {e}") from e
    ligne = 1 + (largeur * profondeur * OCTETS_PAR_PIXEL.get(couleur, 0) + 7) // 8
    if not entrelace and len(pixels) != hauteur * ligne:
        raise ValueError("nombre de pixels inattendu")
    return largeur, hauteur


def verifier_otlp(charge: dict[str, Any]) -> list[dict[str, Any]]:
    """Contrôle une charge OTLP/JSON (`resourceSpans`, `scopeSpans`, `spans`) et rend ses spans. `ValueError` sinon."""

    def exiger(condition: object, cause: str) -> None:
        if not condition:
            raise ValueError(f"OTLP invalide : {cause}")

    def attributs(liste: list[dict[str, Any]]) -> dict[str, Any]:
        for attribut in liste:
            exiger(set(attribut) == {"key", "value"} and len(attribut["value"]) == 1, "attribut mal formé")
            (genre, valeur), = attribut["value"].items()
            exiger(genre in TYPES_ATTRIBUT and isinstance(valeur, TYPES_ATTRIBUT[genre]), f"type de {attribut['key']}")
            exiger(genre != "intValue" or re.fullmatch(r"-?\d+", valeur), f"entier de {attribut['key']}")
        lus = lire_attributs(liste)
        exiger(len(lus) == len(liste), "attribut répété")
        return lus

    exiger(set(charge) == {"resourceSpans"}, "resourceSpans attendu seul à la racine")
    spans = []
    for ressource in charge["resourceSpans"]:
        exiger(attributs(ressource["resource"]["attributes"]).get("service.name"), "service.name absent")
        for portee in ressource["scopeSpans"]:
            exiger(portee["scope"]["name"], "portée sans nom")
            for span in portee["spans"]:
                exiger(TRACE_ID.fullmatch(span["traceId"]), "traceId : 32 chiffres hexadécimaux, non nul")
                exiger(SPAN_ID.fullmatch(span["spanId"]), "spanId : 16 chiffres hexadécimaux, non nul")
                exiger(span["name"] and span["kind"] in range(1, 6), "nom ou genre du span")
                debut, fin = span["startTimeUnixNano"], span["endTimeUnixNano"]
                exiger(isinstance(debut, str) and isinstance(fin, str) and debut.isdecimal() and fin.isdecimal(),
                       "les dates sont des entiers écrits en chaînes")
                exiger(0 < int(debut) <= int(fin), "fin avant le début")
                exiger(span["status"].get("code", 0) in (0, 1, 2), "code de statut")
                attributs(span["attributes"])
                spans.append(span)
    exiger(len({span["spanId"] for span in spans}) == len(spans), "spanId répété")
    return spans


def lire_attributs(liste: list[dict[str, Any]]) -> dict[str, Any]:
    """Attributs OTLP en dictionnaire ; un `intValue` redevient un entier."""
    return {attribut["key"]: int(valeur) if genre == "intValue" else valeur
            for attribut in liste for genre, valeur in attribut["value"].items()}


def capturer_audit(client: ClientMcpRust, panneaux: Iterable[tuple[str, str]] = (), *,
                   chemin: str | None = None) -> AuditVisuel:
    """Demande la carte d'état, avec des tuiles `(nom, état)` en plus, ou le PNG `chemin` du dossier autorisé.

    `ErreurOutil` si le serveur refuse l'appel, `ErreurPont` si l'image reçue n'est pas celle annoncée."""
    arguments: dict[str, Any] = {} if chemin is None else {"chemin": chemin}
    if tuiles := [{"nom": nom, "etat": etat} for nom, etat in panneaux]:
        arguments["panneaux"] = tuiles
    resultat = client.requete("tools/call", {"name": OUTIL_IMAGE, "arguments": arguments})
    if resultat["isError"]:
        raise ErreurOutil(resultat["content"][0]["text"])
    images = [bloc for bloc in resultat["content"] if bloc["type"] == "image"]
    details = resultat["structuredContent"]
    try:
        (image,) = images
        png = base64.b64decode(image["data"], validate=True)
        dimensions = verifier_png(png)
    except ValueError as e:
        raise ErreurPont(f"image illisible : {e}") from e
    if (image["mimeType"], *dimensions, len(png)) != ("image/png", details["largeur"], details["hauteur"],
                                                      details["octets_png"]):
        raise ErreurPont("l'image reçue n'est pas celle annoncée")
    return AuditVisuel(png, *dimensions, details)


def exporter_telemetrie(client: ClientMcpRust, limite: int = 32) -> dict[str, Any]:
    """Traces des `limite` dernières requêtes du serveur, vérifiées."""
    charge = client.appeler(OUTIL_TRACE, {"limite": limite})
    try:
        verifier_otlp(charge)
    except (ValueError, KeyError, TypeError) as e:
        raise ErreurPont(f"trace refusée : {e!r}") from e
    return charge


def mesurer(appels: int = 500) -> dict[str, Any]:
    """Latences en µs. `image_rust` et `otlp_rust` sont mesurées par le serveur ; les allers-retours, par ce client."""
    if appels < 1:
        raise ValueError("appels doit valoir au moins 1")
    series: dict[str, list[float]] = {nom: [] for nom in ("image_rust", "otlp_rust", "total_rust", "image_mcp", "otlp_mcp")}
    with ClientMcpRust() as client:
        for tour in range(-min(10, appels), appels):  # les tours négatifs chauffent les caches
            depart = time.perf_counter()
            image = client.requete("tools/call", {"name": OUTIL_IMAGE, "arguments": {}})
            milieu = time.perf_counter()
            client.appeler(OUTIL_TRACE, {"limite": 32})
            fin = time.perf_counter()
            (dernier,) = verifier_otlp(client.appeler(OUTIL_TRACE, {"limite": 1}))  # le span de l'export précédent
            if tour >= 0:
                image_us = image["structuredContent"]["latence_us"]
                otlp_us = lire_attributs(dernier["attributes"])["gnj.latency_us"]
                for nom, valeur in (("image_rust", image_us), ("otlp_rust", otlp_us), ("total_rust", image_us + otlp_us),
                                    ("image_mcp", (milieu - depart) * 1e6), ("otlp_mcp", (fin - milieu) * 1e6)):
                    series[nom].append(valeur)
    return {"version": VERSION, "appels": appels, **{nom: _resumer(valeurs) for nom, valeurs in series.items()}}


def formater(mesures: dict[str, Any]) -> str:
    titres = {"image_rust": "Carte PNG + base64, en Rust", "otlp_rust": "Trace OTLP de 32 requêtes, en Rust",
              "total_rust": "Les deux, en Rust", "image_mcp": "Image par MCP, aller-retour",
              "otlp_mcp": "Trace par MCP, aller-retour"}
    lignes = [f"Audit visuel et OTLP {mesures['version']}, {mesures['appels']} appels (µs)",
              f"{'Mesure':<40}{'médiane':>10}{'p95':>10}"]
    lignes += [f"{titre:<40}{mesures[nom]['mediane']:>10.1f}{mesures[nom]['p95']:>10.1f}" for nom, titre in titres.items()]
    return "\n".join(lignes)


def principal(arguments: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description="Carte d'état et traces OpenTelemetry du serveur MCP natif")
    analyseur.add_argument("--image", type=Path, help="écrit la carte d'état dans ce fichier PNG")
    analyseur.add_argument("--trace", type=Path, help="écrit la trace OTLP/JSON dans ce fichier")
    analyseur.add_argument("--banc", type=int, metavar="N", help="mesure N appels")
    options = analyseur.parse_args(arguments)
    try:
        if options.banc is not None:
            print(formater(mesurer(options.banc)))
            return 0
        with ClientMcpRust() as client:
            audit = capturer_audit(client)
            charge = exporter_telemetrie(client)
        if options.image:
            options.image.write_bytes(audit.png)
        if options.trace:
            options.trace.write_text(json.dumps(charge, ensure_ascii=False), encoding="utf-8")
    except (ValueError, OSError, ErreurPont) as erreur:
        print(f"Erreur : {erreur}", file=sys.stderr)
        return 2
    print(f"{audit.details['resume']} PNG {audit.largeur} x {audit.hauteur}, {len(audit.png)} octets ; "
          f"{len(verifier_otlp(charge))} requêtes tracées.")
    return 0


if __name__ == "__main__":
    sys.exit(principal())
