"""Tests de l'étape 18 : porte qualité, rotation des traces, empreintes des modèles, erreurs de l'API.

Lancer : python test_durcissement.py   (code de sortie 1 si échec ; ni index ni modèles nécessaires)"""
import hashlib
import http.client
import os
import sys
import tempfile
import threading
import traceback
from http.server import ThreadingHTTPServer
from pathlib import Path

_TEMP = Path(tempfile.mkdtemp(prefix="rag_durcissement_"))
os.environ["CACHE_DB"] = str(_TEMP / "cache.sqlite")  # avant les imports : lus au chargement des modules
os.environ["TRACES_FICHIER"] = str(_TEMP / "traces.jsonl")

import api_http  # noqa: E402
import eval_rag  # noqa: E402
import modeles  # noqa: E402
import observabilite  # noqa: E402


def _sortie(controles):
    try:
        eval_rag.porte_qualite(controles)
    except SystemExit as fin:
        return fin.code
    return 0


def test_porte_qualite():
    os.environ.pop("SEUIL_HIT3", None)
    seuils = eval_rag.charger_seuils()
    bon = {"hit1": 86.4, "hit3": 100.0, "mrr": 0.932}
    assert _sortie(eval_rag.controles_base(seuils, "hybride", True, bon)) == 0
    for cle, valeur in (("hit1", 77.3), ("hit3", 90.9), ("mrr", 0.89)):
        assert _sortie(eval_rag.controles_base(seuils, "hybride", True, {**bon, cle: valeur})) == 1, cle
    for mode in eval_rag.MODES:  # chaque mode a ses planchers : aucun ne peut réussir sans contrôle
        nul = {"hit1": 0.0, "hit3": 0.0, "mrr": 0.0}
        for reranker in (True, False):
            assert _sortie(eval_rag.controles_base(seuils, mode, reranker, nul)) == 1, (mode, reranker)
    assert _sortie([]) == 1
    assert _sortie([eval_rag.controle("fuites", 1, plafond=0)]) == 1


def test_rotation_des_traces():
    avant = observabilite.TAILLE_MAX_TRACES, observabilite.ARCHIVES_TRACES, observabilite.FICHIER_TRACES
    fichier = _TEMP / "rotation" / "traces.jsonl"
    observabilite.TAILLE_MAX_TRACES, observabilite.ARCHIVES_TRACES, observabilite.FICHIER_TRACES = 200, 5, fichier
    try:
        for i in range(40):
            observabilite._ecrire({"i": i, "remplissage": "x" * 60})
        noms = sorted(f.name for f in fichier.parent.iterdir())
        assert noms == ["traces.jsonl"] + [f"traces.jsonl.{n}" for n in range(1, 6)], noms
        assert all(f.stat().st_size <= 200 for f in fichier.parent.iterdir())
        assert '"i": 39' in fichier.read_text(encoding="utf-8")
    finally:
        observabilite.TAILLE_MAX_TRACES, observabilite.ARCHIVES_TRACES, observabilite.FICHIER_TRACES = avant


def test_modele_altere_refuse():
    attendu = hashlib.sha256(b"modele").hexdigest()
    fichiers = {"m.bin": ("m.bin", attendu)}
    original = modeles.urllib.request.urlretrieve
    modeles.urllib.request.urlretrieve = lambda url, cible: Path(cible).write_bytes(b"altere")
    cache = _TEMP / "modeles"
    try:
        try:
            modeles.telecharger_verifie("depot", "rev", fichiers, cache, "test")
        except RuntimeError:
            pass
        else:
            raise AssertionError("un fichier à l'empreinte inattendue a été accepté")
        assert not list(cache.iterdir())
        (cache / "m.bin").write_bytes(b"modele")  # fichier présent et conforme : aucun téléchargement
        modeles.telecharger_verifie("depot", "rev", fichiers, cache, "test")
    finally:
        modeles.urllib.request.urlretrieve = original


def test_api_401_non_ascii_et_503_sans_detail():
    api_http.API_TOKEN = "jeton-de-test"
    ouvrir = api_http.ouvrir_collection

    def en_panne():
        raise RuntimeError("/chemin/secret/chroma_db introuvable")

    api_http.ouvrir_collection = en_panne
    serveur = ThreadingHTTPServer(("127.0.0.1", 0), api_http.Gestionnaire)
    threading.Thread(target=serveur.serve_forever, daemon=True).start()

    def demander(autorisation):
        connexion = http.client.HTTPConnection("127.0.0.1", serveur.server_address[1], timeout=10)
        connexion.request("GET", "/sante", headers={"Authorization": autorisation})
        reponse = connexion.getresponse()
        return reponse.status, reponse.read().decode("utf-8")
    try:
        assert demander("Bearer é-jeton")[0] == 401
        code, corps = demander("Bearer jeton-de-test")
        assert code == 503 and "secret" not in corps and "detail" not in corps, corps
    finally:
        serveur.shutdown()
        api_http.ouvrir_collection = ouvrir
        api_http.API_TOKEN = ""


def main():
    tests = [test_porte_qualite, test_rotation_des_traces, test_modele_altere_refuse,
             test_api_401_non_ascii_et_503_sans_detail]
    echecs = 0
    for test in tests:
        try:
            test()
            print(f"OK     {test.__name__}")
        except Exception:
            echecs += 1
            print(f"ÉCHEC  {test.__name__}\n{traceback.format_exc()}")
    print(f"{len(tests) - echecs}/{len(tests)} tests réussis")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
