"""Cache sémantique persistant : une question proche d'une question récente (même sens, mêmes
filtres) reçoit le résultat déjà calculé, sans relancer la recherche ni le Cross-Encoder.

- La question est convertie en vecteur par le modèle d'embedding du moteur (ONNX, déjà chargé) :
  aucun modèle ni dépendance en plus.
- Le résultat du cache est servi si : similarité cosinus >= CACHE_SEUIL (0,94) avec une question
  posée il y a moins de CACHE_TTL_S secondes (24 h), mêmes filtres (collection, mode, nombre,
  reranker, un passage par document, modèle d'embedding) et **mêmes chiffres, codes et noms propres**.
- Ce dernier verrou est indispensable : « ticket P1 » et « ticket P2 » ont une similarité de 0,943
  avec le modèle multilingue, au-dessus du seuil. Sans lui, le cache renverrait le délai du P1 à qui
  demande celui du P2. Il ne peut que refuser un résultat du cache, jamais en servir un.
- Stockage : SQLite (bibliothèque standard), à côté de l'index (CHROMA_DIR/cache_semantique.sqlite),
  avec une copie en mémoire pour la comparaison (un produit matriciel numpy). La question en clair
  n'est pas stockée : seulement son vecteur, ses chiffres et noms propres, et le résultat.
- Invalidation : indexeur.py appelle invalider() après chaque réindexation ; un compteur de
  génération dans la base prévient les autres processus (API, serveur MCP), qui rechargent leur
  copie en mémoire à la requête suivante.

Variables : CACHE_SEMANTIQUE=0 (désactivé), CACHE_SEUIL, CACHE_TTL_S, CACHE_TAILLE_MAX, CACHE_DB."""
import json
import os
import re
import sqlite3
import threading
import time
import unicodedata
from pathlib import Path

import numpy as np

RACINE = Path(__file__).resolve().parent
FICHIER = Path(os.environ.get("CACHE_DB")
               or Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")) / "cache_semantique.sqlite").resolve()
ACTIF = os.environ.get("CACHE_SEMANTIQUE", "1").lower() not in ("0", "false", "non", "off")
SEUIL = float(os.environ.get("CACHE_SEUIL", "0.94"))
TTL_S = float(os.environ.get("CACHE_TTL_S", "86400"))
TAILLE_MAX = int(os.environ.get("CACHE_TAILLE_MAX", "2000"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS entrees (
    id INTEGER PRIMARY KEY,
    filtres TEXT NOT NULL,        -- JSON trié : collection, mode, nombre, reranker, etc.
    collection TEXT NOT NULL,
    discriminants TEXT NOT NULL,  -- chiffres, codes et noms propres de la question
    vecteur BLOB NOT NULL,        -- float32, normalisé
    resultat TEXT NOT NULL,       -- JSON
    cree REAL NOT NULL            -- horodatage UNIX
);
CREATE INDEX IF NOT EXISTS entrees_cree ON entrees (cree);
CREATE TABLE IF NOT EXISTS meta (cle TEXT PRIMARY KEY, valeur INTEGER NOT NULL);
INSERT OR IGNORE INTO meta VALUES ('generation', 0);
"""


def discriminants(question):
    """Chiffres, codes et noms propres de la question (« P1 », « 250 », « PRO-27 », « Lyon »,
    « Argent »), sans accents ni casse. Le premier mot n'est retenu que s'il contient un chiffre
    (sa majuscule est celle du début de phrase)."""
    garde = set()
    for i, jeton in enumerate(re.findall(r"\w+(?:-\w+)*", question)):
        if any(c.isdigit() for c in jeton) or (i > 0 and any(c.isupper() for c in jeton)):
            jeton = unicodedata.normalize("NFKD", jeton.lower())
            garde.add("".join(c for c in jeton if not unicodedata.combining(c)))
    return "|".join(sorted(garde))


def cle_filtres(filtres):
    return json.dumps(filtres, sort_keys=True, ensure_ascii=False)


class CacheSemantique:
    def __init__(self, fichier=FICHIER, seuil=SEUIL, ttl_s=TTL_S, taille_max=TAILLE_MAX):
        self.fichier, self.seuil, self.ttl_s, self.taille_max = Path(fichier), seuil, ttl_s, taille_max
        self._verrou = threading.Lock()  # le serveur HTTP traite les requêtes en parallèle
        self._db = None
        self._generation = None
        self._seaux = {}  # {clé de filtres: {"vecteurs": matrice (n, d), "disc", "cree", "resultats": listes}}

    def _connexion(self):
        if self._db is None:
            self.fichier.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(self.fichier, check_same_thread=False, timeout=5)
            self._db.execute("PRAGMA journal_mode=WAL")  # lectures et écriture simultanées entre processus
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)
        return self._db

    def _synchroniser(self):
        """Recharge la copie en mémoire si la génération a changé (réindexation, même dans un autre processus)."""
        generation = self._connexion().execute("SELECT valeur FROM meta WHERE cle = 'generation'").fetchone()[0]
        if generation != self._generation:
            self._recharger(generation)

    def _recharger(self, generation):
        db = self._connexion()
        db.execute("DELETE FROM entrees WHERE cree < ?", (time.time() - self.ttl_s,))
        db.commit()
        lignes = {}
        for filtres, disc, blob, resultat, cree in db.execute(
                "SELECT filtres, discriminants, vecteur, resultat, cree FROM entrees ORDER BY id"):
            seau = lignes.setdefault(filtres, {"vecteurs": [], "disc": [], "cree": [], "resultats": []})
            seau["vecteurs"].append(np.frombuffer(blob, dtype=np.float32))
            seau["disc"].append(disc)
            seau["cree"].append(cree)
            seau["resultats"].append(resultat)
        for seau in lignes.values():
            seau["vecteurs"] = np.vstack(seau["vecteurs"])
        self._seaux, self._generation = lignes, generation

    def trouver(self, vecteur, question, filtres):
        """(résultat, similarité) de l'entrée valide la plus proche, ou None."""
        disc = discriminants(question)
        with self._verrou:
            self._synchroniser()
            seau = self._seaux.get(cle_filtres(filtres))
            if not seau:
                return None
            similarites = seau["vecteurs"] @ np.asarray(vecteur, dtype=np.float32)
            candidats = np.flatnonzero(similarites >= self.seuil)
            limite = time.time() - self.ttl_s
            for i in candidats[np.argsort(-similarites[candidats])]:
                if seau["cree"][i] >= limite and seau["disc"][i] == disc:
                    return json.loads(seau["resultats"][i]), float(similarites[i])
        return None

    def ajouter(self, vecteur, question, filtres, resultat):
        cle, disc = cle_filtres(filtres), discriminants(question)
        vecteur = np.asarray(vecteur, dtype=np.float32)
        texte, maintenant = json.dumps(resultat, ensure_ascii=False), time.time()
        with self._verrou:
            self._synchroniser()
            db = self._db
            db.execute("INSERT INTO entrees (filtres, collection, discriminants, vecteur, resultat, cree) "
                       "VALUES (?, ?, ?, ?, ?, ?)",
                       (cle, filtres.get("collection", ""), disc, vecteur.tobytes(), texte, maintenant))
            trop = db.execute("SELECT COUNT(*) FROM entrees").fetchone()[0] - self.taille_max
            if trop > 0:  # les plus anciennes entrées partent en premier
                db.execute("DELETE FROM entrees WHERE id IN (SELECT id FROM entrees ORDER BY cree LIMIT ?)", (trop,))
            db.commit()
            if trop > 0:
                self._recharger(self._generation)
                return
            seau = self._seaux.setdefault(cle, {"vecteurs": np.empty((0, vecteur.size), np.float32),
                                                "disc": [], "cree": [], "resultats": []})
            seau["vecteurs"] = np.vstack([seau["vecteurs"], vecteur])
            seau["disc"].append(disc)
            seau["cree"].append(maintenant)
            seau["resultats"].append(texte)

    def invalider(self, collection=None):
        """Supprime les entrées d'une collection (ou toutes) et prévient les autres processus.
        Renvoie le nombre d'entrées supprimées."""
        with self._verrou:
            db = self._connexion()
            if collection is None:
                supprimees = db.execute("DELETE FROM entrees").rowcount
            else:
                supprimees = db.execute("DELETE FROM entrees WHERE collection = ?", (collection,)).rowcount
            db.execute("UPDATE meta SET valeur = valeur + 1 WHERE cle = 'generation'")
            db.commit()
            self._generation = None  # rechargement à la prochaine requête
        return supprimees

    def taille(self):
        with self._verrou:
            self._synchroniser()
            return sum(len(s["disc"]) for s in self._seaux.values())


_cache = None


def cache():
    """Cache partagé par tout le processus, ouvert au premier usage."""
    global _cache
    if _cache is None:
        _cache = CacheSemantique()
    return _cache


def trouver(vecteur, question, filtres):
    return cache().trouver(vecteur, question, filtres)


def ajouter(vecteur, question, filtres, resultat):
    cache().ajouter(vecteur, question, filtres, resultat)


def invalider(collection=None):
    return cache().invalider(collection)


def etat():
    """Configuration et taille du cache, pour GET /metrics."""
    return {"actif": ACTIF, "entrees": cache().taille() if ACTIF else 0, "seuil": SEUIL, "ttl_s": TTL_S}
