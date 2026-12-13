"""Étape 17 : GraphRAG et mémoire relationnelle, 100 % local (networkx, aucun LLM ni appel réseau).

Construction (indexeur.py) : extraction déterministe, à partir d'un lexique fermé (lexique_graphe.json)
et de motifs, d'entités (systèmes, organisations, rôles, codes, délais, documents) et de relations
typées : DEPEND_DE, SOUMIS_A, ESCALADE_VERS (entre entités), DEFINIT (document -> entité de son titre),
MENTIONNE_DANS (entité -> document). Graphe persisté en JSON à côté de l'index (CHROMA_DIR/graphe.json) :
noms d'entités, chemins de documents et numéros de section, jamais le texte des documents.

RGPD et sécurité : le texte est masqué (securite.masquer_pii) avant extraction, seuls les noms du
lexique et les codes / délais deviennent des nœuds, et une section signalée comme injection de prompt
ne crée aucun nœud ni arête (empoisonnement du graphe).

Recherche : depuis les systèmes et codes cités dans la question, parcours d'au plus SAUTS_MAX
relations ; le document qui DÉFINIT une entité atteinte est un « document pont ». Au plus PONTS_MAX
ponts, placés après les VERROUILLES premiers résultats, qui ne bougent jamais.

Activation : "graphe": true dans la requête, ou variable GRAPHE=1 (désactivé par défaut)."""
import json
import os
import re
import time
import unicodedata
from pathlib import Path

import networkx as nx

import securite

RACINE = Path(__file__).resolve().parent
BASE = Path(os.environ.get("CHROMA_DIR", RACINE / "chroma_db")).resolve()
LEXIQUE = Path(os.environ.get("LEXIQUE_GRAPHE", RACINE / "lexique_graphe.json"))
ACTIF = os.environ.get("GRAPHE", "0").strip().lower() in ("1", "true", "oui", "on")
SAUTS_MAX = 2     # relations parcourues au plus depuis une entité de la question
PONTS_MAX = 2     # documents ponts ajoutés au plus
VERROUILLES = 3   # premiers résultats de la recherche jamais déplacés
VERSION_GRAPHE = 1
RELATIONS_PARCOURUES = ("DEPEND_DE", "SOUMIS_A")  # les rôles et les délais ne servent jamais de relais

_lexiques = {}  # {chemin: (mtime, Lexique)}
_graphes = {}   # {chemin: (mtime, graphe)}


def normaliser(texte):
    """Minuscules, sans accents, apostrophes droites : « Véga » = « vega »."""
    texte = unicodedata.normalize("NFKD", texte.replace("’", "'").lower())
    return "".join(c for c in texte if not unicodedata.combining(c))


def _mots(texte):
    """Mots normalisés, pluriel simple retiré."""
    return {m[:-1] if len(m) > 3 and m.endswith("s") else m for m in re.findall(r"\w+", normaliser(texte))}


class Lexique:
    def __init__(self, donnees):
        self.entites = []  # (motif compilé, type, nom canonique)
        for type_entite, noms in donnees["entites"].items():
            for nom, alias in noms.items():
                formes = "|".join(re.escape(normaliser(a)) for a in [nom, *alias])
                self.entites.append((re.compile(rf"(?<![\w-])(?:{formes})(?![\w-])"), type_entite, nom))
        self.code = re.compile(donnees["motifs"]["code"])
        self.delai = re.compile(donnees["motifs"]["delai"], re.I)
        self.relations = {r: re.compile("|".join(motifs)) for r, motifs in donnees["relations"].items()}
        self.negation = re.compile(donnees["negation"])
        self.generiques = set(donnees.get("mots_generiques_titre", []))

    def reperer(self, texte):
        """[(position dans le texte normalisé, type, nom)] triées par position."""
        norme = normaliser(texte)
        trouvees = [(m.start(), t, nom) for motif, t, nom in self.entites for m in motif.finditer(norme)]
        majuscules = unicodedata.normalize("NFKD", texte)
        majuscules = "".join(c for c in majuscules if not unicodedata.combining(c))
        trouvees += [(m.start(), "code", m.group(0)) for m in self.code.finditer(majuscules)]
        return sorted(trouvees)


def lexique(chemin=None):
    chemin = Path(chemin or LEXIQUE)
    mtime = chemin.stat().st_mtime_ns
    cache = _lexiques.get(chemin)
    if cache is None or cache[0] != mtime:
        cache = _lexiques[chemin] = (mtime, Lexique(json.loads(chemin.read_text(encoding="utf-8"))))
    return cache[1]


# --------------------------------------------------------------------------- extraction

def _phrases(texte):
    """Phrases du texte courant (les tableaux sont traités à part)."""
    courant = "\n".join(l for l in texte.split("\n") if not l.lstrip().startswith(("|", "#", "[Page ")))
    return [p.strip() for p in re.split(r"(?<=[.!?])\s+|\n+|;", courant) if p.strip()]


def _tableaux(texte):
    """[(en-têtes, [lignes de cellules])] des tableaux Markdown."""
    blocs, en_cours = [], []
    for ligne in [*texte.split("\n"), ""]:
        if ligne.lstrip().startswith("|"):
            en_cours.append([c.strip() for c in ligne.strip().strip("|").split("|")])
        elif en_cours:
            if len(en_cours) > 2:
                blocs.append((en_cours[0], en_cours[2:]))
            en_cours = []
    return blocs


def _relations_phrase(phrase, principale, lex):
    """(sujet, relation, objet) d'une phrase. principale : (type, nom) de l'entité du titre, ou None."""
    norme = normaliser(phrase).rstrip(" .!?")
    if lex.negation.search(norme):
        return []
    entites = lex.reperer(phrase)
    sortie = []
    for relation in ("DEPEND_DE", "SOUMIS_A", "ESCALADE_VERS"):
        declencheur = lex.relations[relation].search(norme)
        if not declencheur:
            continue
        cible = {"DEPEND_DE": "systeme", "SOUMIS_A": "code", "ESCALADE_VERS": "role"}[relation]
        avant = [n for pos, t, n in entites if t == "systeme" and pos < declencheur.start()]
        apres = [n for pos, t, n in entites if t == cible and pos >= declencheur.start()]
        sujet = principale
        if relation == "DEPEND_DE":
            if avant and apres:  # « X dépend de Y »
                sujet, objets = ("systeme", avant[-1]), apres
            else:                # « les règlements passent par Y », « Y, dont X dépend »
                objets = [n for _, t, n in entites if t == "systeme"]
        else:
            objets = apres
            if relation == "SOUMIS_A" and avant:
                sujet = ("systeme", avant[-1])
        if sujet:
            sortie += [(sujet, relation, (cible, o)) for o in objets if (cible, o) != sujet]
    return sortie


def _relations_tableau(entetes, lignes, principale, lex):
    sortie = []
    for colonne, entete in enumerate(entetes):
        norme = normaliser(entete)
        for relation, mot, cible in (("DEPEND_DE", "depend", "systeme"), ("SOUMIS_A", "classe", "code"),
                                     ("ESCALADE_VERS", "escalade", "role")):
            if mot not in norme or not principale:
                continue
            for ligne in lignes:
                if colonne < len(ligne):
                    sortie += [(principale, relation, (cible, n)) for _, t, n in lex.reperer(ligne[colonne])
                               if t == cible and (cible, n) != principale]
    return sortie


def _identifiant(entite):
    return f"{entite[0]}:{entite[1]}"


def construire(sections, chemin_lexique=None):
    """Graphe d'une base. sections : itérable de (source, numéro de section, texte, suspecte).
    La première section d'un document porte son titre « # »."""
    lex = lexique(chemin_lexique)
    graphe = nx.MultiDiGraph()
    principales = {}

    def noeud(entite, **attributs):
        identifiant = _identifiant(entite)
        if identifiant not in graphe:
            graphe.add_node(identifiant, type=entite[0], nom=entite[1])
        graphe.nodes[identifiant].update(attributs)
        return identifiant

    def arete(de, vers, relation, source, section):
        if not graphe.has_edge(de, vers, key=relation):
            graphe.add_edge(de, vers, key=relation, source=source, section=section)

    for source, section, texte, suspecte in sections:
        if suspecte:
            continue
        texte = securite.masquer_pii(re.sub(r"\A\[(?:Dossier|Document)[^\n]*\]\n", "", texte))[0]
        document = noeud(("document", source))
        if source not in principales:
            titre = re.search(r"(?m)^# +(.+)$", texte)
            titre = titre.group(1) if titre else Path(source).stem.replace("_", " ")
            sujets = [(t, n) for _, t, n in lex.reperer(titre) if t in ("systeme", "code")]
            principales[source] = sujets[0] if sujets else None
            if principales[source]:
                reste = _mots(titre) - _mots(principales[source][1]) - {m for g in lex.generiques for m in _mots(g)}
                cible = noeud(principales[source], categorie=sorted(reste))
                arete(document, cible, "DEFINIT", source, section)
        principale = principales[source]
        for _, t, nom in lex.reperer(texte):
            arete(noeud((t, nom)), document, "MENTIONNE_DANS", source, section)
        for delai in lex.delai.findall(texte):
            arete(noeud(("delai", delai.lower())), document, "MENTIONNE_DANS", source, section)
        relations = [r for phrase in _phrases(texte) for r in _relations_phrase(phrase, principale, lex)]
        relations += [r for tableau in _tableaux(texte) for r in _relations_tableau(*tableau, principale, lex)]
        for phrase in _phrases(texte):
            if lex.relations["DEFINIT"].search(normaliser(phrase)):
                for _, t, nom in lex.reperer(phrase):
                    if t == "code":
                        arete(document, noeud((t, nom)), "DEFINIT", source, section)
        for sujet, relation, objet in relations:
            arete(noeud(sujet), noeud(objet), relation, source, section)
    return graphe


def chemin_graphe(collection):
    return BASE / ("graphe.json" if collection == "documents" else f"graphe_{collection}.json")


def enregistrer(graphe, collection):
    donnees = {"version": VERSION_GRAPHE, "collection": collection,
               "noeuds": [{"id": n, **graphe.nodes[n]} for n in sorted(graphe.nodes)],
               "aretes": sorted(({"de": u, "vers": v, "type": k, **d} for u, v, k, d in
                                 graphe.edges(keys=True, data=True)), key=lambda a: (a["de"], a["vers"], a["type"]))}
    chemin = chemin_graphe(collection)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    temporaire = chemin.with_suffix(".tmp")
    temporaire.write_text(json.dumps(donnees, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(temporaire, chemin)
    return chemin


def supprimer(collection):
    chemin_graphe(collection).unlink(missing_ok=True)


def charger(collection):
    """Graphe de la collection (relu si le fichier change), None s'il n'existe pas."""
    chemin = chemin_graphe(collection)
    try:
        mtime = chemin.stat().st_mtime_ns
    except FileNotFoundError:
        return None
    cache = _graphes.get(chemin)
    if cache is None or cache[0] != mtime:
        donnees = json.loads(chemin.read_text(encoding="utf-8"))
        if donnees.get("version") != VERSION_GRAPHE:
            return None
        graphe = nx.MultiDiGraph()
        for n in donnees["noeuds"]:
            graphe.add_node(n["id"], **{k: v for k, v in n.items() if k != "id"})
        for a in donnees["aretes"]:
            graphe.add_edge(a["de"], a["vers"], key=a["type"], source=a["source"], section=a["section"])
        cache = _graphes[chemin] = (mtime, graphe)
    return cache[1]


# --------------------------------------------------------------------------- traversée

def _voisins(graphe, noeud):
    """(voisin, libellé de l'arête, sens direct) par les relations parcourues, dans les deux sens."""
    for _, v, k in graphe.out_edges(noeud, keys=True):
        if k in RELATIONS_PARCOURUES:
            yield v, f"{graphe.nodes[noeud]['nom']} -{k}-> {graphe.nodes[v]['nom']}", True
    for u, _, k in graphe.in_edges(noeud, keys=True):
        if k == "DEPEND_DE":  # « qu'est-ce qui dépend de X ? » ; jamais à rebours de SOUMIS_A (nœud commun à tout)
            yield u, f"{graphe.nodes[u]['nom']} -{k}-> {graphe.nodes[noeud]['nom']}", False


def traverser(graphe, question, chemin_lexique=None, sauts_max=SAUTS_MAX):
    """(entités de la question, documents candidats du plus au moins utile). Un candidat :
    {source, sauts, chemin, entite}. Ordre : fiche d'une entité citée, puis chemins passant par un
    système dont la catégorie (titre de sa fiche) est citée dans la question, puis sens direct (« X
    dépend de ? ») avant le sens inverse (« qui dépend de X ? »), puis nombre de sauts. Un chemin ne
    change jamais de sens : X -> Y <- Z ne fait pas de Z un voisin utile de X."""
    lex = lexique(chemin_lexique)
    departs = list(dict.fromkeys((t, n) for _, t, n in lex.reperer(question) if t in ("systeme", "code")))
    departs = [d for d in departs if _identifiant(d) in graphe]
    mots_question = _mots(question)
    cites = {_identifiant(d) for d in departs}
    atteints = {n: (0, 1, 0, 0, [f"{graphe.nodes[n]['nom']} (cité dans la question)"]) for n in cites}
    for sens_direct in (True, False):
        front = [(_identifiant(d), 1, []) for d in departs]  # (nœud, hors catégorie, chemin)
        for saut in range(1, sauts_max + 1):
            suivant = []
            for courant, hors, chemin in front:
                for voisin, libelle, direct in _voisins(graphe, courant):
                    if direct != sens_direct or voisin in cites:
                        continue
                    categorie = set(graphe.nodes[voisin].get("categorie", []))
                    etat = (1, 0 if categorie & mots_question else hors, int(not direct), saut,
                            [*chemin, libelle])
                    if voisin not in atteints or etat[:4] < atteints[voisin][:4]:
                        atteints[voisin] = etat
                        suivant.append((voisin, etat[1], etat[4]))
            front = suivant
    candidats = []
    for noeud, (indirect, hors, rebours, sauts, chemin) in atteints.items():
        for document, _, k in graphe.in_edges(noeud, keys=True):
            if k == "DEFINIT":
                source = graphe.nodes[document]["nom"]
                candidats.append(((indirect, hors, rebours, sauts, source), {
                    "source": source, "sauts": sauts, "chemin": chemin, "entite": graphe.nodes[noeud]["nom"]}))
    ordonnes, vus = [], set()
    for _, c in sorted(candidats, key=lambda x: x[0]):
        if c["source"] not in vus:
            vus.add(c["source"])
            ordonnes.append(c)
    return [n for _, n in departs], ordonnes


def _passage(source, question, morceaux):
    """Meilleur passage d'un document pont : l'enfant qui partage le plus de mots avec la question."""
    du_document = [(t, m) for t, m in morceaux if m["source"] == source]
    if not du_document:
        return None
    mots_question = _mots(question)
    texte, meta = max(du_document, key=lambda tm: (len(_mots(tm[0].split("]\n", 1)[-1]) & mots_question),
                                                   -tm[1]["morceau"]))
    resultat = {k: v for k, v in meta.items() if k != "texte_parent"}
    if "texte_parent" in meta:
        return {**resultat, "enfant": texte, "extrait": meta["texte_parent"]}
    return {**resultat, "extrait": texte}


def enrichir(question, resultats, nombre, morceaux, collection, chemin_lexique=None):
    """(résultats, bloc « graphe »). Les VERROUILLES premiers résultats ne bougent pas ; au plus
    PONTS_MAX documents ponts les suivent, avant le reste de la recherche. Aucun pont si
    nombre <= VERROUILLES, sans résultat, sans graphe ou sans entité reconnue dans la question.
    morceaux : [(texte indexé, métadonnées)] de la base. Les listes reçues ne sont pas modifiées."""
    t0 = time.perf_counter()
    bloc = {"entites_question": [], "ponts": [], "latence_ms": 0.0}
    places = min(PONTS_MAX, nombre - VERROUILLES)
    graphe = charger(collection) if resultats and places > 0 else None
    if graphe is not None:
        bloc["entites_question"], candidats = traverser(graphe, question, chemin_lexique)
        tete, reste = resultats[:VERROUILLES], resultats[VERROUILLES:]
        presents = {r["source"] for r in tete}
        ponts = []
        for c in candidats:
            if len(ponts) >= places:
                break
            if c["source"] in presents:
                continue
            deja = next((r for r in reste if r["source"] == c["source"]), None)
            pont = dict(deja) if deja else _passage(c["source"], question, morceaux)
            if pont is None:
                continue
            if not deja:
                pont.update(provenance="graphe", score_rrf=None, rang_semantique=None, rang_mots_cles=None)
            pont["chemin_graphe"] = c["chemin"]
            ponts.append(pont)
            bloc["ponts"].append({k: c[k] for k in ("source", "sauts", "chemin")})
        if ponts:
            sources = {p["source"] for p in ponts}
            resultats = [*tete, *ponts, *(r for r in reste if r["source"] not in sources)][:nombre]
    bloc["latence_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return resultats, bloc
