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

Mémoire temporelle (étape 20) : DEPEND_DE, SOUMIS_A, ESCALADE_VERS et A_VALEUR (système -> durée d'un
attribut du lexique) portent valide_depuis, valide_jusqua (exclu), statut ACTIF | REMPLACE | CONTESTE,
date_document, remplace_par et conflit_avec. Une arête par (relation, document, section) ; détection
déterministe à l'indexation (_resoudre), lecture à une date par etat_temporel. La traversée ne suit que
les arêtes en vigueur à date_reference (défaut : aujourd'hui).

Activation : "graphe": true dans la requête, ou variable GRAPHE=1 (désactivé par défaut)."""
import json
import os
import re
import time
import unicodedata
from datetime import date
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
VERSION_GRAPHE = 2
DATE_JOUR = os.environ.get("DATE_JOUR", "")  # fige « aujourd'hui » (évaluations)
TEMPOREL = os.environ.get("TEMPOREL", "0").strip().lower() in ("1", "true", "oui", "on")
SEUIL_RATTACHEMENT = float(os.environ.get("SEUIL_RATTACHEMENT", "2.0"))  # logit du Cross-Encoder
MARGE_RATTACHEMENT = float(os.environ.get("MARGE_RATTACHEMENT", "1.0"))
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

        def motifs(cle):  # sections temporelles, absentes d'un lexique v1.6 : rien n'est alors daté
            return {n: re.compile("|".join(m)) for n, m in donnees.get(cle, {}).items()}
        self.attributs, self.usages, self.questions = motifs("attributs"), motifs("usages"), motifs("questions")
        self.descriptions = donnees.get("descriptions_attributs", {})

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


def _relations_phrase(phrase, principale, lex, negation_admise=False):
    """(sujet, relation, objet) d'une phrase. principale : (type, nom) de l'entité du titre, ou None."""
    norme = normaliser(phrase).rstrip(" .!?")
    if not negation_admise and lex.negation.search(norme):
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


def construire(sections, chemin_lexique=None, dates=None, rattacheur=None):
    """Graphe d'une base. sections : itérable de (source, numéro de section, texte, suspecte).
    La première section d'un document porte son titre « # ». dates : {source: date_document ISO} (jamais
    le mtime) ; rattacheur(phrase, lexique) -> attribut ou None (défaut : Cross-Encoder)."""
    lex = lexique(chemin_lexique)
    graphe = nx.MultiDiGraph()
    principales, textes = {}, {}
    dates, rattacheur = dates or {}, rattacheur or rattacher_par_reranker

    def noeud(entite, **attributs):
        identifiant = _identifiant(entite)
        if identifiant not in graphe:
            graphe.add_node(identifiant, type=entite[0], nom=entite[1])
        graphe.nodes[identifiant].update(attributs)
        return identifiant

    def arete(de, vers, relation, source, section):
        if not graphe.has_edge(de, vers, key=(relation,)):
            graphe.add_edge(de, vers, key=(relation,), source=source, section=section)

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
        textes.setdefault(source, []).append((section, texte))
        for phrase in _phrases(texte):
            if lex.relations["DEFINIT"].search(normaliser(phrase)):
                for _, t, nom in lex.reperer(phrase):
                    if t == "code":
                        arete(document, noeud((t, nom)), "DEFINIT", source, section)
    documents = [(s, dates.get(s), *_faits_document(sorted(t, key=lambda x: x[0]), principales[s], dates.get(s),
                                                     lex, rattacheur)) for s, t in textes.items()]
    for (sujet, relation, qualificatif), liste in _resoudre(documents).items():
        for i in liste:
            de, vers = noeud(sujet), noeud(i["objet"])
            for source, section, date_source in i["sources"]:
                graphe.add_edge(de, vers, key=(relation, source, section, qualificatif), source=source,
                                section=section, date_source=date_source, qualificatif=qualificatif,
                                **{k: i[k] for k in ("valide_depuis", "valide_jusqua", "statut", "date_document",
                                                     "remplace_par", "conflit_avec", "perimee")})
    return graphe


def chemin_graphe(collection):
    return BASE / ("graphe.json" if collection == "documents" else f"graphe_{collection}.json")


def enregistrer(graphe, collection):
    donnees = {"version": VERSION_GRAPHE, "collection": collection,
               "noeuds": [{"id": n, **graphe.nodes[n]} for n in sorted(graphe.nodes)],
               "aretes": sorted(({"de": u, "vers": v, "type": k[0], **d} for u, v, k, d in
                                 graphe.edges(keys=True, data=True)),
                                key=lambda a: (a["de"], a["vers"], a["type"], a["source"], a["section"],
                                               a.get("qualificatif") or "", a.get("valide_depuis") or ""))}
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
            cle = ((a["type"], a["source"], a["section"], a["qualificatif"]) if "statut" in a else (a["type"],))
            graphe.add_edge(a["de"], a["vers"], key=cle,
                            **{k: v for k, v in a.items() if k not in ("de", "vers", "type")})
        cache = _graphes[chemin] = (mtime, graphe)
    return cache[1]


# --------------------------------------------------------------------------- mémoire temporelle (étape 20)

_MOIS = {m: i for i, m in enumerate(("janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout",
                                     "septembre", "octobre", "novembre", "decembre"), 1)}
_DATE = rf"(?:(1er|\d{{1,2}}) ({'|'.join(_MOIS)}) (\d{{4}})|(\d{{1,2}})/(\d{{1,2}})/(\d{{4}}))"
_EFFET = re.compile(rf"(?:\ba compter d[u']|\ba partir d[u']|\bdes le|\bdepuis le|\bprend effet le|"
                    rf"\ben vigueur le|\beffet au) ?{_DATE}")
_EFFET_DOCUMENT = re.compile(rf"(?:\ba compter d[u']|\ba partir d[u']|\bprend effet le|\ben vigueur le|"
                             rf"\beffet au) ?{_DATE}")
# Ce qui suit un de ces marqueurs (jusqu'à la prochaine coupure) est l'ANCIENNE valeur.
_ANCIEN_APRES = re.compile(r"\bau lieu d[eu']s?\b|\ben remplacement d\w*|\ba la place d\w*|\ben lieu et place d\w*|"
                           r"\bsuccede\w* (?:a|au|aux)\b|\bnon plus\b|\bcontre\b(?=[^;]*\bauparavant\b)|"
                           r"\bremplace(?:nt)?\b(?! par\b)")
_ANCIEN_AVANT = re.compile(r"\bremplacee?s? par\b")                 # « X est remplacé par Y »
_PASSE_DE = re.compile(r"\bpass\w+ d(?:e |')(.+?) (?:a|au) ")          # « passe de X à Y »
_NE_PLUS = re.compile(r"(?:\bne\b|\bn').{0,40}?\bplus\b")
_COUPURE = re.compile(r"[,:;]|\bmais\b|\bpour\b|\bpar\b")
_REMPLACEMENT = re.compile(r"\bdesormais\b|\bremplac\w+|\bsuccede\w*")
_REMPLACE_DOCUMENT = re.compile(r"\bremplace(?:nt)? (?:les |la |le |l')(?:\w+ )?(?:dispositions|regles|procedures?|"
                                r"consignes|version)\b")


def aujourd_hui():
    """Date du jour, ou DATE_JOUR (AAAA-MM-JJ) pour rejouer une évaluation à date fixe."""
    return DATE_JOUR or date.today().isoformat()


def _date_effet(norme, motif=_EFFET):
    m = motif.search(norme)
    if not m:
        return None
    jour, mois, annee, j2, m2, a2 = m.groups()
    try:
        if jour:
            return date(int(annee), _MOIS[mois], int(jour.replace("er", ""))).isoformat()
        return date(int(a2), int(m2), int(j2)).isoformat()
    except ValueError:
        return None


def _anciens(norme):
    """(intervalles [début, fin) des anciennes valeurs, la phrase annonce-t-elle un remplacement ?)."""
    def fin(depart):
        coupure = _COUPURE.search(norme, depart)
        return coupure.start() if coupure else len(norme)

    zones = [(m.end(), fin(m.end())) for m in _ANCIEN_APRES.finditer(norme)]
    zones += [(0, m.start()) for m in _ANCIEN_AVANT.finditer(norme)]
    zones += [m.span(1) for m in _PASSE_DE.finditer(norme)]
    ne_plus = _NE_PLUS.search(norme)
    if ne_plus:
        mais = norme.find(" mais ", ne_plus.start())
        zones.append((ne_plus.start(), mais if mais >= 0 else len(norme)))
    return zones, bool(zones) or bool(_REMPLACEMENT.search(norme))


def rattacher_par_reranker(phrase, lex):
    """Attribut d'une phrase à durée sans mot-clé, jugé par le Cross-Encoder ; None sous le seuil, sans
    marge sur le deuxième, ou sans modèle. Il mesure la pertinence, jamais la contradiction."""
    try:
        import reranker
        scores = sorted(((reranker.scorer(q, [phrase])[0], a) for a, q in lex.descriptions.items()), reverse=True)
    except Exception as erreur:
        print(f"Rattachement ignoré ({type(erreur).__name__} : {erreur})", flush=True)
        return None
    if not scores or scores[0][0] < SEUIL_RATTACHEMENT:
        return None
    if len(scores) > 1 and scores[0][0] - scores[1][0] < MARGE_RATTACHEMENT:
        return None
    return scores[0][1]


def _attribut(norme, position, lex):
    """Attribut dont le mot-clé précède la durée au plus près, sinon le suit au plus près."""
    trouves = [(0 if m.start() <= position else 1, abs(position - m.start()), a)
               for a, motif in lex.attributs.items() for m in motif.finditer(norme)]
    return min(trouves)[2] if trouves else None


def _usage(norme, titre, lex):
    for texte in (norme, titre):
        trouves = sorted((m.start(), u) for u, motif in lex.usages.items() if (m := motif.search(texte)))
        if trouves:
            return trouves[0][1]
    return None


def _faits_phrase(phrase, titre, principale, lex, rattacheur):
    """(affirmations [(sujet, relation, qualificatif, objet)], abandons [...], remplacement annoncé)."""
    norme = normaliser(phrase).rstrip(" .!?")
    if lex.negation.search(norme) and not _NE_PLUS.search(norme):
        return [], [], False  # « ne … pas / jamais / aucun » : rien à affirmer ni à fermer
    zones, annonce = _anciens(norme)

    def ancienne(position):
        return any(a <= position < b for a, b in zones)

    entites = lex.reperer(phrase) + [(m.start(), "delai", m.group(0).lower()) for m in lex.delai.finditer(norme)]
    anciennes = {(t, n) for pos, t, n in entites if ancienne(pos)}
    nouvelles = {(t, n) for pos, t, n in entites if not ancienne(pos)}
    exclues = anciennes - nouvelles
    affirmations, abandons = [], []
    for sujet, relation, objet in _relations_phrase(phrase, principale, lex, negation_admise=True):
        if objet not in exclues:
            affirmations.append((sujet, relation, _usage(norme, titre, lex) if relation == "DEPEND_DE" else None,
                                 objet))
    sujets = [(pos, (t, n)) for pos, t, n in entites if t in ("systeme", "code")]

    def sujet_de(position, objet=None):
        avant = [s for pos, s in sujets if pos < position and s != objet and s not in exclues]
        return avant[-1] if avant else principale

    ambigu = None
    for position, type_entite, nom in sorted(entites):
        objet = (type_entite, nom)
        if type_entite == "delai":
            sujet, attribut = sujet_de(position), _attribut(norme, position, lex)
            if sujet and not attribut and not ancienne(position):
                ambigu = ambigu or (rattacheur(f"{titre} : {phrase}" if titre else phrase, lex),)
                attribut = ambigu[0]
            if sujet and attribut:
                liste = abandons if objet in exclues else affirmations
                if not ancienne(position) or objet in exclues:
                    liste.append((sujet, "A_VALEUR", attribut, objet))
        elif objet in exclues:
            relation = {"code": "SOUMIS_A", "role": "ESCALADE_VERS", "systeme": "DEPEND_DE"}.get(type_entite)
            sujet = sujet_de(position, objet)
            if relation and sujet and sujet != objet:
                abandons.append((sujet, relation, None, objet))
    return list(dict.fromkeys(affirmations)), list(dict.fromkeys(abandons)), annonce


def _faits_document(sections, principale, date_document, lex, rattacheur):
    """sections : [(numéro, texte)] dans l'ordre. Date d'effet d'une phrase : la sienne, sinon celle de sa
    section « ## », sinon celle annoncée en préambule, sinon date_document (None si inconnue)."""
    blocs, titre = [], ""  # [(numéro, titre « ## » normalisé, texte)]
    for numero, texte in sections:
        for morceau in re.split(r"(?m)^(?=## )", texte):
            entete = re.match(r"## +(.+)", morceau)
            if entete:
                titre = normaliser(entete.group(1))
            if morceau.strip():
                blocs.append((numero, titre, morceau))
    preambule = normaliser(" ".join(p for _, t, texte in blocs if not t for p in _phrases(texte)))
    effet_document = _date_effet(preambule, _EFFET_DOCUMENT) or date_document
    remplace_tout = bool(_REMPLACE_DOCUMENT.search(preambule))
    affirmations, abandons = [], []
    for numero, titre, texte in blocs:
        phrases = _phrases(texte)
        effet_bloc = next((d for p in phrases if (d := _date_effet(normaliser(p)))), None) or effet_document
        for phrase in phrases:
            affirmes, abandonnes, annonce = _faits_phrase(phrase, titre, principale, lex, rattacheur)
            effet = _date_effet(normaliser(phrase)) or effet_bloc
            for sujet, relation, qualificatif, objet in affirmes:
                affirmations.append(((sujet, relation, qualificatif), objet, effet, numero,
                                     annonce or remplace_tout))
            abandons += [(sujet, relation, qualificatif, objet, effet) for sujet, relation, qualificatif, objet
                         in abandonnes]
        for tableau in _tableaux(texte):
            for sujet, relation, objet in _relations_tableau(*tableau, principale, lex):
                qualificatif = _usage("", titre, lex) if relation == "DEPEND_DE" else None
                affirmations.append(((sujet, relation, qualificatif), objet, effet_bloc, numero, remplace_tout))
    return affirmations, abandons


def _resoudre(documents):
    """documents : [(source, date_document, affirmations, abandons)]. Rejoue les documents du plus ancien au
    plus récent et renvoie {(sujet, relation, qualificatif): [intervalles]}.
    Même valeur : confirmation. Valeur différente annoncée : l'ancienne est REMPLACE à la date d'effet. Non
    annoncée : les deux sont CONTESTE (une date plus récente ne suffit pas). Retour à une valeur déjà
    remplacée : source périmée, l'ACTIF reste."""
    intervalles = {}

    def ouvert(i, effet):
        if i["perimee"]:
            return False
        if i["valide_jusqua"]:
            return bool(effet) and i["valide_jusqua"] > effet
        return i["statut"] != "REMPLACE"

    def fermer(i, effet, remplacants):
        i["statut"], i["valide_jusqua"] = "REMPLACE", effet
        i["remplace_par"] = sorted({*i["remplace_par"], *remplacants})

    def creer(cle, objet, effet, date_document, source, section, statut="ACTIF", perimee=False, conflits=()):
        intervalles.setdefault(cle, []).append({
            "objet": objet, "valide_depuis": effet, "valide_jusqua": None, "statut": statut,
            "date_document": date_document, "remplace_par": [], "conflit_avec": sorted(conflits),
            "perimee": perimee, "sources": [(source, section, date_document)]})

    for source, date_document, affirmations, abandons in sorted(documents, key=lambda d: (d[1] or "", d[0])):
        groupes = {}
        for cle, objet, effet, section, annonce in affirmations:
            groupes.setdefault(cle, []).append((objet, effet, section, annonce))
        fermes = set()  # clés dont ce document abandonne explicitement une valeur
        for sujet, relation, qualificatif, objet, effet in abandons:
            for cle, liste in intervalles.items():
                if cle[:2] != (sujet, relation) or (relation == "A_VALEUR" and cle[2] != qualificatif):
                    continue
                for i in liste:
                    if i["objet"] == objet and ouvert(i, effet):
                        fermer(i, effet, [g[0][1] for g in groupes.get(cle, [])])
                        fermes.add(cle)
        for cle, groupe in groupes.items():
            liste = intervalles.setdefault(cle, [])
            effet = min((e for _, e, _, _ in groupe if e), default=date_document)
            courants = [i for i in liste if ouvert(i, effet)]
            nouveaux, confirmes = {}, []
            for objet, e, section, _ in groupe:
                deja = next((i for i in courants if i["objet"] == objet), None)
                if deja:
                    confirmes.append(deja)
                    if (source, section, date_document) not in deja["sources"]:
                        deja["sources"].append((source, section, date_document))
                else:
                    nouveaux.setdefault(objet, (e, section))
            if not nouveaux:
                continue
            if cle[1] == "DEPEND_DE" and cle[2] is None:  # dépendances sans usage : plusieurs valeurs normales
                statut = "ACTIF"
            elif confirmes:  # le même document donne aussi la valeur connue : liste, pas contradiction
                statut = confirmes[0]["statut"]
            elif any(a for _, _, _, a in groupe) or cle in fermes:
                for i in courants:
                    fermer(i, effet, [o[1] for o in nouveaux])
                statut = "ACTIF"
            elif not courants:
                statut = "ACTIF"
            elif all(any(i["objet"] == o and i["statut"] == "REMPLACE" for i in liste) for o in nouveaux):
                for objet, (e, section) in nouveaux.items():
                    creer(cle, objet, date_document, date_document, source, section, "CONTESTE", True,
                          [i["objet"][1] for i in courants])
                continue
            else:
                for i in courants:
                    i["statut"] = "CONTESTE"
                    i["conflit_avec"] = sorted({*i["conflit_avec"], *(o[1] for o in nouveaux)})
                for objet, (e, section) in nouveaux.items():
                    creer(cle, objet, e, date_document, source, section, "CONTESTE",
                          conflits=[i["objet"][1] for i in courants])
                continue
            for objet, (e, section) in nouveaux.items():
                creer(cle, objet, e, date_document, source, section, statut)
    return intervalles


def _valide(arete, jour):
    """Arête temporelle en vigueur à la date donnée (borne de fin exclue)."""
    if arete.get("perimee") or (arete.get("valide_depuis") or "") > jour:
        return False
    if arete.get("valide_jusqua"):
        return jour < arete["valide_jusqua"]
    return arete.get("statut") != "REMPLACE"


_ATTRIBUTS_RELATION = {"SOUMIS_A": "classe_service", "ESCALADE_VERS": "escalade"}


def etat_temporel(graphe, question, date_reference=None, chemin_lexique=None):
    """(historique, alertes) des attributs que la question demande sur les systèmes et codes qu'elle cite.
    date_reference choisit la valeur « en_vigueur » ; le statut est celui d'aujourd'hui."""
    lex = lexique(chemin_lexique)
    jour = str(date_reference) if date_reference else aujourd_hui()
    norme = normaliser(question)
    sujets = list(dict.fromkeys((t, n) for _, t, n in lex.reperer(question) if t in ("systeme", "code")))
    attributs = {a for a, motif in lex.attributs.items() if motif.search(norme)}
    usages = {u for u, motif in lex.usages.items() if motif.search(norme)}
    relations = {r for r, motif in lex.questions.items() if motif.search(norme)}

    def demandee(relation, qualificatif):
        if relation == "A_VALEUR":
            return qualificatif in attributs
        if relation == "DEPEND_DE":
            return qualificatif in usages if usages else relation in relations
        return relation in relations

    groupes = {}
    for sujet in sujets:
        if _identifiant(sujet) not in graphe:
            continue
        for _, v, cle, d in graphe.out_edges(_identifiant(sujet), keys=True, data=True):
            if "statut" not in d or not demandee(cle[0], d["qualificatif"]):
                continue
            attribut = (d["qualificatif"] if cle[0] == "A_VALEUR" else
                        _ATTRIBUTS_RELATION.get(cle[0]) or
                        ("dependance_" + d["qualificatif"] if d["qualificatif"] else "dependance"))
            identite = (sujet[1], attribut, graphe.nodes[v]["nom"], d["valide_depuis"] or "", d["perimee"])
            intervalle = groupes.setdefault(identite, {**d, "sources": {}})
            intervalle["sources"][d["source"]] = d["date_source"]

    historique, perimes = [], {}
    for (sujet, attribut, valeur, _, perimee), d in sorted(groupes.items(),
                                                       key=lambda g: (g[0][0], g[0][1], g[0][3], g[0][2])):
        if perimee:
            perimes.setdefault((sujet, attribut), []).append((valeur, d))
            continue
        fin = d["valide_jusqua"]
        if (fin and fin <= aujourd_hui()) or (not fin and d["statut"] == "REMPLACE"):
            statut = "REMPLACE"
        else:
            statut = "CONTESTE" if d["statut"] == "CONTESTE" else "ACTIF"
        historique.append({"sujet": sujet, "attribut": attribut, "valeur": valeur,
                           "valide_depuis": d["valide_depuis"], "valide_jusqua": fin, "statut": statut,
                           "en_vigueur": _valide(d, jour), "date_document": d["date_document"],
                           "remplace_par": d["remplace_par"], "conflit_avec": d["conflit_avec"],
                           "sources": sorted(s for s in d["sources"]),
                           "_connues": {s: dd for s, dd in d["sources"].items() if not dd or dd <= jour},
                           "_conteste": d["statut"] == "CONTESTE"})

    alertes = []

    def alerte(type_alerte, sujet, attribut, valeurs, sources):
        alertes.append({"type": type_alerte, "sujet": sujet, "attribut": attribut,
                        "valeurs": list(dict.fromkeys(valeurs)), "sources": sorted(sources),
                        "dates": sorted({d for d in sources.values() if d})})

    for sujet, attribut in dict.fromkeys((h["sujet"], h["attribut"]) for h in historique):
        actifs = [h for h in historique if (h["sujet"], h["attribut"]) == (sujet, attribut)
                  and h["en_vigueur"] and h["_connues"]]
        contestes = [h for h in actifs if h["_conteste"]]
        if len({h["valeur"] for h in contestes}) > 1:
            alerte("conflit", sujet, attribut, [h["valeur"] for h in contestes],
                   {s: d for h in contestes for s, d in h["_connues"].items()})
        for valeur, d in perimes.get((sujet, attribut), []):
            contredits = [h for h in actifs if h["valeur"] in d["conflit_avec"]]
            connues = {s: dd for s, dd in d["sources"].items() if not dd or dd <= jour}
            if contredits and connues:
                alerte("source_perimee", sujet, attribut, [*(h["valeur"] for h in contredits), valeur],
                       {**{s: dd for h in contredits for s, dd in h["_connues"].items()}, **connues})
    for h in historique:
        del h["_connues"], h["_conteste"]
    return historique, alertes


# --------------------------------------------------------------------------- traversée

def _voisins(graphe, noeud, jour):
    """(voisin, libellé de l'arête, sens direct) par les relations parcourues, dans les deux sens."""
    for _, v, cle, d in graphe.out_edges(noeud, keys=True, data=True):
        k = cle[0]
        if k in RELATIONS_PARCOURUES and _valide(d, jour):
            yield v, f"{graphe.nodes[noeud]['nom']} -{k}-> {graphe.nodes[v]['nom']}", True
    for u, _, cle, d in graphe.in_edges(noeud, keys=True, data=True):
        k = cle[0]
        if k == "DEPEND_DE" and _valide(d, jour):  # « qu'est-ce qui dépend de X ? » ; jamais à rebours de SOUMIS_A (nœud commun à tout)
            yield u, f"{graphe.nodes[u]['nom']} -{k}-> {graphe.nodes[noeud]['nom']}", False


def traverser(graphe, question, chemin_lexique=None, sauts_max=SAUTS_MAX, date_reference=None):
    """(entités de la question, documents candidats du plus au moins utile). Un candidat :
    {source, sauts, chemin, entite}. Ordre : fiche d'une entité citée, puis chemins passant par un
    système dont la catégorie (titre de sa fiche) est citée dans la question, puis sens direct (« X
    dépend de ? ») avant le sens inverse (« qui dépend de X ? »), puis nombre de sauts. Un chemin ne
    change jamais de sens : X -> Y <- Z ne fait pas de Z un voisin utile de X."""
    lex = lexique(chemin_lexique)
    jour = str(date_reference) if date_reference else aujourd_hui()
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
                for voisin, libelle, direct in _voisins(graphe, courant, jour):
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
            if k[0] == "DEFINIT":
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


def enrichir(question, resultats, nombre, morceaux, collection, chemin_lexique=None, date_reference=None):
    """(résultats, bloc « graphe »). Les VERROUILLES premiers résultats ne bougent pas ; au plus
    PONTS_MAX documents ponts les suivent, avant le reste de la recherche. Aucun pont si
    nombre <= VERROUILLES, sans résultat, sans graphe ou sans entité reconnue dans la question.
    morceaux : [(texte indexé, métadonnées)] de la base. Les listes reçues ne sont pas modifiées."""
    t0 = time.perf_counter()
    bloc = {"entites_question": [], "ponts": [], "latence_ms": 0.0}
    places = min(PONTS_MAX, nombre - VERROUILLES)
    graphe = charger(collection) if resultats and places > 0 else None
    if graphe is not None:
        bloc["entites_question"], candidats = traverser(graphe, question, chemin_lexique,
                                                        date_reference=date_reference)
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
