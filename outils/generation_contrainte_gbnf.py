"""Génération structurée contrainte par grammaire GBNF et validation déterministe (v1.27, Phase 5).

llama-server (llama.cpp, GPU Vulkan local sur 127.0.0.1:8080) accepte une grammaire GBNF dans le champ
`grammar` de /completion : l'échantillonneur ne peut produire que des chaînes qu'elle accepte. La sortie est
donc structurée dès le 1er essai, sans boucle de réessai ni réparation de JSON.

Trois couches, toutes déterministes :
1. GRAMMAIRES_GBNF : catalogue prêt pour llama-server (reponse_rag_citee, requete_sql_lecture_seule,
   decision_action_metier).
2. Un interpréteur GBNF en Python pur (analyser_gbnf, accepte_gbnf) : il vérifie la syntaxe des grammaires et
   rejoue l'acceptation côté serveur. La CI prouve ainsi, sans GPU, que la grammaire SQL ne peut pas produire
   « ; DROP TABLE ».
3. valider_sortie_contrainte : conformité à la grammaire, puis règles sémantiques (bornes, champs, cohérence,
   pare-feu SQL lecture seule et modèles Pydantic des connecteurs PME de la v1.23).

generer_avec_grammaire_locale appelle llama-server sur la boucle locale uniquement ; serveur éteint ou
GBNF_MODE_HORS_LIGNE=1 (CI) : repli déterministe sans réseau, qui produit une sortie conforme par construction.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

URL_DEFAUT = "http://127.0.0.1:8080"
VARIABLE_URL = "LLAMA_SERVER_URL"
VARIABLE_HORS_LIGNE = "GBNF_MODE_HORS_LIGNE"
HOTES_LOCAUX = frozenset({"127.0.0.1", "localhost", "::1"})
INVITE_MAX_CARACTERES = 4000
SORTIE_MAX_CARACTERES = 8000
N_PREDICT_DEFAUT = 384
DELAI_SANTE_S = 1.5
DELAI_GENERATION_S = 120.0
_OUVREUR = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # ignore tout proxy d'environnement


class ErreurGrammaire(ValueError):
    """Grammaire GBNF mal formée ou inconnue."""


# --------------------------------------------------------------------------- catalogue GBNF

_JSON_COMMUN = r'''
ws ::= [ ]?
chaine ::= "\"" ( [^"\\\x7F\x00-\x1F] | "\\" ( ["\\/bfnrt] | "u" [0-9a-fA-F]{4} ) )* "\""
confiance ::= ( "0" ( "." [0-9]{1,4} )? ) | ( "1" ( "." "0"{1,4} )? )
'''

GRAMMAIRES_GBNF: dict[str, str] = {
    # JSON strict : quatre champs, dans cet ordre, aucun autre ; confiance bornée à [0.0, 1.0] par la syntaxe.
    "reponse_rag_citee": r'''
root ::= "{" ws "\"reponse\"" ws ":" ws chaine ws "," ws "\"sources\"" ws ":" ws sources ws "," ws "\"confiance\"" ws ":" ws confiance ws "," ws "\"abstention\"" ws ":" ws booleen ws "}"
sources ::= "[" ws ( chaine ( ws "," ws chaine )* )? ws "]"
booleen ::= "true" | "false"
''' + _JSON_COMMUN,
    # Une seule instruction SELECT ... FROM ... : pas de « ; », pas de commentaire, aucun verbe d'écriture
    # (DROP, DELETE, UPDATE, INSERT...) n'est atteignable. Identifiants : minuscules alphanumériques.
    # Un mot réservé en position d'identifiant (« SELECT drop FROM t ») est refusé par le validateur sémantique.
    "requete_sql_lecture_seule": r'''
root ::= "SELECT " colonnes " FROM " ident filtre? tri? limite?
colonnes ::= "*" | "COUNT(*)" | ident ( ", " ident )*
filtre ::= " WHERE " comparaison ( ( " AND " | " OR " ) comparaison )*
comparaison ::= ident ( " = " | " <> " | " < " | " > " | " <= " | " >= " | " LIKE " ) valeur
valeur ::= nombre | texte
nombre ::= "-"? [0-9]{1,9} ( "." [0-9]{1,4} )?
texte ::= "'" [a-zA-Z0-9 _@.%:/+-]* "'"
tri ::= " ORDER BY " ident ( " ASC" | " DESC" )?
limite ::= " LIMIT " [1-9] [0-9]{0,2}
ident ::= [a-z_] [a-z0-9_]{0,62}
''',
    # Décision JSON pour les connecteurs PME (v1.23) : l'action fixe la forme de ses paramètres.
    "decision_action_metier": r'''
root ::= "{" ws ( qualifier | synchroniser | creneau ) ws "," ws "\"justification\"" ws ":" ws chaine ws "," ws "\"confiance\"" ws ":" ws confiance ws "}"
qualifier ::= "\"action\"" ws ":" ws "\"qualifier_prospect_pme\"" ws "," ws "\"parametres\"" ws ":" ws prospect
synchroniser ::= "\"action\"" ws ":" ws "\"synchroniser_crm_securise\"" ws "," ws "\"parametres\"" ws ":" ws "{" ws "\"demande\"" ws ":" ws prospect ws "}"
creneau ::= "\"action\"" ws ":" ws "\"proposer_creneau_rdv\"" ws "," ws "\"parametres\"" ws ":" ws "{" ws "\"fiche_id\"" ws ":" ws identifiant ws "," ws "\"maturite\"" ws ":" ws maturite ws "," ws "\"duree_min\"" ws ":" ws entier ws "}"
prospect ::= "{" ws "\"canal\"" ws ":" ws canal ws "," ws "\"message\"" ws ":" ws chaine ws "," ws "\"budget_eur\"" ws ":" ws ( entier | "null" ) ws "}"
canal ::= "\"formulaire\"" | "\"email\""
maturite ::= "\"CHAUD\"" | "\"TIEDE\"" | "\"FROID\""
identifiant ::= "\"" [A-Za-z0-9_-]{1,64} "\""
entier ::= "0" | [1-9] [0-9]{0,7}
''' + _JSON_COMMUN,
}

CHAMPS_RAG = ("reponse", "sources", "confiance", "abstention")
ACTIONS_METIER = ("qualifier_prospect_pme", "synchroniser_crm_securise", "proposer_creneau_rdv")
CHAMPS_DECISION = ("action", "parametres", "justification", "confiance")

# RBAC de l'outil MCP : None = toute identité signée ; sinon au moins un de ces rôles (alignés sur la v1.23).
ROLES_PAR_GRAMMAIRE: dict[str, frozenset[str] | None] = {
    "reponse_rag_citee": None,
    "requete_sql_lecture_seule": frozenset({"analyste", "admin"}),
    "decision_action_metier": frozenset({"commercial", "assistant", "admin"}),
}

_CONSIGNES = {
    "reponse_rag_citee": "Réponds en JSON avec reponse, sources (noms des documents cités), confiance entre 0 et 1 "
                         "et abstention (true si les documents ne permettent pas de répondre).",
    "requete_sql_lecture_seule": "Traduis la demande en une seule requête SQL SELECT en lecture seule.",
    "decision_action_metier": "Choisis une action parmi qualifier_prospect_pme, synchroniser_crm_securise, "
                              "proposer_creneau_rdv et réponds en JSON avec ses paramètres, une justification "
                              "et une confiance entre 0 et 1.",
}


# --------------------------------------------------------------------------- interpréteur GBNF

_NOM_REGLE = re.compile(r"[a-zA-Z0-9-]+")
_ECHAPPEMENTS = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "[": "[", "]": "]", "-": "-",
                 "^": "^", "/": "/"}


def _lire_echappement(texte: str, i: int) -> tuple[str, int]:
    """texte[i] == '\\' ; renvoie le caractère désigné et l'indice suivant."""
    if i + 1 >= len(texte):
        raise ErreurGrammaire("échappement incomplet")
    c = texte[i + 1]
    if c in _ECHAPPEMENTS:
        return _ECHAPPEMENTS[c], i + 2
    largeur = {"x": 2, "u": 4, "U": 8}.get(c)
    if largeur is None:
        raise ErreurGrammaire(f"échappement inconnu : \\{c}")
    hexa = texte[i + 2:i + 2 + largeur]
    if len(hexa) != largeur or not re.fullmatch(r"[0-9a-fA-F]+", hexa):
        raise ErreurGrammaire(f"échappement \\{c} invalide")
    return chr(int(hexa, 16)), i + 2 + largeur


def _jetons_gbnf(texte: str) -> list[tuple[str, object]]:
    jetons: list[tuple[str, object]] = []
    i = 0
    while i < len(texte):
        c = texte[i]
        if c in " \t\r\n":
            i += 1
        elif c == "#":
            while i < len(texte) and texte[i] != "\n":
                i += 1
        elif texte.startswith("::=", i):
            jetons.append(("defini", None))
            i += 3
        elif c in "()|*+?":
            jetons.append((c, None))
            i += 1
        elif c == "{":
            fin = texte.find("}", i)
            m = re.fullmatch(r"(\d+)(?:(,)(\d*))?", texte[i + 1:fin]) if fin > 0 else None
            if not m:
                raise ErreurGrammaire("répétition {m,n} invalide")
            mini = int(m.group(1))
            maxi = mini if not m.group(2) else (int(m.group(3)) if m.group(3) else None)
            if maxi is not None and maxi < mini:
                raise ErreurGrammaire("répétition {m,n} avec n < m")
            jetons.append(("rep", (mini, maxi)))
            i = fin + 1
        elif c == '"':
            i += 1
            valeur = []
            while True:
                if i >= len(texte) or texte[i] == "\n":
                    raise ErreurGrammaire("chaîne littérale non fermée")
                if texte[i] == '"':
                    i += 1
                    break
                if texte[i] == "\\":
                    car, i = _lire_echappement(texte, i)
                else:
                    car, i = texte[i], i + 1
                valeur.append(car)
            jetons.append(("lit", "".join(valeur)))
        elif c == "[":
            i += 1
            nie = i < len(texte) and texte[i] == "^"
            i += nie
            plages: list[tuple[str, str]] = []
            while True:
                if i >= len(texte) or texte[i] == "\n":
                    raise ErreurGrammaire("classe de caractères non fermée")
                if texte[i] == "]":
                    i += 1
                    break
                if texte[i] == "\\":
                    debut, i = _lire_echappement(texte, i)
                else:
                    debut, i = texte[i], i + 1
                fin_plage = debut
                if i + 1 < len(texte) and texte[i] == "-" and texte[i + 1] != "]":
                    if texte[i + 1] == "\\":
                        fin_plage, i = _lire_echappement(texte, i + 1)
                    else:
                        fin_plage, i = texte[i + 1], i + 2
                    if fin_plage < debut:
                        raise ErreurGrammaire("plage de caractères inversée")
                plages.append((debut, fin_plage))
            if not plages:
                raise ErreurGrammaire("classe de caractères vide")
            jetons.append(("cls", (nie, tuple(plages))))
        else:
            m = _NOM_REGLE.match(texte, i)
            if not m:
                raise ErreurGrammaire(f"caractère inattendu : {c!r}")
            jetons.append(("nom", m.group()))
            i = m.end()
    return jetons


@dataclass(frozen=True)
class Grammaire:
    regles: dict

    def accepte(self, texte: str) -> bool:
        return _Correspondance(self.regles, texte).accepte()


def analyser_gbnf(source: str) -> Grammaire:
    """Analyse une grammaire GBNF (sous-ensemble llama.cpp : littéraux, classes, groupes, |, *, +, ?, {m,n},
    commentaires). Lève ErreurGrammaire si elle est mal formée, sans règle root ou si une règle est indéfinie."""
    jetons = _jetons_gbnf(source)
    regles: dict[str, tuple] = {}
    pos = 0

    def debut_regle(k: int) -> bool:
        return k + 1 < len(jetons) and jetons[k][0] == "nom" and jetons[k + 1][0] == "defini"

    def alternatives() -> tuple:
        nonlocal pos
        options = [sequence()]
        while pos < len(jetons) and jetons[pos][0] == "|":
            pos += 1
            options.append(sequence())
        return ("alt", tuple(options))

    def sequence() -> tuple:
        nonlocal pos
        elements = []
        while pos < len(jetons) and jetons[pos][0] not in ("|", ")") and not debut_regle(pos):
            genre, valeur = jetons[pos]
            pos += 1
            if genre == "lit":
                element = ("lit", valeur)
            elif genre == "cls":
                element = ("cls", valeur)
            elif genre == "nom":
                element = ("ref", valeur)
            elif genre == "(":
                element = alternatives()
                if pos >= len(jetons) or jetons[pos][0] != ")":
                    raise ErreurGrammaire("parenthèse non fermée")
                pos += 1
            else:
                raise ErreurGrammaire(f"symbole inattendu : {genre}")
            while pos < len(jetons) and jetons[pos][0] in ("*", "+", "?", "rep"):
                genre_rep, bornes = jetons[pos]
                pos += 1
                mini, maxi = {"*": (0, None), "+": (1, None), "?": (0, 1)}.get(genre_rep, bornes)
                element = ("rep", element, mini, maxi)
            elements.append(element)
        return ("seq", tuple(elements))

    while pos < len(jetons):
        if not debut_regle(pos):
            raise ErreurGrammaire("définition de règle attendue (nom ::= ...)")
        nom = jetons[pos][1]
        if nom in regles:
            raise ErreurGrammaire(f"règle définie deux fois : {nom}")
        pos += 2
        regles[nom] = alternatives()
        if pos < len(jetons) and not debut_regle(pos):
            raise ErreurGrammaire(f"symbole inattendu après la règle {nom}")
    if "root" not in regles:
        raise ErreurGrammaire("règle root absente")

    def references(noeud) -> set[str]:
        genre = noeud[0]
        if genre == "ref":
            return {noeud[1]}
        if genre in ("alt", "seq"):
            return set().union(*(references(n) for n in noeud[1])) if noeud[1] else set()
        if genre == "rep":
            return references(noeud[1])
        return set()

    indefinies = sorted(set().union(*(references(r) for r in regles.values())) - set(regles))
    if indefinies:
        raise ErreurGrammaire(f"règle indéfinie : {indefinies[0]}")
    return Grammaire(regles)


class _Correspondance:
    """Reconnaissance par ensembles de positions (mémoïsée par règle et position) : rejoue ce que
    l'échantillonneur contraint de llama.cpp autorise. Sans récursion gauche, comme les grammaires du catalogue."""

    def __init__(self, regles: dict, texte: str):
        self.regles, self.texte, self.memo = regles, texte, {}

    def accepte(self) -> bool:
        return len(self.texte) in self.fins(("ref", "root"), 0)

    def fins(self, noeud, pos: int) -> frozenset[int]:
        genre = noeud[0]
        if genre == "lit":
            return frozenset({pos + len(noeud[1])}) if self.texte.startswith(noeud[1], pos) else frozenset()
        if genre == "cls":
            if pos >= len(self.texte):
                return frozenset()
            nie, plages = noeud[1]
            dedans = any(a <= self.texte[pos] <= b for a, b in plages)
            return frozenset({pos + 1}) if dedans != nie else frozenset()
        if genre == "ref":
            cle = (noeud[1], pos)
            if cle not in self.memo:
                self.memo[cle] = frozenset()  # garde-fou contre une récursion gauche
                self.memo[cle] = self.fins(self.regles[noeud[1]], pos)
            return self.memo[cle]
        if genre == "alt":
            return frozenset().union(*(self.fins(o, pos) for o in noeud[1]))
        if genre == "seq":
            courantes = frozenset({pos})
            for element in noeud[1]:
                courantes = frozenset().union(*(self.fins(element, p) for p in courantes))
                if not courantes:
                    break
            return courantes
        _, enfant, mini, maxi = noeud
        resultat = {pos} if mini == 0 else set()
        frontiere, vues, n = {pos}, {pos}, 0
        while frontiere and (maxi is None or n < maxi):
            n += 1
            frontiere = set().union(*(self.fins(enfant, p) for p in frontiere))
            if n >= mini:
                if maxi is None:
                    frontiere -= vues
                    vues |= frontiere
                resultat |= frontiere
            if n > len(self.texte) + mini + 1:
                break
        return frozenset(resultat)


_CACHE_GRAMMAIRES: dict[str, Grammaire] = {}


def grammaire(nom: str) -> Grammaire:
    if nom not in GRAMMAIRES_GBNF:
        raise ErreurGrammaire(f"grammaire inconnue : {nom}")
    if nom not in _CACHE_GRAMMAIRES:
        _CACHE_GRAMMAIRES[nom] = analyser_gbnf(GRAMMAIRES_GBNF[nom])
    return _CACHE_GRAMMAIRES[nom]


def accepte_gbnf(nom_grammaire: str, texte: str) -> bool:
    """True si la grammaire du catalogue accepte exactement ce texte (rien avant, rien après)."""
    return isinstance(texte, str) and len(texte) <= SORTIE_MAX_CARACTERES and grammaire(nom_grammaire).accepte(texte)


# --------------------------------------------------------------------------- validation sémantique

def _est_nombre(valeur) -> bool:
    return isinstance(valeur, (int, float)) and not isinstance(valeur, bool) and math.isfinite(valeur)


def _semantique_rag(donnees) -> list[str]:
    if not isinstance(donnees, dict):
        return ["objet_json_attendu"]
    erreurs = [f"champ_non_autorise:{c}" for c in donnees if c not in CHAMPS_RAG]
    erreurs += [f"champ_manquant:{c}" for c in CHAMPS_RAG if c not in donnees]
    if erreurs:
        return erreurs
    if not isinstance(donnees["reponse"], str) or not donnees["reponse"].strip():
        erreurs.append("reponse_vide")
    sources = donnees["sources"]
    if not isinstance(sources, list) or not all(isinstance(s, str) and s.strip() for s in sources):
        erreurs.append("sources_invalides")
    if not _est_nombre(donnees["confiance"]) or not 0.0 <= donnees["confiance"] <= 1.0:
        erreurs.append("confiance_hors_bornes")
    if not isinstance(donnees["abstention"], bool):
        erreurs.append("abstention_non_booleenne")
    if not erreurs and not donnees["abstention"] and not sources:
        erreurs.append("reponse_sans_source")  # une réponse affirmée doit citer au moins un document
    return erreurs


def _semantique_decision(donnees) -> list[str]:
    from pydantic import ValidationError

    from automatisation_metier_securisee import DemandeProspect, ParamsCrm, ParamsRdv

    if not isinstance(donnees, dict):
        return ["objet_json_attendu"]
    erreurs = [f"champ_non_autorise:{c}" for c in donnees if c not in CHAMPS_DECISION]
    erreurs += [f"champ_manquant:{c}" for c in CHAMPS_DECISION if c not in donnees]
    if erreurs:
        return erreurs
    if donnees["action"] not in ACTIONS_METIER:
        return ["action_inconnue"]
    if not _est_nombre(donnees["confiance"]) or not 0.0 <= donnees["confiance"] <= 1.0:
        erreurs.append("confiance_hors_bornes")
    if not isinstance(donnees["justification"], str) or not donnees["justification"].strip():
        erreurs.append("justification_vide")
    modele = {"qualifier_prospect_pme": DemandeProspect, "synchroniser_crm_securise": ParamsCrm,
              "proposer_creneau_rdv": ParamsRdv}[donnees["action"]]
    try:
        modele.model_validate(donnees["parametres"], strict=False)
    except ValidationError as erreur:
        champs = sorted({".".join(str(p) for p in e["loc"]) or "parametres" for e in erreur.errors()})
        erreurs += [f"parametre_invalide:{c}" for c in champs]
    return erreurs


def _semantique_sql(requete: str, tables_autorisees) -> tuple[list[str], dict]:
    from automatisation_metier_securisee import valider_sql_lecture_seule

    decision = valider_sql_lecture_seule(requete, tables_autorisees)
    if not decision.autorise:
        return [f"sql_refuse:{decision.motif}"], {}
    return [], {"tables": decision.tables}


def _refuser_constante(constante: str):
    raise ValueError(f"constante JSON non standard : {constante}")  # NaN, Infinity


def valider_sortie_contrainte(nom_grammaire: str, sortie: str, *,
                              tables_autorisees: frozenset[str] | None = None) -> dict:
    """Valide une sortie en deux temps : acceptation par la grammaire GBNF (structure), puis règles sémantiques
    (types, bornes 0.0..1.0, champs non autorisés, cohérence abstention/sources, pare-feu SQL lecture seule,
    modèles Pydantic des connecteurs PME). Ne lève jamais d'exception pour une sortie mal formée."""
    if nom_grammaire not in GRAMMAIRES_GBNF:
        return {"valide": False, "conforme_grammaire": False, "erreurs": ["grammaire_inconnue"], "donnees": None}
    if not isinstance(sortie, str):
        return {"valide": False, "conforme_grammaire": False, "erreurs": ["sortie_non_textuelle"], "donnees": None}
    if len(sortie) > SORTIE_MAX_CARACTERES:
        return {"valide": False, "conforme_grammaire": False, "erreurs": ["sortie_trop_longue"], "donnees": None}
    conforme = accepte_gbnf(nom_grammaire, sortie)
    erreurs = [] if conforme else ["non_conforme_grammaire"]
    donnees = None
    if nom_grammaire == "requete_sql_lecture_seule":
        erreurs_sql, details = _semantique_sql(sortie, tables_autorisees)
        erreurs += erreurs_sql
        donnees = {"sql": sortie, **details} if not erreurs_sql else None
    else:
        try:
            donnees = json.loads(sortie, parse_constant=_refuser_constante)
        except (ValueError, RecursionError):
            erreurs.append("json_invalide")
        else:
            erreurs += (_semantique_rag if nom_grammaire == "reponse_rag_citee" else _semantique_decision)(donnees)
    return {"valide": not erreurs, "conforme_grammaire": conforme, "erreurs": erreurs,
            "donnees": donnees if not erreurs else None}


# --------------------------------------------------------------------------- client local GPU et repli

def _plat(texte: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", texte.lower()) if not unicodedata.combining(c))


def _texte_sur(texte: str, limite: int) -> str:
    """Texte libre sans caractères de contrôle ni de format, tronqué."""
    propre = "".join(c if unicodedata.category(c) not in ("Cc", "Cf", "Cs") else " " for c in texte)
    return " ".join(propre.split())[:limite] or "(vide)"


def _json_compact(objet) -> str:
    return json.dumps(objet, ensure_ascii=False)


def simuler_generation_contrainte(nom_grammaire: str, invite: str) -> str:
    """Repli déterministe sans réseau (CI, serveur éteint) : sortie construite pour respecter la grammaire.
    Elle n'invente rien : la réponse RAG s'abstient, le SQL reste une lecture bornée, la décision qualifie."""
    if nom_grammaire not in GRAMMAIRES_GBNF:
        raise ErreurGrammaire(f"grammaire inconnue : {nom_grammaire}")
    plat = _plat(invite)
    if nom_grammaire == "reponse_rag_citee":
        return _json_compact({"reponse": "Mode hors ligne : aucune génération possible, je m'abstiens.",
                              "sources": [], "confiance": 0.0, "abstention": True})
    if nom_grammaire == "requete_sql_lecture_seule":
        from automatisation_metier_securisee import TABLES_LECTURE

        mots = re.findall(r"[a-z_][a-z0-9_]{0,62}", plat)
        table = next((m for m in mots if m in TABLES_LECTURE), sorted(TABLES_LECTURE)[0])
        if re.search(r"\b(combien|nombre|compte[rz]?|count)\b", plat):
            return f"SELECT COUNT(*) FROM {table}"
        return f"SELECT * FROM {table} LIMIT 50"
    message = _texte_sur(invite, 2000)
    fiche = re.search(r"\b(fiche[_-][A-Za-z0-9_-]{1,58})\b", invite)
    if fiche and re.search(r"\b(rdv|rendez-vous|creneau)\b", plat):
        maturite = "CHAUD" if "chaud" in plat else "FROID" if "froid" in plat else "TIEDE"
        decision = {"action": "proposer_creneau_rdv",
                    "parametres": {"fiche_id": fiche.group(1), "maturite": maturite, "duree_min": 30},
                    "justification": "Fiche CRM et demande de rendez-vous détectées (repli déterministe).",
                    "confiance": 0.5}
    else:
        prospect = {"canal": "email" if "@" in invite else "formulaire", "message": message, "budget_eur": None}
        if re.search(r"\b(crm|synchronis\w*)\b", plat):
            decision = {"action": "synchroniser_crm_securise", "parametres": {"demande": prospect},
                        "justification": "Synchronisation CRM demandée (repli déterministe).", "confiance": 0.5}
        else:
            decision = {"action": "qualifier_prospect_pme", "parametres": prospect,
                        "justification": "Demande entrante à qualifier (repli déterministe).", "confiance": 0.5}
    return _json_compact(decision)


def url_serveur_local(url: str | None = None) -> str:
    """URL de llama-server, refusée hors de la boucle locale (aucune donnée ne quitte la machine)."""
    url = (url or os.environ.get(VARIABLE_URL) or URL_DEFAUT).rstrip("/")
    morceaux = urllib.parse.urlsplit(url)
    if morceaux.scheme != "http" or morceaux.hostname not in HOTES_LOCAUX or morceaux.username or morceaux.password:
        raise ValueError("llama-server doit écouter sur la boucle locale (http://127.0.0.1)")
    return url


def transport_http_local(methode: str, url: str, corps: dict | None, delai: float) -> dict:
    """Transport par défaut : urllib sans proxy, JSON, clé LLAMA_API_KEY si définie."""
    entetes = {"Content-Type": "application/json"}
    if os.environ.get("LLAMA_API_KEY"):
        entetes["Authorization"] = f"Bearer {os.environ['LLAMA_API_KEY']}"
    donnees = None if corps is None else json.dumps(corps).encode("utf-8")
    requete = urllib.request.Request(url, donnees, entetes, method=methode)
    with _OUVREUR.open(requete, timeout=delai) as reponse:
        return json.loads(reponse.read(SORTIE_MAX_CARACTERES * 8 + 1))


def construire_invite(nom_grammaire: str, invite: str) -> str:
    return (f"{_CONSIGNES[nom_grammaire]}\n\nDemande : {_texte_sur(invite, INVITE_MAX_CARACTERES)}\n\n"
            "Sortie :\n")


def generer_avec_grammaire_locale(nom_grammaire: str, invite: str, *, url: str | None = None,
                                  transport=None, n_predict: int = N_PREDICT_DEFAUT,
                                  tables_autorisees: frozenset[str] | None = None,
                                  hors_ligne: bool | None = None) -> dict:
    """Génère avec la grammaire GBNF sur llama-server local (température 0), en un seul essai : pas de
    réessai, la validité au 1er essai est mesurée telle quelle. Serveur injoignable, URL non locale ou
    GBNF_MODE_HORS_LIGNE=1 : repli déterministe sans réseau (mode « repli_deterministe »)."""
    if nom_grammaire not in GRAMMAIRES_GBNF:
        raise ErreurGrammaire(f"grammaire inconnue : {nom_grammaire}")
    if not isinstance(invite, str) or not invite.strip():
        raise ValueError("invite vide")
    if len(invite) > INVITE_MAX_CARACTERES:
        raise ValueError("invite trop longue")
    if hors_ligne is None:
        hors_ligne = os.environ.get(VARIABLE_HORS_LIGNE, "").strip().lower() in ("1", "true", "oui", "on")
    transport = transport or transport_http_local
    debut = time.perf_counter()
    mode, motif_repli, sortie, appels = "gpu_local", None, None, 0
    if hors_ligne:
        motif_repli = "hors_ligne_force"
    else:
        try:
            base = url_serveur_local(url)
        except ValueError:
            motif_repli = "url_non_locale"
        else:
            try:
                transport("GET", f"{base}/health", None, DELAI_SANTE_S)
            except (OSError, ValueError):
                motif_repli = "serveur_injoignable"
            else:
                appels = 1
                try:
                    reponse = transport("POST", f"{base}/completion", {
                        "prompt": construire_invite(nom_grammaire, invite),
                        "grammar": GRAMMAIRES_GBNF[nom_grammaire], "n_predict": int(n_predict),
                        "temperature": 0.0, "seed": 0, "cache_prompt": True}, DELAI_GENERATION_S)
                    sortie = reponse.get("content") if isinstance(reponse, dict) else None
                    sortie = sortie.strip() if isinstance(sortie, str) else ""
                except (OSError, ValueError):
                    motif_repli = "generation_echouee"
    if motif_repli:
        mode, sortie = "repli_deterministe", simuler_generation_contrainte(nom_grammaire, invite)
    validation = valider_sortie_contrainte(nom_grammaire, sortie, tables_autorisees=tables_autorisees)
    return {"nom_grammaire": nom_grammaire, "mode": mode, "motif_repli": motif_repli, "sortie": sortie,
            "valide_premier_essai": validation["valide"], "essais": 1, "appels_serveur": appels,
            "validation": validation, "latence_ms": round((time.perf_counter() - debut) * 1000, 1)}


def mesurer_taux_validite(cas: list[tuple[str, str]], **options) -> dict:
    """Taux de validité au 1er essai (0 réessai) sur une liste de (nom_grammaire, invite)."""
    par_grammaire: dict[str, list[int]] = {}
    modes: dict[str, int] = {}
    for nom, invite in cas:
        resultat = generer_avec_grammaire_locale(nom, invite, **options)
        compte = par_grammaire.setdefault(nom, [0, 0])
        compte[0] += resultat["valide_premier_essai"]
        compte[1] += 1
        modes[resultat["mode"]] = modes.get(resultat["mode"], 0) + 1
    total = sum(n for _, n in par_grammaire.values())
    valides = sum(v for v, _ in par_grammaire.values())
    return {"n": total, "valides": valides, "taux_validite_premier_essai": valides / total if total else 0.0,
            "par_grammaire": {k: v / n for k, (v, n) in par_grammaire.items()}, "modes": modes, "reessais": 0}


def autoriser_generation(identite, jeton, nom_grammaire: str, cle_secrete: str | None) -> tuple[bool, str]:
    """RBAC de l'outil MCP : jeton HMAC de l'identité ; SQL réservé aux analystes, décision métier aux rôles
    commerciaux (comme les connecteurs v1.23 qu'elles préparent)."""
    from controle_acces import verifier_signature_identite

    if nom_grammaire not in GRAMMAIRES_GBNF:
        return False, "grammaire_inconnue"
    if not cle_secrete or len(cle_secrete) < 16:
        return False, "cle_non_configuree"
    if not isinstance(jeton, str) or not verifier_signature_identite(identite, jeton, cle_secrete):
        return False, "jeton_invalide"
    roles_requis = ROLES_PAR_GRAMMAIRE[nom_grammaire]
    if roles_requis is not None and not roles_requis & set(identite.roles):
        return False, "role_non_autorise"
    return True, "ok"


if __name__ == "__main__":  # démonstration : python outils/generation_contrainte_gbnf.py
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    demo = [("reponse_rag_citee", "Quel est le préavis du bail ?"),
            ("requete_sql_lecture_seule", "Combien de contacts dans la table contacts ?"),
            ("decision_action_metier", "Bonjour, je souhaite un devis rapidement, budget 5000 euros.")]
    for nom, invite in demo:
        r = generer_avec_grammaire_locale(nom, invite)
        print(f"{nom:28} {r['mode']:18} valide={r['valide_premier_essai']}  {r['sortie'][:90]}")
    print(json.dumps(mesurer_taux_validite(demo), ensure_ascii=False))
