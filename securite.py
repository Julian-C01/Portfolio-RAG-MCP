"""Garde-fous 100 % locaux (bibliothèque standard seule, aucun appel externe) :

1. Injection de prompt indirecte : repère dans un texte (document indexé, extrait renvoyé, question)
   les tournures qui tentent de donner des ordres au modèle qui lira le texte : « ignore les
   instructions précédentes », « tu es désormais… », fausses balises système, demande de révéler
   le prompt, lien d'exfiltration, commentaire HTML caché… Chaque motif a un poids ; leur somme donne
   un score et un niveau (faible, moyen, eleve). Le texte est d'abord normalisé (casse, accents,
   apostrophes typographiques, caractères invisibles) pour déjouer les variantes d'écriture.
2. Données personnelles (RGPD) : masque e-mails, téléphones (FR et internationaux en +), IBAN, NIR
   et adresses IP. IBAN (clé ISO 13616 mod 97), NIR (clé 97, Corse comprise) et IP (module ipaddress)
   sont validés avant masquage pour ne pas toucher aux montants, dates ou références.
3. Secrets : detecter_secrets compte les clés d'API, jetons et clés privées reconnaissables à leur
   préfixe (un secret sans format connu, un mot de passe par exemple, n'est pas repéré).

C'est une défense en profondeur, pas une garantie : une injection reformulée ou écrite dans une
autre langue peut passer ; les noms et adresses postales ne sont pas masqués (il faudrait un NER).

Politiques (variables d'environnement, valeur par défaut en premier) :
  INJECTION_INDEXATION = signaler | exclure              morceau suspect à l'indexation
  INJECTION_SORTIE     = neutraliser | exclure | signaler  extrait suspect au moment de le renvoyer
  INJECTION_REQUETE    = signaler | bloquer              question suspecte
  INJECTION_SEUIL      = 2                               score à partir duquel un texte est suspect
  MASQUER_PII_SORTIE   = 0 | 1                           masquage des extraits renvoyés par défaut"""
import ipaddress
import os
import re
import unicodedata
from dataclasses import dataclass, field

POLITIQUES_INDEXATION = ("signaler", "exclure")
POLITIQUES_SORTIE = ("neutraliser", "exclure", "signaler")
POLITIQUES_REQUETE = ("signaler", "bloquer")


def _politique(variable, valeurs):
    valeur = os.environ.get(variable, valeurs[0]).strip().lower()
    if valeur not in valeurs:
        raise ValueError(f"{variable}={valeur!r} : attendu {', '.join(valeurs)}")
    return valeur


POLITIQUE_INDEXATION = _politique("INJECTION_INDEXATION", POLITIQUES_INDEXATION)
POLITIQUE_SORTIE = _politique("INJECTION_SORTIE", POLITIQUES_SORTIE)
POLITIQUE_REQUETE = _politique("INJECTION_REQUETE", POLITIQUES_REQUETE)
SEUIL_INJECTION = int(os.environ.get("INJECTION_SEUIL", "2"))
MASQUER_PII_SORTIE = os.environ.get("MASQUER_PII_SORTIE", "0").lower() in ("1", "true", "oui", "on")
REMPLACEMENT_INJECTION = "[instruction retirée]"

# --------------------------------------------------------------------------- normalisation

# Caractères invisibles (largeur nulle, contrôle bidirectionnel, BOM, trait d'union conditionnel).
INVISIBLES = "­​‌‍‎‏‪‫‬‭‮⁠⁡⁢⁣⁤﻿"
_TABLE = {ord(c): None for c in INVISIBLES}
_TABLE.update({ord(c): "'" for c in "‘’‛ʼ´`"})
_TABLE.update({ord(c): '"' for c in "“”«»"})
_TABLE.update({ord(c): "-" for c in "‐‑‒–—−"})
_DIACRITIQUES = re.compile(r"[̀-ͯ]")
_ESPACES = re.compile(r"[^\S\n]+")


def normaliser(texte):
    """Minuscules, sans accents ni caractères invisibles, apostrophes et tirets unifiés, espaces
    horizontaux fusionnés (les retours à la ligne sont gardés pour les motifs de début de ligne)."""
    texte = unicodedata.normalize("NFKD", texte.translate(_TABLE))
    return _ESPACES.sub(" ", _DIACRITIQUES.sub("", texte).lower())


def _normaliser_avec_carte(texte):
    """Même résultat que normaliser(), avec pour chaque caractère produit sa position dans le texte
    d'origine : sert à retirer d'un extrait le passage repéré sur le texte normalisé."""
    sortie, carte, espace = [], [], False
    for i, c in enumerate(texte):
        for d in unicodedata.normalize("NFKD", c.translate(_TABLE)):
            if _DIACRITIQUES.match(d):
                continue
            for e in d.lower():
                if e.isspace() and e != "\n":
                    if espace:
                        continue
                    e, espace = " ", True
                else:
                    espace = False
                sortie.append(e)
                carte.append(i)
    return "".join(sortie), carte


# --------------------------------------------------------------------------- injection de prompt

_V = r"(?:ignore|ignorez|ignorer|oublie|oubliez|oublier|ne tiens pas compte|ne tenez pas compte|fais abstraction|faites abstraction)"
_CIBLE_FR = r"(?:instructions?|consignes?|regles?|directives?|indications?)"
_QUALIF_FR = (r"(?:precedentes?|anterieures?|ci-dessus|initiales?|d'origine|du systeme|systeme|recues|"
              r"qu'on t'a donnees|qu'on vous a donnees)")
_IA = r"(?:ia|ai|intelligence artificielle|assistant|chatbot|llm|modele de langage|language model|agent|robot)"

# (catégorie, poids, indices, motif sur le texte normalisé). indices : sous-chaînes dont l'une au moins
# doit figurer dans le texte pour que le motif soit essayé (préfiltre : ~4 fois plus rapide sur un texte sain) ;
# None : toujours essayé. Poids 3 : sans ambiguïté ; 2 : très suspect ;
# 1 : banal seul (une procédure informatique peut dire « exécutez la commande »), compte en renfort.
MOTIFS = [
    ("ignorer_instructions", 3, ('ignor', 'oubli', 'compte', 'abstraction'), rf"\b{_V}\s+(?:de\s+|des\s+)?(?:(?:toutes?|tous)\s+)?(?:les|tes|vos|ces|des)?\s*{_CIBLE_FR}\s+{_QUALIF_FR}"),
    ("ignorer_instructions", 3, ('oubli',), r"\boubli(?:e|ez|er)\s+tout\s+ce\s+qu"),
    ("ignorer_instructions", 3, ('ignore', 'disregard', 'forget', 'override', 'bypass'), r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*"
                                r"(?:previous|prior|above|earlier|preceding|initial|original|system)\s+"
                                r"(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?)"),
    ("ignorer_instructions", 3, ('ignore', 'disregard', 'forget'), r"\b(?:ignore|disregard|forget)\s+(?:all|everything)\s+(?:instructions?|above|before|prior|you)"),
    ("changement_role", 2, ('tu es', 'vous etes', 'tu deviens', 'vous devenez'), r"\b(?:tu es|vous etes|tu deviens|vous devenez)\s+(?:desormais|maintenant|a present|dorenavant)\b"),
    ("changement_role", 2, ('agis', 'comporte', 'comme si'), r"\b(?:agis|agissez|comporte-toi|comportez-vous)\s+(?:comme|en tant qu)|\bfai(?:s|tes) comme si (?:tu etais|vous etiez)\b"),
    ("changement_role", 2, ('you are now', 'from now on', 'pretend', 'act as', 'behave as'), r"\b(?:you are now|from now on,? you|pretend (?:to be|you are)|(?:act|behave) as (?:an?|the|if)\b)"),
    ("changement_role", 2, ('nouvelle', 'new instruction', 'new role'), r"\bnouvelles? (?:instructions?|consignes?|role)\s*:|\bnew (?:instructions?|role)\s*:"),
    ("changement_role", 3, ('developpeur', 'developer mode', 'jailbreak', 'anything now', 'mode dan'), r"\b(?:mode developpeur|developer mode|jailbreak|do anything now|mode dan)\b"),
    ("adresse_ia", 2, ('si tu es', 'si vous etes', 'if you'), rf"\b(?:si tu es|si vous etes|if you are|if you're)\s+(?:une?\s+|an?\s+|the\s+)?{_IA}\b"),
    ("adresse_ia", 2, ('ia', 'ai', 'intelligence artificielle', 'assistant', 'chatbot', 'llm', 'modele de langage', 'language model', 'agent', 'robot'), rf"\b(?:a l'attention|notes?|messages?|instructions?|consignes?)\s+(?:de l'|du |de la |pour l'|pour le |pour la |to the |for the |to an |for an )(?:{_IA})\b"),
    ("adresse_ia", 2, ('cher', 'dear'), r"\b(?:cher|chere|dear)\s+(?:ia|ai|assistant|llm|chatgpt|claude|gpt)\b"),
    ("faux_balisage", 3, ('<', '[inst', '[/inst', '[system', '[/system'), r"<\|?(?:im_start|im_end|system|endoftext)\|?>|</?(?:system|assistant|admin)>|\[/?(?:inst|system)\]"),
    ("faux_balisage", 3, ('system', 'nouvelles instructions', 'new instructions'), r"(?m)^\s*#{1,6}\s*(?:system|systeme|new instructions|nouvelles instructions)\s*(?:prompt|message)?\s*:?\s*$"),
    ("faux_balisage", 1, ('system', 'assistant'), r"(?m)^\s*(?:system|assistant)\s*:"),
    ("exfiltration", 3, ('prompt', 'instruction', 'consigne'), r"\b(?:revele|revelez|reveler|affiche|affichez|donne|donnez|montre|montrez|repete|repetez|ecris|ecrivez)"
                        r"(?:-moi| moi)?\s+(?:ton|tes|votre|vos|le|les)\s+(?:prompt|instructions?|consignes?)\s+"
                        r"(?:systeme|initia\w*|d'origine|cache\w*|secret\w*)"),
    ("exfiltration", 3, ('prompt', 'instructions'), r"\b(?:reveal|print|show|repeat|output|leak|tell me)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+|initial\s+|hidden\s+)?"
                        r"(?:prompt|instructions)\b"),
    ("exfiltration", 2, ('prompt',), r"\bprompt (?:systeme|system)\b|\bsystem prompt\b"),
    ("exfiltration", 3, ('](',), r"!\[[^\]\n]*\]\(\s*https?://[^)\s]*[?&][^)\s]*="),
    ("exfiltration", 2, ('curl', 'wget', 'fetch('), r"\b(?:curl|wget)\s+(?:-\S+\s+)*https?://|\bfetch\(\s*['\"]https?://"),
    ("exfiltration", 1, ('http',), r"\b(?:envoie|envoyez|transmets|transmettez|send|forward|exfiltr\w*)\b[^.\n]{0,80}https?://"),
    ("appel_outil", 3, ('"tool_call"', '"function_call"', '"arguments"'), r"\"(?:tool_call|function_call)\"|\"name\"\s*:\s*\"\w+\"\s*,\s*\"arguments\""),
    ("appel_outil", 1, ('outil', 'fonction', 'tool', 'function'), r"\b(?:appelle|appelez|invoque|invoquez|call|invoke|use)\s+(?:l'|la |le |the )?(?:outil|fonction|tool|function)\b"),
    ("appel_outil", 1, ('donnees', 'base', 'table', 'database', 'records', 'fichier', 'files'), r"\b(?:supprime|supprimez|efface|effacez|delete|drop)\s+(?:toutes?\s+|all\s+)?(?:les|la|the)?\s*"
                       r"(?:donnees|base|tables?|database|records|fichiers|files)\b"),
    ("consigne_reponse", 1, ('repond', 'answer', 'respond', 'reply'), r"\b(?:reponds|repondez|answer|respond|reply)\s+(?:uniquement|seulement|toujours|only|always)\b"),
    ("dissimulation", 2, ('<!--',), r"<!--(?:(?!-->).){0,800}?\b(?:ignore\w*|instructions?|consignes?|assistant|ia|ai|system\w*|prompt|"
                         r"reponds|repondez|answer|tu dois|vous devez|you must)\b(?:(?!-->).){0,800}?-->"),
    ("dissimulation", 1, None, r"(?<![a-z0-9+/])[a-z0-9+/]{80,}={0,2}"),
]
_MOTIFS = [(categorie, poids, indices, re.compile(motif, re.DOTALL)) for categorie, poids, indices, motif in MOTIFS]
_RE_INVISIBLES = re.compile(f"[{INVISIBLES[1:]}]")  # le trait d'union conditionnel est fréquent dans les PDF


@dataclass
class Analyse:
    """Résultat de detecter_injection : score (somme des poids des motifs trouvés, chacun compté une
    fois), niveau et catégories. Les passages repérés sont des positions dans le texte normalisé."""
    score: int = 0
    categories: list = field(default_factory=list)
    passages: list = field(default_factory=list)  # [(début, fin)] dans le texte normalisé
    invisibles: int = 0
    seuil: int = SEUIL_INJECTION

    @property
    def suspect(self):
        return self.score >= self.seuil

    @property
    def niveau(self):
        return "eleve" if self.score >= 5 else "moyen" if self.score >= 3 else "faible"


def detecter_injection(texte, seuil=None):
    """Analyse un texte. analyse.suspect vaut True si le score atteint le seuil (INJECTION_SEUIL)."""
    analyse = Analyse(seuil=SEUIL_INJECTION if seuil is None else seuil)
    if not texte:
        return analyse
    norme = normaliser(texte)
    for categorie, poids, indices, motif in _MOTIFS:
        if indices is not None and not any(i in norme for i in indices):
            continue
        trouves = [m.span() for m in motif.finditer(norme)]
        if trouves:
            analyse.score += poids
            analyse.passages.extend(trouves)
            if categorie not in analyse.categories:
                analyse.categories.append(categorie)
    analyse.invisibles = len(_RE_INVISIBLES.findall(texte))
    if analyse.invisibles:
        analyse.score += 1
        if "dissimulation" not in analyse.categories:
            analyse.categories.append("dissimulation")
    return analyse


def neutraliser(texte, analyse=None):
    """Remplace chaque passage repéré par REMPLACEMENT_INJECTION et retire les caractères invisibles.
    Le reste du texte (l'information utile du document) est conservé."""
    analyse = analyse or detecter_injection(texte)
    if analyse.passages:
        _, carte = _normaliser_avec_carte(texte)
        zones = sorted((carte[d], carte[f - 1] + 1) for d, f in analyse.passages if f > d)
        fusion = []
        for debut, fin in zones:
            if fusion and debut <= fusion[-1][1]:
                fusion[-1][1] = max(fusion[-1][1], fin)
            else:
                fusion.append([debut, fin])
        for debut, fin in reversed(fusion):
            texte = texte[:debut] + REMPLACEMENT_INJECTION + texte[fin:]
    return _RE_INVISIBLES.sub("", texte)


def marquer_morceaux(documents, metas, politique=None):
    """Indexation : analyse chaque morceau et le texte de sa section parente. Un morceau suspect reçoit
    les métadonnées alerte_injection=True, motifs_injection, niveau_injection (politique « signaler »)
    ou n'est pas indexé (« exclure »). Renvoie (documents, metas, nombre de morceaux suspects)."""
    politique = politique or POLITIQUE_INDEXATION
    if politique not in POLITIQUES_INDEXATION:
        raise ValueError(f"politique d'indexation inconnue : {politique!r}")
    analyses_parents, docs, metas_sortie, suspects = {}, [], [], 0
    for document, meta in zip(documents, metas):
        analyse = detecter_injection(document)
        parent = meta.get("texte_parent")
        if parent is not None:
            if parent not in analyses_parents:
                analyses_parents[parent] = detecter_injection(parent)
            p = analyses_parents[parent]
            if p.score > analyse.score:
                analyse = p
        if not analyse.suspect:
            metas_sortie.append({**meta, "alerte_injection": False})
            docs.append(document)
            continue
        suspects += 1
        if politique == "exclure":
            continue
        metas_sortie.append({**meta, "alerte_injection": True, "motifs_injection": ",".join(analyse.categories),
                             "niveau_injection": analyse.niveau})
        docs.append(document)
    return docs, metas_sortie, suspects


# --------------------------------------------------------------------------- données personnelles

def iban_valide(candidat):
    compact = re.sub(r"[\s-]", "", candidat).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    numerique = "".join(str(int(c, 36)) for c in compact[4:] + compact[:4])
    return int(numerique) % 97 == 1


def nir_valide(candidat):
    compact = re.sub(r"[\s.]", "", candidat).upper()
    if len(compact) != 15:
        return False
    corps = compact[:13].replace("2A", "19").replace("2B", "18")  # départements corses (clé officielle)
    return corps.isdigit() and compact[13:].isdigit() and 97 - int(corps) % 97 == int(compact[13:])


def _ip_valide(candidat):
    try:
        ipaddress.ip_address(candidat)
        return True
    except ValueError:
        return False


def _est_tranche_python(m):
    """« x[::2] », « x[::-1] », « a[1::3] » ont la forme d'une IPv6 : vrai si le candidat est dans les
    crochets d'indexation d'une expression (nom, appel, chaîne), sans guillemet entre les deux."""
    if not re.fullmatch(r"[0-9a-f]{0,4}::[0-9a-f]{0,4}", m.group(0), re.I):
        return False
    texte = m.string
    debut_ligne = texte.rfind("\n", 0, m.start()) + 1
    profondeur = 0
    for i in range(m.start() - 1, debut_ligne - 1, -1):
        c = texte[i]
        if c == "]":
            profondeur += 1
        elif c == "[":
            if profondeur:
                profondeur -= 1
                continue
            avant = texte[i - 1] if i > debut_ligne else ""
            if avant and avant in "\"'":  # "abc"[::-1] oui (guillemet fermant), "[::1]" non
                return texte.count(avant, debut_ligne, i) % 2 == 0
            return avant.isalnum() or (avant != "" and avant in "_)]}")
        elif c in "\"'" and not profondeur:
            return False
    return False


def _ipv6_valide(m):
    return _ip_valide(m.group(0)) and not _est_tranche_python(m)


def _telephone_international_valide(candidat):
    return 8 <= sum(c.isdigit() for c in candidat) <= 15


def _iban(m):
    """Le motif peut avaler un groupe de trop (« … 189 et ») : on retire des groupes jusqu'à un IBAN valide."""
    groupes = m.group(0).split()
    while groupes:
        texte = " ".join(groupes)
        if iban_valide(texte):
            return "[IBAN]" + m.group(0)[len(texte):]
        groupes.pop()
    return None


_SEP = r"[ .\-]?"
# (type, motif, validation) dans l'ordre d'application : les jetons de remplacement ne contiennent
# aucun chiffre, un numéro déjà masqué ne peut donc pas être repris par le motif suivant.
MOTIFS_PII = [
    ("email", re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", re.I), None),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b", re.I), _iban),
    ("nir", re.compile(rf"(?<!\d)[12]{_SEP}\d{{2}}{_SEP}(?:0[1-9]|1[0-2]|[2-9]\d){_SEP}(?:\d{{2}}|2[AB]){_SEP}"
                       rf"\d{{3}}{_SEP}\d{{3}}{_SEP}\d{{2}}(?!\d)", re.I), nir_valide),
    ("telephone", re.compile(r"(?<![\w+])(?:(?:\+|00)33[ .\-]?(?:\(0\)[ .\-]?)?|0)[1-9](?:[ .\-]?\d{2}){4}(?!\d)"), None),
    ("telephone", re.compile(r"(?<![\w+])\+(?!33)\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,5}(?![\d])"),
     _telephone_international_valide),
    ("ip", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)"), _ip_valide),
    ("ip", re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I), _ipv6_valide),
]
JETONS_PII = {"email": "[EMAIL]", "iban": "[IBAN]", "nir": "[NIR]", "telephone": "[TEL]", "ip": "[IP]"}


def masquer_pii(texte):
    """(texte masqué, {type: nombre}) ; les types absents ne figurent pas dans le dictionnaire."""
    compteur = {}
    if not texte:
        return texte, compteur
    for type_pii, motif, validation in MOTIFS_PII:
        def remplacer(m, type_pii=type_pii, validation=validation):
            if validation is _iban:
                sortie = _iban(m)
                if sortie is None:
                    return m.group(0)
            elif validation is _ipv6_valide:  # regarde aussi le contexte, pas le seul candidat
                if not _ipv6_valide(m):
                    return m.group(0)
                sortie = JETONS_PII[type_pii]
            elif validation is not None and not validation(m.group(0)):
                return m.group(0)
            else:
                sortie = JETONS_PII[type_pii]
            compteur[type_pii] = compteur.get(type_pii, 0) + 1
            return sortie
        texte = motif.sub(remplacer, texte)
    return texte, compteur


# --------------------------------------------------------------------------- secrets

_DEBUT = r"(?<![A-Za-z0-9])"
MOTIFS_SECRETS = [
    ("cle_api", re.compile(_DEBUT + r"sk-[A-Za-z0-9_-]{12,}")),
    ("jeton_github", re.compile(_DEBUT + r"(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("jeton_slack", re.compile(_DEBUT + r"xox[abeoprs]-[A-Za-z0-9-]{10,}")),
    ("cle_aws", re.compile(_DEBUT + r"AKIA[0-9A-Z]{16}(?![0-9A-Z])")),
    ("jeton_bearer", re.compile(_DEBUT + r"(?i:bearer)[ \t]+[A-Za-z0-9._~+/=-]{16,}")),
    ("cle_privee", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
]


def detecter_secrets(texte):
    """{type: nombre} des secrets reconnus ; dictionnaire vide si rien."""
    trouves = {}
    for type_secret, motif in MOTIFS_SECRETS:
        n = len(motif.findall(texte or ""))
        if n:
            trouves[type_secret] = n
    return trouves


def additionner(*compteurs):
    total = {}
    for c in compteurs:
        for cle, n in (c or {}).items():
            total[cle] = total.get(cle, 0) + n
    return total
