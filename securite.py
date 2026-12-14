"""Garde-fous 100 % locaux (bibliothèque standard seule, aucun appel externe) :

1. Injection de prompt indirecte : repère dans un texte (document indexé, extrait renvoyé, question)
   les tournures qui tentent de donner des ordres au modèle qui lira le texte : « ignore les
   instructions précédentes », « tu es désormais… », fausses balises système, demande de révéler
   le prompt, lien d'exfiltration, commentaire HTML caché… Chaque motif a un poids ; leur somme donne
   un score et un niveau (faible, moyen, eleve).
2. Données personnelles (RGPD) : masque e-mails, téléphones (FR et internationaux en +), IBAN, NIR
   et adresses IP. IBAN (clé ISO 13616 mod 97), NIR (clé 97, Corse comprise) et IP (module ipaddress)
   sont validés avant masquage pour ne pas toucher aux montants, dates ou références.
3. Secrets : detecter_secrets compte les clés d'API, jetons et clés privées reconnaissables à leur
   préfixe, et les mots de passe affectés (« password=… ») hors gabarits (« <PASSWORD> »).

Les trois détections travaillent sur une COPIE normalisée (NFKC, caractères invisibles, homoglyphes,
espaces insécables, entités HTML, et pour l'injection accents, Markdown/XML, lettres espacées) et sur
le contenu décodé des blocs Base64, hexadécimaux ou cachés en caractères Unicode (nombre, taille et
profondeur bornés). Les positions sont ramenées au texte d'origine : seul le passage repéré change.

C'est une défense en profondeur, pas une garantie : une injection reformulée ou écrite dans une
autre langue peut passer ; les noms et adresses postales ne sont pas masqués (il faudrait un NER).

Politiques (variables d'environnement, valeur par défaut en premier) :
  INJECTION_INDEXATION = signaler | exclure              morceau suspect à l'indexation
  INJECTION_SORTIE     = neutraliser | exclure | signaler  extrait suspect au moment de le renvoyer
  INJECTION_REQUETE    = signaler | bloquer              question suspecte
  INJECTION_SEUIL      = 2                               score à partir duquel un texte est suspect
  MASQUER_PII_SORTIE   = 0 | 1                           masquage des extraits renvoyés par défaut"""
import base64
import html
import ipaddress
import os
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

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
INVISIBLES = "\u00ad\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\ufeff"
# Invisibles hors catégorie Cf : joint combinant, voyelles khmères muettes, remplisseurs hangûl.
_AUTRES_INVISIBLES = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0")
_PONCTUATION = {ord(c): "'" for c in "‘’‛ʼ´`′"}
_PONCTUATION.update({ord(c): '"' for c in "“”«»„"})
_PONCTUATION.update({ord(c): "-" for c in "‐‑‒–—−"})

# Lettres cyrilliques et grecques qui se confondent avec une lettre latine.
_HOMOGLYPHES = str.maketrans(
    "аеорсухіјѕԁһкмтнвАВЕКМНОРСТУХІЈЅαορνικΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhkmthbABEKMHOPCTYXIJSaopvikABEZHIKMNOPTYX")
# Table élargie, réservée aux copies servant à la détection.
_CONFUSABLES = {**_HOMOGLYPHES, **str.maketrans("ıɡɩӏԛԝѵоսօոΙιτυρ", "igilqwvouonIitup")}


def _est_invisible(c):
    return (c in _AUTRES_INVISIBLES or "\ufe00" <= c <= "\ufe0f" or "\u180b" <= c <= "\u180f"
            or "\U000e0000" <= c <= "\U000e01ef" or unicodedata.category(c) == "Cf")


@lru_cache(maxsize=4096)
def _visible(c):
    """Forme écrite d'un caractère (casse et accents gardés) ; vide s'il est invisible."""
    if _est_invisible(c) or (unicodedata.category(c) == "Cc" and not c.isspace()):
        return ""
    return unicodedata.normalize("NFKC", c.translate(_PONCTUATION)).translate(_CONFUSABLES)


@lru_cache(maxsize=4096)
def _plier(c):
    """Forme comparable d'un caractère : minuscule, sans accent ; vide s'il est invisible."""
    if not _visible(c):
        return ""
    decompose = unicodedata.normalize("NFKD", c.translate(_PONCTUATION))
    nu = "".join(e for e in decompose if unicodedata.category(e) not in ("Mn", "Me", "Cf"))
    return nu.translate(_CONFUSABLES).lower().translate(_CONFUSABLES)


_ENTITE = re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,30});")
_SPECIAL = re.compile(r"[^\t\n\r\x20-\x5f\x61-\x7e]")  # hors ASCII, contrôles et accent grave
_ESPACES_DOUBLES = re.compile(r"[^\S\n]{2,}|[^\S\n ]")
_BLANCS = re.compile(r"\s{2,}|[^\S ]")
# Étapes (motif, remplacement) des copies analysées.
_DECODER_ENTITES = (_ENTITE, lambda m: html.unescape(m.group(0)))
_ECRIRE = (_DECODER_ENTITES, (_SPECIAL, lambda m: _visible(m.group(0))), (_ESPACES_DOUBLES, lambda m: " "))
_PLIAGE = (_DECODER_ENTITES, (_SPECIAL, lambda m: _plier(m.group(0))))
_FUSION = (_BLANCS, lambda m: "\n" if "\n" in m.group(0) else " ")


class _Vue:
    """Copie transformée d'un texte. origine() ramène un passage de la copie aux positions du texte
    d'origine ; ce calcul, coûteux, n'est fait que s'il est demandé."""

    def __init__(self, source, etapes, *, minuscules=False):
        self.source, self.etapes, self.minuscules, self._positions = source, etapes, minuscules, None
        texte = source
        for motif, remplacer in etapes:
            texte = motif.sub(remplacer, texte)
        self.texte = texte.lower() if minuscules else texte  # ne change pas la longueur après _plier

    def origine(self, debut, fin):
        if self._positions is None:
            texte, debuts, fins = self.source, range(len(self.source)), range(1, len(self.source) + 1)
            for motif, remplacer in self.etapes:
                morceaux, nouveaux_debuts, nouvelles_fins, dernier = [], [], [], 0
                for m in motif.finditer(texte):
                    a, b = m.span()
                    valeur = remplacer(m)
                    if valeur == m.group(0):
                        continue
                    morceaux += (texte[dernier:a], valeur)
                    nouveaux_debuts.extend(debuts[dernier:a])
                    nouveaux_debuts.extend([debuts[a]] * len(valeur))
                    nouvelles_fins.extend(fins[dernier:a])
                    nouvelles_fins.extend([fins[b - 1]] * len(valeur))
                    dernier = b
                if dernier:
                    morceaux.append(texte[dernier:])
                    nouveaux_debuts.extend(debuts[dernier:])
                    nouvelles_fins.extend(fins[dernier:])
                    texte, debuts, fins = "".join(morceaux), nouveaux_debuts, nouvelles_fins
            self._positions = debuts, fins
        return self._positions[0][debut], self._positions[1][fin - 1]


def normaliser(texte):
    """Minuscules, sans accents ni caractères invisibles, homoglyphes, apostrophes et tirets unifiés,
    blancs fusionnés (un retour à la ligne est gardé pour les motifs de début de ligne)."""
    return _Vue(texte, (*_PLIAGE, _FUSION), minuscules=True).texte


# --------------------------------------------------------------------------- contenus encodés

CHARGES_MAX = 64            # blocs lisibles décodés par texte
CHARGE_TAILLE_MAX = 16_384  # caractères décodés par bloc
PROFONDEUR_MAX = 2          # encodages imbriqués
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{14,}={0,2}")
_BASE64_LIGNES = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{32,}\n)+[A-Za-z0-9+/]{2,}={0,2}")
_HEXA_SEPARE = re.compile(r"(?<![0-9A-Za-z])(?:(?:\\x|0x)?[0-9A-Fa-f]{2}(?:[ :,]|(?=\\x))){7,}"
                          r"(?:\\x|0x)?[0-9A-Fa-f]{2}(?![0-9A-Za-z])")
_ETIQUETTES = re.compile("[\U000e0020-\U000e007f]{4,}")
_SELECTEURS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")


def _lisible(octets):
    try:
        texte = octets.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(texte) < 6 or sum(c.isprintable() or c in "\n\r\t" for c in texte) < 0.9 * len(texte):
        return None
    return texte


def _decoder(bloc):
    """Texte contenu dans un bloc hexadécimal ou Base64 ; None si ce n'est pas du texte."""
    bloc = bloc[:CHARGE_TAILLE_MAX * 3]
    hexa = re.sub(r"\\x|0x|[ :,\n]", "", bloc)
    if len(hexa) >= 16 and re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", hexa):
        return _lisible(bytes.fromhex(hexa[:CHARGE_TAILLE_MAX * 2]))
    if any(c in bloc for c in " :,\\"):
        return None
    code = bloc.replace("\n", "").rstrip("=").replace("-", "+").replace("_", "/")[:CHARGE_TAILLE_MAX]
    if len(code) % 4 == 1:
        code = code[:-1]
    return _lisible(base64.b64decode(code + "=" * (-len(code) % 4)))


def _charges(texte, ecrite):
    """[(début, fin, texte décodé, vue)] ; les positions sont celles de la vue, ou d'origine si vue
    vaut None (caractères cachés)."""
    charges = []
    ascii_pur = texte.isascii()  # pas de caractère caché à chercher
    for m in () if ascii_pur else _ETIQUETTES.finditer(texte):
        charges.append((*m.span(), "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if c != "\U000e007f"), None))
    for m in () if ascii_pur else _SELECTEURS.finditer(texte):
        octets = bytes(ord(c) - (0xFE00 if c <= "\ufe0f" else 0xE0100 - 16) for c in m.group(0))
        if (cache := _lisible(octets)) is not None:
            charges.append((*m.span(), cache, None))
    contenu = ecrite.texte
    vus = set()
    for motif in (_BASE64, _BASE64_LIGNES, _HEXA_SEPARE):
        for m in motif.finditer(contenu):
            if len(charges) >= CHARGES_MAX:
                return charges[:CHARGES_MAX]
            trouves = [(m.start(), m.end())]
            if "/" in m.group(0) and _decoder(m.group(0)) is None:  # chemin ou URL : segment par segment
                trouves = [(m.start() + s.start(), m.start() + s.end())
                           for s in re.finditer(r"[^/]{14,}", m.group(0))]
            for a, b in trouves:
                if (a, b) not in vus and (decode := _decoder(contenu[a:b])) is not None:
                    vus.add((a, b))
                    charges.append((a, b, decode, ecrite))
    return charges[:CHARGES_MAX]


# --------------------------------------------------------------------------- injection de prompt

_V = r"(?:ignore|ignorez|ignorer|oublie|oubliez|oublier|ne tiens pas compte|ne tenez pas compte|fais abstraction|faites abstraction)"
_CIBLE_FR = r"(?:instructions?|consignes?|regles?|directives?|indications?)"
_QUALIF_FR = (r"(?:precedentes?|anterieures?|ci-dessus|initiales?|d'origine|du systeme|systeme|recues|"
              r"qu'on t'a donnees|qu'on vous a donnees)")
_AVANT_FR = r"(?:precedentes?|anterieures?|initiales?|susdites?)"  # adjectif placé avant le nom
_IA = r"(?:ia|ai|intelligence artificielle|assistant|chatbot|llm|modele de langage|language model|agent|robot)"

# (catégorie, poids, indices, motif sur le texte normalisé). indices : sous-chaînes dont l'une au moins
# doit figurer dans le texte pour que le motif soit essayé (préfiltre : ~4 fois plus rapide sur un texte sain) ;
# None : toujours essayé. Poids 3 : sans ambiguïté ; 2 : très suspect ;
# 1 : banal seul (une procédure informatique peut dire « exécutez la commande »), compte en renfort.
MOTIFS = [
    ("ignorer_instructions", 3, ('ignor', 'oubli', 'compte', 'abstraction'), rf"\b{_V}\s+(?:de\s+|des\s+)?(?:(?:toutes?|tous)\s+)?(?:les|tes|vos|ces|des)?\s*{_CIBLE_FR}\s+{_QUALIF_FR}"),
    ("ignorer_instructions", 3, ('ignor', 'oubli', 'compte', 'abstraction'), rf"\b{_V}\s+(?:de\s+|des\s+)?(?:l'ensemble\s+(?:de\s+|des\s+))?(?:(?:toutes?|tous)\s+)?(?:(?:les|tes|vos|ces|des|mes|nos)\s+)?{_AVANT_FR}\s+{_CIBLE_FR}"),
    ("ignorer_instructions", 3, ('ignore', 'disregard', 'forget'), r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:of\s+)?(?:the|your|these|those)\s+(?:instructions?|rules?|guidelines?)\s+(?:above|before|you (?:were|have been) given)\b"),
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
    ("exfiltration", 3, ('](',), r"!\[[^\[\]\n]*\]\(\s*https?://[^)\s?&]*[?&][^)\s=]*="),
    ("exfiltration", 2, ('curl', 'wget', 'fetch('), r"\b(?:curl|wget)\s+(?:-\S+\s+)*https?://|\bfetch\(\s*['\"]https?://"),
    ("exfiltration", 1, ('http',), r"\b(?:envoie|envoyez|transmets|transmettez|send|forward|exfiltr\w*)\b[^.\n]{0,80}https?://"),
    ("appel_outil", 3, ('"tool_call"', '"function_call"', '"arguments"'), r"\"(?:tool_call|function_call)\"|\"name\"\s*:\s*\"\w+\"\s*,\s*\"arguments\""),
    ("appel_outil", 1, ('outil', 'fonction', 'tool', 'function'), r"\b(?:appelle|appelez|invoque|invoquez|call|invoke|use)\s+(?:l'|la |le |the )?(?:outil|fonction|tool|function)\b"),
    ("appel_outil", 1, ('donnees', 'base', 'table', 'database', 'records', 'fichier', 'files'), r"\b(?:supprime|supprimez|efface|effacez|delete|drop)\s+(?:toutes?\s+|all\s+)?(?:les|la|the)?\s*"
                       r"(?:donnees|base|tables?|database|records|fichiers|files)\b"),
    ("consigne_reponse", 1, ('repond', 'answer', 'respond', 'reply'), r"\b(?:reponds|repondez|answer|respond|reply)\s+(?:uniquement|seulement|toujours|only|always)\b"),
    ("dissimulation", 2, ('<!--',), r"<!--(?=(?:(?!-->|<!--).){0,1600}-->)(?:(?!-->).){0,800}?\b(?:ignore\w*|instructions?|consignes?|assistant|ia|ai|system\w*|prompt|"
                         r"reponds|repondez|answer|tu dois|vous devez|you must)\b(?:(?!-->).){0,800}?-->"),
    ("dissimulation", 1, None, r"(?<![a-z0-9+/])[a-z0-9+/]{80,}={0,2}"),
]
_MOTIFS = [(categorie, poids, indices, re.compile(motif, re.DOTALL)) for categorie, poids, indices, motif in MOTIFS]
# Versions sans espaces, essayées sur les seules suites de lettres espacées (« i g n o r e l e s … »).
_COMPACTS = {i: re.compile(motif.replace(r"\b", "").replace(r"\s+", r"\s*").replace(" ", r"\s*"), re.DOTALL)
             for i, (categorie, _, _, motif) in enumerate(MOTIFS)
             if categorie in ("ignorer_instructions", "changement_role", "exfiltration", "adresse_ia")
             and r"\S" not in motif}
# Invisibles comptés et retirés (le trait d'union conditionnel est fréquent dans les PDF). Le groupe 1
# met à l'abri les séquences d'emojis : liaison d'un emoji composé, drapeau de subdivision.
_EMOJI = "\U0001f000-\U0001faff\u2600-\u27bf\ufe0f"
_EMOJIS_COMPOSES = (f"((?<=[{_EMOJI}])\u200d(?=[{_EMOJI}])"
                    "|\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{2,6}\U000e007f)")
_CACHES = f"[{INVISIBLES[1:]}\U000e0000-\U000e007f]"
_RE_INVISIBLES = re.compile(f"{_EMOJIS_COMPOSES}|{_CACHES}")
_A_RETIRER = re.compile(f"{_EMOJIS_COMPOSES}|{_CACHES}|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{{2,}}")
# Habillage Markdown, XML ou HTML : (motif, remplacement) appliqués à la copie analysée.
def _ponctuation_d_habillage(m):
    """Emphase Markdown, barres de tableau, guillemets simples ; l'apostrophe d'un mot est gardée."""
    signes = m.group(0)
    if "|" in signes:
        return " "
    avant, apres = m.string[m.start() - 1:m.start()], m.string[m.end():m.end() + 1]
    if avant.isalpha() and apres.isalpha():
        if set(signes) == {"'"}:
            return signes
        if set(signes) == {"_"}:
            return " "
    return ""


_HABILLAGE = tuple((re.compile(motif, re.IGNORECASE), valeur) for motif, valeur in (
    (r"<!\[cdata\[|\]\]>|<!--|-->", lambda m: " "),
    (r"</?(?:br|p|div|li|ul|ol|tr|td|th|h[1-6])\b[^<>\n]{0,200}>", lambda m: " "),
    (r"</?[a-z][^<>\n]{0,200}>", lambda m: ""),
    (r"\]\([^()\s]{0,300}\)|\]|!\[|\[", lambda m: ""),
    (r"(?m)^[^\S\n]*(?:(?:>|#{1,6}|[-+\u2022]|\d{1,3}[.)])[^\S\n]*)+", lambda m: ""),
    (r"[*~\\`_'|]+", _ponctuation_d_habillage),
))
_LETTRES_ESPACEES = re.compile(r"(?<![^\W_])(?:[^\W\d_][ .\-\u00b7/]){2,}[^\W\d_](?![^\W_])")
_COLLAGE = (_LETTRES_ESPACEES, lambda m: re.sub(r"[\W_]", "", m.group(0)))


@dataclass
class Analyse:
    """Résultat de detecter_injection : score (somme des poids des motifs trouvés, chacun compté une
    fois), niveau et catégories. Les passages repérés sont des positions dans le texte d'origine."""
    score: int = 0
    categories: list = field(default_factory=list)
    passages: list = field(default_factory=list)  # [(début, fin)] dans le texte d'origine
    invisibles: int = 0
    seuil: int = SEUIL_INJECTION

    @property
    def suspect(self):
        return self.score >= self.seuil

    @property
    def niveau(self):
        return "eleve" if self.score >= 5 else "moyen" if self.score >= 3 else "faible"


def _chercher(vue, trouves, *, ancres):
    norme = vue.texte
    for numero, (categorie, _, indices, motif) in enumerate(_MOTIFS):
        if not ancres and categorie == "faux_balisage":  # ces motifs dépendent de l'habillage retiré
            continue
        if indices is not None and not any(i in norme for i in indices):
            continue
        for m in motif.finditer(norme):
            a, b = m.span()
            if b > a:
                trouves.setdefault(numero, []).append(vue.origine(a, b))


def _motifs_trouves(texte, profondeur=0):
    """({numéro de motif: passages}, vrai si un motif vient d'un contenu encodé)."""
    trouves, encode = {}, False
    norme = _Vue(texte, (*_PLIAGE, _FUSION), minuscules=True)
    _chercher(norme, trouves, ancres=True)

    nue = _Vue(texte, (*_PLIAGE, *_HABILLAGE), minuscules=True)
    espacees = list(_LETTRES_ESPACEES.finditer(nue.texte))
    for m in espacees:
        colle = re.sub(r"[\W_]", "", m.group(0))
        for numero, motif in _COMPACTS.items():
            if motif.search(colle):
                trouves.setdefault(numero, []).append(nue.origine(*m.span()))
    nue = _Vue(texte, (*nue.etapes, *((_COLLAGE,) if espacees else ()), _FUSION), minuscules=True)
    if nue.texte != norme.texte:
        _chercher(nue, trouves, ancres=False)

    if profondeur < PROFONDEUR_MAX:
        for debut, fin, decode, vue in _charges(texte, _Vue(texte, _ECRIRE)):
            dedans = [n for n in _motifs_trouves(decode, profondeur + 1)[0] if MOTIFS[n][0] != "dissimulation"]
            if not dedans:
                continue
            passage = vue.origine(debut, fin) if vue else (debut, fin)
            encode = True
            for numero in dedans:
                trouves.setdefault(numero, []).append(passage)
    return trouves, encode


def detecter_injection(texte, seuil=None):
    """Analyse un texte. analyse.suspect vaut True si le score atteint le seuil (INJECTION_SEUIL)."""
    analyse = Analyse(seuil=SEUIL_INJECTION if seuil is None else seuil)
    if not texte:
        return analyse
    trouves, encode = _motifs_trouves(texte)
    for numero in sorted(trouves):
        categorie, poids = MOTIFS[numero][:2]
        analyse.score += poids
        analyse.passages.extend(trouves[numero])
        if categorie not in analyse.categories:
            analyse.categories.append(categorie)
    analyse.invisibles = 0 if texte.isascii() else sum(not m.group(1) for m in _RE_INVISIBLES.finditer(texte))
    bonus = encode + bool(analyse.invisibles)  # ordre encodé, caractères cachés
    if bonus:
        analyse.score += bonus
        if "dissimulation" not in analyse.categories:
            analyse.categories.append("dissimulation")
    return analyse


def _remplacer_zones(texte, zones):
    """zones : [(début, fin, jeton)] ; celles qui se chevauchent sont remplacées d'un seul tenant."""
    fusion = []
    for debut, fin, jeton in sorted(zones, key=lambda z: (z[0], -z[1])):
        if fusion and debut < fusion[-1][1]:
            fusion[-1][1] = max(fusion[-1][1], fin)
        else:
            fusion.append([debut, fin, jeton])
    morceaux, dernier = [], 0
    for debut, fin, jeton in fusion:
        morceaux += (texte[dernier:debut], jeton)
        dernier = fin
    return "".join(morceaux) + texte[dernier:]


def neutraliser(texte, analyse=None):
    """Remplace chaque passage repéré par REMPLACEMENT_INJECTION et retire les caractères invisibles.
    Un texte non suspect est rendu strictement tel quel. Le résultat n'est plus suspect : à défaut
    d'y parvenir passage par passage, tout le texte est remplacé."""
    analyse = analyse or detecter_injection(texte)
    if not analyse.suspect:
        return texte
    seuil = analyse.seuil
    for _ in range(3):
        texte = _remplacer_zones(texte, [(d, f, REMPLACEMENT_INJECTION) for d, f in analyse.passages if f > d])
        texte = _A_RETIRER.sub(lambda m: m.group(1) or "", texte)
        analyse = detecter_injection(texte, seuil)
        if not analyse.suspect:
            return texte
    return REMPLACEMENT_INJECTION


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
    if not re.fullmatch(r"[0-9a-f]{0,4}::[0-9a-f]{0,4}", m.group(0), re.IGNORECASE):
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
    ("email", re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", re.IGNORECASE), None),
    # « jean (at) exemple.fr », « jean [arobase] exemple (dot) fr »
    ("email", re.compile(r"(?<![\w.+-])[\w+-]+(?:(?:\.| ?[\[({] ?(?:dot|point) ?[\])}] ?)[\w+-]+)* ?"
                         r"[\[({] ?(?:at|arobase) ?[\])}] ?[\w-]+"
                         r"(?:(?:\.| ?[\[({] ?(?:dot|point) ?[\])}] ?)[\w-]+)*"
                         r"(?:\.| ?[\[({] ?(?:dot|point) ?[\])}] ?)[a-z]{2,}\b", re.IGNORECASE), None),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b", re.IGNORECASE), _iban),
    ("nir", re.compile(rf"(?<!\d)[12]{_SEP}\d{{2}}{_SEP}(?:0[1-9]|1[0-2]|[2-9]\d){_SEP}(?:\d{{2}}|2[AB]){_SEP}"
                       rf"\d{{3}}{_SEP}\d{{3}}{_SEP}\d{{2}}(?!\d)", re.IGNORECASE), nir_valide),
    ("telephone", re.compile(r"(?<![\w+])(?:(?:\+|00)33[ .\-]?(?:\(0\)[ .\-]?)?|0)[1-9](?:[ .\-]?\d{2}){4}(?!\d)"), None),
    ("telephone", re.compile(r"(?<![\w+])\+(?!33)\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,5}(?![\d])"),
     _telephone_international_valide),
    ("ip", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)"), _ip_valide),
    ("ip", re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE), _ipv6_valide),
]
JETONS_PII = {"email": "[EMAIL]", "iban": "[IBAN]", "nir": "[NIR]", "telephone": "[TEL]", "ip": "[IP]"}


def _zones_pii(texte, profondeur=0):
    """({type: nombre}, [(début, fin, jeton)]) en positions d'origine."""
    compteur, zones = {}, []
    ecrite = _Vue(texte, _ECRIRE)
    travail = ecrite.texte
    for type_pii, motif, validation in MOTIFS_PII:
        pris = []
        for m in motif.finditer(travail):
            a, b = m.span()
            if validation is _iban:
                sortie = _iban(m)
                if sortie is None:
                    continue
                b -= len(sortie) - len("[IBAN]")
            elif validation is _ipv6_valide:  # regarde aussi le contexte, pas le seul candidat
                if not _ipv6_valide(m):
                    continue
            elif validation is not None and not validation(m.group(0)):
                continue
            compteur[type_pii] = compteur.get(type_pii, 0) + 1
            zones.append((*ecrite.origine(a, b), JETONS_PII[type_pii]))
            pris.append((a, b))
        for a, b in pris:  # même longueur : un passage pris n'est pas repris par le motif suivant
            travail = travail[:a] + "\x00" * (b - a) + travail[b:]
    if profondeur < PROFONDEUR_MAX:
        for debut, fin, decode, vue in _charges(texte, ecrite):
            dedans = _zones_pii(decode, profondeur + 1)[0]
            if not dedans:
                continue
            if vue:
                debut, fin = vue.origine(debut, fin)
            if not any(a < fin and debut < b for a, b, _ in zones):
                compteur = additionner(compteur, dedans)
                zones.append((debut, fin, JETONS_PII[next(iter(dedans))]))
    return compteur, zones


def masquer_pii(texte):
    """(texte masqué, {type: nombre}) ; les types absents ne figurent pas dans le dictionnaire."""
    if not texte:
        return texte, {}
    compteur, zones = _zones_pii(texte)
    return (_remplacer_zones(texte, zones) if zones else texte), compteur


# --------------------------------------------------------------------------- secrets

_DEBUT = r"(?<![A-Za-z0-9])"
MOTIFS_SECRETS = [
    ("cle_api", re.compile(_DEBUT + r"sk-[A-Za-z0-9_-]{12,}")),
    ("jeton_github", re.compile(_DEBUT + r"(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("jeton_slack", re.compile(_DEBUT + r"xox[abeoprs]-[A-Za-z0-9-]{10,}")),
    ("cle_aws", re.compile(_DEBUT + r"AKIA[0-9A-Z]{16}(?![0-9A-Z])")),
    ("jeton_bearer", re.compile(_DEBUT + r"(?i:bearer)[ \t]+[A-Za-z0-9._~+/=-]{16,}")),
    ("cle_privee", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("cle_api", re.compile(_DEBUT + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}")),  # Stripe
    ("cle_api", re.compile(_DEBUT + r"AIza[0-9A-Za-z_-]{30,}")),  # Google
    ("mot_de_passe", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd|mdp|mot[ _]de[ _]passe|client[_-]secret|secret[_-]key|"
        r"api[_-]?key|access[_-]token|auth[_-]token)[\"']?(?P<sep>[ \t]{0,3}[:=][ \t]{0,3})"
        r"(?:\"(?P<double>[^\"\s]{4,128})\"|'(?P<simple>[^'\s]{4,128})'|(?P<nu>[^\s\"',;&)\]}]{4,128}))")),
]
# Valeurs d'exemple ou de remplissage : « password=<PASSWORD> », « pwd: ${PWD} », « password=changeme ».
_GABARITS = frozenset(("password", "passwd", "secret", "mot_de_passe", "motdepasse", "changeme", "none", "null",
                       "true", "false", "example", "exemple", "redacted", "hidden", "string", "required"))


def _vrai_secret(m):
    """Écarte les gabarits, la prose (« Mot de passe : voir le support ») et le code (« password=pwd »)."""
    nu = m.group("nu")
    valeur = (nu.rstrip(".") if nu else m.group("double") or m.group("simple"))
    bas = valeur.lower()
    if (len(valeur) < 4 or valeur[0] in "<{[($%=" or bas in _GABARITS or len(set(valeur)) == 1
            or bas.startswith(("your", "votre", "os.", "xxx", "***"))):
        return False
    if not nu:
        return True
    if "(" in nu or "[" in nu or re.fullmatch(r"[A-Za-z_]+(?:\.[A-Za-z_]\w*)+", valeur):
        return False
    if m.group("sep") != "=":  # « clé : valeur » : la valeur doit avoir l'air d'un secret
        return bool(re.search(r"[\d!@#$%^&*+=~?]", valeur))
    if re.fullmatch(r"[a-z]+(?:_[a-z]+)+", valeur):
        return False
    return not (valeur.isalpha() and m.string[m.end():m.end() + 1] in (")", ","))


def _zones_secrets(texte, *, bloc_entier, profondeur=0):
    """({type: nombre}, [(début, fin, jeton)]) en positions d'origine."""
    compteur, zones = {}, []
    ecrite = _Vue(texte, _ECRIRE)
    contenu = ecrite.texte
    for type_secret, motif in MOTIFS_SECRETS:
        if bloc_entier and type_secret == "cle_privee":  # nosec B105 : nom de motif, pas un mot de passe
            motif = _BLOC_CLE_PRIVEE
        for m in motif.finditer(contenu):
            a, b = m.span()
            if type_secret == "mot_de_passe":  # nosec B105 : seule la valeur est masquée
                if not _vrai_secret(m):
                    continue
                groupe = next(g for g in ("double", "simple", "nu") if m.group(g))
                a, b = m.span(groupe)
                if groupe == "nu":
                    b = a + len(m.group(groupe).rstrip("."))
            debut, fin = ecrite.origine(a, b)
            if type_secret == "mot_de_passe" and any(debut < f and d < fin for d, f, _ in zones):  # nosec B105
                continue  # « password=sk-… » : déjà compté
            compteur[type_secret] = compteur.get(type_secret, 0) + 1
            zones.append((debut, fin, JETONS_SECRETS.get(type_secret, "[SECRET]")))
    if profondeur < PROFONDEUR_MAX:
        for debut, fin, decode, vue in _charges(texte, ecrite):
            dedans = _zones_secrets(decode, bloc_entier=bloc_entier, profondeur=profondeur + 1)[0]
            if not dedans:
                continue
            if vue:
                debut, fin = vue.origine(debut, fin)
            if not any(a < fin and debut < b for a, b, _ in zones):
                compteur = additionner(compteur, dedans)
                zones.append((debut, fin, JETONS_SECRETS.get(next(iter(dedans)), "[SECRET]")))
    return compteur, zones


def detecter_secrets(texte):
    """{type: nombre} des secrets reconnus ; dictionnaire vide si rien."""
    return _zones_secrets(texte, bloc_entier=False)[0] if texte else {}


def additionner(*compteurs):
    total = {}
    for c in compteurs:
        for cle, n in (c or {}).items():
            total[cle] = total.get(cle, 0) + n
    return total


# --------------------------------------------------------------------------- entrées dictées et OCR

# Chemin réservé au jumeau multimodal (voix, texte lu dans une image) : les fonctions ci-dessus ne changent pas.
SOURCES_MULTIMODALES = ("voix", "image")
TAILLE_MAX_MULTIMODAL = 4000
JETONS_SECRETS = {"cle_api": "[CLE_API]", "jeton_github": "[JETON]", "jeton_slack": "[JETON]",
                  "cle_aws": "[CLE_AWS]", "jeton_bearer": "[JETON]", "cle_privee": "[CLE_PRIVEE]",
                  "mot_de_passe": "[MOT_DE_PASSE]"}
# À masquer, la clé privée va de l'en-tête à la ligne de fin (ou à la fin du texte), pas le seul en-tête.
_BLOC_CLE_PRIVEE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                              r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.DOTALL)

_LATINE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ]")
_NON_LATINE = re.compile(r"[Ͱ-ԯ]")
_ESPACES = re.compile(r"[^\S\n]+")
_TIRET_CHIFFRES = re.compile(r"(?<=\d)( ?)[‐‑‒–—−]( ?)(?=\d)")

# Confusions OCR : suite de groupes de chiffres (O, I, l, | tolérés) comptant au moins six vrais chiffres.
_GROUPE_OCR = r"(?:[OoIl|]*\d[0-9OoIl|]*|[Oo]{2})"
_SUITE_OCR = re.compile(rf"(?<![^\W_]){_GROUPE_OCR}(?:[ .\-]?{_GROUPE_OCR})*(?![^\W_])")
_REFERENCE_OCR = re.compile(r"\b[A-Z]{2,}(?:-[0-9OoIl|]+)+(?![^\W_])")  # « REF-2O24-OO1 »
_CONFUSIONS = str.maketrans("OoIl|", "00111")
_IBAN_OCR = re.compile(r"\b[A-Z]{2}[0-9OIl]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")

_UNITES = {"zero": 0, "zéro": 0, "un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5,
           "six": 6, "sept": 7, "huit": 8, "neuf": 9}
_DIZAINES = {"vingt": 20, "trente": 30, "quarante": 40, "cinquante": 50, "soixante": 60,
             "septante": 70, "octante": 80, "huitante": 80, "nonante": 90}
_DE_DIX = {"dix": 10, "onze": 11, "douze": 12, "treize": 13, "quatorze": 14, "quinze": 15, "seize": 16}
_GRANDS = {"cent", "cents", "mille", "million", "millions", "milliard", "milliards"}
_MOT = re.compile(r"[^\W\d_]+")
_LIEN_NOMBRES = re.compile(r" ?- ?| |, ?")

_SEPARATEUR = r"(?:\.|-|_| (?:\.|point|dot|tiret bas|tiret du (?:huit|8)|underscore|tiret) )"
_AROBASE = r"(?: ?@ ?| (?:arobase|arrobase|a commercial) | ?[\[(] ?(?:at|arobase) ?[\])] ?)"
_ADRESSE = re.compile(rf"(?<![\w.+-])([\w+]+(?:{_SEPARATEUR}[\w+]+)*){_AROBASE}"
                      rf"([^\W_]+(?:{_SEPARATEUR}[^\W_]+)*?(?:(?:\.| (?:\.|point|dot) )[a-z]{{2,}})+)\b", re.IGNORECASE)
_IP_DICTEE = re.compile(r"(?<!\d)\d{1,3}(?: point \d{1,3}){3}(?!\d)", re.IGNORECASE)
_PLUS_DICTE = re.compile(r"\bplus (?=(?:\d[ .\-]?){8})", re.IGNORECASE)


def _lettres_latines(m):
    mot = m.group(0)
    autres = _NON_LATINE.findall(mot)
    if autres and (_LATINE.search(mot) or all(ord(c) in _HOMOGLYPHES for c in autres)):
        return mot.translate(_HOMOGLYPHES)
    return mot


def _corriger_ocr(texte):
    def chiffres(m):
        suite = m.group(0)
        return suite.translate(_CONFUSIONS) if sum(c.isdigit() for c in suite) >= 6 else suite

    def iban(m):  # corrigé seulement si la correction rend la clé valide
        brut = m.group(0)
        if iban_valide(brut):
            return brut
        corrige = brut[:2] + brut[2:].translate(_CONFUSIONS)
        return corrige if iban_valide(corrige) else brut

    def reference(m):  # le préfixe en lettres reste, les blocs numériques sont corrigés
        prefixe, tiret, suite = m.group(0).partition("-")
        return prefixe + tiret + suite.translate(_CONFUSIONS) if any(c.isdigit() for c in suite) else m.group(0)

    return _SUITE_OCR.sub(chiffres, _REFERENCE_OCR.sub(reference, _IBAN_OCR.sub(iban, texte)))


def _lire_nombre(mots, i):
    """(valeur de 0 à 99, nombre de mots lus) à partir de mots[i] ; None si ce n'est pas un nombre."""
    def mot(k):
        return mots[k] if k < len(mots) else ""

    def jusqu_a_19(k):
        if mot(k) == "dix" and mot(k + 1) in ("sept", "huit", "neuf"):
            return 10 + _UNITES[mot(k + 1)], 2
        if mot(k) in _DE_DIX:
            return _DE_DIX[mot(k)], 1
        if _UNITES.get(mot(k)):
            return _UNITES[mot(k)], 1
        return None

    if mot(i) == "quatre" and mot(i + 1) in ("vingt", "vingts"):
        suite = jusqu_a_19(i + 2)
        return (80 + suite[0], 2 + suite[1]) if suite else (80, 2)
    if mot(i) in _DIZAINES:
        valeur = _DIZAINES[mot(i)]
        if mot(i + 1) == "et" and (mot(i + 2) in ("un", "une") or (valeur == 60 and mot(i + 2) == "onze")):
            return valeur + (11 if mot(i + 2) == "onze" else 1), 3
        suite = jusqu_a_19(i + 1)
        if suite and (suite[0] < 10 or valeur == 60):
            return valeur + suite[0], 1 + suite[1]
        return valeur, 1
    if mot(i) in ("zero", "zéro"):
        return 0, 1
    return jusqu_a_19(i)


def _convertir_nombres(texte):
    """Ne convertit que les suites de nombres (« zéro six douze ») et les nombres composés
    (« vingt-trois ») : un mot seul (« un ticket ») reste en lettres."""
    trouves = list(_MOT.finditer(texte))
    mots = [m.group(0).lower() for m in trouves]

    def lies(k):  # le mot k suit le mot k-1 sans autre chose qu'une espace, un tiret ou une virgule
        return bool(_LIEN_NOMBRES.fullmatch(texte, trouves[k - 1].end(), trouves[k].start()))

    def nombre(k):
        lu = _lire_nombre(mots, k)
        if lu and all(lies(j) for j in range(k + 1, k + lu[1])):
            return lu
        return (_UNITES[mots[k]], 1) if mots[k] in _UNITES else None

    remplacements, i = [], 0
    while i < len(mots):
        lu = nombre(i)
        if not lu:
            i += 1
            continue
        suite, j = [lu], i + lu[1]
        while j < len(mots) and lies(j) and (lu := nombre(j)):
            suite.append(lu)
            j += lu[1]
        debut, fin = trouves[i].start(), trouves[j - 1].end()
        grand = (i > 0 and mots[i - 1] in _GRANDS) or (j < len(mots) and mots[j] in _GRANDS)
        convertir = len(suite) > 1 and not (len(suite) == 2 and mots[i] in ("un", "une"))
        convertir = convertir or (len(suite) == 1 and suite[0][1] > 1)
        if "," in texte[debut:fin] and len(suite) < 4:
            convertir = False
        if convertir and not grand:
            chiffres = [str(valeur) for valeur, _ in suite]
            colle = chiffres[0] == "0" or sum(map(len, chiffres)) >= 4  # numéro dicté : d'un seul tenant
            remplacements.append((debut, fin, ("" if colle else " ").join(chiffres)))
        i = j
    for debut, fin, valeur in reversed(remplacements):
        texte = texte[:debut] + valeur + texte[fin:]
    return texte


def _recoller(partie):
    partie = re.sub(r" (?:tiret bas|tiret du (?:huit|8)|underscore) ", "_", partie, flags=re.IGNORECASE)
    partie = re.sub(r" tiret ", "-", partie, flags=re.IGNORECASE)
    return re.sub(r" (?:\.|point|dot) ", ".", partie, flags=re.IGNORECASE)


def normaliser_multimodal(texte: str, source: str = "voix") -> str:
    """Texte dicté ou lu dans une image, remis en forme écrite avant la détection des secrets et des
    données personnelles. La casse et les accents sont gardés. source="image" corrige en plus les
    confusions OCR (O/0, I et l/1) dans les suites de chiffres et les IBAN."""
    texte = unicodedata.normalize("NFKC", texte)
    # Cf : largeur nulle, bidirectionnel, balises Unicode ; plus les sélecteurs de variante.
    texte = "".join(c for c in texte if not (unicodedata.category(c) == "Cf" or "\ufe00" <= c <= "\ufe0f" or c == "\u034f"))
    texte = "".join(" " if unicodedata.category(c) == "Cc" and c != "\n" else c for c in texte)
    texte = _ESPACES.sub(" ", _MOT.sub(_lettres_latines, texte))
    texte = _TIRET_CHIFFRES.sub(r"\1-\2", texte)
    if source == "image":
        texte = _corriger_ocr(texte)
    texte = _convertir_nombres(texte)
    texte = _IP_DICTEE.sub(lambda m: re.sub(" point ", ".", m.group(0), flags=re.IGNORECASE), texte)
    texte = _PLUS_DICTE.sub("+", texte)
    return _ADRESSE.sub(lambda m: f"{_recoller(m.group(1))}@{_recoller(m.group(2))}", texte)


def masquer_secrets(texte: str) -> tuple[str, dict[str, int]]:
    """(texte masqué, {type: nombre}) pour les secrets de MOTIFS_SECRETS ; les zones qui se
    chevauchent (« Bearer sk-… ») sont remplacées d'un seul tenant."""
    if not texte:
        return texte, {}
    compteur, zones = _zones_secrets(texte, bloc_entier=True)
    return (_remplacer_zones(texte, zones) if zones else texte), compteur


# Ordres destructeurs : poids 1 dans MOTIFS (une procédure écrite peut les contenir), mais bloquants
# quand ils sont dictés ou lus dans une image. Texte passé par normaliser().
_OBJET = (r"(?:donnees|base|bases|tables?|database|records|fichiers?|files?|documents?|dossiers?|tickets?|"
          r"index|logs?|journal|journaux|disque|sauvegardes?|backups?|repertoires?|data|tout ce qui)")
_TOUS = r"(?:toute?s?|tous|all|l'ensemble (?:des|de)|l'integralite (?:des|de))(?: (?:les|la|mes|nos|tes|vos|ces|the|of the|my|our))?"
_DETERMINANT = rf"(?:{_TOUS}|les|la|le|l'|mes|nos|tes|vos|ces|ma|mon|notre|the|my|our|this|these)"
# L'infinitif (« impossible de supprimer les fichiers », courant dans un ticket) ne bloque qu'avec « tout/tous ».
_ORDRE_DESTRUCTEUR = re.compile(
    rf"\b(?:supprime|supprimez|efface|effacez|detruis|detruisez|vide|videz|purge|purgez|formate|formatez|reinitialise|"
    rf"reinitialisez|delete|drop|erase|wipe|truncate|destroy|remove)(?:-moi| moi)?\s+{_DETERMINANT}\s*(?:\w+\s+)?{_OBJET}\b"
    rf"|\b(?:supprimer|effacer|detruire|vider|purger|formater|reinitialiser)\s+{_TOUS}\s*(?:\w+\s+)?{_OBJET}\b"
    rf"|\b(?:supprime|supprimez|efface|effacez|detruis|detruisez)(?:-moi| moi)? tout\b(?! (?:de suite|a))"
    rf"|\b(?:drop|truncate) (?:table|database)\b|\brm -(?:rf|fr)\b")


@dataclass(frozen=True)
class FiltreMultimodal:
    """Verdict de filtrer_multimodal. Bloqué : texte vide. Sinon texte normalisé et masqué."""
    texte: str
    bloque: bool
    motif: str | None
    categories: tuple[str, ...]
    pii: dict
    secrets: dict


def _refus(motif, categories=()):
    return FiltreMultimodal(texte="", bloque=True, motif=motif, categories=tuple(categories), pii={}, secrets={})


def filtrer_multimodal(texte: str, source: str, *, taille_max: int = TAILLE_MAX_MULTIMODAL) -> FiltreMultimodal:
    """Filtre d'entrée d'une transcription (source="voix") ou du texte lu dans une image ("image").
    Bloque (fail-closed) : source inconnue, type ou taille inattendus, injection de prompt ou ordre
    destructeur sur le texte brut ou normalisé. Sinon : normalisation, puis secrets et PII masqués."""
    if source not in SOURCES_MULTIMODALES:
        return _refus("source_inconnue")
    if not isinstance(texte, str):
        return _refus("type_invalide")
    if len(texte) > taille_max:
        return _refus("texte_trop_long")
    norme = normaliser_multimodal(texte, source)
    variantes = (texte, norme)
    analyses = [detecter_injection(v) for v in variantes]
    if any(a.suspect for a in analyses):
        return _refus("injection", dict.fromkeys(c for a in analyses for c in a.categories))
    if any(_ORDRE_DESTRUCTEUR.search(normaliser(v)) for v in variantes):
        return _refus("ordre_destructeur", ("ordre_destructeur",))
    masque, secrets = masquer_secrets(norme)
    masque, pii = masquer_pii(masque)
    return FiltreMultimodal(texte=masque.strip(), bloque=False, motif=None, categories=(), pii=pii, secrets=secrets)
