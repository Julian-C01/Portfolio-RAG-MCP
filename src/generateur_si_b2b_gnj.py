"""Générateur de dossiers d'architecture et de conformité B2B pour GNJ AGENCY (étape 119).

    from src.generateur_si_b2b_gnj import CahierDesChargesClient, GenerateurSiB2BGnj, OffrePackGnj
    dossier = GenerateurSiB2BGnj().generer_dossier(CahierDesChargesClient(
        nom_client="Cabinet Exemple", secteur_activite="Juridique", cas_usage="Recherche dans les contrats",
        traite_donnees_personnelles=True, decision_impact_humain=False, interaction_directe_utilisateur=True,
        hebergement_souverain_requis=True, pack_choisi=OffrePackGnj.PACK_2_ENTREPRISE_AUTOMATISEE))
    dossier.markdown_dossier_complet

Déterminisme. Ni horloge, ni hasard, ni réseau : le même cahier des charges rend le même dossier, à l'octet près.

Règles de déclenchement des contrôles.
- AI Act, art. 9, 12 et 14 : niveau HAUT_RISQUE.
- AI Act, art. 50 : interaction directe avec un utilisateur, y compris quand le niveau retenu est HAUT_RISQUE.
- RGPD, art. 25 et 32 : données personnelles déclarées, ou décision visant une personne (elle en suppose).
- RGPD, art. 22 : décision ayant un impact sur une personne.

Limites.
- Le classement est une présomption prudente tirée du secteur et des réponses déclarées. Un secteur ne rend pas à lui seul un
  système « à haut risque » : la qualification dépend de l'art. 6 et des annexes I et III. Le cas d'usage n'est pas analysé, et
  les pratiques interdites (art. 5) ne sont pas détectées.
- « ACTIF_PAR_DEFAUT » décrit une brique livrée active. Ce n'est ni une certification, ni un marquage CE, ni un avis juridique ;
  le dossier liste ce qui reste à faire.
- `GRILLE_PACKS` (prix, délais) est la seule source tarifaire : la modifier suffit."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from enum import Enum


class NiveauRisqueAiAct(Enum):
    MINIMAL = "MINIMAL"
    LIMITE_TRANSPARENCE_ART50 = "LIMITE_TRANSPARENCE_ART50"
    HAUT_RISQUE = "HAUT_RISQUE"


class OffrePackGnj(Enum):
    PACK_1_LANCEMENT_RAPIDE = "PACK_1_LANCEMENT_RAPIDE"
    PACK_2_ENTREPRISE_AUTOMATISEE = "PACK_2_ENTREPRISE_AUTOMATISEE"
    PACK_3_SAAS_SUR_MESURE = "PACK_3_SAAS_SUR_MESURE"


@dataclass(frozen=True)
class CahierDesChargesClient:
    nom_client: str
    secteur_activite: str
    cas_usage: str
    traite_donnees_personnelles: bool
    decision_impact_humain: bool
    interaction_directe_utilisateur: bool
    hebergement_souverain_requis: bool
    pack_choisi: OffrePackGnj

    def __post_init__(self) -> None:
        for nom in ("nom_client", "secteur_activite", "cas_usage"):
            valeur = getattr(self, nom)
            if not isinstance(valeur, str):
                raise TypeError(f"{nom} doit être une chaîne")
            propre = " ".join(unicodedata.normalize("NFC", valeur).split())
            if not propre:
                raise ValueError(f"{nom} est vide")
            object.__setattr__(self, nom, propre)
        for nom in ("traite_donnees_personnelles", "decision_impact_humain", "interaction_directe_utilisateur",
                    "hebergement_souverain_requis"):
            # « "non" » est vrai en Python : une réponse mal typée fausserait le classement sans bruit.
            if not isinstance(getattr(self, nom), bool):
                raise TypeError(f"{nom} doit être un booléen")
        if not isinstance(self.pack_choisi, OffrePackGnj):
            raise TypeError("pack_choisi doit être un OffrePackGnj")


@dataclass(frozen=True)
class ControleConformite:
    reference_legale: str
    exigence: str
    brique_gnj_associée: str
    statut: str
    preuve_technique: str


@dataclass(frozen=True)
class DossierArchitectureSiB2B:
    nom_client: str
    niveau_risque_ai_act: NiveauRisqueAiAct
    pack_recommande: OffrePackGnj
    briques_reutilisees_80_pct: list[str]
    personnalisation_20_pct: list[str]
    controles_conformite: list[ControleConformite]
    fourchette_budget_eur: tuple[int, int]
    delai_livraison_jours: int
    markdown_dossier_complet: str
    empreinte_sha256: str


@dataclass(frozen=True)
class ConditionsPack:
    libelle: str
    budget_eur: tuple[int, int]
    delai_jours: int
    perimetre: str


# Prix hors taxes et jours ouvrés : valeurs de travail, à valider par GNJ AGENCY avant tout envoi à un client.
GRILLE_PACKS: dict[OffrePackGnj, ConditionsPack] = {
    OffrePackGnj.PACK_1_LANCEMENT_RAPIDE: ConditionsPack(
        "Pack 1 - Lancement rapide", (1500, 3000), 10, "Un cas d'usage, une source documentaire, un environnement"),
    OffrePackGnj.PACK_2_ENTREPRISE_AUTOMATISEE: ConditionsPack(
        "Pack 2 - Entreprise automatisée", (5000, 12000), 30, "Automatisations reliées aux outils existants du client"),
    OffrePackGnj.PACK_3_SAAS_SUR_MESURE: ConditionsPack(
        "Pack 3 - SaaS sur mesure", (15000, 40000), 60, "Application dédiée : comptes, rôles et interface sur mesure"),
}

# Une seule clé de répartition pour le devis et le planning, en pourcentage du total.
PHASES: tuple[tuple[str, int], ...] = (
    ("Cadrage et validation du cahier des charges", 15),
    ("Intégration du socle GNJ", 25),
    ("Personnalisation métier", 35),
    ("Conformité et documentation", 15),
    ("Recette, formation et mise en service", 10),
)

BRIQUES_SOCLE: dict[str, str] = {
    "index_hybride_rapide": "Recherche documentaire hybride : sens (cosinus), mots (BM25) et fusion des classements",
    "parefeu_rgpd_rust": "Pseudonymisation des prompts avant l'appel au modèle, puis réhydratation de la réponse",
    "compilateur_contrats_agents": "Contrôle de chaque action d'agent par Z3 : budget, outils, domaine, validation humaine",
    "graphe_filiation_prouvee": "Filiation des affirmations jusqu'à leur source primaire, avec certificat SHA-256",
    "audit_visuel_mcp_otel": "Traces OpenTelemetry du serveur MCP et carte d'audit visuelle",
}

STATUT_ACTIF = "ACTIF_PAR_DEFAUT"
REFERENTIEL = "Règlement (UE) 2024/1689 (AI Act) modifié par le règlement (UE) 2026/1744 ; règlement (UE) 2016/679 (RGPD)"
MENTION_ART50 = ("Vous échangez avec un système d'intelligence artificielle. Ses réponses peuvent comporter des erreurs. "
                 "Vous pouvez demander à être mis en relation avec une personne.")

# Mots entiers, sans accents : « banque » ne doit pas retenir « banquet », ni « rh » le mot « rhum ».
_SECTEURS_SENSIBLES = re.compile(
    r"\b(?:sante|medical|medicale|medicaux|medicales|medecine|medecin|medecins|hopital|hopitaux|hospitalier|clinique|cliniques|"
    r"pharmacie|pharmaceutique|telesante|telemedecine|biomedical|medtech|healthtech|health|healthcare|"
    r"juridique|juridiques|justice|judiciaire|droit|avocat|avocats|notaire|notaires|notariat|legal|law|legaltech|"
    r"rh|hr|ressources humaines|human resources|recrutement|recruitment|recruiting|interim|"
    r"finance|finances|financier|financiere|financiers|financieres|financial|banque|banques|bancaire|bank|banking|"
    r"assurance|assurances|insurance|credit|credits|fintech|assurtech|insurtech)\b")

_CONTROLES: dict[str, ControleConformite] = {
    cle: ControleConformite(reference, exigence, brique, STATUT_ACTIF, preuve)
    for cle, reference, exigence, brique, preuve in (
        ("ai_9", "AI Act, art. 9",
         "Système de gestion des risques : risques identifiés, mesures de maîtrise appliquées et testées",
         "compilateur_contrats_agents",
         ("Contrat d'agent vérifié avant usage ; toute règle violée ou indécidable bloque l'action "
         "(src/compilateur_contrats_agents.py ; tests/test_compilateur_contrats_agents.py::test_chaque_invariant_bloque_seul)")),
        ("ai_12", "AI Act, art. 12",
         "Enregistrement automatique des événements pour assurer la traçabilité du système",
         "audit_visuel_mcp_otel",
         ("Traces OTLP des 128 dernières requêtes, sans leurs données ; conservation durable raccordée en personnalisation "
         "(src/audit_visuel_mcp_otel.py ; tests/test_etape_110_visuel_otel.py::test_trace_otlp_conforme)")),
        ("ai_14", "AI Act, art. 14",
         "Contrôle humain effectif : une personne peut valider, refuser ou interrompre",
         "compilateur_contrats_agents",
         ("Verdict VALIDATION_HUMAINE_REQUISE pour tout outil déclaré sensible "
         "(src/compilateur_contrats_agents.py ; tests/test_compilateur_contrats_agents.py::test_outil_sensible_exige_un_humain)")),
        ("ai_50", "AI Act, art. 50",
         "Transparence : informer la personne qu'elle interagit avec un système d'IA, dès la première interaction",
         "generateur_si_b2b_gnj",
         ("Mention d'information fournie dans ce dossier, à afficher à l'ouverture de l'échange "
         "(src/generateur_si_b2b_gnj.py ; tests/test_generateur_si_b2b_gnj.py::test_mention_art50_livree_dans_le_dossier)")),
        ("rgpd_22", "RGPD, art. 22",
         "Pas de décision produisant des effets sur une personne fondée uniquement sur un traitement automatisé, sauf exception",
         "compilateur_contrats_agents",
         ("L'outil de décision, déclaré à validation humaine, ne s'exécute pas seul "
         "(src/compilateur_contrats_agents.py ; "
         "tests/test_compilateur_contrats_agents.py::test_validation_humaine_ne_rachete_pas_une_violation)")),
        ("rgpd_25", "RGPD, art. 25",
         "Protection des données dès la conception et par défaut : minimisation et pseudonymisation",
         "parefeu_rgpd_rust",
         ("E-mails, IBAN, téléphones, NIR, SIREN et personnes précédées d'un titre remplacés par des jetons avant l'appel au modèle "
         "(src/parefeu_rgpd_rust.py ; tests/test_parefeu_rgpd_rust.py::test_dossier_complet_aller_retour)")),
        ("rgpd_32", "RGPD, art. 32",
         "Sécurité du traitement : mesures techniques adaptées au risque, dont la pseudonymisation",
         "parefeu_rgpd_rust",
         ("Rapport d'audit scellé SHA-256, sans aucune donnée en clair "
         "(src/parefeu_rgpd_rust.py ; tests/test_parefeu_rgpd_rust.py::test_rapport_sans_donnee_brute)")),
    )
}

_CALENDRIER = {
    NiveauRisqueAiAct.HAUT_RISQUE: "Obligations « haut risque » applicables le 2 décembre 2027 (annexe III) ou le 2 août 2028 "
                                   "(produits de l'annexe I).",
    NiveauRisqueAiAct.LIMITE_TRANSPARENCE_ART50: "Obligations de transparence de l'art. 50 applicables depuis le 2 août 2026.",
    NiveauRisqueAiAct.MINIMAL: "Aucune obligation des art. 9, 12, 14 ou 50 déclenchée par les réponses déclarées.",
}


def _sans_accents(texte: str) -> str:
    decompose = unicodedata.normalize("NFKD", texte.casefold())
    lettres = "".join(c for c in decompose if not unicodedata.combining(c)).replace(".", "").replace("_", " ")
    return " ".join(lettres.split())


def _md(texte: str) -> str:
    """Neutralise le Markdown et le HTML d'un texte saisi : il ne doit ni casser un tableau, ni ajouter un lien."""
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", texte)


def _euros(montant: int) -> str:
    return f"{montant:,}".replace(",", " ") + " €"


def _repartir(total: int) -> list[int]:
    """Répartit un total selon ``PHASES`` ; l'arrondi porte sur le cumul, donc la somme est toujours exacte."""
    parts, cumul, deja = [], 0, 0
    for _, pourcentage in PHASES:
        cumul += pourcentage
        parts.append(total * cumul // 100 - deja)
        deja += parts[-1]
    return parts


def _puces(lignes: list[str]) -> list[str]:
    return [f"- {ligne}" for ligne in lignes]


def calculer_empreinte(dossier: DossierArchitectureSiB2B) -> str:
    """SHA-256 du JSON canonique de tous les champs, sauf l'empreinte. Détecte une altération, n'authentifie pas l'auteur."""
    champs = asdict(dossier)
    del champs["empreinte_sha256"]
    canonique = json.dumps(champs, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=lambda e: e.value)
    return hashlib.sha256(canonique.encode("utf-8")).hexdigest()


class GenerateurSiB2BGnj:
    """Du cahier des charges au dossier client, sans état ni appel extérieur."""

    def classifier_risque_ai_act(self, cdc: CahierDesChargesClient) -> NiveauRisqueAiAct:
        if cdc.decision_impact_humain or _SECTEURS_SENSIBLES.search(_sans_accents(cdc.secteur_activite)):
            return NiveauRisqueAiAct.HAUT_RISQUE
        if cdc.interaction_directe_utilisateur:
            return NiveauRisqueAiAct.LIMITE_TRANSPARENCE_ART50
        return NiveauRisqueAiAct.MINIMAL

    def generer_dossier(self, cdc: CahierDesChargesClient) -> DossierArchitectureSiB2B:
        niveau = self.classifier_risque_ai_act(cdc)
        pack = self._recommander_pack(cdc, niveau)
        conditions = GRILLE_PACKS[pack]
        briques = list(BRIQUES_SOCLE)
        personnalisation = self._personnalisation(cdc, niveau, conditions)
        controles = self._controles(cdc, niveau)
        contenu = {
            "nom_client": cdc.nom_client,
            "niveau_risque_ai_act": niveau,
            "pack_recommande": pack,
            "briques_reutilisees_80_pct": briques,
            "personnalisation_20_pct": personnalisation,
            "controles_conformite": controles,
            "fourchette_budget_eur": conditions.budget_eur,
            "delai_livraison_jours": conditions.delai_jours,
            "markdown_dossier_complet": self._markdown(cdc, niveau, pack, personnalisation, controles),
        }
        empreinte = calculer_empreinte(DossierArchitectureSiB2B(**contenu, empreinte_sha256=""))
        return DossierArchitectureSiB2B(**contenu, empreinte_sha256=empreinte)

    @staticmethod
    def _recommander_pack(cdc: CahierDesChargesClient, niveau: NiveauRisqueAiAct) -> OffrePackGnj:
        """Le pack choisi, sauf un pack 1 à haut risque : dix jours ne suffisent pas à documenter les art. 9, 12 et 14."""
        if niveau is NiveauRisqueAiAct.HAUT_RISQUE and cdc.pack_choisi is OffrePackGnj.PACK_1_LANCEMENT_RAPIDE:
            return OffrePackGnj.PACK_2_ENTREPRISE_AUTOMATISEE
        return cdc.pack_choisi

    @staticmethod
    def _personnalisation(cdc: CahierDesChargesClient, niveau: NiveauRisqueAiAct, conditions: ConditionsPack) -> list[str]:
        lignes = [
            f"Cas d'usage : {cdc.cas_usage}",
            f"Corpus, vocabulaire et règles métier du secteur : {cdc.secteur_activite}",
            f"Périmètre du pack : {conditions.perimetre}",
        ]
        if cdc.hebergement_souverain_requis:
            lignes.append("Hébergement souverain : serveurs dans l'Union européenne ou chez le client, modèle de langage compris")
        if cdc.interaction_directe_utilisateur:
            lignes.append("Affichage de la mention d'information de l'art. 50 à l'ouverture de chaque échange")
        if cdc.decision_impact_humain:
            lignes.append("Écran de validation humaine avant toute décision visant une personne")
        if niveau is NiveauRisqueAiAct.HAUT_RISQUE:
            lignes.append("Collecteur de traces persistant, avec conservation d'au moins six mois (AI Act, art. 19 et 26)")
        return lignes

    @staticmethod
    def _controles(cdc: CahierDesChargesClient, niveau: NiveauRisqueAiAct) -> list[ControleConformite]:
        cles: list[str] = []
        if niveau is NiveauRisqueAiAct.HAUT_RISQUE:
            cles += ["ai_9", "ai_12", "ai_14"]
        if cdc.interaction_directe_utilisateur:
            cles.append("ai_50")
        if cdc.decision_impact_humain:
            cles.append("rgpd_22")
        if cdc.traite_donnees_personnelles or cdc.decision_impact_humain:
            cles += ["rgpd_25", "rgpd_32"]
        return [_CONTROLES[cle] for cle in cles]

    @staticmethod
    def _reste_a_faire(cdc: CahierDesChargesClient, niveau: NiveauRisqueAiAct) -> list[str]:
        lignes = ["Confirmer la qualification AI Act du système et l'absence de pratique interdite (art. 5 et 6, annexes I et III)"]
        if niveau is NiveauRisqueAiAct.HAUT_RISQUE:
            lignes.append("Si le haut risque est confirmé, traiter les obligations hors de ce dossier : données (art. 10), documentation "
                          "technique (art. 11), information du déployeur (art. 13), exactitude et cybersécurité (art. 15), qualité "
                          "(art. 17), obligations du déployeur (art. 26), évaluation de la conformité (art. 43)")
        if cdc.interaction_directe_utilisateur:
            lignes.append("Si le système génère des contenus (texte, image, son, vidéo), vérifier leur marquage lisible par machine "
                          "(AI Act, art. 50, paragraphe 2)")
        if cdc.traite_donnees_personnelles or cdc.decision_impact_humain:
            lignes.append("Signer le contrat de sous-traitance (RGPD, art. 28), tenir le registre (art. 30) et décider s'il faut une "
                          "analyse d'impact (art. 35)")
            lignes.append("Prévoir le chiffrement, les droits d'accès et les sauvegardes de l'hébergement (RGPD, art. 32) ; des données "
                          "pseudonymisées restent des données personnelles")
        if cdc.decision_impact_humain and not cdc.traite_donnees_personnelles:
            lignes.append("Réponses à vérifier : une décision visant une personne suppose en principe des données personnelles, alors "
                          "que le cahier des charges n'en déclare pas. Les contrôles RGPD ont été activés par prudence")
        return lignes

    def _markdown(self, cdc: CahierDesChargesClient, niveau: NiveauRisqueAiAct, pack: OffrePackGnj,
                  personnalisation: list[str], controles: list[ControleConformite]) -> str:
        def oui(valeur: bool) -> str:
            return "Oui" if valeur else "Non"

        echeances = _CALENDRIER[niveau]
        if niveau is NiveauRisqueAiAct.HAUT_RISQUE and cdc.interaction_directe_utilisateur:
            echeances += " " + _CALENDRIER[NiveauRisqueAiAct.LIMITE_TRANSPARENCE_ART50]
        conditions = GRILLE_PACKS[pack]
        bas, haut = conditions.budget_eur
        lignes = [
            f"# Dossier d'architecture et de conformité : {_md(cdc.nom_client)}", "",
            "Préparé par GNJ AGENCY.", "",
            "## 1. Synthèse", "",
            f"- **Niveau AI Act retenu :** {niveau.value}",
            f"- **Pack recommandé :** {conditions.libelle}",
            f"- **Budget indicatif :** de {_euros(bas)} à {_euros(haut)} hors taxes",
            f"- **Délai :** {conditions.delai_jours} jours ouvrés",
        ]
        if pack is not cdc.pack_choisi:
            choisi = GRILLE_PACKS[cdc.pack_choisi]
            lignes += ["", (f"Le client avait choisi le {choisi.libelle} (de {_euros(choisi.budget_eur[0])} à "
                           f"{_euros(choisi.budget_eur[1])}, {choisi.delai_jours} jours). Son délai ne permet pas de documenter les "
                           "contrôles d'un système présumé à haut risque : le pack supérieur est recommandé.")]
        lignes += [
            "", "## 2. Cahier des charges", "",
            "| Élément | Réponse |", "|---|---|",
            f"| Secteur d'activité | {_md(cdc.secteur_activite)} |",
            f"| Cas d'usage | {_md(cdc.cas_usage)} |",
            f"| Données personnelles | {oui(cdc.traite_donnees_personnelles)} |",
            f"| Décision ayant un impact sur une personne | {oui(cdc.decision_impact_humain)} |",
            f"| Interaction directe avec un utilisateur | {oui(cdc.interaction_directe_utilisateur)} |",
            f"| Hébergement souverain requis | {oui(cdc.hebergement_souverain_requis)} |",
            "", "## 3. Manifeste technique", "",
            "### Socle réutilisé (cible : 80 %)", "",
            "| Brique | Rôle |", "|---|---|",
            *(f"| `{nom}` | {role} |" for nom, role in BRIQUES_SOCLE.items()),
            "", "### Personnalisation (cible : 20 %)", "",
            *_puces([_md(ligne) for ligne in personnalisation]),
            "", "## 4. Registre des contrôles AI Act et RGPD", "",
            f"Classement prudent, établi d'après le secteur et les réponses déclarées. {echeances}", "",
        ]
        if controles:
            lignes += [
                "| Référence | Exigence | Brique GNJ | Statut | Preuve technique |", "|---|---|---|---|---|",
                *(f"| {c.reference_legale} | {c.exigence} | `{c.brique_gnj_associée}` | {c.statut} | {c.preuve_technique} |"
                  for c in controles),
                "", f"`{STATUT_ACTIF}` : la brique est livrée active. Ce statut ne vaut pas certification.",
            ]
        else:
            lignes.append("Aucun contrôle de ce registre n'est déclenché par les réponses déclarées.")
        if cdc.interaction_directe_utilisateur:
            lignes += ["", "### Mention d'information à afficher (art. 50)", "", f"> {MENTION_ART50}"]
        lignes += ["", "### Reste à faire avec le client", "", *_puces(self._reste_a_faire(cdc, niveau)),
                   "", "## 5. Devis indicatif et planning", "",
                   "| Phase | Part | Montant bas | Montant haut | Jours ouvrés |", "|---|---|---|---|---|"]
        debut = 1
        for (phase, part), mini, maxi, duree in zip(PHASES, _repartir(bas), _repartir(haut), _repartir(conditions.delai_jours),
                                                    strict=True):
            lignes.append(f"| {phase} | {part} % | {_euros(mini)} | {_euros(maxi)} | J{debut} à J{debut + duree - 1} |")
            debut += duree
        lignes += [
            f"| **Total** | **100 %** | **{_euros(bas)}** | **{_euros(haut)}** | **{conditions.delai_jours} jours** |", "",
            ("Montants hors taxes, hors hébergement et hors consommation des modèles de langage. Le devis ferme est établi après le "
            "cadrage."),
            "", "## 6. Portée du dossier", "",
            f"Référentiel : {REFERENTIEL}.", "",
            "Ce dossier décrit les mesures techniques prévues. Il ne vaut ni avis juridique, ni certification, ni marquage CE.", "",
        ]
        return "\n".join(lignes)
