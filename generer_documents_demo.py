"""Génère les deux documents d'entreprise de démonstration au format natif (données fictives) :
- data_demo/catalogue_tarifs_et_sla_2026.pdf : 3 pages, tableaux tarifs / SLA / pénalités,
  en-tête et pied de page répétés sur chaque page (le bruit que l'extracteur doit retirer) ;
- data_demo/politique_frais_et_deplacements_2026.docx : titres Word, plafonds par zone,
  barème kilométrique interne, règles d'exception.

Usage : pip install -r requirements-dev.txt && python generer_documents_demo.py
Les fichiers générés sont versionnés : ce script ne sert qu'à les reproduire ou les modifier."""
from pathlib import Path

RACINE = Path(__file__).resolve().parent
DATA = RACINE / "data_demo"
ENTREPRISE = "Haliotis Solutions SAS (entreprise fictive, données de démonstration)"


# --------------------------------------------------------------------------- PDF (reportlab)
def generer_pdf(chemin=DATA / "catalogue_tarifs_et_sla_2026.pdf"):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    titre = ParagraphStyle("titre", fontName="Helvetica-Bold", fontSize=20, leading=24, spaceAfter=10)
    h2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18, spaceBefore=12, spaceAfter=6)
    corps = ParagraphStyle("corps", fontName="Helvetica", fontSize=10, leading=13, alignment=TA_LEFT, spaceAfter=6)
    cellule = ParagraphStyle("cellule", fontName="Helvetica", fontSize=8.5, leading=10.5)
    entete_cellule = ParagraphStyle("entete", parent=cellule, fontName="Helvetica-Bold")

    def tableau(lignes, largeurs):
        donnees = [[Paragraph(c, entete_cellule if i == 0 else cellule) for c in ligne]
                   for i, ligne in enumerate(lignes)]
        t = Table(donnees, colWidths=[l * cm for l in largeurs], repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#555555")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DDE4EE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return t

    def decor(canvas, doc):
        """En-tête et pied de page identiques sur chaque page : bruit typique d'un PDF d'entreprise."""
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(2 * cm, A4[1] - 1.2 * cm, "Haliotis Solutions SAS  -  Catalogue services managés 2026  -  Document confidentiel")
        canvas.drawString(2 * cm, 1.0 * cm, f"Réf. CAT-MS-2026 v1.2   -   Page {doc.page} / 3")
        canvas.restoreState()

    h = []
    h.append(Paragraph("Catalogue des services managés : tarifs, SLA et pénalités 2026", titre))
    h.append(Paragraph(f"{ENTREPRISE}. Version 1.2, en vigueur du 1er janvier au 31 décembre 2026. "
                       "Responsable : Direction des opérations. Ce catalogue s'applique aux contrats "
                       "d'infogérance (maintenance des postes, serveurs et réseau) signés ou renouvelés en 2026.", corps))
    h.append(Paragraph("1. Grille tarifaire des contrats de maintenance", h2))
    h.append(Paragraph("Prix hors taxes (HT), facturés mensuellement, engagement annuel. "
                       "Les prix par poste et par serveur s'additionnent au forfait de base.", corps))
    h.append(tableau([
        ["Formule", "Code", "Forfait de base HT / mois", "Prix HT / poste / mois", "Prix HT / serveur / mois",
         "Plages couvertes", "Engagement minimum"],
        ["Bronze", "MS-BRZ-26", "290 €", "18 €", "95 €", "Lundi-vendredi 9 h-18 h", "10 postes, 12 mois"],
        ["Argent", "MS-ARG-26", "540 €", "27 €", "140 €", "Lundi-samedi 7 h-20 h", "25 postes, 24 mois"],
        ["Or", "MS-OR-26", "1 150 €", "41 €", "210 €", "24 h/24, 7 j/7", "50 postes, 36 mois"],
    ], [1.8, 2.2, 2.3, 2.2, 2.3, 4.0, 3.0]))
    h.append(Spacer(1, 8))
    h.append(Paragraph("Options : supervision réseau avancée 6 € HT par équipement et par mois ; "
                       "astreinte week-end pour la formule Argent 380 € HT par mois ; "
                       "audit de sécurité annuel 2 400 € HT (inclus dans la formule Or).", corps))
    h.append(Paragraph("Remise multi-sites : 5 % à partir de 3 sites, 9 % à partir de 6 sites, "
                       "appliquée au forfait de base uniquement.", corps))
    h.append(PageBreak())

    h.append(Paragraph("2. Délais d'intervention garantis (SLA)", h2))
    h.append(Paragraph("Le délai de prise en charge court à partir de l'ouverture du ticket sur le portail "
                       "ou par téléphone. Le délai de rétablissement est le temps maximal pour rétablir le "
                       "service ou fournir une solution de contournement. Les heures ouvrées s'entendent "
                       "selon la plage couverte par la formule.", corps))
    h.append(tableau([
        ["Niveau d'incident", "Bronze : prise en charge", "Bronze : rétablissement",
         "Argent : prise en charge", "Argent : rétablissement", "Or : prise en charge", "Or : rétablissement"],
        ["N1 Critique", "4 h ouvrées", "2 jours ouvrés", "1 h", "8 h", "15 min", "4 h"],
        ["N2 Majeur", "8 h ouvrées", "3 jours ouvrés", "2 h", "1 jour ouvré", "30 min", "8 h"],
        ["N3 Mineur", "2 jours ouvrés", "10 jours ouvrés", "4 h ouvrées", "5 jours ouvrés", "2 h", "2 jours ouvrés"],
        ["Demande", "5 jours ouvrés", "selon planning", "2 jours ouvrés", "selon planning", "1 jour ouvré",
         "selon planning"],
    ], [2.2, 2.6, 2.6, 2.6, 2.6, 2.6, 2.6]))
    h.append(Spacer(1, 8))
    h.append(Paragraph("Définitions : N1 Critique, arrêt total de la production ou d'un serveur métier ; "
                       "N2 Majeur, service dégradé pour plus de 20 % des utilisateurs ; N3 Mineur, incident "
                       "isolé avec contournement ; Demande, création de compte ou installation logicielle.", corps))
    h.append(Spacer(1, 8))
    h.append(Paragraph("Disponibilité mensuelle garantie des serveurs supervisés : 99,0 % (Bronze), "
                       "99,5 % (Argent), 99,9 % (Or). Les fenêtres de maintenance planifiées, annoncées "
                       "au moins 5 jours ouvrés à l'avance, ne sont pas décomptées.", corps))
    h.append(PageBreak())

    h.append(Paragraph("3. Pénalités en cas de dépassement des délais", h2))
    h.append(Paragraph("Les pénalités prennent la forme d'un avoir sur la facture du mois suivant, "
                       "calculé sur la redevance mensuelle totale (forfait de base, postes et serveurs).", corps))
    h.append(tableau([
        ["Niveau d'incident", "Bronze : pénalité par heure de retard", "Argent : pénalité par heure de retard",
         "Or : pénalité par heure de retard", "Plafond mensuel des pénalités"],
        ["N1 Critique", "1 % de la redevance", "2 % de la redevance", "4 % de la redevance",
         "Bronze 10 %, Argent 15 %, Or 25 % de la redevance"],
        ["N2 Majeur", "0,5 % de la redevance", "1 % de la redevance", "2 % de la redevance",
         "Bronze 10 %, Argent 15 %, Or 25 % de la redevance"],
        ["N3 Mineur", "aucune", "0,25 % par jour ouvré de retard", "0,5 % par jour ouvré de retard",
         "5 % de la redevance, toutes formules"],
        ["Disponibilité sous l'engagement", "5 % par tranche de 0,5 point manquant",
         "5 % par tranche de 0,2 point manquant", "10 % par tranche de 0,1 point manquant",
         "30 % de la redevance, toutes formules"],
    ], [3.0, 3.2, 3.2, 3.2, 3.8]))
    h.append(Paragraph("4. Conditions de réclamation et exclusions", h2))
    h.append(Paragraph("Le client doit réclamer les pénalités par écrit dans les 30 jours suivant la "
                       "clôture du ticket concerné ; passé ce délai, elles sont réputées abandonnées. "
                       "Aucune pénalité n'est due lorsque le retard résulte d'un cas de force majeure, "
                       "d'une intervention du client ou d'un tiers sur le système, d'un accès refusé aux "
                       "locaux ou d'un matériel hors contrat. Trois mois consécutifs au plafond ouvrent "
                       "au client un droit de résiliation anticipée sans frais.", corps))

    doc = SimpleDocTemplate(str(chemin), pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm,
                            topMargin=2 * cm, bottomMargin=2 * cm,
                            title="Catalogue des services managés 2026", author="Haliotis Solutions (fictif)")
    doc.build(h, onFirstPage=decor, onLaterPages=decor)
    return chemin


# --------------------------------------------------------------------------- DOCX (python-docx)
def generer_docx(chemin=DATA / "politique_frais_et_deplacements_2026.docx"):
    from docx import Document
    from docx.shared import Pt

    doc = Document()
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10.5)
    section = doc.sections[0]
    section.header.paragraphs[0].text = "Haliotis Solutions - Direction administrative et financière - Usage interne"
    section.footer.paragraphs[0].text = "Réf. RH-FD-2026 - version 2.0"

    def tableau(lignes, style="Table Grid"):
        t = doc.add_table(rows=len(lignes), cols=len(lignes[0]))
        t.style = style
        for i, ligne in enumerate(lignes):
            for j, texte in enumerate(ligne):
                t.cell(i, j).text = texte
                if i == 0:
                    for run in t.cell(i, j).paragraphs[0].runs:
                        run.bold = True
        return t

    doc.add_heading("Politique frais et déplacements 2026 : équipes terrain et techniciens", level=0)
    doc.add_paragraph(f"{ENTREPRISE}. En vigueur au 1er janvier 2026. Cette politique complète la procédure "
                      "générale de remboursement des notes de frais pour les salariés en mission chez les clients "
                      "(techniciens d'intervention, consultants d'infogérance).")

    doc.add_heading("1. Champ d'application", level=1)
    doc.add_paragraph("Sont concernés les techniciens d'intervention et les consultants d'infogérance, pour les "
                      "déplacements de plus de 50 km aller depuis l'agence de rattachement. Les autres salariés "
                      "(commerciaux, fonctions support) relèvent de la procédure générale de remboursement des frais. "
                      "Les plafonds ci-dessous sont des maxima TTC par nuit ou par repas : la dépense "
                      "réelle est remboursée dans la limite du plafond, sur justificatif.")

    doc.add_heading("2. Plafonds de remboursement par zone", level=1)
    tableau([
        ["Poste de dépense", "Paris et petite couronne", "Grandes métropoles (Lyon, Marseille, Bordeaux, Lille, Toulouse)",
         "Autres villes", "Justificatif"],
        ["Nuit d'hôtel, petit-déjeuner inclus", "175 €", "125 €", "95 €", "Facture nominative"],
        ["Dîner en mission", "32 €", "28 €", "24 €", "Ticket ou facture"],
        ["Déjeuner en mission", "20 €", "18 €", "17 €", "Ticket ou facture"],
        ["Train", "2de classe ; 1re classe si le trajet dépasse 2 h 30", "Idem", "Idem", "Billet électronique"],
        ["Taxi ou VTC", "Uniquement entre 22 h et 6 h ou avec du matériel de plus de 15 kg",
         "Idem", "Idem", "Reçu avec trajet"],
    ])

    doc.add_heading("3. Indemnités kilométriques (véhicule personnel)", level=1)
    doc.add_paragraph("Barème interne Haliotis 2026, applicable si aucun véhicule de service n'est disponible. "
                      "d = distance parcourue à titre professionnel sur l'année civile, en kilomètres.")
    tableau([
        ["Puissance fiscale", "Jusqu'à 5 000 km", "De 5 001 à 20 000 km", "Au-delà de 20 000 km"],
        ["3 CV et moins", "d × 0,48 €", "(d × 0,29 €) + 1 050 €", "d × 0,34 €"],
        ["4 CV", "d × 0,55 €", "(d × 0,31 €) + 1 200 €", "d × 0,37 €"],
        ["5 CV", "d × 0,58 €", "(d × 0,33 €) + 1 260 €", "d × 0,39 €"],
        ["6 CV", "d × 0,61 €", "(d × 0,34 €) + 1 340 €", "d × 0,41 €"],
        ["7 CV et plus", "d × 0,64 €", "(d × 0,36 €) + 1 420 €", "d × 0,43 €"],
    ])
    doc.add_paragraph("Véhicule électrique : barème majoré de 20 %. Péages et stationnement sont remboursés "
                      "en plus, sur justificatif.")

    doc.add_heading("4. Règles d'exception", level=1)
    tableau([
        ["Situation", "Dérogation accordée", "Validation requise"],
        ["Salon professionnel ou grand événement à Paris", "Hôtel jusqu'à 240 € la nuit", "Directeur de pôle, avant la réservation"],
        ["Mission de plus de 5 nuits consécutives", "Forfait grand déplacement de 72 € par jour à la place des repas",
         "Responsable d'agence"],
        ["Intervention d'urgence la nuit (N1 critique)", "Taxi autorisé sans condition d'horaire, hôtel réservé la veille au soir",
         "Validation a posteriori par le manager sous 48 h"],
        ["Absence d'hôtel sous plafond dans un rayon de 10 km", "Dépassement de 25 % maximum", "Capture de deux recherches comparatives"],
    ])
    doc.add_paragraph("Une dépense hors plafond et hors dérogation reste à la charge du salarié pour la part "
                      "excédentaire. Les notes de frais doivent être déposées sous 30 jours après la fin de la mission.",
                      style="List Bullet")
    doc.add_paragraph("Les surclassements (1re classe hors condition de durée, catégorie supérieure de "
                      "location) sont refusés, même au même prix, sauf accord écrit du directeur de pôle.",
                      style="List Bullet")
    doc.core_properties.title = "Politique frais et déplacements 2026"
    doc.save(chemin)
    return chemin


if __name__ == "__main__":
    for chemin in (generer_pdf(), generer_docx()):
        print(f"Généré : {chemin.relative_to(RACINE)} ({chemin.stat().st_size // 1024} Ko)")
