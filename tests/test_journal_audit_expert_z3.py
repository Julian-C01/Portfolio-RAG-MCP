"""Journal de piste d'audit (étape 130) : chaîne, Merkle, falsifications, signature de l'expert et export."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import pytest
import z3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src import journal_audit_expert_z3 as ja
from src.journal_audit_expert_z3 import (
    COLLABORATEUR,
    EC_INSCRIT_ORDRE,
    AnalyseIA,
    ErreurPAF,
    ExportBloqueError,
    JournalAuditPAF,
    JournalCorrompuError,
    PieceLiee,
    PieceSource,
    PreuveZ3,
    Signataire,
    SignatureRefuseeError,
    prouver_equilibre,
    verifier_export_paf,
    verifier_inclusion,
    verifier_integrite_paf,
)

DEBUT = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
CLE_EC = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
CLE_COLLAB = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
CLE_PIRATE = Ed25519PrivateKey.from_private_bytes(b"\x03" * 32)
EXPERT = Signataire.depuis_cle("ec.durand", CLE_EC, role=EC_INSCRIT_ORDRE, numero_ordre="14-0001")
COLLAB = Signataire.depuis_cle("c.martin", CLE_COLLAB, role=COLLABORATEUR)
IA = AnalyseIA.depuis_textes("modele-local", "Extrais les montants.", '{"ttc": "1200.00"}')
LIVRAISON = PieceLiee.depuis_octets(b"bon de livraison", nature="BON_LIVRAISON", reference="BL-1")


def fabriquer_piece(numero: int = 1, **champs) -> PieceSource:
    valeurs = {"nom": f"F-{numero}.pdf", "numero": f"F-{numero}", "date_piece": date(2026, 3, 1), "liees": [LIVRAISON]}
    valeurs |= {"ht": f"{1000 + numero}.00", "tva": "200.00", "ttc": f"{1200 + numero}.00"}
    return PieceSource.depuis_octets(f"%PDF facture {numero}".encode(), **(valeurs | champs))


def fabriquer_journal(nombre: int = 3, *, signes: bool = True) -> JournalAuditPAF:
    journal = JournalAuditPAF("DUPONT SARL", "732829320", signataires=[EXPERT, COLLAB], journal_id="paf-test")
    for i in range(nombre):
        piece = fabriquer_piece(i)
        journal.ajouter(piece, IA, prouver_equilibre(piece), "c.martin", horodatage=DEBUT + timedelta(minutes=i))
        if signes:
            journal.signer(i, "ec.durand", CLE_EC, horodatage=DEBUT + timedelta(hours=1))
    return journal


def codes(rapport) -> set[str]:
    return {a.code for a in rapport.anomalies}


def falsifier(journal: JournalAuditPAF, modification) -> str:
    """JSON du journal après modification, racine et sceau recalculés comme le ferait un faussaire."""
    source = json.loads(journal.vers_json())
    modification(source)
    source["racine_merkle"] = ja.calculer_racine_merkle(
        hashlib.sha256(b"\x00" + ja._canonique(m).encode()).hexdigest() for m in source["maillons"]
    )
    source["sceau"] = ja._sceller(source)
    return ja._canonique(source)


# --- Chaîne et contenu ---


def test_chaine_multi_pieces():
    journal = fabriquer_journal(4)
    maillons = journal.maillons
    assert [m.index for m in maillons] == [0, 1, 2, 3]
    assert all(b.precedente == a.empreinte for a, b in zip(maillons, maillons[1:], strict=False))
    assert all(m.preuve.verdict == ja.PROUVE and m.signature.role == EC_INSCRIT_ORDRE for m in maillons)
    rapport = verifier_integrite_paf(journal, signataires_de_confiance=[EXPERT], ancrage=journal.ancrage())
    assert rapport.integre and rapport.exportable and rapport.reserves == ()


def test_les_empreintes_sont_celles_des_originaux():
    journal = fabriquer_journal(1)
    maillon = journal.maillons[0]
    assert maillon.piece.sha256 == hashlib.sha256(b"%PDF facture 0").hexdigest()
    assert maillon.ia.prompt_sha256 == hashlib.sha256(b"Extrais les montants.").hexdigest()
    assert journal.verifier_piece(0, b"%PDF facture 0")
    assert not journal.verifier_piece(0, b"%PDF facture O")
    assert "Extrais" not in journal.vers_json()


@pytest.mark.parametrize("montant", [10.5, True, "abc", "1.001", "1." + "0" * 40 + "1", "NaN", None])
def test_montant_imprecis_refuse(montant):
    with pytest.raises(ErreurPAF):
        fabriquer_piece(ht=montant)


def test_avoir_negatif_accepte():
    piece = fabriquer_piece(ht=Decimal("-100.00"), tva="-20.00", ttc=-120, nature="AVOIR")
    assert (piece.ht_centimes, piece.ttc_centimes) == (-10000, -12000)
    assert prouver_equilibre(piece).verdict == ja.PROUVE


def test_horodatage_en_recul_ou_sans_fuseau_refuse():
    journal, piece = fabriquer_journal(1), fabriquer_piece()
    for heure in (DEBUT - timedelta(seconds=1), datetime(2027, 1, 1)):
        with pytest.raises(ErreurPAF):
            journal.ajouter(piece, IA, prouver_equilibre(piece), "c.martin", horodatage=heure)
    assert len(journal) == 1


# --- Merkle ---


def test_racine_merkle_deterministe():
    assert fabriquer_journal(5).racine_merkle == fabriquer_journal(5).racine_merkle
    assert fabriquer_journal(5).vers_json() == fabriquer_journal(5).vers_json()
    assert fabriquer_journal(5).racine_merkle != fabriquer_journal(4).racine_merkle


def test_racine_merkle_conforme_a_la_rfc_6962():
    def reference(feuilles):
        if len(feuilles) == 1:
            return feuilles[0]
        coupe = 1
        while coupe * 2 < len(feuilles):
            coupe *= 2
        gauche, droite = reference(feuilles[:coupe]), reference(feuilles[coupe:])
        return hashlib.sha256(b"\x01" + bytes.fromhex(gauche) + bytes.fromhex(droite)).hexdigest()

    feuilles = [hashlib.sha256(bytes([i])).hexdigest() for i in range(33)]
    for n in range(1, 34):
        assert ja.calculer_racine_merkle(feuilles[:n]) == reference(feuilles[:n])
    # Dupliquer la dernière feuille ne doit pas donner la même racine (faille CVE-2012-2459).
    assert ja.calculer_racine_merkle(feuilles[:3]) != ja.calculer_racine_merkle([*feuilles[:3], feuilles[2]])


def test_signature_tardive_met_a_jour_la_racine():
    journal = fabriquer_journal(5, signes=False)
    avant = journal.racine_merkle
    for i in (3, 0, 4, 1, 2):
        journal.signer(i, "ec.durand", CLE_EC, horodatage=DEBUT + timedelta(hours=1))
    assert journal.racine_merkle != avant
    assert journal.racine_merkle == ja.calculer_racine_merkle(m.feuille() for m in journal.maillons)
    assert verifier_integrite_paf(journal).exportable


@pytest.mark.parametrize("nombre", [1, 2, 5, 7])
def test_preuve_inclusion(nombre):
    journal = fabriquer_journal(nombre)
    for m in journal.maillons:
        chemin = journal.preuve_inclusion(m.index)
        assert verifier_inclusion(m, chemin, journal.racine_merkle)
        assert not verifier_inclusion(replace(m, collaborateur="autre"), chemin, journal.racine_merkle)


# --- Falsifications ---


def test_montant_passe_falsifie():
    def modifier(source):
        source["maillons"][0]["piece"]["ttc_centimes"] += 1

    rapport = verifier_integrite_paf(falsifier(fabriquer_journal(), modifier))
    assert not rapport.integre
    assert {ja.CONTENU_ALTERE, ja.PREUVE_CONTREDITE} <= codes(rapport)
    assert any(a.code == ja.CONTENU_ALTERE and a.index == 0 for a in rapport.anomalies)
    with pytest.raises(ExportBloqueError):
        rapport.export_audit()


def test_montant_falsifie_avec_empreintes_recalculees():
    """Le faussaire recalcule preuve, chaîne, racine et sceau : il ne lui manque que la clé de l'expert."""

    def modifier(source):
        precedente = source["maillons"][0]["precedente"]
        for i, brut in enumerate(source["maillons"]):
            m = ja.Maillon._lire(brut)
            if i == 0:
                piece = replace(m.piece, ht_centimes=m.piece.ht_centimes + 1, ttc_centimes=m.piece.ttc_centimes + 1)
                m = replace(m, piece=piece, preuve=prouver_equilibre(piece))
            m = replace(m, precedente=precedente)
            m = replace(m, empreinte=m.calculer_empreinte())
            precedente = m.empreinte
            source["maillons"][i] = ja.asdict(m)

    rapport = verifier_integrite_paf(falsifier(fabriquer_journal(), modifier))
    assert codes(rapport) == {ja.SIGNATURE_INVALIDE}
    assert [a.index for a in rapport.anomalies] == [0, 1, 2]


def test_signature_passee_falsifiee():
    def modifier(source):
        valeur = source["maillons"][1]["signature"]["valeur"]
        source["maillons"][1]["signature"]["valeur"] = ("0" if valeur[0] != "0" else "1") + valeur[1:]

    rapport = verifier_integrite_paf(falsifier(fabriquer_journal(), modifier))
    assert [(a.code, a.index) for a in rapport.anomalies] == [(ja.SIGNATURE_INVALIDE, 1)]


def test_signature_transplantee_d_un_autre_maillon():
    def modifier(source):
        source["maillons"][2]["signature"] = source["maillons"][1]["signature"]

    assert codes(verifier_integrite_paf(falsifier(fabriquer_journal(), modifier))) == {ja.SIGNATURE_INVALIDE}


def test_un_seul_caractere_altere_est_toujours_detecte():
    """Chaque position du fichier est altérée tour à tour, preuves Z3 non rejouées : les empreintes doivent suffire."""
    texte = fabriquer_journal(2).vers_json()
    assert verifier_integrite_paf(texte, rejouer_preuves=False).integre
    manquees = []
    for i, c in enumerate(texte):
        for autre in {"0" if c != "0" else "1", c.swapcase(), " "} - {c}:
            if verifier_integrite_paf(texte[:i] + autre + texte[i + 1 :], rejouer_preuves=False).integre:
                manquees.append((i, c, autre))
    assert manquees == []


def test_alteration_en_memoire_detectee():
    journal = fabriquer_journal()
    journal._maillons[1] = replace(journal._maillons[1], collaborateur="x.autre")
    assert {ja.CONTENU_ALTERE, ja.RACINE_DIVERGENTE} <= codes(verifier_integrite_paf(journal))


def test_suppression_et_permutation_detectees():
    journal = fabriquer_journal(4)
    for modifier in (lambda s: s["maillons"].pop(1), lambda s: s["maillons"].reverse()):
        assert ja.CHAINE_ROMPUE in codes(verifier_integrite_paf(falsifier(journal, modifier)))


def test_troncature_detectee_par_l_ancrage():
    journal = fabriquer_journal(3)
    ancrage = journal.ancrage()
    tronque = falsifier(journal, lambda s: s["maillons"].pop())
    sans_ancrage = verifier_integrite_paf(tronque)
    assert sans_ancrage.integre and any("ancrage" in r for r in sans_ancrage.reserves)
    assert codes(verifier_integrite_paf(tronque, ancrage=ancrage)) == {ja.ANCRAGE_DIVERGENT}
    piece = fabriquer_piece(9)
    journal.ajouter(piece, IA, prouver_equilibre(piece), "c.martin", horodatage=DEBUT + timedelta(days=1))
    assert verifier_integrite_paf(journal, ancrage=ancrage).integre


def test_journal_reconstruit_avec_une_autre_cle():
    faux = Signataire.depuis_cle("ec.durand", CLE_PIRATE, role=EC_INSCRIT_ORDRE, numero_ordre="14-0001")
    journal = JournalAuditPAF("DUPONT SARL", "732829320", signataires=[faux], journal_id="paf-test")
    piece = fabriquer_piece()
    journal.ajouter(piece, IA, prouver_equilibre(piece), "c.martin", horodatage=DEBUT)
    journal.signer(0, "ec.durand", CLE_PIRATE, horodatage=DEBUT)
    assert any("Clés" in r for r in verifier_integrite_paf(journal).reserves)
    assert codes(verifier_integrite_paf(journal, signataires_de_confiance=[EXPERT])) == {ja.SIGNATAIRE_NON_HABILITE}


@pytest.mark.parametrize("texte", ["", "[]", "{}", "null", "NaN", '{"a":1,"a":1}', "[" * 100_000, "9" * 5000])
def test_fichier_illisible_ne_leve_pas(texte):
    rapport = verifier_integrite_paf(texte)
    assert codes(rapport) == {ja.FORMAT_ILLISIBLE} and not rapport.exportable


# --- Preuve Z3 ---


def test_verdict_z3_invente_refuse_puis_detecte():
    piece = fabriquer_piece(ttc="9999.00")
    honnete = prouver_equilibre(piece)
    assert honnete.verdict == ja.REFUTE
    menteuse = replace(honnete, verdict=ja.PROUVE)
    journal = fabriquer_journal(0)
    with pytest.raises(ErreurPAF, match="verdict rejoué REFUTE"):
        journal.ajouter(piece, IA, menteuse, "c.martin")
    with pytest.raises(ErreurPAF, match="autres montants"):
        journal.ajouter(piece, IA, prouver_equilibre(fabriquer_piece()), "c.martin")

    def modifier(source):
        m = ja.Maillon._lire(source["maillons"][0])
        m = replace(m, preuve=replace(m.preuve, verdict=ja.PROUVE))
        source["maillons"][0] = ja.asdict(replace(m, empreinte=m.calculer_empreinte()))

    journal.ajouter(piece, IA, honnete, "c.martin")
    assert codes(verifier_integrite_paf(falsifier(journal, modifier))) == {ja.PREUVE_CONTREDITE}


def test_verdict_non_retrouve_dans_le_delai_donne_une_reserve(monkeypatch):
    journal = fabriquer_journal(2)
    monkeypatch.setattr(ja, "_resoudre", lambda enonce: ja.INDETERMINE)
    rapport = verifier_integrite_paf(journal)
    assert rapport.integre
    assert any("non retrouvé dans le délai" in r and "0, 1" in r for r in rapport.reserves)


def test_preuve_libre_rejouee_et_hypotheses_contradictoires():
    base, tva = z3.Ints("base tva")
    preuve = PreuveZ3.prouver("TVA_20", [base == 1000, tva * 5 == base], tva == 200)
    assert preuve.verdict == ja.PROUVE and preuve.rejouable
    assert PreuveZ3.prouver("TVA_20", [base == 1000, tva * 5 == base], tva == 201).verdict == ja.REFUTE
    with pytest.raises(ErreurPAF, match="contradictoires"):
        PreuveZ3.prouver("ABSURDE", [base == 1, base == 2], tva == 0)


@pytest.mark.parametrize(
    "enonce",
    [
        '(set-option :regular-output-channel "x.txt")(assert true)',
        "(set-option :timeout 1)(assert true)",
        "(include fichier)",
        "(assert true",
        "(assert true))",
        "(assert true) reste",
        "(declare-const x Int)",
        "",
    ],
)
def test_enonce_smt_dangereux_ou_invalide_refuse(enonce):
    with pytest.raises(ErreurPAF):
        PreuveZ3.depuis_enonce("R", enonce)


# --- Signature de l'expert-comptable ---


def test_seul_l_expert_inscrit_peut_signer():
    journal = fabriquer_journal(1, signes=False)
    for identifiant, cle in (("c.martin", CLE_COLLAB), ("inconnu", CLE_EC), ("ec.durand", CLE_PIRATE)):
        with pytest.raises(SignatureRefuseeError):
            journal.signer(0, identifiant, cle)
    assert journal.maillons[0].signature is None
    with pytest.raises(ErreurPAF, match="Ordre"):
        Signataire.depuis_cle("ec.sans", CLE_EC, role=EC_INSCRIT_ORDRE)


def test_double_signature_et_maillon_altere_refuses():
    journal = fabriquer_journal(1)
    with pytest.raises(SignatureRefuseeError, match="déjà signé"):
        journal.signer(0, "ec.durand", CLE_EC)
    journal = fabriquer_journal(1, signes=False)
    journal._maillons[0] = replace(journal._maillons[0], collaborateur="x.autre")
    with pytest.raises(JournalCorrompuError):
        journal.signer(0, "ec.durand", CLE_EC)


def test_verdict_refute_exige_un_motif_repris_dans_l_export():
    journal, piece = fabriquer_journal(0), fabriquer_piece(ttc="1201.02")
    journal.ajouter(piece, IA, prouver_equilibre(piece), "c.martin", horodatage=DEBUT)
    with pytest.raises(SignatureRefuseeError, match="motif"):
        journal.signer(0, "ec.durand", CLE_EC)
    journal.signer(0, "ec.durand", CLE_EC, motif="Écart d'arrondi du fournisseur | accepté")
    rapport = verifier_integrite_paf(journal)
    assert any("autre que PROUVE" in r for r in rapport.reserves)
    assert "Écart d'arrondi du fournisseur \\| accepté" in rapport.export_audit().markdown


# --- Export ---


def test_export_bloque_sans_signature():
    journal = fabriquer_journal(3, signes=False)
    journal.signer(0, "ec.durand", CLE_EC)
    journal.signer(2, "ec.durand", CLE_EC)
    rapport = verifier_integrite_paf(journal)
    assert rapport.integre and not rapport.exportable and rapport.maillons_non_signes == (1,)
    with pytest.raises(ExportBloqueError, match="sans signature EC_INSCRIT_ORDRE : 1"):
        rapport.export_audit()


def test_export_bloque_sur_journal_vide():
    with pytest.raises(ExportBloqueError, match="vide"):
        verifier_integrite_paf(fabriquer_journal(0)).export_audit()


def test_rapport_paf_complet_et_deterministe():
    journal = fabriquer_journal(2)
    options = {"signataires_de_confiance": [EXPERT], "ancrage": journal.ancrage()}
    rapport = verifier_integrite_paf(journal, **options)
    export = rapport.export_audit(horodatage=DEBUT)
    assert export == rapport.export_audit(horodatage=DEBUT)
    attendus = ["289, VII", "DUPONT SARL", "14-0001", "1001.00", "BON\\_LIVRAISON", "eIDAS", "- Aucune."]
    attendus += [journal.racine_merkle, export.empreinte, *(m.piece.sha256 for m in journal.maillons)]
    assert [a for a in attendus if a not in export.markdown] == []
    assert verifier_export_paf(export.vers_json(), **options).exportable


def test_export_altere_refuse():
    texte = verifier_integrite_paf(fabriquer_journal(1)).export_audit().vers_json()
    altere = texte.replace("DUPONT", "DUPOND")
    assert altere != texte
    with pytest.raises(JournalCorrompuError):
        verifier_export_paf(altere)


def test_reserves_sans_justificatif_et_preuve_declaree():
    journal, piece = fabriquer_journal(0), fabriquer_piece(liees=())
    journal.ajouter(piece, IA, PreuveZ3.declaree("FACTURE_CERTIFIEE_Z3", ja.PROUVE, "a" * 64), "c.martin")
    reserves = " ".join(verifier_integrite_paf(journal).reserves)
    assert "Aucun justificatif de livraison" in reserves and "non rejouable" in reserves


def test_reouverture_puis_ajout():
    journal = fabriquer_journal(3)
    rouvert = JournalAuditPAF.depuis_json(journal.vers_json(), ancrage=journal.ancrage())
    assert rouvert.vers_json() == journal.vers_json()
    piece = fabriquer_piece(7)
    rouvert.ajouter(piece, IA, prouver_equilibre(piece), "c.martin")
    rouvert.signer(3, "ec.durand", CLE_EC)
    assert verifier_integrite_paf(rouvert, ancrage=journal.ancrage()).exportable
    with pytest.raises(JournalCorrompuError):
        JournalAuditPAF.depuis_json(journal.vers_json().replace("c.martin", "c.martln", 1))
