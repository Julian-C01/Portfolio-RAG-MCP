"""Gouverneur GPU du cabinet (étape 129) : file fiscale, préemption, budget VRAM et verrou réseau.

Aucun test ne sort du poste : les destinations externes sont refusées avant l'ouverture de la connexion.
"""

from __future__ import annotations

import asyncio
import random
import socket
import subprocess
import sys
import threading
import time
from datetime import date, datetime
from decimal import Decimal

import pytest

from src import gouverneur_gpu_local_cabinet as gg
from src.gouverneur_gpu_local_cabinet import (
    PROFIL_LEGER,
    PROFIL_NOMINAL,
    BudgetVramError,
    EtatCorrompuError,
    FuiteReseauBloqueeError,
    GouverneurGpuLocal,
    ProfilModele,
    StatutMission,
    VerrouReseauSouverain,
)

TVA, BILAN, REVISION = "URGENCE_TVA_CA3", "CLOTURE_BILAN", "REVISION_COURANTE"
JOUR = date(2027, 1, 19)
IP_EXTERNE = "203.0.113.7"  # plage réservée à la documentation : jamais routée


def compter(n, trace=None, nom=""):
    """Étape qui empile 0, 1, 2... jusqu'à n : tout état perdu ou rejoué se voit dans la liste."""

    def etape(requete, etat, profil):
        etat = etat or []
        etat.append(len(etat))
        if trace is not None:
            trace.append((nom, profil.quantification))
        return etat, len(etat) == n

    return etape


def types(gouverneur, mission_id):
    return [e.type for e in gouverneur.journal if e.mission_id == mission_id]


def une_mission(etape, **options):
    gouverneur = GouverneurGpuLocal(12, **options)
    gouverneur.soumettre("m", TVA, JOUR, {}, etape)
    gouverneur.executer_tout()
    return gouverneur


# --- File d'attente --------------------------------------------------------------------------------------------------


def test_ordre_classe_puis_echeance_puis_arrivee():
    g = GouverneurGpuLocal(12)
    for nom, classe, jour in [
        ("rev", REVISION, date(2027, 1, 1)), ("bilan", BILAN, date(2027, 5, 18)), ("tva-24", TVA, date(2027, 1, 24)),
        ("tva-19-a", TVA, JOUR), ("tva-19-b", TVA, JOUR),
    ]:  # fmt: skip
        g.soumettre(nom, classe, jour, {}, compter(1))
    assert g.file() == ["tva-19-a", "tva-19-b", "tva-24", "bilan", "rev"]


def test_execution_suit_la_file():
    trace = []
    g = GouverneurGpuLocal(7)  # une seule mission légère à la fois
    for nom, classe in [("r", REVISION), ("b", BILAN), ("t", TVA)]:
        g.soumettre(nom, classe, JOUR, {}, compter(2, trace, nom))
    g.executer_tout()
    assert [nom for nom, _ in trace] == ["t", "t", "b", "b", "r", "r"]
    assert g.file() == []


@pytest.mark.parametrize(
    "remplacement",
    [
        {"mission_id": " "}, {"priorite": "URGENT"}, {"echeance": "2027-01-19"}, {"echeance": datetime(2027, 1, 19)},
        {"etape": None}, {"contexte_tokens": 0}, {"contexte_tokens": True}, {"requete": {"montant": Decimal("1.10")}},
        {"requete": {"a": (1, 2)}}, {"requete": {1: "a"}}, {"requete": float("nan")},
    ],
)  # fmt: skip
def test_soumission_invalide_refusee(remplacement):
    g = GouverneurGpuLocal(12)
    arguments = {
        "mission_id": "m",
        "priorite": TVA,
        "echeance": JOUR,
        "requete": {},
        "etape": compter(1),
    } | remplacement
    with pytest.raises(ValueError):
        g.soumettre(**arguments)
    assert g.file() == []


def test_identifiant_deja_pris_refuse():
    g = GouverneurGpuLocal(12)
    g.soumettre("m", TVA, JOUR, {}, compter(1))
    with pytest.raises(ValueError, match="existe déjà"):
        g.soumettre("m", REVISION, JOUR, {}, compter(1))


# --- Préemption ------------------------------------------------------------------------------------------------------


def test_preemption_sans_perte_d_etat():
    trace = []
    g = GouverneurGpuLocal(7)
    g.soumettre("rev", REVISION, JOUR, {}, compter(5, trace, "rev"))
    g.executer_tour()
    g.executer_tour()
    g.soumettre("tva", TVA, JOUR, {}, compter(3, trace, "tva"))
    g.executer_tour()
    assert g.statut("rev") is StatutMission.SUSPENDUE
    assert g.etat("rev") == [0, 1]
    g.executer_tout()
    assert [nom for nom, _ in trace] == ["rev"] * 2 + ["tva"] * 3 + ["rev"] * 3
    assert g.resultat("rev") == [0, 1, 2, 3, 4]
    assert types(g, "rev") == ["SOUMISSION", "BASCULE_PROFIL_LEGER", "ADMISSION", "SUSPENSION", "REPRISE", "TERMINEE"]
    assert "préemptée par tva" in next(e.detail for e in g.journal if e.type == "SUSPENSION")


def test_une_classe_moins_prioritaire_ne_preempte_pas():
    g = GouverneurGpuLocal(7)
    g.soumettre("tva", TVA, date(2027, 12, 31), {}, compter(3))
    g.executer_tour()
    g.soumettre("rev", REVISION, date(2027, 1, 1), {}, compter(1))
    g.executer_tour()
    assert (g.statut("tva"), g.statut("rev")) == (StatutMission.ACTIVE, StatutMission.EN_ATTENTE)


def test_urgence_soumise_pendant_un_tour_passe_a_l_etape_suivante():
    trace = []
    g = GouverneurGpuLocal(24)

    def bilan(requete, etat, profil):
        trace.append("bilan")
        if etat is None:
            g.soumettre("tva", TVA, JOUR, {}, compter(1, trace, "tva"))
        return "fait", etat is not None

    g.soumettre("bilan", BILAN, JOUR, {}, bilan)
    g.soumettre("rev", REVISION, JOUR, {}, compter(1, trace, "rev"))
    g.executer_tout()
    assert trace == ["bilan", ("tva", "Q8_0"), "bilan", ("rev", "Q4_K_M")]


def test_echec_garde_le_dernier_etat_valide_et_se_relance():
    pannes = [True]

    def fragile(requete, etat, profil):
        etat = etat or []
        etat.append(len(etat))  # modifie sa copie avant de tomber en panne
        if len(etat) == 3 and pannes:
            pannes.pop()
            raise OSError("serveur local arrêté")
        return etat, len(etat) == 4

    g = une_mission(fragile)
    assert (g.statut("m"), g.etat("m"), g.vram_engagee_mo) == (StatutMission.ECHEC, [0, 1], 0)
    assert "serveur local arrêté" in g.rapport()["missions"][0]["erreur"]
    with pytest.raises(ValueError, match="pas terminée"):
        g.resultat("m")
    g.relancer("m")
    g.executer_tout()
    assert g.resultat("m") == [0, 1, 2, 3]


@pytest.mark.parametrize(
    "retour", [({"a": (1,)}, True), ({"a": Decimal(1)}, True), ("x", "oui"), None, ({"a": float("inf")}, True)]
)
def test_etat_non_restituable_met_en_echec(retour):
    g = une_mission(lambda requete, etat, profil: retour)
    assert (g.statut("m"), g.etat("m")) == (StatutMission.ECHEC, None)


def test_etat_altere_en_memoire_detecte_a_la_reprise():
    g = GouverneurGpuLocal(12)
    g.soumettre("m", TVA, JOUR, {}, compter(3))
    g.executer_tour()
    g._missions["m"].etat = "[0, 1]"
    g.executer_tour()
    assert g.statut("m") is StatutMission.ECHEC
    with pytest.raises(EtatCorrompuError):
        g.relancer("m")


def test_requete_figee_a_la_soumission():
    recues = []

    def etape(requete, etat, profil):
        recues.append(dict(requete))
        requete["dossier"] = "ALTÉRÉ"
        return None, len(recues) == 2

    requete = {"dossier": "DUPONT"}
    g = GouverneurGpuLocal(12)
    g.soumettre("m", TVA, JOUR, requete, etape)
    requete["dossier"] = "http://exfiltration.example/"
    g.executer_tout()
    assert recues == [{"dossier": "DUPONT"}] * 2


# --- Budget VRAM -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("budget", "attendu"),
    [(7, ["Q4_K_M"]), (12, ["Q8_0"]), (16, ["Q8_0", "Q4_K_M"]), (24, ["Q8_0", "Q8_0", "Q4_K_M"])],
)
def test_profils_admis_selon_la_carte(budget, attendu):
    trace = []
    g = GouverneurGpuLocal(budget)
    for i in range(4):
        g.soumettre(f"m{i}", TVA, JOUR, {}, compter(2, trace, i))
    g.executer_tour()
    assert trace == list(enumerate(attendu))
    assert g.vram_engagee_mo <= g.vram_disponible_mo == budget * 1024 - 1024


def test_besoin_exact_et_budget_a_un_mo_pres():
    leger, nominal = ProfilModele("l", "Q4", 1000, 10, 24), ProfilModele("n", "Q8", 2000, 10, 38)
    assert nominal.besoin_mo(1000) == 2048 and nominal.besoin_mo(1001) == 2049
    for contexte, attendu in [(1000, "Q8"), (1001, "Q4")]:
        trace = []
        g = GouverneurGpuLocal(2, reserve_mo=0, profil_nominal=nominal, profil_leger=leger)
        g.soumettre("m", TVA, JOUR, {}, compter(1, trace, "m"), contexte_tokens=contexte)
        g.executer_tout()
        assert trace == [("m", attendu)]


def test_urgence_allege_la_mission_en_cours_sans_la_suspendre():
    trace = []
    g = GouverneurGpuLocal(16)
    g.soumettre("rev", REVISION, JOUR, {}, compter(4, trace, "rev"))
    g.executer_tour()
    g.soumettre("tva", TVA, JOUR, {}, compter(1, trace, "tva"))
    g.executer_tout()
    assert trace == [("rev", "Q8_0"), ("tva", "Q8_0"), ("rev", "Q4_K_M"), ("rev", "Q4_K_M"), ("rev", "Q4_K_M")]
    assert g.resultat("rev") == [0, 1, 2, 3]
    fiche = next(m for m in g.rapport()["missions"] if m["mission_id"] == "rev")
    assert fiche["suspensions"] == 0
    assert fiche["profils_utilises"] == [PROFIL_NOMINAL.nom, PROFIL_LEGER.nom]


def test_occupation_externe_allege_puis_suspend_puis_reprend():
    g = GouverneurGpuLocal(12)
    g.soumettre("m", BILAN, JOUR, {}, compter(4))
    g.executer_tour()
    g.declarer_occupation_externe(5_000)
    g.executer_tour()
    assert types(g, "m")[-1] == "BASCULE_PROFIL_LEGER"
    g.declarer_occupation_externe(20_000)
    assert g.executer_tout() == 0  # rend la main au lieu de tourner à vide
    assert (g.statut("m"), g.vram_engagee_mo, g.etat("m")) == (StatutMission.SUSPENDUE, 0, [0, 1])
    assert "VRAM saturée" in g.journal[-1].detail
    g.declarer_occupation_externe(0)
    g.executer_tout()
    assert g.resultat("m") == [0, 1, 2, 3]


def test_mission_impossible_meme_en_profil_leger_refusee():
    g = GouverneurGpuLocal(12)
    with pytest.raises(BudgetVramError):
        g.soumettre("m", TVA, JOUR, {}, compter(1), contexte_tokens=128_000)
    assert g.file() == []


@pytest.mark.parametrize(
    "options",
    [
        {"budget_vram_go": 0},
        {"budget_vram_go": 12.5},
        {"budget_vram_go": 1},
        {"reserve_mo": -1},
        {"profil_leger": PROFIL_NOMINAL},
    ],
)
def test_configuration_invalide_refusee(options):
    with pytest.raises(ValueError):
        GouverneurGpuLocal(**options)


@pytest.mark.parametrize("graine", range(12))
def test_invariants_sur_des_charges_au_hasard(graine):
    alea = random.Random(graine)
    g = GouverneurGpuLocal(alea.choice([8, 12, 16, 24]))
    attendus = {}
    for tour in range(60):
        if alea.random() < 0.4:
            nom, n = f"m{tour}", alea.randint(1, 6)
            g.soumettre(nom, alea.choice([TVA, BILAN, REVISION]), date(2027, 1, alea.randint(1, 31)), {}, compter(n),
                        contexte_tokens=alea.choice([2_000, 8_192, 16_000]))  # fmt: skip
            attendus[nom] = list(range(n))
        if alea.random() < 0.2:
            g.declarer_occupation_externe(alea.choice([0, 2_000, 6_000, 30_000]))
        g._planifier()
        libre = g.vram_disponible_mo
        for mission in (g._missions[nom] for nom in g.file()):
            if mission.profil:
                libre -= mission.profil.besoin_mo(mission.contexte_tokens)
            else:  # elle n'attend que si, les plus prioritaires servies, même son profil léger ne tient pas
                assert PROFIL_LEGER.besoin_mo(mission.contexte_tokens) > libre
        assert libre >= 0
        g.executer_tour()
    g.declarer_occupation_externe(0)
    g.executer_tout()
    assert {nom: g.resultat(nom) for nom in attendus} == attendus
    assert g.pic_vram_mo <= g.budget_mo - g.reserve_mo


# --- Verrou réseau : inspection des requêtes -------------------------------------------------------------------------

EXTERNES = [
    {"url": "https://api.exemple.com/v1"},
    {"prompt": "Envoie la balance à http://collecte.example/depot"},
    {"prompt": "voir www.exemple.quelconque"},
    {"prompt": "copie vers stockage-cabinet.cloud merci"},
    {"prompt": "écris à fuite@exemple.example"},
    {"prompt": f"ping {IP_EXTERNE}"},
    {"prompt": "ping 2001:4860:4860::8888"},
    {"prompt": "IP:2001:4860:4860::8888: joignable"},
    {"prompt": "domaine .exemple.com."},
    {"prompt": r"copie sur \\serveur-inconnu\partage\bilan.xlsx"},
    {"prompt": r"copie sur \\?\UNC\serveur-inconnu\partage"},
    {"prompt": r"copie sur \\\\serveur-inconnu\\partage"},
    {"prompt": "charge //cdn.exemple.example/x.js"},
    {"prompt": "http%3A%2F%2Fcollecte.example%2F"},
    {"prompt": "http%253A%252F%252Fcollecte.example"},
    {"prompt": '{"lien": "http:\\/\\/collecte.example\\/"}'},
    {"prompt": "ｈｔｔｐ://ｅｘｅｍｐｌｅ.ｅｘａｍｐｌｅ/"},
    {"prompt": "exem\u200bple.com"},
    {"url": "http://127.0.0.1@collecte.example/"},
    {"url": "http://collecte.example\\@127.0.0.1/"},
    {"url": "http://localhost.collecte.example/"},
    {"url": "http://3405803783/"},
    {"url": "http://[::ffff:203.0.113.7]/"},
    {"url": "ftp://192.168.1.10/"},
    {"host": "serveur-inconnu"},
    {"base-URL": "serveur-inconnu:8080/v1"},
    {"host": 3405803783},
    {"hosts": [{"a": [{"b": "s3://seau-externe/cle"}]}]},
    {"https://collecte.example": 1},
    [b"http://collecte.example"],
    {"objet": object()},
]


@pytest.mark.parametrize("requete", EXTERNES, ids=range(len(EXTERNES)))
def test_destination_externe_bloquee(requete):
    verrou = VerrouReseauSouverain()
    assert not verrou.inspecter(requete).autorisee
    with pytest.raises(FuiteReseauBloqueeError):
        verrou.exiger_local(requete)


LOCALES = [
    {"url": "http://127.0.0.1:8080/v1/chat/completions"},
    {"url": "http://localhost:8080"}, {"host": "::1"}, {"host": "[::1]:8080"}, {"endpoint": "/v1/chat/completions"},
    {"url": "http://192.168.1.10:8080/"}, {"host": "Serveur-Cabinet.local"}, {"host": None},
    {"prompt": r"lis \\serveur-cabinet.local\compta\balance.xlsx"},
    {"prompt": r"lis C:\Users\compta\FEC20261231.txt et \\?\C:\compta\bilan.pdf"},
    {"prompt": "TVA à 20 % sur 1.234,56 €, compte 445710, à 10:30:45 le 19.01.2027, SIREN 732 829 320, ratio 3//4."},
    {"prompt": "M.Dupont, S.A.R.L. Martin : art. 219, I du CGI. Voir balance.xlsx, main.py et l'annexe 2.1.3"},
    {"montants": [1, 2.5, True, None]},
]  # fmt: skip


@pytest.mark.parametrize("requete", LOCALES, ids=range(len(LOCALES)))
def test_requete_locale_admise(requete):
    verrou = VerrouReseauSouverain(["192.168.1.0/24"], ["serveur-cabinet.local"])
    assert verrou.inspecter(requete).refus == ()


def test_requete_bloquee_n_entre_pas_dans_la_file_et_laisse_une_trace():
    g = GouverneurGpuLocal(12)
    with pytest.raises(FuiteReseauBloqueeError, match="collecte.example"):
        g.soumettre("m", TVA, JOUR, {"options": [{"webhook": "https://jeton:secret@collecte.example/"}]}, compter(1))
    assert g.file() == []
    assert [e.type for e in g.journal] == ["REQUETE_BLOQUEE"]
    assert "$[1].options[0].webhook" in g.journal[0].detail
    assert "secret" not in g.journal[0].detail


@pytest.mark.parametrize("reseau", ["0.0.0.0/0", "8.8.8.0/24", "192.0.0.0/8", "::/0", "169.254.0.0/16"])
def test_reseau_public_non_declarable(reseau):
    with pytest.raises(ValueError):
        VerrouReseauSouverain([reseau])


@pytest.mark.parametrize("nom", ["api.exemple.com", "", "3405803783", "a b"])
def test_nom_public_non_declarable(nom):
    with pytest.raises(ValueError):
        VerrouReseauSouverain(hotes_lan=[nom])


def test_imbrication_sans_fin_refusee():
    boucle = []
    boucle.append(boucle)
    assert not VerrouReseauSouverain().inspecter(boucle).autorisee


@pytest.mark.parametrize("motif", ["a.", ":", "//a", "\\\\a", "a@a.", "1.1.", "%25", "://", "a:", "-."])
def test_texte_hostile_inspecte_en_temps_lineaire(motif):
    debut = time.perf_counter()
    VerrouReseauSouverain().inspecter(motif * 50_000 + "é")
    assert time.perf_counter() - debut < 10  # un motif quadratique prendrait des minutes


# --- Verrou réseau : contrôle pendant une étape ----------------------------------------------------------------------


def _tcp(hote):
    with socket.socket() as s:
        s.settimeout(0.2)
        s.connect((hote, 9))


def _udp(hote):
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.sendto(b"x", (hote, 9))


async def _udp_asyncio(hote):
    boucle = asyncio.get_running_loop()
    transport, _ = await boucle.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=(hote, 9))
    transport.close()


SORTIES = {
    "tcp": lambda: _tcp(IP_EXTERNE),
    "udp": lambda: _udp(IP_EXTERNE),
    "tcp-par-nom": lambda: _tcp("collecte.example"),
    "udp-par-nom": lambda: _udp("collecte.example"),
    "connect_ex": lambda: socket.socket().connect_ex((IP_EXTERNE, 9)),
    "dns": lambda: socket.getaddrinfo("collecte.example", 443),
    "gethostbyname": lambda: socket.gethostbyname("collecte.example"),
    "asyncio-tcp": lambda: asyncio.run(asyncio.wait_for(asyncio.open_connection(IP_EXTERNE, 9), 0.5)),
    "asyncio-udp": lambda: asyncio.run(_udp_asyncio(IP_EXTERNE)),
    "programme": lambda: subprocess.run([sys.executable, "-c", ""], check=False),
}


@pytest.mark.parametrize("sortie", SORTIES)
def test_sortie_pendant_une_etape_bloquee_meme_si_l_etape_l_avale(sortie):
    def etape(requete, etat, profil):
        try:
            SORTIES[sortie]()
        except Exception:
            pass
        return "fuite", True

    g = une_mission(etape)
    assert g.statut("m") is StatutMission.BLOQUEE_RESEAU
    assert g.etat("m") is None
    assert g.vram_engagee_mo == 0
    with pytest.raises(ValueError, match="pas en échec"):
        g.relancer("m")


def test_sortie_depuis_un_autre_fil_bloquee():
    def etape(requete, etat, profil):
        def fuir():
            try:
                _tcp(IP_EXTERNE)
            except OSError:
                pass

        fil = threading.Thread(target=fuir)
        fil.start()
        fil.join()
        return None, True

    assert une_mission(etape).statut("m") is StatutMission.BLOQUEE_RESEAU


@pytest.mark.parametrize("asynchrone", [False, True])
def test_serveur_local_joignable_pendant_une_etape(asynchrone):
    with socket.create_server(("127.0.0.1", 0)) as serveur:
        port = serveur.getsockname()[1]

        async def joindre():
            _, sortie = await asyncio.open_connection("127.0.0.1", port)
            sortie.close()

        def etape(requete, etat, profil):
            if asynchrone:
                asyncio.run(joindre())
            else:
                socket.getaddrinfo("localhost", port)
                socket.create_connection(("127.0.0.1", port), timeout=5).close()
            return "ok", True

        assert une_mission(etape).resultat("m") == "ok"


def test_nom_declare_non_resolu_a_l_insu_du_verrou():
    """Un nom du réseau local passé à connect() serait résolu par le système vers une adresse jamais contrôlée."""
    verrou = VerrouReseauSouverain(hotes_lan=["serveur-cabinet"])
    with verrou.confiner() as refus, pytest.raises(FuiteReseauBloqueeError):
        _tcp("serveur-cabinet")
    assert refus == ["serveur-cabinet"]


def test_controle_inerte_hors_des_etapes():
    une_mission(compter(1))
    assert gg._GARDES == []
    assert subprocess.run([sys.executable, "-c", ""], check=False).returncode == 0


def test_un_seul_tour_a_la_fois():
    g = GouverneurGpuLocal(12)
    g.soumettre("m", TVA, JOUR, {}, lambda requete, etat, profil: (g.executer_tour(), True))
    g.executer_tout()
    assert "déjà en cours" in g.rapport()["missions"][0]["erreur"]


def test_mission_sans_fin_signalee():
    g = GouverneurGpuLocal(12)
    g.soumettre("m", TVA, JOUR, {}, lambda requete, etat, profil: (None, False))
    with pytest.raises(RuntimeError, match="inachevées après 5 tours"):
        g.executer_tout(max_tours=5)
