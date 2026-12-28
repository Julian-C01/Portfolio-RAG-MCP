"""Forge d'actifs indépendants : page de vente, livrable, encaissement et production locale, sous preuve Z3 (v1.94, étape 104).

    from src.forge_actifs_independants import ForgeActifsIndependants
    forge = ForgeActifsIndependants(vendeur=identite)                       # douze champs, voir CHAMPS_VENDEUR
    package = forge.forger_actif_cle_en_main(opportunite, certificat)       # certificat FEU_VERT_BUDGET_30EUR de l'étape 103
    passeport = forge.auditer_et_certifier_actif_z3(package, 100)           # PRET_POUR_MISE_EN_LIGNE ou REJET_CONFORMITE_Z3
    forge.deployer_en_bac_a_sable(package, Path("sortie"))                  # écrit les fichiers, ne publie rien

Quatre ateliers savent fabriquer un produit : convertisseur de relevés CSV (outil web), modèles de suivi de chantier (fichiers CSV
avec formules), alerte d'expiration de certificats et de domaines (script Python), calculateur décrit par l'appelant (outil web).
Les autres idées sont refusées : la page ne doit vendre que ce que le livrable fait.

Pour un calculateur, l'opportunité porte la clé `calculateur` :
    {"champs": [{"nom": "prix", "libelle": "Prix", "defaut": 20}, ...],
     "resultats": [{"libelle": "Marge", "formule": "prix - cout", "unite": "EUR"}]}

La livraison tient dans `livraison_stripe.py`, serveur WSGI de la bibliothèque standard : il sert la page, vérifie la signature du
webhook Stripe, puis remet le livrable en ZIP à la seule session payée. Aucun courriel à envoyer, aucune tâche humaine.

Six obligations jugées par Z3 : coût au plus 30 EUR, capital résiduel d'au moins 75 EUR, livraison automatique, conformité et
pare-feu sans alerte, feu vert du test (et coût dans le budget qu'il ouvre), production locale à coût nul. La règle est prouvée pour
toute valeur (`prouver_regle`).

Limites.
- Sans identité complète du vendeur et lien de paiement réel, le passeport est refusé : vendre sans mentions légales est interdit.
- Z3 prouve la règle sur des faits relevés par ce module. Ces contrôles cherchent des éléments précis et des formules connues : ils
  ne remplacent pas la relecture d'un juriste, et une promesse trompeuse tournée autrement peut passer.
- Rien n'est créé chez Stripe et rien n'est mis en ligne : le tunnel est une configuration à appliquer. Il faut un hébergement qui
  exécute Python. Un hébergement statique livrerait le produit sans paiement.
- Les coûts par défaut (domaine à 12 EUR, trois mois de frais fixes de l'explorateur) sont des hypothèses.
- 0,0000 EUR/token est un coût d'API : l'électricité n'est pas comptée. Aucun modèle n'est entraîné ici, le plan fournit les
  consignes et les exemples de référence. Vendre et livrer ne consomment aucun token.
- L'empreinte SHA-256 révèle une altération, elle ne désigne pas l'auteur. Pour cela, donner une `cle` : HMAC-SHA256."""

from __future__ import annotations

import ast
import hashlib
import hmac
import html
import json
import operator
import re
import unicodedata
from collections.abc import Iterator, Mapping
from decimal import Decimal
from fractions import Fraction
from html.parser import HTMLParser
from pathlib import Path
from string import Template
from typing import TypedDict

import z3

from src import explorateur_niches_100eur as en
from src import gouverneur_budget_agent as gb
from src import noyau_rust_hybride as noyau
from src import traceur_decisions_agent as td
from src import validateur_demande_reelle as vd

VERSION = "1.94"
SCHEMA = "usine-gnj/forge-actifs/1"
PRET, REJET = "PRET_POUR_MISE_EN_LIGNE", "REJET_CONFORMITE_Z3"
NOEUD_LOCAL = "http://127.0.0.1:8080"
MANIFESTE = "manifeste_sha256.json"
JOURS_ACCES = 30
COUT_DOMAINE = 1_200  # centimes par an, hypothèse
CHAMPS_VENDEUR = {
    "nom": "nom ou raison sociale", "statut": "forme juridique", "adresse": "adresse postale", "immatriculation": "SIREN ou SIRET",
    "directeur_publication": "responsable de la publication", "courriel": "adresse e-mail", "telephone": "numéro de téléphone",
    "hebergeur": "nom, adresse et téléphone de l'hébergeur", "mediateur": "médiateur de la consommation, nom et site",
    "mention_tva": "mention de TVA applicable", "url_site": "adresse https du site", "lien_paiement": "Payment Link Stripe",
}
_NOM_FICHIER = re.compile(r"[a-z0-9_]{1,40}\.(?:html|json|csv|txt|py)")
_RESERVES = ("index.html", "livrable.json", "livraison_stripe.py", MANIFESTE)


class ErreurForge(en.ErreurExplorateur):
    """Demande refusée : rien n'a été fabriqué ni écrit."""


class PackageActifForge(TypedDict):
    """Tout ce qu'il faut pour vendre et livrer un actif."""

    schema: str
    version: str
    id: str
    titre: str
    archetype: str
    marche: str
    langue: str
    vendeur: dict
    a_completer: list
    page_vente: dict
    livrable: dict
    tunnel_stripe: dict
    distillation_finops: dict
    couts_lancement_eur: dict
    cout_total_eur: float
    certificat_smoke: dict
    empreinte: str
    traceparent: str


def _exiger(condition, message: str) -> None:
    if not condition:
        raise ErreurForge(message)


def _plier(texte: str) -> str:
    """Sans accent, sans casse, espaces réduits : de quoi comparer deux textes."""
    decompose = unicodedata.normalize("NFKD", texte.replace("\u2019", "'")).casefold()
    return " ".join("".join(c for c in decompose if not unicodedata.combining(c)).split())


def _montant(centimes: int, langue: str) -> str:
    return f"{centimes / 100:.2f}".replace(".", "," if langue == "fr" else ".")


# --- livrables
_STYLE = """body{font:17px/1.55 system-ui,sans-serif;color:#1d2430;background:#fff;max-width:46rem;margin:0 auto;padding:2rem 1rem}
h1{font-size:2rem;line-height:1.2}h2{font-size:1.25rem;margin-top:2.2rem}label{display:block;margin:.7rem 0}
input,select,textarea,button{font:inherit;padding:.6rem;box-sizing:border-box}textarea{width:100%;min-height:9rem;font-family:monospace}
button{background:#14532d;color:#fff;border:0;border-radius:.4rem;cursor:pointer}button:disabled{background:#667}
.prix{font-size:1.7rem;font-weight:700}.offre{border:2px solid #14532d;border-radius:.6rem;padding:1rem 1.3rem;margin:1.5rem 0}
.legal{font-size:.92rem;color:#3b4454}:focus-visible{outline:3px solid #f59e0b}"""

_OUTIL = Template("""<!doctype html>
<html lang="$langue"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>$titre</title><style>$style</style></head>
<body><main><h1>$titre</h1><p>$aide</p>
$corps
</main><script>
$script
</script></body></html>
""")

_JS_CONVERTISSEUR = r"""const T = __TEXTES__;
function decouper(texte, sep) {
  const lignes = []; let ligne = [], champ = "", cite = false;
  for (let i = 0; i < texte.length; i++) {
    const c = texte[i];
    if (cite) {
      if (c !== '"') champ += c;
      else if (texte[i + 1] === '"') { champ += '"'; i++; }
      else cite = false;
    } else if (c === '"' && champ === "") cite = true;
    else if (c === sep) { ligne.push(champ); champ = ""; }
    else if (c === "\n") { ligne.push(champ); lignes.push(ligne); ligne = []; champ = ""; }
    else if (c !== "\r") champ += c;
  }
  ligne.push(champ); lignes.push(ligne);
  return lignes;
}
function colonnes(ligne) {
  const noms = ligne.map(n => n.normalize("NFD").replace(/[\u0300-\u036f\ufeff]/g, "").toLowerCase().trim());
  const rang = motif => noms.findIndex(n => motif.test(n));
  const c = { date: rang(/\bdate\b/), libelle: rang(/libelle|description|detail|memo|payee|narrative|communication/),
    montant: rang(/montant|amount/), debit: rang(/debit|paid out|withdrawal/), credit: rang(/credit|paid in|deposit/) };
  const ambigu = noms.some(n => /debit/.test(n) && /credit/.test(n)) || rang(/^sens$/) >= 0;
  const double = c.debit >= 0 && c.credit >= 0;
  const lues = double ? [c.date, c.libelle, c.debit, c.credit] : [c.date, c.libelle, c.montant];
  return ambigu || Math.min(...lues) < 0 || new Set(lues).size < lues.length ? null : { ...c, double };
}
function centimes(brut) {
  let t = brut.replace(/[\s\u00a0\u202f'\u20ac$\u00a3]/g, "").replace(/EUR$/i, ""), signe = 1;
  if (/^\(.*\)$/.test(t)) { signe = -1; t = t.slice(1, -1); }
  if (/^[+\-\u2212]/.test(t)) { if (t[0] !== "+") signe = -signe; t = t.slice(1); }
  else if (/-$/.test(t)) { signe = -signe; t = t.slice(0, -1); }
  const m = /^(\d{1,3}(?:([.,])\d{3}(?:\2\d{3})*)?|\d+)(?:([.,])(\d{1,2}))?$/.exec(t);
  if (!m || (m[2] && (m[2] === m[3] || m[1][0] === "0"))) return null;
  return signe * (parseInt(m[1].replace(/[.,]/g, ""), 10) * 100 + parseInt(((m[4] || "") + "00").slice(0, 2), 10));
}
function lireDate(brut, ordre) {
  const t = brut.trim(), iso = /^(\d{4})[-\/.](\d{2})[-\/.](\d{2})$/.exec(t), m = /^(\d{1,2})[-\/. ](\d{1,2})[-\/. ](\d{4}|\d{2})$/.exec(t);
  if (!iso && !m) return null;
  const [a, mo, j] = iso ? [+iso[1], +iso[2], +iso[3]]
    : [+m[3] + (m[3].length === 2 ? 2000 : 0), ordre === "mja" ? +m[1] : +m[2], ordre === "mja" ? +m[2] : +m[1]];
  const d = new Date(Date.UTC(a, mo - 1, j));
  if (d.getUTCMonth() !== mo - 1 || d.getUTCDate() !== j) return null;
  const p = n => String(n).padStart(2, "0");
  return ordre === "mja" ? p(mo) + "/" + p(j) + "/" + a : p(j) + "/" + p(mo) + "/" + a;
}
function ecrire(cents) {
  const n = Math.abs(cents);
  return (cents < 0 ? "-" : "") + Math.floor(n / 100) + T.decimale + String(n % 100).padStart(2, "0");
}
function cellule(texte) {
  let t = texte.replace(/\s+/g, " ").trim();
  if (/^[=+\-@]/.test(t)) t = "'" + t;
  return t.includes(T.sep) || t.includes('"') ? '"' + t.replace(/"/g, '""') + '"' : t;
}
function convertir(texte, ordre) {
  let lignes = null, debut = -1, c = null;
  for (const sep of [";", ",", "\t"]) {
    const essai = decouper(texte, sep), rang = essai.slice(0, 20).findIndex(l => colonnes(l));
    if (rang >= 0) { lignes = essai; debut = rang; c = colonnes(essai[rang]); break; }
  }
  if (!c) return { erreur: T.entete };
  const sortie = [T.colonnes], rejets = []; let converties = 0, total = 0;
  lignes.slice(debut + 1).forEach((l, i) => {
    if (l.every(x => x.trim() === "")) return;
    const lire = k => (l[k] || "").trim(), date = lireDate(lire(c.date), ordre);
    let montant = null;
    if (c.double) {
      const d = lire(c.debit) === "" ? 0 : centimes(lire(c.debit)), e = lire(c.credit) === "" ? 0 : centimes(lire(c.credit));
      if (d !== null && e !== null && (lire(c.debit) !== "" || lire(c.credit) !== "")) montant = Math.abs(e) - Math.abs(d);
    } else montant = centimes(lire(c.montant));
    if (!date || montant === null) { rejets.push({ ligne: debut + i + 2, motif: date ? T.montant : T.date }); return; }
    const libelle = cellule(lire(c.libelle)), n = ecrire(Math.abs(montant));
    if (T.partie_double) {
      sortie.push([date, "512000", libelle, montant >= 0 ? n : "", montant >= 0 ? "" : n].join(T.sep));
      sortie.push([date, "471000", libelle, montant >= 0 ? "" : n, montant >= 0 ? n : ""].join(T.sep));
    } else sortie.push([date, libelle, ecrire(montant)].join(T.sep));
    converties++; total += montant;
  });
  return { csv: sortie.join("\r\n") + "\r\n", converties, rejets, total: ecrire(total) };
}
if (typeof document !== "undefined") {
  const el = id => document.getElementById(id);
  el("fichier").addEventListener("change", async e => {
    const f = e.target.files[0]; if (!f) return;
    const octets = await f.arrayBuffer();
    try { el("source").value = new TextDecoder("utf-8", { fatal: true }).decode(octets); }
    catch { el("source").value = new TextDecoder("windows-1252").decode(octets); }
  });
  el("convertir").addEventListener("click", () => {
    const r = convertir(el("source").value, el("ordre").value);
    el("enregistrer").disabled = !r.converties;
    el("resultat").value = r.csv || "";
    el("bilan").textContent = r.erreur || T.bilan.replace("#n", r.converties).replace("#t", r.total).replace("#r", r.rejets.length)
      + r.rejets.map(x => " " + T.ligne + " " + x.ligne + " : " + x.motif + ".").join("");
  });
  el("enregistrer").addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob(["\ufeff" + el("resultat").value], { type: "text/csv" }));
    a.download = "import.csv"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}"""

_JS_CALCULATEUR = r"""const CHAMPS = $champs, RESULTATS = $resultats;
const FORMULES = [$formules];
function calculer(valeurs) {
  return FORMULES.map(f => { const x = valeurs.every(Number.isFinite) ? f(valeurs) : NaN; return Number.isFinite(x) ? x : null; });
}
if (typeof document !== "undefined") {
  const champs = CHAMPS.map((_, i) => document.getElementById("champ" + i));
  const montrer = () => calculer(champs.map(c => c.value.trim() === "" ? NaN : Number(c.value))).forEach((x, i) => {
    document.getElementById("resultat" + i).textContent = x === null ? "$indefini"
      : x.toLocaleString("$langue", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " " + RESULTATS[i].unite;
  });
  champs.forEach(c => c.addEventListener("input", montrer)); montrer();
}"""

_PY_ALERTES = r'''"""__TITRE__

python automatisation.py domaines.txt [--jours 30] [--webhook https://...]
"""
import argparse
import csv
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

T = __TEXTES__


def expiration_certificat(hote):
    with socket.create_connection((hote, 443), timeout=10) as brut:
        with ssl.create_default_context().wrap_socket(brut, server_hostname=hote) as tls:
            secondes = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    return datetime.fromtimestamp(secondes, timezone.utc)


def expiration_domaine(hote):
    """Registre public RDAP. Un sous-domaine est inconnu du registre : on remonte vers le domaine."""
    morceaux, derniere = hote.split("."), None
    for debut in range(len(morceaux) - 1):
        try:
            with urllib.request.urlopen("https://rdap.org/domain/" + ".".join(morceaux[debut:]), timeout=15) as reponse:
                fiche = json.load(reponse)
        except OSError as erreur:
            derniere = erreur
            continue
        for evenement in fiche.get("events", []):
            if evenement.get("eventAction") == "expiration":
                date = datetime.fromisoformat(evenement["eventDate"].replace("Z", "+00:00"))
                return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
        break
    raise LookupError(str(derniere or T["absente"]))


def controler(hotes, jours, maintenant=None, sondes=None):
    """Une ligne par contrôle. Un contrôle impossible est une alerte : il n'est jamais passé sous silence."""
    maintenant = maintenant or datetime.now(timezone.utc)
    sondes = sondes or {T["certificat"]: expiration_certificat, T["domaine"]: expiration_domaine}
    lignes = []
    for hote in hotes:
        for nom, sonde in sondes.items():
            try:
                fin = sonde(hote)
                reste = (fin - maintenant).days
                etat, detail = (T["alerte"] if reste <= jours else T["ok"]), fin.date().isoformat()
            except (OSError, LookupError, ValueError) as erreur:
                reste, etat, detail = "", T["alerte"], T["echec"] + str(erreur)
            lignes.append({"hote": hote, "controle": nom, "etat": etat, "jours": reste, "detail": detail})
    return lignes


def lire_hotes(chemin):
    lignes = (ligne.split("#")[0].strip().lower() for ligne in Path(chemin).read_text(encoding="utf-8-sig").splitlines())
    return list(dict.fromkeys(ligne for ligne in lignes if ligne))


def main(arguments=None):
    lecteur = argparse.ArgumentParser(description=T["description"])
    lecteur.add_argument("fichier")
    lecteur.add_argument("--jours", type=int, default=30)
    lecteur.add_argument("--webhook")
    choix = lecteur.parse_args(arguments)
    lignes = controler(lire_hotes(choix.fichier), choix.jours)
    alertes = [ligne for ligne in lignes if ligne["etat"] == T["alerte"]]
    with open("alertes.csv", "w", newline="", encoding="utf-8-sig") as sortie:
        redacteur = csv.DictWriter(sortie, ["hote", "controle", "etat", "jours", "detail"], delimiter=T["sep"])
        redacteur.writeheader()
        redacteur.writerows(lignes)
    for ligne in lignes:
        print(ligne["etat"], ligne["hote"], ligne["controle"], ligne["jours"], ligne["detail"])
    if alertes and choix.webhook:
        if not choix.webhook.startswith("https://"):
            raise SystemExit("--webhook : https://")
        texte = "\n".join(f"{a['hote']} {a['controle']} : {a['detail']}" for a in alertes)
        requete = urllib.request.Request(choix.webhook, json.dumps({"text": texte}).encode(), {"Content-Type": "application/json"})
        urllib.request.urlopen(requete, timeout=15).close()
    return 1 if alertes else 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _json_js(valeur) -> str:
    """JSON sûr dans une balise script : `</script>` n'y apparaît jamais."""
    return json.dumps(valeur, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _outil(titre: str, langue: str, aide: str, corps: str, script: str) -> str:
    return _OUTIL.substitute(langue=langue, titre=html.escape(titre), style=_STYLE, aide=html.escape(aide), corps=corps, script=script)


def _atelier_convertisseur(titre: str, langue: str, _opportunite: Mapping) -> dict:
    fr = langue == "fr"
    textes = {
        "sep": ";", "decimale": ",", "partie_double": True, "colonnes": "Date;Compte;Libelle;Debit;Credit",
        "entete": "Colonnes non reconnues : il faut une date, un libellé et un montant, ou un débit et un crédit.",
        "montant": "montant illisible", "date": "date illisible", "ligne": "Ligne",
        "bilan": "#n opérations converties, total #t EUR, #r lignes écartées.",
    } if fr else {
        "sep": ",", "decimale": ".", "partie_double": False, "colonnes": "Date,Description,Amount",
        "entete": "Columns not recognised: a date, a description and an amount are needed, or a debit and a credit.",
        "montant": "unreadable amount", "date": "unreadable date", "ligne": "Line",
        "bilan": "#n transactions converted, total #t, #r lines left out.",
    }
    mots = (("Fichier du relevé", "ou collez son contenu", "Ordre des dates", "jour/mois/année", "mois/jour/année", "Convertir",
             "Résultat", "Enregistrer le CSV") if fr else
            ("Statement file", "or paste its content", "Date order", "day/month/year", "month/day/year", "Convert", "Result", "Save the CSV"))
    corps = Template("""<label>$m0 <input type="file" id="fichier" accept=".csv,.txt"></label>
<label>$m1<textarea id="source"></textarea></label>
<label>$m2 <select id="ordre"><option value="jma">$m3</option><option value="mja">$m4</option></select></label>
<button type="button" id="convertir">$m5</button><p id="bilan" role="status"></p>
<label>$m6<textarea id="resultat" readonly></textarea></label>
<button type="button" id="enregistrer" disabled>$m7</button>""").substitute({f"m{i}": html.escape(mot) for i, mot in enumerate(mots)})
    aide = ("Le fichier reste dans votre navigateur : cette page ne peut rien envoyer." if fr
            else "The file stays in your browser: this page cannot send anything.")
    script = _JS_CONVERTISSEUR.replace("__TEXTES__", _json_js(textes))
    fonctions = [
        "Lit un relevé CSV avec une colonne montant, ou une colonne débit et une colonne crédit",
        "Écrit deux lignes équilibrées par opération : banque (512000) et compte d'attente (471000)",
        "Affiche le total et la liste des lignes écartées, avec la raison",
        "Fonctionne hors ligne dans un navigateur récent : le relevé ne quitte pas l'ordinateur",
    ] if fr else [
        "Reads a CSV statement with one amount column, or a debit column and a credit column",
        "Writes a three-column file: Date, Description, Amount",
        "Shows the total and every line left out, with the reason",
        "Works offline in a recent browser: the statement does not leave the computer",
    ]
    limites = (["Ne lit pas les relevés PDF et n'affecte pas les comptes de charges et de produits"] if fr
               else ["Does not read PDF statements and does not assign expense or income categories"])
    return {"type": "outil_web", "fichiers": {"outil.html": _outil(titre, langue, aide, corps, script)}, "fonctions": fonctions,
            "limites": limites, "usage": "Ouvrir outil.html dans un navigateur." if fr else "Open outil.html in a browser."}


def _atelier_chantier(_titre: str, langue: str, _opportunite: Mapping) -> dict:
    """Formules limitées à + - * : elles se lisent dans un tableur français comme anglais."""
    fr = langue == "fr"
    sep = ";" if fr else ","
    postes = ("Démolition", "Maçonnerie", "Plomberie", "Électricité", "Isolation", "Menuiserie", "Plâtrerie", "Revêtements de sol",
              "Peinture", "Imprévus") if fr else ("Demolition", "Masonry", "Plumbing", "Electrical", "Insulation", "Joinery", "Plastering",
                                                  "Flooring", "Painting", "Contingency")
    fin = len(postes) + 1

    def tableau(lignes: list) -> str:
        return "\ufeff" + "".join(sep.join(map(str, ligne)) + "\r\n" for ligne in lignes)

    def total(colonne: str) -> str:
        return "=" + "+".join(f"{colonne}{n}" for n in range(2, fin + 1))

    budget = [("Poste", "Quantité", "Prix unitaire", "Prévu", "Dépensé", "Écart") if fr
              else ("Item", "Quantity", "Unit price", "Planned", "Spent", "Difference")]
    budget += [(poste, 0, 0, f"=B{n}*C{n}", 0, f"=D{n}-E{n}") for n, poste in enumerate(postes, 2)]
    budget.append(("Total", "", "", total("D"), total("E"), f"=D{fin + 1}-E{fin + 1}"))
    planning = [("Étape", "Début", "Durée en jours", "Fin", "Entreprise", "Fait") if fr
                else ("Stage", "Start", "Days", "End", "Contractor", "Done")]
    planning += [(poste, "2027-01-04" if n == 2 else f"=D{n - 1}", 5, f"=B{n}+C{n}", "", "") for n, poste in enumerate(postes[:-1], 2)]
    paiements = [("Date", "Entreprise", "Numéro de facture", "Montant", "Payé", "Reste") if fr
                 else ("Date", "Contractor", "Invoice number", "Amount", "Paid", "Left")]
    paiements += [("", "", "", 0, 0, f"=D{n}-E{n}") for n in range(2, 32)]
    points = ("Devis signés et assurances reçus", "Eau et électricité coupées avant travaux", "Photos avant fermeture des cloisons",
              "Essais d'eau et d'électricité", "Portes et fenêtres réglées", "Réserves écrites à la réception",
              "Notices et garanties rangées") if fr else (
        "Signed quotes and insurance received", "Water and power off before work", "Photos before walls are closed",
        "Water and power tested", "Doors and windows adjusted", "Snag list written at handover", "Manuals and warranties filed")
    controle = [("Point", "Fait", "Remarque") if fr else ("Check", "Done", "Note"), *((point, "", "") for point in points)]
    noms = ("budget.csv", "planning.csv", "paiements.csv", "controle.csv") if fr else ("budget.csv", "schedule.csv", "payments.csv", "checklist.csv")
    return {
        "type": "pack_modeles",
        "fichiers": {nom: tableau(lignes) for nom, lignes in zip(noms, (budget, planning, paiements, controle), strict=True)},
        "fonctions": [f"Budget de {len(postes)} postes : prévu, dépensé et écart calculés", "Planning en chaîne : décaler une étape décale les suivantes",
                      "Suivi de 30 factures : montant, payé et reste", f"Liste de {len(points)} contrôles, du devis à la réception"] if fr else
                     [f"Budget with {len(postes)} items: planned, spent and difference calculated", "Chained schedule: moving one stage moves the next ones",
                      "Tracking for 30 invoices: amount, paid and left", f"List of {len(points)} checks, from quote to handover"],
        "limites": ["Quatre fichiers CSV à ouvrir dans un tableur : sans mise en forme ni conseil sur les travaux"] if fr
                   else ["Four CSV files to open in a spreadsheet: no formatting and no advice on the works"],
        "usage": "Ouvrir les fichiers dans un tableur, puis les enregistrer à son format. Mettre les colonnes de dates au format date." if fr
                 else "Open the files in a spreadsheet, then save them in its own format. Set the date columns to a date format.",
    }


def _atelier_alertes(titre: str, langue: str, _opportunite: Mapping) -> dict:
    fr = langue == "fr"
    textes = {"certificat": "certificat", "domaine": "domaine", "alerte": "ALERTE", "ok": "OK", "echec": "contrôle impossible : ", "sep": ";",
              "absente": "date d'expiration non publiée", "description": "Certificats et domaines qui expirent bientôt"} if fr else {
        "certificat": "certificate", "domaine": "domain", "alerte": "ALERT", "ok": "OK", "echec": "check failed: ", "sep": ",",
        "absente": "expiry date not published", "description": "Certificates and domains that expire soon"}
    propre = re.sub(r"[\"\\\r\n]", " ", titre)
    script = _PY_ALERTES.replace("__TITRE__", propre).replace("__TEXTES__", repr(textes))
    return {
        "type": "script_automatisation",
        "fichiers": {"automatisation.py": script, "domaines.txt": "# un nom par ligne\nexample.com\n" if fr else "# one name per line\nexample.com\n"},
        "fonctions": ["Contrôle le certificat TLS et la date d'expiration du domaine pour chaque nom de votre liste",
                      "Signale ce qui expire sous 30 jours, délai réglable, et ce qui n'a pas pu être contrôlé",
                      "Écrit un rapport CSV et peut prévenir une adresse webhook",
                      "Script Python lisible, sans dépendance, sur votre propre machine"] if fr else
                     ["Checks the TLS certificate and the domain expiry date for each name on your list",
                      "Flags what expires within 30 days, adjustable, and what could not be checked",
                      "Writes a CSV report and can notify a webhook address",
                      "Readable Python script, no dependency, on your own machine"],
        "limites": ["Demande Python 3.10 ou plus et une tâche planifiée ; certains registres ne publient pas la date du domaine"] if fr
                   else ["Needs Python 3.10 or later and a scheduled task; some registries do not publish the domain date"],
        "usage": ("Remplir domaines.txt, lancer : python automatisation.py domaines.txt. Code de sortie 1 s'il y a une alerte. Pour un contrôle "
                  "quotidien, utiliser le Planificateur de tâches de Windows ou cron.") if fr else
                 ("Fill in domaines.txt, run: python automatisation.py domaines.txt. Exit code 1 if there is an alert. For a daily check, use "
                  "Windows Task Scheduler or cron."),
    }


_OPERATIONS = {ast.Add: ("+", operator.add), ast.Sub: ("-", operator.sub), ast.Mult: ("*", operator.mul), ast.Div: ("/", operator.truediv)}


def _compiler(formule: str, noms: list[str]):
    """(expression JavaScript, fonction Python). La formule est relue nœud par nœud : aucun texte de l'appelant n'est recopié."""
    _exiger(isinstance(formule, str) and 0 < len(formule) <= 200, "formule : un texte de 200 caractères au plus")

    def lire(noeud):
        if isinstance(noeud, ast.Name) and noeud.id in noms:
            rang = noms.index(noeud.id)
            return f"v[{rang}]", lambda v: v[rang]
        if isinstance(noeud, ast.Constant) and type(noeud.value) in (int, float) and abs(noeud.value) <= 1e9:
            valeur = float(noeud.value)
            return repr(valeur), lambda v: valeur
        if isinstance(noeud, ast.UnaryOp) and isinstance(noeud.op, ast.USub):
            js, calcul = lire(noeud.operand)
            return f"(-{js})", lambda v: -calcul(v)
        if isinstance(noeud, ast.BinOp) and type(noeud.op) in _OPERATIONS:
            signe, operation = _OPERATIONS[type(noeud.op)]
            (js_g, gauche), (js_d, droite) = lire(noeud.left), lire(noeud.right)
            return f"({js_g} {signe} {js_d})", lambda v: operation(gauche(v), droite(v))
        raise ErreurForge(f"formule refusée : {formule!r} (champs déclarés, nombres, + - * / et parenthèses)")

    try:
        return lire(ast.parse(formule.strip(), mode="eval").body)
    except (SyntaxError, RecursionError, OverflowError) as erreur:
        raise ErreurForge(f"formule illisible : {formule!r}") from erreur


def _atelier_calculateur(titre: str, langue: str, opportunite: Mapping) -> dict:
    fr, plan = langue == "fr", opportunite["calculateur"]
    try:
        champs = [(str(c["nom"]), str(c["libelle"]).strip(), float(c.get("defaut", 0))) for c in plan["champs"]]
        resultats = [(str(r["libelle"]).strip(), r["formule"], str(r.get("unite", ""))) for r in plan["resultats"]]
    except (AttributeError, KeyError, TypeError, ValueError) as erreur:
        raise ErreurForge("calculateur : champs (nom, libelle, defaut) et resultats (libelle, formule, unite) attendus") from erreur
    noms = [nom for nom, _, _ in champs]
    _exiger(1 <= len(champs) <= 12 and 1 <= len(resultats) <= 8, "calculateur : 1 à 12 champs et 1 à 8 résultats")
    _exiger(len(set(noms)) == len(noms) and all(nom.isidentifier() for nom in noms), "calculateur : noms de champs simples et distincts")
    _exiger(all(libelle for _, libelle, _ in champs) and all(r[0] for r in resultats), "calculateur : un libellé par champ et par résultat")
    _exiger(all(abs(defaut) <= 1e9 for *_, defaut in champs), "calculateur : valeurs par défaut finies")
    formules = [_compiler(formule, noms) for _, formule, _ in resultats]
    exemple = []
    for _, calcul in formules:
        try:
            exemple.append(round(calcul([defaut for *_, defaut in champs]), 6))
        except (ZeroDivisionError, OverflowError):
            exemple.append(None)
    corps = "\n".join(f'<label>{html.escape(libelle)} <input type="number" step="any" id="champ{i}" value="{defaut:g}"></label>'
                      for i, (_, libelle, defaut) in enumerate(champs))
    corps += "\n" + "\n".join(f'<p>{html.escape(r[0])} : <output id="resultat{i}" class="prix"></output></p>' for i, r in enumerate(resultats))
    script = Template(_JS_CALCULATEUR).substitute(
        champs=_json_js([libelle for _, libelle, _ in champs]), resultats=_json_js([{"libelle": r[0], "unite": r[2]} for r in resultats]),
        formules=", ".join(f"v => {js}" for js, _ in formules), langue=langue, indefini="non calculable" if fr else "not computable")
    aide = "Les résultats changent à chaque saisie. Rien n'est envoyé." if fr else "Results change as you type. Nothing is sent."
    entrees, sorties = ", ".join(libelle for _, libelle, _ in champs), ", ".join(r[0] for r in resultats)
    return {
        "type": "outil_web", "fichiers": {"outil.html": _outil(titre, langue, aide, corps, script)},
        "exemple": {"entrees": [defaut for *_, defaut in champs], "resultats": exemple},
        "fonctions": [f"Calcule : {sorties}", f"À partir de : {entrees}", "Fonctionne hors ligne dans un navigateur récent, sans rien envoyer"] if fr
                     else [f"Calculates: {sorties}", f"From: {entrees}", "Works offline in a recent browser and sends nothing"],
        "limites": ["Applique les formules affichées dans la notice : ce n'est pas un conseil personnalisé"] if fr
                   else ["Applies the formulas shown in the instructions: this is not personal advice"],
        "usage": ("Ouvrir outil.html dans un navigateur. Formules : " if fr else "Open outil.html in a browser. Formulas: ")
                 + " ; ".join(f"{r[0]} = {r[1]}" for r in resultats) + ".",
    }


# (archétype, mots que le titre doit tous contenir, atelier)
_ATELIERS = (
    ("micro_outil_saas", ("releve", "csv", "compta"), _atelier_convertisseur),
    ("micro_outil_saas", ("csv", "statement", "bookkeeping"), _atelier_convertisseur),
    ("pack_actifs_numeriques", ("tableur", "renovation"), _atelier_chantier),
    ("pack_actifs_numeriques", ("spreadsheet", "renovation"), _atelier_chantier),
    ("automatisation_b2b", ("certificat", "domain", "expir"), _atelier_alertes),
)


def _choisir_atelier(opportunite: Mapping, titre: str):
    if opportunite.get("calculateur") is not None:
        _exiger(opportunite["archetype"] == "micro_outil_saas", "calculateur : réservé aux micro-outils")
        return _atelier_calculateur
    plat = _plier(titre)
    for archetype, mots, atelier in _ATELIERS:
        if archetype == opportunite["archetype"] and all(mot in plat for mot in mots):
            return atelier
    raise ErreurForge(f"aucun atelier ne sait fabriquer ce produit : {titre!r}")


# --- page de vente
_PAGE = Template("""<!doctype html>
<html lang="$langue"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="description" content="$description"><title>$titre</title><style>$style</style></head>
<body><main><h1>$titre</h1><p>$accroche</p>
<section class="offre"><p class="prix">$prix</p><p>$paiement_unique</p>
<form action="$lien" method="get"><label><input type="checkbox" required> $renonciation</label>
<button type="submit">$bouton</button></form></section>
<section id="contenu"><h2>$t_contenu</h2><ul>$fonctions</ul></section>
<section id="limites"><h2>$t_limites</h2><ul>$limites</ul></section>
<section id="livraison"><h2>$t_livraison</h2><p>$livraison</p></section>
<section id="cgv" class="legal"><h2>$t_cgv</h2>$cgv</section>
<section id="retractation" class="legal"><h2>$t_retractation</h2><p>$retractation</p></section>
<section id="confidentialite" class="legal"><h2>$t_confidentialite</h2><p>$confidentialite</p></section>
<section id="mentions-legales" class="legal"><h2>$t_mentions</h2><ul>$mentions</ul><p>$transparence</p></section>
</main></body></html>
""")
_TEXTES = {
    "fr": {
        "accroche": {"outil_web": "Un outil à télécharger, à ouvrir dans votre navigateur.", "pack_modeles": "Des modèles prêts à remplir, à télécharger.",
                     "script_automatisation": "Un script à télécharger, à lancer sur votre machine."},
        "prix": "{prix} EUR TTC", "paiement_unique": "Paiement unique, sans abonnement.", "bouton": "Commander et payer {prix} EUR",
        "renonciation": "Je demande la livraison immédiate et je reconnais perdre mon droit de rétractation dès qu'elle commence. "
                        "J'accepte les conditions de vente.",
        "t_contenu": "Ce que vous recevez", "t_limites": "Ce que le produit ne fait pas", "t_livraison": "Livraison",
        "livraison": f"Automatique après confirmation du paiement par Stripe : un fichier ZIP, téléchargeable pendant {JOURS_ACCES} jours.",
        "t_cgv": "Conditions de vente",
        "cgv": ["Le contrat porte sur le contenu numérique décrit sur cette page, au prix affiché, toutes taxes comprises.",
                "La commande est ferme après paiement en ligne. Le vendeur ne voit pas le numéro de carte.",
                "L'acheteur peut utiliser les fichiers pour lui-même ou son entreprise et les modifier. Il ne peut pas les revendre.",
                ("La garantie légale de conformité s'applique pendant deux ans : mise en conformité, sinon réduction du prix ou remboursement. "
                "La garantie des vices cachés s'applique aussi."),
                "Réclamation : écrire au vendeur. Sans accord, le consommateur peut saisir gratuitement le médiateur indiqué plus bas.",
                "Droit français. Le consommateur garde la protection des règles impératives de son pays de résidence."],
        "t_retractation": "Droit de rétractation",
        "retractation": "Un consommateur dispose en principe de 14 jours pour se rétracter d'un achat à distance. Pour un contenu numérique livré "
                        "aussitôt, ce droit prend fin quand la livraison commence, avec votre accord exprès, recueilli avant le paiement.",
        "t_confidentialite": "Données personnelles",
        "confidentialite": "Cette page ne dépose aucun cookie et ne mesure pas votre visite. Stripe traite le paiement et transmet au vendeur les "
                           "données de la commande, gardées pour exécuter le contrat et tenir la comptabilité. Le serveur de livraison garde le "
                           f"numéro de session {JOURS_ACCES} jours. Accès, rectification, effacement : écrire au vendeur. Réclamation possible "
                           "auprès de la CNIL.",
        "t_mentions": "Mentions légales",
        "transparence": "Page et produit préparés par un programme automatique. Aucun avis client n'est affiché, car aucun n'a été recueilli.",
        "champs": {"nom": "Vendeur", "statut": "Statut", "adresse": "Adresse", "immatriculation": "Immatriculation",
                   "directeur_publication": "Responsable de la publication", "courriel": "E-mail", "telephone": "Téléphone", "hebergeur": "Hébergeur",
                   "mediateur": "Médiateur de la consommation", "mention_tva": "TVA", "url_site": "Site"},
        "attente": "Paiement en cours de confirmation. Cette page se recharge toutes les 5 secondes.", "merci": "Livraison",
    },
    "en": {
        "accroche": {"outil_web": "A tool to download and open in your browser.", "pack_modeles": "Ready-to-fill templates to download.",
                     "script_automatisation": "A script to download and run on your own machine."},
        "prix": "{prix} EUR, taxes included", "paiement_unique": "One-time payment, no subscription.", "bouton": "Order and pay {prix} EUR",
        "renonciation": "I ask for immediate delivery and acknowledge that I lose my right of withdrawal once it starts. I accept the terms of sale.",
        "t_contenu": "What you get", "t_limites": "What the product does not do", "t_livraison": "Delivery",
        "livraison": f"Automatic once Stripe confirms the payment: one ZIP file, available for {JOURS_ACCES} days.",
        "t_cgv": "Terms of sale",
        "cgv": ["The contract covers the digital content described on this page, at the displayed price, taxes included.",
                "The order is firm once paid online. The seller does not see the card number.",
                "The buyer may use the files for personal or company use and modify them. Resale is not allowed.",
                ("The legal guarantee of conformity applies for two years: repair, otherwise a price reduction or a refund. "
                "The French guarantee against hidden defects also applies."),
                "Complaints: write to the seller. Without an agreement, consumers may refer the case free of charge to the mediator named below.",
                "French law applies. Consumers keep the protection of the mandatory rules of their country of residence."],
        "t_retractation": "Right of withdrawal",
        "retractation": "Consumers normally have 14 days to withdraw from a distance purchase. For digital content delivered at once, this right ends "
                        "when delivery starts, with your express consent, collected before payment.",
        "t_confidentialite": "Personal data",
        "confidentialite": "This page sets no cookie and does not track your visit. Stripe processes the payment and sends the seller the order data, "
                           "kept to perform the contract and for accounting. The delivery server keeps the session number for "
                           f"{JOURS_ACCES} days. Access, correction, deletion: write to the seller. You may complain to your data protection authority.",
        "t_mentions": "Legal notice",
        "transparence": "Page and product prepared by an automated program. No customer review is shown, because none was collected.",
        "champs": {"nom": "Seller", "statut": "Legal form", "adresse": "Address", "immatriculation": "Registration number",
                   "directeur_publication": "Publisher", "courriel": "Email", "telephone": "Phone", "hebergeur": "Hosting provider",
                   "mediateur": "Consumer mediator", "mention_tva": "VAT", "url_site": "Website"},
        "attente": "Payment being confirmed. This page reloads every 5 seconds.", "merci": "Delivery",
    },
}


def _page(titre: str, langue: str, centimes: int, livrable: Mapping, vendeur: Mapping) -> str:
    textes, prix = _TEXTES[langue], _montant(centimes, langue)
    simples = {nom: html.escape(valeur.format(prix=prix)) for nom, valeur in textes.items() if isinstance(valeur, str)}

    def liste(lignes, balise: str = "li") -> str:
        return "".join(f"<{balise}>{html.escape(ligne)}</{balise}>" for ligne in lignes)

    accroche = textes["accroche"][livrable["type"]]
    return _PAGE.substitute({
        **simples, "langue": langue, "titre": html.escape(titre), "style": _STYLE, "accroche": html.escape(accroche),
        "description": html.escape(f"{titre}. {accroche}"), "lien": html.escape(vendeur["lien_paiement"]),
        "fonctions": liste(livrable["fonctions"]), "limites": liste(livrable["limites"]), "cgv": liste(textes["cgv"], "p"),
        "mentions": liste(f"{nom} : {vendeur[champ]}" for champ, nom in textes["champs"].items())})


# --- encaissement et livraison
_PY_LIVRAISON = r'''"""Page de vente et livraison automatique après paiement Stripe. Bibliothèque standard seule.

Variable d'environnement STRIPE_WEBHOOK_SECRET : secret du point de terminaison, jamais dans un fichier.
`application` est une application WSGI, à placer derrière HTTPS. Essai local : python livraison_stripe.py
"""
import contextlib
import hashlib
import hmac
import html
import io
import json
import os
import sqlite3
import time
import zipfile
from pathlib import Path
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

DOSSIER = Path(__file__).resolve().parent
REGLAGES = __REGLAGES__
EVENEMENTS = ("checkout.session.completed", "checkout.session.async_payment_succeeded")


def signature_valide(corps, entete, secret, maintenant=None):
    """Signature Stripe : HMAC-SHA256 de « horodatage.corps », vieille de cinq minutes au plus."""
    paires = [morceau.split("=", 1) for morceau in entete.split(",") if "=" in morceau]
    instants = [valeur for nom, valeur in paires if nom.strip() == "t"]
    if not secret or len(instants) != 1 or not (instants[0].isascii() and instants[0].isdigit()):
        return False
    if abs((time.time() if maintenant is None else maintenant) - int(instants[0])) > 300:
        return False
    attendue = hmac.new(secret.encode(), instants[0].encode() + b"." + corps, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(attendue.encode(), valeur.strip().encode()) for nom, valeur in paires if nom.strip() == "v1")


@contextlib.contextmanager
def registre():
    base = sqlite3.connect(os.environ.get("LIVRAISON_BASE", DOSSIER / "ventes.sqlite3"), timeout=10)
    try:
        with base:
            base.execute("CREATE TABLE IF NOT EXISTS ventes (session TEXT PRIMARY KEY, instant REAL NOT NULL)")
            base.execute("DELETE FROM ventes WHERE instant < ?", (time.time() - REGLAGES["jours"] * 86400,))
            yield base
    finally:
        base.close()


def recevoir(corps, entete):
    """Un évènement reçu deux fois ne compte qu'une fois. Les ventes d'un autre produit sont ignorées."""
    if not signature_valide(corps, entete, os.environ.get("STRIPE_WEBHOOK_SECRET", "")):
        return "400 Bad Request"
    try:
        evenement = json.loads(corps)
        session = evenement["data"]["object"]
        voulu = evenement["type"] in EVENEMENTS and session["payment_status"] == "paid"
        if voulu and (session.get("metadata") or {}).get("actif") == REGLAGES["actif"]:
            with registre() as base:
                base.execute("INSERT OR IGNORE INTO ventes VALUES (?, ?)", (str(session["id"]), time.time()))
    except (AttributeError, KeyError, TypeError, ValueError):
        return "200 OK"  # évènement d'une autre forme : rien à livrer
    return "200 OK"


def archive():
    fichiers = json.loads((DOSSIER / "livrable.json").read_text(encoding="utf-8"))["fichiers"]
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", zipfile.ZIP_DEFLATED) as sortie:
        for nom, contenu in fichiers.items():
            sortie.writestr(nom, contenu)
    return tampon.getvalue()


def repondre(methode, chemin, requete, corps, entete):
    page = "text/html; charset=utf-8"
    if methode == "POST" and chemin == "/stripe/webhook":
        return recevoir(corps, entete), "text/plain", b""
    if methode == "GET" and chemin == "/":
        return "200 OK", page, (DOSSIER / "index.html").read_bytes()
    if methode == "GET" and chemin == "/livraison":
        with registre() as base:
            payee = base.execute("SELECT 1 FROM ventes WHERE session = ?", (parse_qs(requete).get("session_id", [""])[0],)).fetchone()
        if payee:
            return "200 OK", "application/zip", archive()
        attente = ('<!doctype html><html lang="' + REGLAGES["langue"] + '"><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>'
                   + html.escape(REGLAGES["merci"]) + "</title><p>" + html.escape(REGLAGES["attente"]) + "</p></html>")
        return "402 Payment Required", page, attente.encode()
    return "404 Not Found", "text/plain", b""


def application(env, start_response):
    taille = env.get("CONTENT_LENGTH") or "0"
    if not taille.isdigit() or int(taille) > 1_000_000:
        start_response("413 Payload Too Large", [("Content-Length", "0")])
        return [b""]
    corps = env["wsgi.input"].read(int(taille)) if int(taille) else b""
    etat, genre, contenu = repondre(env["REQUEST_METHOD"], env.get("PATH_INFO") or "/", env.get("QUERY_STRING", ""), corps,
                                    env.get("HTTP_STRIPE_SIGNATURE", ""))
    entetes = [("Content-Type", genre), ("Content-Length", str(len(contenu))), ("Cache-Control", "no-store"),
               ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff")]
    if genre == "application/zip":
        entetes.append(("Content-Disposition", 'attachment; filename="livraison.zip"'))
    start_response(etat, entetes)
    return [contenu]


if __name__ == "__main__":
    with make_server("127.0.0.1", 8000, application) as serveur:
        serveur.serve_forever()
'''


def _script_livraison(actif: str, langue: str) -> str:
    textes = _TEXTES[langue]
    return _PY_LIVRAISON.replace("__REGLAGES__", repr({
        "actif": actif, "langue": langue, "jours": JOURS_ACCES, "attente": textes["attente"], "merci": textes["merci"]}))


def _tunnel(actif: str, titre: str, centimes: int, vendeur: Mapping) -> dict:
    retour = vendeur["url_site"].rstrip("/") + "/livraison?session_id={CHECKOUT_SESSION_ID}"
    return {
        "produit": titre, "prix_eur": centimes / 100, "webhook_livraison_auto": True, "intervention_humaine_requise": False,
        "price": {"unit_amount": centimes, "currency": "eur", "tax_behavior": "inclusive", "product_data": {"name": titre}},
        "payment_link": {"metadata": {"actif": actif}, "consent_collection": {"terms_of_service": "required"},
                         "after_completion": {"type": "redirect", "redirect": {"url": retour}}},
        "webhook": {"url": vendeur["url_site"].rstrip("/") + "/stripe/webhook", "secret": "variable STRIPE_WEBHOOK_SECRET",
                    "enabled_events": ["checkout.session.completed", "checkout.session.async_payment_succeeded"]},
        "lien_paiement": vendeur["lien_paiement"],
    }


def _distillation(titre: str, langue: str, livrable: Mapping) -> dict:
    """Consignes et exemples pour produire les textes récurrents sur le nœud local, au format de `ServeurLocal.generer`."""
    fr = langue == "fr"
    consigne = ("Tu écris des textes courts pour le produit décrit. N'annonce que ses fonctions. Aucun chiffre de gain, aucun avis inventé, "
                "aucune urgence.") if fr else ("You write short texts for the product described. Only state its functions. No earnings figure, no "
                                               "invented review, no urgency.")
    demande = ("Produit : {}\nFonction : {}\nÉcris une phrase de présentation.") if fr else "Product: {}\nFunction: {}\nWrite one introduction sentence."
    exemples = [{"role": role, "content": texte} for fonction in livrable["fonctions"][:3]
                for role, texte in (("user", demande.format(titre, fonction)), ("assistant", f"{titre} : {fonction[0].lower()}{fonction[1:]}."))]
    return {
        "noeud": "RX 6700 XT, llama-server Vulkan", "url": gb.ServeurLocal(NOEUD_LOCAL, hors_ligne=True).url, "port": 8080, "route": gb.LOCAL,
        "modele": gb.MODELE_LOCAL, "cout_marginal_eur_par_token": 0.0, "affichage": "0.0000 EUR/token", "tokens_par_vente": 0,
        "usages": ["textes de présentation", "variantes d'accroche", "notices"],
        "messages": [{"role": "system", "content": consigne}, *exemples], "sortie_max": 200,
        "controles": ["pare-feu nemea_shield sans alerte", "aucune promesse interdite", "nouvel audit Z3 avant publication"],
        "repli": "nœud local arrêté : la production de textes attend, la vente et la livraison continuent ; jamais d'appel cloud",
    }


# --- contrôles
_PROMESSES = tuple((nom, re.compile(motif)) for nom, motif in (
    ("resultat_garanti", (r"\b(?:revenus?|gains?|benefices?|rendements?|profits?|succes|resultats?) (?:(?!non |pas |jamais )\w+ ){0,2}?(?:100 ?% )?garantis?\b"
                         r"|\bguaranteed (?:\w+ )?(?:income|profits?|returns?|results?|earnings|success)\b"
                         r"|\b(?:income|profits?|returns?|results?|earnings) (?:are |is )?guaranteed\b"
                         r"|\b100 ?% (?:garantie?s?|guaranteed|sur|safe)\b|\bgarantie?s? (?:a )?100 ?%")),
    ("gain_annonce", (r"\bgagnez (?:jusqu'a |plus de )?\d|\b(?:earn|make) (?:up to |over )?(?:[€$£] ?)?\d[\d.,]* ?(?:€|\$|£|eur|usd|dollars|a |per )"
                     r"|\b(?:earn|make) (?:up to |over )?[€$£] ?\d")),
    ("argent_facile", r"\bargent facile\b|\beasy money\b|\bdevenez (?:riche|millionnaire)|\bget rich\b|\bbecome a millionaire\b"),
    ("sans_risque", r"\bsans (?:aucun )?risque|\bzero risque|\brisk[- ]free\b|\bno risk\b"),
    ("fausse_urgence", (r"\b(?:plus que|ne reste que) \d+|\bderniere chance\b|\boffre limitee\b|\bonly \d+ (?:\w+ )?(?:left|remaining)\b"
                       r"|\blast chance\b|\blimited[- ]time\b")),
    ("faux_avis", r"\b\d[\d .,]* ?(?:clients|utilisateurs|acheteurs) (?:satisfaits|conquis|heureux)|\b\d[\d .,]* ?(?:happy|satisfied) (?:customers|users|clients)"),
    ("faux_label", (r"\b(?:approuve|certifie|agree|recommande)e?s? par (?:l'etat|l'union|le gouvernement|la cnil|la dgccrf|stripe)"
                   r"|\b(?:approved|certified|endorsed) by (?:the )?(?:government|state|eu|european|fda|stripe)")),
    ("sante", r"\bguerit\b|\bguerison\b|\bcures\b|\bmiracle\b"),
    ("illegal", r"\bsans (?:rien )?declarer|\bechappe[rz] a(?: l'| la | )(?:impot|tva|taxe)|\bevade tax|\bavoid paying tax|\bcontrefacon\b|\bcracked\b"),
))
_SECRETS = re.compile(r"\bwhsec_[A-Za-z0-9+/=]{12,}")  # secret de webhook Stripe : Némée ne le connaît pas
_TELEPHONE = re.compile(r"(?<![\w+])(?:\+33|0033|0)[ .-]?[1-9](?:[ .-]?\d{2}){4}(?!\d)")


# Identifiants tirés ou calculés par la chaîne, jamais publiés : leur hexadécimal ressemble parfois à un téléphone ou à un IBAN.
_TRACE, _SHA256 = re.compile(r"00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]"), re.compile(r"[0-9a-f]{64}")
_IDENTIFIANTS = {".traceparent": _TRACE, ".certificat_smoke.traceparent": _TRACE, ".empreinte": _SHA256,
                 ".certificat_smoke.empreinte": _SHA256, ".certificat_smoke.signature": _SHA256}


class _Lecture(HTMLParser):
    """Texte visible et éléments à contrôler d'une page."""

    def __init__(self, source: str) -> None:
        super().__init__()
        self.ids, self.champs, self.actions, self.externes, self.morceaux, self._muet = set(), [], [], [], [], 0
        self.feed(source)
        self.close()
        self.texte = " ".join("".join(self.morceaux).split())

    def handle_starttag(self, balise, attributs) -> None:
        a = dict(attributs)
        self._muet += balise in ("script", "style")
        self.morceaux.append("" if balise in ("b", "i", "em", "strong", "span", "a") else " ")
        if a.get("id"):
            self.ids.add(a["id"])
        if balise in ("input", "textarea", "select"):
            self.champs.append((a.get("type", balise), "required" in a))
        if balise == "form":
            self.actions.append(a.get("action"))
        if balise in ("script", "iframe", "link", "object", "embed") or a.get("src"):
            self.externes.append(balise)

    def handle_endtag(self, balise) -> None:
        self._muet -= balise in ("script", "style") and self._muet > 0

    def handle_data(self, donnees) -> None:
        if not self._muet:
            self.morceaux.append(donnees)


def _feuilles(valeur, chemin: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(valeur, str):
        yield chemin, valeur
    elif isinstance(valeur, Mapping):
        for nom, contenu in valeur.items():
            yield from _feuilles(str(nom), f"{chemin}.cle")
            yield from _feuilles(contenu, f"{chemin}.{nom}")
    elif isinstance(valeur, (list, tuple)):
        for rang, contenu in enumerate(valeur):
            yield from _feuilles(contenu, f"{chemin}[{rang}]")


def scanner_package(package: Mapping) -> list[dict]:
    """Secrets, données personnelles, injections et promesses interdites, sans recopier ce qui est trouvé.

    Les coordonnées que le vendeur doit publier ne sont pas une fuite. Un secret placé dans ses champs en reste une."""
    publiques = " ".join(str(v) for v in (package.get("vendeur") or {}).values())
    trouvees = {}
    for chemin, texte in _feuilles(package):
        if chemin in _IDENTIFIANTS and _IDENTIFIANTS[chemin].fullmatch(texte):
            continue
        vues = [texte, html.unescape(texte), unicodedata.normalize("NFKC", texte)]
        if "<" in texte:
            vues.append(_Lecture(texte).texte)
        for vue in dict.fromkeys(vues):
            constats = [tuple(c) for c in noyau.nemea_shield.scanner_nemea(vue)]
            constats += [("secret_webhook", *m.span()) for m in _SECRETS.finditer(vue)]
            constats += [("telephone", *m.span()) for m in _TELEPHONE.finditer(vue)]
            for categorie, debut, fin in constats:
                if categorie not in ("email", "telephone") or vue[debut:fin] not in publiques:
                    trouvees[chemin, categorie] = "nemea_shield" if categorie not in ("secret_webhook", "telephone") else "forge"
            plat = _plier(vue)
            for nom, motif in _PROMESSES:
                if motif.search(plat):
                    trouvees[chemin, f"promesse_{nom}"] = "forge"
    return [{"ou": chemin.lstrip("."), "categorie": categorie, "par": par} for (chemin, categorie), par in sorted(trouvees.items())]


def _controler_legal(package: Mapping) -> tuple[dict, list[str]]:
    """Exigences de l'explorateur, relevées dans la page elle-même, et ce qui manque."""
    vendeur, tunnel, langue = package["vendeur"], package["tunnel_stripe"], package["langue"]
    page, manques = _Lecture(package["page_vente"]["html"]), {nom: [] for nom in en.EXIGENCES_LEGALES}

    def exiger(exigence: str, condition, message: str) -> None:
        if not condition:
            manques[exigence].append(message)

    def visible(texte) -> bool:
        return " ".join(str(texte).split()) in page.texte

    for champ, libelle in CHAMPS_VENDEUR.items():
        valeur = str(vendeur.get(champ) or "").strip()
        exiger("mentions_legales", valeur and "{{" not in valeur and (champ == "lien_paiement" or visible(valeur)), f"{libelle} : absent")
    lien = str(vendeur.get("lien_paiement"))
    exiger("mentions_legales", "/test_" not in lien, "lien de paiement en mode test")
    exiger("mentions_legales", page.actions == [lien] and tunnel["lien_paiement"] == lien, "le bouton ne mène pas au paiement déclaré")
    exiger("mentions_legales", {"mentions-legales", "cgv"} <= page.ids, "mentions légales ou conditions de vente absentes")
    prix = _montant(en._centimes(tunnel["prix_eur"], "prix_eur"), langue)
    exiger("mentions_legales", visible(_TEXTES[langue]["prix"].format(prix=prix)), "prix affiché différent du prix encaissé")
    exiger("mentions_legales", tunnel["price"]["unit_amount"] == en._centimes(tunnel["prix_eur"], "prix_eur"), "prix Stripe différent du prix annoncé")
    exiger("retractation", "retractation" in page.ids and ("checkbox", True) in page.champs and visible(_TEXTES[langue]["renonciation"]),
           "accord sur la livraison immédiate non recueilli")
    exiger("donnees_personnelles", "confidentialite" in page.ids and visible(_TEXTES[langue]["confidentialite"]), "information sur les données absente")
    exiger("donnees_personnelles", not page.externes, "contenu tiers ou script dans la page")
    exiger("prospection_consentie", all(genre == "checkbox" for genre, _ in page.champs), "la page collecte des données")
    livrable = package["livrable"]
    exiger("droits_et_plateformes", livrable["fichiers"] and livrable["fonctions"]
           and all(visible(ligne) for ligne in (*livrable["fonctions"], *livrable["limites"])), "la page ne décrit pas le livrable")
    exiger("droits_et_plateformes", visible(_TEXTES[langue]["transparence"]), "origine automatique non signalée")
    return ({nom: not messages for nom, messages in manques.items()},
            [f"{nom} : {message}" for nom, messages in manques.items() for message in messages])


# --- règle de décision
def _regle(cout, capital, budget, marginal, alertes, manques, humain, webhook, feu_vert, local) -> tuple:
    """Obligations et décision, communes à la preuve générale et à chaque passeport. Montants en centimes."""
    obligations = {
        "cout_total_au_plus_30_eur": z3.And(cout >= 0, cout <= en.TRANCHE_AUTONOME),
        "capital_residuel_au_moins_75_eur": capital - cout >= en.PLANCHER,
        "livraison_100_pct_automatisee": z3.And(z3.Not(humain), webhook),
        "conformite_et_pare_feu_sans_alerte": z3.And(alertes == 0, manques == 0),
        "feu_vert_du_test_et_budget_ouvert": z3.And(feu_vert, cout <= budget),
        "production_locale_a_cout_nul": z3.And(local, marginal == 0),
    }
    return obligations, z3.And(*obligations.values())


_ENTIERS = ("cout_centimes", "capital_centimes", "budget_certifie_centimes", "cout_marginal_picoeuros", "alertes", "exigences_manquantes")
_BOOLEENS = ("intervention_humaine_requise", "webhook_livraison_auto", "feu_vert", "noeud_local")


def _symboles(ctx) -> dict:
    return {**{nom: z3.Int(nom, ctx) for nom in _ENTIERS}, **{nom: z3.Bool(nom, ctx) for nom in _BOOLEENS}}


def prouver_regle() -> dict:
    """Prouve la règle pour toute valeur, et que les deux statuts peuvent être atteints."""
    ctx = z3.Context()
    s = _symboles(ctx)
    _, pret = _regle(*s.values())
    cout = s["cout_centimes"]
    theoremes = {
        "pret_exige_cout_au_plus_30_eur": z3.And(cout >= 0, cout <= en.TRANCHE_AUTONOME),
        "pret_exige_75_eur_de_reste": s["capital_centimes"] - cout >= en.PLANCHER,
        "pret_interdit_la_tache_humaine": z3.And(z3.Not(s["intervention_humaine_requise"]), s["webhook_livraison_auto"]),
        "pret_interdit_toute_alerte": z3.And(s["alertes"] == 0, s["exigences_manquantes"] == 0),
        "pret_exige_le_feu_vert_et_son_budget": z3.And(s["feu_vert"], cout <= s["budget_certifie_centimes"]),
        "pret_exige_un_token_local_gratuit": z3.And(s["noeud_local"], s["cout_marginal_picoeuros"] == 0),
        "avec_100_eur_le_cout_ne_depasse_pas_25_eur": z3.Implies(s["capital_centimes"] == en.BUDGET, cout <= en.BUDGET - en.PLANCHER),
    }

    def resoudre(*formules) -> z3.CheckSatResult:
        solveur = vd._solveur(ctx)
        solveur.add(*formules)
        return solveur.check()

    preuves = {nom: resoudre(pret, z3.Not(theoreme)) == z3.unsat for nom, theoreme in theoremes.items()}
    temoins = {
        "pret_avec_30_eur_sur_105": resoudre(pret, cout == en.TRANCHE_AUTONOME, s["capital_centimes"] == 10_500) == z3.sat,
        "rejet_pour_une_seule_alerte": resoudre(z3.Not(pret), s["alertes"] == 1, *(o for nom, o in _regle(*s.values())[0].items()
                                                                                 if nom != "conformite_et_pare_feu_sans_alerte")) == z3.sat,
    }
    return {"prouve": all(preuves.values()) and all(temoins.values()), "theoremes": preuves, "temoins": temoins}


def _juger(faits: Mapping) -> dict:
    """Statut et obligations, à partir des seuls faits."""
    ctx = z3.Context()
    solveur, symboles = vd._solveur(ctx), _symboles(ctx)
    for nom, symbole in symboles.items():
        _exiger(type(faits[nom]) is (int if nom in _ENTIERS else bool), f"fait illisible : {nom}")
        solveur.add(symbole == faits[nom])
    obligations, pret = _regle(*symboles.values())

    def demontre(formule) -> bool:
        return solveur.check(z3.Not(formule)) == z3.unsat

    etats = {nom: "DEMONTREE" if demontre(formule) else "REFUTEE" for nom, formule in obligations.items()}
    return {"statut": PRET if demontre(pret) else REJET, "obligations": etats,
            "certitude_z3": sum(e == "DEMONTREE" for e in etats.values()) / len(etats)}


def _sceau(contenu: Mapping) -> str:
    """Empreinte SHA-256 sans les champs qui la portent."""
    return vd._empreinte({nom: v for nom, v in contenu.items() if nom not in ("empreinte", "signature", "traceparent")})


def verifier_passeport(passeport: Mapping, package_actif: Mapping, cle: bytes | None = None) -> bool:
    """Vrai si le passeport est intact, se redémontre, et porte sur ce package exact. Avec une clé, si la signature est la sienne."""
    try:
        empreinte, verdict = _sceau(passeport), _juger(passeport["faits"])
        signe = cle is None or hmac.compare_digest(str(passeport["signature"]), vd._signer(empreinte, cle))
        return bool(hmac.compare_digest(str(passeport["empreinte"]), empreinte) and passeport["empreinte_package"] == _sceau(package_actif)
                    and all(passeport[nom] == valeur for nom, valeur in verdict.items()) and signe)
    except (AttributeError, KeyError, TypeError, ValueError, z3.Z3Exception):
        return False


def _fichiers(package: Mapping) -> dict[str, str]:
    """Fichiers à écrire, par nom."""
    livrable = package["livrable"]
    fichiers = {"index.html": package["page_vente"]["html"], "livraison_stripe.py": package["tunnel_stripe"]["script_livraison"],
                "livrable.json": json.dumps({"schema": SCHEMA, "id": package["id"], **livrable}, ensure_ascii=False, indent=1) + "\n"}
    for nom, contenu in livrable["fichiers"].items():
        _exiger(_NOM_FICHIER.fullmatch(nom) and nom not in _RESERVES and isinstance(contenu, str), f"nom de fichier refusé : {nom!r}")
    if "outil.html" in livrable["fichiers"]:
        fichiers["outil.html"] = livrable["fichiers"]["outil.html"]
    return fichiers


def verifier_deploiement(dossier: Path) -> bool:
    """Vrai si le manifeste est intact et si chaque fichier listé a la taille et l'empreinte annoncées."""
    try:
        manifeste = json.loads((Path(dossier) / MANIFESTE).read_text(encoding="utf-8"))
        intacts = all(_NOM_FICHIER.fullmatch(nom) and (octets := (Path(dossier) / nom).read_bytes()) is not None
                      and fiche == {"sha256": hashlib.sha256(octets).hexdigest(), "octets": len(octets)}
                      for nom, fiche in manifeste["fichiers"].items())
        return bool(intacts and manifeste["fichiers"] and manifeste["empreinte"] == _sceau(manifeste))
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return False


class ForgeActifsIndependants:
    """Fabrique, audite et écrit un actif. Ne publie rien, ne dépense rien, n'appelle aucun service."""

    def __init__(self, *, vendeur: Mapping | None = None, traceur: td.TraceurDecisions | None = None, cle: bytes | None = None) -> None:
        """`vendeur` : champs de CHAMPS_VENDEUR. `cle` : signe les passeports et exige des certificats signés de la même clé."""
        vendeur = dict(vendeur or {})
        _exiger(set(vendeur) <= set(CHAMPS_VENDEUR) and all(isinstance(v, str) for v in vendeur.values()),
                f"vendeur : des textes, parmi {', '.join(CHAMPS_VENDEUR)}")
        for champ in ("url_site", "lien_paiement"):
            _exiger(not vendeur.get(champ) or re.fullmatch(r"https://[^\s\"'<>{}]+", vendeur[champ]), f"{champ} : une adresse https")
        _exiger(cle is None or isinstance(cle, bytes) and len(cle) >= 16, "cle : au moins 16 octets")
        self._vendeur = {champ: vendeur.get(champ, "").strip() or f"{{{{{champ.upper()}}}}}" for champ in CHAMPS_VENDEUR}
        self._cle, self._regle_prouvee = cle, None
        self.traceur = traceur or td.TraceurDecisions("forge-actifs")

    def _feu_vert(self, sujet: Mapping, certificat) -> bool:
        """Vrai si le certificat est intact, au vert, et délivré pour cette idée sur ce marché."""
        return (isinstance(certificat, Mapping) and certificat.get("statut") == vd.FEU_VERT and vd.verifier_certificat(certificat, self._cle)
                and certificat.get("opportunite") == sujet.get("id")
                and all(certificat.get(nom) == sujet.get(nom) for nom in ("titre", "archetype", "marche")))

    def forger_actif_cle_en_main(self, opportunite: Mapping, certificat_smoke: Mapping, langue: str = "fr", *, parent=None) -> PackageActifForge:
        """Page de vente, livrable, encaissement et production locale. Sans feu vert valide pour cette idée, rien n'est fabriqué."""
        _exiger(isinstance(opportunite, Mapping), "opportunité illisible")
        _exiger(self._feu_vert(opportunite, certificat_smoke), f"certificat {vd.FEU_VERT} exigé, intact et délivré pour cette idée")
        _exiger(langue in _TEXTES, "langue : fr ou en")
        _exiger(opportunite["marche"] == langue.upper(), f"le test a validé le marché {opportunite['marche']}, pas {langue.upper()}")
        return self._assembler(opportunite, certificat_smoke, langue, parent)

    def _assembler(self, opportunite: Mapping, certificat_smoke: Mapping, langue: str, parent=None) -> PackageActifForge:
        """Le package lui-même. Sans certificat valable pour ce marché, l'audit le refuse : la duplication (étape 106) s'en sert."""
        motifs = en.motifs_de_rejet(opportunite)
        _exiger(not motifs, "opportunité écartée : " + ", ".join(motifs))
        _exiger(isinstance(opportunite.get("id"), str) and opportunite["id"].strip(), "id : un texte")
        titre = " ".join(opportunite["titre"].split())
        atelier = _choisir_atelier(opportunite, titre)
        ligne = en._TABLE[en.ARCHETYPES.index(opportunite["archetype"])]
        prix = opportunite.get("panier_moyen_eur") or (ligne[0] + ligne[1]) / 200  # le prix affiché pendant le test
        centimes = en._centimes(Decimal(str(prix)).quantize(Decimal("0.01")), "prix")
        _exiger(centimes >= 50, "prix : au moins 0,50 EUR, minimum de Stripe")
        couts = opportunite.get("couts_lancement_eur")
        if couts is None:
            couts = {"creation_locale": 0.0, "nom_de_domaine": COUT_DOMAINE / 100, "hebergement_3_mois": 3 * ligne[3] / 100, "publicite": 0.0}
        total = self._total(couts)

        with self.traceur.span("forge.forger_actif", "PLANIFICATEUR", {"langue": langue}, parent=parent) as span:
            livrable = atelier(titre, langue, opportunite)
            notice = [titre, "", livrable["usage"], "", *(f"- {l}" for l in (*livrable["fonctions"], *livrable["limites"]))]
            livrable["fichiers"] = {**livrable["fichiers"], "lisezmoi.txt": "\n".join(notice) + "\n"}
            contenu = {
                "schema": SCHEMA, "version": VERSION, "id": opportunite["id"], "titre": opportunite["titre"], "archetype": opportunite["archetype"],
                "marche": opportunite["marche"], "langue": langue, "vendeur": dict(self._vendeur),
                "a_completer": [champ for champ, valeur in self._vendeur.items() if "{{" in valeur],
                "page_vente": {"html": _page(titre, langue, centimes, livrable, self._vendeur)}, "livrable": livrable,
                "tunnel_stripe": {**_tunnel(opportunite["id"], titre, centimes, self._vendeur),
                                  "script_livraison": _script_livraison(opportunite["id"], langue)},
                "distillation_finops": _distillation(titre, langue, livrable),
                "couts_lancement_eur": dict(couts), "cout_total_eur": total / 100,
                "certificat_smoke": json.loads(json.dumps(dict(certificat_smoke))),
            }
            span.attribuer(actif=opportunite["id"], livrable=livrable["type"], cout_total_eur=total / 100)
            return {**contenu, "empreinte": _sceau(contenu), "traceparent": span.traceparent}

    @staticmethod
    def _total(couts) -> int:
        _exiger(isinstance(couts, Mapping) and couts, "couts_lancement_eur : un montant par poste")
        centimes = [en._centimes(montant, str(poste)) for poste, montant in couts.items()]
        _exiger(min(centimes) >= 0, "couts_lancement_eur : aucun montant négatif")
        return sum(centimes)

    def _relever(self, package: Mapping, capital_disponible) -> tuple[dict, list, dict, list]:
        tunnel, plan = package["tunnel_stripe"], package["distillation_finops"]
        alertes = scanner_package(package)
        conformite, manques = _controler_legal(package)
        script = tunnel["script_livraison"] == _script_livraison(package["id"], package["langue"])
        marque = tunnel["payment_link"]["metadata"].get("actif") == package["id"]
        marginal = Fraction(str(plan["cout_marginal_eur_par_token"])) * gb.PICO
        certificat = package["certificat_smoke"]
        vert = self._feu_vert(package, certificat)
        faits = {
            # le plus élevé des deux : un total minoré à la main ne trompe pas l'audit
            "cout_centimes": max(self._total(package["couts_lancement_eur"]), en._centimes(package["cout_total_eur"], "cout_total_eur")),
            "capital_centimes": en._centimes(capital_disponible, "capital_disponible"),
            "budget_certifie_centimes": en._centimes(certificat["budget_max_eur"], "budget") if vert else 0,
            "cout_marginal_picoeuros": -(-marginal.numerator // marginal.denominator),
            "alertes": len(alertes), "exigences_manquantes": len(manques),
            "intervention_humaine_requise": tunnel["intervention_humaine_requise"] is not False,
            "webhook_livraison_auto": tunnel["webhook_livraison_auto"] is True and script and marque,
            "feu_vert": vert, "noeud_local": plan["url"] == NOEUD_LOCAL and plan["port"] == 8080 and plan["route"] == gb.LOCAL,
        }
        return faits, alertes, conformite, manques

    def auditer_et_certifier_actif_z3(self, package_actif: Mapping, capital_disponible: float = 100.0, *, parent=None) -> dict:
        """Relève les faits dans le package lui-même, les fait juger par Z3 et rend un passeport scellé SHA-256."""
        _exiger(isinstance(package_actif, Mapping), "package illisible")
        with self.traceur.span("forge.certifier_actif", "PREUVE_Z3", parent=parent) as span:
            if self._regle_prouvee is None:
                self._regle_prouvee = prouver_regle()["prouve"]
            _exiger(self._regle_prouvee, "règle de décision non prouvée : aucun passeport délivré")
            try:
                fichiers = {nom: hashlib.sha256(texte.encode()).hexdigest() for nom, texte in _fichiers(package_actif).items()}
                faits, alertes, conformite, manques = self._relever(package_actif, capital_disponible)
                sceau = _sceau(package_actif)
            except (AttributeError, KeyError, TypeError, ZeroDivisionError) as erreur:
                raise ErreurForge(f"package incomplet ou illisible : {erreur!r}") from erreur
            verdict = _juger(faits)
            contenu = {
                "schema": SCHEMA, "version": VERSION, "actif": package_actif["id"], "faits": faits, **verdict,
                "cout_total_eur": faits["cout_centimes"] / 100, "capital_residuel_eur": (faits["capital_centimes"] - faits["cout_centimes"]) / 100,
                "conformite": conformite, "alertes": alertes, "empreinte_package": sceau, "fichiers_sha256": fichiers,
                "motifs": [f"{nom} : refutee" for nom, etat in verdict["obligations"].items() if etat != "DEMONTREE"] + manques
                          + [f"{a['ou']} : {a['categorie']}" for a in alertes],
            }
            empreinte = _sceau(contenu)
            span.attribuer(actif=str(package_actif["id"]), statut=verdict["statut"], alertes=len(alertes))
            span.garde_fou("passeport_actif", empreinte, td.PROUVE if verdict["statut"] == PRET else td.REFUTE)
            if verdict["statut"] != PRET:
                span.bloquer(verdict["statut"])
            return {**contenu, "empreinte": empreinte, "signature": vd._signer(empreinte, self._cle) if self._cle else None,
                    "traceparent": span.traceparent}

    def deployer_en_bac_a_sable(self, package_actif: Mapping, dossier_sortie: Path, *, parent=None) -> dict:
        """Écrit les fichiers et leur manifeste. Refuse un package en alerte et un dossier qui contient autre chose."""
        try:
            fichiers, alertes = _fichiers(package_actif), scanner_package(package_actif)
        except (AttributeError, KeyError, TypeError) as erreur:
            raise ErreurForge(f"package incomplet ou illisible : {erreur!r}") from erreur
        _exiger(not alertes, "rien n'est écrit, pare-feu en alerte : " + ", ".join(sorted({a["categorie"] for a in alertes})))
        dossier = Path(dossier_sortie)
        if dossier.exists():
            _exiger(dossier.is_dir(), "dossier_sortie : un dossier est attendu")
            if any(dossier.iterdir()):
                try:
                    occupant = json.loads((dossier / MANIFESTE).read_text(encoding="utf-8"))["actif"]
                except (KeyError, OSError, TypeError, ValueError):
                    occupant = None
                _exiger(occupant == package_actif["id"], "dossier_sortie : déjà occupé par autre chose que cet actif")
        with self.traceur.span("forge.deployer_bac_a_sable", "BAC_A_SABLE", parent=parent, effet_de_bord=True) as span:
            span.garde_fou("pare_feu_sans_alerte", _sceau(package_actif))
            dossier.mkdir(parents=True, exist_ok=True)
            octets = {nom: texte.encode() for nom, texte in fichiers.items()}
            for nom, contenu in octets.items():
                (dossier / nom).write_bytes(contenu)
            manifeste = {"schema": SCHEMA, "actif": package_actif["id"], "empreinte_package": _sceau(package_actif),
                         "fichiers": {nom: {"sha256": hashlib.sha256(o).hexdigest(), "octets": len(o)} for nom, o in octets.items()}}
            manifeste["empreinte"] = _sceau(manifeste)
            (dossier / MANIFESTE).write_bytes((json.dumps(manifeste, ensure_ascii=False, indent=1) + "\n").encode())
            _exiger(verifier_deploiement(dossier), "écriture non conforme au manifeste")
            span.attribuer(actif=str(package_actif["id"]), fichiers=len(octets))
            return {**manifeste, "dossier": str(dossier), "traceparent": span.traceparent}


def vendeur_exemple() -> dict:
    """Vendeur inventé, pour la démonstration et les tests."""
    return {"nom": "Exemple Fictif", "statut": "Entreprise individuelle", "adresse": "1 rue de l'Exemple, 00000 Ville", "immatriculation": "SIREN 000 000 000",
            "directeur_publication": "Camille Exemple", "courriel": "contact@exemple.invalid", "telephone": "01 99 00 00 00",
            "hebergeur": "Hébergeur Exemple, 2 rue de l'Exemple, 00000 Ville, 01 99 00 00 01", "mediateur": "Médiateur Exemple, mediateur.invalid",
            "mention_tva": "TVA non applicable (exemple)", "url_site": "https://exemple.invalid", "lien_paiement": "https://buy.stripe.com/exemple"}


def main() -> int:
    import tempfile

    validateur = vd.ValidateurDemandeReelle()
    print("Vendeur, signaux et mesures inventes pour la demonstration.")
    intact, niches = True, {niche["id"]: niche for niche in en.catalogue_niches()}
    for nom, prix in (("micro_outil_saas-2-fr", 19), ("pack_actifs_numeriques-1-en", 19), ("automatisation_b2b-1-fr", 39)):
        idee = {**niches[nom], "panier_moyen_eur": prix}
        certificat = validateur.evaluer_traction_et_certifier_z3(idee, {"visiteurs_uniques": 400, "clics_cta": 200, "inscriptions": 160, "cout_eur": 0})
        for forge in (ForgeActifsIndependants(vendeur=vendeur_exemple()), ForgeActifsIndependants()):
            package = forge.forger_actif_cle_en_main(idee, certificat, idee["marche"].lower())
            passeport = forge.auditer_et_certifier_actif_z3(package)
            intact &= verifier_passeport(passeport, package)
            print(f"  {nom} : {passeport['statut']}, cout {passeport['cout_total_eur']:.2f} EUR, reste {passeport['capital_residuel_eur']:.2f} EUR, "
                  f"{len(package['a_completer'])} champs a completer, sceau {passeport['empreinte'][:16]}")
        with tempfile.TemporaryDirectory() as dossier:
            intact &= len(forge.deployer_en_bac_a_sable(package, Path(dossier))["fichiers"]) >= 3
    return 0 if intact else 1


if __name__ == "__main__":
    raise SystemExit(main())
