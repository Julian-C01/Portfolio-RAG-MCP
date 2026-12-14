"""Boucle LoRA v1.13 : échecs persistants -> paires inédites -> candidat isolé -> porte aveugle -> branche.

La porte refuse par défaut : il faut un jeu aveugle inédit et son SHA-256. Aucun seuil ne se règle par variable
d'environnement. Le journal des consultations est chaîné : une altération est détectable, pas empêchée.
La promotion d'un modèle reste une action humaine.

Usage : python boucle_lora.py --echecs telemetrie/echecs-....json [--essai ID] [--entrainer]
                              [--jeu-aveugle J --sha256 H] [--livrer]"""
import argparse
import hashlib
import json
import os
import random
import re
import subprocess  # nosec B404
import sys
import tempfile
from datetime import datetime
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path.insert(0, str(RACINE))  # python -I retire le dossier du script
from modeles import empreinte_fichier

TAILLE_MIN_AVEUGLE = 144
GAIN_MIN_HIT1 = 5.0  # points
SEUIL_P = 0.05
MIN_BASCULES = 6
NEGATIFS = 7
# Familles d'échecs et formes de requête préférées pour chacune.
STYLES = {
    "absent_du_classement": ("mots", "tableau", "question", "titre"),
    "rang_2_3": ("titre", "tableau", "mots", "question"),
    "rang_au_dela_3": ("mots", "question", "tableau", "titre"),
    "abstention": ("question", "mots", "titre", "tableau"),
    "hors_base": ("question", "titre", "mots", "tableau"),
}
CHAMPS_ECHEC = {"id", "categorie", "rang_reference", "rang_optimise", "type_erreur", "famille"}
CHAMPS_FICHIER = {"version", "type", "date", "jeu", "echecs"}


class _Rejet(Exception):
    """Refus attendu : son message est le motif."""


def _fuite():
    sys.path.insert(0, str(RACINE / "entrainement"))
    import fuite
    return fuite


# --------------------------------------------------------------------------- échecs et paires

def lire_familles(chemin) -> dict:
    """{famille: nombre d'échecs}. Tout champ hors contrat (question, document, passage…) est refusé."""
    donnees = json.loads(Path(chemin).read_text(encoding="utf-8"))
    if (not isinstance(donnees, dict) or donnees.get("version") != 1 or donnees.get("type") != "echecs_persistants"
            or not isinstance(donnees.get("echecs"), list) or set(donnees) - CHAMPS_FICHIER):
        raise ValueError(f"{chemin} : fichier d'échecs persistants (version 1) attendu")
    jeu = donnees.get("jeu", {})
    if not isinstance(jeu, dict) or set(jeu) - {"nom", "sha256"}:
        raise ValueError(f"{chemin} : champ « jeu » inattendu")
    familles = {}
    for e in donnees["echecs"]:
        if not isinstance(e, dict) or set(e) - CHAMPS_ECHEC or e.get("famille") not in STYLES:
            raise ValueError(f"{chemin} : échec au schéma faux ou avec un champ interdit")
        familles[e["famille"]] = familles.get(e["famille"], 0) + 1
    return familles


def _requetes(passage):
    """[(style, requête)] tirées du seul passage."""
    sujet = passage["document"].rsplit(".", 1)[0].replace("_", " ")
    titre = passage["titre"].lstrip("0123456789. ")
    trouvees = []
    if titre:
        trouvees += [("titre", f"{titre} ({sujet})"),
                     ("question", f"Quelle est la règle concernant {titre.lower()} ({sujet}) ?")]
    lignes = passage["texte"].splitlines()
    tableau = [l for l in lignes if l.startswith("|") and not set(l) <= set("|-: ")]
    for l in tableau[1:4]:
        colonnes = tableau[0].strip("|").split("|")
        entete, cellule = colonnes[min(1, len(colonnes) - 1)], l.strip("|").split("|")[0]
        trouvees.append(("tableau", f"{entete.strip()} : {cellule.strip()}"))
    corps = " ".join(l for l in lignes if not l.startswith(("[", "#", "|")))
    for phrase in re.split(r"(?<=[.!?;])\s+", corps):
        mots = [m for m in re.findall(r"\w+", phrase.lower()) if len(m) > 3]
        if len(mots) >= 3:
            trouvees.append(("mots", " ".join(mots[:7])))
    return trouvees


def _quotas(familles, total):
    poids = {f: familles.get(f, 0) for f in STYLES if familles.get(f, 0) > 0}
    somme = sum(poids.values())
    quotas = {f: total * n // somme for f, n in poids.items()}
    for f in sorted(poids, key=lambda f: -(total * poids[f] % somme))[:total - sum(quotas.values())]:
        quotas[f] += 1
    return quotas


def generer_paires(familles, *, passages=None, references=None, filtre=None, n_max=200, graine=19) -> list:
    """Paires à noter par le professeur ; les requêtes viennent du corpus et passent le contrôle anti-fuite."""
    if not any(familles.get(f, 0) > 0 for f in STYLES):
        return []
    fuite = _fuite()
    if passages is None:
        from commun import passages_corpus
        passages = passages_corpus()
    references = fuite.questions_reference() if references is None else references
    reserve, vues = [], set()
    for i, p in enumerate(passages):
        for style, requete in _requetes(p):
            cle = fuite.normaliser(requete)
            if cle and cle not in vues:
                vues.add(cle)
                reserve.append((style, requete, i))
    gardees = set((filtre or fuite.filtrer)([r for _, r, _ in reserve], references)[0])
    reserve = [r for r in reserve if r[1] in gardees]
    random.Random(graine).shuffle(reserve)  # nosec B311

    mots = [{m for m in fuite.normaliser(f"{p['titre']} {p['texte']}").split() if len(m) > 2} for p in passages]
    frequence = {}
    for ensemble in mots:
        for m in ensemble:
            frequence[m] = frequence.get(m, 0) + 1

    def negatifs(requete, source, famille):
        """Les passages les plus proches par les mots ; hors base : un autre corpus, sinon d'autres documents."""
        p = passages[source]
        if famille == "hors_base":
            possibles = [i for i, q in enumerate(passages) if q["document"] != p["document"]]
            possibles = [i for i in possibles if passages[i]["corpus"] != p["corpus"]] or possibles
        else:
            possibles = [i for i, q in enumerate(passages)
                         if q["corpus"] == p["corpus"] and q["texte"] != p["texte"]]
        cherches = set(fuite.normaliser(requete).split())
        possibles.sort(key=lambda i: (-sum(1 / frequence[m] for m in sorted(cherches & mots[i])), i))
        return [passages[i]["texte"] for i in possibles[:NEGATIFS]]

    quotas = _quotas(familles, min(n_max, len(reserve)))
    files = {f: sorted(range(len(reserve)), key=lambda k: STYLES[f].index(reserve[k][0])) for f in quotas}
    prises, paires, comptes = set(), [], dict.fromkeys(quotas, 0)
    while True:
        avant = len(paires)
        for famille, quota in quotas.items():
            if comptes[famille] >= quota:
                continue
            for k in files[famille]:
                if k in prises:
                    continue
                _, requete, source = reserve[k]
                candidats = [] if famille == "hors_base" else [(passages[source]["texte"], True)]
                candidats += [(t, False) for t in negatifs(requete, source, famille)]
                if not candidats:
                    continue
                prises.add(k)
                comptes[famille] += 1
                paires.append({"requete": requete, "origine": f"boucle:{famille}", "candidats": [
                    {"passage": t, "positif": positif, "professeur": None} for t, positif in candidats]})
                break
        if len(paires) == avant:
            return paires


# --------------------------------------------------------------------------- candidat, manifeste, entraînement

def creer_dossier_candidat(id_essai, *, racine=None) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", id_essai):
        raise ValueError(f"identifiant d'essai refusé : {id_essai!r}")
    dossier = Path(racine or RACINE / "candidats_lora") / id_essai
    dossier.mkdir(parents=True)
    return dossier


def ecrire_manifeste(dossier, *, donnees: Path, modele_base: str, onnx: Path) -> Path:
    dossier, donnees, onnx = Path(dossier).resolve(), Path(donnees).resolve(), Path(onnx).resolve()
    if donnees.parent != dossier or onnx != dossier / "model.onnx":
        raise ValueError("les données et model.onnx doivent être dans le dossier candidat")
    depot, _, revision = modele_base.partition("@")
    if not depot or not revision:
        raise ValueError(f"modèle de base attendu sous la forme depot@revision : {modele_base!r}")
    _fuite()
    from commun import instantane
    locaux = [f for f in (Path(instantane((depot, revision))) / n for n in ("model.safetensors", "pytorch_model.bin"))
              if f.is_file()]
    manifeste = {
        "version": 1, "id_essai": dossier.name, "date": datetime.now().isoformat(timespec="seconds"),
        "donnees": {"fichier": donnees.name, "sha256": empreinte_fichier(donnees)},
        "modele_base": {"depot": depot, "revision": revision, "sha256": empreinte_fichier(locaux[0]) if locaux
                        else hashlib.sha256(modele_base.encode()).hexdigest()},
        "onnx": {"fichier": onnx.name, "sha256": empreinte_fichier(onnx)},
    }
    chemin = dossier / "manifeste.json"
    chemin.write_text(json.dumps(manifeste, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return chemin


def verifier_manifeste(dossier) -> dict:
    dossier = Path(dossier).resolve()
    try:
        manifeste = json.loads((dossier / "manifeste.json").read_text(encoding="utf-8"))
        if (manifeste["version"] != 1 or manifeste["id_essai"] != dossier.name
                or manifeste["onnx"]["fichier"] != "model.onnx" or not manifeste["modele_base"]["sha256"]):
            raise ValueError("manifeste : contenu inattendu")
        for cle in ("donnees", "onnx"):
            nom = manifeste[cle]["fichier"]
            if Path(nom).name != nom or empreinte_fichier(dossier / nom) != manifeste[cle]["sha256"]:
                raise ValueError(f"manifeste : empreinte différente pour {nom}")
    except (OSError, KeyError, TypeError) as e:
        raise ValueError(f"manifeste invalide : {type(e).__name__} : {e}") from e
    return manifeste


def _lancer(commande, cwd, env) -> int:
    if not Path(commande[0]).is_file():
        raise RuntimeError(f"environnement d'entraînement absent : {commande[0]}")
    return subprocess.run(commande, cwd=cwd, env=env, check=False).returncode  # nosec B603


def entrainer(dossier, donnees, *, lanceur=None) -> Path:
    dossier = Path(dossier).resolve()
    python = RACINE / ".venv-train" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    commande = [str(python), "-I", str(RACINE / "entrainement" / "finetuner_lora.py"),
                "--donnees", str(Path(donnees).resolve()), "--sortie", str(dossier)]
    code = (lanceur or _lancer)(commande, RACINE, dict(os.environ))
    modele = dossier / "model.onnx"
    if code != 0 or not modele.is_file():
        etat = "présent" if modele.is_file() else "absent"
        raise RuntimeError(f"entraînement en échec : code {code}, model.onnx {etat}")
    return modele


# --------------------------------------------------------------------------- évaluation réelle (sous-processus)

def _evaluateur_reel(modele, questions) -> list:
    """Moteur complet dans un processus neuf, base et cache temporaires, variables de réglage retirées."""
    import optim_livraison as ol
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporaire:
        temporaire = Path(temporaire)
        env = {k: v for k, v in ol.environnement_portes(temporaire).items()
               if not k.upper().startswith("MODELE_RERANKER")}
        env.update(RERANKER_CASCADE="0", CACHE_DB=str(temporaire / "cache.sqlite"))  # le reranker juge toujours
        if modele:
            env.update(MODELE_RERANKER_CHEMIN=str(modele), MODELE_RERANKER_SHA256=empreinte_fichier(modele))
        entree, sortie = temporaire / "questions.json", temporaire / "rangs.json"
        entree.write_text(json.dumps({"candidat": bool(modele), "questions": questions}), encoding="utf-8")
        code, texte, erreurs = ol._executer(
            [sys.executable, "-I", "-B", "-X", "utf8", str(RACINE / "boucle_lora.py"), "--evaluer",
             str(entree), str(sortie)], RACINE, env, ol.DELAI_EVAL)
        if code:
            raise RuntimeError(f"évaluation réelle en échec (code {code}) : {ol._extrait(erreurs or texte, 3)}")
        return json.loads(sortie.read_text(encoding="utf-8"))["rangs"]


def _evaluer(entree, sortie):
    sys.path[:0] = [str(RACINE), str(RACINE / "entrainement")]
    from commun import CORPUS

    import eval_rag
    import reranker
    from indexeur import indexer
    from recherche_hybride import chercher
    demande = json.loads(Path(entree).read_text(encoding="utf-8"))
    attendu = "specialise_lora" if demande["candidat"] else "cross_encoder_rapide"
    reranker.charger()
    if reranker.mode_modele() != attendu:
        sys.exit(f"modèle chargé : {reranker.mode_modele()}, attendu : {attendu}")
    questions = demande["questions"]
    for corpus in sorted({q.get("corpus", "demo") for q in questions}):
        indexer(nom_collection=f"aveugle_{corpus}", verbeux=False, dossier_donnees=RACINE / CORPUS[corpus])
    rangs = []
    for q in questions:
        mesures = {}
        resultats = chercher(q["question"], eval_rag.TOP, collection=f"aveugle_{q.get('corpus', 'demo')}",
                             utiliser_reranker=True, mesures=mesures)
        if mesures["mode_reranking"] != attendu:
            sys.exit(f"question {q['id']} jugée par {mesures['mode_reranking']}, attendu : {attendu}")
        rangs.append(eval_rag.rang_document(resultats, eval_rag.norm(q["document_attendu"])))
    Path(sortie).write_text(json.dumps({"rangs": rangs}), encoding="utf-8")


# --------------------------------------------------------------------------- journal et porte aveugle

def _empreinte_entree(entree):
    return hashlib.sha256(json.dumps(entree, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def verifier_journal(chemin) -> bool:
    """Chaîne intacte (un journal absent est vide). La troncature de la fin reste indétectable."""
    chemin = Path(chemin)
    if not chemin.exists():
        return True
    precedent = "0" * 64
    try:
        for ligne in chemin.read_text(encoding="utf-8").splitlines():
            entree = json.loads(ligne)
            empreinte = entree.pop("empreinte")
            if entree["precedent"] != precedent or _empreinte_entree(entree) != empreinte:
                return False
            precedent = empreinte
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False
    return True


def _journaliser(chemin, contenu):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    texte = chemin.read_text(encoding="utf-8", errors="replace") if chemin.exists() else ""
    try:
        precedent = json.loads(texte.splitlines()[-1])["empreinte"] if texte else "0" * 64
    except (ValueError, KeyError, TypeError):
        precedent = "illisible"
    entree = {"date": datetime.now().isoformat(timespec="seconds"), **contenu, "precedent": precedent}
    entree["empreinte"] = _empreinte_entree(entree)
    saut = "\n" if texte and not texte.endswith("\n") else ""
    with chemin.open("a", encoding="utf-8", newline="\n") as f:
        f.write(saut + json.dumps(entree, ensure_ascii=False) + "\n")


def _lire_jeu(jeu, sha256, fuite):
    if not jeu or not sha256:
        raise _Rejet("aucun jeu aveugle avec son SHA-256")
    contenu = Path(jeu).read_bytes()
    obtenu = hashlib.sha256(contenu).hexdigest()
    if obtenu != sha256.strip().lower():
        raise _Rejet("empreinte du jeu aveugle différente")
    if obtenu == empreinte_fichier(Path(fuite.__file__).with_name("jeu_test_reranker.json")):
        raise _Rejet("jeu_test_reranker.json a déjà servi : il n'est pas aveugle")
    questions = json.loads(contenu)["questions"]
    if not all(isinstance(q.get(c), str) and q[c].strip() for q in questions
               for c in ("id", "question", "document_attendu")):
        raise _Rejet("jeu aveugle : id, question et document_attendu sont requis")
    n = len(questions)
    if (n < TAILLE_MIN_AVEUGLE or len({q["id"] for q in questions}) != n
            or len({fuite.normaliser(q["question"]) for q in questions}) != n):
        raise _Rejet(f"jeu aveugle : au moins {TAILLE_MIN_AVEUGLE} questions, sans id ni texte en double")
    return questions, obtenu


def _rangs(evaluateur, modele, questions):
    rangs = list(evaluateur(modele, [dict(q) for q in questions]))
    if len(rangs) != len(questions) or not all(r is None or (type(r) is int and r >= 1) for r in rangs):
        raise _Rejet("évaluateur : un rang (entier ou null) par question attendu")
    return rangs


def _juger(dossier, jeu, sha256, evaluateur, filtre, infos):
    fuite = _fuite()
    questions, infos["jeu_sha256"] = _lire_jeu(jeu, sha256, fuite)
    manifeste = verifier_manifeste(dossier)
    infos["onnx_sha256"] = manifeste["onnx"]["sha256"]
    lignes = (dossier / manifeste["donnees"]["fichier"]).read_text(encoding="utf-8").splitlines()
    references = fuite.questions_reference() + [json.loads(l)["requete"] for l in lignes if l.strip()]
    rejets = (filtre or fuite.filtrer)([q["question"] for q in questions], references)[1]
    if rejets:
        raise _Rejet(f"fuite : {len(rejets)} question(s) du jeu proche(s) des évaluations ou de l'entraînement")
    evaluateur = evaluateur or _evaluateur_reel
    reference = _rangs(evaluateur, None, questions)
    candidat = _rangs(evaluateur, dossier / "model.onnx", questions)
    if verifier_manifeste(dossier) != manifeste:
        raise _Rejet("candidat modifié pendant l'évaluation")

    n = len(questions)
    un_ref, un_cand = sum(r == 1 for r in reference), sum(r == 1 for r in candidat)
    trois_ref, trois_cand = (sum(r is not None and r <= 3 for r in rangs) for rangs in (reference, candidat))
    favorables = sum(c == 1 and r != 1 for r, c in zip(reference, candidat))
    defavorables = sum(r == 1 and c != 1 for r, c in zip(reference, candidat))
    from enqueteur_causal import p_binomial
    p = p_binomial(favorables, defavorables)
    infos.update(n=n, hit1_reference=round(100 * un_ref / n, 2), hit1_candidat=round(100 * un_cand / n, 2),
                 hit3_reference=round(100 * trois_ref / n, 2), hit3_candidat=round(100 * trois_cand / n, 2),
                 favorables=favorables, defavorables=defavorables, p=p)
    echecs = []
    if 100 * (un_cand - un_ref) < GAIN_MIN_HIT1 * n:
        echecs.append(f"gain Hit@1 sous +{GAIN_MIN_HIT1} points")
    if favorables < MIN_BASCULES or favorables <= defavorables or p >= SEUIL_P:
        echecs.append(f"gain non significatif ({favorables} contre {defavorables}, p = {p:.3g})")
    if trois_cand < trois_ref:
        echecs.append("Hit@3 dégradé")
    if echecs:
        raise _Rejet(" ; ".join(echecs))


def porte_aveugle(dossier, *, jeu=None, sha256=None, evaluateur=None, journal=None, filtre=None) -> dict:
    """{"verdict": "rejete"|"promouvable", "motif": ...} ; chaque consultation est journalisée."""
    dossier = Path(dossier).resolve()
    journal = Path(journal or RACINE / "telemetrie" / "journal_porte.jsonl")
    infos = {"id_essai": dossier.name}
    try:
        if not verifier_journal(journal):
            raise _Rejet("journal des consultations altéré : examen humain requis")
        _juger(dossier, jeu, sha256, evaluateur, filtre, infos)
        verdict, motif = "promouvable", "gain Hit@1 significatif, Hit@3 non dégradé"
    except _Rejet as e:
        verdict, motif = "rejete", str(e)
    except Exception as e:  # noqa: BLE001 : toute erreur vaut rejet
        verdict, motif = "rejete", f"échec de la porte : {type(e).__name__} : {e}"
    except BaseException:
        _journaliser(journal, {**infos, "verdict": "rejete", "motif": "interrompu"})
        raise
    resultat = {"verdict": verdict, "motif": motif, **infos}
    try:
        _journaliser(journal, resultat)
    except OSError as e:
        resultat.update(verdict="rejete", motif=f"consultation non journalisée : {e}")
    return resultat


# --------------------------------------------------------------------------- livraison

def _rapport(verdict, manifeste, date):
    lignes = ["---", "type: rapport-lora", f"date: {date.isoformat(timespec='seconds')}",
              f"verdict: {verdict.get('verdict')}", "tags: [laboratoire-ia, rag, lora]", "---", "",
              f"# Candidat LoRA {verdict.get('id_essai', '')} : {verdict.get('verdict')}", "",
              f"**Motif :** {verdict.get('motif')}", "", "| Mesure | Valeur |", "| --- | --- |"]
    lignes += [f"| {k} | {v} |" for k, v in verdict.items() if k not in ("verdict", "motif", "id_essai")]
    if manifeste:
        lignes += ["", (f"Modèle : `candidats_lora/{manifeste['id_essai']}/model.onnx` (hors Git), SHA-256 "
                   f"`{manifeste['onnx']['sha256']}`."), "",
                   "Promotion (action humaine) : `MODELE_RERANKER_CHEMIN` et `MODELE_RERANKER_SHA256`."]
    lignes += ["", "## Limites", "",
               "- Le jeu aveugle ne le reste pas : le reconsulter affaiblit le test des signes.",
               "- Le journal chaîné rend une altération détectable, il ne l'empêche pas.",
               "- Latence, abstention et portes de la CI ne sont pas vérifiées ici.", ""]
    return "\n".join(lignes)


def livrer(dossier, verdict: dict, *, depot: Path, dossier_rapports=None, base="main") -> dict:
    """Branche locale avec le manifeste et le rapport seulement ; jamais de push ni de .onnx."""
    import optim_livraison as ol
    dossier, depot = Path(dossier).resolve(), Path(depot).resolve()
    sortie = {"branche": None, "commit": None, "rapport": None}
    manifeste, motif, date = None, "", datetime.now()
    try:
        if verdict.get("verdict") != "promouvable":
            raise _Rejet(f"candidat non promouvable : {verdict.get('motif')}")
        manifeste = verifier_manifeste(dossier)
        juge = (verdict.get("id_essai"), verdict.get("onnx_sha256"))
        if juge != (manifeste["id_essai"], manifeste["onnx"]["sha256"]):
            raise _Rejet("le verdict ne porte pas sur ce candidat")
        racine = Path(ol._git(depot, "rev-parse", "--show-toplevel").stdout.strip()).resolve()
        if racine != depot:
            raise _Rejet(f"{depot} n'est pas la racine du dépôt")
        sha_base = ol._git(depot, "rev-parse", "--verify", f"{base}^{{commit}}").stdout.strip()
        for cle in ("user.name", "user.email"):
            if not ol._git(depot, "config", "--get", cle, verifier=False).stdout.strip():
                raise _Rejet(f"identité git absente ({cle})")
        relatif = f"livraisons_lora/{manifeste['id_essai']}"
        fichiers = [f"{relatif}/manifeste.json", f"{relatif}/rapport.md"]
        temporaire = Path(tempfile.mkdtemp(prefix="lora-")).resolve()
        worktree = temporaire / "wt"
        branche = ol._nom_de_branche(depot, manifeste["id_essai"], "lora")
        try:
            ol._git(depot, "worktree", "add", "-b", branche, str(worktree), sha_base)
            (worktree / relatif).mkdir(parents=True)  # refus si cet essai est déjà dans la base
            (worktree / fichiers[0]).write_bytes((dossier / "manifeste.json").read_bytes())
            (worktree / fichiers[1]).write_text(_rapport(verdict, manifeste, date), encoding="utf-8", newline="\n")
            ol._git(worktree, "add", "--", *fichiers)
            ol._git(worktree, "commit", "-m", f"lora : manifeste et rapport du candidat {manifeste['id_essai']}")
            sha = ol._git(worktree, "rev-parse", "HEAD").stdout.strip()
            touches = ol._git(worktree, "diff", "--name-only", sha_base, sha).stdout.split()
            if sorted(touches) != fichiers or ol._git(worktree, "rev-parse", "HEAD^").stdout.strip() != sha_base:
                raise _Rejet(f"commit inattendu (fichiers : {touches}) : branche abandonnée")
            sortie.update(branche=branche, commit=sha)
        finally:
            alertes = ol._nettoyer(depot, temporaire, branche, sortie["commit"] is not None)
            motif = " ; ".join(alertes)
    except Exception as e:  # noqa: BLE001 : le motif finit dans le rapport
        motif = f"{e} {motif}".strip()
    texte = _rapport(verdict, manifeste, date) + (
        f"\nBranche locale `{sortie['branche']}`, commit `{sortie['commit']}`.\n" if sortie["commit"]
        else "\nAucune branche livrée.\n") + (f"\n**Attention :** {motif}\n" if motif else "")
    dossier_rapports = Path(dossier_rapports or ol.dossier_rapports_defaut(depot))
    sortie["rapport"] = ol._ecrire_rapport(dossier_rapports, texte, date, "lora")
    return sortie


# --------------------------------------------------------------------------- point d'entrée

def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--evaluer"]:  # interne : sous-processus de _evaluateur_reel
        _evaluer(*argv[1:3])
        return 0
    analyseur = argparse.ArgumentParser(description="Boucle LoRA à porte aveugle.")
    analyseur.add_argument("--echecs", required=True, help="echecs-*.json écrit par l'enquêteur")
    analyseur.add_argument("--essai", help="identifiant du candidat (défaut : horodaté)")
    analyseur.add_argument("--jeu-aveugle")
    analyseur.add_argument("--sha256", help="empreinte du jeu aveugle")
    analyseur.add_argument("--entrainer", action="store_true", help="lance l'entraînement (sinon paires seules)")
    analyseur.add_argument("--livrer", action="store_true", help="branche locale si le candidat est promouvable")
    args = analyseur.parse_args(argv)
    try:
        paires = generer_paires(lire_familles(args.echecs))
        if not paires:
            print("aucune paire à produire")
            return 0
        dossier = creer_dossier_candidat(args.essai or f"essai-{datetime.now():%Y%m%d-%H%M%S}")
        donnees = dossier / "paires.jsonl"
        donnees.write_text("".join(json.dumps(p, ensure_ascii=False) + "\n" for p in paires), encoding="utf-8",
                           newline="\n")
        print(f"{len(paires)} paires (requêtes) -> {donnees}")
        if not args.entrainer:
            if args.jeu_aveugle or args.livrer:
                print("sans --entrainer : ni porte ni livraison (aucun modèle candidat)")
            return 0
        onnx = entrainer(dossier, donnees)
        notees = dossier / "donnees_notees.jsonl"
        _fuite()
        from commun import REFERENCE
        ecrire_manifeste(dossier, donnees=notees if notees.is_file() else donnees,
                         modele_base="@".join(REFERENCE), onnx=onnx)
        verdict = porte_aveugle(dossier, jeu=args.jeu_aveugle, sha256=args.sha256)
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
        if args.livrer:
            livraison = livrer(dossier, verdict, depot=RACINE)
            print(f"branche : {livraison['branche'] or 'aucune'} ; rapport : {livraison['rapport']}")
    except Exception as e:  # noqa: BLE001 : message et code de sortie
        print(f"boucle interrompue : {type(e).__name__} : {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
