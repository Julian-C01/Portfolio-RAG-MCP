"""v1.32 (contrats d'entrée/sortie, invariants métiers) et v1.33 (système immunitaire, injection par la Sonde)."""
from __future__ import annotations

import json
import math
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from src import contrats_invariants as ci
from src import systeme_immunitaire as si
from src.contrats_invariants import (MODE_AUDIT, MODE_STRICT, VerificateurInvariants, ViolationContratErreur,
                                     contrat_entree_sortie, mode_contrats)
from src.sonde_ast_rayons_x import estimer_tokens, extraire_sous_graphe_impact

ICI = "tests/test_contrats_et_immunite.py"


@pytest.fixture(autouse=True)
def _etat_contrats_propre():
    ci.definir_mode(None)
    ci.vider_journal()
    ecouteurs = list(ci._ecouteurs)
    yield
    ci.definir_mode(None)
    ci.vider_journal()
    ci._ecouteurs[:] = ecouteurs


@pytest.fixture()
def registre(tmp_path):
    return si.RegistreImmunitaire(tmp_path / "Cerveau2" / si.DOSSIER_IMMUNITAIRE)


@contrat_entree_sortie(preconditions={"montant positif": lambda a: a.montant >= 0},
                       postconditions=[("ttc >= ht", lambda r, a: r >= a.montant)],
                       bornes={"taux": (0, 1), "resultat": (0, 1e9)})
def calculer_ttc(montant: float, taux: float = 0.2) -> float:
    return montant * (1 + taux)


# ============================================================================================ v1.32 contrats

class TestContrats:
    def test_appel_valide_et_metadonnees(self):
        assert calculer_ttc(100, 0.2) == pytest.approx(120)
        assert calculer_ttc(10) == pytest.approx(12)  # valeur par défaut liée et vérifiée
        assert calculer_ttc.__contrat__["preconditions"] == ["montant positif"]
        assert calculer_ttc.__name__ == "calculer_ttc"

    def test_precondition_violee_strict(self):
        with pytest.raises(ViolationContratErreur) as erreur:
            calculer_ttc(-5)
        v = erreur.value.violation
        assert (v.nature, v.regle, v.mode) == ("precondition", "montant positif", MODE_STRICT)
        assert v.fichier == ICI and v.fonction.endswith("calculer_ttc")
        assert "montant=-5" in v.detail and isinstance(erreur.value, ValueError)

    @pytest.mark.parametrize("args, regle", [(("100",), "montant:float|int"), ((True,), "montant:float|int"),
                                             ((100, None), "taux:float|int")])
    def test_type_invalide_bloque(self, args, regle):
        with pytest.raises(ViolationContratErreur) as erreur:
            calculer_ttc(*args)
        assert erreur.value.violation.nature == "type" and erreur.value.violation.regle == regle

    def test_int_accepte_pour_float_et_unions(self):
        @contrat_entree_sortie()
        def f(x: int | None, y: list[int], z: "dict | None" = None) -> str:
            return str(x)
        assert f(None, [1]) == "None"
        with pytest.raises(ViolationContratErreur, match="y:list"):
            f(1, (1,))

    @pytest.mark.parametrize("taux, attendu", [(1.5, "> 1"), (-0.1, "< 0"), (math.nan, "non fini"),
                                               (math.inf, "non fini")])
    def test_bornes_et_donnees_corrompues(self, taux, attendu):
        with pytest.raises(ViolationContratErreur, match="borne") as erreur:
            calculer_ttc(10, taux)
        assert attendu in erreur.value.violation.detail

    def test_bornes_sur_longueur_et_resultat(self):
        @contrat_entree_sortie(bornes={"nom": (1, 5), "resultat": (None, 10)})
        def f(nom: str) -> int:
            return len(nom) * 3
        assert f("abc") == 9
        with pytest.raises(ViolationContratErreur, match="longueur"):
            f("")
        with pytest.raises(ViolationContratErreur, match="resultat"):
            f("abcd")

    def test_postconditions_une_et_deux_arites(self):
        @contrat_entree_sortie(postconditions=[lambda r: r is not None, ("double", lambda r, a: r == 2 * a.x)])
        def f(x: int) -> int:
            return x * 2 if x < 10 else x
        assert f(3) == 6
        with pytest.raises(ViolationContratErreur) as erreur:
            f(11)
        assert erreur.value.violation.regle == "double"

    def test_retour_mal_type(self):
        @contrat_entree_sortie()
        def f() -> int:
            return "corrompu"
        with pytest.raises(ViolationContratErreur, match="resultat:int"):
            f()

    def test_predicat_qui_leve_est_une_violation(self):
        @contrat_entree_sortie(preconditions=[("clé présente", lambda a: a.d["k"] > 0)])
        def f(d: dict) -> int:
            return 1
        with pytest.raises(ViolationContratErreur, match="clé présente"):
            f({})

    def test_max_ms_depasse(self):
        @contrat_entree_sortie(max_ms=1)
        def lente() -> None:
            time.sleep(0.01)
        with pytest.raises(ViolationContratErreur) as erreur:
            lente()
        assert erreur.value.violation.nature == "duree" and erreur.value.violation.duree_ms >= 1

    def test_methode_et_self(self):
        class Compte:
            def __init__(self):
                self.solde = 50

            @contrat_entree_sortie(preconditions={"provision": lambda a: a.self.solde >= a.montant})
            def debiter(self, montant: int) -> int:
                self.solde -= montant
                return self.solde
        compte = Compte()
        assert compte.debiter(20) == 30
        with pytest.raises(ViolationContratErreur, match="provision"):
            compte.debiter(40)

    def test_mode_audit_journalise_sans_lever(self, caplog):
        with mode_contrats(MODE_AUDIT):
            assert calculer_ttc(-1, 2.0) == pytest.approx(-3)  # précondition + borne + postcondition + borne résultat
        journal = ci.journal_violations()
        assert len(journal) == 4 and all(l.startswith("[contrat:") for l in journal)
        assert {l.split("]")[0] for l in journal} == {"[contrat:precondition", "[contrat:borne",
                                                      "[contrat:postcondition"}
        assert all(len(l) < 220 for l in journal) and "contrat:precondition" in caplog.text
        assert ci.mode_courant() == MODE_STRICT

    def test_mode_par_decorateur_et_variable_environnement(self, monkeypatch):
        @contrat_entree_sortie(bornes={"x": (0, 1)}, mode=MODE_AUDIT)
        def f(x: int) -> int:
            return x
        assert f(5) == 5 and ci.journal_violations(1)[0].startswith("[contrat:borne]")
        monkeypatch.setenv("CONTRATS_MODE", "audit")
        assert calculer_ttc(-1, 0.0) == -1
        monkeypatch.setenv("CONTRATS_MODE", "inconnu")
        assert ci.mode_courant() == MODE_STRICT

    def test_configurations_invalides_refusees(self):
        with pytest.raises(ValueError):
            ci.definir_mode("laxiste")
        with pytest.raises(ValueError, match="inconnus"):
            contrat_entree_sortie(bornes={"absent": (0, 1)})(lambda x: x)
        with pytest.raises(ValueError):
            contrat_entree_sortie(max_ms=0)
        with pytest.raises(TypeError):
            contrat_entree_sortie(preconditions=[("nom", 42)])

    def test_annotation_locale_irresoluble_ignoree(self):
        @contrat_entree_sortie()
        def f(x: "TypeInexistant") -> "AutreInconnu":
            return x
        assert f(3) == 3

    def test_ecouteurs_et_ecouteur_defaillant(self):
        recues = []
        ci.ajouter_ecouteur(lambda v: 1 / 0)
        ci.ajouter_ecouteur(recues.append)
        with pytest.raises(ViolationContratErreur):
            calculer_ttc(-1)
        assert recues and recues[0].nature == "precondition"
        ci.retirer_ecouteur(recues.append)
        with mode_contrats(MODE_AUDIT):
            calculer_ttc(-1)
        assert len(recues) == 1

    def test_surcout_inferieur_a_une_milliseconde(self):
        n = 2000
        debut = time.perf_counter()
        for i in range(n):
            calculer_ttc(float(i), 0.2)
        par_appel_ms = (time.perf_counter() - debut) * 1000 / n
        assert par_appel_ms < 1.0, f"{par_appel_ms:.4f} ms par appel contractualisé"
        verificateur = VerificateurInvariants("Facture").borne("ht", 0).type_("devise", str).non_vide("devise")
        debut = time.perf_counter()
        for _ in range(n):
            assert not verificateur.violations({"ht": 10.0, "devise": "EUR"})
        assert (time.perf_counter() - debut) * 1000 / n < 1.0


class TestInvariantsMetiers:
    @dataclass
    class Facture:
        ht: float
        ttc: float
        devise: str

    def _verificateur(self, mode=None):
        return (VerificateurInvariants("Facture", mode=mode).borne("ht", 0, 1e6).type_("devise", str)
                .non_vide("devise").regle("ttc >= ht", lambda f: f.ttc >= f.ht))

    def test_objet_sain(self):
        facture = self.Facture(100.0, 120.0, "EUR")
        assert self._verificateur().exiger(facture) is facture

    def test_violations_multiples_et_dict(self):
        violations = self._verificateur().violations({"ht": -1.0, "ttc": -5.0, "devise": " "})
        assert [v.regle for v in violations] == ["ht∈[0, 1000000.0]", "devise non vide", "ttc >= ht"]
        assert all(v.nature == "invariant" for v in violations)
        absent = self._verificateur().violations({"ht": 1.0})
        assert any("champ absent" in v.detail for v in absent)

    def test_exiger_strict_et_audit(self):
        corrompue = self.Facture(math.nan, 1.0, "EUR")
        with pytest.raises(ViolationContratErreur, match="non fini"):
            self._verificateur().exiger(corrompue)
        assert self._verificateur(MODE_AUDIT).exiger(corrompue) is corrompue
        assert any("non fini" in l for l in ci.journal_violations())


# ============================================================================================ v1.33 immunité

class TestAnticorps:
    def test_compact_sous_150_tokens_meme_avec_textes_enormes(self):
        a = si.forger_anticorps("src\\rag.py::fusion" , "x" * 5000, "cause " * 400, "règle " * 400, "tests/t.py::t" * 30)
        assert a.tokens() < si.MAX_TOKENS_ANTICORPS
        assert set(si.CHAMPS) <= set(a.en_dict()) and a.zone_code == "src/rag.py::fusion"
        assert not si.INVARIANTS_ANTICORPS.violations(a)

    def test_identifiant_stable_chiffres_neutralises(self):
        a = si.forger_anticorps("src/a.py", "KeyError: 'id' ligne 12", "c", "r")
        b = si.forger_anticorps("./src/a.py", "KeyError:  'id' ligne 98", "autre", "autre")
        c = si.forger_anticorps("src/b.py", "KeyError: 'id' ligne 12", "c", "r")
        assert a.id == b.id != c.id and a.id.startswith("AC-") and len(a.id) == 11

    def test_valeurs_par_defaut_et_refus(self):
        a = si.forger_anticorps("src/a.py", "plantage", "", "")
        assert a.cause_racine == "non documentée" and a.regle_or.startswith("ne pas réintroduire")
        with pytest.raises(ValueError):
            si.forger_anticorps("", "symptôme", "c", "r")

    def test_dossier_par_defaut(self, monkeypatch, tmp_path):
        monkeypatch.delenv("SYSTEME_IMMUNITAIRE_CHEMIN", raising=False)
        monkeypatch.setenv("CERVEAU2_CHEMIN", str(tmp_path))
        assert si.dossier_defaut() == tmp_path / "Systeme-Immunitaire"
        monkeypatch.delenv("CERVEAU2_CHEMIN")
        assert si.dossier_defaut() == si.RACINE_PROJET.parent / "Cerveau2" / "Systeme-Immunitaire"


class TestRegistre:
    def test_stockage_json_et_fiche_obsidian(self, registre):
        a = si.distiller_bug("src/rag.py::fusionner", "scores NaN après fusion RRF", "division par zéro sur liste vide",
                             "garder len(resultats) > 0 avant normalisation", "tests/test_rag.py::test_vide", registre)
        donnees = json.loads(registre.chemin_json.read_text(encoding="utf-8"))
        assert donnees["version"] == 1 and donnees["anticorps"][0]["id"] == a.id
        fiche = registre.chemin_registre.read_text(encoding="utf-8")
        assert fiche.startswith("---\ntype: registre-anticorps") and "total: 1" in fiche
        assert f"### {a.id} · scores NaN après fusion RRF" in fiche and "## `src/rag.py`" in fiche
        assert "**Règle d'or** : garder len(resultats) > 0" in fiche
        assert not list(registre.dossier.glob("*.tmp"))

    def test_occurrences_incrementees_sans_doublon(self, registre):
        premier = si.distiller_bug("src/a.py", "Timeout après 30 s", "réseau", "retenter", registre=registre)
        second = si.distiller_bug("src/a.py", "Timeout après 45 s", "autre texte", "autre", "tests/t.py", registre)
        tous = registre.charger()
        assert len(tous) == 1 and second.id == premier.id and tous[0].occurrences == 2
        assert tous[0].cause_racine == "réseau" and tous[0].test_associe == "tests/t.py"
        assert "×2" in tous[0].ligne()

    def test_registre_corrompu_sauvegarde_jamais_detruit(self, registre):
        registre.dossier.mkdir(parents=True)
        registre.chemin_json.write_text("{pas du json", encoding="utf-8")
        assert registre.charger() == []
        si.distiller_bug("src/a.py", "bug", "c", "r", registre=registre)
        assert len(registre.charger()) == 1
        assert list(registre.dossier.glob("anticorps.corrompu-*.json"))

    def test_entree_invalide_filtree_au_chargement(self, registre):
        registre.dossier.mkdir(parents=True)
        bon = si.forger_anticorps("src/a.py", "ok", "c", "r").en_dict()
        registre.chemin_json.write_text(json.dumps({"anticorps": [bon, {"id": "pirate", "zone_code": ""},
                                                                  {**bon, "id": "AC-zzzz"}]}), encoding="utf-8")
        assert [a.id for a in registre.charger()] == [bon["id"]]

    def test_oublier(self, registre):
        a = si.distiller_bug("src/a.py", "bug", "c", "r", registre=registre)
        assert registre.oublier(a.id) and not registre.oublier(a.id) and registre.charger() == []
        assert "_Aucun anticorps" in registre.chemin_registre.read_text(encoding="utf-8")

    def test_correspondance_fichier_symbole_dossier(self, registre):
        general = si.distiller_bug("src/a.py", "bug général", "c", "r", registre=registre)
        cible = si.distiller_bug("src/a.py::payer", "bug de payer", "c", "r", registre=registre)
        dossier = si.distiller_bug("src/paiement/", "bug du paquet", "c", "r", registre=registre)
        si.distiller_bug("src/ab.py", "voisin", "c", "r", registre=registre)
        assert [a.id for a in registre.pour_fichiers(["src/a.py"], ["module.payer"])] == [cible.id, general.id]
        assert [a.id for a in registre.pour_fichiers(["src\\paiement\\carte.py"])] == [dossier.id]
        assert registre.pour_fichiers(["src/autre.py"]) == []

    def test_bloc_injection_borne(self, registre):
        for i in range(6):
            si.distiller_bug("src/a.py", f"symptôme distinct {'x' * i}", "cause " * 20, "règle " * 20,
                             registre=registre)
        bloc = registre.bloc_injection(["src/a.py"], budget_tokens=120)
        assert bloc.startswith("## Anticorps · 6 lié(s)") and estimer_tokens(bloc) <= 120
        assert registre.bloc_injection(["src/a.py"], budget_tokens=5) == ""
        assert si.bloc_injection(["src/a.py"], dossier=registre.dossier).count("\n- AC-") == si.LIMITE_INJECTION


class TestDistillation:
    def test_violation_de_contrat_branchee(self, registre):
        ecouteur = si.brancher_sur_contrats(registre)
        try:
            with pytest.raises(ViolationContratErreur):
                calculer_ttc(-3)
        finally:
            ci.retirer_ecouteur(ecouteur)
        (a,) = registre.charger()
        assert a.zone_code == f"{ICI}::calculer_ttc" and "precondition" in a.symptome
        assert "montant positif" in a.regle_or and a.tokens() < 150

    def test_echec_de_test_vise_le_code_fautif(self, registre):
        trace = ("tests/test_x.py:12: in test_total\n    assert total([]) == 0\nsrc/calcul.py:7: in total\n"
                 "    return sum(v) / len(v)\nE   ZeroDivisionError: division by zero\n"
                 "src\\calcul.py:7: ZeroDivisionError")
        a = si.distiller_echec_test("tests/test_x.py::test_total", trace, registre=registre)
        assert a.zone_code == "src/calcul.py" and a.symptome == "ZeroDivisionError: division by zero"
        assert a.cause_racine == "échec levé en src/calcul.py:7" and a.test_associe == "tests/test_x.py::test_total"
        seul_test = si.distiller_echec_test("tests/test_y.py::test_z", "tests/test_y.py:3: AssertionError",
                                            registre=registre)
        assert seul_test.zone_code == "tests/test_y.py"

    def test_rapport_junit(self, registre, tmp_path):
        xml = tmp_path / "rapport.xml"
        xml.write_text('<testsuites><testsuite><testcase classname="tests.test_x" name="test_ok"/>'
                       '<testcase classname="tests.test_x" name="test_ko"><failure message="assert 1 == 2">'
                       'src/m.py:4: in f\nE   assert 1 == 2</failure></testcase></testsuite></testsuites>',
                       encoding="utf-8")
        (a,) = si.distiller_rapport_junit(xml, registre)
        assert a.zone_code == "src/m.py" and a.test_associe == "tests/test_x.py::test_ko"

    def test_commit_fix_avec_et_sans_trailers(self, registre):
        info = {"court": "abc1234", "sujet": "fix(rag): scores NaN sur requête vide",
                "corps": "La normalisation divisait par zéro.\nRegle: tester la liste vide d'abord\n"
                         "Co-Authored-By: X <x@y>",
                "fichiers": [("tests/test_rag.py", 10, 0), ("src/rag.py", 3, 1), ("README.md", 40, 2)]}
        a = si.distiller_commit(info, registre)
        assert (a.zone_code, a.symptome, a.test_associe) == ("src/rag.py", "scores NaN sur requête vide",
                                                             "tests/test_rag.py")
        assert a.cause_racine == "La normalisation divisait par zéro." and a.regle_or.startswith("tester la liste")
        assert si.distiller_commit({**info, "sujet": "feat: nouveauté"}, registre) is None
        b = si.distiller_commit({**info, "corps": "Zone: src/x.py::f\nCause: course critique", "fichiers": []},
                                registre)
        assert b.zone_code == "src/x.py::f" and b.cause_racine == "course critique"

    @pytest.mark.skipif(shutil.which("git") is None, reason="git absent")
    def test_historique_git_idempotent(self, registre, tmp_path):
        depot = tmp_path / "depot"
        (depot / "src").mkdir(parents=True)
        git = lambda *a: subprocess.run(["git", *a], cwd=depot, check=True, capture_output=True)  # noqa: E731
        git("init", "-q")
        git("config", "user.email", "t@t")
        git("config", "user.name", "t")
        (depot / "src" / "m.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-qm", "feat: initial")
        (depot / "src" / "m.py").write_text("def f():\n    return 2\n", encoding="utf-8")
        git("commit", "-qam", "fix: f renvoyait 1\n\nCause: constante figée")
        nouveaux = si.distiller_historique(depot, 10, registre)
        assert [(a.zone_code, a.cause_racine) for a in nouveaux] == [("src/m.py", "constante figée")]
        assert si.distiller_historique(depot, 10, registre) == [] and registre.charger()[0].occurrences == 1

    def test_plugin_pytest(self, monkeypatch, registre):
        monkeypatch.setenv("SYSTEME_IMMUNITAIRE_CHEMIN", str(registre.dossier))
        rapport = SimpleNamespace(failed=True, when="call", nodeid="tests/test_q.py::test_q",
                                  longrepr="src/q.py:2: in q\nE   KeyError: 'k'")
        si.pytest_runtest_logreport(rapport)
        si.pytest_runtest_logreport(SimpleNamespace(failed=True, when="setup", nodeid="x", longrepr=""))
        (a,) = registre.charger()
        assert a.zone_code == "src/q.py" and a.symptome == "KeyError: 'k'"

    def test_cli(self, registre, capsys):
        d = ["--dossier", str(registre.dossier)]
        assert si.main(d + ["--initialiser"]) == 0 and json.loads(capsys.readouterr().out)["cree"] is True
        assert registre.chemin_json.is_file() and registre.chemin_registre.is_file() and not registre.initialiser()
        assert si.main(d + ["--ajouter", "src/c.py", "fuite mémoire", "cache non borné", "borner le cache", ""]) == 0
        assert json.loads(capsys.readouterr().out)["total"] == 1
        si.main(d + ["--zone", "src/c.py"])
        assert "fuite mémoire" in capsys.readouterr().out
        si.main(d + ["--lister"])
        assert json.loads(capsys.readouterr().out.strip())["regle_or"] == "borner le cache"


# ============================================================================================ injection Sonde

@pytest.fixture()
def depot_sonde(tmp_path):
    racine = tmp_path / "projet"
    (racine / "src").mkdir(parents=True)
    (racine / "src" / "paiement.py").write_text(
        "def calculer_ttc(ht, taux):\n    return ht * (1 + taux)\n\n\ndef payer(ht):\n    return calculer_ttc(ht, 0.2)\n",
        encoding="utf-8")
    (racine / "src" / "autre.py").write_text("def neutre():\n    return 0\n", encoding="utf-8")
    return racine


class TestInjectionSonde:
    def _extraire(self, depot, cible, registre, **kw):
        return extraire_sous_graphe_impact(depot, cible, chemin_index=depot.parent / "index.sqlite",
                                           dossier_anticorps=registre.dossier, **kw)

    def test_anticorps_injectes_dans_le_sous_graphe(self, depot_sonde, registre):
        a = si.distiller_bug("src/paiement.py::calculer_ttc", "TTC négatif sur avoir", "taux appliqué à un avoir",
                             "borner ht >= 0 par contrat", "tests/test_paiement.py::test_avoir", registre)
        sortie = self._extraire(depot_sonde, "calculer_ttc", registre)
        assert "calculer_ttc" in sortie.splitlines()[0] or "calculer_ttc" in sortie
        assert "## Anticorps · 1 lié(s)" in sortie and a.id in sortie and "borner ht >= 0" in sortie
        assert a.id in self._extraire(depot_sonde, "src/paiement.py", registre)  # carte du fichier

    def test_pas_d_injection_hors_zone_ou_desactivee(self, depot_sonde, registre):
        a = si.distiller_bug("src/paiement.py", "bug", "c", "r", registre=registre)
        assert a.id not in self._extraire(depot_sonde, "neutre", registre)
        assert a.id not in self._extraire(depot_sonde, "payer", registre, anticorps=False)
        assert a.id in self._extraire(depot_sonde, "payer", registre)

    def test_budget_total_respecte(self, depot_sonde, registre):
        for i in range(5):
            si.distiller_bug("src/paiement.py", f"symptôme {'n' * i}", "cause " * 15, "règle " * 15,
                             registre=registre)
        for budget in (80, 200, 1200):
            sortie = self._extraire(depot_sonde, "calculer_ttc", registre, budget_tokens_max=budget)
            assert estimer_tokens(sortie) <= budget, budget
        assert "## Anticorps" in self._extraire(depot_sonde, "calculer_ttc", registre, budget_tokens_max=1200)

    def test_registre_absent_n_entrave_pas_la_sonde(self, depot_sonde, tmp_path):
        sortie = extraire_sous_graphe_impact(depot_sonde, "calculer_ttc", chemin_index=tmp_path / "i.sqlite",
                                             dossier_anticorps=tmp_path / "inexistant")
        assert "calculer_ttc" in sortie and "Anticorps" not in sortie


@pytest.mark.skipif(shutil.which("git") is None, reason="git absent")
def test_post_commit_fix_distille_un_anticorps(tmp_path):
    from src import pont_obsidian_auto as pont
    depot, cerveau = tmp_path / "depot", tmp_path / "Cerveau2"
    (depot / "src").mkdir(parents=True)
    cerveau.mkdir()
    git = lambda *a: subprocess.run(["git", *a], cwd=depot, check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("config", "user.email", "t@t")
    git("config", "user.name", "t")
    (depot / "src" / "m.py").write_text("x = 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "fix(m): x valait 0\n\nCause: valeur par défaut erronée")
    resultat = pont.executer_post_commit(str(depot), str(cerveau))
    assert resultat["anticorps"].startswith("AC-")
    registre = si.RegistreImmunitaire(cerveau / si.DOSSIER_IMMUNITAIRE)
    assert registre.obtenir(resultat["anticorps"]).cause_racine == "valeur par défaut erronée"
    assert (cerveau / si.DOSSIER_IMMUNITAIRE / si.NOM_REGISTRE).is_file()
