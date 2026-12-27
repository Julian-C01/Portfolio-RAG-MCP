"""Réglages communs de pytest : le journal AI Act (v1.24), la mémoire procédurale (v1.26) et le registre des
compétences distillées (v1.37) écrivent dans un dossier temporaire, jamais dans le dépôt, tout comme celui des
hypothèses certifiées (v1.38) et le bus neuronal fédéré avec sa clé (v1.39) ; la génération GBNF (v1.27) reste
hors ligne ; le rapport de l'arène de benchmark (v1.40) ne remplace jamais celui du dépôt."""
import pytest


@pytest.fixture(autouse=True, scope="session")
def _journal_ai_act_temporaire(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("AUDIT_AI_ACT_CHEMIN", str(tmp_path_factory.mktemp("audit_ai_act") / "audit_ai_act.db"))
    mp.setenv("MEMOIRE_PROCEDURALE_CHEMIN",
              str(tmp_path_factory.mktemp("memoire_procedurale") / "memoire_procedurale.db"))  # v1.26
    mp.setenv("SYSTEME_IMMUNITAIRE_CHEMIN", str(tmp_path_factory.mktemp("systeme_immunitaire")))  # v1.33 : jamais Cerveau2
    mp.setenv("USINE_TELEMETRIE_CHEMIN", str(tmp_path_factory.mktemp("telemetrie_finops")))  # v1.35 : jamais telemetrie/ du dépôt
    mp.setenv("GBNF_MODE_HORS_LIGNE", "1")  # v1.27 : jamais d'appel au llama-server local pendant les tests
    # v1.37 : les compétences distillées pendant les tests ne vont jamais dans src/skills_distilles/
    mp.setenv("SKILLS_DISTILLES_CHEMIN", str(tmp_path_factory.mktemp("skills_distilles")))
    # v1.38 : les hypothèses synthétisées pendant les tests ne vont jamais dans src/hypotheses_certifiees/
    mp.setenv("HYPOTHESES_CERTIFIEES_CHEMIN", str(tmp_path_factory.mktemp("hypotheses_certifiees")))
    # v1.39 : le bus fédéré et sa clé de signature ne touchent jamais Cerveau2 ni le dossier personnel
    mp.setenv("BUS_FEDERE_CHEMIN", str(tmp_path_factory.mktemp("bus_federe")))
    mp.setenv("BUS_FEDERE_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_bus_federe") / "bus_federe.cle"))
    mp.delenv("BUS_FEDERE_CLE", raising=False)
    # v1.40 : l'arène de benchmark écrit son rapport Markdown hors du dépôt, jamais dans rapports/
    mp.setenv("ARENE_BENCHMARK_RAPPORT",
              str(tmp_path_factory.mktemp("arene_benchmark") / "RAPPORT_BENCHMARK_SCIENTIFIQUE.md"))
    # v1.57 : les points de reprise et leur clé de signature ne vont ni dans le dépôt ni dans le dossier personnel
    mp.setenv("USINE_TAUREAU_CHEMIN", str(tmp_path_factory.mktemp("checkpoints_taureau")))
    mp.setenv("USINE_TAUREAU_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_taureau") / "taureau.cle"))
    mp.delenv("USINE_TAUREAU_CLE", raising=False)
    # v1.58 : cages, gels et journaux des agents tiers hors du dépôt, et pas de périmètre du poste
    mp.setenv("USINE_DIOMEDE_CHEMIN", str(tmp_path_factory.mktemp("cages_diomede")))
    mp.delenv("USINE_DIOMEDE_PERIMETRE", raising=False)
    # v1.59 : la clé des passeports n'est jamais créée dans le dossier personnel
    mp.setenv("USINE_HIPPOLYTE_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_hippolyte") / "hippolyte.cle"))
    mp.delenv("USINE_HIPPOLYTE_CLE", raising=False)
    # v1.60 : clé, registre et époques de la fédération hors du dossier personnel
    mp.setenv("USINE_GERYON_DOSSIER", str(tmp_path_factory.mktemp("federation_geryon")))
    mp.delenv("USINE_GERYON_CLE", raising=False)
    # v1.61 : la clé des rapports de benchmark n'est jamais créée dans le dossier personnel
    mp.setenv("USINE_HESPERIDES_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_hesperides") / "hesperides.cle"))
    mp.delenv("USINE_HESPERIDES_CLE", raising=False)
    # v1.62 : la clé des certificats de résurrection n'est jamais créée dans le dossier personnel
    mp.setenv("USINE_CERBERE_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_cerbere") / "cerbere.cle"))
    mp.delenv("USINE_CERBERE_CLE", raising=False)
    # v1.63 : la clé des traces d'agent n'est jamais créée dans le dossier personnel
    mp.setenv("USINE_GRAPHE_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_graphe") / "graphe.cle"))
    mp.delenv("USINE_GRAPHE_CLE", raising=False)
    # v1.64 : la clé de la passerelle hors du dossier personnel, et pas de serveurs déclarés sur le poste
    mp.setenv("USINE_A2A_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_a2a") / "a2a.cle"))
    mp.delenv("USINE_A2A_CLE", raising=False)
    mp.delenv("USINE_A2A_CONFIG", raising=False)
    # v1.65 : la clé des certificats de mémoire n'est jamais créée dans le dossier personnel
    mp.setenv("USINE_MEMOIRE_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_memoire") / "memoire.cle"))
    mp.delenv("USINE_MEMOIRE_CLE", raising=False)
    # v1.66 : la clé des journaux de budget non plus
    mp.setenv("USINE_BUDGET_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_budget") / "budget.cle"))
    mp.delenv("USINE_BUDGET_CLE", raising=False)
    # v1.67 : ni la clé, ni les demandes, ni les validateurs du sas
    sas = tmp_path_factory.mktemp("sas")
    mp.setenv("USINE_SAS_CLE_CHEMIN", str(sas / "sas.cle"))
    mp.setenv("USINE_SAS_DOSSIER", str(sas / "sas"))
    mp.setenv("USINE_SAS_VALIDATEURS", str(sas / "validateurs.json"))
    mp.delenv("USINE_SAS_CLE", raising=False)
    mp.delenv("USINE_SAS_POLITIQUE", raising=False)
    # v1.68 : la clé des verdicts du tribunal non plus
    mp.setenv("USINE_TRIBUNAL_CLE_CHEMIN", str(tmp_path_factory.mktemp("cle_tribunal") / "tribunal.cle"))
    mp.delenv("USINE_TRIBUNAL_CLE", raising=False)
    # v1.69 : ni la clé ni les transactions du bac à sable, et pas la politique du poste
    bac = tmp_path_factory.mktemp("bac_sable")
    mp.setenv("USINE_BAC_SABLE_CLE_CHEMIN", str(bac / "bac_sable.cle"))
    mp.setenv("USINE_BAC_SABLE_DOSSIER", str(bac / "transactions"))
    mp.delenv("USINE_BAC_SABLE_CLE", raising=False)
    mp.delenv("USINE_BAC_SABLE_POLITIQUE", raising=False)
    # v1.70 : ni la clé, ni le journal, ni les Skills des trajectoires
    trajectoires = tmp_path_factory.mktemp("trajectoires")
    mp.setenv("USINE_TRAJECTOIRES_CLE_CHEMIN", str(trajectoires / "trajectoires.cle"))
    mp.setenv("USINE_TRAJECTOIRES_DOSSIER", str(trajectoires / "journal"))
    mp.delenv("USINE_TRAJECTOIRES_CLE", raising=False)
    # v1.71 : ni les rapports HTML du traceur
    mp.setenv("USINE_TRACES_DOSSIER", str(tmp_path_factory.mktemp("traces")))
    # v1.72 : ni la clé ni les rapports du banc d'épreuve d'agents
    arene = tmp_path_factory.mktemp("arene_agents")
    mp.setenv("USINE_ARENE_AGENTS_CLE_CHEMIN", str(arene / "arene_agents.cle"))
    mp.setenv("USINE_ARENE_AGENTS_DOSSIER", str(arene / "rapports"))
    mp.delenv("USINE_ARENE_AGENTS_CLE", raising=False)
    yield
    mp.undo()
