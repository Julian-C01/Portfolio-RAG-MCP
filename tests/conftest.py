"""Réglages communs de pytest : le journal AI Act (v1.24) et la mémoire procédurale (v1.26) écrivent
dans un dossier temporaire, jamais dans le dépôt ; la génération GBNF (v1.27) reste hors ligne."""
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
    yield
    mp.undo()
