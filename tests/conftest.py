"""Réglages communs de pytest : le journal AI Act (v1.24) et la mémoire procédurale (v1.26) écrivent
dans un dossier temporaire, jamais dans le dépôt."""
import pytest


@pytest.fixture(autouse=True, scope="session")
def _journal_ai_act_temporaire(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("AUDIT_AI_ACT_CHEMIN", str(tmp_path_factory.mktemp("audit_ai_act") / "audit_ai_act.db"))
    mp.setenv("MEMOIRE_PROCEDURALE_CHEMIN",
              str(tmp_path_factory.mktemp("memoire_procedurale") / "memoire_procedurale.db"))  # v1.26
    yield
    mp.undo()
