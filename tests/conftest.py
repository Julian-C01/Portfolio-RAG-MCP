"""Réglages communs de pytest : le journal AI Act (v1.24) écrit dans un dossier temporaire, jamais dans le dépôt."""
import pytest


@pytest.fixture(autouse=True, scope="session")
def _journal_ai_act_temporaire(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("AUDIT_AI_ACT_CHEMIN", str(tmp_path_factory.mktemp("audit_ai_act") / "audit_ai_act.db"))
    yield
    mp.undo()
