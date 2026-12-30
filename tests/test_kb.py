import shutil

import pytest

from intrpt.evm import kb



@pytest.fixture
def kbdir(tmp_path):
    d = tmp_path / "knowledge"
    shutil.copytree(kb.KB_DIR / "classes", d / "classes")
    return d


def test_all_shipped_classes_validate():
    classes = kb.load_classes()
    assert len(classes) >= 40
    assert len({c.id for c in classes}) == len(classes)
    assert all(c.status == "active" and c.invariants for c in classes)


def test_select_prefers_protocol_specific_classes_within_budget(kbdir):
    text, ids = kb.select(["vault"], max_chars=8000, kb=kbdir)
    assert len(text) <= 8000
    assert "vault_first_depositor_inflation" in ids
    assert "crosschain_message_verification" not in ids  # bridge-only
