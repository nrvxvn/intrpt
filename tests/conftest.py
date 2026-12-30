import pytest

from intrpt import cli


@pytest.fixture(autouse=True)
def no_tool_check(monkeypatch):
    """CLI tests fake the tools: they must not depend on Docker or `claude` being installed."""
    monkeypatch.setattr(cli, "_require", lambda **kw: None)
