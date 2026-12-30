from pathlib import Path

from intrpt import workspace


def test_default_home(tmp_path):
    module = tmp_path / "src" / "intrpt" / "workspace.py"
    assert workspace.default_home(module) == Path.home() / ".intrpt" / "work"  # installed package
    (tmp_path / "pyproject.toml").write_text("")
    assert workspace.default_home(module) == tmp_path.resolve() / "work"  # source checkout
