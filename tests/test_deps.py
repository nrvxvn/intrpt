import subprocess

import pytest

from intrpt import deps


def _git(cwd, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def upstream(tmp_path):
    up = tmp_path / "up"
    (up / "src" / "libs").mkdir(parents=True)
    (up / "src" / "Pool.sol").write_text('import "./libs/Math.sol";\nimport {IFoo} from "@acme/core/src/IFoo.sol";\ncontract Pool {}\n')
    (up / "src" / "IFoo.sol").write_text("interface IFoo {}\n")
    (up / "src" / "libs" / "Math.sol").write_text("library Math {}\n")
    _git(up, "init", "-q")
    _git(up, "add", "-A")
    _git(up, "commit", "-qm", "v1")
    _git(up, "tag", "v1.0")
    return up


def _project(tmp_path):
    w = tmp_path / "w"
    (w / "lib" / "core" / "src").mkdir(parents=True)
    (w / "lib" / "core" / "src" / "IFoo.sol").write_text("interface IFoo {}\n")  # the verified file: must win
    (w / "foundry.toml").write_text('[profile.default]\nremappings = [":@acme/core/=lib/core/"]\n')
    return w


ERR = 'Unable to resolve imports:\n      "@acme/core/src/Pool.sol" in "/x/test/T.t.sol"\nwith remappings:\n'


def test_missing_imports_parsed():
    assert deps.missing_imports(ERR) == ["@acme/core/src/Pool.sol"]
    assert deps.missing_imports("some other error") == []


def test_closure_copied_exact_ref_and_no_overwrite(tmp_path, upstream):
    w = _project(tmp_path)
    added = deps.resolve_missing(w, ERR, allowlist={"core": upstream.as_posix()}, cache=tmp_path / "cache", log=lambda *_: None)
    assert sorted(added) == ["lib/core/src/Pool.sol", "lib/core/src/libs/Math.sol"]  # IFoo already there: not re-added
    assert (w / "lib/core/src/IFoo.sol").read_text() == "interface IFoo {}\n"
    assert deps.pick_ref(upstream, {"src/IFoo.sol": w / "lib/core/src/IFoo.sol"}) == ("v1.0", True)


def test_not_allowlisted_is_refused(tmp_path):
    w = _project(tmp_path)
    with pytest.raises(deps.DepsError, match="not allowlisted"):
        deps.resolve_missing(w, ERR, allowlist={}, cache=tmp_path / "c")


def test_path_traversal_refused(tmp_path):
    w = _project(tmp_path)
    (w / "foundry.toml").write_text('[profile.default]\nremappings = [":@acme/=lib/core/../../"]\n')
    with pytest.raises(deps.DepsError, match="outside lib"):
        deps.resolve_missing(w, 'Unable to resolve imports:\n  "@acme/x.sol" in "f"\n', allowlist={"core": "x"}, cache=tmp_path / "c")


def test_nested_lib_belongs_to_the_innermost_name():
    assert deps.split_lib("lib/v4-core/lib/openzeppelin-contracts/contracts/X.sol") == ("openzeppelin-contracts", "contracts/X.sol", "lib/v4-core/lib/openzeppelin-contracts")
    assert deps.split_lib("lib/core/src/Pool.sol") == ("core", "src/Pool.sol", "lib/core")
    assert deps.split_lib("src/A.sol") is None
