import json
import tomllib

import pytest
from typer.testing import CliRunner

from intrpt import cli, deps, sources, workspace
from intrpt.evm import chain
from intrpt.cli import app

run = CliRunner().invoke
REQUIRE = cli._require  # the real one: conftest.py replaces it in every test
ADDR = "0x" + "ab" * 20


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, "HOME", tmp_path / "work")
    return tmp_path / "work"


def _detail(path="contracts/A.sol", version="0.8.24+commit.abc", language="Solidity", proxy=None):
    return {"sources": {path: {"content": "contract A {}"}}, "compilation": {"language": language, "compilerVersion": version, "name": "A"},
            "metadata": {"settings": {"optimizer": {"enabled": True, "runs": 200}, "remappings": ["@x/=lib/x/"]}},
            "proxyResolution": proxy or {"isProxy": False}}


def test_reference_forms(tmp_path):
    assert sources.parse(f"base:{ADDR}")["chain_id"] == 8453
    assert sources.parse(f"42161:{ADDR}")["slug"] == "arbitrum-abababab"
    assert sources.parse(f"https://etherscan.io/address/{ADDR}#code")["chain_id"] == 1
    gh = sources.parse("https://github.com/Org/Repo/blob/main/src/V.sol")
    assert (gh["kind"], gh["url"], gh["ref"], gh["path"]) == ("github", "https://github.com/Org/Repo", "main", "src/V.sol")
    (tmp_path / "V.sol").write_text("contract V {}")
    assert sources.parse(str(tmp_path / "V.sol"))["kind"] == "local"
    for bad in ("nope", f"mars:{ADDR}", f"https://example.com/address/{ADDR}", "file:///etc/passwd"):
        with pytest.raises(ValueError):
            sources.parse(bad)


def test_two_subfolders_of_one_monorepo_get_different_slugs(tmp_path):
    """Two fetches of the same owner/repo but a different subfolder path must not collide on one slug -- they are
    different targets (different root/package_hint, different build), and sharing one work/<slug> directory would
    mix their target.json/spend.json/poc/ together."""
    a = sources.parse("https://github.com/aptos-labs/aptos-core/tree/main/aptos-move/move-examples/fungible_asset")
    b = sources.parse("https://github.com/aptos-labs/aptos-core/tree/main/aptos-move/move-examples/token_objects")
    root = sources.parse("https://github.com/aptos-labs/aptos-core")
    assert len({a["slug"], b["slug"], root["slug"]}) == 3


def test_a_long_path_does_not_collide_after_slug_truncation(tmp_path):
    """`workspace.slugify` truncates at 60 characters: two long, similarly-prefixed paths must still get distinct
    slugs (a real shape -- deep monorepo subfolders sharing a long common prefix)."""
    prefix = "a" * 80
    a = sources.parse(f"https://github.com/org/repo/tree/main/{prefix}/one")
    b = sources.parse(f"https://github.com/org/repo/tree/main/{prefix}/two")
    assert a["slug"] != b["slug"]


def test_project_from_sources_skips_unsafe_paths(tmp_path):
    d = _detail()
    d["sources"]["/Users/x/repo/B.sol"] = {"content": "contract B {}"}
    chain.write_project([d], tmp_path / "p")
    assert (tmp_path / "p" / "contracts" / "A.sol").exists() and (tmp_path / "p" / "_abs" / "Users" / "x" / "repo" / "B.sol").exists()
    d["sources"]["../evil.sol"] = {"content": "x"}
    with pytest.raises(ValueError, match="unusable"):
        chain.write_project([d], tmp_path / "q")
    assert not (tmp_path / "evil.sol").exists()
    cfg = tomllib.loads((tmp_path / "p" / "foundry.toml").read_text())["profile"]["default"]
    assert (cfg["solc"], cfg["optimizer"], cfg["remappings"]) == ("0.8.24", True, ["@x/=lib/x/", "/Users/=_abs/Users/"])


def test_old_solc_and_vyper_are_not_pinned(tmp_path):
    chain.write_project([_detail(version="0.6.12+commit.x"), _detail("B.vy", "0.3.10+commit.x", "Vyper")], tmp_path / "p")
    cfg = tomllib.loads((tmp_path / "p" / "foundry.toml").read_text())["profile"]["default"]
    assert "solc" not in cfg and (tmp_path / "p" / "B.vy").exists()


def test_proxy_is_followed_to_its_implementation():
    impl = "0x" + "cd" * 20
    top = _detail("Proxy.sol", proxy={"isProxy": True, "proxyType": "EIP1967Proxy", "implementations": [{"address": impl}]})
    get = lambda url: _detail() if impl in url else top  # noqa: E731
    details, info = chain.resolve(1, ADDR, get=get)
    assert [list(d["sources"]) for d in details] == [["contracts/A.sol"], ["Proxy.sol"]] and info["implementations"] == [impl]


def test_unverified_contract_is_an_error():
    with pytest.raises(ValueError, match="not verified"):
        chain.contract(1, ADDR, get=lambda url: {"match": None})


def test_sourcify_bad_request_shows_its_own_message_not_the_bare_http_status():
    import io
    import urllib.error

    body = io.BytesIO(json.dumps({"message": "Invalid address: not-an-address"}).encode())
    err = urllib.error.HTTPError("u", 400, "Bad Request", {}, body)

    def boom(url):
        raise err

    with pytest.raises(ValueError, match="Invalid address: not-an-address"):
        chain.contract(1, ADDR, get=boom)


def test_loose_file_becomes_a_project_with_its_imports(tmp_path, monkeypatch):
    src = tmp_path / "proj"
    (src / "a").mkdir(parents=True)
    (src / "a" / "V.sol").write_text('import "../L.sol";\ncontract V {}')
    (src / "L.sol").write_text("library L {}")
    (src / "other.sol").write_text("contract O {}")
    monkeypatch.setattr(sources.forge, "ensure_npm", lambda root: None)
    meta = sources.fetch(str(src / "a" / "V.sol"), log=lambda *_: None)
    repo = workspace.tdir(meta["slug"]) / "repo"
    assert (repo / "src" / "a" / "V.sol").is_file() and (repo / "src" / "L.sol").is_file() and not (repo / "src" / "other.sol").exists()
    assert meta["generated_config"] and tomllib.loads((repo / "foundry.toml").read_text())["profile"]["default"]["src"] == "src"


def test_local_directory_leaves_secrets_and_the_original_alone(tmp_path, monkeypatch):
    src = tmp_path / "hh"
    (src / "contracts").mkdir(parents=True)
    (src / "contracts" / "V.sol").write_text("contract V {}")
    (src / "package.json").write_text("{}")
    (src / ".env").write_text("KEY=placeholder")
    monkeypatch.setattr(sources.forge, "ensure_npm", lambda root: None)
    meta = sources.fetch(str(src), log=lambda *_: None)
    repo = workspace.tdir(meta["slug"]) / "repo"
    assert not (repo / ".env").exists() and not (src / "foundry.toml").exists()
    assert tomllib.loads((repo / "foundry.toml").read_text())["profile"]["default"]["src"] == "contracts"


def test_a_folder_without_contracts_is_refused(tmp_path):
    (tmp_path / "x").mkdir()
    with pytest.raises(ValueError, match="no supported project"):
        sources.project_root(tmp_path / "x")


def test_commands_on_an_unfetched_target_say_what_to_do():
    for cmd in ("audit", "poc"):
        r = run(app, [cmd, "nothing"])
        assert r.exit_code == 1 and "has not been fetched" in r.output and "intrpt fetch" in r.output


def test_status_follows_the_steps_and_sums_the_spend(home):
    assert run(app, ["status"]).exit_code == 1
    workspace.save_meta("a", {"slug": "a", "ref": "r", "root": "."})
    assert workspace.next_action("a") == "intrpt fetch r"
    (home / "a" / "repo").mkdir()
    assert workspace.next_action("a") == "intrpt audit a" and workspace.local_status("a") == "fetched"
    (home / "a" / "audit").mkdir()
    (home / "a" / "audit" / "audit.json").write_text(json.dumps([{"status": "candidate"}, {"status": "dismissed"}]))
    assert workspace.next_action("a") == "intrpt poc a" and workspace.local_status("a") == "audit: 1 candidates"
    (home / "a" / "poc").mkdir()
    (home / "a" / "poc" / "x.json").write_text(json.dumps({"status": "candidate"}))
    assert workspace.next_action("a") == "intrpt poc a --validate"
    (home / "a" / "poc" / "x.json").write_text(json.dumps({"status": "verified"}))
    assert workspace.next_action("a") == "-" and workspace.local_status("a") == "poc: 1 verified"
    workspace.add_spend("a", "audit", 1.5)
    workspace.add_spend("a", "audit", 0.25)
    r = run(app, ["status"])
    assert workspace.spent("a") == {"audit": 1.75} and "$" not in r.output  # recorded, not shown


def test_slug_is_a_safe_folder_name():
    for bad in ("../x", "a/b", "", "A b"):
        with pytest.raises(ValueError):
            workspace.tdir(bad)


def test_nothing_outside_the_project_reaches_the_model(tmp_path):
    from intrpt import files

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (tmp_path / "secret.sol").write_text("SECRET")
    (repo / "src" / "link.sol").symlink_to(tmp_path / "secret.sol")
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    assert "SECRET" not in files.render_files(repo, files.collect_files(repo))
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = ".."\n')
    with pytest.raises(ValueError, match="outside"):
        files.collect_files(repo)


def test_loose_file_cannot_pull_files_from_elsewhere(tmp_path):
    (tmp_path / "far.sol").write_text("contract Far {}")
    d = tmp_path / "proj" / "a"
    d.mkdir(parents=True)
    (tmp_path / "proj" / ".git").mkdir()
    (d / "V.sol").write_text('import "../../far.sol";\ncontract V {}')
    assert sources._closure(d / "V.sol") == [d / "V.sol"]


def test_rm_deletes_the_target_and_reaps_its_containers(home, monkeypatch):
    from intrpt import sandbox

    workspace.save_meta("a", {"slug": "a"})
    killed = []
    monkeypatch.setattr(sandbox, "cleanup", lambda name: killed.append(name))
    assert run(app, ["rm", "a", "--yes"]).exit_code == 0
    assert killed == ["a"] and not workspace.tdir("a").exists()
    assert run(app, ["rm", "ghost", "--yes"]).exit_code == 1


def test_rm_all_deletes_every_target_and_reaps_each_one_s_containers(home, monkeypatch):
    from intrpt import sandbox

    workspace.save_meta("a", {"slug": "a"})
    workspace.save_meta("b", {"slug": "b"})
    killed = []
    monkeypatch.setattr(sandbox, "cleanup", lambda name: killed.append(name))
    monkeypatch.setattr(sandbox, "cleanup_all", lambda keep: 0)
    assert run(app, ["rm", "--all", "--yes"]).exit_code == 0
    assert sorted(killed) == ["a", "b"]
    assert not workspace.tdir("a").exists() and not workspace.tdir("b").exists()


def test_rm_all_deletes_half_fetched_folders_and_skips_busy_ones(home, monkeypatch):
    from intrpt import sandbox

    (workspace.tdir("half") / "repo").mkdir(parents=True)
    (workspace.HOME / ".tmp").mkdir()
    workspace.save_meta("busy", {"slug": "busy"})
    monkeypatch.setattr(sandbox, "cleanup", lambda name: None)
    kept = []
    monkeypatch.setattr(sandbox, "cleanup_all", lambda keep: kept.append(keep) or 0)
    with workspace.lock("busy"):
        assert run(app, ["rm", "--all", "--yes"]).exit_code == 0
    assert kept == [{"busy"}] and not workspace.tdir("half").exists()
    assert workspace.tdir("busy").exists() and (workspace.HOME / ".tmp").exists()


def test_poc_and_a_failed_fetch_leave_no_folder_behind(home, monkeypatch):
    def boom(*a, **k):
        with pytest.raises(workspace.TargetBusy), workspace.lock("proj"):
            pass
        raise RuntimeError("download failed")

    (home.parent / "proj").mkdir()
    monkeypatch.setattr(sources, "fetch", boom)
    assert run(app, ["fetch", str(home.parent / "proj")]).exit_code == 1
    assert run(app, ["poc", "ghost"]).exit_code == 1
    assert not workspace.tdir("proj").exists() and not workspace.tdir("ghost").exists()


def test_rm_without_a_name_or_all_fails_clearly(home):
    assert run(app, ["rm", "--yes"]).exit_code == 1


def test_audit_does_not_replan_on_a_legacy_bare_commit_stamp_with_unchanged_code(home, monkeypatch):
    """Before the commit:root stamp fix, the stamp file held just the commit hash. The very first `audit` after
    that fix must not mistake its own, differently-formatted-but-matching old stamp for "the code changed" --
    confirmed live against a real target: it silently replanned (fewer, different hypotheses) though nothing had
    changed, the day this stamp format changed."""
    from intrpt import cli
    from intrpt.evm import audit as audit_mod

    meta = {"slug": "a", "commit": "deadbeef", "root": ".", "ecosystem": "evm"}
    workspace.save_meta("a", meta)
    run_dir = workspace.tdir("a") / "audit"
    run_dir.mkdir(parents=True)
    (run_dir / "hypotheses.json").write_text('[{"id": "x"}]')
    (run_dir / "commit").write_text("deadbeef")  # legacy format: no ":root" suffix

    monkeypatch.setattr(cli, "repo_root", lambda slug, meta: workspace.tdir(slug))
    monkeypatch.setattr(audit_mod, "run", lambda *a, **kw: [])
    monkeypatch.setattr(audit_mod, "write_report", lambda *a, **kw: None)
    monkeypatch.setattr(workspace, "add_spend", lambda *a, **kw: None)

    cli._audit_locked("a", meta, "", 0, False)

    assert (run_dir / "hypotheses.json").read_text() == '[{"id": "x"}]'  # untouched, not replaced with .previous.json
    assert not (run_dir / "hypotheses.previous.json").exists()
    assert (run_dir / "commit").read_text() == "deadbeef:."  # upgraded to the new format for next time


def test_audit_does_replan_when_the_commit_actually_changed(home, monkeypatch):
    from intrpt import cli
    from intrpt.evm import audit as audit_mod

    meta = {"slug": "a", "commit": "newcommit", "root": ".", "ecosystem": "evm"}
    workspace.save_meta("a", meta)
    run_dir = workspace.tdir("a") / "audit"
    run_dir.mkdir(parents=True)
    (run_dir / "hypotheses.json").write_text('[{"id": "x"}]')
    (run_dir / "commit").write_text("oldcommit:.")

    monkeypatch.setattr(cli, "repo_root", lambda slug, meta: workspace.tdir(slug))
    monkeypatch.setattr(audit_mod, "run", lambda *a, **kw: [])
    monkeypatch.setattr(audit_mod, "write_report", lambda *a, **kw: None)
    monkeypatch.setattr(workspace, "add_spend", lambda *a, **kw: None)

    cli._audit_locked("a", meta, "", 0, False)

    assert (run_dir / "hypotheses.previous.json").exists()


def test_purge_command_reports_what_was_removed(monkeypatch):
    from intrpt import sandbox

    monkeypatch.setattr(sandbox, "purge", lambda: ["image intrpt-sandbox:abc", f"volume {sandbox.SVM_VOLUME}"])
    result = run(app, ["purge", "--yes"])
    assert result.exit_code == 0 and "intrpt-sandbox:abc" in result.output and sandbox.SVM_VOLUME in result.output


def test_purge_command_with_nothing_to_remove(monkeypatch):
    from intrpt import sandbox

    monkeypatch.setattr(sandbox, "purge", lambda: [])
    result = run(app, ["purge", "--yes"])
    assert result.exit_code == 0 and "nothing to remove" in result.output


def test_lock_refuses_a_second_concurrent_run_on_the_same_target(home):
    """Two `audit`/`poc` runs on the same target sharing one scratch path (`run_dir/.work2`-style) can corrupt
    each other, not just waste quota -- confirmed by hand running two `intrpt audit` on the same target at once."""
    with workspace.lock("a"):
        with pytest.raises(workspace.TargetBusy):
            with workspace.lock("a"):
                pass


def test_lock_does_not_block_a_different_target(home):
    with workspace.lock("a"):
        with workspace.lock("b"):  # must not raise: different targets, different lock files
            pass


def test_lock_is_released_after_the_block_so_a_later_run_can_proceed(home):
    with workspace.lock("a"):
        pass
    with workspace.lock("a"):  # must not raise: the first lock was released
        pass


def test_tempdir_lands_under_its_target_for_rm_to_catch(home):
    workspace.save_meta("a", {"slug": "a"})
    t = workspace.tempdir("x-", near=workspace.tdir("a") / "repo")
    assert t.is_relative_to(workspace.tdir("a"))
    t2 = workspace.tempdir("y-")
    assert not t2.is_relative_to(workspace.tdir("a"))


def test_strip_escaping_symlinks_removes_a_file_symlink_that_reads_outside_the_repo(tmp_path):
    """A malicious repo could ship e.g. `sources/x.move` symlinked to `~/.ssh/id_rsa`: every later read of the
    snapshot (file_index, read_files, triage_files) opens it and follows the link straight into the model prompt."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("SECRET_HOST_DATA")
    repo = tmp_path / "repo"
    (repo / "sources").mkdir(parents=True)
    (repo / "sources" / "evil.move").symlink_to(outside / "secret.txt")
    (repo / "sources" / "evil2.move").symlink_to(repo.parent / ".." / ".." / ".." / "etc" / "passwd")
    (repo / "sources" / "legit.move").write_text("module a::b {}")

    removed = sources.strip_escaping_symlinks(repo)

    assert set(removed) == {"sources/evil.move", "sources/evil2.move"}
    assert not (repo / "sources" / "evil.move").exists()
    assert not (repo / "sources" / "evil2.move").exists()
    assert (repo / "sources" / "legit.move").read_text() == "module a::b {}"


def test_strip_escaping_symlinks_keeps_an_internal_symlink_but_removes_an_escaping_directory_one(tmp_path):
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "private_key").write_text("SENSITIVE")
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (repo / "b").mkdir()
    (repo / "a" / "real.txt").write_text("inside-ok")
    (repo / "b" / "link_inside.txt").symlink_to(repo / "a" / "real.txt")
    (repo / "b" / "escape_dir").symlink_to(outside_dir)

    removed = sources.strip_escaping_symlinks(repo)

    assert removed == ["b/escape_dir"]
    assert (repo / "b" / "link_inside.txt").read_text() == "inside-ok"
    assert not (repo / "b" / "escape_dir").exists()


def test_strip_escaping_symlinks_removes_a_dangling_symlink_pointing_outside(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "dangling.move").symlink_to(tmp_path / "outside" / "does_not_exist")

    removed = sources.strip_escaping_symlinks(repo)

    assert removed == ["dangling.move"]


def test_strip_escaping_symlinks_does_not_crash_on_a_symlink_loop(tmp_path):
    """A true loop can never successfully resolve to real content either way (dereferencing it raises the same
    way for intrpt as for the attacker), so it is not a confidentiality risk -- the one thing that matters is that
    it does not crash the whole scan and take every other file's check down with it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "loop_a").symlink_to(repo / "loop_b")
    (repo / "loop_b").symlink_to(repo / "loop_a")
    (repo / "legit.move").write_text("module a::b {}")

    sources.strip_escaping_symlinks(repo)  # must not raise

    assert (repo / "legit.move").read_text() == "module a::b {}"


def test_a_missing_tool_stops_the_command_before_it_does_anything(home, monkeypatch):
    from intrpt import sandbox

    def no_docker():
        raise sandbox.SandboxError("docker not found")

    monkeypatch.setattr(cli, "_require", REQUIRE)
    monkeypatch.setattr(sandbox, "require_docker", no_docker)
    monkeypatch.setattr(sources, "fetch", lambda *a, **k: pytest.fail("fetched without docker"))
    r = run(app, ["fetch", str(home.parent)])
    assert r.exit_code == 1 and "docker not found" in r.output and not home.exists()


@pytest.mark.parametrize("flag", ["--attempts", "--turns"])
def test_both_spellings_of_the_attempts_option_are_accepted(flag, home, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_audit", lambda slug, model, hypotheses, replan, turns: seen.append(turns) or 0)
    assert run(app, ["audit", "x", flag, "3"]).exit_code == 0 and seen == [3]


def test_host_mode_does_not_require_docker(monkeypatch):
    from intrpt import sandbox

    monkeypatch.setenv("INTRPT_NO_SANDBOX", "1")
    monkeypatch.setattr(sandbox, "require_docker", lambda: pytest.fail("host mode asked for docker"))
    REQUIRE()


def test_a_failed_refetch_keeps_the_snapshot_and_a_failed_first_fetch_leaves_nothing(home, monkeypatch):
    def fail_midway(url, dest, *a, **k):
        (dest / ".git").mkdir(parents=True)  # what a real clone leaves when the ref does not exist
        raise RuntimeError("git fetch: couldn't find remote ref nope")

    monkeypatch.setattr(sources, "clone", fail_midway)
    url = "https://github.com/org/name"
    assert run(app, ["fetch", url]).exit_code == 1
    assert not workspace.tdir("org-name").exists()

    repo = workspace.tdir("org-name") / "repo"
    repo.mkdir(parents=True)
    (repo / "A.sol").write_text("contract A {}")
    workspace.save_meta("org-name", {"slug": "org-name", "commit": "abc"})
    assert run(app, ["fetch", url]).exit_code == 1
    assert (repo / "A.sol").exists() and not repo.with_name("repo.new").exists()


def test_github_urls_without_a_scheme_and_commit_urls_are_read():
    sha = "a" * 40
    assert sources.parse("github.com/org/name")["url"] == "https://github.com/org/name"
    assert sources.parse(f"https://github.com/org/name/commit/{sha}")["ref"] == sha


@pytest.mark.parametrize("ref, words", [("0x" + "ab" * 20, "which chain"), ("https://github.com/org/name/pull/1", "/commit/ URL")])
def test_a_reference_that_cannot_be_read_says_what_to_give(ref, words):
    with pytest.raises(ValueError, match=words):
        sources.parse(ref)


def test_a_branch_with_a_slash_is_told_apart_from_the_folder(monkeypatch):
    monkeypatch.setattr(sources, "_git", lambda *a, **k: "s\trefs/heads/release\ns\trefs/heads/release/v5\ns\trefs/tags/v1^{}")
    assert sources.split_ref("u", "release", "v5/contracts") == ("release/v5", "contracts")
    assert sources.split_ref("u", "v1", "src") == ("v1", "src")
    assert sources.split_ref("u", "nope", "src") == ("nope", "src")


def test_a_missing_folder_or_a_short_sha_is_refused(home, monkeypatch):
    monkeypatch.setattr(sources, "clone", lambda url, dest, *a, **k: dest.mkdir(parents=True) or "c" * 40)
    monkeypatch.setattr(sources, "split_ref", lambda url, ref, path: (ref, path))
    with pytest.raises(ValueError, match="has no 'nope'"):
        sources.fetch("https://github.com/org/name/tree/main/nope")
    with pytest.raises(ValueError, match="40-character"):
        sources.fetch("https://github.com/org/name", commit="deadbeef")


def test_only_what_the_deployed_contract_imports_is_kept(tmp_path):
    d = _detail()
    d["sources"] = {
        "contracts/A.sol": {"content": 'import {B} from "./B.sol";\nimport "@x/L.sol";\ncontract A {}'},
        "contracts/B.sol": {"content": "contract B {}"},
        "lib/x/L.sol": {"content": "library L {}"},
        "contracts/test/Mock.sol": {"content": 'import "@missing/M.sol";'},
        "contracts/test/UsesMock.sol": {"content": 'import "./Mock.sol";'},
        "contracts/Extra.sol": {"content": 'import "./B.sol";'},
    }
    d["compilation"]["fullyQualifiedName"] = "contracts/A.sol:A"
    chain.write_project([d], tmp_path / "p")
    kept = sorted(f.relative_to(tmp_path / "p").as_posix() for f in (tmp_path / "p").rglob("*.sol"))
    assert kept == ["contracts/A.sol", "contracts/B.sol", "lib/x/L.sol"]
    d["sources"]["contracts/B.sol"] = {"content": 'import "@missing/M.sol";'}  # an import we cannot follow: drop nothing
    chain.write_project([d], tmp_path / "q")
    assert len(list((tmp_path / "q").rglob("*.sol"))) == 6


def test_every_default_remapping_has_a_matching_allowlist_entry():
    """to_path() builds a lib/<name>/... path from a remapping; deps.split_lib() then needs <name> to be an
    ALLOWLIST key, or a perfectly valid remapping still can't fetch the file (ALLOWLIST and DEFAULT_REMAPPINGS
    must grow together, see CLAUDE.md's deps.py note)."""
    for remap in sources.DEFAULT_REMAPPINGS:
        _, target = remap.split("=", 1)
        split = deps.split_lib(target + "x.sol")
        assert split is not None, remap
        assert split[0] in deps.ALLOWLIST, f"{remap}: {split[0]!r} missing from deps.ALLOWLIST"


@pytest.mark.parametrize(
    "imp, rel",
    [
        ("@morpho-org/morpho-blue/src/interfaces/IMorpho.sol", "src/interfaces/IMorpho.sol"),
        ("@balancer-labs/v2-interfaces/contracts/vault/IVault.sol", "pkg/interfaces/contracts/vault/IVault.sol"),
        ("@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol", "contracts/src/v0.8/interfaces/AggregatorV3Interface.sol"),
        ("@layerzerolabs/solidity-examples/contracts/lzApp/NonblockingLzApp.sol", "contracts/lzApp/NonblockingLzApp.sol"),
        ("@pythnetwork/pyth-sdk-solidity/IPyth.sol", "IPyth.sol"),
    ],
)
def test_new_library_imports_resolve_to_the_real_upstream_path(imp, rel):
    """Each new DEFAULT_REMAPPINGS/ALLOWLIST pair, checked against the real import path used in verified contracts
    and the real file layout of the upstream repo (not guessed: deps.py's own rule)."""
    maps = sorted((m.split("=", 1) for m in sources.DEFAULT_REMAPPINGS), key=lambda p: -len(p[0]))
    path = deps.to_path(imp, maps)
    assert path is not None, f"no remapping resolves {imp!r}"
    _, got_rel, _ = deps.split_lib(path)
    assert got_rel == rel


def test_uploaded_package_folders_get_a_remapping(tmp_path):
    d = _detail()
    d["sources"] = {"contracts/A.sol": {"content": 'import "@oz/T.sol";\nimport "@x/L.sol";\ncontract A {}'}, "@oz/T.sol": {"content": "contract T {}"}}
    chain.write_project([d], tmp_path / "p")
    remaps = tomllib.loads((tmp_path / "p" / "foundry.toml").read_text())["profile"]["default"]["remappings"]
    assert remaps == ["@x/=lib/x/", "@oz/=@oz/"]
