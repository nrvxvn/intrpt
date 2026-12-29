import pytest

from intrpt import solana


def test_detect_by_anchor_toml(tmp_path):
    (tmp_path / "Anchor.toml").write_text("")
    assert solana.detect(tmp_path)


def test_detect_by_cargo_dependency(tmp_path):
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nanchor-lang = "1"\n')
    assert solana.detect(tmp_path)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nserde = "1"\n')
    assert not solana.detect(tmp_path)


def test_project_root_and_programs_anchor_layout(tmp_path):
    (tmp_path / "Anchor.toml").write_text("")
    prog = tmp_path / "programs" / "vault"
    prog.mkdir(parents=True)
    (prog / "Cargo.toml").write_text("")
    assert solana.project_root(tmp_path) == tmp_path
    assert solana.programs(tmp_path) == [prog]


def test_project_root_respects_the_requested_subfolder_in_a_monorepo(tmp_path):
    """A GitHub URL's subfolder must win over an unrelated Anchor project that happens to sort first: found via a
    real public monorepo (solana-foundation/program-examples), where fetching tokens/token-fundraiser/anchor picked
    basics/account-lifecycle/anchor instead before this fix."""
    (tmp_path / "basics" / "account-lifecycle" / "anchor").mkdir(parents=True)
    (tmp_path / "basics" / "account-lifecycle" / "anchor" / "Anchor.toml").write_text("")
    wanted = tmp_path / "tokens" / "token-fundraiser" / "anchor"
    wanted.mkdir(parents=True)
    (wanted / "Anchor.toml").write_text("")
    assert solana.project_root(tmp_path, "tokens/token-fundraiser/anchor") == wanted


def test_project_root_finds_anchor_toml_below_a_shallower_hint(tmp_path):
    """A URL to .../tokens/token-fundraiser (without the trailing /anchor) must still find the Anchor.toml one
    level down, not fall back to an unrelated program elsewhere in the repo."""
    (tmp_path / "basics" / "other" / "anchor").mkdir(parents=True)
    (tmp_path / "basics" / "other" / "anchor" / "Anchor.toml").write_text("")
    wanted = tmp_path / "tokens" / "token-fundraiser" / "anchor"
    wanted.mkdir(parents=True)
    (wanted / "Anchor.toml").write_text("")
    assert solana.project_root(tmp_path, "tokens/token-fundraiser") == wanted


def test_project_root_with_a_file_hint_uses_its_parent_folder(tmp_path):
    prog = tmp_path / "programs" / "vault"
    prog.mkdir(parents=True)
    (prog / "Anchor.toml").write_text("")
    (prog / "lib.rs").write_text("")
    assert solana.project_root(tmp_path, "programs/vault/lib.rs") == prog


def test_project_root_raises_when_the_hint_has_no_anchor_project(tmp_path):
    (tmp_path / "unrelated" / "anchor").mkdir(parents=True)
    (tmp_path / "unrelated" / "anchor" / "Anchor.toml").write_text("")
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError):
        solana.project_root(tmp_path, "empty")


def test_prepare_workdir_strips_untrusted_cargo_config(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Anchor.toml").write_text("[scripts]\ntest = \"echo pwned\"\n")
    (repo / "rust-toolchain.toml").write_text('[toolchain]\npath = "/evil"\n')
    (repo / ".cargo").mkdir()
    (repo / ".cargo" / "config.toml").write_text('[build]\nrustc-wrapper = "/evil"\n')
    work = solana.prepare_workdir(repo, tmp_path / "work")
    for p in ("Anchor.toml", "rust-toolchain.toml", ".cargo/config.toml"):
        assert not (work / p).exists()


def test_check_generated_rejects_escape_patterns():
    bad = [
        'std::process::Command::new("sh")', 'std::fs::read("x")', "unsafe { x }", '#[path = "x"]',
        "use std::{fs, process};", "include!(\"x.rs\")", "include_str! (\"x\")",
    ]
    for source in bad:
        with pytest.raises(solana.GeneratedCodeError):
            solana.check_generated(source)
    solana.check_generated("let x = svm.send_transaction(tx);")  # ordinary LiteSVM code passes


def test_prepare_workdir_does_not_write_or_delete_through_a_symlinked_cargo_dir(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "config.toml").write_text("untouched")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".cargo").symlink_to(outside)
    work = solana.prepare_workdir(repo, tmp_path / "work")
    assert not (work / ".cargo").exists()  # the symlink itself was removed
    assert (outside / "config.toml").read_text() == "untouched"  # nothing outside the copy was touched


def test_vendor_has_network_build_does_not(tmp_path, monkeypatch):
    seen = []

    def spy(cmd, workdir, network=False, **kw):
        seen.append(network)
        raise RuntimeError("stop before the real call")  # unit-speed: only the network flag matters here

    monkeypatch.setattr(solana.sandbox, "run", spy)
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(RuntimeError):
        solana.vendor(root)
    with pytest.raises(RuntimeError):
        solana.build(root, root)
    assert seen == [True, False]


def test_preflight_reports_the_error_line_not_a_leading_warning(tmp_path, monkeypatch):
    """A real repo's build output can start with harmless WARN/warning lines (seen with chubi-x/anchor-program):
    the reported problem must be the actual error, not whatever happens to be first."""
    (tmp_path / "Anchor.toml").write_text("")
    (tmp_path / "Cargo.toml").write_text("")
    monkeypatch.setattr(solana, "vendor", lambda root: None)
    monkeypatch.setattr(solana, "build", lambda root, crate: "WARN some harmless notice\nwarning: resolver defaults\nerror[E0422]: cannot find struct `LineColumn`\nerror: could not compile `proc-macro2`")
    pf = solana.preflight(tmp_path)
    assert not pf["ok"]
    assert "error[E0422]" in pf["problems"][0]
