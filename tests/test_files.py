from intrpt.files import collect_files


def test_src_dot_skips_deps(tmp_path):
    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "."\n')
    for f in ("A.sol", "contracts/B.sol", "lib/forge-std/src/Vm.sol", "test/T.t.sol"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("contract X {}")
    assert [p.name for p in collect_files(tmp_path)] == ["A.sol", "B.sol"]


def test_generated_forge_docs_are_not_context(tmp_path):
    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    for f, body in (("src/A.sol", "contract A {}"), ("docs/guide.md", "guide"), ("docs/src/src/A.sol/contract.A.md", "generated"), ("README.md", "r")):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text(body)
    assert [p.relative_to(tmp_path).as_posix() for p in collect_files(tmp_path)] == ["src/A.sol", "README.md", "docs/guide.md"]


def test_triage_files_shows_everything_when_it_fits_and_imports_only_when_not(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
    (tmp_path / "README.md").write_text("readme")
    (tmp_path / "src" / "Vault.sol").write_text('import "./IVault.sol";\nimport "./Math.sol";\ncontract Vault {}')
    (tmp_path / "src" / "IVault.sol").write_text("interface IVault {}")
    (tmp_path / "src" / "Math.sol").write_text("library Math {}")
    (tmp_path / "src" / "Other.sol").write_text("contract Other {}" * 100)
    test = 'import "../../src/Vault.sol";'
    from intrpt.files import triage_files

    assert "Other.sol" in triage_files(tmp_path, test)  # fits: everything
    small = triage_files(tmp_path, test, budget=400)
    assert all(f'<file path="{f}">' in small for f in ("src/Vault.sol", "src/Math.sol", "README.md"))  # imports + direct imports
    assert 'path="src/Other.sol"' not in small and 'path="src/IVault.sol"' not in small and "too large" in small  # unrelated files and pure interfaces out, cut announced
