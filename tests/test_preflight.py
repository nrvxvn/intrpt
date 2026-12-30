from intrpt.evm import preflight


def test_risky_files_found_outside_comments(tmp_path):
    t = tmp_path / "test"
    t.mkdir()
    (t / "Fork.t.sol").write_text('contract A { function f() public { vm.createSelectFork("base"); } }')
    (t / "Bytecode.t.sol").write_text('contract B { function f() public { vm.getCode("test/bin/Bundler3.json"); } }')
    (t / "Ok.t.sol").write_text('// vm.createSelectFork is not used here\ncontract C { function f() public { vm.getCode("Name.sol:Name"); } }')
    assert preflight.risky_files(tmp_path) == ["test/Bytecode.t.sol", "test/Fork.t.sol"]


def test_audit_files_in_repo_skip_dependencies(tmp_path):
    for f in ("audits/report.pdf", "docs/Audit-2025.md", "lib/x/audit.md", "src/A.sol"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("x")
    assert preflight.audit_files(tmp_path) == ["audits/report.pdf", "docs/Audit-2025.md"]
