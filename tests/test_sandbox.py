import subprocess

from intrpt import sandbox


def test_purge_removes_every_sandbox_image_and_the_svm_volume(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:2] == ["docker", "images"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="intrpt-sandbox:abc123\nintrpt-sandbox-solana:def456\n")
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="")
        return subprocess.CompletedProcess(cmd, 0, stdout="")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    removed = sandbox.purge()
    assert removed == ["image intrpt-sandbox:abc123", "image intrpt-sandbox-solana:def456", f"volume {sandbox.SVM_VOLUME}"]
    assert ["docker", "rmi", "-f", "intrpt-sandbox:abc123"] in calls
    assert ["docker", "volume", "rm", "-f", sandbox.SVM_VOLUME] in calls


def test_purge_without_docker_installed_removes_nothing(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
    assert sandbox.purge() == []


def test_purge_skips_the_volume_when_it_was_never_created(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")

    def fake_run(cmd, **kw):
        if cmd[:2] == ["docker", "images"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="")
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="")
        return subprocess.CompletedProcess(cmd, 0, stdout="")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    assert sandbox.purge() == []


def test_cleanup_all_removes_every_container_but_those_of_busy_targets(monkeypatch):
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "aaa \nbbb busy\nccc gone\n", "")

    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    assert sandbox.cleanup_all({"busy"}) == 2
    assert calls[-1] == ["docker", "rm", "-f", "aaa", "ccc"]
