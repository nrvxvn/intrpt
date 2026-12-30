from intrpt import ui


def test_untrusted_text_cannot_drive_the_terminal(capsys):
    ui.log("audit: x attempt 1/8: read \x1b[2J\x1b]0;pwn\x07 [bold red]fake[/]")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "[bold red]fake[/]" in out


def test_clean_is_one_bounded_line():
    assert ui.clean("a\nb\t c") == "a b c" and len(ui.clean("x" * 50, 10)) == 10


def test_errors_keep_lines_but_no_escapes(capsys):
    ui.error("remote: \x1b[2Jboom\nsecond", "hint\x07")
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x07" not in err and "boom\nsecond" in err


def test_log_prints_attempt_detail_when_not_a_terminal_even_with_a_spinner(capsys, monkeypatch):
    """A piped run (e.g. `tee logs/controls/...`) must keep every turn line -- it is the only record once the
    spinner, which never leaves a trace in piped output, is gone."""
    class _FakeSpinner:
        def update(self, *a, **kw):
            pass

    monkeypatch.setattr(type(ui.out), "is_terminal", False)
    ui._spinner = _FakeSpinner()
    try:
        ui.log("audit: x attempt 1/8: read the code")
    finally:
        ui._spinner = None
    assert "attempt 1/8" in capsys.readouterr().out


def test_log_tracks_hypothesis_and_turn_progress_for_the_spinner():
    ui._progress.update(n=0, total=0, id="", turn=0, turns=0)
    ui.log("audit: hypothesis 2/4: spoofed_oracle")
    assert ui._progress == {"n": 2, "total": 4, "id": "spoofed_oracle", "turn": 0, "turns": 0, "failed": 0}
    ui.log("audit: spoofed_oracle attempt 3/8: test the exploit")
    assert ui._progress["turn"] == 3 and ui._progress["turns"] == 8
    # a later hypothesis resets the turn counter, not left over from the previous one
    ui.log("audit: hypothesis 3/4: open_set_price")
    assert ui._progress["turn"] == 0 and ui._progress["id"] == "open_set_price"


def test_a_live_terminal_shows_one_row_per_hypothesis(capsys, monkeypatch):
    class _FakeSpinner:
        def update(self, *a, **kw):
            pass

    monkeypatch.setattr(type(ui.out), "is_terminal", True)
    monkeypatch.setattr(ui, "_spinner", _FakeSpinner())
    ui._progress.update(n=0, total=0, id="", turn=0, turns=0)
    for msg in ("plan attempt 1/6: read", "hypothesis 1/2: reentrancy", "reentrancy attempt 1/8: test", "reentrancy test failed: nope", "result no_hit"):
        ui.log(f"audit: {msg}")
    out = capsys.readouterr().out
    assert "01/02" in out and "reentrancy" in out and "no hit" in out
    assert "attempt" not in out and "test failed" not in out and out.count("reentrancy") == 1


def test_missed_attempts_are_numbered_on_screen_and_kept_whole_in_piped_logs(capsys, monkeypatch):
    ui._progress.update(n=0, total=0, id="", turn=0, turns=0, failed=0)
    monkeypatch.setattr(type(ui.out), "is_terminal", True)
    ui.log("poc: independent test failed: compile error E0308")
    ui.log("poc: independent test rejected: forbidden cheatcode")
    ui.log("poc: independent judge rejected (#1/3): wrong harm")
    ui.log("poc: independent some_id test rejected: ")  # empty reason: clean() drops the trailing space
    out = capsys.readouterr().out
    assert "test 1 not passed" in out and "test 2 not passed" in out and "(#1/3)" in out and "some_id test 3 not passed" in out
    assert "E0308" not in out and "cheatcode" not in out and "wrong harm" not in out
    monkeypatch.setattr(type(ui.out), "is_terminal", False)
    ui.log("poc: independent test failed: compile error E0308")
    assert "E0308" in capsys.readouterr().out


def test_the_spinner_does_not_echo_a_line_already_printed(capsys, monkeypatch):
    shown = []

    class _FakeSpinner:
        def update(self, text):
            shown.append(text.plain)

    monkeypatch.setattr(type(ui.out), "is_terminal", True)
    monkeypatch.setattr(ui, "_spinner", _FakeSpinner())
    ui._progress.update(n=0, total=0, id="", turn=0, turns=0, failed=0)
    ui.log("poc: independent validation (second model) ...")
    assert shown == [ui._label] and "independent validation" in capsys.readouterr().out
