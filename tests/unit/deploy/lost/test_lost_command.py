import json

import pytest
from luks_unlock import cli
from luks_unlock.watcher import notes, state

OLDER = {
    "lost": {"beta": {"at": 1.0, "reason": "tamper report"}},
    "clear": {},
    "history": {},
    "opened": {},
    "windows": {},
}


@pytest.fixture
def lost(raw, tmp_path, capsys):
    (tmp_path / "settings").write_text(json.dumps(raw))
    options = [f"--{name}={tmp_path / name}" for name in ("settings", "state")]

    def ask():
        assert cli.main(["lost", *options]) == 0
        return json.loads(capsys.readouterr().out)

    return ask


@pytest.mark.parametrize(
    "form",
    [
        json.dumps(OLDER),
        json.dumps(state.empty() | OLDER, indent=4) + "\n",
        json.dumps(state.empty() | OLDER, indent=2),
    ],
    ids=["older version", "edited by hand", "restored in another order"],
)
def test_state_file_in_another_form_stays_as_it_is(lost, tmp_path, form):
    path = tmp_path / "state"
    path.write_text(form)
    before = path.stat()
    assert lost() == ["beta"]
    assert path.read_text() == form
    assert path.stat().st_ino == before.st_ino
    assert path.stat().st_mtime_ns == before.st_mtime_ns


@pytest.mark.parametrize("folder", ["beside the state file", "in memory"])
def test_report_that_the_state_file_does_not_hold_yet_counts(lost, tmp_path, folder):
    path = tmp_path / "state"
    state.init(path)
    notes.prepare(path)
    assert lost() == []
    kept = {"beside the state file": tmp_path / "lost", "in memory": notes.LOST}
    kept[folder].mkdir(exist_ok=True)
    note = kept[folder] / "alpha"
    note.touch()
    assert lost() == ["alpha"]
    assert note.exists()
    assert state.marked(path) == set()
