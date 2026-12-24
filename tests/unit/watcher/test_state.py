import stat
import threading

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import events, state

from tests.unit import disk


def test_init_creates_private_state_once(tmp_path):
    path = tmp_path / "state.json"
    assert state.init(path)
    assert not state.init(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_locked_persists_changes(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    with state.locked(path) as data:
        events.on_tamper(data, "alpha", 1.0)
    with state.locked(path) as data:
        assert "alpha" in data["lost"]


def mark_then_fail(path):
    with state.locked(path) as data:
        data["lost"]["alpha"] = {"reason": "x", "at": 1.0}
        raise LuksUnlockError("x")


def test_failed_update_inside_lock_writes_nothing(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    with pytest.raises(LuksUnlockError):
        mark_then_fail(path)
    with state.locked(path) as data:
        assert data["lost"] == {}


def test_state_that_vanishes_after_it_was_opened_is_damaged(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    state.init(path)
    monkeypatch.setattr(
        state.fcntl, "flock", lambda *_args: path.unlink(missing_ok=True)
    )
    with pytest.raises(state.DamageError, match="unreadable"), state.locked(path):
        pass


def mark_all(path, servers):
    with state.locked(path) as data:
        for server in servers:
            events.on_tamper(data, server, 1.0)


def test_a_write_that_breaks_off_keeps_the_old_state(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    mark_all(path, ["alpha"])
    with disk.full_at(512), pytest.raises(state.DamageError, match="too large"):
        mark_all(path, [f"server-{number}" for number in range(100)])
    with state.locked(path) as data:
        assert set(data["lost"]) == {"alpha"}


def test_boot_id_that_an_older_version_noted_alone_is_no_damage(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    with state.locked(path) as data:
        data["clear"]["gone"] = "0f5f1e7c-7a0c-4e0f-9c39-1f0f3a1d2c3b"
    with state.locked(path) as data:
        assert "gone" in data["clear"]


def test_a_waiting_writer_sees_the_change_it_waited_for(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    other = threading.Thread(target=mark_all, args=(path, ["beta"]))
    with state.locked(path) as data:
        other.start()
        other.join(0.2)
        events.on_tamper(data, "alpha", 1.0)
    other.join()
    with state.locked(path) as data:
        assert set(data["lost"]) == {"alpha", "beta"}


def test_lost_check_is_inventory_flag_or_state_mark(raw, data):
    raw["servers"]["beta"]["lost"] = True
    events.on_tamper(data, "alpha", 1.0)
    assert state.lost(settings_module.parse(raw), data) == {"alpha", "beta"}


def test_clear_refuses_while_inventory_flag_is_set(raw, data):
    raw["servers"]["alpha"]["lost"] = True
    events.on_tamper(data, "alpha", 1.0)
    with pytest.raises(LuksUnlockError, match="alpha"):
        state.clear_lost(settings_module.parse(raw), data, "alpha")
    assert "alpha" in data["lost"]


def test_clear_deletes_mark_when_flag_is_unset(settings, data):
    events.on_tamper(data, "alpha", 1.0)
    state.clear_lost(settings, data, "alpha")
    assert state.lost(settings, data) == set()
