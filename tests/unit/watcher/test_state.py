import resource
import stat
import threading
from contextlib import contextmanager

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import events, state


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


@contextmanager
def full_disk(size):
    before = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (size, before[1]))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, before)


def mark_all(path, servers):
    with state.locked(path) as data:
        for server in servers:
            events.on_tamper(data, server, 1.0)


def test_a_write_that_breaks_off_keeps_the_old_state(tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    mark_all(path, ["alpha"])
    with full_disk(512), pytest.raises(OSError, match="too large"):
        mark_all(path, [f"server-{number}" for number in range(100)])
    with state.locked(path) as data:
        assert set(data["lost"]) == {"alpha"}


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
