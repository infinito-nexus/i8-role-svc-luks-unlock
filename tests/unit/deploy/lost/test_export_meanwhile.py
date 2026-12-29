import fcntl
import json

import pytest
from luks_unlock import runner as runner_module
from luks_unlock.watcher import events, state


@pytest.fixture
def meanwhile(host, runner, monkeypatch):
    asked = []

    def during(server, act):
        def run(argv, stdin):
            answer = runner(argv, stdin)
            if argv[0] != "systemd-run":
                return answer
            with (host.folder / "state").open() as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            name = next(n for n in host.raw["servers"] if f"/{n}/" in str(argv))
            asked.append(name)
            if name == server and asked.count(name) == 1:
                act()
            return answer.replace(b"[]", b"[%d]" % asked.count(name))

        monkeypatch.setattr(runner_module, "run", run)
        return asked

    return during


def mark_alpha(host):
    with state.locked(host.folder / "state") as data:
        events.on_tamper(data, "alpha", 1.0)


def test_server_marked_lost_while_tang_is_asked_gets_no_files(host, meanwhile, capsys):
    host.layout.exported("alpha", "config").unlink()
    asked = meanwhile("beta", lambda: mark_alpha(host))
    capsys.readouterr()
    assert host.export() == 0
    assert asked == ["alpha", "beta"]
    said = json.loads(capsys.readouterr().out)
    assert set(said["unannounced"]) == {"beta"}
    assert said["removed"] == [str(host.layout.exported("alpha", "advertisement"))]
    assert host.layout.exports_of("alpha") == []
    assert len(host.layout.exports_of("beta")) == 2


def test_server_that_comes_back_while_tang_is_asked_is_asked_too(
    host, meanwhile, capsys
):
    removed = [str(path) for path in host.layout.exports_of("alpha")]
    left = []

    def come_back():
        left.extend(host.layout.exports_of("alpha"))
        host.flag(lost=False)

    host.flag(lost=True)
    asked = meanwhile("beta", come_back)
    capsys.readouterr()
    assert host.export() == 0
    assert json.loads(capsys.readouterr().out)["removed"] == removed
    assert left == []
    assert asked == ["beta", "alpha"]
    assert len(host.layout.exports_of("alpha")) == 2


def test_answer_of_keys_that_were_replaced_meanwhile_is_not_exported(host, meanwhile):
    old = next(host.layout.tang("alpha").glob("*.jwk.cred"))
    asked = meanwhile("alpha", lambda: old.rename(old.with_name("new.jwk.cred")))
    assert host.export() == 0
    assert asked == ["alpha", "beta", "alpha"]
    exported = host.layout.exported("alpha", "advertisement").read_text()
    assert json.loads(exported)["signatures"] == [2]
