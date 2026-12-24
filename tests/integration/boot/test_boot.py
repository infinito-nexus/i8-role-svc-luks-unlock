import json
import re
import shutil
import time
from pathlib import Path

from luks_unlock.deploy import keygen
from luks_unlock.policy import window
from luks_unlock.runner import run
from luks_unlock.watcher import state

from tests.integration.render import REPO
from tests.integration.units import examples

HERE = Path(__file__).parent
CREDENTIAL = re.compile(r"^LoadCredentialEncrypted=.*\n", re.MULTILINE)
RUN_LIMIT = re.compile(r"\bRuntimeMaxSec=\d+")
START_LIMIT = re.compile(r"\bTimeoutStartSec=\d+")


def key_host(raw, lab):
    paths = {
        "LUKS_UNLOCK_ETC_DIR": "/lab/etc",
        "LUKS_UNLOCK_STATE_DIR": "/lab/state",
        "LUKS_UNLOCK_CLI": "/lab/lib/current/luks-unlock.sh",
        "LUKS_UNLOCK_WG_UP": "/lab/wg_fake.sh",
        "LUKS_UNLOCK_TOR_USER": "nobody",
    }
    files = examples.key_host(raw, **paths)
    for folder in ("etc", "state"):
        (lab / folder).mkdir()
    (lab / "etc" / "nftables.conf").write_text(files["nftables.conf"])
    (lab / "etc" / "settings.json").write_text(json.dumps(raw))
    state.init(lab / "state" / "state.json")
    shutil.copy(HERE / "wg_fake.sh", lab)
    shutil.copytree(REPO / "files", lab / "lib" / "current")
    (lab / "lib" / "current" / "luks-unlock.sh").chmod(0o755)
    del files["luks-unlock-tor.service"]
    return {name: CREDENTIAL.sub("", text) for name, text in files.items()}


def open_alpha(lab):
    opened = window.Window("alpha", "direct", time.time(), 600, 300, None)
    with state.locked(lab / "state" / "state.json") as data:
        data["windows"]["alpha"] = window.to_dict(opened)


def tang_keys(lab):
    for algorithm in keygen.TANG_ALGORITHMS:
        wanted = json.dumps({"alg": algorithm})
        jwk = run(["jose", "jwk", "gen", "-i", wanted], b"")
        (lab / f"{algorithm}.jwk").write_bytes(jwk)
        yield f"LoadCredential={algorithm}.jwk:/lab/{algorithm}.jwk\n"


def test_a_key_host_keeps_its_channel_without_the_watcher_and_without_a_firewall(
    boot, raw, tmp_path
):
    files = key_host(raw, tmp_path)
    open_alpha(tmp_path)
    reloaded = ["held", "10.77.1.10 . 7501"]
    rest = ["listening"] * 4 + ["nobody", "table inet luks_unlock"]
    assert boot(files, "key_host.sh") == ["active"] * 6 + reloaded + rest


def test_every_answer_of_tang_is_handled_once_and_a_silent_connection_ends(
    boot, needs, raw, tmp_path
):
    needs("curl", "jose")
    files = key_host(raw, tmp_path)
    open_alpha(tmp_path)
    tang = "luks-unlock-tang-alpha@.service"
    files[tang] = RUN_LIMIT.sub("RuntimeMaxSec=5", files[tang])
    files[tang] += "".join(tang_keys(tmp_path))
    assert boot(files, "tang.sh") == ["1", "2", "curl 52"]


def test_watcher_that_ends_at_every_start_raises_an_alarm(boot, raw, tmp_path):
    files = key_host(raw, tmp_path)
    (tmp_path / "etc" / "settings.json").write_text("{}")
    watcher = "luks-unlock-watcher.service"
    files[watcher] = files[watcher].replace("RestartSec=5", "RestartSec=100ms")
    alarm = "[Service]\nType=oneshot\nExecStart=/usr/bin/echo %i\n"
    files[f"{raw['alarm_target']}.service"] = alarm
    assert boot(files, "failing.sh") == [watcher, "luks-unlock-watcher.socket"]


def test_tick_that_hangs_ends_and_gives_the_state_file_free_again(boot, raw, tmp_path):
    files = key_host(raw, tmp_path)
    tick = "luks-unlock-tick.service"
    files[tick] = START_LIMIT.sub("TimeoutStartSec=6", files[tick])
    hangs = "#!/bin/sh\nexec flock /lab/state/state.json sleep infinity\n"
    (tmp_path / "hangs.sh").write_text(hangs)
    (tmp_path / "hangs.sh").chmod(0o755)
    files[tick] = re.sub(r"ExecStart=.*", "ExecStart=/lab/hangs.sh", files[tick])
    assert boot(files, "hanging.sh") == ["held", "timeout", "free"]


def test_tunnel_comes_up_behind_its_rules_when_the_name_server_answers_late(
    boot, raw, tmp_path
):
    shutil.copy(HERE / "wg_late.sh", tmp_path / "wg-up.sh")
    paths = {"LUKS_UNLOCK_WG_UP": "/lab/wg-up.sh", "LUKS_UNLOCK_ETC_DIR": "/lab"}
    files = examples.probe(raw, **paths)
    (tmp_path / "nftables.conf").write_text(files["nftables.conf"])
    wanted = {name: files[name] for name in ("luks-unlock-wg.service",)}
    assert boot(wanted, "late_dns.sh") == ["active", "table inet luks_unlock"]


def test_relay_can_be_restarted_after_it_was_used(boot, raw):
    files = examples.probe(raw)
    wanted = {name: text for name, text in files.items() if "relay" in name}
    assert boot(wanted, "relay.sh") == ["active", "active", "reachable"]
