import json
import re
import shutil
import time
from pathlib import Path

import pytest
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
NO_JSON = {"cut": '{"payload": "eyJ', "deep": "[" * 100000, "text": "busy\n"}


def install_port_free(lab):
    shutil.copy(REPO / "files" / "port-free.sh", lab)
    (lab / "port-free.sh").chmod(0o755)


def key_host(raw, lab):
    paths = {
        "LUKS_UNLOCK_ETC_DIR": "/lab/etc",
        "LUKS_UNLOCK_STATE_DIR": "/lab/state",
        "LUKS_UNLOCK_CLI": "/lab/lib/current/luks-unlock.sh",
        "LUKS_UNLOCK_PORT_FREE": "/lab/port-free.sh",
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
    install_port_free(lab)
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


@pytest.fixture
def text_for_tang(raw, tmp_path):
    del raw["servers"]["beta"]
    files = key_host(raw, tmp_path)
    open_alpha(tmp_path)
    shutil.copy(HERE / "tang_text.sh", tmp_path / "tangd")
    (tmp_path / "answers").mkdir()
    for name, text in NO_JSON.items():
        (tmp_path / "answers" / name).write_text(text)
    tmp_path.chmod(0o755)
    return files


def test_unlock_that_gets_text_for_a_key_ends_and_the_next_one_opens(
    boot, needs, text_for_tang, tmp_path
):
    needs("clevis", "jose")
    tang = "luks-unlock-tang-alpha@.service"
    unit = RUN_LIMIT.sub("RuntimeMaxSec=5", text_for_tang[tang])
    unit = re.sub(r"ExecStart=\S+", "ExecStart=/lab/tangd", unit)
    text_for_tang[tang] = unit + "".join(tang_keys(tmp_path))
    refused = [f"{name} 1" for name in (*NO_JSON, "stays-open")]
    rest = ["opened", "tang 0", "1", "active", "active"]
    assert boot(text_for_tang, "unlock_text.sh") == refused + rest


def test_export_that_gets_text_for_an_advertisement_ends_and_names_the_server(
    boot, needs, text_for_tang, tmp_path
):
    needs("jose", "systemd-creds", "wg")
    export = tmp_path / "lib" / "current" / "luks_unlock" / "deploy" / "export.py"
    export.write_text(RUN_LIMIT.sub("RuntimeMaxSec=3", export.read_text()))
    said = "luks-unlock: Tang of alpha answered no JSON."
    refused = [line for name in NO_JSON for line in (f"{name} 1", said)]
    ended = ["free while Tang runs 1", "stays-open 1"]
    ended += ["Tang of alpha did not finish", "free"]
    rest = ["tang 0", "alpha.adv.jws", "alpha.transport.json"]
    assert boot(text_for_tang, "export_text.sh") == refused + ended + rest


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


def relay(raw, lab):
    install_port_free(lab)
    files = examples.probe(raw, LUKS_UNLOCK_PORT_FREE="/lab/port-free.sh")
    return {name: text for name, text in files.items() if "relay" in name}


def holder(unit):
    return f"[Service]\nSockets={unit}\nExecStart=/usr/bin/sleep infinity\n"


def test_relay_can_be_restarted_after_it_was_used(boot, raw, tmp_path):
    assert boot(relay(raw, tmp_path), "relay.sh") == ["active", "active", "reachable"]


def test_relay_can_be_restarted_while_a_process_still_holds_its_old_socket(
    boot, raw, tmp_path
):
    files = relay(raw, tmp_path)
    files["holder.service"] = holder("luks-unlock-relay-alpha.socket")
    assert boot(files, "held_socket.sh") == ["active", "active", "reachable"]


def test_no_connection_lands_on_an_old_socket_and_a_foreign_one_stops_the_start(
    boot, needs, raw, tmp_path
):
    needs("jose", "ss")
    raw["tang"]["watcher_max_pending"] = 64
    files = key_host(raw, tmp_path) | relay(raw, tmp_path)
    files["luks-unlock-tang-alpha@.service"] += "".join(tang_keys(tmp_path))
    files["holder@.service"] = holder("luks-unlock-%i.socket")
    shutil.copy(HERE / "ask.sh", tmp_path)
    tmp_path.chmod(0o755)
    names = ("tang-alpha", "relay-alpha", "watcher")
    answered = [f"{name} active, answers: 20" for name in names]
    foreign = ["failed", "foreign listener left alone"]
    assert boot(files, "old_socket.sh") == answered + foreign
