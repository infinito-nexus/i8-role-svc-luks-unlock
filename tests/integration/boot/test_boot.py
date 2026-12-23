import json
import re
import shutil
import time
from pathlib import Path

from luks_unlock.policy import window
from luks_unlock.watcher import state

from tests.integration.render import REPO
from tests.integration.units import examples

HERE = Path(__file__).parent
CREDENTIAL = re.compile(r"^LoadCredentialEncrypted=.*\n", re.MULTILINE)


def key_host(raw, lab):
    paths = {
        "LUKS_UNLOCK_ETC_DIR": "/lab/etc",
        "LUKS_UNLOCK_STATE_DIR": "/lab/state",
        "LUKS_UNLOCK_CLI": "/lab/lib/luks-unlock.sh",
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
    shutil.copytree(REPO / "files", lab / "lib")
    (lab / "lib" / "luks-unlock.sh").chmod(0o755)
    del files["luks-unlock-tor.service"]
    return {name: CREDENTIAL.sub("", text) for name, text in files.items()}


def test_a_key_host_keeps_its_channel_without_the_watcher_and_without_a_firewall(
    boot, raw, tmp_path
):
    files = key_host(raw, tmp_path)
    opened = window.Window("alpha", "direct", time.time(), 600, 300, None)
    with state.locked(tmp_path / "state" / "state.json") as data:
        data["windows"]["alpha"] = window.to_dict(opened)
    reloaded = ["held", "10.77.1.10 . 7501"]
    rest = ["listening"] * 4 + ["nobody", "table inet luks_unlock"]
    assert boot(files, "key_host.sh") == ["active"] * 6 + reloaded + rest


def test_watcher_handles_once_what_tang_answered_while_it_was_away(boot, raw, tmp_path):
    files = key_host(raw, tmp_path)
    wanted = {name: text for name, text in files.items() if "-tang-" not in name}
    assert boot(wanted, "away.sh") == ["1", "2"]


def test_watcher_that_ends_at_every_start_raises_an_alarm(boot, raw, tmp_path):
    files = key_host(raw, tmp_path)
    (tmp_path / "etc" / "settings.json").write_text("{}")
    watcher = "luks-unlock-watcher.service"
    files[watcher] = files[watcher].replace("RestartSec=5", "RestartSec=100ms")
    alarm = "[Service]\nType=oneshot\nExecStart=/usr/bin/echo %i\n"
    files[f"{raw['alarm_target']}.service"] = alarm
    assert boot(files, "failing.sh") == [watcher, "luks-unlock-watcher.socket"]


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
