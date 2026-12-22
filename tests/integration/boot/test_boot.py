import json
import re
import shutil
from pathlib import Path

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


def test_a_key_host_listens_after_a_boot_and_heals_its_firewall(boot, raw, tmp_path):
    report = boot(key_host(raw, tmp_path), "key_host.sh")
    assert report == ["active"] * 5 + ["listening"] * 3 + ["table inet luks_unlock"]


def test_tunnel_comes_up_when_the_name_server_answers_late(boot, raw, tmp_path):
    shutil.copy(HERE / "wg_late.sh", tmp_path / "wg-up.sh")
    files = examples.server(raw, LUKS_UNLOCK_WG_UP="/lab/wg-up.sh")
    wanted = {name: files[name] for name in ("luks-unlock-wg.service",)}
    assert boot(wanted, "late_dns.sh") == ["active"]


def test_relay_can_be_restarted_after_it_was_used(boot, raw):
    files = examples.probe(raw)
    wanted = {name: text for name, text in files.items() if "relay" in name}
    assert boot(wanted, "relay.sh") == ["active", "active", "reachable"]
