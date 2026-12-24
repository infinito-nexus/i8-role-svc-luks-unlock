from tests.e2e.lab.inventory import KEYHOST, PROBE, SERVER

FOLDERS = "/etc/luks-unlock /usr/lib/luks-unlock /usr/local/sbin"
FOLDERS += " /etc/systemd/system /var/lib/luks-unlock"
OWN = {KEYHOST: "", PROBE: "", SERVER: "/usr/lib/lim"}
SIGNED = "! -name '*.adv.jws' ! -name state.json"
HASH = f"find {FOLDERS} {{}} -type f {SIGNED} -exec sha256sum {{{{}}}} +"
STARTS = (
    "systemctl show --property=Id,InvocationID,ActiveEnterTimestamp"
    " 'luks-unlock-*.socket' luks-unlock-firewall.service luks-unlock-watcher.service"
    " 'luks-unlock-*.timer' luks-unlock-announce.service"
)
REDIAL = "🚿 Dial the key host and look up its address again"


def test_second_deploy_changes_nothing(lab):
    def look():
        return {
            name: (
                sorted(machine.run(HASH.format(OWN[name])).splitlines()),
                machine.run(STARTS),
            )
            for name, machine in lab.machines.items()
        }

    before = look()
    again = lab.deploy.run()
    assert again.code == 0, again.errors()
    assert again.changed() == {(PROBE, REDIAL), (SERVER, REDIAL)}
    assert look() == before
