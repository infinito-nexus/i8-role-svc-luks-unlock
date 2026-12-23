import subprocess

from tests.integration.nft.lab import KEY_HOST


def conditions(role):
    server = role.evaluate("{{ luks_unlock_settings.servers.alpha }}")
    unit = role.render("tang/tang.service.j2", server=server, credentials=[])
    lines = [line.partition("=+") for line in unit.splitlines()]
    return [command.split() for key, _, command in lines if key == "ExecCondition"]


def starts(lab, role):
    done = [
        subprocess.run(
            ["ip", "netns", "exec", KEY_HOST, *argv], check=False, capture_output=True
        )
        for argv in conditions(role)
    ]
    assert not any(result.stdout for result in done)
    return not any(result.returncode for result in done)


def test_tang_starts_only_behind_the_firewall_table(lab, role):
    assert starts(lab, role)
    lab.run(["nft", "flush", "ruleset"], b"")
    assert not starts(lab, role)
