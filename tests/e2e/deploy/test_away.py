from contextlib import contextmanager

import pytest

from tests.e2e.lab.inventory import KEYHOST, PROBE, SERVER

NO_KEY = f"{SERVER}: no watcher key registered, because the server did not answer"


@contextmanager
def away(machine):
    machine.run("sync")
    machine.cut()
    try:
        yield
    finally:
        machine.start()
        machine.wait()


@pytest.mark.parametrize("name", [KEYHOST, PROBE, SERVER])
def test_deploy_without_one_machine_stops_and_names_it(lab, name):
    with away(lab.machines[name]):
        told = lab.deploy.run()
    assert told.code != 0
    assert f"fatal: [{name}]: UNREACHABLE!" in told.text
    assert (NO_KEY in told.text) == (name == SERVER)
