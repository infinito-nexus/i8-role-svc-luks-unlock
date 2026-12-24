import signal
from pathlib import Path

import pytest

from tests.e2e.lab import logs, setup, tools


def pytest_addoption(parser):
    parser.addoption(
        "--machines",
        choices=("kvm", "tcg"),
        help="start three virtual machines, on KVM or on the slow emulation",
    )
    parser.addoption(
        "--logs", type=Path, help="keep the logs of the machines, without their keys"
    )
    parser.addoption("--images", type=Path, help="keep the downloaded image here")


@pytest.fixture(scope="session")
def accel(request):
    chosen = request.config.getoption("--machines", default=None)
    if chosen is None:
        pytest.skip("needs --machines, given together with the folder tests/e2e")
    missing = tools.missing(chosen)
    if missing:
        pytest.fail(f"missing: {', '.join(missing)}")
    return chosen


@pytest.fixture(scope="session")
def lab(accel, request, tmp_path_factory):
    for ending in (signal.SIGHUP, signal.SIGTERM):
        if signal.getsignal(ending) == signal.SIG_DFL:
            signal.signal(ending, signal.default_int_handler)
    folder = tmp_path_factory.mktemp("lab")
    cache = request.config.getoption("--images") or folder
    built = setup.build(folder, cache, accel)
    kept = request.config.getoption("--logs")
    try:
        setup.bring_up(built)
        yield built
    finally:
        try:
            if kept is not None:
                logs.keep(built, kept)
        finally:
            built.stop()


@pytest.fixture
def closed(lab):
    lab.close()
    return lab
