import copy
import os
import shutil

import pytest

from tests.unit.conftest import RAW


def pytest_addoption(parser):
    parser.addoption(
        "--no-skips",
        action="store_true",
        help="fail instead of skipping when root or a tool is missing",
    )


@pytest.fixture
def needs(request):
    def check(*tools):
        missing = [tool for tool in tools if shutil.which(tool) is None]
        if os.geteuid() != 0:
            missing.append("root")
        if missing and request.config.getoption("--no-skips", default=False):
            pytest.fail(f"missing: {', '.join(missing)}")
        if missing:
            pytest.skip(f"missing: {', '.join(missing)}")

    return check


@pytest.fixture
def raw():
    return copy.deepcopy(RAW)
