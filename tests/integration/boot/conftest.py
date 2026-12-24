import shutil
import subprocess
from pathlib import Path

import pytest

from tests.integration.units import unitfiles

HERE = Path(__file__).parent


@pytest.fixture
def boot(needs, tmp_path):
    needs("mount", "systemd-nspawn", "timeout", "unshare")

    def run(files: dict[str, str], script: str) -> list[str]:
        report = (HERE / "report.service").read_text()
        units = unitfiles.write({**files, "report.service": report}, tmp_path / "units")
        unitfiles.enable(units, Path("/lab/units"))
        shutil.copy(HERE / "scripts" / script, tmp_path / "script.sh")
        subprocess.run(
            ["unshare", "--mount", str(HERE / "boot.sh"), str(tmp_path)], check=False
        )
        return (tmp_path / "report.txt").read_text().splitlines()

    return run
