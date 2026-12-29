from collections import Counter
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "test.yml"
FOLDER = "tests/integration"
TESTS = "${{ matrix.tests }}"


def _runs(job):
    for run in (step["run"] for step in job["steps"] if "run" in step):
        if TESTS in run:
            for part in job["strategy"]["matrix"]["include"]:
                yield run.replace(TESTS, part["tests"])
        else:
            yield run


def _files(path):
    return [path] if path.is_file() else sorted(path.rglob("test_*.py"))


def test_every_file_of_integration_tests_runs_in_exactly_one_job():
    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"].values()
    words = [word for job in jobs for run in _runs(job) for word in run.split()]
    paths = [REPO / word for word in words if word.startswith(FOLDER)]
    found = Counter(file for path in paths for file in _files(path))
    assert found == Counter(_files(REPO / FOLDER))
