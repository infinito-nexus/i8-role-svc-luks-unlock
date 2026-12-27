import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.integration.render import REPO

NOWHERE = "/dev/null/lib"


@pytest.fixture
def installed(deploy):
    def ask(host):
        deploy.run(host, "library.yml", fails=True, LUKS_UNLOCK_LIB_DIR=NOWHERE)
        return set((deploy.root / "installed").read_text().split())

    return ask


def below(folder, pattern):
    return {path.relative_to(folder) for path in folder.rglob(pattern)}


@pytest.fixture
def library(deploy):
    paths = {"LUKS_UNLOCK_CLI": "cli", "LUKS_UNLOCK_UNIT_STARTED": "started.sh"}
    written = {name: str(deploy.root / path) for name, path in paths.items()}

    def install():
        for tasks in ("library.yml", "superseded.yml"):
            deploy.run("tang", tasks, **written)

    return install


def test_modules_arrive_without_the_bytecode_of_the_deploying_host(deploy, library):
    library()
    arrived = deploy.root / "lib"
    assert below(arrived / "current", "*.py") == below(REPO / "files", "*.py")
    assert below(arrived, "*.pyc") == set()


@pytest.fixture
def release(deploy):
    deploy.role = deploy.root / "role"
    ignored = shutil.ignore_patterns(".*", "__pycache__", "tests")
    shutil.copytree(REPO, deploy.role, ignore=ignored)
    script = deploy.role / "files" / "luks-unlock.sh"
    text = script.read_text().replace("/usr/lib/luks-unlock", str(deploy.root / "lib"))
    script.write_text(text)

    def write(number, folder):
        package = deploy.root / folder / "luks_unlock"
        package.mkdir(parents=True, exist_ok=True)
        (package / "zone.py").write_text(f"NUMBER = {number}\n")
        lines = ["from luks_unlock import zone", f"print({number}, zone.NUMBER)", ""]
        (package / "cli.py").write_text("\n".join(lines))

    return write


@pytest.fixture
def first(deploy, library, release):
    def older():
        release(1, "role/files")
        library()

    def as_on_main():
        release(1, "lib")
        lib = deploy.root / "lib"
        command = f"PYTHONPATH={lib} exec python3 -P -s -m luks_unlock.cli\n"
        deploy.write("cli", f"#!/bin/sh\n{command}")
        (deploy.root / "cli").chmod(0o755)

    return {"another version": older, "one folder for all": as_on_main}


@pytest.mark.parametrize("layout", ["another version", "one folder for all"])
def test_command_works_at_every_moment_of_an_update(
    deploy, library, release, first, layout
):
    def ask():
        found = subprocess.run(
            [str(deploy.root / "cli")], capture_output=True, text=True, check=False
        )
        return found.stdout.strip() or found.stderr

    first[layout]()
    release(2, "role/files")
    said = [ask()]
    with ThreadPoolExecutor() as pool:
        update = pool.submit(library)
        while not update.done():
            said.append(ask())
        update.result()
    assert ask() == "2 2"
    assert set(said) == {"1 1", "2 2"}
    lib = deploy.root / "lib"
    found = [path for path in lib.iterdir() if path.is_dir()]
    folders = [path for path in found if not path.is_symlink()]
    assert folders == [(lib / "current").resolve()]


@pytest.mark.parametrize("layout", ["another version", "one folder for all"])
def test_check_mode_reaches_the_end_before_the_new_version_is_there(
    deploy, library, release, first, layout
):
    def written():
        found = (deploy.root / "lib").rglob("*")
        return {path: path.is_symlink() and path.readlink() for path in found}

    first[layout]()
    before = written()
    release(2, "role/files")
    deploy.check = True
    library()
    assert written() == before


def test_clean_up_spares_the_version_that_another_deploy_switched_to(
    deploy, library, release
):
    release(1, "role/files")
    library()
    lib = deploy.root / "lib"
    other, older = lib / "0-other", lib / "0-older"
    for folder in (other, older):
        folder.mkdir()
    (lib / "current").unlink()
    (lib / "current").symlink_to(other.name)
    deploy.run("tang", "superseded.yml")
    assert other.is_dir()
    assert not older.exists()


@pytest.mark.parametrize(
    ("host", "kinds"),
    [
        ("tang", {"luks-unlock-tang", "luks-unlock-tor"}),
        ("alpha", {"luks-unlock-server"}),
        ("beta", {"luks-unlock-server", "luks-unlock-tor"}),
        ("home", {"luks-unlock-probe"}),
    ],
)
def test_only_a_host_with_an_onion_gets_tor(installed, host, kinds):
    assert installed(host) == kinds


def test_key_host_gets_no_tor_without_a_server_that_uses_it(deploy, installed):
    del deploy.raw["servers"]["beta"]
    assert installed("tang") == {"luks-unlock-tang"}
