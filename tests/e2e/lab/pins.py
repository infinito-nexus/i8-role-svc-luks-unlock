import hashlib
import shutil
import subprocess
import urllib.request
from pathlib import Path

RELEASE = "20261217-2695"
IMAGE = f"debian-13-genericcloud-amd64-{RELEASE}.qcow2"
IMAGE_URL = f"https://cloud.debian.org/images/cloud/trixie/{RELEASE}/{IMAGE}"
IMAGE_SHA512 = (
    "95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb"
    "82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42"
)
CORE_URL = "https://github.com/infinito-nexus/core"
CORE_COMMIT = "33be668b9f14370d4e60cd525b9f31605383b61f"
CORE_FOLDERS = ("group_vars", "meta", "plugins", "utils")
LIM_URL = "https://github.com/kevinveenbirkenbach/linux-image-manager"
LIM_COMMIT = "90fcc3eb2501bc541fa605956dbf1657c6969955"
LIM_TANG = "lim/configuration/tang"


class PinError(Exception):
    pass


def _digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha512").hexdigest()


def image(cache: Path) -> Path:
    target = cache / IMAGE
    if not target.exists():
        cache.mkdir(parents=True, exist_ok=True)
        part = target.with_suffix(".part")
        with urllib.request.urlopen(IMAGE_URL) as source, part.open("wb") as sink:
            shutil.copyfileobj(source, sink)
        part.replace(target)
    found = _digest(target)
    if found != IMAGE_SHA512:
        raise PinError(f"{target} has the checksum {found}, the pin says otherwise.")
    return target


def checkout(folder: Path, url: str, commit: str, paths: tuple[str, ...]) -> Path:
    def git(*argv: str) -> None:
        subprocess.run(["git", "-C", str(folder), *argv], check=True)

    folder.mkdir(parents=True)
    git("init", "--quiet")
    git("sparse-checkout", "set", "--cone", *paths)
    git("fetch", "--quiet", "--depth=1", "--filter=blob:none", url, commit)
    git("checkout", "--quiet", "FETCH_HEAD")
    return folder


def core(folder: Path) -> Path:
    return checkout(folder, CORE_URL, CORE_COMMIT, CORE_FOLDERS)


def lim(folder: Path) -> Path:
    return checkout(folder, LIM_URL, LIM_COMMIT, (LIM_TANG,)) / LIM_TANG
