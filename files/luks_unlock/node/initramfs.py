from collections.abc import Callable
from pathlib import Path

from luks_unlock.errors import LuksUnlockError

WATCHER_MARKERS = ("luks-unlock/watcher", "luks-unlock-tor-client/onion_auth")


def leaks(listing: str, key_dir: Path) -> list[str]:
    names = set()
    if key_dir.exists():
        names = {path.name for path in key_dir.iterdir() if path.suffix == ".key"}
    cleaned = [entry.strip().lstrip("./") for entry in listing.splitlines()]
    return [
        entry
        for entry in cleaned
        if any(marker in entry for marker in WATCHER_MARKERS)
        or entry.rsplit("/", 1)[-1] in names
    ]


def check(image: Path, key_dir: Path, list_image: Callable[[Path], str]) -> None:
    found = leaks(list_image(image), key_dir)
    if found:
        raise LuksUnlockError(
            f"Initramfs {image} contains watcher key material: {', '.join(found)}."
        )
