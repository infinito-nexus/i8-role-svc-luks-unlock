import os
from pathlib import Path

from luks_unlock.deploy import keygen
from luks_unlock.errors import LuksUnlockError

FILES = {"wireguard": ("wireguard.key", "wireguard.pub"), "tor": ("tor.key", "tor.pub")}


def _write(target: Path, content: bytes, mode: int) -> None:
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content.strip() + b"\n")


def ensure(directory: Path, transport: str, runner: keygen.Runner) -> str:
    private_name, public_name = FILES[transport]
    private, public = directory / private_name, directory / public_name
    if not private.exists():
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        pair = keygen.wireguard_pair if transport == "wireguard" else keygen.x25519_pair
        secret, published = pair(runner)
        _write(private, secret, 0o600)
        public.unlink(missing_ok=True)
        _write(public, published.encode(), 0o644)
    return public.read_text(encoding="utf-8").strip()


def rotate(directory: Path, transport: str, runner: keygen.Runner) -> str:
    for name in FILES[transport]:
        (directory / name).unlink(missing_ok=True)
    return ensure(directory, transport, runner)


def tor_auth(directory: Path, onion: str, target: Path) -> None:
    label = onion.strip().lower().removesuffix(".onion")
    private = directory / FILES["tor"][0]
    if not private.exists():
        raise LuksUnlockError(f"Watcher key {private} is missing; run the deploy.")
    secret = private.read_text(encoding="utf-8").strip()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target.unlink(missing_ok=True)
    _write(target, f"{label}:{secret}".encode(), 0o600)
