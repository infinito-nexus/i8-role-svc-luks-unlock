from pathlib import Path

from luks_unlock import storage
from luks_unlock.deploy import keygen
from luks_unlock.errors import LuksUnlockError

FILES = {"wireguard": ("wireguard.key", "wireguard.pub"), "tor": ("tor.key", "tor.pub")}


def ensure(directory: Path, transport: str, runner: keygen.Runner) -> str:
    private_name, public_name = FILES[transport]
    private, public = directory / private_name, directory / public_name
    if not private.exists():
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        secret, published = keygen.PAIRS[transport](runner)
        storage.save(public, published.encode() + b"\n", storage.PUBLIC)
        storage.save(private, secret.strip() + b"\n", storage.PRIVATE)
    return public.read_text(encoding="utf-8").strip()


def rotate(directory: Path, transport: str, runner: keygen.Runner) -> str:
    for name in FILES[transport]:
        (directory / name).unlink(missing_ok=True)
    return ensure(directory, transport, runner)


def tor_auth(directory: Path, onion: str, target: Path) -> bool:
    label = onion.strip().lower().removesuffix(".onion")
    private = directory / FILES["tor"][0]
    if not private.exists():
        raise LuksUnlockError(f"Watcher key {private} is missing; run the deploy.")
    secret = private.read_text(encoding="utf-8").strip()
    content = f"{label}:{secret}\n".encode()
    own = target.is_file() and not target.is_symlink()
    if own and target.read_bytes() == content:
        return False
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    storage.save(target, content, storage.PRIVATE)
    return True
