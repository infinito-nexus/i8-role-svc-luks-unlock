import os
from pathlib import Path

PRIVATE = 0o600
PUBLIC = 0o644


def _sync(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def scratch(target: Path) -> Path:
    return target.with_name(f".{target.name}.new")


def publish(target: Path) -> None:
    _sync(scratch(target))
    scratch(target).replace(target)
    _sync(target.parent)


def write(target: Path, content: bytes, mode: int) -> None:
    scratch(target).unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(scratch(target), flags, mode), "wb") as handle:
        handle.write(content)
    _sync(scratch(target))


def save(target: Path, content: bytes, mode: int) -> None:
    write(target, content, mode)
    publish(target)
