import subprocess

from luks_unlock.errors import LuksUnlockError


def run(argv: list[str], stdin: bytes) -> bytes:
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise LuksUnlockError(f"{' '.join(argv[:2])} failed: {exc}") from exc
    return done.stdout


def look(argv: list[str]) -> str:
    try:
        done = subprocess.run(
            argv, capture_output=True, check=False, text=True, errors="replace"
        )
    except OSError as exc:
        raise LuksUnlockError(f"{argv[0]} is missing on this host.") from exc
    return done.stdout + done.stderr
