import base64
import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path

from luks_unlock import storage
from luks_unlock.errors import LuksUnlockError

Runner = Callable[[list[str], bytes], bytes]
TANG_ALGORITHMS = ("ES512", "ECMR")
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{20,}")
X25519_RAW = 32
X25519_HEAD = bytes.fromhex("302e020100300506032b656e04220420")
AUTH_PREFIX = "descriptor:x25519:"
# Exception: Tor loads a key of zeros, but ends when it publishes the onion, and with it
# the onions of all other servers.
PUBLIC_FORMS = {
    "wireguard": re.compile(r"(?!A{43})[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]="),
    "tor": re.compile(rf"{AUTH_PREFIX}(?!A{{52}})[A-Z2-7]{{51}}[AQ]"),
}


def encrypt(runner: Runner, key: str, name: str, secret: bytes, target: Path) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    argv = ["systemd-creds", "encrypt", f"--with-key={key}", f"--name={name}"]
    runner([*argv, "-", str(storage.scratch(target))], secret)
    storage.publish(target)


def decrypt(runner: Runner, source: Path) -> bytes:
    name = source.name.removesuffix(".cred")
    argv = ["systemd-creds", "decrypt", f"--name={name}", str(source), "-"]
    return runner(argv, b"")


def write_public(target: Path, text: str) -> None:
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    storage.save(target, text.strip().encode() + b"\n", storage.PUBLIC)


def tang_keys(runner: Runner, key: str, directory: Path) -> None:
    fresh = storage.scratch(directory)
    if fresh.exists():
        shutil.rmtree(fresh)
    for algorithm in TANG_ALGORITHMS:
        jwk = runner(["jose", "jwk", "gen", "-i", json.dumps({"alg": algorithm})], b"")
        thumbprint = runner(["jose", "jwk", "thp", "-i", "-"], jwk).decode().strip()
        if not THUMBPRINT.fullmatch(thumbprint):
            raise LuksUnlockError(
                f"jose returned no usable thumbprint for {directory}."
            )
        name = f"{thumbprint}.jwk"
        encrypt(runner, key, name, jwk, fresh / f"{name}.cred")
    storage.publish(directory)


def wireguard_public(runner: Runner, private: bytes) -> str:
    return runner(["wg", "pubkey"], private).decode().strip()


def wireguard_pair(runner: Runner) -> tuple[bytes, str]:
    private = runner(["wg", "genkey"], b"")
    return private, wireguard_public(runner, private)


def _raw_tail(der: bytes, what: str) -> bytes:
    if len(der) < X25519_RAW:
        raise LuksUnlockError(f"openssl returned no x25519 {what} key.")
    return der[-X25519_RAW:]


def _b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode().rstrip("=")


def x25519_public(runner: Runner, private: bytes) -> str:
    text = private.decode().strip().removeprefix(AUTH_PREFIX)
    der = X25519_HEAD + base64.b32decode(f"{text}====")
    argv = ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"]
    return AUTH_PREFIX + _b32(_raw_tail(runner(argv, der), "public"))


def x25519_pair(runner: Runner) -> tuple[bytes, str]:
    der = runner(["openssl", "genpkey", "-algorithm", "x25519", "-outform", "DER"], b"")
    private = (AUTH_PREFIX + _b32(_raw_tail(der, "private"))).encode()
    return private, x25519_public(runner, private)


PAIRS = {"wireguard": wireguard_pair, "tor": x25519_pair}
PUBLIC_HALF = {"wireguard": wireguard_public, "tor": x25519_public}


def ensure_pair(
    runner: Runner, kind: str, key: str, target: Path, published: Path
) -> None:
    if not target.exists():
        published.unlink(missing_ok=True)
        private, public = PAIRS[kind](runner)
        encrypt(runner, key, target.name.removesuffix(".cred"), private, target)
    else:
        public = PUBLIC_HALF[kind](runner, decrypt(runner, target))
    write_public(published, public)
