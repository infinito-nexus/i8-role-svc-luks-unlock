import hashlib
import json

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keys
from luks_unlock.errors import LuksUnlockError

COMPLETE = sorted(
    f"{hashlib.sha256(json.dumps({'alg': name}).encode()).hexdigest()}.jwk.cred"
    for name in ("ES512", "ECMR")
)
OLD, NEW = "C" * 42 + "A=", "B" * 42 + "A="
TOR = "descriptor:x25519:" + "B" * 51 + "A"


@pytest.fixture
def layout(tmp_path):
    return keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")


def with_keys(runner):
    return {
        arg for argv in runner.calls for arg in argv if arg.startswith("--with-key")
    }


def tpm_settings(raw):
    raw["tang"]["tpm2"] = True
    raw["tang"]["host"] = "keyhost"
    return settings_module.parse(raw)


def breaks_at(runner, count):
    def broken(argv, stdin):
        if len(runner.commands("systemd-creds", "encrypt")) == count:
            raise LuksUnlockError("no TPM")
        return runner(argv, stdin)

    return broken
