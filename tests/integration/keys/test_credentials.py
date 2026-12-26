from pathlib import Path

import pytest
from luks_unlock import runner
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keygen, keys


@pytest.fixture
def layout(raw, tmp_path, needs, monkeypatch):
    needs("jose", "openssl", "systemd-creds", "wg")
    monkeypatch.setenv("SYSTEMD_CREDENTIAL_SECRET", str(tmp_path / "secret"))
    found = keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")
    keys.deploy(found, settings_module.parse(raw), set(), Path("/no/tpm"), runner.run)
    return found


def secret(path):
    return keygen.decrypt(runner.run, path)


def test_wireguard_credential_holds_the_key_of_the_published_half(layout):
    public = layout.public / "peers" / "alpha" / "transport.pub"
    private = secret(layout.transport("alpha") / "wireguard.key.cred")
    assert runner.run(["wg", "pubkey"], private) == public.read_bytes()


def test_public_half_that_is_missing_is_read_from_the_credential(raw, layout):
    halves = [layout.host_public(), *layout.published("*")]
    before = [path.read_bytes() for path in halves]
    for path in halves:
        path.unlink()
    keys.deploy(layout, settings_module.parse(raw), set(), Path("/no/tpm"), runner.run)
    assert [path.read_bytes() for path in halves] == before


def test_tor_credential_has_the_form_of_a_client_key(layout):
    private = secret(layout.transport("beta") / "client_auth.key.cred")
    assert private.startswith(b"descriptor:x25519:")


def test_tang_credentials_are_named_after_their_keys(layout):
    for path in layout.tang("alpha").iterdir():
        name = runner.run(["jose", "jwk", "thp", "-i", "-"], secret(path)).decode()
        assert path.name == f"{name.strip()}.jwk.cred"
