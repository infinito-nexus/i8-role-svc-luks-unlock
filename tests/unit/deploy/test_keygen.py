import base64

from luks_unlock.deploy import keygen


def test_x25519_pair_uses_the_raw_key_bytes_in_tor_auth_form(runner):
    private, public = keygen.x25519_pair(runner)
    prefix = keygen.AUTH_PREFIX
    assert private.decode().startswith(prefix)
    raw = base64.b32decode(private.decode().removeprefix(prefix) + "====")
    assert raw == bytes(range(32))
    raw_public = base64.b32decode(public.removeprefix(prefix) + "====")
    assert raw_public == bytes(range(32, 64))


def test_wireguard_pair_derives_the_public_key_from_the_private(runner):
    private, public = keygen.wireguard_pair(runner)
    assert runner.commands("wg", "pubkey")
    assert (private.strip(), public) == (b"PRIVATEKEY=", "PUBLICKEY=")
