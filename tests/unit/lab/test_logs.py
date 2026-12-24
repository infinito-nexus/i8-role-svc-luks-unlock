import json

import pytest

from tests.e2e.lab import logs

KEY = "A" * 42 + "E="


@pytest.mark.parametrize(
    "secret",
    [
        KEY,
        "b" * 68,
        "descriptor:x25519:" + "Q" * 52,
        "-----BEGIN PRIVATE KEY-----\nb3Bl\nbnNz\n-----END PRIVATE KEY-----",
    ],
)
def test_no_key_stays_in_a_log(secret):
    cleaned = logs.clean(f"before '{secret}' after\nnext")
    assert cleaned == f"before '{logs.GONE}' after\nnext"


@pytest.mark.parametrize("before", ["\\\\n", "/", "="])
def test_key_goes_whatever_stands_before_it(before):
    assert KEY not in logs.clean(f"{before}{KEY}")


def test_private_part_of_a_json_key_goes():
    cleaned = logs.clean(json.dumps({"kty": "EC", "d": "short", "x": "public"}))
    assert "short" not in cleaned
    assert "public" in cleaned


def test_the_rest_of_a_log_stays_readable():
    line = (
        "keyhost luks-unlock[12]: luks-unlock-alarm: server=server "
        "at=2026-01-01T00:00:00+00:00 reason=announced planned reboot"
    )
    assert logs.clean(line) == line
