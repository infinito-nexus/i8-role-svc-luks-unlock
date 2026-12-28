import hashlib
import shutil
from contextlib import suppress
from pathlib import Path

import pytest
from luks_unlock.deploy import keygen, keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import FIXED, FakeRunner
from tests.unit.deploy.keys.conftest import (
    COMPLETE,
    breaks_at,
    tpm_settings,
    with_keys,
)

KEPT = []


@pytest.mark.parametrize("noted", [True, False])
def test_tpm_switched_on_later_refuses_the_keys_sealed_without_it(
    raw, settings, layout, tmp_path, noted
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    if not noted:
        (layout.public / "sealed-with").unlink()
        (layout.keys / "sealed-with").unlink()
    with pytest.raises(LuksUnlockError, match="sealed with host"):
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.keys)
    fresh = FakeRunner()
    keys.deploy(layout, tpm_settings(raw), set(), tmp_path, fresh)
    assert with_keys(fresh) == {"--with-key=host+tpm2"}


def test_keys_from_before_the_note_in_their_folder_stay_good(raw, layout, tmp_path):
    with_tpm = tpm_settings(raw)
    keys.deploy(layout, with_tpm, set(), tmp_path, FakeRunner())
    layout.seal().unlink()
    again = FakeRunner()
    keys.deploy(layout, with_tpm, set(), tmp_path, again)
    assert with_keys(again) == set()
    assert layout.seal().read_text() == "host+tpm2\n"


def test_new_seal_is_refused_while_any_key_of_the_old_one_is_left(
    raw, settings, layout, tmp_path
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    layout.host_key().unlink()
    with pytest.raises(LuksUnlockError, match="sealed with host"):
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, FakeRunner())


def test_new_seal_stops_after_the_kill_switch_and_makes_no_key(
    raw, settings, layout, tmp_path, runner
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    before = set(layout.keys.rglob("*.cred"))
    with pytest.raises(LuksUnlockError, match="sealed with host"):
        keys.deploy(layout, tpm_settings(raw), {"alpha"}, tmp_path, runner)
    taken = {path for path in before if "alpha" in path.parts}
    assert taken
    assert set(layout.keys.rglob("*.cred")) == before - taken
    assert with_keys(runner) == set()


def test_new_seal_that_broke_off_after_the_old_keys_went_goes_on(
    raw, settings, layout, tmp_path, runner
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.keys)
    with pytest.raises(LuksUnlockError, match="no TPM"):
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, breaks_at(runner, 1))
    keys.deploy(layout, tpm_settings(raw), set(), tmp_path, FakeRunner())
    assert sorted(p.name for p in layout.tang("alpha").iterdir()) == COMPLETE


class Sealed(FakeRunner):
    made = 0

    def __call__(self, argv, stdin):
        found = super().__call__(argv, stdin)
        if argv[:2] == ["systemd-creds", "encrypt"]:
            KEPT.append(stdin)
            Path(argv[-1]).write_text(str(len(KEPT) - 1))
        if argv[:2] == ["systemd-creds", "decrypt"]:
            return KEPT[int(Path(argv[-2]).read_text())]
        if argv[:2] in (["wg", "genkey"], ["openssl", "genpkey"]):
            Sealed.made += 1
            return bytes([Sealed.made]) * 48
        if argv[:2] in (["wg", "pubkey"], ["openssl", "pkey"]):
            return hashlib.sha256(stdin).hexdigest().encode()
        return found


def halves(layout):
    published = [layout.host_public(), *layout.published("*")]
    return {path.relative_to(layout.public): path.read_text() for path in published}


@pytest.fixture(params=[0, 3, 100], ids=["at once", "half way", "complete"])
def put_back(raw, settings, layout, tmp_path, request):
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    before = halves(layout)
    layout.keys.rename(tmp_path / "kept")
    with suppress(LuksUnlockError):
        breaks = breaks_at(Sealed(), request.param)
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, breaks)
    shutil.rmtree(layout.keys, ignore_errors=True)
    (tmp_path / "kept").rename(layout.keys)
    return before


def test_keys_put_back_after_a_new_seal_have_their_public_halves(
    put_back, settings, layout, tmp_path
):
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    assert halves(layout) == put_back


@pytest.mark.usefixtures("put_back")
def test_keys_put_back_after_a_new_seal_never_count_as_sealed_with_the_tpm(
    raw, layout, tmp_path
):
    with pytest.raises(LuksUnlockError, match="sealed with host,") as caught:
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, Sealed())
    assert "every disk loses its binding" in str(caught.value)


def test_folder_without_a_note_takes_its_seal_along_when_it_is_moved_away(
    raw, settings, layout, tmp_path
):
    with_tpm = tpm_settings(raw)
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    before = halves(layout)
    layout.seal().unlink()
    with pytest.raises(LuksUnlockError, match="sealed with host,"):
        keys.deploy(layout, with_tpm, set(), tmp_path, Sealed())
    layout.keys.rename(tmp_path / "kept")
    keys.deploy(layout, with_tpm, set(), tmp_path, Sealed())
    shutil.rmtree(layout.keys)
    (tmp_path / "kept").rename(layout.keys)
    with pytest.raises(LuksUnlockError, match="sealed with host,"):
        keys.deploy(layout, with_tpm, set(), tmp_path, Sealed())
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    assert halves(layout) == before


@pytest.mark.usefixtures("put_back")
def test_keys_put_back_without_those_of_a_server_stop_the_deploy(
    settings, layout, tmp_path
):
    shutil.rmtree(layout.tang("alpha"))
    with pytest.raises(LuksUnlockError, match="lacks Tang keys of alpha"):
        keys.deploy(layout, settings, set(), tmp_path, Sealed())


@pytest.mark.parametrize("put_back", [0, 100], indirect=True)
@pytest.mark.usefixtures("put_back")
def test_keys_put_back_without_any_key_of_a_server_stop_the_deploy(
    settings, layout, tmp_path
):
    shutil.rmtree(layout.tang("alpha"))
    shutil.rmtree(layout.transport("alpha"))
    with pytest.raises(LuksUnlockError, match="lacks Tang keys of alpha"):
        keys.deploy(layout, settings, set(), tmp_path, Sealed())


@pytest.mark.parametrize("noted", [True, False])
def test_keys_put_back_after_two_new_seals_have_their_public_halves(
    raw, settings, layout, tmp_path, noted
):
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    before = halves(layout)
    if not noted:
        layout.seal().unlink()
    layout.keys.rename(tmp_path / "kept")
    keys.deploy(layout, tpm_settings(raw), set(), tmp_path, Sealed())
    shutil.rmtree(layout.keys)
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    assert halves(layout) != before
    shutil.rmtree(layout.keys)
    (tmp_path / "kept").rename(layout.keys)
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    assert halves(layout) == before


def test_new_key_never_stands_beside_the_public_half_of_the_old_one(
    settings, layout, tmp_path, monkeypatch
):
    write_public = keygen.write_public

    def breaks(target, text):
        if target == layout.host_public():
            raise LuksUnlockError("power cut")
        write_public(target, text)

    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    layout.host_key().unlink()
    with monkeypatch.context() as broken:
        broken.setattr(keygen, "write_public", breaks)
        with pytest.raises(LuksUnlockError, match="power cut"):
            keys.deploy(layout, settings, set(), tmp_path, Sealed())
    assert not layout.host_public().exists()
    keys.deploy(layout, settings, set(), tmp_path, Sealed())
    private = keygen.decrypt(Sealed(), layout.host_key())
    published = layout.host_public().read_text().strip()
    assert published == hashlib.sha256(private).hexdigest()


def test_new_seal_takes_the_old_transport_out_of_the_running_tunnel(
    raw, settings, layout, tmp_path, monkeypatch
):
    fresh = FakeRunner()
    monkeypatch.setitem(FIXED, ("wg", "show"), b"wg-luks\n")
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.keys)
    keys.deploy(layout, tpm_settings(raw), set(), tmp_path, fresh)
    argv = ["wg", "set", "wg-luks", "peer", "PUBLICKEY=", "remove"]
    assert fresh.commands("wg", "set") == [argv]
