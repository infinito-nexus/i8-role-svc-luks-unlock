import pytest
from luks_unlock import cli
from luks_unlock import runner as runner_module
from luks_unlock.errors import LuksUnlockError
from luks_unlock.node import initramfs

CLEAN = "usr/lib/lim/transport.sh\netc/lim/wireguard/wg-luks.conf\nusr/bin/wg\n"


def key_dir(tmp_path):
    directory = tmp_path / "watcher"
    directory.mkdir()
    (directory / "wireguard.key").write_text("secret\n")
    (directory / "wireguard.pub").write_text("public\n")
    return directory


def test_image_without_watcher_key_passes(tmp_path):
    initramfs.check(tmp_path / "img", key_dir(tmp_path), lambda image: CLEAN)


@pytest.mark.parametrize(
    "entry",
    [
        "./etc/luks-unlock/watcher/wireguard.key",
        "etc/somewhere/wireguard.key",
        "var/lib/luks-unlock-tor-client/onion_auth/watcher.auth_private",
    ],
)
def test_image_with_watcher_key_material_fails_naming_it(tmp_path, entry):
    listing = CLEAN + entry + "\n"
    with pytest.raises(LuksUnlockError, match=entry.lstrip("./").split("/")[-1]):
        initramfs.check(tmp_path / "img", key_dir(tmp_path), lambda image: listing)


def test_public_half_in_the_image_is_no_leak(tmp_path):
    listing = CLEAN + "etc/elsewhere/wireguard.pub\n"
    initramfs.check(tmp_path / "img", key_dir(tmp_path), lambda image: listing)


def test_linked_image_is_listed_under_its_own_name(tmp_path, monkeypatch):
    image, link = tmp_path / "initrd.img-6.1", tmp_path / "initrd.img"
    image.touch()
    link.symlink_to(image.name)
    listed = []
    monkeypatch.setattr(
        runner_module, "run", lambda argv, _: listed.append(argv) or b""
    )
    options = ["--dir", str(tmp_path), "--image", str(link), "--lister", "lsinitramfs"]
    assert cli.main(["check-initramfs", *options]) == 0
    assert listed == [["lsinitramfs", str(image)]]
