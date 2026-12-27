import pytest


@pytest.fixture
def server(deploy):
    (deploy.root / "boot").mkdir()
    deploy.variables["LUKS_UNLOCK_BOOT_DIRS"] = [str(deploy.root / "boot")]
    deploy.variables["LUKS_UNLOCK_INITRAMFS"] = {
        "lister": "lsinitramfs",
        "patterns": ["initrd.img-*"],
    }
    return deploy


def test_link_to_a_folder_is_no_image_and_a_link_to_an_image_is_one(server):
    server.write("boot/initrd.img-6.1", "image")
    server.write("elsewhere/kept")
    (server.root / "boot/initrd.img-linked").symlink_to("initrd.img-6.1")
    (server.root / "boot/initrd.img-folder").symlink_to(server.root / "elsewhere")
    checked = server.run("beta", "initramfs.yml")
    assert checked == {"image initrd.img-6.1", "image initrd.img-linked"}


@pytest.mark.parametrize("folder", [True, False])
def test_link_that_leads_to_no_image_stops_the_deploy_when_it_is_alone(server, folder):
    if folder:
        server.write("elsewhere/kept")
    (server.root / "boot/initrd.img-6.1").symlink_to(server.root / "elsewhere")
    assert server.run("beta", "initramfs.yml", fails=True) == set()


def test_link_that_leads_nowhere_stops_the_deploy_beside_an_image(server):
    server.write("boot/initrd.img-6.1", "image")
    (server.root / "boot/initrd.img-6.2").symlink_to("gone")
    server.run("beta", "initramfs.yml", fails=True)
