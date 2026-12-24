from tests.e2e.lab.inventory import DIRECT_PATH


def test_announced_restart_opens_the_direct_path_only(closed):
    boot, mark = closed.server.boot_id(), closed.mark()
    closed.server.attempt("systemctl reboot")
    closed.alarm(mark, "announced planned reboot")
    assert closed.open_paths() == {DIRECT_PATH}
    closed.server.wait()
    assert closed.server.boot_id() != boot
    closed.bring_transport_up()
    assert closed.refuses("relay")
    assert closed.recovers("direct")
    closed.alarm(mark, "served recovery request")
    assert "announced planned reboot" in closed.delivered(mark)
