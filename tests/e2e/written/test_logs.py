from tests.e2e.lab import known, logs


def test_kept_logs_hold_no_key(lab, tmp_path):
    mark = lab.mark()
    lab.send("failed-update", paths=["/etc/lab"])
    lab.alarm(mark, "failed-update report: /etc/lab")
    logs.keep(lab, tmp_path)
    kept = {path.name: path.read_text() for path in tmp_path.iterdir()}
    assert all("$ journalctl" in kept[f"{name}.log"] for name in lab.machines)
    assert "failed-update report: /etc/lab" in kept["keyhost.log"]
    keys = known.of_the_run(lab)
    count = len(keys)
    assert count > len(lab.machines)
    found = [name for name, text in kept.items() if any(key in text for key in keys)]
    assert found == []
