import pytest
from luks_unlock.watcher import notes


@pytest.fixture(autouse=True)
def noted(tmp_path, monkeypatch):
    monkeypatch.setattr(notes, "DAMAGED", tmp_path / "damaged")
    monkeypatch.setattr(notes, "TICKED", tmp_path / "ticked")
    monkeypatch.setattr(notes, "LOST", tmp_path / "running-lost")
