from pathlib import Path

from luks_unlock.watcher import state

with state.locked(Path("/var/lib/luks-unlock/state.json")) as data:
    data["windows"].clear()
    data["opened"].clear()
