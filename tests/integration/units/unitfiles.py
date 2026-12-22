from pathlib import Path

SUFFIXES = (".service", ".socket", ".timer")
WANTED_BY = {
    ".socket": "sockets.target",
    ".timer": "timers.target",
    ".service": "multi-user.target",
}


def write(files: dict[str, str], directory: Path) -> list[Path]:
    directory.mkdir()
    for name, text in files.items():
        (directory / name).write_text(text)
    return [directory / name for name in files if name.endswith(SUFFIXES)]


def enable(units: list[Path], seen_as: Path) -> None:
    for unit in units:
        if "[Install]" in unit.read_text():
            wants = unit.parent / f"{WANTED_BY[unit.suffix]}.wants"
            wants.mkdir(exist_ok=True)
            (wants / unit.name).symlink_to(seen_as / unit.name)
