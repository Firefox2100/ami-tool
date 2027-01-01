#!/usr/bin/env python3
"""Fast, dependency-free checks for data shipped in the FAP assets.

Adapted from PR #6 by savemosca, extended to cover every platform.
"""

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "files"
IDENTIFIER = re.compile(r"^[0-9a-f]{16}$")
HEADER_KEYS = ("Filetype", "Version", "Console", "GameCount", "AmiiboCount")
PLATFORMS = ("3ds", "wiiu", "switch", "switch2")


def fail(message: str) -> None:
    print(f"asset check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def data_lines(name: str):
    """Yields (line number, line) for every non-header line of an asset file."""
    path = FILES / name
    if not path.is_file():
        fail(f"missing files/{name}")
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line and line.split(":", 1)[0] not in HEADER_KEYS:
            yield number, line


def validate_amiibo_ids() -> set[str]:
    entries: set[str] = set()
    for number, line in data_lines("amiibo.dat"):
        identifier = line.split(":", 1)[0]
        if not IDENTIFIER.fullmatch(identifier):
            fail(f"amiibo.dat:{number} has invalid identifier {identifier!r}")
        entries.add(identifier)
    if not entries:
        fail("amiibo.dat contains no entries")
    return entries


def validate_platform(platform: str, amiibo_ids: set[str]) -> None:
    game_names = {line for _, line in data_lines(f"game_{platform}.dat")}

    mapping = f"game_{platform}_mapping.dat"
    mapping_names: set[str] = set()
    for number, line in data_lines(mapping):
        # Game names may contain colons, identifier lists never do.
        name, separator, identifiers = line.rpartition(": ")
        if not separator:
            fail(f"{mapping}:{number} has no game name")
        mapping_names.add(name)
        for identifier in identifiers.split("|"):
            if identifier not in amiibo_ids:
                fail(f"{mapping}:{number} references unknown identifier {identifier!r}")

    if not game_names or game_names != mapping_names:
        fail(f"{platform} game list and mapping names differ")


if __name__ == "__main__":
    ids = validate_amiibo_ids()
    for platform_name in PLATFORMS:
        validate_platform(platform_name, ids)
    print("asset checks passed")
