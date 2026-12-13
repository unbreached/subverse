"""Private copies of individual saved reports using the local age executable."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .output import check_destinations, publish_reports

FORMATS = (".html", ".json", ".png", ".svg", ".dot")


class StorageError(Exception):
    """A message safe to display without disclosing report contents or paths."""


def check_storage(install: bool = False) -> int:
    """Check optional encryption support. Install only after separate consent."""
    print("Preview and anonymous exports use the Python standard library.")
    if shutil.which("age"):
        print("age is available for encrypted copies.")
        return 0
    print("age is missing. Only encryption and decryption require it.", file=sys.stderr)
    if not install:
        print("For an installation prompt, use --check-privacy-deps --install-deps.",
              file=sys.stderr)
        return 1
    if not sys.stdin.isatty():
        raise StorageError("Installing age requires confirmation in an interactive terminal.")
    commands = (["brew", "install", "age"],
                ["winget", "install", "--id", "FiloSottile.age"],
                ["apt-get", "install", "age"], ["dnf", "install", "age"],
                ["pacman", "-S", "age"], ["zypper", "install", "age"])
    command = next((cmd for cmd in commands if shutil.which(cmd[0])), None)
    if not command:
        raise StorageError("No supported package manager found. Install age separately.")
    try:
        answer = input(f"Contact the package registry and run {' '.join(command)}? [y/N] ")
    except EOFError:
        return 1
    if answer.strip().lower() not in ("y", "yes"):
        print("No changes made.")
        return 1
    if subprocess.run(command).returncode or not shutil.which("age"):
        raise StorageError("age is still unavailable. Check the package manager and PATH.")
    print("age is available for encrypted copies.")
    return 0


def protected_copy(source: Path, directory: Path, *, decrypt: bool,
                   overwrite: bool = False) -> list[str]:
    """Let age prompt directly on the terminal. Never collect a passphrase in Python."""
    if not source.is_file():
        raise FileNotFoundError
    if decrypt:
        if source.suffix.lower() != ".age":
            raise StorageError("Expected a file ending in a report extension and .age.")
        extension = source.with_suffix("").suffix.lower()
        base, suffix, mode = "restored", extension, "--decrypt"
    else:
        extension = source.suffix.lower()
        base, suffix, mode = "protected", extension + ".age", "--passphrase"
    if extension not in FORMATS:
        raise StorageError("Supported report formats are HTML, JSON, PNG, SVG and DOT.")
    check_destinations(directory, base, [suffix], overwrite)
    target = directory / (base + suffix)
    if target.exists() and target.samefile(source):
        raise FileExistsError
    binary = shutil.which("age")
    if not binary:
        raise StorageError("Missing age. Run --check-privacy-deps for details.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory, prefix=".subverse-") as tmp:
        staged = Path(tmp) / target.name
        # Only the file handles cross the process boundary. Failed or cancelled
        # decryption must never publish a partial plaintext file.
        with source.open("rb") as src, staged.open("xb") as dst:
            result = subprocess.run([binary, mode], stdin=src, stdout=dst)
        if result.returncode:
            raise StorageError("age did not finish. No output published.")
        return publish_reports([str(staged)], directory, overwrite)
