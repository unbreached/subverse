"""Protect local reports from unintended replacement and disclosure."""

from __future__ import annotations

import errno
import os
import shutil
from pathlib import Path, PureWindowsPath


def _check_path(path: Path, overwrite: bool) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise FileExistsError(f"refusing to write a symlink or non-file: {path}")
    if not overwrite and path.exists():
        raise FileExistsError(f"{path} exists. Choose another name or use --overwrite.")


def check_destinations(directory: Path, base: str, suffixes: list[str], overwrite: bool) -> None:
    """Reject ambiguous output paths and known conflicts before any network access."""
    if (base in ("", ".", "..") or Path(base).name != base
            or PureWindowsPath(base).name != base or ":" in base):
        raise ValueError("the report name must be a filename without a directory")
    if directory.exists() and not directory.is_dir():
        raise NotADirectoryError(f"output directory is a file: {directory}")
    for suffix in suffixes:
        _check_path(directory / (base + suffix), overwrite)


def _publish_new(src: Path, dest: Path) -> None:
    """Create without replacing a file, even if a competing writer just finished."""
    if os.name == "nt":
        # Windows rename already fails when the destination exists.
        os.rename(src, dest)
        return
    try:
        os.link(src, dest)
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EPERM, errno.ENOSYS):
            raise
        # Some removable volumes lack hard links. Keep exclusive creation and
        # owner-only permissions even though publication now requires a copy.
        with src.open("rb") as source:
            fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, "wb") as target:
                    shutil.copyfileobj(source, target)
            except BaseException:
                dest.unlink(missing_ok=True)
                raise


def publish_reports(files: list[str], directory: Path, overwrite: bool) -> list[str]:
    """Publish only completed files from a private directory on the same volume."""
    sources = [Path(file) for file in files]
    for src in sources:
        _check_path(directory / src.name, overwrite)
        src.chmod(0o600)

    published = []
    for src in sources:
        dest = directory / src.name
        if overwrite:
            os.replace(src, dest)
        else:
            _publish_new(src, dest)
        published.append(str(dest))
    return published
