"""Opt-in expiry for copies made by the offline privacy commands."""

from __future__ import annotations

import hashlib
import json
import stat
import tempfile
import time
from pathlib import Path

from .output import publish_reports
from .storage import FORMATS

# Never use a path supplied in a receipt. Do not glob, recurse or infer ownership
# from the age of an arbitrary file.
_MANAGED = ("anonymous.json", "anonymous.html",
            *("protected" + ext + ".age" for ext in FORMATS),
            *("restored" + ext for ext in FORMATS))
_PREFIX = ".subverse-expiry-"
_DAY = 86_400
_FORMAT = "subverse-expiry-v1"


def _identity(path: Path) -> list[int] | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    return [info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size]


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_receipt(receipt: Path) -> dict | None:
    info = _identity(receipt)
    if not info or info[-1] > 1024:
        return None
    try:
        record = json.loads(receipt.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return None
    if (not isinstance(record, dict) or record.get("format") != _FORMAT or
            set(record) != {"format", "expires", "identity", "sha256"}):
        return None
    return record


def register(files: list[str], days: int) -> None:
    """Record expiry only for newly created copies, never the source."""
    if not 1 <= days <= 36500:
        raise ValueError("Invalid retention period")
    expires = int(time.time()) + days * _DAY
    for name in files:
        path = Path(name)
        identity = _identity(path)
        if path.name not in _MANAGED or identity is None or path.parent.is_symlink():
            raise OSError("Unmanaged output")
        record = {"format": _FORMAT, "expires": expires, "identity": identity,
                  "sha256": _digest(path)}
        existing = path.parent / (_PREFIX + path.name)
        replace = existing.exists()
        if replace and _read_receipt(existing) is None:
            raise FileExistsError("Unrecognized expiry record")
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".subverse-") as tmp:
            receipt = Path(tmp) / existing.name
            receipt.write_text(json.dumps(record), encoding="utf-8")
            publish_reports([str(receipt)], path.parent, overwrite=replace)


def _expired(path: Path, receipt: Path, now: int) -> bool:
    info = _identity(receipt)
    record = _read_receipt(receipt)
    if not info or not record:
        return False
    expires = record.get("expires")
    if type(expires) is not int or not 0 < expires <= now:
        return False
    current = _identity(path)
    return bool(current and current == record.get("identity")
                and _digest(path) == record.get("sha256")
                and current == _identity(path) and info == _identity(receipt))


def cleanup(directory: Path, *, delete: bool = False) -> list[str]:
    """List due files by default. Ignore missing, replaced, linked or altered files."""
    if directory.is_symlink() or not directory.is_dir():
        raise NotADirectoryError
    now = int(time.time())
    processed = []
    for name in _MANAGED:
        path = directory / name
        receipt = directory / (_PREFIX + name)
        if _expired(path, receipt, now):
            if delete:
                path.unlink()
                receipt.unlink()
            processed.append(name)
    return processed
