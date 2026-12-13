"""CLI for saved files. These commands never enter the network or scan workflow."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import anonymize, retention, storage


def add_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("local report privacy")
    group.add_argument("--anonymize", type=Path, metavar="REPORT.json",
                       help="Save only three aggregate totals as anonymous.html and anonymous.json.")
    group.add_argument("--preview", action="store_true",
                       help="Preview --anonymize in the terminal without writing any files.")
    group.add_argument("--language", choices=tuple(anonymize.LANGUAGES),
                       help="Language for anonymous HTML and preview (English or Swedish).")
    group.add_argument("--theme", choices=anonymize.THEMES,
                       help="Anonymous HTML appearance. Defaults to the system preference.")
    group.add_argument("--encrypt", type=Path, metavar="REPORT",
                       help="Save a passphrase-protected copy using age. The original remains.")
    group.add_argument("--decrypt", type=Path, metavar="REPORT.age",
                       help="Restore a separate plaintext copy using age.")
    group.add_argument("--retention-days", type=int, metavar="DAYS",
                       help="Register expiry for new offline copies. Cleanup is manual.")
    group.add_argument("--cleanup", action="store_true",
                       help="List expired offline copies in the output directory.")
    group.add_argument("--delete-expired", action="store_true",
                       help="With --cleanup, delete only expired, unchanged copies.")
    group.add_argument("--check-privacy-deps", action="store_true",
                       help="Check for age. Add --install-deps to request an installation prompt.")


def _error(message: str) -> int:
    print("error: " + message, file=sys.stderr)
    return 2


def run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int | None:
    """Return None only if no privacy command or modifier was specified."""
    copies = {"output_dir", "overwrite", "quiet", "retention_days"}
    options = {
        "anonymize": copies | {"preview", "language", "theme"},
        "encrypt": copies,
        "decrypt": copies,
        "cleanup": {"output_dir", "delete_expired"},
        "check_privacy_deps": {"install_deps"},
    }
    selected = {key for key, value in vars(args).items() if value != parser.get_default(key)}
    commands = selected.intersection(options)
    if not commands:
        if selected & {"preview", "language", "theme", "retention_days", "delete_expired"}:
            return _error("select a compatible local report command. See --help.")
        return None
    if len(commands) != 1:
        return _error("select one local report command at a time.")
    mode = commands.pop()
    if selected - options[mode] - {mode}:
        return _error("incompatible options for --" + mode.replace("_", "-") + ". See --help.")
    if args.retention_days is not None and not 1 <= args.retention_days <= 36500:
        return _error("--retention-days must be between 1 and 36500.")
    directory = Path(args.output_dir)
    if args.retention_days and directory.is_symlink():
        return _error("expiry tracking requires a directory that is not a symlink.")

    try:
        if args.check_privacy_deps:
            return storage.check_storage(args.install_deps)
        if args.cleanup:
            names = retention.cleanup(directory, delete=args.delete_expired)
            verb = "Deleted" if args.delete_expired else "Would delete"
            print(f"{verb} {len(names)} {'file' if len(names) == 1 else 'files'}.")
            for name in names:
                print("  " + name)
            if names and not args.delete_expired:
                print("No files removed. Use --cleanup --delete-expired to confirm.")
            return 0
        if args.anonymize is not None:
            language = args.language or "en"
            if args.preview:
                if args.retention_days or args.overwrite:
                    return _error("a preview cannot overwrite files or set an expiry.")
                print(anonymize.preview_counts(args.anonymize, language))
                return 0
            files = anonymize.export_counts(args.anonymize, directory, args.overwrite,
                                            language=language, theme=args.theme or "auto")
            message = "Saved anonymous.html and anonymous.json. Only three totals are included."
        else:
            decrypt = args.decrypt is not None
            files = storage.protected_copy(args.decrypt if decrypt else args.encrypt, directory,
                                           decrypt=decrypt, overwrite=args.overwrite)
            message = f"Saved {Path(files[0]).name}. " + (
                "This restored copy is plaintext." if decrypt else "The original remains plaintext.")
        if args.retention_days:
            try:
                retention.register(files, args.retention_days)
            except OSError:
                return _error("copies were saved, but expiry registration was incomplete. "
                              "Review the output directory.")
            unit = "day" if args.retention_days == 1 else "days"
            message += f" Eligible for manual cleanup after {args.retention_days} {unit}."
        if not args.quiet:
            print(message)
        return 0
    except storage.StorageError as exc:
        return _error(str(exc))
    except (ValueError, RecursionError):
        return _error("expected a Subverse JSON report with hosts and IPs.")
    except FileExistsError:
        return _error("output conflict. Choose another directory or use --overwrite "
                      "for existing reports. The source cannot be replaced.")
    except OSError:
        return _error("local operation failed. Check paths, permissions and available space.")
    except KeyboardInterrupt:
        return _error("local operation interrupted.")
