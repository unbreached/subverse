"""Saved-file operations use synthetic inputs and never invoke real installers."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from subverse.cli import main


class LocalPrivacyTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.source = self.root / "private-example.json"
        self.data = json.dumps({
            "hosts": [{"host": "private-example.invalid", "note": "private-example"}],
            "ips": {"192.0.2.1": {"provider": "private-example"}},
            "meta": {"title": "private-example"},
        }).encode()
        self.source.write_bytes(self.data)
        self.out = self.root / "exports"
        self.summary = ["--anonymize", str(self.source), "-o", str(self.out)]
        self.runner = stack.enter_context(patch("subprocess.run", side_effect=AssertionError))
        self.clock = stack.enter_context(patch("subverse.retention.time.time", return_value=1000))
        stack.enter_context(patch("socket.getaddrinfo", side_effect=AssertionError))
        stack.enter_context(patch("socket.socket", side_effect=AssertionError))
        stack.enter_context(patch("subverse.bootstrap.ensure_python_deps", side_effect=AssertionError))

    def invoke(self, *args, expected=0):
        log = io.StringIO()
        with redirect_stdout(log), redirect_stderr(log):
            rc = main(list(args))
        self.assertEqual(rc, expected, log.getvalue())
        self.assertNotIn("private-example", log.getvalue())
        self.assertEqual(self.source.read_bytes(), self.data)
        return log.getvalue()

    def test_preview_has_counts_only_and_never_touches_output(self):
        text = self.invoke(*self.summary, "--preview")
        self.assertIn("Hostnames  1", text)
        self.assertIn("Unique IP addresses  1", text)
        self.assertIn("Distinct named providers  1", text)
        self.assertNotIn("192.0.2.1", text)
        self.assertFalse(self.out.exists())
        self.out.mkdir()
        original = self.out / "anonymous.html"
        original.write_bytes(b"untouched")
        text = self.invoke(*self.summary, "--preview", "--language", "sv")
        self.assertIn("Värdnamn  1", text)
        self.assertEqual(original.read_bytes(), b"untouched")
        self.assertEqual(list(self.out.iterdir()), [original])

    def test_language_and_theme_change_only_html(self):
        self.invoke(*self.summary)
        original = (self.out / "anonymous.json").read_bytes()
        for theme in ("light", "dark", "auto"):
            self.invoke(*self.summary, "--language", "sv", "--theme", theme, "--overwrite")
            page = (self.out / "anonymous.html").read_text(encoding="utf-8")
            self.assertIn(f'lang="sv" data-theme="{theme}"', page)
            self.assertIn("Inventering i siffror", page)
            self.assertIn("Värdnamn", page)
            self.assertNotIn("private-example", page)
            self.assertNotIn("<script", page)
            self.assertEqual(original, (self.out / "anonymous.json").read_bytes())

    def test_incompatible_options_stop_before_work(self):
        for args in (["--preview"], ["--delete-expired"], ["--retention-days", "1"],
                     ["--cleanup", "--allow-network"], ["--cleanup", "--install-deps"],
                     ["--decrypt", "unread", "--encrypt", "unread"],
                     ["--check-privacy-deps", "--allow-network"],
                     [*self.summary, "--preview", "--retention-days", "1"],
                     [*self.summary, "--retention-days", "0"],
                     [*self.summary, "--retention-days", "-1"],
                     [*self.summary, "--retention-days", "36501"]):
            with self.subTest(args=args):
                self.invoke(*args, expected=2)
        self.assertFalse(self.out.exists())
        self.runner.assert_not_called()

    def cleanup(self, *args):
        return self.invoke("--cleanup", "-o", str(self.out), *args)

    def test_expiry_requires_both_registration_and_explicit_deletion(self):
        self.invoke(*self.summary, "--retention-days", "2")
        unrelated = self.out / "unrelated.json"
        unrelated.write_bytes(self.data)
        self.clock.return_value += 2 * 86400 - 1
        self.assertIn("Deleted 0", self.cleanup("--delete-expired"))
        self.clock.return_value += 1
        self.assertIn("Would delete 2", self.cleanup())
        self.assertTrue((self.out / "anonymous.json").exists())
        self.assertIn("Deleted 2", self.cleanup("--delete-expired"))
        self.assertEqual(list(self.out.iterdir()), [unrelated])
        self.assertEqual(unrelated.read_bytes(), self.data)
        self.assertIn("Deleted 0", self.cleanup("--delete-expired"))

    def test_no_expiry_for_unregistered_or_replaced_copies(self):
        self.invoke(*self.summary, "--retention-days", "1")
        self.invoke(*self.summary, "--overwrite")
        self.clock.return_value += 864000
        self.assertIn("Deleted 0", self.cleanup("--delete-expired"))
        self.assertTrue((self.out / "anonymous.json").exists())
        self.assertTrue((self.out / "anonymous.html").exists())

    def test_existing_unrelated_receipt_is_never_replaced(self):
        self.out.mkdir()
        unrelated = self.out / ".subverse-expiry-anonymous.html"
        unrelated.write_bytes(self.data)
        text = self.invoke(*self.summary, "--retention-days", "1", expected=2)
        self.assertIn("registration was incomplete", text)
        self.assertEqual(unrelated.read_bytes(), self.data)

    def test_new_retention_period_replaces_old_expiry(self):
        self.invoke(*self.summary, "--retention-days", "1")
        self.invoke(*self.summary, "--retention-days", "7", "--overwrite")
        self.clock.return_value += 86400
        self.assertIn("Would delete 0", self.cleanup())
        self.clock.return_value += 6 * 86400
        self.assertIn("Would delete 2", self.cleanup())

    def test_changed_content_and_invalid_receipt_are_skipped(self):
        self.invoke(*self.summary, "--retention-days", "1")
        data = self.out / "anonymous.json"
        original_stat = data.stat()
        data.write_bytes(data.read_bytes().replace(b"1", b"2"))
        os.utime(data, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        receipt = self.out / ".subverse-expiry-anonymous.html"
        receipt.write_bytes(b"invalid")
        self.clock.return_value += 864000
        self.assertIn("Deleted 0", self.cleanup("--delete-expired"))
        self.assertTrue(data.exists())
        self.assertTrue((self.out / "anonymous.html").exists())

    @unittest.skipUnless(os.name == "posix", "requires unprivileged links")
    def test_cleanup_skips_symlinks_and_hardlinks(self):
        self.invoke(*self.summary, "--retention-days", "1")
        data = self.out / "anonymous.json"
        data.unlink()
        data.symlink_to(self.source)
        os.link(self.out / "anonymous.html", self.root / "another.html")
        self.clock.return_value += 864000
        self.assertIn("Deleted 0", self.cleanup("--delete-expired"))
        self.assertTrue(data.is_symlink())
        alias = self.root / "alias"
        alias.symlink_to(self.out, target_is_directory=True)
        self.invoke("--cleanup", "-o", str(alias), "--delete-expired", expected=2)

    def test_missing_age_never_starts_automatic_installs(self):
        with patch("shutil.which", return_value=None):
            self.invoke("--check-privacy-deps", expected=1)
            self.invoke("--encrypt", str(self.source), "-o", str(self.out), expected=2)
            with patch("sys.stdin.isatty", return_value=False):
                self.invoke("--check-privacy-deps", "--install-deps", expected=2)
        self.runner.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_already_installed_age_needs_no_install_or_prompt(self):
        with patch("shutil.which", return_value="/fake/age"), \
             patch("builtins.input", side_effect=AssertionError):
            self.invoke("--check-privacy-deps", "--install-deps")
        self.runner.assert_not_called()

    def test_install_confirmation_defaults_to_no(self):
        with patch("shutil.which", side_effect=lambda name: name == "brew"), \
             patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value=""):
            self.invoke("--check-privacy-deps", "--install-deps", expected=1)
        self.runner.assert_not_called()

    def test_install_only_age_after_consent(self):
        def available(name):
            return name == "brew" or (name == "age" and self.runner.called)

        self.runner.side_effect = None
        self.runner.return_value = subprocess.CompletedProcess([], 0)
        with patch("shutil.which", side_effect=available), patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", return_value="yes"):
            self.invoke("--check-privacy-deps", "--install-deps")
        self.runner.assert_called_once_with(["brew", "install", "age"])

    def test_copy_uses_file_handles_and_can_expire(self):
        def fake_age(command, *, stdin, stdout):
            self.assertEqual(command, ["/fake/age", "--passphrase"])
            self.assertEqual(stdin.read(), self.data)
            stdout.write(b"synthetic ciphertext")
            return subprocess.CompletedProcess(command, 0)

        self.runner.side_effect = fake_age
        with patch("shutil.which", return_value="/fake/age"):
            self.invoke("--encrypt", str(self.source), "-o", str(self.out),
                        "--retention-days", "2")
            self.invoke("--encrypt", str(self.source), "-o", str(self.out), expected=2)
        self.runner.assert_called_once()
        file = self.out / "protected.json.age"
        self.assertEqual(file.read_bytes(), b"synthetic ciphertext")
        if os.name == "posix":
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.clock.return_value += 3 * 86400
        self.assertIn("Deleted 1", self.cleanup("--delete-expired"))
        self.assertFalse(file.exists())

    def test_failed_decryption_never_replaces_existing_file(self):
        def failed_age(command, *, stdin, stdout):
            self.assertEqual(command, ["/fake/age", "--decrypt"])
            stdout.write(b"partial output")
            return subprocess.CompletedProcess(command, 1)

        self.runner.side_effect = failed_age
        self.out.mkdir()
        prior = self.out / "restored.json"
        prior.write_bytes(b"prior")
        encrypted = self.root / "private-example.json.age"
        encrypted.write_bytes(b"example")
        with patch("shutil.which", return_value="/fake/age"):
            self.invoke("--decrypt", str(encrypted), "-o", str(self.out),
                        "--overwrite", expected=2)
        self.assertEqual(list(self.out.iterdir()), [prior])
        self.assertEqual(prior.read_bytes(), b"prior")
