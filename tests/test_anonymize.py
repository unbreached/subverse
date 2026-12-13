"""Privacy properties of the standalone offline export."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from subverse.cli import main


def example(marker):
    return {
        "meta": {"title": marker, "org": marker, "ref": marker,
                 "timestamp": marker, "stats": {"hosts": 7654321, "ips": marker}},
        "hosts": [{"host": f"a.{marker}.invalid", "note": marker,
                   "http_final": f"https://{marker}.invalid/{marker}"},
                  {"host": f"b.{marker}.invalid", "zone": marker}],
        "ips": {f"{marker}-address-1": {"provider": marker, "ptr": marker,
                                        "ports": [{"banner": marker}]},
                f"{marker}-address-2": {"provider": marker},
                f"{marker}-address-3": {"provider": ""}},
        "posture": {marker: {"spf": marker}},
        "unknown_future_field": {marker: marker},
    }


class AnonymousExportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "private-client.json"
        self.out = self.root / "summary"
        self.source.write_text(json.dumps(example("private-client")), encoding="utf-8")

    def invoke(self, *args):
        self.log = io.StringIO()
        with redirect_stdout(self.log), redirect_stderr(self.log):
            result = main(["--anonymize", str(self.source), "-o", str(self.out), *args])
        self.assertNotIn("private-client", self.log.getvalue())
        return result

    def files(self):
        return {p.name: p.read_bytes() for p in self.out.iterdir()}

    def test_only_three_integers_and_no_external_activity(self):
        before = self.source.read_bytes()
        with patch("socket.getaddrinfo", side_effect=AssertionError), \
             patch("socket.socket", side_effect=AssertionError), \
             patch("subprocess.run", side_effect=AssertionError), \
             patch("subverse.bootstrap.ensure_python_deps", side_effect=AssertionError):
            self.assertEqual(self.invoke(), 0)
        files = self.files()
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(set(files), {"anonymous.html", "anonymous.json"})
        self.assertEqual(json.loads(files["anonymous.json"]),
                         {"hosts": 2, "ips": 3, "providers": 1})
        for payload in files.values():
            self.assertNotIn(b"private-client", payload)
            self.assertNotIn(b"7654321", payload)
        html = files["anonymous.html"]
        self.assertNotIn(b"<script", html)
        self.assertIn(b"default-src 'none'", html)
        for count in (1, 2, 3):
            self.assertIn(f"<dd>{count}</dd>".encode(), html)
        if os.name == "posix":
            for file in self.out.iterdir():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_identical_totals_produce_byte_identical_files(self):
        self.assertEqual(self.invoke(), 0)
        before = self.files()
        self.source = self.root / "someone-else.json"
        self.source.write_text(json.dumps(example("other-organization")), encoding="utf-8")
        self.assertEqual(self.invoke("--overwrite"), 0)
        self.assertEqual(before, self.files())

    def test_zero_counts(self):
        self.source.write_text('{"hosts": [], "ips": {}}', encoding="utf-8")
        self.assertEqual(self.invoke("--quiet"), 0)
        self.assertEqual(self.log.getvalue(), "")
        self.assertEqual(json.loads(self.files()["anonymous.json"]),
                         {"hosts": 0, "ips": 0, "providers": 0})

    def test_rejects_mixed_modes_before_reading_input(self):
        for other in (["--allow-network"], ["--install-deps"], ["--crtsh", "test.invalid"],
                      ["--name", "private-client"], ["--json"], ["--plotter"],
                      ["--redact-metadata"], ["input.txt"]):
            with self.subTest(other=other), patch("subverse.anonymize.export_counts") as save:
                self.assertEqual(self.invoke(*other), 2)
                save.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_invalid_or_missing_source_does_not_create_outputs(self):
        for invalid in (b"private-client", b"[]", b"{}", b"\xff", b'{"ips":{},"hosts":[1]}',
                        b'{"hosts":[],"ips":{"example":{"provider":[]}}}'):
            with self.subTest(invalid=invalid):
                self.source.write_bytes(invalid)
                self.assertEqual(self.invoke(), 2)
                self.assertFalse(self.out.exists())
        self.source.unlink()
        self.assertEqual(self.invoke(), 2)
        self.assertFalse(self.out.exists())

    def test_never_overwrites_its_own_input(self):
        self.out.mkdir()
        for name in ("anonymous.json", "anonymous.html"):
            with self.subTest(name=name):
                self.source = self.source.rename(self.out / name)
                before = self.files()
                self.assertEqual(self.invoke("--overwrite"), 2)
                self.assertEqual(before, self.files())

    def test_conflict_leaves_both_files_untouched(self):
        self.out.mkdir()
        (self.out / "anonymous.json").write_bytes(b"prior")
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.files(), {"anonymous.json": b"prior"})
