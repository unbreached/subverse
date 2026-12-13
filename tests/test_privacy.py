"""Offline regression tests for network consent and confidential output."""

import errno
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

from subverse import bootstrap, cli
from subverse.graph import Graph, Node
from subverse.model import HostResult, ScanResult
from subverse.output import check_destinations, publish_reports
from subverse.render_cards import CAT_LABEL, CAT_SYMBOL, _status_mark, render_cards_html
from subverse.render_html import render_html


class ConsentTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.source = self.root / "private-client.txt"
        self.source.write_text("sample.invalid  private-note\n", encoding="utf-8")
        self.output = self.root / "reports"
        self.probe = stack.enter_context(patch("subverse.probe.run_probe"))
        self.probe.return_value = ScanResult()
        self.lookup = stack.enter_context(patch("subverse.crtsh.fetch_subdomains"))
        self.installer = stack.enter_context(patch("subverse.bootstrap.install"))
        stack.enter_context(patch("subverse.render_cards.find_browser", return_value=None))
        stack.enter_context(patch("subverse.render_graphviz.dot_available", return_value=None))
        self.process = stack.enter_context(patch("subprocess.run", side_effect=AssertionError))
        self.errors = io.StringIO()
        stack.enter_context(redirect_stderr(self.errors))
        stack.enter_context(redirect_stdout(io.StringIO()))

    def invoke(self, *args):
        return cli.main(["--quiet", "-o", str(self.output), *args])

    def test_denies_all_input_sources_without_consent(self):
        for args in [(str(self.source),), ("--crtsh", "sample.invalid"),
                     (str(self.source), "--no-scan", "--install-deps")]:
            with self.subTest(args=args):
                self.assertEqual(self.invoke(*args), 2)
                self.assertIn("--allow-network", self.errors.getvalue())
        self.probe.assert_not_called()
        self.lookup.assert_not_called()
        self.installer.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_consent_flags_cannot_be_abbreviated(self):
        for flag in ("--allow", "--over", "--install"):
            with self.subTest(flag=flag), self.assertRaises(SystemExit):
                self.invoke(flag, str(self.source))
        self.probe.assert_not_called()
        self.installer.assert_not_called()

    def test_invalid_input_never_installs_dependencies(self):
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.invoke("--install-deps", "--allow-network",
                                     str(self.root / "absent.txt")), 2)
        self.installer.assert_not_called()
        self.process.assert_not_called()

    def test_no_implicit_pip(self):
        with patch.dict(sys.modules, {"dns": None}):
            self.assertFalse(bootstrap.ensure_python_deps())
            self.assertEqual(self.invoke(str(self.source), "--allow-network"), 2)
        self.process.assert_not_called()
        self.installer.assert_not_called()
        self.probe.assert_not_called()

    def test_check_deps_is_read_only(self):
        with patch("subverse.bootstrap.report") as report:
            self.assertEqual(self.invoke("--check-deps", "--install-deps"), 0)
            report.assert_called_once()
        self.probe.assert_not_called()
        self.installer.assert_not_called()
        self.process.assert_not_called()

    def test_no_scan_disables_active_checks(self):
        self.assertEqual(self.invoke(str(self.source), "--allow-network",
                                     "--no-scan", "--no-cards"), 0)
        for option in ("do_scan", "do_http", "do_posture"):
            self.assertFalse(self.probe.call_args.kwargs[option])

    def test_preexisting_report_stops_work_before_requests(self):
        self.output.mkdir()
        existing = self.output / "test.v1-graph.svg"
        existing.write_text("prior", encoding="utf-8")
        self.assertEqual(self.invoke("--allow-network", "--crtsh", "sample.invalid",
                                     "--name", "test.v1", "--graph"), 2)
        self.assertIn("--overwrite", self.errors.getvalue())
        self.lookup.assert_not_called()
        self.probe.assert_not_called()
        self.assertEqual(existing.read_text(encoding="utf-8"), "prior")
        self.assertEqual(list(self.output.iterdir()), [existing])

    def test_redaction_applies_before_rendering_and_raw_export(self):
        def fake_probe(domains, **kwargs):
            return ScanResult(hosts=[HostResult(host, note=note) for host, note in domains])

        self.probe.side_effect = fake_probe
        with patch("subverse.classify.apply_overrides") as overrides:
            rc = self.invoke(str(self.source), "--allow-network", "--redact-metadata",
                             "--name", "private-name", "--title", "private-title",
                             "--subtitle", "private-subtitle", "--org", "private-org",
                             "--ref", "private-ref", "--labels", str(self.source),
                             "--json", "--plotter", "--graph")
            overrides.assert_not_called()
        self.assertEqual(rc, 0)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {"redacted.html", "redacted-plotter.html",
                          "redacted-graph.dot", "redacted.json"})
        for report in self.output.iterdir():
            self.assertNotIn("private-", report.read_text(encoding="utf-8"))
            if os.name == "posix":
                self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        raw = json.loads((self.output / "redacted.json").read_text(encoding="utf-8"))
        self.assertEqual(raw["hosts"][0]["note"], "")
        self.assertEqual(raw["hosts"][0]["host"], "sample.invalid")

    def test_dotted_name_and_explicit_replacement(self):
        self.output.mkdir()
        prior = self.output / "sample.v1.html"
        prior.write_text("prior", encoding="utf-8")
        self.assertEqual(self.invoke(str(self.source), "--allow-network", "--overwrite",
                                     "--name", "sample.v1", "--graph", "--plotter",
                                     "--json"), 0)
        self.assertNotEqual(prior.read_text(encoding="utf-8"), "prior")
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {"sample.v1.html", "sample.v1-plotter.html",
                          "sample.v1-graph.dot", "sample.v1.json"})

    def test_render_failure_preserves_existing_reports_and_removes_staging(self):
        self.output.mkdir()
        prior = self.output / "test.html"
        prior.write_text("prior", encoding="utf-8")
        with patch("subverse.render_html.render_html", side_effect=OSError("test")):
            rc = self.invoke(str(self.source), "--allow-network", "--name", "test",
                             "--overwrite", "--plotter")
        self.assertEqual(rc, 2)
        self.assertEqual(prior.read_text(encoding="utf-8"), "prior")
        self.assertEqual(list(self.output.iterdir()), [prior])


class OutputTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX publication path")
    @patch("subverse.output.os.link", side_effect=OSError(errno.ENOTSUP, "no links"))
    def test_private_copy_on_volumes_without_links(self, link):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            stage = directory / "stage"
            stage.mkdir()
            src = stage / "test.html"
            src.write_bytes(b"sample")
            publish_reports([str(src)], directory, False)
            dest = directory / src.name
            self.assertEqual(dest.read_bytes(), b"sample")
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            link.assert_called_once()

    def test_output_must_be_a_basename(self):
        for name in ("", ".", "..", "../test", "/tmp/file", r"..\test", r"C:\test"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_destinations(Path("."), name, [".html"], True)

    def test_file_appearing_after_preflight_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            check_destinations(directory, "test", [".html"], False)
            stage = directory / "stage"
            stage.mkdir()
            src = stage / "test.html"
            src.write_text("new", encoding="utf-8")
            dest = directory / src.name
            dest.write_text("existing", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                publish_reports([str(src)], directory, False)
            self.assertEqual(dest.read_text(encoding="utf-8"), "existing")

    @unittest.skipUnless(os.name == "posix", "requires unprivileged symlinks")
    def test_dangling_symlinks_refused_even_on_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "report.html").symlink_to(directory / "missing")
            with self.assertRaises(FileExistsError):
                check_destinations(directory, "report", [".html"], True)


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.policy = ""
        self.scripts = []
        self.resources = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]
        if tag == "script":
            self.scripts.append(attrs)
        for key in ("src", "href", "srcset"):
            if key in attrs:
                self.resources.append(attrs[key])


class OfflineReportTest(unittest.TestCase):
    def test_markers_are_distinguishable_without_colour(self):
        self.assertEqual(len(set(CAT_SYMBOL.values())), len(CAT_LABEL))
        for category, label in CAT_LABEL.items():
            mark = _status_mark(category)
            self.assertIn(f'aria-label="{label}"', mark)
            self.assertIn(CAT_SYMBOL[category], mark)

    def test_cards_allow_no_scripts_or_remote_content(self):
        page = ReportParser()
        page.feed(render_cards_html(ScanResult(), {}))
        self.assertIn("default-src 'none'", page.policy)
        self.assertNotIn("script-src", page.policy)
        self.assertFalse(page.scripts)
        self.assertFalse(page.resources)

    def test_plotter_only_uses_embedded_scripts(self):
        node = Node("1", "host", "Sample", "#008899", tooltip=["plain </script> text"])
        content = render_html(Graph(nodes=[node]), {})
        page = ReportParser()
        page.feed(content)
        self.assertFalse(page.resources)
        self.assertIn("default-src 'none'", page.policy)
        self.assertIn("connect-src 'none'", page.policy)
        self.assertIn("@version 10.0.2", content)
        self.assertNotIn("sourceMappingURL=", content)
        self.assertEqual(len(page.scripts), 2)
        for script in page.scripts:
            self.assertIn(f"script-src 'nonce-{script['nonce']}'", page.policy)
        self.assertNotIn("plain </script> text", content)
