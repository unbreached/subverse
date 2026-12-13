"""Offline, counts-only export. No report strings are copied into either file."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .output import check_destinations, publish_reports


def _counts(report: object) -> dict[str, int]:
    """Build a new record from collection sizes, ignoring even the saved totals."""
    if not isinstance(report, dict):
        raise ValueError
    hosts = report.get("hosts")
    ips = report.get("ips")
    if not isinstance(hosts, list) or not isinstance(ips, dict):
        raise ValueError
    if not all(isinstance(h, dict) and isinstance(h.get("host"), str) for h in hosts):
        raise ValueError
    providers = set()
    for entry in ips.values():
        if not isinstance(entry, dict):
            raise ValueError
        provider = entry.get("provider", "")
        if not isinstance(provider, str):
            raise ValueError
        if provider:
            providers.add(provider)
    return {"hosts": len(hosts), "ips": len(ips), "providers": len(providers)}


def export_counts(source: Path, directory: Path, overwrite: bool = False) -> None:
    """Write two local files without loading any report renderers or network clients."""
    if not source.is_file():
        raise FileNotFoundError
    suffixes = [".html", ".json"]
    check_destinations(directory, "anonymous", suffixes, overwrite)
    for suffix in suffixes:
        dest = directory / ("anonymous" + suffix)
        if dest.exists() and dest.samefile(source):
            raise FileExistsError

    with source.open(encoding="utf-8-sig") as file:
        totals = _counts(json.load(file))

    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory, prefix=".subverse-") as tmp:
        page = Path(tmp) / "anonymous.html"
        data = Path(tmp) / "anonymous.json"
        page.write_text(_PAGE.format(**totals), encoding="utf-8")
        data.write_text(json.dumps(totals, indent=2) + "\n", encoding="utf-8")
        publish_reports([str(page), str(data)], directory, overwrite)


_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Inventory totals</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: #f2f5f4; color: #152c31; font: 1rem/1.5 system-ui, sans-serif; }}
  main {{ max-width: 39rem; margin: 8vh auto; padding: clamp(1.25rem, 5vw, 3rem);
         background: white; border-top: 5px solid #08786d; }}
  h1 {{ font-size: clamp(1.6rem, 5vw, 2.2rem); margin: 0; letter-spacing: -.03em; }}
  dl {{ margin: 1.8rem 0; border-top: 1px solid #ced9d8; }}
  dl div {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: .5rem;
            justify-content: space-between; padding: 1rem 0; border-bottom: 1px solid #ced9d8; }}
  dt {{ font-weight: 500; }}
  dd {{ margin: 0; color: #08665d; font-size: 1.7rem; font-weight: 650;
        font-variant-numeric: tabular-nums; }}
  p {{ color: #465e63; font-size: .9rem; margin: 0; }}
  @media print {{ body {{ background: white; }} main {{ margin: 0 auto; }} }}
</style>
</head>
<body>
<main>
  <h1>Inventory totals</h1>
  <dl>
    <div><dt>Hostnames</dt><dd>{hosts:,}</dd></div>
    <div><dt>Unique IP addresses</dt><dd>{ips:,}</dd></div>
    <div><dt>Distinct named providers</dt><dd>{providers:,}</dd></div>
  </dl>
  <p>This summary contains only aggregate counts. Individual records and identifying details are omitted.</p>
</main>
</body>
</html>
"""
