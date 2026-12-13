"""Offline counts-only export. No report strings are copied into either file."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .output import check_destinations, publish_reports

LANGUAGES = {
    "en": {
        "title": "Inventory totals",
        "hosts_label": "Hostnames",
        "ips_label": "Unique IP addresses",
        "providers_label": "Distinct named providers",
        "note": "Only totals are included. Names, addresses, notes and dates are omitted.",
        "warning": "Exact counts may still be recognizable.",
        "preview": "Sharing preview · No files written",
    },
    "sv": {
        "title": "Inventering i siffror",
        "hosts_label": "Värdnamn",
        "ips_label": "Unika IP-adresser",
        "providers_label": "Unika namngivna leverantörer",
        "note": "Endast antal visas. Namn, adresser, anteckningar och datum har utelämnats.",
        "warning": "Exakta antal kan ändå gå att känna igen.",
        "preview": "Förhandsgranskning inför delning · Inga filer har sparats",
    },
}
THEMES = ("auto", "light", "dark")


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


def _read_counts(source: Path) -> dict[str, int]:
    if not source.is_file():
        raise FileNotFoundError
    with source.open(encoding="utf-8-sig") as file:
        return _counts(json.load(file))


def _display(totals: dict[str, int], language: str) -> dict[str, str]:
    separator = "\u00a0" if language == "sv" else ","
    return {key: f"{value:,}".replace(",", separator) for key, value in totals.items()}


def preview_counts(source: Path, language: str = "en") -> str:
    """Preview exactly what can be shared without rendering or writing files."""
    text = LANGUAGES[language]
    counts = _display(_read_counts(source), language)
    lines = [text["preview"], "anonymous.html · anonymous.json", ""]
    lines.extend(f"{text[key + '_label']}  {count}" for key, count in counts.items())
    return "\n".join([*lines, "", text["note"], text["warning"]])


def export_counts(source: Path, directory: Path, overwrite: bool = False, *,
                  language: str = "en", theme: str = "auto") -> list[str]:
    """Write two local files without loading any report renderers or network clients."""
    if theme not in THEMES or language not in LANGUAGES:
        raise ValueError
    totals = _read_counts(source)
    suffixes = [".html", ".json"]
    check_destinations(directory, "anonymous", suffixes, overwrite)
    for suffix in suffixes:
        dest = directory / ("anonymous" + suffix)
        if dest.exists() and dest.samefile(source):
            raise FileExistsError

    page_text = _PAGE.format(language=language, theme=theme, **LANGUAGES[language],
                             **_display(totals, language))
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory, prefix=".subverse-") as tmp:
        page = Path(tmp) / "anonymous.html"
        data = Path(tmp) / "anonymous.json"
        page.write_text(page_text, encoding="utf-8")
        data.write_text(json.dumps(totals, indent=2) + "\n", encoding="utf-8")
        return publish_reports([str(page), str(data)], directory, overwrite)


_PAGE = """<!doctype html>
<html lang="{language}" data-theme="{theme}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  * {{ box-sizing: border-box; }}
  :root {{ --bg: #f2f5f4; --paper: white; --ink: #152c31; --muted: #465e63;
          --line: #ced9d8; --accent: #08665d; }}
  @media screen and (prefers-color-scheme: dark) {{
    :root[data-theme=auto] {{ --bg: #10191c; --paper: #19272b; --ink: #f1f8f6;
        --muted: #b6ccce; --line: #395157; --accent: #72e0c6; }}
  }}
  @media screen {{
    :root[data-theme=dark] {{ --bg: #10191c; --paper: #19272b; --ink: #f1f8f6;
        --muted: #b6ccce; --line: #395157; --accent: #72e0c6; }}
  }}
  body {{ margin: 0; background: var(--bg); color: var(--ink); font: 1rem/1.5 system-ui, sans-serif; }}
  main {{ max-width: 39rem; margin: 8vh auto; padding: clamp(1.25rem, 5vw, 3rem);
         background: var(--paper); border-top: 5px solid var(--accent); }}
  h1 {{ font-size: clamp(1.6rem, 5vw, 2.2rem); margin: 0; letter-spacing: -.03em; }}
  dl {{ margin: 1.8rem 0; border-top: 1px solid var(--line); }}
  dl div {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: .5rem;
            justify-content: space-between; padding: 1rem 0; border-bottom: 1px solid var(--line); }}
  dt {{ font-weight: 500; }}
  dd {{ margin: 0; color: var(--accent); font-size: 1.7rem; font-weight: 650;
        font-variant-numeric: tabular-nums; }}
  p {{ color: var(--muted); font-size: .9rem; margin: 0; }}
  @media print {{ body {{ background: white; }} main {{ margin: 0 auto; }} }}
</style>
</head>
<body>
<main>
  <h1>{title}</h1>
  <dl>
    <div><dt>{hosts_label}</dt><dd>{hosts}</dd></div>
    <div><dt>{ips_label}</dt><dd>{ips}</dd></div>
    <div><dt>{providers_label}</dt><dd>{providers}</dd></div>
  </dl>
  <p>{note} {warning}</p>
</main>
</body>
</html>
"""
