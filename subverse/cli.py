"""Command-line entry point for Subverse."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .output import check_destinations, publish_reports
from .platform_utils import open_path

DEFAULT_PORTS = [21, 22, 25, 80, 443]


def _parse_ports(s: str) -> list[int]:
    out = []
    for chunk in s.split(","):
        chunk = chunk.strip()
        if chunk:
            out.append(int(chunk))
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="subverse",
        allow_abbrev=False,
        description="Full DNS + service probe of a domain list, rendered as an "
                    "interactive graph and a static evidence image.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("domains", nargs="?",
                   help="Path to a text file: one (sub)domain per line "
                        "('#' comments and trailing notes allowed).")
    p.add_argument("--crtsh", default=None, metavar="DOMAIN[,DOMAIN...]",
                   help="Enumerate (sub)domains from crt.sh Certificate "
                        "Transparency logs for the given apex domain(s) and add "
                        "them to the scan. Works with or without a domains file; "
                        "comma-separate multiple apexes.")
    p.add_argument("-o", "--output-dir", default="out", help="Where to write outputs.")
    p.add_argument("-n", "--name", default=None,
                   help="Base filename for outputs (default: derived from input).")
    p.add_argument("--allow-network", action="store_true",
                   help="Permit network requests for this run. Only use on assets "
                        "you are authorized to assess.")
    p.add_argument("--overwrite", action="store_true",
                   help="Allow replacing existing report files.")
    p.add_argument("--redact-metadata", action="store_true",
                   help="Omit user-supplied headers, notes and labels and use the "
                        "basename 'redacted'. Hostnames, IPs and results remain visible.")
    p.add_argument("--anonymize", type=Path, metavar="REPORT.json",
                   help="Offline only. Export anonymous.html and anonymous.json "
                        "with just three totals from an existing JSON report. "
                        "Only -o, --overwrite and --quiet can be combined with this.")
    p.add_argument("-p", "--ports", default=",".join(map(str, DEFAULT_PORTS)),
                   help="Comma-separated TCP ports to probe.")
    p.add_argument("--no-scan", action="store_true",
                   help="Skip nmap, HTTP/TLS and posture checks. DNS, ASN and "
                        "any requested crt.sh lookups still use the network.")
    p.add_argument("--no-http", action="store_true",
                   help="Skip the HTTP/TLS probe.")
    p.add_argument("--no-posture", action="store_true",
                   help="Skip the DNS/email posture (SPF/DKIM/DMARC/CAA) checks.")
    p.add_argument("--intensity", choices=["light", "normal", "aggressive"],
                   default="light", help="nmap -sV intensity.")
    p.add_argument("--plotter", action="store_true",
                   help="Also emit the interactive 'plotter' view: a draggable, "
                        "zoomable HTML graph (vis-network) of domains -> IPs -> "
                        "providers, with hover details and a 'risk only' toggle. "
                        "The generated page makes no external requests.")
    p.add_argument("--graph", action="store_true",
                   help="Also emit the static node-graph image (PNG/SVG/DOT) via "
                        "Graphviz, alongside the default card map.")
    p.add_argument("--no-cards", action="store_true",
                   help="Skip the card map (e.g. when you only want --plotter/--graph).")
    p.add_argument("--subtitle", default=None, help="Subtitle under the map title.")
    p.add_argument("--labels", default=None,
                   help="Sidecar file (ip|role|footnote per line) to refine the "
                        "auto-derived role tags / footnotes.")
    p.add_argument("--resolver", default=None,
                   help="Comma-separated DNS resolvers to use (default: system).")
    p.add_argument("--timeout", type=float, default=4.0, help="DNS query timeout (s).")
    p.add_argument("--http-timeout", type=float, default=6.0,
                   help="HTTP/TLS probe timeout per host (s).")
    p.add_argument("--workers", type=int, default=24, help="Concurrent DNS workers.")
    p.add_argument("--json", action="store_true", help="Also write raw results as JSON.")
    p.add_argument("--dpi", type=int, default=160, help="PNG resolution.")
    p.add_argument("--title", default=None, help="Title shown on the visualizations.")
    p.add_argument("--org", default="", help="Organization / client name for the header.")
    p.add_argument("--ref", default="", help="Ticket / advisory reference for the header.")
    p.add_argument("--open", action="store_true",
                   help="Open the generated HTML/PNG when done (macOS 'open').")
    p.add_argument("-q", "--quiet", action="store_true", help="Suppress progress output.")
    p.add_argument("--check-deps", action="store_true",
                   help="Report which optional tools (nmap/graphviz/browser) are "
                        "installed, then exit.")
    p.add_argument("--install-deps", action="store_true",
                   help="Explicitly install missing Python and optional system "
                        "dependencies. This may contact package registries.")
    p.add_argument("-V", "--version", action="version",
                   version=f"%(prog)s {__version__}")
    return p


def _report_suffixes(args: argparse.Namespace) -> list[str]:
    suffixes = []
    if not args.no_cards:
        suffixes.extend((".html", ".png"))
    if args.plotter:
        suffixes.append("-plotter.html")
    if args.graph:
        suffixes.extend(("-graph.dot", "-graph.png", "-graph.svg"))
    if args.json:
        suffixes.append(".json")
    return suffixes


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.anonymize is not None:
        # Keep this local operation separate from setup and all network activity.
        from .anonymize import export_counts

        allowed = {"anonymize", "output_dir", "overwrite", "quiet"}
        if any(key not in allowed and value != parser.get_default(key)
               for key, value in vars(args).items()):
            print("error: --anonymize only accepts -o, --overwrite and --quiet.",
                  file=sys.stderr)
            return 2
        try:
            export_counts(args.anonymize, Path(args.output_dir), args.overwrite)
        except (ValueError, RecursionError):
            print("error: expected a Subverse JSON report with hosts and IPs.", file=sys.stderr)
            return 2
        except FileExistsError:
            print("error: output conflict. Choose another directory or use --overwrite "
                  "for existing reports. The source cannot be replaced.", file=sys.stderr)
            return 2
        except OSError:
            print("error: could not read the source or save the anonymous files. "
                  "Check paths and permissions.", file=sys.stderr)
            return 2
        if not args.quiet:
            print("Saved anonymous.html and anonymous.json in the output directory. "
                  "Only the three totals are included.")
        return 0

    from . import bootstrap

    want_scan = not args.no_scan
    want_png = not args.no_cards
    want_graph = args.graph

    # --check-deps: just report and exit
    if args.check_deps:
        print("Subverse optional tools:")
        bootstrap.report(want_scan, want_png, want_graph)
        return 0

    if not args.domains and not args.crtsh:
        if args.install_deps:
            ok = bootstrap.install(want_scan, want_png, want_graph)
            return 0 if bootstrap.ensure_python_deps(auto=True) and ok else 2
        print("error: give a domains file and/or --crtsh DOMAIN. "
              "Use --check-deps to inspect tooling.",
              file=sys.stderr)
        return 2

    if not args.allow_network:
        print("error: network access requires --allow-network, including DNS "
              "and third-party requests. Only assess authorized assets.", file=sys.stderr)
        return 2

    in_path = Path(args.domains) if args.domains else None
    if in_path and not in_path.is_file():
        print(f"error: domains file not found: {in_path}", file=sys.stderr)
        return 2

    if args.redact_metadata:
        args.name = "redacted"
        args.org = args.ref = ""
        args.title = "Subverse"
        args.subtitle = args.labels = None

    first_crtsh = args.crtsh.split(",")[0].strip() if args.crtsh else ""
    fallback_name = (in_path.stem if in_path else first_crtsh) or "subverse"
    base = args.name or fallback_name
    out_dir = Path(args.output_dir)
    suffixes = _report_suffixes(args)
    try:
        check_destinations(out_dir, base, suffixes, args.overwrite)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.install_deps:
        bootstrap.install(want_scan, want_png, want_graph)
    if not bootstrap.ensure_python_deps(auto=args.install_deps):
        return 2

    # Keep optional imports behind the consent and dependency checks.
    from .probe import read_domains, run_probe

    # --- assemble the target list from an optional file and/or crt.sh ---------
    domains: list[tuple[str, str]] = []
    if in_path:
        domains = read_domains(str(in_path))
        if args.redact_metadata:
            domains = [(host, "") for host, _ in domains]

    if args.crtsh:
        from .crtsh import fetch_subdomains, merge_targets, CrtShError
        for apex in [d.strip() for d in args.crtsh.split(",") if d.strip()]:
            if not args.quiet:
                print(f"[*] Querying crt.sh for {apex} ...",
                      file=sys.stderr, flush=True)
            try:
                names = fetch_subdomains(apex)
            except CrtShError as exc:
                print(f"[!] crt.sh: {exc}", file=sys.stderr)
                continue
            if not args.quiet:
                print(f"[*] crt.sh returned {len(names)} name(s) for {apex}.",
                      file=sys.stderr)
            domains = merge_targets(domains, [(n, "") for n in names])

    if not domains:
        where = str(in_path) if in_path else "crt.sh"
        print(f"error: no domains to scan (nothing from {where}).",
              file=sys.stderr)
        return 2

    # warn (don't fail) about missing optional tools relevant to this run
    if not args.quiet:
        miss = bootstrap.missing(want_scan, want_png, want_graph)
        if miss:
            print(f"[!] optional tool(s) missing: {', '.join(miss)} — "
                  f"run with --install-deps to auto-install, or --check-deps for "
                  f"instructions.", file=sys.stderr)

    resolver_servers = (
        [s.strip() for s in args.resolver.split(",") if s.strip()]
        if args.resolver else None
    )
    ports = _parse_ports(args.ports)

    scan = run_probe(
        domains,
        resolver_servers=resolver_servers,
        ports=ports,
        do_scan=not args.no_scan,
        scan_intensity=args.intensity,
        do_http=not (args.no_scan or args.no_http),
        do_posture=not (args.no_scan or args.no_posture),
        timeout=args.timeout,
        http_timeout=args.http_timeout,
        workers=args.workers,
        quiet=args.quiet,
    )

    # optional manual refinement of role tags / footnotes
    if args.labels:
        if Path(args.labels).exists():
            from .classify import apply_overrides
            n = apply_overrides(scan, args.labels)
            if not args.quiet:
                print(f"[*] Applied {n} label override(s) from {args.labels}",
                      file=sys.stderr)
        else:
            print(f"[!] labels file not found: {args.labels}", file=sys.stderr)

    # stats + meta
    n_hosts = len(scan.hosts)
    n_dead = sum(1 for h in scan.hosts if not h.resolvable)
    n_risk = sum(1 for h in scan.hosts
                 if any(scan.ips[ip].risky for ip in h.ips if ip in scan.ips))
    n_ips = len(scan.ips)
    providers = sorted({ip.provider for ip in scan.ips.values() if ip.provider})
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # primary zone = the most-represented zone, used for a sensible default title
    zone_counts: dict[str, int] = {}
    for h in scan.hosts:
        zone_counts[h.zone] = zone_counts.get(h.zone, 0) + 1
    primary_zone = max(zone_counts, key=zone_counts.get) if zone_counts else fallback_name

    title = args.title or f"{primary_zone} — external attack surface map"
    meta = {
        "title": title, "org": args.org, "ref": args.ref, "timestamp": ts,
        "subtitle": args.subtitle, "tool": f"Subverse {__version__}",
        "stats": {"hosts": n_hosts, "ips": n_ips, "providers": len(providers),
                  "dead": n_dead, "risk": n_risk},
    }
    if not meta["subtitle"]:
        meta.pop("subtitle")
        if args.no_scan or args.no_http:
            meta["subtitle"] = "HTTP/TLS checks were disabled"
    scan.meta = meta

    try:
        produced = []
        if suffixes:
            out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=out_dir, prefix=".subverse-") as tmp:
                files = _render_reports(args, scan, Path(tmp) / base)
                produced = publish_reports(files, out_dir, args.overwrite)
    except OSError as exc:
        print(f"error: could not save reports: {exc}", file=sys.stderr)
        return 2

    insecure = sum(1 for h in scan.hosts if h.tls_ok is False)
    errs = sum(1 for h in scan.hosts if h.category == "error")
    print("\n=== Subverse summary ===")
    print(f"  subdomains : {n_hosts}  (active {sum(1 for h in scan.hosts if h.category=='active')}, "
          f"insecure-TLS {insecure}, error/unreachable {errs})")
    print(f"  unique IPs : {n_ips}")
    print(f"  providers  : {len(providers)}" +
          (f"  [{', '.join(providers)}]" if providers else ""))
    print(f"  flagged    : {n_risk} host(s) on risky IPs (old service / private IP)")
    print("  outputs    :")
    for pth in produced:
        print(f"    - {pth}")

    if args.open:
        for pth in produced:
            if pth.endswith((".html", ".png")):
                open_path(pth)

    return 0


def _render_reports(args: argparse.Namespace, scan, out_base: Path) -> list[str]:
    """Render into the private staging directory, never directly onto old reports."""
    meta = scan.meta

    produced: list[str] = []

    # --- default: the card-grid attack-surface map -------------------------
    if not args.no_cards:
        from .render_cards import render_cards_image
        result = render_cards_image(scan, meta, out_base, scale=2)
        for key in ("html", "png"):
            if key in result:
                produced.append(result[key])
        if "error" in result:
            print(f"[!] {result['error']}", file=sys.stderr)

    # --- optional: interactive "plotter" view (drag/zoom) and/or the -------
    # --- static Graphviz node-graph image ----------------------------------
    if args.plotter or args.graph:
        from .graph import build_graph
        g = build_graph(scan)
        if args.plotter:
            from .render_html import render_html
            plot_path = Path(f"{out_base}-plotter.html")
            plot_path.write_text(render_html(g, meta), encoding="utf-8")
            produced.append(str(plot_path))
        if args.graph:
            from .render_graphviz import render_images
            gres = render_images(g, meta, Path(f"{out_base}-graph"), dpi=args.dpi)
            for key in ("png", "svg", "dot"):
                if key in gres:
                    produced.append(gres[key])
            if "error" in gres:
                print(f"[!] {gres['error']}", file=sys.stderr)

    if args.json:
        json_path = Path(f"{out_base}.json")
        json_path.write_text(json.dumps(scan.to_dict(), indent=2), encoding="utf-8")
        produced.append(str(json_path))

    return produced


if __name__ == "__main__":
    raise SystemExit(main())
