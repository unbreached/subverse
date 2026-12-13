# Subverse

> A quick tool that visualises a domain's external attack surface — built for pentests and recon.

Feed it a text file of domains/subdomains. Subverse resolves DNS, fingerprints
who hosts what and which services are exposed, then renders a **report-ready
map** so forgotten subdomains, shared-server blast radius, and posture gaps jump
out at a glance.

- **DNS** — A/AAAA/CNAME/MX, authoritative nameservers, zone detection
- **Hosting** — IP → ASN / hosting provider (Team Cymru, no API key) + PTR
- **HTTP/TLS** — per-host status code, redirects, `Server` header, and TLS
  validity (expired / self-signed / hostname mismatch → *insecure TLS*)
- **Services** — `nmap -sV` fingerprint of ports 21/22/25/80/443, with a
  heuristic flag for old / EOL software
- **Email & DNS posture** — SPF (+ fail mode), DKIM selectors, DMARC policy,
  CAA issuers, and wildcard detection

The default output is a **card-grid map grouped by shared hosting IP** — the
view that makes forgotten subdomains and private-IP leaks obvious. It's rendered
as a self-contained **HTML** page and a **PNG** image (via headless Chromium).
An optional node-graph view is available with `--graph`.

```
domains.txt ─▶ resolve ─▶ IP→ASN/provider ─▶ HTTP/TLS ─▶ nmap -sV ─▶ DNS posture ─▶ classify ─▶ render
```

## ⚠️ Authorized use only

Subverse **actively probes** infrastructure (DNS, HTTP/TLS, TCP service
scanning). Only run it against assets you own or are **explicitly authorized**
to assess. It is intended for sanctioned penetration tests and defensive
attack-surface mapping. You are responsible for how you use it.

### Network access and privacy

- **Network access is off by default.** The CLI stops before any lookup unless
  you explicitly pass `--allow-network`. Review the scope before granting access.
  This includes DNS and third-party services. The flag applies to one run.
- **`--no-scan` is still online.** It now skips HTTP/TLS and posture checks
  as well as nmap. DNS, ASN and explicitly requested crt.sh lookups still
  require network permission.
- **Installation requires separate consent.** Only `--install-deps` permits
  package installation, which may contact registries and ask for elevated
  privileges. `--check-deps` only inspects the local environment.
- **Both HTML reports open offline.** The interactive report embeds a
  [pinned copy of vis-network](subverse/vendor/README.md). Neither HTML page
  needs an external script or stylesheet. Previously generated files are
  unchanged.

## Install

Pure Python (**≥ 3.10**) with a single pip dependency, **dnspython**. Three
optional external tools unlock the full output:

| tool | for | install |
|------|-----|---------|
| **nmap** | service / version probing | `brew install nmap` · `apt install nmap` · `winget install Insecure.Nmap` |
| **Chrome/Chromium** | rasterizing the card PNG | already present on most systems; else see below |
| **graphviz** | the `--graph` node image | `brew install graphviz` · `apt install graphviz` |

```bash
git clone https://github.com/unbreached/subverse.git
cd subverse

python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt      # just dnspython
# (optional) pip install -e .         # installs the `subverse` command on your PATH
```

Without `pip install -e .` you can always run it as a module: `python -m subverse …`.

### Cross-platform dependency checks

Works on **macOS, Linux and Windows**. Browser/tool discovery is OS-aware, and
the missing-tool helpers detect your package manager:

```bash
python -m subverse --check-deps                    # report what's installed + how to get the rest
python -m subverse --install-deps                 # install missing dependencies and exit
```

`--install-deps` uses brew / apt / dnf / pacman / zypper / winget / choco as
appropriate (with `sudo` on Linux when needed) and pip for a missing
`dnspython`. Set `SUBVERSE_BROWSER=/path/to/chrome` to point at a specific
browser. If the browser cannot run sandboxed, the HTML remains available
and Subverse skips the PNG.

## Usage

> The network examples below intentionally omit `--allow-network` so that
> pasting one cannot initiate requests. Without that explicit permission the
> CLI exits with status 2. Use `python -m subverse --help` for the local help.

Start from the bundled example and make your own target list:

```bash
cp domains.example.txt domains.txt     # then edit in your in-scope hosts
python -m subverse domains.txt -o out
```

```bash
# add a header (client / engagement ref) and dump the raw JSON
python -m subverse domains.txt \
    --name acme \
    --org "Acme Corp" \
    --ref "Engagement 2026-001" \
    --json --open

python -m subverse domains.txt --no-scan                 # skip nmap, HTTP/TLS and posture checks
python -m subverse domains.txt --plotter                 # also emit the interactive drag-around graph
python -m subverse domains.txt --graph                   # also emit the static Graphviz node image
python -m subverse domains.txt --ports 80,443,8080,8443  # custom port set
python -m subverse domains.txt --intensity aggressive    # nmap --version-all + banners
python -m subverse domains.txt --http-timeout 10         # slower HTTP/TLS probe timeout
```

> This repository ignores untracked `domains.txt`, local `labels.*.txt` files
> and report formats in custom folders. Git ignore rules do not protect
> tracked files, arbitrary input filenames or files in other repositories.

### Input format

One host per line. `#` starts a comment. An optional note after the host (any
whitespace) is carried through into the data and tooltips:

```
www.example.com
api.example.com      prod API
old.example.com      decommissioned?
```

### Enumerating targets from crt.sh (`--crtsh`)

Instead of (or alongside) a file, pull the target list straight from
[crt.sh](https://crt.sh) Certificate Transparency logs. Because CT logs include
**expired** certificates, this surfaces forgotten and decommissioned subdomains
that still resolve — exactly the stale attack surface the map is built to show.

```bash
python -m subverse --crtsh example.com -o out              # scan what crt.sh finds
python -m subverse --crtsh example.com,acme.com -o out     # several apexes at once
python -m subverse domains.txt --crtsh example.com -o out  # merge a file + crt.sh, deduped
```

It needs no API key and no extra tools. crt.sh only sees names that appeared in
a public certificate, so treat it as one source, not the whole picture. The
service is often overloaded and may return a transient error; just re-run.

### Refining the map (`--labels`)

Role tags ("Reverse-proxy hub", "Info leak", …) and footnotes are
**auto-derived**, then you refine them. A labels file overrides per IP — see
[`labels.example.txt`](labels.example.txt):

```
# ip | role | footnote   (blank keeps the auto value)
203.0.113.10 | Reverse-proxy hub | Fronts most of the public web estate.
192.0.2.7    | Info leak         | Private/internal IP exposed in public DNS.
```

```bash
python -m subverse domains.txt --labels labels.example.txt
```

## Manage saved reports offline

The commands in this section work on local files. They do not start a scan
or require `--allow-network`. Use a separate output directory for each set
of copies. The default is `out/`. Existing files are protected unless you
explicitly pass `--overwrite`.

### Preview and share a counts-only summary

Use `--anonymize` with a previously saved Subverse JSON file. The export
runs locally with Python 3.10 or later and the standard library alone.
It never starts a network lookup, installer, browser or external renderer.

```bash
python -m subverse --anonymize saved-report.json --preview
python -m subverse --anonymize saved-report.json -o summary
```

The first command displays the three totals in your terminal without creating
files. The second writes **`summary/anonymous.html`** for reading or printing and
**`summary/anonymous.json`** for the same three totals in machine-readable
form. The totals count host records, unique IP addresses and distinct
nonempty provider names. The exporter calculates the counts from the
collections and discards all original text, keys, timestamps and identifiers.
It never replaces the source file.

Share only the two new files. Exact counts can still be recognizable to
someone who already knows the inventory. The original report remains
sensitive. In contrast, `--redact-metadata` retains individual records.

Use `--language en` (default) or `--language sv` for the terminal preview and
anonymous HTML. The HTML follows the system colour scheme by default. Choose
`--theme light` or `--theme dark` to fix its appearance. Printing uses a light
background. These options leave the JSON keys and numbers unchanged.

```bash
python -m subverse --anonymize saved-report.json --language sv --theme dark -o summary-sv
```

### Store a passphrase-protected copy

Encryption and decryption use the local [age](https://github.com/FiloSottile/age#usage)
executable. Check availability with `python -m subverse --check-privacy-deps`.
If age is missing, adding `--install-deps` to that check offers an interactive
installation prompt. This separate step can contact a package registry.
Declining the prompt leaves the environment unchanged.

```bash
python -m subverse --encrypt saved-report.json -o archive
python -m subverse --decrypt archive/protected.json.age -o restored
```

Run these commands in a terminal. Enter the passphrase at the age prompt and
keep it somewhere safe. The first command creates `archive/protected.json.age`.
**The original file remains unencrypted.** The second creates a plaintext
copy at `restored/restored.json`. Both commands accept one file at a time.
The supported report extensions are JSON, HTML, PNG, SVG and DOT. Keep the
report extension before `.age` when renaming an encrypted copy.

### Set a retention period and review expired copies

Optionally add `--retention-days N` to `--anonymize`, `--encrypt` or `--decrypt`
when creating copies. Choose a whole number from 1 to 36500. Without this
option, copies have no expiry. Nothing runs in the background.

```bash
python -m subverse --decrypt archive/protected.json.age -o review --retention-days 7
python -m subverse --cleanup -o review
```

The cleanup command lists eligible copies without changing them. After reviewing
the list, `python -m subverse --cleanup -o review --delete-expired` permanently
removes the eligible files and their expiry records. Review the directory
again if its contents have changed since the preview.

Each tracked copy has a private `.subverse-expiry-*` record alongside it.
Keep those records local. Cleanup checks only the selected directory and
skips untracked files, links, edited or replaced copies, and copies with
missing or invalid records. It never schedules deletion of the input file.

## Outputs (in `--output-dir`)

Subverse checks for conflicting filenames before making requests. By default
it refuses to replace an existing report. Use a fresh name or directory to
preserve earlier reports. `--overwrite` permits replacement of regular files.
Output names cannot contain directory components. A name like `report.v1`
keeps its full basename, producing `report.v1.html`, `report.v1.json`, etc.
On POSIX systems the CLI creates private report files (0600) and new report
directories (0700). It leaves permissions on existing directories unchanged.

**`--redact-metadata` removes user annotations.** It drops input notes,
ignores the labels file, replaces the title, omits custom subtitles, client
names and references, and uses `redacted` instead of the original basename.
This applies to all formats, including JSON. **Hostnames, IP addresses,
provider information and raw results remain sensitive.** Review the contents
and the directory name before sharing. Only newly generated files are changed.

| file              | what |
|-------------------|------|
| `<name>.html`     | the card-grid map (open in a browser) |
| `<name>.png`      | the card map rasterized — report evidence |
| `<name>.json`     | raw scan data (with `--json`) |
| `<name>-plotter.html` | **interactive analysis graph** — drag/zoom/hover, filter node types, "risk only" toggle (with `--plotter`) |
| `<name>-graph.*`  | static node-graph image PNG/SVG/DOT (with `--graph`) |

## How the card map reads

- **One card per shared hosting IP**, showing the IP, owner
  (provider / ASN / PTR), an auto-derived **role tag**, and a footnote.
- **Status symbols** use distinct shapes and colours. The same legend works
  in monochrome print. ● active · ▲ insecure TLS · × error/unreachable ·
  ◆ third-party (external CNAME) · ■ misconfiguration/leak.
- **Posture badge row**: SPF / DKIM / DMARC / CAA / wildcard, ✓ or ⚠.
- The busiest IP is promoted to a full-width "feature" card so the
  blast-radius story is the first thing you see.

## Layout

```
subverse/
  model.py            dataclasses (the shared scan record)
  resolver.py         DNS: A/AAAA/CNAME/MX/NS, zone detection, PTR
  asn.py              IP → ASN/provider via Team Cymru DNS (no API key)
  crtsh.py            subdomain enumeration via crt.sh CT logs (--crtsh)
  http_probe.py       per-host HTTP status + TLS validity
  dns_posture.py      SPF / DKIM / DMARC / CAA / wildcard
  scanner.py          nmap -sV wrapper + XML parse
  flagging.py         heuristic old/risky-software tagging
  classify.py         status categories, role tags, footnotes, --labels overrides
  probe.py            orchestrator (resolve → asn → http → nmap → posture → classify)
  graph.py            ScanResult → abstract node/edge graph (for --graph)
  render_cards.py     card-grid map → HTML + PNG (default)
  render_html.py      interactive vis-network analysis graph (--plotter)
  render_graphviz.py  static DOT → PNG/SVG (--graph)
  platform_utils.py   cross-platform browser discovery / screenshot / open
  privacy.py          local report commands and option validation
  anonymize.py        preview and export counts in English or Swedish
  storage.py          local encrypted copies and restoration using age
  retention.py        opt-in expiry and manual cleanup of offline copies
  output.py           private file publication and overwrite protection
  bootstrap.py        dependency check + auto-install
  cli.py              argparse entry point
```

## Offline tests

`python -m unittest discover -s tests` runs the tests with synthetic data.
The CLI tests replace network operations, installers and external renderers
with local substitutes.

## Author & license

Built by **David Jacoby** — [www.davidjacoby.se](https://www.davidjacoby.se) · 2026.

Released under the [MIT License](LICENSE).
