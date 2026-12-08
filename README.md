# KamKatz

**Authorized security assessment framework for IP cameras, NVRs and DVRs.**

KamKatz discovers camera-class devices, fingerprints vendors and embedded web stacks, correlates what it sees with a local vulnerability knowledge base, keeps immutable evidence, analyzes captured traffic and firmware, and drives vendor-specific protocol adapters behind a keyboard-first CLI and TUI.

Only use KamKatz against systems you own or have explicit written permission to test. Every network action is bounded, and state-changing actions require explicit flags and, where implemented, a scope file.

## What it can do

| Area | Capability |
| --- | --- |
| Discovery | Port scanning with quick/standard/full/wide profiles, ONVIF, RTSP, SSDP/UPnP, mDNS, SNMP inventory, login-surface discovery, optional GeoIP |
| Fingerprinting | 26 vendor/OEM profiles with explainable rules, device type/role classification, firmware and model hints |
| Verification | 26 verification modules and 29 bundled exploits/checks, including authentication bypasses, credential disclosure, path traversal, default credentials and unauthenticated admin/snapshot access |
| Vendor adapters | 11 protocol adapters (Hikvision ISAPI, Dahua, Axis, Uniview, Hanwha, TVT, Tiandy, Reolink, Vivotek, Xiongmai DVRIP, IPRO) |
| Knowledge base | 29 bundled vulnerability catalogue entries, NVD/CISA KEV enrichment on request, vendor and CVE filters |
| Evidence & bundles | Evidence hashing/redaction, accepted-risk suppressions, signed engagement bundles |
| Traffic | Bounded PCAPNG capture, offline conversation/protocol/stream/RTP analysis, H.264/H.265 media reconstruction |
| Replay | Offline analysis replay, semantic replay to an approved simulator, raw network replay only in an isolated lab |
| Firmware | Offline inspection, extraction, rootfs/ELF inventory, SBOM, secrets scan, optional isolated emulation, Ghidra handoff metadata |
| Artifacts | Nuclei template metadata import, NSE metadata indexing, PoC ingestion with trust classification, sandbox policy previews |
| Metasploit | Static module indexing, catalogue search, evidence-based mapping, `check` only, and separately approved runs |
| Operations | Data packs, release checks, shell completion, diagnostics, TOML configuration, TUI |

## Requirements

- Python 3.10+
- Runtime dependencies: `httpx`, `PyYAML`, `rich`
- Optional external tools (VLC, ffmpeg, dumpcap, binwalk, Metasploit, FirmAE, and others) are detected at runtime. `kamkatz doctor` reports what is available.

## Install

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Or run straight from a clone without installing:

```sh
python kamkatz.py --help
```

## Quick start

```sh
kamkatz doctor                        # platform, runtime deps and optional tools
kamkatz plan 192.168.1.0/24            # dry-run the scan plan, no network activity
kamkatz 192.168.1.0/24                 # scan a subnet
kamkatz 10.0.5.10 --screenshots        # scan one device and capture its web UI
kamkatz 10.0.0.0/22 --profile full     # every known camera port
kamkatz 10.0.5.10 --exploit            # allow state-changing verification
kamkatz --exploits                     # show the exploit catalogue
kamkatz --vendors                      # show the fingerprint database
kamkatz --tui                          # launch the TUI
```

`scan` is the default action. `assess` is the same engine but explicitly non-destructive (no credential testing, no state-changing verification). `discover` runs the full recon pipeline and prints the recon integration summary.

## Command families

| Command | Purpose |
| --- | --- |
| `scan` / `assess` / `discover` / `inspect` | Scan, non-destructive assessment, full recon, single-target recon |
| `plan`, `targets`, `scope`, `profile` | Dry-run planning, target expansion/validation, scope files, built-in profiles |
| `checks`, `protocols`, `vendors`, `vuln`, `templates`, `nse`, `poc` | Browse and manage the knowledge, adapter and artifact layers |
| `camera`, `capture`, `traffic`, `replay`, `playback` | Live view, hardware controls, traffic capture/analysis, replay and playback |
| `assets`, `inventory`, `evidence`, `suppress` | Asset history, evidence, accepted-risk decisions |
| `export`, `import` | Engagement bundles |
| `firmware` | Offline firmware analysis workspace |
| `msf`, `integrations` | Metasploit catalogue and external-tool integration |
| `data`, `release`, `config`, `doctor`, `version`, `completion` | Operations and packaging |
| `tui` / `--tui` | Keyboard-first terminal UI |

`kamkatz <command> --help` prints the exact arguments for every command. The complete reference lives in [docs/UserHelp.md](docs/UserHelp.md).

Results are rendered in the terminal. KamKatz does not generate report files; use `--screenshots` or `--profile-resources` when you explicitly want artifacts written to the output directory.

## Safety model

- Targets are validated and expanded before anything touches the network.
- `--scope FILE` enforces allowed targets, ports, action classes, time windows, request budgets and rate limits.
- `--dry-run` validates scope and targets and prints the plan without opening a socket.
- Intrusive verification is off unless `--exploit` (and, for MSF, `--confirm-impact` plus an interactive confirmation) is given.
- Credential testing is off by default (`--creds` enables it), with bounded attempts and delays to avoid lockouts.
- Imported templates, NSE scripts and PoCs are treated as data: they are parsed and classified, never executed at import time.
- Capture, replay and firmware commands write into dedicated stores and keep the source hash with every derived artifact.

## Repository layout

```
kamkatz/        the Python package
tests/          unit, integration and protocol-simulator tests
kamkatz.py      clone-and-run launcher
pyproject.toml  packaging and tooling configuration
```

## Development

```sh
pip install -e '.[dev]'
pytest -q
ruff check kamkatz tests
```

## License

MIT
