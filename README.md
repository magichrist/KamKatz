# KamKatz

KamKatz is an authorized security assessment framework for IP cameras, NVRs and DVRs. It combines network reconnaissance, vendor protocol adapters, vulnerability correlation, evidence storage, traffic capture and replay, and firmware analysis behind a keyboard-first CLI and TUI.

> Use KamKatz only against systems you own or have explicit written permission to test.

## Requirements

- Python 3.10+
- Runtime dependencies: `httpx`, `PyYAML`, `rich`

Optional external tools (VLC, ffmpeg, dumpcap, Metasploit, firmware extraction utilities, and others) are detected at runtime. `kamkatz doctor` reports what is available.

## Install

From a clone:

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Or run the launcher directly without installing:

```sh
python kamkatz.py --help
```

## Usage

```sh
kamkatz 192.168.1.0/24                 # scan a subnet
kamkatz 10.0.5.10 --screenshots        # scan one device and grab its web UI
kamkatz 10.0.0.0/22 --profile full     # every known camera port
kamkatz plan 192.168.1.0/24            # dry-run the scan plan, no network activity
kamkatz doctor                        # platform support, runtime deps and tools
kamkatz --help                        # full command reference
```

KamKatz is fail-closed by default: targets must be in an authorized scope, intrusive actions require explicit approval, and imported templates and PoCs are treated as data and are never executed during import or validation.

Other command families include:

- `capture`, `traffic`, `replay`, `playback` - camera traffic capture, offline analysis, media reconstruction and controlled replay
- `camera`, `assets`, `inventory` - live view, hardware controls, and asset history
- `firmware` - offline firmware inspection, extraction, SBOM and secrets analysis
- `report`, `evidence`, `suppress`, `export`, `import` - immutable run records and engagement bundles
- `vuln`, `templates`, `nse`, `poc` - vulnerability knowledge base and artifact handling
- `msf`, `integrations` - optional external tool integrations
- `data`, `release`, `config`, `completion` - data packs, release checks and operator configuration

## Repository layout

```
kamkatz/        the Python package
tests/          unit, integration and protocol-simulator tests
docs/           planning, audit and architecture documents
kamkatz.py      clone-and-run launcher
pyproject.toml  packaging and tooling configuration
```

## License

MIT
