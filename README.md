# KamKatz

Python CLI/TUI for IP camera, NVR and DVR assessment: discovery, fingerprinting, vulnerability correlation, traffic capture and analysis, replay, firmware analysis and evidence.

## Install

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Or run directly from a clone:

```sh
python kamkatz.py --help
```

Requires Python 3.10+ with `httpx`, `PyYAML` and `rich`. Optional external tools are detected at runtime.

## Quick start

```sh
./kamkatz.py 192.168.1.0/24                  # scan a subnet
./kamkatz.py 192.168.1.103                   # check one host
./kamkatz.py --exploits --vendor Hikvision    # browse the exploit catalogue
./kamkatz.py capture interfaces
./kamkatz.py capture start -i en0 --duration 5m -o /tmp/cam.pcapng 192.168.1.103
./kamkatz.py traffic protocols /tmp/cam.pcapng
./kamkatz.py replay offline /tmp/cam.pcapng
./kamkatz.py camera capabilities 192.168.1.103
```

The full five-step workflow and command reference are in [docs/UserHelp.md](docs/UserHelp.md).

## Commands

| Command | Purpose |
| --- | --- |
| `scan`, `assess`, `discover`, `inspect` | Scanning and recon |
| `checks`, `protocols`, `vendors`, `vuln` | Verification modules, adapters, vendor profiles and advisories |
| `camera`, `capture`, `traffic`, `replay`, `playback` | Device operations, traffic capture/analysis, replay and media |
| `firmware` | Offline firmware inspection, SBOM and analysis |
| `msf`, `integrations`, `profile`, `config`, `doctor`, `version` | Integrations and tooling |

`./kamkatz.py --tui` starts the keyboard-first terminal UI.

## Development

```sh
pip install -e '.[dev]'
pytest -q
ruff check kamkatz tests
```

MIT license.
